//! Signed baseline export/import, architecture assignment validation, and
//! `TrustSource` compilation (#481).
//!
//! - [`BaselineUsageMode`]: `ReferenceOnly` (default), `TrustSource` (compiled
//!   into allow coverage: publisher+product rules plus a SHA-256 hash
//!   remainder), and `Implicit` (initial-scan state).
//! - [`SignedBaseline`]: signs a baseline's canonical entry digest and
//!   metadata using a [`palisade_proto::pki::Signer`] key, exports signed JSON,
//!   and verifies both the cryptographic signature and recomputed entry digest
//!   on import.
//! - [`validate_arch_assignment`]: enforces architecture compatibility (for
//!   example `x64` vs `arm64`) when assigning a baseline to a device or group.
//! - [`compile_trust_source`]: compiles a verified agent-collected baseline
//!   into validated `palisade-policy` allow rules (publisher+product for
//!   signed non-drivers, SHA-256 remainder for unsigned/unattributed files and
//!   drivers), reporting rule counts and flagging hash remainders above
//!   [`LARGE_HASH_WARNING_THRESHOLD`] (`10_000`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_policy::model::{
    Action, Effects, EnforcementOverride, Field, Match, Metadata, ObjectType, OnExpire, Rule,
    RuleId, RuleMetadata, RuleSource,
};
use palisade_proto::comms::Base64;
use palisade_proto::events::{Timestamp, Uuid7};
use palisade_proto::pki::{Domain, Kid, PublicKey, SignatureAlgorithm, Signer};
use serde::{Deserialize, Serialize};

use super::{Baseline, BaselineSource, Entry, digest};
use crate::apps::{FileFacts, FileKind};
use crate::recommend::draft;

/// Schema version for exported [`SignedBaseline`] JSON envelopes.
pub const SIGNED_BASELINE_SCHEMA: &str = "palisade.signed-baseline.v2";

const LEGACY_SCHEMA: &str = "palisade.signed-baseline.v1";

/// Stable framing for the baseline fields. The outer PKI domain distinguishes
/// current content signatures from legacy policy-domain signatures.
const SIGNED_PAYLOAD_PREFIX: &[u8] = b"palisade.signed-baseline.v1\0";

/// Hash-remainder size above which [`TrustSourceCompilation::large_hash_warning`]
/// is set (#481).
pub const LARGE_HASH_WARNING_THRESHOLD: usize = 10_000;

/// How a group uses an assigned baseline (#481).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BaselineUsageMode {
    /// Reference only (default): provides known-good signal for drift and
    /// review without directly compiling allow rules.
    #[default]
    ReferenceOnly,
    /// Compiles baseline entries into allow coverage (publisher+product rules
    /// plus a SHA-256 hash remainder).
    TrustSource,
    /// Uses the device's own initial-scan state as its implicit baseline (#69).
    Implicit,
}

/// Architecture mismatch when assigning a baseline to a device or group (#481).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchMismatch {
    /// Normalised architecture recorded on the baseline.
    pub baseline_arch: String,
    /// Normalised architecture of the assignment target.
    pub target_arch: String,
}

impl fmt::Display for ArchMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "baseline architecture `{}` does not match target architecture `{}`",
            self.baseline_arch, self.target_arch
        )
    }
}

impl std::error::Error for ArchMismatch {}

/// Normalises common CPU architecture spellings (`x86_64`/`amd64`/`x64` →
/// `"x64"`, `aarch64`/`arm64` → `"arm64"`, `x86`/`i386`/`i686` → `"x86"`).
#[must_use]
pub fn normalise_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => "x64".to_owned(),
        "aarch64" | "arm64" => "arm64".to_owned(),
        "x86" | "i386" | "i686" | "ia32" => "x86".to_owned(),
        other => other.to_owned(),
    }
}

/// Checks that `baseline`'s recorded architecture (if any) matches
/// `target_arch` (if any) after normalisation (#481).
///
/// # Errors
///
/// [`ArchMismatch`] when both architectures are present and differ.
pub fn validate_arch_assignment(
    baseline_arch: Option<&str>,
    target_arch: Option<&str>,
) -> Result<(), ArchMismatch> {
    let (Some(b), Some(t)) = (baseline_arch, target_arch) else {
        return Ok(());
    };
    let b_norm = normalise_arch(b);
    let t_norm = normalise_arch(t);
    if b_norm.is_empty() || t_norm.is_empty() || b_norm == t_norm {
        Ok(())
    } else {
        Err(ArchMismatch {
            baseline_arch: b_norm,
            target_arch: t_norm,
        })
    }
}

/// A baseline exported with a detached signature over its canonical entry
/// digest and metadata (#481).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBaseline {
    /// Envelope schema version ([`SIGNED_BASELINE_SCHEMA`]).
    pub schema_version: String,
    /// Signing key identifier (32 lowercase hex chars).
    pub kid: String,
    /// Signature algorithm used (`"ed25519"` or `"ecdsa-p384-sha384"`).
    pub algorithm: String,
    /// Signature bytes over the canonical baseline payload.
    pub signature: Base64<256>,
    /// UTC timestamp when the signature was produced.
    pub signed_at: Timestamp,
    /// The baseline document (including entries and digest).
    pub baseline: Baseline,
}

/// Why signing or verifying a [`SignedBaseline`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedBaselineError {
    /// The schema version is unsupported.
    UnsupportedSchema(String),
    /// The `kid` field is not a valid 32-hex-digit key identifier.
    InvalidKid(String),
    /// The `algorithm` field is unsupported.
    UnsupportedAlgorithm(String),
    /// The baseline's stored `digest` does not match `baseline::digest(&entries)`.
    DigestMismatch,
    /// Signing failed in the PKI signer.
    Signing(String),
    /// No trusted key matched `kid`.
    UnknownKey(Kid),
    /// The key's algorithm does not match the envelope's algorithm.
    AlgorithmMismatch,
    /// The cryptographic signature did not verify.
    InvalidSignature,
    /// JSON encoding or decoding failed.
    Json(String),
}

impl fmt::Display for SignedBaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema(s) => write!(f, "unsupported signed baseline schema `{s}`"),
            Self::InvalidKid(k) => write!(f, "invalid signing key identifier `{k}`"),
            Self::UnsupportedAlgorithm(a) => write!(f, "unsupported signature algorithm `{a}`"),
            Self::DigestMismatch => f.write_str("baseline entry digest does not match entries"),
            Self::Signing(e) => write!(f, "failed to sign baseline: {e}"),
            Self::UnknownKey(k) => write!(f, "untrusted signing key `{k}`"),
            Self::AlgorithmMismatch => {
                f.write_str("signing key algorithm does not match envelope algorithm")
            }
            Self::InvalidSignature => f.write_str("baseline signature verification failed"),
            Self::Json(e) => write!(f, "signed baseline JSON error: {e}"),
        }
    }
}

impl std::error::Error for SignedBaselineError {}

const fn alg_label(alg: SignatureAlgorithm) -> &'static str {
    match alg {
        SignatureAlgorithm::Ed25519 => "ed25519",
        SignatureAlgorithm::EcdsaP384Sha384 => "ecdsa-p384-sha384",
    }
}

fn parse_alg_label(raw: &str) -> Result<SignatureAlgorithm, SignedBaselineError> {
    match raw {
        "ed25519" => Ok(SignatureAlgorithm::Ed25519),
        "ecdsa-p384-sha384" => Ok(SignatureAlgorithm::EcdsaP384Sha384),
        other => Err(SignedBaselineError::UnsupportedAlgorithm(other.to_owned())),
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            out.push(1);
            push_str(out, v);
        }
        None => out.push(0),
    }
}

/// Canonical byte sequence signed for a [`Baseline`] and envelope `signed_at`.
///
/// Authenticates every field of [`Baseline`] (including `filter`, `source_ref`,
/// `created_by`, `created_at`, `description`, `os`, `os_build`, `tags`) plus
/// `signed_at` using length-prefixed framing so no metadata can be modified
/// after signing.
fn signing_payload(b: &Baseline, signed_at: Timestamp) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(SIGNED_PAYLOAD_PREFIX);
    out.extend_from_slice(&signed_at.unix_micros().to_be_bytes());
    out.extend_from_slice(b.digest.as_bytes());
    out.extend_from_slice(b.id.as_bytes());
    push_str(&mut out, &b.name);
    out.extend_from_slice(&b.version.to_be_bytes());
    push_opt_str(&mut out, b.description.as_deref());
    push_str(&mut out, b.source.as_str());
    push_str(&mut out, &b.source_ref);
    push_opt_str(&mut out, b.os.as_deref());
    push_opt_str(&mut out, b.os_build.as_deref());
    push_opt_str(&mut out, b.arch.as_deref());
    let tag_count = u32::try_from(b.tags.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&tag_count.to_be_bytes());
    for tag in &b.tags {
        push_str(&mut out, tag);
    }
    out.extend_from_slice(&b.created_at.unix_micros().to_be_bytes());
    push_str(&mut out, &b.created_by);
    out.push(b.confidence);
    out.push(u8::from(b.partial));
    out.push(u8::from(b.filter.exclude_user_profiles));
    out.push(u8::from(b.filter.exclude_temp));
    out.push(u8::from(b.filter.exclude_data));
    let kind_count = u32::try_from(b.filter.kinds.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&kind_count.to_be_bytes());
    for kind in &b.filter.kinds {
        push_str(&mut out, file_kind_label(*kind));
    }
    let prefix_count = u32::try_from(b.filter.path_prefixes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&prefix_count.to_be_bytes());
    for prefix in &b.filter.path_prefixes {
        push_str(&mut out, prefix);
    }
    out
}

const fn file_kind_label(kind: crate::apps::evidence::FileKind) -> &'static str {
    use crate::apps::evidence::FileKind;
    match kind {
        FileKind::Exe => "exe",
        FileKind::Dll => "dll",
        FileKind::Driver => "driver",
        FileKind::Script => "script",
        FileKind::Installer => "installer",
        FileKind::Package => "package",
        FileKind::Other => "other",
    }
}

/// Signs `baseline` with the P-384 content key `kid`, returning a [`SignedBaseline`]
/// envelope (#481).
///
/// # Errors
///
/// [`SignedBaselineError::DigestMismatch`] if `baseline.digest` does not match
/// its entries, or [`SignedBaselineError::Signing`] if signing fails.
pub fn sign_baseline(
    baseline: Baseline,
    signer: &dyn Signer,
    kid: &Kid,
    signed_at: Timestamp,
) -> Result<SignedBaseline, SignedBaselineError> {
    if digest(&baseline.entries) != baseline.digest {
        return Err(SignedBaselineError::DigestMismatch);
    }
    let payload = signing_payload(&baseline, signed_at);
    let sig = signer
        .sign(kid, Domain::Baseline, &payload)
        .map_err(|e| SignedBaselineError::Signing(e.to_string()))?;
    let signature = Base64::new(sig.bytes().to_vec())
        .map_err(|e| SignedBaselineError::Signing(e.to_string()))?;
    Ok(SignedBaseline {
        schema_version: SIGNED_BASELINE_SCHEMA.to_owned(),
        kid: sig.kid().to_string(),
        algorithm: alg_label(sig.algorithm()).to_owned(),
        signature,
        signed_at,
        baseline,
    })
}

/// Serialises a [`SignedBaseline`] to pretty JSON.
///
/// # Errors
///
/// [`SignedBaselineError::Json`] if serialisation fails.
pub fn export_signed_json(signed: &SignedBaseline) -> Result<String, SignedBaselineError> {
    serde_json::to_string_pretty(signed).map_err(|e| SignedBaselineError::Json(e.to_string()))
}

/// Verifies `signed` against `trusted_keys` (keyed by [`Kid`]) and recomputes
/// its entry digest, returning the verified [`Baseline`] (#481). V1 reads use
/// the legacy policy domain. V2 reads use the baseline content domain. The
/// returned source describes the sender; persistent imports record local import
/// provenance before using the entries for proposals.
///
/// # Errors
///
/// Returns [`SignedBaselineError`] if the schema is unknown, the key is not
/// trusted, the signature is invalid, or the entries were tampered with.
pub fn verify_signed_baseline(
    signed: &SignedBaseline,
    trusted_keys: &BTreeMap<Kid, PublicKey>,
) -> Result<Baseline, SignedBaselineError> {
    verify(signed, trusted_keys)?;
    Ok(signed.baseline.clone())
}

pub(super) fn verify(
    signed: &SignedBaseline,
    trusted_keys: &BTreeMap<Kid, PublicKey>,
) -> Result<(), SignedBaselineError> {
    let domain = match signed.schema_version.as_str() {
        SIGNED_BASELINE_SCHEMA => Domain::Baseline,
        LEGACY_SCHEMA => Domain::Policy,
        other => return Err(SignedBaselineError::UnsupportedSchema(other.to_owned())),
    };
    if digest(&signed.baseline.entries) != signed.baseline.digest {
        return Err(SignedBaselineError::DigestMismatch);
    }
    let kid: Kid = signed
        .kid
        .parse()
        .map_err(|_| SignedBaselineError::InvalidKid(signed.kid.clone()))?;
    let alg = parse_alg_label(&signed.algorithm)?;
    let key = trusted_keys
        .get(&kid)
        .ok_or(SignedBaselineError::UnknownKey(kid))?;
    if (domain == Domain::Baseline && alg != SignatureAlgorithm::EcdsaP384Sha384)
        || key.key_type() != alg.key_algorithm().key_type()
    {
        return Err(SignedBaselineError::AlgorithmMismatch);
    }
    let payload = signing_payload(&signed.baseline, signed.signed_at);
    if !key.verify(alg, domain, &payload, signed.signature.as_bytes()) {
        return Err(SignedBaselineError::InvalidSignature);
    }
    Ok(())
}

/// Parses and verifies a signed baseline JSON export against `trusted_keys`.
///
/// # Errors
///
/// Returns [`SignedBaselineError`] on JSON parse failure or verification failure.
pub fn import_signed_json(
    json_str: &str,
    trusted_keys: &BTreeMap<Kid, PublicKey>,
) -> Result<Baseline, SignedBaselineError> {
    let env: SignedBaseline =
        serde_json::from_str(json_str).map_err(|e| SignedBaselineError::Json(e.to_string()))?;
    verify(&env, trusted_keys)?;
    Ok(env.baseline)
}

/// Why compiling a baseline into `TrustSource` allow rules failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustSourceError {
    /// Unsigned offline scans cannot be compiled directly as a `TrustSource`.
    UntrustedSource(BaselineSource),
    /// The device has not supplied a complete inventory.
    PartialInventory,
    /// The baseline contained no executable entries eligible for allow rules.
    NoEligibleEntries,
    /// Generated rules failed `palisade-policy` validation.
    InvalidRules(Vec<String>),
}

impl fmt::Display for TrustSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedSource(src) => write!(
                f,
                "baseline source `{}` cannot be compiled as a TrustSource",
                src.as_str()
            ),
            Self::PartialInventory => {
                f.write_str("a partial inventory requires recommendation review")
            }
            Self::NoEligibleEntries => {
                f.write_str("baseline has no executable entries eligible for TrustSource rules")
            }
            Self::InvalidRules(errs) => {
                write!(f, "compiled TrustSource rules invalid: {}", errs.join("; "))
            }
        }
    }
}

impl std::error::Error for TrustSourceError {}

/// Output of compiling a baseline in [`BaselineUsageMode::TrustSource`] (#481).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TrustSourceCompilation {
    /// Validated `palisade-policy` allow rules (publisher+product rules first,
    /// then SHA-256 hash remainder rules).
    pub rules: Vec<Rule>,
    /// Number of publisher+product rules generated.
    pub signer_rule_count: usize,
    /// Number of SHA-256 hash remainder rules generated.
    pub hash_rule_count: usize,
    /// Total distinct hashes in the remainder.
    pub hash_remainder_count: usize,
    /// Entries skipped (non-executable or masquerading).
    pub skipped_entries: usize,
    /// `true` when `hash_remainder_count > LARGE_HASH_WARNING_THRESHOLD` (`10_000`).
    pub large_hash_warning: bool,
    /// Explicit human-readable bloat warning when `large_hash_warning` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bloat_warning: Option<String>,
}

impl TrustSourceCompilation {
    /// Total number of compiled allow rules (`signer_rule_count + hash_rule_count`).
    #[must_use]
    pub fn total_rule_count(&self) -> usize {
        self.rules.len()
    }
}

/// Compiles an agent-collected baseline into validated `palisade-policy` allow
/// rules (#481):
///
/// - Signed non-driver entries with both `signer` and `product` compile into
///   deduplicated publisher+product rules (grouped by object types).
/// - Remaining eligible entries (unsigned files, signed files missing a
///   product name, and drivers) compile into chunked SHA-256 hash rules.
/// - Masquerading (`masquerade > 0`) and non-executable entries are skipped.
///
/// # Errors
///
/// Refuses [`BaselineSource::OfflineScan`], partial inventories, empty eligible sets, or
/// rules failing `palisade-policy` validation.
pub fn compile_trust_source(
    baseline: &Baseline,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<TrustSourceCompilation, TrustSourceError> {
    if !baseline.source.agent_collected() {
        return Err(TrustSourceError::UntrustedSource(baseline.source));
    }
    if baseline.partial {
        return Err(TrustSourceError::PartialInventory);
    }

    // Group signed non-driver entries by `(signer, product)` -> set of ObjectTypes.
    let mut signer_groups: BTreeMap<(String, String), BTreeSet<ObjectType>> = BTreeMap::new();
    // Group hash-remainder entries by ObjectType -> sorted SHA-256 strings.
    let mut hash_groups: BTreeMap<ObjectType, BTreeSet<String>> = BTreeMap::new();
    let mut skipped_entries = 0usize;

    for entry in &baseline.entries {
        if entry.masquerade > 0 {
            skipped_entries = skipped_entries.saturating_add(1);
            continue;
        }
        let Some(obj_type) = entry_object_type(entry) else {
            skipped_entries = skipped_entries.saturating_add(1);
            continue;
        };
        // Match against the PE version-resource `ProductName` that the live
        // evaluator checks via `Field::MetaProductName`. When `signer_product`
        // differed from `product_name` (stored in `version_product`), use the
        // version-resource value; when the file has no version-resource
        // `ProductName` (`version_product == Some("")`), fall back to SHA-256
        // so the file is never blocked.
        let eval_product = match entry.version_product.as_deref() {
            Some(vp) => (!vp.trim().is_empty()).then_some(vp),
            None => entry.product.as_deref().filter(|p| !p.trim().is_empty()),
        };
        if entry.kind != FileKind::Driver
            && let (Some(signer), Some(product)) = (&entry.signer, eval_product)
            && !signer.trim().is_empty()
        {
            signer_groups
                .entry((signer.clone(), product.to_owned()))
                .or_default()
                .insert(obj_type);
        } else {
            hash_groups
                .entry(obj_type)
                .or_default()
                .insert(entry.sha256.to_string());
        }
    }

    if signer_groups.is_empty() && hash_groups.is_empty() {
        return Err(TrustSourceError::NoEligibleEntries);
    }

    let mut rules = Vec::new();
    let mut signer_rule_count = 0usize;
    for ((signer, product), types) in signer_groups {
        let name = clamp_rule_name(&format!(
            "Baseline {} — {signer} / {product}",
            baseline.name
        ));
        let tree = draft::publisher_tree(&signer, &product, None);
        rules.push(make_baseline_rule(
            new_id(),
            name,
            types.into_iter().collect(),
            tree,
        ));
        signer_rule_count = signer_rule_count.saturating_add(1);
    }

    let mut hash_rule_count = 0usize;
    let mut distinct_hashes: BTreeSet<String> = BTreeSet::new();
    for (obj_type, hashes) in hash_groups {
        for h in &hashes {
            distinct_hashes.insert(h.clone());
        }
        let hash_vec: Vec<String> = hashes.into_iter().collect();
        for (idx, tree) in draft::equals_chunks(Field::HashSha256, &hash_vec)
            .into_iter()
            .enumerate()
        {
            let name = clamp_rule_name(&format!(
                "Baseline {} — hash remainder ({obj_type:?} #{})",
                baseline.name,
                idx + 1
            ));
            rules.push(make_baseline_rule(new_id(), name, vec![obj_type], tree));
            hash_rule_count = hash_rule_count.saturating_add(1);
        }
    }

    draft::validate(&rules).map_err(TrustSourceError::InvalidRules)?;
    // Defense in depth (#481): compiled TrustSource rules must never violate
    // blocking #75 guardrails (for example weak hashes, bare publishers, or
    // unsafe path rules).
    let default_guard = crate::recommend::guard::Settings::default();
    let blocked_guardrails: Vec<String> = rules
        .iter()
        .flat_map(|r| crate::recommend::guard::check_rule(r, &default_guard))
        .filter(|g| g.severity == crate::recommend::guard::Severity::Block)
        .map(|g| format!("{}: {}", g.id.code(), g.message))
        .collect();
    if !blocked_guardrails.is_empty() {
        return Err(TrustSourceError::InvalidRules(blocked_guardrails));
    }
    let hash_remainder_count = distinct_hashes.len();
    let large_hash_warning = hash_remainder_count > LARGE_HASH_WARNING_THRESHOLD;
    let bloat_warning = large_hash_warning.then(|| {
        format!(
            "TrustSource compilation emitted {hash_remainder_count} hash remainder entries \
             ({hash_rule_count} hash rules), exceeding the {LARGE_HASH_WARNING_THRESHOLD} \
             hash threshold; sign internal binaries or use ReferenceOnly mode to avoid policy bloat"
        )
    });
    Ok(TrustSourceCompilation {
        rules,
        signer_rule_count,
        hash_rule_count,
        hash_remainder_count,
        skipped_entries,
        large_hash_warning,
        bloat_warning,
    })
}

pub(super) fn entry_object_type(entry: &Entry) -> Option<ObjectType> {
    let facts = FileFacts {
        sha256: Some(entry.sha256),
        kind: Some(entry.kind),
        script_kind: entry.script_kind.clone(),
        ..FileFacts::default()
    };
    draft::object_type(&facts)
}

fn clamp_rule_name(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(palisade_policy::model::limits::MAX_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn make_baseline_rule(
    id: Uuid7,
    name: String,
    object_types: Vec<ObjectType>,
    match_: Match,
) -> Rule {
    Rule {
        id: RuleId(id),
        display_id: None,
        name,
        description: None,
        enabled: true,
        activates_at: None,
        expires_at: None,
        on_expire: OnExpire::default(),
        object_types,
        match_,
        catch_all: false,
        attribute: false,
        action: Action::Allow {},
        effects: Effects::default(),
        order: None,
        priority: None,
        enforcement_override: EnforcementOverride::default(),
        scope: None,
        metadata: RuleMetadata::from(Metadata {
            source: Some(RuleSource::Recommendation),
            tags: vec!["baseline".to_owned(), "trust_source".to_owned()],
            ..Metadata::default()
        }),
    }
}

#[cfg(test)]
mod tests {
    use palisade_policy::evaluate::Evaluator;
    use palisade_proto::events::{HostId, Sha256Hex};
    use palisade_proto::pki::{KeyPurpose, SoftwareSigner};

    use super::*;
    use crate::baseline::{Capture, Filter, Inventory, InventoryFile, Meta, capture};

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[15] = n;
        b[6] = 0x70;
        b[8] = 0x80;
        Uuid7::from_bytes(b).unwrap()
    }

    fn sha(ch: char) -> Sha256Hex {
        std::iter::repeat_n(ch, 64)
            .collect::<String>()
            .parse()
            .unwrap()
    }

    fn ts() -> Timestamp {
        Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap()
    }

    fn sample_baseline() -> Baseline {
        let files = vec![
            // Signed OS executable.
            InventoryFile {
                sha256: sha('a'),
                authenticode_sha256: None,
                path: Some(r"C:\Windows\System32\cmd.exe".to_owned()),
                facts: FileFacts {
                    sha256: Some(sha('a')),
                    kind: Some(FileKind::Exe),
                    publisher: Some("OS Vendor Corp".to_owned()),
                    product_name: Some("Core Operating System".to_owned()),
                    file_version: Some("10.0.22621.1".to_owned()),
                    ..FileFacts::default()
                },
                size: Some(4096),
                fixed_volume: Some(true),
                user_writable: Some(false),
                executed: true,
                blocked: false,
            },
            // Signed OS DLL (same publisher+product -> merged into signer rule).
            InventoryFile {
                sha256: sha('b'),
                authenticode_sha256: None,
                path: Some(r"C:\Windows\System32\kernel32.dll".to_owned()),
                facts: FileFacts {
                    sha256: Some(sha('b')),
                    kind: Some(FileKind::Dll),
                    publisher: Some("OS Vendor Corp".to_owned()),
                    product_name: Some("Core Operating System".to_owned()),
                    file_version: Some("10.0.22621.1".to_owned()),
                    ..FileFacts::default()
                },
                size: Some(8192),
                fixed_volume: Some(true),
                user_writable: Some(false),
                executed: true,
                blocked: false,
            },
            // Signed driver -> must compile to hash remainder, never publisher-only.
            InventoryFile {
                sha256: sha('c'),
                authenticode_sha256: None,
                path: Some(r"C:\Windows\System32\drivers\disk.sys".to_owned()),
                facts: FileFacts {
                    sha256: Some(sha('c')),
                    kind: Some(FileKind::Driver),
                    publisher: Some("OS Vendor Corp".to_owned()),
                    product_name: Some("Core Operating System".to_owned()),
                    ..FileFacts::default()
                },
                size: Some(16384),
                fixed_volume: Some(true),
                user_writable: Some(false),
                executed: true,
                blocked: false,
            },
            // Unsigned local helper -> hash remainder.
            InventoryFile {
                sha256: sha('d'),
                authenticode_sha256: None,
                path: Some(r"C:\Program Files\Acme\helper.exe".to_owned()),
                facts: FileFacts {
                    sha256: Some(sha('d')),
                    kind: Some(FileKind::Exe),
                    ..FileFacts::default()
                },
                size: Some(2048),
                fixed_volume: Some(true),
                user_writable: Some(false),
                executed: false,
                blocked: false,
            },
        ];
        let inv = Inventory {
            device: HostId(uuid(1)),
            name: Some("ref-win11".to_owned()),
            group: None,
            arch: Some("x64".to_owned()),
            files,
            partial: false,
        };
        let meta = Meta {
            name: "Stock OS 24H2".to_owned(),
            description: Some("Clean reference image".to_owned()),
            os: Some("Windows 11".to_owned()),
            os_build: Some("26100".to_owned()),
            arch: Some("x86_64".to_owned()),
            tags: vec!["golden".to_owned()],
        };
        let filter = Filter::default();
        capture(
            &Capture {
                id: uuid(2),
                version: 1,
                meta: &meta,
                source: BaselineSource::TemplateImage,
                source_ref: uuid(1).to_string(),
                at: ts(),
                by: "admin",
                filter: &filter,
            },
            &inv,
        )
        .unwrap()
    }

    #[test]
    fn signed_baseline_round_trip_and_tamper_rejection() {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::ContentSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let pub_key = signer.public_key(&kid).unwrap();
        let mut trusted = BTreeMap::new();
        trusted.insert(kid, pub_key);

        let baseline = sample_baseline();
        let signed = sign_baseline(baseline.clone(), &signer, &kid, ts()).unwrap();
        let json = export_signed_json(&signed).unwrap();
        let verified = import_signed_json(&json, &trusted).unwrap();
        assert_eq!(verified.digest, baseline.digest);

        // Tampering with an entry is rejected by digest mismatch.
        let mut tampered = signed.clone();
        tampered.baseline.entries[0].product = Some("Evil".to_owned());
        assert_eq!(
            verify_signed_baseline(&tampered, &trusted),
            Err(SignedBaselineError::DigestMismatch)
        );

        // Tampering with any metadata field or signed_at is rejected by signature check.
        let mut cases: Vec<(&str, SignedBaseline)> = Vec::new();
        let mut c = signed.clone();
        c.baseline.name = "Renamed".to_owned();
        cases.push(("name", c));
        let mut c = signed.clone();
        c.baseline.source_ref = "other-device".to_owned();
        cases.push(("source_ref", c));
        let mut c = signed.clone();
        c.baseline.created_by = "attacker".to_owned();
        cases.push(("created_by", c));
        let mut c = signed.clone();
        c.baseline.filter.exclude_user_profiles = false;
        cases.push(("filter", c));
        let mut c = signed.clone();
        c.baseline.description = Some("tampered".to_owned());
        cases.push(("description", c));
        let mut c = signed.clone();
        c.baseline.os = Some("Other OS".to_owned());
        cases.push(("os", c));
        let mut c = signed.clone();
        c.baseline.os_build = Some("99999".to_owned());
        cases.push(("os_build", c));
        let mut c = signed.clone();
        c.baseline.tags.push("injected".to_owned());
        cases.push(("tags", c));
        let mut c = signed.clone();
        c.baseline.created_at = Timestamp::parse_utc("2026-12-01T00:00:00Z").unwrap();
        cases.push(("created_at", c));
        let mut c = signed.clone();
        c.signed_at = Timestamp::parse_utc("2026-12-01T00:00:00Z").unwrap();
        cases.push(("signed_at", c));

        for (field, case) in cases {
            assert_eq!(
                verify_signed_baseline(&case, &trusted),
                Err(SignedBaselineError::InvalidSignature),
                "tampering with `{field}` must fail signature verification"
            );
        }

        // Untrusted key is rejected.
        assert_eq!(
            verify_signed_baseline(&signed, &BTreeMap::new()),
            Err(SignedBaselineError::UnknownKey(kid))
        );
    }

    #[test]
    fn policy_keys_cannot_sign_for_content_export() {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        assert!(matches!(
            sign_baseline(sample_baseline(), &signer, &kid, ts()),
            Err(SignedBaselineError::Signing(_))
        ));
    }

    #[test]
    fn trust_source_handles_signer_product_and_missing_version_product_mismatch() {
        let mut inv = Inventory {
            device: HostId(uuid(1)),
            name: Some("golden-mismatch".to_owned()),
            group: None,
            arch: Some("x64".to_owned()),
            files: vec![
                // Signed file whose Authenticode signer_product differs from PE version ProductName.
                InventoryFile {
                    sha256: Sha256Hex::from_bytes([0xA1; 32]),
                    authenticode_sha256: None,
                    path: Some(r"C:\Program Files\Vendor\mismatch.exe".to_owned()),
                    facts: FileFacts {
                        kind: Some(FileKind::Exe),
                        publisher: Some("Vendor Corp".to_owned()),
                        signer_product: Some("Signer Suite Name".to_owned()),
                        product_name: Some("Version Resource Name".to_owned()),
                        ..FileFacts::default()
                    },
                    size: Some(4096),
                    fixed_volume: Some(true),
                    user_writable: Some(false),
                    executed: true,
                    blocked: false,
                },
                // Signed file with signer_product only (no PE version ProductName).
                InventoryFile {
                    sha256: Sha256Hex::from_bytes([0xA2; 32]),
                    authenticode_sha256: None,
                    path: Some(r"C:\Program Files\Vendor\no-ver-prod.exe".to_owned()),
                    facts: FileFacts {
                        kind: Some(FileKind::Exe),
                        publisher: Some("Vendor Corp".to_owned()),
                        signer_product: Some("Signer Only Product".to_owned()),
                        product_name: None,
                        ..FileFacts::default()
                    },
                    size: Some(4096),
                    fixed_volume: Some(true),
                    user_writable: Some(false),
                    executed: true,
                    blocked: false,
                },
            ],
            partial: false,
        };
        let meta = Meta {
            name: "Mismatch Test".to_owned(),
            ..Meta::default()
        };
        let filter = Filter::default();
        let baseline = capture(
            &Capture {
                id: uuid(5),
                version: 1,
                meta: &meta,
                source: BaselineSource::TemplateImage,
                source_ref: uuid(1).to_string(),
                at: ts(),
                by: "admin",
                filter: &filter,
            },
            &inv,
        )
        .unwrap();
        let mut seq = 30u8;
        let compiled = compile_trust_source(&baseline, &mut || {
            seq += 1;
            uuid(seq)
        })
        .unwrap();
        let validated = draft::validate(&compiled.rules).unwrap();
        let evaluator = Evaluator::new(&validated).unwrap();

        // Live evaluator populates MetaProductName ONLY from facts.product_name (never signer_product).
        for file in inv.files.drain(..) {
            let live_facts = FileFacts {
                sha256: Some(file.sha256),
                kind: file.facts.kind,
                publisher: file.facts.publisher.clone(),
                product_name: file.facts.product_name.clone(),
                ..FileFacts::default()
            };
            assert!(
                draft::allows(&evaluator, &live_facts, file.path.as_deref()),
                "file {} was blocked under live MetaProductName evaluation",
                file.sha256
            );
        }
    }

    #[test]
    fn arch_validation_normalises_aliases_and_rejects_mismatches() {
        assert!(validate_arch_assignment(Some("x86_64"), Some("amd64")).is_ok());
        assert!(validate_arch_assignment(Some("x64"), Some("X86_64")).is_ok());
        assert!(validate_arch_assignment(Some("aarch64"), Some("arm64")).is_ok());
        assert!(validate_arch_assignment(None, Some("arm64")).is_ok());
        let err = validate_arch_assignment(Some("x86_64"), Some("arm64")).unwrap_err();
        assert_eq!(err.baseline_arch, "x64");
        assert_eq!(err.target_arch, "arm64");
    }

    #[test]
    fn trust_source_compilation_produces_zero_would_blocks_for_baseline_files() {
        let baseline = sample_baseline();
        let mut seq = 10u8;
        let compiled = compile_trust_source(&baseline, &mut || {
            seq += 1;
            uuid(seq)
        })
        .unwrap();
        // 1 signer rule (OS Vendor Corp / Core OS covering Exe + Dll) + 2 hash remainder rules (Driver + unsigned Exe).
        assert_eq!(compiled.signer_rule_count, 1);
        assert_eq!(compiled.hash_rule_count, 2);
        assert_eq!(compiled.hash_remainder_count, 2);
        assert!(!compiled.large_hash_warning);

        // Simulation acceptance (#481): every file in the stock OS baseline is
        // allowed (zero would-blocks) under the compiled TrustSource policy.
        let validated = draft::validate(&compiled.rules).unwrap();
        let evaluator = Evaluator::new(&validated).unwrap();
        for entry in &baseline.entries {
            let facts = FileFacts {
                sha256: Some(entry.sha256),
                kind: Some(entry.kind),
                script_kind: entry.script_kind.clone(),
                publisher: entry.signer.clone(),
                product_name: entry.product.clone(),
                file_version: entry.version.clone(),
                ..FileFacts::default()
            };
            assert!(
                draft::allows(&evaluator, &facts, entry.path.as_deref()),
                "baseline entry {} was not allowed by TrustSource rules",
                entry.sha256
            );
        }

        // OfflineScan baselines cannot become TrustSource.
        let mut offline = baseline;
        offline.source = BaselineSource::OfflineScan;
        assert_eq!(
            compile_trust_source(&offline, &mut || uuid(99)),
            Err(TrustSourceError::UntrustedSource(
                BaselineSource::OfflineScan
            ))
        );
    }

    #[test]
    fn trust_source_emits_explicit_bloat_warning_above_ten_thousand_hashes() {
        let count = LARGE_HASH_WARNING_THRESHOLD + 1;
        let mut files = Vec::with_capacity(count);
        for i in 0..count {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mut f = InventoryFile::new(Sha256Hex::from_bytes(bytes));
            f.path = Some(format!(r"C:\Program Files\Unsigned\tool_{i:05}.exe"));
            f.facts.kind = Some(FileKind::Exe);
            files.push(f);
        }
        let inv = Inventory {
            device: HostId(uuid(1)),
            name: Some("unsigned-heavy".to_owned()),
            group: None,
            arch: Some("x64".to_owned()),
            files,
            partial: false,
        };
        let meta = Meta {
            name: "Unsigned Heavy".to_owned(),
            arch: Some("x64".to_owned()),
            ..Meta::default()
        };
        let filter = Filter::default();
        let baseline = capture(
            &Capture {
                id: uuid(8),
                version: 1,
                meta: &meta,
                source: BaselineSource::TemplateImage,
                source_ref: uuid(1).to_string(),
                at: ts(),
                by: "admin",
                filter: &filter,
            },
            &inv,
        )
        .unwrap();

        let mut seq = 1u64;
        let compiled = compile_trust_source(&baseline, &mut || {
            let mut b = [0u8; 16];
            b[8..16].copy_from_slice(&seq.to_be_bytes());
            b[6] = 0x70;
            b[8] = 0x80 | (b[8] & 0x3f);
            seq += 1;
            Uuid7::from_bytes(b).unwrap()
        })
        .unwrap();

        assert_eq!(compiled.signer_rule_count, 0);
        assert_eq!(compiled.hash_remainder_count, count);
        assert_eq!(
            compiled.total_rule_count(),
            compiled.signer_rule_count + compiled.hash_rule_count
        );
        assert!(compiled.large_hash_warning);
        let warning = compiled
            .bloat_warning
            .as_deref()
            .expect("explicit bloat warning must be set above 10,000 hashes");
        assert!(warning.contains("10001"), "{warning}");
        assert!(warning.contains("10000"), "{warning}");
    }
}
