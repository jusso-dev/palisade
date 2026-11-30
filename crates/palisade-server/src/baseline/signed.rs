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
pub const SIGNED_BASELINE_SCHEMA: &str = "palisade.signed-baseline.v1";

/// Domain-separation prefix embedded inside the signed baseline payload so a
/// baseline signature can never collide with a policy bundle.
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

/// Canonical byte sequence signed for a [`Baseline`].
fn signing_payload(b: &Baseline) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(SIGNED_PAYLOAD_PREFIX);
    out.extend_from_slice(b.digest.to_string().as_bytes());
    out.push(0);
    out.extend_from_slice(b.id.to_string().as_bytes());
    out.push(0);
    out.extend_from_slice(b.name.as_bytes());
    out.push(0);
    out.extend_from_slice(&b.version.to_be_bytes());
    out.push(0);
    out.extend_from_slice(b.source.as_str().as_bytes());
    out.push(0);
    out.extend_from_slice(b.arch.as_deref().unwrap_or("").as_bytes());
    out.push(0);
    out.push(b.confidence);
    out.push(u8::from(b.partial));
    out
}

/// Signs `baseline` with `kid` from `signer`, returning a [`SignedBaseline`]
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
    let payload = signing_payload(&baseline);
    let sig = signer
        .sign(kid, Domain::Policy, &payload)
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
/// its entry digest, returning the verified [`Baseline`] (#481).
///
/// # Errors
///
/// Returns [`SignedBaselineError`] if the schema is unknown, the key is not
/// trusted, the signature is invalid, or the entries were tampered with.
pub fn verify_signed_baseline(
    signed: &SignedBaseline,
    trusted_keys: &BTreeMap<Kid, PublicKey>,
) -> Result<Baseline, SignedBaselineError> {
    if signed.schema_version != SIGNED_BASELINE_SCHEMA {
        return Err(SignedBaselineError::UnsupportedSchema(
            signed.schema_version.clone(),
        ));
    }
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
    if key.key_type() != alg.key_algorithm().key_type() {
        return Err(SignedBaselineError::AlgorithmMismatch);
    }
    let payload = signing_payload(&signed.baseline);
    if !key.verify(alg, Domain::Policy, &payload, signed.signature.as_bytes()) {
        return Err(SignedBaselineError::InvalidSignature);
    }
    Ok(signed.baseline.clone())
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
    verify_signed_baseline(&env, trusted_keys)
}

/// Why compiling a baseline into `TrustSource` allow rules failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustSourceError {
    /// Unsigned offline scans cannot be compiled directly as a `TrustSource`.
    UntrustedSource(BaselineSource),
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
#[derive(Clone, Debug, PartialEq)]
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
/// Refuses [`BaselineSource::OfflineScan`] (unsigned), empty eligible sets, or
/// rules failing `palisade-policy` validation.
pub fn compile_trust_source(
    baseline: &Baseline,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<TrustSourceCompilation, TrustSourceError> {
    if !baseline.source.agent_collected() {
        return Err(TrustSourceError::UntrustedSource(baseline.source));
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
        if entry.kind != FileKind::Driver
            && let (Some(signer), Some(product)) = (&entry.signer, &entry.product)
            && !signer.trim().is_empty()
            && !product.trim().is_empty()
        {
            signer_groups
                .entry((signer.clone(), product.clone()))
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
    let hash_remainder_count = distinct_hashes.len();
    Ok(TrustSourceCompilation {
        rules,
        signer_rule_count,
        hash_rule_count,
        hash_remainder_count,
        skipped_entries,
        large_hash_warning: hash_remainder_count > LARGE_HASH_WARNING_THRESHOLD,
    })
}

fn entry_object_type(entry: &Entry) -> Option<ObjectType> {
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
            },
        ];
        let inv = Inventory {
            device: HostId(uuid(1)),
            name: Some("ref-win11".to_owned()),
            group: None,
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
            .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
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

        // Tampering with metadata (same entries/digest) is rejected by signature check.
        let mut meta_tampered = signed.clone();
        meta_tampered.baseline.name = "Renamed".to_owned();
        assert_eq!(
            verify_signed_baseline(&meta_tampered, &trusted),
            Err(SignedBaselineError::InvalidSignature)
        );

        // Untrusted key is rejected.
        assert_eq!(
            verify_signed_baseline(&signed, &BTreeMap::new()),
            Err(SignedBaselineError::UnknownKey(kid))
        );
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
}
