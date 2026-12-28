//! Trust source policy models, validators, and built-in updater catalogue (#114, #116–#119).
//!
//! Every trust source in this module is subject to the mandatory blocklist
//! precedence invariant (ADR 0004, #125): a mandatory blocklist deny ALWAYS
//! wins over every trust source (`TrustedInstaller`, `DistributionToolSource`,
//! `TrustedLocation`, `TrustedUrlSource`, `OwnerTrustPolicy`, `CreatedByRule`,
//! `TrustedParent`, `TrustedPrincipal`, and `UpdaterDefinition`).

#![forbid(unsafe_code)]

use palisade_core::path::{NormalizedPath, PathKind, normalize as normalize_win_path};
use palisade_core::upcase::fold as ntfs_fold;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::decision::{Decision, Outcome, ReasonCode, RuleRef};

pub mod installer;
pub mod lineage;
pub mod location;
pub mod owner;
pub mod updaters;

/// Maximum exception review window allowed by Essential Eight / ISM-1582 (365 days).
pub const MAX_REVIEW_WINDOW_SECS: i64 = 365 * 24 * 60 * 60;

/// Maximum comment length in UTF-8 bytes (#114).
pub const MAX_COMMENT_BYTES: usize = 256;

/// Maximum path length in UTF-8 bytes (#114).
pub const MAX_TRUST_PATH_BYTES: usize = 1024;

/// Severity of a trust policy validation finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValidationSeverity {
    /// Policy configuration is invalid and must be rejected.
    Error,
    /// Policy configuration is accepted in non-strict mode but carries security risk.
    Warning,
}

/// One diagnostic emitted while validating a trust source or updater entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrustValidationIssue {
    /// Error or warning severity.
    pub severity: ValidationSeverity,
    /// Stable machine-readable finding code.
    pub code: String,
    /// Field path inside the object that caused the finding.
    pub field: String,
    /// Human-readable explanation.
    pub message: String,
}

impl TrustValidationIssue {
    /// Creates a rejecting validation error.
    #[must_use]
    pub fn error(
        code: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: ValidationSeverity::Error,
            code: code.into(),
            field: field.into(),
            message: message.into(),
        }
    }

    /// Creates a non-fatal validation warning.
    #[must_use]
    pub fn warning(
        code: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: ValidationSeverity::Warning,
            code: code.into(),
            field: field.into(),
            message: message.into(),
        }
    }

    /// Returns whether this finding is a rejecting error.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self.severity, ValidationSeverity::Error)
    }
}

/// Returns whether a validation issue slice contains any rejecting errors.
#[must_use]
pub fn has_errors(issues: &[TrustValidationIssue]) -> bool {
    issues.iter().any(TrustValidationIssue::is_error)
}

/// Exception-register governance fields attached to a trust relaxation (#124, ISM-1582).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterMetadata {
    /// Accountable owner for this trust exception.
    pub owner: String,
    /// Business justification for the relaxation.
    pub justification: String,
    /// Next mandatory review timestamp in UTC Unix seconds (at most 365 days ahead).
    pub review_by_unix_secs: i64,
    /// Optional change-management ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
}

/// Validates exception-register metadata against `now_unix_secs` (ISM-1582 max 365 days).
pub fn validate_register_metadata(
    meta: &RegisterMetadata,
    now_unix_secs: i64,
    field_prefix: &str,
    issues: &mut Vec<TrustValidationIssue>,
) {
    if meta.owner.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "register_owner_missing",
            format!("{field_prefix}.owner"),
            "exception register owner must not be empty",
        ));
    }
    if meta.justification.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "register_justification_missing",
            format!("{field_prefix}.justification"),
            "exception register justification must not be empty",
        ));
    }
    if meta.review_by_unix_secs <= now_unix_secs {
        issues.push(TrustValidationIssue::error(
            "register_review_in_past",
            format!("{field_prefix}.review_by_unix_secs"),
            "next review date must be in the future",
        ));
    } else if meta.review_by_unix_secs.saturating_sub(now_unix_secs) > MAX_REVIEW_WINDOW_SECS {
        issues.push(TrustValidationIssue::error(
            "register_review_too_far",
            format!("{field_prefix}.review_by_unix_secs"),
            "next review date exceeds the ISM-1582 maximum of 365 days",
        ));
    }
}

/// Cryptographic signer/publisher anchor pinned by a trust source or updater component.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignerAnchor {
    /// Certificate subject / publisher common name.
    pub publisher: String,
    /// Optional PE version-info product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Optional lowercase 64-hex leaf certificate SHA-256 thumbprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_thumbprint_sha256: Option<String>,
    /// Optional minimum product/file version string (`major.minor.build.rev`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
}

/// Observed cryptographic signer and PE version-info facts for matching against [`SignerAnchor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObservedSigner<'a> {
    /// Verified certificate subject / publisher common name.
    pub publisher: Option<&'a str>,
    /// Verified leaf certificate SHA-256 thumbprint (64 hexadecimal characters).
    pub leaf_thumbprint_sha256: Option<&'a str>,
    /// PE version-info `ProductName`.
    pub product: Option<&'a str>,
    /// PE version-info `FileVersion` or `ProductVersion` (`major.minor.build.rev`).
    pub version: Option<&'a str>,
}

/// Observed process image, cryptographic signer, and PE version-info facts for matching
/// against [`ProcessIdentityAnchor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObservedProcess<'a> {
    /// Full executable image path on disk.
    pub image_path: &'a str,
    /// Lowercase or uppercase 64-hex SHA-256 content hash of the image, if known.
    pub sha256_hex: Option<&'a str>,
    /// Observed cryptographic signer and version-info facts.
    pub signer: ObservedSigner<'a>,
    /// PE version-info `OriginalFileName` (distinct from the mutable on-disk basename).
    pub original_filename: Option<&'a str>,
}

/// Parses a 1-to-4 component dotted numeric version (`major[.minor[.build[.rev]]]`) into
/// a canonical 4-part tuple for comparison.
#[must_use]
pub(crate) fn parse_dotted_version(raw: &str) -> Option<(u16, u16, u16, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = [0u16; 4];
    let mut count = 0usize;
    for seg in trimmed.split('.') {
        if count >= 4 || seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts[count] = seg.parse::<u16>().ok()?;
        count += 1;
    }
    (count >= 1).then_some((parts[0], parts[1], parts[2], parts[3]))
}

impl SignerAnchor {
    /// Returns whether this signer anchor has a non-empty publisher (≤ 256 bytes)
    /// and valid optional `leaf_thumbprint_sha256`, `product`, and `min_version`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let pub_ok = !self.publisher.trim().is_empty() && self.publisher.len() <= MAX_COMMENT_BYTES;
        let thumb_ok = self
            .leaf_thumbprint_sha256
            .as_deref()
            .is_none_or(is_valid_sha256_hex);
        let prod_ok = self
            .product
            .as_deref()
            .is_none_or(|p| !p.trim().is_empty() && p.len() <= MAX_COMMENT_BYTES);
        let ver_ok = self
            .min_version
            .as_deref()
            .is_none_or(|v| parse_dotted_version(v).is_some());
        pub_ok && thumb_ok && prod_ok && ver_ok
    }

    /// Evaluates whether `observed` satisfies EVERY populated constraint on this
    /// [`SignerAnchor`] (`publisher`, `leaf_thumbprint_sha256`, `product`, and `min_version`).
    ///
    /// Fails closed whenever any populated constraint is missing from `observed` or invalid.
    #[must_use]
    pub fn matches_observed(&self, observed: &ObservedSigner<'_>) -> bool {
        if !self.is_valid() {
            return false;
        }
        if !observed
            .publisher
            .is_some_and(|p| p.trim().eq_ignore_ascii_case(self.publisher.trim()))
        {
            return false;
        }
        if let Some(expected_thumb) = self.leaf_thumbprint_sha256.as_deref() {
            let Some(obs_thumb) = observed.leaf_thumbprint_sha256 else {
                return false;
            };
            if !is_valid_sha256_hex(obs_thumb) || !obs_thumb.eq_ignore_ascii_case(expected_thumb) {
                return false;
            }
        }
        if let Some(expected_product) = self.product.as_deref() {
            let Some(obs_product) = observed.product else {
                return false;
            };
            if !obs_product
                .trim()
                .eq_ignore_ascii_case(expected_product.trim())
            {
                return false;
            }
        }
        if let Some(min_ver_raw) = self.min_version.as_deref() {
            let Some(min_ver) = parse_dotted_version(min_ver_raw) else {
                return false;
            };
            let Some(obs_ver) = observed.version.and_then(parse_dotted_version) else {
                return false;
            };
            if obs_ver < min_ver {
                return false;
            }
        }
        true
    }

    /// Case-insensitive match against a verified publisher string when no additional
    /// anchor fields (`leaf_thumbprint_sha256`, `product`, `min_version`) are configured.
    ///
    /// Fails closed (`false`) if this anchor pins `leaf_thumbprint_sha256`, `product`,
    /// or `min_version`; callers with full signer facts should use [`Self::matches_observed`].
    #[must_use]
    pub fn matches_publisher(&self, observed_publisher: Option<&str>) -> bool {
        self.matches_observed(&ObservedSigner {
            publisher: observed_publisher,
            ..ObservedSigner::default()
        })
    }
}

/// Process identity selector used across trusted installers, parents, and created-by rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentityAnchor {
    /// Absolute Windows executable path (`\` separators; `*`/`?` only in folder components).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Verified Authenticode signer anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<SignerAnchor>,
    /// Lowercase 64-hex SHA-256 content hash of the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// PE `OriginalFileName` (valid only when paired with [`Self::signer`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
}

impl ProcessIdentityAnchor {
    /// Returns whether at least one identity field is populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.path.is_none()
            && self.signer.is_none()
            && self.sha256.is_none()
            && self.original_filename.is_none()
    }

    /// Returns whether the identity is cryptographically anchored by a signer or SHA-256 hash.
    #[must_use]
    pub fn has_strong_anchor(&self) -> bool {
        self.signer.as_ref().is_some_and(SignerAnchor::is_valid)
            || self.sha256.as_deref().is_some_and(is_valid_sha256_hex)
    }

    /// Extracts the lowercase executable filename from `path` or `original_filename`, if any.
    #[must_use]
    pub fn executable_basename(&self) -> Option<String> {
        if let Some(orig) = self.original_filename.as_deref() {
            let trimmed = orig.trim();
            if !trimmed.is_empty() {
                let norm = normalize_win_path(trimmed);
                return Some(basename(norm.without_stream()).to_ascii_lowercase());
            }
        }
        self.path.as_deref().map(|p| {
            let norm = normalize_win_path(p);
            basename(norm.without_stream()).to_ascii_lowercase()
        })
    }

    /// Returns all distinct non-empty lowercase executable basenames referenced by BOTH
    /// [`Self::path`] and [`Self::original_filename`], with NTFS default/named streams
    /// stripped so security deny-lists (`NEVER_DESIGNATE_PROCESSES`, script hosts,
    /// `svchost.exe`) cannot be bypassed by pairing a forbidden `path` with a benign
    /// `original_filename` or vice versa.
    #[must_use]
    pub fn candidate_basenames(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(p) = self.path.as_deref() {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                let norm = normalize_win_path(trimmed);
                let b = basename(norm.without_stream()).trim().to_ascii_lowercase();
                if !b.is_empty() {
                    out.push(b);
                }
            }
        }
        if let Some(orig) = self.original_filename.as_deref() {
            let trimmed = orig.trim();
            if !trimmed.is_empty() {
                let norm = normalize_win_path(trimmed);
                let b = basename(norm.without_stream()).trim().to_ascii_lowercase();
                if !b.is_empty() && !out.contains(&b) {
                    out.push(b);
                }
            }
        }
        out
    }

    /// Evaluates whether an [`ObservedProcess`] satisfies every configured constraint on
    /// this identity anchor, including all populated [`SignerAnchor`] pins and the PE
    /// `OriginalFileName` (never compared against the mutable on-disk filename).
    #[must_use]
    pub fn matches_process(&self, observed: &ObservedProcess<'_>) -> bool {
        if self.is_empty() {
            return false;
        }
        if let Some(expected_hash) = self.sha256.as_deref() {
            if !is_valid_sha256_hex(expected_hash) {
                return false;
            }
            let Some(obs) = observed.sha256_hex else {
                return false;
            };
            if !obs.eq_ignore_ascii_case(expected_hash) {
                return false;
            }
        }
        if let Some(signer) = &self.signer
            && !signer.matches_observed(&observed.signer)
        {
            return false;
        }
        if let Some(pattern) = self.path.as_deref()
            && !wildcard_path_matches(pattern, observed.image_path)
        {
            return false;
        }
        if let Some(orig) = self.original_filename.as_deref() {
            let expected = orig.trim();
            if expected.is_empty() || expected.contains(['\\', '/', ':']) {
                return false;
            }
            let Some(obs_orig) = observed.original_filename else {
                return false;
            };
            let obs_trimmed = obs_orig.trim();
            if obs_trimmed.is_empty()
                || obs_trimmed.contains(['\\', '/', ':'])
                || !obs_trimmed.eq_ignore_ascii_case(expected)
            {
                return false;
            }
        }
        true
    }

    /// Evaluates whether an observed process `(image_path, sha256_hex, signer)` satisfies
    /// every configured constraint on this identity anchor.
    ///
    /// Fails closed whenever this anchor configures `original_filename` or extra
    /// [`SignerAnchor`] fields (`leaf_thumbprint_sha256`, `product`, `min_version`);
    /// pass full process facts via [`Self::matches_process`].
    #[must_use]
    pub fn matches_observed(
        &self,
        image_path: &str,
        sha256_hex: Option<&str>,
        signer_publisher: Option<&str>,
    ) -> bool {
        self.matches_process(&ObservedProcess {
            image_path,
            sha256_hex,
            signer: ObservedSigner {
                publisher: signer_publisher,
                ..ObservedSigner::default()
            },
            original_filename: None,
        })
    }
}

/// Kind of trust source that would grant execution or install trust (#114–#119).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TrustMechanism {
    /// Direct trusted installer (#114).
    TrustedInstallerDirect,
    /// Chained trusted installer (#114).
    TrustedInstallerChained,
    /// Software distribution tool (#116).
    DistributionTool,
    /// Trusted local directory or UNC/DFS share (#116).
    TrustedLocation,
    /// Trusted HTTPS download URL (#116).
    TrustedUrl,
    /// NTFS owner SID trust (#117).
    OwnerTrust,
    /// Created-by-process provenance rule (#118).
    CreatedBy,
    /// Trusted parent or grandparent process (#118).
    TrustedParent,
    /// Trusted user or group principal (#118).
    TrustedPrincipal,
    /// Built-in or custom updater catalogue entry (#119).
    UpdaterCatalogue,
}

/// Candidate trust grant produced by one of the trust mechanisms in this module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustCandidate {
    /// Which trust mechanism matched.
    pub mechanism: TrustMechanism,
    /// Identifier of the matching rule, designation, location, or catalogue entry.
    pub source_id: String,
}

/// Stage-0 mandatory blocklist verdict screened BEFORE any trust source (#125, ADR 0004).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlocklistScreen {
    /// No mandatory blocklist rule matched; trust mechanisms may be considered.
    Clear,
    /// A mandatory blocklist rule matched; NO trust source may override it.
    Blocked {
        /// The mandatory rule or pack entry that denied the object.
        rule_id: String,
        /// Optional structured policy engine rule reference.
        rule_ref: Option<RuleRef>,
    },
}

impl BlocklistScreen {
    /// Extracts the stage-0 blocklist screening result from a policy engine [`Decision`].
    #[must_use]
    pub fn from_decision(decision: &Decision) -> Self {
        if decision.reason_code() == ReasonCode::MandatoryDeny
            || (decision.would_have_been() == Outcome::Blocked
                && decision.reason_code() == ReasonCode::MandatoryDeny)
        {
            let rule_ref = decision.matched_rule().copied();
            let rule_id = rule_ref
                .map(|r| r.rule_id.to_string())
                .unwrap_or_else(|| "mandatory_blocklist".to_owned());
            Self::Blocked { rule_id, rule_ref }
        } else {
            Self::Clear
        }
    }
}

/// Final outcome after combining stage-0 mandatory blocklist screening with a trust candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustResolution {
    /// Denied by a mandatory blocklist; any matching trust sources are recorded as suppressed.
    DeniedByBlocklist {
        /// Mandatory blocklist rule or entry identifier.
        blocked_by: String,
        /// Trust candidates that matched but were suppressed by the blocklist invariant (#125).
        suppressed_trust_sources: Vec<TrustCandidate>,
    },
    /// Allowed by the given trust candidate after passing stage-0 blocklist screening.
    AllowedByTrust(TrustCandidate),
    /// Neither a mandatory blocklist nor any trust source matched (default deny applies).
    Untrusted,
}

/// Enforces ADR 0004 / #125: a mandatory blocklist deny ALWAYS overrides every trust source.
#[must_use]
pub fn resolve_trust_after_blocklist(
    screen: &BlocklistScreen,
    trust_candidates: Vec<TrustCandidate>,
) -> TrustResolution {
    match screen {
        BlocklistScreen::Blocked { rule_id, .. } => TrustResolution::DeniedByBlocklist {
            blocked_by: rule_id.clone(),
            suppressed_trust_sources: trust_candidates,
        },
        BlocklistScreen::Clear => match trust_candidates.into_iter().next() {
            Some(candidate) => TrustResolution::AllowedByTrust(candidate),
            None => TrustResolution::Untrusted,
        },
    }
}

/// Returns whether `s` is a valid 64-character hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Extracts the final component after `\` or `/`.
#[must_use]
pub fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Returns whether `raw` contains a `..` parent-directory traversal component (even if
/// suffixed with an NTFS stream selector such as `..::$INDEX_ALLOCATION`).
#[must_use]
pub(crate) fn has_parent_dir_segment(raw: &str) -> bool {
    raw.split(['\\', '/']).any(|seg| {
        let base = seg.split(':').next().unwrap_or(seg);
        base == ".."
    })
}

/// Returns whether a normalized path carries a named NTFS Alternate Data Stream (either on
/// the final component or on an intermediate component).
#[must_use]
pub(crate) fn has_named_ads(norm: &NormalizedPath) -> bool {
    if norm.stream().is_some() {
        return true;
    }
    let tail = norm.as_str().get(norm.root().len()..).unwrap_or("");
    tail.contains(':')
}

/// Normalizes a raw Windows path for safe matching, rejecting NUL bytes, `..` traversal
/// components, and named Alternate Data Streams.
fn normalize_safe_path(raw: &str) -> Option<NormalizedPath> {
    if raw.is_empty() || raw.contains('\0') || has_parent_dir_segment(raw) {
        return None;
    }
    let norm = normalize_win_path(raw);
    if has_named_ads(&norm) {
        return None;
    }
    Some(norm)
}

/// Checks that two normalized paths share the same [`PathKind`] (so UNC paths can never
/// match drive/local/device paths) and compatible relative root prefixes.
fn compatible_path_kinds(a: &NormalizedPath, b: &NormalizedPath) -> bool {
    if a.kind() != b.kind() {
        return false;
    }
    if a.kind() == PathKind::Relative {
        return a.root().eq_ignore_ascii_case(b.root());
    }
    true
}

/// Returns whether `path` is a valid Windows absolute drive, UNC, or known-variable path
/// without `..` traversal or named Alternate Data Streams.
#[must_use]
pub fn is_absolute_windows_path(path: &str) -> bool {
    if path.contains('\0') || has_parent_dir_segment(path) {
        return false;
    }
    let norm = normalize_win_path(path);
    if has_named_ads(&norm) {
        return false;
    }
    let bytes = path.as_bytes();
    let is_drive = bytes.len() >= 3
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && bytes.get(2) == Some(&b'\\');
    let is_unc = path.starts_with(r"\\") && path.len() > 4 && norm.kind() == PathKind::Unc;
    let is_var = path.starts_with('%') && path.get(1..).is_some_and(|rest| rest.contains("%\\"));
    is_drive || is_unc || is_var
}

/// Case-insensitive (NTFS `$UpCase`) Windows path wildcard matcher (`*` matches within one
/// path component, `?` matches one non-separator character).
///
/// Normalizes both `pattern` and `candidate` via [`palisade_core::path::normalize`],
/// unifies `/` to `\`, preserves [`PathKind`] (preventing UNC/local conflation), and
/// fails closed on `..` traversal components or named Alternate Data Streams.
#[must_use]
pub fn wildcard_path_matches(pattern: &str, candidate: &str) -> bool {
    let (Some(p_norm), Some(c_norm)) =
        (normalize_safe_path(pattern), normalize_safe_path(candidate))
    else {
        return false;
    };
    if !compatible_path_kinds(&p_norm, &c_norm) {
        return false;
    }
    let p_segs: Vec<&str> = p_norm
        .as_str()
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    let c_segs: Vec<&str> = c_norm
        .as_str()
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    if p_segs.is_empty() || p_segs.len() != c_segs.len() {
        return false;
    }
    p_segs
        .iter()
        .zip(c_segs.iter())
        .all(|(p, c)| wildcard_segment_matches(p, c))
}

/// Case-insensitive (NTFS `$UpCase`) prefix/wildcard directory matcher for scope paths.
///
/// Normalizes both `scope` and `candidate` via [`palisade_core::path::normalize`],
/// unifies `/` to `\`, preserves [`PathKind`] (preventing UNC/local conflation), and
/// fails closed on `..` traversal components or named Alternate Data Streams.
#[must_use]
pub fn path_under_scope(scope: &str, candidate: &str, include_subfolders: bool) -> bool {
    let (Some(s_norm), Some(c_norm)) = (normalize_safe_path(scope), normalize_safe_path(candidate))
    else {
        return false;
    };
    if !compatible_path_kinds(&s_norm, &c_norm) {
        return false;
    }
    let s_segs: Vec<&str> = s_norm
        .as_str()
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    let c_segs: Vec<&str> = c_norm
        .as_str()
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    if s_segs.is_empty() || c_segs.len() < s_segs.len() {
        return false;
    }
    if !include_subfolders && c_segs.len() > s_segs.len() + 1 {
        return false;
    }
    s_segs
        .iter()
        .zip(c_segs.iter())
        .all(|(p, c)| wildcard_segment_matches(p, c))
}

fn wildcard_segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = ntfs_fold(pattern).chars().collect();
    let t: Vec<char> = ntfs_fold(text).chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if let Some(&pc) = p.get(pi)
            && (pc == '?' || pc == t[ti])
        {
            pi += 1;
            ti += 1;
        } else if p.get(pi) == Some(&'*') {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::TraceId;

    #[test]
    fn register_metadata_validation_covers_all_bounds() {
        let now = 1_760_000_000;
        let mut issues = Vec::new();
        validate_register_metadata(
            &RegisterMetadata {
                owner: "   ".to_owned(),
                justification: String::new(),
                review_by_unix_secs: now - 10,
                ticket_ref: None,
            },
            now,
            "register",
            &mut issues,
        );
        assert!(issues.iter().any(|i| i.code == "register_owner_missing"));
        assert!(
            issues
                .iter()
                .any(|i| i.code == "register_justification_missing")
        );
        assert!(issues.iter().any(|i| i.code == "register_review_in_past"));

        let mut too_far = Vec::new();
        validate_register_metadata(
            &RegisterMetadata {
                owner: "secops".to_owned(),
                justification: "Temporary rollout".to_owned(),
                review_by_unix_secs: now + MAX_REVIEW_WINDOW_SECS + 1,
                ticket_ref: Some("CHG-1".to_owned()),
            },
            now,
            "register",
            &mut too_far,
        );
        assert!(too_far.iter().any(|i| i.code == "register_review_too_far"));

        let mut ok = Vec::new();
        validate_register_metadata(
            &RegisterMetadata {
                owner: "secops".to_owned(),
                justification: "Annual approved exception".to_owned(),
                review_by_unix_secs: now + 30 * 86_400,
                ticket_ref: None,
            },
            now,
            "register",
            &mut ok,
        );
        assert!(!has_errors(&ok));
    }

    #[test]
    fn identity_anchor_blocklist_screen_and_path_helpers() {
        let empty = ProcessIdentityAnchor::default();
        assert!(empty.is_empty());
        assert!(!empty.has_strong_anchor());
        assert_eq!(empty.executable_basename(), None);
        assert!(!empty.matches_observed(r"C:\app.exe", None, None));

        let full = ProcessIdentityAnchor {
            path: Some(r"C:\Program Files\App?\bin\*.exe".to_owned()),
            signer: Some(SignerAnchor {
                publisher: "Example Org".to_owned(),
                product: Some("Example Tool".to_owned()),
                leaf_thumbprint_sha256: Some("a".repeat(64)),
                min_version: Some("2.1.0.0".to_owned()),
            }),
            sha256: Some("b".repeat(64)),
            original_filename: Some("tool.exe".to_owned()),
        };
        assert!(full.has_strong_anchor());
        assert_eq!(full.executable_basename().as_deref(), Some("tool.exe"));
        assert_eq!(
            full.candidate_basenames(),
            vec!["*.exe".to_owned(), "tool.exe".to_owned()]
        );

        // Legacy matches_observed fails closed when leaf_thumbprint_sha256/product/min_version/original_filename are pinned
        assert!(!full.matches_observed(
            r"C:\Program Files\App1\bin\tool.exe",
            Some(&"B".repeat(64)),
            Some("Example Org")
        ));

        let good_proc = ObservedProcess {
            image_path: r"C:\Program Files\App1\bin\renamed_on_disk.exe",
            sha256_hex: Some(&"B".repeat(64)),
            signer: ObservedSigner {
                publisher: Some("Example Org"),
                leaf_thumbprint_sha256: Some(&"A".repeat(64)),
                product: Some("example tool"),
                version: Some("2.1.5.0"),
            },
            original_filename: Some("TOOL.EXE"),
        };
        assert!(full.matches_process(&good_proc));

        // Spoofing on-disk filename without matching PE OriginalFileName fails closed
        assert!(!full.matches_process(&ObservedProcess {
            image_path: r"C:\Program Files\App1\bin\tool.exe",
            original_filename: Some("other.exe"),
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            image_path: r"C:\Program Files\App1\bin\tool.exe",
            original_filename: None,
            ..good_proc
        }));
        // Missing/mismatched sha256, signer thumbprint/product/version, path
        assert!(!full.matches_process(&ObservedProcess {
            sha256_hex: None,
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            sha256_hex: Some(&"c".repeat(64)),
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            signer: ObservedSigner {
                publisher: Some("Other"),
                ..good_proc.signer
            },
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            signer: ObservedSigner {
                leaf_thumbprint_sha256: Some(&"f".repeat(64)),
                ..good_proc.signer
            },
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            signer: ObservedSigner {
                leaf_thumbprint_sha256: None,
                ..good_proc.signer
            },
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            signer: ObservedSigner {
                product: Some("Wrong Product"),
                ..good_proc.signer
            },
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            signer: ObservedSigner {
                product: None,
                ..good_proc.signer
            },
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            signer: ObservedSigner {
                version: Some("2.0.9.9"),
                ..good_proc.signer
            },
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            signer: ObservedSigner {
                version: None,
                ..good_proc.signer
            },
            ..good_proc
        }));
        assert!(!full.matches_process(&ObservedProcess {
            image_path: r"C:\Other\tool.exe",
            ..good_proc
        }));

        // Invalid SignerAnchor / ProcessIdentityAnchor constraints fail closed
        let bad_signer = SignerAnchor {
            publisher: "Org".to_owned(),
            product: Some("   ".to_owned()),
            leaf_thumbprint_sha256: None,
            min_version: Some("not-a-ver".to_owned()),
        };
        assert!(!bad_signer.is_valid());
        assert!(!bad_signer.matches_observed(&good_proc.signer));
        assert_eq!(parse_dotted_version(""), None);
        assert_eq!(parse_dotted_version("1.2.3.4.5"), None);
        assert_eq!(parse_dotted_version("1.a"), None);
        assert_eq!(parse_dotted_version("2.1"), Some((2, 1, 0, 0)));

        let bad_hash_anchor = ProcessIdentityAnchor {
            sha256: Some("short".to_owned()),
            ..ProcessIdentityAnchor::default()
        };
        assert!(!bad_hash_anchor.matches_observed(r"C:\a.exe", Some("short"), None));

        let bad_orig_anchor = ProcessIdentityAnchor {
            original_filename: Some(r"sub\tool.exe".to_owned()),
            ..ProcessIdentityAnchor::default()
        };
        assert!(!bad_orig_anchor.matches_process(&good_proc));

        // Publisher-only anchor works with matches_observed
        let pub_only = ProcessIdentityAnchor {
            path: Some(r"C:\Tools\helper.exe".to_owned()),
            signer: Some(SignerAnchor {
                publisher: "Example Org".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }),
            sha256: None,
            original_filename: None,
        };
        assert!(pub_only.matches_observed(r"C:\Tools\helper.exe", None, Some("Example Org")));

        // Blank original_filename falls back to path basename
        let blank_orig = ProcessIdentityAnchor {
            path: Some(r"C:\Tools\helper.exe".to_owned()),
            original_filename: Some("   ".to_owned()),
            ..ProcessIdentityAnchor::default()
        };
        assert_eq!(
            blank_orig.executable_basename().as_deref(),
            Some("helper.exe")
        );

        // Non-mandatory decision -> Clear; empty trust candidates -> Untrusted
        let implicit = Decision::implicit_deny(TraceId([0; 16]));
        let screen = BlocklistScreen::from_decision(&implicit);
        assert_eq!(screen, BlocklistScreen::Clear);
        assert_eq!(
            resolve_trust_after_blocklist(&screen, Vec::new()),
            TrustResolution::Untrusted
        );

        // Path helpers: normalization, `..`/ADS rejection, PathKind preservation, NTFS case folding
        assert!(!wildcard_path_matches(r"C:\a\b.exe", r"C:\a\b\c.exe"));
        assert!(wildcard_path_matches(
            r"C:\a\*foo*bar\t?.exe",
            r"C:\a\xxfooyybar\t1.exe"
        ));
        assert!(!wildcard_path_matches(
            r"C:\a\*foo\t.exe",
            r"C:\a\bar\t.exe"
        ));
        assert!(path_under_scope(r"C:\Apps", r"C:\Apps\tool.exe", false));
        assert!(!path_under_scope(
            r"C:\Apps",
            r"C:\Apps\sub\tool.exe",
            false
        ));
        // Forward slashes cannot bypass include_subfolders=false
        assert!(!path_under_scope(r"C:\Apps", "C:/Apps/sub/tool.exe", false));
        assert!(path_under_scope(r"C:\Apps", "C:/Apps/sub/tool.exe", true));
        // `..` traversal and named ADS are rejected
        assert!(!path_under_scope(
            r"C:\Apps",
            r"C:\Apps\..\Windows\cmd.exe",
            true
        ));
        assert!(!path_under_scope(
            r"C:\Apps",
            r"C:\Apps\..::$INDEX_ALLOCATION\cmd.exe",
            true
        ));
        assert!(!path_under_scope(
            r"C:\Apps",
            r"C:\Apps\tool.exe:evil",
            true
        ));
        assert!(!path_under_scope(
            r"C:\Apps",
            r"C:\Apps\dir:ads\tool.exe",
            true
        ));
        assert!(!wildcard_path_matches(
            r"C:\Apps\*.exe",
            r"C:\Apps\..\Apps\tool.exe"
        ));
        // UNC vs Drive vs Relative PathKind preserved (never conflated)
        assert!(!path_under_scope(
            r"\\srv\share\apps",
            r"C:\srv\share\apps\tool.exe",
            true
        ));
        assert!(!path_under_scope(r"C:\Apps", r"\\C:\Apps\tool.exe", true));
        assert!(!wildcard_path_matches(r"\Apps\a.exe", r"Apps\a.exe"));
        assert!(wildcard_path_matches(
            r"%ProgramFiles%\App\tool.exe",
            r"%ProgramFiles%\App\tool.exe"
        ));
        // NTFS $UpCase case folding (non-ASCII letters fold like NTFS, long-s stays distinct)
        assert!(wildcard_path_matches(
            r"C:\Übung\Привет?.exe",
            r"c:\ÜBUNG\привет1.EXE"
        ));
        assert!(!wildcard_path_matches(
            r"C:\Apps\SETUP.EXE",
            "C:\\Apps\\\u{17f}etup.exe"
        ));
        assert!(!is_absolute_windows_path(r"C:\Apps\..\Windows\cmd.exe"));
        assert!(!is_absolute_windows_path(r"C:\Apps\tool.exe:ads"));
        assert!(!path_under_scope("", r"C:\Apps\tool.exe", true));
        assert!(is_valid_sha256_hex(&"0123456789abcdef".repeat(4)));
        assert!(!is_valid_sha256_hex("short"));
    }
}
