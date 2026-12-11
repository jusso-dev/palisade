//! Policy object models and validation for CI build auto-trust (#167).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use palisade_core::codeintegrity::VersionEx;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ops::Version;

/// Default grace period (in days) before superseded versions are retired.
pub const DEFAULT_GRACE_PERIOD_DAYS: u16 = 7;

/// Default TTL (in days) for ephemeral builds signed with the `ring-dev` certificate.
pub const DEFAULT_DEV_TTL_DAYS: u16 = 7;

/// Seconds in one UTC day.
pub const SECONDS_PER_DAY: i64 = 86_400;

/// Canonical name of the isolated development build ring.
pub const DEV_RING_NAME: &str = "ring-dev";

/// Maximum length in bytes for build-trust identifiers.
pub const MAX_ID_BYTES: usize = 128;

/// Maximum `N` accepted by [`MinVersionPolicy::LatestN`].
pub const MAX_LATEST_N: u16 = 64;

/// Four-part dotted version (`major.minor.build.revision`) with canonical
/// total ordering and JSON string serialisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildVersion(pub [u16; 4]);

impl BuildVersion {
    /// Creates a four-part version from explicit components.
    #[must_use]
    pub const fn new(major: u16, minor: u16, build: u16, revision: u16) -> Self {
        Self([major, minor, build, revision])
    }

    /// Parses 1 to 4 dot-separated decimal `u16` components (`1.4.2` -> `1.4.2.0`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Version::parse_strict(s).map(|v| Self(v.0))
    }

    /// Converts into [`crate::ops::Version`].
    #[must_use]
    pub const fn to_ops_version(self) -> Version {
        Version(self.0)
    }

    /// Converts into an OS-native [`VersionEx`].
    #[must_use]
    pub const fn to_version_ex(self) -> VersionEx {
        VersionEx::new(self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

impl From<Version> for BuildVersion {
    fn from(v: Version) -> Self {
        Self(v.0)
    }
}

impl fmt::Display for BuildVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

impl FromStr for BuildVersion {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or("expected 1 to 4 dot-separated u16 version components")
    }
}

impl Serialize for BuildVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BuildVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| serde::de::Error::custom("invalid dotted build version"))
    }
}

impl JsonSchema for BuildVersion {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("BuildVersion")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Four-part dotted version number (major.minor.build.revision).",
            "type": "string",
            "pattern": "^[0-9]{1,5}(\\.[0-9]{1,5}){0,3}$"
        })
    }
}

/// Minimum-version retention strategy for auto-trusted builds in a ring.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum MinVersionPolicy {
    /// Only the single highest signed version for the ring is trusted once the
    /// grace period elapses.
    #[default]
    LatestOnly,
    /// The newest `N` signed versions (`1..=64`) for the ring are trusted;
    /// version `N+1` oldest is retired after the grace period.
    LatestN(u16),
    /// Any signed version at or above a fixed static floor is trusted.
    AnyAtOrAbove(BuildVersion),
}

/// Signing certificate profile distinguishing production releases from test and
/// ephemeral developer builds.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CertProfile {
    /// Production / release signing certificate.
    Release,
    /// Pre-production / integration test signing certificate.
    RingTest,
    /// Ephemeral PR / feature-branch signing certificate, strictly isolated to
    /// dev-profile devices and subject to `dev_ttl_days`.
    RingDev,
}

impl CertProfile {
    /// Stable wire string for this profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::RingTest => "ring-test",
            Self::RingDev => "ring-dev",
        }
    }

    /// Returns `true` when this certificate profile is restricted solely to
    /// dev-profile devices and must never satisfy production trust.
    #[must_use]
    pub const fn is_dev_only(self) -> bool {
        matches!(self, Self::RingDev)
    }
}

/// Metadata describing an internal build-signing certificate referenced by
/// [`TrustedBuildSource::cert_ids`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuildSigningCert {
    /// Stable certificate identifier referenced in [`TrustedBuildSource::cert_ids`].
    pub cert_id: String,
    /// Certificate profile (`release`, `ring_test`, or `ring_dev`).
    pub profile: CertProfile,
    /// Internal CA issuer common name.
    pub issuer_cn: String,
    /// Leaf certificate subject common name (publisher CN).
    pub publisher_cn: String,
    /// 64-character hex TBS SHA-256 hash of the internal CA root certificate
    /// used in OS-native `<CertRoot Type="TBS">`.
    pub root_tbs_sha256: String,
    /// Optional 64-character hex SHA-256 thumbprint of the leaf signing cert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_thumbprint_sha256: Option<String>,
}

impl BuildSigningCert {
    /// Validates certificate metadata required to emit Palisade and OS-native rules.
    #[must_use]
    pub fn validate(&self) -> Vec<BuildTrustValidationIssue> {
        let mut issues = Vec::new();
        if self.cert_id.trim().is_empty() || self.cert_id.len() > MAX_ID_BYTES {
            issues.push(BuildTrustValidationIssue::error(
                "invalid_cert_id",
                "cert_id",
                "certificate ID must be 1..=128 non-blank bytes",
            ));
        }
        if self.issuer_cn.trim().is_empty() {
            issues.push(BuildTrustValidationIssue::error(
                "missing_issuer_cn",
                "issuer_cn",
                "certificate issuer common name must not be empty",
            ));
        }
        if self.publisher_cn.trim().is_empty() {
            issues.push(BuildTrustValidationIssue::error(
                "missing_publisher_cn",
                "publisher_cn",
                "certificate publisher common name must not be empty",
            ));
        }
        if !is_valid_sha256_hex(&self.root_tbs_sha256) {
            issues.push(BuildTrustValidationIssue::error(
                "invalid_root_tbs_sha256",
                "root_tbs_sha256",
                "root_tbs_sha256 must be a 64-character hexadecimal SHA-256 digest",
            ));
        }
        if let Some(tp) = &self.leaf_thumbprint_sha256
            && !is_valid_sha256_hex(tp)
        {
            issues.push(BuildTrustValidationIssue::error(
                "invalid_leaf_thumbprint",
                "leaf_thumbprint_sha256",
                "leaf_thumbprint_sha256 must be a 64-character hexadecimal SHA-256 digest",
            ));
        }
        issues
    }
}

/// Mapping from a deployment ring name to a Palisade device group and allowed
/// signing certificate profiles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RingBinding {
    /// Ring label (for example `ring:canary`, `ring:prod`, or `ring-dev`).
    pub ring: String,
    /// Target Palisade device group ID receiving generated rules for this ring.
    pub device_group_id: String,
    /// Restricts rules for this ring to devices carrying the dev profile (`profile:dev`).
    /// Mandatory for any ring accepting [`CertProfile::RingDev`].
    #[serde(default)]
    pub dev_profile_only: bool,
    /// Certificate profiles allowed to satisfy trust on this ring.
    pub allowed_cert_profiles: Vec<CertProfile>,
}

impl RingBinding {
    /// Returns `true` if this binding targets an isolated dev-profile ring.
    #[must_use]
    pub fn is_dev_ring(&self) -> bool {
        self.dev_profile_only || is_dev_ring_name(&self.ring)
    }
}

/// Returns `true` for canonical dev-ring identifiers (`ring-dev` or `ring:dev`).
#[must_use]
pub fn is_dev_ring_name(ring: &str) -> bool {
    let norm = ring.trim().to_ascii_lowercase();
    norm == DEV_RING_NAME || norm == "ring:dev"
}

const fn default_grace_period_days() -> u16 {
    DEFAULT_GRACE_PERIOD_DAYS
}

const fn default_dev_ttl_days() -> u16 {
    DEFAULT_DEV_TTL_DAYS
}

/// `trusted_build_source` policy object (#167).
///
/// Binds internal code-signing certificates, product names, deployment rings,
/// minimum-version auto-expiry rules, provenance enforcement, and allowed source
/// repositories into a single declarative policy object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedBuildSource {
    /// Stable identifier for this build trust source.
    pub id: String,
    /// Allowed internal signing certificate IDs.
    pub cert_ids: Vec<String>,
    /// PE `ProductName` values authorised under this build source.
    pub product_names: Vec<String>,
    /// Deployment ring to device-group mappings.
    pub rings: Vec<RingBinding>,
    /// Version floor and auto-expiry policy.
    #[serde(default)]
    pub min_version_policy: MinVersionPolicy,
    /// Require a verified signed provenance statement before auto-trusting a build.
    #[serde(default)]
    pub require_provenance: bool,
    /// Allowed source repositories (`org/repo`, case-insensitive).
    #[serde(default)]
    pub allowed_repositories: Vec<String>,
    /// Grace period in days before superseded versions lose trust (default 7).
    #[serde(default = "default_grace_period_days")]
    pub grace_period_days: u16,
    /// Expiry window in days for ephemeral `ring-dev` builds (default 7).
    #[serde(default = "default_dev_ttl_days")]
    pub dev_ttl_days: u16,
}

impl TrustedBuildSource {
    /// Validates the build source configuration, enforcing strict `ring-dev`
    /// isolation and structural invariants.
    #[must_use]
    pub fn validate(&self) -> Vec<BuildTrustValidationIssue> {
        let mut issues = Vec::new();

        if self.id.trim().is_empty() || self.id.len() > MAX_ID_BYTES {
            issues.push(BuildTrustValidationIssue::error(
                "invalid_source_id",
                "id",
                "trusted_build_source id must be 1..=128 non-blank bytes",
            ));
        }

        validate_unique_non_empty(&self.cert_ids, "cert_ids", &mut issues);
        validate_unique_non_empty(&self.product_names, "product_names", &mut issues);

        if self.rings.is_empty() {
            issues.push(BuildTrustValidationIssue::error(
                "missing_rings",
                "rings",
                "at least one ring binding is required",
            ));
        }

        let mut seen_rings = BTreeSet::new();
        for (idx, ring) in self.rings.iter().enumerate() {
            let prefix = format!("rings[{idx}]");
            let norm = ring.ring.trim().to_ascii_lowercase();
            if norm.is_empty() {
                issues.push(BuildTrustValidationIssue::error(
                    "empty_ring_name",
                    format!("{prefix}.ring"),
                    "ring name must not be empty",
                ));
            } else if !seen_rings.insert(norm) {
                issues.push(BuildTrustValidationIssue::error(
                    "duplicate_ring",
                    format!("{prefix}.ring"),
                    format!("duplicate ring binding `{}`", ring.ring),
                ));
            }
            if ring.device_group_id.trim().is_empty() {
                issues.push(BuildTrustValidationIssue::error(
                    "empty_device_group",
                    format!("{prefix}.device_group_id"),
                    "device_group_id must not be empty",
                ));
            }
            if ring.allowed_cert_profiles.is_empty() {
                issues.push(BuildTrustValidationIssue::error(
                    "empty_cert_profiles",
                    format!("{prefix}.allowed_cert_profiles"),
                    "ring must allow at least one certificate profile",
                ));
            }
            let allows_dev = ring.allowed_cert_profiles.contains(&CertProfile::RingDev);
            if allows_dev && !ring.dev_profile_only {
                issues.push(BuildTrustValidationIssue::error(
                    "dev_cert_on_non_dev_ring",
                    format!("{prefix}.dev_profile_only"),
                    "ring-dev certificate profile may only be bound to dev_profile_only rings",
                ));
            }
            if is_dev_ring_name(&ring.ring) && !ring.dev_profile_only {
                issues.push(BuildTrustValidationIssue::error(
                    "dev_ring_missing_isolation",
                    format!("{prefix}.dev_profile_only"),
                    "ring-dev must set dev_profile_only = true",
                ));
            }
        }

        if let MinVersionPolicy::LatestN(n) = self.min_version_policy
            && (n == 0 || n > MAX_LATEST_N)
        {
            issues.push(BuildTrustValidationIssue::error(
                "invalid_latest_n",
                "min_version_policy",
                format!("latest_n must be between 1 and {MAX_LATEST_N}"),
            ));
        }

        if self.dev_ttl_days == 0 {
            issues.push(BuildTrustValidationIssue::error(
                "invalid_dev_ttl",
                "dev_ttl_days",
                "dev_ttl_days must be at least 1 day",
            ));
        }

        if self.allowed_repositories.is_empty() {
            issues.push(BuildTrustValidationIssue::warning(
                "unrestricted_repositories",
                "allowed_repositories",
                "allowed_repositories is empty; restrict to explicit org/repo entries",
            ));
        } else {
            for (idx, repo) in self.allowed_repositories.iter().enumerate() {
                if !is_valid_repository_slug(repo) {
                    issues.push(BuildTrustValidationIssue::error(
                        "invalid_repository",
                        format!("allowed_repositories[{idx}]"),
                        format!("repository `{repo}` must be in `owner/name` form"),
                    ));
                }
            }
        }

        issues
    }

    /// Looks up a ring binding by ring name (case-insensitive).
    #[must_use]
    pub fn find_ring(&self, ring: &str) -> Option<&RingBinding> {
        let needle = ring.trim();
        self.rings
            .iter()
            .find(|r| r.ring.trim().eq_ignore_ascii_case(needle))
    }

    /// Returns `true` if `repo` is permitted by `allowed_repositories`
    /// (empty allowlist allows any repository).
    #[must_use]
    pub fn allows_repository(&self, repo: &str) -> bool {
        if self.allowed_repositories.is_empty() {
            return true;
        }
        let norm = repo.trim();
        self.allowed_repositories
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(norm))
    }
}

/// A signed release observation for a specific product and ring used as input
/// to the version-floor and rule-generation engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseRecord {
    /// PE `ProductName`.
    pub product_name: String,
    /// PE `FileVersion`.
    pub version: BuildVersion,
    /// Ring on which this release is active (for example `ring:canary`).
    pub ring: String,
    /// Signing certificate ID used for this release.
    pub cert_id: String,
    /// Profile of the signing certificate.
    pub cert_profile: CertProfile,
    /// Source repository (`org/repo`) that built this release.
    pub repository: String,
    /// Whether a signed provenance statement verified for this release.
    pub has_valid_provenance: bool,
    /// UTC Unix seconds when the artefacts were signed.
    pub signed_at_unix_secs: i64,
    /// UTC Unix seconds when this version entered `ring` (equals `signed_at_unix_secs`
    /// on initial canary signing, updated when promoted to downstream rings).
    pub promoted_at_unix_secs: i64,
    /// Lowercase SHA-256 hex digests of signed artefacts in this release.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artefact_hashes: Vec<String>,
}

/// Target selector for an emergency revocation deny-wins rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RevocationTarget {
    /// Block a specific artefact by SHA-256 digest.
    Hash {
        /// 64-character hexadecimal SHA-256 digest.
        sha256: String,
    },
    /// Block one exact product version.
    Version {
        /// Exact `FileVersion` to block.
        version: BuildVersion,
    },
    /// Block an inclusive version range `[min, max]`.
    VersionRange {
        /// Lower bound (inclusive).
        min: BuildVersion,
        /// Upper bound (inclusive).
        max: BuildVersion,
    },
}

/// Emergency revocation directive emitting a deny-wins rule that overrides
/// publisher allows immediately (#167).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmergencyRevocation {
    /// Stable revocation identifier.
    pub id: String,
    /// Target `ProductName`.
    pub product_name: String,
    /// Hash, exact version, or inclusive version range to block.
    pub target: RevocationTarget,
    /// Operator justification for the emergency revoke.
    pub reason: String,
    /// UTC Unix seconds when the revocation was issued.
    pub revoked_at_unix_secs: i64,
}

impl EmergencyRevocation {
    /// Validates revocation fields before emitting deny rules.
    #[must_use]
    pub fn validate(&self) -> Vec<BuildTrustValidationIssue> {
        let mut issues = Vec::new();
        if self.id.trim().is_empty() || self.id.len() > MAX_ID_BYTES {
            issues.push(BuildTrustValidationIssue::error(
                "invalid_revocation_id",
                "id",
                "revocation id must be 1..=128 non-blank bytes",
            ));
        }
        if self.product_name.trim().is_empty() {
            issues.push(BuildTrustValidationIssue::error(
                "missing_product_name",
                "product_name",
                "revocation product_name must not be empty",
            ));
        }
        if self.reason.trim().is_empty() {
            issues.push(BuildTrustValidationIssue::error(
                "missing_reason",
                "reason",
                "revocation reason must not be empty",
            ));
        }
        match &self.target {
            RevocationTarget::Hash { sha256 } => {
                if !is_valid_sha256_hex(sha256) {
                    issues.push(BuildTrustValidationIssue::error(
                        "invalid_revocation_hash",
                        "target.sha256",
                        "revocation hash must be a 64-character hexadecimal SHA-256 digest",
                    ));
                }
            }
            RevocationTarget::Version { .. } => {}
            RevocationTarget::VersionRange { min, max } => {
                if min > max {
                    issues.push(BuildTrustValidationIssue::error(
                        "inverted_version_range",
                        "target",
                        "revocation version range min must be <= max",
                    ));
                }
            }
        }
        issues
    }

    /// Returns `true` when this revocation blocks an artefact matching
    /// `(product_name, version, artefact_hash)`.
    #[must_use]
    pub fn matches_artefact(
        &self,
        product_name: &str,
        version: BuildVersion,
        artefact_hash: Option<&str>,
    ) -> bool {
        if !self
            .product_name
            .trim()
            .eq_ignore_ascii_case(product_name.trim())
        {
            return false;
        }
        match &self.target {
            RevocationTarget::Hash { sha256 } => {
                artefact_hash.is_some_and(|h| h.trim().eq_ignore_ascii_case(sha256.trim()))
            }
            RevocationTarget::Version { version: target } => version == *target,
            RevocationTarget::VersionRange { min, max } => version >= *min && version <= *max,
        }
    }
}

/// Severity of a build-trust validation diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValidationSeverity {
    /// Rejecting configuration error.
    Error,
    /// Advisory warning.
    Warning,
}

/// One diagnostic emitted while validating build-trust objects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BuildTrustValidationIssue {
    /// Error or warning severity.
    pub severity: ValidationSeverity,
    /// Stable machine-readable finding code.
    pub code: String,
    /// Dotted field path of the offending value.
    pub field: String,
    /// Human-readable message.
    pub message: String,
}

impl BuildTrustValidationIssue {
    /// Builds a rejecting validation error.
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

    /// Builds a non-fatal validation warning.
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

    /// Returns `true` when this issue is a rejecting error.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self.severity, ValidationSeverity::Error)
    }
}

/// Returns `true` if `issues` contains at least one rejecting error.
#[must_use]
pub fn has_errors(issues: &[BuildTrustValidationIssue]) -> bool {
    issues.iter().any(BuildTrustValidationIssue::is_error)
}

/// Returns `true` when `s` is a 64-character ASCII hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_unique_non_empty(
    values: &[String],
    field: &str,
    issues: &mut Vec<BuildTrustValidationIssue>,
) {
    if values.is_empty() {
        issues.push(BuildTrustValidationIssue::error(
            format!("missing_{field}"),
            field,
            format!("{field} must contain at least one entry"),
        ));
        return;
    }
    let mut seen = BTreeSet::new();
    for (idx, val) in values.iter().enumerate() {
        let norm = val.trim().to_ascii_lowercase();
        if norm.is_empty() {
            issues.push(BuildTrustValidationIssue::error(
                format!("empty_{field}_entry"),
                format!("{field}[{idx}]"),
                format!("{field} entry must not be blank"),
            ));
        } else if !seen.insert(norm) {
            issues.push(BuildTrustValidationIssue::error(
                format!("duplicate_{field}_entry"),
                format!("{field}[{idx}]"),
                format!("duplicate entry `{val}` in {field}"),
            ));
        }
    }
}

fn is_valid_repository_slug(repo: &str) -> bool {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && !trimmed.bytes().any(|b| b.is_ascii_whitespace())
}
