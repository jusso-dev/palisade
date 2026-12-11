//! Data model, validation, and policy linting for ephemeral build trust (#168).

#![forbid(unsafe_code)]

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::Timestamp;

/// Default time-to-live for an ephemeral trust entry (12 hours).
pub const DEFAULT_TTL_HOURS: u32 = 12;

/// Maximum permitted time-to-live and maximum sliding lifetime (168 hours / 7 days).
pub const MAX_TTL_HOURS: u32 = 168;

/// Default maximum lifetime for sliding ephemeral trust entries (168 hours / 7 days).
pub const DEFAULT_MAX_LIFETIME_HOURS: u32 = MAX_TTL_HOURS;

/// Default maximum cached ephemeral trust entries per user.
pub const DEFAULT_MAX_ENTRIES_PER_USER: usize = 50_000;

/// Default maximum file size hashed for ephemeral trust (1 GiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 1024 * 1024 * 1024;

/// Number of seconds in one hour.
pub const SECONDS_PER_HOUR: i64 = 3_600;

const fn default_ttl_hours() -> u32 {
    DEFAULT_TTL_HOURS
}

const fn default_max_lifetime_hours() -> u32 {
    DEFAULT_MAX_LIFETIME_HOURS
}

const fn default_max_entries_per_user() -> usize {
    DEFAULT_MAX_ENTRIES_PER_USER
}

const fn default_max_file_size_bytes() -> u64 {
    DEFAULT_MAX_FILE_SIZE_BYTES
}

/// Trust-minting mode of a configured build toolchain (#165, #168).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainTrustMode {
    /// Toolchain does not mint ephemeral trust for outputs.
    #[default]
    None,
    /// Direct outputs of the toolchain receive ephemeral hash trust.
    OutputsEphemeral,
    /// Outputs of the toolchain and its allowed child builder processes receive
    /// ephemeral hash trust.
    ChainedBuilder,
}

impl ToolchainTrustMode {
    /// Returns `true` when this mode mints ephemeral trust entries for build outputs.
    #[must_use]
    pub const fn grants_ephemeral_trust(self) -> bool {
        matches!(self, Self::OutputsEphemeral | Self::ChainedBuilder)
    }
}

/// Principal scope of an ephemeral trust entry.
///
/// Ephemeral trust is **never** valid across devices; both variants bind
/// strictly to the originating `device_id`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralTrustScope {
    /// Valid only for the `user_sid` that ran the builder on this device (default).
    #[default]
    User,
    /// Valid for any user on the same device (triggers a policy lint warning).
    Device,
}

/// Retention duration when a developer self-authorises an unrecognised build output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SelfAuthoriseRemember {
    /// Allow only the single execution being authorised.
    #[default]
    ThisRun,
    /// Allow for the remainder of the current developer session.
    Session,
    /// Allow until the policy's configured `ttl_hours` elapses.
    Ttl,
}

/// How an [`EphemeralTrustEntry`] was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralTrustSource {
    /// Produced by an approved local build toolchain.
    #[default]
    ToolchainBuilt,
    /// Explicitly self-authorised by the developer via interactive prompt.
    SelfAuthorised,
}

impl fmt::Display for EphemeralTrustSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ToolchainBuilt => f.write_str("toolchain_built"),
            Self::SelfAuthorised => f.write_str("self_authorised"),
        }
    }
}

/// File provenance origin evaluated against the network-fetched and external-source guards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileOrigin {
    /// Produced locally by an approved toolchain.
    Built,
    /// Created locally without a known external download or media origin.
    #[default]
    Local,
    /// Written by a process that read bytes from the network (`network_origin_guard`).
    Fetched,
    /// Downloaded from the internet (e.g. Mark-of-the-Web Internet zone).
    Internet,
    /// Extracted or saved from an email client attachment.
    Email,
    /// Copied from or residing on removable media.
    Removable,
}

impl FileOrigin {
    /// Returns `true` when this origin is unconditionally disallowed for
    /// ephemeral trust creation, evaluation, and self-authorisation.
    #[must_use]
    pub const fn is_blocked_for_ephemeral_trust(self) -> bool {
        matches!(
            self,
            Self::Fetched | Self::Internet | Self::Email | Self::Removable
        )
    }
}

impl fmt::Display for FileOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Built => "built",
            Self::Local => "local",
            Self::Fetched => "fetched",
            Self::Internet => "internet",
            Self::Email => "email",
            Self::Removable => "removable",
        };
        f.write_str(name)
    }
}

/// Policy configuration governing ephemeral trust for local build outputs (#168).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EphemeralTrustPolicy {
    /// Entry time-to-live in hours (default 12, max 168 / 7 days).
    #[serde(default = "default_ttl_hours")]
    pub ttl_hours: u32,
    /// When `true`, each allowed execution extends `expires_at` up to `max_lifetime_hours`.
    #[serde(default)]
    pub sliding: bool,
    /// Absolute lifetime cap in hours for sliding entries (default 168 / 7 days).
    #[serde(default = "default_max_lifetime_hours")]
    pub max_lifetime_hours: u32,
    /// Principal scope on the local device (`user` default; `device` emits a lint warning).
    #[serde(default)]
    pub scope: EphemeralTrustScope,
    /// Maximum cached ephemeral trust entries per user before expired-first LRU eviction.
    #[serde(default = "default_max_entries_per_user")]
    pub max_entries_per_user: usize,
    /// Maximum file size in bytes eligible for post-close hashing and trust (default 1 GiB).
    #[serde(default = "default_max_file_size_bytes")]
    pub max_file_size_bytes: u64,
    /// When `true`, execution must occur at the exact original build path.
    #[serde(default)]
    pub require_same_path: bool,
    /// Directories permitted to hold and run ephemerally trusted build outputs.
    #[serde(default)]
    pub output_locations: Vec<String>,
    /// Allowed output file extensions (e.g. `.exe`, `.dll`). Empty permits any executable type.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_types: Vec<String>,
    /// When `true`, entries require an active developer-mode session and are revoked when it ends.
    #[serde(default)]
    pub requires_dev_mode: bool,
    /// Opt-in developer self-authorisation for unrecognised build outputs (default `false`).
    #[serde(default)]
    pub self_authorise_build_outputs: bool,
    /// Default/maximum retention mode for self-authorised build outputs.
    #[serde(default)]
    pub remember: SelfAuthoriseRemember,
    /// Whether self-authorisation prompts require multi-factor authentication.
    #[serde(default)]
    pub self_authorise_require_mfa: bool,
    /// Optional byte limit for uploading a forensic quarantine copy on self-authorisation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_authorise_quarantine_max_bytes: Option<u64>,
}

impl Default for EphemeralTrustPolicy {
    fn default() -> Self {
        Self {
            ttl_hours: DEFAULT_TTL_HOURS,
            sliding: false,
            max_lifetime_hours: DEFAULT_MAX_LIFETIME_HOURS,
            scope: EphemeralTrustScope::User,
            max_entries_per_user: DEFAULT_MAX_ENTRIES_PER_USER,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            require_same_path: false,
            output_locations: Vec::new(),
            output_types: Vec::new(),
            requires_dev_mode: false,
            self_authorise_build_outputs: false,
            remember: SelfAuthoriseRemember::ThisRun,
            self_authorise_require_mfa: false,
            self_authorise_quarantine_max_bytes: None,
        }
    }
}

/// Validation error for an invalid [`EphemeralTrustPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EphemeralTrustValidationError {
    /// `ttl_hours` is zero or exceeds [`MAX_TTL_HOURS`].
    InvalidTtlHours(u32),
    /// `max_lifetime_hours` is zero or exceeds [`MAX_TTL_HOURS`].
    InvalidMaxLifetimeHours(u32),
    /// `ttl_hours` exceeds `max_lifetime_hours`.
    TtlExceedsMaxLifetime {
        /// Configured TTL in hours.
        ttl_hours: u32,
        /// Configured maximum lifetime in hours.
        max_lifetime_hours: u32,
    },
    /// `max_entries_per_user` must be at least 1.
    ZeroMaxEntriesPerUser,
    /// `max_file_size_bytes` must be at least 1.
    ZeroMaxFileSizeBytes,
    /// An entry in `output_locations` is empty or whitespace-only.
    EmptyOutputLocation,
}

impl fmt::Display for EphemeralTrustValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTtlHours(h) => {
                write!(f, "ttl_hours {h} must be between 1 and {MAX_TTL_HOURS}")
            }
            Self::InvalidMaxLifetimeHours(h) => write!(
                f,
                "max_lifetime_hours {h} must be between 1 and {MAX_TTL_HOURS}"
            ),
            Self::TtlExceedsMaxLifetime {
                ttl_hours,
                max_lifetime_hours,
            } => write!(
                f,
                "ttl_hours ({ttl_hours}) cannot exceed max_lifetime_hours ({max_lifetime_hours})"
            ),
            Self::ZeroMaxEntriesPerUser => f.write_str("max_entries_per_user must be at least 1"),
            Self::ZeroMaxFileSizeBytes => f.write_str("max_file_size_bytes must be at least 1"),
            Self::EmptyOutputLocation => {
                f.write_str("output_locations must not contain empty paths")
            }
        }
    }
}

impl std::error::Error for EphemeralTrustValidationError {}

/// Severity of a policy lint finding for [`EphemeralTrustPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralTrustLintSeverity {
    /// Advisory warning about widened local trust surface.
    Warning,
}

/// Stable code identifying a policy lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralTrustLintCode {
    /// `scope = device` allows any local user on the device to run another user's build output.
    DeviceScopeWidensTrust,
    /// `self_authorise_build_outputs` is enabled.
    SelfAuthorisationEnabled,
    /// `output_locations` includes a temporary or overly broad root directory.
    OverlyBroadOutputLocation,
}

/// One policy lint finding produced by [`EphemeralTrustPolicy::lint`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EphemeralTrustLintFinding {
    /// Severity level.
    pub severity: EphemeralTrustLintSeverity,
    /// Stable lint identifier.
    pub code: EphemeralTrustLintCode,
    /// Human-readable explanation.
    pub message: String,
}

impl EphemeralTrustPolicy {
    /// Validates hard bounds on this ephemeral trust policy.
    ///
    /// # Errors
    ///
    /// Returns [`EphemeralTrustValidationError`] if any numeric bound or
    /// configured location is invalid.
    pub fn validate(&self) -> Result<(), EphemeralTrustValidationError> {
        if self.ttl_hours == 0 || self.ttl_hours > MAX_TTL_HOURS {
            return Err(EphemeralTrustValidationError::InvalidTtlHours(
                self.ttl_hours,
            ));
        }
        if self.max_lifetime_hours == 0 || self.max_lifetime_hours > MAX_TTL_HOURS {
            return Err(EphemeralTrustValidationError::InvalidMaxLifetimeHours(
                self.max_lifetime_hours,
            ));
        }
        if self.ttl_hours > self.max_lifetime_hours {
            return Err(EphemeralTrustValidationError::TtlExceedsMaxLifetime {
                ttl_hours: self.ttl_hours,
                max_lifetime_hours: self.max_lifetime_hours,
            });
        }
        if self.max_entries_per_user == 0 {
            return Err(EphemeralTrustValidationError::ZeroMaxEntriesPerUser);
        }
        if self.max_file_size_bytes == 0 {
            return Err(EphemeralTrustValidationError::ZeroMaxFileSizeBytes);
        }
        if self
            .output_locations
            .iter()
            .any(|loc| loc.trim().is_empty())
        {
            return Err(EphemeralTrustValidationError::EmptyOutputLocation);
        }
        Ok(())
    }

    /// Returns security-hygiene lint warnings for this policy.
    #[must_use]
    pub fn lint(&self) -> Vec<EphemeralTrustLintFinding> {
        let mut findings = Vec::new();
        if self.scope == EphemeralTrustScope::Device {
            findings.push(EphemeralTrustLintFinding {
                severity: EphemeralTrustLintSeverity::Warning,
                code: EphemeralTrustLintCode::DeviceScopeWidensTrust,
                message: "device scope permits any user on the same device to run ephemeral build outputs; prefer user scope".to_owned(),
            });
        }
        if self.self_authorise_build_outputs {
            findings.push(EphemeralTrustLintFinding {
                severity: EphemeralTrustLintSeverity::Warning,
                code: EphemeralTrustLintCode::SelfAuthorisationEnabled,
                message: "self_authorise_build_outputs is enabled; ensure prompt justification and forensic archiving are reviewed".to_owned(),
            });
        }
        for loc in &self.output_locations {
            let trimmed = loc.trim().replace('/', "\\").to_ascii_lowercase();
            let stripped = trimmed.trim_end_matches('\\');
            let is_drive_root = stripped.len() == 2
                && stripped.as_bytes()[1] == b':'
                && stripped.as_bytes()[0].is_ascii_alphabetic();
            let is_broad = stripped.is_empty()
                || is_drive_root
                || stripped == "%temp%"
                || stripped == "%tmp%"
                || stripped == "%userprofile%";
            if is_broad {
                findings.push(EphemeralTrustLintFinding {
                    severity: EphemeralTrustLintSeverity::Warning,
                    code: EphemeralTrustLintCode::OverlyBroadOutputLocation,
                    message: format!(
                        "output_location `{loc}` is overly broad for ephemeral build trust"
                    ),
                });
            }
        }
        findings
    }

    /// Computes initial `(expires_at, max_expires_at)` timestamps for a newly created entry.
    #[must_use]
    pub fn compute_expiry(&self, created_at: Timestamp) -> (Timestamp, Timestamp) {
        let ttl_secs = i64::from(self.ttl_hours.min(MAX_TTL_HOURS)) * SECONDS_PER_HOUR;
        let max_secs = i64::from(
            self.max_lifetime_hours
                .clamp(self.ttl_hours.min(MAX_TTL_HOURS), MAX_TTL_HOURS),
        ) * SECONDS_PER_HOUR;
        let expires_at = Timestamp(created_at.0.saturating_add(ttl_secs));
        let max_expires_at = Timestamp(created_at.0.saturating_add(max_secs));
        (expires_at, max_expires_at)
    }

    /// Computes the extended expiry timestamp when `sliding` is enabled, clamped
    /// to `max_expires_at`. Returns `None` if sliding is disabled or would not
    /// advance `current_expires_at`.
    #[must_use]
    pub fn compute_sliding_expiry(
        &self,
        now: Timestamp,
        current_expires_at: Timestamp,
        max_expires_at: Timestamp,
    ) -> Option<Timestamp> {
        if !self.sliding {
            return None;
        }
        let ttl_secs = i64::from(self.ttl_hours.min(MAX_TTL_HOURS)) * SECONDS_PER_HOUR;
        let extended = Timestamp(now.0.saturating_add(ttl_secs)).min(max_expires_at);
        (extended > current_expires_at).then_some(extended)
    }

    /// Returns `true` when `path` matches `output_types` (or when `output_types` is empty).
    #[must_use]
    pub fn matches_output_type(&self, path: &str) -> bool {
        if self.output_types.is_empty() {
            return true;
        }
        let lower = path.trim().to_ascii_lowercase();
        self.output_types.iter().any(|ext| {
            let norm = ext.trim().to_ascii_lowercase();
            let dotted = if norm.starts_with('.') {
                norm
            } else {
                format!(".{norm}")
            };
            lower.ends_with(&dotted)
        })
    }
}

/// Stable file-system object identifier `(volume, id)` for invalidation and indexing.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct FileId {
    /// Volume serial number.
    pub volume: u64,
    /// Volume-local file identifier (64-bit NTFS or 128-bit ReFS/inode).
    pub id: u128,
}

/// Identity of the compiler, linker, or builder process that produced an output.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BuilderProcess {
    /// Canonical path or binary identity of the builder process.
    pub identity: String,
    /// Lowercase SHA-256 hex digest of the builder executable.
    pub sha256: String,
    /// Verified code-signing publisher subject, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// One hash-scoped, provenance-bound, expiring local trust record (#168).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EphemeralTrustEntry {
    /// Lowercase SHA-256 hex digest of the full file bytes.
    pub sha256: String,
    /// Optional lowercase Authenticode SHA-256 hex digest for PE images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha256: Option<String>,
    /// File system volume and file identifier recorded after close.
    pub file_id: FileId,
    /// Normalised path where the output was produced or authorised.
    pub path: String,
    /// File size in bytes when hashed.
    pub size: u64,
    /// Process that wrote the file (or self-authorising context).
    pub builder_process: BuilderProcess,
    /// Root approved toolchain identifier (`"self_authorised"` for self-authorised outputs).
    pub builder_root_toolchain_id: String,
    /// Toolchain definition version at creation time; mismatches invalidate trust.
    pub toolchain_version: String,
    /// Process ancestry depth from the root toolchain (`0` for direct builder).
    pub depth: u16,
    /// Canonical SID of the user who ran the builder or self-authorised the file.
    pub user_sid: String,
    /// Enrolled local device identifier. Never valid across devices.
    pub device_id: String,
    /// UTC timestamp when the trust entry was created.
    pub created_at: Timestamp,
    /// UTC timestamp when the trust entry currently expires.
    pub expires_at: Timestamp,
    /// Hard upper bound UTC timestamp for sliding-TTL extension.
    pub max_expires_at: Timestamp,
    /// Developer-mode session identifier when bound to developer mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_mode_session_id: Option<String>,
    /// Whether this entry came from an approved toolchain or developer self-authorisation.
    pub source: EphemeralTrustSource,
}

impl EphemeralTrustEntry {
    /// Returns the effective expiry timestamp (`min(expires_at, max_expires_at)`).
    #[must_use]
    pub fn effective_expires_at(&self) -> Timestamp {
        self.expires_at.min(self.max_expires_at)
    }

    /// Returns `true` if the entry is expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        now >= self.effective_expires_at()
    }
}
