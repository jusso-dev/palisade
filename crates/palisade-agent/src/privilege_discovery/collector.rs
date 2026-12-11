//! Privilege discovery mode collector (#160).
//!
//! Passively records interactive processes launched with an administrative or
//! elevated token (`privilege.process_admin_token`), elevated OS components,
//! and UAC prompts / local-admin credential uses (`privilege.uac_prompt`).
//!
//! Command lines are scrubbed through the shared Palisade E18 redaction rules
//! before normalisation, deduplication, and batch upload. Memory and callback
//! CPU overhead are strictly bounded via per-second rate limiting and a fixed
//! cap on aggregated entries per upload interval.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::monitor::SensitivePrivilege;
use super::{
    EVENT_PROCESS_ADMIN_TOKEN, EVENT_UAC_PROMPT, ImageIdentity, MAX_PARENT_CHAIN_DEPTH,
    ParentProcessRef, scrub_secret_text,
};

/// Default upload interval in minutes.
pub const DEFAULT_UPLOAD_INTERVAL_MINUTES: u32 = 60;
/// Minimum permitted upload interval in minutes.
pub const MIN_UPLOAD_INTERVAL_MINUTES: u32 = 5;
/// Maximum permitted upload interval in minutes (24 hours).
pub const MAX_UPLOAD_INTERVAL_MINUTES: u32 = 1440;
/// Maximum duration of a discovery window in days (90 days).
pub const MAX_DISCOVERY_WINDOW_DAYS: i64 = 90;
/// Default maximum distinct aggregated process entries per batch.
pub const DEFAULT_MAX_AGGREGATED_ENTRIES: usize = 4096;
/// Default maximum UAC prompt records per batch.
pub const DEFAULT_MAX_UAC_EVENTS_PER_BATCH: usize = 2048;
/// Default maximum distinct standard (non-admin) process summaries per batch.
pub const DEFAULT_MAX_STANDARD_ENTRIES: usize = 4096;
/// Default per-second callback rate limit.
pub const DEFAULT_MAX_EVENTS_PER_SECOND: u32 = 250;

const SECS_PER_DAY: i64 = 86_400;

/// Known OS administrative components (MMC snap-ins, Control Panel applets,
/// and built-in system consoles).
const OS_COMPONENT_NAMES: &[&str] = &[
    "mmc.exe",
    "control.exe",
    "regedit.exe",
    "taskmgr.exe",
    "perfmon.exe",
    "resmon.exe",
    "msconfig.exe",
    "msinfo32.exe",
    "cleanmgr.exe",
    "dfrgui.exe",
    "compmgmtlauncher.exe",
    "computerdefaults.exe",
    "eventvwr.exe",
    "optionalfeatures.exe",
    "systempropertiesadvanced.exe",
    "systempropertiescomputername.exe",
    "systempropertieshardware.exe",
    "systempropertiesprotection.exe",
    "systempropertiesremote.exe",
    "sdclt.exe",
    "rstrui.exe",
    "bcdedit.exe",
    "diskpart.exe",
    "netsh.exe",
    "sc.exe",
    "pnputil.exe",
    "dism.exe",
    "sfc.exe",
    "wevtutil.exe",
    "auditpol.exe",
    "secedit.exe",
    "gpupdate.exe",
    "gpresult.exe",
    "wbadmin.exe",
];

/// OS component extensions matched on command lines (MMC snap-ins and Control Panel applets).
const OS_COMPONENT_CMDLINE_SUFFIXES: &[&str] = &[".msc", ".cpl"];

/// Validation error for [`DiscoveryConfig`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryConfigError {
    /// Discovery is enabled without an `end_time_secs` in the future.
    MissingOrExpiredEndTime,
    /// Configured `end_time_secs` exceeds the 90-day maximum discovery window.
    WindowExceedsMaxDays {
        /// Maximum permitted days.
        max_days: i64,
    },
    /// `upload_interval_minutes` is outside `[5, 1440]`.
    InvalidUploadInterval {
        /// Supplied interval.
        minutes: u32,
    },
    /// Capacity limit is zero.
    ZeroCapacity(&'static str),
}

impl fmt::Display for DiscoveryConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOrExpiredEndTime => {
                write!(f, "discovery end_time_secs must be set in the future")
            }
            Self::WindowExceedsMaxDays { max_days } => {
                write!(f, "discovery window cannot exceed {max_days} days")
            }
            Self::InvalidUploadInterval { minutes } => write!(
                f,
                "upload_interval_minutes ({minutes}) must be between {MIN_UPLOAD_INTERVAL_MINUTES} and {MAX_UPLOAD_INTERVAL_MINUTES}"
            ),
            Self::ZeroCapacity(field) => write!(f, "{field} must be greater than zero"),
        }
    }
}

impl std::error::Error for DiscoveryConfigError {}

/// Matcher entry for excluding noisy background or OS-maintenance processes
/// from privilege discovery.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseExclusion {
    /// Human-readable label for the exclusion (for example `os-maintenance`).
    pub name: String,
    /// Optional case-insensitive filename match (`original_filename` or basename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Optional case-insensitive path prefix (normalised with backslashes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Optional case-insensitive publisher match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Optional case-insensitive product match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Optional case-insensitive substring match against the redacted command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_contains: Option<String>,
}

impl NoiseExclusion {
    /// Returns `true` if all populated predicates on this exclusion match the observation.
    /// An exclusion with no predicates set never matches (fail closed).
    #[must_use]
    pub fn matches(&self, image: &ImageIdentity, cmdline_redacted: &str) -> bool {
        let has_any = self.file_name.is_some()
            || self.path_prefix.is_some()
            || self.publisher.is_some()
            || self.product.is_some()
            || self.cmdline_contains.is_some();
        if !has_any {
            return false;
        }
        if let Some(expected) = &self.file_name
            && !image.file_name().eq_ignore_ascii_case(expected.trim())
        {
            return false;
        }
        if let Some(prefix) = &self.path_prefix {
            let norm_path = image.path.replace('/', "\\").to_ascii_lowercase();
            let norm_prefix = prefix.trim().replace('/', "\\").to_ascii_lowercase();
            if !norm_path.starts_with(&norm_prefix) {
                return false;
            }
        }
        if let Some(pub_expected) = &self.publisher {
            let ok = image
                .publisher
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(pub_expected.trim()));
            if !ok {
                return false;
            }
        }
        if let Some(prod_expected) = &self.product {
            let ok = image
                .product
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(prod_expected.trim()));
            if !ok {
                return false;
            }
        }
        if let Some(needle) = &self.cmdline_contains
            && !cmdline_redacted
                .to_ascii_lowercase()
                .contains(&needle.trim().to_ascii_lowercase())
        {
            return false;
        }
        true
    }
}

/// Policy configuration for privilege discovery mode (`elevation.discovery`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Whether privilege discovery is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// UTC epoch seconds when discovery automatically stops (required when enabled; max 90 days).
    #[serde(default)]
    pub end_time_secs: Option<i64>,
    /// Target computer group IDs or names; empty applies to all endpoints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Optional allowlist of user SIDs or usernames to observe; empty means all users.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_users: Vec<String>,
    /// User SIDs or usernames excluded from discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_users: Vec<String>,
    /// Batch upload interval in minutes (default 60, minimum 5).
    #[serde(default = "default_upload_interval")]
    pub upload_interval_minutes: u32,
    /// Noise exclusion matcher group (for example known OS maintenance tasks).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<NoiseExclusion>,
    /// Bounded cap on distinct aggregated admin-process entries per batch.
    #[serde(default = "default_max_aggregated")]
    pub max_aggregated_entries: usize,
    /// Bounded cap on UAC prompt records per batch.
    #[serde(default = "default_max_uac")]
    pub max_uac_events_per_batch: usize,
    /// Bounded cap on distinct standard-process summaries per batch.
    #[serde(default = "default_max_standard")]
    pub max_standard_entries: usize,
    /// Per-second rate limit applied on the process-notification callback path.
    #[serde(default = "default_max_eps")]
    pub max_events_per_second: u32,
}

const fn default_upload_interval() -> u32 {
    DEFAULT_UPLOAD_INTERVAL_MINUTES
}

const fn default_max_aggregated() -> usize {
    DEFAULT_MAX_AGGREGATED_ENTRIES
}

const fn default_max_uac() -> usize {
    DEFAULT_MAX_UAC_EVENTS_PER_BATCH
}

const fn default_max_standard() -> usize {
    DEFAULT_MAX_STANDARD_ENTRIES
}

const fn default_max_eps() -> u32 {
    DEFAULT_MAX_EVENTS_PER_SECOND
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            end_time_secs: None,
            targets: Vec::new(),
            include_users: Vec::new(),
            exclude_users: Vec::new(),
            upload_interval_minutes: DEFAULT_UPLOAD_INTERVAL_MINUTES,
            exclusions: Vec::new(),
            max_aggregated_entries: DEFAULT_MAX_AGGREGATED_ENTRIES,
            max_uac_events_per_batch: DEFAULT_MAX_UAC_EVENTS_PER_BATCH,
            max_standard_entries: DEFAULT_MAX_STANDARD_ENTRIES,
            max_events_per_second: DEFAULT_MAX_EVENTS_PER_SECOND,
        }
    }
}

impl DiscoveryConfig {
    /// Validates the discovery configuration against the current UTC timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryConfigError`] if the window is missing/expired/too long
    /// or if bounds are out of range.
    pub fn validate(&self, now_secs: i64) -> Result<(), DiscoveryConfigError> {
        if !(MIN_UPLOAD_INTERVAL_MINUTES..=MAX_UPLOAD_INTERVAL_MINUTES)
            .contains(&self.upload_interval_minutes)
        {
            return Err(DiscoveryConfigError::InvalidUploadInterval {
                minutes: self.upload_interval_minutes,
            });
        }
        if self.max_aggregated_entries == 0 {
            return Err(DiscoveryConfigError::ZeroCapacity("max_aggregated_entries"));
        }
        if self.max_uac_events_per_batch == 0 {
            return Err(DiscoveryConfigError::ZeroCapacity(
                "max_uac_events_per_batch",
            ));
        }
        if self.max_standard_entries == 0 {
            return Err(DiscoveryConfigError::ZeroCapacity("max_standard_entries"));
        }
        if self.max_events_per_second == 0 {
            return Err(DiscoveryConfigError::ZeroCapacity("max_events_per_second"));
        }
        if self.enabled {
            let end = self
                .end_time_secs
                .ok_or(DiscoveryConfigError::MissingOrExpiredEndTime)?;
            if end <= now_secs {
                return Err(DiscoveryConfigError::MissingOrExpiredEndTime);
            }
            let max_end = now_secs.saturating_add(MAX_DISCOVERY_WINDOW_DAYS * SECS_PER_DAY);
            if end > max_end {
                return Err(DiscoveryConfigError::WindowExceedsMaxDays {
                    max_days: MAX_DISCOVERY_WINDOW_DAYS,
                });
            }
        }
        Ok(())
    }

    /// Returns `true` if discovery is active at `now_secs` for an endpoint
    /// belonging to `endpoint_groups`.
    #[must_use]
    pub fn is_active(&self, now_secs: i64, endpoint_groups: &[String]) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(end) = self.end_time_secs else {
            return false;
        };
        if now_secs > end {
            return false;
        }
        if self.targets.is_empty() {
            return true;
        }
        self.targets.iter().any(|t| {
            endpoint_groups
                .iter()
                .any(|g| g.eq_ignore_ascii_case(t.trim()))
        })
    }

    /// Returns `true` if the user (`user_sid`, `user_name`) is in scope for discovery.
    #[must_use]
    pub fn user_in_scope(&self, user_sid: &str, user_name: &str) -> bool {
        let matches_any = |list: &[String]| {
            list.iter().any(|entry| {
                let pat = entry.trim();
                !pat.is_empty()
                    && (pat.eq_ignore_ascii_case(user_sid) || pat.eq_ignore_ascii_case(user_name))
            })
        };
        if !self.include_users.is_empty() && !matches_any(&self.include_users) {
            return false;
        }
        !matches_any(&self.exclude_users)
    }
}

/// How an observed process obtained its administrative or elevated token.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ElevationSource {
    /// Elevated via UAC consent prompt (admin-approval user clicked Yes).
    UacConsent,
    /// Elevated via UAC over-the-shoulder / credential prompt.
    UacCredentials,
    /// Launched with `runas` or explicit secondary credentials.
    Runas,
    /// Elevated through the Palisade elevation broker.
    PalisadeBroker,
    /// Running inside a temporary session-admin grant.
    SessionAdmin,
    /// Inherited elevated token from an elevated parent process.
    Inherited,
    /// Source could not be determined.
    #[default]
    Unknown,
}

/// Windows token elevation type (`TOKEN_ELEVATION_TYPE`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TokenElevationType {
    /// `TokenElevationTypeFull`: split token with elevated privileges active.
    Full,
    /// `TokenElevationTypeLimited`: split token running with standard privileges.
    Limited,
    /// `TokenElevationTypeDefault`: non-split token (standard user or built-in admin).
    #[default]
    Default,
}

/// Requested execution level declared in the PE application manifest.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RequestedExecutionLevel {
    /// `asInvoker`.
    AsInvoker,
    /// `highestAvailable`.
    HighestAvailable,
    /// `requireAdministrator`.
    RequireAdministrator,
    /// Manifest absent or unreadable.
    #[default]
    Unknown,
}

/// Process integrity level.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityLevel {
    /// Untrusted integrity (`S-1-16-0`).
    Untrusted,
    /// Low integrity (`S-1-16-4096`).
    Low,
    /// Medium integrity (`S-1-16-8192`).
    #[default]
    Medium,
    /// Medium-Plus integrity (`S-1-16-8448`).
    MediumPlus,
    /// High integrity (`S-1-16-12288`).
    High,
    /// System integrity (`S-1-16-16384`).
    System,
    /// Protected-process integrity (`S-1-16-20480`).
    Protected,
}

/// Logon session kind for a launched process.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SessionType {
    /// Local interactive desktop session.
    Interactive,
    /// Remote desktop / terminal services interactive session.
    RemoteInteractive,
    /// Non-interactive Windows service session (Session 0).
    Service,
    /// Batch, network, or scheduled non-interactive session.
    NonInteractive,
    /// Session type could not be determined.
    #[default]
    Unknown,
}

impl SessionType {
    /// Returns `true` for interactive or remote-interactive user sessions.
    #[must_use]
    pub const fn is_interactive(self) -> bool {
        matches!(self, Self::Interactive | Self::RemoteInteractive)
    }
}

/// Raw process-start observation fed from ETW Kernel-Process or the driver notify callback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTokenObservation {
    /// UTC epoch seconds when the process started.
    pub timestamp_secs: i64,
    /// Launched executable identity.
    pub image: ImageIdentity,
    /// Raw process command line (redacted immediately before storage).
    pub cmdline: String,
    /// Ancestor chain ordered closest-parent first (truncated to 3 levels).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_chain: Vec<ParentProcessRef>,
    /// Launching user's canonical SID.
    pub user_sid: String,
    /// Launching user's display or `DOMAIN\name`.
    pub user_name: String,
    /// Session type of the process.
    pub session_type: SessionType,
    /// Whether the token contains an enabled `Administrators` group (`S-1-5-32-544`).
    pub has_enabled_admins_group: bool,
    /// Process token integrity level.
    pub integrity_level: IntegrityLevel,
    /// High-risk privileges enabled on the token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub high_risk_privileges: Vec<SensitivePrivilege>,
    /// True if launched by `SYSTEM` or as a Windows service (excluded from user discovery).
    pub is_system_service: bool,
    /// How the process gained elevation.
    pub elevation_source: ElevationSource,
    /// Windows token elevation type.
    pub token_elevation_type: TokenElevationType,
    /// Manifest `requestedExecutionLevel`.
    pub requested_execution_level: RequestedExecutionLevel,
    /// Explicit OS-component override (also auto-detected via [`detect_os_component`]).
    #[serde(default)]
    pub is_os_component: bool,
}

impl ProcessTokenObservation {
    /// Returns `true` if this observation qualifies as an interactive
    /// administrative/elevated launch (`privilege.process_admin_token`).
    #[must_use]
    pub fn is_admin_token_launch(&self) -> bool {
        if self.is_system_service || !self.session_type.is_interactive() {
            return false;
        }
        self.has_enabled_admins_group
            || self.integrity_level >= IntegrityLevel::High
            || !self.high_risk_privileges.is_empty()
    }
}

/// Kind of UAC elevation prompt observed on the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UacPromptKind {
    /// Consent prompt for an admin-approval user (Yes/No).
    Consent,
    /// Credential prompt requiring username and password.
    Credentials,
    /// Over-the-shoulder elevation where a different admin authenticates.
    OverTheShoulder,
}

/// Outcome of an observed UAC prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UacPromptOutcome {
    /// User approved the elevation.
    Approved,
    /// User denied or failed authentication.
    Denied,
    /// Prompt was cancelled.
    Cancelled,
    /// Prompt timed out.
    TimedOut,
}

/// Raw UAC prompt or elevation request observed on the endpoint (`privilege.uac_prompt`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacPromptObservation {
    /// UTC epoch seconds of the prompt.
    pub timestamp_secs: i64,
    /// Target executable requesting elevation.
    pub target_image: ImageIdentity,
    /// Raw command line (redacted immediately before storage).
    pub cmdline: String,
    /// Requesting user SID.
    pub user_sid: String,
    /// Requesting user name.
    pub user_name: String,
    /// Consent vs credentials vs over-the-shoulder.
    pub prompt_kind: UacPromptKind,
    /// Prompt outcome.
    pub outcome: UacPromptOutcome,
    /// Account name supplied in a credential prompt, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_account: Option<String>,
    /// Whether local-admin credentials were used to satisfy the prompt.
    #[serde(default)]
    pub is_local_admin_credential: bool,
}

/// Redacted, upload-ready UAC prompt record (`privilege.uac_prompt`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UacPromptRecord {
    /// Event type (`privilege.uac_prompt`).
    pub event_type: String,
    /// UTC epoch seconds of the prompt.
    pub timestamp_secs: i64,
    /// Target executable identity.
    pub target_image: ImageIdentity,
    /// Redacted command line.
    pub cmdline_redacted: String,
    /// Requesting user SID.
    pub user_sid: String,
    /// Requesting user name.
    pub user_name: String,
    /// Consent vs credentials vs over-the-shoulder.
    pub prompt_kind: UacPromptKind,
    /// Prompt outcome.
    pub outcome: UacPromptOutcome,
    /// Credential account used, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_account: Option<String>,
    /// Whether local-admin credentials were used.
    pub is_local_admin_credential: bool,
    /// Derived elevation source.
    pub elevation_source: ElevationSource,
}

/// Deduplicated batch record for an interactive admin/elevated process launch
/// (`privilege.process_admin_token`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedProcessRecord {
    /// Event type (`privilege.process_admin_token`).
    pub event_type: String,
    /// Executable identity.
    pub image: ImageIdentity,
    /// Normalised, redacted command line used for deduplication.
    pub cmdline_normalised: String,
    /// Representative redacted command line sample.
    pub sample_cmdline: String,
    /// Ancestor chain (at most 3 levels).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_chain: Vec<ParentProcessRef>,
    /// Launching user SID.
    pub user_sid: String,
    /// Launching user display name.
    pub user_name: String,
    /// Session type.
    pub session_type: SessionType,
    /// How elevation was obtained.
    pub elevation_source: ElevationSource,
    /// Windows token elevation type.
    pub token_elevation_type: TokenElevationType,
    /// Manifest requested execution level.
    pub requested_execution_level: RequestedExecutionLevel,
    /// Whether this binary or snap-in is a built-in OS administrative component.
    pub is_os_component: bool,
    /// Observed high-risk token privileges across launches in this interval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub high_risk_privileges: Vec<SensitivePrivilege>,
    /// Number of launches aggregated into this entry during the interval.
    pub count: u64,
    /// Earliest launch timestamp in this interval (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// Most recent launch timestamp in this interval (UTC epoch seconds).
    pub last_seen_secs: i64,
}

/// Deduplicated summary of a non-admin (standard-user) application observed
/// during the discovery window, enabling the server dashboard to split
/// new-apps-first-seen into admin-rights-detected vs standard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandardProcessSummary {
    /// Executable identity.
    pub image: ImageIdentity,
    /// Launching user SID.
    pub user_sid: String,
    /// Launching user name.
    pub user_name: String,
    /// Manifest requested execution level.
    pub requested_execution_level: RequestedExecutionLevel,
    /// Launch count during the interval.
    pub count: u64,
    /// Earliest launch timestamp in this interval (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// Most recent launch timestamp in this interval (UTC epoch seconds).
    pub last_seen_secs: i64,
}

/// Batch upload payload produced by [`DiscoveryCollector::flush`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryUploadBatch {
    /// Unique endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Start of the aggregation window (UTC epoch seconds).
    pub window_start_secs: i64,
    /// End of the aggregation window (UTC epoch seconds).
    pub window_end_secs: i64,
    /// Aggregated elevated/admin process launches (`privilege.process_admin_token`).
    #[serde(default)]
    pub admin_processes: Vec<AggregatedProcessRecord>,
    /// Aggregated non-admin process launches for new-app split dashboards.
    #[serde(default)]
    pub standard_processes: Vec<StandardProcessSummary>,
    /// Observed UAC prompts and local-admin credential uses (`privilege.uac_prompt`).
    #[serde(default)]
    pub uac_prompts: Vec<UacPromptRecord>,
    /// Observations dropped due to bounded capacity caps in this interval.
    pub dropped_overflow: u64,
    /// Observations dropped due to the per-second callback rate limit.
    pub dropped_rate_limited: u64,
}

impl DiscoveryUploadBatch {
    /// Returns `true` when there are no records to upload.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.admin_processes.is_empty()
            && self.standard_processes.is_empty()
            && self.uac_prompts.is_empty()
    }
}

/// Redacts credentials, passwords, bearer/API tokens, and private keys from a
/// command line before local aggregation or server upload.
#[must_use]
pub fn redact_cmdline(raw: &str) -> String {
    scrub_secret_text(raw)
}

/// Normalises an already-redacted command line so repeated invocations with
/// differing whitespace, casing on the executable path, or volatile GUIDs/temp
/// filenames aggregate under one deduplication key.
#[must_use]
pub fn normalize_cmdline(redacted: &str) -> String {
    const MARKER: &str = palisade_policy::trace::privacy::REDACTED;
    let mut parts = Vec::new();
    for (idx, token) in redacted.split_whitespace().enumerate() {
        let cleaned = token.trim_matches('"');
        if idx == 0 {
            parts.push(cleaned.replace('/', "\\").to_ascii_lowercase());
        } else if looks_like_guid(cleaned) {
            parts.push("<guid>".to_owned());
        } else if let Some(prefix) = cleaned.strip_suffix(MARKER)
            && looks_like_guid(prefix)
        {
            parts.push(format!("<guid> {MARKER}"));
        } else {
            parts.push(token.to_owned());
        }
    }
    parts.join(" ")
}

fn looks_like_guid(s: &str) -> bool {
    let trimmed = s.trim_matches(['{', '}']);
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => *b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

/// Detects whether an image/command line represents a built-in OS administrative
/// component (such as an MMC snap-in, Control Panel item, or system management
/// console).
#[must_use]
pub fn detect_os_component(image: &ImageIdentity, cmdline_redacted: &str) -> bool {
    let fname = image.file_name().to_ascii_lowercase();
    if OS_COMPONENT_NAMES.contains(&fname.as_str()) {
        return true;
    }
    let lower_cmd = cmdline_redacted.to_ascii_lowercase();
    lower_cmd.split_whitespace().any(|tok| {
        let clean = tok.trim_matches(['"', '\'']);
        OS_COMPONENT_CMDLINE_SUFFIXES
            .iter()
            .any(|sfx| clean.ends_with(sfx))
    })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AdminDedupKey {
    identity_key: String,
    user_sid_lower: String,
    cmdline_normalised: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StandardDedupKey {
    identity_key: String,
    user_sid_lower: String,
}

/// Stateful, bounded privilege discovery collector for a single endpoint.
#[derive(Debug)]
pub struct DiscoveryCollector {
    config: DiscoveryConfig,
    endpoint_groups: Vec<String>,
    window_start_secs: i64,
    admin_entries: BTreeMap<AdminDedupKey, AggregatedProcessRecord>,
    standard_entries: BTreeMap<StandardDedupKey, StandardProcessSummary>,
    uac_prompts: Vec<UacPromptRecord>,
    dropped_overflow: u64,
    dropped_rate_limited: u64,
    rate_window_sec: i64,
    rate_window_count: u32,
}

impl DiscoveryCollector {
    /// Creates a new collector with the validated `config` and `endpoint_groups`.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryConfigError`] if `config` fails validation at `now_secs`.
    pub fn new(
        config: DiscoveryConfig,
        endpoint_groups: Vec<String>,
        now_secs: i64,
    ) -> Result<Self, DiscoveryConfigError> {
        config.validate(now_secs)?;
        Ok(Self {
            config,
            endpoint_groups,
            window_start_secs: now_secs,
            admin_entries: BTreeMap::new(),
            standard_entries: BTreeMap::new(),
            uac_prompts: Vec::new(),
            dropped_overflow: 0,
            dropped_rate_limited: 0,
            rate_window_sec: now_secs,
            rate_window_count: 0,
        })
    }

    /// Returns the active [`DiscoveryConfig`].
    #[must_use]
    pub const fn config(&self) -> &DiscoveryConfig {
        &self.config
    }

    /// Returns the number of distinct aggregated admin entries currently buffered.
    #[must_use]
    pub fn buffered_admin_entries(&self) -> usize {
        self.admin_entries.len()
    }

    /// Returns the number of buffered UAC prompt records.
    #[must_use]
    pub fn buffered_uac_prompts(&self) -> usize {
        self.uac_prompts.len()
    }

    /// Returns `true` when the configured upload interval has elapsed since the
    /// current batch window began.
    #[must_use]
    pub fn should_flush(&self, now_secs: i64) -> bool {
        let interval_secs = i64::from(self.config.upload_interval_minutes).saturating_mul(60);
        now_secs.saturating_sub(self.window_start_secs) >= interval_secs
    }

    fn allow_rate(&mut self, ts_secs: i64) -> bool {
        if ts_secs != self.rate_window_sec {
            self.rate_window_sec = ts_secs;
            self.rate_window_count = 0;
        }
        if self.rate_window_count >= self.config.max_events_per_second {
            self.dropped_rate_limited = self.dropped_rate_limited.saturating_add(1);
            return false;
        }
        self.rate_window_count = self.rate_window_count.saturating_add(1);
        true
    }

    /// Processes a process-start observation.
    ///
    /// Interactive admin/elevated processes are aggregated into
    /// `privilege.process_admin_token` records; interactive standard-user
    /// processes are recorded into `standard_processes` so dashboards can split
    /// newly discovered apps by admin-rights-detected vs standard.
    ///
    /// Returns `true` if the observation was recorded (not filtered, excluded,
    /// rate-limited, or dropped for capacity).
    pub fn observe_process(&mut self, obs: &ProcessTokenObservation) -> bool {
        if !self
            .config
            .is_active(obs.timestamp_secs, &self.endpoint_groups)
        {
            return false;
        }
        if obs.is_system_service || !obs.session_type.is_interactive() {
            return false;
        }
        if !self.config.user_in_scope(&obs.user_sid, &obs.user_name) {
            return false;
        }
        if !self.allow_rate(obs.timestamp_secs) {
            return false;
        }

        let redacted = redact_cmdline(&obs.cmdline);
        if self
            .config
            .exclusions
            .iter()
            .any(|ex| ex.matches(&obs.image, &redacted))
        {
            return false;
        }

        if obs.is_admin_token_launch() {
            let cmdline_normalised = normalize_cmdline(&redacted);
            let key = AdminDedupKey {
                identity_key: obs.image.canonical_identity_key(),
                user_sid_lower: obs.user_sid.to_ascii_lowercase(),
                cmdline_normalised: cmdline_normalised.clone(),
            };

            if let Some(existing) = self.admin_entries.get_mut(&key) {
                existing.count = existing.count.saturating_add(1);
                existing.first_seen_secs = existing.first_seen_secs.min(obs.timestamp_secs);
                existing.last_seen_secs = existing.last_seen_secs.max(obs.timestamp_secs);
                let mut privs: BTreeSet<SensitivePrivilege> =
                    existing.high_risk_privileges.iter().copied().collect();
                privs.extend(obs.high_risk_privileges.iter().copied());
                existing.high_risk_privileges = privs.into_iter().collect();
                return true;
            }

            if self.admin_entries.len() >= self.config.max_aggregated_entries {
                self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                return false;
            }

            let is_os = obs.is_os_component || detect_os_component(&obs.image, &redacted);
            let parent_chain: Vec<ParentProcessRef> = obs
                .parent_chain
                .iter()
                .take(MAX_PARENT_CHAIN_DEPTH)
                .cloned()
                .collect();
            let privs: Vec<SensitivePrivilege> = obs
                .high_risk_privileges
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();

            self.admin_entries.insert(
                key,
                AggregatedProcessRecord {
                    event_type: EVENT_PROCESS_ADMIN_TOKEN.to_owned(),
                    image: obs.image.clone(),
                    cmdline_normalised,
                    sample_cmdline: redacted,
                    parent_chain,
                    user_sid: obs.user_sid.clone(),
                    user_name: obs.user_name.clone(),
                    session_type: obs.session_type,
                    elevation_source: obs.elevation_source,
                    token_elevation_type: obs.token_elevation_type,
                    requested_execution_level: obs.requested_execution_level,
                    is_os_component: is_os,
                    high_risk_privileges: privs,
                    count: 1,
                    first_seen_secs: obs.timestamp_secs,
                    last_seen_secs: obs.timestamp_secs,
                },
            );
            true
        } else {
            let key = StandardDedupKey {
                identity_key: obs.image.canonical_identity_key(),
                user_sid_lower: obs.user_sid.to_ascii_lowercase(),
            };
            if let Some(existing) = self.standard_entries.get_mut(&key) {
                existing.count = existing.count.saturating_add(1);
                existing.first_seen_secs = existing.first_seen_secs.min(obs.timestamp_secs);
                existing.last_seen_secs = existing.last_seen_secs.max(obs.timestamp_secs);
                return true;
            }
            if self.standard_entries.len() >= self.config.max_standard_entries {
                self.dropped_overflow = self.dropped_overflow.saturating_add(1);
                return false;
            }
            self.standard_entries.insert(
                key,
                StandardProcessSummary {
                    image: obs.image.clone(),
                    user_sid: obs.user_sid.clone(),
                    user_name: obs.user_name.clone(),
                    requested_execution_level: obs.requested_execution_level,
                    count: 1,
                    first_seen_secs: obs.timestamp_secs,
                    last_seen_secs: obs.timestamp_secs,
                },
            );
            true
        }
    }

    /// Records an observed UAC prompt or elevation request (`privilege.uac_prompt`).
    ///
    /// Returns `true` if the prompt was recorded.
    pub fn observe_uac_prompt(&mut self, obs: &UacPromptObservation) -> bool {
        if !self
            .config
            .is_active(obs.timestamp_secs, &self.endpoint_groups)
        {
            return false;
        }
        if !self.config.user_in_scope(&obs.user_sid, &obs.user_name) {
            return false;
        }
        if !self.allow_rate(obs.timestamp_secs) {
            return false;
        }
        let redacted = redact_cmdline(&obs.cmdline);
        if self
            .config
            .exclusions
            .iter()
            .any(|ex| ex.matches(&obs.target_image, &redacted))
        {
            return false;
        }
        if self.uac_prompts.len() >= self.config.max_uac_events_per_batch {
            self.dropped_overflow = self.dropped_overflow.saturating_add(1);
            return false;
        }
        let elevation_source = match obs.prompt_kind {
            UacPromptKind::Consent => ElevationSource::UacConsent,
            UacPromptKind::Credentials | UacPromptKind::OverTheShoulder => {
                ElevationSource::UacCredentials
            }
        };
        self.uac_prompts.push(UacPromptRecord {
            event_type: EVENT_UAC_PROMPT.to_owned(),
            timestamp_secs: obs.timestamp_secs,
            target_image: obs.target_image.clone(),
            cmdline_redacted: redacted,
            user_sid: obs.user_sid.clone(),
            user_name: obs.user_name.clone(),
            prompt_kind: obs.prompt_kind,
            outcome: obs.outcome,
            credential_account: obs.credential_account.clone(),
            is_local_admin_credential: obs.is_local_admin_credential,
            elevation_source,
        });
        true
    }

    /// Drains all buffered discovery records into a [`DiscoveryUploadBatch`] and
    /// resets the window start to `now_secs`.
    #[must_use]
    pub fn flush(
        &mut self,
        host_id: impl Into<String>,
        hostname: impl Into<String>,
        now_secs: i64,
    ) -> DiscoveryUploadBatch {
        let admin_processes = std::mem::take(&mut self.admin_entries)
            .into_values()
            .collect();
        let standard_processes = std::mem::take(&mut self.standard_entries)
            .into_values()
            .collect();
        let uac_prompts = std::mem::take(&mut self.uac_prompts);
        let dropped_overflow = std::mem::replace(&mut self.dropped_overflow, 0);
        let dropped_rate_limited = std::mem::replace(&mut self.dropped_rate_limited, 0);
        let window_start_secs = std::mem::replace(&mut self.window_start_secs, now_secs);

        DiscoveryUploadBatch {
            host_id: host_id.into(),
            hostname: hostname.into(),
            window_start_secs,
            window_end_secs: now_secs,
            admin_processes,
            standard_processes,
            uac_prompts,
            dropped_overflow,
            dropped_rate_limited,
        }
    }
}
