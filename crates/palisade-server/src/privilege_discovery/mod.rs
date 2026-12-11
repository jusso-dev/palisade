//! Server-side privilege discovery, privilege monitoring rollups, local-admin
//! inventory reports, and elevation rule recommendations (#160).
//!
//! - [`store`]: Tenant-scoped ingestion, rollup tables, Applications / Endpoints
//!   / Users drill-down views, hide/unhide suppression, new-apps-first-seen
//!   dashboards (split by admin-rights-detected vs standard), and local-admin
//!   inventory / backup snapshot reports.
//! - [`recommend`]: Minimum-rights remediation analysis and automatic draft
//!   elevation rule recommendations (preferring publisher+product+version over
//!   hash, suggesting `reduced_admin` or brokered service/content rules for
//!   narrow monitoring needs, flagging LOLBins for review without elevation,
//!   and never generating path-only rules).
//! - [`routes`]: REST API mounted under `/api/v1/privilege-discovery/...` with
//!   explicit RBAC permissions and admin audit logging.

#![forbid(unsafe_code)]

pub mod recommend;
pub mod routes;
pub mod store;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use recommend::{
    DraftRuleMatch, DraftRuleSpec, ElevationProfile, ElevationRuleProposal, ProposalAction,
    RecommendationThresholds, RuleMatchOverride, build_policy_rule, derive_minimum_rights,
    generate_proposal_for_app, generate_recommendations, is_lolbin,
};
pub use store::{
    AdminHostRow, AdminInventoryReport, AdminUserSummary, AppEndpointBreakdown,
    AppMonitoringSummary, AppUserBreakdown, ApplicationDrilldown, ApplicationFilter,
    ApplicationRecord, ApplicationSummary, BackupBundleReport, ConfigError, EndpointDrilldown,
    EndpointSummary, HiddenApplicationEntry, NewAppEntry, NewAppsDashboard,
    PrivilegeDiscoveryStore, UserDrilldown, UserGroupMembership, UserSummary,
};

/// Default batch upload interval in minutes.
pub const DEFAULT_UPLOAD_INTERVAL_MINUTES: u32 = 60;
/// Minimum batch upload interval in minutes.
pub const MIN_UPLOAD_INTERVAL_MINUTES: u32 = 5;
/// Maximum batch upload interval in minutes.
pub const MAX_UPLOAD_INTERVAL_MINUTES: u32 = 1440;
/// Maximum discovery window duration in days.
pub const MAX_DISCOVERY_WINDOW_DAYS: i64 = 90;
/// Default monitoring retention in days.
pub const DEFAULT_RETENTION_DAYS: u16 = 30;
/// Default max monitoring records per process.
pub const DEFAULT_MAX_RECORDS_PER_PROCESS: usize = 500;

/// Identity metadata for an executable or OS component image.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct ImageIdentity {
    /// Full file path on disk.
    pub path: String,
    /// Lowercase hex SHA-256 digest of the file, when computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified Authenticode publisher / signer CN, when signed and trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE version-resource `ProductName`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// PE version-resource `FileVersion`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// PE version-resource `OriginalFileName`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// Coarse file type (`exe`, `msi`, `dll`, `script`, `cpl`, `msc`, `other`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_type: Option<String>,
}

impl ImageIdentity {
    /// Returns the base filename from `original_filename` or `path`.
    #[must_use]
    pub fn file_name(&self) -> &str {
        if let Some(orig) = self
            .original_filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return orig;
        }
        self.path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.path)
    }

    /// Canonical grouping key: `(publisher, product)` when signed with product,
    /// else SHA-256 digest, else normalised path.
    #[must_use]
    pub fn canonical_app_key(&self) -> String {
        if let (Some(pub_cn), Some(prod)) = (
            self.publisher
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            self.product
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            return format!(
                "pub:{}:{}",
                pub_cn.to_ascii_lowercase(),
                prod.to_ascii_lowercase()
            );
        }
        if let Some(hash) = self
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return format!("sha256:{}", hash.to_ascii_lowercase());
        }
        format!("path:{}", self.path.replace('/', "\\").to_ascii_lowercase())
    }
}

/// Ancestor process entry (up to 3 levels).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct ParentProcessRef {
    /// Ancestor PID.
    pub pid: u32,
    /// Ancestor image path.
    pub path: String,
    /// Ancestor SHA-256 digest, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Ancestor verified publisher, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

/// Matcher entry for noise exclusions in discovery mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NoiseExclusion {
    /// Exclusion label.
    pub name: String,
    /// Optional filename filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Optional path prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Optional publisher filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Optional product filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Optional command-line substring filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_contains: Option<String>,
}

/// Collection mode for privilege monitoring.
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
#[serde(rename_all = "snake_case")]
pub enum PrivilegeMonitoringMode {
    /// Monitoring disabled.
    #[default]
    Off,
    /// Per-process category counts and target summaries.
    Summary,
    /// Per-process unique operation set.
    Unique,
    /// Individual activity events up to `max_records_per_process`.
    All,
}

/// Tenant-level configuration for privilege discovery and privilege monitoring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiscoveryPolicyConfig {
    /// Whether privilege discovery is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Discovery window end timestamp (UTC epoch seconds; required when enabled, max 90 days).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_time_secs: Option<i64>,
    /// Target computer group IDs or names; empty means all endpoints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Included user SIDs or names; empty means all users.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_users: Vec<String>,
    /// Excluded user SIDs or names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_users: Vec<String>,
    /// Upload interval in minutes (default 60, minimum 5).
    #[serde(default = "default_upload_interval")]
    pub upload_interval_minutes: u32,
    /// Noise exclusion matcher group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<NoiseExclusion>,
    /// Active privilege monitoring mode (`off | summary | unique | all`).
    #[serde(default)]
    pub privilege_monitoring: PrivilegeMonitoringMode,
    /// Per-process monitoring record cap (default 500).
    #[serde(default = "default_max_records")]
    pub max_records_per_process: usize,
    /// Server-side retention in days for monitoring records (default 30).
    #[serde(default = "default_retention_days")]
    pub retention_days: u16,
}

const fn default_upload_interval() -> u32 {
    DEFAULT_UPLOAD_INTERVAL_MINUTES
}

const fn default_max_records() -> usize {
    DEFAULT_MAX_RECORDS_PER_PROCESS
}

const fn default_retention_days() -> u16 {
    DEFAULT_RETENTION_DAYS
}

impl Default for DiscoveryPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            end_time_secs: None,
            targets: Vec::new(),
            include_users: Vec::new(),
            exclude_users: Vec::new(),
            upload_interval_minutes: DEFAULT_UPLOAD_INTERVAL_MINUTES,
            exclusions: Vec::new(),
            privilege_monitoring: PrivilegeMonitoringMode::Off,
            max_records_per_process: DEFAULT_MAX_RECORDS_PER_PROCESS,
            retention_days: DEFAULT_RETENTION_DAYS,
        }
    }
}

/// How an observed process obtained its administrative or elevated token.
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
#[serde(rename_all = "snake_case")]
pub enum ElevationSource {
    /// UAC consent prompt.
    UacConsent,
    /// UAC credential / over-the-shoulder prompt.
    UacCredentials,
    /// `runas` / explicit secondary credentials.
    Runas,
    /// Palisade elevation broker.
    PalisadeBroker,
    /// Temporary session-admin grant.
    SessionAdmin,
    /// Inherited from an elevated parent process.
    Inherited,
    /// Unknown source.
    #[default]
    Unknown,
}

/// Windows token elevation type.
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
#[serde(rename_all = "snake_case")]
pub enum TokenElevationType {
    /// Full elevated token.
    Full,
    /// Filtered standard token.
    Limited,
    /// Non-split default token.
    #[default]
    Default,
}

/// PE manifest `requestedExecutionLevel`.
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
#[serde(rename_all = "snake_case")]
pub enum RequestedExecutionLevel {
    /// `asInvoker`.
    AsInvoker,
    /// `highestAvailable`.
    HighestAvailable,
    /// `requireAdministrator`.
    RequireAdministrator,
    /// Unknown or absent manifest.
    #[default]
    Unknown,
}

/// Logon session kind.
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
#[serde(rename_all = "snake_case")]
pub enum SessionType {
    /// Interactive desktop session.
    Interactive,
    /// Remote interactive session.
    RemoteInteractive,
    /// Service session.
    Service,
    /// Non-interactive batch/network session.
    NonInteractive,
    /// Unknown session type.
    #[default]
    Unknown,
}

/// Sensitive Windows token privilege.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SensitivePrivilege {
    /// `SeDebugPrivilege`.
    SeDebug,
    /// `SeBackupPrivilege`.
    SeBackup,
    /// `SeRestorePrivilege`.
    SeRestore,
    /// `SeTakeOwnershipPrivilege`.
    SeTakeOwnership,
    /// `SeLoadDriverPrivilege`.
    SeLoadDriver,
    /// `SeImpersonatePrivilege`.
    SeImpersonate,
    /// `SeTcbPrivilege`.
    SeTcb,
    /// `SeAssignPrimaryTokenPrivilege`.
    SeAssignPrimaryToken,
}

impl SensitivePrivilege {
    /// Canonical Windows privilege name.
    #[must_use]
    pub const fn windows_name(self) -> &'static str {
        match self {
            Self::SeDebug => "SeDebugPrivilege",
            Self::SeBackup => "SeBackupPrivilege",
            Self::SeRestore => "SeRestorePrivilege",
            Self::SeTakeOwnership => "SeTakeOwnershipPrivilege",
            Self::SeLoadDriver => "SeLoadDriverPrivilege",
            Self::SeImpersonate => "SeImpersonatePrivilege",
            Self::SeTcb => "SeTcbPrivilege",
            Self::SeAssignPrimaryToken => "SeAssignPrimaryTokenPrivilege",
        }
    }

    /// True if this privilege requires full administrative rights.
    #[must_use]
    pub const fn requires_full_admin(self) -> bool {
        matches!(
            self,
            Self::SeDebug | Self::SeLoadDriver | Self::SeTcb | Self::SeAssignPrimaryToken
        )
    }
}

/// Kind of UAC prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UacPromptKind {
    /// Consent prompt.
    Consent,
    /// Credential prompt.
    Credentials,
    /// Over-the-shoulder admin credential prompt.
    OverTheShoulder,
}

/// Outcome of a UAC prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UacPromptOutcome {
    /// Prompt approved.
    Approved,
    /// Prompt denied.
    Denied,
    /// Prompt cancelled.
    Cancelled,
    /// Prompt timed out.
    TimedOut,
}

/// Redacted UAC prompt event uploaded by an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UacPromptRecord {
    /// Canonical event type (`privilege.uac_prompt`).
    #[serde(default = "default_uac_event_type")]
    pub event_type: String,
    /// Prompt timestamp (UTC epoch seconds).
    pub timestamp_secs: i64,
    /// Target executable identity.
    pub target_image: ImageIdentity,
    /// Redacted command line.
    #[serde(default)]
    pub cmdline_redacted: String,
    /// Requesting user SID.
    pub user_sid: String,
    /// Requesting user name.
    pub user_name: String,
    /// Prompt kind.
    pub prompt_kind: UacPromptKind,
    /// Prompt outcome.
    pub outcome: UacPromptOutcome,
    /// Credential account typed, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_account: Option<String>,
    /// True if local-admin credentials were used.
    #[serde(default)]
    pub is_local_admin_credential: bool,
    /// Derived elevation source.
    #[serde(default)]
    pub elevation_source: ElevationSource,
}

fn default_uac_event_type() -> String {
    "privilege.uac_prompt".to_owned()
}

/// Deduplicated admin-token process launch record uploaded by an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AggregatedProcessRecord {
    /// Canonical event type (`privilege.process_admin_token`).
    #[serde(default = "default_admin_event_type")]
    pub event_type: String,
    /// Executable identity.
    pub image: ImageIdentity,
    /// Normalised, redacted command line.
    #[serde(default)]
    pub cmdline_normalised: String,
    /// Representative redacted command line sample.
    #[serde(default)]
    pub sample_cmdline: String,
    /// Ancestor chain (max 3 levels).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_chain: Vec<ParentProcessRef>,
    /// User SID.
    pub user_sid: String,
    /// User display name.
    pub user_name: String,
    /// Logon session type.
    #[serde(default)]
    pub session_type: SessionType,
    /// How elevation was obtained.
    #[serde(default)]
    pub elevation_source: ElevationSource,
    /// Token elevation type.
    #[serde(default)]
    pub token_elevation_type: TokenElevationType,
    /// Manifest execution level.
    #[serde(default)]
    pub requested_execution_level: RequestedExecutionLevel,
    /// Whether this binary is an OS administrative component.
    #[serde(default)]
    pub is_os_component: bool,
    /// High-risk privileges observed on the token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub high_risk_privileges: Vec<SensitivePrivilege>,
    /// Aggregated launch count.
    #[serde(default = "default_one")]
    pub count: u64,
    /// Earliest seen timestamp (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// Most recent seen timestamp (UTC epoch seconds).
    pub last_seen_secs: i64,
}

fn default_admin_event_type() -> String {
    "privilege.process_admin_token".to_owned()
}

const fn default_one() -> u64 {
    1
}

/// Deduplicated non-admin process summary uploaded by an agent for new-app split dashboards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StandardProcessSummary {
    /// Executable identity.
    pub image: ImageIdentity,
    /// Launching user SID.
    pub user_sid: String,
    /// Launching user display name.
    pub user_name: String,
    /// Manifest execution level.
    #[serde(default)]
    pub requested_execution_level: RequestedExecutionLevel,
    /// Launch count.
    #[serde(default = "default_one")]
    pub count: u64,
    /// First seen timestamp (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// Last seen timestamp (UTC epoch seconds).
    pub last_seen_secs: i64,
}

/// Agent discovery upload batch payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiscoveryUploadBatch {
    /// Endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Window start timestamp (UTC epoch seconds).
    pub window_start_secs: i64,
    /// Window end timestamp (UTC epoch seconds).
    pub window_end_secs: i64,
    /// Aggregated admin/elevated process records.
    #[serde(default)]
    pub admin_processes: Vec<AggregatedProcessRecord>,
    /// Aggregated non-admin process summaries.
    #[serde(default)]
    pub standard_processes: Vec<StandardProcessSummary>,
    /// UAC prompt records.
    #[serde(default)]
    pub uac_prompts: Vec<UacPromptRecord>,
    /// Count of records dropped due to overflow.
    #[serde(default)]
    pub dropped_overflow: u64,
    /// Count of records dropped due to rate limiting.
    #[serde(default)]
    pub dropped_rate_limited: u64,
}

/// Coarse privileged operation category.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OperationCategory {
    /// File system write/delete/ACL change.
    File,
    /// Registry write/delete/ACL change.
    Registry,
    /// Service creation/config/start/stop.
    Service,
    /// Kernel driver load.
    Driver,
    /// Sensitive privilege use.
    Privilege,
}

/// Specific monitored privileged operation kind.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedOperationKind {
    /// File creation.
    FileCreate,
    /// File write.
    FileWrite,
    /// File deletion.
    FileDelete,
    /// File rename.
    FileRename,
    /// File ACL change.
    FileAclChange,
    /// Registry write.
    RegistryWrite,
    /// Registry deletion.
    RegistryDelete,
    /// Registry ACL change.
    RegistryAclChange,
    /// Service creation.
    ServiceCreate,
    /// Service configuration change.
    ServiceConfig,
    /// Service start.
    ServiceStart,
    /// Service stop.
    ServiceStop,
    /// Driver load.
    DriverLoad,
    /// Sensitive privilege use.
    SensitivePrivilegeUse,
}

/// Individual monitoring activity event (`privilege.monitor.activity`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MonitorActivityEvent {
    /// Canonical event type.
    #[serde(default = "default_monitor_event_type")]
    pub event_type: String,
    /// Process identifier.
    pub pid: u32,
    /// Operation timestamp (UTC epoch seconds).
    pub timestamp_secs: i64,
    /// Category.
    pub category: OperationCategory,
    /// Operation kind.
    pub kind: PrivilegedOperationKind,
    /// Target object.
    pub target: String,
    /// Sensitive privilege, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege: Option<SensitivePrivilege>,
}

fn default_monitor_event_type() -> String {
    "privilege.monitor.activity".to_owned()
}

/// Deduplicated unique operation entry from `unique` monitoring mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UniqueOperationEntry {
    /// Operation category.
    pub category: OperationCategory,
    /// Operation kind.
    pub kind: PrivilegedOperationKind,
    /// Target object.
    pub target: String,
    /// Sensitive privilege, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege: Option<SensitivePrivilege>,
    /// Occurrence count.
    #[serde(default = "default_one")]
    pub count: u64,
    /// First seen timestamp (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// Last seen timestamp (UTC epoch seconds).
    pub last_seen_secs: i64,
}

/// Preferred minimum-rights remediation tier (ISM-1508).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MinimumRightsRemediation {
    /// No privileged operations needed.
    StandardUserOnly,
    /// Targeted ACL change (flagged risky for path rules per ISM-1392).
    TargetedAclChange,
    /// Brokered content rule.
    BrokeredContentRule,
    /// Brokered service control rule.
    ServiceControlRule,
    /// Custom token with specific narrow privileges.
    CustomTokenPrivileges,
    /// Reduced-admin elevation profile.
    ReducedAdmin,
    /// Full administrative elevation profile.
    FullAdmin,
}

/// Minimum-rights analysis for a process or application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MinimumRightsAnalysis {
    /// Recommended least-privilege remediation tier.
    pub remediation: MinimumRightsRemediation,
    /// True if a path-level ACL change is involved (flagged per ISM-1392).
    pub risky_path_rule: bool,
    /// Human-readable explanation.
    pub reasoning: String,
    /// Distinct protected file roots written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_roots: Vec<String>,
    /// Distinct protected registry subtrees written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_roots: Vec<String>,
    /// Distinct services manipulated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    /// Distinct sensitive privileges exercised.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privileges: Vec<SensitivePrivilege>,
    /// Whether any driver load was observed.
    #[serde(default)]
    pub driver_load_observed: bool,
}

/// Per-process privilege monitoring report uploaded by an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProcessMonitorReport {
    /// Process identifier.
    pub pid: u32,
    /// Executable identity.
    pub image: ImageIdentity,
    /// User SID.
    pub user_sid: String,
    /// Start timestamp (UTC epoch seconds).
    pub started_at_secs: i64,
    /// Monitoring mode active on the endpoint.
    pub mode: PrivilegeMonitoringMode,
    /// Per-category operation counts.
    #[serde(default)]
    pub category_counts: BTreeMap<OperationCategory, u64>,
    /// Unique operation set (`unique` mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unique_operations: Vec<UniqueOperationEntry>,
    /// Individual events (`all` mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<MonitorActivityEvent>,
    /// Count of operations truncated after hitting `max_records_per_process`.
    #[serde(default)]
    pub truncated_count: u64,
    /// Endpoint-computed minimum-rights analysis.
    pub minimum_rights: MinimumRightsAnalysis,
}

/// Batch upload payload for privilege monitoring reports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MonitoringIngestPayload {
    /// Endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Per-process monitoring reports.
    #[serde(default)]
    pub reports: Vec<ProcessMonitorReport>,
}

/// Member SID classification.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MemberClassification {
    /// Built-in local Administrator (RID 500).
    Builtin,
    /// Domain user account.
    DomainUser,
    /// Domain security group.
    DomainGroup,
    /// Local user account.
    LocalUser,
    /// Local security group.
    LocalGroup,
    /// Cloud-directory user or group.
    CloudPrincipal,
    /// Well-known OS principal.
    WellKnown,
    /// Orphaned / unresolvable SID.
    OrphanedSid,
}

/// Direct or nested membership origin.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MembershipSource {
    /// Direct member of the local group.
    Direct,
    /// Nested member inherited via a directory group.
    NestedViaGroup {
        /// Parent group SID.
        parent_group_sid: String,
        /// Parent group display name, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_group_name: Option<String>,
        /// Nesting depth.
        depth: u8,
    },
}

/// One member in a privileged local group snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GroupMemberEntry {
    /// Canonical SID.
    pub sid: String,
    /// Display name, when resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Origin / type classification.
    pub classification: MemberClassification,
    /// Whether enabled (when known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Last logon timestamp (UTC epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_logon_secs: Option<i64>,
    /// Last password change timestamp (UTC epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_last_set_secs: Option<i64>,
    /// Direct or nested membership source.
    pub source: MembershipSource,
}

/// Snapshot of one privileged local group on a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrivilegedGroupSnapshot {
    /// Group SID or custom identifier.
    pub group_sid: String,
    /// Group display name.
    pub group_name: String,
    /// Direct and resolved nested members.
    pub members: Vec<GroupMemberEntry>,
}

/// Built-in Administrator posture (ISM-1685).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BuiltinAdminPosture {
    /// Built-in Administrator SID.
    pub sid: String,
    /// Account name.
    pub name: String,
    /// Whether enabled.
    pub enabled: bool,
    /// Password last set timestamp (UTC epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_last_set_secs: Option<i64>,
    /// Password age in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_age_days: Option<i64>,
    /// Whether an OS-native local administrator password solution is configured.
    pub password_solution_present: bool,
    /// Whether password age is within policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_age_within_policy: Option<bool>,
}

/// Complete per-host local-admin and privileged-group snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostAdminInventorySnapshot {
    /// Endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Machine account domain SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_domain_sid: Option<String>,
    /// Joined directory domain SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joined_domain_sid: Option<String>,
    /// Capture timestamp (UTC epoch seconds).
    pub captured_at_secs: i64,
    /// Snapshots for each privileged group.
    pub groups: Vec<PrivilegedGroupSnapshot>,
    /// Direct non-well-known members of `Administrators`.
    pub direct_admin_count: usize,
    /// Unique effective non-well-known members of `Administrators` (including nested).
    pub local_admin_count: usize,
    /// Orphaned SID count across all inspected groups.
    pub orphaned_sid_count: usize,
    /// Built-in Administrator posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_admin: Option<BuiltinAdminPosture>,
}

/// Direction of a group membership change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupChangeKind {
    /// Member added.
    Added,
    /// Member removed.
    Removed,
}

/// Privileged-group membership change event (`privilege.group_membership_changed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GroupMembershipChangeEvent {
    /// Event type (`privilege.group_membership_changed`).
    #[serde(default = "default_group_change_type")]
    pub event_type: String,
    /// Endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Event timestamp (UTC epoch seconds).
    pub timestamp_secs: i64,
    /// Group SID.
    pub group_sid: String,
    /// Group display name.
    pub group_name: String,
    /// Member SID.
    pub member_sid: String,
    /// Member display name, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    /// Added or removed.
    pub change: GroupChangeKind,
    /// Actor SID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_sid: Option<String>,
    /// Actor display name, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_name: Option<String>,
    /// Actor process path, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_process: Option<String>,
    /// Windows Security log event ID, if event-driven.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_event_id: Option<u32>,
}

fn default_group_change_type() -> String {
    "privilege.group_membership_changed".to_owned()
}

/// Ingest payload carrying a host inventory snapshot and optional group-change events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InventoryIngestPayload {
    /// Latest host privileged-group snapshot.
    pub snapshot: HostAdminInventorySnapshot,
    /// Optional group membership change events observed since last check-in.
    #[serde(default)]
    pub group_changes: Vec<GroupMembershipChangeEvent>,
}

/// Pre-removal backup snapshot for one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreRemovalBackupReport {
    /// Backup schema version.
    pub format_version: String,
    /// Generation timestamp (UTC epoch seconds).
    pub generated_at_secs: i64,
    /// Reason for backup generation.
    pub reason: String,
    /// SHA-256 hex digest of the host snapshot.
    pub snapshot_sha256: String,
    /// Host snapshot.
    pub snapshot: HostAdminInventorySnapshot,
}
