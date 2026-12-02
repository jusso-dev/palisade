//! Typed policy settings.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::ScriptKind;

/// Allowed ranges of the numeric settings, used by both the schema and
/// validation.
pub mod ranges {
    /// Shortest check-in interval, in seconds.
    pub const POLL_INTERVAL_MIN: u32 = 60;
    /// Longest check-in interval, in seconds (seven days).
    pub const POLL_INTERVAL_MAX: u32 = 604_800;
    /// Longest decision cache lifetime, in seconds (one day).
    pub const DECISION_CACHE_TTL_MAX: u32 = 86_400;
    /// Most override duration slots.
    pub const OVERRIDE_SLOTS_MAX: usize = 5;
    /// Longest override duration, in minutes (seven days).
    pub const OVERRIDE_MINUTES_MAX: u32 = 10_080;
    /// Smallest process ancestry depth.
    pub const ANCESTOR_DEPTH_MIN: u8 = 1;
    /// Largest process ancestry depth.
    pub const ANCESTOR_DEPTH_MAX: u8 = 16;
    /// Most entries in `advanced`.
    pub const ADVANCED_KEYS_MAX: usize = 256;
    /// Shortest `group_cache_max_age_secs` (one hour).
    pub const GROUP_CACHE_MAX_AGE_MIN: u32 = 3_600;
    /// Longest `group_cache_max_age_secs`, and the default (one day).
    pub const GROUP_CACHE_MAX_AGE_MAX: u32 = 86_400;
    /// Most criteria per rule a policy may allow, and the default: the
    /// fixed maximum ([`MAX_CRITERIA_PER_RULE`](crate::model::limits::MAX_CRITERIA_PER_RULE)).
    pub const CRITERIA_PER_RULE_MAX: u8 = 32;
    /// Deepest tree a policy may allow, and the default: the fixed maximum
    /// ([`MAX_TREE_DEPTH`](crate::model::limits::MAX_TREE_DEPTH)).
    pub const TREE_DEPTH_MAX: u8 = 8;
    /// Most values per criterion a policy may allow, and the default: the
    /// fixed maximum ([`MAX_VALUES_PER_CRITERION`](crate::model::limits::MAX_VALUES_PER_CRITERION)).
    pub const VALUES_PER_CRITERION_MAX: u8 = 25;
    /// Shortest per-rule budget for warm and cold criteria, in
    /// milliseconds.
    pub const CONDITION_BUDGET_MIN: u16 = 1;
    /// Longest per-rule budget, in milliseconds (ten seconds).
    pub const CONDITION_BUDGET_MAX: u16 = 10_000;
    /// The default per-rule budget, in milliseconds.
    pub const CONDITION_BUDGET_DEFAULT: u16 = 50;
    /// Most extra administrator SIDs in `admin_sids` (#328).
    pub const ADMIN_SIDS_MAX: usize = 64;
    /// Shortest stale-clone cleanup age for `per_clone` VDI devices, in hours (#68).
    pub const VDI_STALE_HOURS_MIN: u32 = 1;
    /// Longest stale-clone cleanup age for `per_clone` VDI devices, in hours (30 days) (#68).
    pub const VDI_STALE_HOURS_MAX: u32 = 720;
    /// Default stale-clone cleanup age for `per_clone` VDI devices, in hours (#68).
    pub const VDI_STALE_HOURS_DEFAULT: u32 = 24;
    /// Shortest bounded flush-on-logoff wait for non-persistent VDI, in seconds (#68).
    pub const VDI_LOGOFF_FLUSH_MIN_SECS: u8 = 1;
    /// Longest bounded flush-on-logoff wait for non-persistent VDI, in seconds (#68).
    pub const VDI_LOGOFF_FLUSH_MAX_SECS: u8 = 10;
    /// Shortest session logon grace window, in seconds (#68).
    pub const LOGON_GRACE_SECS_MIN: u16 = 1;
    /// Longest session logon grace window, in seconds (5 minutes) (#68).
    pub const LOGON_GRACE_SECS_MAX: u16 = 300;
    /// Default session logon grace window when enabled, in seconds (#68).
    pub const LOGON_GRACE_SECS_DEFAULT: u16 = 60;
}

use ranges::{
    ADMIN_SIDS_MAX, ADVANCED_KEYS_MAX, ANCESTOR_DEPTH_MAX, ANCESTOR_DEPTH_MIN,
    CONDITION_BUDGET_DEFAULT, CONDITION_BUDGET_MAX, CONDITION_BUDGET_MIN, CRITERIA_PER_RULE_MAX,
    DECISION_CACHE_TTL_MAX, GROUP_CACHE_MAX_AGE_MAX, GROUP_CACHE_MAX_AGE_MIN,
    LOGON_GRACE_SECS_DEFAULT, LOGON_GRACE_SECS_MAX, LOGON_GRACE_SECS_MIN, OVERRIDE_MINUTES_MAX,
    OVERRIDE_SLOTS_MAX, POLL_INTERVAL_MAX, POLL_INTERVAL_MIN, TREE_DEPTH_MAX,
    VALUES_PER_CRITERION_MAX, VDI_LOGOFF_FLUSH_MAX_SECS, VDI_LOGOFF_FLUSH_MIN_SECS,
    VDI_STALE_HOURS_DEFAULT, VDI_STALE_HOURS_MAX, VDI_STALE_HOURS_MIN,
};

/// A family of cased policy fields for [`PolicySettings::case_sensitivity_defaults`] (#328).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CaseSensitivityFamily {
    /// Path fields (`path.*`, including file names, extensions and shares).
    Path,
    /// Signer text fields (`signer.publisher`, `signer.issuer`, `signer.pca`).
    Signer,
    /// File metadata text fields (`meta.*`).
    Meta,
    /// MSI text fields (`msi.product_name`, `msi.manufacturer`).
    Msi,
    /// User name fields (`user.name`).
    User,
    /// Device text and tag fields (`device.*`).
    Device,
    /// Session text fields (`session.client_hostname`).
    Session,
    /// Network name fields (`net.dns_suffix`, `net.location`).
    Net,
    /// Process command-line and argument fields (`process.command_line`, `process.argv`).
    Process,
    /// Environment variable value probes (`env.var`).
    Env,
    /// Registry value probes (`reg.value`).
    Reg,
}

impl CaseSensitivityFamily {
    /// Every family, in declaration order.
    pub const ALL: [Self; 11] = [
        Self::Path,
        Self::Signer,
        Self::Meta,
        Self::Msi,
        Self::User,
        Self::Device,
        Self::Session,
        Self::Net,
        Self::Process,
        Self::Env,
        Self::Reg,
    ];

    /// The `snake_case` name used in policy documents and bundles.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Signer => "signer",
            Self::Meta => "meta",
            Self::Msi => "msi",
            Self::User => "user",
            Self::Device => "device",
            Self::Session => "session",
            Self::Net => "net",
            Self::Process => "process",
            Self::Env => "env",
            Self::Reg => "reg",
        }
    }
}

/// How an offline device uses directory memberships absent from the process token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupResolutionOffline {
    /// Use cached memberships within the policy freshness window.
    #[default]
    UseCache,
    /// The user is treated as outside cloud directory groups while disconnected.
    TreatAsNotMember,
}

impl GroupResolutionOffline {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_default(&self) -> bool {
        matches!(self, Self::UseCache)
    }
}

/// Upload behavior on a metered network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MeteredPolicy {
    /// Keep the normal communications schedule and repository request protections.
    #[default]
    Normal,
    /// Continue heartbeats, deferring uploads until the link is unmetered.
    HeartbeatOnly,
    /// Defer background uploads on the metered network.
    Defer,
}

/// How to choose among endpoints with the same priority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EndpointMode {
    /// Try this priority in policy order.
    #[default]
    Failover,
    /// Share traffic among healthy endpoints at this priority.
    Loadbalance,
}

/// A direct HTTPS endpoint, or an HTTP CONNECT relay to the enrolled server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommsEndpoint {
    /// HTTPS server URL, or an HTTP relay URL with an explicit port.
    #[schemars(length(min = 1, max = 255))]
    pub url: String,
    /// Lower numbers are preferred.
    #[serde(default)]
    pub priority: u8,
    /// How endpoints at this priority are selected.
    #[serde(default)]
    pub mode: EndpointMode,
}

impl CommsEndpoint {
    /// Validate the authority without permitting paths, credentials or queries.
    #[must_use]
    pub fn valid(&self) -> bool {
        if self.url.len() > 255 {
            return false;
        }
        let (authority, relay) = match self.url.split_once("://") {
            Some(("https", address)) => (address, false),
            Some(("http", address)) => (address, true),
            _ => return false,
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let Some((host, after)) = v6.split_once(']') else {
                return false;
            };
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            (
                host,
                after
                    .strip_prefix(':')
                    .or_else(|| after.is_empty().then_some("")),
            )
        } else {
            let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
            if host.is_empty()
                || host.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return false;
            }
            (host, Some(port))
        };
        !host.is_empty()
            && port.is_some_and(|port| {
                if port.is_empty() {
                    !relay && !authority.ends_with(':')
                } else {
                    port.parse::<u16>().is_ok_and(|n| n > 0)
                }
            })
    }
}

/// Signed per-group communications settings (#62). Absent settings keep
/// using the check-in interval advertised by the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CommsSettings {
    /// At most five direct or CONNECT routes. An empty list uses the enrolled endpoint.
    #[schemars(length(max = 5))]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<CommsEndpoint>,
    /// Optional HTTPS PAC script resolved by the Windows machine proxy service for each destination.
    #[schemars(length(max = 2048))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pac_url: Option<String>,
    /// Maintain a certificate-authenticated nudge stream when supported by the server.
    pub push_enabled: bool,
    /// Seconds between probes of the method that triggered HTTPS fallback.
    #[schemars(range(min = 300, max = 86400))]
    pub grpc_retry_interval_s: u32,
    /// Seconds between check-ins.
    #[schemars(range(min = 10, max = 86400))]
    pub checkin_interval_s: u32,
    /// Percentage of the interval added or subtracted independently on each device.
    #[schemars(range(min = 0, max = 100))]
    pub jitter_pct: u8,
    /// Pause bulk uploads while continuing heartbeats and policy retrieval.
    pub heartbeat_only: bool,
    /// Per-device upload bandwidth in decimal kilobits per second, zero for unlimited.
    pub max_upload_kbps: u32,
    /// What to do when the platform reports a metered connection.
    pub on_metered: MeteredPolicy,
    /// Seconds between normal event batches. Priority events are offered at least every five seconds.
    #[schemars(range(min = 1, max = 86400))]
    pub event_upload_interval_s: u32,
    /// Seconds between scheduled inventory reconciliations.
    #[schemars(range(min = 1, max = 86400))]
    pub inventory_upload_interval_s: u32,
    /// Seconds between background identity negotiation rounds.
    #[schemars(range(min = 1, max = 86400))]
    pub identity_upload_interval_s: u32,
}

impl Default for CommsSettings {
    fn default() -> Self {
        Self {
            endpoints: Vec::new(),
            push_enabled: true,
            pac_url: None,
            grpc_retry_interval_s: 900,
            checkin_interval_s: 60,
            jitter_pct: 20,
            heartbeat_only: false,
            max_upload_kbps: 0,
            on_metered: MeteredPolicy::Normal,
            event_upload_interval_s: 30,
            inventory_upload_interval_s: 300,
            identity_upload_interval_s: 300,
        }
    }
}

/// Restrictions on binary retrieval. Only executable content is eligible.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FileUploadSettings {
    /// Permit retrieval of executable content. Off refuses every binary request.
    pub allowed: bool,
    /// Additional excluded paths. A drive may be `?:` and each folder may end in `*`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = super::perf::limits::MAX_EXCLUSIONS))]
    pub exclude_paths: Vec<String>,
    /// Deliver a notice to all active Windows sessions before sending any bytes.
    pub require_user_notice: bool,
}

impl Default for FileUploadSettings {
    fn default() -> Self {
        Self {
            allowed: true,
            exclude_paths: Vec::new(),
            require_user_notice: false,
        }
    }
}

impl FileUploadSettings {
    /// An absolute local path prefix in the retrieval exclusion syntax.
    pub(crate) fn valid_pattern(pattern: &str) -> bool {
        if pattern.chars().count() > super::perf::limits::MAX_PATTERN_CHARS {
            return false;
        }
        let mut parts = pattern.split(['/', '\\']);
        let Some(drive) = parts.next() else {
            return false;
        };
        if drive.len() != 2
            || !drive.ends_with(':')
            || !drive.starts_with(|c: char| c == '?' || c.is_ascii_alphabetic())
            || !pattern.get(2..).is_some_and(|p| p.starts_with(['/', '\\']))
        {
            return false;
        }
        parts.all(|part| {
            let prefix = part.strip_suffix('*').unwrap_or(part);
            !part.ends_with(['.', ' '])
                && !prefix.contains(['*', '?', ':', '<', '>', '"', '|'])
                && !prefix.chars().any(char::is_control)
        })
    }
}

/// Policy-delivered inventory scanning settings (#60, #68).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InventorySettings {
    /// Include Hyper-V Cluster Shared Volumes (CSV, classified as `OtherFixed`)
    /// during inventory scans (#68). Disabled by default so Hyper-V failover
    /// clusters are not disturbed unless explicitly opted in.
    pub scan_cluster_shared_volumes: bool,
}

/// How the server manages device records for VDI clones (#68).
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
pub enum VdiIdentityMode {
    /// Each clone boot enrols as a new device; offline clones are cleaned up
    /// after `stale_after_hours`.
    #[default]
    PerClone,
    /// Clones with the same hostname reuse the existing server device record,
    /// matching pooled-desktop naming.
    ReuseByHostname,
    /// Clones reuse the server device record keyed by a platform-supplied
    /// persistent identifier (registry key or environment variable).
    ReuseByPersistentId,
}

/// Virtual desktop infrastructure (VDI) and non-persistent image settings (#68).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct VdiSettings {
    /// Treat devices in this policy scope as non-persistent VDI sessions that
    /// reset on logoff or reboot. Tunes event spooling and enables bounded
    /// flush-on-logoff.
    pub non_persistent: bool,
    /// How the management server handles device records for clones.
    pub identity_mode: VdiIdentityMode,
    /// Hours an offline `per_clone` device is kept before cleanup (1 to 720,
    /// default 24).
    #[schemars(range(min = VDI_STALE_HOURS_MIN, max = VDI_STALE_HOURS_MAX))]
    pub stale_after_hours: u32,
    /// Maximum seconds to wait when flushing buffered audit events on session
    /// logoff in non-persistent VDI mode (1 to 10, default 10).
    #[schemars(range(min = VDI_LOGOFF_FLUSH_MIN_SECS, max = VDI_LOGOFF_FLUSH_MAX_SECS))]
    pub logoff_flush_timeout_secs: u8,
}

impl Default for VdiSettings {
    fn default() -> Self {
        Self {
            non_persistent: false,
            identity_mode: VdiIdentityMode::PerClone,
            stale_after_hours: VDI_STALE_HOURS_DEFAULT,
            logoff_flush_timeout_secs: VDI_LOGOFF_FLUSH_MAX_SECS,
        }
    }
}

/// Session logon grace window for multi-session hosts (#68).
///
/// Disabled by default. When enabled, logon scripts and shell startup processes
/// in a newly logged-on interactive session run in audit-only mode for at most
/// `max_duration_secs` (or until the shell starts if `end_on_shell_start` is
/// set). Mandatory denies and lockdown always enforce (ADR 0004). Validation
/// emits a warning whenever enabled because relaxing enforcement during logon
/// reduces security coverage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LogonGraceSettings {
    /// Whether session logon grace is enabled. Off by default.
    pub enabled: bool,
    /// Maximum grace window after session logon, in seconds (1 to 300,
    /// default 60).
    #[schemars(range(min = LOGON_GRACE_SECS_MIN, max = LOGON_GRACE_SECS_MAX))]
    pub max_duration_secs: u16,
    /// End the grace window early as soon as the interactive shell starts in
    /// that session.
    pub end_on_shell_start: bool,
}

impl Default for LogonGraceSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_duration_secs: LOGON_GRACE_SECS_DEFAULT,
            end_on_shell_start: true,
        }
    }
}

/// Settings that apply to the whole policy. Every field is optional in a
/// document and has the default shown in the schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySettings {
    /// Optional transport settings delivered in the signed policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comms: Option<CommsSettings>,
    /// Optional restrictions applied before a requested file may leave the device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_upload: Option<FileUploadSettings>,
    /// Optional inventory scanning settings (#60, #68).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory: Option<InventorySettings>,
    /// Optional VDI and non-persistent image settings (#68).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vdi: Option<VdiSettings>,
    /// Optional multi-session logon grace window (#68). Disabled by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logon_grace: Option<LogonGraceSettings>,
    /// Control level for scripts of a kind not listed in `script_control_by_kind`.
    pub script_control: ControlLevel,
    /// Control level per script kind, overriding `script_control`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(deserialize_with = "unique_keys")]
    #[schemars(transform = script_kind_keys)]
    pub script_control_by_kind: BTreeMap<ScriptKind, ControlLevel>,
    /// Control level for libraries.
    pub dll_control: ControlLevel,
    /// Control level for drivers.
    pub driver_control: ControlLevel,
    /// Whether the agent records process command lines. Off by default for
    /// privacy (#18).
    pub capture_command_line: bool,
    /// Agent check-in interval, in seconds.
    #[schemars(range(min = POLL_INTERVAL_MIN, max = POLL_INTERVAL_MAX))]
    pub poll_interval_secs: u32,
    /// How long a decision may be cached, in seconds. `0` disables the cache.
    #[schemars(range(max = DECISION_CACHE_TTL_MAX))]
    pub decision_cache_ttl_secs: u32,
    /// Durations, in minutes, offered for override sessions (#9). At most 5
    /// slots, each at most 10080. `0` marks a disabled slot.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = OVERRIDE_SLOTS_MAX), inner(range(max = OVERRIDE_MINUTES_MAX)))]
    pub override_durations: Vec<u32>,
    /// Which clock schedules use, unless a schedule sets its own (#38).
    pub time_zone_basis: TimeZoneBasis,
    /// How old cached group memberships that are not in the token
    /// (cloud-directory groups) may be before scopes treat them as unknown,
    /// in seconds (#38). From 3600 to 86400.
    #[schemars(range(min = GROUP_CACHE_MAX_AGE_MIN, max = GROUP_CACHE_MAX_AGE_MAX))]
    pub group_cache_max_age_secs: u32,
    /// Handling for directory membership while disconnected. OS token groups
    /// remain available. The default uses the ordinary signed freshness limit.
    #[serde(skip_serializing_if = "GroupResolutionOffline::is_default")]
    pub group_resolution_offline: GroupResolutionOffline,
    /// How many ancestors process criteria may inspect (#31).
    #[schemars(range(min = ANCESTOR_DEPTH_MIN, max = ANCESTOR_DEPTH_MAX))]
    pub max_ancestor_depth: u8,
    /// Most criteria in one rule's match tree (#33): 1 to 32, the fixed
    /// maximum and the default. A policy can tighten the limit, never
    /// raise it.
    #[schemars(range(min = 1, max = CRITERIA_PER_RULE_MAX))]
    #[serde(skip_serializing_if = "is_max_criteria_per_rule_default")]
    pub max_criteria_per_rule: u8,
    /// Deepest match tree (#33), where a single criterion has depth 1: 1 to
    /// 8, the fixed maximum and the default.
    #[schemars(range(min = 1, max = TREE_DEPTH_MAX))]
    #[serde(skip_serializing_if = "is_max_tree_depth_default")]
    pub max_tree_depth: u8,
    /// Most values in one criterion (#33): 1 to 25, the fixed maximum and
    /// the default.
    #[schemars(range(min = 1, max = VALUES_PER_CRITERION_MAX))]
    #[serde(skip_serializing_if = "is_max_values_per_criterion_default")]
    pub max_values_per_criterion: u8,
    /// The most time, in milliseconds, the agent spends collecting the
    /// warm and cold facts of one rule (#33, #329): 1 to 10000, default
    /// 50. A fact not collected in time is unknown, with the trace note
    /// `condition_timeout`. Separate from the per-decision watchdog (#42).
    #[schemars(range(min = CONDITION_BUDGET_MIN, max = CONDITION_BUDGET_MAX))]
    #[serde(skip_serializing_if = "is_condition_budget_default")]
    pub condition_budget_ms: u16,
    /// Default case sensitivity per field family (#328). A rule criterion's
    /// own `case_sensitive` overrides its family default. A path in a
    /// case-sensitive directory always forces exact matching regardless of
    /// either setting.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(deserialize_with = "unique_keys")]
    #[schemars(transform = case_sensitivity_family_keys)]
    pub case_sensitivity_defaults: BTreeMap<CaseSensitivityFamily, bool>,
    /// Additional Windows SIDs treated as administrators by path-ACL checks
    /// on top of the built-in OS administrator set (SYSTEM, Administrators,
    /// TrustedInstaller, etc.) (#328). Additive only: the built-in set
    /// always applies. At most 64 SIDs; malformed SIDs fail validation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = ADMIN_SIDS_MAX))]
    pub admin_sids: Vec<String>,
    /// Engineering settings, including bounded subsystem diagnostics. Unknown
    /// keys require `allow_unknown_advanced`. These settings never relax a decision.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(deserialize_with = "unique_keys")]
    #[schemars(transform = advanced_keys)]
    pub advanced: BTreeMap<String, AdvancedValue>,
    /// Accept keys in `advanced` that the registry does not know.
    pub allow_unknown_advanced: bool,
}

/// Most bytes in an `advanced` key.
pub const ADVANCED_KEY_MAX_BYTES: usize = 128;

/// The schema of `advanced` keys: printable ASCII identifiers. Validation
/// checks the same rule ([`is_valid_advanced_key`]).
pub const ADVANCED_KEY_PATTERN: &str = "^[a-z][a-z0-9_.-]{0,127}$";

/// Whether `key` is a well-formed `advanced` key: a lowercase ASCII letter,
/// then up to 127 lowercase letters, digits, `_`, `.` or `-`.
#[must_use]
pub fn is_valid_advanced_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && key.len() <= ADVANCED_KEY_MAX_BYTES
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// Reads a map and rejects repeated keys. serde's own map reader keeps the
/// last value, which would let two tools disagree about one document.
pub(crate) fn unique_keys<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Deserialize<'de> + Ord + core::fmt::Debug,
    V: Deserialize<'de>,
{
    struct Visitor<K, V>(core::marker::PhantomData<(K, V)>);
    impl<'de, K, V> serde::de::Visitor<'de> for Visitor<K, V>
    where
        K: Deserialize<'de> + Ord + core::fmt::Debug,
        V: Deserialize<'de>,
    {
        type Value = BTreeMap<K, V>;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a map with unique keys")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<K, V>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format_args!(
                        "duplicate key {key:?}"
                    )));
                }
                out.insert(key, value);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(Visitor(core::marker::PhantomData))
}

// schemars describes a map's values but not its keys, and its `length`
// attribute does not apply to maps, so these add the missing constraints.

fn script_kind_keys(schema: &mut schemars::Schema) {
    let names: Vec<&str> = ScriptKind::ALL.iter().map(|k| k.as_str()).collect();
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "enum": names }),
    );
}

fn case_sensitivity_family_keys(schema: &mut schemars::Schema) {
    let names: Vec<&str> = CaseSensitivityFamily::ALL
        .iter()
        .map(|k| k.as_str())
        .collect();
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "enum": names }),
    );
}

fn advanced_keys(schema: &mut schemars::Schema) {
    schema.insert("maxProperties".to_owned(), ADVANCED_KEYS_MAX.into());
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "pattern": ADVANCED_KEY_PATTERN }),
    );
}

impl Default for PolicySettings {
    fn default() -> Self {
        Self {
            comms: None,
            file_upload: None,
            inventory: None,
            vdi: None,
            logon_grace: None,
            script_control: ControlLevel::Enforce,
            script_control_by_kind: BTreeMap::new(),
            dll_control: ControlLevel::Enforce,
            driver_control: ControlLevel::Enforce,
            capture_command_line: false,
            poll_interval_secs: 900,
            decision_cache_ttl_secs: 300,
            override_durations: Vec::new(),
            time_zone_basis: TimeZoneBasis::DeviceLocal,
            group_cache_max_age_secs: GROUP_CACHE_MAX_AGE_MAX,
            group_resolution_offline: GroupResolutionOffline::default(),
            max_ancestor_depth: 8,
            max_criteria_per_rule: CRITERIA_PER_RULE_MAX,
            max_tree_depth: TREE_DEPTH_MAX,
            max_values_per_criterion: VALUES_PER_CRITERION_MAX,
            condition_budget_ms: CONDITION_BUDGET_DEFAULT,
            case_sensitivity_defaults: BTreeMap::new(),
            admin_sids: Vec::new(),
            advanced: BTreeMap::new(),
            allow_unknown_advanced: false,
        }
    }
}

/// Whether a class of object is controlled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlLevel {
    /// Not evaluated.
    Off,
    /// Evaluated, and would-block decisions are reported only.
    Audit,
    /// Evaluated and enforced.
    Enforce,
}

/// The clock that schedules are interpreted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TimeZoneBasis {
    /// The device's local time zone.
    DeviceLocal,
    /// Coordinated Universal Time.
    Utc,
    /// The time zone of the session's user, if the agent can read it, and
    /// otherwise the device's (#38).
    UserLocal,
}

/// A scalar value in `advanced`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum AdvancedValue {
    /// A boolean.
    Bool(bool),
    /// A signed integer.
    Int(i64),
    /// A string of at most 2048 bytes, with no control characters.
    Text(#[schemars(length(max = 2048))] String),
}

/// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_max_criteria_per_rule_default(v: &u8) -> bool {
    *v == CRITERIA_PER_RULE_MAX
}

/// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_max_tree_depth_default(v: &u8) -> bool {
    *v == TREE_DEPTH_MAX
}

/// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_max_values_per_criterion_default(v: &u8) -> bool {
    *v == VALUES_PER_CRITERION_MAX
}

/// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_condition_budget_default(v: &u16) -> bool {
    *v == CONDITION_BUDGET_DEFAULT
}

#[cfg(test)]
mod comms_tests {
    use super::*;
    use crate::test_util::PolicyBuilder;

    fn endpoint(url: &str, priority: u8, mode: EndpointMode) -> CommsEndpoint {
        CommsEndpoint {
            url: url.into(),
            priority,
            mode,
        }
    }

    #[test]
    fn transport_endpoints_only_accept_bounded_host_authorities_and_nonzero_ports() {
        for url in [
            "https://corp",
            "https://ca.example:443/",
            "http://relay:3128",
            "https://[::1]",
            "http://[::1]:8080",
        ] {
            assert!(endpoint(url, 0, EndpointMode::Failover).valid(), "{url}");
        }
        for url in [
            "ftp://corp",
            "http://relay",
            "https://",
            "https://name:",
            "https://-bad.corp",
            "https://a..b",
            "https://x@y",
            "https://a/b",
            "http://relay:0",
            "http://relay:65536",
            "https://[::",
            "https://[zz]",
            "https://[::1]suffix",
        ] {
            assert!(!endpoint(url, 0, EndpointMode::Failover).valid(), "{url}");
        }
        let oversized = format!("https://{}", "a".repeat(256));
        assert!(!endpoint(&oversized, 0, EndpointMode::Failover).valid());
    }

    #[test]
    fn retrieval_exclusions_reject_paths_that_cannot_match() {
        let mut doc = PolicyBuilder::new().build();
        for (pattern, valid) in [
            (r"?:\Users\*\OneDrive - *", true),
            (r"D:\", true),
            ("C:/Data/Private", true),
            ("relative", false),
            (r"C:\a\..\b", false),
            (r"C:\ab*c", false),
            (r"C:folder", false),
            (r"\\share\folder", false),
            (r"C:\File:stream", false),
            (r"C:\Folder. ", false),
        ] {
            doc.policy.settings.file_upload = Some(FileUploadSettings {
                exclude_paths: vec![pattern.into()],
                ..Default::default()
            });
            assert_eq!(doc.clone().validate().is_ok(), valid, "{pattern}");
        }
    }

    #[test]
    fn signed_transport_settings_validate_pac_timers_and_endpoint_priorities() {
        let settings = CommsSettings {
            endpoints: vec![
                endpoint("https://server", 0, EndpointMode::Failover),
                endpoint("http://relay:8080", 1, EndpointMode::Loadbalance),
            ],
            pac_url: Some("https://config.corp/windows/proxy.pac".into()),
            ..Default::default()
        };
        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.comms = Some(settings.clone());
        assert!(doc.clone().validate().is_ok());
        for url in [
            "http://corp/pac",
            "https://corp/",
            "https:///pac",
            "https://admin@corp/pac",
            "https://host/space here",
            "https://host/pac#fragment",
        ] {
            doc.policy.settings.comms = Some(CommsSettings {
                pac_url: Some(url.into()),
                ..settings.clone()
            });
            assert!(
                doc.clone()
                    .validate()
                    .unwrap_err()
                    .iter()
                    .any(|e| e.path == "/policy/settings/comms/pac_url"),
                "{url}"
            );
        }
        let mut endpoints = settings.endpoints.clone();
        endpoints.push(endpoint("https://server", 1, EndpointMode::Loadbalance));
        endpoints.push(endpoint("https://server-2", 1, EndpointMode::Failover));
        endpoints.push(endpoint("https://server-3", 2, EndpointMode::Loadbalance));
        endpoints.push(endpoint("https://server-4", 2, EndpointMode::Loadbalance));
        doc.policy.settings.comms = Some(CommsSettings {
            endpoints,
            grpc_retry_interval_s: 299,
            checkin_interval_s: 9,
            event_upload_interval_s: 0,
            inventory_upload_interval_s: 86_401,
            identity_upload_interval_s: 0,
            jitter_pct: 101,
            ..settings
        });
        let errors = doc.validate().unwrap_err();
        for field in [
            "endpoints",
            "endpoints/2",
            "endpoints/3",
            "grpc_retry_interval_s",
            "checkin_interval_s",
            "event_upload_interval_s",
            "inventory_upload_interval_s",
            "identity_upload_interval_s",
            "jitter_pct",
        ] {
            assert!(
                errors
                    .iter()
                    .any(|e| e.path == format!("/policy/settings/comms/{field}")),
                "{field}"
            );
        }
    }

    #[test]
    fn platform_settings_validate_defaults_ranges_and_cbor_roundtrip() {
        use crate::bundle::serial;
        use crate::validate::{ErrorCode, Severity};

        // Defaults are safe and off.
        assert!(!InventorySettings::default().scan_cluster_shared_volumes);
        let vdi_default = VdiSettings::default();
        assert!(!vdi_default.non_persistent);
        assert_eq!(vdi_default.identity_mode, VdiIdentityMode::PerClone);
        assert_eq!(vdi_default.stale_after_hours, 24);
        assert_eq!(vdi_default.logoff_flush_timeout_secs, 10);
        let grace_default = LogonGraceSettings::default();
        assert!(!grace_default.enabled);
        assert_eq!(grace_default.max_duration_secs, 60);
        assert!(grace_default.end_on_shell_start);

        // Valid configuration with all three platform settings round-trips via CBOR.
        for mode in [
            VdiIdentityMode::PerClone,
            VdiIdentityMode::ReuseByHostname,
            VdiIdentityMode::ReuseByPersistentId,
        ] {
            let mut doc = PolicyBuilder::new().build();
            doc.policy.settings.inventory = Some(InventorySettings {
                scan_cluster_shared_volumes: true,
            });
            doc.policy.settings.vdi = Some(VdiSettings {
                non_persistent: true,
                identity_mode: mode,
                stale_after_hours: 48,
                logoff_flush_timeout_secs: 8,
            });
            doc.policy.settings.logon_grace = Some(LogonGraceSettings {
                enabled: true,
                max_duration_secs: 120,
                end_on_shell_start: true,
            });
            let validated = doc.clone().validate().expect("valid policy with warning");
            assert!(validated.warnings().iter().any(|w| {
                w.code == ErrorCode::LogonGraceEnabled
                    && w.severity == Severity::Warning
                    && w.path == "/policy/settings/logon_grace/enabled"
            }));
            let cbor = serial::to_value(validated.document()).expect("cbor encode");
            let back: crate::model::PolicyDocument = serial::from_value(cbor).expect("cbor decode");
            assert_eq!(
                back.policy.settings.inventory,
                doc.policy.settings.inventory
            );
            assert_eq!(back.policy.settings.vdi, doc.policy.settings.vdi);
            assert_eq!(
                back.policy.settings.logon_grace,
                doc.policy.settings.logon_grace
            );
        }

        // Disabled logon_grace produces no LogonGraceEnabled warning.
        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.logon_grace = Some(LogonGraceSettings::default());
        let validated = doc.validate().expect("valid");
        assert!(
            !validated
                .warnings()
                .iter()
                .any(|w| w.code == ErrorCode::LogonGraceEnabled)
        );

        // Out-of-range VDI and logon_grace values fail validation.
        let mut bad = PolicyBuilder::new().build();
        bad.policy.settings.vdi = Some(VdiSettings {
            non_persistent: true,
            identity_mode: VdiIdentityMode::PerClone,
            stale_after_hours: 0,
            logoff_flush_timeout_secs: 11,
        });
        bad.policy.settings.logon_grace = Some(LogonGraceSettings {
            enabled: false,
            max_duration_secs: 301,
            end_on_shell_start: true,
        });
        let errs = bad.validate().unwrap_err();
        for path in [
            "/policy/settings/vdi/stale_after_hours",
            "/policy/settings/vdi/logoff_flush_timeout_secs",
            "/policy/settings/logon_grace/max_duration_secs",
        ] {
            assert!(
                errs.iter().any(|e| e.path == path),
                "missing {path}: {errs:?}"
            );
        }
    }
}
