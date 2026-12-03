//! Typed policy settings.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{RuleId, ScriptKind};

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
    /// Most local-time windows in `update.window` (#66).
    pub const UPDATE_WINDOWS_MAX: usize = 16;
    /// Shortest `update.commit_timeout_secs` (one minute).
    pub const UPDATE_COMMIT_TIMEOUT_MIN: u32 = 60;
    /// Longest `update.commit_timeout_secs` (one hour).
    pub const UPDATE_COMMIT_TIMEOUT_MAX: u32 = 3_600;
    /// Default `update.commit_timeout_secs` (ten minutes).
    pub const UPDATE_COMMIT_TIMEOUT_DEFAULT: u32 = 600;
    /// Longest `adoption_delay_days` in `update.target` (one year).
    pub const UPDATE_ADOPTION_DELAY_MAX: u16 = 365;
    /// Largest `releases_behind` in `update.target` (`n_minus`).
    pub const UPDATE_RELEASES_BEHIND_MAX: u8 = 10;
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

/// When non-emergency policy updates downloaded by the agent are activated (#62).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyApplyWindow {
    /// Activate verified policy updates as soon as they are downloaded.
    #[default]
    Immediate,
    /// Defer non-emergency policy updates until the daily UTC window `[start, end)`
    /// (`HH:MM`, 24-hour clock; wrap-around windows such as `22:00` to `04:00` are
    /// supported), plus up to `jitter_s` seconds of per-device stagger.
    Daily {
        /// Window start time in 24-hour UTC `HH:MM` format.
        #[schemars(length(min = 5, max = 5))]
        start: String,
        /// Window end time in 24-hour UTC `HH:MM` format.
        #[schemars(length(min = 5, max = 5))]
        end: String,
        /// Maximum per-device stagger inside the window, in seconds (0 to 86,400).
        #[schemars(range(max = 86400))]
        #[serde(default)]
        jitter_s: u32,
    },
}

impl PolicyApplyWindow {
    /// Returns `true` when this window is the default ([`Self::Immediate`]).
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Immediate)
    }

    /// Parses a strict 24-hour `HH:MM` timestamp into seconds since midnight UTC.
    #[must_use]
    pub fn parse_hhmm(value: &str) -> Option<u32> {
        let bytes = value.as_bytes();
        if bytes.len() != 5 || bytes.get(2) != Some(&b':') {
            return None;
        }
        let hour = value.get(0..2)?.parse::<u32>().ok()?;
        let minute = value.get(3..5)?.parse::<u32>().ok()?;
        if hour > 23 || minute > 59 {
            return None;
        }
        Some(hour * 3600 + minute * 60)
    }

    /// Whether this apply window is well-formed.
    #[must_use]
    pub fn valid(&self) -> bool {
        match self {
            Self::Immediate => true,
            Self::Daily {
                start,
                end,
                jitter_s,
            } => {
                let Some(start_s) = Self::parse_hhmm(start) else {
                    return false;
                };
                let Some(end_s) = Self::parse_hhmm(end) else {
                    return false;
                };
                start_s != end_s && *jitter_s <= 86_400
            }
        }
    }

    /// Returns `true` when a non-emergency policy update may activate at
    /// `utc_unix_secs`, using `jitter_seed` to deterministically stagger devices
    /// within the daily window.
    #[must_use]
    pub fn allows_apply(&self, utc_unix_secs: i64, jitter_seed: u64) -> bool {
        let Self::Daily {
            start,
            end,
            jitter_s,
        } = self
        else {
            return true;
        };
        let (Some(start_s), Some(end_s)) = (Self::parse_hhmm(start), Self::parse_hhmm(end)) else {
            return true;
        };
        if start_s == end_s {
            return true;
        }
        let sec_of_day = u32::try_from(utc_unix_secs.rem_euclid(86_400)).unwrap_or(0);
        let (duration, elapsed) = if start_s < end_s {
            let duration = end_s - start_s;
            let elapsed = (sec_of_day >= start_s && sec_of_day < end_s)
                .then(|| sec_of_day.saturating_sub(start_s));
            (duration, elapsed)
        } else {
            let duration = (86_400 - start_s) + end_s;
            let elapsed = if sec_of_day >= start_s {
                Some(sec_of_day - start_s)
            } else if sec_of_day < end_s {
                Some((86_400 - start_s) + sec_of_day)
            } else {
                None
            };
            (duration, elapsed)
        };
        let max_jitter = (*jitter_s).min(duration.saturating_sub(1));
        let offset = if max_jitter == 0 {
            0
        } else {
            u32::try_from(jitter_seed % (u64::from(max_jitter) + 1)).unwrap_or(0)
        };
        elapsed.is_some_and(|e| e >= offset)
    }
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
    /// When non-emergency policy updates activate after verification (#62).
    #[serde(default, skip_serializing_if = "PolicyApplyWindow::is_default")]
    pub policy_apply_window: PolicyApplyWindow,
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
            policy_apply_window: PolicyApplyWindow::Immediate,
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

/// User-interface presentation settings on the endpoint (#222).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UiSettings {
    /// Hide the Palisade uninstall entry in Windows Programs and Features by
    /// setting `NoRemove` and `NoModify` on its Add/Remove Programs key (#222).
    pub hide_uninstall: bool,
}

/// Uninstall policy settings on the endpoint (#222).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UninstallSettings {
    /// Allow clean uninstallation without an unlock token once the device has
    /// been moved to the `unmanaged` group and has received a server-signed
    /// `release` command (#222).
    pub allow_without_token_when_unmanaged: bool,
}

/// Break-glass unlock settings delivered in a signed policy bundle (#222).
///
/// Plaintext secrets are never stored in policy documents: `stopcode_hash` and
/// `cli_password_hash` must be self-describing Argon2id PHC strings (or legacy
/// PBKDF2 hashes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BreakGlassSettings {
    /// Enable the per-group static stop/uninstall secret (Mechanism B). Off by
    /// default because signed per-device tokens are preferred (#222).
    pub stopcode_enabled: bool,
    /// Salted Argon2id (or legacy PBKDF2) hash of the per-group stop/uninstall
    /// secret (Mechanism B). Plaintext values fail validation.
    #[schemars(length(min = 1, max = 256))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopcode_hash: Option<String>,
    /// Salted Argon2id (or legacy PBKDF2) hash of the local CLI password
    /// (Mechanism D). Plaintext values fail validation.
    #[schemars(length(min = 1, max = 256))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_password_hash: Option<String>,
    /// Enable per-device offline rotating daily codes (Mechanism C).
    pub daily_code_enabled: bool,
    /// Calendar-day skew tolerance (`0..=1` days) for daily code verification.
    #[schemars(range(max = 1))]
    pub daily_code_tolerance_days: u8,
    /// Failed CLI authentication attempts within [`Self::cli_lockout_window_secs`]
    /// before local CLI lockout triggers (default 3).
    #[schemars(range(min = 1, max = 100))]
    pub cli_lockout_threshold: u32,
    /// Sliding window in seconds for counting failed CLI attempts (default 1800).
    #[schemars(range(min = 60, max = 86_400))]
    pub cli_lockout_window_secs: u32,
    /// Base lockout duration in seconds once the threshold is reached (default 1800).
    #[schemars(range(min = 60, max = 86_400))]
    pub cli_lockout_duration_secs: u32,
    /// Double the lockout duration on each consecutive lockout without a
    /// successful authentication or remote admin unlock (capped at 24 hours).
    pub cli_lockout_progressive: bool,
}

impl Default for BreakGlassSettings {
    fn default() -> Self {
        Self {
            stopcode_enabled: false,
            stopcode_hash: None,
            cli_password_hash: None,
            daily_code_enabled: false,
            daily_code_tolerance_days: 1,
            cli_lockout_threshold: 3,
            cli_lockout_window_secs: 1_800,
            cli_lockout_duration_secs: 1_800,
            cli_lockout_progressive: true,
        }
    }
}

/// Tamper protection enforcement level delivered by policy (#220).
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
pub enum TamperLevel {
    /// Tamper protection disabled (requires break-glass or server-side RBAC change).
    Off,
    /// File and registry ACL hardening plus mutual watchdog monitoring only.
    Minimal,
    /// Adds IPC caller verification, process mitigation policies, and driver-backed
    /// handle and registry protection when the driver is present. Default for servers
    /// and workstations (#220).
    #[default]
    Moderate,
    /// Adds strict image signature policy, call-stack/caller-image IPC checks, and
    /// denial of debugger attach even for local administrators.
    Strong,
}

impl TamperLevel {
    /// Every level, in ascending strength order.
    pub const ALL: [Self; 4] = [Self::Off, Self::Minimal, Self::Moderate, Self::Strong];

    /// The `snake_case` name used in policy documents, config files and bundles.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Minimal => "minimal",
            Self::Moderate => "moderate",
            Self::Strong => "strong",
        }
    }
}

impl core::fmt::Display for TamperLevel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy-delivered tamper protection settings (#220).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TamperSettings {
    /// Active tamper protection level (`off | minimal | moderate | strong`).
    pub level: TamperLevel,
    /// Read protection level for `%ProgramData%\Palisade\` and cached configuration:
    /// `0` (SYSTEM full + Administrators read), `1` (SYSTEM full only, default), or
    /// `2` (SYSTEM full only + machine-scope DPAPI encryption at rest).
    #[schemars(range(max = 2))]
    pub config_read_level: u8,
    /// Whether `PalisadeAgent` and `PalisadeWatchdog` must remain registered under
    /// `SafeBoot\Minimal` and `SafeBoot\Network` (default `true`).
    pub safe_mode_register: bool,
    /// Seconds between periodic binary and cache integrity verification passes
    /// (`60..=86400`, default `300`).
    #[schemars(range(min = 60, max = 86400))]
    pub integrity_check_interval_s: u32,
    /// Seconds of clock skew between system wall clock and trusted monotonic time
    /// before emitting `tamper.clock.skew` (`60..=3600`, default `300`).
    #[schemars(range(min = 60, max = 3600))]
    pub clock_skew_threshold_s: u32,
}

impl Default for TamperSettings {
    fn default() -> Self {
        Self {
            level: TamperLevel::Moderate,
            config_read_level: 1,
            safe_mode_register: true,
            integrity_check_interval_s: 300,
            clock_skew_threshold_s: 300,
        }
    }
}

impl BreakGlassSettings {
    /// Checks whether `hash` has a valid self-describing Argon2id PHC or
    /// legacy PBKDF2 hash prefix and safe printable-ASCII syntax (never
    /// plaintext).
    #[must_use]
    pub fn valid_secret_hash(hash: &str) -> bool {
        if hash.is_empty() || hash.len() > 256 {
            return false;
        }
        if !hash.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return false;
        }
        if let Some(rest) = hash.strip_prefix("$argon2id$v=19$") {
            let mut parts = rest.split('$');
            let (Some(params), Some(salt), Some(digest), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return false;
            };
            params.starts_with("m=")
                && params.contains(",t=")
                && params.contains(",p=")
                && !salt.is_empty()
                && !digest.is_empty()
        } else if let Some(rest) = hash.strip_prefix("$pal-pbkdf2-sha256$i=") {
            let mut parts = rest.split('$');
            let (Some(iter), Some(salt), Some(digest), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return false;
            };
            !iter.is_empty()
                && iter.bytes().all(|b| b.is_ascii_digit())
                && !salt.is_empty()
                && !digest.is_empty()
        } else {
            false
        }
    }
}

/// How allowed execution decisions are reported by the agent event pipeline
/// (#63, #197).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AllowedEventsMode {
    /// Upload every allowed decision in full.
    Complete,
    /// Upload the first occurrence per tuple per window in full, then count repeats.
    FirstSeen,
    /// Aggregate allowed decisions into periodic summaries (default).
    #[default]
    Summary,
    /// Upload full allowed events only for rules with `effects.log = always`;
    /// other allowed decisions are summarised.
    PerRule,
    /// Suppress allowed execution events (only for explicitly configured exceptions).
    Off,
}

/// Comparison operator for a field predicate in [`EventFilterExpr`] (#63, #197).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventFilterOp {
    /// Exact match (case-insensitive for paths and names).
    Equals,
    /// Prefix match (case-insensitive for paths and names).
    StartsWith,
    /// Suffix match (case-insensitive for paths and names).
    EndsWith,
    /// Substring match (case-insensitive for paths and names).
    Contains,
}

/// Single event-field predicate inside an [`EventFilterExpr`] (#63, #197).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventFieldPredicate {
    /// Dotted event field selector, for example `file.path`, `file.sha256`,
    /// `process.image_path`, `process.cmdline`, `process.parent.image_path`,
    /// `user.sid`, `user.name`, `script.path`, `event_type`, `policy.rule_id`.
    #[schemars(length(min = 1, max = 64))]
    pub field: String,
    /// Comparison operator.
    pub op: EventFilterOp,
    /// Value to match against.
    #[schemars(length(min = 1, max = 512))]
    pub value: String,
}

/// Boolean AND/OR/NOT expression matching event fields for exclusion of
/// summarisable events (#63, #197).
///
/// Blocked, audited, tamper, and security-class events are never excluded by
/// these expressions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EventFilterExpr {
    /// Every child expression must match (logical AND).
    All(Vec<EventFilterExpr>),
    /// At least one child expression must match (logical OR).
    Any(Vec<EventFilterExpr>),
    /// Negates a child expression (logical NOT).
    Not(Box<EventFilterExpr>),
    /// Matches a single event field against a value.
    Predicate(EventFieldPredicate),
}

impl EventFilterExpr {
    /// Maximum nesting depth permitted in a policy-delivered exclusion filter.
    pub const MAX_DEPTH: usize = 6;
    /// Maximum total predicates permitted in one exclusion filter expression.
    pub const MAX_PREDICATES: usize = 32;
    /// Event field names supported by [`EventFieldPredicate::field`].
    pub const ALLOWED_FIELDS: &'static [&'static str] = &[
        "event_type",
        "file.path",
        "file.sha256",
        "file.package_name",
        "process.image_path",
        "process.cmdline",
        "process.sha256",
        "process.parent.image_path",
        "user.sid",
        "user.name",
        "user.domain",
        "script.path",
        "policy.rule_id",
    ];

    /// Validates depth, non-empty groups, predicate count, and field/value bounds.
    #[must_use]
    pub fn valid(&self) -> bool {
        let mut predicates = 0usize;
        self.valid_inner(1, &mut predicates)
    }

    fn valid_inner(&self, depth: usize, predicates: &mut usize) -> bool {
        if depth > Self::MAX_DEPTH {
            return false;
        }
        match self {
            Self::All(items) | Self::Any(items) => {
                !items.is_empty()
                    && items.len() <= Self::MAX_PREDICATES
                    && items
                        .iter()
                        .all(|child| child.valid_inner(depth + 1, predicates))
            }
            Self::Not(child) => child.valid_inner(depth + 1, predicates),
            Self::Predicate(p) => {
                *predicates = predicates.saturating_add(1);
                *predicates <= Self::MAX_PREDICATES
                    && Self::ALLOWED_FIELDS.contains(&p.field.as_str())
                    && !p.value.is_empty()
                    && p.value.len() <= 512
                    && !p.value.chars().any(char::is_control)
            }
        }
    }
}

/// Signed policy-delivered event pipeline settings: allowed-event upload mode,
/// windows, per-type/per-extension/AND-OR exclusion filters, per-rule filter
/// bypasses, and privacy/redaction controls (#63, #197).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct EventSettings {
    /// Allowed-execution upload mode (`summary`, `complete`, `first_seen`,
    /// `per_rule`, or `off`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_mode: Option<AllowedEventsMode>,
    /// When `true` in `summary` mode, the first execution of a previously
    /// unseen file/script SHA-256 on the host is emitted in full before
    /// subsequent executions collapse into summaries (#197).
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub first_seen_ever_full: bool,
    /// Allowed-event summary aggregation window in seconds (300..=86400).
    #[schemars(range(min = 300, max = 86400))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_window_secs: Option<u32>,
    /// Blocked/audit de-duplication window in seconds (0..=86400; 0 disables).
    #[schemars(range(max = 86400))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_dedup_window_secs: Option<u32>,
    /// Non-security event types disabled from upload (e.g. `exec.origin_check`).
    #[schemars(length(max = 64), inner(length(min = 1, max = 64)))]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub disabled_types: Vec<String>,
    /// File extensions excluded for non-security/non-block/non-audit traffic
    /// (e.g. `.tmp`, `.log`).
    #[schemars(length(max = 128), inner(length(min = 1, max = 32)))]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub excluded_extensions: Vec<String>,
    /// Advanced AND/OR/NOT field exclusion filters applied only to
    /// summarisable/non-security events (#63, #197).
    #[schemars(length(max = 32))]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude_filters: Vec<EventFilterExpr>,
    /// Rule IDs whose events bypass `disabled_types`, `excluded_extensions`,
    /// and `exclude_filters` (`ignore_filters`, #197).
    #[schemars(length(max = 256))]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignore_filters_rules: Vec<RuleId>,
    /// Additional regex patterns redacted from command lines and script text
    /// on top of mandatory built-in credential patterns (#63).
    #[schemars(length(max = 32), inner(length(min = 1, max = 512)))]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redact_cmdline_patterns: Vec<String>,
    /// Pseudonymise `user.name` and `user.upn` with a tenant-salted hash (#63).
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub hash_usernames: bool,
    /// Optional PII fields to drop before spooling (e.g. `process.cmdline`,
    /// `user.name`, `user.domain`, `user.upn`, `host.name`, `host.fqdn`,
    /// `script.text`, `user.session.client_hostname`, `user.session.client_ip`).
    #[schemars(length(max = 16), inner(length(min = 1, max = 64)))]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub drop_fields: Vec<String>,
}

/// Cooperative scheduling of initial inventory pages within the resource budgets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanPriority {
    /// Yield for at least 20 ms before each listing page.
    #[default]
    Low,
    /// Yield for at least 2 ms before each listing page.
    Normal,
    /// Start the next page as soon as the resource governor permits.
    High,
}

impl ScanPriority {
    fn is_low(&self) -> bool {
        *self == Self::Low
    }
}

/// Policy-delivered inventory scanning settings (#60, #68).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InventorySettings {
    /// Initial scan priority. All levels follow the same foreground pauses and CPU and I/O caps.
    #[schemars(extend("default" = "low"))]
    #[serde(skip_serializing_if = "ScanPriority::is_low")]
    pub scan_priority: ScanPriority,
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

/// How the agent applies software updates (`update.mode`, #66).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// Never self-update.
    Off,
    /// Only install when an administrator explicitly requests an update for this device.
    #[default]
    Manual,
    /// Follow staged rollouts automatically.
    Auto,
}

/// Which release the device targets (`update.target`, #66).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpdateTarget {
    /// Stay on a specific release version (`major.minor.patch`).
    Pinned {
        /// Exact `major.minor.patch` release version to keep or adopt.
        #[schemars(length(min = 5, max = 32))]
        pinned_version: String,
    },
    /// Track the latest release on the channel, optionally delaying adoption.
    Latest {
        /// Days after release publication before adopting (`0..=365`).
        #[serde(default)]
        #[schemars(range(max = ranges::UPDATE_ADOPTION_DELAY_MAX))]
        adoption_delay_days: u16,
    },
    /// Stay `releases_behind` releases behind latest (N-1, N-2, ...).
    NMinus {
        /// Number of releases to stay behind latest (`1..=10`).
        #[schemars(range(min = 1, max = ranges::UPDATE_RELEASES_BEHIND_MAX))]
        releases_behind: u8,
        /// Days after release publication before adopting (`0..=365`).
        #[serde(default)]
        #[schemars(range(max = ranges::UPDATE_ADOPTION_DELAY_MAX))]
        adoption_delay_days: u16,
    },
}

impl Default for UpdateTarget {
    fn default() -> Self {
        Self::Latest {
            adoption_delay_days: 0,
        }
    }
}

/// A local-time maintenance window for updates (`update.window`, #66).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateWindow {
    /// Days of the week when the window starts. At least one, each once.
    #[schemars(length(min = 1, max = 7))]
    pub days: Vec<crate::scope::Weekday>,
    /// Start hour in local time (`0..=23`).
    #[schemars(range(max = 23))]
    pub start_hour: u8,
    /// End hour in local time (`1..=24`); at or before `start_hour` wraps past midnight.
    #[schemars(range(min = 1, max = 24))]
    pub end_hour: u8,
}

impl UpdateWindow {
    /// Whether this window has at least one unique weekday and valid hour bounds.
    #[must_use]
    pub fn valid(&self) -> bool {
        if self.days.is_empty()
            || self.days.len() > 7
            || self.start_hour > 23
            || !(1..=24).contains(&self.end_hour)
        {
            return false;
        }
        let mut seen = 0u8;
        for day in &self.days {
            let bit = 1u8 << (*day as u8);
            if seen & bit != 0 {
                return false;
            }
            seen |= bit;
        }
        true
    }
}

/// How an update that requires a reboot handles restarts (`update.restart_policy`, #66).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdateRestartPolicy {
    /// Never trigger a reboot automatically.
    #[default]
    Never,
    /// Prompt the signed-in user to reboot.
    PromptUser,
    /// Force a reboot inside the configured maintenance window.
    ForceInWindow,
}

/// Signed per-group settings for agent self-update (`update.*`, #66).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateSettings {
    /// Update mode (`off`, `manual`, `auto`). Defaults to `manual` (fail-closed).
    pub mode: UpdateMode,
    /// Target version policy (`pinned`, `latest`, `n_minus`).
    pub target: UpdateTarget,
    /// Allowed local-time maintenance windows. Empty means any time.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = ranges::UPDATE_WINDOWS_MAX))]
    pub window: Vec<UpdateWindow>,
    /// Maximum percentage of devices updating concurrently (`1..=100`).
    #[schemars(range(min = 1, max = 100))]
    pub max_concurrent_pct: u8,
    /// Maximum devices updated per hour (`0` means unlimited).
    pub max_per_hour: u32,
    /// Whether policy permits server-authorised downgrades (still requires a verified unlock token).
    pub allow_downgrade: bool,
    /// Reboot handling when an update requires a restart.
    pub restart_policy: UpdateRestartPolicy,
    /// Require an authorised update/unlock token for externally initiated updates.
    pub block_external_updates: bool,
    /// Seconds the new version has to prove healthy before automatic rollback (`60..=3600`, default 600).
    #[schemars(range(min = ranges::UPDATE_COMMIT_TIMEOUT_MIN, max = ranges::UPDATE_COMMIT_TIMEOUT_MAX))]
    pub commit_timeout_secs: u32,
    /// Minimum battery percentage required when not on mains power (`0..=100`, default 30).
    #[schemars(range(max = 100))]
    pub min_battery_pct: u8,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            mode: UpdateMode::Manual,
            target: UpdateTarget::default(),
            window: Vec::new(),
            max_concurrent_pct: 10,
            max_per_hour: 100,
            allow_downgrade: false,
            restart_policy: UpdateRestartPolicy::Never,
            block_external_updates: true,
            commit_timeout_secs: ranges::UPDATE_COMMIT_TIMEOUT_DEFAULT,
            min_battery_pct: 30,
        }
    }
}

impl UpdateSettings {
    /// Whether `version` is a well-formed `major.minor.patch` release version.
    #[must_use]
    pub fn valid_release_version(version: &str) -> bool {
        let mut parts = version.split('.');
        let mut next = || {
            let p = parts.next()?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse::<u32>().ok()
        };
        next().is_some() && next().is_some() && next().is_some() && parts.next().is_none()
    }
}

/// Settings that apply to the whole policy. Every field is optional in a
/// document and has the default shown in the schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySettings {
    /// Offline file-signing inputs for repository inventory. Omission trusts no publishers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_signing: Option<super::file_signing::FileSigningSettings>,
    /// Optional transport settings delivered in the signed policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comms: Option<CommsSettings>,
    /// Optional restrictions applied before a requested file may leave the device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_upload: Option<FileUploadSettings>,
    /// Optional endpoint UI presentation settings (#222 `ui.hide_uninstall`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiSettings>,
    /// Optional uninstall policy settings (#222 `uninstall.allow_without_token_when_unmanaged`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uninstall: Option<UninstallSettings>,
    /// Optional break-glass unlock configuration delivered in policy (#222).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub break_glass: Option<BreakGlassSettings>,
    /// Optional event pipeline, filtering, and redaction settings (#63, #197).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<EventSettings>,
    /// Optional tamper protection settings delivered in the signed policy (#220).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tamper: Option<TamperSettings>,
    /// Optional inventory scanning settings (#60, #68).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory: Option<InventorySettings>,
    /// Optional non-persistent VDI settings (#68).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vdi: Option<VdiSettings>,
    /// Optional session logon grace settings for multi-session hosts (#68).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logon_grace: Option<LogonGraceSettings>,
    /// Optional agent self-update settings delivered in policy (#66).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateSettings>,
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

/// Known advanced-setting key toggling the `Kernel-File` ETW provider
/// (create/write/rename/delete provenance, #59). Defaults to `true`.
pub const KERNEL_FILE_KEY: &str = "kernel_file";

/// Known advanced-setting alias toggling file-write provenance capture (#59).
pub const FILE_WRITES_KEY: &str = "file_writes";

impl PolicySettings {
    /// Whether the `Kernel-File` ETW provider (create/write/rename/delete) is
    /// enabled by this policy (#59). Defaults to `true`; setting either
    /// `advanced.kernel_file` or `advanced.file_writes` to `false` disables it.
    #[must_use]
    pub fn kernel_file_enabled(&self) -> bool {
        let explicit = self
            .advanced
            .get(KERNEL_FILE_KEY)
            .or_else(|| self.advanced.get(FILE_WRITES_KEY));
        match explicit {
            Some(AdvancedValue::Bool(enabled)) => *enabled,
            _ => true,
        }
    }
}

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
            file_signing: None,
            comms: None,
            file_upload: None,
            ui: None,
            uninstall: None,
            break_glass: None,
            events: None,
            tamper: None,
            inventory: None,
            vdi: None,
            logon_grace: None,
            update: None,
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
    fn ui_uninstall_and_break_glass_settings_validate() {
        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.ui = Some(UiSettings {
            hide_uninstall: true,
        });
        doc.policy.settings.uninstall = Some(UninstallSettings {
            allow_without_token_when_unmanaged: true,
        });
        doc.policy.settings.break_glass = Some(BreakGlassSettings {
            stopcode_enabled: true,
            stopcode_hash: Some(
                "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    .to_owned(),
            ),
            cli_password_hash: Some(
                "$argon2id$v=19$m=65536,t=3,p=1$BBBBBBBBBBBBBBBBBBBBBB$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
                    .to_owned(),
            ),
            daily_code_enabled: true,
            daily_code_tolerance_days: 1,
            cli_lockout_threshold: 3,
            cli_lockout_window_secs: 1800,
            cli_lockout_duration_secs: 1800,
            cli_lockout_progressive: true,
        });
        assert!(doc.clone().validate().is_ok());

        // Plaintext hashes and out-of-range lockout/tolerance values fail validation.
        doc.policy.settings.break_glass = Some(BreakGlassSettings {
            stopcode_enabled: true,
            stopcode_hash: Some("plaintext-secret".to_owned()),
            cli_password_hash: Some("CorrectHorse#2026".to_owned()),
            daily_code_enabled: true,
            daily_code_tolerance_days: 2,
            cli_lockout_threshold: 0,
            cli_lockout_window_secs: 10,
            cli_lockout_duration_secs: 100_000,
            cli_lockout_progressive: true,
        });
        let errors = doc.validate().unwrap_err();
        for field in [
            "stopcode_hash",
            "cli_password_hash",
            "daily_code_tolerance_days",
            "cli_lockout_threshold",
            "cli_lockout_window_secs",
            "cli_lockout_duration_secs",
        ] {
            assert!(
                errors
                    .iter()
                    .any(|e| e.path == format!("/policy/settings/break_glass/{field}")),
                "missing error for {field}: {errors:?}"
            );
        }
    }

    #[test]
    fn tamper_settings_validate_ranges_and_levels() {
        for level in TamperLevel::ALL {
            let mut doc = PolicyBuilder::new().build();
            doc.policy.settings.tamper = Some(TamperSettings {
                level,
                ..Default::default()
            });
            assert!(doc.validate().is_ok(), "{level}");
        }
        let mut bad = PolicyBuilder::new().build();
        bad.policy.settings.tamper = Some(TamperSettings {
            level: TamperLevel::Strong,
            config_read_level: 3,
            safe_mode_register: false,
            integrity_check_interval_s: 30,
            clock_skew_threshold_s: 7_200,
        });
        let errors = bad.validate().unwrap_err();
        for field in [
            "config_read_level",
            "integrity_check_interval_s",
            "clock_skew_threshold_s",
        ] {
            assert!(
                errors
                    .iter()
                    .any(|e| e.path == format!("/policy/settings/tamper/{field}")),
                "{field}"
            );
        }
    }

    #[test]
    fn kernel_file_advanced_setting_validates_and_toggles() {
        let mut doc = PolicyBuilder::new().build();
        assert!(doc.policy.settings.kernel_file_enabled());

        doc.policy
            .settings
            .advanced
            .insert(KERNEL_FILE_KEY.into(), AdvancedValue::Bool(false));
        assert!(doc.clone().validate().is_ok());
        assert!(!doc.policy.settings.kernel_file_enabled());

        doc.policy
            .settings
            .advanced
            .insert(KERNEL_FILE_KEY.into(), AdvancedValue::Bool(true));
        assert!(doc.clone().validate().is_ok());
        assert!(doc.policy.settings.kernel_file_enabled());

        // Non-boolean value is rejected.
        doc.policy
            .settings
            .advanced
            .insert(KERNEL_FILE_KEY.into(), AdvancedValue::Text("no".into()));
        let errs = doc.clone().validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.path == "/policy/settings/advanced/kernel_file")
        );

        // `file_writes` alias also validates and toggles.
        doc.policy.settings.advanced.clear();
        doc.policy
            .settings
            .advanced
            .insert(FILE_WRITES_KEY.into(), AdvancedValue::Bool(false));
        assert!(doc.clone().validate().is_ok());
        assert!(!doc.policy.settings.kernel_file_enabled());
    }

    #[test]
    fn legacy_inventory_settings_keep_their_wire_encoding_and_low_priority() {
        let legacy = serde_json::json!({"scan_cluster_shared_volumes": true});
        let settings: InventorySettings = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(settings.scan_priority, ScanPriority::Low);
        assert_eq!(serde_json::to_value(settings).unwrap(), legacy);
        assert!(
            serde_json::from_value::<InventorySettings>(
                serde_json::json!({"scan_priority": "realtime"})
            )
            .is_err()
        );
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
                scan_priority: ScanPriority::High,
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

    #[test]
    fn update_settings_validate_targets_windows_and_bounds() {
        use crate::scope::Weekday;

        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.update = Some(UpdateSettings {
            mode: UpdateMode::Auto,
            target: UpdateTarget::Pinned {
                pinned_version: "1.2.3".into(),
            },
            window: vec![UpdateWindow {
                days: vec![Weekday::Mon, Weekday::Wed, Weekday::Fri],
                start_hour: 22,
                end_hour: 4,
            }],
            max_concurrent_pct: 25,
            max_per_hour: 50,
            allow_downgrade: false,
            restart_policy: UpdateRestartPolicy::ForceInWindow,
            block_external_updates: true,
            commit_timeout_secs: 600,
            min_battery_pct: 40,
        });
        assert!(doc.clone().validate().is_ok());
        // Bundle CBOR round-trip ensures every field and enum variant has a registered key.
        let value = crate::bundle::serial::to_value(&doc).unwrap();
        let encoded = crate::bundle::cbor::encode(&value).unwrap();
        let decoded_value = crate::bundle::cbor::decode(&encoded).unwrap();
        let decoded: crate::model::PolicyDocument =
            crate::bundle::serial::from_value(decoded_value).unwrap();
        assert_eq!(decoded.policy.settings.update, doc.policy.settings.update);

        // NMinus and Latest round-trip too.
        for (target, restart_policy) in [
            (
                UpdateTarget::Latest {
                    adoption_delay_days: 7,
                },
                UpdateRestartPolicy::Never,
            ),
            (
                UpdateTarget::NMinus {
                    releases_behind: 1,
                    adoption_delay_days: 14,
                },
                UpdateRestartPolicy::PromptUser,
            ),
        ] {
            doc.policy.settings.update = Some(UpdateSettings {
                mode: UpdateMode::Manual,
                target,
                restart_policy,
                ..UpdateSettings::default()
            });
            assert!(doc.clone().validate().is_ok());
            let value = crate::bundle::serial::to_value(&doc).unwrap();
            let encoded = crate::bundle::cbor::encode(&value).unwrap();
            let decoded_value = crate::bundle::cbor::decode(&encoded).unwrap();
            let decoded: crate::model::PolicyDocument =
                crate::bundle::serial::from_value(decoded_value).unwrap();
            assert_eq!(decoded.policy.settings.update, doc.policy.settings.update);
        }

        // Invalid values fail validation at their exact JSON pointers.
        doc.policy.settings.update = Some(UpdateSettings {
            mode: UpdateMode::Off,
            target: UpdateTarget::Pinned {
                pinned_version: "1.2.3-rc1".into(),
            },
            window: vec![UpdateWindow {
                days: vec![Weekday::Mon, Weekday::Mon],
                start_hour: 24,
                end_hour: 0,
            }],
            max_concurrent_pct: 0,
            max_per_hour: 0,
            allow_downgrade: true,
            restart_policy: UpdateRestartPolicy::Never,
            block_external_updates: false,
            commit_timeout_secs: 30,
            min_battery_pct: 101,
        });
        let errors = doc.clone().validate().unwrap_err();
        for field in [
            "window/0",
            "target/pinned_version",
            "max_concurrent_pct",
            "commit_timeout_secs",
            "min_battery_pct",
        ] {
            assert!(
                errors
                    .iter()
                    .any(|e| e.path == format!("/policy/settings/update/{field}")),
                "{field}: {errors:?}"
            );
        }

        doc.policy.settings.update = Some(UpdateSettings {
            target: UpdateTarget::NMinus {
                releases_behind: 0,
                adoption_delay_days: 366,
            },
            ..UpdateSettings::default()
        });
        let errors = doc.validate().unwrap_err();
        for field in ["target/releases_behind", "target/adoption_delay_days"] {
            assert!(
                errors
                    .iter()
                    .any(|e| e.path == format!("/policy/settings/update/{field}")),
                "{field}: {errors:?}"
            );
        }
    }

    #[test]
    fn policy_apply_window_validates_cbor_roundtrips_and_evaluates_utc_windows() {
        let immediate = PolicyApplyWindow::Immediate;
        assert!(immediate.is_default());
        assert!(immediate.valid());
        assert!(immediate.allows_apply(0, 999));

        let daily = PolicyApplyWindow::Daily {
            start: "02:00".into(),
            end: "04:00".into(),
            jitter_s: 600,
        };
        assert!(!daily.is_default());
        assert!(daily.valid());
        // 01:59 UTC: outside window
        assert!(!daily.allows_apply(3600 + 59 * 60, 0));
        // 02:00 UTC with jitter_seed 0: allowed immediately at start
        assert!(daily.allows_apply(2 * 3600, 0));
        // 02:05 UTC with jitter_seed 600 (offset = 600s = 10 min): still deferred
        assert!(!daily.allows_apply(2 * 3600 + 300, 600));
        // 02:10 UTC with jitter_seed 600: allowed
        assert!(daily.allows_apply(2 * 3600 + 600, 600));
        // 04:00 UTC: end is exclusive
        assert!(!daily.allows_apply(4 * 3600, 0));

        // Overnight wrap-around 22:00..04:00
        let overnight = PolicyApplyWindow::Daily {
            start: "22:00".into(),
            end: "04:00".into(),
            jitter_s: 0,
        };
        assert!(overnight.valid());
        assert!(!overnight.allows_apply(21 * 3600 + 3599, 0));
        assert!(overnight.allows_apply(22 * 3600, 0));
        assert!(overnight.allows_apply(2 * 3600, 0));
        assert!(!overnight.allows_apply(4 * 3600, 0));

        // Invalid windows rejected by validation
        let mut doc = PolicyBuilder::new().build();
        for bad in [
            PolicyApplyWindow::Daily {
                start: "25:00".into(),
                end: "04:00".into(),
                jitter_s: 0,
            },
            PolicyApplyWindow::Daily {
                start: "02:00".into(),
                end: "02:00".into(),
                jitter_s: 0,
            },
            PolicyApplyWindow::Daily {
                start: "02:00".into(),
                end: "04:00".into(),
                jitter_s: 86_401,
            },
        ] {
            assert!(!bad.valid());
            doc.policy.settings.comms = Some(CommsSettings {
                policy_apply_window: bad,
                ..Default::default()
            });
            let errs = doc.clone().validate().unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.path == "/policy/settings/comms/policy_apply_window")
            );
        }

        // CBOR bundle roundtrip for Daily window
        let mut valid_doc = PolicyBuilder::new().build();
        valid_doc.policy.settings.comms = Some(CommsSettings {
            policy_apply_window: daily.clone(),
            ..Default::default()
        });
        assert!(valid_doc.clone().validate().is_ok());
        let encoded = crate::bundle::serial::to_value(&valid_doc).unwrap();
        let decoded: crate::model::PolicyDocument =
            crate::bundle::serial::from_value(encoded).unwrap();
        assert_eq!(
            decoded.policy.settings.comms.unwrap().policy_apply_window,
            daily
        );
    }
}
