//! Typed policy settings.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use palisade_core::driver_abi::SubsystemProcessMode;

use super::{RuleId, ScriptKind};

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_subsystem_allow(mode: &SubsystemProcessMode) -> bool {
    *mode == SubsystemProcessMode::Allow
}

/// Allowed ranges of the numeric settings, used by both the schema and validation.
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
    /// Most criteria per rule a policy may allow (and the default).
    pub const CRITERIA_PER_RULE_MAX: u8 = 32;
    /// Deepest tree a policy may allow (and the default).
    pub const TREE_DEPTH_MAX: u8 = 8;
    /// Most values per criterion a policy may allow (and the default).
    pub const VALUES_PER_CRITERION_MAX: u8 = 25;
    /// Shortest per-rule budget for warm and cold criteria, in milliseconds.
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

macro_rules! str_enum {
    ($(#[$meta:meta])* pub enum $name:ident [$count:literal] $(derive($($extra:ident),*))? {
        $($(#[$vmeta:meta])* $var:ident => $str:literal),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema, $($($extra,)*)?)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$vmeta])* $var,)* }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: [Self; $count] = [$(Self::$var,)*];
            /// The `snake_case` name used in policy documents and bundles.
            #[must_use]
            pub const fn as_str(self) -> &'static str { match self { $(Self::$var => $str,)* } }
        }
    };
}

macro_rules! default_struct {
    ($(#[$meta:meta])* pub struct $name:ident {
        $($(#[$fmeta:meta])* $field:ident : $ty:ty = $def:expr),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(default, deny_unknown_fields)]
        pub struct $name { $($(#[$fmeta])* pub $field: $ty,)* }

        impl Default for $name {
            fn default() -> Self { Self { $($field: $def,)* } }
        }
    };
    ($(#[$meta:meta])* pub struct $name:ident [derive_default] {
        $($(#[$fmeta:meta])* $field:ident : $ty:ty),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(default, deny_unknown_fields)]
        pub struct $name { $($(#[$fmeta])* pub $field: $ty,)* }
    };
}

str_enum!(
    /// A family of cased policy fields for [`PolicySettings::case_sensitivity_defaults`] (#328).
    pub enum CaseSensitivityFamily [11] {
        /// Path fields (`path.*`, including file names, extensions and shares).
        Path => "path",
        /// Signer text fields (`signer.publisher`, `signer.issuer`, `signer.pca`).
        Signer => "signer",
        /// File metadata text fields (`meta.*`).
        Meta => "meta",
        /// MSI text fields (`msi.product_name`, `msi.manufacturer`).
        Msi => "msi",
        /// User name fields (`user.name`).
        User => "user",
        /// Device text and tag fields (`device.*`).
        Device => "device",
        /// Session text fields (`session.client_hostname`).
        Session => "session",
        /// Network name fields (`net.dns_suffix`, `net.location`).
        Net => "net",
        /// Process command-line and argument fields (`process.command_line`, `process.argv`).
        Process => "process",
        /// Environment variable value probes (`env.var`).
        Env => "env",
        /// Registry value probes (`reg.value`).
        Reg => "reg",
    }
);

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
    #[doc = "Defer non-emergency policy updates until the daily UTC window `[start, end)`\n(`HH:MM`, 24-hour clock; wrap-around windows such as `22:00` to `04:00` are\nsupported), plus up to `jitter_s` seconds of per-device stagger."]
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
        let b = value.as_bytes();
        if b.len() != 5 || b[2] != b':' {
            return None;
        }
        let (h, m) = (
            value.get(0..2)?.parse::<u32>().ok()?,
            value.get(3..5)?.parse::<u32>().ok()?,
        );
        (h <= 23 && m <= 59).then_some(h * 3600 + m * 60)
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
                matches!((Self::parse_hhmm(start), Self::parse_hhmm(end)), (Some(s), Some(e)) if s != e && *jitter_s <= 86_400)
            }
        }
    }

    /// Whether a non-emergency policy update may activate at `utc_unix_secs`.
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
        let sec = u32::try_from(utc_unix_secs.rem_euclid(86_400)).unwrap_or(0);
        let (duration, elapsed) = if start_s < end_s {
            (
                end_s - start_s,
                (start_s..end_s).contains(&sec).then(|| sec - start_s),
            )
        } else {
            let e = if sec >= start_s {
                Some(sec - start_s)
            } else if sec < end_s {
                Some((86_400 - start_s) + sec)
            } else {
                None
            };
            ((86_400 - start_s) + end_s, e)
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
            Some(("https", a)) => (a, false),
            Some(("http", a)) => (a, true),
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
            let bad_label = |l: &str| {
                l.is_empty()
                    || l.len() > 63
                    || l.starts_with('-')
                    || l.ends_with('-')
                    || !l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            };
            if host.is_empty() || host.split('.').any(bad_label) {
                return false;
            }
            (host, Some(port))
        };
        !host.is_empty()
            && port.is_some_and(|p| {
                if p.is_empty() {
                    !relay && !authority.ends_with(':')
                } else {
                    p.parse::<u16>().is_ok_and(|n| n > 0)
                }
            })
    }
}

default_struct!(
    #[doc = "Signed per-group communications settings (#62). Absent settings keep\nusing the check-in interval advertised by the server."]
    pub struct CommsSettings {
        /// At most five direct or CONNECT routes. An empty list uses the enrolled endpoint.
        #[schemars(length(max = 5))] #[serde(skip_serializing_if = "Vec::is_empty")]
        endpoints: Vec<CommsEndpoint> = Vec::new(),
        /// Optional HTTPS PAC script resolved by the Windows machine proxy service for each destination.
        #[schemars(length(max = 2048))] #[serde(skip_serializing_if = "Option::is_none")]
        pac_url: Option<String> = None,
        /// Maintain a certificate-authenticated nudge stream when supported by the server.
        push_enabled: bool = true,
        /// Seconds between probes of the method that triggered HTTPS fallback.
        #[schemars(range(min = 300, max = 86400))]
        grpc_retry_interval_s: u32 = 900,
        /// Seconds between check-ins.
        #[schemars(range(min = 10, max = 86400))]
        checkin_interval_s: u32 = 60,
        /// Percentage of the interval added or subtracted independently on each device.
        #[schemars(range(min = 0, max = 100))]
        jitter_pct: u8 = 20,
        /// Pause bulk uploads while continuing heartbeats and policy retrieval.
        heartbeat_only: bool = false,
        /// Per-device upload bandwidth in decimal kilobits per second, zero for unlimited.
        max_upload_kbps: u32 = 0,
        /// What to do when the platform reports a metered connection.
        on_metered: MeteredPolicy = MeteredPolicy::Normal,
        /// Seconds between normal event batches. Priority events are offered at least every five seconds.
        #[schemars(range(min = 1, max = 86400))]
        event_upload_interval_s: u32 = 30,
        /// Seconds between scheduled inventory reconciliations.
        #[schemars(range(min = 1, max = 86400))]
        inventory_upload_interval_s: u32 = 300,
        /// Seconds between background identity negotiation rounds.
        #[schemars(range(min = 1, max = 86400))]
        identity_upload_interval_s: u32 = 300,
        /// When non-emergency policy updates activate after verification (#62).
        #[serde(default, skip_serializing_if = "PolicyApplyWindow::is_default")]
        policy_apply_window: PolicyApplyWindow = PolicyApplyWindow::Immediate,
        /// Seconds without a successful server check-in before flagging prolonged offline state (#62).
        #[schemars(range(min = 60, max = 2_592_000))]
        offline_threshold_s: u32 = 86_400,
    }
);

default_struct!(
    /// Restrictions on binary retrieval. Only executable content is eligible.
    pub struct FileUploadSettings {
        /// Permit retrieval of executable content. Off refuses every binary request.
        allowed: bool = true,
        /// Additional excluded paths. A drive may be `?:` and each folder may end in `*`.
        #[serde(skip_serializing_if = "Vec::is_empty")] #[schemars(length(max = super::perf::limits::MAX_EXCLUSIONS))]
        exclude_paths: Vec<String> = Vec::new(),
        /// Deliver a notice to all active Windows sessions before sending any bytes.
        require_user_notice: bool = false,
    }
);

impl FileUploadSettings {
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

default_struct!(
    /// User-interface presentation settings on the endpoint (#222).
    pub struct UiSettings [derive_default] {
        #[doc = "Hide the Palisade uninstall entry in Windows Programs and Features by\nsetting `NoRemove` and `NoModify` on its Add/Remove Programs key (#222)."]
        hide_uninstall: bool,
    }
);

default_struct!(
    /// Uninstall policy settings on the endpoint (#222).
    pub struct UninstallSettings [derive_default] {
        #[doc = "Allow clean uninstallation without an unlock token once the device has\nbeen moved to the `unmanaged` group and has received a server-signed\n`release` command (#222)."]
        allow_without_token_when_unmanaged: bool,
    }
);

default_struct!(
    #[doc = "Break-glass unlock settings delivered in a signed policy bundle (#222).\n\nPlaintext secrets are never stored in policy documents: `stopcode_hash` and\n`cli_password_hash` must be self-describing Argon2id PHC strings (or legacy\nPBKDF2 hashes)."]
    pub struct BreakGlassSettings {
        #[doc = "Enable the per-group static stop/uninstall secret (Mechanism B). Off by\ndefault because signed per-device tokens are preferred (#222)."]
        stopcode_enabled: bool = false,
        #[doc = "Salted Argon2id (or legacy PBKDF2) hash of the per-group stop/uninstall\nsecret (Mechanism B). Plaintext values fail validation."]
        #[schemars(length(min = 1, max = 256))] #[serde(skip_serializing_if = "Option::is_none")]
        stopcode_hash: Option<String> = None,
        #[doc = "Salted Argon2id (or legacy PBKDF2) hash of the local CLI password\n(Mechanism D). Plaintext values fail validation."]
        #[schemars(length(min = 1, max = 256))] #[serde(skip_serializing_if = "Option::is_none")]
        cli_password_hash: Option<String> = None,
        /// Enable per-device offline rotating daily codes (Mechanism C).
        daily_code_enabled: bool = false,
        /// Calendar-day skew tolerance (`0..=1` days) for daily code verification.
        #[schemars(range(max = 1))]
        daily_code_tolerance_days: u8 = 1,
        #[doc = "Failed CLI authentication attempts within [`Self::cli_lockout_window_secs`]\nbefore local CLI lockout triggers (default 3)."]
        #[schemars(range(min = 1, max = 100))]
        cli_lockout_threshold: u32 = 3,
        /// Sliding window in seconds for counting failed CLI attempts (default 1800).
        #[schemars(range(min = 60, max = 86_400))]
        cli_lockout_window_secs: u32 = 1_800,
        /// Base lockout duration in seconds once the threshold is reached (default 1800).
        #[schemars(range(min = 60, max = 86_400))]
        cli_lockout_duration_secs: u32 = 1_800,
        #[doc = "Double the lockout duration on each consecutive lockout without a\nsuccessful authentication or remote admin unlock (capped at 24 hours)."]
        cli_lockout_progressive: bool = true,
    }
);

impl BreakGlassSettings {
    /// Checks whether `hash` has a valid Argon2id PHC or legacy PBKDF2 hash format.
    #[must_use]
    pub fn valid_secret_hash(hash: &str) -> bool {
        if hash.is_empty() || hash.len() > 256 || !hash.bytes().all(|b| (0x21..=0x7E).contains(&b))
        {
            return false;
        }
        fn split3(rest: &str) -> Option<&str> {
            let mut p = rest.split('$');
            match (p.next(), p.next(), p.next(), p.next()) {
                (Some(a), Some(b), Some(c), None) if !b.is_empty() && !c.is_empty() => Some(a),
                _ => None,
            }
        }
        if let Some(rest) = hash.strip_prefix("$argon2id$v=19$") {
            split3(rest)
                .is_some_and(|p| p.starts_with("m=") && p.contains(",t=") && p.contains(",p="))
        } else if let Some(rest) = hash.strip_prefix("$pal-pbkdf2-sha256$i=") {
            split3(rest).is_some_and(|i| !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()))
        } else {
            false
        }
    }
}

str_enum!(
    /// Tamper protection enforcement level delivered by policy (#220).
    pub enum TamperLevel [4] derive(Default) {
        /// Tamper protection disabled (requires break-glass or server-side RBAC change).
        Off => "off",
        /// File and registry ACL hardening plus mutual watchdog monitoring only.
        Minimal => "minimal",
        #[doc = "Adds IPC caller verification, process mitigation policies, and driver-backed\nhandle and registry protection when the driver is present. Default for servers\nand workstations (#220)."]
        #[default]
        Moderate => "moderate",
        #[doc = "Adds strict image signature policy, call-stack/caller-image IPC checks, and\ndenial of debugger attach even for local administrators."]
        Strong => "strong",
    }
);

impl core::fmt::Display for TamperLevel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

default_struct!(
    /// Policy-delivered tamper protection settings (#220).
    pub struct TamperSettings {
        /// Active tamper protection level (`off | minimal | moderate | strong`).
        level: TamperLevel = TamperLevel::Moderate,
        #[doc = "Read protection level for `%ProgramData%\\Palisade\\` and cached configuration:\n`0` (SYSTEM full + Administrators read), `1` (SYSTEM full only, default), or\n`2` (SYSTEM full only + machine-scope DPAPI encryption at rest)."]
        #[schemars(range(max = 2))]
        config_read_level: u8 = 1,
        #[doc = "Whether `PalisadeAgent` and `PalisadeWatchdog` must remain registered under\n`SafeBoot\\Minimal` and `SafeBoot\\Network` (default `true`)."]
        safe_mode_register: bool = true,
        #[doc = "Seconds between periodic binary and cache integrity verification passes\n(`60..=86400`, default `300`)."]
        #[schemars(range(min = 60, max = 86400))]
        integrity_check_interval_s: u32 = 300,
        #[doc = "Seconds of clock skew between system wall clock and trusted monotonic time\nbefore emitting `tamper.clock.skew` (`60..=3600`, default `300`)."]
        #[schemars(range(min = 60, max = 3600))]
        clock_skew_threshold_s: u32 = 300,
    }
);

#[doc = "How allowed execution decisions are reported by the agent event pipeline\n(#63, #197)."]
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
    #[doc = "Upload full allowed events only for rules with `effects.log = always`;\nother allowed decisions are summarised."]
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
    #[doc = "Dotted event field selector, for example `file.path`, `file.sha256`,\n`process.image_path`, `process.cmdline`, `process.parent.image_path`,\n`user.sid`, `user.name`, `script.path`, `event_type`, `policy.rule_id`."]
    #[schemars(length(min = 1, max = 64))]
    pub field: String,
    /// Comparison operator.
    pub op: EventFilterOp,
    /// Value to match against.
    #[schemars(length(min = 1, max = 512))]
    pub value: String,
}

#[doc = "Boolean AND/OR/NOT expression matching event fields for exclusion of\nsummarisable events (#63, #197).\n\nBlocked, audited, tamper, and security-class events are never excluded by\nthese expressions."]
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
                    && items.iter().all(|c| c.valid_inner(depth + 1, predicates))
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

default_struct!(
    #[doc = "Signed policy-delivered event pipeline settings: allowed-event upload mode,\nwindows, per-type/per-extension/AND-OR exclusion filters, per-rule filter\nbypasses, and privacy/redaction controls (#63, #197)."]
    pub struct EventSettings [derive_default] {
        #[doc = "Allowed-execution upload mode (`summary`, `complete`, `first_seen`,\n`per_rule`, or `off`)."]
        #[serde(skip_serializing_if = "Option::is_none")]
        allowed_mode: Option<AllowedEventsMode>,
        #[doc = "When `true` in `summary` mode, the first execution of a previously\nunseen file/script SHA-256 on the host is emitted in full before\nsubsequent executions collapse into summaries (#197)."]
        #[serde(skip_serializing_if = "core::ops::Not::not")]
        first_seen_ever_full: bool,
        /// Allowed-event summary aggregation window in seconds (300..=86400).
        #[schemars(range(min = 300, max = 86400))] #[serde(skip_serializing_if = "Option::is_none")]
        summary_window_secs: Option<u32>,
        /// Blocked/audit de-duplication window in seconds (0..=86400; 0 disables).
        #[schemars(range(max = 86400))] #[serde(skip_serializing_if = "Option::is_none")]
        block_dedup_window_secs: Option<u32>,
        /// Non-security event types disabled from upload (e.g. `exec.origin_check`).
        #[schemars(length(max = 64), inner(length(min = 1, max = 64)))] #[serde(skip_serializing_if = "Vec::is_empty")]
        disabled_types: Vec<String>,
        #[doc = "File extensions excluded for non-security/non-block/non-audit traffic\n(e.g. `.tmp`, `.log`)."]
        #[schemars(length(max = 128), inner(length(min = 1, max = 32)))] #[serde(skip_serializing_if = "Vec::is_empty")]
        excluded_extensions: Vec<String>,
        #[doc = "Advanced AND/OR/NOT field exclusion filters applied only to\nsummarisable/non-security events (#63, #197)."]
        #[schemars(length(max = 32))] #[serde(skip_serializing_if = "Vec::is_empty")]
        exclude_filters: Vec<EventFilterExpr>,
        #[doc = "Rule IDs whose events bypass `disabled_types`, `excluded_extensions`,\nand `exclude_filters` (`ignore_filters`, #197)."]
        #[schemars(length(max = 256))] #[serde(skip_serializing_if = "Vec::is_empty")]
        ignore_filters_rules: Vec<RuleId>,
        #[doc = "Additional regex patterns redacted from command lines and script text\non top of mandatory built-in credential patterns (#63)."]
        #[schemars(length(max = 32), inner(length(min = 1, max = 512)))] #[serde(skip_serializing_if = "Vec::is_empty")]
        redact_cmdline_patterns: Vec<String>,
        /// Pseudonymise `user.name` and `user.upn` with a tenant-salted hash (#63).
        #[serde(skip_serializing_if = "core::ops::Not::not")]
        hash_usernames: bool,
        #[doc = "Optional PII fields to drop before spooling (e.g. `process.cmdline`,\n`user.name`, `user.domain`, `user.upn`, `host.name`, `host.fqdn`,\n`script.text`, `user.session.client_hostname`, `user.session.client_ip`)."]
        #[schemars(length(max = 16), inner(length(min = 1, max = 64)))] #[serde(skip_serializing_if = "Vec::is_empty")]
        drop_fields: Vec<String>,
    }
);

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

/// Which volumes the file inventory scans (`inventory.volumes`, #60).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VolumeScope {
    /// The volume holding the Windows directory only.
    OsOnly,
    /// Every fixed volume.
    #[default]
    AllFixed,
    /// Every fixed and removable volume.
    AllFixedAndRemovable,
    /// Only the volumes listed in `inventory.custom_volumes`.
    Custom,
}

impl VolumeScope {
    fn is_all_fixed(&self) -> bool {
        *self == Self::AllFixed
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

default_struct!(
    /// Policy-delivered inventory scanning settings (#60, #68).
    pub struct InventorySettings [derive_default] {
        /// Initial scan priority. All levels follow the same foreground pauses and CPU and I/O caps.
        #[schemars(extend("default" = "low"))] #[serde(skip_serializing_if = "ScanPriority::is_low")]
        scan_priority: ScanPriority,
        #[doc = "Include Hyper-V Cluster Shared Volumes (CSV, classified as `OtherFixed`)\nduring inventory scans (#68). Disabled by default so Hyper-V failover\nclusters are not disturbed unless explicitly opted in."]
        scan_cluster_shared_volumes: bool,
        /// Which volumes the file inventory scans (#60).
        #[schemars(extend("default" = "all_fixed"))] #[serde(skip_serializing_if = "VolumeScope::is_all_fixed")]
        volumes: VolumeScope,
        /// Volume roots or GUID paths to scan when `volumes` is `custom` (#60).
        #[schemars(length(max = 64), inner(length(min = 1, max = 260)))] #[serde(skip_serializing_if = "Vec::is_empty")]
        custom_volumes: Vec<String>,
        /// Explicit UNC network paths to include in inventory scans (#60). Empty (off) by default.
        #[schemars(length(max = 64), inner(length(min = 2, max = 512)))] #[serde(skip_serializing_if = "Vec::is_empty")]
        network_paths: Vec<String>,
        /// Include archive formats (ZIP, CAB, 7z, RAR) as inventory candidates (#60).
        #[serde(skip_serializing_if = "is_false")]
        include_archives: bool,
        /// Additional path prefixes excluded from inventory scans (#60).
        #[schemars(length(max = 128), inner(length(min = 1, max = 512)))] #[serde(skip_serializing_if = "Vec::is_empty")]
        exclude_paths: Vec<String>,
        /// Count OS-vendor-signed files under `\Windows` locally without uploading each individually (#60).
        #[serde(skip_serializing_if = "is_false")]
        skip_os_vendor_signed_in_windir: bool,
        /// Maximum file size in bytes to hash during inventory scans; omitted uses the agent default (4 GiB) (#60).
        #[schemars(range(min = 1024))] #[serde(skip_serializing_if = "Option::is_none")]
        max_file_size_for_hash: Option<u64>,
        /// Scan NTFS alternate data streams (`true` by default when omitted) (#60).
        #[serde(skip_serializing_if = "Option::is_none")]
        ads_scan: Option<bool>,
        /// Sniff unknown file extensions in user-writable locations (`true` by default when omitted) (#60).
        #[serde(skip_serializing_if = "Option::is_none")]
        sniff_unknown_extensions: Option<bool>,
    }
);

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
    #[doc = "Each clone boot enrols as a new device; offline clones are cleaned up\nafter `stale_after_hours`."]
    #[default]
    PerClone,
    #[doc = "Clones with the same hostname reuse the existing server device record,\nmatching pooled-desktop naming."]
    ReuseByHostname,
    #[doc = "Clones reuse the server device record keyed by a platform-supplied\npersistent identifier (registry key or environment variable)."]
    ReuseByPersistentId,
}

default_struct!(
    /// Virtual desktop infrastructure (VDI) and non-persistent image settings (#68).
    pub struct VdiSettings {
        #[doc = "Treat devices in this policy scope as non-persistent VDI sessions that\nreset on logoff or reboot. Tunes event spooling and enables bounded\nflush-on-logoff."]
        non_persistent: bool = false,
        /// How the management server handles device records for clones.
        identity_mode: VdiIdentityMode = VdiIdentityMode::PerClone,
        #[doc = "Hours an offline `per_clone` device is kept before cleanup (1 to 720,\ndefault 24)."]
        #[schemars(range(min = VDI_STALE_HOURS_MIN, max = VDI_STALE_HOURS_MAX))]
        stale_after_hours: u32 = VDI_STALE_HOURS_DEFAULT,
        #[doc = "Maximum seconds to wait when flushing buffered audit events on session\nlogoff in non-persistent VDI mode (1 to 10, default 10)."]
        #[schemars(range(min = VDI_LOGOFF_FLUSH_MIN_SECS, max = VDI_LOGOFF_FLUSH_MAX_SECS))]
        logoff_flush_timeout_secs: u8 = VDI_LOGOFF_FLUSH_MAX_SECS,
    }
);

default_struct!(
    #[doc = "Session logon grace window for multi-session hosts (#68).\n\nDisabled by default. When enabled, logon scripts and shell startup processes\nin a newly logged-on interactive session run in audit-only mode for at most\n`max_duration_secs` (or until the shell starts if `end_on_shell_start` is\nset). Mandatory denies and lockdown always enforce (ADR 0004). Validation\nemits a warning whenever enabled because relaxing enforcement during logon\nreduces security coverage."]
    pub struct LogonGraceSettings {
        /// Whether session logon grace is enabled. Off by default.
        enabled: bool = false,
        #[doc = "Maximum grace window after session logon, in seconds (1 to 300,\ndefault 60)."]
        #[schemars(range(min = LOGON_GRACE_SECS_MIN, max = LOGON_GRACE_SECS_MAX))]
        max_duration_secs: u16 = LOGON_GRACE_SECS_DEFAULT,
        #[doc = "End the grace window early as soon as the interactive shell starts in\nthat session."]
        end_on_shell_start: bool = true,
    }
);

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
        self.days.iter().all(|&d| {
            let bit = 1u8 << (d as u8);
            let ok = seen & bit == 0;
            seen |= bit;
            ok
        })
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

default_struct!(
    /// Signed per-group settings for agent self-update (`update.*`, #66).
    pub struct UpdateSettings {
        /// Update mode (`off`, `manual`, `auto`). Defaults to `manual` (fail-closed).
        mode: UpdateMode = UpdateMode::Manual,
        /// Target version policy (`pinned`, `latest`, `n_minus`).
        target: UpdateTarget = UpdateTarget::default(),
        /// Allowed local-time maintenance windows. Empty means any time.
        #[serde(skip_serializing_if = "Vec::is_empty")] #[schemars(length(max = ranges::UPDATE_WINDOWS_MAX))]
        window: Vec<UpdateWindow> = Vec::new(),
        /// Maximum percentage of devices updating concurrently (`1..=100`).
        #[schemars(range(min = 1, max = 100))]
        max_concurrent_pct: u8 = 10,
        /// Maximum devices updated per hour (`0` means unlimited).
        max_per_hour: u32 = 100,
        /// Whether policy permits server-authorised downgrades (still requires a verified unlock token).
        allow_downgrade: bool = false,
        /// Reboot handling when an update requires a restart.
        restart_policy: UpdateRestartPolicy = UpdateRestartPolicy::Never,
        /// Require an authorised update/unlock token for externally initiated updates.
        block_external_updates: bool = true,
        /// Seconds the new version has to prove healthy before automatic rollback (`60..=3600`, default 600).
        #[schemars(range(min = ranges::UPDATE_COMMIT_TIMEOUT_MIN, max = ranges::UPDATE_COMMIT_TIMEOUT_MAX))]
        commit_timeout_secs: u32 = ranges::UPDATE_COMMIT_TIMEOUT_DEFAULT,
        /// Minimum battery percentage required when not on mains power (`0..=100`, default 30).
        #[schemars(range(max = 100))]
        min_battery_pct: u8 = 30,
    }
);

impl UpdateSettings {
    /// Whether `version` is a well-formed `major.minor.patch` release version.
    #[must_use]
    pub fn valid_release_version(version: &str) -> bool {
        let mut parts = version.split('.');
        let mut next = || {
            let p = parts.next()?;
            (!p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse::<u32>().ok())?
        };
        next().is_some() && next().is_some() && next().is_some() && parts.next().is_none()
    }
}

default_struct!(
    #[doc = "Settings that apply to the whole policy. Every field is optional in a\ndocument and has the default shown in the schema."]
    pub struct PolicySettings {
        /// Offline file-signing inputs for repository inventory. Omission trusts no publishers.
        #[serde(skip_serializing_if = "Option::is_none")]
        file_signing: Option<super::file_signing::FileSigningSettings> = None,
        /// Optional transport settings delivered in the signed policy.
        #[serde(skip_serializing_if = "Option::is_none")]
        comms: Option<CommsSettings> = None,
        /// Optional restrictions applied before a requested file may leave the device.
        #[serde(skip_serializing_if = "Option::is_none")]
        file_upload: Option<FileUploadSettings> = None,
        /// Optional endpoint UI presentation settings (#222 `ui.hide_uninstall`).
        #[serde(skip_serializing_if = "Option::is_none")]
        ui: Option<UiSettings> = None,
        /// Optional uninstall policy settings (#222 `uninstall.allow_without_token_when_unmanaged`).
        #[serde(skip_serializing_if = "Option::is_none")]
        uninstall: Option<UninstallSettings> = None,
        /// Optional break-glass unlock configuration delivered in policy (#222).
        #[serde(skip_serializing_if = "Option::is_none")]
        break_glass: Option<BreakGlassSettings> = None,
        /// Optional event pipeline, filtering, and redaction settings (#63, #197).
        #[serde(skip_serializing_if = "Option::is_none")]
        events: Option<EventSettings> = None,
        /// Optional tamper protection settings delivered in the signed policy (#220).
        #[serde(skip_serializing_if = "Option::is_none")]
        tamper: Option<TamperSettings> = None,
        /// Optional inventory scanning settings (#60, #68).
        #[serde(skip_serializing_if = "Option::is_none")]
        inventory: Option<InventorySettings> = None,
        /// Optional non-persistent VDI settings (#68).
        #[serde(skip_serializing_if = "Option::is_none")]
        vdi: Option<VdiSettings> = None,
        /// Optional session logon grace settings for multi-session hosts (#68).
        #[serde(skip_serializing_if = "Option::is_none")]
        logon_grace: Option<LogonGraceSettings> = None,
        /// Optional agent self-update settings delivered in policy (#66).
        #[serde(skip_serializing_if = "Option::is_none")]
        update: Option<UpdateSettings> = None,
        /// Optional typed script-control, PowerShell, AMSI, and LOLBin settings (#92-#100).
        #[serde(skip_serializing_if = "Option::is_none")]
        scripts: Option<crate::scripts::ScriptSettings> = None,
        /// Optional removal of standing local administrator rights (#161).
        #[serde(skip_serializing_if = "Option::is_none")]
        admin_removal: Option<super::privilege::AdminRemovalSettings> = None,
        /// Optional detect-and-revert protection of privileged local groups (#161).
        #[serde(skip_serializing_if = "Option::is_none")]
        privileged_groups: Option<super::privilege::PrivilegedGroupProtection> = None,
        /// Optional privileged-account hygiene evidence (#161, ISM-1647, ISM-1648, ISM-1685).
        #[serde(skip_serializing_if = "Option::is_none")]
        admin_hygiene: Option<super::privilege::AdminHygieneSettings> = None,
        /// Optional memory protection and exploit-mitigation settings (#108).
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_protection: Option<crate::memory::MemoryProtectionSettings> = None,
        /// Control level for scripts of a kind not listed in `script_control_by_kind`.
        script_control: ControlLevel = ControlLevel::Enforce,
        /// Control level per script kind, overriding `script_control`.
        #[serde(skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "unique_keys")] #[schemars(transform = script_kind_keys)]
        script_control_by_kind: BTreeMap<ScriptKind, ControlLevel> = BTreeMap::new(),
        /// Control level for libraries.
        dll_control: ControlLevel = ControlLevel::Enforce,
        /// Control level for drivers.
        driver_control: ControlLevel = ControlLevel::Enforce,
        #[doc = "Linux-subsystem and pico processes, which native policy formats cannot\ncontrol (#111): `allow`, `audit` (record every start) or `deny`. Pair\n`deny` with blocklist entries for the subsystem launchers. Needs the\nPalisade driver."]
        #[serde(skip_serializing_if = "is_subsystem_allow")]
        subsystem_processes: SubsystemProcessMode = SubsystemProcessMode::Allow,
        #[doc = "Whether the agent records process command lines. Off by default for\nprivacy (#18)."]
        capture_command_line: bool = false,
        /// Agent check-in interval, in seconds.
        #[schemars(range(min = POLL_INTERVAL_MIN, max = POLL_INTERVAL_MAX))]
        poll_interval_secs: u32 = 900,
        /// How long a decision may be cached, in seconds. `0` disables the cache.
        #[schemars(range(max = DECISION_CACHE_TTL_MAX))]
        decision_cache_ttl_secs: u32 = 300,
        #[doc = "Durations, in minutes, offered for override sessions (#9). At most 5\nslots, each at most 10080. `0` marks a disabled slot."]
        #[serde(skip_serializing_if = "Vec::is_empty")] #[schemars(length(max = OVERRIDE_SLOTS_MAX), inner(range(max = OVERRIDE_MINUTES_MAX)))]
        override_durations: Vec<u32> = Vec::new(),
        /// Which clock schedules use, unless a schedule sets its own (#38).
        time_zone_basis: TimeZoneBasis = TimeZoneBasis::DeviceLocal,
        #[doc = "How old cached group memberships that are not in the token\n(cloud-directory groups) may be before scopes treat them as unknown,\nin seconds (#38). From 3600 to 86400."]
        #[schemars(range(min = GROUP_CACHE_MAX_AGE_MIN, max = GROUP_CACHE_MAX_AGE_MAX))]
        group_cache_max_age_secs: u32 = GROUP_CACHE_MAX_AGE_MAX,
        #[doc = "Handling for directory membership while disconnected. OS token groups\nremain available. The default uses the ordinary signed freshness limit."]
        #[serde(skip_serializing_if = "GroupResolutionOffline::is_default")]
        group_resolution_offline: GroupResolutionOffline = GroupResolutionOffline::default(),
        /// How many ancestors process criteria may inspect (#31).
        #[schemars(range(min = ANCESTOR_DEPTH_MIN, max = ANCESTOR_DEPTH_MAX))]
        max_ancestor_depth: u8 = 8,
        #[doc = "Most criteria in one rule's match tree (#33): 1 to 32, the fixed\nmaximum and the default. A policy can tighten the limit, never\nraise it."]
        #[schemars(range(min = 1, max = CRITERIA_PER_RULE_MAX))] #[serde(skip_serializing_if = "is_max_criteria_per_rule_default")]
        max_criteria_per_rule: u8 = CRITERIA_PER_RULE_MAX,
        #[doc = "Deepest match tree (#33), where a single criterion has depth 1: 1 to\n8, the fixed maximum and the default."]
        #[schemars(range(min = 1, max = TREE_DEPTH_MAX))] #[serde(skip_serializing_if = "is_max_tree_depth_default")]
        max_tree_depth: u8 = TREE_DEPTH_MAX,
        #[doc = "Most values in one criterion (#33): 1 to 25, the fixed maximum and\nthe default."]
        #[schemars(range(min = 1, max = VALUES_PER_CRITERION_MAX))] #[serde(skip_serializing_if = "is_max_values_per_criterion_default")]
        max_values_per_criterion: u8 = VALUES_PER_CRITERION_MAX,
        #[doc = "The most time, in milliseconds, the agent spends collecting the\nwarm and cold facts of one rule (#33, #329): 1 to 10000, default\n50. A fact not collected in time is unknown, with the trace note\n`condition_timeout`. Separate from the per-decision watchdog (#42)."]
        #[schemars(range(min = CONDITION_BUDGET_MIN, max = CONDITION_BUDGET_MAX))] #[serde(skip_serializing_if = "is_condition_budget_default")]
        condition_budget_ms: u16 = CONDITION_BUDGET_DEFAULT,
        #[doc = "Default case sensitivity per field family (#328). A rule criterion's\nown `case_sensitive` overrides its family default. A path in a\ncase-sensitive directory always forces exact matching regardless of\neither setting."]
        #[serde(skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "unique_keys")] #[schemars(transform = case_sensitivity_family_keys)]
        case_sensitivity_defaults: BTreeMap<CaseSensitivityFamily, bool> = BTreeMap::new(),
        #[doc = "Additional Windows SIDs treated as administrators by path-ACL checks\non top of the built-in OS administrator set (SYSTEM, Administrators,\nTrustedInstaller, etc.) (#328). Additive only: the built-in set\nalways applies. At most 64 SIDs; malformed SIDs fail validation."]
        #[serde(skip_serializing_if = "Vec::is_empty")] #[schemars(length(max = ADMIN_SIDS_MAX))]
        admin_sids: Vec<String> = Vec::new(),
        #[doc = "Engineering settings, including bounded subsystem diagnostics. Unknown\nkeys require `allow_unknown_advanced`. These settings never relax a decision."]
        #[serde(skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "unique_keys")] #[schemars(transform = advanced_keys)]
        advanced: BTreeMap<String, AdvancedValue> = BTreeMap::new(),
        /// Accept keys in `advanced` that the registry does not know.
        allow_unknown_advanced: bool = false,
    }
);

/// Most bytes in an `advanced` key.
pub const ADVANCED_KEY_MAX_BYTES: usize = 128;
/// Known advanced-setting key toggling the `Kernel-File` ETW provider (#59).
pub const KERNEL_FILE_KEY: &str = "kernel_file";
/// Known advanced-setting alias toggling file-write provenance capture (#59).
pub const FILE_WRITES_KEY: &str = "file_writes";
/// Regex pattern for `advanced` keys, enforced by schema and [`is_valid_advanced_key`].
pub const ADVANCED_KEY_PATTERN: &str = "^[a-z][a-z0-9_.-]{0,127}$";

impl PolicySettings {
    /// Whether the `Kernel-File` ETW provider is enabled by this policy (#59).
    #[must_use]
    pub fn kernel_file_enabled(&self) -> bool {
        match self
            .advanced
            .get(KERNEL_FILE_KEY)
            .or_else(|| self.advanced.get(FILE_WRITES_KEY))
        {
            Some(AdvancedValue::Bool(enabled)) => *enabled,
            _ => true,
        }
    }
}

/// Whether `key` is a well-formed `advanced` key.
#[must_use]
pub fn is_valid_advanced_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && key.len() <= ADVANCED_KEY_MAX_BYTES
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

pub(crate) fn unique_keys<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Deserialize<'de> + Ord + core::fmt::Debug,
    V: Deserialize<'de>,
{
    struct Visitor<K, V>(core::marker::PhantomData<(K, V)>);
    impl<'de, K: Deserialize<'de> + Ord + core::fmt::Debug, V: Deserialize<'de>>
        serde::de::Visitor<'de> for Visitor<K, V>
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
            while let Some((k, v)) = map.next_entry::<K, V>()? {
                if out.contains_key(&k) {
                    return Err(serde::de::Error::custom(format_args!(
                        "duplicate key {k:?}"
                    )));
                }
                out.insert(k, v);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(Visitor(core::marker::PhantomData))
}

fn enum_property_names(schema: &mut schemars::Schema, names: Vec<&str>) {
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "enum": names }),
    );
}
fn script_kind_keys(s: &mut schemars::Schema) {
    enum_property_names(s, ScriptKind::ALL.iter().map(|k| k.as_str()).collect());
}
fn case_sensitivity_family_keys(s: &mut schemars::Schema) {
    enum_property_names(
        s,
        CaseSensitivityFamily::ALL
            .iter()
            .map(|k| k.as_str())
            .collect(),
    );
}
fn advanced_keys(schema: &mut schemars::Schema) {
    schema.insert("maxProperties".to_owned(), ADVANCED_KEYS_MAX.into());
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "pattern": ADVANCED_KEY_PATTERN }),
    );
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
    #[doc = "The time zone of the session's user, if the agent can read it, and\notherwise the device's (#38)."]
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

macro_rules! skip_if_eq {
    ($($fn_name:ident ($ty:ty) == $val:expr),* $(,)?) => {$(
        #[allow(clippy::trivially_copy_pass_by_ref)]
        const fn $fn_name(v: &$ty) -> bool { *v == $val }
    )*};
}

skip_if_eq!(
    is_max_criteria_per_rule_default(u8) == CRITERIA_PER_RULE_MAX,
    is_max_tree_depth_default(u8) == TREE_DEPTH_MAX,
    is_max_values_per_criterion_default(u8) == VALUES_PER_CRITERION_MAX,
    is_condition_budget_default(u16) == CONDITION_BUDGET_DEFAULT,
);

#[cfg(test)]
mod comms_tests {
    use super::*;
    use crate::model::PolicyDocument;
    use crate::test_util::PolicyBuilder;

    fn endpoint(url: &str, priority: u8, mode: EndpointMode) -> CommsEndpoint {
        CommsEndpoint {
            url: url.into(),
            priority,
            mode,
        }
    }

    fn assert_err_paths(doc: PolicyDocument, prefix: &str, fields: &[&str]) {
        let errors = doc.validate().unwrap_err();
        for f in fields {
            let path = format!("{prefix}/{f}");
            assert!(
                errors.iter().any(|e| e.path == path),
                "missing {path}: {errors:?}"
            );
        }
    }

    fn cbor_roundtrip(doc: &PolicyDocument) -> PolicyDocument {
        let val = crate::bundle::serial::to_value(doc).unwrap();
        let bytes = crate::bundle::cbor::encode(&val).unwrap();
        crate::bundle::serial::from_value(crate::bundle::cbor::decode(&bytes).unwrap()).unwrap()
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
        let oversized = format!("https://{}", "a".repeat(256));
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
            &oversized,
        ] {
            assert!(!endpoint(url, 0, EndpointMode::Failover).valid(), "{url}");
        }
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
            assert_err_paths(doc.clone(), "/policy/settings/comms", &["pac_url"]);
        }
        let mut endpoints = settings.endpoints.clone();
        endpoints.extend([
            endpoint("https://server", 1, EndpointMode::Loadbalance),
            endpoint("https://server-2", 1, EndpointMode::Failover),
            endpoint("https://server-3", 2, EndpointMode::Loadbalance),
            endpoint("https://server-4", 2, EndpointMode::Loadbalance),
        ]);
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
        assert_err_paths(
            doc,
            "/policy/settings/comms",
            &[
                "endpoints",
                "endpoints/2",
                "endpoints/3",
                "grpc_retry_interval_s",
                "checkin_interval_s",
                "event_upload_interval_s",
                "inventory_upload_interval_s",
                "identity_upload_interval_s",
                "jitter_pct",
            ],
        );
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
            stopcode_enabled: true, daily_code_enabled: true,
            stopcode_hash: Some("$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            cli_password_hash: Some("$argon2id$v=19$m=65536,t=3,p=1$BBBBBBBBBBBBBBBBBBBBBB$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into()),
            ..Default::default()
        });
        assert!(doc.clone().validate().is_ok());

        doc.policy.settings.break_glass = Some(BreakGlassSettings {
            stopcode_enabled: true,
            stopcode_hash: Some("plaintext-secret".into()),
            cli_password_hash: Some("CorrectHorse#2026".into()),
            daily_code_enabled: true,
            daily_code_tolerance_days: 2,
            cli_lockout_threshold: 0,
            cli_lockout_window_secs: 10,
            cli_lockout_duration_secs: 100_000,
            cli_lockout_progressive: true,
        });
        assert_err_paths(
            doc,
            "/policy/settings/break_glass",
            &[
                "stopcode_hash",
                "cli_password_hash",
                "daily_code_tolerance_days",
                "cli_lockout_threshold",
                "cli_lockout_window_secs",
                "cli_lockout_duration_secs",
            ],
        );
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
        assert_err_paths(
            bad,
            "/policy/settings/tamper",
            &[
                "config_read_level",
                "integrity_check_interval_s",
                "clock_skew_threshold_s",
            ],
        );
    }

    #[test]
    fn kernel_file_advanced_setting_validates_and_toggles() {
        let mut doc = PolicyBuilder::new().build();
        assert!(doc.policy.settings.kernel_file_enabled());
        for (key, val, expected) in [
            (KERNEL_FILE_KEY, false, false),
            (KERNEL_FILE_KEY, true, true),
            (FILE_WRITES_KEY, false, false),
        ] {
            doc.policy.settings.advanced.clear();
            doc.policy
                .settings
                .advanced
                .insert(key.into(), AdvancedValue::Bool(val));
            assert!(doc.clone().validate().is_ok());
            assert_eq!(doc.policy.settings.kernel_file_enabled(), expected);
        }
        doc.policy.settings.advanced.clear();
        doc.policy
            .settings
            .advanced
            .insert(KERNEL_FILE_KEY.into(), AdvancedValue::Text("no".into()));
        assert_err_paths(doc, "/policy/settings/advanced", &["kernel_file"]);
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
        use crate::validate::{ErrorCode, Severity};

        assert!(!InventorySettings::default().scan_cluster_shared_volumes);
        let vdi_d = VdiSettings::default();
        assert!(!vdi_d.non_persistent && vdi_d.identity_mode == VdiIdentityMode::PerClone);
        assert_eq!(
            (vdi_d.stale_after_hours, vdi_d.logoff_flush_timeout_secs),
            (24, 10)
        );
        let g_d = LogonGraceSettings::default();
        assert!(!g_d.enabled && g_d.max_duration_secs == 60 && g_d.end_on_shell_start);

        for mode in [
            VdiIdentityMode::PerClone,
            VdiIdentityMode::ReuseByHostname,
            VdiIdentityMode::ReuseByPersistentId,
        ] {
            let mut doc = PolicyBuilder::new().build();
            doc.policy.settings.inventory = Some(InventorySettings {
                scan_priority: ScanPriority::High,
                scan_cluster_shared_volumes: true,
                volumes: VolumeScope::AllFixedAndRemovable,
                custom_volumes: vec![r"D:\".into()],
                network_paths: vec![r"\\files\share".into()],
                include_archives: true,
                exclude_paths: vec![r"\Temp".into()],
                skip_os_vendor_signed_in_windir: true,
                max_file_size_for_hash: Some(64 << 20),
                ads_scan: Some(false),
                sniff_unknown_extensions: Some(false),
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
            let back = cbor_roundtrip(validated.document());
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

        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.logon_grace = Some(LogonGraceSettings::default());
        assert!(
            !doc.validate()
                .expect("valid")
                .warnings()
                .iter()
                .any(|w| w.code == ErrorCode::LogonGraceEnabled)
        );

        let mut bad = PolicyBuilder::new().build();
        bad.policy.settings.vdi = Some(VdiSettings {
            non_persistent: true,
            stale_after_hours: 0,
            logoff_flush_timeout_secs: 11,
            ..Default::default()
        });
        bad.policy.settings.logon_grace = Some(LogonGraceSettings {
            max_duration_secs: 301,
            ..Default::default()
        });
        assert_err_paths(
            bad,
            "/policy/settings",
            &[
                "vdi/stale_after_hours",
                "vdi/logoff_flush_timeout_secs",
                "logon_grace/max_duration_secs",
            ],
        );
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
            restart_policy: UpdateRestartPolicy::ForceInWindow,
            min_battery_pct: 40,
            ..Default::default()
        });
        assert!(doc.clone().validate().is_ok());
        assert_eq!(
            cbor_roundtrip(&doc).policy.settings.update,
            doc.policy.settings.update
        );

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
                ..Default::default()
            });
            assert!(doc.clone().validate().is_ok());
            assert_eq!(
                cbor_roundtrip(&doc).policy.settings.update,
                doc.policy.settings.update
            );
        }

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
            block_external_updates: false,
            commit_timeout_secs: 30,
            min_battery_pct: 101,
            ..Default::default()
        });
        assert_err_paths(
            doc.clone(),
            "/policy/settings/update",
            &[
                "window/0",
                "target/pinned_version",
                "max_concurrent_pct",
                "commit_timeout_secs",
                "min_battery_pct",
            ],
        );

        doc.policy.settings.update = Some(UpdateSettings {
            target: UpdateTarget::NMinus {
                releases_behind: 0,
                adoption_delay_days: 366,
            },
            ..Default::default()
        });
        assert_err_paths(
            doc,
            "/policy/settings/update",
            &["target/releases_behind", "target/adoption_delay_days"],
        );
    }

    #[test]
    fn policy_apply_window_validates_cbor_roundtrips_and_evaluates_utc_windows() {
        let immediate = PolicyApplyWindow::Immediate;
        assert!(immediate.is_default() && immediate.valid() && immediate.allows_apply(0, 999));

        let daily = PolicyApplyWindow::Daily {
            start: "02:00".into(),
            end: "04:00".into(),
            jitter_s: 600,
        };
        assert!(!daily.is_default() && daily.valid());
        for (t, seed, ok) in [
            (3600 + 59 * 60, 0, false),
            (2 * 3600, 0, true),
            (2 * 3600 + 300, 600, false),
            (2 * 3600 + 600, 600, true),
            (4 * 3600, 0, false),
        ] {
            assert_eq!(daily.allows_apply(t, seed), ok);
        }

        let overnight = PolicyApplyWindow::Daily {
            start: "22:00".into(),
            end: "04:00".into(),
            jitter_s: 0,
        };
        assert!(overnight.valid());
        for (t, ok) in [
            (21 * 3600 + 3599, false),
            (22 * 3600, true),
            (2 * 3600, true),
            (4 * 3600, false),
        ] {
            assert_eq!(overnight.allows_apply(t, 0), ok);
        }

        let mut doc = PolicyBuilder::new().build();
        for (start, end, jitter_s) in [
            ("25:00", "04:00", 0),
            ("02:00", "02:00", 0),
            ("02:00", "04:00", 86_401),
        ] {
            let bad = PolicyApplyWindow::Daily {
                start: start.into(),
                end: end.into(),
                jitter_s,
            };
            assert!(!bad.valid());
            doc.policy.settings.comms = Some(CommsSettings {
                policy_apply_window: bad,
                ..Default::default()
            });
            assert_err_paths(
                doc.clone(),
                "/policy/settings/comms",
                &["policy_apply_window"],
            );
        }

        let mut valid_doc = PolicyBuilder::new().build();
        valid_doc.policy.settings.comms = Some(CommsSettings {
            policy_apply_window: daily.clone(),
            ..Default::default()
        });
        assert!(valid_doc.clone().validate().is_ok());
        assert_eq!(
            cbor_roundtrip(&valid_doc)
                .policy
                .settings
                .comms
                .unwrap()
                .policy_apply_window,
            daily
        );
    }
}
