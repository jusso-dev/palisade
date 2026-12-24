//! Agent configuration: built-in defaults, overlaid by the install-time file.
//!
//! Issue #56 defines four layers, lowest priority first: built-in defaults,
//! the install-time file `%ProgramData%\Palisade\agent.toml`, policy-delivered
//! agent settings, and local overrides. This module implements the first two.
//! The policy and local-override layers arrive with the policy cache (#61).
//!
//! The file is parsed strictly: unknown keys, wrong types and out-of-range
//! values are errors, so a typo cannot silently fall back to a default. A file
//! that exists but cannot be read or parsed stops the agent from starting
//! instead of running with defaults, because the defaults could be weaker
//! than what the file asked for (for example `fail_mode`). The OS-native
//! policy keeps enforcing while the agent is down (ADR 0012). Only a file
//! that does not exist (first install) falls back to the defaults.

#![forbid(unsafe_code)]

use std::{
    ffi::OsStr,
    fmt,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

use serde::Deserialize;

/// Largest configuration file accepted, in bytes.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Upper bound for `runtime.worker_threads`.
pub const MAX_WORKER_THREADS: usize = 64;
/// Upper bound for `runtime.max_blocking_threads`.
pub const MAX_BLOCKING_THREADS: usize = 256;
/// The default worker count is `min(DEFAULT_WORKER_CAP, cores)`.
pub const DEFAULT_WORKER_CAP: usize = 4;
/// Default number of log files kept.
pub const DEFAULT_LOG_FILES: usize = 10;
/// Default size limit of one log file, in MiB.
pub const DEFAULT_LOG_FILE_MIB: u64 = 10;
/// Upper bound for `log.files`.
pub const MAX_LOG_FILES: usize = 100;
/// Upper bound for `log.file_size_mib`.
pub const MAX_LOG_FILE_MIB: u64 = 1024;
/// Default size of the blocking pool used for file I/O and hashing. The
/// CPU and I/O budgets that refine it are #65.
pub const DEFAULT_BLOCKING_THREADS: usize = 8;
/// Default minimum Code Integrity channel size in MiB (#58).
pub const DEFAULT_CI_CHANNEL_MIN_SIZE_MB: u32 = 64;
/// Upper bound for `eventlog.ci_channel_min_size_mb` (4 GiB).
pub const MAX_CI_CHANNEL_MIN_SIZE_MB: u32 = 4096;
/// Upper bound for `local_events.max_files` (#197).
pub const MAX_LOCAL_EVENT_FILES: usize = 100;
/// Lower bound for `local_events.max_file_bytes` (1 KiB, #197).
pub const MIN_LOCAL_EVENT_FILE_BYTES: u64 = 1024;
/// Upper bound for `local_events.max_file_bytes` (1 GiB, #197).
pub const MAX_LOCAL_EVENT_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// What enforcement components do when the decision engine is unavailable.
///
/// The default is [`FailMode::FailOpen`] for M1. That is a security
/// trade-off: while the agent's engine is down, agent-side decisions allow,
/// and the OS-native policy, which the kernel enforces without the agent,
/// remains the baseline (ADR 0002, ADR 0012). Enforcement components (#113)
/// consume this setting; the service host only carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    /// Allow when the engine is unavailable.
    #[default]
    FailOpen,
    /// Block when the engine is unavailable.
    FailClosed,
}

/// How the agent behaves when Windows is booted in safe mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeModeBehaviour {
    /// Enforce the cached policy.
    EnforceCached,
    /// Evaluate and report, but do not block.
    #[default]
    AuditOnly,
    /// Do not evaluate at all.
    Disabled,
}

/// Maximum level of log records that are emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Informational records and above.
    #[default]
    Info,
    /// Debug records and above.
    Debug,
    /// Everything.
    Trace,
}

impl LogLevel {
    /// Parses a lowercase log level name (matching MSI `LOGLEVEL` and `agent.toml`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "error" => Self::Error,
            "warn" => Self::Warn,
            "info" => Self::Info,
            "debug" => Self::Debug,
            "trace" => Self::Trace,
            _ => return None,
        })
    }
}

/// How much telemetry the agent uploads beyond what policy specifies (#57).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryLevel {
    /// Full telemetry, including detailed diagnostic context.
    Full,
    /// Standard operational telemetry (default).
    #[default]
    Standard,
    /// Minimal telemetry: only essential health and enforcement events.
    Minimal,
}

impl TelemetryLevel {
    /// Parses a lowercase telemetry level name (matching MSI `TELEMETRYLEVEL`
    /// and `agent.toml`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "full" => Self::Full,
            "standard" => Self::Standard,
            "minimal" => Self::Minimal,
            _ => return None,
        })
    }
}

/// Async runtime sizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Worker threads. `None` means `min(4, cores)`.
    pub worker_threads: Option<usize>,
    /// Size of the blocking pool for file I/O and hashing.
    pub max_blocking_threads: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            worker_threads: None,
            max_blocking_threads: DEFAULT_BLOCKING_THREADS,
        }
    }
}

impl RuntimeConfig {
    /// The worker count to use on a machine with `available` cores.
    pub fn effective_worker_threads(&self, available: usize) -> usize {
        self.worker_threads
            .unwrap_or_else(|| available.clamp(1, DEFAULT_WORKER_CAP))
    }
}

/// Log file rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogFiles {
    /// How many files are kept, the current one included.
    pub files: usize,
    /// The size limit of one file, in MiB.
    pub file_size_mib: u64,
}

impl Default for LogFiles {
    fn default() -> Self {
        Self {
            files: DEFAULT_LOG_FILES,
            file_size_mib: DEFAULT_LOG_FILE_MIB,
        }
    }
}

impl LogFiles {
    /// The size limit of one file, in bytes.
    pub fn max_bytes(&self) -> u64 {
        self.file_size_mib.saturating_mul(1024 * 1024)
    }
}

/// Tamper protection settings (install-time defaults overlaid by policy, #220).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TamperConfig {
    /// Enforcement level (`off | minimal | moderate | strong`). Default `moderate`.
    pub level: palisade_policy::model::TamperLevel,
    /// Level 0 allows SYSTEM full + Administrators read; level 1 restricts to
    /// SYSTEM full only; level 2 additionally requires machine-scope DPAPI
    /// encryption of cached policy and state.
    pub config_read_level: u8,
}

impl Default for TamperConfig {
    fn default() -> Self {
        Self {
            level: palisade_policy::model::TamperLevel::Moderate,
            config_read_level: 1,
        }
    }
}

/// Whether the agent deploys the policy to the operating system (ADR 0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeEnforcement {
    /// It does, wherever the OS can load a policy without a restart.
    #[default]
    Auto,
    /// It does not, and removes what it deployed: nothing is blocked.
    Off,
}

/// Shortest trial of an enforcing OS-native policy.
pub const MIN_NATIVE_SOAK_SECS: u32 = 120;
/// Longest trial of an enforcing OS-native policy.
pub const MAX_NATIVE_SOAK_SECS: u32 = 24 * 60 * 60;

/// Boot-time policy-cache settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Whether the policy is deployed to the operating system.
    pub native: NativeEnforcement,
    /// Seconds a new enforcing OS-native policy has to show that the device
    /// still works before the previous one comes back.
    pub native_soak_secs: u32,
    /// Installed enforcement strategy for emergency recovery.
    pub enforcement_strategy: crate::policy_cache::Enforcement,
    /// Requested signature policy. Release agents retain enforce without a signed group opt-in.
    pub signature_mode: palisade_proto::policy_bundle::SignatureMode,
    /// Seconds between full policy integrity checks.
    pub reverify_interval_secs: u32,
    /// Seconds without a confirmed current policy before reporting staleness.
    pub stale_after_secs: u32,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            native: NativeEnforcement::Auto,
            native_soak_secs: 30 * 60,
            enforcement_strategy: Default::default(),
            signature_mode: Default::default(),
            reverify_interval_secs: 15 * 60,
            stale_after_secs: 7 * 24 * 60 * 60,
        }
    }
}

impl PolicyConfig {
    /// The staleness window shared by service and administrative imports.
    pub fn stale_after(self) -> palisade_proto::policy_bundle::stale::StaleAfter {
        palisade_proto::policy_bundle::stale::StaleAfter::new(std::time::Duration::from_secs(
            u64::from(self.stale_after_secs),
        ))
    }
    /// Only development builds may opt into relaxed verification at install time.
    pub fn effective_mode(self) -> palisade_proto::policy_bundle::EffectiveMode {
        use palisade_proto::policy_bundle::{EffectiveMode, ModeGate};
        EffectiveMode::resolve(
            self.signature_mode,
            ModeGate {
                dev_build: cfg!(all(debug_assertions, feature = "test-util")),
                group_opt_in: false,
            },
        )
    }
}

/// Native OS event-log capture and channel management settings (#58, #207).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventLogConfig {
    /// Days of retained events to read the first time a native log is opened.
    /// Zero subscribes to future records only on first start.
    pub backfill_days: u16,
    /// Whether the agent enables and subscribes to the Code Integrity Verbose
    /// channel (`*-Windows-CodeIntegrity/Verbose`). Original state is recorded
    /// so uninstall or policy disable restores it (#58).
    pub ci_verbose: bool,
    /// Subscribe to installed PowerShell operational logs, which can contain script text.
    pub powershell_operational: bool,
    /// Subscribe to `PowerShellCore/Analytic` (event 16387 constrained-language audit, #58/#207).
    pub powershell_analytic: bool,
    /// Subscribe to the Windows `Security` log (4688/4624/4625/4648/4672/account & group changes/4719/1102, #207).
    pub security_log: bool,
    /// Subscribe to the Windows `System` log (104 log clear, 7045 service install, 7040 start type, #207).
    pub system_log: bool,
    /// Keep OS-native decision events alongside matching Palisade engine decisions instead of suppressing duplicates (#207).
    pub keep_os_duplicates: bool,
    /// Minimum maximum-size (in MiB) enforced on Code Integrity channels to
    /// prevent wrap-around loss; 0 disables automatic channel resizing (#58).
    pub ci_channel_min_size_mb: u32,
}
impl Default for EventLogConfig {
    fn default() -> Self {
        Self {
            backfill_days: 7,
            ci_verbose: false,
            powershell_operational: false,
            powershell_analytic: false,
            security_log: false,
            system_log: false,
            keep_os_duplicates: false,
            ci_channel_min_size_mb: DEFAULT_CI_CHANNEL_MIN_SIZE_MB,
        }
    }
}

/// Cryptographic policy settings (`[crypto]`, #223).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CryptoConfig {
    /// TLS cipher suite & key exchange profile (`default` or `asd-strict`).
    pub profile: crate::comms::tls::CryptoProfile,
}

/// Transport verification settings (`[transport]`, #223).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransportConfig {
    /// Server certificate trust mode (`pinned` or `pinned+os`).
    pub trust: crate::comms::tls::TrustMode,
}

/// Local rotating JSON-lines event sink settings (`[local_events]`, #197).
///
/// When enabled, every kept canonical event is mirrored to rotated
/// `events.jsonl*` files independent of management-server reachability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEventsConfig {
    /// Whether the local rotating JSON-lines event sink is enabled. Default `false`.
    pub enabled: bool,
    /// Optional explicit output directory. When `None`, defaults to
    /// `<install-dir>\events` (sibling of the spool/log directories).
    pub dir: Option<PathBuf>,
    /// Maximum number of rotated files kept, including the active file (default 10).
    pub max_files: usize,
    /// Maximum size of each file in bytes before rotating (default 50 MiB).
    pub max_file_bytes: u64,
}

impl Default for LocalEventsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: None,
            max_files: crate::pipeline::file_sink::DEFAULT_FILE_SINK_FILES,
            max_file_bytes: crate::pipeline::file_sink::DEFAULT_FILE_SINK_BYTES,
        }
    }
}

/// Optional settings from the `[local_events]` table (#197).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalEventsLayer {
    /// `local_events.enabled`.
    pub enabled: Option<bool>,
    /// `local_events.dir`.
    pub dir: Option<PathBuf>,
    /// `local_events.max_files`.
    pub max_files: Option<usize>,
    /// `local_events.max_file_bytes`.
    pub max_file_bytes: Option<u64>,
}

/// How a cloned or golden-image VM handles its inherited file inventory (#68).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloneInventoryMode {
    /// Inherit the sealed template's baseline inventory and upload only deltas.
    #[default]
    InheritTemplate,
    /// Skip template upload and track only changes observed after clone boot.
    DeltaOnly,
    /// Discard any inherited inventory and run a full baseline scan on first boot.
    FullRescan,
}

/// Inventory scanning settings (#60, #68).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InventoryConfig {
    /// Include Hyper-V Cluster Shared Volumes (CSV, classified as `OtherFixed`)
    /// during inventory scans. Off by default so failover clusters are not
    /// disturbed unless opted in.
    pub scan_cluster_shared_volumes: bool,
    /// How a clone booted from a sealed golden image handles its inherited
    /// inventory database (#68).
    pub clone_mode: CloneInventoryMode,
}

/// Install-time public recipient for diagnostics from a single enrolled tenant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct SupportBundleRecipient {
    /// Tenant assigned at enrolment.
    pub tenant: palisade_proto::events::TenantId,
    /// Tenant X25519 support public key.
    pub public_key: palisade_proto::support_bundle::SupportPublicKey,
}

/// The effective agent configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentConfig {
    /// Install-time recipient for server-requested support bundles.
    pub support_bundle: Option<SupportBundleRecipient>,
    /// Air-gapped / offline installation (`offline = true`, #57). When set,
    /// the agent runs unmanaged against its local signed policy cache without
    /// contacting a management server.
    pub offline: bool,
    /// Telemetry upload verbosity beyond policy requirements (`TELEMETRYLEVEL`).
    pub telemetry_level: TelemetryLevel,
    /// Native event-channel capture on this host.
    pub eventlog: EventLogConfig,
    /// Inventory scanning settings (#60, #68).
    pub inventory: InventoryConfig,
    /// Policy cache settings.
    pub policy: PolicyConfig,
    /// Cached policy read protection.
    pub tamper: TamperConfig,
    /// Cryptographic profile (`default` | `asd-strict`, #223).
    pub crypto: CryptoConfig,
    /// Transport trust verification mode (`pinned` | `pinned+os`, #223).
    pub transport: TransportConfig,
    /// See [`FailMode`].
    pub fail_mode: FailMode,
    /// See [`SafeModeBehaviour`].
    pub safe_mode_behaviour: SafeModeBehaviour,
    /// Async runtime sizing.
    pub runtime: RuntimeConfig,
    /// Log level.
    pub log_level: LogLevel,
    /// Log file rotation.
    pub log_files: LogFiles,
    /// Local rotating JSON-lines event sink (`[local_events]`, #197).
    pub local_events: LocalEventsConfig,
    /// Whether this device is designated as a packaging/capture station (#72)
    /// that may run live install-capture sessions.
    pub capture_station: bool,
    /// Endpoint compliance probes (`[compliance]`, #210).
    pub compliance: ComplianceConfig,
}

/// Endpoint compliance probe settings (#210). Install-time only: local
/// overrides that set them are rejected, policy-delivered settings cannot
/// carry them, and a changed install file applies when the agent restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComplianceConfig {
    /// Whether the probes run at all.
    pub enabled: bool,
    /// Hours between scheduled runs, `1..=168`. The probes also run at
    /// agent start.
    pub interval_hours: u32,
}

impl Default for ComplianceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: crate::probes::DEFAULT_INTERVAL_HOURS,
        }
    }
}

/// Optional settings from the `[compliance]` table (#210).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceLayer {
    /// `compliance.enabled`.
    pub enabled: Option<bool>,
    /// `compliance.interval_hours`.
    pub interval_hours: Option<u32>,
}

/// One configuration layer: the install-time file, the policy-delivered
/// agent settings or the local overrides (see [`crate::settings`]). Every
/// field is optional and, when set, overrides the layers below.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigLayer {
    /// Install-time recipient for server-requested support bundles.
    pub support_bundle: Option<SupportBundleRecipient>,
    /// Air-gapped / offline mode (`offline = true`, install-time only).
    pub offline: Option<bool>,
    /// `telemetry_level`.
    pub telemetry_level: Option<TelemetryLevel>,
    /// First-start backfill for native event-channel capture.
    pub eventlog: Option<EventLogLayer>,
    /// `[inventory]`.
    pub inventory: Option<InventoryLayer>,
    /// `[policy]`.
    pub policy: Option<PolicyLayer>,
    /// `[tamper]`.
    pub tamper: Option<TamperLayer>,
    /// `[crypto]`.
    pub crypto: Option<CryptoLayer>,
    /// `[transport]`.
    pub transport: Option<TransportLayer>,
    /// `fail_mode`.
    pub fail_mode: Option<FailMode>,
    /// `safe_mode_behaviour`.
    pub safe_mode_behaviour: Option<SafeModeBehaviour>,
    /// `[runtime]`.
    pub runtime: Option<RuntimeLayer>,
    /// `[log]`.
    pub log: Option<LogLayer>,
    /// `[local_events]` (#197).
    pub local_events: Option<LocalEventsLayer>,
    /// `capture_station`.
    pub capture_station: Option<bool>,
    /// `[compliance]` (#210, install-time only).
    pub compliance: Option<ComplianceLayer>,
}

/// Optional settings from the `[crypto]` table (#223).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoLayer {
    /// `crypto.profile`.
    pub profile: Option<crate::comms::tls::CryptoProfile>,
}

/// Optional settings from the `[transport]` table (#223).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransportLayer {
    /// `transport.trust`.
    pub trust: Option<crate::comms::tls::TrustMode>,
}

/// Optional settings from the `[eventlog]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventLogLayer {
    /// Days of retained events to read before subscribing to future events.
    pub backfill_days: Option<u16>,
    /// Whether to enable the Code Integrity Verbose channel (#58).
    pub ci_verbose: Option<bool>,
    /// Whether to collect records from installed PowerShell operational logs.
    pub powershell_operational: Option<bool>,
    /// Whether to collect `PowerShellCore/Analytic` constrained-language audit events (#58/#207).
    pub powershell_analytic: Option<bool>,
    /// Whether to collect Windows `Security` log events (#207).
    pub security_log: Option<bool>,
    /// Whether to collect Windows `System` log events (#207).
    pub system_log: Option<bool>,
    /// Whether to retain OS-native decisions duplicating Palisade engine decisions (#207).
    pub keep_os_duplicates: Option<bool>,
    /// Minimum Code Integrity channel max size in MiB (#58).
    pub ci_channel_min_size_mb: Option<u32>,
}

/// Optional settings from the `[inventory]` table (#68).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryLayer {
    /// Include Hyper-V Cluster Shared Volumes (`OtherFixed`) in inventory scans.
    pub scan_cluster_shared_volumes: Option<bool>,
    /// How a clone booted from a sealed golden image handles its inherited
    /// inventory database (#68).
    pub clone_mode: Option<CloneInventoryMode>,
}

/// The install-time `[policy]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyLayer {
    /// Whether the policy is deployed to the operating system.
    pub native: Option<NativeEnforcement>,
    /// Seconds a new enforcing OS-native policy has to prove itself.
    pub native_soak_secs: Option<u32>,
    /// The pre-execution enforcement strategy installed on this device.
    pub enforcement_strategy: Option<crate::policy_cache::Enforcement>,
    /// Requested signature policy.
    pub signature_mode: Option<palisade_proto::policy_bundle::SignatureMode>,
    /// Seconds between full integrity checks.
    pub reverify_interval_secs: Option<u32>,
    /// Seconds without a confirmed current policy before reporting staleness.
    pub stale_after_secs: Option<u32>,
}

/// The `[tamper]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct TamperLayer {
    /// Tamper protection level (`off | minimal | moderate | strong`).
    pub level: Option<palisade_policy::model::TamperLevel>,
    /// Protection level for cached policy and configuration reads (`0 | 1 | 2`).
    pub config_read_level: Option<u8>,
}

/// The `[runtime]` table of a [`ConfigLayer`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLayer {
    /// `runtime.worker_threads`.
    pub worker_threads: Option<usize>,
    /// `runtime.max_blocking_threads`.
    pub max_blocking_threads: Option<usize>,
}

/// The `[log]` table of a [`ConfigLayer`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogLayer {
    /// `log.level`.
    pub level: Option<LogLevel>,
    /// `log.files`.
    pub files: Option<usize>,
    /// `log.file_size_mib`.
    pub file_size_mib: Option<u64>,
}

impl ConfigLayer {
    /// Parses a layer from strict TOML: unknown keys and wrong types are
    /// errors. Ranges are checked once the layer is applied.
    pub fn from_toml(source: &str) -> Result<Self, ConfigError> {
        toml::from_str(source)
            .map_err(|e| ConfigError::new(ConfigErrorKind::Parse(e.message().to_owned())))
    }

    /// Overlays the fields this layer sets onto `config`, calling `set` with
    /// the dotted key of each one.
    pub fn apply(&self, config: &mut AgentConfig, mut set: impl FnMut(&'static str)) {
        if let Some(offline) = self.offline {
            config.offline = offline;
            set("offline");
        }
        if let Some(level) = self.telemetry_level {
            config.telemetry_level = level;
            set("telemetry_level");
        }
        if let Some(eventlog) = &self.eventlog {
            if let Some(days) = eventlog.backfill_days {
                config.eventlog.backfill_days = days;
                set("eventlog.backfill_days");
            }
            if let Some(verbose) = eventlog.ci_verbose {
                config.eventlog.ci_verbose = verbose;
                set("eventlog.ci_verbose");
            }
            if let Some(enabled) = eventlog.powershell_operational {
                config.eventlog.powershell_operational = enabled;
                set("eventlog.powershell_operational");
            }
            if let Some(enabled) = eventlog.powershell_analytic {
                config.eventlog.powershell_analytic = enabled;
                set("eventlog.powershell_analytic");
            }
            if let Some(enabled) = eventlog.security_log {
                config.eventlog.security_log = enabled;
                set("eventlog.security_log");
            }
            if let Some(enabled) = eventlog.system_log {
                config.eventlog.system_log = enabled;
                set("eventlog.system_log");
            }
            if let Some(keep) = eventlog.keep_os_duplicates {
                config.eventlog.keep_os_duplicates = keep;
                set("eventlog.keep_os_duplicates");
            }
            if let Some(min_mb) = eventlog.ci_channel_min_size_mb {
                config.eventlog.ci_channel_min_size_mb = min_mb;
                set("eventlog.ci_channel_min_size_mb");
            }
        }
        if let Some(inventory) = &self.inventory {
            if let Some(scan_csv) = inventory.scan_cluster_shared_volumes {
                config.inventory.scan_cluster_shared_volumes = scan_csv;
                set("inventory.scan_cluster_shared_volumes");
            }
            if let Some(clone_mode) = inventory.clone_mode {
                config.inventory.clone_mode = clone_mode;
                set("inventory.clone_mode");
            }
        }
        if let Some(policy) = &self.policy {
            if let Some(native) = policy.native {
                config.policy.native = native;
                set("policy.native");
            }
            if let Some(secs) = policy.native_soak_secs {
                config.policy.native_soak_secs = secs;
                set("policy.native_soak_secs");
            }
            if let Some(strategy) = policy.enforcement_strategy {
                config.policy.enforcement_strategy = strategy;
                set("policy.enforcement_strategy");
            }
            if let Some(mode) = policy.signature_mode {
                config.policy.signature_mode = mode;
                set("policy.signature_mode");
            }
            if let Some(secs) = policy.stale_after_secs {
                config.policy.stale_after_secs = secs;
                set("policy.stale_after_secs");
            }
            if let Some(secs) = policy.reverify_interval_secs {
                config.policy.reverify_interval_secs = secs;
                set("policy.reverify_interval_secs");
            }
        }
        if let Some(tamper) = &self.tamper {
            if let Some(level) = tamper.level {
                config.tamper.level = level;
                set("tamper.level");
            }
            if let Some(read_level) = tamper.config_read_level {
                config.tamper.config_read_level = read_level;
                set("tamper.config_read_level");
            }
        }
        if let Some(profile) = self.crypto.as_ref().and_then(|c| c.profile) {
            config.crypto.profile = profile;
            set("crypto.profile");
        }
        if let Some(trust) = self.transport.as_ref().and_then(|t| t.trust) {
            config.transport.trust = trust;
            set("transport.trust");
        }
        if let Some(v) = self.fail_mode {
            config.fail_mode = v;
            set("fail_mode");
        }
        if let Some(v) = self.safe_mode_behaviour {
            config.safe_mode_behaviour = v;
            set("safe_mode_behaviour");
        }
        if let Some(runtime) = &self.runtime {
            if runtime.worker_threads.is_some() {
                config.runtime.worker_threads = runtime.worker_threads;
                set("runtime.worker_threads");
            }
            if let Some(v) = runtime.max_blocking_threads {
                config.runtime.max_blocking_threads = v;
                set("runtime.max_blocking_threads");
            }
        }
        if let Some(log) = &self.log {
            if let Some(level) = log.level {
                config.log_level = level;
                set("log.level");
            }
            if let Some(v) = log.files {
                config.log_files.files = v;
                set("log.files");
            }
            if let Some(v) = log.file_size_mib {
                config.log_files.file_size_mib = v;
                set("log.file_size_mib");
            }
        }
        if let Some(local_events) = &self.local_events {
            if let Some(enabled) = local_events.enabled {
                config.local_events.enabled = enabled;
                set("local_events.enabled");
            }
            if let Some(dir) = &local_events.dir {
                config.local_events.dir = Some(dir.clone());
                set("local_events.dir");
            }
            if let Some(max_files) = local_events.max_files {
                config.local_events.max_files = max_files;
                set("local_events.max_files");
            }
            if let Some(max_file_bytes) = local_events.max_file_bytes {
                config.local_events.max_file_bytes = max_file_bytes;
                set("local_events.max_file_bytes");
            }
        }
        if let Some(capture_station) = self.capture_station {
            config.capture_station = capture_station;
            set("capture_station");
        }
        if let Some(compliance) = &self.compliance {
            if let Some(enabled) = compliance.enabled {
                config.compliance.enabled = enabled;
                set("compliance.enabled");
            }
            if let Some(hours) = compliance.interval_hours {
                config.compliance.interval_hours = hours;
                set("compliance.interval_hours");
            }
        }
    }
}

impl AgentConfig {
    /// Built-in defaults overlaid with the TOML document `source`.
    pub fn from_toml(source: &str) -> Result<Self, ConfigError> {
        let mut layer = ConfigLayer::from_toml(source)?;
        // Only the install-time file sets the pin. Policy and overrides use apply().
        let mut config = Self {
            support_bundle: layer.support_bundle.take(),
            ..Self::default()
        };
        layer.apply(&mut config, |_| {});
        config.validate()?;
        Ok(config)
    }

    /// Checks value ranges.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.policy.stale_after_secs == 0 {
            return Err(ConfigError::new(ConfigErrorKind::Invalid {
                field: "policy.stale_after_secs",
                message: "must be positive".to_owned(),
            }));
        }
        if !(MIN_NATIVE_SOAK_SECS..=MAX_NATIVE_SOAK_SECS).contains(&self.policy.native_soak_secs) {
            return Err(ConfigError::new(ConfigErrorKind::Invalid {
                field: "policy.native_soak_secs",
                message: format!(
                    "must be {MIN_NATIVE_SOAK_SECS} to {MAX_NATIVE_SOAK_SECS}, got {}",
                    self.policy.native_soak_secs
                ),
            }));
        }
        if self.policy.reverify_interval_secs == 0 {
            return Err(ConfigError::new(ConfigErrorKind::Invalid {
                field: "policy.reverify_interval_secs",
                message: "must be positive".to_owned(),
            }));
        }
        if self.eventlog.ci_channel_min_size_mb > MAX_CI_CHANNEL_MIN_SIZE_MB {
            return Err(ConfigError::new(ConfigErrorKind::Invalid {
                field: "eventlog.ci_channel_min_size_mb",
                message: format!(
                    "must be at most {MAX_CI_CHANNEL_MIN_SIZE_MB}, got {}",
                    self.eventlog.ci_channel_min_size_mb
                ),
            }));
        }
        if self.tamper.config_read_level > 2 {
            return Err(ConfigError::new(ConfigErrorKind::Invalid {
                field: "tamper.config_read_level",
                message: "must be 0, 1 or 2".to_owned(),
            }));
        }
        if let Some(n) = self.runtime.worker_threads {
            check_range("runtime.worker_threads", n, MAX_WORKER_THREADS)?;
        }
        check_range(
            "runtime.max_blocking_threads",
            self.runtime.max_blocking_threads,
            MAX_BLOCKING_THREADS,
        )?;
        check_range("log.files", self.log_files.files, MAX_LOG_FILES)?;
        check_range(
            "log.file_size_mib",
            usize::try_from(self.log_files.file_size_mib).unwrap_or(usize::MAX),
            usize::try_from(MAX_LOG_FILE_MIB).unwrap_or(usize::MAX),
        )?;
        if !(1..=crate::probes::MAX_INTERVAL_HOURS).contains(&self.compliance.interval_hours) {
            return Err(ConfigError::new(ConfigErrorKind::Invalid {
                field: "compliance.interval_hours",
                message: format!(
                    "must be between 1 and {}, got {}",
                    crate::probes::MAX_INTERVAL_HOURS,
                    self.compliance.interval_hours
                ),
            }));
        }
        check_range(
            "local_events.max_files",
            self.local_events.max_files,
            MAX_LOCAL_EVENT_FILES,
        )?;
        if !(MIN_LOCAL_EVENT_FILE_BYTES..=MAX_LOCAL_EVENT_FILE_BYTES)
            .contains(&self.local_events.max_file_bytes)
        {
            return Err(ConfigError::new(ConfigErrorKind::Invalid {
                field: "local_events.max_file_bytes",
                message: format!(
                    "must be between {MIN_LOCAL_EVENT_FILE_BYTES} and {MAX_LOCAL_EVENT_FILE_BYTES}, got {}",
                    self.local_events.max_file_bytes
                ),
            }));
        }
        Ok(())
    }
}

fn check_range(field: &'static str, value: usize, max: usize) -> Result<(), ConfigError> {
    if (1..=max).contains(&value) {
        Ok(())
    } else {
        Err(ConfigError::new(ConfigErrorKind::Invalid {
            field,
            message: format!("must be between 1 and {max}, got {value}"),
        }))
    }
}

/// A configuration and where it came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadedConfig {
    /// The effective configuration.
    pub config: AgentConfig,
    /// The file it was read from, or `None` for built-in defaults only.
    pub source: Option<PathBuf>,
}

/// The log directory on Windows: `%ProgramData%\Palisade\logs`, created
/// and ACLed by the installer. `None` on other OSes, where the agent logs to
/// standard error only. The same rules for `ProgramData` apply as for
/// [`default_path`].
pub fn log_dir() -> Result<Option<PathBuf>, ConfigError> {
    Ok(default_path()?.and_then(|p| p.parent().map(|dir| dir.join("logs"))))
}

/// The local-override file on Windows:
/// `%ProgramData%\Palisade\overrides.toml`. `None` on other OSes. It is
/// read only while the policy allows local overrides (see
/// [`crate::settings`]).
pub fn overrides_path() -> Result<Option<PathBuf>, ConfigError> {
    Ok(default_path()?.and_then(|p| p.parent().map(|dir| dir.join("overrides.toml"))))
}

/// The install-time configuration path on Windows:
/// `%ProgramData%\Palisade\agent.toml`. `None` on other OSes.
///
/// On Windows, `ProgramData` must be set to an absolute path. An unset,
/// empty or relative value is an error rather than a reason to skip the
/// file, so a changed environment can neither point the agent at a file
/// relative to its working directory nor make it skip the install-time file
/// and run on weaker defaults.
pub fn default_path() -> Result<Option<PathBuf>, ConfigError> {
    if cfg!(windows) {
        install_path(std::env::var_os("ProgramData").as_deref()).map(Some)
    } else {
        Ok(None)
    }
}

/// `<program_data>\Palisade\agent.toml`, if `program_data` is an absolute
/// path.
pub fn install_path(program_data: Option<&OsStr>) -> Result<PathBuf, ConfigError> {
    let dir = Path::new(program_data.unwrap_or_default());
    if dir.as_os_str().is_empty() {
        return Err(ConfigError::new(ConfigErrorKind::NoInstallDir(
            "ProgramData is not set".to_owned(),
        )));
    }
    if !dir.is_absolute() {
        return Err(ConfigError::new(ConfigErrorKind::NoInstallDir(format!(
            "ProgramData is not an absolute path: {}",
            dir.display()
        ))));
    }
    Ok(dir.join("Palisade").join("agent.toml"))
}

/// Loads the configuration.
///
/// An `explicit` path (from `--config`) must exist. Otherwise the
/// [`default_path`] is used if it exists, and built-in defaults if not
/// (first install, before the installer has written the file).
pub fn load(explicit: Option<&Path>) -> Result<LoadedConfig, ConfigError> {
    let (path, required) = match explicit {
        Some(path) => (path.to_path_buf(), true),
        None => match default_path()? {
            Some(path) => (path, false),
            None => return Ok(defaults()),
        },
    };
    match read_limited(&path) {
        Ok(Some(text)) => AgentConfig::from_toml(&text)
            .map(|config| LoadedConfig {
                config,
                source: Some(path.clone()),
            })
            .map_err(|e| e.at(&path)),
        Ok(None) if !required => Ok(defaults()),
        Ok(None) => Err(ConfigError::new(ConfigErrorKind::Io(io::Error::from(
            io::ErrorKind::NotFound,
        )))
        .at(&path)),
        Err(e) => Err(e.at(&path)),
    }
}

fn defaults() -> LoadedConfig {
    LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    }
}

/// Reads a UTF-8 file of at most [`MAX_CONFIG_BYTES`]. A missing file is
/// `Ok(None)`.
pub(crate) fn read_limited(path: &Path) -> Result<Option<String>, ConfigError> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ConfigError::new(ConfigErrorKind::Io(e))),
    };
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ConfigError::new(ConfigErrorKind::Io(e)))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err(ConfigError::new(ConfigErrorKind::TooLarge {
            limit: MAX_CONFIG_BYTES,
        }));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| ConfigError::new(ConfigErrorKind::NotUtf8))
}

/// A configuration that could not be loaded.
#[derive(Debug)]
pub struct ConfigError {
    path: Option<PathBuf>,
    kind: ConfigErrorKind,
}

/// What went wrong while loading a configuration.
#[derive(Debug)]
pub enum ConfigErrorKind {
    /// The file could not be opened or read.
    Io(io::Error),
    /// The file is larger than the limit.
    TooLarge {
        /// The limit in bytes.
        limit: u64,
    },
    /// The file is not UTF-8.
    NotUtf8,
    /// The file is not valid TOML, has an unknown key or a wrong type.
    Parse(String),
    /// The install-time configuration directory cannot be determined.
    NoInstallDir(String),
    /// A value is out of range.
    Invalid {
        /// The dotted key.
        field: &'static str,
        /// Why it is invalid.
        message: String,
    },
}

impl ConfigError {
    pub(crate) fn new(kind: ConfigErrorKind) -> Self {
        Self { path: None, kind }
    }

    pub(crate) fn at(mut self, path: &Path) -> Self {
        self.path = Some(path.to_path_buf());
        self
    }

    /// The file the error refers to, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// What went wrong.
    pub fn kind(&self) -> &ConfigErrorKind {
        &self.kind
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(path) = &self.path {
            write!(f, "{}: ", path.display())?;
        }
        match &self.kind {
            ConfigErrorKind::Io(e) => write!(f, "cannot read configuration: {e}"),
            ConfigErrorKind::TooLarge { limit } => {
                write!(f, "configuration is larger than {limit} bytes")
            }
            ConfigErrorKind::NotUtf8 => f.write_str("configuration is not valid UTF-8"),
            ConfigErrorKind::Parse(message) => write!(f, "invalid configuration: {message}"),
            ConfigErrorKind::NoInstallDir(message) => {
                write!(f, "cannot locate the configuration file: {message}")
            }
            ConfigErrorKind::Invalid { field, message } => write!(f, "{field} {message}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.kind {
            ConfigErrorKind::Io(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_is_the_defaults() {
        let config = AgentConfig::from_toml("").unwrap();
        assert_eq!(config, AgentConfig::default());
        assert_eq!(config.fail_mode, FailMode::FailOpen);
        assert_eq!(config.safe_mode_behaviour, SafeModeBehaviour::AuditOnly);
        assert_eq!(config.log_level, LogLevel::Info);
        assert_eq!(config.log_files.files, 10);
        assert_eq!(config.log_files.max_bytes(), 10 * 1024 * 1024);
        assert_eq!(config.runtime.worker_threads, None);
        assert_eq!(
            config.runtime.max_blocking_threads,
            DEFAULT_BLOCKING_THREADS
        );
        assert!(!config.capture_station);
    }

    #[test]
    fn compliance_settings_parse_and_validate() {
        let cfg = AgentConfig::default();
        assert!(cfg.compliance.enabled);
        assert_eq!(cfg.compliance.interval_hours, 12);
        let cfg =
            AgentConfig::from_toml("[compliance]\nenabled = false\ninterval_hours = 24\n").unwrap();
        assert!(!cfg.compliance.enabled);
        assert_eq!(cfg.compliance.interval_hours, 24);
        for bad in [0, 169] {
            let err = AgentConfig::from_toml(&format!("[compliance]\ninterval_hours = {bad}\n"))
                .unwrap_err();
            assert!(
                err.to_string().contains("compliance.interval_hours"),
                "{err}"
            );
        }
    }

    #[test]
    fn capture_station_flag_is_parsed() {
        let cfg = AgentConfig::from_toml("capture_station = true\n").unwrap();
        assert!(cfg.capture_station);
    }

    #[test]
    fn file_values_override_defaults() {
        let config = AgentConfig::from_toml(
            r#"
            fail_mode = "fail_closed"
            safe_mode_behaviour = "enforce_cached"
            [runtime]
            worker_threads = 2
            max_blocking_threads = 16
            [log]
            level = "debug"
            files = 3
            file_size_mib = 1
            "#,
        )
        .unwrap();
        assert_eq!(config.fail_mode, FailMode::FailClosed);
        assert_eq!(config.safe_mode_behaviour, SafeModeBehaviour::EnforceCached);
        assert_eq!(config.runtime.worker_threads, Some(2));
        assert_eq!(config.runtime.max_blocking_threads, 16);
        assert_eq!(config.log_level, LogLevel::Debug);
        assert_eq!(
            config.log_files,
            LogFiles {
                files: 3,
                file_size_mib: 1
            }
        );
        assert_eq!(config.log_files.max_bytes(), 1024 * 1024);
        assert!(!config.inventory.scan_cluster_shared_volumes);
    }

    #[test]
    fn inventory_cluster_shared_volumes_setting_parses() {
        assert!(!AgentConfig::default().inventory.scan_cluster_shared_volumes);
        let cfg =
            AgentConfig::from_toml("[inventory]\nscan_cluster_shared_volumes = true\n").unwrap();
        assert!(cfg.inventory.scan_cluster_shared_volumes);
    }

    #[test]
    fn partial_tables_keep_other_defaults() {
        let config = AgentConfig::from_toml("[runtime]\nworker_threads = 3\n").unwrap();
        assert_eq!(config.runtime.worker_threads, Some(3));
        assert_eq!(
            config.runtime.max_blocking_threads,
            DEFAULT_BLOCKING_THREADS
        );
        assert_eq!(config.fail_mode, FailMode::FailOpen);
    }

    #[test]
    fn unknown_keys_and_bad_values_are_rejected() {
        for source in [
            "fail_mod = \"fail_open\"",
            "fail_mode = \"open\"",
            "fail_mode = 1",
            "[runtime]\nworkers = 2",
            "[runtime]\nworker_threads = -1",
            "[log]\nlevel = \"loud\"",
            "[extra]",
            "not toml",
        ] {
            let err = AgentConfig::from_toml(source).unwrap_err();
            assert!(
                matches!(err.kind(), ConfigErrorKind::Parse(_)),
                "{source:?} gave {err}"
            );
        }
    }

    #[test]
    fn boot_config_selects_cache_protection_and_bounds_the_interval() {
        use crate::policy_cache::Enforcement;
        use palisade_proto::policy_bundle::SignatureMode;
        let cfg = AgentConfig::from_toml("[tamper]\nconfig_read_level = 2\n[policy]\nsignature_mode = 'warn'\nreverify_interval_secs = 17\nenforcement_strategy = 'native_only'").unwrap();
        assert_eq!(cfg.tamper.config_read_level, 2);
        assert_eq!(cfg.policy.enforcement_strategy, Enforcement::NativeOnly);
        assert_eq!(cfg.policy.reverify_interval_secs, 17);
        assert_eq!(cfg.policy.signature_mode, SignatureMode::Warn);
        assert_eq!(
            cfg.policy.effective_mode().mode(),
            if cfg!(all(debug_assertions, feature = "test-util")) {
                SignatureMode::Warn
            } else {
                SignatureMode::Enforce
            }
        );
        assert!(AgentConfig::from_toml("[policy]\nreverify_interval_secs = 0").is_err());
        assert_eq!(cfg.policy.native, NativeEnforcement::Auto);
        let off =
            AgentConfig::from_toml("[policy]\nnative = 'off'\nnative_soak_secs = 300").unwrap();
        assert_eq!(off.policy.native, NativeEnforcement::Off);
        assert_eq!(off.policy.native_soak_secs, 300);
        assert!(AgentConfig::from_toml("[policy]\nnative_soak_secs = 30").is_err());
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        for (source, field) in [
            ("[runtime]\nworker_threads = 0", "runtime.worker_threads"),
            ("[runtime]\nworker_threads = 65", "runtime.worker_threads"),
            (
                "[runtime]\nmax_blocking_threads = 0",
                "runtime.max_blocking_threads",
            ),
            (
                "[runtime]\nmax_blocking_threads = 257",
                "runtime.max_blocking_threads",
            ),
            (
                "[tamper]\nconfig_read_level = 3",
                "tamper.config_read_level",
            ),
            ("[log]\nfiles = 0", "log.files"),
            ("[log]\nfiles = 101", "log.files"),
            ("[log]\nfile_size_mib = 0", "log.file_size_mib"),
            ("[log]\nfile_size_mib = 1025", "log.file_size_mib"),
        ] {
            let err = AgentConfig::from_toml(source).unwrap_err();
            assert!(
                matches!(err.kind(), ConfigErrorKind::Invalid { field: f, .. } if *f == field),
                "{source:?} gave {err}"
            );
        }
        assert!(AgentConfig::from_toml("[runtime]\nworker_threads = 64").is_ok());
    }

    #[test]
    fn default_worker_count_is_min_four_cores() {
        let runtime = RuntimeConfig::default();
        assert_eq!(runtime.effective_worker_threads(1), 1);
        assert_eq!(runtime.effective_worker_threads(3), 3);
        assert_eq!(runtime.effective_worker_threads(32), 4);
        assert_eq!(runtime.effective_worker_threads(0), 1);
        let fixed = RuntimeConfig {
            worker_threads: Some(8),
            ..RuntimeConfig::default()
        };
        assert_eq!(fixed.effective_worker_threads(2), 8);
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "palisade-agent-config-{tag}-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn load_reads_an_explicit_file() {
        let dir = TempDir::new("explicit");
        let path = dir.0.join("agent.toml");
        std::fs::write(&path, "fail_mode = \"fail_closed\"\n").unwrap();
        let loaded = load(Some(&path)).unwrap();
        assert_eq!(loaded.source.as_deref(), Some(path.as_path()));
        assert_eq!(loaded.config.fail_mode, FailMode::FailClosed);
    }

    #[test]
    fn explicit_file_must_exist() {
        let dir = TempDir::new("missing");
        let path = dir.0.join("absent.toml");
        let err = load(Some(&path)).unwrap_err();
        assert_eq!(err.path(), Some(path.as_path()));
        assert!(
            matches!(err.kind(), ConfigErrorKind::Io(e) if e.kind() == io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn invalid_file_is_an_error_not_defaults() {
        let dir = TempDir::new("invalid");
        let path = dir.0.join("agent.toml");
        std::fs::write(&path, "fail_mode = \"sometimes\"\n").unwrap();
        let err = load(Some(&path)).unwrap_err();
        assert!(err.to_string().starts_with(&path.display().to_string()));
        assert!(matches!(err.kind(), ConfigErrorKind::Parse(_)));
    }

    #[test]
    fn oversized_and_non_utf8_files_are_rejected() {
        let dir = TempDir::new("limits");
        let big = dir.0.join("big.toml");
        let limit = usize::try_from(MAX_CONFIG_BYTES).unwrap();
        std::fs::write(&big, "#".repeat(limit + 1)).unwrap();
        assert!(matches!(
            load(Some(&big)).unwrap_err().kind(),
            ConfigErrorKind::TooLarge { .. }
        ));
        let exact = dir.0.join("exact.toml");
        std::fs::write(&exact, "#".repeat(limit)).unwrap();
        assert!(load(Some(&exact)).is_ok());
        let binary = dir.0.join("binary.toml");
        std::fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            load(Some(&binary)).unwrap_err().kind(),
            ConfigErrorKind::NotUtf8
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn no_default_path_off_windows() {
        assert_eq!(default_path().unwrap(), None);
        assert_eq!(log_dir().unwrap(), None);
        assert_eq!(overrides_path().unwrap(), None);
        assert_eq!(load(None).unwrap(), defaults());
    }

    #[test]
    fn install_path_requires_an_absolute_program_data() {
        for bad in [None, Some(""), Some("ProgramData"), Some("./ProgramData")] {
            let err = install_path(bad.map(OsStr::new)).unwrap_err();
            assert!(
                matches!(err.kind(), ConfigErrorKind::NoInstallDir(_)),
                "{bad:?} gave {err}"
            );
        }
        // Drive-relative and root-relative paths are not absolute on Windows.
        #[cfg(windows)]
        for bad in ["\\ProgramData", "C:ProgramData"] {
            assert!(install_path(Some(OsStr::new(bad))).is_err(), "{bad}");
        }
        let base = std::env::temp_dir();
        assert!(base.is_absolute());
        assert_eq!(
            install_path(Some(base.as_os_str())).unwrap(),
            base.join("Palisade").join("agent.toml")
        );
    }

    #[test]
    fn local_events_config_parses_and_validates_bounds() {
        let defaults = AgentConfig::default();
        assert!(!defaults.local_events.enabled);
        assert_eq!(defaults.local_events.dir, None);
        assert_eq!(
            defaults.local_events.max_files,
            crate::pipeline::file_sink::DEFAULT_FILE_SINK_FILES
        );
        assert_eq!(
            defaults.local_events.max_file_bytes,
            crate::pipeline::file_sink::DEFAULT_FILE_SINK_BYTES
        );

        let parsed = AgentConfig::from_toml(
            r#"
            [local_events]
            enabled = true
            dir = "/var/log/palisade-events"
            max_files = 5
            max_file_bytes = 65536
            "#,
        )
        .unwrap();
        assert!(parsed.local_events.enabled);
        assert_eq!(
            parsed.local_events.dir,
            Some(PathBuf::from("/var/log/palisade-events"))
        );
        assert_eq!(parsed.local_events.max_files, 5);
        assert_eq!(parsed.local_events.max_file_bytes, 65_536);

        let bad_files = AgentConfig::from_toml(
            r#"
            [local_events]
            max_files = 0
            "#,
        )
        .unwrap_err();
        assert!(matches!(
            bad_files.kind(),
            ConfigErrorKind::Invalid {
                field: "local_events.max_files",
                ..
            }
        ));

        let bad_bytes = AgentConfig::from_toml(
            r#"
            [local_events]
            max_file_bytes = 512
            "#,
        )
        .unwrap_err();
        assert!(matches!(
            bad_bytes.kind(),
            ConfigErrorKind::Invalid {
                field: "local_events.max_file_bytes",
                ..
            }
        ));
    }

    #[test]
    fn inventory_clone_mode_parses_through_config_layers() {
        for (raw, expected) in [
            ("inherit_template", CloneInventoryMode::InheritTemplate),
            ("delta_only", CloneInventoryMode::DeltaOnly),
            ("full_rescan", CloneInventoryMode::FullRescan),
        ] {
            let parsed =
                AgentConfig::from_toml(&format!("[inventory]\nclone_mode = \"{raw}\"\n")).unwrap();
            assert_eq!(parsed.inventory.clone_mode, expected);
        }
    }
}
