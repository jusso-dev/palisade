//! Audit-configuration health & diagnostics checks (#207).
//!
//! Verifies that the endpoint's Windows audit policy, Group Policy registry
//! keys, and event-log channel settings meet the prerequisites for full
//! telemetry capture:
//!
//! - **Audit Process Creation** (subcategory `{0cce922b-69ae-11d9-bed3-505054503030}`,
//!   Security 4688; ISM-1889).
//! - **Include command line in process creation events**
//!   (`ProcessCreationIncludeCmdLine_Enabled == 1`; ISM-1889).
//! - **PowerShell GPO logging** (`ScriptBlockLogging`, `ModuleLogging`, and
//!   `Transcription`; ISM-1623).
//! - **Event-log channel enablement & minimum size** (Code Integrity
//!   Operational, Code Integrity Verbose when `ci_verbose` is configured,
//!   Security, System, and PowerShell Operational).
//!
//! All OS reads go through testable traits ([`AuditPolicyReader`],
//! [`palisade_core::platform::Registry`], and [`ChannelConfigBackend`]), so
//! the checks are tested deterministically on every OS and surfaced through
//! [`crate::health::subsystem::HealthSubsystem`].

#![forbid(unsafe_code)]

use std::io;
use std::sync::Arc;

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_proto::comms::health::{CheckStatus, MAX_HEALTH_TEXT, SubsystemHealth, clip};
use serde::{Deserialize, Serialize};

use super::channel_mgmt::{CI_OPERATIONAL_SUFFIX, CI_VERBOSE_SUFFIX, ChannelConfigBackend};
use crate::config::EventLogConfig;
use crate::profile::os_ids;

/// Bytes per mebibyte.
const MIB: u64 = 1024 * 1024;
/// Suffix of the Windows PowerShell Operational channel.
const PS_OPERATIONAL_SUFFIX: &str = "-Windows-PowerShell/Operational";
/// Minimum recommended Security channel size (64 MiB).
const MIN_SECURITY_CHANNEL_BYTES: u64 = 64 * MIB;
/// Minimum recommended PowerShell Operational channel size (16 MiB).
const MIN_POWERSHELL_CHANNEL_BYTES: u64 = 16 * MIB;

/// Audit policy state of an OS audit subcategory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSettingStatus {
    /// Auditing is enabled for success and/or failure events.
    Enabled {
        /// Whether success auditing is enabled.
        success: bool,
        /// Whether failure auditing is enabled.
        failure: bool,
    },
    /// Auditing is explicitly disabled (`No Auditing`).
    Disabled,
    /// Audit policy could not be queried (e.g. non-Windows or access denied).
    Unavailable(String),
}

impl AuditSettingStatus {
    /// Returns `true` when at least success auditing is enabled.
    #[must_use]
    pub const fn is_success_enabled(&self) -> bool {
        matches!(self, Self::Enabled { success: true, .. })
    }
}

/// Platform abstraction for querying Windows Advanced Audit Policy (#207).
pub trait AuditPolicyReader: Send + Sync {
    /// Queries the `Audit Process Creation` subcategory
    /// (`{0cce922b-69ae-11d9-bed3-505054503030}`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if querying the audit policy fails.
    fn process_creation_audit(&self) -> io::Result<AuditSettingStatus>;
}

/// Windows implementation of [`AuditPolicyReader`] backed by
/// `AuditQuerySystemPolicy`.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsAuditPolicyReader;

#[cfg(windows)]
impl AuditPolicyReader for WindowsAuditPolicyReader {
    fn process_creation_audit(&self) -> io::Result<AuditSettingStatus> {
        use windows_sys::Win32::Security::Authentication::Identity::{
            POLICY_AUDIT_EVENT_FAILURE, POLICY_AUDIT_EVENT_SUCCESS,
        };
        // Audit Process Creation subcategory: {0cce922b-69ae-11d9-bed3-505054503030}
        const PROCESS_CREATION_GUID: windows_sys::core::GUID = windows_sys::core::GUID {
            data1: 0x0cce_922b,
            data2: 0x69ae,
            data3: 0x11d9,
            data4: [0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30],
        };
        let flags = crate::ffi::eventlog::query_audit_subcategory(&PROCESS_CREATION_GUID)?;
        let success = (flags & POLICY_AUDIT_EVENT_SUCCESS.cast_unsigned()) != 0;
        let failure = (flags & POLICY_AUDIT_EVENT_FAILURE.cast_unsigned()) != 0;
        if success || failure {
            Ok(AuditSettingStatus::Enabled { success, failure })
        } else {
            Ok(AuditSettingStatus::Disabled)
        }
    }
}

/// Evaluated state of a boolean registry/GPO setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingState {
    /// Policy key/value is enabled (`1`).
    Enabled,
    /// Policy key/value is explicitly disabled (`0`) or not configured.
    Disabled,
    /// Registry query failed.
    Unavailable(String),
}

impl SettingState {
    /// Returns `true` when the setting is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Observed state of one required or monitored event-log channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelAuditStatus {
    /// Logical label (for diagnostics).
    pub label: String,
    /// Resolved OS channel name, if installed.
    pub channel_name: Option<String>,
    /// Whether the channel is currently enabled (`None` if absent/unreadable).
    pub enabled: Option<bool>,
    /// Observed maximum log size in bytes (`None` if absent/unreadable).
    pub max_size_bytes: Option<u64>,
    /// Required minimum log size in bytes (`0` if no size floor enforced).
    pub required_min_bytes: u64,
    /// Whether this channel passed both enablement and size checks.
    pub compliant: bool,
}

/// Complete audit-configuration diagnostics report (#207).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditConfigReport {
    /// `Audit Process Creation` subcategory state (Security 4688).
    pub process_creation_audit: AuditSettingStatus,
    /// `ProcessCreationIncludeCmdLine_Enabled` GPO state (ISM-1889).
    pub include_command_line: SettingState,
    /// PowerShell Script Block Logging GPO state (4104; ISM-1623).
    pub ps_script_block_logging: SettingState,
    /// PowerShell Module Logging GPO state (4103; ISM-1623).
    pub ps_module_logging: SettingState,
    /// PowerShell Transcription GPO state (ISM-1623).
    pub ps_transcription: SettingState,
    /// Per-channel enablement and maximum-size check results.
    pub channels: Vec<ChannelAuditStatus>,
    /// Human-readable list of non-compliant or unreadable audit settings.
    pub findings: Vec<String>,
}

impl AuditConfigReport {
    /// Name of the health subsystem row emitted into `HealthDetail::subsystems`.
    pub const HEALTH_ROW_NAME: &'static str = "audit_config";

    /// Returns `true` when every required audit setting and channel is compliant.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.findings.is_empty()
    }

    /// Converts this report into a [`SubsystemHealth`] row suitable for
    /// `HealthDetail::subsystems` (check-ins, `health.json`, and local status).
    #[must_use]
    pub fn to_subsystem_health(&self) -> Option<SubsystemHealth> {
        let name = clip(Self::HEALTH_ROW_NAME)?;
        if self.findings.is_empty() {
            Some(SubsystemHealth {
                name,
                status: CheckStatus::Ok,
                message: None,
                restarts: 0,
            })
        } else {
            let joined = self.findings.join("; ");
            Some(SubsystemHealth {
                name,
                status: CheckStatus::Warn,
                message: clip::<MAX_HEALTH_TEXT>(&joined),
                restarts: 0,
            })
        }
    }
}

/// Callback invoked by [`crate::health::subsystem::HealthSubsystem`] to collect
/// an [`AuditConfigReport`].
pub type AuditConfigChecker = Arc<dyn Fn() -> AuditConfigReport + Send + Sync>;

/// Runs all audit-configuration checks against the supplied platform backends.
#[must_use]
pub fn evaluate_audit_config(
    audit: &dyn AuditPolicyReader,
    registry: &dyn Registry,
    channels: &dyn ChannelConfigBackend,
    config: &EventLogConfig,
) -> AuditConfigReport {
    let mut findings = Vec::new();

    // 1. Audit Process Creation (4688)
    let process_creation_audit = match audit.process_creation_audit() {
        Ok(status) => status,
        Err(e) => AuditSettingStatus::Unavailable(e.to_string()),
    };
    if !process_creation_audit.is_success_enabled() {
        match &process_creation_audit {
            AuditSettingStatus::Unavailable(err) => {
                findings.push(format!("Audit Process Creation check unavailable: {err}"));
            }
            _ => {
                findings
                    .push("Audit Process Creation (4688) success auditing is disabled".to_owned());
            }
        }
    }

    // 2. Include Command Line in Process Creation Events (ISM-1889)
    let include_command_line = read_dword_enabled(
        registry,
        &[os_ids::AUDIT_PROCESS_CREATION_POLICY],
        "ProcessCreationIncludeCmdLine_Enabled",
    );
    if !include_command_line.is_enabled() {
        findings.push("Include command line in process creation events is disabled".to_owned());
    }

    // 3. PowerShell GPOs (Script Block Logging, Module Logging, Transcription)
    let ps_script_block_logging = read_dword_enabled(
        registry,
        &[
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            os_ids::PS_CORE_SCRIPT_BLOCK_LOGGING_POLICY,
        ],
        "EnableScriptBlockLogging",
    );
    if !ps_script_block_logging.is_enabled() {
        findings.push("PowerShell Script Block Logging GPO is disabled".to_owned());
    }

    let ps_module_logging = read_dword_enabled(
        registry,
        &[
            os_ids::PS_MODULE_LOGGING_POLICY,
            os_ids::PS_CORE_MODULE_LOGGING_POLICY,
        ],
        "EnableModuleLogging",
    );
    if !ps_module_logging.is_enabled() {
        findings.push("PowerShell Module Logging GPO is disabled".to_owned());
    }

    let ps_transcription = read_dword_enabled(
        registry,
        &[
            os_ids::PS_TRANSCRIPTION_POLICY,
            os_ids::PS_CORE_TRANSCRIPTION_POLICY,
        ],
        "EnableTranscripting",
    );

    // 4. Event-log channel enablement & min-size checks
    let ci_min_bytes = u64::from(config.ci_channel_min_size_mb).saturating_mul(MIB);
    let installed = match channels.list_channels() {
        Ok(list) => list,
        Err(e) => {
            findings.push(format!("event-log channel enumeration failed: {e}"));
            Vec::new()
        }
    };

    let mut channel_specs: Vec<(&str, ChannelMatch<'_>, u64)> = vec![
        (
            "code_integrity_operational",
            ChannelMatch::Suffix(CI_OPERATIONAL_SUFFIX),
            ci_min_bytes,
        ),
        (
            "security",
            ChannelMatch::Exact("Security"),
            MIN_SECURITY_CHANNEL_BYTES,
        ),
        ("system", ChannelMatch::Exact("System"), 0),
        (
            "powershell_operational",
            ChannelMatch::Suffix(PS_OPERATIONAL_SUFFIX),
            MIN_POWERSHELL_CHANNEL_BYTES,
        ),
    ];
    if config.ci_verbose {
        channel_specs.insert(
            1,
            (
                "code_integrity_verbose",
                ChannelMatch::Suffix(CI_VERBOSE_SUFFIX),
                ci_min_bytes,
            ),
        );
    }

    let mut channel_reports = Vec::with_capacity(channel_specs.len());
    for (label, matcher, min_bytes) in channel_specs {
        let resolved = find_channel(&installed, matcher);
        let Some(name) = resolved else {
            findings.push(format!("event-log channel {label} not found"));
            channel_reports.push(ChannelAuditStatus {
                label: label.to_owned(),
                channel_name: None,
                enabled: None,
                max_size_bytes: None,
                required_min_bytes: min_bytes,
                compliant: false,
            });
            continue;
        };

        match channels.read_channel(name) {
            Ok(Some(cfg)) => {
                let mut compliant = true;
                if !cfg.enabled {
                    compliant = false;
                    findings.push(format!("channel {label} is disabled"));
                }
                if min_bytes > 0 && cfg.max_size_bytes < min_bytes {
                    compliant = false;
                    findings.push(format!(
                        "channel {label} max size {} MiB < required {} MiB",
                        cfg.max_size_bytes / MIB,
                        min_bytes / MIB
                    ));
                }
                channel_reports.push(ChannelAuditStatus {
                    label: label.to_owned(),
                    channel_name: Some(name.to_owned()),
                    enabled: Some(cfg.enabled),
                    max_size_bytes: Some(cfg.max_size_bytes),
                    required_min_bytes: min_bytes,
                    compliant,
                });
            }
            Ok(None) => {
                findings.push(format!("event-log channel {label} vanished"));
                channel_reports.push(ChannelAuditStatus {
                    label: label.to_owned(),
                    channel_name: Some(name.to_owned()),
                    enabled: None,
                    max_size_bytes: None,
                    required_min_bytes: min_bytes,
                    compliant: false,
                });
            }
            Err(e) => {
                findings.push(format!("channel {label} read failed: {e}"));
                channel_reports.push(ChannelAuditStatus {
                    label: label.to_owned(),
                    channel_name: Some(name.to_owned()),
                    enabled: None,
                    max_size_bytes: None,
                    required_min_bytes: min_bytes,
                    compliant: false,
                });
            }
        }
    }

    AuditConfigReport {
        process_creation_audit,
        include_command_line,
        ps_script_block_logging,
        ps_module_logging,
        ps_transcription,
        channels: channel_reports,
        findings,
    }
}

#[derive(Clone, Copy)]
enum ChannelMatch<'a> {
    Exact(&'a str),
    Suffix(&'a str),
}

fn find_channel<'a>(installed: &'a [String], matcher: ChannelMatch<'_>) -> Option<&'a str> {
    match matcher {
        ChannelMatch::Exact(exact) => installed
            .iter()
            .find(|n| n.eq_ignore_ascii_case(exact))
            .map(String::as_str),
        ChannelMatch::Suffix(suffix) => {
            let lower = suffix.to_ascii_lowercase();
            installed
                .iter()
                .find(|n| n.to_ascii_lowercase().ends_with(&lower))
                .map(String::as_str)
        }
    }
}

fn read_dword_enabled(registry: &dyn Registry, paths: &[&str], value_name: &str) -> SettingState {
    let mut last_error: Option<String> = None;
    for path in paths {
        match registry.value(Hive::LocalMachine, path, value_name) {
            Ok(Some(RegistryValue::Dword(v))) if v != 0 => return SettingState::Enabled,
            Ok(_) => {}
            Err(e) => last_error = Some(e.to_string()),
        }
    }
    match last_error {
        Some(err) => SettingState::Unavailable(err),
        None => SettingState::Disabled,
    }
}

#[cfg(test)]
mod tests {
    use palisade_core::test_util::MockRegistry;

    use super::*;
    use crate::eventlog::channel_mgmt::{ChannelConfig, ChannelConfigBackend};

    struct MockAudit(AuditSettingStatus);
    impl AuditPolicyReader for MockAudit {
        fn process_creation_audit(&self) -> io::Result<AuditSettingStatus> {
            Ok(self.0.clone())
        }
    }

    struct StaticChannels(Vec<(String, ChannelConfig)>);
    impl ChannelConfigBackend for StaticChannels {
        fn list_channels(&self) -> io::Result<Vec<String>> {
            Ok(self.0.iter().map(|(n, _)| n.clone()).collect())
        }
        fn read_channel(&self, channel: &str) -> io::Result<Option<ChannelConfig>> {
            Ok(self
                .0
                .iter()
                .find(|(n, _)| n == channel)
                .map(|(_, cfg)| *cfg))
        }
        fn set_enabled(&self, _: &str, _: bool) -> io::Result<()> {
            Ok(())
        }
        fn set_max_size_bytes(&self, _: &str, _: u64) -> io::Result<()> {
            Ok(())
        }
    }

    fn compliant_registry() -> MockRegistry {
        let mut reg = MockRegistry::new();
        reg.set_value(
            Hive::LocalMachine,
            os_ids::AUDIT_PROCESS_CREATION_POLICY,
            "ProcessCreationIncludeCmdLine_Enabled",
            RegistryValue::Dword(1),
        );
        reg.set_value(
            Hive::LocalMachine,
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockLogging",
            RegistryValue::Dword(1),
        );
        reg.set_value(
            Hive::LocalMachine,
            os_ids::PS_MODULE_LOGGING_POLICY,
            "EnableModuleLogging",
            RegistryValue::Dword(1),
        );
        reg.set_value(
            Hive::LocalMachine,
            os_ids::PS_TRANSCRIPTION_POLICY,
            "EnableTranscripting",
            RegistryValue::Dword(1),
        );
        reg
    }

    fn compliant_channels() -> StaticChannels {
        StaticChannels(vec![
            (
                "X-Windows-CodeIntegrity/Operational".into(),
                ChannelConfig {
                    enabled: true,
                    max_size_bytes: 64 * MIB,
                },
            ),
            (
                "X-Windows-CodeIntegrity/Verbose".into(),
                ChannelConfig {
                    enabled: true,
                    max_size_bytes: 64 * MIB,
                },
            ),
            (
                "Security".into(),
                ChannelConfig {
                    enabled: true,
                    max_size_bytes: 128 * MIB,
                },
            ),
            (
                "System".into(),
                ChannelConfig {
                    enabled: true,
                    max_size_bytes: 20 * MIB,
                },
            ),
            (
                "X-Windows-PowerShell/Operational".into(),
                ChannelConfig {
                    enabled: true,
                    max_size_bytes: 32 * MIB,
                },
            ),
        ])
    }

    #[test]
    fn compliant_host_reports_ok_health_row() {
        let audit = MockAudit(AuditSettingStatus::Enabled {
            success: true,
            failure: true,
        });
        let reg = compliant_registry();
        let channels = compliant_channels();
        let cfg = EventLogConfig {
            ci_verbose: true,
            ..Default::default()
        };

        let report = evaluate_audit_config(&audit, &reg, &channels, &cfg);
        assert!(report.is_ok(), "unexpected findings: {:?}", report.findings);
        assert_eq!(report.channels.len(), 5);
        assert!(report.ps_transcription.is_enabled());

        let row = report.to_subsystem_health().unwrap();
        assert_eq!(row.name.as_str(), AuditConfigReport::HEALTH_ROW_NAME);
        assert_eq!(row.status, CheckStatus::Ok);
        assert!(row.message.is_none());
    }

    #[test]
    fn missing_audit_settings_and_undersized_channels_warn() {
        let audit = MockAudit(AuditSettingStatus::Disabled);
        let reg = MockRegistry::new();
        let channels = StaticChannels(vec![
            (
                "X-Windows-CodeIntegrity/Operational".into(),
                ChannelConfig {
                    enabled: true,
                    max_size_bytes: MIB,
                },
            ),
            (
                "Security".into(),
                ChannelConfig {
                    enabled: false,
                    max_size_bytes: 20 * MIB,
                },
            ),
            (
                "System".into(),
                ChannelConfig {
                    enabled: true,
                    max_size_bytes: 10 * MIB,
                },
            ),
        ]);
        let cfg = EventLogConfig::default();

        let report = evaluate_audit_config(&audit, &reg, &channels, &cfg);
        assert!(!report.is_ok());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("Audit Process Creation"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("Include command line"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("Script Block Logging"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("code_integrity_operational max size"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("channel security is disabled"))
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.contains("powershell_operational not found"))
        );

        let row = report.to_subsystem_health().unwrap();
        assert_eq!(row.status, CheckStatus::Warn);
        assert!(row.message.is_some());
    }

    #[test]
    fn health_subsystem_surfaces_audit_config_row_and_diagnostics() {
        use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
        use tokio::sync::Notify;

        struct FixedClock;
        impl Clock for FixedClock {
            fn now_utc(&self) -> UtcTime {
                UtcTime(1_700_000_000_000_000)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        let checker: AuditConfigChecker = Arc::new(|| {
            let audit = MockAudit(AuditSettingStatus::Disabled);
            let reg = MockRegistry::new();
            let channels = compliant_channels();
            evaluate_audit_config(&audit, &reg, &channels, &EventLogConfig::default())
        });
        let health = crate::health::subsystem::HealthSubsystem::new(
            None,
            Arc::new(FixedClock),
            None,
            Arc::new(Notify::new()),
        )
        .with_audit_check(checker);

        let report = crate::supervisor::HealthReport {
            state: crate::lifecycle::AgentState::Running,
            subsystems: Vec::new(),
        };
        let detail = health.check(&report);
        let audit_row = detail
            .subsystems
            .iter()
            .find(|r| r.name.as_str() == AuditConfigReport::HEALTH_ROW_NAME)
            .expect("audit_config row must be present in HealthDetail::subsystems");
        assert_eq!(audit_row.status, CheckStatus::Warn);
        assert!(health.last_audit_config().is_some());
        assert!(!health.last_audit_config().unwrap().is_ok());
    }
}
