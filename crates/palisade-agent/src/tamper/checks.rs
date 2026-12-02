//! Portable tamper-detection checks and watch-hook abstractions (#220):
//!
//! - Image File Execution Options (`IFEO`) and `SilentProcessExit` tampering
//!   on `palisade*.exe` binaries.
//! - `SafeBoot\Minimal` and `SafeBoot\Network` service registration checks and
//!   `tamper.boot.safe_mode` reporting.
//! - Windows Event Log clear detection (Event ID `1102` on `Security`, `104`
//!   on `System` / `Palisade-Agent/Operational`).
//! - Testable watch-hook abstractions ([`WatchTrigger`], [`TamperWatcher`],
//!   [`WatchDebouncer`]) that decouple `ReadDirectoryChangesW` and
//!   `RegNotifyChangeKeyValue` from the tamper subsystem loop.

#![forbid(unsafe_code)]

use std::{path::PathBuf, time::Duration};

use palisade_core::platform::{Clock, Hive, MonotonicTime, Registry, RegistryValue};

use crate::{
    boot::{self, BootMode},
    profile::os_ids,
};

use super::events::{TamperEvent, TamperEventKind, TamperSink};

/// SafeBoot Minimal service registration root.
pub const SAFE_BOOT_MINIMAL_KEY: &str = r"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal";

/// SafeBoot Network service registration root.
pub const SAFE_BOOT_NETWORK_KEY: &str = r"SYSTEM\CurrentControlSet\Control\SafeBoot\Network";

/// Windows Event ID for Security audit log cleared (`Security` channel).
pub const EVENT_ID_SECURITY_LOG_CLEARED: u32 = 1102;

/// Windows Event ID for System / custom operational event log cleared.
pub const EVENT_ID_EVENT_LOG_CLEARED: u32 = 104;

/// Palisade executables protected against IFEO and SilentProcessExit hijacking.
pub const PROTECTED_EXECUTABLES: &[&str] = &[
    "palisade-agent.exe",
    "palisade-watchdog.exe",
    "palisade-session.exe",
    "palisade-tray.exe",
    "pal.exe",
];

/// Palisade services expected in SafeBoot keys when `safe_mode_register` is on.
pub const SAFE_BOOT_SERVICES: &[&str] = &["PalisadeAgent", "PalisadeWatchdog"];

/// A suspicious IFEO or `SilentProcessExit` registry entry (#220).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryTamperFinding {
    /// Registry subkey under `HKLM`.
    pub subkey: String,
    /// Value name that indicates tampering (e.g. `"Debugger"`, `"GlobalFlag"`).
    pub value_name: String,
    /// Human-readable reason.
    pub detail: String,
}

/// Checks `Image File Execution Options\<exe>` and `SilentProcessExit\<exe>`
/// for debugger redirection, global-flag silent exit traps, or monitor-process
/// hooks targeting Palisade binaries (#220).
#[must_use]
pub fn check_ifeo_and_silent_exit(
    registry: &dyn Registry,
    binaries: &[&str],
) -> Vec<RegistryTamperFinding> {
    let mut findings = Vec::new();
    for &exe in binaries {
        let ifeo_key = format!(r"{}\{exe}", os_ids::IFEO);
        if registry
            .key_exists(Hive::LocalMachine, &ifeo_key)
            .unwrap_or(false)
        {
            for value_name in ["Debugger", "VerifierDlls", "MonitorProcess"] {
                if let Ok(Some(val)) = registry.value(Hive::LocalMachine, &ifeo_key, value_name) {
                    let non_empty = match &val {
                        RegistryValue::String(s) | RegistryValue::ExpandString(s) => {
                            !s.trim().is_empty()
                        }
                        RegistryValue::Dword(n) => *n != 0,
                        RegistryValue::Qword(n) => *n != 0,
                        RegistryValue::Binary(b) => !b.is_empty(),
                        RegistryValue::MultiString(v) => !v.is_empty(),
                    };
                    if non_empty {
                        findings.push(RegistryTamperFinding {
                            subkey: ifeo_key.clone(),
                            value_name: value_name.to_owned(),
                            detail: format!("IFEO {value_name} hijack configured for {exe}"),
                        });
                    }
                }
            }
            // GlobalFlag bit 0x200 (FLG_MONITOR_SILENT_PROCESS_EXIT) arms SilentProcessExit.
            if let Ok(Some(RegistryValue::Dword(flags))) =
                registry.value(Hive::LocalMachine, &ifeo_key, "GlobalFlag")
                && (flags & 0x200) != 0
            {
                findings.push(RegistryTamperFinding {
                    subkey: ifeo_key,
                    value_name: "GlobalFlag".to_owned(),
                    detail: format!("IFEO GlobalFlag enables SilentProcessExit on {exe}"),
                });
            }
        }

        let silent_key = format!(r"{}\{exe}", os_ids::SILENT_PROCESS_EXIT);
        if registry
            .key_exists(Hive::LocalMachine, &silent_key)
            .unwrap_or(false)
        {
            for value_name in ["ReportingMode", "MonitorProcess"] {
                if let Ok(Some(val)) = registry.value(Hive::LocalMachine, &silent_key, value_name) {
                    let active = match &val {
                        RegistryValue::Dword(n) => *n != 0,
                        RegistryValue::String(s) | RegistryValue::ExpandString(s) => {
                            !s.trim().is_empty()
                        }
                        _ => true,
                    };
                    if active {
                        findings.push(RegistryTamperFinding {
                            subkey: silent_key.clone(),
                            value_name: value_name.to_owned(),
                            detail: format!("SilentProcessExit {value_name} configured for {exe}"),
                        });
                    }
                }
            }
        }
    }
    findings
}

/// Which SafeBoot hive branch was missing a required service entry (#220).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafeBootBranch {
    /// `SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal`.
    Minimal,
    /// `SYSTEM\CurrentControlSet\Control\SafeBoot\Network`.
    Network,
}

/// A missing or corrupted SafeBoot service registration (#220).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeBootFinding {
    /// Branch (`Minimal` or `Network`).
    pub branch: SafeBootBranch,
    /// Service name expected under the branch.
    pub service: String,
    /// Full `HKLM` subkey path.
    pub subkey: String,
}

/// Verifies that every service in `services` is registered under both
/// `SafeBoot\Minimal` and `SafeBoot\Network` with default value `"Service"`
/// when `required` is `true` (#220).
#[must_use]
pub fn check_safe_boot_registration(
    registry: &dyn Registry,
    services: &[&str],
    required: bool,
) -> Vec<SafeBootFinding> {
    if !required {
        return Vec::new();
    }
    let mut missing = Vec::new();
    for (branch, root) in [
        (SafeBootBranch::Minimal, SAFE_BOOT_MINIMAL_KEY),
        (SafeBootBranch::Network, SAFE_BOOT_NETWORK_KEY),
    ] {
        for &service in services {
            let subkey = format!(r"{root}\{service}");
            let ok = registry
                .key_exists(Hive::LocalMachine, &subkey)
                .unwrap_or(false)
                && matches!(
                    registry.value(Hive::LocalMachine, &subkey, ""),
                    Ok(Some(RegistryValue::String(v))) if v.eq_ignore_ascii_case("Service")
                );
            if !ok {
                missing.push(SafeBootFinding {
                    branch,
                    service: service.to_owned(),
                    subkey,
                });
            }
        }
    }
    missing
}

/// Checks whether Windows booted in Safe Mode and emits `tamper.boot.safe_mode`
/// if so (#220).
pub fn check_safe_mode_boot(
    registry: &dyn Registry,
    events: &dyn TamperSink,
    clock: &dyn Clock,
) -> BootMode {
    let mode = boot::boot_mode(registry);
    if mode.is_safe() {
        tracing::warn!(?mode, "safe-mode boot detected");
        let _ = events.emit(TamperEvent {
            kind: TamperEventKind::BootSafeMode { mode },
            at: clock.now_utc().0,
        });
    }
    mode
}

/// Detected Windows Event Log clear tamper event (#220).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogClear {
    /// Channel name where the clear event was observed.
    pub channel: String,
    /// Event ID (`1102` for Security, `104` for System/Palisade).
    pub event_id: u32,
}

/// Recognises Windows Event Log clear events (`1102` on `Security`, `104` on
/// `System` or `Palisade-Agent/Operational`) (#220).
#[must_use]
pub fn detect_event_log_clear(channel: &str, event_id: u32) -> Option<EventLogClear> {
    let matched = (channel.eq_ignore_ascii_case("Security")
        && event_id == EVENT_ID_SECURITY_LOG_CLEARED)
        || ((channel.eq_ignore_ascii_case("System")
            || channel.eq_ignore_ascii_case("Palisade-Agent/Operational")
            || channel.eq_ignore_ascii_case("Palisade/Operational"))
            && event_id == EVENT_ID_EVENT_LOG_CLEARED);
    matched.then(|| EventLogClear {
        channel: channel.to_owned(),
        event_id,
    })
}

/// Records an event-log clear tamper event if `(channel, event_id)` matches
/// `1102` or `104`. Returns `true` if a tamper event was emitted.
pub fn handle_event_log_record(
    channel: &str,
    event_id: u32,
    events: &dyn TamperSink,
    clock: &dyn Clock,
) -> bool {
    let Some(cleared) = detect_event_log_clear(channel, event_id) else {
        return false;
    };
    tracing::error!(
        channel = %cleared.channel,
        event_id = cleared.event_id,
        "event log cleared"
    );
    let _ = events.emit(TamperEvent {
        kind: TamperEventKind::EventLogCleared {
            event_id: cleared.event_id,
        },
        at: clock.now_utc().0,
    });
    true
}

/// A real-time change notification from a file-system (`ReadDirectoryChangesW`)
/// or registry (`RegNotifyChangeKeyValue`) watch (#220).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchTrigger {
    /// A watched install or data directory reported a change.
    DirectoryChanged(PathBuf),
    /// A watched registry key (`HKLM\SOFTWARE\Palisade`, service keys, or IFEO)
    /// reported a change.
    RegistryKeyChanged(String),
}

/// Platform seam for real-time tamper watch hooks (#220).
pub trait TamperWatcher: Send + Sync {
    /// Starts watching the configured paths and registry keys, sending triggers
    /// into `tx` until the receiver is dropped.
    fn start(&self, tx: tokio::sync::mpsc::Sender<WatchTrigger>);
}

/// Coalesces bursts of [`WatchTrigger`] notifications using the monotonic clock
/// so rapid multi-file writes trigger a single verify-and-repair pass.
#[derive(Debug)]
pub struct WatchDebouncer {
    cooldown: Duration,
    last_pass: Option<MonotonicTime>,
}

impl WatchDebouncer {
    /// Default watch debounce window (2 seconds).
    pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(2);

    /// Creates a debouncer with `cooldown`.
    #[must_use]
    pub const fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            last_pass: None,
        }
    }

    /// Returns `true` if enough monotonic time has elapsed since the previous
    /// pass to run a new verify-and-repair pass now.
    pub fn should_run(&mut self, now: MonotonicTime) -> bool {
        let min_micros = u64::try_from(self.cooldown.as_micros()).unwrap_or(u64::MAX);
        let ready = self
            .last_pass
            .is_none_or(|prev| now.0.saturating_sub(prev.0) >= min_micros);
        if ready {
            self.last_pass = Some(now);
        }
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tamper::events::BoundedTamperSink;
    use palisade_core::{
        platform::UtcTime,
        test_util::{MockClock, MockRegistry},
    };

    #[test]
    fn detects_ifeo_debugger_global_flag_and_silent_process_exit() {
        let mut reg = MockRegistry::new();
        assert!(check_ifeo_and_silent_exit(&reg, PROTECTED_EXECUTABLES).is_empty());

        let agent_ifeo = format!(r"{}\palisade-agent.exe", os_ids::IFEO);
        reg.set_value(
            Hive::LocalMachine,
            &agent_ifeo,
            "Debugger",
            RegistryValue::String(r"C:\evil\stub.exe".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &agent_ifeo,
            "GlobalFlag",
            RegistryValue::Dword(0x200),
        );
        let watchdog_spe = format!(r"{}\palisade-watchdog.exe", os_ids::SILENT_PROCESS_EXIT);
        reg.set_value(
            Hive::LocalMachine,
            &watchdog_spe,
            "ReportingMode",
            RegistryValue::Dword(1),
        );

        let findings = check_ifeo_and_silent_exit(&reg, PROTECTED_EXECUTABLES);
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().any(|f| f.value_name == "Debugger"));
        assert!(findings.iter().any(|f| f.value_name == "GlobalFlag"));
        assert!(findings.iter().any(|f| f.value_name == "ReportingMode"));
    }

    #[test]
    fn safe_boot_registration_and_safe_mode_boot_event() {
        let mut reg = MockRegistry::new();
        // Missing all four entries when required.
        let missing = check_safe_boot_registration(&reg, SAFE_BOOT_SERVICES, true);
        assert_eq!(missing.len(), 4);
        assert!(check_safe_boot_registration(&reg, SAFE_BOOT_SERVICES, false).is_empty());

        // Populate all four entries properly.
        for root in [SAFE_BOOT_MINIMAL_KEY, SAFE_BOOT_NETWORK_KEY] {
            for svc in SAFE_BOOT_SERVICES {
                reg.set_value(
                    Hive::LocalMachine,
                    &format!(r"{root}\{svc}"),
                    "",
                    RegistryValue::String("Service".into()),
                );
            }
        }
        assert!(check_safe_boot_registration(&reg, SAFE_BOOT_SERVICES, true).is_empty());

        // Safe-mode boot detection emits tamper.boot.safe_mode.
        reg.set_value(
            Hive::LocalMachine,
            boot::SAFE_BOOT_OPTION_KEY,
            boot::SAFE_BOOT_OPTION_VALUE,
            RegistryValue::Dword(2),
        );
        let sink = BoundedTamperSink::default();
        let clock = MockClock::new(UtcTime(5_000_000), MonotonicTime(0));
        assert_eq!(
            check_safe_mode_boot(&reg, &sink, &clock),
            BootMode::SafeNetwork
        );
        let events = sink.drain();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind.name(), "tamper.boot.safe_mode");
    }

    #[test]
    fn event_log_clear_detects_1102_and_104() {
        let sink = BoundedTamperSink::default();
        let clock = MockClock::new(UtcTime(6_000_000), MonotonicTime(0));

        assert!(handle_event_log_record("Security", 1102, &sink, &clock));
        assert!(handle_event_log_record("System", 104, &sink, &clock));
        assert!(handle_event_log_record(
            "Palisade-Agent/Operational",
            104,
            &sink,
            &clock
        ));
        assert!(!handle_event_log_record("Security", 104, &sink, &clock));
        assert!(!handle_event_log_record("Application", 104, &sink, &clock));
        assert!(!handle_event_log_record("System", 4688, &sink, &clock));

        let events = sink.drain();
        assert_eq!(events.len(), 3);
        assert!(
            events
                .iter()
                .all(|e| e.kind.name() == "tamper.eventlog.cleared")
        );
    }

    #[test]
    fn watch_debouncer_coalesces_bursts() {
        let mut debouncer = WatchDebouncer::new(Duration::from_secs(2));
        assert!(debouncer.should_run(MonotonicTime(1_000_000)));
        assert!(!debouncer.should_run(MonotonicTime(1_500_000)));
        assert!(!debouncer.should_run(MonotonicTime(2_999_999)));
        assert!(debouncer.should_run(MonotonicTime(3_000_000)));
    }
}
