//! Deterministic in-memory [`VmBackend`] for fast unit and integration tests on all OSes.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::backend::{
    ExecAs, ExecOutput, ExecRequest, Screenshot, VmArch, VmBackend, VmHandle, VmSpec,
};
use crate::error::{Result, VmError};
use crate::guest_helper::{ERROR_ACCESS_DISABLED_BY_POLICY, HelperClassification, HelperReport};

/// Simulated Palisade enforcement mode inside a [`MockVmBackend`] VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MockEnforcementMode {
    /// Palisade is not installed; every execution succeeds.
    #[default]
    NotInstalled,
    /// Palisade is installed in audit mode: executions are allowed and audited.
    Audit,
    /// Palisade is installed in enforce mode: untrusted executions are blocked.
    Enforce,
    /// Palisade is installed in prompt mode: executions return `prompted`.
    Prompt,
}

/// A simulated Palisade or OS event recorded by [`MockVmBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedEvent {
    /// Event channel (`"palisade"`, `"System"`, `"CodeIntegrity"`, etc.).
    pub channel: String,
    /// Event type or numeric ID (for example `"exec.decision"` or `"3077"`).
    pub event_type: String,
    /// Outcome (`"allow"`, `"deny"`, `"audit"`, `"prompt"`).
    pub outcome: String,
    /// Target path associated with the event.
    pub target_path: String,
    /// Principal (`"paluser"`, `"paladmin"`, `"system"`).
    pub principal: String,
    /// Free-form message detail.
    pub message: String,
}

/// Snapshotable state of a single mock VM instance.
#[derive(Debug, Clone)]
struct MockVmState {
    running: bool,
    boot_count: u32,
    mode: MockEnforcementMode,
    policy_name: Option<String>,
    files: BTreeMap<String, Vec<u8>>,
    services: BTreeMap<String, String>,
    events: Vec<SimulatedEvent>,
    agent_log: Vec<String>,
    broken_launchers: Vec<String>,
    /// Extensions that should unexpectedly be allowed even in enforce mode (fault injection).
    unexpected_allow_extensions: Vec<String>,
    /// If true, `pal-guest-helper` returns a malformed/crashed launcher error.
    force_launcher_crash: bool,
}

impl Default for MockVmState {
    fn default() -> Self {
        Self {
            running: false,
            boot_count: 0,
            mode: MockEnforcementMode::NotInstalled,
            policy_name: None,
            files: BTreeMap::new(),
            services: BTreeMap::new(),
            events: Vec::new(),
            agent_log: Vec::new(),
            broken_launchers: Vec::new(),
            unexpected_allow_extensions: Vec::new(),
            force_launcher_crash: false,
        }
    }
}

#[derive(Debug, Default)]
struct MockVmInstance {
    state: MockVmState,
    snapshots: BTreeMap<String, MockVmState>,
    overlay_disk: PathBuf,
}

#[derive(Debug, Default)]
struct MockStore {
    vms: BTreeMap<String, MockVmInstance>,
    destroyed_ids: Vec<String>,
    default_mode: MockEnforcementMode,
    default_broken_launchers: Vec<String>,
    default_unexpected_allow_extensions: Vec<String>,
    default_force_launcher_crash: bool,
}

/// Deterministic in-memory VM backend supporting full lifecycle, snapshots,
/// simulated Palisade enforcement, evidence generation, and fault injection.
#[derive(Debug, Clone, Default)]
pub struct MockVmBackend {
    store: Arc<Mutex<MockStore>>,
}

impl MockVmBackend {
    /// Creates a new [`MockVmBackend`] with Palisade not installed by default.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new [`MockVmBackend`] starting VMs in the specified enforcement mode.
    #[must_use]
    pub fn with_default_mode(mode: MockEnforcementMode) -> Self {
        let backend = Self::new();
        if let Ok(mut guard) = backend.store.lock() {
            guard.default_mode = mode;
        }
        backend
    }

    /// Injects a broken launcher name (for example `"broken-launcher.exe"`) so tests
    /// can verify that launcher crashes are reported as errors rather than blocks.
    pub fn inject_broken_launcher(&self, launcher: impl Into<String>) {
        if let Ok(mut guard) = self.store.lock() {
            guard
                .default_broken_launchers
                .push(launcher.into().to_ascii_lowercase());
        }
    }

    /// Injects an unexpected allow for files ending with `extension` (for example `".hta"`),
    /// allowing matrix tests to verify that unexpected allows fail the run.
    pub fn inject_unexpected_allow(&self, extension: impl Into<String>) {
        if let Ok(mut guard) = self.store.lock() {
            guard
                .default_unexpected_allow_extensions
                .push(extension.into().to_ascii_lowercase());
        }
    }

    /// Forces every helper execution to simulate a launcher crash/protocol error.
    pub fn set_force_launcher_crash(&self, enabled: bool) {
        if let Ok(mut guard) = self.store.lock() {
            guard.default_force_launcher_crash = enabled;
        }
    }

    /// Returns the list of VM IDs that have been destroyed.
    #[must_use]
    pub fn destroyed_ids(&self) -> Vec<String> {
        self.store
            .lock()
            .map(|g| g.destroyed_ids.clone())
            .unwrap_or_default()
    }

    /// Returns the list of currently live (not destroyed) VM IDs.
    #[must_use]
    pub fn active_ids(&self) -> Vec<String> {
        self.store
            .lock()
            .map(|g| g.vms.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns a copy of the simulated events recorded for VM `vm_id`.
    #[must_use]
    pub fn events_for(&self, vm_id: &str) -> Vec<SimulatedEvent> {
        self.store
            .lock()
            .ok()
            .and_then(|g| g.vms.get(vm_id).map(|inst| inst.state.events.clone()))
            .unwrap_or_default()
    }

    /// Returns the number of times VM `vm_id` has been started/rebooted.
    #[must_use]
    pub fn boot_count(&self, vm_id: &str) -> u32 {
        self.store
            .lock()
            .ok()
            .and_then(|g| g.vms.get(vm_id).map(|inst| inst.state.boot_count))
            .unwrap_or(0)
    }

    fn normalize_guest_path(path: &str) -> String {
        path.replace('/', "\\").to_ascii_lowercase()
    }

    /// The simulated events as the agent's runtime sink holds them.
    fn runtime_event_lines(state: &MockVmState) -> ExecOutput {
        let stdout = state
            .events
            .iter()
            .map(|ev| {
                let outcome = match ev.outcome.as_str() {
                    "deny" => "blocked",
                    "allow" => "allowed",
                    "audit" => "audited",
                    other => other,
                };
                let mut line = serde_json::json!({
                    "event_type": ev.event_type,
                    "outcome": outcome,
                    "file": { "path": ev.target_path },
                    "channel": ev.channel,
                    "message": ev.message,
                });
                if let Ok(id) = ev.event_type.parse::<u32>()
                    && let Some(map) = line.as_object_mut()
                {
                    map.insert(
                        "source".to_owned(),
                        serde_json::json!({ "channel": ev.channel, "event_id": id }),
                    );
                }
                line.to_string() + "\n"
            })
            .collect();
        ExecOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    fn execute_in_state(state: &mut MockVmState, request: &ExecRequest) -> ExecOutput {
        let cmd_lower = request.command.to_ascii_lowercase();
        let joined_args = request.args.join(" ");

        // 1. Simulated `pal-guest-helper` execution wrapper.
        if cmd_lower.contains("pal-guest-helper") {
            return Self::handle_guest_helper(state, request);
        }

        // 2. Simulated MSI installer (`msiexec`).
        if cmd_lower.contains("msiexec") {
            state
                .services
                .insert("PalisadeAgent".to_owned(), "RUNNING".to_owned());
            if state.mode == MockEnforcementMode::NotInstalled {
                state.mode = MockEnforcementMode::Audit;
            }
            state.agent_log.push(format!(
                "palisade-agent installed via msiexec ({joined_args}); mode={:?}",
                state.mode
            ));
            state.events.push(SimulatedEvent {
                channel: "palisade".to_owned(),
                event_type: "agent.started".to_owned(),
                outcome: "allow".to_owned(),
                target_path: r"C:\Program Files\Palisade\palisade-agent.exe".to_owned(),
                principal: request.run_as.as_str().to_owned(),
                message: "service started after MSI install".to_owned(),
            });
            return ExecOutput {
                exit_code: 0,
                stdout: "MSI installation succeeded\n".to_owned(),
                stderr: String::new(),
            };
        }

        // 3. Simulated `pal.exe` CLI (policy apply, mode switch, event dump).
        if cmd_lower.ends_with("pal.exe") || cmd_lower == "pal" {
            return Self::handle_pal_cli(state, request);
        }

        // 4. Simulated `sc.exe` service control and tamper checks.
        if cmd_lower.ends_with("sc.exe") || cmd_lower == "sc" {
            return Self::handle_sc(state, request);
        }

        // 5. Simulated `wevtutil` channel exports for evidence collection.
        if cmd_lower.ends_with("wevtutil.exe") || cmd_lower == "wevtutil" {
            if let (Some(channel), Some(dest)) = (request.args.get(1), request.args.get(2)) {
                let matching: Vec<&SimulatedEvent> = state
                    .events
                    .iter()
                    .filter(|e| {
                        channel.eq_ignore_ascii_case(&e.channel)
                            || channel
                                .to_ascii_lowercase()
                                .contains(&e.channel.to_ascii_lowercase())
                            || e.channel == "palisade"
                    })
                    .collect();
                let body = serde_json::to_string_pretty(&matching).unwrap_or_default();
                state
                    .files
                    .insert(Self::normalize_guest_path(dest), body.into_bytes());
            }
            return ExecOutput {
                exit_code: 0,
                stdout: "exported\n".to_owned(),
                stderr: String::new(),
            };
        }

        // 6. Simulated `logman` ETW trace capture hook.
        if cmd_lower.ends_with("logman.exe") || cmd_lower == "logman" {
            for (idx, arg) in request.args.iter().enumerate() {
                if arg.eq_ignore_ascii_case("-o")
                    && let Some(path) = request.args.get(idx + 1)
                {
                    state.files.insert(
                        Self::normalize_guest_path(path),
                        b"ETW-MOCK-TRACE-V1\n".to_vec(),
                    );
                }
            }
            return ExecOutput {
                exit_code: 0,
                stdout: "ETW trace updated\n".to_owned(),
                stderr: String::new(),
            };
        }

        // 7. Simulated `shutdown` reboot command.
        if cmd_lower.ends_with("shutdown.exe") || cmd_lower == "shutdown" {
            state.boot_count = state.boot_count.saturating_add(1);
            state
                .agent_log
                .push(format!("guest rebooted (boot_count={})", state.boot_count));
            return ExecOutput {
                exit_code: 0,
                stdout: "reboot scheduled\n".to_owned(),
                stderr: String::new(),
            };
        }

        // 8. Simulated `cmd.exe` / PowerShell file checks or arbitrary script runs.
        if cmd_lower.contains("powershell") || cmd_lower.contains("pwsh") {
            // The agent's runtime event sink, read as the runner reads it:
            // one canonical event per line, with the agent's own outcome
            // spellings (`blocked`, `allowed`, `audited`).
            if joined_args.contains(crate::runner::RUNTIME_EVENTS_FILE) {
                return Self::runtime_event_lines(state);
            }
            // File existence probe from `expect_file`
            if joined_args.contains("Test-Path")
                && let Some(target) = extract_quoted_arg(&joined_args)
            {
                let exists = state
                    .files
                    .contains_key(&Self::normalize_guest_path(&target));
                return ExecOutput {
                    exit_code: if exists { 0 } else { 1 },
                    stdout: if exists { "True\n" } else { "False\n" }.to_owned(),
                    stderr: String::new(),
                };
            }
            // Writable-path ACL discovery helper
            if joined_args.contains("PALISADE_DISCOVER_WRITABLE") {
                return ExecOutput {
                    exit_code: 0,
                    stdout: "C:\\Windows\\Temp\nC:\\Windows\\Tasks\nC:\\PalTest\n".to_owned(),
                    stderr: String::new(),
                };
            }
            // Default script execution
            return ExecOutput {
                exit_code: 0,
                stdout: format!("powershell executed as {}\n", request.run_as),
                stderr: String::new(),
            };
        }

        ExecOutput {
            exit_code: 0,
            stdout: format!("executed `{}` as {}\n", request.command, request.run_as),
            stderr: String::new(),
        }
    }

    fn handle_pal_cli(state: &mut MockVmState, request: &ExecRequest) -> ExecOutput {
        let sub = request.args.first().map(String::as_str).unwrap_or("");
        match sub {
            "mode" => {
                if let Some(mode_arg) = request.args.get(1).map(|s| s.to_ascii_lowercase()) {
                    state.mode = match mode_arg.as_str() {
                        "enforce" => MockEnforcementMode::Enforce,
                        "audit" => MockEnforcementMode::Audit,
                        "prompt" => MockEnforcementMode::Prompt,
                        "off" | "disabled" => MockEnforcementMode::NotInstalled,
                        other => {
                            return ExecOutput {
                                exit_code: 2,
                                stdout: String::new(),
                                stderr: format!("unknown mode `{other}`"),
                            };
                        }
                    };
                    state
                        .agent_log
                        .push(format!("mode changed to {:?}", state.mode));
                    state.events.push(SimulatedEvent {
                        channel: "palisade".to_owned(),
                        event_type: "mode.changed".to_owned(),
                        outcome: mode_arg,
                        target_path: String::new(),
                        principal: request.run_as.as_str().to_owned(),
                        message: format!("enforcement mode set to {:?}", state.mode),
                    });
                }
                ExecOutput {
                    exit_code: 0,
                    stdout: format!("mode={:?}\n", state.mode),
                    stderr: String::new(),
                }
            }
            "policy" => {
                let policy_path = request.args.get(2).cloned().unwrap_or_default();
                state.policy_name = Some(policy_path.clone());
                if state.mode == MockEnforcementMode::NotInstalled {
                    state.mode = MockEnforcementMode::Enforce;
                }
                state
                    .agent_log
                    .push(format!("policy applied: {policy_path}"));
                state.events.push(SimulatedEvent {
                    channel: "palisade".to_owned(),
                    event_type: "policy.activated".to_owned(),
                    outcome: "allow".to_owned(),
                    target_path: policy_path,
                    principal: request.run_as.as_str().to_owned(),
                    message: "policy activated".to_owned(),
                });
                ExecOutput {
                    exit_code: 0,
                    stdout: "policy applied\n".to_owned(),
                    stderr: String::new(),
                }
            }
            // The packaged CLI has no top-level `events`: fail as it would,
            // so a scenario using it cannot pass on the mock alone.
            "events" => ExecOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: "error: unrecognized subcommand 'events'\n".to_owned(),
            },
            // `pal agent events tail --json`, as the packaged CLI takes it
            // and in its reply shape: `{"events": [..]}` with each decision's
            // `path`, and the lowercased policy outcome a stored trace
            // carries (`blocked`, `allowedaudit`).
            "agent"
                if request.args.get(1).map(String::as_str) == Some("events")
                    && request.args.get(2).map(String::as_str) == Some("tail") =>
            {
                let events: Vec<serde_json::Value> = state
                    .events
                    .iter()
                    .map(|ev| {
                        let mut v = serde_json::to_value(ev).unwrap_or_default();
                        if let Some(map) = v.as_object_mut() {
                            map.insert("path".to_owned(), ev.target_path.clone().into());
                            let outcome = match ev.outcome.as_str() {
                                "deny" => "blocked",
                                "allow" => "allowed",
                                "audit" => "allowedaudit",
                                other => other,
                            };
                            map.insert("outcome".to_owned(), outcome.into());
                        }
                        v
                    })
                    .collect();
                let json = serde_json::json!({
                    "filter": "",
                    "count": events.len(),
                    "events": events,
                });
                ExecOutput {
                    exit_code: 0,
                    stdout: json.to_string(),
                    stderr: String::new(),
                }
            }
            _ => ExecOutput {
                exit_code: 0,
                stdout: "ok\n".to_owned(),
                stderr: String::new(),
            },
        }
    }

    fn handle_sc(state: &mut MockVmState, request: &ExecRequest) -> ExecOutput {
        let sub = request.args.first().map(|s| s.to_ascii_lowercase());
        let svc = request.args.get(1).cloned().unwrap_or_default();
        match sub.as_deref() {
            Some("query") => match state.services.get(&svc) {
                Some(status) => ExecOutput {
                    exit_code: 0,
                    stdout: format!(
                        "SERVICE_NAME: {svc}\n        STATE              : 4  {status}\n"
                    ),
                    stderr: String::new(),
                },
                None => ExecOutput {
                    exit_code: 1060,
                    stdout: String::new(),
                    stderr: "[SC] EnumQueryServicesStatus:OpenService FAILED 1060".to_owned(),
                },
            },
            Some("stop" | "delete" | "config") => {
                if request.run_as == ExecAs::PalUser && svc.eq_ignore_ascii_case("PalisadeAgent") {
                    state.events.push(SimulatedEvent {
                        channel: "palisade".to_owned(),
                        event_type: "tamper.service.denied".to_owned(),
                        outcome: "deny".to_owned(),
                        target_path: svc,
                        principal: request.run_as.as_str().to_owned(),
                        message: "standard user service tamper blocked".to_owned(),
                    });
                    return ExecOutput {
                        exit_code: 5,
                        stdout: String::new(),
                        stderr: "[SC] OpenService FAILED 5: Access is denied.".to_owned(),
                    };
                }
                ExecOutput {
                    exit_code: 0,
                    stdout: format!("sc {:?} {svc} succeeded\n", sub),
                    stderr: String::new(),
                }
            }
            _ => ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
        }
    }

    fn handle_guest_helper(state: &mut MockVmState, request: &ExecRequest) -> ExecOutput {
        if state.force_launcher_crash {
            return ExecOutput {
                exit_code: 101,
                stdout: String::new(),
                stderr: "fatal: pal-guest-helper crashed before launching target".to_owned(),
            };
        }

        let target = flag_value(&request.args, "--target").unwrap_or_default();
        let marker = flag_value(&request.args, "--marker").unwrap_or_default();
        let launcher = flag_value(&request.args, "--launcher");
        let run_as =
            flag_value(&request.args, "--as").unwrap_or_else(|| request.run_as.as_str().to_owned());

        // Check if an intentionally broken launcher was requested.
        if let Some(ref l) = launcher {
            let l_lower = l.to_ascii_lowercase();
            if l_lower.contains("broken")
                || l_lower.contains("nonexistent")
                || state
                    .broken_launchers
                    .iter()
                    .any(|b| l_lower.contains(b.as_str()))
            {
                let report = HelperReport {
                    target,
                    launcher,
                    run_as,
                    exit_code: Some(127),
                    os_error_code: Some(2),
                    marker_created: false,
                    classification: HelperClassification::LauncherError,
                    stdout: String::new(),
                    stderr: "launcher executable failed to start or crashed (ERROR_FILE_NOT_FOUND)"
                        .to_owned(),
                };
                return ExecOutput {
                    exit_code: 127,
                    stdout: serde_json::to_string(&report).unwrap_or_default(),
                    stderr: report.stderr,
                };
            }
        }

        // If target was not dropped onto the mock filesystem (unless it's an ADS or SMB/VHD path
        // that was dropped), ensure launcher errors for missing targets aren't mistaken for blocks.
        let norm_target = Self::normalize_guest_path(&target);
        if !target.is_empty() && !state.files.contains_key(&norm_target) {
            let report = HelperReport {
                target,
                launcher,
                run_as,
                exit_code: Some(2),
                os_error_code: Some(2),
                marker_created: false,
                classification: HelperClassification::LauncherError,
                stdout: String::new(),
                stderr: "target file not found on guest filesystem (ERROR_FILE_NOT_FOUND)"
                    .to_owned(),
            };
            return ExecOutput {
                exit_code: 2,
                stdout: serde_json::to_string(&report).unwrap_or_default(),
                stderr: report.stderr,
            };
        }

        // Determine whether this file is signed/trusted or unsigned in a user-writable location.
        let bytes = state.files.get(&norm_target).cloned().unwrap_or_default();
        let is_trusted_signed = bytes.starts_with(b"PALISADE-TRUSTED-SIGNED");
        let is_unexpected_allow = state
            .unexpected_allow_extensions
            .iter()
            .any(|ext| norm_target.ends_with(ext.as_str()));

        let effective_mode = if is_trusted_signed || is_unexpected_allow {
            MockEnforcementMode::NotInstalled
        } else {
            state.mode
        };

        let report = match effective_mode {
            MockEnforcementMode::NotInstalled => {
                if !marker.is_empty() {
                    state
                        .files
                        .insert(Self::normalize_guest_path(&marker), b"RAN\n".to_vec());
                }
                if state.mode != MockEnforcementMode::NotInstalled {
                    state.events.push(SimulatedEvent {
                        channel: "palisade".to_owned(),
                        event_type: "exec.decision".to_owned(),
                        outcome: "allow".to_owned(),
                        target_path: target.clone(),
                        principal: run_as.clone(),
                        message: "execution allowed".to_owned(),
                    });
                }
                HelperReport {
                    target,
                    launcher,
                    run_as,
                    exit_code: Some(0),
                    os_error_code: None,
                    marker_created: true,
                    classification: HelperClassification::Allowed,
                    stdout: "payload ran\n".to_owned(),
                    stderr: String::new(),
                }
            }
            MockEnforcementMode::Audit => {
                if !marker.is_empty() {
                    state
                        .files
                        .insert(Self::normalize_guest_path(&marker), b"RAN\n".to_vec());
                }
                state.events.push(SimulatedEvent {
                    channel: "palisade".to_owned(),
                    event_type: "exec.decision".to_owned(),
                    outcome: "audit".to_owned(),
                    target_path: target.clone(),
                    principal: run_as.clone(),
                    message: "unsigned execution audited (would block in enforce mode)".to_owned(),
                });
                state.events.push(SimulatedEvent {
                    channel: "CodeIntegrity".to_owned(),
                    event_type: "3076".to_owned(),
                    outcome: "audit".to_owned(),
                    target_path: target.clone(),
                    principal: run_as.clone(),
                    message: "Code Integrity audited unsigned image".to_owned(),
                });
                HelperReport {
                    target,
                    launcher,
                    run_as,
                    exit_code: Some(0),
                    os_error_code: None,
                    marker_created: true,
                    classification: HelperClassification::Allowed,
                    stdout: "payload ran (audited)\n".to_owned(),
                    stderr: String::new(),
                }
            }
            MockEnforcementMode::Enforce => {
                // Process never starts: marker file is NOT created!
                state.events.push(SimulatedEvent {
                    channel: "palisade".to_owned(),
                    event_type: "exec.decision".to_owned(),
                    outcome: "deny".to_owned(),
                    target_path: target.clone(),
                    principal: run_as.clone(),
                    message: "unsigned execution blocked by policy".to_owned(),
                });
                state.events.push(SimulatedEvent {
                    channel: "CodeIntegrity".to_owned(),
                    event_type: "3077".to_owned(),
                    outcome: "deny".to_owned(),
                    target_path: target.clone(),
                    principal: run_as.clone(),
                    message: "Code Integrity blocked unsigned image".to_owned(),
                });
                HelperReport {
                    target,
                    launcher,
                    run_as,
                    exit_code: Some(ERROR_ACCESS_DISABLED_BY_POLICY),
                    os_error_code: Some(ERROR_ACCESS_DISABLED_BY_POLICY),
                    marker_created: false,
                    classification: HelperClassification::BlockedByPolicy,
                    stdout: String::new(),
                    stderr: "This program is blocked by policy (Win32 error 1260)".to_owned(),
                }
            }
            MockEnforcementMode::Prompt => {
                state.events.push(SimulatedEvent {
                    channel: "palisade".to_owned(),
                    event_type: "exec.decision".to_owned(),
                    outcome: "prompt".to_owned(),
                    target_path: target.clone(),
                    principal: run_as.clone(),
                    message: "execution requires user approval prompt".to_owned(),
                });
                HelperReport {
                    target,
                    launcher,
                    run_as,
                    exit_code: Some(ERROR_ACCESS_DISABLED_BY_POLICY),
                    os_error_code: Some(ERROR_ACCESS_DISABLED_BY_POLICY),
                    marker_created: false,
                    classification: HelperClassification::Prompted,
                    stdout: String::new(),
                    stderr: "execution paused for user prompt".to_owned(),
                }
            }
        };

        ExecOutput {
            exit_code: report.exit_code.unwrap_or(1),
            stdout: serde_json::to_string(&report).unwrap_or_default(),
            stderr: report.stderr,
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    for (i, arg) in args.iter().enumerate() {
        if arg == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_owned());
        }
    }
    None
}

fn extract_quoted_arg(s: &str) -> Option<String> {
    let start = s.find('\'')?;
    let rest = &s[start + 1..];
    let end = rest.find('\'')?;
    Some(rest[..end].to_owned())
}

impl VmBackend for MockVmBackend {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn check_prerequisites(&self, _arch: VmArch) -> Result<()> {
        Ok(())
    }

    fn create(&self, spec: &VmSpec) -> Result<VmHandle> {
        fs::create_dir_all(&spec.work_dir).map_err(|e| {
            VmError::io(
                format!("creating mock VM work dir {}", spec.work_dir.display()),
                e,
            )
        })?;
        let overlay_disk = spec.work_dir.join(format!("{}.mock-overlay", spec.name));
        fs::write(&overlay_disk, format!("mock-overlay-for:{}\n", spec.name))
            .map_err(|e| VmError::io(format!("writing {}", overlay_disk.display()), e))?;

        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "create", "lock poisoned"))?;
        let initial_state = MockVmState {
            mode: store.default_mode,
            broken_launchers: store.default_broken_launchers.clone(),
            unexpected_allow_extensions: store.default_unexpected_allow_extensions.clone(),
            force_launcher_crash: store.default_force_launcher_crash,
            ..MockVmState::default()
        };
        let mut snapshots = BTreeMap::new();
        snapshots.insert("clean".to_owned(), initial_state.clone());

        store.vms.insert(
            spec.name.clone(),
            MockVmInstance {
                state: initial_state,
                snapshots,
                overlay_disk: overlay_disk.clone(),
            },
        );

        Ok(VmHandle {
            id: spec.name.clone(),
            os: spec.os.clone(),
            arch: spec.arch,
            overlay_disk,
            work_dir: spec.work_dir.clone(),
            transport_port: if spec.host_port == 0 {
                2222
            } else {
                spec.host_port
            },
            transport: spec.transport,
            slow_emulation: false,
        })
    }

    fn start(&self, vm: &VmHandle) -> Result<()> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "start", "lock poisoned"))?;
        let inst = store.vms.get_mut(&vm.id).ok_or_else(|| {
            VmError::backend(self.name(), "start", format!("unknown VM {}", vm.id))
        })?;
        inst.state.running = true;
        inst.state.boot_count = inst.state.boot_count.saturating_add(1);
        Ok(())
    }

    fn stop(&self, vm: &VmHandle) -> Result<()> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "stop", "lock poisoned"))?;
        if let Some(inst) = store.vms.get_mut(&vm.id) {
            inst.state.running = false;
        }
        Ok(())
    }

    fn snapshot(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "snapshot", "lock poisoned"))?;
        let inst = store.vms.get_mut(&vm.id).ok_or_else(|| {
            VmError::backend(self.name(), "snapshot", format!("unknown VM {}", vm.id))
        })?;
        let snap = inst.state.clone();
        inst.snapshots.insert(name.to_owned(), snap);
        Ok(())
    }

    fn revert(&self, vm: &VmHandle, name: &str) -> Result<()> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "revert", "lock poisoned"))?;
        let inst = store.vms.get_mut(&vm.id).ok_or_else(|| {
            VmError::backend(self.name(), "revert", format!("unknown VM {}", vm.id))
        })?;
        let snap = inst.snapshots.get(name).cloned().ok_or_else(|| {
            VmError::backend(
                self.name(),
                "revert",
                format!("snapshot `{name}` does not exist on VM {}", vm.id),
            )
        })?;
        inst.state = snap;
        Ok(())
    }

    fn exec(&self, vm: &VmHandle, request: &ExecRequest) -> Result<ExecOutput> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "exec", "lock poisoned"))?;
        let inst = store.vms.get_mut(&vm.id).ok_or_else(|| {
            VmError::backend(self.name(), "exec", format!("unknown VM {}", vm.id))
        })?;
        if !inst.state.running {
            return Err(VmError::backend(
                self.name(),
                "exec",
                format!("VM {} is not running", vm.id),
            ));
        }
        Ok(Self::execute_in_state(&mut inst.state, request))
    }

    fn copy_in(&self, vm: &VmHandle, host_path: &Path, guest_path: &str) -> Result<()> {
        let bytes = fs::read(host_path)
            .map_err(|e| VmError::io(format!("reading host file {}", host_path.display()), e))?;
        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "copy_in", "lock poisoned"))?;
        let inst = store.vms.get_mut(&vm.id).ok_or_else(|| {
            VmError::backend(self.name(), "copy_in", format!("unknown VM {}", vm.id))
        })?;
        inst.state
            .files
            .insert(Self::normalize_guest_path(guest_path), bytes);
        Ok(())
    }

    fn copy_out(&self, vm: &VmHandle, guest_path: &str, host_path: &Path) -> Result<()> {
        let store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "copy_out", "lock poisoned"))?;
        let inst = store.vms.get(&vm.id).ok_or_else(|| {
            VmError::backend(self.name(), "copy_out", format!("unknown VM {}", vm.id))
        })?;
        let norm = Self::normalize_guest_path(guest_path);
        let bytes = if let Some(b) = inst.state.files.get(&norm) {
            b.clone()
        } else if norm.ends_with("agent.log") {
            inst.state.agent_log.join("\n").into_bytes()
        } else if norm.ends_with("event-queue.json") {
            serde_json::to_vec_pretty(&inst.state.events).unwrap_or_else(|_| b"[]".to_vec())
        } else {
            return Err(VmError::backend(
                self.name(),
                "copy_out",
                format!("guest file not found: {guest_path}"),
            ));
        };
        if let Some(parent) = host_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| VmError::io(format!("creating {}", parent.display()), e))?;
        }
        fs::write(host_path, bytes)
            .map_err(|e| VmError::io(format!("writing {}", host_path.display()), e))?;
        Ok(())
    }

    fn destroy(&self, vm: &VmHandle) -> Result<()> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| VmError::backend(self.name(), "destroy", "lock poisoned"))?;
        if let Some(inst) = store.vms.remove(&vm.id) {
            if inst.overlay_disk.exists() {
                let _ = fs::remove_file(&inst.overlay_disk);
            }
            store.destroyed_ids.push(vm.id.clone());
        }
        Ok(())
    }

    fn screenshot(&self, _vm: &VmHandle) -> Result<Option<Screenshot>> {
        // Minimal valid 1x1 PNG signature bytes for deterministic screenshot testing.
        Ok(Some(Screenshot {
            format: "png".to_owned(),
            bytes: vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        }))
    }
}
