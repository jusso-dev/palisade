//! Windows platform backend for `palisade-updater` (#66): SCM service
//! control, `msiexec` watchdog execution, and commit-health probing.
//!
//! Enforces `#![forbid(unsafe_code)]`: all SCM operations go through safe
//! `windows-service` wrappers, registry reads through `windows-registry`, and
//! `msiexec` through `std::process::Command` with an explicit `%SystemRoot%\System32`
//! path so `PATH` hijacking is impossible.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use palisade_core::platform::Clock as _;
use palisade_proto::comms::health::{AgentStatus, CheckStatus};
use palisade_proto::events::Timestamp;
use palisade_proto::pki::unlock::Operation;
use palisade_proto::update::AgentVersion;
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use super::Health;
use super::helper::{
    AGENT_SERVICE, CommitProbe, MsiExitCode, MsiInstallMode, MsiRunner, ServiceOps,
    has_checked_in_since,
};
use crate::health::read_snapshot;
use crate::platform::SystemClock;
use crate::tamper::unlock_cli::TokenText;

/// Win32 `ERROR_SERVICE_DOES_NOT_EXIST`.
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
/// Win32 `ERROR_SERVICE_ALREADY_RUNNING`.
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
/// Win32 `ERROR_SERVICE_NOT_ACTIVE`.
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

/// Safe Windows SCM controller for `palisade-updater`.
#[derive(Clone, Copy, Debug, Default)]
pub struct WinServiceOps;

impl WinServiceOps {
    fn poll_state(service_name: &str) -> Result<Option<ServiceState>, String> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("open SCM: {e}"))?;
        let svc = match mgr.open_service(service_name, ServiceAccess::QUERY_STATUS) {
            Ok(s) => s,
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(format!("open {service_name}: {e}")),
        };
        svc.query_status()
            .map(|st| Some(st.current_state))
            .map_err(|e| format!("query {service_name}: {e}"))
    }
}

impl ServiceOps for WinServiceOps {
    fn unlock_for_update(&mut self, token: &str) -> Result<(), String> {
        let parsed = TokenText::new(token)
            .ok_or_else(|| "invalid tamper-protection unlock token syntax".to_owned())?;
        let code = crate::tamper::windows::run_unlock(Operation::Stop, &parsed);
        if code == std::process::ExitCode::SUCCESS {
            Ok(())
        } else {
            Err("tamper-protection unlock token was rejected".to_owned())
        }
    }

    fn stop_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("open SCM: {e}"))?;
        let svc = match mgr.open_service(
            service_name,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(s) => s,
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("open {service_name} for stop: {e}")),
        };
        match svc.stop() {
            Ok(_) => {}
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_NOT_ACTIVE) =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("stop {service_name}: {e}")),
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(st) = svc.query_status()
                && st.current_state == ServiceState::Stopped
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(format!(
            "timed out waiting for {service_name} to stop after {}s",
            timeout.as_secs()
        ))
    }

    fn start_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("open SCM: {e}"))?;
        let svc = match mgr.open_service(
            service_name,
            ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(s) => s,
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
            {
                return Err(format!("service {service_name} is not installed"));
            }
            Err(e) => return Err(format!("open {service_name} for start: {e}")),
        };
        match svc.start(&[] as &[&OsStr]) {
            Ok(()) => {}
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING) =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("start {service_name}: {e}")),
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(st) = svc.query_status()
                && st.current_state == ServiceState::Running
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(format!(
            "timed out waiting for {service_name} to reach Running after {}s",
            timeout.as_secs()
        ))
    }

    fn is_running(&self, service_name: &str) -> Result<bool, String> {
        Ok(Self::poll_state(service_name)? == Some(ServiceState::Running))
    }

    fn installed_version(&self) -> Option<AgentVersion> {
        let key = windows_registry::LOCAL_MACHINE
            .open(r"SOFTWARE\Palisade\Agent")
            .ok()?;
        let raw = key.get_string("Version").ok()?;
        raw.trim().parse().ok()
    }
}

/// Executes `%SystemRoot%\System32\msiexec.exe` under a watchdog timeout.
#[derive(Clone, Copy, Debug, Default)]
pub struct WinMsiRunner;

impl WinMsiRunner {
    fn msiexec_path() -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(root).join("System32").join("msiexec.exe")
    }
}

impl MsiRunner for WinMsiRunner {
    fn run_msi(
        &mut self,
        msi_path: &Path,
        mode: MsiInstallMode,
        timeout: Duration,
    ) -> Result<MsiExitCode, String> {
        let exe = Self::msiexec_path();
        let args = mode.msiexec_args(msi_path);
        let mut child = Command::new(&exe)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Ok(MsiExitCode::from_raw(status.code().unwrap_or(-1)));
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Ok(MsiExitCode::TimedOut);
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(e) => return Err(format!("wait for msiexec: {e}")),
            }
        }
    }
}

/// Probes the Windows SCM and the agent's local health snapshot + check-in
/// marker inside `data_dir` to determine whether a newly installed agent has
/// met all commit criteria (`running && checked_in && self_tests`).
#[derive(Clone, Debug)]
pub struct WinCommitProbe {
    data_dir: PathBuf,
}

impl WinCommitProbe {
    /// Creates a probe reading from `data_dir`.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }
}

impl CommitProbe for WinCommitProbe {
    fn probe(&mut self, expected_version: AgentVersion, installed_at: Timestamp) -> Health {
        let running = WinServiceOps.is_running(AGENT_SERVICE).unwrap_or(false)
            && WinServiceOps.installed_version() == Some(expected_version);
        let checked_in = has_checked_in_since(&self.data_dir, expected_version, installed_at);
        let now_micros = SystemClock.now_utc().0;
        let expected_text = expected_version.to_string();
        let self_tests = read_snapshot(&self.data_dir)
            .ok()
            .flatten()
            .is_some_and(|snap| {
                snap.agent_version == expected_text
                    && snap.written_at >= installed_at
                    && now_micros.saturating_sub(snap.written_at.unix_micros()) < 120_000_000
                    && snap.detail.state == AgentStatus::Running
                    && !snap
                        .detail
                        .subsystems
                        .iter()
                        .any(|s| s.status == CheckStatus::Fail)
            });
        Health {
            running,
            checked_in,
            self_tests,
        }
    }
}
