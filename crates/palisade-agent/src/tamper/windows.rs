//! The Windows half of break-glass unlock: building the service's guard,
//! and the `--unlock-*` command line.

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use palisade_core::platform::Clock as _;
use palisade_proto::{events::Timestamp, pki::unlock::Operation};
use windows_service::{
    service::{ServiceAccess, UserEventCode},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use super::{
    Guard, GuardSubsystem, StateStore, UNLOCK_CONTROL,
    checks::{TamperWatcher, WatchTrigger},
    integrity::{BinaryRecord, IntegrityChecker, SignatureVerifier, sha256_file},
    unlock_cli::{Outcome, TokenText, enrolled_device, unlock},
};
use crate::{control::TamperGuard, platform::SystemClock, policy_cache::protect::Dpapi};

fn now() -> Timestamp {
    let micros = SystemClock.now_utc().0;
    Timestamp::from_unix_micros(micros).unwrap_or(if micros < 0 {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    })
}

fn data_dir() -> Result<PathBuf, String> {
    crate::comms::data_dir(|k| std::env::var(k).ok())
}

/// Installed updater entry point for a journal- and package-bound recovery
/// approval. The caller holds the update transaction lock across redemption
/// and the journaled installer operation.
///
/// # Errors
/// Returns an error if enrollment, verification or durable redemption fails.
pub fn redeem_recovery_approval(
    text: &str,
    scope: &palisade_proto::pki::unlock::recovery::RecoveryScope,
) -> std::io::Result<super::state::RecoveryRedemption> {
    let dir = crate::comms::data_dir(|k| std::env::var(k).ok()).map_err(std::io::Error::other)?;
    StateStore::in_dir(&dir, Box::new(Dpapi))?.redeem_recovery(text, scope, &SystemClock, |now| {
        enrolled_device(&dir, Box::new(Dpapi), now)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "recovery requires enrollment",
            )
        })
    })
}

/// The service tamper guard, its optional concrete handle, and its subsystem.
pub type ServiceGuard = (
    Arc<dyn TamperGuard>,
    Option<Arc<Guard>>,
    Option<GuardSubsystem>,
);

/// The guard, its optional concrete handle (for comms check-in anchoring and
/// revocation persistence), and its subsystem for the service, if the device is
/// enrolled. `None` (with the reason logged) means tamper protection is off:
/// there is no trust set to verify an unlock token against.
///
/// An identity that exists but cannot be read, or a data directory that cannot
/// be resolved, is not "not enrolled": the guard is built locked anyway so
/// `STOP` stays closed (fail closed); a token cannot be verified until the
/// identity and store configuration are repaired.
pub fn service_guard() -> Option<ServiceGuard> {
    let dir = match data_dir() {
        Ok(dir) => dir,
        Err(e) => {
            tracing::error!(
                error = %e,
                "cannot resolve the agent data directory; stop stays locked"
            );
            let locked: Arc<dyn TamperGuard> = Arc::new(super::Locked::default());
            return Some((locked, None, None));
        }
    };
    let initial_floor = match enrolled_device(&dir, Box::new(Dpapi), now()) {
        Ok(None) => {
            tracing::info!("not enrolled: tamper protection is off until enrolment");
            return None;
        }
        Ok(Some(device)) => device.trust.issued_at().unix_micros(),
        Err(e) => {
            tracing::error!(error = %e, "the device identity cannot be read; stop stays locked");
            0
        }
    };
    let store = match StateStore::in_dir(&dir, Box::new(Dpapi)) {
        Ok(store) => store,
        Err(e) => {
            tracing::error!(error = %e, "cannot open the break-glass state; stop stays locked");
            let locked: Arc<dyn TamperGuard> = Arc::new(super::Locked::default());
            return Some((locked, None, None));
        }
    };
    let guard = Arc::new(Guard::buffered(store, Arc::new(SystemClock), initial_floor));
    // Before the service reports itself running, which is when the
    // command-line unlock starts signalling it: a session opened from here
    // on is this run's, and one opened before is ended (never resumed). If
    // this fails, the subsystem retries; until then nothing is taken up.
    if let Err(e) = guard.start() {
        tracing::error!(error = %e, "cannot read the break-glass state; stop stays locked");
    }
    tracing::info!("tamper protection is on: stopping the service needs an unlock token");
    let reporter = Arc::clone(&guard);
    let hardener: super::Hardener = Box::new(move || {
        let pass = verify_and_repair(&targets(), |object, name, problems, repaired| {
            tracing::warn!(
                object = name,
                problems,
                repaired,
                "protected object changed"
            );
            reporter.emit(super::TamperEventKind::Detected { object, repaired });
        });
        let reg = crate::platform::windows::WindowsRegistry;
        let ifeo =
            super::checks::check_ifeo_and_silent_exit(&reg, super::checks::PROTECTED_EXECUTABLES);
        for finding in &ifeo {
            tracing::error!(
                subkey = %finding.subkey,
                value = %finding.value_name,
                detail = %finding.detail,
                "IFEO or SilentProcessExit hijack detected"
            );
            reporter.emit(super::TamperEventKind::Detected {
                object: super::events::Object::Registry,
                repaired: false,
            });
        }
        let safe_boot = super::checks::check_safe_boot_registration(
            &reg,
            super::checks::SAFE_BOOT_SERVICES,
            true,
        );
        for finding in &safe_boot {
            tracing::warn!(
                subkey = %finding.subkey,
                service = %finding.service,
                "SafeBoot service registration missing"
            );
            reporter.emit(super::TamperEventKind::Detected {
                object: super::events::Object::SafeMode,
                repaired: false,
            });
        }
        let stop_authorized = *reporter.stop_permission().borrow();
        let revived = matches!(
            crate::watchdog::windows::ensure_watchdog_running(stop_authorized),
            crate::watchdog::WatchdogAction::Restarted { .. }
        );
        if revived {
            reporter.emit(super::TamperEventKind::ServiceRevived {
                service: super::events::RevivedService::Watchdog,
                reason: super::events::RevivalReason::StoppedUnauthorized,
            });
        }
        pass.repaired.len()
            + pass.settings.len()
            + ifeo.len()
            + safe_boot.len()
            + usize::from(revived)
    });
    // Emit `tamper.boot.safe_mode` if Windows was started in Safe Mode.
    let _ = super::checks::check_safe_mode_boot(
        &crate::platform::windows::WindowsRegistry,
        guard.events.as_ref(),
        guard.clock.as_ref(),
    );
    let mut subsystem = GuardSubsystem::new(Arc::clone(&guard))
        .with_hardener(hardener)
        .with_process_hardening(Arc::new(super::process::WindowsProcessHardening));
    if let Some(checker) = build_integrity_checker(&dir) {
        subsystem = subsystem.with_integrity_checker(checker);
    }
    let (watch_tx, watch_rx) = tokio::sync::mpsc::channel(32);
    WindowsTamperWatcher::new(install_dir()).start(watch_tx);
    subsystem = subsystem.with_watch_triggers(watch_rx);
    Some((
        Arc::clone(&guard) as Arc<dyn TamperGuard>,
        Some(guard),
        Some(subsystem),
    ))
}

struct WindowsSignatureVerifier;

impl SignatureVerifier for WindowsSignatureVerifier {
    fn verify_publisher(
        &self,
        path: &std::path::Path,
        expected_publisher: &str,
    ) -> std::io::Result<bool> {
        let file = std::fs::File::open(path)?;
        Ok(crate::policy_cache::builtin::signed_image(&file, true)
            .is_some_and(|(_, signer)| signer == expected_publisher))
    }
}

fn install_dir() -> Option<PathBuf> {
    let custom_install =
        crate::bootstrap::InstallSettings::read(&crate::platform::windows::WindowsRegistry)
            .ok()
            .and_then(|(s, _)| s.install_dir)
            .map(PathBuf::from);
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if dir
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("Palisade"))
        || custom_install.as_deref().is_some_and(|c| c == dir)
    {
        Some(dir.to_path_buf())
    } else {
        None
    }
}

fn build_integrity_checker(data_dir: &std::path::Path) -> Option<Arc<IntegrityChecker>> {
    let dir = install_dir()?;
    let required_publisher = std::env::current_exe()
        .ok()
        .and_then(|exe| std::fs::File::open(exe).ok())
        .and_then(|file| crate::policy_cache::builtin::signed_image(&file, true))
        .map(|(_, signer)| signer);
    let backup_dir = data_dir.join("backup");
    let backup_ready = std::fs::create_dir_all(&backup_dir).is_ok();
    let mut manifest = Vec::new();
    for name in [
        "palisade-agent.exe",
        "palisade-watchdog.exe",
        "palisade-updater.exe",
        "palisade-tray.exe",
        "pal.exe",
    ] {
        let path = dir.join(name);
        if !path.is_file() {
            continue;
        }
        let Ok(sha256) = sha256_file(&path) else {
            continue;
        };
        if backup_ready {
            let backup_path = backup_dir.join(name);
            let backup_matches = sha256_file(&backup_path).is_ok_and(|d| d == sha256);
            if !backup_matches {
                let _ = std::fs::copy(&path, &backup_path);
            }
        }
        manifest.push(BinaryRecord {
            name: name.to_owned(),
            sha256,
            required_publisher: required_publisher.clone(),
        });
    }
    if manifest.is_empty() {
        return None;
    }
    let mut checker = IntegrityChecker::new(dir, manifest);
    if backup_ready {
        checker = checker.with_backup_dir(backup_dir);
    }
    if required_publisher.is_some() {
        checker = checker.with_verifier(Box::new(WindowsSignatureVerifier));
    }
    Some(Arc::new(checker))
}

struct WindowsTamperWatcher {
    install_dir: Option<PathBuf>,
}

impl WindowsTamperWatcher {
    const fn new(install_dir: Option<PathBuf>) -> Self {
        Self { install_dir }
    }
}

impl TamperWatcher for WindowsTamperWatcher {
    fn start(&self, tx: tokio::sync::mpsc::Sender<WatchTrigger>) {
        if let Some(dir) = self.install_dir.clone() {
            let tx = tx.clone();
            let _ = std::thread::Builder::new()
                .name("palisade-dir-watch".into())
                .spawn(move || {
                    while !tx.is_closed() {
                        match security::watch_directory_once(&dir) {
                            Ok(()) => {
                                if tx
                                    .blocking_send(WatchTrigger::DirectoryChanged(dir.clone()))
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => {
                                std::thread::sleep(std::time::Duration::from_secs(5));
                            }
                        }
                    }
                });
        }
        for key in [
            crate::bootstrap::SETTINGS_KEY,
            r"SYSTEM\CurrentControlSet\Services\PalisadeAgent",
            r"SYSTEM\CurrentControlSet\Services\PalisadeWatchdog",
        ] {
            let tx = tx.clone();
            let key = key.to_owned();
            let _ = std::thread::Builder::new()
                .name("palisade-reg-watch".into())
                .spawn(move || {
                    while !tx.is_closed() {
                        match security::watch_registry_key_once(&key) {
                            Ok(()) => {
                                if tx
                                    .blocking_send(WatchTrigger::RegistryKeyChanged(key.clone()))
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => {
                                std::thread::sleep(std::time::Duration::from_secs(5));
                            }
                        }
                    }
                });
        }
    }
}

/// `--unlock-stop=<token>` / `--unlock-uninstall=<token>`.
pub fn run_unlock(op: Operation, token: &TokenText) -> ExitCode {
    let dir = match data_dir() {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("palisade-agent: cannot find the data folder: {e}");
            return ExitCode::FAILURE;
        }
    };
    let store = match StateStore::in_dir(&dir, Box::new(Dpapi)) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("palisade-agent: cannot open the break-glass state: {e}");
            return ExitCode::FAILURE;
        }
    };
    let now = now();
    match unlock(
        &store,
        enrolled_device(&dir, Box::new(Dpapi), now),
        token,
        op,
        now,
    ) {
        Ok(Outcome::NotProtected) => {
            println!("palisade-agent: not enrolled; tamper protection is off");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Released) => {
            if signal_service(true) {
                println!("palisade-agent: device released from management; uninstall permitted");
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "palisade-agent: device is released, but the running service did not \
                     allow stopping within {} s",
                    STOP_WAIT.as_secs()
                );
                ExitCode::FAILURE
            }
        }
        Ok(Outcome::Unlocked) => {
            if signal_service(true) {
                println!("palisade-agent: unlocked for {op}");
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "palisade-agent: the token was redeemed, but the running service did not \
                     allow stopping within {} s; a new token is needed",
                    STOP_WAIT.as_secs()
                );
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            // The service reports the notice the refusal left.
            signal_service(false);
            eprintln!("palisade-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

/// How long [`signal_service`] waits for the service to offer `STOP`.
const STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// Tells the running service to read the state. With `wait`, returns once
/// the service offers `STOP` (so the installer's stop that follows does not
/// race it), or is not running, or `false` after [`STOP_WAIT`]. A service
/// that is not running reads the state when it starts, and records any
/// session in it as ended: a session is never resumed by a later run.
fn signal_service(wait: bool) -> bool {
    // Signal the watchdog first so it observes the break-glass session and
    // suppresses agent restarts before the agent stops (#56, #220).
    let watchdog_ok = signal_one_service(crate::watchdog::WATCHDOG_SERVICE_NAME, wait);
    let agent_ok = signal_one_service(crate::service::SERVICE_NAME, wait);
    watchdog_ok && agent_ok
}

fn signal_one_service(name: &str, wait: bool) -> bool {
    use windows_service::service::{ServiceControlAccept, ServiceState};
    let service = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| {
            m.open_service(
                name,
                ServiceAccess::USER_DEFINED_CONTROL | ServiceAccess::QUERY_STATUS,
            )
        });
    let service = match service {
        Ok(service) => service,
        Err(e) => {
            eprintln!("palisade-agent: service {name} is not installed or cannot be opened: {e}");
            return true;
        }
    };
    let running = |s: &windows_service::service::Service| {
        s.query_status()
            .map(|st| (st.current_state, st.controls_accepted))
    };
    match running(&service) {
        Ok((ServiceState::Running, _)) => {}
        // Not running: the installer's stop has nothing to stop.
        _ => return true,
    }
    let Ok(code) = UserEventCode::from_raw(UNLOCK_CONTROL) else {
        return false;
    };
    if let Err(e) = service.notify(code) {
        eprintln!("palisade-agent: service {name} was not told: {e}");
        return false;
    }
    if !wait {
        return true;
    }
    let started = std::time::Instant::now();
    while started.elapsed() < STOP_WAIT {
        match running(&service) {
            Ok((ServiceState::Running, accepted))
                if accepted.contains(ServiceControlAccept::STOP) =>
            {
                return true;
            }
            Ok((ServiceState::Running, _)) => {}
            _ => return true,
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    false
}

// ---------------------------------------------------------------------------
// Protected objects: verify and repair (#220)
// ---------------------------------------------------------------------------

use super::harden::{Problem, Protected, ServiceSetting, ServiceSettings};
use crate::ffi::security::{self, ObjectType};

/// The services whose security and configuration are checked.
pub const SERVICES: &[&str] = &["PalisadeAgent", "PalisadeWatchdog"];

/// One object to check: its name for the OS, its kind and its rules.
#[derive(Debug, Clone)]
pub struct Target {
    /// The name `GetNamedSecurityInfoW` takes.
    pub name: String,
    kind: ObjectType,
    /// The rules.
    pub rules: Protected,
}

/// The agent's protected objects on this machine. Folders that do not
/// exist (a development build, or the watchdog not shipped) are left out.
pub fn targets() -> Vec<Target> {
    let mut out = Vec::new();
    let custom_install =
        crate::bootstrap::InstallSettings::read(&crate::platform::windows::WindowsRegistry)
            .ok()
            .and_then(|(s, _)| s.install_dir)
            .map(PathBuf::from);
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && (dir
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("Palisade"))
            || custom_install.as_deref().is_some_and(|c| c == dir))
    {
        out.push(Target {
            name: dir.display().to_string(),
            kind: ObjectType::File,
            rules: Protected::InstallDir,
        });
    }
    if let Ok(Some(config)) = crate::config::default_path()
        && let Some(data) = config.parent()
    {
        for sub in ["", "policy", "queue", "logs", "data"] {
            let dir = if sub.is_empty() {
                data.to_path_buf()
            } else {
                data.join(sub)
            };
            if dir.is_dir() {
                out.push(Target {
                    name: dir.display().to_string(),
                    kind: ObjectType::File,
                    rules: Protected::DataDir,
                });
            }
        }
    }
    out.push(Target {
        name: format!(r"MACHINE\{}", crate::bootstrap::SETTINGS_KEY),
        kind: ObjectType::RegistryKey,
        rules: Protected::SettingsKey,
    });
    for name in SERVICES {
        out.push(Target {
            name: (*name).to_owned(),
            kind: ObjectType::Service,
            rules: Protected::Service,
        });
    }
    out
}

/// What one pass found and did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pass {
    /// Objects found wrong, and whether the repair worked.
    pub repaired: Vec<(String, bool)>,
    /// Service settings found wrong, with whether they were repaired.
    pub settings: Vec<(String, ServiceSetting, bool)>,
}

/// Checks every target, repairs what is wrong, and reports each through
/// `report` (object kind, name, problems, repaired). Objects that do not
/// exist are skipped.
pub fn verify_and_repair(
    targets: &[Target],
    mut report: impl FnMut(super::events::Object, &str, &str, bool),
) -> Pass {
    let mut pass = Pass::default();
    for t in targets {
        let finding = match security::read(&t.name, t.kind) {
            Ok(bytes) => {
                match palisade_fileid::fsctx::acl::SecurityDescriptor::from_self_relative(&bytes) {
                    Ok(sd) => t.rules.check(&sd),
                    Err(_) => super::harden::Finding {
                        problems: vec![Problem::Unreadable],
                    },
                }
            }
            // Not installed (the watchdog not shipped, a missing folder).
            Err(e) if matches!(e.raw_os_error(), Some(2 | 3 | 1060)) => continue,
            Err(_) => super::harden::Finding {
                problems: vec![Problem::Unreadable],
            },
        };
        if finding.ok() {
            continue;
        }
        let repaired = match security::apply(&t.name, t.kind, t.rules.sddl()) {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(object = %t.name, error = %e, "cannot repair the security");
                false
            }
        };
        let object = match t.kind {
            ObjectType::File => super::events::Object::File,
            ObjectType::RegistryKey => super::events::Object::Registry,
            ObjectType::Service => super::events::Object::Service,
        };
        report(object, &t.name, &finding.summary(), repaired);
        pass.repaired.push((t.name.clone(), repaired));
    }
    for name in SERVICES {
        let Some((actual, service)) = service_settings(name) else {
            continue;
        };
        for setting in actual.differences() {
            let repaired = setting.repairable() && repair_setting(name, &service, setting);
            report(
                super::events::Object::Service,
                name,
                &setting.to_string(),
                repaired,
            );
            pass.settings.push(((*name).to_owned(), setting, repaired));
        }
    }
    pass
}

fn service_settings(name: &str) -> Option<(ServiceSettings, windows_service::service::Service)> {
    use windows_service::service::{
        ServiceActionType, ServiceFailureResetPeriod, ServiceStartType,
    };
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let service = manager
        .open_service(
            name,
            ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
        )
        .ok()?;
    let config = service.query_config().ok()?;
    let actions = service.get_failure_actions().ok();
    let restarts = actions
        .as_ref()
        .and_then(|a| a.actions.as_ref())
        .map(|list| {
            list.iter()
                .map(|a| {
                    (a.action_type == ServiceActionType::Restart)
                        .then(|| u32::try_from(a.delay.as_millis()).unwrap_or(u32::MAX))
                })
                .collect()
        })
        .unwrap_or_default();
    let reset_secs = actions.as_ref().and_then(|a| match a.reset_period {
        ServiceFailureResetPeriod::After(d) => u32::try_from(d.as_secs()).ok(),
        ServiceFailureResetPeriod::Never => None,
    });
    let account = config
        .account_name
        .as_ref()
        .map(|a| a.to_string_lossy().to_ascii_lowercase());
    Some((
        ServiceSettings {
            auto_start: config.start_type == ServiceStartType::AutoStart,
            local_system: matches!(account.as_deref(), None | Some("localsystem")),
            sid_unrestricted: service.get_config_service_sid_info().ok()
                == Some(windows_service::service::ServiceSidType::Unrestricted),
            restarts,
            reset_secs,
            non_crash: service
                .get_failure_actions_on_non_crash_failures()
                .unwrap_or(false),
        },
        service,
    ))
}

fn repair_setting(
    name: &str,
    service: &windows_service::service::Service,
    setting: ServiceSetting,
) -> bool {
    use std::time::Duration;
    use windows_service::service::{
        ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceSidType,
    };
    match setting {
        ServiceSetting::StartType => security::set_service_auto_start(name).is_ok(),
        ServiceSetting::SidType => service
            .set_config_service_sid_info(ServiceSidType::Unrestricted)
            .is_ok(),
        ServiceSetting::FailureActions => service
            .update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(u64::from(
                    super::harden::RESET_SECS,
                ))),
                reboot_msg: None,
                command: None,
                actions: Some(
                    super::harden::RESTART_DELAYS_MS
                        .iter()
                        .map(|ms| ServiceAction {
                            action_type: ServiceActionType::Restart,
                            delay: Duration::from_millis(u64::from(*ms)),
                        })
                        .collect(),
                ),
            })
            .is_ok(),
        ServiceSetting::NonCrashFailures => service
            .set_failure_actions_on_non_crash_failures(true)
            .is_ok(),
        ServiceSetting::Account => false,
    }
}
