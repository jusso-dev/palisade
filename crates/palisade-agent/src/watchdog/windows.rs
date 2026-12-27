//! Windows SCM host and `ServiceManager` controller for `PalisadeWatchdog`
//! (#56, #220).
//!
//! Shares `crates/palisade-agent/src/service.rs`'s zero-`unsafe` pattern
//! (hand-written `extern "system"` service entry point that does not read
//! `argv`) so this module enforces `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::{
    ffi::OsStr,
    panic::AssertUnwindSafe,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use palisade_core::platform::Clock as _;
use palisade_proto::{
    events::Timestamp,
    pki::unlock::{Operation, Operations},
};
use tokio::sync::mpsc;
use windows_service::{
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use super::{
    AGENT_SERVICE_NAME, CachedUnlock, DEFAULT_POLL_INTERVAL, PeerState, ServiceController,
    WATCHDOG_SERVICE_NAME, WatchdogAction, WatchdogEngine, check_health_freshness,
};
use crate::{
    control::{AcceptedControls, StatusGate},
    platform::SystemClock,
    policy_cache::protect::Dpapi,
    tamper::{StateStore, UNLOCK_CONTROL, unlock_cli::enrolled_device},
};

/// Win32 `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`: not started by SCM.
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
/// Win32 `ERROR_SERVICE_DOES_NOT_EXIST`.
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
/// Service-specific exit code: the service thread panicked.
const EXIT_PANICKED: u32 = 3;
/// Wait hint reported during start/stop transitions.
const WAIT_HINT: Duration = Duration::from_secs(10);

static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
static EXIT: Mutex<Option<ExitCode>> = Mutex::new(None);

/// Safe Windows SCM controller implementing [`ServiceController`].
#[derive(Debug, Default)]
pub struct WinServiceController;

impl ServiceController for WinServiceController {
    fn query_state(&self, service_name: &str) -> Result<PeerState, String> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("open SCM: {e}"))?;
        let svc = match mgr.open_service(service_name, ServiceAccess::QUERY_STATUS) {
            Ok(s) => s,
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
            {
                return Ok(PeerState::NotInstalled);
            }
            Err(e) => return Err(format!("open {service_name}: {e}")),
        };
        let status = svc
            .query_status()
            .map_err(|e| format!("query {service_name}: {e}"))?;
        Ok(match status.current_state {
            ServiceState::Running => PeerState::Running,
            ServiceState::StartPending | ServiceState::ContinuePending => PeerState::Starting,
            ServiceState::StopPending | ServiceState::PausePending => PeerState::Stopping,
            ServiceState::Stopped | ServiceState::Paused => PeerState::Stopped,
        })
    }

    fn start_service(&self, service_name: &str) -> Result<(), String> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("open SCM: {e}"))?;
        let svc = mgr
            .open_service(
                service_name,
                ServiceAccess::START | ServiceAccess::QUERY_STATUS,
            )
            .map_err(|e| format!("open {service_name} for start: {e}"))?;
        svc.start(&[] as &[&OsStr])
            .map_err(|e| format!("start {service_name}: {e}"))
    }

    fn restart_service(&self, service_name: &str) -> Result<(), String> {
        let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("open SCM: {e}"))?;
        let svc = mgr
            .open_service(
                service_name,
                ServiceAccess::STOP | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
            )
            .map_err(|e| format!("open {service_name} for restart: {e}"))?;
        if let Err(e) = svc.stop() {
            tracing::warn!(
                service = service_name,
                error = %e,
                "could not stop unresponsive peer via SCM before restart"
            );
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(st) = svc.query_status()
                && matches!(st.current_state, ServiceState::Stopped)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        svc.start(&[] as &[&OsStr])
            .map_err(|e| format!("restart {service_name}: {e}"))
    }
}

/// Mutual watchdog check invoked from `PalisadeAgent`'s periodic tamper pass:
/// restarts `PalisadeWatchdog` if it is installed, stopped, and stopping is
/// not authorised (#56, #220).
pub fn ensure_watchdog_running(stop_authorized: bool) -> WatchdogAction {
    let mut engine = WatchdogEngine::new(WATCHDOG_SERVICE_NAME);
    engine.tick(&WinServiceController, stop_authorized, None)
}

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

/// Read-only stop-authorisation tracker for `PalisadeWatchdog`.
///
/// Unlike `PalisadeAgent`'s `tamper::Guard`, the watchdog never writes to
/// `data\tamper.state` so the two services never race on the sealed state
/// file. When the device is unenrolled, stopping is authorised; once enrolled,
/// stopping is authorised only after an `UNLOCK_CONTROL` signal observes an
/// open `Stop` or `Uninstall` break-glass session in `tamper.state`, bounded
/// by that session's remaining duration on the watchdog's monotonic clock.
/// [`CachedUnlock`] decides whether it outlasts the agent closing it.
#[derive(Debug)]
struct StopAuthorizer {
    /// Active break-glass window.
    session: Option<CachedUnlock>,
    /// Nonces already seen at start-up (stale sessions from a prior run are
    /// never honoured).
    ignored_initial_nonce: Option<[u8; 16]>,
}

impl StopAuthorizer {
    fn new() -> Self {
        let ignored_initial_nonce = data_dir().ok().and_then(|dir| {
            let store = StateStore::in_dir(&dir, Box::new(Dpapi)).ok()?;
            store
                .load()
                .ok()
                .and_then(|s| s.session.map(|o| o.token.nonce))
        });
        Self {
            session: None,
            ignored_initial_nonce,
        }
    }

    /// Re-reads `tamper.state` (read-only) after `UNLOCK_CONTROL` arrives.
    fn on_unlock_signal(&mut self) {
        let dir = match data_dir() {
            Ok(dir) => dir,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "watchdog cannot resolve the agent data directory on unlock signal"
                );
                return;
            }
        };
        let Ok(store) = StateStore::in_dir(&dir, Box::new(Dpapi)) else {
            return;
        };
        let Ok(state) = store.load() else {
            return;
        };
        let Some(open) = state.session else {
            return;
        };
        if self.ignored_initial_nonce == Some(open.token.nonce)
            || state.was_revoked(&open.token.nonce)
        {
            return;
        }
        let Some(ops) = Operations::from_bits(open.ops) else {
            return;
        };
        if !ops.contains(Operation::Stop) && !ops.contains(Operation::Uninstall) {
            return;
        }
        let now_floor = now().unix_micros().max(state.floor);
        let remaining_micros = open.token.expires.saturating_sub(now_floor);
        if remaining_micros <= 0 {
            return;
        }
        let micros = u64::try_from(
            open.max_micros
                .min(remaining_micros)
                .clamp(1_000_000, 30 * 86_400 * 1_000_000),
        )
        .unwrap_or(1_000_000);
        self.session = Some(CachedUnlock::new(
            &open,
            &state,
            Instant::now() + Duration::from_micros(micros),
        ));
    }

    /// Whether stopping `PalisadeAgent` and `PalisadeWatchdog` is currently
    /// authorised.
    fn is_authorized(&mut self) -> bool {
        let current = now();
        if let Some(cached) = &mut self.session {
            let state = data_dir()
                .ok()
                .and_then(|dir| StateStore::in_dir(&dir, Box::new(Dpapi)).ok())
                .and_then(|store| store.load().ok());
            // Only after the state is read: see `still_authorises`.
            let agent = WinServiceController.query_state(AGENT_SERVICE_NAME).ok();
            if cached.still_authorises(state.as_ref(), agent, current.unix_micros(), Instant::now())
            {
                return true;
            }
            self.session = None;
        }
        let dir = match data_dir() {
            Ok(dir) => dir,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "watchdog cannot resolve the agent data directory; stop stays locked"
                );
                return false;
            }
        };
        if let Ok(store) = StateStore::in_dir(&dir, Box::new(Dpapi))
            && let Ok(state) = store.load()
            && state.has_valid_unmanaged_release(current.unix_micros().max(state.floor), false)
        {
            return true;
        }
        match enrolled_device(&dir, Box::new(Dpapi), current) {
            Ok(None) => true,
            // Enrolled, or unreadable identity (fail closed).
            Ok(Some(_)) | Err(_) => false,
        }
    }
}

enum WatchdogSignal {
    Stop,
    Unlock,
}

/// Connects to the SCM and runs `PalisadeWatchdog` until stopped.
pub fn run_service() -> ExitCode {
    match service_dispatcher::start(WATCHDOG_SERVICE_NAME, service_main_entry) {
        Ok(()) => EXIT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or(ExitCode::FAILURE),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) =>
        {
            eprintln!(
                "palisade-watchdog: --service must be started by the service control manager; \
                 use --console to run in the foreground"
            );
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("palisade-watchdog: cannot connect to the service control manager: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the watchdog loop in the foreground until Ctrl+C.
pub fn run_console() -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("palisade-watchdog: runtime start failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async {
        let mut engine = WatchdogEngine::new(AGENT_SERVICE_NAME);
        let mut auth = StopAuthorizer::new();
        let ctl = WinServiceController;
        let mut delay = DEFAULT_POLL_INTERVAL;
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                () = tokio::time::sleep(delay) => {
                    let authorized = auth.is_authorized();
                    let fresh = data_dir().ok().and_then(|d| check_health_freshness(&d, now()));
                    delay = match engine.tick(&ctl, authorized, fresh) {
                        WatchdogAction::RestartFailed { next_backoff, .. } => next_backoff,
                        _ => DEFAULT_POLL_INTERVAL,
                    };
                }
            }
        }
    });
    ExitCode::SUCCESS
}

extern "system" fn service_main_entry(_argc: u32, _argv: *mut *mut u16) {
    if std::panic::catch_unwind(service_main).is_err() {
        set_exit(ExitCode::FAILURE);
    }
}

fn set_exit(code: ExitCode) {
    *EXIT.lock().unwrap_or_else(PoisonError::into_inner) = Some(code);
}

fn service_main() {
    let mut auth = StopAuthorizer::new();
    let initial_stop_allowed = auth.is_authorized();
    let gate = Arc::new(StatusGate::new(initial_stop_allowed));
    let (tx, rx) = mpsc::unbounded_channel();
    let handler_gate = Arc::clone(&gate);

    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Preshutdown | ServiceControl::Shutdown => {
            if let Some(status) = STATUS.get() {
                handler_gate.stopping(|| {
                    report_status(
                        *status,
                        ServiceState::StopPending,
                        AcceptedControls::default(),
                        WAIT_HINT,
                        0,
                    );
                });
            }
            let _ = tx.send(WatchdogSignal::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::UserEvent(code) if code.to_raw() == UNLOCK_CONTROL => {
            let _ = tx.send(WatchdogSignal::Unlock);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };

    let status = match service_control_handler::register(WATCHDOG_SERVICE_NAME, handler) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("palisade-watchdog: cannot register service control handler: {e}");
            set_exit(ExitCode::FAILURE);
            return;
        }
    };
    let _ = STATUS.set(status);
    report_status(
        status,
        ServiceState::StartPending,
        AcceptedControls::default(),
        WAIT_HINT,
        0,
    );

    let exit = std::panic::catch_unwind(AssertUnwindSafe(|| run_loop(status, &gate, auth, rx)))
        .unwrap_or(EXIT_PANICKED);

    set_exit(if exit == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    });
    gate.stopping(|| {});
    report_status(
        status,
        ServiceState::Stopped,
        AcceptedControls::default(),
        Duration::ZERO,
        exit,
    );
}

fn run_loop(
    status: ServiceStatusHandle,
    gate: &StatusGate,
    mut auth: StopAuthorizer,
    mut rx: mpsc::UnboundedReceiver<WatchdogSignal>,
) -> u32 {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return 1,
    };

    gate.running(|accepted| {
        report_status(status, ServiceState::Running, accepted, Duration::ZERO, 0);
    });

    rt.block_on(async {
        let mut engine = WatchdogEngine::new(AGENT_SERVICE_NAME);
        let ctl = WinServiceController;
        let mut delay = DEFAULT_POLL_INTERVAL;
        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(WatchdogSignal::Stop) | None => break,
                    Some(WatchdogSignal::Unlock) => {
                        auth.on_unlock_signal();
                        let allowed = auth.is_authorized();
                        gate.set_stop_allowed(allowed, |accepted| {
                            report_status(
                                status,
                                ServiceState::Running,
                                accepted,
                                Duration::ZERO,
                                0,
                            );
                        });
                    }
                },
                () = tokio::time::sleep(delay) => {
                    let allowed = auth.is_authorized();
                    gate.set_stop_allowed(allowed, |accepted| {
                        report_status(
                            status,
                            ServiceState::Running,
                            accepted,
                            Duration::ZERO,
                            0,
                        );
                    });
                    let fresh = data_dir().ok().and_then(|d| check_health_freshness(&d, now()));
                    delay = match engine.tick(&ctl, allowed, fresh) {
                        WatchdogAction::RestartFailed { next_backoff, .. } => next_backoff,
                        _ => DEFAULT_POLL_INTERVAL,
                    };
                }
            }
        }
    });
    0
}

fn report_status(
    handle: ServiceStatusHandle,
    current_state: ServiceState,
    controls: AcceptedControls,
    wait_hint: Duration,
    exit_code: u32,
) {
    let mut accept = ServiceControlAccept::empty();
    if controls.stop {
        accept |= ServiceControlAccept::STOP;
    }
    if controls.preshutdown {
        accept |= ServiceControlAccept::PRESHUTDOWN;
    }
    let _ = handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted: accept,
        exit_code: if exit_code == 0 {
            ServiceExitCode::NO_ERROR
        } else {
            ServiceExitCode::ServiceSpecific(exit_code)
        },
        checkpoint: 0,
        wait_hint,
        process_id: None,
    });
}
