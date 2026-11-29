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
    events::BoundedTamperSink,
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

fn data_dir() -> Option<PathBuf> {
    crate::comms::data_dir(|k| std::env::var(k).ok()).ok()
}

/// The guard and its subsystem for the service, if the device is enrolled.
/// `None` (with the reason logged) means tamper protection is off: there
/// is no trust set to verify an unlock token against.
///
/// An identity that exists but cannot be read is not "not enrolled": the
/// guard is built locked anyway, with no initial floor, so `STOP` stays
/// closed (fail closed); a token cannot be verified until the identity is
/// repaired.
pub fn service_guard() -> Option<(Arc<dyn TamperGuard>, Option<GuardSubsystem>)> {
    let dir = data_dir()?;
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
            return Some((locked, None));
        }
    };
    let guard = Arc::new(Guard::new(
        store,
        Arc::new(SystemClock),
        Arc::new(BoundedTamperSink::default()),
        initial_floor,
    ));
    tracing::info!("tamper protection is on: stopping the service needs an unlock token");
    Some((guard.clone(), Some(GuardSubsystem::new(guard))))
}

/// `--unlock-stop=<token>` / `--unlock-uninstall=<token>`.
pub fn run_unlock(op: Operation, token: &TokenText) -> ExitCode {
    let Some(dir) = data_dir() else {
        eprintln!("palisade-agent: cannot find the data folder (ProgramData)");
        return ExitCode::FAILURE;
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
    use windows_service::service::{ServiceControlAccept, ServiceState};
    let service = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| {
            m.open_service(
                crate::service::SERVICE_NAME,
                ServiceAccess::USER_DEFINED_CONTROL | ServiceAccess::QUERY_STATUS,
            )
        });
    let service = match service {
        Ok(service) => service,
        Err(e) => {
            eprintln!("palisade-agent: the service is not installed or cannot be opened: {e}");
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
        eprintln!("palisade-agent: the service was not told: {e}");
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
