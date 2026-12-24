//! Best-effort authenticated device deregistration on authorised uninstall (#57).
//!
//! During an authorised uninstall, after [`--unlock-uninstall`](crate::tamper::unlock_cli)
//! has redeemed a valid break-glass token (or on an unenrolled device where no
//! identity exists), the installer invokes `palisade-agent --deregister-uninstall`.
//!
//! It does three things, in this order ([`uninstall`]):
//!
//! 1. It verifies that the uninstall is authorised: an open, unexpired
//!    `Operation::Uninstall` session was just recorded in `tamper.state`, or
//!    the server released the device. An unenrolled device needs neither.
//! 2. It removes the OS-native policy. If that fails the uninstall stops, and
//!    the device goes on as it was, still registered with the server.
//! 3. On an enrolled device it sends a bounded mTLS `POST /v1/deregister`
//!    notice with a short [`DEREGISTER_TIMEOUT`]. When the management server is
//!    unreachable or offline it prints a best-effort notice and exits cleanly,
//!    so an authorised offline uninstall is never blocked; the server marks the
//!    device stale on its normal schedule.

#![forbid(unsafe_code)]

use std::{path::Path, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use palisade_proto::{
    comms::{self, DeregisterRequest, DeregisterResponse},
    events::{Name, Text, Timestamp},
    pki::unlock::Operation,
};

use super::{
    anchor_of,
    identity::IdentityStore,
    tls,
    transport::{Client, Endpoint, Proxy},
};
use crate::{
    policy_cache::Protector,
    tamper::{StateStore, unlock_cli::has_authorized_session},
};

/// Maximum wall-clock time spent attempting best-effort deregistration so
/// offline uninstalls finish promptly.
pub const DEREGISTER_TIMEOUT: Duration = Duration::from_secs(5);

/// Outcome of a best-effort uninstall deregistration attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeregisterOutcome {
    /// Device is not enrolled; nothing to deregister.
    NotEnrolled,
    /// Enrolled device has no active authorised uninstall session; refused
    /// without contacting the server.
    Unauthorized,
    /// Server confirmed the device was deregistered.
    Deregistered,
    /// Server reported the device was already revoked/deregistered.
    AlreadyRevoked,
    /// Server could not be reached or returned an error within
    /// [`DEREGISTER_TIMEOUT`]; uninstall may still proceed cleanly.
    OfflineOrFailed(String),
}

/// Whether the uninstall may go on: the device is not enrolled, or `state`
/// holds an authorisation ([`has_authorized_session`]).
///
/// # Errors
///
/// Why not. What cannot be read authorises nothing.
pub fn authorize_uninstall(
    data_dir: &Path,
    protector: Box<dyn Protector>,
    state: &StateStore,
    now: Timestamp,
) -> Result<(), String> {
    let enrolled = IdentityStore::new(data_dir, protector)
        .load()
        .map_err(|e| format!("cannot load the device identity: {e}"))?
        .is_some();
    let authorized = !enrolled
        || has_authorized_session(state, Operation::Uninstall, now)
            .map_err(|e| format!("cannot verify the uninstall authorisation: {e}"))?;
    if authorized {
        Ok(())
    } else {
        Err("no active authorised uninstall session".to_owned())
    }
}

/// Uninstalls in the only safe order. An enforcing policy must not outlive the
/// agent that manages it, so nothing that cannot be undone happens before it
/// is gone.
///
/// # Errors
///
/// Why the uninstall stops: `authorize` or `remove_policy` failed, and
/// nothing after it ran.
pub fn uninstall<T>(
    authorize: impl FnOnce() -> Result<(), String>,
    remove_policy: impl FnOnce() -> Result<usize, String>,
    notify: impl FnOnce() -> T,
) -> Result<T, String> {
    authorize().map_err(|e| format!("deregistration refused: {e}"))?;
    remove_policy()
        .map_err(|e| format!("cannot remove the OS-native policy, so the uninstall stops: {e}"))?;
    Ok(notify())
}

/// Sends a best-effort authenticated `POST /v1/deregister` for the enrolled
/// device in `data_dir`.
///
/// When `state_store` is `Some`, it must hold an authorisation for the
/// uninstall ([`has_authorized_session`]) before the server is contacted.
pub async fn deregister_best_effort(
    data_dir: &Path,
    protector: Box<dyn Protector>,
    state_store: Option<&StateStore>,
    proxy: Option<Proxy>,
    no_proxy: Vec<String>,
    now: Timestamp,
    timeout: Duration,
) -> DeregisterOutcome {
    let store = IdentityStore::new(data_dir, protector);
    let identity = match store.load() {
        Ok(Some(id)) => id,
        Ok(None) => return DeregisterOutcome::NotEnrolled,
        Err(e) => {
            return DeregisterOutcome::OfflineOrFailed(format!(
                "cannot load device identity for deregistration: {e}"
            ));
        }
    };
    if let Some(tamper) = state_store {
        match has_authorized_session(tamper, Operation::Uninstall, now) {
            Ok(true) => {}
            Ok(false) => return DeregisterOutcome::Unauthorized,
            Err(e) => {
                return DeregisterOutcome::OfflineOrFailed(format!(
                    "cannot verify uninstall unlock session: {e}"
                ));
            }
        }
    }
    let (_, trust_set) = match anchor_of(&identity, now) {
        Ok(pair) => pair,
        Err(e) => return DeregisterOutcome::OfflineOrFailed(e.to_string()),
    };
    let endpoint = match Endpoint::parse(&identity.checkin_url) {
        Ok(ep) => ep,
        Err(e) => return DeregisterOutcome::OfflineOrFailed(e),
    };
    let trust = Arc::new(ArcSwap::from_pointee(trust_set));
    let shared_cert = tls::SharedClientIdentity::new_device(identity.chain, identity.key);
    let tls_cfg =
        match tls::enrolled_config_with_options(trust, shared_cert, &tls::TlsOptions::default()) {
            Ok(cfg) => cfg,
            Err(e) => return DeregisterOutcome::OfflineOrFailed(e),
        };
    let client = Client::new(endpoint, tls_cfg, proxy).with_bypass(no_proxy);
    let (Ok(reason), Ok(agent_version)) =
        (Name::new("uninstall"), Text::new(env!("CARGO_PKG_VERSION")))
    else {
        return DeregisterOutcome::OfflineOrFailed("invalid deregister payload constants".into());
    };
    let body = match serde_json::to_vec(&DeregisterRequest {
        reason,
        agent_version,
    }) {
        Ok(b) => b,
        Err(e) => return DeregisterOutcome::OfflineOrFailed(e.to_string()),
    };
    let fut = client.request(
        "POST",
        comms::PATH_DEREGISTER,
        Some(&body),
        comms::MAX_DEREGISTER_BODY,
    );
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(resp)) if resp.status == 200 || resp.status == 204 => {
            match serde_json::from_slice::<DeregisterResponse>(&resp.body) {
                Ok(parsed) if parsed.already_revoked => DeregisterOutcome::AlreadyRevoked,
                _ => DeregisterOutcome::Deregistered,
            }
        }
        Ok(Ok(resp)) => {
            DeregisterOutcome::OfflineOrFailed(format!("server answered HTTP {}", resp.status))
        }
        Ok(Err(e)) => DeregisterOutcome::OfflineOrFailed(e.to_string()),
        Err(_) => DeregisterOutcome::OfflineOrFailed(format!(
            "deregistration timed out after {} s",
            timeout.as_secs()
        )),
    }
}

/// `palisade-agent --deregister-uninstall`, run by the installer as SYSTEM
/// right after `--unlock-uninstall` and before `StopServices` (#57).
#[cfg(windows)]
pub fn run_deregister_uninstall() -> std::process::ExitCode {
    use palisade_core::platform::Clock as _;
    use std::process::ExitCode;

    let stop = |why: &str| {
        eprintln!("palisade-agent: {why}");
        ExitCode::FAILURE
    };
    let data_dir = match super::data_dir(|k| std::env::var(k).ok()) {
        Ok(dir) => dir,
        Err(e) => return stop(&format!("cannot determine the data directory: {e}")),
    };
    let platform = crate::policy_cache::protect::platform;
    let now_micros = crate::platform::SystemClock.now_utc().0;
    let now = Timestamp::from_unix_micros(now_micros).unwrap_or(Timestamp::MIN);
    let state_store = match StateStore::in_dir(&data_dir, platform()) {
        Ok(store) => store,
        Err(e) => return stop(&format!("cannot open the tamper state: {e}")),
    };
    let outcome = uninstall(
        || authorize_uninstall(&data_dir, platform(), &state_store, now),
        || crate::native::windows::remove_for_uninstall(&data_dir),
        || notify_server(&data_dir, &state_store, now),
    );
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(why) => return stop(&why),
    };
    restore_eventlog_channels(&data_dir);
    match outcome {
        DeregisterOutcome::NotEnrolled => {}
        DeregisterOutcome::Deregistered => {
            println!("palisade-agent: device deregistered from management server");
        }
        DeregisterOutcome::AlreadyRevoked => {
            println!("palisade-agent: device was already deregistered on management server");
        }
        // The authorisation ran out in the last seconds: the policy is gone
        // and the uninstall goes on, as when the server cannot be reached.
        DeregisterOutcome::Unauthorized => {
            eprintln!(
                "palisade-agent: best-effort deregistration skipped (the authorisation expired); continuing uninstall"
            );
        }
        DeregisterOutcome::OfflineOrFailed(reason) => {
            eprintln!(
                "palisade-agent: best-effort deregistration skipped ({reason}); continuing uninstall"
            );
        }
    }
    ExitCode::SUCCESS
}

#[cfg(windows)]
fn notify_server(data_dir: &Path, state: &StateStore, now: Timestamp) -> DeregisterOutcome {
    let no_proxy: Vec<String> = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .map(|v| v.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    match runtime {
        Ok(rt) => rt.block_on(deregister_best_effort(
            data_dir,
            crate::policy_cache::protect::platform(),
            Some(state),
            configured_proxy(data_dir),
            no_proxy,
            now,
            DEREGISTER_TIMEOUT,
        )),
        Err(e) => DeregisterOutcome::OfflineOrFailed(format!("no runtime: {e}")),
    }
}

/// Reads an optional explicit HTTP proxy from `HKLM\SOFTWARE\Palisade\Agent`
/// and attaches DPAPI-protected proxy credentials when stored.
#[cfg(windows)]
fn configured_proxy(data_dir: &Path) -> Option<Proxy> {
    let (settings, _) =
        crate::bootstrap::InstallSettings::read(&crate::platform::windows::WindowsRegistry).ok()?;
    let mut proxy = settings
        .proxy
        .as_deref()
        .and_then(|p| Proxy::parse(p).ok())?;
    let install_root = crate::config::default_path()
        .ok()
        .flatten()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| data_dir.to_path_buf());
    if let Ok(Some(creds)) = crate::bootstrap::load_proxy_credentials(
        &crate::policy_cache::protect::Dpapi,
        &install_root,
    ) {
        proxy.authorization = Some(creds.basic_header().to_string());
    }
    Some(proxy)
}

/// Best-effort restore of pre-Palisade OS Code Integrity event-log channel
/// enablement and max-size settings during uninstall (#58).
#[cfg(windows)]
fn restore_eventlog_channels(data_dir: &Path) {
    let install_root = crate::config::default_path()
        .ok()
        .flatten()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| data_dir.to_path_buf());
    let state_path = install_root.join("channel-state.json");
    match crate::eventlog::channel_mgmt::ChannelManager::restore_saved(
        &state_path,
        &crate::eventlog::channel_mgmt::WindowsChannelConfigBackend,
    ) {
        Ok(report) => {
            if !report.restored.is_empty() {
                println!(
                    "palisade-agent: restored {} event-log channel(s) to pre-install settings",
                    report.restored.len()
                );
            }
            for (channel, reason) in &report.failed {
                eprintln!(
                    "palisade-agent: could not restore event-log channel `{channel}`: {reason}"
                );
            }
        }
        Err(e) => {
            eprintln!("palisade-agent: could not restore pre-install event-log channel state: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Runs the steps, the first `works` of which succeed, and says which ran.
    fn steps(works: usize) -> (Result<(), String>, Vec<&'static str>) {
        let ran = RefCell::new(Vec::new());
        let step = |name| {
            ran.borrow_mut().push(name);
            if ran.borrow().len() > works {
                Err(format!("{name} failed"))
            } else {
                Ok(())
            }
        };
        let result = uninstall(
            || step("authorize"),
            || step("remove").map(|()| 1),
            || step("notify").unwrap_or(()),
        );
        (result, ran.into_inner())
    }

    #[test]
    fn the_server_hears_of_it_only_once_the_policy_is_gone() {
        assert_eq!(steps(3), (Ok(()), vec!["authorize", "remove", "notify"]));
        let (result, ran) = steps(1);
        assert_eq!(ran, ["authorize", "remove"], "the device stays registered");
        assert!(result.unwrap_err().contains("the uninstall stops"));
        let (result, ran) = steps(0);
        assert_eq!(ran, ["authorize"]);
        assert!(result.unwrap_err().contains("refused"));
    }
}
