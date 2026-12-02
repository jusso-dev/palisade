//! Per-session interactive helper supervision (`palisade-session.exe`, #56).
//!
//! The `PalisadeAgent` service runs in Session 0 (`LocalSystem`) and cannot
//! access user-session mapped drives or interactive notification surfaces
//! directly. When a user session becomes active (`HostEvent::Session`), the
//! [`SessionHelperManager`] spawns `palisade-session.exe` inside that session
//! through a [`SessionLauncher`] (on Windows backed by `WTSQueryUserToken` +
//! `DuplicateTokenEx` + `CreateProcessAsUserW` in `crate::ffi`) and stops
//! tracking it when the session logs off or terminates.

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use tokio::sync::broadcast;

use crate::{
    control::{HostEvent, SessionChange},
    subsystem::{BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError},
};

/// Handle to a running per-session helper process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionProcess {
    /// Windows session ID.
    pub session_id: u32,
    /// Child process ID.
    pub pid: u32,
}

/// Platform seam for launching per-session helper processes (`WTSQueryUserToken`
/// + `CreateProcessAsUserW` on Windows).
pub trait SessionLauncher: Send + Sync + std::fmt::Debug {
    /// Launches the helper executable `exe` inside `session_id`.
    ///
    /// # Errors
    ///
    /// Returns an OS error if the session token cannot be queried or the child
    /// process cannot be created.
    fn launch(&self, session_id: u32, exe: &Path) -> io::Result<SessionProcess>;
}

/// No-op launcher used off Windows or when `palisade-session` is absent.
#[derive(Debug, Default)]
pub struct NoopSessionLauncher;

impl SessionLauncher for NoopSessionLauncher {
    fn launch(&self, session_id: u32, _exe: &Path) -> io::Result<SessionProcess> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("per-session helper launch for session {session_id} requires Windows"),
        ))
    }
}

/// Windows launcher backed by `crate::ffi::launch_session_helper`.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsSessionLauncher;

#[cfg(windows)]
impl SessionLauncher for WindowsSessionLauncher {
    fn launch(&self, session_id: u32, exe: &Path) -> io::Result<SessionProcess> {
        let pid = crate::ffi::launch_session_helper(session_id, exe)?;
        Ok(SessionProcess { session_id, pid })
    }
}

/// Tracks active interactive sessions and ensures at most one helper process
/// is launched per non-zero interactive session (#56).
#[derive(Debug)]
pub struct SessionHelperManager {
    helper_exe: PathBuf,
    launcher: Arc<dyn SessionLauncher>,
    active: BTreeMap<u32, SessionProcess>,
}

impl SessionHelperManager {
    /// Creates a manager for `helper_exe` using `launcher`.
    #[must_use]
    pub fn new(helper_exe: PathBuf, launcher: Arc<dyn SessionLauncher>) -> Self {
        Self {
            helper_exe,
            launcher,
            active: BTreeMap::new(),
        }
    }

    /// Active helper processes keyed by session ID.
    #[must_use]
    pub fn active_sessions(&self) -> &BTreeMap<u32, SessionProcess> {
        &self.active
    }

    /// Applies a single [`SessionChange`] for `session_id`.
    ///
    /// Session 0 (the non-interactive service session) is always ignored.
    /// `Logon`, `ConsoleConnect`, and `RemoteConnect` ensure a helper is
    /// launched if not already tracked; `Logoff` and `Terminate` remove the
    /// session entry (the helper exits cleanly when its session ends).
    pub fn on_session_change(
        &mut self,
        session_id: u32,
        change: SessionChange,
    ) -> Option<io::Result<SessionProcess>> {
        if session_id == 0 {
            return None;
        }
        match change {
            SessionChange::Logon | SessionChange::ConsoleConnect | SessionChange::RemoteConnect => {
                if let Some(&existing) = self.active.get(&session_id) {
                    return Some(Ok(existing));
                }
                let result = self.launcher.launch(session_id, &self.helper_exe);
                if let Ok(proc) = result {
                    self.active.insert(session_id, proc);
                }
                Some(result)
            }
            SessionChange::Logoff | SessionChange::Terminate => {
                self.active.remove(&session_id);
                None
            }
            SessionChange::ConsoleDisconnect
            | SessionChange::RemoteDisconnect
            | SessionChange::Lock
            | SessionChange::Unlock
            | SessionChange::RemoteControl
            | SessionChange::Create => None,
        }
    }
}

/// The `session` subsystem: listens to [`HostEvent::Session`] and supervises
/// per-session helper launches (#56).
#[derive(Debug)]
pub struct SessionSubsystem {
    manager: Mutex<SessionHelperManager>,
    health: Mutex<Health>,
}

impl SessionSubsystem {
    /// Subsystem name.
    pub const NAME: &'static str = "session";

    /// Creates a session subsystem backed by `launcher`.
    #[must_use]
    pub fn new(helper_exe: PathBuf, launcher: Arc<dyn SessionLauncher>) -> Self {
        Self {
            manager: Mutex::new(SessionHelperManager::new(helper_exe, launcher)),
            health: Mutex::new(Health::Healthy),
        }
    }
}

impl Subsystem for SessionSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn dependencies(&self) -> &[&'static str] {
        &["config"]
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let mut events = ctx.host_events();
            ctx.set_ready();
            loop {
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    event = events.recv() => match event {
                        Ok(HostEvent::Session { change, session_id }) => {
                            let outcome = self
                                .manager
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .on_session_change(session_id, change);
                            match outcome {
                                Some(Ok(proc)) => {
                                    tracing::info!(
                                        session_id = proc.session_id,
                                        pid = proc.pid,
                                        "per-session helper active"
                                    );
                                    *self.health.lock().unwrap_or_else(PoisonError::into_inner) =
                                        Health::Healthy;
                                }
                                Some(Err(e)) => {
                                    tracing::warn!(
                                        session_id,
                                        error = %e,
                                        "could not launch per-session helper"
                                    );
                                    *self.health.lock().unwrap_or_else(PoisonError::into_inner) =
                                        Health::Degraded(format!("session {session_id}: {e}"));
                                }
                                None => {}
                            }
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            ctx.stopped().await;
                            return Ok(());
                        }
                    }
                }
            }
        })
    }

    fn health(&self) -> Health {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[derive(Debug, Default)]
    struct FakeLauncher {
        next_pid: AtomicU32,
        launches: Mutex<Vec<u32>>,
    }

    impl SessionLauncher for FakeLauncher {
        fn launch(&self, session_id: u32, _exe: &Path) -> io::Result<SessionProcess> {
            self.launches.lock().unwrap().push(session_id);
            let pid = 4000 + self.next_pid.fetch_add(1, Ordering::SeqCst);
            Ok(SessionProcess { session_id, pid })
        }
    }

    #[test]
    fn manager_launches_once_per_interactive_session_and_ignores_session_zero() {
        let launcher = Arc::new(FakeLauncher::default());
        let mut mgr = SessionHelperManager::new(
            PathBuf::from("palisade-session.exe"),
            Arc::clone(&launcher) as Arc<dyn SessionLauncher>,
        );

        // Session 0 (services) is always ignored.
        assert!(mgr.on_session_change(0, SessionChange::Logon).is_none());
        assert!(mgr.active_sessions().is_empty());

        // Interactive session 1 logon launches helper once.
        let p1 = mgr
            .on_session_change(1, SessionChange::Logon)
            .unwrap()
            .unwrap();
        assert_eq!(p1.session_id, 1);
        let p1_again = mgr
            .on_session_change(1, SessionChange::ConsoleConnect)
            .unwrap()
            .unwrap();
        assert_eq!(p1_again, p1);
        assert_eq!(launcher.launches.lock().unwrap().as_slice(), &[1]);

        // Lock/unlock do not respawn or tear down.
        assert!(mgr.on_session_change(1, SessionChange::Lock).is_none());
        assert!(mgr.on_session_change(1, SessionChange::Unlock).is_none());
        assert_eq!(mgr.active_sessions().len(), 1);

        // Logoff cleans up tracking; next logon spawns a fresh helper.
        assert!(mgr.on_session_change(1, SessionChange::Logoff).is_none());
        assert!(mgr.active_sessions().is_empty());
        let p2 = mgr
            .on_session_change(1, SessionChange::RemoteConnect)
            .unwrap()
            .unwrap();
        assert_ne!(p2.pid, p1.pid);
    }

    #[tokio::test]
    async fn session_subsystem_handles_host_session_events() {
        let launcher = Arc::new(FakeLauncher::default());
        let sub = Arc::new(SessionSubsystem::new(
            PathBuf::from("palisade-session.exe"),
            Arc::clone(&launcher) as Arc<dyn SessionLauncher>,
        ));
        let (ctx, ctrl) = SubsystemContext::for_test();
        let events = ctrl.host_events();
        let task = tokio::spawn(Arc::clone(&sub).run(ctx));
        ctrl.wait_ready().await;

        events.publish(HostEvent::Session {
            change: SessionChange::Logon,
            session_id: 2,
        });
        for _ in 0..50 {
            if !launcher.launches.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(launcher.launches.lock().unwrap().as_slice(), &[2]);
        assert_eq!(sub.health(), Health::Healthy);

        ctrl.stop();
        task.await.unwrap().unwrap();
    }
}
