//! The `tamper` subsystem: runs the [`Guard`]'s clock.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::{broadcast, mpsc, watch};

use super::{
    FLOOR_INTERVAL, Guard,
    checks::{WatchDebouncer, WatchTrigger},
    events::{EndReason, TamperEventKind},
    integrity::IntegrityChecker,
    process::{NoopProcessHardening, ProcessHardening},
};
use crate::{
    config::LoadedConfig,
    control::{HostEvent, PowerChange},
    subsystem::{BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError},
};

/// How often the running session's end is checked.
pub const SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// How often the protected objects are verified and repaired (#220: every
/// N minutes, default 5), besides at start.
pub const HARDEN_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How often the process checks for an attached local or remote debugger (#220).
pub const DEBUGGER_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Verifies and repairs the protected objects, returning how many were
/// found wrong. On Windows, `tamper::windows::verify_and_repair`.
pub type Hardener = Box<dyn Fn() -> usize + Send + Sync>;

/// The `tamper` subsystem.
///
/// At start it records a session a previous run left open as ended, unless
/// [`Guard::start`] already ran (the service runs it before it reports
/// itself running, so a session opened after that is never mistaken for a
/// previous run's). Then it applies process mitigation policies for the active
/// tamper level, verifies binary self-integrity and protected objects, watches
/// for policy-delivered `tamper.*` updates and directory/registry watch
/// triggers, takes up unlock sessions, writes the floor every
/// [`FLOOR_INTERVAL`], and ends any session when the agent stops.
///
/// It is non-critical: if it fails, the guard stays as it was, and it was
/// locked unless a session was running, whose end the next start records.
pub struct GuardSubsystem {
    guard: Arc<Guard>,
    harden: Option<Arc<Hardener>>,
    integrity: Option<Arc<IntegrityChecker>>,
    process_hardening: Arc<dyn ProcessHardening>,
    watch_rx: Mutex<Option<mpsc::Receiver<WatchTrigger>>>,
    config_rx: Mutex<Option<watch::Receiver<LoadedConfig>>>,
    health: Mutex<Health>,
}

impl std::fmt::Debug for GuardSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardSubsystem")
            .field("guard", &self.guard)
            .field("health", &self.health)
            .finish_non_exhaustive()
    }
}

impl GuardSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "tamper";

    /// The subsystem around `guard`.
    pub fn new(guard: Arc<Guard>) -> Self {
        Self {
            guard,
            harden: None,
            integrity: None,
            process_hardening: Arc::new(NoopProcessHardening),
            watch_rx: Mutex::new(None),
            config_rx: Mutex::new(None),
            health: Mutex::new(Health::Healthy),
        }
    }

    /// The underlying [`Guard`] owned by this subsystem.
    #[must_use]
    pub fn guard(&self) -> Arc<Guard> {
        Arc::clone(&self.guard)
    }

    /// The same subsystem, also verifying and repairing the protected
    /// objects at start and every [`HARDEN_INTERVAL`].
    #[must_use]
    pub fn with_hardener(mut self, harden: Hardener) -> Self {
        self.harden = Some(Arc::new(harden));
        self
    }

    /// Attaches a binary self-integrity checker and backup restorer (#220).
    #[must_use]
    pub fn with_integrity_checker(mut self, checker: Arc<IntegrityChecker>) -> Self {
        self.integrity = Some(checker);
        self
    }

    /// Attaches a platform process-hardening & debugger-detection backend (#220).
    #[must_use]
    pub fn with_process_hardening(mut self, hardening: Arc<dyn ProcessHardening>) -> Self {
        self.process_hardening = hardening;
        self
    }

    /// Attaches a receiver for `ReadDirectoryChangesW` / `RegNotifyChangeKeyValue`
    /// change triggers that invoke a debounced verify-and-repair pass (#220).
    #[must_use]
    pub fn with_watch_triggers(self, rx: mpsc::Receiver<WatchTrigger>) -> Self {
        *self
            .watch_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(rx);
        self
    }

    /// Subscribes the tamper subsystem to effective configuration updates
    /// (propagating policy-delivered `tamper.level` and `tamper.config_read_level`).
    #[must_use]
    pub fn with_config_updates(self, rx: watch::Receiver<LoadedConfig>) -> Self {
        *self
            .config_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(rx);
        self
    }

    async fn harden(&self) {
        if let Some(harden) = self.harden.clone() {
            match tokio::task::spawn_blocking(move || harden()).await {
                Ok(0) => {}
                Ok(n) => tracing::warn!(objects = n, "protected objects were found changed"),
                Err(e) => tracing::error!(error = %e, "the protected-object check did not finish"),
            }
        }
        if let Some(integrity) = self.integrity.clone() {
            let guard = Arc::clone(&self.guard);
            let res = tokio::task::spawn_blocking(move || {
                integrity.verify_and_restore(guard.events.as_ref(), guard.clock.as_ref())
            })
            .await;
            match res {
                Ok(report) if !report.all_ok() => {
                    tracing::error!(
                        failed = report.failed_count(),
                        restored = report.restored_count(),
                        "binary self-integrity pass reported failures"
                    );
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "binary self-integrity check did not finish"),
            }
        }
    }

    fn apply_config(&self, cfg: &LoadedConfig) {
        self.guard
            .set_config_read_level(cfg.config.tamper.config_read_level);
        let (changed, _) = self.guard.set_level(cfg.config.tamper.level);
        if changed {
            let report = self.process_hardening.apply_mitigations(self.guard.level());
            if !report.all_succeeded() {
                tracing::warn!(failed = ?report.failed, "some process mitigations could not be applied");
            }
        }
    }

    fn check_debugger(&self) {
        if self.guard.level() == palisade_policy::model::TamperLevel::Off {
            return;
        }
        let status = self.process_hardening.check_debugger();
        if status.attached() {
            tracing::error!(
                local = status.local,
                remote = status.remote,
                "debugger detected attached to agent process"
            );
            self.guard.emit(TamperEventKind::DebuggerDetected {
                remote: status.remote,
            });
        }
    }

    /// Takes up the session the command-line unlock opened, starting the
    /// guard first if no start has succeeded yet (a session found then is
    /// recorded as ended, never taken up).
    async fn take_up(&self) {
        self.blocking("cannot take up the unlock session", |g| {
            g.start()?;
            g.claim().map(drop)
        })
        .await;
    }

    fn report(&self, what: &str, result: std::io::Result<()>) {
        let mut health = self
            .health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match result {
            Ok(()) => *health = Health::Healthy,
            Err(e) => {
                tracing::error!(error = %e, "{what}");
                *health = Health::Degraded(format!("{what}: {e}"));
            }
        }
    }

    async fn blocking(
        &self,
        what: &'static str,
        f: impl FnOnce(&Guard) -> std::io::Result<()> + Send + 'static,
    ) {
        let guard = Arc::clone(&self.guard);
        let result = tokio::task::spawn_blocking(move || f(&guard))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
        self.report(what, result);
    }
}

impl Subsystem for GuardSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            // Subscribed before the state is read, so an unlock signalled
            // from here on is seen either by this read or as an event.
            let mut events = ctx.host_events();
            self.blocking("cannot read the break-glass state; staying locked", |g| {
                // A session a previous run of this subsystem took up (it
                // panicked before ending it) ends here: a restart never
                // resumes one. No I/O when none is running.
                g.interrupt(EndReason::Restart)?;
                g.start()
            })
            .await;
            // A session opened since the guard started, before this ran.
            self.take_up().await;
            let mut config_rx = self
                .config_rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(rx) = config_rx.as_ref() {
                let initial = rx.borrow().clone();
                self.guard
                    .set_config_read_level(initial.config.tamper.config_read_level);
                let _ = self.guard.set_level(initial.config.tamper.level);
            }
            let report = self.process_hardening.apply_mitigations(self.guard.level());
            if !report.all_succeeded() {
                tracing::warn!(
                    failed = ?report.failed,
                    "startup process mitigation policy application reported failures"
                );
            }
            ctx.set_ready();
            self.harden().await;
            self.check_debugger();
            let mut watch_rx = self
                .watch_rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let mut debouncer = WatchDebouncer::new(WatchDebouncer::DEFAULT_COOLDOWN);
            let mut harden = tokio::time::interval_at(
                tokio::time::Instant::now() + HARDEN_INTERVAL,
                HARDEN_INTERVAL,
            );
            harden.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut debugger = tokio::time::interval_at(
                tokio::time::Instant::now() + DEBUGGER_CHECK_INTERVAL,
                DEBUGGER_CHECK_INTERVAL,
            );
            debugger.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut session = tokio::time::interval(SESSION_CHECK_INTERVAL);
            session.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut floor = tokio::time::interval(FLOOR_INTERVAL);
            floor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ctx.stopped() => break,
                    _ = session.tick() => {
                        if let Err(e) = self.guard.expire() {
                            self.report("cannot record the end of the unlock session", Err(e));
                        }
                    }
                    _ = harden.tick() => self.harden().await,
                    _ = debugger.tick() => self.check_debugger(),
                    _ = floor.tick() => {
                        self.blocking("cannot write the time floor", Guard::write_floor).await;
                    }
                    changed = async {
                        match config_rx.as_mut() {
                            Some(rx) => rx.changed().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if changed.is_ok() {
                            if let Some(rx) = config_rx.as_ref() {
                                let next = rx.borrow().clone();
                                self.apply_config(&next);
                            }
                        } else {
                            config_rx = None;
                        }
                    }
                    trigger = async {
                        match watch_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match trigger {
                            Some(trig) => {
                                tracing::warn!(?trig, "tamper watch triggered verify-and-repair");
                                if debouncer.should_run(self.guard.clock.monotonic()) {
                                    self.harden().await;
                                }
                            }
                            None => watch_rx = None,
                        }
                    }
                    event = events.recv() => match event {
                        Ok(HostEvent::UnlockRequested) | Err(broadcast::error::RecvError::Lagged(_)) => {
                            self.take_up().await;
                        }
                        Ok(HostEvent::Power(PowerChange::Resume)) => {
                            self.blocking("cannot record the end of the unlock session", |g| {
                                g.interrupt(EndReason::Resume)
                            })
                            .await;
                        }
                        Ok(HostEvent::TimeChange) => {
                            let _ = self.guard.check_clock_skew(300);
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            ctx.stopped().await;
                            break;
                        }
                    },
                }
            }
            self.blocking("cannot record the end of the unlock session", |g| {
                g.interrupt(EndReason::Restart)?;
                g.write_floor()
            })
            .await;
            Ok(())
        })
    }

    fn health(&self) -> Health {
        self.health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}
