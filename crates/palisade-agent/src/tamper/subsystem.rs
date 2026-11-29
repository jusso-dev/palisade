//! The `tamper` subsystem: runs the [`Guard`]'s clock.

use std::{sync::Arc, time::Duration};

use tokio::sync::broadcast;

use super::{FLOOR_INTERVAL, Guard, events::EndReason};
use crate::{
    control::{HostEvent, PowerChange},
    subsystem::{BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError},
};

/// How often the running session's end is checked.
pub const SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// How often the protected objects are verified and repaired (#220: every
/// N minutes, default 5), besides at start.
pub const HARDEN_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Verifies and repairs the protected objects, returning how many were
/// found wrong. On Windows, `tamper::windows::verify_and_repair`.
pub type Hardener = Box<dyn Fn() -> usize + Send + Sync>;

/// The `tamper` subsystem.
///
/// At start it records a session a previous run left open as ended, unless
/// [`Guard::start`] already ran (the service runs it before it reports
/// itself running, so a session opened after that is never mistaken for a
/// previous run's). Then it takes up a session the command-line unlock opened
/// ([`HostEvent::UnlockRequested`]), ends it when its time is up or the
/// machine resumes from sleep, writes the floor every [`FLOOR_INTERVAL`],
/// and ends any session when the agent stops.
///
/// It is non-critical: if it fails, the guard stays as it was, and it was
/// locked unless a session was running, whose end the next start records.
pub struct GuardSubsystem {
    guard: Arc<Guard>,
    harden: Option<Arc<Hardener>>,
    health: std::sync::Mutex<Health>,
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
            health: std::sync::Mutex::new(Health::Healthy),
        }
    }

    /// The same subsystem, also verifying and repairing the protected
    /// objects at start and every [`HARDEN_INTERVAL`].
    #[must_use]
    pub fn with_hardener(mut self, harden: Hardener) -> Self {
        self.harden = Some(Arc::new(harden));
        self
    }

    async fn harden(&self) {
        let Some(harden) = self.harden.clone() else {
            return;
        };
        match tokio::task::spawn_blocking(move || harden()).await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(objects = n, "protected objects were found changed"),
            Err(e) => tracing::error!(error = %e, "the protected-object check did not finish"),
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
            ctx.set_ready();
            self.harden().await;
            let mut harden = tokio::time::interval_at(
                tokio::time::Instant::now() + HARDEN_INTERVAL,
                HARDEN_INTERVAL,
            );
            harden.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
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
                    _ = floor.tick() => {
                        self.blocking("cannot write the time floor", Guard::write_floor).await;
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
