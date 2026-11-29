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

/// The `tamper` subsystem.
///
/// At start it records a session a previous run left open as ended. Then
/// it takes up a session the command-line unlock opened
/// ([`HostEvent::UnlockRequested`]), ends it when its time is up or the
/// machine resumes from sleep, writes the floor every [`FLOOR_INTERVAL`],
/// and ends any session when the agent stops.
///
/// It is non-critical: if it fails, the guard stays as it was, and it was
/// locked unless a session was running, whose end the next start records.
#[derive(Debug)]
pub struct GuardSubsystem {
    guard: Arc<Guard>,
    health: std::sync::Mutex<Health>,
}

impl GuardSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "tamper";

    /// The subsystem around `guard`.
    pub fn new(guard: Arc<Guard>) -> Self {
        Self {
            guard,
            health: std::sync::Mutex::new(Health::Healthy),
        }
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
            let mut events = ctx.host_events();
            self.blocking("cannot read the break-glass state; staying locked", |g| {
                g.start()
            })
            .await;
            // A session opened while the agent was starting.
            self.blocking("cannot take up the unlock session", |g| g.claim().map(drop))
                .await;
            ctx.set_ready();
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
                    _ = floor.tick() => {
                        self.blocking("cannot write the time floor", Guard::write_floor).await;
                    }
                    event = events.recv() => match event {
                        Ok(HostEvent::UnlockRequested) | Err(broadcast::error::RecvError::Lagged(_)) => {
                            self.blocking("cannot take up the unlock session", |g| g.claim().map(drop)).await;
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
