//! The supervisor's view of [`Controller`] (#161): ticks every
//! [`TICK_INTERVAL`] with the running policy's settings, and emits
//! `privilege.*` and hygiene events into the event pipeline.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_proto::events::Event;

use super::Now;
use super::controller::{Controller, Settings};
use super::sweep::PrivilegeSink;
use crate::pipeline::intake::Intake;
use crate::policy_cache::PolicyCache;
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

/// How often the controller runs. Protection polls at this rate, so an
/// unauthorised addition is reverted within it (the issue's 60 s target).
pub const TICK_INTERVAL: Duration = Duration::from_secs(30);

impl PrivilegeSink for Intake {
    fn emit(&self, event: Event) -> bool {
        self.offer(event)
    }
}

/// The subsystem.
pub struct PrivilegeSubsystem {
    controller: Mutex<Controller>,
    cache: Arc<PolicyCache>,
    clock: Arc<dyn Now>,
    health: Mutex<Health>,
}

impl std::fmt::Debug for PrivilegeSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivilegeSubsystem").finish_non_exhaustive()
    }
}

impl PrivilegeSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "privilege";

    /// A subsystem running `controller` against the policy in `cache`.
    #[must_use]
    pub fn new(controller: Controller, cache: Arc<PolicyCache>, clock: Arc<dyn Now>) -> Self {
        Self {
            controller: Mutex::new(controller),
            cache,
            clock,
            health: Mutex::new(Health::Healthy),
        }
    }

    fn tick(&self) {
        let active = self.cache.current();
        let snapshot = active.policy();
        let settings = Settings::from_policy(
            &snapshot.policy().document().policy.settings,
            active.policy_version(),
        );
        let report = self
            .controller
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .tick(&settings, self.clock.now_secs());
        let health = match report.sweep.as_ref().filter(|s| !s.failed.is_empty()) {
            Some(s) => Health::Degraded(format!("{} admin changes failed", s.failed.len())),
            None => Health::Healthy,
        };
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = health;
    }
}

impl Subsystem for PrivilegeSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn dependencies(&self) -> &[&'static str] {
        &[crate::policy_cache::PolicyCacheSubsystem::NAME]
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            ctx.set_ready();
            loop {
                let this = Arc::clone(&self);
                // Account calls block (RPC to the local security database).
                if let Err(e) = tokio::task::spawn_blocking(move || this.tick()).await {
                    return Err(SubsystemError::new(format!("privilege tick panicked: {e}")));
                }
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    () = tokio::time::sleep(TICK_INTERVAL) => {}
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
