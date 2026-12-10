//! The `compliance` subsystem (#210): runs the compliance probes at start,
//! every `compliance.interval_hours` and on demand, keeps the latest
//! results, and offers each result to the event pipeline as a
//! `compliance.probe.result` event.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::platform::{Clock, IdentityProvider, Registry};
use palisade_proto::events::Event;
use tokio::sync::Notify;

use super::{AuditSubcategoryReader, ComplianceProbe, ProbeContext, ProbeResult, builtin_probes};
use crate::subsystem::{BoxFuture, Criticality, Subsystem, SubsystemContext, SubsystemError};

/// Where the results go: the event pipeline's intake, or a test sink.
pub trait ProbeSink: Send + Sync {
    /// Offers one event. `false` if it was refused.
    fn offer(&self, event: Event) -> bool;
}

impl ProbeSink for crate::pipeline::intake::Intake {
    fn offer(&self, event: Event) -> bool {
        Self::offer(self, event)
    }
}

/// The device backends the probes read.
pub struct ProbeBackends {
    /// Registry reads.
    pub registry: Box<dyn Registry + Send + Sync>,
    /// Local groups and account names.
    pub identity: Box<dyn IdentityProvider + Send + Sync>,
    /// The audit policy.
    pub audit: Box<dyn AuditSubcategoryReader>,
}

impl std::fmt::Debug for ProbeBackends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeBackends").finish_non_exhaustive()
    }
}

impl ProbeBackends {
    /// The OS backends.
    #[cfg(windows)]
    #[must_use]
    pub fn windows() -> Self {
        Self {
            registry: Box::new(crate::platform::windows::WindowsRegistry),
            identity: Box::new(
                crate::platform::windows::WindowsIdentity::with_directory_cache(None),
            ),
            audit: Box::new(super::audit::WindowsAuditSubcategoryReader),
        }
    }
}

/// The `compliance` subsystem.
pub struct ComplianceSubsystem {
    backends: ProbeBackends,
    probes: Vec<Box<dyn ComplianceProbe>>,
    sink: Arc<dyn ProbeSink>,
    clock: Arc<dyn Clock + Send + Sync>,
    interval: Duration,
    on_demand: Arc<Notify>,
    latest: Mutex<Vec<ProbeResult>>,
}

impl std::fmt::Debug for ComplianceSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComplianceSubsystem")
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl ComplianceSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "compliance";

    /// Runs the built-in probes on `backends` every `interval_hours`,
    /// sending results to `sink`.
    #[must_use]
    pub fn new(
        backends: ProbeBackends,
        sink: Arc<dyn ProbeSink>,
        clock: Arc<dyn Clock + Send + Sync>,
        interval_hours: u32,
    ) -> Self {
        Self {
            backends,
            probes: builtin_probes(),
            sink,
            clock,
            interval: Duration::from_secs(u64::from(interval_hours.max(1)) * 3600),
            on_demand: Arc::new(Notify::new()),
            latest: Mutex::new(Vec::new()),
        }
    }

    /// A handle that runs the probes now when notified.
    #[must_use]
    pub fn on_demand(&self) -> Arc<Notify> {
        Arc::clone(&self.on_demand)
    }

    /// The results of the last run.
    #[must_use]
    pub fn latest(&self) -> Vec<ProbeResult> {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Runs every probe, keeps the results and offers their events.
    /// Returns how many events the sink refused.
    pub fn run_once(&self) -> usize {
        let ctx = ProbeContext {
            registry: self.backends.registry.as_ref(),
            identity: self.backends.identity.as_ref(),
            audit: self.backends.audit.as_ref(),
        };
        let results = super::run_all(&self.probes, &ctx);
        let ts = crate::policy_cache::clamp_now(self.clock.as_ref());
        let mut refused = 0;
        for result in &results {
            let offered = result.to_event(ts).is_some_and(|e| self.sink.offer(e));
            if !offered {
                refused += 1;
            }
        }
        if refused > 0 {
            tracing::warn!(refused, "some compliance probe results were not queued");
        }
        *self.latest.lock().unwrap_or_else(PoisonError::into_inner) = results;
        refused
    }
}

impl Subsystem for ComplianceSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn dependencies(&self) -> &[&'static str] {
        &[crate::pipeline::subsystem::EventPipeline::<crate::platform::SystemClock>::NAME]
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            ctx.set_ready();
            // The first tick is immediate: the probes run at agent start.
            let mut ticks = tokio::time::interval(self.interval);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    _ = ticks.tick() => {}
                    () = self.on_demand.notified() => {}
                }
                let this = Arc::clone(&self);
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    _ = tokio::task::spawn_blocking(move || this.run_once()) => {}
                }
            }
        })
    }
}
