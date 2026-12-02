//! The `health` subsystem (#67): every [`CHECK_INTERVAL`] it builds the
//! health detail, logs `health.changed` when the summary or protection
//! status moves, asks for a priority check-in when it gets worse, and
//! writes the snapshot file the local admin commands read
//! ([`super::SNAPSHOT_FILE`]).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::platform::Clock;
use palisade_proto::comms::HealthSummary;
use palisade_proto::comms::health::{HealthDetail, ProtectionStatus};
use tokio::sync::Notify;

use super::{Snapshot, detail, policy_facts, write_snapshot};
use crate::eventlog::audit_check::{AuditConfigChecker, AuditConfigReport};
use crate::policy_cache::PolicyCache;
use crate::subsystem::{BoxFuture, Criticality, Subsystem, SubsystemContext, SubsystemError};

/// How often health is checked (#67: every 60 s).
pub const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// The `health` subsystem.
pub struct HealthSubsystem {
    #[cfg(windows)]
    native: Option<Arc<crate::eventlog::reconcile::windows::Probe>>,
    audit_checker: Option<AuditConfigChecker>,
    last_audit_config: Mutex<Option<AuditConfigReport>>,
    cache: Option<Arc<PolicyCache>>,
    clock: Arc<dyn Clock + Send + Sync>,
    dir: Option<PathBuf>,
    nudge: Arc<Notify>,
    last: Mutex<Option<HealthDetail>>,
}

impl std::fmt::Debug for HealthSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthSubsystem")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Whether moving from `before` to `after` is worse: a higher summary
/// severity, or a protection status further from `protected`.
#[must_use]
pub fn worse(before: Option<&HealthDetail>, after: &HealthDetail) -> bool {
    fn rank(s: HealthSummary) -> u8 {
        match s {
            HealthSummary::Healthy => 0,
            HealthSummary::Degraded => 1,
            HealthSummary::Unhealthy => 2,
        }
    }
    fn protection(p: ProtectionStatus) -> u8 {
        match p {
            ProtectionStatus::Protected => 0,
            ProtectionStatus::AuditOnly | ProtectionStatus::Unknown => 1,
            ProtectionStatus::OutOfDate => 2,
            ProtectionStatus::Unprotected => 3,
        }
    }
    before.is_some_and(|b| {
        rank(after.summary()) > rank(b.summary())
            || protection(after.protection) > protection(b.protection)
    })
}

impl HealthSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "health";

    /// Reports `cache`'s policy state, writes the snapshot into `dir` (if
    /// any), and wakes `nudge` when health gets worse.
    pub fn new(
        cache: Option<Arc<PolicyCache>>,
        clock: Arc<dyn Clock + Send + Sync>,
        dir: Option<PathBuf>,
        nudge: Arc<Notify>,
    ) -> Self {
        Self {
            #[cfg(windows)]
            native: None,
            audit_checker: None,
            last_audit_config: Mutex::new(None),
            cache,
            clock,
            dir,
            nudge,
            last: Mutex::new(None),
        }
    }

    /// Attaches an audit-configuration checker (#207). When present, each
    /// health check evaluates OS audit settings, PowerShell GPOs, and channel
    /// sizes, stores the full [`AuditConfigReport`] for diagnostics, and
    /// surfaces a summary row in [`HealthDetail::subsystems`].
    #[must_use]
    pub fn with_audit_check(mut self, checker: AuditConfigChecker) -> Self {
        self.audit_checker = Some(checker);
        self
    }

    /// Returns the most recent audit-configuration report, if any.
    #[must_use]
    pub fn last_audit_config(&self) -> Option<AuditConfigReport> {
        self.last_audit_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(windows)]
    pub(crate) fn with_native(
        mut self,
        probe: Option<Arc<crate::eventlog::reconcile::windows::Probe>>,
    ) -> Self {
        self.native = probe;
        self
    }

    /// The last detail built, if any.
    pub fn last(&self) -> Option<HealthDetail> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// One check: build, compare, log, nudge and write.
    pub fn check(&self, report: &crate::supervisor::HealthReport) -> HealthDetail {
        let now = crate::policy_cache::clamp_now(self.clock.as_ref());
        let facts = self.cache.as_ref().map(|c| policy_facts(c, now));
        let mut next = detail(report, facts.as_ref());
        if let Some(checker) = &self.audit_checker {
            let audit_report = checker();
            let row = audit_report.to_subsystem_health();
            *self
                .last_audit_config
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(audit_report);
            if let Some(row) = row {
                let mut rows: Vec<_> = next.subsystems.iter().cloned().collect();
                if rows.len() < palisade_proto::comms::health::MAX_HEALTH_ITEMS {
                    rows.push(row);
                }
                next.subsystems = palisade_proto::events::BoundedVec::new(rows).unwrap_or_default();
            }
        }
        #[cfg(windows)]
        let next = HealthDetail {
            native_policies: self.native.as_ref().and_then(|p| p.current()),
            ..next
        };
        let previous = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(next.clone());
        let changed = previous
            .as_ref()
            .is_none_or(|p| p.summary() != next.summary() || p.protection != next.protection);
        if changed {
            if worse(previous.as_ref(), &next) {
                tracing::warn!(
                    event = "health.changed",
                    health = ?next.summary(),
                    protection = ?next.protection,
                    state = ?next.state,
                    "agent health got worse; requesting a check-in"
                );
                self.nudge.notify_one();
            } else {
                tracing::info!(
                    event = "health.changed",
                    health = ?next.summary(),
                    protection = ?next.protection,
                    state = ?next.state,
                    "agent health"
                );
            }
        }
        if let Some(dir) = &self.dir {
            let snapshot = Snapshot {
                written_at: now,
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                detail: next.clone(),
            };
            if let Err(e) = write_snapshot(dir, &snapshot) {
                tracing::warn!(error = %e, dir = %dir.display(), "the health snapshot could not be written");
            }
        }
        next
    }
}

impl Subsystem for HealthSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            ctx.set_ready();
            let mut ticks = tokio::time::interval(CHECK_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    _ = ticks.tick() => {
                        #[cfg(windows)]
                        if let Some(probe) = &self.native {
                            let now = crate::policy_cache::clamp_now(self.clock.as_ref());
                            tokio::select! {
                                _ = ctx.stopped() => return Ok(()),
                                () = probe.refresh(now) => {}
                            }
                        }
                        if let Some(report) = ctx.health_report() {
                            self.check(&report);
                        }
                    }
                }
            }
        })
    }
}
