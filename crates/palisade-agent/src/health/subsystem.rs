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
use palisade_proto::comms::health::{HealthDetail, ProtectionStatus, SelftestSummary};
use tokio::sync::Notify;

use super::selftest::{DAILY_SELFTEST_INTERVAL, SelftestProbe, SelftestReport};
use super::{Snapshot, detail, policy_facts, write_snapshot};
use crate::eventlog::audit_check::{AuditConfigChecker, AuditConfigReport};
use crate::policy_cache::PolicyCache;
use crate::subsystem::{
    BoxFuture, Criticality, ReportSource, Subsystem, SubsystemContext, SubsystemError,
};
use crate::update::{TransactionJournal, journal::CommitWindow};

/// How often health is checked (#67: every 60 s).
pub const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Producer of supplemental bounded [`palisade_proto::comms::health::SubsystemHealth`]
/// rows attached to each periodic health check (#67).
pub type ExtraHealthRows =
    Arc<dyn Fn() -> Vec<palisade_proto::comms::health::SubsystemHealth> + Send + Sync>;

/// The `health` subsystem.
pub struct HealthSubsystem {
    #[cfg(windows)]
    native: Option<Arc<crate::eventlog::reconcile::windows::Probe>>,
    audit_checker: Option<AuditConfigChecker>,
    last_audit_config: Mutex<Option<AuditConfigReport>>,
    extra_rows: Vec<ExtraHealthRows>,
    cache: Option<Arc<PolicyCache>>,
    clock: Arc<dyn Clock + Send + Sync>,
    dir: Option<PathBuf>,
    nudge: Arc<Notify>,
    last: Mutex<Option<HealthDetail>>,
    selftest_probe: Option<Arc<dyn SelftestProbe>>,
    last_selftest: Mutex<Option<SelftestSummary>>,
    update_journal: Option<TransactionJournal>,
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
            extra_rows: Vec::new(),
            cache,
            clock,
            dir,
            nudge,
            last: Mutex::new(None),
            selftest_probe: None,
            last_selftest: Mutex::new(None),
            update_journal: None,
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

    /// Attaches a supplemental [`ExtraHealthRows`] provider whose rows are
    /// appended to [`HealthDetail::subsystems`] on every health check (#67).
    #[must_use]
    pub fn with_extra_rows(mut self, source: ExtraHealthRows) -> Self {
        self.extra_rows.push(source);
        self
    }

    /// Attaches a [`SelftestProbe`] executed on the daily schedule
    /// ([`DAILY_SELFTEST_INTERVAL`]) and on demand via [`Self::run_selftest`].
    #[must_use]
    pub fn with_selftest_probe(mut self, probe: Arc<dyn SelftestProbe>) -> Self {
        self.selftest_probe = Some(probe);
        self
    }

    pub(crate) fn watch_update_journal(mut self) -> Self {
        self.update_journal = self.dir.as_deref().map(TransactionJournal::in_dir);
        self
    }

    fn candidate_window(&self) -> Option<CommitWindow> {
        let tx = self.update_journal.as_ref()?.load().ok()??;
        let window = tx.commit_window()?;
        let now = crate::policy_cache::clamp_now(self.clock.as_ref());
        (tx.to_version.to_string() == env!("CARGO_PKG_VERSION") && !window.remaining(now).is_zero())
            .then_some(window)
    }

    // During verification, regular health ticks write the same live checks as
    // update ticks. Otherwise a regular tick can erase the helper's evidence.
    pub(super) fn sample(
        &self,
        previous: Option<CommitWindow>,
        report: &ReportSource,
        regular: bool,
    ) -> Option<CommitWindow> {
        let (Some(window), Some(probe)) = (self.candidate_window(), &self.selftest_probe) else {
            if regular && let Some(report) = report() {
                self.check(&report);
            }
            return None;
        };
        if previous != Some(window) {
            self.nudge.notify_one();
        }
        let tests = super::selftest::run_checks(probe.as_ref(), self.clock.as_ref(), true);
        if self.candidate_window() == Some(window)
            && let Some(report) = report()
        {
            self.check_with_selftest(&report, Some(tests.to_summary()));
        }
        Some(window)
    }

    /// Runs the configured self-test probe immediately and records its
    /// summary into the health model. Returns `None` if no probe is configured.
    pub fn run_selftest(&self) -> Option<SelftestReport> {
        let probe = self.selftest_probe.as_ref()?;
        let report = super::selftest::run(probe.as_ref(), self.clock.as_ref());
        let summary = report.to_summary();
        *self
            .last_selftest
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(summary);
        Some(report)
    }

    /// The latest recorded self-test summary, if any.
    #[must_use]
    pub fn last_selftest(&self) -> Option<SelftestSummary> {
        self.last_selftest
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
        self.check_with_selftest(report, self.last_selftest())
    }

    /// `detail` with this subsystem's own findings: the latest audit
    /// settings, the supplemental rows and the latest self-test. Check-ins use
    /// it so the server sees what the local snapshot says. It runs no checks.
    pub(crate) fn supplement(&self, detail: HealthDetail) -> HealthDetail {
        HealthDetail {
            selftest: self.last_selftest(),
            ..self.with_rows(detail)
        }
    }

    fn with_rows(&self, detail: HealthDetail) -> HealthDetail {
        let mut rows: Vec<_> = detail.subsystems.iter().cloned().collect();
        rows.extend(
            self.last_audit_config()
                .and_then(|report| report.to_subsystem_health()),
        );
        rows.extend(self.extra_rows.iter().flat_map(|provider| provider()));
        rows.truncate(palisade_proto::comms::health::MAX_HEALTH_ITEMS);
        HealthDetail {
            subsystems: palisade_proto::events::BoundedVec::new(rows).unwrap_or_default(),
            ..detail
        }
    }

    fn check_with_selftest(
        &self,
        report: &crate::supervisor::HealthReport,
        selftest: Option<SelftestSummary>,
    ) -> HealthDetail {
        let now = crate::policy_cache::clamp_now(self.clock.as_ref());
        let facts = self.cache.as_ref().map(|c| policy_facts(c, now));
        if let Some(checker) = &self.audit_checker {
            let audit_report = checker();
            *self
                .last_audit_config
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(audit_report);
        }
        let next = self.with_rows(detail(report, facts.as_ref()));
        #[cfg(windows)]
        let next = HealthDetail {
            native_policies: self.native.as_ref().and_then(|p| p.current()),
            ..next
        };
        let next = HealthDetail { selftest, ..next };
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
            let mut daily_selftest = tokio::time::interval(DAILY_SELFTEST_INTERVAL);
            daily_selftest.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Defer the first automatic self-test until after the initial interval,
            // or run on demand via `run_selftest()`.
            daily_selftest.tick().await;
            let mut update_ticks = tokio::time::interval(crate::update::DEFAULT_COMMIT_POLL);
            update_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_window = None;
            loop {
                let regular = tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    _ = update_ticks.tick(), if self.update_journal.is_some() && self.selftest_probe.is_some() => false,
                    _ = daily_selftest.tick(), if self.selftest_probe.is_some() => {
                        let this = Arc::clone(&self);
                        let _ = tokio::task::spawn_blocking(move || this.run_selftest()).await;
                        true
                    }
                    _ = ticks.tick() => {
                        #[cfg(windows)]
                        if let Some(probe) = &self.native {
                            let now = crate::policy_cache::clamp_now(self.clock.as_ref());
                            tokio::select! {
                                _ = ctx.stopped() => return Ok(()),
                                () = probe.refresh(now) => {}
                            }
                        }
                        true
                    }
                };
                if let Some(report) = ctx.report_source() {
                    let this = Arc::clone(&self);
                    last_window = tokio::task::spawn_blocking(move || {
                        this.sample(last_window, &report, regular)
                    })
                    .await
                    .unwrap_or_default();
                }
            }
        })
    }
}
