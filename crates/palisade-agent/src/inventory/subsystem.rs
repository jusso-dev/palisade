//! The `inventory` subsystem: runs the [`Engine`] over every volume the
//! [`VolumeProvider`] gives, on a blocking thread, until a stop.
//!
//! For each volume it finishes (or resumes) the initial scan, then polls
//! the change journal every [`POLL_INTERVAL`]. A volume without a journal
//! is rescanned every [`RESCAN_INTERVAL`]. Its health says `Baseline:
//! scanning` until every volume's first scan is complete, which the server
//! shows as `WaitingForBaseline` (E05).
//!
//! The resource budgets (#65): with a [`crate::perf`] governor attached
//! ([`InventorySubsystem::with_budgets`]), each tick's scan runs under a
//! [`BudgetThrottle`] (CPU duty cycle, I/O token bucket, and the governor's
//! pauses) on a background-mode thread, and the identifiers are metered.
//! Without one, the [`PacedThrottle`] waits between batches at low
//! priority. Every throttle stops at once when a stop is requested; the
//! checkpoint lets the scan resume.

#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_fileid::identity::ContentReadBudget;

use super::engine::{Engine, Identifier, PollOutcome, Throttle, VolumeSource};
use super::entry::Discovery;
use super::scope::{InventoryScope, ScanPriority};
use super::store::{InventoryStore, MemoryStore};
use crate::perf::exclusions::Exclusions;
use crate::perf::schedule::PauseReason;
use crate::perf::throttle::{Metered, SharedDecision, VolumeId, VolumeIoQueues};
use crate::platform::SystemClock;
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

/// How often the change journals are read.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How often a volume without a journal is rescanned.
pub const RESCAN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// A volume and the identifier that reads its files.
pub struct Volume {
    /// The volume.
    pub source: Box<dyn VolumeSource + Send>,
    /// Identifies its files.
    pub identifier: Box<dyn Identifier + Send>,
}

/// Lists the volumes in scope. Called on the blocking thread.
pub trait VolumeProvider: Send + Sync + 'static {
    /// The volumes to inventory now.
    fn volumes(&self, scope: &InventoryScope) -> Vec<Volume>;
}

/// No volumes: the provider on platforms without a file-system backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoVolumes;

impl VolumeProvider for NoVolumes {
    fn volumes(&self, _scope: &InventoryScope) -> Vec<Volume> {
        Vec::new()
    }
}

/// A throttle that stops when asked, and at low priority waits between
/// batches. The #65 budgets replace the pacing.
#[derive(Debug)]
pub struct PacedThrottle {
    stop: Arc<AtomicBool>,
    pause: Duration,
}

impl PacedThrottle {
    /// A throttle for `priority` that stops once `stop` is set.
    #[must_use]
    pub fn new(stop: Arc<AtomicBool>, priority: ScanPriority) -> Self {
        let pause = match priority {
            ScanPriority::Low => Duration::from_millis(20),
            ScanPriority::Normal => Duration::from_millis(2),
            ScanPriority::High => Duration::ZERO,
        };
        Self { stop, pause }
    }
}

impl ContentReadBudget for PacedThrottle {
    fn cancelled(&mut self) -> bool {
        self.interrupted()
    }

    fn grant(&mut self, requested: NonZeroUsize) -> Option<NonZeroUsize> {
        (!self.interrupted()).then_some(requested)
    }

    fn record(&mut self, _bytes: u64) {}
}

impl Throttle for PacedThrottle {
    fn read_budget(&mut self) -> Option<&mut dyn ContentReadBudget> {
        Some(self)
    }

    fn interrupted(&mut self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn admit(&mut self, _files: usize) -> bool {
        if self.stop.load(Ordering::Relaxed) {
            return false;
        }
        if !self.pause.is_zero() {
            std::thread::sleep(self.pause);
        }
        !self.stop.load(Ordering::Relaxed)
    }
}

/// The inventory subsystem.
pub struct InventorySubsystem {
    scope: InventoryScope,
    provider: Arc<dyn VolumeProvider>,
    store: Arc<Mutex<dyn InventoryStore>>,
    store_error: Option<String>,
    expect_volumes: bool,
    health: Arc<Mutex<Health>>,
    baseline_complete: Arc<AtomicBool>,
    budget: Option<Budget>,
}

/// The resource budget a scan follows (#65, #446).
#[derive(Debug, Clone)]
struct Budget {
    decision: Arc<SharedDecision>,
    io_queues: Arc<VolumeIoQueues>,
    exclusions: Option<Arc<Mutex<Exclusions>>>,
}

impl std::fmt::Debug for InventorySubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InventorySubsystem")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl InventorySubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "inventory";

    /// An inventory of the volumes `provider` gives, within `scope`.
    pub fn new(scope: InventoryScope, provider: Arc<dyn VolumeProvider>) -> Self {
        Self {
            scope,
            provider,
            store: Arc::new(Mutex::new(MemoryStore::default())),
            store_error: None,
            expect_volumes: false,
            health: Arc::new(Mutex::new(Health::Degraded("Baseline: not started".into()))),
            baseline_complete: Arc::new(AtomicBool::new(false)),
            budget: None,
        }
    }

    /// Runs the scans under the resource budgets (#65): the governor's
    /// `decision`, and at most `io_bytes_per_sec` read. `exclusions` are
    /// validated inventory exclusions ([`crate::perf::exclusions`]) added
    /// to the scope's excluded paths.
    #[must_use]
    pub fn with_budgets(
        mut self,
        decision: Arc<SharedDecision>,
        io_bytes_per_sec: u64,
        exclusions: Vec<String>,
    ) -> Self {
        self.scope.exclude_paths.extend(exclusions);
        self.budget = Some(Budget {
            decision,
            io_queues: Arc::new(VolumeIoQueues::with_fixed_rate(io_bytes_per_sec)),
            exclusions: None,
        });
        self
    }

    /// Runs the scans under live policy-backed resource budgets and
    /// exclusions from [`crate::perf::governor::ResourceGovernor`] (#446).
    #[must_use]
    pub fn with_live_budgets(
        mut self,
        decision: Arc<SharedDecision>,
        io_bytes_per_sec: Arc<AtomicU64>,
        exclusions: Arc<Mutex<Exclusions>>,
    ) -> Self {
        self.budget = Some(Budget {
            decision,
            io_queues: Arc::new(VolumeIoQueues::new(io_bytes_per_sec)),
            exclusions: Some(exclusions),
        });
        self
    }

    /// The subsystem for this platform: the Windows volumes on Windows,
    /// none elsewhere.
    #[must_use]
    pub fn for_platform() -> Self {
        #[cfg(windows)]
        {
            let mut this = Self::new(
                InventoryScope::default(),
                Arc::new(super::windows::FixedVolumes),
            );
            this.expect_volumes = true;
            let opened = crate::comms::data_dir(|name| std::env::var(name).ok()).and_then(|dir| {
                let dir = dir.join("inventory");
                std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                super::store::sqlite::SqliteStore::open(&dir.join("inventory.sqlite3"))
                    .map_err(|e| e.to_string())
            });
            match opened {
                Ok(store) => this.store = Arc::new(Mutex::new(store)),
                Err(reason) => {
                    set(&this.health, Health::Degraded(reason.clone()));
                    this.store_error = Some(reason);
                }
            }
            this
        }
        #[cfg(not(windows))]
        Self::new(InventoryScope::default(), Arc::new(NoVolumes))
    }

    /// The inventory as the file repository's file access (#64) and full
    /// device inventory upload source (#480).
    #[must_use]
    pub fn files(&self) -> super::files::InventoryFiles {
        super::files::InventoryFiles::from_store(
            Arc::clone(&self.store),
            Arc::clone(&self.baseline_complete),
        )
    }

    /// The number of entries, for diagnostics.
    pub fn len(&self) -> usize {
        self.store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
            .unwrap_or(0)
    }

    /// Whether the inventory is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A placeholder identifier, only while one is being wrapped.
struct Unidentified;

impl Identifier for Unidentified {
    fn identify(&mut self, _key: super::entry::EntryKey) -> super::engine::Identified {
        super::engine::Identified::Deferred
    }
}

/// Background thread mode (low CPU, I/O and memory priority) for the
/// current thread while it lives, on Windows (#65).
struct BackgroundThread(bool);

impl BackgroundThread {
    fn enter() -> Self {
        #[cfg(windows)]
        {
            match crate::ffi::set_background_thread(true) {
                Ok(()) => Self(true),
                Err(e) => {
                    tracing::debug!(error = %e, "background thread mode unavailable");
                    Self(false)
                }
            }
        }
        #[cfg(not(windows))]
        {
            Self(false)
        }
    }
}

impl Drop for BackgroundThread {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.0 {
            let _ = crate::ffi::set_background_thread(false);
        }
        #[cfg(not(windows))]
        let _ = self.0;
    }
}

/// Sets the flag when dropped.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn set(health: &Mutex<Health>, value: Health) {
    *health.lock().unwrap_or_else(PoisonError::into_inner) = value;
}

/// The state of the work across ticks.
struct Worker {
    scope: InventoryScope,
    volumes: Vec<Volume>,
    engines: Vec<Engine>,
    baseline_done: Vec<bool>,
    last_rescan: Vec<Option<MonotonicTime>>,
}

impl Worker {
    fn new(scope: &InventoryScope, volumes: Vec<Volume>) -> Self {
        let n = volumes.len();
        Self {
            scope: scope.clone(),
            engines: (0..n).map(|_| Engine::new(scope)).collect(),
            volumes,
            baseline_done: vec![false; n],
            last_rescan: vec![None; n],
        }
    }

    /// One pass over every volume: poll its journal, scan it if needed,
    /// purge old deletions. Each volume gets its own throttle from
    /// `throttle_for(serial)` so per-volume I/O token buckets remain isolated
    /// (#65). Returns the health to report.
    fn tick_with<'a>(
        &mut self,
        store: &mut dyn InventoryStore,
        clock: &dyn Clock,
        mut throttle_for: impl FnMut(u64) -> Box<dyn Throttle + 'a>,
    ) -> Health {
        let now = || (clock.now_utc(), clock.monotonic());
        let mut failure = None;
        let rescan_micros = u64::try_from(RESCAN_INTERVAL.as_micros()).unwrap_or(u64::MAX);
        for i in 0..self.volumes.len() {
            let (Some(v), Some(engine)) = (self.volumes.get_mut(i), self.engines.get_mut(i)) else {
                continue;
            };
            let serial = v.source.serial();
            let mut throttle = throttle_for(serial);
            let outcome = engine.poll(
                v.source.as_mut(),
                store,
                v.identifier.as_mut(),
                throttle.as_mut(),
                &now,
            );
            let done = self.baseline_done.get(i).copied().unwrap_or(false);
            let rescan_due = self
                .last_rescan
                .get(i)
                .copied()
                .flatten()
                .is_none_or(|t| clock.monotonic().0.saturating_sub(t.0) >= rescan_micros);
            let scan = match outcome {
                Ok(PollOutcome::NeedsScan) => Some(Discovery::InitialScan),
                Ok(PollOutcome::NoJournal) if !done => Some(Discovery::InitialScan),
                Ok(PollOutcome::NoJournal) if rescan_due => Some(Discovery::Rescan),
                Ok(PollOutcome::NoJournal) => None,
                Ok(PollOutcome::Reconciled(r)) => {
                    tracing::warn!(
                        volume = serial,
                        added = r.added,
                        deleted = r.deleted,
                        "inventory reconciled after the change journal cursor was lost"
                    );
                    mark(
                        &mut self.baseline_done,
                        &mut self.last_rescan,
                        i,
                        r.complete,
                        clock,
                    );
                    None
                }
                Ok(_) => {
                    mark(
                        &mut self.baseline_done,
                        &mut self.last_rescan,
                        i,
                        true,
                        clock,
                    );
                    None
                }
                Err(e) => {
                    tracing::warn!(volume = serial, error = %e, "inventory poll failed");
                    failure = Some(e.to_string());
                    None
                }
            };
            if let Some(discovery) = scan {
                match engine.scan(
                    v.source.as_mut(),
                    store,
                    v.identifier.as_mut(),
                    throttle.as_mut(),
                    &now,
                    discovery,
                ) {
                    Ok(r) => {
                        tracing::info!(
                            volume = serial,
                            listed = r.listed,
                            added = r.added,
                            complete = r.complete,
                            "inventory scan"
                        );
                        if r.complete {
                            mark(
                                &mut self.baseline_done,
                                &mut self.last_rescan,
                                i,
                                true,
                                clock,
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(volume = serial, error = %e, "inventory scan failed");
                        failure = Some(e.to_string());
                    }
                }
            }
        }
        let retention = i64::from(self.scope.deleted_retention_days).saturating_mul(86_400_000_000);
        if let Err(e) = store.purge_deleted(UtcTime(clock.now_utc().0.saturating_sub(retention))) {
            tracing::warn!(error = %e, "inventory purge failed");
            return Health::Degraded(e.to_string());
        }
        if let Some(reason) = failure {
            Health::Degraded(reason)
        } else if self.baseline_done.iter().all(|d| *d) {
            Health::Healthy
        } else {
            let done = self.baseline_done.iter().filter(|d| **d).count();
            Health::Degraded(format!(
                "Baseline: scanning ({done} of {} volumes done)",
                self.baseline_done.len()
            ))
        }
    }

    #[cfg(test)]
    fn tick(
        &mut self,
        store: &mut dyn InventoryStore,
        clock: &dyn Clock,
        throttle: &mut dyn Throttle,
    ) -> Health {
        struct Borrowed<'a>(&'a mut dyn Throttle);
        impl Throttle for Borrowed<'_> {
            fn read_budget(&mut self) -> Option<&mut dyn ContentReadBudget> {
                self.0.read_budget()
            }
            fn admit(&mut self, files: usize) -> bool {
                self.0.admit(files)
            }
            fn interrupted(&mut self) -> bool {
                self.0.interrupted()
            }
            fn admit_file(&mut self) -> bool {
                self.0.admit_file()
            }
        }
        let mut slot = Some(throttle);
        // Existing single-throttle tests share one throttle across volumes.
        let now = || (clock.now_utc(), clock.monotonic());
        let mut failure = None;
        let rescan_micros = u64::try_from(RESCAN_INTERVAL.as_micros()).unwrap_or(u64::MAX);
        let Some(throttle) = slot.take() else {
            return Health::Healthy;
        };
        let mut borrowed = Borrowed(throttle);
        for i in 0..self.volumes.len() {
            let (Some(v), Some(engine)) = (self.volumes.get_mut(i), self.engines.get_mut(i)) else {
                continue;
            };
            let outcome = engine.poll(
                v.source.as_mut(),
                store,
                v.identifier.as_mut(),
                &mut borrowed,
                &now,
            );
            let done = self.baseline_done.get(i).copied().unwrap_or(false);
            let rescan_due = self
                .last_rescan
                .get(i)
                .copied()
                .flatten()
                .is_none_or(|t| clock.monotonic().0.saturating_sub(t.0) >= rescan_micros);
            let scan = match outcome {
                Ok(PollOutcome::NeedsScan) => Some(Discovery::InitialScan),
                Ok(PollOutcome::NoJournal) if !done => Some(Discovery::InitialScan),
                Ok(PollOutcome::NoJournal) if rescan_due => Some(Discovery::Rescan),
                Ok(PollOutcome::NoJournal) => None,
                Ok(PollOutcome::Reconciled(r)) => {
                    mark(
                        &mut self.baseline_done,
                        &mut self.last_rescan,
                        i,
                        r.complete,
                        clock,
                    );
                    None
                }
                Ok(_) => {
                    mark(
                        &mut self.baseline_done,
                        &mut self.last_rescan,
                        i,
                        true,
                        clock,
                    );
                    None
                }
                Err(e) => {
                    failure = Some(e.to_string());
                    None
                }
            };
            if let Some(discovery) = scan {
                match engine.scan(
                    v.source.as_mut(),
                    store,
                    v.identifier.as_mut(),
                    &mut borrowed,
                    &now,
                    discovery,
                ) {
                    Ok(r) if r.complete => {
                        mark(
                            &mut self.baseline_done,
                            &mut self.last_rescan,
                            i,
                            true,
                            clock,
                        );
                    }
                    Ok(_) => {}
                    Err(e) => failure = Some(e.to_string()),
                }
            }
        }
        let retention = i64::from(self.scope.deleted_retention_days).saturating_mul(86_400_000_000);
        if let Err(e) = store.purge_deleted(UtcTime(clock.now_utc().0.saturating_sub(retention))) {
            return Health::Degraded(e.to_string());
        }
        if let Some(reason) = failure {
            Health::Degraded(reason)
        } else if self.baseline_done.iter().all(|d| *d) {
            Health::Healthy
        } else {
            let done = self.baseline_done.iter().filter(|d| **d).count();
            Health::Degraded(format!(
                "Baseline: scanning ({done} of {} volumes done)",
                self.baseline_done.len()
            ))
        }
    }
}

/// Records that volume `i`'s scan completed (or not), and when.
fn mark(
    baseline_done: &mut [bool],
    last_rescan: &mut [Option<MonotonicTime>],
    i: usize,
    complete: bool,
    clock: &dyn Clock,
) {
    if let Some(d) = baseline_done.get_mut(i) {
        *d |= complete;
    }
    if complete && let Some(t) = last_rescan.get_mut(i) {
        *t = Some(clock.monotonic());
    }
}

/// One tick of the work, on a blocking thread: the worker is created on
/// the first, so listing the volumes stays off the async workers too.
fn tick_once(this: &InventorySubsystem, worker: &Mutex<Option<Worker>>, stop: &Arc<AtomicBool>) {
    let mut slot = worker.lock().unwrap_or_else(PoisonError::into_inner);
    let w = slot.get_or_insert_with(|| {
        let mut volumes = this.provider.volumes(&this.scope);
        if let Some(b) = &this.budget {
            for v in &mut volumes {
                let meter = b.io_queues.meter_for(VolumeId::serial(v.source.serial()));
                let inner = std::mem::replace(&mut v.identifier, Box::new(Unidentified));
                v.identifier = Box::new(Metered::new(inner, meter));
            }
        }
        Worker::new(&this.scope, volumes)
    });
    if w.volumes.is_empty() && this.expect_volumes {
        *slot = None;
        this.baseline_complete.store(false, Ordering::Release);
        set(
            &this.health,
            Health::Degraded("no accessible inventory volumes".into()),
        );
        return;
    }
    let h = {
        let mut s = this.store.lock().unwrap_or_else(PoisonError::into_inner);
        match &this.budget {
            Some(b) => {
                if let Some(ex) = &b.exclusions {
                    let now = SystemClock.now_utc().0.div_euclid(1_000_000);
                    let mut paths = this.scope.exclude_paths.clone();
                    let extra = ex
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .inventory_paths(now);
                    paths.extend(extra);
                    for engine in &mut w.engines {
                        engine.set_exclude_paths(paths.clone());
                    }
                }
                let _background = BackgroundThread::enter();
                let paused: Arc<Mutex<Option<PauseReason>>> = Arc::new(Mutex::new(None));
                struct ObservedBudget<'a> {
                    inner: crate::perf::throttle::BudgetThrottle<'a>,
                    paused: Arc<Mutex<Option<PauseReason>>>,
                }
                impl ObservedBudget<'_> {
                    fn record_pause(&self) {
                        if let Some(reason) = self.inner.paused() {
                            *self.paused.lock().unwrap_or_else(PoisonError::into_inner) =
                                Some(reason);
                        }
                    }
                }
                impl Throttle for ObservedBudget<'_> {
                    fn read_budget(&mut self) -> Option<&mut dyn ContentReadBudget> {
                        self.inner.read_budget()
                    }
                    fn admit(&mut self, files: usize) -> bool {
                        let ok = self.inner.admit(files);
                        if !ok {
                            self.record_pause();
                        }
                        ok
                    }
                    fn interrupted(&mut self) -> bool {
                        let hit = self.inner.interrupted();
                        if hit {
                            self.record_pause();
                        }
                        hit
                    }
                    fn admit_file(&mut self) -> bool {
                        let ok = self.inner.admit_file();
                        if !ok {
                            self.record_pause();
                        }
                        ok
                    }
                }
                let h = w.tick_with(&mut *s, &SystemClock, |serial| {
                    let inner = b.io_queues.throttle_for(
                        VolumeId::serial(serial),
                        Arc::clone(stop),
                        Arc::clone(&b.decision),
                        &SystemClock,
                    );
                    Box::new(ObservedBudget {
                        inner,
                        paused: Arc::clone(&paused),
                    })
                });
                let paused_reason = *paused.lock().unwrap_or_else(PoisonError::into_inner);
                match (paused_reason, h) {
                    (Some(reason), Health::Degraded(m)) => {
                        Health::Degraded(format!("{m}; paused: {}", reason.as_str()))
                    }
                    (_, h) => h,
                }
            }
            None => {
                let priority = this.scope.scan_priority;
                w.tick_with(&mut *s, &SystemClock, |_| {
                    Box::new(PacedThrottle::new(Arc::clone(stop), priority))
                })
            }
        }
    };
    this.baseline_complete
        .store(matches!(h, Health::Healthy), Ordering::Release);
    set(&this.health, h);
}

impl Subsystem for InventorySubsystem {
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
            if let Some(error) = &self.store_error {
                return Err(SubsystemError::new(error.clone()));
            }
            let stop = Arc::new(AtomicBool::new(false));
            // Set on every way out of this future, including an abort at
            // the stop deadline, so a tick in progress stops at its next
            // batch; what it has not done resumes from the checkpoint.
            let _guard = StopOnDrop(Arc::clone(&stop));
            let worker = Arc::new(Mutex::new(None));
            ctx.set_ready();
            // Each tick is a short blocking task, never one that lives for
            // the whole run, so the runtime can shut down without waiting
            // on it.
            loop {
                let tick = {
                    let this = Arc::clone(&self);
                    let worker = Arc::clone(&worker);
                    let stop = Arc::clone(&stop);
                    tokio::task::spawn_blocking(move || tick_once(&this, &worker, &stop))
                };
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    done = tick => if let Err(e) = done {
                        return Err(SubsystemError::new(format!("inventory tick: {e}")));
                    },
                }
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    () = tokio::time::sleep(POLL_INTERVAL) => {}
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

    #[test]
    fn the_throttle_stops_when_asked() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut t = PacedThrottle::new(Arc::clone(&stop), ScanPriority::High);
        assert!(t.admit(10));
        let mut low = PacedThrottle::new(Arc::clone(&stop), ScanPriority::Low);
        assert!(low.admit(10));
        assert!(PacedThrottle::new(Arc::clone(&stop), ScanPriority::Normal).admit(1));
        stop.store(true, Ordering::Relaxed);
        assert!(!t.admit(10));
        assert!(!low.admit(10));
    }

    #[test]
    fn ticks_report_the_baseline_and_finish_it() {
        use crate::inventory::engine::Unthrottled;
        use palisade_core::test_util::MockClock;

        let scope = InventoryScope::default();
        let clock = MockClock::new(UtcTime(1_000_000_000), MonotonicTime(0));
        let mut store = MemoryStore::default();
        // No volumes: the baseline is trivially complete.
        let mut w = Worker::new(&scope, Vec::new());
        assert_eq!(
            w.tick(&mut store, &clock, &mut Unthrottled),
            Health::Healthy
        );
        // One volume: scanning until its first poll after the scan.
        let mut w = Worker::new(&scope, vec![test_volume()]);
        let h = w.tick(&mut store, &clock, &mut Unthrottled);
        assert_eq!(h, Health::Healthy, "the scan completed in the tick");
        assert_eq!(store.len().unwrap(), 1);
        // A throttle that refuses leaves the scan for the next tick.
        let mut store = MemoryStore::default();
        let mut w = Worker::new(&scope, vec![test_volume()]);
        let mut stop = PacedThrottle::new(Arc::new(AtomicBool::new(true)), ScanPriority::High);
        assert!(matches!(
            w.tick(&mut store, &clock, &mut stop),
            Health::Degraded(m) if m.contains("0 of 1")
        ));
        assert!(store.checkpoint(1).unwrap().is_some());
    }

    /// A volume with one file and no journal, identified as a PE.
    fn test_volume() -> Volume {
        use crate::inventory::engine::{Identified, Listed, SourceError};
        use crate::inventory::entry::{EntryKey, IdentitySummary};
        use crate::inventory::store::JournalCursor;
        use crate::inventory::track::Change;
        use palisade_fileid::fsctx::ntfs::JournalData;

        struct One;
        impl VolumeSource for One {
            fn serial(&self) -> u64 {
                1
            }
            fn journal(&mut self) -> Result<Option<JournalData>, SourceError> {
                Ok(None)
            }
            fn list(
                &mut self,
                start: u64,
                _: i64,
            ) -> Result<Option<(u64, Vec<Listed>)>, SourceError> {
                Ok((start == 0).then(|| {
                    (
                        1,
                        vec![Listed {
                            file_id: [1; 16],
                            path: Some(r"C:.exe".into()),
                            directory: false,
                        }],
                    )
                }))
            }
            fn changes(&mut self, _: JournalCursor) -> Result<(i64, Vec<Change>), SourceError> {
                Err(SourceError::Other("no journal".into()))
            }
            fn resolve(&mut self, _: [u8; 16]) -> Option<String> {
                None
            }
        }
        struct Pe;
        impl Identifier for Pe {
            fn identify(&mut self, _: EntryKey) -> Identified {
                Identified::Known {
                    summary: Box::new(IdentitySummary {
                        executable_content: Some(true),
                        ..IdentitySummary::default()
                    }),
                    user_writable: Some(false),
                }
            }
        }
        Volume {
            source: Box::new(One),
            identifier: Box::new(Pe),
        }
    }

    #[test]
    fn the_subsystem_describes_itself() {
        let sub = InventorySubsystem::new(InventoryScope::default(), Arc::new(NoVolumes));
        assert!(matches!(sub.health(), Health::Degraded(_)));
        assert!(sub.is_empty());
        assert_eq!(sub.name(), "inventory");
        assert_eq!(sub.criticality(), Criticality::NonCritical);
        assert_eq!(sub.dependencies(), ["config"]);
        assert!(NoVolumes.volumes(&InventoryScope::default()).is_empty());
        assert!(format!("{sub:?}").contains("InventorySubsystem"));
    }

    /// Gives the one test volume.
    struct OneVolume;
    impl VolumeProvider for OneVolume {
        fn volumes(&self, _scope: &InventoryScope) -> Vec<Volume> {
            vec![test_volume()]
        }
    }

    #[test]
    fn a_budgeted_tick_meters_the_scan_and_reports_a_pause() {
        use crate::perf::schedule::{Decision, PauseReason};

        let decision = Arc::new(SharedDecision::new(10_000));
        let sub = InventorySubsystem::new(InventoryScope::default(), Arc::new(OneVolume))
            .with_budgets(
                Arc::clone(&decision),
                u64::MAX,
                vec![r"D:\Builds\obj".into()],
            );
        assert!(
            sub.scope
                .exclude_paths
                .iter()
                .any(|p| p == r"D:\Builds\obj")
        );
        let stop = Arc::new(AtomicBool::new(false));
        // Paused: the scan does not start, and health says why.
        decision.set(Decision::Pause(PauseReason::UserActive));
        let worker = Mutex::new(None);
        tick_once(&sub, &worker, &stop);
        assert!(
            matches!(sub.health(), Health::Degraded(m) if m.ends_with("paused: UserActive")),
            "{:?}",
            sub.health()
        );
        assert!(sub.is_empty());
        // Running: the scan completes through the metered identifier.
        decision.set(Decision::Run {
            cpu_bp: 10_000,
            shrink_caches: false,
        });
        tick_once(&sub, &worker, &stop);
        assert_eq!(sub.health(), Health::Healthy);
        assert_eq!(sub.len(), 1);
        assert_eq!(
            Unidentified.identify(crate::inventory::entry::EntryKey {
                volume_serial: 0,
                file_id: [0; 16]
            }),
            crate::inventory::engine::Identified::Deferred
        );
        // Background mode is entered and left without error.
        drop(BackgroundThread::enter());
    }

    #[test]
    fn the_worker_is_told_to_stop_however_the_run_ends() {
        let stop = Arc::new(AtomicBool::new(false));
        drop(StopOnDrop(Arc::clone(&stop)));
        assert!(stop.load(Ordering::Relaxed));
    }
}
