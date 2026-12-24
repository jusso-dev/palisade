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
//! `BudgetThrottle` (CPU duty cycle, I/O token bucket, and the governor's
//! pauses) on a background-mode thread, and the identifiers are metered.
//! Without one, the [`PacedThrottle`] waits between batches at low
//! priority. Every throttle stops at once when a stop is requested; the
//! checkpoint lets the scan resume.

#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::platform::{Clock, MonotonicTime, SoftwareInventoryReader, UtcTime};
use palisade_fileid::identity::ContentReadBudget;

use super::consistency::{
    ConsistencyOptions, ConsistencySchedule, age_entries, run_consistency_check,
};
use super::engine::{
    CatalogChangeSink, Engine, Identifier, PollOutcome, Throttle, VolumeSource,
    record_execution_by_path, record_policy_eval_by_path, record_writer_by_path,
};
use super::entry::{Discovery, PolicyEvalSummary, WriterProcess};
use super::scope::{InventoryScope, ScanPriority, VolumeScope};
use super::software::SoftwareInventory;
use super::store::{InventoryStore, MemoryStore, SharedStore};
use super::watch::DirectoryWatcher;
use crate::control::{HostEvent, VolumeChange, drive_letters_from_mask};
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
    /// Optional incremental directory watcher for volumes without a USN
    /// journal (FAT, exFAT, UNC network shares, #60).
    pub watcher: Option<Box<dyn DirectoryWatcher>>,
    /// Logical drive letter (e.g. `'E'`), used to match arrival/removal events.
    pub drive_letter: Option<char>,
    /// Discovery label applied on this volume's initial scan (`InitialScan` or
    /// `Removable`).
    pub initial_discovery: Discovery,
}

/// Lists the volumes in scope. Called on the blocking thread.
pub trait VolumeProvider: Send + Sync + 'static {
    /// The volumes to inventory now.
    fn volumes(&self, scope: &InventoryScope) -> Vec<Volume>;

    /// Opens one volume by its root path (e.g. `E:\`) when a removable volume
    /// arrives via `DEVICEEVENT` (#56, #60). Returns `None` if unavailable or
    /// not in scope.
    fn volume_for_root(&self, _root: &str, _scope: &InventoryScope) -> Option<Volume> {
        None
    }

    /// Lists the volumes in scope, passing the active [`crate::policy_cache::PolicyCache`]
    /// so volume identifiers use policy-delivered trust anchors and admin SIDs (#60, #61).
    fn volumes_with_policy(
        &self,
        scope: &InventoryScope,
        _policy_cache: Option<Arc<crate::policy_cache::PolicyCache>>,
    ) -> Vec<Volume> {
        self.volumes(scope)
    }

    /// Opens one volume by its root path with the active [`crate::policy_cache::PolicyCache`]
    /// (#56, #60, #61).
    fn volume_for_root_with_policy(
        &self,
        root: &str,
        scope: &InventoryScope,
        _policy_cache: Option<Arc<crate::policy_cache::PolicyCache>>,
    ) -> Option<Volume> {
        self.volume_for_root(root, scope)
    }
}

/// No volumes: the provider on platforms without a file-system backend.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoVolumes;

impl VolumeProvider for NoVolumes {
    fn volumes(&self, _scope: &InventoryScope) -> Vec<Volume> {
        Vec::new()
    }
}

fn page_wait(priority: ScanPriority) -> Duration {
    match priority {
        ScanPriority::Low => Duration::from_millis(20),
        ScanPriority::Normal => Duration::from_millis(2),
        ScanPriority::High => Duration::ZERO,
    }
}

/// A throttle that stops when asked and paces batches without a governor.
#[derive(Debug)]
pub struct PacedThrottle {
    stop: Arc<AtomicBool>,
    pause: Duration,
}

impl PacedThrottle {
    /// A throttle for `priority` that stops once `stop` is set.
    #[must_use]
    pub fn new(stop: Arc<AtomicBool>, priority: ScanPriority) -> Self {
        Self {
            stop,
            pause: page_wait(priority),
        }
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
    software_reader: Option<Arc<dyn SoftwareInventoryReader>>,
    catalog_sink: Mutex<Option<Arc<dyn CatalogChangeSink>>>,
    pending_consistency: Arc<Mutex<Option<ConsistencyOptions>>>,
    pending_volume_events: Arc<Mutex<Vec<VolumeChange>>>,
    policy_cache: Option<Arc<crate::policy_cache::PolicyCache>>,
    clone_mode: crate::config::CloneInventoryMode,
    pending_clone_reset: Mutex<Option<std::path::PathBuf>>,
    clone_reset_pending: Arc<AtomicBool>,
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
            software_reader: None,
            catalog_sink: Mutex::new(None),
            pending_consistency: Arc::new(Mutex::new(None)),
            pending_volume_events: Arc::new(Mutex::new(Vec::new())),
            policy_cache: None,
            clone_mode: crate::config::CloneInventoryMode::InheritTemplate,
            pending_clone_reset: Mutex::new(None),
            clone_reset_pending: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Snapshot the currently active policy at a listing-page boundary. A single
    /// worker tick can contain the entire baseline, including first check-in.
    fn scan_priority(&self) -> (ScanPriority, Option<u64>) {
        match &self.policy_cache {
            Some(cache) => {
                let active = cache.current();
                let snapshot = active.policy();
                let settings = &snapshot.policy().document().policy.settings;
                (
                    settings
                        .inventory
                        .as_ref()
                        .map_or(ScanPriority::Low, |inv| inv.scan_priority),
                    Some(active.policy_version()),
                )
            }
            None => (self.scope.scan_priority, None),
        }
    }

    /// Attaches an installed-software inventory reader (#60).
    #[must_use]
    pub fn with_software_reader(mut self, reader: Arc<dyn SoftwareInventoryReader>) -> Self {
        self.software_reader = Some(reader);
        self
    }

    /// Forwards catalog-directory changes to `sink` (#51, #60).
    #[must_use]
    pub fn with_catalog_sink(self, sink: Arc<dyn CatalogChangeSink>) -> Self {
        self.attach_catalog_sink(sink);
        self
    }

    /// Attaches or replaces the catalog-directory change sink after construction (#51, #60).
    pub fn attach_catalog_sink(&self, sink: Arc<dyn CatalogChangeSink>) {
        *self
            .catalog_sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sink);
    }

    /// Schedules an on-demand consistency check with `options` on the next tick (#60).
    pub fn request_consistency_check(&self, options: ConsistencyOptions) {
        *self
            .pending_consistency
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(options);
    }

    /// Enqueues a volume arrival or removal notification (#56, #60).
    pub fn notify_volume_change(&self, change: VolumeChange) {
        self.pending_volume_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(change);
    }

    /// Joins an execution event (#59) by path onto matching inventory entries.
    pub fn record_execution(&self, path: &str, at: UtcTime) -> usize {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        record_execution_by_path(&mut *store, path, at).unwrap_or(0)
    }

    /// Joins a Kernel-File ETW writer process (#59, #60) by path onto matching
    /// inventory entries.
    pub fn record_writer(&self, path: &str, writer: &WriterProcess) -> usize {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        record_writer_by_path(&mut *store, path, writer).unwrap_or(0)
    }

    /// Joins a policy evaluation summary (#60) by path onto matching inventory
    /// entries.
    pub fn record_policy_eval(&self, path: &str, eval: &PolicyEvalSummary) -> usize {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        record_policy_eval_by_path(&mut *store, path, eval).unwrap_or(0)
    }

    /// Configures whether Hyper-V Cluster Shared Volumes (`OtherFixed`) are
    /// included in inventory scans (#68).
    #[must_use]
    pub const fn with_scan_cluster_shared_volumes(mut self, enabled: bool) -> Self {
        self.scope.scan_cluster_shared_volumes = enabled;
        self
    }

    /// Configures how a cloned golden-image host treats its inherited
    /// inventory database on boot (#68).
    #[must_use]
    pub const fn with_clone_mode(mut self, mode: crate::config::CloneInventoryMode) -> Self {
        self.clone_mode = mode;
        self
    }

    /// Discards all inherited inventory entries, journal cursors, and scan
    /// checkpoints across every volume (including volumes with saved positions
    /// but zero entries) so the next worker pass performs a fresh baseline scan
    /// (#68).
    ///
    /// # Errors
    ///
    /// Returns any [`super::store::StoreError`] from resetting the store.
    pub fn discard_inherited_inventory(&self) -> Result<usize, super::store::StoreError> {
        if let Some(reason) = &self.store_error {
            return Err(super::store::StoreError(format!(
                "persistent inventory store unavailable: {reason}"
            )));
        }
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let removed = store.reset()?;
        self.baseline_complete.store(false, Ordering::Release);
        Ok(removed)
    }

    /// Shared flag set while a `full_rescan` clone reset failed at startup and
    /// is still pending retry before scanning resumes (#68).
    #[must_use]
    pub fn clone_reset_pending(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.clone_reset_pending)
    }

    /// Applies [`Self::with_clone_mode`] during clone boot startup (#68).
    ///
    /// Under [`crate::config::CloneInventoryMode::FullRescan`], resets the
    /// inherited template inventory store (entries, cursors, and checkpoints)
    /// and clears `pending_marker` only if the reset succeeds. If the reset
    /// fails, the subsystem records the pending reset so the inventory worker
    /// retries it before scanning any volume and preserves `pending_marker`.
    pub fn apply_clone_mode(&self, pending_marker: Option<&std::path::Path>) -> usize {
        if self.clone_mode != crate::config::CloneInventoryMode::FullRescan {
            return 0;
        }
        let Some(marker) = pending_marker else {
            return 0;
        };
        let discarded = match self.discard_inherited_inventory() {
            Ok(discarded) => discarded,
            Err(err) => {
                *self
                    .pending_clone_reset
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(marker.to_path_buf());
                self.clone_reset_pending.store(true, Ordering::Release);
                set(
                    &self.health,
                    Health::Degraded(format!("clone full_rescan reset failed: {err}")),
                );
                tracing::warn!(
                    %err,
                    "clone_mode=full_rescan failed to reset inherited inventory; blocking scans until retry succeeds"
                );
                return 0;
            }
        };
        *self
            .pending_clone_reset
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.clone_reset_pending.store(false, Ordering::Release);
        if let Err(err) = std::fs::remove_file(marker)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(%err, "cannot clear clone inventory marker after full_rescan discard");
        }
        tracing::info!(
            discarded,
            "clone_mode=full_rescan discarded inherited inventory for fresh baseline scan"
        );
        discarded
    }

    /// Reads policy-delivered inventory settings (such as
    /// `settings.inventory.scan_cluster_shared_volumes`) from `cache` (#68).
    #[must_use]
    pub fn with_policy_cache(mut self, cache: Arc<crate::policy_cache::PolicyCache>) -> Self {
        self.policy_cache = Some(cache);
        self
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
            )
            .with_software_reader(Arc::new(super::software::WindowsSoftwareInventoryReader));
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
        .with_policy_cache(self.policy_cache.clone())
    }

    /// Shared flag set once every volume's initial baseline inventory scan
    /// (#60) has completed, for `wait_for_baseline` (#69).
    #[must_use]
    pub fn baseline_complete(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.baseline_complete)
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
    consistency: ConsistencySchedule,
    software: SoftwareInventory,
    software_reader: Option<Arc<dyn SoftwareInventoryReader>>,
    catalog_sink: Option<Arc<dyn CatalogChangeSink>>,
}

impl Worker {
    #[cfg(test)]
    fn new(scope: &InventoryScope, volumes: Vec<Volume>) -> Self {
        Self::with_hooks(scope, volumes, None, None)
    }

    fn with_hooks(
        scope: &InventoryScope,
        volumes: Vec<Volume>,
        software_reader: Option<Arc<dyn SoftwareInventoryReader>>,
        catalog_sink: Option<Arc<dyn CatalogChangeSink>>,
    ) -> Self {
        let n = volumes.len();
        let engines = (0..n)
            .map(|_| {
                let mut e = Engine::new(scope);
                e.set_catalog_sink(catalog_sink.clone());
                e
            })
            .collect();
        Self {
            scope: scope.clone(),
            engines,
            volumes,
            baseline_done: vec![false; n],
            last_rescan: vec![None; n],
            consistency: ConsistencySchedule::from_days(scope.consistency_check_interval_days),
            software: SoftwareInventory::new(),
            software_reader,
            catalog_sink,
        }
    }

    fn add_volume(&mut self, volume: Volume) {
        let serial = volume.source.serial();
        if self.volumes.iter().any(|v| v.source.serial() == serial) {
            return;
        }
        let mut engine = Engine::new(&self.scope);
        engine.set_catalog_sink(self.catalog_sink.clone());
        self.volumes.push(volume);
        self.engines.push(engine);
        self.baseline_done.push(false);
        self.last_rescan.push(None);
    }

    fn remove_drive(&mut self, letter: char) {
        let upper = letter.to_ascii_uppercase();
        let mut idx = 0;
        while idx < self.volumes.len() {
            let matches = self.volumes[idx]
                .drive_letter
                .is_some_and(|c| c.to_ascii_uppercase() == upper);
            if matches {
                self.volumes.remove(idx);
                self.engines.remove(idx);
                self.baseline_done.remove(idx);
                self.last_rescan.remove(idx);
            } else {
                idx += 1;
            }
        }
    }

    fn apply_volume_change(
        &mut self,
        change: VolumeChange,
        provider: &dyn VolumeProvider,
        policy_cache: Option<Arc<crate::policy_cache::PolicyCache>>,
    ) {
        match change {
            VolumeChange::Arrival {
                unit_mask: drive_mask,
                ..
            } => {
                let allow_removable = self.scope.removable_scan_on_arrival
                    || self.scope.volumes == VolumeScope::AllFixedAndRemovable;
                if !allow_removable {
                    return;
                }
                for letter in drive_letters_from_mask(drive_mask) {
                    let root = format!(r"{letter}:\");
                    if let Some(mut volume) = provider.volume_for_root_with_policy(
                        &root,
                        &self.scope,
                        policy_cache.clone(),
                    ) {
                        volume.drive_letter = Some(letter);
                        volume.initial_discovery = Discovery::Removable;
                        self.add_volume(volume);
                    }
                }
            }
            VolumeChange::Removal {
                unit_mask: drive_mask,
                ..
            } => {
                for letter in drive_letters_from_mask(drive_mask) {
                    self.remove_drive(letter);
                }
            }
        }
    }

    /// One pass over every volume: poll its journal or directory watcher,
    /// scan it if needed, run scheduled or on-demand consistency checks,
    /// refresh software inventory, age inactive entries, and purge old
    /// deletions. Each volume gets its own throttle from `throttle_for(serial)`
    /// so per-volume I/O token buckets remain isolated (#65). Returns the
    /// health to report.
    fn tick_with<'a>(
        &mut self,
        store: &mut dyn InventoryStore,
        clock: &dyn Clock,
        throttle_for: impl FnMut(u64) -> Box<dyn Throttle + 'a>,
    ) -> Health {
        self.tick_inner(
            store,
            clock,
            ThrottleSource::PerVolume(throttle_for, std::marker::PhantomData),
        )
    }

    #[cfg(test)]
    fn tick(
        &mut self,
        store: &mut dyn InventoryStore,
        clock: &dyn Clock,
        throttle: &mut dyn Throttle,
    ) -> Health {
        self.tick_inner(
            store,
            clock,
            ThrottleSource::<'_, fn(u64) -> Box<dyn Throttle>>::Shared(throttle),
        )
    }

    fn tick_inner<'a, F>(
        &mut self,
        store: &mut dyn InventoryStore,
        clock: &dyn Clock,
        mut throttles: ThrottleSource<'a, F>,
    ) -> Health
    where
        F: FnMut(u64) -> Box<dyn Throttle + 'a>,
    {
        let now = || (clock.now_utc(), clock.monotonic());
        let mut failure = None;
        let rescan_micros = u64::try_from(RESCAN_INTERVAL.as_micros()).unwrap_or(u64::MAX);
        for i in 0..self.volumes.len() {
            let (Some(v), Some(engine)) = (self.volumes.get_mut(i), self.engines.get_mut(i)) else {
                continue;
            };
            let serial = v.source.serial();
            throttles.for_volume(serial, |throttle| {
                let outcome = engine.poll(
                    v.source.as_mut(),
                    store,
                    v.identifier.as_mut(),
                    throttle,
                    &now,
                );
                let done = self.baseline_done.get(i).copied().unwrap_or(false);
                let rescan_due = self
                    .last_rescan
                    .get(i)
                    .copied()
                    .flatten()
                    .is_none_or(|t| clock.monotonic().0.saturating_sub(t.0) >= rescan_micros);
                let initial_discovery = v.initial_discovery;
                let scan = match outcome {
                    Ok(PollOutcome::NeedsScan) => Some(initial_discovery),
                    Ok(PollOutcome::NoJournal) if !done => Some(initial_discovery),
                    Ok(PollOutcome::NoJournal) => {
                        // Poll the non-USN DirectoryWatcher on every tick; fall back
                        // to a periodic rescan if rescan_due or on watcher overflow.
                        let mut trigger_rescan = rescan_due;
                        if let Some(watcher) = v.watcher.as_mut() {
                            match engine.poll_watcher(
                                watcher.as_mut(),
                                v.source.as_mut(),
                                store,
                                v.identifier.as_mut(),
                                throttle,
                                &now,
                            ) {
                                Ok(PollOutcome::Reconciled(r)) => {
                                    mark(
                                        &mut self.baseline_done,
                                        &mut self.last_rescan,
                                        i,
                                        r.complete,
                                        clock,
                                    );
                                    trigger_rescan = false;
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    tracing::warn!(
                                        volume = serial,
                                        error = %e,
                                        "directory watcher poll failed"
                                    );
                                    failure = Some(e.to_string());
                                }
                            }
                        }
                        trigger_rescan.then_some(Discovery::Rescan)
                    }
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
                        throttle,
                        &now,
                        discovery,
                    ) {
                        Ok(r) => {
                            tracing::info!(
                                volume = serial,
                                listed = r.listed,
                                added = r.added,
                                suppressed_os_vendor = r.suppressed_os_vendor,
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
            });
            if engine.take_installer_event() {
                self.software.notify_installer_event();
            }
        }

        // Scheduled weekly or on-demand consistency check once baseline is done.
        let all_done = self.baseline_done.iter().all(|d| *d);
        if all_done && let Some(opts) = self.consistency.take_due(clock.monotonic()) {
            for i in 0..self.volumes.len() {
                let (Some(v), Some(engine)) = (self.volumes.get_mut(i), self.engines.get_mut(i))
                else {
                    continue;
                };
                throttles.for_volume(v.source.serial(), |throttle| {
                    match run_consistency_check(
                        engine,
                        v.source.as_mut(),
                        store,
                        v.identifier.as_mut(),
                        throttle,
                        &now,
                        &opts,
                    ) {
                        Ok(report) => {
                            tracing::info!(
                                volume = v.source.serial(),
                                level = ?report.level,
                                checked = report.checked,
                                hash_mismatches = report.hash_mismatches,
                                cert_changes = report.cert_changes,
                                missing = report.missing_marked_deleted,
                                new_files = report.new_files,
                                "inventory consistency check"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "inventory consistency check failed");
                            failure = Some(e.to_string());
                        }
                    }
                });
            }
        }

        // Daily / installer-triggered software inventory refresh & linking.
        if let Some(reader) = &self.software_reader
            && self.software.should_refresh(clock.monotonic())
        {
            match self.software.refresh(reader.as_ref(), clock.monotonic()) {
                Ok(count) => {
                    tracing::debug!(count, "software inventory refreshed");
                    if let Err(e) = self.software.link_store(store) {
                        tracing::warn!(error = %e, "software inventory linking failed");
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "software inventory refresh failed");
                }
            }
        }

        // Age inactive non-present entries out of the active uploaded set.
        if let Err(e) = age_entries(store, clock.now_utc(), self.scope.age_out_days) {
            tracing::warn!(error = %e, "inventory ageing failed");
            return Health::Degraded(e.to_string());
        }

        let retention = i64::from(self.scope.deleted_retention_days).saturating_mul(86_400_000_000);
        if let Err(e) = store.purge_deleted(UtcTime(clock.now_utc().0.saturating_sub(retention))) {
            tracing::warn!(error = %e, "inventory purge failed");
            return Health::Degraded(e.to_string());
        }
        failure.map_or_else(|| self.baseline_health(), Health::Degraded)
    }

    fn baseline_health(&self) -> Health {
        let done = self.baseline_done.iter().filter(|d| **d).count();
        if done == self.baseline_done.len() {
            Health::Healthy
        } else {
            Health::Degraded(format!(
                "Baseline: scanning ({done} of {} volumes done)",
                self.baseline_done.len()
            ))
        }
    }
}

enum ThrottleSource<'a, F> {
    #[cfg(test)]
    Shared(&'a mut dyn Throttle),
    PerVolume(F, std::marker::PhantomData<&'a ()>),
}

impl<'a, F> ThrottleSource<'a, F>
where
    F: FnMut(u64) -> Box<dyn Throttle + 'a>,
{
    fn for_volume(&mut self, serial: u64, f: impl FnOnce(&mut dyn Throttle)) {
        match self {
            #[cfg(test)]
            Self::Shared(t) => f(*t),
            Self::PerVolume(factory, _) => {
                let mut throttle = factory(serial);
                f(throttle.as_mut());
            }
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
    // Never scan or poll using inherited template positions if a full_rescan
    // reset failed at startup: retry the reset first and stay Degraded until
    // it succeeds (#68).
    let pending_reset = this
        .pending_clone_reset
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(marker) = pending_reset {
        match this.discard_inherited_inventory() {
            Ok(discarded) => {
                *this
                    .pending_clone_reset
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                this.clone_reset_pending.store(false, Ordering::Release);
                if let Err(err) = std::fs::remove_file(&marker)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(
                        %err,
                        "cannot clear clone inventory marker after full_rescan retry"
                    );
                }
                tracing::info!(
                    discarded,
                    "clone_mode=full_rescan retry discarded inherited inventory"
                );
            }
            Err(err) => {
                set(
                    &this.health,
                    Health::Degraded(format!("clone full_rescan reset failed: {err}")),
                );
                tracing::warn!(
                    %err,
                    "clone_mode=full_rescan retry failed; deferring inventory scan"
                );
                return;
            }
        }
    }

    let policy_inv = this.policy_cache.as_ref().and_then(|c| {
        c.current()
            .policy()
            .policy()
            .document()
            .policy
            .settings
            .inventory
            .clone()
    });
    let extra_excludes = this
        .budget
        .as_ref()
        .and_then(|b| b.exclusions.as_ref())
        .map(|ex| {
            let now = SystemClock.now_utc().0.div_euclid(1_000_000);
            ex.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .inventory_paths(now)
        })
        .unwrap_or_default();
    let mut effective_scope = this.scope.clone();
    effective_scope.apply_policy(&this.scope, policy_inv.as_ref(), &extra_excludes);

    let mut slot = worker.lock().unwrap_or_else(PoisonError::into_inner);
    let w = slot.get_or_insert_with(|| {
        let mut volumes = this
            .provider
            .volumes_with_policy(&effective_scope, this.policy_cache.clone());
        if let Some(b) = &this.budget {
            for v in &mut volumes {
                let meter = b.io_queues.meter_for(VolumeId::serial(v.source.serial()));
                let inner = std::mem::replace(&mut v.identifier, Box::new(Unidentified));
                v.identifier = Box::new(Metered::new(inner, meter));
            }
        }
        let catalog_sink = this
            .catalog_sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Worker::with_hooks(
            &effective_scope,
            volumes,
            this.software_reader.clone(),
            catalog_sink,
        )
    });
    w.scope = effective_scope.clone();
    let live_catalog_sink = this
        .catalog_sink
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    w.catalog_sink = live_catalog_sink.clone();
    for engine in &mut w.engines {
        engine.set_catalog_sink(live_catalog_sink.clone());
    }
    // Deliver any queued on-demand consistency check or volume arrival/removal.
    if let Some(opts) = this
        .pending_consistency
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        w.consistency.request(opts);
    }
    let volume_events: Vec<VolumeChange> = {
        let mut q = this
            .pending_volume_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *q)
    };
    for change in volume_events {
        w.apply_volume_change(change, this.provider.as_ref(), this.policy_cache.clone());
    }
    if w.volumes.is_empty() && this.expect_volumes {
        *slot = None;
        this.baseline_complete.store(false, Ordering::Release);
        set(
            &this.health,
            Health::Degraded("no accessible inventory volumes".into()),
        );
        return;
    }
    for engine in &mut w.engines {
        engine.apply_policy_scope(&this.scope, policy_inv.as_ref(), &extra_excludes);
    }
    let h = {
        // The first scan takes hours. Say that it runs, not that it has not
        // started.
        set(&this.health, w.baseline_health());
        let mut s = SharedStore(Arc::clone(&this.store));
        match &this.budget {
            Some(b) => {
                let _background = BackgroundThread::enter();
                let paused: Arc<Mutex<Option<PauseReason>>> = Arc::new(Mutex::new(None));
                struct ObservedBudget<'a> {
                    inner: crate::perf::throttle::BudgetThrottle<'a>,
                    inventory: &'a InventorySubsystem,
                    volume: u64,
                    applied: Option<(ScanPriority, Option<u64>)>,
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
                    fn admit_initial_page(&mut self, _files: usize) -> bool {
                        let selected = self.inventory.scan_priority();
                        let (priority, policy_version) = selected;
                        let wait = page_wait(priority);
                        if !self.inner.admit_with_min_wait(wait) {
                            self.record_pause();
                            return false;
                        }
                        if self.applied != Some(selected) {
                            tracing::info!(
                                volume = self.volume,
                                ?priority,
                                policy_version,
                                page_wait_ms = wait.as_millis(),
                                "initial scan priority applied"
                            );
                            self.applied = Some(selected);
                        }
                        true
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
                let h = w.tick_with(&mut s, &SystemClock, |serial| {
                    let inner = b.io_queues.throttle_for(
                        VolumeId::serial(serial),
                        Arc::clone(stop),
                        Arc::clone(&b.decision),
                        &SystemClock,
                    );
                    Box::new(ObservedBudget {
                        inner,
                        inventory: this,
                        volume: serial,
                        applied: None,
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
                w.tick_with(&mut s, &SystemClock, |_| {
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
            let mut host_events = ctx.host_events();
            ctx.set_ready();
            // Each tick is a short blocking task, never one that lives for
            // the whole run, so the runtime can shut down without waiting
            // on it.
            loop {
                while let Ok(ev) = host_events.try_recv() {
                    if let HostEvent::Volume(change) = ev {
                        self.notify_volume_change(change);
                    }
                }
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
                let sleep = tokio::time::sleep(POLL_INTERVAL);
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        _ = ctx.stopped() => return Ok(()),
                        () = &mut sleep => break,
                        event = host_events.recv() => match event {
                            Ok(HostEvent::Volume(change)) => {
                                self.notify_volume_change(change);
                                break;
                            }
                            Ok(HostEvent::Device(change)) => {
                                tracing::info!(
                                    drives = ?change.drive_letters(),
                                    ?change,
                                    "volume change received; refreshing inventory volumes"
                                );
                                self.notify_volume_change(change);
                                *worker.lock().unwrap_or_else(PoisonError::into_inner) = None;
                                break;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                *worker.lock().unwrap_or_else(PoisonError::into_inner) = None;
                                break;
                            }
                            Ok(_) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                // Host event channel closed; keep polling until stopped.
                                tokio::select! {
                                    _ = ctx.stopped() => return Ok(()),
                                    () = &mut sleep => break,
                                }
                            }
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
            watcher: None,
            drive_letter: Some('C'),
            initial_discovery: Discovery::InitialScan,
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
    fn the_monitor_records_a_run_while_the_scan_reads_the_file() {
        use crate::inventory::engine::Identified;
        use crate::inventory::entry::{EntryKey, InvEntry};
        use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
        const WAIT: Duration = Duration::from_secs(10);

        struct Slow {
            reading: SyncSender<()>,
            recorded: Receiver<()>,
        }
        impl Identifier for Slow {
            fn identify(&mut self, key: EntryKey) -> Identified {
                self.reading.send(()).unwrap();
                self.recorded
                    .recv_timeout(WAIT)
                    .expect("the scan keeps the inventory locked while it reads a file");
                test_volume().identifier.identify(key)
            }
        }
        struct Once(Mutex<Option<Volume>>);
        impl VolumeProvider for Once {
            fn volumes(&self, _: &InventoryScope) -> Vec<Volume> {
                self.0.lock().unwrap().take().into_iter().collect()
            }
        }

        let (reading, is_reading) = sync_channel(1);
        let (record, recorded) = sync_channel(1);
        let volume = Volume {
            identifier: Box::new(Slow { reading, recorded }),
            initial_discovery: Discovery::Rescan,
            ..test_volume()
        };
        let sub = InventorySubsystem::new(
            InventoryScope::default(),
            Arc::new(Once(Mutex::new(Some(volume)))),
        );
        let key = EntryKey {
            volume_serial: 1,
            file_id: [1; 16],
        };
        let path = r"C:\Apps\tool.exe";
        sub.store
            .lock()
            .unwrap()
            .put(InvEntry::new(
                key,
                path.into(),
                UtcTime(1),
                Discovery::InitialScan,
            ))
            .unwrap();
        std::thread::scope(|s| {
            let scan = s.spawn(|| {
                tick_once(&sub, &Mutex::new(None), &Arc::new(AtomicBool::new(false)));
            });
            is_reading.recv_timeout(WAIT).unwrap();
            assert!(
                matches!(sub.health(), Health::Degraded(m) if m.starts_with("Baseline: scanning"))
            );
            assert_eq!(sub.record_execution(&path.to_uppercase(), UtcTime(77)), 1);
            record.send(()).unwrap();
            scan.join().unwrap();
        });
        let entry = sub.store.lock().unwrap().get(&key).unwrap().unwrap();
        assert!(entry.identity.is_some());
        assert_eq!(entry.last_executed, Some(UtcTime(77)));
        assert_eq!(sub.health(), Health::Healthy);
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

    #[test]
    fn worker_handles_removable_volume_arrival_removal_and_software_linking() {
        use crate::inventory::engine::{Identified, Listed, SourceError, Unthrottled};
        use crate::inventory::entry::{EntryKey, IdentitySummary};
        use crate::inventory::store::JournalCursor;
        use crate::inventory::track::Change;
        use palisade_core::platform::{SoftwareEntry, SoftwareSource};
        use palisade_core::test_util::{MockClock, MockSoftwareInventory};
        use palisade_fileid::fsctx::ntfs::JournalData;
        use palisade_fileid::fsctx::volume::LocationClass;

        struct UsbSource;
        impl VolumeSource for UsbSource {
            fn serial(&self) -> u64 {
                77
            }
            fn is_fixed_volume(&self) -> Option<bool> {
                Some(false)
            }
            fn location_class(&self) -> Option<LocationClass> {
                Some(LocationClass::Removable)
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
                            file_id: [9; 16],
                            path: Some(r"E:\PortableApp\run.exe".into()),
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
        struct UsbId;
        impl Identifier for UsbId {
            fn identify(&mut self, _: EntryKey) -> Identified {
                Identified::Known {
                    summary: Box::new(IdentitySummary {
                        executable_content: Some(true),
                        sha256: Some("11".repeat(32)),
                        size: Some(64),
                        ..Default::default()
                    }),
                    user_writable: Some(true),
                }
            }
        }
        struct UsbProvider;
        impl VolumeProvider for UsbProvider {
            fn volumes(&self, _: &InventoryScope) -> Vec<Volume> {
                Vec::new()
            }
            fn volume_for_root(&self, root: &str, _: &InventoryScope) -> Option<Volume> {
                (root.eq_ignore_ascii_case(r"E:\")).then(|| Volume {
                    source: Box::new(UsbSource),
                    identifier: Box::new(UsbId),
                    watcher: None,
                    drive_letter: Some('E'),
                    initial_discovery: Discovery::Removable,
                })
            }
        }

        let mut sw = MockSoftwareInventory::new();
        sw.add(SoftwareEntry {
            source: SoftwareSource::UninstallMachine64,
            id: "PortableApp".into(),
            display_name: "Portable App".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: Some(r"E:\PortableApp".into()),
            install_date: None,
            product_code: None,
            upgrade_code: None,
            package_family_name: None,
            user_sid: None,
        });

        let scope = InventoryScope {
            removable_scan_on_arrival: true,
            ..InventoryScope::default()
        };
        let clock = MockClock::new(UtcTime(1_000_000), MonotonicTime(0));
        let mut store = MemoryStore::default();
        let mut worker = Worker::with_hooks(&scope, Vec::new(), Some(Arc::new(sw)), None);

        // Simulate drive E: arrival (bit 4 = 1 << 4 = 16).
        worker.apply_volume_change(
            VolumeChange::Arrival {
                unit_mask: 1 << 4,
                flags: 0,
            },
            &UsbProvider,
            None,
        );
        assert_eq!(worker.volumes.len(), 1);
        assert_eq!(
            worker.tick(&mut store, &clock, &mut Unthrottled),
            Health::Healthy
        );

        let usb_key = EntryKey {
            volume_serial: 77,
            file_id: [9; 16],
        };
        let entry = store.get(&usb_key).unwrap().unwrap();
        assert_eq!(entry.discovery, Discovery::Removable);
        assert_eq!(entry.location_class, Some(LocationClass::Removable));
        assert_eq!(entry.fixed_volume, Some(false));
        assert_eq!(entry.software_id.as_deref(), Some("PortableApp"));

        // Simulate drive E: removal: volume detaches cleanly while entry stays in store.
        worker.apply_volume_change(
            VolumeChange::Removal {
                unit_mask: 1 << 4,
                flags: 0,
            },
            &UsbProvider,
            None,
        );
        assert!(worker.volumes.is_empty());
        assert!(store.get(&usb_key).unwrap().is_some());
    }

    #[tokio::test]
    async fn volume_arrival_host_event_triggers_volume_reenumeration() {
        use std::sync::atomic::AtomicUsize;

        struct CountingProvider(Arc<AtomicUsize>);
        impl VolumeProvider for CountingProvider {
            fn volumes(&self, _scope: &InventoryScope) -> Vec<Volume> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let sub = Arc::new(InventorySubsystem::new(
            InventoryScope::default(),
            Arc::new(CountingProvider(Arc::clone(&calls))),
        ));
        let (ctx, ctrl) = SubsystemContext::for_test();
        let events = ctrl.host_events();
        let task = tokio::spawn(sub.run(ctx));
        ctrl.wait_ready().await;

        // Wait for the initial volume enumeration tick.
        for _ in 0..50 {
            if calls.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let before = calls.load(Ordering::SeqCst);
        assert!(before >= 1);

        // Publish DEVICEEVENT volume arrival -> must invalidate cache and re-enumerate.
        events.publish(crate::control::HostEvent::Device(
            crate::control::VolumeChange::Arrival {
                unit_mask: 1u32 << 4,
                flags: 0,
            },
        ));
        for _ in 0..50 {
            if calls.load(Ordering::SeqCst) > before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(calls.load(Ordering::SeqCst) > before);
        ctrl.stop();
        task.await.unwrap().unwrap();
    }

    #[test]
    fn full_rescan_clone_mode_discards_inherited_inventory_and_clears_marker() {
        use crate::config::CloneInventoryMode;
        use crate::inventory::entry::{Discovery, EntryKey, InvEntry};
        use crate::inventory::store::JournalCursor;

        let sub = InventorySubsystem::new(InventoryScope::default(), Arc::new(NoVolumes))
            .with_clone_mode(CloneInventoryMode::FullRescan);
        let entry_key = EntryKey {
            volume_serial: 7,
            file_id: [1; 16],
        };
        {
            let mut store = sub.store.lock().unwrap();
            store
                .put(InvEntry::new(
                    entry_key,
                    r"C:\old.exe".into(),
                    UtcTime(1),
                    Discovery::InitialScan,
                ))
                .unwrap();
            store
                .set_cursor(
                    7,
                    JournalCursor {
                        journal_id: 1,
                        next_usn: 42,
                    },
                )
                .unwrap();
            // Saved cursor and checkpoint on an empty volume (no entries) must
            // also be cleared by reset().
            let empty_vol_cursor = JournalCursor {
                journal_id: 2,
                next_usn: 7,
            };
            store.set_cursor(99, empty_vol_cursor).unwrap();
            store
                .set_checkpoint(
                    99,
                    Some(crate::inventory::store::ScanCheckpoint {
                        reconcile: false,
                        next_reference: 3,
                        start: empty_vol_cursor,
                        files_seen: 0,
                    }),
                )
                .unwrap();
        }
        sub.baseline_complete.store(true, Ordering::Release);

        let dir =
            std::env::temp_dir().join(format!("palisade-clone-rescan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("image.inventory-pending");
        std::fs::write(&marker, "pending").unwrap();

        let discarded = sub.apply_clone_mode(Some(&marker));
        assert_eq!(discarded, 1);
        assert_eq!(sub.len(), 0);
        assert!(!sub.baseline_complete.load(Ordering::Acquire));
        assert!(sub.store.lock().unwrap().cursor(7).unwrap().is_none());
        assert!(sub.store.lock().unwrap().cursor(99).unwrap().is_none());
        assert!(sub.store.lock().unwrap().checkpoint(99).unwrap().is_none());
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_rescan_reset_failure_blocks_worker_until_reset_succeeds() {
        use crate::config::CloneInventoryMode;
        use crate::inventory::entry::{Discovery, EntryKey, InvEntry};
        use crate::inventory::store::{JournalCursor, ScanCheckpoint, StoreError};

        struct FlakyResetStore {
            inner: MemoryStore,
            fail_reset: Arc<AtomicBool>,
        }
        impl InventoryStore for FlakyResetStore {
            fn get(&self, key: &EntryKey) -> Result<Option<InvEntry>, StoreError> {
                self.inner.get(key)
            }
            fn put(&mut self, entry: InvEntry) -> Result<(), StoreError> {
                self.inner.put(entry)
            }
            fn remove(&mut self, key: &EntryKey) -> Result<(), StoreError> {
                self.inner.remove(key)
            }
            fn keys_on(&self, volume_serial: u64) -> Result<Vec<EntryKey>, StoreError> {
                self.inner.keys_on(volume_serial)
            }
            fn entries_after(
                &self,
                after: Option<&EntryKey>,
                max: usize,
            ) -> Result<Vec<InvEntry>, StoreError> {
                self.inner.entries_after(after, max)
            }
            fn len(&self) -> Result<usize, StoreError> {
                self.inner.len()
            }
            fn cursor(&self, volume_serial: u64) -> Result<Option<JournalCursor>, StoreError> {
                self.inner.cursor(volume_serial)
            }
            fn set_cursor(
                &mut self,
                volume_serial: u64,
                cursor: JournalCursor,
            ) -> Result<(), StoreError> {
                self.inner.set_cursor(volume_serial, cursor)
            }
            fn clear_cursor(&mut self, volume_serial: u64) -> Result<(), StoreError> {
                self.inner.clear_cursor(volume_serial)
            }
            fn checkpoint(&self, volume_serial: u64) -> Result<Option<ScanCheckpoint>, StoreError> {
                self.inner.checkpoint(volume_serial)
            }
            fn set_checkpoint(
                &mut self,
                volume_serial: u64,
                checkpoint: Option<ScanCheckpoint>,
            ) -> Result<(), StoreError> {
                self.inner.set_checkpoint(volume_serial, checkpoint)
            }
            fn purge_deleted(&mut self, before: UtcTime) -> Result<usize, StoreError> {
                self.inner.purge_deleted(before)
            }
            fn reset(&mut self) -> Result<usize, StoreError> {
                if self.fail_reset.load(Ordering::Acquire) {
                    return Err(StoreError("database is locked".into()));
                }
                self.inner.reset()
            }
        }

        struct CountingProvider(Arc<std::sync::atomic::AtomicUsize>);
        impl VolumeProvider for CountingProvider {
            fn volumes(&self, _scope: &InventoryScope) -> Vec<Volume> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            }
        }

        let fail_reset = Arc::new(AtomicBool::new(true));
        let provider_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut sub = InventorySubsystem::new(
            InventoryScope::default(),
            Arc::new(CountingProvider(Arc::clone(&provider_calls))),
        )
        .with_clone_mode(CloneInventoryMode::FullRescan);
        let mut inner = MemoryStore::default();
        inner
            .put(InvEntry::new(
                EntryKey {
                    volume_serial: 7,
                    file_id: [2; 16],
                },
                r"C:\inherited.exe".into(),
                UtcTime(1),
                Discovery::InitialScan,
            ))
            .unwrap();
        sub.store = Arc::new(Mutex::new(FlakyResetStore {
            inner,
            fail_reset: Arc::clone(&fail_reset),
        }));

        let dir =
            std::env::temp_dir().join(format!("palisade-clone-rescan-fail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("image.inventory-pending");
        std::fs::write(&marker, "pending").unwrap();

        // Startup reset fails: marker preserved, flag set, worker blocked.
        assert_eq!(sub.apply_clone_mode(Some(&marker)), 0);
        assert!(marker.exists());
        assert!(sub.clone_reset_pending().load(Ordering::Acquire));
        assert!(matches!(sub.health(), Health::Degraded(_)));

        let worker = Mutex::new(None);
        let stop = Arc::new(AtomicBool::new(false));
        tick_once(&sub, &worker, &stop);
        assert_eq!(provider_calls.load(Ordering::SeqCst), 0);
        assert!(marker.exists());
        assert_eq!(sub.len(), 1);

        // Once the store recovers, the next tick resets the inherited state,
        // removes the marker, clears the pending flag, and proceeds to scan.
        fail_reset.store(false, Ordering::Release);
        tick_once(&sub, &worker, &stop);
        assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
        assert!(!marker.exists());
        assert!(!sub.clone_reset_pending().load(Ordering::Acquire));
        assert_eq!(sub.len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
