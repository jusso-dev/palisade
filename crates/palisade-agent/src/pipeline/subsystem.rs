//! The `event-pipeline` subsystem (#63, #197).
//!
//! It opens the spool (on Windows `%ProgramData%\Palisade\spool`, which
//! the installer restricts to SYSTEM; in memory elsewhere, and when that
//! directory cannot be opened, which its health reports), then runs the
//! [`Pipeline`] on a dedicated thread (ADR 0009: no blocking file I/O on
//! the async workers). The thread drains the [`Intake`] queues, ticks the
//! pipeline every [`TICK`] (so a batch is synced at least every 250 ms,
//! #63), and pumps delivery through the [`Uploader`] every
//! [`UPLOAD_INTERVAL`]. On stop it cancels network delivery, drains incoming
//! events, flushes aggregates, and syncs the spool for replay on the next run.
//!
//! Producers get an [`Intake`] from [`EventPipeline::intake`] when the
//! host builds them, so they can be constructed before the pipeline runs;
//! events offered before it starts wait in the bounded queues.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use palisade_core::platform::{Clock, ErrorKind, TimeSync};
use palisade_proto::events::{Sha256Hex, Timestamp};

use super::core::{ClockState, Identity, Pipeline, PipelineSettings, PipelineStats};
use super::crypto::SpoolCipher;
use super::file_sink::LocalEventSink;
use super::intake::{self, Intake, Outlet, WallClock};
use super::seen_hashes::{
    DEFAULT_MAX_SEEN_HASHES, FileSeenHashStore, MemorySeenHashStore, SeenHashTracker,
};
use super::spool::{SegmentSpool, Spool, SpoolLimits, SpoolStats, StateStatus};
use super::storage::{FileStorage, MemoryStorage};
use super::upload::{Delivery, DeliverySettings, OfflineUploader, Uploader};
use crate::clock::ClockJump;
use crate::policy_cache::{PolicyCache, Protector};
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

/// How often the pipeline ticks: the longest a non-priority batch waits
/// for its sync.
pub const TICK: Duration = Duration::from_millis(250);
/// How often delivery is attempted.
pub const UPLOAD_INTERVAL: Duration = Duration::from_secs(5);
/// How often OS time-service sync status (`w32tm`) is probed (#197).
pub const TIME_SYNC_INTERVAL: Duration = Duration::from_secs(60);

/// Event spool folder relative to the install root.
pub(crate) const SPOOL_DIR: &str = "spool";

/// The spool directory on Windows: `%ProgramData%\Palisade\spool`.
/// `None` elsewhere.
///
/// # Errors
///
/// `ProgramData` is unset, empty or relative on Windows.
pub fn spool_dir() -> Result<Option<PathBuf>, crate::config::ConfigError> {
    Ok(crate::config::default_path()?.and_then(|p| p.parent().map(|d| d.join(SPOOL_DIR))))
}

/// A [`WallClock`] over a platform [`Clock`].
#[derive(Debug)]
pub struct ClockAdapter<C>(pub C);

impl<C: Clock + Send + Sync + std::fmt::Debug> WallClock for ClockAdapter<C> {
    fn now_micros(&self) -> i64 {
        self.0.now_utc().0
    }
}

/// What the subsystem shares with its health report.
#[derive(Debug, Default)]
struct Status {
    pipeline: PipelineStats,
    spool: SpoolStats,
    storage: Option<String>,
    #[cfg(windows)]
    native_status: Option<String>,
    state_damaged: bool,
    offline: bool,
    rejected: u64,
    /// Present when server-anchored check-in time shows clock skew over the
    /// threshold (`#62`, `#63`).
    clock_skew_ms: Option<i64>,
    /// Present when the OS time service (`w32tm`) reports an unsynced clock or
    /// drift above 5 seconds (#197).
    os_time_unsynced: Option<String>,
}

/// The `event-pipeline` subsystem.
pub struct EventPipeline<C> {
    clock: C,
    settings: PipelineSettings,
    limits: SpoolLimits,
    delivery: DeliverySettings,
    dir: Option<PathBuf>,
    #[cfg(windows)]
    native_path: Option<(PathBuf, crate::config::EventLogConfig)>,
    uploader: Arc<dyn Uploader>,
    intake: Intake,
    outlet: Arc<Mutex<Outlet>>,
    status: Arc<Mutex<Status>>,
    clock_jumps: Option<tokio::sync::watch::Receiver<Option<ClockJump>>>,
    server_time: Option<tokio::sync::watch::Receiver<Option<Timestamp>>>,
    time_sync: Option<Arc<dyn TimeSync + Send + Sync>>,
    policy_cache: Arc<OnceLock<Arc<PolicyCache>>>,
    local_sink: Option<Arc<dyn LocalEventSink>>,
    spool_protector: Option<Arc<dyn Protector>>,
    first_seen_ever_full: bool,
}

impl<C> std::fmt::Debug for EventPipeline<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventPipeline")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl<C: Clock + Clone + Send + Sync + std::fmt::Debug + 'static> EventPipeline<C> {
    /// The subsystem's name.
    pub const NAME: &'static str = "event-pipeline";

    /// A pipeline spooling to `dir` (in memory when `None`), uploading
    /// through `uploader`.
    #[must_use]
    pub fn new(clock: C, dir: Option<PathBuf>, uploader: Arc<dyn Uploader>) -> Self {
        let (intake, outlet) = intake::channel(intake::PRIORITY_CAPACITY, intake::BULK_CAPACITY);
        Self {
            clock,
            settings: PipelineSettings::default(),
            limits: SpoolLimits::default(),
            delivery: DeliverySettings::default(),
            dir,
            #[cfg(windows)]
            native_path: None,
            intake: intake.with_uploader(Arc::clone(&uploader)),
            uploader,
            outlet: Arc::new(Mutex::new(outlet)),
            status: Arc::new(Mutex::new(Status::default())),
            clock_jumps: None,
            server_time: None,
            time_sync: None,
            policy_cache: Arc::new(OnceLock::new()),
            local_sink: None,
            spool_protector: None,
            first_seen_ever_full: false,
        }
    }

    /// The pipeline the agent runs: the platform spool directory, and no
    /// server connection until #62.
    #[must_use]
    pub fn for_platform(clock: C) -> Self {
        let dir = match spool_dir() {
            Ok(dir) => dir,
            Err(e) => {
                tracing::error!(error = %e, "no spool directory; events are kept in memory");
                None
            }
        };
        Self::new(clock, dir, Arc::new(OfflineUploader))
    }

    #[cfg(windows)]
    pub(crate) fn with_native_channels(
        mut self,
        enabled: bool,
        config: crate::config::EventLogConfig,
    ) -> Self {
        self.native_path = self
            .dir
            .as_deref()
            .and_then(std::path::Path::parent)
            .filter(|_| enabled)
            .map(|d| (d.join("eventlog.sqlite3"), config));
        self
    }

    /// Uses `limits` for the spool.
    #[must_use]
    pub fn with_limits(mut self, limits: SpoolLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Uses `settings` for summaries, de-duplication and the throttle.
    #[must_use]
    pub fn with_settings(mut self, settings: PipelineSettings) -> Self {
        self.settings = settings;
        self
    }

    /// Uses `delivery` for batching and replay.
    #[must_use]
    pub fn with_delivery(mut self, delivery: DeliverySettings) -> Self {
        self.delivery = delivery;
        self
    }

    /// Follows the clock monitor's jumps: events are stamped
    /// `clock_synced: false` after one (ISM-0988).
    #[must_use]
    pub fn with_clock_jumps(
        mut self,
        jumps: tokio::sync::watch::Receiver<Option<ClockJump>>,
    ) -> Self {
        self.clock_jumps = Some(jumps);
        self
    }

    /// Follows authenticated server timestamps from check-in replies (#62, #63):
    /// updates clock skew state, emits `agent.clock_unsynced` when skew exceeds
    /// 5 minutes, and surfaces clock skew in subsystem health.
    #[must_use]
    pub fn with_server_time(
        mut self,
        server_time: tokio::sync::watch::Receiver<Option<Timestamp>>,
    ) -> Self {
        self.server_time = Some(server_time);
        self
    }

    /// Probes the OS time service (`w32tm` on Windows, or mock in tests, #197)
    /// periodically, emitting `agent.clock_unsynced` when drift exceeds 5s.
    #[must_use]
    pub fn with_time_sync(mut self, time_sync: Arc<dyn TimeSync + Send + Sync>) -> Self {
        self.time_sync = Some(time_sync);
        self
    }

    /// Attaches a local fallback event sink (e.g. rotating [`super::file_sink::FileSink`], #197).
    #[must_use]
    pub fn with_local_sink(mut self, sink: Arc<dyn LocalEventSink>) -> Self {
        self.local_sink = Some(sink);
        self
    }

    /// Enables optional AES-256-GCM spool encryption-at-rest protected by
    /// `protector` (#63).
    #[must_use]
    pub fn with_spool_protector(mut self, protector: Arc<dyn Protector>) -> Self {
        self.spool_protector = Some(protector);
        self
    }

    /// Enables `first_seen_ever_full` hash tracking on startup even before a
    /// policy bundle arrives (#197).
    #[must_use]
    pub fn with_first_seen_ever_full(mut self, enabled: bool) -> Self {
        self.first_seen_ever_full = enabled;
        self
    }

    /// Attaches the live [`PolicyCache`] so policy-delivered `settings.events`
    /// (allowed mode, windows, exclusion filters, redaction) apply dynamically
    /// whenever the active signed policy changes (#63, #197).
    pub fn attach_policy_cache(&self, cache: Arc<PolicyCache>) {
        let _ = self.policy_cache.set(cache);
    }

    /// The producers' handle.
    #[must_use]
    pub fn intake(&self) -> Intake {
        self.intake.clone()
    }

    /// A policy-event sink offering to this pipeline.
    #[must_use]
    pub fn policy_sink(&self) -> intake::PolicySink {
        intake::PolicySink::new(self.intake(), Box::new(ClockAdapter(self.clock.clone())))
    }

    /// A mode-event sink offering `policy.mode_changed` events to this
    /// pipeline (#447).
    #[must_use]
    pub fn mode_sink(&self) -> intake::ModeSink {
        intake::ModeSink::new(self.intake(), Box::new(ClockAdapter(self.clock.clone())))
    }

    /// The pipeline's counters.
    #[must_use]
    pub fn stats(&self) -> (PipelineStats, SpoolStats) {
        let s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        (s.pipeline.clone(), s.spool.clone())
    }

    fn open_spool(&self) -> (Box<dyn Spool>, super::spool::Recovery, Option<String>) {
        if let Some(dir) = &self.dir {
            let opened = FileStorage::open(dir)
                .map_err(super::spool::SpoolError::from)
                .and_then(|s| match &self.spool_protector {
                    Some(protector) => {
                        let cipher = SpoolCipher::open(dir, Arc::clone(protector))?;
                        SegmentSpool::open_encrypted(s, self.limits, cipher)
                    }
                    None => SegmentSpool::open(s, self.limits),
                });
            match opened {
                Ok((spool, recovery)) => return (Box::new(spool), recovery, None),
                Err(e) => {
                    tracing::error!(error = %e, dir = %dir.display(), "cannot open the event spool; events are kept in memory");
                    let why = format!("event spool unavailable ({e}); events are kept in memory");
                    return self.memory_spool(Some(why));
                }
            }
        }
        self.memory_spool(None)
    }

    fn open_seen_hashes(&self) -> Option<SeenHashTracker> {
        if let Some(dir) = &self.dir {
            match FileSeenHashStore::open(dir)
                .and_then(|s| SeenHashTracker::open(Box::new(s), DEFAULT_MAX_SEEN_HASHES))
            {
                Ok(tracker) => return Some(tracker),
                Err(error) => {
                    tracing::warn!(%error, dir = %dir.display(), "seen-hash store unavailable; falling back to memory");
                }
            }
        }
        SeenHashTracker::open(
            Box::new(MemorySeenHashStore::default()),
            DEFAULT_MAX_SEEN_HASHES,
        )
        .ok()
    }

    fn memory_spool(
        &self,
        why: Option<String>,
    ) -> (Box<dyn Spool>, super::spool::Recovery, Option<String>) {
        let opened = match &self.spool_protector {
            Some(_) => SpoolCipher::in_memory()
                .map_err(super::spool::SpoolError::from)
                .and_then(|cipher| {
                    SegmentSpool::open_encrypted(MemoryStorage::default(), self.limits, cipher)
                }),
            None => SegmentSpool::open(MemoryStorage::default(), self.limits),
        };
        match opened {
            Ok((spool, recovery)) => (Box::new(spool), recovery, why),
            // Memory storage does not fail to open.
            Err(e) => {
                let recovery = super::spool::Recovery {
                    state: StateStatus::Absent,
                    damaged: Vec::new(),
                    head: None,
                    pending: 0,
                };
                (Box::new(NullSpool), recovery, Some(e.to_string()))
            }
        }
    }
}

/// A spool that stores nothing and reports every record as lost; only if
/// even the memory spool cannot be opened.
#[derive(Debug)]
struct NullSpool;

impl Spool for NullSpool {
    fn append(
        &mut self,
        record: super::segment::StoredRecord,
    ) -> Result<super::spool::Appended, super::spool::SpoolError> {
        Ok(super::spool::Appended {
            stored: false,
            dropped: vec![super::spool::Dropped {
                class: record.class,
                reason: super::spool::DropReason::Corrupt,
                count: 1,
                from_seq: record.seq,
                to_seq: record.seq,
            }],
        })
    }
    fn sync(&mut self) -> Result<(), super::spool::SpoolError> {
        Ok(())
    }
    fn pending(
        &mut self,
        _class: super::segment::Class,
        _after: Option<u64>,
        _max_records: usize,
        _max_bytes: usize,
    ) -> Result<Vec<super::segment::StoredRecord>, super::spool::SpoolError> {
        Ok(Vec::new())
    }
    fn ack(
        &mut self,
        _class: super::segment::Class,
        _seq: u64,
    ) -> Result<(), super::spool::SpoolError> {
        Ok(())
    }
    fn expire(
        &mut self,
        _now: i64,
    ) -> Result<Vec<super::spool::Dropped>, super::spool::SpoolError> {
        Ok(Vec::new())
    }
    fn head(&self) -> Option<(u64, [u8; 32])> {
        None
    }
    fn stats(&self) -> SpoolStats {
        SpoolStats::default()
    }
}

fn now_ts<C: Clock>(clock: &C) -> Timestamp {
    Timestamp::from_unix_micros(clock.now_utc().0).unwrap_or(Timestamp::MIN)
}

/// The worker thread's state.
struct Worker<C> {
    clock: C,
    pipeline: Pipeline,
    outlet: Arc<Mutex<Outlet>>,
    delivery: Delivery,
    uploader: Arc<dyn Uploader>,
    status: Arc<Mutex<Status>>,
    stop: tokio::sync::watch::Receiver<bool>,
    jumps: Option<tokio::sync::watch::Receiver<Option<ClockJump>>>,
    server_time: Option<tokio::sync::watch::Receiver<Option<Timestamp>>>,
    last_server_time: Option<Timestamp>,
    time_sync: Option<Arc<dyn TimeSync + Send + Sync>>,
    last_time_sync: Option<u64>,
    policy_cache: Arc<OnceLock<Arc<PolicyCache>>>,
    last_policy_applied: Option<(u64, Option<Sha256Hex>)>,
    #[cfg(windows)]
    native: Option<crate::eventlog::windows::Runtime>,
}

impl<C: Clock> Worker<C> {
    fn run(mut self) {
        let mut last_tick = self.clock.monotonic().0;
        let mut last_upload = 0u64;
        let mut last_priority = 0u64;
        let tick = u64::try_from(TICK.as_micros()).unwrap_or(u64::MAX);
        let priority_interval = u64::try_from(UPLOAD_INTERVAL.as_micros()).unwrap_or(u64::MAX);
        loop {
            let stopping = *self.stop.borrow() || self.stop.has_changed().is_err();
            #[cfg(windows)]
            if let Err(error) = self.native_events(stopping) {
                self.status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .native_status = Some(format!("native event journal: {error}"));
                // A prepared record may hold the next sequence. Leave the
                // journal and the spool intact until a durable retry.
                if stopping {
                    tracing::error!(%error,"stopping with unresolved native event handoff");
                    return;
                }
                std::thread::sleep(TICK);
                continue;
            }
            let wait = if stopping { Duration::ZERO } else { TICK };
            let next = self
                .outlet
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv(wait);
            if let Some(event) = next {
                self.sync_owner();
                self.pipeline
                    .submit_captured(event, self.clock.monotonic().0);
            } else if stopping {
                break;
            }
            if stopping {
                // Persist everything the producers already offered. A later run
                // resumes delivery from the durable per-class acknowledgement.
                continue;
            }
            let mono = self.clock.monotonic().0;
            if mono.saturating_sub(last_tick) >= tick {
                last_tick = mono;
                self.tick(mono);
            }
            let full_interval =
                u64::try_from(self.uploader.normal_interval().as_micros()).unwrap_or(u64::MAX);
            let normal_due = mono.saturating_sub(last_upload) >= full_interval;
            if normal_due || mono.saturating_sub(last_priority) >= priority_interval {
                last_priority = mono;
                if normal_due {
                    last_upload = mono;
                }
                self.upload(mono, !normal_due);
            }
        }
        let mono = self.clock.monotonic().0;
        let refused = self
            .outlet
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_refused();
        for (class, n) in refused {
            self.pipeline.record_queue_loss(class, n);
        }
        self.sync_owner();
        self.pipeline.flush(now_ts(&self.clock), mono);
        self.publish(None);
    }

    #[cfg(windows)]
    fn native_events(&mut self, stopping: bool) -> std::io::Result<()> {
        let mono = self.clock.monotonic().0;
        if stopping {
            if let Some(runtime) = self.native.take() {
                runtime.stop(&mut self.pipeline, mono)?;
            }
        } else if self.native.is_some() {
            self.sync_owner();
            if let Some(native) = &mut self.native {
                let detail = native.pump(&mut self.pipeline, self.clock.now_utc().0, mono)?;
                self.status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .native_status = detail;
            }
        }
        Ok(())
    }

    fn sync_owner(&mut self) {
        self.pipeline.set_owner(
            self.uploader
                .event_owner()
                .unwrap_or(super::core::EventOwner::UNENROLLED),
        );
    }

    fn tick(&mut self, mono: u64) {
        self.sync_owner();
        let refused = self
            .outlet
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_refused();
        for (class, n) in refused {
            self.pipeline.record_queue_loss(class, n);
        }
        if let Some(jumps) = &mut self.jumps
            && jumps.has_changed().unwrap_or(false)
            && let Some(jump) = *jumps.borrow_and_update()
        {
            // Until a check-in measures the offset again (#62).
            let skew_ms = jump.skew_micros / 1000;
            self.pipeline.set_clock(ClockState {
                synced: false,
                skew_ms: Some(skew_ms),
            });
            self.status
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clock_skew_ms = Some(skew_ms);
        }
        if let Some(server_time) = &mut self.server_time {
            let changed = server_time.has_changed().unwrap_or(false);
            let current = *server_time.borrow_and_update();
            if let Some(server_ts) = current
                && (changed || self.last_server_time != Some(server_ts))
            {
                self.last_server_time = Some(server_ts);
                let state = self
                    .pipeline
                    .apply_server_time(now_ts(&self.clock), server_ts, mono);
                self.status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clock_skew_ms = if state.synced { None } else { state.skew_ms };
            }
        }
        let now = now_ts(&self.clock);
        self.poll_os_time_sync(now, mono);
        self.sync_policy_settings(now, mono);
        self.pipeline.tick(now, mono);
        self.publish(None);
    }

    fn poll_os_time_sync(&mut self, now: Timestamp, mono: u64) {
        let Some(probe) = &self.time_sync else {
            return;
        };
        let interval = u64::try_from(TIME_SYNC_INTERVAL.as_micros()).unwrap_or(u64::MAX);
        if self
            .last_time_sync
            .is_some_and(|prev| mono.saturating_sub(prev) < interval)
        {
            return;
        }
        self.last_time_sync = Some(mono);
        match probe.status() {
            Ok(ts_status) => {
                let healthy = self.pipeline.apply_os_time_sync(&ts_status, now, mono);
                let detail = if healthy {
                    None
                } else {
                    Some(match ts_status.drift_ms {
                        Some(ms) => format!("OS time service reports {ms} ms drift"),
                        None => "OS time service reports unsynchronised clock".into(),
                    })
                };
                self.status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .os_time_unsynced = detail;
            }
            Err(error) if error.kind() == ErrorKind::Unsupported => {
                // Non-Windows host without w32tm: stop polling silently.
                self.time_sync = None;
            }
            Err(error) => {
                tracing::debug!(%error, "OS time sync probe failed");
            }
        }
    }

    fn sync_policy_settings(&mut self, now: Timestamp, mono: u64) {
        let Some(cache) = self.policy_cache.get() else {
            return;
        };
        let active = cache.current();
        let key = (active.policy_version(), active.bundle_sha256());
        if self.last_policy_applied == Some(key) {
            return;
        }
        self.last_policy_applied = Some(key);
        let snap = active.policy();
        let doc = snap.policy().document();
        // Only override startup settings when the policy explicitly carries an
        // `events` settings block, or on subsequent updates.
        if doc.policy.settings.events.is_some() {
            let salt = self
                .uploader
                .event_owner()
                .map_or_else(String::new, |o| o.tenant.0.to_string());
            self.pipeline.apply_policy(doc, salt, now, mono);
        }
    }

    fn upload(&mut self, mono: u64, priority_only: bool) {
        let pumped = self.delivery.pump_classes(
            self.pipeline.spool_mut(),
            self.uploader.as_ref(),
            mono,
            priority_only,
            Some(&mut self.stop),
        );
        let rejected = pumped.rejected.values().copied().sum::<u64>();
        if rejected > 0 {
            let mut s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
            s.rejected = s.rejected.saturating_add(rejected);
        }
        self.publish(Some(pumped.offline));
    }

    fn publish(&self, offline: Option<bool>) {
        let mut s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        s.pipeline = self.pipeline.stats().clone();
        s.spool = self.pipeline.spool_stats();
        if let Some(offline) = offline {
            s.offline = offline;
        }
    }
}

impl<C: Clock + Clone + Send + Sync + std::fmt::Debug + 'static> Subsystem for EventPipeline<C> {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    /// Losing the event pipeline loses the audit trail, so the agent is
    /// degraded without it; enforcement does not depend on it (ADR 0009).
    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn dependencies(&self) -> &[&'static str] {
        &[crate::host::ConfigSubsystem::NAME]
    }

    fn health(&self) -> Health {
        let s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        let mut reasons = Vec::new();
        #[cfg(windows)]
        if let Some(reason) = &s.native_status {
            reasons.push(reason.clone());
        }
        if let Some(why) = &s.storage {
            reasons.push(why.clone());
        }
        if s.state_damaged {
            reasons.push("the spool state was damaged; acknowledged events are sent again".into());
        }
        if s.pipeline.lost > 0 {
            reasons.push(format!(
                "{} events lost (reported in agent.dropped)",
                s.pipeline.lost
            ));
        }
        if s.rejected > 0 {
            reasons.push(format!(
                "events rejected during delivery (total {})",
                s.rejected
            ));
        }
        if s.pipeline.throttling {
            reasons.push("event rate above the high watermark; allowed events summarised".into());
        }
        if let Some(e) = &s.pipeline.last_error {
            reasons.push(format!("spool error: {e}"));
        }
        if let Some(skew_ms) = s.clock_skew_ms {
            reasons.push(format!("clock out of sync with server ({skew_ms} ms skew)"));
        }
        if let Some(why) = &s.os_time_unsynced {
            reasons.push(why.clone());
        }
        if reasons.is_empty() {
            Health::Healthy
        } else {
            Health::Degraded(reasons.join("; "))
        }
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            // The queues outlive a failed run, so a restart carries on
            // with what the producers offered meanwhile.
            let outlet = Arc::clone(&self.outlet);
            let this = Arc::clone(&self);
            let opened = tokio::task::spawn_blocking(move || this.open_spool())
                .await
                .map_err(|e| SubsystemError::new(format!("opening the spool: {e}")))?;
            let (spool, recovery, storage) = opened;
            #[cfg(windows)]
            let native =
                self.native_path
                    .clone()
                    .filter(|_| storage.is_none())
                    .map(|(p, config)| {
                        crate::eventlog::windows::Runtime::new(
                            p,
                            config,
                            Arc::clone(&self.uploader),
                            self.intake(),
                        )
                    });
            if !recovery.damaged.is_empty() {
                tracing::warn!(damaged = ?recovery.damaged, "the event spool had damaged segments; they were cut and the loss is reported");
            }
            if recovery.state == StateStatus::Damaged {
                tracing::error!("the event spool state was damaged; pending events are sent again");
            }
            {
                let mut s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
                s.storage = storage;
                s.state_damaged = recovery.state == StateStatus::Damaged;
            }
            let salt = salt(&self.clock);
            let mut pipeline = Pipeline::new(
                Identity::unenrolled(),
                self.settings,
                spool,
                &recovery,
                salt,
            );
            if let Some(tracker) = self.open_seen_hashes() {
                pipeline = pipeline.with_seen_hashes(tracker);
                pipeline.set_first_seen_ever_full(self.first_seen_ever_full);
            }
            if let Some(sink) = &self.local_sink {
                pipeline = pipeline.with_local_sink(Arc::clone(sink));
            }
            let (stop, stopping) = tokio::sync::watch::channel(false);
            let worker = Worker {
                clock: self.clock.clone(),
                pipeline,
                outlet,
                delivery: Delivery::new(self.delivery),
                uploader: Arc::clone(&self.uploader),
                status: Arc::clone(&self.status),
                stop: stopping,
                jumps: self.clock_jumps.clone(),
                server_time: self.server_time.clone(),
                last_server_time: None,
                time_sync: self.time_sync.clone(),
                last_time_sync: None,
                policy_cache: Arc::clone(&self.policy_cache),
                last_policy_applied: None,
                #[cfg(windows)]
                native,
            };
            let handle = std::thread::Builder::new()
                .name("palisade-events".into())
                .spawn(move || worker.run())
                .map_err(|e| SubsystemError::new(format!("event pipeline thread: {e}")))?;
            ctx.set_ready();
            let mut check = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = ctx.stopped() => break,
                    _ = check.tick() => {
                        if handle.is_finished() {
                            return Err(SubsystemError::new("the event pipeline thread ended unexpectedly"));
                        }
                    }
                }
            }
            stop.send_replace(true);
            let joined = tokio::task::spawn_blocking(move || handle.join()).await;
            match joined {
                Ok(Ok(())) => Ok(()),
                _ => Err(SubsystemError::new(
                    "the event pipeline thread failed while stopping",
                )),
            }
        })
    }
}

/// A per-start salt for event IDs, from the clocks. Event IDs need to be
/// unique, not secret.
fn salt<C: Clock>(clock: &C) -> [u8; 4] {
    let mixed = clock.monotonic().0.rotate_left(17) ^ clock.now_utc().0.cast_unsigned();
    let h = super::chain::chain_value(&mixed.to_le_bytes());
    [h[0], h[1], h[2], h[3]]
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
    use palisade_proto::events::Timestamp;
    use tokio::sync::watch;

    use super::*;

    #[derive(Clone, Debug)]
    struct FixedTestClock {
        utc: i64,
        mono: Arc<std::sync::atomic::AtomicU64>,
    }

    impl Clock for FixedTestClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(self.utc)
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(self.mono.fetch_add(300_000, Ordering::Relaxed))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_cancels_a_stalled_upload_and_replays_durable_events_after_restart() {
        use crate::comms::{
            events::LiveEventUploader,
            transport::{Client, Endpoint, Proxy},
        };
        use crate::pipeline::testing::{at, event};
        use crate::pipeline::upload::RecordingUploader;
        use palisade_proto::events::{EventType, Outcome};
        use tokio::io::AsyncReadExt as _;

        // The local proxy accepts CONNECT but withholds its response. The transport
        // therefore cannot acknowledge this upload before its normal 30s deadline.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let proxy = Proxy::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let first = event(EventType::AgentTamper, Outcome::Info, 0);
        let owner = crate::pipeline::core::EventOwner::of(&first);
        let uploader = Arc::new(LiveEventUploader::new());
        uploader.attach(
            Client::new(
                Endpoint::parse("https://test.invalid").unwrap(),
                Arc::new(tls),
                Some(proxy),
            )
            .with_event_owner(owner),
            tokio::runtime::Handle::current(),
        );
        let clock = FixedTestClock {
            utc: at(1).unix_micros(),
            mono: Arc::new(std::sync::atomic::AtomicU64::new(40_000_000)),
        };
        let dir =
            std::env::temp_dir().join(format!("palisade-pipeline-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pipeline = Arc::new(EventPipeline::new(clock, Some(dir.clone()), uploader));
        let intake = pipeline.intake();
        assert!(intake.offer(first));
        let (ctx, stop) = crate::subsystem::test_context("event-pipeline");
        let running = tokio::spawn(pipeline.run(ctx));
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut prefix = [0; 8];
        tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&prefix, b"CONNECT ");
        // This record is still queued behind the in-flight request when STOP arrives.
        assert!(intake.offer(event(EventType::ProcessCreated, Outcome::Info, 1)));
        stop();
        tokio::time::timeout(crate::subsystem::DEFAULT_STOP_TIMEOUT, running)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let (mut spool, recovered) =
            SegmentSpool::open(FileStorage::open(&dir).unwrap(), SpoolLimits::default()).unwrap();
        assert_eq!(recovered.pending, 2);
        let backend = RecordingUploader::default();
        let mut delivery = Delivery::new(DeliverySettings::default());
        let replay = delivery.pump(&mut spool, &backend, 0);
        assert_eq!(replay.acked.values().sum::<u64>(), 2);
        let mut seq: Vec<_> = backend
            .batches()
            .iter()
            .flat_map(|b| b.events.iter().map(|e| e.seq))
            .collect();
        seq.sort_unstable();
        assert_eq!(seq, [0, 1]);
        drop(spool);
        let (_, recovered) =
            SegmentSpool::open(FileStorage::open(&dir).unwrap(), SpoolLimits::default()).unwrap();
        assert_eq!(recovered.pending, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn server_time_skew_degrades_pipeline_health_and_recovers() {
        let base_utc = 1_764_000_000_000_000i64;
        let clock = FixedTestClock {
            utc: base_utc,
            mono: Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)),
        };
        let (tx, rx) = watch::channel(None);
        let pipeline = Arc::new(
            EventPipeline::new(clock, None, Arc::new(OfflineUploader)).with_server_time(rx),
        );

        let (ready_tx, mut ready_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel(None);
        let (host_tx, _host_rx) = tokio::sync::broadcast::channel(4);
        let ctx = SubsystemContext::new("event-pipeline", ready_tx, stop_rx, host_tx);
        let handle = tokio::spawn(Arc::clone(&pipeline).run(ctx));
        ready_rx.wait_for(|&r| r).await.unwrap();

        // Initially healthy.
        assert_eq!(pipeline.health(), Health::Healthy);

        // Send a server timestamp skewed by 10 minutes (> 5 min threshold).
        let skewed = Timestamp::from_unix_micros(base_utc + 600 * 1_000_000).unwrap();
        tx.send(Some(skewed)).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(pipeline.health(), Health::Degraded(ref msg) if msg.contains("clock out of sync")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("pipeline health should report server clock skew");

        // Send an in-sync server timestamp -> health recovers.
        let in_sync = Timestamp::from_unix_micros(base_utc + 1_000_000).unwrap();
        tx.send(Some(in_sync)).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if pipeline.health() == Health::Healthy {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("pipeline health should recover when clock is back in sync");

        let _ = stop_tx.send(Some(tokio::time::Instant::now()));
        handle.await.unwrap().unwrap();
    }
}
