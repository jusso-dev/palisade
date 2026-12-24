//! The `event-pipeline` subsystem (#63, #197).
//!
//! It opens the spool (on Windows `%ProgramData%\Palisade\spool`, which
//! the installer restricts to SYSTEM; in memory elsewhere, and when that
//! directory cannot be opened, which its health reports), then runs the
//! [`Pipeline`] on a dedicated thread (ADR 0009: no blocking file I/O on
//! the async workers). The thread drains the [`Intake`] queues and syncs
//! the spool on the [`TICK`] budget. A blocking task sends one durable batch
//! through the [`Uploader`] while the thread continues servicing intake.
//! Priority delivery uses [`UPLOAD_INTERVAL`]. On stop it cancels delivery, drains incoming
//! events, flushes aggregates, and syncs the spool for replay on the next run.
//!
//! Producers get an [`Intake`] from [`EventPipeline::intake`] when the
//! host builds them, so they can be constructed before the pipeline runs;
//! events offered before it starts wait in the bounded queues.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::time::{Duration, Instant};

use palisade_core::platform::{Clock, ErrorKind, TimeSync};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp};
use palisade_proto::pki::leaf_key::DeviceSigner;
use tokio::sync::{broadcast, oneshot, watch};

use super::core::{Identity, Pipeline, PipelineSettings, PipelineStats};
use super::crypto::SpoolCipher;
use super::file_sink::LocalEventSink;
use super::intake::{self, Intake, Outlet, WallClock};
use super::seen_hashes::{
    DEFAULT_MAX_SEEN_HASHES, FileSeenHashStore, MemorySeenHashStore, SeenHashTracker,
};
use super::spool::{SegmentSpool, Spool, SpoolLimits, SpoolStats, StateStatus};
use super::storage::{FileStorage, MemoryStorage};
use super::upload::{
    Ack, Batch, Delivery, DeliverySettings, OfflineUploader, Pumped, UploadError, Uploader,
};
use crate::clock::ClockJump;
use crate::control::{HostEvent, SessionChange};
use crate::image::MAX_LOGOFF_FLUSH_TIMEOUT;
use crate::policy_cache::{PolicyCache, Protector};
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

/// The sync budget for non-priority batches.
pub const TICK: Duration = Duration::from_millis(250);
/// Poll granularity on the worker thread so bounded VDI logoff flushes start
/// promptly without delaying normal ticks.
const WORKER_POLL: Duration = Duration::from_millis(25);
/// How often delivery is attempted.
pub const UPLOAD_INTERVAL: Duration = Duration::from_secs(5);
/// How often OS time-service sync status (`w32tm`) is probed (#197).
pub const TIME_SYNC_INTERVAL: Duration = Duration::from_secs(60);

/// Result of a bounded flush-on-logoff attempt for a non-persistent VDI
/// session (#68).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LogoffFlushOutcome {
    /// Number of spooled events acknowledged by the server during the flush.
    pub flushed: u64,
    /// Events still pending in the spool when the bounded flush ended.
    pub remaining: u64,
    /// Whether the flush stopped because the bounded timeout (at most 10 s)
    /// expired before the spool drained.
    pub timed_out: bool,
    /// Whether the upload stopped because the server was offline or throttled.
    pub offline: bool,
}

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
    /// Outcome of the most recent non-persistent VDI flush-on-logoff (#68).
    last_logoff_flush: Option<LogoffFlushOutcome>,
    /// Total number of bounded logoff flushes completed (#68).
    logoff_flushes: u64,
}

/// Enrolled device identity and signing key used for automatic signed
/// `agent.chain_reset` attestations (#63, #197).
#[derive(Clone)]
struct DeviceSigningIdentity {
    tenant: TenantId,
    device: HostId,
    key: Arc<dyn DeviceSigner>,
}

/// The `event-pipeline` subsystem.
pub struct EventPipeline<C> {
    clock: C,
    settings: PipelineSettings,
    limits: SpoolLimits,
    delivery: DeliverySettings,
    dir: Option<PathBuf>,
    #[cfg(test)]
    pub(crate) before_file_append: Option<fn()>,
    #[cfg(windows)]
    native_path: Option<(
        PathBuf,
        tokio::sync::watch::Receiver<crate::config::LoadedConfig>,
    )>,
    uploader: Arc<dyn Uploader>,
    intake: Intake,
    outlet: Arc<Mutex<Outlet>>,
    status: Arc<Mutex<Status>>,
    clock_jumps: Option<tokio::sync::watch::Receiver<Option<ClockJump>>>,
    server_time: Option<tokio::sync::watch::Receiver<Option<Timestamp>>>,
    time_sync: Option<Arc<dyn TimeSync + Send + Sync>>,
    policy_cache: Arc<OnceLock<Arc<PolicyCache>>>,
    device_signer: Arc<Mutex<Option<DeviceSigningIdentity>>>,
    #[cfg(windows)]
    process_tree: Arc<OnceLock<Arc<std::sync::RwLock<crate::telemetry::tree::ProcessTree>>>>,
    #[cfg(windows)]
    decision_feed: Arc<crate::eventlog::ingest::EngineDecisionFeed>,
    #[cfg_attr(not(windows), allow(dead_code))]
    native_rules: Arc<crate::native::events::NativeRules>,
    local_sink: Option<Arc<dyn LocalEventSink>>,
    spool_protector: Option<Arc<dyn Protector>>,
    first_seen_ever_full: bool,
    non_persistent_vdi: bool,
    logoff_flush_timeout: Duration,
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
            #[cfg(test)]
            before_file_append: None,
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
            device_signer: Arc::new(Mutex::new(None)),
            #[cfg(windows)]
            process_tree: Arc::new(OnceLock::new()),
            #[cfg(windows)]
            decision_feed: Arc::new(crate::eventlog::ingest::EngineDecisionFeed::default()),
            native_rules: Arc::default(),
            local_sink: None,
            spool_protector: None,
            first_seen_ever_full: false,
            non_persistent_vdi: false,
            logoff_flush_timeout: MAX_LOGOFF_FLUSH_TIMEOUT,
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
        config: tokio::sync::watch::Receiver<crate::config::LoadedConfig>,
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

    /// Reads `settings.vdi` from the active policy cache so non-persistent VDI
    /// hosts flush buffered audit events on session logoff (#68).
    #[must_use]
    pub fn with_policy_cache(self, cache: Arc<PolicyCache>) -> Self {
        let _ = self.policy_cache.set(cache);
        self
    }

    /// Attaches the [`PolicyCache`] after construction (used by the host when
    /// the cache itself is constructed with [`EventPipeline::policy_sink`]).
    pub fn attach_policy_cache(&self, cache: Arc<PolicyCache>) {
        let _ = self.policy_cache.set(cache);
    }

    /// Supplies the enrolled device identity and signing key so the pipeline
    /// automatically signs an `agent.chain_reset` attestation when initialising
    /// a fresh or damaged event spool (#63, #197).
    pub fn attach_device_signer(
        &self,
        tenant: TenantId,
        device: HostId,
        key: Arc<dyn DeviceSigner>,
    ) {
        *self
            .device_signer
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(DeviceSigningIdentity {
            tenant,
            device,
            key,
        });
    }

    /// Attaches the live process monitor's [`crate::telemetry::tree::ProcessTree`]
    /// so Windows OS event-log records are enriched with process key, ancestry,
    /// and command line (#58).
    #[cfg(windows)]
    pub(crate) fn attach_process_tree(
        &self,
        tree: Arc<std::sync::RwLock<crate::telemetry::tree::ProcessTree>>,
    ) {
        let _ = self.process_tree.set(tree);
    }

    /// The attribution of OS decisions to the policy the agent deployed (#90).
    /// The native policy subsystem fills it.
    #[cfg(windows)]
    #[must_use]
    pub(crate) fn native_rules(&self) -> Arc<crate::native::events::NativeRules> {
        Arc::clone(&self.native_rules)
    }

    /// Returns the bounded feed into which [`crate::telemetry::eval::ExecutionEvaluator`]
    /// records engine decisions for ±2 s OS-native duplicate suppression (#207).
    #[cfg(windows)]
    #[must_use]
    pub(crate) fn engine_decision_feed(&self) -> Arc<crate::eventlog::ingest::EngineDecisionFeed> {
        Arc::clone(&self.decision_feed)
    }

    /// Explicitly marks this host as a non-persistent VDI session so logoff
    /// triggers a bounded flush even when policy does not set `vdi.non_persistent`
    /// (#68).
    #[must_use]
    pub const fn with_non_persistent_vdi(mut self, enabled: bool) -> Self {
        self.non_persistent_vdi = enabled;
        self
    }

    /// Bounds the flush-on-logoff wait duration for non-persistent VDI
    /// sessions. Clamped to `1 ms..=10 s` ([`MAX_LOGOFF_FLUSH_TIMEOUT`]) (#68).
    #[must_use]
    pub fn with_logoff_flush_timeout(mut self, timeout: Duration) -> Self {
        self.logoff_flush_timeout =
            timeout.clamp(Duration::from_millis(1), MAX_LOGOFF_FLUSH_TIMEOUT);
        self
    }

    /// Outcome of the most recent non-persistent VDI flush-on-logoff, if any (#68).
    #[must_use]
    pub fn last_logoff_flush(&self) -> Option<LogoffFlushOutcome> {
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_logoff_flush
    }

    /// Total number of bounded logoff flushes completed (#68).
    #[must_use]
    pub fn logoff_flush_count(&self) -> u64 {
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .logoff_flushes
    }

    fn vdi_flush_budget(&self) -> Option<Duration> {
        if let Some(cache) = self.policy_cache.get() {
            let active = cache.current();
            let snapshot = active.policy();
            if let Some(vdi) = snapshot.policy().document().policy.settings.vdi.as_ref()
                && vdi.non_persistent
            {
                let policy_secs =
                    Duration::from_secs(u64::from(vdi.logoff_flush_timeout_secs.clamp(1, 10)));
                return Some(
                    policy_secs
                        .min(self.logoff_flush_timeout)
                        .min(MAX_LOGOFF_FLUSH_TIMEOUT),
                );
            }
        }
        self.non_persistent_vdi
            .then(|| self.logoff_flush_timeout.min(MAX_LOGOFF_FLUSH_TIMEOUT))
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

    /// A tamper-event sink offering `agent.tamper` priority events to this
    /// pipeline (#220, #222).
    #[must_use]
    pub fn tamper_sink(&self) -> intake::TamperPipelineSink {
        intake::TamperPipelineSink::new(self.intake())
    }

    /// The pipeline's counters.
    #[must_use]
    pub fn stats(&self) -> (PipelineStats, SpoolStats) {
        let s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        (s.pipeline.clone(), s.spool.clone())
    }

    fn open_spool(&self) -> (Box<dyn Spool>, super::spool::Recovery, Option<String>) {
        if let Some(dir) = &self.dir {
            let storage = FileStorage::open(dir);
            #[cfg(test)]
            let storage = storage.map(|mut storage| {
                storage.before_append = self.before_file_append;
                storage
            });
            let opened = storage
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
    fn begin_upload(&mut self, _class: super::segment::Class, _through: u64) {}
    fn finish_upload(&mut self, _handled: Option<u64>) -> Vec<super::spool::Dropped> {
        Vec::new()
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

/// A bounded flush request triggered by session logoff on a non-persistent VDI
/// host (#68).
struct FlushRequest {
    session_id: u32,
    timeout: Duration,
    cancel: watch::Receiver<bool>,
    done: oneshot::Sender<LogoffFlushOutcome>,
}

/// Exactly one owned snapshot can be at the transport. Only the spool worker
/// selects batches, applies acknowledgements and advances the chain.
struct PendingUpload {
    // Shutdown can withdraw a batch still queued on the blocking pool. Once
    // claimed, the transport owns the reply and must settle cancellation.
    queued: Arc<Mutex<Option<UploadJob>>>,
    reply: mpsc::Receiver<UploadReply>,
    bulk_through: Option<u64>,
}

type UploadReply = (Batch, Result<Ack, UploadError>);

struct UploadJob {
    batch: Batch,
    tx: mpsc::SyncSender<UploadReply>,
}

/// The worker thread's state.
struct Worker<C> {
    clock: C,
    pipeline: Pipeline,
    outlet: Arc<Mutex<Outlet>>,
    delivery: Delivery,
    runtime: tokio::runtime::Handle,
    pending: Option<PendingUpload>,
    /// Successful appends at the last bulk window or reconnect ACK. A failed
    /// upload disables size-triggered windows until a scheduled attempt succeeds.
    spooled_at_bulk_window: Option<u64>,
    attachment: Option<(super::core::EventOwner, i64)>,
    last_tick: u64,
    uploader: Arc<dyn Uploader>,
    status: Arc<Mutex<Status>>,
    stop: tokio::sync::watch::Receiver<bool>,
    flush_rx: mpsc::Receiver<FlushRequest>,
    jumps: Option<tokio::sync::watch::Receiver<Option<ClockJump>>>,
    server_time: Option<tokio::sync::watch::Receiver<Option<Timestamp>>>,
    last_server_time: Option<Timestamp>,
    time_sync: Option<Arc<dyn TimeSync + Send + Sync>>,
    last_time_sync: Option<u64>,
    policy_cache: Arc<OnceLock<Arc<PolicyCache>>>,
    last_policy_applied: Option<(u64, Option<Sha256Hex>, Option<TenantId>)>,
    /// Whether the running event settings came from a policy.
    policy_events_applied: bool,
    device_signer: Arc<Mutex<Option<DeviceSigningIdentity>>>,
    pending_chain_reset: Option<(&'static str, Option<u64>)>,
    #[cfg(windows)]
    native: Option<crate::eventlog::windows::Runtime>,
}

impl<C: Clock> Worker<C> {
    fn run(mut self) -> Result<(), SubsystemError> {
        let mut last_upload = 0u64;
        let mut last_priority = 0u64;
        let mut errors_before_drain = self.pipeline.stats().spool_errors;
        let batch_events = self.delivery.batch_events() as u64;
        let priority_interval = u64::try_from(UPLOAD_INTERVAL.as_micros()).unwrap_or(u64::MAX);
        while !self.stopping() {
            errors_before_drain = self.pipeline.stats().spool_errors;
            #[cfg(windows)]
            {
                if let Err(error) = self.pump_native_events() {
                    self.status
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .native_status = Some(format!("native event journal: {error}"));
                    std::thread::sleep(TICK);
                    continue;
                }
                if self.stopping() {
                    break;
                }
            }
            while let Ok(req) = self.flush_rx.try_recv() {
                self.flush_for_logoff(req);
            }
            self.receive_one(WORKER_POLL);
            if self.stopping() {
                break;
            }
            while let Ok(req) = self.flush_rx.try_recv() {
                self.flush_for_logoff(req);
            }
            let mono = self.clock.monotonic().0;
            self.tick_if_due(mono);
            let full_interval =
                u64::try_from(self.uploader.normal_interval().as_micros()).unwrap_or(u64::MAX);
            let normal_due = mono.saturating_sub(last_upload) >= full_interval;
            let priority_due = mono.saturating_sub(last_priority) >= priority_interval;
            let spooled = self.pipeline.stats().spooled;
            let size_due = self
                .spooled_at_bulk_window
                .is_some_and(|start| spooled.saturating_sub(start) >= batch_events);
            if normal_due || size_due || priority_due || self.pending.is_some() {
                if normal_due || priority_due {
                    last_priority = mono;
                }
                if normal_due {
                    last_upload = mono;
                }
                // Open a finite window on time or after a batch of new appends.
                // Size windows neither move the timers nor bypass replay limits.
                let bulk_through = if normal_due || size_due {
                    if self.spooled_at_bulk_window.is_some() {
                        self.spooled_at_bulk_window = Some(spooled);
                    }
                    self.pipeline.spool_mut().head().map(|(seq, _)| seq)
                } else {
                    self.pending.as_ref().and_then(|p| p.bulk_through)
                };
                self.upload(mono, bulk_through, None);
            }
        }
        // A prepared native record owns the next sequence. Finish it before
        // appending the producers' remaining events or applying the upload ACK.
        tracing::info!(
            pending = self.pending_events(),
            upload_pending = self.pending.is_some(),
            "draining event pipeline"
        );
        #[cfg(windows)]
        if let Some(native) = self.native.take() {
            native
                .stop(&mut self.pipeline, self.clock.monotonic().0)
                .map_err(|error| {
                    SubsystemError::new(format!(
                        "stopping with unresolved native event handoff: {error}"
                    ))
                })?;
        }
        while self.receive_one(Duration::ZERO) {}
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
        if let Some(pending) = self.pending.take() {
            // STOP cancels the request. Settle any concurrent evictions before
            // the final loss report, including when the transport disappeared.
            let mut out = Pumped::default();
            pending
                .queued
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            self.complete_upload(pending.reply.recv().ok(), mono, &mut out);
            if !out.dropped.is_empty() {
                self.pipeline.flush(now_ts(&self.clock), mono);
            }
            self.publish(None);
            if let Some(error) = out.spool_error {
                return Err(SubsystemError::new(format!(
                    "settling final upload: {error}"
                )));
            }
        }
        if errors_before_drain != self.pipeline.stats().spool_errors {
            return Err(SubsystemError::new(format!(
                "draining event spool: {}",
                self.pipeline
                    .stats()
                    .last_error
                    .as_deref()
                    .unwrap_or("write failed")
            )));
        }
        let unreported = self.pipeline.unreported_losses();
        if unreported > 0 {
            return Err(SubsystemError::new(format!(
                "{unreported} event losses still unreported"
            )));
        }
        if self.pending_events() > 0
            && let Some(error) = &self
                .status
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .storage
        {
            return Err(SubsystemError::new(error.clone()));
        }
        Ok(())
    }

    fn stopping(&self) -> bool {
        *self.stop.borrow() || self.stop.has_changed().is_err()
    }

    fn receive_one(&mut self, wait: Duration) -> bool {
        let next = self
            .outlet
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv(wait);
        if let Some(event) = next {
            self.sync_owner();
            self.pipeline
                .submit_captured(event, self.clock.monotonic().0);
            true
        } else {
            false
        }
    }

    fn tick_if_due(&mut self, mono: u64) {
        // Leave one receive poll within the batch sync budget.
        let tick = u64::try_from((TICK - WORKER_POLL).as_micros()).unwrap_or(u64::MAX);
        if mono.saturating_sub(self.last_tick) >= tick {
            self.last_tick = mono;
            self.tick(mono);
        }
    }

    /// Drains queued events, syncs the spool, and uploads buffered events for a
    /// non-persistent VDI session logoff within the bounded `req.timeout`
    /// (at most 10 s) (#68).
    fn flush_for_logoff(&mut self, req: FlushRequest) {
        let budget = req.timeout.min(MAX_LOGOFF_FLUSH_TIMEOUT);
        let deadline = Instant::now() + budget;
        // 1. Drain everything currently queued in the intake channels.
        while !self.stopping() && Instant::now() < deadline && self.receive_one(Duration::ZERO) {
            self.tick_if_due(self.clock.monotonic().0);
        }
        let refused = self
            .outlet
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_refused();
        for (class, n) in refused {
            self.pipeline.record_queue_loss(class, n);
        }
        self.sync_owner();
        let mono = self.clock.monotonic().0;
        self.pipeline.flush(now_ts(&self.clock), mono);

        // 2. Upload all classes until drained, offline/throttled, cancelled, or
        //    the bounded deadline expires.
        let mut flushed = 0u64;
        let mut timed_out = false;
        let mut offline = false;
        loop {
            if self.pending_events() == 0 {
                break;
            }
            let cancelled = *req.cancel.borrow()
                || req.cancel.has_changed().is_err()
                || *self.stop.borrow()
                || self.stop.has_changed().is_err();
            if cancelled || Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            let mono = self.clock.monotonic().0;
            let bulk_through = self.pipeline.spool_mut().head().map(|(seq, _)| seq);
            if let Some(pumped) = self.upload(mono, bulk_through, Some(&req.cancel)) {
                flushed = flushed.saturating_add(pumped.acked.values().copied().sum::<u64>());
                if *req.cancel.borrow() || Instant::now() >= deadline {
                    timed_out = self.pending_events() > 0;
                    break;
                }
                if pumped.offline || pumped.throttled.is_some() || pumped.spool_error.is_some() {
                    offline = true;
                    break;
                }
                if self.pending_events() == 0 {
                    break;
                }
            }
            self.receive_one(WORKER_POLL.min(deadline.saturating_duration_since(Instant::now())));
            self.tick_if_due(self.clock.monotonic().0);
        }
        let outcome = LogoffFlushOutcome {
            flushed,
            remaining: self.pending_events(),
            timed_out,
            offline,
        };
        tracing::info!(
            session_id = req.session_id,
            flushed = outcome.flushed,
            remaining = outcome.remaining,
            timed_out = outcome.timed_out,
            offline = outcome.offline,
            "completed bounded non-persistent VDI flush-on-logoff"
        );
        {
            let mut s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
            s.last_logoff_flush = Some(outcome);
            s.logoff_flushes = s.logoff_flushes.saturating_add(1);
        }
        self.publish(Some(offline));
        let _ = req.done.send(outcome);
    }

    #[cfg(windows)]
    fn pump_native_events(&mut self) -> std::io::Result<()> {
        if self.native.is_none() {
            return Ok(());
        }
        self.sync_owner();
        if let Some(native) = &mut self.native {
            let stop = &self.stop;
            let detail = native.pump(
                &mut self.pipeline,
                self.clock.now_utc().0,
                self.clock.monotonic().0,
                || *stop.borrow() || stop.has_changed().is_err(),
            )?;
            self.status
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .native_status = detail;
        }
        Ok(())
    }

    fn pending_events(&self) -> u64 {
        self.pipeline.spool_stats().pending.values().copied().sum()
    }

    fn sync_owner(&mut self) {
        self.pipeline.set_owner(
            self.uploader
                .event_owner()
                .unwrap_or(super::core::EventOwner::UNENROLLED),
        );
        self.maybe_emit_chain_reset(now_ts(&self.clock), self.clock.monotonic().0);
    }

    fn maybe_emit_chain_reset(&mut self, now: Timestamp, mono: u64) {
        let Some((reason, previous_seq)) = self.pending_chain_reset else {
            return;
        };
        let signer = self
            .device_signer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(signer) = signer else {
            return;
        };
        self.pending_chain_reset = None;
        self.pipeline.set_owner(super::core::EventOwner {
            tenant: signer.tenant,
            device: signer.device,
        });
        if let Err(error) = self.pipeline.emit_chain_reset_with(
            reason,
            previous_seq,
            signer.key.as_ref(),
            now,
            mono,
        ) {
            tracing::warn!(%error, reason, "failed to emit signed agent.chain_reset attestation");
        }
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
            self.pipeline.apply_clock_jump(skew_ms);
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
        // The pseudonyms are salted with the tenant, which is not known until
        // the enrolled client attaches: usually after the policy loaded.
        let tenant = self.uploader.event_owner().map(|o| o.tenant);
        let key = (active.policy_version(), active.bundle_sha256(), tenant);
        if self.last_policy_applied == Some(key) {
            return;
        }
        self.last_policy_applied = Some(key);
        let snap = active.policy();
        let doc = snap.policy().document();
        // Only override startup settings when the policy explicitly carries an
        // `events` settings block, or to end the settings an earlier one set.
        if doc.policy.settings.events.is_some() || self.policy_events_applied {
            self.policy_events_applied = doc.policy.settings.events.is_some();
            let salt = tenant.map_or_else(String::new, |t| t.0.to_string());
            self.pipeline.apply_policy(doc, salt, now, mono);
        }
    }

    fn complete_upload(
        &mut self,
        reply: Option<(Batch, Result<Ack, UploadError>)>,
        mono: u64,
        out: &mut Pumped,
    ) -> bool {
        let progress = if let Some((batch, reply)) = reply {
            self.delivery
                .finish_batch(self.pipeline.spool_mut(), &batch, reply, mono, out)
        } else {
            self.delivery.disconnected();
            out.offline = true;
            out.dropped = self.pipeline.spool_mut().finish_upload(None);
            false
        };
        for d in &out.dropped {
            self.pipeline.spool_dropped(d);
        }
        if !progress {
            self.spooled_at_bulk_window = None;
        } else if self.spooled_at_bulk_window.is_none() && out.acked.values().any(|n| *n > 0) {
            self.spooled_at_bulk_window = Some(self.pipeline.stats().spooled);
        }
        let rejected = out.rejected.values().copied().sum::<u64>();
        if rejected > 0 {
            let mut s = self.status.lock().unwrap_or_else(PoisonError::into_inner);
            s.rejected = s.rejected.saturating_add(rejected);
        }
        progress
    }

    fn upload(
        &mut self,
        mono: u64,
        bulk_through: Option<u64>,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> Option<Pumped> {
        let mut out = Pumped::default();
        if let Some(pending) = &mut self.pending {
            pending.bulk_through = bulk_through;
            let reply = match pending.reply.try_recv() {
                Ok(reply) => Some(reply),
                Err(mpsc::TryRecvError::Empty) => return None,
                Err(mpsc::TryRecvError::Disconnected) => None,
            };
            self.pending = None;
            if !self.complete_upload(reply, mono, &mut out) {
                self.publish(Some(out.offline));
                return Some(out);
            }
        }
        // A detach/re-enrol between normal windows can happen without a
        // failed request. Require a fresh ACK on the new attachment.
        let attachment = self.uploader.event_owner_since();
        if self.attachment != attachment {
            self.delivery.disconnected();
            self.attachment = attachment;
        }
        let cancel = cancel.unwrap_or(&self.stop);
        if !*cancel.borrow()
            && cancel.has_changed().is_ok()
            && let Some(batch) =
                self.delivery
                    .next_batch(self.pipeline.spool_mut(), mono, bulk_through, &mut out)
        {
            let uploader = Arc::clone(&self.uploader);
            let (tx, reply) = mpsc::sync_channel(1);
            let mut cancel = cancel.clone();
            let queued = Arc::new(Mutex::new(Some(UploadJob { batch, tx })));
            let job = Arc::clone(&queued);
            self.runtime.spawn_blocking(move || {
                let job = job.lock().unwrap_or_else(PoisonError::into_inner).take();
                let Some(UploadJob { batch, tx }) = job else {
                    return;
                };
                let result = uploader.upload_cancellable(&batch, &mut cancel);
                let _ = tx.send((batch, result));
            });
            self.pending = Some(PendingUpload {
                queued,
                reply,
                bulk_through,
            });
        }
        if out.spool_error.is_some() {
            self.spooled_at_bulk_window = None;
        }
        self.publish(Some(out.offline));
        Some(out)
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

    // Producers have stopped. Give their accepted backlog the remaining host
    // budget to reach durable storage, including the final ACK and loss report.
    fn stop_timeout(&self) -> Duration {
        crate::host::STOP_BUDGET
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
                "{} events discarded by the agent (reported in agent.dropped)",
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
                            Arc::clone(&self.process_tree),
                            Arc::clone(&self.decision_feed),
                            Arc::clone(&self.native_rules),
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
            let pending_chain_reset = if recovery.state == StateStatus::Damaged {
                Some(("spool_damaged", recovery.head.map(|(seq, _)| seq)))
            } else if pipeline.chainer_head().is_none() {
                Some(("initial_start", None))
            } else {
                None
            };
            let (stop, stopping) = tokio::sync::watch::channel(false);
            let (flush_tx, flush_rx) = mpsc::sync_channel::<FlushRequest>(4);
            let worker = Worker {
                clock: self.clock.clone(),
                pipeline,
                outlet,
                delivery: Delivery::new(self.delivery),
                runtime: tokio::runtime::Handle::current(),
                pending: None,
                spooled_at_bulk_window: Some(0),
                attachment: None,
                last_tick: self.clock.monotonic().0,
                uploader: Arc::clone(&self.uploader),
                status: Arc::clone(&self.status),
                stop: stopping.clone(),
                flush_rx,
                jumps: self.clock_jumps.clone(),
                server_time: self.server_time.clone(),
                last_server_time: None,
                time_sync: self.time_sync.clone(),
                last_time_sync: None,
                policy_cache: Arc::clone(&self.policy_cache),
                last_policy_applied: None,
                policy_events_applied: false,
                device_signer: Arc::clone(&self.device_signer),
                pending_chain_reset,
                #[cfg(windows)]
                native,
            };
            let (finished, mut result) = oneshot::channel();
            std::thread::Builder::new()
                .name("palisade-events".into())
                .spawn(move || {
                    let _ = finished.send(worker.run());
                })
                .map_err(|e| SubsystemError::new(format!("event pipeline thread: {e}")))?;
            let mut host_events = ctx.host_events();
            let mut host_events_open = true;
            ctx.set_ready();
            loop {
                tokio::select! {
                    _ = ctx.stopped() => break,
                    event = host_events.recv(), if host_events_open => match event {
                        Ok(HostEvent::Session {
                            change: SessionChange::Logoff | SessionChange::Terminate,
                            session_id,
                        }) => {
                            if let Some(budget) = self.vdi_flush_budget() {
                                let (cancel_tx, cancel_rx) = watch::channel(false);
                                let (done_tx, done_rx) = oneshot::channel();
                                let req = FlushRequest {
                                    session_id,
                                    timeout: budget,
                                    cancel: cancel_rx,
                                    done: done_tx,
                                };
                                if flush_tx.try_send(req).is_ok() {
                                    let mut stop_watch = stopping.clone();
                                    tokio::spawn(async move {
                                        tokio::select! {
                                            _ = done_rx => {}
                                            _ = tokio::time::sleep(budget) => {
                                                cancel_tx.send_replace(true);
                                            }
                                            _ = stop_watch.wait_for(|&s| s) => {
                                                cancel_tx.send_replace(true);
                                            }
                                        }
                                    });
                                }
                            }
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            host_events_open = false;
                        }
                    },
                    _ = &mut result => {
                        return Err(SubsystemError::new("the event pipeline thread ended unexpectedly"));
                    }
                }
            }
            drop(flush_tx);
            self.intake.close().await;
            stop.send_replace(true);
            result.await.map_err(|_| {
                SubsystemError::new("the event pipeline thread failed while stopping")
            })?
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

    #[tokio::test]
    async fn a_policy_without_event_settings_ends_the_previous_filter() {
        use crate::pipeline::testing::{at, event};
        use crate::policy_cache::tests::{activate_edited, live_cache};
        use crate::supervisor::{RestartPolicy, Supervisor};
        use palisade_proto::events::{EventType, Outcome};

        let (_dir, cache) = live_cache("event-settings");
        activate_edited(&cache, 1, |doc| {
            doc.policy.settings.events = Some(palisade_policy::model::EventSettings {
                disabled_types: vec!["process.created".into()],
                ..Default::default()
            });
        });
        let clock = FixedTestClock {
            utc: at(1).unix_micros(),
            mono: Arc::new(std::sync::atomic::AtomicU64::new(40_000_000)),
        };
        let pipeline = Arc::new(
            EventPipeline::new(clock, None, Arc::new(OfflineUploader))
                .with_policy_cache(Arc::clone(&cache)),
        );
        let running = Supervisor::new(
            vec![
                Arc::new(crate::host::ConfigSubsystem::new(Default::default())),
                pipeline.clone(),
            ],
            RestartPolicy::default(),
        )
        .unwrap()
        .start();
        let started = event(EventType::ProcessCreated, Outcome::Info, 1);
        let class = crate::pipeline::aggregate::classify(&started);
        let offer_until = async |done: &dyn Fn(&PipelineStats, &SpoolStats) -> bool| {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let (stats, spool) = pipeline.stats();
                    if done(&stats, &spool) {
                        break;
                    }
                    let _ = pipeline.intake().offer(started.clone());
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
        };
        offer_until(&|stats, _| stats.filtered > 0)
            .await
            .expect("the first policy filters process starts");
        let kept = |spool: &SpoolStats| spool.pending.get(&class).copied().unwrap_or(0);
        let before = kept(&pipeline.stats().1);
        activate_edited(&cache, 2, |_| {});
        offer_until(&|_, spool| kept(spool) > before)
            .await
            .expect("a policy that no longer filters process starts keeps them");
        running.shutdown(crate::host::STOP_BUDGET).await;
    }

    /// An uploader that takes everything, for an owner that can attach late.
    #[derive(Debug, Default)]
    struct OwnedUploader {
        owner: Mutex<Option<crate::pipeline::core::EventOwner>>,
        sent: crate::pipeline::upload::RecordingUploader,
    }

    impl Uploader for OwnedUploader {
        fn event_owner(&self) -> Option<crate::pipeline::core::EventOwner> {
            *self.owner.lock().unwrap()
        }
        fn upload(&self, batch: &Batch) -> Result<Ack, UploadError> {
            self.sent.upload(batch)
        }
    }

    impl OwnedUploader {
        /// Offers `event` until an upload satisfies `wanted`, and returns it.
        async fn sent_event(
            &self,
            pipeline: &EventPipeline<FixedTestClock>,
            event: &palisade_proto::events::Event,
            wanted: impl Fn(&palisade_proto::events::Event) -> bool,
        ) -> palisade_proto::events::Event {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let found = self
                        .sent
                        .batches()
                        .iter()
                        .flat_map(|b| &b.events)
                        .map(|r| std::str::from_utf8(&r.payload).unwrap())
                        .map(|text| palisade_proto::events::Event::from_json(text).unwrap())
                        .find(|e| e.event_type == event.event_type && wanted(e));
                    if let Some(found) = found {
                        return found;
                    }
                    let _ = pipeline.intake().offer(event.clone());
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the event is uploaded")
        }
    }

    fn supervised(
        pipeline: &Arc<EventPipeline<FixedTestClock>>,
    ) -> crate::supervisor::SupervisorHandle {
        crate::supervisor::Supervisor::new(
            vec![
                Arc::new(crate::host::ConfigSubsystem::new(Default::default())),
                pipeline.clone(),
            ],
            crate::supervisor::RestartPolicy::default(),
        )
        .unwrap()
        .start()
    }

    fn test_clock() -> FixedTestClock {
        FixedTestClock {
            utc: crate::pipeline::testing::at(0).unix_micros(),
            mono: Arc::new(std::sync::atomic::AtomicU64::new(40_000_000)),
        }
    }

    /// A jump says how far the clock moved, not how far it is from the
    /// server: a clock that was just put right must not have its events
    /// dated by the size of the correction.
    #[tokio::test]
    async fn a_clock_jump_alone_does_not_redate_events() {
        use crate::pipeline::testing::{at, event};
        use palisade_proto::events::{EventType, Outcome};

        let (jumped, jumps) = watch::channel(None);
        jumped
            .send(Some(ClockJump {
                before: UtcTime(at(-86_400).unix_micros()),
                after: UtcTime(at(0).unix_micros()),
                skew_micros: 86_400_000_000,
            }))
            .unwrap();
        let uploader = Arc::new(OwnedUploader::default());
        let pipeline = Arc::new(
            EventPipeline::new(test_clock(), None, uploader.clone()).with_clock_jumps(jumps),
        );
        let running = supervised(&pipeline);
        let tamper = event(EventType::AgentTamper, Outcome::Info, 5);
        let sent = uploader
            .sent_event(&pipeline, &tamper, |e| !e.clock_synced)
            .await;
        running.shutdown(crate::host::STOP_BUDGET).await;
        assert_eq!(sent.ts, at(5));
        assert_eq!(sent.time_source, None);
    }

    /// The policy is usually loaded before the enrolled client attaches. A
    /// user's pseudonym must not depend on which came first.
    #[tokio::test]
    async fn username_pseudonyms_do_not_depend_on_when_the_client_attaches() {
        use crate::pipeline::testing::event;
        use crate::policy_cache::tests::{activate_edited, live_cache};
        use palisade_proto::events::{EventType, Name, Outcome, User};

        let mut tamper = event(EventType::AgentTamper, Outcome::Info, 5);
        let owner = crate::pipeline::core::EventOwner::of(&tamper);
        let mut names = Vec::new();
        for attached_first in [true, false] {
            let (_dir, cache) = live_cache("pseudonyms");
            activate_edited(&cache, 1, |doc| {
                doc.policy.settings.events = Some(palisade_policy::model::EventSettings {
                    hash_usernames: true,
                    ..Default::default()
                });
            });
            let uploader = Arc::new(OwnedUploader::default());
            if attached_first {
                *uploader.owner.lock().unwrap() = Some(owner);
            }
            let pipeline = Arc::new(
                EventPipeline::new(test_clock(), None, uploader.clone()).with_policy_cache(cache),
            );
            let running = supervised(&pipeline);
            let hashed = |e: &palisade_proto::events::Event| {
                e.user
                    .as_ref()
                    .and_then(|u| u.name.as_ref())
                    .is_some_and(|n| !n.as_str().starts_with("user-"))
            };
            tamper.user = Some(User {
                name: Name::new("user-before").ok(),
                ..User::default()
            });
            uploader.sent_event(&pipeline, &tamper, hashed).await;
            let before = uploader.sent.batches().len();
            *uploader.owner.lock().unwrap() = Some(owner);
            // Two more ticks have run once two more batches are out.
            tamper.user = Some(User {
                name: Name::new("user-after").ok(),
                ..User::default()
            });
            tokio::time::timeout(Duration::from_secs(10), async {
                while uploader.sent.batches().len() < before + 3 {
                    let _ = pipeline.intake().offer(tamper.clone());
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            let last = uploader.sent.batches().pop().unwrap().events.pop().unwrap();
            let last = palisade_proto::events::Event::from_json(
                std::str::from_utf8(&last.payload).unwrap(),
            )
            .unwrap();
            running.shutdown(crate::host::STOP_BUDGET).await;
            names.push(last.user.unwrap().name.unwrap());
        }
        assert_eq!(names[0], names[1]);
    }

    #[test]
    fn stop_cancels_a_stalled_upload_and_replays_durable_events_after_restart() {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(stop_with_backlog());
    }

    async fn stop_with_backlog() {
        use crate::comms::{
            events::LiveEventUploader,
            transport::{Client, Endpoint, Proxy},
        };
        use crate::pipeline::testing::{at, event};
        use crate::pipeline::upload::RecordingUploader;
        use crate::supervisor::{RestartPolicy, StopOutcome, Supervisor};
        use palisade_proto::events::{EventType, Outcome};
        use tokio::io::AsyncReadExt as _;

        // Gate one real file append so both intake queues still contain an
        // accepted event when the supervisor requests STOP.
        static GATE: Mutex<Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);
        // The local proxy accepts CONNECT but withholds its response. The transport
        // therefore cannot acknowledge this upload before its normal 30s deadline.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let proxy = Proxy::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            crate::comms::tls::ring_provider(),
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
        let mut pipeline = EventPipeline::new(clock, Some(dir.clone()), uploader);
        pipeline.before_file_append = Some(|| {
            let gate = GATE.lock().unwrap().take();
            if let Some((entered, release)) = gate {
                let _ = entered.send(());
                let _ = release.recv();
            }
        });
        let (intake, outlet) = intake::channel(1, 1);
        pipeline.intake = intake.with_uploader(Arc::clone(&pipeline.uploader));
        pipeline.outlet = Arc::new(Mutex::new(outlet));
        let pipeline = Arc::new(pipeline);
        let intake = pipeline.intake();
        let bulk = event(EventType::ProcessCreated, Outcome::Info, 1);
        assert!(intake.offer(bulk.clone()));
        assert!(!intake.offer(bulk), "full bulk queue refuses the offer");
        assert!(
            intake.offer(first.clone()),
            "priority queue has its own capacity"
        );
        let supervisor = Supervisor::new(
            vec![
                Arc::new(crate::host::ConfigSubsystem::new(Default::default())),
                pipeline.clone(),
            ],
            RestartPolicy::default(),
        )
        .unwrap()
        .start();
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
        // A new priority event and the queued bulk event reach the synced
        // spool even while the proxy withholds its CONNECT response.
        assert!(intake.offer(first));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let (stats, spool) = pipeline.stats();
                if spool.total_pending() == 4 && spool.unsynced == 0 {
                    assert_eq!(stats.lost, 1);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        // Inventory and OS work can still occupy the bounded blocking pool
        // after their subsystem stops. This job takes the slot as soon as
        // the in-flight CONNECT is cancelled.
        let (release_pool, busy) = mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || busy.recv());
        let (entered, writing) = oneshot::channel();
        let (release_write, blocked) = mpsc::channel();
        *GATE.lock().unwrap() = Some((entered, blocked));
        assert!(intake.offer(event(EventType::ProcessCreated, Outcome::Info, 2)));
        tokio::time::timeout(Duration::from_secs(2), writing)
            .await
            .unwrap()
            .unwrap();
        assert!(intake.offer(event(EventType::AgentTamper, Outcome::Info, 3)));
        assert!(intake.offer(event(EventType::ProcessCreated, Outcome::Info, 4)));
        let stopping = tokio::spawn(supervisor.shutdown(crate::host::STOP_BUDGET));
        // Cancellation closes the CONNECT even while the writer is blocked.
        tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut Vec::new()))
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(crate::subsystem::DEFAULT_STOP_TIMEOUT + WORKER_POLL).await;
        assert!(
            FileStorage::open(&dir).is_err(),
            "worker still owns the spool"
        );
        assert!(!stopping.is_finished(), "stop must await durable drain");
        release_write.send(()).unwrap();
        let report = tokio::time::timeout(Duration::from_secs(3), stopping)
            .await
            .unwrap()
            .unwrap();
        drop(release_pool);
        let _ = blocker.await.unwrap();
        assert_eq!(report.outcomes[0], ("event-pipeline", StopOutcome::Clean));
        let (stats, stored) = pipeline.stats();
        assert_eq!((stats.lost, stats.spooled, stored.unsynced), (1, 7, 0));

        let (mut spool, recovered) =
            SegmentSpool::open(FileStorage::open(&dir).unwrap(), SpoolLimits::default()).unwrap();
        assert!(recovered.damaged.is_empty());
        assert_eq!(recovered.pending, 7);
        let backend = RecordingUploader::default();
        let mut delivery = Delivery::new(DeliverySettings::default());
        let replay = delivery.pump(&mut spool, &backend, 0);
        assert_eq!(replay.acked.values().sum::<u64>(), 7);
        let batches = backend.batches();
        assert_eq!(batches[0].class, super::super::segment::Class::Security);
        let mut events: Vec<_> = batches
            .iter()
            .flat_map(|b| &b.events)
            .map(|r| {
                palisade_proto::events::Event::from_json(std::str::from_utf8(&r.payload).unwrap())
                    .unwrap()
            })
            .collect();
        events.sort_by_key(|e| e.seq);
        assert!(crate::pipeline::chain::verify(None, &events));
        // All six accepted offers survive, including the in-flight batch.
        let mut offers: Vec<_> = events
            .iter()
            .filter(|e| e.event_type != EventType::AgentDropped)
            .map(|e| (e.ts, e.event_type))
            .collect();
        offers.sort_by_key(|(ts, _)| *ts);
        assert_eq!(
            offers,
            [
                (at(0), EventType::AgentTamper),
                (at(0), EventType::AgentTamper),
                (at(1), EventType::ProcessCreated),
                (at(2), EventType::ProcessCreated),
                (at(3), EventType::AgentTamper),
                (at(4), EventType::ProcessCreated),
            ]
        );
        let reports: Vec<_> = events
            .iter()
            .filter(|e| e.event_type == EventType::AgentDropped)
            .collect();
        assert_eq!(reports.len(), 1);
        let report = reports[0].agent.as_ref().unwrap();
        assert_eq!(report.dropped_count, Some(1));
        assert_eq!(
            report.losses.as_slice()[0].reason,
            palisade_proto::events::LossReason::QueueFull
        );
        drop(spool);
        let (_, recovered) =
            SegmentSpool::open(FileStorage::open(&dir).unwrap(), SpoolLimits::default()).unwrap();
        assert_eq!(recovered.pending, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stop_withdraws_queued_upload_before_blocking_pool_resumes() {
        use crate::pipeline::testing::{at, event};
        use crate::pipeline::upload::RecordingUploader;
        use palisade_proto::events::{EventType, Outcome};

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                let backend = Arc::new(RecordingUploader::default());
                let pipeline = Arc::new(
                    EventPipeline::new(
                        FixedTestClock {
                            utc: at(1).unix_micros(),
                            mono: Arc::default(),
                        },
                        None,
                        backend.clone(),
                    )
                    .with_delivery(DeliverySettings {
                        batch_events: 1,
                        ..Default::default()
                    }),
                );
                let (ready, mut started) = watch::channel(false);
                let (stop, stopping) = watch::channel(None);
                let (host, _) = broadcast::channel(1);
                let ctx = SubsystemContext::new("event-pipeline", ready, stopping, host);
                let run = tokio::spawn(pipeline.clone().run(ctx));
                started.wait_for(|&r| r).await.unwrap();

                let (release, busy) = mpsc::channel::<()>();
                let (entered, occupied) = oneshot::channel();
                let blocker = tokio::task::spawn_blocking(move || {
                    let _ = entered.send(());
                    let _ = busy.recv();
                });
                occupied.await.unwrap();
                let marker = event(EventType::AgentTamper, Outcome::Info, 1);
                assert!(pipeline.intake().offer(marker.clone()));
                assert!(pipeline.intake().offer(marker));
                // Processing the second event proves the first batch was dispatched.
                tokio::time::timeout(Duration::from_secs(2), async {
                    while pipeline.stats().0.spooled < 2 {
                        tokio::time::sleep(WORKER_POLL).await;
                    }
                })
                .await
                .unwrap();
                stop.send_replace(Some(tokio::time::Instant::now()));
                tokio::time::timeout(Duration::from_secs(2), run)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                drop(release);
                blocker.await.unwrap();
                // Queue a fence behind the withdrawn upload before checking receipts.
                tokio::task::spawn_blocking(|| {}).await.unwrap();
                assert!(backend.batches().is_empty());
                assert_eq!(pipeline.stats().1.total_pending(), 2);
            });
    }

    #[tokio::test]
    async fn failed_final_checkpoint_returns_stop_error() {
        use crate::pipeline::testing::{TrialDir, at, event};
        use palisade_proto::events::{EventType, Outcome};
        let dir = TrialDir(
            std::env::temp_dir().join(format!("palisade-final-checkpoint-{}", std::process::id())),
        );
        std::fs::create_dir_all(dir.0.join("spool.state.tmp")).unwrap();
        let worker = Arc::new(EventPipeline::new(
            FixedTestClock {
                utc: at(1).unix_micros(),
                mono: Arc::default(),
            },
            Some(dir.0.clone()),
            Arc::new(OfflineUploader),
        ));
        assert!(
            worker
                .intake()
                .offer(event(EventType::ProcessCreated, Outcome::Info, 1))
        );
        let (ctx, stop) = crate::subsystem::test_context("event-pipeline");
        stop();
        let error = worker.run(ctx).await.unwrap_err();
        assert!(error.message().contains("draining event spool"), "{error}");
        let (_, recovery) =
            SegmentSpool::open(FileStorage::open(&dir.0).unwrap(), SpoolLimits::default()).unwrap();
        assert!(recovery.pending >= 1);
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

    #[derive(Debug)]
    struct SlowIntervalUploader {
        inner: crate::pipeline::upload::RecordingUploader,
        interval: Duration,
    }

    impl Uploader for SlowIntervalUploader {
        fn upload(
            &self,
            batch: &crate::pipeline::upload::Batch,
        ) -> Result<crate::pipeline::upload::Ack, crate::pipeline::upload::UploadError> {
            self.inner.upload(batch)
        }

        fn normal_interval(&self) -> Duration {
            self.interval
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_batch_opens_early_and_failed_upload_waits_for_normal_retry() {
        use crate::pipeline::testing::{at, event};
        use crate::pipeline::upload::Scripted;
        use palisade_proto::events::{EventType, Outcome};

        async fn wait_for(ready: impl Fn() -> bool) {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !ready() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }

        let uploader = Arc::new(SlowIntervalUploader {
            inner: Default::default(),
            interval: Duration::from_secs(3600),
        });
        uploader.inner.script([Scripted::Fail]);
        let clock = FixedTestClock {
            utc: at(10).unix_micros(),
            mono: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let pipe = Arc::new(
            EventPipeline::new(clock.clone(), None, uploader.clone()).with_delivery(
                DeliverySettings {
                    batch_events: 4,
                    ..Default::default()
                },
            ),
        );
        let (ctx, control) = SubsystemContext::for_test();
        let worker = tokio::spawn(pipe.clone().run(ctx));
        control.wait_ready().await;
        let offer = |i| {
            assert!(
                pipe.intake()
                    .offer(event(EventType::ProcessCreated, Outcome::Info, i))
            );
        };
        let settled = |spooled, pending| {
            let (stats, spool) = pipe.stats();
            stats.spooled == spooled && spool.total_pending() == pending
        };
        for i in 0..3 {
            offer(i);
        }
        wait_for(|| settled(3, 3)).await;
        assert!(uploader.inner.batches().is_empty());
        offer(3);
        wait_for(|| uploader.inner.batches().len() == 1).await;
        for i in 4..14 {
            offer(i);
        }
        wait_for(|| settled(14, 14)).await;
        assert_eq!(uploader.inner.batches().len(), 1);
        clock.mono.fetch_add(3_600_000_000, Ordering::Relaxed);
        wait_for(|| settled(14, 0)).await;
        for i in 14..18 {
            offer(i);
        }
        wait_for(|| settled(18, 0)).await;
        control.stop();
        worker.await.unwrap().unwrap();
    }

    #[derive(Debug)]
    struct StallingUploader;

    impl Uploader for StallingUploader {
        fn upload(
            &self,
            _batch: &crate::pipeline::upload::Batch,
        ) -> Result<crate::pipeline::upload::Ack, crate::pipeline::upload::UploadError> {
            Err(crate::pipeline::upload::UploadError::Offline)
        }

        fn upload_cancellable(
            &self,
            _batch: &crate::pipeline::upload::Batch,
            stop: &mut watch::Receiver<bool>,
        ) -> Result<crate::pipeline::upload::Ack, crate::pipeline::upload::UploadError> {
            while !*stop.borrow() && stop.has_changed().is_ok() {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(crate::pipeline::upload::UploadError::Offline)
        }

        fn normal_interval(&self) -> Duration {
            Duration::from_secs(3600)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_persistent_vdi_logoff_flushes_buffered_events_immediately() {
        use crate::pipeline::testing::{at, event};
        use palisade_proto::events::{EventType, Outcome};

        let uploader = Arc::new(SlowIntervalUploader {
            inner: crate::pipeline::upload::RecordingUploader::default(),
            interval: Duration::from_secs(3600),
        });
        let clock = FixedTestClock {
            utc: at(10).unix_micros(),
            mono: Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)),
        };
        let pipeline = Arc::new(
            EventPipeline::new(clock, None, Arc::clone(&uploader) as Arc<dyn Uploader>)
                .with_non_persistent_vdi(true)
                .with_logoff_flush_timeout(Duration::from_secs(60)), // clamped to 10 s
        );
        assert_eq!(pipeline.vdi_flush_budget(), Some(MAX_LOGOFF_FLUSH_TIMEOUT));

        let intake = pipeline.intake();
        for i in 0..3 {
            assert!(intake.offer(event(EventType::ProcessCreated, Outcome::Info, i)));
        }

        let (ready_tx, mut ready_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel(None);
        let (host_tx, _host_rx) = broadcast::channel(8);
        let ctx = SubsystemContext::new("event-pipeline", ready_tx, stop_rx, host_tx.clone());
        let handle = tokio::spawn(Arc::clone(&pipeline).run(ctx));
        ready_rx.wait_for(|&r| r).await.unwrap();

        // Publish VDI session logoff; events should flush immediately without
        // waiting for the 1-hour normal upload interval.
        host_tx
            .send(HostEvent::Session {
                change: SessionChange::Logoff,
                session_id: 7,
            })
            .unwrap();

        let outcome = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(outcome) = pipeline.last_logoff_flush() {
                    return outcome;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("non-persistent VDI logoff should trigger an immediate flush");

        assert_eq!(outcome.flushed, 3);
        assert_eq!(outcome.remaining, 0);
        assert!(!outcome.timed_out);
        assert!(!outcome.offline);
        assert_eq!(pipeline.logoff_flush_count(), 1);
        let uploaded: usize = uploader
            .inner
            .batches()
            .iter()
            .map(|b| b.events.len())
            .sum();
        assert_eq!(uploaded, 3);

        let _ = stop_tx.send(Some(tokio::time::Instant::now()));
        handle.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_persistent_vdi_logoff_flush_is_bounded_when_upload_stalls() {
        use crate::pipeline::testing::{at, event};
        use palisade_proto::events::{EventType, Outcome};

        let clock = FixedTestClock {
            utc: at(20).unix_micros(),
            mono: Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)),
        };
        let pipeline = Arc::new(
            EventPipeline::new(clock, None, Arc::new(StallingUploader))
                .with_non_persistent_vdi(true)
                .with_logoff_flush_timeout(Duration::from_millis(150)),
        );
        let intake = pipeline.intake();
        assert!(intake.offer(event(EventType::ProcessCreated, Outcome::Info, 1)));

        let (ready_tx, mut ready_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel(None);
        let (host_tx, _host_rx) = broadcast::channel(8);
        let ctx = SubsystemContext::new("event-pipeline", ready_tx, stop_rx, host_tx.clone());
        let handle = tokio::spawn(Arc::clone(&pipeline).run(ctx));
        ready_rx.wait_for(|&r| r).await.unwrap();

        let started = Instant::now();
        host_tx
            .send(HostEvent::Session {
                change: SessionChange::Logoff,
                session_id: 9,
            })
            .unwrap();

        let outcome = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(outcome) = pipeline.last_logoff_flush() {
                    return outcome;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("stalled upload must stop at the bounded logoff flush timeout");

        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(outcome.flushed, 0);
        assert!(outcome.remaining >= 1);
        assert!(outcome.timed_out);

        let _ = stop_tx.send(Some(tokio::time::Instant::now()));
        handle.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn persistent_host_ignores_logoff_flush_trigger() {
        let clock = FixedTestClock {
            utc: 1_764_000_000_000_000,
            mono: Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)),
        };
        let pipeline = Arc::new(EventPipeline::new(clock, None, Arc::new(OfflineUploader)));
        assert_eq!(pipeline.vdi_flush_budget(), None);

        let (ready_tx, mut ready_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel(None);
        let (host_tx, _host_rx) = broadcast::channel(8);
        let ctx = SubsystemContext::new("event-pipeline", ready_tx, stop_rx, host_tx.clone());
        let handle = tokio::spawn(Arc::clone(&pipeline).run(ctx));
        ready_rx.wait_for(|&r| r).await.unwrap();

        host_tx
            .send(HostEvent::Session {
                change: SessionChange::Logoff,
                session_id: 3,
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(pipeline.logoff_flush_count(), 0);
        assert_eq!(pipeline.last_logoff_flush(), None);

        let _ = stop_tx.send(Some(tokio::time::Instant::now()));
        handle.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn enrolled_signer_auto_emits_verifiable_chain_reset_on_fresh_spool_only() {
        use palisade_proto::events::{Event, EventType, HostId, TenantId, Uuid7};
        use palisade_proto::pki::leaf_key::LeafKey;

        #[derive(Debug, Default)]
        struct CaptureSink(Mutex<Vec<Event>>);

        impl LocalEventSink for CaptureSink {
            fn write_event(&self, canonical_json: &[u8]) -> std::io::Result<()> {
                let ev: Event = serde_json::from_slice(canonical_json)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(ev);
                Ok(())
            }
            fn flush(&self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dir =
            std::env::temp_dir().join(format!("palisade-chain-reset-auto-{}", std::process::id(),));
        let _ = std::fs::remove_dir_all(&dir);
        let (leaf_key, _pkcs8) = LeafKey::generate().unwrap();
        let pub_key = leaf_key.public_key().clone();
        let signer: Arc<dyn DeviceSigner> = Arc::new(leaf_key);
        let tenant = TenantId(
            "01950000-0000-7000-8000-000000000001"
                .parse::<Uuid7>()
                .unwrap(),
        );
        let device = HostId(
            "01950000-0000-7000-8000-000000000002"
                .parse::<Uuid7>()
                .unwrap(),
        );

        // First run on a fresh spool: attaching the device signer emits a
        // verifiable `agent.chain_reset` with reason "initial_start".
        let sink1 = Arc::new(CaptureSink::default());
        let clock1 = FixedTestClock {
            utc: 1_764_000_000_000_000,
            mono: Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)),
        };
        let pipeline1 = Arc::new(
            EventPipeline::new(clock1, Some(dir.clone()), Arc::new(OfflineUploader))
                .with_local_sink(Arc::clone(&sink1) as Arc<dyn LocalEventSink>),
        );
        let (ready_tx, mut ready_rx) = watch::channel(false);
        let (stop_tx, stop_rx) = watch::channel(None);
        let (host_tx, _host_rx) = broadcast::channel(8);
        let ctx = SubsystemContext::new("event-pipeline", ready_tx, stop_rx, host_tx);
        let handle = tokio::spawn(Arc::clone(&pipeline1).run(ctx));
        ready_rx.wait_for(|&r| r).await.unwrap();

        pipeline1.attach_device_signer(tenant, device, Arc::clone(&signer));
        let reset_event = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                {
                    let guard = sink1.0.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(ev) = guard
                        .iter()
                        .find(|e| e.event_type == EventType::AgentChainReset)
                    {
                        return ev.clone();
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("fresh spool with attached signer must emit agent.chain_reset");

        let reset = reset_event
            .agent
            .as_ref()
            .and_then(|a| a.chain_reset.as_ref())
            .expect("agent.chain_reset payload must be populated");
        assert_eq!(reset.reason.as_str(), "initial_start");
        assert_eq!(reset.previous_seq, None);
        assert_eq!(reset_event.tenant_id, tenant);
        assert_eq!(reset_event.host.id, device);
        assert!(reset.verify(
            &pub_key,
            reset_event.tenant_id,
            reset_event.host.id,
            reset_event.seq,
            reset_event.ts,
        ));

        let _ = stop_tx.send(Some(tokio::time::Instant::now()));
        handle.await.unwrap().unwrap();

        // Second run reopening the intact spool: must NOT emit a duplicate reset.
        let sink2 = Arc::new(CaptureSink::default());
        let clock2 = FixedTestClock {
            utc: 1_764_000_010_000_000,
            mono: Arc::new(std::sync::atomic::AtomicU64::new(2_000_000)),
        };
        let pipeline2 = Arc::new(
            EventPipeline::new(clock2, Some(dir.clone()), Arc::new(OfflineUploader))
                .with_local_sink(Arc::clone(&sink2) as Arc<dyn LocalEventSink>),
        );
        pipeline2.attach_device_signer(tenant, device, signer);
        let (ready_tx2, mut ready_rx2) = watch::channel(false);
        let (stop_tx2, stop_rx2) = watch::channel(None);
        let (host_tx2, _host_rx2) = broadcast::channel(8);
        let ctx2 = SubsystemContext::new("event-pipeline", ready_tx2, stop_rx2, host_tx2);
        let handle2 = tokio::spawn(Arc::clone(&pipeline2).run(ctx2));
        ready_rx2.wait_for(|&r| r).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = stop_tx2.send(Some(tokio::time::Instant::now()));
        handle2.await.unwrap().unwrap();

        let captured2 = sink2.0.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            captured2
                .iter()
                .all(|e| e.event_type != EventType::AgentChainReset),
            "intact spool restart must not emit a duplicate chain reset"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod crash;
