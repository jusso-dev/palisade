//! The process monitor's state machine (#59).
//!
//! [`ProcessMonitor`] takes decoded kernel process records in order, keeps
//! the [`ProcessTree`], and emits [`TelemetryEvent`]s. It reads the OS only
//! through an [`Enricher`] (command line and token of a new process) and
//! the startup snapshot, so it runs and is tested on every OS. The Windows
//! subsystem (`telemetry::windows`) feeds it from the ETW session.
//!
//! What it does with each record:
//!
//! - **Process start**: finds the parent ([`ProcessTree::find_parent`]:
//!   never a process that reused the parent's ID), records the creator when
//!   it is not the parent, reads the command line and token through the
//!   enricher, records the process and emits `ProcessStart`. A creator that
//!   is not the recorded parent also emits an advisory `ParentSpoof`.
//! - **Process stop**: marks the process exited (it is kept for late
//!   correlation) and, if enabled, emits `ProcessStop`.
//! - **Image load**: a kernel-mode image is a driver and is always
//!   emitted. A user-mode library is emitted according to [`DllEvents`].
//!   The process's own main image is covered by `ProcessStart`.
//!
//! Every event the sink refuses is counted in [`Counters::dropped`].

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use palisade_core::path::{PathKind, VolumeMap, normalize_with};
use palisade_core::platform::{ProcessKey, ProcessProtection, ProcessRecord, SessionKind, UtcTime};
use palisade_proto::events::TerminalSession;

use super::cmdline::CmdlinePolicy;
use super::kernel::{
    self, FileEvent, FileRecordKind, ImageEvent, KernelEvent, ProcessStart, ProcessStop, RawEvent,
};
use super::output::{
    Counters, FileActivity, FileOperation, ImageKind, ImageLoad, PostStartAction, TelemetryEvent,
    TelemetrySink,
};
use super::tree::{CommandLine, ProcInfo, ProcessTree, TokenFacts};

/// Maximum kernel `FileObject` / `FileKey` -> path mappings held in memory.
const MAX_FILE_MAPPINGS: usize = 65_536;

/// Which library loads are emitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DllEvents {
    /// None.
    None,
    /// Only libraries not known to be trusted. Until the identity pipeline
    /// (#59, E03) judges libraries, none is known to be trusted, so every
    /// library is emitted: a load is never hidden on a guess (ADR 0018).
    #[default]
    UntrustedOnly,
    /// All.
    All,
}

/// The monitor's settings.
#[derive(Clone, Debug)]
pub struct MonitorSettings {
    /// Command-line capture and redaction.
    pub cmdline: CmdlinePolicy,
    /// Which library loads are emitted.
    pub dll_events: DllEvents,
    /// Whether process stops are emitted.
    pub process_stop_events: bool,
    /// Whether the `Kernel-File` provider is enabled to emit create, write,
    /// rename, and delete events with writer-process attribution (#59, #60, #70).
    pub file_writes: bool,
}

impl Default for MonitorSettings {
    fn default() -> Self {
        Self {
            cmdline: CmdlinePolicy::default(),
            dll_events: DllEvents::default(),
            process_stop_events: true,
            file_writes: true,
        }
    }
}

impl MonitorSettings {
    /// Derives monitor settings from signed policy settings (#59).
    #[must_use]
    pub fn from_policy(policy: &palisade_policy::model::PolicySettings) -> Self {
        Self {
            cmdline: CmdlinePolicy::default().with_capture(policy.capture_command_line),
            dll_events: match policy.dll_control {
                palisade_policy::model::ControlLevel::Off => DllEvents::None,
                palisade_policy::model::ControlLevel::Audit
                | palisade_policy::model::ControlLevel::Enforce => DllEvents::UntrustedOnly,
            },
            process_stop_events: true,
            file_writes: policy.kernel_file_enabled(),
        }
    }
}

/// What the OS says about a new process beyond its start record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Enrichment {
    /// Machine and emulation state from the same process handle as the command line.
    pub machine: Option<palisade_core::platform::ProcessMachine>,
    /// The raw command line, if it could be read.
    pub command_line: Option<String>,
    /// The current working directory, if it could be read.
    pub cwd: Option<String>,
    /// The token, if it could be read.
    pub token: Option<TokenFacts>,
    /// Whether the process hosts a Windows service (from the SCM PID map).
    pub is_service: Option<bool>,
    /// Service name(s) hosted by this process (from the SCM PID map).
    pub service_name: Option<String>,
    /// Whether the process is packaged (`GetPackageFullName`).
    pub is_packaged: Option<bool>,
    /// Package full name, when packaged.
    pub package_full_name: Option<String>,
    /// Process protection level (`PS_PROTECTION` / PPL).
    pub protection: Option<ProcessProtection>,
}

/// Reads what a start record does not carry.
pub trait Enricher {
    /// The command line and token of the running process `key`. A process
    /// that has already exited, or refuses the query, gives `None`s.
    fn enrich(&self, key: ProcessKey) -> Enrichment;

    /// Verified owner of the payload's issuing thread at the ETW FILETIME.
    fn issuing_process(&self, _tid: u32, _event_filetime: u64) -> Option<ProcessKey> {
        None
    }

    /// Terminal connection at observation time. A known kind must come from the
    /// same session as the requested ID.
    fn session(&self, _id: u32, _kind: Option<SessionKind>) -> Option<TerminalSession> {
        None
    }
}

/// An enricher that knows nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoEnrichment;

impl Enricher for NoEnrichment {
    fn enrich(&self, _key: ProcessKey) -> Enrichment {
        Enrichment::default()
    }
}

/// A process found by the startup snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotProcess {
    /// What the OS reported.
    pub record: ProcessRecord,
    /// Its token, if it could be read.
    pub token: Option<TokenFacts>,
    /// Whether the process hosts a Windows service (from the SCM PID map).
    pub is_service: Option<bool>,
    /// Service name(s) hosted by this process (from the SCM PID map).
    pub service_name: Option<String>,
    /// Loaded module paths enumerated at startup (#59).
    pub loaded_modules: Vec<String>,
}

/// Bounded map from kernel pointer (`FileObject` or `FileKey`) to NT path.
#[derive(Debug, Default)]
struct BoundedPathMap {
    entries: HashMap<u64, (UtcTime, Option<String>)>,
    order: VecDeque<u64>,
}

impl BoundedPathMap {
    fn update(&mut self, key: u64, at: UtcTime, path: Option<String>) {
        if key == 0 {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&key) {
            if existing.0 < at {
                *existing = (at, path);
            } else if existing.0 == at && existing.1 != path {
                existing.1 = None;
            }
            return;
        }
        if self.entries.len() >= MAX_FILE_MAPPINGS
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key);
        self.entries.insert(key, (at, path));
    }
}

/// Request channel carrying `(include_tree, reply_tx)` for live IPC process
/// snapshots (`palctl processes`, #67).
#[cfg(windows)]
pub(super) type ProcessSnapshotRequest = (
    bool,
    std::sync::mpsc::SyncSender<Vec<super::tree::ProcessSnapshot>>,
);

/// The process monitor.
pub struct ProcessMonitor<S: TelemetrySink> {
    tree: ProcessTree,
    shared_tree: Option<Arc<std::sync::RwLock<ProcessTree>>>,
    settings: MonitorSettings,
    volumes: VolumeMap,
    sink: S,
    counters: Arc<Counters>,
    post_start: Option<Arc<dyn PostStartAction>>,
    #[cfg(windows)]
    snapshot_requests: Option<std::sync::mpsc::Receiver<ProcessSnapshotRequest>>,
    file_objects: BoundedPathMap,
    file_keys: BoundedPathMap,
    reported_write_layout: bool,
}

impl<S: TelemetrySink> std::fmt::Debug for ProcessMonitor<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessMonitor")
            .field("processes", &self.tree.len())
            .finish_non_exhaustive()
    }
}

impl<S: TelemetrySink> ProcessMonitor<S> {
    /// A monitor with an empty tree.
    pub fn new(
        tree: ProcessTree,
        settings: MonitorSettings,
        volumes: VolumeMap,
        sink: S,
        counters: Arc<Counters>,
    ) -> Self {
        Self {
            tree,
            shared_tree: None,
            settings,
            volumes,
            sink,
            counters,
            post_start: None,
            #[cfg(windows)]
            snapshot_requests: None,
            file_objects: BoundedPathMap::default(),
            file_keys: BoundedPathMap::default(),
            reported_write_layout: false,
        }
    }

    /// Mirrors process-tree mutations into `shared` so concurrent consumers
    /// (such as OS event-log ingestion, #58) can resolve process ancestry and
    /// command lines without blocking the ETW callback thread.
    #[must_use]
    pub fn with_shared_tree(mut self, shared: Arc<std::sync::RwLock<ProcessTree>>) -> Self {
        self.shared_tree = Some(shared);
        self
    }

    /// Updates whether `Kernel-File` file-write events are emitted (#59).
    pub fn set_file_writes(&mut self, enabled: bool) {
        self.settings.file_writes = enabled;
        if !enabled {
            self.file_objects = BoundedPathMap::default();
            self.file_keys = BoundedPathMap::default();
        }
    }

    /// Sets the post-start action (off by default).
    pub fn set_post_start(&mut self, action: Arc<dyn PostStartAction>) {
        self.post_start = Some(action);
    }

    /// The tree.
    #[must_use]
    pub const fn tree(&self) -> &ProcessTree {
        &self.tree
    }

    fn emit(&self, event: TelemetryEvent) {
        if self.sink.offer(event) {
            Counters::bump(&self.counters.emitted);
        } else {
            Counters::bump(&self.counters.dropped);
        }
    }

    /// The path with its device resolved to a drive, if it resolves.
    fn normalise(&self, path: &str) -> Option<String> {
        let n = normalize_with(path, &self.volumes);
        (n.kind() != PathKind::Device && n.kind() != PathKind::Relative)
            .then(|| n.as_str().to_owned())
    }

    /// Records the processes found running at startup, parents first where
    /// the creation times allow, so each finds its parent. Nothing is
    /// emitted for them: they were not seen starting.
    pub fn snapshot(&mut self, mut processes: Vec<SnapshotProcess>) {
        processes.sort_by_key(|p| (p.record.key.created, p.record.key.pid));
        for p in processes {
            let r = p.record;
            let parent_pid = r.parent_pid.unwrap_or(0);
            let mut info = ProcInfo::new(r.key, parent_pid, r.image_path.clone());
            info.machine = r.machine;
            info.parent = self.tree.find_parent(parent_pid, None, r.key.created);
            info.image_path_normalised = self.normalise(&r.image_path);
            info.command_line = self.settings.cmdline.apply(r.command_line.as_deref());
            info.cwd = r.cwd;
            info.is_service = if p.service_name.is_some() {
                Some(true)
            } else {
                p.is_service
            };
            info.service_name = p.service_name;
            info.is_packaged = if r.package_full_name.is_some() {
                Some(true)
            } else {
                r.is_packaged
            };
            info.package_full_name = r.package_full_name;
            info.protection = r.protection;
            info.is_protected = r.protection.map(|pr| pr.is_protected());
            info.loaded_modules = p
                .loaded_modules
                .into_iter()
                .map(|m| self.normalise(&m).unwrap_or(m))
                .collect();
            if let Some(token) = p.token {
                info.logon_id = token.logon_id;
                info.session_id = token.session_id;
                info.app_container = token.app_container;
                info.token = token;
            }
            if let Some(shared) = &self.shared_tree {
                shared
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(info.clone());
            }
            self.tree.insert(info);
        }
    }

    /// Attaches a request receiver answered with live [`ProcessTree::snapshot`]
    /// results from the monitor worker thread (#67).
    #[cfg(windows)]
    pub(super) fn set_snapshot_requests(
        &mut self,
        rx: std::sync::mpsc::Receiver<ProcessSnapshotRequest>,
    ) {
        self.snapshot_requests = Some(rx);
    }

    #[cfg(windows)]
    fn drain_snapshot_requests(&self) {
        if let Some(req_rx) = &self.snapshot_requests {
            while let Ok((include_tree, reply)) = req_rx.try_recv() {
                let _ = reply.send(self.tree.snapshot(include_tree, 512));
            }
        }
    }

    /// Consumes the ETW queue until the producer closes after its final flush.
    #[cfg(any(windows, test))]
    pub(super) fn run_queue(
        &mut self,
        rx: &std::sync::mpsc::Receiver<RawEvent>,
        enricher: &dyn Enricher,
        ctx: &crate::subsystem::SubsystemContext,
        tick: std::time::Duration,
    ) {
        use palisade_core::platform::Clock;
        use std::sync::mpsc::RecvTimeoutError;

        #[cfg(windows)]
        let poll = if self.snapshot_requests.is_some() {
            tick.min(std::time::Duration::from_millis(200))
        } else {
            tick
        };
        #[cfg(not(windows))]
        let poll = tick;
        loop {
            #[cfg(windows)]
            self.drain_snapshot_requests();
            match rx.recv_timeout(poll) {
                Ok(_) if ctx.stop_deadline().is_some() => {
                    // ControlTrace stops the producer after its final flush. Count
                    // everything left without starting another enrichment or file hash.
                    let discarded = 1 + rx.iter().count() as u64;
                    self.counters
                        .queue_dropped
                        .fetch_add(discarded, std::sync::atomic::Ordering::Relaxed);
                    tracing::warn!(discarded, "process monitor stopped with queued ETW records");
                    return;
                }
                Ok(raw) => self.handle(&raw, enricher),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            #[cfg(windows)]
            self.drain_snapshot_requests();
            self.tick(crate::platform::SystemClock.now_utc());
        }
    }

    /// Handles one raw record. A record that does not decode is counted
    /// and skipped.
    pub fn handle(&mut self, raw: &RawEvent, enricher: &dyn Enricher) {
        if raw.provider == kernel::KERNEL_FILE && !self.settings.file_writes {
            return;
        }
        let decoded = kernel::decode(raw);
        if !self.reported_write_layout
            && raw.provider == kernel::KERNEL_FILE
            && raw.id == kernel::EVENT_FILE_WRITE
        {
            tracing::info!(
                version = raw.version,
                pointer_size = raw.pointer_size,
                payload_bytes = raw.data.len(),
                decoded = decoded.is_ok(),
                "Kernel-File write layout"
            );
            self.reported_write_layout = true;
        }
        match decoded {
            Ok(KernelEvent::FileEvent(file)) => {
                // A worker thread can emit I/O for a different issuing thread.
                let same_thread = file.tid != 0 && file.tid == raw.header_tid;
                self.on_file(file, (!same_thread).then_some(raw.timestamp), enricher);
            }
            Ok(event) => self.handle_decoded(event, enricher),
            Err(e) => {
                *self
                    .counters
                    .last_rejected
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some((raw.provider, raw.id, raw.version));
                Counters::bump(&self.counters.decode_errors);
                tracing::debug!(provider = %raw.provider, id = raw.id, version = raw.version,
                    error = %e, "kernel record skipped");
                return;
            }
        }
        Counters::bump(&self.counters.decoded);
    }

    /// Handles one decoded record.
    pub fn handle_decoded(&mut self, event: KernelEvent, enricher: &dyn Enricher) {
        match event {
            KernelEvent::ProcessStart(start) => self.on_start(start, enricher),
            KernelEvent::ProcessStop(stop) => self.on_stop(&stop),
            KernelEvent::ImageLoad(image) => self.on_image(image, enricher),
            KernelEvent::ImageUnload(_) => {}
            KernelEvent::FileEvent(file) => self.on_file(file, None, enricher),
        }
    }

    fn on_start(&mut self, s: ProcessStart, enricher: &dyn Enricher) {
        let key = ProcessKey {
            pid: s.pid,
            created: s.created,
        };
        let parent = self
            .tree
            .find_parent(s.parent_pid, s.parent_sequence, s.created);
        // The creator: the process that logged the event, when it is not
        // the recorded parent. The idle and system processes create
        // processes with no user-mode creator.
        let different_creator =
            s.creator_pid != s.parent_pid && s.creator_pid != s.pid && s.creator_pid > 4;
        let creator = if different_creator {
            self.tree.alive_at(s.creator_pid, s.created).map(|p| p.key)
        } else {
            None
        };
        let enrichment = enricher.enrich(key);
        let mut info = ProcInfo::new(key, s.parent_pid, s.image_name.clone());
        info.sequence = s.sequence;
        info.logged = Some(s.logged);
        info.machine = enrichment.machine;
        info.parent = parent;
        info.parent_image = parent
            .and_then(|key| self.tree.get(key))
            .map(|p| Box::new((p.image_path.clone(), p.image_path_normalised.clone())));
        info.creator = if s.creator_pid == s.parent_pid && s.creator_pid != s.pid {
            parent
        } else {
            creator
        };
        info.unresolved_creator = different_creator && creator.is_none();
        info.image_path_normalised = self.normalise(&s.image_name);
        info.command_line = self
            .settings
            .cmdline
            .apply(enrichment.command_line.as_deref());
        info.cwd = enrichment.cwd;
        info.session_id = Some(s.session_id);
        let mut token = enrichment.token.unwrap_or_default();
        // The start record's own token fields are taken when the token
        // could not be read: they describe the same token.
        token.user_sid = token.user_sid.or(s.user_sid);
        token.integrity = token.integrity.or(s.integrity);
        token.elevation = token.elevation.or(s.elevation);
        token.elevated = token.elevated.or(s.elevated);
        let kind = token
            .session_kind
            .filter(|_| token.session_id == Some(s.session_id));
        info.session = enricher.session(s.session_id, kind);
        info.logon_id = token.logon_id;
        info.app_container = token.app_container;
        info.token = token;
        info.is_service = if enrichment.service_name.is_some() {
            Some(true)
        } else {
            enrichment.is_service
        };
        info.service_name = enrichment.service_name;
        let package_full_name = s.package_full_name.or(enrichment.package_full_name);
        info.is_packaged = if package_full_name.is_some() {
            Some(true)
        } else {
            enrichment.is_packaged
        };
        info.package_full_name = package_full_name;
        info.protection = enrichment.protection;
        info.is_protected = enrichment.protection.map(|pr| pr.is_protected());
        info.image_checksum = s.image_checksum;
        info.time_date_stamp = s.time_date_stamp;
        info.observed_start = true;
        if let Err(process) = self.tree.try_insert(info) {
            // The tree is full of running processes; the start is still
            // reported, without ancestry.
            self.emit(TelemetryEvent::ProcessStart {
                process,
                ancestry: Vec::new(),
            });
            return;
        }
        let Some(recorded) = self.tree.get(key) else {
            return;
        };
        if let Some(shared) = &self.shared_tree {
            let _ = shared
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .try_insert(recorded.clone());
        }
        if let Some(action) = &self.post_start {
            action.on_start(recorded);
        }
        let process = Box::new(recorded.clone());
        let ancestry = self.tree.ancestry(key);
        self.emit(TelemetryEvent::ProcessStart { process, ancestry });
        if let Some(creator) = creator {
            self.emit(TelemetryEvent::ParentSpoof {
                child: key,
                parent_pid: s.parent_pid,
                creator,
            });
        }
    }

    fn on_stop(&mut self, s: &ProcessStop) {
        let key = ProcessKey {
            pid: s.pid,
            created: s.created,
        };
        let info = if let Some(info) = self.tree.exit(key, s.exited, s.exit_code) {
            if let Some(shared) = &self.shared_tree {
                let _ = shared
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .exit(key, s.exited, s.exit_code);
            }
            info
        } else if s.created == UtcTime(0)
            && let Some(info) = self.tree.exit_running_by_pid(s.pid, s.exited, s.exit_code)
        {
            if let Some(shared) = &self.shared_tree {
                let _ = shared
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .exit_running_by_pid(s.pid, s.exited, s.exit_code);
            }
            info
        } else {
            return;
        };
        if self.settings.process_stop_events {
            let process = Box::new(info.clone());
            self.emit(TelemetryEvent::ProcessStop {
                keyed: s.created != UtcTime(0),
                process,
            });
        }
    }

    fn resolve_file_path(&self, file_object: u64, file_key: u64, at: UtcTime) -> Option<String> {
        let object = self.file_objects.entries.get(&file_object);
        let key = self.file_keys.entries.get(&file_key);
        // A reused pointer or a delayed event cannot borrow a newer name.
        // A disagreement between the two caches is also unresolved.
        let mut path = None;
        for (since, mapped) in [object, key].into_iter().flatten() {
            let name = mapped.as_ref()?;
            if at < *since || path.is_some_and(|other| other != name) {
                return None;
            }
            path = Some(name);
        }
        path.cloned()
    }

    fn on_file(&mut self, f: FileEvent, worker_event_time: Option<u64>, enricher: &dyn Enricher) {
        let same_thread = worker_event_time.is_none();
        if !self.settings.file_writes {
            return;
        }
        let (operation, path, previous_path, io_size) = match f.kind {
            FileRecordKind::NameCreate => {
                if let Some(name) = f.file_name {
                    self.file_keys.update(f.file_key, f.timestamp, Some(name));
                }
                return;
            }
            FileRecordKind::NameDelete => {
                self.file_keys.update(f.file_key, f.timestamp, None);
                return;
            }
            FileRecordKind::Close => {
                self.file_objects.update(f.file_object, f.timestamp, None);
                return;
            }
            FileRecordKind::Create => {
                let path = match f.file_name {
                    Some(name) => {
                        self.file_objects
                            .update(f.file_object, f.timestamp, Some(name.clone()));
                        if f.file_key != 0 {
                            self.file_keys
                                .update(f.file_key, f.timestamp, Some(name.clone()));
                        }
                        name
                    }
                    None => match self.resolve_file_path(f.file_object, f.file_key, f.timestamp) {
                        Some(p) => p,
                        None => return,
                    },
                };
                (FileOperation::Create, path, None, None)
            }
            FileRecordKind::Write => {
                let Some(path) = f
                    .file_name
                    .or_else(|| self.resolve_file_path(f.file_object, f.file_key, f.timestamp))
                else {
                    // Without a path only the header PID can correlate this sample.
                    // Exclude system and agent writes (including the trace log itself).
                    if f.pid > 4 && f.pid != std::process::id() {
                        tracing::trace!(
                            pid = f.pid,
                            at_us = f.timestamp.0,
                            same_thread,
                            bytes = f.io_size,
                            "Kernel-File unmapped write"
                        );
                    }
                    return;
                };
                (FileOperation::Write, path, None, f.io_size)
            }
            FileRecordKind::Rename => {
                let prev = self.resolve_file_path(f.file_object, f.file_key, f.timestamp);
                let (path, previous_path) = match f.file_name {
                    Some(new_name) => {
                        self.file_objects.update(
                            f.file_object,
                            f.timestamp,
                            Some(new_name.clone()),
                        );
                        if f.file_key != 0 {
                            self.file_keys
                                .update(f.file_key, f.timestamp, Some(new_name.clone()));
                        }
                        let old = prev.filter(|p| !p.eq_ignore_ascii_case(&new_name));
                        (new_name, old)
                    }
                    None => match prev {
                        Some(p) => (p, None),
                        None => return,
                    },
                };
                (FileOperation::Rename, path, previous_path, None)
            }
            FileRecordKind::Delete => {
                let mapped = self.resolve_file_path(f.file_object, f.file_key, f.timestamp);
                self.file_objects.update(f.file_object, f.timestamp, None);
                self.file_keys.update(f.file_key, f.timestamp, None);
                let Some(path) = f.file_name.or(mapped) else {
                    return;
                };
                (FileOperation::Delete, path, None, None)
            }
        };
        let writer_proc = match worker_event_time {
            None => self.tree.logger_at(f.pid, f.timestamp),
            Some(at)
                if f.tid != 0
                    && operation == FileOperation::Write
                    && io_size.is_some_and(|size| size > 0) =>
            {
                enricher
                    .issuing_process(f.tid, at)
                    .and_then(|owner| self.tree.get(owner))
                    .filter(|process| process.could_log_at(f.timestamp))
            }
            Some(_) => None,
        };
        let writer = writer_proc.map(|p| p.key);
        let writer_pid = writer.map_or(f.pid, |key| key.pid);
        let writer_image = writer_proc.map(|p| {
            p.image_path_normalised
                .clone()
                .unwrap_or_else(|| p.image_path.clone())
        });
        let path_normalised = self.normalise(&path);
        // Trace executable opens and writes independently of assessment, including
        // records whose issuing thread could not be bound to the header process.
        if f.pid != std::process::id()
            && path
                .get(path.len().saturating_sub(4)..)
                .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"))
            && matches!(operation, FileOperation::Create | FileOperation::Write)
        {
            tracing::trace!(
                pid = writer_pid, header_pid = f.pid, issuing_tid = f.tid, at_us = f.timestamp.0, ?operation, same_thread,
                created_us = writer.map(|key| key.created.0), bytes = io_size,
                normalised = path_normalised.is_some(),
                path_id = %super::diagnostic_path_id(path_normalised.as_deref().unwrap_or(&path)),
                "Kernel-File executable activity"
            );
        }
        let previous_path_normalised = previous_path.as_deref().and_then(|p| self.normalise(p));
        self.emit(TelemetryEvent::FileActivity(FileActivity {
            operation,
            writer,
            writer_pid,
            writer_image,
            path,
            path_normalised,
            previous_path,
            previous_path_normalised,
            io_size,
            time: f.timestamp,
        }));
    }

    fn on_image(&mut self, image: ImageEvent, enricher: &dyn Enricher) {
        let process = (!image.is_kernel())
            .then(|| self.tree.logger_at(image.pid, image.timestamp))
            .flatten();
        let same_path =
            process.is_some_and(|p| p.image_path.eq_ignore_ascii_case(&image.image_name));
        let is_exe_ext = image
            .image_name
            .get(image.image_name.len().saturating_sub(4)..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"));
        let header_mismatch = process.is_some_and(|p| {
            p.image_checksum
                .is_some_and(|c| c != 0 && image.checksum != 0 && c != image.checksum)
                || p.time_date_stamp.is_some_and(|t| {
                    t != 0 && image.time_date_stamp != 0 && t != image.time_date_stamp
                })
        });
        let (kind, emit) = if image.is_kernel() {
            (ImageKind::Driver, true)
        } else if same_path {
            // Normal main-image loads are covered by ProcessStart; emit only
            // when the loaded PE header disagrees with the start record (#59).
            (ImageKind::Executable, header_mismatch)
        } else if is_exe_ext && process.is_some() {
            // A different executable image loaded into an existing process:
            // emit so ExecutionEvaluator detects image hijack / mismatch (#59).
            (ImageKind::Executable, true)
        } else {
            (
                ImageKind::Library,
                self.settings.dll_events != DllEvents::None,
            )
        };
        if !emit {
            return;
        }
        let event = ImageLoad {
            process: process.map(|p| p.key),
            // A session may reconnect from a different client during the life
            // of this process. Query the current connection for each emitted load.
            user: process
                .and_then(|p| {
                    super::output::process_user(
                        p,
                        p.session_id.and_then(|id| enricher.session(id, None)),
                    )
                })
                .map(Box::new),
            kind,
            image_path_normalised: self.normalise(&image.image_name),
            image_path: image.image_name,
            base: image.base,
            size: image.size,
            checksum: image.checksum,
            time_date_stamp: image.time_date_stamp,
            time: image.timestamp,
        };
        self.emit(TelemetryEvent::ImageLoad(event));
    }

    /// Evicts exited processes whose retention has passed.
    pub fn tick(&mut self, now: UtcTime) -> usize {
        if let Some(shared) = &self.shared_tree {
            shared
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .evict_expired(now);
        }
        self.tree.evict_expired(now)
    }

    /// The command line policy (for tests and diagnostics).
    #[must_use]
    pub const fn settings(&self) -> &MonitorSettings {
        &self.settings
    }
}

/// The text of a captured command line, for diagnostics.
#[must_use]
pub fn cmdline_text(c: &CommandLine) -> &str {
    c.text().unwrap_or("")
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use palisade_core::platform::{Elevation, IntegrityLevel};

    use super::super::kernel::encode;
    use super::super::tree::DEFAULT_RETENTION;
    use super::*;

    #[derive(Default)]
    struct Collect(Mutex<Vec<TelemetryEvent>>, bool);

    impl TelemetrySink for Collect {
        fn offer(&self, event: TelemetryEvent) -> bool {
            if self.1 {
                return false;
            }
            self.0.lock().unwrap().push(event);
            true
        }
    }

    impl TelemetrySink for &Collect {
        fn offer(&self, event: TelemetryEvent) -> bool {
            (*self).offer(event)
        }
    }

    struct Fixed(Enrichment);
    impl Enricher for Fixed {
        fn enrich(&self, _key: ProcessKey) -> Enrichment {
            self.0.clone()
        }
    }

    fn volumes() -> VolumeMap {
        let mut v = VolumeMap::new();
        v.insert("\\Device\\HarddiskVolume3", 'c');
        v
    }

    fn monitor(sink: &Collect, settings: MonitorSettings) -> ProcessMonitor<&Collect> {
        ProcessMonitor::new(
            ProcessTree::new(100, DEFAULT_RETENTION),
            settings,
            volumes(),
            sink,
            Arc::new(Counters::default()),
        )
    }

    fn start(pid: u32, created: i64, parent: u32, creator: u32) -> ProcessStart {
        ProcessStart {
            pid,
            sequence: None,
            created: UtcTime(created),
            logged: UtcTime(created),
            parent_pid: parent,
            parent_sequence: None,
            session_id: 1,
            user_sid: None,
            flags: None,
            elevation: Some(Elevation::Limited),
            elevated: Some(false),
            integrity: Some(IntegrityLevel::Medium),
            image_name: format!("\\Device\\HarddiskVolume3\\p{pid}.exe"),
            image_checksum: None,
            time_date_stamp: None,
            package_full_name: None,
            package_app_id: None,
            security_mitigations: None,
            creator_pid: creator,
        }
    }

    #[test]
    fn worker_write_requires_the_verified_issuing_process_incarnation() {
        struct Issuer(ProcessKey, u64);
        impl Enricher for Issuer {
            fn enrich(&self, _key: ProcessKey) -> Enrichment {
                Enrichment::default()
            }
            fn issuing_process(&self, tid: u32, at: u64) -> Option<ProcessKey> {
                (tid == 420 && at == self.1).then_some(self.0)
            }
        }

        let sink = Collect::default();
        let mut monitor = monitor(&sink, MonitorSettings::default());
        let owner = ProcessKey {
            pid: 2156,
            created: UtcTime(10),
        };
        monitor.snapshot(vec![
            snap(owner.pid, owner.created.0, None),
            snap(999, 12, None),
        ]);
        let open = FileEvent {
            kind: FileRecordKind::Create,
            pid: 999,
            tid: 11,
            file_object: 20,
            file_key: 22,
            file_name: Some(r"C:\trial\user.exe".into()),
            byte_offset: None,
            io_size: None,
            timestamp: UtcTime(15),
        };
        monitor.handle(&encode::file_event(&open, 8), &NoEnrichment);
        let mut raw = encode::file_event(
            &FileEvent {
                kind: FileRecordKind::Write,
                pid: 4,
                tid: 420,
                file_name: None,
                io_size: Some(133120),
                timestamp: UtcTime(20),
                ..open
            },
            8,
        );
        raw.header_tid = 90;
        monitor.handle(&raw, &Issuer(owner, raw.timestamp));
        monitor.handle(
            &raw,
            &Issuer(
                ProcessKey {
                    created: UtcTime(30),
                    ..owner
                },
                raw.timestamp,
            ),
        );
        monitor.handle(&raw, &NoEnrichment);

        let events = sink.0.lock().unwrap();
        let writes: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                TelemetryEvent::FileActivity(f) if f.operation == FileOperation::Write => {
                    Some((f.writer_pid, f.writer))
                }
                _ => None,
            })
            .collect();
        assert_eq!(writes, [(owner.pid, Some(owner)), (4, None), (4, None)]);
    }

    fn snap(pid: u32, created: i64, parent: Option<u32>) -> SnapshotProcess {
        SnapshotProcess {
            record: ProcessRecord {
                machine: None,
                key: ProcessKey {
                    pid,
                    created: UtcTime(created),
                },
                parent_pid: parent,
                image_path: format!("C:\\s{pid}.exe"),
                command_line: Some(format!("s{pid}.exe password=x")),
                cwd: None,
                is_packaged: None,
                package_full_name: None,
                protection: None,
            },
            token: Some(TokenFacts {
                user_sid: Some("S-1-5-18".into()),
                ..TokenFacts::default()
            }),
            is_service: None,
            service_name: None,
            loaded_modules: Vec::new(),
        }
    }

    fn key(pid: u32, created: i64) -> ProcessKey {
        ProcessKey {
            pid,
            created: UtcTime(created),
        }
    }

    #[test]
    fn stop_during_enrichment_skips_the_remaining_etw_queue() {
        struct StopOnEnrich(crate::subsystem::TestControl);
        impl Enricher for StopOnEnrich {
            fn enrich(&self, _: ProcessKey) -> Enrichment {
                self.0.stop();
                Enrichment::default()
            }
        }

        let (ctx, stop) = crate::subsystem::SubsystemContext::for_test();
        let sink = Collect::default();
        let mut monitor = monitor(&sink, MonitorSettings::default());
        let (tx, rx) = std::sync::mpsc::sync_channel(3);
        for pid in 10..13 {
            tx.send(encode::process_start(&start(pid, 1, 0, 0), 4, 0))
                .unwrap();
        }
        drop(tx);
        monitor.run_queue(&rx, &StopOnEnrich(stop), &ctx, Duration::from_secs(5));
        assert_eq!(sink.0.lock().unwrap().len(), 1);
        assert_eq!(Counters::get(&monitor.counters.queue_dropped), 2);
    }

    #[test]
    fn a_spawn_chain_gets_parent_grandparent_and_command_line() {
        let sink = Collect::default();
        let mut m = monitor(&sink, MonitorSettings::default());
        // Snapshot children before parents: sorting fixes the order.
        m.snapshot(vec![snap(20, 2, Some(10)), snap(10, 1, None)]);
        assert!(m.tree().get(key(10, 1)).is_some());
        assert_eq!(
            m.tree().get(key(20, 1 + 1)).unwrap().parent,
            Some(key(10, 1))
        );
        assert!(!m.tree().get(key(20, 2)).unwrap().observed_start);
        assert_eq!(
            cmdline_text(&m.tree().get(key(20, 2)).unwrap().command_line),
            "s20.exe [redacted]"
        );
        let e = Fixed(Enrichment {
            command_line: Some("cmd /c echo hi".into()),
            ..Enrichment::default()
        });
        let raw = encode::process_start(&start(30, 3, 20, 20), 4, 0);
        m.handle(&raw, &e);
        let events = sink.0.lock().unwrap().clone();
        let [TelemetryEvent::ProcessStart { process, ancestry }] = events.as_slice() else {
            panic!("{events:?}")
        };
        assert_eq!(*ancestry, [key(20, 2), key(10, 1)]);
        assert_eq!(process.command_line.text(), Some("cmd /c echo hi"));
        assert_eq!(
            process.image_path_normalised.as_deref(),
            Some("C:\\p30.exe")
        );
        assert_eq!(process.token.integrity, Some(IntegrityLevel::Medium));
        assert_eq!(process.creator, Some(key(20, 2)));
        assert!(process.observed_start);
        assert_eq!(Counters::get(&m.counters.emitted), 1);
    }

    #[test]
    fn pid_reuse_does_not_corrupt_ancestry() {
        let sink = Collect::default();
        let mut m = monitor(&sink, MonitorSettings::default());
        let e = NoEnrichment;
        m.handle_decoded(KernelEvent::ProcessStart(start(100, 1, 0, 0)), &e);
        m.handle_decoded(
            KernelEvent::ProcessStop(ProcessStop {
                pid: 100,
                sequence: None,
                created: UtcTime(1),
                exited: UtcTime(2),
                exit_code: 0,
                image_name: "p100.exe".into(),
            }),
            &e,
        );
        // ID 100 is reused by an unrelated process.
        m.handle_decoded(KernelEvent::ProcessStart(start(100, 5, 0, 0)), &e);
        // A late start record for a child of the first process.
        m.handle_decoded(KernelEvent::ProcessStart(start(200, 1, 100, 100)), &e);
        assert_eq!(m.tree().get(key(200, 1)).unwrap().parent, Some(key(100, 1)));
        // A child created after the reuse gets the new process.
        m.handle_decoded(KernelEvent::ProcessStart(start(201, 6, 100, 100)), &e);
        assert_eq!(m.tree().get(key(201, 6)).unwrap().parent, Some(key(100, 5)));
        // A child created in the gap has no parent.
        m.handle_decoded(KernelEvent::ProcessStart(start(202, 3, 100, 100)), &e);
        assert_eq!(m.tree().get(key(202, 3)).unwrap().parent, None);
        let stops = sink
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, TelemetryEvent::ProcessStop { .. }))
            .count();
        assert_eq!(stops, 1);
    }

    /// Image loads carry the trace's clock and starts the system's, which is
    /// ahead here. The process ID belonged to another program just before.
    #[test]
    fn first_loads_belong_to_the_new_process_when_the_clocks_differ() {
        let sink = Collect::default();
        let mut m = monitor(
            &sink,
            MonitorSettings {
                dll_events: DllEvents::All,
                ..MonitorSettings::default()
            },
        );
        let e = NoEnrichment;
        let start_at = |created: i64, logged: i64, image: &str| ProcessStart {
            logged: UtcTime(logged),
            image_name: image.into(),
            ..start(100, created, 0, 0)
        };
        m.handle_decoded(KernelEvent::ProcessStart(start_at(1, 1, "old.exe")), &e);
        m.handle_decoded(
            KernelEvent::ProcessStop(ProcessStop {
                pid: 100,
                sequence: None,
                created: UtcTime(1),
                exited: UtcTime(560),
                exit_code: 0,
                image_name: "old.exe".into(),
            }),
            &e,
        );
        m.handle_decoded(KernelEvent::ProcessStart(start_at(586, 530, "new.exe")), &e);
        for image in ["new.exe", "ntdll.dll"] {
            m.handle_decoded(
                KernelEvent::ImageLoad(ImageEvent {
                    pid: 100,
                    base: 1,
                    size: 2,
                    checksum: 3,
                    time_date_stamp: 4,
                    default_base: 5,
                    image_name: image.into(),
                    timestamp: UtcTime(537),
                }),
                &e,
            );
        }
        let loads: Vec<_> = sink
            .0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                TelemetryEvent::ImageLoad(l) => Some((l.image_path.clone(), l.kind, l.process)),
                _ => None,
            })
            .collect();
        assert_eq!(
            loads,
            [(
                "ntdll.dll".to_owned(),
                ImageKind::Library,
                Some(key(100, 586))
            )],
            "the main image is not a mismatch, and the library is the new process's"
        );
    }

    #[test]
    fn a_creator_that_is_not_the_parent_is_reported() {
        let sink = Collect::default();
        let mut m = monitor(&sink, MonitorSettings::default());
        let e = NoEnrichment;
        m.handle_decoded(KernelEvent::ProcessStart(start(10, 1, 0, 0)), &e);
        m.handle_decoded(KernelEvent::ProcessStart(start(11, 1, 0, 0)), &e);
        m.handle_decoded(KernelEvent::ProcessStart(start(12, 2, 10, 11)), &e);
        let events = sink.0.lock().unwrap().clone();
        assert!(events.contains(&TelemetryEvent::ParentSpoof {
            child: key(12, 2),
            parent_pid: 10,
            creator: key(11, 1),
        }));
        assert_eq!(m.tree().get(key(12, 2)).unwrap().creator, Some(key(11, 1)));
        // The system process as creator is not a spoof; nor is an unknown
        // creator.
        m.handle_decoded(KernelEvent::ProcessStart(start(13, 3, 10, 4)), &e);
        m.handle_decoded(KernelEvent::ProcessStart(start(14, 3, 10, 999)), &e);
        assert_eq!(m.tree().get(key(13, 3)).unwrap().creator, None);
        assert_eq!(m.tree().get(key(14, 3)).unwrap().creator, None);
        assert!(!m.tree().get(key(13, 3)).unwrap().unresolved_creator);
        assert!(m.tree().get(key(14, 3)).unwrap().unresolved_creator);
    }

    #[test]
    fn fifty_sessions_keep_their_clients_and_observe_a_reconnect() {
        use palisade_proto::events::{Name, TerminalSessionKind};
        struct Connections(u32);
        impl Enricher for Connections {
            fn enrich(&self, _key: ProcessKey) -> Enrichment {
                Enrichment::default()
            }
            fn session(&self, id: u32, _: Option<SessionKind>) -> Option<TerminalSession> {
                Some(TerminalSession {
                    kind: TerminalSessionKind::RemoteDesktop,
                    client_hostname: Some(Name::new(format!("client-{id}-{}", self.0)).unwrap()),
                    client_ip: Some(format!("192.0.2.{id}").parse().unwrap()),
                    client_build: Some(self.0),
                })
            }
        }
        let sink = Collect::default();
        let mut monitor = monitor(&sink, MonitorSettings::default());
        for id in 1..=50 {
            let mut start = start(100 + id, 1, 0, 0);
            start.session_id = id;
            monitor.handle_decoded(KernelEvent::ProcessStart(start), &Connections(1000));
        }
        for id in (1..=50).rev() {
            monitor.handle_decoded(
                KernelEvent::ImageLoad(ImageEvent {
                    pid: 100 + id,
                    base: 1,
                    size: 2,
                    checksum: 3,
                    time_date_stamp: 4,
                    default_base: 5,
                    image_name: "client.dll".into(),
                    timestamp: UtcTime(2),
                }),
                &Connections(2000),
            );
        }
        let events = sink.0.lock().unwrap();
        assert_eq!(events.len(), 100);
        for (i, event) in events.iter().enumerate() {
            let (user, id, build) = match event {
                TelemetryEvent::ProcessStart { process, .. } => (
                    super::super::output::process_user(process, process.session.clone()).unwrap(),
                    i + 1,
                    1000,
                ),
                TelemetryEvent::ImageLoad(load) => {
                    (load.user.as_deref().unwrap().clone(), 100 - i, 2000)
                }
                other => panic!("{other:?}"),
            };
            assert_eq!(user.session_id.map(u64::from), Some(id as u64));
            let session = user.session.unwrap();
            assert_eq!(
                session.client_hostname.unwrap().as_str(),
                format!("client-{id}-{build}")
            );
            assert_eq!(
                session.client_ip.unwrap().to_string(),
                format!("192.0.2.{id}")
            );
            assert_eq!(session.client_build, Some(build));
        }
    }

    #[test]
    fn image_loads_follow_the_dll_setting() {
        let image = |pid: u32, name: &str| ImageEvent {
            pid,
            base: 1,
            size: 2,
            checksum: 3,
            time_date_stamp: 4,
            default_base: 5,
            image_name: name.into(),
            timestamp: UtcTime(10),
        };
        for (setting, libraries) in [
            (DllEvents::None, 0),
            (DllEvents::UntrustedOnly, 1),
            (DllEvents::All, 1),
        ] {
            let sink = Collect::default();
            let settings = MonitorSettings {
                dll_events: setting,
                ..MonitorSettings::default()
            };
            let mut m = monitor(&sink, settings);
            let e = NoEnrichment;
            m.handle_decoded(KernelEvent::ProcessStart(start(10, 1, 0, 0)), &e);
            sink.0.lock().unwrap().clear();
            m.handle_decoded(
                KernelEvent::ImageLoad(image(10, "\\Device\\HarddiskVolume3\\p10.exe")),
                &e,
            );
            m.handle_decoded(
                KernelEvent::ImageLoad(image(10, "\\Device\\HarddiskVolume3\\x.dll")),
                &e,
            );
            m.handle_decoded(
                KernelEvent::ImageLoad(image(4, "\\SystemRoot\\drv.sys")),
                &e,
            );
            m.handle_decoded(KernelEvent::ImageUnload(image(10, "x.dll")), &e);
            let events = sink.0.lock().unwrap().clone();
            let kinds: Vec<_> = events
                .iter()
                .map(|e| match e {
                    TelemetryEvent::ImageLoad(i) => i.kind,
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(
                kinds.iter().filter(|k| **k == ImageKind::Library).count(),
                libraries,
                "{setting:?}"
            );
            assert!(kinds.contains(&ImageKind::Driver));
            assert!(!kinds.contains(&ImageKind::Executable));
            for event in &events {
                let TelemetryEvent::ImageLoad(i) = event else {
                    unreachable!()
                };
                if i.kind == ImageKind::Library {
                    assert_eq!(i.process, Some(key(10, 1)));
                    assert_eq!(i.image_path_normalised.as_deref(), Some("C:\\x.dll"));
                } else {
                    assert_eq!(i.process, None);
                    assert_eq!(i.image_path_normalised, None);
                }
            }
        }
    }

    #[test]
    fn drops_bad_records_and_full_trees_are_counted() {
        let sink = Collect(Mutex::default(), true);
        let counters = Arc::new(Counters::default());
        let mut m = ProcessMonitor::new(
            ProcessTree::new(1, DEFAULT_RETENTION),
            MonitorSettings {
                process_stop_events: false,
                ..MonitorSettings::default()
            },
            VolumeMap::new(),
            &sink,
            Arc::clone(&counters),
        );
        let e = NoEnrichment;
        let mut bad = encode::process_start(&start(1, 1, 0, 0), 0, 0);
        bad.data.truncate(3);
        m.handle(&bad, &e);
        assert_eq!(Counters::get(&counters.decode_errors), 1);
        m.handle_decoded(KernelEvent::ProcessStart(start(1, 1, 0, 0)), &e);
        // Full: the second start is reported without being recorded.
        m.handle_decoded(KernelEvent::ProcessStart(start(2, 2, 1, 1)), &e);
        assert!(m.tree().get(key(2, 2)).is_none());
        assert_eq!(Counters::get(&counters.dropped), 2);
        // A stop with stop events off emits nothing; an unknown stop is
        // ignored.
        let stop = |pid, created| {
            KernelEvent::ProcessStop(ProcessStop {
                pid,
                sequence: None,
                created: UtcTime(created),
                exited: UtcTime(9),
                exit_code: 1,
                image_name: "a".into(),
            })
        };
        m.handle_decoded(stop(1, 1), &e);
        m.handle_decoded(stop(7, 7), &e);
        assert_eq!(Counters::get(&counters.dropped), 2);
        assert_eq!(m.tick(UtcTime(i64::MAX)), 1);
        assert!(format!("{m:?}").contains("ProcessMonitor"));
        assert!(m.settings().process_stop_events.eq(&false));
    }

    #[test]
    fn the_post_start_action_sees_every_recorded_start() {
        struct Count(AtomicUsize);
        impl PostStartAction for Count {
            fn on_start(&self, _process: &ProcInfo) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let sink = Collect::default();
        let mut m = monitor(&sink, MonitorSettings::default());
        let action = Arc::new(Count(AtomicUsize::new(0)));
        m.set_post_start(action.clone());
        m.handle_decoded(KernelEvent::ProcessStart(start(1, 1, 0, 0)), &NoEnrichment);
        assert_eq!(action.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn enriched_tokens_win_over_the_start_record() {
        let sink = Collect::default();
        let mut m = monitor(&sink, MonitorSettings::default());
        let e = Fixed(Enrichment {
            token: Some(TokenFacts {
                integrity: Some(IntegrityLevel::High),
                ..TokenFacts::default()
            }),
            ..Enrichment::default()
        });
        m.handle_decoded(KernelEvent::ProcessStart(start(1, 1, 0, 0)), &e);
        let p = m.tree().get(key(1, 1)).unwrap();
        assert_eq!(p.token.integrity, Some(IntegrityLevel::High));
        assert_eq!(p.token.elevation, Some(Elevation::Limited));
        assert_eq!(p.command_line, CommandLine::Unavailable);
        assert_eq!(cmdline_text(&p.command_line), "");
        let _ = Duration::ZERO;
    }

    #[test]
    fn shared_tree_mirrors_start_exit_and_eviction() {
        let shared = Arc::new(std::sync::RwLock::new(ProcessTree::new(
            100,
            DEFAULT_RETENTION,
        )));
        let sink = Collect::default();
        let mut m =
            monitor(&sink, MonitorSettings::default()).with_shared_tree(Arc::clone(&shared));
        m.handle_decoded(
            KernelEvent::ProcessStart(start(42, 10, 0, 0)),
            &NoEnrichment,
        );
        {
            let guard = shared.read().unwrap();
            assert!(guard.get(key(42, 10)).is_some());
        }
        m.handle_decoded(
            KernelEvent::ProcessStop(ProcessStop {
                pid: 42,
                sequence: None,
                created: UtcTime(10),
                exited: UtcTime(20),
                exit_code: 0,
                image_name: String::new(),
            }),
            &NoEnrichment,
        );
        {
            let guard = shared.read().unwrap();
            assert_eq!(guard.get(key(42, 10)).unwrap().end_time, Some(UtcTime(20)));
        }
        m.tick(UtcTime(i64::MAX));
        assert!(shared.read().unwrap().get(key(42, 10)).is_none());
    }

    #[test]
    fn snapshot_stores_normalised_loaded_modules() {
        let sink = Collect::default();
        let mut m = monitor(&sink, MonitorSettings::default());
        let mut s = snap(42, 10, None);
        s.loaded_modules = vec![
            r"\Device\HarddiskVolume3\Windows\System32\ntdll.dll".into(),
            r"C:\Apps\plugin.dll".into(),
        ];
        m.snapshot(vec![s]);
        let p = m.tree().get(key(42, 10)).unwrap();
        assert_eq!(
            p.loaded_modules,
            vec![
                r"C:\Windows\System32\ntdll.dll".to_owned(),
                r"C:\Apps\plugin.dll".to_owned(),
            ]
        );
    }

    #[test]
    fn image_load_emits_executable_on_path_or_pe_header_mismatch() {
        let sink = Collect::default();
        let mut m = monitor(&sink, MonitorSettings::default());
        let e = NoEnrichment;
        let mut ps = start(50, 100, 1, 1);
        ps.image_name = r"\Device\HarddiskVolume3\Apps\app.exe".into();
        ps.image_checksum = Some(0x1111);
        ps.time_date_stamp = Some(0x2222);
        m.handle_decoded(KernelEvent::ProcessStart(ps), &e);
        sink.0.lock().unwrap().clear();

        // Matching main executable with matching PE headers stays suppressed.
        m.handle_decoded(
            KernelEvent::ImageLoad(ImageEvent {
                pid: 50,
                base: 0x0040_0000,
                default_base: 0x0040_0000,
                size: 4096,
                checksum: 0x1111,
                time_date_stamp: 0x2222,
                timestamp: UtcTime(101),
                image_name: r"\Device\HarddiskVolume3\Apps\app.exe".into(),
            }),
            &e,
        );
        assert!(sink.0.lock().unwrap().is_empty());

        // Same path but mismatching checksum emits ImageKind::Executable.
        m.handle_decoded(
            KernelEvent::ImageLoad(ImageEvent {
                pid: 50,
                base: 0x0040_0000,
                default_base: 0x0040_0000,
                size: 4096,
                checksum: 0x9999,
                time_date_stamp: 0x2222,
                timestamp: UtcTime(102),
                image_name: r"\Device\HarddiskVolume3\Apps\app.exe".into(),
            }),
            &e,
        );
        // Different .exe loaded into the same process emits ImageKind::Executable.
        m.handle_decoded(
            KernelEvent::ImageLoad(ImageEvent {
                pid: 50,
                base: 0x0050_0000,
                default_base: 0x0050_0000,
                size: 4096,
                checksum: 0x3333,
                time_date_stamp: 0x4444,
                timestamp: UtcTime(103),
                image_name: r"\Device\HarddiskVolume3\Temp\hollow.exe".into(),
            }),
            &e,
        );

        let events = sink.0.lock().unwrap().clone();
        assert_eq!(events.len(), 2);
        for ev in events {
            let TelemetryEvent::ImageLoad(load) = ev else {
                panic!("expected ImageLoad, got {ev:?}");
            };
            assert_eq!(load.kind, ImageKind::Executable);
            assert_eq!(load.process, Some(key(50, 100)));
        }
    }
}
