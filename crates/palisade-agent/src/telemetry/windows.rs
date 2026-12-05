//! The process monitor subsystem on Windows (#59).
//!
//! Three parts:
//!
//! 1. The **ETW consumer** thread runs `ProcessTrace` on the
//!    `Palisade-Agent-Trace` session. Its callback only copies the record
//!    and offers it to a bounded queue; a full queue drops the record and
//!    counts it. It never blocks the OS's delivery.
//! 2. The **monitor** thread takes records from the queue and runs the
//!    portable [`ProcessMonitor`], reading command lines and tokens through
//!    the platform backends.
//! 3. The async **subsystem** starts both, reports the session's loss
//!    counters in its health, evicts expired processes, and on stop ends
//!    the session, which ends both threads.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use palisade_core::path::VolumeMap;
use palisade_core::platform::{ProcessInfo, ProcessKey, SessionKind};

use super::SESSION_NAME;
use super::health_window::{AWAITING_PROGRESS, HealthWindow, TICK};
use super::kernel::RawEvent;
use super::monitor::{Enricher, Enrichment, MonitorSettings, ProcessMonitor, SnapshotProcess};
use super::output::{Counters, TelemetrySink};
use super::session::{
    ActiveSession, ProviderEnableError, TraceBackend, TraceBuffers, TraceSession, TraceStats,
};
use super::tree::{DEFAULT_CAPACITY, DEFAULT_RETENTION, ProcessTree, TokenFacts};
use crate::ffi::{etw, snapshot};
use crate::platform::windows::{WindowsIdentity, WindowsProcesses};
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};
use palisade_proto::comms::health::ETW_SESSION_LOST;

/// 64 KiB buffers, at least 16 and at most 256 of them (#59).
const BUFFERS: etw::Buffers = etw::Buffers {
    size_kb: 64,
    min: 16,
    max: 256,
};

const TRACE_BUFFERS: TraceBuffers = TraceBuffers {
    size_kb: BUFFERS.size_kb,
    min: BUFFERS.min,
    max: BUFFERS.max,
};

struct WindowsEtwBackend;

impl TraceBackend for WindowsEtwBackend {
    type Handle = etw::Session;

    fn start_modern(&self, name: &str, buffers: TraceBuffers) -> io::Result<Self::Handle> {
        etw::Session::start(
            name,
            etw::Buffers {
                size_kb: buffers.size_kb,
                min: buffers.min,
                max: buffers.max,
            },
        )
    }

    fn start_kernel_logger(
        &self,
        buffers: TraceBuffers,
        enable_flags: u32,
    ) -> io::Result<Self::Handle> {
        etw::Session::start_kernel_logger(
            etw::Buffers {
                size_kb: buffers.size_kb,
                min: buffers.min,
                max: buffers.max,
            },
            enable_flags,
        )
    }
}

impl TraceSession for etw::Session {
    fn enable_provider(&self, provider: u128, keywords: u64) -> Result<(), ProviderEnableError> {
        self.enable_classified(provider, keywords)
    }

    fn disable_provider(&self, provider: u128) -> io::Result<()> {
        self.disable(provider)
    }

    fn stats(&self) -> io::Result<TraceStats> {
        self.stats().map(|s| TraceStats {
            events_lost: s.events_lost,
            realtime_buffers_lost: s.realtime_buffers_lost,
            log_buffers_lost: s.log_buffers_lost,
        })
    }

    fn stop(&self) -> io::Result<()> {
        self.stopper().stop();
        Ok(())
    }
}

/// Machine roots shared by policy evaluation and installer scope matching.
/// Per-user roots are resolved separately for the observed process token.
#[must_use]
pub(super) fn learning_path_variables() -> palisade_policy::facts::PathVariables {
    use palisade_policy::facts::{PathVariable, PathVariables};
    let mut variables = PathVariables::new();
    if let Ok(system) = crate::ffi::eventlog::system_directory()
        && let Some(native) = system.to_str()
    {
        variables.set(PathVariable::System32, &[native]);
        if let Some(windows) = system.parent() {
            if let Some(drive) = windows.ancestors().last().and_then(std::path::Path::to_str) {
                variables.set(PathVariable::OsDrive, &[drive]);
            }
            if let Some(root) = windows.to_str() {
                variables.set(PathVariable::Windir, &[root]);
            }
            let wow64 = windows.join("SysWOW64");
            if wow64.is_dir()
                && let Some(path) = wow64.to_str()
            {
                variables.set(PathVariable::System32, &[native, path]);
            }
        }
    }
    let program_files: Vec<_> = ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .collect();
    variables.set(
        PathVariable::ProgramFiles,
        &program_files.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    for (name, variable) in [
        ("ProgramData", PathVariable::ProgramData),
        ("PUBLIC", PathVariable::Public),
    ] {
        if let Ok(value) = std::env::var(name) {
            variables.set(variable, &[&value]);
        }
    }
    variables
}

/// The raw record queue between the consumer and the monitor.
const QUEUE_CAPACITY: usize = 50_000;

/// Reads command lines, tokens, and SCM service mapping through the OS.
struct OsEnricher {
    processes: WindowsProcesses,
    identity: Arc<WindowsIdentity>,
    services: Mutex<Option<HashMap<u32, String>>>,
}

impl OsEnricher {
    fn new(identity: Arc<WindowsIdentity>) -> Self {
        Self {
            processes: WindowsProcesses,
            identity,
            services: Mutex::new(snapshot::service_pid_map().ok()),
        }
    }

    fn service_for(&self, pid: u32, refresh_if_missing: bool) -> (Option<bool>, Option<String>) {
        let mut guard = self.services.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(map) = guard.as_ref()
            && let Some(name) = map.get(&pid)
        {
            return (Some(true), Some(name.clone()));
        }
        if refresh_if_missing && let Ok(fresh) = snapshot::service_pid_map() {
            let found = fresh.get(&pid).cloned();
            *guard = Some(fresh);
            return (Some(found.is_some()), found);
        }
        match guard.as_ref() {
            Some(_) => (Some(false), None),
            None => (None, None),
        }
    }
}

fn token_facts(identity: &WindowsIdentity, key: ProcessKey) -> Option<TokenFacts> {
    TokenFacts::read(identity, key).ok()
}

impl Enricher for OsEnricher {
    fn issuing_process(&self, tid: u32, event_filetime: u64) -> Option<ProcessKey> {
        crate::ffi::thread_owner_at(tid, event_filetime)
    }

    fn session(
        &self,
        id: u32,
        known: Option<SessionKind>,
    ) -> Option<palisade_proto::events::TerminalSession> {
        use palisade_proto::events::{TerminalSession, TerminalSessionKind};
        let kind = if id == 0 {
            SessionKind::Services
        } else {
            known.unwrap_or_else(|| {
                crate::platform::nt::session_kind(id, crate::ffi::session_protocol(id).ok())
            })
        };
        match kind {
            SessionKind::RemoteDesktop => Some(crate::ffi::remote_session(id)),
            SessionKind::Unknown => None,
            SessionKind::Console | SessionKind::Services => Some(TerminalSession {
                kind: if kind == SessionKind::Services {
                    TerminalSessionKind::Services
                } else {
                    TerminalSessionKind::Console
                },
                client_hostname: None,
                client_ip: None,
                client_build: None,
            }),
        }
    }

    fn enrich(&self, key: ProcessKey) -> Enrichment {
        let record = self.processes.get(key).ok();
        let token = token_facts(&self.identity, key);
        let in_services_session = token.as_ref().is_some_and(|t| t.session_id == Some(0));
        let (is_service, service_name) = self.service_for(key.pid, in_services_session);
        let (machine, command_line, cwd, is_packaged, package_full_name, protection) = match record
        {
            Some(r) => (
                r.machine,
                r.command_line,
                r.cwd,
                r.is_packaged,
                r.package_full_name,
                r.protection,
            ),
            None => (None, None, None, None, None, None),
        };
        Enrichment {
            machine,
            command_line,
            cwd,
            token,
            is_service,
            service_name,
            is_packaged,
            package_full_name,
            protection,
        }
    }
}

pub(crate) fn volume_map() -> VolumeMap {
    let mut map = VolumeMap::new();
    for letter in 'A'..='Z' {
        if let Some(device) = snapshot::drive_device(letter) {
            map.insert(&device, letter);
        }
    }
    map
}

fn startup_snapshot(enricher: &OsEnricher) -> Vec<SnapshotProcess> {
    let Ok(ids) = snapshot::process_ids() else {
        tracing::warn!("cannot list processes; the process tree starts empty");
        return Vec::new();
    };
    ids.into_iter()
        .filter(|&pid| pid > 4)
        .filter_map(|pid| {
            let record = enricher.processes.by_pid(pid).ok()?;
            let token = token_facts(&enricher.identity, record.key);
            let (is_service, service_name) = enricher.service_for(pid, false);
            let loaded_modules = snapshot::process_modules(pid).unwrap_or_default();
            Some(SnapshotProcess {
                record,
                token,
                is_service,
                service_name,
                loaded_modules,
            })
        })
        .collect()
}

/// The process monitor subsystem.
pub struct EtwProcessMonitor {
    sink: Arc<dyn TelemetrySink>,
    settings: MonitorSettings,
    shared_tree: Arc<std::sync::RwLock<ProcessTree>>,
    identity: Arc<WindowsIdentity>,
    live: Mutex<Option<RunningMonitor>>,
}

struct RunningMonitor {
    session: std::sync::Weak<ActiveSession<etw::Session>>,
    consumer: std::thread::JoinHandle<io::Result<()>>,
    worker: std::thread::JoinHandle<()>,
    counters: Arc<Counters>,
    snapshot_tx: SyncSender<super::monitor::ProcessSnapshotRequest>,
    window: HealthWindow,
    last_stimulus: Option<Instant>,
}

impl RunningMonitor {
    fn stats(&self) -> Option<etw::SessionStats> {
        if self.consumer.is_finished() || self.worker.is_finished() {
            return None;
        }
        self.session.upgrade()?.handle().stats().ok()
    }

    fn observe(&mut self, liveness: bool) -> (Health, Option<etw::SessionStats>) {
        let stats = self.stats();
        let lost = stats.map(|s| {
            u64::from(s.events_lost)
                + u64::from(s.realtime_buffers_lost)
                + u64::from(s.log_buffers_lost)
        });
        let now = Instant::now();
        let health = self.window.observe(now, &self.counters, lost, liveness);
        if liveness
            && matches!(&health, Health::Degraded(reason) if reason == AWAITING_PROGRESS)
            && self
                .last_stimulus
                .is_none_or(|at| now.duration_since(at) >= TICK)
        {
            // On a quiet machine, give the next probe a real process record.
            // Launch success itself is never evidence of ETW delivery.
            self.last_stimulus = Some(now);
            if let Ok(exe) = std::env::current_exe() {
                use std::process::{Command, Stdio};
                let _ = Command::new(exe)
                    .arg("--version")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
        }
        (health, stats)
    }
}

impl std::fmt::Debug for EtwProcessMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtwProcessMonitor").finish_non_exhaustive()
    }
}

impl EtwProcessMonitor {
    /// A monitor that sends its events to `sink`.
    pub fn new(sink: Arc<dyn TelemetrySink>, settings: MonitorSettings) -> Self {
        Self {
            sink,
            settings,
            shared_tree: Arc::new(std::sync::RwLock::new(ProcessTree::new(
                DEFAULT_CAPACITY,
                DEFAULT_RETENTION,
            ))),
            identity: Arc::new(WindowsIdentity::new()),
            live: Mutex::default(),
        }
    }

    /// Returns a shared read handle to the live [`ProcessTree`] for concurrent
    /// OS event-log process enrichment (#58).
    #[must_use]
    pub fn shared_tree(&self) -> Arc<std::sync::RwLock<ProcessTree>> {
        Arc::clone(&self.shared_tree)
    }

    /// Queries the live process tree maintained by this monitor (#67).
    /// Returns `None` if the monitor is not currently running or did not reply.
    pub(crate) fn snapshot_processes(
        &self,
        include_tree: bool,
    ) -> Option<Vec<super::tree::ProcessSnapshot>> {
        let tx = {
            let live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
            live.as_ref()?.snapshot_tx.clone()
        };
        let (reply_tx, reply_rx) = sync_channel(1);
        tx.try_send((include_tree, reply_tx)).ok()?;
        reply_rx.recv_timeout(Duration::from_secs(2)).ok()
    }

    /// Refreshes the directory group memberships cached by this monitor's
    /// [`WindowsIdentity`] provider (#67).
    pub(crate) fn refresh_directory_groups(&self) -> Result<usize, String> {
        self.identity
            .refresh_directory_cache()
            .map_err(|e| e.to_string())
    }

    /// Query the session opened by this monitor, including the kernel logger fallback.
    pub(crate) fn etw_liveness(&self) -> crate::health::selftest::CheckOutcome {
        use crate::health::selftest::CheckOutcome;
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(run) = live.as_mut() else {
            return CheckOutcome::fail(ETW_SESSION_LOST);
        };
        let (health, stats) = run.observe(true);
        let Some(stats) = stats else {
            return CheckOutcome::fail(ETW_SESSION_LOST);
        };
        let c = &run.counters;
        let mut counts = format!(
            "received={} decoded={} decode_errors={} queue_dropped={} sink_dropped={} events_lost={} realtime_buffers_lost={} log_buffers_lost={} buffers={} free_buffers={}",
            Counters::get(&c.received),
            Counters::get(&c.decoded),
            Counters::get(&c.decode_errors),
            Counters::get(&c.queue_dropped),
            Counters::get(&c.dropped),
            stats.events_lost,
            stats.realtime_buffers_lost,
            stats.log_buffers_lost,
            stats.buffers,
            stats.free_buffers,
        );
        if let Some((provider, id, version)) = *c
            .last_rejected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            use super::kernel::{KERNEL_FILE, KERNEL_PROCESS, NT_KERNEL_IMAGE, NT_KERNEL_PROCESS};
            use std::fmt::Write as _;
            let provider = match provider {
                KERNEL_PROCESS => "process",
                KERNEL_FILE => "file",
                NT_KERNEL_PROCESS => "classic-process",
                NT_KERNEL_IMAGE => "classic-image",
                _ => "other",
            };
            let _ = write!(counts, " rejected={provider}/{id}/{version}");
        }
        match health {
            Health::Healthy => {
                CheckOutcome::ok(format!("process monitor ETW session active; {counts}"))
            }
            Health::Degraded(reason) | Health::Unhealthy(reason) => {
                CheckOutcome::fail(format!("{reason}; {counts}"))
            }
        }
    }
}

fn consumer(name: &str, tx: SyncSender<RawEvent>, counters: &Counters) -> std::io::Result<()> {
    etw::consume(name, &mut |raw| {
        Counters::bump(&counters.received);
        match tx.try_send(raw) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                Counters::bump(&counters.queue_dropped);
            }
        }
    })
}

#[cfg(test)]
mod tests;

impl Subsystem for EtwProcessMonitor {
    fn name(&self) -> &'static str {
        super::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn dependencies(&self) -> &[&'static str] {
        &[crate::host::ConfigSubsystem::NAME]
    }

    fn health(&self) -> Health {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        live.as_mut()
            .map(|run| run.observe(false).0)
            .unwrap_or_else(|| Health::Degraded(ETW_SESSION_LOST.into()))
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let session = ActiveSession::open(
                &WindowsEtwBackend,
                SESSION_NAME,
                TRACE_BUFFERS,
                &self.settings,
            )
            .map_err(|e| SubsystemError::new(format!("trace session: {e}")))?;
            let session = Arc::new(session);
            let window = HealthWindow::new(Instant::now());
            let active_name = session.session_name().to_owned();

            let this = Arc::clone(&self);
            let (tx, rx) = sync_channel(QUEUE_CAPACITY);
            let counters = Arc::new(Counters::default());
            let consumer_counters = Arc::clone(&counters);
            let consumer = std::thread::Builder::new()
                .name("palisade-etw".into())
                .spawn(move || {
                    if let Err(error) = crate::ffi::set_etw_consumer_priority() {
                        tracing::debug!(%error, "could not raise ETW consumer thread priority");
                    }
                    consumer(&active_name, tx, &consumer_counters)
                })
                .map_err(|e| SubsystemError::new(format!("ETW consumer thread: {e}")))?;

            // Reconcile the shared tree before seeding a fresh snapshot so
            // processes that exited during an ETW restart do not stay live.
            this.shared_tree
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            let enricher = OsEnricher::new(Arc::clone(&this.identity));
            let (snapshot_tx, snapshot_rx) = sync_channel(8);
            let mut monitor = ProcessMonitor::new(
                ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
                this.settings.clone(),
                volume_map(),
                Arc::clone(&this.sink),
                Arc::clone(&counters),
            )
            .with_shared_tree(Arc::clone(&this.shared_tree));
            monitor.set_snapshot_requests(snapshot_rx);
            // The session is already running, so a process that starts
            // during the snapshot is seen by one or the other (or both,
            // and merged).
            monitor.snapshot(startup_snapshot(&enricher));
            let ctx = Arc::new(ctx);
            let worker_ctx = Arc::clone(&ctx);
            let worker = std::thread::Builder::new()
                .name("palisade-procmon".into())
                .spawn(move || monitor.run_queue(&rx, &enricher, &worker_ctx, TICK))
                .map_err(|e| SubsystemError::new(format!("process monitor thread: {e}")))?;
            let mut host_events = ctx.host_events();
            let mut host_events_open = true;
            *this.live.lock().unwrap_or_else(PoisonError::into_inner) = Some(RunningMonitor {
                session: Arc::downgrade(&session),
                consumer,
                worker,
                counters,
                snapshot_tx,
                window,
                last_stimulus: None,
            });
            ctx.set_ready();

            let mut tick = tokio::time::interval(TICK);
            loop {
                tokio::select! {
                    _ = ctx.stopped() => break,
                    event = host_events.recv(), if host_events_open => match event {
                        Ok(crate::control::HostEvent::Session { change, session_id }) => {
                            this.sink.on_session_change(change, session_id);
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            host_events_open = false;
                        }
                    },
                    _ = tick.tick() => {
                        let mut live = this.live.lock().unwrap_or_else(PoisonError::into_inner);
                        if live.as_mut().and_then(|run| run.observe(false).1).is_none() {
                            live.take();
                            return Err(SubsystemError::new(ETW_SESSION_LOST));
                        }
                    }
                }
            }
            let run = this
                .live
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(run) = run {
                let _ = tokio::task::spawn_blocking(move || {
                    drop(session);
                    let _ = run.consumer.join();
                    let _ = run.worker.join();
                })
                .await;
            }
            Ok(())
        })
    }
}
