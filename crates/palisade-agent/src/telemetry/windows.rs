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
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use palisade_core::path::VolumeMap;
use palisade_core::platform::{Clock, ProcessInfo, ProcessKey, SessionKind};

use super::kernel::RawEvent;
use super::monitor::{Enricher, Enrichment, MonitorSettings, ProcessMonitor, SnapshotProcess};
use super::output::{Counters, TelemetrySink};
use super::session::{
    ActiveSession, ProviderEnableError, TraceBackend, TraceBuffers, TraceSession, TraceStats,
};
use super::tree::{DEFAULT_CAPACITY, DEFAULT_RETENTION, ProcessTree, TokenFacts};
use super::{SESSION_NAME, health_of};
use crate::ffi::{etw, snapshot};
use crate::platform::SystemClock;
use crate::platform::windows::{WindowsIdentity, WindowsProcesses};
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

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

/// How often loss counters are read and expired processes evicted.
const TICK: Duration = Duration::from_secs(5);

/// Reads command lines, tokens, and SCM service mapping through the OS.
struct OsEnricher {
    processes: WindowsProcesses,
    identity: WindowsIdentity,
    services: Mutex<Option<HashMap<u32, String>>>,
}

impl OsEnricher {
    fn new() -> Self {
        Self {
            processes: WindowsProcesses,
            identity: WindowsIdentity::new(),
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

pub(super) fn volume_map() -> VolumeMap {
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
            Some(SnapshotProcess {
                record,
                token,
                is_service,
                service_name,
            })
        })
        .collect()
}

/// The process monitor subsystem.
pub struct EtwProcessMonitor {
    sink: Arc<dyn TelemetrySink>,
    settings: MonitorSettings,
    counters: Arc<Counters>,
    status: Mutex<Option<String>>,
    live_session: Mutex<std::sync::Weak<ActiveSession<etw::Session>>>,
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
            counters: Arc::new(Counters::default()),
            status: Mutex::new(None),
            live_session: Mutex::default(),
        }
    }

    /// Query the session opened by this monitor, including the kernel logger fallback.
    pub(crate) fn etw_liveness(&self) -> crate::health::selftest::CheckOutcome {
        use crate::health::selftest::CheckOutcome;
        let session = self
            .live_session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        match session.map(|session| session.stats()) {
            Some(Ok(_)) => match self.health() {
                Health::Healthy => CheckOutcome::ok("process monitor ETW session active"),
                Health::Degraded(reason) | Health::Unhealthy(reason) => CheckOutcome::fail(reason),
            },
            Some(Err(error)) => CheckOutcome::fail(format!("ETW session query failed: {error}")),
            None => CheckOutcome::fail("process monitor has no active ETW session"),
        }
    }

    fn set_status(&self, status: Option<String>) {
        *self.status.lock().unwrap_or_else(PoisonError::into_inner) = status;
    }
}

fn consumer(name: &str, tx: SyncSender<RawEvent>, counters: &Counters) -> std::io::Result<()> {
    etw::consume(name, &mut |raw| match tx.try_send(raw) {
        Ok(()) => {}
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
            Counters::bump(&counters.queue_dropped);
        }
    })
}

#[cfg(test)]
mod tests;

fn worker(
    rx: Receiver<RawEvent>,
    mut monitor: ProcessMonitor<Arc<dyn TelemetrySink>>,
    enricher: OsEnricher,
) {
    let clock = SystemClock;
    loop {
        match rx.recv_timeout(TICK) {
            Ok(raw) => monitor.handle(&raw, &enricher),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        monitor.tick(clock.now_utc());
    }
}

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
        let status = self
            .status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        health_of(&self.counters, status)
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
            let stopper = session.handle().stopper();
            let active_name = session.session_name().to_owned();

            let this = Arc::clone(&self);
            let (tx, rx) = sync_channel(QUEUE_CAPACITY);
            let counters = Arc::clone(&self.counters);
            let consumer = std::thread::Builder::new()
                .name("palisade-etw".into())
                .spawn(move || consumer(&active_name, tx, &counters))
                .map_err(|e| SubsystemError::new(format!("ETW consumer thread: {e}")))?;

            let enricher = OsEnricher::new();
            let mut monitor = ProcessMonitor::new(
                ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
                this.settings.clone(),
                volume_map(),
                Arc::clone(&this.sink),
                Arc::clone(&this.counters),
            );
            // The session is already running, so a process that starts
            // during the snapshot is seen by one or the other (or both,
            // and merged).
            monitor.snapshot(startup_snapshot(&enricher));
            let worker = std::thread::Builder::new()
                .name("palisade-procmon".into())
                .spawn(move || worker(rx, monitor, enricher))
                .map_err(|e| SubsystemError::new(format!("process monitor thread: {e}")))?;
            let mut host_events = ctx.host_events();
            let mut host_events_open = true;
            *this
                .live_session
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(&session);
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
                        match session.stats() {
                            Ok(s) => {
                                let lost = s.total_lost();
                                this.counters.os_lost.store(lost, std::sync::atomic::Ordering::Relaxed);
                                this.set_status(None);
                            }
                            Err(_) => {
                                this.set_status(Some(
                                    palisade_proto::comms::health::ETW_SESSION_LOST.to_owned(),
                                ));
                                return Err(SubsystemError::new(
                                    palisade_proto::comms::health::ETW_SESSION_LOST,
                                ));
                            }
                        }
                        if consumer.is_finished() || worker.is_finished() {
                            this.set_status(Some(
                                palisade_proto::comms::health::ETW_SESSION_LOST.to_owned(),
                            ));
                            return Err(SubsystemError::new(
                                palisade_proto::comms::health::ETW_SESSION_LOST,
                            ));
                        }
                    }
                }
            }
            stopper.stop();
            drop(session);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = consumer.join();
                let _ = worker.join();
            })
            .await;
            Ok(())
        })
    }
}
