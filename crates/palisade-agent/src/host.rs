//! The service host: runtime, logging, the built-in subsystems and the
//! platform-independent run loop shared by console and service mode.

#![forbid(unsafe_code)]

pub(crate) mod diagnostics;

use std::{
    future::Future,
    io,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, Once, OnceLock},
    time::Duration,
};

use tokio::{
    runtime::Runtime,
    sync::{broadcast, mpsc, watch},
};
use tracing_subscriber::filter::LevelFilter;

use crate::{
    boot::{self, BootMode},
    cli::Args,
    clock::ClockMonitor,
    config::{self, AgentConfig, LoadedConfig, LogFiles, LogLevel, RuntimeConfig},
    control::{Control, HostEvent, TamperGuard},
    inventory::subsystem::{InventorySubsystem, NoVolumes},
    logfile::RotatingFile,
    platform::SystemClock,
    subsystem::{BoxFuture, Criticality, Subsystem, SubsystemContext, SubsystemError},
    supervisor::{HostEvents, RestartPolicy, ShutdownReport, Supervisor, SupervisorError},
};

/// Budget for a requested stop (service `STOP`, Ctrl-C).
pub const STOP_BUDGET: Duration = Duration::from_secs(20);
/// Budget when the machine is shutting down (`SHUTDOWN`, `PRESHUTDOWN`).
pub const SHUTDOWN_BUDGET: Duration = Duration::from_secs(10);

/// Why the agent is stopping, and how long it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopRequest {
    /// Why.
    pub reason: StopReason,
    /// The overall shutdown budget.
    pub budget: Duration,
}

/// The source of a [`StopRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// Ctrl-C or `SIGTERM` in console mode, or `STOP` from the service
    /// control manager.
    Requested,
    /// The machine is shutting down.
    SystemShutdown,
    /// An administrator asked the agent to restart itself.
    Restart,
    /// Whoever could request a stop has gone away.
    ChannelClosed,
}

impl StopRequest {
    /// A [`StopReason::Requested`] stop with [`STOP_BUDGET`].
    pub const REQUESTED: Self = Self {
        reason: StopReason::Requested,
        budget: STOP_BUDGET,
    };
    /// A [`StopReason::Restart`] stop with [`STOP_BUDGET`].
    pub const RESTART: Self = Self {
        reason: StopReason::Restart,
        budget: STOP_BUDGET,
    };
    /// A [`StopReason::SystemShutdown`] stop with [`SHUTDOWN_BUDGET`].
    pub const SYSTEM_SHUTDOWN: Self = Self {
        reason: StopReason::SystemShutdown,
        budget: SHUTDOWN_BUDGET,
    };
}

/// Whether the service ended the way it should. The service control manager
/// takes an error exit for a crash and restarts the service a second later,
/// which must not follow a stop it was asked for: an installer that stopped
/// the agent to replace it would find it running, and protected, again. A
/// subsystem that was too slow to stop is in the log.
#[must_use]
pub fn stopped_as_asked(request: StopRequest, report: &ShutdownReport) -> bool {
    match request.reason {
        StopReason::Requested | StopReason::SystemShutdown => true,
        // Being started again is what a restart is for.
        StopReason::Restart | StopReason::ChannelClosed => report.is_clean(),
    }
}

/// Builds the multi-threaded runtime: `min(4, cores)` workers unless
/// configured, and a bounded blocking pool for file I/O and hashing.
///
/// Sizes that [`AgentConfig::validate`](crate::config::AgentConfig::validate)
/// rejects are an `InvalidInput` error here too, rather than a panic in the
/// runtime builder.
pub fn build_runtime(runtime: &RuntimeConfig) -> io::Result<Runtime> {
    let check = AgentConfig {
        runtime: *runtime,
        ..AgentConfig::default()
    };
    check
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(runtime.effective_worker_threads(cores))
        .max_blocking_threads(runtime.max_blocking_threads)
        .thread_name("palisade-agent")
        .enable_all()
        .build()
}

/// The handle that changes the log level of the subscriber
/// [`init_logging`] installed.
static LOG_LEVEL: OnceLock<Arc<diagnostics::LogFilter>> = OnceLock::new();

fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

/// Sends `tracing` records at or above `level` to standard error and, if
/// `file` is given, to a rotating log file as well. The event-log channel is
/// still to come (#56). Safe to call more than once; only the first call has
/// an effect. The level can be changed later with [`set_log_level`].
pub fn init_logging(level: LogLevel, file: Option<RotatingFile>) {
    use tracing_subscriber::{fmt, layer::SubscriberExt};
    let handle = Arc::new(diagnostics::LogFilter::new(level_filter(level)));
    let subscriber = tracing_subscriber::registry()
        .with(handle.layer())
        .with(fmt::layer().with_writer(io::stderr).with_ansi(false))
        .with(file.map(|file| fmt::layer().with_writer(file).with_ansi(false)));
    if tracing::subscriber::set_global_default(subscriber).is_ok() {
        let _ = LOG_LEVEL.set(handle);
    }
}

/// Opens the rotating log file in the default log directory
/// ([`config::log_dir`]), if there is one. A directory that cannot be found
/// or opened is reported on standard error, and the agent logs to standard
/// error only: logging never stops the agent.
pub fn open_log_file(files: LogFiles) -> Option<RotatingFile> {
    let dir = match config::log_dir() {
        Ok(Some(dir)) => dir,
        Ok(None) => return None,
        Err(e) => {
            eprintln!("palisade-agent: no log file: {e}");
            return None;
        }
    };
    match RotatingFile::open(&dir, files.files, files.max_bytes()) {
        Ok(file) => Some(file),
        Err(e) => {
            eprintln!(
                "palisade-agent: cannot open the log file in {}: {e}",
                dir.display()
            );
            None
        }
    }
}

/// Changes the level of the subscriber [`init_logging`] installed, at run
/// time (a reloaded configuration, and later IPC or policy). Returns `false`
/// if this process's subscriber was not installed by [`init_logging`].
pub fn set_log_level(level: LogLevel) -> bool {
    let Some(handle) = LOG_LEVEL.get() else {
        return false;
    };
    handle.set_base(level_filter(level));
    true
}

/// Temporarily raises the agent log level (globally or for one subsystem) for
/// `duration_secs` (clamped to `1..=86400`), reverting automatically at expiry (#67).
pub fn set_temporary_log_level(
    level: LogLevel,
    subsystem: Option<String>,
    duration_secs: u32,
) -> bool {
    let Some(handle) = LOG_LEVEL.get() else {
        return false;
    };
    let duration = Duration::from_secs(u64::from(duration_secs.clamp(1, 86_400)));
    let _ = handle.set_temporary_override(
        level_filter(level),
        subsystem,
        duration,
        std::time::Instant::now(),
    );
    true
}

/// Routes panics to the log, with a backtrace. Panics inside subsystem tasks
/// are then contained by the supervisor; this only records them.
pub fn install_panic_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let backtrace = std::backtrace::Backtrace::force_capture();
            let thread = std::thread::current();
            tracing::error!(
                thread = thread.name().unwrap_or("unnamed"),
                %info,
                %backtrace,
                "panic"
            );
        }));
    });
}

/// The `config` subsystem: holds the effective configuration (install-time
/// file overlaid with policy-delivered agent settings, including `tamper.*`)
/// and publishes every change of it.
///
/// Other subsystems get a receiver from [`ConfigSubsystem::subscribe`] or
/// [`ConfigSubsystem::subscribe_effective`] when they are registered, and
/// declare a dependency on [`ConfigSubsystem::NAME`].
///
/// On [`HostEvent::ParamChange`] (the service's `PARAMCHANGE` control), it
/// reads the configuration again from where it was first read: the same
/// file, or the default path if the agent started on built-in defaults. A
/// reload that fails keeps the current configuration and logs the error;
/// it never falls back to the defaults, which could be weaker (ADR 0018).
/// The log level applies at once. Runtime sizes apply at the next start.
type OverrideLoader = Arc<dyn Fn() -> Option<crate::settings::OverrideSource> + Send + Sync>;

fn default_override_loader() -> OverrideLoader {
    Arc::new(|| {
        let path = config::overrides_path().ok()??;
        let ancestors: Vec<PathBuf> = path
            .ancestors()
            .skip(1)
            .map(std::path::Path::to_path_buf)
            .collect();
        match crate::settings::OverrideSource::read(
            &crate::platform::StdFileSystem,
            &path,
            &ancestors,
        ) {
            Ok(src) => src,
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "could not read local overrides file");
                None
            }
        }
    })
}

/// The `config` subsystem: publishes the effective configuration, watches
/// policy activations, and reloads on `PARAMCHANGE`.
pub struct ConfigSubsystem {
    base: std::sync::Mutex<LoadedConfig>,
    current: watch::Sender<LoadedConfig>,
    effective: watch::Sender<crate::settings::Effective>,
    last_policy: std::sync::Mutex<Option<crate::settings::PolicySettings>>,
    policy_cache: std::sync::Mutex<Option<Arc<crate::policy_cache::PolicyCache>>>,
    override_loader: OverrideLoader,
}

impl std::fmt::Debug for ConfigSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigSubsystem")
            .field("effective", &*self.effective.borrow())
            .finish_non_exhaustive()
    }
}

impl ConfigSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "config";

    /// Wraps a loaded configuration.
    pub fn new(loaded: LoadedConfig) -> Self {
        Self::with_override_loader(loaded, default_override_loader())
    }

    /// Wraps a loaded configuration with a custom `overrides.toml` loader
    /// (used in tests to inject protected or untrusted local overrides, #56).
    pub fn with_override_loader(loaded: LoadedConfig, override_loader: OverrideLoader) -> Self {
        let overrides = (override_loader)();
        let eff = crate::settings::resolve(&loaded, None, overrides.as_ref());
        let initial = LoadedConfig {
            config: eff.config.clone(),
            source: loaded.source.clone(),
        };
        Self {
            base: std::sync::Mutex::new(loaded),
            current: watch::channel(initial).0,
            effective: watch::channel(eff).0,
            last_policy: std::sync::Mutex::new(None),
            policy_cache: std::sync::Mutex::new(None),
            override_loader,
        }
    }

    /// Attaches the live [`crate::policy_cache::PolicyCache`] so policy-delivered
    /// settings (`tamper.level`, `tamper.config_read_level`, `advanced.*`) are
    /// resolved automatically as bundles activate (#56, #220).
    pub fn attach_policy_cache(&self, cache: Arc<crate::policy_cache::PolicyCache>) {
        *self
            .policy_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cache);
    }

    /// The effective configuration now.
    pub fn config(&self) -> AgentConfig {
        self.current.borrow().config.clone()
    }

    /// The full resolved configuration, including layer sources and validated
    /// advanced settings.
    pub fn effective(&self) -> crate::settings::Effective {
        self.effective.borrow().clone()
    }

    /// A receiver that sees every change of the effective configuration.
    pub fn subscribe(&self) -> watch::Receiver<LoadedConfig> {
        self.current.subscribe()
    }

    /// A receiver that sees every change of the full [`crate::settings::Effective`].
    pub fn subscribe_effective(&self) -> watch::Receiver<crate::settings::Effective> {
        self.effective.subscribe()
    }

    /// Applies policy-delivered [`palisade_policy::model::PolicySettings`] onto
    /// the install-time configuration layer, publishing updates if anything
    /// changed. Returns `true` when the effective configuration changed.
    pub fn apply_policy(&self, policy: &palisade_policy::model::PolicySettings) -> bool {
        let mapped = crate::settings::PolicySettings::from_policy(policy);
        let base = self
            .base
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let overrides = (self.override_loader)();
        let next_eff = crate::settings::resolve(&base, Some(&mapped), overrides.as_ref());
        *self
            .last_policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(mapped);
        if next_eff == *self.effective.borrow() {
            return false;
        }
        let next_loaded = LoadedConfig {
            config: next_eff.config.clone(),
            source: base.source,
        };
        let previous = self.current.borrow().clone();
        if next_loaded.config.log_level != previous.config.log_level {
            set_log_level(next_loaded.config.log_level);
        }
        tracing::info!(
            tamper_level = next_loaded.config.tamper.level.as_str(),
            config_read_level = next_loaded.config.tamper.config_read_level,
            "policy-delivered agent settings applied"
        );
        self.effective.send_replace(next_eff);
        self.current.send_replace(next_loaded);
        true
    }

    fn sync_from_policy_cache(&self) {
        let cache = self
            .policy_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cache) = cache {
            let active = cache.current();
            let snapshot = active.policy();
            let settings = &snapshot.policy().document().policy.settings;
            let _ = self.apply_policy(settings);
        }
    }

    /// Reads the configuration again and applies it if it loaded. Returns
    /// whether it changed.
    pub fn reload(&self) -> Result<bool, config::ConfigError> {
        let source = self
            .base
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .source
            .clone();
        let next_base = config::load(source.as_deref())?;
        let policy = self
            .last_policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let overrides = (self.override_loader)();
        let next_eff = crate::settings::resolve(&next_base, policy.as_ref(), overrides.as_ref());
        let next = LoadedConfig {
            config: next_eff.config.clone(),
            source: next_base.source.clone(),
        };
        let previous = self.current.borrow().clone();
        *self
            .base
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_base;
        if next == previous && next_eff == *self.effective.borrow() {
            return Ok(false);
        }
        if next.config.runtime != previous.config.runtime
            || next.config.log_files != previous.config.log_files
        {
            tracing::warn!(
                "runtime sizes or log rotation changed; they apply when the agent restarts"
            );
        }
        if next.config.compliance != previous.config.compliance {
            tracing::warn!("compliance probe settings changed; they apply when the agent restarts");
        }
        if next.config.log_level != previous.config.log_level {
            set_log_level(next.config.log_level);
        }
        tracing::info!(
            fail_mode = ?next.config.fail_mode,
            safe_mode_behaviour = ?next.config.safe_mode_behaviour,
            tamper_level = next.config.tamper.level.as_str(),
            config_read_level = next.config.tamper.config_read_level,
            log_level = ?next.config.log_level,
            "configuration reloaded"
        );
        self.effective.send_replace(next_eff);
        self.current.send_replace(next);
        Ok(true)
    }
}

impl Subsystem for ConfigSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::Critical
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let mut events = ctx.host_events();
            self.sync_from_policy_cache();
            {
                let loaded = self.current.borrow();
                tracing::info!(
                    source = %loaded.source.as_ref().map_or("built-in defaults".into(), |p| p.display().to_string()),
                    fail_mode = ?loaded.config.fail_mode,
                    safe_mode_behaviour = ?loaded.config.safe_mode_behaviour,
                    tamper_level = loaded.config.tamper.level.as_str(),
                    config_read_level = loaded.config.tamper.config_read_level,
                    "configuration loaded"
                );
            }
            ctx.set_ready();
            let mut policy_sync = tokio::time::interval(Duration::from_secs(5));
            policy_sync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    _ = policy_sync.tick() => self.sync_from_policy_cache(),
                    event = events.recv() => match event {
                        // A lagged receiver may have missed a reload request.
                        Ok(HostEvent::ParamChange) | Err(broadcast::error::RecvError::Lagged(_)) => {
                            let this = Arc::clone(&self);
                            match tokio::task::spawn_blocking(move || this.reload()).await {
                                Ok(Ok(_)) => {}
                                Ok(Err(e)) => tracing::error!(
                                    error = %e,
                                    "configuration reload failed; keeping the current configuration"
                                ),
                                Err(e) => tracing::error!(error = %e, "configuration reload did not finish"),
                            }
                        }
                        Ok(HostEvent::Power(crate::control::PowerChange::Resume)) => {
                            if let Some(filter) = LOG_LEVEL.get() {
                                filter.forget_server_time();
                            }
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            ctx.stopped().await;
                            return Ok(());
                        }
                    },
                }
            }
        })
    }
}

/// The portable host subsystems, with an in-memory inventory and event spool.
/// The service and console select the platform inventory in [`agent_supervisor_with`].
pub fn builtin_subsystems(loaded: &LoadedConfig) -> Vec<Arc<dyn Subsystem>> {
    let inventory = InventorySubsystem::new(Default::default(), Arc::new(NoVolumes));
    with_events(loaded, None, inventory, false, None, |_, _, _| Vec::new())
}

#[cfg(any(windows, test))]
pub(crate) type HostAdminRuntime = crate::ipc::AdminRuntime;
#[cfg(not(any(windows, test)))]
pub(crate) type HostAdminRuntime = ();

/// The service and console use the platform inventory and attach the OS monitor
/// to the same policy cache, mode controller and event pipeline as check-in.
fn with_events(
    loaded: &LoadedConfig,
    spool_dir: Option<std::path::PathBuf>,
    inventory: InventorySubsystem,
    monitor_os: bool,
    guard: Option<Arc<crate::tamper::Guard>>,
    extra: impl FnOnce(
        &Arc<crate::policy_cache::PolicyCache>,
        watch::Receiver<LoadedConfig>,
        HostAdminRuntime,
    ) -> Vec<Arc<dyn Subsystem>>,
) -> Vec<Arc<dyn Subsystem>> {
    let config = Arc::new(ConfigSubsystem::new(loaded.clone()));
    let clock = Arc::new(ClockMonitor::new(SystemClock));
    // Live uploader bridge (#62, #63): stays offline (spooling locally) until
    // CommsSubsystem enrols/loads the device identity and attaches its mTLS client.
    let live_uploader = crate::comms::events::LiveEventUploader::new();
    let (server_time_tx, server_time_rx) = watch::channel(None);
    #[cfg(windows)]
    let native = spool_dir
        .as_deref()
        .and_then(std::path::Path::parent)
        .filter(|_| monitor_os)
        .map(|p| {
            Arc::new(crate::eventlog::reconcile::windows::Probe::new(
                p.join("eventlog.sqlite3"),
                live_uploader.clone(),
            ))
        });
    let mut events = crate::pipeline::subsystem::EventPipeline::new(
        SystemClock,
        spool_dir.clone(),
        Arc::new(live_uploader.clone()),
    )
    .with_clock_jumps(clock.subscribe())
    .with_server_time(server_time_rx)
    .with_time_sync(Arc::new(crate::platform::OsTimeSync));
    #[cfg(windows)]
    if monitor_os && loaded.config.tamper.config_read_level == 2 {
        events = events.with_spool_protector(Arc::from(crate::policy_cache::protect::platform()));
    }
    if loaded.config.local_events.enabled {
        let sink_dir = loaded
            .config
            .local_events
            .dir
            .clone()
            .or_else(|| {
                spool_dir
                    .as_deref()
                    .and_then(std::path::Path::parent)
                    .map(|p| p.join("events"))
            })
            .or_else(|| {
                crate::config::log_dir()
                    .ok()
                    .flatten()
                    .and_then(|d| d.parent().map(|p| p.join("events")))
            });
        match sink_dir {
            Some(dir) => {
                let sink_cfg = crate::pipeline::file_sink::FileSinkConfig {
                    dir: dir.clone(),
                    max_files: loaded.config.local_events.max_files,
                    max_file_bytes: loaded.config.local_events.max_file_bytes,
                };
                match crate::pipeline::file_sink::FileSink::open(sink_cfg) {
                    Ok(sink) => {
                        events = events.with_local_sink(Arc::new(sink));
                    }
                    Err(error) => {
                        tracing::error!(
                            %error,
                            dir = %dir.display(),
                            "cannot open local_events file sink; continuing without local JSONL mirror"
                        );
                    }
                }
            }
            None => {
                tracing::warn!(
                    "local_events.enabled = true but no output directory is configured or derivable"
                );
            }
        }
    }
    #[cfg(windows)]
    let events = events.with_native_channels(monitor_os, config.subscribe());
    let events = Arc::new(events);
    if let Some(g) = &guard {
        let _ = g.attach_sink(Arc::new(events.tamper_sink()));
    }
    let extra_config_rx = config.subscribe();
    // Not enrolled until #62: the first-install policy, and every bundle
    // refused. Enrolment supplies the target, store and record key.
    let cache = crate::policy_cache::PolicyCache::unenrolled(
        palisade_policy::engine::EngineConfig::default(),
        Arc::new(events.policy_sink()),
    );
    #[cfg(windows)]
    let cache = cache.with_signature_notice(|version| {
        use palisade_core::platform::{NOTIFICATION_KEY, UNSIGNED_POLICY_VALUE};
        let result = windows_registry::LOCAL_MACHINE
            .create(NOTIFICATION_KEY)
            .and_then(|key| key.set_u64(UNSIGNED_POLICY_VALUE, version.unwrap_or(0)));
        if let Err(error) = result {
            tracing::warn!(%error, "could not update the policy signature warning");
        }
    });
    let cache = Arc::new(cache);
    events.attach_policy_cache(Arc::clone(&cache));
    config.attach_policy_cache(Arc::clone(&cache));
    let diagnostics = Arc::new(diagnostics::DebugSource::new(&cache));
    if let Some(filter) = LOG_LEVEL.get() {
        filter.attach(Arc::clone(&diagnostics));
    }
    let comms = crate::comms::host_config(
        &loaded.config,
        &|k| std::env::var(k).ok(),
        &crate::comms::installed_transport,
    );
    let data_dir = crate::health::data_dir(|k| std::env::var(k).ok());
    let mut policy =
        crate::policy_cache::PolicyCacheSubsystem::new(Arc::clone(&cache), Arc::new(SystemClock))
            .with_reverify_interval(std::time::Duration::from_secs(u64::from(
                loaded.config.policy.reverify_interval_secs,
            )));
    // Resource budgets (#65, #446): the device class from the platform profile
    // (#68) picks the defaults; the policy cache overrides them and supplies
    // validated performance exclusions.
    let profile = crate::profile::Profile::current();
    let shrink_policy = Arc::clone(&cache);
    let resources = Arc::new(
        crate::perf::governor::ResourceGovernor::for_platform(profile.device_class())
            .with_policy_cache(Arc::clone(&cache))
            .with_cache_shrinker(Arc::new(move || shrink_policy.shrink_caches())),
    );
    let inventory = Arc::new(
        inventory
            .with_scan_cluster_shared_volumes(loaded.config.inventory.scan_cluster_shared_volumes)
            .with_clone_mode(loaded.config.inventory.clone_mode)
            .with_policy_cache(Arc::clone(&cache))
            .with_live_budgets(
                resources.decision(),
                resources.io_bytes_per_sec(),
                resources.exclusions(),
            ),
    );
    resources.attach_first_scan(inventory.baseline_complete());
    #[cfg(windows)]
    if let Some(dir) = &data_dir {
        let binding = crate::image::DeviceBinding::installed(dir);
        inventory.apply_clone_mode(binding.pending_clone_reset().as_deref());
    }
    // The device's mode over time (#69, #447), from the running policy.
    let mode_controller = Arc::new(
        crate::mode::ModeController::new(Arc::new(SystemClock), Arc::new(events.mode_sink()))
            .with_baseline_flag(inventory.baseline_complete()),
    );
    if !matches!(&comms, Ok(Some(_)))
        && let Some(dir) = &data_dir
    {
        policy = policy
            .with_offline_store(dir.clone(), loaded.config.clone())
            .with_offline_mode(mode_controller.clone());
    }
    let policy = Arc::new(policy);
    let existing_files = inventory.files();
    mode_controller.set_existing_at_install_source(Arc::new(move || {
        existing_files.existing_at_install_candidates()
    }));
    let mode = Arc::new(crate::mode::ModeSubsystem::new(
        Arc::clone(&mode_controller),
        Arc::clone(&cache),
    ));
    let nudge = Arc::new(tokio::sync::Notify::new());
    let mut selftest_probe = crate::health::selftest::LocalSelftestProbe::offline(
        Some(Arc::clone(&cache)),
        data_dir.clone(),
        std::env::var("PALISADE_SERVER").ok(),
    );
    selftest_probe.spool_dir = spool_dir;
    #[cfg(windows)]
    let native_parts = monitor_os.then(|| {
        (
            events.native_rules(),
            events.intake(),
            Arc::clone(&cache),
            Arc::clone(&mode_controller),
            config.subscribe(),
        )
    });
    #[cfg(windows)]
    let mut comms_status = None;
    #[cfg(windows)]
    let mut on_cache_flush = None;
    #[cfg(windows)]
    let monitor = monitor_os.then(|| {
        let (monitor, evaluator) = crate::telemetry::evaluating_monitor(
            events.intake(),
            Arc::clone(&cache),
            Arc::clone(&mode_controller),
            events.engine_decision_feed(),
            events.native_rules(),
            Arc::clone(&inventory),
            resources.exclusions(),
        );
        let monitor = Arc::new(monitor);
        on_cache_flush = Some(crate::ipc::cache_flush_hook(
            Arc::clone(&evaluator),
            Arc::clone(&cache),
        ));
        resources.attach_cache_shrinker(Arc::new(move || {
            evaluator.shrink_caches();
        }));
        events.attach_process_tree(monitor.shared_tree());
        let live = Arc::clone(&monitor);
        selftest_probe.etw_hook = Some(Arc::new(move || live.etw_liveness()));
        monitor
    });
    let events_for_health = Arc::clone(&events);
    let profile_flags = format!(
        "class={:?} arch={} server_core={} multi_session={} session_host={} version={}",
        profile.device_class(),
        std::env::consts::ARCH,
        profile.server_core,
        profile.multi_session_edition,
        profile.session_host,
        env!("CARGO_PKG_VERSION"),
    );
    let health_extra: crate::health::subsystem::ExtraHealthRows = Arc::new(move || {
        use palisade_proto::comms::health::{CheckStatus, SubsystemHealth, clip};
        let mut rows = Vec::new();
        let (pstats, sstats) = events_for_health.stats();
        let spool_status = if pstats.lost > 0 {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        };
        let spool_msg = format!(
            "bytes={} pending={} lost={}",
            sstats.bytes,
            sstats.total_pending(),
            pstats.lost
        );
        if let Some(name) = clip("event_spool") {
            rows.push(SubsystemHealth {
                name,
                status: spool_status,
                message: clip(&spool_msg),
                restarts: 0,
            });
        }
        if let Some(name) = clip("platform_flags") {
            rows.push(SubsystemHealth {
                name,
                status: CheckStatus::Ok,
                message: clip(&profile_flags),
                restarts: 0,
            });
        }
        rows
    });
    let health = crate::health::subsystem::HealthSubsystem::new(
        Some(Arc::clone(&cache)),
        Arc::new(SystemClock),
        data_dir.clone(),
        Arc::clone(&nudge),
    )
    .with_selftest_probe(Arc::new(selftest_probe))
    .with_extra_rows(health_extra);
    #[cfg(windows)]
    let health = {
        let eventlog_cfg = loaded.config.eventlog;
        let audit_checker: crate::eventlog::audit_check::AuditConfigChecker = Arc::new(move || {
            crate::eventlog::audit_check::evaluate_audit_config(
                &crate::eventlog::audit_check::WindowsAuditPolicyReader,
                &crate::platform::windows::WindowsRegistry,
                &crate::eventlog::channel_mgmt::WindowsChannelConfigBackend,
                &eventlog_cfg,
            )
        });
        health
            .with_native(native.clone())
            .with_audit_check(audit_checker)
    };
    let health = Arc::new(if monitor_os {
        health.watch_update_journal()
    } else {
        health
    });
    let health_for_comms = Arc::clone(&health);
    let events_for_comms = Arc::clone(&events);
    #[cfg(windows)]
    let events_for_compliance = events.intake();
    #[cfg(windows)]
    let privilege_intake = events.intake();
    #[cfg(any(windows, test))]
    let admin_intake = events.intake();
    #[cfg(any(windows, test))]
    let admin_nudge = Arc::clone(&nudge);
    #[cfg(any(windows, test))]
    let admin_inventory_files = inventory.files();
    #[cfg(any(windows, test))]
    let mut admin_comms_status: Option<
        Arc<std::sync::Mutex<crate::comms::subsystem::CommsStatusSnapshot>>,
    > = None;
    let mut subsystems: Vec<Arc<dyn Subsystem>> = vec![
        config,
        clock,
        events,
        resources,
        inventory.clone(),
        policy,
        mode,
        health,
    ];
    // Endpoint compliance probes (#210): read-only, Windows OS backends.
    // `[compliance]` is install-time only (overrides and policy cannot set
    // it), so the loaded file is the effective value; a reload that changes
    // it warns and applies at restart.
    #[cfg(windows)]
    if monitor_os && loaded.config.compliance.enabled {
        subsystems.push(Arc::new(
            crate::probes::subsystem::ComplianceSubsystem::new(
                crate::probes::subsystem::ProbeBackends::windows(),
                Arc::new(events_for_compliance),
                Arc::new(SystemClock),
                loaded.config.compliance.interval_hours,
            ),
        ));
    }
    #[cfg(windows)]
    let admin_monitor = monitor.clone();
    #[cfg(windows)]
    if let Some(monitor) = monitor {
        subsystems.push(monitor);
    }
    if monitor_os && profile.interactive_helpers() {
        let helper_name = if cfg!(windows) {
            "palisade-session.exe"
        } else {
            "palisade-session"
        };
        let helper_exe = std::env::current_exe()
            .map(|p| p.with_file_name(helper_name))
            .unwrap_or_else(|_| PathBuf::from(helper_name));
        #[cfg(windows)]
        let launcher: Arc<dyn crate::session::SessionLauncher> =
            Arc::new(crate::session::WindowsSessionLauncher);
        #[cfg(not(windows))]
        let launcher: Arc<dyn crate::session::SessionLauncher> =
            Arc::new(crate::session::NoopSessionLauncher);
        subsystems.push(Arc::new(crate::session::SessionSubsystem::new(
            helper_exe, launcher,
        )));
    }
    // Local administrator removal, group protection and hygiene (#161).
    #[cfg(windows)]
    if monitor_os && let Some(dir) = &data_dir {
        match crate::privilege::journal::Journal::open(
            &dir.join("state"),
            &crate::policy_cache::protect::Dpapi,
            crate::tamper::keys::fill_random,
        ) {
            Ok(journal) => {
                let controller = crate::privilege::controller::Controller::new(
                    Arc::new(crate::privilege::windows::NetApiAccounts),
                    journal,
                    Arc::new(privilege_intake),
                )
                .with_registry(
                    Arc::new(crate::platform::windows::WindowsRegistry),
                    crate::privilege::os_ids::PASSWORD_SOLUTION_KEYS,
                );
                subsystems.push(Arc::new(
                    crate::privilege::subsystem::PrivilegeSubsystem::new(
                        controller,
                        Arc::clone(&cache),
                        Arc::new(SystemClock),
                    ),
                ));
            }
            Err(e) => {
                tracing::error!(error = %e, "the admin journal cannot be opened; admin removal stays off")
            }
        }
    }
    // A configuration error disables comms while other subsystems keep running.
    match comms {
        Ok(Some(c)) => {
            let files = Arc::new(inventory.files());
            let comms = crate::comms::subsystem::CommsSubsystem::for_platform(c)
                .with_diagnostics_config(loaded.clone())
                .with_mode(mode_controller)
                .with_files(Arc::clone(&files) as Arc<dyn crate::comms::repo::FileAccess>)
                .with_clone_mode(loaded.config.inventory.clone_mode)
                .with_clone_reset_pending(inventory.clone_reset_pending())
                .with_inventory(files)
                .with_cache_protection(
                    loaded.config.tamper.config_read_level == 2,
                    loaded.config.policy,
                )
                .with_enrolling_cache(Arc::clone(&cache))
                .with_health_checks(health_for_comms)
                .with_event_uploader(live_uploader)
                .with_device_identity(Arc::new(move |tenant, device, key| {
                    events_for_comms.attach_device_signer(tenant, device, key);
                }))
                .with_server_time(Arc::new(move |ts| {
                    diagnostics.server_time(ts, std::time::Instant::now());
                    let _ = server_time_tx.send(Some(ts));
                }))
                .nudged_by(nudge);
            let comms = match guard {
                Some(g) => comms.with_guard(g),
                None => comms,
            };
            #[cfg(windows)]
            let comms = comms.with_native(native);
            #[cfg(any(windows, test))]
            {
                admin_comms_status = Some(comms.status_handle());
            }
            #[cfg(windows)]
            {
                comms_status = Some(comms.status_handle());
            }
            subsystems.push(Arc::new(comms));
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(error = %e, "server communication is misconfigured; it stays off")
        }
    }
    // Enforcement by the OS's own code integrity policy (ADR 0002).
    #[cfg(windows)]
    if let (Some((rules, intake, cache, mode, config)), Some(dir)) = (native_parts, &data_dir) {
        let clock = Arc::new(SystemClock);
        let sources = crate::native::subsystem::Sources {
            identifier: Arc::new(
                crate::telemetry::eval::FsFileIdentifier::new(clock.clone())
                    .with_policy_cache(Arc::clone(&cache)),
            ),
            cache,
            mode,
            files: inventory.files(),
            config,
            rules,
            comms: comms_status,
            intake,
            clock,
            data_dir: dir.clone(),
        };
        match crate::native::windows::subsystem(sources) {
            Ok(subsystem) => subsystems.push(subsystem),
            Err(e) => {
                tracing::error!(error = %e, "the OS-native policy cannot be managed; nothing is enforced")
            }
        }
    }
    #[cfg(any(windows, test))]
    {
        #[cfg(windows)]
        let processes = admin_monitor.as_ref().map(|m| {
            let m = Arc::clone(m);
            Arc::new(move |tree: bool| m.snapshot_processes(tree))
                as Arc<
                    dyn Fn(bool) -> Option<Vec<crate::telemetry::tree::ProcessSnapshot>>
                        + Send
                        + Sync,
                >
        });
        #[cfg(not(windows))]
        let processes = None;
        #[cfg(windows)]
        let on_groups_refresh = admin_monitor.as_ref().map(|m| {
            let m = Arc::clone(m);
            Arc::new(move || m.refresh_directory_groups())
                as Arc<dyn Fn() -> Result<usize, String> + Send + Sync>
        });
        #[cfg(not(windows))]
        let on_groups_refresh = None;
        #[cfg(not(windows))]
        let on_cache_flush = None;
        let admin_runtime = crate::ipc::AdminRuntime {
            data_dir,
            policy_cache: Some(Arc::clone(&cache)),
            inventory: Some(Arc::clone(&inventory)),
            inventory_files: Some(admin_inventory_files),
            nudge: Some(admin_nudge),
            comms_status: admin_comms_status.map(|h| {
                Arc::new(move || {
                    h.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                })
                    as Arc<dyn Fn() -> crate::comms::subsystem::CommsStatusSnapshot + Send + Sync>
            }),
            processes,
            on_groups_refresh,
            #[cfg(test)]
            group_cache: None,
            intake: Some(admin_intake),
            config: Some(loaded.clone()),
            on_cache_flush,
            on_service_restart: None,
        };
        subsystems.extend(extra(&cache, extra_config_rx, admin_runtime));
    }
    #[cfg(not(any(windows, test)))]
    {
        let _ = data_dir;
        subsystems.extend(extra(&cache, extra_config_rx, ()));
    }
    subsystems
}

/// Starts `supervisor`, runs until `stop` resolves, then shuts down within the
/// requested budget. `on_started` runs once supervision has begun.
pub async fn run_until(
    supervisor: Supervisor,
    on_started: impl FnOnce(),
    stop: impl Future<Output = StopRequest>,
) -> (StopRequest, ShutdownReport) {
    tracing::info!(order = ?supervisor.start_order(), "starting subsystems");
    let handle = supervisor.start();
    on_started();
    let request = stop.await;
    tracing::info!(reason = ?request.reason, budget = ?request.budget, "stopping");
    let report = handle.shutdown(request.budget).await;
    for (name, outcome) in &report.outcomes {
        tracing::info!(subsystem = name, ?outcome, "subsystem stopped");
    }
    (request, report)
}

/// Serves the controls the service control handler sends, until a stop.
///
/// [`Control::Event`]s are published to the subsystems through `events`.
/// Every change of the `guard`'s stop permission, and its value at the
/// start, is passed to `on_permission`, which re-reports the accepted
/// controls. A guard that goes away leaves the last permission in place.
/// Returns the stop request, or a [`StopReason::ChannelClosed`] stop if the
/// handler has gone away.
pub async fn serve_controls(
    mut controls: mpsc::UnboundedReceiver<Control>,
    events: HostEvents,
    guard: &dyn TamperGuard,
    mut on_permission: impl FnMut(bool),
) -> StopRequest {
    let mut permission = guard.stop_permission();
    on_permission(*permission.borrow_and_update());
    let mut guard_open = true;
    #[cfg(windows)]
    let mut last_drive_mask = crate::ffi::logical_drives_mask();
    #[cfg(windows)]
    let mut volume_poll = tokio::time::interval(Duration::from_secs(5));
    #[cfg(windows)]
    volume_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        #[cfg(windows)]
        {
            tokio::select! {
                control = controls.recv() => match control {
                    Some(Control::Stop(request)) => return request,
                    Some(Control::Event(event)) => {
                        events.publish(event);
                    }
                    None => {
                        return StopRequest {
                            reason: StopReason::ChannelClosed,
                            budget: STOP_BUDGET,
                        };
                    }
                },
                changed = permission.changed(), if guard_open => {
                    if changed.is_ok() {
                        let allowed = *permission.borrow_and_update();
                        tracing::info!(allowed, "service stop permission changed");
                        on_permission(allowed);
                    } else {
                        tracing::warn!("the tamper guard has gone away; keeping the last stop permission");
                        guard_open = false;
                    }
                }
                _ = volume_poll.tick() => {
                    let curr = crate::ffi::logical_drives_mask();
                    if curr != last_drive_mask {
                        for change in crate::control::volume_changes_between(last_drive_mask, curr) {
                            events.publish(HostEvent::Device(change));
                        }
                        last_drive_mask = curr;
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            tokio::select! {
                control = controls.recv() => match control {
                    Some(Control::Stop(request)) => return request,
                    Some(Control::Event(event)) => {
                        events.publish(event);
                    }
                    None => {
                        return StopRequest {
                            reason: StopReason::ChannelClosed,
                            budget: STOP_BUDGET,
                        };
                    }
                },
                changed = permission.changed(), if guard_open => {
                    if changed.is_ok() {
                        let allowed = *permission.borrow_and_update();
                        tracing::info!(allowed, "service stop permission changed");
                        on_permission(allowed);
                    } else {
                        tracing::warn!("the tamper guard has gone away; keeping the last stop permission");
                        guard_open = false;
                    }
                }
            }
        }
    }
}

/// Grace period for blocking-pool threads after the supervisor has stopped.
pub const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

/// Shuts the runtime down without waiting indefinitely for blocking-pool
/// work that outlived its subsystem.
pub fn finish_runtime(runtime: Runtime) {
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
}

/// The default supervisor for a loaded configuration, with the boot mode
/// of the running system ([`boot::current`]).
pub fn supervisor(loaded: &LoadedConfig) -> Result<Supervisor, SupervisorError> {
    supervisor_for(loaded, boot::current())
}

/// The default supervisor for a loaded configuration and a boot mode. In a
/// safe-mode boot the agent reports [`AgentState::SafeMode`](crate::lifecycle::AgentState::SafeMode),
/// and enforcement applies the configured
/// [`SafeModeBehaviour`](crate::config::SafeModeBehaviour).
pub fn supervisor_for(
    loaded: &LoadedConfig,
    boot_mode: BootMode,
) -> Result<Supervisor, SupervisorError> {
    supervisor_with(builtin_subsystems(loaded), loaded, boot_mode)
}

fn supervisor_with(
    subsystems: Vec<Arc<dyn Subsystem>>,
    loaded: &LoadedConfig,
    boot_mode: BootMode,
) -> Result<Supervisor, SupervisorError> {
    if boot_mode.is_safe() {
        tracing::warn!(
            ?boot_mode,
            behaviour = ?loaded.config.safe_mode_behaviour,
            "Windows was started in safe mode"
        );
    }
    Ok(Supervisor::new(subsystems, RestartPolicy::default())?.safe_mode(boot_mode.is_safe()))
}

/// The supervisor the console and service runs use: [`supervisor`]'s
/// subsystems plus the ones that read the OS, such as the process monitor
/// (#59). Kept apart from [`supervisor`] so tests never start the
/// machine-wide trace session.
pub fn agent_supervisor(loaded: &LoadedConfig) -> Result<Supervisor, SupervisorError> {
    agent_supervisor_with(loaded, Vec::new())
}

/// [`agent_supervisor`] plus `extra` subsystems the caller built, such as
/// the service's tamper guard (#220).
pub fn agent_supervisor_with(
    loaded: &LoadedConfig,
    extra: Vec<Arc<dyn Subsystem>>,
) -> Result<Supervisor, SupervisorError> {
    agent_supervisor_with_guard(loaded, extra, None)
}

/// [`agent_supervisor_with`], also wiring the concrete break-glass tamper
/// [`crate::tamper::Guard`] into [`crate::comms::subsystem::CommsSubsystem`]
/// so check-ins anchor trusted time, propagate unlock revocations, apply remote
/// CLI lockout resets, and verify signed release commands (#222).
pub fn agent_supervisor_with_guard(
    loaded: &LoadedConfig,
    extra: Vec<Arc<dyn Subsystem>>,
    guard: Option<Arc<crate::tamper::Guard>>,
) -> Result<Supervisor, SupervisorError> {
    agent_supervisor_with_cache(loaded, guard, |_, _, _| extra)
}

pub(crate) fn agent_supervisor_with_cache(
    loaded: &LoadedConfig,
    guard: Option<Arc<crate::tamper::Guard>>,
    extra: impl FnOnce(
        &Arc<crate::policy_cache::PolicyCache>,
        watch::Receiver<LoadedConfig>,
        HostAdminRuntime,
    ) -> Vec<Arc<dyn Subsystem>>,
) -> Result<Supervisor, SupervisorError> {
    let spool_dir = crate::pipeline::subsystem::spool_dir().unwrap_or_else(|e| {
        tracing::error!(error = %e, "no spool directory; events are kept in memory");
        None
    });
    let subsystems = with_events(
        loaded,
        spool_dir,
        InventorySubsystem::for_platform(),
        true,
        guard,
        extra,
    );
    supervisor_with(subsystems, loaded, boot::current())
}

/// Console stop signals: Ctrl-C everywhere, and `SIGTERM` on Unix.
///
/// The OS handlers are installed by [`ConsoleSignals::register`], not when
/// [`ConsoleSignals::recv`] is first polled. Register before starting the
/// supervisor, so a signal sent as soon as the agent reports `Running` is
/// already caught rather than killing the process.
#[derive(Debug)]
pub struct ConsoleSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
}

impl ConsoleSignals {
    /// Installs the handlers. Must be called inside a tokio runtime.
    pub fn register() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                ctrl_c: tokio::signal::windows::ctrl_c()?,
            })
        }
    }

    /// Resolves on the first signal.
    pub async fn recv(mut self) -> StopRequest {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
        #[cfg(windows)]
        self.ctrl_c.recv().await;
        StopRequest::REQUESTED
    }
}

/// Applies MSI install-time settings (`SKIP_ENROLL`, `LOGLEVEL`,
/// `TELEMETRYLEVEL`) when no install-time `agent.toml` file overrides them.
pub fn apply_install_settings(
    loaded: &mut LoadedConfig,
    settings: &crate::bootstrap::InstallSettings,
) {
    if loaded.source.is_some() {
        return;
    }
    if settings.skip_enroll {
        loaded.config.offline = true;
    }
    if let Some(level) = settings.log_level {
        loaded.config.log_level = level;
    }
    if let Some(telemetry) = settings.telemetry_level {
        loaded.config.telemetry_level = telemetry;
    }
}

/// Loads configuration and starts logging. Errors are printed to standard
/// error, since logging may not be set up yet.
pub fn prepare(args: &Args) -> Result<LoadedConfig, ExitCode> {
    match config::load(args.config.as_deref()) {
        Ok(loaded) => {
            #[cfg(windows)]
            let loaded = {
                let mut loaded = loaded;
                if loaded.source.is_none()
                    && let Ok((settings, _)) = crate::bootstrap::InstallSettings::read(
                        &crate::platform::windows::WindowsRegistry,
                    )
                {
                    apply_install_settings(&mut loaded, &settings);
                }
                loaded
            };
            init_logging(
                loaded.config.log_level,
                open_log_file(loaded.config.log_files),
            );
            install_panic_hook();
            crate::tamper::memory::harden_process_crash_dumps();
            Ok(loaded)
        }
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            Err(ExitCode::FAILURE)
        }
    }
}

/// `--console`: runs in the foreground on any OS until Ctrl-C.
pub fn run_console(args: &Args) -> ExitCode {
    let loaded = match prepare(args) {
        Ok(loaded) => loaded,
        Err(code) => return code,
    };
    #[cfg(windows)]
    match crate::update::journal::store_at_boot() {
        Ok((_, crate::update::journal::StoreBoot::RecoverFirst)) => {
            tracing::error!("store rollback in progress; recover before starting the console");
            return ExitCode::FAILURE;
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(error = %e, "cannot check store rollback phase");
            return ExitCode::FAILURE;
        }
    }
    let supervisor = match agent_supervisor(&loaded) {
        Ok(supervisor) => supervisor,
        Err(e) => {
            tracing::error!(error = %e, "invalid subsystem set");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match build_runtime(&loaded.config.runtime) {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    let outcome = runtime.block_on(async {
        let signals = ConsoleSignals::register()?;
        Ok::<_, io::Error>(
            run_until(
                supervisor,
                || tracing::info!("running in console mode; press Ctrl-C to stop"),
                signals.recv(),
            )
            .await,
        )
    });
    let report = match outcome {
        Ok((_, report)) => report,
        Err(e) => {
            tracing::error!(error = %e, "cannot listen for Ctrl-C");
            finish_runtime(runtime);
            return ExitCode::FAILURE;
        }
    };
    finish_runtime(runtime);
    if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;
    use crate::supervisor::StopOutcome;

    #[test]
    fn a_requested_stop_is_no_crash_even_if_a_subsystem_was_slow() {
        let slow = ShutdownReport {
            outcomes: vec![("comms", StopOutcome::Aborted)],
        };
        assert!(stopped_as_asked(StopRequest::REQUESTED, &slow));
        assert!(stopped_as_asked(StopRequest::SYSTEM_SHUTDOWN, &slow));
        assert!(!stopped_as_asked(StopRequest::RESTART, &slow));
        let lost = StopRequest {
            reason: StopReason::ChannelClosed,
            budget: STOP_BUDGET,
        };
        assert!(!stopped_as_asked(lost, &slow));
        let clean = ShutdownReport {
            outcomes: vec![("comms", StopOutcome::Clean)],
        };
        assert!(stopped_as_asked(lost, &clean));
    }
}

#[cfg(test)]
mod override_wiring_tests {
    use super::*;
    use crate::settings::{OverrideSource, OverrideStatus};

    #[test]
    fn config_subsystem_applies_protected_overrides_only_when_policy_allows() {
        let base = LoadedConfig {
            config: AgentConfig::default(),
            source: None,
        };
        let protected = OverrideSource {
            path: PathBuf::from("overrides.toml"),
            text: "[log]\nlevel = \"debug\"\n".to_owned(),
            protected: true,
        };
        let sub = ConfigSubsystem::with_override_loader(
            base.clone(),
            Arc::new(move || Some(protected.clone())),
        );
        // Without a policy setting allow_local_overrides = true, overrides stay inactive.
        assert_eq!(sub.effective().overrides, OverrideStatus::NotAllowed);
        assert_eq!(sub.config().log_level, config::LogLevel::Info);

        // Policy enabling allow_local_overrides activates the protected override.
        let mut policy = palisade_policy::model::PolicySettings::default();
        policy.advanced.insert(
            "allow_local_overrides".to_owned(),
            palisade_policy::model::AdvancedValue::Bool(true),
        );
        assert!(sub.apply_policy(&policy));
        assert_eq!(sub.effective().overrides, OverrideStatus::Applied);
        assert_eq!(sub.config().log_level, config::LogLevel::Debug);

        // Unprotected overrides are rejected even when policy allows overrides.
        let untrusted = OverrideSource {
            path: PathBuf::from("overrides.toml"),
            text: "[log]\nlevel = \"trace\"\n".to_owned(),
            protected: false,
        };
        let sub2 =
            ConfigSubsystem::with_override_loader(base, Arc::new(move || Some(untrusted.clone())));
        let _ = sub2.apply_policy(&policy);
        assert_eq!(sub2.effective().overrides, OverrideStatus::Untrusted);
        assert_eq!(sub2.config().log_level, config::LogLevel::Info);
    }
}
