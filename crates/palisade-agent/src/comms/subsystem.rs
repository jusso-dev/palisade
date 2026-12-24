//! The comms subsystem: enrol if needed, then check in until stopped.
//!
//! It is non-critical: a server that cannot be reached, a refused code or a
//! revoked device degrade its health, but the agent keeps enforcing its
//! cached policy (ADR 0018). It retries enrolment with backoff while the
//! failure is temporary, and stops trying (reporting unhealthy) when the
//! server refuses for a reason waiting will not fix.
//!
//! Handing the enrolled identity to the policy cache (#61) needs the
//! device's record key, which belongs to the protected store of #220; until
//! then the subsystem takes an optional cache and trust handle, so a host
//! that has built an enrolled cache passes them in.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use palisade_core::platform::Clock;
use palisade_proto::events::Timestamp;

use super::checkin::{self, Round};
use super::enrol::EnrolError;
use super::events::LiveEventUploader;
use super::inventory::{InventorySource, InventorySync};
use super::network::NetworkMonitor;
use super::repo::FileAccess;
use super::{
    CommsConfig, StartError, context, device_facts_for_platform, load_or_enrol,
    platform_hardware_facts, run,
};
use crate::mode::ModeController;
use crate::policy_cache::{PolicyCache, Protector, SharedTrust};
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};
use crate::tamper::Guard;

/// Builds a fresh [`Protector`] for each attempt (the identity store owns
/// one).
pub type ProtectorFactory = Box<dyn Fn() -> std::io::Result<Box<dyn Protector>> + Send + Sync>;

/// Observer invoked for each cryptographically verified signed server command (#62).
pub type CommandHandler =
    Arc<dyn Fn(&palisade_proto::comms::commands::CommandPayload) + Send + Sync>;

/// Observer invoked once the enrolled device identity and signing key are loaded
/// or provisioned (#63, #197).
pub type DeviceIdentityHook = Arc<
    dyn Fn(
            palisade_proto::events::TenantId,
            palisade_proto::events::HostId,
            Arc<dyn palisade_proto::pki::leaf_key::DeviceSigner>,
        ) + Send
        + Sync,
>;

/// Point-in-time server communications status exposed to `palctl comms status`
/// and the health subsystem (#67).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct CommsStatusSnapshot {
    /// Active server endpoint URL, if configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Whether the push stream is currently connected.
    pub push_connected: bool,
    /// Whether the last observed check-in/connection state is healthy.
    pub healthy: bool,
    /// Human-readable status detail when degraded or unhealthy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Timestamp of the last successful server contact, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success: Option<Timestamp>,
    /// Consecutive or recent communication failures observed since startup.
    pub failures: u64,
}

/// The comms subsystem.
pub struct CommsSubsystem {
    #[cfg(windows)]
    native: Option<Arc<crate::eventlog::reconcile::windows::Probe>>,
    checks: Option<Arc<crate::health::subsystem::HealthSubsystem>>,
    config: CommsConfig,
    diagnostics_config: crate::config::LoadedConfig,
    protector: Arc<dyn Fn() -> std::io::Result<Box<dyn Protector>> + Send + Sync>,
    clock: Arc<dyn Clock + Send + Sync>,
    hostname: String,
    trust: Option<SharedTrust>,
    cache: Option<Arc<PolicyCache>>,
    /// Unenrolled cache attached once enrolment (or identity load) gives
    /// the device its tenant, group and trust set (#61, #451).
    enrolling_cache: Option<Arc<PolicyCache>>,
    encrypt_cache: bool,
    policy_settings: crate::config::PolicyConfig,
    mode: Option<Arc<ModeController>>,
    files: Option<Arc<dyn FileAccess>>,
    inventory: Option<Arc<dyn InventorySource>>,
    clone_mode: crate::config::CloneInventoryMode,
    clone_reset_pending: Option<Arc<std::sync::atomic::AtomicBool>>,
    template_inventory: Mutex<Option<(std::path::PathBuf, super::inventory::InventoryListing)>>,
    /// The cache whose state the health report describes (#67). Read
    /// only: bundles are delivered to [`Self::cache`].
    reported: Option<Arc<PolicyCache>>,
    nudge: Option<Arc<tokio::sync::Notify>>,
    event_uploader: Option<LiveEventUploader>,
    guard: Option<Arc<Guard>>,
    server_time: Option<Arc<dyn Fn(Timestamp) + Send + Sync>>,
    role_detector: Arc<dyn crate::profile::ServerRoleDetector>,
    network_monitor: Option<Arc<dyn NetworkMonitor>>,
    command_handler: Option<CommandHandler>,
    on_device_identity: Option<DeviceIdentityHook>,
    health: Mutex<Health>,
    status: Arc<Mutex<CommsStatusSnapshot>>,
}

impl std::fmt::Debug for CommsSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommsSubsystem")
            .field("config", &self.config)
            .field("health", &self.health)
            .finish_non_exhaustive()
    }
}

impl CommsSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "comms";

    /// A subsystem with `config`, sealing the identity with protectors from
    /// `protector`, reading trusted time from `clock`.
    pub fn new(
        config: CommsConfig,
        protector: ProtectorFactory,
        clock: Arc<dyn Clock + Send + Sync>,
        hostname: String,
    ) -> Self {
        let initial_endpoint = config
            .enrol
            .as_ref()
            .map(|e| e.server.to_string())
            .or_else(|| config.bootstrap.as_ref().map(|(e, _)| e.to_string()));
        Self {
            #[cfg(windows)]
            native: None,
            checks: None,
            config,
            diagnostics_config: Default::default(),
            protector: protector.into(),
            clock,
            hostname,
            trust: None,
            cache: None,
            enrolling_cache: None,
            encrypt_cache: false,
            policy_settings: Default::default(),
            mode: None,
            files: None,
            inventory: None,
            clone_mode: crate::config::CloneInventoryMode::InheritTemplate,
            clone_reset_pending: None,
            template_inventory: Mutex::new(None),
            reported: None,
            nudge: None,
            event_uploader: None,
            guard: None,
            server_time: None,
            role_detector: Arc::new(crate::profile::PlatformServerRoleDetector),
            network_monitor: None,
            command_handler: None,
            on_device_identity: None,
            health: Mutex::new(Health::Degraded("not checked in yet".into())),
            status: Arc::new(Mutex::new(CommsStatusSnapshot {
                endpoint: initial_endpoint,
                push_connected: false,
                healthy: false,
                detail: Some("not checked in yet".to_owned()),
                last_success: None,
                failures: 0,
            })),
        }
    }

    /// Current communications status snapshot for `palctl comms status` (#67).
    #[must_use]
    pub fn status_snapshot(&self) -> CommsStatusSnapshot {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Shared handle to the live communications status snapshot (#67).
    #[must_use]
    pub fn status_handle(&self) -> Arc<Mutex<CommsStatusSnapshot>> {
        Arc::clone(&self.status)
    }

    /// The subsystem with this platform's protector (machine-scope DPAPI on
    /// Windows, a process-only key elsewhere) and clock.
    #[must_use]
    pub fn for_platform(config: CommsConfig) -> Self {
        #[cfg(windows)]
        let protector: ProtectorFactory = Box::new(|| Ok(crate::policy_cache::protect::platform()));
        #[cfg(not(windows))]
        let protector: ProtectorFactory = Box::new(|| {
            crate::policy_cache::MemoryProtector::new().map(|p| Box::new(p) as Box<dyn Protector>)
        });
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown".to_owned());
        Self::new(
            config,
            protector,
            Arc::new(crate::platform::SystemClock),
            hostname,
        )
    }

    /// Finds files for the file repository (#64) through `files`.
    #[must_use]
    pub fn with_files(mut self, files: Arc<dyn FileAccess>) -> Self {
        self.files = Some(files);
        self
    }

    /// Configures how a cloned golden-image host handles its inherited
    /// inventory baseline (#68). Call before [`Self::with_inventory`].
    #[must_use]
    pub const fn with_clone_mode(mut self, mode: crate::config::CloneInventoryMode) -> Self {
        self.clone_mode = mode;
        self
    }

    /// Shares the inventory subsystem's pending-reset flag so first-boot
    /// `full_rescan` enrolment only clears the handoff marker once the local
    /// inventory store has actually been reset (#68).
    #[must_use]
    pub fn with_clone_reset_pending(mut self, pending: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.clone_reset_pending = Some(pending);
        self
    }

    /// Uploads full per-device file inventories (#480) from `source`.
    #[must_use]
    pub fn with_inventory(mut self, source: Arc<dyn InventorySource>) -> Self {
        // Host construction precedes the inventory worker and enrolment. Read
        // the inherited inventory database while it still describes the sealed
        // image, before the local journal adds the clone's changes.
        #[cfg(windows)]
        if self.clone_mode != crate::config::CloneInventoryMode::FullRescan {
            let binding = crate::image::DeviceBinding::installed(&self.config.data_dir);
            self.template_inventory = Mutex::new(capture_template(&binding, source.as_ref()));
        }
        self.inventory = Some(source);
        self
    }

    /// Delivers trust sets into `trust` and bundles into `cache`.
    #[must_use]
    pub fn with_cache(mut self, trust: SharedTrust, cache: Arc<PolicyCache>) -> Self {
        self.trust = Some(trust);
        self.cache = Some(cache);
        self
    }

    /// Attaches an unenrolled [`PolicyCache`] once the device enrols or loads
    /// its stored identity, then delivers policy bundles to it and reports
    /// its status in check-in health (#61, #451).
    #[must_use]
    pub fn with_enrolling_cache(mut self, cache: Arc<PolicyCache>) -> Self {
        #[cfg(windows)]
        Self::hold_registered_clone(
            &cache,
            &crate::image::DeviceBinding::installed(&self.config.data_dir),
            self.policy_settings.enforcement_strategy,
        );
        self.enrolling_cache = Some(cache);
        self
    }

    #[cfg(any(windows, test))]
    pub(super) fn hold_registered_clone(
        cache: &PolicyCache,
        binding: &crate::image::DeviceBinding,
        enforcement: crate::policy_cache::Enforcement,
    ) {
        if matches!(
            binding.origin(),
            Ok(Some(palisade_proto::comms::ImageOrigin::Template(_))) | Err(_)
        ) {
            // The policy worker can start before the enrolment worker. Never
            // expose first-install audit while this clone awaits its own cache.
            cache.storage_failed(enforcement);
        }
    }

    /// Uses the host's install-time configuration and tenant support recipient.
    #[must_use]
    pub fn with_diagnostics_config(mut self, loaded: crate::config::LoadedConfig) -> Self {
        self.diagnostics_config = loaded;
        self
    }

    /// Requires machine-protected encryption of policy files at level 2.
    #[must_use]
    pub fn with_cache_protection(
        mut self,
        required: bool,
        policy: crate::config::PolicyConfig,
    ) -> Self {
        self.policy_settings = policy;
        self.encrypt_cache = required;
        self
    }

    /// Reports the device's mode in each check-in, and anchors the mode
    /// controller's trusted time to each authenticated reply (#69).
    #[must_use]
    pub fn with_mode(mut self, mode: Arc<ModeController>) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Reports the state of `cache` in the check-in's health detail,
    /// without delivering bundles to it.
    #[must_use]
    pub fn reporting(mut self, cache: Arc<PolicyCache>) -> Self {
        self.reported = Some(cache);
        self
    }

    /// Checks in early when `nudge` is notified (#67: health got worse).
    #[must_use]
    pub fn nudged_by(mut self, nudge: Arc<tokio::sync::Notify>) -> Self {
        self.nudge = Some(nudge);
        self
    }

    /// Attaches the live event uploader bridge so [`crate::pipeline::subsystem::EventPipeline`]
    /// starts sending batches over `POST /v1/events` as soon as this device is
    /// enrolled (#62, #63).
    #[must_use]
    pub fn with_event_uploader(mut self, uploader: LiveEventUploader) -> Self {
        self.event_uploader = Some(uploader);
        self
    }

    /// Anchors the break-glass tamper guard's trusted time floor and applies
    /// server-revoked unlock nonces on every authenticated check-in (#220, #222).
    #[must_use]
    pub fn with_guard(mut self, guard: Arc<Guard>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// Forwards authenticated check-in `server_time` values to `sink`
    /// (for example, the event pipeline's clock-skew monitor, #62/#63).
    #[must_use]
    pub fn with_server_time(mut self, sink: Arc<dyn Fn(Timestamp) + Send + Sync>) -> Self {
        self.server_time = Some(sink);
        self
    }

    /// Uses `detector` to report installed Windows Server roles at enrolment
    /// and check-in (#68).
    #[must_use]
    pub fn with_role_detector(
        mut self,
        detector: Arc<dyn crate::profile::ServerRoleDetector>,
    ) -> Self {
        self.role_detector = detector;
        self
    }

    /// Overrides the [`NetworkMonitor`] used for network-location classification
    /// and interface-change check-in nudges (#62).
    #[must_use]
    pub fn with_network_monitor(mut self, monitor: Arc<dyn NetworkMonitor>) -> Self {
        self.network_monitor = Some(monitor);
        self
    }

    /// Observes every cryptographically verified signed server command executed
    /// during `GetCommands` / `AckCommands` sync (#62).
    #[must_use]
    pub fn with_command_handler(mut self, handler: CommandHandler) -> Self {
        self.command_handler = Some(handler);
        self
    }

    /// Notifies `hook` once enrolment or sealed-identity load provides the
    /// device's tenant ID, host ID, and live [`palisade_proto::pki::leaf_key::DeviceSigner`]
    /// (#63, #197).
    #[must_use]
    pub fn with_device_identity(mut self, hook: DeviceIdentityHook) -> Self {
        self.on_device_identity = Some(hook);
        self
    }

    #[cfg(windows)]
    pub(crate) fn with_native(
        mut self,
        probe: Option<Arc<crate::eventlog::reconcile::windows::Probe>>,
    ) -> Self {
        self.native = probe;
        self
    }

    /// Reports `checks`' own findings (self-test, audit settings, platform)
    /// with every check-in.
    #[must_use]
    pub(crate) fn with_health_checks(
        mut self,
        checks: Arc<crate::health::subsystem::HealthSubsystem>,
    ) -> Self {
        self.checks = Some(checks);
        self
    }

    /// The health detail source for check-ins run under `ctx`.
    fn health_source(self: &Arc<Self>, ctx: &SubsystemContext) -> crate::health::HealthSource {
        let this = Arc::clone(self);
        let report = ctx.report_source();
        Arc::new(move || {
            let report = report.as_ref().and_then(|r| r())?;
            let cache = this
                .cache
                .as_ref()
                .or(this.enrolling_cache.as_ref())
                .or(this.reported.as_ref());
            let facts = cache.map(|c| crate::health::policy_facts(c, this.now()));
            let detail = crate::health::detail(&report, facts.as_ref());
            let detail = match &this.checks {
                Some(checks) => checks.supplement(detail),
                None => detail,
            };
            #[cfg(windows)]
            let detail = palisade_proto::comms::health::HealthDetail {
                native_policies: this.native.as_ref().and_then(|p| p.current()),
                ..detail
            };
            Some(detail)
        })
    }

    fn now(&self) -> Timestamp {
        let micros = self.clock.now_utc().0;
        Timestamp::from_unix_micros(micros).unwrap_or(if micros < 0 {
            Timestamp::MIN
        } else {
            Timestamp::MAX
        })
    }

    fn set_health(&self, health: Health) {
        {
            let mut st = self
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &health {
                Health::Healthy => {
                    st.healthy = true;
                    st.detail = None;
                }
                Health::Degraded(msg) | Health::Unhealthy(msg) => {
                    st.healthy = false;
                    st.detail = Some(msg.clone());
                    st.failures = st.failures.saturating_add(1);
                }
            }
        }
        *self
            .health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = health;
    }

    pub(super) async fn start(&self) -> Result<checkin::CheckInContext, StartError> {
        let roles = self.role_detector.detect_roles();
        let env = crate::platform::StdEnvironment::for_check_in();
        let hw = platform_hardware_facts();
        let facts = device_facts_for_platform(&self.hostname, &roles, &env, &hw)
            .ok_or_else(|| StartError::BadIdentity("the device facts are invalid".to_owned()))?;
        if !self
            .config
            .data_dir
            .join(super::identity::IDENTITY_FILE)
            .exists()
            && (self.config.enrol.is_some() || self.config.bootstrap.is_some())
        {
            self.set_health(Health::Degraded("enrolling".into()));
        }
        let protector = (self.protector)().map_err(StartError::Identity)?;
        let (identity, store) = load_or_enrol(&self.config, protector, facts, self.now()).await?;
        let mut ctx = context(
            &identity,
            store,
            &self.config,
            self.trust.clone(),
            self.cache.clone(),
            self.now(),
        )?;
        if let Some(mode) = &self.mode {
            mode.set_enrolled_identity(&identity);
        }
        ctx.role_detector = Arc::clone(&self.role_detector);
        // Events name their owner when they are recorded, and unowned ones are
        // never delivered. So the identity comes before the cache, whose
        // findings (a suspected rollback, the emergency policy) are this
        // device's. Uploads wait for the limits of the policy it loads.
        if let Some(hook) = &self.on_device_identity {
            let key = Arc::clone(&identity.key);
            let signer: Arc<dyn palisade_proto::pki::leaf_key::DeviceSigner> = key;
            hook(identity.tenant, identity.device, signer);
        }
        if let Some(uploader) = &self.event_uploader {
            ctx.client.configure_uploads(0, true);
            uploader.attach(ctx.client.clone(), tokio::runtime::Handle::current());
        }
        if ctx.cache.is_none()
            && let Some(cache) = self.enrolling_cache.clone()
        {
            let protector = Arc::clone(&self.protector);
            let encrypt_cache = self.encrypt_cache;
            let policy = self.policy_settings;
            let data_dir = self.config.data_dir.clone();
            let owner = crate::policy_cache::PolicyOwner::from(&identity);
            let trust = Arc::clone(&ctx.trust);
            let attach_cache = Arc::clone(&cache);
            let now = self.now();
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                let setup = crate::policy_cache::CacheSetup::installed(
                    &data_dir,
                    owner,
                    trust,
                    policy,
                    encrypt_cache,
                    Arc::clone(attach_cache.events()),
                    protector.as_ref(),
                )?;
                let report = attach_cache.attach(setup, now);
                tracing::info!(
                    event = "policy.cache.attached",
                    load = ?report.load,
                    findings = report.findings.len(),
                    "enrolled policy cache attached"
                );
                Ok(())
            })
            .await
            .map_err(|e| StartError::Identity(std::io::Error::other(e.to_string())))?
            .map_err(StartError::Identity)?;
            ctx.cache = Some(cache);
        }
        ctx.mode = self.mode.clone();
        ctx.guard = self.guard.clone();
        if let Some(running) =
            palisade_proto::update::AgentVersion::running(env!("CARGO_PKG_VERSION"))
        {
            let mut mgr = crate::update::UpdateManager::new(
                &self.config.data_dir,
                identity.device,
                running,
                Arc::clone(&self.clock),
            )
            .with_recovery(
                identity.tenant,
                ctx.trust.clone(),
                (self.protector)().map_err(StartError::Identity)?,
            );
            if let Ok(current_exe) = std::env::current_exe()
                && let Some(dir) = current_exe.parent()
            {
                let helper_name = if cfg!(windows) {
                    "palisade-updater.exe"
                } else {
                    "palisade-updater"
                };
                let helper_exe = dir.join(helper_name);
                if helper_exe.is_file() {
                    let pin = crate::update::PublisherPin::by_cn("Palisade Project");
                    let commit_secs =
                        u32::try_from(mgr.policy().commit_timeout.as_secs()).unwrap_or(600);
                    mgr =
                        mgr.with_installer(Box::new(crate::update::HelperLauncherInstaller::new(
                            &self.config.data_dir,
                            helper_exe,
                            running,
                            pin,
                            commit_secs,
                        )));
                }
            }
            mgr.check_external_update_at_startup(self.now());
            ctx.update = Some(mgr);
        }
        if let Some(sink) = self.server_time.clone() {
            ctx.on_server_time = Some(Box::new(move |ts| sink(ts)));
        }
        if let Some(monitor) = self.network_monitor.clone() {
            ctx.network_monitor = Some(monitor);
        }
        if let Some(handler) = self.command_handler.clone() {
            ctx.on_command = Some(Box::new(move |cmd| handler(cmd)));
        }
        ctx.configure_uploads();
        if let Some(repo) = ctx.repo.as_mut() {
            if let Some(files) = self.files.clone() {
                repo.set_files(Box::new(files));
            }
            let data_dir = Some(self.config.data_dir.clone());
            let log_dir = crate::config::log_dir().ok().flatten();
            let live_cache = self
                .cache
                .clone()
                .or_else(|| self.enrolling_cache.clone())
                .or_else(|| self.reported.clone());
            let collector = Arc::new(
                crate::admin::bundle_collect::AgentDiagnosticsCollector::new(
                    self.diagnostics_config.clone(),
                    identity.tenant,
                    data_dir.clone(),
                    log_dir,
                    Arc::new(crate::admin::bundle_collect::LocalPlatformCollector {
                        data_dir,
                        policy_cache: live_cache,
                    }),
                    Arc::clone(&self.clock),
                    |k| std::env::var(k).ok(),
                ),
            );
            repo.set_diagnostics(collector);
        }
        #[cfg(windows)]
        {
            let reset_pending = self
                .clone_reset_pending
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
            let binding = crate::image::DeviceBinding::installed(&self.config.data_dir);
            finalize_clone_inventory_marker(self.clone_mode, reset_pending, &binding);
        }
        if let Some(source) = self.inventory.clone() {
            // Seed a fresh monotonic generation from the current clock so a
            // restarted agent never reuses a prior snapshot generation after
            // losing in-memory upload state (#480).
            let gen_seed = u64::try_from(self.now().unix_micros()).unwrap_or(1).max(1);
            let captured = self
                .template_inventory
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let delta_baseline_path = self
                .config
                .data_dir
                .join("inventory")
                .join("delta-only-baseline.json");
            ctx.inventory = Some(
                InventorySync::new(source)
                    .with_initial_generation(gen_seed)
                    .with_clone_mode(self.clone_mode)
                    .with_delta_only_baseline_path(delta_baseline_path)
                    .with_captured_template(captured),
            );
        }
        Ok(ctx)
    }
}

#[cfg(any(windows, test))]
pub(super) fn finalize_clone_inventory_marker(
    mode: crate::config::CloneInventoryMode,
    reset_pending: bool,
    binding: &crate::image::DeviceBinding,
) {
    if mode != crate::config::CloneInventoryMode::FullRescan {
        if let Err(err) = binding.clear_unregistered_clone_reset() {
            tracing::warn!(%err, "cannot clear unregistered clone reset marker");
        }
        return;
    }
    if reset_pending {
        return;
    }
    if let Some(marker) = binding.pending_clone_reset()
        && let Err(err) = std::fs::remove_file(&marker)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%err, "cannot clear clone inventory marker after first-boot enrolment");
    }
}

#[cfg(any(windows, test))]
pub(super) fn capture_template(
    binding: &crate::image::DeviceBinding,
    source: &dyn InventorySource,
) -> Option<(std::path::PathBuf, super::inventory::InventoryListing)> {
    let marker = binding.pending_template_inventory()?;
    match source.snapshot() {
        Ok(listing) => Some((marker, listing)),
        Err(reason) => {
            tracing::warn!(%reason, "cannot read template inventory");
            None
        }
    }
}

impl Subsystem for CommsSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            // A restarted subsystem must validate its current credential before
            // accepting more producer events for a previously attached identity.
            if let Some(uploader) = &self.event_uploader {
                uploader.detach();
            }
            ctx.set_ready();
            let mut failures = 0u32;
            let health = self.health_source(&ctx);
            // At boot the overlay link, its DNS name or its route can come up
            // after the service starts. A failed start keeps enforcing from
            // the cache and retries on the next interface change as well as
            // on the backoff timer (#239).
            let monitor: Arc<dyn NetworkMonitor> =
                self.network_monitor.clone().unwrap_or_else(|| {
                    Arc::new(super::network::PlatformNetworkMonitor::new(Arc::new(
                        crate::platform::StdEnvironment::for_check_in(),
                    )))
                });
            let mut network = monitor
                .subscribe()
                .inspect_err(|error| {
                    tracing::warn!(%error, "interface-change notifications unavailable at start-up");
                })
                .ok();
            let mut check_in = loop {
                match self.start().await {
                    Ok(c) => break c,
                    Err(StartError::NotEnrolled) => {
                        self.set_health(Health::Degraded("not enrolled".into()));
                        tracing::info!(
                            "not enrolled and no registration code configured; comms idle"
                        );
                        ctx.stopped().await;
                        return Ok(());
                    }
                    Err(StartError::Enrol(e @ EnrolError::Refused(_))) => {
                        self.set_health(Health::Unhealthy(e.to_string()));
                        tracing::error!(event = "enrol.refused", error = %e, "enrolment refused; waiting for an administrator");
                        ctx.stopped().await;
                        return Ok(());
                    }
                    Err(e) => {
                        if matches!(e, StartError::Identity(_) | StartError::BadIdentity(_))
                            && let Some(cache) = &self.enrolling_cache
                        {
                            cache.storage_failed(self.policy_settings.enforcement_strategy);
                        }

                        self.set_health(Health::Degraded(e.to_string()));
                        tracing::warn!(error = %e, failures, "enrolment or start-up failed; retrying");
                        let wait = checkin::backoff(
                            failures,
                            checkin::DEFAULT_INTERVAL,
                            checkin::random_unit(),
                        );
                        failures = failures.saturating_add(1);
                        tokio::select! {
                            () = tokio::time::sleep(wait) => {}
                            () = network_changed(network.as_mut()) => {
                                tracing::info!(
                                    event = "comms.network_changed",
                                    "network interface changed; retrying start-up now"
                                );
                            }
                            _ = ctx.stopped() => return Ok(()),
                        }
                    }
                }
            };
            // The check-in loop holds its own interface subscription.
            drop(network);
            check_in.health = Some(health);
            {
                let mut st = self
                    .status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st.endpoint = Some(check_in.client.active_endpoint());
            }
            let push_status = Arc::clone(&self.status);
            check_in.on_push_state = Some(Arc::new(move |connected| {
                push_status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push_connected = connected;
            }));
            let endpoint_status = Arc::clone(&self.status);
            check_in.on_endpoint_change = Some(Arc::new(move |endpoint| {
                endpoint_status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .endpoint = Some(endpoint);
            }));
            let success_status = Arc::clone(&self.status);
            check_in.on_round_success = Some(Arc::new(move |ts| {
                success_status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .last_success = Some(ts);
            }));
            let offline_sub = Arc::clone(&self);
            check_in.on_offline_change = Some(Box::new(move |elapsed| match elapsed {
                Some(duration) => offline_sub.set_health(Health::Degraded(format!(
                    "offline for {}s",
                    duration.as_secs()
                ))),
                None => offline_sub.set_health(Health::Healthy),
            }));
            self.set_health(Health::Healthy);
            let this = Arc::clone(&self);
            let last = run(
                check_in,
                move || this.now(),
                async {
                    ctx.stopped().await;
                },
                self.nudge.clone(),
            )
            .await;
            self.status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_connected = false;
            if last == Round::Rejected {
                if let Some(uploader) = &self.event_uploader {
                    uploader.detach();
                }
                self.set_health(Health::Unhealthy(
                    "the server no longer accepts this device".into(),
                ));
                ctx.stopped().await;
            }
            Ok(())
        })
    }

    fn stop_timeout(&self) -> Duration {
        Duration::from_secs(2)
    }

    fn health(&self) -> Health {
        self.health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Resolves on the next interface change, or never without a subscription.
async fn network_changed(subscription: Option<&mut super::network::NetworkSubscription>) {
    match subscription {
        Some(sub) => {
            if sub.changes.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod network_retry_tests {
    use super::network_changed;
    use crate::comms::network::{MockNetworkMonitor, NetworkLocation, NetworkMonitor as _};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn start_up_retry_wakes_on_interface_change_not_only_backoff() {
        let monitor = MockNetworkMonitor::new(NetworkLocation::Offline);
        let mut sub = monitor.subscribe().unwrap();
        // Nothing changed: the wait would last for the whole backoff.
        assert!(
            tokio::time::timeout(Duration::from_secs(60), network_changed(Some(&mut sub)))
                .await
                .is_err()
        );
        // The overlay interface comes up: the retry runs at once.
        monitor.set_location(NetworkLocation::Private);
        tokio::time::timeout(Duration::from_millis(1), network_changed(Some(&mut sub)))
            .await
            .unwrap();
        // Without a subscription only the backoff wakes the loop.
        assert!(
            tokio::time::timeout(Duration::from_secs(60), network_changed(None))
                .await
                .is_err()
        );
        // A closed source never spins.
        drop(monitor);
        assert!(
            tokio::time::timeout(Duration::from_secs(60), network_changed(Some(&mut sub)))
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod clone_mode_tests {
    use super::finalize_clone_inventory_marker;
    use crate::config::CloneInventoryMode;
    use crate::image::DeviceBinding;
    use crate::inventory::scope::InventoryScope;
    use crate::inventory::subsystem::{InventorySubsystem, NoVolumes};
    use palisade_core::platform::{Hive, PlatformError, Registry, RegistryValue};
    use std::sync::Arc;

    struct StaticGuid(&'static str);
    impl Registry for StaticGuid {
        fn key_exists(&self, _hive: Hive, _key: &str) -> Result<bool, PlatformError> {
            Ok(true)
        }
        fn value(
            &self,
            _hive: Hive,
            _key: &str,
            _value: &str,
        ) -> Result<Option<RegistryValue>, PlatformError> {
            Ok(Some(RegistryValue::String(self.0.to_owned())))
        }
        fn subkeys(&self, _hive: Hive, _key: &str) -> Result<Vec<String>, PlatformError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn full_rescan_first_boot_enrolment_clears_handoff_marker_without_second_reset() {
        let dir = std::env::temp_dir().join(format!(
            "palisade-full-rescan-first-boot-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Simulate a sealed golden image with template origin.
        std::fs::write(dir.join("image.sealed"), "template-guid").unwrap();
        let origin =
            palisade_proto::comms::ImageOrigin::parse("018f0000-0000-7000-8000-000000000001")
                .unwrap();
        std::fs::write(
            dir.join("image.template"),
            format!("template-guid\n{origin}"),
        )
        .unwrap();

        let clone_reg = StaticGuid("clone-guid");
        let binding = DeviceBinding::new(&dir, &clone_reg);

        // 1. Host startup before enrolment: FirstBootClone has no
        //    image.inventory-pending file yet, but pending_template_inventory
        //    returns its path and FullRescan resets the store.
        let inv = InventorySubsystem::new(InventoryScope::default(), Arc::new(NoVolumes))
            .with_clone_mode(CloneInventoryMode::FullRescan);
        let pending = binding.pending_template_inventory();
        assert!(pending.is_some());
        assert!(!pending.as_ref().unwrap().exists());
        inv.apply_clone_mode(pending.as_deref());
        assert!(
            !inv.clone_reset_pending()
                .load(std::sync::atomic::Ordering::Acquire)
        );

        // 2. First-boot enrolment claims the clone and renames image.sealed ->
        //    image.inventory-pending.
        binding.prepare(&dir.join("identity.sealed")).unwrap();
        binding.finish().unwrap();
        assert!(dir.join("image.inventory-pending").is_file());

        // 3. If a reset were still pending, finalize_clone_inventory_marker
        //    must keep the marker for retry on restart.
        finalize_clone_inventory_marker(CloneInventoryMode::FullRescan, true, &binding);
        assert!(dir.join("image.inventory-pending").is_file());

        // 4. With reset already completed, finalize_clone_inventory_marker
        //    clears image.inventory-pending so the next restart does NOT wipe
        //    the clone's freshly scanned baseline inventory a second time.
        finalize_clone_inventory_marker(CloneInventoryMode::FullRescan, false, &binding);
        assert!(!dir.join("image.inventory-pending").exists());
        assert!(binding.pending_template_inventory().is_none());
        assert!(binding.pending_clone_reset().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_rescan_applies_to_unregistered_golden_image_after_pre_service_enrol() {
        let dir = std::env::temp_dir().join(format!(
            "palisade-full-rescan-unregistered-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.sealed"), "template-guid").unwrap();
        std::fs::write(dir.join("image.template"), "template-guid\nunregistered").unwrap();

        let clone_reg = StaticGuid("clone-guid");
        let binding = DeviceBinding::new(&dir, &clone_reg);

        // Pre-service `--enrol` claims the clone and renames image.sealed ->
        // image.clone-reset-pending; template seeding stays disabled.
        binding.prepare(&dir.join("identity.sealed")).unwrap();
        binding.finish().unwrap();
        assert!(binding.pending_template_inventory().is_none());
        assert!(dir.join("image.clone-reset-pending").is_file());
        let reset_marker = binding.pending_clone_reset();
        assert_eq!(
            reset_marker.as_deref(),
            Some(dir.join("image.clone-reset-pending").as_path())
        );

        let inv = InventorySubsystem::new(InventoryScope::default(), Arc::new(NoVolumes))
            .with_clone_mode(CloneInventoryMode::FullRescan);
        inv.apply_clone_mode(reset_marker.as_deref());
        assert!(!dir.join("image.clone-reset-pending").exists());
        assert!(binding.pending_clone_reset().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
