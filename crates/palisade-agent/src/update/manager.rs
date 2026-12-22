//! Agent-side update coordinator wired into the check-in loop (#66).
//!
//! [`UpdateManager`] connects check-in [`UpdateOffer`] replies and signed
//! policy `update.*` settings to the portable update state machine, resumable
//! package downloader, MSI Authenticode + publisher pin verifier, updater
//! helper launcher, local 20-entry update history ring, and [`UpdateReport`]
//! delivery back to the management server.

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use super::recovery::RecoveryGrant;
use crate::mode::TrustedTime;
use crate::policy_cache::{Protector, SharedTrust};
use palisade_core::platform::Clock;
use palisade_policy::model::UpdateSettings;
use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::unlock::recovery::{self, RecoveryScope};
use palisade_proto::pki::{SkewTolerance, UpdateRootPointer};
use palisade_proto::update::{
    AgentVersion, Arch, MAX_MANIFEST_BYTES, MAX_ROOT_BYTES, PACKAGE_CHUNK, PATH_UPDATE_MANIFEST,
    PATH_UPDATE_PACKAGE, PATH_UPDATE_ROOT, SignedManifest, UpdateManifest, UpdateOffer,
    UpdateReport, UpdateRoot, UpdateState,
};

use super::authenticode::{FileidMsiVerifier, PackageVerifier, PublisherPin};
use super::helper::{
    DEFAULT_MSI_TIMEOUT, HelperPlan, MsiInstallMode, record_checkin_marker, stage_helper_binary,
};
use super::history::{
    ExternalUpdateEvent, LocalUpdateRecord, UpdateEvent, UpdateHistoryStore, UpdateSource,
    UpdateTimings, clip_reason,
};
use super::snapshot::RollbackCache;
use super::{
    Blocked, DeviceState, Downloaded, Downloader, FileStaging, Installer, PlanInput, Staging,
    Unsupported, UpdatePolicy, download, plan, verify_staged,
};
use crate::comms::transport::Client;

/// Network transport for fetching update root, signed manifest, and package chunks.
#[allow(async_fn_in_trait)]
pub trait UpdateTransport {
    /// Retrieves an existing grant for the exact verified device update.
    async fn fetch_recovery_grant(
        &self,
        _scope: &RecoveryScope,
    ) -> Result<Option<RecoveryGrant>, String> {
        Ok(None)
    }

    /// Fetches `/v1/update/root`.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message on transport or HTTP error.
    async fn fetch_root(&self) -> Result<Vec<u8>, String>;

    /// Fetches `/v1/update/manifest?version=<v>&arch=<a>`.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message on transport or HTTP error.
    async fn fetch_manifest(&self, version: AgentVersion, arch: Arch) -> Result<Vec<u8>, String>;

    /// Fetches `/v1/update/package?version=<v>&arch=<a>&offset=<offset>`.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message on transport or HTTP error.
    async fn fetch_package_chunk(
        &self,
        version: AgentVersion,
        arch: Arch,
        offset: u64,
        max: usize,
    ) -> Result<Vec<u8>, String>;
}

/// [`UpdateTransport`] backed by the agent's mTLS check-in [`Client`].
#[derive(Clone, Debug)]
pub struct ClientUpdateTransport(pub Client);

fn arch_query(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64",
        Arch::Aarch64 => "aarch64",
    }
}

impl UpdateTransport for ClientUpdateTransport {
    async fn fetch_recovery_grant(
        &self,
        scope: &RecoveryScope,
    ) -> Result<Option<RecoveryGrant>, String> {
        let request = serde_json::to_vec(scope).map_err(|_| "cannot encode recovery scope")?;
        let reply = self
            .0
            .request(
                "POST",
                recovery::PATH_RECOVERY_GRANT,
                Some(&request),
                recovery::MAX_GRANT_BYTES,
            )
            .await
            .map_err(|_| "recovery grant transport unavailable")?;
        match reply.status {
            200 => Ok(Some(RecoveryGrant::new(reply.body))),
            // Servers predating device grant retrieval return 404.
            204 | 404 => Ok(None),
            409 => Err("recovery approval pending".into()),
            code => Err(format!("recovery grant request returned HTTP {code}")),
        }
    }

    async fn fetch_root(&self) -> Result<Vec<u8>, String> {
        let resp = self
            .0
            .request("GET", PATH_UPDATE_ROOT, None, MAX_ROOT_BYTES)
            .await
            .map_err(|e| e.to_string())?;
        if resp.status != 200 {
            return Err(format!(
                "GET {PATH_UPDATE_ROOT} returned HTTP {}",
                resp.status
            ));
        }
        Ok(resp.body)
    }

    async fn fetch_manifest(&self, version: AgentVersion, arch: Arch) -> Result<Vec<u8>, String> {
        let path = format!(
            "{PATH_UPDATE_MANIFEST}?version={version}&arch={}",
            arch_query(arch)
        );
        let resp = self
            .0
            .request("GET", &path, None, MAX_MANIFEST_BYTES)
            .await
            .map_err(|e| e.to_string())?;
        if resp.status != 200 {
            return Err(format!("GET {path} returned HTTP {}", resp.status));
        }
        Ok(resp.body)
    }

    async fn fetch_package_chunk(
        &self,
        version: AgentVersion,
        arch: Arch,
        offset: u64,
        max: usize,
    ) -> Result<Vec<u8>, String> {
        let path = format!(
            "{PATH_UPDATE_PACKAGE}?version={version}&arch={}&offset={offset}",
            arch_query(arch)
        );
        let limit = max.min(PACKAGE_CHUNK);
        let resp = self
            .0
            .request("GET", &path, None, limit)
            .await
            .map_err(|e| e.to_string())?;
        if resp.status != 200 {
            return Err(format!("GET {path} returned HTTP {}", resp.status));
        }
        Ok(resp.body)
    }
}

/// Probes current device conditions for update pre-flight checks.
pub trait DeviceStateProbe: Send + Sync {
    /// Returns the device's current local day/hour, free disk, battery, reboot
    /// and do-not-disturb state at `now`.
    fn probe(&self, data_dir: &Path, now: Timestamp) -> DeviceState;
}

/// Projects the authenticated instant into the device's local zone. Assumes
/// mains power when battery telemetry is unavailable.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultDeviceProbe;

#[cfg(any(not(windows), test))]
fn device_state(local_time: Option<(u8, u8)>) -> DeviceState {
    DeviceState {
        local_time,
        free_disk: 1 << 30,
        battery_pct: None,
        on_mains: true,
        reboot_pending: false,
        do_not_disturb: false,
    }
}

#[cfg(any(not(windows), test))]
fn time_in_zone(zone: &jiff::tz::TimeZone, now: Timestamp) -> Option<(u8, u8)> {
    // Jiff's explicit Etc/Unknown zone otherwise projects like UTC.
    if zone.is_unknown() {
        return None;
    }
    let at = jiff::Timestamp::from_microsecond(now.unix_micros()).ok()?;
    let local = zone.to_datetime(at);
    Some((
        local.weekday().to_monday_zero_offset().try_into().ok()?,
        local.hour().try_into().ok()?,
    ))
}

impl DeviceStateProbe for DefaultDeviceProbe {
    fn probe(&self, data_dir: &Path, now: Timestamp) -> DeviceState {
        #[cfg(windows)]
        {
            use palisade_core::platform::{Hive, Registry, RegistryValue};
            let local = crate::ffi::local_weekday_hour(now);
            let sample = crate::ffi::resource_sample(Some(data_dir));
            let reg = crate::platform::windows::WindowsRegistry;
            let pending_rename = matches!(
                reg.value(
                    Hive::LocalMachine,
                    crate::profile::os_ids::SESSION_MANAGER,
                    "PendingFileRenameOperations",
                ),
                Ok(Some(RegistryValue::MultiString(v))) if !v.is_empty()
            );
            let cbs_reboot = reg
                .key_exists(
                    Hive::LocalMachine,
                    crate::profile::os_ids::CBS_REBOOT_PENDING,
                )
                .unwrap_or(false);
            let wu_reboot = reg
                .key_exists(
                    Hive::LocalMachine,
                    crate::profile::os_ids::WU_REBOOT_REQUIRED,
                )
                .unwrap_or(false);
            DeviceState {
                local_time: local,
                free_disk: sample.free_disk_bytes.unwrap_or(1 << 30),
                battery_pct: sample.battery_pct,
                on_mains: sample.battery_pct.is_none(),
                reboot_pending: pending_rename || cbs_reboot || wu_reboot,
                do_not_disturb: sample.presentation.unwrap_or(false),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = data_dir;
            // The device zone may have changed since preflight.
            jiff::tz::reset_system_time_zone_cache();
            let local = jiff::tz::TimeZone::try_system()
                .ok()
                .and_then(|zone| time_in_zone(&zone, now));
            let mut state = device_state(local);
            state.reboot_pending = Path::new("/run/reboot-required").exists();
            state
        }
    }
}

#[cfg(test)]
impl DeviceStateProbe for jiff::tz::TimeZone {
    fn probe(&self, _data_dir: &Path, now: Timestamp) -> DeviceState {
        device_state(time_in_zone(self, now))
    }
}

/// Launches the standalone `palisade-updater` helper from a temporary
/// SYSTEM-only directory to apply the verified staged MSI.
#[derive(Clone, Debug)]
pub struct HelperLauncherInstaller {
    data_dir: PathBuf,
    helper_exe: PathBuf,
    from_version: AgentVersion,
    recovery_scope: Option<RecoveryScope>,
    staged_msi: Option<PathBuf>,
    rollback_manifest: Option<UpdateManifest>,
    publisher_pin: PublisherPin,
    commit_timeout_secs: u32,
    rollout: Option<palisade_proto::events::Uuid7>,
    unlock_token_file: Option<PathBuf>,
    download_ms: u64,
}

impl HelperLauncherInstaller {
    /// Creates a launcher pointing at `helper_exe` (typically next to
    /// `palisade-agent.exe` in `Program Files\Palisade\palisade-updater.exe`).
    #[must_use]
    pub fn new(
        data_dir: impl Into<PathBuf>,
        helper_exe: impl Into<PathBuf>,
        from_version: AgentVersion,
        publisher_pin: PublisherPin,
        commit_timeout_secs: u32,
    ) -> Self {
        Self {
            data_dir: data_dir.into(),
            helper_exe: helper_exe.into(),
            from_version,
            recovery_scope: None,
            staged_msi: None,
            rollback_manifest: None,
            publisher_pin,
            commit_timeout_secs,
            rollout: None,
            unlock_token_file: None,
            download_ms: 0,
        }
    }

    /// Overrides the staged MSI path (defaults to `<data_dir>/update/staging/palisade-<version>.msi`).
    #[must_use]
    pub fn with_staged_msi(mut self, path: impl Into<PathBuf>) -> Self {
        self.staged_msi = Some(path.into());
        self
    }

    /// Sets the active rollout ID and download duration for the helper plan.
    #[must_use]
    pub const fn with_context(
        mut self,
        rollout: Option<palisade_proto::events::Uuid7>,
        download_ms: u64,
    ) -> Self {
        self.rollout = rollout;
        self.download_ms = download_ms;
        self
    }

    /// Attaches a SYSTEM-only file containing an authorised tamper-protection
    /// unlock token for the helper to redeem before stopping the service.
    #[must_use]
    pub fn with_unlock_token_file(mut self, path: PathBuf) -> Self {
        self.unlock_token_file = Some(path);
        self
    }

    pub(super) fn launch_in_window(
        &mut self,
        manifest: &UpdateManifest,
        window_open: &dyn Fn() -> bool,
        verifier: &dyn PackageVerifier,
    ) -> Result<bool, String> {
        if !window_open() {
            return Ok(false);
        }
        if !self.helper_exe.is_file() {
            return Err(format!(
                "updater helper binary not found at {}",
                self.helper_exe.display()
            ));
        }
        let staged_msi = self.staged_msi.clone().unwrap_or_else(|| {
            RollbackCache::new(&self.data_dir)
                .staging_dir()
                .join(format!("palisade-{}.msi", manifest.version))
        });
        if manifest.version > self.from_version {
            let scope = self
                .recovery_scope
                .ok_or("unsupported recovery: missing release scope")?;
            let cache = RollbackCache::new(&self.data_dir);
            let prior = self
                .rollback_manifest
                .as_ref()
                .ok_or("missing rollback release")?;
            let previous = cache
                .verified_previous(prior, self.from_version, Some(scope.arch))
                .map_err(|e| e.to_string())?;
            for (path, release) in [(&previous, prior), (&staged_msi, manifest)] {
                verifier
                    .verify_package(path, &self.publisher_pin)
                    .map_err(|e| e.to_string())?
                    .recovery_msi(release.version, release.arch)?;
            }
        }
        let run_id = format!(
            "v{}-{}",
            manifest.version.to_string().replace('.', "_"),
            std::process::id()
        );
        let staged_helper = stage_helper_binary(&self.data_dir, &self.helper_exe, &run_id)
            .map_err(|e| format!("cannot stage updater helper: {e}"))?;
        let plan_path = staged_helper.with_file_name("plan.json");
        let plan = HelperPlan {
            recovery_scope: self.recovery_scope,
            data_dir: self.data_dir.clone(),
            from_version: self.from_version,
            to_version: manifest.version,
            rollback_manifest: self
                .rollback_manifest
                .take()
                .ok_or("missing verified rollback release")?,
            rollout: self.rollout,
            staged_msi,
            expected_size: manifest.size,
            expected_sha256: manifest.sha256,
            expected_sha512: manifest.sha512,
            publisher_cn: self.publisher_pin.publisher_cn.clone(),
            signer_spki_sha256: self.publisher_pin.signer_spki_sha256.clone(),
            commit_timeout_secs: self.commit_timeout_secs,
            msi_timeout_secs: u32::try_from(DEFAULT_MSI_TIMEOUT.as_secs()).unwrap_or(300),
            install_mode: MsiInstallMode::MajorUpgrade,
            unlock_token_file: self.unlock_token_file.clone(),
            download_ms: self.download_ms,
        };
        plan.save(&plan_path)
            .map_err(|e| format!("cannot write helper plan: {e}"))?;

        // Staging the helper executable and its plan can cross the closing hour.
        if !window_open() {
            return Ok(false);
        }
        Command::new(&staged_helper)
            .arg("--apply")
            .arg(&plan_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot spawn updater helper: {e}"))?;
        Ok(true)
    }
}

impl Installer for HelperLauncherInstaller {
    fn set_offer_context(
        &mut self,
        offer: &UpdateOffer,
        rollback_manifest: &UpdateManifest,
        recovery_scope: Option<RecoveryScope>,
        commit_timeout: std::time::Duration,
        download_ms: u64,
    ) {
        self.recovery_scope = recovery_scope;
        self.rollback_manifest = Some(rollback_manifest.clone());
        self.rollout = Some(offer.rollout);
        self.commit_timeout_secs = u32::try_from(commit_timeout.as_secs()).unwrap_or(u32::MAX);
        self.download_ms = download_ms;
    }

    fn install(&mut self, manifest: &UpdateManifest) -> Result<(), String> {
        self.install_if(manifest, &|| true).map(|_| ())
    }

    fn install_if(
        &mut self,
        manifest: &UpdateManifest,
        window_open: &dyn Fn() -> bool,
    ) -> Result<bool, String> {
        self.launch_in_window(manifest, window_open, &FileidMsiVerifier)
    }

    fn roll_back(&mut self) -> Result<(), String> {
        if !self.helper_exe.is_file() {
            return Err(format!(
                "updater helper binary not found at {}",
                self.helper_exe.display()
            ));
        }
        Command::new(&self.helper_exe)
            .arg("--recover")
            .arg(&self.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot spawn updater recovery: {e}"))?;
        Ok(())
    }
}

struct ChunkDownloader<'a, T> {
    transport: &'a T,
    version: AgentVersion,
    arch: Arch,
}

impl<T: UpdateTransport> Downloader for ChunkDownloader<'_, T> {
    async fn fetch(&self, offset: u64, max: usize) -> Result<Vec<u8>, String> {
        self.transport
            .fetch_package_chunk(self.version, self.arch, offset, max)
            .await
    }
}

/// Callback receiving structured [`UpdateEvent`]s.
pub type UpdateEventSink = Arc<dyn Fn(UpdateEvent) + Send + Sync>;

/// Coordinates check-in update offers, signed policy settings, downloads,
/// Authenticode verification, helper handoff, local history, and reports.
pub struct UpdateManager {
    data_dir: PathBuf,
    device: HostId,
    running: AgentVersion,
    arch: Option<Arch>,
    policy: UpdatePolicy,
    publisher_pin: PublisherPin,
    history: UpdateHistoryStore,
    clock: Arc<dyn Clock + Send + Sync>,
    verifier: Box<dyn PackageVerifier>,
    installer: Box<dyn Installer + Send + Sync>,
    device_probe: Box<dyn DeviceStateProbe>,
    recovery: Option<RecoveryIntake>,
    cached_root: Option<(UpdateRootPointer, Vec<u8>)>,
    pending_report: Option<UpdateReport>,
    last_reported: Option<(Uuid7, UpdateReport)>,
    admin_requested: bool,
    downgrade_authorised: bool,
    event_sink: Option<UpdateEventSink>,
}

struct RecoveryIntake {
    tenant: TenantId,
    trust: SharedTrust,
    protector: Box<dyn Protector>,
}

impl RecoveryIntake {
    async fn stage(
        &self,
        data_dir: &Path,
        device: HostId,
        scope: &RecoveryScope,
        transport: &impl UpdateTransport,
        now: Timestamp,
    ) -> Result<(), String> {
        let Some(grant) = transport.fetch_recovery_grant(scope).await? else {
            return RecoveryGrant::clear(data_dir)
                .map_err(|_| "cannot clear old recovery grant".into());
        };
        // Intake checks identity, release evidence and time. The redemption
        // gate must check the durable revoked/spent state before using it.
        recovery::verify(
            grant.text().map_err(|_| "invalid recovery grant")?,
            &self.trust.load(),
            self.tenant,
            device,
            scope,
            now,
            |_| false,
        )
        .map_err(|_| "recovery grant failed verification")?;
        grant
            .save(data_dir, scope.transaction, self.protector.as_ref())
            .map_err(|_| "cannot store protected recovery grant".into())
    }
}

impl std::fmt::Debug for UpdateManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateManager")
            .field("data_dir", &self.data_dir)
            .field("device", &self.device)
            .field("running", &self.running)
            .field("arch", &self.arch)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl UpdateManager {
    /// Creates an [`UpdateManager`] backed by `data_dir` with fail-closed
    /// defaults (`Mode::Manual`, pinned `"Palisade Project"` publisher,
    /// [`FileidMsiVerifier`], and [`Unsupported`] installer unless overridden).
    #[must_use]
    pub fn new(
        data_dir: impl Into<PathBuf>,
        device: HostId,
        running: AgentVersion,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let data_dir = data_dir.into();
        let history = UpdateHistoryStore::in_dir(&data_dir);
        let pending_report = history.load().ok().and_then(|s| s.pending_report);
        Self {
            data_dir,
            device,
            running,
            arch: Arch::current(),
            policy: UpdatePolicy::default(),
            publisher_pin: PublisherPin::by_cn("Palisade Project"),
            history,
            clock,
            verifier: Box::new(FileidMsiVerifier),
            installer: Box::new(Unsupported),
            device_probe: Box::new(DefaultDeviceProbe),
            recovery: None,
            cached_root: None,
            pending_report,
            last_reported: None,
            admin_requested: false,
            downgrade_authorised: false,
            event_sink: None,
        }
    }

    /// Enables enrolled recovery delivery using the device identity, live
    /// trust set and the machine protector of its private data directory.
    #[must_use]
    pub fn with_recovery(
        mut self,
        tenant: TenantId,
        trust: SharedTrust,
        protector: Box<dyn Protector>,
    ) -> Self {
        self.recovery = Some(RecoveryIntake {
            tenant,
            trust,
            protector,
        });
        self
    }

    /// Overrides the target architecture (primarily for cross-platform tests).
    #[must_use]
    pub const fn with_arch(mut self, arch: Option<Arch>) -> Self {
        self.arch = arch;
        self
    }

    /// Sets the Authenticode publisher pin verified before installing any MSI.
    #[must_use]
    pub fn with_publisher_pin(mut self, pin: PublisherPin) -> Self {
        self.publisher_pin = pin;
        self
    }

    /// Sets the package Authenticode verifier.
    #[must_use]
    pub fn with_verifier(mut self, verifier: Box<dyn PackageVerifier>) -> Self {
        self.verifier = verifier;
        self
    }

    /// Sets the installer backend.
    #[must_use]
    pub fn with_installer(mut self, installer: Box<dyn Installer + Send + Sync>) -> Self {
        self.installer = installer;
        self
    }

    /// Sets the device pre-flight probe.
    #[must_use]
    pub fn with_device_probe(mut self, probe: Box<dyn DeviceStateProbe>) -> Self {
        self.device_probe = probe;
        self
    }

    /// Attaches a sink notified on every [`UpdateEvent`].
    #[must_use]
    pub fn with_event_sink(mut self, sink: UpdateEventSink) -> Self {
        self.event_sink = Some(sink);
        self
    }

    /// Architecture advertised in check-in requests.
    #[must_use]
    pub const fn arch(&self) -> Option<Arch> {
        self.arch
    }

    /// Active update policy derived from signed policy delivery.
    #[must_use]
    pub const fn policy(&self) -> &UpdatePolicy {
        &self.policy
    }

    /// Accesses the local 20-entry update history store.
    #[must_use]
    pub const fn history(&self) -> &UpdateHistoryStore {
        &self.history
    }

    /// Marks an explicit administrator update request (needed for `Mode::Manual`).
    pub const fn set_admin_requested(&mut self, requested: bool) {
        self.admin_requested = requested;
    }

    /// Records whether a verified #222 downgrade unlock token authorises downgrading.
    pub const fn set_downgrade_authorised(&mut self, authorised: bool) {
        self.downgrade_authorised = authorised;
    }

    /// Applies signed `update.*` settings from the active policy bundle.
    /// Absent settings revert to fail-closed [`UpdatePolicy::default`].
    pub fn apply_policy(&mut self, settings: Option<&UpdateSettings>) {
        self.policy = settings.map_or_else(UpdatePolicy::default, UpdatePolicy::from_settings);
    }

    /// Enforces `update.block_external_updates` for an externally initiated
    /// update, emitting [`UpdateEvent::ExternalUpdateBlocked`] when refused.
    ///
    /// # Errors
    ///
    /// Returns [`super::ExternalUpdateBlocked`] when policy blocks external
    /// updates and no authorised unlock/update token was presented.
    pub fn check_external_update_gate(
        &self,
        has_authorised_token: bool,
        now: Timestamp,
    ) -> Result<(), super::ExternalUpdateBlocked> {
        match super::check_external_update_allowed(&self.policy, has_authorised_token) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.emit(UpdateEvent::ExternalUpdateBlocked {
                    running_version: self.running,
                    at: now,
                });
                Err(err)
            }
        }
    }

    /// Runs startup external-update detection, recording any unexplained
    /// version change into the local 20-entry history ring and emitting
    /// [`UpdateEvent::ExternalUpdateDetected`].
    pub fn check_external_update_at_startup(
        &mut self,
        now: Timestamp,
    ) -> Option<ExternalUpdateEvent> {
        match self.history.detect_external_update(self.running, now) {
            Ok(Some(event)) => {
                if let Ok(state) = self.history.load() {
                    self.pending_report = state.pending_report;
                }
                self.emit(UpdateEvent::ExternalUpdateDetected(event.clone()));
                Some(event)
            }
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(error = %e, "could not check local update history at startup");
                None
            }
        }
    }

    /// Called after an authenticated check-in succeeds (`200 OK`): writes the
    /// commit-verification check-in marker and clears the delivered report.
    pub fn on_checkin_succeeded(
        &mut self,
        server_time: Timestamp,
        sent_report: Option<&UpdateReport>,
    ) {
        record_checkin_marker(&self.data_dir, self.running, server_time);
        if let Some(sent) = sent_report
            && self.pending_report.as_ref() == Some(sent)
        {
            self.pending_report = None;
            let _ = self.history.set_pending_report(None);
        }
    }

    /// Returns the next [`UpdateReport`] to attach to a check-in request,
    /// reloading any terminal report persisted by `palisade-updater`.
    #[must_use]
    pub fn pending_report(&self) -> Option<UpdateReport> {
        if self.pending_report.is_some() {
            return self.pending_report.clone();
        }
        self.history.load().ok().and_then(|s| s.pending_report)
    }

    /// Starts measuring elapsed time when an authenticated check-in reply arrives.
    pub(crate) fn offer_time(&self, server_time: Timestamp) -> TrustedTime {
        let time = TrustedTime::new();
        time.anchor(server_time, self.clock.monotonic());
        time
    }

    /// Handles an [`UpdateOffer`] delivered in a check-in response.
    ///
    /// Executes trust-root & manifest verification, policy/target/window
    /// pre-flight, resumable chunked download, digest + Authenticode publisher
    /// pin verification, and installer handoff. Returns the queued
    /// [`UpdateReport`] (if state changed) to be sent on the next check-in.
    pub async fn handle_offer(
        &mut self,
        offer: &UpdateOffer,
        transport: &impl UpdateTransport,
        pointer: Option<UpdateRootPointer>,
        now: Timestamp,
    ) -> Option<UpdateReport> {
        let time = self.offer_time(now);
        self.handle_offer_at(offer, transport, pointer, &time).await
    }

    pub(crate) async fn handle_offer_at(
        &mut self,
        offer: &UpdateOffer,
        transport: &impl UpdateTransport,
        pointer: Option<UpdateRootPointer>,
        time: &TrustedTime,
    ) -> Option<UpdateReport> {
        let arch = self.arch?;
        let started_mono = self.clock.monotonic().0;
        let Some(pointer) = pointer else {
            return self.queue_report(
                offer,
                UpdateState::Blocked,
                Some("the trust set names no update root".to_owned()),
            );
        };

        // 1. Fetch update root (cached per pointer).
        let root_bytes = match &self.cached_root {
            Some((cached_ptr, bytes)) if *cached_ptr == pointer => bytes.clone(),
            _ => match transport.fetch_root().await {
                Ok(bytes) => {
                    // Kept only if it is the root the trust set names, so a
                    // wrong answer is asked for again at the next offer.
                    if UpdateRoot::open(&bytes, Some(pointer)).is_ok() {
                        self.cached_root = Some((pointer, bytes.clone()));
                    }
                    bytes
                }
                Err(e) => {
                    return self.queue_report(
                        offer,
                        UpdateState::Blocked,
                        Some(format!("cannot fetch update root: {e}")),
                    );
                }
            },
        };

        // 2. Fetch and decode signed manifest.
        let manifest_bytes = match transport.fetch_manifest(offer.version, arch).await {
            Ok(b) => b,
            Err(e) => {
                return self.queue_report(
                    offer,
                    UpdateState::Blocked,
                    Some(format!("cannot fetch update manifest: {e}")),
                );
            }
        };
        let Some(now) = time.timestamp(self.clock.monotonic()) else {
            return self.queue_report(
                offer,
                UpdateState::Blocked,
                Some("update time unavailable".into()),
            );
        };
        let signed_manifest = match SignedManifest::decode(&manifest_bytes) {
            Ok(m) => m,
            Err(e) => {
                let reason = e.to_string();
                self.record_terminal_failure(offer, now, started_mono, 0, &reason);
                return self.queue_report(offer, UpdateState::Failed, Some(reason));
            }
        };

        // 3. Plan against policy, trust root, anti-rollback, and pre-flight.
        let previous = self.history.load().ok().and_then(|s| s.last_accepted());
        let device_state = self.device_probe.probe(&self.data_dir, now);
        let plan_input = PlanInput {
            offer,
            requested: self.admin_requested,
            device: self.device,
            running: self.running,
            arch: Some(arch),
            pointer: Some(pointer),
            root: &root_bytes,
            manifest: &signed_manifest,
            previous,
            downgrade_authorised: self.downgrade_authorised,
            now,
        };
        let manifest = match plan(&self.policy, &device_state, &plan_input) {
            Ok(None) => return None,
            Ok(Some(m)) => m,
            Err(Blocked::Refused(e)) => {
                let reason = e.to_string();
                self.record_terminal_failure(offer, now, started_mono, 0, &reason);
                return self.queue_report(offer, UpdateState::Failed, Some(reason));
            }
            Err(blocked) => {
                return self.queue_report(offer, UpdateState::Blocked, Some(blocked.to_string()));
            }
        };

        // Persist accepted manifest marker for rollback/equivocation protection.
        let accepted = signed_manifest.accepted(&manifest);
        let _ = self.history.set_accepted(accepted);

        // 4. Resumable chunked download + full SHA-256 & SHA-512 verification.
        let cache = RollbackCache::new(&self.data_dir);
        let rollback_manifest = match self
            .prepare_rollback(&cache, transport, arch, pointer, &root_bytes, now)
            .await
        {
            Ok(release) => release,
            Err(error) => {
                let reason = format!("rollback preflight failed: {error}");
                return self.queue_report(offer, UpdateState::Blocked, Some(reason));
            }
        };
        let staged_path = cache
            .staging_dir()
            .join(format!("palisade-{}.msi", manifest.version));
        let mut staging = FileStaging::new(staged_path);
        let dl_start = self.clock.monotonic().0;
        let dl_client = ChunkDownloader {
            transport,
            version: manifest.version,
            arch,
        };
        match download(&manifest, &mut staging, &dl_client).await {
            Downloaded::Verified => {}
            Downloaded::Interrupted(why) => {
                return self.queue_report(
                    offer,
                    UpdateState::Downloading,
                    Some(format!("download interrupted: {why}")),
                );
            }
            Downloaded::Corrupt => {
                let reason = "downloaded package failed digest verification".to_owned();
                let dl_ms = self.elapsed_ms(dl_start);
                self.record_terminal_failure(offer, now, started_mono, dl_ms, &reason);
                return self.queue_report(offer, UpdateState::Failed, Some(reason));
            }
        }
        let download_ms = self.elapsed_ms(dl_start);

        // 5. Re-hash + MSI Authenticode & publisher pin verification + install handoff.
        let install_start = self.clock.monotonic().0;
        let scope = (manifest.version > rollback_manifest.version).then(|| RecoveryScope {
            transaction: recovery::rollout_transaction(offer.rollout, self.device),
            arch,
            source: (&manifest).into(),
            destination: (&rollback_manifest).into(),
        });
        if let (Some(intake), Some(scope)) = (&self.recovery, &scope)
            && let Err(error) = intake
                .stage(&self.data_dir, self.device, scope, transport, now)
                .await
        {
            return self.queue_report(offer, UpdateState::Blocked, Some(error));
        }
        let result = match verify_staged(
            &manifest,
            &mut staging,
            self.verifier.as_ref(),
            &self.publisher_pin,
        ) {
            Ok(_) => {
                self.installer.set_offer_context(
                    offer,
                    &rollback_manifest,
                    scope,
                    self.policy.commit_timeout,
                    download_ms,
                );
                let window_open = || {
                    self.policy.windows.is_empty()
                        || time.timestamp(self.clock.monotonic()).is_some_and(|at| {
                            self.policy
                                .allows_window(&self.device_probe.probe(&self.data_dir, at))
                        })
                };
                self.installer
                    .install_if(&manifest, &window_open)
                    .map_err(|e| (UpdateState::Failed, e))
            }
            Err(error) => Err(error),
        };
        let install_ms = self.elapsed_ms(install_start);
        match result {
            Ok(false) => self.queue_report(
                offer,
                UpdateState::Blocked,
                Some(Blocked::OutsideWindow.to_string()),
            ),
            Ok(true) => {
                // A committed target may no longer be served when its next offer arrives.
                // This envelope is only a hint; re-open it under the then-current root.
                let _ = super::snapshot::write_atomic(
                    &cache.update_dir().join("last-offer.json"),
                    &manifest_bytes,
                );
                let timings = UpdateTimings {
                    total_ms: self.elapsed_ms(started_mono),
                    download_ms,
                    install_ms,
                    commit_ms: 0,
                };
                let summary = format!("installer started ({})", timings.summary());
                let _ = self.history.record(
                    LocalUpdateRecord {
                        from_version: self.running,
                        to_version: manifest.version,
                        state: UpdateState::Installing,
                        source: UpdateSource::SelfUpdate,
                        started_at: now,
                        finished_at: self.now_ts(),
                        timings,
                        rollout: Some(offer.rollout),
                        package_sha256: Some(manifest.sha256),
                        reason: Some(summary.clone()),
                    },
                    None,
                );
                self.admin_requested = false;
                self.queue_report(offer, UpdateState::Installing, Some(summary))
            }
            Err((state, reason)) => {
                let timings = UpdateTimings {
                    total_ms: self.elapsed_ms(started_mono),
                    download_ms,
                    install_ms,
                    commit_ms: 0,
                };
                let full_reason = format!("{reason} ({})", timings.summary());
                let finished_at = self.now_ts();
                let _ = self.history.record(
                    LocalUpdateRecord {
                        from_version: self.running,
                        to_version: manifest.version,
                        state,
                        source: UpdateSource::SelfUpdate,
                        started_at: now,
                        finished_at,
                        timings,
                        rollout: Some(offer.rollout),
                        package_sha256: Some(manifest.sha256),
                        reason: Some(full_reason.clone()),
                    },
                    None,
                );
                self.emit(UpdateEvent::UpdateFailed {
                    from_version: self.running,
                    to_version: manifest.version,
                    timings,
                    reason: full_reason.clone(),
                    at: finished_at,
                });
                self.queue_report(offer, state, Some(full_reason))
            }
        }
    }

    async fn prepare_rollback(
        &self,
        cache: &RollbackCache,
        transport: &impl UpdateTransport,
        arch: Arch,
        pointer: UpdateRootPointer,
        root_bytes: &[u8],
        now: Timestamp,
    ) -> Result<UpdateManifest, String> {
        // An in-flight helper owns the previous MSI until commit or recovery.
        if super::TransactionJournal::in_dir(&self.data_dir)
            .load()
            .map_err(|e| format!("cannot check update transaction: {e}"))?
            .is_some_and(|tx| !tx.is_terminal())
        {
            return Err("update transaction already in progress".into());
        }
        let root = UpdateRoot::open(root_bytes, Some(pointer)).map_err(|e| e.to_string())?;
        let verify = |bytes: &[u8]| -> Result<UpdateManifest, String> {
            // This authorizes caching only the already-running release. The offered
            // install still goes through plan() with its own anti-rollback floor.
            let manifest = SignedManifest::decode(bytes)
                .and_then(|signed| signed.verify(&root, now, SkewTolerance::DEFAULT, None))
                .map_err(|e| e.to_string())?;
            if manifest.version != self.running {
                return Err(format!(
                    "rollback release version {} differs from running {}",
                    manifest.version, self.running
                ));
            }
            if manifest.arch != arch {
                return Err("rollback release architecture mismatch".into());
            }
            Ok(manifest)
        };
        let cached = std::fs::File::open(cache.update_dir().join("last-offer.json"))
            .ok()
            .and_then(|file| {
                let mut bytes = Vec::new();
                file.take(MAX_MANIFEST_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .ok()?;
                verify(&bytes).ok()
            });
        let manifest = match cached {
            Some(m) => m,
            None => verify(&transport.fetch_manifest(self.running, arch).await?)?,
        };
        if let Ok(path) = cache.verified_previous(&manifest, self.running, Some(arch)) {
            self.verifier
                .verify_package(&path, &self.publisher_pin)
                .map_err(|e| e.to_string())?;
            return Ok(manifest);
        }

        let mut staging = FileStaging::new(cache.staging_dir().join(format!(
            "rollback-{}-{}.msi",
            self.running,
            arch_query(arch)
        )));
        let source = ChunkDownloader {
            transport,
            version: self.running,
            arch,
        };
        match download(&manifest, &mut staging, &source).await {
            Downloaded::Verified => {}
            Downloaded::Interrupted(why) => {
                return Err(format!("rollback download interrupted: {why}"));
            }
            Downloaded::Corrupt => return Err("rollback MSI failed digest verification".into()),
        }
        self.verifier
            .verify_package(staging.path(), &self.publisher_pin)
            .map_err(|e| e.to_string())?;
        cache
            .cache_previous_msi(self.running, staging.path(), manifest.sha256, now)
            .map_err(|e| e.to_string())?;
        staging.clear();
        cache
            .verified_previous(&manifest, self.running, Some(arch))
            .map_err(|e| e.to_string())?;
        Ok(manifest)
    }

    fn record_terminal_failure(
        &self,
        offer: &UpdateOffer,
        started_at: Timestamp,
        started_mono: u64,
        download_ms: u64,
        reason: &str,
    ) {
        let timings = UpdateTimings {
            total_ms: self.elapsed_ms(started_mono),
            download_ms,
            install_ms: 0,
            commit_ms: 0,
        };
        let finished_at = self.now_ts();
        let _ = self.history.record(
            LocalUpdateRecord {
                from_version: self.running,
                to_version: offer.version,
                state: UpdateState::Failed,
                source: UpdateSource::SelfUpdate,
                started_at,
                finished_at,
                timings,
                rollout: Some(offer.rollout),
                package_sha256: None,
                reason: Some(reason.to_owned()),
            },
            None,
        );
        self.emit(UpdateEvent::UpdateFailed {
            from_version: self.running,
            to_version: offer.version,
            timings,
            reason: reason.to_owned(),
            at: finished_at,
        });
    }

    fn queue_report(
        &mut self,
        offer: &UpdateOffer,
        state: UpdateState,
        reason: Option<String>,
    ) -> Option<UpdateReport> {
        let report = UpdateReport {
            version: offer.version,
            state,
            reason: reason.as_deref().and_then(clip_reason),
        };
        let observation = (offer.rollout, report.clone());
        if self.last_reported.as_ref() == Some(&observation) {
            return None;
        }
        self.last_reported = Some(observation);
        self.pending_report = Some(report.clone());
        let _ = self.history.set_pending_report(Some(report.clone()));
        Some(report)
    }

    fn emit(&self, event: UpdateEvent) {
        if let Some(sink) = &self.event_sink {
            sink(event);
        }
    }

    fn elapsed_ms(&self, start_mono: u64) -> u64 {
        self.clock.monotonic().0.saturating_sub(start_mono) / 1_000
    }

    fn now_ts(&self) -> Timestamp {
        let micros = self.clock.now_utc().0;
        Timestamp::from_unix_micros(micros).unwrap_or(if micros < 0 {
            Timestamp::MIN
        } else {
            Timestamp::MAX
        })
    }
}
