//! Agent self-update (#66): the decisions, updater helper, rollback cache,
//! pre/post update hooks, local update history, external update detection,
//! and Authenticode publisher pinning.
//!
//! One update runs through these steps. Every step that fails stops the
//! update and leaves the running agent alone (ADR 0018):
//!
//! 1. **Offer.** The check-in reply names a version, a rollout and a
//!    percentage ([`palisade_proto::update::UpdateOffer`]). The device takes
//!    part only if its stable bucket is inside the percentage
//!    ([`in_rollout`]), so rings widen without reshuffling.
//! 2. **Trust.** The update root must be the one the trust set's pointer
//!    names, and the manifest must carry its threshold of `update-signing`
//!    signatures, be inside its validity window, and be neither older than
//!    the last manifest accepted nor a different one at its version
//!    ([`palisade_proto::update`]). With no pointer (no signed releases yet,
//!    #226) nothing is ever installed.
//! 3. **Decision.** [`decide`]: the version offered, this architecture,
//!    never a downgrade unless policy allows downgrades AND a verified #222
//!    downgrade token authorises it, and the manifest's upgrade path.
//! 4. **Policy and pre-flight** ([`UpdatePolicy`], [`preflight`]): the mode
//!    (`off` never installs, `manual` only on an admin's update command),
//!    the target policy (`pinned`, `latest`, `n_minus` + `adoption_delay_days`),
//!    the maintenance window, free disk of three times the package, battery
//!    above the floor unless on mains, no pending reboot, not inside
//!    do-not-disturb.
//! 5. **Download** ([`Downloader`]): resumable from what the staging file
//!    already holds, never past the manifest's size, then checked in full
//!    (length, SHA-256 and SHA-512); a mismatch deletes the staged file.
//! 6. **Authenticode & Install** ([`PackageVerifier`], [`Installer`]): the
//!    staged package is re-hashed just before install (T-update-04), its
//!    MSI Authenticode signature and pinned publisher are verified
//!    ([`authenticode`]), pre-update hooks run ([`hooks`]), a pre-update
//!    store snapshot is taken ([`snapshot`]), and `palisade-updater` runs
//!    `msiexec` under a watchdog ([`helper`]).
//! 7. **Commit & Rollback** ([`commit`], [`UpdaterRunner`]): the new agent
//!    must report healthy (running, checked in, self-tests passed) within
//!    `commit_timeout`, or the updater rolls back by reinstalling the cached
//!    previous MSI and restoring the pre-update store snapshot.

#![forbid(unsafe_code)]

pub mod authenticode;
pub mod helper;
pub mod history;
pub mod hooks;
pub mod journal;
pub mod manager;
pub mod recovery;
pub mod snapshot;
pub mod tuf;
#[cfg(windows)]
pub mod windows;

#[cfg(test)]
mod tests;

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use palisade_policy::model::{UpdateMode, UpdateRestartPolicy, UpdateSettings, UpdateTarget};
use palisade_proto::events::{HostId, Timestamp};
use palisade_proto::pki::{SkewTolerance, UpdateRootPointer};
use palisade_proto::update::{
    Accepted, AgentVersion, Arch, Decision, PackageDigests, SignedManifest, UpdateError,
    UpdateManifest, UpdateOffer, UpdateRoot, UpdateState, decide, in_rollout,
};

pub use authenticode::{
    FileidMsiVerifier, PackageSignatureError, PackageVerifier, PublisherPin, VerifiedPackage,
};
pub use helper::{
    AGENT_SERVICE, CHECKIN_MARKER_FILE, CommitProbe, DEFAULT_COMMIT_POLL, DEFAULT_MSI_TIMEOUT,
    DEFAULT_SERVICE_TIMEOUT, HelperOutcome, HelperPlan, MsiExitCode, MsiInstallMode, MsiRunner,
    ServiceOps, ThreadWaiter, UpdaterRunner, WATCHDOG_SERVICE, Waiter, has_checked_in_since,
    record_checkin_marker, stage_helper_binary,
};
pub use history::{
    ExternalUpdateBlocked, ExternalUpdateEvent, LocalUpdateRecord, MAX_LOCAL_HISTORY,
    PersistedUpdateState, UpdateEvent, UpdateHistoryStore, UpdateSource, UpdateTimings,
    check_external_update_allowed, clip_reason,
};
pub use hooks::{
    CONTINUITY_MARKER_FILE, EnforcementContinuityHook, HookChain, HookContext, HookError,
    HookOutcome, UpdateHook,
};
pub use journal::{TransactionJournal, TransactionPhase, UpdateTransaction};
pub use manager::{
    ClientUpdateTransport, DefaultDeviceProbe, DeviceStateProbe, HelperLauncherInstaller,
    UpdateManager, UpdateTransport,
};
pub use snapshot::{CachedPackage, RollbackCache, SnapshotFile, StoreSnapshot, file_digests};
pub use tuf::{
    NullSignalSink, PlannedTufUpdate, RecordingSignalSink, TufBlocked, TufDownloadOutcome,
    TufPlanInput, TufStaging, UpdateSignal, UpdateSignalSink, download_and_verify_tuf, install_tuf,
    plan_tuf,
};
#[cfg(windows)]
pub use windows::{WinCommitProbe, WinMsiRunner, WinServiceOps};

/// Microseconds per day for `adoption_delay_days` enforcement.
const DAY_MICROS: i64 = 86_400 * 1_000_000;

/// `update.mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Never update.
    Off,
    /// Only when an administrator asks for this device.
    Manual,
    /// Follow the rollout.
    Auto,
}

/// `update.target`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Stay on one exact release version.
    Pinned(AgentVersion),
    /// Track the latest release after `adoption_delay_days`.
    Latest {
        /// Days to wait after `manifest.issued_at` before adopting.
        adoption_delay_days: u16,
    },
    /// Stay `releases_behind` releases behind latest after `adoption_delay_days`.
    NMinus {
        /// Number of releases behind latest.
        releases_behind: u8,
        /// Days to wait after `manifest.issued_at` before adopting.
        adoption_delay_days: u16,
    },
}

impl Default for Target {
    fn default() -> Self {
        Self::Latest {
            adoption_delay_days: 0,
        }
    }
}

impl Target {
    /// Adoption delay in days for this target policy.
    #[must_use]
    pub const fn adoption_delay_days(self) -> u16 {
        match self {
            Self::Pinned(_) => 0,
            Self::Latest {
                adoption_delay_days,
            }
            | Self::NMinus {
                adoption_delay_days,
                ..
            } => adoption_delay_days,
        }
    }
}

/// `update.restart_policy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RestartPolicy {
    /// Never reboot automatically.
    #[default]
    Never,
    /// Prompt the signed-in user to reboot.
    PromptUser,
    /// Force a reboot inside the maintenance window.
    ForceInWindow,
}

/// A local-time window: days of the week and an hour range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Days, bit 0 = Monday to bit 6 = Sunday.
    pub days: u8,
    /// First hour, 0 to 23.
    pub start_hour: u8,
    /// Hour after the last, 1 to 24; wraps past midnight when not after
    /// `start_hour`.
    pub end_hour: u8,
}

impl Window {
    /// Whether `day` (0 = Monday) at `hour` is inside the window.
    #[must_use]
    pub fn contains(&self, day: u8, hour: u8) -> bool {
        let on = |d: u8| self.days & (1 << (d % 7)) != 0;
        if self.start_hour < self.end_hour {
            on(day) && (self.start_hour..self.end_hour).contains(&hour)
        } else if hour >= self.start_hour {
            // Wraps past midnight: the evening belongs to `day`.
            on(day)
        } else {
            // The early hours belong to the day before.
            hour < self.end_hour && on((day + 6) % 7)
        }
    }
}

/// `update.*` for this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePolicy {
    /// The mode.
    pub mode: Mode,
    /// Which version to target (`Pinned`, `Latest`, or `NMinus`).
    pub target: Target,
    /// Allowed windows. Empty means any time.
    pub windows: Vec<Window>,
    /// Maximum percentage of devices updating concurrently.
    pub max_concurrent_pct: u8,
    /// Maximum devices updated per hour (`0` means unlimited).
    pub max_per_hour: u32,
    /// Whether policy allows server-authorised downgrades (still requires a #222 token).
    pub allow_downgrade: bool,
    /// Reboot behaviour when an update requires a restart.
    pub restart_policy: RestartPolicy,
    /// Require an authorised unlock/update token for externally initiated updates.
    pub block_external_updates: bool,
    /// The battery floor, percent. Default 30.
    pub min_battery_pct: u8,
    /// How long the new version has to prove itself. Default 10 minutes.
    pub commit_timeout: Duration,
}

impl Default for UpdatePolicy {
    /// Fail closed until policy delivers `update.*` (#61): `manual`, so an
    /// update happens only when an administrator asks.
    fn default() -> Self {
        Self {
            mode: Mode::Manual,
            target: Target::default(),
            windows: Vec::new(),
            max_concurrent_pct: 10,
            max_per_hour: 100,
            allow_downgrade: false,
            restart_policy: RestartPolicy::Never,
            block_external_updates: true,
            min_battery_pct: 30,
            commit_timeout: Duration::from_secs(600),
        }
    }
}

impl UpdatePolicy {
    fn allows_window(&self, device: &DeviceState) -> bool {
        self.windows.is_empty()
            || device.local_time.is_some_and(|(day, hour)| {
                self.windows.iter().any(|window| window.contains(day, hour))
            })
    }

    /// Converts signed policy `update.*` settings into runtime [`UpdatePolicy`].
    ///
    /// Fails closed (disabling updates via [`Mode::Off`]) if a pinned target
    /// carries an unparseable `pinned_version` string rather than silently
    /// falling back to `Target::Latest`.
    #[must_use]
    pub fn from_settings(settings: &UpdateSettings) -> Self {
        let mut mode = match settings.mode {
            UpdateMode::Off => Mode::Off,
            UpdateMode::Manual => Mode::Manual,
            UpdateMode::Auto => Mode::Auto,
        };
        let target = match &settings.target {
            UpdateTarget::Pinned { pinned_version } => match pinned_version.parse() {
                Ok(v) => Target::Pinned(v),
                Err(_) => {
                    tracing::warn!(
                        pinned_version = %pinned_version,
                        "invalid update.pinned_version in policy; failing closed with Mode::Off"
                    );
                    mode = Mode::Off;
                    Target::default()
                }
            },
            UpdateTarget::Latest {
                adoption_delay_days,
            } => Target::Latest {
                adoption_delay_days: *adoption_delay_days,
            },
            UpdateTarget::NMinus {
                releases_behind,
                adoption_delay_days,
            } => Target::NMinus {
                releases_behind: *releases_behind,
                adoption_delay_days: *adoption_delay_days,
            },
        };
        let windows = settings
            .window
            .iter()
            .filter(|w| w.valid())
            .map(|w| {
                let mut days = 0u8;
                for d in &w.days {
                    days |= 1u8 << (*d as u8);
                }
                Window {
                    days,
                    start_hour: w.start_hour,
                    end_hour: w.end_hour,
                }
            })
            .collect();
        let restart_policy = match settings.restart_policy {
            UpdateRestartPolicy::Never => RestartPolicy::Never,
            UpdateRestartPolicy::PromptUser => RestartPolicy::PromptUser,
            UpdateRestartPolicy::ForceInWindow => RestartPolicy::ForceInWindow,
        };
        Self {
            mode,
            target,
            windows,
            max_concurrent_pct: settings.max_concurrent_pct,
            max_per_hour: settings.max_per_hour,
            allow_downgrade: settings.allow_downgrade,
            restart_policy,
            block_external_updates: settings.block_external_updates,
            min_battery_pct: settings.min_battery_pct,
            commit_timeout: Duration::from_secs(u64::from(settings.commit_timeout_secs)),
        }
    }
}

/// What the device looks like right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceState {
    /// Device-local (weekday, hour), Monday = 0. Unknown when projection fails.
    pub local_time: Option<(u8, u8)>,
    /// Free bytes on the staging volume.
    pub free_disk: u64,
    /// Battery percent, `None` without a battery.
    pub battery_pct: Option<u8>,
    /// On mains power.
    pub on_mains: bool,
    /// An earlier update is waiting for a reboot.
    pub reboot_pending: bool,
    /// The user's do-not-disturb period is on.
    pub do_not_disturb: bool,
}

/// Why an update is waiting or refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blocked {
    /// Updates are off.
    Off,
    /// Manual mode, and no administrator asked.
    NotRequested,
    /// The device is outside the rollout percentage.
    NotInRollout,
    /// Policy pins a different target version than the one offered.
    NotTargetVersion {
        /// Version pinned by policy.
        pinned: AgentVersion,
        /// Version offered by the server.
        offered: AgentVersion,
    },
    /// Release has not aged past `adoption_delay_days` yet.
    AdoptionDelay,
    /// Outside every window.
    OutsideWindow,
    /// Less than three times the package free.
    Disk,
    /// Battery below the floor, not on mains.
    Battery,
    /// An earlier update waits for a reboot.
    RebootPending,
    /// Do-not-disturb is on.
    DoNotDisturb,
    /// The metadata or the decision refused it.
    Refused(UpdateError),
    /// Authenticode signature or publisher pin check failed.
    Signature(PackageSignatureError),
}

impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => f.write_str("updates are off"),
            Self::NotRequested => f.write_str("manual updates need an administrator's request"),
            Self::NotInRollout => f.write_str("not in this rollout yet"),
            Self::NotTargetVersion { pinned, offered } => {
                write!(f, "policy pins version {pinned}; offered {offered}")
            }
            Self::AdoptionDelay => f.write_str("waiting for adoption_delay_days to elapse"),
            Self::OutsideWindow => f.write_str("outside the maintenance window"),
            Self::Disk => f.write_str("not enough free disk"),
            Self::Battery => f.write_str("battery too low"),
            Self::RebootPending => f.write_str("an earlier update waits for a reboot"),
            Self::DoNotDisturb => f.write_str("do-not-disturb is on"),
            Self::Refused(e) => e.fmt(f),
            Self::Signature(e) => e.fmt(f),
        }
    }
}

/// The pre-flight checks for a package of `size` bytes.
///
/// # Errors
///
/// The first [`Blocked`] reason.
pub fn preflight(policy: &UpdatePolicy, device: &DeviceState, size: u64) -> Result<(), Blocked> {
    if !policy.allows_window(device) {
        return Err(Blocked::OutsideWindow);
    }
    if device.free_disk < size.saturating_mul(3) {
        return Err(Blocked::Disk);
    }
    if !device.on_mains
        && device
            .battery_pct
            .is_some_and(|b| b < policy.min_battery_pct)
    {
        return Err(Blocked::Battery);
    }
    if device.reboot_pending {
        return Err(Blocked::RebootPending);
    }
    if device.do_not_disturb {
        return Err(Blocked::DoNotDisturb);
    }
    Ok(())
}

/// Everything [`plan`] needs.
#[derive(Debug)]
pub struct PlanInput<'a> {
    /// The offer from check-in.
    pub offer: &'a UpdateOffer,
    /// Whether an administrator asked for this device (an update command).
    pub requested: bool,
    /// This device.
    pub device: HostId,
    /// The running version.
    pub running: AgentVersion,
    /// This architecture.
    pub arch: Option<Arch>,
    /// The trust set's update-root pointer.
    pub pointer: Option<UpdateRootPointer>,
    /// The update-root bytes the server served.
    pub root: &'a [u8],
    /// The signed manifest the server served.
    pub manifest: &'a SignedManifest,
    /// The last manifest this device accepted, kept with the update state.
    /// After [`plan`] returns a manifest, store
    /// [`SignedManifest::accepted`] for it in its place.
    pub previous: Option<Accepted>,
    /// Whether a verified #222 downgrade token authorises a downgrade.
    pub downgrade_authorised: bool,
    /// Trusted time.
    pub now: Timestamp,
}

/// Decides whether to fetch and install. Returns the verified manifest
/// when the update should go ahead, `Ok(None)` when already current.
///
/// # Errors
///
/// [`Blocked`]: why not now, or not at all.
pub fn plan(
    policy: &UpdatePolicy,
    state: &DeviceState,
    input: &PlanInput<'_>,
) -> Result<Option<UpdateManifest>, Blocked> {
    match policy.mode {
        Mode::Off => return Err(Blocked::Off),
        Mode::Manual if !input.requested => return Err(Blocked::NotRequested),
        Mode::Manual => {}
        Mode::Auto => {
            if !input.requested
                && !in_rollout(input.device, input.offer.rollout, input.offer.percent)
            {
                return Err(Blocked::NotInRollout);
            }
        }
    }
    if let Target::Pinned(pinned) = policy.target
        && input.offer.version != pinned
    {
        return Err(Blocked::NotTargetVersion {
            pinned,
            offered: input.offer.version,
        });
    }
    let root = UpdateRoot::open(input.root, input.pointer).map_err(Blocked::Refused)?;
    let manifest = input
        .manifest
        .verify(&root, input.now, SkewTolerance::DEFAULT, input.previous)
        .map_err(Blocked::Refused)?;
    let delay_days = policy.target.adoption_delay_days();
    if !input.requested && delay_days > 0 {
        let ready_at = manifest
            .issued_at
            .unix_micros()
            .saturating_add(i64::from(delay_days).saturating_mul(DAY_MICROS));
        if input.now.unix_micros() < ready_at {
            return Err(Blocked::AdoptionDelay);
        }
    }
    let downgrade_allowed = input.downgrade_authorised && policy.allow_downgrade;
    match decide(
        &manifest,
        input.offer.version,
        input.running,
        input.arch,
        downgrade_allowed,
    ) {
        Decision::Current => Ok(None),
        Decision::Refuse(e) => Err(Blocked::Refused(e)),
        Decision::Install => {
            preflight(policy, state, manifest.size)?;
            Ok(Some(manifest))
        }
    }
}

/// Fetches package bytes.
#[allow(async_fn_in_trait)]
pub trait Downloader {
    /// Up to `max` bytes of the package from `offset`.
    ///
    /// # Errors
    ///
    /// A message; the download resumes next time.
    async fn fetch(&self, offset: u64, max: usize) -> Result<Vec<u8>, String>;
}

/// The staging file.
pub trait Staging {
    /// How many bytes are staged.
    fn len(&self) -> u64;
    /// Whether nothing is staged.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Appends bytes.
    ///
    /// # Errors
    ///
    /// The write failed.
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    /// The length, SHA-256 and SHA-512 of what is staged.
    ///
    /// # Errors
    ///
    /// The read failed.
    fn digests(&self) -> std::io::Result<PackageDigests>;
    /// Deletes what is staged.
    fn clear(&mut self);
}

/// Disk-backed [`Staging`] storing the downloaded package inside the protected
/// staging directory (`<data_dir>/update/staging/`).
#[derive(Clone, Debug)]
pub struct FileStaging {
    path: PathBuf,
}

impl FileStaging {
    /// Creates a disk-backed staging target at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Path to the staged package file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Staging for FileStaging {
    fn len(&self) -> u64 {
        fs::metadata(&self.path).map_or(0, |m| m.len())
    }

    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(bytes)?;
        file.flush()
    }

    fn digests(&self) -> std::io::Result<PackageDigests> {
        file_digests(&self.path)
    }

    fn clear(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// How a download ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Downloaded {
    /// Every byte is staged and the length and both digests match.
    Verified,
    /// Interrupted; the next attempt resumes.
    Interrupted(String),
    /// The bytes did not hash right, or the server sent too many; the
    /// staged file was deleted.
    Corrupt,
}

/// Downloads the package for `manifest` into `staging`, resuming from what
/// is already there.
pub async fn download(
    manifest: &UpdateManifest,
    staging: &mut impl Staging,
    from: &impl Downloader,
) -> Downloaded {
    if staging.len() > manifest.size {
        staging.clear();
    }
    while staging.len() < manifest.size {
        let offset = staging.len();
        let want = usize::try_from(manifest.size - offset)
            .unwrap_or(usize::MAX)
            .min(palisade_proto::update::PACKAGE_CHUNK);
        let bytes = match from.fetch(offset, want).await {
            Ok(b) => b,
            Err(e) => return Downloaded::Interrupted(e),
        };
        if bytes.is_empty() {
            return Downloaded::Interrupted("the server sent no bytes".to_owned());
        }
        if bytes.len() > want {
            staging.clear();
            return Downloaded::Corrupt;
        }
        if let Err(e) = staging.append(&bytes) {
            return Downloaded::Interrupted(e.to_string());
        }
    }
    match staging.digests() {
        Ok(d) if manifest.check_package(&d).is_ok() => Downloaded::Verified,
        Ok(_) => {
            staging.clear();
            Downloaded::Corrupt
        }
        Err(e) => Downloaded::Interrupted(e.to_string()),
    }
}

/// The platform's install step.
pub trait Installer {
    /// Supplies the verified rollback release, rollout, policy deadline and
    /// download duration to the detached installer.
    fn set_offer_context(
        &mut self,
        _offer: &UpdateOffer,
        _rollback_manifest: &UpdateManifest,
        _recovery: Option<palisade_proto::pki::unlock::recovery::RecoveryScope>,
        _commit_timeout: Duration,
        _download_ms: u64,
    ) {
    }

    /// Installs the staged, verified package for `manifest`, keeping the
    /// previous package for rollback.
    ///
    /// # Errors
    ///
    /// A message; nothing was changed.
    fn install(&mut self, manifest: &UpdateManifest) -> Result<(), String>;
    /// Checks the maintenance window at handoff. Backends that stage a helper
    /// before launching it must check again immediately before spawning it.
    /// Returns `Ok(false)` when the window has closed.
    ///
    /// # Errors
    ///
    /// Returns the installer error if handoff fails.
    fn install_if(
        &mut self,
        manifest: &UpdateManifest,
        window_open: &dyn Fn() -> bool,
    ) -> Result<bool, String> {
        if !window_open() {
            return Ok(false);
        }
        self.install(manifest).map(|()| true)
    }
    /// Restores the previous version.
    ///
    /// # Errors
    ///
    /// A message.
    fn roll_back(&mut self) -> Result<(), String>;
}

/// The installer used when no updater helper binary is available: refuses
/// every install.
#[derive(Debug, Default, Clone, Copy)]
pub struct Unsupported;

impl Installer for Unsupported {
    fn install(&mut self, _: &UpdateManifest) -> Result<(), String> {
        Err("this agent has no updater helper configured".to_owned())
    }

    fn roll_back(&mut self) -> Result<(), String> {
        Err("this agent has no updater helper configured".to_owned())
    }
}

/// Installs the staged package after hashing it once more, so a file
/// swapped since the download is never installed (T-update-04).
///
/// # Errors
///
/// The state to report and why.
pub fn install(
    manifest: &UpdateManifest,
    staging: &mut impl Staging,
    installer: &mut impl Installer,
) -> Result<(), (UpdateState, String)> {
    match staging.digests() {
        Ok(d) if manifest.check_package(&d).is_ok() => {}
        _ => {
            staging.clear();
            return Err((
                UpdateState::Failed,
                "the staged package changed after verification".to_owned(),
            ));
        }
    }
    installer
        .install(manifest)
        .map_err(|e| (UpdateState::Failed, e))
}

/// Re-hashes the staged MSI on disk, checks its Authenticode signature and
/// pinned publisher via `verifier` (T-update-01/04/09), and then hands it to
/// `installer`.
///
/// # Errors
///
/// Returns `(UpdateState::Failed, reason)` and deletes the staged package on
/// any digest or signature mismatch.
pub fn install_verified(
    manifest: &UpdateManifest,
    staging: &mut FileStaging,
    verifier: &dyn PackageVerifier,
    pin: &PublisherPin,
    installer: &mut dyn Installer,
) -> Result<VerifiedPackage, (UpdateState, String)> {
    let verified = verify_staged(manifest, staging, verifier, pin)?;
    installer
        .install(manifest)
        .map_err(|e| (UpdateState::Failed, e))?;
    Ok(verified)
}

fn verify_staged(
    manifest: &UpdateManifest,
    staging: &mut FileStaging,
    verifier: &dyn PackageVerifier,
    pin: &PublisherPin,
) -> Result<VerifiedPackage, (UpdateState, String)> {
    match staging.digests() {
        Ok(d) if manifest.check_package(&d).is_ok() => {}
        _ => {
            staging.clear();
            return Err((
                UpdateState::Failed,
                "the staged package changed after verification".to_owned(),
            ));
        }
    }
    verifier.verify_package(staging.path(), pin).map_err(|e| {
        staging.clear();
        (UpdateState::Failed, e.to_string())
    })
}

/// What the new version proved after install.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Health {
    /// The service reached `Running`.
    pub running: bool,
    /// It completed a check-in.
    pub checked_in: bool,
    /// Its self-tests passed (event session, policy loaded, spool readable).
    pub self_tests: bool,
}

impl Health {
    fn ok(&self) -> bool {
        self.running && self.checked_in && self.self_tests
    }
}

/// The health-verified commit, decided by the watchdog after an install:
/// `elapsed` since the new version started and what it has proved.
/// Returns the state once decided, `None` while still waiting.
pub fn commit(
    policy: &UpdatePolicy,
    elapsed: Duration,
    health: Health,
    installer: &mut impl Installer,
) -> Option<(UpdateState, Option<String>)> {
    if health.ok() {
        return Some((UpdateState::Succeeded, None));
    }
    if elapsed < policy.commit_timeout {
        return None;
    }
    let missing = [
        (!health.running).then_some("not running"),
        (!health.checked_in).then_some("no check-in"),
        (!health.self_tests).then_some("self-tests failed"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(", ");
    Some(match installer.roll_back() {
        Ok(()) => (UpdateState::RolledBack, Some(missing)),
        Err(e) => (
            UpdateState::Failed,
            Some(format!("{missing}; rollback failed: {e}")),
        ),
    })
}
