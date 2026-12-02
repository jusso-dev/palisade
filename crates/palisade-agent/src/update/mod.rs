//! Agent self-update (#66): the decisions, portable and tested, with the
//! platform steps behind traits.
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
//!    never a downgrade unless a verified #222 downgrade token authorises
//!    it, and the manifest's upgrade path.
//! 4. **Policy and pre-flight** ([`UpdatePolicy`], [`preflight`]): the mode
//!    (`off` never installs, `manual` only on an admin's update command),
//!    the maintenance window, free disk of three times the package, battery
//!    above the floor unless on mains, no pending reboot, not inside
//!    do-not-disturb.
//! 5. **Download** ([`Downloader`]): resumable from what the staging file
//!    already holds, never past the manifest's size, then checked in full
//!    (length, SHA-256 and SHA-512); a mismatch deletes the staged file.
//! 6. **Install** ([`Installer`]): the platform hands the verified package
//!    to the updater helper, which runs the MSI under the watchdog. The
//!    staged package is re-hashed just before (T-update-04).
//! 7. **Commit** ([`commit`]): the new agent must report healthy (running,
//!    checked in, self-tests passed) within the commit window, or the
//!    installer rolls back to the cached previous package.
//!
//! The Windows installer (the helper, `msiexec`, the tamper unlock) is not
//! here yet: [`Unsupported`] refuses every install, so the agent decides,
//! downloads and verifies but never installs until the helper exists.

#![forbid(unsafe_code)]

pub mod tuf;

use std::time::Duration;

use palisade_proto::events::{HostId, Timestamp};
use palisade_proto::pki::{SkewTolerance, UpdateRootPointer};
use palisade_proto::update::{
    Accepted, AgentVersion, Arch, Decision, PackageDigests, SignedManifest, UpdateError,
    UpdateManifest, UpdateOffer, UpdateRoot, UpdateState, decide, in_rollout,
};

pub use tuf::{
    NullSignalSink, PlannedTufUpdate, RecordingSignalSink, TufBlocked, TufDownloadOutcome,
    TufPlanInput, TufStaging, UpdateSignal, UpdateSignalSink, download_and_verify_tuf, install_tuf,
    plan_tuf,
};

#[cfg(test)]
mod tests;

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
    /// Allowed windows. Empty means any time.
    pub windows: Vec<Window>,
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
            windows: Vec::new(),
            min_battery_pct: 30,
            commit_timeout: Duration::from_secs(600),
        }
    }
}

/// What the device looks like right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceState {
    /// Local day, 0 = Monday.
    pub day: u8,
    /// Local hour.
    pub hour: u8,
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
}

impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => f.write_str("updates are off"),
            Self::NotRequested => f.write_str("manual updates need an administrator's request"),
            Self::NotInRollout => f.write_str("not in this rollout yet"),
            Self::OutsideWindow => f.write_str("outside the maintenance window"),
            Self::Disk => f.write_str("not enough free disk"),
            Self::Battery => f.write_str("battery too low"),
            Self::RebootPending => f.write_str("an earlier update waits for a reboot"),
            Self::DoNotDisturb => f.write_str("do-not-disturb is on"),
            Self::Refused(e) => e.fmt(f),
        }
    }
}

/// The pre-flight checks for a package of `size` bytes.
///
/// # Errors
///
/// The first [`Blocked`] reason.
pub fn preflight(policy: &UpdatePolicy, device: &DeviceState, size: u64) -> Result<(), Blocked> {
    if !policy.windows.is_empty()
        && !policy
            .windows
            .iter()
            .any(|w| w.contains(device.day, device.hour))
    {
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
    let root = UpdateRoot::open(input.root, input.pointer).map_err(Blocked::Refused)?;
    let manifest = input
        .manifest
        .verify(&root, input.now, SkewTolerance::DEFAULT, input.previous)
        .map_err(Blocked::Refused)?;
    match decide(
        &manifest,
        input.offer.version,
        input.running,
        input.arch,
        input.downgrade_authorised,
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
    /// Installs the staged, verified package for `manifest`, keeping the
    /// previous package for rollback.
    ///
    /// # Errors
    ///
    /// A message; nothing was changed.
    fn install(&mut self, manifest: &UpdateManifest) -> Result<(), String>;
    /// Restores the previous version.
    ///
    /// # Errors
    ///
    /// A message.
    fn roll_back(&mut self) -> Result<(), String>;
}

/// The installer until the updater helper exists (#66, #57, #222): refuses
/// every install.
#[derive(Debug, Default, Clone, Copy)]
pub struct Unsupported;

impl Installer for Unsupported {
    fn install(&mut self, _: &UpdateManifest) -> Result<(), String> {
        Err("this agent has no updater helper yet".to_owned())
    }

    fn roll_back(&mut self) -> Result<(), String> {
        Err("this agent has no updater helper yet".to_owned())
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
