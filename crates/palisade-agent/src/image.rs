//! Golden images and clones (#68): device identity on VDI, non-persistent
//! and cloned machines.
//!
//! **Sealing.** Before an image is generalised and captured, an
//! administrator stops the agent and runs `palisade-agent --seal-image`.
//! [`seal`] removes everything that identifies *this* device, so that no
//! two clones share it, and writes a seal marker:
//!
//! - removed: the files in [`PER_DEVICE_FILES`] (the stored enrolment
//!   token, device key, certificate and ID) and the folders in
//!   [`PER_DEVICE_DIRS`] (the event spool);
//! - kept: the signed policy candidate that a registered clone checks against
//!   its enrolment response, the inventory and its caches, install settings and logs;
//! - written: [`SEAL_FILE`], recording the machine GUID the OS had when
//!   the image was sealed.
//!
//! **Clone detection** ([`identity_state`]). At every start the agent
//! compares the machine GUID (`HKLM\…\Cryptography\MachineGuid`, which
//! the OS generates again when a generalised image first boots) with the
//! one in the seal marker, or with the one recorded when the device
//! identity was created ([`IDENTITY_FILE`]):
//!
//! - a seal marker on a machine whose GUID **differs** is a clone's first
//!   boot: it must get a new identity ([`IdentityState::FirstBootClone`]);
//! - a seal marker on the **same** machine is the image itself, still
//!   sealed: it must not enrol, or the template would get an identity
//!   every clone then inherits ([`IdentityState::SealedTemplate`]);
//! - a device identity whose recorded GUID differs from the machine's was
//!   copied from another machine, for example by cloning an image that was
//!   never sealed: it must not be used ([`IdentityState::CopiedIdentity`]).
//!
//! Each fails closed (ADR 0018): an identity that may belong to another
//! machine is never used, and an unreadable GUID never counts as a match.
//! Several signals (SMBIOS UUID, machine SID) and server-side duplicate
//! detection come with enrolment (#223) and the server (#10); the machine
//! GUID alone is what the agent can check today without new FFI.

#![forbid(unsafe_code)]

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_proto::comms::ImageOrigin;
use palisade_proto::events::HostId;

use crate::profile::os_ids as os_keys;

pub mod vdi;

pub use vdi::{
    CloneAssessment, CloneSignal, CloneSignalProvider, DEFAULT_LOGOFF_FLUSH_TIMEOUT,
    MAX_LOGOFF_FLUSH_TIMEOUT, MIN_CLONE_SIGNALS, MachineSignals, PlatformCloneSignalProvider,
    RegistryCloneSignalProvider, RegistryVdiHintProvider, StaticCloneSignalProvider,
    VDI_PERSISTENT_ID_ENV, VdiHint, VdiHintProvider, VdiProfile, assess_clone, detect_vdi_profile,
    finish_reidentify_signals, record_identity_signals, write_sealed_signals,
};

/// The seal marker, in the data folder.
pub const SEAL_FILE: &str = "image.sealed";
/// During cleanup neither a template nor a copied image may enrol.
const SEAL_IN_PROGRESS: &str = "image.sealing";
/// A registered clone enrolled before its inventory worker took over.
const INVENTORY_PENDING: &str = "image.inventory-pending";
/// An unregistered clone enrolled before its inventory worker checked `clone_mode` (#68).
const CLONE_RESET_PENDING: &str = "image.clone-reset-pending";
/// Retained along with the template baseline on its clones.
pub(crate) const TEMPLATE_FILE: &str = "image.template";
/// The machine GUID the device identity was created on, in the data
/// folder. Enrolment (#223) writes it with the identity
/// ([`record_identity_machine`]).
pub const IDENTITY_FILE: &str = "identity.machine";
/// Per-device files [`seal`] removes, relative to the data folder.
pub const PER_DEVICE_FILES: &[&str] = &[
    crate::bootstrap::PROTECTED_FILE,
    crate::bootstrap::HANDOFF_FILE,
    IDENTITY_FILE,
    INVENTORY_PENDING,
    crate::comms::identity::IDENTITY_FILE,
    "identity.bin.tmp",
    // The staging name before `write_atomic` kept the whole file name.
    "identity.tmp",
    "device.id",
    "device.key",
    "device.crt",
];
/// Per-device folders [`seal`] empties and removes, relative to the data
/// folder: the event queue, whose events belong to the template.
pub const PER_DEVICE_DIRS: &[&str] = &["queue", crate::pipeline::subsystem::SPOOL_DIR];
/// Folders the seal keeps: the policy cache, and the logs.
pub const KEPT_DIRS: &[&str] = &["policy", "logs"];

/// The longest seal or identity marker read.
const MAX_MARKER_BYTES: u64 = 256;

/// What the agent may do with its device identity at this start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityState {
    /// No seal, and any identity was created on this machine: carry on.
    Normal,
    /// The image itself, still sealed: do not enrol.
    SealedTemplate,
    /// A clone's first boot: create a new identity and enrol, then clear
    /// the seal ([`finish_reidentify`]).
    FirstBootClone,
    /// A device identity from another machine: do not use it; clear it
    /// and enrol again.
    CopiedIdentity,
    /// The machine GUID cannot be read, so whether this is the machine
    /// the identity belongs to is unknown: do not use the identity.
    Unknown(String),
}

impl IdentityState {
    /// Whether the existing device identity may be used.
    #[must_use]
    pub fn identity_usable(&self) -> bool {
        *self == Self::Normal
    }

    /// Whether the agent may enrol now.
    #[must_use]
    pub fn may_enrol(&self) -> bool {
        matches!(
            self,
            Self::Normal | Self::FirstBootClone | Self::CopiedIdentity
        )
    }
}

impl fmt::Display for IdentityState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Normal => f.write_str("normal"),
            Self::SealedTemplate => f.write_str("sealed image template: not enrolling"),
            Self::FirstBootClone => f.write_str("first boot of a clone: new identity needed"),
            Self::CopiedIdentity => {
                f.write_str("the device identity was created on another machine: not using it")
            }
            Self::Unknown(why) => write!(f, "cannot check the machine identity: {why}"),
        }
    }
}

/// The machine GUID, from the registry.
///
/// # Errors
///
/// A message if it is missing, empty or not a string, or the read failed.
pub fn machine_guid(registry: &dyn Registry) -> Result<String, String> {
    match registry.value(Hive::LocalMachine, os_keys::CRYPTOGRAPHY, "MachineGuid") {
        Ok(Some(RegistryValue::String(s))) if !s.trim().is_empty() => {
            Ok(s.trim().to_ascii_lowercase())
        }
        Ok(Some(RegistryValue::String(_)) | None) => Err("MachineGuid is missing".to_owned()),
        Ok(Some(_)) => Err("MachineGuid is not a string".to_owned()),
        Err(e) => Err(format!("cannot read MachineGuid: {e}")),
    }
}

/// Decides the identity state from the data folder and the registry (see
/// the module docs).
///
/// # Errors
///
/// The I/O error if a marker exists but cannot be read.
pub fn identity_state(registry: &dyn Registry, data_dir: &Path) -> io::Result<IdentityState> {
    state_for_guid(&machine_guid(registry), data_dir)
}

fn state_for_guid(guid: &Result<String, String>, data_dir: &Path) -> io::Result<IdentityState> {
    if data_dir.join(SEAL_IN_PROGRESS).try_exists()? {
        return Ok(IdentityState::Unknown(
            "image seal incomplete; rerun --seal-image on the template".to_owned(),
        ));
    }
    let sealed = read_marker(&data_dir.join(SEAL_FILE))?;
    let identity = read_marker(&data_dir.join(IDENTITY_FILE))?;
    if sealed.is_none() && identity.is_none() {
        return Ok(IdentityState::Normal);
    }
    let guid = match guid {
        Ok(guid) => guid,
        Err(why) => return Ok(IdentityState::Unknown(why.clone())),
    };
    if let Some(sealed_on) = sealed {
        return Ok(if sealed_on == *guid {
            IdentityState::SealedTemplate
        } else {
            IdentityState::FirstBootClone
        });
    }
    Ok(match identity {
        Some(created_on) if created_on != *guid => IdentityState::CopiedIdentity,
        _ => IdentityState::Normal,
    })
}

/// The install root holds markers from earlier releases. An explicit agent
/// data directory owns its own identity and markers.
fn marker_dir<'a>(install_root: &'a Path, data: &'a Path) -> &'a Path {
    if data == install_root.join("data") {
        install_root
    } else {
        data
    }
}

/// Machine ownership of a Windows device identity.
pub(crate) struct DeviceBinding {
    dir: PathBuf,
    guid: Result<String, String>,
}

impl DeviceBinding {
    pub(crate) fn new(dir: &Path, registry: &dyn Registry) -> Self {
        Self {
            dir: dir.to_owned(),
            guid: machine_guid(registry),
        }
    }

    #[cfg(windows)]
    pub(crate) fn installed(data: &Path) -> Self {
        let install = crate::config::default_path().ok().flatten();
        let dir = install
            .as_deref()
            .and_then(Path::parent)
            .map_or(data, |root| marker_dir(root, data));
        Self::new(dir, &crate::platform::windows::WindowsRegistry)
    }

    pub(crate) fn may_load(&self) -> io::Result<bool> {
        Ok(self.guid.is_ok() && state_for_guid(&self.guid, &self.dir)?.identity_usable())
    }

    #[cfg(any(windows, test))]
    pub(crate) fn pending_template_inventory(&self) -> Option<PathBuf> {
        let marker = self.dir.join(INVENTORY_PENDING);
        let pending = match state_for_guid(&self.guid, &self.dir).ok()? {
            IdentityState::FirstBootClone => true,
            IdentityState::Normal => marker.is_file(),
            _ => false,
        };
        (pending && matches!(self.origin(), Ok(Some(ImageOrigin::Template(_))))).then_some(marker)
    }

    /// Pending clone inventory reset handoff marker for `clone_mode = "full_rescan"`
    /// (#68), covering both registered templates (`image.inventory-pending`) and
    /// unregistered golden images (`image.clone-reset-pending`).
    #[cfg(any(windows, test))]
    pub(crate) fn pending_clone_reset(&self) -> Option<PathBuf> {
        if let Some(marker) = self.pending_template_inventory() {
            return Some(marker);
        }
        let marker = self.dir.join(CLONE_RESET_PENDING);
        let pending = match state_for_guid(&self.guid, &self.dir).ok()? {
            IdentityState::FirstBootClone => true,
            IdentityState::Normal => marker.is_file(),
            _ => false,
        };
        (pending && matches!(self.origin(), Ok(Some(ImageOrigin::Unregistered)))).then_some(marker)
    }

    /// Removes the unregistered-clone reset handoff marker if present (used by
    /// modes that do not discard inherited inventory).
    #[cfg(any(windows, test))]
    pub(crate) fn clear_unregistered_clone_reset(&self) -> io::Result<()> {
        remove_if_exists(&self.dir.join(CLONE_RESET_PENDING))
    }

    pub(crate) fn origin(&self) -> io::Result<Option<ImageOrigin>> {
        let (Ok(guid), Some(marker)) = (&self.guid, read_marker(&self.dir.join(TEMPLATE_FILE))?)
        else {
            return Ok(None);
        };
        let (sealed_on, origin) = parse_template_marker(&marker)?;
        Ok((sealed_on != guid).then_some(origin))
    }

    /// Claim this machine before enrolment. Remove a foreign credential
    /// before writing the local marker. A crash after saving a new credential
    /// can then resume with the same key and device ID.
    pub(crate) fn prepare(&self, identity_path: &Path) -> io::Result<()> {
        let guid = self
            .guid
            .as_ref()
            .map_err(|why| io::Error::other(why.clone()))?;
        let state = state_for_guid(&self.guid, &self.dir)?;
        if !state.may_enrol() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                state.to_string(),
            ));
        }
        let marker = self.dir.join(IDENTITY_FILE);
        if state == IdentityState::FirstBootClone && !self.dir.join(TEMPLATE_FILE).try_exists()? {
            // Old sealed images had no server-assigned template marker.
            if let Some(sealed_on) = read_marker(&self.dir.join(SEAL_FILE))? {
                write_marker(
                    &self.dir.join(TEMPLATE_FILE),
                    &format!("{sealed_on}\n{}", ImageOrigin::Unregistered),
                )?;
            }
        }
        if read_marker(&marker)?.as_ref() != Some(guid) {
            if !state.identity_usable() {
                remove_if_exists(identity_path)?;
            }
            fs::create_dir_all(&self.dir)?;
            write_marker(&marker, guid)?;
        }
        Ok(())
    }

    pub(crate) fn finish(&self) -> io::Result<()> {
        let seal = self.dir.join(SEAL_FILE);
        match self.origin() {
            Ok(Some(ImageOrigin::Template(_))) => {
                // --enrol and the service can run in separate processes. Finishing
                // the identity claim must not also finish the inventory handoff.
                match fs::rename(seal, self.dir.join(INVENTORY_PENDING)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    result => result,
                }
            }
            Ok(Some(ImageOrigin::Unregistered)) => {
                // Preserve a clone-reset handoff for unregistered golden images
                // (`GOLDENIMAGE=1`) so `clone_mode = "full_rescan"` still resets
                // inherited inventory even when `--enrol` ran before service start.
                match fs::rename(seal, self.dir.join(CLONE_RESET_PENDING)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    result => result,
                }
            }
            _ => remove_if_exists(&seal),
        }
    }
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// What [`seal`] did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SealReport {
    /// Per-device files and folders removed, relative to the data folder.
    pub removed: Vec<String>,
}

/// Seals the image in `data_dir` (see the module docs). The agent must be
/// stopped. Sealing again is harmless.
///
/// # Errors
///
/// The I/O error if the machine GUID cannot be read (nothing is changed),
/// or a per-device item cannot be removed. The seal marker is written
/// last, so a failed seal never looks sealed.
pub fn seal(registry: &dyn Registry, data_dir: &Path) -> io::Result<SealReport> {
    seal_with_data_dir(registry, data_dir, &data_dir.join("data"))
}

fn seal_with_data_dir(
    registry: &dyn Registry,
    install: &Path,
    data: &Path,
) -> io::Result<SealReport> {
    seal_with_template(registry, install, data, None)
}

pub(crate) fn seal_with_template(
    registry: &dyn Registry,
    install: &Path,
    data: &Path,
    template: Option<HostId>,
) -> io::Result<SealReport> {
    let guid = machine_guid(registry).map_err(io::Error::other)?;
    let mut report = SealReport::default();
    let mut spool_dirs = Vec::new();
    for dir in [install, data] {
        for name in PER_DEVICE_DIRS {
            let path = dir.join(name);
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() && !m.is_symlink() => spool_dirs.push(path),
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "unexpected spool directory: {}",
                        path.display()
                    )));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    let markers = marker_dir(install, data);
    fs::create_dir_all(markers)?;
    let origin = markers.join(TEMPLATE_FILE);
    let existing = read_marker(&origin)?;
    let previous = existing
        .as_deref()
        .and_then(|text| parse_template_marker(text).ok());
    if template.is_some() || previous.is_none_or(|(sealed_on, _)| sealed_on != guid) {
        let source = template.map_or(ImageOrigin::Unregistered, ImageOrigin::Template);
        write_marker(&origin, &format!("{guid}\n{source}"))?;
    }
    // Persist the enrolled template ID before barring credential access on a
    // retry. A crash at this point cannot turn the template into its own clone.
    let pending = markers.join(SEAL_IN_PROGRESS);
    write_marker(&pending, &guid)?;
    // Include the old root-level identity files and the installer's token.
    // The active identity can be in a separately configured data directory.
    for dir in [install, data] {
        for name in PER_DEVICE_FILES {
            let path = dir.join(name);
            match fs::remove_file(&path) {
                Ok(()) => report.removed.push(
                    path.strip_prefix(install)
                        .unwrap_or(&path)
                        .display()
                        .to_string(),
                ),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    for path in spool_dirs {
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let p = entry.path();
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
        }
        let relative = path.strip_prefix(install).unwrap_or(&path);
        report.removed.push(format!("{}/*", relative.display()));
    }
    fs::rename(pending, markers.join(SEAL_FILE))?;
    Ok(report)
}

/// After a clone has a new identity: records the machine it was created
/// on and removes the seal marker.
///
/// # Errors
///
/// The I/O error. If recording fails, the seal stays, and the next start
/// treats the machine as a first-boot clone again.
pub fn finish_reidentify(registry: &dyn Registry, data_dir: &Path) -> io::Result<()> {
    record_identity_machine(registry, data_dir)?;
    DeviceBinding::new(data_dir, registry).finish()
}

/// Records the machine GUID the device identity was created on. Enrolment
/// (#223) calls it when it stores a new identity.
///
/// # Errors
///
/// The I/O error, or the machine GUID cannot be read.
pub fn record_identity_machine(registry: &dyn Registry, data_dir: &Path) -> io::Result<()> {
    let guid = machine_guid(registry).map_err(io::Error::other)?;
    write_marker(&data_dir.join(IDENTITY_FILE), &guid)
}

fn read_marker(path: &Path) -> io::Result<Option<String>> {
    use io::Read as _;
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut text = String::new();
    file.take(MAX_MARKER_BYTES).read_to_string(&mut text)?;
    // An empty or damaged marker still marks the state; it just matches
    // no machine, which is the fail-closed reading.
    Ok(Some(text.trim().to_ascii_lowercase()))
}

fn parse_template_marker(text: &str) -> io::Result<(&str, ImageOrigin)> {
    text.split_once('\n')
        .and_then(|(machine, data)| Some((machine, ImageOrigin::parse(data)?)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid image template marker"))
}

fn write_marker(path: &Path, text: &str) -> io::Result<()> {
    use io::Write as _;
    let tmp = path.with_added_extension("tmp");
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// `palisade-agent --seal-image`: seals the image in the agent's data
/// folder. Run by an administrator, with the agent stopped, before the
/// image is generalised and captured.
#[cfg(windows)]
pub fn run_seal() -> std::process::ExitCode {
    let dir = match crate::config::default_path() {
        Ok(Some(path)) => path.parent().map(Path::to_path_buf),
        Ok(None) => None,
        Err(e) => {
            eprintln!("palisade-agent: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let Some(dir) = dir else {
        eprintln!("palisade-agent: cannot find the data folder");
        return std::process::ExitCode::FAILURE;
    };
    let data = match crate::comms::data_dir(|key| std::env::var(key).ok()) {
        Ok(data) => data,
        Err(e) => {
            eprintln!("palisade-agent: cannot locate the device identity: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let store =
        crate::comms::identity::IdentityStore::new(&data, crate::policy_cache::protect::platform());
    let template = match store.load() {
        Ok(identity) => identity.map(|identity| identity.device),
        Err(e) => {
            eprintln!("palisade-agent: cannot read the template device ID: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    // A clone would otherwise start under the template's policy, with no
    // identity to receive another.
    if let Err(e) = crate::native::windows::remove_and_forget(&data) {
        eprintln!("palisade-agent: cannot remove the OS-native policy: {e}");
        return std::process::ExitCode::FAILURE;
    }
    match seal_with_template(
        &crate::platform::windows::WindowsRegistry,
        &dir,
        &data,
        template,
    ) {
        Ok(report) => {
            for item in &report.removed {
                println!("removed {item}");
            }
            println!(
                "sealed {}: clones get a new device identity on first boot",
                dir.display()
            );
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("palisade-agent: cannot seal the image: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// At start-up: logs the platform profile and the identity state. Never
/// fatal; enrolment (#223) acts on [`identity_state`].
#[cfg(windows)]
pub fn on_start() {
    let registry = crate::platform::windows::WindowsRegistry;
    crate::profile::Profile::read(&registry).log();
    let Ok(Some(path)) = crate::config::default_path() else {
        return;
    };
    let Some(dir) = path.parent() else {
        return;
    };
    let Ok(data) = crate::comms::data_dir(|key| std::env::var(key).ok()) else {
        return;
    };
    match identity_state(&registry, marker_dir(dir, &data)) {
        Ok(IdentityState::Normal) => {}
        Ok(state) => tracing::warn!(%state, "device identity"),
        Err(e) => tracing::error!(error = %e, "cannot read the image seal or identity marker"),
    }
}

#[cfg(test)]
mod tests;
