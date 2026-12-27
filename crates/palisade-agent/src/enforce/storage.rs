//! Storage, USB and removable device control on the agent (#178).
//!
//! The policy logic lives in [`palisade_policy::storage`]. This module:
//!
//! - classifies a mounted volume into a [`StorageInterface`] from the
//!   facts the file-system filter's instance-setup callback reads (drive
//!   type, `STORAGE_BUS_TYPE`, hot-plug, file system);
//! - reads device facts through the [`StorageFacts`] trait, so the logic
//!   runs on any OS with [`FakeStorageFacts`];
//! - caches the per-volume verdict at mount ([`StorageControl`]) and
//!   answers per-file checks;
//! - builds the device-install restriction list for banned non-volume
//!   devices (phones, Bluetooth, imaging);
//! - throttles `storage.read_reported` reports; and
//! - builds canonical `device.attached`, `device.detached` and
//!   `storage.decision` events that carry vendor, product and serial.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_fileid::fsctx::volume::{BusType, DriveType, FsType, VolumeInfo};
use palisade_policy::model::Timestamp as PolicyTime;
use palisade_policy::storage::{
    AccessKind, DeviceIdentity, DeviceRules, DeviceState, LocalTime, ModelRule, StorageDecision,
    StorageInterface, StoragePolicy, StorageReason, StorageRequest, StorageSettings,
    StorageVerdict, VolumeVerdict, evaluate_storage, evaluate_volume,
};
use palisade_proto::events::{
    Device, DeviceClass, DeviceInterface, EncryptionState, Event, EventType, LabelKey, Labels,
    Name, Outcome, Text, Timestamp,
};

use crate::pipeline::core::new_event;

/// What the PnP layer says about a device that is not a plain volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PnpKind {
    /// A phone or media player exposed through MTP/WPD.
    PortableDevice,
    /// Bluetooth file transfer.
    Bluetooth,
    /// A camera or scanner.
    Imaging,
    /// A Thunderbolt-attached controller.
    Thunderbolt,
    /// A PCIe-attached controller.
    Pcie,
}

/// Classifies a volume into the interface storage policies target.
///
/// `pnp` refines the bus when the device tree says more than the storage
/// stack (Thunderbolt and PCIe enclosures report their inner bus).
/// Returns `None` when the facts are too thin to classify, which callers
/// treat as removable USB-class media, the strictest common case.
#[must_use]
pub fn classify_interface(volume: &VolumeInfo, pnp: Option<PnpKind>) -> Option<StorageInterface> {
    match pnp {
        Some(PnpKind::PortableDevice) => return Some(StorageInterface::MtpWpd),
        Some(PnpKind::Bluetooth) => return Some(StorageInterface::BluetoothFileTransfer),
        Some(PnpKind::Thunderbolt) => return Some(StorageInterface::Thunderbolt),
        Some(PnpKind::Pcie) => return Some(StorageInterface::Pcie),
        Some(PnpKind::Imaging) | None => {}
    }
    if volume.drive_type == Some(DriveType::Network)
        || matches!(volume.fs_type, Some(FsType::Network))
    {
        return Some(StorageInterface::Unc);
    }
    if volume.drive_type == Some(DriveType::CdRom)
        || matches!(volume.fs_type, Some(FsType::Cdfs | FsType::Udf))
    {
        return Some(StorageInterface::CdromDvd);
    }
    match volume.bus_type? {
        BusType::Usb => Some(StorageInterface::Usb),
        BusType::Sd | BusType::Mmc => Some(StorageInterface::Sd),
        BusType::Ieee1394 => Some(StorageInterface::Firewire),
        BusType::Atapi if volume.drive_type == Some(DriveType::CdRom) => {
            Some(StorageInterface::CdromDvd)
        }
        bus if bus.is_virtual() => Some(StorageInterface::VirtualDisk),
        bus => {
            let hot =
                volume.is_hotplug == Some(true) || volume.drive_type == Some(DriveType::Removable);
            if !hot {
                return (volume.drive_type == Some(DriveType::Fixed))
                    .then_some(StorageInterface::LocalFixed);
            }
            Some(match bus {
                BusType::Nvme | BusType::NvmeOf => StorageInterface::Nvme,
                _ => StorageInterface::IdeSataScsi,
            })
        }
    }
}

/// Facts about a mounted volume's device, read from the OS.
///
/// On Windows the implementation reads the storage device descriptor
/// (`IOCTL_STORAGE_QUERY_PROPERTY`) and the volume encryption status from
/// the OS encryption provider. Tests use [`FakeStorageFacts`].
pub trait StorageFacts {
    /// The device identity behind a volume (`\\?\Volume{...}` or drive letter).
    fn device(&self, volume: &str) -> Option<DeviceIdentity>;
    /// Whether the volume is fully encrypted; `None` when unknown.
    fn encrypted(&self, volume: &str) -> Option<bool>;
    /// The volume's classification facts.
    fn volume_info(&self, volume: &str) -> Option<VolumeInfo>;
    /// A PnP refinement of the bus, if any.
    fn pnp_kind(&self, _volume: &str) -> Option<PnpKind> {
        None
    }
}

/// In-memory [`StorageFacts`] for tests and non-Windows builds.
#[derive(Clone, Debug, Default)]
pub struct FakeStorageFacts {
    volumes: BTreeMap<String, FakeVolume>,
}

#[derive(Clone, Debug)]
struct FakeVolume {
    info: VolumeInfo,
    device: DeviceIdentity,
    encrypted: Option<bool>,
    pnp: Option<PnpKind>,
}

impl FakeStorageFacts {
    /// Adds or replaces a volume.
    #[must_use]
    pub fn with_volume(
        mut self,
        volume: &str,
        info: VolumeInfo,
        device: DeviceIdentity,
        encrypted: Option<bool>,
    ) -> Self {
        self.volumes.insert(
            volume.to_owned(),
            FakeVolume {
                info,
                device,
                encrypted,
                pnp: None,
            },
        );
        self
    }

    /// Sets a volume's PnP refinement.
    #[must_use]
    pub fn with_pnp(mut self, volume: &str, pnp: PnpKind) -> Self {
        if let Some(v) = self.volumes.get_mut(volume) {
            v.pnp = Some(pnp);
        }
        self
    }
}

impl StorageFacts for FakeStorageFacts {
    fn device(&self, volume: &str) -> Option<DeviceIdentity> {
        self.volumes.get(volume).map(|v| v.device.clone())
    }
    fn encrypted(&self, volume: &str) -> Option<bool> {
        self.volumes.get(volume).and_then(|v| v.encrypted)
    }
    fn volume_info(&self, volume: &str) -> Option<VolumeInfo> {
        self.volumes.get(volume).map(|v| v.info.clone())
    }
    fn pnp_kind(&self, volume: &str) -> Option<PnpKind> {
        self.volumes.get(volume).and_then(|v| v.pnp)
    }
}

/// Who is acting and where, for one check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actor {
    /// The process image path.
    pub program_path: Option<String>,
    /// The process image SHA-256 as hex.
    pub program_sha256: Option<String>,
    /// The user's SID.
    pub user: Option<String>,
}

/// What the agent knows about one mounted volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountedVolume {
    /// The classified interface.
    pub interface: StorageInterface,
    /// The device.
    pub device: DeviceIdentity,
    /// Whether the volume is encrypted.
    pub encrypted: Option<bool>,
    /// The verdict cached at mount.
    pub verdict: VolumeVerdict,
}

/// Storage control state on one computer: the policy, the device rules
/// and a verdict per mounted volume.
#[derive(Clone, Debug)]
pub struct StorageControl {
    computer: String,
    policies: Vec<StoragePolicy>,
    settings: StorageSettings,
    rules: DeviceRules,
    mounted: BTreeMap<String, MountedVolume>,
}

impl StorageControl {
    /// A controller for `computer`.
    #[must_use]
    pub fn new(
        computer: &str,
        policies: Vec<StoragePolicy>,
        settings: StorageSettings,
        rules: DeviceRules,
    ) -> Self {
        Self {
            computer: computer.to_owned(),
            policies,
            settings,
            rules,
            mounted: BTreeMap::new(),
        }
    }

    /// Replaces the policy, settings and rules, and re-evaluates every
    /// mounted volume at `now`.
    pub fn update(
        &mut self,
        policies: Vec<StoragePolicy>,
        settings: StorageSettings,
        rules: DeviceRules,
        now: PolicyTime,
    ) {
        self.policies = policies;
        self.settings = settings;
        self.rules = rules;
        let keys: Vec<String> = self.mounted.keys().cloned().collect();
        for key in keys {
            if let Some(v) = self.mounted.get(&key) {
                let verdict = self.volume_verdict(v.interface, &v.device, v.encrypted, now);
                if let Some(v) = self.mounted.get_mut(&key) {
                    v.verdict = verdict;
                }
            }
        }
    }

    fn base_request(
        &self,
        interface: StorageInterface,
        device: &DeviceIdentity,
        encrypted: Option<bool>,
        now: PolicyTime,
    ) -> StorageRequest {
        StorageRequest {
            interface,
            device: device.clone(),
            virtual_override: None,
            encrypted,
            access: AccessKind::Read,
            path: None,
            program: palisade_policy::storage::ProgramIdentity::default(),
            user: None,
            computer: Some(self.computer.clone()),
            now,
            local_time: None,
        }
    }

    fn volume_verdict(
        &self,
        interface: StorageInterface,
        device: &DeviceIdentity,
        encrypted: Option<bool>,
        now: PolicyTime,
    ) -> VolumeVerdict {
        let base = self.base_request(interface, device, encrypted, now);
        evaluate_volume(&self.policies, &self.settings, &self.rules, &base)
    }

    /// Classifies and evaluates a volume as it mounts, and caches the verdict.
    ///
    /// Unknown facts fail closed: an unclassifiable volume is treated as USB.
    pub fn on_mount(
        &mut self,
        facts: &dyn StorageFacts,
        volume: &str,
        now: PolicyTime,
    ) -> &MountedVolume {
        let info = facts.volume_info(volume).unwrap_or_default();
        let interface =
            classify_interface(&info, facts.pnp_kind(volume)).unwrap_or(StorageInterface::Usb);
        let device = facts.device(volume).unwrap_or_default();
        let encrypted = facts.encrypted(volume);
        let verdict = self.volume_verdict(interface, &device, encrypted, now);
        self.mounted.insert(
            volume.to_owned(),
            MountedVolume {
                interface,
                device,
                encrypted,
                verdict,
            },
        );
        &self.mounted[volume]
    }

    /// Forgets a volume. Returns what was mounted, if anything.
    pub fn on_dismount(&mut self, volume: &str) -> Option<MountedVolume> {
        self.mounted.remove(volume)
    }

    /// The cached state of a mounted volume.
    #[must_use]
    pub fn mounted(&self, volume: &str) -> Option<&MountedVolume> {
        self.mounted.get(volume)
    }

    /// Checks one file access on a mounted volume.
    ///
    /// Uses the cached volume verdict only when no path-, program-, user-,
    /// expiry-, or schedule-scoped policy applies; otherwise evaluates the
    /// full request. An unknown volume is refused for writes and execution,
    /// and allowed for reads.
    #[must_use]
    pub fn check(
        &self,
        volume: &str,
        path: &str,
        access: AccessKind,
        actor: &Actor,
        now: PolicyTime,
    ) -> StorageDecision {
        self.check_with_local_time(volume, path, access, actor, now, None)
    }

    /// Checks one file access on a mounted volume with an optional local time
    /// for schedule evaluation.
    #[must_use]
    pub fn check_with_local_time(
        &self,
        volume: &str,
        path: &str,
        access: AccessKind,
        actor: &Actor,
        now: PolicyTime,
        local_time: Option<LocalTime>,
    ) -> StorageDecision {
        let Some(v) = self.mounted.get(volume) else {
            let verdict = if access == AccessKind::Read {
                StorageVerdict::Allow
            } else {
                StorageVerdict::Deny
            };
            return StorageDecision {
                verdict,
                reason: StorageReason::DeviceUnapproved,
                device_state: DeviceState::Unapproved,
                can_request: false,
                hide_listing: false,
                log: true,
                report_read: false,
            };
        };
        if !v.verdict.needs_per_file {
            let cached = match access {
                AccessKind::Read => &v.verdict.read,
                AccessKind::Write => &v.verdict.write,
                AccessKind::Execute => &v.verdict.execute,
            };
            return cached.clone();
        }
        let mut req = self.base_request(v.interface, &v.device, v.encrypted, now);
        req.access = access;
        req.path = Some(path.to_owned());
        req.program = palisade_policy::storage::ProgramIdentity {
            path: actor.program_path.clone(),
            sha256: actor.program_sha256.clone(),
        };
        req.user = actor.user.clone();
        req.local_time = local_time;
        evaluate_storage(&self.policies, &self.settings, &self.rules, &req)
    }
}

/// Device-install restriction entries for banned devices that never
/// mount as a volume (phones, Bluetooth, cameras), which the OS refuses
/// to install (#178).
///
/// Banned model rules become hardware IDs; banned serial rules with a
/// vendor and product become instance IDs. A banned model with serial
/// exceptions cannot be expressed this way, so it is left to volume-level
/// enforcement and reported in `skipped`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceInstallDenyList {
    /// Hardware IDs (`USB\VID_xxxx&PID_yyyy`).
    pub hardware_ids: BTreeSet<String>,
    /// Instance IDs (`USB\VID_xxxx&PID_yyyy\SERIAL`).
    pub instance_ids: BTreeSet<String>,
    /// Model rules left to volume-level enforcement.
    pub skipped: Vec<ModelRule>,
}

/// Builds the [`DeviceInstallDenyList`] for `rules`.
#[must_use]
pub fn device_install_deny_list(rules: &DeviceRules) -> DeviceInstallDenyList {
    let mut out = DeviceInstallDenyList::default();
    for m in rules
        .models
        .iter()
        .filter(|m| m.state == DeviceState::Banned)
    {
        let carved_out = !m.except_serials.is_empty()
            || rules.serials.iter().any(|s| {
                s.state != DeviceState::Banned
                    && s.vendor_id.is_none_or(|v| v == m.vendor_id)
                    && s.product_id.is_none_or(|p| p == m.product_id)
            });
        if carved_out {
            out.skipped.push(m.clone());
        } else {
            out.hardware_ids.insert(format!(
                "USB\\VID_{:04X}&PID_{:04X}",
                m.vendor_id, m.product_id
            ));
        }
    }
    for s in rules
        .serials
        .iter()
        .filter(|s| s.state == DeviceState::Banned)
    {
        let serial = s.serial.trim();
        let safe = !serial.is_empty()
            && serial
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if let (Some(v), Some(p), true) = (s.vendor_id, s.product_id, safe) {
            out.instance_ids
                .insert(format!("USB\\VID_{v:04X}&PID_{p:04X}\\{serial}"));
        }
    }
    out
}

/// Throttles `storage.read_reported` reports per device and program.
#[derive(Clone, Debug)]
pub struct ReadReportThrottle {
    per_window: u32,
    window_secs: i64,
    max_keys: usize,
    counts: BTreeMap<(String, String), (i64, u32)>,
}

impl ReadReportThrottle {
    /// At most `per_window` reports per device and program every `window_secs`,
    /// tracking at most `max_keys` pairs.
    #[must_use]
    pub fn new(per_window: u32, window_secs: i64, max_keys: usize) -> Self {
        Self {
            per_window,
            window_secs: window_secs.max(1),
            max_keys: max_keys.max(1),
            counts: BTreeMap::new(),
        }
    }

    /// Whether one more read may be reported at `now_secs`.
    pub fn admit(&mut self, device: &str, program: &str, now_secs: i64) -> bool {
        let key = (device.to_owned(), program.to_owned());
        let window = now_secs.div_euclid(self.window_secs);
        if !self.counts.contains_key(&key) && self.counts.len() >= self.max_keys {
            self.counts.retain(|_, (w, _)| *w == window);
            if self.counts.len() >= self.max_keys {
                return false;
            }
        }
        let slot = self.counts.entry(key).or_insert((window, 0));
        if slot.0 != window {
            *slot = (window, 0);
        }
        if slot.1 >= self.per_window {
            return false;
        }
        slot.1 += 1;
        true
    }
}

fn event_interface(i: StorageInterface) -> DeviceInterface {
    match i {
        StorageInterface::Usb => DeviceInterface::Usb,
        StorageInterface::Sd => DeviceInterface::SdCard,
        StorageInterface::Firewire => DeviceInterface::Firewire,
        StorageInterface::Thunderbolt => DeviceInterface::Thunderbolt,
        StorageInterface::Nvme => DeviceInterface::Nvme,
        StorageInterface::IdeSataScsi => DeviceInterface::Sata,
        StorageInterface::BluetoothFileTransfer => DeviceInterface::Bluetooth,
        _ => DeviceInterface::Other,
    }
}

fn event_class(i: StorageInterface) -> DeviceClass {
    match i {
        StorageInterface::CdromDvd => DeviceClass::Optical,
        StorageInterface::MtpWpd => DeviceClass::Portable,
        _ => DeviceClass::Storage,
    }
}

fn name(s: Option<&str>) -> Option<Name> {
    let s = s?;
    let clean: String = s.chars().filter(|c| !c.is_control()).take(256).collect();
    Text::new(clean).ok()
}

/// The canonical `device` field set for a storage device.
#[must_use]
pub fn device_fields(
    interface: StorageInterface,
    device: &DeviceIdentity,
    encrypted: Option<bool>,
) -> Device {
    Device {
        interface: Some(event_interface(interface)),
        class: Some(event_class(interface)),
        vendor_id: device.vendor_id,
        product_id: device.product_id,
        serial: name(device.serial.as_deref()),
        friendly_name: name(device.friendly_name.as_deref()),
        instance_id: name(device.instance_id.as_deref()),
        encryption: encrypted.map(|e| {
            if e {
                EncryptionState::Encrypted
            } else {
                EncryptionState::Unencrypted
            }
        }),
    }
}

fn label(labels: &mut BTreeMap<LabelKey, Name>, key: &str, value: &str) {
    if let (Ok(k), Some(v)) = (key.parse::<LabelKey>(), name(Some(value))) {
        labels.insert(k, v);
    }
}

/// A `device.attached` or `device.detached` event.
#[must_use]
pub fn attach_event(
    attached: bool,
    mounted: &MountedVolume,
    volume: &str,
    ts: Timestamp,
) -> Option<Event> {
    let (ty, action, description) = if attached {
        (
            EventType::DeviceAttached,
            "attach",
            "A storage device was connected.",
        )
    } else {
        (
            EventType::DeviceDetached,
            "detach",
            "A storage device was disconnected.",
        )
    };
    let mut e = new_event(ty, Outcome::Info, action, description, ts)?;
    e.device = Some(device_fields(
        mounted.interface,
        &mounted.device,
        mounted.encrypted,
    ));
    let mut labels = BTreeMap::new();
    label(&mut labels, "storage.volume", volume);
    label(
        &mut labels,
        "storage.state",
        state_str(mounted.verdict.write.device_state),
    );
    e.labels = Labels::new(labels).ok()?;
    Some(e)
}

const fn state_str(s: DeviceState) -> &'static str {
    match s {
        DeviceState::Unapproved => "unapproved",
        DeviceState::Acknowledged => "acknowledged",
        DeviceState::Approved => "approved",
        DeviceState::Banned => "banned",
    }
}

/// Which storage event a decision produces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageEventKind {
    /// `storage.denied`.
    Denied,
    /// `storage.allowed`.
    Allowed,
    /// `storage.read_reported`.
    ReadReported,
}

impl StorageEventKind {
    /// The name, carried as the `storage.event` label of a `storage.decision`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "storage.denied",
            Self::Allowed => "storage.allowed",
            Self::ReadReported => "storage.read_reported",
        }
    }
}

/// A `storage.decision` event for one decision on one file.
///
/// Returns `None` when the decision is not logged.
#[must_use]
pub fn decision_event(
    decision: &StorageDecision,
    mounted: &MountedVolume,
    access: AccessKind,
    path: &str,
    ts: Timestamp,
) -> Option<Event> {
    if !decision.log && !decision.report_read {
        return None;
    }
    let (outcome, kind, description) = match decision.verdict {
        StorageVerdict::Deny => (
            Outcome::Blocked,
            StorageEventKind::Denied,
            "Access to removable or external storage was blocked.",
        ),
        StorageVerdict::Audit => (
            Outcome::Audited,
            StorageEventKind::Denied,
            "Access to removable or external storage would have been blocked.",
        ),
        StorageVerdict::Allow if decision.report_read && access == AccessKind::Read => (
            Outcome::Allowed,
            StorageEventKind::ReadReported,
            "A file on removable storage was read.",
        ),
        StorageVerdict::Allow => (
            Outcome::Allowed,
            StorageEventKind::Allowed,
            "Access to removable or external storage was allowed.",
        ),
    };
    let mut e = new_event(
        EventType::StorageDecision,
        outcome,
        access.as_str(),
        description,
        ts,
    )?;
    e.device = Some(device_fields(
        mounted.interface,
        &mounted.device,
        mounted.encrypted,
    ));
    e.file = Some(palisade_proto::events::File {
        path: Text::new(path).ok(),
        ..Default::default()
    });
    let mut labels = BTreeMap::new();
    label(&mut labels, "storage.event", kind.as_str());
    label(
        &mut labels,
        "storage.state",
        state_str(decision.device_state),
    );
    let reason = match &decision.reason {
        StorageReason::Policy(id) => format!("policy:{id}"),
        StorageReason::DeviceBanned => "device_banned".to_owned(),
        StorageReason::DeviceUnapproved => "device_unapproved".to_owned(),
        StorageReason::Default => "default".to_owned(),
    };
    label(&mut labels, "storage.reason", &reason);
    if decision.can_request {
        label(&mut labels, "storage.can_request", "true");
    }
    e.labels = Labels::new(labels).ok()?;
    Some(e)
}

#[cfg(test)]
mod tests;
