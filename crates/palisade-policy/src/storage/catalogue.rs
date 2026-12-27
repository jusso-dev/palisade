//! Device catalogue (#178): approval and ban rules by model or serial,
//! inventory entries and per-computer attach history.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use super::model::{DeviceIdentity, StorageInterface};
use crate::model::Timestamp;
use crate::native::simulate::wildcard_match_ci;

/// Most attach records kept per computer; the oldest are dropped first.
pub const MAX_ATTACH_HISTORY: usize = 1024;

/// Most computers recorded on one catalogue entry.
pub const MAX_COMPUTERS_PER_DEVICE: usize = 256;

/// A device's catalogue state.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    /// Never reviewed (the default).
    #[default]
    Unapproved,
    /// Reviewed and still not approved; it is blocked like `unapproved`.
    Acknowledged,
    /// Allowed.
    Approved,
    /// Never allowed; approvals cannot lift it.
    Banned,
}

impl DeviceState {
    /// Whether device-state rules treat the device as not yet approved.
    #[must_use]
    pub const fn is_unapproved(self) -> bool {
        matches!(self, Self::Unapproved | Self::Acknowledged)
    }
}

/// Approve or ban every device of one model (vendor and product ID).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRule {
    /// The vendor ID.
    pub vendor_id: u16,
    /// The product ID.
    pub product_id: u16,
    /// `approved` or `banned` (any state is accepted).
    pub state: DeviceState,
    /// Serial numbers or `*`/`?` patterns the rule does not cover; they
    /// stay `unapproved` unless a serial rule says otherwise.
    #[serde(default)]
    pub except_serials: Vec<String>,
}

impl ModelRule {
    /// Parses an admin's comma-separated exception list, dropping blanks.
    #[must_use]
    pub fn parse_exceptions(list: &str) -> Vec<String> {
        list.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn covers_model(&self, device: &DeviceIdentity) -> bool {
        device.vendor_id == Some(self.vendor_id) && device.product_id == Some(self.product_id)
    }

    fn excepts(&self, device: &DeviceIdentity) -> bool {
        device.serial.as_deref().is_some_and(|serial| {
            let serial = serial.trim();
            !serial.is_empty()
                && self
                    .except_serials
                    .iter()
                    .any(|p| wildcard_match_ci(p.trim(), serial))
        })
    }
}

/// Approve or ban one device by serial number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialRule {
    /// The serial number (exact, case-insensitive).
    pub serial: String,
    /// Narrows the rule to one vendor, since serials are not globally unique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<u16>,
    /// Narrows the rule to one product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<u16>,
    /// The state.
    pub state: DeviceState,
}

impl SerialRule {
    fn matches(&self, device: &DeviceIdentity) -> bool {
        let id_ok = |want: Option<u16>, got: Option<u16>| want.is_none_or(|w| got == Some(w));
        device.serial.as_deref().is_some_and(|s| {
            !s.trim().is_empty() && s.trim().eq_ignore_ascii_case(self.serial.trim())
        }) && id_ok(self.vendor_id, device.vendor_id)
            && id_ok(self.product_id, device.product_id)
    }
}

/// Where a resolved state came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateSource {
    /// A serial rule.
    Serial,
    /// A model rule.
    Model,
    /// No rule matched.
    Default,
}

/// The approval and ban rules of a tenant.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRules {
    /// Model rules.
    #[serde(default)]
    pub models: Vec<ModelRule>,
    /// Serial rules; they outrank model rules.
    #[serde(default)]
    pub serials: Vec<SerialRule>,
}

impl DeviceRules {
    /// Resolves a device's state.
    ///
    /// Serial rules outrank model rules. Among several matching rules of the
    /// same kind, `banned` wins, then `approved`. A serial listed as a
    /// model rule's exception falls back to `unapproved`.
    #[must_use]
    pub fn resolve(&self, device: &DeviceIdentity) -> (DeviceState, StateSource) {
        if let Some(state) = self
            .serials
            .iter()
            .filter(|r| r.matches(device))
            .map(|r| r.state)
            .max()
        {
            return (state, StateSource::Serial);
        }
        if let Some(state) = self
            .models
            .iter()
            .filter(|r| r.covers_model(device))
            .map(|r| {
                if r.excepts(device) {
                    DeviceState::Unapproved
                } else {
                    r.state
                }
            })
            .max()
        {
            return (state, StateSource::Model);
        }
        (DeviceState::Unapproved, StateSource::Default)
    }
}

/// One device in the inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueEntry {
    /// The reported identity.
    pub identity: DeviceIdentity,
    /// The vendor string, as reported.
    pub vendor: Option<String>,
    /// The product string, as reported.
    pub product: Option<String>,
    /// The interface it was last seen on.
    pub interface: StorageInterface,
    /// Capacity in bytes.
    pub capacity_bytes: Option<u64>,
    /// File system name of the last mounted volume.
    pub file_system: Option<String>,
    /// First attach.
    pub first_seen: Timestamp,
    /// Latest attach or detach.
    pub last_seen: Timestamp,
    /// Computers it was attached to (bounded).
    pub computers: BTreeSet<String>,
}

/// Facts the agent reports when a device attaches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachReport {
    /// The device.
    pub identity: DeviceIdentity,
    /// The vendor string.
    pub vendor: Option<String>,
    /// The product string.
    pub product: Option<String>,
    /// The classified interface.
    pub interface: StorageInterface,
    /// Capacity in bytes.
    pub capacity_bytes: Option<u64>,
    /// File system name.
    pub file_system: Option<String>,
    /// The computer.
    pub computer: String,
    /// The signed-in user's SID, if any.
    pub user: Option<String>,
    /// The drive letter or mount point.
    pub volume: Option<String>,
    /// Whether the volume is encrypted, if known.
    pub encrypted: Option<bool>,
    /// When it attached.
    pub at: Timestamp,
}

/// One attach on one computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachRecord {
    /// The catalogue key.
    pub device_key: String,
    /// The signed-in user's SID, if any.
    pub user: Option<String>,
    /// When it attached.
    pub attached_at: Timestamp,
    /// When it detached; `None` while attached.
    pub detached_at: Option<Timestamp>,
    /// The drive letter or mount point.
    pub volume: Option<String>,
    /// Whether the volume was encrypted, if known.
    pub encrypted: Option<bool>,
}

/// The catalogue key for a device: `vid:pid:serial`, or the instance ID
/// when a serial is missing.
#[must_use]
pub fn device_key(identity: &DeviceIdentity) -> String {
    let hex = |v: Option<u16>| v.map_or_else(|| "----".to_owned(), |v| format!("{v:04x}"));
    match (&identity.serial, &identity.instance_id) {
        (Some(serial), _) if !serial.trim().is_empty() => format!(
            "{}:{}:{}",
            hex(identity.vendor_id),
            hex(identity.product_id),
            serial.trim().to_ascii_lowercase()
        ),
        (_, Some(instance)) => format!("instance:{}", instance.to_ascii_lowercase()),
        _ => format!("{}:{}:", hex(identity.vendor_id), hex(identity.product_id)),
    }
}

/// Device inventory and attach history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceCatalogue {
    entries: BTreeMap<String, CatalogueEntry>,
    history: BTreeMap<String, VecDeque<AttachRecord>>,
}

impl DeviceCatalogue {
    /// An empty catalogue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an attach: creates or refreshes the inventory entry and
    /// opens an attach record on the computer. Returns the device key.
    pub fn record_attach(&mut self, report: AttachReport) -> String {
        let key = device_key(&report.identity);
        let entry = self
            .entries
            .entry(key.clone())
            .or_insert_with(|| CatalogueEntry {
                identity: report.identity.clone(),
                vendor: None,
                product: None,
                interface: report.interface,
                capacity_bytes: None,
                file_system: None,
                first_seen: report.at,
                last_seen: report.at,
                computers: BTreeSet::new(),
            });
        entry.identity = report.identity;
        entry.interface = report.interface;
        entry.vendor = report.vendor.or(entry.vendor.take());
        entry.product = report.product.or(entry.product.take());
        entry.capacity_bytes = report.capacity_bytes.or(entry.capacity_bytes);
        entry.file_system = report.file_system.or(entry.file_system.take());
        entry.first_seen = entry.first_seen.min(report.at);
        entry.last_seen = entry.last_seen.max(report.at);
        if entry.computers.len() < MAX_COMPUTERS_PER_DEVICE
            || entry.computers.contains(&report.computer)
        {
            entry.computers.insert(report.computer.clone());
        }
        let log = self.history.entry(report.computer).or_default();
        if log.len() >= MAX_ATTACH_HISTORY {
            log.pop_front();
        }
        log.push_back(AttachRecord {
            device_key: key.clone(),
            user: report.user,
            attached_at: report.at,
            detached_at: None,
            volume: report.volume,
            encrypted: report.encrypted,
        });
        key
    }

    /// Closes the newest open attach record of `identity` on `computer`.
    /// Returns `false` when there was none (detach without attach).
    pub fn record_detach(
        &mut self,
        computer: &str,
        identity: &DeviceIdentity,
        at: Timestamp,
    ) -> bool {
        let key = device_key(identity);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_seen = entry.last_seen.max(at);
        }
        let Some(log) = self.history.get_mut(computer) else {
            return false;
        };
        match log
            .iter_mut()
            .rev()
            .find(|r| r.device_key == key && r.detached_at.is_none())
        {
            Some(record) => {
                record.detached_at = Some(at.max(record.attached_at));
                true
            }
            None => false,
        }
    }

    /// The inventory entry for a key.
    #[must_use]
    pub fn entry(&self, key: &str) -> Option<&CatalogueEntry> {
        self.entries.get(key)
    }

    /// Every inventory entry, by key.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &CatalogueEntry)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Entries whose serial matches `serial` (case-insensitive).
    pub fn by_serial<'a>(&'a self, serial: &'a str) -> impl Iterator<Item = &'a CatalogueEntry> {
        self.entries.values().filter(move |e| {
            e.identity
                .serial
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(serial))
        })
    }

    /// A computer's attach history, oldest first.
    pub fn history(&self, computer: &str) -> impl Iterator<Item = &AttachRecord> {
        self.history.get(computer).into_iter().flatten()
    }
}
