//! Storage policy model (#178): interfaces, access kinds, device, program,
//! encryption and path scopes, schedules and tenant-wide settings.

use serde::{Deserialize, Serialize};

use crate::model::Timestamp;
use crate::native::simulate::wildcard_match_ci;
use crate::scope::Weekday;

/// Longest name, pattern, user or computer string a storage policy accepts.
pub const MAX_STORAGE_TEXT: usize = 512;

/// Most entries in any one list of a storage policy.
pub const MAX_STORAGE_LIST: usize = 256;

/// Minutes in a day, the exclusive upper bound of a schedule minute.
pub const MINUTES_PER_DAY: u16 = 24 * 60;

/// A storage interface a policy can target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageInterface {
    /// USB mass storage.
    Usb,
    /// SD, MMC and other memory cards.
    Sd,
    /// CD, DVD and other optical drives.
    CdromDvd,
    /// IDE, SATA, eSATA, SCSI and SAS disks that are hot-pluggable.
    IdeSataScsi,
    /// Hot-pluggable NVMe disks.
    Nvme,
    /// Other PCIe-attached storage.
    Pcie,
    /// IEEE 1394.
    Firewire,
    /// Thunderbolt-attached storage.
    Thunderbolt,
    /// Mounted virtual disks (VHD/VHDX, iSCSI).
    VirtualDisk,
    /// Network shares.
    Unc,
    /// Phones and portable media devices (MTP/WPD).
    MtpWpd,
    /// Bluetooth file transfer.
    BluetoothFileTransfer,
    /// Any removable interface (a policy target only, never a classification).
    AnyRemovable,
    /// Local fixed disks.
    LocalFixed,
}

impl StorageInterface {
    /// Every concrete interface, in declaration order (excludes [`Self::AnyRemovable`]).
    pub const CONCRETE: [Self; 13] = [
        Self::Usb,
        Self::Sd,
        Self::CdromDvd,
        Self::IdeSataScsi,
        Self::Nvme,
        Self::Pcie,
        Self::Firewire,
        Self::Thunderbolt,
        Self::VirtualDisk,
        Self::Unc,
        Self::MtpWpd,
        Self::BluetoothFileTransfer,
        Self::LocalFixed,
    ];

    /// Whether a classified interface counts as removable under `settings`.
    ///
    /// Network shares and local fixed disks are never removable. Virtual
    /// disks follow `virtual_as` (the tenant setting or a per-device override).
    #[must_use]
    pub const fn is_removable(self, virtual_as: VirtualDiskTreatment) -> bool {
        match self {
            Self::Unc | Self::LocalFixed => false,
            Self::VirtualDisk => matches!(virtual_as, VirtualDiskTreatment::Removable),
            _ => true,
        }
    }

    /// Whether a policy target `self` covers the classified interface `actual`.
    ///
    /// A virtual disk treated as fixed is also covered by `local_fixed`.
    #[must_use]
    pub fn covers(self, actual: Self, virtual_as: VirtualDiskTreatment) -> bool {
        match self {
            Self::AnyRemovable => actual.is_removable(virtual_as),
            Self::LocalFixed => {
                actual == Self::LocalFixed
                    || (actual == Self::VirtualDisk && virtual_as == VirtualDiskTreatment::Fixed)
            }
            _ => self == actual,
        }
    }
}

/// How a misdetected virtual disk is treated (#178).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualDiskTreatment {
    /// As a local fixed disk (the default).
    #[default]
    Fixed,
    /// As removable media.
    Removable,
}

/// One requested kind of access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// Reading data or listing a folder.
    Read,
    /// Creating, changing, renaming or deleting data, or burning a disc.
    Write,
    /// Running or loading code from the volume.
    Execute,
}

impl AccessKind {
    /// The lowercase name used in events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
        }
    }
}

/// The access a policy permits or denies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageAccess {
    /// Reads only.
    Read,
    /// Writes only.
    Write,
    /// Reads and writes.
    ReadWrite,
    /// Execution only.
    Execute,
}

impl StorageAccess {
    /// Whether the policy access covers one requested kind.
    #[must_use]
    pub const fn covers(self, kind: AccessKind) -> bool {
        matches!(
            (self, kind),
            (Self::Read | Self::ReadWrite, AccessKind::Read)
                | (Self::Write | Self::ReadWrite, AccessKind::Write)
                | (Self::Execute, AccessKind::Execute)
        )
    }
}

/// Permit or deny.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageAction {
    /// Allow the access.
    Permit,
    /// Refuse the access.
    Deny,
}

/// Whether a policy takes effect or only reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoragePolicyMode {
    /// Decisions take effect.
    #[default]
    Enforce,
    /// A deny is reported as audited and the access is allowed.
    Audit,
}

/// Which media a policy applies to by encryption state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionFilter {
    /// Any media.
    #[default]
    Any,
    /// Only media whose volume is fully encrypted.
    EncryptedOnly,
    /// Only media that is not encrypted (unknown state counts as not encrypted).
    UnencryptedOnly,
}

impl EncryptionFilter {
    /// Whether media with `encrypted` state falls under the filter.
    ///
    /// An unknown state never satisfies `encrypted_only` and always
    /// satisfies `unencrypted_only`, so missing evidence cannot unlock an
    /// encrypted-only permit and cannot dodge an unencrypted-only deny.
    #[must_use]
    pub const fn matches(self, encrypted: Option<bool>) -> bool {
        match self {
            Self::Any => true,
            Self::EncryptedOnly => matches!(encrypted, Some(true)),
            Self::UnencryptedOnly => !matches!(encrypted, Some(true)),
        }
    }
}

/// The identity a device reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceIdentity {
    /// The 16-bit vendor ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<u16>,
    /// The 16-bit product ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<u16>,
    /// The serial number, as reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// The OS device instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    /// The name shown to users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
}

impl DeviceIdentity {
    /// The device's PnP hardware ID (`USB\VID_xxxx&PID_yyyy`), when both IDs are known.
    #[must_use]
    pub fn hardware_id(&self) -> Option<String> {
        Some(format!(
            "USB\\VID_{:04X}&PID_{:04X}",
            self.vendor_id?, self.product_id?
        ))
    }
}

/// One device matcher. Every field that is set must match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePattern {
    /// The vendor ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<u16>,
    /// The product ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<u16>,
    /// A serial number or `*`/`?` wildcard pattern (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// When `true`, `serial` is matched literally (trimmed, case-insensitive)
    /// rather than as a `*`/`?` wildcard pattern.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exact_serial: bool,
    /// An instance ID wildcard pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id_pattern: Option<String>,
    /// A friendly-name wildcard pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name_pattern: Option<String>,
}

impl DevicePattern {
    /// Whether the pattern sets no field (and so would match every device).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.vendor_id.is_none()
            && self.product_id.is_none()
            && self.serial.is_none()
            && self.instance_id_pattern.is_none()
            && self.friendly_name_pattern.is_none()
    }

    /// Whether `device` satisfies every field this pattern sets. A field
    /// the device does not report never matches.
    #[must_use]
    pub fn matches(&self, device: &DeviceIdentity) -> bool {
        if self.is_empty() {
            return false;
        }
        let id_ok = |want: Option<u16>, got: Option<u16>| want.is_none_or(|w| got == Some(w));
        let text_ok = |want: &Option<String>, got: &Option<String>| match want {
            None => true,
            Some(p) => got.as_deref().is_some_and(|g| wildcard_match_ci(p, g)),
        };
        let serial_ok = match &self.serial {
            None => true,
            Some(p) if self.exact_serial => device
                .serial
                .as_deref()
                .is_some_and(|g| !g.trim().is_empty() && g.trim().eq_ignore_ascii_case(p.trim())),
            Some(p) => device
                .serial
                .as_deref()
                .is_some_and(|g| wildcard_match_ci(p, g)),
        };
        id_ok(self.vendor_id, device.vendor_id)
            && id_ok(self.product_id, device.product_id)
            && serial_ok
            && text_ok(&self.instance_id_pattern, &device.instance_id)
            && text_ok(&self.friendly_name_pattern, &device.friendly_name)
    }
}

/// Which devices a policy covers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceScope {
    /// Every device on the targeted interfaces.
    #[default]
    All,
    /// Only devices matching one of the patterns.
    Selected(Vec<DevicePattern>),
}

impl DeviceScope {
    /// Whether the scope covers `device`.
    #[must_use]
    pub fn matches(&self, device: &DeviceIdentity) -> bool {
        match self {
            Self::All => true,
            Self::Selected(list) => list.iter().any(|p| p.matches(device)),
        }
    }

    /// Whether the scope names devices rather than covering all of them.
    #[must_use]
    pub const fn is_selected(&self) -> bool {
        matches!(self, Self::Selected(_))
    }
}

/// One program matcher. Every field that is set must match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramPattern {
    /// A full process path or `*`/`?` wildcard pattern (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The program's SHA-256, as lowercase or uppercase hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl ProgramPattern {
    /// Whether `program` satisfies the pattern. An empty pattern matches nothing.
    #[must_use]
    pub fn matches(&self, program: &ProgramIdentity) -> bool {
        if self.path.is_none() && self.sha256.is_none() {
            return false;
        }
        let path_ok = self.path.as_deref().is_none_or(|p| {
            program
                .path
                .as_deref()
                .is_some_and(|g| wildcard_match_ci(p, g))
        });
        let hash_ok = self.sha256.as_deref().is_none_or(|h| {
            program
                .sha256
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(h))
        });
        path_ok && hash_ok
    }
}

/// Which programs a policy covers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramScope {
    /// Every program.
    #[default]
    All,
    /// Only programs matching one of the patterns.
    Selected(Vec<ProgramPattern>),
}

impl ProgramScope {
    /// Whether the scope covers `program`.
    #[must_use]
    pub fn matches(&self, program: &ProgramIdentity) -> bool {
        match self {
            Self::All => true,
            Self::Selected(list) => list.iter().any(|p| p.matches(program)),
        }
    }
}

/// The program that asked for access.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramIdentity {
    /// The full process image path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The image's SHA-256 as hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// A weekly window in the device's local time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSchedule {
    /// The days the window opens on; empty means every day.
    #[serde(default)]
    pub days: Vec<Weekday>,
    /// The first minute of the day inside the window (0..1440).
    pub start_minute: u16,
    /// The first minute after the window (1..=1440). A value below
    /// `start_minute` wraps past midnight.
    pub end_minute: u16,
}

impl StorageSchedule {
    /// Whether the window is open at `local` (weekday, minute of day).
    ///
    /// A window that wraps past midnight belongs to the day it opened on.
    #[must_use]
    pub fn is_open(&self, local: LocalTime) -> bool {
        let day_ok = |d: Weekday| self.days.is_empty() || self.days.contains(&d);
        let m = local.minute;
        if self.start_minute <= self.end_minute {
            day_ok(local.weekday) && m >= self.start_minute && m < self.end_minute
        } else {
            (day_ok(local.weekday) && m >= self.start_minute)
                || (day_ok(previous_day(local.weekday)) && m < self.end_minute)
        }
    }

    pub(crate) const fn is_valid(&self) -> bool {
        self.start_minute < MINUTES_PER_DAY
            && self.end_minute <= MINUTES_PER_DAY
            && self.end_minute > 0
            && self.start_minute != self.end_minute
    }
}

const fn previous_day(d: Weekday) -> Weekday {
    match d {
        Weekday::Mon => Weekday::Sun,
        Weekday::Tue => Weekday::Mon,
        Weekday::Wed => Weekday::Tue,
        Weekday::Thu => Weekday::Wed,
        Weekday::Fri => Weekday::Thu,
        Weekday::Sat => Weekday::Fri,
        Weekday::Sun => Weekday::Sat,
    }
}

/// The device's local weekday and minute of day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalTime {
    /// The weekday.
    pub weekday: Weekday,
    /// Minutes since local midnight (0..1440).
    pub minute: u16,
}

/// One storage control policy (#178).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePolicy {
    /// Stable ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Whether the policy is in force. Shipped defaults start disabled.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Permit or deny.
    pub action: StorageAction,
    /// The access permitted or denied.
    pub access: StorageAccess,
    /// The interfaces covered. Must not be empty.
    pub interfaces: Vec<StorageInterface>,
    /// The devices covered.
    #[serde(default)]
    pub devices: DeviceScope,
    /// The programs covered.
    #[serde(default)]
    pub programs: ProgramScope,
    /// The media covered by encryption state.
    #[serde(default)]
    pub encryption: EncryptionFilter,
    /// Target path patterns (`*` crosses folders); empty means every path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// User SIDs covered; empty means every user.
    #[serde(default)]
    pub users: Vec<String>,
    /// Computer names covered; empty means every computer.
    #[serde(default)]
    pub computers: Vec<String>,
    /// When the policy applies; absent means always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<StorageSchedule>,
    /// When the policy stops applying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Whether decisions under this policy are logged.
    #[serde(default = "yes")]
    pub log: bool,
    /// Whether a user who is denied may request access.
    #[serde(default)]
    pub allow_request: bool,
    /// Whether denied folder listings are shown empty instead of refused.
    #[serde(default)]
    pub hide_denied_listing: bool,
    /// Evaluation order; lower runs first.
    #[serde(default)]
    pub priority: i32,
    /// Enforce or audit.
    #[serde(default)]
    pub mode: StoragePolicyMode,
}

const fn yes() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(b: &bool) -> bool {
    !*b
}

/// How matching policies combine (#178).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoragePrecedence {
    /// Any matching enforced deny wins over every permit (the default).
    #[default]
    DenyWins,
    /// The matching policy with the lowest `priority` decides.
    FirstMatch,
}

/// Tenant-wide storage settings (#178).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSettings {
    /// How matching policies combine.
    #[serde(default)]
    pub precedence: StoragePrecedence,
    /// How virtual disks are treated unless a device overrides it.
    #[serde(default)]
    pub treat_virtual_disks_as: VirtualDiskTreatment,
    /// Block writes to removable devices whose catalogue state is `unapproved`.
    #[serde(default = "yes")]
    pub block_write_unapproved: bool,
    /// Block writes to `banned` devices. Approvals cannot lift it.
    #[serde(default = "yes")]
    pub block_write_banned: bool,
    /// Block execution from `unapproved` removable devices.
    #[serde(default = "yes")]
    pub block_execute_unapproved: bool,
    /// Block execution from `banned` devices. Approvals cannot lift it.
    #[serde(default = "yes")]
    pub block_execute_banned: bool,
    /// Report allowed per-file reads from removable media (off by default; throttled by the agent).
    #[serde(default)]
    pub report_reads: bool,
    /// Whether users blocked by a device-state rule may request access.
    #[serde(default = "yes")]
    pub allow_request_unapproved: bool,
    /// Tray text for a storage block. `{device}` and `{access}` are replaced.
    #[serde(default = "default_block_message")]
    pub block_message: String,
}

fn default_block_message() -> String {
    "Your organisation does not allow {access} access to {device}.".to_owned()
}

impl Default for StorageSettings {
    fn default() -> Self {
        Self {
            precedence: StoragePrecedence::default(),
            treat_virtual_disks_as: VirtualDiskTreatment::default(),
            block_write_unapproved: true,
            block_write_banned: true,
            block_execute_unapproved: true,
            block_execute_banned: true,
            report_reads: false,
            allow_request_unapproved: true,
            block_message: default_block_message(),
        }
    }
}

impl StorageSettings {
    /// The tray block text for `device` and `access`, bounded to [`MAX_STORAGE_TEXT`] characters.
    #[must_use]
    pub fn render_block_message(&self, device: &str, access: AccessKind) -> String {
        self.block_message
            .replace("{device}", device)
            .replace("{access}", access.as_str())
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_STORAGE_TEXT)
            .collect()
    }
}

/// Problems that make a storage policy unusable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoragePolicyError {
    /// The ID or name is empty or too long.
    BadText(&'static str),
    /// No interface is targeted.
    NoInterfaces,
    /// A list is longer than [`MAX_STORAGE_LIST`].
    TooMany(&'static str),
    /// A device or program pattern sets no field.
    EmptyPattern(&'static str),
    /// `devices` is `selected` with no pattern.
    EmptySelection(&'static str),
    /// The schedule window is empty or out of range.
    BadSchedule,
}

impl core::fmt::Display for StoragePolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadText(field) => write!(f, "`{field}` is empty or too long"),
            Self::NoInterfaces => f.write_str("`interfaces` must name at least one interface"),
            Self::TooMany(field) => write!(f, "`{field}` has more than {MAX_STORAGE_LIST} entries"),
            Self::EmptyPattern(field) => write!(f, "a `{field}` pattern sets no field"),
            Self::EmptySelection(field) => write!(f, "`{field}` selects nothing"),
            Self::BadSchedule => f.write_str("`schedule` is empty or out of range"),
        }
    }
}

impl std::error::Error for StoragePolicyError {}

fn text_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_STORAGE_TEXT
}

impl StoragePolicy {
    /// Checks bounds and shape.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), StoragePolicyError> {
        if !text_ok(&self.id) {
            return Err(StoragePolicyError::BadText("id"));
        }
        if !text_ok(&self.name) {
            return Err(StoragePolicyError::BadText("name"));
        }
        if self.interfaces.is_empty() {
            return Err(StoragePolicyError::NoInterfaces);
        }
        let lists: [(&'static str, usize); 4] = [
            ("interfaces", self.interfaces.len()),
            ("paths", self.paths.len()),
            ("users", self.users.len()),
            ("computers", self.computers.len()),
        ];
        for (field, len) in lists {
            if len > MAX_STORAGE_LIST {
                return Err(StoragePolicyError::TooMany(field));
            }
        }
        for (field, list) in [
            ("paths", &self.paths),
            ("users", &self.users),
            ("computers", &self.computers),
        ] {
            if !list.iter().all(|s| text_ok(s)) {
                return Err(StoragePolicyError::BadText(field));
            }
        }
        if let DeviceScope::Selected(list) = &self.devices {
            if list.is_empty() {
                return Err(StoragePolicyError::EmptySelection("devices"));
            }
            if list.len() > MAX_STORAGE_LIST {
                return Err(StoragePolicyError::TooMany("devices"));
            }
            if list.iter().any(DevicePattern::is_empty) {
                return Err(StoragePolicyError::EmptyPattern("devices"));
            }
        }
        if let ProgramScope::Selected(list) = &self.programs {
            if list.is_empty() {
                return Err(StoragePolicyError::EmptySelection("programs"));
            }
            if list.len() > MAX_STORAGE_LIST {
                return Err(StoragePolicyError::TooMany("programs"));
            }
            if list.iter().any(|p| p.path.is_none() && p.sha256.is_none()) {
                return Err(StoragePolicyError::EmptyPattern("programs"));
            }
        }
        if self.schedule.as_ref().is_some_and(|s| !s.is_valid()) {
            return Err(StoragePolicyError::BadSchedule);
        }
        Ok(())
    }

    /// Whether the policy is enabled and not expired at `now`.
    #[must_use]
    pub fn is_live(&self, now: Timestamp) -> bool {
        self.enabled && self.expires_at.is_none_or(|t| now < t)
    }

    /// A deny-write policy for the given file extensions (without dots) on
    /// every removable interface, for example `["exe", "dll", "lnk"]`.
    #[must_use]
    pub fn extension_write_block(id: &str, extensions: &[&str]) -> Self {
        Self {
            id: id.to_owned(),
            name: "Block writing executable content to removable media".to_owned(),
            enabled: true,
            action: StorageAction::Deny,
            access: StorageAccess::Write,
            interfaces: vec![StorageInterface::AnyRemovable],
            devices: DeviceScope::All,
            programs: ProgramScope::All,
            encryption: EncryptionFilter::Any,
            paths: extensions
                .iter()
                .map(|e| format!("*.{}", e.trim_start_matches('.')))
                .collect(),
            users: Vec::new(),
            computers: Vec::new(),
            schedule: None,
            expires_at: None,
            log: true,
            allow_request: false,
            hide_denied_listing: false,
            priority: 0,
            mode: StoragePolicyMode::Enforce,
        }
    }
}

fn shipped(
    id: &str,
    name: &str,
    action: StorageAction,
    access: StorageAccess,
    interfaces: Vec<StorageInterface>,
    paths: Vec<String>,
    priority: i32,
) -> StoragePolicy {
    StoragePolicy {
        id: id.to_owned(),
        name: name.to_owned(),
        enabled: false,
        action,
        access,
        interfaces,
        devices: DeviceScope::All,
        programs: ProgramScope::All,
        encryption: EncryptionFilter::Any,
        paths,
        users: Vec::new(),
        computers: Vec::new(),
        schedule: None,
        expires_at: None,
        log: true,
        allow_request: false,
        hide_denied_listing: false,
        priority,
        mode: StoragePolicyMode::Enforce,
    }
}

/// The shipped default policies (#178). Every one starts disabled until a
/// tenant reviews it.
#[must_use]
pub fn default_policies() -> Vec<StoragePolicy> {
    use StorageInterface as I;
    vec![
        shipped(
            "default-deny-admin-shares",
            "Deny writes to administrative shares",
            StorageAction::Deny,
            StorageAccess::Write,
            vec![I::Unc],
            vec![r"\\*\C$\*".to_owned(), r"\\*\ADMIN$\*".to_owned()],
            10,
        ),
        shipped(
            "default-permit-local",
            "Permit local storage",
            StorageAction::Permit,
            StorageAccess::ReadWrite,
            vec![I::LocalFixed],
            Vec::new(),
            100,
        ),
        shipped(
            "default-permit-dvd",
            "Permit DVD",
            StorageAction::Permit,
            StorageAccess::ReadWrite,
            vec![I::CdromDvd],
            Vec::new(),
            110,
        ),
        shipped(
            "default-permit-usb",
            "Permit USB",
            StorageAction::Permit,
            StorageAccess::ReadWrite,
            vec![I::Usb],
            Vec::new(),
            120,
        ),
        shipped(
            "default-permit-network",
            "Permit network",
            StorageAction::Permit,
            StorageAccess::ReadWrite,
            vec![I::Unc],
            Vec::new(),
            130,
        ),
        shipped(
            "default-permit-misc-external",
            "Permit miscellaneous external storage",
            StorageAction::Permit,
            StorageAccess::ReadWrite,
            vec![
                I::Sd,
                I::IdeSataScsi,
                I::Nvme,
                I::Pcie,
                I::Firewire,
                I::Thunderbolt,
                I::VirtualDisk,
                I::MtpWpd,
                I::BluetoothFileTransfer,
            ],
            Vec::new(),
            140,
        ),
    ]
}
