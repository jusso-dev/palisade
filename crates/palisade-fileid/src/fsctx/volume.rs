//! Volume, bus, drive, hot-plug, and network-redirector classification (#54).

#![forbid(unsafe_code)]

use palisade_core::bytes::u32_le;

/// Volume file-system type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FsType {
    /// NTFS.
    Ntfs,
    /// ReFS.
    Refs,
    /// FAT12, FAT16, or FAT32.
    Fat,
    /// exFAT.
    ExFat,
    /// UDF.
    Udf,
    /// CDFS (ISO 9660).
    Cdfs,
    /// Network redirector.
    Network,
    /// Any other reported file-system name.
    Other(String),
}

impl FsType {
    /// Classifies a `GetVolumeInformationW` file-system name ignoring ASCII case.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_uppercase().as_str() {
            "NTFS" => Self::Ntfs,
            "REFS" => Self::Refs,
            "FAT" | "FAT12" | "FAT16" | "FAT32" => Self::Fat,
            "EXFAT" => Self::ExFat,
            "UDF" => Self::Udf,
            "CDFS" => Self::Cdfs,
            _ => Self::Other(name.trim().to_owned()),
        }
    }

    /// Returns whether the file system records reliable local file owners.
    #[must_use]
    pub fn supports_owner(&self) -> bool {
        matches!(self, Self::Ntfs | Self::Refs)
    }

    /// Returns whether the file system supports alternate data streams.
    #[must_use]
    pub fn supports_streams(&self) -> bool {
        matches!(self, Self::Ntfs | Self::Refs)
    }
}

/// Drive type returned by `GetDriveTypeW`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DriveType {
    /// `DRIVE_UNKNOWN` (0), `DRIVE_NO_ROOT_DIR` (1), or unrecognised.
    Unknown,
    /// `DRIVE_REMOVABLE` (2).
    Removable,
    /// `DRIVE_FIXED` (3).
    Fixed,
    /// `DRIVE_REMOTE` (4).
    Network,
    /// `DRIVE_CDROM` (5).
    CdRom,
    /// `DRIVE_RAMDISK` (6).
    RamDisk,
}

impl DriveType {
    /// Maps a Win32 `GetDriveTypeW` return code.
    #[must_use]
    pub const fn from_win32(value: u32) -> Self {
        match value {
            2 => Self::Removable,
            3 => Self::Fixed,
            4 => Self::Network,
            5 => Self::CdRom,
            6 => Self::RamDisk,
            _ => Self::Unknown,
        }
    }
}

/// Disk storage bus (`STORAGE_BUS_TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BusType {
    /// `BusTypeScsi` (1).
    Scsi,
    /// `BusTypeAtapi` (2).
    Atapi,
    /// `BusTypeAta` (3).
    Ata,
    /// `BusType1394` (4).
    Ieee1394,
    /// `BusTypeSsa` (5).
    Ssa,
    /// `BusTypeFibre` (6).
    Fibre,
    /// `BusTypeUsb` (7).
    Usb,
    /// `BusTypeRAID` (8).
    Raid,
    /// `BusTypeiScsi` (9).
    Iscsi,
    /// `BusTypeSas` (10).
    Sas,
    /// `BusTypeSata` (11).
    Sata,
    /// `BusTypeSd` (12).
    Sd,
    /// `BusTypeMmc` (13).
    Mmc,
    /// `BusTypeVirtual` (14).
    Virtual,
    /// `BusTypeFileBackedVirtual` (15, VHD/VHDX).
    FileBackedVirtual,
    /// `BusTypeSpaces` (16).
    Spaces,
    /// `BusTypeNvme` (17).
    Nvme,
    /// `BusTypeSCM` (18).
    Scm,
    /// `BusTypeUfs` (19).
    Ufs,
    /// `BusTypeNvmeof` (20).
    NvmeOf,
    /// `BusTypeUnknown` (0) or unrecognised value.
    Unknown(u32),
}

impl BusType {
    /// Maps a Win32 `STORAGE_BUS_TYPE` discriminant.
    #[must_use]
    pub const fn from_win32(value: u32) -> Self {
        match value {
            1 => Self::Scsi,
            2 => Self::Atapi,
            3 => Self::Ata,
            4 => Self::Ieee1394,
            5 => Self::Ssa,
            6 => Self::Fibre,
            7 => Self::Usb,
            8 => Self::Raid,
            9 => Self::Iscsi,
            10 => Self::Sas,
            11 => Self::Sata,
            12 => Self::Sd,
            13 => Self::Mmc,
            14 => Self::Virtual,
            15 => Self::FileBackedVirtual,
            16 => Self::Spaces,
            17 => Self::Nvme,
            18 => Self::Scm,
            19 => Self::Ufs,
            20 => Self::NvmeOf,
            n => Self::Unknown(n),
        }
    }

    /// Returns whether the bus is typically user-pluggable (USB, IEEE 1394, SD, MMC).
    #[must_use]
    pub const fn is_user_pluggable(self) -> bool {
        matches!(self, Self::Usb | Self::Ieee1394 | Self::Sd | Self::Mmc)
    }

    /// Returns whether the disk is virtual or network-backed (VHD, Virtual, iSCSI, NVMe-oF).
    #[must_use]
    pub const fn is_virtual(self) -> bool {
        matches!(
            self,
            Self::FileBackedVirtual | Self::Virtual | Self::Iscsi | Self::NvmeOf
        )
    }
}

/// Conservative volume location class for policy conditions and guardrails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocationClass {
    /// Operating system volume (non-hotplug).
    OsVolume,
    /// Other verified local fixed disk.
    OtherFixed,
    /// Removable media or user-pluggable bus.
    Removable,
    /// Optical disc (CD/DVD/UDF/CDFS).
    Optical,
    /// Network share.
    Network,
    /// RAM disk.
    RamDisk,
    /// Non-OS virtual disk (VHD/VHDX, iSCSI, etc.).
    VirtualDisk,
    /// Insufficient information to trust as fixed local storage.
    Unknown,
}

impl LocationClass {
    /// Returns true for every location class other than `OsVolume` and `OtherFixed`.
    #[must_use]
    pub const fn is_untrusted_location(self) -> bool {
        !matches!(self, Self::OsVolume | Self::OtherFixed)
    }
}

/// Collected attributes of a volume (every field is optional).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VolumeInfo {
    /// 32-bit volume serial number.
    pub serial: Option<u32>,
    /// File system.
    pub fs_type: Option<FsType>,
    /// Win32 drive type.
    pub drive_type: Option<DriveType>,
    /// Underlying disk bus type.
    pub bus_type: Option<BusType>,
    /// Whether the device or media is hot-pluggable.
    pub is_hotplug: Option<bool>,
    /// Whether this is the OS volume.
    pub is_os_volume: Option<bool>,
    /// Whether the volume supports a USN change journal.
    pub supports_usn: Option<bool>,
}

impl VolumeInfo {
    /// Returns whether the backing disk is a VHD/VHDX (`BusType::FileBackedVirtual`).
    #[must_use]
    pub fn is_vhd(&self) -> bool {
        self.bus_type == Some(BusType::FileBackedVirtual)
    }

    /// Returns whether file owners on this volume can be trusted (local physical fixed NTFS/ReFS).
    #[must_use]
    pub fn supports_owner(&self) -> bool {
        let physical_bus = matches!(self.bus_type, Some(b) if !b.is_virtual() && !matches!(b, BusType::Unknown(_)));
        self.fs_type.as_ref().is_some_and(FsType::supports_owner)
            && physical_bus
            && matches!(
                self.location_class(),
                LocationClass::OsVolume | LocationClass::OtherFixed
            )
    }

    /// Conservatively classifies the volume; missing or conflicting inputs fail closed.
    #[must_use]
    pub fn location_class(&self) -> LocationClass {
        match self.drive_type {
            Some(DriveType::Network) => return LocationClass::Network,
            Some(DriveType::CdRom) => return LocationClass::Optical,
            Some(DriveType::RamDisk) => return LocationClass::RamDisk,
            Some(DriveType::Removable) => return LocationClass::Removable,
            Some(DriveType::Fixed) => {}
            Some(DriveType::Unknown) | None => return LocationClass::Unknown,
        }
        if matches!(self.fs_type, Some(FsType::Network)) {
            return LocationClass::Network;
        }
        if self.is_hotplug == Some(true) || self.bus_type.is_some_and(BusType::is_user_pluggable) {
            return LocationClass::Removable;
        }
        if self.is_os_volume == Some(true) {
            return if self.is_hotplug == Some(false) {
                LocationClass::OsVolume
            } else {
                LocationClass::Unknown
            };
        }
        if self.bus_type.is_some_and(BusType::is_virtual) {
            return LocationClass::VirtualDisk;
        }
        if matches!(self.fs_type, Some(FsType::Cdfs | FsType::Udf)) {
            return LocationClass::Optical;
        }
        let bus_known = matches!(self.bus_type, Some(b) if !matches!(b, BusType::Unknown(_)));
        if self.is_os_volume == Some(false)
            && bus_known
            && self.is_hotplug == Some(false)
            && self.fs_type.is_some()
        {
            LocationClass::OtherFixed
        } else {
            LocationClass::Unknown
        }
    }

    /// Builds a network-share [`VolumeInfo`] keeping only the server-reported serial.
    #[must_use]
    pub fn network(serial: Option<u32>) -> Self {
        Self {
            serial,
            fs_type: Some(FsType::Network),
            drive_type: Some(DriveType::Network),
            supports_usn: Some(false),
            ..Self::default()
        }
    }

    /// Reconciles OS-reported volume info with network evidence and local root resolution.
    #[must_use]
    pub fn settle(reported: Self, evidence: NetworkEvidence, root_resolved: bool) -> Self {
        if evidence.is_network() {
            Self::network(reported.serial)
        } else if root_resolved {
            reported
        } else {
            Self {
                serial: reported.serial,
                ..Self::default()
            }
        }
    }
}

/// Independent indicators that a handle was opened via a network redirector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkEvidence {
    /// Result of `FileRemoteProtocolInfo` query.
    pub remote_protocol: Option<bool>,
    /// Whether the NT path targets a network redirector device.
    pub nt_path_on_network: Option<bool>,
    /// Whether the opened name was UNC or a remote mapped drive.
    pub opened_as_network: Option<bool>,
}

impl NetworkEvidence {
    /// Returns true if any indicator confirms a network location.
    #[must_use]
    pub const fn is_network(&self) -> bool {
        matches!(self.remote_protocol, Some(true))
            || matches!(self.nt_path_on_network, Some(true))
            || matches!(self.opened_as_network, Some(true))
    }
}

const REDIRECTOR_DEVICES: [&str; 5] = [
    "Mup",
    "LanmanRedirector",
    "WebDavRedirector",
    "RdpDr",
    "P9Rdr",
];

fn nt_device_on_network(device: &str) -> Option<bool> {
    if REDIRECTOR_DEVICES
        .iter()
        .any(|r| device.eq_ignore_ascii_case(r))
    {
        return Some(true);
    }
    (device.len() > 14
        && device
            .get(..14)
            .is_some_and(|p| p.eq_ignore_ascii_case("HarddiskVolume")))
    .then_some(false)
}

/// Classifies an NT path (`\Device\<Name>\...`) as network redirector (`Some(true)`), local disk (`Some(false)`), or unknown (`None`).
#[must_use]
pub fn nt_path_on_network(nt_path: &str) -> Option<bool> {
    let mut parts = nt_path.split('\\');
    let (Some(""), Some(dev), Some(device)) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    dev.eq_ignore_ascii_case("Device")
        .then(|| nt_device_on_network(device))
        .flatten()
}

/// Offline network classification from a normalised opened path (`None` for drive letters).
#[must_use]
pub fn opened_name_on_network(path: &super::path::NormalizedPath) -> Option<bool> {
    match path.root() {
        super::path::Root::Unc { .. } => Some(true),
        super::path::Root::VolumeGuid(_) => Some(false),
        super::path::Root::NtDevice(d) => nt_device_on_network(d),
        _ => None,
    }
}

/// Parsed fields of `STORAGE_DEVICE_DESCRIPTOR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageDevice {
    /// Storage bus type.
    pub bus_type: BusType,
    /// Whether the device reports removable media.
    pub removable_media: bool,
}

const STORAGE_DEVICE_HEADER: usize = 32;

/// Parses a Win32 `STORAGE_DEVICE_DESCRIPTOR` buffer.
#[must_use]
pub fn parse_storage_device_descriptor(bytes: &[u8]) -> Option<StorageDevice> {
    let size = usize::try_from(u32_le(bytes, 4)?).ok()?;
    if bytes.len() < STORAGE_DEVICE_HEADER || size < STORAGE_DEVICE_HEADER {
        return None;
    }
    Some(StorageDevice {
        bus_type: BusType::from_win32(u32_le(bytes, 28)?),
        removable_media: *bytes.get(10)? != 0,
    })
}

/// Parsed fields of `STORAGE_HOTPLUG_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotplugInfo {
    /// Media can be removed from the device.
    pub media_removable: bool,
    /// Media can be hot-plugged while running.
    pub media_hotplug: bool,
    /// Device itself can be hot-plugged while running.
    pub device_hotplug: bool,
}

impl HotplugInfo {
    /// Returns whether either media or device supports hot-plug.
    #[must_use]
    pub const fn is_hotplug(self) -> bool {
        self.media_hotplug || self.device_hotplug
    }
}

/// Combines storage descriptor and hot-plug query results into [`VolumeInfo::is_hotplug`].
#[must_use]
pub fn combined_hotplug(
    storage: Option<StorageDevice>,
    hotplug: Option<HotplugInfo>,
) -> Option<bool> {
    let removable =
        storage.is_some_and(|s| s.removable_media) || hotplug.is_some_and(|h| h.media_removable);
    match hotplug {
        Some(h) => Some(h.is_hotplug() || removable),
        None if removable => Some(true),
        None => None,
    }
}

/// Parses a Win32 `STORAGE_HOTPLUG_INFO` buffer.
#[must_use]
pub fn parse_hotplug_info(bytes: &[u8]) -> Option<HotplugInfo> {
    let size = usize::try_from(u32_le(bytes, 0)?).ok()?;
    let flags = bytes.get(4..8)?;
    (size >= 8).then(|| HotplugInfo {
        media_removable: flags.first().is_some_and(|&b| b != 0),
        media_hotplug: flags.get(1).is_some_and(|&b| b != 0),
        device_hotplug: flags.get(2).is_some_and(|&b| b != 0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed(bus: BusType, os: bool) -> VolumeInfo {
        VolumeInfo {
            fs_type: Some(FsType::Ntfs),
            drive_type: Some(DriveType::Fixed),
            bus_type: Some(bus),
            is_hotplug: Some(false),
            is_os_volume: Some(os),
            ..VolumeInfo::default()
        }
    }

    #[test]
    fn descriptors_hotplug_and_raw_mappings() {
        let mut d = vec![0_u8; 40];
        d[0..4].copy_from_slice(&1_u32.to_le_bytes());
        d[4..8].copy_from_slice(&40_u32.to_le_bytes());
        d[10] = 1;
        d[28..32].copy_from_slice(&7_u32.to_le_bytes());
        assert_eq!(
            parse_storage_device_descriptor(&d),
            Some(StorageDevice {
                bus_type: BusType::Usb,
                removable_media: true
            })
        );
        assert_eq!(parse_storage_device_descriptor(&d[..31]), None);
        d[4..8].copy_from_slice(&8_u32.to_le_bytes());
        assert_eq!(parse_storage_device_descriptor(&d), None);
        assert_eq!(parse_storage_device_descriptor(&[]), None);

        let info = parse_hotplug_info(&[8, 0, 0, 0, 0, 0, 1, 0]).unwrap();
        assert!(info.device_hotplug && info.is_hotplug() && !info.media_removable);
        assert!(
            !parse_hotplug_info(&[8, 0, 0, 0, 1, 0, 0, 0])
                .unwrap()
                .is_hotplug()
        );
        assert_eq!(parse_hotplug_info(&[8, 0, 0, 0, 1]), None);
        assert_eq!(parse_hotplug_info(&[4, 0, 0, 0, 1, 1, 1, 1]), None);

        let f = |mr, mh, dh| HotplugInfo {
            media_removable: mr,
            media_hotplug: mh,
            device_hotplug: dh,
        };
        let disk = |rm| StorageDevice {
            bus_type: BusType::Sata,
            removable_media: rm,
        };
        let only_rem = f(true, false, false);
        assert!(!only_rem.is_hotplug());
        for (st, hp, want) in [
            (None, Some(only_rem), Some(true)),
            (Some(disk(false)), Some(only_rem), Some(true)),
            (Some(disk(true)), None, Some(true)),
            (Some(disk(true)), Some(f(false, false, false)), Some(true)),
            (None, Some(f(false, false, true)), Some(true)),
            (None, Some(f(false, true, false)), Some(true)),
            (Some(disk(false)), Some(f(false, false, false)), Some(false)),
            (Some(disk(false)), None, None),
            (None, None, None),
        ] {
            assert_eq!(combined_hotplug(st, hp), want);
        }

        for (n, want) in [
            ("ntfs", FsType::Ntfs),
            ("FAT32", FsType::Fat),
            ("exFAT", FsType::ExFat),
            ("ReFS", FsType::Refs),
            (" Btrfs ", FsType::Other("Btrfs".into())),
        ] {
            assert_eq!(FsType::from_name(n), want);
        }
        assert_eq!(
            (
                DriveType::from_win32(3),
                DriveType::from_win32(1),
                DriveType::from_win32(99)
            ),
            (DriveType::Fixed, DriveType::Unknown, DriveType::Unknown)
        );
        assert_eq!(
            (
                BusType::from_win32(7),
                BusType::from_win32(17),
                BusType::from_win32(20),
                BusType::from_win32(0),
                BusType::from_win32(0x7F)
            ),
            (
                BusType::Usb,
                BusType::Nvme,
                BusType::NvmeOf,
                BusType::Unknown(0),
                BusType::Unknown(0x7F)
            )
        );
    }

    #[test]
    fn classification_and_owner_support() {
        assert_eq!(
            fixed(BusType::Nvme, true).location_class(),
            LocationClass::OsVolume
        );
        assert_eq!(
            fixed(BusType::Sata, false).location_class(),
            LocationClass::OtherFixed
        );
        assert_eq!(
            fixed(BusType::Usb, true).location_class(),
            LocationClass::Removable
        );
        assert_eq!(
            fixed(BusType::FileBackedVirtual, false).location_class(),
            LocationClass::VirtualDisk
        );
        assert!(fixed(BusType::FileBackedVirtual, false).is_vhd());
        assert_eq!(
            fixed(BusType::FileBackedVirtual, true).location_class(),
            LocationClass::OsVolume
        );

        for (bus, fs, hot, want) in [
            (
                BusType::Usb,
                Some(FsType::Udf),
                Some(false),
                LocationClass::Removable,
            ),
            (
                BusType::FileBackedVirtual,
                Some(FsType::Udf),
                Some(false),
                LocationClass::VirtualDisk,
            ),
            (
                BusType::Sata,
                Some(FsType::Udf),
                Some(false),
                LocationClass::Optical,
            ),
            (
                BusType::Sata,
                Some(FsType::Ntfs),
                Some(true),
                LocationClass::Removable,
            ),
            (
                BusType::Unknown(0),
                Some(FsType::Ntfs),
                Some(false),
                LocationClass::Unknown,
            ),
            (
                BusType::Sata,
                Some(FsType::Ntfs),
                None,
                LocationClass::Unknown,
            ),
            (BusType::Sata, None, Some(false), LocationClass::Unknown),
        ] {
            let v = VolumeInfo {
                fs_type: fs,
                is_hotplug: hot,
                ..fixed(bus, false)
            };
            assert_eq!(v.location_class(), want);
        }
        for (drive, class) in [
            (DriveType::Network, LocationClass::Network),
            (DriveType::CdRom, LocationClass::Optical),
            (DriveType::RamDisk, LocationClass::RamDisk),
            (DriveType::Removable, LocationClass::Removable),
            (DriveType::Unknown, LocationClass::Unknown),
        ] {
            let v = VolumeInfo {
                drive_type: Some(drive),
                ..VolumeInfo::default()
            };
            assert_eq!(v.location_class(), class);
            assert!(class.is_untrusted_location());
        }
        assert_eq!(
            VolumeInfo::default().location_class(),
            LocationClass::Unknown
        );
        assert_eq!(
            VolumeInfo {
                drive_type: Some(DriveType::Fixed),
                ..VolumeInfo::default()
            }
            .location_class(),
            LocationClass::Unknown
        );
        assert_eq!(
            VolumeInfo {
                bus_type: None,
                ..fixed(BusType::Sata, false)
            }
            .location_class(),
            LocationClass::Unknown
        );
        assert_eq!(
            VolumeInfo {
                is_hotplug: None,
                ..fixed(BusType::Sata, true)
            }
            .location_class(),
            LocationClass::Unknown
        );

        assert!(
            fixed(BusType::Sata, false).supports_owner()
                && fixed(BusType::Nvme, true).supports_owner()
        );
        for v in [
            VolumeInfo {
                fs_type: Some(FsType::Fat),
                drive_type: Some(DriveType::Removable),
                ..VolumeInfo::default()
            },
            VolumeInfo {
                fs_type: Some(FsType::Ntfs),
                drive_type: Some(DriveType::Network),
                ..VolumeInfo::default()
            },
            VolumeInfo::default(),
            fixed(BusType::Usb, false),
            fixed(BusType::FileBackedVirtual, false),
            VolumeInfo {
                fs_type: Some(FsType::Ntfs),
                drive_type: Some(DriveType::Removable),
                ..VolumeInfo::default()
            },
            VolumeInfo {
                drive_type: None,
                ..fixed(BusType::Sata, false)
            },
            VolumeInfo {
                bus_type: None,
                ..fixed(BusType::Nvme, true)
            },
            VolumeInfo {
                bus_type: Some(BusType::Unknown(0)),
                ..fixed(BusType::Nvme, true)
            },
            VolumeInfo {
                is_hotplug: None,
                ..fixed(BusType::Sata, true)
            },
        ] {
            assert!(!v.supports_owner(), "{v:?}");
        }
        for bus in [
            BusType::FileBackedVirtual,
            BusType::Virtual,
            BusType::Iscsi,
            BusType::NvmeOf,
        ] {
            let boot = fixed(bus, true);
            assert_eq!(boot.location_class(), LocationClass::OsVolume);
            assert!(!boot.supports_owner(), "{bus:?}");
        }
    }

    #[test]
    fn network_detection_and_settle() {
        for (p, want) in [
            (r"\Device\Mup\localhost\share\tool.exe", Some(true)),
            (
                r"\Device\Mup\;LanmanRedirector\;Z:000000000001a2b3\srv\share\x.exe",
                Some(true),
            ),
            (r"\Device\LanmanRedirector\srv\share\x.exe", Some(true)),
            (r"\Device\WebDavRedirector\srv\DavWWWRoot\x.exe", Some(true)),
            (r"\Device\RdpDr\;:1\tsclient\C\x.exe", Some(true)),
            (r"\Device\P9Rdr\wsl.localhost\distro\x.exe", Some(true)),
            (r"\Device\HarddiskVolume3\Windows\x.exe", Some(false)),
            (r"\Device\HarddiskVolumeShadowCopy2\x.exe", Some(false)),
            (r"\Device\CdRom0\x.exe", None),
            (r"\Device\HarddiskVolume", None),
            (r"\??\C:\x.exe", None),
            (r"C:\x.exe", None),
            ("", None),
        ] {
            assert_eq!(nt_path_on_network(p), want, "{p}");
        }
        let on = |p: &str| opened_name_on_network(&crate::fsctx::normalize_win32(p).unwrap());
        for (p, want) in [
            (r"\\localhost\share\tool.exe", Some(true)),
            (r"\\?\UNC\srv\share\tool.exe", Some(true)),
            (r"\\?\GLOBALROOT\Device\Mup\srv\share\tool.exe", Some(true)),
            (
                r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\x.exe",
                Some(false),
            ),
            (r"\\?\GLOBALROOT\Device\HarddiskVolume2\x.exe", Some(false)),
            (r"Z:\tool.exe", None),
            (r"\\.\pipe\x", None),
        ] {
            assert_eq!(on(p), want, "{p}");
        }

        let arm64 = VolumeInfo {
            serial: Some(2_222_135_570),
            fs_type: Some(FsType::Ntfs),
            supports_usn: Some(false),
            ..VolumeInfo::default()
        };
        for ev in [
            NetworkEvidence {
                remote_protocol: Some(false),
                nt_path_on_network: Some(true),
                opened_as_network: None,
            },
            NetworkEvidence {
                remote_protocol: Some(false),
                nt_path_on_network: Some(false),
                opened_as_network: Some(true),
            },
            NetworkEvidence {
                remote_protocol: Some(true),
                nt_path_on_network: Some(false),
                opened_as_network: Some(false),
            },
        ] {
            assert!(ev.is_network());
            for root in [false, true] {
                let v = VolumeInfo::settle(arm64.clone(), ev, root);
                assert_eq!(v, VolumeInfo::network(Some(2_222_135_570)));
                assert_eq!(v.location_class(), LocationClass::Network);
                assert!(!v.supports_owner());
            }
        }
        let local = fixed(BusType::Nvme, true);
        assert_eq!(
            VolumeInfo::settle(
                local.clone(),
                NetworkEvidence {
                    opened_as_network: Some(true),
                    ..Default::default()
                },
                true
            )
            .location_class(),
            LocationClass::Network
        );
        for ev in [
            NetworkEvidence::default(),
            NetworkEvidence {
                remote_protocol: Some(false),
                nt_path_on_network: None,
                opened_as_network: None,
            },
            NetworkEvidence {
                remote_protocol: None,
                nt_path_on_network: Some(false),
                opened_as_network: Some(false),
            },
        ] {
            assert!(!ev.is_network());
            let v = VolumeInfo::settle(arm64.clone(), ev, false);
            assert_eq!(
                (
                    v.fs_type.as_ref(),
                    v.supports_usn,
                    v.serial,
                    v.location_class(),
                    v.supports_owner()
                ),
                (
                    None,
                    None,
                    Some(2_222_135_570),
                    LocationClass::Unknown,
                    false
                )
            );
        }
        assert_eq!(
            VolumeInfo::settle(local.clone(), NetworkEvidence::default(), true),
            local
        );
    }
}
