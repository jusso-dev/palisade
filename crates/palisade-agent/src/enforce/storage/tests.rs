use palisade_policy::scope::Weekday;
use palisade_policy::storage::{
    ApprovalDecision, DevicePattern, DeviceScope, EncryptionFilter, SerialRule, StorageAccess,
    StorageAccessRequest, StorageAction, StoragePolicyMode, StorageSchedule, grant_policy,
};
use palisade_proto::events::{EventType, Outcome};

use super::*;

const NOW: PolicyTime = PolicyTime(1_800_000_000);
const TS: Timestamp = Timestamp::MIN;

fn stick(serial: &str) -> DeviceIdentity {
    DeviceIdentity {
        vendor_id: Some(0x0781),
        product_id: Some(0x5581),
        serial: Some(serial.to_owned()),
        instance_id: Some(format!("USB\\VID_0781&PID_5581\\{serial}")),
        friendly_name: Some("Example Flash Drive".to_owned()),
    }
}

fn usb_volume() -> VolumeInfo {
    VolumeInfo {
        serial: Some(0x1234),
        fs_type: Some(FsType::ExFat),
        drive_type: Some(DriveType::Removable),
        bus_type: Some(BusType::Usb),
        is_hotplug: Some(true),
        is_os_volume: Some(false),
        supports_usn: Some(false),
    }
}

fn fixed(bus: BusType, hot: bool) -> VolumeInfo {
    VolumeInfo {
        fs_type: Some(FsType::Ntfs),
        drive_type: Some(DriveType::Fixed),
        bus_type: Some(bus),
        is_hotplug: Some(hot),
        is_os_volume: Some(false),
        ..VolumeInfo::default()
    }
}

fn user() -> Actor {
    Actor {
        program_path: Some(r"C:\Windows\explorer.exe".to_owned()),
        program_sha256: None,
        user: Some("S-1-5-21-1-2-3-1001".to_owned()),
    }
}

#[test]
fn classifies_interfaces() {
    use StorageInterface as I;
    assert_eq!(classify_interface(&usb_volume(), None), Some(I::Usb));
    assert_eq!(
        classify_interface(&fixed(BusType::Sd, true), None),
        Some(I::Sd)
    );
    assert_eq!(
        classify_interface(&fixed(BusType::Ieee1394, true), None),
        Some(I::Firewire)
    );
    assert_eq!(
        classify_interface(&fixed(BusType::Nvme, true), None),
        Some(I::Nvme)
    );
    assert_eq!(
        classify_interface(&fixed(BusType::Sata, true), None),
        Some(I::IdeSataScsi)
    );
    assert_eq!(
        classify_interface(&fixed(BusType::Sata, false), None),
        Some(I::LocalFixed)
    );
    assert_eq!(
        classify_interface(&fixed(BusType::Nvme, false), None),
        Some(I::LocalFixed)
    );
    assert_eq!(
        classify_interface(&fixed(BusType::FileBackedVirtual, false), None),
        Some(I::VirtualDisk)
    );
    assert_eq!(
        classify_interface(&fixed(BusType::Nvme, false), Some(PnpKind::Thunderbolt)),
        Some(I::Thunderbolt)
    );
    assert_eq!(
        classify_interface(&VolumeInfo::default(), Some(PnpKind::PortableDevice)),
        Some(I::MtpWpd)
    );
    assert_eq!(
        classify_interface(&VolumeInfo::default(), Some(PnpKind::Bluetooth)),
        Some(I::BluetoothFileTransfer)
    );
    assert_eq!(
        classify_interface(&VolumeInfo::network(None), None),
        Some(I::Unc)
    );
    let cd = VolumeInfo {
        drive_type: Some(DriveType::CdRom),
        fs_type: Some(FsType::Udf),
        bus_type: Some(BusType::Atapi),
        ..VolumeInfo::default()
    };
    assert_eq!(classify_interface(&cd, None), Some(I::CdromDvd));
    assert_eq!(classify_interface(&VolumeInfo::default(), None), None);
    // A fixed-looking disk on an unknown removable flag stays unclassified
    // unless the drive type says fixed.
    let unknown = VolumeInfo {
        bus_type: Some(BusType::Sata),
        ..VolumeInfo::default()
    };
    assert_eq!(classify_interface(&unknown, None), None);
}

#[test]
fn unapproved_stick_mounts_read_only_and_logs_identity() {
    let facts =
        FakeStorageFacts::default().with_volume("E:", usb_volume(), stick("AA11"), Some(false));
    let exe_block = StoragePolicy::extension_write_block("block-exe", &["exe"]);
    let mut ctl = StorageControl::new(
        "WS01",
        vec![exe_block],
        StorageSettings::default(),
        DeviceRules::default(),
    );
    let m = ctl.on_mount(&facts, "E:", NOW).clone();
    assert_eq!(m.interface, StorageInterface::Usb);
    assert!(m.verdict.is_read_only());

    let read = ctl.check("E:", r"E:\a.txt", AccessKind::Read, &user(), NOW);
    assert!(read.allowed());
    let write = ctl.check("E:", r"E:\setup.exe", AccessKind::Write, &user(), NOW);
    assert_eq!(write.verdict, StorageVerdict::Deny);
    assert_eq!(write.reason, StorageReason::Policy("block-exe".to_owned()));

    let e = decision_event(&write, &m, AccessKind::Write, r"E:\setup.exe", TS).unwrap();
    assert_eq!(e.event_type, EventType::StorageDecision);
    assert_eq!(e.outcome, Outcome::Blocked);
    assert_eq!(e.action.as_str(), "write");
    let d = e.device.as_ref().unwrap();
    assert_eq!(d.vendor_id, Some(0x0781));
    assert_eq!(d.product_id, Some(0x5581));
    assert_eq!(d.serial.as_ref().unwrap().as_str(), "AA11");
    assert_eq!(d.encryption, Some(EncryptionState::Unencrypted));
    assert_eq!(d.interface, Some(DeviceInterface::Usb));
    let labels = e.labels.as_map();
    let get = |k: &str| {
        labels
            .get(&k.parse::<LabelKey>().unwrap())
            .map(|v| v.as_str())
    };
    assert_eq!(get("storage.event"), Some("storage.denied"));
    assert_eq!(get("storage.reason"), Some("policy:block-exe"));
    assert_eq!(get("storage.state"), Some("unapproved"));

    let json = serde_json::to_value(&e).unwrap();
    assert_eq!(json["event_type"], "storage.decision");
    assert_eq!(json["device"]["serial"], "AA11");
}

#[test]
fn grant_lifts_cached_deny_for_that_user_only() {
    let facts = FakeStorageFacts::default().with_volume("E:", usb_volume(), stick("AA11"), None);
    let request = StorageAccessRequest {
        id: "r1".to_owned(),
        device: stick("AA11"),
        interface: StorageInterface::Usb,
        access: StorageAccess::ReadWrite,
        duration_secs: 600,
        justification: "Copy reports".to_owned(),
        user: "S-1-5-21-1-2-3-1001".to_owned(),
        computer: "WS01".to_owned(),
        requested_at: NOW,
    };
    let grant = grant_policy(
        &request,
        &ApprovalDecision {
            approver: "admin".to_owned(),
            decided_at: NOW,
            access: None,
            duration_secs: None,
        },
    )
    .unwrap();
    let mut ctl = StorageControl::new(
        "WS01",
        Vec::new(),
        StorageSettings::default(),
        DeviceRules::default(),
    );
    ctl.on_mount(&facts, "E:", NOW);
    let denied = ctl.check("E:", r"E:\a.txt", AccessKind::Write, &user(), NOW);
    assert!(!denied.allowed());
    assert!(denied.can_request);

    ctl.update(
        vec![grant],
        StorageSettings::default(),
        DeviceRules::default(),
        NOW,
    );
    let later = PolicyTime(NOW.0 + 60);
    assert!(
        ctl.check("E:", r"E:\a.txt", AccessKind::Write, &user(), later)
            .allowed()
    );
    let other = Actor {
        user: Some("S-1-5-21-1-2-3-1002".to_owned()),
        ..user()
    };
    assert!(
        !ctl.check("E:", r"E:\a.txt", AccessKind::Write, &other, later)
            .allowed()
    );
    let expired = PolicyTime(NOW.0 + 600);
    assert!(
        !ctl.check("E:", r"E:\a.txt", AccessKind::Write, &user(), expired)
            .allowed()
    );
}

#[test]
fn encrypted_only_policy_via_facts() {
    let mut permit = StoragePolicy::extension_write_block("enc", &[]);
    permit.action = StorageAction::Permit;
    permit.access = StorageAccess::ReadWrite;
    permit.paths.clear();
    permit.encryption = EncryptionFilter::EncryptedOnly;
    permit.devices = DeviceScope::Selected(vec![DevicePattern {
        vendor_id: Some(0x0781),
        ..DevicePattern::default()
    }]);
    let facts = FakeStorageFacts::default()
        .with_volume("E:", usb_volume(), stick("ENC"), Some(true))
        .with_volume("F:", usb_volume(), stick("PLAIN"), Some(false))
        .with_volume("G:", usb_volume(), stick("UNKNOWN"), None);
    let mut ctl = StorageControl::new(
        "WS01",
        vec![permit],
        StorageSettings::default(),
        DeviceRules::default(),
    );
    for v in ["E:", "F:", "G:"] {
        ctl.on_mount(&facts, v, NOW);
    }
    assert!(ctl.mounted("E:").unwrap().verdict.write.allowed());
    assert!(!ctl.mounted("F:").unwrap().verdict.write.allowed());
    assert!(!ctl.mounted("G:").unwrap().verdict.write.allowed());
}

#[test]
fn unknown_volume_fails_closed_for_writes() {
    let ctl = StorageControl::new(
        "WS01",
        Vec::new(),
        StorageSettings::default(),
        DeviceRules::default(),
    );
    assert!(
        ctl.check("Z:", r"Z:\a", AccessKind::Read, &user(), NOW)
            .allowed()
    );
    assert!(
        !ctl.check("Z:", r"Z:\a", AccessKind::Write, &user(), NOW)
            .allowed()
    );
    assert!(
        !ctl.check("Z:", r"Z:\a", AccessKind::Execute, &user(), NOW)
            .allowed()
    );
}

#[test]
fn unclassifiable_volume_is_treated_as_usb() {
    let facts =
        FakeStorageFacts::default().with_volume("E:", VolumeInfo::default(), stick("A"), None);
    let mut ctl = StorageControl::new(
        "WS01",
        Vec::new(),
        StorageSettings::default(),
        DeviceRules::default(),
    );
    let m = ctl.on_mount(&facts, "E:", NOW);
    assert_eq!(m.interface, StorageInterface::Usb);
    assert!(m.verdict.is_read_only());
}

#[test]
fn attach_and_detach_events() {
    let facts =
        FakeStorageFacts::default().with_volume("E:", usb_volume(), stick("AA11"), Some(true));
    let rules = DeviceRules {
        serials: vec![SerialRule {
            serial: "AA11".to_owned(),
            vendor_id: None,
            product_id: None,
            state: DeviceState::Banned,
        }],
        ..DeviceRules::default()
    };
    let mut ctl = StorageControl::new("WS01", Vec::new(), StorageSettings::default(), rules);
    let m = ctl.on_mount(&facts, "E:", NOW).clone();
    let e = attach_event(true, &m, "E:", TS).unwrap();
    assert_eq!(e.event_type, EventType::DeviceAttached);
    assert_eq!(
        e.device.as_ref().unwrap().encryption,
        Some(EncryptionState::Encrypted)
    );
    let state = e
        .labels
        .as_map()
        .get(&"storage.state".parse::<LabelKey>().unwrap())
        .unwrap();
    assert_eq!(state.as_str(), "banned");
    let gone = ctl.on_dismount("E:").unwrap();
    let e = attach_event(false, &gone, "E:", TS).unwrap();
    assert_eq!(e.event_type, EventType::DeviceDetached);
    assert!(ctl.mounted("E:").is_none());
    assert!(ctl.on_dismount("E:").is_none());
}

#[test]
fn decision_events_respect_log_and_read_reporting() {
    let facts = FakeStorageFacts::default().with_volume("E:", usb_volume(), stick("A"), None);
    let mut ctl = StorageControl::new(
        "WS01",
        Vec::new(),
        StorageSettings {
            report_reads: true,
            ..StorageSettings::default()
        },
        DeviceRules::default(),
    );
    let m = ctl.on_mount(&facts, "E:", NOW).clone();
    let read = ctl.check("E:", r"E:\a.txt", AccessKind::Read, &user(), NOW);
    assert!(read.report_read);
    let e = decision_event(&read, &m, AccessKind::Read, r"E:\a.txt", TS).unwrap();
    assert_eq!(e.outcome, Outcome::Allowed);
    assert_eq!(
        e.labels
            .as_map()
            .get(&"storage.event".parse::<LabelKey>().unwrap())
            .unwrap()
            .as_str(),
        "storage.read_reported"
    );

    let mut audit = StoragePolicy::extension_write_block("audit", &[]);
    audit.paths.clear();
    audit.access = StorageAccess::Read;
    audit.mode = StoragePolicyMode::Audit;
    audit.log = false;
    ctl.update(
        vec![audit],
        StorageSettings::default(),
        DeviceRules::default(),
        NOW,
    );
    let d = ctl.check("E:", r"E:\a.txt", AccessKind::Read, &user(), NOW);
    assert_eq!(d.verdict, StorageVerdict::Audit);
    assert!(decision_event(&d, &m, AccessKind::Read, r"E:\a.txt", TS).is_none());
}

#[test]
fn install_deny_list_for_banned_devices() {
    let rules = DeviceRules {
        models: vec![
            ModelRule {
                vendor_id: 0x04E8,
                product_id: 0x6860,
                state: DeviceState::Banned,
                except_serials: Vec::new(),
            },
            ModelRule {
                vendor_id: 0x1111,
                product_id: 0x2222,
                state: DeviceState::Banned,
                except_serials: vec!["OK1".to_owned()],
            },
            ModelRule {
                vendor_id: 0x3333,
                product_id: 0x4444,
                state: DeviceState::Approved,
                except_serials: Vec::new(),
            },
        ],
        serials: vec![
            SerialRule {
                serial: "PHONE01".to_owned(),
                vendor_id: Some(0x18D1),
                product_id: Some(0x4EE1),
                state: DeviceState::Banned,
            },
            SerialRule {
                serial: "NOVID".to_owned(),
                vendor_id: None,
                product_id: None,
                state: DeviceState::Banned,
            },
            SerialRule {
                serial: "bad\\inject".to_owned(),
                vendor_id: Some(1),
                product_id: Some(2),
                state: DeviceState::Banned,
            },
        ],
    };
    let list = device_install_deny_list(&rules);
    assert_eq!(
        list.hardware_ids.iter().collect::<Vec<_>>(),
        ["USB\\VID_04E8&PID_6860"]
    );
    assert_eq!(
        list.instance_ids.iter().collect::<Vec<_>>(),
        ["USB\\VID_18D1&PID_4EE1\\PHONE01"]
    );
    assert_eq!(list.skipped.len(), 1);
    assert_eq!(list.skipped[0].vendor_id, 0x1111);
}

#[test]
fn read_report_throttle() {
    let mut t = ReadReportThrottle::new(2, 60, 2);
    assert!(t.admit("d1", "p", 0));
    assert!(t.admit("d1", "p", 1));
    assert!(!t.admit("d1", "p", 2));
    assert!(t.admit("d2", "p", 2));
    // Table full in this window: a new key is refused.
    assert!(!t.admit("d3", "p", 3));
    // Next window: counts reset and stale keys are evicted.
    assert!(t.admit("d1", "p", 60));
    assert!(t.admit("d3", "p", 61));
}

#[test]
fn device_fields_strip_control_characters() {
    let mut d = stick("AB\u{7}C");
    d.friendly_name = Some(String::new());
    let f = device_fields(StorageInterface::CdromDvd, &d, None);
    assert_eq!(f.serial.unwrap().as_str(), "ABC");
    assert!(f.friendly_name.is_none());
    assert_eq!(f.class, Some(DeviceClass::Optical));
    assert_eq!(f.encryption, None);
}

#[test]
fn cached_volume_revalidates_expiring_scheduled_and_user_scoped_policies() {
    let facts = FakeStorageFacts::default().with_volume("E:", usb_volume(), stick("AA11"), None);

    // 1. User-scoped Deny must NOT be bypassed by a cached volume Allow.
    let mut user_deny = StoragePolicy::extension_write_block("deny-alice-read", &[]);
    user_deny.paths.clear();
    user_deny.access = StorageAccess::Read;
    user_deny.users = vec!["S-1-5-21-1-2-3-1001".to_owned()];

    let mut ctl = StorageControl::new(
        "WS01",
        vec![user_deny],
        StorageSettings::default(),
        DeviceRules::default(),
    );
    let mounted = ctl.on_mount(&facts, "E:", NOW);
    assert!(mounted.verdict.needs_per_file);
    assert!(
        !ctl.check("E:", r"E:\secret.txt", AccessKind::Read, &user(), NOW)
            .allowed(),
        "user-scoped deny must enforce on per-file check even when mount cached Allow"
    );
    let bob = Actor {
        user: Some("S-1-5-21-1-2-3-1002".to_owned()),
        ..user()
    };
    assert!(
        ctl.check("E:", r"E:\secret.txt", AccessKind::Read, &bob, NOW)
            .allowed()
    );

    // 2. Expiring Permit must NOT stay allowed past `expires_at`.
    let mut expiring_permit = StoragePolicy::extension_write_block("temp-write", &[]);
    expiring_permit.paths.clear();
    expiring_permit.action = StorageAction::Permit;
    expiring_permit.access = StorageAccess::Write;
    expiring_permit.devices = DeviceScope::Selected(vec![DevicePattern {
        serial: Some("AA11".to_owned()),
        ..DevicePattern::default()
    }]);
    expiring_permit.expires_at = Some(PolicyTime(NOW.0 + 60));

    ctl.update(
        vec![expiring_permit],
        StorageSettings::default(),
        DeviceRules::default(),
        NOW,
    );
    assert!(ctl.mounted("E:").unwrap().verdict.needs_per_file);
    assert!(
        ctl.check(
            "E:",
            r"E:\a.txt",
            AccessKind::Write,
            &user(),
            PolicyTime(NOW.0 + 30)
        )
        .allowed()
    );
    assert!(
        !ctl.check(
            "E:",
            r"E:\a.txt",
            AccessKind::Write,
            &user(),
            PolicyTime(NOW.0 + 60)
        )
        .allowed(),
        "expired permit must fail closed without waiting for remount"
    );

    // 3. Scheduled Permit must enforce local-time window on every check.
    let mut scheduled_permit = StoragePolicy::extension_write_block("hours-write", &[]);
    scheduled_permit.paths.clear();
    scheduled_permit.action = StorageAction::Permit;
    scheduled_permit.access = StorageAccess::Write;
    scheduled_permit.devices = DeviceScope::Selected(vec![DevicePattern {
        serial: Some("AA11".to_owned()),
        ..DevicePattern::default()
    }]);
    scheduled_permit.schedule = Some(StorageSchedule {
        days: vec![Weekday::Wed],
        start_minute: 9 * 60,
        end_minute: 17 * 60,
    });

    ctl.update(
        vec![scheduled_permit],
        StorageSettings::default(),
        DeviceRules::default(),
        NOW,
    );
    assert!(ctl.mounted("E:").unwrap().verdict.needs_per_file);
    assert!(
        ctl.check_with_local_time(
            "E:",
            r"E:\a.txt",
            AccessKind::Write,
            &user(),
            NOW,
            Some(LocalTime {
                weekday: Weekday::Wed,
                minute: 10 * 60,
            }),
        )
        .allowed()
    );
    assert!(
        !ctl.check_with_local_time(
            "E:",
            r"E:\a.txt",
            AccessKind::Write,
            &user(),
            NOW,
            Some(LocalTime {
                weekday: Weekday::Wed,
                minute: 18 * 60,
            }),
        )
        .allowed()
    );
}
