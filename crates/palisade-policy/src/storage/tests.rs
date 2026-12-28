use proptest::prelude::*;

use super::*;
use crate::model::Timestamp;
use crate::scope::Weekday;

const NOW: Timestamp = Timestamp(1_800_000_000);
const VID: u16 = 0x0781;
const PID: u16 = 0x5581;

fn stick(serial: &str) -> DeviceIdentity {
    DeviceIdentity {
        vendor_id: Some(VID),
        product_id: Some(PID),
        serial: Some(serial.to_owned()),
        instance_id: Some(format!("USB\\VID_0781&PID_5581\\{serial}")),
        friendly_name: Some("Example Flash Drive".to_owned()),
    }
}

fn req(device: DeviceIdentity, access: AccessKind) -> StorageRequest {
    StorageRequest {
        interface: StorageInterface::Usb,
        device,
        virtual_override: None,
        encrypted: Some(false),
        access,
        path: Some(r"E:\report.docx".to_owned()),
        program: ProgramIdentity {
            path: Some(r"C:\Windows\explorer.exe".to_owned()),
            sha256: None,
        },
        user: Some("S-1-5-21-1-2-3-1001".to_owned()),
        computer: Some("WS01".to_owned()),
        now: NOW,
        local_time: Some(LocalTime {
            weekday: Weekday::Wed,
            minute: 10 * 60,
        }),
    }
}

fn policy(id: &str, action: StorageAction, access: StorageAccess) -> StoragePolicy {
    StoragePolicy {
        id: id.to_owned(),
        name: id.to_owned(),
        enabled: true,
        action,
        access,
        interfaces: vec![StorageInterface::AnyRemovable],
        devices: DeviceScope::All,
        programs: ProgramScope::All,
        encryption: EncryptionFilter::Any,
        paths: Vec::new(),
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

fn eval(policies: &[StoragePolicy], rules: &DeviceRules, r: &StorageRequest) -> StorageDecision {
    evaluate_storage(policies, &StorageSettings::default(), rules, r)
}

fn exe_block() -> StoragePolicy {
    StoragePolicy::extension_write_block("block-exe", &["exe", "dll", ".lnk"])
}

// ---------------------------------------------------------------------------
// Acceptance criteria
// ---------------------------------------------------------------------------

#[test]
fn unapproved_usb_stick_is_read_only_and_exe_write_is_denied() {
    let rules = DeviceRules::default();
    let policies = vec![exe_block()];
    let device = stick("AA11");

    let read = eval(&policies, &rules, &req(device.clone(), AccessKind::Read));
    assert_eq!(read.verdict, StorageVerdict::Allow);
    assert_eq!(read.device_state, DeviceState::Unapproved);

    let write = eval(&policies, &rules, &req(device.clone(), AccessKind::Write));
    assert_eq!(write.verdict, StorageVerdict::Deny);
    assert_eq!(write.reason, StorageReason::DeviceUnapproved);
    assert!(write.can_request);

    let mut exe = req(device.clone(), AccessKind::Write);
    exe.path = Some(r"E:\tools\setup.EXE".to_owned());
    let d = eval(&policies, &rules, &exe);
    assert_eq!(d.verdict, StorageVerdict::Deny);
    assert_eq!(d.reason, StorageReason::Policy("block-exe".to_owned()));

    let volume = evaluate_volume(
        &policies,
        &StorageSettings::default(),
        &rules,
        &req(device.clone(), AccessKind::Read),
    );
    assert!(volume.is_read_only());
    assert!(volume.needs_per_file, "the extension block is path-scoped");

    // Static volume-wide policy does not require per-file checks.
    let static_deny = policy("static-deny", StorageAction::Deny, StorageAccess::Read);
    let vol_static = evaluate_volume(
        &[static_deny],
        &StorageSettings::default(),
        &rules,
        &req(device.clone(), AccessKind::Read),
    );
    assert!(!vol_static.needs_per_file);

    // Expiring, scheduled, and user-scoped volume policies MUST set `needs_per_file`.
    let mut expiring = policy("expiring", StorageAction::Permit, StorageAccess::Write);
    expiring.expires_at = Some(Timestamp(NOW.0 + 300));
    assert!(
        evaluate_volume(
            &[expiring],
            &StorageSettings::default(),
            &rules,
            &req(device.clone(), AccessKind::Read),
        )
        .needs_per_file
    );

    let mut scheduled = policy("scheduled", StorageAction::Permit, StorageAccess::Write);
    scheduled.schedule = Some(StorageSchedule {
        days: vec![Weekday::Mon],
        start_minute: 9 * 60,
        end_minute: 17 * 60,
    });
    assert!(
        evaluate_volume(
            &[scheduled],
            &StorageSettings::default(),
            &rules,
            &req(device.clone(), AccessKind::Read),
        )
        .needs_per_file
    );

    let mut user_scoped = policy("user-deny", StorageAction::Deny, StorageAccess::Read);
    user_scoped.users = vec!["S-1-5-21-1-2-3-1001".to_owned()];
    assert!(
        evaluate_volume(
            &[user_scoped],
            &StorageSettings::default(),
            &rules,
            &req(device, AccessKind::Read),
        )
        .needs_per_file
    );
}

#[test]
fn extension_block_still_denies_on_approved_device() {
    let rules = DeviceRules {
        serials: vec![SerialRule {
            serial: "AA11".to_owned(),
            vendor_id: None,
            product_id: None,
            state: DeviceState::Approved,
        }],
        ..DeviceRules::default()
    };
    let mut r = req(stick("AA11"), AccessKind::Write);
    r.path = Some(r"E:\a\b\c.dll".to_owned());
    assert_eq!(
        eval(&[exe_block()], &rules, &r).verdict,
        StorageVerdict::Deny
    );
    r.path = Some(r"E:\a\b\c.txt".to_owned());
    assert_eq!(
        eval(&[exe_block()], &rules, &r).verdict,
        StorageVerdict::Allow
    );
}

#[test]
fn approved_model_with_one_banned_serial() {
    let rules = DeviceRules {
        models: vec![ModelRule {
            vendor_id: VID,
            product_id: PID,
            state: DeviceState::Approved,
            except_serials: Vec::new(),
        }],
        serials: vec![SerialRule {
            serial: "BAD1".to_owned(),
            vendor_id: Some(VID),
            product_id: Some(PID),
            state: DeviceState::Banned,
        }],
    };
    for serial in ["GOOD1", "GOOD2", "bad2"] {
        let d = eval(&[], &rules, &req(stick(serial), AccessKind::Write));
        assert_eq!(d.verdict, StorageVerdict::Allow, "{serial}");
        assert_eq!(d.device_state, DeviceState::Approved);
    }
    let d = eval(&[], &rules, &req(stick("bad1"), AccessKind::Write));
    assert_eq!(d.verdict, StorageVerdict::Deny);
    assert_eq!(d.reason, StorageReason::DeviceBanned);
    assert!(!d.can_request, "banned devices cannot be requested");
    // Execution from the banned stick is blocked too; reads are not.
    let d = eval(&[], &rules, &req(stick("BAD1"), AccessKind::Execute));
    assert_eq!(d.reason, StorageReason::DeviceBanned);
    let d = eval(&[], &rules, &req(stick("BAD1"), AccessKind::Read));
    assert_eq!(d.verdict, StorageVerdict::Allow);
}

#[test]
fn model_exception_list_falls_back_to_unapproved() {
    let rules = DeviceRules {
        models: vec![ModelRule {
            vendor_id: VID,
            product_id: PID,
            state: DeviceState::Approved,
            except_serials: ModelRule::parse_exceptions(" X1, ,TEST*"),
        }],
        serials: Vec::new(),
    };
    assert_eq!(
        rules.resolve(&stick("x1")),
        (DeviceState::Unapproved, StateSource::Model)
    );
    assert_eq!(rules.resolve(&stick("test-42")).0, DeviceState::Unapproved);
    assert_eq!(rules.resolve(&stick("prod-42")).0, DeviceState::Approved);
    // Whitespace-padded USB serials must not bypass `except_serials`.
    assert_eq!(
        rules.resolve(&stick(" x1 ")),
        (DeviceState::Unapproved, StateSource::Model)
    );
    assert_eq!(
        rules.resolve(&stick("\tTEST-42 ")).0,
        DeviceState::Unapproved
    );
    // All-whitespace serial does not match exceptions and stays covered by the model rule.
    assert_eq!(rules.resolve(&stick("   ")).0, DeviceState::Approved);
}

#[test]
fn first_match_audit_policies_cannot_shadow_enforced_denies() {
    let settings = StorageSettings {
        precedence: StoragePrecedence::FirstMatch,
        ..StorageSettings::default()
    };
    let approved_rules = DeviceRules {
        serials: vec![SerialRule {
            serial: "AA11".to_owned(),
            vendor_id: None,
            product_id: None,
            state: DeviceState::Approved,
        }],
        ..DeviceRules::default()
    };
    let mut audit_permit = policy("audit-permit", StorageAction::Permit, StorageAccess::Write);
    audit_permit.priority = 1;
    audit_permit.mode = StoragePolicyMode::Audit;
    let mut audit_deny = policy("audit-deny", StorageAction::Deny, StorageAccess::Write);
    audit_deny.priority = 2;
    audit_deny.mode = StoragePolicyMode::Audit;
    let mut enforce_deny = policy("enforce-deny", StorageAction::Deny, StorageAccess::Write);
    enforce_deny.priority = 10;
    let mut enforce_permit = policy(
        "enforce-permit",
        StorageAction::Permit,
        StorageAccess::Write,
    );
    enforce_permit.priority = 5;

    let r_usb = req(stick("AA11"), AccessKind::Write);
    let mut r_unc = req(DeviceIdentity::default(), AccessKind::Write);
    r_unc.interface = StorageInterface::Unc;
    let mut unc_audit_permit = audit_permit.clone();
    unc_audit_permit.interfaces = vec![StorageInterface::Unc];
    let mut unc_enforce_deny = enforce_deny.clone();
    unc_enforce_deny.interfaces = vec![StorageInterface::Unc];

    // Audit Permit ahead of Enforce Deny must NOT bypass Enforce Deny (USB and UNC).
    let d = evaluate_storage(
        &[audit_permit.clone(), enforce_deny.clone()],
        &settings,
        &approved_rules,
        &r_usb,
    );
    assert_eq!(d.verdict, StorageVerdict::Deny);
    assert_eq!(d.reason, StorageReason::Policy("enforce-deny".to_owned()));
    let d_unc = evaluate_storage(
        &[unc_audit_permit, unc_enforce_deny],
        &settings,
        &DeviceRules::default(),
        &r_unc,
    );
    assert_eq!(d_unc.verdict, StorageVerdict::Deny);
    assert_eq!(
        d_unc.reason,
        StorageReason::Policy("enforce-deny".to_owned())
    );

    // Audit Deny ahead of Enforce Deny must NOT downgrade Enforce Deny to Audit.
    let d = evaluate_storage(
        &[audit_deny.clone(), enforce_deny],
        &settings,
        &approved_rules,
        &r_usb,
    );
    assert_eq!(d.verdict, StorageVerdict::Deny);
    assert_eq!(d.reason, StorageReason::Policy("enforce-deny".to_owned()));

    // When no Enforce policy matched, Audit Deny wins over higher-priority Audit Permit.
    let d = evaluate_storage(
        &[audit_permit.clone(), audit_deny.clone()],
        &settings,
        &approved_rules,
        &r_usb,
    );
    assert_eq!(d.verdict, StorageVerdict::Audit);
    assert_eq!(d.reason, StorageReason::Policy("audit-deny".to_owned()));

    // An Enforce Permit ahead of no Enforce Deny decides over Audit Deny.
    let d = evaluate_storage(
        &[audit_deny, enforce_permit],
        &settings,
        &approved_rules,
        &r_usb,
    );
    assert_eq!(d.verdict, StorageVerdict::Allow);
    assert_eq!(d.reason, StorageReason::Policy("enforce-permit".to_owned()));

    // Only Audit Permit matching an approved device falls back to Allow.
    let d = evaluate_storage(&[audit_permit], &settings, &approved_rules, &r_usb);
    assert_eq!(d.verdict, StorageVerdict::Allow);
    assert_eq!(d.reason, StorageReason::Policy("audit-permit".to_owned()));
}

#[test]
fn encrypted_only_write_policy() {
    let mut permit = policy("enc-write", StorageAction::Permit, StorageAccess::Write);
    permit.encryption = EncryptionFilter::EncryptedOnly;
    permit.devices = DeviceScope::Selected(vec![DevicePattern {
        vendor_id: Some(VID),
        ..DevicePattern::default()
    }]);
    let mut deny = policy("unenc-write", StorageAction::Deny, StorageAccess::Write);
    deny.encryption = EncryptionFilter::UnencryptedOnly;
    let policies = vec![permit, deny];
    let rules = DeviceRules::default();

    let mut r = req(stick("E1"), AccessKind::Write);
    r.encrypted = Some(true);
    let d = eval(&policies, &rules, &r);
    assert_eq!(d.verdict, StorageVerdict::Allow);
    assert_eq!(d.reason, StorageReason::Policy("enc-write".to_owned()));

    r.encrypted = Some(false);
    let d = eval(&policies, &rules, &r);
    assert_eq!(d.verdict, StorageVerdict::Deny);
    assert_eq!(d.reason, StorageReason::Policy("unenc-write".to_owned()));

    // Unknown encryption state is never treated as encrypted.
    r.encrypted = None;
    assert_eq!(eval(&policies, &rules, &r).verdict, StorageVerdict::Deny);
}

fn request_for(serial: &str) -> StorageAccessRequest {
    StorageAccessRequest {
        id: "req-1".to_owned(),
        device: stick(serial),
        interface: StorageInterface::Usb,
        access: StorageAccess::ReadWrite,
        duration_secs: 3_600,
        justification: "Copy the quarterly report for the board".to_owned(),
        user: "S-1-5-21-1-2-3-1001".to_owned(),
        computer: "WS01".to_owned(),
        requested_at: NOW,
    }
}

fn approve(at: Timestamp) -> ApprovalDecision {
    ApprovalDecision {
        approver: "helpdesk@example.test".to_owned(),
        decided_at: at,
        access: None,
        duration_secs: None,
    }
}

#[test]
fn request_approve_flow_is_time_boxed() {
    let rules = DeviceRules::default();
    let mut policies = vec![exe_block()];
    let before = eval(&policies, &rules, &req(stick("AA11"), AccessKind::Write));
    assert!(before.can_request);

    let decided = Timestamp(NOW.0 + 60);
    let grant = grant_policy(&request_for("AA11"), &approve(decided)).unwrap();
    grant.validate().unwrap();
    assert_eq!(grant.expires_at, Some(Timestamp(decided.0 + 3_600)));
    policies.push(grant);

    let mut r = req(stick("AA11"), AccessKind::Write);
    r.now = Timestamp(decided.0 + 10);
    assert_eq!(eval(&policies, &rules, &r).verdict, StorageVerdict::Allow);

    // The extension block still applies inside the grant.
    let mut exe = r.clone();
    exe.path = Some(r"E:\x.exe".to_owned());
    assert_eq!(eval(&policies, &rules, &exe).verdict, StorageVerdict::Deny);

    // Other serial, other user, other computer: not covered.
    let mut other = r.clone();
    other.device = stick("AA12");
    assert_eq!(
        eval(&policies, &rules, &other).verdict,
        StorageVerdict::Deny
    );
    let mut other = r.clone();
    other.user = Some("S-1-5-21-1-2-3-1002".to_owned());
    assert_eq!(
        eval(&policies, &rules, &other).verdict,
        StorageVerdict::Deny
    );
    let mut other = r.clone();
    other.computer = Some("WS02".to_owned());
    assert_eq!(
        eval(&policies, &rules, &other).verdict,
        StorageVerdict::Deny
    );

    // One second before expiry: allowed. At expiry: denied again.
    r.now = Timestamp(decided.0 + 3_599);
    assert_eq!(eval(&policies, &rules, &r).verdict, StorageVerdict::Allow);
    r.now = Timestamp(decided.0 + 3_600);
    assert_eq!(eval(&policies, &rules, &r).verdict, StorageVerdict::Deny);

    assert_eq!(prune_expired(&mut policies, r.now), 1);
    assert_eq!(policies.len(), 1, "tenant policies are kept");
}

#[test]
fn grant_cannot_lift_a_ban() {
    let rules = DeviceRules {
        serials: vec![SerialRule {
            serial: "AA11".to_owned(),
            vendor_id: None,
            product_id: None,
            state: DeviceState::Banned,
        }],
        ..DeviceRules::default()
    };
    let grant = grant_policy(&request_for("AA11"), &approve(NOW)).unwrap();
    let d = eval(&[grant], &rules, &req(stick("AA11"), AccessKind::Write));
    assert_eq!(d.reason, StorageReason::DeviceBanned);
}

#[test]
fn optical_burn_is_blocked_when_optical_writes_are_denied() {
    let deny = StoragePolicy {
        interfaces: vec![StorageInterface::CdromDvd],
        ..policy("no-burn", StorageAction::Deny, StorageAccess::Write)
    };
    let mut r = req(DeviceIdentity::default(), AccessKind::Write);
    r.interface = StorageInterface::CdromDvd;
    r.path = None;
    let denied = !eval(&[deny], &DeviceRules::default(), &r).allowed();
    assert!(denied);

    const PASS_THROUGH_DIRECT: u32 = 0x0004_D014;
    let write10 = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    let read10 = [0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    let blank = [0xA1, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(block_pass_through(PASS_THROUGH_DIRECT, &write10, denied));
    assert!(block_pass_through(0x0004_D044, &blank, denied));
    assert!(!block_pass_through(PASS_THROUGH_DIRECT, &read10, denied));
    assert!(!block_pass_through(PASS_THROUGH_DIRECT, &write10, false));
    assert!(!block_pass_through(0x0007_0000, &write10, denied));
    assert!(!is_optical_write_cdb(&[]));
}

// ---------------------------------------------------------------------------
// Model, precedence and scopes
// ---------------------------------------------------------------------------

#[test]
fn deny_wins_over_lower_priority_permit() {
    let mut permit = policy("p", StorageAction::Permit, StorageAccess::ReadWrite);
    permit.priority = -10;
    let deny = policy("d", StorageAction::Deny, StorageAccess::Read);
    let rules = DeviceRules::default();
    let d = eval(
        &[permit.clone(), deny.clone()],
        &rules,
        &req(stick("A"), AccessKind::Read),
    );
    assert_eq!(d.reason, StorageReason::Policy("d".to_owned()));

    let settings = StorageSettings {
        precedence: StoragePrecedence::FirstMatch,
        ..StorageSettings::default()
    };
    let d = evaluate_storage(
        &[permit, deny],
        &settings,
        &rules,
        &req(stick("A"), AccessKind::Read),
    );
    assert_eq!(d.verdict, StorageVerdict::Allow);
    assert_eq!(d.reason, StorageReason::Policy("p".to_owned()));
}

#[test]
fn audit_mode_deny_is_reported_not_enforced() {
    let mut deny = policy("d", StorageAction::Deny, StorageAccess::Read);
    deny.mode = StoragePolicyMode::Audit;
    let d = eval(
        &[deny],
        &DeviceRules::default(),
        &req(stick("A"), AccessKind::Read),
    );
    assert_eq!(d.verdict, StorageVerdict::Audit);
    assert!(d.allowed());
}

#[test]
fn disabled_and_expired_policies_do_not_apply() {
    let mut deny = policy("d", StorageAction::Deny, StorageAccess::Read);
    deny.enabled = false;
    let r = req(stick("A"), AccessKind::Read);
    assert!(eval(&[deny.clone()], &DeviceRules::default(), &r).allowed());
    deny.enabled = true;
    deny.expires_at = Some(NOW);
    assert!(eval(&[deny], &DeviceRules::default(), &r).allowed());
}

#[test]
fn shipped_defaults_are_disabled_and_valid() {
    let defaults = default_policies();
    assert!(defaults.iter().all(|p| !p.enabled));
    for p in &defaults {
        p.validate().unwrap();
    }
    let mut enabled = defaults;
    for p in &mut enabled {
        p.enabled = true;
    }
    let mut r = req(DeviceIdentity::default(), AccessKind::Write);
    r.interface = StorageInterface::Unc;
    r.path = Some(r"\\fileserver\ADMIN$\x.exe".to_owned());
    let d = eval(&enabled, &DeviceRules::default(), &r);
    assert_eq!(
        d.reason,
        StorageReason::Policy("default-deny-admin-shares".to_owned())
    );
    r.path = Some(r"\\fileserver\c$\Windows\x.dll".to_owned());
    assert!(!eval(&enabled, &DeviceRules::default(), &r).allowed());
    r.path = Some(r"\\fileserver\share\x.txt".to_owned());
    assert!(eval(&enabled, &DeviceRules::default(), &r).allowed());
}

#[test]
fn network_and_fixed_disks_skip_device_state_rules() {
    for iface in [StorageInterface::Unc, StorageInterface::LocalFixed] {
        let mut r = req(stick("A"), AccessKind::Write);
        r.interface = iface;
        let d = eval(&[], &DeviceRules::default(), &r);
        assert!(d.allowed(), "{iface:?}");
        assert_eq!(d.device_state, DeviceState::Approved);
    }
}

#[test]
fn virtual_disk_treatment_and_override() {
    let deny = policy("d", StorageAction::Deny, StorageAccess::Write);
    let mut r = req(DeviceIdentity::default(), AccessKind::Write);
    r.interface = StorageInterface::VirtualDisk;
    // Default: fixed, so `any_removable` and unapproved rules do not apply.
    assert!(eval(std::slice::from_ref(&deny), &DeviceRules::default(), &r).allowed());
    let fixed_deny = StoragePolicy {
        interfaces: vec![StorageInterface::LocalFixed],
        ..deny.clone()
    };
    assert!(!eval(&[fixed_deny], &DeviceRules::default(), &r).allowed());
    // Per-device override.
    r.virtual_override = Some(VirtualDiskTreatment::Removable);
    assert!(!eval(std::slice::from_ref(&deny), &DeviceRules::default(), &r).allowed());
    // Tenant setting.
    r.virtual_override = None;
    let settings = StorageSettings {
        treat_virtual_disks_as: VirtualDiskTreatment::Removable,
        ..StorageSettings::default()
    };
    assert!(!evaluate_storage(&[], &settings, &DeviceRules::default(), &r).allowed());
}

#[test]
fn program_user_computer_scopes() {
    let mut permit = policy("p", StorageAction::Permit, StorageAccess::Write);
    permit.devices = DeviceScope::Selected(vec![DevicePattern {
        serial: Some("AA*".to_owned()),
        ..DevicePattern::default()
    }]);
    permit.programs = ProgramScope::Selected(vec![ProgramPattern {
        path: Some(r"C:\Program Files\Backup\*.exe".to_owned()),
        sha256: None,
    }]);
    permit.users = vec!["s-1-5-21-1-2-3-1001".to_owned()];
    let rules = DeviceRules::default();
    let mut r = req(stick("AA11"), AccessKind::Write);
    assert!(!eval(&[permit.clone()], &rules, &r).allowed());
    r.program.path = Some(r"c:\program files\backup\agent.exe".to_owned());
    assert!(eval(&[permit.clone()], &rules, &r).allowed());
    r.user = Some("S-1-5-21-1-2-3-9999".to_owned());
    assert!(!eval(&[permit.clone()], &rules, &r).allowed());
    r.user = None;
    assert!(!eval(&[permit], &rules, &r).allowed());
}

#[test]
fn volume_wide_permit_without_device_selection_does_not_lift_unapproved() {
    let permit = policy("p", StorageAction::Permit, StorageAccess::ReadWrite);
    let d = eval(
        &[permit],
        &DeviceRules::default(),
        &req(stick("A"), AccessKind::Write),
    );
    assert_eq!(d.reason, StorageReason::DeviceUnapproved);
}

#[test]
fn settings_can_turn_off_device_state_blocks() {
    let settings = StorageSettings {
        block_write_unapproved: false,
        block_execute_unapproved: false,
        ..StorageSettings::default()
    };
    for access in [AccessKind::Write, AccessKind::Execute] {
        let d = evaluate_storage(
            &[],
            &settings,
            &DeviceRules::default(),
            &req(stick("A"), access),
        );
        assert!(d.allowed());
    }
    let d = evaluate_storage(
        &[],
        &StorageSettings::default(),
        &DeviceRules::default(),
        &req(stick("A"), AccessKind::Execute),
    );
    assert_eq!(d.reason, StorageReason::DeviceUnapproved);
}

#[test]
fn read_reporting_is_off_by_default() {
    let r = req(stick("A"), AccessKind::Read);
    assert!(!eval(&[], &DeviceRules::default(), &r).report_read);
    let settings = StorageSettings {
        report_reads: true,
        ..StorageSettings::default()
    };
    assert!(evaluate_storage(&[], &settings, &DeviceRules::default(), &r).report_read);
}

#[test]
fn hide_denied_listing_only_on_deny() {
    let mut deny = policy("d", StorageAction::Deny, StorageAccess::Read);
    deny.hide_denied_listing = true;
    deny.allow_request = true;
    let d = eval(
        &[deny],
        &DeviceRules::default(),
        &req(stick("A"), AccessKind::Read),
    );
    assert!(d.hide_listing);
    assert!(d.can_request);
}

#[test]
fn schedule_windows_and_unknown_time() {
    let mut permit = policy("p", StorageAction::Permit, StorageAccess::Write);
    permit.devices = DeviceScope::Selected(vec![DevicePattern {
        vendor_id: Some(VID),
        ..DevicePattern::default()
    }]);
    permit.schedule = Some(StorageSchedule {
        days: vec![
            Weekday::Mon,
            Weekday::Tue,
            Weekday::Wed,
            Weekday::Thu,
            Weekday::Fri,
        ],
        start_minute: 9 * 60,
        end_minute: 17 * 60,
    });
    let rules = DeviceRules::default();
    let mut r = req(stick("A"), AccessKind::Write);
    assert!(eval(&[permit.clone()], &rules, &r).allowed());
    r.local_time = Some(LocalTime {
        weekday: Weekday::Sat,
        minute: 10 * 60,
    });
    assert!(!eval(&[permit.clone()], &rules, &r).allowed());
    r.local_time = None;
    assert!(
        !eval(&[permit], &rules, &r).allowed(),
        "unknown time never widens"
    );

    let night = StorageSchedule {
        days: vec![Weekday::Fri],
        start_minute: 22 * 60,
        end_minute: 2 * 60,
    };
    let at = |weekday, minute| night.is_open(LocalTime { weekday, minute });
    assert!(at(Weekday::Fri, 23 * 60));
    assert!(at(Weekday::Sat, 60));
    assert!(!at(Weekday::Sat, 23 * 60));
    assert!(!at(Weekday::Fri, 60));
}

#[test]
fn validation_rejects_bad_policies() {
    let ok = policy("p", StorageAction::Permit, StorageAccess::Read);
    ok.validate().unwrap();
    let cases: Vec<(StoragePolicy, StoragePolicyError)> = vec![
        (
            StoragePolicy {
                id: " ".to_owned(),
                ..ok.clone()
            },
            StoragePolicyError::BadText("id"),
        ),
        (
            StoragePolicy {
                interfaces: Vec::new(),
                ..ok.clone()
            },
            StoragePolicyError::NoInterfaces,
        ),
        (
            StoragePolicy {
                devices: DeviceScope::Selected(Vec::new()),
                ..ok.clone()
            },
            StoragePolicyError::EmptySelection("devices"),
        ),
        (
            StoragePolicy {
                devices: DeviceScope::Selected(vec![DevicePattern::default()]),
                ..ok.clone()
            },
            StoragePolicyError::EmptyPattern("devices"),
        ),
        (
            StoragePolicy {
                programs: ProgramScope::Selected(vec![ProgramPattern::default()]),
                ..ok.clone()
            },
            StoragePolicyError::EmptyPattern("programs"),
        ),
        (
            StoragePolicy {
                paths: vec!["*".to_owned(); MAX_LIST + 1],
                ..ok.clone()
            },
            StoragePolicyError::TooMany("paths"),
        ),
        (
            StoragePolicy {
                schedule: Some(StorageSchedule {
                    days: Vec::new(),
                    start_minute: 60,
                    end_minute: 60,
                }),
                ..ok.clone()
            },
            StoragePolicyError::BadSchedule,
        ),
        (
            StoragePolicy {
                schedule: Some(StorageSchedule {
                    days: Vec::new(),
                    start_minute: 1440,
                    end_minute: 60,
                }),
                ..ok
            },
            StoragePolicyError::BadSchedule,
        ),
    ];
    for (p, want) in cases {
        assert_eq!(p.validate(), Err(want.clone()), "{want}");
    }
}

const MAX_LIST: usize = model::MAX_STORAGE_LIST;

#[test]
fn policy_json_round_trip_and_wire_shape() {
    let mut p = exe_block();
    p.devices = DeviceScope::Selected(vec![DevicePattern {
        vendor_id: Some(VID),
        product_id: Some(PID),
        serial: Some("AA*".to_owned()),
        ..DevicePattern::default()
    }]);
    p.expires_at = Some(NOW);
    let json = serde_json::to_value(&p).unwrap();
    assert_eq!(json["action"], "deny");
    assert_eq!(json["access"], "write");
    assert_eq!(json["interfaces"][0], "any_removable");
    assert_eq!(json["devices"]["selected"][0]["vendor_id"], VID);
    assert_eq!(json["expires_at"], "2027-01-15T08:00:00Z");
    let back: StoragePolicy = serde_json::from_value(json).unwrap();
    assert_eq!(back, p);

    let minimal: StoragePolicy = serde_json::from_value(serde_json::json!({
        "id": "x", "name": "x", "action": "permit", "access": "read_write",
        "interfaces": ["usb", "mtp_wpd", "bluetooth_file_transfer"]
    }))
    .unwrap();
    assert!(minimal.enabled && minimal.log && !minimal.allow_request);
    assert_eq!(minimal.devices, DeviceScope::All);
    assert!(
        serde_json::from_value::<StoragePolicy>(serde_json::json!({
            "id": "x", "name": "x", "action": "permit", "access": "read",
            "interfaces": ["usb"], "surprise": 1
        }))
        .is_err()
    );
    let settings: StorageSettings = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(settings, StorageSettings::default());
}

#[test]
fn block_message_template() {
    let s = StorageSettings::default();
    assert_eq!(
        s.render_block_message("Example Flash Drive", AccessKind::Write),
        "Your organisation does not allow write access to Example Flash Drive."
    );
    let s = StorageSettings {
        block_message: "{device}\n{access}".to_owned(),
        ..StorageSettings::default()
    };
    assert_eq!(s.render_block_message("D", AccessKind::Execute), "Dexecute");
}

#[test]
fn hardware_id_and_device_key() {
    assert_eq!(
        stick("A").hardware_id().as_deref(),
        Some("USB\\VID_0781&PID_5581")
    );
    assert_eq!(DeviceIdentity::default().hardware_id(), None);
    assert_eq!(device_key(&stick(" Ab1 ")), "0781:5581:ab1");
    let no_serial = DeviceIdentity {
        instance_id: Some("SWD\\WPDBUSENUM\\X".to_owned()),
        ..DeviceIdentity::default()
    };
    assert_eq!(device_key(&no_serial), "instance:swd\\wpdbusenum\\x");
    assert_eq!(device_key(&DeviceIdentity::default()), "----:----:");
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

#[test]
fn approvals_reject_bad_requests_and_widening() {
    let mut r = request_for("AA11");
    r.device.serial = None;
    assert_eq!(
        grant_policy(&r, &approve(NOW)),
        Err(ApprovalError::NoSerial)
    );

    let mut r = request_for("AA11");
    r.access = StorageAccess::Execute;
    assert_eq!(r.validate(), Err(ApprovalError::ExecuteNotGrantable));

    let mut r = request_for("AA11");
    r.duration_secs = MAX_GRANT_SECS + 1;
    assert_eq!(r.validate(), Err(ApprovalError::BadDuration));
    r.duration_secs = MIN_GRANT_SECS - 1;
    assert_eq!(r.validate(), Err(ApprovalError::BadDuration));

    let mut r = request_for("AA11");
    r.justification = String::new();
    assert_eq!(r.validate(), Err(ApprovalError::BadText("justification")));

    let mut r = request_for("AA11");
    r.access = StorageAccess::Read;
    let mut d = approve(NOW);
    d.access = Some(StorageAccess::ReadWrite);
    assert_eq!(grant_policy(&r, &d), Err(ApprovalError::Widened));
    let mut d = approve(NOW);
    d.duration_secs = Some(r.duration_secs + 1);
    assert_eq!(grant_policy(&r, &d), Err(ApprovalError::Widened));

    // Narrowing is fine.
    let r = request_for("AA11");
    let mut d = approve(NOW);
    d.access = Some(StorageAccess::Read);
    d.duration_secs = Some(MIN_GRANT_SECS);
    let p = grant_policy(&r, &d).unwrap();
    assert_eq!(p.access, StorageAccess::Read);
    assert_eq!(p.expires_at, Some(Timestamp(NOW.0 + MIN_GRANT_SECS)));
    assert_eq!(p.priority, GRANT_PRIORITY);

    let mut d = approve(Timestamp(253_402_300_000));
    d.duration_secs = Some(MAX_GRANT_SECS);
    let mut r = request_for("AA11");
    r.duration_secs = MAX_GRANT_SECS;
    assert_eq!(grant_policy(&r, &d), Err(ApprovalError::BadExpiry));
}

#[test]
fn grant_serial_rejects_wildcards_and_controls_and_matches_literally() {
    for bad in [
        "A*",
        "????????",
        "SN?1",
        "SN\x001",
        "SN\n1",
        "SN\u{202e}1",
        &"X".repeat(model::MAX_STORAGE_TEXT + 1),
    ] {
        assert_eq!(
            request_for(bad).validate(),
            Err(ApprovalError::BadSerial),
            "{bad:?}"
        );
        assert_eq!(
            grant_policy(&request_for(bad), &approve(NOW)),
            Err(ApprovalError::BadSerial),
            "{bad:?}"
        );
    }

    // Valid serials are trimmed and flagged `exact_serial: true` on the grant.
    let grant = grant_policy(&request_for(" AA11 "), &approve(NOW)).unwrap();
    let DeviceScope::Selected(patterns) = &grant.devices else {
        panic!("expected selected device scope");
    };
    assert!(patterns[0].exact_serial);
    assert_eq!(patterns[0].serial.as_deref(), Some("AA11"));
    let json = serde_json::to_value(&grant).unwrap();
    assert_eq!(json["devices"]["selected"][0]["exact_serial"], true);
    let round_trip: StoragePolicy = serde_json::from_value(json).unwrap();
    assert_eq!(round_trip, grant);

    // Defense in depth: even a hand-crafted `exact_serial: true` pattern with `*` or `?`
    // matches only the literal trimmed serial, never arbitrary other devices.
    let literal_q = DevicePattern {
        vendor_id: Some(VID),
        product_id: Some(PID),
        serial: Some("????????".to_owned()),
        exact_serial: true,
        ..DevicePattern::default()
    };
    assert!(literal_q.matches(&stick("????????")));
    assert!(literal_q.matches(&stick(" ???????? ")));
    assert!(!literal_q.matches(&stick("12345678")));
    assert!(!literal_q.matches(&stick("   ")));

    let literal_star = DevicePattern {
        serial: Some("A*".to_owned()),
        exact_serial: true,
        ..DevicePattern::default()
    };
    assert!(literal_star.matches(&stick("a*")));
    assert!(!literal_star.matches(&stick("ABCDEF")));
    assert!(!literal_star.matches(&DeviceIdentity::default()));
}

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

fn attach(serial: &str, computer: &str, at: i64) -> AttachReport {
    AttachReport {
        identity: stick(serial),
        vendor: Some("Example".to_owned()),
        product: Some("Flash Drive".to_owned()),
        interface: StorageInterface::Usb,
        capacity_bytes: Some(32 << 30),
        file_system: Some("exFAT".to_owned()),
        computer: computer.to_owned(),
        user: Some("S-1-5-21-1-2-3-1001".to_owned()),
        volume: Some("E:".to_owned()),
        encrypted: Some(false),
        at: Timestamp(at),
    }
}

#[test]
fn catalogue_tracks_inventory_and_history() {
    let mut cat = DeviceCatalogue::new();
    let key = cat.record_attach(attach("AA11", "WS01", 100));
    cat.record_attach(attach("AA11", "WS02", 300));
    assert!(cat.record_detach("WS01", &stick("AA11"), Timestamp(200)));
    assert!(
        !cat.record_detach("WS01", &stick("AA11"), Timestamp(210)),
        "already closed"
    );
    assert!(!cat.record_detach("WS09", &stick("AA11"), Timestamp(210)));

    let entry = cat.entry(&key).unwrap();
    assert_eq!(entry.first_seen, Timestamp(100));
    assert_eq!(entry.last_seen, Timestamp(300));
    assert_eq!(
        entry
            .computers
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["WS01", "WS02"]
    );
    assert_eq!(cat.by_serial("aa11").count(), 1);
    assert_eq!(cat.entries().count(), 1);

    let h: Vec<_> = cat.history("WS01").collect();
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].attached_at, Timestamp(100));
    assert_eq!(h[0].detached_at, Some(Timestamp(200)));
    assert_eq!(h[0].volume.as_deref(), Some("E:"));
    let h: Vec<_> = cat.history("WS02").collect();
    assert_eq!(h[0].detached_at, None);
}

#[test]
fn detach_before_attach_time_is_clamped() {
    let mut cat = DeviceCatalogue::new();
    cat.record_attach(attach("AA11", "WS01", 500));
    assert!(cat.record_detach("WS01", &stick("AA11"), Timestamp(400)));
    let h: Vec<_> = cat.history("WS01").collect();
    assert_eq!(h[0].detached_at, Some(Timestamp(500)));
}

#[test]
fn attach_history_is_bounded() {
    let mut cat = DeviceCatalogue::new();
    let total = catalogue::MAX_ATTACH_HISTORY + 5;
    for i in 0..total {
        cat.record_attach(attach("AA11", "WS01", i64::try_from(i).unwrap()));
    }
    let h: Vec<_> = cat.history("WS01").collect();
    assert_eq!(h.len(), catalogue::MAX_ATTACH_HISTORY);
    assert_eq!(h[0].attached_at, Timestamp(5));
}

// ---------------------------------------------------------------------------
// Edge cases: errors, wraps and bounds
// ---------------------------------------------------------------------------

#[test]
fn access_kind_names() {
    assert_eq!(AccessKind::Read.as_str(), "read");
    assert_eq!(AccessKind::Write.as_str(), "write");
    assert_eq!(AccessKind::Execute.as_str(), "execute");
}

#[test]
fn empty_patterns_match_nothing_and_hashes_ignore_case() {
    assert!(!DevicePattern::default().matches(&stick("A")));
    let program = ProgramIdentity {
        path: Some(r"C:\Tools\burn.exe".to_owned()),
        sha256: Some("ABCDEF".to_owned()),
    };
    assert!(!ProgramPattern::default().matches(&program));
    let by_hash = ProgramPattern {
        path: None,
        sha256: Some("abcdef".to_owned()),
    };
    assert!(by_hash.matches(&program));
    assert!(!by_hash.matches(&ProgramIdentity::default()));
}

#[test]
fn overnight_window_belongs_to_the_day_it_opened_on_every_weekday() {
    let week = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];
    for (i, &opened) in week.iter().enumerate() {
        let next = week[(i + 1) % week.len()];
        let night = StorageSchedule {
            days: vec![opened],
            start_minute: 22 * 60,
            end_minute: 2 * 60,
        };
        let early = |weekday| {
            night.is_open(LocalTime {
                weekday,
                minute: 60,
            })
        };
        assert!(early(next), "{opened:?} night runs into {next:?}");
        assert!(
            !early(opened),
            "{opened:?} early morning is the previous night"
        );
    }
}

#[test]
fn validation_rejects_remaining_bad_shapes() {
    let ok = policy("p", StorageAction::Permit, StorageAccess::Read);
    let program = ProgramPattern {
        path: Some(r"C:\Tools\*.exe".to_owned()),
        sha256: None,
    };
    let device = DevicePattern {
        vendor_id: Some(VID),
        ..DevicePattern::default()
    };
    let cases: Vec<(StoragePolicy, StoragePolicyError)> = vec![
        (
            StoragePolicy {
                name: "x".repeat(model::MAX_STORAGE_TEXT + 1),
                ..ok.clone()
            },
            StoragePolicyError::BadText("name"),
        ),
        (
            StoragePolicy {
                users: vec!["  ".to_owned()],
                ..ok.clone()
            },
            StoragePolicyError::BadText("users"),
        ),
        (
            StoragePolicy {
                devices: DeviceScope::Selected(vec![device; MAX_LIST + 1]),
                ..ok.clone()
            },
            StoragePolicyError::TooMany("devices"),
        ),
        (
            StoragePolicy {
                programs: ProgramScope::Selected(Vec::new()),
                ..ok.clone()
            },
            StoragePolicyError::EmptySelection("programs"),
        ),
        (
            StoragePolicy {
                programs: ProgramScope::Selected(vec![program.clone(); MAX_LIST + 1]),
                ..ok.clone()
            },
            StoragePolicyError::TooMany("programs"),
        ),
    ];
    for (p, want) in cases {
        assert_eq!(p.validate(), Err(want.clone()), "{want}");
    }
    StoragePolicy {
        programs: ProgramScope::Selected(vec![program]),
        ..ok
    }
    .validate()
    .unwrap();
}

#[test]
fn policy_error_messages() {
    let cases = [
        (
            StoragePolicyError::BadText("id"),
            "`id` is empty or too long",
        ),
        (
            StoragePolicyError::NoInterfaces,
            "`interfaces` must name at least one interface",
        ),
        (
            StoragePolicyError::TooMany("paths"),
            "`paths` has more than 256 entries",
        ),
        (
            StoragePolicyError::EmptyPattern("devices"),
            "a `devices` pattern sets no field",
        ),
        (
            StoragePolicyError::EmptySelection("programs"),
            "`programs` selects nothing",
        ),
        (
            StoragePolicyError::BadSchedule,
            "`schedule` is empty or out of range",
        ),
    ];
    for (err, want) in cases {
        assert_eq!(err.to_string(), want);
        let _: &dyn std::error::Error = &err;
    }
}

#[test]
fn approval_error_messages() {
    let cases = [
        (
            ApprovalError::NoSerial,
            "the device reports no serial number",
        ),
        (
            ApprovalError::BadSerial,
            "the device serial is too long or contains disallowed characters",
        ),
        (
            ApprovalError::BadText("approver"),
            "`approver` is empty or too long",
        ),
        (
            ApprovalError::BadDuration,
            "duration must be between 300 and 2592000 seconds",
        ),
        (
            ApprovalError::ExecuteNotGrantable,
            "execute access is not granted through storage requests",
        ),
        (
            ApprovalError::Widened,
            "an approval may narrow a request but not widen it",
        ),
        (ApprovalError::BadExpiry, "the expiry is out of range"),
    ];
    for (err, want) in cases {
        assert_eq!(err.to_string(), want);
        let _: &dyn std::error::Error = &err;
    }
}

#[test]
fn approver_and_granted_duration_are_checked() {
    let r = request_for("AA11");
    let mut d = approve(NOW);
    d.approver = " ".to_owned();
    assert_eq!(
        grant_policy(&r, &d),
        Err(ApprovalError::BadText("approver"))
    );
    let mut d = approve(NOW);
    d.duration_secs = Some(MIN_GRANT_SECS - 1);
    assert_eq!(grant_policy(&r, &d), Err(ApprovalError::BadDuration));
}

#[test]
fn request_covers_matches_the_asked_access() {
    use approval::request_covers;
    assert!(request_covers(StorageAccess::ReadWrite, AccessKind::Write));
    assert!(request_covers(StorageAccess::Read, AccessKind::Read));
    assert!(!request_covers(StorageAccess::Read, AccessKind::Write));
}

#[test]
fn prune_expired_drops_only_expired_grants() {
    let grant = grant_policy(&request_for("AA11"), &approve(NOW)).unwrap();
    let expiry = grant.expires_at.unwrap();
    let mut hand_made = policy("manual", StorageAction::Permit, StorageAccess::Read);
    hand_made.expires_at = Some(NOW);
    let mut policies = vec![grant, hand_made, exe_block()];

    assert_eq!(prune_expired(&mut policies, NOW), 0);
    assert_eq!(policies.len(), 3);
    assert_eq!(prune_expired(&mut policies, expiry), 1);
    assert_eq!(
        policies.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["manual", "block-exe"],
        "only `grant:` policies are pruned"
    );
}

#[test]
fn audited_deny_still_applies_device_state_rules() {
    let mut deny = policy("d", StorageAction::Deny, StorageAccess::Write);
    deny.mode = StoragePolicyMode::Audit;
    let d = eval(
        &[deny],
        &DeviceRules::default(),
        &req(stick("A"), AccessKind::Write),
    );
    assert_eq!(d.verdict, StorageVerdict::Deny);
    assert_eq!(d.reason, StorageReason::DeviceUnapproved);
}

#[test]
fn every_pass_through_code_is_recognised() {
    let write10 = [0x2A, 0, 0, 0, 0, 0, 0, 0, 1, 0];
    for code in [0x0004_D004, 0x0004_D014, 0x0004_D040, 0x0004_D044] {
        assert!(block_pass_through(code, &write10, true), "{code:#x}");
    }
}

#[test]
fn computers_per_device_are_capped() {
    let mut cat = DeviceCatalogue::new();
    let cap = catalogue::MAX_COMPUTERS_PER_DEVICE;
    let mut key = String::new();
    for i in 0..=cap {
        key = cat.record_attach(attach("AA11", &format!("WS{i:04}"), 100));
    }
    let entry = cat.entry(&key).unwrap();
    assert_eq!(entry.computers.len(), cap);
    assert!(!entry.computers.contains(&format!("WS{cap:04}")));

    // A computer already listed is still recorded once the cap is reached.
    cat.record_attach(attach("AA11", "WS0000", 200));
    let entry = cat.entry(&key).unwrap();
    assert_eq!(entry.computers.len(), cap);
    assert_eq!(entry.last_seen, Timestamp(200));
}

#[test]
fn detaching_an_unknown_device_changes_nothing() {
    let mut cat = DeviceCatalogue::new();
    cat.record_attach(attach("AA11", "WS01", 100));
    assert!(!cat.record_detach("WS01", &stick("ZZ99"), Timestamp(200)));
    assert_eq!(cat.entries().count(), 1);
    let h: Vec<_> = cat.history("WS01").collect();
    assert_eq!(h[0].detached_at, None);
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

fn any_access() -> impl Strategy<Value = AccessKind> {
    prop_oneof![
        Just(AccessKind::Read),
        Just(AccessKind::Write),
        Just(AccessKind::Execute)
    ]
}

fn any_state() -> impl Strategy<Value = DeviceState> {
    prop_oneof![
        Just(DeviceState::Unapproved),
        Just(DeviceState::Acknowledged),
        Just(DeviceState::Approved),
        Just(DeviceState::Banned)
    ]
}

fn any_storage_access() -> impl Strategy<Value = StorageAccess> {
    prop_oneof![
        Just(StorageAccess::Read),
        Just(StorageAccess::Write),
        Just(StorageAccess::ReadWrite),
        Just(StorageAccess::Execute)
    ]
}

proptest! {
    /// A banned device is never written to or executed from, whatever
    /// permits or grants exist.
    #[test]
    fn banned_never_writes_or_executes(
        serial in "[A-Z0-9]{1,12}",
        access in prop_oneof![Just(AccessKind::Write), Just(AccessKind::Execute)],
        grant_access in any_storage_access(),
        priority in -2000i32..2000,
    ) {
        let rules = DeviceRules {
            serials: vec![SerialRule {
                serial: serial.clone(),
                vendor_id: None,
                product_id: None,
                state: DeviceState::Banned,
            }],
            ..DeviceRules::default()
        };
        let mut permit = policy("p", StorageAction::Permit, grant_access);
        permit.priority = priority;
        permit.devices = DeviceScope::Selected(vec![DevicePattern {
            serial: Some(serial.clone()),
            ..DevicePattern::default()
        }]);
        for precedence in [StoragePrecedence::DenyWins, StoragePrecedence::FirstMatch] {
            let settings = StorageSettings { precedence, ..StorageSettings::default() };
            let d = evaluate_storage(&[permit.clone()], &settings, &rules, &req(stick(&serial), access));
            prop_assert_eq!(d.verdict, StorageVerdict::Deny);
        }
    }

    /// Under `deny_wins`, adding a permit policy never turns a deny into an allow
    /// unless it is a device-scoped permit and the deny came from the
    /// unapproved-device rule.
    #[test]
    fn deny_wins_is_monotonic(
        access in any_access(),
        state in any_state(),
        deny_access in any_storage_access(),
        permit_access in any_storage_access(),
        p1 in -100i32..100,
        p2 in -100i32..100,
    ) {
        let rules = DeviceRules {
            serials: vec![SerialRule {
                serial: "S".to_owned(),
                vendor_id: None,
                product_id: None,
                state,
            }],
            ..DeviceRules::default()
        };
        let mut deny = policy("d", StorageAction::Deny, deny_access);
        deny.priority = p1;
        let mut permit = policy("p", StorageAction::Permit, permit_access);
        permit.priority = p2;
        let r = req(stick("S"), access);
        let before = eval(&[deny.clone()], &rules, &r);
        let after = eval(&[deny, permit], &rules, &r);
        if !before.allowed() {
            prop_assert!(!after.allowed());
        }
    }

    /// Reads are never blocked by device-state rules alone.
    #[test]
    fn reads_never_blocked_by_state(state in any_state(), serial in "[A-Z0-9]{1,8}") {
        let rules = DeviceRules {
            serials: vec![SerialRule {
                serial: serial.clone(),
                vendor_id: None,
                product_id: None,
                state,
            }],
            ..DeviceRules::default()
        };
        prop_assert!(eval(&[], &rules, &req(stick(&serial), AccessKind::Read)).allowed());
    }

    /// A device pattern pinned to one serial never matches another serial.
    #[test]
    fn serial_pattern_is_exact(a in "[A-Z0-9]{1,10}", b in "[A-Z0-9]{1,10}") {
        let p = DevicePattern { serial: Some(a.clone()), ..DevicePattern::default() };
        prop_assert_eq!(p.matches(&stick(&b)), a.eq_ignore_ascii_case(&b));
    }

    /// A grant never outlives its expiry.
    #[test]
    fn grant_expires(duration in MIN_GRANT_SECS..=MAX_GRANT_SECS, offset in 0i64..(2 * MAX_GRANT_SECS)) {
        let mut request = request_for("AA11");
        request.duration_secs = duration;
        let grant = grant_policy(&request, &approve(NOW)).unwrap();
        let mut r = req(stick("AA11"), AccessKind::Write);
        r.now = Timestamp(NOW.0 + offset);
        let allowed = eval(&[grant], &DeviceRules::default(), &r).allowed();
        prop_assert_eq!(allowed, offset < duration);
    }

    /// Any CDB whose opcode is not a write opcode is never blocked.
    #[test]
    fn non_write_cdbs_pass(cdb in proptest::collection::vec(any::<u8>(), 0..16)) {
        let blocked = block_pass_through(0x0004_D004, &cdb, true);
        prop_assert_eq!(blocked, cdb.first().is_some_and(|op| optical::OPTICAL_WRITE_OPCODES.contains(op)));
    }
}
