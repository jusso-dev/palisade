//! Unit tests for `palisade_core::token`.

use alloc::collections::BTreeSet;
use alloc::string::ToString;
use alloc::vec;

use crate::Guid;
use crate::Uuid7;

use super::*;

#[test]
fn privilege_catalogue_is_complete_and_aligned() {
    assert_eq!(WindowsPrivilege::ALL.len(), 35);
    assert_eq!(WindowsPrivilege::CATALOGUE.len(), 35);

    let mut seen_names = BTreeSet::new();
    for (idx, &priv_item) in WindowsPrivilege::ALL.iter().enumerate() {
        assert_eq!(priv_item as usize, idx);
        let doc = priv_item.doc();
        assert_eq!(doc.privilege, priv_item);
        assert!(doc.os_name.starts_with("Se"));
        assert!(doc.os_name.ends_with("Privilege"));
        assert!(!doc.summary.is_empty());
        assert!(!doc.rationale.is_empty());
        assert!(seen_names.insert(doc.os_name));

        // Round-trip Display <-> FromStr
        let parsed: WindowsPrivilege = priv_item.to_string().parse().unwrap();
        assert_eq!(parsed, priv_item);
        assert_eq!(priv_item.as_str(), doc.os_name);
    }

    assert!("SeNotARealPrivilege".parse::<WindowsPrivilege>().is_err());
}

#[test]
fn high_risk_privilege_set_matches_specification() {
    assert_eq!(WindowsPrivilege::HIGH_RISK.len(), 11);
    let expected: BTreeSet<WindowsPrivilege> = [
        WindowsPrivilege::SeDebugPrivilege,
        WindowsPrivilege::SeLoadDriverPrivilege,
        WindowsPrivilege::SeTcbPrivilege,
        WindowsPrivilege::SeCreateTokenPrivilege,
        WindowsPrivilege::SeAssignPrimaryTokenPrivilege,
        WindowsPrivilege::SeImpersonatePrivilege,
        WindowsPrivilege::SeTakeOwnershipPrivilege,
        WindowsPrivilege::SeRestorePrivilege,
        WindowsPrivilege::SeBackupPrivilege,
        WindowsPrivilege::SeManageVolumePrivilege,
        WindowsPrivilege::SeRelabelPrivilege,
    ]
    .into_iter()
    .collect();

    let from_catalogue: BTreeSet<WindowsPrivilege> = WindowsPrivilege::ALL
        .into_iter()
        .filter(|p| p.is_high_risk())
        .collect();
    let from_const: BTreeSet<WindowsPrivilege> = WindowsPrivilege::HIGH_RISK.into_iter().collect();

    assert_eq!(from_const, expected);
    assert_eq!(from_catalogue, expected);
    assert_eq!(PrivilegeRisk::Low.as_str(), "low");
    assert_eq!(PrivilegeRisk::Medium.as_str(), "medium");
    assert_eq!(PrivilegeRisk::High.as_str(), "high");
    assert_eq!(PrivilegeRisk::High.to_string(), "high");
}

#[test]
fn privilege_state_and_policy_helpers() {
    for state in PrivilegeState::ALL {
        let parsed: PrivilegeState = state.to_string().parse().unwrap();
        assert_eq!(parsed, state);
    }
    assert!("invalid".parse::<PrivilegeState>().is_err());

    let policy = PrivilegePolicy::new()
        .clear_all_first()
        .with(
            WindowsPrivilege::SeChangeNotifyPrivilege,
            PrivilegeState::Enabled,
        )
        .with(
            WindowsPrivilege::SeShutdownPrivilege,
            PrivilegeState::Disabled,
        )
        .with(WindowsPrivilege::SeDebugPrivilege, PrivilegeState::Removed);

    assert!(policy.clear_all_first);
    assert_eq!(
        policy.state_for(WindowsPrivilege::SeChangeNotifyPrivilege),
        PrivilegeState::Enabled
    );
    assert_eq!(
        policy.state_for(WindowsPrivilege::SeShutdownPrivilege),
        PrivilegeState::Disabled
    );
    assert_eq!(
        policy.state_for(WindowsPrivilege::SeDebugPrivilege),
        PrivilegeState::Removed
    );
    assert_eq!(
        policy.state_for(WindowsPrivilege::SeTimeZonePrivilege),
        PrivilegeState::NoChange
    );
}

#[test]
fn token_profile_id_and_base_round_trip() {
    let id = TokenProfileId::parse_const("a1000000-0000-4000-8000-000000000001");
    assert_eq!(id.to_string(), "a1000000-0000-4000-8000-000000000001");
    assert_eq!(
        "a1000000-0000-4000-8000-000000000001"
            .parse::<TokenProfileId>()
            .unwrap(),
        id
    );
    assert_eq!(TokenProfileId::from(id.as_guid()), id);
    assert!(alloc::format!("{id:?}").contains("TokenProfileId("));

    let uuid7: Uuid7 = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".parse().unwrap();
    let from_v7 = TokenProfileId::from(uuid7);
    assert_eq!(from_v7.as_guid(), Guid::from_bytes(*uuid7.as_bytes()));

    for base in TokenProfileBase::ALL {
        assert_eq!(base.to_string().parse::<TokenProfileBase>().unwrap(), base);
    }
    assert!("unknown".parse::<TokenProfileBase>().is_err());
}

#[test]
fn well_known_groups_and_sid_helpers() {
    let mut sids = BTreeSet::new();
    for group in WellKnownGroup::ALL {
        assert!(is_valid_sid_syntax(group.sid()));
        assert!(sids.insert(group.sid()));
        assert_eq!(group.to_string().parse::<WellKnownGroup>().unwrap(), group);
        assert_eq!(
            group.is_privileged_local_group(),
            is_privileged_local_group_sid(group.sid())
        );
    }
    assert!("not_a_group".parse::<WellKnownGroup>().is_err());

    assert!(is_valid_sid_syntax(
        "S-1-5-21-3623811015-3361044348-30300820-1013"
    ));
    assert!(is_valid_sid_syntax("s-1-5-32-544"));
    assert!(!is_valid_sid_syntax("S-2-5-32-544"));
    assert!(!is_valid_sid_syntax("S-1-5"));
    assert!(!is_valid_sid_syntax("S-1--32-544"));
    assert!(!is_valid_sid_syntax("S-1-5-abc"));
    assert!(!is_valid_sid_syntax(
        "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16"
    ));
    // Reject signed components, leading zeros on multi-digit fields, and >48-bit authorities.
    assert!(!is_valid_sid_syntax("S-1-+5-32-544"));
    assert!(!is_valid_sid_syntax("S-1-5-32-+544"));
    assert!(!is_valid_sid_syntax("S-1-05-32-544"));
    assert!(!is_valid_sid_syntax("S-1-5-32-0544"));
    assert!(is_valid_sid_syntax("S-1-281474976710655-1"));
    assert!(!is_valid_sid_syntax("S-1-281474976710656-1"));
    assert!(!is_valid_sid_syntax("S-1-18446744073709551615-1"));

    assert!(is_logon_sid("S-1-5-5-0-123456"));
    assert!(is_logon_sid("s-1-5-5-1-9999"));
    // Non-canonical leading-zero spellings still trigger logon/privileged detection.
    assert!(is_logon_sid("S-1-05-05-00-123456"));
    assert!(!is_logon_sid("S-1-5-5-+0-+1"));
    assert!(!is_logon_sid("S-1-5-5-0"));
    assert!(!is_logon_sid("S-1-5-5-0-1-2"));
    assert!(!is_logon_sid("S-1-5-32-544"));

    assert!(is_privileged_local_group_sid("S-1-5-32-544"));
    assert!(is_privileged_local_group_sid("S-1-5-32-0544"));
    assert!(is_privileged_local_group_sid("S-1-05-032-0578"));
    assert!(!is_privileged_local_group_sid("S-1-5-32-+544"));
    assert!(!is_privileged_local_group_sid("S-1-5-32-545"));
}

#[test]
fn integrity_owner_dacl_mandatory_and_protection_helpers() {
    for level in IntegrityLevel::ALL {
        assert_eq!(level.to_string().parse::<IntegrityLevel>().unwrap(), level);
        if level == IntegrityLevel::Keep {
            assert!(level.sid().is_none());
            assert!(level.rid().is_none());
        } else {
            assert!(is_valid_sid_syntax(level.sid().unwrap()));
            assert!(level.rid().is_some());
        }
    }
    assert!("invalid".parse::<IntegrityLevel>().is_err());

    assert_eq!(TokenOwner::User.to_string(), "user");
    assert_eq!(TokenOwner::Administrators.to_string(), "administrators");
    assert_eq!(TokenOwner::Keep.to_string(), "keep");

    assert_eq!(DefaultDacl::Keep.to_string(), "keep");
    assert_eq!(DefaultDacl::UserAndSystem.to_string(), "user_and_system");
    assert_eq!(
        DefaultDacl::AdminsAndSystem.to_string(),
        "admins_and_system"
    );

    assert_eq!(MandatoryPolicy::NoWriteUp.win32_flags(), 0x1);
    assert_eq!(MandatoryPolicy::NoReadUp.win32_flags(), 0x3);
    assert_eq!(MandatoryPolicy::NoWriteUp.to_string(), "no_write_up");
    assert_eq!(MandatoryPolicy::NoReadUp.to_string(), "no_read_up");

    assert_eq!(GroupAttributes::Enabled.win32_flags(), 0x6);
    assert_eq!(GroupAttributes::DenyOnly.win32_flags(), 0x10);
    assert_eq!(GroupAttributes::Mandatory.win32_flags(), 0x7);
    assert_eq!(GroupAttributes::Enabled.to_string(), "enabled");
    assert_eq!(GroupAttributes::DenyOnly.to_string(), "deny_only");
    assert_eq!(GroupAttributes::Mandatory.to_string(), "mandatory");

    for right in ProcessAccessRight::ALL {
        assert_ne!(right.access_mask(), 0);
        assert_ne!(right.is_process_right(), right.is_thread_right());
        assert_eq!(right.to_string(), right.win32_name());
    }

    let default_prot = ProcessProtection::default();
    assert_eq!(default_prot.denied_rights.len(), 8);
    assert!(!default_prot.deny_terminate);
    assert_eq!(
        default_prot.process_deny_mask() & ProcessAccessRight::ProcessVmWrite.access_mask(),
        ProcessAccessRight::ProcessVmWrite.access_mask()
    );
    assert_eq!(
        default_prot.process_deny_mask() & ProcessAccessRight::ProcessTerminate.access_mask(),
        0
    );
    assert_eq!(
        default_prot.thread_deny_mask() & ProcessAccessRight::ThreadSetContext.access_mask(),
        ProcessAccessRight::ThreadSetContext.access_mask()
    );

    let with_term = default_prot.with_deny_terminate(true);
    assert_ne!(
        with_term.process_deny_mask() & ProcessAccessRight::ProcessTerminate.access_mask(),
        0
    );
    assert_ne!(
        with_term.thread_deny_mask() & ProcessAccessRight::ThreadTerminate.access_mask(),
        0
    );

    let none_prot = ProcessProtection::none();
    assert_eq!(none_prot.process_deny_mask(), 0);
    assert_eq!(none_prot.thread_deny_mask(), 0);
}

#[test]
fn group_entry_constructors_and_total_count() {
    let profile = TokenProfile {
        id: TokenProfileId::parse_const("a1000000-0000-4000-8000-000000000099"),
        name: "custom_test".into(),
        description: "Test profile".into(),
        base: TokenProfileBase::Current,
        version: 1,
        groups_add: vec![
            GroupEntry::sid(ADMINISTRATORS_SID, GroupAttributes::Enabled),
            GroupEntry::well_known(WellKnownGroup::Users, GroupAttributes::Mandatory),
            GroupEntry::local_name("CustomOperators", GroupAttributes::Enabled),
            GroupEntry::directory_ref("dir:ops", GroupAttributes::Enabled),
        ],
        groups_remove: vec![GroupEntry::well_known(
            WellKnownGroup::BackupOperators,
            GroupAttributes::DenyOnly,
        )],
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::Medium,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::UserAndSystem,
        process_protection: ProcessProtection::default(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: false,
    };

    assert_eq!(profile.total_group_entries(), 5);
}

#[cfg(feature = "serde")]
#[test]
fn token_profile_json_round_trip() {
    let profile = TokenProfile {
        id: TokenProfileId::parse_const("a1000000-0000-4000-8000-000000000042"),
        name: "installer_custom".into(),
        description: "Custom installer token".into(),
        base: TokenProfileBase::AddAdmin,
        version: 1,
        groups_add: vec![
            GroupEntry::well_known(WellKnownGroup::Administrators, GroupAttributes::Enabled),
            GroupEntry::local_name("SoftwareInstallers", GroupAttributes::Enabled),
            GroupEntry::directory_ref("aad:group-1234", GroupAttributes::Mandatory),
            GroupEntry::sid("S-1-5-32-559", GroupAttributes::DenyOnly),
        ],
        groups_remove: vec![GroupEntry::well_known(
            WellKnownGroup::BackupOperators,
            GroupAttributes::DenyOnly,
        )],
        privileges: PrivilegePolicy::new()
            .with(
                WindowsPrivilege::SeRemoteShutdownPrivilege,
                PrivilegeState::Removed,
            )
            .with(
                WindowsPrivilege::SeIncreaseQuotaPrivilege,
                PrivilegeState::Enabled,
            ),
        integrity: IntegrityLevel::High,
        force_medium_for_admin: false,
        owner: TokenOwner::Administrators,
        default_dacl: DefaultDacl::AdminsAndSystem,
        process_protection: ProcessProtection::default_hardened().with_deny_terminate(true),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoReadUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: false,
    };

    let json = serde_json::to_string_pretty(&profile).unwrap();
    assert!(json.contains("\"well_known\": \"administrators\""));
    assert!(json.contains("\"local_name\": \"SoftwareInstallers\""));
    assert!(json.contains("\"directory_ref\": \"aad:group-1234\""));
    assert!(json.contains("\"sid\": \"S-1-5-32-559\""));

    let decoded: TokenProfile = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, profile);
}

#[cfg(feature = "schema")]
#[test]
fn token_profile_generates_json_schema() {
    let profile_schema = schemars::schema_for!(TokenProfile);
    let profile_text = serde_json::to_string(&profile_schema).unwrap();
    assert!(profile_text.contains("TokenProfile"));
    assert!(profile_text.contains("process_protection"));
    assert!(profile_text.contains("mandatory_policy"));

    let priv_schema = schemars::schema_for!(WindowsPrivilege);
    let priv_text = serde_json::to_string(&priv_schema).unwrap();
    assert!(priv_text.contains("SeDebugPrivilege"));
}
