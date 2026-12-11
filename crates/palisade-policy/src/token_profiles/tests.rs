//! Comprehensive unit, matrix, linter, YAML round-trip, and fail-closed self-check tests (#150).

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::Guid;
use palisade_core::token::{
    ADMINISTRATORS_SID, BACKUP_OPERATORS_SID, DefaultDacl, GroupAttributes, GroupEntry,
    IntegrityLevel, LOCAL_SYSTEM_SID, MAX_GROUP_ENTRIES, MAX_PROFILES_PER_POLICY, MandatoryPolicy,
    OWNER_RIGHTS_SID, PRINCIPAL_SELF_SID, PrivilegePolicy, PrivilegeState, ProcessAccessRight,
    ProcessProtection, TokenOwner, TokenProfile, TokenProfileBase, TokenProfileId, USERS_SID,
    WellKnownGroup, WindowsPrivilege,
};

use super::*;

const USER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
const LOGON_SID: &str = "S-1-5-5-0-424242";
const CUSTOM_GROUP_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-2500";
const DIR_GROUP_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-3100";

fn custom_id(n: u16) -> TokenProfileId {
    let mut bytes = *Guid::parse_const("d0000150-0001-4000-8000-000000000000").as_bytes();
    let [hi, lo] = n.to_be_bytes();
    bytes[14] = hi;
    bytes[15] = lo;
    TokenProfileId::from(Guid::from_bytes(bytes))
}

fn custom_profile(n: u16, name: &str) -> TokenProfile {
    TokenProfile {
        id: custom_id(n),
        name: name.to_owned(),
        description: format!("Custom profile {name}"),
        base: TokenProfileBase::Current,
        version: 1,
        groups_add: Vec::new(),
        groups_remove: Vec::new(),
        privileges: PrivilegePolicy::new(),
        integrity: IntegrityLevel::Medium,
        force_medium_for_admin: false,
        owner: TokenOwner::User,
        default_dacl: DefaultDacl::UserAndSystem,
        process_protection: ProcessProtection::default_hardened(),
        anti_tamper_exempt: false,
        ui_access: false,
        mandatory_policy: MandatoryPolicy::NoWriteUp,
        block_native_elevation: false,
        anti_tamper_tracking: true,
        lineage_tracking: true,
        builtin: false,
    }
}

#[test]
fn builtins_are_complete_immutable_and_have_unique_deterministic_hashes() {
    let profiles = builtin_profiles();
    assert_eq!(profiles.len(), 9);
    assert_eq!(BUILTIN_PROFILE_NAMES.len(), 9);
    assert_eq!(BUILTIN_PROFILE_IDS.len(), 9);
    assert_eq!(default_elevate_profile(), reduced_admin_profile());
    assert_eq!(default_elevate_profile().name, DEFAULT_ELEVATE_PROFILE_NAME);

    let hashes = builtin_profile_hashes();
    assert_eq!(hashes.len(), 9);

    let mut seen_ids = BTreeSet::new();
    let mut seen_hashes = BTreeSet::new();

    for (idx, profile) in profiles.iter().enumerate() {
        assert_eq!(profile.name, BUILTIN_PROFILE_NAMES[idx]);
        assert_eq!(profile.id, BUILTIN_PROFILE_IDS[idx]);
        assert_eq!(profile.version, BUILTIN_PROFILE_VERSION);
        assert!(profile.builtin);
        assert!(is_builtin_name(&profile.name));
        assert!(is_builtin_id(profile.id));
        assert_eq!(
            builtin_profile_by_name(&profile.name).as_ref(),
            Some(profile)
        );
        assert_eq!(builtin_profile_by_id(profile.id).as_ref(), Some(profile));
        assert!(seen_ids.insert(profile.id));

        let digest = content_hash(profile);
        assert_eq!(digest.as_bytes().len(), 32);
        assert_eq!(digest.to_hex().len(), 64);
        assert_eq!(digest.to_string(), digest.to_hex());
        assert!(format!("{digest:?}").contains("TokenProfileHash("));
        assert_eq!(hashes.get(profile.name.as_str()), Some(&digest));
        assert!(seen_hashes.insert(digest));

        let serialized_hash = serde_json::to_string(&digest).unwrap();
        assert_eq!(serialized_hash, format!("\"{}\"", digest.to_hex()));

        let meta = EventTokenProfileMeta::from_profile(profile);
        assert_eq!(meta.token_profile_id, profile.id);
        assert_eq!(meta.token_profile_hash, digest.to_hex());
    }

    assert!(builtin_profile_by_name("nonexistent").is_none());
    assert!(builtin_profile_by_id(custom_id(999)).is_none());
    assert!(!is_builtin_name("nonexistent"));
    assert!(!is_builtin_id(custom_id(999)));

    // Mutating any field changes the deterministic hash.
    let mut modified = reduced_admin_profile();
    modified.version = 2;
    assert_ne!(
        content_hash(&modified),
        content_hash(&reduced_admin_profile())
    );

    // Cover all four GroupTarget variants in content_hash.
    let mut g = custom_profile(1, "all_targets");
    g.groups_add = vec![
        GroupEntry::sid(CUSTOM_GROUP_SID, GroupAttributes::Enabled),
        GroupEntry::well_known(WellKnownGroup::Users, GroupAttributes::Mandatory),
        GroupEntry::local_name("LocalOps", GroupAttributes::Enabled),
        GroupEntry::directory_ref("dir:ops", GroupAttributes::DenyOnly),
    ];
    let h1 = content_hash(&g);
    g.groups_add[0].attributes = GroupAttributes::DenyOnly;
    let h2 = content_hash(&g);
    assert_ne!(h1, h2);
}

#[test]
fn reduced_admin_with_impersonate_retains_impersonate_only() {
    let custom = reduced_admin_with_impersonate(custom_id(10), "reduced_with_imp");
    assert!(!custom.builtin);
    assert_eq!(
        custom
            .privileges
            .state_for(WindowsPrivilege::SeImpersonatePrivilege),
        PrivilegeState::NoChange
    );
    assert_eq!(
        custom
            .privileges
            .state_for(WindowsPrivilege::SeDebugPrivilege),
        PrivilegeState::Removed
    );
    assert_eq!(
        custom
            .privileges
            .state_for(WindowsPrivilege::SeLoadDriverPrivilege),
        PrivilegeState::Removed
    );
}

#[test]
fn profile_registry_enforces_immutability_uniqueness_and_limit() {
    let mut reg = ProfileRegistry::default();
    assert_eq!(reg.len(), 9);
    assert!(!reg.is_empty());
    assert_eq!(reg.iter().count(), 9);
    assert_eq!(
        reg.get_by_name("reduced_admin"),
        Some(&reduced_admin_profile())
    );
    assert_eq!(
        reg.get_by_id(REDUCED_ADMIN_PROFILE_ID),
        Some(&reduced_admin_profile())
    );
    assert!(reg.event_meta_by_name("reduced_admin").is_some());
    assert!(reg.event_meta_by_name("missing").is_none());

    // Cannot overwrite built-in by name, ID, or builtin flag.
    let err_name = reg
        .insert_custom(custom_profile(1, "reduced_admin"))
        .unwrap_err();
    assert!(matches!(err_name, RegistryError::BuiltinImmutable(_)));
    assert!(err_name.to_string().contains("immutable"));

    let mut same_builtin_id = custom_profile(2, "shadow_id");
    same_builtin_id.id = PASSIVE_PROFILE_ID;
    assert!(matches!(
        reg.insert_custom(same_builtin_id),
        Err(RegistryError::BuiltinImmutable(_))
    ));

    let mut flagged_builtin = custom_profile(3, "fake_builtin");
    flagged_builtin.builtin = true;
    assert!(matches!(
        reg.insert_custom(flagged_builtin),
        Err(RegistryError::BuiltinImmutable(_))
    ));

    // Insert valid custom profile, then reject duplicate name and duplicate ID.
    let p1 = custom_profile(100, "custom_alpha");
    reg.insert_custom(p1.clone()).unwrap();
    assert_eq!(reg.get_by_name("custom_alpha"), Some(&p1));
    assert_eq!(reg.get_by_id(p1.id), Some(&p1));

    let dup_name = reg
        .insert_custom(custom_profile(101, "custom_alpha"))
        .unwrap_err();
    assert!(matches!(dup_name, RegistryError::DuplicateName(_)));
    assert!(
        dup_name
            .to_string()
            .contains("duplicate token profile name")
    );

    let mut dup_id_prof = custom_profile(102, "custom_beta");
    dup_id_prof.id = p1.id;
    let dup_id = reg.insert_custom(dup_id_prof).unwrap_err();
    assert!(matches!(dup_id, RegistryError::DuplicateId(_)));
    assert!(dup_id.to_string().contains("duplicate token profile ID"));

    // Fill up to MAX_PROFILES_PER_POLICY (256), then verify 257th fails.
    let mut seq: u16 = 200;
    while reg.len() < MAX_PROFILES_PER_POLICY {
        reg.insert_custom(custom_profile(seq, &format!("custom_{seq}")))
            .unwrap();
        seq += 1;
    }
    let too_many = reg
        .insert_custom(custom_profile(seq, "custom_overflow"))
        .unwrap_err();
    assert_eq!(
        too_many,
        RegistryError::TooManyProfiles {
            max: MAX_PROFILES_PER_POLICY
        }
    );
    assert!(too_many.to_string().contains("256"));
}

#[test]
fn golden_yaml_and_json_round_trip_for_all_builtins_and_custom() {
    for profile in builtin_profiles() {
        let yaml = to_yaml(&profile).unwrap();
        let docs = yaml_rust2::YamlLoader::load_from_str(&yaml).unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0]["name"].as_str(), Some(profile.name.as_str()));
        assert_eq!(
            docs[0]["version"].as_i64(),
            Some(i64::from(profile.version))
        );

        let json = serde_json::to_string(&profile).unwrap();
        let decoded: TokenProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, profile);
        assert_eq!(content_hash(&decoded), content_hash(&profile));
    }
}

#[test]
fn linter_validates_hard_errors_and_warnings() {
    let ctx = LintContext::default()
        .with_directory_sid("dir:ops", DIR_GROUP_SID)
        .with_directory_sid("dir:admin", ADMINISTRATORS_SID)
        .with_directory_sid("dir:user", USER_SID)
        .with_directory_sid("dir:logon", LOGON_SID)
        .with_directory_sid("dir:bad_sid", "NOT-A-SID")
        .with_protected_user_sid(USER_SID);

    // 1. Clean profile produces zero errors and zero warnings.
    let clean = custom_profile(1, "clean_standard");
    let clean_findings = lint_profile(&clean, &ctx);
    assert!(clean_findings.is_empty());
    assert!(is_valid(&clean_findings));

    // 2. Empty name, invalid version, too many group entries.
    let mut broken = custom_profile(2, "   ");
    broken.version = 0;
    for i in 0..=MAX_GROUP_ENTRIES {
        broken.groups_add.push(GroupEntry::sid(
            format!("S-1-5-21-1-2-3-{}", 5000 + i),
            GroupAttributes::Enabled,
        ));
    }
    let broken_findings = lint_profile(&broken, &ctx);
    assert!(!is_valid(&broken_findings));
    assert!(
        broken_findings
            .iter()
            .any(|f| f.code == ProfileLintCode::EmptyName && f.target == "<unnamed>")
    );
    assert!(
        broken_findings
            .iter()
            .any(|f| f.code == ProfileLintCode::InvalidVersion)
    );
    assert!(broken_findings.iter().any(|f| matches!(
        f.code,
        ProfileLintCode::TooManyGroupEntries { count: 65, max: 64 }
    )));
    assert!(!broken_findings[0].to_string().is_empty());

    // 3. Removing user SID (literal, well-known, directory_ref), logon SID (literal & dir),
    // invalid SID, empty targets, unresolved directory_ref, and conflicting group entries.
    let mut bad_groups = custom_profile(3, "bad_groups");
    bad_groups.groups_add = vec![
        GroupEntry::sid("INVALID", GroupAttributes::Enabled),
        GroupEntry::local_name("   ", GroupAttributes::Enabled),
        GroupEntry::directory_ref("   ", GroupAttributes::Enabled),
        GroupEntry::directory_ref("dir:missing", GroupAttributes::Enabled),
        GroupEntry::directory_ref("dir:bad_sid", GroupAttributes::Enabled),
        GroupEntry::well_known(WellKnownGroup::BackupOperators, GroupAttributes::Enabled),
        GroupEntry::local_name("LocalCustom", GroupAttributes::Enabled),
        GroupEntry::directory_ref("dir:ops", GroupAttributes::Enabled),
    ];
    bad_groups.groups_remove = vec![
        GroupEntry::sid(USER_SID, GroupAttributes::DenyOnly),
        GroupEntry::sid(PRINCIPAL_SELF_SID, GroupAttributes::DenyOnly),
        GroupEntry::sid(OWNER_RIGHTS_SID, GroupAttributes::DenyOnly),
        GroupEntry::well_known(WellKnownGroup::PrincipalSelf, GroupAttributes::DenyOnly),
        GroupEntry::well_known(WellKnownGroup::OwnerRights, GroupAttributes::DenyOnly),
        GroupEntry::directory_ref("dir:user", GroupAttributes::DenyOnly),
        GroupEntry::sid(LOGON_SID, GroupAttributes::DenyOnly),
        GroupEntry::directory_ref("dir:logon", GroupAttributes::DenyOnly),
        GroupEntry::sid(BACKUP_OPERATORS_SID, GroupAttributes::DenyOnly),
        GroupEntry::local_name("localcustom", GroupAttributes::DenyOnly),
        GroupEntry::directory_ref("dir:ops", GroupAttributes::DenyOnly),
    ];
    let findings = lint_profile(&bad_groups, &ctx);
    assert!(!is_valid(&findings));
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.code, ProfileLintCode::InvalidSid(_)))
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == ProfileLintCode::EmptyGroupTarget)
    );
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.code, ProfileLintCode::UnresolvedDirectoryRef(_)))
    );
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.code, ProfileLintCode::CannotRemoveUserSid(_)))
    );
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.code, ProfileLintCode::CannotRemoveLogonSid(_)))
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| matches!(f.code, ProfileLintCode::ConflictingGroupEntry(_)))
            .count(),
        3
    );

    // 4. Risk warnings: integrity above base without groups, high-risk privileges,
    // system integrity, ui_access, anti_tamper_exempt.
    let mut risky = custom_profile(4, "risky_custom");
    risky.integrity = IntegrityLevel::System;
    risky.ui_access = true;
    risky.anti_tamper_exempt = true;
    risky.groups_add.push(GroupEntry::well_known(
        WellKnownGroup::Administrators,
        GroupAttributes::DenyOnly,
    ));
    risky.groups_add.push(GroupEntry::local_name(
        "SomeLocal",
        GroupAttributes::Enabled,
    ));
    risky.privileges = PrivilegePolicy::new()
        .with(WindowsPrivilege::SeDebugPrivilege, PrivilegeState::Enabled)
        .with(
            WindowsPrivilege::SeRelabelPrivilege,
            PrivilegeState::Disabled,
        );
    let risky_findings = lint_profile(&risky, &ctx);
    assert!(is_valid(&risky_findings)); // all warnings
    assert!(risky_findings.iter().any(|f| matches!(
        f.code,
        ProfileLintCode::IntegrityAboveBaseWithoutGroups {
            base: TokenProfileBase::Current,
            integrity: IntegrityLevel::System
        }
    )));
    assert!(risky_findings.iter().any(|f| {
        f.code == ProfileLintCode::HighRiskPrivilegeGranted(WindowsPrivilege::SeDebugPrivilege)
    }));
    assert!(risky_findings.iter().any(|f| {
        f.code == ProfileLintCode::HighRiskPrivilegeGranted(WindowsPrivilege::SeRelabelPrivilege)
    }));
    assert!(
        risky_findings
            .iter()
            .any(|f| f.code == ProfileLintCode::SystemIntegrityEnabled)
    );
    assert!(
        risky_findings
            .iter()
            .any(|f| f.code == ProfileLintCode::UiAccessEnabled)
    );
    assert!(
        risky_findings
            .iter()
            .any(|f| f.code == ProfileLintCode::AntiTamperExemptEnabled)
    );

    // Adding an enabled privileged group (via WellKnown, Sid, or DirectoryRef) justifies High integrity.
    let mut justified_dir = custom_profile(5, "justified_dir");
    justified_dir.integrity = IntegrityLevel::High;
    justified_dir.groups_add.push(GroupEntry::directory_ref(
        "dir:admin",
        GroupAttributes::Enabled,
    ));
    let justified_findings = lint_profile(&justified_dir, &ctx);
    assert!(!justified_findings.iter().any(|f| matches!(
        f.code,
        ProfileLintCode::IntegrityAboveBaseWithoutGroups { .. }
    )));

    let mut justified_sid = custom_profile(6, "justified_sid");
    justified_sid.integrity = IntegrityLevel::High;
    justified_sid.groups_add.push(GroupEntry::sid(
        ADMINISTRATORS_SID,
        GroupAttributes::Enabled,
    ));
    assert!(!lint_profile(&justified_sid, &ctx).iter().any(|f| matches!(
        f.code,
        ProfileLintCode::IntegrityAboveBaseWithoutGroups { .. }
    )));

    // AddAdmin inherits high-risk privileges unless removed or clear_all_first.
    let full_hr = granted_high_risk_privileges(&full_admin_profile());
    assert!(full_hr.contains(&WindowsPrivilege::SeDebugPrivilege));
    assert!(full_hr.contains(&WindowsPrivilege::SeLoadDriverPrivilege));

    let reduced_hr = granted_high_risk_privileges(&reduced_admin_profile());
    assert!(!reduced_hr.contains(&WindowsPrivilege::SeDebugPrivilege));
    assert!(!reduced_hr.contains(&WindowsPrivilege::SeLoadDriverPrivilege));
    assert!(!reduced_hr.contains(&WindowsPrivilege::SeImpersonatePrivilege));
}

#[test]
fn policy_linter_enforces_support_mfa_weak_match_and_limits() {
    let ctx = LintContext::default();
    let mut exempt_custom = custom_profile(20, "custom_exempt");
    exempt_custom.anti_tamper_exempt = true;

    let dup_name = custom_profile(21, "custom_exempt");
    let mut dup_id = custom_profile(22, "unique_name");
    dup_id.id = exempt_custom.id;
    let shadow_builtin = custom_profile(23, "support");

    let rules = vec![
        // support without MFA -> Error + weak match warning
        RuleProfileReference {
            rule_id: "r_support_no_mfa".to_owned(),
            profile_name: "support".to_owned(),
            auth: RuleAuthRequirement::Reauth,
            match_strength: RuleMatchStrength::PathOnly,
        },
        // support with MFA -> OK
        RuleProfileReference {
            rule_id: "r_support_mfa".to_owned(),
            profile_name: "support".to_owned(),
            auth: RuleAuthRequirement::Mfa,
            match_strength: RuleMatchStrength::Strong,
        },
        // custom anti_tamper_exempt without strong auth -> Error
        RuleProfileReference {
            rule_id: "r_exempt_none".to_owned(),
            profile_name: "custom_exempt".to_owned(),
            auth: RuleAuthRequirement::None,
            match_strength: RuleMatchStrength::Strong,
        },
        // custom anti_tamper_exempt with ChallengeResponse -> OK
        RuleProfileReference {
            rule_id: "r_exempt_cr".to_owned(),
            profile_name: "custom_exempt".to_owned(),
            auth: RuleAuthRequirement::ChallengeResponse,
            match_strength: RuleMatchStrength::Strong,
        },
        // weak filename matcher with strong reduced_admin -> Warning
        RuleProfileReference {
            rule_id: "r_weak_filename".to_owned(),
            profile_name: "reduced_admin".to_owned(),
            auth: RuleAuthRequirement::None,
            match_strength: RuleMatchStrength::FilenameOnly,
        },
        // weak path matcher with non-strong passive -> No warning
        RuleProfileReference {
            rule_id: "r_weak_passive".to_owned(),
            profile_name: "passive".to_owned(),
            auth: RuleAuthRequirement::None,
            match_strength: RuleMatchStrength::PathOnly,
        },
        // unknown profile -> Error
        RuleProfileReference {
            rule_id: "r_unknown".to_owned(),
            profile_name: "does_not_exist".to_owned(),
            auth: RuleAuthRequirement::None,
            match_strength: RuleMatchStrength::Strong,
        },
    ];

    let findings = lint_policy_profiles(
        &[exempt_custom, dup_name, dup_id, shadow_builtin],
        &rules,
        &ctx,
    );
    assert!(!is_valid(&findings));

    assert!(findings.iter().any(|f| {
        f.target == "r_support_no_mfa"
            && matches!(f.code, ProfileLintCode::StrongAuthRequired { ref profile, .. } if profile == "support")
    }));
    assert!(!findings.iter().any(|f| f.target == "r_support_mfa"));
    assert!(findings.iter().any(|f| {
        f.target == "r_exempt_none"
            && matches!(f.code, ProfileLintCode::StrongAuthRequired { ref profile, .. } if profile == "custom_exempt")
    }));
    assert!(!findings.iter().any(|f| f.target == "r_exempt_cr"));
    assert!(findings.iter().any(|f| {
        f.target == "r_weak_filename"
            && matches!(
                f.code,
                ProfileLintCode::WeakMatchWithStrongToken {
                    match_strength: RuleMatchStrength::FilenameOnly,
                    ..
                }
            )
    }));
    assert!(!findings.iter().any(|f| f.target == "r_weak_passive"));
    assert!(findings.iter().any(|f| {
        f.target == "r_unknown"
            && f.code == ProfileLintCode::UnknownProfile("does_not_exist".to_owned())
    }));
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.code, ProfileLintCode::BuiltinMutationAttempt(_)))
    );
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.code, ProfileLintCode::DuplicateProfileName(_)))
    );
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.code, ProfileLintCode::DuplicateProfileId(_)))
    );

    assert_eq!(RuleMatchStrength::Strong.as_str(), "strong");
    assert!(!is_strong_token(&passive_profile(), &ctx));
    assert!(is_strong_token(&admin_group_only_profile(), &ctx));

    // TooManyProfiles error when builtins (9) + custom (248) > 256.
    let many: Vec<TokenProfile> = (0u16..248)
        .map(|i| custom_profile(1000 + i, &format!("p_{i}")))
        .collect();
    let limit_findings = lint_policy_profiles(&many, &[], &ctx);
    assert!(limit_findings.iter().any(|f| matches!(
        f.code,
        ProfileLintCode::TooManyProfiles {
            count: 257,
            max: 256
        }
    )));
}

#[test]
fn resolve_directory_refs_compiles_cached_sids_and_reports_unresolved() {
    let ctx = LintContext::default().with_directory_sid("dir:ops", DIR_GROUP_SID);
    let mut profile = custom_profile(30, "dir_test");
    profile.groups_add = vec![
        GroupEntry::directory_ref("dir:ops", GroupAttributes::Enabled),
        GroupEntry::well_known(WellKnownGroup::Users, GroupAttributes::Mandatory),
    ];
    profile.groups_remove = vec![GroupEntry::directory_ref(
        "dir:ops",
        GroupAttributes::DenyOnly,
    )];

    let compiled = resolve_directory_refs(&profile, &ctx).unwrap();
    assert_eq!(
        compiled.groups_add[0],
        GroupEntry::sid(DIR_GROUP_SID, GroupAttributes::Enabled)
    );
    assert_eq!(
        compiled.groups_remove[0],
        GroupEntry::sid(DIR_GROUP_SID, GroupAttributes::DenyOnly)
    );

    profile.groups_add.push(GroupEntry::directory_ref(
        "dir:missing",
        GroupAttributes::Enabled,
    ));
    let unresolved = resolve_directory_refs(&profile, &ctx).unwrap_err();
    assert_eq!(unresolved, vec!["dir:missing".to_owned()]);
}

#[test]
fn integration_matrix_nine_builtins_by_standard_and_admin_users() {
    let users = [
        (
            "standard",
            BaseUserToken::standard_user(USER_SID, LOGON_SID),
        ),
        ("admin", BaseUserToken::admin_user(USER_SID, LOGON_SID)),
    ];
    let ctx = TranslationContext::default();

    for (user_kind, base) in &users {
        for profile in builtin_profiles() {
            let plan = translate_profile(&profile, base, &ctx).unwrap();
            assert_eq!(plan.token_profile_id, profile.id);
            assert_eq!(plan.token_profile_hash, content_hash(&profile).to_hex());

            // Exact dump always passes self-check.
            let dump = ActualTokenDump::from_plan(&plan);
            assert!(verify_token_dump(&plan, &dump).is_verified());

            match profile.name.as_str() {
                "passive" => {
                    assert_eq!(plan.token_groups, base.groups);
                    assert_eq!(plan.token_privileges, base.privileges);
                    assert_eq!(plan.mandatory_label.integrity, base.integrity);
                    assert_eq!(plan.token_owner, base.owner_sid);
                    assert_eq!(plan.default_dacl, TokenDefaultDacl::KeepBase);
                    assert_eq!(plan.process_dacl.process_deny_mask, 0);
                    assert!(!plan.block_native_elevation);
                    assert!(!plan.anti_tamper_tracking);
                    assert!(!plan.lineage_tracking);
                }
                "enforce_default" => {
                    assert_eq!(plan.token_groups, base.groups);
                    assert_eq!(plan.token_privileges, base.privileges);
                    assert_eq!(plan.token_owner, USER_SID);
                    assert!(plan.block_native_elevation);
                    assert!(plan.lineage_tracking);
                }
                "drop_admin" => {
                    assert_eq!(
                        plan.mandatory_label.integrity,
                        EffectiveIntegrityLevel::Medium
                    );
                    assert_eq!(plan.token_privileges.len(), 5);
                    assert_eq!(plan.token_owner, USER_SID);
                    assert!(plan.block_native_elevation);
                    if *user_kind == "admin" {
                        assert_eq!(
                            plan.token_groups.get(ADMINISTRATORS_SID),
                            Some(&GroupAttributes::DenyOnly)
                        );
                    } else {
                        assert!(!plan.token_groups.contains_key(ADMINISTRATORS_SID));
                    }
                    assert!(
                        !plan
                            .token_privileges
                            .contains_key(&WindowsPrivilege::SeDebugPrivilege)
                    );
                }
                "full_admin" => {
                    assert_eq!(
                        plan.token_groups.get(ADMINISTRATORS_SID),
                        Some(&GroupAttributes::Enabled)
                    );
                    assert_eq!(
                        plan.mandatory_label.integrity,
                        EffectiveIntegrityLevel::High
                    );
                    assert!(
                        plan.token_privileges
                            .contains_key(&WindowsPrivilege::SeDebugPrivilege)
                    );
                    assert!(
                        plan.token_privileges
                            .contains_key(&WindowsPrivilege::SeLoadDriverPrivilege)
                    );
                    assert!(!plan.anti_tamper_exempt);
                    assert!(plan.anti_tamper_tracking);
                    assert_ne!(plan.process_dacl.process_deny_mask, 0);
                }
                "reduced_admin" => {
                    assert_eq!(
                        plan.token_groups.get(ADMINISTRATORS_SID),
                        Some(&GroupAttributes::Enabled)
                    );
                    assert_eq!(
                        plan.mandatory_label.integrity,
                        EffectiveIntegrityLevel::High
                    );
                    for removed in WindowsPrivilege::REDUCED_ADMIN_REMOVED {
                        assert!(
                            !plan.token_privileges.contains_key(&removed),
                            "reduced_admin must remove {removed}"
                        );
                    }
                    assert!(
                        plan.token_privileges
                            .contains_key(&WindowsPrivilege::SeSecurityPrivilege)
                    );
                    assert_ne!(plan.process_dacl.process_deny_mask, 0);
                }
                "admin_group_only" => {
                    assert_eq!(
                        plan.token_groups.get(ADMINISTRATORS_SID),
                        Some(&GroupAttributes::Enabled)
                    );
                    assert_eq!(
                        plan.mandatory_label.integrity,
                        EffectiveIntegrityLevel::Medium
                    );
                    assert_eq!(plan.token_privileges, base.privileges);
                }
                "system_integrity" => {
                    assert_eq!(plan.token_groups, base.groups);
                    assert_eq!(plan.token_privileges, base.privileges);
                    assert_eq!(
                        plan.mandatory_label.integrity,
                        EffectiveIntegrityLevel::System
                    );
                    assert_eq!(plan.mandatory_label.integrity_sid, "S-1-16-16384");
                }
                "support" => {
                    assert_eq!(
                        plan.token_groups.get(ADMINISTRATORS_SID),
                        Some(&GroupAttributes::Enabled)
                    );
                    assert_eq!(
                        plan.mandatory_label.integrity,
                        EffectiveIntegrityLevel::High
                    );
                    assert!(
                        plan.token_privileges
                            .contains_key(&WindowsPrivilege::SeDebugPrivilege)
                    );
                    assert!(plan.anti_tamper_exempt);
                    assert!(!plan.anti_tamper_tracking);
                }
                "keep_enhanced" => {
                    assert_eq!(plan.token_groups, base.groups);
                    assert_eq!(plan.token_privileges, base.privileges);
                    assert_eq!(plan.mandatory_label.integrity, base.integrity);
                    assert!(plan.anti_tamper_tracking);
                    assert!(plan.lineage_tracking);
                    assert_ne!(plan.process_dacl.process_deny_mask, 0);
                }
                other => panic!("unexpected builtin {other}"),
            }
        }
    }
}

#[test]
fn every_privilege_state_transition_is_exact() {
    let mut base = BaseUserToken::standard_user(USER_SID, LOGON_SID);
    base.privileges = BTreeMap::from([
        (
            WindowsPrivilege::SeChangeNotifyPrivilege,
            EffectivePrivilegeState::Enabled,
        ),
        (
            WindowsPrivilege::SeShutdownPrivilege,
            EffectivePrivilegeState::Disabled,
        ),
        // SeTimeZonePrivilege absent from base
    ]);

    let transitions = [
        (
            WindowsPrivilege::SeChangeNotifyPrivilege,
            PrivilegeState::NoChange,
            Some(EffectivePrivilegeState::Enabled),
        ),
        (
            WindowsPrivilege::SeShutdownPrivilege,
            PrivilegeState::NoChange,
            Some(EffectivePrivilegeState::Disabled),
        ),
        (
            WindowsPrivilege::SeTimeZonePrivilege,
            PrivilegeState::NoChange,
            None,
        ),
        (
            WindowsPrivilege::SeShutdownPrivilege,
            PrivilegeState::Enabled,
            Some(EffectivePrivilegeState::Enabled),
        ),
        (
            WindowsPrivilege::SeTimeZonePrivilege,
            PrivilegeState::Enabled,
            Some(EffectivePrivilegeState::Enabled),
        ),
        (
            WindowsPrivilege::SeChangeNotifyPrivilege,
            PrivilegeState::Disabled,
            Some(EffectivePrivilegeState::Disabled),
        ),
        (
            WindowsPrivilege::SeTimeZonePrivilege,
            PrivilegeState::Disabled,
            Some(EffectivePrivilegeState::Disabled),
        ),
        (
            WindowsPrivilege::SeChangeNotifyPrivilege,
            PrivilegeState::Removed,
            None,
        ),
        (
            WindowsPrivilege::SeShutdownPrivilege,
            PrivilegeState::Removed,
            None,
        ),
        (
            WindowsPrivilege::SeTimeZonePrivilege,
            PrivilegeState::Removed,
            None,
        ),
    ];

    let ctx = TranslationContext::default();
    for (privilege, state, expected) in transitions {
        let mut profile = custom_profile(40, "transition_test");
        profile.privileges = PrivilegePolicy::new().with(privilege, state);
        let plan = translate_profile(&profile, &base, &ctx).unwrap();
        assert_eq!(plan.token_privileges.get(&privilege).copied(), expected);
    }

    // clear_all_first strips everything before applying explicit overrides.
    let mut clear_prof = custom_profile(41, "clear_all");
    clear_prof.base = TokenProfileBase::AddAdmin;
    clear_prof.privileges = PrivilegePolicy::new()
        .clear_all_first()
        .with(
            WindowsPrivilege::SeChangeNotifyPrivilege,
            PrivilegeState::Enabled,
        )
        .with(
            WindowsPrivilege::SeCreateSymbolicLinkPrivilege,
            PrivilegeState::Disabled,
        );
    let plan = translate_profile(&clear_prof, &base, &ctx).unwrap();
    assert_eq!(
        plan.token_privileges,
        BTreeMap::from([
            (
                WindowsPrivilege::SeChangeNotifyPrivilege,
                EffectivePrivilegeState::Enabled,
            ),
            (
                WindowsPrivilege::SeCreateSymbolicLinkPrivilege,
                EffectivePrivilegeState::Disabled,
            ),
        ])
    );
}

#[test]
fn custom_profile_removes_remote_shutdown_and_adds_local_group_plus_variants() {
    let base = BaseUserToken::standard_user(USER_SID, LOGON_SID);
    let ctx = TranslationContext::default()
        .with_local_group("AppOperators", CUSTOM_GROUP_SID)
        .with_directory_sid("dir:eng", DIR_GROUP_SID);

    // Acceptance criterion from #150: remove SeRemoteShutdownPrivilege and add one custom local group.
    let mut profile = custom_profile(50, "custom_app_ops");
    profile.base = TokenProfileBase::AddAdmin;
    profile.groups_add = vec![
        GroupEntry::local_name("AppOperators", GroupAttributes::Enabled),
        GroupEntry::directory_ref("dir:eng", GroupAttributes::Mandatory),
    ];
    profile.groups_remove = vec![
        GroupEntry::well_known(WellKnownGroup::Users, GroupAttributes::DenyOnly),
        GroupEntry::sid(USERS_SID, GroupAttributes::DenyOnly),
        GroupEntry::sid(BACKUP_OPERATORS_SID, GroupAttributes::DenyOnly), // absent -> no-op
    ];
    profile.privileges = PrivilegePolicy::new().with(
        WindowsPrivilege::SeRemoteShutdownPrivilege,
        PrivilegeState::Removed,
    );
    profile.integrity = IntegrityLevel::High;
    profile.force_medium_for_admin = true;
    profile.owner = TokenOwner::Administrators;
    profile.default_dacl = DefaultDacl::AdminsAndSystem;
    profile.mandatory_policy = MandatoryPolicy::NoReadUp;

    let plan = translate_profile(&profile, &base, &ctx).unwrap();
    assert!(
        !plan
            .token_privileges
            .contains_key(&WindowsPrivilege::SeRemoteShutdownPrivilege)
    );
    assert_eq!(
        plan.token_groups.get(CUSTOM_GROUP_SID),
        Some(&GroupAttributes::Enabled)
    );
    assert_eq!(
        plan.token_groups.get(DIR_GROUP_SID),
        Some(&GroupAttributes::Mandatory)
    );
    assert_eq!(
        plan.token_groups.get(USERS_SID),
        Some(&GroupAttributes::DenyOnly)
    );
    assert!(!plan.token_groups.contains_key(BACKUP_OPERATORS_SID));
    // force_medium_for_admin clamped High -> Medium because Administrators is Enabled.
    assert_eq!(
        plan.mandatory_label.integrity,
        EffectiveIntegrityLevel::Medium
    );
    assert_eq!(plan.mandatory_label.policy, MandatoryPolicy::NoReadUp);
    assert_eq!(plan.mandatory_label.policy_flags, 0x3);
    assert_eq!(plan.token_owner, ADMINISTRATORS_SID);
    assert_eq!(
        plan.default_dacl,
        TokenDefaultDacl::Explicit {
            allowed_sids: [ADMINISTRATORS_SID.to_owned(), LOCAL_SYSTEM_SID.to_owned()]
                .into_iter()
                .collect(),
        }
    );

    // Blank base + full removal (not deny_only) + all IntegrityLevel variants.
    let mut blank = custom_profile(51, "blank_min");
    blank.base = TokenProfileBase::Blank;
    blank.groups_add = vec![GroupEntry::sid(CUSTOM_GROUP_SID, GroupAttributes::Enabled)];
    blank.groups_remove = vec![GroupEntry::sid(CUSTOM_GROUP_SID, GroupAttributes::Enabled)];
    for (lvl, expected_eff) in [
        (
            IntegrityLevel::Untrusted,
            EffectiveIntegrityLevel::Untrusted,
        ),
        (IntegrityLevel::Low, EffectiveIntegrityLevel::Low),
        (IntegrityLevel::Medium, EffectiveIntegrityLevel::Medium),
        (
            IntegrityLevel::MediumPlus,
            EffectiveIntegrityLevel::MediumPlus,
        ),
        (IntegrityLevel::High, EffectiveIntegrityLevel::High),
        (IntegrityLevel::System, EffectiveIntegrityLevel::System),
        (IntegrityLevel::Keep, EffectiveIntegrityLevel::Medium),
    ] {
        blank.integrity = lvl;
        let p = translate_profile(&blank, &base, &ctx).unwrap();
        assert_eq!(p.mandatory_label.integrity, expected_eff);
        assert_eq!(p.mandatory_label.integrity_sid, expected_eff.sid());
        assert_eq!(p.mandatory_label.integrity.rid(), expected_eff.rid());
        assert!(!p.token_groups.contains_key(CUSTOM_GROUP_SID));
        assert_eq!(
            p.token_groups.get(LOGON_SID),
            Some(&GroupAttributes::Mandatory)
        );
    }

    // TranslationError variants & Display formatting.
    let mut bad = custom_profile(52, "bad_sid");
    bad.groups_add = vec![GroupEntry::sid("NOT_A_SID", GroupAttributes::Enabled)];
    let e1 = translate_profile(&bad, &base, &ctx).unwrap_err();
    assert!(matches!(e1, TranslationError::InvalidSid(_)));
    assert!(e1.to_string().contains("invalid Windows SID"));

    bad.groups_add = vec![GroupEntry::local_name(
        "MissingGroup",
        GroupAttributes::Enabled,
    )];
    let e2 = translate_profile(&bad, &base, &ctx).unwrap_err();
    assert!(matches!(e2, TranslationError::UnresolvedLocalGroup(_)));
    assert!(e2.to_string().contains("unresolved local group"));

    bad.groups_add = vec![GroupEntry::directory_ref(
        "dir:missing",
        GroupAttributes::Enabled,
    )];
    let e3 = translate_profile(&bad, &base, &ctx).unwrap_err();
    assert!(matches!(e3, TranslationError::UnresolvedDirectoryRef(_)));
    assert!(e3.to_string().contains("unresolved directory reference"));

    let bad_ctx = TranslationContext::default()
        .with_local_group("BadLocal", "INVALID")
        .with_directory_sid("dir:bad", "INVALID");
    bad.groups_add = vec![GroupEntry::local_name("BadLocal", GroupAttributes::Enabled)];
    assert!(matches!(
        translate_profile(&bad, &base, &bad_ctx),
        Err(TranslationError::InvalidSid(_))
    ));
    bad.groups_add = vec![GroupEntry::directory_ref(
        "dir:bad",
        GroupAttributes::Enabled,
    )];
    assert!(matches!(
        translate_profile(&bad, &base, &bad_ctx),
        Err(TranslationError::InvalidSid(_))
    ));

    bad.groups_add.clear();
    bad.groups_remove = vec![GroupEntry::sid(LOGON_SID, GroupAttributes::DenyOnly)];
    let e4 = translate_profile(&bad, &base, &ctx).unwrap_err();
    assert!(matches!(e4, TranslationError::ProtectedSidRemoval(_)));
    assert!(e4.to_string().contains("refused to remove protected"));

    bad.groups_remove = vec![GroupEntry::sid(USER_SID, GroupAttributes::DenyOnly)];
    assert!(matches!(
        translate_profile(&bad, &base, &ctx),
        Err(TranslationError::ProtectedSidRemoval(_))
    ));
}

#[test]
fn injection_attempt_suite_blocks_standard_user_with_access_denied() {
    let base = BaseUserToken::standard_user(USER_SID, LOGON_SID);
    let plan = translate_profile(
        &reduced_admin_profile(),
        &base,
        &TranslationContext::default(),
    )
    .unwrap();

    // Standard user injection attempts must receive ERROR_ACCESS_DENIED (5).
    for right in [
        ProcessAccessRight::ProcessVmWrite,
        ProcessAccessRight::ProcessVmOperation,
        ProcessAccessRight::ProcessCreateThread,
        ProcessAccessRight::ProcessDupHandle,
        ProcessAccessRight::ProcessSetInformation,
        ProcessAccessRight::ProcessSuspendResume,
        ProcessAccessRight::ThreadSetContext,
        ProcessAccessRight::ThreadSetInformation,
    ] {
        assert_eq!(
            plan.process_dacl
                .check_access(CallerPrincipal::StandardUser, right),
            AccessCheckResult::AccessDenied {
                denied_right: right,
                error_code: ERROR_ACCESS_DENIED,
            }
        );
        assert_eq!(
            plan.process_dacl
                .check_access(CallerPrincipal::ElevatedAdmin, right),
            AccessCheckResult::Allowed
        );
        assert_eq!(
            plan.process_dacl
                .check_access(CallerPrincipal::LocalSystem, right),
            AccessCheckResult::Allowed
        );
    }

    // Terminate is configurable: allowed by default, denied when deny_terminate = true.
    assert_eq!(
        plan.process_dacl.check_access(
            CallerPrincipal::StandardUser,
            ProcessAccessRight::ProcessTerminate
        ),
        AccessCheckResult::Allowed
    );

    let mut no_term = reduced_admin_profile();
    no_term.process_protection = ProcessProtection::default_hardened().with_deny_terminate(true);
    let hardened = translate_profile(&no_term, &base, &TranslationContext::default()).unwrap();
    assert_eq!(
        hardened.process_dacl.check_access(
            CallerPrincipal::StandardUser,
            ProcessAccessRight::ProcessTerminate
        ),
        AccessCheckResult::AccessDenied {
            denied_right: ProcessAccessRight::ProcessTerminate,
            error_code: ERROR_ACCESS_DENIED,
        }
    );
}

#[test]
fn fail_closed_self_check_detects_every_mismatch_and_commands_process_termination() {
    let base = BaseUserToken::standard_user(USER_SID, LOGON_SID);
    let plan = translate_profile(
        &reduced_admin_profile(),
        &base,
        &TranslationContext::default(),
    )
    .unwrap();

    let assert_mismatch = |mutated: ActualTokenDump, check: fn(&TokenMismatch) -> bool| {
        let res = verify_token_dump(&plan, &mutated);
        assert!(!res.is_verified());
        match res {
            TokenVerificationResult::Mismatch { action, event } => {
                assert_eq!(action, FailClosedAction::TerminateProcess);
                assert_eq!(event.action, FailClosedAction::TerminateProcess);
                assert_eq!(event.token_profile_id, plan.token_profile_id);
                assert_eq!(event.token_profile_hash, plan.token_profile_hash);
                assert!(event.mismatches.iter().any(check));
            }
            TokenVerificationResult::Verified => panic!("expected mismatch"),
        }
    };

    // 1. GroupMissing
    let mut d = ActualTokenDump::from_plan(&plan);
    d.token_groups.remove(ADMINISTRATORS_SID);
    assert_mismatch(
        d,
        |m| matches!(m, TokenMismatch::GroupMissing { sid, .. } if sid == ADMINISTRATORS_SID),
    );

    // 2. GroupUnexpected
    let mut d = ActualTokenDump::from_plan(&plan);
    d.token_groups
        .insert(CUSTOM_GROUP_SID.to_owned(), GroupAttributes::Enabled);
    assert_mismatch(
        d,
        |m| matches!(m, TokenMismatch::GroupUnexpected { sid, .. } if sid == CUSTOM_GROUP_SID),
    );

    // 3. GroupAttributeMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.token_groups
        .insert(ADMINISTRATORS_SID.to_owned(), GroupAttributes::DenyOnly);
    assert_mismatch(
        d,
        |m| matches!(m, TokenMismatch::GroupAttributeMismatch { sid, .. } if sid == ADMINISTRATORS_SID),
    );

    // 4. PrivilegeMissing
    let mut d = ActualTokenDump::from_plan(&plan);
    d.token_privileges
        .remove(&WindowsPrivilege::SeChangeNotifyPrivilege);
    assert_mismatch(d, |m| {
        matches!(
            m,
            TokenMismatch::PrivilegeMissing {
                privilege: WindowsPrivilege::SeChangeNotifyPrivilege,
                ..
            }
        )
    });

    // 5. PrivilegeUnexpected (e.g., SeDebugPrivilege leaked into reduced_admin!)
    let mut d = ActualTokenDump::from_plan(&plan);
    d.token_privileges.insert(
        WindowsPrivilege::SeDebugPrivilege,
        EffectivePrivilegeState::Disabled,
    );
    assert_mismatch(d, |m| {
        matches!(
            m,
            TokenMismatch::PrivilegeUnexpected {
                privilege: WindowsPrivilege::SeDebugPrivilege,
                ..
            }
        )
    });

    // 6. PrivilegeStateMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.token_privileges.insert(
        WindowsPrivilege::SeChangeNotifyPrivilege,
        EffectivePrivilegeState::Disabled,
    );
    assert_mismatch(d, |m| {
        matches!(
            m,
            TokenMismatch::PrivilegeStateMismatch {
                privilege: WindowsPrivilege::SeChangeNotifyPrivilege,
                ..
            }
        )
    });

    // 7. IntegrityMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.mandatory_label.integrity = EffectiveIntegrityLevel::System;
    d.mandatory_label.integrity_sid = EffectiveIntegrityLevel::System.sid().to_owned();
    assert_mismatch(d, |m| {
        matches!(
            m,
            TokenMismatch::IntegrityMismatch {
                expected: EffectiveIntegrityLevel::High,
                actual: EffectiveIntegrityLevel::System
            }
        )
    });

    // 8. MandatoryPolicyMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.mandatory_label.policy = MandatoryPolicy::NoReadUp;
    d.mandatory_label.policy_flags = MandatoryPolicy::NoReadUp.win32_flags();
    assert_mismatch(d, |m| {
        matches!(
            m,
            TokenMismatch::MandatoryPolicyMismatch {
                expected: MandatoryPolicy::NoWriteUp,
                actual: MandatoryPolicy::NoReadUp
            }
        )
    });

    // 9. OwnerMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.token_owner = ADMINISTRATORS_SID.to_owned();
    assert_mismatch(d, |m| matches!(m, TokenMismatch::OwnerMismatch { .. }));

    // 10. DefaultDaclMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.default_dacl = TokenDefaultDacl::KeepBase;
    assert_mismatch(d, |m| {
        matches!(m, TokenMismatch::DefaultDaclMismatch { .. })
    });

    // 11. ProcessDaclMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.process_dacl.process_deny_mask = 0;
    assert_mismatch(d, |m| {
        matches!(m, TokenMismatch::ProcessDaclMismatch { .. })
    });

    // 12. UiAccessMismatch
    let mut d = ActualTokenDump::from_plan(&plan);
    d.ui_access = true;
    assert_mismatch(d, |m| {
        matches!(
            m,
            TokenMismatch::UiAccessMismatch {
                expected: false,
                actual: true
            }
        )
    });
}
