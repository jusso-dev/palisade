//! Tests of child-process inheritance and elevated-process hardening.

use super::*;
use crate::child_process::ImageFacts;
use crate::child_process::model::ImageMatch;
use crate::model::ContainmentProfileRef;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn launch(path: &str, depth: u32) -> ChildLaunch {
    ChildLaunch {
        parent_elevation_id: "elev-1".to_owned(),
        child: ImageFacts::from_path(path),
        depth,
        ..ChildLaunch::default()
    }
}

fn compile(action: ElevationAction, children: ChildInheritance) -> CompiledInheritance {
    CompiledInheritance::compile(&children, action).unwrap()
}

fn mode(mode: InheritanceMode) -> ChildInheritance {
    ChildInheritance {
        mode,
        ..ChildInheritance::default()
    }
}

fn group(names: &[&str]) -> Option<ImageMatch> {
    Some(ImageMatch::names(names.iter().copied()))
}

fn hardening(flags: HardeningFlags, action: ElevationAction) -> Hardening {
    Hardening::compile(&flags, action).unwrap()
}

// ---------------------------------------------------------------------------
// Inheritance
// ---------------------------------------------------------------------------

#[test]
fn default_reevaluates_with_child_of_elevated_context() {
    let c = compile(
        ElevationAction::OnDemandElevate,
        ChildInheritance::default(),
    );
    assert_eq!(c.mode(), InheritanceMode::Reevaluate);
    assert_eq!(c.max_depth(), Some(1));
    // Acceptance: notepad → File > Open → cmd.exe yields a medium cmd.
    let d = c.decide(&launch(r"C:\Windows\System32\cmd.exe", 1));
    assert_eq!(d.outcome, ChildOutcome::Reevaluate);
    assert_eq!(d.reason, ChildReason::ReevaluateMode);
    assert_eq!(d.context.launch_source, LaunchSource::ChildOfElevated);
    assert_eq!(d.context.parent_elevation_id, "elev-1");
    assert!(!d.elevated());
    assert!(d.creates());
    assert!(!d.emits_event());
}

#[test]
fn execution_block_is_never_turned_into_allow() {
    for m in [
        InheritanceMode::Reevaluate,
        InheritanceMode::InheritAll,
        InheritanceMode::InheritIfRequired,
        InheritanceMode::DenyChildren,
    ] {
        let c = compile(ElevationAction::Installer, mode(m));
        let mut l = launch(r"C:\setup\custom.exe", 1);
        l.execution = ExecutionVerdict::Blocked;
        l.requires_elevation = true;
        let d = c.decide(&l);
        assert_eq!(d.outcome, ChildOutcome::Block);
        assert_eq!(d.reason, ChildReason::ExecutionBlocked);
        assert!(!d.creates());
        assert!(d.emits_event());
    }
}

#[test]
fn benign_hosts_get_standard_token() {
    for m in [InheritanceMode::InheritAll, InheritanceMode::DenyChildren] {
        let c = compile(ElevationAction::Installer, mode(m));
        for p in [r"C:\Windows\System32\conhost.exe", "WerFault.exe"] {
            let d = c.decide(&launch(p, 1));
            assert_eq!(d.outcome, ChildOutcome::Standard, "{p}");
            assert_eq!(d.reason, ChildReason::BenignHost);
        }
    }
    let renamed = ImageFacts {
        file_name: Some("x.exe".into()),
        original_filename: Some("CONHOST.EXE".into()),
        ..ImageFacts::default()
    };
    assert!(is_benign_host(&renamed));
    assert!(!is_benign_host(&ImageFacts::default()));
}

#[test]
fn inherit_all_installer_elevates_custom_actions_but_guards_shells() {
    let c = compile(
        ElevationAction::Installer,
        mode(InheritanceMode::InheritAll),
    );
    assert_eq!(c.max_depth(), None);
    let d = c.decide(&launch(r"C:\Windows\Installer\MSI1234.tmp\action.exe", 5));
    assert_eq!(d.outcome, ChildOutcome::Inherit);
    assert_eq!(d.reason, ChildReason::Inherited);
    assert!(d.elevated());
    let d = c.decide(&launch(r"C:\Windows\System32\cmd.exe", 1));
    assert_eq!(d.outcome, ChildOutcome::Reevaluate);
    assert_eq!(d.reason, ChildReason::ShellGuard);
    // A renamed shell is caught by its original file name.
    let renamed = ChildLaunch {
        child: ImageFacts {
            path: Some(r"C:\Users\u\Downloads\notashell.exe".into()),
            original_filename: Some("PowerShell.EXE".into()),
            ..ImageFacts::default()
        },
        ..launch("", 1)
    };
    assert_eq!(c.decide(&renamed).reason, ChildReason::ShellGuard);
}

#[test]
fn allow_shell_inheritance_inherits_and_audits() {
    let c = compile(
        ElevationAction::Installer,
        ChildInheritance {
            mode: InheritanceMode::InheritAll,
            allow_shell_inheritance: true,
            ..ChildInheritance::default()
        },
    );
    let d = c.decide(&launch("cmd.exe", 1));
    assert_eq!(d.outcome, ChildOutcome::Inherit);
    assert_eq!(d.reason, ChildReason::ShellInheritanceAllowed);
    assert!(d.audit);
    assert!(d.emits_event());
}

#[test]
fn max_depth_defaults_and_limits() {
    let c = compile(ElevationAction::Always, mode(InheritanceMode::InheritAll));
    assert_eq!(c.decide(&launch("a.exe", 1)).outcome, ChildOutcome::Inherit);
    let d = c.decide(&launch("a.exe", 2));
    assert_eq!(d.outcome, ChildOutcome::Reevaluate);
    assert_eq!(d.reason, ChildReason::DepthExceeded);
    let c = compile(
        ElevationAction::Installer,
        ChildInheritance {
            mode: InheritanceMode::InheritAll,
            max_depth: Some(3),
            ..ChildInheritance::default()
        },
    );
    assert_eq!(c.max_depth(), Some(3));
    assert_eq!(c.decide(&launch("a.exe", 3)).outcome, ChildOutcome::Inherit);
    assert_eq!(
        c.decide(&launch("a.exe", 4)).reason,
        ChildReason::DepthExceeded
    );
}

#[test]
fn inherit_matching_and_negate() {
    let c = compile(
        ElevationAction::Request,
        ChildInheritance {
            mode: InheritanceMode::InheritMatching,
            child_group: group(&["helper.exe"]),
            ..ChildInheritance::default()
        },
    );
    assert_eq!(
        c.decide(&launch("helper.exe", 1)).outcome,
        ChildOutcome::Inherit
    );
    let d = c.decide(&launch("other.exe", 1));
    assert_eq!(d.outcome, ChildOutcome::Reevaluate);
    assert_eq!(d.reason, ChildReason::NotInChildGroup);

    let c = compile(
        ElevationAction::Request,
        ChildInheritance {
            mode: InheritanceMode::InheritMatching,
            child_group: group(&["helper.exe"]),
            negate: true,
            ..ChildInheritance::default()
        },
    );
    assert_eq!(
        c.decide(&launch("helper.exe", 1)).reason,
        ChildReason::NotInChildGroup
    );
    assert_eq!(
        c.decide(&launch("other.exe", 1)).outcome,
        ChildOutcome::Inherit
    );
    // The shell guard still applies to an "inherit except" group.
    assert_eq!(
        c.decide(&launch("rundll32.exe", 1)).reason,
        ChildReason::ShellGuard
    );
}

#[test]
fn inherit_if_required() {
    let c = compile(
        ElevationAction::Installer,
        mode(InheritanceMode::InheritIfRequired),
    );
    let d = c.decide(&launch("plain.exe", 1));
    assert_eq!(d.outcome, ChildOutcome::Standard);
    assert_eq!(d.reason, ChildReason::ElevationNotRequired);
    let mut l = launch("needs-admin.exe", 2);
    l.requires_elevation = true;
    assert_eq!(c.decide(&l).outcome, ChildOutcome::Inherit);
}

#[test]
fn deny_children_with_and_without_group() {
    let c = compile(
        ElevationAction::OnDemandElevate,
        mode(InheritanceMode::DenyChildren),
    );
    assert!(c.native_child_restriction());
    let d = c.decide(&launch("anything.exe", 1));
    assert_eq!(d.outcome, ChildOutcome::Deny);
    assert_eq!(d.reason, ChildReason::DenyChildren);
    assert!(d.emits_event());

    let c = compile(
        ElevationAction::OnDemandElevate,
        ChildInheritance {
            mode: InheritanceMode::DenyChildren,
            child_group: group(&["allowed.exe"]),
            ..ChildInheritance::default()
        },
    );
    assert!(!c.native_child_restriction());
    let d = c.decide(&launch("allowed.exe", 1));
    assert_eq!(d.outcome, ChildOutcome::Reevaluate);
    assert_eq!(d.reason, ChildReason::ExemptFromDeny);
    assert_eq!(c.decide(&launch("x.exe", 1)).outcome, ChildOutcome::Deny);

    let c = compile(
        ElevationAction::OnDemandElevate,
        ChildInheritance {
            mode: InheritanceMode::DenyChildren,
            child_group: group(&["allowed.exe"]),
            negate: true,
            ..ChildInheritance::default()
        },
    );
    assert_eq!(
        c.decide(&launch("allowed.exe", 1)).outcome,
        ChildOutcome::Deny
    );
    assert_eq!(
        c.decide(&launch("x.exe", 1)).reason,
        ChildReason::ExemptFromDeny
    );
}

#[test]
fn compile_errors() {
    let err = |spec: ChildInheritance| {
        CompiledInheritance::compile(&spec, ElevationAction::Always).unwrap_err()
    };
    assert_eq!(
        err(mode(InheritanceMode::InheritMatching)),
        InheritanceError::MissingChildGroup
    );
    assert_eq!(
        err(ChildInheritance {
            negate: true,
            ..mode(InheritanceMode::DenyChildren)
        }),
        InheritanceError::NegateWithoutChildGroup
    );
    assert_eq!(
        err(ChildInheritance {
            child_group: group(&["a.exe"]),
            ..mode(InheritanceMode::InheritAll)
        }),
        InheritanceError::ChildGroupUnused(InheritanceMode::InheritAll)
    );
    assert_eq!(
        err(ChildInheritance {
            max_depth: Some(0),
            ..ChildInheritance::default()
        }),
        InheritanceError::ZeroMaxDepth
    );
    let e = err(ChildInheritance {
        child_group: Some(ImageMatch::default()),
        ..mode(InheritanceMode::InheritMatching)
    });
    assert!(matches!(e, InheritanceError::ChildGroup(_)));
    for e in [
        InheritanceError::MissingChildGroup,
        InheritanceError::NegateWithoutChildGroup,
        InheritanceError::ChildGroupUnused(InheritanceMode::Reevaluate),
        InheritanceError::ZeroMaxDepth,
        e,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn mode_helpers_and_lists() {
    assert!(!InheritanceMode::Reevaluate.inherits());
    assert!(!InheritanceMode::DenyChildren.inherits());
    assert!(InheritanceMode::InheritAll.inherits());
    assert!(InheritanceMode::DenyChildren.uses_child_group());
    assert!(!InheritanceMode::InheritIfRequired.uses_child_group());
    for n in OS_SHELLS_AND_LOLBINS.iter().chain(BENIGN_CHILD_HOSTS) {
        assert_eq!(*n, n.to_lowercase(), "lists are lower case");
    }
    assert!(is_shell_or_lolbin(&ImageFacts::from_path("REGEDIT.EXE")));
    assert!(!is_shell_or_lolbin(&ImageFacts::from_path("notepad.exe")));
}

#[test]
fn children_section_serde() {
    let spec: ChildInheritance = serde_json::from_str(
        r#"{"mode":"inherit_matching","child_group":{"names":["a.exe"]},"negate":true,"max_depth":2,"allow_shell_inheritance":true}"#,
    )
    .unwrap();
    assert_eq!(spec.mode, InheritanceMode::InheritMatching);
    assert!(spec.negate && spec.allow_shell_inheritance);
    let back = serde_json::to_value(&spec).unwrap();
    assert_eq!(back["max_depth"], 2);
    let def = serde_json::to_value(ChildInheritance::default()).unwrap();
    assert_eq!(def, serde_json::json!({"mode": "reevaluate"}));
    assert!(serde_json::from_str::<ChildInheritance>(r#"{"bogus":1}"#).is_err());
    assert_eq!(
        serde_json::to_value(LaunchSource::ChildOfElevated).unwrap(),
        "child_of_elevated"
    );
    for s in [LaunchSource::Direct, LaunchSource::OnDemand] {
        let v = serde_json::to_value(s).unwrap();
        assert_eq!(serde_json::from_value::<LaunchSource>(v).unwrap(), s);
    }
}

// ---------------------------------------------------------------------------
// Hardening
// ---------------------------------------------------------------------------

#[test]
fn hardening_defaults() {
    let f = HardeningFlags::default();
    assert!(f.secure_common_dialogs);
    assert!(f.dll_planting_protection);
    assert!(!f.launch_from_protected_copy);
    assert!(f.kill_on_expiry);
    assert!(f.block_debugger_attach);
    assert_eq!(f.expiry_warning_seconds, vec![300, 60]);
    let m = f.mitigation_policies;
    assert!(m.image_load_no_remote && m.image_load_no_low_label);
    assert!(!m.child_process_restricted && !m.os_vendor_signed_only);

    let h = hardening(f.clone(), ElevationAction::OnDemandElevate);
    assert!(h.blocks_persistence());
    assert!(h.kill_on_expiry());
    assert_eq!(h.expiry_warnings(), &[300, 60]);
    assert_eq!(h.containment_profile(), None);
    assert_eq!(h.flags(), &f);
    assert!(hardening(f.clone(), ElevationAction::Request).blocks_persistence());
    assert!(!hardening(f.clone(), ElevationAction::Installer).blocks_persistence());
    let explicit = HardeningFlags {
        block_persistence_creation: Some(true),
        ..f
    };
    assert!(hardening(explicit, ElevationAction::Installer).blocks_persistence());
}

#[test]
fn hardening_compile_errors() {
    let err = |f: HardeningFlags| Hardening::compile(&f, ElevationAction::Always).unwrap_err();
    let base = HardeningFlags::default();
    assert_eq!(
        err(HardeningFlags {
            expiry_warning_seconds: vec![60, 0],
            ..base.clone()
        }),
        HardeningError::ZeroExpiryWarning
    );
    assert_eq!(
        err(HardeningFlags {
            expiry_warning_seconds: vec![60, 300],
            ..base.clone()
        }),
        HardeningError::ExpiryWarningsUnordered
    );
    assert_eq!(
        err(HardeningFlags {
            allowed_image_sha256: vec!["zz".into()],
            ..base.clone()
        }),
        HardeningError::InvalidSha256("zz".into())
    );
    assert_eq!(
        err(HardeningFlags {
            allowed_image_sha256: vec!["g".repeat(64)],
            ..base.clone()
        }),
        HardeningError::InvalidSha256("g".repeat(64))
    );
    assert_eq!(
        err(HardeningFlags {
            content: vec![" ".into()],
            ..base
        }),
        HardeningError::EmptyPattern
    );
    for e in [
        HardeningError::ZeroExpiryWarning,
        HardeningError::ExpiryWarningsUnordered,
        HardeningError::InvalidSha256("x".into()),
        HardeningError::EmptyPattern,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn secure_common_dialogs_guard() {
    let h = hardening(
        HardeningFlags {
            content: vec![r"C:\Program Files\App\data\*".into()],
            ..HardeningFlags::default()
        },
        ElevationAction::OnDemandElevate,
    );
    assert_eq!(h.dialog_child(true), GuardVerdict::Deny);
    assert_eq!(h.dialog_child(false), GuardVerdict::Allow);
    assert_eq!(
        h.file_operation(
            FileOperationKind::Rename,
            r"C:\Windows\System32\drivers\x.sys"
        ),
        GuardVerdict::Deny
    );
    assert_eq!(
        h.file_operation(
            FileOperationKind::Delete,
            "c:/program files/app/data/cfg.ini"
        ),
        GuardVerdict::AllowContent
    );
    assert_eq!(
        h.file_operation(FileOperationKind::Overwrite, r"C:\ProgramData\x"),
        GuardVerdict::Deny
    );
    assert_eq!(
        h.file_operation(FileOperationKind::Other, r"C:\Windows\x"),
        GuardVerdict::Allow
    );
    assert_eq!(
        h.file_operation(FileOperationKind::Rename, r"C:\Users\u\x"),
        GuardVerdict::Allow
    );
    let off = hardening(
        HardeningFlags {
            secure_common_dialogs: false,
            ..HardeningFlags::default()
        },
        ElevationAction::Always,
    );
    assert_eq!(off.dialog_child(true), GuardVerdict::Allow);
    assert_eq!(
        off.file_operation(FileOperationKind::Delete, r"C:\Windows\x"),
        GuardVerdict::Allow
    );
    assert!(is_protected_path(r"C:\Program Files (x86)\a"));
    assert!(!is_protected_path(r"D:\Windows\a"));
}

#[test]
fn dll_planting_launch_plans() {
    let downloads = LaunchTarget {
        image_user_writable: true,
        app_dir_user_writable: true,
    };
    let h = hardening(HardeningFlags::default(), ElevationAction::Always);
    // Acceptance: a planted DLL next to an app in Downloads is a refusal.
    assert_eq!(h.launch_plan(downloads), LaunchPlan::Refuse);
    assert_eq!(h.launch_plan(LaunchTarget::default()), LaunchPlan::InPlace);
    let staged = hardening(
        HardeningFlags {
            launch_from_protected_copy: true,
            ..HardeningFlags::default()
        },
        ElevationAction::Always,
    );
    // …or a staged launch.
    assert_eq!(staged.launch_plan(downloads), LaunchPlan::Staged);
    assert_eq!(
        staged.launch_plan(LaunchTarget {
            image_user_writable: true,
            app_dir_user_writable: false,
        }),
        LaunchPlan::Staged
    );
    assert_eq!(
        staged.launch_plan(LaunchTarget::default()),
        LaunchPlan::InPlace
    );
    let off = hardening(
        HardeningFlags {
            dll_planting_protection: false,
            ..HardeningFlags::default()
        },
        ElevationAction::Always,
    );
    assert_eq!(off.launch_plan(downloads), LaunchPlan::InPlace);
}

#[test]
fn dll_planting_image_loads() {
    let h = hardening(
        HardeningFlags {
            allowed_image_sha256: vec![SHA.to_uppercase()],
            allowed_image_publishers: vec!["Example Corp*".into()],
            ..HardeningFlags::default()
        },
        ElevationAction::Always,
    );
    let img = |writable: Option<bool>| ImageLoad {
        image: ImageFacts {
            path: Some(r"C:\Users\u\Downloads\version.dll".into()),
            user_writable: writable,
            ..ImageFacts::default()
        },
        from_staging: false,
    };
    // Acceptance: a planted version.dll is never loaded.
    let v = h.image_load(&img(Some(true)));
    assert_eq!(v, ImageLoadVerdict::Block);
    assert!(v.blocks());
    assert_eq!(h.image_load(&img(None)), ImageLoadVerdict::BlockUnknown);
    assert!(ImageLoadVerdict::BlockUnknown.blocks());
    assert_eq!(h.image_load(&img(Some(false))), ImageLoadVerdict::Allow);
    assert!(!ImageLoadVerdict::Allow.blocks());
    let mut hashed = img(Some(true));
    hashed.image.sha256 = Some(SHA.into());
    assert_eq!(h.image_load(&hashed), ImageLoadVerdict::AllowListed);
    let mut signed = img(Some(true));
    signed.image.publisher = Some("Example Corp Ltd".into());
    assert_eq!(h.image_load(&signed), ImageLoadVerdict::AllowListed);
    let mut other = img(Some(true));
    other.image.sha256 = Some("b".repeat(64));
    other.image.publisher = Some("Someone".into());
    assert_eq!(h.image_load(&other), ImageLoadVerdict::Block);
    let mut staged = img(Some(true));
    staged.from_staging = true;
    assert_eq!(h.image_load(&staged), ImageLoadVerdict::AllowStaged);
    let off = hardening(
        HardeningFlags {
            dll_planting_protection: false,
            ..HardeningFlags::default()
        },
        ElevationAction::Always,
    );
    assert_eq!(off.image_load(&img(Some(true))), ImageLoadVerdict::Allow);
}

#[test]
fn persistence_blocking() {
    let h = hardening(HardeningFlags::default(), ElevationAction::OnDemandElevate);
    for kind in [
        PersistenceKind::ScheduledTask,
        PersistenceKind::Service,
        PersistenceKind::WmiSubscription,
    ] {
        assert!(h.blocks_persistence_attempt(PersistenceAttempt {
            kind,
            runs_as_system: true,
        }));
        assert!(!h.blocks_persistence_attempt(PersistenceAttempt {
            kind,
            runs_as_system: false,
        }));
    }
    let installer = hardening(HardeningFlags::default(), ElevationAction::Installer);
    assert!(!installer.blocks_persistence_attempt(PersistenceAttempt {
        kind: PersistenceKind::Service,
        runs_as_system: true,
    }));
}

#[test]
fn debugger_attach() {
    let h = hardening(HardeningFlags::default(), ElevationAction::Always);
    let all = 0x001F_FFFF;
    let d = h.handle_request(HandleRequest {
        requester_elevated: false,
        access: all,
        debug_attach: true,
    });
    assert_eq!(d.granted & DEBUGGER_DENIED_ACCESS, 0);
    assert_eq!(d.stripped, DEBUGGER_DENIED_ACCESS);
    assert!(d.debug_denied);
    let elevated = h.handle_request(HandleRequest {
        requester_elevated: true,
        access: all,
        debug_attach: true,
    });
    assert_eq!(elevated.granted, all);
    assert!(!elevated.debug_denied);
    let off = hardening(
        HardeningFlags {
            block_debugger_attach: false,
            ..HardeningFlags::default()
        },
        ElevationAction::Always,
    );
    let d = off.handle_request(HandleRequest {
        requester_elevated: false,
        access: all,
        debug_attach: true,
    });
    assert_eq!((d.granted, d.stripped, d.debug_denied), (all, 0, false));
}

#[test]
fn mitigation_plans() {
    let rule = ElevationRuleHardening {
        children: mode(InheritanceMode::DenyChildren),
        ..ElevationRuleHardening::new(ElevationAction::OnDemandElevate)
    }
    .compile()
    .unwrap();
    let plan = rule.mitigation_plan();
    assert!(plan.child_process_restricted);
    assert!(plan.image_load_no_remote && plan.image_load_no_low_label);
    assert!(!plan.os_vendor_signed_only);
    let rule = ElevationRuleHardening::new(ElevationAction::Always)
        .compile()
        .unwrap();
    assert!(!rule.mitigation_plan().child_process_restricted);
    let mut spec = ElevationRuleHardening::new(ElevationAction::Always);
    spec.hardening.mitigation_policies = MitigationPolicies {
        child_process_restricted: true,
        image_load_no_remote: false,
        image_load_no_low_label: false,
        os_vendor_signed_only: true,
    };
    let plan = spec.compile().unwrap().mitigation_plan();
    assert!(plan.child_process_restricted && plan.os_vendor_signed_only);
    assert!(!plan.image_load_no_remote && !plan.image_load_no_low_label);
}

#[test]
fn containment_hand_off() {
    let id: ContainmentProfileRef = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e01"
        .parse()
        .map(ContainmentProfileRef)
        .unwrap();
    let h = hardening(
        HardeningFlags {
            containment_profile: Some(id),
            ..HardeningFlags::default()
        },
        ElevationAction::Always,
    );
    assert_eq!(h.containment_profile(), Some(id));
}

#[test]
fn staging_dirs() {
    assert_eq!(
        staging_dir(r"C:\ProgramData\", "elev-01_a").unwrap(),
        r"C:\ProgramData\Palisade\staging\elev-01_a"
    );
    for bad in ["", "..", r"a\b", "a/b", &"x".repeat(65)] {
        assert!(matches!(
            staging_dir(r"C:\ProgramData", bad),
            Err(StagingPathError::InvalidElevationId(_))
        ));
    }
    for root in ["", "ProgramData", r"\\server\share", "1:"] {
        assert!(matches!(
            staging_dir(root, "e1"),
            Err(StagingPathError::InvalidRoot(_))
        ));
    }
    assert!(
        !StagingPathError::InvalidRoot("x".into())
            .to_string()
            .is_empty()
    );
    assert!(
        !StagingPathError::InvalidElevationId("x".into())
            .to_string()
            .is_empty()
    );
    assert_eq!(STAGING_ACL_SIDS, ["S-1-5-32-544", "S-1-5-18"]);
}

#[test]
fn hardening_section_serde() {
    let f: HardeningFlags = serde_json::from_str(
        r#"{"secure_common_dialogs":false,"block_persistence_creation":false,"mitigation_policies":{"os_vendor_signed_only":true}}"#,
    )
    .unwrap();
    assert!(!f.secure_common_dialogs);
    assert!(f.dll_planting_protection);
    assert_eq!(f.block_persistence_creation, Some(false));
    assert!(f.mitigation_policies.os_vendor_signed_only);
    assert!(f.mitigation_policies.image_load_no_remote);
    let v = serde_json::to_value(HardeningFlags::default()).unwrap();
    assert!(v.get("block_persistence_creation").is_none());
    assert_eq!(v["expiry_warning_seconds"], serde_json::json!([300, 60]));
    assert!(serde_json::from_str::<HardeningFlags>(r#"{"nope":true}"#).is_err());
}

// ---------------------------------------------------------------------------
// Rule sections and lint
// ---------------------------------------------------------------------------

#[test]
fn rule_compile_errors() {
    let mut spec = ElevationRuleHardening::new(ElevationAction::Always);
    spec.children.max_depth = Some(0);
    let e = spec.compile().unwrap_err();
    assert_eq!(
        e,
        RuleHardeningError::Children(InheritanceError::ZeroMaxDepth)
    );
    assert!(e.to_string().starts_with("children"));
    let mut spec = ElevationRuleHardening::new(ElevationAction::Always);
    spec.hardening.expiry_warning_seconds = vec![0];
    let e = spec.compile().unwrap_err();
    assert_eq!(
        e,
        RuleHardeningError::Hardening(HardeningError::ZeroExpiryWarning)
    );
    assert!(e.to_string().starts_with("hardening"));
}

#[test]
fn rule_serde_round_trip() {
    let spec: ElevationRuleHardening =
        serde_json::from_str(r#"{"action":"installer","children":{"mode":"inherit_all"}}"#)
            .unwrap();
    assert_eq!(spec.action, ElevationAction::Installer);
    assert_eq!(spec.hardening, HardeningFlags::default());
    let back: ElevationRuleHardening =
        serde_json::from_value(serde_json::to_value(&spec).unwrap()).unwrap();
    assert_eq!(back, spec);
    let compiled = spec.compile().unwrap();
    assert_eq!(compiled.action, ElevationAction::Installer);
    assert_eq!(compiled.children.mode(), InheritanceMode::InheritAll);
    assert!(!ElevationAction::Always.is_installer());
    assert!(ElevationAction::Installer.is_installer());
}

fn codes(spec: &ElevationRuleHardening) -> Vec<LintCode> {
    spec.lint().into_iter().map(|w| w.code).collect()
}

#[test]
fn lint_defaults_are_clean() {
    for a in [
        ElevationAction::Always,
        ElevationAction::OnDemandElevate,
        ElevationAction::Request,
        ElevationAction::Installer,
    ] {
        assert!(codes(&ElevationRuleHardening::new(a)).is_empty(), "{a:?}");
    }
}

#[test]
fn lint_children() {
    let mut s = ElevationRuleHardening::new(ElevationAction::OnDemandElevate);
    s.children.mode = InheritanceMode::InheritAll;
    s.children.allow_shell_inheritance = true;
    s.children.max_depth = Some(3);
    assert_eq!(
        codes(&s),
        [
            LintCode::InheritAllNotInstaller,
            LintCode::ShellInheritanceAllowed,
            LintCode::DeepInheritance,
        ]
    );
    let w = s.lint()[0];
    assert_eq!(w.at, "children.mode");
    s.action = ElevationAction::Installer;
    assert_eq!(codes(&s), [LintCode::ShellInheritanceAllowed]);

    let mut s = ElevationRuleHardening::new(ElevationAction::Always);
    s.children.allow_shell_inheritance = true;
    assert_eq!(codes(&s), [LintCode::ShellInheritanceUnused]);

    let mut s = ElevationRuleHardening::new(ElevationAction::Always);
    s.children.mode = InheritanceMode::InheritMatching;
    s.children.child_group = group(&["a.exe"]);
    s.children.negate = true;
    assert_eq!(codes(&s), [LintCode::InheritExcept]);
    s.children.mode = InheritanceMode::DenyChildren;
    s.children.max_depth = Some(5);
    assert!(codes(&s).is_empty());
}

#[test]
fn lint_hardening() {
    let mut s = ElevationRuleHardening::new(ElevationAction::Request);
    s.hardening = HardeningFlags {
        secure_common_dialogs: false,
        dll_planting_protection: false,
        block_persistence_creation: Some(false),
        kill_on_expiry: false,
        block_debugger_attach: false,
        mitigation_policies: MitigationPolicies {
            os_vendor_signed_only: true,
            ..MitigationPolicies::default()
        },
        ..HardeningFlags::default()
    };
    assert_eq!(
        codes(&s),
        [
            LintCode::SecureDialogsOff,
            LintCode::DllPlantingProtectionOff,
            LintCode::PersistenceAllowed,
            LintCode::KillOnExpiryOff,
            LintCode::DebuggerAttachAllowed,
            LintCode::OsVendorSignedOnly,
        ]
    );
    s.action = ElevationAction::Installer;
    assert!(!codes(&s).contains(&LintCode::PersistenceAllowed));
}
