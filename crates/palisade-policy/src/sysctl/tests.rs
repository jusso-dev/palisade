//! System controls tests (#179), including the acceptance criteria that
//! are decided in this crate.

use super::evaluate::{
    DEFAULT_PROTECTED_CHANNELS, PALISADE_SERVICES, access, active_override, alert_for_activity,
    alert_for_os_event, dacl_drifted, dacl_policy_for, decide_eventlog_clear, decide_group_change,
    decide_service, decide_uninstall, default_protected_services, detect_eventlog_command,
    detect_package_removal, detect_uninstall, evtx_channel, file_name, is_os_shutdown_caller,
    is_os_shutdown_path, is_protected_group, plan_app_termination, plan_handle_access,
    plan_handle_access_with_system_root, protected_groups, revert_op, service_sddl, wildcard,
};
use super::model::{MAX_BODY_CHARS, MAX_CAPTION_CHARS, MAX_PATTERN_CHARS, MAX_RULES};
use super::presets::{PALISADE_IMAGES, PRESET_PREFIX, apply_self_protection, self_protection};
use super::*;

const NOW: i64 = 1_000;

fn ov(source: OverrideSource, control: ControlKind, target: &str, expires_at: i64) -> Override {
    Override {
        source,
        control,
        target_pattern: target.into(),
        expires_at,
    }
}

// ---------------------------------------------------------------------------
// Model and validation
// ---------------------------------------------------------------------------

#[test]
fn defaults_are_off_and_round_trip() {
    let c = SystemControls::default();
    assert_eq!(c.uninstall.mode, ControlMode::Off);
    assert_eq!(c.app_termination.mode, ControlMode::Off);
    assert!(c.event_log.default_protected);
    assert!(c.service.default_options.windows_update);
    assert!(c.service.default_options.volume_shadow_copy);
    assert!(!c.service.default_options.application_identity);
    assert!(c.validate().is_ok());

    let parsed: SystemControls = serde_json::from_str("{}").unwrap();
    assert_eq!(parsed, c);
    let json = serde_json::to_string(&self_protection()).unwrap();
    let back: SystemControls = serde_json::from_str(&json).unwrap();
    assert_eq!(back, self_protection());
    assert!(back.validate().is_ok());
}

#[test]
fn serde_defaults_fill_rule_fields() {
    let json = r#"{
        "uninstall": {"mode": "enforce", "rules": [{"id": "a", "action": "deny", "operations": ["uninstall"]}]},
        "event_log": {"mode": "audit"},
        "terminate": {"rules": [{"id": "t", "protected_process_match": {"name_pattern": "x.exe"}}]},
        "app_termination": {"triggers": [{"trigger": "manual"}]},
        "service": {"default_options": {}}
    }"#;
    let c: SystemControls = serde_json::from_str(json).unwrap();
    assert_eq!(c.uninstall.rules[0].product_name_pattern, "*");
    assert_eq!(c.uninstall.rules[0].publisher_pattern, "*");
    assert_eq!(c.uninstall.rules[0].version_pattern, "*");
    assert!(c.event_log.default_protected);
    assert!(c.terminate.rules[0].allow_graceful);
    assert!(c.app_termination.triggers[0].send_close);
    assert_eq!(c.app_termination.triggers[0].wait_seconds, 30);
    assert!(c.service.default_options.windows_update);
    assert!(c.validate().is_ok());
}

#[test]
fn unknown_fields_are_refused() {
    assert!(serde_json::from_str::<SystemControls>(r#"{"nope": 1}"#).is_err());
    assert!(serde_json::from_str::<SystemControls>(r#"{"uninstall": {"x": 1}}"#).is_err());
}

#[test]
fn schema_generates() {
    let schema = schemars::schema_for!(SystemControls);
    let text = serde_json::to_string(&schema).unwrap();
    assert!(text.contains("protect_from_everyone"));
    assert!(text.contains("change_dacl"));
}

fn uninstall_rule(id: &str, action: UninstallAction, name: &str) -> UninstallRule {
    UninstallRule {
        id: id.into(),
        action,
        product_name_pattern: name.into(),
        publisher_pattern: "*".into(),
        version_pattern: "*".into(),
        operations: vec![UninstallOperation::Uninstall],
    }
}

fn service_rule(
    id: &str,
    action: ServiceAction,
    svc: &str,
    ops: &[ServiceOperation],
) -> ServiceRule {
    ServiceRule {
        id: id.into(),
        action,
        service_name_pattern: Some(svc.into()),
        display_name_pattern: None,
        operations: ops.to_vec(),
        users: Vec::new(),
    }
}

fn pm_name(n: &str) -> ProcessMatch {
    ProcessMatch {
        name_pattern: Some(n.into()),
        ..ProcessMatch::default()
    }
}

fn paths(errors: &[SysctlError]) -> Vec<String> {
    errors.iter().map(|e| e.path.clone()).collect()
}

#[test]
fn validation_reports_every_problem() {
    let long = "x".repeat(MAX_PATTERN_CHARS + 1);
    let mut c = SystemControls::default();
    let mut bad_ops = uninstall_rule("u2", UninstallAction::Deny, "");
    bad_ops.operations.clear();
    c.uninstall.rules = vec![
        uninstall_rule("u1", UninstallAction::Deny, "*"),
        uninstall_rule("u1", UninstallAction::Deny, "*"),
        bad_ops,
        uninstall_rule("", UninstallAction::Deny, "*"),
        uninstall_rule(&long, UninstallAction::Deny, "*"),
    ];
    let mut both = service_rule("s1", ServiceAction::Deny, "a", &[]);
    both.display_name_pattern = Some("b".into());
    let mut neither = service_rule("s2", ServiceAction::Deny, "a", &[ServiceOperation::Stop]);
    neither.service_name_pattern = None;
    let mut display = service_rule("s3", ServiceAction::Deny, "a", &[ServiceOperation::Stop]);
    display.service_name_pattern = None;
    display.display_name_pattern = Some(String::new());
    display.users = vec![String::new()];
    c.service.rules = vec![both, neither, display];
    c.service.dacl_policies = vec![ServiceDaclPolicy {
        service_name_pattern: String::new(),
        level: ServiceDaclLevel::QueryOnly,
    }];
    c.event_log.rules = vec![EventLogRule {
        id: "e".into(),
        action: EventLogAction::Deny,
        channel_pattern: String::new(),
    }];
    c.terminate.rules = vec![TerminationRule {
        id: "t".into(),
        protected_process_match: ProcessMatch::default(),
        allow_graceful: true,
        exempt_callers: vec![ProcessMatch {
            path_pattern: Some(String::new()),
            name_pattern: Some("a".into()),
            publisher_pattern: Some(long.clone()),
        }],
    }];
    let trig = |t| TriggerSettings {
        trigger: t,
        warning: Some(TerminationWarning {
            caption: "c".repeat(MAX_CAPTION_CHARS + 1),
            body: "b".repeat(MAX_BODY_CHARS + 1),
        }),
        send_close: true,
        wait_seconds: 121,
    };
    c.app_termination.triggers = vec![
        trig(TerminationTrigger::Manual),
        trig(TerminationTrigger::Manual),
    ];
    c.app_termination.never_terminate = vec![ProcessMatch::default()];
    c.local_groups.custom_groups = vec![String::new()];

    let errors = c.validate().unwrap_err();
    let p = paths(&errors);
    for want in [
        "uninstall.rules[1].id",
        "uninstall.rules[2].product_name_pattern",
        "uninstall.rules[2].operations",
        "uninstall.rules[3].id",
        "uninstall.rules[4].id",
        "service.rules[0]",
        "service.rules[0].operations",
        "service.rules[1]",
        "service.rules[2].display_name_pattern",
        "service.rules[2].users[0]",
        "service.dacl_policies[0].service_name_pattern",
        "event_log.rules[0].channel_pattern",
        "terminate.rules[0].protected_process_match",
        "terminate.rules[0].exempt_callers[0].path_pattern",
        "terminate.rules[0].exempt_callers[0].publisher_pattern",
        "app_termination.triggers[1].trigger",
        "app_termination.triggers[0].wait_seconds",
        "app_termination.triggers[0].warning.caption",
        "app_termination.triggers[0].warning.body",
        "app_termination.never_terminate[0]",
        "local_groups.custom_groups[0]",
    ] {
        assert!(p.iter().any(|x| x == want), "missing {want} in {p:?}");
    }
    let shown = errors[0].to_string();
    assert!(shown.contains(": "));
    let boxed: Box<dyn std::error::Error> = Box::new(errors[0].clone());
    assert!(!boxed.to_string().is_empty());
}

#[test]
fn validation_refuses_too_many_rules() {
    let mut c = SystemControls::default();
    c.event_log.rules = (0..=MAX_RULES)
        .map(|i| EventLogRule {
            id: format!("e{i}"),
            action: EventLogAction::Deny,
            channel_pattern: "x".into(),
        })
        .collect();
    let errors = c.validate().unwrap_err();
    assert_eq!(paths(&errors), vec!["event_log.rules".to_owned()]);
}

#[test]
fn builtin_groups_have_well_known_sids_and_names() {
    let sids: Vec<_> = BuiltinGroup::ALL.iter().map(|g| g.sid()).collect();
    assert_eq!(
        sids,
        [
            "S-1-5-32-544",
            "S-1-5-32-555",
            "S-1-5-32-551",
            "S-1-5-32-578",
            "S-1-5-32-580"
        ]
    );
    let names: Vec<_> = BuiltinGroup::ALL.iter().map(|g| g.name()).collect();
    assert_eq!(
        names,
        [
            "Administrators",
            "Remote Desktop Users",
            "Backup Operators",
            "Hyper-V Administrators",
            "Remote Management Users"
        ]
    );
}

// ---------------------------------------------------------------------------
// Common helpers
// ---------------------------------------------------------------------------

#[test]
fn wildcard_and_file_name() {
    assert!(wildcard("palisade*", "PALISADE Agent"));
    assert!(wildcard("a?c", "abc"));
    assert!(!wildcard("a?c", "abbc"));
    assert_eq!(file_name(r"C:\x\y.exe"), "y.exe");
    assert_eq!(file_name("a/b"), "b");
    assert_eq!(file_name("plain"), "plain");
}

#[test]
fn overrides_need_control_target_and_time() {
    let o = [
        ov(
            OverrideSource::MaintenanceWindow,
            ControlKind::Service,
            "Other",
            NOW + 10,
        ),
        ov(
            OverrideSource::ServerException,
            ControlKind::Uninstall,
            "Tool*",
            NOW + 10,
        ),
        ov(
            OverrideSource::OfflineCode,
            ControlKind::Uninstall,
            "*",
            NOW,
        ),
    ];
    assert_eq!(
        active_override(&o, ControlKind::Uninstall, &["Tool X"], NOW),
        Some(OverrideSource::ServerException)
    );
    assert_eq!(
        active_override(&o, ControlKind::Uninstall, &["Else"], NOW),
        None
    );
    assert_eq!(
        active_override(&o, ControlKind::EventLog, &["Tool X"], NOW),
        None
    );
}

// ---------------------------------------------------------------------------
// Uninstall control
// ---------------------------------------------------------------------------

const GUID: &str = "{12345678-1234-1234-1234-1234567890AB}";

fn products() -> Vec<InstalledProduct> {
    vec![
        InstalledProduct {
            name: "Palisade Agent".into(),
            publisher: "Palisade Project".into(),
            version: "1.2.3".into(),
            product_code: Some(GUID.into()),
            uninstall_string: Some(format!("MsiExec.exe /X{GUID}")),
            quiet_uninstall_string: None,
            package_name: None,
        },
        InstalledProduct {
            name: "Archive Tool".into(),
            publisher: "Example Org".into(),
            version: "9.0".into(),
            product_code: None,
            uninstall_string: Some(r#""C:\Program Files\Archive\uninst.exe""#.into()),
            quiet_uninstall_string: Some(r#""C:\Program Files\Archive\uninst-q.exe" /S"#.into()),
            package_name: None,
        },
        InstalledProduct {
            name: "Notes".into(),
            publisher: "Example Org".into(),
            version: "2.0".into(),
            package_name: Some("Example.Notes_1.0.0.0_x64__abc".into()),
            ..InstalledProduct::default()
        },
    ]
}

#[test]
fn detects_msi_uninstall_repair_and_modify() {
    let p = products();
    let d = detect_uninstall(&format!("msiexec /x {GUID} /qn"), &p).unwrap();
    assert_eq!(
        (d.product, d.operation, d.via),
        (
            0,
            UninstallOperation::Uninstall,
            UninstallVia::WindowsInstaller
        )
    );
    let d = detect_uninstall(
        &format!(
            r"C:\Windows\System32\MSIEXEC.EXE /fa {}",
            GUID.to_lowercase()
        ),
        &p,
    )
    .unwrap();
    assert_eq!(d.operation, UninstallOperation::Repair);
    let d = detect_uninstall(&format!("msiexec -uninstall {GUID}"), &p).unwrap();
    assert_eq!(d.operation, UninstallOperation::Uninstall);
    let d = detect_uninstall(&format!("msiexec /i {GUID} REMOVE=Feature"), &p).unwrap();
    assert_eq!(d.operation, UninstallOperation::Modify);
    let d = detect_uninstall(&format!("msiexec /package {GUID} ADDLOCAL=ALL"), &p).unwrap();
    assert_eq!(d.operation, UninstallOperation::Modify);
    let d = detect_uninstall(&format!("msiexec /fa {GUID} /x"), &p).unwrap();
    assert_eq!(d.operation, UninstallOperation::Uninstall);
    let d = detect_uninstall(&format!("msiexec /i {GUID} REINSTALL=ALL"), &p).unwrap();
    assert_eq!(d.operation, UninstallOperation::Modify);
    // A plain install is not a modify.
    assert!(detect_uninstall(&format!("msiexec /i {GUID}"), &p).is_none());
    // No switch, no product code, an unknown product, or a malformed GUID.
    assert!(detect_uninstall(&format!("msiexec {GUID}"), &p).is_none());
    assert!(detect_uninstall("msiexec /x", &p).is_none());
    assert!(detect_uninstall("msiexec /x {00000000-0000-0000-0000-000000000000}", &p).is_none());
    assert!(detect_uninstall("msiexec /x {short}", &p).is_none());
    assert!(detect_uninstall("msiexec /x {never-closed", &p).is_none());
    assert!(detect_uninstall("msiexec /qn /log x.txt", &p).is_none());

    // Log path carrying a decoy GUID before `/x` must not mask the protected target.
    let decoy = "{00000000-0000-0000-0000-000000000000}";
    let d = detect_uninstall(
        &format!(r"msiexec /l*v C:\Temp\{decoy}.log /x {GUID} /qn"),
        &p,
    )
    .unwrap();
    assert_eq!((d.product, d.operation), (0, UninstallOperation::Uninstall));

    // Inline `/X{GUID}` and `/fa{GUID}` forms, plus switch-separated positional GUID.
    let d = detect_uninstall(&format!("msiexec /X{GUID}"), &p).unwrap();
    assert_eq!((d.product, d.operation), (0, UninstallOperation::Uninstall));
    let d = detect_uninstall(&format!("msiexec /fa{GUID}"), &p).unwrap();
    assert_eq!((d.product, d.operation), (0, UninstallOperation::Repair));
    let d = detect_uninstall(&format!("msiexec /x /qn {GUID}"), &p).unwrap();
    assert_eq!((d.product, d.operation), (0, UninstallOperation::Uninstall));

    // Multiple `/x` targets or decoy log before `/i` modify still catch the protected target.
    let d = detect_uninstall(&format!("msiexec /x {decoy} /x {GUID}"), &p).unwrap();
    assert_eq!((d.product, d.operation), (0, UninstallOperation::Uninstall));
    let d = detect_uninstall(
        &format!(r"msiexec /l*v C:\Temp\{decoy}.log /i {GUID} REMOVE=Feature"),
        &p,
    )
    .unwrap();
    assert_eq!((d.product, d.operation), (0, UninstallOperation::Modify));

    // A protected GUID appearing ONLY inside a `/l*v` log path for an unrelated MSI
    // is not treated as uninstalling the protected product.
    assert!(
        detect_uninstall(
            &format!(r"msiexec /l*v C:\Temp\{GUID}.log /i C:\Temp\other.msi REMOVE=Feature"),
            &p
        )
        .is_none()
    );
}

#[test]
fn detects_exe_uninstallers_and_package_removal() {
    let p = products();
    let d = detect_uninstall(r#""c:/program files/archive/UNINST.exe" /S"#, &p).unwrap();
    assert_eq!((d.product, d.via), (1, UninstallVia::ExeUninstaller));
    let d = detect_uninstall(r#""C:\Program Files\Archive\uninst-q.exe""#, &p).unwrap();
    assert_eq!(d.product, 1);
    assert!(detect_uninstall(r"C:\other.exe", &p).is_none());
    assert!(detect_uninstall("", &p).is_none());

    let d = detect_uninstall(
        "powershell -c Remove-AppxPackage example.notes_1.0.0.0_x64__abc",
        &p,
    )
    .unwrap();
    assert_eq!((d.product, d.via), (2, UninstallVia::PackageRemoval));
    let d = detect_uninstall(
        "pwsh.exe -c Remove-AppxProvisionedPackage -Online -PackageName Example.Notes_1.0.0.0_x64__abc",
        &p,
    )
    .unwrap();
    assert_eq!(d.product, 2);
    assert!(detect_uninstall("powershell -c Get-AppxPackage", &p).is_none());
    assert!(detect_uninstall("powershell -c Remove-AppxPackage Unknown", &p).is_none());

    let d = detect_package_removal("EXAMPLE.Notes_1.0.0.0_x64__abc", &p).unwrap();
    assert_eq!((d.product, d.operation), (2, UninstallOperation::Uninstall));
    assert!(detect_package_removal("none", &p).is_none());
}

fn uninstall_control(rules: Vec<UninstallRule>) -> UninstallControl {
    UninstallControl {
        mode: ControlMode::Enforce,
        rules,
    }
}

fn ureq(p: &InstalledProduct, op: UninstallOperation, approved: bool) -> UninstallRequest<'_> {
    UninstallRequest {
        product: p.as_ref(),
        operation: op,
        elevation_approved: approved,
    }
}

#[test]
fn uninstall_rules_most_specific_wins() {
    let p = products();
    let c = uninstall_control(vec![
        uninstall_rule("deny-all", UninstallAction::Deny, "*"),
        uninstall_rule("allow-archive", UninstallAction::Allow, "Archive*"),
        UninstallRule {
            publisher_pattern: "Palisade*".into(),
            version_pattern: "1.*".into(),
            ..uninstall_rule(
                "elevate-palisade",
                UninstallAction::Elevate,
                "Palisade Agent",
            )
        },
    ]);
    let d = decide_uninstall(
        &c,
        &ureq(&p[1], UninstallOperation::Uninstall, false),
        &[],
        NOW,
    );
    assert_eq!((d.verdict, d.reason), (Verdict::Allow, Reason::Rule));
    assert_eq!(d.event, Some(events::UNINSTALL_ALLOWED));
    assert_eq!(d.rule.as_deref(), Some("allow-archive"));

    let d = decide_uninstall(
        &c,
        &ureq(&p[2], UninstallOperation::Uninstall, false),
        &[],
        NOW,
    );
    assert_eq!(d.verdict, Verdict::Deny);
    assert_eq!(d.event, Some(events::UNINSTALL_DENIED));

    // Elevate: refused until approved, then allowed (acceptance criterion).
    let d = decide_uninstall(
        &c,
        &ureq(&p[0], UninstallOperation::Uninstall, false),
        &[],
        NOW,
    );
    assert_eq!(d.verdict, Verdict::Elevate);
    assert_eq!(d.event, Some(events::UNINSTALL_DENIED));
    let d = decide_uninstall(
        &c,
        &ureq(&p[0], UninstallOperation::Uninstall, true),
        &[],
        NOW,
    );
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Allow, Reason::ElevationApproved)
    );
    assert_eq!(d.event, Some(events::UNINSTALL_ALLOWED));

    // An operation no rule covers.
    let d = decide_uninstall(
        &c,
        &ureq(&p[0], UninstallOperation::Repair, false),
        &[],
        NOW,
    );
    assert_eq!((d.verdict, d.reason), (Verdict::Allow, Reason::NoMatch));
    assert_eq!(d.event, None);
}

#[test]
fn equal_specificity_ties_go_to_deny() {
    let p = products();
    let c = uninstall_control(vec![
        uninstall_rule("b-allow", UninstallAction::Allow, "Notes"),
        uninstall_rule("a-deny", UninstallAction::Deny, "Notes"),
        uninstall_rule("c-deny", UninstallAction::Deny, "Notes"),
    ]);
    let d = decide_uninstall(
        &c,
        &ureq(&p[2], UninstallOperation::Uninstall, false),
        &[],
        NOW,
    );
    assert_eq!(d.verdict, Verdict::Deny);
    // Equal rank: the lowest ID decides, so the result is stable.
    assert_eq!(d.rule.as_deref(), Some("a-deny"));
}

#[test]
fn uninstall_modes_and_overrides() {
    let p = products();
    let mut c = uninstall_control(vec![uninstall_rule("d", UninstallAction::Deny, "*")]);
    let r = ureq(&p[0], UninstallOperation::Uninstall, false);

    c.mode = ControlMode::Off;
    let d = decide_uninstall(&c, &r, &[], NOW);
    assert_eq!(
        (d.verdict, d.reason, d.event),
        (Verdict::Allow, Reason::Off, None)
    );

    c.mode = ControlMode::Audit;
    let d = decide_uninstall(&c, &r, &[], NOW);
    assert_eq!(d.verdict, Verdict::Allow);
    assert_eq!(d.would_have_been, Verdict::Deny);
    assert!(d.audited());
    assert_eq!(d.event, Some(events::UNINSTALL_DENIED));

    c.mode = ControlMode::Enforce;
    let d = decide_uninstall(&c, &r, &[], NOW);
    assert!(!d.audited());
    let o = [ov(
        OverrideSource::OfflineCode,
        ControlKind::Uninstall,
        "Palisade*",
        NOW + 1,
    )];
    let d = decide_uninstall(&c, &r, &o, NOW);
    assert_eq!((d.verdict, d.reason), (Verdict::Allow, Reason::Override));
    assert_eq!(d.would_have_been, Verdict::Deny);
    assert_eq!(d.override_source, Some(OverrideSource::OfflineCode));
    assert_eq!(d.event, Some(events::UNINSTALL_ALLOWED));
    // Expired: refused again.
    assert_eq!(decide_uninstall(&c, &r, &o, NOW + 1).verdict, Verdict::Deny);
}

// ---------------------------------------------------------------------------
// Service control
// ---------------------------------------------------------------------------

fn sreq(svc: &str, op: ServiceOperation) -> ServiceRequest<'_> {
    ServiceRequest {
        service_name: svc,
        display_name: "Display",
        operation: op,
        user_name: Some(r"HOST\admin"),
        user_sid: Some("S-1-5-21-1-2-3-1001"),
        caller_is_palisade: false,
    }
}

fn service_control() -> ServiceControl {
    ServiceControl {
        mode: ControlMode::Enforce,
        default_protected: true,
        ..ServiceControl::default()
    }
}

#[test]
fn local_admin_cannot_stop_the_agent_service() {
    // Acceptance: `sc stop`, `net stop`, PowerShell and services.msc all
    // reach the SCM as one `stop` on the service.
    let c = service_control();
    for op in ServiceOperation::TAMPER {
        let d = decide_service(&c, &sreq("PalisadeAgent", op), &[], NOW);
        assert_eq!(
            (d.verdict, d.reason),
            (Verdict::Deny, Reason::SelfProtection),
            "{op:?}"
        );
        assert_eq!(d.event, Some(events::SERVICE_DENIED));
    }
    // Starting it is fine.
    let d = decide_service(
        &c,
        &sreq("PalisadeAgent", ServiceOperation::Start),
        &[],
        NOW,
    );
    assert_eq!((d.verdict, d.reason), (Verdict::Allow, Reason::NoMatch));
    // The agent itself may.
    let mut r = sreq("PalisadeAgent", ServiceOperation::Stop);
    r.caller_is_palisade = true;
    assert_eq!(
        decide_service(&c, &r, &[], NOW).reason,
        Reason::CallerExempt
    );
}

#[test]
fn default_protected_set_is_configurable() {
    let mut opts = DefaultServiceOptions::default();
    let set = default_protected_services(&opts);
    for s in [
        "PalisadeAgent",
        "PalisadeWatchdog",
        "PalisadeMiniFilter",
        "EventLog",
        "MpsSvc",
        "wuauserv",
        "VSS",
    ] {
        assert!(set.contains(&s), "{s}");
    }
    assert!(!set.contains(&"AppIDSvc"));
    opts.application_identity = true;
    opts.windows_update = false;
    opts.volume_shadow_copy = false;
    let set = default_protected_services(&opts);
    assert!(set.contains(&"AppIDSvc"));
    assert!(!set.contains(&"wuauserv"));
    assert!(!set.contains(&"VSS"));

    let c = service_control();
    let d = decide_service(&c, &sreq("eventlog", ServiceOperation::Stop), &[], NOW);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Deny, Reason::DefaultProtected)
    );
    let mut c = service_control();
    c.default_protected = false;
    let d = decide_service(&c, &sreq("EventLog", ServiceOperation::Stop), &[], NOW);
    assert_eq!(d.reason, Reason::NoMatch);
    assert_eq!(PALISADE_SERVICES.len(), 3);
}

#[test]
fn service_rules_by_name_display_name_and_user() {
    let mut c = service_control();
    let mut by_display = service_rule("disp", ServiceAction::Deny, "x", &[ServiceOperation::Stop]);
    by_display.service_name_pattern = None;
    by_display.display_name_pattern = Some("Disp*".into());
    let mut for_user = service_rule(
        "user",
        ServiceAction::Deny,
        "Spooler",
        &[ServiceOperation::Stop],
    );
    for_user.users = vec![r"HOST\other".into(), "S-1-5-21-1-2-3-1001".into()];
    let mut nobody = service_rule(
        "nobody",
        ServiceAction::Deny,
        "Spooler",
        &[ServiceOperation::Pause],
    );
    nobody.users = vec![r"HOST\other".into()];
    let mut broken = service_rule(
        "broken",
        ServiceAction::Deny,
        "x",
        &[ServiceOperation::Stop],
    );
    broken.service_name_pattern = None;
    c.rules = vec![
        by_display,
        for_user,
        nobody,
        broken,
        service_rule(
            "allow-wu",
            ServiceAction::Allow,
            "wuauserv",
            &ServiceOperation::ALL,
        ),
    ];
    let d = decide_service(&c, &sreq("Anything", ServiceOperation::Stop), &[], NOW);
    assert_eq!(d.rule.as_deref(), Some("disp"));
    let d = decide_service(&c, &sreq("Spooler", ServiceOperation::Stop), &[], NOW);
    assert_eq!(d.rule.as_deref(), Some("user"));
    let d = decide_service(&c, &sreq("Spooler", ServiceOperation::Pause), &[], NOW);
    assert_eq!(d.reason, Reason::NoMatch);
    let mut no_user = sreq("Spooler", ServiceOperation::Pause);
    no_user.user_name = None;
    no_user.user_sid = None;
    assert_eq!(
        decide_service(&c, &no_user, &[], NOW).reason,
        Reason::NoMatch
    );
    // A rule overrides the default set: Windows Update may be stopped.
    let d = decide_service(&c, &sreq("wuauserv", ServiceOperation::Stop), &[], NOW);
    assert_eq!((d.verdict, d.reason), (Verdict::Allow, Reason::Rule));
    assert_eq!(d.event, Some(events::SERVICE_ALLOWED));
}

#[test]
fn service_off_audit_and_override() {
    let mut c = service_control();
    let r = sreq("VSS", ServiceOperation::Delete);
    c.mode = ControlMode::Off;
    assert_eq!(decide_service(&c, &r, &[], NOW).reason, Reason::Off);
    c.mode = ControlMode::Audit;
    let d = decide_service(&c, &r, &[], NOW);
    assert!(d.audited());
    assert_eq!(d.verdict, Verdict::Allow);
    c.mode = ControlMode::Enforce;
    let o = [ov(
        OverrideSource::MaintenanceWindow,
        ControlKind::Service,
        "vss",
        NOW + 60,
    )];
    let d = decide_service(&c, &r, &o, NOW);
    assert_eq!(
        (d.verdict, d.override_source),
        (Verdict::Allow, Some(OverrideSource::MaintenanceWindow))
    );
}

#[test]
fn service_dacl_is_deterministic_and_drift_is_detected() {
    let mut c = service_control();
    c.dacl_policies = vec![
        ServiceDaclPolicy {
            service_name_pattern: "Palisade*".into(),
            level: ServiceDaclLevel::QueryOnly,
        },
        ServiceDaclPolicy {
            service_name_pattern: "*".into(),
            level: ServiceDaclLevel::FullControl,
        },
    ];
    assert_eq!(
        dacl_policy_for(&c, "PalisadeAgent"),
        Some(ServiceDaclLevel::QueryOnly)
    );
    assert_eq!(
        dacl_policy_for(&c, "Spooler"),
        Some(ServiceDaclLevel::FullControl)
    );
    assert_eq!(dacl_policy_for(&service_control(), "Spooler"), None);

    let levels = [
        ServiceDaclLevel::FullControl,
        ServiceDaclLevel::StartStop,
        ServiceDaclLevel::QueryOnly,
        ServiceDaclLevel::NoAccess,
    ];
    for l in levels {
        let s = service_sddl(l);
        assert_eq!(s, service_sddl(l));
        assert!(s.starts_with("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)"));
        assert!(!dacl_drifted(&s, l));
    }
    assert_eq!(
        service_sddl(ServiceDaclLevel::NoAccess),
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)"
    );
    assert!(service_sddl(ServiceDaclLevel::StartStop).contains("(A;;CCLCSWRPWPDTLOCRRC;;;BA)"));
    // Same rights in another order, lower case, with flags and a SACL: no drift.
    let reordered = "d:P(a;;lcccrpswwpdtlocrrc;;;ba)(A;;CCLCSWLORC;;;SU)(A;;CCLCSWLORC;;;IU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)S:(AU;FA;CCDC;;;WD)";
    assert!(!dacl_drifted(
        &reordered.replace("d:P", "D:"),
        ServiceDaclLevel::StartStop
    ));
    assert!(!dacl_drifted(reordered, ServiceDaclLevel::StartStop));
    // An extra right, a missing ACE, no DACL or a malformed ACE is drift.
    assert!(dacl_drifted(
        &service_sddl(ServiceDaclLevel::FullControl),
        ServiceDaclLevel::StartStop
    ));
    assert!(dacl_drifted("O:SYG:SY", ServiceDaclLevel::NoAccess));
    assert!(dacl_drifted("D:(A;;CCD;;;SY)", ServiceDaclLevel::NoAccess));
    assert!(dacl_drifted("D:(A;;CC;;SY)", ServiceDaclLevel::NoAccess));
    assert!(dacl_drifted("D:A;;CC;;;SY)", ServiceDaclLevel::NoAccess));
    assert!(dacl_drifted("D:(A;;CCé;;;SY)", ServiceDaclLevel::NoAccess));
}

// ---------------------------------------------------------------------------
// Event-log clear control
// ---------------------------------------------------------------------------

fn eventlog_control() -> EventLogControl {
    EventLogControl {
        mode: ControlMode::Enforce,
        ..EventLogControl::default()
    }
}

#[test]
fn local_admin_cannot_clear_the_security_log() {
    let c = eventlog_control();
    let d = decide_eventlog_clear(&c, "Security", &[], NOW);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Deny, Reason::DefaultProtected)
    );
    assert_eq!(d.event, Some(events::EVENTLOG_CLEAR_DENIED));
    for ch in [
        "System",
        "application",
        "OS-Windows-CodeIntegrity/Operational",
        "OS-Windows-RuleCollection/EXE and DLL",
        "X/MSI and Script",
        "X/Packaged app-Deployment",
        "X/Packaged app-Execution",
        "OS-Windows-PowerShell/Operational",
        "PowerShellCore/Operational",
        "Palisade-Agent/Operational",
    ] {
        assert_eq!(
            decide_eventlog_clear(&c, ch, &[], NOW).verdict,
            Verdict::Deny,
            "{ch}"
        );
    }
    assert_eq!(DEFAULT_PROTECTED_CHANNELS.len(), 11);
    let d = decide_eventlog_clear(&c, "Setup", &[], NOW);
    assert_eq!((d.verdict, d.reason), (Verdict::Allow, Reason::NoMatch));
}

#[test]
fn eventlog_rules_modes_and_overrides() {
    let mut c = eventlog_control();
    c.rules = vec![
        EventLogRule {
            id: "allow-app".into(),
            action: EventLogAction::Allow,
            channel_pattern: "Application".into(),
        },
        EventLogRule {
            id: "deny-setup".into(),
            action: EventLogAction::Deny,
            channel_pattern: "Set*".into(),
        },
    ];
    let d = decide_eventlog_clear(&c, "Application", &[], NOW);
    assert_eq!(
        (d.verdict, d.reason, d.event),
        (Verdict::Allow, Reason::Rule, None)
    );
    let d = decide_eventlog_clear(&c, "Setup", &[], NOW);
    assert_eq!(d.rule.as_deref(), Some("deny-setup"));

    c.default_protected = false;
    assert_eq!(
        decide_eventlog_clear(&c, "Security", &[], NOW).reason,
        Reason::NoMatch
    );
    c.default_protected = true;

    c.mode = ControlMode::Audit;
    let d = decide_eventlog_clear(&c, "Security", &[], NOW);
    assert!(d.audited());
    c.mode = ControlMode::Off;
    assert_eq!(
        decide_eventlog_clear(&c, "Security", &[], NOW).reason,
        Reason::Off
    );
    c.mode = ControlMode::Enforce;
    let o = [ov(
        OverrideSource::ServerException,
        ControlKind::EventLog,
        "Security",
        NOW + 1,
    )];
    let d = decide_eventlog_clear(&c, "Security", &o, NOW);
    assert_eq!(
        (d.verdict, d.reason, d.event),
        (Verdict::Allow, Reason::Override, None)
    );
}

#[test]
fn detects_eventlog_commands() {
    assert_eq!(
        detect_eventlog_command("wevtutil cl Security"),
        vec![EventLogActivity::Clear {
            channel: "Security".into()
        }]
    );
    assert_eq!(
        detect_eventlog_command(
            r#"C:\Windows\System32\wevtutil.exe clear-log "OS-Windows-PowerShell/Operational""#
        ),
        vec![EventLogActivity::Clear {
            channel: "OS-Windows-PowerShell/Operational".into()
        }]
    );
    assert_eq!(
        detect_eventlog_command("wevtutil sl Security /e:false /ms:1024 /rt:true /ms:x"),
        vec![
            EventLogActivity::Disable {
                channel: "Security".into()
            },
            EventLogActivity::SetMaxSize {
                channel: "Security".into(),
                bytes: 1024
            }
        ]
    );
    assert_eq!(
        detect_eventlog_command("wevtutil set-log System -enabled=0 /e:true -maxsize=5 -q:true"),
        vec![
            EventLogActivity::Disable {
                channel: "System".into()
            },
            EventLogActivity::SetMaxSize {
                channel: "System".into(),
                bytes: 5
            }
        ]
    );
    assert!(detect_eventlog_command("wevtutil sl System retention").is_empty());
    assert!(detect_eventlog_command("wevtutil qe Security").is_empty());
    assert!(detect_eventlog_command("wevtutil cl").is_empty());
    assert!(detect_eventlog_command("").is_empty());
    assert!(detect_eventlog_command("notepad x").is_empty());

    assert_eq!(
        detect_eventlog_command("auditpol /set /subcategory:x"),
        vec![EventLogActivity::AuditPolicyChange]
    );
    assert_eq!(
        detect_eventlog_command("auditpol.exe /clear /y"),
        vec![EventLogActivity::AuditPolicyChange]
    );
    assert!(detect_eventlog_command("auditpol /get /category:*").is_empty());

    assert_eq!(
        detect_eventlog_command("powershell -c Clear-EventLog -LogName Security, System; Get-Date"),
        vec![
            EventLogActivity::Clear {
                channel: "Security".into()
            },
            EventLogActivity::Clear {
                channel: "System".into()
            }
        ]
    );
    assert_eq!(
        detect_eventlog_command("pwsh -c \"Clear-EventLog 'Application'\""),
        vec![EventLogActivity::Clear {
            channel: "Application".into()
        }]
    );
    assert_eq!(
        detect_eventlog_command("powershell Remove-EventLog -Log Palisade -Source x"),
        vec![EventLogActivity::Clear {
            channel: "Palisade".into()
        }]
    );
    assert_eq!(
        detect_eventlog_command("powershell Limit-EventLog -LogName Security -MaximumSize 64KB"),
        vec![EventLogActivity::SetMaxSize {
            channel: "Security".into(),
            bytes: 0
        }]
    );
    assert!(detect_eventlog_command("powershell Get-EventLog -LogName Security").is_empty());

    // Chained invocations, comma-separated positional logs, switches before
    // positional args, colon-bound `-LogName:`, and quoted channel names.
    assert_eq!(
        detect_eventlog_command(
            "powershell -c \"Clear-EventLog Application; Clear-EventLog Security\""
        ),
        vec![
            EventLogActivity::Clear {
                channel: "Application".into()
            },
            EventLogActivity::Clear {
                channel: "Security".into()
            },
        ]
    );
    assert_eq!(
        detect_eventlog_command("powershell Clear-EventLog Application,Security"),
        vec![
            EventLogActivity::Clear {
                channel: "Application".into()
            },
            EventLogActivity::Clear {
                channel: "Security".into()
            },
        ]
    );
    assert_eq!(
        detect_eventlog_command("powershell Clear-EventLog -Confirm Security"),
        vec![EventLogActivity::Clear {
            channel: "Security".into()
        }]
    );
    assert_eq!(
        detect_eventlog_command("powershell Clear-EventLog -Confirm:$false Security"),
        vec![EventLogActivity::Clear {
            channel: "Security".into()
        }]
    );
    assert_eq!(
        detect_eventlog_command("powershell Clear-EventLog -LogName:Security"),
        vec![EventLogActivity::Clear {
            channel: "Security".into()
        }]
    );
    assert_eq!(
        detect_eventlog_command(
            "pwsh -NoProfile -ExecutionPolicy Bypass -Command \"Clear-EventLog -Log:System,Security && Remove-EventLog 'Windows PowerShell'\""
        ),
        vec![
            EventLogActivity::Clear {
                channel: "System".into()
            },
            EventLogActivity::Clear {
                channel: "Security".into()
            },
            EventLogActivity::Clear {
                channel: "Windows PowerShell".into()
            },
        ]
    );
    assert_eq!(
        detect_eventlog_command(
            r#"powershell -c "Clear-EventLog -ComputerName srv1 'OS-Windows-PowerShell/Operational'; Limit-EventLog -LogName:Security -MaximumSize 64KB""#
        ),
        vec![
            EventLogActivity::Clear {
                channel: "OS-Windows-PowerShell/Operational".into()
            },
            EventLogActivity::SetMaxSize {
                channel: "Security".into(),
                bytes: 0
            },
        ]
    );
    assert_eq!(
        detect_eventlog_command(
            r#"powershell "Clear-EventLog 'It''s Log', \"Quoted `\"Log\"\"\"" "#
        ),
        vec![
            EventLogActivity::Clear {
                channel: "It's Log".into()
            },
            EventLogActivity::Clear {
                channel: r#"Quoted "Log""#.into()
            },
        ]
    );
    // Positional quoted scripts after startup switches, colon `-Command:`, and subexpressions.
    for cmd in [
        r#"powershell -NoProfile "Clear-EventLog Security""#,
        r#"powershell -ExecutionPolicy Bypass "Clear-EventLog Security""#,
        r#"powershell -Command:"Clear-EventLog Security""#,
        r#"pwsh -c:"Clear-EventLog Security""#,
        r#"powershell -c "(Clear-EventLog Security)""#,
        r#"powershell -c "$(Clear-EventLog Security)""#,
    ] {
        assert_eq!(
            detect_eventlog_command(cmd),
            vec![EventLogActivity::Clear {
                channel: "Security".into()
            }],
            "{cmd}"
        );
    }
    assert_eq!(
        detect_eventlog_command(r#"powershell -c "(Clear-EventLog Application,Security)""#),
        vec![
            EventLogActivity::Clear {
                channel: "Application".into()
            },
            EventLogActivity::Clear {
                channel: "Security".into()
            },
        ]
    );
}

#[test]
fn evtx_paths_map_to_channels() {
    assert_eq!(
        evtx_channel(r"C:\Windows\System32\winevt\Logs\Security.evtx").as_deref(),
        Some("Security")
    );
    assert_eq!(
        evtx_channel("c:/windows/system32/WINEVT/logs/OS-Windows-PowerShell%4Operational.EVTX")
            .as_deref(),
        Some("OS-Windows-PowerShell/Operational")
    );
    assert_eq!(
        evtx_channel(r"C:\Windows\System32\winevt\Logs\sub\Security.evtx"),
        None
    );
    assert_eq!(
        evtx_channel(r"C:\Windows\System32\winevt\Logs\Security.txt"),
        None
    );
    assert_eq!(evtx_channel(r"C:\Windows\System32\winevt\Logs\x"), None);
    assert_eq!(evtx_channel(r"C:\Temp\Security.evtx"), None);
}

#[test]
fn eventlog_alerts() {
    assert_eq!(
        alert_for_os_event("Security", 1102),
        Some(EventLogAlert::LogCleared)
    );
    assert_eq!(
        alert_for_os_event("security", 4719),
        Some(EventLogAlert::AuditPolicyChanged)
    );
    assert_eq!(
        alert_for_os_event("System", 104),
        Some(EventLogAlert::LogCleared)
    );
    assert_eq!(alert_for_os_event("System", 1102), None);
    assert_eq!(alert_for_os_event("Application", 104), None);

    let clear = EventLogActivity::Clear {
        channel: "x".into(),
    };
    assert_eq!(alert_for_activity(&clear, None), None);
    let disable = EventLogActivity::Disable {
        channel: "x".into(),
    };
    assert_eq!(
        alert_for_activity(&disable, None),
        Some(EventLogAlert::ChannelDisabled)
    );
    let shrink = EventLogActivity::SetMaxSize {
        channel: "x".into(),
        bytes: 10,
    };
    assert_eq!(
        alert_for_activity(&shrink, Some(20)),
        Some(EventLogAlert::MaxSizeReduced)
    );
    assert_eq!(alert_for_activity(&shrink, Some(10)), None);
    assert_eq!(
        alert_for_activity(&shrink, None),
        Some(EventLogAlert::MaxSizeReduced)
    );
    assert_eq!(
        alert_for_activity(&EventLogActivity::AuditPolicyChange, None),
        Some(EventLogAlert::AuditPolicyChanged)
    );

    assert_eq!(
        EventLogAlert::LogCleared.event_type(),
        "detection.log_cleared"
    );
    assert_eq!(
        EventLogAlert::AuditPolicyChanged.event_type(),
        "detection.audit_policy_changed"
    );
    assert_eq!(EventLogAlert::ChannelDisabled.event_type(), "agent.tamper");
    assert_eq!(EventLogAlert::MaxSizeReduced.event_type(), "agent.tamper");
}

// ---------------------------------------------------------------------------
// Process-termination protection
// ---------------------------------------------------------------------------

fn proc(pid: u32, path: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        path: path.into(),
        publisher: None,
        palisade_component: false,
        os_signed: false,
        kernel_protected: false,
    }
}

fn os_proc(pid: u32, path: &str) -> ProcessInfo {
    ProcessInfo {
        os_signed: true,
        ..proc(pid, path)
    }
}

fn agent() -> ProcessInfo {
    ProcessInfo {
        palisade_component: true,
        ..proc(10, r"C:\Program Files\Palisade\palisade-agent.exe")
    }
}

const KILL: u32 = access::PROCESS_TERMINATE | 0x0400;

#[test]
fn local_admin_cannot_force_kill_the_agent() {
    // Acceptance: `taskkill /f` opens the agent with PROCESS_TERMINATE.
    let c = TerminationControl::default();
    let target = agent();
    let caller = proc(99, r"C:\Windows\System32\taskkill.exe");
    let p = plan_handle_access(
        &c,
        &HandleRequest {
            target: &target,
            caller: &caller,
            desired_access: KILL,
        },
        &[ov(
            OverrideSource::OfflineCode,
            ControlKind::Terminate,
            "*",
            NOW + 1,
        )],
        NOW,
    );
    assert_eq!(p.reason, Reason::SelfProtection);
    assert_eq!(p.strip, access::PROCESS_TERMINATE);
    assert_eq!(p.granted, 0x0400);
    assert!(!p.block_graceful);
    assert_eq!(p.event, Some(events::TERMINATE_DENIED));
    assert_eq!(access::STRIP_MASK, 0x0A23);
}

#[test]
fn exempt_callers_keep_every_right() {
    let c = TerminationControl::default();
    let target = agent();
    for caller in [
        ProcessInfo {
            palisade_component: true,
            ..proc(11, r"C:\Program Files\Palisade\palisade-watchdog.exe")
        },
        os_proc(4, r"C:\Windows\System32\csrss.exe"),
        ProcessInfo {
            kernel_protected: true,
            ..proc(5, r"c:/windows/system32/WININIT.EXE")
        },
        proc(10, r"C:\Program Files\Palisade\palisade-agent.exe"),
    ] {
        let p = plan_handle_access(
            &c,
            &HandleRequest {
                target: &target,
                caller: &caller,
                desired_access: KILL,
            },
            &[],
            NOW,
        );
        assert_eq!(
            (p.reason, p.strip),
            (Reason::CallerExempt, 0),
            "{}",
            caller.path
        );
    }
    // Spoofed paths outside `%SystemRoot%`, arbitrary drive letters (e.g. `subst Z:`),
    // traversal segments, or unattested binaries at the real path are NOT exempt.
    for fake in [
        os_proc(6, r"C:\Temp\csrss.exe"),
        ProcessInfo {
            os_signed: true,
            kernel_protected: true,
            ..proc(7, r"Z:\Windows\System32\csrss.exe")
        },
        ProcessInfo {
            os_signed: true,
            kernel_protected: true,
            ..proc(8, r"Z:\Windows\System32\wininit.exe")
        },
        os_proc(9, r"C:\Windows\System32\..\System32\csrss.exe"),
        // Real path without verified OS publisher / kernel protected attestation.
        proc(12, r"C:\Windows\System32\csrss.exe"),
        proc(13, r"C:\Windows\System32\wininit.exe"),
    ] {
        let p = plan_handle_access(
            &c,
            &HandleRequest {
                target: &target,
                caller: &fake,
                desired_access: KILL,
            },
            &[],
            NOW,
        );
        assert_eq!(
            p.strip,
            access::PROCESS_TERMINATE,
            "spoofed/unattested caller {} must be stripped",
            fake.path
        );
    }

    // Custom configured `%SystemRoot%` anchors strictly to that volume.
    let d_csrss = os_proc(14, r"D:\WinOS\System32\csrss.exe");
    let c_csrss = os_proc(15, r"C:\Windows\System32\csrss.exe");
    let p_d = plan_handle_access_with_system_root(
        &c,
        &HandleRequest {
            target: &target,
            caller: &d_csrss,
            desired_access: KILL,
        },
        &[],
        NOW,
        r"D:\WinOS\",
    );
    assert_eq!((p_d.reason, p_d.strip), (Reason::CallerExempt, 0));
    let p_c = plan_handle_access_with_system_root(
        &c,
        &HandleRequest {
            target: &target,
            caller: &c_csrss,
            desired_access: KILL,
        },
        &[],
        NOW,
        r"D:\WinOS",
    );
    assert_eq!(p_c.strip, access::PROCESS_TERMINATE);

    // Malformed / relative / traversal system_root fails closed.
    assert!(!is_os_shutdown_path(r"C:\Windows\System32\csrss.exe", ""));
    assert!(!is_os_shutdown_path(
        r"C:\Windows\System32\csrss.exe",
        "Windows"
    ));
    assert!(!is_os_shutdown_path(
        r"C:\Windows\System32\csrss.exe",
        r"C:\Windows\..\Windows"
    ));
    assert!(!is_os_shutdown_caller(&c_csrss, ""));
}

#[test]
fn termination_rules_modes_and_overrides() {
    let mut c = TerminationControl {
        mode: ControlMode::Enforce,
        rules: vec![
            TerminationRule {
                id: "edr".into(),
                protected_process_match: ProcessMatch {
                    path_pattern: Some(r"C:\Tools\*".into()),
                    name_pattern: Some("guard.exe".into()),
                    publisher_pattern: Some("Example*".into()),
                },
                allow_graceful: false,
                exempt_callers: vec![pm_name("updater.exe")],
            },
            TerminationRule {
                id: "unsigned".into(),
                protected_process_match: pm_name("plain.exe"),
                allow_graceful: true,
                exempt_callers: Vec::new(),
            },
        ],
    };
    let guard = ProcessInfo {
        publisher: Some("Example Org".into()),
        ..proc(20, r"C:\Tools\guard.exe")
    };
    let unsigned_guard = proc(21, r"C:\Tools\guard.exe");
    let plain = proc(22, r"D:\plain.exe");
    let caller = proc(30, r"C:\Windows\System32\taskkill.exe");
    let updater = proc(31, r"C:\Tools\updater.exe");
    let req = |t, c, a| HandleRequest {
        target: t,
        caller: c,
        desired_access: a,
    };

    let p = plan_handle_access(
        &c,
        &req(&guard, &caller, access::STRIP_MASK | 0x1000),
        &[],
        NOW,
    );
    assert_eq!((p.reason, p.rule.as_deref()), (Reason::Rule, Some("edr")));
    assert_eq!((p.strip, p.granted), (access::STRIP_MASK, 0x1000));
    assert!(p.block_graceful);
    // Unsigned: the publisher pattern does not match.
    let p = plan_handle_access(&c, &req(&unsigned_guard, &caller, KILL), &[], NOW);
    assert_eq!(p.reason, Reason::NoMatch);
    // Exempt caller from the rule.
    let p = plan_handle_access(&c, &req(&guard, &updater, KILL), &[], NOW);
    assert_eq!(p.reason, Reason::CallerExempt);
    // Read-only access: protected, but nothing to strip and no event.
    let p = plan_handle_access(&c, &req(&plain, &caller, 0x1000), &[], NOW);
    assert_eq!((p.reason, p.strip, p.event), (Reason::Rule, 0, None));
    assert!(!p.block_graceful);
    // Override.
    let o = [ov(
        OverrideSource::ServerException,
        ControlKind::Terminate,
        "plain.exe",
        NOW + 1,
    )];
    let p = plan_handle_access(&c, &req(&plain, &caller, KILL), &o, NOW);
    assert_eq!((p.reason, p.strip, p.event), (Reason::Override, 0, None));
    assert_eq!(p.would_strip, access::PROCESS_TERMINATE);
    assert_eq!(p.override_source, Some(OverrideSource::ServerException));
    // Audit.
    c.mode = ControlMode::Audit;
    let p = plan_handle_access(&c, &req(&guard, &caller, KILL), &[], NOW);
    assert!(p.audited);
    assert_eq!((p.strip, p.would_strip), (0, access::PROCESS_TERMINATE));
    assert!(!p.block_graceful);
    assert_eq!(p.event, Some(events::TERMINATE_DENIED));
    // Off: rules do nothing, the agent's own protection still holds.
    c.mode = ControlMode::Off;
    let p = plan_handle_access(&c, &req(&guard, &caller, KILL), &[], NOW);
    assert_eq!((p.reason, p.strip), (Reason::Off, 0));
    let a = agent();
    let p = plan_handle_access(&c, &req(&a, &caller, KILL), &[], NOW);
    assert_eq!(p.reason, Reason::SelfProtection);
    // An empty match matches nothing.
    assert!(!ProcessMatch::default().matches(&guard));
}

// ---------------------------------------------------------------------------
// Application termination
// ---------------------------------------------------------------------------

fn running(pid: u32, name: &str, verdict: RunningVerdict) -> RunningProcess {
    RunningProcess {
        info: proc(pid, &format!(r"C:\Apps\{name}")),
        verdict,
        excepted: false,
        banned_modules: Vec::new(),
    }
}

fn app_control(include_modules: bool) -> AppTerminationControl {
    AppTerminationControl {
        mode: ControlMode::Enforce,
        triggers: vec![
            TriggerSettings {
                trigger: TerminationTrigger::PolicyApplied,
                warning: Some(TerminationWarning {
                    caption: "Closing".into(),
                    body: "This app is no longer allowed.".into(),
                }),
                send_close: true,
                wait_seconds: 30,
            },
            TriggerSettings {
                trigger: TerminationTrigger::Manual,
                warning: None,
                send_close: false,
                wait_seconds: 0,
            },
        ],
        include_modules,
        never_terminate: vec![pm_name("keep.exe")],
    }
}

fn fleet() -> Vec<RunningProcess> {
    let mut excepted = running(3, "excepted.exe", RunningVerdict::Denied);
    excepted.excepted = true;
    let mut module = running(6, "explorer.exe", RunningVerdict::Allowed);
    module.banned_modules = vec![r"C:\Temp\bad.dll".into()];
    let mut own = running(7, "palisade-session.exe", RunningVerdict::Denied);
    own.info.palisade_component = true;
    vec![
        running(1, "denied.exe", RunningVerdict::Denied),
        running(2, "allowed.exe", RunningVerdict::Allowed),
        excepted,
        running(4, "audit.exe", RunningVerdict::DeniedAudit),
        running(5, "keep.exe", RunningVerdict::Denied),
        module,
        own,
    ]
}

#[test]
fn app_termination_picks_only_newly_denied_apps() {
    let valid = SystemControls {
        app_termination: app_control(true),
        ..SystemControls::default()
    };
    assert!(valid.validate().is_ok());
    let jobs = plan_app_termination(
        &app_control(false),
        TerminationTrigger::PolicyApplied,
        &fleet(),
    );
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].process.pid, 1);
    assert_eq!(jobs[0].cause, TerminationCause::DeniedImage);
    assert_eq!(jobs[0].wait_ms, 30_000);

    let jobs = plan_app_termination(
        &app_control(true),
        TerminationTrigger::PolicyApplied,
        &fleet(),
    );
    let pids: Vec<u32> = jobs.iter().map(|j| j.process.pid).collect();
    assert_eq!(pids, vec![1, 6]);
    assert_eq!(
        jobs[1].cause,
        TerminationCause::DeniedModule(r"C:\Temp\bad.dll".into())
    );

    // Off, or a trigger that is not configured: nothing.
    assert!(
        plan_app_termination(&app_control(true), TerminationTrigger::IpChange, &fleet()).is_empty()
    );
    let mut off = app_control(true);
    off.mode = ControlMode::Off;
    assert!(plan_app_termination(&off, TerminationTrigger::PolicyApplied, &fleet()).is_empty());
    assert!(
        plan_app_termination(
            &AppTerminationControl::default(),
            TerminationTrigger::Manual,
            &fleet()
        )
        .is_empty()
    );
}

#[test]
fn app_termination_warns_closes_then_kills() {
    // Acceptance: warn, close, wait, then kill a newly denied app.
    let mut job = plan_app_termination(
        &app_control(false),
        TerminationTrigger::PolicyApplied,
        &fleet(),
    )
    .remove(0);
    assert!(matches!(job.step(0, true), JobStep::ShowWarning(w) if w.caption == "Closing"));
    assert_eq!(job.step(100, true), JobStep::SendClose);
    assert_eq!(job.step(200, true), JobStep::WaitUntil(30_100));
    assert_eq!(job.step(30_100, true), JobStep::Terminate);
    assert_eq!(
        job.step(30_200, true),
        JobStep::Report(JobOutcome::Terminated)
    );
    assert_eq!(job.step(30_300, true), JobStep::Finished);
    assert_eq!(JobOutcome::Terminated.event_type(), events::APP_TERMINATED);
}

#[test]
fn app_termination_stops_when_the_app_closes() {
    let mut job = plan_app_termination(
        &app_control(false),
        TerminationTrigger::PolicyApplied,
        &fleet(),
    )
    .remove(0);
    assert!(matches!(job.step(0, true), JobStep::ShowWarning(_)));
    assert_eq!(job.step(10, true), JobStep::SendClose);
    assert_eq!(job.step(20, false), JobStep::Report(JobOutcome::Closed));
    assert_eq!(job.step(30, false), JobStep::Finished);
}

#[test]
fn app_termination_without_warning_or_close_kills_at_once() {
    let mut job =
        plan_app_termination(&app_control(false), TerminationTrigger::Manual, &fleet()).remove(0);
    assert_eq!(job.wait_ms, 0);
    assert_eq!(job.step(0, true), JobStep::Terminate);
    assert_eq!(job.step(0, true), JobStep::Report(JobOutcome::Terminated));
}

#[test]
fn app_termination_close_without_wait_and_audit() {
    let mut c = app_control(false);
    c.triggers[0].wait_seconds = 0;
    c.triggers[0].warning = None;
    let mut job = plan_app_termination(&c, TerminationTrigger::PolicyApplied, &fleet()).remove(0);
    assert_eq!(job.step(5, true), JobStep::SendClose);
    assert_eq!(job.step(5, true), JobStep::Terminate);

    c.mode = ControlMode::Audit;
    let mut job = plan_app_termination(&c, TerminationTrigger::PolicyApplied, &fleet()).remove(0);
    assert!(job.audit);
    assert_eq!(job.step(0, true), JobStep::Report(JobOutcome::Audited));
    assert_eq!(job.step(0, true), JobStep::Finished);
    assert_eq!(JobOutcome::Audited.event_type(), events::APP_TERMINATED);
}

// ---------------------------------------------------------------------------
// Protected local groups
// ---------------------------------------------------------------------------

fn group_control(protection: GroupProtectionMode) -> LocalGroupControl {
    LocalGroupControl {
        mode: ControlMode::Enforce,
        protection,
        groups: vec![
            BuiltinGroup::Administrators,
            BuiltinGroup::RemoteDesktopUsers,
        ],
        custom_groups: vec!["Ops Admins".into(), "S-1-5-32-544".into()],
    }
}

fn add_admin(actor: Option<GroupActor>) -> GroupChange {
    GroupChange {
        group_sid: "S-1-5-32-544".into(),
        group_name: "Administrators".into(),
        member_sid: "S-1-5-21-1-2-3-1001".into(),
        added: true,
        actor,
    }
}

const ELEVATED: GroupActor = GroupActor {
    elevated: true,
    palisade: false,
    group_policy: false,
};

#[test]
fn elevated_app_cannot_add_an_administrator() {
    // Acceptance: adding a user to Administrators from an elevated app is
    // reverted and logged.
    let c = group_control(GroupProtectionMode::ProtectFromElevatedApps);
    let d = decide_group_change(&c, &add_admin(Some(ELEVATED)), &[], NOW);
    assert!(d.protected && d.would_revert);
    assert_eq!(
        d.revert,
        Some(RevertOp::RemoveMember {
            group_sid: "S-1-5-32-544".into(),
            member_sid: "S-1-5-21-1-2-3-1001".into()
        })
    );
    assert_eq!(d.event, Some(events::LOCAL_GROUP_CHANGED));

    // Not elevated, or a poll with no actor: reported, not reverted.
    let plain = GroupActor::default();
    let d = decide_group_change(&c, &add_admin(Some(plain)), &[], NOW);
    assert_eq!((d.revert.is_none(), d.reason), (true, Reason::NoMatch));
    assert_eq!(d.event, Some(events::LOCAL_GROUP_CHANGED));
    let d = decide_group_change(&c, &add_admin(None), &[], NOW);
    assert!(d.revert.is_none() && !d.would_revert);
}

#[test]
fn protect_from_everyone_reverts_removals_too() {
    let c = group_control(GroupProtectionMode::ProtectFromEveryone);
    let mut change = add_admin(None);
    change.added = false;
    change.group_sid = "S-1-5-21-9".into();
    change.group_name = "ops admins".into();
    let d = decide_group_change(&c, &change, &[], NOW);
    assert_eq!(
        d.revert,
        Some(RevertOp::AddMember {
            group_sid: "S-1-5-21-9".into(),
            member_sid: "S-1-5-21-1-2-3-1001".into()
        })
    );
    // Palisade and Group Policy refresh are exempt.
    for actor in [
        GroupActor {
            palisade: true,
            ..ELEVATED
        },
        GroupActor {
            group_policy: true,
            ..GroupActor::default()
        },
    ] {
        let d = decide_group_change(&c, &add_admin(Some(actor)), &[], NOW);
        assert_eq!((d.revert.is_none(), d.reason), (true, Reason::CallerExempt));
        assert_eq!(d.event, Some(events::LOCAL_GROUP_CHANGED));
    }
}

#[test]
fn group_off_unprotected_audit_and_override() {
    let mut c = group_control(GroupProtectionMode::ProtectFromEveryone);
    let mut other = add_admin(None);
    other.group_sid = "S-1-5-32-545".into();
    other.group_name = "Users".into();
    let d = decide_group_change(&c, &other, &[], NOW);
    assert_eq!(
        (d.protected, d.reason, d.event),
        (false, Reason::NoMatch, None)
    );

    let o = [ov(
        OverrideSource::MaintenanceWindow,
        ControlKind::LocalGroups,
        "Administrators",
        NOW + 1,
    )];
    let d = decide_group_change(&c, &add_admin(None), &o, NOW);
    assert_eq!((d.revert.is_none(), d.reason), (true, Reason::Override));
    assert_eq!(d.override_source, Some(OverrideSource::MaintenanceWindow));

    c.mode = ControlMode::Audit;
    let d = decide_group_change(&c, &add_admin(None), &[], NOW);
    assert!(d.would_revert && d.revert.is_none());
    c.mode = ControlMode::Off;
    let d = decide_group_change(&c, &add_admin(None), &[], NOW);
    assert_eq!((d.protected, d.reason), (false, Reason::Off));
}

#[test]
fn protected_group_listing() {
    let c = group_control(GroupProtectionMode::ProtectFromElevatedApps);
    assert_eq!(
        protected_groups(&c),
        vec!["S-1-5-32-544", "S-1-5-32-555", "Ops Admins"]
    );
    assert!(is_protected_group(&c, "S-1-5-32-555", "x"));
    assert!(is_protected_group(&c, "S-1-5-21-9", "OPS ADMINS"));
    assert!(is_protected_group(&c, "s-1-5-32-544", "x"));
    assert!(!is_protected_group(&c, "S-1-5-32-551", "Backup Operators"));
    let change = add_admin(None);
    assert!(matches!(revert_op(&change), RevertOp::RemoveMember { .. }));
}

// ---------------------------------------------------------------------------
// Self-protection preset
// ---------------------------------------------------------------------------

#[test]
fn preset_protects_every_palisade_component() {
    let c = self_protection();
    assert!(c.validate().is_ok());
    assert_eq!(c.uninstall.mode, ControlMode::Enforce);
    assert_eq!(c.service.mode, ControlMode::Enforce);
    assert_eq!(c.event_log.mode, ControlMode::Enforce);
    assert_eq!(c.terminate.mode, ControlMode::Enforce);
    assert_eq!(c.local_groups.mode, ControlMode::Enforce);
    // Application termination stays off by default.
    assert_eq!(c.app_termination.mode, ControlMode::Off);
    assert_eq!(
        c.app_termination.never_terminate.len(),
        PALISADE_IMAGES.len()
    );
    assert!(
        c.uninstall
            .rules
            .iter()
            .all(|r| r.id.starts_with(PRESET_PREFIX))
    );

    let product = InstalledProduct {
        name: "Palisade Agent".into(),
        publisher: "x".into(),
        version: "1".into(),
        ..InstalledProduct::default()
    };
    for op in [
        UninstallOperation::Uninstall,
        UninstallOperation::Modify,
        UninstallOperation::Repair,
    ] {
        let d = decide_uninstall(&c.uninstall, &ureq(&product, op, false), &[], NOW);
        assert_eq!(d.verdict, Verdict::Deny);
    }
    for svc in PALISADE_SERVICES {
        let d = decide_service(&c.service, &sreq(svc, ServiceOperation::Stop), &[], NOW);
        assert_eq!((d.verdict, d.reason), (Verdict::Deny, Reason::Rule));
    }
    let d = decide_eventlog_clear(&c.event_log, "Palisade/Operational", &[], NOW);
    assert_eq!((d.verdict, d.reason), (Verdict::Deny, Reason::Rule));
    // A Palisade process not yet verified is protected by the rule, and
    // the rule also refuses graceful close.
    let target = proc(40, r"C:\Program Files\Palisade\palisade-updater.exe");
    let caller = proc(41, r"C:\x\taskkill.exe");
    let p = plan_handle_access(
        &c.terminate,
        &HandleRequest {
            target: &target,
            caller: &caller,
            desired_access: KILL,
        },
        &[],
        NOW,
    );
    assert_eq!(p.reason, Reason::Rule);
    assert!(p.block_graceful);
    assert!(is_protected_group(
        &c.local_groups,
        "S-1-5-32-544",
        "Administrators"
    ));
}

#[test]
fn preset_is_idempotent_and_keeps_existing_settings() {
    let mut c = SystemControls::default();
    c.uninstall.mode = ControlMode::Audit;
    c.local_groups.groups = vec![BuiltinGroup::Administrators];
    c.service.rules = vec![service_rule(
        "mine",
        ServiceAction::Allow,
        "Spooler",
        &[ServiceOperation::Stop],
    )];
    apply_self_protection(&mut c);
    let once = c.clone();
    apply_self_protection(&mut c);
    assert_eq!(c, once);
    assert_eq!(c.uninstall.mode, ControlMode::Audit);
    assert_eq!(c.local_groups.groups, vec![BuiltinGroup::Administrators]);
    assert_eq!(c.service.rules[0].id, "mine");
    assert_eq!(c.service.rules.len(), 1 + PALISADE_SERVICES.len());
}

#[test]
fn event_names_are_unique() {
    let mut names = events::ALL.to_vec();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), events::ALL.len());
}
