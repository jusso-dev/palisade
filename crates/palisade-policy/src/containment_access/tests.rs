//! The acceptance criteria of #174 as scenarios.

use palisade_core::Mode;

use super::env::{DeviceType, NoResolve};
use super::exception::{Generalise, ProposedException, propose};
use super::file::{
    ExceptionAction, FileAccess, FileException, FileOperation, FileRequest, MonitoredLocations,
};
use super::lint::{LintCode, LintInput, has_errors, lint};
use super::os_ids::{HKCU_RUN, SHELL_BRANCH};
use super::process::{ProcessAccessRequest, ProcessAccessSection, mask};
use super::registry::{RegistryAccess, RegistryOperation, RegistryRequest, default_monitored_keys};
use super::*;

const SID: &str = "S-1-5-21-1111-2222-3333-1001";

fn env() -> Environment {
    let mut env = Environment::for_user("alice", SID);
    env.add_volume(r"\Device\HarddiskVolume3", 'C', DeviceType::Fixed);
    env.map_drive('Z', r"\\fileserver\team");
    env.agent_images = vec![r"C:\Program Files\Palisade\palisade-agent.exe".to_owned()];
    env
}

fn monitored() -> MonitoredLocations {
    MonitoredLocations {
        paths: vec![
            r"%USERPROFILE%".to_owned(),
            r"\\*\*".to_owned(),
            r"C:\Projects".to_owned(),
        ],
        extensions: vec!["*.docx".to_owned()],
    }
}

/// A remote-support tool profile: no shares, no Documents.
fn remote_tool_profile() -> ContainmentAccess {
    let mut access = ContainmentAccess::default();
    access.file.exceptions = vec![
        FileException::new(ExceptionAction::Deny, FileAccess::Any, r"\\*\*"),
        FileException::new(ExceptionAction::Deny, FileAccess::Any, r"{Documents}"),
    ];
    access
}

fn read(actor: &str, path: &str) -> FileRequest {
    FileRequest {
        actor: Actor::new(actor),
        operation: FileOperation::Open {
            access_mask: 0x0012_0089,
            creates: false,
            delete_on_close: false,
        },
        path: path.to_owned(),
        is_directory: false,
    }
}

const REMOTE_TOOL: &str = r"C:\Program Files\RemoteDesk\remotedesk.exe";

#[test]
fn ac1_remote_tool_cannot_read_documents_or_shares() {
    let access = remote_tool_profile();
    for path in [
        r"C:\Users\alice\Documents\test.docx",
        r"\\fileserver\team\plan.xlsx",
        r"Z:\plan.xlsx",
        r"\\?\UNC\fileserver\team\plan.xlsx",
    ] {
        let d = access
            .file
            .evaluate(&read(REMOTE_TOOL, path), &monitored(), &env(), &NoResolve)
            .in_mode(Mode::Enforce)
            .unwrap();
        assert_eq!(d.effective(), Verdict::Deny, "{path}");
        assert!(d.reportable());
        assert!(matches!(d.matched, MatchedBy::Exception(_)));
    }
    // The event carries the exact, normalised path.
    let d = access.file.evaluate(
        &read(REMOTE_TOOL, r"\\?\C:\Users\alice\Documents\.\test.docx"),
        &monitored(),
        &env(),
        &NoResolve,
    );
    assert_eq!(d.resource, r"C:\Users\alice\Documents\test.docx");
    assert_eq!(d.matched.label(), "1");
    // Elsewhere in the profile is fine.
    let d = access.file.evaluate(
        &read(REMOTE_TOOL, r"C:\Users\alice\Downloads\x.zip"),
        &monitored(),
        &env(),
        &NoResolve,
    );
    assert_eq!(d.verdict, Verdict::Allow);
}

#[test]
fn ac2_rename_into_denied_folder_is_blocked() {
    let mut access = ContainmentAccess::default();
    access.file.exceptions = vec![
        FileException::new(
            ExceptionAction::Allow,
            FileAccess::Any,
            r"C:\Projects\scratch",
        ),
        FileException::new(
            ExceptionAction::Deny,
            FileAccess::Write,
            r"C:\Projects\release",
        ),
    ];
    let req = FileRequest {
        actor: Actor::new(REMOTE_TOOL),
        operation: FileOperation::Rename {
            destination: r"C:\Projects\release\payload.dll".to_owned(),
        },
        path: r"C:\Projects\scratch\payload.dll".to_owned(),
        is_directory: false,
    };
    let d = access.file.evaluate(&req, &monitored(), &env(), &NoResolve);
    assert_eq!(d.verdict, Verdict::Deny);
    assert_eq!(d.matched, MatchedBy::Exception(1));
    assert_eq!(
        d.secondary.as_deref(),
        Some(r"C:\Projects\release\payload.dll")
    );
    assert_eq!(d.denied.as_deref(), Some("destination_write"));
    let Some(ProposedException::File(fix)) = propose(&d, Generalise::Exact) else {
        panic!("file exception expected");
    };
    assert_eq!(fix.path_pattern, r"C:\Projects\release\payload.dll");
    assert_eq!(fix.access, FileAccess::Write);
    // Rename out of a folder the process may not delete from is blocked too.
    let req = FileRequest {
        operation: FileOperation::Rename {
            destination: r"C:\Projects\scratch\x.dll".to_owned(),
        },
        path: r"C:\Projects\release\x.dll".to_owned(),
        ..req
    };
    let d = access.file.evaluate(&req, &monitored(), &env(), &NoResolve);
    assert_eq!(d.verdict, Verdict::Deny);
    assert_eq!(d.denied.as_deref(), Some("delete"));
    // The fix goes on the source, for what the source needed.
    let Some(ProposedException::File(fix)) = propose(&d, Generalise::Exact) else {
        panic!("file exception expected");
    };
    assert_eq!(fix.path_pattern, r"C:\Projects\release\x.dll");
    assert_eq!(fix.access, FileAccess::ReadWrite);
    // A hard link into the denied folder is the same.
    let req = FileRequest {
        operation: FileOperation::HardLink {
            destination: r"C:\Projects\release\link.dll".to_owned(),
        },
        path: r"C:\Projects\scratch\payload.dll".to_owned(),
        ..req
    };
    assert_eq!(
        access
            .file
            .evaluate(&req, &monitored(), &env(), &NoResolve)
            .verdict,
        Verdict::Deny
    );
}

#[test]
fn ac3_word_processor_cannot_write_into_explorer() {
    let access = ContainmentAccess::default();
    assert!(
        access.process_access.deny_injection,
        "deny_injection defaults on"
    );
    let req = ProcessAccessRequest {
        actor: Actor {
            pid: 4242,
            ..Actor::new(r"C:\Program Files\Suite\winword.exe")
        },
        target_image: r"C:\Windows\explorer.exe".to_owned(),
        target_pid: 1234,
        target_is_descendant: false,
        thread: false,
        desired_access: mask::PROCESS_VM_WRITE
            | mask::PROCESS_VM_OPERATION
            | mask::PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let d = access
        .process_access
        .evaluate(&req, &env())
        .in_mode(Mode::Enforce)
        .unwrap();
    // A handle is returned, without PROCESS_VM_WRITE.
    assert_eq!(d.effective(), Verdict::Strip);
    let granted = d.effective_access().unwrap();
    assert_eq!(granted & mask::PROCESS_VM_WRITE, 0);
    assert_eq!(granted & mask::PROCESS_VM_OPERATION, 0);
    assert_ne!(granted & mask::PROCESS_QUERY_LIMITED_INFORMATION, 0);
}

#[test]
fn ac4_powershell_cannot_write_user_run_key() {
    let access = ContainmentAccess::default();
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    for key in [
        HKCU_RUN.to_owned(),
        format!(r"\REGISTRY\USER\{SID}\Software\{SHELL_BRANCH}\Run"),
        format!(r"HKU\{SID}\Software\{SHELL_BRANCH}\Run"),
    ] {
        let req = RegistryRequest {
            actor: Actor::new(ps),
            operation: RegistryOperation::SetValue,
            key: key.clone(),
            value: Some("Updater".to_owned()),
        };
        let d = access
            .registry
            .evaluate(&req, &default_monitored_keys(), &env());
        assert_eq!(d.verdict, Verdict::Deny, "{key}");
        assert_eq!(d.matched, MatchedBy::Default);
        assert_eq!(
            d.resource,
            super::glob::fold(&format!(
                r"\REGISTRY\USER\{SID}\Software\{SHELL_BRANCH}\Run"
            ))
        );
    }
}

#[test]
fn ac5_audit_mode_gives_identical_decisions_without_blocking() {
    let access = remote_tool_profile();
    let file_req = read(REMOTE_TOOL, r"\\fileserver\team\plan.xlsx");
    let reg_req = RegistryRequest {
        actor: Actor::new(REMOTE_TOOL),
        operation: RegistryOperation::SetValue,
        key: HKCU_RUN.to_owned(),
        value: Some("x".to_owned()),
    };
    let proc_req = ProcessAccessRequest {
        actor: Actor::new(REMOTE_TOOL),
        target_image: r"C:\Windows\explorer.exe".to_owned(),
        target_pid: 9,
        target_is_descendant: false,
        thread: false,
        desired_access: mask::PROCESS_VM_WRITE,
    };
    let decisions = || {
        vec![
            access
                .file
                .evaluate(&file_req, &monitored(), &env(), &NoResolve),
            access
                .registry
                .evaluate(&reg_req, &default_monitored_keys(), &env()),
            access.process_access.evaluate(&proc_req, &env()),
        ]
    };
    for (enforce, audit) in decisions().into_iter().zip(decisions()) {
        let enforce = enforce.in_mode(Mode::Enforce).unwrap();
        let audit = audit.in_mode(Mode::Audit).unwrap();
        assert!(enforce.verdict.restricts());
        // Same decision apart from the mode.
        assert_eq!(
            AccessDecision {
                mode: Mode::Enforce,
                ..audit.clone()
            },
            enforce
        );
        assert_eq!(audit.effective(), Verdict::Allow);
        assert!(audit.would_block());
        assert!(audit.reportable());
        assert_eq!(audit.effective_access(), audit.requested_access);
        assert!(!enforce.would_block());
    }
    assert!(decisions()[0].clone().in_mode(Mode::Disabled).is_none());
}

#[test]
fn critical_processes_are_never_contained() {
    // The linter rejects profiles that target them.
    let access = ContainmentAccess::default();
    let targets: Vec<(String, String)> = [
        "lsass.exe",
        r"C:\Windows\System32\csrss.exe",
        r"C:\Windows\System32\*.exe",
        "System",
        "services.exe",
        "wininit.exe",
        "smss.exe",
        r"C:\Program Files\Palisade\palisade-agent.exe",
    ]
    .iter()
    .enumerate()
    .map(|(i, t)| ((*t).to_owned(), format!("/targets/{i}")))
    .collect();
    let findings = lint(&LintInput {
        targets: &targets,
        access: &access,
        monitored: &MonitoredLocations::default(),
        monitored_keys: &[],
    });
    assert!(has_errors(&findings));
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.code == LintCode::TargetsCriticalProcess)
            .count(),
        targets.len()
    );
    let ok = lint(&LintInput {
        targets: &[("remotedesk.exe".to_owned(), "/targets/0".to_owned())],
        access: &access,
        monitored: &MonitoredLocations::default(),
        monitored_keys: &[],
    });
    assert!(!has_errors(&ok), "{ok:?}");

    // And every evaluator exempts them even if a profile slipped through.
    let mut deny_all = ContainmentAccess::default();
    deny_all.file.exceptions = vec![FileException::new(
        ExceptionAction::Deny,
        FileAccess::Any,
        "**",
    )];
    deny_all.file.monitor_all = true;
    deny_all.registry.monitor_all = true;
    for image in [
        r"C:\Windows\System32\lsass.exe",
        r"C:\Windows\System32\services.exe",
        r"C:\Program Files\Palisade\palisade-agent.exe",
        "System",
    ] {
        let d = deny_all.file.evaluate(
            &read(image, r"C:\Users\alice\Documents\a.txt"),
            &monitored(),
            &env(),
            &NoResolve,
        );
        assert_eq!(
            (d.verdict, d.matched),
            (Verdict::Allow, MatchedBy::CriticalExempt),
            "{image}"
        );
        let d = deny_all.registry.evaluate(
            &RegistryRequest {
                actor: Actor::new(image),
                operation: RegistryOperation::SetValue,
                key: r"HKLM\SOFTWARE\Palisade".to_owned(),
                value: Some("x".to_owned()),
            },
            &[],
            &env(),
        );
        assert_eq!(d.matched, MatchedBy::CriticalExempt);
        let d = ProcessAccessSection::default().evaluate(
            &ProcessAccessRequest {
                actor: Actor::new(image),
                target_image: r"C:\Windows\explorer.exe".to_owned(),
                target_pid: 9,
                target_is_descendant: false,
                thread: false,
                desired_access: mask::PROCESS_VM_WRITE,
            },
            &env(),
        );
        assert_eq!(d.matched, MatchedBy::CriticalExempt);
    }
    // A copy of lsass.exe in a user folder is contained like any process.
    let d = deny_all.file.evaluate(
        &read(
            r"C:\Users\alice\lsass.exe",
            r"C:\Users\alice\Documents\a.txt",
        ),
        &monitored(),
        &env(),
        &NoResolve,
    );
    assert_eq!(d.verdict, Verdict::Deny);
}

#[test]
fn lint_findings() {
    let mut access = ContainmentAccess::default();
    access.file.exceptions = vec![
        FileException::new(ExceptionAction::Deny, FileAccess::Any, r"relative\path"),
        FileException {
            extension_filter: vec![".".to_owned()],
            applies_to_users: vec!["alice".to_owned()],
            ..FileException::new(ExceptionAction::Deny, FileAccess::Any, r"%BOGUS%\x")
        },
    ];
    access.file.monitor_all = true;
    access.registry.exceptions = vec![super::registry::RegistryException::new(
        ExceptionAction::Allow,
        RegistryAccess::Write,
        r"HKFOO\x",
    )];
    access.process_access.rules = vec![super::process::ProcessAccessRule {
        action: super::process::RuleAction::Strip,
        target_process_match: super::process::TargetMatch::Any,
        rights: vec![],
        include_threads: false,
    }];
    access.process_access.deny_injection = false;
    let monitored = MonitoredLocations {
        paths: vec![
            r"C:\".to_owned(),
            r"*:\".to_owned(),
            r"%SYSTEMDRIVE%\".to_owned(),
            r"C:\Users".to_owned(),
        ],
        extensions: vec!["*.docx".to_owned()],
    };
    let findings = lint(&LintInput {
        targets: &[],
        access: &access,
        monitored: &monitored,
        monitored_keys: &default_monitored_keys(),
    });
    let codes: Vec<(LintCode, &str)> = findings
        .iter()
        .map(|f| (f.code, f.pointer.as_str()))
        .collect();
    assert_eq!(
        codes,
        vec![
            (
                LintCode::InvalidPathPattern,
                "/file/exceptions/0/path_pattern"
            ),
            (
                LintCode::InvalidPathPattern,
                "/file/exceptions/1/path_pattern"
            ),
            (
                LintCode::InvalidExtension,
                "/file/exceptions/1/extension_filter/0"
            ),
            (
                LintCode::InvalidUserSid,
                "/file/exceptions/1/applies_to_users/0"
            ),
            (LintCode::MonitorAllPerformance, "/file/monitor_all"),
            (LintCode::MonitoredVolumeRoot, "/monitored/paths/0"),
            (LintCode::MonitoredVolumeRoot, "/monitored/paths/1"),
            (LintCode::MonitoredVolumeRoot, "/monitored/paths/2"),
            (
                LintCode::InvalidKeyPattern,
                "/registry/exceptions/0/key_pattern"
            ),
            (
                LintCode::StripWithoutRights,
                "/process_access/rules/0/rights"
            ),
            (LintCode::InjectionAllowed, "/process_access/deny_injection"),
        ]
    );
}

#[test]
fn add_to_profile_turns_a_denial_into_an_allow() {
    let mut access = remote_tool_profile();
    let req = read(
        REMOTE_TOOL,
        r"C:\Users\alice\Documents\Shared\handover.docx",
    );
    let d = access.file.evaluate(&req, &monitored(), &env(), &NoResolve);
    assert_eq!(d.verdict, Verdict::Deny);

    let Some(ProposedException::File(exact)) = propose(&d, Generalise::Exact) else {
        panic!("file exception expected");
    };
    assert_eq!(
        exact.path_pattern,
        r"C:\Users\alice\Documents\Shared\handover.docx"
    );
    assert_eq!(exact.access, FileAccess::Read);
    assert!(!exact.include_subdirs);
    let Some(ProposedException::File(parent)) = propose(&d, Generalise::Parent) else {
        panic!("file exception expected");
    };
    assert_eq!(parent.path_pattern, r"C:\Users\alice\Documents\Shared");
    assert!(parent.include_subdirs);

    access.file.exceptions.push(parent);
    assert_eq!(
        access
            .file
            .evaluate(&req, &monitored(), &env(), &NoResolve)
            .verdict,
        Verdict::Allow
    );
    // Siblings stay denied.
    assert_eq!(
        access
            .file
            .evaluate(
                &read(REMOTE_TOOL, r"C:\Users\alice\Documents\other.docx"),
                &monitored(),
                &env(),
                &NoResolve
            )
            .verdict,
        Verdict::Deny
    );

    // Registry and process access.
    let reg_req = RegistryRequest {
        actor: Actor::new(REMOTE_TOOL),
        operation: RegistryOperation::SetValue,
        key: HKCU_RUN.to_owned(),
        value: Some("Helper".to_owned()),
    };
    let d = access
        .registry
        .evaluate(&reg_req, &default_monitored_keys(), &env());
    let Some(ProposedException::Registry(ex)) = propose(&d, Generalise::Exact) else {
        panic!("registry exception expected");
    };
    assert_eq!(ex.access, RegistryAccess::SetValue);
    assert_eq!(ex.value_pattern.as_deref(), Some("Helper"));
    access.registry.exceptions.push(ex);
    assert_eq!(
        access
            .registry
            .evaluate(&reg_req, &default_monitored_keys(), &env())
            .verdict,
        Verdict::Allow
    );

    let proc_req = ProcessAccessRequest {
        actor: Actor::new(REMOTE_TOOL),
        target_image: r"C:\Tools\companion.exe".to_owned(),
        target_pid: 9,
        target_is_descendant: false,
        thread: false,
        desired_access: mask::PROCESS_VM_WRITE | mask::PROCESS_VM_READ,
    };
    let d = access.process_access.evaluate(&proc_req, &env());
    assert_eq!(d.verdict, Verdict::Strip);
    let Some(ProposedException::ProcessAccess(rule)) = propose(&d, Generalise::Parent) else {
        panic!("process rule expected");
    };
    access.process_access.rules.insert(0, rule);
    assert_eq!(
        access.process_access.evaluate(&proc_req, &env()).verdict,
        Verdict::Allow
    );
    assert!(
        propose(
            &access.process_access.evaluate(&proc_req, &env()),
            Generalise::Exact
        )
        .is_none()
    );
}

#[test]
fn sections_round_trip_through_json() {
    let mut access = remote_tool_profile();
    access
        .file
        .exceptions
        .push(FileException::shortcut_write_block());
    access.file.hide_denied_listing = true;
    access.registry.excluded_processes = vec!["backup.exe".to_owned()];
    access.process_access.rules = vec![super::process::ProcessAccessRule {
        action: super::process::RuleAction::Strip,
        target_process_match: super::process::TargetMatch::Group(
            super::process::TargetGroup::Office,
        ),
        rights: vec![super::process::ProcessRight::VmWrite],
        include_threads: true,
    }];
    let json = serde_json::to_string(&access).unwrap();
    let back: ContainmentAccess = serde_json::from_str(&json).unwrap();
    assert_eq!(back, access);
    // Defaults from an empty object.
    let empty: ContainmentAccess = serde_json::from_str("{}").unwrap();
    assert!(empty.process_access.deny_injection);
    assert!(serde_json::from_str::<ContainmentAccess>(r#"{"bogus":1}"#).is_err());
    let ex: FileException =
        serde_json::from_str(r#"{"action":"deny","access":"read","path_pattern":"{Documents}"}"#)
            .unwrap();
    assert!(ex.include_subdirs);
}

#[test]
fn stable_names_and_labels() {
    assert_eq!(Section::File.as_str(), "file");
    assert_eq!(Section::Registry.as_str(), "registry");
    assert_eq!(Section::ProcessAccess.as_str(), "process_access");
    for (m, s) in [
        (MatchedBy::Exception(3), "3"),
        (MatchedBy::Default, "default"),
        (MatchedBy::DenyInjection, "deny_injection"),
        (MatchedBy::NotMonitored, "not_monitored"),
        (MatchedBy::Excluded, "excluded"),
        (MatchedBy::CriticalExempt, "critical_exempt"),
    ] {
        assert_eq!(m.label(), s);
    }
}

#[test]
fn registry_access_covers_only_its_operations() {
    use RegistryOperation as O;
    let ops = [
        O::Read,
        O::CreateKey,
        O::DeleteKey,
        O::SetValue,
        O::DeleteValue,
        O::SetSecurity,
        O::Rename,
    ];
    let names = [
        "read",
        "create_key",
        "delete_key",
        "set_value",
        "delete_value",
        "set_security",
        "rename",
    ];
    for (op, name) in ops.into_iter().zip(names) {
        assert_eq!(op.as_str(), name);
        assert!(RegistryAccess::Any.covers(op));
        assert_eq!(RegistryAccess::Write.covers(op), op != O::Read);
    }
    for (access, only) in [
        (RegistryAccess::Read, O::Read),
        (RegistryAccess::CreateKey, O::CreateKey),
        (RegistryAccess::DeleteKey, O::DeleteKey),
        (RegistryAccess::SetValue, O::SetValue),
        (RegistryAccess::DeleteValue, O::DeleteValue),
        (RegistryAccess::SetSecurity, O::SetSecurity),
        (RegistryAccess::Rename, O::Rename),
    ] {
        for op in ops {
            assert_eq!(access.covers(op), op == only, "{access:?} {op:?}");
        }
    }
}

#[test]
fn registry_exception_defaults_and_serde() {
    let ex: super::registry::RegistryException =
        serde_json::from_str(r#"{"action":"allow","access":"rename","key_pattern":"HKCU\\X"}"#)
            .unwrap();
    assert!(ex.include_subkeys);
    let json = serde_json::to_string(&ex).unwrap();
    assert!(!json.contains("include_subkeys"));
    let narrow = super::registry::RegistryException {
        include_subkeys: false,
        ..ex
    };
    let json = serde_json::to_string(&narrow).unwrap();
    assert!(json.contains(r#""include_subkeys":false"#));
}

#[test]
fn kernel_forms_edge_cases() {
    use super::registry::{KeyError, kernel_forms};
    assert_eq!(kernel_forms("  ", Some(SID), true), Err(KeyError::Empty));
    // Kernel spellings pass through, gaining the 32-bit view as a pattern.
    assert_eq!(
        kernel_forms(r"\REGISTRY\MACHINE\SOFTWARE\Vendor", None, true).unwrap(),
        [
            r"\REGISTRY\MACHINE\SOFTWARE\Vendor",
            r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Vendor"
        ]
    );
    // A root alone, and a pattern already under WOW6432Node.
    assert_eq!(
        kernel_forms("HKLM", None, true).unwrap(),
        [r"\REGISTRY\MACHINE"]
    );
    assert_eq!(
        kernel_forms(r"HKLM\SOFTWARE\WOW6432Node\Vendor", None, true).unwrap(),
        [r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Vendor"]
    );
    // HKCR: both views and the per-user half; no user is fine only for a
    // pattern.
    assert_eq!(
        kernel_forms(r"HKCR\.txt", Some(SID), true).unwrap(),
        [
            r"\REGISTRY\MACHINE\SOFTWARE\Classes\.txt".to_owned(),
            r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Classes\.txt".to_owned(),
            format!(r"\REGISTRY\USER\{SID}_Classes\.txt"),
        ]
    );
    assert_eq!(kernel_forms(r"HKCR\.txt", None, true).unwrap().len(), 2);
    assert_eq!(
        kernel_forms(r"HKCR\.txt", None, false),
        Err(KeyError::NoUser)
    );
}

#[test]
fn registry_exceptions_that_do_not_apply_are_skipped() {
    let mut access = ContainmentAccess::default();
    access.registry.exceptions = vec![
        // Wrong access: skipped.
        super::registry::RegistryException::new(
            ExceptionAction::Allow,
            RegistryAccess::Read,
            HKCU_RUN,
        ),
        // Invalid pattern: skipped.
        super::registry::RegistryException::new(
            ExceptionAction::Allow,
            RegistryAccess::SetValue,
            r"BOGUS\Root",
        ),
        // Another key: skipped.
        super::registry::RegistryException::new(
            ExceptionAction::Allow,
            RegistryAccess::SetValue,
            r"HKLM\SOFTWARE\Other",
        ),
    ];
    access.registry.excluded_processes = vec![r"C:\Tools\*.exe".to_owned()];
    let req = |image: &str| RegistryRequest {
        actor: Actor::new(image),
        operation: RegistryOperation::SetValue,
        key: HKCU_RUN.to_owned(),
        value: Some("Helper".to_owned()),
    };
    let d = access
        .registry
        .evaluate(&req(REMOTE_TOOL), &default_monitored_keys(), &env());
    assert_eq!(d.verdict, Verdict::Deny);
    assert_eq!(d.matched, MatchedBy::Default);
    // An exclusion with a folder matches the whole image path.
    let d = access.registry.evaluate(
        &req(r"C:\Tools\backup.exe"),
        &default_monitored_keys(),
        &env(),
    );
    assert_eq!(d.matched, MatchedBy::Excluded);
}

fn decision(section: Section, operation: &str, resource: &str) -> AccessDecision {
    AccessDecision {
        section,
        operation: operation.to_owned(),
        resource: resource.to_owned(),
        secondary: None,
        requested: Vec::new(),
        denied: None,
        requested_access: None,
        granted_access: None,
        verdict: Verdict::Deny,
        matched: MatchedBy::Default,
        mode: Mode::Enforce,
    }
}

#[test]
fn proposals_pick_the_access_and_scope() {
    let file = |requested: &[&str], resource: &str, how| {
        let mut d = decision(Section::File, "open", resource);
        d.requested = requested.iter().map(|s| (*s).to_owned()).collect();
        match propose(&d, how) {
            Some(ProposedException::File(f)) => f,
            other => panic!("file exception expected, got {other:?}"),
        }
    };
    let f = file(&["read", "execute"], r"c:\tools\x.exe", Generalise::Exact);
    assert_eq!(f.access, FileAccess::Any);
    let f = file(&["delete"], r"c:\x.txt", Generalise::Parent);
    assert_eq!(f.access, FileAccess::Delete);
    // A drive root keeps its separator.
    assert_eq!(f.path_pattern, r"c:\");
    assert!(f.include_subdirs);
    let f = file(&["read", "write"], r"c:\x.txt", Generalise::Exact);
    assert_eq!(f.access, FileAccess::ReadWrite);

    let reg = |op: &str, how| {
        let mut d = decision(Section::Registry, op, r"\REGISTRY\MACHINE\SOFTWARE\V");
        d.secondary = Some("Val".to_owned());
        match propose(&d, how) {
            Some(ProposedException::Registry(r)) => r,
            other => panic!("registry exception expected, got {other:?}"),
        }
    };
    for (op, access) in [
        ("read", RegistryAccess::Read),
        ("create_key", RegistryAccess::CreateKey),
        ("delete_key", RegistryAccess::DeleteKey),
        ("set_value", RegistryAccess::SetValue),
        ("delete_value", RegistryAccess::DeleteValue),
        ("set_security", RegistryAccess::SetSecurity),
        ("rename", RegistryAccess::Rename),
        ("something_else", RegistryAccess::Write),
    ] {
        assert_eq!(reg(op, Generalise::Exact).access, access, "{op}");
    }
    // A key operation names no value even when the decision has one.
    assert_eq!(reg("create_key", Generalise::Exact).value_pattern, None);
    // Widening a value operation keeps the key; a key operation moves up.
    let r = reg("set_value", Generalise::Parent);
    assert_eq!(r.key_pattern, r"\REGISTRY\MACHINE\SOFTWARE\V");
    assert!(!r.include_subkeys);
    let r = reg("delete_key", Generalise::Parent);
    assert_eq!(r.key_pattern, r"\REGISTRY\MACHINE\SOFTWARE");
    assert!(r.include_subkeys);

    // A full deny allows every right asked for, at the exact image.
    let mut d = decision(Section::ProcessAccess, "open_process", r"c:\tools\t.exe");
    d.requested_access = Some(mask::PROCESS_TERMINATE);
    let Some(ProposedException::ProcessAccess(rule)) = propose(&d, Generalise::Exact) else {
        panic!("process rule expected");
    };
    assert_eq!(
        rule.target_process_match,
        super::process::TargetMatch::Image(vec![r"c:\tools\t.exe".to_owned()])
    );
    assert_eq!(rule.rights, [super::process::ProcessRight::Terminate]);
}

#[test]
fn environment_helpers() {
    let mut e = env();
    assert!(!e.add_volume("not a device", 'D', DeviceType::Fixed));
    assert!(e.add_volume(r"\Device\HarddiskVolume9", 'e', DeviceType::Removable));
    assert_eq!(e.device_type_of(r"E:\x"), Some(DeviceType::Removable));
    assert_eq!(e.device_type_of(r"Z:\x"), Some(DeviceType::Network));
    assert_eq!(e.device_type_of(r"Q:\x"), None);
    assert_eq!(
        e.device_type_of(r"\\srv\share\x"),
        Some(DeviceType::Network)
    );
    assert_eq!(
        e.device_type_of(r"\Device\CdRom0\x"),
        Some(DeviceType::Cdrom)
    );
    assert_eq!(
        e.device_type_of(r"\Device\Mup\srv\share"),
        Some(DeviceType::Network)
    );
    assert_eq!(
        e.device_type_of(r"\Device\LanmanRedirector\srv\share"),
        Some(DeviceType::Network)
    );
    assert_eq!(e.device_type_of("relative"), None);
    assert_eq!(e.fixed_drives().collect::<Vec<_>>(), ['C']);

    use super::env::{ExpandError, expand};
    assert_eq!(expand("%%", Some(&e)), Err(ExpandError::Unterminated));
    assert_eq!(expand(r"%A\B%", Some(&e)), Err(ExpandError::Unterminated));
    assert_eq!(
        expand("%NOPE%", Some(&e)),
        Err(ExpandError::Unknown("NOPE".to_owned()))
    );
    assert_eq!(
        expand(r"%NOPE%\x", None),
        Err(ExpandError::Unknown("NOPE".to_owned()))
    );
    assert_eq!(expand(r"%appdata%\x", None).unwrap(), r"X:\M\x");
}
