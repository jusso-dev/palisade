//! System controls on the device (#179): the acceptance criteria against
//! mock OS seams.

use std::collections::BTreeMap;
use std::sync::Mutex;

use palisade_policy::sysctl::evaluate::access;
use palisade_policy::sysctl::presets::self_protection;
use palisade_policy::sysctl::*;
use palisade_proto::events::Outcome;

use super::app_kill::{AppKiller, ProcessControl, Waiter, trigger_name};
use super::eventlog::{ChannelConfig, EventLogGuard};
use super::groups::{GroupGuard, apply};
use super::service::{
    DaclAction, DaclEnforcer, ServiceCatalog, ServiceGuard, ServiceNames, ServiceSecurity,
    operation_name, parse_service_command,
};
use super::terminate::{ProtectionTable, TerminateGuard};
use super::uninstall::{ElevationApprovals, NoApprovals, UninstallGuard, via_name};
use super::*;
use crate::privilege::mock::MockAccounts;
use crate::privilege::{AccountError, LocalAccounts};

const NOW: i64 = 1_000;

fn admin(command_line: &str) -> Attempt {
    Attempt {
        pid: 500,
        image: r"C:\Windows\System32\cmd.exe".into(),
        command_line: command_line.into(),
        user_name: Some(r"HOST\admin".into()),
        user_sid: Some("S-1-5-21-1-2-3-500".into()),
    }
}

// ---------------------------------------------------------------------------
// Common
// ---------------------------------------------------------------------------

#[test]
fn events_sinks_and_overrides() {
    assert_eq!(EVENT_TYPES.len(), 8);
    let e = SysctlEvent::new("x", ControlKind::Service, Outcome::Info, 1)
        .with("a", Some("b"))
        .with("none", None::<String>);
    assert_eq!(e.field("a"), Some("b"));
    assert_eq!(e.field("none"), None);

    let o = Overrides::default();
    assert!(o.snapshot().is_empty());
    o.replace(vec![Override {
        source: OverrideSource::OfflineCode,
        control: ControlKind::Service,
        target_pattern: "*".into(),
        expires_at: NOW + 1,
    }]);
    assert_eq!(o.snapshot().len(), 1);

    let sink = MemorySink::default();
    assert!(sink.emit(e.clone()));
    assert_eq!(sink.events(), vec![e]);
}

// ---------------------------------------------------------------------------
// Uninstall
// ---------------------------------------------------------------------------

const GUID: &str = "{12345678-1234-1234-1234-1234567890AB}";

fn inventory() -> Vec<InstalledProduct> {
    vec![
        InstalledProduct {
            name: "Palisade Agent".into(),
            publisher: "Palisade Project".into(),
            version: "1.0".into(),
            product_code: Some(GUID.into()),
            ..InstalledProduct::default()
        },
        InstalledProduct {
            name: "Viewer".into(),
            publisher: "Example".into(),
            version: "2.0".into(),
            uninstall_string: Some(r"C:\Viewer\uninstall.exe".into()),
            ..InstalledProduct::default()
        },
        InstalledProduct {
            name: "Notes".into(),
            publisher: "Example".into(),
            version: "3.0".into(),
            package_name: Some("Example.Notes_abc".into()),
            ..InstalledProduct::default()
        },
    ]
}

struct Approve;
impl ElevationApprovals for Approve {
    fn approved(
        &self,
        user: Option<&str>,
        product: &InstalledProduct,
        _: &DetectedUninstall,
    ) -> bool {
        user.is_some() && product.name == "Viewer"
    }
}

#[test]
fn protected_product_uninstall_is_denied_from_every_path() {
    // Acceptance: denied from Programs & Features (msiexec / the EXE
    // uninstaller) and from Settings (packaged-app removal).
    let mut control = self_protection().uninstall;
    control.rules.push(UninstallRule {
        id: "notes".into(),
        action: UninstallAction::Deny,
        product_name_pattern: "Notes".into(),
        publisher_pattern: "*".into(),
        version_pattern: "*".into(),
        operations: vec![UninstallOperation::Uninstall],
    });
    let products = inventory();
    let sink = MemorySink::default();
    let guard = UninstallGuard {
        control: &control,
        products: &products,
        approvals: &NoApprovals,
        sink: &sink,
    };
    let out = guard
        .on_process_create(&admin(&format!("msiexec.exe /x {GUID} /qn")), &[], NOW)
        .unwrap();
    assert!(!out.permitted);
    assert_eq!(out.decision.verdict, Verdict::Deny);
    let out = guard
        .on_package_removal("Example.Notes_abc", &admin("Settings"), &[], NOW)
        .unwrap();
    assert!(!out.permitted);
    assert!(
        guard
            .on_process_create(&admin("notepad.exe"), &[], NOW)
            .is_none()
    );
    assert!(
        guard
            .on_package_removal("unknown", &admin("x"), &[], NOW)
            .is_none()
    );

    let events = sink.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, events::UNINSTALL_DENIED);
    assert_eq!(events[0].outcome, Outcome::Blocked);
    assert_eq!(events[0].field("product.name"), Some("Palisade Agent"));
    assert_eq!(events[0].field("product.code"), Some(GUID));
    assert_eq!(events[0].field("uninstall.operation"), Some("uninstall"));
    assert_eq!(events[0].field("uninstall.via"), Some("windows_installer"));
    assert_eq!(events[0].field("user.name"), Some(r"HOST\admin"));
    assert_eq!(events[0].field("rule.id"), Some("palisade-self-uninstall"));
    assert_eq!(events[1].field("uninstall.via"), Some("package_removal"));
}

#[test]
fn elevate_rule_allows_after_approval() {
    let control = UninstallControl {
        mode: ControlMode::Enforce,
        rules: vec![UninstallRule {
            id: "viewer".into(),
            action: UninstallAction::Elevate,
            product_name_pattern: "Viewer".into(),
            publisher_pattern: "*".into(),
            version_pattern: "*".into(),
            operations: vec![UninstallOperation::Uninstall],
        }],
    };
    let products = inventory();
    let sink = MemorySink::default();
    let mut guard = UninstallGuard {
        control: &control,
        products: &products,
        approvals: &NoApprovals,
        sink: &sink,
    };
    let a = admin(r"C:\Viewer\uninstall.exe /S");
    let out = guard.on_process_create(&a, &[], NOW).unwrap();
    assert!(!out.permitted);
    assert_eq!(out.decision.verdict, Verdict::Elevate);
    guard.approvals = &Approve;
    let out = guard.on_process_create(&a, &[], NOW).unwrap();
    assert!(out.permitted);
    let events = sink.events();
    assert_eq!(events[1].event_type, events::UNINSTALL_ALLOWED);
    assert_eq!(events[1].outcome, Outcome::Allowed);
    assert_eq!(events[1].field("uninstall.via"), Some("exe_uninstaller"));
    assert_eq!(
        via_name(UninstallVia::WindowsInstaller),
        "windows_installer"
    );
}

#[test]
fn uninstall_audit_and_override_outcomes() {
    let mut control = self_protection().uninstall;
    control.mode = ControlMode::Audit;
    let products = inventory();
    let sink = MemorySink::default();
    let guard = UninstallGuard {
        control: &control,
        products: &products,
        approvals: &NoApprovals,
        sink: &sink,
    };
    let out = guard
        .on_process_create(&admin(&format!("msiexec /x {GUID}")), &[], NOW)
        .unwrap();
    assert!(out.permitted);
    assert_eq!(sink.events()[0].outcome, Outcome::Audited);
    assert_eq!(outcome_of(&out.decision), Outcome::Audited);
    assert!(permits(&out.decision));

    let control = self_protection().uninstall;
    let guard = UninstallGuard {
        control: &control,
        ..guard
    };
    let ov = [Override {
        source: OverrideSource::MaintenanceWindow,
        control: ControlKind::Uninstall,
        target_pattern: "Palisade*".into(),
        expires_at: NOW + 1,
    }];
    let out = guard
        .on_process_create(&admin(&format!("msiexec /x {GUID}")), &ov, NOW)
        .unwrap();
    assert!(out.permitted);
    let last = sink.events().pop().unwrap();
    assert_eq!(last.field("override.source"), Some("maintenancewindow"));
    assert_eq!(last.outcome, Outcome::Allowed);
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

#[test]
fn parses_service_commands() {
    let one = |cl: &str| parse_service_command(cl);
    let svc = |s: &str, operation| super::service::ServiceCommand {
        service: s.into(),
        operation,
    };
    assert_eq!(
        one("sc stop PalisadeAgent"),
        vec![svc("PalisadeAgent", ServiceOperation::Stop)]
    );
    assert_eq!(
        one(r"sc.exe \\localhost config VSS start= disabled"),
        vec![svc("VSS", ServiceOperation::ChangeConfig)]
    );
    assert_eq!(
        one("sc sdset X D:"),
        vec![svc("X", ServiceOperation::ChangeDacl)]
    );
    assert_eq!(one("SC DELETE X"), vec![svc("X", ServiceOperation::Delete)]);
    for (verb, op) in [
        ("start", ServiceOperation::Start),
        ("pause", ServiceOperation::Pause),
        ("continue", ServiceOperation::Continue),
        ("failure", ServiceOperation::ChangeConfig),
    ] {
        assert_eq!(one(&format!("sc {verb} X")), vec![svc("X", op)]);
    }
    assert!(one("sc query X").is_empty());
    assert!(one("sc stop").is_empty());
    assert_eq!(
        one(r#"net stop "Palisade Agent""#),
        vec![svc("Palisade Agent", ServiceOperation::Stop)]
    );
    for (verb, op) in [
        ("start", ServiceOperation::Start),
        ("pause", ServiceOperation::Pause),
        ("continue", ServiceOperation::Continue),
    ] {
        assert_eq!(one(&format!("net1 {verb} X")), vec![svc("X", op)]);
    }
    assert!(one("net user x").is_empty());
    assert!(one("net stop").is_empty());
    assert_eq!(
        one("powershell -c Stop-Service -Name PalisadeAgent,VSS -Force; Get-Date"),
        vec![
            svc("PalisadeAgent", ServiceOperation::Stop),
            svc("VSS", ServiceOperation::Stop)
        ]
    );
    assert_eq!(
        one("pwsh -c \"spsv 'EventLog'\""),
        vec![svc("EventLog", ServiceOperation::Stop)]
    );
    assert_eq!(
        one("powershell Set-Service -DisplayName 'Palisade' -StartupType Disabled"),
        vec![svc("Palisade", ServiceOperation::ChangeConfig)]
    );
    for (cmdlet, op) in [
        ("Start-Service", ServiceOperation::Start),
        ("sasv", ServiceOperation::Start),
        ("Suspend-Service", ServiceOperation::Pause),
        ("Resume-Service", ServiceOperation::Continue),
        ("Restart-Service", ServiceOperation::Stop),
        ("Remove-Service", ServiceOperation::Delete),
    ] {
        assert_eq!(one(&format!("powershell {cmdlet} X")), vec![svc("X", op)]);
    }
    assert!(one("powershell Get-Service X").is_empty());
    assert!(one("").is_empty());
    assert!(one("notepad x").is_empty());

    // Comma-separated positional services, switches before positional targets,
    // colon-bound `-Name:`, quoted display names with spaces, and chained commands.
    assert_eq!(
        one("powershell Stop-Service a,PalisadeAgent"),
        vec![
            svc("a", ServiceOperation::Stop),
            svc("PalisadeAgent", ServiceOperation::Stop),
        ]
    );
    assert_eq!(
        one("powershell Stop-Service a, PalisadeAgent"),
        vec![
            svc("a", ServiceOperation::Stop),
            svc("PalisadeAgent", ServiceOperation::Stop),
        ]
    );
    assert_eq!(
        one("powershell Stop-Service -Force PalisadeAgent"),
        vec![svc("PalisadeAgent", ServiceOperation::Stop)]
    );
    assert_eq!(
        one("powershell Stop-Service -Force -NoWait a, PalisadeAgent"),
        vec![
            svc("a", ServiceOperation::Stop),
            svc("PalisadeAgent", ServiceOperation::Stop),
        ]
    );
    assert_eq!(
        one("powershell Stop-Service -Name:PalisadeAgent"),
        vec![svc("PalisadeAgent", ServiceOperation::Stop)]
    );
    assert_eq!(
        one("powershell Stop-Service -Name:a,PalisadeAgent"),
        vec![
            svc("a", ServiceOperation::Stop),
            svc("PalisadeAgent", ServiceOperation::Stop),
        ]
    );
    assert_eq!(
        one(r#"powershell Set-Service -DisplayName "Palisade Agent" -StartupType Disabled"#),
        vec![svc("Palisade Agent", ServiceOperation::ChangeConfig)]
    );
    assert_eq!(
        one("powershell Set-Service -DisplayName 'Palisade Agent' -StartupType Disabled"),
        vec![svc("Palisade Agent", ServiceOperation::ChangeConfig)]
    );
    assert_eq!(
        one(r#"powershell -c "Stop-Service 'Palisade Agent', 'Windows Event Log'""#),
        vec![
            svc("Palisade Agent", ServiceOperation::Stop),
            svc("Windows Event Log", ServiceOperation::Stop),
        ]
    );
    assert_eq!(
        one(r#"powershell Set-Service -StartupType Disabled "Palisade Agent""#),
        vec![svc("Palisade Agent", ServiceOperation::ChangeConfig)]
    );
    assert_eq!(
        one(
            r#"powershell -NoProfile -Command "Stop-Service -DisplayName:'Palisade Agent'; Stop-Service -Force:$true VSS""#
        ),
        vec![
            svc("Palisade Agent", ServiceOperation::Stop),
            svc("VSS", ServiceOperation::Stop),
        ]
    );
    assert_eq!(
        one(r#"pwsh -c "Stop-Service a && Stop-Service PalisadeAgent""#),
        vec![
            svc("a", ServiceOperation::Stop),
            svc("PalisadeAgent", ServiceOperation::Stop),
        ]
    );
    // Positional quoted scripts after startup switches, colon `-Command:`, and subexpressions.
    for cmd in [
        r#"powershell -NoProfile "Stop-Service PalisadeAgent""#,
        r#"powershell -ExecutionPolicy Bypass "Stop-Service PalisadeAgent""#,
        r#"powershell -Command:"Stop-Service PalisadeAgent""#,
        r#"pwsh -c:"Stop-Service PalisadeAgent""#,
        r#"powershell -c "(Stop-Service PalisadeAgent)""#,
        r#"powershell -c "$(Stop-Service PalisadeAgent)""#,
    ] {
        assert_eq!(
            one(cmd),
            vec![svc("PalisadeAgent", ServiceOperation::Stop)],
            "{cmd}"
        );
    }
    assert_eq!(
        one(r#"powershell -c "$(Stop-Service -Force 'Palisade Agent')""#),
        vec![svc("Palisade Agent", ServiceOperation::Stop)]
    );
}

struct Catalog;
impl ServiceCatalog for Catalog {
    fn lookup(&self, name: &str) -> Option<ServiceNames> {
        (name.eq_ignore_ascii_case("PalisadeAgent") || name.eq_ignore_ascii_case("Palisade Agent"))
            .then(|| ServiceNames {
                service_name: "PalisadeAgent".into(),
                display_name: "Palisade Agent".into(),
            })
    }
}

#[test]
fn local_admin_cannot_stop_the_palisade_service_any_way() {
    // Acceptance: `sc stop`, `net stop`, PowerShell and services.msc.
    let control = self_protection().service;
    let sink = MemorySink::default();
    let guard = ServiceGuard {
        control: &control,
        catalog: &Catalog,
        sink: &sink,
    };
    for cl in [
        "sc stop PalisadeAgent",
        r#"net stop "Palisade Agent""#,
        "powershell Stop-Service PalisadeAgent",
    ] {
        let out = guard.on_process_create(&admin(cl), false, &[], NOW);
        assert_eq!(out.len(), 1, "{cl}");
        assert!(!out[0].permitted, "{cl}");
        assert_eq!(out[0].service.service_name, "PalisadeAgent");
    }
    // services.msc reaches the SCM; the RPC audit reports it.
    let out = guard.on_scm_request(
        ServiceNames {
            service_name: "PalisadeAgent".into(),
            display_name: "Palisade Agent".into(),
        },
        ServiceOperation::Stop,
        &admin("mmc.exe services.msc"),
        false,
        &[],
        NOW,
    );
    assert!(!out.permitted);
    let events = sink.events();
    assert_eq!(events.len(), 4);
    assert!(
        events
            .iter()
            .all(|e| e.event_type == events::SERVICE_DENIED && e.outcome == Outcome::Blocked)
    );
    assert_eq!(events[0].field("service.operation"), Some("stop"));
    // The agent's own stop is allowed, silently; unknown services pass.
    let out = guard.on_process_create(&admin("sc stop PalisadeAgent"), true, &[], NOW);
    assert!(out[0].permitted);
    let out = guard.on_process_create(&admin("sc stop Spooler"), false, &[], NOW);
    assert!(out[0].permitted);
    assert_eq!(out[0].service.display_name, "Spooler");
    assert_eq!(sink.events().len(), 4);
    for op in ServiceOperation::ALL {
        assert!(!operation_name(op).is_empty());
    }
}

#[derive(Default)]
struct Sddl {
    current: Mutex<BTreeMap<String, String>>,
    fail_set: bool,
}

impl ServiceSecurity for Sddl {
    fn get_sddl(&self, s: &str) -> Result<String, String> {
        self.current
            .lock()
            .unwrap()
            .get(s)
            .cloned()
            .ok_or_else(|| "no such service".into())
    }
    fn set_sddl(&self, s: &str, sddl: &str) -> Result<(), String> {
        if self.fail_set {
            return Err("access denied".into());
        }
        self.current.lock().unwrap().insert(s.into(), sddl.into());
        Ok(())
    }
}

#[test]
fn service_dacl_is_reapplied_on_drift() {
    use palisade_policy::sysctl::evaluate::service_sddl;
    let mut control = self_protection().service;
    control.dacl_policies = vec![ServiceDaclPolicy {
        service_name_pattern: "Palisade*".into(),
        level: ServiceDaclLevel::QueryOnly,
    }];
    let sec = Sddl::default();
    sec.current.lock().unwrap().insert(
        "PalisadeAgent".into(),
        service_sddl(ServiceDaclLevel::FullControl),
    );
    let sink = MemorySink::default();
    let enforcer = DaclEnforcer {
        control: &control,
        security: &sec,
        sink: &sink,
    };
    let result = enforcer.sweep(&["PalisadeAgent", "Spooler", "PalisadeWatchdog"], NOW);
    assert!(
        matches!(&result[0].1, DaclAction::Reapplied { after, .. } if *after == service_sddl(ServiceDaclLevel::QueryOnly))
    );
    assert_eq!(result[1].1, DaclAction::NoPolicy);
    assert_eq!(result[2].1, DaclAction::Failed("no such service".into()));
    assert_eq!(enforcer.check("PalisadeAgent", NOW), DaclAction::InPlace);
    let events = sink.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, Outcome::Blocked);
    assert_eq!(events[0].field("service.operation"), Some("change_dacl"));

    // Audit: reported, not written.
    sec.current.lock().unwrap().insert(
        "PalisadeAgent".into(),
        service_sddl(ServiceDaclLevel::FullControl),
    );
    let mut audit = control.clone();
    audit.mode = ControlMode::Audit;
    let enforcer = DaclEnforcer {
        control: &audit,
        ..enforcer
    };
    assert!(matches!(
        enforcer.check("PalisadeAgent", NOW),
        DaclAction::Reapplied { .. }
    ));
    assert_eq!(sink.events().last().unwrap().outcome, Outcome::Audited);
    assert_eq!(
        sec.current.lock().unwrap()["PalisadeAgent"],
        service_sddl(ServiceDaclLevel::FullControl)
    );

    // A failed write.
    let failing = Sddl {
        fail_set: true,
        ..Sddl::default()
    };
    failing
        .current
        .lock()
        .unwrap()
        .insert("PalisadeAgent".into(), "D:".into());
    let enforcer = DaclEnforcer {
        control: &control,
        security: &failing,
        sink: &sink,
    };
    assert_eq!(
        enforcer.check("PalisadeAgent", NOW),
        DaclAction::Failed("access denied".into())
    );
    assert_eq!(sink.events().last().unwrap().outcome, Outcome::Failed);

    // Off: nothing.
    let mut off = control.clone();
    off.mode = ControlMode::Off;
    let enforcer = DaclEnforcer {
        control: &off,
        ..enforcer
    };
    assert_eq!(enforcer.check("PalisadeAgent", NOW), DaclAction::NoPolicy);
}

// ---------------------------------------------------------------------------
// Event log
// ---------------------------------------------------------------------------

struct Sizes;
impl ChannelConfig for Sizes {
    fn max_size(&self, channel: &str) -> Option<u64> {
        (channel == "Security").then_some(20_971_520)
    }
}

#[test]
fn local_admin_cannot_clear_the_security_log_any_way() {
    let control = self_protection().event_log;
    let sink = MemorySink::default();
    let guard = EventLogGuard {
        control: &control,
        config: &Sizes,
        sink: &sink,
    };
    let out = guard.on_process_create(&admin("wevtutil cl Security"), &[], NOW);
    assert!(!out.permitted);
    assert_eq!(out.decisions[0].0, "Security");
    let out = guard.on_process_create(
        &admin("powershell Clear-EventLog -LogName Security,Setup"),
        &[],
        NOW,
    );
    assert!(!out.permitted);
    assert_eq!(out.decisions.len(), 2);
    let d = guard.on_clear_request("Security", &admin("eventvwr.exe"), &[], NOW);
    assert_eq!(d.verdict, Verdict::Deny);
    let d = guard
        .on_evtx_write(
            r"C:\Windows\System32\winevt\Logs\Security.evtx",
            &admin("cmd /c del"),
            &[],
            NOW,
        )
        .unwrap();
    assert_eq!(d.verdict, Verdict::Deny);
    assert!(
        guard
            .on_evtx_write(r"C:\Temp\x.evtx", &admin("x"), &[], NOW)
            .is_none()
    );

    let events = sink.events();
    let denied: Vec<_> = events
        .iter()
        .filter(|e| e.event_type == events::EVENTLOG_CLEAR_DENIED)
        .collect();
    assert_eq!(denied.len(), 4);
    assert_eq!(denied[0].field("eventlog.via"), Some("command"));
    assert_eq!(denied[2].field("eventlog.via"), Some("api"));
    assert_eq!(denied[3].field("eventlog.via"), Some("file"));

    let out = guard.on_process_create(&admin("wevtutil cl Setup"), &[], NOW);
    assert!(out.permitted);
}

#[test]
fn eventlog_tampering_is_alerted() {
    let control = self_protection().event_log;
    let sink = MemorySink::default();
    let guard = EventLogGuard {
        control: &control,
        config: &Sizes,
        sink: &sink,
    };
    let out = guard.on_process_create(&admin("wevtutil sl Security /e:false /ms:1024"), &[], NOW);
    assert!(out.permitted);
    assert_eq!(
        out.alerts,
        vec![
            EventLogAlert::ChannelDisabled,
            EventLogAlert::MaxSizeReduced
        ]
    );
    let out = guard.on_process_create(&admin("wevtutil sl Setup /ms:1024"), &[], NOW);
    assert_eq!(out.alerts, vec![EventLogAlert::MaxSizeReduced]);
    let out = guard.on_process_create(&admin("wevtutil sl Security /ms:99999999999"), &[], NOW);
    assert!(out.alerts.is_empty());
    let out = guard.on_process_create(&admin("auditpol /set /category:*"), &[], NOW);
    assert_eq!(out.alerts, vec![EventLogAlert::AuditPolicyChanged]);
    assert_eq!(
        guard.on_os_event("Security", 1102, NOW),
        Some(EventLogAlert::LogCleared)
    );
    assert_eq!(
        guard.on_os_event("System", 104, NOW),
        Some(EventLogAlert::LogCleared)
    );
    assert_eq!(guard.on_os_event("System", 1, NOW), None);

    let events = sink.events();
    assert_eq!(events.len(), 6);
    assert!(events.iter().all(|e| e.outcome == Outcome::Info));
    assert_eq!(events[0].event_type, "agent.tamper");
    assert_eq!(events[3].field("eventlog.channel"), None);
    assert_eq!(events[3].event_type, "detection.audit_policy_changed");
    assert_eq!(events[4].event_type, "detection.log_cleared");
    assert_eq!(events[4].field("user.name"), None);
}

// ---------------------------------------------------------------------------
// Termination
// ---------------------------------------------------------------------------

fn process(pid: u32, path: &str, palisade: bool) -> ProcessInfo {
    ProcessInfo {
        pid,
        path: path.into(),
        publisher: None,
        palisade_component: palisade,
        os_signed: false,
        kernel_protected: false,
    }
}

fn os_process(pid: u32, path: &str) -> ProcessInfo {
    ProcessInfo {
        os_signed: true,
        ..process(pid, path, false)
    }
}

#[test]
fn taskkill_cannot_end_the_agent() {
    // Acceptance: `taskkill /f` is refused and logged.
    let control = TerminationControl::default();
    let agent = process(10, r"C:\Program Files\Palisade\palisade-agent.exe", true);
    let taskkill = process(20, r"C:\Windows\System32\taskkill.exe", false);
    let sink = MemorySink::default();
    let guard = TerminateGuard {
        control: &control,
        sink: &sink,
    };
    let plan = guard.on_handle_open(
        &HandleRequest {
            target: &agent,
            caller: &taskkill,
            desired_access: access::PROCESS_TERMINATE,
        },
        &[],
        NOW,
    );
    assert_eq!(plan.strip, access::PROCESS_TERMINATE);
    let e = &sink.events()[0];
    assert_eq!(e.event_type, events::TERMINATE_DENIED);
    assert_eq!(e.outcome, Outcome::Blocked);
    assert_eq!(e.field("caller.image"), Some(taskkill.path.as_str()));
    assert_eq!(e.field("access.stripped"), Some("0x1"));

    // Read access: no event.
    let _ = guard.on_handle_open(
        &HandleRequest {
            target: &agent,
            caller: &taskkill,
            desired_access: 0x1000,
        },
        &[],
        NOW,
    );
    assert_eq!(sink.events().len(), 1);

    guard.on_handle_stripped(&agent, &taskkill, 0x1fffff, access::STRIP_MASK, NOW);
    assert_eq!(sink.events()[1].field("access.stripped"), Some("0xa23"));
}

#[test]
fn audit_mode_termination_is_reported_not_stripped() {
    let control = TerminationControl {
        mode: ControlMode::Audit,
        rules: vec![TerminationRule {
            id: "guard".into(),
            protected_process_match: ProcessMatch {
                name_pattern: Some("guard.exe".into()),
                ..ProcessMatch::default()
            },
            allow_graceful: true,
            exempt_callers: Vec::new(),
        }],
    };
    let target = process(30, r"C:\Tools\guard.exe", false);
    let caller = process(31, r"C:\Tools\x.exe", false);
    let sink = MemorySink::default();
    let guard = TerminateGuard {
        control: &control,
        sink: &sink,
    };
    let plan = guard.on_handle_open(
        &HandleRequest {
            target: &target,
            caller: &caller,
            desired_access: access::PROCESS_TERMINATE,
        },
        &[],
        NOW,
    );
    assert_eq!(plan.strip, 0);
    assert_eq!(sink.events()[0].outcome, Outcome::Audited);
    assert_eq!(sink.events()[0].field("rule.id"), Some("guard"));
}

#[test]
fn protection_table_for_the_driver() {
    let control = self_protection().terminate;
    let procs = [
        os_process(4, r"C:\Windows\System32\csrss.exe"),
        ProcessInfo {
            kernel_protected: true,
            ..process(5, r"C:\Windows\System32\wininit.exe", false)
        },
        // Spoofed drive letter even with attestation MUST NOT enter exempt_callers.
        ProcessInfo {
            os_signed: true,
            kernel_protected: true,
            ..process(6, r"Z:\Windows\System32\csrss.exe", false)
        },
        // Unattested binary at the real path MUST NOT enter exempt_callers.
        process(7, r"C:\Windows\System32\csrss.exe", false),
        process(10, r"C:\Program Files\Palisade\palisade-agent.exe", true),
        process(11, r"C:\Program Files\Palisade\palisade-updater.exe", false),
        process(12, r"C:\Apps\editor.exe", false),
    ];
    let table = ProtectionTable::build_with_system_root(&control, &procs, &[], NOW, r"C:\Windows");
    assert_eq!(table.exempt_callers, vec![4, 5, 10]);
    assert_eq!(
        table.protected.keys().copied().collect::<Vec<_>>(),
        vec![10, 11]
    );
    assert!(!table.protected[&10].block_graceful);
    assert!(table.protected[&11].block_graceful);
    assert_eq!(table.protected[&10].strip_mask, access::STRIP_MASK);

    let all = 0x1f_ffff;
    assert_eq!(table.filter(12, 10, all), all & !access::STRIP_MASK);
    assert_eq!(table.filter(6, 10, all), all & !access::STRIP_MASK);
    assert_eq!(table.filter(7, 10, all), all & !access::STRIP_MASK);
    assert_eq!(table.filter(4, 10, all), all);
    assert_eq!(table.filter(11, 11, all), all);
    assert_eq!(table.filter(12, 99, all), all);

    // Custom %SystemRoot% anchors exemption strictly to that volume.
    let d_procs = [
        os_process(20, r"D:\Windows\System32\csrss.exe"),
        os_process(21, r"C:\Windows\System32\csrss.exe"),
    ];
    let d_table =
        ProtectionTable::build_with_system_root(&control, &d_procs, &[], NOW, r"D:\Windows");
    assert_eq!(d_table.exempt_callers, vec![20]);

    // Default `ProtectionTable::build` also works.
    let default_table = ProtectionTable::build(&control, &procs, &[], NOW);
    assert!(!default_table.exempt_callers.contains(&6));
    assert!(!default_table.exempt_callers.contains(&7));
    assert!(default_table.exempt_callers.contains(&10));
}

// ---------------------------------------------------------------------------
// Application termination
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Procs {
    log: Mutex<Vec<String>>,
    alive: Mutex<BTreeMap<u32, bool>>,
    close_works: bool,
    kill_fails: bool,
}

impl ProcessControl for Procs {
    fn warn(&self, pid: u32, w: &TerminationWarning) {
        self.log
            .lock()
            .unwrap()
            .push(format!("warn {pid} {}", w.caption));
    }
    fn close(&self, pid: u32) {
        self.log.lock().unwrap().push(format!("close {pid}"));
        if self.close_works {
            self.alive.lock().unwrap().insert(pid, false);
        }
    }
    fn terminate(&self, pid: u32) -> Result<(), String> {
        self.log.lock().unwrap().push(format!("kill {pid}"));
        if self.kill_fails {
            return Err("denied".into());
        }
        self.alive.lock().unwrap().insert(pid, false);
        Ok(())
    }
    fn running(&self, pid: u32) -> bool {
        *self.alive.lock().unwrap().get(&pid).unwrap_or(&true)
    }
}

struct Clock(u64);
impl Waiter for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
    fn wait_until(&mut self, deadline_ms: u64) {
        self.0 = deadline_ms;
    }
}

fn app_control() -> AppTerminationControl {
    let mut c = self_protection().app_termination;
    c.mode = ControlMode::Enforce;
    c.include_modules = true;
    c.triggers = vec![TriggerSettings {
        trigger: TerminationTrigger::PolicyApplied,
        warning: Some(TerminationWarning {
            caption: "Closing".into(),
            body: "Denied by policy.".into(),
        }),
        send_close: true,
        wait_seconds: 30,
    }];
    c
}

fn running_set() -> Vec<RunningProcess> {
    vec![
        RunningProcess {
            info: process(1, r"C:\Apps\denied.exe", false),
            verdict: RunningVerdict::Denied,
            excepted: false,
            banned_modules: Vec::new(),
        },
        RunningProcess {
            info: process(2, r"C:\Windows\explorer.exe", false),
            verdict: RunningVerdict::Allowed,
            excepted: false,
            banned_modules: vec![r"C:\Temp\bad.dll".into()],
        },
        RunningProcess {
            info: process(3, r"C:\Program Files\Palisade\palisade-session.exe", false),
            verdict: RunningVerdict::Denied,
            excepted: false,
            banned_modules: Vec::new(),
        },
    ]
}

#[test]
fn newly_denied_app_is_warned_closed_then_killed() {
    // Acceptance: warn, close, wait, then kill after a policy change.
    let control = app_control();
    let procs = Procs::default();
    let sink = MemorySink::default();
    let killer = AppKiller {
        control: &control,
        processes: &procs,
        sink: &sink,
    };
    let mut clock = Clock(0);
    let ended = killer.run(
        TerminationTrigger::PolicyApplied,
        &running_set(),
        &mut clock,
        NOW,
    );
    assert_eq!(
        *procs.log.lock().unwrap(),
        vec![
            "warn 1 Closing",
            "close 1",
            "kill 1",
            "warn 2 Closing",
            "close 2",
            "kill 2"
        ]
    );
    assert_eq!(clock.0, 60_000);
    assert_eq!(ended.len(), 2);
    assert!(
        ended
            .iter()
            .all(|e| e.outcome == JobOutcome::Terminated && !e.failed)
    );
    let events = sink.events();
    assert_eq!(events[0].event_type, events::APP_TERMINATED);
    assert_eq!(events[0].outcome, Outcome::Blocked);
    assert_eq!(
        events[0].field("termination.trigger"),
        Some("policy_applied")
    );
    assert_eq!(events[0].field("termination.cause"), Some("denied_image"));
    assert_eq!(events[1].field("termination.cause"), Some("denied_module"));
    assert_eq!(
        events[1].field("termination.module"),
        Some(r"C:\Temp\bad.dll")
    );
}

#[test]
fn app_that_closes_is_not_killed_and_failures_are_reported() {
    let control = app_control();
    let sink = MemorySink::default();
    let closes = Procs {
        close_works: true,
        ..Procs::default()
    };
    let killer = AppKiller {
        control: &control,
        processes: &closes,
        sink: &sink,
    };
    let ended = killer.run(
        TerminationTrigger::PolicyApplied,
        &running_set()[..1],
        &mut Clock(0),
        NOW,
    );
    assert_eq!(ended[0].outcome, JobOutcome::Closed);
    assert!(
        !closes
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("kill"))
    );
    assert_eq!(sink.events()[0].field("termination.result"), Some("closed"));

    let stubborn = Procs {
        kill_fails: true,
        ..Procs::default()
    };
    let killer = AppKiller {
        control: &control,
        processes: &stubborn,
        sink: &sink,
    };
    let ended = killer.run(
        TerminationTrigger::PolicyApplied,
        &running_set()[..1],
        &mut Clock(0),
        NOW,
    );
    assert!(ended[0].failed);
    assert_eq!(sink.events().last().unwrap().outcome, Outcome::Failed);

    let mut audit = app_control();
    audit.mode = ControlMode::Audit;
    let killer = AppKiller {
        control: &audit,
        processes: &stubborn,
        sink: &sink,
    };
    let ended = killer.run(
        TerminationTrigger::PolicyApplied,
        &running_set()[..1],
        &mut Clock(0),
        NOW,
    );
    assert_eq!(ended[0].outcome, JobOutcome::Audited);
    assert_eq!(sink.events().last().unwrap().outcome, Outcome::Audited);

    // Off by default.
    let off = AppTerminationControl::default();
    let killer = AppKiller {
        control: &off,
        processes: &stubborn,
        sink: &sink,
    };
    assert!(
        killer
            .run(
                TerminationTrigger::PolicyApplied,
                &running_set(),
                &mut Clock(0),
                NOW
            )
            .is_empty()
    );

    for t in [
        TerminationTrigger::AgentStart,
        TerminationTrigger::PolicyApplied,
        TerminationTrigger::IpChange,
        TerminationTrigger::DeviceChange,
        TerminationTrigger::Manual,
    ] {
        assert!(!trigger_name(t).is_empty());
    }
}

// ---------------------------------------------------------------------------
// Local groups
// ---------------------------------------------------------------------------

const ADMINS: &str = "S-1-5-32-544";
const USER: &str = "S-1-5-21-1-2-3-1001";
const BUILTIN: &str = "S-1-5-21-1-2-3-500";

fn group_control(protection: GroupProtectionMode) -> LocalGroupControl {
    LocalGroupControl {
        mode: ControlMode::Enforce,
        protection,
        groups: vec![BuiltinGroup::Administrators],
        custom_groups: vec!["Missing Group".into()],
    }
}

fn add(actor: Option<GroupActor>) -> GroupChange {
    GroupChange {
        group_sid: ADMINS.into(),
        group_name: "Administrators".into(),
        member_sid: USER.into(),
        added: true,
        actor,
    }
}

#[test]
fn elevated_app_adding_an_administrator_is_reverted_and_logged() {
    // Acceptance: blocked or reverted and logged (ISM-1650).
    let accounts = MockAccounts::new("HOST", None, "host");
    accounts.set_group(ADMINS, &[BUILTIN]);
    let control = group_control(GroupProtectionMode::ProtectFromElevatedApps);
    let sink = MemorySink::default();
    let mut guard = GroupGuard::new();
    guard.rebaseline(&control, &accounts);
    assert_eq!(guard.accepted(ADMINS).unwrap().len(), 1);
    assert!(guard.accepted("Missing Group").is_none());

    accounts.add_member(ADMINS, USER).unwrap();
    let r = guard.on_change(
        &control,
        &accounts,
        &sink,
        add(Some(GroupActor {
            elevated: true,
            ..GroupActor::default()
        })),
        &[],
        NOW,
    );
    assert_eq!(r.reverted, Some(Ok(())));
    assert_eq!(accounts.group(ADMINS), vec![BUILTIN.to_owned()]);
    let e = &sink.events()[0];
    assert_eq!(e.event_type, events::LOCAL_GROUP_CHANGED);
    assert_eq!(e.outcome, Outcome::Blocked);
    assert_eq!(e.field("group.reverted"), Some("true"));
    assert_eq!(e.field("group.change"), Some("added"));

    // A standard (non-elevated) change stays, is logged and joins the baseline.
    accounts.add_member(ADMINS, USER).unwrap();
    let r = guard.on_change(
        &control,
        &accounts,
        &sink,
        add(Some(GroupActor::default())),
        &[],
        NOW,
    );
    assert!(r.reverted.is_none());
    assert_eq!(sink.events()[1].outcome, Outcome::Allowed);
    assert!(guard.accepted(ADMINS).unwrap().contains(USER));
}

#[test]
fn poll_detects_and_reverts_in_protect_from_everyone() {
    let accounts = MockAccounts::new("HOST", None, "host");
    accounts.set_group(ADMINS, &[BUILTIN, USER]);
    let control = group_control(GroupProtectionMode::ProtectFromEveryone);
    let sink = MemorySink::default();
    let mut guard = GroupGuard::new();
    // The first poll records the baseline.
    assert!(guard.poll(&control, &accounts, &sink, &[], NOW).is_empty());

    accounts.add_member(ADMINS, "S-1-5-21-9").unwrap();
    accounts.remove_member(ADMINS, USER).unwrap();
    let results = guard.poll(&control, &accounts, &sink, &[], NOW);
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| r.reverted == Some(Ok(()))));
    let mut members = accounts.group(ADMINS);
    members.sort();
    let mut want = vec![BUILTIN.to_owned(), USER.to_owned()];
    want.sort();
    assert_eq!(members, want);
    assert!(guard.poll(&control, &accounts, &sink, &[], NOW).is_empty());

    // A failed revert must NOT poison the baseline: future polls keep retrying
    // until the unauthorized member is actually removed.
    accounts.add_member(ADMINS, "S-1-5-21-7").unwrap();
    accounts.crash_after(0);
    let results = guard.poll(&control, &accounts, &sink, &[], NOW);
    assert!(matches!(
        results[0].reverted,
        Some(Err(AccountError::Os(_)))
    ));
    assert_eq!(sink.events().last().unwrap().outcome, Outcome::Failed);
    assert!(
        !guard.accepted(ADMINS).unwrap().contains("S-1-5-21-7"),
        "failed revert must not admit unauthorized member into baseline"
    );

    // While the error persists, subsequent polls continue to retry.
    let retry_fail = guard.poll(&control, &accounts, &sink, &[], NOW);
    assert_eq!(retry_fail.len(), 1);
    assert!(matches!(
        retry_fail[0].reverted,
        Some(Err(AccountError::Os(_)))
    ));

    // Once the transient error clears, the next poll reverts and removes it.
    accounts.recover();
    let retry_ok = guard.poll(&control, &accounts, &sink, &[], NOW);
    assert_eq!(retry_ok.len(), 1);
    assert_eq!(retry_ok[0].reverted, Some(Ok(())));
    assert!(!accounts.group(ADMINS).contains(&"S-1-5-21-7".to_owned()));
    assert!(guard.poll(&control, &accounts, &sink, &[], NOW).is_empty());

    // Same for a failed removal revert (AddMember): the legitimate member stays
    // in the baseline and is re-added once the transient error clears.
    accounts.remove_member(ADMINS, USER).unwrap();
    accounts.crash_after(0);
    let rem_fail = guard.poll(&control, &accounts, &sink, &[], NOW);
    assert_eq!(rem_fail.len(), 1);
    assert!(matches!(rem_fail[0].reverted, Some(Err(_))));
    assert!(
        guard.accepted(ADMINS).unwrap().contains(USER),
        "failed re-add revert must not drop legitimate member from baseline"
    );
    accounts.recover();
    let rem_ok = guard.poll(&control, &accounts, &sink, &[], NOW);
    assert_eq!(rem_ok.len(), 1);
    assert_eq!(rem_ok[0].reverted, Some(Ok(())));
    assert!(accounts.group(ADMINS).contains(&USER.to_owned()));
    assert!(guard.poll(&control, &accounts, &sink, &[], NOW).is_empty());

    // Permanent failure (e.g. AccessDenied) also stays out of the baseline.
    accounts.add_member(ADMINS, "S-1-5-21-8").unwrap();
    accounts.fail_remove("S-1-5-21-8");
    let denied = guard.poll(&control, &accounts, &sink, &[], NOW);
    assert!(matches!(
        denied[0].reverted,
        Some(Err(AccountError::AccessDenied(_)))
    ));
    assert!(!guard.accepted(ADMINS).unwrap().contains("S-1-5-21-8"));
}

#[test]
fn group_audit_override_and_unprotected() {
    let accounts = MockAccounts::new("HOST", None, "host");
    accounts.set_group(ADMINS, &[BUILTIN]);
    let mut control = group_control(GroupProtectionMode::ProtectFromEveryone);
    control.mode = ControlMode::Audit;
    let sink = MemorySink::default();
    let mut guard = GroupGuard::new();
    let r = guard.on_change(&control, &accounts, &sink, add(None), &[], NOW);
    assert!(r.reverted.is_none());
    assert_eq!(sink.events()[0].outcome, Outcome::Audited);

    control.mode = ControlMode::Enforce;
    let ov = [Override {
        source: OverrideSource::ServerException,
        control: ControlKind::LocalGroups,
        target_pattern: "*".into(),
        expires_at: NOW + 1,
    }];
    let r = guard.on_change(&control, &accounts, &sink, add(None), &ov, NOW);
    assert!(r.reverted.is_none());
    let e = sink.events().pop().unwrap();
    assert_eq!(e.outcome, Outcome::Allowed);
    assert_eq!(e.field("override.source"), Some("serverexception"));

    let mut other = add(None);
    other.group_sid = "S-1-5-32-545".into();
    other.group_name = "Users".into();
    other.added = false;
    let r = guard.on_change(&control, &accounts, &sink, other, &[], NOW);
    assert!(!r.decision.protected);
    assert_eq!(sink.events().len(), 2);

    assert!(
        apply(
            &accounts,
            &RevertOp::AddMember {
                group_sid: ADMINS.into(),
                member_sid: USER.into()
            }
        )
        .is_ok()
    );
    assert!(accounts.group(ADMINS).contains(&USER.to_owned()));
}
