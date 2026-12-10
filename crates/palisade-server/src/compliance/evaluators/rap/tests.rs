use std::collections::BTreeMap;

use super::demo::{DemoError, DemoStep, JitDemo};
use super::report::{self, SealError, SealKey};
use super::*;
use crate::compliance::Outcome;

const NOW: i64 = 1_796_000_000_000_000;

fn ts(offset_micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(NOW + offset_micros).unwrap()
}

fn days_ago(d: i64) -> Timestamp {
    ts(-d * MICROS_PER_DAY)
}

fn minutes(m: i64) -> i64 {
    m * MICROS_PER_MINUTE
}

fn app(path: &str) -> AppIdentity {
    AppIdentity {
        path: path.to_owned(),
        sha256: None,
        publisher: None,
    }
}

fn elevation(id: &str, method: ElevationMethod) -> ElevationRecord {
    ElevationRecord {
        event_id: id.to_owned(),
        at: days_ago(2),
        host: "WS01".to_owned(),
        user: "alice".to_owned(),
        app: app(r"C:\Tools\diskmgr.exe"),
        method: Some(method),
        scope: ElevationScope::PerProcess,
        approver: None,
        request_id: None,
        ticket: None,
        duration_seconds: None,
        child_processes_inherit: Some(false),
        justification: None,
        ended_at: None,
        auto_expired: false,
        privileged_operations: Vec::new(),
    }
}

fn jit(id: &str, request: &str) -> ElevationRecord {
    ElevationRecord {
        request_id: Some(request.to_owned()),
        duration_seconds: Some(900),
        ended_at: Some(
            Timestamp::from_unix_micros(days_ago(2).unix_micros() + 900_000_000).unwrap(),
        ),
        auto_expired: true,
        ..elevation(id, ElevationMethod::Jit)
    }
}

fn approval(id: &str, decision: ApprovalDecision) -> ApprovalRecord {
    ApprovalRecord {
        request_id: id.to_owned(),
        requested_by: "alice".to_owned(),
        requested_at: days_ago(3),
        approver: Some("bob".to_owned()),
        decided_at: Some(days_ago(3)),
        decision,
        ticket: Some("CHG-1001".to_owned()),
    }
}

fn admin(name: &str, kind: MemberKind, enabled: bool) -> LocalAdminMember {
    LocalAdminMember {
        name: name.to_owned(),
        kind,
        is_group: false,
        enabled,
    }
}

fn all_audit() -> BTreeMap<AuditSubcategory, AuditSetting> {
    REQUIRED_AUDIT
        .iter()
        .map(|s| {
            (
                *s,
                AuditSetting {
                    success: true,
                    failure: true,
                },
            )
        })
        .collect()
}

fn protected() -> PlatformProtections {
    PlatformProtections {
        hypervisor_code_integrity: Some(true),
        lsa_protection: Some(true),
        credential_isolation: Some(true),
        remote_credential_protection: Some(true),
    }
}

fn host(name: &str) -> HostProbe {
    HostProbe {
        host: name.to_owned(),
        role: HostRole::Workstation,
        probed_at: days_ago(1),
        local_admins: Some(vec![
            admin("WS\\Administrator", MemberKind::BuiltIn, false),
            LocalAdminMember {
                name: "CORP\\Domain Admins".to_owned(),
                kind: MemberKind::Domain,
                is_group: true,
                enabled: true,
            },
        ]),
        local_admin_password_managed: Some(true),
        audit_policy: Some(all_audit()),
        protections: protected(),
    }
}

fn priv_account(name: &str) -> DirectoryAccount {
    DirectoryAccount {
        sam_account_name: name.to_owned(),
        admin_count: true,
        groups: vec!["Domain Admins".to_owned()],
        mail: None,
        has_mailbox: false,
        account_expires: Some(ts(90 * MICROS_PER_DAY)),
        last_logon_timestamp: Some(days_ago(3)),
        last_logon_observed: None,
        last_revalidated: Some(days_ago(100)),
        created_at: Some(days_ago(800)),
        enabled: true,
        is_service: false,
        interactive_logon_allowed: true,
        is_lure: false,
    }
}

/// A tenant where every control is met.
fn clean() -> RapSnapshot {
    let mut attestations = BTreeMap::new();
    attestations.insert(
        "ISM-1387".to_owned(),
        Attestation {
            attested_by: "auditor".to_owned(),
            attested_at: days_ago(5),
            statement: "admin activity uses jump servers".to_owned(),
        },
    );
    RapSnapshot {
        now: ts(0),
        window_start: days_ago(30),
        elevations: vec![jit("e1", "r1"), elevation("e2", ElevationMethod::Auto)],
        approvals: vec![approval("r1", ApprovalDecision::Approved)],
        group_changes: Vec::new(),
        hosts: vec![host("WS01"), host("WS02")],
        directory: Some(DirectorySnapshot {
            synced_at: days_ago(1),
            accounts: vec![
                priv_account("adm-alice"),
                DirectoryAccount {
                    sam_account_name: "alice".to_owned(),
                    mail: Some("alice@example.test".to_owned()),
                    has_mailbox: true,
                    enabled: true,
                    ..DirectoryAccount::default()
                },
            ],
        }),
        logons: Some(vec![PrivilegedLogon {
            host: "SRV01".to_owned(),
            account: "adm-alice".to_owned(),
            at: days_ago(3),
            event_id: 4672,
        }]),
        attestations,
    }
}

fn result_for<'a>(results: &'a [ControlResult], control: &str) -> &'a ControlResult {
    results
        .iter()
        .find(|r| r.controls.iter().any(|c| c == control))
        .unwrap()
}

#[test]
fn a_clean_tenant_is_effective_except_jump_servers() {
    let results = evaluate_all(&clean(), &RapConfig::default());
    for r in &results {
        if r.controls == ["ISM-1387"] {
            assert_eq!(r.outcome, Outcome::NoVisibility);
            assert!(r.notes.iter().any(|n| n.contains("manually attested")));
        } else {
            assert_eq!(r.outcome, Outcome::Effective, "{r:?}");
        }
    }
}

#[test]
fn every_rap_control_is_covered() {
    let results = evaluate_all(&clean(), &RapConfig::default());
    for c in [
        "ISM-1507", "ISM-1175", "ISM-1647", "ISM-1648", "ISM-1685", "ISM-1509", "ISM-1650",
        "ISM-1508", "ISM-1649", "ISM-1896", "ISM-1861", "ISM-1686", "ISM-1897", "ISM-1688",
        "ISM-1689", "ISM-1387",
    ] {
        result_for(&results, c);
    }
}

// --- Acceptance: an adminCount=1 account with mail, last logon 60 days ago.

#[test]
fn an_admin_account_with_mail_inactive_60_days_fails_1648_and_1175() {
    let mut s = clean();
    let dir = s.directory.as_mut().unwrap();
    dir.accounts.push(DirectoryAccount {
        sam_account_name: "adm-bob".to_owned(),
        admin_count: true,
        mail: Some("bob@example.test".to_owned()),
        last_logon_timestamp: Some(days_ago(60)),
        ..priv_account("adm-bob")
    });
    let config = RapConfig::default();
    let mail = evaluate_privileged_mail(&s, &config);
    assert_eq!(mail.outcome, Outcome::Ineffective);
    assert!(mail.reasons.iter().any(|r| r.contains("adm-bob")));
    let idle = evaluate_inactivity(&s, &config);
    assert_eq!(idle.outcome, Outcome::Ineffective);
    assert!(
        idle.reasons
            .iter()
            .any(|r| r.contains("adm-bob") && r.contains("60 days"))
    );
    // 60 days is beyond 45 + 14, so it is not imprecise.
    let rows = account_rows(&s, &config);
    let bob = rows.iter().find(|r| r.account == "adm-bob").unwrap();
    assert!(!bob.logon_imprecise);
    assert!(bob.flags.contains(&AccountFlag::HasMail));
    assert!(bob.flags.contains(&AccountFlag::Inactive));
}

#[test]
fn inactivity_inside_the_replication_band_is_marked_imprecise() {
    let mut s = clean();
    s.directory.as_mut().unwrap().accounts[0].last_logon_timestamp = Some(days_ago(50));
    let r = evaluate_inactivity(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons[0].contains("may lag by up to 14 days"));
}

#[test]
fn an_observed_logon_refines_the_replicated_value() {
    let mut s = clean();
    let a = &mut s.directory.as_mut().unwrap().accounts[0];
    a.last_logon_timestamp = Some(days_ago(50));
    a.last_logon_observed = Some(days_ago(10));
    assert_eq!(
        evaluate_inactivity(&s, &RapConfig::default()).outcome,
        Outcome::Effective
    );
}

#[test]
fn a_disabled_inactive_account_passes() {
    let mut s = clean();
    let a = &mut s.directory.as_mut().unwrap().accounts[0];
    a.last_logon_timestamp = Some(days_ago(200));
    a.enabled = false;
    assert_eq!(
        evaluate_inactivity(&s, &RapConfig::default()).outcome,
        Outcome::Effective
    );
}

#[test]
fn an_old_account_that_never_logged_on_fails_1648() {
    let mut s = clean();
    s.directory.as_mut().unwrap().accounts[0].last_logon_timestamp = None;
    let r = evaluate_inactivity(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons[0].contains("never logged on"));
}

#[test]
fn credential_lures_are_excluded_and_labelled() {
    let mut s = clean();
    s.directory
        .as_mut()
        .unwrap()
        .accounts
        .push(DirectoryAccount {
            sam_account_name: "adm-lure".to_owned(),
            mail: Some("lure@example.test".to_owned()),
            last_logon_timestamp: Some(days_ago(400)),
            last_revalidated: None,
            account_expires: None,
            is_lure: true,
            ..priv_account("adm-lure")
        });
    let config = RapConfig::default();
    for r in [
        evaluate_privileged_mail(&s, &config),
        evaluate_inactivity(&s, &config),
        evaluate_revalidation(&s, &config),
    ] {
        assert_eq!(r.outcome, Outcome::Effective, "{r:?}");
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("credential-lure") && n.contains("adm-lure"))
        );
    }
    let row = account_rows(&s, &config)
        .into_iter()
        .find(|r| r.account == "adm-lure")
        .unwrap();
    assert!(row.is_lure);
    assert!(row.flags.is_empty());
}

#[test]
fn privileged_group_membership_without_admin_count_is_privileged() {
    let mut s = clean();
    s.directory
        .as_mut()
        .unwrap()
        .accounts
        .push(DirectoryAccount {
            sam_account_name: "ops".to_owned(),
            admin_count: false,
            groups: vec!["Server Operators".to_owned()],
            has_mailbox: true,
            ..priv_account("ops")
        });
    let mut config = RapConfig::default();
    assert_eq!(
        evaluate_privileged_mail(&s, &config).outcome,
        Outcome::Effective
    );
    config.privileged_groups.push("server operators".to_owned());
    assert_eq!(
        evaluate_privileged_mail(&s, &config).outcome,
        Outcome::Ineffective
    );
}

#[test]
fn accounts_with_no_expiry_are_noted() {
    let mut s = clean();
    s.directory.as_mut().unwrap().accounts[0].account_expires = None;
    let r = evaluate_privileged_mail(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Effective);
    assert!(r.notes.iter().any(|n| n.contains("no expiry: adm-alice")));
}

#[test]
fn revalidation_older_than_12_months_fails_1647() {
    let mut s = clean();
    s.directory.as_mut().unwrap().accounts[0].last_revalidated = Some(days_ago(400));
    let r = evaluate_revalidation(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons[0].contains("400 days"));
}

#[test]
fn a_new_account_is_not_yet_due_for_revalidation() {
    let mut s = clean();
    let a = &mut s.directory.as_mut().unwrap().accounts[0];
    a.last_revalidated = None;
    a.created_at = Some(days_ago(30));
    assert_eq!(
        evaluate_revalidation(&s, &RapConfig::default()).outcome,
        Outcome::Effective
    );
    s.directory.as_mut().unwrap().accounts[0].created_at = None;
    let r = evaluate_revalidation(&s, &RapConfig::default());
    assert!(r.reasons[0].contains("never been revalidated"));
}

#[test]
fn no_directory_is_no_visibility() {
    let mut s = clean();
    s.directory = None;
    let config = RapConfig::default();
    for r in [
        evaluate_privileged_mail(&s, &config),
        evaluate_inactivity(&s, &config),
        evaluate_revalidation(&s, &config),
    ] {
        assert_eq!(r.outcome, Outcome::NoVisibility);
    }
}

// --- Acceptance: session-wide "add to Administrators for 15 minutes".

fn group_change(at: Timestamp, action: ChangeAction, source: ChangeSource) -> LocalGroupChange {
    LocalGroupChange {
        host: "WS01".to_owned(),
        at,
        group: "Administrators".to_owned(),
        admin_group: true,
        member: "CORP\\carol".to_owned(),
        action,
        source,
    }
}

#[test]
fn adding_to_administrators_for_15_minutes_does_not_meet_intent() {
    let mut s = clean();
    let start = days_ago(1);
    let end = Timestamp::from_unix_micros(start.unix_micros() + minutes(15)).unwrap();
    s.group_changes = vec![
        group_change(end, ChangeAction::Removed, ChangeSource::Other),
        group_change(start, ChangeAction::Added, ChangeSource::Other),
    ];
    let config = RapConfig::default();
    let found = session_wide_elevations(&s, &config);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].minutes, Some(15));
    assert_eq!(found[0].label, DOES_NOT_MEET_INTENT);
    assert_eq!(found[0].origin, SessionWideOrigin::OtherGroupChange);
    let r = evaluate_jit(&s, &config);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons[0].contains("added to Administrators for 15 minutes"));
    assert!(r.reasons[0].contains(DOES_NOT_MEET_INTENT));
    assert_eq!(jit_summary(&s, &config).session_wide, 1);
}

#[test]
fn palisade_group_changes_are_labelled_too() {
    let mut s = clean();
    let start = days_ago(1);
    let end = Timestamp::from_unix_micros(start.unix_micros() + minutes(30)).unwrap();
    s.group_changes = vec![
        group_change(start, ChangeAction::Added, ChangeSource::Palisade),
        group_change(end, ChangeAction::Removed, ChangeSource::Palisade),
    ];
    let found = session_wide_elevations(&s, &RapConfig::default());
    assert_eq!(found[0].origin, SessionWideOrigin::PalisadeGroupChange);
}

#[test]
fn a_permanent_add_or_slow_revert_is_not_session_elevation() {
    let mut s = clean();
    s.group_changes = vec![
        group_change(days_ago(10), ChangeAction::Added, ChangeSource::Other),
        group_change(days_ago(2), ChangeAction::Removed, ChangeSource::Other),
    ];
    assert!(session_wide_elevations(&s, &RapConfig::default()).is_empty());
    s.group_changes.truncate(1);
    assert!(session_wide_elevations(&s, &RapConfig::default()).is_empty());
}

#[test]
fn non_admin_group_changes_are_ignored() {
    let mut s = clean();
    let start = days_ago(1);
    let mut add = group_change(start, ChangeAction::Added, ChangeSource::Other);
    add.admin_group = false;
    let mut remove = group_change(
        Timestamp::from_unix_micros(start.unix_micros() + minutes(5)).unwrap(),
        ChangeAction::Removed,
        ChangeSource::Other,
    );
    remove.admin_group = false;
    s.group_changes = vec![add, remove];
    assert!(session_wide_elevations(&s, &RapConfig::default()).is_empty());
}

#[test]
fn a_session_wide_palisade_elevation_does_not_meet_intent() {
    let mut s = clean();
    s.elevations[0].scope = ElevationScope::SessionWide;
    let r = evaluate_jit(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    let log = elevation_log(&s, &ElevationFilter::default());
    assert!(
        log[0]
            .flags
            .iter()
            .any(|f| f.contains(DOES_NOT_MEET_INTENT))
    );
}

#[test]
fn a_jit_grant_without_a_time_box_fails_1649() {
    let mut s = clean();
    s.elevations[0].duration_seconds = None;
    let r = evaluate_jit(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons.iter().any(|x| x.contains("no time box")));
}

#[test]
fn no_jit_use_is_no_visibility() {
    let mut s = clean();
    s.elevations.remove(0);
    let r = evaluate_jit(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::NoVisibility);
}

// --- Elevation log and approvals.

#[test]
fn an_elevation_without_approval_evidence_is_flagged() {
    let mut s = clean();
    s.approvals.clear();
    let log = elevation_log(&s, &ElevationFilter::default());
    let e1 = log.iter().find(|r| r.event_id == "e1").unwrap();
    assert_eq!(e1.approval, ApprovalLink::Missing);
    assert!(e1.flags.iter().any(|f| f == "no approval evidence"));
    let r = evaluate_elevation_approvals(&s);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons[0].contains("e1") && r.reasons[0].contains("no approval evidence"));
}

#[test]
fn denied_and_pending_requests_fail_1507() {
    for (decision, text) in [
        (ApprovalDecision::Denied, "a denied request"),
        (ApprovalDecision::Pending, "an undecided request"),
    ] {
        let mut s = clean();
        s.approvals = vec![approval("r1", decision)];
        let r = evaluate_elevation_approvals(&s);
        assert_eq!(r.outcome, Outcome::Ineffective);
        assert!(r.reasons[0].contains(text));
    }
}

#[test]
fn self_approval_fails_1507() {
    let mut s = clean();
    s.approvals[0].approver = Some("ALICE".to_owned());
    let r = evaluate_elevation_approvals(&s);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons[0].contains("approved by the requester"));
}

#[test]
fn rule_based_elevations_are_pre_approved() {
    let s = clean();
    let log = elevation_log(&s, &ElevationFilter::default());
    let e2 = log.iter().find(|r| r.event_id == "e2").unwrap();
    assert_eq!(e2.approval, ApprovalLink::PreApprovedRule);
    assert!(e2.flags.is_empty());
}

#[test]
fn the_log_links_approver_and_ticket_from_the_request() {
    let s = clean();
    let log = elevation_log(&s, &ElevationFilter::default());
    let e1 = log.iter().find(|r| r.event_id == "e1").unwrap();
    assert_eq!(e1.approver.as_deref(), Some("bob"));
    assert_eq!(e1.ticket.as_deref(), Some("CHG-1001"));
    assert_eq!(e1.method, "jit");
    assert_eq!(e1.child_processes_inherit, Some(false));
}

#[test]
fn the_log_filters_by_method_user_host_and_app() {
    let mut s = clean();
    let mut other = elevation("e3", ElevationMethod::OnDemand);
    other.user = "dave".to_owned();
    other.host = "WS02".to_owned();
    other.app = app(r"C:\Program Files\Editor\edit.exe");
    s.elevations.push(other);
    let ids = |f: ElevationFilter| -> Vec<String> {
        elevation_log(&s, &f)
            .into_iter()
            .map(|r| r.event_id)
            .collect()
    };
    assert_eq!(ids(ElevationFilter::default()).len(), 3);
    assert_eq!(
        ids(ElevationFilter {
            method: Some(ElevationMethod::Jit),
            ..ElevationFilter::default()
        }),
        ["e1"]
    );
    assert_eq!(
        ids(ElevationFilter {
            user: Some("DAVE".to_owned()),
            ..ElevationFilter::default()
        }),
        ["e3"]
    );
    assert_eq!(
        ids(ElevationFilter {
            host: Some("ws02".to_owned()),
            ..ElevationFilter::default()
        }),
        ["e3"]
    );
    assert_eq!(
        ids(ElevationFilter {
            app: Some("EDITOR".to_owned()),
            ..ElevationFilter::default()
        }),
        ["e3"]
    );
}

#[test]
fn jit_summary_counts_and_durations() {
    let mut s = clean();
    let mut second = jit("e4", "r1");
    second.ended_at =
        Some(Timestamp::from_unix_micros(second.at.unix_micros() + 300_000_000).unwrap());
    s.elevations.push(second);
    let summary = jit_summary(&s, &RapConfig::default());
    assert_eq!(summary.total, 3);
    assert_eq!(summary.per_process, 3);
    assert_eq!(summary.session_wide, 0);
    assert_eq!(summary.per_process_percent, Some(100));
    assert_eq!(summary.time_boxed, 2);
    assert_eq!(summary.approved, 2);
    assert_eq!(summary.auto_expired, 2);
    assert_eq!(summary.jit_complete, 2);
    assert_eq!(summary.median_duration_seconds, Some(600));
    assert_eq!(summary.max_duration_seconds, Some(900));
}

#[test]
fn an_empty_window_has_no_percent() {
    let mut s = clean();
    s.elevations.clear();
    let summary = jit_summary(&s, &RapConfig::default());
    assert_eq!(summary.per_process_percent, None);
    assert_eq!(summary.median_duration_seconds, None);
}

#[test]
fn privilege_monitoring_groups_operations_by_app() {
    let mut s = clean();
    s.elevations[0].privileged_operations = vec![
        PrivilegedOperation {
            kind: OperationKind::Service,
            target: "spooler".to_owned(),
        },
        PrivilegedOperation {
            kind: OperationKind::Registry,
            target: r"HKLM\SOFTWARE\Tools".to_owned(),
        },
    ];
    let mut again = jit("e5", "r1");
    again.privileged_operations = vec![PrivilegedOperation {
        kind: OperationKind::Service,
        target: "spooler".to_owned(),
    }];
    s.elevations.push(again);
    let rows = privilege_monitoring(&s);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.elevations, 3);
    assert_eq!(row.elevations_without_privileged_operations, 1);
    assert_eq!(row.operations.len(), 2);
    assert_eq!(
        row.operations_by_kind.get(&OperationKind::Service),
        Some(&1)
    );
}

// --- Hosts.

#[test]
fn standard_users_in_local_administrators_fail_1508() {
    let mut s = clean();
    s.hosts[0]
        .local_admins
        .as_mut()
        .unwrap()
        .push(admin("CORP\\alice", MemberKind::Domain, true));
    let r = evaluate_least_privilege(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert_eq!(
        r.reasons,
        ["CORP\\alice is a member of local Administrators on WS01"]
    );
}

#[test]
fn privileged_directory_accounts_and_approved_names_are_allowed() {
    let mut s = clean();
    let admins = s.hosts[0].local_admins.as_mut().unwrap();
    admins.push(admin("CORP\\adm-alice", MemberKind::Domain, true));
    admins.push(admin("WS01\\helpdesk", MemberKind::Local, true));
    let mut config = RapConfig::default();
    let r = evaluate_least_privilege(&s, &config);
    assert_eq!(r.reasons.len(), 1);
    assert!(r.reasons[0].contains("helpdesk"));
    config.approved_local_admins.push("helpdesk".to_owned());
    assert_eq!(
        evaluate_least_privilege(&s, &config).outcome,
        Outcome::Effective
    );
}

#[test]
fn disabled_members_are_not_flagged() {
    let mut s = clean();
    s.hosts[0]
        .local_admins
        .as_mut()
        .unwrap()
        .push(admin("WS01\\old", MemberKind::Local, false));
    assert_eq!(
        evaluate_least_privilege(&s, &RapConfig::default()).outcome,
        Outcome::Effective
    );
}

#[test]
fn an_enabled_builtin_administrator_fails_1508() {
    let mut s = clean();
    s.hosts[1].local_admins.as_mut().unwrap()[0].enabled = true;
    let r = evaluate_least_privilege(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert_eq!(r.reasons, ["the built-in Administrator is enabled on WS02"]);
    let rows = host_admin_rows(&s, &RapConfig::default());
    assert_eq!(rows[1].builtin_admin_enabled, Some(true));
}

#[test]
fn an_interactive_privileged_service_account_fails_1508() {
    let mut s = clean();
    s.directory
        .as_mut()
        .unwrap()
        .accounts
        .push(DirectoryAccount {
            is_service: true,
            interactive_logon_allowed: true,
            ..priv_account("svc-backup")
        });
    let r = evaluate_least_privilege(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert!(r.reasons[0].contains("svc-backup"));
}

#[test]
fn unprobed_hosts_are_no_visibility_or_noted() {
    let mut s = clean();
    s.hosts[0].local_admins = None;
    let r = evaluate_least_privilege(&s, &RapConfig::default());
    assert_eq!(r.outcome, Outcome::Effective);
    assert!(r.notes[0].contains("1 of 2 hosts"));
    s.hosts[1].local_admins = None;
    assert_eq!(
        evaluate_least_privilege(&s, &RapConfig::default()).outcome,
        Outcome::NoVisibility
    );
}

#[test]
fn group_change_history_is_per_host_and_ordered() {
    let mut s = clean();
    let mut other = group_change(days_ago(3), ChangeAction::Added, ChangeSource::Other);
    other.host = "WS02".to_owned();
    s.group_changes = vec![
        group_change(days_ago(1), ChangeAction::Removed, ChangeSource::Other),
        group_change(days_ago(5), ChangeAction::Added, ChangeSource::Other),
        other,
    ];
    let rows = host_admin_rows(&s, &RapConfig::default());
    assert_eq!(rows[0].changes.len(), 2);
    assert!(rows[0].changes[0].at < rows[0].changes[1].at);
    assert_eq!(rows[1].changes.len(), 1);
}

#[test]
fn hosts_without_password_management_fail_1685() {
    let mut s = clean();
    s.hosts[1].local_admin_password_managed = Some(false);
    let r = evaluate_local_admin_credentials(&s);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert_eq!(r.reasons, ["WS02 has no local admin password management"]);
    for h in &mut s.hosts {
        h.local_admin_password_managed = None;
    }
    assert_eq!(
        evaluate_local_admin_credentials(&s).outcome,
        Outcome::NoVisibility
    );
}

#[test]
fn missing_audit_subcategories_fail_1509_and_1650() {
    let mut s = clean();
    let p = s.hosts[0].audit_policy.as_mut().unwrap();
    p.insert(
        AuditSubcategory::SpecialLogon,
        AuditSetting {
            success: true,
            failure: false,
        },
    );
    p.remove(&AuditSubcategory::SecurityGroupManagement);
    let r = evaluate_audit_policy(&s);
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert_eq!(
        r.reasons,
        [
            "WS01 does not audit Special Logon for Success and Failure",
            "WS01 does not audit Security Group Management for Success and Failure",
        ]
    );
    assert_eq!(r.controls, ["ISM-1509", "ISM-1650"]);
}

#[test]
fn no_audit_probe_is_no_visibility() {
    let mut s = clean();
    for h in &mut s.hosts {
        h.audit_policy = None;
    }
    assert_eq!(evaluate_audit_policy(&s).outcome, Outcome::NoVisibility);
}

#[test]
fn each_platform_protection_is_its_own_control() {
    let mut s = clean();
    s.hosts[0].protections.lsa_protection = Some(false);
    s.hosts[1].protections.remote_credential_protection = None;
    s.hosts[0].protections.remote_credential_protection = None;
    let results = evaluate_platform_protections(&s);
    let ids: Vec<&str> = results.iter().map(|r| r.controls[0].as_str()).collect();
    assert_eq!(ids, ["ISM-1896", "ISM-1861", "ISM-1686", "ISM-1897"]);
    assert_eq!(results[0].outcome, Outcome::Effective);
    assert_eq!(results[1].outcome, Outcome::Ineffective);
    assert_eq!(results[1].reasons, ["WS01 has it disabled"]);
    assert_eq!(results[3].outcome, Outcome::NoVisibility);
}

#[test]
fn privileged_logons_on_workstations_fail_1689() {
    let mut s = clean();
    s.logons.as_mut().unwrap().extend([
        PrivilegedLogon {
            host: "ws01".to_owned(),
            account: "ADM-ALICE".to_owned(),
            at: days_ago(1),
            event_id: 4624,
        },
        PrivilegedLogon {
            host: "WS01".to_owned(),
            account: "adm-alice".to_owned(),
            at: days_ago(1),
            event_id: 4672,
        },
        PrivilegedLogon {
            host: "WS01".to_owned(),
            account: "alice".to_owned(),
            at: days_ago(1),
            event_id: 4624,
        },
    ]);
    let r = &evaluate_environment(&s, &RapConfig::default())[0];
    assert_eq!(r.outcome, Outcome::Ineffective);
    assert_eq!(
        r.reasons,
        ["privileged account adm-alice logged on to workstation ws01 (2 logons)"]
    );
}

#[test]
fn without_logon_ingestion_the_environment_is_no_visibility() {
    let mut s = clean();
    s.logons = None;
    let results = evaluate_environment(&s, &RapConfig::default());
    assert_eq!(results[0].outcome, Outcome::NoVisibility);
    assert_eq!(results[1].outcome, Outcome::NoVisibility);
    assert_eq!(results[1].controls, ["ISM-1387"]);
}

// --- JIT demo.

fn at(min: i64) -> Timestamp {
    ts(minutes(min))
}

fn completed_demo() -> JitDemo {
    let mut d = JitDemo::new("WS01", r"C:\Tools\diskmgr.exe");
    d.request(at(0), "alice", "r-demo", "resize volume")
        .unwrap();
    d.approve(at(1), "bob", "CHG-2001", Some(600)).unwrap();
    d.run(
        at(2),
        "e-demo",
        Some(ElevationMethod::Jit),
        ElevationScope::PerProcess,
    )
    .unwrap();
    d.expire(at(11), "e-demo-end").unwrap();
    d
}

#[test]
fn the_jit_demo_records_request_approval_execution_and_expiry() {
    let evidence = completed_demo().finish().unwrap();
    let steps: Vec<DemoStep> = evidence.body.steps.iter().map(|s| s.step).collect();
    assert_eq!(
        steps,
        [
            DemoStep::Request,
            DemoStep::Approve,
            DemoStep::Run,
            DemoStep::Expire
        ]
    );
    assert_eq!(evidence.body.steps[2].actor, "alice");
    assert_eq!(evidence.body.duration_seconds, 600);
    assert!(evidence.body.controls.contains(&"ISM-1649".to_owned()));
    assert!(evidence.verify());
    let mut tampered = evidence;
    tampered.body.steps[1].actor = "alice".to_owned();
    assert!(!tampered.verify());
}

#[test]
fn the_jit_demo_rejects_bad_sequences() {
    let mut d = JitDemo::new("WS01", "app.exe");
    assert!(matches!(
        d.approve(at(0), "bob", "T", Some(60)),
        Err(DemoError::OutOfOrder { .. })
    ));
    d.request(at(5), "alice", "r", "why").unwrap();
    assert_eq!(
        d.approve(at(6), "Alice", "T", Some(60)),
        Err(DemoError::SelfApproved)
    );
    assert_eq!(
        d.approve(at(6), "bob", "T", None),
        Err(DemoError::NoTimeBox)
    );
    assert_eq!(
        d.approve(at(4), "bob", "T", Some(60)),
        Err(DemoError::TimeWentBackwards(DemoStep::Approve))
    );
    d.approve(at(6), "bob", "T", Some(600)).unwrap();
    assert_eq!(
        d.run(
            at(7),
            "e",
            Some(ElevationMethod::Jit),
            ElevationScope::SessionWide
        ),
        Err(DemoError::NotPerProcessJit)
    );
    assert_eq!(
        d.run(
            at(7),
            "e",
            Some(ElevationMethod::Auto),
            ElevationScope::PerProcess
        ),
        Err(DemoError::NotPerProcessJit)
    );
    d.run(
        at(7),
        "e",
        Some(ElevationMethod::Jit),
        ElevationScope::PerProcess,
    )
    .unwrap();
    assert_eq!(d.expire(at(10), "x"), Err(DemoError::EndedEarly));
    assert_eq!(d.next_step(), Some(DemoStep::Expire));
    assert_eq!(
        d.clone().finish(),
        Err(DemoError::Incomplete(DemoStep::Expire))
    );
    d.expire(at(16), "x").unwrap();
    assert_eq!(d.next_step(), None);
    assert!(d.finish().is_ok());
}

#[test]
fn every_demo_step_has_an_instruction() {
    for s in demo::SCRIPT {
        assert!(!s.instruction().is_empty());
    }
}

// --- Report.

fn key() -> SealKey {
    SealKey::new("k1", b"test-only-seal-key")
}

#[test]
fn the_report_is_deterministic() {
    let config = RapConfig::default();
    let mut shuffled = clean();
    shuffled.hosts.reverse();
    shuffled.elevations.reverse();
    let a = report::build(&clean(), &config, None);
    let b = report::build(&shuffled, &config, None);
    assert_eq!(
        report::canonical_json(&a).unwrap(),
        report::canonical_json(&b).unwrap()
    );
    assert_eq!(report::digest(&a).unwrap(), report::digest(&b).unwrap());
}

#[test]
fn the_report_seal_verifies_and_detects_tampering() {
    let body = report::build(&clean(), &RapConfig::default(), None);
    let sealed = report::seal(body, &key()).unwrap();
    assert_eq!(report::verify(&sealed, &key()), Ok(()));

    let mut changed = sealed.clone();
    changed.body.elevations[0].user = "mallory".to_owned();
    assert_eq!(report::verify(&changed, &key()), Err(SealError::Digest));

    let mut forged = sealed.clone();
    forged.body.elevations[0].user = "mallory".to_owned();
    forged.seal.body_sha256 = report::digest(&forged.body).unwrap();
    assert_eq!(report::verify(&forged, &key()), Err(SealError::Mac));

    assert_eq!(
        report::verify(&sealed, &SealKey::new("k2", b"other")),
        Err(SealError::Algorithm)
    );
    assert_eq!(
        report::verify(&sealed, &SealKey::new("k1", b"other")),
        Err(SealError::Mac)
    );
}

#[test]
fn the_report_round_trips_through_json() {
    let sealed = report::seal(
        report::build(
            &clean(),
            &RapConfig::default(),
            Some(completed_demo().finish().unwrap()),
        ),
        &key(),
    )
    .unwrap();
    let json = serde_json::to_string(&sealed).unwrap();
    let back: report::EvidenceReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, sealed);
    assert_eq!(report::verify(&back, &key()), Ok(()));
}

#[test]
fn no_visibility_controls_get_attestation_slots() {
    let mut s = clean();
    s.logons = None;
    let body = report::build(&s, &RapConfig::default(), None);
    let slots: Vec<&str> = body
        .attestation_slots
        .iter()
        .map(|x| x.control.as_str())
        .collect();
    assert_eq!(slots, ["ISM-1387", "ISM-1688", "ISM-1689"]);
    assert!(body.attestation_slots[0].attestation.is_some());
    assert!(body.attestation_slots[1].attestation.is_none());
}

#[test]
fn the_summary_names_outcomes_flags_and_lures() {
    let mut s = clean();
    s.directory
        .as_mut()
        .unwrap()
        .accounts
        .push(DirectoryAccount {
            is_lure: true,
            ..priv_account("adm-lure")
        });
    s.elevations[1].scope = ElevationScope::SessionWide;
    let sealed = report::seal(
        report::build(
            &s,
            &RapConfig::default(),
            Some(completed_demo().finish().unwrap()),
        ),
        &key(),
    )
    .unwrap();
    let text = report::render_summary(&sealed);
    assert!(text.contains(&sealed.seal.body_sha256.to_string()));
    assert!(text.contains("[Ineffective] ISM-1649"));
    assert!(text.contains(DOES_NOT_MEET_INTENT));
    assert!(text.contains("adm-lure: credential lure (excluded)"));
    assert!(text.contains("ISM-1387 (Administrative activities are conducted through jump servers): attested by auditor"));
    assert!(text.contains("JIT demo:"));
    assert!(text.contains("Expire at"));
}
