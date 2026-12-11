//! Scenario tests for the restrict-administrative-privileges evidence report
//! (#218): a lab directory, synthetic elevation events, probe fixture hosts
//! and the guided JIT demo, end to end through the sealed report.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::BTreeMap;

use palisade_proto::events::Timestamp;
use palisade_server::compliance::Outcome;
use palisade_server::compliance::evaluators::rap::demo::JitDemo;
use palisade_server::compliance::evaluators::rap::report::{self, SealKey};
use palisade_server::compliance::evaluators::rap::{
    AccountFlag, AppIdentity, ApprovalDecision, ApprovalRecord, AuditSetting, ChangeAction,
    ChangeSource, DOES_NOT_MEET_INTENT, DirectoryAccount, DirectorySnapshot, ElevationMethod,
    ElevationRecord, ElevationScope, HostProbe, HostRole, LocalAdminMember, LocalGroupChange,
    MICROS_PER_DAY, MICROS_PER_MINUTE, MemberKind, PlatformProtections, REQUIRED_AUDIT, RapConfig,
    RapSnapshot,
};

const NOW: i64 = 1_796_000_000_000_000;

fn ts(offset: i64) -> Timestamp {
    Timestamp::from_unix_micros(NOW + offset).unwrap()
}

fn lab_host(name: &str) -> HostProbe {
    HostProbe {
        host: name.to_owned(),
        role: HostRole::Workstation,
        probed_at: ts(-MICROS_PER_DAY),
        local_admins: Some(vec![LocalAdminMember {
            name: format!("{name}\\Administrator"),
            kind: MemberKind::BuiltIn,
            is_group: false,
            enabled: false,
        }]),
        local_admin_password_managed: Some(true),
        audit_policy: Some(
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
                .collect(),
        ),
        protections: PlatformProtections {
            hypervisor_code_integrity: Some(true),
            lsa_protection: Some(true),
            credential_isolation: Some(true),
            remote_credential_protection: Some(true),
        },
    }
}

/// A lab tenant: one healthy admin, one stale admin with mail, a session-wide
/// "add to Administrators for 15 minutes", and a JIT elevation.
fn lab() -> RapSnapshot {
    let admin = |name: &str| DirectoryAccount {
        sam_account_name: name.to_owned(),
        admin_count: true,
        account_expires: Some(ts(30 * MICROS_PER_DAY)),
        last_logon_timestamp: Some(ts(-2 * MICROS_PER_DAY)),
        last_revalidated: Some(ts(-60 * MICROS_PER_DAY)),
        created_at: Some(ts(-900 * MICROS_PER_DAY)),
        enabled: true,
        ..DirectoryAccount::default()
    };
    let change = |offset_min: i64, action| LocalGroupChange {
        host: "LAB-WS01".to_owned(),
        at: ts(-MICROS_PER_DAY + offset_min * MICROS_PER_MINUTE),
        group: "Administrators".to_owned(),
        admin_group: true,
        member: "LAB\\eve".to_owned(),
        action,
        source: ChangeSource::Other,
    };
    RapSnapshot {
        now: ts(0),
        window_start: ts(-30 * MICROS_PER_DAY),
        elevations: vec![ElevationRecord {
            event_id: "evt-1".to_owned(),
            at: ts(-3 * MICROS_PER_DAY),
            host: "LAB-WS01".to_owned(),
            user: "eve".to_owned(),
            app: AppIdentity {
                path: r"C:\Tools\netcfg.exe".to_owned(),
                sha256: None,
                publisher: None,
            },
            method: Some(ElevationMethod::Jit),
            scope: ElevationScope::PerProcess,
            approver: None,
            request_id: Some("req-1".to_owned()),
            ticket: None,
            duration_seconds: Some(1800),
            child_processes_inherit: Some(false),
            justification: Some("network change".to_owned()),
            ended_at: Some(ts(-3 * MICROS_PER_DAY + 1_800_000_000)),
            auto_expired: true,
            privileged_operations: Vec::new(),
        }],
        approvals: vec![ApprovalRecord {
            request_id: "req-1".to_owned(),
            requested_by: "eve".to_owned(),
            requested_at: ts(-3 * MICROS_PER_DAY),
            approver: Some("frank".to_owned()),
            decided_at: Some(ts(-3 * MICROS_PER_DAY)),
            decision: ApprovalDecision::Approved,
            ticket: Some("CHG-42".to_owned()),
        }],
        group_changes: vec![
            change(0, ChangeAction::Added),
            change(15, ChangeAction::Removed),
        ],
        hosts: vec![lab_host("LAB-WS01"), lab_host("LAB-WS02")],
        directory: Some(DirectorySnapshot {
            synced_at: ts(-MICROS_PER_DAY),
            accounts: vec![
                admin("adm-frank"),
                DirectoryAccount {
                    mail: Some("stale@lab.test".to_owned()),
                    has_mailbox: true,
                    last_logon_timestamp: Some(ts(-60 * MICROS_PER_DAY)),
                    ..admin("adm-stale")
                },
            ],
        }),
        logons: None,
        attestations: BTreeMap::new(),
    }
}

#[test]
fn a_lab_tenant_flags_the_stale_admin_and_session_wide_elevation() {
    let config = RapConfig::default();
    let body = report::build(&lab(), &config, None);
    let outcome = |c: &str| {
        body.results
            .iter()
            .find(|r| r.controls.iter().any(|x| x == c))
            .map(|r| (r.outcome, r.reasons.clone()))
            .unwrap()
    };

    let (o, reasons) = outcome("ISM-1648");
    assert_eq!(o, Outcome::Ineffective);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("adm-stale") && r.contains("60 days"))
    );
    let (o, reasons) = outcome("ISM-1175");
    assert_eq!(o, Outcome::Ineffective);
    assert!(reasons.iter().any(|r| r.contains("adm-stale")));
    assert!(!reasons.iter().any(|r| r.contains("adm-frank")));

    let (o, reasons) = outcome("ISM-1649");
    assert_eq!(o, Outcome::Ineffective);
    assert!(
        reasons
            .iter()
            .any(|r| r.contains("for 15 minutes") && r.contains(DOES_NOT_MEET_INTENT))
    );
    assert_eq!(body.session_wide.len(), 1);
    assert_eq!(body.session_wide[0].label, DOES_NOT_MEET_INTENT);

    assert_eq!(outcome("ISM-1507").0, Outcome::Effective);
    assert_eq!(body.elevations[0].ticket.as_deref(), Some("CHG-42"));
    assert_eq!(body.elevations[0].approver.as_deref(), Some("frank"));

    let stale = body
        .accounts
        .iter()
        .find(|a| a.account == "adm-stale")
        .unwrap();
    assert!(stale.flags.contains(&AccountFlag::HasMail));
    assert!(stale.flags.contains(&AccountFlag::Inactive));
}

#[test]
fn the_jit_demo_is_sealed_into_the_report_as_evidence() {
    let mut demo = JitDemo::new("LAB-WS01", r"C:\Tools\netcfg.exe");
    demo.request(ts(0), "eve", "req-demo", "assessor demonstration")
        .unwrap();
    demo.approve(ts(MICROS_PER_MINUTE), "frank", "CHG-43", Some(300))
        .unwrap();
    demo.run(
        ts(2 * MICROS_PER_MINUTE),
        "evt-demo",
        Some(ElevationMethod::Jit),
        ElevationScope::PerProcess,
    )
    .unwrap();
    demo.expire(ts(7 * MICROS_PER_MINUTE), "evt-demo-expired")
        .unwrap();
    let evidence = demo.finish().unwrap();
    assert!(evidence.verify());

    let key = SealKey::new("lab", b"lab-only-key");
    let sealed = report::seal(
        report::build(&lab(), &RapConfig::default(), Some(evidence)),
        &key,
    )
    .unwrap();
    assert_eq!(report::verify(&sealed, &key), Ok(()));
    let json = serde_json::to_vec(&sealed).unwrap();
    let back: report::EvidenceReport = serde_json::from_slice(&json).unwrap();
    assert_eq!(report::verify(&back, &key), Ok(()));
    let demo = back.body.jit_demo.as_ref().unwrap();
    assert_eq!(demo.body.steps.len(), 4);
    assert!(demo.verify());

    let text = report::render_summary(&back);
    for step in ["Request", "Approve", "Run", "Expire"] {
        assert!(text.contains(&format!("  {step} at ")), "{step}");
    }
}
