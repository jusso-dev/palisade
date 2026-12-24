use std::collections::BTreeSet;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use palisade_proto::elevation_events::{
    ADMINISTRATORS_GROUP_SID, AuditLevel, DeElevationMode, DecisionOutcome, ElevationEvent,
    EventKind, GroupChange, LaunchSource, LogonInfo, Mode, ProcessInfo, RiskResult, RuleRef,
    TargetType, UserType, is_pseudonym,
};
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::analytics::{self, Bucket, DraftCondition, Filter, InheritanceFilter};
use super::reports::{self, Period, RuleInventoryItem};
use super::store::{ElevationAuditStore, RetentionError, export_csv, month_key};
use crate::mgmt::MgmtState;
use crate::token::CreateTokenRequest;

const T: &str = "tenant-a";
/// 2026-12-01T00:00:00Z.
const DEC1: i64 = 1_796_083_200;
const DAY: i64 = 86_400;
const HASH_A: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
const HASH_B: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

fn ts(secs: i64) -> String {
    jiff::Timestamp::from_second(secs).unwrap().to_string()
}

fn proc_info(
    path: &str,
    signer: Option<&str>,
    product: Option<&str>,
    ver: Option<&str>,
    hash: &str,
) -> ProcessInfo {
    ProcessInfo {
        pid: Some(100),
        create_time: None,
        path: path.to_owned(),
        sha256: Some(hash.to_owned()),
        signer: signer.map(str::to_owned),
        product: product.map(str::to_owned),
        version: ver.map(str::to_owned),
        original_filename: Some("tool.exe".to_owned()),
        cmdline_redacted: None,
    }
}

fn base(kind: EventKind, at: i64, device: &str, user: &str) -> ElevationEvent {
    let mut ev = ElevationEvent::new(kind, ts(at), device);
    ev.user.sid = Some(user.to_owned());
    ev.user.name = Some(format!("name-{user}"));
    ev.session.id = Some("1".to_owned());
    ev.session.session_type = Some("console".to_owned());
    ev.device.hostname = Some(format!("host-{device}"));
    ev
}

fn decision(
    outcome: DecisionOutcome,
    at: i64,
    device: &str,
    user: &str,
    elev: &str,
    p: ProcessInfo,
) -> ElevationEvent {
    let mut ev = base(EventKind::Decision, at, device, user);
    ev.outcome = Some(outcome);
    if outcome == DecisionOutcome::DeElevated {
        ev.de_elevation = Some(DeElevationMode::DropAdmin);
    }
    ev.process = Some(p);
    ev.target_type = Some(TargetType::Process);
    ev.launch_source = Some(LaunchSource::Direct);
    ev.elevation_id = Some(elev.to_owned());
    ev.rule = Some(RuleRef {
        id: "rule-editor".to_owned(),
        ..RuleRef::default()
    });
    if outcome == DecisionOutcome::CustomToken {
        ev.token_profile = Some(palisade_proto::elevation_events::TokenProfileRef {
            id: "tp".to_owned(),
            hash: None,
        });
    }
    if outcome == DecisionOutcome::RunAsAuthoriser {
        ev.authoriser_sid = Some("S-1-5-21-500".to_owned());
    }
    ev
}

fn editor() -> ProcessInfo {
    proc_info(
        r"C:\Apps\editor.exe",
        Some("Example Tools"),
        Some("Editor"),
        Some("2.1.0"),
        HASH_A,
    )
}

fn unsigned() -> ProcessInfo {
    proc_info(r"C:\Temp\setup.exe", None, None, None, HASH_B)
}

fn grant(kind: EventKind, at: i64, id: &str) -> ElevationEvent {
    let mut ev = base(kind, at, "d1", "u1");
    ev.grant_id = Some(id.to_owned());
    ev.ticket_ref = Some(format!("CHG-{id}"));
    ev
}

fn group(kind: EventKind, at: i64, device: &str, member: &str, present: bool) -> ElevationEvent {
    let mut ev = base(kind, at, device, "S-1-5-18");
    ev.group = Some(GroupChange {
        group_sid: ADMINISTRATORS_GROUP_SID.to_owned(),
        group_name: Some("Administrators".to_owned()),
        member_sid: member.to_owned(),
        member_name: None,
        member_present: present,
    });
    ev
}

/// A fixture month of elevation activity.
fn fixture() -> ElevationAuditStore {
    let s = ElevationAuditStore::default();
    let add = |ev: ElevationEvent| {
        let at = ev.ts.parse::<jiff::Timestamp>().unwrap().as_second();
        s.append(T, ev, at).unwrap();
    };
    // Elevations: u1 x3 (editor), u2 x1 (unsigned via on-demand).
    add(decision(
        DecisionOutcome::Elevated,
        DEC1,
        "d1",
        "u1",
        "e1",
        editor(),
    ));
    add(decision(
        DecisionOutcome::Elevated,
        DEC1 + 60,
        "d1",
        "u1",
        "e2",
        editor(),
    ));
    let mut older = editor();
    older.version = Some("2.0.5".to_owned());
    add(decision(
        DecisionOutcome::Elevated,
        DEC1 + DAY,
        "d2",
        "u1",
        "e3",
        older,
    ));
    add(decision(
        DecisionOutcome::ElevatedOnDemand,
        DEC1 + DAY,
        "d2",
        "u2",
        "e4",
        unsigned(),
    ));
    // Friction.
    add(decision(
        DecisionOutcome::Blocked,
        DEC1 + 2 * DAY,
        "d1",
        "u2",
        "e5",
        unsigned(),
    ));
    add(decision(
        DecisionOutcome::CancelledByUser,
        DEC1 + 2 * DAY,
        "d1",
        "u3",
        "e6",
        editor(),
    ));
    add(decision(
        DecisionOutcome::Timeout,
        DEC1 + 2 * DAY,
        "d1",
        "u3",
        "e7",
        editor(),
    ));
    // De-elevation.
    add(decision(
        DecisionOutcome::DeElevated,
        DEC1 + 3 * DAY,
        "d1",
        "u1",
        "e8",
        editor(),
    ));
    // Risk check denial + decision carrying the same result.
    let mut risk = base(EventKind::RiskCheck, DEC1 + 3 * DAY, "d1", "u2");
    risk.elevation_id = Some("e9".to_owned());
    risk.risk_results = vec![RiskResult {
        check: "reputation".to_owned(),
        result: "deny".to_owned(),
        detail: None,
    }];
    add(risk);
    let mut blocked = decision(
        DecisionOutcome::Blocked,
        DEC1 + 3 * DAY,
        "d1",
        "u2",
        "e9",
        unsigned(),
    );
    blocked.risk_results = vec![RiskResult {
        check: "reputation".to_owned(),
        result: "deny".to_owned(),
        detail: None,
    }];
    add(blocked);
    // Child inheritance match.
    let mut child = decision(
        DecisionOutcome::Elevated,
        DEC1 + 3 * DAY,
        "d1",
        "u1",
        "e10",
        editor(),
    );
    child.matched_via_inheritance = true;
    child.launch_source = Some(LaunchSource::ChildInheritance);
    add(child);
    // Grants: g1 full lifecycle (approve after 600 s), g2 requested only,
    // g3 auto-approved after 60 s.
    add(grant(EventKind::GrantCreated, DEC1, "g1"));
    add(grant(EventKind::GrantApproved, DEC1 + 600, "g1"));
    add(grant(EventKind::GrantArmed, DEC1 + 700, "g1"));
    add(grant(EventKind::GrantUsed, DEC1 + 800, "g1"));
    add(grant(EventKind::GrantCreated, DEC1 + DAY, "g2"));
    add(grant(EventKind::GrantCreated, DEC1 + 2 * DAY, "g3"));
    add(grant(
        EventKind::GrantAutoApproved,
        DEC1 + 2 * DAY + 60,
        "g3",
    ));
    // Challenge/response.
    for (k, n) in [
        (EventKind::ChallengeIssued, 3),
        (EventKind::ChallengeSucceeded, 2),
        (EventKind::ChallengeFailed, 1),
    ] {
        for i in 0..n {
            let mut ev = base(k, DEC1 + 4 * DAY, "d1", "u1");
            ev.elevation_id = Some(format!("cr{i}"));
            add(ev);
        }
    }
    let gen_ev = base(
        EventKind::ChallengeGenerated,
        DEC1 + 4 * DAY,
        "server",
        "helpdesk",
    );
    add(gen_ev);
    // Session admin (non-compliant).
    let mut sa = base(EventKind::SessionAdminStarted, DEC1 + 5 * DAY, "d3", "u4");
    sa.grant_id = Some("sa1".to_owned());
    sa.ticket_ref = Some("INC-9".to_owned());
    add(sa.clone());
    sa.kind = EventKind::SessionAdminExtended;
    sa.ts = ts(DEC1 + 5 * DAY + 1800);
    add(sa.clone());
    // Logons.
    for (user, t) in [
        ("u1", UserType::Standard),
        ("u1", UserType::Standard),
        ("u2", UserType::Standard),
        ("adm", UserType::LocalAdmin),
        ("dadm", UserType::DomainAdmin),
    ] {
        let mut ev = base(EventKind::UserLogon, DEC1 + 6 * DAY, "d1", user);
        ev.logon = Some(LogonInfo { user_type: t });
        add(ev);
    }
    // Group changes.
    add(group(
        EventKind::GroupMembershipChanged,
        DEC1,
        "d1",
        "S-1-5-21-777",
        true,
    ));
    add(group(
        EventKind::GroupChangeReverted,
        DEC1 + 10,
        "d1",
        "S-1-5-21-777",
        false,
    ));
    add(group(
        EventKind::GroupMembershipChanged,
        DEC1 + 20,
        "d2",
        "S-1-5-21-888",
        true,
    ));
    add(group(
        EventKind::GroupMembershipChanged,
        DEC1 + 30,
        "d2",
        "S-1-5-21-500",
        true,
    ));
    let mut removed = group(
        EventKind::AdminRemoved,
        DEC1 + 40,
        "d1",
        "S-1-5-21-999",
        false,
    );
    removed.mode = Mode::Enforce;
    removed.hygiene_flags = vec!["stale_admin".to_owned()];
    add(removed);
    s
}

fn all() -> Filter {
    Filter::default()
}

// ----- store -------------------------------------------------------------------

#[test]
fn append_chains_hashes_and_verifies() {
    let s = fixture();
    let events = s.events(T);
    assert_eq!(events.first().unwrap().seq, 1);
    for w in events.windows(2) {
        assert_eq!(w[1].prev_hash, w[0].hash);
        assert_eq!(w[1].seq, w[0].seq + 1);
    }
    let r = s.verify(T);
    assert!(r.valid, "{r:?}");
    assert_eq!(r.checked, u64::try_from(events.len()).unwrap());
    // Other tenants are empty and valid.
    assert!(s.verify("other").valid);
    assert!(s.events("other").is_empty());
}

#[test]
fn tampering_is_detected() {
    let s = fixture();
    s.tamper(T, |ev| {
        ev[3].event.user.sid = Some("someone-else".to_owned());
    });
    let r = s.verify(T);
    assert!(!r.valid);
    assert_eq!(r.first_broken_seq, Some(4));

    let s = fixture();
    s.tamper(T, |ev| {
        ev.remove(5);
    });
    let r = s.verify(T);
    assert!(!r.valid);
    assert_eq!(r.first_broken_seq, Some(6));

    let s = fixture();
    s.tamper(T, |ev| {
        ev.pop();
    });
    assert!(!s.verify(T).valid, "truncating the head is detected");
}

#[test]
fn non_conforming_events_are_rejected() {
    let s = ElevationAuditStore::default();
    let mut ev = decision(DecisionOutcome::Elevated, DEC1, "d1", "u1", "e1", editor());
    ev.rule = None;
    let err = s.append(T, ev, DEC1).unwrap_err();
    assert!(err.to_string().contains("rule.id"), "{err}");
    assert!(s.events(T).is_empty());
}

#[test]
fn anonymous_events_are_pseudonymised_on_append_and_counts_hold() {
    let s = ElevationAuditStore::default();
    s.set_pseudonym_key(T, &[7_u8; 32]).unwrap();
    for (i, u) in ["S-1-5-21-1", "S-1-5-21-2", "S-1-5-21-1"]
        .iter()
        .enumerate()
    {
        let mut ev = decision(
            DecisionOutcome::Elevated,
            DEC1,
            "d1",
            u,
            &format!("e{i}"),
            editor(),
        );
        ev.audit_level = AuditLevel::Anonymous;
        ev.session.client_ip = Some("192.0.2.4".to_owned());
        s.append(T, ev, DEC1).unwrap();
    }
    let events = s.events(T);
    let csv = export_csv(&events);
    for leaked in ["S-1-5-21-1", "name-", "host-d1", "192.0.2.4"] {
        assert!(!csv.contains(leaked), "{leaked} leaked");
        assert!(!serde_json::to_string(&events).unwrap().contains(leaked));
    }
    let users = analytics::top_users(&events, &all(), 10);
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].count, 2);
    assert!(is_pseudonym(&users[0].key));
    // A tenant without a configured key gets a random one.
    let mut ev = decision(DecisionOutcome::Elevated, DEC1, "d1", "u", "e", editor());
    ev.audit_level = AuditLevel::Anonymous;
    let stored = s.append("tenant-b", ev, DEC1).unwrap();
    assert!(is_pseudonym(stored.event.user.sid.as_deref().unwrap()));
}

#[test]
fn retention_defaults_to_twelve_months_and_rejects_less() {
    let s = ElevationAuditStore::default();
    assert_eq!(s.retention_days(T), 365);
    assert_eq!(s.set_retention_days(T, 364), Err(RetentionError::TooShort));
    assert_eq!(s.set_retention_days(T, 4000), Err(RetentionError::TooLong));
    assert_eq!(s.set_retention_days(T, 730), Ok(365));
    assert_eq!(s.retention_days(T), 730);
}

#[test]
fn retention_drops_only_whole_expired_partitions_and_keeps_chain_verifiable() {
    let s = ElevationAuditStore::default();
    // One event per month from Jan 2025 to Dec 2026.
    let jan2025 = 1_735_689_600; // 2025-01-01
    let mut months = Vec::new();
    for m in 0..24 {
        let at = jan2025 + m * 31 * DAY;
        months.push(month_key(at));
        let ev = decision(
            DecisionOutcome::Elevated,
            at,
            "d1",
            "u1",
            &format!("e{m}"),
            editor(),
        );
        s.append(T, ev, at).unwrap();
    }
    let total = s.events(T).len();
    let now = DEC1 + 10 * DAY;
    // Nothing is dropped except by the retention job.
    assert_eq!(s.events(T).len(), total);
    let rec = s.run_retention(T, now, "job").unwrap();
    let cutoff_month = month_key(now - 365 * DAY);
    assert!(rec.partitions.iter().all(|p| *p < cutoff_month));
    assert!(!rec.partitions.is_empty());
    let kept = s.events(T);
    assert!(kept.iter().all(|e| e.partition >= cutoff_month));
    // Every kept event is within retention or in the cutoff month.
    assert!(
        kept.iter()
            .all(|e| e.received_at >= now - 365 * DAY - 31 * DAY)
    );
    assert_eq!(
        u64::try_from(total - kept.len()).unwrap(),
        rec.events_dropped
    );
    assert_eq!(rec.anchor.seq + 1, kept[0].seq);
    assert!(s.verify(T).valid, "{:?}", s.verify(T));
    assert_eq!(s.retention_log(T), vec![rec]);
    // A second run drops nothing.
    assert!(s.run_retention(T, now, "job").is_none());
    // Partitions are reported oldest first.
    let parts = s.partitions(T);
    assert_eq!(parts.first().unwrap().month, cutoff_month);
}

#[test]
fn csv_export_is_formula_safe() {
    let s = ElevationAuditStore::default();
    let mut p = editor();
    p.path = "=cmd|' /C calc'!A0".to_owned();
    s.append(
        T,
        decision(DecisionOutcome::Blocked, DEC1, "d1", "u1", "e1", p),
        DEC1,
    )
    .unwrap();
    let csv = export_csv(&s.events(T));
    let mut lines = csv.lines();
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("seq,ts,event_id,kind,outcome")
    );
    let row = lines.next().unwrap();
    assert!(row.contains("'=cmd"), "{row}");
    assert!(row.contains(",3006,elevation.decision,blocked,"));
}

// ----- analytics ---------------------------------------------------------------

#[test]
fn volume_by_outcome_buckets_by_day_week_and_month() {
    let s = fixture();
    let ev = s.events(T);
    let days = analytics::volume_by_outcome(&ev, &all(), Bucket::Day);
    assert_eq!(days[0].bucket, "2026-12-01");
    assert_eq!(days[0].outcomes["elevated"], 2);
    let total: u64 = days.iter().map(|p| p.total).sum();
    assert_eq!(total, 10);
    let weeks = analytics::volume_by_outcome(&ev, &all(), Bucket::Week);
    // 2026-12-01 is a Tuesday; its ISO week starts Monday 2026-11-30.
    assert_eq!(weeks[0].bucket, "2026-11-30");
    let months = analytics::volume_by_outcome(&ev, &all(), Bucket::Month);
    assert_eq!(months.len(), 1);
    assert_eq!(months[0].bucket, "2026-12");
    assert_eq!(months[0].total, 10);
}

#[test]
fn inheritance_filter_includes_excludes_or_isolates_child_matches() {
    let s = fixture();
    let ev = s.events(T);
    let count = |mode| {
        analytics::volume_by_outcome(
            &ev,
            &Filter {
                inheritance: mode,
                ..Filter::default()
            },
            Bucket::Month,
        )
        .iter()
        .map(|p| p.total)
        .sum::<u64>()
    };
    assert_eq!(count(InheritanceFilter::Include), 10);
    assert_eq!(count(InheritanceFilter::Exclude), 9);
    assert_eq!(count(InheritanceFilter::Only), 1);
}

#[test]
fn top_apps_and_users() {
    let s = fixture();
    let ev = s.events(T);
    let apps = analytics::top_apps(&ev, &all(), 10);
    let first = &apps.by_publisher_product[0];
    assert_eq!(
        (
            first.publisher.as_str(),
            first.product.as_str(),
            first.count
        ),
        ("Example Tools", "Editor", 4)
    );
    assert_eq!(first.versions, vec!["2.0.5", "2.1.0"]);
    assert_eq!(apps.by_publisher_product[1].publisher, "(unsigned)");
    assert_eq!(apps.by_hash[0].sha256, HASH_A);
    let users = analytics::top_users(&ev, &all(), 1);
    assert_eq!(users.len(), 1);
    assert_eq!((users[0].key.as_str(), users[0].count), ("u1", 4));
}

#[test]
fn de_elevation_friction_and_risk() {
    let s = fixture();
    let ev = s.events(T);
    let de = analytics::de_elevation_hits(&ev, &all(), 10);
    assert_eq!(de.total, 1);
    assert_eq!(de.by_mode["drop_admin"], 1);
    let fr = analytics::user_friction(&ev, &all(), 10);
    assert_eq!(fr.total, 4);
    assert_eq!(fr.by_outcome["blocked"], 2);
    assert_eq!(fr.by_outcome["cancelled_by_user"], 1);
    assert_eq!(fr.by_outcome["timeout"], 1);
    let risk = analytics::risk_denials(&ev, &all());
    assert_eq!(risk.len(), 1);
    assert_eq!(
        (risk[0].key.as_str(), risk[0].count),
        ("reputation", 1),
        "a denial is counted once"
    );
}

#[test]
fn grant_funnel_and_time_to_approve() {
    let s = fixture();
    let g = analytics::grant_funnel(&s.events(T), &all());
    assert_eq!((g.requested, g.approved, g.armed, g.used), (3, 2, 1, 1));
    assert_eq!(g.auto_approved, 1);
    assert_eq!(g.time_to_approve.count, 2);
    assert_eq!(g.time_to_approve.median_secs, 60);
    assert_eq!(g.time_to_approve.max_secs, 600);
    assert_eq!(g.time_to_approve.mean_secs, 330);
}

#[test]
fn challenge_session_admin_and_logons() {
    let s = fixture();
    let ev = s.events(T);
    let c = analytics::challenge_usage(&ev, &all());
    assert_eq!((c.issued, c.succeeded, c.failed, c.generated), (3, 2, 1, 1));
    let sa = analytics::session_admin_panel(&ev, &all());
    assert_eq!(sa.len(), 1);
    assert_eq!(sa[0].grant_id, "sa1");
    assert_eq!(sa[0].state, "active");
    assert_eq!(sa[0].extensions, 1);
    assert!(!sa[0].e8_compliant);
    let l = analytics::logons_by_user_type(&ev, &all());
    assert_eq!(l.logons["standard"], 3);
    assert_eq!(l.distinct_users["standard"], 2);
    assert_eq!(l.logons["local_admin"], 1);
    assert_eq!(l.logons["domain_admin"], 1);
}

#[test]
fn draft_rules_prefer_publisher_fall_back_to_hash_and_never_path() {
    let s = fixture();
    let ev = s.events(T);
    let seq_of = |elev: &str| {
        ev.iter()
            .find(|e| {
                e.event.kind == EventKind::Decision && e.event.elevation_id.as_deref() == Some(elev)
            })
            .unwrap()
            .seq
    };
    // e5 blocked unsigned, e9 blocked unsigned (same hash), e1 elevated (ineligible).
    let mut pt = base(EventKind::ProcessAdminToken, DEC1, "d1", "u1");
    pt.process = Some(editor());
    let store = ElevationAuditStore::default();
    for e in &ev {
        store.append(T, e.event.clone(), e.received_at).unwrap();
    }
    let pt_seq = store.append(T, pt, DEC1).unwrap().seq;
    let mut pathonly = base(EventKind::ProcessAdminToken, DEC1, "d1", "u1");
    pathonly.process = Some(ProcessInfo {
        path: r"C:\x.exe".to_owned(),
        ..ProcessInfo::default()
    });
    let po_seq = store.append(T, pathonly, DEC1).unwrap().seq;

    let r = analytics::draft_rules(
        &store.events(T),
        &[
            seq_of("e5"),
            seq_of("e9"),
            seq_of("e1"),
            pt_seq,
            po_seq,
            99_999,
            seq_of("e5"),
        ],
    );
    assert_eq!(r.drafts.len(), 2, "{r:#?}");
    let publisher = r
        .drafts
        .iter()
        .find(|d| matches!(d.condition, DraftCondition::Publisher { .. }))
        .unwrap();
    assert_eq!(
        publisher.condition,
        DraftCondition::Publisher {
            publisher: "Example Tools".to_owned(),
            product: "Editor".to_owned(),
            min_version: Some("2.1.0".to_owned()),
        }
    );
    let hash = r
        .drafts
        .iter()
        .find(|d| matches!(d.condition, DraftCondition::Hash { .. }))
        .unwrap();
    assert_eq!(hash.source_seqs.len(), 2);
    assert_eq!(r.rejected.len(), 3);
    assert!(r.rejected.iter().any(|x| x.reason.contains("path-only")));
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["drafts"][0]["condition"]["type"], "publisher");
}

#[test]
fn draft_rule_drops_min_version_when_any_event_lacks_one() {
    let s = ElevationAuditStore::default();
    let mut a = editor();
    a.version = Some("10.0".to_owned());
    let mut b = editor();
    b.version = Some("9.5".to_owned());
    let mut c = editor();
    c.version = None;
    let mut seqs = Vec::new();
    for (i, p) in [a, b].into_iter().enumerate() {
        let ev = decision(
            DecisionOutcome::Blocked,
            DEC1,
            "d",
            "u",
            &format!("x{i}"),
            p,
        );
        seqs.push(s.append(T, ev, DEC1).unwrap().seq);
    }
    let r = analytics::draft_rules(&s.events(T), &seqs);
    assert!(
        matches!(&r.drafts[0].condition, DraftCondition::Publisher { min_version: Some(v), .. } if v == "9.5")
    );
    let ev = decision(DecisionOutcome::Blocked, DEC1, "d", "u", "x9", c);
    seqs.push(s.append(T, ev, DEC1).unwrap().seq);
    let r = analytics::draft_rules(&s.events(T), &seqs);
    assert!(matches!(
        &r.drafts[0].condition,
        DraftCondition::Publisher {
            min_version: None,
            ..
        }
    ));
}

// ----- reports -----------------------------------------------------------------

#[test]
fn privileged_access_summary_covers_one_week() {
    let s = fixture();
    let r = reports::privileged_access_summary(&s.events(T), DEC1 + 7 * DAY);
    assert_eq!(r.period.to - r.period.from, 7 * DAY);
    assert_eq!(r.elevations, 5);
    assert_eq!(r.distinct_users, 2);
    assert_eq!(r.session_admin_started, 1);
    assert_eq!(r.group_changes, 3);
    assert_eq!(r.grants.requested, 3);
}

#[test]
fn local_admin_inventory_replays_membership() {
    let s = fixture();
    let preserve: BTreeSet<String> = ["S-1-5-21-500".to_owned()].into();
    let inv = reports::local_admin_inventory(&s.events(T), &preserve);
    let members: Vec<_> = inv.admins.iter().map(|a| a.member_sid.as_str()).collect();
    assert_eq!(members, vec!["S-1-5-21-500", "S-1-5-21-888"]);
    assert_eq!(inv.standing_outside_preserve, 1);
    assert_eq!(inv.devices_with_standing_admins, 1);
}

#[test]
fn non_compliant_usage_lists_session_admin() {
    let s = fixture();
    let r = reports::non_compliant_usage(
        &s.events(T),
        Period {
            from: DEC1,
            to: DEC1 + 30 * DAY,
        },
    );
    assert_eq!(r.session_admin.len(), 1);
    assert_eq!(r.events.len(), 2);
    assert!(
        r.events
            .iter()
            .all(|e| e.kind.starts_with("elevation.session_admin."))
    );
    assert_eq!(r.by_user[0].key, "u4");
}

#[test]
fn unused_rules_report() {
    let s = fixture();
    let rules = vec![
        RuleInventoryItem {
            id: "rule-editor".to_owned(),
            name: Some("Editor".to_owned()),
            created_at: Some(DEC1 - 400 * DAY),
        },
        RuleInventoryItem {
            id: "rule-old".to_owned(),
            name: None,
            created_at: Some(DEC1 - 400 * DAY),
        },
        RuleInventoryItem {
            id: "rule-new".to_owned(),
            name: None,
            created_at: Some(DEC1 + 5 * DAY),
        },
    ];
    let r = reports::unused_rules(&s.events(T), &rules, 90, DEC1 + 10 * DAY);
    assert_eq!(r.ism, "ISM-1582");
    assert_eq!(r.unused.len(), 1);
    assert_eq!(r.unused[0].id, "rule-old");
    assert_eq!(r.too_new, vec!["rule-new"]);
    assert!(r.hits["rule-editor"] > 0);
    // Far in the future, the editor rule is unused too and keeps its last hit.
    let later = reports::unused_rules(&s.events(T), &rules, 90, DEC1 + 400 * DAY);
    let ed = later.unused.iter().find(|u| u.id == "rule-editor").unwrap();
    assert!(ed.last_hit.is_some());
}

#[test]
fn e17_dataset_items_are_mapped_to_ism() {
    let s = fixture();
    let preserve: BTreeSet<String> = ["S-1-5-21-500".to_owned()].into();
    let d = reports::e17_dataset(
        &s.events(T),
        Period {
            from: DEC1,
            to: DEC1 + 30 * DAY,
        },
        &preserve,
        DEC1 + 30 * DAY,
    );
    assert_eq!(d.strategy, "Restrict administrative privileges");
    let item = |id: &str| d.items.iter().find(|i| i.id == id).unwrap();
    for i in &d.items {
        assert!(!i.ism.is_empty(), "{} has no ISM mapping", i.id);
        assert!(i.ism.iter().all(|m| m.starts_with("ISM-")));
    }
    assert_eq!(item("admin_removal_enforced").value["enforced"], 1);
    assert_eq!(item("admin_removal_enforced").value["devices"], 4);
    assert_eq!(item("admin_removal_enforced").value["percent"], 25.0);
    assert_eq!(item("standing_local_admins").value["count"], 1);
    let jit = &item("jit_grants_approved").value;
    assert_eq!(jit["approved"], 2);
    assert_eq!(jit["with_ticket_ref"], 2);
    assert_eq!(jit["sample_ticket_refs"], json!(["CHG-g1", "CHG-g3"]));
    let pp = &item("per_process_vs_session").value;
    assert_eq!(pp["per_process"], 5);
    assert_eq!(pp["session"], 1);
    assert_eq!(
        item("privileged_group_changes").value,
        json!({"changes": 3, "reverts": 1})
    );
    assert_eq!(item("hygiene_flags").value["stale_admin"], 1);
    assert!(item("logging_retention").ism.contains(&"ISM-1988"));
    assert!(item("privileged_group_changes").ism.contains(&"ISM-1650"));
}

// ----- retention job and HTTP --------------------------------------------------

fn app(state: &MgmtState) -> Router {
    use crate::config::{BindTarget, ListenerKind, ListenerSettings};
    let settings = ListenerSettings {
        kind: ListenerKind::Admin,
        bind: BindTarget::Ip([127, 0, 0, 1].into()),
        port: 8443,
        public_url: None,
        body_limit: 16 * 1024 * 1024,
        request_timeout: std::time::Duration::from_secs(30),
        max_connections: 16,
        client_ca_file: None,
    };
    crate::http::apply_stack(crate::mgmt::routes::router(state.clone()), &settings)
}

fn token(state: &MgmtState, scopes: &[&str]) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "elevation audit test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth);
    if body.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    let res = app
        .clone()
        .oneshot(
            b.body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 16 * 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn seed(state: &MgmtState) -> String {
    let tenant = state.root_tenant_id.to_string();
    let now = state.now_secs();
    let mut sa = base(EventKind::SessionAdminStarted, now - 60, "d9", "u9");
    sa.grant_id = Some("sa-http".to_owned());
    state
        .elevation_audit
        .store
        .append(&tenant, sa, now - 60)
        .unwrap();
    let blocked = decision(
        DecisionOutcome::Blocked,
        now - 30,
        "d9",
        "u9",
        "eh",
        editor(),
    );
    state
        .elevation_audit
        .store
        .append(&tenant, blocked, now - 30)
        .unwrap();
    tenant
}

#[tokio::test]
async fn retention_job_drops_and_writes_an_admin_audit_record() {
    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let old = state.now_secs() - 500 * DAY;
    let ev = decision(DecisionOutcome::Elevated, old, "d1", "u1", "e", editor());
    state
        .elevation_audit
        .store
        .append(&tenant, ev, old)
        .unwrap();
    let audits_before = state.audit.verify(&tenant).checked_count;
    let drops = super::run_retention_job(&state, std::slice::from_ref(&tenant), state.now_secs())
        .await
        .unwrap();
    assert_eq!(drops.len(), 1);
    assert_eq!(drops[0].1.actor, super::RETENTION_JOB_IDENTITY);
    assert!(state.elevation_audit.store.events(&tenant).is_empty());
    assert_eq!(state.audit.verify(&tenant).checked_count, audits_before + 1);
    assert!(state.elevation_audit.store.verify(&tenant).valid);
}

#[tokio::test]
async fn http_routes_serve_analytics_reports_and_csv() {
    let state = MgmtState::for_tests();
    seed(&state);
    let app = app(&state);
    let tok = token(
        &state,
        &[
            "elevation.view",
            "event.export",
            "audit.verify_chain",
            "report.view",
            "compliance.view",
            "rule.manage_elevation",
            "event.retention_manage",
            "elevation.manage_policy",
        ],
    );
    let (st, body) = call(
        &app,
        "GET",
        "/api/v1/elevation/audit/analytics?inheritance=exclude&bucket=week",
        &tok,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["inheritance"], "exclude");
    assert_eq!(
        v["session_admin"][0]["grant_id"], "sa-http",
        "session admin is in the non-compliant panel"
    );
    assert_eq!(v["session_admin"][0]["e8_compliant"], false);

    let (st, body) = call(
        &app,
        "GET",
        "/api/v1/elevation/audit/analytics?inheritance=sideways",
        &tok,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    let (st, body) = call(
        &app,
        "GET",
        "/api/v1/elevation/audit/events?limit=1",
        &tok,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["next_after_seq"], 1);
    let (_, body) = call(
        &app,
        "GET",
        "/api/v1/elevation/audit/events?after_seq=1",
        &tok,
        None,
    )
    .await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["items"][0]["seq"], 2);
    assert!(v["next_after_seq"].is_null());

    let (st, body) = call(
        &app,
        "GET",
        "/api/v1/elevation/audit/events/export",
        &tok,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.lines().count(), 3);

    let (st, body) = call(&app, "GET", "/api/v1/elevation/audit/verify", &tok, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("\"valid\":true"), "{body}");

    let (st, body) = call(
        &app,
        "POST",
        "/api/v1/elevation/audit/draft-rules",
        &tok,
        Some(json!({"seqs": [2]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.contains("\"publisher\":\"Example Tools\""), "{body}");
    let (st, _) = call(
        &app,
        "POST",
        "/api/v1/elevation/audit/draft-rules",
        &tok,
        Some(json!({"seqs": []})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    for path in [
        "reports/privileged-access-summary",
        "reports/local-admin-inventory",
        "reports/non-compliant-usage",
        "evidence/e17",
        "retention",
    ] {
        let (st, body) = call(
            &app,
            "GET",
            &format!("/api/v1/elevation/audit/{path}"),
            &tok,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{path}: {body}");
    }
    let (st, body) = call(
        &app,
        "POST",
        "/api/v1/elevation/audit/reports/unused-rules",
        &tok,
        Some(json!({"rules": [{"id": "rule-editor"}, {"id": "rule-x"}], "days": 30})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["unused"][0]["id"], "rule-x");

    let (st, body) = call(
        &app,
        "PUT",
        "/api/v1/elevation/audit/retention",
        &tok,
        Some(json!({"retention_days": 100})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("ISM-1988"));
    let (st, _) = call(
        &app,
        "PUT",
        "/api/v1/elevation/audit/retention",
        &tok,
        Some(json!({"retention_days": 730})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = call(
        &app,
        "POST",
        "/api/v1/elevation/audit/retention/run",
        &tok,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.contains("\"drops\":[]"));

    let (st, _) = call(
        &app,
        "PUT",
        "/api/v1/elevation/audit/preserve-list",
        &tok,
        Some(json!({"sids": ["S-1-5-21-500"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        state
            .elevation_audit
            .preserve_list(&state.root_tenant_id.to_string())
            .contains("S-1-5-21-500")
    );
}

#[tokio::test]
async fn http_routes_require_permissions() {
    let state = MgmtState::for_tests();
    let app = app(&state);
    let tok = token(&state, &["elevation.view"]);
    let (st, body) = call(
        &app,
        "GET",
        "/api/v1/elevation/audit/events/export",
        &tok,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(body.contains("event.export"));
    let (st, _) = call(&app, "GET", "/api/v1/elevation/audit/analytics", "", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}
