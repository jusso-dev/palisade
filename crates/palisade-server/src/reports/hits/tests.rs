use palisade_policy::lifecycle::counters::RuleHits;
use palisade_policy::model::Timestamp as PTime;

use super::*;
use crate::apps::fixture::{at, device, uuid};

const D: i64 = 86_400;

/// Rules 1 to 4 enabled, rule 5 disabled; rule IDs are `uuid(n)`.
fn hygiene_doc() -> PolicyDocument {
    let rules: Vec<serde_json::Value> = (1..=5u32)
        .map(|n| {
            serde_json::json!({"id": uuid(n).to_string(), "name": format!("rule {n}"),
                "object_types": ["executable"], "enabled": n != 5,
                "match": {"criterion": {"field": "hash.sha256", "operator": "equals",
                                        "values": [format!("{n:064x}")]}},
                "action": {"type": "allow"}})
        })
        .collect();
    let v = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 1,
                   "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Allow",
                       "kind": "allowlist", "rules": rules}],
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

/// Seconds since the epoch of fixture second `secs`.
fn ptime(secs: i64) -> PTime {
    PTime(at(secs).unix_micros() / 1_000_000)
}

fn rule_id(n: u32) -> RuleId {
    RuleId::from(uuid(n))
}

fn hits(rule: u32, since_report: u64, last: Option<i64>) -> RuleHits {
    RuleHits {
        rule_id: rule_id(rule),
        hits_total: since_report,
        hits_since_report: since_report,
        last_matched_at: last.map(ptime),
        distinct_objects: 1,
        sketch: vec![0; 1024],
    }
}

fn report(secs: i64, observed_since: i64, rules: Vec<RuleHits>) -> HitReport {
    HitReport {
        policy_id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".parse().unwrap(),
        revision: 1,
        bundle_hash: None,
        at: ptime(secs),
        snapshot: false,
        observed_since: Some(ptime(observed_since)),
        rules,
    }
}

fn ingest(
    store: &mut HitStore,
    host: u32,
    group: Option<u32>,
    mode: HitMode,
    r: &HitReport,
    now: i64,
) -> bool {
    store.ingest(
        &Received {
            host: device(host),
            group: group.map(uuid),
            mode,
            report: r,
        },
        at(now),
    )
}

/// 120 days of daily reports from two hosts: rule 1 hits daily, rule 2
/// last hit 100 days ago, rule 3 only in audit mode, rule 4 never.
fn history() -> HitStore {
    let mut s = HitStore::new();
    for day in 1..=120 {
        let t = day * D;
        for host in [1, 2] {
            let mut rules = vec![hits(1, 2, Some(t - 60))];
            if day == 20 {
                rules.push(hits(2, 1, Some(t - 60)));
            }
            let mode = if host == 2 {
                HitMode::Audit
            } else {
                HitMode::Enforce
            };
            if host == 2 && day % 10 == 0 {
                rules.push(hits(3, 5, Some(t - 60)));
            }
            ingest(
                &mut s,
                host,
                Some(0xa + host),
                mode,
                &report(t, 0, rules),
                t,
            );
        }
    }
    s
}

#[test]
fn per_rule_hits_window_groups_and_last_hit() {
    let s = history();
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(120 * D + 3_600));
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    // 30-day window: days 91..=120 on two hosts, two hits each.
    assert_eq!(r1.hits, 30 * 2 * 2);
    assert_eq!(r1.by_group.len(), 2);
    assert_eq!(r1.by_group.values().sum::<u64>(), r1.hits);
    assert_eq!(r1.by_mode[&HitMode::Enforce], 60);
    assert_eq!(r1.by_mode[&HitMode::Audit], 60);
    assert_eq!(r1.last_hit, Some(at(120 * D - 60)));
    assert_eq!(r1.hosts, 2);
    assert_eq!(r1.activity, Activity::Active);
    assert!(!r1.audit_only);
    // Most hits first.
    assert_eq!(v.rules[0].rule_id, rule_id(1));
}

#[test]
fn acceptance_rule_with_no_hits_for_90_days_is_zero_hit() {
    let s = history();
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(120 * D + 3_600));
    let get = |n| v.rules.iter().find(|r| r.rule_id == rule_id(n)).unwrap();
    // Rule 2: last hit on day 20, 100 days ago.
    assert_eq!(get(2).activity, Activity::ZeroHit);
    assert_eq!(get(2).last_hit, Some(at(20 * D - 60)));
    assert_eq!(get(2).hits, 0);
    // Rule 4: never hit.
    assert_eq!(get(4).activity, Activity::ZeroHit);
    assert!(get(4).last_hit.is_none());
    assert!(v.zero_hit.contains(&rule_id(2)));
    assert!(v.zero_hit.contains(&rule_id(4)));
    assert!(!v.zero_hit.contains(&rule_id(1)));
    // The disabled rule is reported but never listed as zero-hit.
    assert!(!v.zero_hit.contains(&rule_id(5)));
    assert!(
        v.rules
            .iter()
            .any(|r| r.rule_id == rule_id(5) && !r.enabled)
    );
}

#[test]
fn short_or_stale_coverage_is_unknown_not_zero_hit() {
    // Only 30 days of reports.
    let mut s = HitStore::new();
    for day in 90..=120 {
        let t = day * D;
        ingest(
            &mut s,
            1,
            None,
            HitMode::Enforce,
            &report(t, 90 * D, vec![hits(1, 1, Some(t))]),
            t,
        );
    }
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(120 * D + 60));
    let r4 = v.rules.iter().find(|r| r.rule_id == rule_id(4)).unwrap();
    assert_eq!(r4.activity, Activity::Unknown);
    assert!(v.zero_hit.is_empty());

    // A full history, but the latest report is a week old.
    let s = history();
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(127 * D));
    let r4 = v.rules.iter().find(|r| r.rule_id == rule_id(4)).unwrap();
    assert_eq!(r4.activity, Activity::Unknown);
}

#[test]
fn audit_only_rules_are_listed() {
    let s = history();
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(120 * D + 3_600));
    assert_eq!(v.audit_only, [rule_id(3)]);
    let r3 = v.rules.iter().find(|r| r.rule_id == rule_id(3)).unwrap();
    assert!(r3.audit_only);
    assert_eq!(r3.by_mode.get(&HitMode::Enforce), None);
}

#[test]
fn snapshots_future_reports_and_resends_are_not_counted() {
    let mut s = HitStore::new();
    let r = report(D, 0, vec![hits(1, 3, Some(D))]);
    assert!(ingest(&mut s, 1, None, HitMode::Enforce, &r, D));
    // The same report again (a resend after a lost acknowledgement).
    assert!(!ingest(&mut s, 1, None, HitMode::Enforce, &r, D));
    // A restart snapshot.
    let mut snap = report(2 * D, 0, vec![hits(1, 100, Some(D))]);
    snap.snapshot = true;
    assert!(!ingest(&mut s, 1, None, HitMode::Enforce, &snap, 2 * D));
    // From the future.
    let future = report(3 * D, 0, vec![hits(1, 100, Some(3 * D))]);
    assert!(!ingest(&mut s, 1, None, HitMode::Enforce, &future, 2 * D));
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(2 * D));
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, 3);
}

#[test]
fn counters_saturate_instead_of_overflowing() {
    let mut s = HitStore::new();
    ingest(
        &mut s,
        1,
        None,
        HitMode::Enforce,
        &report(D, 0, vec![hits(1, u64::MAX - 1, Some(D))]),
        D,
    );
    ingest(
        &mut s,
        2,
        None,
        HitMode::Enforce,
        &report(D, 0, vec![hits(1, 10, Some(D))]),
        D,
    );
    ingest(
        &mut s,
        3,
        None,
        HitMode::Audit,
        &report(D, 0, vec![hits(1, u64::MAX, Some(D))]),
        D,
    );
    assert_eq!(s.len(), 2, "one bucket per rule, hour, group and mode");
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(D + 60));
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, u64::MAX);
    assert_eq!(r1.by_mode[&HitMode::Enforce], u64::MAX);
}

#[test]
fn hourly_summaries_merge_reports_in_the_same_hour() {
    let mut s = HitStore::new();
    // Two flushes within one hour from one host, one from another hour.
    ingest(
        &mut s,
        1,
        None,
        HitMode::Enforce,
        &report(D + 60, 0, vec![hits(1, 1, Some(D))]),
        D + 60,
    );
    ingest(
        &mut s,
        1,
        None,
        HitMode::Enforce,
        &report(D + 120, 0, vec![hits(1, 2, Some(D + 100))]),
        D + 120,
    );
    ingest(
        &mut s,
        1,
        None,
        HitMode::Enforce,
        &report(D + 7_200, 0, vec![hits(1, 4, Some(D + 7_000))]),
        D + 7_200,
    );
    assert_eq!(s.len(), 2);
    let v = super::report(&s, &hygiene_doc(), &Params::default(), at(D + 7_300));
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, 7);
    assert_eq!(r1.last_hit, Some(at(D + 7_000)));
}

#[test]
fn retention_keeps_one_year() {
    let mut s = HitStore::new();
    for day in [1, 200, 400] {
        let t = day * D;
        ingest(
            &mut s,
            1,
            None,
            HitMode::Enforce,
            &report(t, 0, vec![hits(1, 1, Some(t))]),
            t,
        );
    }
    assert_eq!(s.len(), 3);
    let dropped = s.prune(at(400 * D));
    assert_eq!(dropped, 1, "day 1 is older than {RETENTION_DAYS} days");
    assert_eq!(s.len(), 2);
    let v = super::report(
        &s,
        &hygiene_doc(),
        &Params {
            window_days: 365,
            zero_hit_days: 90,
        },
        at(400 * D),
    );
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, 2);
}

#[test]
fn report_is_deterministic_and_exports_csv() {
    let a = super::report(
        &history(),
        &hygiene_doc(),
        &Params::default(),
        at(120 * D + 3_600),
    );
    let b = super::report(
        &history(),
        &hygiene_doc(),
        &Params::default(),
        at(120 * D + 3_600),
    );
    assert_eq!(
        super::super::to_json(&a).unwrap(),
        super::super::to_json(&b).unwrap()
    );
    let csv = a.csv();
    let header = csv.lines().next().unwrap();
    assert!(header.starts_with("\"rule_set_id\",\"rule_id\""));
    // Rule 1 total row, then one row per group.
    let r1 = rule_id(1).to_string();
    let rows: Vec<&str> = csv.lines().filter(|l| l.contains(&r1)).collect();
    assert_eq!(rows.len(), 3);
    assert!(rows[0].contains("\"all\",\"120\",\"60\",\"60\""));
    assert!(csv.contains("\"zero_hit\""));
}
