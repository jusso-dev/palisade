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

fn policy_id() -> PolicyId {
    "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".parse().unwrap()
}

fn store() -> HitStore {
    HitStore::for_policy(policy_id())
}

fn report(secs: i64, observed_since: i64, rules: Vec<RuleHits>) -> HitReport {
    HitReport {
        policy_id: policy_id(),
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
    store
        .ingest(
            &Received {
                host: device(host),
                group: group.map(uuid),
                mode,
                report: r,
            },
            &hygiene_doc(),
            at(now),
        )
        .is_ok()
}

fn view(s: &HitStore, params: &Params, now: i64) -> HitReportView {
    super::report(s, &hygiene_doc(), params, at(now)).unwrap()
}

fn get(v: &HitReportView, n: u32) -> &RuleHitStats {
    v.rules.iter().find(|r| r.rule_id == rule_id(n)).unwrap()
}

/// 120 days of daily reports from two hosts: rule 1 hits daily, rule 2
/// last hit 100 days ago, rule 3 only in audit mode, rule 4 never.
fn history() -> HitStore {
    let mut s = store();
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
    let v = view(&s, &Params::default(), 120 * D + 3_600);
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
    let v = view(&s, &Params::default(), 120 * D + 3_600);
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
    let mut s = store();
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
    let v = view(&s, &Params::default(), 120 * D + 60);
    let r4 = v.rules.iter().find(|r| r.rule_id == rule_id(4)).unwrap();
    assert_eq!(r4.activity, Activity::Unknown);
    assert!(v.zero_hit.is_empty());

    // A full history, but the latest report is a week old.
    let s = history();
    let v = view(&s, &Params::default(), 127 * D);
    let r4 = v.rules.iter().find(|r| r.rule_id == rule_id(4)).unwrap();
    assert_eq!(r4.activity, Activity::Unknown);
}

#[test]
fn audit_only_rules_are_listed() {
    let s = history();
    let v = view(&s, &Params::default(), 120 * D + 3_600);
    assert_eq!(v.audit_only, [rule_id(3)]);
    let r3 = v.rules.iter().find(|r| r.rule_id == rule_id(3)).unwrap();
    assert!(r3.audit_only);
    assert_eq!(r3.by_mode.get(&HitMode::Enforce), None);
}

#[test]
fn snapshots_future_reports_and_resends_are_not_counted() {
    let mut s = store();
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
    let v = view(&s, &Params::default(), 2 * D);
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, 3);
}

#[test]
fn counters_saturate_instead_of_overflowing() {
    let mut s = store();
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
    let v = view(&s, &Params::default(), D + 60);
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, u64::MAX);
    assert_eq!(r1.by_mode[&HitMode::Enforce], u64::MAX);
}

#[test]
fn hourly_summaries_merge_reports_in_the_same_hour() {
    let mut s = store();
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
    let v = view(&s, &Params::default(), D + 7_300);
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, 7);
    assert_eq!(r1.last_hit, Some(at(D + 7_000)));
}

#[test]
fn retention_keeps_one_year() {
    let mut s = store();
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
    let v = view(
        &s,
        &Params {
            window_days: 365,
            zero_hit_days: 90,
        },
        400 * D,
    );
    let r1 = v.rules.iter().find(|r| r.rule_id == rule_id(1)).unwrap();
    assert_eq!(r1.hits, 2);
}

#[test]
fn report_is_deterministic_and_exports_csv() {
    let a = view(&history(), &Params::default(), 120 * D + 3_600);
    let b = view(&history(), &Params::default(), 120 * D + 3_600);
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

fn daily(s: &mut HitStore, days: core::ops::RangeInclusive<i64>, observed_since: i64) {
    for day in days {
        let t = day * D;
        assert!(ingest(
            s,
            1,
            None,
            HitMode::Enforce,
            &report(t, observed_since, vec![]),
            t,
        ));
    }
}

#[test]
fn reports_of_two_bundles_at_one_time_both_count_and_resends_do_not() {
    let mut s = store();
    let mut old = report(D, 0, vec![hits(1, 3, Some(D - 10))]);
    old.bundle_hash = Some("aa".repeat(32));
    let mut new = report(D, D, vec![hits(2, 4, Some(D - 5))]);
    new.revision = 2;
    new.bundle_hash = Some("bb".repeat(32));
    assert!(ingest(&mut s, 1, None, HitMode::Enforce, &old, D));
    assert!(ingest(&mut s, 1, None, HitMode::Enforce, &new, D));
    assert!(!ingest(&mut s, 1, None, HitMode::Enforce, &new, D));
    let v = view(&s, &Params::default(), D + 60);
    assert_eq!(get(&v, 1).hits, 3);
    assert_eq!(get(&v, 2).hits, 4);
}

#[test]
fn reports_of_another_policy_are_refused_and_queries_checked() {
    let mut s = store();
    let mut other = report(D, 0, vec![hits(1, 3, Some(D))]);
    other.policy_id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60".parse().unwrap();
    let r = s.ingest(
        &Received {
            host: device(1),
            group: None,
            mode: HitMode::Enforce,
            report: &other,
        },
        &hygiene_doc(),
        at(D),
    );
    assert_eq!(r, Err(Skipped::OtherPolicy));
    // A store of another policy cannot answer for this one.
    let foreign = HitStore::for_policy(other.policy_id);
    assert!(matches!(
        super::report(&foreign, &hygiene_doc(), &Params::default(), at(D)),
        Err(QueryError::OtherPolicy { .. })
    ));
}

#[test]
fn counter_restart_after_the_cutoff_is_unknown_not_zero_hit() {
    let mut s = store();
    // Counters from day 0 to day 118, then a restart on day 119.
    daily(&mut s, 1..=118, 0);
    daily(&mut s, 119..=120, 119 * D);
    let v = view(&s, &Params::default(), 120 * D + 60);
    assert_eq!(get(&v, 4).activity, Activity::Unknown);
    assert!(v.zero_hit.is_empty());
    // One continuous interval across the cutoff still qualifies.
    let mut s = store();
    daily(&mut s, 1..=120, 0);
    let v = view(&s, &Params::default(), 120 * D + 60);
    assert_eq!(get(&v, 4).activity, Activity::ZeroHit);
}

#[test]
fn zero_hit_needs_coverage_by_a_bundle_holding_the_rule() {
    let mut s = store();
    // 120 days of reports from revision 0, which the server's document
    // (revision 1) does not describe: its rule list is unknown.
    for day in 1..=120 {
        let t = day * D;
        let mut r = report(t, 0, vec![]);
        r.revision = 0;
        assert!(ingest(&mut s, 1, None, HitMode::Enforce, &r, t));
    }
    let v = view(&s, &Params::default(), 120 * D + 60);
    assert_eq!(get(&v, 4).activity, Activity::Unknown);
}

#[test]
fn inactivity_is_never_certified_beyond_retained_history() {
    let mut s = store();
    daily(&mut s, 1..=400, 0);
    s.prune(at(400 * D));
    let long = Params {
        window_days: 30,
        zero_hit_days: 400,
    };
    let v = view(&s, &long, 400 * D);
    assert_eq!(get(&v, 4).activity, Activity::Unknown);
    let v = view(&s, &Params::default(), 400 * D);
    assert_eq!(get(&v, 4).activity, Activity::ZeroHit);
}

#[test]
fn expired_reports_are_refused_before_marking_them_seen() {
    let mut s = store();
    let old = report(D, 0, vec![hits(1, 5, Some(D))]);
    let now = 400 * D;
    let r = s.ingest(
        &Received {
            host: device(1),
            group: None,
            mode: HitMode::Enforce,
            report: &old,
        },
        &hygiene_doc(),
        at(now),
    );
    assert_eq!(r, Err(Skipped::Expired));
    assert!(s.is_empty());
    // A late report within retention is still accepted, once.
    let late = report(now - 10 * D, 0, vec![hits(1, 2, Some(now - 10 * D))]);
    assert!(ingest(&mut s, 1, None, HitMode::Enforce, &late, now));
    assert!(!ingest(&mut s, 1, None, HitMode::Enforce, &late, now));
}

#[test]
fn expired_match_times_are_no_evidence_and_hosts_follow_retention() {
    let mut s = store();
    // A report on day 380 still carrying a day-2 match time.
    let r = report(380 * D, 0, vec![hits(1, 0, Some(2 * D))]);
    assert!(ingest(&mut s, 1, None, HitMode::Enforce, &r, 380 * D));
    let v = view(&s, &Params::default(), 380 * D + 60);
    assert_eq!(get(&v, 1).last_hit, None);
    assert_eq!(get(&v, 1).hosts, 0);
    // A recent match time in a zero-delta report is evidence.
    let r = report(381 * D, 0, vec![hits(1, 0, Some(381 * D - 60))]);
    assert!(ingest(&mut s, 2, None, HitMode::Enforce, &r, 381 * D));
    let v = view(&s, &Params::default(), 381 * D + 60);
    assert_eq!(get(&v, 1).last_hit, Some(at(381 * D - 60)));
    assert_eq!(get(&v, 1).hosts, 1);
    assert_eq!(get(&v, 1).activity, Activity::Active);
    // Pruned with its bucket's cutoff.
    s.prune(at(381 * D + 367 * D));
    let v = view(&s, &Params::default(), 381 * D + 367 * D);
    assert_eq!(get(&v, 1).hosts, 0);
}

#[test]
fn old_match_time_beats_the_flush_hour_fallback() {
    let mut s = store();
    // Daily reports; on day 120 a report counts one hit whose match was
    // on day 10, long before the zero-hit period.
    daily(&mut s, 1..=119, 0);
    let r = report(120 * D, 0, vec![hits(2, 1, Some(10 * D))]);
    assert!(ingest(&mut s, 1, None, HitMode::Enforce, &r, 120 * D));
    let v = view(&s, &Params::default(), 120 * D + 60);
    // The flush hour is recent, but the match time says the hit is old.
    assert_eq!(get(&v, 2).last_hit, Some(at(10 * D)));
    assert_eq!(get(&v, 2).activity, Activity::ZeroHit);
    // With no usable match time, the flush hour is the conservative date.
    let mut s = store();
    daily(&mut s, 1..=119, 0);
    let r = report(120 * D, 0, vec![hits(2, 1, None)]);
    assert!(ingest(&mut s, 1, None, HitMode::Enforce, &r, 120 * D));
    let v = view(&s, &Params::default(), 120 * D + 60);
    assert_eq!(get(&v, 2).activity, Activity::Active);
}

#[test]
fn enforce_match_without_a_counted_delta_is_not_audit_only() {
    let mut s = store();
    let a = report(D, 0, vec![hits(3, 5, Some(D - 60))]);
    assert!(ingest(&mut s, 1, None, HitMode::Audit, &a, D));
    let e = report(D, 0, vec![hits(3, 0, Some(D - 10))]);
    assert!(ingest(&mut s, 2, None, HitMode::Enforce, &e, D));
    let v = view(&s, &Params::default(), D + 60);
    assert!(!get(&v, 3).audit_only);
    assert!(v.audit_only.is_empty());
}

#[test]
fn a_query_before_the_latest_report_is_rejected() {
    let s = history();
    let r = super::report(&s, &hygiene_doc(), &Params::default(), at(60 * D));
    assert!(matches!(r, Err(QueryError::AsOfBeforeData { .. })));
}
