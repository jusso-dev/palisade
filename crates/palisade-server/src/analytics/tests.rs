use palisade_policy::lifecycle::counters::RuleHits;
use palisade_policy::model::PolicyDocument;
use serde_json::json;

use super::*;
use crate::apps::evidence::{Execution, Sighting};
use crate::apps::fixture::{Ev, Rec, at, device, ids, sha, uuid};
use crate::apps::grouping::group;

const PF: &str = r"C:\Program Files";
const H: i64 = 3_600;
const D: i64 = 86_400;

/// Now: 40 days after the fixture epoch.
fn now() -> Timestamp {
    at(40 * D)
}

fn run(ev: &mut Evidence, sha: Sha256Hex, dev: u32, secs: i64, user: &str) {
    ev.executions.push(Execution {
        device: device(dev),
        at: at(secs),
        sha256: sha,
        load: false,
        host: None,
        user: Some(user.to_owned()),
        blocked: false,
        prevented: false,
        aggregate: None,
    });
}

/// A suite (two versions) and an unsigned tool.
fn fleet() -> Evidence {
    let mut ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "2.0.0.0")
                .name("suite.exe"),
            &format!(r"{PF}\Suite\suite.exe"),
            &[1, 2, 3],
        )
        .file(
            &Rec::pe(sha(2), "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "1.0.0.0")
                .name("suite.exe"),
            &format!(r"{PF}\Suite\suite.exe"),
            &[4],
        )
        .file(
            &Rec::pe(sha(3), "exe").name("tool.exe"),
            r"C:\Tools\tool.exe",
            &[5],
        )
        .build();
    // Runs: suite v2 on 1 (today and 10 days ago), on 2 (35 days ago);
    // suite v1 on 4 (yesterday-ish); the tool never ran.
    run(&mut ev, sha(1), 1, 40 * D - H, "S-1-5-21-1");
    run(&mut ev, sha(1), 1, 30 * D, "S-1-5-21-1");
    run(&mut ev, sha(1), 2, 5 * D, "S-1-5-21-2");
    run(&mut ev, sha(2), 4, 39 * D - H, "S-1-5-21-4");
    ev
}

fn find<'a>(v: &'a [Prevalence], key: &str) -> &'a Prevalence {
    v.iter()
        .find(|p| p.key == key)
        .unwrap_or_else(|| panic!("{key}: {v:#?}"))
}

#[test]
fn prevalence_matches_the_ground_truth() {
    let ev = fleet();
    let apps = group(&ev, &[], &mut ids()).applications;
    let r = prevalence(&ev, &apps, now());
    // Sightings are first seen at the epoch (40 days ago); devices 1, 2 and
    // 4 ran something within 30 days... device 2 only 35 days ago.
    assert_eq!(r.active_devices, 2);
    let f = find(&r.files, &format!("sha256:{}", sha(1)));
    assert_eq!(f.devices_present, 3);
    assert_eq!(
        f.devices_executed,
        Windows {
            d1: 1,
            d7: 1,
            d30: 1,
            all: 2
        }
    );
    assert_eq!(f.users, 2);
    assert_eq!((f.executions_7d, f.executions_30d), (1, 2));
    assert_eq!(f.first_seen, Some(at(0)));
    assert_eq!(f.last_seen, Some(at(40 * D - H)));
    assert!(
        (f.prevalence_pct - 150.0).abs() < 1e-9,
        "{}",
        f.prevalence_pct
    );
    assert_eq!(f.rarity, Rarity::Common);
    let tool = find(&r.files, &format!("sha256:{}", sha(3)));
    assert_eq!(tool.rarity, Rarity::Singleton);
    assert_eq!(tool.devices_executed.all, 0);

    let p = find(&r.publishers, "publisher:Vendor");
    assert_eq!(p.devices_present, 4);
    assert_eq!((p.distinct_files, p.distinct_versions), (2, 2));
    let prod = find(&r.products, "product:Vendor|Suite");
    assert_eq!(prod.devices_present, 4);
    assert_eq!(
        prod.versions,
        [("1.0.0.0".to_owned(), 1), ("2.0.0.0".to_owned(), 3)].into()
    );
    let app = apps
        .iter()
        .find(|a| a.members.iter().any(|m| m.sha256 == sha(1)))
        .unwrap();
    let a = find(&r.applications, &format!("app:{}", app.id));
    assert!(a.devices_present >= 3);
    // Most prevalent first.
    assert!(
        r.files
            .windows(2)
            .all(|w| w[0].devices_present >= w[1].devices_present)
    );
}

#[test]
fn rarity_thresholds() {
    assert_eq!(Rarity::of(0), Rarity::Singleton);
    assert_eq!(Rarity::of(1), Rarity::Singleton);
    assert_eq!(Rarity::of(2), Rarity::Rare);
    assert_eq!(Rarity::of(3), Rarity::Common);
}

/// A synthetic fleet with a known spread: `n` devices, file A on every
/// device, file B on every tenth device.
#[test]
fn prevalence_on_a_synthetic_fleet() {
    let mut ev = Evidence::default();
    for d in 0..200u32 {
        run(&mut ev, sha(10), d, 39 * D, &format!("u{d}"));
        if d % 10 == 0 {
            run(&mut ev, sha(11), d, 39 * D, &format!("u{d}"));
        }
    }
    let r = prevalence(&ev, &[], now());
    assert_eq!(r.active_devices, 200);
    let a = find(&r.files, &format!("sha256:{}", sha(10)));
    assert_eq!((a.devices_present, a.users), (200, 200));
    assert!((a.prevalence_pct - 100.0).abs() < 1e-9);
    let b = find(&r.files, &format!("sha256:{}", sha(11)));
    assert_eq!(b.devices_present, 20);
    assert!((b.prevalence_pct - 10.0).abs() < 1e-9);
}

fn spread(n: u32, secs: i64) -> Evidence {
    let mut ev = Evidence::default();
    for d in 0..100u32 {
        run(&mut ev, sha(20), d, 30 * D, "u"); // 100 active devices
    }
    for d in 0..n {
        run(&mut ev, sha(21), d, secs, "u");
    }
    ev
}

#[test]
fn propagation_fires_at_the_threshold_within_the_window() {
    let p = PropagationParams::default();
    // 2% of 100 active devices is 2, below the 5-device default: 2 wins.
    let ev = spread(1, 40 * D - H);
    assert!(
        propagation(&ev, None, &p, now())
            .iter()
            .all(|x| x.sha256 != sha(21))
    );
    let ev = spread(2, 40 * D - H);
    let hits = propagation(&ev, None, &p, now());
    let x = hits.iter().find(|x| x.sha256 == sha(21)).unwrap();
    assert_eq!((x.new_devices, x.devices), (2, 2));
    assert_eq!(x.timeline.len(), 2);
    // Outside the window, nothing.
    let ev = spread(10, 38 * D);
    assert!(
        propagation(&ev, None, &p, now())
            .iter()
            .all(|x| x.sha256 != sha(21))
    );
    // A larger device threshold with percent lowered.
    let strict = PropagationParams {
        min_new_devices: 5,
        min_new_percent: 50,
        window_hours: 24,
    };
    let ev = spread(4, 40 * D - H);
    assert!(
        propagation(&ev, None, &strict, now())
            .iter()
            .all(|x| x.sha256 != sha(21))
    );
    let ev = spread(5, 40 * D - H);
    assert!(
        propagation(&ev, None, &strict, now())
            .iter()
            .any(|x| x.sha256 == sha(21))
    );
}

fn allow_policy(hash: &str) -> palisade_policy::validate::ValidatedPolicy {
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 1,
                   "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Allow", "kind": "allowlist",
            "rules": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001", "name": "ok", "object_types": ["executable"],
                "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [hash]}},
                "action": {"type": "allow"}}]}],
    });
    PolicyDocument::from_json(&v.to_string())
        .unwrap()
        .validate()
        .unwrap()
}

#[test]
fn approved_files_do_not_propagate_but_blocked_ones_do() {
    let mut ev = spread(5, 40 * D - H);
    ev.files.insert(
        sha(21),
        crate::apps::FileFacts {
            sha256: Some(sha(21)),
            kind: Some(crate::apps::FileKind::Exe),
            ..Default::default()
        },
    );
    let p = allow_policy(&sha(21).to_string());
    let e = Evaluator::new(&p).unwrap();
    let params = PropagationParams::default();
    assert!(
        propagation(&ev, Some(&e), &params, now())
            .iter()
            .all(|x| x.sha256 != sha(21))
    );
    ev.executions.last_mut().unwrap().blocked = true;
    let x = propagation(&ev, Some(&e), &params, now());
    assert!(x.iter().any(|x| x.sha256 == sha(21) && x.blocked));
}

#[test]
fn meters_count_executions_users_and_peaks() {
    let mut ev = fleet();
    run(&mut ev, sha(1), 3, 30 * D + H, "S-1-5-21-3");
    ev.executions.push(Execution {
        load: true,
        ..ev.executions[0].clone()
    });
    let apps = group(&ev, &[], &mut ids()).applications;
    let r = meter(
        &MeterTarget::Product {
            publisher: "Vendor".into(),
            product: "Suite".into(),
        },
        &ev,
        &apps,
        at(0),
        now(),
    );
    assert_eq!(r.files, [sha(1), sha(2)]);
    assert_eq!(r.executions, 5, "loads are not executions");
    assert_eq!(r.unique_users, 4);
    assert_eq!(r.peak_daily_users, 2, "day 30 had two users");
    assert_eq!(r.by_day.values().sum::<u64>(), 5);
    assert_eq!(r.by_user["S-1-5-21-1"], 2);
    let narrow = meter(
        &MeterTarget::Hash { sha256: sha(2) },
        &ev,
        &apps,
        at(0),
        now(),
    );
    assert_eq!(narrow.executions, 1);
    let window = meter(
        &MeterTarget::Hash { sha256: sha(1) },
        &ev,
        &apps,
        at(30 * D),
        at(31 * D),
    );
    assert_eq!(window.executions, 2);
    let by_name = meter(
        &MeterTarget::FileName {
            name: "SUITE.EXE".into(),
            directory: Some(format!(r"{PF}\Suite\")),
        },
        &ev,
        &apps,
        at(0),
        now(),
    );
    assert_eq!(by_name.files, [sha(1), sha(2)]);
    let elsewhere = meter(
        &MeterTarget::FileName {
            name: "suite.exe".into(),
            directory: Some(r"C:\Tools".into()),
        },
        &ev,
        &apps,
        at(0),
        now(),
    );
    assert!(elsewhere.files.is_empty());
    let app = &apps[0];
    let members: Vec<Sha256Hex> = app.members.iter().map(|m| m.sha256).collect();
    assert_eq!(
        meter(
            &MeterTarget::Application { id: app.id },
            &ev,
            &apps,
            at(0),
            now()
        )
        .files,
        members
    );
    assert!(
        meter(
            &MeterTarget::Application { id: uuid(1) },
            &ev,
            &apps,
            at(0),
            now()
        )
        .files
        .is_empty()
    );
}

#[test]
fn meter_csv_quotes_and_defuses_formulas() {
    let mut r = MeterReport::default();
    r.by_day.insert(86_400, 2);
    r.by_user.insert("=cmd|' /c calc'!A1".into(), 1);
    r.by_user.insert("a\"b".into(), 3);
    let csv = r.to_csv();
    assert!(csv.starts_with("\"dimension\",\"key\",\"executions\"\n"));
    assert!(csv.contains("\"day\",\"86400\",\"2\""));
    assert!(csv.contains("\"user\",\"'=cmd|' /c calc'!A1\",\"1\""));
    assert!(csv.contains("\"user\",\"a\"\"b\",\"3\""));
}

pub(super) fn hits(
    device_n: u32,
    at_secs: i64,
    rules: &[(u32, u64, Option<i64>)],
    snapshot: bool,
) -> DeviceHits {
    let t = |s: i64| palisade_policy::model::Timestamp(1_793_491_200 + s);
    DeviceHits {
        device: device(device_n),
        report: HitReport {
            policy_id: palisade_policy::model::PolicyId(uuid(1)),
            revision: 1,
            at: t(at_secs),
            snapshot,
            observed_since: None,
            rules: rules
                .iter()
                .map(|(r, n, last)| RuleHits {
                    rule_id: RuleId(uuid(*r)),
                    hits_total: *n,
                    hits_since_report: *n,
                    last_matched_at: last.map(t),
                    distinct_objects: 1,
                    sketch: vec![0; 1024],
                })
                .collect(),
        },
    }
}

#[test]
fn usage_merges_reports_across_devices_and_windows() {
    let reports = [
        hits(1, 39 * D, &[(1, 4, Some(39 * D))], false),
        hits(2, 20 * D, &[(1, 6, Some(20 * D))], false),
        hits(3, 0, &[(1, 100, Some(0))], false),
        hits(4, 39 * D, &[(1, 1000, Some(39 * D))], true),
    ];
    let u = usage(&reports, now());
    let r = &u[&RuleId(uuid(1))];
    assert_eq!((r.hits_7d, r.hits_30d, r.hits_90d), (4, 10, 110));
    assert_eq!(r.devices_hit, 3, "a snapshot is not a new report");
    assert_eq!(r.last_hit, Some(at(39 * D)));
}

#[test]
fn incomplete_or_ambiguous_device_history_cannot_establish_unused() {
    let doc = hygiene_doc();
    let devices = [device(1)].into();
    let mut good = hits(1, 40 * D, &[], false);
    good.report.policy_id = doc.policy.id;
    good.report.observed_since = Some(palisade_policy::model::Timestamp(good.report.at.0 - 90 * D));
    let id = doc.rule_sets[0].rules[0].id;
    let activity = |reports: &[DeviceHits]| {
        group_usage(&doc, reports.iter(), &devices, now())
            .get(&id)
            .cloned()
            .unwrap_or_default()
            .activity(90, now())
    };
    assert_eq!(activity(std::slice::from_ref(&good)), RuleActivity::Unused);
    for reason in [
        "legacy", "short", "stale", "future", "snapshot", "policy", "revision", "device", "undated",
    ] {
        let mut bad = good.clone();
        match reason {
            "legacy" => bad.report.observed_since = None,
            "short" => bad.report.observed_since.as_mut().unwrap().0 += 1,
            "stale" => {
                bad.report.at.0 -= D + 1;
                bad.report.observed_since.as_mut().unwrap().0 -= D + 1;
            }
            "future" => bad.report.at.0 += 1,
            "snapshot" => bad.report.snapshot = true,
            "policy" => bad.report.policy_id = palisade_policy::model::PolicyId(uuid(99)),
            "revision" => bad.report.revision += 1,
            "device" => bad.device = device(2),
            "undated" => bad.report.rules = hits(1, 40 * D, &[(1, 1, None)], false).report.rules,
            _ => unreachable!(),
        }
        assert_eq!(activity(&[bad]), RuleActivity::Unknown, "{reason}");
    }
    let mut conflicting = good.clone();
    conflicting.report.observed_since = None;
    for pair in [
        [good.clone(), conflicting.clone()],
        [conflicting, good.clone()],
    ] {
        assert_eq!(activity(&pair), RuleActivity::Unknown);
    }
    let mut checkpoint = good.clone();
    checkpoint.report.snapshot = true;
    assert_eq!(activity(&[good.clone(), checkpoint]), RuleActivity::Unknown);
    // An out-of-order report from an older revision does not displace the latest one.
    let mut older = good.clone();
    older.report.at.0 -= 1;
    older.report.revision = 0;
    assert_eq!(activity(&[good, older]), RuleActivity::Unused);
}

pub(super) fn hygiene_doc() -> PolicyDocument {
    let rule = |n: u32, m: serde_json::Value, extra: serde_json::Value| {
        let mut r = json!({"id": uuid(n).to_string(), "name": format!("rule {n}"),
            "object_types": ["executable"], "match": m, "action": {"type": "allow"}});
        if let (Some(o), serde_json::Value::Object(x)) = (r.as_object_mut(), extra) {
            o.extend(x);
        }
        r
    };
    let hash = |h: String| json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": [h]}});
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 1,
                   "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Allow", "kind": "allowlist",
            "rules": [
                rule(1, hash(sha(1).to_string()), json!({})),
                rule(2, hash(sha(2).to_string()), json!({})),
                rule(3, hash(sha(3).to_string()), json!({"metadata": {"review_by": "2026-11-01"}})),
                rule(4, json!({"all": [
                    {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Vendor"]}},
                    {"criterion": {"field": "meta.product_name", "operator": "equals", "values": ["Suite"]}}]}), json!({})),
                rule(5, hash(sha(9).to_string()), json!({"enabled": false})),
            ]}],
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

#[test]
fn hygiene_flags_unused_stale_and_risky_rules_and_changes_nothing() {
    let doc = hygiene_doc();
    let before = doc.clone();
    let mut usage: BTreeMap<RuleId, RuleUsage> = BTreeMap::new();
    let used = |days_ago: i64| RuleUsage {
        last_hit: Some(at(40 * D - days_ago * D)),
        hits_90d: u64::from(days_ago < 90),
        devices_hit: 1,
        coverage: Some(ObservationWindow {
            since: at(-90 * D),
            through: now(),
        }),
        ..RuleUsage::default()
    };
    usage.insert(RuleId(uuid(1)), used(1));
    usage.insert(RuleId(uuid(2)), used(120));
    usage.insert(RuleId(uuid(3)), used(1));
    usage.insert(RuleId(uuid(4)), used(1));
    let ev = fleet();
    let risky: BTreeSet<Sha256Hex> = [sha(2)].into();
    let r = hygiene(&doc, &usage, &risky, &ev, &HygieneParams::default(), now());
    assert_eq!(doc, before, "hygiene never edits the policy");
    let of = |n: u32| {
        r.rules
            .iter()
            .find(|x| x.rule_id == RuleId(uuid(n)))
            .map(|x| x.flags.clone())
    };
    assert_eq!(of(1), Some(vec![]));
    assert_eq!(of(2), Some(vec![Flag::Unused, Flag::RiskyCoverage]));
    assert_eq!(of(3), Some(vec![Flag::Stale]));
    assert_eq!(
        of(4),
        Some(vec![Flag::RiskyCoverage]),
        "the publisher and product rule also covers the risky v1 file"
    );
    assert_eq!(of(5), None, "disabled rules are not listed");
    assert_eq!(r.unused, 1);
    assert!(r.rules[0].flags.len() >= r.rules.last().unwrap().flags.len());
    let unused = r
        .rules
        .iter()
        .find(|x| x.flags.contains(&Flag::Unused))
        .unwrap();
    assert!(unused.notes.iter().any(|n| n == "last hit 120 days ago"));

    // No telemetry cannot establish inactivity.
    let r = hygiene(
        &doc,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &ev,
        &HygieneParams::default(),
        now(),
    );
    assert_eq!(r.unused, 0);
    assert!(r.rules.iter().all(|r| r.activity == RuleActivity::Unknown));
    // A shorter threshold.
    let r = hygiene(
        &doc,
        &usage,
        &BTreeSet::new(),
        &ev,
        &HygieneParams { unused_days: 1 },
        now(),
    );
    assert_eq!(r.unused, 4);
}

#[test]
fn hygiene_flags_redundant_and_over_broad_rules() {
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 1,
                   "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Allow", "kind": "allowlist",
            "rules": [
                {"id": uuid(1).to_string(), "name": "a", "object_types": ["executable"],
                 "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [sha(1).to_string()]}},
                 "action": {"type": "allow"}},
                {"id": uuid(2).to_string(), "name": "b", "object_types": ["executable"],
                 "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [sha(1).to_string()]}},
                 "action": {"type": "allow"}},
                {"id": uuid(3).to_string(), "name": "c", "object_types": ["executable"],
                 "match": {"criterion": {"field": "path.full", "operator": "equals", "values": [r"C:\Users\x\a.exe"]}},
                 "action": {"type": "allow"}},
            ]}],
    });
    let doc = PolicyDocument::from_json(&v.to_string()).unwrap();
    let r = hygiene(
        &doc,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &Evidence::default(),
        &HygieneParams::default(),
        now(),
    );
    let flags: BTreeSet<Flag> = r.rules.iter().flat_map(|x| x.flags.clone()).collect();
    assert!(flags.contains(&Flag::Redundant), "{r:#?}");
    assert!(flags.contains(&Flag::OverBroad), "{r:#?}");
}

#[test]
fn sightings_count_as_presence_without_executions() {
    let mut ev = Evidence::default();
    ev.add_sighting(
        sha(5),
        Sighting {
            device: device(1),
            path: Some(r"C:\a.exe".into()),
            user_writable: None,
            fixed_volume: None,
            first_seen: Some(at(39 * D)),
        },
    );
    let r = prevalence(&ev, &[], now());
    assert_eq!(r.active_devices, 1);
    let f = find(&r.files, &format!("sha256:{}", sha(5)));
    assert_eq!((f.devices_present, f.devices_executed.all), (1, 0));
}

/// The xtask runs this deterministic fixture at acceptance and performance sizes.
/// All counts are synthetic and every expected value is independent of the tally.
#[test]
#[ignore = "run cargo xtask analytics-fleet for the 100k-hash fixture"]
fn fleet_ground_truth_at_scale() {
    const HASHES: u32 = 100_000;
    for fleet_size in [1_000, 10_000] {
        let devices: Vec<_> = (0..fleet_size).map(device).collect();
        let mut ev = Evidence::default();
        for file in 0..HASHES {
            let mut bytes = [0; 32];
            bytes[28..].copy_from_slice(&file.to_be_bytes());
            let sha256 = Sha256Hex::from_bytes(bytes);
            // 1/2/3 distinct hosts per file, each with one run. Two event
            // windows also check 7-day, 30-day and all-time counters.
            for offset in 0..=file % 3 {
                let host = devices[((file + offset) % fleet_size) as usize];
                ev.executions.push(Execution {
                    device: host,
                    at: if offset == 0 { now() } else { at(30 * D) },
                    sha256,
                    user: Some(format!("user-{offset}")),
                    load: false,
                    host: None,
                    prevented: false,
                    blocked: false,
                    aggregate: None,
                });
            }
        }
        let started = std::time::Instant::now();
        let result = prevalence(&ev, &[], now());
        let elapsed = started.elapsed();
        assert_eq!(result.active_devices, fleet_size as usize);
        assert_eq!(result.files.len(), HASHES as usize);
        for f in &result.files {
            let file = u32::from_str_radix(&f.key[f.key.len() - 8..], 16).unwrap();
            let n = (1 + file % 3) as usize;
            assert_eq!(
                (f.devices_present, f.users, f.first_seen_device.len()),
                (n, n, n)
            );
            assert_eq!(
                f.devices_executed,
                Windows {
                    d1: 1,
                    d7: 1,
                    d30: n,
                    all: n
                }
            );
            assert_eq!((f.executions_7d, f.executions_30d), (1, n as u64));
            let expected = f64::from(1 + file % 3) * 100.0 / f64::from(fleet_size);
            assert!((f.prevalence_pct - expected).abs() < f64::EPSILON);
        }
        println!(
            "synthetic: {fleet_size} devices, {HASHES} hashes, {} executions; full prevalence calculation {elapsed:?}",
            ev.executions.len()
        );
    }
}

#[test]
fn summary_repeat_and_full_events_preserve_observed_meter_counts() {
    use crate::apps::fixture::event;
    let mut ev = Evidence::default();
    let file = json!({"hashes":{"sha256":sha(7)}, "path":"C:\\app.exe"});
    for (kind, count, start, end) in [
        ("summary", 990, 0, 300),
        ("summary", 8, 300, 310),
        ("repeat", 1, 310, 311),
    ] {
        let e = event(
            "exec.decision",
            1,
            json!({
                "file": file, "ts":at(0), "user":{"sid":"S-1-5-21-1"},
                "aggregate":{"kind":kind, "count":count, "first_seen":at(start), "last_seen":at(end),
                             "partial":true}
            }),
        );
        ev.add_event(&e);
    }
    for (action, host) in [("allowed", 1), ("blocked", 2)] {
        ev.add_event(&event(
            "exec.decision",
            host,
            json!({"file":file, "outcome":action,
            "ts":at(310), "user":{"sid":"S-1-5-21-1"}}),
        ));
    }
    let target = MeterTarget::Hash { sha256: sha(7) };
    let report = meter(&target, &ev, &[], at(0), at(312));
    assert_eq!((report.executions, report.boundary_occurrences), (1000, 0));
    assert_eq!(report.by_day.values().copied().sum::<u64>(), 1000);
    assert_eq!(report.by_user["S-1-5-21-1"], 1000);
    assert_eq!(report.by_device, [(device(1).0.to_string(), 1000)].into());
    let partial = meter(&target, &ev, &[], at(305), at(311));
    assert_eq!((partial.executions, partial.boundary_occurrences), (9, 9));
    let p = prevalence(&ev, &[], at(312));
    let f = &p.files[0];
    assert_eq!(
        (f.devices_present, f.devices_executed.all, f.executions_7d),
        (2, 1, 1000)
    );
    assert_eq!(f.first_seen_device[&device(1)], at(0));
    assert_eq!(f.last_seen, Some(at(311)));
}

#[test]
fn propagation_waits_for_the_whole_percentage_threshold() {
    let mut ev = spread(2, 40 * D - H);
    run(&mut ev, sha(20), 100, 30 * D, "u");
    let file_alert = |ev: &Evidence| {
        propagation(ev, None, &PropagationParams::default(), now())
            .into_iter()
            .find(|p| p.sha256 == sha(21))
    };
    assert!(
        file_alert(&ev).is_none(),
        "2 of 101 devices is less than 2%"
    );
    run(&mut ev, sha(21), 2, 40 * D, "u");
    assert_eq!(file_alert(&ev).unwrap().new_devices, 3);
}

#[test]
fn expired_temporary_allows_are_flagged_without_usage() {
    let mut doc = hygiene_doc();
    let at = palisade_policy::model::Timestamp(now().unix_micros().div_euclid(1_000_000));
    doc.rule_sets[0].rules[0].expires_at = Some(at);
    doc.rule_sets[0].rules[1].expires_at = Some(palisade_policy::model::Timestamp(at.0 + 1));
    let hygiene = hygiene(
        &doc,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &fleet(),
        &HygieneParams::default(),
        now(),
    );
    let expired: Vec<_> = hygiene
        .rules
        .iter()
        .filter(|r| r.flags.contains(&Flag::ExceptionAgeing))
        .map(|r| r.rule_id)
        .collect();
    assert_eq!(expired, [doc.rule_sets[0].rules[0].id]);
    assert_eq!(hygiene.unused, 0);
}

#[test]
fn new_file_first_seen_uses_tenant_history_and_identified_servers_only() {
    use crate::apps::fixture::event;
    let mut ev = Evidence::default();
    for (file, dev, os, ago) in [
        (1, 1, "Windows Server 2022", 10),
        (1, 2, "Windows 11", 20),
        (2, 1, "Windows Server 2022", 10),
        (2, 2, "Windows 11", 10),
        (3, 3, "Windows Server 2019", 10),
        (4, 1, "Windows Server 2022", 2 * D),
    ] {
        ev.add_event(&event(
            "exec.decision",
            dev,
            json!({
                "host":{"id":device(dev),"os":os},"file":{"hashes":{"sha256":sha(file)}},
                "ts":at(40*D-ago)
            }),
        ));
    }
    let hits = new_files_on_servers(&ev, &[device(1), device(2)].into(), 24, now());
    assert_eq!(
        hits,
        [NewFileFirstSeen {
            sha256: sha(2),
            at: at(40 * D - 10),
            servers: vec![device(1)]
        }]
    );
}

#[test]
fn a_shared_hash_has_independent_group_approval() {
    use crate::inbox::scan::FileDecision;
    let ev = fleet();
    let allowed = allow_policy(&sha(1).to_string());
    let different = allow_policy(&sha(3).to_string());
    let groups = [
        (device(1), uuid(1)),
        (device(2), uuid(2)),
        (device(3), uuid(3)),
    ]
    .into();
    let policies = [
        (uuid(1), Some(Evaluator::new(&allowed).unwrap())),
        (uuid(2), Some(Evaluator::new(&different).unwrap())),
        (uuid(3), None),
    ]
    .into();
    let report = prevalence_with_groups(&ev, &[], now(), &groups, &policies);
    let file = find(&report.files, &format!("sha256:{}", sha(1)));
    assert!(matches!(
        file.approval_by_group[&uuid(1)],
        FileDecision::Allowed { .. }
    ));
    assert_eq!(file.approval_by_group[&uuid(2)], FileDecision::Unhandled);
    assert_eq!(file.approval_by_group[&uuid(3)], FileDecision::Unhandled);
}
