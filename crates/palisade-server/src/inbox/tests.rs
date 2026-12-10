use std::collections::BTreeSet;

use palisade_policy::evaluate::Evaluator;
use palisade_policy::model::PolicyDocument;
use palisade_proto::events::TenantId;
use serde_json::json;

use super::scan::{Coverage, FileDecision, Inputs, Scope, decide, scan};
use super::score::{Band, Signals, Weights, score};
use super::store::{GroupFilter, InboxStore, MemoryInbox, StoreError};
use super::*;
use crate::apps::evidence::Execution;
use crate::apps::fixture::{Ev, Rec, at, device, ids, sha, uuid};
use crate::apps::grouping::group;
use crate::apps::{Application, Evidence, Sighting};
use crate::recommend::guard::{Destination, Simulation};
use crate::recommend::review::store::{MemoryReview, ReviewStore, Step};
use crate::recommend::{Config, recommend};

const PF: &str = r"C:\Program Files";
const DAY_SECS: i64 = 86_400;

fn group_id() -> Uuid7 {
    uuid(0x6000_0001)
}

/// Four programs, each in its own folder and run on two devices:
/// 1 and 2 signed (products Suite1, Suite2), 3 unsigned and also seen in a
/// folder users can write, 4 unsigned.
fn evidence() -> Evidence {
    let mut b = Ev::default();
    for n in 1..=4u8 {
        let mut rec = Rec::pe(sha(n), "exe").name(&format!("p{n}.exe"));
        if n <= 2 {
            rec = rec.signed("Vendor", &format!("Suite{n}")).product(
                "Vendor",
                &format!("Suite{n}"),
                "1.0.0.0",
            );
        }
        b = b
            .file(&rec, &format!(r"{PF}\P{n}\p{n}.exe"), &[1, 2])
            .runs(sha(n), 1, 3)
            .runs(sha(n), 2, 3);
    }
    let mut ev = b.build();
    ev.add_sighting(
        sha(3),
        Sighting {
            device: device(3),
            path: Some(r"C:\Users\u\Downloads\p3.exe".into()),
            user_writable: Some(true),
            fixed_volume: Some(true),
            first_seen: Some(at(0)),
        },
    );
    ev
}

fn apps(ev: &Evidence) -> Vec<Application> {
    group(ev, &[], &mut ids()).applications
}

fn rule(id: u32, action: &str, values: &[String]) -> serde_json::Value {
    json!({"id": uuid(id).to_string(), "name": format!("r{id}"), "object_types": ["executable"],
           "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": values}},
           "action": {"type": action}})
}

/// A policy allowing `allow` and denying `deny`, by hash.
fn policy(allow: &[u8], deny: &[u8]) -> PolicyDocument {
    let hex = |v: &[u8]| v.iter().map(|n| sha(*n).to_string()).collect::<Vec<_>>();
    let mut sets = vec![];
    let mut ids = vec![];
    if !allow.is_empty() {
        ids.push(uuid(0x5e7_0001).to_string());
        sets.push(
            json!({"id": uuid(0x5e7_0001).to_string(), "name": "Allow", "kind": "allowlist",
                         "rules": [rule(0x4000_0001, "allow", &hex(allow))]}),
        );
    }
    if !deny.is_empty() {
        ids.push(uuid(0x5e7_0002).to_string());
        sets.push(
            json!({"id": uuid(0x5e7_0002).to_string(), "name": "Deny", "kind": "blocklist",
                         "rules": [rule(0x4000_0002, "deny", &hex(deny))]}),
        );
    }
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": uuid(0x9000_0001).to_string(), "name": "P", "revision": 2,
                   "mode": "enforce", "rule_sets": ids},
        "rule_sets": sets,
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

fn run_scan(ev: &Evidence, doc: Option<&PolicyDocument>, now: Timestamp) -> Scan {
    let a = apps(ev);
    let validated = doc.map(|d| d.clone().validate().unwrap());
    let e = validated.as_ref().map(|v| Evaluator::new(v).unwrap());
    let w = Weights::default();
    let inputs = Inputs {
        applications: &a,
        current: e.as_ref(),
        catalogue: None,
        propagating: &[],
        lookback: None,
        weights: &w,
    };
    scan(
        ev,
        &Scope {
            group: Some(group_id()),
            devices: None,
        },
        &inputs,
        now,
    )
}

fn has(scan: &Scan, n: u8) -> Option<&Candidate> {
    scan.candidates.iter().find(|c| c.files.contains(&sha(n)))
}

// Score.

#[test]
fn the_score_follows_the_documented_formula() {
    let w = Weights::default();
    assert_eq!(score(&Signals::default(), &w), 0);
    // 2 devices: log2(3) = 1; 6 executions: log2(7) = 2.
    let base = Signals {
        devices: 2,
        executions: 6,
        ..Signals::default()
    };
    assert_eq!(score(&base, &w), 10 + 2 * 5);
    let risky = Signals {
        unsigned: true,
        user_writable: true,
        masquerade: true,
        propagating: true,
        would_block: 1,
        ..base
    };
    assert_eq!(score(&risky, &w), 20 + 10 + 15 + 20 + 40 + 30);
    let catalogued = Signals {
        catalogue_combined: Some(9),
        review_priority: true,
        end_of_life: true,
        ..base
    };
    assert_eq!(score(&catalogued, &w), 20 + 27 + 15 + 10);
    // Low-risk credit: catalogue-matched, low rating, publisher identity.
    let low = Signals {
        catalogue_combined: Some(2),
        publisher_product: true,
        ..base
    };
    assert_eq!(score(&low, &w), 20 + 6 - 20);
    // No credit without publisher identity or for a malicious tool.
    assert_eq!(
        score(
            &Signals {
                publisher_product: false,
                ..low
            },
            &w
        ),
        26
    );
    let malicious = Signals {
        known_malicious: true,
        ..low
    };
    assert_eq!(score(&malicious, &w), 20 + 6 + 100);
    // The credit never takes the score below zero.
    let tiny = Signals {
        catalogue_combined: Some(1),
        publisher_product: true,
        ..Signals::default()
    };
    assert_eq!(score(&tiny, &w), 0);
}

#[test]
fn weights_reweight_and_are_checked() {
    let w = Weights {
        unsigned: 500,
        ..Weights::default()
    };
    let s = Signals {
        unsigned: true,
        ..Signals::default()
    };
    assert_eq!(score(&s, &w), 500);
    assert_eq!(w.band(500), Band::High);
    assert_eq!(w.band(40), Band::Medium);
    assert_eq!(w.band(39), Band::Low);
    assert!(w.check().is_ok());
    assert!(
        Weights {
            devices: 1001,
            ..Weights::default()
        }
        .check()
        .is_err()
    );
    assert!(
        Weights {
            medium_at: 90,
            high_at: 80,
            ..Weights::default()
        }
        .check()
        .is_err()
    );
    let parsed: Weights = serde_json::from_str(r#"{"unsigned": 1}"#).unwrap();
    assert_eq!(parsed.unsigned, 1);
    assert_eq!(parsed.devices, Weights::default().devices);
    assert!(serde_json::from_str::<Weights>(r#"{"nope": 1}"#).is_err());
}

// Scan and coverage.

#[test]
fn the_scan_lists_what_no_rule_handles_ranked_by_risk() {
    let ev = evidence();
    let doc = policy(&[1], &[4]);
    let s = run_scan(&ev, Some(&doc), at(DAY_SECS));
    // 1 is allowed and 4 denied: decided. 2 and 3 are not.
    assert!(has(&s, 1).is_none());
    assert!(has(&s, 4).is_none());
    let two = has(&s, 2).unwrap();
    let three = has(&s, 3).unwrap();
    assert_eq!(s.candidates.len(), 2);
    assert!(matches!(two.subject, Subject::Application { .. }));
    assert_eq!(two.devices, 2);
    assert_eq!(two.executions, 6);
    assert_eq!(two.users, 2);
    assert_eq!(two.kind, Kind::Unmanaged);
    assert!(two.signals.publisher_product);
    assert!(three.signals.unsigned && three.signals.user_writable);
    assert_eq!(three.devices, 3);
    // Unsigned in a user-writable folder ranks first.
    assert_eq!(s.candidates[0].key, three.key);
    assert!(three.score > two.score);
    let denied = s.decided.iter().find(|d| d.denied).unwrap();
    assert_eq!(denied.rules, [RuleId(uuid(0x4000_0002))]);
    let allowed = s.decided.iter().find(|d| !d.denied).unwrap();
    assert_eq!(allowed.rules, [RuleId(uuid(0x4000_0001))]);

    let c = &s.coverage;
    assert_eq!(c.group, Some(group_id()));
    assert!(c.policy);
    assert_eq!(
        (
            c.apps_detected,
            c.apps_decided,
            c.apps_denied,
            c.apps_unmanaged
        ),
        (4, 2, 1, 2)
    );
    assert!((c.coverage_pct - 50.0).abs() < 1e-9);
    assert_eq!((c.files_detected, c.files_decided), (4, 2));
    assert_eq!(c.executions, 24);
    assert_eq!(c.executions_allowed, 6);
    assert_eq!(c.executions_denied, 6);
    assert!((c.executions_covered_pct - 25.0).abs() < 1e-9);
    assert!((c.executions_decided_pct - 50.0).abs() < 1e-9);
    assert_eq!((c.devices, c.devices_decided), (2, 0));
}

#[test]
fn reported_server_os_and_enforced_blocks_are_scoped_observations() {
    let mut ev = evidence();
    let before = run_scan(&ev, None, at(DAY_SECS));
    let mut observed = crate::apps::fixture::event("agent.started", 1, json!({}));
    observed.ts = at(0);
    observed.host.os = Some(palisade_proto::events::Name::new("Windows Server 2022").unwrap());
    ev.add_event(&observed);
    ev.executions[0].blocked = true;
    ev.executions[0].prevented = true;
    let after = run_scan(&ev, None, at(DAY_SECS));
    assert_eq!(has(&after, 1).unwrap().kind, Kind::Blocked);
    let target = has(&after, 2).unwrap();
    assert!(target.signals.server_device);
    assert_eq!(
        target.score,
        has(&before, 2).unwrap().score + u64::from(Weights::default().server_device)
    );
    observed.ts = at(3 * DAY_SECS);
    observed.host.os = Some(palisade_proto::events::Name::new("Windows 11 Enterprise").unwrap());
    ev.add_event(&observed);
    assert!(!ev.is_server(device(1)));
}

#[test]
fn without_a_policy_nothing_is_decided() {
    let ev = evidence();
    let s = run_scan(&ev, None, at(DAY_SECS));
    assert_eq!(s.candidates.len(), 4);
    assert!(s.decided.is_empty());
    assert!(!s.coverage.policy);
    assert!(s.coverage.coverage_pct.abs() < 1e-9);
    assert!(s.coverage.executions_covered_pct.abs() < 1e-9);
}

#[test]
fn an_empty_scope_is_fully_covered_and_old_executions_do_not_count() {
    let s = run_scan(&Evidence::default(), None, at(0));
    assert_eq!(
        s.coverage,
        Coverage {
            group: Some(group_id()),
            coverage_pct: 100.0,
            executions_covered_pct: 100.0,
            executions_decided_pct: 100.0,
            devices_decided_pct: 100.0,
            ..Coverage::default()
        }
    );
    let ev = evidence();
    let late = run_scan(&ev, None, at(40 * DAY_SECS));
    assert_eq!(late.coverage.executions, 0);
    assert_eq!(has(&late, 1).unwrap().executions, 0);
}

#[test]
fn tenant_coverage_counts_shared_subjects_once_and_checks_each_groups_policy() {
    let ev = evidence();
    let applications = apps(&ev);
    let weights = Weights::default();
    let scan_group = |n: u32, policy: &PolicyDocument| {
        let validated = policy.clone().validate().unwrap();
        let evaluator = Evaluator::new(&validated).unwrap();
        scan(
            &ev,
            &Scope {
                group: Some(uuid(n)),
                devices: Some([device(n)].into()),
            },
            &Inputs {
                applications: &applications,
                current: Some(&evaluator),
                catalogue: None,
                propagating: &[],
                lookback: None,
                weights: &weights,
            },
            at(DAY_SECS),
        )
    };
    let mut tenant = super::tenant::TenantCoverage::default();
    tenant.include(scan_group(1, &policy(&[1, 2], &[3, 4])));
    tenant.include(scan_group(2, &policy(&[4], &[3])));
    let c = tenant.finish();
    assert_eq!(c.group, None);
    assert!(c.policy);
    assert_eq!(
        (
            c.apps_detected,
            c.apps_decided,
            c.apps_denied,
            c.apps_unmanaged
        ),
        (4, 2, 1, 2)
    );
    assert_eq!((c.files_detected, c.files_decided), (4, 2));
    assert_eq!(
        (
            c.executions,
            c.executions_decided,
            c.executions_allowed,
            c.executions_denied
        ),
        (24, 18, 9, 9)
    );
    assert_eq!((c.devices, c.devices_decided), (2, 1));
    assert!((c.coverage_pct - 50.0).abs() < 1e-9);
    assert!((c.executions_decided_pct - 75.0).abs() < 1e-9);
    assert!((c.executions_covered_pct - 37.5).abs() < 1e-9);
}

#[test]
fn a_scope_counts_only_its_devices() {
    let ev = evidence();
    let a = apps(&ev);
    let w = Weights::default();
    let inputs = Inputs {
        applications: &a,
        current: None,
        catalogue: None,
        propagating: &[],
        lookback: None,
        weights: &w,
    };
    let only = Scope {
        group: None,
        devices: Some(BTreeSet::from([device(1)])),
    };
    let s = scan(&ev, &only, &inputs, at(DAY_SECS));
    assert!(s.candidates.iter().all(|c| c.devices == 1));
    assert_eq!(s.coverage.executions, 12);
    assert!(
        !has(&s, 3).unwrap().signals.user_writable,
        "device 3 is out of scope"
    );
}

#[test]
fn a_groups_catalogue_assessment_uses_only_its_observed_application_members() {
    let mut fleet = Ev::default();
    for (n, device) in [(1, 1), (2, 2)] {
        let file = Rec::pe(sha(n), "exe")
            .signed("Vendor", "Suite")
            .product("Vendor", "Suite", "1.0.0.0");
        fleet = fleet.file(&file, &format!(r"{PF}\Suite\{n}.exe"), &[device]);
    }
    let mut evidence = fleet.build();
    let mut applications = apps(&evidence);
    assert_eq!(applications.len(), 1);
    assert_eq!(applications[0].members.len(), 2);
    super::routes::scope_evidence(&mut evidence, &mut applications, &[device(1)].into(), &[]);
    let members: Vec<_> = applications[0].members.iter().map(|m| m.sha256).collect();
    assert_eq!(members, [sha(1)]);
    assert!(
        evidence.files.contains_key(&sha(2)),
        "wider rule coverage remains checkable"
    );
    assert!(evidence.devices_of(&sha(2)).is_empty());
}

#[test]
fn discoveries_join_local_application_members_without_exposing_other_groups() {
    use palisade_proto::discovery::{Action, DiscoveryItem, DiscoverySource};

    let mut fleet = Ev::default();
    for (n, host, name) in [(1, 1, "Local"), (2, 1, "Local"), (3, 2, "Private")] {
        let file = Rec::pe(sha(n), "exe")
            .signed(name, name)
            .product(name, name, "1.0.0.0");
        fleet = fleet.file(&file, &format!(r"{PF}\{name}\{n}.exe"), &[host]);
    }
    let evidence = fleet.build();
    let applications = apps(&evidence);
    let imports = [1, 2, 3].map(|n| {
        let mut item = DiscoveryItem::new(DiscoverySource::Csv, Action::Observed);
        item.sha256 = Some(sha(n));
        item.path = Some(format!(r"C:\export\{n}.exe"));
        item
    });
    let scan = super::scan::scan_with_imports(
        &evidence,
        &Scope {
            group: Some(group_id()),
            devices: Some([device(1)].into()),
        },
        &Inputs {
            applications: &applications,
            current: None,
            catalogue: None,
            propagating: &[],
            lookback: None,
            weights: &Weights::default(),
        },
        at(DAY_SECS),
        &imports,
    );
    assert_eq!(scan.candidates.len(), 2);
    let local = has(&scan, 1).unwrap();
    assert!(matches!(local.subject, Subject::Application { .. }));
    assert_eq!(local.files, [sha(1), sha(2)]);
    assert_eq!(local.dimensions.imported.len(), 2);
    let private = has(&scan, 3).unwrap();
    assert_eq!(private.kind, Kind::ImportedDiscovery);
    assert!(matches!(private.subject, Subject::File { .. }));
    assert!(private.dimensions.publishers.is_empty());
    assert!(private.dimensions.devices.is_empty());
}

#[test]
fn files_outside_applications_fall_back_to_publisher_and_product_then_file() {
    let ev = evidence();
    let w = Weights::default();
    let inputs = Inputs {
        applications: &[],
        current: None,
        catalogue: None,
        propagating: &[],
        lookback: None,
        weights: &w,
    };
    let s = scan(&ev, &Scope::default(), &inputs, at(DAY_SECS));
    assert_eq!(
        has(&s, 1).unwrap().subject,
        Subject::Product {
            publisher: "Vendor".into(),
            product: "Suite1".into()
        }
    );
    assert_eq!(has(&s, 1).unwrap().key, "product:Vendor|Suite1");
    assert!(matches!(
        has(&s, 3).unwrap().subject,
        Subject::File { sha256, .. } if sha256 == sha(3)
    ));
}

#[test]
fn signals_from_propagation_lookback_and_masquerade_raise_the_kind_and_score() {
    let mut ev = evidence();
    ev.files.get_mut(&sha(4)).unwrap().masquerade = 80;
    ev.executions.push(Execution {
        device: device(1),
        at: at(5),
        sha256: sha(2),
        load: false,
        host: None,
        user: None,
        blocked: true,
        prevented: false,
        path: None,
        aggregate: None,
    });
    let a = apps(&ev);
    let w = Weights::default();
    let propagating = [crate::analytics::Propagating {
        sha256: sha(1),
        file_name: None,
        new_devices: 5,
        devices: 5,
        timeline: vec![],
        blocked: false,
    }];
    let report = lookback_report(sha(3));
    let inputs = Inputs {
        applications: &a,
        current: None,
        catalogue: None,
        propagating: &propagating,
        lookback: Some(&report),
        weights: &w,
    };
    let s = scan(&ev, &Scope::default(), &inputs, at(DAY_SECS));
    assert_eq!(has(&s, 1).unwrap().kind, Kind::Propagating);
    assert_eq!(has(&s, 2).unwrap().kind, Kind::WouldBlock);
    assert_eq!(has(&s, 2).unwrap().would_block, 1);
    assert_eq!(has(&s, 3).unwrap().kind, Kind::Blocked);
    assert_eq!(has(&s, 3).unwrap().would_block, 4);
    assert!(has(&s, 4).unwrap().signals.masquerade);
    assert_eq!(
        has(&s, 4).unwrap().signals.masquerade_max,
        ev.files[&sha(4)].masquerade
    );
}

fn lookback_report(blocked: Sha256Hex) -> crate::lookback::Report {
    use crate::lookback::{Item as LItem, ReadinessParams, Report, Totals};
    Report {
        policy: ("p".into(), 1),
        window: (0, 1),
        params: ReadinessParams::default(),
        totals: Totals::default(),
        by_day: std::collections::BTreeMap::new(),
        by_class: std::collections::BTreeMap::new(),
        unreplayable: 0,
        replay_mismatches: 0,
        top_items: vec![
            LItem {
                key: format!("sha256:{blocked}"),
                object_type: "executable".into(),
                publisher: None,
                path: None,
                totals: Totals {
                    events: 4,
                    would_block: 3,
                    blocked: 1,
                },
                devices: 1,
                first_seen: 0,
                last_seen: 1,
                rule_id: None,
                simulated: true,
                decision_trace_ref: None,
                rule_ids: vec![],
                mode_source: None,
            },
            LItem {
                key: "path:c:\\x.exe".into(),
                object_type: "executable".into(),
                publisher: None,
                path: None,
                totals: Totals::default(),
                devices: 1,
                first_seen: 0,
                last_seen: 1,
                rule_id: None,
                simulated: false,
                decision_trace_ref: None,
                rule_ids: vec![],
                mode_source: None,
            },
        ],
        by_publisher: vec![],
        by_directory: vec![],
        devices: vec![],
        devices_without_events: vec![],
        devices_ready: 0,
        devices_insufficient_data: 0,
        ready_share: 0.0,
        coverage: 0.0,
        inbox_coverage: None,
        candidate: None,
        unsimulatable_rules: vec![],
    }
}

#[test]
fn a_path_rule_decides_a_file_only_where_its_path_is_safe() {
    let ev = evidence();
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": uuid(0x9000_0001).to_string(), "name": "P", "revision": 2,
                   "mode": "enforce", "rule_sets": [uuid(0x5e7_0001).to_string()]},
        "rule_sets": [{"id": uuid(0x5e7_0001).to_string(), "name": "Allow", "kind": "allowlist",
            "rules": [{"id": uuid(0x4000_0003).to_string(), "name": "by path",
                "object_types": ["executable"],
                "match": {"criterion": {"field": "path.full", "operator": "wildcard",
                                        "values": [r"C:\Program Files\**"]}},
                "action": {"type": "allow"}}]}],
    });
    let doc = PolicyDocument::from_json(&v.to_string()).unwrap();
    let validated = doc.validate().unwrap();
    let e = Evaluator::new(&validated).unwrap();
    let decision = |n: u8| decide(Some(&e), &ev.files[&sha(n)], &ev.sightings[&sha(n)]);
    assert_eq!(
        decision(1),
        FileDecision::Allowed {
            rule: RuleId(uuid(0x4000_0003))
        }
    );
    // 3 is also in a user-writable folder: not claimed.
    assert_eq!(decision(3), FileDecision::Unhandled);
    // No sightings: no path to check.
    assert_eq!(
        decide(Some(&e), &ev.files[&sha(1)], &[]),
        FileDecision::Unhandled
    );
    // A safe place the rule does not name: not decided everywhere.
    let mut two = ev.sightings[&sha(2)].clone();
    two.push(Sighting {
        device: device(4),
        path: Some(r"D:\Apps\p2.exe".into()),
        user_writable: Some(false),
        fixed_volume: Some(true),
        first_seen: None,
    });
    assert_eq!(
        decide(Some(&e), &ev.files[&sha(2)], &two),
        FileDecision::Unhandled
    );
    assert_eq!(
        decide(None, &ev.files[&sha(1)], &[]),
        FileDecision::Unhandled
    );
}

// Refresh.

/// Item IDs that never repeat across calls, as fresh random IDs would not.
fn item_ids() -> impl FnMut() -> Uuid7 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0x0100_0000);
    || uuid(NEXT.fetch_add(1, Ordering::Relaxed))
}

fn refreshed(existing: &[Item], scan: &Scan, now: Timestamp) -> Refresh {
    refresh(
        existing,
        scan,
        &[],
        Some(group_id()),
        &Escalation::default(),
        now,
        &mut item_ids(),
    )
}

/// The changes a refresh makes to `existing` only, leaving out the
/// subjects it opens.
fn changed(r: Refresh, existing: &[Item]) -> Vec<Item> {
    r.items
        .into_iter()
        .filter(|i| existing.iter().any(|e| e.id == i.id))
        .collect()
}

/// Applies a refresh to a list of items, as a store would.
fn merge(items: &mut Vec<Item>, r: &Refresh) {
    for n in &r.items {
        match items.iter_mut().find(|i| i.id == n.id) {
            Some(i) => *i = n.clone(),
            None => items.push(n.clone()),
        }
    }
}

#[test]
fn refresh_opens_resolves_and_leaves_unchanged_items_alone() {
    let ev = evidence();
    let now = at(DAY_SECS);
    let first = run_scan(&ev, Some(&policy(&[1], &[4])), now);
    let r = refreshed(&[], &first, now);
    assert_eq!(r.items.len(), 2);
    assert!(r.items.iter().all(|i| i.status == Status::Open));
    assert!(r.entries.iter().all(|e| e.action == Action::Opened));
    let mut items = r.items.clone();
    // The same scan again changes nothing.
    assert_eq!(refreshed(&items, &first, now), Refresh::default());

    // A new policy allows 2 and denies 3.
    let later = at(2 * DAY_SECS);
    let second = run_scan(&ev, Some(&policy(&[1, 2], &[3, 4])), later);
    let r = refreshed(&items, &second, later);
    merge(&mut items, &r);
    let two = items
        .iter()
        .find(|i| i.key == has(&first, 2).unwrap().key)
        .unwrap();
    assert_eq!(two.status, Status::Resolved);
    assert_eq!(
        two.resolution,
        Some(Resolution::CoveredByRule {
            rules: vec![RuleId(uuid(0x4000_0001))]
        })
    );
    assert!(two.files.is_empty());
    let three = items
        .iter()
        .find(|i| i.key == has(&first, 3).unwrap().key)
        .unwrap();
    assert_eq!(
        three.resolution,
        Some(Resolution::Denied {
            rules: vec![RuleId(uuid(0x4000_0002))]
        })
    );
    assert_eq!(second.coverage.apps_unmanaged, 0);
    assert!((second.coverage.coverage_pct - 100.0).abs() < 1e-9);

    // The policy loses the allow for 2: it reopens.
    let third = run_scan(&ev, Some(&policy(&[1], &[3, 4])), later);
    let r = refreshed(&items, &third, later);
    let reopened = r.items.iter().find(|i| i.key == two.key).unwrap();
    assert_eq!(reopened.status, Status::Open);
    assert_eq!(reopened.resolution, None);
    assert!(matches!(r.entries[0].action, Action::Reopened { .. }));

    // Files gone from the scope resolve as gone.
    let r = refreshed(&items, &run_scan(&Evidence::default(), None, later), later);
    assert!(r.items.iter().all(|i| {
        i.status == Status::Resolved && (i.resolution == Some(Resolution::Gone) || i.key != two.key)
    }));
}

#[test]
fn untriaged_items_escalate_once_by_band() {
    let ev = evidence();
    let s = run_scan(&ev, None, at(DAY_SECS));
    let mut items = refreshed(&[], &s, at(0)).items;
    let e = Escalation {
        high_days: 1,
        medium_days: 2,
        low_days: 3,
    };
    let go = |items: &[Item], days: i64| {
        refresh(
            items,
            &s,
            &[],
            Some(group_id()),
            &e,
            at(days * DAY_SECS),
            &mut ids(),
        )
    };
    let bands: Vec<Band> = items.iter().map(|i| i.band).collect();
    let after = |days: i64| {
        bands
            .iter()
            .filter(|b| i64::from(e.days(**b)) <= days)
            .count()
    };
    let r = go(&items, 1);
    assert_eq!(r.items.len(), after(1));
    merge(&mut items, &r);
    let r = go(&items, 3);
    assert_eq!(r.items.len(), after(3) - after(1), "once per opening");
    merge(&mut items, &r);
    assert!(items.iter().all(|i| i.escalated_at.is_some()));
    assert!(go(&items, 10).items.is_empty());
    // Ranked: escalated open items first, by score.
    let mut ranked = items.clone();
    ranked.get_mut(0).unwrap().escalated_at = None;
    let first = ranked[0].key.clone();
    rank(&mut ranked);
    assert_eq!(ranked.last().unwrap().key, first);
    assert!(ranked.windows(2).take(2).all(|w| w[0].score >= w[1].score));
    // Thresholds are checked.
    assert!(e.check().is_ok());
    assert!(Escalation { high_days: 0, ..e }.check().is_err());
    assert!(Escalation { high_days: 5, ..e }.check().is_err());
}

#[test]
fn snoozes_and_ignores_end_and_ignores_reopen_on_change() {
    let ev = evidence();
    let now = at(DAY_SECS);
    let s = run_scan(&ev, None, now);
    let items = refreshed(&[], &s, now).items;
    let mut snoozed = items[0].clone();
    act(
        &mut snoozed,
        Triage::Snooze {
            until: at(3 * DAY_SECS),
        },
        "ann",
        None,
        now,
    )
    .unwrap();
    let mut ignored = items[1].clone();
    act(
        &mut ignored,
        Triage::Ignore {
            until: Some(at(10 * DAY_SECS)),
            reopen_on_change: true,
        },
        "ann",
        Some("a lab tool"),
        now,
    )
    .unwrap();
    let mut forever = items[2].clone();
    act(
        &mut forever,
        Triage::Ignore {
            until: Some(at(10 * DAY_SECS)),
            reopen_on_change: false,
        },
        "ann",
        Some("known"),
        now,
    )
    .unwrap();
    let stored = vec![snoozed.clone(), ignored.clone(), forever.clone()];
    // Before the dates, nothing changes.
    assert!(changed(refreshed(&stored, &s, at(2 * DAY_SECS)), &stored).is_empty());
    // After the snooze, it reopens.
    let r = changed(refreshed(&stored, &s, at(4 * DAY_SECS)), &stored);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].id, snoozed.id);
    assert_eq!(r[0].status, Status::Open);
    assert_eq!(r[0].opened_at, at(4 * DAY_SECS));
    // A new device: the ignore that asked to reopen does; the other not.
    let mut more = ev.clone();
    for n in 1..=4u8 {
        more.executions.push(Execution {
            device: device(9),
            at: at(5),
            sha256: sha(n),
            load: false,
            host: None,
            user: None,
            blocked: false,
            prevented: false,
            path: None,
            aggregate: None,
        });
    }
    let s2 = run_scan(&more, None, now);
    let r = refreshed(&stored[1..], &s2, at(2 * DAY_SECS));
    let back = r.items.iter().find(|i| i.id == ignored.id).unwrap();
    assert_eq!(back.status, Status::Open);
    assert_eq!(back.ignore, None);
    assert_eq!(
        r.items.iter().find(|i| i.id == forever.id).unwrap().status,
        Status::Ignored,
        "its counts are refreshed but it stays ignored"
    );
    // Every ignore expires.
    let r = changed(refreshed(&stored[2..], &s, at(11 * DAY_SECS)), &stored[2..]);
    assert_eq!(r[0].status, Status::Open);
}

// Triage actions.

#[test]
fn triage_actions_are_attributed_and_checked() {
    let ev = evidence();
    let now = at(DAY_SECS);
    let s = run_scan(&ev, None, now);
    let item = refreshed(&[], &s, now).items.remove(0);

    let mut i = item.clone();
    let e = act(
        &mut i,
        Triage::Assign {
            to: Some(" bob ".into()),
        },
        "ann",
        None,
        now,
    )
    .unwrap();
    assert_eq!(i.assignee.as_deref(), Some("bob"));
    assert_eq!(e.actor, "ann");
    assert_eq!(e.from, Some(Status::Open));
    assert_eq!(e.to, Status::Open);
    act(&mut i, Triage::Assign { to: None }, "ann", None, now).unwrap();
    assert_eq!(i.assignee, None);

    let mut i = item.clone();
    let until = at(5 * DAY_SECS);
    let ignore = Triage::Ignore {
        until: Some(until),
        reopen_on_change: true,
    };
    // A reason is required, and the date must be ahead but not too far.
    assert_eq!(
        act(&mut i, ignore.clone(), "ann", None, now),
        Err(TriageError::Reason)
    );
    assert!(matches!(
        act(
            &mut i,
            Triage::Ignore {
                until: Some(now),
                reopen_on_change: true
            },
            "ann",
            Some("x"),
            now
        ),
        Err(TriageError::Until(_))
    ));
    assert!(matches!(
        act(
            &mut i,
            Triage::Ignore {
                until: Some(at(400 * DAY_SECS)),
                reopen_on_change: true
            },
            "ann",
            Some("x"),
            now
        ),
        Err(TriageError::Until(_))
    ));
    assert!(matches!(
        act(
            &mut i,
            Triage::Snooze {
                until: at(100 * DAY_SECS)
            },
            "ann",
            None,
            now
        ),
        Err(TriageError::Until(_))
    ));
    assert_eq!(i, item, "refused actions change nothing");
    // Reserved and empty actors.
    for bad in ["", "  ", "auto", "Engine", "a\nb"] {
        assert_eq!(
            act(&mut i, Triage::Reopen, bad, None, now),
            Err(TriageError::Actor)
        );
    }
    let e = act(&mut i, ignore, "ann", Some(" lab tool "), now).unwrap();
    assert_eq!(e.reason.as_deref(), Some("lab tool"));
    assert_eq!(i.status, Status::Ignored);
    assert_eq!(i.ignore.as_ref().unwrap().files_at, item.files);
    // Snoozing an ignored item is refused; reopening works.
    assert!(matches!(
        act(&mut i, Triage::Snooze { until }, "ann", None, now),
        Err(TriageError::Transition { .. })
    ));
    act(&mut i, Triage::Reopen, "ann", None, at(2 * DAY_SECS)).unwrap();
    assert_eq!(i.status, Status::Open);
    assert_eq!(i.opened_at, at(2 * DAY_SECS));
    // Reopening an open item is refused.
    assert!(matches!(
        act(&mut i, Triage::Reopen, "ann", None, now),
        Err(TriageError::Transition { .. })
    ));
    // A resolved item takes no action.
    let mut done = item.clone();
    done.status = Status::Resolved;
    assert!(matches!(
        act(&mut done, Triage::Assign { to: None }, "ann", None, now),
        Err(TriageError::Transition { .. })
    ));
    assert!(TriageError::Reason.to_string().contains("reason"));
}

#[test]
fn triage_bodies_parse_with_defaults() {
    let t: Triage =
        serde_json::from_value(json!({"type": "ignore", "until": "2026-12-01T00:00:00.000000Z"}))
            .unwrap();
    assert!(matches!(
        t,
        Triage::Ignore {
            reopen_on_change: true,
            ..
        }
    ));
    assert!(
        serde_json::from_value::<Triage>(
            json!({"type": "snooze", "until": "2026-12-01T00:00:00.000000Z", "x": 1})
        )
        .is_err()
    );
}

fn review_items(ev: &Evidence, apps: &[Application]) -> Vec<review::Item> {
    let recs = recommend(ev, apps, None, &Config::default(), at(0), &mut ids()).recommendations;
    let checked: Vec<review::Checked<'_>> = recs
        .iter()
        .map(|r| review::Checked {
            recommendation: r,
            guardrails: vec![],
            simulation: Some(Simulation {
                events: 6,
                newly_allowed: 6,
                ..Simulation::default()
            }),
            destination: Destination {
                group: Some(group_id()),
                allowlist: None,
                global: false,
                devices: 2,
            },
        })
        .collect();
    review::intake(&[], &checked, uuid(900), at(10), &mut ids()).items
}

#[test]
fn approval_goes_through_review_and_needs_full_coverage() {
    let ev = evidence();
    let a = apps(&ev);
    let now = at(DAY_SECS);
    let s = run_scan(&ev, None, now);
    let items = refreshed(&[], &s, now).items;
    let reviews = review_items(&ev, &a);
    let target = items.iter().find(|i| i.files == [sha(2)]).unwrap().clone();
    let covering: Vec<review::Item> = reviews
        .iter()
        .filter(|r| r.files.contains(&sha(2)))
        .cloned()
        .collect();
    assert!(!covering.is_empty());

    // Nothing linked: refused.
    let mut i = target.clone();
    assert!(matches!(
        approve(&mut i, &[], "ann", None, now),
        Err(TriageError::Uncovered(_))
    ));
    // Review items for other files: refused, naming the uncovered file.
    let other: Vec<review::Item> = reviews
        .iter()
        .filter(|r| !r.files.contains(&sha(2)))
        .cloned()
        .collect();
    assert_eq!(
        approve(&mut i, &other, "ann", None, now),
        Err(TriageError::Uncovered(vec![sha(2)]))
    );
    // A declined review item does not count.
    let mut rejected = covering.clone();
    for r in &mut rejected {
        r.status = review::Status::Rejected;
    }
    assert!(approve(&mut i, &rejected, "ann", None, now).is_err());
    assert_eq!(i, target);

    let e = approve(&mut i, &covering, "ann", Some("needed"), now).unwrap();
    assert_eq!(i.status, Status::AwaitingPolicy);
    let linked: Vec<Uuid7> = covering.iter().map(|r| r.id).collect();
    assert_eq!(
        i.decision,
        Some(Decision::Approve {
            review_items: linked.clone()
        })
    );
    assert_eq!(
        e.action,
        Action::Approve {
            review_items: linked
        }
    );
    // Approving twice is refused.
    assert!(matches!(
        approve(&mut i, &covering, "ann", None, now),
        Err(TriageError::Transition { .. })
    ));

    // The review still in progress: nothing changes on refresh.
    let mine = std::slice::from_ref(&i);
    let r = refresh(
        mine,
        &s,
        &reviews,
        Some(group_id()),
        &Escalation::default(),
        now,
        &mut ids(),
    );
    assert!(changed(r, mine).is_empty());
    // The review rejects it: the item reopens.
    let mut declined = reviews.clone();
    for r in &mut declined {
        r.status = review::Status::Rejected;
    }
    let r = changed(
        refresh(
            mine,
            &s,
            &declined,
            Some(group_id()),
            &Escalation::default(),
            now,
            &mut ids(),
        ),
        mine,
    );
    assert_eq!(r[0].status, Status::Open);
    assert_eq!(r[0].decision, None);
    // Lost review items too.
    let r = changed(refreshed(mine, &s, now), mine);
    assert_eq!(r[0].status, Status::Open);
}

#[test]
fn a_known_malicious_item_is_never_approved() {
    let ev = evidence();
    let now = at(DAY_SECS);
    let s = run_scan(&ev, None, now);
    let mut i = refreshed(&[], &s, now).items.remove(0);
    i.catalogue = Some(CatalogueView {
        entry: "bad".into(),
        name: "Bad".into(),
        category: Category::KnownMalicious,
        combined: Some(10),
        review_priority: true,
        end_of_life: false,
        known_malicious: true,
        version_risks: vec![],
    });
    let reviews = review_items(&ev, &apps(&ev));
    assert_eq!(
        approve(&mut i, &reviews, "ann", None, now),
        Err(TriageError::Malicious)
    );
}

#[test]
fn deny_drafts_validated_rules_and_never_publishes() {
    let ev = evidence();
    let now = at(DAY_SECS);
    let s = run_scan(&ev, None, now);
    let mut i = refreshed(&[], &s, now)
        .items
        .into_iter()
        .find(|i| i.files == [sha(3)])
        .unwrap();
    let before = i.clone();
    assert_eq!(
        deny(&mut i, &ev.files, "ann", None, now, &mut ids()),
        Err(TriageError::Reason)
    );
    // An unknown file kind: no draft.
    assert!(matches!(
        deny(
            &mut i,
            &std::collections::BTreeMap::new(),
            "ann",
            Some("x"),
            now,
            &mut ids()
        ),
        Err(TriageError::Draft(_))
    ));
    assert_eq!(i, before);
    let e = deny(
        &mut i,
        &ev.files,
        "ann",
        Some("not wanted"),
        now,
        &mut ids(),
    )
    .unwrap();
    assert_eq!(i.status, Status::AwaitingPolicy);
    let Some(Decision::Deny { rules }) = &i.decision else {
        panic!("a deny decision");
    };
    assert_eq!(rules.len(), 1);
    assert_eq!(
        rules[0].action.kind(),
        palisade_policy::model::ActionKind::Deny
    );
    assert_eq!(
        e.action,
        Action::Deny {
            rules: vec![rules[0].id]
        }
    );
    assert!(
        rules[0]
            .metadata
            .justification
            .as_deref()
            .unwrap()
            .contains("not wanted")
    );
    // Waiting for the policy: unchanged until a rule decides it.
    let mine = std::slice::from_ref(&i);
    assert!(changed(refreshed(mine, &s, now), mine).is_empty());
    // New files appear: the drafts no longer cover it, it reopens.
    let mut grown = s.clone();
    grown
        .candidates
        .iter_mut()
        .find(|c| c.key == i.key)
        .unwrap()
        .files
        .push(sha(9));
    assert_eq!(
        changed(refreshed(mine, &grown, now), mine)[0].status,
        Status::Open
    );
    // A resolved item cannot be denied.
    let mut done = before;
    done.status = Status::Resolved;
    assert!(matches!(
        deny(&mut done, &ev.files, "ann", Some("x"), now, &mut ids()),
        Err(TriageError::Transition { .. })
    ));
}

// Store.

fn tenant(n: u32) -> TenantId {
    TenantId(uuid(0x7e00_0000 + n))
}

#[tokio::test]
async fn the_memory_store_keeps_tenants_apart_and_refuses_stale_writes() {
    let store = MemoryInbox::default();
    let ev = evidence();
    let now = at(DAY_SECS);
    let r = refreshed(&[], &run_scan(&ev, None, now), now);
    let saved = store
        .commit(tenant(1), r.items.clone(), r.entries.clone())
        .await
        .unwrap();
    assert!(saved.iter().all(|i| i.revision == 1));
    assert_eq!(
        store
            .items(tenant(1), GroupFilter::Is(Some(group_id())))
            .await
            .unwrap()
            .len(),
        4
    );
    assert!(
        store
            .items(tenant(1), GroupFilter::Is(None))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .items(tenant(1), GroupFilter::Any)
            .await
            .unwrap()
            .len(),
        4
    );
    assert!(
        store
            .items(tenant(2), GroupFilter::Any)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.item(tenant(2), saved[0].id).await.unwrap(), None);
    assert_eq!(
        store.history(tenant(1), saved[0].id).await.unwrap().len(),
        1
    );
    assert!(
        store
            .history(tenant(2), saved[0].id)
            .await
            .unwrap()
            .is_empty()
    );
    // A stale write loses.
    assert_eq!(
        store
            .commit(tenant(1), vec![r.items[0].clone()], vec![])
            .await,
        Err(StoreError::Stale(r.items[0].id))
    );
    // A second item with a taken key loses.
    let mut dup = r.items[0].clone();
    dup.id = uuid(77);
    dup.revision = 0;
    assert_eq!(
        store.commit(tenant(1), vec![dup], vec![]).await,
        Err(StoreError::Stale(uuid(77)))
    );
    // A fresh read saves.
    let mut i = store.item(tenant(1), saved[0].id).await.unwrap().unwrap();
    let e = act(
        &mut i,
        Triage::Assign {
            to: Some("bob".into()),
        },
        "ann",
        None,
        now,
    )
    .unwrap();
    let again = store.commit(tenant(1), vec![i], vec![e]).await.unwrap();
    assert_eq!(again[0].revision, 2);
    assert_eq!(
        store.history(tenant(1), saved[0].id).await.unwrap().len(),
        2
    );
    assert!(StoreError::Stale(uuid(1)).to_string().contains("changed"));
}

// The issue's scenario: learning → inbox → bulk resolve → coverage 100%.

#[tokio::test]
async fn bulk_approval_through_review_drives_coverage_to_100_percent() {
    let mut observations = Ev::default();
    let mut events = Vec::new();
    for n in 1..=50u8 {
        let name = format!("Application {n}");
        let vendor = format!("Vendor {n}");
        let file = format!("application{n}.exe");
        let path = format!(r"{PF}\App{n}\{file}");
        let rec = Rec::pe(sha(n), "exe")
            .name(&file)
            .signed(&vendor, &name)
            .product(&vendor, &name, "1.0.0.0");
        observations = observations.file(&rec, &path, &[1, 2]);
        for dev in [1u32, 2] {
            observations = observations.runs(sha(n), dev, 3);
            events.push(crate::apps::fixture::event("exec.decision", dev, json!({
                "event_id": uuid(0x0e00_0000 + u32::from(n) * 2 + dev).to_string(),
                "file": {"path_normalised":path,"hashes":{"sha256":sha(n)},
                         "device_type":"fixed","user_writable_location":false,
                         "signers":[{"publisher":vendor,"chain_valid":true}],
                         "version_info":{"product_name":name,"original_filename":file,"file_version":"1.0.0.0"}}
            })));
        }
    }
    let mut ev = observations.build();
    for execution in &mut ev.executions {
        if execution.device == device(2) {
            execution.at = at(3 * DAY_SECS);
        }
    }
    let a = apps(&ev);
    let now = at(4 * DAY_SECS);
    let published = policy(&[], &[]);
    let inbox = MemoryInbox::default();
    let reviews = MemoryReview::default();
    let t = tenant(1);

    // Each product appears once despite its sightings on two devices.
    let s = run_scan(&ev, Some(&published), now);
    assert_eq!(s.coverage.apps_unmanaged, 50);
    assert_eq!(s.candidates.len(), 50);
    assert!(s.candidates.windows(2).all(|w| w[0].score >= w[1].score));
    let r = refreshed(&[], &s, now);
    inbox.commit(t, r.items, r.entries).await.unwrap();

    // Recommendations for the inbox's files go into review (#75).
    let validated = published.clone().validate().unwrap();
    let e = Evaluator::new(&validated).unwrap();
    let recs = recommend(&ev, &a, Some(&e), &Config::default(), now, &mut ids()).recommendations;
    let destination = Destination {
        group: Some(group_id()),
        allowlist: None,
        global: false,
        devices: 2,
    };
    let settings = crate::recommend::guard::Settings::default();
    let checked: Vec<review::Checked<'_>> = recs
        .iter()
        .map(|rec| {
            let files = rec.evidence.files.iter().copied().collect();
            let simulation = crate::recommend::guard::simulate(
                &validated,
                &rec.chosen.rules,
                &files,
                &events,
                &mut ids(),
            )
            .unwrap();
            let context = crate::recommend::guard::Context {
                evidence: &ev,
                current: Some(&e),
                destination: &destination,
                simulation: Some(&simulation),
                catalogue: None,
                malicious_files: None,
                provenance: None,
                reference_baseline: None,
                reputation: None,
            };
            let guardrails = crate::recommend::guard::check(rec, &context, &settings);
            assert!(guardrails.is_empty(), "{guardrails:?}");
            review::Checked {
                recommendation: rec,
                guardrails,
                simulation: Some(simulation),
                destination: destination.clone(),
            }
        })
        .collect();
    let intake = review::intake(&[], &checked, uuid(900), now, &mut ids());
    reviews
        .commit(
            t,
            Step {
                items: intake.items,
                entries: intake.entries,
                ..Step::default()
            },
        )
        .await
        .unwrap();
    let in_review = reviews.items(t, &[]).await.unwrap();

    // Bulk approve every open item in the inbox.
    let open = inbox.items(t, GroupFilter::Any).await.unwrap();
    for mut item in open {
        let mine: Vec<review::Item> = in_review
            .iter()
            .filter(|r| r.files.iter().any(|f| item.files.contains(f)))
            .cloned()
            .collect();
        let e = approve(&mut item, &mine, "ann", None, now).unwrap();
        inbox.commit(t, vec![item], vec![e]).await.unwrap();
    }
    // Nothing is in a policy yet: a refresh keeps them waiting.
    let waiting = inbox.items(t, GroupFilter::Any).await.unwrap();
    assert!(waiting.iter().all(|i| i.status == Status::AwaitingPolicy));
    let r = refresh(
        &waiting,
        &run_scan(&ev, Some(&published), now),
        &in_review,
        Some(group_id()),
        &Escalation::default(),
        now,
        &mut ids(),
    );
    assert!(r.items.is_empty());

    // Review approves and applies them: one policy draft, published.
    let mut approved = Vec::new();
    for mut r in in_review {
        review::act(&mut r, review::Action::Approve, "bob", None, now).unwrap();
        approved.push(r);
    }
    let (record, _) = review::apply(&published, &mut approved, "bob", now, &mut ids()).unwrap();
    let next = record.change.document;
    assert_eq!(next.policy.revision, published.policy.revision + 1);

    // The inbox resolves every item, and coverage reaches 100%.
    let s = run_scan(&ev, Some(&next), now);
    assert_eq!(s.coverage.apps_unmanaged, 0);
    assert!((s.coverage.coverage_pct - 100.0).abs() < 1e-9);
    assert_eq!(s.coverage.devices_decided, 2);
    let r = refresh(
        &waiting,
        &s,
        &approved,
        Some(group_id()),
        &Escalation::default(),
        now,
        &mut ids(),
    );
    assert_eq!(r.items.len(), 50);
    assert!(
        r.items
            .iter()
            .all(|i| matches!(i.resolution, Some(Resolution::CoveredByRule { .. })))
    );
    inbox.commit(t, r.items, r.entries).await.unwrap();
    let history = inbox.history(t, waiting[0].id).await.unwrap();
    let actions: Vec<&Action> = history.iter().map(|e| &e.action).collect();
    assert!(matches!(
        actions[..],
        [
            Action::Opened,
            Action::Approve { .. },
            Action::Resolved { .. }
        ]
    ));
}

#[test]
fn explicit_identity_selection_preserves_inventory_only_evidence() {
    let mut ev = evidence();
    ev.executions.clear();
    let a = apps(&ev);
    let now = at(DAY_SECS);
    let base = policy(&[], &[]).validate().unwrap();
    let evaluator = Evaluator::new(&base).unwrap();
    let default_run = recommend(
        &ev,
        &a,
        Some(&evaluator),
        &Config::default(),
        now,
        &mut ids(),
    );
    assert!(default_run.recommendations.is_empty());
    for identity in [
        crate::recommend::Identity::Hash,
        crate::recommend::Identity::PublisherProduct,
    ] {
        let config = Config {
            selected: Some([sha(1)].into()),
            allowed: [identity].into(),
            ..Config::default()
        };
        let report = recommend(&ev, &a, Some(&evaluator), &config, now, &mut ids());
        assert_eq!(report.recommendations.len(), 1);
        let rec = &report.recommendations[0];
        assert_eq!(rec.chosen.identity, identity);
        assert_eq!(rec.evidence.files, vec![sha(1)]);
        assert_eq!(rec.evidence.executions, 0);
        assert!(!rec.evidence.asserted);
    }
}

#[test]
fn views_keep_ranked_item_ids_and_use_only_observed_dimensions() {
    let now = at(DAY_SECS);
    let ev = evidence();
    let scan = run_scan(&ev, None, now);
    let items = refreshed(&[], &scan, now).items;
    let filter = views::Filters::parse(Some(
        "view=device&kind=unmanaged&status=open&signed=true&publisher=Vendor",
    ))
    .unwrap();
    let matching: Vec<_> = items
        .iter()
        .filter(|i| filter.matches(i))
        .cloned()
        .collect();
    assert_eq!(matching.len(), 2);
    let view = filter.response(matching);
    assert_eq!(
        view["groups"][device(1).0.to_string()]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        view["groups"][device(2).0.to_string()]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(view["groups"].get(device(3).0.to_string()).is_none());
    let filter = views::Filters::parse(Some("location=user_profile&signed=false")).unwrap();
    assert_eq!(items.iter().filter(|i| filter.matches(i)).count(), 1);
    // Historical rows predate signature observations. Neither value of the risk flag
    // proves presence or absence, even if other dimensions were already recorded.
    for unsigned_risk in [true, false] {
        let mut legacy = serde_json::to_value(&items[0]).unwrap();
        legacy["signals"]["unsigned"] = json!(unsigned_risk);
        legacy["dimensions"]
            .as_object_mut()
            .unwrap()
            .remove("signatures");
        let item: Item = serde_json::from_value(legacy).unwrap();
        for query in ["signed=true", "signed=false"] {
            assert!(!views::Filters::parse(Some(query)).unwrap().matches(&item));
        }
    }
    let old = serde_json::to_value(&items[0]).unwrap();
    let mut legacy = old.as_object().unwrap().clone();
    legacy.remove("dimensions");
    let item: Item = serde_json::from_value(serde_json::Value::Object(legacy)).unwrap();
    let filter = views::Filters::parse(Some("view=file")).unwrap();
    assert!(
        filter.response(vec![item])["groups"]
            .as_object()
            .is_some_and(|g| !g.is_empty())
    );
    for bad in [
        "signed=yes",
        "unknown=filter",
        "kind=missing",
        "kind=blocked&kind=unmanaged",
        "since=2026-12-01T00:00:00Z&until=2026-01-01T00:00:00Z",
    ] {
        assert!(views::Filters::parse(Some(bad)).is_err());
    }
}

#[test]
fn indefinite_ignore_can_reopen_on_a_new_device_at_constant_count() {
    let now = at(DAY_SECS);
    let mut scan = run_scan(&evidence(), None, now);
    let mut item = refreshed(&[], &scan, now).items.remove(0);
    let old = item.clone();
    let action = serde_json::from_value(json!({"type":"ignore"})).unwrap();
    act(
        &mut item,
        action,
        "reviewer",
        Some("await a new device"),
        now,
    )
    .unwrap();
    let candidate = scan
        .candidates
        .iter_mut()
        .find(|c| c.key == item.key)
        .unwrap();
    let count = candidate.dimensions.devices.len();
    candidate.dimensions.devices.pop_first();
    candidate.dimensions.devices.insert(device(10));
    assert_eq!(candidate.dimensions.devices.len(), count);
    assert_eq!(refreshed(&[item], &scan, now).items[0].status, Status::Open);
    let mut forever = old;
    let action =
        serde_json::from_value(json!({"type":"ignore", "reopen_on_change": false})).unwrap();
    act(
        &mut forever,
        action,
        "reviewer",
        Some("retired application"),
        now,
    )
    .unwrap();
    let later = refreshed(&[forever], &scan, at(800 * DAY_SECS));
    assert!(
        later
            .items
            .iter()
            .all(|i| i.status == Status::Ignored || i.opened_at == at(800 * DAY_SECS))
    );
}

#[test]
fn learning_and_request_events_link_to_one_subject_without_inventing_executions() {
    let file = json!({"path_normalised": "C:\\Tools\\tool.ps1", "object_type": "script.powershell", "hashes":{"sha256":sha(1)}});
    let learning = crate::apps::fixture::event(
        "learning.item",
        1,
        json!({
            "schema_version":"1.5.0","category":"policy","action":"learn","outcome":"info",
            "file":file,"learning":{"status":"not_learned","location":"unknown","count":5,"first_seen":at(0)}
        }),
    );
    let request = crate::apps::fixture::event(
        "approval.requested",
        1,
        json!({
            "event_id":uuid(998),"category":"approval","file":file,"approval":{"request_id":uuid(999)}
        }),
    );
    let mut ev = Evidence::default();
    ev.add_learning_sighting(&learning);
    let mut scan = run_scan(&ev, None, at(DAY_SECS));
    context::link_events(&mut scan, &[request, learning.clone()]);
    assert_eq!(scan.coverage.files_detected, 1);
    assert_eq!(scan.coverage.executions, 0);
    let item = &refreshed(&[], &scan, at(DAY_SECS)).items[0];
    assert_eq!(item.kind, Kind::NotLearned);
    assert_eq!(item.linked.related_request_ids, [uuid(999)].into());
    let rejection = &item.linked.not_learned_evidence[&sha(1)][0];
    assert_eq!(rejection.location.as_str(), "unknown");
    assert_eq!(rejection.reason, None);
    assert_eq!(rejection.window_revision, None);
    let mut previous = serde_json::to_value(&item.linked).unwrap();
    previous
        .as_object_mut()
        .unwrap()
        .remove("not_learned_evidence");
    let previous: LinkedEvidence = serde_json::from_value(previous).unwrap();
    assert!(previous.not_learned_evidence.is_empty());
    assert_eq!(
        item.dimensions.sources,
        [
            EvidenceSource::FileSighting,
            EvidenceSource::Learning,
            EvidenceSource::ApprovalRequest
        ]
        .into()
    );
    assert!(
        super::views::Filters::parse(Some("source=learning"))
            .unwrap()
            .matches(item)
    );
    assert_eq!(
        draft::object_type(&ev.files[&sha(1)]).unwrap().to_string(),
        "script.powershell"
    );
    let mut newer = learning.clone();
    newer.ts = at(2 * DAY_SECS);
    newer.learning.as_mut().unwrap().status = palisade_proto::events::LearningStatus::Learned;
    let mut next = run_scan(&ev, None, at(2 * DAY_SECS));
    context::link_events(&mut next, &[newer, learning]);
    assert_eq!(next.candidates[0].kind, Kind::Unmanaged);
    assert!(next.candidates[0].linked.not_learned_evidence.is_empty());
}

#[test]
fn a_held_recommendation_is_linked_only_in_its_destination_group() {
    let ev = evidence();
    let scan = run_scan(&ev, None, at(0));
    let mut reviews = review_items(&ev, &apps(&ev));
    reviews[0].status = review::Status::Held;
    reviews[1].status = review::Status::Held;
    reviews[1].destination.group = Some(uuid(123));
    let projected = refresh(
        &[],
        &scan,
        &reviews,
        Some(group_id()),
        &Escalation::default(),
        at(0),
        &mut ids(),
    );
    let matches: Vec<_> = projected
        .items
        .iter()
        .filter(|i| {
            views::Filters::parse(Some("kind=held_recommendation"))
                .unwrap()
                .matches(i)
        })
        .collect();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].linked.held_reviews, [reviews[0].id].into());
}

#[test]
fn add_to_application_and_start_learning_window_record_audit_and_validate_bounds() {
    let ev = evidence();
    let scan = run_scan(&ev, None, at(0));
    let mut item = refresh(
        &[],
        &scan,
        &[],
        Some(group_id()),
        &Escalation::default(),
        at(0),
        &mut ids(),
    )
    .items
    .remove(0);

    let target_app = uuid(0x7777);
    let e1 = act(
        &mut item,
        Triage::AddToApplication {
            application_id: target_app,
            application_name: Some("Finance Suite".to_owned()),
        },
        "analyst",
        Some("group under Finance Suite"),
        at(60),
    )
    .unwrap();
    assert_eq!(item.target_application, Some(target_app));
    assert_eq!(
        e1.action,
        Action::AddToApplication {
            application_id: target_app,
            application_name: Some("Finance Suite".to_owned()),
        }
    );

    // Invalid duration rejected cleanly.
    assert!(
        act(
            &mut item,
            Triage::StartLearningWindow { duration_hours: 0 },
            "analyst",
            None,
            at(120),
        )
        .is_err()
    );
    assert!(
        act(
            &mut item,
            Triage::StartLearningWindow {
                duration_hours: 721,
            },
            "analyst",
            None,
            at(120),
        )
        .is_err()
    );

    let e2 = act(
        &mut item,
        Triage::StartLearningWindow { duration_hours: 24 },
        "analyst",
        Some("gather installer evidence"),
        at(120),
    )
    .unwrap();
    let expected_until = at(120 + 24 * 3_600);
    assert_eq!(item.learning_window_until, Some(expected_until));
    assert_eq!(
        e2.action,
        Action::StartLearningWindow {
            duration_hours: 24,
            expires_at: expected_until,
        }
    );
}

#[path = "pilot.rs"]
mod pilot;
