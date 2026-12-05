#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::str::FromStr;

use palisade_policy::model::PolicyDocument;
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, HostId, TenantId, Uuid7};
use serde_json::json;

use super::store::{MemoryReports, ReportStore, StoredReport};
use super::*;

const TENANT: &str = "019a0000-0000-7000-8000-0000000000aa";
const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const DAY0: i64 = 1_764_201_600; // 2025-11-27T00:00:00Z
const ALLOWED: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DENIED: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const UNKNOWN: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn host(n: u8) -> HostId {
    HostId(Uuid7::from_str(&format!("019a0000-0000-7000-8000-0000000000{n:02x}")).unwrap())
}

fn set_id(n: u32) -> String {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d{n:04x}")
}

fn rule_id(n: u32) -> String {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3e{n:04x}")
}

/// Allows `ALLOWED` and anything a "Trusted Corp" signature vouches for,
/// denies `DENIED`, and leaves the rest to the implicit deny.
fn doc(mode: &str, revision: u64, extra_allow: Option<&str>) -> PolicyDocument {
    let mut allows = vec![
        json!({"id": rule_id(1), "name": "known", "object_types": ["executable", "library"],
               "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [ALLOWED]}},
               "action": {"type": "allow"}}),
        json!({"id": rule_id(2), "name": "vendor", "object_types": ["executable"],
               "match": {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Trusted Corp"]}},
               "action": {"type": "allow"}}),
    ];
    if let Some(h) = extra_allow {
        allows.push(json!({"id": rule_id(3), "name": "extra", "object_types": ["executable"],
               "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [h]}},
               "action": {"type": "allow"}}));
    }
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": POLICY, "name": "Lookback", "revision": revision, "mode": mode,
                   "rule_sets": [set_id(1), set_id(2)]},
        "rule_sets": [
            {"id": set_id(1), "name": "Allow", "kind": "allowlist", "rules": allows},
            {"id": set_id(2), "name": "Deny", "kind": "blocklist", "rules": [
                {"id": rule_id(9), "name": "bad", "object_types": ["executable"],
                 "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [DENIED]}},
                 "action": {"type": "deny"}}]},
        ],
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

fn policy(mode: &str) -> ValidatedPolicy {
    doc(mode, 7, None).validate().unwrap()
}

#[derive(Clone)]
struct Ev {
    seq: u64,
    host: u8,
    day: i64,
    ty: &'static str,
    outcome: &'static str,
    mode: Option<&'static str>,
    sha: Option<&'static str>,
    path: &'static str,
    signer: Option<serde_json::Value>,
    revision: Option<u64>,
}

fn ev(seq: u64, host: u8, day: i64, sha: &'static str) -> Ev {
    Ev {
        seq,
        host,
        day,
        ty: "exec.decision",
        outcome: "audited",
        mode: Some("audit"),
        sha: Some(sha),
        path: "C:\\Users\\u\\Downloads\\tool.exe",
        signer: None,
        revision: None,
    }
}

fn event(e: &Ev) -> Event {
    let ts = palisade_proto::events::Timestamp::from_unix_micros(
        (DAY0 + e.day * 86_400 + 3_600 + i64::try_from(e.seq).unwrap()) * 1_000_000,
    )
    .unwrap();
    let category = match e.ty {
        "library.decision" => "library",
        "script.decision" => "script",
        "agent.started" => "agent",
        _ => "execution",
    };
    let mut file = json!({"path_normalised": e.path, "device_type": "fixed",
                          "user_writable_location": true});
    if let Some(h) = e.sha {
        file["hashes"] = json!({"sha256": h});
    }
    if let Some(s) = &e.signer {
        file["signers"] = json!([s]);
    }
    let mut v = json!({
        "schema_version": "1.4.0",
        "event_id": format!("019a0000-0000-7000-8000-{:06x}{:06x}", e.host, e.seq),
        "event_type": e.ty, "category": category, "action": "execute",
        "outcome": e.outcome, "severity": 3, "description": "A decision.",
        "ts": ts.to_string(), "clock_synced": true, "tenant_id": TENANT,
        "host": {"id": host(e.host).0.to_string(), "name": "pc"},
        "user": {"sid": "S-1-5-21-1-2-3-1001"},
        "seq": e.seq + 1, "prev_hash": "ab".repeat(32),
    });
    if e.ty == "agent.started" {
        v["agent"] = json!({});
    } else {
        v["file"] = file;
    }
    if let Some(m) = e.mode {
        v["mode"] = json!(m);
    }
    if let Some(r) = e.revision {
        v["policy"] = json!({"id": POLICY, "version": r});
    }
    let ev = Event::from_json(&v.to_string()).unwrap_or_else(|err| panic!("{err:?}\n{v}"));
    ev.validate().unwrap_or_else(|err| panic!("{err:?}\n{v}"));
    ev
}

fn request<'a>(policy: &'a ValidatedPolicy, hosts: &[u8]) -> Request<'a> {
    Request {
        policy,
        library: None,
        candidate: None,
        devices: hosts.iter().map(|h| host(*h)).collect(),
        until: DAY0 + 14 * 86_400,
        params: ReadinessParams::default(),
        unresolved_triage_by_device: BTreeMap::new(),
        inbox_coverage: None,
    }
}

#[test]
fn would_blocks_are_counted_apart_from_real_blocks_and_allows() {
    let p = policy("audit");
    let mut events = vec![
        event(&ev(0, 1, 0, ALLOWED)),
        event(&ev(1, 1, 0, UNKNOWN)),
        event(&ev(2, 1, 1, UNKNOWN)),
        event(&ev(3, 1, 1, DENIED)),
    ];
    // Recorded in enforce: the deny takes effect, so it is a real block.
    let mut enforced = ev(4, 1, 2, DENIED);
    enforced.mode = Some("enforce");
    enforced.outcome = "blocked";
    events.push(event(&enforced));
    let r = analyse(&request(&p, &[1]), &events).unwrap();
    assert_eq!(
        r.totals,
        Totals {
            events: 5,
            would_block: 3,
            blocked: 1
        }
    );
    assert_eq!(r.by_class["executable"].would_block, 3);
    let top = &r.top_items[0];
    assert_eq!(top.key, format!("sha256:{UNKNOWN}"));
    assert_eq!(top.totals.would_block, 2);
    assert_eq!(top.rule_id, None, "the implicit deny");
    let denied = r
        .top_items
        .iter()
        .find(|i| i.key.ends_with(DENIED))
        .unwrap();
    assert_eq!((denied.totals.would_block, denied.totals.blocked), (1, 1));
    assert_eq!(denied.rule_id.as_deref(), Some(rule_id(9).as_str()));
    assert!(denied.first_seen < denied.last_seen);
    assert!(
        (r.coverage - 0.2).abs() < 1e-9,
        "1 of 5 events allowed by a rule"
    );
}

#[test]
fn events_outside_the_window_scope_or_type_are_ignored_and_duplicates_count_once() {
    let p = policy("audit");
    let mut other_type = ev(5, 1, 0, UNKNOWN);
    other_type.ty = "agent.started";
    other_type.outcome = "info";
    let events = vec![
        event(&ev(0, 1, -1, UNKNOWN)), // before the window
        event(&ev(1, 1, 14, UNKNOWN)), // at `until`: excluded
        event(&ev(2, 2, 0, UNKNOWN)),  // another device
        event(&ev(3, 1, 0, UNKNOWN)),
        event(&ev(3, 1, 0, UNKNOWN)), // the same event again
        event(&other_type),
    ];
    let r = analyse(&request(&p, &[1]), &events).unwrap();
    assert_eq!(r.totals.events, 1);
    assert_eq!(r.window, (DAY0, DAY0 + 14 * 86_400));
}

#[test]
fn readiness_is_decided_per_device_with_reasons() {
    let p = policy("audit");
    let mut events = Vec::new();
    let mut seq = 0;
    let mut push = |host: u8, day: i64, sha: &'static str| {
        events.push(event(&ev(seq, host, day, sha)));
        seq += 1;
    };
    // Device 1: 8 days, only allowed: ready.
    for d in 0..8 {
        push(1, d, ALLOWED);
    }
    // Device 2: 8 days, 3 would-blocks a day of one item: too many
    // would-blocks, but one item is within the new-item limit.
    for d in 0..8 {
        for _ in 0..3 {
            push(2, d, UNKNOWN);
        }
    }
    // Device 3: 3 days only: insufficient data.
    for d in 0..3 {
        push(3, d, ALLOWED);
    }
    let r = analyse(&request(&p, &[1, 2, 3, 4]), &events).unwrap();
    let by = |h: u8| {
        r.devices
            .iter()
            .find(|d| d.device_id == host(h).0.to_string())
            .unwrap()
    };
    assert!(by(1).ready);
    assert_eq!(by(1).observation_days, 8);
    assert!((by(1).coverage - 1.0).abs() < 1e-9);
    assert!(!by(2).ready);
    assert_eq!(by(2).reasons, vec![NotReady::TooManyWouldBlocks]);
    assert!((by(2).would_block_per_day - 3.0).abs() < 1e-9);
    assert_eq!(by(2).distinct_items, 1);
    assert_eq!(by(2).top_blockers, vec![format!("sha256:{UNKNOWN}")]);
    assert_eq!(by(3).reasons, vec![NotReady::InsufficientData]);
    // Device 4 sent nothing: listed, and insufficient data.
    assert_eq!(r.devices_without_events, vec![host(4).0.to_string()]);
    assert_eq!(r.devices_ready, 1);
    assert_eq!(r.devices_insufficient_data, 2);
    assert!((r.ready_share - 0.25).abs() < 1e-9);
    assert!(!r.all_ready());
}

#[test]
fn many_distinct_new_items_make_a_device_not_ready() {
    let p = policy("audit");
    let shas: [&'static str; 3] = [
        "1111111111111111111111111111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222222222222222222222222222",
        "3333333333333333333333333333333333333333333333333333333333333333",
    ];
    let mut events = Vec::new();
    for d in 0..7 {
        events.push(event(&ev(u64::try_from(d).unwrap(), 1, d, ALLOWED)));
    }
    // 3 distinct would-block items on one day of 7: within 2 per day on
    // average. With a limit of 0 per day they are too many.
    for (i, s) in shas.iter().enumerate() {
        events.push(event(&ev(100 + i as u64, 1, 0, s)));
    }
    let mut req = request(&p, &[1]);
    assert!(analyse(&req, &events).unwrap().devices[0].ready);
    req.params.max_distinct_new_items_per_day = 0;
    req.params.max_would_blocks_per_device_per_day = 1;
    let r = analyse(&req, &events).unwrap();
    assert_eq!(r.devices[0].reasons, vec![NotReady::TooManyNewItems]);
    assert!(!r.all_ready());
}

#[test]
fn script_and_library_would_blocks_are_separate_classes() {
    let p = policy("audit");
    let mut lib = ev(0, 1, 0, UNKNOWN);
    lib.ty = "library.decision";
    let r = analyse(&request(&p, &[1]), &[event(&lib)]).unwrap();
    assert_eq!(r.by_class["library"].would_block, 1);
    assert!(!r.by_class.contains_key("executable"));
}

#[test]
fn signers_are_used_only_when_their_result_is_known() {
    let p = policy("audit");
    let mut known = ev(0, 1, 0, UNKNOWN);
    known.signer = Some(json!({"publisher": "Trusted Corp", "chain_valid": true}));
    let mut unknown = ev(1, 1, 0, UNKNOWN);
    unknown.sha = Some(DENIED);
    unknown.signer = Some(json!({"publisher": "Trusted Corp"}));
    let mut bad = ev(2, 1, 0, UNKNOWN);
    bad.sha = None;
    bad.path = "C:\\Tools\\bad.exe";
    bad.signer = Some(json!({"publisher": "Trusted Corp", "chain_valid": false}));
    let r = analyse(
        &request(&p, &[1]),
        &[event(&known), event(&unknown), event(&bad)],
    )
    .unwrap();
    // The verified signature is allowed; the unverified ones are not.
    assert_eq!(r.totals.would_block, 2);
    // An unverified signature's publisher is not a fact (unknown), so that
    // item is grouped as unknown; a failed one is still the name it showed.
    let publisher = |k: &str| r.by_publisher.iter().find(|g| g.key == k).unwrap().totals;
    assert_eq!(publisher("Trusted Corp").would_block, 1);
    assert_eq!(publisher("(unsigned or unknown)").would_block, 1);
    assert!(
        r.by_directory
            .iter()
            .any(|g| g.key == "C:\\Tools" && g.items == 1)
    );
    assert!(
        r.top_items
            .iter()
            .any(|i| i.key == "path:c:\\tools\\bad.exe")
    );
}

#[test]
fn a_candidate_lists_newly_allowed_and_newly_blocked_items() {
    let p = policy("enforce");
    let mut a = ev(0, 1, 0, UNKNOWN);
    a.mode = None;
    let mut b = ev(1, 1, 0, ALLOWED);
    b.mode = None;
    let mut req = request(&p, &[1]);
    // The candidate allows UNKNOWN and drops nothing else.
    req.candidate = Some(doc("enforce", 8, Some(UNKNOWN)));
    let r = analyse(&req, &[event(&a), event(&b)]).unwrap();
    let c = r.candidate.unwrap();
    assert_eq!(c.revision, Some(8));
    assert_eq!(c.newly_allowed, vec![format!("sha256:{UNKNOWN}")]);
    assert!(c.newly_blocked.is_empty());
    // An invalid candidate is refused.
    let mut broken = doc("enforce", 9, None);
    broken.rule_sets.clear();
    req.candidate = Some(broken);
    assert!(matches!(
        analyse(&req, &[event(&a)]),
        Err(AnalysisError::Policy(_))
    ));
}

#[test]
fn replaying_events_recorded_under_the_same_revision_reproduces_them() {
    let p = policy("audit");
    let mut good = ev(0, 1, 0, UNKNOWN);
    good.revision = Some(7);
    let mut allowed = ev(1, 1, 0, ALLOWED);
    allowed.revision = Some(7);
    allowed.outcome = "allowed";
    // Recorded as allowed under revision 7, but revision 7 would block it:
    // a mismatch.
    let mut wrong = ev(2, 1, 0, UNKNOWN);
    wrong.revision = Some(7);
    wrong.outcome = "allowed";
    // Another revision: not compared.
    let mut other = ev(3, 1, 0, UNKNOWN);
    other.revision = Some(6);
    other.outcome = "allowed";
    let events = [event(&good), event(&allowed), event(&wrong), event(&other)];
    let r = analyse(&request(&p, &[1]), &events).unwrap();
    assert_eq!(r.replay_mismatches, 1);

    // Distinct policies can share a revision. Older events may omit the policy ID.
    for (id, expected) in [(Some(set_id(99).parse().unwrap()), 0), (None, 1)] {
        let mut recorded = event(&wrong);
        recorded.policy.as_mut().unwrap().id = id;
        let report = analyse(&request(&p, &[1]), &[recorded]).unwrap();
        assert_eq!(report.totals.events, 1);
        assert_eq!(report.replay_mismatches, expected);
    }
}

#[test]
fn parameters_out_of_range_are_refused() {
    let p = policy("audit");
    let mut req = request(&p, &[1]);
    req.params.period_days = 0;
    assert!(matches!(analyse(&req, &[]), Err(AnalysisError::Params(_))));
    req.params.period_days = MAX_PERIOD_DAYS + 1;
    assert!(matches!(analyse(&req, &[]), Err(AnalysisError::Params(_))));
    req.params.period_days = 3;
    req.params.min_observation_days = 4;
    assert!(matches!(analyse(&req, &[]), Err(AnalysisError::Params(_))));
    assert!(
        AnalysisError::TooManyEvents(2)
            .to_string()
            .contains("narrow")
    );
}

#[test]
fn an_empty_scope_has_nothing_ready() {
    let p = policy("audit");
    let r = analyse(&request(&p, &[]), &[]).unwrap();
    assert_eq!(r.ready_share, 0.0);
    assert!(!r.all_ready());
    assert_eq!(r.coverage, 0.0);
}

#[test]
fn replay_maps_modes_types_and_volumes() {
    use palisade_policy::model::{Mode, ObjectType, ScriptKind};
    let mut e = ev(0, 1, 0, UNKNOWN);
    e.mode = Some("maintenance");
    e.ty = "script.decision";
    let mut v = serde_json::to_value(event(&ev(0, 1, 0, UNKNOWN))).unwrap();
    v["event_type"] = json!("script.decision");
    v["category"] = json!("script");
    v["mode"] = json!("maintenance");
    v["script"] = json!({"path": "C:\\a.ps1", "kind": "powershell"});
    v["file"]["device_type"] = json!("virtual");
    let script = Event::from_json(&v.to_string()).unwrap();
    let s = replay::snapshot(&script).unwrap();
    assert_eq!(s.object_type, ObjectType::Script(ScriptKind::Powershell));
    assert_eq!(s.device_state.mode, None);
    assert_eq!(s.facts.path.unwrap().volume, None);
    for (m, want) in [
        ("enforce", Mode::Enforce),
        ("monitor", Mode::Monitor),
        ("learning", Mode::Learning),
    ] {
        v["mode"] = json!(m);
        let s = replay::snapshot(&Event::from_json(&v.to_string()).unwrap()).unwrap();
        assert_eq!(s.device_state.mode, Some(want));
    }
    for (d, kind) in [
        ("removable", "Removable"),
        ("network", "Network"),
        ("cdrom", "Optical"),
    ] {
        v["file"]["device_type"] = json!(d);
        let s = replay::snapshot(&Event::from_json(&v.to_string()).unwrap()).unwrap();
        assert_eq!(format!("{:?}", s.facts.path.unwrap().volume.unwrap()), kind);
    }
    // An `info` outcome, or a type that is not a file decision, is not
    // replayed.
    v["outcome"] = json!("info");
    assert!(replay::snapshot(&Event::from_json(&v.to_string()).unwrap()).is_none());
}

#[test]
fn replay_copies_user_device_and_version_facts() {
    let mut v = serde_json::to_value(event(&ev(0, 1, 0, UNKNOWN))).unwrap();
    v["user"] = json!({"sid": "S-1-5-21-1-2-3-1001", "name": "ada", "domain": "CORP",
                       "upn": "ada@corp.example", "is_admin": false, "elevated": true});
    v["host"]["fqdn"] = json!("pc.corp.example");
    v["file"]["version_info"] = json!({"product_name": "Tool", "company": "Acme",
                                       "file_version": "1.2.3.4"});
    v["file"]["hashes"]["sha1"] = json!("ab".repeat(20));
    v["file"]["signers"] = json!([{"publisher": "Acme", "chain_valid": true,
                                   "verification_error": 0, "leaf_thumbprint": "cd".repeat(32)}]);
    let s = replay::snapshot(&Event::from_json(&v.to_string()).unwrap()).unwrap();
    assert_eq!(s.context.user_account_name.as_deref(), Some("CORP\\ada"));
    assert_eq!(s.context.user_upn.as_deref(), Some("ada@corp.example"));
    assert_eq!(s.context.user_is_elevated, Some(true));
    assert_eq!(s.context.device_fqdn.as_deref(), Some("pc.corp.example"));
    use palisade_policy::model::Field;
    assert_eq!(s.facts.values[&Field::MetaCompanyName], "Acme");
    assert_eq!(s.facts.values[&Field::HashSha1], "ab".repeat(20));
    let signer = &s.facts.signers.as_ref().unwrap()[0];
    assert_eq!(
        signer.leaf_thumbprint_sha256.as_deref(),
        Some("cd".repeat(32).as_str())
    );
    assert!(s.inputs().is_ok());
}

fn stored(id: u8, group: Option<u8>, created: i64) -> StoredReport {
    let p = policy("audit");
    let r = analyse(&request(&p, &[1]), &[]).unwrap();
    let id = Uuid7::from_str(&format!("019a0000-0000-7000-8000-0000000001{id:02x}")).unwrap();
    let group = group
        .map(|g| Uuid7::from_str(&format!("019a0000-0000-7000-8000-0000000002{g:02x}")).unwrap());
    StoredReport::new(id, group, created, &r).unwrap()
}

#[tokio::test]
async fn the_memory_store_keeps_reports_per_tenant() {
    let store = MemoryReports::default();
    let a = TenantId(Uuid7::from_str(TENANT).unwrap());
    let b = TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000ab").unwrap());
    let (r1, r2, r3) = (
        stored(1, Some(1), 10),
        stored(2, Some(2), 20),
        stored(3, None, 30),
    );
    for r in [&r1, &r2, &r3] {
        store.save(a, r.clone()).await.unwrap();
    }
    assert!(store.save(a, r1.clone()).await.is_err(), "never replaced");
    assert_eq!(store.get(a, r1.id).await.unwrap(), Some(r1.clone()));
    assert_eq!(store.get(b, r1.id).await.unwrap(), None);
    let all = store.list(a, None, 10).await.unwrap();
    let ids: Vec<_> = all.iter().map(|r| r.id).collect();
    assert_eq!(ids, vec![r3.id, r2.id, r1.id]);
    assert!(all.iter().all(|r| r.report.is_null()));
    assert_eq!(store.list(a, r2.group, 10).await.unwrap().len(), 1);
    assert_eq!(store.list(a, None, 1).await.unwrap().len(), 1);
    assert!(store.list(b, None, 10).await.unwrap().is_empty());
    assert_eq!(r1.devices, 1);
    assert_eq!(r1.policy, (POLICY.to_owned(), 7));
}

#[test]
fn the_window_ends_at_until() {
    let p = ReadinessParams {
        period_days: 2,
        ..ReadinessParams::default()
    };
    assert_eq!(p.window(100 * 86_400), (98 * 86_400, 100 * 86_400));
}

#[test]
fn unresolved_triage_and_coverage_gate_enforce_transition() {
    use palisade_policy::mode::machine::{
        Governance, ModeMachine, Now, Request as ModeRequest, TransitionError,
    };
    use palisade_policy::model::Mode;
    use palisade_proto::events::{Sha256Hex, Timestamp};

    use crate::apps::{Evidence, Sighting};
    use crate::inbox::scan::{Coverage, SignalView};
    use crate::inbox::score::Band;
    use crate::inbox::{Item as InboxItem, Kind, Status, Subject};

    let p = policy("audit");
    // 7 days of clean allowed executions on host(1) -> otherwise ready.
    let events: Vec<Event> = (0..7)
        .map(|day| event(&ev(u64::try_from(day).unwrap(), 1, day, ALLOWED)))
        .collect();

    let sha_a = Sha256Hex::from_bytes([0xaa; 32]);
    let sha_b = Sha256Hex::from_bytes([0xbb; 32]);
    let sha_c = Sha256Hex::from_bytes([0xcc; 32]);
    let mut evidence = Evidence::default();
    for sha in [sha_a, sha_b, sha_c] {
        evidence.add_sighting(
            sha,
            Sighting {
                device: host(1),
                path: Some(r"C:\Apps\tool.exe".to_owned()),
                user_writable: Some(false),
                fixed_volume: Some(true),
                first_seen: None,
            },
        );
    }

    let make_item = |n: u8, status: Status, files: Vec<Sha256Hex>| InboxItem {
        id: Uuid7::from_str(&format!("019a0000-0000-7000-8000-0000000003{n:02x}")).unwrap(),
        group: None,
        key: format!("file:{n}"),
        subject: Subject::File {
            sha256: files[0],
            name: None,
        },
        kind: Kind::Unmanaged,
        status,
        files,
        decided_files: 0,
        devices: 1,
        users: 1,
        executions: 1,
        would_block: 0,
        first_seen: None,
        last_seen: None,
        linked: crate::inbox::LinkedEvidence::default(),
        dimensions: crate::inbox::Dimensions::default(),
        signals: SignalView::default(),
        catalogue: None,
        score: 10,
        band: Band::Medium,
        opened_at: Timestamp::parse_utc("2026-11-20T00:00:00Z").unwrap(),
        escalated_at: None,
        assignee: None,
        snoozed_until: None,
        ignore: None,
        decision: None,
        retrieval: None,
        ticket_request: None,
        target_application: None,
        learning_window_until: None,
        resolution: None,
        revision: 1,
    };

    // Multi-file Open item counts once; Resolved and Ignored items do not count.
    let items = vec![
        make_item(1, Status::Open, vec![sha_a, sha_b]),
        make_item(2, Status::Resolved, vec![sha_c]),
        make_item(3, Status::Ignored, vec![sha_c]),
    ];
    let counts = unresolved_triage_by_device(&items, &evidence);
    assert_eq!(counts.get(&host(1)), Some(&1));

    let cov = Coverage {
        policy: true,
        apps_detected: 2,
        apps_decided: 1,
        apps_unmanaged: 1,
        coverage_pct: 50.0,
        ..Coverage::default()
    };

    let mut req = request(&p, &[1]);
    req.params.max_unresolved_triage_items = Some(0);
    req.unresolved_triage_by_device = counts;
    req.inbox_coverage = Some(cov.clone());
    let report = analyse(&req, &events).unwrap();

    assert_eq!(report.inbox_coverage.as_ref(), Some(&cov));
    assert_eq!(report.devices[0].unresolved_triage_items, 1);
    assert!(!report.devices[0].ready);
    assert_eq!(
        report.devices[0].reasons,
        vec![NotReady::UnresolvedTriageItems]
    );
    assert!(report.readiness_ack_required());

    // Gate enforces readiness_ack on audit -> enforce transition.
    let gov = report.governance(Governance::default());
    assert!(gov.readiness_ack_required);
    let mut machine = ModeMachine::new(Mode::Audit);
    let now = Now {
        wall_secs: DAY0 + 14 * 86_400,
        monotonic_secs: 100,
    };
    let mut move_req = ModeRequest::new(Mode::Enforce, "admin@example.test");
    assert_eq!(
        machine.transition(&move_req, &gov, now),
        Err(TransitionError::ReadinessAckRequired)
    );
    move_req.readiness_ack = true;
    for reason in [None, Some("   ")] {
        move_req.reason = reason.map(str::to_owned);
        assert_eq!(
            machine.transition(&move_req, &gov, now),
            Err(TransitionError::ReasonRequired)
        );
        assert_eq!(machine.stored(), Mode::Audit);
    }
    move_req.reason = Some("Pilot owner accepted the remaining triage item".to_owned());
    let changes = machine.transition(&move_req, &gov, now).unwrap();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].readiness_acked);
    assert_eq!(changes[0].reason, move_req.reason);
    assert_eq!(changes[0].actor.as_deref(), Some("admin@example.test"));

    // Once triage items are resolved (count <= 0), the report is ready and
    // does not require readiness_ack unless base governance already required it.
    let mut ready_req = request(&p, &[1]);
    ready_req.params.max_unresolved_triage_items = Some(0);
    let ready_report = analyse(&ready_req, &events).unwrap();
    assert!(ready_report.all_ready());
    assert!(!ready_report.readiness_ack_required());
    assert!(
        !ready_report
            .governance(Governance::default())
            .readiness_ack_required
    );
    assert!(
        ready_report
            .governance(Governance {
                readiness_ack_required: true,
                ..Governance::default()
            })
            .readiness_ack_required
    );
}

#[test]
fn enriched_replay_extracts_path_vars_group_sids_signer_status_and_process_context() {
    use palisade_policy::trace::simulate::{Simulator, SnapshotSignerStatus};

    let mut v = serde_json::to_value(event(&ev(0, 1, 0, UNKNOWN))).unwrap();
    v["schema_version"] = json!("1.7.0");
    v["file"] = json!({
        "path": "C:\\Program Files\\Acme\\tool.exe",
        "path_normalised": "%PROGRAMFILES%\\Acme\\tool.exe",
        "device_type": "fixed",
        "user_writable_location": false,
        "hashes": {"sha256": UNKNOWN},
        "signers": [{
            "publisher": "Acme Corp",
            "issuer": "Acme Root CA",
            "chain_valid": true,
            "signature_type": 3,
            "verification_error": 0,
            "leaf_thumbprint": "ef".repeat(32),
            "tbs_hash": "12".repeat(32)
        }]
    });
    v["host"]["groups"] = json!(["S-1-5-21-1-2-3-515"]);
    v["host"]["os_build"] = json!("26100.2314");
    v["user"] = json!({
        "sid": "S-1-5-21-1-2-3-1001",
        "name": "ada",
        "domain": "CORP",
        "session_id": 2,
        "session": {
            "kind": "remote_desktop",
            "client_hostname": "RDP-CLIENT",
            "client_ip": "10.0.0.5"
        }
    });
    v["process"] = json!({
        "cmdline": "tool.exe --verify --safe",
        "integrity_level": "high",
        "token_elevation_type": "full"
    });
    v["labels"] = json!({
        "user.groups": "S-1-5-21-1-2-3-513,S-1-5-32-544",
        "var.windir": "C:\\Windows",
        "device.tags": "tier=prod,ring=canary"
    });
    let rich_ev = Event::from_json(&v.to_string()).unwrap();
    rich_ev.validate().unwrap();

    let snap = replay::snapshot(&rich_ev).unwrap();
    assert_eq!(
        snap.facts.path.as_ref().unwrap().path,
        "C:\\Program Files\\Acme\\tool.exe"
    );
    assert_eq!(
        snap.variables.get("PROGRAMFILES"),
        Some(&vec!["C:\\Program Files".to_owned()])
    );
    assert_eq!(
        snap.variables.get("WINDIR"),
        Some(&vec!["C:\\Windows".to_owned()])
    );
    assert_eq!(
        snap.context.user_groups.as_deref(),
        Some(&["S-1-5-21-1-2-3-513".to_owned(), "S-1-5-32-544".to_owned()][..])
    );
    assert_eq!(
        snap.context.device_groups.as_deref(),
        Some(&["S-1-5-21-1-2-3-515".to_owned()][..])
    );
    assert_eq!(snap.context.device_os_build, Some(26100));
    assert_eq!(snap.context.user_integrity_level.as_deref(), Some("high"));
    assert_eq!(snap.context.user_is_elevated, Some(true));
    assert_eq!(snap.context.session_type.as_deref(), Some("rdp"));
    assert_eq!(snap.context.session_is_remote, Some(true));
    assert_eq!(
        snap.context.session_client_hostname.as_deref(),
        Some("RDP-CLIENT")
    );
    assert_eq!(snap.context.session_client_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(snap.context.session_id, Some(2));
    assert_eq!(
        snap.context.process_command_line.as_deref(),
        Some("tool.exe --verify --safe")
    );
    let signer = &snap.facts.signers.as_ref().unwrap()[0];
    assert_eq!(signer.status, SnapshotSignerStatus::CatalogSigned);
    assert!(signer.catalog);
    assert_eq!(
        signer.leaf_tbs_hash.as_deref(),
        Some("12".repeat(32).as_str())
    );

    // Policy requiring ALL of these enriched facts allows this event cleanly.
    let rich_policy = PolicyDocument::from_json(
        &json!({
            "schema_version": "1.0.0",
            "policy": {"id": POLICY, "name": "Rich", "revision": 1, "mode": "enforce",
                       "rule_sets": [set_id(1)]},
            "rule_sets": [{
                "id": set_id(1), "name": "Allow", "kind": "allowlist",
                "rules": [{
                    "id": rule_id(1), "name": "enriched-allow", "object_types": ["executable"],
                    "match": {"all": [
                        {"criterion": {"field": "path.full", "operator": "wildcard", "values": ["%PROGRAMFILES%\\Acme\\*.exe"]}},
                        {"criterion": {"field": "user.groups", "operator": "member_of", "values": ["S-1-5-32-544"]}},
                        {"criterion": {"field": "device.groups", "operator": "member_of", "values": ["S-1-5-21-1-2-3-515"]}},
                        {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Acme Corp"]}},
                        {"criterion": {"field": "process.command_line", "operator": "contains", "values": ["--safe"]}},
                        {"criterion": {"field": "user.integrity_level", "operator": "ge", "values": ["high"]}}
                    ]},
                    "action": {"type": "allow"}
                }]
            }]
        })
        .to_string(),
    )
    .unwrap()
    .validate()
    .unwrap();
    let sim = Simulator::new(&rich_policy).unwrap();
    let dec = sim.decide_all(std::slice::from_ref(&snap)).unwrap();
    assert_eq!(
        dec[0].as_ref().unwrap().outcome(),
        palisade_policy::decision::Outcome::Allowed
    );
    assert!(
        FidelityIndex::new(&rich_policy)
            .check_snapshot(&snap)
            .is_empty()
    );

    // Display-name device groups fail closed (None) rather than creating a partial list.
    v["host"]["groups"] = json!(["Workstations"]);
    let named = replay::snapshot(&Event::from_json(&v.to_string()).unwrap()).unwrap();
    assert!(named.context.device_groups.is_none());

    // Specific verification error codes map to exact untrusted signer statuses.
    for (code, expected) in [
        (4u8, SnapshotSignerStatus::Revoked),
        (5u8, SnapshotSignerStatus::Expired),
        (1u8, SnapshotSignerStatus::DigestMismatch),
    ] {
        v["file"]["signers"] =
            json!([{"publisher": "Acme Corp", "chain_valid": false, "verification_error": code}]);
        let s = replay::snapshot(&Event::from_json(&v.to_string()).unwrap()).unwrap();
        assert_eq!(s.facts.signers.as_ref().unwrap()[0].status, expected);
    }
}

#[test]
fn unsimulatable_rules_are_flagged_in_lookback_report_while_failing_closed() {
    let policy = PolicyDocument::from_json(
        &json!({
            "schema_version": "1.0.0",
            "policy": {"id": POLICY, "name": "Unsim", "revision": 2, "mode": "audit",
                       "rule_sets": [set_id(1)]},
            "rule_sets": [{
                "id": set_id(1), "name": "Allow", "kind": "allowlist",
                "rules": [
                    {
                        "id": rule_id(1), "name": "needs-group", "object_types": ["executable"],
                        "match": {"all": [
                            {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [UNKNOWN]}},
                            {"criterion": {"field": "user.groups", "operator": "member_of", "values": ["S-1-5-32-544"]}}
                        ]},
                        "action": {"type": "allow"}
                    },
                    {
                        "id": rule_id(2), "name": "needs-var", "object_types": ["executable"],
                        "match": {"criterion": {"field": "path.full", "operator": "wildcard", "values": ["%PROGRAMFILES%\\Tools\\*.exe"]}},
                        "action": {"type": "allow"}
                    },
                    {
                        "id": rule_id(3), "name": "needs-signer", "object_types": ["executable"],
                        "match": {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Trusted Corp"]}},
                        "action": {"type": "allow"}
                    }
                ]
            }]
        })
        .to_string(),
    )
    .unwrap()
    .validate()
    .unwrap();

    // Event lacks user groups, path variable binding, and verified signer status.
    let mut e = ev(0, 1, 0, UNKNOWN);
    e.signer = Some(json!({"publisher": "Trusted Corp"}));
    let report = analyse(&request(&policy, &[1]), &[event(&e)]).unwrap();
    // Fails closed: still counted as would_block.
    assert_eq!(report.totals.would_block, 1);
    assert_eq!(report.unsimulatable_rules.len(), 3);
    let find = |name: &str| {
        report
            .unsimulatable_rules
            .iter()
            .find(|u| u.rule_name == name)
            .unwrap()
    };
    assert!(
        find("needs-group")
            .reasons
            .contains(&"missing_group_sids".to_owned())
    );
    assert!(
        find("needs-var")
            .reasons
            .contains(&"unresolved_path_variable".to_owned())
    );
    assert!(
        find("needs-signer")
            .reasons
            .contains(&"unverified_signer_details".to_owned())
    );
    assert_eq!(find("needs-group").affected_events, 1);
}

#[test]
fn simulated_deny_items_carry_metadata_and_rank_by_would_blocks() {
    let p = policy("audit");
    let sha_high = "1111111111111111111111111111111111111111111111111111111111111111";
    let sha_mid = "2222222222222222222222222222222222222222222222222222222222222222";
    let mut events = vec![
        event(&ev(0, 1, 0, sha_high)),
        event(&ev(1, 1, 0, sha_high)),
        event(&ev(2, 1, 0, sha_high)),
        event(&ev(3, 1, 1, sha_mid)),
        event(&ev(4, 1, 1, DENIED)),
    ];
    let mut enforced_only = ev(5, 1, 2, UNKNOWN);
    enforced_only.mode = Some("enforce");
    enforced_only.outcome = "blocked";
    events.push(event(&enforced_only));

    let r = analyse(&request(&p, &[1]), &events).unwrap();
    assert_eq!(r.top_items.len(), 4);
    // Ranking: most would-blocks first, then enforced blocks.
    assert_eq!(r.top_items[0].key, format!("sha256:{sha_high}"));
    assert_eq!(r.top_items[0].totals.would_block, 3);
    assert!(r.top_items[0].simulated);
    assert_eq!(
        r.top_items[0].decision_trace_ref.as_ref().unwrap().len(),
        32
    );
    assert!(r.top_items[0].rule_ids.is_empty());
    assert_eq!(r.top_items[0].mode_source.as_deref(), Some("device_mode"));

    let denied_item = r
        .top_items
        .iter()
        .find(|i| i.key == format!("sha256:{DENIED}"))
        .unwrap();
    assert!(denied_item.simulated);
    assert_eq!(denied_item.rule_ids, vec![rule_id(9)]);
    assert!(denied_item.decision_trace_ref.is_some());
    assert_eq!(denied_item.mode_source.as_deref(), Some("device_mode"));

    let real_only = r
        .top_items
        .iter()
        .find(|i| i.key == format!("sha256:{UNKNOWN}"))
        .unwrap();
    assert!(!real_only.simulated);
    assert_eq!(real_only.totals.blocked, 1);
    assert_eq!(real_only.totals.would_block, 0);
    assert!(real_only.decision_trace_ref.is_some());
    assert_eq!(real_only.mode_source.as_deref(), Some("device_mode"));
}

#[test]
fn replay_determinism_100_percent_over_recorded_events_with_full_inputs() {
    use palisade_policy::trace::simulate::{Simulator, cross_check};

    let policy = PolicyDocument::from_json(
        &json!({
            "schema_version": "1.0.0",
            "policy": {"id": POLICY, "name": "Det", "revision": 11, "mode": "audit",
                       "rule_sets": [set_id(1), set_id(2)]},
            "rule_sets": [
                {
                    "id": set_id(1), "name": "Allow", "kind": "allowlist",
                    "rules": [
                        {
                            "id": rule_id(1), "name": "hash-allow", "object_types": ["executable"],
                            "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [ALLOWED]}},
                            "action": {"type": "allow"}
                        },
                        {
                            "id": rule_id(2), "name": "path-var-allow", "object_types": ["executable"],
                            "match": {"all": [
                                {"criterion": {"field": "path.full", "operator": "wildcard", "values": ["%PROGRAMFILES%\\Corp\\*.exe"]}},
                                {"criterion": {"field": "user.groups", "operator": "member_of", "values": ["S-1-5-32-544"]}}
                            ]},
                            "action": {"type": "allow"}
                        },
                        {
                            "id": rule_id(3), "name": "pub-allow", "object_types": ["executable"],
                            "match": {"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Trusted Corp"]}},
                            "action": {"type": "allow"}
                        }
                    ]
                },
                {
                    "id": set_id(2), "name": "Deny", "kind": "blocklist",
                    "rules": [
                        {
                            "id": rule_id(9), "name": "bad-hash", "object_types": ["executable"],
                            "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [DENIED]}},
                            "action": {"type": "deny"}
                        },
                        {
                            "id": rule_id(10), "name": "bad-cmd", "object_types": ["executable"],
                            "match": {"all": [
                                {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [ALLOWED]}},
                                {"criterion": {"field": "process.command_line", "operator": "contains", "values": ["--evil"]}}
                            ]},
                            "action": {"type": "deny"}
                        }
                    ]
                }
            ]
        })
        .to_string(),
    )
    .unwrap()
    .validate()
    .unwrap();

    let sim = Simulator::new(&policy).unwrap();

    // Build a diverse set of events with full inputs, evaluate each through E02,
    // record the exact decision outcome + deciding rule_id on the canonical Event,
    // then replay through both lookback::analyse and cross_check.
    let cases: Vec<serde_json::Value> = vec![
        // 1. Allowed by hash (audit)
        json!({"sha": ALLOWED, "mode": "audit", "path": "C:\\Apps\\a.exe", "norm": "C:\\Apps\\a.exe", "uw": false, "groups": "S-1-5-32-545", "cmd": "a.exe"}),
        // 2. Allowed by %PROGRAMFILES% + group SID (enforce)
        json!({"sha": UNKNOWN, "mode": "enforce", "path": "C:\\Program Files\\Corp\\tool.exe", "norm": "%PROGRAMFILES%\\Corp\\tool.exe", "uw": false, "groups": "S-1-5-32-544", "cmd": "tool.exe"}),
        // 3. Allowed by verified publisher (enforce)
        json!({"sha": UNKNOWN, "mode": "enforce", "path": "C:\\Tmp\\signed.exe", "norm": "C:\\Tmp\\signed.exe", "uw": true, "groups": "S-1-5-32-545", "cmd": "signed.exe", "signer": {"publisher": "Trusted Corp", "chain_valid": true}}),
        // 4. Denied by explicit hash in enforce
        json!({"sha": DENIED, "mode": "enforce", "path": "C:\\Tmp\\bad.exe", "norm": "C:\\Tmp\\bad.exe", "uw": true, "groups": "S-1-5-32-545", "cmd": "bad.exe"}),
        // 5. Denied by command line in audit (would-block)
        json!({"sha": ALLOWED, "mode": "audit", "path": "C:\\Apps\\a.exe", "norm": "C:\\Apps\\a.exe", "uw": false, "groups": "S-1-5-32-545", "cmd": "a.exe --evil"}),
        // 6. Implicit deny in monitor (would-block)
        json!({"sha": UNKNOWN, "mode": "monitor", "path": "C:\\Tmp\\unlisted.exe", "norm": "C:\\Tmp\\unlisted.exe", "uw": true, "groups": "S-1-5-32-545", "cmd": "unlisted.exe"}),
    ];

    let mut recorded_events = Vec::new();
    let mut snapshots = Vec::new();
    for (i, c) in cases.iter().enumerate() {
        let mut raw = serde_json::to_value(event(&ev(i as u64, 1, 0, UNKNOWN))).unwrap();
        raw["mode"] = c["mode"].clone();
        raw["file"] = json!({
            "path": c["path"],
            "path_normalised": c["norm"],
            "device_type": "fixed",
            "user_writable_location": c["uw"],
            "hashes": {"sha256": c["sha"]},
        });
        if let Some(s) = c.get("signer") {
            raw["file"]["signers"] = json!([s]);
        }
        raw["process"] = json!({"cmdline": c["cmd"]});
        raw["labels"] = json!({"user.groups": c["groups"]});
        let probe_ev = Event::from_json(&raw.to_string()).unwrap();
        let snap = replay::snapshot(&probe_ev).unwrap();
        let dec = sim
            .decide_all(std::slice::from_ref(&snap))
            .unwrap()
            .pop()
            .unwrap()
            .unwrap();
        raw["outcome"] = json!(match dec.outcome() {
            palisade_policy::decision::Outcome::Allowed => "allowed",
            palisade_policy::decision::Outcome::Blocked => "blocked",
            palisade_policy::decision::Outcome::AllowedAudit => "audited",
            other => panic!("unexpected outcome: {other:?}"),
        });
        let mut pol = json!({"id": POLICY, "version": 11});
        if let Some(r) = dec.matched_rule() {
            pol["rule_id"] = json!(r.rule_id.to_string());
        }
        raw["policy"] = pol;
        let final_ev = Event::from_json(&raw.to_string()).unwrap();
        final_ev.validate().unwrap();
        snapshots.push(replay::snapshot(&final_ev).unwrap());
        recorded_events.push(final_ev);
    }

    let report = analyse(&request(&policy, &[1]), &recorded_events).unwrap();
    assert_eq!(report.totals.events, 6);
    assert_eq!(report.replay_mismatches, 0, "100% replay determinism");
    assert!(
        cross_check(&sim, &snapshots).unwrap().is_empty(),
        "bit-for-bit outcome and rule_id reproduction"
    );
}

#[test]
fn draft_policy_diff_reports_newly_blocked_and_newly_allowed_accurately() {
    let base = policy("enforce");
    let mut e1 = ev(0, 1, 0, ALLOWED);
    e1.mode = None;
    let mut e2 = ev(1, 1, 0, UNKNOWN);
    e2.mode = None;

    // Draft removes ALLOWED and adds UNKNOWN -> ALLOWED becomes newly_blocked, UNKNOWN newly_allowed.
    let draft = PolicyDocument::from_json(
        &json!({
            "schema_version": "1.0.0",
            "policy": {"id": POLICY, "name": "Draft", "revision": 8, "mode": "enforce",
                       "rule_sets": [set_id(1)]},
            "rule_sets": [{
                "id": set_id(1), "name": "Allow", "kind": "allowlist",
                "rules": [{
                    "id": rule_id(3), "name": "allow-unknown", "object_types": ["executable"],
                    "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [UNKNOWN]}},
                    "action": {"type": "allow"}
                }]
            }]
        })
        .to_string(),
    )
    .unwrap();

    let mut req = request(&base, &[1]);
    req.candidate = Some(draft);
    let report = analyse(&req, &[event(&e1), event(&e2)]).unwrap();
    let diff = report.candidate.unwrap();
    assert_eq!(diff.revision, Some(8));
    assert_eq!(diff.summary.newly_blocked, 1);
    assert_eq!(diff.summary.newly_allowed, 1);
    assert_eq!(diff.newly_blocked, vec![format!("sha256:{ALLOWED}")]);
    assert_eq!(diff.newly_allowed, vec![format!("sha256:{UNKNOWN}")]);
}

mod scale;
