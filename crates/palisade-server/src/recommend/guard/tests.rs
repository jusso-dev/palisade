use palisade_policy::evaluate::Evaluator;
use palisade_policy::model::PolicyDocument;
use palisade_proto::events::Event;
use serde_json::{Value, json};

use super::*;
use crate::apps::evidence::Sighting;
use crate::apps::fixture::{Ev, Rec, at, device, ids, sha, uuid};
use crate::apps::grouping::group;
use crate::recommend::{Config, Identity, Recommendation, recommend};

const PF: &str = r"C:\Program Files";

fn rule(m: Value) -> Rule {
    serde_json::from_value(json!({
        "id": uuid(1).to_string(), "name": "r", "match": m, "action": {"type": "allow"},
        "object_types": ["executable"],
    }))
    .unwrap()
}

fn crit(field: &str, op: &str, values: &[&str]) -> Value {
    json!({"criterion": {"field": field, "operator": op, "values": values}})
}

fn ids_of(r: &[GuardrailResult]) -> Vec<GuardId> {
    let mut v: Vec<GuardId> = r.iter().map(|r| r.id).collect();
    v.dedup();
    v
}

fn of(r: &Rule) -> Vec<GuardId> {
    ids_of(&check_rule(r, &Settings::default()))
}

#[test]
fn a_strong_hash_rule_passes_every_rule_guardrail() {
    let r = rule(crit("hash.sha256", "equals", &[&"aa".repeat(32)]));
    assert!(of(&r).is_empty());
}

#[test]
fn g001_user_writable_paths_are_blocked() {
    for p in [
        r"C:\Users\ann\AppData\Local\tool.exe",
        r"C:\Windows\Temp\x.exe",
        r"C:\Windows\System32\spool\drivers\color\x.exe",
        r"C:\ProgramData\x\y.exe",
    ] {
        let r = rule(crit("path.full", "equals", &[p]));
        assert!(of(&r).contains(&GuardId::UserWritablePath), "{p}");
    }
    let ok = rule(crit(
        "path.full",
        "equals",
        &[r"C:\Program Files\Suite\suite.exe"],
    ));
    assert!(!of(&ok).contains(&GuardId::UserWritablePath));
    // A folder the scanner flagged, on a wildcard below it.
    let settings = Settings {
        writable_dirs: vec![r"C:\Program Files\Loose".into()],
        ..Settings::default()
    };
    let r = rule(crit(
        "path.full",
        "wildcard",
        &[r"C:\Program Files\Loose\bin\*"],
    ));
    assert!(ids_of(&check_rule(&r, &settings)).contains(&GuardId::UserWritablePath));
    // A wildcard above a flagged folder covers it too.
    let r = rule(crit("path.full", "wildcard", &[r"C:\Program Files\*"]));
    assert!(ids_of(&check_rule(&r, &settings)).contains(&GuardId::UserWritablePath));
    // An exact file elsewhere is not under it.
    let r = rule(crit(
        "path.full",
        "equals",
        &[r"C:\Program Files\Tidy\a.exe"],
    ));
    assert!(!ids_of(&check_rule(&r, &settings)).contains(&GuardId::UserWritablePath));
}

#[test]
fn g002_broad_paths_and_untrusted_shares_are_blocked() {
    for (op, p) in [
        ("wildcard", r"C:\*"),
        ("wildcard", r"C:\Program Files\*"),
        ("starts_with", r"D:\Apps"),
        ("equals", r"\\files\apps\tool.exe"),
    ] {
        let r = rule(crit("path.full", op, &[p]));
        assert!(of(&r).contains(&GuardId::BroadPath), "{op} {p}");
    }
    let deep = rule(crit(
        "path.full",
        "wildcard",
        &[r"C:\Program Files\Suite\bin\*"],
    ));
    assert!(!of(&deep).contains(&GuardId::BroadPath));
    let settings = Settings {
        trusted_shares: vec![r"\\files\apps".into()],
        ..Settings::default()
    };
    let r = rule(crit("path.full", "equals", &[r"\\files\apps\tool.exe"]));
    assert!(!ids_of(&check_rule(&r, &settings)).contains(&GuardId::BroadPath));
}

#[test]
fn g004_names_and_version_text_alone_are_blocked() {
    for (f, v) in [
        ("path.file_name", "tool.exe"),
        ("meta.original_filename", "tool.exe"),
        ("meta.product_name", "Suite"),
    ] {
        assert!(
            of(&rule(crit(f, "equals", &[v]))).contains(&GuardId::NameOnly),
            "{f}"
        );
    }
    let signed = rule(json!({"all": [
        crit("signer.publisher", "equals", &["Vendor"]),
        crit("meta.product_name", "equals", &["Suite"]),
    ]}));
    assert!(!of(&signed).contains(&GuardId::NameOnly));
}

#[test]
fn g005_bare_publishers_are_held_and_restricted_ones_blocked() {
    let bare = rule(crit("signer.publisher", "equals", &["Vendor"]));
    assert_eq!(of(&bare), [GuardId::BarePublisher]);
    let with_product = rule(json!({"all": [
        crit("signer.publisher", "equals", &["Vendor"]),
        crit("meta.product_name", "equals", &["Suite"]),
    ]}));
    assert!(of(&with_product).is_empty());
    let mut s = Settings::default();
    s.broad_trust_publishers.insert("vendor".into());
    assert!(check_rule(&bare, &s).is_empty());
    s.restricted_publishers.insert("VENDOR".into());
    assert_eq!(
        ids_of(&check_rule(&bare, &s)),
        [GuardId::RestrictedPublisher]
    );
    assert_eq!(check_rule(&bare, &s)[0].severity, Severity::Block);
}

#[test]
fn g009_weak_hashes_alone_are_blocked() {
    for f in ["hash.sha1", "hash.md5"] {
        let v = if f == "hash.md5" {
            "aa".repeat(16)
        } else {
            "aa".repeat(20)
        };
        assert!(of(&rule(crit(f, "equals", &[&v]))).contains(&GuardId::WeakHash));
    }
}

#[test]
fn g010_revoked_signers_are_held() {
    let r = rule(json!({"all": [
        crit("signer.publisher", "equals", &["Vendor"]),
        crit("meta.product_name", "equals", &["Suite"]),
    ]}));
    let mut s = Settings::default();
    assert!(check_rule(&r, &s).is_empty());
    s.revoked_publishers.insert("Vendor".into());
    assert_eq!(
        ids_of(&check_rule(&r, &s)),
        [GuardId::RevokedOrExpiredSigner]
    );
}

#[test]
fn g011_path_rules_for_drivers_are_blocked() {
    let mut r = rule(crit("path.full", "equals", &[r"C:\Program Files\X\x.sys"]));
    r.object_types = vec![ObjectType::Driver];
    assert!(of(&r).contains(&GuardId::KernelPath));
    r.object_types = vec![];
    assert!(
        of(&r).contains(&GuardId::KernelPath),
        "every class includes drivers"
    );
    r.object_types = vec![ObjectType::Executable];
    assert!(!of(&r).contains(&GuardId::KernelPath));
}

#[test]
fn a_deny_rule_needs_no_identity_guardrail() {
    let mut r = rule(crit("path.file_name", "equals", &["x.exe"]));
    r.action = serde_json::from_value(json!({"type": "deny"})).unwrap();
    assert!(of(&r).is_empty());
}

#[test]
fn floors_cannot_be_lowered_through_settings() {
    let mut s = Settings::default();
    for id in GuardId::ALL {
        assert!(id.floor() <= id.default_severity(), "{id:?}");
        if id.floor() > Severity::Warn {
            let e = s.set_severity(id, Severity::Warn).unwrap_err();
            assert_eq!(
                e,
                SettingsError::BelowFloor {
                    id,
                    floor: id.floor()
                }
            );
        }
        assert!(!id.rationale().is_empty());
        assert!(id.code().starts_with('G'));
    }
    // Stored settings below a floor are refused, and never used.
    let stored: Settings =
        serde_json::from_value(json!({"severities": {"user_writable_path": "warn"}})).unwrap();
    assert!(stored.check().is_err());
    assert_eq!(stored.severity(GuardId::UserWritablePath), Severity::Block);
    // Raising is always allowed; lowering to the floor too.
    s.set_severity(GuardId::ExcessiveScope, Severity::Block)
        .unwrap();
    assert_eq!(s.severity(GuardId::ExcessiveScope), Severity::Block);
    s.set_severity(GuardId::OverMatch, Severity::Warn).unwrap();
    assert_eq!(s.severity(GuardId::OverMatch), Severity::Warn);
    s.set_severity(GuardId::BroadPath, Severity::Hold).unwrap();
    assert!(s.set_severity(GuardId::BroadPath, Severity::Warn).is_err());
    assert!(s.check().is_ok());
}

// Recommendation-level guardrails.

fn signed_ev(devices: &[u32], days: i64) -> Evidence {
    let mut b = Ev::default().file(
        &Rec::pe(sha(1), "exe")
            .signed("Vendor", "Suite")
            .product("Vendor", "Suite", "2.1.0.0")
            .name("suite.exe"),
        &format!(r"{PF}\Suite\suite.exe"),
        devices,
    );
    for d in devices {
        b = b.runs(sha(1), *d, 3);
    }
    let mut ev = b.build();
    if let Some(x) = ev.executions.last_mut() {
        x.at = at(days * 86_400);
    }
    ev
}

fn rec_of(ev: &Evidence) -> Recommendation {
    let apps = group(ev, &[], &mut ids()).applications;
    let r = recommend(ev, &apps, None, &Config::default(), at(0), &mut ids());
    assert_eq!(r.recommendations.len(), 1, "{r:#?}");
    r.recommendations[0].clone()
}

fn replayed() -> Simulation {
    Simulation {
        events: 10,
        newly_allowed: 3,
        ..Simulation::default()
    }
}

fn ctx<'a>(
    ev: &'a Evidence,
    dest: &'a Destination,
    sim: Option<&'a Simulation>,
    current: Option<&'a Evaluator<'a>>,
) -> Context<'a> {
    Context {
        evidence: ev,
        current,
        destination: dest,
        simulation: sim,
        catalogue: None,
    }
}

#[test]
fn a_well_evidenced_hash_recommendation_with_a_clean_replay_passes() {
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();
    let r = check(
        &rec,
        &ctx(&ev, &dest, Some(&sim), None),
        &Settings::default(),
    );
    assert!(r.is_empty(), "{r:#?}");
    assert_eq!(worst(&r), None);
}

#[test]
fn g013_low_evidence_is_held_unless_captured() {
    let ev = signed_ev(&[1, 2], 0);
    let rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();
    let r = check(
        &rec,
        &ctx(&ev, &dest, Some(&sim), None),
        &Settings::default(),
    );
    assert_eq!(ids_of(&r), [GuardId::LowEvidence]);
    assert_eq!(worst(&r), Some(Severity::Hold));
    let mut asserted = rec.clone();
    asserted.evidence.asserted = true;
    assert!(
        check(
            &asserted,
            &ctx(&ev, &dest, Some(&sim), None),
            &Settings::default()
        )
        .is_empty()
    );
}

#[test]
fn g012_a_global_destination_for_narrow_evidence_warns() {
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let sim = replayed();
    let dest = Destination {
        group: None,
        global: true,
        devices: 100,
    };
    let r = check(
        &rec,
        &ctx(&ev, &dest, Some(&sim), None),
        &Settings::default(),
    );
    assert_eq!(ids_of(&r), [GuardId::ExcessiveScope]);
    assert_eq!(worst(&r), Some(Severity::Warn));
    let dest = Destination {
        devices: 10,
        ..dest
    };
    assert!(
        check(
            &rec,
            &ctx(&ev, &dest, Some(&sim), None),
            &Settings::default()
        )
        .is_empty()
    );
}

#[test]
fn g015_g016_the_replay_must_run_and_stay_within_scope() {
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let dest = Destination::default();
    let s = Settings::default();
    assert_eq!(
        ids_of(&check(&rec, &ctx(&ev, &dest, None, None), &s)),
        [GuardId::SimulationUnavailable]
    );
    let empty = Simulation::default();
    assert_eq!(
        ids_of(&check(&rec, &ctx(&ev, &dest, Some(&empty), None), &s)),
        [GuardId::SimulationUnavailable]
    );
    let wide = Simulation {
        outside: vec!["sha256:ee".into()],
        ..replayed()
    };
    let r = check(&rec, &ctx(&ev, &dest, Some(&wide), None), &s);
    assert_eq!(ids_of(&r), [GuardId::SimulationRelaxes]);
    assert_eq!(worst(&r), Some(Severity::Block));
    let blocks = Simulation {
        newly_blocked: 1,
        ..replayed()
    };
    assert_eq!(
        ids_of(&check(&rec, &ctx(&ev, &dest, Some(&blocks), None), &s)),
        [GuardId::SimulationRelaxes]
    );
    let deny = Simulation {
        overrides_deny: 1,
        ..replayed()
    };
    assert_eq!(
        ids_of(&check(&rec, &ctx(&ev, &dest, Some(&deny), None), &s)),
        [GuardId::BlocklistConflict]
    );
}

#[test]
fn g006_masquerades_are_held() {
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let mut ev2 = ev.clone();
    ev2.files.get_mut(&sha(1)).unwrap().masquerade = 80;
    let dest = Destination::default();
    let sim = replayed();
    let r = check(
        &rec,
        &ctx(&ev2, &dest, Some(&sim), None),
        &Settings::default(),
    );
    assert_eq!(ids_of(&r), [GuardId::ReputationRisk]);
}

#[test]
fn g014_build_output_warns() {
    let mut ev = signed_ev(&[1, 2], 3);
    ev.add_sighting(
        sha(1),
        Sighting {
            device: device(3),
            path: Some(r"D:\src\suite\target\release\suite.exe".into()),
            user_writable: Some(false),
            fixed_volume: Some(true),
            first_seen: Some(at(0)),
        },
    );
    let rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();
    let r = check(
        &rec,
        &ctx(&ev, &dest, Some(&sim), None),
        &Settings::default(),
    );
    assert_eq!(ids_of(&r), [GuardId::DeveloperArtifacts]);
}

#[test]
fn g008_over_match_and_foreign_products_are_held() {
    let ev = signed_ev(&[1, 2], 3);
    let mut rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();
    let mut ev2 = ev.clone();
    let mut other = ev.files[&sha(1)].clone();
    other.sha256 = Some(sha(9));
    other.product_name = Some("Other".into());
    other.signer_product = Some("Other".into());
    ev2.files.insert(sha(9), other);
    rec.chosen.also_allows = vec![sha(9)];
    let r = check(
        &rec,
        &ctx(&ev2, &dest, Some(&sim), None),
        &Settings::default(),
    );
    assert_eq!(ids_of(&r), [GuardId::OverMatch]);
    let s = Settings {
        over_match_limit: 0,
        ..Settings::default()
    };
    let r = check(&rec, &ctx(&ev, &dest, Some(&sim), None), &s);
    assert!(r.iter().any(|x| x.message.contains("limit 0")), "{r:#?}");
}

#[test]
fn path_proposals_check_every_sighting() {
    let mut ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let path = rec
        .alternatives
        .iter()
        .find(|a| a.identity == Identity::Path)
        .unwrap()
        .clone();
    let dest = Destination::default();
    let sim = replayed();
    let s = Settings::default();
    assert!(check_proposal(&rec, &path, &ctx(&ev, &dest, Some(&sim), None), &s).is_empty());
    ev.sightings.get_mut(&sha(1)).unwrap()[0].user_writable = None;
    ev.sightings.get_mut(&sha(1)).unwrap()[1].fixed_volume = Some(false);
    let r = check_proposal(&rec, &path, &ctx(&ev, &dest, Some(&sim), None), &s);
    assert_eq!(ids_of(&r), [GuardId::UserWritablePath, GuardId::BroadPath]);
}

// G007 and the replay, against a real policy.

const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const TENANT: &str = "019a0000-0000-7000-8000-0000000000aa";

fn policy(deny: &str) -> ValidatedPolicy {
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": POLICY, "name": "P", "revision": 3, "mode": "audit",
                   "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Deny", "kind": "blocklist",
            "rules": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009", "name": "bad", "object_types": ["executable"],
                "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [deny]}},
                "action": {"type": "deny"}}]}],
    });
    PolicyDocument::from_json(&v.to_string())
        .unwrap()
        .validate()
        .unwrap()
}

fn event(n: u32, sha: &str, signer: Option<&str>) -> Event {
    let mut file = json!({"path_normalised": r"C:\Program Files\Suite\suite.exe",
        "device_type": "fixed", "user_writable_location": false, "hashes": {"sha256": sha}});
    if let Some(p) = signer {
        file["signers"] = json!([{"publisher": p, "chain_valid": true}]);
    }
    let v = json!({
        "schema_version": "1.4.0",
        "event_id": format!("019a0000-0000-7000-8000-{n:012x}"),
        "event_type": "exec.decision", "category": "execution", "action": "execute",
        "outcome": "audited", "mode": "audit", "severity": 3, "description": "A decision.",
        "ts": "2026-11-02T00:00:00.000000Z", "clock_synced": true, "tenant_id": TENANT,
        "host": {"id": device(1).0.to_string(), "name": "pc"},
        "seq": n, "prev_hash": "ab".repeat(32), "file": file,
    });
    Event::from_json(&v.to_string()).unwrap_or_else(|e| panic!("{e:?}"))
}

#[test]
fn g007_a_rule_covering_a_denied_file_is_blocked() {
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let p = policy(&sha(1).to_string());
    let e = Evaluator::new(&p).unwrap();
    let dest = Destination::default();
    let sim = replayed();
    let r = check(
        &rec,
        &ctx(&ev, &dest, Some(&sim), Some(&e)),
        &Settings::default(),
    );
    assert_eq!(ids_of(&r), [GuardId::BlocklistConflict]);
    let other = policy(&"ee".repeat(32));
    let e = Evaluator::new(&other).unwrap();
    assert!(
        check(
            &rec,
            &ctx(&ev, &dest, Some(&sim), Some(&e)),
            &Settings::default()
        )
        .is_empty()
    );
}

#[test]
fn the_replay_reports_what_the_change_allows_beyond_its_own_files() {
    let p = policy(&"dd".repeat(32));
    let own_sha = sha(1).to_string();
    let other = "cc".repeat(32);
    let events = [
        event(1, &own_sha, Some("Vendor")),
        event(2, &own_sha, Some("Vendor")),
        event(3, &other, Some("Vendor")),
        event(4, &"dd".repeat(32), Some("Vendor")),
    ];
    let own: BTreeSet<Sha256Hex> = [sha(1)].into();
    // A hash rule newly allows only its own file.
    let hash = rule(crit("hash.sha256", "equals", &[&own_sha]));
    let s = simulate(&p, std::slice::from_ref(&hash), &own, &events, &mut ids()).unwrap();
    assert_eq!(s.events, 4);
    assert_eq!(s.newly_allowed, 2);
    assert!(s.outside.is_empty(), "{s:?}");
    assert_eq!(s.overrides_deny, 0);
    // A bare publisher rule also allows another file: outside the scope.
    // The denied file stays denied (deny wins), so nothing overrides it.
    let mut publisher = rule(crit("signer.publisher", "equals", &["Vendor"]));
    publisher.id = palisade_policy::model::RuleId(uuid(2));
    let s = simulate(&p, &[publisher], &own, &events, &mut ids()).unwrap();
    assert_eq!(s.outside, [format!("sha256:{other}")]);
    assert_eq!(s.newly_allowed, 3);
    assert_eq!(s.overrides_deny, 0);
}

#[test]
fn the_replay_flags_an_allow_that_would_beat_a_deny() {
    // Under allow-wins an allow can override an explicit deny: the replay
    // counts it, and the check blocks it.
    let mut doc = policy(&sha(1).to_string()).into_document();
    doc.policy.precedence_model = palisade_policy::model::PrecedenceModel::AllowWins;
    let p = doc.validate().unwrap();
    let own_sha = sha(1).to_string();
    let events = [event(1, &own_sha, None)];
    let own: BTreeSet<Sha256Hex> = [sha(1)].into();
    let hash = rule(crit("hash.sha256", "equals", &[&own_sha]));
    let s = simulate(&p, &[hash], &own, &events, &mut ids()).unwrap();
    assert_eq!((s.newly_allowed, s.overrides_deny), (1, 1), "{s:?}");
    assert!(s.outside.is_empty());
}
