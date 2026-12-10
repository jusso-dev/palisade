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
        ("equals", r"C:\"),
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
        ("meta.company_name", "Vendor"),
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
    let family = crit("package.family_name", "equals", &["Suite_vendor"]);
    let signed_family = json!({"all": [family, crit("signer.publisher", "equals", &["Vendor"])]});
    for (tree, name_only) in [(family, true), (signed_family, false)] {
        let mut package = rule(tree);
        package.object_types = vec![ObjectType::PackagedApp];
        assert_eq!(of(&package).contains(&GuardId::NameOnly), name_only);
    }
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
fn g010_configured_publisher_list_is_a_separate_reason_for_review() {
    let r = rule(json!({"all": [
        crit("signer.publisher", "equals", &["Vendor"]),
        crit("meta.product_name", "equals", &["Suite"]),
    ]}));
    let mut s = Settings::default();
    assert!(check_rule(&r, &s).is_empty());
    s.revoked_publishers.insert("Vendor".into());
    let results = check_rule(&r, &s);
    assert_eq!(ids_of(&results), [GuardId::RevokedOrExpiredSigner]);
    assert!(results[0].message.contains("configured"));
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
        for severity in [Severity::Warn, Severity::Hold, Severity::Block] {
            let severities = std::collections::BTreeMap::from([(id, severity)]);
            let config = serde_json::from_value::<Settings>(json!({ "severities": severities }));
            let stored = Settings {
                severities,
                ..Settings::default()
            };
            let expected = if severity < id.floor() {
                Err(SettingsError::BelowFloor {
                    id,
                    floor: id.floor(),
                })
            } else {
                Ok(())
            };
            assert_eq!(s.set_severity(id, severity), expected);
            assert_eq!(
                config.as_ref().err().map(ToString::to_string),
                expected.as_ref().err().map(ToString::to_string)
            );
            assert_eq!(stored.check(), expected);
            assert_eq!(stored.severity(id), severity.max(id.floor()));
        }
        assert!(!id.rationale().is_empty());
        assert!(id.code().starts_with('G'));
    }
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
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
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
fn g013_reference_only_baseline_lowers_low_evidence_to_warn() {
    let ev = signed_ev(&[1, 2], 0);
    let rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();
    let settings = Settings::default();

    let mut check_ctx = ctx(&ev, &dest, Some(&sim), None);
    let without_ref = check(&rec, &check_ctx, &settings);
    assert_eq!(ids_of(&without_ref), [GuardId::LowEvidence]);
    assert_eq!(without_ref[0].severity, Severity::Hold);

    let known: BTreeSet<Sha256Hex> = rec.evidence.files.iter().copied().collect();
    check_ctx.reference_baseline = Some(&known);
    let with_ref = check(&rec, &check_ctx, &settings);
    assert_eq!(ids_of(&with_ref), [GuardId::LowEvidence]);
    assert_eq!(with_ref[0].severity, Severity::Warn);
    assert!(with_ref[0].message.contains("reference baseline"));

    // Explicit tenant override on G013 (for example Block) is still honored.
    let mut strict = Settings::default();
    strict
        .set_severity(GuardId::LowEvidence, Severity::Block)
        .unwrap();
    let strict_g = check(&rec, &check_ctx, &strict);
    assert_eq!(strict_g[0].severity, Severity::Block);
}

#[test]
fn tenant_rarity_respects_g013_exceptions_and_mandatory_blocks() {
    let mut ev = signed_ev(&[1, 2], 3);
    ev.tenant_file_rarity.insert(
        sha(1),
        crate::analytics::rarity::FileRarity::from_presence(2, true),
    );
    let mut rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();
    let mut ctx = ctx(&ev, &dest, Some(&sim), None);
    let settings = Settings::default();
    let known = BTreeSet::from([sha(1)]);
    ctx.malicious_files = Some(&known);
    let check_severity = |findings: Vec<GuardrailResult>, low| {
        assert_eq!(worst(&findings), Some(Severity::Block));
        assert!(
            findings
                .iter()
                .any(|f| f.id == GuardId::KnownMalicious && f.severity == Severity::Block)
        );
        assert_eq!(
            findings
                .iter()
                .find(|f| f.id == GuardId::LowEvidence)
                .map(|f| f.severity),
            low
        );
    };
    check_severity(check(&rec, &ctx, &settings), Some(Severity::Hold));
    ctx.reference_baseline = Some(&known);
    check_severity(check(&rec, &ctx, &settings), Some(Severity::Warn));
    rec.evidence.asserted = true;
    check_severity(check(&rec, &ctx, &settings), None);
}

#[test]
fn g012_a_global_destination_for_narrow_evidence_warns() {
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let sim = replayed();
    let dest = Destination {
        group: None,
        allowlist: None,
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
    let partial = Simulation {
        unreplayable: 1,
        ..replayed()
    };
    assert_eq!(
        ids_of(&check(&rec, &ctx(&ev, &dest, Some(&partial), None), &s)),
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
fn g006_holds_suspicious_or_malicious_reputation_and_clean_never_clears() {
    use crate::reputation::{Aggregate, Detections, ProviderId, Status};
    let agg = |status| Aggregate {
        hash: sha(1),
        status,
        confidence: 80,
        decided_by: vec![ProviderId::new("mock").unwrap()],
        disagreements: BTreeMap::new(),
        ignored: Vec::new(),
        detections: Some(Detections {
            matched: 7,
            total: 70,
        }),
        threat_names: Vec::new(),
    };
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();
    for (status, held) in [
        (Status::Clean, false),
        (Status::Unknown, false),
        (Status::Pua, false),
        (Status::Suspicious, true),
        (Status::Malicious, true),
    ] {
        let rep = BTreeMap::from([(sha(1), agg(status))]);
        let mut c = ctx(&ev, &dest, Some(&sim), None);
        c.reputation = Some(&rep);
        let r = check(&rec, &c, &Settings::default());
        if held {
            assert_eq!(ids_of(&r), [GuardId::ReputationRisk], "{status}");
            assert_eq!(worst(&r), Some(Severity::Hold));
            assert!(r[0].message.contains("7/70"), "{}", r[0].message);
        } else {
            assert!(r.is_empty(), "{status}: {r:#?}");
        }
    }
    // A clean verdict never removes another guardrail's result.
    let mut masked = ev.clone();
    masked.files.get_mut(&sha(1)).unwrap().masquerade = 80;
    let rep = BTreeMap::from([(sha(1), agg(Status::Clean))]);
    let mut c = ctx(&masked, &dest, Some(&sim), None);
    c.reputation = Some(&rep);
    assert_eq!(
        ids_of(&check(&rec, &c, &Settings::default())),
        [GuardId::ReputationRisk]
    );
    // G006 cannot be lowered below Hold.
    assert_eq!(GuardId::ReputationRisk.floor(), Severity::Hold);
}

#[test]
fn g006_checks_the_files_each_proposal_would_allow() {
    let mut ev = signed_ev(&[1, 2], 3);
    let mut other = ev.files[&sha(1)].clone();
    other.sha256 = Some(sha(2));
    other.masquerade = 50;
    ev.files.insert(sha(2), other);
    let rec = rec_of(&ev);
    assert_eq!(rec.evidence.files, [sha(1)]);
    let proposal = |identity| {
        std::iter::once(&rec.chosen)
            .chain(&rec.alternatives)
            .find(|p| p.identity == identity)
            .unwrap()
    };
    let hash = proposal(Identity::Hash);
    let publisher = proposal(Identity::PublisherProduct);
    assert!(hash.also_allows.is_empty());
    assert_eq!(publisher.also_allows, [sha(2)]);
    let dest = Destination::default();
    let sim = replayed();
    let findings = |ev: &Evidence, p| {
        check_proposal(
            &rec,
            p,
            &ctx(ev, &dest, Some(&sim), None),
            &Settings::default(),
        )
    };
    assert!(findings(&ev, hash).is_empty());
    let risk = findings(&ev, publisher);
    assert_eq!(ids_of(&risk), [GuardId::ReputationRisk]);
    assert_eq!(risk[0].severity, Severity::Hold);
    assert!(risk[0].message.contains(&sha(2).to_string()));
    ev.files.get_mut(&sha(2)).unwrap().masquerade = 49;
    assert!(findings(&ev, publisher).is_empty());
}

#[test]
fn g010_checks_each_covered_hash_including_additional_matches() {
    use palisade_fileid::authenticode::SignerIssue;
    let mut ev = signed_ev(&[1, 2], 3);
    // An agent's per-certificate expiry relaxation can retain publisher facts
    // while still reporting an expired leaf for review.
    let mut other = ev.files[&sha(1)].clone();
    other.sha256 = Some(sha(2));
    other.signer_issue = Some(SignerIssue::ExpiredLeaf);
    ev.files.insert(sha(2), other);
    let rec = rec_of(&ev);
    assert_eq!(rec.evidence.files, [sha(1)]);
    let proposals = || std::iter::once(&rec.chosen).chain(&rec.alternatives);
    let hash = proposals().find(|p| p.identity == Identity::Hash).unwrap();
    let publisher = proposals()
        .find(|p| p.identity == Identity::PublisherProduct)
        .unwrap();
    assert!(hash.also_allows.is_empty());
    assert_eq!(publisher.also_allows, [sha(2)]);
    let dest = Destination::default();
    let settings = Settings::default();
    let findings = |ev: &Evidence, proposal: &Proposal| {
        check_proposal(&rec, proposal, &ctx(ev, &dest, None, None), &settings)
            .into_iter()
            .filter(|r| r.id == GuardId::RevokedOrExpiredSigner)
            .collect::<Vec<_>>()
    };
    assert!(findings(&ev, hash).is_empty());
    let extra = findings(&ev, publisher);
    assert_eq!(extra.len(), 1);
    assert!(extra[0].message.contains(&sha(2).to_string()));
    // Recheck the same proposal after its own file also reports a revocation.
    ev.files.get_mut(&sha(1)).unwrap().signer_issue = Some(SignerIssue::RevokedChain);
    let both = findings(&ev, publisher);
    assert_eq!(both.len(), 2);
    for hash in [sha(1), sha(2)] {
        assert!(
            both.iter()
                .any(|r| r.severity == Severity::Hold && r.message.contains(&hash.to_string()))
        );
    }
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
    let limit_one = Settings {
        over_match_limit: 1,
        ..s
    };
    let same_product = ev2.files.get_mut(&sha(9)).unwrap();
    same_product.product_name = Some("Suite".into());
    same_product.signer_product = Some("Suite".into());
    assert!(check(&rec, &ctx(&ev2, &dest, Some(&sim), None), &limit_one).is_empty());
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
    ev.sightings.remove(&sha(1));
    let missing = check_proposal(&rec, &path, &ctx(&ev, &dest, Some(&sim), None), &s);
    assert_eq!(
        ids_of(&missing),
        [GuardId::UserWritablePath, GuardId::BroadPath]
    );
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

#[test]
fn g019_imported_only_evidence_is_held_and_skipped_by_auto_select() {
    use crate::discovery::Provenance;
    use crate::recommend::review::{AutoApply, Checked, Mode, auto_select, intake};
    use palisade_proto::discovery::DiscoverySource;

    // Two unsigned hash-identity files: sha(1) has only imported evidence,
    // sha(2) has agent evidence. Both have enough devices/days and a clean replay.
    let mut b = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe").name("imported.exe"),
            &format!(r"{PF}\Imported\imported.exe"),
            &[1, 2],
        )
        .file(
            &Rec::pe(sha(2), "exe").name("agent.exe"),
            &format!(r"{PF}\Agent\agent.exe"),
            &[1, 2],
        );
    for d in [1, 2] {
        b = b.runs(sha(1), d, 2).runs(sha(2), d, 2);
    }
    let mut ev = b.build();
    for x in &mut ev.executions {
        if x.device == device(2) {
            x.at = at(3 * 86_400);
        }
    }

    let config = Config {
        allowed: [crate::recommend::Identity::Hash].into(),
        ..Config::default()
    };
    let apps = group(&ev, &[], &mut ids()).applications;
    let report = recommend(&ev, &apps, None, &config, at(0), &mut ids());
    let imported_rec = report
        .recommendations
        .iter()
        .find(|r| r.evidence.files.contains(&sha(1)))
        .unwrap();
    let agent_rec = report
        .recommendations
        .iter()
        .find(|r| r.evidence.files.contains(&sha(2)))
        .unwrap();

    let mut prov = BTreeMap::new();
    prov.insert(
        sha(1),
        Provenance {
            agent: 0,
            imported: [(DiscoverySource::Csv, 4)].into(),
        },
    );
    prov.insert(
        sha(2),
        Provenance {
            agent: 4,
            imported: BTreeMap::new(),
        },
    );

    let group_id = uuid(0x900);
    let dest = Destination {
        group: Some(group_id),
        allowlist: None,
        global: false,
        devices: 10,
    };
    let sim = replayed();
    let mut check_ctx = ctx(&ev, &dest, Some(&sim), None);
    check_ctx.provenance = Some(&prov);

    let settings = Settings::default();
    let imported_g = check(imported_rec, &check_ctx, &settings);
    assert_eq!(ids_of(&imported_g), [GuardId::ImportedOnlyEvidence]);
    assert_eq!(imported_g[0].severity, Severity::Hold);

    let agent_g = check(agent_rec, &check_ctx, &settings);
    assert!(agent_g.is_empty(), "{agent_g:#?}");

    // Floor cannot be lowered below Hold.
    let mut lowered = Settings::default();
    assert_eq!(
        lowered.set_severity(GuardId::ImportedOnlyEvidence, Severity::Warn),
        Err(SettingsError::BelowFloor {
            id: GuardId::ImportedOnlyEvidence,
            floor: Severity::Hold,
        })
    );

    // Put both through review intake and auto_select in an auto-apply group:
    // the imported-only recommendation is skipped with a Hold reason, and the
    // agent-evidenced one is picked.
    let checked = vec![
        Checked {
            recommendation: imported_rec,
            guardrails: imported_g,
            simulation: Some(sim.clone()),
            destination: dest.clone(),
        },
        Checked {
            recommendation: agent_rec,
            guardrails: agent_g,
            simulation: Some(sim),
            destination: dest,
        },
    ];
    let mut next = ids();
    let run = next();
    let added = intake(&[], &checked, run, at(0), &mut next);
    assert_eq!(added.items.len(), 2);

    let auto = AutoApply {
        mode: Mode::AutoApply,
        destinations: [group_id].into(),
        ..AutoApply::default()
    };
    let selection = auto_select(&added.items, &auto, 0);
    let imported_item = added
        .items
        .iter()
        .find(|i| i.files.contains(&sha(1)))
        .unwrap();
    let agent_item = added
        .items
        .iter()
        .find(|i| i.files.contains(&sha(2)))
        .unwrap();
    assert_eq!(selection.chosen, [agent_item.id]);
    assert!(
        selection
            .skipped
            .iter()
            .any(|(id, why)| *id == imported_item.id && why.contains("Hold")),
        "{selection:?}"
    );
}

#[test]
fn g003_shell_and_interpreter_parents_are_blocked_and_list_cannot_be_emptied() {
    let sha_val = "aa".repeat(32);
    for (field, bad) in [
        ("parent.path", r"C:\Windows\System32\cmd.exe"),
        (
            "parent.path",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ),
        ("parent.file_name", "explorer.exe"),
        ("parent.file_name", "python.exe"),
        ("parent.file_name", "WINWORD.EXE"),
        ("grandparent.path", r"C:\Programs\msedge.exe"),
        ("grandparent.file_name", "wsmprovhost.exe"),
        ("grandparent.path", r"C:\Program Files\nodejs\node.exe"),
        ("grandparent.file_name", "mshta.exe"),
        ("parent.file_name", "*"),
    ] {
        let r = rule(json!({"all": [
            crit("hash.sha256", "equals", &[&sha_val]),
            crit(field, "equals", &[bad]),
        ]}));
        let found = check_rule(&r, &Settings::default());
        assert!(
            ids_of(&found).contains(&GuardId::ShellOrInterpreterParent),
            "{field}={bad} should trigger G003: {found:?}"
        );
        assert_eq!(worst(&found), Some(Severity::Block));
    }
    // A dedicated non-shell internal updater passes G003.
    let ok = rule(json!({"all": [
        crit("hash.sha256", "equals", &[&sha_val]),
        crit("parent.path", "equals", &[r"C:\Program Files\Acme\updater.exe"]),
    ]}));
    assert!(check_rule(&ok, &Settings::default()).is_empty());

    let parent = crit("parent.file_name", "wildcard", &["pyth?n*.exe"]);
    for (context, blocked) in [
        (parent.clone(), true),
        (crit("parent.path", "starts_with", &[r"C:\Acme"]), true),
        (
            crit("parent.path", "wildcard", &[r"C:\*\updater.exe"]),
            false,
        ),
        (
            crit("grandparent.path", "wildcard", &[r"C:\Acme\update*"]),
            true,
        ),
        (crit("parent.hash_sha256", "contains", &["abcd"]), true),
        (json!({"not": parent}), false),
        (
            json!({"not": crit("grandparent.file_name", "not_equals", &["cmd.exe"])}),
            true,
        ),
        (
            crit("grandparent.file_name", "wildcard", &["acme-*.exe"]),
            false,
        ),
    ] {
        let r = rule(json!({"all": [crit("hash.sha256", "equals", &[&sha_val]), context]}));
        assert_eq!(of(&r).contains(&GuardId::ShellOrInterpreterParent), blocked);
    }

    assert!(is_blocked_parent(
        "fleet-*.exe",
        &["fleet-agent".to_owned()].into()
    ));

    // G003 cannot be lowered below Block.
    let mut s = Settings::default();
    assert_eq!(
        s.set_severity(GuardId::ShellOrInterpreterParent, Severity::Hold),
        Err(SettingsError::BelowFloor {
            id: GuardId::ShellOrInterpreterParent,
            floor: Severity::Block,
        })
    );
    // blocked_parents cannot be emptied through API/JSON or stored settings.
    assert!(serde_json::from_value::<Settings>(json!({ "blocked_parents": [] })).is_err());
    s.blocked_parents.clear();
    assert_eq!(s.check(), Err(SettingsError::EmptyBlockedParents));
}

#[test]
fn custom_tenant_guardrails_evaluate_e02_conditions_and_categories() {
    let ev = signed_ev(&[1, 2], 3);
    let rec = rec_of(&ev);
    let dest = Destination::default();
    let sim = replayed();

    // E02 condition language custom guardrail: hold any rule covering product "Suite".
    let condition: Match =
        serde_json::from_value(crit("meta.product_name", "equals", &["Suite"])).unwrap();
    let settings = Settings {
        custom_guardrails: vec![
            CustomGuardrail {
                id: "block-suite-product".into(),
                description: Some("Suite is banned by tenant policy".into()),
                severity: Severity::Block,
                condition: Some(condition),
                categories: Vec::new(),
            },
            CustomGuardrail {
                id: "no-remote-access".into(),
                description: Some("no rules for remote access tools".into()),
                severity: Severity::Hold,
                condition: None,
                categories: vec![crate::catalogue::Category::RemoteAccess],
            },
        ],
        ..Settings::default()
    };
    assert!(settings.check().is_ok());

    let res = check(&rec, &ctx(&ev, &dest, Some(&sim), None), &settings);
    assert!(
        res.iter().any(|r| r.id == GuardId::Custom
            && r.custom_id.as_deref() == Some("block-suite-product")
            && r.severity == Severity::Block),
        "{res:#?}"
    );

    // Category-based custom guardrail triggers when catalogue assessment matches.
    let cat_settings = Settings {
        custom_guardrails: vec![CustomGuardrail {
            id: "no-remote-access".into(),
            description: Some("no rules for remote access tools".into()),
            severity: Severity::Block,
            condition: None,
            categories: vec![crate::catalogue::Category::RemoteAccess],
        }],
        ..Settings::default()
    };
    let assessment = crate::catalogue::Assessment {
        application: uuid(77),
        entry: "remote-tool".into(),
        name: "Remote Tool".into(),
        category: crate::catalogue::Category::RemoteAccess,
        risk: Some(3),
        business_value: Some(3),
        combined: Some(3),
        review_priority: false,
        end_of_life: false,
        below_min_version: Vec::new(),
        version_risks: Vec::new(),
        matched_files: vec![sha(1)],
    };
    let mut c = ctx(&ev, &dest, Some(&sim), None);
    c.catalogue = Some(&assessment);
    let res = check(&rec, &c, &cat_settings);
    assert!(
        res.iter().any(|r| r.id == GuardId::Custom
            && r.custom_id.as_deref() == Some("no-remote-access")
            && r.severity == Severity::Block),
        "{res:#?}"
    );
    c.catalogue = None;
    assert!(
        !check(&rec, &c, &cat_settings)
            .iter()
            .any(|r| r.id == GuardId::Custom)
    );

    // Malformed custom guardrail (neither condition nor categories) fails check().
    let invalid = Settings {
        custom_guardrails: vec![CustomGuardrail {
            id: "empty".into(),
            description: None,
            severity: Severity::Warn,
            condition: None,
            categories: Vec::new(),
        }],
        ..Settings::default()
    };
    assert!(matches!(
        invalid.check(),
        Err(SettingsError::InvalidCustomGuardrail { .. })
    ));
}
