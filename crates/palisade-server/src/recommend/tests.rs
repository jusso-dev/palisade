use palisade_policy::model::{Criterion, Operator, PolicyDocument};
use serde_json::json;

use super::*;
use crate::apps::evidence::Sighting;
use crate::apps::fixture::{Ev, Rec, at, device, ids, sha};
use crate::apps::grouping::group;

const PF: &str = r"C:\Program Files";

fn run(ev: &Evidence, config: &Config) -> Report {
    let apps = group(ev, &[], &mut ids()).applications;
    recommend(ev, &apps, None, config, at(0), &mut ids())
}

fn only(r: &Report) -> &Recommendation {
    assert_eq!(r.recommendations.len(), 1, "{:#?}", r.recommendations);
    &r.recommendations[0]
}

/// A signed product: a program in two versions and a library, run on two
/// devices.
fn signed() -> Evidence {
    Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "2.1.0.0")
                .name("suite.exe"),
            &format!(r"{PF}\Suite\suite.exe"),
            &[1, 2],
        )
        .file(
            &Rec::pe(sha(2), "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "2.0.5.0")
                .name("suite.exe"),
            &format!(r"{PF}\Suite\old\suite.exe"),
            &[1],
        )
        .file(
            &Rec::pe(sha(3), "dll")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "2.1.0.0"),
            &format!(r"{PF}\Suite\core.dll"),
            &[1, 2],
        )
        .runs(sha(1), 1, 3)
        .runs(sha(1), 2, 3)
        .runs(sha(2), 1, 2)
        .runs(sha(2), 2, 1)
        .loads(sha(3), sha(1), 1, 3)
        .loads(sha(3), sha(1), 2, 3)
        .build()
}

/// An unsigned in-house tool at `path` (user-writable or not), run on two
/// devices.
fn unsigned_tool(path: &str, writable: bool) -> Evidence {
    let mut ev = Ev::default()
        .file(&Rec::pe(sha(7), "exe").name("tool.exe"), path, &[])
        .runs(sha(7), 1, 3)
        .runs(sha(7), 2, 3)
        .build();
    for d in [1, 2] {
        ev.add_sighting(
            sha(7),
            Sighting {
                device: device(d),
                path: Some(path.into()),
                user_writable: Some(writable),
                fixed_volume: Some(true),
                first_seen: Some(at(0)),
            },
        );
    }
    ev
}

#[test]
fn an_unsigned_tool_in_an_admin_only_folder_gets_a_hash_rule_with_a_path_alternative() {
    let r = run(
        &unsigned_tool(r"C:\Tools\tool.exe", false),
        &Config::default(),
    );
    let rec = only(&r);
    assert_eq!(rec.chosen.identity, Identity::Hash);
    assert_eq!(rec.chosen.rules.len(), 1);
    let alt: Vec<Identity> = rec.alternatives.iter().map(|a| a.identity).collect();
    assert_eq!(alt, [Identity::Path]);
    let path = &rec.alternatives[0];
    assert!(path.risks.iter().any(|r| r.code == "path_trust"));
    assert!(
        rec.refused.iter().any(
            |x| x.identity == Identity::PublisherProduct && x.reason.contains("trusted signer")
        )
    );
    assert_eq!(rec.evidence.executions, 6);
    assert_eq!(rec.evidence.devices, 2);
    assert!(rec.explanation.starts_with("Allows the file"));
    assert!(rec.explanation.contains("6 execution(s) on 2 device(s)"));
}

#[test]
fn a_user_writable_folder_never_gets_a_path_rule() {
    let r = run(
        &unsigned_tool(r"C:\Users\ann\Downloads\tool.exe", true),
        &Config::default(),
    );
    let rec = only(&r);
    assert_eq!(rec.chosen.identity, Identity::Hash);
    assert!(rec.alternatives.is_empty());
    assert!(rec.refused.iter().any(|x| x.identity == Identity::Path));
    assert!(
        rec.chosen
            .risks
            .iter()
            .any(|r| r.code == "user_writable_location")
    );
    // Even when only path rules are allowed, none is made.
    let config = Config {
        allowed: [Identity::Path].into(),
        ..Config::default()
    };
    let r = run(
        &unsigned_tool(r"C:\Users\ann\Downloads\tool.exe", true),
        &config,
    );
    assert!(r.recommendations.is_empty());
    assert_eq!(r.skipped[0].reason, SkipReason::NoIdentity);
}

#[test]
fn unknown_acl_or_volume_is_not_proof() {
    let mut ev = unsigned_tool(r"C:\Tools\tool.exe", false);
    ev.sightings.get_mut(&sha(7)).unwrap()[0].fixed_volume = None;
    let rec = only(&run(&ev, &Config::default())).clone();
    assert!(
        rec.alternatives.is_empty(),
        "one sighting off a known fixed disk refuses the path"
    );
    let mut ev = unsigned_tool(r"C:\Tools\tool.exe", false);
    ev.sightings.get_mut(&sha(7)).unwrap()[1].user_writable = None;
    assert!(only(&run(&ev, &Config::default())).alternatives.is_empty());
}

#[test]
fn a_signed_product_gets_publisher_product_and_the_lowest_version() {
    let r = run(&signed(), &Config::default());
    let rec = only(&r);
    // Strongest: hash first, publisher with version as the alternative.
    assert_eq!(rec.chosen.identity, Identity::Hash);
    let alt: Vec<Identity> = rec.alternatives.iter().map(|a| a.identity).collect();
    assert_eq!(
        alt,
        [
            Identity::PublisherProductVersion,
            Identity::PublisherProduct,
            Identity::Path
        ]
    );

    let tolerant = Config {
        preference: Preference::UpdateTolerant,
        ..Config::default()
    };
    let r = run(&signed(), &tolerant);
    let rec = only(&r);
    assert_eq!(rec.chosen.identity, Identity::PublisherProductVersion);
    let Match::All(all) = &rec.chosen.rules[0].match_ else {
        panic!("{:?}", rec.chosen.rules[0].match_)
    };
    let values: Vec<(Field, Operator, &str)> = all
        .iter()
        .map(|m| match m {
            Match::Criterion(c) => (c.field, c.operator, c.values[0].as_str()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        values,
        [
            (Field::SignerPublisher, Operator::Equals, "Vendor"),
            (Field::MetaProductName, Operator::Equals, "Suite"),
            (Field::MetaFileVersion, Operator::VersionGe, "2.0.5.0"),
        ]
    );
    assert_eq!(
        rec.explanation,
        "Allows files signed by Vendor for product Suite, version 2.0.5.0 or later: 3 file(s) of Suite. Covers 15 execution(s) on 2 device(s). Allows no other file in your repository."
    );
    assert!(
        rec.chosen.rules[0]
            .object_types
            .contains(&ObjectType::Library)
    );
    assert_eq!(rec.evidence.publishers, ["Vendor"]);
}

#[test]
fn no_bare_publisher_rule_is_ever_made() {
    // Signed, but no product name in the version resource.
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe").signed("Vendor", "Suite"),
            r"C:\a\x.exe",
            &[1],
        )
        .runs(sha(1), 1, 3)
        .runs(sha(1), 2, 3)
        .build();
    let rec = only(&run(&ev, &Config::default())).clone();
    let publisher_rule = |p: &Proposal| {
        p.rules
            .iter()
            .any(|r| matches!(&r.match_, Match::Criterion(c) if c.field == Field::SignerPublisher))
    };
    assert!(!publisher_rule(&rec.chosen));
    assert!(rec.alternatives.iter().all(|a| !publisher_rule(a)));
    assert!(
        rec.refused
            .iter()
            .any(|x| x.reason.contains("bare publisher"))
    );
}

#[test]
fn a_publisher_rule_that_over_matches_says_so() {
    let mut ev = signed();
    // Another Suite file in the repository that never ran.
    ev.add_identity(
        sha(9),
        &Rec::pe(sha(9), "exe")
            .signed("Vendor", "Suite")
            .product("Vendor", "Suite", "3.0.0.0")
            .content(),
    );
    let rec = only(&run(&ev, &Config::default())).clone();
    let ppv = rec
        .alternatives
        .iter()
        .find(|a| a.identity == Identity::PublisherProductVersion)
        .unwrap();
    assert_eq!(ppv.also_allows, [sha(9)]);
    assert!(ppv.risks.iter().any(|r| r.code == "over_match"));
    // The hash rule allows only the evidence.
    assert!(rec.chosen.also_allows.is_empty());
    assert!(r_skipped(&run(&ev, &Config::default()), sha(9)).is_some());
}

fn r_skipped(r: &Report, s: Sha256Hex) -> Option<&SkipReason> {
    r.skipped.iter().find(|x| x.sha256 == s).map(|x| &x.reason)
}

#[test]
fn drivers_get_hash_only() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "driver")
                .signed("Vendor", "Drv")
                .product("Vendor", "Drv", "1.0"),
            r"C:\Windows\System32\drivers\x.sys",
            &[1],
        )
        .runs(sha(1), 1, 3)
        .runs(sha(1), 2, 3)
        .build();
    let rec = only(&run(&ev, &Config::default())).clone();
    assert_eq!(rec.chosen.identity, Identity::Hash);
    assert!(rec.alternatives.is_empty());
    assert_eq!(rec.chosen.rules[0].object_types, [ObjectType::Driver]);
}

#[test]
fn thin_evidence_masquerades_and_non_executables_are_skipped() {
    let ev = Ev::default()
        .file(&Rec::pe(sha(1), "exe"), r"C:\a\once.exe", &[1])
        .runs(sha(1), 1, 1)
        .file(
            &Rec::pe(sha(2), "exe").masquerade(80),
            r"C:\a\fake.exe",
            &[1],
        )
        .runs(sha(2), 1, 5)
        .runs(sha(2), 2, 5)
        .file(&Rec::kind(sha(3), "text"), r"C:\a\readme.txt", &[1])
        .runs(sha(4), 2, 1)
        .build();
    let r = run(&ev, &Config::default());
    assert!(r.recommendations.is_empty());
    assert_eq!(
        r_skipped(&r, sha(1)),
        Some(&SkipReason::Insufficient {
            executions: 1,
            devices: 1
        })
    );
    assert_eq!(r_skipped(&r, sha(2)), Some(&SkipReason::Masquerade));
    assert_eq!(r_skipped(&r, sha(3)), Some(&SkipReason::NotExecutable));
}

#[test]
fn a_single_device_tenant_needs_one_device() {
    let ev = Ev::default()
        .file(&Rec::pe(sha(1), "exe"), r"C:\a\x.exe", &[1])
        .runs(sha(1), 1, 3)
        .build();
    assert_eq!(run(&ev, &Config::default()).recommendations.len(), 1);
}

#[test]
fn a_captured_application_is_recommended_before_it_runs() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe").name("lob.exe"),
            r"C:\Lob\lob.exe",
            &[9],
        )
        .build();
    let mut apps = group(&ev, &[], &mut ids()).applications;
    if apps.is_empty() {
        apps.push(Application {
            id: crate::apps::fixture::uuid(5),
            keys: Vec::new(),
            name: "Lob".into(),
            custom_name: true,
            vendor: None,
            version_range: None,
            members: vec![crate::apps::Member {
                sha256: sha(1),
                role: crate::apps::Role::MainExe,
                confidence: 100,
                version: None,
                pinned: true,
            }],
            publishers: Vec::new(),
            install_locations: Vec::new(),
            product_codes: Vec::new(),
            pfns: Vec::new(),
            source: Source::Capture,
            confidence: 100,
            shared_component: false,
            first_seen: None,
            last_active: None,
            last_seen: None,
            device_count: 0,
            user_count: 0,
            tags: Vec::new(),
            category: None,
            excluded: Vec::new(),
        });
    }
    let r = recommend(&ev, &apps, None, &Config::default(), at(0), &mut ids());
    let rec = only(&r);
    assert!(rec.evidence.asserted);
    assert!(rec.explanation.contains("not yet seen running"));
}

fn policy(rules: serde_json::Value, kind: &str) -> PolicyDocument {
    serde_json::from_value(json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01900000-0000-7000-8000-0000000000a1",
            "name": "Current",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01900000-0000-7000-8000-0000000000a2"],
        },
        "rule_sets": [{
            "id": "01900000-0000-7000-8000-0000000000a2",
            "name": "Rules",
            "kind": kind,
            "rules": rules,
        }],
    }))
    .unwrap()
}

#[test]
fn files_the_current_policy_allows_or_denies_are_skipped() {
    let ev = unsigned_tool(r"C:\Tools\tool.exe", false);
    let apps = group(&ev, &[], &mut ids()).applications;
    let rule = |action: &str| {
        json!([{
            "id": "01900000-0000-7000-8000-0000000000a3",
            "name": "Existing",
            "object_types": ["executable"],
            "match": {"criterion": Criterion::new(Field::HashSha256, Operator::Equals, [sha(7).to_string()])},
            "action": {"type": action},
        }])
    };
    for (action, kind, want) in [
        ("allow", "allowlist", SkipReason::AlreadyAllowed),
        ("deny", "blocklist", SkipReason::Denied),
    ] {
        let validated = policy(rule(action), kind).validate().unwrap();
        let e = Evaluator::new(&validated).unwrap();
        let r = recommend(&ev, &apps, Some(&e), &Config::default(), at(0), &mut ids());
        assert!(r.recommendations.is_empty(), "{action}");
        assert_eq!(r_skipped(&r, sha(7)), Some(&want));
    }
}

#[test]
fn every_recommended_rule_validates_and_is_marked_as_a_recommendation() {
    let r = run(&signed(), &Config::default());
    let rec = only(&r);
    let mut rules: Vec<Rule> = Vec::new();
    for p in std::iter::once(&rec.chosen).chain(&rec.alternatives) {
        for rule in &p.rules {
            assert_eq!(rule.metadata.source, Some(RuleSource::Recommendation));
            // Reviewed within a year (ISM-1582): 2026-11-01 + 365 days.
            assert_eq!(rule.metadata.review_by.unwrap().to_string(), "2027-11-01");
            assert!(rule.name.starts_with("Allow Suite by "));
            assert!(rule.enabled);
        }
        rules.extend(p.rules.iter().cloned());
    }
    // Together they still validate (distinct IDs).
    draft::validate(&rules).unwrap();
}

#[test]
fn many_files_are_split_into_criteria_of_at_most_25_values() {
    let mut ev = Ev::default();
    for n in 1..=30u8 {
        ev = ev
            .file(
                &Rec::pe(sha(n), "dll"),
                &format!(r"{PF}\Big\lib{n}.dll"),
                &[1],
            )
            .runs(sha(n), 1, 3);
    }
    let r = run(&ev.build(), &Config::default());
    let rec = only(&r);
    assert_eq!(rec.chosen.identity, Identity::Hash);
    assert_eq!(rec.chosen.rules.len(), 2);
    assert!(rec.chosen.rules[1].name.ends_with("(2)"));
    assert_eq!(rec.evidence.files.len(), 30);
}

#[test]
fn the_limit_caps_a_run_and_keys_are_stable() {
    let mut ev = Ev::default();
    for n in 1..=3u8 {
        ev = ev
            .file(&Rec::pe(sha(n), "exe"), &format!(r"C:\x{n}\t.exe"), &[1])
            .runs(sha(n), 1, 3);
    }
    let ev = ev.build();
    let config = Config {
        max_recommendations: 2,
        ..Config::default()
    };
    let a = run(&ev, &config);
    assert_eq!(a.recommendations.len(), 2);
    assert_eq!(
        a.skipped
            .iter()
            .filter(|s| s.reason == SkipReason::OverLimit)
            .count(),
        1
    );
    let b = run(&ev, &config);
    let keys = |r: &Report| {
        r.recommendations
            .iter()
            .map(|x| x.key.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&a), keys(&b));
}

#[test]
fn a_shared_component_carries_its_risk() {
    let mut ev = Ev::default().file(
        &Rec::kind(sha(9), "msix").pfn("Runtime_x", true),
        r"C:\a\rt.msix",
        &[1],
    );
    ev = ev.runs(sha(9), 1, 3);
    let rec = only(&run(&ev.build(), &Config::default())).clone();
    assert!(
        rec.chosen
            .risks
            .iter()
            .any(|r| r.code == "shared_component")
    );
}

#[test]
fn object_types_follow_the_file_kind() {
    let t = |r: Rec| draft::object_type(&FileFacts::from_content(&r.content()));
    assert_eq!(t(Rec::pe(sha(1), "exe")), Some(ObjectType::Executable));
    assert_eq!(t(Rec::kind(sha(1), "msi")), Some(ObjectType::Installer));
    assert_eq!(t(Rec::kind(sha(1), "msix")), Some(ObjectType::PackagedApp));
    assert_eq!(t(Rec::kind(sha(1), "text")), None);
    let mut m = Rec::kind(sha(1), "script").map().clone();
    m["kind"]["value"]["script_kind"] = json!("power_shell");
    assert_eq!(
        draft::object_type(&FileFacts::from_map(&m)),
        Some(ObjectType::Script(
            palisade_policy::model::ScriptKind::Powershell
        ))
    );
    assert_eq!(draft::safe_path(r"relative\x.exe"), None);
    assert!(draft::safe_path(r"C:\Tools\x.exe").is_some());
}

#[path = "pilot.rs"]
mod pilot;
