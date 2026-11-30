use serde_json::{Value, json};

use super::*;
use crate::apps::fixture::{Ev, Rec, at, ids, sha};
use crate::apps::grouping::group;
use crate::recommend::guard::{self, Context, Destination, GuardId, Settings, Simulation};
use crate::recommend::{Config, recommend};

const PF: &str = r"C:\Program Files";

fn entry(id: &str, publisher: &str, product: &str, category: &str) -> Value {
    json!({
        "id": id,
        "name": product,
        "vendor": "Example Org",
        "category": category,
        "identification": {
            "signers": [{"publisher": publisher}],
            "products": [product],
            "main_executables": ["editor.exe"],
            "min_supported_version": "2.0.0.0",
        },
        "recommended_rules": ["publisher_product_version"],
        "risk": {"code_execution_surface": 1},
        "business_value": {"score": 6, "rationale": "used daily"},
        "cpe": ["cpe:2.3:a:example:editor:*:*:*:*:*:*:*:*"],
        "last_reviewed": "2026-11-01",
    })
}

fn catalogue(version: &str, entries: Vec<Value>) -> Value {
    json!({"format": FORMAT, "version": version, "date": "2026-11-29", "entries": entries})
}

fn load(v: &Value) -> Result<Catalogue, CatalogueError> {
    Catalogue::from_json(&v.to_string())
}

fn base() -> Catalogue {
    load(&catalogue(
        "1.0.0",
        vec![
            entry("org.example.editor", "Vendor", "Editor", "productivity"),
            entry("org.example.remote", "Remote Co", "Remote", "remote_access"),
        ],
    ))
    .unwrap()
}

#[test]
fn a_valid_catalogue_loads() {
    let c = base();
    assert_eq!(c.entries.len(), 2);
    assert_eq!(c.entry("org.example.editor").unwrap().vendor, "Example Org");
}

#[test]
fn a_name_alone_never_identifies_an_entry() {
    let mut e = entry("org.example.x", "Vendor", "X", "other");
    e["identification"] = json!({"main_executables": ["x.exe"], "products": ["X"]});
    e["recommended_rules"] = json!([]);
    let err = load(&catalogue("1.0.0", vec![e])).unwrap_err();
    assert!(err.0.iter().any(|m| m.contains("a name alone")), "{err}");
    // A signer without a product is not enough either.
    let mut e = entry("org.example.x", "Vendor", "X", "other");
    e["identification"]["products"] = json!([]);
    e["recommended_rules"] = json!([]);
    assert!(load(&catalogue("1.0.0", vec![e])).is_err());
    // A package with its publisher is.
    let mut e = entry("org.example.x", "Vendor", "X", "other");
    e["identification"] = json!({"packages": [{"pfn": "Example.X_abc", "publisher": "Vendor"}]});
    e["recommended_rules"] = json!(["package_family"]);
    assert!(load(&catalogue("1.0.0", vec![e])).is_ok());
}

#[test]
fn bad_catalogues_report_every_problem() {
    let mut bad = entry("Not A Slug", "Vendor", "X", "other");
    bad["risk"]["credential_access"] = json!(7);
    bad["business_value"]["score"] = json!(0);
    bad["last_reviewed"] = json!("yesterday");
    bad["identification"]["signers"][0]["tbs_hash"] = json!("xyz");
    bad["identification"]["min_supported_version"] = json!("latest");
    bad["members"] = json!(["org.example.missing"]);
    let dup = entry("org.example.dup", "V", "D", "other");
    let v = json!({"format": "other", "version": "1.0", "date": "2026/11/29",
                   "entries": [bad, dup.clone(), dup]});
    let err = load(&v).unwrap_err();
    for needle in [
        "the format is other",
        "not a semantic version",
        "not YYYY-MM-DD",
        "not a lowercase reverse-DNS slug",
        "factors run 0 to 3",
        "business_value needs",
        "last_reviewed",
        "not a SHA-256 TBS hash",
        "numeric min_supported_version",
        "is not in the catalogue",
        "used twice",
    ] {
        assert!(err.0.iter().any(|m| m.contains(needle)), "{needle}: {err}");
    }
    // Unknown fields are refused.
    let mut e = entry("org.example.x", "V", "X", "other");
    e["trust_automatically"] = json!(true);
    assert!(load(&catalogue("1.0.0", vec![e])).is_err());
}

#[test]
fn known_malicious_entries_offer_no_allow_templates() {
    let e = entry("org.example.bad", "Bad Co", "Bad", "known_malicious");
    let err = load(&catalogue("1.0.0", vec![e])).unwrap_err();
    assert!(err.0.iter().any(|m| m.contains("deny templates only")));
    let mut e = entry("org.example.bad", "Bad Co", "Bad", "known_malicious");
    e["recommended_rules"] = json!([]);
    assert!(load(&catalogue("1.0.0", vec![e])).is_ok());
}

#[test]
fn the_risk_model_is_reproducible_from_the_factors() {
    assert_eq!(RiskFactors::default().score(), 1);
    let max = RiskFactors {
        remote_control_capability: 3,
        credential_access: 3,
        code_execution_surface: 3,
        known_exploited_vulns: 50,
        eol_status: true,
        update_cadence: 3,
        signing_hygiene: 3,
        data_exfil_potential: 3,
        admin_required: true,
    };
    assert_eq!(max.score(), 10);
    let remote = RiskFactors {
        remote_control_capability: 3,
        data_exfil_potential: 3,
        ..RiskFactors::default()
    };
    // 1 + round(9 * 7/24) = 1 + round(2.625) = 4.
    assert_eq!(remote.score(), 4);
    let mid = RiskFactors {
        code_execution_surface: 1,
        ..RiskFactors::default()
    };
    // 1 + round(9 * 1/24) = 1.
    assert_eq!(mid.score(), 1);
}

#[test]
fn the_combined_rating_follows_the_formula() {
    assert_eq!(combined(9, 3), 9, "risk outweighs business");
    assert_eq!(combined(3, 9), 4, "0.8*3 + 0.2*9 = 4.2");
    assert_eq!(combined(5, 5), 5);
    assert_eq!(combined(1, 10), 3, "0.8 + 2 = 2.8");
}

fn evidence() -> Evidence {
    Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .signed("Vendor", "Editor")
                .product("Vendor", "Editor", "2.5.0.0")
                .name("editor.exe"),
            &format!(r"{PF}\Editor\editor.exe"),
            &[1, 2],
        )
        .file(
            &Rec::pe(sha(2), "dll")
                .signed("Vendor", "Editor")
                .product("Vendor", "Editor", "1.9.0.0"),
            &format!(r"{PF}\Editor\old.dll"),
            &[1, 2],
        )
        // Same name, other signer: never a match.
        .file(
            &Rec::pe(sha(3), "exe")
                .signed("Someone Else", "Editor")
                .product("Someone Else", "Editor", "2.5.0.0")
                .name("editor.exe"),
            r"C:\Tools\editor.exe",
            &[3],
        )
        // Unsigned with the right product name: never a match.
        .file(
            &Rec::pe(sha(4), "exe")
                .product("Vendor", "Editor", "2.5.0.0")
                .name("editor.exe"),
            r"C:\Other\editor.exe",
            &[4],
        )
        .runs(sha(1), 1, 3)
        .runs(sha(1), 2, 3)
        .build()
}

fn accepted(c: Catalogue) -> State {
    let mut s = State::new();
    s.stage(c).unwrap();
    s.accept("ann").unwrap();
    s
}

#[test]
fn matching_needs_the_signer_and_product_and_never_the_name() {
    let ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    let state = accepted(base());
    let m = match_applications(&state.effective(), &apps, &ev);
    assert_eq!(m.assessed.len(), 1, "{m:#?}");
    let a = &m.assessed[0];
    assert_eq!(a.entry, "org.example.editor");
    assert_eq!(a.matched_files, [sha(1), sha(2)]);
    assert_eq!(a.below_min_version, [sha(2)]);
    assert_eq!(a.category, Category::Productivity);
    assert!(!a.review_priority);
    let matched: BTreeSet<Sha256Hex> = m
        .assessed
        .iter()
        .flat_map(|a| a.matched_files.clone())
        .collect();
    assert!(!matched.contains(&sha(3)) && !matched.contains(&sha(4)));
    // A pinned TBS hash must match too.
    let mut pinned = base();
    pinned.entries[0].identification.signers[0].tbs_hash = Some("cd".repeat(32));
    let m = match_applications(&pinned.entries, &apps, &ev);
    assert!(m.assessed.is_empty());
    pinned.entries[0].identification.signers[0].tbs_hash = Some("AB".repeat(32));
    assert_eq!(
        match_applications(&pinned.entries, &apps, &ev)
            .assessed
            .len(),
        1
    );
}

#[test]
fn an_application_matching_two_entries_is_ambiguous() {
    let ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    let mut c = base();
    let mut twin = c.entries[0].clone();
    twin.id = "org.example.twin".into();
    c.entries.push(twin);
    let m = match_applications(&c.entries, &apps, &ev);
    assert!(m.assessed.is_empty());
    assert_eq!(
        m.ambiguous[0].entries,
        ["org.example.editor", "org.example.twin"]
    );
}

#[test]
fn updates_wait_for_acceptance_and_the_overlay_survives() {
    let mut s = State::new();
    assert!(s.effective().is_empty(), "nothing accepted yet");
    let log = s.stage(base()).unwrap();
    assert_eq!(log.from, None);
    assert_eq!(log.added.len(), 2);
    assert!(s.effective().is_empty(), "staged is not accepted");
    s.accept("ann").unwrap();
    assert_eq!(s.effective().len(), 2);
    assert_eq!(s.accepted_by.as_deref(), Some("ann"));

    s.set_override(
        "org.example.editor",
        Override {
            category: Some(Category::DeveloperTools),
            business_value: Some(9),
            ..Override::default()
        },
    )
    .unwrap();
    s.set_override(
        "org.example.remote",
        Override {
            disabled: true,
            ..Override::default()
        },
    )
    .unwrap();

    let mut next = base();
    next.version = "1.1.0".into();
    next.entries[0].business_value.score = 7;
    next.entries.remove(1);
    next.entries.push(
        serde_json::from_value(entry("org.example.viewer", "Vendor", "Viewer", "media")).unwrap(),
    );
    let log = s.stage(next).unwrap();
    assert_eq!(log.from.as_deref(), Some("1.0.0"));
    assert_eq!(log.added, ["org.example.viewer"]);
    assert_eq!(log.changed, ["org.example.editor"]);
    assert_eq!(log.removed, ["org.example.remote"]);
    // Until accepted, matching still uses 1.0.0.
    assert_eq!(s.accepted.as_ref().unwrap().version, "1.0.0");
    s.accept("bob").unwrap();
    let e = s.effective();
    let editor = e.iter().find(|x| x.id == "org.example.editor").unwrap();
    assert_eq!(editor.category, Category::DeveloperTools);
    assert_eq!(
        editor.business_value.score, 9,
        "the overlay wins over the update"
    );
    assert!(e.iter().any(|x| x.id == "org.example.viewer"));

    // Older or equal versions are refused; bad overrides too.
    assert!(s.stage(base()).is_err());
    assert!(s.accept("bob").is_err(), "nothing staged");
    assert!(
        s.set_override(
            "x",
            Override {
                business_value: Some(11),
                ..Override::default()
            }
        )
        .is_err()
    );
    // Matching off, or updates off.
    s.enabled = false;
    assert!(s.effective().is_empty());
    s.auto_update = AutoUpdate::Off;
    let mut later = base();
    later.version = "2.0.0".into();
    assert!(s.stage(later).is_err());
}

#[test]
fn version_order() {
    assert!(newer("1.0.1", "1.0.0"));
    assert!(newer("1.0.0", "1.0.0-rc.1"));
    assert!(!newer("1.0.0", "1.0.0"));
    assert!(!newer("0.9.9", "1.0.0"));
    assert!(newer("10.0.0", "9.9.9"));
}

fn rec_and_assessment(
    category: &str,
    risk: Value,
) -> (crate::recommend::Report, Matching, Evidence) {
    let ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    let mut e = entry("org.example.editor", "Vendor", "Editor", category);
    e["risk"] = risk;
    e["identification"]["min_supported_version"] = json!("1.0.0.0");
    let c = load(&catalogue("1.0.0", vec![e])).unwrap();
    let m = match_applications(&c.entries, &apps, &ev);
    let r = recommend(&ev, &apps, None, &Config::default(), at(0), &mut ids());
    (r, m, ev)
}

#[test]
fn recommendations_carry_the_rating_and_risky_ones_are_held() {
    let sim = Simulation {
        events: 3,
        newly_allowed: 3,
        ..Simulation::default()
    };
    let dest = Destination::default();
    let settings = Settings {
        min_days_observed: 0,
        ..Settings::default()
    };
    // A plain productivity app: annotated, not held.
    let (mut r, m, ev) = rec_and_assessment("productivity", json!({}));
    annotate(&mut r, &m);
    let rec = r
        .recommendations
        .iter()
        .find(|x| x.evidence.files.contains(&sha(1)))
        .unwrap();
    let note = rec
        .chosen
        .risks
        .iter()
        .find(|x| x.code == "catalogue")
        .unwrap();
    assert!(note.note.contains("risk 1/10"), "{}", note.note);
    let ctx = |a| Context {
        evidence: &ev,
        current: None,
        destination: &dest,
        simulation: Some(&sim),
        catalogue: a,
        provenance: None,
    };
    let a = m.assessed.first();
    assert!(
        guard::check(rec, &ctx(a), &settings)
            .iter()
            .all(|g| g.id != GuardId::CatalogueRisk)
    );
    // A remote-access app: held.
    let (r, m, ev2) = rec_and_assessment("remote_access", json!({}));
    let rec = r
        .recommendations
        .iter()
        .find(|x| x.evidence.files.contains(&sha(1)))
        .unwrap();
    let ctx2 = Context {
        evidence: &ev2,
        current: None,
        destination: &dest,
        simulation: Some(&sim),
        catalogue: m.assessed.first(),
        provenance: None,
    };
    let g = guard::check(rec, &ctx2, &settings);
    assert!(
        g.iter()
            .any(|x| x.id == GuardId::CatalogueRisk && x.severity == guard::Severity::Hold),
        "{g:#?}"
    );
    // A high combined rating: held.
    let high = json!({"remote_control_capability": 3, "credential_access": 3,
        "code_execution_surface": 3, "known_exploited_vulns": 3, "data_exfil_potential": 3,
        "signing_hygiene": 3, "eol_status": false});
    let (r, m, ev3) = rec_and_assessment("productivity", high);
    assert!(m.assessed[0].combined >= 8, "{:?}", m.assessed[0]);
    let rec = r
        .recommendations
        .iter()
        .find(|x| x.evidence.files.contains(&sha(1)))
        .unwrap();
    let ctx3 = Context {
        evidence: &ev3,
        current: None,
        destination: &dest,
        simulation: Some(&sim),
        catalogue: m.assessed.first(),
        provenance: None,
    };
    assert!(
        guard::check(rec, &ctx3, &settings)
            .iter()
            .any(|x| x.id == GuardId::CatalogueRisk)
    );
}

#[test]
fn a_known_malicious_match_is_blocked() {
    let ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    let mut e = entry("org.example.bad", "Vendor", "Editor", "known_malicious");
    e["recommended_rules"] = json!([]);
    let c = load(&catalogue("1.0.0", vec![e])).unwrap();
    let m = match_applications(&c.entries, &apps, &ev);
    let r = recommend(&ev, &apps, None, &Config::default(), at(0), &mut ids());
    let rec = r
        .recommendations
        .iter()
        .find(|x| x.evidence.files.contains(&sha(1)))
        .unwrap();
    let sim = Simulation {
        events: 1,
        ..Simulation::default()
    };
    let dest = Destination::default();
    let ctx = Context {
        evidence: &ev,
        current: None,
        destination: &dest,
        simulation: Some(&sim),
        catalogue: m.assessed.first(),
        provenance: None,
    };
    let g = guard::check(rec, &ctx, &Settings::default());
    assert!(
        g.iter()
            .any(|x| x.id == GuardId::KnownMalicious && x.severity == guard::Severity::Block)
    );
    assert!(GuardId::KnownMalicious.floor() == guard::Severity::Block);
}

#[test]
fn priority_review_categories() {
    for c in [
        Category::RemoteAccess,
        Category::FileTransfer,
        Category::PasswordManagers,
        Category::AiAssistants,
        Category::Games,
        Category::InterpretersRuntimes,
        Category::AdminTools,
    ] {
        assert!(c.review_priority(), "{c:?}");
    }
    assert!(!Category::Browser.review_priority());
    assert!(!Category::SharedRuntime.review_priority());
}

#[test]
fn the_example_catalogue_in_the_docs_is_valid() {
    let text = include_str!("../../../../docs/examples/catalogue/catalogue.json");
    let c = Catalogue::from_json(text).unwrap();
    assert!(c.entries.len() >= 3);
}
