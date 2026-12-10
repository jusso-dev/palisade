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
fn installer_matches_require_verified_database_content_and_publisher() {
    let code = "{A59FD20E-8096-42ED-8744-B4D3D0C94E6D}";
    let mut entry = base().entries.remove(0);
    entry.identification = Identification {
        installers: vec![Installer {
            publisher: "Vendor".into(),
            upgrade_codes: vec![code.into()],
        }],
        ..Default::default()
    };
    let mut record = json!({
        "signing_state": {"status":"computed","value":{"state":"trusted","signer":{"publisher_name":"Vendor"}}},
        "installer": {"status":"computed","value":{"upgrade_code":code}}
    });
    let matches = |r: &Value| entry.matches(&FileFacts::from_map(r.as_object().unwrap()));
    assert!(!matches(&record));
    record["installer"]["value"]["signature_valid"] = json!(false);
    assert!(!matches(&record));
    record["installer"]["value"]["signature_valid"] = json!(true);
    assert!(matches(&record));
    record["signing_state"]["value"]["state"] = json!("untrusted");
    assert!(!matches(&record));
}

#[test]
fn the_highest_cve_uses_the_observed_product_version_and_exact_entry_cpe() {
    let mut c = base();
    let e = &mut c.entries[0];
    let low = Advisory {
        cpe: e.cpe[0].clone(),
        cve: "CVE-2025-1000".into(),
        cvss_tenths: 40,
        first: "1".into(),
        last: "2.5".into(),
    };
    let high = Advisory {
        cve: "CVE-2025-1001".into(),
        cvss_tenths: 91,
        last: "1.9".into(),
        ..low.clone()
    };
    e.advisories = vec![high.clone(), low.clone()];
    assert!(c.validate().is_ok());
    let mut ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    let report = match_applications(&c.entries, &apps, &ev);
    let risks = &report.assessed[0].version_risks;
    assert_eq!(risks.len(), 2);
    assert_eq!(
        (&risks[0].cve, risks[0].cvss_tenths, &risks[0].files),
        (&high.cve, 91, &vec![sha(2)])
    );
    assert_eq!(
        (&risks[1].cve, risks[1].cvss_tenths, &risks[1].files),
        (&low.cve, 40, &vec![sha(1)])
    );
    ev.files.get_mut(&sha(1)).unwrap().product_version = None;
    ev.files.get_mut(&sha(2)).unwrap().product_version = Some("1.9-preview".into());
    assert!(
        match_applications(&c.entries, &apps, &ev).assessed[0]
            .version_risks
            .is_empty()
    );
    c.entries[0].advisories[0].cpe.push_str("-unrelated");
    assert!(c.validate().is_err());
    c.entries[0].advisories[0] = Advisory {
        first: "3".into(),
        ..high
    };
    assert!(c.validate().is_err());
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
fn tenant_dictionary_survives_updates_and_cannot_replace_signed_advisories() {
    let mut released = base();
    let upstream = Advisory {
        cpe: released.entries[0].cpe[0].clone(),
        cve: "CVE-2025-0123".into(),
        cvss_tenths: 30,
        first: "1".into(),
        last: "3".into(),
    };
    released.entries[0].advisories = vec![upstream.clone()];
    let mut state = accepted(released.clone());
    let local = Advisory {
        cpe: "cpe:2.3:a:example:editor:2:*:*:*:*:*:*:*".into(),
        cve: "CVE-2025-0124".into(),
        cvss_tenths: 83,
        ..upstream.clone()
    };
    let mut dictionary = AdvisoryDictionary {
        source: "Tenant advisory review, 2026-12-01".into(),
        cpe: vec![local.cpe.clone()],
        advisories: vec![local.clone()],
    };
    let id = released.entries[0].id.clone();
    state
        .set_override(
            &id,
            Override {
                dictionary: Some(dictionary.clone()),
                ..Override::default()
            },
        )
        .unwrap();
    assert!(advisory::cpe_name(
        r"cpe:2.3:a:vendor:part\:two:*:*:*:*:*:*:*:*"
    ));
    assert!(!advisory::cpe_name("cpe:2.3:a:vendor:part:*"));
    assert!(!advisory::cpe_name("cpe:2.3:a:vendor::*:*:*:*:*:*:*:*"));
    dictionary.cpe.clear();
    assert!(
        state
            .set_override(
                &id,
                Override {
                    dictionary: Some(dictionary),
                    ..Override::default()
                }
            )
            .is_err()
    );
    released.version = "2.0.0".into();
    state.stage(released).unwrap();
    state.accept("operator").unwrap();
    assert_eq!(
        state.accepted.as_ref().unwrap().entries[0]
            .advisories
            .as_slice(),
        std::slice::from_ref(&upstream)
    );
    assert_eq!(state.effective()[0].advisories, [upstream, local.clone()]);
    let ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    let matches = match_applications(&state.effective(), &apps, &ev);
    assert!(
        matches.assessed[0]
            .version_risks
            .iter()
            .all(|r| r.cve == local.cve)
    );
    assert_eq!(matches.assessed[0].version_risks.len(), 2);
}

#[test]
fn business_weight_uses_the_old_default_and_keeps_risk_as_a_floor() {
    let old = serde_json::to_value(State::new()).unwrap();
    let mut old = old.as_object().unwrap().clone();
    old.remove("business_weight_percent");
    let restored: State = serde_json::from_value(Value::Object(old)).unwrap();
    assert_eq!(
        restored.business_weight_percent.combine(2, 8),
        combined(2, 8)
    );
    assert_eq!(combined(2, 8), 3);
    for (weight, expected) in [(0, 2), (50, 5), (100, 8)] {
        let weight = BusinessWeight::try_from(weight).unwrap();
        assert_eq!(weight.combine(2, 8), expected);
        assert_eq!(weight.combine(8, 2), 8);
    }
    assert!(serde_json::from_value::<BusinessWeight>(json!(101)).is_err());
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
    next.entries[0].business_value.as_mut().unwrap().score = 7;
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
        editor.business_value.as_ref().unwrap().score,
        9,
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
    assert!(newer("1.0.0-rc.10", "1.0.0-rc.9"));
    assert!(!newer("1.0.0+next", "1.0.0+old"));
    assert!(!semver_ok("1.0.0-01"));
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
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
    };
    let a = m.assessed.first();
    assert!(
        guard::check(rec, &ctx(a), &settings)
            .iter()
            .all(|g| !matches!(g.id, GuardId::CatalogueRisk | GuardId::KnownMalicious))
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
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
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
    assert!(
        m.assessed[0].combined.is_some_and(|n| n >= 8),
        "{:?}",
        m.assessed[0]
    );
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
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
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
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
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

#[tokio::test]
async fn offline_import_and_scheduled_refresh_require_acceptance_of_the_reviewed_revision() {
    use crate::token::{CreateTokenRequest, MemoryTokenStore, TokenStore as _};
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use palisade_proto::{events::TenantId, pki::FixedClock};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    let tokens = Arc::new(MemoryTokenStore::default());
    let tenant = TenantId(crate::apps::fixture::uuid(123));
    let issue = |scopes: &[&str]| {
        tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: scopes.iter().map(|s| (*s).into()).collect(),
                    description: "test".into(),
                    created_by: "operator".into(),
                    expires_at: None,
                },
                at(0),
            )
            .unwrap()
    };
    let admin = issue(&["catalogue:read", "catalogue:write"]);
    let reader = issue(&["catalogue:read"]);
    use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(
            KeyPurpose::ContentSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let release = signed::Release::sign(base(), &signer, &kid).unwrap();
    let store = Arc::new(store::Store::default());
    let content_keys = vec![signer.public_key(&kid).unwrap()];
    let app = routes::Routes {
        content_keys: content_keys.clone(),
        store: Arc::clone(&store),
        tokens,
        clock: Arc::new(FixedClock(at(0))),
    }
    .router();
    let send = |body: Option<Value>, token: Option<&str>| {
        let mut req = Request::builder();
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let req = if let Some(v) = body {
            req.method("POST")
                .uri("/api/v1/catalogue/changes")
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
        } else {
            req.uri("/api/v1/catalogue").body(Body::empty())
        };
        app.clone().oneshot(req.unwrap())
    };
    let stage = json!({"revision":0,"action":{"type":"stage","release":release}});
    let mut altered = stage.clone();
    altered["action"]["release"]["catalogue"]["entries"][0]["vendor"] = json!("other");
    assert_eq!(
        send(Some(altered), Some(admin.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        send(None, None).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(Some(stage.clone()), Some(reader.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(Some(stage), Some(admin.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let get = || async {
        let response = send(None, Some(reader.token.expose())).await.unwrap();
        serde_json::from_slice::<Value>(&to_bytes(response.into_body(), 1_000_000).await.unwrap())
            .unwrap()
    };
    let staged = get().await;
    assert!(staged["state"]["accepted"].is_null());
    assert_eq!(staged["changes"]["added"].as_array().unwrap().len(), 2);
    for (rev, status) in [(0, StatusCode::CONFLICT), (1, StatusCode::OK)] {
        let request = json!({"revision":rev,"action":{"type":"accept"}});
        assert_eq!(
            send(Some(request), Some(admin.token.expose()))
                .await
                .unwrap()
                .status(),
            status
        );
    }
    let accepted = get().await;
    assert_eq!(accepted["state"]["accepted_by"], "operator");
    assert!(accepted["state"]["pending"].is_null());
    assert_eq!(accepted["revision"], 2);
    let settings = |revision, weight| {
        json!({"revision":revision,"action":{
        "type":"settings","enabled":true,"auto_update":"notify_only","business_weight_percent":weight}})
    };
    assert_eq!(
        send(Some(settings(2, 101)), Some(admin.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        send(Some(settings(2, 65)), Some(admin.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let previous_client = json!({"revision":3,"action":{"type":"settings","enabled":true,"auto_update":"auto_accept"}});
    assert_eq!(
        send(Some(previous_client), Some(admin.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let settings = get().await;
    assert_eq!(settings["state"]["business_weight_percent"], 65);
    assert_eq!(settings["state"]["auto_update"], "notify_only");

    let edit = json!({"revision":4,"action":{"type":"set_override","entry":"org.example.editor","value":{"business_value":9}}});
    assert_eq!(
        send(Some(edit), Some(admin.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let before = get().await;
    let effective = store.read(tenant).await.unwrap().state.effective();
    let assert_staged = |view: &Value, release: &signed::Release| {
        for field in ["accepted", "accepted_signature", "accepted_by", "overlay"] {
            assert_eq!(view["state"][field], before["state"][field], "{field}");
        }
        assert_eq!(
            view["state"]["pending"]["version"],
            release.catalogue.version
        );
        assert_eq!(view["state"]["pending_signature"], json!(release.proof));
        assert_eq!(view["changes"]["changed"], json!(["org.example.editor"]));
    };
    let revised = |version: &str, category| {
        let mut catalogue = base();
        catalogue.version = version.into();
        catalogue.entries[0].category = category;
        signed::Release::sign(catalogue, &signer, &kid).unwrap()
    };

    let offline = revised("1.1.0", Category::DeveloperTools);
    let request = json!({"revision":5,"action":{"type":"stage","release":offline}});
    assert_eq!(
        send(Some(request), Some(admin.token.expose()))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_staged(&get().await, &offline);

    let online = revised("1.2.0", Category::RemoteAccess);
    for _ in 0..2 {
        let download = online.clone();
        channel::refresh(&store, tenant, &content_keys, move || Ok(download))
            .await
            .unwrap();
        let view = get().await;
        assert_staged(&view, &online);
        assert_eq!(
            view["revision"], 7,
            "a repeated refresh keeps the reviewed revision"
        );
    }
    assert_eq!(
        store.read(tenant).await.unwrap().state.effective(),
        effective
    );
    let accept = |revision| json!({"revision":revision,"action":{"type":"accept"}});
    for (revision, token, status) in [
        (7, &reader, StatusCode::FORBIDDEN),
        (6, &admin, StatusCode::CONFLICT),
        (7, &admin, StatusCode::OK),
    ] {
        assert_eq!(
            send(Some(accept(revision)), Some(token.token.expose()))
                .await
                .unwrap()
                .status(),
            status
        );
    }
    let active = get().await;
    assert_eq!(active["state"]["accepted"]["version"], "1.2.0");
    assert_eq!(active["state"]["accepted_signature"], json!(online.proof));
    assert_eq!(active["state"]["accepted_by"], "operator");
    assert!(active["state"]["pending_signature"].is_null());
    assert_eq!(active["state"]["overlay"], before["state"]["overlay"]);
    let active_entries = store.read(tenant).await.unwrap().state.effective();
    let editor = active_entries
        .iter()
        .find(|entry| entry.id == "org.example.editor")
        .unwrap();
    assert_eq!(editor.category, Category::RemoteAccess);
    assert_eq!(editor.business_value.as_ref().unwrap().score, 9);
}

#[test]
fn released_catalogue_schema_matches_the_importer() {
    let released: Value =
        serde_json::from_str(include_str!("../../../../schemas/catalogue/v1.json")).unwrap();
    assert_eq!(released, *schemars::schema_for!(Catalogue).as_value());
}

#[test]
fn identity_only_matches_hold_until_independently_assessed() {
    let mut raw = entry("org.example.editor", "Vendor", "Editor", "productivity");
    raw["unassessed"] = json!(true);
    assert!(load(&catalogue("1.0.0", vec![raw.clone()])).is_err());
    raw.as_object_mut().unwrap().remove("risk");
    raw.as_object_mut().unwrap().remove("business_value");
    let ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    let mut state = accepted(load(&catalogue("1.0.0", vec![raw.clone()])).unwrap());
    state
        .set_override(
            "org.example.editor",
            Override {
                business_value: Some(1),
                risk: Some(RiskFactors::default()),
                ..Default::default()
            },
        )
        .unwrap();
    let m = match_applications(&state.effective(), &apps, &ev);
    let a = &m.assessed[0];
    assert_eq!((a.risk, a.business_value, a.combined), (None, None, None));
    let mut report = recommend(&ev, &apps, None, &Config::default(), at(0), &mut ids());
    annotate(&mut report, &m);
    let rec = report
        .recommendations
        .iter()
        .find(|r| r.evidence.files.contains(&sha(1)))
        .unwrap();
    let note = rec
        .chosen
        .risks
        .iter()
        .find(|r| r.code == "catalogue")
        .unwrap();
    assert!(note.note.contains("pending independent review") && !note.note.contains("/10"));
    let ctx = Context {
        evidence: &ev,
        current: None,
        destination: &Destination::default(),
        simulation: None,
        catalogue: Some(a),
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
    };
    assert!(
        guard::check(rec, &ctx, &Settings::default())
            .iter()
            .any(|g| g.id == GuardId::CatalogueRisk && g.severity == guard::Severity::Hold)
    );
    raw.as_object_mut().unwrap().remove("unassessed");
    assert!(load(&catalogue("1.0.0", vec![raw])).is_err());
}

#[test]
fn catalogue_templates_bind_the_selected_version_pin_and_signed_package_family() {
    use crate::recommend::{Identity, select_template};
    let (report, _, mut ev) = rec_and_assessment("productivity", json!({}));
    let initial = report
        .recommendations
        .iter()
        .find(|r| r.evidence.files.contains(&sha(1)))
        .unwrap();
    let mut entry = base().entries.remove(0);
    let config = Config::default();
    let mut rec = initial.clone();
    // A version floor higher than an observed member cannot be silently lowered.
    entry.identification.min_supported_version = Some("9.0.0.0".into());
    assert!(
        select_template(
            &mut rec,
            &entry,
            RuleTemplate::PublisherProductVersion,
            &ev,
            &config,
            at(0),
            &mut ids()
        )
        .is_err()
    );
    entry.identification.min_supported_version = Some("1.2.0.0".into());
    entry.identification.signers[0].tbs_hash = Some("ab".repeat(32));
    select_template(
        &mut rec,
        &entry,
        RuleTemplate::PublisherProductVersion,
        &ev,
        &config,
        at(0),
        &mut ids(),
    )
    .unwrap();
    assert_eq!(rec.chosen.identity, Identity::PublisherProductVersion);
    let rule = &rec.chosen.rules[0];
    assert!(guard::check_rule(rule, &Settings::default()).is_empty());
    let wire = serde_json::to_string(rule).unwrap();
    assert!(wire.contains("signer.tbs_hash") && wire.contains("leaf") && wire.contains("1.2.0.0"));
    assert!(rec.key.contains("catalogue:org.example.editor"));
    assert!(
        select_template(
            &mut rec,
            &entry,
            RuleTemplate::PublisherProduct,
            &ev,
            &config,
            at(0),
            &mut ids()
        )
        .is_err()
    );
    let mut rec = initial.clone();
    entry.identification.packages = vec![Package {
        pfn: "Example.Editor_abc".into(),
        publisher: "Vendor".into(),
    }];
    entry.recommended_rules = vec![RuleTemplate::PackageFamily];
    for f in ev.files.values_mut() {
        f.pfn = Some("Example.Editor_abc".into());
        f.kind = Some(crate::apps::FileKind::Package);
    }
    assert!(
        select_template(
            &mut rec,
            &entry,
            RuleTemplate::PackageFamily,
            &ev,
            &config,
            at(0),
            &mut ids()
        )
        .is_err()
    );
    for f in ev.files.values_mut() {
        f.package_verified = true;
    }
    select_template(
        &mut rec,
        &entry,
        RuleTemplate::PackageFamily,
        &ev,
        &config,
        at(0),
        &mut ids(),
    )
    .unwrap();
    assert_eq!(rec.chosen.identity, Identity::PackageFamily);
    assert!(guard::check_rule(&rec.chosen.rules[0], &Settings::default()).is_empty());
    assert!(
        rec.chosen
            .also_allows
            .iter()
            .all(|h| *h != sha(3) && *h != sha(4))
    );
}

#[test]
fn legacy_auto_accept_settings_stage_verified_content_until_manual_acceptance() {
    use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
    let mut signer = SoftwareSigner::new();
    let alg = SignatureAlgorithm::EcdsaP384Sha384;
    let key = signer.generate(KeyPurpose::ContentSigning, alg).unwrap();
    let unrelated = signer.generate(KeyPurpose::PolicySigning, alg).unwrap();
    assert!(signed::Release::sign(base(), &signer, &unrelated).is_err());
    let release = signed::Release::sign(base(), &signer, &key).unwrap();
    let mut saved = json!(State::new());
    saved["auto_update"] = json!("auto_accept");
    let mut state: State = serde_json::from_value(saved).unwrap();
    assert_eq!(state.auto_update, AutoUpdate::NotifyOnly);
    assert_eq!(json!(state)["auto_update"], "notify_only");
    assert!(
        release
            .clone()
            .stage(&mut state, &[signer.public_key(&unrelated).unwrap()])
            .is_err()
    );
    assert!(state.accepted.is_none() && state.pending.is_none());
    let trusted = [signer.public_key(&key).unwrap()];
    release.clone().stage(&mut state, &trusted).unwrap();
    assert!(state.effective().is_empty() && state.accepted_by.is_none());
    assert_eq!(state.pending_signature.as_ref(), Some(&release.proof));
    assert!(state.accepted.is_none() && state.accepted_signature.is_none());
    state.accept("admin").unwrap();
    assert_eq!(state.accepted.as_ref().unwrap().version, "1.0.0");
    assert_eq!(state.accepted_signature.as_ref(), Some(&release.proof));
    assert!(state.pending.is_none() && state.pending_signature.is_none());
    assert!(release.stage(&mut state, &trusted).is_err());

    state
        .set_override(
            "org.example.editor",
            Override {
                disabled: true,
                ..Default::default()
            },
        )
        .unwrap();
    let mut saved = json!(state);
    saved["auto_update"] = json!("auto_accept");
    saved["accepted_by"] = json!("catalogue.auto_update");
    let restored: State = serde_json::from_value(saved.clone()).unwrap();
    saved["auto_update"] = json!("notify_only");
    assert_eq!(
        json!(restored),
        saved,
        "preserve the accepted release, actor, proof and overlay"
    );
}

#[test]
fn deny_indicators_require_provenance_and_only_identify_the_observed_bytes() {
    let mut raw = entry(
        "org.example.indicator",
        "Vendor",
        "Editor",
        "known_malicious",
    );
    raw["identification"] = json!({"deny_hashes":[sha(4).to_string()]});
    raw["recommended_rules"] = json!(["deny_hash"]);
    assert!(load(&catalogue("1.0.0", vec![raw.clone()])).is_err());
    raw["references"] = json!(["https://example.org/advisory"]);
    let c = load(&catalogue("1.0.0", vec![raw.clone()])).unwrap();
    let ev = evidence();
    assert!(c.entries[0].matches(&ev.files[&sha(4)]));
    assert!(!c.entries[0].matches(&ev.files[&sha(3)]));
    let mut state = accepted(c);
    state
        .set_override(
            "org.example.indicator",
            Override {
                category: Some(Category::Productivity),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(state.effective()[0].category, Category::KnownMalicious);
    // The editor also has a benign entry; its aggregate assessment is ambiguous.
    // The hash still identifies the specific bytes and blocks rules that cover them.
    raw["identification"]["deny_hashes"] = json!([sha(1)]);
    let mut entries = base().entries;
    entries.extend(
        load(&catalogue("1.0.1", vec![raw.clone()]))
            .unwrap()
            .entries,
    );
    let apps = group(&ev, &[], &mut ids()).applications;
    let matching = match_applications(&entries, &apps, &ev);
    assert_eq!(matching.malicious_files, [sha(1)].into());
    assert!(!matching.ambiguous.is_empty());
    let report = recommend(&ev, &apps, None, &Config::default(), at(0), &mut ids());
    let rec = report
        .recommendations
        .iter()
        .find(|r| r.evidence.files.contains(&sha(1)))
        .unwrap();
    let context = Context {
        evidence: &ev,
        current: None,
        destination: &Destination::default(),
        simulation: None,
        catalogue: matching.for_subject(&rec.subject),
        malicious_files: Some(&matching.malicious_files),
        provenance: None,
        reference_baseline: None,
        reputation: None,
    };
    assert!(context.catalogue.is_none());
    assert!(
        guard::check(rec, &context, &Settings::default())
            .iter()
            .any(|r| r.id == GuardId::KnownMalicious && r.severity == guard::Severity::Block)
    );

    let mut broad = rec.clone();
    broad.evidence.files = vec![sha(2)];
    broad.chosen.also_allows = vec![sha(1)];
    assert!(
        guard::check(&broad, &context, &Settings::default())
            .iter()
            .any(|r| r.id == GuardId::KnownMalicious && r.severity == guard::Severity::Block)
    );

    raw["category"] = json!("productivity");
    assert!(load(&catalogue("1.0.0", vec![raw])).is_err());
}
