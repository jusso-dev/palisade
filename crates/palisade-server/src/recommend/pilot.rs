//! Offline qualification with observed process creations and independently signed MSI bytes.
use super::*;
use palisade_fileid::authenticode::TrustConfig;
use palisade_fileid::identity::{IdentityContext, Tiers, identify_bytes};
use palisade_policy::trace::simulate::{Candidate, Change, FactsSnapshot, Simulator};
use sha2::{Digest, Sha256};

fn installer(name: &str, roots: &TrustConfig) -> FileFacts {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../palisade-fileid/tests/fixtures/installer")
        .join(name);
    let mut ctx = IdentityContext::untrusted(1_798_761_600); // Inside fixture cert validity.
    ctx.code_trust = roots;
    let id = identify_bytes(&std::fs::read(path).unwrap(), Some(name), Tiers::ALL, &ctx);
    FileFacts::from_map(serde_json::to_value(id).unwrap().as_object().unwrap())
}

fn replay(
    snapshots: &[FactsSnapshot],
    rules: &[Rule],
) -> Vec<palisade_policy::trace::simulate::EventResult> {
    let current = draft::validate(&[]).unwrap();
    let candidate = Candidate::Document(Box::new(draft::validate(rules).unwrap().into_document()));
    Simulator::new(&current)
        .unwrap()
        .events(snapshots, Some(&candidate))
        .unwrap()
}

#[test]
fn signed_installer_product_uses_verified_bytes_and_requires_review() {
    let mut roots = TrustConfig::new();
    roots
        .add_anchor(
            "fixture CA",
            include_bytes!("../../../palisade-fileid/tests/fixtures/installer/ca.der"),
        )
        .unwrap();
    let mut ev = Evidence::default();
    let mut probes = Vec::new();
    let mut hashes = Vec::new();
    let mut next = ids();
    for name in ["product-sha256.msi", "product-dse.msi", "product.msi"] {
        let f = installer(name, &roots);
        let hash = f.sha256.unwrap();
        hashes.push(hash);
        // Counterfactual simulator inputs, kept out of the execution evidence.
        let signers: Vec<_> = f
            .publisher
            .iter()
            .map(|p| json!({"publisher":p, "chain_valid":true}))
            .collect();
        probes.push(crate::apps::fixture::event(
            "installer.decision",
            1,
            json!({
                "event_id": next(),
                "file":{"hashes":{"sha256":hash}, "signers":signers}
            }),
        ));
        ev.files.insert(hash, f);
    }
    let config = Config {
        selected: Some([hashes[0]].into()),
        preference: Preference::UpdateTolerant,
        ..Config::default()
    };
    let report = run(&ev, &config);
    let rec = only(&report);
    assert_eq!(rec.chosen.identity, Identity::InstallerProduct);
    assert_eq!(rec.evidence.executions, 0);
    assert_eq!(rec.chosen.also_allows, [hashes[1]]);
    assert!(rec.explanation.contains("1 other file"));
    assert!(!guard::auto_eligible_identity(rec.chosen.identity));
    let rule = &rec.chosen.rules[0];
    assert_eq!(rule.object_types, [ObjectType::Installer]);
    assert!(matches!(&rule.match_, Match::All(cs) if cs.len() == 2));
    assert_eq!(
        find_value(&rule.match_, Field::SignerPublisher),
        ev.files[&hashes[0]].publisher
    );
    assert_eq!(
        find_value(&rule.match_, Field::MsiProductCode),
        ev.files[&hashes[0]].product_code
    );
    assert!(guard::check_rule(rule, &guard::Settings::default()).is_empty());
    let base = draft::validate(&[]).unwrap();
    let own = [hashes[0]].into();
    let simulate = |evidence| {
        guard::simulate_with_library(
            &base,
            &palisade_policy::scope::NoLibrary,
            None,
            &rec.chosen.rules,
            &own,
            guard::Replay {
                events: &probes,
                evidence,
            },
            &mut ids(),
        )
        .unwrap()
    };
    let result = simulate(Some(&ev));
    assert_eq!(
        (result.events, result.newly_allowed, result.newly_blocked),
        (3, 2, 0)
    );
    assert_eq!(result.outside, [format!("sha256:{}", hashes[1])]);
    assert_eq!(simulate(None).newly_allowed, 0);
    let strong = Config {
        preference: Preference::Strongest,
        ..config.clone()
    };
    assert_eq!(only(&run(&ev, &strong)).chosen.identity, Identity::Hash);
    // A partially collected identity still has a signer and a ProductCode.
    // With verification unavailable it must fall back to the exact hash.
    ev.files.get_mut(&hashes[0]).unwrap().installer_verified = false;
    assert_eq!(only(&run(&ev, &config)).chosen.identity, Identity::Hash);
    let untrusted = installer("product-sha256.msi", &TrustConfig::new());
    assert!(untrusted.installer_verified && untrusted.publisher.is_none());
    ev.files.insert(hashes[0], untrusted);
    assert_eq!(only(&run(&ev, &config)).chosen.identity, Identity::Hash);
}

#[derive(Deserialize)]
struct ProcessStart {
    record: u64,
    device: String,
    time: Timestamp,
    sha256: Sha256Hex,
    path: String,
    product: String,
    company: String,
    version: String,
    original_name: String,
    signed: Option<bool>,
}

#[test]
#[ignore = "requires pinned Sysmon projection; see docs/testing.md"]
fn observed_windows_process_start_coverage() {
    use crate::apps::evidence::Execution;
    let input = std::fs::read(std::env::var_os("PAL_SYSMON_PILOT").unwrap()).unwrap();
    assert_eq!(
        Sha256Hex::from_bytes(Sha256::digest(&input).into()).to_string(),
        "b82342481f1ff76a23077d922321020d1e5fd9a695281265505756f1c2a92317"
    );
    let mut ev = Evidence::default();
    let mut snapshots = Vec::new();
    let mut labels = BTreeMap::new();
    let mut signed_records = BTreeSet::new();
    let reported = |s: String| (!s.is_empty() && s != "-").then_some(s);
    for line in input.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let r: ProcessStart = serde_json::from_slice(line).unwrap();
        assert_eq!(r.device, "DESKTOP-A8CALR3");
        let sha = r.sha256;
        ev.files.entry(sha).or_insert_with(|| FileFacts {
            sha256: Some(sha),
            kind: Some(FileKind::Exe),
            product_name: reported(r.product),
            company_name: reported(r.company),
            file_version: reported(r.version),
            file_name: reported(r.original_name),
            ..FileFacts::default()
        });
        ev.executions.push(Execution {
            device: device(1),
            at: r.time,
            sha256: sha,
            load: false,
            host: None,
            user: None,
            blocked: false,
            prevented: false,
            aggregate: None,
        });
        ev.add_sighting(
            sha,
            Sighting {
                device: device(1),
                first_seen: Some(r.time),
                path: Some(r.path),
                user_writable: None,
                fixed_volume: None,
            },
        );
        labels.insert(sha, r.signed);
        let id = r.record.to_string();
        if r.signed == Some(true) {
            signed_records.insert(id.clone());
        }
        snapshots.push(
            serde_json::from_value(json!({
                "event_id":id, "device_id":r.device, "object_type":"executable",
                "timestamp":r.time.unix_micros()/1_000_000, "facts":{"values":{"hash.sha256":sha}}
            }))
            .unwrap(),
        );
    }
    assert_eq!((snapshots.len(), ev.files.len()), (2215, 286));
    assert_eq!(
        (
            signed_records.len(),
            labels.values().filter(|s| **s == Some(true)).count()
        ),
        (1965, 253)
    );
    for preference in [Preference::Strongest, Preference::UpdateTolerant] {
        let report = run(
            &ev,
            &Config {
                preference,
                ..Config::default()
            },
        );
        let mut rules = Vec::new();
        let mut files = BTreeSet::new();
        for rec in &report.recommendations {
            assert_eq!(rec.chosen.identity, Identity::Hash);
            assert!(rec.chosen.also_allows.is_empty());
            assert!(!rec.explanation.is_empty());
            rules.extend(rec.chosen.rules.iter().cloned());
            files.extend(rec.evidence.files.iter().copied());
        }
        let results = replay(&snapshots, &rules);
        assert_eq!(results.len(), 2215);
        let covered: Vec<_> = results
            .iter()
            .filter(|r| r.change == Change::NewlyAllowed)
            .collect();
        assert_eq!((covered.len(), files.len()), (1967, 84));
        assert_eq!(
            covered
                .iter()
                .filter(|r| signed_records.contains(&r.event_id))
                .count(),
            1756
        );
        assert_eq!(
            files
                .iter()
                .filter(|sha| labels[*sha] == Some(true))
                .count(),
            80
        );
    }
}
