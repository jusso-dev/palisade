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
            path: None,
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

/// Deterministic synthetic pilot acceptance test (#74):
/// proves >= 98% non-malicious execution coverage, >= 70% signed coverage via
/// publisher+product rules (not hashes), zero bare-publisher rules, safe
/// unsigned handling (admin-folder -> hash + path alt; user-writable -> hash
/// only), simulation + prevalence on every recommendation, and zero deny
/// overrides.
#[test]
fn synthetic_pilot_achieves_coverage_and_signed_publisher_product_targets() {
    use crate::apps::evidence::Execution;
    use crate::apps::fixture::uuid;
    use palisade_policy::evaluate::Evaluator;
    use palisade_policy::model::PolicyDocument;

    let mut fresh = ids();
    let mut b = Ev::default();
    let mut all_events = Vec::new();
    let mut signed_event_ids = BTreeSet::new();
    let mut non_malicious_event_ids = BTreeSet::new();

    // Helper that records an execution in both Evidence and raw Events for #71 replay.
    let mut record_exec = |ev_builder: &mut Ev,
                           dev: u32,
                           day: i64,
                           hash: Sha256Hex,
                           path: &str,
                           rec_facts: &FileFacts,
                           signed: bool,
                           malicious: bool| {
        let eid = fresh();
        let ts = at(day * 86_400 + i64::from(dev) * 60);
        let signers: Vec<_> = rec_facts
            .publisher
            .iter()
            .map(|p| json!({"publisher": p, "chain_valid": true}))
            .collect();
        let (event_type, object_type) = match rec_facts.kind {
            Some(FileKind::Dll) => ("library.decision", "library"),
            _ => ("exec.decision", "executable"),
        };
        let mut ver = serde_json::Map::new();
        if let Some(v) = &rec_facts.product_name {
            ver.insert("product_name".into(), json!(v));
        }
        if let Some(v) = &rec_facts.company_name {
            ver.insert("company".into(), json!(v));
        }
        if let Some(v) = &rec_facts.file_version {
            ver.insert("file_version".into(), json!(v));
        }
        if let Some(v) = &rec_facts.file_name {
            ver.insert("original_filename".into(), json!(v));
        }
        let mut file_obj = json!({
            "path_normalised": path,
            "object_type": object_type,
            "hashes": {"sha256": hash},
            "signers": signers,
        });
        if !ver.is_empty() {
            file_obj["version_info"] = serde_json::Value::Object(ver);
        }
        let event = crate::apps::fixture::event(
            event_type,
            dev,
            json!({
                "event_id": eid,
                "ts": ts,
                "file": file_obj
            }),
        );
        if !malicious {
            non_malicious_event_ids.insert(eid.to_string());
            if signed {
                signed_event_ids.insert(eid.to_string());
            }
        }
        all_events.push(event);
        ev_builder.0.executions.push(Execution {
            device: device(dev),
            at: ts,
            sha256: hash,
            load: rec_facts.kind == Some(FileKind::Dll),
            host: None,
            user: Some(format!("S-1-5-21-1-{dev}")),
            blocked: false,
            prevented: false,
            path: None,
            aggregate: None,
        });
    };

    // 1. 20 signed enterprise applications (main EXE + companion DLL each) across 3 devices & 3 days.
    for app_idx in 1..=20u8 {
        let vendor = format!("Vendor{app_idx:02} Inc.");
        let product = format!("Product{app_idx:02}");
        let exe_hash = sha(app_idx);
        let dll_hash = sha(100 + app_idx);
        let exe_path = format!(r"{PF}\Vendor{app_idx:02}\Product{app_idx:02}\app.exe");
        let dll_path = format!(r"{PF}\Vendor{app_idx:02}\Product{app_idx:02}\core.dll");
        let exe_rec = Rec::pe(exe_hash, "exe")
            .signed(&vendor, &product)
            .product(&vendor, &product, "2.1.0.0")
            .name("app.exe");
        let dll_rec = Rec::pe(dll_hash, "dll")
            .signed(&vendor, &product)
            .product(&vendor, &product, "2.1.0.0")
            .name("core.dll");
        let exe_facts = FileFacts::from_content(&exe_rec.content());
        let dll_facts = FileFacts::from_content(&dll_rec.content());
        b = b
            .file(&exe_rec, &exe_path, &[1, 2, 3])
            .file(&dll_rec, &dll_path, &[1, 2, 3]);
        for day in 0..3 {
            for dev in 1..=3u32 {
                record_exec(
                    &mut b, dev, day, exe_hash, &exe_path, &exe_facts, true, false,
                );
                record_exec(
                    &mut b, dev, day, dll_hash, &dll_path, &dll_facts, true, false,
                );
            }
        }
    }

    // 2. Unsigned admin-only tool -> Hash preferred, Path alternative.
    let admin_hash = sha(201);
    let admin_path = format!(r"{PF}\InternalOps\maint.exe");
    let admin_rec = Rec::pe(admin_hash, "exe").name("maint.exe");
    let admin_facts = FileFacts::from_content(&admin_rec.content());
    b = b.file(&admin_rec, &admin_path, &[1, 2, 3]);
    for day in 0..3 {
        for dev in 1..=3u32 {
            record_exec(
                &mut b,
                dev,
                day,
                admin_hash,
                &admin_path,
                &admin_facts,
                false,
                false,
            );
        }
    }

    // 3. Unsigned user-writable tool -> Hash ONLY (no Path alternative).
    let user_hash = sha(202);
    let user_path = r"C:\Users\alice\Downloads\scratch.exe";
    let user_rec = Rec::pe(user_hash, "exe").name("scratch.exe");
    let user_content = user_rec.content();
    let user_facts = FileFacts::from_content(&user_content);
    b.0.add_identity(user_hash, &user_content);
    for dev in 1..=3u32 {
        b.0.add_sighting(
            user_hash,
            Sighting {
                device: device(dev),
                path: Some(user_path.to_owned()),
                user_writable: Some(true),
                fixed_volume: Some(true),
                first_seen: Some(at(0)),
            },
        );
    }
    for day in 0..3 {
        for dev in 1..=3u32 {
            record_exec(
                &mut b,
                dev,
                day,
                user_hash,
                user_path,
                &user_facts,
                false,
                false,
            );
        }
    }

    // 4. One-off rare file below threshold (1 execution on 1 device -> < 1% of traffic).
    let rare_hash = sha(203);
    let rare_path = format!(r"{PF}\RareTool\once.exe");
    let rare_rec = Rec::pe(rare_hash, "exe").name("once.exe");
    let rare_facts = FileFacts::from_content(&rare_rec.content());
    b = b.file(&rare_rec, &rare_path, &[1]);
    record_exec(
        &mut b,
        1,
        2,
        rare_hash,
        &rare_path,
        &rare_facts,
        false,
        false,
    );

    // 5. Explicitly denied file in baseline policy -> must never be allowed.
    let denied_hash = sha(204);
    let denied_path = format!(r"{PF}\BlockedTool\bad.exe");
    let denied_rec = Rec::pe(denied_hash, "exe").name("bad.exe");
    let denied_facts = FileFacts::from_content(&denied_rec.content());
    b = b.file(&denied_rec, &denied_path, &[1, 2, 3]);
    for day in 0..3 {
        for dev in 1..=3u32 {
            record_exec(
                &mut b,
                dev,
                day,
                denied_hash,
                &denied_path,
                &denied_facts,
                false,
                true,
            );
        }
    }

    let ev = b.build();
    let now = at(4 * 86_400);
    let base_doc = PolicyDocument::from_json(
        &json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
                "name": "Pilot Baseline",
                "revision": 1,
                "mode": "enforce",
                "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]
            },
            "rule_sets": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001",
                "name": "Deny",
                "kind": "blocklist",
                "rules": [{
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009",
                    "name": "Deny BlockedTool",
                    "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [denied_hash]}},
                    "action": {"type": "deny"}
                }]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let current = base_doc.validate().unwrap();
    let evaluator = Evaluator::new(&current).unwrap();

    let apps = group(&ev, &[], &mut fresh).applications;
    let cfg = Config {
        preference: Preference::UpdateTolerant,
        ..Config::default()
    };
    let mut report = recommend(&ev, &apps, Some(&evaluator), &cfg, now, &mut fresh);
    let prev = crate::analytics::prevalence(&ev, &apps, now);
    annotate_prevalence(&mut report, &prev);

    assert!(
        report.recommendations.len() >= 22,
        "expected >= 22 recommendations, got {}",
        report.recommendations.len()
    );

    let destination = guard::Destination {
        group: Some(uuid(0x5000_0001)),
        devices: 3,
        ..guard::Destination::default()
    };
    let settings = guard::Settings::default();
    let mut all_rules = Vec::new();
    let mut pub_prod_rules = Vec::new();
    let mut saw_admin = false;
    let mut saw_user = false;

    for rec in &mut report.recommendations {
        assert!(!rec.explanation.is_empty());
        assert!(rec.prevalence.is_some());
        assert!(!rec.evidence.files.contains(&denied_hash));

        let own: BTreeSet<Sha256Hex> = rec.evidence.files.iter().copied().collect();
        let sim =
            guard::simulate(&current, &rec.chosen.rules, &own, &all_events, &mut fresh).unwrap();
        assert_eq!(sim.overrides_deny, 0);
        assert!(
            sim.outside.is_empty(),
            "unexpected over-match: {:?}",
            sim.outside
        );
        rec.simulation = Some(sim.clone());

        let findings = guard::check(
            rec,
            &guard::Context {
                evidence: &ev,
                current: Some(&evaluator),
                destination: &destination,
                simulation: Some(&sim),
                catalogue: None,
                malicious_files: None,
                provenance: None,
                reference_baseline: None,
                reputation: None,
            },
            &settings,
        );
        assert_ne!(
            guard::worst(&findings),
            Some(guard::Severity::Block),
            "unexpected Block guardrail on {:?}: {findings:?}",
            rec.key
        );

        // Zero bare-publisher rules anywhere.
        for rule in &rec.chosen.rules {
            let rule_findings = guard::check_rule(rule, &settings);
            assert!(
                !rule_findings.iter().any(|f| matches!(
                    f.id,
                    guard::GuardId::BarePublisher | guard::GuardId::RestrictedPublisher
                )),
                "bare publisher rule emitted: {rule:?}"
            );
            all_rules.push(rule.clone());
            if matches!(
                rec.chosen.identity,
                Identity::PublisherProductVersion
                    | Identity::PublisherProduct
                    | Identity::PublisherInPath
            ) {
                pub_prod_rules.push(rule.clone());
            }
        }

        if rec.evidence.files.contains(&admin_hash) {
            saw_admin = true;
            assert_eq!(rec.chosen.identity, Identity::Hash);
            assert!(
                rec.alternatives
                    .iter()
                    .any(|alt| alt.identity == Identity::Path),
                "admin-only unsigned tool must include Path alternative"
            );
        }
        if rec.evidence.files.contains(&user_hash) {
            saw_user = true;
            assert_eq!(rec.chosen.identity, Identity::Hash);
            assert!(
                !rec.alternatives
                    .iter()
                    .any(|alt| alt.identity == Identity::Path),
                "user-writable unsigned tool must never offer Path alternative"
            );
        }
    }
    assert!(
        saw_admin,
        "missing recommendation for admin-only unsigned tool"
    );
    assert!(
        saw_user,
        "missing recommendation for user-writable unsigned tool"
    );

    // Replay ALL events against the combined recommended policy using the #71 Simulator.
    let snapshots: Vec<FactsSnapshot> = all_events
        .iter()
        .filter_map(crate::lookback::replay::snapshot)
        .collect();
    let combined_doc =
        change::with_placement(current.document(), &all_rules, &[], |_| None, &mut fresh)
            .unwrap()
            .document;
    let combined_results = Simulator::new(&current)
        .unwrap()
        .events(
            &snapshots,
            Some(&Candidate::Document(Box::new(combined_doc))),
        )
        .unwrap();

    let non_malicious_total = non_malicious_event_ids.len();
    let non_malicious_covered = combined_results
        .iter()
        .filter(|r| {
            non_malicious_event_ids.contains(&r.event_id) && r.change == Change::NewlyAllowed
        })
        .count();
    let coverage_pct = (non_malicious_covered * 100) / non_malicious_total;
    assert!(
        coverage_pct >= 98,
        "expected >= 98% non-malicious coverage, got {coverage_pct}% ({non_malicious_covered}/{non_malicious_total})"
    );

    // Denied events must NEVER be newly allowed.
    let denied_newly_allowed = combined_results
        .iter()
        .filter(|r| {
            !non_malicious_event_ids.contains(&r.event_id) && r.change == Change::NewlyAllowed
        })
        .count();
    assert_eq!(denied_newly_allowed, 0, "denied file was newly allowed");

    // Verify >= 70% of signed executions are covered by PublisherProduct* rules alone (no hashes!).
    let pub_prod_doc = change::with_placement(
        current.document(),
        &pub_prod_rules,
        &[],
        |_| None,
        &mut fresh,
    )
    .unwrap()
    .document;
    let signed_results = Simulator::new(&current)
        .unwrap()
        .events(
            &snapshots,
            Some(&Candidate::Document(Box::new(pub_prod_doc))),
        )
        .unwrap();
    let signed_covered_by_pub_prod = signed_results
        .iter()
        .filter(|r| signed_event_ids.contains(&r.event_id) && r.change == Change::NewlyAllowed)
        .count();
    let signed_pct = (signed_covered_by_pub_prod * 100) / signed_event_ids.len();
    assert!(
        signed_pct >= 70,
        "expected >= 70% signed coverage via publisher+product rules, got {signed_pct}% ({signed_covered_by_pub_prod}/{})",
        signed_event_ids.len()
    );
}
