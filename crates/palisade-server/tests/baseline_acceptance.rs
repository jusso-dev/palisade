//! Acceptance tests for Milestone 1 baseline & drift follow-ups (#77, #481):
//!
//! 1. Reproducible community reference baseline builder script
//!    (`scripts/build-reference-baseline.py`): byte-for-byte determinism and
//!    cryptographic Ed25519 signature + canonical entry digest verification.
//! 2. Simulation (#71) acceptance test: `TrustSource` mode on a realistic
//!    synthetic stock OS baseline compiles into mostly signer rules plus a
//!    bounded hash remainder (zero path rules, zero blocking #75 guardrails)
//!    and yields zero would-blocks for every OS file under enforce-mode replay.
//! 3. End-to-end wire `InventoryBatch` incremental `DriftCache` equivalence
//!    with full `drift::compare` and `exec_mismatch` reporting.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "integration tests"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use palisade_policy::decision::Outcome;
use palisade_policy::model::{Field, Match, PolicyDocument, Rule};
use palisade_policy::trace::simulate::{
    Candidate, FactsSnapshot, SimOutcome, Simulator, SnapshotFacts, SnapshotSigner,
    SnapshotSignerStatus,
};
use palisade_proto::comms::inventory::{BatchKind, DeltaOp, InventoryBatch, InventoryDelta};
use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
use palisade_proto::pki::{Kid, PublicKey};
use palisade_server::apps::{Evidence, FileFacts, FileKind};
use palisade_server::baseline::drift::{self, DriftCache, DriftDelta, ExecMismatchKind, Options};
use palisade_server::baseline::signed::{compile_trust_source, import_signed_json};
use palisade_server::baseline::{
    Baseline, BaselineSource, Capture, Filter, Inventory, InventoryFile, Meta, capture, digest,
    full_device_inventory, simulation,
};
use palisade_server::enrol::{DeviceInventoryStore, MemoryDeviceInventory};
use palisade_server::recommend::draft;
use palisade_server::recommend::guard::{self, Settings};

fn uuid7(n: u64) -> Uuid7 {
    let mut b = [0u8; 16];
    b[8..16].copy_from_slice(&n.to_be_bytes());
    b[6] = 0x70;
    b[8] = 0x80 | (b[8] & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

fn sha_for(tag: u32) -> Sha256Hex {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&tag.to_be_bytes());
    b[31] = 0x42;
    Sha256Hex::from_bytes(b)
}

fn ts() -> Timestamp {
    Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap()
}

fn rule_contains_path_field(m: &Match) -> bool {
    match m {
        Match::Criterion(c) => matches!(c.field, Field::PathFull | Field::PathDirectory),
        Match::All(v) | Match::Any(v) => v.iter().any(rule_contains_path_field),
        Match::Not(inner) => rule_contains_path_field(inner),
        Match::Ref(_) => false,
    }
}

fn build_synthetic_stock_os_baseline() -> Baseline {
    let mut files = Vec::new();
    let mut next_hash = 1u32;

    // 4 core OS products with 95 signed non-driver binaries (EXEs, DLLs, PowerShell scripts).
    let os_products = [
        ("OS Vendor Core", "Core Operating System", 30usize),
        ("OS Vendor Core", "System Networking Stack", 25usize),
        ("OS Vendor Core", "Runtime Libraries", 25usize),
        ("OS Vendor Core", "Shell and Admin Tools", 15usize),
    ];
    for (prod_idx, (publisher, product, count)) in os_products.iter().enumerate() {
        for i in 0..*count {
            let (path, kind, script_kind) = match i % 5 {
                0 => (
                    format!(r"C:\Windows\System32\os_{prod_idx}_{i:02}.exe"),
                    FileKind::Exe,
                    None,
                ),
                1..=3 => (
                    format!(r"C:\Windows\System32\os_{prod_idx}_{i:02}.dll"),
                    FileKind::Dll,
                    None,
                ),
                _ => (
                    format!(r"C:\Windows\System32\os_{prod_idx}_{i:02}.ps1"),
                    FileKind::Script,
                    Some("power_shell".to_owned()),
                ),
            };
            let sha = sha_for(next_hash);
            next_hash += 1;
            files.push(InventoryFile {
                sha256: sha,
                authenticode_sha256: None,
                path: Some(path),
                facts: FileFacts {
                    sha256: Some(sha),
                    kind: Some(kind),
                    script_kind,
                    publisher: Some((*publisher).to_owned()),
                    signer_product: Some((*product).to_owned()),
                    product_name: Some((*product).to_owned()),
                    file_version: Some("10.0.26100.1".to_owned()),
                    ..FileFacts::default()
                },
                size: Some(65_536),
                fixed_volume: Some(true),
                user_writable: Some(false),
                executed: true,
                blocked: false,
            });
        }
    }

    // 15 signed kernel drivers -> MUST compile into hash remainder, never signer-only.
    for i in 0..15usize {
        let sha = sha_for(next_hash);
        next_hash += 1;
        files.push(InventoryFile {
            sha256: sha,
            authenticode_sha256: None,
            path: Some(format!(r"C:\Windows\System32\drivers\drv_{i:02}.sys")),
            facts: FileFacts {
                sha256: Some(sha),
                kind: Some(FileKind::Driver),
                publisher: Some("OS Vendor Core".to_owned()),
                signer_product: Some("Core Operating System".to_owned()),
                product_name: Some("Core Operating System".to_owned()),
                file_version: Some("10.0.26100.1".to_owned()),
                ..FileFacts::default()
            },
            size: Some(32_768),
            fixed_volume: Some(true),
            user_writable: Some(false),
            executed: true,
            blocked: false,
        });
    }

    // 10 unsigned helper EXEs/DLLs -> MUST compile into bounded hash remainder.
    for i in 0..10usize {
        let sha = sha_for(next_hash);
        next_hash += 1;
        let (ext, kind) = if i % 2 == 0 {
            ("exe", FileKind::Exe)
        } else {
            ("dll", FileKind::Dll)
        };
        files.push(InventoryFile {
            sha256: sha,
            authenticode_sha256: None,
            path: Some(format!(r"C:\Program Files\OSHelpers\helper_{i:02}.{ext}")),
            facts: FileFacts {
                sha256: Some(sha),
                kind: Some(kind),
                ..FileFacts::default()
            },
            size: Some(12_288),
            fixed_volume: Some(true),
            user_writable: Some(false),
            executed: false,
            blocked: false,
        });
    }

    // Non-executable OS data files (skipped by TrustSource compilation).
    for i in 0..5usize {
        let sha = sha_for(next_hash);
        next_hash += 1;
        files.push(InventoryFile {
            sha256: sha,
            authenticode_sha256: None,
            path: Some(format!(r"C:\Windows\System32\notice_{i}.txt")),
            facts: FileFacts {
                sha256: Some(sha),
                kind: Some(FileKind::Other),
                ..FileFacts::default()
            },
            size: Some(512),
            fixed_volume: Some(true),
            user_writable: Some(false),
            executed: false,
            blocked: false,
        });
    }

    let inv = Inventory {
        device: HostId(uuid7(1)),
        name: Some("stock-os-ref".to_owned()),
        group: Some(uuid7(2)),
        arch: Some("x64".to_owned()),
        files,
        partial: false,
    };
    let meta = Meta {
        name: "Stock OS 24H2 Reference".to_owned(),
        description: Some("Synthetic clean OS baseline".to_owned()),
        os: Some("Windows 11".to_owned()),
        os_build: Some("26100".to_owned()),
        arch: Some("x64".to_owned()),
        tags: vec!["golden".to_owned()],
    };
    let filter = Filter::default();
    capture(
        &Capture {
            id: uuid7(3),
            version: 1,
            meta: &meta,
            source: BaselineSource::TemplateImage,
            source_ref: uuid7(1).to_string(),
            at: ts(),
            by: "release-eng",
            filter: &filter,
        },
        &inv,
    )
    .unwrap()
}

fn enforce_document(policy_id: Uuid7, rule_set_id: Uuid7, rules: Vec<Rule>) -> PolicyDocument {
    let mut doc: PolicyDocument = serde_json::from_value(serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": policy_id.to_string(),
            "name": "Stock OS Enforce Policy",
            "mode": "enforce",
            "revision": 1,
            "rule_sets": [rule_set_id.to_string()],
        },
        "rule_sets": [{
            "id": rule_set_id.to_string(),
            "name": "TrustSource Allowlist",
            "kind": "allowlist",
            "rules": [],
        }],
    }))
    .unwrap();
    doc.rule_sets[0].rules = rules;
    doc
}

#[test]
fn trust_source_simulation_acceptance_yields_zero_would_blocks_for_stock_os() {
    let baseline = build_synthetic_stock_os_baseline();
    assert_eq!(baseline.entries.len(), 125); // 95 signed + 15 drivers + 10 unsigned + 5 text

    let mut rule_seq = 100u64;
    let compilation = compile_trust_source(&baseline, &mut || {
        rule_seq += 1;
        uuid7(rule_seq)
    })
    .unwrap();

    // 4 publisher+product signer rules cover all 95 signed non-driver OS files.
    assert_eq!(compilation.signer_rule_count, 4);
    // Bounded hash remainder: 15 drivers + 10 unsigned helpers = 25 distinct hashes.
    assert_eq!(compilation.hash_remainder_count, 25);
    assert_eq!(compilation.skipped_entries, 5);
    assert!(!compilation.large_hash_warning);
    assert!(compilation.bloat_warning.is_none());
    assert_eq!(
        compilation.total_rule_count(),
        compilation.signer_rule_count + compilation.hash_rule_count
    );

    // No path rules are emitted, and every compiled rule passes #75 guardrails with zero Block results.
    let guard_settings = Settings::default();
    for rule in &compilation.rules {
        assert!(
            !rule_contains_path_field(&rule.match_),
            "TrustSource must never emit path rules: {}",
            rule.name
        );
        let findings = guard::check_rule(rule, &guard_settings);
        assert!(
            findings
                .iter()
                .all(|f| f.severity != guard::Severity::Block),
            "compiled rule `{}` violated blocking guardrail: {findings:?}",
            rule.name
        );
    }

    // 1) Replay every baseline file via baseline::simulation::inventory (#71 Simulator).
    let inv_cov = simulation::inventory(&baseline, &compilation).unwrap();
    assert_eq!(inv_cov.evaluated, 120);
    assert_eq!(inv_cov.would_block, 0);
    assert_eq!(inv_cov.signer_rule_allows, 95);
    assert_eq!(inv_cov.hash_rule_allows, 25);
    assert_eq!(inv_cov.outcomes.get(&SimOutcome::Allowed), Some(&120));

    // 2) Full #71 Simulator::run comparing baseline enforce policy (no allows) vs TrustSource candidate.
    let current_doc = enforce_document(uuid7(500), uuid7(501), Vec::new());
    let current_validated = current_doc.validate().unwrap();
    let candidate_doc = enforce_document(uuid7(500), uuid7(501), compilation.rules.clone());

    let mut snapshots = Vec::new();
    for (idx, e) in baseline.entries.iter().enumerate() {
        let entry_facts = FileFacts {
            sha256: Some(e.sha256),
            kind: Some(e.kind),
            script_kind: e.script_kind.clone(),
            ..FileFacts::default()
        };
        let Some(object_type) = draft::object_type(&entry_facts) else {
            continue;
        };
        let mut facts = SnapshotFacts::default();
        facts.values.insert(Field::HashSha256, e.sha256.to_string());
        if let Some(prod) = &e.product {
            facts.values.insert(Field::MetaProductName, prod.clone());
        }
        facts.signers = e.signer.as_ref().map(|pub_name| {
            vec![SnapshotSigner {
                status: SnapshotSignerStatus::Valid,
                catalog: false,
                publisher: Some(pub_name.clone()),
                issuer: None,
                leaf_thumbprint_sha256: None,
                leaf_thumbprint_sha1: None,
                leaf_tbs_hash: None,
                timestamp: None,
            }]
        });
        snapshots.push(FactsSnapshot {
            event_id: format!("os-file-{idx}"),
            device_id: None,
            timestamp: None,
            object_type,
            facts,
            variables: Default::default(),
            context: Default::default(),
            device_state: Default::default(),
            recorded: None,
        });
    }
    assert_eq!(snapshots.len(), 120);

    let sim = Simulator::new(&current_validated).unwrap();
    let report = sim
        .run(
            &snapshots,
            Some(&Candidate::Document(Box::new(candidate_doc.clone()))),
        )
        .unwrap();
    assert_eq!(report.summary.events, 120);
    assert_eq!(report.summary.newly_allowed, 120);
    assert_eq!(report.summary.newly_blocked, 0);

    let candidate_validated = candidate_doc.validate().unwrap();
    let cand_sim = Simulator::new(&candidate_validated).unwrap();
    let os_decisions = cand_sim.decide_all(&snapshots).unwrap();
    assert_eq!(os_decisions.len(), 120);
    let would_blocks = os_decisions
        .iter()
        .filter(|d| {
            d.as_ref()
                .is_none_or(|dec| dec.would_have_been() == Outcome::Blocked)
        })
        .count();
    assert_eq!(
        would_blocks, 0,
        "stock OS baseline must have zero would-blocks"
    );
    assert!(
        os_decisions
            .iter()
            .all(|d| SimOutcome::of(d.as_ref()) == SimOutcome::Allowed)
    );

    // 3) Negative controls: unlisted third-party executable and unlisted driver are still blocked.
    let mut rogue_exe_facts = SnapshotFacts::default();
    rogue_exe_facts
        .values
        .insert(Field::HashSha256, sha_for(9999).to_string());
    let mut rogue_drv_facts = SnapshotFacts::default();
    rogue_drv_facts
        .values
        .insert(Field::HashSha256, sha_for(9998).to_string());
    rogue_drv_facts.signers = Some(vec![SnapshotSigner {
        status: SnapshotSignerStatus::Valid,
        catalog: false,
        publisher: Some("OS Vendor Core".to_owned()),
        issuer: None,
        leaf_thumbprint_sha256: None,
        leaf_thumbprint_sha1: None,
        leaf_tbs_hash: None,
        timestamp: None,
    }]);
    let negative_controls = vec![
        FactsSnapshot {
            event_id: "rogue-exe".to_owned(),
            device_id: None,
            timestamp: None,
            object_type: palisade_policy::model::ObjectType::Executable,
            facts: rogue_exe_facts,
            variables: Default::default(),
            context: Default::default(),
            device_state: Default::default(),
            recorded: None,
        },
        FactsSnapshot {
            event_id: "rogue-driver".to_owned(),
            device_id: None,
            timestamp: None,
            object_type: palisade_policy::model::ObjectType::Driver,
            facts: rogue_drv_facts,
            variables: Default::default(),
            context: Default::default(),
            device_state: Default::default(),
            recorded: None,
        },
    ];
    let neg_decisions = cand_sim.decide_all(&negative_controls).unwrap();
    for dec in neg_decisions {
        let dec = dec.expect("enforce decision");
        assert_eq!(dec.would_have_been(), Outcome::Blocked);
    }
}

#[test]
fn reproducible_reference_baseline_script_is_deterministic_and_verifies() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let script = repo_root.join("scripts/build-reference-baseline.py");
    assert!(script.is_file(), "missing {}", script.display());

    let tmp_dir =
        std::env::temp_dir().join(format!("palisade-baseline-repro-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let image_root = tmp_dir.join("image-root");
    fs::create_dir_all(image_root.join("Windows/System32/drivers")).unwrap();
    fs::create_dir_all(image_root.join("Windows/SysWOW64")).unwrap();
    fs::create_dir_all(image_root.join("Windows/Temp")).unwrap();
    fs::create_dir_all(image_root.join("Program Files/Acme")).unwrap();
    fs::create_dir_all(image_root.join("Users/alice")).unwrap();

    // Benign non-executable synthetic content (never MZ headers).
    fs::write(
        image_root.join("Windows/System32/cmd.exe"),
        b"synthetic-cmd-payload-v1\n",
    )
    .unwrap();
    fs::write(
        image_root.join("Windows/System32/kernel32.dll"),
        b"synthetic-kernel32-payload-v1\n",
    )
    .unwrap();
    fs::copy(
        image_root.join("Windows/System32/kernel32.dll"),
        image_root.join("Windows/SysWOW64/kernel32.dll"),
    )
    .unwrap();
    fs::write(
        image_root.join("Windows/System32/drivers/disk.sys"),
        b"synthetic-disk-driver-v1\n",
    )
    .unwrap();
    fs::write(
        image_root.join("Windows/System32/setup.ps1"),
        b"Write-Output 'synthetic'\n",
    )
    .unwrap();
    fs::write(
        image_root.join("Program Files/Acme/tool.exe"),
        b"synthetic-acme-tool-v1\n",
    )
    .unwrap();
    // Excluded by default baseline filter (user profile + temp).
    fs::write(
        image_root.join("Users/alice/ignored.exe"),
        b"should-be-excluded\n",
    )
    .unwrap();
    fs::write(
        image_root.join("Windows/Temp/scratch.exe"),
        b"should-be-excluded-temp\n",
    )
    .unwrap();

    let meta_path = tmp_dir.join("metadata.json");
    fs::write(
        &meta_path,
        serde_json::json!({
            "Windows/System32/cmd.exe": {
                "signer": "OS Vendor Corp",
                "product": "Core Operating System",
                "version": "10.0.26100.1",
                "fixed_volume": true,
                "user_writable": false
            },
            "Windows/System32/kernel32.dll": {
                "signer": "OS Vendor Corp",
                "product": "Core Operating System",
                "version": "10.0.26100.1"
            },
            "Windows/SysWOW64/kernel32.dll": {
                "fixed_volume": false,
                "user_writable": true
            }
        })
        .to_string(),
    )
    .unwrap();

    // Deterministic 32-byte Ed25519 test seed.
    let key_path = tmp_dir.join("test-signing.seed");
    fs::write(&key_path, [0x5Au8; 32]).unwrap();

    let spki_path = tmp_dir.join("pub.spki.der");
    let out1 = tmp_dir.join("baseline-run-1.signed.json");
    let out2 = tmp_dir.join("baseline-run-2.signed.json");

    let run_builder = |out: &Path| {
        let status = Command::new("python3")
            .arg(&script)
            .args([
                "--root",
                image_root.to_str().unwrap(),
                "--name",
                "Community Stock Reference",
                "--version",
                "1",
                "--description",
                "Educational synthetic reference baseline",
                "--os",
                "Windows 11",
                "--os-build",
                "26100",
                "--arch",
                "x64",
                "--tag",
                "community",
                "--tag",
                "reference",
                "--timestamp",
                "2026-11-30T12:00:00Z",
                "--metadata",
                meta_path.to_str().unwrap(),
                "--signing-key",
                key_path.to_str().unwrap(),
                "--public-key-out",
                spki_path.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ])
            .output()
            .expect("python3 must be available to run build-reference-baseline.py");
        assert!(
            status.status.success(),
            "builder failed: stdout={} stderr={}",
            String::from_utf8_lossy(&status.stdout),
            String::from_utf8_lossy(&status.stderr)
        );
    };

    run_builder(&out1);
    run_builder(&out2);

    // Byte-for-byte determinism across separate runs.
    let bytes1 = fs::read(&out1).unwrap();
    let bytes2 = fs::read(&out2).unwrap();
    assert_eq!(
        bytes1, bytes2,
        "builder output must be byte-for-byte deterministic"
    );

    // Verify signature and recomputed canonical digest using Palisade's ring-backed verifier.
    let spki_der = fs::read(&spki_path).unwrap();
    let pub_key = PublicKey::from_spki_der(&spki_der).unwrap();
    let kid = Kid::of_spki(&spki_der);
    let mut trusted = BTreeMap::new();
    trusted.insert(kid, pub_key);

    let json_str = String::from_utf8(bytes1).unwrap();
    let verified = import_signed_json(&json_str, &trusted).unwrap();

    assert_eq!(verified.name, "Community Stock Reference");
    assert_eq!(verified.version, 1);
    assert_eq!(verified.arch.as_deref(), Some("x64"));
    assert_eq!(verified.tags, vec!["community", "reference"]);
    assert_eq!(verified.digest, digest(&verified.entries));
    // Two excluded trees and one pair of identical copies under %system32%.
    assert_eq!(verified.entries.len(), 5);
    let paths: Vec<&str> = verified
        .entries
        .iter()
        .filter_map(|e| e.path.as_deref())
        .collect();
    assert_eq!(
        paths,
        vec![
            r"%programfiles%\acme\tool.exe",
            r"%system32%\cmd.exe",
            r"%system32%\drivers\disk.sys",
            r"%system32%\kernel32.dll",
            r"%system32%\setup.ps1",
        ]
    );
    let cmd = verified
        .entries
        .iter()
        .find(|e| e.path.as_deref() == Some(r"%system32%\cmd.exe"))
        .unwrap();
    assert_eq!(cmd.signer.as_deref(), Some("OS Vendor Corp"));
    assert_eq!(cmd.product.as_deref(), Some("Core Operating System"));
    let dll = verified
        .entries
        .iter()
        .find(|e| e.path.as_deref() == Some(r"%system32%\kernel32.dll"))
        .unwrap();
    assert_eq!(dll.fixed_volume, Some(false));
    assert_eq!(dll.user_writable, Some(true));
    let script_entry = verified
        .entries
        .iter()
        .find(|e| e.path.as_deref() == Some(r"%system32%\setup.ps1"))
        .unwrap();
    assert_eq!(script_entry.kind, FileKind::Script);
    assert_eq!(script_entry.script_kind.as_deref(), Some("power_shell"));
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn incremental_drift_cache_matches_inventory_batch_recomputation() {
    let tenant = TenantId(uuid7(0x10));
    let device = HostId(uuid7(0x11));
    let group = uuid7(0x12);
    let baseline = build_synthetic_stock_os_baseline();

    let inv_store = MemoryDeviceInventory::default();
    let snap_entries: Vec<InventoryDelta> = baseline
        .entries
        .iter()
        .take(20)
        .enumerate()
        .map(|(i, e)| InventoryDelta {
            op: DeltaOp::Present,
            path: Text::new(format!(r"C:\Windows\System32\base_{i:02}.exe")).unwrap(),
            sha256: Some(e.sha256),
            authenticode_sha256: None,
            size: e.size,
            fixed_volume: Some(true),
            user_writable: Some(false),
            observed_at: ts(),
        })
        .collect();
    let initial_batch = InventoryBatch {
        generation: 1,
        seq: 1,
        kind: BatchKind::Snapshot { final_batch: true },
        entries: BoundedVec::new(snap_entries).unwrap(),
    };
    inv_store
        .apply_batch(tenant, device, &initial_batch, ts())
        .await
        .unwrap();

    let ev = Evidence::default();
    let snap = inv_store.snapshot(tenant, device).unwrap();
    let initial_inv = full_device_inventory(
        device,
        Some("WKSTN-01".into()),
        Some(group),
        &snap,
        &ev,
        &|_| None,
    );

    let options = Options::default();
    let mut cache = DriftCache::from_baseline(&baseline, options.clone());
    cache.seed_device(&initial_inv);

    // Apply a wire InventoryBatch delta: remove base_00.exe, replace base_01.exe, add rogue.exe.
    let delta_batch = InventoryBatch {
        generation: 1,
        seq: 2,
        kind: BatchKind::Delta,
        entries: BoundedVec::new(vec![
            InventoryDelta {
                op: DeltaOp::Removed,
                path: Text::new(r"C:\Windows\System32\base_00.exe").unwrap(),
                sha256: None,
                authenticode_sha256: None,
                size: None,
                fixed_volume: None,
                user_writable: None,
                observed_at: ts(),
            },
            InventoryDelta {
                op: DeltaOp::Present,
                path: Text::new(r"C:\Windows\System32\base_01.exe").unwrap(),
                sha256: Some(sha_for(8888)),
                authenticode_sha256: None,
                size: Some(4096),
                fixed_volume: Some(true),
                user_writable: Some(false),
                observed_at: ts(),
            },
            InventoryDelta {
                op: DeltaOp::Present,
                path: Text::new(r"C:\Program Files\Unknown\rogue.exe").unwrap(),
                sha256: Some(sha_for(7777)),
                authenticode_sha256: None,
                size: Some(8192),
                fixed_volume: Some(true),
                user_writable: Some(false),
                observed_at: ts(),
            },
        ])
        .unwrap(),
    };
    inv_store
        .apply_batch(tenant, device, &delta_batch, ts())
        .await
        .unwrap();
    cache
        .apply_inventory_batch(device, &delta_batch, &|_| None)
        .unwrap();

    // Also record an unapproved execution on rogue.exe and compare against full recomputation.
    cache
        .apply_deltas(
            device,
            &[DriftDelta::Execution {
                sha256: sha_for(7777),
                executed: true,
                blocked: false,
            }],
        )
        .unwrap();

    let mut ev_after = Evidence::default();
    ev_after
        .executions
        .push(palisade_server::apps::evidence::Execution {
            device,
            at: ts(),
            sha256: sha_for(7777),
            load: false,
            host: None,
            user: None,
            blocked: false,
            prevented: false,
            path: None,
            aggregate: None,
        });
    let snap_after = inv_store.snapshot(tenant, device).unwrap();
    let full_after = full_device_inventory(
        device,
        Some("WKSTN-01".into()),
        Some(group),
        &snap_after,
        &ev_after,
        &|_| None,
    );
    let expected = drift::compare(
        drift::Reference {
            entries: &baseline.entries,
            filter: &baseline.filter,
        },
        &full_after,
        &options,
    );
    let cached = cache.device_drift(device).unwrap();
    assert_eq!(cached, expected);
    assert_eq!(cached.exec_mismatch.len(), 1);
    assert_eq!(
        cached.exec_mismatch[0].kind,
        ExecMismatchKind::ExecutedNotApproved
    );
    assert_eq!(cached.exec_mismatch[0].entry.sha256, sha_for(7777));
}
