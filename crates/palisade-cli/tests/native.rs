//! Integration tests for `pal native ci` and `pal native rulecoll` (#80, #81, #82, #84, #86).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn pal() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pal"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("palisade-cli-native-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn native_ci_emit_validate_parse_merge_compile_and_inspect_round_trip() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let policy_path = root.join("../../docs/examples/policies/minimal.yaml");
    let work = temp_dir("ci-roundtrip");
    let xml1 = work.join("policy1.xml");
    let xml2 = work.join("policy2.xml");
    let merged = work.join("merged.xml");
    let cip = work.join("policy.cip");

    // 1. Emit XML (audit mode, annotated)
    let out = pal()
        .args([
            "native",
            "ci",
            "emit",
            policy_path.to_str().unwrap(),
            "--target",
            "win11-24h2",
            "--mode",
            "audit",
            "--annotate",
            "--json",
            "-o",
            xml1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ci emit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let emit_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(emit_json["bytes"].as_u64().unwrap() > 100);

    // 2. Validate emitted XML
    let out = pal()
        .args(["native", "ci", "validate", "--json", xml1.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ci validate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val_json["valid"], Value::Bool(true));

    // 3. Parse emitted XML to JSON IR
    let out = pal()
        .args(["native", "ci", "parse", "--json", xml1.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ci parse failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ir_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ir_json["policy_type"], Value::String("base".to_owned()));

    // 4. Emit a second XML in UTF-16LE and merge both
    let out = pal()
        .args([
            "native",
            "ci",
            "emit",
            policy_path.to_str().unwrap(),
            "--target",
            "win10-22h2",
            "--encoding",
            "utf16",
            "-o",
            xml2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ci emit utf16 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let utf16_bytes = fs::read(&xml2).unwrap();
    assert!(utf16_bytes.starts_with(&[0xFF, 0xFE]));

    let out = pal()
        .args([
            "native",
            "ci",
            "merge",
            xml1.to_str().unwrap(),
            xml2.to_str().unwrap(),
            "-o",
            merged.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ci merge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. Compile merged XML to binary .cip and inspect it
    let out = pal()
        .args([
            "native",
            "ci",
            "compile",
            merged.to_str().unwrap(),
            "-o",
            cip.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ci compile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let compile_fp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(compile_fp["format_version"].as_i64().unwrap() >= 6);

    let out = pal()
        .args(["native", "ci", "inspect", "--json", cip.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ci inspect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inspect_fp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(compile_fp["raw_sha256"], inspect_fp["raw_sha256"]);
    assert_eq!(compile_fp["policy_id"], inspect_fp["policy_id"]);

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn native_rulecoll_emit_baseline_fragment_and_validate() {
    let work = temp_dir("rulecoll");
    let baseline_xml = work.join("baseline.xml");
    let frag_xml = work.join("exe-fragment.xml");

    // 1. Emit hardened OS baseline
    let out = pal()
        .args([
            "native",
            "rulecoll",
            "emit",
            "--baseline",
            "--mode",
            "audit",
            "-o",
            baseline_xml.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rulecoll emit baseline failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Validate hardened baseline
    let out = pal()
        .args([
            "native",
            "rulecoll",
            "validate",
            "--json",
            baseline_xml.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rulecoll validate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val_json["valid"], Value::Bool(true));

    // 3. Emit single Exe fragment
    let out = pal()
        .args([
            "native",
            "rulecoll",
            "emit",
            "--baseline",
            "--fragment",
            "exe",
            "-o",
            frag_xml.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rulecoll emit fragment failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let frag_text = fs::read_to_string(&frag_xml).unwrap();
    assert!(frag_text.starts_with("<RuleCollection Type=\"Exe\""));
    assert!(frag_text.contains("ThresholdExtensions"));
    assert!(frag_text.contains("RedstoneExtensions"));

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn native_plan_lint_simulate_sign_blocklist_and_export() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let policy_path = root.join("../../docs/examples/policies/minimal.yaml");
    let work = temp_dir("plan-lint-export");
    let plan_dir = work.join("plan");
    let xml_path = work.join("base.xml");
    let signed_cip = work.join("signed.cip");
    let inventory_json = work.join("inventory.json");
    let mdm_out = work.join("mdm-syncml.xml");
    let gpo_out = work.join("gpo");
    let offline_out = work.join("offline");

    // 1. pal native plan
    let out = pal()
        .args([
            "native",
            "plan",
            policy_path.to_str().unwrap(),
            "--target",
            "win11-24h2",
            "--mode",
            "audit",
            "--out-dir",
            plan_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!plan_json["units"].as_array().unwrap().is_empty());
    assert!(plan_dir.join("plan.json").exists());

    // 2. pal native lint (audit mode policy passes without NAT0xx errors)
    let out = pal()
        .args([
            "native",
            "lint",
            policy_path.to_str().unwrap(),
            "--target",
            "win11-24h2",
            "--mode",
            "audit",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lint failed: {} / {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lint_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(lint_json["findings"].is_array());

    // 3. pal native simulate
    fs::write(
        &inventory_json,
        r#"[{"path":"C:\\Temp\\unknown.exe","hashes":[]}]"#,
    )
    .unwrap();
    let out = pal()
        .args([
            "native",
            "simulate",
            policy_path.to_str().unwrap(),
            "--inventory",
            inventory_json.to_str().unwrap(),
            "--mode",
            "audit",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "simulate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sim_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sim_json.as_array().unwrap().len(), 1);

    // 4. pal native ci emit -> pal native sign -> pal native sign --verify
    let out = pal()
        .args([
            "native",
            "ci",
            "emit",
            policy_path.to_str().unwrap(),
            "--mode",
            "audit",
            "-o",
            xml_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = pal()
        .args([
            "native",
            "sign",
            xml_path.to_str().unwrap(),
            "-o",
            signed_cip.to_str().unwrap(),
            "--approvers",
            "alice,bob",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sign_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(sign_json["bytes"].as_u64().unwrap() > 100);

    // `pal native sign --verify` MUST reject structural-only verification without
    // a cryptographic trust anchor (`--trusted-cert`).
    let out = pal()
        .args([
            "native",
            "sign",
            "--verify",
            signed_cip.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "sign --verify without --trusted-cert must fail: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--trusted-cert"),
        "expected --trusted-cert error, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. pal native blocklist inspect & merge
    let out = pal()
        .args([
            "native",
            "blocklist",
            "inspect",
            xml_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "blocklist inspect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 6. pal native export (mdm, gpo, offline)
    for (fmt, target) in [
        ("mdm", mdm_out.to_str().unwrap()),
        ("gpo", gpo_out.to_str().unwrap()),
        ("offline", offline_out.to_str().unwrap()),
    ] {
        let out = pal()
            .args([
                "native",
                "export",
                policy_path.to_str().unwrap(),
                "--format",
                fmt,
                "-o",
                target,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "export {fmt} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(mdm_out.exists());
    assert!(gpo_out.join("SiPolicy.p7b").exists());
    assert!(offline_out.join("manifest.json").exists());

    let _ = fs::remove_dir_all(&work);
}
