//! Integration tests for `pal policy test` (#71).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use palisade_policy::bundle::compile::{Compiled, Source, compile};
use palisade_policy::bundle::{BundleLimits, Header, SourceRevisions, Target, TargetScope};
use palisade_policy::library::{Catalogue, Visibility};
use palisade_policy::model::PolicyDocument;
use palisade_proto::events::Uuid7;
use serde_json::{Value, json};

const ALLOWED: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const UNKNOWN: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DENIED: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

#[test]
fn validate_reports_located_findings_and_scriptable_exit_codes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, status, code) in [
        ("../../docs/examples/policies/minimal.yaml", 0, None),
        (
            "../palisade-policy/tests/fixtures/valid/workstation-baseline.json",
            0,
            None,
        ),
        (
            "../palisade-policy/tests/fixtures/yaml/rejected/future-major.yaml",
            8,
            Some("unsupported_schema_version"),
        ),
        (
            "../palisade-policy/tests/fixtures/yaml/invalid/unknown-rule-set.yaml",
            8,
            Some("unknown_rule_set"),
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_pal"))
            .args(["policy", "validate", "--json"])
            .arg(root.join(file))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(status), "{file}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["valid"], status == 0);
        if let Some(code) = code {
            let findings = report["findings"].as_array().unwrap();
            assert!(findings.iter().any(|f| f["code"] == code
                && f["severity"] == "error"
                && f["line"].as_u64().unwrap_or(0) > 0
                && f["pointer"].is_string()));
        }
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pal-policy-test-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_yaml_policy() -> String {
    format!(
        r#"schema_version: "1.0.0"
policy:
  id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f"
  name: "CLI Policy Test"
  revision: 3
  mode: audit
  rule_sets:
    - "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"
    - "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"
rule_sets:
  - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"
    name: "Allow"
    kind: allowlist
    rules:
      - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001"
        name: "allow-known-hash"
        object_types: ["executable"]
        match:
          criterion:
            field: "hash.sha256"
            operator: "equals"
            values: ["{ALLOWED}"]
        action:
          type: allow
      - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0002"
        name: "allow-programfiles-app"
        object_types: ["executable"]
        match:
          criterion:
            field: "path.full"
            operator: "wildcard"
            values: ["%PROGRAMFILES%\\Corp\\*.exe"]
        action:
          type: allow
      - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0003"
        name: "allow-admins-only"
        object_types: ["executable"]
        match:
          all:
            - criterion:
                field: "hash.sha256"
                operator: "equals"
                values: ["{UNKNOWN}"]
            - criterion:
                field: "user.groups"
                operator: "member_of"
                values: ["S-1-5-32-544"]
        action:
          type: allow
  - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"
    name: "Deny"
    kind: blocklist
    rules:
      - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009"
        name: "deny-bad-hash"
        object_types: ["executable"]
        match:
          criterion:
            field: "hash.sha256"
            operator: "equals"
            values: ["{DENIED}"]
        action:
          type: deny
"#
    )
}

fn sample_draft_yaml_policy() -> String {
    format!(
        r#"schema_version: "1.0.0"
policy:
  id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f"
  name: "CLI Policy Test Draft"
  revision: 4
  mode: enforce
  rule_sets:
    - "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"
rule_sets:
  - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"
    name: "Allow"
    kind: allowlist
    rules:
      - id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001"
        name: "allow-known-and-unknown"
        object_types: ["executable"]
        match:
          criterion:
            field: "hash.sha256"
            operator: "equals"
            values: ["{ALLOWED}", "{UNKNOWN}"]
        action:
          type: allow
"#
    )
}

fn sample_ndjson_events() -> String {
    let ev1 = json!({
        "schema_version": "1.4.0",
        "event_id": "019a0000-0000-7000-8000-000001000001",
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": "audited",
        "mode": "audit",
        "severity": 3,
        "description": "Audit execution missing group SIDs.",
        "ts": "2025-11-27T01:00:00.000000Z",
        "clock_synced": true,
        "tenant_id": "019a0000-0000-7000-8000-0000000000aa",
        "host": {"id": "019a0000-0000-7000-8000-000000000001", "name": "pc-01"},
        "user": {"sid": "S-1-5-21-1-2-3-1001"},
        "seq": 1,
        "prev_hash": "ab".repeat(32),
        "file": {
            "path_normalised": "C:\\Users\\ada\\Downloads\\tool.exe",
            "device_type": "fixed",
            "user_writable_location": true,
            "hashes": {"sha256": UNKNOWN}
        }
    });
    let ev2 = json!({
        "schema_version": "1.4.0",
        "event_id": "019a0000-0000-7000-8000-000001000002",
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": "allowed",
        "mode": "enforce",
        "severity": 1,
        "description": "Allowed path variable execution.",
        "ts": "2025-11-27T01:01:00.000000Z",
        "clock_synced": true,
        "tenant_id": "019a0000-0000-7000-8000-0000000000aa",
        "host": {"id": "019a0000-0000-7000-8000-000000000001", "name": "pc-01"},
        "user": {"sid": "S-1-5-21-1-2-3-1001"},
        "seq": 2,
        "prev_hash": "cd".repeat(32),
        "file": {
            "path": "C:\\Program Files\\Corp\\app.exe",
            "path_normalised": "%PROGRAMFILES%\\Corp\\app.exe",
            "device_type": "fixed",
            "user_writable_location": false,
            "hashes": {"sha256": UNKNOWN}
        },
        "labels": {
            "user.groups": "S-1-5-32-544"
        }
    });
    format!("{ev1}\n{ev2}\n")
}

#[test]
fn pal_policy_test_evaluates_yaml_events_hashes_paths_and_draft_in_json_and_text() {
    let dir = temp_dir("yaml");
    let policy_path = dir.join("policy.yaml");
    let draft_path = dir.join("draft.yaml");
    let events_path = dir.join("events.jsonl");
    fs::write(&policy_path, sample_yaml_policy()).unwrap();
    fs::write(&draft_path, sample_draft_yaml_policy()).unwrap();
    fs::write(&events_path, sample_ndjson_events()).unwrap();

    // 1. JSON output with events, hash, path, and candidate draft policy.
    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["policy", "test", "--policy"])
        .arg(&policy_path)
        .arg("--candidate")
        .arg(&draft_path)
        .arg("--events")
        .arg(&events_path)
        .args([
            "--hash",
            DENIED,
            "--path",
            r"C:\Program Files\Corp\probe.exe",
            "--user-writable",
            "false",
            "--volume",
            "fixed",
            "--var",
            r"PROGRAMFILES=C:\Program Files",
            "--json",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{stderr}");
    let json_out: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json_out["policy"][1], 3);
    assert_eq!(json_out["candidate_policy"][1], 4);
    let results = json_out["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);

    // Event 1: missing group SIDs -> fails closed (would-block), flagged unsimulatable,
    // and candidate allows UNKNOWN.
    assert_eq!(results[0]["input_kind"], "event");
    assert_eq!(results[0]["simulated"], true);
    assert_eq!(results[0]["decision"]["outcome"], "allowed_audit");
    assert_eq!(results[0]["candidate"]["outcome"], "allowed");
    assert_eq!(results[0]["trace"]["level"], "full");
    assert_eq!(results[0]["trace"]["trace_schema_version"], "1.1.0");
    assert_eq!(results[0]["mode_source"], "device_mode");
    assert_eq!(results[0]["decision_trace_ref"].as_str().unwrap().len(), 32);
    assert!(
        results[0]["unsimulatable_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["rule_name"] == "allow-admins-only")
    );

    // Event 2: has %PROGRAMFILES% and user.groups -> allowed with zero unsimulatable rules.
    assert_eq!(results[1]["decision"]["outcome"], "allowed");
    assert!(
        results[1]["unsimulatable_rules"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Hash: denied under audit -> simulated=true, newly_blocked under enforce draft.
    assert_eq!(results[2]["input_kind"], "hash");
    assert_eq!(results[2]["simulated"], true);
    assert_eq!(
        results[2]["rule_ids"],
        json!(["01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009"])
    );
    assert_eq!(results[2]["candidate"]["outcome"], "blocked");
    assert_eq!(results[2]["change"], "newly_blocked");

    // Path with --var PROGRAMFILES=C:\Program Files -> allowed!
    assert_eq!(results[3]["input_kind"], "path");
    assert_eq!(results[3]["decision"]["outcome"], "allowed");

    // 2. Text output mode prints readable decisions, full trace, candidate diff, and warnings.
    let text_out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["policy", "test", "--policy"])
        .arg(&policy_path)
        .arg("--candidate")
        .arg(&draft_path)
        .arg("--events")
        .arg(&events_path)
        .output()
        .unwrap();
    assert!(
        text_out.status.success(),
        "{}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let stdout = String::from_utf8(text_out.stdout).unwrap();
    assert!(stdout.contains("Policy: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f (revision 3)"));
    assert!(stdout.contains("Candidate: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f (revision 4)"));
    assert!(stdout.contains("trace_ref:"));
    assert!(stdout.contains("mode_source: device_mode"));
    assert!(stdout.contains("unsimulatable_rules:"));
    assert!(stdout.contains("allow-admins-only"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pal_policy_test_accepts_canonical_cbor_bundle() {
    let dir = temp_dir("bundle");
    let bundle_path = dir.join("policy.cbor");
    let validated = PolicyDocument::from_yaml(&sample_yaml_policy())
        .unwrap()
        .validate()
        .unwrap();
    let cat = Catalogue::new(Vec::new()).unwrap();
    let p = &validated.document().policy;
    let source = Source {
        policy: &validated,
        catalogue: &cat,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(p.id, p.revision)],
            libraries: Vec::new(),
        },
        facts: palisade_policy::analysis::Facts::default(),
        admin: None,
    };
    let tenant: Uuid7 = "019a0000-0000-7000-8000-0000000000aa".parse().unwrap();
    let group: Uuid7 = "019a0000-0000-7000-8000-0000000000bb".parse().unwrap();
    let header = Header::new(
        Target {
            tenant,
            scope: TargetScope::Group(group),
        },
        3,
        1_764_201_600_000_000,
    );
    let Compiled { bytes: encoded, .. } = compile(&source, header, &BundleLimits::DEFAULT).unwrap();
    fs::write(&bundle_path, encoded).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["policy", "test", "--policy"])
        .arg(&bundle_path)
        .args(["--hash", ALLOWED, "--policy-version", "3", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["policy"][1], 3);
    assert_eq!(payload["results"][0]["decision"]["outcome"], "allowed");
    assert_eq!(
        payload["results"][0]["rule_ids"],
        json!(["01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001"])
    );

    let _ = fs::remove_dir_all(&dir);
}
