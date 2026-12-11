//! Integration tests for `pal policy convert` and `pal policy export` (#194).
//!
//! The OS-native inputs are produced by `pal native ... emit` at test time,
//! so no OS-native fixture is committed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn pal(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "palisade-cli-convert-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../docs/examples/policies/{name}"))
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn code_integrity_xml_converts_to_a_valid_draft_with_a_report() {
    let work = temp_dir("ci");
    let xml = work.join("policy.xml");
    let draft = work.join("draft.yaml");
    let report_md = work.join("report.md");
    ok(&pal(&[
        "native",
        "ci",
        "emit",
        s(&example("workstation-baseline.yaml")),
        "--mode",
        "enforce",
        "-o",
        s(&xml),
    ]));
    let out = pal(&[
        "policy",
        "convert",
        s(&xml),
        "--out",
        s(&draft),
        "--report",
        s(&report_md),
        "--owner",
        "platform-team",
        "--json",
    ]);
    ok(&out);
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["report"]["source_format"], "ci_xml");
    assert!(summary["report"]["summary"]["mapped"].as_u64().unwrap() > 0);
    assert!(
        fs::read_to_string(&report_md)
            .unwrap()
            .starts_with("# Import fidelity report")
    );
    // The draft validates and imports in audit even though the source enforces.
    ok(&pal(&["policy", "validate", s(&draft)]));
    let yaml = fs::read_to_string(&draft).unwrap();
    assert!(yaml.contains("mode: audit"), "{yaml}");
    assert!(yaml.contains("owner: platform-team"));
}

#[test]
fn dry_run_writes_nothing_and_reports_changes() {
    let work = temp_dir("dry");
    let csv = work.join("hashes.csv");
    let draft = work.join("draft.yaml");
    fs::write(
        &csv,
        format!(
            "sha256,name\n{},Tool one\n{},Tool two\n",
            "a".repeat(64),
            "b".repeat(64)
        ),
    )
    .unwrap();
    ok(&pal(&["policy", "convert", s(&csv), "--out", s(&draft)]));
    let before = fs::read_to_string(&draft).unwrap();

    fs::write(
        &csv,
        format!(
            "sha256,name\n{},Tool one\n{},Tool three\n",
            "a".repeat(64),
            "c".repeat(64)
        ),
    )
    .unwrap();
    let out = pal(&[
        "policy",
        "convert",
        s(&csv),
        "--into",
        s(&draft),
        "--target",
        "Imported rules",
        "--dry-run",
        "--json",
    ]);
    ok(&out);
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["dry_run"], true);
    assert_eq!(summary["changes"]["created"].as_array().unwrap().len(), 1);
    assert_eq!(fs::read_to_string(&draft).unwrap(), before);

    // Replace, with a backup of the existing policy.
    let backup = work.join("backup.yaml");
    let merged = work.join("merged.yaml");
    ok(&pal(&[
        "policy",
        "convert",
        s(&csv),
        "--into",
        s(&draft),
        "--target",
        "Imported rules",
        "--mode",
        "replace",
        "--backup",
        s(&backup),
        "--out",
        s(&merged),
    ]));
    assert_eq!(fs::read_to_string(&backup).unwrap(), before);
    ok(&pal(&["policy", "validate", s(&merged)]));
}

#[test]
fn invalid_rows_fail_unless_skipped() {
    let work = temp_dir("rows");
    let csv = work.join("rows.csv");
    fs::write(&csv, format!("sha256\n{}\nnot-a-hash\n", "a".repeat(64))).unwrap();
    let out = pal(&["policy", "convert", s(&csv)]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("row 3"));
    ok(&pal(&["policy", "convert", s(&csv), "--skip-invalid"]));
}

#[test]
fn legacy_xml_converts_with_per_collection_modes() {
    let work = temp_dir("legacy");
    let xml = work.join("legacy.xml");
    ok(&pal(&[
        "native",
        "rulecoll",
        "emit",
        "--baseline",
        "--mode",
        "audit",
        "-o",
        s(&xml),
    ]));
    let out = pal(&[
        "policy",
        "convert",
        s(&xml),
        "--from",
        "legacy-xml",
        "--json",
    ]);
    ok(&out);
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["report"]["source_format"], "legacy_xml");
    assert!(
        summary["carry_over"]["policies"][0]["collection_settings"]
            .as_object()
            .unwrap()
            .contains_key("Exe/EnforcementMode")
    );
}

#[test]
fn export_yaml_and_csv() {
    let policy = example("workstation-baseline.yaml");
    let out = pal(&["policy", "export", s(&policy)]);
    ok(&out);
    let yaml = String::from_utf8(out.stdout).unwrap();
    assert!(yaml.contains("schema_version"));
    let out = pal(&["policy", "export", s(&policy), "--format", "csv"]);
    ok(&out);
    let csv = String::from_utf8(out.stdout).unwrap();
    assert!(csv.starts_with("policy,rule_set,rule_set_kind,rule_id,name,action"));
    assert!(csv.lines().count() > 1);
}

#[test]
fn binary_import_needs_the_experimental_flag() {
    let work = temp_dir("bin");
    let xml = work.join("p.xml");
    let cip = work.join("p.cip");
    ok(&pal(&[
        "native",
        "ci",
        "emit",
        s(&example("workstation-baseline.yaml")),
        "-o",
        s(&xml),
    ]));
    ok(&pal(&["native", "ci", "compile", s(&xml), "-o", s(&cip)]));
    let out = pal(&["policy", "convert", s(&cip)]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("experimental"));
    ok(&pal(&[
        "policy",
        "convert",
        s(&cip),
        "--experimental-binary",
    ]));
}
