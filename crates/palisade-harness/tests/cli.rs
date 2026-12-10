//! The standalone `pal-harness` binary: dry runs and report output.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::Command;

use palisade_harness::report::Report;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pal-harness"))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pal-harness-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dry_run_lists_planned_attempts_without_running_them() {
    let dir = scratch("dry");
    let work = dir.join("work");
    let config = serde_json::json!({
        "suites": ["ml1_locations", "block_list"],
        "host_paths": { "temp": dir.to_string_lossy() },
        "work_dir": work.to_string_lossy(),
    });
    std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
    let out = bin()
        .arg("--dry-run")
        .arg("--config")
        .arg(dir.join("config.json"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let attempts = plan["attempts"].as_array().unwrap();
    assert!(
        attempts
            .iter()
            .any(|a| a["id"].as_str().unwrap().starts_with("ml1/ml1/temp/"))
    );
    assert!(attempts.iter().any(|a| a["id"] == "blocklist/mshta"));
    assert_eq!(plan["counts"]["block_list"], 10);
    // Nothing was staged.
    assert!(!work.exists());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn report_run_writes_signed_json_and_html() {
    let dir = scratch("report");
    let config = serde_json::json!({
        "suites": [],
        "work_dir": dir.join("work").to_string_lossy(),
    });
    std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
    std::fs::write(dir.join("key"), [3u8; 32]).unwrap();
    let report_path = dir.join("out.json");
    let out = bin()
        .arg("--report")
        .arg(&report_path)
        .arg("--config")
        .arg(dir.join("config.json"))
        .arg("--signing-key-file")
        .arg(dir.join("key"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Report =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert!(report.verify(&[3u8; 32]).unwrap());
    assert!(report.payload.attempts.is_empty());
    assert!(report.payload.cleanup.is_clean());
    let html = std::fs::read_to_string(dir.join("out.html")).unwrap();
    assert!(html.starts_with("<!doctype html>"));
    // The empty work folder is removed again.
    assert!(!dir.join("work").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn excluded_hosts_and_missing_report_are_errors() {
    let dir = scratch("excluded");
    std::fs::write(
        dir.join("config.json"),
        r#"{"host_tags":["harness_exclude"],"work_dir":"x"}"#,
    )
    .unwrap();
    let out = bin()
        .arg("--dry-run")
        .arg("--config")
        .arg(dir.join("config.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("harness_exclude"));
    let out = bin().output().unwrap();
    assert!(!out.status.success());
    std::fs::remove_dir_all(&dir).unwrap();
}
