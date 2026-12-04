//! Compare local bundles through the CLI, including the candidate's resolved hash set.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::{path::Path, process::Command};

#[test]
fn candidate_uses_its_own_inlined_hash_set() {
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../palisade-policy/tests/golden/bundles");
    let output = Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["policy", "test", "--policy"])
        .arg(fixtures.join("minimal.cbor"))
        .arg("--candidate")
        .arg(fixtures.join("hash_set.cbor"))
        .args([
            "--hash",
            &"aa".repeat(32),
            "--hash",
            &"dd".repeat(32),
            "--mode",
            "enforce",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let results = &report["results"];
    assert_eq!(results[0]["decision"]["outcome"], "blocked");
    assert_eq!(results[0]["candidate"]["outcome"], "allowed");
    assert_eq!(results[0]["change"], "newly_allowed");
    assert_eq!(results[1]["candidate"]["outcome"], "blocked");
    assert_eq!(results[1]["change"], "unchanged");
}
