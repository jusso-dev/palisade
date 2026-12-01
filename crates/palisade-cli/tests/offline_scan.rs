//! The packaged scanner emits an independently verifiable archive.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::process::Command;

use palisade_proto::discovery::{Limits, scan};
use palisade_proto::events::Sha256Hex;
use sha2::{Digest as _, Sha256};

#[test]
fn pal_writes_a_pinned_archive_and_prints_the_transferred_file_hash() {
    let dir = std::env::temp_dir().join(format!("pal-scan-archive-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let input = dir.join("hello.cmd");
    let file = dir.join("output.palscan");
    fs::write(&input, b"echo hello").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_pal"))
        .arg("scan")
        .arg(&input)
        .args(["--device", "scanner-fixture", "--out"])
        .arg(&file)
        .output()
        .unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{stderr}");
    let bytes = fs::read(&file).unwrap();
    let limited = dir.join("limited.palscan");
    let capped = Command::new(env!("CARGO_BIN_EXE_pal"))
        .arg("scan")
        .arg(&input)
        .arg(&file)
        .args(["--max-entries", "1", "--out"])
        .arg(&limited)
        .output()
        .unwrap();
    assert!(capped.status.success());
    assert!(
        scan::import(&fs::read(limited).unwrap(), Limits::DEFAULT)
            .unwrap()
            .partial
    );
    fs::remove_dir_all(dir).unwrap();
    let key: Sha256Hex = stderr
        .lines()
        .find_map(|s| s.strip_prefix("Scan key SHA-256: "))
        .unwrap()
        .parse()
        .unwrap();
    let file_hash = Sha256Hex::from_bytes(Sha256::digest(&bytes).into());
    assert!(
        stderr
            .lines()
            .any(|s| s == format!("Archive SHA-256: {file_hash}"))
    );
    let scan = scan::import_with_key(&bytes, Limits::DEFAULT, Some(key)).unwrap();
    assert_eq!(scan.device.name, "scanner-fixture");
    let [item] = scan.outcome.items.as_slice() else {
        panic!("expected one scanner item")
    };
    assert_eq!(
        item.sha256,
        Some(Sha256Hex::from_bytes(Sha256::digest(b"echo hello").into()))
    );
}
