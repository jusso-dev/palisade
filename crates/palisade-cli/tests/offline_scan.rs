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

#[test]
fn pal_scan_supports_all_offline_baseline_builder_flags() {
    let mount = std::env::temp_dir().join(format!("pal-scan-flags-{}", std::process::id()));
    let _ = fs::remove_dir_all(&mount);
    let scripts_dir = mount.join("Tools");
    let omitted_dir = mount.join("Cache");
    let drop_dir = mount.join("Drop");
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::create_dir_all(&omitted_dir).unwrap();
    fs::create_dir_all(&drop_dir).unwrap();

    fs::write(scripts_dir.join("deploy.ps1"), b"Write-Host 'deploy'\n").unwrap();
    fs::write(scripts_dir.join("notes.txt"), b"documentation").unwrap();
    fs::write(scripts_dir.join("large.ps1"), vec![b'a'; 1024]).unwrap();
    fs::write(omitted_dir.join("skip.ps1"), b"Write-Host 'skip'\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&drop_dir, fs::Permissions::from_mode(0o777)).unwrap();
    }

    let out = mount.join("scan.json");
    let result = Command::new(env!("CARGO_BIN_EXE_pal"))
        .arg("scan")
        .args(["--root"])
        .arg(&mount)
        .args([
            "--drive-letter",
            "E",
            "--omit",
            "Cache",
            "--omit",
            "scan.json",
            "--kinds",
            "script",
            "--tiers",
            "t2",
            "--max-file-size",
            "256",
            "--threads",
            "2",
            "--low-priority",
            "--device",
            "OFFLINE-IMG-01",
            "--role",
            "kiosk",
            "--role",
            "airgap",
            "--writable-paths",
            "--no-software",
            "--out",
        ])
        .arg(&out)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{stderr}");

    let imported = scan::import(&fs::read(&out).unwrap(), Limits::DEFAULT).unwrap();
    assert_eq!(imported.device.name, "OFFLINE-IMG-01");
    assert_eq!(imported.device.roles, vec!["kiosk", "airgap"]);
    assert!(imported.partial);
    assert_eq!(imported.outcome.items.len(), 1);
    assert_eq!(
        imported.outcome.items[0].path.as_deref(),
        Some(r"E:\Tools\deploy.ps1")
    );
    #[cfg(unix)]
    assert!(
        imported
            .writable_paths
            .iter()
            .any(|w| w.path == r"E:\Drop" && !w.unreadable)
    );

    // Explicit `--catroot` pointing to an empty folder must fail closed.
    let empty_cat = mount.join("EmptyCatRoot");
    fs::create_dir_all(&empty_cat).unwrap();
    let bad_cat = Command::new(env!("CARGO_BIN_EXE_pal"))
        .arg("scan")
        .arg(&scripts_dir)
        .args(["--catroot"])
        .arg(&empty_cat)
        .output()
        .unwrap();
    assert!(!bad_cat.status.success());

    let _ = fs::remove_dir_all(&mount);
}

#[test]
fn pal_discover_import_evtx_emits_bundle_and_enforces_size_cap() {
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../palisade-proto/tests/fixtures/native-import/installer-client.evtx");
    let out = std::env::temp_dir().join(format!(
        "pal-discover-evtx-bundle-{}.json",
        std::process::id()
    ));
    let _ = fs::remove_file(&out);

    let ok = Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["discover", "import-evtx"])
        .arg(&fixture)
        .args(["--device", "FALLBACK-01", "--out"])
        .arg(&out)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&ok.stderr);
    assert!(ok.status.success(), "{stderr}");
    assert!(
        stderr.contains("Imported"),
        "expected summary on stderr: {stderr}"
    );

    let bundle: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    let _ = fs::remove_file(&out);
    assert_eq!(bundle["schema"], "palisade.discovery-bundle.v1");
    assert_eq!(bundle["source"], "evtx");
    assert_eq!(bundle["summary"]["files"], 1);
    assert!(bundle["summary"]["imported"].as_u64().unwrap() >= 200);

    let too_large = Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["discover", "import-evtx"])
        .arg(&fixture)
        .args(["--max-bytes", "64"])
        .output()
        .unwrap();
    assert!(!too_large.status.success());
    let err_stderr = String::from_utf8_lossy(&too_large.stderr);
    assert!(
        err_stderr.contains("limit"),
        "unexpected stderr: {err_stderr}"
    );
}
