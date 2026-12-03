//! End-to-end tests of `pal update` (#226): a throwaway key is generated
//! at test time, so no private key is ever committed.

// Test code: a failure should fail loudly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_pal");
const KEY_ENV: &str = "PALISADE_UPDATE_SIGNING_KEY";

fn tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pal-update-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pal(args: &[&str], key: Option<&str>) -> Output {
    let mut command = Command::new(BIN);
    command.args(args).env_remove(KEY_ENV);
    if let Some(key) = key {
        command.env(KEY_ENV, key);
    }
    command.output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn keygen(dir: &Path, name: &str) -> (String, PathBuf) {
    let private = dir.join(format!("{name}.b64"));
    let public = dir.join(format!("{name}.pem"));
    let o = pal(
        &[
            "update",
            "keygen",
            "--private",
            private.to_str().unwrap(),
            "--public",
            public.to_str().unwrap(),
        ],
        None,
    );
    assert!(o.status.success(), "{}", text(&o));
    (std::fs::read_to_string(private).unwrap(), public)
}

/// A release directory with both packages, signed.
fn signed_release(name: &str) -> (PathBuf, String, PathBuf) {
    let dir = tempdir(name);
    std::fs::write(dir.join("Palisade-0.2.0-x64.msi"), b"x64 package").unwrap();
    std::fs::write(dir.join("Palisade-0.2.0-arm64.msi"), b"arm64 package").unwrap();
    let (key, public) = keygen(&dir, "key");
    let o = pal(
        &[
            "update",
            "sign",
            dir.to_str().unwrap(),
            "--version",
            "0.2.0",
            "--manifest-version",
            "3",
        ],
        Some(&key),
    );
    assert!(o.status.success(), "{}", text(&o));
    // The key never appears in the output.
    assert!(!text(&o).contains(key.trim()));
    (dir, key, public)
}

fn manifest(dir: &Path, arch: &str) -> PathBuf {
    dir.join(format!("palisade-0.2.0-{arch}-update.json"))
}

fn verify(dir: &Path, public: &Path) -> Output {
    pal(
        &[
            "update",
            "verify",
            manifest(dir, "x64").to_str().unwrap(),
            manifest(dir, "arm64").to_str().unwrap(),
            "--key",
            public.to_str().unwrap(),
            "--require-all",
        ],
        None,
    )
}

#[test]
fn a_signed_release_verifies() {
    let (dir, _, public) = signed_release("ok");
    let o = verify(&dir, &public);
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    assert!(out.contains("ok: Palisade-0.2.0-x64.msi"), "{out}");
    assert!(out.contains("ok: Palisade-0.2.0-arm64.msi"), "{out}");
    assert!(out.contains("manifest version 3"), "{out}");
    // The agent's format: one manifest per architecture.
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(manifest(&dir, "arm64")).unwrap()).unwrap();
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(json["payload"].as_str().unwrap())
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(payload["arch"], "aarch64");
    assert_eq!(payload["version"], "0.2.0");
    assert_eq!(payload["size"], 13);
    assert_eq!(payload["sha512"].as_str().unwrap().len(), 128);
}

#[test]
fn a_missing_package_is_skipped_unless_all_are_required() {
    let (dir, _, public) = signed_release("missing-package");
    std::fs::remove_file(dir.join("Palisade-0.2.0-arm64.msi")).unwrap();
    assert!(!verify(&dir, &public).status.success());
    let o = pal(
        &[
            "update",
            "verify",
            manifest(&dir, "arm64").to_str().unwrap(),
            "--key",
            public.to_str().unwrap(),
        ],
        None,
    );
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("skipped: Palisade-0.2.0-arm64.msi"));
}

#[test]
fn a_tampered_package_fails() {
    let (dir, _, public) = signed_release("tamper");
    std::fs::write(dir.join("Palisade-0.2.0-arm64.msi"), b"arm64 packagf").unwrap();
    let o = verify(&dir, &public);
    assert!(!o.status.success());
    assert!(text(&o).contains("digest does not match"), "{}", text(&o));
}

#[test]
fn a_tampered_manifest_fails() {
    let (dir, _, public) = signed_release("manifest");
    let path = manifest(&dir, "x64");
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    // Re-encode the payload with one byte changed.
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut payload = b64.decode(json["payload"].as_str().unwrap()).unwrap();
    // `"manifest_version":3` becomes 9: still a valid manifest, but not
    // the bytes that were signed.
    let needle = b"\"manifest_version\":3";
    let at = payload
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    payload[at + needle.len() - 1] = b'9';
    json["payload"] = b64.encode(&payload).into();
    std::fs::write(&path, json.to_string()).unwrap();
    let o = verify(&dir, &public);
    assert!(!o.status.success());
    assert!(
        text(&o).contains("signature from a listed key is bad"),
        "{}",
        text(&o)
    );
}

#[test]
fn another_publishers_key_fails() {
    let (dir, _, _) = signed_release("publisher");
    let (_, other) = keygen(&dir, "other");
    let o = verify(&dir, &other);
    assert!(!o.status.success());
    assert!(
        text(&o).contains("too few valid signatures"),
        "{}",
        text(&o)
    );
}

#[test]
fn signing_needs_the_key_and_both_packages() {
    let dir = tempdir("missing");
    std::fs::write(dir.join("Palisade-0.2.0-x64.msi"), b"x").unwrap();
    let args = [
        "update",
        "sign",
        dir.to_str().unwrap(),
        "--version",
        "0.2.0",
        "--manifest-version",
        "1",
    ];
    let o = pal(&args, None);
    assert!(!o.status.success());
    assert!(text(&o).contains("arm64"), "{}", text(&o));
    std::fs::write(dir.join("Palisade-0.2.0-arm64.msi"), b"y").unwrap();
    let o = pal(&args, None);
    assert!(!o.status.success());
    assert!(text(&o).contains(KEY_ENV), "{}", text(&o));
    let o = pal(&args, Some("not base64 !"));
    assert!(!o.status.success());
    assert!(!text(&o).contains("not base64 !"), "the key is not echoed");
}

#[test]
fn keygen_never_overwrites() {
    let dir = tempdir("keygen");
    keygen(&dir, "k");
    let o = pal(
        &[
            "update",
            "keygen",
            "--private",
            dir.join("k.b64").to_str().unwrap(),
            "--public",
            dir.join("new.pem").to_str().unwrap(),
        ],
        None,
    );
    assert!(!o.status.success());
    assert!(text(&o).contains("not overwriting"));
}

#[test]
fn tuf_init_refresh_verify_and_bundle_export_end_to_end() {
    const SIGNED_MSI: &[u8] =
        include_bytes!("../../palisade-fileid/tests/fixtures/installer/product-sha256.msi");
    let spki = palisade_proto::update::publisher::extract_authenticode_spkis(SIGNED_MSI)
        .unwrap()
        .leaf_spki_sha256
        .to_string();

    let dir = tempdir("tuf-e2e");
    let keys_dir = dir.join("keys");
    let pkgs_dir = dir.join("pkgs");
    let repo_dir = dir.join("repo");
    let bundle_dir = dir.join("airgap-bundle");
    std::fs::create_dir_all(&keys_dir).unwrap();
    std::fs::create_dir_all(&pkgs_dir).unwrap();
    std::fs::write(pkgs_dir.join("Palisade-0.2.0-x64.msi"), SIGNED_MSI).unwrap();
    std::fs::write(pkgs_dir.join("Palisade-0.2.0-arm64.msi"), SIGNED_MSI).unwrap();

    // Generate 3 offline root keys (2 P-384 + 1 Ed25519) + targets/snapshot/timestamp keys.
    let gen_key = |name: &str, alg: &str| -> PathBuf {
        let priv_path = keys_dir.join(format!("{name}.b64"));
        let pub_path = keys_dir.join(format!("{name}.pem"));
        let o = pal(
            &[
                "update",
                "keygen",
                "--private",
                priv_path.to_str().unwrap(),
                "--public",
                pub_path.to_str().unwrap(),
                "--algorithm",
                alg,
            ],
            None,
        );
        assert!(o.status.success(), "{}", text(&o));
        priv_path
    };
    let r1 = gen_key("root1", "p384");
    let r2 = gen_key("root2", "p384");
    let r3 = gen_key("root3", "ed25519");
    let tk = gen_key("targets", "p384");
    let sk = gen_key("snapshot", "p384");
    let tsk = gen_key("timestamp", "ed25519");

    // 1. Initialize TUF repository (2-of-3 offline root threshold + publisher SPKI pin).
    let o = pal(
        &[
            "update",
            "tuf-init",
            "--out",
            repo_dir.to_str().unwrap(),
            "--packages-dir",
            pkgs_dir.to_str().unwrap(),
            "--version",
            "0.2.0",
            "--root-threshold",
            "2",
            "--publisher-spki",
            &spki,
            "--root-key",
            r1.to_str().unwrap(),
            "--root-key",
            r2.to_str().unwrap(),
            "--root-key",
            r3.to_str().unwrap(),
            "--targets-key",
            tk.to_str().unwrap(),
            "--snapshot-key",
            sk.to_str().unwrap(),
            "--timestamp-key",
            tsk.to_str().unwrap(),
        ],
        None,
    );
    assert!(o.status.success(), "{}", text(&o));

    let trusted_root = repo_dir.join("metadata/1.root.json");

    // 2. Verify repository with --require-all and --json.
    let o = pal(
        &[
            "update",
            "tuf-verify",
            repo_dir.to_str().unwrap(),
            "--trusted-root",
            trusted_root.to_str().unwrap(),
            "--require-all",
            "--json",
        ],
        None,
    );
    assert!(o.status.success(), "{}", text(&o));
    let report: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["root_version"], 1);
    assert_eq!(report["timestamp_version"], 1);
    assert_eq!(report["targets"][0]["authenticode"], "verified (leaf)");

    // 3. Refresh timestamp via PALISADE_TUF_TIMESTAMP_KEY env var -> timestamp v2!
    let ts_secret = std::fs::read_to_string(&tsk).unwrap();
    let o = Command::new(BIN)
        .args([
            "update",
            "tuf-refresh",
            repo_dir.to_str().unwrap(),
            "--expires-days",
            "7",
        ])
        .env("PALISADE_TUF_TIMESTAMP_KEY", ts_secret.trim())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(!text(&o).contains(ts_secret.trim()));

    // 4. Export air-gapped mirror bundle filtering to windows-x64.
    let o = pal(
        &[
            "update",
            "bundle",
            "export",
            "--repo",
            repo_dir.to_str().unwrap(),
            "--trusted-root",
            trusted_root.to_str().unwrap(),
            "--out",
            bundle_dir.to_str().unwrap(),
            "--channel",
            "stable",
            "--platform",
            "windows-x64",
            "--require-all",
            "--json",
        ],
        None,
    );
    assert!(o.status.success(), "{}", text(&o));
    let summary: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(summary["format"], "palisade-tuf-bundle-v1");
    assert_eq!(summary["timestamp_version"], 2);
    assert_eq!(summary["targets"].as_array().unwrap().len(), 1);
    assert!(bundle_dir.join("bundle.json").is_file());
    assert!(bundle_dir.join("targets/Palisade-0.2.0-x64.msi").is_file());
    assert!(!bundle_dir.join("targets/Palisade-0.2.0-arm64.msi").exists());

    // 5. Independently verify the exported air-gapped bundle against the pinned root.
    let o = pal(
        &[
            "update",
            "tuf-verify",
            bundle_dir.to_str().unwrap(),
            "--trusted-root",
            trusted_root.to_str().unwrap(),
        ],
        None,
    );
    assert!(o.status.success(), "{}", text(&o));

    // 6. Tampering a target byte in the bundle causes tuf-verify to fail!
    let mut bad = SIGNED_MSI.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    std::fs::write(bundle_dir.join("targets/Palisade-0.2.0-x64.msi"), bad).unwrap();
    let o = pal(
        &[
            "update",
            "tuf-verify",
            bundle_dir.to_str().unwrap(),
            "--trusted-root",
            trusted_root.to_str().unwrap(),
        ],
        None,
    );
    assert!(!o.status.success());
    assert!(
        text(&o).contains("does not match TUF targets"),
        "{}",
        text(&o)
    );
}
