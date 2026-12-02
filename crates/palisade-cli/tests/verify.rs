//! Normal `pal verify` entry point, with locally signed public test evidence.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use palisade_proto::events::{BoundedVec, Text, Timestamp};
use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
use palisade_proto::update::publisher::extract_authenticode_spkis;
use palisade_proto::update::tuf::{
    MetaFileRef, RoleDelegation, RootMetadata, RootRoles, SignedTufMetadata, SnapshotMetadata,
    TUF_SPEC_VERSION, TargetEntry, TargetsMetadata, TimestampMetadata, TufChannel, TufKeyPair,
    TufPlatform, TufRole,
};
use palisade_proto::update::{Arch, Channel, PackageDigests, SignedManifest, UpdateManifest};
use serde_json::Value;

const PACKAGE: &str = "Palisade-0.2.0-x64.msi";
const MANIFEST: &str = "palisade-0.2.0-x64-update.json";
const SBOM: &str = "palisade-0.2.0-x64.cdx.json";
const MSI: &[u8] =
    include_bytes!("../../palisade-fileid/tests/fixtures/installer/product-sha256.msi");
const BUNDLE: &str = include_str!("fixtures/verify/package.jsonl");
const ROOT: &str = include_str!("fixtures/verify/trusted-root.jsonl");

struct Release(PathBuf);

impl Drop for Release {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Release {
    fn new(expired: bool) -> Self {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let dir = std::env::temp_dir().join(format!("pal-verify-{kid}"));
        fs::create_dir(&dir).unwrap();
        let release = Self(dir);
        let digests = PackageDigests::of(MSI);
        let manifest = UpdateManifest {
            version: "0.2.0".parse().unwrap(),
            arch: Arch::X86_64,
            manifest_version: 3,
            channel: Channel::Stable,
            min_from_version: "0.1.0".parse().unwrap(),
            requires_reboot: false,
            release_notes_url: None,
            issued_at: Timestamp::from_unix_micros(0).unwrap(),
            // Unix epoch or 2100. Only this per-test key trusts the fixture.
            expires_at: Timestamp::from_unix_micros(if expired {
                1
            } else {
                4_102_444_800_000_000
            })
            .unwrap(),
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
        };
        release.write(
            MANIFEST,
            SignedManifest::sign(&manifest, &signer, &[kid])
                .unwrap()
                .encode()
                .unwrap(),
        );
        release.write("update.der", signer.public_key(&kid).unwrap().spki_der());
        release.write(PACKAGE, MSI);
        release.write(
            SBOM,
            include_bytes!("fixtures/verify/palisade-0.2.0-x64.cdx.json"),
        );
        release.write("trusted-root.jsonl", ROOT);
        release.write("package.jsonl", BUNDLE);
        release
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), bytes).unwrap();
    }

    fn run(&self, json: bool) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pal"));
        cmd.current_dir(&self.0)
            .args([
                "verify",
                PACKAGE,
                "--key",
                "update.der",
                "--bundle",
                "package.jsonl",
                "--trusted-root",
                "trusted-root.jsonl",
            ])
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .env("GH_CONFIG_DIR", self.0.join("empty-gh-config"))
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("NO_PROXY", "");
        if json {
            cmd.arg("--json");
        }
        cmd.output().unwrap()
    }

    fn failure(&self, message: &str) {
        let output = self.run(true);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["verified"], false);
        assert!(
            report["error"].as_str().unwrap().contains(message),
            "{report}"
        );
    }
}

#[test]
fn rejects_bad_metadata_and_tampered_package() {
    Release::new(true).failure("expired");
    let release = Release::new(false);
    let wrong = Release::new(false);
    let mut changed = MSI.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    release.write(PACKAGE, changed);
    release.failure("digest does not match");
    fs::copy(wrong.0.join("update.der"), release.0.join("update.der")).unwrap();
    release.failure("too few valid signatures");
    fs::remove_file(release.0.join(MANIFEST)).unwrap();
    release.failure(MANIFEST);
}

#[test]
#[ignore = "requires a local gh CLI with offline attestation verification"]
fn verifies_real_signatures_and_requires_both_attestations_and_matching_sbom() {
    let release = Release::new(false);
    let out = release.run(true);
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["authenticode"], "unchecked");
    let out = release.run(false);
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("signed_manifest_version")
    );

    let (provenance, sbom) = BUNDLE.split_once('\n').unwrap();
    release.write("package.jsonl", provenance);
    release.failure("cyclonedx.org/bom attestation");
    release.write("package.jsonl", sbom);
    release.failure("slsa.dev/provenance/v1 attestation");

    let other_workflow = include_str!("fixtures/verify/wrong-workflow.json");
    release.write("package.jsonl", format!("{provenance}\n{other_workflow}"));
    release.failure("cyclonedx.org/bom attestation");

    let wrong = include_str!("fixtures/verify/wrong-predicate.json");
    release.write("package.jsonl", format!("{provenance}\n{wrong}"));
    release.failure("does not bind this SBOM");
    let mut bad_signature: Value = serde_json::from_str(sbom.trim()).unwrap();
    bad_signature["dsseEnvelope"]["signatures"][0]["sig"] = "AAAA".into();
    release.write("package.jsonl", format!("{provenance}\n{bad_signature}"));
    release.failure("cyclonedx.org/bom attestation");

    release.write("package.jsonl", BUNDLE);
    release.write(SBOM, br#"{"bomFormat":"CycloneDX","version":2}"#);
    release.failure("provenance does not cover");
    fs::remove_file(release.0.join(SBOM)).unwrap();
    release.failure(SBOM);
}

fn write_tuf_repo(dir: &std::path::Path, expired_timestamp: bool, pin_publisher: bool) -> String {
    let spki = extract_authenticode_spkis(MSI).unwrap().leaf_spki_sha256;
    let r1 = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let r2 = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let r3 = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let tk = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let sk = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();
    let tsk = TufKeyPair::generate(SignatureAlgorithm::EcdsaP384Sha384).unwrap();

    let all_pub: Vec<_> = [&r1, &r2, &r3, &tk, &sk, &tsk]
        .iter()
        .map(|k| k.public_key().clone())
        .collect();
    let roles = RootRoles {
        root: RoleDelegation::new(&[r1.kid(), r2.kid(), r3.kid()], 2).unwrap(),
        targets: RoleDelegation::new(&[tk.kid()], 1).unwrap(),
        snapshot: RoleDelegation::new(&[sk.kid()], 1).unwrap(),
        timestamp: RoleDelegation::new(&[tsk.kid()], 1).unwrap(),
    };
    let issued = Timestamp::from_unix_micros(0).unwrap();
    let far_future = Timestamp::from_unix_micros(4_102_444_800_000_000).unwrap();
    let pins = if pin_publisher {
        vec![spki]
    } else {
        Vec::new()
    };
    let root_doc = RootMetadata::new(1, issued, far_future, &all_pub, roles, pins).unwrap();
    let root_bytes = SignedTufMetadata::sign(TufRole::Root, &root_doc, &[&r1, &r2])
        .unwrap()
        .encode(TufRole::Root)
        .unwrap();

    let digests = PackageDigests::of(MSI);
    let targets_doc = TargetsMetadata {
        spec_version: TUF_SPEC_VERSION,
        role: TufRole::Targets,
        version: 1,
        issued_at: issued,
        expires_at: far_future,
        targets: BoundedVec::new(vec![TargetEntry {
            name: Text::new(PACKAGE.to_owned()).unwrap(),
            length: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            version: "0.2.0".parse().unwrap(),
            platform: TufPlatform::WindowsX64,
            channel: TufChannel::Stable,
            min_from_version: "0.1.0".parse().unwrap(),
            allow_downgrade: false,
            requires_reboot: false,
            release_notes_url: None,
            publisher_spki_pins: BoundedVec::default(),
        }])
        .unwrap(),
    };
    let targets_bytes = SignedTufMetadata::sign(TufRole::Targets, &targets_doc, &[&tk])
        .unwrap()
        .encode(TufRole::Targets)
        .unwrap();

    let snapshot_doc = SnapshotMetadata {
        spec_version: TUF_SPEC_VERSION,
        role: TufRole::Snapshot,
        version: 1,
        issued_at: issued,
        expires_at: far_future,
        targets: MetaFileRef::of(TufRole::Targets, 1, &targets_bytes).unwrap(),
    };
    let snapshot_bytes = SignedTufMetadata::sign(TufRole::Snapshot, &snapshot_doc, &[&sk])
        .unwrap()
        .encode(TufRole::Snapshot)
        .unwrap();

    let ts_expires = if expired_timestamp {
        Timestamp::from_unix_micros(1).unwrap()
    } else {
        far_future
    };
    let timestamp_doc = TimestampMetadata {
        spec_version: TUF_SPEC_VERSION,
        role: TufRole::Timestamp,
        version: 1,
        issued_at: issued,
        expires_at: ts_expires,
        snapshot: MetaFileRef::of(TufRole::Snapshot, 1, &snapshot_bytes).unwrap(),
    };
    let timestamp_bytes = SignedTufMetadata::sign(TufRole::Timestamp, &timestamp_doc, &[&tsk])
        .unwrap()
        .encode(TufRole::Timestamp)
        .unwrap();

    let meta = dir.join("tuf-repo").join("metadata");
    fs::create_dir_all(&meta).unwrap();
    fs::write(meta.join("1.root.json"), &root_bytes).unwrap();
    fs::write(meta.join("root.json"), &root_bytes).unwrap();
    fs::write(meta.join("targets.json"), &targets_bytes).unwrap();
    fs::write(meta.join("snapshot.json"), &snapshot_bytes).unwrap();
    fs::write(meta.join("timestamp.json"), &timestamp_bytes).unwrap();
    spki.to_string()
}

#[test]
fn rejects_wrong_publisher_spki_and_stale_tuf_metadata() {
    let release = Release::new(false);
    let wrong_pin = "0".repeat(64);
    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .current_dir(&release.0)
        .args([
            "verify",
            PACKAGE,
            "--key",
            "update.der",
            "--publisher-spki",
            &wrong_pin,
            "--bundle",
            "package.jsonl",
            "--trusted-root",
            "trusted-root.jsonl",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified"], false);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("Authenticode publisher pin check failed"),
        "{report}"
    );

    // Stale TUF timestamp fails with update.metadata_stale.
    let stale_release = Release::new(false);
    write_tuf_repo(&stale_release.0, true, true);
    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .current_dir(&stale_release.0)
        .args([
            "verify",
            PACKAGE,
            "--tuf-repo",
            "tuf-repo",
            "--tuf-root",
            "tuf-repo/metadata/1.root.json",
            "--bundle",
            "package.jsonl",
            "--trusted-root",
            "trusted-root.jsonl",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified"], false);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("update.metadata_stale"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn genuine_artefacts_pass_and_missing_attestation_fails_with_tuf_and_publisher_pin() {
    use std::os::unix::fs::PermissionsExt as _;

    let release = Release::new(false);
    let expected_spki = write_tuf_repo(&release.0, false, true);

    // Install a local test-only `gh` shim in temp PATH that reads the local
    // DSSE bundle JSONL and emits matching statements for the requested
    // predicate type, letting us test the full `pal verify` pipeline
    // deterministically offline without requiring network or external gh CLI.
    let bin_dir = release.0.join("fake-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let gh_shim = bin_dir.join("gh");
    let script = r#"#!/bin/sh
predicate=""
bundle=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --predicate-type) predicate="$2"; shift 2 ;;
    --bundle) bundle="$2"; shift 2 ;;
    *) shift ;;
  esac
done
python3 - "$bundle" "$predicate" <<'PY'
import base64, json, sys
bundle, predicate = sys.argv[1], sys.argv[2]
out = []
with open(bundle, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        doc = json.loads(line)
        payload = base64.b64decode(doc["dsseEnvelope"]["payload"]).decode("utf-8")
        stmt = json.loads(payload)
        if stmt.get("predicateType") == predicate:
            out.append(stmt)
if not out:
    sys.stderr.write(f"no attestation for {predicate}\n")
    sys.exit(1)
print(json.dumps(out))
PY
"#;
    fs::write(&gh_shim, script).unwrap();
    let mut perms = fs::metadata(&gh_shim).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&gh_shim, perms).unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // 1. Genuine MSI + TUF repo (with embedded publisher SPKI pin) + matching SBOM & bundle -> PASS!
    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .current_dir(&release.0)
        .env("PATH", &path_env)
        .args([
            "verify",
            PACKAGE,
            "--tuf-repo",
            "tuf-repo",
            "--tuf-root",
            "tuf-repo/metadata/1.root.json",
            "--bundle",
            "package.jsonl",
            "--trusted-root",
            "trusted-root.jsonl",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["authenticode"], "verified");
    assert_eq!(report["publisher_spki_sha256"], expected_spki);
    assert_eq!(report["publisher_pin_match"], "leaf");
    assert_eq!(report["tuf_root_version"], 1);
    assert_eq!(report["tuf_snapshot_version"], 1);
    assert_eq!(report["tuf_timestamp_version"], 1);

    // 2. Missing attestation (drop SBOM predicate from bundle) -> FAIL!
    let (provenance_only, _sbom_att) = BUNDLE.split_once('\n').unwrap();
    release.write("package.jsonl", provenance_only);
    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .current_dir(&release.0)
        .env("PATH", &path_env)
        .args([
            "verify",
            PACKAGE,
            "--tuf-repo",
            "tuf-repo",
            "--tuf-root",
            "tuf-repo/metadata/1.root.json",
            "--bundle",
            "package.jsonl",
            "--trusted-root",
            "trusted-root.jsonl",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified"], false);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("cyclonedx.org/bom attestation"),
        "{report}"
    );

    // 3. Restore bundle and tamper one byte of the MSI -> FAIL!
    release.write("package.jsonl", BUNDLE);
    let mut tampered = MSI.to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    release.write(PACKAGE, tampered);
    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .current_dir(&release.0)
        .env("PATH", &path_env)
        .args([
            "verify",
            PACKAGE,
            "--tuf-repo",
            "tuf-repo",
            "--tuf-root",
            "tuf-repo/metadata/1.root.json",
            "--bundle",
            "package.jsonl",
            "--trusted-root",
            "trusted-root.jsonl",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified"], false);
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("does not match TUF targets"),
        "{report}"
    );
}
