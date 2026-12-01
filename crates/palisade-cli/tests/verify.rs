//! Normal `pal verify` entry point, with locally signed public test evidence.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use palisade_proto::events::Timestamp;
use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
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
