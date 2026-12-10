//! `pal evidence verify` on signed, unsigned and tampered evidence packs (#216).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use palisade_proto::evidence_pack::{
    self, Component, MAX_PACK_BYTES, PackMeta, PackSigner, public_key_pem,
};
use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
use palisade_proto::support_bundle::{self, ZipEntry};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_pal");

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pal-evidence-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, data: &[u8]) -> String {
        let path = self.0.join(name);
        fs::write(&path, data).unwrap();
        path.to_str().unwrap().to_owned()
    }
}

fn signer() -> (SoftwareSigner, palisade_proto::pki::Kid) {
    let mut s = SoftwareSigner::new();
    let kid = s
        .generate(
            KeyPurpose::ContentSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    (s, kid)
}

fn pack(signer: Option<(&SoftwareSigner, palisade_proto::pki::Kid)>) -> Vec<u8> {
    let files = vec![
        ZipEntry {
            name: "index.html".into(),
            data: b"<html>pack</html>".to_vec(),
        },
        ZipEntry {
            name: "controls/ISM-0843/evaluation.json".into(),
            data: br#"{"outcome":"Effective"}"#.to_vec(),
        },
    ];
    let meta = PackMeta {
        generator: Component {
            name: "palisade-server".into(),
            version: "test".into(),
        },
        catalogue: Component {
            name: "palisade-e8-ism".into(),
            version: "test".into(),
        },
        parameters: json!({"target_level": "ML2"}),
        as_of: "2026-12-01T00:00:00Z".into(),
        generated_at: "2026-12-01T01:00:00Z".into(),
        zip_time_unix: 1_796_083_200,
    };
    let ps = signer.map(|(signer, kid)| PackSigner { signer, kid });
    evidence_pack::assemble(files, meta, ps.as_ref())
        .unwrap()
        .zip
}

fn pal(args: &[&str]) -> (Output, Value) {
    let out = Command::new(BIN).args(args).output().unwrap();
    let report = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out, report)
}

#[test]
fn verifies_a_signed_pack_against_a_pinned_key() {
    let dir = Dir::new("signed");
    let (s, kid) = signer();
    let zip = pack(Some((&s, kid)));
    let path = dir.write("pack.zip", &zip);
    let key = dir.write(
        "key.pem",
        public_key_pem(&s.public_key(&kid).unwrap()).as_bytes(),
    );

    let (out, report) = pal(&["evidence", "verify", &path, "--key", &key, "--json"]);
    assert!(out.status.success(), "{report}");
    assert_eq!(report["verified"], true);
    assert_eq!(report["files_checked"], 4);
    assert_eq!(report["target_level"], "ML2");
    assert_eq!(report["signature"]["status"], "valid");
    assert_eq!(report["signature"]["pinned"], true);
    assert_eq!(report["signature"]["kid"], kid.to_string());
}

#[test]
fn rejects_a_pack_signed_by_another_key() {
    let dir = Dir::new("other");
    let (s, kid) = signer();
    let (other, other_kid) = signer();
    let path = dir.write("pack.zip", &pack(Some((&other, other_kid))));
    let key = dir.write(
        "key.pem",
        public_key_pem(&s.public_key(&kid).unwrap()).as_bytes(),
    );
    let (out, report) = pal(&["evidence", "verify", &path, "--key", &key, "--json"]);
    assert!(!out.status.success());
    assert_eq!(report["verified"], false);
    assert!(report["error"].as_str().unwrap().contains("not pinned"));
}

#[test]
fn altering_any_file_fails_verification() {
    let dir = Dir::new("tamper");
    let (s, kid) = signer();
    let zip = pack(Some((&s, kid)));
    let key = dir.write(
        "key.pem",
        public_key_pem(&s.public_key(&kid).unwrap()).as_bytes(),
    );
    let entries = support_bundle::read_zip(&zip, MAX_PACK_BYTES).unwrap();
    for i in 0..entries.len() {
        let mut tampered = entries.clone();
        tampered[i].data.push(b'!');
        let rebuilt = support_bundle::build_zip(&tampered, 1_796_083_200, MAX_PACK_BYTES).unwrap();
        let path = dir.write(&format!("tampered-{i}.zip"), &rebuilt);
        let (out, report) = pal(&["evidence", "verify", &path, "--key", &key, "--json"]);
        assert!(
            !out.status.success(),
            "altering {} must fail: {report}",
            entries[i].name
        );
        assert_eq!(report["verified"], false);
    }
}

#[test]
fn unsigned_packs_need_no_key_but_fail_when_a_signature_is_required() {
    let dir = Dir::new("unsigned");
    let path = dir.write("pack.zip", &pack(None));
    let (out, report) = pal(&["evidence", "verify", &path, "--json"]);
    assert!(out.status.success(), "{report}");
    assert_eq!(report["signature"]["status"], "absent");
    let (out, _) = pal(&["evidence", "verify", &path, "--require-signature", "--json"]);
    assert!(!out.status.success());
}

#[test]
fn table_output_is_the_default() {
    let dir = Dir::new("table");
    let path = dir.write("pack.zip", &pack(None));
    let out = Command::new(BIN)
        .args(["evidence", "verify", &path])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("verified"), "{text}");
}
