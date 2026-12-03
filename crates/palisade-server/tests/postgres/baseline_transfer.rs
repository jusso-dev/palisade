//! Signed CLI transfers between two tenants through the runtime role.
use super::*;
use palisade_proto::events::{Sha256Hex, TenantId};
use palisade_proto::pki::leaf_key::LeafKey;
use palisade_server::baseline::{
    BaselineSource, BaselineSummary, digest,
    signed::SignedBaseline,
    source,
    store::{BaselineStore, PgBaselines},
};
use sha2::{Digest as _, Sha256};
use std::{fs, io::Write as _};

#[tokio::test]
async fn signed_baseline_cli_round_trip_and_rejections() {
    let Some(f) = Fixture::new("baseline_transfer").await else {
        return;
    };
    f.migrate().await;
    let (a, b) = (id(10), id(11));
    seed(&f, id(1), a, id(12), "source").await;
    seed(&f, id(1), b, id(13), "destination").await;
    let src = TenantId(a.to_string().parse().unwrap());
    let dest = TenantId(b.to_string().parse().unwrap());
    let db = Database::connect_runtime(&f.settings).unwrap();
    let store = PgBaselines::new(db.clone());
    let mut original = baseline(100, 3);
    original.partial = false;
    original.entries[0].signer = Some("Capture Publisher".into());
    original.digest = digest(&original.entries);
    store.save(src, &original).await.unwrap();

    let (key, der) = LeafKey::generate().unwrap();
    let private = f.dir.join("content.der");
    palisade_server::secret::create_secret_file(&private)
        .unwrap()
        .write_all(der.expose())
        .unwrap();
    let pin = f.dir.join("content.spki");
    fs::write(&pin, key.public_key().spki_der()).unwrap();
    let file = f.dir.join("signed.json");
    let cmd = |tenant: TenantId| {
        let mut cmd = Command::new(BIN);
        cmd.arg("-c")
            .arg(&f.config_path)
            .args(["baseline", "--tenant", &tenant.0.to_string()]);
        for var in inherited_refused_env() {
            cmd.env_remove(var);
        }
        cmd
    };
    let export = |tenant| {
        cmd(tenant)
            .arg("export")
            .arg(original.id.to_string())
            .arg("--key")
            .arg(&private)
            .output()
            .unwrap()
    };
    let import = |pin: &Path| {
        cmd(dest)
            .arg("import")
            .arg(&file)
            .arg("--public-key")
            .arg(pin)
            .args(["--by", "receiver"])
            .output()
            .unwrap()
    };
    assert!(!export(dest).status.success());
    let exported = export(src);
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let signed: SignedBaseline = serde_json::from_slice(&exported.stdout).unwrap();
    assert_eq!(signed.baseline, original);

    let reject = |bytes: &[u8], pin: &Path, reason: &str| {
        fs::write(&file, bytes).unwrap();
        let out = import(pin);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let wrong_pin = f.dir.join("other.spki");
    fs::write(
        &wrong_pin,
        LeafKey::generate().unwrap().0.public_key().spki_der(),
    )
    .unwrap();
    reject(&exported.stdout, &wrong_pin, "untrusted signing key");
    reject(&serde_json::to_vec(&original).unwrap(), &pin, "error:");
    let mut edited = signed.clone();
    edited.baseline.entries[0].size = None;
    reject(
        &serde_json::to_vec(&edited).unwrap(),
        &pin,
        "digest does not match",
    );
    let mut edited = signed.clone();
    edited.baseline.name = "changed".into();
    reject(
        &serde_json::to_vec(&edited).unwrap(),
        &pin,
        "signature verification failed",
    );
    let mut edited = signed;
    edited.schema_version = "palisade.signed-baseline.v1".into();
    reject(
        &serde_json::to_vec(&edited).unwrap(),
        &pin,
        "expected palisade.signed-baseline.v2",
    );
    assert!(store.list(dest).await.unwrap().is_empty());

    fs::write(&file, &exported.stdout).unwrap();
    let out = import(&pin);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: BaselineSummary = serde_json::from_slice(&out.stdout).unwrap();
    let stored = store.get(dest, summary.id).await.unwrap().unwrap();
    assert_eq!(stored.summary(), summary);
    assert_ne!(stored.id, original.id);
    assert_eq!(stored.version, original.version);
    assert_eq!(stored.created_by, "receiver");
    assert_eq!(stored.source, BaselineSource::OfflineScan);
    assert_eq!(stored.confidence, BaselineSource::OfflineScan.confidence());
    assert_eq!(
        stored.source_ref,
        Sha256Hex::from_bytes(Sha256::digest(&exported.stdout).into()).to_string()
    );
    assert_eq!(stored.digest, digest(&stored.entries));
    let mut expected = original.entries.clone();
    for entry in &mut expected {
        entry.signer = None;
        entry.user_writable = None;
        entry.fixed_volume = None;
    }
    assert_eq!(stored.entries, expected);
    assert!(!stored.partial);
    assert!(stored.known_good_hashes().is_none());
    let (proposals, _) = source::propose(&stored, None, stored.created_at, &mut || original.id);
    assert!(!proposals.is_empty());
    assert!(proposals.iter().all(|p| !p.auto_approvable));
    assert!(store.get(src, summary.id).await.unwrap().is_none());
    assert!(!import(&pin).status.success());
    assert_eq!(store.list(dest).await.unwrap(), [summary]);
    assert_eq!(store.get(src, original.id).await.unwrap(), Some(original));
    db.close().await;
}
