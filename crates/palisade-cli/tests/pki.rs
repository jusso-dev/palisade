//! End-to-end acceptance tests for `pal pki` (#224):
//!
//! 1. Full key-compromise runbook rehearsal (`docs/security/key-compromise-runbook.md`)
//!    driven through the real `pal pki` binary (`root init`, `root sign-intermediate`,
//!    `keygen`, `root sign-trustset`, `emergency-rotate --scope issuing,policy,unlock`).
//! 2. Dual-signed policy-signing key rotation end-to-end (overlap acceptance,
//!    adoption gating, and post-retirement rejection of the old key).
//! 3. Negative checks (wrong passphrase, overwrite refusal, unknown scope,
//!    secret redaction, restricted key file permissions).

// Test code: a failure should fail loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::str::FromStr;
use std::sync::Arc;

use palisade_policy::bundle::{
    self, AgentVersion, Body, BundleLimits, Header, PolicyBundle, SourceRevisions, TargetScope,
};
use palisade_policy::model::Mode;
use palisade_policy::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, hash};
use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::issue::{CaCertificate, LeafCertificate, revocation_list};
use palisade_proto::pki::leaf_key::LeafKey;
use palisade_proto::pki::unlock::{
    Claims, Operation, Operations, Rejection as UnlockRejection, UnlockToken,
};
use palisade_proto::pki::{
    Adoption, FileSigner, KeyPurpose, Rejection as TrustRejection, SkewTolerance, TrustAnchor,
    Validity,
};
use palisade_proto::policy_bundle::EffectiveMode;
use palisade_proto::policy_bundle::envelope::{
    Agent, Envelope, SignatureError, verify as verify_policy,
};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{CertificateError, Error as TlsError, RootCertStore};

/// The full `ring` provider. rustls 0.23.48 deprecates it for lacking
/// post-quantum key exchange; ADR 0008 keeps `ring`, and these tests only
/// verify certificate chains, which no key exchange group affects.
#[expect(
    deprecated,
    reason = "ADR 0008 keeps ring; chain checks use no key exchange"
)]
fn default_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

const BIN: &str = env!("CARGO_BIN_EXE_pal");
const DAY_MICROS: i64 = 86_400 * 1_000_000;

fn tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pal-pki-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_pal(args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(input) = stdin_bytes {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    } else {
        cmd.stdin(Stdio::null());
        cmd.output().unwrap()
    }
}

fn combined_output(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn write_passphrase(dir: &Path, name: &str, value: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{value}\n")).unwrap();
    path
}

fn tenant_id() -> Uuid7 {
    Uuid7::from_str("01890a5d-ac96-774b-bcce-b302099a8057").unwrap()
}

fn group_id() -> Uuid7 {
    Uuid7::from_str("01890a5d-ac96-774b-bcce-b302099a8058").unwrap()
}

fn device_id() -> HostId {
    HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap())
}

fn issuer_id() -> Uuid7 {
    Uuid7::from_str("019a0000-0000-7000-8000-000000000099").unwrap()
}

fn test_bundle(version: u64) -> Vec<u8> {
    let mut set = RuleSetBuilder::allowlist(1);
    set = set.rule(RuleBuilder::allow(1, hash('a')));
    let doc = PolicyBuilder::new()
        .mode(Mode::Enforce)
        .rule_set(set)
        .build();
    let header = Header::new(
        bundle::Target {
            tenant: tenant_id(),
            scope: TargetScope::Group(group_id()),
        },
        version,
        1_764_201_600_000_000,
    );
    let body = Body::new(doc, Vec::new(), SourceRevisions::default()).unwrap();
    PolicyBundle::new(header, body).to_bytes().unwrap()
}

fn test_agent() -> Agent {
    Agent {
        version: AgentVersion::new(1, 0, 0),
        limits: BundleLimits::DEFAULT,
        skew: SkewTolerance::DEFAULT,
        mode: EffectiveMode::ENFORCE,
    }
}

fn unix_time(ts: Timestamp) -> UnixTime {
    let secs = u64::try_from(ts.unix_micros() / 1_000_000).unwrap();
    UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs))
}

fn verify_client_chain(
    root_der: &[u8],
    issuing_der: &[u8],
    leaf_der: &[u8],
    crls: &[&[u8]],
    at: Timestamp,
) -> Result<(), TlsError> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root_der.to_vec())).unwrap();
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::new(default_provider()));
    if !crls.is_empty() {
        builder = builder
            .with_crls(
                crls.iter()
                    .map(|c| CertificateRevocationListDer::from(c.to_vec())),
            )
            .enforce_revocation_expiration();
    }
    let verifier = builder.build().unwrap();
    let leaf = CertificateDer::from(leaf_der.to_vec());
    let intermediates = [CertificateDer::from(issuing_der.to_vec())];
    verifier
        .verify_client_cert(&leaf, &intermediates, unix_time(at))
        .map(|_| ())
}

#[test]
fn key_compromise_runbook_rehearsal_end_to_end() {
    let dir = tempdir("runbook-rehearsal");
    let root_dir = dir.join("root");
    let v1_dir = dir.join("v1");
    let rot_dir = dir.join("emergency");

    let root_pass = "offline-root-ceremony-passphrase-canary";
    let v1_pass = "initial-online-key-passphrase-canary";
    let rot_pass = "rotated-online-key-passphrase-canary";
    let root_pass_file = write_passphrase(&dir, "root.pass", root_pass);
    let v1_pass_file = write_passphrase(&dir, "v1.pass", v1_pass);
    let rot_pass_file = write_passphrase(&dir, "rot.pass", rot_pass);

    let t0 = "2026-11-28T00:00:00Z";
    let t1 = "2026-11-29T00:00:00Z";
    let ts0 = Timestamp::from_str("2026-11-28T00:00:00.000000Z").unwrap();
    let ts1 = Timestamp::from_str("2026-11-29T00:00:00.000000Z").unwrap();

    // Step 1: Offline root ceremony (`pal pki root init`), reading passphrase via stdin (`-`).
    let o = run_pal(
        &[
            "pki",
            "root",
            "init",
            "--out-dir",
            root_dir.to_str().unwrap(),
            "--name",
            "Palisade Rehearsal Root",
            "--passphrase-file",
            "-",
            "--now",
            t0,
        ],
        Some(format!("{root_pass}\n").as_bytes()),
    );
    assert!(
        o.status.success(),
        "root init failed: {}",
        combined_output(&o)
    );
    let out_text = combined_output(&o);
    assert!(!out_text.contains(root_pass), "passphrase leaked in output");

    // Verify restricted file permissions on the sealed offline root key on Unix.
    let root_key = root_dir.join("root-ca.key.plsk");
    let root_cert = root_dir.join("root-ca.crt.der");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&root_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "sealed key must have 0600 permissions");
    }

    // Step 2: Sign initial issuing CA (`pal pki root sign-intermediate`).
    let o = run_pal(
        &[
            "pki",
            "root",
            "sign-intermediate",
            "--root-key",
            root_key.to_str().unwrap(),
            "--root-cert",
            root_cert.to_str().unwrap(),
            "--root-passphrase-file",
            root_pass_file.to_str().unwrap(),
            "--out-dir",
            v1_dir.to_str().unwrap(),
            "--name",
            "Palisade Rehearsal Issuing CA 1",
            "--issuing-passphrase-file",
            v1_pass_file.to_str().unwrap(),
            "--now",
            t0,
        ],
        None,
    );
    assert!(
        o.status.success(),
        "sign-intermediate failed: {}",
        combined_output(&o)
    );
    assert!(!combined_output(&o).contains(root_pass));
    assert!(!combined_output(&o).contains(v1_pass));

    // Step 3: Generate initial policy-signing and unlock-token sealed keys.
    let policy_v1_key = v1_dir.join("policy-signing.key.plsk");
    let policy_v1_pub = v1_dir.join("policy-signing.pub.pem");
    let unlock_v1_key = v1_dir.join("unlock-token.key.plsk");
    let unlock_v1_pub = v1_dir.join("unlock-token.pub.pem");
    for (purpose, key_p, pub_p) in [
        ("policy-signing", &policy_v1_key, &policy_v1_pub),
        ("unlock-token", &unlock_v1_key, &unlock_v1_pub),
    ] {
        let o = run_pal(
            &[
                "pki",
                "keygen",
                "--purpose",
                purpose,
                "--passphrase-file",
                v1_pass_file.to_str().unwrap(),
                "--out-key",
                key_p.to_str().unwrap(),
                "--out-public",
                pub_p.to_str().unwrap(),
            ],
            None,
        );
        assert!(
            o.status.success(),
            "keygen {purpose}: {}",
            combined_output(&o)
        );
    }

    // Step 4: Root signs TrustSet v1 (`pal pki root sign-trustset`).
    let trust_v1_path = v1_dir.join("trust-set.v1.bin");
    let o = run_pal(
        &[
            "pki",
            "root",
            "sign-trustset",
            "--signer-key",
            root_key.to_str().unwrap(),
            "--passphrase-file",
            root_pass_file.to_str().unwrap(),
            "--trust-version",
            "1",
            "--server-pin",
            root_cert.to_str().unwrap(),
            "--policy-key",
            policy_v1_pub.to_str().unwrap(),
            "--unlock-key",
            unlock_v1_pub.to_str().unwrap(),
            "--out",
            trust_v1_path.to_str().unwrap(),
            "--now",
            t0,
        ],
        None,
    );
    assert!(
        o.status.success(),
        "sign-trustset v1 failed: {}",
        combined_output(&o)
    );

    // Verify pre-compromise operation against TrustSet v1.
    let root_der = std::fs::read(&root_cert).unwrap();
    let root_ca = CaCertificate::from_der(&root_der, KeyPurpose::RootCa).unwrap();
    let mut anchor =
        TrustAnchor::new(root_ca.public_key().clone(), SkewTolerance::DEFAULT).unwrap();
    let trust_v1_bytes = std::fs::read(&trust_v1_path).unwrap();
    let trust_v1 = anchor.accept(&trust_v1_bytes, ts0).unwrap().clone();
    assert_eq!(trust_v1.trust_version(), 1);
    assert!(trust_v1.pins(root_ca.public_key().spki_der()));

    // Issue a device certificate under v1 issuing CA, a policy bundle under v1 policy key,
    // and an unlock token under v1 unlock key — all verify before compromise.
    let issuing_v1_der = std::fs::read(v1_dir.join("issuing-ca.crt.der")).unwrap();
    let issuing_v1_ca = CaCertificate::from_der(&issuing_v1_der, KeyPurpose::IssuingCa).unwrap();
    let (issuing_v1_signer, _) =
        FileSigner::open_file(&v1_dir.join("issuing-ca.key.plsk"), v1_pass.as_bytes()).unwrap();
    let (dev_key1, _) = LeafKey::generate().unwrap();
    let dev_cert_v1 = LeafCertificate::device(
        &issuing_v1_signer,
        &issuing_v1_ca,
        dev_key1.public_key(),
        device_id(),
        TenantId(tenant_id()),
        Validity::new(
            ts0,
            Timestamp::from_unix_micros(ts0.unix_micros() + 30 * DAY_MICROS).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(verify_client_chain(&root_der, &issuing_v1_der, dev_cert_v1.der(), &[], ts1).is_ok());

    let (policy_v1_signer, policy_v1_kid) =
        FileSigner::open_file(&policy_v1_key, v1_pass.as_bytes()).unwrap();
    let bundle_v1 = test_bundle(1);
    let env_v1 = Envelope::sign_bundle(&bundle_v1, &policy_v1_signer, &[policy_v1_kid])
        .unwrap()
        .encode();
    let verified_v1 = verify_policy(&env_v1, &trust_v1, &test_agent(), ts0);
    assert_eq!(verified_v1.signature_error(), None);
    assert_eq!(verified_v1.signer(), Some(policy_v1_kid));

    let (unlock_v1_signer, unlock_v1_kid) =
        FileSigner::open_file(&unlock_v1_key, v1_pass.as_bytes()).unwrap();
    let token_v1 = UnlockToken::sign(
        Claims {
            kid: unlock_v1_kid,
            device: device_id(),
            tenant: TenantId(tenant_id()),
            ops: Operations::new(&[Operation::Stop]).unwrap(),
            not_before: ts0,
            expires: Timestamp::from_unix_micros(ts0.unix_micros() + 7 * DAY_MICROS).unwrap(),
            nonce: [0x11; 16],
            issuer: issuer_id(),
            reason: "pre-compromise test".to_owned(),
            ticket: Some("INC-001".to_owned()),
            single_use: true,
        },
        &unlock_v1_signer,
    )
    .unwrap();
    assert!(
        token_v1
            .verify(
                &trust_v1,
                device_id(),
                TenantId(tenant_id()),
                ts1,
                SkewTolerance::DEFAULT
            )
            .is_ok()
    );

    // Step 5: Simulate server host compromise -> execute `pal pki emergency-rotate`.
    let o = run_pal(
        &[
            "pki",
            "emergency-rotate",
            "--scope",
            "issuing,policy,unlock",
            "--root-key",
            root_key.to_str().unwrap(),
            "--root-cert",
            root_cert.to_str().unwrap(),
            "--root-passphrase-file",
            root_pass_file.to_str().unwrap(),
            "--new-passphrase-file",
            rot_pass_file.to_str().unwrap(),
            "--previous-trust-set",
            trust_v1_path.to_str().unwrap(),
            "--compromised-issuing-cert",
            v1_dir.join("issuing-ca.crt.der").to_str().unwrap(),
            "--crl-number",
            "1",
            "--out-dir",
            rot_dir.to_str().unwrap(),
            "--now",
            t1,
        ],
        None,
    );
    assert!(
        o.status.success(),
        "emergency-rotate failed: {}",
        combined_output(&o)
    );
    let rot_out = combined_output(&o);
    assert!(!rot_out.contains(root_pass));
    assert!(!rot_out.contains(rot_pass));

    // Check report JSON records forced renewal campaign and revoked identifiers.
    let report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(rot_dir.join("emergency-rotation-report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report["trust_version"], 2);
    assert_eq!(report["force_device_renewal_campaign"], true);
    assert_eq!(
        report["revoked"]["policy_kids"][0].as_str().unwrap(),
        policy_v1_kid.to_string()
    );
    assert_eq!(
        report["revoked"]["unlock_kids"][0].as_str().unwrap(),
        unlock_v1_kid.to_string()
    );

    // Step 6: Agent accepts TrustSet v2 via chained endorsement; rollback to v1 is refused.
    let trust_v2_bytes = std::fs::read(rot_dir.join("trust-set.v2.bin")).unwrap();
    let trust_v2 = anchor.accept(&trust_v2_bytes, ts1).unwrap().clone();
    assert_eq!(trust_v2.trust_version(), 2);
    assert!(matches!(
        anchor.accept(&trust_v1_bytes, ts1),
        Err(TrustRejection::NotNewer { .. })
    ));

    // Containment proof #1 (issuing-ca): root CRL rejects the compromised issuing CA and its leaves,
    // while a device certificate issued by the newly rotated issuing CA verifies!
    let crl_der = std::fs::read(rot_dir.join("revocation-list.crl.der")).unwrap();
    let revoked_err = verify_client_chain(
        &root_der,
        &issuing_v1_der,
        dev_cert_v1.der(),
        &[crl_der.as_slice()],
        ts1,
    )
    .unwrap_err();
    assert!(
        matches!(
            revoked_err,
            TlsError::InvalidCertificate(CertificateError::Revoked)
        ),
        "expected CertificateError::Revoked, got {revoked_err:?}"
    );

    let issuing_v2_der = std::fs::read(rot_dir.join("issuing-ca.crt.der")).unwrap();
    let issuing_v2_ca = CaCertificate::from_der(&issuing_v2_der, KeyPurpose::IssuingCa).unwrap();
    let (issuing_v2_signer, _) =
        FileSigner::open_file(&rot_dir.join("issuing-ca.key.plsk"), rot_pass.as_bytes()).unwrap();
    let (dev_key2, _) = LeafKey::generate().unwrap();
    let dev_cert_v2 = LeafCertificate::device(
        &issuing_v2_signer,
        &issuing_v2_ca,
        dev_key2.public_key(),
        device_id(),
        TenantId(tenant_id()),
        Validity::new(
            ts1,
            Timestamp::from_unix_micros(ts1.unix_micros() + 30 * DAY_MICROS).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let issuing_v2_crl = revocation_list(
        &issuing_v2_signer,
        &issuing_v2_ca,
        1,
        ts1,
        Timestamp::from_unix_micros(ts1.unix_micros() + 7 * DAY_MICROS).unwrap(),
        &[],
    )
    .unwrap();
    assert!(
        verify_client_chain(
            &root_der,
            &issuing_v2_der,
            dev_cert_v2.der(),
            &[crl_der.as_slice(), issuing_v2_crl.as_slice()],
            ts1,
        )
        .is_ok()
    );

    // Containment proof #2 (policy-signing): compromised policy key is rejected; rotated key succeeds.
    let old_policy_check = verify_policy(&env_v1, &trust_v2, &test_agent(), ts1);
    assert_eq!(
        old_policy_check.signature_error(),
        Some(SignatureError::NoTrustedSignature)
    );
    assert_eq!(old_policy_check.signer(), None);

    let (policy_v2_signer, policy_v2_kid) = FileSigner::open_file(
        &rot_dir.join("policy-signing.key.plsk"),
        rot_pass.as_bytes(),
    )
    .unwrap();
    let bundle_v2 = test_bundle(2);
    let env_v2 = Envelope::sign_bundle(&bundle_v2, &policy_v2_signer, &[policy_v2_kid])
        .unwrap()
        .encode();
    let new_policy_check = verify_policy(&env_v2, &trust_v2, &test_agent(), ts1);
    assert_eq!(new_policy_check.signature_error(), None);
    assert_eq!(new_policy_check.signer(), Some(policy_v2_kid));

    // Containment proof #3 (unlock-token): compromised unlock token is rejected; rotated key succeeds.
    assert_eq!(
        token_v1.verify(
            &trust_v2,
            device_id(),
            TenantId(tenant_id()),
            ts1,
            SkewTolerance::DEFAULT
        ),
        Err(UnlockRejection::UnknownKey(unlock_v1_kid))
    );

    let (unlock_v2_signer, unlock_v2_kid) =
        FileSigner::open_file(&rot_dir.join("unlock-token.key.plsk"), rot_pass.as_bytes()).unwrap();
    let token_v2 = UnlockToken::sign(
        Claims {
            kid: unlock_v2_kid,
            device: device_id(),
            tenant: TenantId(tenant_id()),
            ops: Operations::new(&[Operation::Stop]).unwrap(),
            not_before: ts1,
            expires: Timestamp::from_unix_micros(ts1.unix_micros() + 7 * DAY_MICROS).unwrap(),
            nonce: [0x22; 16],
            issuer: issuer_id(),
            reason: "post-rotation recovery".to_owned(),
            ticket: Some("INC-002".to_owned()),
            single_use: true,
        },
        &unlock_v2_signer,
    )
    .unwrap();
    assert!(
        token_v2
            .verify(
                &trust_v2,
                device_id(),
                TenantId(tenant_id()),
                ts1,
                SkewTolerance::DEFAULT
            )
            .is_ok()
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn dual_signed_policy_key_rotation_end_to_end() {
    let dir = tempdir("dual-signed-policy");
    let root_dir = dir.join("root");
    let pass_file = write_passphrase(&dir, "ceremony.pass", "dual-sign-passphrase");
    let pass = b"dual-sign-passphrase";

    let t1 = "2026-11-28T00:00:00Z";
    let t2 = "2026-11-29T00:00:00Z";
    let t3 = "2026-11-30T00:00:00Z";
    let ts1 = Timestamp::from_str("2026-11-28T00:00:00.000000Z").unwrap();
    let ts2 = Timestamp::from_str("2026-11-29T00:00:00.000000Z").unwrap();
    let ts3 = Timestamp::from_str("2026-11-30T00:00:00.000000Z").unwrap();

    // 1. Root init + generate old (P-384) and new (Ed25519) policy-signing keys.
    assert!(
        run_pal(
            &[
                "pki",
                "root",
                "init",
                "--out-dir",
                root_dir.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "--now",
                t1,
            ],
            None,
        )
        .status
        .success()
    );
    let root_key = root_dir.join("root-ca.key.plsk");
    let root_cert = root_dir.join("root-ca.crt.der");

    let old_key = dir.join("policy-old.key.plsk");
    let old_pub = dir.join("policy-old.pub.pem");
    let new_key = dir.join("policy-new.key.plsk");
    let new_pub = dir.join("policy-new.pub.pem");
    assert!(
        run_pal(
            &[
                "pki",
                "keygen",
                "--purpose",
                "policy-signing",
                "--algorithm",
                "ecdsa-p384-sha384",
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "--out-key",
                old_key.to_str().unwrap(),
                "--out-public",
                old_pub.to_str().unwrap(),
            ],
            None,
        )
        .status
        .success()
    );
    assert!(
        run_pal(
            &[
                "pki",
                "keygen",
                "--purpose",
                "policy-signing",
                "--algorithm",
                "ed25519",
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "--out-key",
                new_key.to_str().unwrap(),
                "--out-public",
                new_pub.to_str().unwrap(),
            ],
            None,
        )
        .status
        .success()
    );

    // 2. TrustSet v1: old policy key active.
    let ts_v1_path = dir.join("trust.v1.bin");
    assert!(
        run_pal(
            &[
                "pki",
                "root",
                "sign-trustset",
                "--signer-key",
                root_key.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "--trust-version",
                "1",
                "--policy-key",
                old_pub.to_str().unwrap(),
                "--out",
                ts_v1_path.to_str().unwrap(),
                "--now",
                t1,
            ],
            None,
        )
        .status
        .success()
    );

    // 3. TrustSet v2 (overlap): new policy key active + old policy key retiring.
    let ts_v2_path = dir.join("trust.v2.bin");
    assert!(
        run_pal(
            &[
                "pki",
                "root",
                "sign-trustset",
                "--signer-key",
                root_key.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "--trust-version",
                "2",
                "--policy-key",
                new_pub.to_str().unwrap(),
                "--retiring-policy-key",
                old_pub.to_str().unwrap(),
                "--out",
                ts_v2_path.to_str().unwrap(),
                "--now",
                t2,
            ],
            None,
        )
        .status
        .success()
    );

    // 4. TrustSet v3 (post-retirement): only new policy key listed.
    let ts_v3_path = dir.join("trust.v3.bin");
    assert!(
        run_pal(
            &[
                "pki",
                "root",
                "sign-trustset",
                "--signer-key",
                root_key.to_str().unwrap(),
                "--passphrase-file",
                pass_file.to_str().unwrap(),
                "--trust-version",
                "3",
                "--policy-key",
                new_pub.to_str().unwrap(),
                "--out",
                ts_v3_path.to_str().unwrap(),
                "--now",
                t3,
            ],
            None,
        )
        .status
        .success()
    );

    // Load both policy keys into one FileSigner for dual signing.
    let mut policy_signer = FileSigner::new();
    let old_kid = policy_signer.add_sealed_file(&old_key, pass).unwrap();
    let new_kid = policy_signer.add_sealed_file(&new_key, pass).unwrap();

    let root_ca =
        CaCertificate::from_der(std::fs::read(&root_cert).unwrap(), KeyPurpose::RootCa).unwrap();
    let mut agent_fast =
        TrustAnchor::new(root_ca.public_key().clone(), SkewTolerance::DEFAULT).unwrap();
    let mut agent_lagging =
        TrustAnchor::new(root_ca.public_key().clone(), SkewTolerance::DEFAULT).unwrap();

    let v1_bytes = std::fs::read(&ts_v1_path).unwrap();
    let v2_bytes = std::fs::read(&ts_v2_path).unwrap();
    let v3_bytes = std::fs::read(&ts_v3_path).unwrap();

    let fast_v1 = agent_fast.accept(&v1_bytes, ts1).unwrap().clone();
    let lag_v1 = agent_lagging.accept(&v1_bytes, ts1).unwrap().clone();

    // During Phase 1: bundle v1 signed by old_kid verifies on both agents.
    let env1 = Envelope::sign_bundle(&test_bundle(1), &policy_signer, &[old_kid])
        .unwrap()
        .encode();
    assert_eq!(
        verify_policy(&env1, &fast_v1, &test_agent(), ts1).signature_error(),
        None
    );
    assert_eq!(
        verify_policy(&env1, &lag_v1, &test_agent(), ts1).signature_error(),
        None
    );

    // During Phase 2 (overlap): agent_fast upgrades to v2 while agent_lagging stays on v1.
    let fast_v2 = agent_fast.accept(&v2_bytes, ts2).unwrap().clone();
    let partial = Adoption::measure(
        2,
        [Some(fast_v2.trust_version()), Some(lag_v1.trust_version())],
    );
    assert!(
        !partial.complete(),
        "old key must not retire before full adoption"
    );

    // Server dual-signs bundle v2 with BOTH old_kid and new_kid: both agents accept it!
    let dual_env = Envelope::sign_bundle(&test_bundle(2), &policy_signer, &[old_kid, new_kid])
        .unwrap()
        .encode();
    let fast_dual = verify_policy(&dual_env, &fast_v2, &test_agent(), ts2);
    assert_eq!(fast_dual.signature_error(), None);
    assert!(fast_dual.signer().is_some());
    let lag_dual = verify_policy(&dual_env, &lag_v1, &test_agent(), ts2);
    assert_eq!(lag_dual.signature_error(), None);
    assert_eq!(lag_dual.signer(), Some(old_kid));

    // Also during overlap on v2, both single-signed old and single-signed new bundles verify!
    let old_only = Envelope::sign_bundle(&test_bundle(2), &policy_signer, &[old_kid])
        .unwrap()
        .encode();
    let new_only = Envelope::sign_bundle(&test_bundle(2), &policy_signer, &[new_kid])
        .unwrap()
        .encode();
    assert_eq!(
        verify_policy(&old_only, &fast_v2, &test_agent(), ts2).signature_error(),
        None
    );
    assert_eq!(
        verify_policy(&new_only, &fast_v2, &test_agent(), ts2).signature_error(),
        None
    );

    // Phase 3 (retirement): lagging agent adopts v2 -> Adoption completes -> both accept v3.
    let lag_v2 = agent_lagging.accept(&v2_bytes, ts2).unwrap().clone();
    let adopted = Adoption::measure(
        2,
        [Some(fast_v2.trust_version()), Some(lag_v2.trust_version())],
    );
    assert!(adopted.complete());

    let fast_v3 = agent_fast.accept(&v3_bytes, ts3).unwrap().clone();
    let lag_v3 = agent_lagging.accept(&v3_bytes, ts3).unwrap().clone();

    // After retirement, old_kid-only bundle is rejected; new_kid bundle is accepted!
    let retired_env = Envelope::sign_bundle(&test_bundle(3), &policy_signer, &[old_kid])
        .unwrap()
        .encode();
    let active_env = Envelope::sign_bundle(&test_bundle(3), &policy_signer, &[new_kid])
        .unwrap()
        .encode();
    assert_eq!(
        verify_policy(&retired_env, &fast_v3, &test_agent(), ts3).signature_error(),
        Some(SignatureError::NoTrustedSignature)
    );
    assert_eq!(
        verify_policy(&retired_env, &lag_v3, &test_agent(), ts3).signature_error(),
        Some(SignatureError::NoTrustedSignature)
    );
    let ok_fast = verify_policy(&active_env, &fast_v3, &test_agent(), ts3);
    assert_eq!(ok_fast.signature_error(), None);
    assert_eq!(ok_fast.signer(), Some(new_kid));
    let ok_lag = verify_policy(&active_env, &lag_v3, &test_agent(), ts3);
    assert_eq!(ok_lag.signature_error(), None);
    assert_eq!(ok_lag.signer(), Some(new_kid));

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ceremony_refuses_bad_passphrase_overwrite_and_unknown_scope() {
    let dir = tempdir("negative-cases");
    let root_dir = dir.join("root");
    let good_pass = write_passphrase(&dir, "good.pass", "correct-passphrase");
    let wrong_pass = write_passphrase(&dir, "wrong.pass", "wrong-passphrase");

    // Empty stdin passphrase fails closed.
    let empty = run_pal(
        &[
            "pki",
            "root",
            "init",
            "--out-dir",
            root_dir.to_str().unwrap(),
            "--passphrase-file",
            "-",
        ],
        Some(b"\n"),
    );
    assert!(!empty.status.success());

    // Valid root init succeeds.
    assert!(
        run_pal(
            &[
                "pki",
                "root",
                "init",
                "--out-dir",
                root_dir.to_str().unwrap(),
                "--passphrase-file",
                good_pass.to_str().unwrap(),
            ],
            None,
        )
        .status
        .success()
    );

    // Re-running into the same directory refuses to overwrite existing keys.
    let overwrite = run_pal(
        &[
            "pki",
            "root",
            "init",
            "--out-dir",
            root_dir.to_str().unwrap(),
            "--passphrase-file",
            good_pass.to_str().unwrap(),
        ],
        None,
    );
    assert!(!overwrite.status.success());
    assert!(combined_output(&overwrite).contains("refusing to overwrite"));

    // Wrong passphrase on sign-intermediate fails authentication.
    let bad_auth = run_pal(
        &[
            "pki",
            "root",
            "sign-intermediate",
            "--root-key",
            root_dir.join("root-ca.key.plsk").to_str().unwrap(),
            "--root-cert",
            root_dir.join("root-ca.crt.der").to_str().unwrap(),
            "--root-passphrase-file",
            wrong_pass.to_str().unwrap(),
            "--issuing-passphrase-file",
            good_pass.to_str().unwrap(),
            "--out-dir",
            dir.join("issuing").to_str().unwrap(),
        ],
        None,
    );
    assert!(!bad_auth.status.success());

    // Unknown emergency-rotate scope fails cleanly.
    let bad_scope = run_pal(
        &[
            "pki",
            "emergency-rotate",
            "--scope",
            "issuing,bogus",
            "--root-key",
            root_dir.join("root-ca.key.plsk").to_str().unwrap(),
            "--root-cert",
            root_dir.join("root-ca.crt.der").to_str().unwrap(),
            "--root-passphrase-file",
            good_pass.to_str().unwrap(),
            "--out-dir",
            dir.join("bad-rot").to_str().unwrap(),
        ],
        None,
    );
    assert!(!bad_scope.status.success());
    assert!(combined_output(&bad_scope).contains("unknown --scope"));

    std::fs::remove_dir_all(&dir).unwrap();
}
