//! Unit and HTTP integration tests for the internal code-signing CA and
//! signing service (#166).

#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use http_body_util::BodyExt as _;
use palisade_fileid::authenticode::{CertSummary, Crl};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::ca::{
    CRL_NEXT_UPDATE_SECS, CRL_REFRESH_INTERVAL_SECS, CaError, CertSigningPolicy,
    CertificateProfile, CertificateStatus, CreateManagedCaRequest,
    DEFAULT_PALISADE_CODE_SIGNING_EKU_OID, ImportExternalCaRequest, IssueCertificateRequest,
    MAX_ISSUING_CA_VALIDITY_DAYS, MAX_LEAF_VALIDITY_DAYS, MAX_ROOT_CA_VALIDITY_DAYS,
    OID_EKU_CATALOG_SIGNING, OID_EKU_CODE_SIGNING, OID_EKU_TIME_STAMPING, RenewCertificateRequest,
    RenewalReminderTier, RevocationReason, RevocationVerdict, evaluate_revocation,
};
use super::kms::{
    CloudKmsKeyStore, DigestAlgorithm, HsmKeyStore, KeyBackendKind, KeySpec, KeyStore, KmsError,
    SOFTWARE_KEYSTORE_WARNING_BANNER, SigningKeyAlgorithm, SoftwareKeyStore,
    WARN_ECDSA_OS_CI_INCOMPATIBLE, WARN_SOFTWARE_KEYSTORE, decrypt_key_backup,
    verify_with_spki_der,
};
use super::service::{
    BuildMetadata, CatalogFileEntry, MAX_UPLOAD_BYTES, MalwareScanRequest, MalwareScanVerdict,
    MalwareScanner, SignedMetadataAttributes, SigningAnomalyKind, SigningCaService, SigningError,
    SigningFormat, SigningInput, SigningJobStatus, SigningRateAndAnomalyConfig, SigningRequester,
    SubmitSigningJobRequest, verify_audit_entries,
};
use super::trust::{
    OsNativeRuleKind, TrustRuleError, TrustRuleRequest, WARN_BARE_INTERNAL_CA_RULE,
};
use super::tsa::{
    CONTENT_TYPE_TIMESTAMP_QUERY, CONTENT_TYPE_TIMESTAMP_REPLY, DEFAULT_TSA_POLICY_OID,
    ExternalTsaClient, TimestampRequest, TsaConfig, TsaError, TsaTokenSource,
    build_rfc3161_timestamp_resp, build_timestamp_req_der, issue_timestamp_token,
    parse_and_verify_timestamp_resp, parse_timestamp_req_der, verify_external_timestamp_token,
};
use crate::mgmt::MgmtState;
use crate::token::CreateTokenRequest;

const BASE_TIME: i64 = 1_770_000_000; // 2026-02-02T...Z
const TENANT: &str = "tenant-test";

fn machine_requester(id: &str, pipeline: &str, repo: &str) -> SigningRequester {
    SigningRequester::MachineWorkload {
        workload_id: id.to_owned(),
        pipeline_name: pipeline.to_owned(),
        repository: Some(repo.to_owned()),
        oidc_subject: Some(format!("repo:{repo}:ref:refs/heads/main")),
    }
}

fn human_requester(id: &str, mfa_at: Option<i64>) -> SigningRequester {
    SigningRequester::Human {
        principal_id: id.to_owned(),
        display_name: format!("User {id}"),
        mfa_verified_at_secs: mfa_at,
    }
}

fn setup_hsm_service() -> (SigningCaService, super::ca::ManagedCaCreated) {
    let hsm: Arc<dyn KeyStore> = Arc::new(HsmKeyStore::simulated("ci-softhsm-slot-0"));
    let svc = SigningCaService::with_keystore_for_tests(hsm);
    let created = svc
        .create_managed_ca(
            TENANT,
            CreateManagedCaRequest {
                organisation: "Example Org".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: Some(DigestAlgorithm::Sha256),
                root_validity_days: Some(3650),
                issuing_validity_days: Some(1825),
                offline_root_passphrase: "offline-root-ceremony-passphrase-2026".to_owned(),
                owner: "platform-security@example.org".to_owned(),
                review_date: Some("2027-02-01".to_owned()),
                issue_tsa_cert: true,
            },
            BASE_TIME,
        )
        .unwrap();
    (svc, created)
}

fn make_minimal_pe(with_cert_table: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    buf[0] = b'M';
    buf[1] = b'Z';
    let pe_off: u32 = 0x80;
    buf[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
    let off = pe_off as usize;
    buf[off..off + 4].copy_from_slice(b"PE\0\0");
    // Optional header magic PE32+ (0x20b) at off + 24
    buf[off + 24..off + 26].copy_from_slice(&0x020bu16.to_le_bytes());
    if with_cert_table {
        // Security directory (DataDirectory[4]) is at opt_offset + 144
        let sec_dir = off + 24 + 144;
        buf[sec_dir..sec_dir + 4].copy_from_slice(&0x0180u32.to_le_bytes());
        buf[sec_dir + 4..sec_dir + 8].copy_from_slice(&0x0040u32.to_le_bytes());
    }
    buf
}

struct BlockingMalwareScanner {
    blocked_marker: Vec<u8>,
}

impl MalwareScanner for BlockingMalwareScanner {
    fn name(&self) -> &str {
        "test-av-engine"
    }

    fn scan(&self, req: &MalwareScanRequest) -> MalwareScanVerdict {
        if req.payload.as_deref().is_some_and(|p| {
            p.windows(self.blocked_marker.len())
                .any(|w| w == self.blocked_marker)
        }) {
            MalwareScanVerdict::Malicious {
                threat_name: "Test.Synthetic.Marker".to_owned(),
                engine: self.name().to_owned(),
            }
        } else {
            MalwareScanVerdict::Clean
        }
    }
}

// ============================================================================
// 1. KMS tests
// ============================================================================

#[test]
fn kms_software_warns_and_supports_rsa_ecdsa_and_encrypted_export() {
    let store = SoftwareKeyStore::for_tests();
    assert_eq!(store.backend_kind(), KeyBackendKind::Software);
    assert!(store.is_exportable());
    let warnings = store.warnings();
    assert!(warnings.iter().any(|w| w.code == WARN_SOFTWARE_KEYSTORE));
    assert!(
        warnings
            .iter()
            .any(|w| w.message == SOFTWARE_KEYSTORE_WARNING_BANNER)
    );

    // RSA-2048 with SHA-256 and SHA-384 + encrypted export round-trip.
    let rsa_key = store
        .generate_key(
            TENANT,
            KeySpec {
                label: "rsa-root".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                exportable: true,
            },
        )
        .unwrap();
    let msg = b"palisade signing payload";
    for alg in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha384] {
        let sig = store.sign(&rsa_key.key_id, alg, msg).unwrap();
        assert!(store.verify(&rsa_key.key_id, alg, msg, &sig).unwrap());
        assert!(
            verify_with_spki_der(
                &rsa_key.spki_der,
                SigningKeyAlgorithm::Rsa2048,
                alg,
                msg,
                &sig
            )
            .unwrap()
        );
        assert!(
            !store
                .verify(&rsa_key.key_id, alg, b"tampered", &sig)
                .unwrap()
        );
    }

    // Encrypted backup refuses weak passphrase and round-trips strong passphrase.
    assert!(matches!(
        store.export_encrypted_key(&rsa_key.key_id, "short"),
        Err(KmsError::InvalidPassphrase(_))
    ));
    let backup = store
        .export_encrypted_key(&rsa_key.key_id, "strong-ceremony-passphrase-42")
        .unwrap();
    let plain = decrypt_key_backup(&backup, "strong-ceremony-passphrase-42", 1024).unwrap();
    assert!(!plain.is_empty());
    assert!(decrypt_key_backup(&backup, "wrong-ceremony-passphrase-99", 1024).is_err());

    // ECDSA P-256 and P-384 emit OS-native CI incompatibility lint warning.
    for (alg, digest, bad_digest) in [
        (
            SigningKeyAlgorithm::EcdsaP256,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
        ),
        (
            SigningKeyAlgorithm::EcdsaP384,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha256,
        ),
    ] {
        let ec = store
            .generate_key(
                TENANT,
                KeySpec {
                    label: format!("ec-{alg:?}"),
                    algorithm: alg,
                    exportable: false,
                },
            )
            .unwrap();
        assert!(
            ec.warnings
                .iter()
                .any(|w| w.code == WARN_ECDSA_OS_CI_INCOMPATIBLE)
        );
        let sig = store.sign(&ec.key_id, digest, msg).unwrap();
        assert!(store.verify(&ec.key_id, digest, msg, &sig).unwrap());
        assert!(verify_with_spki_der(&ec.spki_der, alg, digest, msg, &sig).unwrap());
        assert!(matches!(
            store.sign(&ec.key_id, bad_digest, msg),
            Err(KmsError::IncompatibleDigest { .. })
        ));
    }
}

#[test]
fn kms_hsm_and_cloud_kms_enforce_non_exportability() {
    let hsm = HsmKeyStore::simulated("slot-0");
    assert_eq!(hsm.backend_kind(), KeyBackendKind::Pkcs11Hsm);
    assert!(!hsm.is_exportable());
    assert!(hsm.warnings().is_empty());

    let hsm_key = hsm
        .generate_key(
            TENANT,
            KeySpec {
                label: "hsm-issuing".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                exportable: true, // Ignored: HSM forces exportable=false
            },
        )
        .unwrap();
    assert!(!hsm_key.exportable);
    assert!(matches!(
        hsm.export_encrypted_key(&hsm_key.key_id, "strong-ceremony-passphrase-42"),
        Err(KmsError::NonExportable {
            backend: KeyBackendKind::Pkcs11Hsm,
            ..
        })
    ));
    let sig = hsm
        .sign(&hsm_key.key_id, DigestAlgorithm::Sha256, b"hsm-test")
        .unwrap();
    assert!(
        hsm.verify(&hsm_key.key_id, DigestAlgorithm::Sha256, b"hsm-test", &sig)
            .unwrap()
    );

    let kms = CloudKmsKeyStore::mock("vault-prod-au");
    assert_eq!(kms.backend_kind(), KeyBackendKind::CloudKms);
    assert!(!kms.is_exportable());
    assert!(kms.warnings().is_empty());

    let kms_key = kms
        .generate_key(
            TENANT,
            KeySpec {
                label: "kms-issuing".to_owned(),
                algorithm: SigningKeyAlgorithm::EcdsaP256,
                exportable: true,
            },
        )
        .unwrap();
    assert!(!kms_key.exportable);
    assert!(matches!(
        kms.export_encrypted_key(&kms_key.key_id, "strong-ceremony-passphrase-42"),
        Err(KmsError::NonExportable {
            backend: KeyBackendKind::CloudKms,
            ..
        })
    ));
    let ksig = kms
        .sign(&kms_key.key_id, DigestAlgorithm::Sha256, b"kms-test")
        .unwrap();
    assert!(
        kms.verify(&kms_key.key_id, DigestAlgorithm::Sha256, b"kms-test", &ksig)
            .unwrap()
    );
}

#[test]
fn kms_rsa_3072_and_4096_keygen_and_sign() {
    let store = SoftwareKeyStore::for_tests();
    for alg in [SigningKeyAlgorithm::Rsa3072, SigningKeyAlgorithm::Rsa4096] {
        let key = store
            .generate_key(
                TENANT,
                KeySpec {
                    label: format!("key-{alg:?}"),
                    algorithm: alg,
                    exportable: false,
                },
            )
            .unwrap();
        let sig = store
            .sign(&key.key_id, DigestAlgorithm::Sha384, b"rsa-high-strength")
            .unwrap();
        assert!(
            store
                .verify(
                    &key.key_id,
                    DigestAlgorithm::Sha384,
                    b"rsa-high-strength",
                    &sig
                )
                .unwrap()
        );
    }
}

// ============================================================================
// 2. CA hierarchy, profiles, validity caps, renewal, CSR import & revocation
// ============================================================================

#[test]
fn ca_managed_hierarchy_parses_as_valid_x509_and_enforces_validity_caps() {
    let (svc, created) = setup_hsm_service();
    assert!(created.root_key_purged_online);
    assert!(created.root_cert.key_id.is_none());
    assert!(created.issuing_cert.key_id.is_some());

    // Root, Issuing, and TSA certificates parse cleanly with palisade-fileid's strict X.509 parser.
    let root_summary = CertSummary::from_der(&created.root_cert.cert_der).unwrap();
    assert!(root_summary.basic_constraints.unwrap().ca);
    assert_eq!(
        root_summary.subject.common_name(),
        Some("Example Org Code Signing Root CA")
    );
    assert_eq!(root_summary.subject.organization(), Some("Example Org"));

    let issuing_summary = CertSummary::from_der(&created.issuing_cert.cert_der).unwrap();
    assert!(issuing_summary.basic_constraints.unwrap().ca);
    assert_eq!(
        issuing_summary.subject.common_name(),
        Some("Example Org Code Signing Issuing CA")
    );

    let tsa_cert = created.tsa_cert.as_ref().unwrap();
    let tsa_summary = CertSummary::from_der(&tsa_cert.cert_der).unwrap();
    assert!(
        tsa_summary
            .extended_key_usage
            .iter()
            .flatten()
            .any(|o| o.oid.to_string() == OID_EKU_TIME_STAMPING)
    );

    // Offline root export decrypts cleanly.
    let raw_root = decrypt_key_backup(
        &created.offline_root_export,
        "offline-root-ceremony-passphrase-2026",
        1024,
    )
    .unwrap();
    assert!(!raw_root.is_empty());

    // Validity cap enforcement: leaf > 365 days rejected.
    let err = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Payments".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(MAX_LEAF_VALIDITY_DAYS + 1),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "payments@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        CaError::ValidityExceedsCap { tier: "leaf", .. }
    ));

    // Root > 20y and Issuing > 5y rejected on another tenant.
    assert!(matches!(
        svc.create_managed_ca(
            "t-bad-root",
            CreateManagedCaRequest {
                organisation: "BadCap".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                root_validity_days: Some(MAX_ROOT_CA_VALIDITY_DAYS + 1),
                issuing_validity_days: Some(365),
                offline_root_passphrase: "valid-passphrase-12345".to_owned(),
                owner: "sec@example.org".to_owned(),
                review_date: None,
                issue_tsa_cert: false,
            },
            BASE_TIME,
        ),
        Err(CaError::ValidityExceedsCap {
            tier: "root_ca",
            ..
        })
    ));
    assert!(matches!(
        svc.create_managed_ca(
            "t-bad-issuing",
            CreateManagedCaRequest {
                organisation: "BadCap".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                root_validity_days: Some(3650),
                issuing_validity_days: Some(MAX_ISSUING_CA_VALIDITY_DAYS + 1),
                offline_root_passphrase: "valid-passphrase-12345".to_owned(),
                owner: "sec@example.org".to_owned(),
                review_date: None,
                issue_tsa_cert: false,
            },
            BASE_TIME,
        ),
        Err(CaError::ValidityExceedsCap {
            tier: "issuing_ca",
            ..
        })
    ));
}

#[test]
fn ca_profiles_rekey_renewal_preserves_cn_and_renewal_reminders() {
    let (svc, _created) = setup_hsm_service();

    // Issue CodeSigning cert with optional Palisade EKU OID.
    let cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Billing Engine".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: Some(DEFAULT_PALISADE_CODE_SIGNING_EKU_OID.to_owned()),
                signing_policy: CertSigningPolicy {
                    allowed_products: vec!["Billing Engine".to_owned()],
                    ..CertSigningPolicy::default()
                },
                owner: "billing-team@example.org".to_owned(),
                review_date: Some("2026-12-01".to_owned()),
            },
            BASE_TIME,
        )
        .unwrap();
    assert_eq!(cert.subject_cn, "Example Org Billing Engine");
    assert_eq!(cert.subject_org, "Example Org");
    assert!(cert.eku_oids.contains(&OID_EKU_CODE_SIGNING.to_owned()));
    assert!(
        cert.eku_oids
            .contains(&DEFAULT_PALISADE_CODE_SIGNING_EKU_OID.to_owned())
    );

    // Issue CatalogSigning & PolicySigning certs too.
    let cat_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CatalogSigning,
                product_or_team: "Catalog Ops".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(180),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "ops@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();
    assert!(
        cat_cert
            .eku_oids
            .contains(&OID_EKU_CATALOG_SIGNING.to_owned())
    );

    // Renewal reminders at 60, 30, 7 days and expired.
    let status_55d = svc.ca_status(TENANT, cert.not_after_secs - 55 * 86_400);
    assert!(
        status_55d
            .renewal_reminders
            .iter()
            .any(|r| { r.cert_id == cert.id && r.tier == RenewalReminderTier::Days60 })
    );
    let status_25d = svc.ca_status(TENANT, cert.not_after_secs - 25 * 86_400);
    assert!(
        status_25d
            .renewal_reminders
            .iter()
            .any(|r| { r.cert_id == cert.id && r.tier == RenewalReminderTier::Days30 })
    );
    let status_5d = svc.ca_status(TENANT, cert.not_after_secs - 5 * 86_400);
    assert!(
        status_5d
            .renewal_reminders
            .iter()
            .any(|r| { r.cert_id == cert.id && r.tier == RenewalReminderTier::Days7 })
    );
    let status_exp = svc.ca_status(TENANT, cert.not_after_secs + 10);
    assert!(
        status_exp
            .renewal_reminders
            .iter()
            .any(|r| { r.cert_id == cert.id && r.tier == RenewalReminderTier::Expired })
    );

    // Re-key renewal generates a NEW key pair while preserving exact CN and O.
    let renewed = svc
        .renew_certificate(
            TENANT,
            &cert.id,
            RenewCertificateRequest {
                validity_days: Some(365),
                algorithm: None,
                review_date: Some("2027-12-01".to_owned()),
            },
            BASE_TIME + 300 * 86_400,
        )
        .unwrap();
    assert_eq!(renewed.subject_cn, cert.subject_cn);
    assert_eq!(renewed.subject_org, cert.subject_org);
    assert_ne!(renewed.id, cert.id);
    assert_ne!(renewed.key_id, cert.key_id);
    assert_ne!(renewed.spki_sha256, cert.spki_sha256);
    assert_eq!(
        renewed.supersedes_cert_id.as_deref(),
        Some(cert.id.as_str())
    );
    assert_eq!(
        svc.get_certificate(TENANT, &cert.id).unwrap().status,
        CertificateStatus::Superseded
    );
}

#[test]
fn ca_external_import_and_csr_flow() {
    let (managed_svc, managed) = setup_hsm_service();
    let ext_svc = SigningCaService::for_tests();

    // Import root chain + generate PKCS#10 CSR in external mode.
    let imported = ext_svc
        .import_external_ca(
            "ext-tenant",
            ImportExternalCaRequest {
                organisation: "External Corp".to_owned(),
                owner: "pki@external.example".to_owned(),
                review_date: Some("2027-01-01".to_owned()),
                root_cert_der_b64: Some(managed.root_cert.cert_der_b64.clone()),
                issuing_cert_der_b64: Some(managed.issuing_cert.cert_der_b64.clone()),
                generate_csr: true,
                csr_algorithm: SigningKeyAlgorithm::EcdsaP256,
                csr_subject_suffix: Some("Code Signing Leaf".to_owned()),
            },
            BASE_TIME,
        )
        .unwrap();
    let csr = imported.csr.expect("CSR should be generated");
    assert!(!csr.csr_der.is_empty());
    assert!(!csr.completed);
    assert_eq!(csr.subject_cn, "External Corp Code Signing Leaf");

    // Completing CSR with a certificate carrying a DIFFERENT public key must fail.
    let unrelated = managed_svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Other".to_owned(),
                algorithm: SigningKeyAlgorithm::EcdsaP256,
                digest_algorithm: None,
                validity_days: Some(90),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "ops@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();
    assert!(matches!(
        ext_svc.complete_csr(
            "ext-tenant",
            &csr.id,
            &unrelated.cert_der,
            false,
            Some(CertificateProfile::CodeSigning),
            CertSigningPolicy::default(),
            "pki@external.example",
            None,
        ),
        Err(CaError::InvalidInput(_))
    ));
}

#[test]
fn ca_revocation_crl_refresh_and_revoked_after_timeline() {
    let (svc, _created) = setup_hsm_service();
    let cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Desktop App".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "desktop@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();

    let cutoff = BASE_TIME + 10_000;
    let revoke_time = BASE_TIME + 20_000;
    let (revoked_cert, crl, policy_entry) = svc
        .revoke_certificate(
            TENANT,
            &cert.id,
            RevocationReason::KeyCompromise,
            Some(cutoff),
            revoke_time,
        )
        .unwrap();

    // CRL metadata: 24h refresh cadence, 7d nextUpdate, parses with palisade-fileid Crl::from_der.
    assert_eq!(
        crl.next_update_secs - crl.this_update_secs,
        CRL_NEXT_UPDATE_SECS
    );
    assert_eq!(
        crl.refresh_after_secs - crl.this_update_secs,
        CRL_REFRESH_INTERVAL_SECS
    );
    assert!(!crl.is_refresh_due(revoke_time + 100));
    assert!(crl.is_refresh_due(revoke_time + CRL_REFRESH_INTERVAL_SECS));

    let parsed_crl = Crl::from_der(&crl.crl_der).unwrap();
    assert_eq!(parsed_crl.entries().len(), 1);
    assert_eq!(policy_entry.revoked_after_secs, Some(cutoff));

    // Timeline semantics for `revoked_after = cutoff`:
    // 1. Build timestamped strictly BEFORE cutoff stays valid.
    assert_eq!(
        evaluate_revocation(&revoked_cert, Some(cutoff - 1)),
        RevocationVerdict::ValidBeforeCutoff {
            revoked_after_secs: cutoff,
        }
    );
    // 2. Build timestamped AT or AFTER cutoff is distrusted.
    assert!(matches!(
        evaluate_revocation(&revoked_cert, Some(cutoff)),
        RevocationVerdict::Distrusted { .. }
    ));
    assert!(matches!(
        evaluate_revocation(&revoked_cert, Some(cutoff + 500)),
        RevocationVerdict::Distrusted { .. }
    ));
    // 3. Untimestamped build is distrusted.
    assert!(matches!(
        evaluate_revocation(&revoked_cert, None),
        RevocationVerdict::Distrusted { .. }
    ));

    // Automatic CRL refresh after 24h increments crl_number.
    let refreshed = svc
        .get_or_refresh_crl(TENANT, revoke_time + CRL_REFRESH_INTERVAL_SECS + 1)
        .unwrap();
    assert_eq!(refreshed.crl_number, crl.crl_number + 1);
}

// ============================================================================
// 3. RFC 3161 TSA tests
// ============================================================================

#[test]
fn tsa_issues_and_verifies_rfc3161_tokens_and_validates_external_url() {
    let (svc, _) = setup_hsm_service();
    let imprint = "a".repeat(64);
    let token = svc
        .issue_timestamp(
            TENANT,
            &TimestampRequest {
                message_imprint_hex: imprint.clone(),
                hash_algorithm: DigestAlgorithm::Sha256,
                nonce: Some(4242),
                external_tsa_url: None,
            },
            BASE_TIME + 50,
        )
        .unwrap();

    svc.verify_timestamp(
        TENANT,
        &token,
        &imprint,
        DigestAlgorithm::Sha256,
        Some(4242),
    )
    .unwrap();

    // Tampered imprint or wrong nonce must fail verification.
    assert!(
        svc.verify_timestamp(
            TENANT,
            &token,
            &"b".repeat(64),
            DigestAlgorithm::Sha256,
            Some(4242),
        )
        .is_err()
    );
    assert!(
        svc.verify_timestamp(
            TENANT,
            &token,
            &imprint,
            DigestAlgorithm::Sha256,
            Some(9999),
        )
        .is_err()
    );

    // Tampered signature fails cryptographic verification.
    let mut tampered = token.clone();
    tampered.signature[0] ^= 0xff;
    assert!(
        svc.verify_timestamp(
            TENANT,
            &tampered,
            &imprint,
            DigestAlgorithm::Sha256,
            Some(4242),
        )
        .is_err()
    );

    // External TSA URL validation rejects plain http:// and accepts https://.
    assert!(matches!(
        svc.set_tsa_config(
            TENANT,
            TsaConfig::External {
                url: "http://insecure-tsa.example/ts".to_owned(),
                fallback_to_internal: false,
            },
        ),
        Err(TsaError::InvalidExternalUrl(_))
    ));
    svc.set_tsa_config(
        TENANT,
        TsaConfig::External {
            url: "https://tsa.example.org/rfc3161".to_owned(),
            fallback_to_internal: true,
        },
    )
    .unwrap();
}

// ============================================================================
// 4. Signing job service tests (all formats, policy checks, approvals, audit, anomalies)
// ============================================================================

#[test]
fn service_signs_all_supported_formats_and_indexes_artefacts_by_hash() {
    let (svc, _) = setup_hsm_service();
    let code_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Internal Suite".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy {
                    allowed_products: vec!["Internal Suite".to_owned()],
                    ..CertSigningPolicy::default()
                },
                owner: "eng@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();
    let cat_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CatalogSigning,
                product_or_team: "Catalog Ops".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy {
                    allowed_products: vec!["Internal Suite".to_owned()],
                    ..CertSigningPolicy::default()
                },
                owner: "ops@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();

    let req_id = machine_requester("ci-runner-1", "release-ci", "org/internal-suite");

    // 1. PE (.exe)
    let pe_job = svc
        .submit_signing_job(
            TENANT,
            req_id.clone(),
            SubmitSigningJobRequest {
                signing_cert_id: code_cert.id.clone(),
                format: SigningFormat::Pe,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(make_minimal_pe(false)),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("Internal Suite".to_owned()),
                    version: Some("2.1.0.0".to_owned()),
                    file_name: Some("suite.exe".to_owned()),
                    build_id: Some("build-100".to_owned()),
                    vcs_commit: Some("deadbeef".to_owned()),
                    repository: Some("org/internal-suite".to_owned()),
                    pipeline_name: Some("release-ci".to_owned()),
                    pipeline_run_id: Some("run-100".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 10,
        )
        .unwrap();
    assert_eq!(pe_job.status, SigningJobStatus::Signed);
    let pe_out = pe_job.output.as_ref().unwrap();
    assert!(pe_out.timestamp_token.is_some());
    // Searchable by BOTH pre-sign and post-sign hashes!
    assert_eq!(
        svc.lookup_artefacts_by_hash(TENANT, &pe_out.pre_sign_sha256)
            .len(),
        1
    );
    assert_eq!(
        svc.lookup_artefacts_by_hash(TENANT, &pe_out.post_sign_sha256)
            .len(),
        1
    );

    // 2. MSI
    let msi_job = svc
        .submit_signing_job(
            TENANT,
            req_id.clone(),
            SubmitSigningJobRequest {
                signing_cert_id: code_cert.id.clone(),
                format: SigningFormat::Msi,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1msi-body"),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("Internal Suite".to_owned()),
                    version: Some("2.1.0".to_owned()),
                    file_name: Some("suite.msi".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 11,
        )
        .unwrap();
    assert_eq!(msi_job.status, SigningJobStatus::Signed);

    // 3. PowerShell (.ps1) with all 6 non-PE signed metadata attributes
    let ps_job = svc
        .submit_signing_job(
            TENANT,
            req_id.clone(),
            SubmitSigningJobRequest {
                signing_cert_id: code_cert.id.clone(),
                format: SigningFormat::PowerShell,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"Write-Output 'Hello Palisade'\n"),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("Internal Suite".to_owned()),
                    version: Some("2.1.0".to_owned()),
                    file_name: Some("deploy.ps1".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes {
                    original_filename: Some("deploy.ps1".to_owned()),
                    product: Some("Internal Suite".to_owned()),
                    file_version: Some("2.1.0.0".to_owned()),
                    file_description: Some("Deployment helper script".to_owned()),
                    internal_name: Some("deploy".to_owned()),
                    source_url: Some("https://git.example.org/internal-suite".to_owned()),
                },
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 12,
        )
        .unwrap();
    let ps_signed_bytes = B64
        .decode(
            ps_job
                .output
                .as_ref()
                .unwrap()
                .signed_artefact_b64
                .as_ref()
                .unwrap(),
        )
        .unwrap();
    let ps_text = String::from_utf8(ps_signed_bytes).unwrap();
    assert!(ps_text.contains("# SIG # Begin signature block"));
    assert!(ps_text.contains("# SIG # End signature block"));

    // 4. WSH (.vbs)
    let wsh_job = svc
        .submit_signing_job(
            TENANT,
            req_id.clone(),
            SubmitSigningJobRequest {
                signing_cert_id: code_cert.id.clone(),
                format: SigningFormat::Wsh,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"WScript.Echo \"ok\"\r\n"),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("Internal Suite".to_owned()),
                    file_name: Some("check.vbs".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 13,
        )
        .unwrap();
    let wsh_text = String::from_utf8(
        B64.decode(
            wsh_job
                .output
                .as_ref()
                .unwrap()
                .signed_artefact_b64
                .as_ref()
                .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(wsh_text.contains("'' SIG '' Begin signature block"));

    // 5. MSIX (matching publisher succeeds; mismatched publisher refused)
    let msix_bad = svc.submit_signing_job(
        TENANT,
        req_id.clone(),
        SubmitSigningJobRequest {
            signing_cert_id: code_cert.id.clone(),
            format: SigningFormat::Msix,
            input: SigningInput::FullArtefact {
                payload_b64: B64.encode(b"PK\x03\x04msix-content"),
                declared_size_bytes: None,
            },
            digest_algorithm: None,
            metadata: BuildMetadata {
                product_name: Some("Internal Suite".to_owned()),
                msix_publisher: Some("CN=Wrong Publisher".to_owned()),
                ..BuildMetadata::default()
            },
            signed_metadata: SignedMetadataAttributes::default(),
            timestamp: true,
            external_tsa_url: None,
        },
        BASE_TIME + 14,
    );
    assert!(matches!(msix_bad, Err(SigningError::PolicyDenied(_))));

    let msix_ok = svc
        .submit_signing_job(
            TENANT,
            req_id.clone(),
            SubmitSigningJobRequest {
                signing_cert_id: code_cert.id.clone(),
                format: SigningFormat::Msix,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"PK\x03\x04msix-content"),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("Internal Suite".to_owned()),
                    msix_publisher: Some(format!("CN={}", code_cert.subject_cn)),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 15,
        )
        .unwrap();
    assert_eq!(msix_ok.status, SigningJobStatus::Signed);

    // 6. Catalog (.cat) over file hashes
    let cat_job = svc
        .submit_signing_job(
            TENANT,
            req_id.clone(),
            SubmitSigningJobRequest {
                signing_cert_id: cat_cert.id.clone(),
                format: SigningFormat::Catalog,
                input: SigningInput::CatalogHashes {
                    entries: vec![
                        CatalogFileEntry {
                            path: "bin/app.exe".to_owned(),
                            sha256: "1".repeat(64),
                        },
                        CatalogFileEntry {
                            path: "bin/helper.dll".to_owned(),
                            sha256: "2".repeat(64),
                        },
                    ],
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("Internal Suite".to_owned()),
                    file_name: Some("suite.cat".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 16,
        )
        .unwrap();
    assert_eq!(cat_job.status, SigningJobStatus::Signed);

    // 7. Detached PKCS#7 + Digest-only mode (> 2 GiB allowed in digest-only!)
    let digest_job = svc
        .submit_signing_job(
            TENANT,
            req_id,
            SubmitSigningJobRequest {
                signing_cert_id: code_cert.id,
                format: SigningFormat::DetachedPkcs7,
                input: SigningInput::DigestOnly {
                    digest_hex: "c".repeat(64),
                    digest_algorithm: DigestAlgorithm::Sha256,
                    file_size_bytes: MAX_UPLOAD_BYTES + 1024,
                },
                digest_algorithm: Some(DigestAlgorithm::Sha256),
                metadata: BuildMetadata {
                    product_name: Some("Internal Suite".to_owned()),
                    file_name: Some("huge-installer.iso".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 17,
        )
        .unwrap();
    assert!(digest_job.digest_only);
    assert!(
        digest_job
            .output
            .as_ref()
            .unwrap()
            .signed_artefact_b64
            .is_none()
    );

    // Audit hash chain verifies across all signed + denied events.
    let audit_verify = svc.verify_signing_audit_chain(TENANT);
    assert!(audit_verify.valid);
    assert_eq!(audit_verify.entries_checked, 8);
}

#[test]
fn service_enforces_presign_policies_mfa_malware_and_two_person_approval() {
    let hsm: Arc<dyn KeyStore> = Arc::new(HsmKeyStore::simulated("slot-policy"));
    let svc = SigningCaService::with_keystore_for_tests(hsm).with_malware_scanner(Arc::new(
        BlockingMalwareScanner {
            blocked_marker: b"SYNTHETIC-TEST-MALWARE-MARKER".to_vec(),
        },
    ));
    svc.create_managed_ca(
        TENANT,
        CreateManagedCaRequest {
            organisation: "Policy Corp".to_owned(),
            algorithm: SigningKeyAlgorithm::Rsa2048,
            digest_algorithm: None,
            root_validity_days: Some(3650),
            issuing_validity_days: Some(1825),
            offline_root_passphrase: "policy-corp-root-passphrase-99".to_owned(),
            owner: "sec@policy.example".to_owned(),
            review_date: None,
            issue_tsa_cert: true,
        },
        BASE_TIME,
    )
    .unwrap();

    let release_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Release Tier".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy {
                    allowed_principals: vec!["alice".to_owned(), "ci-release".to_owned()],
                    allowed_products: vec!["CoreAgent".to_owned()],
                    allowed_formats: vec!["pe".to_owned(), "power_shell".to_owned()],
                    allowed_repositories: vec!["org/core-agent".to_owned()],
                    expected_pipelines: vec!["release-pipeline".to_owned()],
                    release_tier: true,
                    require_two_person_approval: true,
                    allow_countersign: false,
                    max_mfa_age_secs: 3600,
                },
                owner: "releng@policy.example".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();

    // 1. Upload > 2 GiB cap rejected.
    let too_big = svc.submit_signing_job(
        TENANT,
        human_requester("alice", Some(BASE_TIME + 10)),
        SubmitSigningJobRequest {
            signing_cert_id: release_cert.id.clone(),
            format: SigningFormat::Pe,
            input: SigningInput::FullArtefact {
                payload_b64: B64.encode(b"tiny"),
                declared_size_bytes: Some(MAX_UPLOAD_BYTES + 1),
            },
            digest_algorithm: None,
            metadata: BuildMetadata {
                product_name: Some("CoreAgent".to_owned()),
                repository: Some("org/core-agent".to_owned()),
                ..BuildMetadata::default()
            },
            signed_metadata: SignedMetadataAttributes::default(),
            timestamp: true,
            external_tsa_url: None,
        },
        BASE_TIME + 20,
    );
    assert!(matches!(too_big, Err(SigningError::PayloadTooLarge { .. })));

    // 2. Human signer without fresh MFA (missing or > 1h old) rejected.
    assert!(matches!(
        svc.submit_signing_job(
            TENANT,
            human_requester("alice", None),
            SubmitSigningJobRequest {
                signing_cert_id: release_cert.id.clone(),
                format: SigningFormat::Pe,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(make_minimal_pe(false)),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("CoreAgent".to_owned()),
                    repository: Some("org/core-agent".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 5000,
        ),
        Err(SigningError::MfaStepUpRequired { .. })
    ));
    assert!(matches!(
        svc.submit_signing_job(
            TENANT,
            human_requester("alice", Some(BASE_TIME + 1000)),
            SubmitSigningJobRequest {
                signing_cert_id: release_cert.id.clone(),
                format: SigningFormat::Pe,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(make_minimal_pe(false)),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("CoreAgent".to_owned()),
                    repository: Some("org/core-agent".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 5000, // 4000s > 3600s cap
        ),
        Err(SigningError::MfaStepUpRequired { .. })
    ));

    // 3. Unauthorised principal refused.
    assert!(matches!(
        svc.submit_signing_job(
            TENANT,
            human_requester("mallory", Some(BASE_TIME + 4900)),
            SubmitSigningJobRequest {
                signing_cert_id: release_cert.id.clone(),
                format: SigningFormat::Pe,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(make_minimal_pe(false)),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("CoreAgent".to_owned()),
                    repository: Some("org/core-agent".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 5000,
        ),
        Err(SigningError::PolicyDenied(_))
    ));

    // 4. Wrong ProductName refused and audited.
    assert!(matches!(
        svc.submit_signing_job(
            TENANT,
            human_requester("alice", Some(BASE_TIME + 4900)),
            SubmitSigningJobRequest {
                signing_cert_id: release_cert.id.clone(),
                format: SigningFormat::Pe,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(make_minimal_pe(false)),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("ArbitraryTool".to_owned()),
                    repository: Some("org/core-agent".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 5000,
        ),
        Err(SigningError::PolicyDenied(_))
    ));

    // 5. Already-signed foreign PE binary refused unless allow_countersign.
    assert!(matches!(
        svc.submit_signing_job(
            TENANT,
            human_requester("alice", Some(BASE_TIME + 4900)),
            SubmitSigningJobRequest {
                signing_cert_id: release_cert.id.clone(),
                format: SigningFormat::Pe,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(make_minimal_pe(true)),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("CoreAgent".to_owned()),
                    repository: Some("org/core-agent".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 5000,
        ),
        Err(SigningError::PolicyDenied(_))
    ));

    // 6. Malware scanner hook rejects flagged artefact.
    assert!(matches!(
        svc.submit_signing_job(
            TENANT,
            human_requester("alice", Some(BASE_TIME + 4900)),
            SubmitSigningJobRequest {
                signing_cert_id: release_cert.id.clone(),
                format: SigningFormat::PowerShell,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"# SYNTHETIC-TEST-MALWARE-MARKER\n"),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("CoreAgent".to_owned()),
                    repository: Some("org/core-agent".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 5000,
        ),
        Err(SigningError::PolicyDenied(_))
    ));

    // 7. Release-tier 2-person approval: fresh human MFA enters PendingApproval,
    //    self-approval refused, distinct approver completes signing!
    let pending = svc
        .submit_signing_job(
            TENANT,
            human_requester("alice", Some(BASE_TIME + 4950)),
            SubmitSigningJobRequest {
                signing_cert_id: release_cert.id,
                format: SigningFormat::Pe,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(make_minimal_pe(false)),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    product_name: Some("CoreAgent".to_owned()),
                    version: Some("3.0.0".to_owned()),
                    repository: Some("org/core-agent".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: true,
                external_tsa_url: None,
            },
            BASE_TIME + 5000,
        )
        .unwrap();
    assert_eq!(pending.status, SigningJobStatus::PendingApproval);
    // Human signing on an expected-pipeline cert also flags OffPipeline anomaly!
    assert!(
        pending
            .anomalies
            .iter()
            .any(|a| a.kind == SigningAnomalyKind::OffPipeline)
    );

    // Self-approval rejected (separation of duties).
    assert!(matches!(
        svc.approve_signing_job_with_mfa(
            TENANT,
            &pending.id,
            "alice",
            Some(BASE_TIME + 5000),
            BASE_TIME + 5010
        ),
        Err(SigningError::ApprovalError(_))
    ));

    // Release-tier approval without step-up MFA is rejected.
    assert!(matches!(
        svc.approve_signing_job(TENANT, &pending.id, "bob", BASE_TIME + 5020),
        Err(SigningError::MfaStepUpRequired { .. })
    ));

    // Release-tier approval with stale MFA (> max_mfa_age_secs) is rejected.
    assert!(matches!(
        svc.approve_signing_job_with_mfa(
            TENANT,
            &pending.id,
            "bob",
            Some(BASE_TIME + 1000),
            BASE_TIME + 5020
        ),
        Err(SigningError::MfaStepUpRequired { .. })
    ));

    // Approval before certificate not_before_secs is rejected.
    assert!(matches!(
        svc.approve_signing_job_with_mfa(
            TENANT,
            &pending.id,
            "bob",
            Some(BASE_TIME - 10),
            BASE_TIME - 1
        ),
        Err(SigningError::PolicyDenied(_))
    ));

    // Distinct second approver with fresh step-up MFA succeeds.
    let approved = svc
        .approve_signing_job_with_mfa(
            TENANT,
            &pending.id,
            "bob",
            Some(BASE_TIME + 5000),
            BASE_TIME + 5020,
        )
        .unwrap();
    assert_eq!(approved.status, SigningJobStatus::Signed);
    assert_eq!(approved.approved_by.as_deref(), Some("bob"));
    assert!(approved.output.is_some());

    // Tamper detection on the append-only audit chain.
    let mut entries = svc.list_signing_audit(TENANT);
    assert!(verify_audit_entries(&entries).valid);
    entries[0].decision = "tampered".to_owned();
    let bad = verify_audit_entries(&entries);
    assert!(!bad.valid);
    assert_eq!(bad.broken_at_seq, Some(1));
}

#[test]
fn service_detects_rate_limits_volume_spike_and_new_requester_anomalies() {
    let (svc, _) = setup_hsm_service();
    svc.set_rate_and_anomaly_config(SigningRateAndAnomalyConfig {
        max_jobs_per_window: 3,
        rate_window_secs: 600,
        spike_threshold: 2,
        spike_window_secs: 300,
    });
    let cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "CLI".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy {
                    expected_pipelines: vec!["main-ci".to_owned()],
                    ..CertSigningPolicy::default()
                },
                owner: "cli@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();

    let make_req = |cert_id: &str| SubmitSigningJobRequest {
        signing_cert_id: cert_id.to_owned(),
        format: SigningFormat::DetachedPkcs7,
        input: SigningInput::FullArtefact {
            payload_b64: B64.encode(b"payload"),
            declared_size_bytes: None,
        },
        digest_algorithm: None,
        metadata: BuildMetadata {
            pipeline_name: Some("main-ci".to_owned()),
            ..BuildMetadata::default()
        },
        signed_metadata: SignedMetadataAttributes::default(),
        timestamp: false,
        external_tsa_url: None,
    };

    // Job 1 from runner-a: clean baseline.
    let j1 = svc
        .submit_signing_job(
            TENANT,
            machine_requester("runner-a", "main-ci", "org/cli"),
            make_req(&cert.id),
            BASE_TIME + 1,
        )
        .unwrap();
    assert!(j1.anomalies.is_empty());

    // Job 2 from runner-a: crosses spike_threshold=2 -> VolumeSpike anomaly.
    let j2 = svc
        .submit_signing_job(
            TENANT,
            machine_requester("runner-a", "main-ci", "org/cli"),
            make_req(&cert.id),
            BASE_TIME + 2,
        )
        .unwrap();
    assert!(
        j2.anomalies
            .iter()
            .any(|a| a.kind == SigningAnomalyKind::VolumeSpike)
    );

    // Job 3 from runner-a succeeds; Job 4 hits max_jobs_per_window=3 -> RateLimited.
    let _ = svc
        .submit_signing_job(
            TENANT,
            machine_requester("runner-a", "main-ci", "org/cli"),
            make_req(&cert.id),
            BASE_TIME + 3,
        )
        .unwrap();
    assert!(matches!(
        svc.submit_signing_job(
            TENANT,
            machine_requester("runner-a", "main-ci", "org/cli"),
            make_req(&cert.id),
            BASE_TIME + 4,
        ),
        Err(SigningError::RateLimited { .. })
    ));

    // New requester runner-b triggers NewRequester anomaly!
    let j_new = svc
        .submit_signing_job(
            TENANT,
            machine_requester("runner-b", "main-ci", "org/cli"),
            make_req(&cert.id),
            BASE_TIME + 5,
        )
        .unwrap();
    assert!(
        j_new
            .anomalies
            .iter()
            .any(|a| a.kind == SigningAnomalyKind::NewRequester)
    );
}

// ============================================================================
// 5. Trust rule generator tests
// ============================================================================

#[test]
fn trust_rules_generate_publisher_and_os_native_rsa_and_refuse_bare_ca() {
    let (svc, _) = setup_hsm_service();
    let rsa_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Finance App".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy {
                    allowed_products: vec!["Finance App".to_owned()],
                    ..CertSigningPolicy::default()
                },
                owner: "fin@example.org".to_owned(),
                review_date: Some("2027-01-01".to_owned()),
            },
            BASE_TIME,
        )
        .unwrap();

    // Bare "any file signed by internal CA" rule is REFUSED by default.
    let bare_err = svc
        .preview_trust_rule(
            TENANT,
            &TrustRuleRequest {
                cert_id: rsa_cert.id.clone(),
                ..TrustRuleRequest::default()
            },
        )
        .unwrap_err();
    assert!(matches!(
        bare_err,
        SigningError::Trust(TrustRuleError::BareInternalCaRuleRefused)
    ));

    // Bare opt-in without exception_id is ALSO refused.
    let no_exc = svc
        .preview_trust_rule(
            TENANT,
            &TrustRuleRequest {
                cert_id: rsa_cert.id.clone(),
                allow_bare_ca_rule: true,
                exception_id: None,
                ..TrustRuleRequest::default()
            },
        )
        .unwrap_err();
    assert!(matches!(
        no_exc,
        SigningError::Trust(TrustRuleError::MissingExceptionId)
    ));

    // Bare opt-in WITH exception_id succeeds with critical lint warning + exception flag.
    let bare_ok = svc
        .preview_trust_rule(
            TENANT,
            &TrustRuleRequest {
                cert_id: rsa_cert.id.clone(),
                allow_bare_ca_rule: true,
                exception_id: Some("EXC-172-001".to_owned()),
                ..TrustRuleRequest::default()
            },
        )
        .unwrap();
    assert!(bare_ok.is_exception);
    assert_eq!(bare_ok.exception_id.as_deref(), Some("EXC-172-001"));
    assert!(
        bare_ok
            .warnings
            .iter()
            .any(|w| w.code == WARN_BARE_INTERNAL_CA_RULE)
    );

    // Narrow file-publisher rule emits both Palisade signer rule AND OS-native FilePublisher rule.
    let fp = svc
        .preview_trust_rule(
            TENANT,
            &TrustRuleRequest {
                cert_id: rsa_cert.id,
                product_name: Some("Finance App".to_owned()),
                original_filename: Some("finance.exe".to_owned()),
                min_version: Some("1.0.0.0".to_owned()),
                scope_groups: vec!["ring:prod".to_owned()],
                distribute_root_to_os_store: false,
                ..TrustRuleRequest::default()
            },
        )
        .unwrap();
    assert!(!fp.is_exception);
    assert!(!fp.palisade_rule.distribute_root_to_os_store);
    let os_rule = fp.os_native_rule.expect("RSA cert emits OS-native rule");
    assert_eq!(os_rule.kind, OsNativeRuleKind::FilePublisher);
    assert_eq!(os_rule.original_filename.as_deref(), Some("finance.exe"));
    assert_eq!(os_rule.rsa_bits, 2048);

    // ECDSA cert emits Palisade-only rule with OS-CI incompatibility lint warning.
    let ec_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Internal Script".to_owned(),
                algorithm: SigningKeyAlgorithm::EcdsaP256,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "scripts@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();
    let ec_prop = svc
        .preview_trust_rule(
            TENANT,
            &TrustRuleRequest {
                cert_id: ec_cert.id,
                product_name: Some("Internal Script".to_owned()),
                ..TrustRuleRequest::default()
            },
        )
        .unwrap();
    assert!(ec_prop.os_native_rule.is_none());
    assert!(
        ec_prop
            .warnings
            .iter()
            .any(|w| w.code == WARN_ECDSA_OS_CI_INCOMPATIBLE)
    );
}

// ============================================================================
// 6. HTTP REST route integration tests
// ============================================================================

async fn send_json(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let problem = resp.extensions().get::<crate::problem::Problem>().cloned();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        problem.map_or(
            Value::Null,
            |p| json!({ "slug": p.slug, "title": p.title, "detail": p.detail }),
        )
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

fn issue_bearer(state: &MgmtState, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: palisade_proto::events::TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "signing_ca test token".to_owned(),
                created_by: "test-ci".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

#[tokio::test]
async fn http_signing_ca_end_to_end_lifecycle() {
    use crate::mgmt::auth::{CSRF_HEADER_NAME, TotpAlgorithm, base32_decode, hotp_code};
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

    let state = MgmtState::for_tests();
    let admin = issue_bearer(&state, vec!["admin:all"]);
    let approver_bearer = issue_bearer(&state, vec!["policy.approve_change"]);

    // Create a human second approver with enrolled & verified TOTP MFA.
    let approver_user = state
        .auth
        .create_user(
            state.next_id(),
            state.root_tenant_id.to_string(),
            "release-approver".to_owned(),
            "approver@acme.example".to_owned(),
            "Release Approver".to_owned(),
            "palisade-release-approver-passphrase-2026",
            false,
            false,
        )
        .unwrap();
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: approver_user.id.clone(),
                role_id: "Super Admin".to_owned(),
                scope: RoleScope {
                    tenant_id: state.root_tenant_id.to_string(),
                    scope_kind: ScopeKind::TenantAndDescendants,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();
    let enrol = state
        .auth
        .enrol_totp(
            state.next_id(),
            &approver_user.id,
            "Palisade",
            "Approver TOTP".to_owned(),
            TotpAlgorithm::Sha1,
        )
        .unwrap();
    let secret = base32_decode(&enrol.secret_base32).unwrap();
    let now_u64 = u64::try_from(state.now_secs().max(60)).unwrap();
    let enrol_code = format!(
        "{:06}",
        hotp_code(
            &secret,
            (now_u64 / 30).saturating_sub(1),
            6,
            TotpAlgorithm::Sha1
        )
    );
    state
        .auth
        .verify_totp_enrolment(&approver_user.id, &enrol.factor_id, &enrol_code, now_u64)
        .unwrap();
    let login_code = format!(
        "{:06}",
        hotp_code(&secret, now_u64 / 30, 6, TotpAlgorithm::Sha1)
    );

    let app = crate::mgmt::routes::router(state);

    let login_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "release-approver",
                        "password": "palisade-release-approver-passphrase-2026",
                        "totp_code": login_code
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let approver_cookies: Vec<String> = login_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect();
    let approver_cookie_hdr = approver_cookies.join("; ");
    let login_bytes = login_resp.into_body().collect().await.unwrap().to_bytes();
    let login_body: Value = serde_json::from_slice(&login_bytes).unwrap();
    let approver_csrf = login_body["csrf_token"].as_str().unwrap().to_owned();

    // 1. Status before creation -> configured=false.
    let (st, body) = send_json(
        &app,
        Request::get("/api/v1/signing/ca")
            .header(header::AUTHORIZATION, &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["configured"], false);

    // 2. Create Palisade-managed CA.
    let (st, ca_body) = send_json(
        &app,
        Request::post("/api/v1/signing/ca")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "organisation": "Acme Internal",
                    "algorithm": "rsa_2048",
                    "offline_root_passphrase": "acme-root-ceremony-secret-2026",
                    "owner": "pki-team@acme.example"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ca_body}");
    assert_eq!(ca_body["root_key_purged_online"], true);

    // 3. Issue a release-tier code-signing cert with 2-person approval.
    let (st, cert_body) = send_json(
        &app,
        Request::post("/api/v1/signing/certs")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "profile": "code_signing",
                    "product_or_team": "Widget Engine",
                    "algorithm": "rsa_2048",
                    "owner": "widgets@acme.example",
                    "signing_policy": {
                        "allowed_products": ["Widget Engine"],
                        "release_tier": true,
                        "require_two_person_approval": true
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{cert_body}");
    let cert_id = cert_body["id"].as_str().unwrap().to_owned();

    // 4. Submit signing job -> 202 Accepted (pending 2-person approval).
    let (st, job_body) = send_json(
        &app,
        Request::post("/api/v1/signing/jobs")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "signing_cert_id": cert_id,
                    "format": "power_shell",
                    "input": {
                        "mode": "full_artefact",
                        "payload_b64": B64.encode(b"Write-Host 'Widget'\n")
                    },
                    "metadata": {
                        "product_name": "Widget Engine",
                        "version": "1.0.0",
                        "file_name": "widget.ps1"
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{job_body}");
    let job_id = job_body["id"].as_str().unwrap().to_owned();

    // 5a. Bearer token without step-up MFA is refused for release-tier approval!
    let (st, mfa_err_body) = send_json(
        &app,
        Request::post(format!("/api/v1/signing/jobs/{job_id}/approve"))
            .header(header::AUTHORIZATION, &approver_bearer)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{mfa_err_body}");

    // 5b. Distinct human approver with fresh TOTP step-up MFA approves -> Signed!
    let (st, approved_body) = send_json(
        &app,
        Request::post(format!("/api/v1/signing/jobs/{job_id}/approve"))
            .header(header::COOKIE, &approver_cookie_hdr)
            .header(CSRF_HEADER_NAME, &approver_csrf)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved_body}");
    assert_eq!(approved_body["status"], "signed");
    let post_hash = approved_body["output"]["post_sign_sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    // 6. Look up signed artefact by post-sign SHA-256 hash.
    let (st, lookup_body) = send_json(
        &app,
        Request::get(format!("/api/v1/signing/artefacts/{post_hash}"))
            .header(header::AUTHORIZATION, &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{lookup_body}");
    assert_eq!(lookup_body["total"], 1);

    // 7. Audit log returns valid SHA-256 hash chain.
    let (st, audit_body) = send_json(
        &app,
        Request::get("/api/v1/signing/audit")
            .header(header::AUTHORIZATION, &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{audit_body}");
    assert_eq!(audit_body["chain_verification"]["valid"], true);

    // 8. Preview trust rule for the cert.
    let (st, trust_body) = send_json(
        &app,
        Request::post("/api/v1/signing/trust-rules/preview")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "cert_id": cert_id,
                    "product_name": "Widget Engine",
                    "original_filename": "widget.ps1",
                    "min_version": "1.0.0.0",
                    "scope_groups": ["ring:prod"]
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{trust_body}");
    assert_eq!(trust_body["os_native_rule"]["kind"], "file_publisher");

    // 9. TSA timestamp endpoint returns verifiable token.
    let (st, ts_body) = send_json(
        &app,
        Request::post("/api/v1/signing/tsa/timestamp")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "message_imprint_hex": post_hash,
                    "hash_algorithm": "sha256",
                    "nonce": 777
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ts_body}");
    assert_eq!(ts_body["nonce"], 777);

    // 10. Revoke cert with revoked_after and fetch updated CRL.
    let (st, rev_body) = send_json(
        &app,
        Request::post(format!("/api/v1/signing/certs/{cert_id}/revoke"))
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "reason": "key_compromise",
                    "revoked_after_secs": 1_800_000_000i64
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_body}");
    assert_eq!(rev_body["certificate"]["status"], "revoked");

    let (st, crl_body) = send_json(
        &app,
        Request::get("/api/v1/signing/crl")
            .header(header::AUTHORIZATION, &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{crl_body}");
    assert_eq!(crl_body["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn msix_publisher_requires_exact_cn_rdn_equality() {
    let (svc, _) = setup_hsm_service();
    let cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Store App".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "apps@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();
    let cn = cert.subject_cn.clone();
    let submit = |pub_str: &str, ts: i64| {
        svc.submit_signing_job(
            TENANT,
            machine_requester("ci-msix", "release-ci", "org/store-app"),
            SubmitSigningJobRequest {
                signing_cert_id: cert.id.clone(),
                format: SigningFormat::Msix,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"PK\x03\x04msix"),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    msix_publisher: Some(pub_str.to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: false,
                external_tsa_url: None,
            },
            ts,
        )
    };

    // Exact CN= RDN variants (and X.500 2.5.4.3 OID) succeed.
    assert!(submit(&format!("CN={cn}"), BASE_TIME + 1).is_ok());
    assert!(submit(&format!("CN={cn}, O=Acme Corp, C=AU"), BASE_TIME + 2).is_ok());
    assert!(submit(&format!("O=Acme Corp, CN=\"{cn}\""), BASE_TIME + 3).is_ok());
    assert!(submit(&format!("2.5.4.3={cn}"), BASE_TIME + 4).is_ok());
    assert!(submit(&cn, BASE_TIME + 5).is_ok());

    // Substring spoofing, O= masquerading, duplicate CN=/2.5.4.3, multi-valued RDNs (`+`),
    // embedded quotes, and unescaped `=` are DENIED.
    for bad in [
        format!("CN=Evil {cn}"),
        format!("CN={cn} Evil"),
        format!("O={cn}, CN=Evil Signer"),
        format!("CN={cn}, CN=Evil Signer"),
        format!("CN={cn}+OU=Evil"),
        format!("O=Acme+CN=Attacker, CN={cn}"),
        format!("2.5.4.3=Evil, CN={cn}"),
        format!("OID.2.5.4.3=Evil, CN={cn}"),
        format!("O=\"a\"\"b\", CN={cn}"),
        format!("O=a=b, CN={cn}"),
        format!("OU={cn}"),
    ] {
        assert!(
            matches!(
                submit(&bad, BASE_TIME + 10),
                Err(SigningError::PolicyDenied(_))
            ),
            "expected MSIX publisher '{bad}' to be denied"
        );
    }
}

#[tokio::test]
async fn http_two_person_approval_requires_mfa_even_when_not_release_tier() {
    use crate::mgmt::auth::{CSRF_HEADER_NAME, TotpAlgorithm, base32_decode, hotp_code};
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

    let state = MgmtState::for_tests();
    let admin = issue_bearer(&state, vec!["admin:all"]);
    let approver_bearer = issue_bearer(&state, vec!["policy.approve_change"]);

    // Human second approver with TOTP MFA.
    let approver_user = state
        .auth
        .create_user(
            state.next_id(),
            state.root_tenant_id.to_string(),
            "non-release-approver".to_owned(),
            "approver2@acme.example".to_owned(),
            "Approver Two".to_owned(),
            "palisade-non-release-approver-passphrase-2026",
            false,
            false,
        )
        .unwrap();
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: approver_user.id.clone(),
                role_id: "Super Admin".to_owned(),
                scope: RoleScope {
                    tenant_id: state.root_tenant_id.to_string(),
                    scope_kind: ScopeKind::TenantAndDescendants,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();
    let enrol = state
        .auth
        .enrol_totp(
            state.next_id(),
            &approver_user.id,
            "Palisade",
            "Approver TOTP".to_owned(),
            TotpAlgorithm::Sha1,
        )
        .unwrap();
    let secret = base32_decode(&enrol.secret_base32).unwrap();
    let now_u64 = u64::try_from(state.now_secs().max(60)).unwrap();
    let enrol_code = format!(
        "{:06}",
        hotp_code(
            &secret,
            (now_u64 / 30).saturating_sub(1),
            6,
            TotpAlgorithm::Sha1
        )
    );
    state
        .auth
        .verify_totp_enrolment(&approver_user.id, &enrol.factor_id, &enrol_code, now_u64)
        .unwrap();
    let login_code = format!(
        "{:06}",
        hotp_code(&secret, now_u64 / 30, 6, TotpAlgorithm::Sha1)
    );

    let app = crate::mgmt::routes::router(state);

    let (st, _) = send_json(
        &app,
        Request::post("/api/v1/signing/ca")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "organisation": "Acme NonRelease",
                    "algorithm": "rsa_2048",
                    "offline_root_passphrase": "acme-nonrelease-passphrase-2026",
                    "owner": "pki@acme.example"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Issue a cert with require_two_person_approval=true, release_tier=false.
    let (st, cert_body) = send_json(
        &app,
        Request::post("/api/v1/signing/certs")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "profile": "code_signing",
                    "product_or_team": "Internal Tool",
                    "algorithm": "rsa_2048",
                    "owner": "tools@acme.example",
                    "signing_policy": {
                        "release_tier": false,
                        "require_two_person_approval": true
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{cert_body}");
    let cert_id = cert_body["id"].as_str().unwrap().to_owned();

    let (st, job_body) = send_json(
        &app,
        Request::post("/api/v1/signing/jobs")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "signing_cert_id": cert_id,
                    "format": "detached_pkcs7",
                    "input": {
                        "mode": "full_artefact",
                        "payload_b64": B64.encode(b"payload")
                    },
                    "timestamp": false
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{job_body}");
    let job_id = job_body["id"].as_str().unwrap().to_owned();

    // Bearer token without human step-up MFA is refused (403) even though release_tier=false!
    let (st, err_body) = send_json(
        &app,
        Request::post(format!("/api/v1/signing/jobs/{job_id}/approve"))
            .header(header::AUTHORIZATION, &approver_bearer)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err_body}");

    // Human approver with fresh TOTP MFA succeeds (200).
    let login_resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "non-release-approver",
                        "password": "palisade-non-release-approver-passphrase-2026",
                        "totp_code": login_code
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookies: Vec<String> = login_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
        .collect();
    let cookie_hdr = cookies.join("; ");
    let login_bytes = login_resp.into_body().collect().await.unwrap().to_bytes();
    let login_body: Value = serde_json::from_slice(&login_bytes).unwrap();
    let csrf = login_body["csrf_token"].as_str().unwrap().to_owned();

    let (st, ok_body) = send_json(
        &app,
        Request::post(format!("/api/v1/signing/jobs/{job_id}/approve"))
            .header(header::COOKIE, &cookie_hdr)
            .header(CSRF_HEADER_NAME, &csrf)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_body}");
    assert_eq!(ok_body["status"], "signed");
}

#[tokio::test]
async fn service_account_cannot_spoof_workload_repository_or_pipeline_from_metadata() {
    use crate::api_auth::{CredentialBinding, NewApiClient};
    use crate::mgmt::rbac::ScopeKind;

    // 1. Direct service test: MachineWorkload ignores spoofed req.metadata.repository
    //    and req.metadata.pipeline_name.
    let (svc, _) = setup_hsm_service();
    let repo_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Repo Bound".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy {
                    allowed_repositories: vec!["org/trusted".to_owned()],
                    expected_pipelines: vec!["release-ci".to_owned()],
                    ..CertSigningPolicy::default()
                },
                owner: "sec@example.org".to_owned(),
                review_date: None,
            },
            BASE_TIME,
        )
        .unwrap();

    // MachineWorkload bound to evil/repo trying to spoof metadata.repository = org/trusted -> Denied.
    let spoof_repo = svc.submit_signing_job(
        TENANT,
        machine_requester("runner-rogue", "rogue-ci", "evil/repo"),
        SubmitSigningJobRequest {
            signing_cert_id: repo_cert.id.clone(),
            format: SigningFormat::DetachedPkcs7,
            input: SigningInput::FullArtefact {
                payload_b64: B64.encode(b"payload"),
                declared_size_bytes: None,
            },
            digest_algorithm: None,
            metadata: BuildMetadata {
                repository: Some("org/trusted".to_owned()),
                pipeline_name: Some("release-ci".to_owned()),
                ..BuildMetadata::default()
            },
            signed_metadata: SignedMetadataAttributes::default(),
            timestamp: false,
            external_tsa_url: None,
        },
        BASE_TIME + 5,
    );
    assert!(matches!(spoof_repo, Err(SigningError::PolicyDenied(_))));

    // MachineWorkload bound to org/trusted but running in rogue-ci trying to spoof
    // metadata.pipeline_name = release-ci -> still flags OffPipeline anomaly!
    let spoof_pipe = svc
        .submit_signing_job(
            TENANT,
            machine_requester("runner-1", "rogue-ci", "org/trusted"),
            SubmitSigningJobRequest {
                signing_cert_id: repo_cert.id,
                format: SigningFormat::DetachedPkcs7,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"payload"),
                    declared_size_bytes: None,
                },
                digest_algorithm: None,
                metadata: BuildMetadata {
                    pipeline_name: Some("release-ci".to_owned()),
                    ..BuildMetadata::default()
                },
                signed_metadata: SignedMetadataAttributes::default(),
                timestamp: false,
                external_tsa_url: None,
            },
            BASE_TIME + 6,
        )
        .unwrap();
    assert!(
        spoof_pipe
            .anomalies
            .iter()
            .any(|a| a.kind == SigningAnomalyKind::OffPipeline),
        "expected OffPipeline anomaly despite spoofed metadata.pipeline_name"
    );

    // 2. HTTP route test: an API client (ServiceAccount) cannot bypass allowed_repositories
    //    or suppress OffPipeline via untrusted req.metadata.
    let state = MgmtState::for_tests();
    let tenant_id = state.root_tenant_id.to_string();
    let admin = issue_bearer(&state, vec!["admin:all"]);
    let (_, svc_secret, _) = state
        .api_auth
        .create_client(
            &tenant_id,
            true,
            NewApiClient {
                name: "arbitrary-svc-account".to_owned(),
                description: "service account without OIDC repo claim".to_owned(),
                owner_user_id: Some("admin".to_owned()),
                contact: "sec@acme.example".to_owned(),
                aup_accepted: true,
                bindings: vec![CredentialBinding {
                    tenant_id: tenant_id.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    role: None,
                    scopes: vec!["policy.edit_draft".to_owned()],
                }],
                expires_in_days: Some(30),
                inactivity_expiry_days: Some(0),
                allowed_cidrs: vec![],
                cert_thumbprint: None,
                token_ttl_secs: None,
            },
            "admin",
            state.now_secs(),
        )
        .unwrap();
    let svc_bearer = format!("Bearer {}", svc_secret.expose());
    let app = crate::mgmt::routes::router(state);

    // Create CA + two certs: one with allowed_repositories, one with expected_pipelines.
    let (st, _) = send_json(
        &app,
        Request::post("/api/v1/signing/ca")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "organisation": "Acme Spoof Test",
                    "algorithm": "rsa_2048",
                    "offline_root_passphrase": "acme-spoof-root-passphrase-2026",
                    "owner": "pki@acme.example"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, repo_cert_body) = send_json(
        &app,
        Request::post("/api/v1/signing/certs")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "profile": "code_signing",
                    "product_or_team": "Repo Policy App",
                    "algorithm": "rsa_2048",
                    "owner": "sec@acme.example",
                    "signing_policy": {
                        "allowed_repositories": ["org/allowed-repo"]
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{repo_cert_body}");
    let repo_cert_id = repo_cert_body["id"].as_str().unwrap().to_owned();

    let (st, pipe_cert_body) = send_json(
        &app,
        Request::post("/api/v1/signing/certs")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "profile": "code_signing",
                    "product_or_team": "Pipeline Policy App",
                    "algorithm": "rsa_2048",
                    "owner": "sec@acme.example",
                    "signing_policy": {
                        "expected_pipelines": ["release-ci"]
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{pipe_cert_body}");
    let pipe_cert_id = pipe_cert_body["id"].as_str().unwrap().to_owned();

    // ServiceAccount trying to spoof metadata.repository -> 403 Forbidden.
    let (st, denied_body) = send_json(
        &app,
        Request::post("/api/v1/signing/jobs")
            .header(header::AUTHORIZATION, &svc_bearer)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "signing_cert_id": repo_cert_id,
                    "format": "detached_pkcs7",
                    "input": {
                        "mode": "full_artefact",
                        "payload_b64": B64.encode(b"payload")
                    },
                    "metadata": {
                        "repository": "org/allowed-repo",
                        "pipeline_name": "release-ci"
                    },
                    "timestamp": false
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{denied_body}");

    // ServiceAccount trying to suppress OffPipeline via metadata.pipeline_name -> OffPipeline still recorded.
    let (st, pipe_job_body) = send_json(
        &app,
        Request::post("/api/v1/signing/jobs")
            .header(header::AUTHORIZATION, &svc_bearer)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "signing_cert_id": pipe_cert_id,
                    "format": "detached_pkcs7",
                    "input": {
                        "mode": "full_artefact",
                        "payload_b64": B64.encode(b"payload")
                    },
                    "metadata": {
                        "pipeline_name": "release-ci"
                    },
                    "timestamp": false
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{pipe_job_body}");
    let anomalies = pipe_job_body["anomalies"].as_array().unwrap();
    assert!(
        anomalies.iter().any(|a| a["kind"] == "off_pipeline"),
        "expected off_pipeline anomaly, got {anomalies:?}"
    );
}

// ============================================================================
// 8. SSRF-guarded external RFC 3161 TSA client tests
// ============================================================================

#[test]
fn tsa_req_and_resp_roundtrip_verifies_cms_signature_and_fields() {
    let (svc, created) = setup_hsm_service();
    let tsa_cert = created.tsa_cert.as_ref().unwrap();
    let imprint = vec![0xab; 32];
    let imprint_hex = "ab".repeat(32);
    let nonce = 0x0123_4567_89ab_cdef;

    let tsq = build_timestamp_req_der(DigestAlgorithm::Sha256, &imprint, nonce).unwrap();
    let (parsed_alg, parsed_imprint, parsed_nonce) = parse_timestamp_req_der(&tsq).unwrap();
    assert_eq!(parsed_alg, DigestAlgorithm::Sha256);
    assert_eq!(parsed_imprint, imprint);
    assert_eq!(parsed_nonce, Some(nonce));

    // PKIStatus::granted (0) and grantedWithMods (1) must both verify.
    for status in [0u8, 1u8] {
        let tsr = build_rfc3161_timestamp_resp(
            tsa_cert,
            svc.keystore(),
            status,
            DEFAULT_TSA_POLICY_OID,
            DigestAlgorithm::Sha256,
            &imprint,
            777,
            BASE_TIME + 100,
            Some(nonce),
            true,
        )
        .unwrap();

        let tok = parse_and_verify_timestamp_resp(
            &tsr,
            "https://tsa.example.org/rfc3161",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        )
        .unwrap();
        assert_eq!(tok.source, TsaTokenSource::External);
        assert_eq!(
            tok.external_tsa_url.as_deref(),
            Some("https://tsa.example.org/rfc3161")
        );
        assert_eq!(tok.nonce, Some(nonce));
        assert_eq!(tok.serial_number, 777);
        assert_eq!(tok.gen_time_secs, BASE_TIME + 100);
        assert_eq!(tok.tsa_subject_cn, tsa_cert.subject_cn);
        assert!(tok.timestamp_token_der_b64.is_some());
        assert!(tok.fallback_reason.is_none());

        verify_external_timestamp_token(&tok, &imprint_hex, DigestAlgorithm::Sha256, Some(nonce))
            .unwrap();

        // Tampering with signature in the token fails external verification.
        let mut tampered = tok.clone();
        tampered.signature[0] ^= 0xff;
        assert!(matches!(
            verify_external_timestamp_token(
                &tampered,
                &imprint_hex,
                DigestAlgorithm::Sha256,
                Some(nonce),
            ),
            Err(TsaError::VerificationFailed(_))
        ));
    }
}

#[test]
fn tsa_resp_rejects_mismatched_nonce_digest_alg_pki_status_and_missing_eku() {
    let (svc, created) = setup_hsm_service();
    let tsa_cert = created.tsa_cert.as_ref().unwrap();
    let imprint = vec![0x42; 32];
    let other_imprint = vec![0x99; 32];
    let nonce = 12345;

    // 1. Mismatched nonce
    let bad_nonce_tsr = build_rfc3161_timestamp_resp(
        tsa_cert,
        svc.keystore(),
        0,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha256,
        &imprint,
        1,
        BASE_TIME + 10,
        Some(nonce + 1),
        true,
    )
    .unwrap();
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &bad_nonce_tsr,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::VerificationFailed(_))
    ));

    // 2. Missing nonce
    let missing_nonce_tsr = build_rfc3161_timestamp_resp(
        tsa_cert,
        svc.keystore(),
        0,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha256,
        &imprint,
        2,
        BASE_TIME + 10,
        None,
        true,
    )
    .unwrap();
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &missing_nonce_tsr,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::VerificationFailed(_))
    ));

    // 3. Mismatched digest
    let bad_digest_tsr = build_rfc3161_timestamp_resp(
        tsa_cert,
        svc.keystore(),
        0,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha256,
        &other_imprint,
        3,
        BASE_TIME + 10,
        Some(nonce),
        true,
    )
    .unwrap();
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &bad_digest_tsr,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::VerificationFailed(_))
    ));

    // 4. Mismatched hash algorithm (SHA-384 response for SHA-256 request)
    let sha384_imprint = vec![0x42; 48];
    let wrong_alg_tsr = build_rfc3161_timestamp_resp(
        tsa_cert,
        svc.keystore(),
        0,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha384,
        &sha384_imprint,
        4,
        BASE_TIME + 10,
        Some(nonce),
        true,
    )
    .unwrap();
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &wrong_alg_tsr,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::VerificationFailed(_))
    ));

    // 5. PKIStatus::rejection (2)
    let rejected_tsr = build_rfc3161_timestamp_resp(
        tsa_cert,
        svc.keystore(),
        2,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha256,
        &imprint,
        5,
        BASE_TIME + 10,
        Some(nonce),
        true,
    )
    .unwrap();
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &rejected_tsr,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::ExternalTsaFailed(_))
    ));

    // 6. Embedded cert lacking id-kp-timeStamping EKU (using a code-signing cert)
    let code_cert = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "NotATsa".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "sec@acme.example".to_owned(),
                review_date: None,
            },
            BASE_TIME + 5,
        )
        .unwrap();
    let bad_eku_tsr = build_rfc3161_timestamp_resp(
        &code_cert,
        svc.keystore(),
        0,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha256,
        &imprint,
        6,
        BASE_TIME + 10,
        Some(nonce),
        true,
    )
    .unwrap();
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &bad_eku_tsr,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::VerificationFailed(_))
    ));

    // 7. Trailing DER bytes rejected
    let mut with_trailing = build_rfc3161_timestamp_resp(
        tsa_cert,
        svc.keystore(),
        0,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha256,
        &imprint,
        7,
        BASE_TIME + 10,
        Some(nonce),
        true,
    )
    .unwrap();
    with_trailing.push(0x00);
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &with_trailing,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::VerificationFailed(_))
    ));

    // 8. Omitted signer certificate (embed_cert = false) must fail closed
    let omitted_cert_tsr = build_rfc3161_timestamp_resp(
        tsa_cert,
        svc.keystore(),
        0,
        DEFAULT_TSA_POLICY_OID,
        DigestAlgorithm::Sha256,
        &imprint,
        8,
        BASE_TIME + 10,
        Some(nonce),
        false,
    )
    .unwrap();
    assert!(matches!(
        parse_and_verify_timestamp_resp(
            &omitted_cert_tsr,
            "https://tsa.example.org/ts",
            &imprint,
            DigestAlgorithm::Sha256,
            nonce,
        ),
        Err(TsaError::VerificationFailed(m)) if m.contains("omitted signer certificate")
    ));
}

#[tokio::test]
async fn tsa_external_ssrf_blocks_private_loopback_metadata_and_dns_rebinding() {
    use crate::notify::egress::tests::StaticResolver;

    let resolver = Arc::new(StaticResolver::with(&[
        ("rebind-meta.example.org", "169.254.169.254"),
        ("rebind-loopback.example.org", "127.0.0.1"),
        ("rebind-rfc1918.example.org", "10.20.30.40"),
        ("rebind-mixed.example.org", "93.184.216.34"),
        ("rebind-mixed.example.org", "192.168.1.5"),
    ]));
    let client = ExternalTsaClient::new().with_resolver(resolver);
    let req = TimestampRequest {
        message_imprint_hex: "aa".repeat(32),
        hash_algorithm: DigestAlgorithm::Sha256,
        nonce: Some(42),
        external_tsa_url: None,
    };

    for blocked_url in [
        "https://127.0.0.1/ts",
        "https://[::1]/ts",
        "https://10.0.0.5/ts",
        "https://172.16.0.1/ts",
        "https://192.168.1.1/ts",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fd00:ec2::254]/ts",
        "https://[::ffff:127.0.0.1]/ts",
        "https://localhost/ts",
        "https://tsa.local/ts",
        "https://tsa.internal/ts",
        "https://rebind-meta.example.org/ts",
        "https://rebind-loopback.example.org/ts",
        "https://rebind-rfc1918.example.org/ts",
        "https://rebind-mixed.example.org/ts",
    ] {
        let err = client
            .request_timestamp(blocked_url, &req)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TsaError::SsrfBlocked(_)),
            "expected SsrfBlocked for {blocked_url}, got {err:?}"
        );
    }

    // Plain HTTP is refused as InvalidExternalUrl.
    assert!(matches!(
        client
            .request_timestamp("http://tsa.example.org/ts", &req)
            .await,
        Err(TsaError::InvalidExternalUrl(_))
    ));

    // Even when fallback_to_internal is enabled, SSRF blocks MUST fail closed (no fallback).
    let (base_svc, _) = setup_hsm_service();
    let rebind_resolver = Arc::new(StaticResolver::with(&[(
        "tsa.example.org",
        "169.254.169.254",
    )]));
    let svc =
        base_svc.with_external_tsa_client(ExternalTsaClient::new().with_resolver(rebind_resolver));
    svc.set_tsa_config(
        TENANT,
        TsaConfig::External {
            url: "https://tsa.example.org/rfc3161".to_owned(),
            fallback_to_internal: true,
        },
    )
    .unwrap();
    let err = svc
        .issue_timestamp_async(TENANT, &req, BASE_TIME + 20)
        .await
        .unwrap_err();
    assert!(
        matches!(err, TsaError::SsrfBlocked(_)),
        "expected SSRF fail-closed without fallback, got {err:?}"
    );
}

async fn spawn_loopback_http_tsa<F, Fut>(handler: F) -> std::net::SocketAddr
where
    F: Fn(hyper::Request<hyper::body::Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = hyper::Response<http_body_util::Full<hyper::body::Bytes>>>
        + Send
        + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn tsa_external_loopback_tls_roundtrip_and_signing_job() {
    use std::str::FromStr as _;

    use http_body_util::Full;
    use hyper::body::Bytes;
    use palisade_proto::events::{DnsName, Timestamp};
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    use crate::notify::channels::tls_client_config;
    use crate::notify::egress::tests::StaticResolver;
    use crate::webhooks::ssrf::SsrfPolicy;

    // Issue an ephemeral TLS server cert valid right now for `tsa.example.test`.
    let now_ts = jiff::Timestamp::now();
    let now_secs = now_ts.as_second();
    let proto_now = Timestamp::from_unix_micros(now_secs * 1_000_000).unwrap();
    let names = [DnsName::from_str("tsa.example.test").unwrap()];
    let pki = crate::enrol::Authority::generate(proto_now, &names).unwrap();
    let chain: Vec<CertificateDer<'static>> = pki
        .server_chain
        .iter()
        .map(|d| CertificateDer::from(d.clone()))
        .collect();
    let root_der = CertificateDer::from(pki.authority.root_der().to_vec());
    let server_tls = ServerConfig::builder_with_provider(Arc::new(crate::tls::provider(
        crate::config::CryptoProfile::Default,
    )))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        chain,
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key.expose().to_vec())),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));

    // Create a separate TSA signing CA valid at `now_secs` to back the mock external TSA server.
    let external_tsa_svc = SigningCaService::for_tests();
    let ext_created = external_tsa_svc
        .create_managed_ca(
            "ext-tsa",
            CreateManagedCaRequest {
                organisation: "External RFC 3161 TSA".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: Some(DigestAlgorithm::Sha256),
                root_validity_days: Some(365),
                issuing_validity_days: Some(180),
                offline_root_passphrase: "ext-tsa-passphrase-123".to_owned(),
                owner: "tsa-ops@example.org".to_owned(),
                review_date: None,
                issue_tsa_cert: true,
            },
            now_secs - 60,
        )
        .unwrap();
    let ext_tsa_cert = Arc::new(ext_created.tsa_cert.unwrap());
    let ext_tsa_cn = ext_tsa_cert.subject_cn.clone();
    let ext_tsa_ks = Arc::clone(external_tsa_svc.keystore());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_ct = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_ct_srv = Arc::clone(&seen_ct);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let cert = Arc::clone(&ext_tsa_cert);
            let ks = Arc::clone(&ext_tsa_ks);
            let seen = Arc::clone(&seen_ct_srv);
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let cert = Arc::clone(&cert);
                        let ks = Arc::clone(&ks);
                        let seen = Arc::clone(&seen);
                        async move {
                            let ct = req
                                .headers()
                                .get(hyper::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            seen.lock().unwrap().push(ct);
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let (alg, imprint, nonce) = parse_timestamp_req_der(&body).unwrap();
                            assert!(
                                nonce.is_some_and(|n| n != 0),
                                "client must send a fresh non-zero CSPRNG nonce"
                            );
                            let resp_der = build_rfc3161_timestamp_resp(
                                &cert,
                                &ks,
                                0,
                                DEFAULT_TSA_POLICY_OID,
                                alg,
                                &imprint,
                                9001,
                                now_secs,
                                nonce,
                                true,
                            )
                            .unwrap();
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .header(
                                        hyper::header::CONTENT_TYPE,
                                        CONTENT_TYPE_TIMESTAMP_REPLY,
                                    )
                                    .body(Full::new(Bytes::from(resp_der)))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls_stream), svc)
                    .await;
            });
        }
    });

    let client_tls = tls_client_config(false, &[root_der]).unwrap();
    let tsa_client = ExternalTsaClient::new()
        .with_ssrf_policy(SsrfPolicy {
            allow_hosts: vec!["tsa.example.test".to_owned()],
            allow_cidrs: Vec::new(),
        })
        .with_resolver(Arc::new(StaticResolver::with(&[(
            "tsa.example.test",
            "127.0.0.1",
        )])))
        .with_tls_config(client_tls);

    let tsa_url = format!("https://tsa.example.test:{}/rfc3161", addr.port());

    let svc = SigningCaService::for_tests().with_external_tsa_client(tsa_client);
    svc.create_managed_ca(
        TENANT,
        CreateManagedCaRequest {
            organisation: "Acme Corp".to_owned(),
            algorithm: SigningKeyAlgorithm::Rsa2048,
            digest_algorithm: Some(DigestAlgorithm::Sha256),
            root_validity_days: Some(365),
            issuing_validity_days: Some(180),
            offline_root_passphrase: "acme-root-passphrase-123".to_owned(),
            owner: "sec@acme.example".to_owned(),
            review_date: None,
            issue_tsa_cert: true,
        },
        now_secs - 60,
    )
    .unwrap();
    svc.set_tsa_config(
        TENANT,
        TsaConfig::External {
            url: tsa_url.clone(),
            fallback_to_internal: false,
        },
    )
    .unwrap();

    // 1. Direct async timestamp request over real loopback TLS
    let imprint = "cd".repeat(32);
    let token = svc
        .issue_timestamp_async(
            TENANT,
            &TimestampRequest {
                message_imprint_hex: imprint.clone(),
                hash_algorithm: DigestAlgorithm::Sha256,
                nonce: None,
                external_tsa_url: None,
            },
            now_secs,
        )
        .await
        .unwrap();
    assert_eq!(token.source, TsaTokenSource::External);
    assert_eq!(token.external_tsa_url.as_deref(), Some(tsa_url.as_str()));
    assert_eq!(token.tsa_subject_cn, ext_tsa_cn);
    assert!(token.nonce.is_some_and(|n| n != 0));
    assert!(token.timestamp_token_der_b64.is_some());
    svc.verify_timestamp(
        TENANT,
        &token,
        &imprint,
        DigestAlgorithm::Sha256,
        token.nonce,
    )
    .unwrap();

    // 2. End-to-end async signing job timestamped by the real loopback TLS TSA
    let leaf = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "TlsTsaApp".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "eng@acme.example".to_owned(),
                review_date: None,
            },
            now_secs - 10,
        )
        .unwrap();
    let job = svc
        .submit_signing_job_async(
            TENANT,
            machine_requester("ci-1", "release-ci", "acme/app"),
            SubmitSigningJobRequest {
                signing_cert_id: leaf.id,
                format: SigningFormat::DetachedPkcs7,
                input: SigningInput::FullArtefact {
                    payload_b64: B64.encode(b"signed-binary-payload"),
                    declared_size_bytes: None,
                },
                digest_algorithm: Some(DigestAlgorithm::Sha256),
                timestamp: true,
                external_tsa_url: None,
                metadata: BuildMetadata::default(),
                signed_metadata: SignedMetadataAttributes::default(),
            },
            now_secs,
        )
        .await
        .unwrap();
    assert_eq!(job.status, SigningJobStatus::Signed);
    let job_ts = job.output.unwrap().timestamp_token.unwrap();
    assert_eq!(job_ts.source, TsaTokenSource::External);
    assert_eq!(job_ts.external_tsa_url.as_deref(), Some(tsa_url.as_str()));
    assert!(job_ts.timestamp_token_der_b64.is_some());
    svc.verify_timestamp(
        TENANT,
        &job_ts,
        &job_ts.message_imprint_hex,
        DigestAlgorithm::Sha256,
        job_ts.nonce,
    )
    .unwrap();

    // Both requests must have used `application/timestamp-query`.
    let cts = seen_ct.lock().unwrap().clone();
    assert_eq!(cts.len(), 2);
    assert!(cts.iter().all(|ct| ct == CONTENT_TYPE_TIMESTAMP_QUERY));
}

#[tokio::test]
async fn tsa_external_loopback_rejects_5xx_redirect_wrong_ct_oversized_timeout_and_bad_nonce() {
    use std::time::Duration;

    use http_body_util::Full;
    use hyper::body::Bytes;

    use crate::webhooks::ssrf::SsrfPolicy;

    let (svc, created) = setup_hsm_service();
    let tsa_cert = Arc::new(created.tsa_cert.unwrap());
    let ks = Arc::clone(svc.keystore());

    let loopback_client = || {
        ExternalTsaClient::new()
            .with_ssrf_policy(SsrfPolicy {
                allow_cidrs: vec!["127.0.0.1/32".to_owned()],
                allow_hosts: Vec::new(),
            })
            .with_allow_http_for_tests(true)
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(2))
    };

    let req = TimestampRequest {
        message_imprint_hex: "ef".repeat(32),
        hash_algorithm: DigestAlgorithm::Sha256,
        nonce: Some(8888),
        external_tsa_url: None,
    };

    // 1. HTTP 503
    let addr_503 = spawn_loopback_http_tsa(|_req| async {
        hyper::Response::builder()
            .status(503)
            .body(Full::new(Bytes::from_static(b"unavailable")))
            .unwrap()
    })
    .await;
    assert!(matches!(
        loopback_client()
            .request_timestamp(&format!("http://{addr_503}/ts"), &req)
            .await,
        Err(TsaError::ExternalTsaFailed(m)) if m.contains("503")
    ));

    // 2. HTTP 302 redirect (must be refused, never followed)
    let addr_302 = spawn_loopback_http_tsa(|_req| async {
        hyper::Response::builder()
            .status(302)
            .header(hyper::header::LOCATION, "https://169.254.169.254/latest")
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    assert!(matches!(
        loopback_client()
            .request_timestamp(&format!("http://{addr_302}/ts"), &req)
            .await,
        Err(TsaError::ExternalTsaFailed(m)) if m.contains("redirect")
    ));

    // 3. Wrong Content-Type
    let addr_ct = spawn_loopback_http_tsa(|_req| async {
        hyper::Response::builder()
            .status(200)
            .header(hyper::header::CONTENT_TYPE, "text/html")
            .body(Full::new(Bytes::from_static(b"<html>nope</html>")))
            .unwrap()
    })
    .await;
    assert!(matches!(
        loopback_client()
            .request_timestamp(&format!("http://{addr_ct}/ts"), &req)
            .await,
        Err(TsaError::ExternalTsaFailed(m)) if m.contains("Content-Type")
    ));

    // 4a. Oversized response body (> configured cap, with Content-Length)
    let addr_big = spawn_loopback_http_tsa(|_req| async {
        hyper::Response::builder()
            .status(200)
            .header(hyper::header::CONTENT_TYPE, CONTENT_TYPE_TIMESTAMP_REPLY)
            .body(Full::new(Bytes::from(vec![0x30u8; 4096])))
            .unwrap()
    })
    .await;
    assert!(matches!(
        loopback_client()
            .with_max_response_bytes(1024)
            .request_timestamp(&format!("http://{addr_big}/ts"), &req)
            .await,
        Err(TsaError::ExternalTsaFailed(m)) if m.contains("limit")
    ));

    // 4b. Oversized chunked response body (no Content-Length header -> Limited enforces cap)
    let chunked_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunked_addr = chunked_listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        if let Ok((mut s, _)) = chunked_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let chunk = vec![b'A'; 2048];
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {CONTENT_TYPE_TIMESTAMP_REPLY}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                chunk.len()
            );
            let _ = s.write_all(header.as_bytes()).await;
            let _ = s.write_all(&chunk).await;
            let _ = s.write_all(b"\r\n0\r\n\r\n").await;
        }
    });
    assert!(matches!(
        loopback_client()
            .with_max_response_bytes(1024)
            .request_timestamp(&format!("http://{chunked_addr}/ts"), &req)
            .await,
        Err(TsaError::ExternalTsaFailed(m)) if m.contains("limit")
    ));

    // 5. Timeout
    let addr_slow = spawn_loopback_http_tsa(|_req| async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        hyper::Response::builder()
            .status(200)
            .header(hyper::header::CONTENT_TYPE, CONTENT_TYPE_TIMESTAMP_REPLY)
            .body(Full::new(Bytes::from_static(b"late")))
            .unwrap()
    })
    .await;
    assert!(matches!(
        loopback_client()
            .with_timeouts(Duration::from_millis(80), Duration::from_millis(80))
            .request_timestamp(&format!("http://{addr_slow}/ts"), &req)
            .await,
        Err(TsaError::ExternalTsaFailed(m)) if m.contains("timed out")
    ));

    // 6. Mismatched nonce from live loopback TSA
    let cert_bad_nonce = Arc::clone(&tsa_cert);
    let ks_bad_nonce = Arc::clone(&ks);
    let addr_bad_nonce = spawn_loopback_http_tsa(move |req| {
        let cert = Arc::clone(&cert_bad_nonce);
        let ks = Arc::clone(&ks_bad_nonce);
        async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let (alg, imprint, nonce) = parse_timestamp_req_der(&body).unwrap();
            let resp_der = build_rfc3161_timestamp_resp(
                &cert,
                &ks,
                0,
                DEFAULT_TSA_POLICY_OID,
                alg,
                &imprint,
                10,
                BASE_TIME + 50,
                nonce.map(|n| n.wrapping_add(1)),
                true,
            )
            .unwrap();
            hyper::Response::builder()
                .status(200)
                .header(hyper::header::CONTENT_TYPE, CONTENT_TYPE_TIMESTAMP_REPLY)
                .body(Full::new(Bytes::from(resp_der)))
                .unwrap()
        }
    })
    .await;
    assert!(matches!(
        loopback_client()
            .request_timestamp(&format!("http://{addr_bad_nonce}/ts"), &req)
            .await,
        Err(TsaError::VerificationFailed(_))
    ));
}

#[tokio::test]
async fn tsa_external_fallback_semantics_and_no_silent_forging() {
    use std::time::Duration;

    use http_body_util::Full;
    use hyper::body::Bytes;

    use crate::webhooks::ssrf::SsrfPolicy;

    let addr_500 = spawn_loopback_http_tsa(|_req| async {
        hyper::Response::builder()
            .status(500)
            .body(Full::new(Bytes::from_static(b"internal error")))
            .unwrap()
    })
    .await;
    let url = format!("http://{addr_500}/ts");

    let client = ExternalTsaClient::new()
        .with_ssrf_policy(SsrfPolicy {
            allow_cidrs: vec!["127.0.0.1/32".to_owned()],
            allow_hosts: Vec::new(),
        })
        .with_allow_http_for_tests(true)
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));

    let (base_svc, created) = setup_hsm_service();
    let tsa_cert = created.tsa_cert.unwrap();
    let svc = base_svc.with_external_tsa_client(client);

    let req = TimestampRequest {
        message_imprint_hex: "11".repeat(32),
        hash_algorithm: DigestAlgorithm::Sha256,
        nonce: Some(31415),
        external_tsa_url: None,
    };

    // Low-level internal signer refuses external_tsa_url (never silently forges).
    let mut req_with_url = req.clone();
    req_with_url.external_tsa_url = Some("https://tsa.example.org/ts".to_owned());
    assert!(matches!(
        issue_timestamp_token(&tsa_cert, svc.keystore(), &req_with_url, 1, BASE_TIME + 50),
        Err(TsaError::ExternalTsaFailed(_))
    ));

    // 1. fallback_to_internal = false: fails cleanly on both async and sync paths.
    svc.set_tsa_config(
        TENANT,
        TsaConfig::External {
            url: url.clone(),
            fallback_to_internal: false,
        },
    )
    .unwrap();
    assert!(matches!(
        svc.issue_timestamp_async(TENANT, &req, BASE_TIME + 50)
            .await,
        Err(TsaError::ExternalTsaFailed(_))
    ));
    assert!(matches!(
        svc.issue_timestamp(TENANT, &req, BASE_TIME + 50),
        Err(TsaError::ExternalTsaFailed(_))
    ));

    // 2. fallback_to_internal = true: falls back with explicit InternalFallback provenance
    //    and external_tsa_url == None (never claims the external URL signed it).
    svc.set_tsa_config(
        TENANT,
        TsaConfig::External {
            url,
            fallback_to_internal: true,
        },
    )
    .unwrap();
    let fallback_tok = svc
        .issue_timestamp_async(TENANT, &req, BASE_TIME + 50)
        .await
        .unwrap();
    assert_eq!(fallback_tok.source, TsaTokenSource::InternalFallback);
    assert!(fallback_tok.external_tsa_url.is_none());
    assert!(
        fallback_tok
            .fallback_reason
            .as_deref()
            .is_some_and(|r| r.contains("500")),
        "expected fallback_reason mentioning HTTP 500, got {:?}",
        fallback_tok.fallback_reason
    );
    svc.verify_timestamp(
        TENANT,
        &fallback_tok,
        &req.message_imprint_hex,
        DigestAlgorithm::Sha256,
        req.nonce,
    )
    .unwrap();
}

#[tokio::test]
async fn http_tsa_timestamp_route_blocks_ssrf_external_url() {
    let state = MgmtState::for_tests();
    let admin = issue_bearer(&state, vec!["admin:all"]);
    let app = crate::mgmt::routes::router(state);

    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/signing/tsa/timestamp")
            .header(header::AUTHORIZATION, &admin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "message_imprint_hex": "aa".repeat(32),
                    "hash_algorithm": "sha256",
                    "external_tsa_url": "https://169.254.169.254/latest/meta-data/"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

#[tokio::test]
async fn tsa_external_slow_dns_and_mid_flight_cert_revocation_are_handled() {
    use std::net::IpAddr;
    use std::time::Duration;

    use http_body_util::Full;
    use hyper::body::Bytes;

    use crate::notify::BoxFuture;
    use crate::notify::egress::Resolver;
    use crate::webhooks::ssrf::SsrfPolicy;

    // 1. Slow DNS resolver must be bounded by `total_timeout`.
    struct SlowResolver;
    impl Resolver for SlowResolver {
        fn lookup<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(vec!["93.184.216.34".parse().unwrap()])
            })
        }
    }

    let dns_client = ExternalTsaClient::new()
        .with_resolver(Arc::new(SlowResolver))
        .with_timeouts(Duration::from_millis(80), Duration::from_millis(80));
    let ts_req = TimestampRequest {
        message_imprint_hex: "aa".repeat(32),
        hash_algorithm: DigestAlgorithm::Sha256,
        nonce: Some(7),
        external_tsa_url: None,
    };
    assert!(matches!(
        dns_client
            .request_timestamp("https://slow-dns.example.org/ts", &ts_req)
            .await,
        Err(TsaError::ExternalTsaFailed(m)) if m.contains("timed out")
    ));

    // 2. Certificate revoked while `submit_signing_job_async` awaits external TSA must fail closed in Phase 3.
    let (base_svc, created) = setup_hsm_service();
    let tsa_cert = Arc::new(created.tsa_cert.unwrap());
    let ks = Arc::clone(base_svc.keystore());

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    let addr = spawn_loopback_http_tsa(move |req| {
        let cert = Arc::clone(&tsa_cert);
        let ks = Arc::clone(&ks);
        let entered_tx = Arc::clone(&entered_tx);
        let release_rx = Arc::clone(&release_rx);
        async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let (alg, imprint, nonce) = parse_timestamp_req_der(&body).unwrap();
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().await.take() {
                let _ = rx.await;
            }
            let resp_der = build_rfc3161_timestamp_resp(
                &cert,
                &ks,
                0,
                DEFAULT_TSA_POLICY_OID,
                alg,
                &imprint,
                42,
                BASE_TIME + 50,
                nonce,
                true,
            )
            .unwrap();
            hyper::Response::builder()
                .status(200)
                .header(hyper::header::CONTENT_TYPE, CONTENT_TYPE_TIMESTAMP_REPLY)
                .body(Full::new(Bytes::from(resp_der)))
                .unwrap()
        }
    })
    .await;

    let svc = Arc::new(
        base_svc.with_external_tsa_client(
            ExternalTsaClient::new()
                .with_ssrf_policy(SsrfPolicy {
                    allow_cidrs: vec!["127.0.0.1/32".to_owned()],
                    allow_hosts: Vec::new(),
                })
                .with_allow_http_for_tests(true),
        ),
    );
    svc.set_tsa_config(
        TENANT,
        TsaConfig::External {
            url: format!("http://{addr}/ts"),
            fallback_to_internal: false,
        },
    )
    .unwrap();

    let leaf = svc
        .issue_certificate(
            TENANT,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "ToctouApp".to_owned(),
                algorithm: SigningKeyAlgorithm::Rsa2048,
                digest_algorithm: None,
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: "eng@acme.example".to_owned(),
                review_date: None,
            },
            BASE_TIME + 5,
        )
        .unwrap();
    let leaf_id = leaf.id.clone();
    let svc_task = Arc::clone(&svc);
    let submit_handle = tokio::spawn(async move {
        svc_task
            .submit_signing_job_async(
                TENANT,
                machine_requester("ci-toctou", "release-ci", "acme/app"),
                SubmitSigningJobRequest {
                    signing_cert_id: leaf_id,
                    format: SigningFormat::DetachedPkcs7,
                    input: SigningInput::FullArtefact {
                        payload_b64: B64.encode(b"payload"),
                        declared_size_bytes: None,
                    },
                    digest_algorithm: Some(DigestAlgorithm::Sha256),
                    timestamp: true,
                    external_tsa_url: None,
                    metadata: BuildMetadata::default(),
                    signed_metadata: SignedMetadataAttributes::default(),
                },
                BASE_TIME + 50,
            )
            .await
    });

    // Wait until the request is actively awaiting the external TSA, then revoke the cert.
    entered_rx.await.unwrap();
    svc.revoke_certificate(
        TENANT,
        &leaf.id,
        RevocationReason::KeyCompromise,
        None,
        BASE_TIME + 45,
    )
    .unwrap();
    let _ = release_tx.send(());

    let res = submit_handle.await.unwrap();
    assert!(
        matches!(res, Err(SigningError::PolicyDenied(_))),
        "expected PolicyDenied when cert is revoked mid-flight, got {res:?}"
    );
}
