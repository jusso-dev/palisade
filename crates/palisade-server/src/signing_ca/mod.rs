//! Internal code-signing CA, RFC 3161 Timestamp Authority, signing job
//! service, and publisher+product trust rule generator (#166).
//!
//! Modules:
//! - [`kms`]: Pluggable [`KeyStore`] trait (`SoftwareKeyStore` with dev/test
//!   warning banner, non-exportable `HsmKeyStore` and `CloudKmsKeyStore` seams)
//!   supporting RSA-2048/3072/4096 (SHA-256/384) and ECDSA P-256/P-384 (with
//!   OS-native code integrity incompatibility lint warning).
//! - [`ca`]: Palisade-managed CA hierarchy (encrypted offline root export +
//!   online issuing CA), external CA / PKCS#10 CSR import flow, certificate
//!   profiles, stable `CN`/`O` re-key renewals, validity caps, 60/30/7-day
//!   renewal reminders, signed X.509v2 CRLs (24h refresh, 7d `nextUpdate`),
//!   and offline policy bundle revocations with `revoked_after` semantics.
//! - [`tsa`]: Minimal RFC 3161-style Timestamp Authority (EKU
//!   `1.3.6.1.5.5.7.3.8`) plus external TSA URL support.
//! - [`service`]: Multi-format signing service (PE, MSI, PowerShell, WSH,
//!   MSIX, Catalog `.cat`, detached PKCS#7), digest-only mode, 2 GiB upload
//!   cap, non-PE signed metadata attributes, pre-sign policy checks, malware
//!   scanner hook, human MFA vs workload auth, release-tier 2-person approval,
//!   append-only SHA-256 hash-chained audit log, hash-searchable signed
//!   artefact inventory, rate limits, and anomaly detection.
//! - [`trust`]: Publisher+product trust rule generator (Palisade signer rule +
//!   OS-native RSA-only file-publisher/catalog rule) refusing bare internal-CA
//!   rules without explicit opt-in + exception reference.
//! - [`routes`]: REST management API mounted under `/api/v1/signing/...`.

#![forbid(unsafe_code)]

pub mod ca;
pub mod kms;
pub mod routes;
pub mod service;
pub mod trust;
pub mod tsa;

#[cfg(test)]
mod tests;

pub use ca::{
    CRL_NEXT_UPDATE_SECS, CRL_REFRESH_INTERVAL_SECS, CaError, CaMode, CaStatusSummary,
    CertSigningPolicy, CertificateProfile, CertificateRecord, CertificateStatus,
    CreateManagedCaRequest, CsrRecord, DEFAULT_PALISADE_CODE_SIGNING_EKU_OID, ExternalCaImported,
    ImportExternalCaRequest, IssueCertificateRequest, MAX_ISSUING_CA_VALIDITY_DAYS,
    MAX_LEAF_VALIDITY_DAYS, MAX_ROOT_CA_VALIDITY_DAYS, ManagedCaCreated, OID_EKU_CATALOG_SIGNING,
    OID_EKU_CODE_SIGNING, OID_EKU_POLICY_SIGNING, OID_EKU_TIME_STAMPING, PolicyRevocationEntry,
    RENEWAL_REMINDER_DAYS, RenewCertificateRequest, RenewalReminder, RenewalReminderTier,
    RevocationReason, RevocationVerdict, SignedCrl, evaluate_revocation,
};
pub use kms::{
    CloudKmsClient, CloudKmsKeyStore, DigestAlgorithm, EncryptedKeyExport, HsmDriver, HsmKeyStore,
    KeyBackendKind, KeySpec, KeyStore, KmsError, KmsWarning, ManagedKeyInfo, MockCloudKmsClient,
    SOFTWARE_KEYSTORE_WARNING_BANNER, SigningKeyAlgorithm, SimulatedHsmDriver, SoftwareKeyStore,
    WARN_ECDSA_OS_CI_INCOMPATIBLE, WARN_SOFTWARE_KEYSTORE, WarningSeverity, decrypt_key_backup,
    verify_with_spki_der,
};
pub use service::{
    BuildMetadata, CatalogFileEntry, MAX_HUMAN_MFA_CACHE_SECS, MAX_UPLOAD_BYTES,
    MalwareScanRequest, MalwareScanVerdict, MalwareScanner, NoOpMalwareScanner,
    SIGNING_AUDIT_GENESIS_HASH, SignedArtefactRecord, SignedMetadataAttributes, SigningAnomaly,
    SigningAnomalyKind, SigningAuditEntry, SigningAuditVerification, SigningCaService,
    SigningError, SigningFormat, SigningInput, SigningJobRecord, SigningJobStatus,
    SigningRateAndAnomalyConfig, SigningRequester, SubmitSigningJobRequest, verify_audit_entries,
};
pub use trust::{
    OsNativeRule, OsNativeRuleKind, PalisadeSignerRule, TrustRuleError, TrustRuleProposal,
    TrustRuleRequest, WARN_BARE_INTERNAL_CA_RULE, WARN_OS_ROOT_DISTRIBUTION_OPT_IN,
    generate_trust_rule,
};
pub use tsa::{
    CONTENT_TYPE_TIMESTAMP_QUERY, CONTENT_TYPE_TIMESTAMP_REPLY, DEFAULT_TSA_CONNECT_TIMEOUT,
    DEFAULT_TSA_POLICY_OID, DEFAULT_TSA_TOTAL_TIMEOUT, ExternalTsaClient, MAX_TSA_RESPONSE_BYTES,
    TimestampRequest, TimestampToken, TsaConfig, TsaError, TsaTokenSource, build_timestamp_req_der,
    issue_internal_fallback_timestamp_token, issue_timestamp_token,
    parse_and_verify_timestamp_resp, validate_external_tsa_url, verify_external_timestamp_token,
    verify_timestamp_token,
};
