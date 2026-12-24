//! Internal code-signing CA hierarchy, certificate issuance, re-key renewal,
//! CSR / external CA import, signed CRLs, and policy-bundle revocations (#166).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::rand::{SecureRandom as _, SystemRandom};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::kms::{
    DigestAlgorithm, EncryptedKeyExport, KeySpec, KeyStore, KmsError, KmsWarning,
    SigningKeyAlgorithm, SoftwareKeyStore, der_bit_string, der_boolean, der_integer,
    der_octet_string, der_oid_str, der_sequence, der_set, der_tlv, der_utf8_string, hex_lower,
    sha256_hex,
};

/// Standard X.509 EKU OID for `id-kp-codeSigning`.
pub const OID_EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
/// Standard X.509 EKU OID for `id-kp-timeStamping` (RFC 3161).
pub const OID_EKU_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
/// Standard OID for signed catalog / CTL usage signing.
pub const OID_EKU_CATALOG_SIGNING: &str = "1.3.6.1.4.1.311.10.3.1";
/// Default Palisade private-enterprise EKU OID for scoping trust to Palisade.
pub const DEFAULT_PALISADE_CODE_SIGNING_EKU_OID: &str = "1.3.6.1.4.1.62472.1.1";
/// Palisade private-enterprise EKU OID for policy signing certificates.
pub const OID_EKU_POLICY_SIGNING: &str = "1.3.6.1.4.1.62472.1.2";

/// Maximum validity for end-entity leaf certificates (1 year = 365 days).
pub const MAX_LEAF_VALIDITY_DAYS: u32 = 365;
/// Maximum validity for issuing CA certificates (5 years = 1,825 days).
pub const MAX_ISSUING_CA_VALIDITY_DAYS: u32 = 5 * 365;
/// Maximum validity for root CA certificates (20 years = 7,300 days).
pub const MAX_ROOT_CA_VALIDITY_DAYS: u32 = 20 * 365;

/// Renewal reminder thresholds in days before certificate expiry.
pub const RENEWAL_REMINDER_DAYS: [i64; 3] = [60, 30, 7];

/// CRL scheduled refresh interval in seconds (24 hours).
pub const CRL_REFRESH_INTERVAL_SECS: i64 = 24 * 3600;
/// CRL `nextUpdate` validity window in seconds (7 days).
pub const CRL_NEXT_UPDATE_SECS: i64 = 7 * 24 * 3600;

/// Maximum RFC 5280 common name length.
pub const MAX_CN_LEN: usize = 64;

const SECS_PER_DAY: i64 = 86_400;

// Signature AlgorithmIdentifier OIDs
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

// X.509 Attribute & Extension OIDs
const OID_COMMON_NAME: &str = "2.5.4.3";
const OID_ORGANIZATION: &str = "2.5.4.10";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_SUBJECT_KEY_ID: &str = "2.5.29.14";
const OID_AUTHORITY_KEY_ID: &str = "2.5.29.35";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_CRL_NUMBER: &str = "2.5.29.20";
const OID_CRL_REASON: &str = "2.5.29.21";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";

/// Operating mode of a tenant's code-signing CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaMode {
    /// Offline root CA (exported encrypted) plus online issuing CA in the key store.
    PalisadeManaged,
    /// Organisation's external PKI chain imported directly or completed via CSR.
    ExternalImported,
}

/// Certificate profile defining EKU OIDs and intended purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateProfile {
    /// Authenticode / script / package code signing (`1.3.6.1.5.5.7.3.3` +
    /// optional Palisade EKU OID).
    CodeSigning,
    /// Policy bundle / PKCS#7 policy signing.
    PolicySigning,
    /// Signed catalog (`.cat`) signing.
    CatalogSigning,
    /// RFC 3161 Timestamp Authority (`1.3.6.1.5.5.7.3.8`, critical EKU).
    TimeStamping,
}

impl CertificateProfile {
    /// Returns the EKU OIDs written into the certificate for this profile.
    #[must_use]
    pub fn eku_oids(self, palisade_eku_oid: Option<&str>) -> Vec<String> {
        match self {
            Self::CodeSigning => {
                let mut oids = vec![OID_EKU_CODE_SIGNING.to_owned()];
                if let Some(oid) = palisade_eku_oid {
                    let trimmed = oid.trim();
                    if !trimmed.is_empty() && trimmed != OID_EKU_CODE_SIGNING {
                        oids.push(trimmed.to_owned());
                    }
                }
                oids
            }
            Self::PolicySigning => vec![
                OID_EKU_POLICY_SIGNING.to_owned(),
                OID_EKU_CODE_SIGNING.to_owned(),
            ],
            Self::CatalogSigning => vec![
                OID_EKU_CODE_SIGNING.to_owned(),
                OID_EKU_CATALOG_SIGNING.to_owned(),
            ],
            Self::TimeStamping => vec![OID_EKU_TIME_STAMPING.to_owned()],
        }
    }

    /// Whether the EKU extension must be marked critical (required by RFC 3161 for TSA).
    #[must_use]
    pub const fn eku_critical(self) -> bool {
        matches!(self, Self::TimeStamping)
    }

    /// Stable string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CodeSigning => "code_signing",
            Self::PolicySigning => "policy_signing",
            Self::CatalogSigning => "catalog_signing",
            Self::TimeStamping => "time_stamping",
        }
    }
}

/// Lifecycle state of an issued or imported certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateStatus {
    /// Currently usable for signing and verification.
    Active,
    /// Replaced by a re-keyed renewal certificate.
    Superseded,
    /// Revoked (check `revoked_after_secs` for historical timestamp validity).
    Revoked,
    /// Past its `not_after_secs` expiry timestamp.
    Expired,
}

/// RFC 5280 §5.3.1 revocation reasons supported by Palisade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    /// Private key compromise.
    KeyCompromise,
    /// CA key compromise.
    CaCompromise,
    /// Superseded by a newer certificate.
    Superseded,
    /// No longer used for signing.
    CessationOfOperation,
}

impl RevocationReason {
    /// RFC 5280 `CRLReason` enumerated code.
    #[must_use]
    pub const fn rfc5280_code(self) -> u8 {
        match self {
            Self::KeyCompromise => 1,
            Self::CaCompromise => 2,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
        }
    }
}

/// Per-certificate RBAC and pre-sign policy constraints (`sign:<cert_id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CertSigningPolicy {
    /// Explicit principal IDs permitted to sign with this cert (empty means
    /// any caller holding the signing API permission).
    pub allowed_principals: Vec<String>,
    /// Allowed `ProductName` values; every signing job's product must match.
    pub allowed_products: Vec<String>,
    /// Allowed artefact formats (empty allows all formats permitted by profile).
    pub allowed_formats: Vec<String>,
    /// Allowed source repositories (empty allows any repository).
    pub allowed_repositories: Vec<String>,
    /// Expected CI pipeline names; jobs outside these raise an off-pipeline anomaly.
    pub expected_pipelines: Vec<String>,
    /// Whether this certificate is release-tier (supports two-person approval).
    pub release_tier: bool,
    /// Whether a second distinct approver must approve every job before signing.
    pub require_two_person_approval: bool,
    /// Whether counter-signing an already-signed foreign binary is permitted.
    pub allow_countersign: bool,
    /// Maximum age of human step-up MFA verification in seconds (capped at 3600s = 1h).
    pub max_mfa_age_secs: i64,
}

impl Default for CertSigningPolicy {
    fn default() -> Self {
        Self {
            allowed_principals: Vec::new(),
            allowed_products: Vec::new(),
            allowed_formats: Vec::new(),
            allowed_repositories: Vec::new(),
            expected_pipelines: Vec::new(),
            release_tier: false,
            require_two_person_approval: false,
            allow_countersign: false,
            max_mfa_age_secs: 3600,
        }
    }
}

/// A certificate record managed by the code-signing CA (root, issuing, or leaf).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CertificateRecord {
    /// Unique identifier (`cert-...`).
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Key ID inside the configured [`KeyStore`] (if private key is online).
    pub key_id: Option<String>,
    /// Certificate profile (`None` for root/issuing CA certs).
    pub profile: Option<CertificateProfile>,
    /// Whether this certificate is a CA certificate (`CA:TRUE`).
    pub is_ca: bool,
    /// Subject common name (`CN=<Org> <Product or Team>`).
    pub subject_cn: String,
    /// Subject organisation (`O=<Org>`).
    pub subject_org: String,
    /// Product or team suffix used to build `subject_cn`.
    pub product_or_team: String,
    /// Issuer common name.
    pub issuer_cn: String,
    /// Issuer organisation.
    pub issuer_org: String,
    /// Uppercase/lowercase hex serial number.
    pub serial_hex: String,
    /// Key algorithm.
    pub algorithm: SigningKeyAlgorithm,
    /// Digest algorithm used to sign this certificate.
    pub digest_algorithm: DigestAlgorithm,
    /// EKU OIDs embedded in this certificate.
    pub eku_oids: Vec<String>,
    /// Validity start (Unix seconds).
    pub not_before_secs: i64,
    /// Validity end (Unix seconds).
    pub not_after_secs: i64,
    /// DER-encoded `SubjectPublicKeyInfo`.
    pub spki_der: Vec<u8>,
    /// Lowercase hex SHA-256 of `spki_der`.
    pub spki_sha256: String,
    /// DER-encoded X.509v3 certificate.
    pub cert_der: Vec<u8>,
    /// Base64-encoded DER certificate for API convenience.
    pub cert_der_b64: String,
    /// Lowercase hex SHA-256 thumbprint of `cert_der`.
    pub thumbprint_sha256: String,
    /// Current lifecycle status.
    pub status: CertificateStatus,
    /// Previous certificate ID if created via re-key renewal.
    pub supersedes_cert_id: Option<String>,
    /// When the certificate was revoked (Unix seconds).
    pub revoked_at_secs: Option<i64>,
    /// Optional `revoked_after` cutoff timestamp (Unix seconds): timestamped
    /// signatures strictly before this cutoff remain trusted.
    pub revoked_after_secs: Option<i64>,
    /// Revocation reason, if revoked.
    pub revocation_reason: Option<RevocationReason>,
    /// Per-certificate signing RBAC and pre-sign policy constraints.
    pub signing_policy: CertSigningPolicy,
    /// Responsible certificate owner (ISM-1582).
    pub owner: String,
    /// Next scheduled review date in ISO-8601 `YYYY-MM-DD` format (ISM-1582).
    pub review_date: Option<String>,
    /// Algorithm/backend lint warnings associated with this certificate.
    pub warnings: Vec<KmsWarning>,
}

/// Request to create a Palisade-managed CA hierarchy (offline root + online issuing CA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CreateManagedCaRequest {
    /// Organisation name (`O=<Org>`).
    pub organisation: String,
    /// Key algorithm for the CA hierarchy (default: RSA-3072).
    #[serde(default)]
    pub algorithm: SigningKeyAlgorithm,
    /// Digest algorithm (default: SHA-256).
    #[serde(default)]
    pub digest_algorithm: Option<DigestAlgorithm>,
    /// Root CA validity in days (default and cap: 20 years = 7,300 days).
    #[serde(default)]
    pub root_validity_days: Option<u32>,
    /// Issuing CA validity in days (default and cap: 5 years = 1,825 days).
    #[serde(default)]
    pub issuing_validity_days: Option<u32>,
    /// Passphrase (>= 12 chars) used to encrypt the offline root private key
    /// export. After signing the issuing CA, the root private key is purged
    /// from online memory.
    pub offline_root_passphrase: String,
    /// Responsible CA owner (ISM-1582).
    pub owner: String,
    /// Scheduled review date (ISM-1582).
    #[serde(default)]
    pub review_date: Option<String>,
    /// Whether to automatically issue an internal RFC 3161 TSA certificate.
    #[serde(default = "default_true")]
    pub issue_tsa_cert: bool,
}

const fn default_true() -> bool {
    true
}

/// Request to import an external CA chain or generate a CSR for an external PKI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportExternalCaRequest {
    /// Organisation name (`O=<Org>`).
    pub organisation: String,
    /// Responsible CA owner (ISM-1582).
    pub owner: String,
    /// Scheduled review date (ISM-1582).
    #[serde(default)]
    pub review_date: Option<String>,
    /// Base64-encoded DER root CA certificate from the external PKI.
    #[serde(default)]
    pub root_cert_der_b64: Option<String>,
    /// Base64-encoded DER issuing CA certificate from the external PKI.
    #[serde(default)]
    pub issuing_cert_der_b64: Option<String>,
    /// If true, generates a new key pair in the [`KeyStore`] and returns a
    /// signed PKCS#10 CSR for submission to the external PKI.
    #[serde(default)]
    pub generate_csr: bool,
    /// Key algorithm when generating a CSR (default: RSA-3072).
    #[serde(default)]
    pub csr_algorithm: SigningKeyAlgorithm,
    /// Product or team label for the CSR subject CN (default: `"Issuing CA"`).
    #[serde(default)]
    pub csr_subject_suffix: Option<String>,
}

/// A pending PKCS#10 Certificate Signing Request generated for an external PKI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CsrRecord {
    /// Unique CSR identifier.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Key ID inside the [`KeyStore`] whose private key signed the CSR.
    pub key_id: String,
    /// Subject common name (`CN=<Org> <Suffix>`).
    pub subject_cn: String,
    /// Subject organisation (`O=<Org>`).
    pub subject_org: String,
    /// Key algorithm.
    pub algorithm: SigningKeyAlgorithm,
    /// DER-encoded PKCS#10 `CertificationRequest`.
    pub csr_der: Vec<u8>,
    /// Base64-encoded DER CSR.
    pub csr_der_b64: String,
    /// SHA-256 of the CSR's SPKI.
    pub spki_sha256: String,
    /// Creation timestamp (Unix seconds).
    pub created_at_secs: i64,
    /// Whether this CSR has been completed with an imported signed certificate.
    pub completed: bool,
}

/// Request to issue an end-entity certificate from the active issuing CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IssueCertificateRequest {
    /// Certificate profile (`code_signing`, `policy_signing`, `catalog_signing`, `time_stamping`).
    pub profile: CertificateProfile,
    /// Product or team name appended to `<Org>` to form `CN=<Org> <Product or Team>`.
    pub product_or_team: String,
    /// Key algorithm (default: RSA-3072).
    #[serde(default)]
    pub algorithm: SigningKeyAlgorithm,
    /// Digest algorithm (default: SHA-256, or SHA-384 for ECDSA P-384).
    #[serde(default)]
    pub digest_algorithm: Option<DigestAlgorithm>,
    /// Validity in days (default: 365; capped at 365).
    #[serde(default)]
    pub validity_days: Option<u32>,
    /// Optional Palisade-specific EKU OID to add alongside `id-kp-codeSigning`.
    /// Set to `Some(DEFAULT_PALISADE_CODE_SIGNING_EKU_OID)` to scope trust to Palisade.
    #[serde(default)]
    pub palisade_eku_oid: Option<String>,
    /// Per-certificate RBAC and pre-sign policy constraints.
    #[serde(default)]
    pub signing_policy: CertSigningPolicy,
    /// Certificate owner (ISM-1582).
    pub owner: String,
    /// Scheduled review date (ISM-1582).
    #[serde(default)]
    pub review_date: Option<String>,
}

/// Request to renew a certificate via re-keying (new key pair, stable CN/O).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RenewCertificateRequest {
    /// Validity in days for the renewed leaf (default: 365; capped at 365).
    pub validity_days: Option<u32>,
    /// Optional algorithm override on renewal (defaults to existing cert's algorithm).
    pub algorithm: Option<SigningKeyAlgorithm>,
    /// Optional updated review date.
    pub review_date: Option<String>,
}

/// Renewal reminder urgency tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RenewalReminderTier {
    /// Expires within 60 days.
    Days60,
    /// Expires within 30 days.
    Days30,
    /// Expires within 7 days.
    Days7,
    /// Already expired.
    Expired,
}

/// A renewal reminder for an expiring or expired certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RenewalReminder {
    /// Certificate ID.
    pub cert_id: String,
    /// Subject common name.
    pub subject_cn: String,
    /// Certificate profile (`None` for issuing/root CA).
    pub profile: Option<CertificateProfile>,
    /// Urgency tier (60d / 30d / 7d / expired).
    pub tier: RenewalReminderTier,
    /// Whole days remaining (negative if expired).
    pub days_remaining: i64,
    /// Expiry Unix timestamp.
    pub not_after_secs: i64,
    /// Certificate owner (ISM-1582).
    pub owner: String,
    /// Review date (ISM-1582).
    pub review_date: Option<String>,
}

/// One revoked certificate entry inside a signed CRL and policy bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyRevocationEntry {
    /// Certificate ID.
    pub cert_id: String,
    /// Serial number (hex).
    pub serial_hex: String,
    /// SPKI SHA-256 fingerprint.
    pub spki_sha256: String,
    /// Certificate thumbprint SHA-256.
    pub thumbprint_sha256: String,
    /// Subject common name.
    pub subject_cn: String,
    /// When the revocation was recorded (Unix seconds).
    pub revoked_at_secs: i64,
    /// Optional timestamp cutoff: builds timestamped strictly before this
    /// cutoff remain trusted; builds at or after (or untimestamped) are blocked.
    pub revoked_after_secs: Option<i64>,
    /// RFC 5280 revocation reason.
    pub reason: RevocationReason,
}

/// Outcome of evaluating a certificate's revocation state for a signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "verdict")]
pub enum RevocationVerdict {
    /// Certificate is not revoked.
    Valid,
    /// Certificate is revoked with `revoked_after = T`, and the signature
    /// carries a verified timestamp strictly before `T`.
    ValidBeforeCutoff {
        /// Cutoff timestamp (Unix seconds).
        revoked_after_secs: i64,
    },
    /// Signature is distrusted because the certificate is revoked.
    Distrusted {
        /// When the certificate was revoked (Unix seconds).
        revoked_at_secs: i64,
        /// Optional `revoked_after` cutoff (Unix seconds).
        revoked_after_secs: Option<i64>,
        /// Revocation reason.
        reason: RevocationReason,
    },
}

/// Signed X.509v2 Certificate Revocation List plus offline policy-bundle entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignedCrl {
    /// Monotonically increasing CRL number.
    pub crl_number: u64,
    /// Issuer common name.
    pub issuer_cn: String,
    /// Issuer organisation.
    pub issuer_org: String,
    /// `thisUpdate` timestamp (Unix seconds).
    pub this_update_secs: i64,
    /// `nextUpdate` timestamp (Unix seconds; `this_update + 7 days`).
    pub next_update_secs: i64,
    /// Scheduled refresh deadline (`this_update + 24 hours`).
    pub refresh_after_secs: i64,
    /// DER-encoded signed X.509v2 CRL.
    pub crl_der: Vec<u8>,
    /// Base64-encoded DER CRL.
    pub crl_der_b64: String,
    /// Revoked certificate entries (also distributed in offline policy bundles).
    pub entries: Vec<PolicyRevocationEntry>,
}

impl SignedCrl {
    /// Returns `true` when the 24-hour CRL refresh cadence has elapsed.
    #[must_use]
    pub const fn is_refresh_due(&self, now_secs: i64) -> bool {
        now_secs >= self.refresh_after_secs
    }
}

/// Result of creating a Palisade-managed CA hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedCaCreated {
    /// Operating mode (`palisade_managed`).
    pub mode: CaMode,
    /// Organisation name.
    pub organisation: String,
    /// Self-signed offline root CA certificate.
    pub root_cert: CertificateRecord,
    /// Password-encrypted offline root private key export (returned once).
    pub offline_root_export: EncryptedKeyExport,
    /// Whether the root private key was purged from online key storage.
    pub root_key_purged_online: bool,
    /// Online issuing CA certificate backed by the configured [`KeyStore`].
    pub issuing_cert: CertificateRecord,
    /// Optional internal RFC 3161 TSA certificate issued automatically.
    pub tsa_cert: Option<CertificateRecord>,
    /// Initial signed empty CRL.
    pub initial_crl: SignedCrl,
    /// Active key-store / algorithm lint warnings.
    pub warnings: Vec<KmsWarning>,
}

/// Result of importing an external CA chain or initiating a CSR flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExternalCaImported {
    /// Operating mode (`external_imported`).
    pub mode: CaMode,
    /// Organisation name.
    pub organisation: String,
    /// Imported root CA certificate, if supplied.
    pub root_cert: Option<CertificateRecord>,
    /// Imported issuing CA certificate, if supplied.
    pub issuing_cert: Option<CertificateRecord>,
    /// Generated PKCS#10 CSR, if requested.
    pub csr: Option<CsrRecord>,
    /// Active warnings.
    pub warnings: Vec<KmsWarning>,
}

/// Summary of a tenant's code-signing CA state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaStatusSummary {
    /// Whether a CA has been configured for this tenant.
    pub configured: bool,
    /// Operating mode, if configured.
    pub mode: Option<CaMode>,
    /// Organisation name, if configured.
    pub organisation: Option<String>,
    /// Key backend kind (`software`, `pkcs11_hsm`, `cloud_kms`, `tpm`).
    pub backend: String,
    /// Whether the backend allows key export.
    pub backend_exportable: bool,
    /// Root CA certificate, if present.
    pub root_cert: Option<CertificateRecord>,
    /// Active issuing CA certificate, if present.
    pub issuing_cert: Option<CertificateRecord>,
    /// Active internal TSA certificate, if present.
    pub tsa_cert: Option<CertificateRecord>,
    /// Pending CSRs awaiting external PKI signature.
    pub pending_csrs: Vec<CsrRecord>,
    /// Count of issued/imported leaf certificates.
    pub total_certificates: usize,
    /// Count of revoked certificates.
    pub revoked_certificates: usize,
    /// Current CRL number, if a CRL has been published.
    pub crl_number: Option<u64>,
    /// Whether a CRL refresh is due (24h cadence).
    pub crl_refresh_due: bool,
    /// Active renewal reminders (60/30/7 days or expired).
    pub renewal_reminders: Vec<RenewalReminder>,
    /// Active key-store / algorithm lint warnings.
    pub warnings: Vec<KmsWarning>,
}

/// Tenant-scoped CA state stored inside the signing CA engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantCaState {
    /// Operating mode.
    pub mode: CaMode,
    /// Organisation name (`O=<Org>`).
    pub organisation: String,
    /// Offline or imported root CA certificate.
    pub root_cert: Option<CertificateRecord>,
    /// Online or imported issuing CA certificate.
    pub issuing_cert: Option<CertificateRecord>,
    /// Active internal TSA certificate.
    pub tsa_cert_id: Option<String>,
    /// All issued/imported end-entity certificates keyed by certificate ID.
    pub certs: BTreeMap<String, CertificateRecord>,
    /// Pending or completed CSRs keyed by CSR ID.
    pub csrs: BTreeMap<String, CsrRecord>,
    /// Current signed CRL.
    pub crl: Option<SignedCrl>,
    /// Monotonically increasing CRL number.
    pub crl_number: u64,
}

/// Errors returned by CA operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaError {
    /// Tenant has no configured CA yet.
    CaNotConfigured,
    /// Tenant already has a configured CA.
    CaAlreadyConfigured,
    /// Certificate was not found in the tenant.
    CertificateNotFound(String),
    /// CSR was not found in the tenant.
    CsrNotFound(String),
    /// Requested validity exceeds the tier cap (1y leaf, 5y issuing, 20y root).
    ValidityExceedsCap {
        /// Tier label (`leaf`, `issuing_ca`, or `root_ca`).
        tier: &'static str,
        /// Requested days.
        requested_days: u32,
        /// Maximum allowed days.
        max_days: u32,
    },
    /// Invalid subject naming or request field.
    InvalidInput(String),
    /// Certificate cannot be renewed or revoked in its current state.
    InvalidState(String),
    /// Underlying key store or cryptographic failure.
    Kms(KmsError),
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaNotConfigured => {
                f.write_str("no code-signing CA is configured for this tenant")
            }
            Self::CaAlreadyConfigured => {
                f.write_str("a code-signing CA is already configured for this tenant")
            }
            Self::CertificateNotFound(id) => write!(f, "certificate not found: {id}"),
            Self::CsrNotFound(id) => write!(f, "CSR not found: {id}"),
            Self::ValidityExceedsCap {
                tier,
                requested_days,
                max_days,
            } => write!(
                f,
                "{tier} validity of {requested_days} days exceeds maximum cap of {max_days} days"
            ),
            Self::InvalidInput(msg) => write!(f, "invalid CA input: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid certificate state: {msg}"),
            Self::Kms(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for CaError {}

impl From<KmsError> for CaError {
    fn from(value: KmsError) -> Self {
        Self::Kms(value)
    }
}

// ============================================================================
// Core CA operations
// ============================================================================

/// Builds and validates the stable subject `CN=<Org> <Product or Team>` and `O=<Org>`.
pub fn build_subject_cn(org: &str, product_or_team: &str) -> Result<(String, String), CaError> {
    let org = org.trim();
    let suffix = product_or_team.trim();
    if org.is_empty() {
        return Err(CaError::InvalidInput(
            "organisation name must not be empty".to_owned(),
        ));
    }
    if suffix.is_empty() {
        return Err(CaError::InvalidInput(
            "product_or_team must not be empty".to_owned(),
        ));
    }
    let cn = format!("{org} {suffix}");
    if cn.chars().count() > MAX_CN_LEN {
        return Err(CaError::InvalidInput(format!(
            "subject CN '{cn}' exceeds RFC 5280 limit of {MAX_CN_LEN} characters"
        )));
    }
    Ok((cn, org.to_owned()))
}

/// Evaluates whether a signature made under `cert` is valid or distrusted given
/// an optional verified signature timestamp (`signature_timestamp_secs`).
#[must_use]
pub fn evaluate_revocation(
    cert: &CertificateRecord,
    signature_timestamp_secs: Option<i64>,
) -> RevocationVerdict {
    if cert.status != CertificateStatus::Revoked {
        return RevocationVerdict::Valid;
    }
    let revoked_at_secs = cert.revoked_at_secs.unwrap_or(0);
    let reason = cert
        .revocation_reason
        .unwrap_or(RevocationReason::CessationOfOperation);

    if let Some(cutoff) = cert.revoked_after_secs
        && let Some(ts) = signature_timestamp_secs
        && ts < cutoff
    {
        return RevocationVerdict::ValidBeforeCutoff {
            revoked_after_secs: cutoff,
        };
    }

    RevocationVerdict::Distrusted {
        revoked_at_secs,
        revoked_after_secs: cert.revoked_after_secs,
        reason,
    }
}

/// Computes renewal reminders (60 / 30 / 7 days / expired) for a single certificate.
#[must_use]
pub fn renewal_reminder_for(cert: &CertificateRecord, now_secs: i64) -> Option<RenewalReminder> {
    if matches!(
        cert.status,
        CertificateStatus::Revoked | CertificateStatus::Superseded
    ) {
        return None;
    }
    let remaining_secs = cert.not_after_secs.saturating_sub(now_secs);
    let days_remaining = remaining_secs.div_euclid(SECS_PER_DAY);
    let tier = if remaining_secs <= 0 {
        RenewalReminderTier::Expired
    } else if days_remaining <= RENEWAL_REMINDER_DAYS[2] {
        RenewalReminderTier::Days7
    } else if days_remaining <= RENEWAL_REMINDER_DAYS[1] {
        RenewalReminderTier::Days30
    } else if days_remaining <= RENEWAL_REMINDER_DAYS[0] {
        RenewalReminderTier::Days60
    } else {
        return None;
    };
    Some(RenewalReminder {
        cert_id: cert.id.clone(),
        subject_cn: cert.subject_cn.clone(),
        profile: cert.profile,
        tier,
        days_remaining,
        not_after_secs: cert.not_after_secs,
        owner: cert.owner.clone(),
        review_date: cert.review_date.clone(),
    })
}

/// Creates a Palisade-managed CA hierarchy:
/// 1. Generates an offline root key in an ephemeral software staging store,
///    self-signs the Root CA certificate, signs the online Issuing CA
///    certificate (whose key lives in `keystore`), exports the root private key
///    encrypted with `req.offline_root_passphrase`, and immediately purges the
///    root private key from online memory.
/// 2. Optionally issues an internal RFC 3161 TSA certificate.
/// 3. Publishes the initial signed empty CRL (24h refresh, 7d `nextUpdate`).
pub fn create_managed_ca(
    tenant_id: &str,
    keystore: &Arc<dyn KeyStore>,
    req: CreateManagedCaRequest,
    now_secs: i64,
    fast_kdf_for_tests: bool,
) -> Result<(TenantCaState, ManagedCaCreated), CaError> {
    let root_days = req.root_validity_days.unwrap_or(MAX_ROOT_CA_VALIDITY_DAYS);
    if root_days == 0 || root_days > MAX_ROOT_CA_VALIDITY_DAYS {
        return Err(CaError::ValidityExceedsCap {
            tier: "root_ca",
            requested_days: root_days,
            max_days: MAX_ROOT_CA_VALIDITY_DAYS,
        });
    }
    let issuing_days = req
        .issuing_validity_days
        .unwrap_or(MAX_ISSUING_CA_VALIDITY_DAYS);
    if issuing_days == 0 || issuing_days > MAX_ISSUING_CA_VALIDITY_DAYS {
        return Err(CaError::ValidityExceedsCap {
            tier: "issuing_ca",
            requested_days: issuing_days,
            max_days: MAX_ISSUING_CA_VALIDITY_DAYS,
        });
    }
    if issuing_days > root_days {
        return Err(CaError::InvalidInput(
            "issuing CA validity cannot exceed root CA validity".to_owned(),
        ));
    }
    if req.owner.trim().is_empty() {
        return Err(CaError::InvalidInput(
            "CA owner must not be empty (ISM-1582)".to_owned(),
        ));
    }

    let (root_cn, org) = build_subject_cn(&req.organisation, "Code Signing Root CA")?;
    let (issuing_cn, _) = build_subject_cn(&org, "Code Signing Issuing CA")?;
    let digest_alg = req
        .digest_algorithm
        .unwrap_or_else(|| req.algorithm.default_digest());

    // Ephemeral staging store for generating the offline root key so it can be
    // exported encrypted and immediately purged, even when the online issuing CA
    // resides in a non-exportable HSM or Cloud KMS backend.
    let root_staging = if fast_kdf_for_tests {
        SoftwareKeyStore::for_tests()
    } else {
        SoftwareKeyStore::new()
    };
    let root_key = root_staging.generate_key(
        tenant_id,
        KeySpec {
            label: format!("{org} Offline Root CA"),
            algorithm: req.algorithm,
            exportable: true,
        },
    )?;

    let root_serial = random_serial()?;
    let root_not_after = now_secs.saturating_add(i64::from(root_days) * SECS_PER_DAY);
    let root_der = build_signed_x509_cert(
        &X509CertSpec {
            serial: &root_serial,
            issuer_cn: &root_cn,
            issuer_org: &org,
            issuer_spki_der: &root_key.spki_der,
            subject_cn: &root_cn,
            subject_org: &org,
            subject_spki_der: &root_key.spki_der,
            not_before_secs: now_secs,
            not_after_secs: root_not_after,
            is_ca: true,
            path_len_constraint: Some(1),
            eku_oids: &[],
            eku_critical: false,
            signature_alg: req.algorithm,
            digest_alg,
        },
        |tbs| root_staging.sign(&root_key.key_id, digest_alg, tbs),
    )?;

    // Generate the online issuing CA key in the configured KeyStore (HSM/KMS/Software).
    let issuing_key = keystore.generate_key(
        tenant_id,
        KeySpec {
            label: format!("{org} Online Issuing CA"),
            algorithm: req.algorithm,
            exportable: false,
        },
    )?;

    let issuing_serial = random_serial()?;
    let issuing_not_after = now_secs.saturating_add(i64::from(issuing_days) * SECS_PER_DAY);
    let issuing_der = build_signed_x509_cert(
        &X509CertSpec {
            serial: &issuing_serial,
            issuer_cn: &root_cn,
            issuer_org: &org,
            issuer_spki_der: &root_key.spki_der,
            subject_cn: &issuing_cn,
            subject_org: &org,
            subject_spki_der: &issuing_key.spki_der,
            not_before_secs: now_secs,
            not_after_secs: issuing_not_after,
            is_ca: true,
            path_len_constraint: Some(0),
            eku_oids: &[],
            eku_critical: false,
            signature_alg: req.algorithm,
            digest_alg,
        },
        |tbs| root_staging.sign(&root_key.key_id, digest_alg, tbs),
    )?;

    // Export the offline root key encrypted with Argon2id + AES-256-GCM, then
    // purge it from online memory.
    let offline_root_export =
        root_staging.export_encrypted_key(&root_key.key_id, &req.offline_root_passphrase)?;
    root_staging.delete_key(&root_key.key_id)?;

    let mut warnings = keystore.warnings();
    if let Some(w) = req.algorithm.os_ci_lint_warning() {
        warnings.push(w);
    }

    let root_thumb = sha256_hex(&root_der);
    let root_cert = CertificateRecord {
        id: format!("ca-root-{}", &root_thumb[..12]),
        tenant_id: tenant_id.to_owned(),
        key_id: None, // Offline root key purged from online storage
        profile: None,
        is_ca: true,
        subject_cn: root_cn.clone(),
        subject_org: org.clone(),
        product_or_team: "Code Signing Root CA".to_owned(),
        issuer_cn: root_cn.clone(),
        issuer_org: org.clone(),
        serial_hex: hex_lower(&root_serial),
        algorithm: req.algorithm,
        digest_algorithm: digest_alg,
        eku_oids: Vec::new(),
        not_before_secs: now_secs,
        not_after_secs: root_not_after,
        spki_der: root_key.spki_der,
        spki_sha256: root_key.spki_sha256,
        cert_der_b64: B64.encode(&root_der),
        cert_der: root_der,
        thumbprint_sha256: root_thumb,
        status: CertificateStatus::Active,
        supersedes_cert_id: None,
        revoked_at_secs: None,
        revoked_after_secs: None,
        revocation_reason: None,
        signing_policy: CertSigningPolicy::default(),
        owner: req.owner.trim().to_owned(),
        review_date: req.review_date.clone(),
        warnings: warnings.clone(),
    };

    let issuing_thumb = sha256_hex(&issuing_der);
    let issuing_cert = CertificateRecord {
        id: format!("ca-issuing-{}", &issuing_thumb[..12]),
        tenant_id: tenant_id.to_owned(),
        key_id: Some(issuing_key.key_id),
        profile: None,
        is_ca: true,
        subject_cn: issuing_cn,
        subject_org: org.clone(),
        product_or_team: "Code Signing Issuing CA".to_owned(),
        issuer_cn: root_cn,
        issuer_org: org.clone(),
        serial_hex: hex_lower(&issuing_serial),
        algorithm: req.algorithm,
        digest_algorithm: digest_alg,
        eku_oids: Vec::new(),
        not_before_secs: now_secs,
        not_after_secs: issuing_not_after,
        spki_der: issuing_key.spki_der,
        spki_sha256: issuing_key.spki_sha256,
        cert_der_b64: B64.encode(&issuing_der),
        cert_der: issuing_der,
        thumbprint_sha256: issuing_thumb,
        status: CertificateStatus::Active,
        supersedes_cert_id: None,
        revoked_at_secs: None,
        revoked_after_secs: None,
        revocation_reason: None,
        signing_policy: CertSigningPolicy::default(),
        owner: req.owner.trim().to_owned(),
        review_date: req.review_date.clone(),
        warnings: warnings.clone(),
    };

    let mut state = TenantCaState {
        mode: CaMode::PalisadeManaged,
        organisation: org.clone(),
        root_cert: Some(root_cert.clone()),
        issuing_cert: Some(issuing_cert.clone()),
        tsa_cert_id: None,
        certs: BTreeMap::new(),
        csrs: BTreeMap::new(),
        crl: None,
        crl_number: 0,
    };

    let tsa_cert = if req.issue_tsa_cert {
        let cert = issue_leaf_certificate(
            &mut state,
            keystore,
            IssueCertificateRequest {
                profile: CertificateProfile::TimeStamping,
                product_or_team: "Timestamp Authority".to_owned(),
                algorithm: req.algorithm,
                digest_algorithm: Some(digest_alg),
                validity_days: Some(MAX_LEAF_VALIDITY_DAYS),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy::default(),
                owner: req.owner.trim().to_owned(),
                review_date: req.review_date,
            },
            now_secs,
        )?;
        state.tsa_cert_id = Some(cert.id.clone());
        Some(cert)
    } else {
        None
    };

    let initial_crl = build_signed_crl(&mut state, keystore, now_secs)?;

    let created = ManagedCaCreated {
        mode: CaMode::PalisadeManaged,
        organisation: org,
        root_cert,
        offline_root_export,
        root_key_purged_online: true,
        issuing_cert,
        tsa_cert,
        initial_crl,
        warnings,
    };
    Ok((state, created))
}

/// Imports an external CA chain or generates a PKCS#10 CSR for an external PKI.
pub fn import_external_ca(
    tenant_id: &str,
    keystore: &Arc<dyn KeyStore>,
    req: ImportExternalCaRequest,
    now_secs: i64,
) -> Result<(TenantCaState, ExternalCaImported), CaError> {
    let org = req.organisation.trim();
    if org.is_empty() {
        return Err(CaError::InvalidInput(
            "organisation name must not be empty".to_owned(),
        ));
    }
    if req.owner.trim().is_empty() {
        return Err(CaError::InvalidInput(
            "CA owner must not be empty (ISM-1582)".to_owned(),
        ));
    }
    if req.root_cert_der_b64.is_none() && req.issuing_cert_der_b64.is_none() && !req.generate_csr {
        return Err(CaError::InvalidInput(
            "supply root_cert_der_b64, issuing_cert_der_b64, or set generate_csr=true".to_owned(),
        ));
    }

    let mut warnings = keystore.warnings();
    if req.generate_csr
        && let Some(w) = req.csr_algorithm.os_ci_lint_warning()
    {
        warnings.push(w);
    }

    let root_cert = if let Some(b64) = &req.root_cert_der_b64 {
        let der = B64
            .decode(b64.trim())
            .map_err(|_| CaError::InvalidInput("invalid base64 root_cert_der_b64".to_owned()))?;
        Some(parse_imported_cert(
            tenant_id,
            &der,
            None,
            None,
            true,
            org,
            &req.owner,
            req.review_date.clone(),
        )?)
    } else {
        None
    };

    let issuing_cert = if let Some(b64) = &req.issuing_cert_der_b64 {
        let der = B64
            .decode(b64.trim())
            .map_err(|_| CaError::InvalidInput("invalid base64 issuing_cert_der_b64".to_owned()))?;
        Some(parse_imported_cert(
            tenant_id,
            &der,
            None,
            None,
            true,
            org,
            &req.owner,
            req.review_date.clone(),
        )?)
    } else {
        None
    };

    let mut csrs = BTreeMap::new();
    let csr = if req.generate_csr {
        let suffix = req
            .csr_subject_suffix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Code Signing Issuing CA");
        let (subject_cn, subject_org) = build_subject_cn(org, suffix)?;
        let key = keystore.generate_key(
            tenant_id,
            KeySpec {
                label: format!("CSR {subject_cn}"),
                algorithm: req.csr_algorithm,
                exportable: false,
            },
        )?;
        let digest_alg = req.csr_algorithm.default_digest();
        let csr_der = build_pkcs10_csr(
            &subject_cn,
            &subject_org,
            &key.spki_der,
            req.csr_algorithm,
            digest_alg,
            |cri| keystore.sign(&key.key_id, digest_alg, cri),
        )?;
        let csr_id = format!("csr-{}", &key.spki_sha256[..12]);
        let record = CsrRecord {
            id: csr_id.clone(),
            tenant_id: tenant_id.to_owned(),
            key_id: key.key_id,
            subject_cn,
            subject_org,
            algorithm: req.csr_algorithm,
            csr_der_b64: B64.encode(&csr_der),
            csr_der,
            spki_sha256: key.spki_sha256,
            created_at_secs: now_secs,
            completed: false,
        };
        csrs.insert(csr_id, record.clone());
        Some(record)
    } else {
        None
    };

    let state = TenantCaState {
        mode: CaMode::ExternalImported,
        organisation: org.to_owned(),
        root_cert: root_cert.clone(),
        issuing_cert: issuing_cert.clone(),
        tsa_cert_id: None,
        certs: BTreeMap::new(),
        csrs,
        crl: None,
        crl_number: 0,
    };

    let imported = ExternalCaImported {
        mode: CaMode::ExternalImported,
        organisation: org.to_owned(),
        root_cert,
        issuing_cert,
        csr,
        warnings,
    };
    Ok((state, imported))
}

/// Completes a pending external-PKI CSR by binding the externally signed
/// certificate DER to the locally generated key pair in `keystore`.
#[allow(clippy::too_many_arguments)]
pub fn complete_external_csr(
    state: &mut TenantCaState,
    csr_id: &str,
    signed_cert_der: &[u8],
    is_issuing_ca: bool,
    profile: Option<CertificateProfile>,
    signing_policy: CertSigningPolicy,
    owner: &str,
    review_date: Option<String>,
) -> Result<CertificateRecord, CaError> {
    let csr = state
        .csrs
        .get_mut(csr_id)
        .ok_or_else(|| CaError::CsrNotFound(csr_id.to_owned()))?;
    if csr.completed {
        return Err(CaError::InvalidState(format!(
            "CSR '{csr_id}' has already been completed"
        )));
    }
    let mut cert = parse_imported_cert(
        &csr.tenant_id,
        signed_cert_der,
        Some(csr.key_id.clone()),
        profile,
        is_issuing_ca,
        &state.organisation,
        owner,
        review_date,
    )?;
    if cert.spki_sha256 != csr.spki_sha256 {
        return Err(CaError::InvalidInput(
            "signed certificate public key does not match the CSR key pair".to_owned(),
        ));
    }
    cert.signing_policy = sanitize_signing_policy(signing_policy);
    csr.completed = true;
    if is_issuing_ca {
        state.issuing_cert = Some(cert.clone());
    } else {
        state.certs.insert(cert.id.clone(), cert.clone());
    }
    Ok(cert)
}

/// Issues an end-entity signing certificate from the active online Issuing CA.
pub fn issue_leaf_certificate(
    state: &mut TenantCaState,
    keystore: &Arc<dyn KeyStore>,
    req: IssueCertificateRequest,
    now_secs: i64,
) -> Result<CertificateRecord, CaError> {
    let issuing = state
        .issuing_cert
        .as_ref()
        .ok_or(CaError::CaNotConfigured)?
        .clone();
    let issuing_key_id = issuing.key_id.as_deref().ok_or_else(|| {
        CaError::InvalidState(
            "issuing CA has no online signing key (complete external CSR first)".to_owned(),
        )
    })?;
    if issuing.status != CertificateStatus::Active {
        return Err(CaError::InvalidState(
            "issuing CA certificate is not active".to_owned(),
        ));
    }
    let validity_days = req.validity_days.unwrap_or(MAX_LEAF_VALIDITY_DAYS);
    if validity_days == 0 || validity_days > MAX_LEAF_VALIDITY_DAYS {
        return Err(CaError::ValidityExceedsCap {
            tier: "leaf",
            requested_days: validity_days,
            max_days: MAX_LEAF_VALIDITY_DAYS,
        });
    }
    if req.owner.trim().is_empty() {
        return Err(CaError::InvalidInput(
            "certificate owner must not be empty (ISM-1582)".to_owned(),
        ));
    }

    let (subject_cn, subject_org) = build_subject_cn(&state.organisation, &req.product_or_team)?;
    let requested_not_after = now_secs.saturating_add(i64::from(validity_days) * SECS_PER_DAY);
    let not_after_secs = requested_not_after.min(issuing.not_after_secs);
    if not_after_secs <= now_secs {
        return Err(CaError::InvalidState(
            "issuing CA is expired and cannot issue new certificates".to_owned(),
        ));
    }

    let digest_alg = req
        .digest_algorithm
        .unwrap_or_else(|| issuing.algorithm.default_digest());
    let eku_oids = req.profile.eku_oids(req.palisade_eku_oid.as_deref());

    let leaf_key = keystore.generate_key(
        &issuing.tenant_id,
        KeySpec {
            label: format!("{} ({})", subject_cn, req.profile.as_str()),
            algorithm: req.algorithm,
            exportable: false,
        },
    )?;

    let serial = random_serial()?;
    let cert_der = build_signed_x509_cert(
        &X509CertSpec {
            serial: &serial,
            issuer_cn: &issuing.subject_cn,
            issuer_org: &issuing.subject_org,
            issuer_spki_der: &issuing.spki_der,
            subject_cn: &subject_cn,
            subject_org: &subject_org,
            subject_spki_der: &leaf_key.spki_der,
            not_before_secs: now_secs,
            not_after_secs,
            is_ca: false,
            path_len_constraint: None,
            eku_oids: &eku_oids,
            eku_critical: req.profile.eku_critical(),
            signature_alg: issuing.algorithm,
            digest_alg,
        },
        |tbs| keystore.sign(issuing_key_id, digest_alg, tbs),
    )?;

    let mut warnings = keystore.warnings();
    if let Some(w) = req.algorithm.os_ci_lint_warning() {
        warnings.push(w);
    }

    let thumbprint = sha256_hex(&cert_der);
    let cert_id = format!("cert-{}", &thumbprint[..12]);
    let record = CertificateRecord {
        id: cert_id.clone(),
        tenant_id: issuing.tenant_id,
        key_id: Some(leaf_key.key_id),
        profile: Some(req.profile),
        is_ca: false,
        subject_cn,
        subject_org,
        product_or_team: req.product_or_team.trim().to_owned(),
        issuer_cn: issuing.subject_cn,
        issuer_org: issuing.subject_org,
        serial_hex: hex_lower(&serial),
        algorithm: req.algorithm,
        digest_algorithm: digest_alg,
        eku_oids,
        not_before_secs: now_secs,
        not_after_secs,
        spki_der: leaf_key.spki_der,
        spki_sha256: leaf_key.spki_sha256,
        cert_der_b64: B64.encode(&cert_der),
        cert_der,
        thumbprint_sha256: thumbprint,
        status: CertificateStatus::Active,
        supersedes_cert_id: None,
        revoked_at_secs: None,
        revoked_after_secs: None,
        revocation_reason: None,
        signing_policy: sanitize_signing_policy(req.signing_policy),
        owner: req.owner.trim().to_owned(),
        review_date: req.review_date,
        warnings,
    };

    state.certs.insert(cert_id, record.clone());
    if req.profile == CertificateProfile::TimeStamping {
        state.tsa_cert_id = Some(record.id.clone());
    }
    Ok(record)
}

/// Renews an existing leaf certificate via **re-keying** (always generates a
/// fresh key pair) while preserving the exact `subject_cn` (`CN=<Org> <Product or Team>`)
/// and `subject_org` (`O=<Org>`) so publisher trust rules survive rotation.
pub fn renew_leaf_certificate(
    state: &mut TenantCaState,
    keystore: &Arc<dyn KeyStore>,
    cert_id: &str,
    req: RenewCertificateRequest,
    now_secs: i64,
) -> Result<CertificateRecord, CaError> {
    let existing = state
        .certs
        .get(cert_id)
        .ok_or_else(|| CaError::CertificateNotFound(cert_id.to_owned()))?
        .clone();
    if existing.status == CertificateStatus::Revoked {
        return Err(CaError::InvalidState(
            "revoked certificates cannot be renewed; issue a new certificate instead".to_owned(),
        ));
    }
    let profile = existing.profile.ok_or_else(|| {
        CaError::InvalidState("only end-entity certificates can be renewed via this API".to_owned())
    })?;
    let palisade_eku = existing
        .eku_oids
        .iter()
        .find(|oid| {
            oid.as_str() != OID_EKU_CODE_SIGNING
                && oid.as_str() != OID_EKU_CATALOG_SIGNING
                && oid.as_str() != OID_EKU_POLICY_SIGNING
                && oid.as_str() != OID_EKU_TIME_STAMPING
        })
        .cloned();

    let mut renewed = issue_leaf_certificate(
        state,
        keystore,
        IssueCertificateRequest {
            profile,
            product_or_team: existing.product_or_team.clone(),
            algorithm: req.algorithm.unwrap_or(existing.algorithm),
            digest_algorithm: Some(existing.digest_algorithm),
            validity_days: req.validity_days.or(Some(MAX_LEAF_VALIDITY_DAYS)),
            palisade_eku_oid: palisade_eku,
            signing_policy: existing.signing_policy.clone(),
            owner: existing.owner.clone(),
            review_date: req.review_date.or(existing.review_date.clone()),
        },
        now_secs,
    )?;

    // Preserve exact stable CN and O, and link lineage.
    renewed.subject_cn = existing.subject_cn.clone();
    renewed.subject_org = existing.subject_org.clone();
    renewed.supersedes_cert_id = Some(existing.id.clone());
    state.certs.insert(renewed.id.clone(), renewed.clone());

    if let Some(old) = state.certs.get_mut(cert_id) {
        old.status = CertificateStatus::Superseded;
    }

    Ok(renewed)
}

/// Revokes a certificate with an optional `revoked_after_secs` cutoff timestamp
/// and immediately publishes a refreshed signed CRL + policy revocation entry.
pub fn revoke_certificate(
    state: &mut TenantCaState,
    keystore: &Arc<dyn KeyStore>,
    cert_id: &str,
    reason: RevocationReason,
    revoked_after_secs: Option<i64>,
    now_secs: i64,
) -> Result<(CertificateRecord, SignedCrl, PolicyRevocationEntry), CaError> {
    let cert = state
        .certs
        .get_mut(cert_id)
        .ok_or_else(|| CaError::CertificateNotFound(cert_id.to_owned()))?;
    if cert.status == CertificateStatus::Revoked {
        return Err(CaError::InvalidState(format!(
            "certificate '{cert_id}' is already revoked"
        )));
    }
    cert.status = CertificateStatus::Revoked;
    cert.revoked_at_secs = Some(now_secs);
    cert.revoked_after_secs = revoked_after_secs;
    cert.revocation_reason = Some(reason);
    let updated = cert.clone();

    let policy_entry = PolicyRevocationEntry {
        cert_id: updated.id.clone(),
        serial_hex: updated.serial_hex.clone(),
        spki_sha256: updated.spki_sha256.clone(),
        thumbprint_sha256: updated.thumbprint_sha256.clone(),
        subject_cn: updated.subject_cn.clone(),
        revoked_at_secs: now_secs,
        revoked_after_secs,
        reason,
    };

    let crl = build_signed_crl(state, keystore, now_secs)?;
    Ok((updated, crl, policy_entry))
}

/// Builds and signs an X.509v2 CRL covering all revoked certificates in `state`.
///
/// Uses a 24-hour refresh cadence (`refresh_after_secs = now + 24h`) and a
/// 7-day `nextUpdate` validity window (`next_update_secs = now + 7d`).
pub fn build_signed_crl(
    state: &mut TenantCaState,
    keystore: &Arc<dyn KeyStore>,
    now_secs: i64,
) -> Result<SignedCrl, CaError> {
    let issuing = state
        .issuing_cert
        .as_ref()
        .ok_or(CaError::CaNotConfigured)?;
    let issuing_key_id = issuing.key_id.as_deref().ok_or_else(|| {
        CaError::InvalidState("issuing CA has no online key to sign CRL".to_owned())
    })?;

    state.crl_number = state.crl_number.saturating_add(1);
    let crl_number = state.crl_number;
    let this_update_secs = now_secs;
    let next_update_secs = now_secs.saturating_add(CRL_NEXT_UPDATE_SECS);
    let refresh_after_secs = now_secs.saturating_add(CRL_REFRESH_INTERVAL_SECS);

    let entries: Vec<PolicyRevocationEntry> = state
        .certs
        .values()
        .filter(|c| c.status == CertificateStatus::Revoked)
        .map(|c| PolicyRevocationEntry {
            cert_id: c.id.clone(),
            serial_hex: c.serial_hex.clone(),
            spki_sha256: c.spki_sha256.clone(),
            thumbprint_sha256: c.thumbprint_sha256.clone(),
            subject_cn: c.subject_cn.clone(),
            revoked_at_secs: c.revoked_at_secs.unwrap_or(now_secs),
            revoked_after_secs: c.revoked_after_secs,
            reason: c
                .revocation_reason
                .unwrap_or(RevocationReason::CessationOfOperation),
        })
        .collect();

    let digest_alg = issuing.digest_algorithm;
    let sig_alg_der = signature_alg_identifier(issuing.algorithm, digest_alg)?;
    let issuer_dn = encode_dn(&issuing.subject_org, &issuing.subject_cn)?;

    let mut tbs_parts = vec![
        der_integer(&[1])?, // version v2(1)
        sig_alg_der.clone(),
        issuer_dn,
        encode_x509_time(this_update_secs)?,
        encode_x509_time(next_update_secs)?,
    ];

    if !entries.is_empty() {
        let mut revoked_seqs = Vec::with_capacity(entries.len());
        for entry in &entries {
            let serial_bytes = decode_hex_bytes(&entry.serial_hex)?;
            let reason_ext = der_sequence(&[
                der_oid_str(OID_CRL_REASON)?,
                der_octet_string(&der_tlv(0x0a, &[entry.reason.rfc5280_code()])?)?,
            ])?;
            let entry_exts = der_sequence(&[reason_ext])?;
            revoked_seqs.push(der_sequence(&[
                der_integer(&serial_bytes)?,
                encode_x509_time(entry.revoked_at_secs)?,
                entry_exts,
            ])?);
        }
        tbs_parts.push(der_sequence(&revoked_seqs)?);
    }

    // CRL extensions [0] EXPLICIT Extensions (cRLNumber + authorityKeyIdentifier)
    let crl_num_ext = der_sequence(&[
        der_oid_str(OID_CRL_NUMBER)?,
        der_octet_string(&der_integer(&crl_number.to_be_bytes())?)?,
    ])?;
    let aki_key_id = Sha256::digest(&issuing.spki_der);
    let aki_seq = der_sequence(&[der_tlv(0x80, &aki_key_id[..20])?])?;
    let aki_ext = der_sequence(&[
        der_oid_str(OID_AUTHORITY_KEY_ID)?,
        der_octet_string(&aki_seq)?,
    ])?;
    let crl_exts = der_tlv(0xa0, &der_sequence(&[crl_num_ext, aki_ext])?)?;
    tbs_parts.push(crl_exts);

    let tbs_der = der_sequence(&tbs_parts)?;
    let sig = keystore.sign(issuing_key_id, digest_alg, &tbs_der)?;
    let crl_der = der_sequence(&[tbs_der, sig_alg_der, der_bit_string(&sig)?])?;

    let signed_crl = SignedCrl {
        crl_number,
        issuer_cn: issuing.subject_cn.clone(),
        issuer_org: issuing.subject_org.clone(),
        this_update_secs,
        next_update_secs,
        refresh_after_secs,
        crl_der_b64: B64.encode(&crl_der),
        crl_der,
        entries,
    };
    state.crl = Some(signed_crl.clone());
    Ok(signed_crl)
}

/// Builds a summary view of a tenant's CA hierarchy and renewal reminders.
#[must_use]
pub fn summarize_ca(
    state: Option<&TenantCaState>,
    keystore: &Arc<dyn KeyStore>,
    now_secs: i64,
) -> CaStatusSummary {
    let Some(ca) = state else {
        return CaStatusSummary {
            configured: false,
            mode: None,
            organisation: None,
            backend: keystore.backend_kind().as_str().to_owned(),
            backend_exportable: keystore.is_exportable(),
            root_cert: None,
            issuing_cert: None,
            tsa_cert: None,
            pending_csrs: Vec::new(),
            total_certificates: 0,
            revoked_certificates: 0,
            crl_number: None,
            crl_refresh_due: false,
            renewal_reminders: Vec::new(),
            warnings: keystore.warnings(),
        };
    };

    let mut reminders = Vec::new();
    if let Some(root) = &ca.root_cert
        && let Some(r) = renewal_reminder_for(root, now_secs)
    {
        reminders.push(r);
    }
    if let Some(issuing) = &ca.issuing_cert
        && let Some(r) = renewal_reminder_for(issuing, now_secs)
    {
        reminders.push(r);
    }
    for cert in ca.certs.values() {
        if let Some(r) = renewal_reminder_for(cert, now_secs) {
            reminders.push(r);
        }
    }

    let mut warnings = keystore.warnings();
    if let Some(issuing) = &ca.issuing_cert
        && let Some(w) = issuing.algorithm.os_ci_lint_warning()
    {
        warnings.push(w);
    }

    let tsa_cert = ca
        .tsa_cert_id
        .as_deref()
        .and_then(|id| ca.certs.get(id))
        .cloned();
    let revoked_certificates = ca
        .certs
        .values()
        .filter(|c| c.status == CertificateStatus::Revoked)
        .count();

    CaStatusSummary {
        configured: true,
        mode: Some(ca.mode),
        organisation: Some(ca.organisation.clone()),
        backend: keystore.backend_kind().as_str().to_owned(),
        backend_exportable: keystore.is_exportable(),
        root_cert: ca.root_cert.clone(),
        issuing_cert: ca.issuing_cert.clone(),
        tsa_cert,
        pending_csrs: ca.csrs.values().filter(|c| !c.completed).cloned().collect(),
        total_certificates: ca.certs.len(),
        revoked_certificates,
        crl_number: ca.crl.as_ref().map(|c| c.crl_number),
        crl_refresh_due: ca.crl.as_ref().is_some_and(|c| c.is_refresh_due(now_secs)),
        renewal_reminders: reminders,
        warnings,
    }
}

// ============================================================================
// X.509v3 & PKCS#10 DER encoding / parsing helpers
// ============================================================================

struct X509CertSpec<'a> {
    serial: &'a [u8],
    issuer_cn: &'a str,
    issuer_org: &'a str,
    issuer_spki_der: &'a [u8],
    subject_cn: &'a str,
    subject_org: &'a str,
    subject_spki_der: &'a [u8],
    not_before_secs: i64,
    not_after_secs: i64,
    is_ca: bool,
    path_len_constraint: Option<u8>,
    eku_oids: &'a [String],
    eku_critical: bool,
    signature_alg: SigningKeyAlgorithm,
    digest_alg: DigestAlgorithm,
}

fn build_signed_x509_cert<F>(spec: &X509CertSpec<'_>, sign_fn: F) -> Result<Vec<u8>, CaError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, KmsError>,
{
    let sig_alg_der = signature_alg_identifier(spec.signature_alg, spec.digest_alg)?;
    let issuer_dn = encode_dn(spec.issuer_org, spec.issuer_cn)?;
    let subject_dn = encode_dn(spec.subject_org, spec.subject_cn)?;
    let validity = der_sequence(&[
        encode_x509_time(spec.not_before_secs)?,
        encode_x509_time(spec.not_after_secs)?,
    ])?;

    let mut exts = Vec::new();
    // BasicConstraints (critical)
    let bc_val = if spec.is_ca {
        let mut parts = vec![der_boolean(true)?];
        if let Some(pl) = spec.path_len_constraint {
            parts.push(der_integer(&[pl])?);
        }
        der_sequence(&parts)?
    } else {
        der_sequence(&[])?
    };
    exts.push(der_sequence(&[
        der_oid_str(OID_BASIC_CONSTRAINTS)?,
        der_boolean(true)?,
        der_octet_string(&bc_val)?,
    ])?);

    // KeyUsage (critical)
    // BIT STRING bit 0 = digitalSignature (0x80), bit 5 = keyCertSign (0x04), bit 6 = cRLSign (0x02)
    let ku_bits = if spec.is_ca {
        // keyCertSign (bit 5) + cRLSign (bit 6) => 0x06, 1 unused bit
        der_tlv(0x03, &[1, 0x06])?
    } else {
        // digitalSignature (bit 0) => 0x80, 7 unused bits
        der_tlv(0x03, &[7, 0x80])?
    };
    exts.push(der_sequence(&[
        der_oid_str(OID_KEY_USAGE)?,
        der_boolean(true)?,
        der_octet_string(&ku_bits)?,
    ])?);

    // ExtendedKeyUsage
    if !spec.eku_oids.is_empty() {
        let oid_ders: Vec<Vec<u8>> = spec
            .eku_oids
            .iter()
            .map(|o| der_oid_str(o))
            .collect::<Result<Vec<_>, _>>()?;
        let eku_seq = der_sequence(&oid_ders)?;
        let mut ext_parts = vec![der_oid_str(OID_EXT_KEY_USAGE)?];
        if spec.eku_critical {
            ext_parts.push(der_boolean(true)?);
        }
        ext_parts.push(der_octet_string(&eku_seq)?);
        exts.push(der_sequence(&ext_parts)?);
    }

    // SubjectKeyIdentifier (first 20 bytes of SHA-256(subject_spki_der))
    let ski_hash = Sha256::digest(spec.subject_spki_der);
    exts.push(der_sequence(&[
        der_oid_str(OID_SUBJECT_KEY_ID)?,
        der_octet_string(&der_octet_string(&ski_hash[..20])?)?,
    ])?);

    // AuthorityKeyIdentifier
    let aki_hash = Sha256::digest(spec.issuer_spki_der);
    let aki_seq = der_sequence(&[der_tlv(0x80, &aki_hash[..20])?])?;
    exts.push(der_sequence(&[
        der_oid_str(OID_AUTHORITY_KEY_ID)?,
        der_octet_string(&aki_seq)?,
    ])?);

    let exts_wrapper = der_tlv(0xa3, &der_sequence(&exts)?)?;
    let tbs = der_sequence(&[
        der_tlv(0xa0, &der_integer(&[2])?)?, // v3 (2)
        der_integer(spec.serial)?,
        sig_alg_der.clone(),
        issuer_dn,
        validity,
        subject_dn,
        spec.subject_spki_der.to_vec(),
        exts_wrapper,
    ])?;

    let sig = sign_fn(&tbs)?;
    Ok(der_sequence(&[tbs, sig_alg_der, der_bit_string(&sig)?])?)
}

fn build_pkcs10_csr<F>(
    subject_cn: &str,
    subject_org: &str,
    spki_der: &[u8],
    algorithm: SigningKeyAlgorithm,
    digest_alg: DigestAlgorithm,
    sign_fn: F,
) -> Result<Vec<u8>, CaError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, KmsError>,
{
    let subject_dn = encode_dn(subject_org, subject_cn)?;
    let cri = der_sequence(&[
        der_integer(&[0])?, // version v1(0)
        subject_dn,
        spki_der.to_vec(),
        der_tlv(0xa0, &[])?, // empty attributes [0] IMPLICIT
    ])?;
    let sig_alg_der = signature_alg_identifier(algorithm, digest_alg)?;
    let sig = sign_fn(&cri)?;
    Ok(der_sequence(&[cri, sig_alg_der, der_bit_string(&sig)?])?)
}

#[allow(clippy::too_many_arguments)]
fn parse_imported_cert(
    tenant_id: &str,
    der: &[u8],
    key_id: Option<String>,
    profile: Option<CertificateProfile>,
    expect_ca: bool,
    fallback_org: &str,
    owner: &str,
    review_date: Option<String>,
) -> Result<CertificateRecord, CaError> {
    let summary = palisade_fileid::authenticode::CertSummary::from_der(der)
        .map_err(|e| CaError::InvalidInput(format!("invalid DER X.509 certificate: {e:?}")))?;
    let is_ca = summary.basic_constraints.as_ref().is_some_and(|bc| bc.ca);
    if expect_ca && !is_ca {
        return Err(CaError::InvalidInput(
            "imported CA certificate does not have basicConstraints CA:TRUE".to_owned(),
        ));
    }
    let subject_cn = summary
        .subject
        .common_name()
        .unwrap_or(fallback_org)
        .to_owned();
    let subject_org = summary
        .subject
        .organization()
        .unwrap_or(fallback_org)
        .to_owned();
    let issuer_cn = summary
        .issuer
        .common_name()
        .unwrap_or(&subject_cn)
        .to_owned();
    let issuer_org = summary
        .issuer
        .organization()
        .unwrap_or(&subject_org)
        .to_owned();

    let spki_der = extract_cert_spki_der(der)?;
    let spki_sha256 = sha256_hex(&spki_der);
    let thumbprint = sha256_hex(der);
    let cert_id = if is_ca {
        format!("ca-ext-{}", &thumbprint[..12])
    } else {
        format!("cert-ext-{}", &thumbprint[..12])
    };
    let eku_oids: Vec<String> = summary
        .extended_key_usage
        .iter()
        .flatten()
        .map(|eku| eku.oid.to_string())
        .collect();
    let algorithm = infer_algorithm_from_spki(&spki_der);

    Ok(CertificateRecord {
        id: cert_id,
        tenant_id: tenant_id.to_owned(),
        key_id,
        profile,
        is_ca,
        subject_cn: subject_cn.clone(),
        subject_org,
        product_or_team: subject_cn,
        issuer_cn,
        issuer_org,
        serial_hex: summary.serial.to_ascii_lowercase(),
        algorithm,
        digest_algorithm: algorithm.default_digest(),
        eku_oids,
        not_before_secs: summary.not_before,
        not_after_secs: summary.not_after,
        spki_der,
        spki_sha256,
        cert_der_b64: B64.encode(der),
        cert_der: der.to_vec(),
        thumbprint_sha256: thumbprint,
        status: CertificateStatus::Active,
        supersedes_cert_id: None,
        revoked_at_secs: None,
        revoked_after_secs: None,
        revocation_reason: None,
        signing_policy: CertSigningPolicy::default(),
        owner: owner.trim().to_owned(),
        review_date,
        warnings: algorithm.os_ci_lint_warning().into_iter().collect(),
    })
}

fn extract_cert_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, CaError> {
    let mut outer = crate::mgmt::identity::der::Reader::new(cert_der);
    let mut cert_seq = outer
        .sequence()
        .map_err(|e| CaError::InvalidInput(format!("invalid X.509 outer sequence: {e}")))?;
    let mut tbs = cert_seq
        .sequence()
        .map_err(|e| CaError::InvalidInput(format!("invalid X.509 TBSCertificate: {e}")))?;
    // Optional explicit [0] version
    if tbs.peek_tag() == Some(0xa0) {
        let _ = tbs
            .read_any()
            .map_err(|e| CaError::InvalidInput(format!("invalid version: {e}")))?;
    }
    let _serial = tbs
        .read_any()
        .map_err(|e| CaError::InvalidInput(format!("invalid serial: {e}")))?;
    let _sig_alg = tbs
        .read_any()
        .map_err(|e| CaError::InvalidInput(format!("invalid sig alg: {e}")))?;
    let _issuer = tbs
        .read_any()
        .map_err(|e| CaError::InvalidInput(format!("invalid issuer: {e}")))?;
    let _validity = tbs
        .read_any()
        .map_err(|e| CaError::InvalidInput(format!("invalid validity: {e}")))?;
    let _subject = tbs
        .read_any()
        .map_err(|e| CaError::InvalidInput(format!("invalid subject: {e}")))?;
    let (tag, body) = tbs
        .read_any()
        .map_err(|e| CaError::InvalidInput(format!("invalid SPKI: {e}")))?;
    if tag != 0x30 {
        return Err(CaError::InvalidInput(
            "certificate SPKI is not a SEQUENCE".to_owned(),
        ));
    }
    Ok(der_tlv(0x30, body)?)
}

fn infer_algorithm_from_spki(spki_der: &[u8]) -> SigningKeyAlgorithm {
    if spki_der
        .windows(super::kms::OID_CURVE_P384.len())
        .any(|w| w == super::kms::OID_CURVE_P384)
    {
        SigningKeyAlgorithm::EcdsaP384
    } else if spki_der
        .windows(super::kms::OID_CURVE_P256.len())
        .any(|w| w == super::kms::OID_CURVE_P256)
    {
        SigningKeyAlgorithm::EcdsaP256
    } else if spki_der.len() >= 520 {
        SigningKeyAlgorithm::Rsa4096
    } else if spki_der.len() >= 380 {
        SigningKeyAlgorithm::Rsa3072
    } else {
        SigningKeyAlgorithm::Rsa2048
    }
}

pub(crate) fn signature_alg_identifier(
    key_alg: SigningKeyAlgorithm,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, KmsError> {
    match (key_alg, digest_alg) {
        (
            SigningKeyAlgorithm::Rsa2048
            | SigningKeyAlgorithm::Rsa3072
            | SigningKeyAlgorithm::Rsa4096,
            DigestAlgorithm::Sha256,
        ) => der_sequence(&[der_oid_str(OID_SHA256_WITH_RSA)?, der_tlv(0x05, &[])?]),
        (
            SigningKeyAlgorithm::Rsa2048
            | SigningKeyAlgorithm::Rsa3072
            | SigningKeyAlgorithm::Rsa4096,
            DigestAlgorithm::Sha384,
        ) => der_sequence(&[der_oid_str(OID_SHA384_WITH_RSA)?, der_tlv(0x05, &[])?]),
        (SigningKeyAlgorithm::EcdsaP256, DigestAlgorithm::Sha256) => {
            der_sequence(&[der_oid_str(OID_ECDSA_WITH_SHA256)?])
        }
        (SigningKeyAlgorithm::EcdsaP384, DigestAlgorithm::Sha384) => {
            der_sequence(&[der_oid_str(OID_ECDSA_WITH_SHA384)?])
        }
        (key_alg, digest_alg) => Err(KmsError::IncompatibleDigest {
            key_alg,
            digest_alg,
        }),
    }
}

fn encode_dn(org: &str, cn: &str) -> Result<Vec<u8>, KmsError> {
    let o_atv = der_sequence(&[der_oid_str(OID_ORGANIZATION)?, der_utf8_string(org)?])?;
    let cn_atv = der_sequence(&[der_oid_str(OID_COMMON_NAME)?, der_utf8_string(cn)?])?;
    der_sequence(&[der_set(&[o_atv])?, der_set(&[cn_atv])?])
}

/// Encodes a Unix timestamp as X.509 `UTCTime` (years 1950..=2049) or
/// `GeneralizedTime` (>= 2050) per RFC 5280 §4.1.2.5.
pub(crate) fn encode_x509_time(unix_secs: i64) -> Result<Vec<u8>, KmsError> {
    let ts = jiff::Timestamp::from_second(unix_secs)
        .map_err(|_| KmsError::Crypto("timestamp out of range".to_owned()))?;
    let dt = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC).datetime();
    let year = dt.year();
    let month = dt.month();
    let day = dt.day();
    let hour = dt.hour();
    let minute = dt.minute();
    let second = dt.second();

    if (1950..=2049).contains(&year) {
        let yy = year.rem_euclid(100);
        let formatted = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x17, formatted.as_bytes())
    } else {
        let formatted = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x18, formatted.as_bytes())
    }
}

/// Encodes a Unix timestamp as RFC 3161 `GeneralizedTime` (`YYYYMMDDHHMMSSZ`).
pub(crate) fn encode_generalized_time(unix_secs: i64) -> Result<Vec<u8>, KmsError> {
    let ts = jiff::Timestamp::from_second(unix_secs)
        .map_err(|_| KmsError::Crypto("timestamp out of range".to_owned()))?;
    let dt = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC).datetime();
    let formatted = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    der_tlv(0x18, formatted.as_bytes())
}

fn random_serial() -> Result<Vec<u8>, CaError> {
    let rng = SystemRandom::new();
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| KmsError::Crypto("CSPRNG failure generating serial".to_owned()))?;
    // Ensure positive non-zero 16-byte serial (clear MSB, set bit 0).
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    Ok(serial.to_vec())
}

pub(crate) fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, CaError> {
    let s = hex.trim();
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return Err(CaError::InvalidInput(
            "invalid hex string length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for &[hi_b, lo_b] in s.as_bytes().as_chunks::<2>().0 {
        let hi = nibble(hi_b)?;
        let lo = nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, CaError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CaError::InvalidInput("invalid hex character".to_owned())),
    }
}

fn sanitize_signing_policy(mut policy: CertSigningPolicy) -> CertSigningPolicy {
    // Enforce the <= 1h human MFA step-up cache cap.
    if policy.max_mfa_age_secs <= 0 || policy.max_mfa_age_secs > 3600 {
        policy.max_mfa_age_secs = 3600;
    }
    policy
}
