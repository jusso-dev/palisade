//! Signing job service, pre-sign policy checks, multi-format Authenticode /
//! script / catalog / detached PKCS#7 signing, hash-chained audit log,
//! hash-searchable signed artefact inventory, rate limits, and anomaly
//! detection (#166).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::ca::{
    CaError, CaStatusSummary, CertificateProfile, CertificateRecord, CertificateStatus,
    CreateManagedCaRequest, ExternalCaImported, ImportExternalCaRequest, IssueCertificateRequest,
    ManagedCaCreated, PolicyRevocationEntry, RenewCertificateRequest, RevocationReason, SignedCrl,
    TenantCaState, build_signed_crl, complete_external_csr, create_managed_ca, import_external_ca,
    issue_leaf_certificate, renew_leaf_certificate, revoke_certificate, summarize_ca,
};
use super::kms::{
    DigestAlgorithm, KeyStore, KmsError, SoftwareKeyStore, der_integer, der_octet_string,
    der_oid_str, der_sequence, der_set, der_tlv, der_utf8_string, hex_lower, sha256_hex,
};
use super::trust::{TrustRuleError, TrustRuleProposal, TrustRuleRequest, generate_trust_rule};
use super::tsa::{
    ExternalTsaClient, TimestampRequest, TimestampToken, TsaConfig, TsaError, TsaTokenSource,
    issue_internal_fallback_timestamp_token, issue_timestamp_token,
    verify_external_timestamp_token, verify_timestamp_token,
};
use crate::mgmt::tracked::{
    Part, Tenants, TouchCell, TouchMap, Tracked, TrackedGuard, lock_tracked,
};

/// Maximum artefact upload size for full-upload signing mode (2 GiB).
/// Larger files must use digest-only mode.
pub const MAX_UPLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum human step-up MFA cache age in seconds (1 hour).
pub const MAX_HUMAN_MFA_CACHE_SECS: i64 = 3600;

/// Genesis previous hash for sequence 1 of the signing audit hash chain.
pub const SIGNING_AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

// PKCS#7 / Authenticode / Catalog OIDs
const OID_PKCS7_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_PKCS7_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
const OID_CATALOG_LIST: &str = "1.3.6.1.4.1.311.12.1.1";
const OID_CONTENT_TYPE_ATTR: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST_ATTR: &str = "1.2.840.113549.1.9.4";
const OID_PALISADE_SIGNED_META_ATTR: &str = "1.3.6.1.4.1.62472.1.4.1";

/// Supported artefact formats for the signing service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningFormat {
    /// Portable Executable (`.exe`, `.dll`, `.sys` test-signing only, `.ocx`, `.cpl`, `.scr`).
    Pe,
    /// Windows Installer package or patch (`.msi`, `.msp`).
    Msi,
    /// PowerShell script or module (`.ps1`, `.psm1`, `.psd1`).
    PowerShell,
    /// Windows Script Host script (`.vbs`, `.js`, `.wsf`).
    Wsh,
    /// Packaged application (`.msix`; package publisher must match certificate subject).
    Msix,
    /// Signed catalog file (`.cat`) over a list of file hashes.
    Catalog,
    /// Detached PKCS#7 `SignedData` for arbitrary files (Palisade-only trust).
    DetachedPkcs7,
}

impl SigningFormat {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Msi => "msi",
            Self::PowerShell => "power_shell",
            Self::Wsh => "wsh",
            Self::Msix => "msix",
            Self::Catalog => "catalog",
            Self::DetachedPkcs7 => "detached_pkcs7",
        }
    }

    /// Whether this format is a non-PE format that carries signed metadata attributes.
    #[must_use]
    pub const fn is_non_pe(self) -> bool {
        !matches!(self, Self::Pe)
    }
}

/// Authenticated metadata attributes embedded into non-PE signatures so
/// scripts, catalogs, and detached artefacts can use file-publisher rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SignedMetadataAttributes {
    /// `OriginalFilename` authenticated attribute.
    pub original_filename: Option<String>,
    /// `Product` authenticated attribute.
    pub product: Option<String>,
    /// `FileVersion` authenticated attribute.
    pub file_version: Option<String>,
    /// `FileDescription` authenticated attribute.
    pub file_description: Option<String>,
    /// `InternalName` authenticated attribute.
    pub internal_name: Option<String>,
    /// `SourceURL` authenticated attribute.
    pub source_url: Option<String>,
}

/// Build and provenance metadata attached to a signing job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BuildMetadata {
    /// Product name (must match the certificate's `allowed_products`).
    pub product_name: Option<String>,
    /// File / package version.
    pub version: Option<String>,
    /// Artefact filename (e.g. `"tool.exe"`, `"deploy.ps1"`).
    pub file_name: Option<String>,
    /// CI/CD build identifier.
    pub build_id: Option<String>,
    /// Version-control commit SHA.
    pub vcs_commit: Option<String>,
    /// Source repository identifier (checked against `allowed_repositories`).
    pub repository: Option<String>,
    /// Pipeline name (checked against `expected_pipelines` for anomaly detection).
    pub pipeline_name: Option<String>,
    /// Pipeline run identifier.
    pub pipeline_run_id: Option<String>,
    /// For `.msix` packages, the declared manifest Publisher string.
    pub msix_publisher: Option<String>,
    /// Optional existing publisher CN reported by client pre-inspection.
    pub existing_signer_cn: Option<String>,
    /// For `.sys` PE files, explicitly confirms test-signing scenario only.
    pub test_signing_driver: bool,
}

/// One file hash entry included in a signed catalog (`.cat`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogFileEntry {
    /// Relative path or logical tag for the file.
    pub path: String,
    /// Hex-encoded SHA-256 hash of the file.
    pub sha256: String,
}

/// Artefact payload input mode for a signing job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum SigningInput {
    /// Full artefact bytes uploaded inline (base64 encoded, capped at 2 GiB).
    FullArtefact {
        /// Base64-encoded artefact bytes.
        payload_b64: String,
        /// Optional declared size in bytes (also validated against 2 GiB cap).
        #[serde(default)]
        declared_size_bytes: Option<u64>,
    },
    /// Digest-only mode for large files (> 2 GiB) or local embedding.
    DigestOnly {
        /// Hex-encoded Authenticode / file digest computed by the client.
        digest_hex: String,
        /// Hash algorithm used to compute `digest_hex`.
        #[serde(default)]
        digest_algorithm: DigestAlgorithm,
        /// Original file size in bytes (may exceed 2 GiB).
        file_size_bytes: u64,
    },
    /// File hash list used to generate and sign a `.cat` catalog file.
    CatalogHashes {
        /// Entries hashed into the signed catalog.
        entries: Vec<CatalogFileEntry>,
    },
}

/// Identity submitting a signing job: human (OIDC/console + step-up MFA) or
/// machine workload identity (CI/CD pipeline).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum SigningRequester {
    /// Human signer requiring step-up MFA verified within `<= 1h`.
    Human {
        /// Authenticated principal ID.
        principal_id: String,
        /// Human-readable display name.
        display_name: String,
        /// Unix timestamp when step-up MFA was last verified.
        mfa_verified_at_secs: Option<i64>,
    },
    /// Non-human CI/CD workload identity (#167).
    MachineWorkload {
        /// Workload identity identifier.
        workload_id: String,
        /// Pipeline name issuing the workload token.
        pipeline_name: String,
        /// Repository claim bound to the workload token.
        repository: Option<String>,
        /// OIDC subject claim.
        oidc_subject: Option<String>,
    },
}

impl SigningRequester {
    /// Stable requester identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Human { principal_id, .. } => principal_id,
            Self::MachineWorkload { workload_id, .. } => workload_id,
        }
    }

    /// Identity classification string.
    #[must_use]
    pub const fn identity_type(&self) -> &'static str {
        match self {
            Self::Human { .. } => "human",
            Self::MachineWorkload { .. } => "machine_workload",
        }
    }
}

/// Request to submit a signing job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubmitSigningJobRequest {
    /// Certificate ID to sign with.
    pub signing_cert_id: String,
    /// Target artefact format.
    pub format: SigningFormat,
    /// Artefact input (full upload, digest-only, or catalog hash list).
    pub input: SigningInput,
    /// Digest algorithm to use (default: SHA-256).
    #[serde(default)]
    pub digest_algorithm: Option<DigestAlgorithm>,
    /// Build and provenance metadata.
    #[serde(default)]
    pub metadata: BuildMetadata,
    /// Authenticated signed metadata attributes (for non-PE formats).
    #[serde(default)]
    pub signed_metadata: SignedMetadataAttributes,
    /// Whether to timestamp the signature (default: `true`).
    #[serde(default = "default_true")]
    pub timestamp: bool,
    /// Optional external TSA URL override.
    #[serde(default)]
    pub external_tsa_url: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Lifecycle state of a signing job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningJobStatus {
    /// Awaiting second-person approval on a release-tier certificate.
    PendingApproval,
    /// Signed and timestamped successfully.
    Signed,
    /// Refused by pre-sign policy checks.
    Denied,
    /// Rejected by a second-person reviewer.
    Rejected,
}

/// Classification of signing anomalies raised for alerting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningAnomalyKind {
    /// Sudden spike in signing volume within the anomaly window.
    VolumeSpike,
    /// Signing performed outside expected CI pipelines.
    OffPipeline,
    /// First time this requester has signed with this certificate.
    NewRequester,
}

/// Structured anomaly alert raised during signing job processing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SigningAnomaly {
    /// Anomaly classification.
    pub kind: SigningAnomalyKind,
    /// Human-readable description for security alerting.
    pub message: String,
    /// Unix timestamp when detected.
    pub detected_at_secs: i64,
}

/// Result artefacts produced when a signing job completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SigningOutput {
    /// Lowercase hex SHA-256 of the input payload or digest before signing.
    pub pre_sign_sha256: String,
    /// Lowercase hex SHA-256 of the signed output (or signature envelope in digest-only mode).
    pub post_sign_sha256: String,
    /// Base64-encoded DER PKCS#7 `SignedData` signature (or signed catalog DER).
    pub pkcs7_signature_der_b64: String,
    /// Base64-encoded signed artefact bytes (populated for full-artefact script,
    /// catalog, or wrapped outputs; `None` in digest-only mode).
    pub signed_artefact_b64: Option<String>,
    /// Verifiable RFC 3161-style timestamp token, if timestamping was enabled.
    pub timestamp_token: Option<TimestampToken>,
    /// Authenticated non-PE metadata attributes embedded in the signature.
    pub embedded_metadata: SignedMetadataAttributes,
}

/// Persistent record of a signing job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SigningJobRecord {
    /// Unique job identifier.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Target certificate ID.
    pub signing_cert_id: String,
    /// Certificate subject CN.
    pub signing_cert_cn: String,
    /// Artefact format.
    pub format: SigningFormat,
    /// Whether this job used digest-only mode.
    pub digest_only: bool,
    /// Requester identity.
    pub requester: SigningRequester,
    /// Build metadata.
    pub metadata: BuildMetadata,
    /// Signed metadata attributes.
    pub signed_metadata: SignedMetadataAttributes,
    /// Current job status.
    pub status: SigningJobStatus,
    /// Created Unix timestamp.
    pub created_at_secs: i64,
    /// Completed / resolved Unix timestamp.
    pub completed_at_secs: Option<i64>,
    /// Approver principal ID (for two-person approval).
    pub approved_by: Option<String>,
    /// Denial or rejection reason, if applicable.
    pub decision_reason: Option<String>,
    /// Signing output, if `status == Signed`.
    pub output: Option<SigningOutput>,
    /// Anomalies detected when this job was evaluated.
    pub anomalies: Vec<SigningAnomaly>,
}

/// Entry in the hash-searchable signed artefact inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SignedArtefactRecord {
    /// Job ID that signed this artefact.
    pub job_id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Certificate ID used to sign.
    pub signing_cert_id: String,
    /// Certificate subject CN.
    pub signing_cert_cn: String,
    /// Artefact format.
    pub format: SigningFormat,
    /// Pre-sign SHA-256 hash.
    pub pre_sign_sha256: String,
    /// Post-sign SHA-256 hash.
    pub post_sign_sha256: String,
    /// Product name, if present.
    pub product_name: Option<String>,
    /// Version, if present.
    pub version: Option<String>,
    /// Requester ID.
    pub requester_id: String,
    /// Requester identity type (`human` or `machine_workload`).
    pub identity_type: String,
    /// Signing Unix timestamp.
    pub signed_at_secs: i64,
    /// RFC 3161 timestamp token `gen_time_secs`, if timestamped.
    pub timestamp_gen_time_secs: Option<i64>,
    /// Build provenance metadata.
    pub metadata: BuildMetadata,
}

/// One append-only, hash-chained entry in the signing service audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SigningAuditEntry {
    /// Monotonically increasing sequence number per tenant (starts at 1).
    pub seq: u64,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Associated job ID (if created).
    pub job_id: Option<String>,
    /// Certificate ID targeted.
    pub signing_cert_id: String,
    /// Requester principal/workload ID.
    pub requester_id: String,
    /// Requester identity type (`human` or `machine_workload`).
    pub identity_type: String,
    /// Decision (`signed`, `pending_approval`, `approved`, `rejected`, `denied`).
    pub decision: String,
    /// Reason when denied or rejected.
    pub reason: Option<String>,
    /// Pre-sign file hash (hex).
    pub pre_sign_sha256: Option<String>,
    /// Post-sign file hash (hex).
    pub post_sign_sha256: Option<String>,
    /// Product name.
    pub product_name: Option<String>,
    /// Version.
    pub version: Option<String>,
    /// Build metadata snapshot.
    pub metadata: BuildMetadata,
    /// Detected anomalies.
    pub anomalies: Vec<SigningAnomaly>,
    /// Unix timestamp of the audit event.
    pub occurred_at_secs: i64,
    /// Hash of the previous entry (`SIGNING_AUDIT_GENESIS_HASH` for seq 1).
    pub prev_hash: String,
    /// SHA-256 hash chaining `prev_hash` with this entry's canonical fields.
    pub entry_hash: String,
}

/// Result of verifying a tenant's signing audit hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SigningAuditVerification {
    /// True when every entry's sequence, `prev_hash`, and `entry_hash` verify.
    pub valid: bool,
    /// Total entries checked.
    pub entries_checked: usize,
    /// First broken sequence number, if tampered.
    pub broken_at_seq: Option<u64>,
    /// Latest chain head hash.
    pub head_hash: String,
}

// ============================================================================
// Pluggable MalwareScanner trait hook
// ============================================================================

/// Input passed to a pluggable [`MalwareScanner`] pre-sign hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalwareScanRequest {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Artefact format.
    pub format: SigningFormat,
    /// Artefact filename, if supplied.
    pub file_name: Option<String>,
    /// Pre-sign SHA-256 hash.
    pub sha256: String,
    /// Raw artefact bytes (`None` in digest-only mode).
    pub payload: Option<Vec<u8>>,
}

/// Verdict returned by a [`MalwareScanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalwareScanVerdict {
    /// Artefact scanned clean.
    Clean,
    /// Malware detected — signing must be refused and audited.
    Malicious {
        /// Detection signature / threat identifier.
        threat_name: String,
        /// Scanner engine label.
        engine: String,
    },
    /// Scanner encountered an operational error (fail-closed).
    Error(String),
}

/// Pluggable pre-sign malware scanner hook.
pub trait MalwareScanner: Send + Sync {
    /// Human-readable scanner name.
    fn name(&self) -> &str;

    /// Scans the artefact prior to signing.
    fn scan(&self, req: &MalwareScanRequest) -> MalwareScanVerdict;
}

/// Default pass-through scanner used when no external scanner is configured.
#[derive(Debug, Default)]
pub struct NoOpMalwareScanner;

impl MalwareScanner for NoOpMalwareScanner {
    fn name(&self) -> &str {
        "noop"
    }

    fn scan(&self, _req: &MalwareScanRequest) -> MalwareScanVerdict {
        MalwareScanVerdict::Clean
    }
}

// ============================================================================
// Rate limit & anomaly detection configuration
// ============================================================================

/// Sliding-window rate-limit and anomaly-detection thresholds for signing jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SigningRateAndAnomalyConfig {
    /// Maximum signing jobs per requester inside `rate_window_secs`.
    pub max_jobs_per_window: usize,
    /// Sliding rate-limit window in seconds.
    pub rate_window_secs: i64,
    /// Number of jobs within `spike_window_secs` that triggers a `VolumeSpike` anomaly.
    pub spike_threshold: usize,
    /// Window in seconds for volume-spike detection.
    pub spike_window_secs: i64,
}

impl Default for SigningRateAndAnomalyConfig {
    fn default() -> Self {
        Self {
            max_jobs_per_window: 60,
            rate_window_secs: 3600,
            spike_threshold: 20,
            spike_window_secs: 300,
        }
    }
}

/// Errors returned by signing job operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningError {
    /// CA error.
    Ca(CaError),
    /// TSA error.
    Tsa(TsaError),
    /// Trust rule error.
    Trust(TrustRuleError),
    /// Job was not found.
    JobNotFound(String),
    /// Upload exceeds the 2 GiB cap (caller must use digest-only mode).
    PayloadTooLarge {
        /// Size in bytes.
        size_bytes: u64,
        /// Cap in bytes (`MAX_UPLOAD_BYTES`).
        max_bytes: u64,
    },
    /// Human signer lacks fresh step-up MFA (`<= 1h`).
    MfaStepUpRequired {
        /// Maximum allowed MFA age in seconds.
        max_age_secs: i64,
    },
    /// Pre-sign policy check refused signing.
    PolicyDenied(String),
    /// Separation-of-duties or approval state violation.
    ApprovalError(String),
    /// Per-requester rate limit exceeded.
    RateLimited {
        /// Seconds until the caller may retry.
        retry_after_secs: i64,
    },
    /// Invalid request input.
    InvalidInput(String),
    /// Cryptographic failure.
    Kms(KmsError),
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ca(e) => e.fmt(f),
            Self::Tsa(e) => e.fmt(f),
            Self::Trust(e) => e.fmt(f),
            Self::JobNotFound(id) => write!(f, "signing job not found: {id}"),
            Self::PayloadTooLarge {
                size_bytes,
                max_bytes,
            } => write!(
                f,
                "artefact upload size ({size_bytes} bytes) exceeds {max_bytes}-byte (2 GiB) cap; use digest_only mode"
            ),
            Self::MfaStepUpRequired { max_age_secs } => write!(
                f,
                "human signing requires step-up MFA verified within the last {max_age_secs} seconds"
            ),
            Self::PolicyDenied(msg) => write!(f, "signing refused by policy: {msg}"),
            Self::ApprovalError(msg) => write!(f, "signing approval error: {msg}"),
            Self::RateLimited { retry_after_secs } => write!(
                f,
                "signing rate limit exceeded; retry after {retry_after_secs}s"
            ),
            Self::InvalidInput(msg) => write!(f, "invalid signing request: {msg}"),
            Self::Kms(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SigningError {}

impl From<CaError> for SigningError {
    fn from(value: CaError) -> Self {
        Self::Ca(value)
    }
}

impl From<TsaError> for SigningError {
    fn from(value: TsaError) -> Self {
        Self::Tsa(value)
    }
}

impl From<TrustRuleError> for SigningError {
    fn from(value: TrustRuleError) -> Self {
        Self::Trust(value)
    }
}

impl From<KmsError> for SigningError {
    fn from(value: KmsError) -> Self {
        Self::Kms(value)
    }
}

// ============================================================================
// Pending job payload cache (for two-person approval execution)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingExecutionData {
    input: SigningInput,
    digest_algorithm: DigestAlgorithm,
    timestamp: bool,
    external_tsa_url: Option<String>,
    pre_sign_sha256: String,
    /// Decoded from `input`, and again after a load.
    #[serde(skip)]
    payload_bytes: Option<Vec<u8>>,
}

impl PendingExecutionData {
    fn decode_payload(&mut self) -> Result<(), SigningError> {
        if let (None, SigningInput::FullArtefact { payload_b64, .. }) =
            (&self.payload_bytes, &self.input)
        {
            let raw = B64
                .decode(payload_b64.trim())
                .map_err(|_| SigningError::InvalidInput("invalid base64 payload_b64".to_owned()))?;
            self.payload_bytes = Some(raw);
        }
        Ok(())
    }
}

#[derive(Default)]
struct TenantSigningState {
    core: TouchCell<SigningCore>,
    jobs: TouchMap<String, SigningJobRecord>,
    pending_exec: TouchMap<String, PendingExecutionData>,
    /// Artefacts indexed by BOTH pre-sign and post-sign SHA-256 hashes.
    artefacts_by_hash: TouchMap<String, Vec<SignedArtefactRecord>>,
    /// By sequence number.
    audit_log: TouchMap<u64, SigningAuditEntry>,
}

/// The part of a tenant's signing state that stays small.
#[derive(Default, Serialize, Deserialize)]
struct SigningCore {
    ca: Option<TenantCaState>,
    tsa_config: TsaConfig,
    tsa_serial: u64,
    job_seq: u64,
    /// Per-requester sliding-window timestamps for rate limiting.
    requester_windows: BTreeMap<String, VecDeque<i64>>,
    /// Per-cert sliding-window timestamps for volume-spike detection.
    cert_windows: BTreeMap<String, VecDeque<i64>>,
    /// Known requesters per certificate ID (for new-requester anomaly detection).
    known_requesters: BTreeMap<String, BTreeSet<String>>,
}

/// Thread-safe multi-tenant internal code-signing CA and signing job store.
pub struct SigningCaService {
    keystore: Arc<dyn KeyStore>,
    scanner: Arc<dyn MalwareScanner>,
    tsa_client: ExternalTsaClient,
    /// Set by the program, not by administrators.
    rate_config: Mutex<SigningRateAndAnomalyConfig>,
    tenants: Tracked<BTreeMap<String, TenantSigningState>>,
    fast_kdf_for_tests: bool,
}

impl fmt::Debug for SigningCaService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningCaService")
            .field("backend", &self.keystore.backend_kind())
            .field("scanner", &self.scanner.name())
            .finish()
    }
}

impl Default for SigningCaService {
    fn default() -> Self {
        Self::new(Arc::new(SoftwareKeyStore::new()))
    }
}

impl SigningCaService {
    /// Creates a new [`SigningCaService`] backed by `keystore` and the default
    /// no-op malware scanner.
    #[must_use]
    pub fn new(keystore: Arc<dyn KeyStore>) -> Self {
        Self {
            keystore,
            scanner: Arc::new(NoOpMalwareScanner),
            tsa_client: ExternalTsaClient::new(),
            rate_config: Mutex::new(SigningRateAndAnomalyConfig::default()),
            tenants: Tracked::default(),
            fast_kdf_for_tests: false,
        }
    }

    /// Creates a fast test instance using lightweight Argon2id KDF params.
    #[must_use]
    pub fn for_tests() -> Self {
        Self::with_keystore_for_tests(Arc::new(SoftwareKeyStore::for_tests()))
    }

    /// Creates a fast test instance backed by a custom [`KeyStore`] (e.g.
    /// [`super::kms::HsmKeyStore`] or [`super::kms::CloudKmsKeyStore`]).
    #[must_use]
    pub fn with_keystore_for_tests(keystore: Arc<dyn KeyStore>) -> Self {
        Self {
            keystore,
            scanner: Arc::new(NoOpMalwareScanner),
            tsa_client: ExternalTsaClient::new(),
            rate_config: Mutex::new(SigningRateAndAnomalyConfig::default()),
            tenants: Tracked::default(),
            fast_kdf_for_tests: true,
        }
    }

    /// Replaces the pluggable [`MalwareScanner`] hook (builder pattern).
    #[must_use]
    pub fn with_malware_scanner(mut self, scanner: Arc<dyn MalwareScanner>) -> Self {
        self.scanner = scanner;
        self
    }

    /// Replaces the external RFC 3161 TSA HTTP client (builder pattern).
    #[must_use]
    pub fn with_external_tsa_client(mut self, tsa_client: ExternalTsaClient) -> Self {
        self.tsa_client = tsa_client;
        self
    }

    /// Returns a reference to the external RFC 3161 TSA HTTP client.
    #[must_use]
    pub fn external_tsa_client(&self) -> &ExternalTsaClient {
        &self.tsa_client
    }

    /// Updates rate-limit and anomaly thresholds.
    pub fn set_rate_and_anomaly_config(&self, cfg: SigningRateAndAnomalyConfig) {
        *self
            .rate_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = cfg;
    }

    /// Returns a reference to the backing [`KeyStore`].
    #[must_use]
    pub fn keystore(&self) -> &Arc<dyn KeyStore> {
        &self.keystore
    }

    fn lock_tenants(&self) -> TrackedGuard<'_, BTreeMap<String, TenantSigningState>> {
        lock_tracked(&self.tenants)
    }

    /// The stored state (ADR 0023). A CA and its keys are made by one request
    /// and shared by every server.
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        let tenants = || Tenants {
            store: &self.tenants,
            make: Box::new(TenantSigningState::default),
            loaded: |_| {},
        };
        let mut parts = vec![
            Part::tenant_cell("signing_ca", tenants(), |t| &t.core, |t| &mut t.core),
            Part::per_tenant("signing_job", tenants(), |t| &t.jobs, |t| &mut t.jobs),
            Part::per_tenant(
                "signing_pending",
                tenants(),
                |t| &t.pending_exec,
                |t| &mut t.pending_exec,
            ),
            Part::per_tenant(
                "signed_artefact",
                tenants(),
                |t| &t.artefacts_by_hash,
                |t| &mut t.artefacts_by_hash,
            ),
            Part::per_tenant(
                "signing_audit",
                tenants(),
                |t| &t.audit_log,
                |t| &mut t.audit_log,
            ),
        ];
        parts.extend(self.keystore.parts());
        parts
    }

    /// Whether [`Self::get_or_refresh_crl`] would sign a new list.
    #[must_use]
    pub fn crl_due(&self, tenant_id: &str, now_secs: i64) -> bool {
        self.lock_tenants()
            .get(tenant_id)
            .and_then(|t| t.core.ca.as_ref())
            .is_some_and(|ca| ca.crl.as_ref().is_none_or(|c| c.is_refresh_due(now_secs)))
    }

    // ------------------------------------------------------------------ CA API

    /// Returns the CA status summary, warnings, and 60/30/7d renewal reminders.
    #[must_use]
    pub fn ca_status(&self, tenant_id: &str, now_secs: i64) -> CaStatusSummary {
        let guard = self.lock_tenants();
        let ca = guard.get(tenant_id).and_then(|t| t.core.ca.as_ref());
        summarize_ca(ca, &self.keystore, now_secs)
    }

    /// Creates a Palisade-managed CA hierarchy (offline encrypted root + online
    /// issuing CA + optional internal TSA certificate).
    pub fn create_managed_ca(
        &self,
        tenant_id: &str,
        req: CreateManagedCaRequest,
        now_secs: i64,
    ) -> Result<ManagedCaCreated, CaError> {
        let mut guard = self.lock_tenants();
        let t = guard.entry(tenant_id.to_owned()).or_default();
        if t.core.ca.is_some() {
            return Err(CaError::CaAlreadyConfigured);
        }
        let (ca_state, created) = create_managed_ca(
            tenant_id,
            &self.keystore,
            req,
            now_secs,
            self.fast_kdf_for_tests,
        )?;
        t.core.ca = Some(ca_state);
        Ok(created)
    }

    /// Imports an external CA chain or generates a PKCS#10 CSR for an external PKI.
    pub fn import_external_ca(
        &self,
        tenant_id: &str,
        req: ImportExternalCaRequest,
        now_secs: i64,
    ) -> Result<ExternalCaImported, CaError> {
        let mut guard = self.lock_tenants();
        let t = guard.entry(tenant_id.to_owned()).or_default();
        if t.core.ca.is_some() {
            return Err(CaError::CaAlreadyConfigured);
        }
        let (ca_state, imported) = import_external_ca(tenant_id, &self.keystore, req, now_secs)?;
        t.core.ca = Some(ca_state);
        Ok(imported)
    }

    /// Completes a pending external-PKI CSR with the externally signed certificate DER.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_csr(
        &self,
        tenant_id: &str,
        csr_id: &str,
        signed_cert_der: &[u8],
        is_issuing_ca: bool,
        profile: Option<CertificateProfile>,
        signing_policy: super::ca::CertSigningPolicy,
        owner: &str,
        review_date: Option<String>,
    ) -> Result<CertificateRecord, CaError> {
        let mut guard = self.lock_tenants();
        let t = guard.get_mut(tenant_id).ok_or(CaError::CaNotConfigured)?;
        let ca = t.core.ca.as_mut().ok_or(CaError::CaNotConfigured)?;
        complete_external_csr(
            ca,
            csr_id,
            signed_cert_der,
            is_issuing_ca,
            profile,
            signing_policy,
            owner,
            review_date,
        )
    }

    /// Lists all issued/imported end-entity certificates for a tenant.
    #[must_use]
    pub fn list_certificates(&self, tenant_id: &str) -> Vec<CertificateRecord> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .and_then(|t| t.core.ca.as_ref())
            .map(|ca| ca.certs.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Looks up a single certificate by ID.
    #[must_use]
    pub fn get_certificate(&self, tenant_id: &str, cert_id: &str) -> Option<CertificateRecord> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .and_then(|t| t.core.ca.as_ref())
            .and_then(|ca| ca.certs.get(cert_id).cloned())
    }

    /// Issues an end-entity certificate from the active online Issuing CA.
    pub fn issue_certificate(
        &self,
        tenant_id: &str,
        req: IssueCertificateRequest,
        now_secs: i64,
    ) -> Result<CertificateRecord, CaError> {
        let mut guard = self.lock_tenants();
        let t = guard.get_mut(tenant_id).ok_or(CaError::CaNotConfigured)?;
        let ca = t.core.ca.as_mut().ok_or(CaError::CaNotConfigured)?;
        issue_leaf_certificate(ca, &self.keystore, req, now_secs)
    }

    /// Re-key renews a certificate while preserving stable `CN` and `O`.
    pub fn renew_certificate(
        &self,
        tenant_id: &str,
        cert_id: &str,
        req: RenewCertificateRequest,
        now_secs: i64,
    ) -> Result<CertificateRecord, CaError> {
        let mut guard = self.lock_tenants();
        let t = guard.get_mut(tenant_id).ok_or(CaError::CaNotConfigured)?;
        let ca = t.core.ca.as_mut().ok_or(CaError::CaNotConfigured)?;
        renew_leaf_certificate(ca, &self.keystore, cert_id, req, now_secs)
    }

    /// Revokes a certificate with optional `revoked_after_secs` timestamp
    /// semantics and refreshes the signed CRL + offline policy revocations.
    pub fn revoke_certificate(
        &self,
        tenant_id: &str,
        cert_id: &str,
        reason: RevocationReason,
        revoked_after_secs: Option<i64>,
        now_secs: i64,
    ) -> Result<(CertificateRecord, SignedCrl, PolicyRevocationEntry), CaError> {
        let mut guard = self.lock_tenants();
        let t = guard.get_mut(tenant_id).ok_or(CaError::CaNotConfigured)?;
        let ca = t.core.ca.as_mut().ok_or(CaError::CaNotConfigured)?;
        revoke_certificate(
            ca,
            &self.keystore,
            cert_id,
            reason,
            revoked_after_secs,
            now_secs,
        )
    }

    /// Returns the current signed CRL, automatically refreshing it if the 24h
    /// refresh cadence has elapsed.
    pub fn get_or_refresh_crl(&self, tenant_id: &str, now_secs: i64) -> Result<SignedCrl, CaError> {
        let mut guard = self.lock_tenants();
        let t = guard.get_mut(tenant_id).ok_or(CaError::CaNotConfigured)?;
        let ca = t.core.ca.as_mut().ok_or(CaError::CaNotConfigured)?;
        if let Some(crl) = &ca.crl
            && !crl.is_refresh_due(now_secs)
        {
            return Ok(crl.clone());
        }
        build_signed_crl(ca, &self.keystore, now_secs)
    }

    // ----------------------------------------------------------------- TSA API

    /// Configures internal vs external TSA mode for a tenant.
    pub fn set_tsa_config(&self, tenant_id: &str, config: TsaConfig) -> Result<(), TsaError> {
        if let TsaConfig::External { url, .. } = &config {
            let _ = self.tsa_client.validate_url(url)?;
        }
        let mut guard = self.lock_tenants();
        guard
            .entry(tenant_id.to_owned())
            .or_default()
            .core
            .tsa_config = config;
        Ok(())
    }

    /// Returns the configured TSA mode for a tenant.
    #[must_use]
    pub fn tsa_config(&self, tenant_id: &str) -> TsaConfig {
        self.lock_tenants()
            .get(tenant_id)
            .map(|t| t.core.tsa_config.clone())
            .unwrap_or_default()
    }

    /// Issues an RFC 3161-style signed timestamp token synchronously.
    ///
    /// For tenants configured with [`TsaConfig::External`] (or requests with
    /// `external_tsa_url`), prefer [`Self::issue_timestamp_async`]. The
    /// synchronous path never silently forges an internal signature claiming
    /// an external URL succeeded: it returns an error unless
    /// `fallback_to_internal: true` is configured, in which case the returned
    /// token carries [`TsaTokenSource::InternalFallback`] and
    /// `external_tsa_url: None`.
    pub fn issue_timestamp(
        &self,
        tenant_id: &str,
        req: &TimestampRequest,
        now_secs: i64,
    ) -> Result<TimestampToken, TsaError> {
        let mut guard = self.lock_tenants();
        let t = guard.get_mut(tenant_id).ok_or(TsaError::TsaNotConfigured)?;
        if let Some((url, fallback_to_internal)) =
            resolve_external_tsa_target(&t.core.tsa_config, req.external_tsa_url.as_deref())
        {
            let _ = self.tsa_client.validate_url(&url)?;
            if !fallback_to_internal {
                return Err(TsaError::ExternalTsaFailed(
                    "external TSA requires async timestamp issuance (fallback_to_internal is false)"
                        .to_owned(),
                ));
            }
            let (tsa_cert, serial) = next_internal_tsa_cert_and_serial(t)?;
            let mut internal_req = req.clone();
            internal_req.external_tsa_url = None;
            return issue_internal_fallback_timestamp_token(
                &tsa_cert,
                &self.keystore,
                &internal_req,
                serial,
                now_secs,
                "synchronous timestamp call cannot contact external TSA; fell back to internal TSA"
                    .to_owned(),
            );
        }

        let (tsa_cert, serial) = next_internal_tsa_cert_and_serial(t)?;
        issue_timestamp_token(&tsa_cert, &self.keystore, req, serial, now_secs)
    }

    /// Issues an RFC 3161 timestamp token asynchronously, contacting the
    /// configured external HTTPS RFC 3161 TSA (guarded by [`ExternalTsaClient`])
    /// when external mode or a per-request `external_tsa_url` is active, and
    /// falling back to the internal TSA only when `fallback_to_internal` is
    /// enabled and the failure is not an SSRF/validation refusal.
    pub async fn issue_timestamp_async(
        &self,
        tenant_id: &str,
        req: &TimestampRequest,
        now_secs: i64,
    ) -> Result<TimestampToken, TsaError> {
        let (ext_url, fallback_to_internal) = {
            let mut guard = self.lock_tenants();
            let tsa_config = guard
                .get(tenant_id)
                .map(|t| t.core.tsa_config.clone())
                .unwrap_or_default();
            let Some(target) =
                resolve_external_tsa_target(&tsa_config, req.external_tsa_url.as_deref())
            else {
                let t = guard.get_mut(tenant_id).ok_or(TsaError::TsaNotConfigured)?;
                let (tsa_cert, serial) = next_internal_tsa_cert_and_serial(t)?;
                return issue_timestamp_token(&tsa_cert, &self.keystore, req, serial, now_secs);
            };
            target
        };

        match self.tsa_client.request_timestamp(&ext_url, req).await {
            Ok(token) => Ok(token),
            Err(err) => {
                if !fallback_to_internal || !is_fallback_eligible_tsa_error(&err) {
                    return Err(err);
                }
                let mut guard = self.lock_tenants();
                let t = guard.get_mut(tenant_id).ok_or_else(|| {
                    TsaError::ExternalTsaFailed(format!(
                        "{err}; internal fallback TSA is not configured"
                    ))
                })?;
                let (tsa_cert, serial) = next_internal_tsa_cert_and_serial(t).map_err(|_| {
                    TsaError::ExternalTsaFailed(format!(
                        "{err}; internal fallback TSA certificate is not configured"
                    ))
                })?;
                let mut internal_req = req.clone();
                internal_req.external_tsa_url = None;
                issue_internal_fallback_timestamp_token(
                    &tsa_cert,
                    &self.keystore,
                    &internal_req,
                    serial,
                    now_secs,
                    err.to_string(),
                )
            }
        }
    }

    /// Verifies a previously issued [`TimestampToken`] (internal, internal
    /// fallback, or external RFC 3161 CMS token).
    pub fn verify_timestamp(
        &self,
        tenant_id: &str,
        token: &TimestampToken,
        expected_imprint_hex: &str,
        expected_hash_alg: DigestAlgorithm,
        expected_nonce: Option<u64>,
    ) -> Result<(), TsaError> {
        if token.source == TsaTokenSource::External {
            return verify_external_timestamp_token(
                token,
                expected_imprint_hex,
                expected_hash_alg,
                expected_nonce,
            );
        }
        let guard = self.lock_tenants();
        let ca = guard
            .get(tenant_id)
            .and_then(|t| t.core.ca.as_ref())
            .ok_or(TsaError::TsaNotConfigured)?;
        let tsa_cert = ca
            .certs
            .get(&token.tsa_cert_id)
            .ok_or(TsaError::TsaNotConfigured)?;
        verify_timestamp_token(
            token,
            tsa_cert,
            expected_imprint_hex,
            expected_hash_alg,
            expected_nonce,
        )
    }

    // --------------------------------------------------------- Trust Rules API

    /// Previews a publisher+product trust rule proposal (Palisade signer rule +
    /// OS-native RSA-only rule).
    pub fn preview_trust_rule(
        &self,
        tenant_id: &str,
        req: &TrustRuleRequest,
    ) -> Result<TrustRuleProposal, SigningError> {
        let guard = self.lock_tenants();
        let ca = guard
            .get(tenant_id)
            .and_then(|t| t.core.ca.as_ref())
            .ok_or(CaError::CaNotConfigured)?;
        Ok(generate_trust_rule(ca, req)?)
    }

    // -------------------------------------------------------- Signing Jobs API

    /// Submits a signing job, enforcing all pre-sign policy checks, MFA/workload
    /// authentication, rate limits, anomaly detection, optional two-person
    /// approval, signing, RFC 3161 timestamping, artefact inventory indexing,
    /// and append-only hash-chained audit logging.
    pub fn submit_signing_job(
        &self,
        tenant_id: &str,
        requester: SigningRequester,
        req: SubmitSigningJobRequest,
        now_secs: i64,
    ) -> Result<SigningJobRecord, SigningError> {
        let rate_cfg = self
            .rate_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        // Phase 1: Validate certificate, input, rate limits, auth, and pre-sign checks.
        let mut guard = self.lock_tenants();
        let t = guard.entry(tenant_id.to_owned()).or_default();

        // Check per-requester sliding-window rate limit first.
        let req_window = t
            .core
            .requester_windows
            .entry(requester.id().to_owned())
            .or_default();
        while req_window
            .front()
            .is_some_and(|&ts| now_secs.saturating_sub(ts) >= rate_cfg.rate_window_secs)
        {
            let _ = req_window.pop_front();
        }
        if req_window.len() >= rate_cfg.max_jobs_per_window {
            let oldest = req_window.front().copied().unwrap_or(now_secs);
            let retry_after = rate_cfg
                .rate_window_secs
                .saturating_sub(now_secs.saturating_sub(oldest))
                .max(1);
            append_signing_audit(
                t,
                tenant_id,
                None,
                &req.signing_cert_id,
                &requester,
                "denied",
                Some(format!("rate limit exceeded (retry after {retry_after}s)")),
                None,
                None,
                &req.metadata,
                Vec::new(),
                now_secs,
            );
            return Err(SigningError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        req_window.push_back(now_secs);

        // Locate CA and target certificate.
        let cert = {
            let ca = t.core.ca.as_ref().ok_or(CaError::CaNotConfigured)?;
            ca.certs
                .get(&req.signing_cert_id)
                .ok_or_else(|| CaError::CertificateNotFound(req.signing_cert_id.clone()))?
                .clone()
        };

        // Parse & validate input size / hashes.
        let DecodedSigningInput {
            digest_only,
            payload_bytes,
            pre_sign_sha256,
            digest_alg,
        } = match decode_signing_input(&req, &cert) {
            Ok(v) => v,
            Err(err) => {
                append_signing_audit(
                    t,
                    tenant_id,
                    None,
                    &cert.id,
                    &requester,
                    "denied",
                    Some(err.to_string()),
                    None,
                    None,
                    &req.metadata,
                    Vec::new(),
                    now_secs,
                );
                return Err(err);
            }
        };

        // Detect anomalies (volume spike, off-pipeline, new requester).
        let anomalies = detect_anomalies(t, &cert, &requester, &req.metadata, &rate_cfg, now_secs);

        // Run all pre-sign policy checks (refusals are recorded in the audit chain).
        if let Err(err) = evaluate_pre_sign_policy(
            &cert,
            &requester,
            &req,
            payload_bytes.as_deref(),
            &pre_sign_sha256,
            self.scanner.as_ref(),
            now_secs,
        ) {
            t.core.job_seq = t.core.job_seq.saturating_add(1);
            let denied_id = format!("signjob-{:06}", t.core.job_seq);
            let denied_record = SigningJobRecord {
                id: denied_id.clone(),
                tenant_id: tenant_id.to_owned(),
                signing_cert_id: cert.id.clone(),
                signing_cert_cn: cert.subject_cn.clone(),
                format: req.format,
                digest_only,
                requester: requester.clone(),
                metadata: req.metadata.clone(),
                signed_metadata: req.signed_metadata.clone(),
                status: SigningJobStatus::Denied,
                created_at_secs: now_secs,
                completed_at_secs: Some(now_secs),
                approved_by: None,
                decision_reason: Some(err.to_string()),
                output: None,
                anomalies: anomalies.clone(),
            };
            t.jobs.insert(denied_id.clone(), denied_record);
            append_signing_audit(
                t,
                tenant_id,
                Some(denied_id),
                &cert.id,
                &requester,
                "denied",
                Some(err.to_string()),
                Some(pre_sign_sha256),
                None,
                &req.metadata,
                anomalies,
                now_secs,
            );
            return Err(err);
        }

        // Allocate job ID.
        t.core.job_seq = t.core.job_seq.saturating_add(1);
        let job_id = format!("signjob-{:06}", t.core.job_seq);

        // Release-tier two-person approval gate.
        if cert.signing_policy.require_two_person_approval {
            let pending = SigningJobRecord {
                id: job_id.clone(),
                tenant_id: tenant_id.to_owned(),
                signing_cert_id: cert.id.clone(),
                signing_cert_cn: cert.subject_cn.clone(),
                format: req.format,
                digest_only,
                requester: requester.clone(),
                metadata: req.metadata.clone(),
                signed_metadata: req.signed_metadata.clone(),
                status: SigningJobStatus::PendingApproval,
                created_at_secs: now_secs,
                completed_at_secs: None,
                approved_by: None,
                decision_reason: Some("awaiting second-person release-tier approval".to_owned()),
                output: None,
                anomalies: anomalies.clone(),
            };
            t.jobs.insert(job_id.clone(), pending.clone());
            t.pending_exec.insert(
                job_id.clone(),
                PendingExecutionData {
                    input: req.input,
                    digest_algorithm: digest_alg,
                    timestamp: req.timestamp,
                    external_tsa_url: req.external_tsa_url,
                    pre_sign_sha256: pre_sign_sha256.clone(),
                    payload_bytes,
                },
            );
            append_signing_audit(
                t,
                tenant_id,
                Some(job_id),
                &cert.id,
                &requester,
                "pending_approval",
                None,
                Some(pre_sign_sha256),
                None,
                &req.metadata,
                anomalies,
                now_secs,
            );
            return Ok(pending);
        }

        // Execute signing immediately.
        let exec = PendingExecutionData {
            input: req.input,
            digest_algorithm: digest_alg,
            timestamp: req.timestamp,
            external_tsa_url: req.external_tsa_url,
            pre_sign_sha256,
            payload_bytes,
        };
        let signed = execute_signing_job(
            t,
            tenant_id,
            &self.keystore,
            &self.tsa_client,
            &cert,
            job_id,
            req.format,
            digest_only,
            requester,
            req.metadata,
            req.signed_metadata,
            exec,
            anomalies,
            None,
            now_secs,
        )?;
        Ok(signed)
    }

    /// Asynchronous counterpart of [`Self::submit_signing_job`] that contacts
    /// an external RFC 3161 TSA over HTTP(S) without holding internal locks
    /// across network I/O.
    pub async fn submit_signing_job_async(
        &self,
        tenant_id: &str,
        requester: SigningRequester,
        req: SubmitSigningJobRequest,
        now_secs: i64,
    ) -> Result<SigningJobRecord, SigningError> {
        let rate_cfg = self
            .rate_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        // Phase 1 (under lock): validate rate limit, cert, input, policy, and two-person gate.
        let (
            cert,
            job_id,
            format,
            digest_only,
            metadata,
            signed_metadata,
            exec,
            anomalies,
            tsa_cfg,
        ) = {
            let mut guard = self.lock_tenants();
            let t = guard.entry(tenant_id.to_owned()).or_default();

            let req_window = t
                .core
                .requester_windows
                .entry(requester.id().to_owned())
                .or_default();
            while req_window
                .front()
                .is_some_and(|&ts| now_secs.saturating_sub(ts) >= rate_cfg.rate_window_secs)
            {
                let _ = req_window.pop_front();
            }
            if req_window.len() >= rate_cfg.max_jobs_per_window {
                let oldest = req_window.front().copied().unwrap_or(now_secs);
                let retry_after = rate_cfg
                    .rate_window_secs
                    .saturating_sub(now_secs.saturating_sub(oldest))
                    .max(1);
                append_signing_audit(
                    t,
                    tenant_id,
                    None,
                    &req.signing_cert_id,
                    &requester,
                    "denied",
                    Some(format!("rate limit exceeded (retry after {retry_after}s)")),
                    None,
                    None,
                    &req.metadata,
                    Vec::new(),
                    now_secs,
                );
                return Err(SigningError::RateLimited {
                    retry_after_secs: retry_after,
                });
            }
            req_window.push_back(now_secs);

            let cert = {
                let ca = t.core.ca.as_ref().ok_or(CaError::CaNotConfigured)?;
                ca.certs
                    .get(&req.signing_cert_id)
                    .ok_or_else(|| CaError::CertificateNotFound(req.signing_cert_id.clone()))?
                    .clone()
            };

            let DecodedSigningInput {
                digest_only,
                payload_bytes,
                pre_sign_sha256,
                digest_alg,
            } = match decode_signing_input(&req, &cert) {
                Ok(v) => v,
                Err(err) => {
                    append_signing_audit(
                        t,
                        tenant_id,
                        None,
                        &cert.id,
                        &requester,
                        "denied",
                        Some(err.to_string()),
                        None,
                        None,
                        &req.metadata,
                        Vec::new(),
                        now_secs,
                    );
                    return Err(err);
                }
            };

            let anomalies =
                detect_anomalies(t, &cert, &requester, &req.metadata, &rate_cfg, now_secs);

            if let Err(err) = evaluate_pre_sign_policy(
                &cert,
                &requester,
                &req,
                payload_bytes.as_deref(),
                &pre_sign_sha256,
                self.scanner.as_ref(),
                now_secs,
            ) {
                t.core.job_seq = t.core.job_seq.saturating_add(1);
                let denied_id = format!("signjob-{:06}", t.core.job_seq);
                let denied_record = SigningJobRecord {
                    id: denied_id.clone(),
                    tenant_id: tenant_id.to_owned(),
                    signing_cert_id: cert.id.clone(),
                    signing_cert_cn: cert.subject_cn.clone(),
                    format: req.format,
                    digest_only,
                    requester: requester.clone(),
                    metadata: req.metadata.clone(),
                    signed_metadata: req.signed_metadata.clone(),
                    status: SigningJobStatus::Denied,
                    created_at_secs: now_secs,
                    completed_at_secs: Some(now_secs),
                    approved_by: None,
                    decision_reason: Some(err.to_string()),
                    output: None,
                    anomalies: anomalies.clone(),
                };
                t.jobs.insert(denied_id.clone(), denied_record);
                append_signing_audit(
                    t,
                    tenant_id,
                    Some(denied_id),
                    &cert.id,
                    &requester,
                    "denied",
                    Some(err.to_string()),
                    Some(pre_sign_sha256),
                    None,
                    &req.metadata,
                    anomalies,
                    now_secs,
                );
                return Err(err);
            }

            t.core.job_seq = t.core.job_seq.saturating_add(1);
            let job_id = format!("signjob-{:06}", t.core.job_seq);

            if cert.signing_policy.require_two_person_approval {
                let pending = SigningJobRecord {
                    id: job_id.clone(),
                    tenant_id: tenant_id.to_owned(),
                    signing_cert_id: cert.id.clone(),
                    signing_cert_cn: cert.subject_cn.clone(),
                    format: req.format,
                    digest_only,
                    requester: requester.clone(),
                    metadata: req.metadata.clone(),
                    signed_metadata: req.signed_metadata.clone(),
                    status: SigningJobStatus::PendingApproval,
                    created_at_secs: now_secs,
                    completed_at_secs: None,
                    approved_by: None,
                    decision_reason: Some(
                        "awaiting second-person release-tier approval".to_owned(),
                    ),
                    output: None,
                    anomalies: anomalies.clone(),
                };
                t.jobs.insert(job_id.clone(), pending.clone());
                t.pending_exec.insert(
                    job_id.clone(),
                    PendingExecutionData {
                        input: req.input,
                        digest_algorithm: digest_alg,
                        timestamp: req.timestamp,
                        external_tsa_url: req.external_tsa_url,
                        pre_sign_sha256: pre_sign_sha256.clone(),
                        payload_bytes,
                    },
                );
                append_signing_audit(
                    t,
                    tenant_id,
                    Some(job_id),
                    &cert.id,
                    &requester,
                    "pending_approval",
                    None,
                    Some(pre_sign_sha256),
                    None,
                    &req.metadata,
                    anomalies,
                    now_secs,
                );
                return Ok(pending);
            }

            let exec = PendingExecutionData {
                input: req.input,
                digest_algorithm: digest_alg,
                timestamp: req.timestamp,
                external_tsa_url: req.external_tsa_url,
                pre_sign_sha256,
                payload_bytes,
            };
            let tsa_cfg = t.core.tsa_config.clone();
            (
                cert,
                job_id,
                req.format,
                digest_only,
                req.metadata,
                req.signed_metadata,
                exec,
                anomalies,
                tsa_cfg,
            )
        };

        // Phase 2 (no lock held): sign artefact and optionally fetch external RFC 3161 timestamp.
        let computed = compute_signature_artifact(
            &self.keystore,
            &cert,
            format,
            digest_only,
            &metadata,
            signed_metadata,
            &exec,
            now_secs,
        )?;

        let timestamp_token = if exec.timestamp {
            self.fetch_job_timestamp_async(
                tenant_id,
                &tsa_cfg,
                exec.external_tsa_url.as_deref(),
                &computed.sig_imprint_hex,
                exec.digest_algorithm,
                now_secs,
            )
            .await?
        } else {
            None
        };

        // Phase 3 (under lock): re-verify live cert is still active/valid after any
        // async TSA wait, then persist signed job, artefact index, and audit chain.
        let mut guard = self.lock_tenants();
        let t = guard.entry(tenant_id.to_owned()).or_default();
        ensure_live_cert_active(t, &cert.id, now_secs)?;
        finalize_signing_job(
            t,
            tenant_id,
            &cert,
            job_id,
            format,
            digest_only,
            requester,
            metadata,
            exec,
            computed,
            timestamp_token,
            anomalies,
            None,
            now_secs,
        )
    }

    /// Second-person approval for a pending signing job.
    /// Enforces separation of duties (`approver_id != job.requester.id()`),
    /// certificate validity (`not_before_secs <= now_secs <= not_after_secs`),
    /// and fresh step-up MFA for release-tier certificates.
    ///
    /// For HTTP/interactive approvals (which unconditionally require fresh
    /// step-up MFA), use [`Self::approve_signing_job_with_mfa`].
    pub fn approve_signing_job(
        &self,
        tenant_id: &str,
        job_id: &str,
        approver_id: &str,
        now_secs: i64,
    ) -> Result<SigningJobRecord, SigningError> {
        self.approve_signing_job_inner(tenant_id, job_id, approver_id, None, false, now_secs)
    }

    /// Second-person approval for a pending signing job with an explicit
    /// approver step-up MFA verification timestamp.
    ///
    /// Enforces separation of duties (`approver_id != job.requester.id()`),
    /// certificate validity (`not_before_secs <= now_secs <= not_after_secs`),
    /// and unconditionally requires fresh step-up MFA
    /// (`0 <= now_secs - mfa_ts <= max_mfa_age_secs`).
    pub fn approve_signing_job_with_mfa(
        &self,
        tenant_id: &str,
        job_id: &str,
        approver_id: &str,
        approver_mfa_verified_at_secs: Option<i64>,
        now_secs: i64,
    ) -> Result<SigningJobRecord, SigningError> {
        self.approve_signing_job_inner(
            tenant_id,
            job_id,
            approver_id,
            approver_mfa_verified_at_secs,
            true,
            now_secs,
        )
    }

    fn approve_signing_job_inner(
        &self,
        tenant_id: &str,
        job_id: &str,
        approver_id: &str,
        approver_mfa_verified_at_secs: Option<i64>,
        require_mfa: bool,
        now_secs: i64,
    ) -> Result<SigningJobRecord, SigningError> {
        let mut guard = self.lock_tenants();
        let t = guard
            .get_mut(tenant_id)
            .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?;
        let job = t
            .jobs
            .get(job_id)
            .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?
            .clone();

        if job.status != SigningJobStatus::PendingApproval {
            return Err(SigningError::ApprovalError(format!(
                "job '{job_id}' is not pending approval"
            )));
        }
        if approver_id.trim().is_empty() || approver_id == job.requester.id() {
            return Err(SigningError::ApprovalError(
                "separation of duties: requester cannot approve their own signing job".to_owned(),
            ));
        }

        let cert = t
            .core
            .ca
            .as_ref()
            .and_then(|ca| ca.certs.get(&job.signing_cert_id))
            .ok_or_else(|| CaError::CertificateNotFound(job.signing_cert_id.clone()))?
            .clone();
        if cert.status != CertificateStatus::Active
            || now_secs < cert.not_before_secs
            || now_secs > cert.not_after_secs
        {
            return Err(SigningError::PolicyDenied(
                "signing certificate is no longer active or valid".to_owned(),
            ));
        }

        let max_age = cert
            .signing_policy
            .max_mfa_age_secs
            .clamp(60, MAX_HUMAN_MFA_CACHE_SECS);
        if cert.signing_policy.release_tier
            || require_mfa
            || approver_mfa_verified_at_secs.is_some()
        {
            let Some(mfa_ts) = approver_mfa_verified_at_secs else {
                return Err(SigningError::MfaStepUpRequired {
                    max_age_secs: max_age,
                });
            };
            let age = now_secs.saturating_sub(mfa_ts);
            if age < 0 || age > max_age {
                return Err(SigningError::MfaStepUpRequired {
                    max_age_secs: max_age,
                });
            }
        }

        let mut exec = t.pending_exec.remove(job_id).ok_or_else(|| {
            SigningError::ApprovalError("pending job execution payload missing".to_owned())
        })?;
        exec.decode_payload()?;

        execute_signing_job(
            t,
            tenant_id,
            &self.keystore,
            &self.tsa_client,
            &cert,
            job.id,
            job.format,
            job.digest_only,
            job.requester,
            job.metadata,
            job.signed_metadata,
            exec,
            job.anomalies,
            Some(approver_id.to_owned()),
            now_secs,
        )
    }

    /// Asynchronous counterpart of [`Self::approve_signing_job_with_mfa`] that
    /// contacts an external RFC 3161 TSA over HTTP(S) without holding locks
    /// across network I/O and keeps the pending job intact if the external TSA
    /// fails.
    pub async fn approve_signing_job_with_mfa_async(
        &self,
        tenant_id: &str,
        job_id: &str,
        approver_id: &str,
        approver_mfa_verified_at_secs: Option<i64>,
        now_secs: i64,
    ) -> Result<SigningJobRecord, SigningError> {
        let (job, cert, mut exec, tsa_cfg) = {
            let guard = self.lock_tenants();
            let t = guard
                .get(tenant_id)
                .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?;
            let job = t
                .jobs
                .get(job_id)
                .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?
                .clone();

            if job.status != SigningJobStatus::PendingApproval {
                return Err(SigningError::ApprovalError(format!(
                    "job '{job_id}' is not pending approval"
                )));
            }
            if approver_id.trim().is_empty() || approver_id == job.requester.id() {
                return Err(SigningError::ApprovalError(
                    "separation of duties: requester cannot approve their own signing job"
                        .to_owned(),
                ));
            }

            let cert = t
                .core
                .ca
                .as_ref()
                .and_then(|ca| ca.certs.get(&job.signing_cert_id))
                .ok_or_else(|| CaError::CertificateNotFound(job.signing_cert_id.clone()))?
                .clone();
            if cert.status != CertificateStatus::Active
                || now_secs < cert.not_before_secs
                || now_secs > cert.not_after_secs
            {
                return Err(SigningError::PolicyDenied(
                    "signing certificate is no longer active or valid".to_owned(),
                ));
            }

            let max_age = cert
                .signing_policy
                .max_mfa_age_secs
                .clamp(60, MAX_HUMAN_MFA_CACHE_SECS);
            let Some(mfa_ts) = approver_mfa_verified_at_secs else {
                return Err(SigningError::MfaStepUpRequired {
                    max_age_secs: max_age,
                });
            };
            let age = now_secs.saturating_sub(mfa_ts);
            if age < 0 || age > max_age {
                return Err(SigningError::MfaStepUpRequired {
                    max_age_secs: max_age,
                });
            }

            let exec = t
                .pending_exec
                .get(job_id)
                .ok_or_else(|| {
                    SigningError::ApprovalError("pending job execution payload missing".to_owned())
                })?
                .clone();
            (job, cert, exec, t.core.tsa_config.clone())
        };

        exec.decode_payload()?;

        let computed = compute_signature_artifact(
            &self.keystore,
            &cert,
            job.format,
            job.digest_only,
            &job.metadata,
            job.signed_metadata.clone(),
            &exec,
            now_secs,
        )?;

        let timestamp_token = if exec.timestamp {
            self.fetch_job_timestamp_async(
                tenant_id,
                &tsa_cfg,
                exec.external_tsa_url.as_deref(),
                &computed.sig_imprint_hex,
                exec.digest_algorithm,
                now_secs,
            )
            .await?
        } else {
            None
        };

        let mut guard = self.lock_tenants();
        let t = guard
            .get_mut(tenant_id)
            .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?;
        let current_status = t
            .jobs
            .get(job_id)
            .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?
            .status;
        if current_status != SigningJobStatus::PendingApproval {
            return Err(SigningError::ApprovalError(format!(
                "job '{job_id}' is not pending approval"
            )));
        }
        ensure_live_cert_active(t, &cert.id, now_secs)?;
        let _ = t.pending_exec.remove(job_id);

        finalize_signing_job(
            t,
            tenant_id,
            &cert,
            job.id,
            job.format,
            job.digest_only,
            job.requester,
            job.metadata,
            exec,
            computed,
            timestamp_token,
            job.anomalies,
            Some(approver_id.to_owned()),
            now_secs,
        )
    }

    async fn fetch_job_timestamp_async(
        &self,
        tenant_id: &str,
        tsa_cfg: &TsaConfig,
        req_external_url: Option<&str>,
        sig_imprint_hex: &str,
        digest_algorithm: DigestAlgorithm,
        now_secs: i64,
    ) -> Result<Option<TimestampToken>, SigningError> {
        if let Some((ext_url, fallback_to_internal)) =
            resolve_external_tsa_target(tsa_cfg, req_external_url)
        {
            let ts_req = TimestampRequest {
                message_imprint_hex: sig_imprint_hex.to_owned(),
                hash_algorithm: digest_algorithm,
                nonce: None,
                external_tsa_url: None,
            };
            match self.tsa_client.request_timestamp(&ext_url, &ts_req).await {
                Ok(tok) => return Ok(Some(tok)),
                Err(err) => {
                    if !fallback_to_internal || !is_fallback_eligible_tsa_error(&err) {
                        return Err(SigningError::Tsa(err));
                    }
                    let mut guard = self.lock_tenants();
                    let t = guard.get_mut(tenant_id).ok_or_else(|| {
                        SigningError::Tsa(TsaError::ExternalTsaFailed(format!(
                            "{err}; internal fallback TSA is not configured"
                        )))
                    })?;
                    let (tsa_cert, ts_serial) =
                        next_internal_tsa_cert_and_serial(t).map_err(|_| {
                            SigningError::Tsa(TsaError::ExternalTsaFailed(format!(
                                "{err}; internal fallback TSA certificate is not configured"
                            )))
                        })?;
                    let fb_req = TimestampRequest {
                        message_imprint_hex: sig_imprint_hex.to_owned(),
                        hash_algorithm: digest_algorithm,
                        nonce: Some(ts_serial),
                        external_tsa_url: None,
                    };
                    return Ok(Some(issue_internal_fallback_timestamp_token(
                        &tsa_cert,
                        &self.keystore,
                        &fb_req,
                        ts_serial,
                        now_secs,
                        err.to_string(),
                    )?));
                }
            }
        }

        let mut guard = self.lock_tenants();
        let Some(t) = guard.get_mut(tenant_id) else {
            return Ok(None);
        };
        let Ok((tsa_cert, ts_serial)) = next_internal_tsa_cert_and_serial(t) else {
            return Ok(None);
        };
        let ts_req = TimestampRequest {
            message_imprint_hex: sig_imprint_hex.to_owned(),
            hash_algorithm: digest_algorithm,
            nonce: Some(ts_serial),
            external_tsa_url: None,
        };
        Ok(Some(issue_timestamp_token(
            &tsa_cert,
            &self.keystore,
            &ts_req,
            ts_serial,
            now_secs,
        )?))
    }

    /// Rejects a pending release-tier signing job.
    pub fn reject_signing_job(
        &self,
        tenant_id: &str,
        job_id: &str,
        reviewer_id: &str,
        reason: &str,
        now_secs: i64,
    ) -> Result<SigningJobRecord, SigningError> {
        let mut guard = self.lock_tenants();
        let t = guard
            .get_mut(tenant_id)
            .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?;
        let job = t
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| SigningError::JobNotFound(job_id.to_owned()))?;
        if job.status != SigningJobStatus::PendingApproval {
            return Err(SigningError::ApprovalError(format!(
                "job '{job_id}' is not pending approval"
            )));
        }
        job.status = SigningJobStatus::Rejected;
        job.completed_at_secs = Some(now_secs);
        job.approved_by = Some(reviewer_id.to_owned());
        job.decision_reason = Some(reason.trim().to_owned());
        let updated = job.clone();
        let _ = t.pending_exec.remove(job_id);

        append_signing_audit(
            t,
            tenant_id,
            Some(updated.id.clone()),
            &updated.signing_cert_id,
            &updated.requester,
            "rejected",
            Some(format!("rejected by {reviewer_id}: {}", reason.trim())),
            None,
            None,
            &updated.metadata,
            updated.anomalies.clone(),
            now_secs,
        );
        Ok(updated)
    }

    /// Lists all signing jobs for a tenant.
    #[must_use]
    pub fn list_signing_jobs(&self, tenant_id: &str) -> Vec<SigningJobRecord> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .map(|t| t.jobs.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Gets one signing job by ID.
    #[must_use]
    pub fn get_signing_job(&self, tenant_id: &str, job_id: &str) -> Option<SigningJobRecord> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .and_then(|t| t.jobs.get(job_id).cloned())
    }

    /// Looks up signed artefacts in the inventory by either pre-sign or
    /// post-sign SHA-256 hash.
    #[must_use]
    pub fn lookup_artefacts_by_hash(
        &self,
        tenant_id: &str,
        sha256_hex: &str,
    ) -> Vec<SignedArtefactRecord> {
        let key = sha256_hex.trim().to_ascii_lowercase();
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .and_then(|t| t.artefacts_by_hash.get(&key).cloned())
            .unwrap_or_default()
    }

    /// Returns the append-only signing audit log entries for a tenant.
    #[must_use]
    pub fn list_signing_audit(&self, tenant_id: &str) -> Vec<SigningAuditEntry> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .map(|t| t.audit_log.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Verifies the cryptographic SHA-256 hash chain over the tenant's signing audit log.
    #[must_use]
    pub fn verify_signing_audit_chain(&self, tenant_id: &str) -> SigningAuditVerification {
        let guard = self.lock_tenants();
        let Some(t) = guard.get(tenant_id) else {
            return SigningAuditVerification {
                valid: true,
                entries_checked: 0,
                broken_at_seq: None,
                head_hash: SIGNING_AUDIT_GENESIS_HASH.to_owned(),
            };
        };
        verify_audit_entries(t.audit_log.values())
    }
}

// ============================================================================
// Signing job execution, policy evaluation, and PKCS#7 / format encoding
// ============================================================================

struct DecodedSigningInput {
    digest_only: bool,
    payload_bytes: Option<Vec<u8>>,
    pre_sign_sha256: String,
    digest_alg: DigestAlgorithm,
}

fn decode_signing_input(
    req: &SubmitSigningJobRequest,
    cert: &CertificateRecord,
) -> Result<DecodedSigningInput, SigningError> {
    let digest_alg = req
        .digest_algorithm
        .unwrap_or_else(|| cert.algorithm.default_digest());

    match &req.input {
        SigningInput::FullArtefact {
            payload_b64,
            declared_size_bytes,
        } => {
            if let Some(sz) = declared_size_bytes
                && *sz > MAX_UPLOAD_BYTES
            {
                return Err(SigningError::PayloadTooLarge {
                    size_bytes: *sz,
                    max_bytes: MAX_UPLOAD_BYTES,
                });
            }
            let raw = B64
                .decode(payload_b64.trim())
                .map_err(|_| SigningError::InvalidInput("invalid base64 payload_b64".to_owned()))?;
            let actual_size = u64::try_from(raw.len()).unwrap_or(u64::MAX);
            if actual_size > MAX_UPLOAD_BYTES {
                return Err(SigningError::PayloadTooLarge {
                    size_bytes: actual_size,
                    max_bytes: MAX_UPLOAD_BYTES,
                });
            }
            if raw.is_empty() {
                return Err(SigningError::InvalidInput(
                    "artefact payload must not be empty".to_owned(),
                ));
            }
            let pre_hash = sha256_hex(&raw);
            Ok(DecodedSigningInput {
                digest_only: false,
                payload_bytes: Some(raw),
                pre_sign_sha256: pre_hash,
                digest_alg,
            })
        }
        SigningInput::DigestOnly {
            digest_hex,
            digest_algorithm,
            file_size_bytes,
        } => {
            if *file_size_bytes == 0 {
                return Err(SigningError::InvalidInput(
                    "digest_only file_size_bytes must be > 0".to_owned(),
                ));
            }
            let bytes = super::ca::decode_hex_bytes(digest_hex)
                .map_err(|e| SigningError::InvalidInput(e.to_string()))?;
            if bytes.len() != digest_algorithm.output_len() {
                return Err(SigningError::InvalidInput(format!(
                    "digest length {} does not match {}",
                    bytes.len(),
                    digest_algorithm.as_str()
                )));
            }
            Ok(DecodedSigningInput {
                digest_only: true,
                payload_bytes: None,
                pre_sign_sha256: hex_lower(&bytes),
                digest_alg: *digest_algorithm,
            })
        }
        SigningInput::CatalogHashes { entries } => {
            if req.format != SigningFormat::Catalog {
                return Err(SigningError::InvalidInput(
                    "catalog_hashes input is only valid for format='catalog'".to_owned(),
                ));
            }
            if entries.is_empty() {
                return Err(SigningError::InvalidInput(
                    "catalog_hashes must contain at least one file hash entry".to_owned(),
                ));
            }
            let mut hasher = Sha256::new();
            for entry in entries {
                if entry.path.trim().is_empty() {
                    return Err(SigningError::InvalidInput(
                        "catalog entry path must not be empty".to_owned(),
                    ));
                }
                let h = super::ca::decode_hex_bytes(&entry.sha256)
                    .map_err(|e| SigningError::InvalidInput(e.to_string()))?;
                if h.len() != 32 {
                    return Err(SigningError::InvalidInput(
                        "catalog entry sha256 must be 32 bytes (64 hex chars)".to_owned(),
                    ));
                }
                hasher.update(entry.path.as_bytes());
                hasher.update(b"\0");
                hasher.update(&h);
            }
            let pre_hash = hex_lower(&hasher.finalize());
            Ok(DecodedSigningInput {
                digest_only: false,
                payload_bytes: None,
                pre_sign_sha256: pre_hash,
                digest_alg,
            })
        }
    }
}

fn evaluate_pre_sign_policy(
    cert: &CertificateRecord,
    requester: &SigningRequester,
    req: &SubmitSigningJobRequest,
    payload: Option<&[u8]>,
    pre_sign_sha256: &str,
    scanner: &dyn MalwareScanner,
    now_secs: i64,
) -> Result<(), SigningError> {
    // 1. Certificate status & validity.
    if cert.status != CertificateStatus::Active {
        return Err(SigningError::PolicyDenied(format!(
            "signing certificate '{}' is {:?}",
            cert.id, cert.status
        )));
    }
    if now_secs < cert.not_before_secs || now_secs > cert.not_after_secs {
        return Err(SigningError::PolicyDenied(format!(
            "signing certificate '{}' is outside its validity window",
            cert.id
        )));
    }
    if cert.profile == Some(CertificateProfile::TimeStamping) {
        return Err(SigningError::PolicyDenied(
            "TSA certificates cannot be used to sign software artefacts".to_owned(),
        ));
    }
    if req.format == SigningFormat::Catalog
        && !matches!(
            cert.profile,
            Some(CertificateProfile::CatalogSigning | CertificateProfile::CodeSigning)
        )
    {
        return Err(SigningError::PolicyDenied(
            "catalog signing requires a catalog_signing or code_signing certificate".to_owned(),
        ));
    }

    let policy = &cert.signing_policy;

    // 2. Human step-up MFA (<= 1h cache) vs machine workload identity.
    match requester {
        SigningRequester::Human {
            mfa_verified_at_secs,
            ..
        } => {
            let max_age = policy.max_mfa_age_secs.clamp(60, MAX_HUMAN_MFA_CACHE_SECS);
            let Some(mfa_ts) = *mfa_verified_at_secs else {
                return Err(SigningError::MfaStepUpRequired {
                    max_age_secs: max_age,
                });
            };
            let age = now_secs.saturating_sub(mfa_ts);
            if age < 0 || age > max_age {
                return Err(SigningError::MfaStepUpRequired {
                    max_age_secs: max_age,
                });
            }
        }
        SigningRequester::MachineWorkload { workload_id, .. } => {
            if workload_id.trim().is_empty() {
                return Err(SigningError::PolicyDenied(
                    "machine workload identity must provide a non-empty workload_id".to_owned(),
                ));
            }
        }
    }

    // 3. Per-cert RBAC: allowed principals (`sign:<cert_id>`).
    if !policy.allowed_principals.is_empty()
        && !policy
            .allowed_principals
            .iter()
            .any(|p| p == requester.id())
    {
        return Err(SigningError::PolicyDenied(format!(
            "requester '{}' is not authorised to use signing certificate '{}'",
            requester.id(),
            cert.id
        )));
    }

    // 4. Per-cert RBAC: allowed formats.
    if !policy.allowed_formats.is_empty()
        && !policy
            .allowed_formats
            .iter()
            .any(|f| f.eq_ignore_ascii_case(req.format.as_str()))
    {
        return Err(SigningError::PolicyDenied(format!(
            "format '{}' is not permitted for signing certificate '{}'",
            req.format.as_str(),
            cert.id
        )));
    }

    // 5. Per-cert RBAC: allowed repositories.
    if !policy.allowed_repositories.is_empty() {
        let repo = match requester {
            // For machine workloads, trust ONLY the server-bound repository claim
            // on the workload identity — never untrusted `req.metadata.repository`.
            SigningRequester::MachineWorkload { repository, .. } => repository.as_deref(),
            SigningRequester::Human { .. } => req.metadata.repository.as_deref(),
        }
        .map(str::trim)
        .filter(|s| !s.is_empty());
        let Some(repo) = repo else {
            return Err(SigningError::PolicyDenied(
                "verified repository claim is required by this certificate's policy".to_owned(),
            ));
        };
        if !policy
            .allowed_repositories
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(repo))
        {
            return Err(SigningError::PolicyDenied(format!(
                "repository '{repo}' is not in certificate '{}' allowed_repositories",
                cert.id
            )));
        }
    }

    // 6. ProductName must match the certificate's allowed products.
    let product_name = req
        .metadata
        .product_name
        .as_deref()
        .or(req.signed_metadata.product.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if !policy.allowed_products.is_empty() {
        let Some(prod) = product_name else {
            return Err(SigningError::PolicyDenied(
                "ProductName is required and must match the certificate's allowed_products"
                    .to_owned(),
            ));
        };
        if !policy
            .allowed_products
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(prod))
        {
            return Err(SigningError::PolicyDenied(format!(
                "ProductName '{prod}' is not in certificate '{}' allowed_products",
                cert.id
            )));
        }
    }

    // 7. MSIX publisher must match certificate subject via exact CN= RDN equality.
    if req.format == SigningFormat::Msix
        && let Some(msix_pub) = req
            .metadata
            .msix_publisher
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && !msix_publisher_matches_cn(msix_pub, &cert.subject_cn)
    {
        return Err(SigningError::PolicyDenied(format!(
            "MSIX manifest publisher '{msix_pub}' does not match certificate subject '{}'",
            cert.subject_cn
        )));
    }

    // 8. `.sys` kernel driver files require explicit test_signing_driver opt-in.
    if req.format == SigningFormat::Pe
        && req
            .metadata
            .file_name
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().ends_with(".sys"))
        && !req.metadata.test_signing_driver
    {
        return Err(SigningError::PolicyDenied(
            ".sys files are restricted to test-signing scenarios (set test_signing_driver=true)"
                .to_owned(),
        ));
    }

    // 9. Reject already-signed foreign binaries unless `allow_countersign` is enabled.
    if !policy.allow_countersign
        && let Some(foreign) = detect_existing_foreign_signature(req, payload, &cert.subject_cn)
    {
        return Err(SigningError::PolicyDenied(format!(
            "artefact is already signed by another publisher ({foreign}); set allow_countersign on the certificate policy to permit counter-signing"
        )));
    }

    // 10. Pluggable malware scanner hook.
    let scan_verdict = scanner.scan(&MalwareScanRequest {
        tenant_id: cert.tenant_id.clone(),
        format: req.format,
        file_name: req.metadata.file_name.clone(),
        sha256: pre_sign_sha256.to_owned(),
        payload: payload.map(<[u8]>::to_vec),
    });
    match scan_verdict {
        MalwareScanVerdict::Clean => {}
        MalwareScanVerdict::Malicious {
            threat_name,
            engine,
        } => {
            return Err(SigningError::PolicyDenied(format!(
                "malware scanner '{engine}' flagged artefact as '{threat_name}'"
            )));
        }
        MalwareScanVerdict::Error(msg) => {
            return Err(SigningError::PolicyDenied(format!(
                "malware scanner failed closed: {msg}"
            )));
        }
    }

    Ok(())
}

/// Parses an MSIX manifest Publisher Distinguished Name (RFC 4514) and checks
/// that it contains exactly one `CN=` (or X.500 `id-at-commonName` OID `2.5.4.3`)
/// RDN whose unescaped value equals `subject_cn` (case-insensitively).
/// Multi-valued RDNs (`+` outside quotes/escapes) and malformed values
/// (unescaped `=` or embedded `"`) are rejected. Plain non-DN strings (no `=`)
/// must equal `subject_cn` exactly.
fn msix_publisher_matches_cn(msix_pub: &str, subject_cn: &str) -> bool {
    let expected = subject_cn.trim();
    if expected.is_empty() {
        return false;
    }
    let trimmed = msix_pub.trim();
    if !trimmed.contains('=') {
        return trimmed.eq_ignore_ascii_case(expected);
    }

    let Some(rdns) = split_dn_rdns(trimmed) else {
        return false;
    };
    let mut matched_cn: Option<String> = None;
    for rdn in rdns {
        let Some((raw_attr, raw_val)) = rdn.split_once('=') else {
            return false;
        };
        let attr = raw_attr.trim();
        if attr.is_empty() {
            return false;
        }
        let Some(val) = unescape_dn_value(raw_val) else {
            return false;
        };
        if is_cn_attr(attr) {
            if matched_cn.is_some() {
                // Reject ambiguous multiple CN= / 2.5.4.3= RDNs.
                return false;
            }
            matched_cn = Some(val);
        }
    }
    matched_cn.is_some_and(|cn| cn.eq_ignore_ascii_case(expected))
}

fn is_cn_attr(attr: &str) -> bool {
    attr.eq_ignore_ascii_case("CN") || attr == "2.5.4.3" || attr.eq_ignore_ascii_case("OID.2.5.4.3")
}

fn split_dn_rdns(dn: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in dn.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            // Reject multi-valued RDNs (unescaped `+` outside quotes) so
            // `O=Acme+CN=Attacker, CN=<subject_cn>` can never slip past.
            '+' if !in_quotes => return None,
            ',' if !in_quotes => {
                let seg = dn[start..idx].trim();
                if seg.is_empty() {
                    return None;
                }
                parts.push(seg);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return None;
    }
    let tail = dn[start..].trim();
    if tail.is_empty() {
        return None;
    }
    parts.push(tail);
    Some(parts)
}

fn unescape_dn_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (quoted, inner) = if trimmed.starts_with('"') {
        (true, trimmed.strip_prefix('"')?.strip_suffix('"')?)
    } else {
        (false, trimmed)
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next()?;
            out.push(next);
        } else if ch == '"' || (!quoted && ch == '=') {
            // Reject unescaped embedded quotes (e.g. `O="a""b"`) or unescaped `=`
            // inside unquoted values (e.g. `O=a=b`).
            return None;
        } else {
            out.push(ch);
        }
    }
    let out = out.trim().to_owned();
    (!out.is_empty()).then_some(out)
}

fn detect_existing_foreign_signature(
    req: &SubmitSigningJobRequest,
    payload: Option<&[u8]>,
    our_cn: &str,
) -> Option<String> {
    if let Some(existing_cn) = req
        .metadata
        .existing_signer_cn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !existing_cn.eq_ignore_ascii_case(our_cn)
    {
        return Some(existing_cn.to_owned());
    }

    let bytes = payload?;
    match req.format {
        SigningFormat::PowerShell | SigningFormat::Wsh => {
            let text = String::from_utf8_lossy(bytes);
            if text.contains("# SIG # Begin signature block")
                || text.contains("' SIG '' Begin signature block")
                || text.contains("// SIG // Begin signature block")
            {
                return Some("embedded script signature block".to_owned());
            }
        }
        SigningFormat::Pe if pe_has_certificate_table(bytes) => {
            return Some("existing PE Authenticode certificate table".to_owned());
        }
        _ => {}
    }
    None
}

/// Checks whether `bytes` starts with a PE/COFF header whose Security Data
/// Directory (index 4) has a non-zero offset and size.
fn pe_has_certificate_table(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew =
        u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if bytes.len() < e_lfanew.saturating_add(24 + 2) {
        return false;
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return false;
    }
    let opt_offset = e_lfanew + 24;
    let magic = u16::from_le_bytes([bytes[opt_offset], bytes[opt_offset + 1]]);
    // DataDirectory[4] (Certificate Table) offset from Optional Header start:
    // PE32 (0x10b): 96 + 4*8 = 128; PE32+ (0x20b): 112 + 4*8 = 144.
    let cert_dir_offset = match magic {
        0x10b => opt_offset + 128,
        0x20b => opt_offset + 144,
        _ => return false,
    };
    if bytes.len() < cert_dir_offset + 8 {
        return false;
    }
    let addr = u32::from_le_bytes([
        bytes[cert_dir_offset],
        bytes[cert_dir_offset + 1],
        bytes[cert_dir_offset + 2],
        bytes[cert_dir_offset + 3],
    ]);
    let size = u32::from_le_bytes([
        bytes[cert_dir_offset + 4],
        bytes[cert_dir_offset + 5],
        bytes[cert_dir_offset + 6],
        bytes[cert_dir_offset + 7],
    ]);
    addr != 0 && size != 0
}

fn detect_anomalies(
    state: &mut TenantSigningState,
    cert: &CertificateRecord,
    requester: &SigningRequester,
    metadata: &BuildMetadata,
    cfg: &SigningRateAndAnomalyConfig,
    now_secs: i64,
) -> Vec<SigningAnomaly> {
    let mut anomalies = Vec::new();

    // 1. Volume spike anomaly per certificate.
    let cert_win = state.core.cert_windows.entry(cert.id.clone()).or_default();
    while cert_win
        .front()
        .is_some_and(|&ts| now_secs.saturating_sub(ts) >= cfg.spike_window_secs)
    {
        let _ = cert_win.pop_front();
    }
    cert_win.push_back(now_secs);
    if cert_win.len() >= cfg.spike_threshold {
        anomalies.push(SigningAnomaly {
            kind: SigningAnomalyKind::VolumeSpike,
            message: format!(
                "signing volume spike on certificate '{}': {} jobs within {}s (threshold {})",
                cert.id,
                cert_win.len(),
                cfg.spike_window_secs,
                cfg.spike_threshold
            ),
            detected_at_secs: now_secs,
        });
    }

    // 2. Off-pipeline signing anomaly.
    if !cert.signing_policy.expected_pipelines.is_empty() {
        let _ = metadata;
        // Derive pipeline identity strictly from the server-bound requester,
        // never from untrusted `metadata.pipeline_name`.
        let pipeline = match requester {
            SigningRequester::MachineWorkload { pipeline_name, .. } => Some(pipeline_name.as_str()),
            SigningRequester::Human { .. } => None,
        }
        .map(str::trim)
        .filter(|s| !s.is_empty());
        let in_expected = pipeline.is_some_and(|p| {
            cert.signing_policy
                .expected_pipelines
                .iter()
                .any(|exp| exp.eq_ignore_ascii_case(p))
        });
        if !in_expected || matches!(requester, SigningRequester::Human { .. }) {
            anomalies.push(SigningAnomaly {
                kind: SigningAnomalyKind::OffPipeline,
                message: format!(
                    "off-pipeline signing request by '{}' ({}) on certificate '{}'",
                    requester.id(),
                    requester.identity_type(),
                    cert.id
                ),
                detected_at_secs: now_secs,
            });
        }
    }

    // 3. New requester anomaly (first time this requester uses a cert that
    //    already has established requester history).
    let known = state
        .core
        .known_requesters
        .entry(cert.id.clone())
        .or_default();
    if !known.is_empty() && !known.contains(requester.id()) {
        anomalies.push(SigningAnomaly {
            kind: SigningAnomalyKind::NewRequester,
            message: format!(
                "new requester '{}' signing with certificate '{}' for the first time",
                requester.id(),
                cert.id
            ),
            detected_at_secs: now_secs,
        });
    }
    known.insert(requester.id().to_owned());

    anomalies
}

fn resolve_external_tsa_target(
    tsa_config: &TsaConfig,
    req_override: Option<&str>,
) -> Option<(String, bool)> {
    if let Some(url) = req_override {
        let fallback = matches!(
            tsa_config,
            TsaConfig::External {
                fallback_to_internal: true,
                ..
            }
        );
        return Some((url.to_owned(), fallback));
    }
    if let TsaConfig::External {
        url,
        fallback_to_internal,
    } = tsa_config
    {
        return Some((url.clone(), *fallback_to_internal));
    }
    None
}

fn is_fallback_eligible_tsa_error(err: &TsaError) -> bool {
    !matches!(
        err,
        TsaError::SsrfBlocked(_)
            | TsaError::InvalidExternalUrl(_)
            | TsaError::InvalidMessageImprint(_)
    )
}

fn ensure_live_cert_active(
    state: &TenantSigningState,
    cert_id: &str,
    now_secs: i64,
) -> Result<(), SigningError> {
    let live = state
        .core
        .ca
        .as_ref()
        .and_then(|ca| ca.certs.get(cert_id))
        .ok_or_else(|| {
            SigningError::PolicyDenied(
                "signing certificate is no longer active or valid".to_owned(),
            )
        })?;
    if live.status != CertificateStatus::Active
        || now_secs < live.not_before_secs
        || now_secs > live.not_after_secs
    {
        return Err(SigningError::PolicyDenied(
            "signing certificate is no longer active or valid".to_owned(),
        ));
    }
    Ok(())
}

fn next_internal_tsa_cert_and_serial(
    state: &mut TenantSigningState,
) -> Result<(CertificateRecord, u64), TsaError> {
    let ca = state.core.ca.as_ref().ok_or(TsaError::TsaNotConfigured)?;
    let tsa_id = ca
        .tsa_cert_id
        .as_deref()
        .ok_or(TsaError::TsaNotConfigured)?;
    let tsa_cert = ca
        .certs
        .get(tsa_id)
        .ok_or(TsaError::TsaNotConfigured)?
        .clone();
    state.core.tsa_serial = state.core.tsa_serial.saturating_add(1);
    Ok((tsa_cert, state.core.tsa_serial))
}

struct ComputedSignature {
    signed_metadata: SignedMetadataAttributes,
    content_oid: &'static str,
    content_bytes: Vec<u8>,
    auth_attrs_der: Vec<u8>,
    signature_bytes: Vec<u8>,
    sig_imprint_hex: String,
}

#[allow(clippy::too_many_arguments)]
fn compute_signature_artifact(
    keystore: &Arc<dyn KeyStore>,
    cert: &CertificateRecord,
    format: SigningFormat,
    digest_only: bool,
    metadata: &BuildMetadata,
    mut signed_metadata: SignedMetadataAttributes,
    exec: &PendingExecutionData,
    now_secs: i64,
) -> Result<ComputedSignature, SigningError> {
    let key_id = cert.key_id.as_deref().ok_or_else(|| {
        SigningError::PolicyDenied("signing certificate has no online private key".to_owned())
    })?;

    // Populate non-PE signed metadata attributes from build metadata when omitted.
    if signed_metadata.product.is_none() {
        signed_metadata.product.clone_from(&metadata.product_name);
    }
    if signed_metadata.file_version.is_none() {
        signed_metadata.file_version.clone_from(&metadata.version);
    }
    if signed_metadata.original_filename.is_none() {
        signed_metadata
            .original_filename
            .clone_from(&metadata.file_name);
    }

    // Compute format-specific content to sign.
    let (content_oid, content_bytes) = match (&format, &exec.input) {
        (SigningFormat::Catalog, SigningInput::CatalogHashes { entries }) => {
            let ctl_der = build_catalog_ctl_der(entries, now_secs)?;
            (OID_CATALOG_LIST, ctl_der)
        }
        (SigningFormat::PowerShell, _) => {
            let bytes = exec
                .payload_bytes
                .as_deref()
                .unwrap_or(exec.pre_sign_sha256.as_bytes());
            // PowerShell SIP normalises script content as UTF-16LE.
            let text = String::from_utf8_lossy(bytes);
            let utf16_le: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            (OID_SPC_INDIRECT_DATA, utf16_le)
        }
        (SigningFormat::DetachedPkcs7, _) => {
            let bytes = exec
                .payload_bytes
                .as_deref()
                .unwrap_or(exec.pre_sign_sha256.as_bytes());
            (OID_PKCS7_DATA, bytes.to_vec())
        }
        _ => {
            let bytes = exec
                .payload_bytes
                .as_deref()
                .unwrap_or(exec.pre_sign_sha256.as_bytes());
            (OID_SPC_INDIRECT_DATA, bytes.to_vec())
        }
    };

    let content_digest = if digest_only {
        super::ca::decode_hex_bytes(&exec.pre_sign_sha256)
            .map_err(|e| SigningError::InvalidInput(e.to_string()))?
    } else {
        exec.digest_algorithm.hash(&content_bytes)
    };

    // Build authenticated attributes (including non-PE signed metadata attributes)
    // and sign them with the certificate's private key.
    let auth_attrs_der = build_authenticated_attributes_der(
        content_oid,
        &content_digest,
        format.is_non_pe().then_some(&signed_metadata),
    )?;
    let sig_digest = cert.algorithm.default_digest();
    let signature_bytes = keystore.sign(key_id, sig_digest, &auth_attrs_der)?;
    let sig_imprint_hex = hex_lower(&exec.digest_algorithm.hash(&signature_bytes));

    Ok(ComputedSignature {
        signed_metadata,
        content_oid,
        content_bytes,
        auth_attrs_der,
        signature_bytes,
        sig_imprint_hex,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_signing_job(
    state: &mut TenantSigningState,
    tenant_id: &str,
    keystore: &Arc<dyn KeyStore>,
    tsa_client: &ExternalTsaClient,
    cert: &CertificateRecord,
    job_id: String,
    format: SigningFormat,
    digest_only: bool,
    requester: SigningRequester,
    metadata: BuildMetadata,
    signed_metadata: SignedMetadataAttributes,
    exec: PendingExecutionData,
    anomalies: Vec<SigningAnomaly>,
    approved_by: Option<String>,
    now_secs: i64,
) -> Result<SigningJobRecord, SigningError> {
    let computed = compute_signature_artifact(
        keystore,
        cert,
        format,
        digest_only,
        &metadata,
        signed_metadata,
        &exec,
        now_secs,
    )?;

    // Optional RFC 3161 timestamping (enabled by default).
    let timestamp_token = if exec.timestamp {
        if let Some((ext_url, fallback_to_internal)) =
            resolve_external_tsa_target(&state.core.tsa_config, exec.external_tsa_url.as_deref())
        {
            let _ = tsa_client.validate_url(&ext_url)?;
            if !fallback_to_internal {
                return Err(SigningError::Tsa(TsaError::ExternalTsaFailed(
                    "external TSA requires async signing job execution (fallback_to_internal is false)"
                        .to_owned(),
                )));
            }
            let (tsa_cert, ts_serial) = next_internal_tsa_cert_and_serial(state)?;
            let ts_req = TimestampRequest {
                message_imprint_hex: computed.sig_imprint_hex.clone(),
                hash_algorithm: exec.digest_algorithm,
                nonce: Some(ts_serial),
                external_tsa_url: None,
            };
            Some(issue_internal_fallback_timestamp_token(
                &tsa_cert,
                keystore,
                &ts_req,
                ts_serial,
                now_secs,
                "synchronous signing call cannot contact external TSA; fell back to internal TSA"
                    .to_owned(),
            )?)
        } else if let Ok((tsa_cert, ts_serial)) = next_internal_tsa_cert_and_serial(state) {
            let ts_req = TimestampRequest {
                message_imprint_hex: computed.sig_imprint_hex.clone(),
                hash_algorithm: exec.digest_algorithm,
                nonce: Some(ts_serial),
                external_tsa_url: None,
            };
            Some(issue_timestamp_token(
                &tsa_cert, keystore, &ts_req, ts_serial, now_secs,
            )?)
        } else {
            None
        }
    } else {
        None
    };

    finalize_signing_job(
        state,
        tenant_id,
        cert,
        job_id,
        format,
        digest_only,
        requester,
        metadata,
        exec,
        computed,
        timestamp_token,
        anomalies,
        approved_by,
        now_secs,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_signing_job(
    state: &mut TenantSigningState,
    tenant_id: &str,
    cert: &CertificateRecord,
    job_id: String,
    format: SigningFormat,
    digest_only: bool,
    requester: SigningRequester,
    metadata: BuildMetadata,
    exec: PendingExecutionData,
    computed: ComputedSignature,
    timestamp_token: Option<TimestampToken>,
    anomalies: Vec<SigningAnomaly>,
    approved_by: Option<String>,
    now_secs: i64,
) -> Result<SigningJobRecord, SigningError> {
    let ComputedSignature {
        signed_metadata,
        content_oid,
        content_bytes,
        auth_attrs_der,
        signature_bytes,
        sig_imprint_hex: _,
    } = computed;

    // Assemble DER PKCS#7 ContentInfo(SignedData).
    let pkcs7_der = build_pkcs7_signed_data_der(
        cert,
        exec.digest_algorithm,
        content_oid,
        if format == SigningFormat::Catalog {
            Some(&content_bytes)
        } else {
            None
        },
        &auth_attrs_der,
        &signature_bytes,
    )?;

    // Produce format-specific signed output bytes (when not digest-only).
    let signed_artefact_bytes = if digest_only {
        None
    } else {
        match format {
            SigningFormat::PowerShell => {
                let raw = exec.payload_bytes.as_deref().unwrap_or(&[]);
                Some(append_powershell_signature_block(raw, &pkcs7_der))
            }
            SigningFormat::Wsh => {
                let raw = exec.payload_bytes.as_deref().unwrap_or(&[]);
                let is_vbs = metadata
                    .file_name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().ends_with(".vbs"));
                Some(append_wsh_signature_block(raw, &pkcs7_der, is_vbs))
            }
            SigningFormat::Catalog | SigningFormat::DetachedPkcs7 => Some(pkcs7_der.clone()),
            SigningFormat::Pe | SigningFormat::Msi | SigningFormat::Msix => {
                // Append PKCS#7 signature envelope to the artefact bytes for
                // post-sign integrity hashing and delivery.
                let mut combined = exec.payload_bytes.clone().unwrap_or_default();
                combined.extend_from_slice(&pkcs7_der);
                Some(combined)
            }
        }
    };

    let post_sign_sha256 = signed_artefact_bytes
        .as_deref()
        .map_or_else(|| sha256_hex(&pkcs7_der), sha256_hex);

    let output = SigningOutput {
        pre_sign_sha256: exec.pre_sign_sha256.clone(),
        post_sign_sha256: post_sign_sha256.clone(),
        pkcs7_signature_der_b64: B64.encode(&pkcs7_der),
        signed_artefact_b64: signed_artefact_bytes.as_deref().map(|b| B64.encode(b)),
        timestamp_token: timestamp_token.clone(),
        embedded_metadata: signed_metadata.clone(),
    };

    let record = SigningJobRecord {
        id: job_id.clone(),
        tenant_id: tenant_id.to_owned(),
        signing_cert_id: cert.id.clone(),
        signing_cert_cn: cert.subject_cn.clone(),
        format,
        digest_only,
        requester: requester.clone(),
        metadata: metadata.clone(),
        signed_metadata,
        status: SigningJobStatus::Signed,
        created_at_secs: now_secs,
        completed_at_secs: Some(now_secs),
        approved_by: approved_by.clone(),
        decision_reason: None,
        output: Some(output),
        anomalies: anomalies.clone(),
    };

    // Index in hash-searchable signed artefact inventory (both pre-sign and post-sign hashes).
    let artefact = SignedArtefactRecord {
        job_id: job_id.clone(),
        tenant_id: tenant_id.to_owned(),
        signing_cert_id: cert.id.clone(),
        signing_cert_cn: cert.subject_cn.clone(),
        format,
        pre_sign_sha256: exec.pre_sign_sha256.clone(),
        post_sign_sha256: post_sign_sha256.clone(),
        product_name: metadata.product_name.clone(),
        version: metadata.version.clone(),
        requester_id: requester.id().to_owned(),
        identity_type: requester.identity_type().to_owned(),
        signed_at_secs: now_secs,
        timestamp_gen_time_secs: timestamp_token.as_ref().map(|t| t.gen_time_secs),
        metadata: metadata.clone(),
    };
    state
        .artefacts_by_hash
        .or_default(exec.pre_sign_sha256.clone())
        .push(artefact.clone());
    if post_sign_sha256 != exec.pre_sign_sha256 {
        state
            .artefacts_by_hash
            .or_default(post_sign_sha256.clone())
            .push(artefact);
    }

    state.jobs.insert(job_id.clone(), record.clone());
    let decision = if approved_by.is_some() {
        "approved"
    } else {
        "signed"
    };
    append_signing_audit(
        state,
        tenant_id,
        Some(job_id),
        &cert.id,
        &requester,
        decision,
        approved_by.map(|a| format!("approved by {a}")),
        Some(exec.pre_sign_sha256),
        Some(post_sign_sha256),
        &metadata,
        anomalies,
        now_secs,
    );
    Ok(record)
}

fn build_catalog_ctl_der(
    entries: &[CatalogFileEntry],
    now_secs: i64,
) -> Result<Vec<u8>, SigningError> {
    let mut entry_ders = Vec::with_capacity(entries.len());
    for entry in entries {
        let hash_bytes = super::ca::decode_hex_bytes(&entry.sha256)
            .map_err(|e| SigningError::InvalidInput(e.to_string()))?;
        entry_ders.push(der_sequence(&[
            der_utf8_string(&entry.path)?,
            der_octet_string(&hash_bytes)?,
        ])?);
    }
    Ok(der_sequence(&[
        der_oid_str(OID_CATALOG_LIST)?,
        super::ca::encode_generalized_time(now_secs)?,
        der_sequence(&entry_ders)?,
    ])?)
}

fn build_authenticated_attributes_der(
    content_oid: &str,
    content_digest: &[u8],
    signed_meta: Option<&SignedMetadataAttributes>,
) -> Result<Vec<u8>, KmsError> {
    let mut attrs = vec![
        der_sequence(&[
            der_oid_str(OID_CONTENT_TYPE_ATTR)?,
            der_set(&[der_oid_str(content_oid)?])?,
        ])?,
        der_sequence(&[
            der_oid_str(OID_MESSAGE_DIGEST_ATTR)?,
            der_set(&[der_octet_string(content_digest)?])?,
        ])?,
    ];

    if let Some(meta) = signed_meta {
        let pairs: [(&str, Option<&str>); 6] = [
            ("OriginalFilename", meta.original_filename.as_deref()),
            ("Product", meta.product.as_deref()),
            ("FileVersion", meta.file_version.as_deref()),
            ("FileDescription", meta.file_description.as_deref()),
            ("InternalName", meta.internal_name.as_deref()),
            ("SourceURL", meta.source_url.as_deref()),
        ];
        let mut kv_ders = Vec::new();
        for (k, v) in pairs {
            if let Some(val) = v.map(str::trim).filter(|s| !s.is_empty()) {
                kv_ders.push(der_sequence(&[der_utf8_string(k)?, der_utf8_string(val)?])?);
            }
        }
        if !kv_ders.is_empty() {
            attrs.push(der_sequence(&[
                der_oid_str(OID_PALISADE_SIGNED_META_ATTR)?,
                der_set(&[der_sequence(&kv_ders)?])?,
            ])?);
        }
    }

    der_set(&attrs)
}

fn build_pkcs7_signed_data_der(
    cert: &CertificateRecord,
    digest_alg: DigestAlgorithm,
    content_oid: &str,
    embedded_content: Option<&[u8]>,
    auth_attrs_set_der: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, SigningError> {
    let digest_alg_id = der_sequence(&[der_oid_str(digest_alg.oid_str())?, der_tlv(0x05, &[])?])?;
    let digest_algs = der_set(std::slice::from_ref(&digest_alg_id))?;

    let mut content_info_parts = vec![der_oid_str(content_oid)?];
    if let Some(content) = embedded_content {
        content_info_parts.push(der_tlv(0xa0, &der_octet_string(content)?)?);
    }
    let encap_content_info = der_sequence(&content_info_parts)?;

    // Certificates [0] IMPLICIT CertificateSet
    let certs_implicit = der_tlv(0xa0, &cert.cert_der)?;

    let serial_bytes = super::ca::decode_hex_bytes(&cert.serial_hex)?;
    let issuer_and_serial = der_sequence(&[
        der_utf8_string(&cert.issuer_cn)?,
        der_integer(&serial_bytes)?,
    ])?;

    // Re-tag authenticated attributes SET (0x31) to [0] IMPLICIT (0xa0) per RFC 5652.
    let mut implicit_attrs = auth_attrs_set_der.to_vec();
    if let Some(first) = implicit_attrs.first_mut() {
        *first = 0xa0;
    }

    let sig_alg_id =
        super::ca::signature_alg_identifier(cert.algorithm, cert.algorithm.default_digest())?;
    let signer_info = der_sequence(&[
        der_integer(&[1])?, // version 1
        issuer_and_serial,
        digest_alg_id,
        implicit_attrs,
        sig_alg_id,
        der_octet_string(signature)?,
    ])?;
    let signer_infos = der_set(&[signer_info])?;

    let signed_data = der_sequence(&[
        der_integer(&[1])?, // SignedData version 1
        digest_algs,
        encap_content_info,
        certs_implicit,
        signer_infos,
    ])?;

    Ok(der_sequence(&[
        der_oid_str(OID_PKCS7_SIGNED_DATA)?,
        der_tlv(0xa0, &signed_data)?,
    ])?)
}

fn append_powershell_signature_block(script: &[u8], pkcs7_der: &[u8]) -> Vec<u8> {
    let encoded = B64.encode(pkcs7_der);
    let mut out = script.to_vec();
    if !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"# SIG # Begin signature block\r\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.extend_from_slice(b"# ");
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"# SIG # End signature block\r\n");
    out
}

fn append_wsh_signature_block(script: &[u8], pkcs7_der: &[u8], is_vbs: bool) -> Vec<u8> {
    let encoded = B64.encode(pkcs7_der);
    let prefix: &[u8] = if is_vbs { b"' " } else { b"// " };
    let begin: &[u8] = if is_vbs {
        b"'' SIG '' Begin signature block\r\n"
    } else {
        b"// SIG // Begin signature block\r\n"
    };
    let end: &[u8] = if is_vbs {
        b"'' SIG '' End signature block\r\n"
    } else {
        b"// SIG // End signature block\r\n"
    };

    let mut out = script.to_vec();
    if !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(begin);
    for chunk in encoded.as_bytes().chunks(64) {
        out.extend_from_slice(prefix);
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(end);
    out
}

// ============================================================================
// Append-only hash-chained signing audit log
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn append_signing_audit(
    state: &mut TenantSigningState,
    tenant_id: &str,
    job_id: Option<String>,
    signing_cert_id: &str,
    requester: &SigningRequester,
    decision: &str,
    reason: Option<String>,
    pre_sign_sha256: Option<String>,
    post_sign_sha256: Option<String>,
    metadata: &BuildMetadata,
    anomalies: Vec<SigningAnomaly>,
    occurred_at_secs: i64,
) {
    let (seq, prev_hash) = state.audit_log.last_key_value().map_or_else(
        || (1, SIGNING_AUDIT_GENESIS_HASH.to_owned()),
        |(seq, e)| (seq + 1, e.entry_hash.clone()),
    );

    let mut entry = SigningAuditEntry {
        seq,
        tenant_id: tenant_id.to_owned(),
        job_id,
        signing_cert_id: signing_cert_id.to_owned(),
        requester_id: requester.id().to_owned(),
        identity_type: requester.identity_type().to_owned(),
        decision: decision.to_owned(),
        reason,
        pre_sign_sha256,
        post_sign_sha256,
        product_name: metadata.product_name.clone(),
        version: metadata.version.clone(),
        metadata: metadata.clone(),
        anomalies,
        occurred_at_secs,
        prev_hash,
        entry_hash: String::new(),
    };
    entry.entry_hash = compute_audit_entry_hash(&entry);
    state.audit_log.insert(seq, entry);
}

fn compute_audit_entry_hash(entry: &SigningAuditEntry) -> String {
    let canonical = serde_json::json!({
        "seq": entry.seq,
        "tenant_id": entry.tenant_id,
        "job_id": entry.job_id,
        "signing_cert_id": entry.signing_cert_id,
        "requester_id": entry.requester_id,
        "identity_type": entry.identity_type,
        "decision": entry.decision,
        "reason": entry.reason,
        "pre_sign_sha256": entry.pre_sign_sha256,
        "post_sign_sha256": entry.post_sign_sha256,
        "product_name": entry.product_name,
        "version": entry.version,
        "occurred_at_secs": entry.occurred_at_secs,
        "prev_hash": entry.prev_hash,
    });
    let serialized = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(entry.prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(&serialized);
    hex_lower(&hasher.finalize())
}

/// Verifies [`SigningAuditEntry`] records, oldest first, for hash-chain integrity.
#[must_use]
pub fn verify_audit_entries<'a>(
    entries: impl IntoIterator<Item = &'a SigningAuditEntry>,
) -> SigningAuditVerification {
    let mut expected_prev = SIGNING_AUDIT_GENESIS_HASH.to_owned();
    let mut checked = 0;
    for (idx, entry) in entries.into_iter().enumerate() {
        checked = idx + 1;
        let expected_seq = u64::try_from(idx).unwrap_or(0) + 1;
        if entry.seq != expected_seq || entry.prev_hash != expected_prev {
            return SigningAuditVerification {
                valid: false,
                entries_checked: idx + 1,
                broken_at_seq: Some(entry.seq),
                head_hash: expected_prev,
            };
        }
        let recomputed = compute_audit_entry_hash(entry);
        if entry.entry_hash != recomputed {
            return SigningAuditVerification {
                valid: false,
                entries_checked: idx + 1,
                broken_at_seq: Some(entry.seq),
                head_hash: expected_prev,
            };
        }
        expected_prev.clone_from(&entry.entry_hash);
    }
    SigningAuditVerification {
        valid: true,
        entries_checked: checked,
        broken_at_seq: None,
        head_hash: expected_prev,
    }
}
