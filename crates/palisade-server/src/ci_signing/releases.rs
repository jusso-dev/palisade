//! Release registry, ring promotion, emergency revocation, GitOps policy diff
//! generation, observability ("Build trust"), and anomaly alerting (#167).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part, part_value, secret_bytes};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, PoisonError};

use palisade_core::Guid;
use palisade_policy::build_trust::{
    BuildSigningCert, BuildTrustValidationIssue, BuildVersion, CertProfile, EmergencyRevocation,
    RevocationTarget, RingFloorComputation, SignedReleaseRecord, TrustedBuildSource,
    compute_all_ring_floors, compute_ring_floor, emit_supplemental_xml,
    generate_emergency_revocation_rule, generate_ring_policy, has_errors, is_dev_ring_name,
};
use palisade_policy::model::Rule;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::ci_identity::{
    AsyncJwksResolver, AuthenticatedCiIdentity, CiAuthMethod, CiIdentityError, ClaimMappingRule,
    FallbackTokenSpec, HttpsJwksResolver, InlineJwksResolver, JwksResolver, LintWarning,
    OidcProviderConfig, SyncJwksAdapter, extract_jwt_kid_if_valid_envelope, match_claim_mapping,
    matches_any_pattern, validate_fallback_token, verify_oidc_workload_token,
};
use super::provenance::{
    ArtefactVersionResource, IN_TOTO_STATEMENT_TYPE, ProvenanceError, ProvenanceInput,
    ProvenanceSigner, ProvenanceStatement, SLSA_PREDICATE_TYPE, SignedProvenance,
    TransparencyLogHook, VerifyArtefactReport, VerifyArtefactRequest, validate_version_resources,
    verify_artefact,
};

/// Default sliding window for signing volume anomaly detection (1 hour).
pub const DEFAULT_ANOMALY_WINDOW_SECS: i64 = 3600;

/// Default maximum signing submissions per product per window before raising
/// a signing volume spike anomaly alert.
pub const DEFAULT_ANOMALY_VOLUME_THRESHOLD: usize = 20;

/// Errors returned by [`CiSigningStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CiSigningError {
    /// Validation issues in a build-trust policy object.
    Validation(Vec<BuildTrustValidationIssue>),
    /// OIDC or fallback token authentication failure.
    Identity(CiIdentityError),
    /// Provenance or PE version-resource verification failure.
    Provenance(ProvenanceError),
    /// Referenced resource was not found.
    NotFound(String),
    /// Conflicting or invalid state transition (for example promoting `ring-dev` to prod).
    Conflict(String),
}

impl fmt::Display for CiSigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(issues) => {
                let first = issues
                    .first()
                    .map_or("validation failed", |i| i.message.as_str());
                write!(f, "validation error: {first}")
            }
            Self::Identity(e) => write!(f, "{e}"),
            Self::Provenance(e) => write!(f, "{e}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
        }
    }
}

impl std::error::Error for CiSigningError {}

impl From<CiIdentityError> for CiSigningError {
    fn from(e: CiIdentityError) -> Self {
        Self::Identity(e)
    }
}

impl From<ProvenanceError> for CiSigningError {
    fn from(e: ProvenanceError) -> Self {
        Self::Provenance(e)
    }
}

/// Authentication credentials passed to [`CiSigningStore::submit_build_signature`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubmitBuildAuth {
    /// Federated OIDC workload identity token verified against `provider_id`.
    Oidc {
        /// Configured OIDC provider ID.
        provider_id: String,
        /// Compact OIDC JWT presented by the CI runner.
        token: String,
        /// Optional requested certificate profile filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_profile: Option<CertProfile>,
    },
    /// Short-lived (`<= 24h`) fallback API token metadata for CI systems without OIDC.
    FallbackToken(Box<FallbackTokenSpec>),
}

/// Request to submit a CI build signing job and provenance statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitBuildRequest {
    /// Pipeline authentication material (OIDC or fallback token).
    pub auth: SubmitBuildAuth,
    /// Declared `--product` (`ProductName`).
    pub product_name: String,
    /// Declared `--version` (`FileVersion`).
    pub version: BuildVersion,
    /// Client-computed artefact digests and PE version-resource fields (digest-only mode).
    pub artefacts: Vec<ArtefactVersionResource>,
    /// Optional build inputs for provenance.
    #[serde(default)]
    pub inputs: Vec<ProvenanceInput>,
    /// Optional commit SHA override (used if not present in OIDC claims).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Optional transparency-log hook for future integration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparency_log_hook: Option<TransparencyLogHook>,
}

/// Kind of policy diff emitted into the GitOps / policy deploy pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiffAction {
    /// A new signed build updated an initial ring floor.
    BuildSigned,
    /// A release was promoted to a downstream ring (e.g. `ring:canary -> ring:prod`).
    RingPromoted,
    /// An emergency deny-wins revocation rule was issued.
    EmergencyRevoked,
}

/// Policy and GitOps diff payload emitted whenever a ring floor changes or an
/// emergency revocation is issued (#167).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiffPayload {
    /// Triggering action.
    pub action: PolicyDiffAction,
    /// Product name.
    pub product_name: String,
    /// Version (if applicable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<BuildVersion>,
    /// Affected ring (or `"all"` for fleet-wide emergency revocations).
    pub ring: String,
    /// Previous active minimum version floor on the ring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_floor: Option<BuildVersion>,
    /// New active minimum version floor on the ring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_floor: Option<BuildVersion>,
    /// Generated Palisade rules (allows or deny-wins revocations).
    pub generated_palisade_rules: Vec<Rule>,
    /// Generated OS-native supplemental policy XML, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplemental_policy_xml: Option<String>,
    /// Proposed GitOps commit message.
    pub gitops_commit_message: String,
    /// Proposed GitOps repository file path.
    pub gitops_file_path: String,
    /// Whether GitOps commit/PR mode is active for this tenant.
    pub gitops_mode_enabled: bool,
}

/// Recorded CI signing job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningJobRecord {
    /// Unique job identifier.
    pub id: String,
    /// Product name.
    pub product_name: String,
    /// Release version.
    pub version: BuildVersion,
    /// Target ring assigned by auth mapping.
    pub ring: String,
    /// Signing certificate ID.
    pub cert_id: String,
    /// Signing certificate profile.
    pub cert_profile: CertProfile,
    /// Authentication method used.
    pub auth_method: CiAuthMethod,
    /// Verified source repository.
    pub repository: String,
    /// Verified git ref.
    pub git_ref: String,
    /// Workflow identifier.
    pub workflow: String,
    /// Linked signed provenance ID.
    pub provenance_id: String,
    /// Artefact SHA-256 digests signed in this job.
    pub artefact_hashes: Vec<String>,
    /// UTC Unix seconds when the job completed.
    pub signed_at_unix_secs: i64,
    /// Non-fatal lint warnings raised during authentication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lint_warnings: Vec<LintWarning>,
}

/// Per-ring promotion state for a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRingState {
    /// Ring name.
    pub ring: String,
    /// UTC Unix seconds when the release entered this ring.
    pub promoted_at_unix_secs: i64,
    /// Operator or CI identity that placed the release in this ring.
    pub promoted_by: String,
    /// Optional change/approval ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
}

/// Tracked software release built and signed through CI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRecord {
    /// Unique release identifier (`<product>@<version>`).
    pub id: String,
    /// PE `ProductName`.
    pub product_name: String,
    /// PE `FileVersion`.
    pub version: BuildVersion,
    /// Signing certificate ID.
    pub cert_id: String,
    /// Signing certificate profile.
    pub cert_profile: CertProfile,
    /// Source repository.
    pub repository: String,
    /// Source git ref.
    pub git_ref: String,
    /// Linked provenance ID.
    pub provenance_id: String,
    /// Whether a verified signed provenance statement is attached.
    pub has_valid_provenance: bool,
    /// UTC Unix seconds when first signed.
    pub signed_at_unix_secs: i64,
    /// Active ring assignments (`ring -> ReleaseRingState`).
    pub rings: BTreeMap<String, ReleaseRingState>,
    /// Artefact SHA-256 digests.
    pub artefact_hashes: Vec<String>,
    /// Devices observed running this version (`device_id -> last_seen_unix_secs`).
    #[serde(default)]
    pub devices_observed: BTreeMap<String, i64>,
}

/// Result of submitting a CI build signing job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitBuildResult {
    /// Recorded signing job.
    pub job: SigningJobRecord,
    /// Signed provenance envelope.
    pub provenance: SignedProvenance,
    /// Updated release record.
    pub release: ReleaseRecord,
    /// Policy / GitOps diff payloads generated for matching build sources.
    pub policy_diffs: Vec<PolicyDiffPayload>,
    /// Non-fatal lint warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lint_warnings: Vec<LintWarning>,
}

/// Request to promote a signed release to a target ring (for example `ring:prod`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromoteReleaseRequest {
    /// Product name.
    pub product_name: String,
    /// Release version to promote.
    pub version: BuildVersion,
    /// Target ring name (for example `ring:prod`).
    pub target_ring: String,
    /// Optional change/approval reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
}

/// Result of promoting a release to a ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromoteReleaseResult {
    /// Updated release record.
    pub release: ReleaseRecord,
    /// Updated ring floor computations for every matching build source.
    pub floors: Vec<RingFloorComputation>,
    /// Policy / GitOps diff payloads produced by this promotion.
    pub policy_diffs: Vec<PolicyDiffPayload>,
}

/// Request to issue an emergency deny-wins revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeReleaseRequest {
    /// Product name.
    pub product_name: String,
    /// Hash, exact version, or inclusive version range to block.
    pub target: RevocationTarget,
    /// Operator reason for emergency revocation.
    pub reason: String,
}

/// Result of issuing an emergency revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeReleaseResult {
    /// Stored revocation record.
    pub revocation: EmergencyRevocation,
    /// Generated deny-wins Palisade rule.
    pub deny_rule: Rule,
    /// Policy / GitOps diff payloads for affected rings (or fleet-wide).
    pub policy_diffs: Vec<PolicyDiffPayload>,
}

/// Classification of build-trust anomaly alerts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiSigningAlertKind {
    /// Signing attempted from an unexpected repository or branch/ref.
    UnexpectedRepositoryOrBranch,
    /// PE version-resource or provenance check failed.
    ProvenanceMismatch,
    /// Signing volume exceeded the configured per-window spike threshold.
    SigningVolumeSpike,
    /// Pipeline authenticated with a fallback API token instead of OIDC.
    FallbackTokenUsed,
    /// Emergency revocation issued for a product/version/hash.
    EmergencyRevocationIssued,
}

/// Anomaly or security alert recorded by the CI signing service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiSigningAlert {
    /// Unique alert identifier.
    pub id: String,
    /// Alert category.
    pub kind: CiSigningAlertKind,
    /// Severity (`info`, `warning`, `high`, `critical`).
    pub severity: String,
    /// Related product name.
    pub product_name: String,
    /// Related repository, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// Related git ref, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    /// Human-readable alert message.
    pub message: String,
    /// UTC Unix seconds when the alert occurred.
    pub occurred_at_unix_secs: i64,
}

/// Recorded block of an unsigned build matching a known internal product
/// (signals pipeline bypass).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedBlockEvent {
    /// Product name observed on the blocked unsigned binary.
    pub product_name: String,
    /// Reporting device ID.
    pub device_id: String,
    /// SHA-256 digest of the blocked unsigned binary.
    pub file_sha256: String,
    /// UTC Unix seconds when the block occurred.
    pub observed_at_unix_secs: i64,
}

/// Per-product slice of the "Build trust" observability summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustProductSummary {
    /// Product name.
    pub product_name: String,
    /// All signed versions for this product (newest first).
    pub versions_signed: Vec<BuildVersion>,
    /// Per-ring computed floors, grace periods, and retired versions.
    pub ring_floors: Vec<RingFloorComputation>,
    /// Count of distinct devices observed running each version (`version -> device_count`).
    pub devices_per_version: BTreeMap<String, usize>,
    /// Count of unsigned build blocks observed for this product.
    pub unsigned_blocks_count: usize,
    /// Active emergency revocations targeting this product.
    pub active_revocations: Vec<EmergencyRevocation>,
}

/// Tenant-wide "Build trust" console observability summary (#167).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustSummary {
    /// Per-product trust status, floors, device adoption, and unsigned blocks.
    pub products: Vec<BuildTrustProductSummary>,
    /// Total signing jobs recorded.
    pub total_signing_jobs: usize,
    /// Total active emergency revocations.
    pub total_revocations: usize,
    /// Total anomaly alerts recorded.
    pub total_alerts: usize,
    /// Recent anomaly alerts.
    pub alerts: Vec<CiSigningAlert>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct TenantCiState {
    oidc_providers: BTreeMap<String, OidcProviderConfig>,
    claim_mappings: BTreeMap<String, ClaimMappingRule>,
    signing_certs: BTreeMap<String, BuildSigningCert>,
    sources: BTreeMap<String, TrustedBuildSource>,
    jobs: Vec<SigningJobRecord>,
    provenances: BTreeMap<String, SignedProvenance>,
    releases: BTreeMap<String, ReleaseRecord>,
    revocations: Vec<EmergencyRevocation>,
    unsigned_blocks: Vec<UnsignedBlockEvent>,
    alerts: Vec<CiSigningAlert>,
    seq: u64,
    gitops_mode_enabled: bool,
    anomaly_volume_threshold: usize,
    anomaly_window_secs: i64,
    base_policy_id: Option<Guid>,
}

impl TenantCiState {
    fn next_id(&mut self, prefix: &str) -> String {
        self.seq = self.seq.saturating_add(1);
        format!("{prefix}-{}", self.seq)
    }

    fn effective_threshold(&self) -> usize {
        if self.anomaly_volume_threshold == 0 {
            DEFAULT_ANOMALY_VOLUME_THRESHOLD
        } else {
            self.anomaly_volume_threshold
        }
    }

    fn effective_window(&self) -> i64 {
        if self.anomaly_window_secs <= 0 {
            DEFAULT_ANOMALY_WINDOW_SECS
        } else {
            self.anomaly_window_secs
        }
    }

    fn effective_base_policy_id(&self) -> Guid {
        self.base_policy_id.unwrap_or_else(|| {
            Guid::from_v4_bytes([0x50, 0x41, 0x4c, 0x16, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        })
    }

    fn signed_release_records(&self) -> Vec<SignedReleaseRecord> {
        let mut out = Vec::new();
        for rel in self.releases.values() {
            for ring_state in rel.rings.values() {
                out.push(SignedReleaseRecord {
                    product_name: rel.product_name.clone(),
                    version: rel.version,
                    ring: ring_state.ring.clone(),
                    cert_id: rel.cert_id.clone(),
                    cert_profile: rel.cert_profile,
                    repository: rel.repository.clone(),
                    has_valid_provenance: rel.has_valid_provenance,
                    signed_at_unix_secs: rel.signed_at_unix_secs,
                    promoted_at_unix_secs: ring_state.promoted_at_unix_secs,
                    artefact_hashes: rel.artefact_hashes.clone(),
                });
            }
        }
        out
    }

    fn certs_vec(&self) -> Vec<BuildSigningCert> {
        self.signing_certs.values().cloned().collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn push_alert(
        &mut self,
        kind: CiSigningAlertKind,
        severity: &str,
        product_name: &str,
        repository: Option<String>,
        git_ref: Option<String>,
        message: String,
        now_secs: i64,
    ) {
        let id = self.next_id("alert");
        self.alerts.push(CiSigningAlert {
            id,
            kind,
            severity: severity.to_owned(),
            product_name: product_name.to_owned(),
            repository,
            git_ref,
            message,
            occurred_at_unix_secs: now_secs,
        });
    }
}

#[derive(Serialize, Deserialize)]
struct StoredProvenanceKey {
    #[serde(with = "secret_bytes")]
    pkcs8: Zeroizing<Vec<u8>>,
}

struct PersistedProvenanceSigner {
    pkcs8: Zeroizing<Vec<u8>>,
    signer: ProvenanceSigner,
}

impl PersistedProvenanceSigner {
    fn generate() -> Result<Self, ProvenanceError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| ProvenanceError::CryptoError("failed to generate P-256 key".to_owned()))?;
        Self::from_pkcs8(Zeroizing::new(pkcs8.as_ref().to_vec()))
    }

    fn from_pkcs8(pkcs8: Zeroizing<Vec<u8>>) -> Result<Self, ProvenanceError> {
        let signer = ProvenanceSigner::from_pkcs8(&pkcs8)?;
        Ok(Self { pkcs8, signer })
    }
}

impl Serialize for PersistedProvenanceSigner {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        StoredProvenanceKey {
            pkcs8: self.pkcs8.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PersistedProvenanceSigner {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = StoredProvenanceKey::deserialize(deserializer)?;
        Self::from_pkcs8(stored.pkcs8).map_err(serde::de::Error::custom)
    }
}

/// Thread-safe, tenant-scoped store managing CI build signing, OIDC federation,
/// provenance, release rings, revocations, and observability (#167).
pub struct CiSigningStore {
    tenants: Tracked<BTreeMap<String, TenantCiState>>,
    jwks_resolver: Arc<dyn JwksResolver>,
    async_jwks_resolver: Arc<dyn AsyncJwksResolver>,
    provenance_signer: Tracked<Option<PersistedProvenanceSigner>>,
    injected_signer: Option<ProvenanceSigner>,
}

impl std::fmt::Debug for CiSigningStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key_id = self
            .provenance_signer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|p| p.signer.key_id().to_owned())
            .or_else(|| self.injected_signer.as_ref().map(|s| s.key_id().to_owned()));
        f.debug_struct("CiSigningStore")
            .field("provenance_key_id", &key_id)
            .finish()
    }
}

impl Default for CiSigningStore {
    fn default() -> Self {
        Self {
            tenants: Tracked::new(BTreeMap::new()),
            jwks_resolver: Arc::new(InlineJwksResolver),
            async_jwks_resolver: Arc::new(HttpsJwksResolver::new()),
            provenance_signer: Tracked::new(None),
            injected_signer: None,
        }
    }
}

impl CiSigningStore {
    /// Creates a production store wired with the SSRF-guarded live HTTPS OIDC
    /// discovery and JWKS resolver ([`HttpsJwksResolver`]).
    #[must_use]
    pub fn production() -> Self {
        Self::default()
    }

    /// Replaces the asynchronous OIDC JWKS resolver (builder pattern, e.g. for
    /// administrator SSRF allowlists or loopback TLS tests).
    #[must_use]
    pub fn with_async_jwks_resolver(mut self, resolver: Arc<dyn AsyncJwksResolver>) -> Self {
        self.async_jwks_resolver = resolver;
        self
    }

    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.tenants, "ci_signing", self, |k, _| Some(k.clone())),
            part_value!(self.provenance_signer, "ci_signing_provenance_key", self),
        ]
    }

    /// Creates a store with custom [`JwksResolver`] and [`ProvenanceSigner`].
    #[must_use]
    pub fn with_dependencies(
        jwks_resolver: Arc<dyn JwksResolver>,
        provenance_signer: ProvenanceSigner,
    ) -> Self {
        let async_jwks_resolver: Arc<dyn AsyncJwksResolver> =
            Arc::new(SyncJwksAdapter::new(Arc::clone(&jwks_resolver)));
        Self {
            tenants: Tracked::new(BTreeMap::new()),
            jwks_resolver,
            async_jwks_resolver,
            provenance_signer: Tracked::new(None),
            injected_signer: Some(provenance_signer),
        }
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, TenantCiState>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ensures a durable ECDSA P-256 provenance signing key exists in
    /// `self.provenance_signer`, generating and marking one dirty for
    /// persistence if none has been loaded yet.
    pub fn ensure_provenance_signer(&self) -> Result<(), ProvenanceError> {
        let mut guard = self
            .provenance_signer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() && self.injected_signer.is_none() {
            let generated = PersistedProvenanceSigner::generate()?;
            *guard = Some(generated);
        }
        Ok(())
    }

    fn with_provenance_signer<R>(
        &self,
        f: impl FnOnce(&ProvenanceSigner) -> R,
    ) -> Result<R, ProvenanceError> {
        let mut guard = self
            .provenance_signer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(persisted) = guard.as_ref() {
            return Ok(f(&persisted.signer));
        }
        if let Some(injected) = self.injected_signer.as_ref() {
            return Ok(f(injected));
        }
        // Backward-compatible startup: old persisted state had no provenance signer
        // part yet. Generate a keypair once and store it in `Tracked` so it is
        // persisted and remains stable across restarts.
        let generated = PersistedProvenanceSigner::generate()?;
        let inserted = guard.insert(generated);
        Ok(f(&inserted.signer))
    }

    /// Returns the service's provenance public key fingerprint.
    #[must_use]
    pub fn provenance_key_id(&self) -> String {
        self.with_provenance_signer(|s| s.key_id().to_owned())
            .unwrap_or_default()
    }

    /// Configures GitOps mode and anomaly volume spike detection for a tenant.
    pub fn configure_tenant(
        &self,
        tenant_id: &str,
        gitops_mode_enabled: bool,
        anomaly_volume_threshold: usize,
        anomaly_window_secs: i64,
    ) {
        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();
        st.gitops_mode_enabled = gitops_mode_enabled;
        st.anomaly_volume_threshold = anomaly_volume_threshold;
        st.anomaly_window_secs = anomaly_window_secs;
    }

    // ------------------------------------------------------------------ OIDC

    /// Registers or updates an OIDC workload identity provider.
    pub fn upsert_oidc_provider(
        &self,
        tenant_id: &str,
        provider: OidcProviderConfig,
    ) -> Result<OidcProviderConfig, CiSigningError> {
        provider.validate()?;
        if provider.inline_jwks.is_none() {
            self.async_jwks_resolver.validate_provider_urls(&provider)?;
        }
        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();
        st.oidc_providers
            .insert(provider.id.clone(), provider.clone());
        Ok(provider)
    }

    /// Lists configured OIDC providers for a tenant.
    #[must_use]
    pub fn list_oidc_providers(&self, tenant_id: &str) -> Vec<OidcProviderConfig> {
        let map = self.lock();
        map.get(tenant_id)
            .map(|st| st.oidc_providers.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Deletes an OIDC provider by ID.
    pub fn delete_oidc_provider(
        &self,
        tenant_id: &str,
        provider_id: &str,
    ) -> Result<(), CiSigningError> {
        let mut map = self.lock();
        let Some(st) = map.get_mut(tenant_id) else {
            return Err(CiSigningError::NotFound(format!(
                "OIDC provider `{provider_id}`"
            )));
        };
        if st.oidc_providers.remove(provider_id).is_none() {
            return Err(CiSigningError::NotFound(format!(
                "OIDC provider `{provider_id}`"
            )));
        }
        Ok(())
    }

    /// Adds or updates a claim mapping rule.
    pub fn upsert_claim_mapping(
        &self,
        tenant_id: &str,
        rule: ClaimMappingRule,
    ) -> Result<ClaimMappingRule, CiSigningError> {
        rule.validate()?;
        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();
        if !st.oidc_providers.contains_key(&rule.provider_id) {
            return Err(CiSigningError::NotFound(format!(
                "OIDC provider `{}`",
                rule.provider_id
            )));
        }
        st.claim_mappings.insert(rule.id.clone(), rule.clone());
        Ok(rule)
    }

    /// Lists configured claim mapping rules for a tenant.
    #[must_use]
    pub fn list_claim_mappings(&self, tenant_id: &str) -> Vec<ClaimMappingRule> {
        let map = self.lock();
        map.get(tenant_id)
            .map(|st| st.claim_mappings.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Deletes a claim mapping rule by ID.
    pub fn delete_claim_mapping(
        &self,
        tenant_id: &str,
        mapping_id: &str,
    ) -> Result<(), CiSigningError> {
        let mut map = self.lock();
        let Some(st) = map.get_mut(tenant_id) else {
            return Err(CiSigningError::NotFound(format!(
                "claim mapping `{mapping_id}`"
            )));
        };
        if st.claim_mappings.remove(mapping_id).is_none() {
            return Err(CiSigningError::NotFound(format!(
                "claim mapping `{mapping_id}`"
            )));
        }
        Ok(())
    }

    // --------------------------------------------------------- Certs & Sources

    /// Registers or updates a build-signing certificate definition.
    pub fn upsert_signing_cert(
        &self,
        tenant_id: &str,
        cert: BuildSigningCert,
    ) -> Result<BuildSigningCert, CiSigningError> {
        let issues = cert.validate();
        if has_errors(&issues) {
            return Err(CiSigningError::Validation(issues));
        }
        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();
        st.signing_certs.insert(cert.cert_id.clone(), cert.clone());
        Ok(cert)
    }

    /// Lists registered build-signing certificates.
    #[must_use]
    pub fn list_signing_certs(&self, tenant_id: &str) -> Vec<BuildSigningCert> {
        let map = self.lock();
        map.get(tenant_id)
            .map(TenantCiState::certs_vec)
            .unwrap_or_default()
    }

    /// Creates or updates a `trusted_build_source` policy object.
    pub fn upsert_trusted_build_source(
        &self,
        tenant_id: &str,
        source: TrustedBuildSource,
    ) -> Result<(TrustedBuildSource, Vec<BuildTrustValidationIssue>), CiSigningError> {
        let issues = source.validate();
        if has_errors(&issues) {
            return Err(CiSigningError::Validation(issues));
        }
        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();
        st.sources.insert(source.id.clone(), source.clone());
        Ok((source, issues))
    }

    /// Lists configured `trusted_build_source` policy objects.
    #[must_use]
    pub fn list_trusted_build_sources(&self, tenant_id: &str) -> Vec<TrustedBuildSource> {
        let map = self.lock();
        map.get(tenant_id)
            .map(|st| st.sources.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Deletes a `trusted_build_source` by ID.
    pub fn delete_trusted_build_source(
        &self,
        tenant_id: &str,
        source_id: &str,
    ) -> Result<(), CiSigningError> {
        let mut map = self.lock();
        let Some(st) = map.get_mut(tenant_id) else {
            return Err(CiSigningError::NotFound(format!(
                "trusted_build_source `{source_id}`"
            )));
        };
        if st.sources.remove(source_id).is_none() {
            return Err(CiSigningError::NotFound(format!(
                "trusted_build_source `{source_id}`"
            )));
        }
        Ok(())
    }

    // ------------------------------------------------------- Build Submission

    /// Authenticates a CI pipeline, validates PE version resources, signs and
    /// stores provenance, registers the release on its initial ring, updates
    /// ring floors, and emits policy/GitOps diff payloads.
    pub fn submit_build_signature(
        &self,
        tenant_id: &str,
        req: SubmitBuildRequest,
        now_secs: i64,
    ) -> Result<SubmitBuildResult, CiSigningError> {
        // 1. Authenticate CI identity synchronously (inline/mock JWKS or fallback token).
        let auth_identity =
            self.authenticate_submission(tenant_id, &req.product_name, &req.auth, now_secs)?;
        self.finalize_build_submission(tenant_id, req, auth_identity, now_secs)
    }

    /// Asynchronous counterpart of [`Self::submit_build_signature`] that resolves
    /// OIDC provider JWKS via the live SSRF-guarded [`AsyncJwksResolver`] without
    /// holding any store lock across network I/O.
    pub async fn submit_build_signature_async(
        &self,
        tenant_id: &str,
        req: SubmitBuildRequest,
        now_secs: i64,
    ) -> Result<SubmitBuildResult, CiSigningError> {
        // 1. Authenticate CI identity asynchronously (live HTTPS OIDC discovery/JWKS or fallback).
        let auth_identity = self
            .authenticate_submission_async(tenant_id, &req.product_name, &req.auth, now_secs)
            .await?;
        self.finalize_build_submission(tenant_id, req, auth_identity, now_secs)
    }

    fn finalize_build_submission(
        &self,
        tenant_id: &str,
        req: SubmitBuildRequest,
        auth_identity: AuthenticatedCiIdentity,
        now_secs: i64,
    ) -> Result<SubmitBuildResult, CiSigningError> {
        // 2. Enforce PE ProductName + FileVersion match before signing/storing.
        let subjects =
            match validate_version_resources(&req.product_name, req.version, &req.artefacts) {
                Ok(s) => s,
                Err(err) => {
                    let mut map = self.lock();
                    let st = map.entry(tenant_id.to_owned()).or_default();
                    st.push_alert(
                        CiSigningAlertKind::ProvenanceMismatch,
                        "high",
                        &req.product_name,
                        Some(auth_identity.repository.clone()),
                        Some(auth_identity.git_ref.clone()),
                        err.to_string(),
                        now_secs,
                    );
                    return Err(CiSigningError::Provenance(err));
                }
            };

        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();

        // Guard against release key collision / cross-ring or cross-profile poisoning
        // BEFORE mutating provenance, job, alert, or release state.
        let release_key = release_id(&req.product_name, req.version);
        if let Some(existing) = st.releases.get(&release_key) {
            if existing.cert_profile != auth_identity.cert_profile {
                return Err(CiSigningError::Conflict(format!(
                    "release `{release_key}` already exists with cert profile `{}` and cannot be updated with `{}`",
                    existing.cert_profile.as_str(),
                    auth_identity.cert_profile.as_str()
                )));
            }
            if existing.cert_id != auth_identity.cert_id {
                return Err(CiSigningError::Conflict(format!(
                    "release `{release_key}` already exists with signing certificate `{}` and cannot be updated with `{}`",
                    existing.cert_id, auth_identity.cert_id
                )));
            }
            if !existing
                .repository
                .trim()
                .eq_ignore_ascii_case(auth_identity.repository.trim())
            {
                return Err(CiSigningError::Conflict(format!(
                    "release `{release_key}` already exists for repository `{}` and cannot be updated from `{}`",
                    existing.repository, auth_identity.repository
                )));
            }
            if existing
                .rings
                .keys()
                .any(|ring| !ring.eq_ignore_ascii_case(&auth_identity.target_ring))
            {
                return Err(CiSigningError::Conflict(format!(
                    "release `{release_key}` has already been promoted past `{}` and cannot be modified by a new build submission",
                    auth_identity.target_ring
                )));
            }
        }

        // Check fallback token lint alert.
        if auth_identity.method == CiAuthMethod::FallbackApiToken {
            st.push_alert(
                CiSigningAlertKind::FallbackTokenUsed,
                "info",
                &req.product_name,
                Some(auth_identity.repository.clone()),
                Some(auth_identity.git_ref.clone()),
                "CI build signed using short-lived fallback API token instead of OIDC workload identity".to_owned(),
                now_secs,
            );
        }

        // Check signing volume anomaly window.
        let window_start = now_secs.saturating_sub(st.effective_window());
        let recent_count = st
            .jobs
            .iter()
            .filter(|j| {
                j.product_name
                    .trim()
                    .eq_ignore_ascii_case(req.product_name.trim())
                    && j.signed_at_unix_secs >= window_start
            })
            .count();
        if recent_count + 1 > st.effective_threshold() {
            st.push_alert(
                CiSigningAlertKind::SigningVolumeSpike,
                "high",
                &req.product_name,
                Some(auth_identity.repository.clone()),
                Some(auth_identity.git_ref.clone()),
                format!(
                    "signing volume spike for `{}`: {} jobs within {}s window (threshold {})",
                    req.product_name,
                    recent_count + 1,
                    st.effective_window(),
                    st.effective_threshold()
                ),
                now_secs,
            );
        }

        // Compute pre-change ring floors for diff reporting.
        let prev_releases = st.signed_release_records();
        let prev_floors: BTreeMap<String, Option<BuildVersion>> = st
            .sources
            .values()
            .filter(|src| {
                src.product_names
                    .iter()
                    .any(|p| p.trim().eq_ignore_ascii_case(req.product_name.trim()))
            })
            .filter_map(|src| {
                src.find_ring(&auth_identity.target_ring).map(|rb| {
                    let f =
                        compute_ring_floor(src, rb, &req.product_name, &prev_releases, now_secs);
                    (src.id.clone(), f.active_min_version)
                })
            })
            .collect();

        // 3. Build and sign in-toto/SLSA provenance statement.
        let prov_id = st.next_id("prov");
        let commit_sha = auth_identity
            .commit_sha
            .clone()
            .or(req.commit_sha.clone())
            .unwrap_or_else(|| "unknown".to_owned());
        let statement = ProvenanceStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE.to_owned(),
            predicate_type: SLSA_PREDICATE_TYPE.to_owned(),
            builder_id: auth_identity.builder_id.clone(),
            source_repository: auth_identity.repository.clone(),
            source_ref: auth_identity.git_ref.clone(),
            commit_sha,
            workflow: auth_identity.workflow.clone(),
            run_id: auth_identity.run_id.clone(),
            actor: auth_identity.actor.clone(),
            inputs: req.inputs,
            subjects: subjects.clone(),
            built_at_unix_secs: now_secs,
            transparency_log_hook: req.transparency_log_hook,
        };
        let signed_prov = self
            .with_provenance_signer(|signer| signer.sign(prov_id.clone(), statement, now_secs))??;
        st.provenances.insert(prov_id.clone(), signed_prov.clone());

        let artefact_hashes: Vec<String> = subjects.iter().map(|s| s.sha256.clone()).collect();
        let job_id = st.next_id("job");
        let job = SigningJobRecord {
            id: job_id,
            product_name: req.product_name.clone(),
            version: req.version,
            ring: auth_identity.target_ring.clone(),
            cert_id: auth_identity.cert_id.clone(),
            cert_profile: auth_identity.cert_profile,
            auth_method: auth_identity.method,
            repository: auth_identity.repository.clone(),
            git_ref: auth_identity.git_ref.clone(),
            workflow: auth_identity.workflow.clone(),
            provenance_id: prov_id.clone(),
            artefact_hashes: artefact_hashes.clone(),
            signed_at_unix_secs: now_secs,
            lint_warnings: auth_identity.lint_warnings.clone(),
        };
        st.jobs.push(job.clone());

        // 4. Register/update release on the initial ring.
        let ring_state = ReleaseRingState {
            ring: auth_identity.target_ring.clone(),
            promoted_at_unix_secs: now_secs,
            promoted_by: auth_identity.builder_id.clone(),
            approval_ref: auth_identity.run_id.clone(),
        };
        let release = st
            .releases
            .entry(release_key.clone())
            .and_modify(|existing| {
                // Reuse the existing canonical ring key when `target_ring` differs only
                // in ASCII case so case-variant duplicates cannot accumulate in `rings`.
                let ring_key = existing
                    .rings
                    .keys()
                    .find(|k| k.eq_ignore_ascii_case(&auth_identity.target_ring))
                    .cloned()
                    .unwrap_or_else(|| auth_identity.target_ring.clone());
                let mut updated_ring_state = ring_state.clone();
                updated_ring_state.ring.clone_from(&ring_key);
                existing.rings.insert(ring_key, updated_ring_state);
                existing.provenance_id = prov_id.clone();
                existing.has_valid_provenance = true;
                for h in &artefact_hashes {
                    if !existing.artefact_hashes.contains(h) {
                        existing.artefact_hashes.push(h.clone());
                    }
                }
            })
            .or_insert_with(|| {
                let mut rings = BTreeMap::new();
                rings.insert(auth_identity.target_ring.clone(), ring_state);
                ReleaseRecord {
                    id: release_key,
                    product_name: req.product_name.clone(),
                    version: req.version,
                    cert_id: auth_identity.cert_id.clone(),
                    cert_profile: auth_identity.cert_profile,
                    repository: auth_identity.repository.clone(),
                    git_ref: auth_identity.git_ref.clone(),
                    provenance_id: prov_id,
                    has_valid_provenance: true,
                    signed_at_unix_secs: now_secs,
                    rings,
                    artefact_hashes,
                    devices_observed: BTreeMap::new(),
                }
            })
            .clone();

        // 5. Generate updated Palisade + OS-native supplemental policy diffs.
        let policy_diffs = build_ring_diffs(
            st,
            PolicyDiffAction::BuildSigned,
            &req.product_name,
            Some(req.version),
            &auth_identity.target_ring,
            &prev_floors,
            now_secs,
        );

        Ok(SubmitBuildResult {
            job,
            provenance: signed_prov,
            release,
            policy_diffs,
            lint_warnings: auth_identity.lint_warnings,
        })
    }

    fn authenticate_submission(
        &self,
        tenant_id: &str,
        product_name: &str,
        auth: &SubmitBuildAuth,
        now_secs: i64,
    ) -> Result<AuthenticatedCiIdentity, CiSigningError> {
        match auth {
            SubmitBuildAuth::Oidc {
                provider_id,
                token,
                requested_profile,
            } => {
                let (provider, mappings) = {
                    let map = self.lock();
                    let Some(st) = map.get(tenant_id) else {
                        return Err(CiSigningError::NotFound(format!(
                            "OIDC provider `{provider_id}`"
                        )));
                    };
                    let Some(provider) = st.oidc_providers.get(provider_id).cloned() else {
                        return Err(CiSigningError::NotFound(format!(
                            "OIDC provider `{provider_id}`"
                        )));
                    };
                    let mappings: Vec<ClaimMappingRule> =
                        st.claim_mappings.values().cloned().collect();
                    (provider, mappings)
                };

                let jwks = self.jwks_resolver.resolve(&provider)?;
                let claims = verify_oidc_workload_token(token, &provider, &jwks, now_secs)?;
                let identity =
                    match match_claim_mapping(&provider, &mappings, &claims, *requested_profile) {
                        Ok(identity) => identity,
                        Err(err) => {
                            if let CiIdentityError::RepositoryOrRefRejected {
                                ref repository,
                                ref git_ref,
                                ref reason,
                            } = err
                            {
                                let mut map = self.lock();
                                let st = map.entry(tenant_id.to_owned()).or_default();
                                st.push_alert(
                                    CiSigningAlertKind::UnexpectedRepositoryOrBranch,
                                    "high",
                                    product_name,
                                    Some(repository.clone()),
                                    Some(git_ref.clone()),
                                    reason.clone(),
                                    now_secs,
                                );
                            }
                            return Err(CiSigningError::Identity(err));
                        }
                    };
                {
                    let map = self.lock();
                    let Some(st) = map.get(tenant_id) else {
                        return Err(CiSigningError::Identity(CiIdentityError::MappingRejected(
                            format!(
                                "signing certificate `{}` is not registered",
                                identity.cert_id
                            ),
                        )));
                    };
                    validate_identity_cert(st, &identity)?;
                }
                Ok(identity)
            }
            SubmitBuildAuth::FallbackToken(spec) => {
                let identity = validate_fallback_token(spec, now_secs)?;
                let map = self.lock();
                let Some(st) = map.get(tenant_id) else {
                    return Err(CiSigningError::Identity(
                        CiIdentityError::FallbackTokenRejected(format!(
                            "signing certificate `{}` is not registered",
                            identity.cert_id
                        )),
                    ));
                };
                authorize_fallback_against_tenant(st, product_name, &identity)?;
                Ok(identity)
            }
        }
    }

    async fn authenticate_submission_async(
        &self,
        tenant_id: &str,
        product_name: &str,
        auth: &SubmitBuildAuth,
        now_secs: i64,
    ) -> Result<AuthenticatedCiIdentity, CiSigningError> {
        match auth {
            SubmitBuildAuth::Oidc {
                provider_id,
                token,
                requested_profile,
            } => {
                let provider = {
                    let map = self.lock();
                    let Some(st) = map.get(tenant_id) else {
                        return Err(CiSigningError::NotFound(format!(
                            "OIDC provider `{provider_id}`"
                        )));
                    };
                    let Some(provider) = st.oidc_providers.get(provider_id).cloned() else {
                        return Err(CiSigningError::NotFound(format!(
                            "OIDC provider `{provider_id}`"
                        )));
                    };
                    provider
                };

                // Pre-validate JWS structure, JOSE header, and iss/aud/exp/nbf before
                // making any outbound JWKS discovery or refresh network call.
                let kid = extract_jwt_kid_if_valid_envelope(token, &provider, now_secs)?;

                let jwks = self
                    .async_jwks_resolver
                    .resolve_async(&provider, kid.as_deref(), false, now_secs)
                    .await?;

                let claims = match verify_oidc_workload_token(token, &provider, &jwks, now_secs) {
                    Ok(c) => c,
                    Err(CiIdentityError::InvalidToken(_))
                        if provider.inline_jwks.is_none() && kid.is_none() =>
                    {
                        // Retry once with `force_refresh = true` (cooldown-limited inside
                        // `HttpsJwksResolver`) to handle key rotations on kid-less tokens.
                        let refreshed = self
                            .async_jwks_resolver
                            .resolve_async(&provider, None, true, now_secs)
                            .await?;
                        verify_oidc_workload_token(token, &provider, &refreshed, now_secs)?
                    }
                    Err(err) => return Err(CiSigningError::Identity(err)),
                };

                // Re-acquire lock after network I/O: verify provider is still active/pinned
                // (preventing mid-flight disable/change TOCTOU), evaluate live claim
                // mappings, and verify the authorised signing certificate.
                let (live_provider, mappings) = {
                    let map = self.lock();
                    let Some(st) = map.get(tenant_id) else {
                        return Err(CiSigningError::NotFound(format!(
                            "OIDC provider `{provider_id}`"
                        )));
                    };
                    let Some(live_provider) = st.oidc_providers.get(provider_id).cloned() else {
                        return Err(CiSigningError::NotFound(format!(
                            "OIDC provider `{provider_id}`"
                        )));
                    };
                    if !live_provider.enabled
                        || live_provider.issuer != provider.issuer
                        || live_provider.audience != provider.audience
                        || live_provider.jwks_uri != provider.jwks_uri
                        || live_provider.inline_jwks != provider.inline_jwks
                    {
                        return Err(CiSigningError::Identity(CiIdentityError::InvalidProvider(
                            format!("OIDC provider `{provider_id}` is no longer active or changed"),
                        )));
                    }
                    let mappings: Vec<ClaimMappingRule> =
                        st.claim_mappings.values().cloned().collect();
                    (live_provider, mappings)
                };

                let identity = match match_claim_mapping(
                    &live_provider,
                    &mappings,
                    &claims,
                    *requested_profile,
                ) {
                    Ok(identity) => identity,
                    Err(err) => {
                        if let CiIdentityError::RepositoryOrRefRejected {
                            ref repository,
                            ref git_ref,
                            ref reason,
                        } = err
                        {
                            let mut map = self.lock();
                            let st = map.entry(tenant_id.to_owned()).or_default();
                            st.push_alert(
                                CiSigningAlertKind::UnexpectedRepositoryOrBranch,
                                "high",
                                product_name,
                                Some(repository.clone()),
                                Some(git_ref.clone()),
                                reason.clone(),
                                now_secs,
                            );
                        }
                        return Err(CiSigningError::Identity(err));
                    }
                };
                {
                    let map = self.lock();
                    let Some(st) = map.get(tenant_id) else {
                        return Err(CiSigningError::Identity(CiIdentityError::MappingRejected(
                            format!(
                                "signing certificate `{}` is not registered",
                                identity.cert_id
                            ),
                        )));
                    };
                    validate_identity_cert(st, &identity)?;
                }
                Ok(identity)
            }
            SubmitBuildAuth::FallbackToken(_) => {
                self.authenticate_submission(tenant_id, product_name, auth, now_secs)
            }
        }
    }

    // --------------------------------------------------------- Ring Promotion

    /// Promotes a signed release into `req.target_ring`, updating version floors
    /// and emitting Palisade + OS-native supplemental GitOps diff payloads.
    pub fn promote_release(
        &self,
        tenant_id: &str,
        req: PromoteReleaseRequest,
        promoted_by: &str,
        now_secs: i64,
    ) -> Result<PromoteReleaseResult, CiSigningError> {
        let mut map = self.lock();
        let Some(st) = map.get_mut(tenant_id) else {
            return Err(CiSigningError::NotFound(format!(
                "release `{}@{}`",
                req.product_name, req.version
            )));
        };

        let rel_key = release_id(&req.product_name, req.version);
        let Some(rel_snapshot) = st.releases.get(&rel_key).cloned() else {
            return Err(CiSigningError::NotFound(format!(
                "release `{}@{}`",
                req.product_name, req.version
            )));
        };

        // Strict ring-dev isolation: a ring-dev build can never be promoted to a non-dev ring.
        if rel_snapshot.cert_profile.is_dev_only() && !is_dev_ring_name(&req.target_ring) {
            return Err(CiSigningError::Conflict(format!(
                "release `{rel_key}` was signed with ring-dev certificate and cannot be promoted to `{}`",
                req.target_ring
            )));
        }

        // Enforce matching build source gates (ring exists, cert profile allowed, provenance required).
        let matching_sources: Vec<TrustedBuildSource> = st
            .sources
            .values()
            .filter(|src| {
                src.product_names
                    .iter()
                    .any(|p| p.trim().eq_ignore_ascii_case(req.product_name.trim()))
            })
            .cloned()
            .collect();

        for src in &matching_sources {
            if let Some(rb) = src.find_ring(&req.target_ring) {
                if !rb
                    .allowed_cert_profiles
                    .contains(&rel_snapshot.cert_profile)
                {
                    return Err(CiSigningError::Conflict(format!(
                        "ring `{}` in source `{}` does not allow cert profile `{}`",
                        req.target_ring,
                        src.id,
                        rel_snapshot.cert_profile.as_str()
                    )));
                }
                if src.require_provenance && !rel_snapshot.has_valid_provenance {
                    return Err(CiSigningError::Conflict(format!(
                        "source `{}` requires verified provenance before promotion",
                        src.id
                    )));
                }
            }
        }

        let prev_releases = st.signed_release_records();
        let prev_floors: BTreeMap<String, Option<BuildVersion>> = matching_sources
            .iter()
            .filter_map(|src| {
                src.find_ring(&req.target_ring).map(|rb| {
                    let f =
                        compute_ring_floor(src, rb, &req.product_name, &prev_releases, now_secs);
                    (src.id.clone(), f.active_min_version)
                })
            })
            .collect();

        let ring_state = ReleaseRingState {
            ring: req.target_ring.clone(),
            promoted_at_unix_secs: now_secs,
            promoted_by: promoted_by.to_owned(),
            approval_ref: req.approval_ref,
        };
        let updated_release = match st.releases.get_mut(&rel_key) {
            Some(rel) => {
                rel.rings.insert(req.target_ring.clone(), ring_state);
                rel.clone()
            }
            None => {
                return Err(CiSigningError::NotFound(format!("release `{rel_key}`")));
            }
        };

        let after_releases = st.signed_release_records();
        let floors: Vec<RingFloorComputation> = matching_sources
            .iter()
            .filter_map(|src| {
                src.find_ring(&req.target_ring).map(|rb| {
                    compute_ring_floor(src, rb, &req.product_name, &after_releases, now_secs)
                })
            })
            .collect();

        let policy_diffs = build_ring_diffs(
            st,
            PolicyDiffAction::RingPromoted,
            &req.product_name,
            Some(req.version),
            &req.target_ring,
            &prev_floors,
            now_secs,
        );

        Ok(PromoteReleaseResult {
            release: updated_release,
            floors,
            policy_diffs,
        })
    }

    // ----------------------------------------------------- Emergency Revoke

    /// Issues a deny-wins emergency revocation (by hash, exact version, or
    /// version range) that overrides publisher allows immediately.
    pub fn emergency_revoke(
        &self,
        tenant_id: &str,
        req: RevokeReleaseRequest,
        now_secs: i64,
    ) -> Result<RevokeReleaseResult, CiSigningError> {
        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();
        let rev_id = st.next_id("revoke");
        let revocation = EmergencyRevocation {
            id: rev_id,
            product_name: req.product_name.clone(),
            target: req.target,
            reason: req.reason.clone(),
            revoked_at_unix_secs: now_secs,
        };
        let issues = revocation.validate();
        if has_errors(&issues) {
            return Err(CiSigningError::Validation(issues));
        }
        st.revocations.push(revocation.clone());
        st.push_alert(
            CiSigningAlertKind::EmergencyRevocationIssued,
            "critical",
            &req.product_name,
            None,
            None,
            format!(
                "emergency revocation `{}` issued: {}",
                revocation.id, req.reason
            ),
            now_secs,
        );

        let deny_rule = generate_emergency_revocation_rule(&revocation);

        let all_releases = st.signed_release_records();
        let certs = st.certs_vec();
        let base_id = st.effective_base_policy_id();
        let mut policy_diffs = Vec::new();
        for src in st.sources.values() {
            if !src
                .product_names
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(req.product_name.trim()))
            {
                continue;
            }
            for rb in &src.rings {
                let generated = generate_ring_policy(
                    src,
                    rb,
                    &req.product_name,
                    &certs,
                    &all_releases,
                    &st.revocations,
                    base_id,
                    now_secs,
                );
                let xml = emit_supplemental_xml(&generated.supplemental_policy).ok();
                policy_diffs.push(PolicyDiffPayload {
                    action: PolicyDiffAction::EmergencyRevoked,
                    product_name: req.product_name.clone(),
                    version: None,
                    ring: rb.ring.clone(),
                    previous_floor: generated.floor.active_min_version,
                    new_floor: generated.floor.active_min_version,
                    generated_palisade_rules: generated.palisade_deny_rules,
                    supplemental_policy_xml: xml,
                    gitops_commit_message: format!(
                        "security(build-trust): emergency revoke {} ({})",
                        req.product_name, revocation.id
                    ),
                    gitops_file_path: gitops_path(&req.product_name, &rb.ring),
                    gitops_mode_enabled: st.gitops_mode_enabled,
                });
            }
        }

        if policy_diffs.is_empty() {
            policy_diffs.push(PolicyDiffPayload {
                action: PolicyDiffAction::EmergencyRevoked,
                product_name: req.product_name.clone(),
                version: None,
                ring: "all".to_owned(),
                previous_floor: None,
                new_floor: None,
                generated_palisade_rules: vec![deny_rule.clone()],
                supplemental_policy_xml: None,
                gitops_commit_message: format!(
                    "security(build-trust): emergency revoke {} ({})",
                    req.product_name, revocation.id
                ),
                gitops_file_path: gitops_path(&req.product_name, "all"),
                gitops_mode_enabled: st.gitops_mode_enabled,
            });
        }

        Ok(RevokeReleaseResult {
            revocation,
            deny_rule,
            policy_diffs,
        })
    }

    // --------------------------------------------- Verification & Telemetry

    /// Verifies an artefact's signature, chain, revocation status, signed
    /// provenance link, and active ring trust (`pal verify` logic).
    #[must_use]
    pub fn verify_artefact(
        &self,
        tenant_id: &str,
        req: &VerifyArtefactRequest,
        now_secs: i64,
    ) -> VerifyArtefactReport {
        let map = self.lock();
        let Some(st) = map.get(tenant_id) else {
            return self
                .with_provenance_signer(|signer| verify_artefact(req, None, signer, &[], &[], &[]))
                .unwrap_or_else(|e| VerifyArtefactReport {
                    verified: false,
                    signature_valid: false,
                    chain_valid: false,
                    revoked: false,
                    revocation_reason: None,
                    provenance_valid: false,
                    provenance_id: None,
                    cert_profile: None,
                    trusted_rings: Vec::new(),
                    failure_reasons: vec![e.to_string()],
                });
        };
        let cert_profile = st.signing_certs.get(&req.cert_id).map(|c| c.profile);
        let provs: Vec<&SignedProvenance> = st.provenances.values().collect();
        let releases = st.signed_release_records();
        let mut floors = Vec::new();
        for src in st.sources.values() {
            floors.extend(compute_all_ring_floors(src, &releases, now_secs));
        }
        self.with_provenance_signer(|signer| {
            verify_artefact(req, cert_profile, signer, &provs, &st.revocations, &floors)
        })
        .unwrap_or_else(|e| VerifyArtefactReport {
            verified: false,
            signature_valid: false,
            chain_valid: false,
            revoked: false,
            revocation_reason: None,
            provenance_valid: false,
            provenance_id: None,
            cert_profile,
            trusted_rings: Vec::new(),
            failure_reasons: vec![e.to_string()],
        })
    }

    /// Lists all tracked releases for a tenant (optional product filter).
    #[must_use]
    pub fn list_releases(
        &self,
        tenant_id: &str,
        product_filter: Option<&str>,
    ) -> Vec<ReleaseRecord> {
        let map = self.lock();
        let Some(st) = map.get(tenant_id) else {
            return Vec::new();
        };
        st.releases
            .values()
            .filter(|r| {
                product_filter.is_none_or(|p| r.product_name.trim().eq_ignore_ascii_case(p.trim()))
            })
            .cloned()
            .collect()
    }

    /// Lists recorded anomaly alerts for a tenant.
    #[must_use]
    pub fn list_alerts(&self, tenant_id: &str) -> Vec<CiSigningAlert> {
        let map = self.lock();
        map.get(tenant_id)
            .map(|st| st.alerts.clone())
            .unwrap_or_default()
    }

    /// Records that a device executed a specific signed version of a product.
    pub fn record_device_execution(
        &self,
        tenant_id: &str,
        product_name: &str,
        version: BuildVersion,
        device_id: &str,
        observed_at_unix_secs: i64,
    ) -> Result<(), CiSigningError> {
        let mut map = self.lock();
        let key = release_id(product_name, version);
        let Some(rel) = map
            .get_mut(tenant_id)
            .and_then(|st| st.releases.get_mut(&key))
        else {
            return Err(CiSigningError::NotFound(format!("release `{key}`")));
        };
        rel.devices_observed
            .insert(device_id.to_owned(), observed_at_unix_secs);
        Ok(())
    }

    /// Records a blocked unsigned build matching a managed internal product
    /// (signals a developer or pipeline bypassing CI signing).
    pub fn record_unsigned_block(&self, tenant_id: &str, event: UnsignedBlockEvent) {
        let mut map = self.lock();
        let st = map.entry(tenant_id.to_owned()).or_default();
        st.unsigned_blocks.push(event);
    }

    /// Builds the "Build trust" observability summary for a tenant at `now_secs`.
    #[must_use]
    pub fn build_trust_summary(&self, tenant_id: &str, now_secs: i64) -> BuildTrustSummary {
        let map = self.lock();
        let Some(st) = map.get(tenant_id) else {
            return BuildTrustSummary {
                products: Vec::new(),
                total_signing_jobs: 0,
                total_revocations: 0,
                total_alerts: 0,
                alerts: Vec::new(),
            };
        };

        // Gather all known product names across sources, releases, revocations, and unsigned blocks.
        let mut product_names: BTreeMap<String, String> = BTreeMap::new();
        for src in st.sources.values() {
            for p in &src.product_names {
                product_names
                    .entry(p.trim().to_ascii_lowercase())
                    .or_insert_with(|| p.trim().to_owned());
            }
        }
        for rel in st.releases.values() {
            product_names
                .entry(rel.product_name.trim().to_ascii_lowercase())
                .or_insert_with(|| rel.product_name.trim().to_owned());
        }
        for blk in &st.unsigned_blocks {
            product_names
                .entry(blk.product_name.trim().to_ascii_lowercase())
                .or_insert_with(|| blk.product_name.trim().to_owned());
        }

        let all_releases = st.signed_release_records();
        let mut products = Vec::with_capacity(product_names.len());
        for display_name in product_names.values() {
            let mut versions_signed: Vec<BuildVersion> = st
                .releases
                .values()
                .filter(|r| r.product_name.trim().eq_ignore_ascii_case(display_name))
                .map(|r| r.version)
                .collect();
            versions_signed.sort_by(|a, b| b.cmp(a));
            versions_signed.dedup();

            let mut ring_floors = Vec::new();
            for src in st.sources.values() {
                if src
                    .product_names
                    .iter()
                    .any(|p| p.trim().eq_ignore_ascii_case(display_name))
                {
                    for rb in &src.rings {
                        ring_floors.push(compute_ring_floor(
                            src,
                            rb,
                            display_name,
                            &all_releases,
                            now_secs,
                        ));
                    }
                }
            }

            let mut devices_per_version = BTreeMap::new();
            for rel in st
                .releases
                .values()
                .filter(|r| r.product_name.trim().eq_ignore_ascii_case(display_name))
            {
                devices_per_version.insert(rel.version.to_string(), rel.devices_observed.len());
            }

            let unsigned_blocks_count = st
                .unsigned_blocks
                .iter()
                .filter(|b| b.product_name.trim().eq_ignore_ascii_case(display_name))
                .count();

            let active_revocations: Vec<EmergencyRevocation> = st
                .revocations
                .iter()
                .filter(|r| r.product_name.trim().eq_ignore_ascii_case(display_name))
                .cloned()
                .collect();

            products.push(BuildTrustProductSummary {
                product_name: display_name.clone(),
                versions_signed,
                ring_floors,
                devices_per_version,
                unsigned_blocks_count,
                active_revocations,
            });
        }

        BuildTrustSummary {
            products,
            total_signing_jobs: st.jobs.len(),
            total_revocations: st.revocations.len(),
            total_alerts: st.alerts.len(),
            alerts: st.alerts.clone(),
        }
    }
}

fn validate_identity_cert(
    st: &TenantCiState,
    identity: &AuthenticatedCiIdentity,
) -> Result<(), CiIdentityError> {
    let Some(cert) = st.signing_certs.get(&identity.cert_id) else {
        return Err(CiIdentityError::MappingRejected(format!(
            "signing certificate `{}` is not registered",
            identity.cert_id
        )));
    };
    if cert.profile != identity.cert_profile {
        return Err(CiIdentityError::MappingRejected(format!(
            "signing certificate `{}` has profile `{}`, not `{}`",
            identity.cert_id,
            cert.profile.as_str(),
            identity.cert_profile.as_str()
        )));
    }
    Ok(())
}

fn authorize_fallback_against_tenant(
    st: &TenantCiState,
    product_name: &str,
    identity: &AuthenticatedCiIdentity,
) -> Result<(), CiIdentityError> {
    validate_identity_cert(st, identity)?;

    if !st.claim_mappings.is_empty() {
        let matched = st.claim_mappings.values().any(|rule| {
            rule.cert_id == identity.cert_id
                && rule.cert_profile == identity.cert_profile
                && rule.target_ring == identity.target_ring
                && matches_any_pattern(&rule.allowed_repositories, &identity.repository)
                && matches_any_pattern(&rule.allowed_refs, &identity.git_ref)
                && (rule.allowed_workflows.is_empty()
                    || matches_any_pattern(&rule.allowed_workflows, &identity.workflow))
                && (rule.allowed_actors.is_empty()
                    || matches_any_pattern(
                        &rule.allowed_actors,
                        identity.actor.as_deref().unwrap_or(""),
                    ))
                && (!rule.require_run_id
                    || identity
                        .run_id
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty()))
        });
        if !matched {
            return Err(CiIdentityError::MappingRejected(format!(
                "fallback token submission for repository `{}` ref `{}` cert `{}` ring `{}` does not match any configured claim mapping rule",
                identity.repository, identity.git_ref, identity.cert_id, identity.target_ring
            )));
        }
        return Ok(());
    }

    let matching_sources: Vec<&TrustedBuildSource> = st
        .sources
        .values()
        .filter(|src| {
            src.product_names
                .iter()
                .any(|p| p.trim().eq_ignore_ascii_case(product_name.trim()))
        })
        .collect();
    if matching_sources.is_empty() {
        return Err(CiIdentityError::FallbackTokenRejected(format!(
            "no claim mapping or trusted_build_source authorises product `{product_name}`"
        )));
    }
    let authorised = matching_sources.iter().any(|src| {
        let cert_ok = src.cert_ids.iter().any(|c| c == &identity.cert_id);
        let repo_ok = !src.allowed_repositories.is_empty()
            && matches_any_pattern(&src.allowed_repositories, &identity.repository);
        let ring_ok = src.find_ring(&identity.target_ring).is_some_and(|rb| {
            rb.allowed_cert_profiles.contains(&identity.cert_profile)
                && (!rb.dev_profile_only || identity.cert_profile.is_dev_only())
        });
        cert_ok && repo_ok && ring_ok
    });
    if !authorised {
        return Err(CiIdentityError::MappingRejected(format!(
            "fallback token submission for product `{product_name}` repository `{}` cert `{}` ring `{}` is not authorised by any trusted_build_source",
            identity.repository, identity.cert_id, identity.target_ring
        )));
    }
    Ok(())
}

fn release_id(product_name: &str, version: BuildVersion) -> String {
    format!("{}@{version}", product_name.trim().to_ascii_lowercase())
}

fn gitops_path(product_name: &str, ring: &str) -> String {
    let prod_slug = slugify(product_name);
    let ring_slug = slugify(ring);
    format!("policies/build-trust/{prod_slug}/{ring_slug}.json")
}

fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

fn build_ring_diffs(
    st: &TenantCiState,
    action: PolicyDiffAction,
    product_name: &str,
    version: Option<BuildVersion>,
    ring: &str,
    prev_floors: &BTreeMap<String, Option<BuildVersion>>,
    now_secs: i64,
) -> Vec<PolicyDiffPayload> {
    let all_releases = st.signed_release_records();
    let certs = st.certs_vec();
    let base_id = st.effective_base_policy_id();
    let mut diffs = Vec::new();
    for src in st.sources.values() {
        if !src
            .product_names
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(product_name.trim()))
        {
            continue;
        }
        let Some(rb) = src.find_ring(ring) else {
            continue;
        };
        let generated = generate_ring_policy(
            src,
            rb,
            product_name,
            &certs,
            &all_releases,
            &st.revocations,
            base_id,
            now_secs,
        );
        let xml = emit_supplemental_xml(&generated.supplemental_policy).ok();
        let prev = prev_floors.get(&src.id).copied().flatten();
        let verb = match action {
            PolicyDiffAction::BuildSigned => "sign",
            PolicyDiffAction::RingPromoted => "promote",
            PolicyDiffAction::EmergencyRevoked => "revoke",
        };
        let ver_str = version.map_or_else(|| "n/a".to_owned(), |v| v.to_string());
        diffs.push(PolicyDiffPayload {
            action,
            product_name: product_name.to_owned(),
            version,
            ring: rb.ring.clone(),
            previous_floor: prev,
            new_floor: generated.floor.active_min_version,
            generated_palisade_rules: generated.palisade_allow_rules,
            supplemental_policy_xml: xml,
            gitops_commit_message: format!(
                "feat(build-trust): {verb} {product_name} {ver_str} on {}",
                rb.ring
            ),
            gitops_file_path: gitops_path(product_name, &rb.ring),
            gitops_mode_enabled: st.gitops_mode_enabled,
        });
    }
    diffs
}
