//! CI build signing, OIDC workload identity federation, SLSA-style provenance,
//! release ring promotion, emergency revocation, and build-trust observability (#167).
//!
//! Modules:
//! - [`ci_identity`]: generic OIDC workload identity federation (`issuer`,
//!   `audience`, JWKS verification seam, claim mapping on `repository`, `ref`,
//!   `workflow`, `environment`, `actor`, `run_id`) and short-lived (`<= 24h`)
//!   fallback API token validation with lint warnings.
//! - [`provenance`]: signed in-toto/SLSA-style provenance statement model,
//!   ECDSA P-256 signing & verification, PE `ProductName`/`FileVersion`
//!   version-resource validation, and `pal verify` artefact verification.
//! - [`releases`]: release registry, ring promotion (`ring:canary -> ring:prod`)
//!   with version-floor updates and GitOps/policy diff payloads, emergency
//!   revocation, "Build trust" observability summary, and anomaly alerting.
//! - [`routes`]: REST API under `/api/v1/ci-signing/...`.

#![forbid(unsafe_code)]

pub mod ci_identity;
pub mod provenance;
pub mod releases;
pub mod routes;

#[cfg(test)]
mod tests;

pub use ci_identity::{
    AuthenticatedCiIdentity, CiAuthMethod, CiIdentityError, ClaimMappingRule, FallbackTokenSpec,
    InlineJwksResolver, JwksResolver, LintWarning, MAX_FALLBACK_TOKEN_TTL_SECS, OidcProviderConfig,
    REQUIRED_FALLBACK_SCOPE, WorkloadClaims, match_claim_mapping, validate_fallback_token,
    verify_oidc_workload_token,
};
pub use provenance::{
    ArtefactVersionResource, IN_TOTO_STATEMENT_TYPE, ProvenanceError, ProvenanceInput,
    ProvenanceSigner, ProvenanceStatement, ProvenanceSubject, SLSA_PREDICATE_TYPE,
    SignedProvenance, TransparencyLogHook, VerifyArtefactReport, VerifyArtefactRequest,
    validate_version_resources,
};
pub use releases::{
    BuildTrustProductSummary, BuildTrustSummary, CiSigningAlert, CiSigningAlertKind,
    CiSigningError, CiSigningStore, DEFAULT_ANOMALY_VOLUME_THRESHOLD, DEFAULT_ANOMALY_WINDOW_SECS,
    PolicyDiffAction, PolicyDiffPayload, PromoteReleaseRequest, PromoteReleaseResult,
    ReleaseRecord, ReleaseRingState, RevokeReleaseRequest, RevokeReleaseResult, SigningJobRecord,
    SubmitBuildAuth, SubmitBuildRequest, SubmitBuildResult, UnsignedBlockEvent,
};
