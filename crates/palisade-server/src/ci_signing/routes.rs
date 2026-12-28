//! REST API endpoints for CI build signing and auto-trust under
//! `/api/v1/ci-signing/...` (#167).
//!
//! Routes:
//! - `GET`, `POST /api/v1/ci-signing/oidc-providers`: list and upsert OIDC providers.
//! - `DELETE /api/v1/ci-signing/oidc-providers/{id}`: remove an OIDC provider.
//! - `GET`, `POST /api/v1/ci-signing/claim-mappings`: list and upsert OIDC claim mappings.
//! - `DELETE /api/v1/ci-signing/claim-mappings/{id}`: remove a claim mapping.
//! - `GET`, `POST /api/v1/ci-signing/certs`: list and register build-signing certificates.
//! - `GET`, `POST /api/v1/ci-signing/sources`: list and upsert `trusted_build_source` policies.
//! - `DELETE /api/v1/ci-signing/sources/{id}`: remove a `trusted_build_source`.
//! - `POST /api/v1/ci-signing/submit`: submit CI build signature + provenance.
//! - `POST /api/v1/ci-signing/verify`: reproducible artefact verification (`pal verify`).
//! - `GET /api/v1/ci-signing/releases`: list tracked releases (`?product=...`).
//! - `POST /api/v1/ci-signing/releases/promote`: promote a release to a target ring.
//! - `POST /api/v1/ci-signing/releases/revoke`: issue a deny-wins emergency revocation.
//! - `GET /api/v1/ci-signing/summary`: "Build trust" observability summary.
//! - `GET /api/v1/ci-signing/alerts`: list build-trust anomaly alerts.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use palisade_policy::build_trust::{BuildSigningCert, TrustedBuildSource};
use serde_json::{Value, json};

use super::ci_identity::{
    CiIdentityError, ClaimMappingRule, FallbackTokenSpec, OidcProviderConfig,
    REQUIRED_FALLBACK_SCOPE,
};
use super::provenance::{ProvenanceError, VerifyArtefactRequest};
use super::releases::{
    CiSigningError, PromoteReleaseRequest, RevokeReleaseRequest, SubmitBuildAuth,
    SubmitBuildRequest,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, parse_query_map,
    problem_resp,
};

/// Read permission for build-trust resources.
pub const PERM_POLICY_VIEW: &str = "policy.view";
/// Write permission for build-trust sources and CI submissions.
pub const PERM_POLICY_EDIT: &str = "policy.edit_draft";
/// Approval permission for emergency revocations.
pub const PERM_POLICY_APPROVE: &str = "policy.approve_change";
/// Deployment permission for promoting releases across rings.
pub const PERM_DEPLOY_EXECUTE: &str = "deploy.execute";
/// Read permission for CI OIDC integrations.
pub const PERM_INTEGRATION_VIEW: &str = "integration.view";
/// Write permission for CI OIDC integrations and certificates.
pub const PERM_INTEGRATION_MANAGE: &str = "integration.manage";

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Mounts all `/api/v1/ci-signing/...` routes onto the management router.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/ci-signing/oidc-providers",
            get(list_oidc_providers).post(upsert_oidc_provider),
        )
        .route(
            "/api/v1/ci-signing/oidc-providers/{id}",
            delete(delete_oidc_provider),
        )
        .route(
            "/api/v1/ci-signing/claim-mappings",
            get(list_claim_mappings).post(upsert_claim_mapping),
        )
        .route(
            "/api/v1/ci-signing/claim-mappings/{id}",
            delete(delete_claim_mapping),
        )
        .route(
            "/api/v1/ci-signing/certs",
            get(list_certs).post(upsert_cert),
        )
        .route(
            "/api/v1/ci-signing/sources",
            get(list_sources).post(upsert_source),
        )
        .route("/api/v1/ci-signing/sources/{id}", delete(delete_source))
        .route("/api/v1/ci-signing/submit", post(submit_build))
        .route("/api/v1/ci-signing/verify", post(verify_artefact))
        .route("/api/v1/ci-signing/releases", get(list_releases))
        .route("/api/v1/ci-signing/releases/promote", post(promote_release))
        .route("/api/v1/ci-signing/releases/revoke", post(revoke_release))
        .route("/api/v1/ci-signing/summary", get(build_trust_summary))
        .route("/api/v1/ci-signing/alerts", get(list_alerts))
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    p: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(p), None).await
}

#[allow(clippy::too_many_arguments)]
async fn audit_change(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    target_type: &str,
    target_id: &str,
    severity: AuditSeverity,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        principal,
        headers,
        action,
        AuditCategory::Policy,
        AuditOutcome::Success,
        severity,
        target_type,
        target_id,
        target_id,
        None,
        after,
        None,
        None,
    )
    .await
}

fn map_ci_error(err: CiSigningError) -> Response {
    match err {
        CiSigningError::Validation(issues) => crate::problem::Problem {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            slug: "validation",
            title: "Validation failed",
            detail: CiSigningError::Validation(issues.clone()).to_string(),
            extensions: serde_json::Map::new(),
        }
        .with_extension("issues", json!(issues))
        .into_response(),
        CiSigningError::Identity(e) => {
            let status = match e {
                CiIdentityError::InvalidProvider(_) | CiIdentityError::InvalidMapping(_) => {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
                CiIdentityError::RepositoryOrRefRejected { .. }
                | CiIdentityError::MappingRejected(_) => StatusCode::FORBIDDEN,
                CiIdentityError::InvalidToken(_)
                | CiIdentityError::ClaimValidation(_)
                | CiIdentityError::FallbackTokenRejected(_) => StatusCode::UNAUTHORIZED,
                CiIdentityError::JwksUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            };
            problem_resp(status, "ci-identity", "CI identity error", e.to_string())
        }
        CiSigningError::Provenance(e) => {
            let status = match e {
                ProvenanceError::EmptyArtefacts
                | ProvenanceError::InvalidDigest(_)
                | ProvenanceError::VersionResourceMismatch { .. } => {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
                ProvenanceError::CryptoError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            problem_resp(
                status,
                "provenance-error",
                "Provenance validation failed",
                e.to_string(),
            )
        }
        CiSigningError::NotFound(m) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", m)
        }
        CiSigningError::Conflict(m) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", m)
        }
    }
}

async fn list_oidc_providers(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_INTEGRATION_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let items = state
        .ci_signing
        .list_oidc_providers(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(json!({ "items": items }))).into_response()
}

async fn upsert_oidc_provider(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_INTEGRATION_MANAGE).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let provider: OidcProviderConfig = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    match state
        .ci_signing
        .upsert_oidc_provider(&principal.acting_tenant, provider)
    {
        Ok(saved) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.oidc_provider.upsert",
                "ci_oidc_provider",
                &saved.id,
                AuditSeverity::Warning,
                Some(json!({ "id": saved.id, "issuer": saved.issuer, "audience": saved.audience })),
            )
            .await
            {
                return *resp;
            }
            (StatusCode::CREATED, axum::Json(saved)).into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn delete_oidc_provider(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_INTEGRATION_MANAGE).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    match state
        .ci_signing
        .delete_oidc_provider(&principal.acting_tenant, &id)
    {
        Ok(()) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.oidc_provider.delete",
                "ci_oidc_provider",
                &id,
                AuditSeverity::Warning,
                None,
            )
            .await
            {
                return *resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn list_claim_mappings(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_INTEGRATION_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let items = state
        .ci_signing
        .list_claim_mappings(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(json!({ "items": items }))).into_response()
}

async fn upsert_claim_mapping(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_INTEGRATION_MANAGE).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let rule: ClaimMappingRule = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    match state
        .ci_signing
        .upsert_claim_mapping(&principal.acting_tenant, rule)
    {
        Ok(saved) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.claim_mapping.upsert",
                "ci_claim_mapping",
                &saved.id,
                AuditSeverity::Warning,
                Some(json!({ "id": saved.id, "provider_id": saved.provider_id, "target_ring": saved.target_ring })),
            )
            .await
            {
                return *resp;
            }
            (StatusCode::CREATED, axum::Json(saved)).into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn delete_claim_mapping(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_INTEGRATION_MANAGE).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    match state
        .ci_signing
        .delete_claim_mapping(&principal.acting_tenant, &id)
    {
        Ok(()) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.claim_mapping.delete",
                "ci_claim_mapping",
                &id,
                AuditSeverity::Warning,
                None,
            )
            .await
            {
                return *resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn list_certs(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let items = state
        .ci_signing
        .list_signing_certs(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(json!({ "items": items }))).into_response()
}

async fn upsert_cert(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_INTEGRATION_MANAGE).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let cert: BuildSigningCert = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    match state
        .ci_signing
        .upsert_signing_cert(&principal.acting_tenant, cert)
    {
        Ok(saved) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.cert.upsert",
                "ci_signing_cert",
                &saved.cert_id,
                AuditSeverity::Warning,
                Some(json!({ "cert_id": saved.cert_id, "profile": saved.profile })),
            )
            .await
            {
                return *resp;
            }
            (StatusCode::CREATED, axum::Json(saved)).into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn list_sources(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let items = state
        .ci_signing
        .list_trusted_build_sources(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(json!({ "items": items }))).into_response()
}

async fn upsert_source(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_EDIT).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let source: TrustedBuildSource = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    match state
        .ci_signing
        .upsert_trusted_build_source(&principal.acting_tenant, source)
    {
        Ok((saved, warnings)) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.source.upsert",
                "trusted_build_source",
                &saved.id,
                AuditSeverity::Info,
                Some(json!({ "id": saved.id, "products": saved.product_names })),
            )
            .await
            {
                return *resp;
            }
            (
                StatusCode::CREATED,
                axum::Json(json!({ "source": saved, "warnings": warnings })),
            )
                .into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn delete_source(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_EDIT).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    match state
        .ci_signing
        .delete_trusted_build_source(&principal.acting_tenant, &id)
    {
        Ok(()) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.source.delete",
                "trusted_build_source",
                &id,
                AuditSeverity::Warning,
                None,
            )
            .await
            {
                return *resp;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

fn verify_fallback_bearer(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    spec: &mut FallbackTokenSpec,
    now_secs: i64,
) -> Result<(), CiSigningError> {
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| {
            CiIdentityError::FallbackTokenRejected(
                "fallback CI token submission requires a verified short-lived bearer API token"
                    .to_owned(),
            )
        })?;
    let (scheme, raw) = auth_hdr.split_once(' ').ok_or_else(|| {
        CiIdentityError::FallbackTokenRejected(
            "fallback CI token submission requires a Bearer Authorization header".to_owned(),
        )
    })?;
    if !scheme.eq_ignore_ascii_case("bearer") || raw.trim().is_empty() {
        return Err(CiSigningError::Identity(
            CiIdentityError::FallbackTokenRejected(
                "fallback CI token submission requires a Bearer Authorization header".to_owned(),
            ),
        ));
    }
    let raw = raw.trim();

    if crate::api_auth::is_api_credential(raw) {
        if !principal.permissions.contains(PERM_DEPLOY_EXECUTE) {
            return Err(CiSigningError::Identity(
                CiIdentityError::FallbackTokenRejected(format!(
                    "fallback CI API credential requires `{PERM_DEPLOY_EXECUTE}` permission"
                )),
            ));
        }
        if crate::api_auth::oauth::looks_like_jwt(raw) {
            let claims = state.api_auth.signer.verify(raw, now_secs).map_err(|_| {
                CiIdentityError::FallbackTokenRejected(
                    "OAuth access token verification failed".to_owned(),
                )
            })?;
            if state.api_auth.is_jti_revoked(&claims.jti) {
                return Err(CiSigningError::Identity(
                    CiIdentityError::FallbackTokenRejected(
                        "OAuth access token has been revoked".to_owned(),
                    ),
                ));
            }
            if claims.tenant != principal.acting_tenant {
                return Err(CiSigningError::Identity(
                    CiIdentityError::FallbackTokenRejected(
                        "OAuth access token tenant does not match acting tenant".to_owned(),
                    ),
                ));
            }
            spec.token_id = claims.jti;
            spec.scopes = vec![REQUIRED_FALLBACK_SCOPE.to_owned()];
            spec.issued_at_secs = claims.iat;
            spec.expires_at_secs = claims.exp;
            spec.actor = Some(principal.username.clone());
            return Ok(());
        }

        let matched = state.api_auth.lookup(raw, now_secs).map_err(|e| {
            CiIdentityError::FallbackTokenRejected(format!("API credential rejected: {e}"))
        })?;
        match matched {
            crate::api_auth::CredentialMatch::Pat(pat) => {
                if pat.tenant_id != principal.acting_tenant {
                    return Err(CiSigningError::Identity(
                        CiIdentityError::FallbackTokenRejected(
                            "personal access token tenant does not match acting tenant".to_owned(),
                        ),
                    ));
                }
                spec.token_id = pat.id;
                spec.scopes = vec![REQUIRED_FALLBACK_SCOPE.to_owned()];
                spec.issued_at_secs = pat.created_at;
                spec.expires_at_secs = pat.expires_at;
                // Bind actor to the user's server-stored username (never `principal.username`,
                // which embeds user-chosen `pat.name` and could spoof `allowed_actors` globs).
                spec.actor = Some(
                    state
                        .auth
                        .get_user(&pat.user_id)
                        .map(|u| u.username)
                        .unwrap_or(pat.user_id),
                );
            }
            crate::api_auth::CredentialMatch::Client { client, secret_id } => {
                let secret = client.secrets.iter().find(|s| s.id == secret_id);
                let issued_at = secret.map_or(client.created_at, |s| s.created_at);
                // Effective expiry is the tighter of secret rotation expiry and client expiry.
                let expires_at = [secret.and_then(|s| s.expires_at), client.expires_at]
                    .into_iter()
                    .flatten()
                    .min()
                    .ok_or_else(|| {
                        CiIdentityError::FallbackTokenRejected(
                            "fallback CI API client secret must have an explicit expiry (<= 24h)"
                                .to_owned(),
                        )
                    })?;
                spec.token_id = secret_id;
                spec.scopes = vec![REQUIRED_FALLBACK_SCOPE.to_owned()];
                spec.issued_at_secs = issued_at;
                spec.expires_at_secs = expires_at;
                spec.actor = Some(client.name);
            }
        }
        return Ok(());
    }

    let verified = state
        .api_tokens
        .verify_authorization_header(auth_hdr, Some(REQUIRED_FALLBACK_SCOPE), state.clock.now())
        .map_err(|e| {
            CiIdentityError::FallbackTokenRejected(format!(
                "bearer token failed `{REQUIRED_FALLBACK_SCOPE}` verification: {e}"
            ))
        })?;
    if verified.tenant.0.to_string() != principal.acting_tenant {
        return Err(CiSigningError::Identity(
            CiIdentityError::FallbackTokenRejected(
                "fallback CI API token tenant does not match acting tenant".to_owned(),
            ),
        ));
    }
    let summary = state
        .api_tokens
        .list(verified.tenant)
        .into_iter()
        .find(|s| s.id == verified.id)
        .ok_or_else(|| {
            CiIdentityError::FallbackTokenRejected(
                "verified fallback API token record not found".to_owned(),
            )
        })?;
    let Some(exp) = summary.expires_at else {
        return Err(CiSigningError::Identity(
            CiIdentityError::FallbackTokenRejected(
                "fallback CI API token must have an explicit expiry (<= 24h)".to_owned(),
            ),
        ));
    };
    spec.token_id = verified.id;
    spec.scopes = verified.scopes;
    spec.issued_at_secs = summary.created_at.unix_micros() / 1_000_000;
    spec.expires_at_secs = exp.unix_micros() / 1_000_000;
    spec.actor = Some(verified.created_by);
    Ok(())
}

async fn submit_build(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_EDIT).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let mut req: SubmitBuildRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let now_secs = state.now_secs();
    if let SubmitBuildAuth::FallbackToken(ref mut spec) = req.auth
        && let Err(e) = verify_fallback_bearer(&state, &principal, &headers, spec, now_secs)
    {
        return map_ci_error(e);
    }
    match state
        .ci_signing
        .submit_build_signature_async(&principal.acting_tenant, req, now_secs)
        .await
    {
        Ok(result) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.build.submit",
                "ci_signing_job",
                &result.job.id,
                AuditSeverity::Info,
                Some(json!({
                    "product": result.job.product_name,
                    "version": result.job.version,
                    "ring": result.job.ring,
                    "provenance_id": result.job.provenance_id,
                })),
            )
            .await
            {
                return *resp;
            }
            (StatusCode::CREATED, axum::Json(result)).into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn verify_artefact(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let req: VerifyArtefactRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let report = state
        .ci_signing
        .verify_artefact(&principal.acting_tenant, &req, state.now_secs());
    (StatusCode::OK, axum::Json(report)).into_response()
}

async fn list_releases(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let params = parse_query_map(raw_query.as_deref());
    let product = params.get("product").map(String::as_str);
    let items = state
        .ci_signing
        .list_releases(&principal.acting_tenant, product);
    (StatusCode::OK, axum::Json(json!({ "items": items }))).into_response()
}

async fn promote_release(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_DEPLOY_EXECUTE).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let req: PromoteReleaseRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let now_secs = state.now_secs();
    match state
        .ci_signing
        .promote_release(&principal.acting_tenant, req, &principal.id, now_secs)
    {
        Ok(result) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.release.promote",
                "ci_release",
                &result.release.id,
                AuditSeverity::Warning,
                Some(json!({ "release_id": result.release.id, "floors": result.floors.len() })),
            )
            .await
            {
                return *resp;
            }
            (StatusCode::OK, axum::Json(result)).into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn revoke_release(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_APPROVE).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let req: RevokeReleaseRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let now_secs = state.now_secs();
    match state
        .ci_signing
        .emergency_revoke(&principal.acting_tenant, req, now_secs)
    {
        Ok(result) => {
            if let Err(resp) = audit_change(
                &state,
                &principal,
                &headers,
                "ci_signing.release.revoke",
                "ci_revocation",
                &result.revocation.id,
                AuditSeverity::Critical,
                Some(json!({
                    "revocation_id": result.revocation.id,
                    "product": result.revocation.product_name,
                    "reason": result.revocation.reason,
                })),
            )
            .await
            {
                return *resp;
            }
            (StatusCode::CREATED, axum::Json(result)).into_response()
        }
        Err(e) => map_ci_error(e),
    }
}

async fn build_trust_summary(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let summary = state
        .ci_signing
        .build_trust_summary(&principal.acting_tenant, state.now_secs());
    (StatusCode::OK, axum::Json(summary)).into_response()
}

async fn list_alerts(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let principal = match auth(&state, &headers, &method, PERM_POLICY_VIEW).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let items = state.ci_signing.list_alerts(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(json!({ "items": items }))).into_response()
}
