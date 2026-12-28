//! HTTP management routes for the internal code-signing CA and signing
//! service (#166).
//!
//! Mounted under `/api/v1/signing/...` before `credential_middleware`:
//! - `GET  /api/v1/signing/ca`: CA status, hierarchy, warnings, renewal reminders
//! - `POST /api/v1/signing/ca`: create a Palisade-managed CA hierarchy
//! - `POST /api/v1/signing/ca/import`: import an external CA chain or generate a CSR
//! - `POST /api/v1/signing/ca/csrs/{id}/complete`: complete an external-PKI CSR
//! - `GET  /api/v1/signing/certs`: list signing certificates
//! - `POST /api/v1/signing/certs`: issue a signing certificate
//! - `POST /api/v1/signing/certs/{id}/renew`: re-key renew a certificate (stable CN/O)
//! - `POST /api/v1/signing/certs/{id}/revoke`: revoke a certificate with optional `revoked_after`
//! - `GET  /api/v1/signing/crl`: retrieve signed X.509v2 CRL and offline policy revocations
//! - `POST /api/v1/signing/tsa/timestamp`: issue a verifiable RFC 3161-style timestamp token
//! - `POST /api/v1/signing/jobs`: submit a signing job (full artefact, digest-only, or catalog)
//! - `GET  /api/v1/signing/jobs`: list signing jobs
//! - `GET  /api/v1/signing/jobs/{id}`: get signing job details
//! - `POST /api/v1/signing/jobs/{id}/approve`: second-person approve a release-tier job
//! - `POST /api/v1/signing/jobs/{id}/reject`: reject a pending release-tier job
//! - `GET  /api/v1/signing/artefacts/{id}`: look up signed artefacts by pre/post-sign SHA-256 hash
//! - `GET  /api/v1/signing/audit`: list append-only hash-chained signing audit log + verification
//! - `POST /api/v1/signing/trust-rules/preview`: preview publisher+product & OS-native trust rules

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use serde_json::{Value, json};

use super::ca::{
    CaError, CertSigningPolicy, CertificateProfile, CreateManagedCaRequest,
    ImportExternalCaRequest, IssueCertificateRequest, RenewCertificateRequest, RevocationReason,
};
use super::service::{SigningError, SigningRequester, SubmitSigningJobRequest};
use super::trust::{TrustRuleError, TrustRuleRequest};
use super::tsa::{TimestampRequest, TsaError};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{ActorKind, AuditCategory, AuditOutcome, AuditSeverity, AuthMethod};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, problem_resp,
};

/// Read permission for signing CA status, certs, CRL, jobs, and trust-rule previews.
pub const PERM_VIEW: &str = "policy.view";
/// Write permission for submitting signing jobs and requesting timestamps.
pub const PERM_SIGN: &str = "policy.edit_draft";
/// Approval permission for second-person release-tier signing approvals.
pub const PERM_APPROVE: &str = "policy.approve_change";
/// Audit read permission for signing audit log and signed-artefact hash lookup.
pub const PERM_AUDIT: &str = "audit.view";
/// Management permission for CA creation/import, cert issuance, renewal, and revocation.
pub const PERM_MANAGE: &str = "integration.manage";

const fn perm(id: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: id,
        step_up: false,
    }
}

/// Builds the `/api/v1/signing/...` sub-router.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/signing/ca", get(ca_status).post(ca_create))
        .route("/api/v1/signing/ca/import", post(ca_import))
        .route(
            "/api/v1/signing/ca/csrs/{id}/complete",
            post(ca_complete_csr),
        )
        .route("/api/v1/signing/certs", get(certs_list).post(certs_issue))
        .route("/api/v1/signing/certs/{id}/renew", post(certs_renew))
        .route("/api/v1/signing/certs/{id}/revoke", post(certs_revoke))
        .route("/api/v1/signing/crl", get(crl_get))
        .route("/api/v1/signing/tsa/timestamp", post(tsa_timestamp))
        .route("/api/v1/signing/jobs", get(jobs_list).post(jobs_submit))
        .route("/api/v1/signing/jobs/{id}", get(jobs_get))
        .route("/api/v1/signing/jobs/{id}/approve", post(jobs_approve))
        .route("/api/v1/signing/jobs/{id}/reject", post(jobs_reject))
        .route("/api/v1/signing/artefacts/{id}", get(artefacts_lookup))
        .route("/api/v1/signing/audit", get(audit_list))
        .route(
            "/api/v1/signing/trust-rules/preview",
            post(trust_rules_preview),
        )
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    p: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(p), None).await
}

async fn record_mgmt_audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        principal,
        headers,
        action,
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        resource_type,
        resource_id,
        resource_id,
        None,
        after,
        None,
        None,
    )
    .await
}

fn ca_error_resp(err: CaError) -> Response {
    match err {
        CaError::CaNotConfigured => problem_resp(
            StatusCode::NOT_FOUND,
            "ca-not-configured",
            "CA not configured",
            err.to_string(),
        ),
        CaError::CaAlreadyConfigured => problem_resp(
            StatusCode::CONFLICT,
            "ca-already-configured",
            "CA already configured",
            err.to_string(),
        ),
        CaError::CertificateNotFound(_) | CaError::CsrNotFound(_) => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            err.to_string(),
        ),
        CaError::ValidityExceedsCap { .. } | CaError::InvalidInput(_) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            err.to_string(),
        ),
        CaError::InvalidState(_) => problem_resp(
            StatusCode::CONFLICT,
            "invalid-state",
            "Invalid state",
            err.to_string(),
        ),
        CaError::Kms(k) => problem_resp(
            StatusCode::BAD_REQUEST,
            "kms-error",
            "Key store error",
            k.to_string(),
        ),
    }
}

fn tsa_error_resp(err: TsaError) -> Response {
    match err {
        TsaError::TsaNotConfigured => problem_resp(
            StatusCode::NOT_FOUND,
            "tsa-not-configured",
            "TSA not configured",
            err.to_string(),
        ),
        TsaError::InvalidTsaCertificate(_)
        | TsaError::InvalidMessageImprint(_)
        | TsaError::InvalidExternalUrl(_) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            err.to_string(),
        ),
        TsaError::SsrfBlocked(_) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "ssrf-blocked",
            "Destination refused",
            err.to_string(),
        ),
        TsaError::ExternalTsaFailed(_) => problem_resp(
            StatusCode::BAD_GATEWAY,
            "external-tsa-failed",
            "External TSA failed",
            err.to_string(),
        ),
        TsaError::VerificationFailed(_) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "verification-failed",
            "Verification failed",
            err.to_string(),
        ),
        TsaError::Kms(k) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "kms-error",
            "Key store error",
            k.to_string(),
        ),
    }
}

fn signing_error_resp(err: SigningError) -> Response {
    match err {
        SigningError::Ca(e) => ca_error_resp(e),
        SigningError::Tsa(e) => tsa_error_resp(e),
        SigningError::Trust(e) => match e {
            TrustRuleError::CertificateNotFound(_) | TrustRuleError::CaNotConfigured => {
                problem_resp(
                    StatusCode::NOT_FOUND,
                    "not-found",
                    "Not found",
                    e.to_string(),
                )
            }
            TrustRuleError::BareInternalCaRuleRefused
            | TrustRuleError::MissingExceptionId
            | TrustRuleError::ProductNotAllowed { .. }
            | TrustRuleError::UnsupportedProfile(_) => problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "trust-rule-refused",
                "Trust rule refused",
                e.to_string(),
            ),
        },
        SigningError::JobNotFound(_) => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            err.to_string(),
        ),
        SigningError::PayloadTooLarge { .. } => problem_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload-too-large",
            "Payload too large",
            err.to_string(),
        ),
        SigningError::MfaStepUpRequired { .. } => problem_resp(
            StatusCode::FORBIDDEN,
            "mfa-step-up-required",
            "Step-up MFA required",
            err.to_string(),
        ),
        SigningError::PolicyDenied(_) => problem_resp(
            StatusCode::FORBIDDEN,
            "signing-policy-denied",
            "Signing policy denied",
            err.to_string(),
        ),
        SigningError::ApprovalError(_) => problem_resp(
            StatusCode::CONFLICT,
            "approval-error",
            "Approval error",
            err.to_string(),
        ),
        SigningError::RateLimited { .. } => problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "rate-limited",
            "Too many signing requests",
            err.to_string(),
        ),
        SigningError::InvalidInput(_) | SigningError::Kms(_) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            err.to_string(),
        ),
    }
}

fn human_mfa_verified_at_secs(principal: &Principal) -> Option<i64> {
    if !matches!(
        principal.actor_kind,
        ActorKind::User | ActorKind::InstanceOperator
    ) {
        return None;
    }
    match principal.auth_method {
        AuthMethod::PasswordTotp | AuthMethod::Passkey | AuthMethod::Oidc | AuthMethod::Saml => {
            Some(principal.auth_time_secs)
        }
        _ => None,
    }
}

fn requester_from_principal(principal: &Principal) -> SigningRequester {
    if matches!(
        principal.actor_kind,
        ActorKind::User | ActorKind::InstanceOperator
    ) {
        SigningRequester::Human {
            principal_id: principal.id.clone(),
            display_name: principal.display_name.clone(),
            mfa_verified_at_secs: human_mfa_verified_at_secs(principal),
        }
    } else {
        // Never populate workload `repository` or `pipeline_name` from untrusted
        // caller request metadata; non-OIDC service accounts / API tokens carry no
        // server-verified repository or CI pipeline binding.
        SigningRequester::MachineWorkload {
            workload_id: principal.id.clone(),
            pipeline_name: String::new(),
            repository: None,
            oidc_subject: (principal.auth_method == AuthMethod::Oidc)
                .then(|| principal.username.clone()),
        }
    }
}

// ------------------------------------------------------------------ handlers

async fn ca_status(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let summary = state
        .signing_ca
        .ca_status(&principal.acting_tenant, state.now_secs());
    (StatusCode::OK, axum::Json(summary)).into_response()
}

async fn ca_create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateManagedCaRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let created =
        match state
            .signing_ca
            .create_managed_ca(&principal.acting_tenant, req, state.now_secs())
        {
            Ok(c) => c,
            Err(e) => return ca_error_resp(e),
        };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.created",
        "signing_ca",
        &created.issuing_cert.id,
        Some(json!({
            "organisation": created.organisation,
            "root_cert_id": created.root_cert.id,
            "issuing_cert_id": created.issuing_cert.id,
            "root_key_purged_online": created.root_key_purged_online,
        })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(created)).into_response()
}

async fn ca_import(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ImportExternalCaRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let imported =
        match state
            .signing_ca
            .import_external_ca(&principal.acting_tenant, req, state.now_secs())
        {
            Ok(i) => i,
            Err(e) => return ca_error_resp(e),
        };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.imported",
        "signing_ca",
        &imported.organisation,
        Some(json!({
            "organisation": imported.organisation,
            "has_csr": imported.csr.is_some(),
        })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(imported)).into_response()
}

#[derive(Deserialize)]
struct CompleteCsrBody {
    signed_cert_der_b64: String,
    #[serde(default)]
    is_issuing_ca: bool,
    #[serde(default)]
    profile: Option<CertificateProfile>,
    #[serde(default)]
    signing_policy: CertSigningPolicy,
    owner: String,
    #[serde(default)]
    review_date: Option<String>,
}

async fn ca_complete_csr(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: CompleteCsrBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Ok(der) = B64.decode(input.signed_cert_der_b64.trim()) else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "invalid base64 signed_cert_der_b64",
        );
    };
    let cert = match state.signing_ca.complete_csr(
        &principal.acting_tenant,
        &id,
        &der,
        input.is_issuing_ca,
        input.profile,
        input.signing_policy,
        &input.owner,
        input.review_date,
    ) {
        Ok(c) => c,
        Err(e) => return ca_error_resp(e),
    };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.csr.completed",
        "signing_cert",
        &cert.id,
        Some(json!({ "csr_id": id, "subject_cn": cert.subject_cn })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(cert)).into_response()
}

async fn certs_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.signing_ca.list_certificates(&principal.acting_tenant);
    let reminders = state
        .signing_ca
        .ca_status(&principal.acting_tenant, state.now_secs())
        .renewal_reminders;
    (
        StatusCode::OK,
        axum::Json(json!({
            "total": items.len(),
            "items": items,
            "renewal_reminders": reminders,
        })),
    )
        .into_response()
}

async fn certs_issue(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: IssueCertificateRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let cert =
        match state
            .signing_ca
            .issue_certificate(&principal.acting_tenant, req, state.now_secs())
        {
            Ok(c) => c,
            Err(e) => return ca_error_resp(e),
        };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.cert.issued",
        "signing_cert",
        &cert.id,
        Some(json!({
            "subject_cn": cert.subject_cn,
            "profile": cert.profile,
            "algorithm": cert.algorithm,
        })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(cert)).into_response()
}

async fn certs_renew(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: RenewCertificateRequest = if body.is_empty() {
        RenewCertificateRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let cert = match state.signing_ca.renew_certificate(
        &principal.acting_tenant,
        &id,
        req,
        state.now_secs(),
    ) {
        Ok(c) => c,
        Err(e) => return ca_error_resp(e),
    };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.cert.renewed",
        "signing_cert",
        &cert.id,
        Some(json!({
            "supersedes": id,
            "subject_cn": cert.subject_cn,
            "new_spki_sha256": cert.spki_sha256,
        })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(cert)).into_response()
}

#[derive(Deserialize)]
struct RevokeCertBody {
    reason: RevocationReason,
    #[serde(default)]
    revoked_after_secs: Option<i64>,
}

async fn certs_revoke(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: RevokeCertBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (cert, crl, policy_entry) = match state.signing_ca.revoke_certificate(
        &principal.acting_tenant,
        &id,
        input.reason,
        input.revoked_after_secs,
        state.now_secs(),
    ) {
        Ok(v) => v,
        Err(e) => return ca_error_resp(e),
    };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.cert.revoked",
        "signing_cert",
        &cert.id,
        Some(json!({
            "reason": input.reason,
            "revoked_after_secs": input.revoked_after_secs,
            "crl_number": crl.crl_number,
        })),
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "certificate": cert,
            "crl": crl,
            "policy_revocation": policy_entry,
        })),
    )
        .into_response()
}

async fn crl_get(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let (tenant, now) = (&principal.acting_tenant, state.now_secs());
    let crl = if state.signing_ca.crl_due(tenant, now) {
        // In a change, so that servers do not each number their own list.
        let refreshed =
            state.change(async { Ok(state.signing_ca.get_or_refresh_crl(tenant, now)) });
        match refreshed.await {
            Ok(crl) => crl,
            Err(e) => return crate::mgmt::persist::unavailable(&e),
        }
    } else {
        state.signing_ca.get_or_refresh_crl(tenant, now)
    };
    match crl {
        Ok(crl) => (StatusCode::OK, axum::Json(crl)).into_response(),
        Err(e) => ca_error_resp(e),
    }
}

async fn tsa_timestamp(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_SIGN).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: TimestampRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match state
        .signing_ca
        .issue_timestamp_async(&principal.acting_tenant, &req, state.now_secs())
        .await
    {
        Ok(tok) => (StatusCode::OK, axum::Json(tok)).into_response(),
        Err(e) => tsa_error_resp(e),
    }
}

async fn jobs_submit(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_SIGN).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: SubmitSigningJobRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let requester = requester_from_principal(&principal);
    let job = match state
        .signing_ca
        .submit_signing_job_async(&principal.acting_tenant, requester, req, state.now_secs())
        .await
    {
        Ok(j) => j,
        Err(e) => return signing_error_resp(e),
    };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.job.submitted",
        "signing_job",
        &job.id,
        Some(json!({
            "cert_id": job.signing_cert_id,
            "format": job.format,
            "status": job.status,
            "anomalies": job.anomalies.len(),
        })),
    )
    .await
    {
        return *r;
    }
    let status = if job.status == super::service::SigningJobStatus::PendingApproval {
        StatusCode::ACCEPTED
    } else {
        StatusCode::CREATED
    };
    (status, axum::Json(job)).into_response()
}

async fn jobs_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.signing_ca.list_signing_jobs(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn jobs_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .signing_ca
        .get_signing_job(&principal.acting_tenant, &id)
    {
        Some(job) => (StatusCode::OK, axum::Json(job)).into_response(),
        None => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            format!("signing job '{id}' not found"),
        ),
    }
}

async fn jobs_approve(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    // A job requested through a personal access token was requested by its
    // user, and the same goes for the approval.
    let approver = state.api_auth.person_behind(&principal.id);
    if state
        .signing_ca
        .get_signing_job(&principal.acting_tenant, &id)
        .is_some_and(|j| state.api_auth.person_behind(j.requester.id()) == approver)
    {
        return signing_error_resp(super::service::SigningError::ApprovalError(
            "separation of duties: requester cannot approve their own signing job".to_owned(),
        ));
    }
    let approver_mfa = human_mfa_verified_at_secs(&principal);
    let job = match state
        .signing_ca
        .approve_signing_job_with_mfa_async(
            &principal.acting_tenant,
            &id,
            &principal.id,
            approver_mfa,
            state.now_secs(),
        )
        .await
    {
        Ok(j) => j,
        Err(e) => return signing_error_resp(e),
    };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.job.approved",
        "signing_job",
        &job.id,
        Some(json!({ "approved_by": principal.id, "status": job.status })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(job)).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RejectJobBody {
    reason: String,
}

async fn jobs_reject(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: RejectJobBody = if body.is_empty() {
        RejectJobBody::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let reason = if input.reason.trim().is_empty() {
        "rejected by reviewer"
    } else {
        input.reason.trim()
    };
    let job = match state.signing_ca.reject_signing_job(
        &principal.acting_tenant,
        &id,
        &principal.id,
        reason,
        state.now_secs(),
    ) {
        Ok(j) => j,
        Err(e) => return signing_error_resp(e),
    };
    if let Err(r) = record_mgmt_audit(
        &state,
        &principal,
        &headers,
        "signing_ca.job.rejected",
        "signing_job",
        &job.id,
        Some(json!({ "rejected_by": principal.id, "reason": reason })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(job)).into_response()
}

async fn artefacts_lookup(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_AUDIT).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .signing_ca
        .lookup_artefacts_by_hash(&principal.acting_tenant, &id);
    (
        StatusCode::OK,
        axum::Json(json!({
            "hash": id.to_ascii_lowercase(),
            "total": items.len(),
            "items": items,
        })),
    )
        .into_response()
}

async fn audit_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_AUDIT).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let entries = state
        .signing_ca
        .list_signing_audit(&principal.acting_tenant);
    let verification = state
        .signing_ca
        .verify_signing_audit_chain(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({
            "total": entries.len(),
            "chain_verification": verification,
            "items": entries,
        })),
    )
        .into_response()
}

async fn trust_rules_preview(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: TrustRuleRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match state
        .signing_ca
        .preview_trust_rule(&principal.acting_tenant, &req)
    {
        Ok(proposal) => (StatusCode::OK, axum::Json(proposal)).into_response(),
        Err(e) => signing_error_resp(e),
    }
}
