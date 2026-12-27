//! REST API routes for JIT per-process elevation grants, threshold
//! auto-approval, and opt-in compatibility modes (#158).
//!
//! Mounted under `/api/v1/elevation/grants` and `/api/v1/elevation/session-admin`,
//! reusing existing RBAC permissions from `PERMISSION_CATALOGUE`:
//! - `elevation.view`
//! - `elevation.approve`
//! - `elevation.manage_policy`
//! - `jit_admin.approve`

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::auto_approve::AutoApprovalPolicy;
use super::grants::{
    ChildProcessPolicy, DeviceRiskLevel, GrantDuration, GrantError, GrantScopeDevice, GrantSource,
    GrantStatus, GrantTarget, GrantUses, TokenProfile,
};
use super::session_admin::{
    CompatError, CompatPolicies, CreateEphemeralAdminInput, CreateSessionAdminInput,
};
use super::{ApproveGrantInput, ArmRequest, AutoApprovalMeta, CreateGrantInput, GrantListFilter};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, next_id_or_500,
    parse_query_map, problem_resp,
};

/// Permission to read JIT elevation grants and compatibility policies.
pub const ELEVATION_VIEW: &str = "elevation.view";
/// Permission to approve, arm, issue, or revoke per-process JIT grants.
pub const ELEVATION_APPROVE: &str = "elevation.approve";
/// Permission to manage tenant elevation & compatibility policies.
pub const ELEVATION_MANAGE_POLICY: &str = "elevation.manage_policy";
/// Permission to approve, extend, end, or revoke session-admin / ephemeral
/// compatibility-mode grants.
pub const JIT_ADMIN_APPROVE: &str = "jit_admin.approve";

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Builds the `/api/v1/elevation/*` sub-router mounted into [`crate::mgmt::routes::router`].
pub fn routes() -> Router<MgmtState> {
    Router::new()
        // Per-process JIT grants
        .route(
            "/api/v1/elevation/grants",
            get(list_grants).post(create_grant),
        )
        .route(
            "/api/v1/elevation/grants/auto-approval",
            get(get_auto_approval).put(put_auto_approval),
        )
        .route(
            "/api/v1/elevation/grants/device-risk",
            post(notify_device_risk),
        )
        .route("/api/v1/elevation/grants/{id}", get(get_grant))
        .route("/api/v1/elevation/grants/{id}/approve", post(approve_grant))
        .route("/api/v1/elevation/grants/{id}/reject", post(reject_grant))
        .route("/api/v1/elevation/grants/{id}/arm", post(arm_grant))
        .route("/api/v1/elevation/grants/{id}/trigger", post(trigger_grant))
        .route(
            "/api/v1/elevation/grants/{id}/start-now",
            post(start_now_grant),
        )
        .route("/api/v1/elevation/grants/{id}/revoke", post(revoke_grant))
        // Compatibility modes: session-wide temporary admin & ephemeral admin
        .route(
            "/api/v1/elevation/session-admin",
            get(list_session_admins).post(create_session_admin),
        )
        .route(
            "/api/v1/elevation/session-admin/policy",
            get(get_compat_policy).put(put_compat_policy),
        )
        .route(
            "/api/v1/elevation/session-admin/ephemeral",
            get(list_ephemeral_admins).post(create_ephemeral_admin),
        )
        .route(
            "/api/v1/elevation/session-admin/ephemeral/{id}/revoke",
            post(revoke_ephemeral_admin),
        )
        .route(
            "/api/v1/elevation/session-admin/{id}",
            get(get_session_admin),
        )
        .route(
            "/api/v1/elevation/session-admin/{id}/approve",
            post(approve_session_admin),
        )
        .route(
            "/api/v1/elevation/session-admin/{id}/extend",
            post(extend_session_admin),
        )
        .route(
            "/api/v1/elevation/session-admin/{id}/end",
            post(end_session_admin),
        )
        .route(
            "/api/v1/elevation/session-admin/{id}/revoke",
            post(revoke_session_admin),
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

struct AuditActor<'a> {
    state: &'a MgmtState,
    principal: &'a Principal,
    headers: &'a HeaderMap,
}

async fn record_audit(
    actor: AuditActor<'_>,
    action: &str,
    severity: AuditSeverity,
    resource_type: &str,
    resource_id: &str,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        actor.state,
        actor.principal,
        actor.headers,
        action,
        AuditCategory::Policy,
        AuditOutcome::Success,
        severity,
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

fn grant_error_resp(err: GrantError) -> Response {
    match err {
        GrantError::NotFound => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "no elevation grant with that id",
        ),
        GrantError::PathOnlyTargetDisallowed => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "path-only-target-disallowed",
            "Path-only target disallowed",
            err.to_string(),
        ),
        GrantError::InvalidField(m) | GrantError::DurationOutOfRange(m) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            m,
        ),
        GrantError::ArmRequiresPinnedHash | GrantError::ArmedHashMismatch => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "arm-constraint",
            "Arm-and-trigger constraint failed",
            err.to_string(),
        ),
        GrantError::InvalidTransition { .. } | GrantError::WindowExpired => problem_resp(
            StatusCode::CONFLICT,
            "invalid-state",
            "Invalid grant state",
            err.to_string(),
        ),
        GrantError::SelfElevationDenied(m) => problem_resp(
            StatusCode::FORBIDDEN,
            "self-elevation-denied",
            "Self-elevation denied",
            m,
        ),
        GrantError::SelfApprovalNotAllowed => problem_resp(
            StatusCode::FORBIDDEN,
            "self-approval-not-allowed",
            "Self-approval not allowed",
            err.to_string(),
        ),
        GrantError::SigningFailed(m) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "signing-failed",
            "Grant signing failed",
            m,
        ),
    }
}

fn compat_error_resp(err: CompatError) -> Response {
    match err {
        CompatError::NotFound => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "no compatibility grant with that id",
        ),
        CompatError::ModeDisabled(_) => problem_resp(
            StatusCode::FORBIDDEN,
            "compat-mode-disabled",
            "Compatibility mode disabled",
            err.to_string(),
        ),
        CompatError::InvalidPolicy(m) | CompatError::InvalidRequest(m) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            m,
        ),
        CompatError::PerFileTargetRequired => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "per-file-target-required",
            "Per-file target required",
            err.to_string(),
        ),
        CompatError::AlreadyOpenForUserDevice
        | CompatError::InvalidState(_)
        | CompatError::ExtensionLimitReached => problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            err.to_string(),
        ),
        CompatError::SelfEndNotAllowed => problem_resp(
            StatusCode::FORBIDDEN,
            "self-end-not-allowed",
            "Self-end not allowed",
            err.to_string(),
        ),
        CompatError::SelfApprovalNotAllowed => problem_resp(
            StatusCode::FORBIDDEN,
            "self-approval-not-allowed",
            "Self-approval not allowed",
            err.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct CreateGrantBody {
    scope_user: String,
    scope_device: GrantScopeDevice,
    target: GrantTarget,
    #[serde(default)]
    token_profile: TokenProfile,
    #[serde(default)]
    children: ChildProcessPolicy,
    duration: Option<GrantDuration>,
    uses: Option<GrantUses>,
    execution_duration_secs: Option<u64>,
    run_duration_limit_secs: Option<u64>,
    #[serde(default = "default_source_approval")]
    source: GrantSource,
    request_id: Option<String>,
    justification: String,
    ticket_ref: Option<String>,
    approver_note: Option<String>,
    #[serde(default)]
    approver_note_visible_to_user: bool,
    #[serde(default)]
    kill_on_revoke: bool,
    arm_mode: Option<ArmRequest>,
    delayed_start_window_secs: Option<u64>,
    auto_approval_meta: Option<AutoApprovalMeta>,
}

const fn default_source_approval() -> GrantSource {
    GrantSource::Approval
}

#[derive(Deserialize)]
struct ApproveGrantBody {
    duration: Option<GrantDuration>,
    uses: Option<GrantUses>,
    token_profile: Option<TokenProfile>,
    children: Option<ChildProcessPolicy>,
    execution_duration_secs: Option<u64>,
    run_duration_limit_secs: Option<u64>,
    arm_mode: Option<ArmRequest>,
    delayed_start_window_secs: Option<u64>,
    approver_note: Option<String>,
    #[serde(default)]
    approver_note_visible_to_user: bool,
    kill_on_revoke: Option<bool>,
}

#[derive(Deserialize)]
struct ReasonBody {
    reason: String,
    kill_on_revoke: Option<bool>,
}

#[derive(Deserialize)]
struct ArmGrantBody {
    arm_window_secs: Option<u64>,
    active_duration_secs: Option<u64>,
    pinned_sha256: Option<String>,
}

#[derive(Deserialize)]
struct TriggerGrantBody {
    sha256: String,
}

#[derive(Deserialize)]
struct DeviceRiskBody {
    device_id: String,
    risk: DeviceRiskLevel,
}

#[derive(Deserialize)]
struct CreateSessionAdminBody {
    user_sid: String,
    device_id: String,
    duration_secs: Option<u64>,
    justification: String,
    ticket_ref: Option<String>,
    preserve_during_screen_lock: Option<bool>,
    #[serde(default)]
    approve_immediately: bool,
}

#[derive(Deserialize)]
struct ApproveSessionAdminBody {
    duration_secs: Option<u64>,
}

#[derive(Deserialize)]
struct ExtendSessionAdminBody {
    additional_secs: u64,
}

#[derive(Deserialize)]
struct EndSessionAdminBody {
    #[serde(default)]
    is_self_end: bool,
}

#[derive(Deserialize)]
struct CreateEphemeralAdminBody {
    requesting_user_sid: String,
    device_id: String,
    target: GrantTarget,
    duration_secs: Option<u64>,
    justification: String,
}

async fn list_grants(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let status = match q.get("status").map(String::as_str) {
        None | Some("") => None,
        Some(s) => match serde_json::from_value::<GrantStatus>(Value::String(s.to_owned())) {
            Ok(st) => Some(st),
            Err(_) => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Invalid status filter",
                    format!("unknown status '{s}'"),
                );
            }
        },
    };
    let filter = GrantListFilter {
        status,
        device_id: q.get("device_id").cloned(),
        scope_user: q.get("scope_user").cloned(),
    };
    let items = state
        .elevation_jit
        .list_grants(&principal.acting_tenant, &filter);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn create_grant(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateGrantBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.create_grant(
        &principal.acting_tenant,
        id,
        &principal.username,
        CreateGrantInput {
            scope_user: req.scope_user,
            scope_device: req.scope_device,
            target: req.target,
            token_profile: req.token_profile,
            children: req.children,
            duration: req.duration,
            uses: req.uses,
            execution_duration_secs: req.execution_duration_secs,
            run_duration_limit_secs: req.run_duration_limit_secs,
            source: req.source,
            request_id: req.request_id,
            justification: req.justification,
            ticket_ref: req.ticket_ref,
            approver_note: req.approver_note,
            approver_note_visible_to_user: req.approver_note_visible_to_user,
            kill_on_revoke: req.kill_on_revoke,
            arm_mode: req.arm_mode,
            delayed_start_window_secs: req.delayed_start_window_secs,
            auto_approval_meta: req.auto_approval_meta,
        },
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return grant_error_resp(e),
    };
    let val = serde_json::to_value(&grant).ok();
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.created",
        AuditSeverity::Notice,
        "elevation_grant",
        &grant.id,
        val,
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(grant)).into_response()
}

async fn get_grant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.elevation_jit.get_grant(&principal.acting_tenant, &id) {
        Some(g) => (StatusCode::OK, axum::Json(g)).into_response(),
        None => grant_error_resp(GrantError::NotFound),
    }
}

async fn approve_grant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ApproveGrantBody = if body.is_empty() {
        ApproveGrantBody {
            duration: None,
            uses: None,
            token_profile: None,
            children: None,
            execution_duration_secs: None,
            run_duration_limit_secs: None,
            arm_mode: None,
            delayed_start_window_secs: None,
            approver_note: None,
            approver_note_visible_to_user: false,
            kill_on_revoke: None,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let grant = match state.elevation_jit.approve_grant(
        &principal.acting_tenant,
        &id,
        &principal.username,
        ApproveGrantInput {
            duration: req.duration,
            uses: req.uses,
            token_profile: req.token_profile,
            children: req.children,
            execution_duration_secs: req.execution_duration_secs,
            run_duration_limit_secs: req.run_duration_limit_secs,
            arm_mode: req.arm_mode,
            delayed_start_window_secs: req.delayed_start_window_secs,
            approver_note: req.approver_note,
            approver_note_visible_to_user: req.approver_note_visible_to_user,
            kill_on_revoke: req.kill_on_revoke,
        },
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return grant_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.approved",
        AuditSeverity::Notice,
        "elevation_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn reject_grant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ReasonBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.reject_grant(
        &principal.acting_tenant,
        &id,
        &principal.username,
        &req.reason,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return grant_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.rejected",
        AuditSeverity::Notice,
        "elevation_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn arm_grant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ArmGrantBody = if body.is_empty() {
        ArmGrantBody {
            arm_window_secs: None,
            active_duration_secs: None,
            pinned_sha256: None,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let grant = match state.elevation_jit.arm_grant(
        &principal.acting_tenant,
        &id,
        &principal.username,
        ArmRequest {
            arm_window_secs: req.arm_window_secs,
            active_duration_secs: req.active_duration_secs,
        },
        req.pinned_sha256.as_deref(),
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return grant_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.armed",
        AuditSeverity::Notice,
        "elevation_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn trigger_grant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: TriggerGrantBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.trigger_armed_grant(
        &principal.acting_tenant,
        &id,
        &req.sha256,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return grant_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.triggered",
        AuditSeverity::Notice,
        "elevation_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn start_now_grant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let grant = match state
        .elevation_jit
        .start_now(&principal.acting_tenant, &id, state.now_secs())
    {
        Ok(g) => g,
        Err(e) => return grant_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.started",
        AuditSeverity::Notice,
        "elevation_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn revoke_grant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ReasonBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.revoke_grant(
        &principal.acting_tenant,
        &id,
        &principal.username,
        &req.reason,
        req.kill_on_revoke,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return grant_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.revoked",
        AuditSeverity::Warning,
        "elevation_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn notify_device_risk(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: DeviceRiskBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let report = state.elevation_jit.on_device_risk_changed(
        &principal.acting_tenant,
        &req.device_id,
        req.risk,
        state.now_secs(),
    );
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_grant.device_risk_changed",
        AuditSeverity::Warning,
        "device",
        &report.device_id,
        Some(json!({ "risk": req.risk, "report": &report })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(report)).into_response()
}

async fn get_auto_approval(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let policy = state
        .elevation_jit
        .auto_approval_policy(&principal.acting_tenant);
    let evidence = state
        .elevation_jit
        .auto_approval_evidence(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "policy": policy, "evidence": evidence })),
    )
        .into_response()
}

async fn put_auto_approval(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, ELEVATION_MANAGE_POLICY).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let policy: AutoApprovalPolicy = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let updated = match state
        .elevation_jit
        .set_auto_approval_policy(&principal.acting_tenant, policy)
    {
        Ok(p) => p,
        Err(msg) => {
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Invalid auto-approval policy",
                msg,
            );
        }
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "elevation_auto_approval.updated",
        AuditSeverity::Warning,
        "elevation_auto_approval_policy",
        &principal.acting_tenant,
        serde_json::to_value(&updated).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

async fn list_session_admins(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .elevation_jit
        .list_session_admins(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "e8_compliant": false, "items": items })),
    )
        .into_response()
}

async fn create_session_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, JIT_ADMIN_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateSessionAdminBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.create_session_admin(
        &principal.acting_tenant,
        id,
        &principal.username,
        CreateSessionAdminInput {
            user_sid: req.user_sid,
            device_id: req.device_id,
            duration_secs: req.duration_secs,
            justification: req.justification,
            ticket_ref: req.ticket_ref,
            preserve_during_screen_lock: req.preserve_during_screen_lock,
            approve_immediately: req.approve_immediately,
        },
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "session_admin.created",
        AuditSeverity::Warning,
        "session_admin_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(grant)).into_response()
}

async fn get_compat_policy(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let policies = state
        .elevation_jit
        .compat_policies(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(policies)).into_response()
}

async fn put_compat_policy(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, ELEVATION_MANAGE_POLICY).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let policies: CompatPolicies = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let updated = match state
        .elevation_jit
        .set_compat_policies(&principal.acting_tenant, policies)
    {
        Ok(p) => p,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "session_admin_policy.updated",
        AuditSeverity::Warning,
        "session_admin_policy",
        &principal.acting_tenant,
        serde_json::to_value(&updated).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

async fn get_session_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .elevation_jit
        .get_session_admin(&principal.acting_tenant, &id)
    {
        Some(g) => (StatusCode::OK, axum::Json(g)).into_response(),
        None => compat_error_resp(CompatError::NotFound),
    }
}

async fn approve_session_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, JIT_ADMIN_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ApproveSessionAdminBody = if body.is_empty() {
        ApproveSessionAdminBody {
            duration_secs: None,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let grant = match state.elevation_jit.approve_session_admin(
        &principal.acting_tenant,
        &id,
        &principal.username,
        req.duration_secs,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "session_admin.approved",
        AuditSeverity::Warning,
        "session_admin_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn extend_session_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, JIT_ADMIN_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ExtendSessionAdminBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.extend_session_admin(
        &principal.acting_tenant,
        &id,
        &principal.username,
        req.additional_secs,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "session_admin.extended",
        AuditSeverity::Warning,
        "session_admin_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn end_session_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, JIT_ADMIN_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: EndSessionAdminBody = if body.is_empty() {
        EndSessionAdminBody { is_self_end: false }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let grant = match state.elevation_jit.end_session_admin(
        &principal.acting_tenant,
        &id,
        &principal.username,
        req.is_self_end,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "session_admin.ended",
        AuditSeverity::Warning,
        "session_admin_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn revoke_session_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, JIT_ADMIN_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ReasonBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.revoke_session_admin(
        &principal.acting_tenant,
        &id,
        &principal.username,
        &req.reason,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "session_admin.revoked",
        AuditSeverity::Warning,
        "session_admin_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}

async fn list_ephemeral_admins(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .elevation_jit
        .list_ephemeral_admins(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "e8_compliant": false, "items": items })),
    )
        .into_response()
}

async fn create_ephemeral_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, JIT_ADMIN_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateEphemeralAdminBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.create_ephemeral_admin(
        &principal.acting_tenant,
        id,
        &principal.username,
        CreateEphemeralAdminInput {
            requesting_user_sid: req.requesting_user_sid,
            device_id: req.device_id,
            target: req.target,
            duration_secs: req.duration_secs,
            justification: req.justification,
        },
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "ephemeral_admin.created",
        AuditSeverity::Warning,
        "ephemeral_admin_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(grant)).into_response()
}

async fn revoke_ephemeral_admin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, JIT_ADMIN_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let grant = match state.elevation_jit.revoke_ephemeral_admin(
        &principal.acting_tenant,
        &id,
        &principal.username,
        state.now_secs(),
    ) {
        Ok(g) => g,
        Err(e) => return compat_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "ephemeral_admin.revoked",
        AuditSeverity::Warning,
        "ephemeral_admin_grant",
        &grant.id,
        serde_json::to_value(&grant).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(grant)).into_response()
}
