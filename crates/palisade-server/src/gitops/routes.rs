//! REST API routes for GitOps pull-mode sources, sync execution, drift
//! reporting, break-glass overrides, suggested patches, and HMAC-verified
//! inbound push webhooks (#193).
//!
//! Mounted under `/api/v1/gitops-sources/...` inside `mgmt::routes::router`
//! before `credential_middleware`.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::events::Uuid7;
use serde_json::{Value, json};

use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, client_ip_from_headers,
    decode_json_body, parse_query_map, problem_resp, request_id_from_headers,
    user_agent_from_headers,
};

use super::store::{
    BreakGlassEditRequest, CreateSourceInput, GitOpsError, MAX_WEBHOOK_BODY_BYTES,
    PatchSourceInput, PushWebhookPayload, SyncOutcome, SyncStatus, refs_match,
};

/// Push webhooks accepted from one address per minute.
const WEBHOOKS_PER_MIN: usize = 60;

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Builds the `/api/v1/gitops-sources` router merged into `mgmt::routes::router`.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/gitops-sources",
            get(list_sources).post(create_source),
        )
        .route(
            "/api/v1/gitops-sources/{id}",
            get(get_source).patch(patch_source).delete(delete_source),
        )
        .route("/api/v1/gitops-sources/{id}/sync", post(sync_source))
        .route("/api/v1/gitops-sources/{id}/drift", get(get_drift))
        .route(
            "/api/v1/gitops-sources/{id}/break-glass",
            post(break_glass_edit),
        )
        .route(
            "/api/v1/gitops-sources/{id}/suggested-patches",
            get(get_suggested_patches),
        )
        .route("/api/v1/gitops-sources/{id}/hooks", post(inbound_webhook))
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    permission: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(permission), None).await
}

fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn created(v: Value) -> Response {
    (StatusCode::CREATED, axum::Json(v)).into_response()
}

fn to_json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

fn map_error(err: GitOpsError) -> Response {
    match err {
        GitOpsError::NotFound(msg) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        GitOpsError::Validation(msg) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        ),
        GitOpsError::Conflict(msg) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        GitOpsError::Unauthorized(msg) => problem_resp(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Unauthorized",
            msg,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn audit_gitops(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    outcome: AuditOutcome,
    severity: AuditSeverity,
    target_id: &str,
    before: Option<Value>,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        principal,
        headers,
        action,
        AuditCategory::Policy,
        outcome,
        severity,
        "gitops_source",
        target_id,
        target_id,
        before,
        after,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn record_webhook_audit(
    state: &MgmtState,
    tenant_id: &str,
    headers: &HeaderMap,
    action: &str,
    outcome: AuditOutcome,
    severity: AuditSeverity,
    source_id: &str,
    detail: Value,
) {
    let tid = tenant_id.parse::<Uuid7>().unwrap_or(state.root_tenant_id);
    let _ = state
        .record_audit(NewAuditRecord {
            tenant_id: tid,
            actor_id: format!("gitops-webhook:{source_id}"),
            actor_kind: ActorKind::ServiceAccount,
            actor_display: "GitOps Webhook".to_owned(),
            on_behalf_of_tenant: None,
            action: action.to_owned(),
            category: AuditCategory::Policy,
            outcome,
            severity,
            target_type: "gitops_source".to_owned(),
            target_id: source_id.to_owned(),
            target_display: source_id.to_owned(),
            before: None,
            after: Some(detail),
            reason: None,
            ticket_ref: None,
            source_ip: client_ip_from_headers(headers),
            user_agent: user_agent_from_headers(headers),
            request_id: request_id_from_headers(headers),
            correlation_id: None,
            channel: AuditChannel::Api,
            auth_method: AuthMethod::Token,
            session_id: None,
        })
        .await;
}

fn emit_sync_events(state: &MgmtState, tenant_id: &str, outcome: &SyncOutcome) {
    if let Some(drift) = &outcome.drift_detected
        && drift.is_drifted()
    {
        state.publish_live_event(
            tenant_id,
            "gitops.drift_detected",
            json!({
                "source_id": outcome.source_id,
                "commit_sha": outcome.commit_sha,
                "drifted_count": drift.drifted.len(),
                "drift": to_json(drift),
            }),
        );
    }
    if outcome.status == SyncStatus::Failed {
        state.publish_live_event(tenant_id, "gitops.sync_failed", to_json(outcome));
    } else {
        state.publish_live_event(tenant_id, "gitops.sync_succeeded", to_json(outcome));
    }
}

// ----- CRUD ------------------------------------------------------------------

async fn list_sources(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.gitops.list_sources(&principal.acting_tenant);
    ok(json!({ "items": to_json(&items) }))
}

async fn create_source(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "integration.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateSourceInput = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if req.id.is_some() {
        return map_error(GitOpsError::Validation(
            "source id is server-generated and must not be supplied by callers".to_owned(),
        ));
    }
    let id = state.next_id().to_string();
    let now = state.now_secs();
    let created_view = match state
        .gitops
        .create_source(&principal.acting_tenant, id, req, now)
    {
        Ok(v) => v,
        Err(err) => return map_error(err),
    };
    let val = to_json(&created_view);
    if let Err(r) = audit_gitops(
        &state,
        &principal,
        &headers,
        "gitops.source.create",
        AuditOutcome::Success,
        AuditSeverity::Notice,
        &created_view.id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    created(val)
}

async fn get_source(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.gitops.get_source(&principal.acting_tenant, &id) {
        Some(v) => ok(to_json(&v)),
        None => map_error(GitOpsError::NotFound(format!("gitops source `{id}`"))),
    }
}

async fn patch_source(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PATCH, "integration.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let patch: PatchSourceInput = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let before = state
        .gitops
        .get_source(&principal.acting_tenant, &id)
        .map(|v| to_json(&v));
    let updated =
        match state
            .gitops
            .patch_source(&principal.acting_tenant, &id, patch, state.now_secs())
        {
            Ok(v) => v,
            Err(err) => return map_error(err),
        };
    let after = to_json(&updated);
    if let Err(r) = audit_gitops(
        &state,
        &principal,
        &headers,
        "gitops.source.update",
        AuditOutcome::Success,
        AuditSeverity::Notice,
        &id,
        before,
        Some(after.clone()),
    )
    .await
    {
        return *r;
    }
    ok(after)
}

async fn delete_source(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::DELETE, "integration.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let removed = match state.gitops.delete_source(&principal.acting_tenant, &id) {
        Ok(v) => v,
        Err(err) => return map_error(err),
    };
    if let Err(r) = audit_gitops(
        &state,
        &principal,
        &headers,
        "gitops.source.delete",
        AuditOutcome::Success,
        AuditSeverity::Notice,
        &id,
        Some(to_json(&removed)),
        None,
    )
    .await
    {
        return *r;
    }
    ok(json!({ "deleted": true, "id": id }))
}

// ----- Sync, Drift, Break-Glass & Suggested Patches --------------------------

async fn sync_source(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.approve_change").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let outcome = match state
        .gitops
        .sync_source(&principal.acting_tenant, &id, state.now_secs())
    {
        Ok(o) => o,
        Err(err) => return map_error(err),
    };

    let (audit_action, audit_outcome, severity) = if outcome.status == SyncStatus::Failed {
        (
            "gitops.sync_failed",
            AuditOutcome::Failed,
            AuditSeverity::Warning,
        )
    } else {
        (
            "gitops.sync_succeeded",
            AuditOutcome::Success,
            AuditSeverity::Notice,
        )
    };
    let val = to_json(&outcome);
    if let Err(r) = audit_gitops(
        &state,
        &principal,
        &headers,
        audit_action,
        audit_outcome,
        severity,
        &id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    emit_sync_events(&state, &principal.acting_tenant, &outcome);
    ok(val)
}

async fn get_drift(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.gitops.compute_drift(&principal.acting_tenant, &id) {
        Ok(resp) => ok(to_json(&resp)),
        Err(err) => map_error(err),
    }
}

async fn break_glass_edit(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.approve_change").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: BreakGlassEditRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let reason = req.reason.clone();
    let outcome = match state.gitops.apply_break_glass_edit(
        &principal.acting_tenant,
        &id,
        req,
        &principal.display_name,
        state.now_secs(),
    ) {
        Ok(o) => o,
        Err(err) => return map_error(err),
    };
    let val = to_json(&outcome);
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "gitops.break_glass_edit",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Critical,
        "gitops_managed_object",
        &outcome.lock.object_key,
        &outcome.lock.name,
        None,
        Some(val.clone()),
        None,
        Some(reason),
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "gitops.drift_detected",
        json!({
            "source_id": id,
            "reason": outcome.lock.break_glass_reason,
            "actor": principal.display_name,
            "drift": to_json(&outcome.drift),
        }),
    );
    ok(val)
}

async fn get_suggested_patches(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let resp = match state
        .gitops
        .list_suggested_patches(&principal.acting_tenant, &id)
    {
        Ok(r) => r,
        Err(err) => return map_error(err),
    };
    let q = parse_query_map(raw.as_deref());
    if q.get("format").map(String::as_str) == Some("yaml") {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
            resp.patch_yaml,
        )
            .into_response();
    }
    ok(to_json(&resp))
}

// ----- Inbound HMAC-Verified Push Webhook ------------------------------------

async fn inbound_webhook(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if body.len() > MAX_WEBHOOK_BODY_BYTES {
        return problem_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload-too-large",
            "Payload too large",
            "webhook body exceeds maximum allowed size",
        );
    }
    // Refused hooks are audited, and anyone can send one.
    if let Err(retry) = state.rate_limiter.check_and_record(
        &client_ip_from_headers(&headers),
        "gitops_webhook",
        WEBHOOKS_PER_MIN,
        state.now_secs(),
    ) {
        let mut res = problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "rate-limited",
            "Too many requests",
            format!("rate limit exceeded; retry after {retry}s"),
        );
        if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return res;
    }
    let Some(tenant_id) = state.gitops.tenant_for_source(&id) else {
        return map_error(GitOpsError::NotFound(format!("gitops source `{id}`")));
    };

    let palisade_sig = headers
        .get("x-palisade-signature")
        .and_then(|v| v.to_str().ok());
    let hub_sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());

    if let Err(err) = state.gitops.verify_webhook_hmac(
        &tenant_id,
        &id,
        palisade_sig,
        hub_sig,
        &body,
        state.now_secs(),
    ) {
        record_webhook_audit(
            &state,
            &tenant_id,
            &headers,
            "gitops.webhook.rejected",
            AuditOutcome::Denied,
            AuditSeverity::Warning,
            &id,
            json!({ "reason": err.to_string() }),
        )
        .await;
        return map_error(err);
    }

    let payload: PushWebhookPayload = match decode_json_body(&body) {
        Ok(p) => p,
        Err(r) => return *r,
    };

    let Some(source) = state.gitops.get_source(&tenant_id, &id) else {
        return map_error(GitOpsError::NotFound(format!("gitops source `{id}`")));
    };
    if !refs_match(&source.git_ref, &payload.git_ref) {
        return ok(json!({
            "ignored": true,
            "reason": "push ref does not match tracked ref",
            "tracked_ref": source.git_ref,
            "received_ref": payload.git_ref,
        }));
    }

    let outcome = match state.gitops.sync_source(&tenant_id, &id, state.now_secs()) {
        Ok(o) => o,
        Err(err) => return map_error(err),
    };
    let (action, audit_outcome, severity) = if outcome.status == SyncStatus::Failed {
        (
            "gitops.sync_failed",
            AuditOutcome::Failed,
            AuditSeverity::Warning,
        )
    } else {
        (
            "gitops.sync_succeeded",
            AuditOutcome::Success,
            AuditSeverity::Notice,
        )
    };
    record_webhook_audit(
        &state,
        &tenant_id,
        &headers,
        action,
        audit_outcome,
        severity,
        &id,
        json!({
            "pushed_after": payload.after,
            "pusher": payload.pusher,
            "outcome": to_json(&outcome),
        }),
    )
    .await;
    emit_sync_events(&state, &tenant_id, &outcome);
    ok(to_json(&outcome))
}
