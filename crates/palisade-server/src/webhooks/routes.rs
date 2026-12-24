//! Webhook subscription API (#188).
//!
//! - `GET /api/v1/webhooks`, `POST /api/v1/webhooks`: list and create. The
//!   signing secret is returned once, on create.
//! - `GET`, `PUT`, `DELETE /api/v1/webhooks/{id}`: read, replace, delete.
//!   Secrets are redacted on read; a `PUT` that omits a secret (or sends
//!   `"[REDACTED]"`) keeps the stored one.
//! - `POST /api/v1/webhooks/{id}/test`: sends a `ping` synchronously and
//!   returns the attempt.
//! - `GET /api/v1/webhooks/{id}/deliveries`: the delivery log, newest first.
//! - `POST /api/v1/webhooks/{id}/deliveries/{delivery_id}/replay`: queues a
//!   finished (dead-lettered, failed or delivered) delivery again.
//! - `POST /api/v1/webhooks/{id}/rotate-secret`: a new signing secret,
//!   returned once; the old one stays valid for the overlap window.
//!
//! Reads need `webhook.view`; changes need `webhook.manage`. Every change
//! is audited. Webhooks belong to the caller's acting tenant.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::delivery::ServiceError;
use super::model::{StoreError, WebhookInput};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, next_id_or_500,
    problem_resp,
};

/// The read permission.
pub const VIEW: &str = "webhook.view";
/// The write permission.
pub const MANAGE: &str = "webhook.manage";

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/webhooks", get(list).post(create))
        .route(
            "/api/v1/webhooks/{id}",
            get(read).put(replace).delete(remove),
        )
        .route("/api/v1/webhooks/{id}/test", post(test))
        .route("/api/v1/webhooks/{id}/deliveries", get(deliveries))
        .route(
            "/api/v1/webhooks/{id}/deliveries/{delivery_id}/replay",
            post(replay),
        )
        .route("/api/v1/webhooks/{id}/rotate-secret", post(rotate_secret))
}

fn now_ms(state: &MgmtState) -> i64 {
    state.clock.now().unix_micros() / 1000
}

fn not_found() -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        "no webhook with that id",
    )
}

fn store_error(e: StoreError) -> Response {
    match e {
        StoreError::NotFound => not_found(),
        StoreError::Invalid(v) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            v.to_string(),
        ),
        StoreError::LimitReached(n) => problem_resp(
            StatusCode::CONFLICT,
            "limit-reached",
            "Webhook limit reached",
            format!("a tenant may have at most {n} webhooks"),
        ),
        StoreError::Conflict(name) => problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            format!("a webhook named `{name}` already exists"),
        ),
        StoreError::Internal(m) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            m,
        ),
    }
}

fn service_error(e: ServiceError) -> Response {
    match e {
        ServiceError::NotFound => not_found(),
        ServiceError::NotReplayable => problem_resp(
            StatusCode::CONFLICT,
            "not-replayable",
            "Delivery cannot be replayed",
            "only finished, non-test deliveries can be replayed",
        ),
        ServiceError::Unavailable => problem_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "Webhook delivery unavailable",
            "no webhook delivery transport is configured on this server",
        ),
        ServiceError::Internal(m) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            m,
        ),
    }
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    p: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(p), None).await
}

/// Who made a change, for the audit record.
struct Actor<'a> {
    state: &'a MgmtState,
    principal: &'a Principal,
    headers: &'a HeaderMap,
}

async fn audit(
    actor: Actor<'_>,
    action: &str,
    outcome: AuditOutcome,
    id: &str,
    display: &str,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        actor.state,
        actor.principal,
        actor.headers,
        action,
        AuditCategory::System,
        outcome,
        AuditSeverity::Notice,
        "webhook",
        id,
        display,
        None,
        after,
        None,
        None,
    )
    .await
}

async fn list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .webhooks
        .store
        .list_views(&principal.acting_tenant, state.now_secs());
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: WebhookInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let settings = state.webhooks.settings();
    let issued = match state.webhooks.store.create(
        &principal.acting_tenant,
        id,
        &input,
        &principal.username,
        &settings,
        now,
    ) {
        Ok(i) => i,
        Err(e) => return store_error(e),
    };
    let view = issued.hook.view(None, now);
    if let Err(r) = audit(
        Actor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "webhook.created",
        AuditOutcome::Success,
        &issued.hook.id,
        &issued.hook.name,
        Some(view.clone()),
    )
    .await
    {
        return *r;
    }
    let mut body = view;
    body["secret"] = Value::String(issued.secret.expose().clone());
    (StatusCode::CREATED, axum::Json(body)).into_response()
}

async fn read(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .webhooks
        .store
        .view(&principal.acting_tenant, &id, state.now_secs())
    {
        Some(v) => (StatusCode::OK, axum::Json(v)).into_response(),
        None => not_found(),
    }
}

async fn replace(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: WebhookInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let settings = state.webhooks.settings();
    let hook =
        match state
            .webhooks
            .store
            .update(&principal.acting_tenant, &id, &input, &settings, now)
        {
            Ok(h) => h,
            Err(e) => return store_error(e),
        };
    let view = state
        .webhooks
        .store
        .view(&principal.acting_tenant, &id, now)
        .unwrap_or_else(|| hook.view(None, now));
    if let Err(r) = audit(
        Actor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "webhook.updated",
        AuditOutcome::Success,
        &hook.id,
        &hook.name,
        Some(view.clone()),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(view)).into_response()
}

async fn remove(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::DELETE, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let hook = match state.webhooks.store.delete(&principal.acting_tenant, &id) {
        Ok(h) => h,
        Err(e) => return store_error(e),
    };
    if let Err(r) = audit(
        Actor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "webhook.deleted",
        AuditOutcome::Success,
        &hook.id,
        &hook.name,
        None,
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn test(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let delivery = match state
        .webhooks
        .test_send(&principal.acting_tenant, &id, now_ms(&state))
        .await
    {
        Ok(d) => d,
        Err(e) => return service_error(e),
    };
    let ok = delivery.status == super::delivery::DeliveryStatus::Succeeded;
    let outcome = if ok {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failed
    };
    if let Err(r) = audit(
        Actor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "webhook.tested",
        outcome,
        &id,
        &id,
        Some(json!({ "ok": ok, "delivery_id": delivery.id })),
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "ok": ok, "delivery": delivery.view() })),
    )
        .into_response()
}

fn limit_param(uri: &Uri) -> Option<usize> {
    form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "limit")
        .and_then(|(_, v)| v.parse().ok())
}

async fn deliveries(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    uri: Uri,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if state
        .webhooks
        .store
        .get(&principal.acting_tenant, &id)
        .is_none()
    {
        return not_found();
    }
    let limit = limit_param(&uri).unwrap_or(100).clamp(1, 500);
    let log = match state
        .webhooks
        .delivery_log(&state, &principal.acting_tenant, &id, limit)
        .await
    {
        Ok(log) => log,
        Err(e) => return crate::mgmt::persist::unavailable(&e),
    };
    let items: Vec<Value> = log.iter().map(super::delivery::Delivery::view).collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn replay(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path((id, delivery_id)): Path<(String, String)>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let finished = match state
        .webhooks
        .delivery(&state, &principal.acting_tenant, &delivery_id)
        .await
    {
        Ok(d) => d,
        Err(e) => return crate::mgmt::persist::unavailable(&e),
    };
    let d = match state
        .webhooks
        .replay(&principal.acting_tenant, &id, finished, now_ms(&state))
    {
        Ok(d) => d,
        Err(e) => return service_error(e),
    };
    if let Err(r) = audit(
        Actor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "webhook.delivery_replayed",
        AuditOutcome::Success,
        &id,
        &id,
        Some(json!({ "delivery_id": d.id, "replay_of": delivery_id })),
    )
    .await
    {
        return *r;
    }
    (StatusCode::ACCEPTED, axum::Json(d.view())).into_response()
}

async fn rotate_secret(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let overlap = state.webhooks.settings().rotation_overlap_secs;
    let issued =
        match state
            .webhooks
            .store
            .rotate_secret(&principal.acting_tenant, &id, now, overlap)
        {
            Ok(i) => i,
            Err(e) => return store_error(e),
        };
    if let Err(r) = audit(
        Actor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "webhook.secret_rotated",
        AuditOutcome::Success,
        &issued.hook.id,
        &issued.hook.name,
        Some(json!({ "previous_valid_until": now + overlap })),
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "id": issued.hook.id,
            "secret": issued.secret.expose(),
            "previous_secret_valid_until": (overlap > 0).then_some(now + overlap),
        })),
    )
        .into_response()
}
