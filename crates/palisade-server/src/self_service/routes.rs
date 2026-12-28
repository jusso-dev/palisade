//! Self-service catalogue API (#145), under `/api/v1/self-service`.
//!
//! - Admin (`catalogue.view`, `catalogue.manage`): items and versions,
//!   enable/disable, retire, settings (taxonomy, blocklist mirror and
//!   category mappings), preview as user, seat reports and reclaim,
//!   requests, and JSON import/export.
//! - `catalogue.licence.view_key` (step-up): read an item's licence key.
//! - `catalogue.view_logs`: the catalogue log.
//! - `catalogue.install`: the end-user actions the tray brokers through
//!   the agent gateway: browse, block-dialog alternatives, install,
//!   install result, uninstall, offline entitlements and requests for apps
//!   not in the catalogue.
//!
//! Every admin change is audited; licence keys never appear in an audit
//! record, a log entry or an export.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::model::{CatalogueItem, Viewer};
use super::store::{InstallResult, NewRequest, Settings, StoreError, render_alternatives_variable};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{ActorKind, AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, parse_query_map,
    problem_resp,
};

/// Default and largest log page.
const LOG_PAGE: usize = 1000;
/// Longest offline entitlement, in seconds (7 days).
const MAX_ENTITLEMENT_SECS: i64 = 7 * 86_400;

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/self-service/items",
            get(items_list).post(items_publish),
        )
        .route("/api/v1/self-service/items/{id}", get(items_get))
        .route(
            "/api/v1/self-service/items/{id}/enabled",
            post(items_set_enabled),
        )
        .route("/api/v1/self-service/items/{id}/retire", post(items_retire))
        .route("/api/v1/self-service/items/{id}/seats", get(seats_report))
        .route(
            "/api/v1/self-service/items/{id}/seats/reclaim",
            post(seats_reclaim),
        )
        .route(
            "/api/v1/self-service/items/{id}/licence-key",
            get(licence_key),
        )
        .route(
            "/api/v1/self-service/settings",
            get(settings_get).put(settings_put),
        )
        .route("/api/v1/self-service/preview", post(preview))
        .route("/api/v1/self-service/export", get(export))
        .route("/api/v1/self-service/import", post(import))
        .route(
            "/api/v1/self-service/requests",
            get(requests_list).post(requests_submit),
        )
        .route(
            "/api/v1/self-service/requests/{id}/resolve",
            post(requests_resolve),
        )
        .route("/api/v1/self-service/logs", get(logs))
        .route("/api/v1/self-service/browse", post(browse))
        .route("/api/v1/self-service/alternatives", post(alternatives))
        .route("/api/v1/self-service/install", post(install))
        .route("/api/v1/self-service/install/result", post(install_result))
        .route("/api/v1/self-service/uninstall", post(uninstall))
        .route("/api/v1/self-service/entitlements", post(entitlements))
}

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    access: RouteAccess,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, access, None).await
}

macro_rules! authed {
    ($state:expr, $headers:expr, $method:expr, $access:expr) => {
        match auth(&$state, &$headers, &$method, $access).await {
            Ok(p) => p,
            Err(r) => return *r,
        }
    };
}

macro_rules! body {
    ($ty:ty, $bytes:expr) => {
        match decode_json_body::<$ty>(&$bytes) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
}

fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn created(v: Value) -> Response {
    (StatusCode::CREATED, axum::Json(v)).into_response()
}

fn to_value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

fn store_err(e: &StoreError) -> Response {
    match e {
        StoreError::Invalid(err) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            err.to_string(),
        ),
        StoreError::Blocklisted { .. } => problem_resp(
            StatusCode::CONFLICT,
            "blocklist-conflict",
            "Item conflicts with the blocklist",
            e.to_string(),
        ),
        StoreError::NotFound => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "no such catalogue item, version or request",
        ),
        StoreError::Conflict(m) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", m.clone())
        }
        StoreError::InvalidGrant(m) => problem_resp(
            StatusCode::FORBIDDEN,
            "invalid-install-grant",
            "Invalid install grant",
            m.clone(),
        ),
        StoreError::Forbidden(m) => {
            problem_resp(StatusCode::FORBIDDEN, "forbidden", "Forbidden", m.clone())
        }
        StoreError::Key(_) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "licence-key",
            "Licence key unavailable",
            e.to_string(),
        ),
    }
}

async fn audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    target_id: &str,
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
        "catalogue_item",
        target_id,
        target_id,
        None,
        after,
        None,
        None,
    )
    .await
}

// ----- admin ----------------------------------------------------------------

async fn items_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = authed!(state, headers, Method::GET, perm("catalogue.view"));
    let items = state.self_service.list(&p.acting_tenant);
    ok(json!({ "total": items.len(), "items": to_value(&items) }))
}

async fn items_publish(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.manage"));
    let item = body!(CatalogueItem, bytes);
    let now = state.now_secs();
    match state
        .self_service
        .publish(&p.acting_tenant, item, &p.id, now)
    {
        Ok((v, notify)) => {
            if let Err(r) = audit(
                &state,
                &p,
                &headers,
                "catalogue.item.publish",
                &v.item.id,
                Some(json!({ "version": v.item.version, "notify_devices": notify.len() })),
            )
            .await
            {
                return *r;
            }
            created(json!({ "item": to_value(&v), "notify_devices": notify }))
        }
        Err(e) => store_err(&e),
    }
}

async fn items_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = authed!(state, headers, Method::GET, perm("catalogue.view"));
    state
        .self_service
        .versions(&p.acting_tenant, &id)
        .map_or_else(
            || store_err(&StoreError::NotFound),
            |vs| ok(json!({ "id": id, "versions": to_value(&vs) })),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnabledBody {
    enabled: bool,
}

async fn items_set_enabled(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.manage"));
    let b = body!(EnabledBody, bytes);
    let now = state.now_secs();
    if let Err(e) = state
        .self_service
        .set_enabled(&p.acting_tenant, &id, b.enabled, &p.id, now)
    {
        return store_err(&e);
    }
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "catalogue.item.enable",
        &id,
        Some(json!({ "enabled": b.enabled })),
    )
    .await
    {
        return *r;
    }
    ok(json!({ "id": id, "enabled": b.enabled }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireBody {
    version: String,
}

async fn items_retire(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.manage"));
    let b = body!(RetireBody, bytes);
    let now = state.now_secs();
    if let Err(e) = state
        .self_service
        .retire(&p.acting_tenant, &id, &b.version, &p.id, now)
    {
        return store_err(&e);
    }
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "catalogue.item.retire",
        &id,
        Some(json!({ "version": b.version })),
    )
    .await
    {
        return *r;
    }
    ok(json!({ "id": id, "retired": b.version }))
}

async fn seats_report(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = authed!(state, headers, Method::GET, perm("catalogue.view"));
    match state.self_service.seat_report(&p.acting_tenant, &id) {
        Ok(r) => ok(to_value(&r)),
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ReclaimBody {
    #[serde(default)]
    days: Option<u32>,
}

async fn seats_reclaim(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.manage"));
    let b = if bytes.is_empty() {
        ReclaimBody::default()
    } else {
        body!(ReclaimBody, bytes)
    };
    let now = state.now_secs();
    match state
        .self_service
        .reclaim(&p.acting_tenant, &id, b.days, &p.id, now)
    {
        Ok(reclaimed) => {
            if let Err(r) = audit(
                &state,
                &p,
                &headers,
                "catalogue.licence.reclaim",
                &id,
                Some(json!({ "reclaimed": reclaimed.len() })),
            )
            .await
            {
                return *r;
            }
            ok(json!({ "id": id, "reclaimed": to_value(&reclaimed) }))
        }
        Err(e) => store_err(&e),
    }
}

async fn licence_key(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = authed!(
        state,
        headers,
        Method::GET,
        RouteAccess::Permission {
            perm: "catalogue.licence.view_key",
            step_up: true,
        }
    );
    let now = state.now_secs();
    match state
        .self_service
        .view_key(&p.acting_tenant, &id, &p.id, now)
    {
        Ok(key) => {
            // The audit record names the view, never the key.
            if let Err(r) = audit(
                &state,
                &p,
                &headers,
                "catalogue.licence.view_key",
                &id,
                None,
            )
            .await
            {
                return *r;
            }
            ok(json!({ "id": id, "key": key.as_str() }))
        }
        Err(e) => store_err(&e),
    }
}

async fn settings_get(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = authed!(state, headers, Method::GET, perm("catalogue.view"));
    ok(to_value(&state.self_service.settings(&p.acting_tenant)))
}

async fn settings_put(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::PUT, perm("catalogue.manage"));
    let s = body!(Settings, bytes);
    let after = to_value(&s);
    if let Err(e) = state.self_service.set_settings(&p.acting_tenant, s) {
        return store_err(&e);
    }
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "catalogue.settings.update",
        "settings",
        Some(after.clone()),
    )
    .await
    {
        return *r;
    }
    ok(after)
}

async fn preview(State(state): State<MgmtState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.view"));
    let viewer = body!(Viewer, bytes);
    let items = state.self_service.visible_to(&p.acting_tenant, &viewer);
    ok(json!({ "total": items.len(), "items": to_value(&items) }))
}

async fn export(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = authed!(state, headers, Method::GET, perm("catalogue.view"));
    ok(state.self_service.export(&p.acting_tenant))
}

async fn import(State(state): State<MgmtState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.manage"));
    let doc = body!(Value, bytes);
    let now = state.now_secs();
    match state
        .self_service
        .import(&p.acting_tenant, &doc, &p.id, now)
    {
        Ok(n) => {
            if let Err(r) = audit(
                &state,
                &p,
                &headers,
                "catalogue.import",
                "catalogue",
                Some(json!({ "imported": n })),
            )
            .await
            {
                return *r;
            }
            ok(json!({ "imported": n }))
        }
        Err(e) => store_err(&e),
    }
}

async fn requests_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = authed!(state, headers, Method::GET, perm("catalogue.view"));
    let rs = state.self_service.requests(&p.acting_tenant);
    ok(json!({ "total": rs.len(), "items": to_value(&rs) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitBody {
    user_id: String,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    item_id: Option<String>,
    app_name: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    business_justification: String,
}

async fn requests_submit(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.install"));
    let b = body!(SubmitBody, bytes);
    let allow_override = match enforce_user_id(&state, &p, &b.user_id) {
        Ok(allow) => allow,
        Err(r) => return *r,
    };
    let effective_user_id = if allow_override {
        b.user_id
    } else {
        state.api_auth.person_behind(&p.id)
    };
    let request = NewRequest {
        item_id: b.item_id,
        app_name: b.app_name,
        url: b.url,
        reason: b.reason,
        business_justification: b.business_justification,
    };
    let now = state.now_secs();
    match state.self_service.submit_request(
        &p.acting_tenant,
        request,
        &effective_user_id,
        b.device_id.as_deref(),
        now,
    ) {
        Ok(r) => created(to_value(&r)),
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveBody {
    approve: bool,
    #[serde(default)]
    published_item_id: Option<String>,
}

async fn requests_resolve(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.manage"));
    let b = body!(ResolveBody, bytes);
    let now = state.now_secs();
    match state.self_service.resolve_request(
        &p.acting_tenant,
        &id,
        b.approve,
        b.published_item_id,
        &p.id,
        now,
    ) {
        Ok(r) => {
            if let Err(resp) = audit(
                &state,
                &p,
                &headers,
                "catalogue.request.resolve",
                &id,
                Some(json!({ "status": r.status })),
            )
            .await
            {
                return *resp;
            }
            ok(to_value(&r))
        }
        Err(e) => store_err(&e),
    }
}

async fn logs(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let p = authed!(state, headers, Method::GET, perm("catalogue.view_logs"));
    let q = parse_query_map(raw.as_deref());
    let after = q
        .get("after_seq")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .map_or(LOG_PAGE, |l| l.clamp(1, LOG_PAGE));
    let entries = state.self_service.logs(&p.acting_tenant, after, limit);
    ok(json!({ "total": entries.len(), "items": to_value(&entries) }))
}

// ----- end-user actions (agent gateway) ---------------------------------------

async fn browse(State(state): State<MgmtState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.install"));
    let viewer = body!(Viewer, bytes);
    if let Err(r) = enforce_viewer_user(&state, &p, &viewer) {
        return *r;
    }
    let items = state.self_service.visible_to(&p.acting_tenant, &viewer);
    ok(json!({ "total": items.len(), "items": to_value(&items) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlternativesBody {
    viewer: Viewer,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    blocked_app_name: Option<String>,
}

async fn alternatives(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.install"));
    let b = body!(AlternativesBody, bytes);
    if let Err(r) = enforce_viewer_user(&state, &p, &b.viewer) {
        return *r;
    }
    let alts = state.self_service.alternatives(
        &p.acting_tenant,
        b.category.as_deref(),
        b.blocked_app_name.as_deref(),
        &b.viewer,
    );
    ok(json!({
        "alternatives": to_value(&alts),
        "catalogue.alternatives": render_alternatives_variable(&alts),
    }))
}

/// Whether `principal` may act for another user's `user_id` (catalogue
/// administrators and authenticated endpoint agents).
fn can_override_viewer_user(principal: &Principal) -> bool {
    principal.permissions.contains("catalogue.manage") || principal.actor_kind == ActorKind::Agent
}

/// Ensures `user_id` matches the caller's resolved identity
/// (`person_behind(&principal.id)`) unless the caller holds an explicit admin
/// or endpoint agent override.
fn enforce_user_id(
    state: &MgmtState,
    principal: &Principal,
    user_id: &str,
) -> Result<bool, Box<Response>> {
    let allow_override = can_override_viewer_user(principal);
    if !allow_override {
        let expected = state.api_auth.person_behind(&principal.id);
        if user_id != expected {
            return Err(Box::new(problem_resp(
                StatusCode::FORBIDDEN,
                "viewer-mismatch",
                "Forbidden",
                "caller may only act for their own user_id",
            )));
        }
    }
    Ok(allow_override)
}

/// Ensures `viewer.user_id` matches the caller's resolved identity unless the
/// caller holds an explicit admin or endpoint agent override.
fn enforce_viewer_user(
    state: &MgmtState,
    principal: &Principal,
    viewer: &Viewer,
) -> Result<bool, Box<Response>> {
    enforce_user_id(state, principal, &viewer.user_id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallBody {
    item_id: String,
    #[serde(default)]
    version: Option<String>,
    viewer: Viewer,
}

async fn install(State(state): State<MgmtState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.install"));
    let b = body!(InstallBody, bytes);
    let allow_override = match enforce_viewer_user(&state, &p, &b.viewer) {
        Ok(allow) => allow,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    match state.self_service.request_install_with_override(
        &p.acting_tenant,
        &b.item_id,
        b.version.as_deref(),
        &b.viewer,
        allow_override,
        now,
    ) {
        Ok(d) => ok(to_value(&d)),
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    grant_token: String,
    item_id: String,
    version: String,
    viewer: Viewer,
    result: InstallResult,
}

async fn install_result(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.install"));
    let b = body!(ResultBody, bytes);
    if let Err(r) = enforce_viewer_user(&state, &p, &b.viewer) {
        return *r;
    }
    let now = state.now_secs();
    let tamper = matches!(b.result, InstallResult::HashMismatch { .. });
    match state.self_service.record_result(
        &p.acting_tenant,
        &b.grant_token,
        &b.item_id,
        &b.version,
        &b.viewer,
        &b.result,
        now,
    ) {
        Ok(key) => {
            if tamper {
                tracing::warn!(
                    tenant = %p.acting_tenant,
                    item = %b.item_id,
                    device = %b.viewer.device_id,
                    "catalogue installer hash mismatch: install refused"
                );
            }
            ok(json!({
                "recorded": true,
                "tamper_alert": tamper,
                "licence_key": key.as_ref().map(|k| k.as_str()),
            }))
        }
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UninstallBody {
    item_id: String,
    viewer: Viewer,
}

async fn uninstall(State(state): State<MgmtState>, headers: HeaderMap, bytes: Bytes) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.install"));
    let b = body!(UninstallBody, bytes);
    let allow_override = match enforce_viewer_user(&state, &p, &b.viewer) {
        Ok(allow) => allow,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    match state.self_service.record_uninstall_with_override(
        &p.acting_tenant,
        &b.item_id,
        &b.viewer,
        allow_override,
        now,
    ) {
        Ok(()) => ok(json!({ "recorded": true })),
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntitlementsBody {
    viewer: Viewer,
    #[serde(default)]
    valid_secs: Option<i64>,
}

async fn entitlements(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let p = authed!(state, headers, Method::POST, perm("catalogue.install"));
    let b = body!(EntitlementsBody, bytes);
    if let Err(r) = enforce_viewer_user(&state, &p, &b.viewer) {
        return *r;
    }
    let valid = b
        .valid_secs
        .unwrap_or(MAX_ENTITLEMENT_SECS)
        .clamp(60, MAX_ENTITLEMENT_SECS);
    let now = state.now_secs();
    let ents = state
        .self_service
        .entitlements(&p.acting_tenant, &b.viewer, valid, now);
    ok(json!({ "entitlements": to_value(&ents) }))
}
