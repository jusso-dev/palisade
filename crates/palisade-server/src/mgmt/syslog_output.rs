//! Outbound syslog destination API (#198).
//!
//! - `GET /api/v1/integrations/syslog` lists the configured destinations
//!   with their queue depth, counters, last error and the backlog alert.
//!   UDP destinations are flagged `lossy`.
//! - `POST /api/v1/integrations/syslog/{id}/test` sends a synthetic
//!   `agent.started` event to destination `{id}` (its name) on a fresh
//!   connection, outside the queue, and reports what the transport did.
//!
//! Destinations come from the server configuration (`[syslog_output]`), so
//! they are changed by editing it and restarting.

#![forbid(unsafe_code)]

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::events::TenantId;
use serde_json::json;

use super::MgmtState;
use super::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use super::auth::Principal;
use super::routes::{RouteAccess, audit_action_required, authorize_request, problem_resp};

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/integrations/syslog", get(list))
        .route("/api/v1/integrations/syslog/{id}/test", post(test))
}

fn not_configured() -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        "no syslog destination with that name",
    )
}

fn has_instance_syslog_access(state: &MgmtState, principal: &Principal, perm: &str) -> bool {
    principal.permissions.contains(perm)
        && (principal.is_instance_operator
            || principal.home_tenant == state.root_tenant_id.to_string())
}

async fn list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("integration.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let is_instance_viewer =
        has_instance_syslog_access(&state, &principal, "instance.settings_view");
    let items = state
        .syslog_output
        .get()
        .map(|f| {
            if is_instance_viewer {
                f.status()
            } else if let Ok(tid) = principal.acting_tenant.parse() {
                f.status_for_tenant(TenantId(tid))
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn test(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("integration.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(fwd) = state.syslog_output.get().cloned() else {
        return not_configured();
    };
    let is_instance_manager =
        has_instance_syslog_access(&state, &principal, "instance.settings_manage");
    let result = if is_instance_manager {
        if !fwd.has(&id) {
            return not_configured();
        }
        let tenant = principal
            .acting_tenant
            .parse()
            .map_or(TenantId(state.root_tenant_id), TenantId);
        let Some(result) = fwd.test_send(&id, tenant).await else {
            return not_configured();
        };
        result
    } else {
        let Ok(tid) = principal.acting_tenant.parse() else {
            return not_configured();
        };
        let Some(result) = fwd.test_send_for_tenant(&id, TenantId(tid)).await else {
            return not_configured();
        };
        result
    };
    let outcome = if result.ok {
        AuditOutcome::Success
    } else {
        AuditOutcome::Failed
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "integration.syslog.test",
        AuditCategory::System,
        outcome,
        AuditSeverity::Info,
        "syslog_destination",
        &id,
        &id,
        None,
        Some(json!({ "ok": result.ok, "detail": result.detail })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(result)).into_response()
}
