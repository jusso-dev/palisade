//! OTLP/OpenTelemetry exporter management REST API (#200).
//!
//! - `GET /api/v1/integrations/otlp/config` (`integration.view`)
//! - `PUT /api/v1/integrations/otlp/config` (`integration.manage`)
//! - `POST /api/v1/integrations/otlp/test` (`integration.manage`)
//! - `POST /api/v1/integrations/otlp/flush` (`integration.manage`)
//! - `GET /api/v1/integrations/otlp/metrics` (`integration.view`)
//! - `GET /api/v1/integrations/otlp/status` (`integration.view`)

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::otlp::OtlpExporterConfig;
use serde_json::json;

use super::exporter::OtlpExportError;
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, problem_resp,
};

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Registers the `/api/v1/integrations/otlp/...` management routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/integrations/otlp/config",
            get(get_config).put(put_config),
        )
        .route("/api/v1/integrations/otlp/test", post(test_collector))
        .route("/api/v1/integrations/otlp/flush", post(flush_exports))
        .route("/api/v1/integrations/otlp/metrics", get(get_metrics))
        .route("/api/v1/integrations/otlp/status", get(get_status))
}

fn now_micros(state: &MgmtState) -> i64 {
    state.clock.now().unix_micros()
}

fn export_error_response(err: &OtlpExportError) -> Response {
    match err {
        OtlpExportError::InvalidConfig(e) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        ),
        OtlpExportError::InvalidEndpoint(msg) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg.clone(),
        ),
        OtlpExportError::NotConfigured => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "no OTLP exporter is configured for this tenant",
        ),
        OtlpExportError::ServerModeDisabled => problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            "OTLP exporter is configured for agent_direct mode only",
        ),
        OtlpExportError::FlushInProgress => problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            "an OTLP flush is already in progress for this tenant",
        ),
        OtlpExportError::Encode(msg) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Internal error",
            msg.clone(),
        ),
        OtlpExportError::Transport(e) => problem_resp(
            StatusCode::BAD_GATEWAY,
            "otlp-delivery-failed",
            "OTLP collector delivery failed",
            e.detail.clone(),
        ),
    }
}

async fn get_config(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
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
    let config = state.otlp_export.get_config(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({
            "configured": config.is_some(),
            "config": config,
        })),
    )
        .into_response()
}

async fn put_config(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm("integration.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let config: OtlpExporterConfig = match decode_json_body(&body) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let saved = match state
        .otlp_export
        .set_config(&principal.acting_tenant, config)
    {
        Ok(c) => c,
        Err(err) => return export_error_response(&err),
    };

    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "integration.otlp.config.updated",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "otlp_exporter",
        &principal.acting_tenant,
        &saved.endpoint,
        None,
        Some(json!({
            "protocol": saved.protocol,
            "endpoint": saved.endpoint,
            "compression": saved.compression,
            "mode": saved.mode,
            "header_ref_count": saved.headers.len(),
        })),
        None,
        None,
    )
    .await
    {
        return *r;
    }

    (
        StatusCode::OK,
        axum::Json(json!({
            "configured": true,
            "config": saved,
        })),
    )
        .into_response()
}

async fn test_collector(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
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

    let result = match state
        .otlp_export
        .test_connection(&principal.acting_tenant, now_micros(&state))
        .await
    {
        Ok(r) => r,
        Err(err) => return export_error_response(&err),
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
        "integration.otlp.test",
        AuditCategory::System,
        outcome,
        AuditSeverity::Info,
        "otlp_exporter",
        &principal.acting_tenant,
        &result.endpoint,
        None,
        Some(json!({
            "ok": result.ok,
            "protocol": result.protocol,
            "status_code": result.status_code,
            "detail": result.detail,
        })),
        None,
        None,
    )
    .await
    {
        return *r;
    }

    (StatusCode::OK, axum::Json(result)).into_response()
}

async fn flush_exports(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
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

    let report = match state
        .otlp_export
        .flush(&principal.acting_tenant, now_micros(&state))
        .await
    {
        Ok(r) => r,
        Err(err) => return export_error_response(&err),
    };

    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "integration.otlp.flush",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "otlp_exporter",
        &principal.acting_tenant,
        "flush",
        None,
        Some(json!({
            "events_exported": report.events_exported,
            "log_batches_sent": report.log_batches_sent,
            "metrics_exported": report.metrics_exported,
            "spans_exported": report.spans_exported,
        })),
        None,
        None,
    )
    .await
    {
        return *r;
    }

    (StatusCode::OK, axum::Json(report)).into_response()
}

async fn get_metrics(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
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
    let micros = now_micros(&state);
    let now_ns = if micros <= 0 {
        0
    } else {
        micros.cast_unsigned().saturating_mul(1_000)
    };
    let (snapshot, otlp_request) =
        state
            .otlp_export
            .build_metrics_export(&principal.acting_tenant, now_ns, now_ns);
    (
        StatusCode::OK,
        axum::Json(json!({
            "tenant_id": principal.acting_tenant,
            "snapshot": snapshot,
            "otlp": otlp_request,
        })),
    )
        .into_response()
}

async fn get_status(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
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
    let status = state.otlp_export.status(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(status)).into_response()
}
