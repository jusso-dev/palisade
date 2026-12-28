//! SIEM export management API (#199).
//!
//! Checkpoint pull (each stream has its own checkpoints):
//! - `GET /api/v1/siem/pull/events`
//! - `GET /api/v1/siem/pull/admin-audit`
//! - `GET /api/v1/siem/pull/policy-changes`
//!
//! Query: `checkpoint=<opaque>&limit=<=10000&types=a,b&categories=a,b&outcome=x&host_group=g`.
//! The response is `{ events[], next_checkpoint, has_more }`, gzip-encoded
//! when the client sends `Accept-Encoding: gzip`. A checkpoint older than
//! retention answers `410 Gone` with `oldest_checkpoint`. Pulls are rate
//! limited per token (default 600 requests per minute).
//!
//! Bulk export jobs:
//! - `POST /api/v1/siem/exports` queues `{ "format": "csv|ndjson|xml", "query": "<PQL>" }`.
//! - `GET /api/v1/siem/exports`, `GET /api/v1/siem/exports/{id}`.
//! - `POST /api/v1/siem/exports/{id}/cancel`.
//! - `POST /api/v1/siem/exports/{id}/download-url` issues a signed,
//!   time-limited download link; `GET /api/v1/siem/exports/{id}/download?token=`
//!   serves the result.
//!
//! Destinations: `GET /api/v1/siem/destinations` lists push destination
//! metrics (sent, failed, latency, backlog).

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::bulk_export::{
    DEFAULT_DOWNLOAD_TTL_SECS, ExportFormat, ExportJobError, ExportJobStatus,
};
use super::checkpoint::{
    CheckpointError, DEFAULT_PULL_LIMIT, ExportRecord, MAX_PULL_LIMIT, PullFilter, SiemStream,
};
use super::destination::gzip;
use super::stored;
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, next_id_or_500,
    parse_query_map, problem_resp,
};
use crate::problem::Problem;

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/siem/pull/events", get(pull_events))
        .route("/api/v1/siem/pull/admin-audit", get(pull_admin_audit))
        .route("/api/v1/siem/pull/policy-changes", get(pull_policy_changes))
        .route("/api/v1/siem/destinations", get(destinations))
        .route(
            "/api/v1/siem/exports",
            get(exports_list).post(exports_create),
        )
        .route("/api/v1/siem/exports/{id}", get(exports_get))
        .route("/api/v1/siem/exports/{id}/cancel", post(exports_cancel))
        .route(
            "/api/v1/siem/exports/{id}/download-url",
            post(exports_download_url),
        )
        .route("/api/v1/siem/exports/{id}/download", get(exports_download))
}

async fn pull_events(state: State<MgmtState>, headers: HeaderMap, q: RawQuery) -> Response {
    pull(state, headers, q, SiemStream::Events, "event.view").await
}

async fn pull_admin_audit(state: State<MgmtState>, headers: HeaderMap, q: RawQuery) -> Response {
    pull(state, headers, q, SiemStream::AdminAudit, "audit.view").await
}

async fn pull_policy_changes(state: State<MgmtState>, headers: HeaderMap, q: RawQuery) -> Response {
    pull(state, headers, q, SiemStream::PolicyChanges, "policy.view").await
}

fn now_ms(state: &MgmtState) -> i64 {
    state.clock.now().unix_micros().div_euclid(1000)
}

fn rate_key(p: &Principal) -> String {
    p.token_id.clone().unwrap_or_else(|| p.id.clone())
}

async fn pull(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    stream: SiemStream,
    permission: &'static str,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm(permission), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    if let Err(retry) = state.rate_limiter.check_and_record(
        &rate_key(&principal),
        "siem_pull",
        super::DEFAULT_PULL_RATE_PER_MIN,
        state.now_secs(),
    ) {
        let mut res = problem_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "rate-limited",
            "Too many requests",
            "pull rate limit exceeded for this token",
        );
        if let Ok(v) = HeaderValue::from_str(&retry.max(1).to_string()) {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return res;
    }
    let query = parse_query_map(raw.as_deref());
    let limit = match query.get("limit").map(|l| l.parse::<usize>()) {
        None => DEFAULT_PULL_LIMIT,
        Some(Ok(n)) if (1..=MAX_PULL_LIMIT).contains(&n) => n,
        Some(_) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                format!("limit must be between 1 and {MAX_PULL_LIMIT}"),
            );
        }
    };
    let filter = PullFilter::from_query(&query);
    let checkpoint = query.get("checkpoint").map(String::as_str);
    let tenant = &principal.acting_tenant;
    let result = match state.vault().filter(|_| stream != SiemStream::Events) {
        Some(vault) => {
            let page =
                stored::pull_audit(&state, vault, tenant, stream, checkpoint, limit, &filter);
            match page.await {
                Ok(r) => r,
                Err(e) => return crate::mgmt::persist::unavailable(&e),
            }
        }
        None => state
            .siem_export
            .pull(tenant, stream, checkpoint, limit, &filter, now_ms(&state)),
    };
    let mut resp = match result {
        Ok(r) => r,
        Err(CheckpointError::Invalid) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "invalid-checkpoint",
                "Invalid checkpoint",
                "the checkpoint was not issued for this tenant and stream",
            );
        }
        Err(CheckpointError::Expired { oldest_checkpoint }) => {
            return Problem {
                status: StatusCode::GONE,
                slug: "checkpoint-expired",
                title: "Checkpoint expired",
                detail: "the checkpoint is older than the retention window".into(),
                extensions: serde_json::Map::new(),
            }
            .with_extension("oldest_checkpoint", json!(oldest_checkpoint))
            .into_response();
        }
    };
    if stream == SiemStream::Events {
        for r in &mut resp.events {
            redact(r, &principal);
        }
    }
    let body = match serde_json::to_vec(&resp) {
        Ok(b) => b,
        Err(_) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "Internal error",
                "cannot encode the response",
            );
        }
    };
    json_maybe_gzip(&headers, body)
}

fn redact(r: &mut ExportRecord, principal: &Principal) {
    if let Value::Object(map) = &mut r.body {
        crate::mgmt::rbac::redact_record_fields(map, &principal.permissions);
    }
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',').any(|part| {
                let mut it = part.split(';');
                let name = it.next().unwrap_or("").trim();
                let q_zero = it.any(|p| {
                    p.trim()
                        .strip_prefix("q=")
                        .and_then(|q| q.parse::<f32>().ok())
                        .is_some_and(|q| q <= 0.0)
                });
                name.eq_ignore_ascii_case("gzip") && !q_zero
            })
        })
}

fn json_maybe_gzip(headers: &HeaderMap, body: Vec<u8>) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::VARY, "Accept-Encoding");
    let body = if accepts_gzip(headers) {
        builder = builder.header(header::CONTENT_ENCODING, "gzip");
        gzip(&body)
    } else {
        body
    };
    builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn can_view_instance_destinations(state: &MgmtState, principal: &Principal) -> bool {
    principal.permissions.contains("instance.settings_view")
        && (principal.is_instance_operator
            || principal.home_tenant == state.root_tenant_id.to_string())
}

async fn destinations(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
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
    let include_instance = can_view_instance_destinations(&state, &principal);
    let items = state
        .siem_export
        .destination_status_for_tenant(&principal.acting_tenant, include_instance);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateExport {
    format: ExportFormat,
    query: String,
}

fn job_error(e: &ExportJobError) -> Response {
    match e {
        ExportJobError::NotFound => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "no export job with that ID",
        ),
        ExportJobError::Conflict(why) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", *why)
        }
        ExportJobError::BadToken => problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "the download link is invalid or has expired",
        ),
    }
}

/// Removes any stashed input records for a cancelled or rolled-back export job.
async fn clear_stashed_input(state: &MgmtState, tenant_id: &str, job_id: &str) {
    if let Some(vault) = state.vault() {
        if let Err(e) =
            crate::mgmt::vault::delete_blob(state, vault, tenant_id, "siem_export_input", job_id)
                .await
        {
            tracing::warn!(
                job_id = %job_id,
                error = %e,
                "failed to delete stashed export input blob"
            );
        }
    } else {
        state
            .siem_export
            .pending_exports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(job_id);
    }
}

/// The most events in one export.
const MAX_EXPORT_EVENTS: usize = 50_000;

async fn exports_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("event.export"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateExport = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if !state
        .siem_export
        .jobs
        .has_active_capacity(&principal.acting_tenant)
    {
        return job_error(&ExportJobError::Conflict(
            "too many export jobs are already queued or running for this tenant",
        ));
    }
    let rows = match state
        .search_events_up_to(
            &principal.acting_tenant,
            &req.query,
            &principal.permissions,
            MAX_EXPORT_EVENTS,
        )
        .await
    {
        Ok(r) if r.truncated => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                format!(
                    "more than {MAX_EXPORT_EVENTS} events match; narrow the query, for example \
                     to a shorter time"
                ),
            );
        }
        Ok(r) if r.stats.is_some() => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "aggregation queries cannot be exported",
            );
        }
        Ok(r) => r.items,
        Err(e) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Invalid PQL query",
                e.to_string(),
            );
        }
    };
    let records: Vec<ExportRecord> = rows
        .into_iter()
        .enumerate()
        .filter_map(|(i, v)| match v {
            Value::Object(m) => Some(ExportRecord::from_event(
                u64::try_from(i + 1).unwrap_or(u64::MAX),
                0,
                m,
            )),
            _ => None,
        })
        .collect();
    let id = match next_id_or_500(&state) {
        Ok(id) => id.to_string(),
        Err(r) => return *r,
    };
    let job = match state.siem_export.jobs.try_enqueue(
        id.clone(),
        &principal.acting_tenant,
        &principal.id,
        req.format,
        &req.query,
        state.now_secs(),
    ) {
        Ok(j) => j,
        Err(e) => return job_error(&e),
    };
    if let Err(e) = stored::stash_input(&state, &job, records).await {
        let _ = state
            .siem_export
            .jobs
            .cancel(&principal.acting_tenant, &id, state.now_secs());
        return crate::mgmt::persist::unavailable(&e);
    }
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "siem.export.queued",
        AuditCategory::Export,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "siem_export_job",
        &id,
        req.format.extension(),
        None,
        Some(json!({ "format": req.format, "query": req.query })),
        None,
        None,
    )
    .await
    {
        let _ = state
            .siem_export
            .jobs
            .cancel(&principal.acting_tenant, &id, state.now_secs());
        clear_stashed_input(&state, &principal.acting_tenant, &id).await;
        return *r;
    }
    let bg = state.clone();
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        super::run_exports(&bg).await;
    });
    (StatusCode::ACCEPTED, axum::Json(job)).into_response()
}

async fn exports_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("event.export"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let items = state.siem_export.jobs.list(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn exports_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("event.export"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    match state.siem_export.jobs.get(&principal.acting_tenant, &id) {
        Some(job) => (StatusCode::OK, axum::Json(job)).into_response(),
        None => job_error(&ExportJobError::NotFound),
    }
}

async fn exports_cancel(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("event.export"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let job = match state
        .siem_export
        .jobs
        .cancel(&principal.acting_tenant, &id, state.now_secs())
    {
        Ok(j) => j,
        Err(e) => return job_error(&e),
    };
    if job.status == ExportJobStatus::Cancelled {
        clear_stashed_input(&state, &principal.acting_tenant, &id).await;
    }
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "siem.export.cancelled",
        AuditCategory::Export,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "siem_export_job",
        &id,
        job.format.extension(),
        None,
        None,
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(job)).into_response()
}

async fn exports_download_url(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm("event.export"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let (token, expires) = match state.siem_export.jobs.download_token(
        &principal.acting_tenant,
        &id,
        state.now_secs(),
        DEFAULT_DOWNLOAD_TTL_SECS,
    ) {
        Ok(t) => t,
        Err(e) => return job_error(&e),
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "siem.export.download_issued",
        AuditCategory::Export,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "siem_export_job",
        &id,
        &id,
        None,
        Some(json!({ "expires_at_secs": expires })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    let token_q: String = form_urlencoded::byte_serialize(token.as_bytes()).collect();
    (
        StatusCode::OK,
        axum::Json(json!({
            "url": format!("/api/v1/siem/exports/{id}/download?token={token_q}"),
            "expires_at_secs": expires,
        })),
    )
        .into_response()
}

async fn exports_download(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal =
        match authorize_request(&state, &headers, &Method::GET, perm("event.export"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let query = parse_query_map(raw.as_deref());
    let token = query.get("token").map_or("", String::as_str);
    let (job, body) = match stored::download(&state, &principal.acting_tenant, &id, token).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return job_error(&e),
        Err(e) => return crate::mgmt::persist::unavailable(&e),
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "siem.export.downloaded",
        AuditCategory::Export,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "siem_export_job",
        &id,
        &id,
        None,
        Some(json!({ "bytes": body.len(), "records": job.records })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, job.format.content_type())
        .header(
            header::CONTENT_DISPOSITION,
            format!(
                "attachment; filename=\"palisade-export-{id}.{}\"",
                job.format.extension()
            ),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
