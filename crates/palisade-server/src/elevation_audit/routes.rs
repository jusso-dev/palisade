//! Elevation audit API (#162), under `/api/v1/elevation/audit`.
//!
//! - `events`, `events/export` (CSV) and `verify`: the hash-chained log.
//! - `analytics`: every console panel, with the inheritance filter.
//! - `draft-rules`: "Add to policy from event" (multi-select).
//! - `reports/*`: the scheduled reports.
//! - `evidence/e17`: the "Restrict administrative privileges" dataset.
//! - `retention`, `retention/run`, `preserve-list`: settings and the
//!   audited retention job.
//!
//! Every change is admin-audited.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use serde_json::{Value, json};

use super::EventRange;
use super::analytics::{self, Bucket, DEFAULT_TOP, Filter, InheritanceFilter, MAX_TOP};
use super::reports::{self, DEFAULT_UNUSED_DAYS, Period, RuleInventoryItem};
use super::store::{export_csv, parse_ts};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::persist::unavailable;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, parse_query_map,
    problem_resp,
};

/// The route prefix.
pub const PREFIX: &str = "/api/v1/elevation/audit";
/// Default and largest page of events.
const PAGE: usize = 1000;
/// Most events one CSV export carries.
pub const MAX_EXPORT_EVENTS: usize = 100_000;
/// Most events one draft-rule request may select.
pub const MAX_DRAFT_SELECTION: usize = 500;
/// Most rules one unused-rules request may carry.
pub const MAX_RULE_INVENTORY: usize = 50_000;

const SECS_PER_DAY: i64 = 86_400;
/// Events read at a time for a page of the log.
const READ_BATCH: usize = 1000;

const fn perm(p: &'static str, step_up: bool) -> RouteAccess {
    RouteAccess::Permission { perm: p, step_up }
}

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/elevation/audit/events", get(events_list))
        .route("/api/v1/elevation/audit/events/export", get(events_export))
        .route("/api/v1/elevation/audit/verify", get(verify))
        .route("/api/v1/elevation/audit/analytics", get(dashboard))
        .route("/api/v1/elevation/audit/draft-rules", post(draft_rules))
        .route(
            "/api/v1/elevation/audit/reports/privileged-access-summary",
            get(report_summary),
        )
        .route(
            "/api/v1/elevation/audit/reports/local-admin-inventory",
            get(report_inventory),
        )
        .route(
            "/api/v1/elevation/audit/reports/non-compliant-usage",
            get(report_non_compliant),
        )
        .route(
            "/api/v1/elevation/audit/reports/unused-rules",
            post(report_unused),
        )
        .route("/api/v1/elevation/audit/evidence/e17", get(evidence_e17))
        .route(
            "/api/v1/elevation/audit/retention",
            get(retention_get).put(retention_put),
        )
        .route("/api/v1/elevation/audit/retention/run", post(retention_run))
        .route("/api/v1/elevation/audit/preserve-list", put(preserve_put))
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    p: &'static str,
    step_up: bool,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(p, step_up), None).await
}

fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn invalid(detail: impl Into<String>) -> Response {
    problem_resp(
        StatusCode::BAD_REQUEST,
        "validation",
        "Validation failed",
        detail,
    )
}

fn to_json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

#[allow(clippy::too_many_arguments)]
async fn audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    target_type: &str,
    target_id: &str,
    before: Option<Value>,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        principal,
        headers,
        action,
        AuditCategory::Audit,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        target_type,
        target_id,
        target_id,
        before,
        after,
        None,
        None,
    )
    .await
}

/// The part of the log that `f` can match.
fn range_of(f: &Filter) -> EventRange {
    EventRange {
        from: f.from,
        to: f.to,
        ..EventRange::default()
    }
}

/// Parses a time parameter: RFC 3339 or Unix seconds.
fn time_param(q: &BTreeMap<String, String>, key: &str) -> Result<Option<i64>, Box<Response>> {
    let Some(v) = q.get(key) else {
        return Ok(None);
    };
    v.parse::<i64>()
        .ok()
        .or_else(|| parse_ts(v))
        .map(Some)
        .ok_or_else(|| Box::new(invalid(format!("`{key}` must be RFC 3339 or Unix seconds"))))
}

fn filter_from(q: &BTreeMap<String, String>) -> Result<Filter, Box<Response>> {
    let inheritance = match q.get("inheritance") {
        None => InheritanceFilter::Include,
        Some(s) => InheritanceFilter::parse(s)
            .ok_or_else(|| Box::new(invalid("`inheritance` must be include, exclude or only")))?,
    };
    Ok(Filter {
        from: time_param(q, "from")?,
        to: time_param(q, "to")?,
        inheritance,
        device_id: q.get("device_id").cloned(),
        rule_id: q.get("rule_id").cloned(),
    })
}

fn period_from(
    q: &BTreeMap<String, String>,
    now: i64,
    default_days: i64,
) -> Result<Period, Box<Response>> {
    let to = time_param(q, "to")?.unwrap_or(now);
    let from =
        time_param(q, "from")?.unwrap_or_else(|| to.saturating_sub(default_days * SECS_PER_DAY));
    if from > to {
        return Err(Box::new(invalid("`from` must not be after `to`")));
    }
    Ok(Period { from, to })
}

fn usize_param(
    q: &BTreeMap<String, String>,
    key: &str,
    default: usize,
    max: usize,
) -> Result<usize, Box<Response>> {
    q.get(key).map_or(Ok(default), |v| {
        v.parse::<usize>()
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| Box::new(invalid(format!("`{key}` must be between 1 and {max}"))))
    })
}

// ----- events ----------------------------------------------------------------

async fn events_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "elevation.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let f = match filter_from(&q) {
        Ok(f) => f,
        Err(r) => return *r,
    };
    let limit = match usize_param(&q, "limit", PAGE, PAGE) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let after: u64 = match q.get("after_seq").map(|v| v.parse::<u64>()) {
        None => 0,
        Some(Ok(n)) => n,
        Some(Err(_)) => return invalid("`after_seq` must be a sequence number"),
    };
    let kind = q.get("kind").map(String::as_str);
    let outcome = q.get("outcome").map(String::as_str);
    let mut items: Vec<Value> = Vec::new();
    let mut range = EventRange {
        after_seq: after,
        limit: Some(READ_BATCH),
        ..range_of(&f)
    };
    let mut next = None;
    'read: loop {
        let events = match super::events(&state, &principal.acting_tenant, range).await {
            Ok(e) => e,
            Err(e) => return unavailable(&e),
        };
        let matching = f.apply(&events).filter(|s| {
            kind.is_none_or(|k| s.event.kind.as_str() == k)
                && outcome.is_none_or(|o| s.event.outcome.is_some_and(|x| x.as_str() == o))
        });
        for s in matching {
            if items.len() == limit {
                next = items.last().and_then(|v| v.get("seq")).cloned();
                break 'read;
            }
            items.push(to_json(s));
        }
        match events.last() {
            Some(last) if events.len() == READ_BATCH => range.after_seq = last.seq,
            _ => break,
        }
    }
    ok(json!({ "items": items, "next_after_seq": next }))
}

async fn events_export(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "event.export", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let f = match filter_from(&q) {
        Ok(f) => f,
        Err(r) => return *r,
    };
    let (csv, rows) = {
        let events = match super::events(&state, &principal.acting_tenant, range_of(&f)).await {
            Ok(e) => e,
            Err(e) => return unavailable(&e),
        };
        let selected: Vec<_> = f.apply(&events).take(MAX_EXPORT_EVENTS).collect();
        (export_csv(selected.iter().copied()), selected.len())
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "elevation_audit.export",
        "elevation_event_log",
        &principal.acting_tenant,
        None,
        Some(json!({ "rows": rows, "format": "csv" })),
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"elevation-events.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

async fn verify(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "audit.verify_chain", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match super::verify(&state, &principal.acting_tenant).await {
        Ok(report) => ok(to_json(&report)),
        Err(e) => unavailable(&e),
    }
}

// ----- analytics -------------------------------------------------------------

async fn dashboard(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "elevation.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let f = match filter_from(&q) {
        Ok(f) => f,
        Err(r) => return *r,
    };
    let bucket = match q.get("bucket").map(|b| Bucket::parse(b)) {
        None => Bucket::Day,
        Some(Some(b)) => b,
        Some(None) => return invalid("`bucket` must be day, week or month"),
    };
    let n = match usize_param(&q, "top", DEFAULT_TOP, MAX_TOP) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let events = match super::events(&state, &principal.acting_tenant, range_of(&f)).await {
        Ok(e) => e,
        Err(e) => return unavailable(&e),
    };
    let d = analytics::dashboard(&events, &f, bucket, n);
    ok(to_json(&d))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftRequest {
    seqs: Vec<u64>,
}

async fn draft_rules(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(
        &state,
        &headers,
        &Method::POST,
        "rule.manage_elevation",
        false,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: DraftRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if req.seqs.is_empty() || req.seqs.len() > MAX_DRAFT_SELECTION {
        return invalid(format!("select between 1 and {MAX_DRAFT_SELECTION} events"));
    }
    let selected = match super::events_by_seq(&state, &principal.acting_tenant, &req.seqs).await {
        Ok(e) => e,
        Err(e) => return unavailable(&e),
    };
    let result = analytics::draft_rules(&selected, &req.seqs);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "elevation_audit.draft_rules",
        "elevation_rule_draft",
        &principal.acting_tenant,
        None,
        Some(json!({ "seqs": req.seqs, "drafts": result.drafts.len() })),
    )
    .await
    {
        return *r;
    }
    ok(to_json(&result))
}

// ----- reports ---------------------------------------------------------------

async fn report_summary(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "report.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let now = match time_param(&q, "to") {
        Ok(t) => t.unwrap_or_else(|| state.now_secs()),
        Err(r) => return *r,
    };
    let events = match super::events(&state, &principal.acting_tenant, EventRange::default()).await
    {
        Ok(e) => e,
        Err(e) => return unavailable(&e),
    };
    let r = reports::privileged_access_summary(&events, now);
    ok(to_json(&r))
}

async fn report_inventory(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "report.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let preserve = state
        .elevation_audit
        .preserve_list(&principal.acting_tenant);
    let events = match super::events(&state, &principal.acting_tenant, EventRange::default()).await
    {
        Ok(e) => e,
        Err(e) => return unavailable(&e),
    };
    let r = reports::local_admin_inventory(&events, &preserve);
    ok(to_json(&r))
}

async fn report_non_compliant(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "report.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let period = match period_from(&q, state.now_secs(), 30) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let events = match super::events(
        &state,
        &principal.acting_tenant,
        EventRange {
            from: Some(period.from),
            to: Some(period.to),
            ..EventRange::default()
        },
    )
    .await
    {
        Ok(e) => e,
        Err(e) => return unavailable(&e),
    };
    let r = reports::non_compliant_usage(&events, period);
    ok(to_json(&r))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnusedRequest {
    rules: Vec<RuleInventoryItem>,
    #[serde(default)]
    days: Option<u32>,
}

async fn report_unused(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "report.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: UnusedRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if req.rules.len() > MAX_RULE_INVENTORY {
        return invalid(format!("at most {MAX_RULE_INVENTORY} rules"));
    }
    let days = req.days.unwrap_or(DEFAULT_UNUSED_DAYS);
    if !(1..=3650).contains(&days) {
        return invalid("`days` must be between 1 and 3650");
    }
    let now = state.now_secs();
    let events = match super::events(&state, &principal.acting_tenant, EventRange::default()).await
    {
        Ok(e) => e,
        Err(e) => return unavailable(&e),
    };
    let r = reports::unused_rules(&events, &req.rules, days, now);
    ok(to_json(&r))
}

async fn evidence_e17(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "compliance.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let now = state.now_secs();
    let period = match period_from(&q, now, 365) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let preserve = state
        .elevation_audit
        .preserve_list(&principal.acting_tenant);
    let events = match super::events(&state, &principal.acting_tenant, EventRange::default()).await
    {
        Ok(e) => e,
        Err(e) => return unavailable(&e),
    };
    let r = reports::e17_dataset(&events, period, &preserve, now);
    ok(to_json(&r))
}

// ----- settings and retention -----------------------------------------------

async fn retention_get(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "elevation.view", false).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let t = &principal.acting_tenant;
    let retention = match super::retention(&state, t).await {
        Ok(r) => r,
        Err(e) => return unavailable(&e),
    };
    ok(json!({
        "retention_days": retention.days,
        "minimum_days": super::store::DEFAULT_RETENTION_DAYS,
        "partitions": to_json(&retention.partitions),
        "drops": to_json(&retention.drops),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetentionPut {
    retention_days: u32,
}

async fn retention_put(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(
        &state,
        &headers,
        &Method::PUT,
        "event.retention_manage",
        true,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: RetentionPut = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if let Err(e) = super::store::check_retention(req.retention_days) {
        return invalid(e.to_string());
    }
    let before = match super::retention(&state, &principal.acting_tenant).await {
        Ok(r) => r.days,
        Err(e) => return unavailable(&e),
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "elevation_audit.retention.update",
        "elevation_retention",
        &principal.acting_tenant,
        Some(json!({ "retention_days": before })),
        Some(json!({ "retention_days": req.retention_days })),
    )
    .await
    {
        return *r;
    }
    match super::set_retention_days(&state, &principal.acting_tenant, req.retention_days).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return invalid(e.to_string()),
        Err(e) => return unavailable(&e),
    }
    ok(json!({ "retention_days": req.retention_days }))
}

async fn retention_run(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(
        &state,
        &headers,
        &Method::POST,
        "event.retention_manage",
        true,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "elevation_audit.retention.run",
        "elevation_retention",
        &principal.acting_tenant,
        None,
        Some(json!({ "requested_at": now })),
    )
    .await
    {
        return *r;
    }
    let tenants = std::slice::from_ref(&principal.acting_tenant);
    let drops = match super::run_retention_job(&state, tenants, now).await {
        Ok(d) => d,
        Err(e) => return unavailable(&e),
    };
    let drops: Vec<Value> = drops.iter().map(|(_, d)| to_json(d)).collect();
    ok(json!({ "drops": drops }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreservePut {
    sids: BTreeSet<String>,
}

async fn preserve_put(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(
        &state,
        &headers,
        &Method::PUT,
        "elevation.manage_policy",
        false,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PreservePut = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if req.sids.len() > 1000
        || req
            .sids
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 256)
    {
        return invalid("at most 1000 non-empty SIDs of up to 256 characters");
    }
    let before = state
        .elevation_audit
        .preserve_list(&principal.acting_tenant);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "elevation_audit.preserve_list.update",
        "elevation_preserve_list",
        &principal.acting_tenant,
        Some(json!({ "sids": before })),
        Some(json!({ "sids": req.sids })),
    )
    .await
    {
        return *r;
    }
    state
        .elevation_audit
        .set_preserve_list(&principal.acting_tenant, req.sids.clone());
    ok(json!({ "sids": req.sids }))
}
