//! Alerting API (#201).
//!
//! - `/api/v1/alerts`: list, read and triage alerts, confirm or decline
//!   actions waiting for a human, evaluate events, and read host threat
//!   scores.
//! - `/api/v1/alert-rules`: create, edit, delete, import/export (YAML) and
//!   back-test rules.
//! - `/api/v1/incidents`: group alerts into incidents, add notes, and
//!   export an incident as JSON (ISM-0123, ISM-0140).
//!
//! Every change is admin-audited; automated actions are audited as
//! `admin.automation.*` under the automation service identity.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::incidents::{AlertStatus, IncidentStatus};
use super::model::{AlertRule, RuleError};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::auth::Principal;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, parse_query_map,
    problem_resp,
};

/// Most events one evaluate or back-test request may carry.
pub const MAX_REQUEST_EVENTS: usize = 10_000;
/// Most stored events one back-test reads.
pub const MAX_BACKTEST_EVENTS: usize = 200_000;
/// Default and largest page size for lists.
const PAGE: usize = 500;

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/alerts", get(alerts_list))
        .route("/api/v1/alerts/evaluate", post(alerts_evaluate))
        .route("/api/v1/alerts/threat-scores", get(threat_scores))
        .route("/api/v1/alerts/{id}", get(alerts_get).patch(alerts_patch))
        .route("/api/v1/alerts/{id}/confirm-action", post(alerts_confirm))
        .route("/api/v1/alert-rules", get(rules_list).post(rules_create))
        .route("/api/v1/alert-rules/export", get(rules_export))
        .route("/api/v1/alert-rules/import", post(rules_import))
        .route("/api/v1/alert-rules/backtest", post(rules_backtest))
        .route(
            "/api/v1/alert-rules/{id}",
            get(rules_get).put(rules_put).delete(rules_delete),
        )
        .route(
            "/api/v1/incidents",
            get(incidents_list).post(incidents_create),
        )
        .route(
            "/api/v1/incidents/{id}",
            get(incidents_get).patch(incidents_patch),
        )
        .route("/api/v1/incidents/{id}/alerts", post(incidents_add_alerts))
        .route("/api/v1/incidents/{id}/export", get(incidents_export))
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    p: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(p), None).await
}

fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn not_found(what: &str) -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        format!("no {what} with that id"),
    )
}

fn invalid(detail: impl Into<String>) -> Response {
    problem_resp(
        StatusCode::BAD_REQUEST,
        "validation",
        "Validation failed",
        detail,
    )
}

fn rule_invalid(e: &RuleError) -> Response {
    invalid(e.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    category: AuditCategory,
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
        category,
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

/// Writes pending `admin.automation.*` records under the automation
/// service identity.
pub async fn flush_automation_audits(state: &MgmtState) {
    for a in state.alerting.drain_audits() {
        let tenant_id = a.tenant_id.parse().unwrap_or(state.root_tenant_id);
        let (actor_id, actor_kind, auth_method, channel) = match &a.actor {
            Some(user) => (
                user.clone(),
                ActorKind::User,
                AuthMethod::System,
                AuditChannel::Api,
            ),
            None => (
                super::actions::SERVICE_IDENTITY.to_owned(),
                ActorKind::ServiceAccount,
                AuthMethod::System,
                AuditChannel::Job,
            ),
        };
        let record = NewAuditRecord {
            tenant_id,
            on_behalf_of_tenant: None,
            actor_id,
            actor_kind,
            actor_display: "Alert automation".to_owned(),
            auth_method,
            session_id: None,
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "palisade-alerting".to_owned(),
            channel,
            action: a.action.clone(),
            category: AuditCategory::System,
            outcome: if a.success {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failed
            },
            severity: AuditSeverity::Warning,
            target_type: a.target_type.to_owned(),
            target_id: a.target_id.clone(),
            target_display: a.target_id.clone(),
            before: None,
            after: Some(a.detail.clone()),
            reason: None,
            ticket_ref: None,
            request_id: "alerting".to_owned(),
            correlation_id: None,
        };
        if let Err(e) = state.record_audit(record).await {
            tracing::warn!(error = %e.0, action = %a.action, "automation audit write failed");
        }
    }
}

fn page(q: &std::collections::BTreeMap<String, String>) -> usize {
    q.get("limit")
        .and_then(|l| l.parse::<usize>().ok())
        .map_or(PAGE, |l| l.clamp(1, PAGE))
}

// ----- alerts ---------------------------------------------------------------

async fn alerts_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let tenant = principal.acting_tenant.clone();
    let now = state.now_secs();
    if state.alerting.tick_due(&tenant, now) {
        // In a change, so that one server does it and the others see it.
        let ticked = state.change(async {
            state.alerting.tick(&tenant, now);
            flush_automation_audits(&state).await;
            Ok(())
        });
        if let Err(e) = ticked.await {
            return crate::mgmt::persist::unavailable(&e);
        }
    }
    let q = parse_query_map(raw.as_deref());
    let status = q.get("status").map(String::as_str);
    let severity = q.get("severity").map(String::as_str);
    let rule = q.get("rule_id").map(String::as_str);
    let host = q.get("host_id").map(String::as_str);
    let limit = page(&q);
    let items: Vec<Value> = state.alerting.with_book(&tenant, |b| {
        b.alerts()
            .rev()
            .filter(|a| {
                status.is_none_or(|s| AlertStatus::parse(s) == Some(a.status))
                    && severity.is_none_or(|s| a.severity.as_str() == s)
                    && rule.is_none_or(|r| a.rule_id == r)
                    && host.is_none_or(|h| a.hosts.contains(h))
            })
            .take(limit)
            .map(|a| serde_json::to_value(a).unwrap_or(Value::Null))
            .collect()
    });
    ok(json!({ "total": items.len(), "items": items }))
}

async fn alerts_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    state
        .alerting
        .with_book(&principal.acting_tenant, |b| b.alert(&id).cloned())
        .map_or_else(
            || not_found("alert"),
            |a| ok(serde_json::to_value(a).unwrap_or(Value::Null)),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertPatch {
    #[serde(default)]
    status: Option<AlertStatus>,
    #[serde(default, with = "double_option")]
    assignee: Option<Option<String>>,
    #[serde(default)]
    note: Option<String>,
}

mod double_option {
    use serde::{Deserialize, Deserializer};

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Option<String>>, D::Error> {
        Option::<String>::deserialize(d).map(Some)
    }
}

async fn alerts_patch(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PATCH, "alert.triage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let patch: AlertPatch = match decode_json_body(&body) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let result = state.alerting.with_book(&principal.acting_tenant, |b| {
        b.update_alert(
            &id,
            patch.status,
            patch.assignee,
            patch.note,
            &principal.id,
            now,
        )
        .cloned()
    });
    match result {
        Ok(alert) => {
            if let Err(r) = audit(
                &state,
                &principal,
                &headers,
                "alert.update",
                AuditCategory::System,
                "alert",
                &id,
                None,
                Some(json!({ "status": alert.status, "assignee": alert.assignee })),
            )
            .await
            {
                return *r;
            }
            ok(serde_json::to_value(alert).unwrap_or(Value::Null))
        }
        Err(super::incidents::BookError::NotFound) => not_found("alert"),
        Err(super::incidents::BookError::Invalid(m)) => invalid(m),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmBody {
    action_id: String,
    approve: bool,
}

async fn alerts_confirm(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "alert.confirm_action").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ConfirmBody = match decode_json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let result = state.alerting.decide_action(
        &principal.acting_tenant,
        &id,
        &req.action_id,
        req.approve,
        &principal.id,
        state.now_secs(),
    );
    flush_automation_audits(&state).await;
    match result {
        Ok(rec) => ok(serde_json::to_value(rec).unwrap_or(Value::Null)),
        Err(e) if e.contains("not found") => not_found("alert action"),
        Err(e) => problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateBody {
    events: Vec<Value>,
}

async fn alerts_evaluate(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "alert_rule.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: EvaluateBody = match decode_json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if req.events.len() > MAX_REQUEST_EVENTS {
        return invalid(format!("at most {MAX_REQUEST_EVENTS} events"));
    }
    let now = state.now_secs();
    let mut created = Vec::new();
    let mut updated = Vec::new();
    let mut detections = 0;
    for e in &req.events {
        let s = state.alerting.ingest(&principal.acting_tenant, e, now);
        detections += s.detections;
        created.extend(s.alerts_created);
        updated.extend(s.alerts_updated);
    }
    state.alerting.sweep(&principal.acting_tenant, now);
    flush_automation_audits(&state).await;
    ok(json!({
        "events": req.events.len(),
        "detections": detections,
        "alerts_created": created,
        "alerts_updated": updated,
    }))
}

async fn threat_scores(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .alerting
        .threat_scores(&principal.acting_tenant, state.now_secs());
    ok(json!({ "total": items.len(), "items": items }))
}

// ----- rules ----------------------------------------------------------------

async fn rules_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.alerting.rules(&principal.acting_tenant);
    ok(json!({ "total": items.len(), "items": items }))
}

async fn rules_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    state
        .alerting
        .rule(&principal.acting_tenant, &id)
        .map_or_else(
            || not_found("alert rule"),
            |r| ok(serde_json::to_value(r).unwrap_or(Value::Null)),
        )
}

async fn save_rule(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    rule: AlertRule,
    verb: &str,
) -> Response {
    let id = rule.id.clone();
    match state.alerting.upsert_rule(&principal.acting_tenant, rule) {
        Ok(prev) => {
            let after = state.alerting.rule(&principal.acting_tenant, &id);
            if let Err(r) = audit(
                state,
                principal,
                headers,
                verb,
                AuditCategory::Rule,
                "alert_rule",
                &id,
                prev.map(|p| serde_json::to_value(p).unwrap_or(Value::Null)),
                after
                    .as_ref()
                    .map(|a| serde_json::to_value(a).unwrap_or(Value::Null)),
            )
            .await
            {
                return *r;
            }
            ok(serde_json::to_value(after).unwrap_or(Value::Null))
        }
        Err(e) => rule_invalid(&e),
    }
}

async fn rules_create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "alert_rule.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let rule: AlertRule = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if state
        .alerting
        .rule(&principal.acting_tenant, &rule.id)
        .is_some()
    {
        return problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            "a rule with that id exists; use PUT to replace it",
        );
    }
    save_rule(&state, &principal, &headers, rule, "alert_rule.create").await
}

async fn rules_put(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, "alert_rule.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let rule: AlertRule = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if rule.id != id {
        return invalid("the body's id must match the path");
    }
    save_rule(&state, &principal, &headers, rule, "alert_rule.update").await
}

async fn rules_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::DELETE, "alert_rule.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(prev) = state.alerting.delete_rule(&principal.acting_tenant, &id) else {
        return not_found("alert rule");
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "alert_rule.delete",
        AuditCategory::Rule,
        "alert_rule",
        &id,
        Some(serde_json::to_value(prev).unwrap_or(Value::Null)),
        None,
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn rules_export(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let yaml = state.alerting.export_yaml(&principal.acting_tenant);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
        yaml,
    )
        .into_response()
}

async fn rules_import(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "alert_rule.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return invalid("the body must be UTF-8 YAML");
    };
    match state.alerting.import_yaml(&principal.acting_tenant, text) {
        Ok(ids) => {
            if let Err(r) = audit(
                &state,
                &principal,
                &headers,
                "alert_rule.import",
                AuditCategory::Rule,
                "alert_rule",
                "import",
                None,
                Some(json!({ "rule_ids": ids })),
            )
            .await
            {
                return *r;
            }
            ok(json!({ "imported": ids.len(), "rule_ids": ids }))
        }
        Err(e) => rule_invalid(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BacktestBody {
    /// Stored rules to test.
    #[serde(default)]
    rule_ids: Vec<String>,
    /// Draft rules to test.
    #[serde(default)]
    rules: Vec<AlertRule>,
    /// Events to test against (default: stored events in the range).
    #[serde(default)]
    events: Option<Vec<Value>>,
    /// RFC 3339 range start.
    #[serde(default)]
    from: Option<String>,
    /// RFC 3339 range end.
    #[serde(default)]
    to: Option<String>,
}

async fn rules_backtest(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "alert_rule.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: BacktestBody = match decode_json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let tenant = &principal.acting_tenant;
    let mut rules = req.rules;
    for id in &req.rule_ids {
        match state.alerting.rule(tenant, id) {
            Some(r) => rules.push(r),
            None => return invalid(format!("unknown rule `{id}`")),
        }
    }
    if rules.is_empty() {
        return invalid("give `rule_ids` or `rules`");
    }
    let parse = |s: &Option<String>| -> Result<Option<i64>, String> {
        s.as_deref()
            .map(|t| {
                t.parse::<jiff::Timestamp>()
                    .map(|t| t.as_second())
                    .map_err(|_| format!("`{t}` is not RFC 3339"))
            })
            .transpose()
    };
    let (from, to) = match (parse(&req.from), parse(&req.to)) {
        (Ok(f), Ok(t)) => (f, t),
        (Err(e), _) | (_, Err(e)) => return invalid(e),
    };
    let events: Vec<Value> = match req.events {
        Some(e) if e.len() > MAX_REQUEST_EVENTS => {
            return invalid(format!("at most {MAX_REQUEST_EVENTS} events"));
        }
        Some(e) => e,
        None => state
            .events
            .records_for_tenant(tenant)
            .into_iter()
            .map(Value::Object)
            .take(MAX_BACKTEST_EVENTS)
            .collect(),
    };
    let events: Vec<Value> = events
        .into_iter()
        .filter(|e| {
            let ts = super::engine::event_secs(e);
            from.is_none_or(|f| ts.is_some_and(|t| t >= f))
                && to.is_none_or(|l| ts.is_some_and(|t| t <= l))
        })
        .collect();
    match state.alerting.backtest(&rules, &events) {
        Ok(report) => ok(serde_json::to_value(report).unwrap_or(Value::Null)),
        Err(e) => rule_invalid(&e),
    }
}

// ----- incidents ------------------------------------------------------------

async fn incidents_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let limit = page(&q);
    let items: Vec<Value> = state.alerting.with_book(&principal.acting_tenant, |b| {
        let mut v: Vec<_> = b.incidents().collect();
        v.sort_by_key(|i| std::cmp::Reverse(i.updated_secs));
        v.into_iter()
            .take(limit)
            .map(|i| serde_json::to_value(i).unwrap_or(Value::Null))
            .collect()
    });
    ok(json!({ "total": items.len(), "items": items }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncidentCreate {
    title: String,
    #[serde(default)]
    alert_ids: Vec<String>,
}

async fn incidents_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "incident.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: IncidentCreate = match decode_json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let result = state.alerting.with_book(&principal.acting_tenant, |b| {
        b.create_incident(&req.title, &req.alert_ids, &principal.id, now)
            .map(|id| b.incident(&id).cloned())
    });
    match result {
        Ok(Some(inc)) => {
            if let Err(r) = audit(
                &state,
                &principal,
                &headers,
                "incident.create",
                AuditCategory::System,
                "incident",
                &inc.id,
                None,
                Some(json!({ "title": inc.title, "alert_ids": inc.alert_ids })),
            )
            .await
            {
                return *r;
            }
            (
                StatusCode::CREATED,
                axum::Json(serde_json::to_value(inc).unwrap_or(Value::Null)),
            )
                .into_response()
        }
        Ok(None) => not_found("incident"),
        Err(super::incidents::BookError::Invalid(m)) => invalid(m),
        Err(super::incidents::BookError::NotFound) => not_found("incident"),
    }
}

async fn incidents_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    state
        .alerting
        .with_book(&principal.acting_tenant, |b| b.incident(&id).cloned())
        .map_or_else(
            || not_found("incident"),
            |i| ok(serde_json::to_value(i).unwrap_or(Value::Null)),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncidentPatch {
    #[serde(default)]
    status: Option<IncidentStatus>,
    #[serde(default, with = "double_option")]
    assignee: Option<Option<String>>,
    #[serde(default)]
    note: Option<String>,
}

async fn incidents_patch(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PATCH, "incident.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let patch: IncidentPatch = match decode_json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let result = state.alerting.with_book(&principal.acting_tenant, |b| {
        b.update_incident(
            &id,
            patch.status,
            patch.assignee,
            patch.note,
            &principal.id,
            now,
        )
        .cloned()
    });
    match result {
        Ok(inc) => {
            if let Err(r) = audit(
                &state,
                &principal,
                &headers,
                "incident.update",
                AuditCategory::System,
                "incident",
                &id,
                None,
                Some(json!({ "status": inc.status, "assignee": inc.assignee })),
            )
            .await
            {
                return *r;
            }
            ok(serde_json::to_value(inc).unwrap_or(Value::Null))
        }
        Err(super::incidents::BookError::NotFound) => not_found("incident"),
        Err(super::incidents::BookError::Invalid(m)) => invalid(m),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddAlerts {
    alert_ids: Vec<String>,
}

async fn incidents_add_alerts(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "incident.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: AddAlerts = match decode_json_body(&body) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let result = state.alerting.with_book(&principal.acting_tenant, |b| {
        b.add_alerts(&id, &req.alert_ids, &principal.id, now)
            .map(|()| b.incident(&id).cloned())
    });
    match result {
        Ok(Some(inc)) => {
            if let Err(r) = audit(
                &state,
                &principal,
                &headers,
                "incident.add_alerts",
                AuditCategory::System,
                "incident",
                &id,
                None,
                Some(json!({ "alert_ids": req.alert_ids })),
            )
            .await
            {
                return *r;
            }
            ok(serde_json::to_value(inc).unwrap_or(Value::Null))
        }
        Ok(None) | Err(super::incidents::BookError::NotFound) => not_found("incident"),
        Err(super::incidents::BookError::Invalid(m)) => invalid(m),
    }
}

async fn incidents_export(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "alert.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let result = state
        .alerting
        .with_book(&principal.acting_tenant, |b| b.export_incident(&id, now));
    match result {
        Ok(doc) => {
            if let Err(r) = audit_action_required(
                &state,
                &principal,
                &headers,
                "incident.export",
                AuditCategory::Export,
                AuditOutcome::Success,
                AuditSeverity::Info,
                "incident",
                &id,
                &id,
                None,
                None,
                None,
                None,
            )
            .await
            {
                return *r;
            }
            let name = format!(
                "attachment; filename=\"incident-{}.json\"",
                id.replace('"', "")
            );
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json".to_owned()),
                    (header::CONTENT_DISPOSITION, name),
                ],
                axum::Json(doc),
            )
                .into_response()
        }
        Err(_) => not_found("incident"),
    }
}
