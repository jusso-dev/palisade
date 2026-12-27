//! Management REST API for privilege discovery, privilege monitoring,
//! local-admin inventory, and elevation rule recommendations (#160).
//!
//! Mounted under `/api/v1/privilege-discovery/...` with explicit RBAC
//! permissions and admin audit logging on every state-changing route.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::recommend::{
    RecommendationThresholds, RuleMatchOverride, build_policy_rule, generate_proposal_for_app,
    generate_recommendations,
};
use super::store::{ApplicationFilter, ConfigError, HiddenApplicationEntry};
use super::{
    DiscoveryPolicyConfig, DiscoveryUploadBatch, InventoryIngestPayload, MAX_DISCOVERY_WINDOW_DAYS,
    MAX_UPLOAD_INTERVAL_MINUTES, MIN_UPLOAD_INTERVAL_MINUTES, MonitoringIngestPayload,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::policy_lifecycle::{PolicyDocument, PolicyError};
use crate::mgmt::rbac::ResourceRef;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_object_request, authorize_request,
    decode_json_body, next_id_or_500, parse_query_map, problem_resp,
};

const SECS_PER_DAY: i64 = 86_400;

/// Read permission for privilege discovery, monitoring, and local-admin inventory.
pub const PERM_VIEW: &str = "elevation.view";
/// Write permission for discovery configuration, ingestion, and app suppression.
pub const PERM_MANAGE: &str = "elevation.manage_policy";
/// Read permission for elevation rule recommendations.
pub const PERM_RECOMMEND_VIEW: &str = "recommendation.view";
/// Write permission for creating draft elevation rules from recommendations.
pub const PERM_RECOMMEND_APPLY: &str = "recommendation.apply";

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Registers all `/api/v1/privilege-discovery/...` routes on the management router.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/privilege-discovery/config",
            get(get_config).put(put_config),
        )
        .route("/api/v1/privilege-discovery/ingest", post(ingest_discovery))
        .route(
            "/api/v1/privilege-discovery/monitoring/ingest",
            post(ingest_monitoring),
        )
        .route(
            "/api/v1/privilege-discovery/inventory/ingest",
            post(ingest_inventory),
        )
        .route(
            "/api/v1/privilege-discovery/applications",
            get(list_applications),
        )
        .route(
            "/api/v1/privilege-discovery/applications/{id}",
            get(get_application),
        )
        .route(
            "/api/v1/privilege-discovery/applications/{id}/hide",
            post(hide_application),
        )
        .route(
            "/api/v1/privilege-discovery/applications/{id}/unhide",
            post(unhide_application),
        )
        .route("/api/v1/privilege-discovery/endpoints", get(list_endpoints))
        .route(
            "/api/v1/privilege-discovery/endpoints/{id}",
            get(get_endpoint),
        )
        .route("/api/v1/privilege-discovery/users", get(list_users))
        .route("/api/v1/privilege-discovery/users/{id}", get(get_user))
        .route(
            "/api/v1/privilege-discovery/dashboard/new-apps",
            get(new_apps_dashboard),
        )
        .route(
            "/api/v1/privilege-discovery/inventory/admins",
            get(admin_inventory_report),
        )
        .route(
            "/api/v1/privilege-discovery/inventory/backup",
            get(backup_snapshot_report),
        )
        .route(
            "/api/v1/privilege-discovery/recommendations",
            get(list_recommendations),
        )
        .route(
            "/api/v1/privilege-discovery/recommendations/{id}/draft-rule",
            post(create_draft_rule),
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

fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn not_found(what: &str) -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        format!("no {what} found with that id"),
    )
}

fn bad_request(detail: impl Into<String>) -> Response {
    problem_resp(
        StatusCode::BAD_REQUEST,
        "validation",
        "Validation failed",
        detail,
    )
}

#[allow(clippy::too_many_arguments)]
async fn audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    target_type: &str,
    target_id: &str,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        principal,
        headers,
        action,
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        target_type,
        target_id,
        target_id,
        None,
        after,
        None,
        None,
    )
    .await
}

async fn get_config(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let cfg = state
        .privilege_discovery
        .get_config(&principal.acting_tenant);
    ok(json!(cfg))
}

fn validate_config(config: &DiscoveryPolicyConfig, now_secs: i64) -> Result<(), ConfigError> {
    if !(MIN_UPLOAD_INTERVAL_MINUTES..=MAX_UPLOAD_INTERVAL_MINUTES)
        .contains(&config.upload_interval_minutes)
    {
        return Err(ConfigError::InvalidUploadInterval);
    }
    if config.max_records_per_process == 0 {
        return Err(ConfigError::InvalidLimit("max_records_per_process"));
    }
    if config.retention_days == 0 {
        return Err(ConfigError::InvalidLimit("retention_days"));
    }
    if config.enabled {
        let end = config
            .end_time_secs
            .ok_or(ConfigError::MissingOrExpiredEndTime)?;
        if end <= now_secs {
            return Err(ConfigError::MissingOrExpiredEndTime);
        }
        let max_end = now_secs.saturating_add(MAX_DISCOVERY_WINDOW_DAYS * SECS_PER_DAY);
        if end > max_end {
            return Err(ConfigError::WindowExceedsMaxDays);
        }
    }
    Ok(())
}

async fn put_config(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let cfg: DiscoveryPolicyConfig = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    if let Err(e) = validate_config(&cfg, now) {
        return bad_request(e.to_string());
    }
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "privilege_discovery.config_updated",
        "privilege_discovery_config",
        &principal.acting_tenant,
        Some(json!(cfg)),
    )
    .await
    {
        return *r;
    }
    let saved = match state
        .privilege_discovery
        .set_config(&principal.acting_tenant, cfg, now)
    {
        Ok(c) => c,
        Err(e) => return bad_request(e.to_string()),
    };
    ok(json!(saved))
}

async fn ingest_discovery(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let batch: DiscoveryUploadBatch = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if batch.host_id.trim().is_empty() || batch.hostname.trim().is_empty() {
        return bad_request("host_id and hostname are required");
    }
    let host_id = batch.host_id.clone();
    let summary = json!({
        "host_id": host_id,
        "ingested_admin_processes": batch.admin_processes.len(),
        "ingested_standard_processes": batch.standard_processes.len(),
        "ingested_uac_prompts": batch.uac_prompts.len(),
    });
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "privilege_discovery.batch_ingested",
        "endpoint",
        &host_id,
        Some(summary.clone()),
    )
    .await
    {
        return *r;
    }
    let _ = state.privilege_discovery.ingest_discovery_batch(
        &principal.acting_tenant,
        batch,
        state.now_secs(),
    );
    (StatusCode::ACCEPTED, axum::Json(summary)).into_response()
}

async fn ingest_monitoring(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let payload: MonitoringIngestPayload = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if payload.host_id.trim().is_empty() || payload.hostname.trim().is_empty() {
        return bad_request("host_id and hostname are required");
    }
    let now = state.now_secs();
    let cfg = state
        .privilege_discovery
        .get_config(&principal.acting_tenant);
    let cutoff = now.saturating_sub(i64::from(cfg.retention_days.max(1)) * SECS_PER_DAY);
    let expected_accepted = payload
        .reports
        .iter()
        .filter(|r| r.started_at_secs >= cutoff)
        .count();
    let resp = json!({
        "host_id": payload.host_id,
        "ingested_reports": expected_accepted,
    });
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "privilege_discovery.monitoring_ingested",
        "endpoint",
        &payload.host_id,
        Some(resp.clone()),
    )
    .await
    {
        return *r;
    }
    let accepted = state.privilege_discovery.ingest_monitoring_reports(
        &principal.acting_tenant,
        &payload.host_id,
        &payload.hostname,
        payload.reports,
        now,
    );
    (
        StatusCode::ACCEPTED,
        axum::Json(json!({
            "host_id": payload.host_id,
            "ingested_reports": accepted,
        })),
    )
        .into_response()
}

async fn ingest_inventory(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let payload: InventoryIngestPayload = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if payload.snapshot.host_id.trim().is_empty() || payload.snapshot.hostname.trim().is_empty() {
        return bad_request("snapshot.host_id and snapshot.hostname are required");
    }
    let host_id = payload.snapshot.host_id.clone();
    let local_admins = payload.snapshot.local_admin_count;
    let resp = json!({
        "host_id": host_id,
        "local_admin_count": local_admins,
        "ingested_group_changes": payload.group_changes.len(),
    });
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "privilege_discovery.inventory_ingested",
        "endpoint",
        &host_id,
        Some(resp.clone()),
    )
    .await
    {
        return *r;
    }
    let _ = state.privilege_discovery.ingest_inventory(
        &principal.acting_tenant,
        payload.snapshot,
        payload.group_changes,
    );
    (StatusCode::ACCEPTED, axum::Json(resp)).into_response()
}

async fn list_applications(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let filter = ApplicationFilter {
        include_hidden: q.get("include_hidden").is_some_and(|v| v == "true"),
        include_standard_only: q.get("include_standard").is_some_and(|v| v == "true"),
        publisher: q.get("publisher").cloned(),
        is_os_component: q
            .get("is_os_component")
            .and_then(|v| v.parse::<bool>().ok()),
        search: q.get("search").cloned(),
    };
    let items = state
        .privilege_discovery
        .list_applications(&principal.acting_tenant, &filter);
    ok(json!({ "total": items.len(), "items": items }))
}

async fn get_application(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .privilege_discovery
        .get_application(&principal.acting_tenant, &id)
    {
        Some(drilldown) => ok(json!(drilldown)),
        None => not_found("application"),
    }
}

#[derive(Debug, Default, Deserialize)]
struct HideAppRequest {
    #[serde(default)]
    reason: Option<String>,
}

async fn hide_application(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: HideAppRequest = if body.is_empty() {
        HideAppRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let Some(app) = state
        .privilege_discovery
        .get_application_record(&principal.acting_tenant, &id)
    else {
        return not_found("application");
    };
    let now = state.now_secs();
    let preview = HiddenApplicationEntry {
        app_id: app.app_id,
        display_name: app.display_name,
        reason: req.reason.clone(),
        hidden_by: principal.username.clone(),
        hidden_at_secs: now,
    };
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "privilege_discovery.application_hidden",
        "application",
        &id,
        Some(json!(preview)),
    )
    .await
    {
        return *r;
    }
    let Some(entry) = state.privilege_discovery.hide_application(
        &principal.acting_tenant,
        &id,
        req.reason,
        &principal.username,
        now,
    ) else {
        return not_found("application");
    };
    ok(json!(entry))
}

async fn unhide_application(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(mut app) = state
        .privilege_discovery
        .get_application_record(&principal.acting_tenant, &id)
    else {
        return not_found("application");
    };
    app.hidden = false;
    let preview = app.to_summary();
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "privilege_discovery.application_restored",
        "application",
        &id,
        Some(json!(preview)),
    )
    .await
    {
        return *r;
    }
    let Some(summary) = state
        .privilege_discovery
        .unhide_application(&principal.acting_tenant, &id)
    else {
        return not_found("application");
    };
    ok(json!(summary))
}

async fn list_endpoints(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .privilege_discovery
        .list_endpoints(&principal.acting_tenant);
    ok(json!({ "total": items.len(), "items": items }))
}

async fn get_endpoint(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .privilege_discovery
        .get_endpoint(&principal.acting_tenant, &id)
    {
        Some(d) => ok(json!(d)),
        None => not_found("endpoint"),
    }
}

async fn list_users(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .privilege_discovery
        .list_users(&principal.acting_tenant);
    ok(json!({ "total": items.len(), "items": items }))
}

async fn get_user(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .privilege_discovery
        .get_user(&principal.acting_tenant, &id)
    {
        Some(d) => ok(json!(d)),
        None => not_found("user"),
    }
}

async fn new_apps_dashboard(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let now = state.now_secs();
    let since_secs = q
        .get("since_secs")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| now.saturating_sub(30 * 86_400));
    let until_secs = q
        .get("until_secs")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(now);
    let report = state.privilege_discovery.new_apps_dashboard(
        &principal.acting_tenant,
        since_secs,
        until_secs,
    );
    ok(json!(report))
}

async fn admin_inventory_report(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let min_admins = q.get("min_admins").and_then(|v| v.parse::<usize>().ok());
    let report = state
        .privilege_discovery
        .admin_inventory_report(&principal.acting_tenant, min_admins);
    ok(json!(report))
}

async fn backup_snapshot_report(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let host_id = q.get("host_id").map(String::as_str);
    let reason = q
        .get("reason")
        .cloned()
        .unwrap_or_else(|| "pre-removal backup snapshot".to_owned());
    let bundle = state.privilege_discovery.backup_snapshot_report(
        &principal.acting_tenant,
        host_id,
        reason,
        state.now_secs(),
    );
    ok(json!(bundle))
}

async fn list_recommendations(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, PERM_RECOMMEND_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let defaults = RecommendationThresholds::default();
    let thresholds = RecommendationThresholds {
        min_users: q
            .get("min_users")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(defaults.min_users),
        min_hosts: q
            .get("min_hosts")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(defaults.min_hosts),
    };
    let apps = state
        .privilege_discovery
        .snapshot_applications(&principal.acting_tenant);
    let proposals = generate_recommendations(&apps, &thresholds);
    ok(json!({
        "thresholds": thresholds,
        "total": proposals.len(),
        "items": proposals,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct CreateDraftRuleRequest {
    #[serde(default)]
    policy_id: Option<String>,
    #[serde(default)]
    match_mode: Option<RuleMatchOverride>,
}

async fn create_draft_rule(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, PERM_RECOMMEND_APPLY).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateDraftRuleRequest = if body.is_empty() {
        CreateDraftRuleRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    if let Some(policy_id) = req.policy_id.as_deref()
        && let Err(r) = authorize_object_request(
            &state,
            &headers,
            &Method::POST,
            perm("policy.edit_draft"),
            |tenant_id| ResourceRef {
                tenant_id: tenant_id.to_owned(),
                policy_id: Some(policy_id.to_owned()),
                ..ResourceRef::default()
            },
        )
        .await
    {
        return *r;
    }
    let Some(app) = state
        .privilege_discovery
        .get_application_record(&principal.acting_tenant, &id)
    else {
        return not_found("application");
    };
    let Some(proposal) = generate_proposal_for_app(&app, req.match_mode) else {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "insufficient-identity",
            "Cannot generate elevation rule",
            "application lacks verified publisher or SHA-256 hash; path-only elevation rules are prohibited",
        );
    };
    let rule_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let policy_rule = match build_policy_rule(&proposal, rule_id, principal.username.clone()) {
        Ok(r) => r,
        Err(msg) => {
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "rule-rejected",
                "Cannot create elevation draft rule",
                msg,
            );
        }
    };

    let now = state.now_secs();
    let editor_id = state.api_auth.person_behind(&principal.id);
    let mut pending_draft: Option<(&str, palisade_proto::events::Uuid7, PolicyDocument)> = None;
    let mut attached_draft_id: Option<String> = None;
    if let Some(policy_id) = req.policy_id.as_deref() {
        if state
            .policies
            .get_policy(&principal.acting_tenant, policy_id)
            .is_none()
        {
            return not_found("policy");
        }
        if let Some(lock) = state
            .policies
            .current_lock(&principal.acting_tenant, policy_id, now)
            && lock.holder_id != editor_id
        {
            return problem_resp(
                StatusCode::CONFLICT,
                "policy-locked",
                "Policy is locked",
                format!(
                    "policy is currently locked by {} until {}",
                    lock.holder_display, lock.expires_at_secs
                ),
            );
        }
        let existing_draft = state
            .policies
            .active_draft(&principal.acting_tenant, policy_id);
        let mut doc: PolicyDocument = existing_draft
            .as_ref()
            .map(|d| d.document.clone())
            .or_else(|| {
                state
                    .policies
                    .list_revisions(&principal.acting_tenant, policy_id)
                    .into_iter()
                    .max_by_key(|r| r.revision_no)
                    .map(|r| r.document)
            })
            .unwrap_or_default();
        if !doc.rule_group_ids.is_empty() {
            let known_rgs: std::collections::BTreeSet<String> = state
                .policies
                .list_rule_groups(&principal.acting_tenant)
                .into_iter()
                .map(|rg| rg.id)
                .collect();
            for rg_id in &doc.rule_group_ids {
                if !known_rgs.contains(rg_id) {
                    return bad_request(format!("referenced rule group '{rg_id}' not found"));
                }
            }
        }
        doc.rules.push(policy_rule.clone());
        let draft_id = match next_id_or_500(&state) {
            Ok(v) => v,
            Err(r) => return *r,
        };
        attached_draft_id = Some(
            existing_draft
                .map(|d| d.id)
                .unwrap_or_else(|| draft_id.to_string()),
        );
        pending_draft = Some((policy_id, draft_id, doc));
    }

    let preview_resp = json!({
        "app_id": id,
        "policy_id": req.policy_id,
        "draft_id": attached_draft_id,
        "proposal": proposal,
        "policy_rule": policy_rule,
    });
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "privilege_discovery.draft_rule_created",
        "application",
        &id,
        Some(preview_resp.clone()),
    )
    .await
    {
        return *r;
    }

    if let Some((policy_id, draft_id, doc)) = pending_draft {
        match state.policies.upsert_draft(
            draft_id,
            &principal.acting_tenant,
            policy_id,
            &editor_id,
            doc,
            false,
            now,
        ) {
            Ok(draft) => attached_draft_id = Some(draft.id),
            Err(PolicyError::Locked {
                holder_display,
                expires_at_secs,
                ..
            }) => {
                return problem_resp(
                    StatusCode::CONFLICT,
                    "policy-locked",
                    "Policy is locked",
                    format!(
                        "policy is currently locked by {holder_display} until {expires_at_secs}"
                    ),
                );
            }
            Err(e) => return bad_request(e.to_string()),
        }
    }

    let resp = json!({
        "app_id": id,
        "policy_id": req.policy_id,
        "draft_id": attached_draft_id,
        "proposal": proposal,
        "policy_rule": policy_rule,
    });
    (StatusCode::CREATED, axum::Json(resp)).into_response()
}
