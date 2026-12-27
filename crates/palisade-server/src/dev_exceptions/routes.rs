//! REST API routes for developer exemptions, risk trade-off table, expiry
//! sweeps, ISM-1582 annual review campaigns, unused-exception retirement scans,
//! and E17 developer workstation evidence (#172).
//!
//! Mounted under `/api/v1/dev-exceptions/...` inside `mgmt::routes::router`
//! before `credential_middleware`.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_policy::devrisk::{
    CompensatingControl, DevExceptionCategory, DevExceptionStatus, DeveloperException,
    DeveloperMechanism, ExceptionScope, ExpiryAction, LinkedObject, MAX_REVIEW_WINDOW_SECS,
    RiskScore, SECS_PER_DAY, risk_table,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::rbac::ScopeKind;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body,
    forbidden_missing_perm, parse_query_map, problem_resp,
};

use super::campaigns::{
    CampaignDecisionInput, DEFAULT_CAMPAIGN_DUE_DAYS, DEFAULT_USAGE_WINDOW_DAYS,
    ReviewDecisionAction,
};
use super::evidence::{
    DevEvidenceInput, generate_developer_workstations_evidence, snapshot_from_state,
};
use super::store::{DEFAULT_UNUSED_DAYS, DevExceptionStoreError, ExceptionCreator, ExceptionPatch};

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// Builds the `/api/v1/dev-exceptions` router merged into `mgmt::routes::router`.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/dev-exceptions/risk-table", get(get_risk_table))
        .route(
            "/api/v1/dev-exceptions",
            get(list_exceptions).post(create_exception),
        )
        .route(
            "/api/v1/dev-exceptions/{id}",
            get(get_exception).patch(update_exception),
        )
        .route("/api/v1/dev-exceptions/{id}/submit", post(submit_exception))
        .route(
            "/api/v1/dev-exceptions/{id}/approve",
            post(approve_exception),
        )
        .route("/api/v1/dev-exceptions/{id}/retire", post(retire_exception))
        .route(
            "/api/v1/dev-exceptions/expiry-sweep",
            post(run_expiry_sweep),
        )
        .route("/api/v1/dev-exceptions/alerts", get(list_alerts))
        .route("/api/v1/dev-exceptions/unused-scan", post(scan_unused))
        .route(
            "/api/v1/dev-exceptions/campaigns",
            get(list_campaigns).post(create_campaign),
        )
        .route("/api/v1/dev-exceptions/campaigns/{id}", get(get_campaign))
        .route(
            "/api/v1/dev-exceptions/campaigns/{id}/decide",
            post(decide_campaign_item),
        )
        .route(
            "/api/v1/dev-exceptions/evidence/e17",
            get(get_e17_evidence).post(generate_e17_evidence),
        )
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

fn map_store_error(err: DevExceptionStoreError) -> Response {
    match err {
        DevExceptionStoreError::NotFound(msg) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
        }
        DevExceptionStoreError::Validation(msg) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        ),
        DevExceptionStoreError::Conflict(msg) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        DevExceptionStoreError::Forbidden(msg) => {
            problem_resp(StatusCode::FORBIDDEN, "forbidden", "Forbidden", msg)
        }
    }
}

fn principal_actor_label(principal: &Principal) -> String {
    if !principal.display_name.trim().is_empty() {
        principal.display_name.trim().to_owned()
    } else if !principal.username.trim().is_empty() {
        principal.username.trim().to_owned()
    } else {
        principal.id.clone()
    }
}

/// Derives the approver's authoritative role label from active RBAC role
/// bindings covering `principal.acting_tenant` (never trusting client JSON).
fn derive_approver_role(state: &MgmtState, principal: &Principal, now_secs: i64) -> String {
    let ancestors = state.tenants.ancestors_of(&principal.acting_tenant);
    let visible_roles = state
        .rbac
        .list_roles_in_scope(&principal.acting_tenant, &ancestors);
    let mut approval_roles = Vec::new();
    let mut all_roles = Vec::new();
    for binding in state.rbac.bindings_for_principal(&principal.id) {
        if binding.valid_from_secs > now_secs
            || binding
                .valid_until_secs
                .is_some_and(|until| now_secs >= until)
        {
            continue;
        }
        let scope_covers = match binding.scope.scope_kind {
            ScopeKind::TenantOnly => binding.scope.tenant_id == principal.acting_tenant,
            ScopeKind::TenantAndDescendants => {
                binding.scope.tenant_id == principal.acting_tenant
                    || ancestors.contains(&binding.scope.tenant_id)
            }
            ScopeKind::DescendantsOnly => ancestors.contains(&binding.scope.tenant_id),
        };
        if !scope_covers {
            continue;
        }
        if let Some(role) = visible_roles
            .iter()
            .find(|r| r.enabled && (r.id == binding.role_id || r.name == binding.role_id))
        {
            let perms = role.perm_set();
            if perms.contains("policy.approve_change") || perms.contains("risk.accept") {
                approval_roles.push(role.name.clone());
            }
            all_roles.push(role.name.clone());
        }
    }
    let mut selected = if approval_roles.is_empty() {
        all_roles
    } else {
        approval_roles
    };
    selected.sort();
    selected.dedup();
    if !selected.is_empty() {
        return selected.join(", ");
    }
    if principal.is_instance_operator {
        "Instance Operator".to_owned()
    } else if principal.permissions.contains("risk.accept") {
        "API Approver (risk.accept)".to_owned()
    } else {
        "API Approver".to_owned()
    }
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
        AuditCategory::Policy,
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

// ----- Risk table ------------------------------------------------------------

async fn get_risk_table(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    if let Err(resp) = auth(&state, &headers, &Method::GET, "policy.view").await {
        return *resp;
    }
    ok(json!({ "entries": to_json(&risk_table()) }))
}

// ----- Exceptions CRUD & Lifecycle -------------------------------------------

async fn list_exceptions(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let category = match q.get("category") {
        None => None,
        Some(raw_cat) => match DevExceptionCategory::parse(raw_cat) {
            Some(c) => Some(c),
            None => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("unknown developer exception category `{raw_cat}`"),
                );
            }
        },
    };
    let status = match q.get("status") {
        None => None,
        Some(raw_st) => match raw_st.trim().to_ascii_lowercase().as_str() {
            "draft" => Some(DevExceptionStatus::Draft),
            "pending_approval" => Some(DevExceptionStatus::PendingApproval),
            "active" => Some(DevExceptionStatus::Active),
            "expired" => Some(DevExceptionStatus::Expired),
            "retired" => Some(DevExceptionStatus::Retired),
            _ => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("unknown developer exception status `{raw_st}`"),
                );
            }
        },
    };
    let items =
        state
            .dev_exceptions
            .store
            .list_exceptions(&principal.acting_tenant, category, status);
    ok(json!({ "items": to_json(&items) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateExceptionRequest {
    /// Optional explicit ID; generated via UUIDv7 when omitted.
    id: Option<String>,
    title: String,
    /// When set, auto-creates a draft pre-filled from `RISK_TABLE`.
    mechanism: Option<DeveloperMechanism>,
    /// Required when `mechanism` is omitted.
    category: Option<DevExceptionCategory>,
    scope: ExceptionScope,
    #[serde(default)]
    linked_objects: Vec<LinkedObject>,
    justification: Option<String>,
    #[serde(default)]
    compensating_controls: Vec<CompensatingControl>,
    risk_before: Option<RiskScore>,
    risk_after: Option<RiskScore>,
    caveats: Option<String>,
    owner: Option<String>,
    review_by: Option<i64>,
    expiry_action: Option<ExpiryAction>,
}

async fn create_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.edit_draft").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateExceptionRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let id = req.id.unwrap_or_else(|| state.next_id().to_string());
    let owner = req
        .owner
        .unwrap_or_else(|| principal_actor_label(&principal));
    let creator = ExceptionCreator {
        principal_id: principal.id.clone(),
        username: principal.username.clone(),
        display_name: principal_actor_label(&principal),
    };

    let result = if let Some(mechanism) = req.mechanism {
        state.dev_exceptions.store.auto_create_draft_by(
            &principal.acting_tenant,
            mechanism,
            id,
            req.title,
            owner,
            req.scope,
            req.linked_objects,
            now,
            Some(creator),
        )
    } else {
        let Some(category) = req.category else {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "either `mechanism` or `category` must be provided",
            );
        };
        let risk_entry = palisade_policy::devrisk::lookup_risk(category);
        let exc = DeveloperException {
            id,
            title: req.title,
            category,
            scope: req.scope,
            linked_objects: req.linked_objects,
            justification: req.justification.unwrap_or_default(),
            compensating_controls: req.compensating_controls,
            risk_before: req.risk_before.unwrap_or(RiskScore {
                likelihood: risk_entry.default_risk_before.0,
                impact: risk_entry.default_risk_before.1,
            }),
            risk_after: req.risk_after.unwrap_or(RiskScore {
                likelihood: risk_entry.default_risk_after.0,
                impact: risk_entry.default_risk_after.1,
            }),
            caveats: req
                .caveats
                .unwrap_or_else(|| risk_entry.default_caveats.to_owned()),
            owner,
            created_at: now,
            approved_by: None,
            approved_at: None,
            approver_role: None,
            residual_risk_accepted_by: None,
            review_by: req
                .review_by
                .unwrap_or_else(|| now.saturating_add(MAX_REVIEW_WINDOW_SECS)),
            status: DevExceptionStatus::Draft,
            expiry_action: req
                .expiry_action
                .unwrap_or_else(|| category.default_expiry_action()),
        };
        state
            .dev_exceptions
            .store
            .create_exception_by(&principal.acting_tenant, exc, Some(creator))
    };

    let exc = match result {
        Ok(e) => e,
        Err(err) => return map_store_error(err),
    };
    let val = to_json(&exc);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.create",
        "developer_exception",
        &exc.id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "dev_exception.created",
        val.clone(),
    );
    created(val)
}

async fn get_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "policy.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .dev_exceptions
        .store
        .get_exception(&principal.acting_tenant, &id)
    {
        Some(exc) => ok(to_json(&exc)),
        None => map_store_error(DevExceptionStoreError::NotFound(id)),
    }
}

async fn update_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PATCH, "policy.edit_draft").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let patch: ExceptionPatch = match decode_json_body(&body) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let before = state
        .dev_exceptions
        .store
        .get_exception(&principal.acting_tenant, &id)
        .map(|e| to_json(&e));
    let updated =
        match state
            .dev_exceptions
            .store
            .update_exception(&principal.acting_tenant, &id, patch)
        {
            Ok(e) => e,
            Err(err) => return map_store_error(err),
        };
    let after = to_json(&updated);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.update",
        "developer_exception",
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

async fn submit_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.edit_draft").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let submitted = match state
        .dev_exceptions
        .store
        .submit_exception(&principal.acting_tenant, &id)
    {
        Ok(e) => e,
        Err(err) => return map_store_error(err),
    };
    let val = to_json(&submitted);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.submit",
        "developer_exception",
        &id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    ok(val)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveExceptionRequest {
    /// Accepted for wire compatibility but ignored; derived server-side from
    /// the caller's active RBAC roles.
    #[serde(default)]
    #[allow(dead_code)]
    approver_role: Option<String>,
    /// Accepted for wire compatibility but ignored; derived server-side from
    /// the authenticated principal holding `risk.accept`.
    #[serde(default)]
    #[allow(dead_code)]
    residual_risk_accepted_by: Option<String>,
    review_by: i64,
}

async fn approve_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.approve_change").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if !principal.permissions.contains("risk.accept") {
        return forbidden_missing_perm("risk.accept");
    }
    let req: ApproveExceptionRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let actor_label = principal_actor_label(&principal);
    let approver_role = derive_approver_role(&state, &principal, now);
    let approved = match state.dev_exceptions.store.approve_exception_by(
        &principal.acting_tenant,
        &id,
        Some(&principal.id),
        Some(&principal.username),
        actor_label.clone(),
        approver_role,
        actor_label,
        now,
        req.review_by,
    ) {
        Ok(e) => e,
        Err(err) => return map_store_error(err),
    };
    let val = to_json(&approved);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.approve",
        "developer_exception",
        &id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "dev_exception.approved",
        val.clone(),
    );
    ok(val)
}

async fn retire_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.edit_draft").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let retired = match state
        .dev_exceptions
        .store
        .retire_exception(&principal.acting_tenant, &id)
    {
        Ok(e) => e,
        Err(err) => return map_store_error(err),
    };
    let val = to_json(&retired);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.retire",
        "developer_exception",
        &id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "dev_exception.retired",
        val.clone(),
    );
    ok(val)
}

// ----- Expiry sweep, alerts & unused scan ------------------------------------

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SweepRequest {
    as_of: Option<i64>,
}

async fn run_expiry_sweep(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.approve_change").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: SweepRequest = if body.is_empty() {
        SweepRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(r) => r,
            Err(r) => return *r,
        }
    };
    let server_now = state.now_secs();
    if req.as_of.is_some_and(|ts| ts > server_now) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "client-supplied future `as_of` is not permitted for expiry sweeps",
        );
    }
    let sweep = state
        .dev_exceptions
        .store
        .run_expiry_sweep(&principal.acting_tenant, server_now);
    let val = to_json(&sweep);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.expiry_sweep",
        "developer_exception_register",
        &principal.acting_tenant,
        None,
        Some(json!({
            "expired_count": sweep.expired_exception_ids.len(),
            "pre_expiry_alerts": sweep.pre_expiry_alerts.len(),
        })),
    )
    .await
    {
        return *r;
    }
    if !sweep.expired_exception_ids.is_empty() {
        state.publish_live_event(
            &principal.acting_tenant,
            "dev_exception.expired",
            val.clone(),
        );
    }
    ok(val)
}

async fn list_alerts(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "audit.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let alerts = state
        .dev_exceptions
        .store
        .list_alerts(&principal.acting_tenant);
    let events = state
        .dev_exceptions
        .store
        .list_expiry_events(&principal.acting_tenant);
    ok(json!({
        "alerts": to_json(&alerts),
        "expiry_events": to_json(&events),
    }))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnusedScanRequest {
    inactive_days: Option<u32>,
    as_of: Option<i64>,
}

async fn scan_unused(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "compliance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: UnusedScanRequest = if body.is_empty() {
        UnusedScanRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(r) => r,
            Err(r) => return *r,
        }
    };
    let inactive_days = req.inactive_days.unwrap_or(DEFAULT_UNUSED_DAYS);
    if !(1..=3650).contains(&inactive_days) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "`inactive_days` must be between 1 and 3650",
        );
    }
    let now = req.as_of.unwrap_or_else(|| state.now_secs());
    let result =
        state
            .dev_exceptions
            .store
            .scan_unused(&principal.acting_tenant, inactive_days, now);
    ok(to_json(&result))
}

// ----- Review campaigns (ISM-1582) -------------------------------------------

async fn list_campaigns(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "compliance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .dev_exceptions
        .campaigns
        .list_campaigns(&principal.acting_tenant);
    ok(json!({ "items": to_json(&items) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCampaignRequest {
    title: String,
    due_at: Option<i64>,
    usage_window_days: Option<u32>,
}

async fn create_campaign(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.approve_change").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateCampaignRequest = match decode_json_body(&body) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let due_at = req.due_at.unwrap_or_else(|| {
        now.saturating_add(i64::from(DEFAULT_CAMPAIGN_DUE_DAYS).saturating_mul(SECS_PER_DAY))
    });
    let usage_window_days = req.usage_window_days.unwrap_or(DEFAULT_USAGE_WINDOW_DAYS);
    let id = state.next_id().to_string();
    let campaign = match state.dev_exceptions.campaigns.create_campaign(
        &principal.acting_tenant,
        id,
        req.title,
        principal.display_name.clone(),
        now,
        due_at,
        usage_window_days,
        &state.dev_exceptions.store,
    ) {
        Ok(c) => c,
        Err(err) => return map_store_error(err),
    };
    let val = to_json(&campaign);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.campaign.create",
        "dev_exception_campaign",
        &campaign.id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    created(val)
}

async fn get_campaign(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "compliance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state
        .dev_exceptions
        .campaigns
        .get_campaign(&principal.acting_tenant, &id)
    {
        Some(c) => ok(to_json(&c)),
        None => map_store_error(DevExceptionStoreError::NotFound(id)),
    }
}

async fn decide_campaign_item(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "policy.approve_change").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut input: CampaignDecisionInput = match decode_json_body(&body) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let actor_label = principal_actor_label(&principal);
    if input.action == ReviewDecisionAction::Renew {
        if !principal.permissions.contains("risk.accept") {
            return forbidden_missing_perm("risk.accept");
        }
        if let Err(err) = state.dev_exceptions.store.check_approver_sod(
            &principal.acting_tenant,
            &input.exception_id,
            Some(&principal.id),
            Some(&principal.username),
            &actor_label,
        ) {
            return map_store_error(err);
        }
        input.approver_role = Some(derive_approver_role(&state, &principal, now));
        input.residual_risk_accepted_by = Some(actor_label.clone());
    }
    let updated = match state.dev_exceptions.campaigns.record_decision(
        &principal.acting_tenant,
        &id,
        &actor_label,
        now,
        input,
        &state.dev_exceptions.store,
    ) {
        Ok(c) => c,
        Err(err) => return map_store_error(err),
    };
    let val = to_json(&updated);
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "dev_exception.campaign.decide",
        "dev_exception_campaign",
        &id,
        None,
        Some(val.clone()),
    )
    .await
    {
        return *r;
    }
    ok(val)
}

// ----- E17 Developer Workstations Evidence -----------------------------------

async fn get_e17_evidence(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, "compliance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let now = state.now_secs();
    let as_of = match q.get("as_of").map(|v| v.parse::<i64>()) {
        None => now,
        Some(Ok(ts)) => ts,
        Some(Err(_)) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "`as_of` must be Unix seconds",
            );
        }
    };
    let period_to = match q.get("to").map(|v| v.parse::<i64>()) {
        None => as_of,
        Some(Ok(ts)) => ts,
        Some(Err(_)) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "`to` must be Unix seconds",
            );
        }
    };
    let period_from = match q.get("from").map(|v| v.parse::<i64>()) {
        None => period_to.saturating_sub(365 * SECS_PER_DAY),
        Some(Ok(ts)) => ts,
        Some(Err(_)) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "`from` must be Unix seconds",
            );
        }
    };
    if period_from > period_to {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "`from` must not be after `to`",
        );
    }

    let input = snapshot_from_state(
        &state,
        &principal.acting_tenant,
        period_from,
        period_to,
        as_of,
    );
    let section = generate_developer_workstations_evidence(&input);
    ok(to_json(&section))
}

async fn generate_e17_evidence(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, "compliance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut input: DevEvidenceInput = match decode_json_body(&body) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    if input.period_from > input.period_to {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "`period_from` must not be after `period_to`",
        );
    }
    input.tenant_id = principal.acting_tenant;
    let section = generate_developer_workstations_evidence(&input);
    ok(to_json(&section))
}
