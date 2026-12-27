//! REST API routes for developer device profiles and audited developer mode (#163).
//!
//! Mounted under `/api/v1/dev-mode/*`, reusing existing RBAC permissions from
//! `PERMISSION_CATALOGUE`:
//! - `policy.view`
//! - `elevation.view`
//! - `elevation.approve`
//! - `elevation.manage_policy`

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use palisade_policy::dev_mode::{
    DevModeEndReason, DevModeError, DevModeState, DeveloperProfile, DeviceContext, DeviceRiskLevel,
    EntryMethod, RenewalRequest, check_device_guard,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::store::{
    DevAllowTelemetryInput, DevModeHistoryFilter, DevModeRequestInput, DevModeStatusFilter,
    DevModeStoreError,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity, AuthMethod};
use crate::mgmt::auth::{DEFAULT_STEP_UP_WINDOW_SECS, Principal};
use crate::mgmt::groups::ManagedComputer;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, next_id_or_500,
    parse_query_map, problem_resp,
};

/// Permission to read developer profiles.
pub const POLICY_VIEW: &str = "policy.view";
/// Permission to view developer mode status, history, and top binaries.
pub const ELEVATION_VIEW: &str = "elevation.view";
/// Permission to request, approve, renew, or end developer mode sessions.
pub const ELEVATION_APPROVE: &str = "elevation.approve";
/// Permission to manage developer profiles, suspend sessions on risk, and ingest telemetry.
pub const ELEVATION_MANAGE_POLICY: &str = "elevation.manage_policy";

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

const fn perm_step_up(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: true,
    }
}

/// Derives MFA verification strictly server-side from the authenticated
/// principal's authentication method and recent step-up window, never trusting
/// client-supplied JSON claims.
fn principal_mfa_verified(principal: &Principal, now_secs: i64) -> bool {
    matches!(
        principal.auth_method,
        AuthMethod::PasswordTotp | AuthMethod::Passkey
    ) && principal.has_recent_step_up(now_secs, DEFAULT_STEP_UP_WINDOW_SECS)
}

fn push_unique_ci(list: &mut Vec<String>, value: &str) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    if !list
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(trimmed))
    {
        list.push(trimmed.to_owned());
    }
}

fn lookup_inventory_computer(
    state: &MgmtState,
    tenant_id: &str,
    device_id: &str,
    hostname: Option<&str>,
) -> Option<ManagedComputer> {
    if let Some(comp) = state.groups.get_computer(tenant_id, device_id) {
        return Some(comp);
    }
    let host = hostname.map(str::trim).filter(|h| !h.is_empty())?;
    state
        .groups
        .list_computers(tenant_id)
        .into_iter()
        .find(|c| c.hostname.eq_ignore_ascii_case(host))
}

fn merge_inventory_into_device(
    comp: &ManagedComputer,
    device: &mut DeviceContext,
    device_risk: &mut DeviceRiskLevel,
) {
    if !comp.hostname.trim().is_empty() {
        device.hostname = comp.hostname.clone();
    }
    for tag in &comp.tags {
        push_unique_ci(&mut device.device_tags, tag);
    }
    let mtype: String = comp
        .machine_type
        .trim()
        .chars()
        .map(|c| match c {
            '-' | ' ' => '_',
            other => other.to_ascii_lowercase(),
        })
        .collect();
    match mtype.as_str() {
        "server" | "dc" | "domain_controller" => {
            push_unique_ci(&mut device.device_tags, "server");
        }
        "kiosk" => {
            push_unique_ci(&mut device.device_tags, "kiosk");
        }
        "paw" | "privileged_access_workstation" => {
            push_unique_ci(&mut device.device_tags, "privileged_access_workstation");
        }
        _ => {}
    }
    if comp.os_edition.to_ascii_lowercase().contains("server") {
        push_unique_ci(&mut device.device_tags, "server");
    }
    if comp.disabled || comp.device.as_ref().is_some_and(|d| d.quarantined) {
        *device_risk = (*device_risk).max(DeviceRiskLevel::High);
    }
}

/// Cross-checks and populates device attributes from `state.groups` inventory
/// so omitting forbidden tags (`server`, `dc`, `kiosk`, `paw`) or quarantine
/// state in the request body cannot bypass hard device guards or risk checks.
fn enrich_device_from_inventory(
    state: &MgmtState,
    tenant_id: &str,
    device: &mut DeviceContext,
    device_risk: &mut DeviceRiskLevel,
) {
    if let Some(comp) =
        lookup_inventory_computer(state, tenant_id, &device.device_id, Some(&device.hostname))
    {
        merge_inventory_into_device(&comp, device, device_risk);
    }
}

/// Builds the `/api/v1/dev-mode/*` sub-router mounted into [`crate::mgmt::routes::router`].
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/api/v1/dev-mode/profiles", get(list_profiles))
        .route("/api/v1/dev-mode/profiles/{id}", put(upsert_profile))
        .route("/api/v1/dev-mode/status", get(get_status))
        .route("/api/v1/dev-mode/request", post(request_dev_mode))
        .route(
            "/api/v1/dev-mode/sessions/{id}/approve",
            post(approve_dev_mode),
        )
        .route("/api/v1/dev-mode/sessions/{id}/renew", post(renew_dev_mode))
        .route("/api/v1/dev-mode/sessions/{id}/end", post(end_dev_mode))
        .route(
            "/api/v1/dev-mode/sessions/{id}/suspend",
            post(suspend_dev_mode),
        )
        .route("/api/v1/dev-mode/history", get(get_history))
        .route("/api/v1/dev-mode/top-binaries", get(get_top_binaries))
        .route("/api/v1/dev-mode/allow-events", post(record_allow_event))
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    p: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(p), None).await
}

struct AuditActor<'a> {
    state: &'a MgmtState,
    principal: &'a Principal,
    headers: &'a HeaderMap,
}

async fn record_audit(
    actor: AuditActor<'_>,
    action: &str,
    severity: AuditSeverity,
    resource_type: &str,
    resource_id: &str,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        actor.state,
        actor.principal,
        actor.headers,
        action,
        AuditCategory::Policy,
        AuditOutcome::Success,
        severity,
        resource_type,
        resource_id,
        resource_id,
        None,
        after,
        None,
        None,
    )
    .await
}

fn store_error_resp(err: DevModeStoreError) -> Response {
    match err {
        DevModeStoreError::ProfileNotFound(id) => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Developer profile not found",
            format!("no developer profile with id '{id}'"),
        ),
        DevModeStoreError::SessionNotFound(id) => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Developer mode session not found",
            format!("no developer mode session with id '{id}'"),
        ),
        DevModeStoreError::ProfileLintFailed(report) => {
            let detail = format!(
                "developer profile '{}' failed lint validation with {} error(s)",
                report.profile_id,
                report.errors().count()
            );
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                axum::Json(json!({
                    "type": "https://palisade.invalid/problems/profile-lint-failed",
                    "title": "Developer profile lint failed",
                    "status": 422,
                    "detail": detail,
                    "lint": report,
                })),
            )
                .into_response()
        }
        DevModeStoreError::ActiveSessionExists { .. } => problem_resp(
            StatusCode::CONFLICT,
            "active-session-exists",
            "Active developer mode session exists",
            err.to_string(),
        ),
        DevModeStoreError::SelfApprovalNotAllowed => problem_resp(
            StatusCode::FORBIDDEN,
            "self-approval-not-allowed",
            "Self-approval not allowed",
            err.to_string(),
        ),
        DevModeStoreError::InvalidField(msg) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            msg,
        ),
        DevModeStoreError::Policy(policy_err) => match policy_err {
            DevModeError::ForbiddenDeviceTag(_) => problem_resp(
                StatusCode::FORBIDDEN,
                "forbidden-device-tag",
                "Developer mode forbidden on device",
                policy_err.to_string(),
            ),
            DevModeError::ProfileNotEligible { .. } => problem_resp(
                StatusCode::FORBIDDEN,
                "profile-not-eligible",
                "Not eligible for developer profile",
                policy_err.to_string(),
            ),
            DevModeError::DeviceRiskTooHigh(_) => problem_resp(
                StatusCode::FORBIDDEN,
                "device-risk-too-high",
                "Device risk prevents developer mode",
                policy_err.to_string(),
            ),
            DevModeError::InvalidTransition { .. } => problem_resp(
                StatusCode::CONFLICT,
                "invalid-transition",
                "Invalid developer mode state transition",
                policy_err.to_string(),
            ),
            DevModeError::SessionExpired => problem_resp(
                StatusCode::CONFLICT,
                "session-expired",
                "Developer mode session expired",
                policy_err.to_string(),
            ),
            DevModeError::RenewalLimitExceeded { .. } => problem_resp(
                StatusCode::CONFLICT,
                "renewal-limit-exceeded",
                "Developer mode renewal limit exceeded",
                policy_err.to_string(),
            ),
            DevModeError::ReapprovalRequired => problem_resp(
                StatusCode::FORBIDDEN,
                "reapproval-required",
                "Approver sign-off required",
                policy_err.to_string(),
            ),
            DevModeError::EmptyJustification
            | DevModeError::JustificationNotFresh
            | DevModeError::MfaRequired
            | DevModeError::TicketRequired
            | DevModeError::DurationOutOfRange { .. }
            | DevModeError::CumulativeDurationExceeded { .. }
            | DevModeError::OutsideScheduledWindow => problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Developer mode request rejected",
                policy_err.to_string(),
            ),
        },
    }
}

#[derive(Deserialize)]
struct ApproveBody {
    #[serde(default)]
    duration_secs: Option<u64>,
}

#[derive(Deserialize)]
struct RenewBody {
    justification: String,
    /// Accepted for wire compatibility but ignored; MFA state is always
    /// derived server-side from the authenticated principal.
    #[serde(default)]
    #[allow(dead_code)]
    mfa_verified: bool,
    #[serde(default)]
    ticket_ref: Option<String>,
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    device_risk: DeviceRiskLevel,
}

#[derive(Deserialize)]
struct EndBody {
    #[serde(default)]
    reason: Option<DevModeEndReason>,
}

#[derive(Deserialize)]
struct SuspendBody {
    #[serde(default = "default_high_risk")]
    risk: DeviceRiskLevel,
}

const fn default_high_risk() -> DeviceRiskLevel {
    DeviceRiskLevel::High
}

async fn list_profiles(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, POLICY_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.dev_mode.list_profiles(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn upsert_profile(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, ELEVATION_MANAGE_POLICY).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut profile: DeveloperProfile = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if profile.id.trim().is_empty() {
        profile.id = id.clone();
    } else if profile.id != id {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Profile id mismatch",
            format!("path id '{id}' does not match body id '{}'", profile.id),
        );
    }
    let previous = state
        .dev_mode
        .get_profile(&principal.acting_tenant, &profile.id);
    let outcome =
        match state
            .dev_mode
            .upsert_profile(&principal.acting_tenant, profile, state.now_secs())
        {
            Ok(v) => v,
            Err(e) => return store_error_resp(e),
        };
    let severity = if outcome.lint.standing_exception {
        AuditSeverity::Warning
    } else {
        AuditSeverity::Info
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "dev_mode.profile.upsert",
        severity,
        "developer_profile",
        &outcome.profile.id,
        serde_json::to_value(&outcome).ok(),
    )
    .await
    {
        state
            .dev_mode
            .restore_profile(&principal.acting_tenant, &outcome.profile.id, previous);
        return *r;
    }
    (StatusCode::OK, axum::Json(outcome)).into_response()
}

async fn get_status(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let state_filter = match q.get("state").map(String::as_str) {
        None | Some("") => None,
        Some(s) => match serde_json::from_value::<DevModeState>(Value::String(s.to_owned())) {
            Ok(st) => Some(st),
            Err(_) => {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Invalid state filter",
                    format!("unknown developer mode state '{s}'"),
                );
            }
        },
    };
    let filter = DevModeStatusFilter {
        user_sid: q.get("user_sid").cloned(),
        device_id: q.get("device_id").cloned(),
        state: state_filter,
    };
    let items = state
        .dev_mode
        .list_status(&principal.acting_tenant, &filter, state.now_secs());
    let active_count = items
        .iter()
        .filter(|i| matches!(i.state, DevModeState::Active | DevModeState::Expiring))
        .count();
    (
        StatusCode::OK,
        axum::Json(json!({
            "total": items.len(),
            "active_count": active_count,
            "items": items,
        })),
    )
        .into_response()
}

async fn request_dev_mode(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut input: DevModeRequestInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    // Derive MFA state strictly server-side and enrich device tags/type/risk
    // from authoritative inventory so client JSON cannot bypass guards.
    input.mfa_verified = principal_mfa_verified(&principal, now);
    enrich_device_from_inventory(
        &state,
        &principal.acting_tenant,
        &mut input.device,
        &mut input.device_risk,
    );
    let session_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let actor_person = state.api_auth.person_behind(&principal.id);
    let (record, events) = match state.dev_mode.request_session_by(
        &principal.acting_tenant,
        session_id,
        Some(actor_person),
        Some(principal.username.clone()),
        input,
        now,
    ) {
        Ok(v) => v,
        Err(e) => return store_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "dev_mode.session.request",
        AuditSeverity::Info,
        "dev_mode_session",
        &record.session_id,
        serde_json::to_value(&record).ok(),
    )
    .await
    {
        state
            .dev_mode
            .remove_session(&principal.acting_tenant, &record.session_id);
        return *r;
    }
    for ev in &events {
        state.publish_live_event(
            &principal.acting_tenant,
            ev.kind.as_event_name(),
            serde_json::to_value(ev).unwrap_or_else(|_| json!({})),
        );
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({ "session": record, "events": events })),
    )
        .into_response()
}

async fn approve_dev_mode(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up(ELEVATION_APPROVE),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: ApproveBody = if body.is_empty() {
        ApproveBody {
            duration_secs: None,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let previous = state.dev_mode.get_session(&principal.acting_tenant, &id);
    let actor_person = state.api_auth.person_behind(&principal.id);
    let (record, ev) = match state.dev_mode.approve_session_with_actor(
        &principal.acting_tenant,
        &id,
        Some(actor_person.as_str()),
        principal.username.clone(),
        req.duration_secs,
        state.now_secs(),
    ) {
        Ok(v) => v,
        Err(e) => return store_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "dev_mode.session.approve",
        AuditSeverity::Info,
        "dev_mode_session",
        &record.session_id,
        serde_json::to_value(&record).ok(),
    )
    .await
    {
        state
            .dev_mode
            .restore_session(&principal.acting_tenant, &id, previous);
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        ev.kind.as_event_name(),
        serde_json::to_value(&ev).unwrap_or_else(|_| json!({})),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "session": record, "event": ev })),
    )
        .into_response()
}

async fn renew_dev_mode(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: RenewBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let previous = state.dev_mode.get_session(&principal.acting_tenant, &id);
    let requires_approval = previous.as_ref().is_some_and(|rec| {
        matches!(rec.session.entry_method, EntryMethod::Approval { .. })
            || state
                .dev_mode
                .get_profile(&principal.acting_tenant, &rec.profile_id)
                .is_some_and(|p| matches!(p.dev_mode.entry, EntryMethod::Approval { .. }))
    });
    let principal = if requires_approval {
        match authorize_request(
            &state,
            &headers,
            &Method::POST,
            perm_step_up(ELEVATION_APPROVE),
            None,
        )
        .await
        {
            Ok(p) => p,
            Err(r) => return *r,
        }
    } else {
        principal
    };
    let mut effective_risk = req.device_risk;
    if let Some(prev_rec) = previous.as_ref()
        && let Some(comp) = lookup_inventory_computer(
            &state,
            &principal.acting_tenant,
            &prev_rec.device_id,
            Some(&prev_rec.hostname),
        )
    {
        let mut dev_ctx = DeviceContext {
            device_id: prev_rec.device_id.clone(),
            hostname: prev_rec.hostname.clone(),
            device_groups: Vec::new(),
            device_tags: Vec::new(),
        };
        merge_inventory_into_device(&comp, &mut dev_ctx, &mut effective_risk);
        if let Err(err) = check_device_guard(&dev_ctx.device_tags) {
            return store_error_resp(DevModeStoreError::Policy(err));
        }
    }
    let actor_person = requires_approval.then(|| state.api_auth.person_behind(&principal.id));
    let actor_username = requires_approval.then_some(principal.username.as_str());
    let (record, ev) = match state.dev_mode.renew_session_with_actor(
        &principal.acting_tenant,
        &id,
        actor_person.as_deref(),
        actor_username,
        effective_risk,
        RenewalRequest {
            justification: req.justification,
            mfa_verified: principal_mfa_verified(&principal, now),
            ticket_ref: req.ticket_ref,
            requested_duration_secs: req.duration_secs,
        },
        now,
    ) {
        Ok(v) => v,
        Err(e) => return store_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "dev_mode.session.renew",
        AuditSeverity::Info,
        "dev_mode_session",
        &record.session_id,
        serde_json::to_value(&record).ok(),
    )
    .await
    {
        state
            .dev_mode
            .restore_session(&principal.acting_tenant, &id, previous);
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        ev.kind.as_event_name(),
        serde_json::to_value(&ev).unwrap_or_else(|_| json!({})),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "session": record, "event": ev })),
    )
        .into_response()
}

async fn end_dev_mode(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_APPROVE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: EndBody = if body.is_empty() {
        EndBody { reason: None }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let reason = req.reason.unwrap_or(DevModeEndReason::AdminEnded);
    let previous = state.dev_mode.get_session(&principal.acting_tenant, &id);
    let (record, ev) = match state.dev_mode.end_session(
        &principal.acting_tenant,
        &id,
        reason,
        Some(principal.username.clone()),
        state.now_secs(),
    ) {
        Ok(v) => v,
        Err(e) => return store_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "dev_mode.session.end",
        AuditSeverity::Info,
        "dev_mode_session",
        &record.session_id,
        serde_json::to_value(&record).ok(),
    )
    .await
    {
        state
            .dev_mode
            .restore_session(&principal.acting_tenant, &id, previous);
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        ev.kind.as_event_name(),
        serde_json::to_value(&ev).unwrap_or_else(|_| json!({})),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "session": record, "event": ev })),
    )
        .into_response()
}

async fn suspend_dev_mode(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_MANAGE_POLICY).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: SuspendBody = if body.is_empty() {
        SuspendBody {
            risk: DeviceRiskLevel::High,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let previous = state.dev_mode.get_session(&principal.acting_tenant, &id);
    let (record, ev) = match state.dev_mode.suspend_session(
        &principal.acting_tenant,
        &id,
        req.risk,
        state.now_secs(),
    ) {
        Ok(v) => v,
        Err(e) => return store_error_resp(e),
    };
    if let Err(r) = record_audit(
        AuditActor {
            state: &state,
            principal: &principal,
            headers: &headers,
        },
        "dev_mode.session.suspend",
        AuditSeverity::Warning,
        "dev_mode_session",
        &record.session_id,
        serde_json::to_value(&record).ok(),
    )
    .await
    {
        state
            .dev_mode
            .restore_session(&principal.acting_tenant, &id, previous);
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        ev.kind.as_event_name(),
        serde_json::to_value(&ev).unwrap_or_else(|_| json!({})),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "session": record, "event": ev })),
    )
        .into_response()
}

async fn get_history(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let limit = q.get("limit").and_then(|v| v.parse::<usize>().ok());
    let filter = DevModeHistoryFilter {
        user_sid: q.get("user_sid").cloned(),
        device_id: q.get("device_id").cloned(),
        limit,
    };
    let items = state
        .dev_mode
        .list_history(&principal.acting_tenant, &filter, state.now_secs());
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn get_top_binaries(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, ELEVATION_VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50);
    let profile_id = q
        .get("profile_id")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let items = state
        .dev_mode
        .top_binaries(&principal.acting_tenant, profile_id, limit);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn record_allow_event(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, ELEVATION_MANAGE_POLICY).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: DevAllowTelemetryInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let summary =
        match state
            .dev_mode
            .record_allow_event(&principal.acting_tenant, input, state.now_secs())
        {
            Ok(v) => v,
            Err(e) => return store_error_resp(e),
        };
    (StatusCode::CREATED, axum::Json(summary)).into_response()
}
