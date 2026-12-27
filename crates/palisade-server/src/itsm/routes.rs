//! ITSM integration API (#203).
//!
//! - `GET`, `POST /api/v1/integrations/itsm/connectors`: list and create.
//!   The body is a definition as JSON, or `{"yaml": "..."}`.
//! - `GET`, `PUT`, `DELETE /api/v1/integrations/itsm/connectors/{id}`.
//! - `GET /api/v1/integrations/itsm/examples`: the shipped examples.
//! - `POST /api/v1/integrations/itsm/validate`: validate a definition
//!   without saving it.
//! - `POST /api/v1/integrations/itsm/connectors/{id}/test`: a dry run that
//!   renders every request against sample data (and optionally extracts
//!   from a sample response) without sending anything.
//! - `POST /api/v1/integrations/itsm/connectors/{id}/tickets`: run a
//!   trigger (create or update a ticket) for a Palisade object.
//! - `POST /api/v1/integrations/itsm/connectors/{id}/poll`: poll now and
//!   apply any ticket decisions to approval requests.
//! - `POST /api/v1/integrations/itsm/connectors/{id}/inbound`: a signed
//!   callback from the ITSM. It authenticates with the connector's HMAC
//!   signature, not a Palisade credential; the tenant is named by the
//!   `tenant` query parameter.
//! - `GET /api/v1/integrations/itsm/links`: ticket links with their sync
//!   state (`?failed=true` lists only failed syncs).
//! - `GET`, `PUT /api/v1/integrations/itsm/settings`: `require_ticket`,
//!   the reference connector, offline fallback and the post-request URL.
//! - `POST /api/v1/integrations/itsm/references/validate`: check a ticket
//!   reference for a change that may require one.
//! - `POST /api/v1/integrations/itsm/post-request-url`: render the tray's
//!   post-request URL for a request.
//!
//! Reads need `integration.view`; changes need `integration.manage`.
//! Every change is audited.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::approvals::governance::{
    ApproverIdentity, DualControlContext, evaluate_dual_control_triggers,
};
use palisade_proto::approvals::{
    ActorType, ApprovalMethod, ApprovalRequest, ApprovalScope, DecidedVia, DualControlTrigger,
    ReputationAdvisory, RequestStatus, RequestType, Resolution, TransitionActor,
    TransitionPermission,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::connector::{
    GrantScope, ItsmConnector, MappedState, TicketContext, TriggerKind, definition_view,
    parse_definition,
};
use super::engine::{EffectiveGrant, ItsmError, ObjectKind, PollReport, TicketDecision, link_view};
use super::examples::EXAMPLES;
use super::validation::{
    ItsmSettings, PostRequestUrl, PostRequestValues, ReferenceTarget, validate_reference,
};
use crate::approval_channels::gateway::{GatewayError, request_type_permission};
use crate::db::DbError;
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::auth::{AccountStatus, Principal};
use crate::mgmt::rbac::{AuthzDecision, ResourceRef};
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, client_ip_from_headers,
    decode_json_body, parse_query_map, problem_resp, request_id_from_headers,
    user_agent_from_headers,
};

/// The read permission.
pub const VIEW: &str = "integration.view";
/// The write permission.
pub const MANAGE: &str = "integration.manage";
/// The route prefix.
pub const PREFIX: &str = "/api/v1/integrations/itsm";
/// The largest inbound callback body, in bytes.
pub const MAX_INBOUND_BYTES: usize = 256 * 1024;
/// Inbound callbacks accepted per source IP or connector per minute.
pub const INBOUND_RATE_LIMIT_PER_MIN: usize = 60;
/// Authoritative ceiling for time-boxed elevation/audit/JIT approval requests
/// when no exception review horizon is attached (24 hours).
const DEFAULT_ELEVATION_REQUEST_DURATION_SECS: u64 = 86_400;

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/integrations/itsm/connectors",
            get(list).post(create),
        )
        .route(
            "/api/v1/integrations/itsm/connectors/{id}",
            get(read).put(replace).delete(remove),
        )
        .route("/api/v1/integrations/itsm/examples", get(examples))
        .route("/api/v1/integrations/itsm/validate", post(validate))
        .route("/api/v1/integrations/itsm/connectors/{id}/test", post(test))
        .route(
            "/api/v1/integrations/itsm/connectors/{id}/tickets",
            post(trigger),
        )
        .route("/api/v1/integrations/itsm/connectors/{id}/poll", post(poll))
        .route(
            "/api/v1/integrations/itsm/connectors/{id}/inbound",
            post(inbound),
        )
        .route("/api/v1/integrations/itsm/links", get(links))
        .route(
            "/api/v1/integrations/itsm/settings",
            get(read_settings).put(write_settings),
        )
        .route(
            "/api/v1/integrations/itsm/references/validate",
            post(validate_ref),
        )
        .route(
            "/api/v1/integrations/itsm/post-request-url",
            post(post_request_url),
        )
}

// ---------------------------------------------------------------- helpers

fn not_found(what: &str) -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        what.to_owned(),
    )
}

fn itsm_error(e: ItsmError) -> Response {
    match e {
        ItsmError::NotFound(m) => not_found(&m),
        ItsmError::TicketNotFound => not_found("the ITSM has no such ticket"),
        ItsmError::Invalid(issues) => crate::problem::Problem {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            slug: "validation",
            title: "Validation failed",
            detail: ItsmError::Invalid(issues.clone()).to_string(),
            extensions: serde_json::Map::new(),
        }
        .with_extension("issues", json!(issues))
        .into_response(),
        ItsmError::Conflict(id) => problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            format!("a connector with id `{id}` already exists"),
        ),
        ItsmError::LimitReached(m) => {
            problem_resp(StatusCode::CONFLICT, "limit-reached", "Limit reached", m)
        }
        ItsmError::Unsupported(m) => {
            problem_resp(StatusCode::CONFLICT, "unsupported", "Unsupported", m)
        }
        ItsmError::Unavailable => problem_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "ITSM unavailable",
            "no ITSM network transport is configured on this server",
        ),
        e @ ItsmError::Remote { .. } => problem_resp(
            StatusCode::BAD_GATEWAY,
            "itsm-sync-failed",
            "Ticket sync failed",
            e.to_string(),
        ),
        ItsmError::Signature(m) => problem_resp(
            StatusCode::UNAUTHORIZED,
            "invalid-signature",
            "Invalid signature",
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

async fn audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    id: &str,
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
        "itsm_connector",
        id,
        id,
        None,
        after,
        None,
        None,
    )
    .await
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DefinitionBody {
    Yaml { yaml: String },
    Json(Box<ItsmConnector>),
}

fn decode_definition(body: &[u8]) -> Result<ItsmConnector, Box<Response>> {
    let parsed: DefinitionBody = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            // Re-read as a definition for a precise message.
            let one: ItsmConnector = decode_json_body(body)?;
            return Ok(one);
        }
    };
    match parsed {
        DefinitionBody::Json(def) => Ok(*def),
        DefinitionBody::Yaml { yaml } => parse_definition(&yaml)
            .map_err(|issues| Box::new(itsm_error(ItsmError::Invalid(issues)))),
    }
}

// ----------------------------------------------------------- connectors

async fn list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items: Vec<Value> = state
        .itsm
        .connectors(&principal.acting_tenant)
        .iter()
        .map(|c| definition_view(c.definition()))
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

fn validate_representative_service_user(
    state: &MgmtState,
    principal: &Principal,
    def: &ItsmConnector,
) -> Result<(), Box<Response>> {
    if !def.ticket_driven_approvals {
        return Ok(());
    }
    let Some(rep) = def
        .representative_service_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(Box::new(problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            "representative_service_user is required when ticket_driven_approvals is true",
        )));
    };
    let now = state.now_secs();
    let Some(user) = state
        .auth
        .find_user_in_tenant(&principal.acting_tenant, rep)
    else {
        return Err(Box::new(problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            "representative_service_user must be an existing user of this tenant",
        )));
    };
    if user.status != AccountStatus::Active || user.expires_at_secs.is_some_and(|exp| now >= exp) {
        return Err(Box::new(problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            "representative_service_user must be an active, non-expired user",
        )));
    }
    if user.is_break_glass || user.is_instance_operator {
        return Err(Box::new(problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            "representative_service_user cannot be a break-glass or instance-operator account",
        )));
    }
    let ancestors = state.tenants.ancestors_of(&principal.acting_tenant);
    let target_perms =
        state
            .rbac
            .effective_permissions(&user.id, &principal.acting_tenant, &ancestors, now);
    let over = crate::api_auth::grant_ceiling_violations(target_perms, principal.permissions);
    if !over.is_empty() {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            format!(
                "cannot bind representative_service_user with permissions you do not hold: {}",
                over.join(", ")
            ),
        )));
    }
    Ok(())
}

async fn create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let def = match decode_definition(&body) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    if let Err(r) = validate_representative_service_user(&state, &principal, &def) {
        return *r;
    }
    let id = def.id.clone();
    let view = definition_view(&def);
    if let Err(e) = state.itsm.create_connector(&principal.acting_tenant, def) {
        return itsm_error(e);
    }
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "itsm.connector.created",
        &id,
        Some(view.clone()),
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(view)).into_response()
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
    match state.itsm.connector(&principal.acting_tenant, &id) {
        Some(c) => (StatusCode::OK, axum::Json(definition_view(c.definition()))).into_response(),
        None => not_found("no ITSM connector with that id"),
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
    let def = match decode_definition(&body) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    if let Err(r) = validate_representative_service_user(&state, &principal, &def) {
        return *r;
    }
    let view = definition_view(&def);
    if let Err(e) = state
        .itsm
        .replace_connector(&principal.acting_tenant, &id, def)
    {
        return itsm_error(e);
    }
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "itsm.connector.updated",
        &id,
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
    if let Err(e) = state.itsm.delete_connector(&principal.acting_tenant, &id) {
        return itsm_error(e);
    }
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "itsm.connector.deleted",
        &id,
        None,
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn examples(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    if let Err(r) = auth(&state, &headers, &Method::GET, VIEW).await {
        return *r;
    }
    let items: Vec<Value> = EXAMPLES
        .iter()
        .map(|e| json!({ "id": e.id, "file": e.file, "yaml": e.yaml }))
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn validate(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = auth(&state, &headers, &Method::POST, MANAGE).await {
        return *r;
    }
    let def = match decode_definition(&body) {
        Ok(d) => d,
        Err(r) => return *r,
    };
    match state.itsm.validate(&def) {
        Ok(_) => (
            StatusCode::OK,
            axum::Json(json!({ "valid": true, "issues": [] })),
        )
            .into_response(),
        Err(ItsmError::Invalid(issues)) => (
            StatusCode::OK,
            axum::Json(json!({ "valid": false, "issues": issues })),
        )
            .into_response(),
        Err(e) => itsm_error(e),
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct TestInput {
    context: Option<TicketContext>,
    sample_response: Option<Value>,
}

/// Sample data for dry runs.
fn sample_context() -> TicketContext {
    let mut c = TicketContext {
        object_kind: "approval".to_owned(),
        object_id: "00000000-0000-7000-8000-000000000001".to_owned(),
        request_id: Some("00000000-0000-7000-8000-000000000001".to_owned()),
        request_number: Some("REQ-000001".to_owned()),
        justification: Some("Need the reporting tool for the quarterly close".to_owned()),
        action_type: Some("execute".to_owned()),
        status: Some("pending".to_owned()),
        correlation_id: "pal-sample".to_owned(),
        idempotency_key: "pal-sample".to_owned(),
        console_url: Some("https://palisade.example.com/approvals/REQ-000001".to_owned()),
        ..TicketContext::default()
    };
    c.reason.clone_from(&c.justification);
    c.requestor.name = Some("alex".to_owned());
    c.requestor.email = Some("alex@example.com".to_owned());
    c.computer.hostname = Some("WS-0042".to_owned());
    c.file.name = Some("report-tool.exe".to_owned());
    c.file.path = Some("C:\\Users\\alex\\Downloads\\report-tool.exe".to_owned());
    c.file.sha256 = Some("0".repeat(64));
    c.ticket.id = Some("TICKET-1".to_owned());
    c.decision = Some(super::engine::decision_context(
        "approved",
        Some("approver@example.com".to_owned()),
        Some("2026-01-02T00:00:00Z".to_owned()),
        Some("Approved for one day".to_owned()),
        None,
    ));
    c.comment = Some("Sample comment".to_owned());
    c
}

async fn test(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: TestInput = if body.is_empty() {
        TestInput::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let Some(conn) = state.itsm.connector(&principal.acting_tenant, &id) else {
        return not_found("no ITSM connector with that id");
    };
    let ctx = input.context.unwrap_or_else(sample_context);
    let report = conn.dry_run(
        &principal.acting_tenant,
        &ctx,
        input.sample_response.as_ref(),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "dry_run": true, "report": report })),
    )
        .into_response()
}

// -------------------------------------------------------------- tickets

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerInput {
    trigger: TriggerKind,
    context: TicketContext,
}

async fn trigger(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: TriggerInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if input.context.object_id.trim().is_empty() || input.context.object_id.len() > 128 {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "context.object_id must be 1 to 128 characters",
        );
    }
    let tenant = principal.acting_tenant.clone();
    let mut context = input.context;
    if ObjectKind::for_trigger(input.trigger) == ObjectKind::Approval {
        // Ticket-driven decisions act on this request, so it must exist in
        // the caller's tenant, and its facts come from the store.
        let Some((req, _)) = state.approvals.get_request(&tenant, &context.object_id) else {
            return not_found("approval request not found");
        };
        let default_duration_secs = u64::from(
            state
                .approval_channels
                .config(&tenant)
                .quick_decision
                .expiry_days
                .max(1),
        )
        .saturating_mul(86_400);
        fill_from_approval(&mut context, &req, default_duration_secs);
    }
    let now = state.now_secs();
    let result = state
        .itsm
        .dispatch(&tenant, &id, input.trigger, &context, now)
        .await;
    let (status, body, outcome) = match result {
        Ok(link) => (StatusCode::OK, link_view(&link), AuditOutcome::Success),
        Err(e) => {
            surface_sync_failure(&state, &tenant, &id, &context.object_id, &e);
            let kind = ObjectKind::for_trigger(input.trigger);
            let link = state
                .itsm
                .link(&tenant, &id, kind, &context.object_id)
                .map(|l| link_view(&l));
            if link.is_none() || !matches!(e, ItsmError::Remote { .. }) {
                return itsm_error(e);
            }
            (
                StatusCode::BAD_GATEWAY,
                json!({ "error": e.to_string(), "link": link, "sync_failed": true }),
                AuditOutcome::Failed,
            )
        }
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "itsm.ticket.synced",
        AuditCategory::System,
        outcome,
        AuditSeverity::Info,
        "itsm_connector",
        &id,
        &id,
        None,
        Some(json!({ "trigger": input.trigger, "object_id": context.object_id })),
        None,
        body.get("number")
            .and_then(Value::as_str)
            .map(str::to_owned),
    )
    .await
    {
        return *r;
    }
    if status.is_success() {
        return (status, axum::Json(body)).into_response();
    }
    sync_failed_problem(&body)
}

/// Overwrites the caller's description of an approval request with the
/// stored facts, including authoritative `requested` scope and duration bounds.
fn fill_from_approval(c: &mut TicketContext, req: &ApprovalRequest, default_duration_secs: u64) {
    c.object_kind = "approval".to_owned();
    c.request_id = Some(req.id.clone());
    c.request_number = Some(req.number.clone());
    c.computer.id = Some(req.computer_id.clone());
    c.computer.group_id = Some(req.computer_group_id.clone());
    c.computer.hostname = Some(req.device.hostname.clone());
    c.requestor.name = Some(req.requester.user_sid.clone());
    c.requestor.upn.clone_from(&req.requester.user_upn);
    c.requestor.email.clone_from(&req.requester.email);
    c.requestor
        .display_name
        .clone_from(&req.requester.user_display_name);
    if let Some(f) = &req.file_identity {
        c.file.path = Some(f.path.clone());
        c.file.name = Some(f.file_name.clone());
        c.file.sha256 = Some(f.sha256.clone());
        c.file.publisher.clone_from(&f.signer_cn);
        c.file.product.clone_from(&f.product_name);
        c.file.version.clone_from(&f.file_version);
    } else {
        c.file = Default::default();
    }
    if let Some(p) = &req.process_context {
        c.parent.path.clone_from(&p.parent_path);
    } else {
        c.parent = Default::default();
    }
    c.justification = Some(req.reason.clone());
    c.reason = Some(req.reason.clone());
    c.action_type = Some(req.request_type.as_str().to_owned());
    c.status = Some(req.status.as_str().to_owned());
    c.policy.id = Some(req.policy_id.clone());
    c.policy.version = Some(req.policy_version.to_string());
    let scope = req
        .exception
        .as_ref()
        .map_or(GrantScope::Computer, |ex| match ex.scope {
            ApprovalScope::Computer => GrantScope::Computer,
            ApprovalScope::Computers => GrantScope::Computers,
            ApprovalScope::ComputerGroup => GrantScope::ComputerGroup,
            ApprovalScope::Tenant => GrantScope::Tenant,
            ApprovalScope::Global => GrantScope::Global,
        });
    let duration_secs = if let Some(ex) = &req.exception {
        u64::try_from(
            ex.review_by_unix_secs
                .saturating_sub(req.created_at_unix_secs),
        )
        .unwrap_or(0)
        .max(1)
    } else if matches!(
        req.request_type,
        RequestType::Elevate | RequestType::TemporaryAuditSession | RequestType::JitAdmin
    ) {
        DEFAULT_ELEVATION_REQUEST_DURATION_SECS
    } else {
        default_duration_secs.max(1)
    };
    c.requested.scope = Some(scope);
    c.requested.duration_secs = Some(duration_secs);
}

fn surface_sync_failure(
    state: &MgmtState,
    tenant: &str,
    connector: &str,
    object: &str,
    e: &ItsmError,
) {
    state.publish_live_event(
        tenant,
        "itsm.sync_failed",
        json!({ "connector_id": connector, "object_id": object, "error": e.to_string() }),
    );
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct PollInput {
    force: bool,
}

async fn poll(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: PollInput = if body.is_empty() {
        PollInput::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let tenant = principal.acting_tenant.clone();
    let (report, applied) = match poll_claimed(&state, &tenant, &id, input.force).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return itsm_error(e),
        Err(e) => return crate::mgmt::persist::unavailable(&e),
    };
    if report.failed > 0 {
        surface_sync_failure(
            &state,
            &tenant,
            &id,
            "",
            &ItsmError::Remote {
                message: format!("{} ticket(s) failed to sync", report.failed),
                retryable: true,
            },
        );
    }
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "itsm.connector.polled",
        &id,
        Some(
            json!({ "polled": report.polled, "failed": report.failed, "decisions": applied.len() }),
        ),
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "polled": report.polled,
            "failed": report.failed,
            "skipped": report.skipped,
            "decisions": applied,
        })),
    )
        .into_response()
}

async fn inbound(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw_q): RawQuery,
    body: Bytes,
) -> Response {
    // The callback is authenticated by the connector's HMAC signature;
    // Palisade credentials are not accepted here, so a missing signature
    // is a 401 like any unauthenticated route.
    let q = parse_query_map(raw_q.as_deref());
    let Some(tenant) = q
        .get("tenant")
        .filter(|t| !t.is_empty() && t.len() <= 64)
        .cloned()
    else {
        return problem_resp(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Unauthenticated",
            "a signed callback must name its tenant",
        );
    };
    if body.len() > MAX_INBOUND_BYTES {
        return problem_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too-large",
            "Payload too large",
            format!("a callback is at most {MAX_INBOUND_BYTES} bytes"),
        );
    }
    let now = state.now_secs();
    for (bucket_key, scope) in [
        (client_ip_from_headers(&headers), "itsm_inbound"),
        (format!("{tenant}:{id}"), "itsm_inbound_connector"),
    ] {
        if let Err(retry) =
            state
                .rate_limiter
                .check_and_record(&bucket_key, scope, INBOUND_RATE_LIMIT_PER_MIN, now)
        {
            let mut res = problem_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited",
                "Too many requests",
                format!("rate limit exceeded; retry after {retry}s"),
            );
            if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
            return res;
        }
    }
    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let outcome = state.itsm.inbound(&tenant, &id, &pairs, &body, now).await;
    let (status, response, audit_outcome, detail) = match outcome {
        Ok(o) => {
            let applied = apply_ticket_decisions(&state, &tenant).await;
            (
                StatusCode::OK,
                json!({ "accepted": true, "link": link_view(&o.link), "decisions": applied }),
                AuditOutcome::Success,
                json!({ "ticket": o.link.external_id, "state": o.link.state }),
            )
        }
        Err(e @ (ItsmError::Signature(_) | ItsmError::NotFound(_) | ItsmError::Unsupported(_))) => {
            // Do not reveal whether the tenant or connector exists, and do
            // not let unauthenticated callers write to the audit chain.
            tracing::info!(connector = %id, error = %e, "ITSM callback rejected");
            return problem_resp(
                StatusCode::UNAUTHORIZED,
                "invalid-signature",
                "Invalid signature",
                "the callback could not be verified",
            );
        }
        // Raised before the signature is checked, so nothing is recorded.
        Err(e @ ItsmError::Unavailable) => return itsm_error(e),
        Err(e) => {
            surface_sync_failure(&state, &tenant, &id, "", &e);
            let detail = json!({ "error": e.to_string() });
            (
                StatusCode::BAD_GATEWAY,
                json!({ "accepted": false, "error": e.to_string(), "sync_failed": true }),
                AuditOutcome::Failed,
                detail,
            )
        }
    };
    record_system_audit(
        &state,
        &tenant,
        &id,
        &headers,
        "itsm.inbound.received",
        audit_outcome,
        detail,
    )
    .await;
    if status.is_success() {
        return (status, axum::Json(response)).into_response();
    }
    sync_failed_problem(&response)
}

/// A `502` problem for a failed ticket sync, carrying the details (and
/// the link with its `sync_error`) as extensions.
fn sync_failed_problem(body: &Value) -> Response {
    let mut p = crate::problem::Problem {
        status: StatusCode::BAD_GATEWAY,
        slug: "itsm-sync-failed",
        title: "Ticket sync failed",
        detail: body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("the ITSM request failed")
            .to_owned(),
        extensions: serde_json::Map::new(),
    };
    if let Value::Object(m) = body {
        for (k, v) in m {
            if k != "error" {
                p = p.with_extension(k, v.clone());
            }
        }
    }
    p.into_response()
}

async fn record_system_audit(
    state: &MgmtState,
    tenant: &str,
    connector: &str,
    headers: &HeaderMap,
    action: &str,
    outcome: AuditOutcome,
    detail: Value,
) {
    let Ok(tenant_id) = tenant.parse() else {
        return;
    };
    let rec = NewAuditRecord {
        tenant_id,
        on_behalf_of_tenant: None,
        actor_id: format!("itsm:{connector}"),
        actor_kind: ActorKind::ServiceAccount,
        actor_display: format!("ITSM connector {connector}"),
        auth_method: AuthMethod::Token,
        session_id: None,
        source_ip: client_ip_from_headers(headers),
        user_agent: user_agent_from_headers(headers),
        channel: AuditChannel::Api,
        action: action.to_owned(),
        category: AuditCategory::Approval,
        outcome,
        severity: if outcome == AuditOutcome::Success {
            AuditSeverity::Info
        } else {
            AuditSeverity::Warning
        },
        target_type: "itsm_connector".to_owned(),
        target_id: connector.to_owned(),
        target_display: connector.to_owned(),
        before: None,
        after: Some(detail),
        reason: None,
        ticket_ref: None,
        request_id: request_id_from_headers(headers),
        correlation_id: None,
    };
    if let Err(e) = state.record_audit(rec).await {
        tracing::warn!(error = %e, "ITSM audit record failed");
    }
}

/// Why a ticket decision was not applied.
struct Refusal {
    reason: String,
    /// The request cannot be decided any more. Everything else can be
    /// repaired in Palisade or in the ticket, so the decision is tried again.
    for_good: bool,
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Self {
            reason,
            for_good: false,
        }
    }
}

/// Applies pending ticket decisions to approval requests. The
/// representative service user is the approver of record and the ticket
/// approver is recorded next to it. Separation of duties and dual control
/// still apply: a ticket approved by the requester, or one that would need a
/// second approver, is refused. A refusal that lasts is audited once.
pub async fn apply_ticket_decisions(state: &MgmtState, tenant: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for d in state.itsm.take_decisions(tenant) {
        let result = apply_one(state, tenant, &d);
        let now = state.now_secs();
        let (entry, record) = match result {
            Ok((status, number)) => {
                state
                    .itsm
                    .mark_decision_applied(tenant, &d.connector_id, &d.request_id, None, now);
                state.publish_live_event(
                    tenant,
                    "approval.updated",
                    json!({ "id": d.request_id, "number": number, "status": status, "decided_via": "itsm" }),
                );
                let entry = json!({ "request_id": d.request_id, "applied": true, "status": status, "decision": d });
                (entry, true)
            }
            Err(Refusal { reason, for_good }) => {
                let record = if for_good {
                    state.itsm.mark_decision_applied(
                        tenant,
                        &d.connector_id,
                        &d.request_id,
                        Some(reason.clone()),
                        now,
                    );
                    true
                } else {
                    state.itsm.refuse_decision(tenant, &d, &reason, now)
                };
                let entry = json!({ "request_id": d.request_id, "applied": false, "error": reason, "decision": d });
                (entry, record)
            }
        };
        if record {
            record_system_audit(
                state,
                tenant,
                &d.connector_id,
                &HeaderMap::new(),
                "approval.itsm_decided",
                if entry["applied"] == true {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failed
                },
                entry.clone(),
            )
            .await;
        }
        out.push(entry);
    }
    out
}

/// What makes this approval need a second, distinct approver. A ticket is
/// one decision by a service user, so it can be neither the only approval
/// nor the second one, which must come from a person.
fn dual_control_triggers(
    state: &MgmtState,
    req: &ApprovalRequest,
    grant: Option<EffectiveGrant>,
) -> Vec<DualControlTrigger> {
    let cfg = state.approval_channels.config(&req.tenant_id);
    let duration_secs = grant.and_then(|g| g.duration_secs);
    let ctx = DualControlContext {
        request_type: req.request_type,
        method: if duration_secs.is_some() {
            ApprovalMethod::ElevationGrant
        } else {
            ApprovalMethod::Hash
        },
        scope: match grant.map_or(GrantScope::Computer, |g| g.scope) {
            GrantScope::Computer => ApprovalScope::Computer,
            GrantScope::Computers => ApprovalScope::Computers,
            GrantScope::ComputerGroup => ApprovalScope::ComputerGroup,
            GrantScope::Tenant => ApprovalScope::Tenant,
            GrantScope::Global => ApprovalScope::Global,
        },
        duration_secs,
        reputation: ReputationAdvisory::Unknown,
        file_signed: req.file_identity.as_ref().is_some_and(|f| f.is_signed),
        target_group_sensitive: cfg.sensitive_group_ids.contains(&req.computer_group_id),
    };
    let triggers = evaluate_dual_control_triggers(&cfg.dual_control, &ctx);
    if !triggers.is_empty() {
        return triggers;
    }
    // A narrower ticket does not stand in for the second approver that a
    // first approval is waiting for.
    state
        .approval_channels
        .dual_control
        .get(&req.id)
        .filter(|d| d.approval_1.is_some() && d.approval_2.is_none())
        .map(|d| d.triggers)
        .unwrap_or_default()
}

fn apply_one(
    state: &MgmtState,
    tenant: &str,
    d: &TicketDecision,
) -> Result<(Value, String), Refusal> {
    let now = state.now_secs();
    let for_good = |reason: String| Refusal {
        reason,
        for_good: true,
    };
    let (req, _) = state
        .approvals
        .get_request(tenant, &d.request_id)
        .ok_or_else(|| for_good("approval request not found".to_owned()))?;
    if !req.status.is_open() {
        return Err(for_good(format!(
            "the request is already decided (status {})",
            req.status.as_str()
        )));
    }
    let user = state
        .auth
        .find_user_in_tenant(tenant, &d.approver_of_record)
        .filter(|u| {
            u.status == AccountStatus::Active
                && u.expires_at_secs.is_none_or(|exp| now < exp)
                && !u.is_break_glass
                && !u.is_instance_operator
        })
        .ok_or_else(|| {
            format!(
                "representative service user `{}` is not an active non-break-glass user in this tenant",
                d.approver_of_record
            )
        })?;

    let mut required_rbac: Vec<&'static str> = Vec::new();
    let (to, resolution, permission) = match d.outcome {
        MappedState::Approved => {
            let scope = d.grant.map_or(GrantScope::Computer, |g| g.scope);
            required_rbac.push(match scope {
                GrantScope::Computer | GrantScope::Computers => "approval.approve_computer",
                GrantScope::ComputerGroup => "approval.approve_group",
                GrantScope::Tenant | GrantScope::Global => "approval.approve_tenant",
            });
            required_rbac.extend(request_type_permission(req.request_type));
            (
                RequestStatus::Approved,
                Some(if d.grant.is_some_and(|g| g.duration_secs.is_some()) {
                    Resolution::ElevationGrant
                } else {
                    Resolution::RuleHash
                }),
                TransitionPermission::Approve,
            )
        }
        MappedState::Denied => {
            required_rbac.push("approval.reject");
            (
                RequestStatus::Rejected,
                Some(Resolution::PolicyWorkingAsIntended),
                TransitionPermission::Reject,
            )
        }
        MappedState::Cancelled => {
            required_rbac.push("approval.reject");
            (RequestStatus::Ignored, None, TransitionPermission::Ignore)
        }
        MappedState::Pending => return Err("the ticket has not decided".to_owned().into()),
    };
    if req.status == RequestStatus::Escalated {
        required_rbac.push("approval.approve_escalation");
    }

    let resource = ResourceRef {
        tenant_id: req.tenant_id.clone(),
        group_id: Some(req.computer_group_id.clone()),
        ..ResourceRef::default()
    };
    let ancestors = state.tenants.ancestors_of(&req.tenant_id);
    for perm_name in &required_rbac {
        match state
            .rbac
            .authorize(&user.id, perm_name, &resource, &ancestors, now)
        {
            AuthzDecision::Allowed { .. } => {}
            AuthzDecision::DeniedMissingPermission { .. } | AuthzDecision::DeniedOutOfScope => {
                return Err(format!(
                    "representative service user `{}` lacks required permission `{perm_name}`",
                    user.username
                )
                .into());
            }
        }
    }
    if d.outcome == MappedState::Approved {
        if d.ticket_approver
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            return Err(
                "ticket approver identity is missing; separation of duties cannot be verified"
                    .to_owned()
                    .into(),
            );
        }
        let triggers = dual_control_triggers(state, &req, d.grant);
        if !triggers.is_empty() {
            return Err(GatewayError::DualControlRequired(triggers)
                .to_string()
                .into());
        }
    }

    let mut permissions: std::collections::BTreeSet<TransitionPermission> =
        [permission].into_iter().collect();
    if req.status == RequestStatus::Escalated {
        permissions.insert(TransitionPermission::ApproveEscalated);
    }

    let approver = ApproverIdentity {
        actor_id: d.approver_of_record.clone(),
        actor_type: Some(ActorType::Channel),
        user_sid: Some(user.username),
        user_upn: d.ticket_approver.clone(),
        email: d.ticket_approver.clone().filter(|a| a.contains('@')),
        roles: std::collections::BTreeSet::new(),
        token_scopes: std::collections::BTreeSet::new(),
    };
    let actor = TransitionActor {
        actor_type: ActorType::Channel,
        actor_id: d.approver_of_record.clone(),
        channel: DecidedVia::Itsm,
        permissions,
    };
    let ticket = d.ticket_number.as_deref().unwrap_or(&d.ticket_id);
    let comment = format!(
        "Decided in ticket {ticket} by {} (approver of record {}){}",
        d.ticket_approver
            .as_deref()
            .unwrap_or("an unknown approver"),
        d.approver_of_record,
        d.grant.map_or_else(String::new, |g| format!(
            "; grant scope {:?}, duration {}",
            g.scope,
            g.duration_secs
                .map_or_else(|| "permanent".to_owned(), |s| format!("{s}s"))
        )),
    );
    let ev_id = state.try_next_id().map_err(str::to_owned)?.to_string();
    let (updated, _) = state
        .approvals
        .apply_transition(
            tenant,
            &d.request_id,
            &approver,
            &actor,
            to,
            // Bind to the snapshot the checks ran on.
            Some(req.revision),
            resolution,
            None,
            Some(comment),
            ev_id,
            now,
            true,
        )
        .map_err(|e| format!("{e:?}"))?;
    Ok((json!(updated.status), updated.number))
}

// ------------------------------------------------------------ links

async fn links(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let failed = q.get("failed").is_some_and(|v| v == "true");
    let items: Vec<Value> = state
        .itsm
        .links(&principal.acting_tenant, failed)
        .iter()
        .map(link_view)
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

// ---------------------------------------------------------- settings

async fn read_settings(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match auth(&state, &headers, &Method::GET, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    (
        StatusCode::OK,
        axum::Json(state.itsm.settings(&principal.acting_tenant)),
    )
        .into_response()
}

async fn write_settings(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::PUT, MANAGE).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: ItsmSettings = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(e) = state
        .itsm
        .set_settings(&principal.acting_tenant, input.clone())
    {
        return itsm_error(e);
    }
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "itsm.settings.updated",
        "settings",
        Some(json!(input)),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(input)).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceInput {
    target: ReferenceTarget,
    #[serde(default)]
    reference: Option<String>,
}

async fn validate_ref(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: ReferenceInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let check = check_reference(
        &state,
        &principal.acting_tenant,
        input.target,
        input.reference.as_deref(),
    )
    .await;
    if check.accepted {
        return (StatusCode::OK, axum::Json(check)).into_response();
    }
    crate::problem::Problem {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        slug: "ticket-reference-rejected",
        title: "Ticket reference rejected",
        detail: check
            .reason
            .clone()
            .unwrap_or_else(|| "the ticket reference was not accepted".to_owned()),
        extensions: serde_json::Map::new(),
    }
    .with_extension("check", json!(check))
    .into_response()
}

/// Checks a ticket reference for `target` against the tenant's settings
/// and reference connector. Other modules call this before accepting a
/// change that may require a ticket.
pub async fn check_reference(
    state: &MgmtState,
    tenant: &str,
    target: ReferenceTarget,
    reference: Option<&str>,
) -> super::validation::ReferenceCheck {
    let settings = state.itsm.settings(tenant);
    let conn = settings
        .reference_connector
        .as_deref()
        .and_then(|id| state.itsm.connector(tenant, id));
    let reference = reference.map(str::trim).filter(|r| !r.is_empty());
    let lookup = match (&conn, reference) {
        (Some(c), Some(r)) => match super::validation::normalise_reference(r) {
            Ok(norm) => Some(
                state
                    .itsm
                    .lookup_reference(tenant, &c.definition().id, &norm, state.now_secs())
                    .await,
            ),
            Err(_) => None,
        },
        _ => None,
    };
    validate_reference(&settings, target, reference, conn.as_ref(), lookup)
}

async fn post_request_url(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match auth(&state, &headers, &Method::POST, VIEW).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let values: PostRequestValues = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(template) = state
        .itsm
        .settings(&principal.acting_tenant)
        .post_request_url
    else {
        return not_found("no post-request URL is configured for this tenant");
    };
    let url = match PostRequestUrl::compile(&template).and_then(|t| t.render(&values)) {
        Ok(u) => u,
        Err(e) => {
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Validation failed",
                e,
            );
        }
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "itsm.post_request.opened",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "approval_request",
        &values.request_id,
        &values.request_id,
        None,
        Some(json!({ "hostname": values.hostname, "filename": values.filename, "action_type": values.action_type })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(json!({ "url": url }))).into_response()
}

/// Polls a connector while no other server does, then saves what the tickets
/// said and applies their decisions, together. Returns the report and the
/// decisions applied.
async fn poll_claimed(
    state: &MgmtState,
    tenant: &str,
    connector: &str,
    force: bool,
) -> Result<Result<(PollReport, Vec<Value>), ItsmError>, DbError> {
    let now = state.now_secs();
    let holder = state.try_next_id().map_err(|e| DbError(e.to_owned()))?;
    let holder = holder.to_string();
    let itsm = &state.itsm;
    let claimed = state
        .change(async { Ok(itsm.claim_poll(tenant, connector, &holder, now)) })
        .await?;
    if !claimed {
        let missing = || ItsmError::NotFound(format!("connector `{connector}`"));
        return Ok(itsm
            .connector(tenant, connector)
            .ok_or_else(missing)
            .map(|_| {
                let skipped = PollReport {
                    skipped: true,
                    ..PollReport::default()
                };
                (skipped, Vec::new())
            }));
    }
    // Without the lock: the ticketing tool may be slow.
    let report = itsm.poll(tenant, connector, now, force).await;
    let applied = state
        .change(async {
            itsm.release_poll(tenant, connector, &holder);
            Ok(apply_ticket_decisions(state, tenant).await)
        })
        .await?;
    Ok(report.map(|r| (r, applied)))
}

/// The ticket polling job: every `tick`, polls each tenant's enabled
/// connectors whose links are due (each link is read at most once per
/// connector poll interval, and only one poll per connector runs at a
/// time, on whichever server claims it) and applies ticket decisions. A connector's first poll waits a
/// jitter of up to one interval, derived from its id, so connectors do not
/// poll in lockstep.
pub async fn run_poller(state: MgmtState, tick: std::time::Duration) {
    let mut timer = tokio::time::interval(tick);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let started = state.now_secs();
    loop {
        timer.tick().await;
        let now = state.now_secs();
        for tenant in state.itsm.tenant_ids() {
            for conn in state.itsm.connectors(&tenant) {
                let def = conn.definition();
                if !def.enabled {
                    continue;
                }
                let jitter = poll_jitter_secs(&tenant, &def.id, def.poll_interval_secs);
                if now - started < jitter {
                    continue;
                }
                if !state.itsm.poll_due(&tenant, &def.id, now) {
                    continue;
                }
                let polled = match poll_claimed(&state, &tenant, &def.id, false).await {
                    Ok(polled) => polled,
                    Err(e) => {
                        tracing::warn!(connector = %def.id, error = %e, "ITSM poll was not saved");
                        continue;
                    }
                };
                match polled {
                    Ok((r, _)) if r.failed > 0 => surface_sync_failure(
                        &state,
                        &tenant,
                        &def.id,
                        "",
                        &ItsmError::Remote {
                            message: format!("{} ticket(s) failed to sync", r.failed),
                            retryable: true,
                        },
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(connector = %def.id, error = %e, "ITSM poll failed"),
                }
            }
            // Left over when a server stopped before it applied them.
            if state.itsm.has_decisions(&tenant) {
                let applied = state.change(async {
                    apply_ticket_decisions(&state, &tenant).await;
                    Ok(())
                });
                if let Err(e) = applied.await {
                    tracing::warn!(error = %e, "ticket decisions were not applied; retrying");
                }
            }
        }
    }
}

/// A stable jitter in `0..interval` seconds for a connector.
#[must_use]
pub fn poll_jitter_secs(tenant: &str, connector: &str, interval: u64) -> i64 {
    use sha2::Digest as _;
    let d = sha2::Sha256::digest(format!("{tenant}\u{1f}{connector}").as_bytes());
    let n = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
    i64::try_from(n % interval.max(1)).unwrap_or(0)
}
