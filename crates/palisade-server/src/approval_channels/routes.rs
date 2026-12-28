//! Approval-channel REST API (#144), under `/api/v1/approvals/channels`.
//!
//! Configuration (`integration.view` / `integration.manage`):
//! - `GET`, `PUT /config`: the tenant's channel configuration.
//! - `GET`, `POST /integrations`, `DELETE /integrations/{id}`: team-chat and
//!   inbound-webhook integrations. The signing secret is returned once.
//! - `POST /integrations/{id}/card`: render a card for a request.
//! - `GET /decisions` (`approval.view`): the channel decision ledger.
//! - `GET /offer/{id}` (`approval.view`): the caller's quick-decision offer.
//!
//! Email links:
//! - `POST /email/{id}/links` (`integration.manage`): issue approve, reject
//!   and open links for one approver (the notifier's call).
//! - `POST /email/inspect`, `POST /email/redeem` (console session): the
//!   confirmation page reads the link without changing anything, then
//!   redeems it with a CSRF-protected POST as the same user.
//!
//! Team chat:
//! - `POST /chat/{id}/callback` (HMAC-signed): button presses and the
//!   "link account" command.
//! - `POST /chat/{id}/link/confirm` (console session): confirm a link code.
//!
//! Mobile web app (`approval.view`, console session):
//! - `GET /mobile/queue?view=pending|escalated|mine|history`.
//! - `POST /mobile/{id}/decide`: quick decision, with recent user
//!   verification when `mobile.require_uv` is on.
//! - `GET`, `POST /push/subscriptions`, `DELETE /push/subscriptions/{id}`.
//!
//! Inbound webhook:
//! - `POST /inbound/{id}` (HMAC-signed, `Idempotency-Key` required).

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use palisade_proto::approvals::ApprovalRequest;
use serde::Deserialize;
use serde_json::{Value, json};

use super::chat_cards::{
    self, CardSummary, ChatCallback, build_card, build_outcome_card, link_account_message,
};
use super::email_links::{LinkError, token_ref};
use super::gateway::{
    AuditActor, ChannelDecisionInput, ChannelMeta, ChannelRequestContext, GatewayError,
    audit_channel_event, channel_offer, decide_via_channel, issue_email_links as issue_links,
    quick_offer,
};
use super::inbound_webhook::{
    self, IDEMPOTENCY_HEADER, IdempotencyClaim, SIGNATURE_HEADER, valid_idempotency_key,
};
use super::pwa_push::{MobileDecisionInput, MobileQueueItem, MobileView, PushSubscriptionInput};
use super::{
    ChannelConfig, ChannelError, ChannelKind, IntegrationInput, IntegrationSpec, sha256_hex,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{ActorKind, AuditCategory, AuditOutcome, AuditSeverity, AuthMethod};
use crate::mgmt::auth::{AccountStatus, Principal};
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, client_ip_from_headers,
    decode_json_body, next_id_or_500, parse_query_map, problem_resp, request_id_from_headers,
    user_agent_from_headers,
};

/// Read permission for channel configuration.
pub const VIEW: &str = "integration.view";
/// Write permission for channel configuration.
pub const MANAGE: &str = "integration.manage";
/// Permission for approver-facing channel routes.
pub const APPROVER: &str = "approval.view";
/// Chat callback timestamp header.
pub const TIMESTAMP_HEADER: &str = "x-palisade-timestamp";
/// Decisions per approver per minute across channels.
const DECISIONS_PER_MIN: usize = 30;
/// Chat callbacks per integration per minute.
const CALLBACKS_PER_MIN: usize = 120;
/// Most items in a mobile queue response.
const MAX_QUEUE_ITEMS: usize = 100;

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
            "/api/v1/approvals/channels/config",
            get(get_config).put(put_config),
        )
        .route(
            "/api/v1/approvals/channels/integrations",
            get(list_integrations).post(create_integration),
        )
        .route(
            "/api/v1/approvals/channels/integrations/{id}",
            delete(delete_integration),
        )
        .route(
            "/api/v1/approvals/channels/integrations/{id}/card",
            post(render_card),
        )
        .route("/api/v1/approvals/channels/decisions", get(list_decisions))
        .route("/api/v1/approvals/channels/offer/{id}", get(get_offer))
        .route(
            "/api/v1/approvals/channels/email/{id}/links",
            post(issue_email_links),
        )
        .route(
            "/api/v1/approvals/channels/email/inspect",
            post(email_inspect),
        )
        .route(
            "/api/v1/approvals/channels/email/redeem",
            post(email_redeem),
        )
        .route(
            "/api/v1/approvals/channels/chat/{id}/callback",
            post(chat_callback),
        )
        .route(
            "/api/v1/approvals/channels/chat/{id}/link/confirm",
            post(chat_link_confirm),
        )
        .route("/api/v1/approvals/channels/mobile/queue", get(mobile_queue))
        .route(
            "/api/v1/approvals/channels/mobile/{id}/decide",
            post(mobile_decide),
        )
        .route(
            "/api/v1/approvals/channels/push/subscriptions",
            get(list_push).post(create_push),
        )
        .route(
            "/api/v1/approvals/channels/push/subscriptions/{id}",
            delete(delete_push),
        )
        .route("/api/v1/approvals/channels/inbound/{id}", post(inbound))
}

// ---------------------------------------------------------------- helpers

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    access: RouteAccess,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, access, None).await
}

/// A console session is required: bearer tokens use the regular approvals
/// API, and a channel decision must be bound to a signed-in person.
fn require_session(p: &Principal) -> Result<(), Box<Response>> {
    if p.is_cookie_auth {
        Ok(())
    } else {
        Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "session-required",
            "Forbidden",
            "this channel requires a console sign-in session",
        )))
    }
}

fn not_found(what: &str) -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        format!("{what} not found"),
    )
}

fn gateway_error(e: &GatewayError) -> Response {
    problem_resp(e.status(), e.slug(), "Decision refused", e.to_string())
}

fn channel_error(e: ChannelError) -> Response {
    match e {
        ChannelError::Invalid(m) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            m,
        ),
        ChannelError::NotFound => not_found("integration"),
        ChannelError::LimitReached => problem_resp(
            StatusCode::CONFLICT,
            "limit-reached",
            "Integration limit reached",
            format!(
                "a tenant may have at most {} approval-channel integrations",
                super::MAX_INTEGRATIONS_PER_TENANT
            ),
        ),
        ChannelError::Internal(m) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            m,
        ),
    }
}

fn too_many(retry: i64) -> Response {
    let mut r = problem_resp(
        StatusCode::TOO_MANY_REQUESTS,
        "rate-limited",
        "Too many requests",
        "approval channel rate limit reached",
    );
    if let Ok(v) = axum::http::HeaderValue::from_str(&retry.to_string()) {
        r.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
    }
    r
}

fn rate_limit(state: &MgmtState, key: &str, class: &str, max: usize) -> Result<(), Box<Response>> {
    state
        .approval_channels
        .limiter
        .check_and_record(key, class, max, state.now_secs())
        .map_err(|retry| Box::new(too_many(retry)))
}

fn principal_ctx(p: &Principal, headers: &HeaderMap) -> ChannelRequestContext {
    ChannelRequestContext {
        source_ip: p.source_ip.clone(),
        user_agent: p.user_agent.clone(),
        request_id: request_id_from_headers(headers),
        auth_method: p.auth_method,
        session_id: p.session_id.clone(),
    }
}

fn signed_ctx(headers: &HeaderMap) -> ChannelRequestContext {
    ChannelRequestContext {
        source_ip: client_ip_from_headers(headers),
        user_agent: user_agent_from_headers(headers),
        request_id: request_id_from_headers(headers),
        auth_method: AuthMethod::Token,
        session_id: None,
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

async fn audit_config(
    state: &MgmtState,
    p: &Principal,
    headers: &HeaderMap,
    action: &str,
    id: &str,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        p,
        headers,
        action,
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "approval_channel",
        id,
        id,
        None,
        after,
        None,
        None,
    )
    .await
}

/// Writes a refusal record (failed-token and forged-signature alerting).
#[allow(clippy::too_many_arguments)]
async fn audit_refusal(
    state: &MgmtState,
    tenant_id: &str,
    actor_id: &str,
    actor_kind: ActorKind,
    ctx: &ChannelRequestContext,
    channel: ChannelKind,
    action: &str,
    target: &str,
    detail: Value,
) {
    let res = audit_channel_event(
        state,
        AuditActor {
            tenant_id,
            actor_id,
            actor_display: actor_id,
            actor_kind,
        },
        ctx,
        channel,
        action,
        AuditOutcome::Denied,
        AuditSeverity::Warning,
        target,
        target,
        detail,
        None,
        None,
    )
    .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, action, "approval channel refusal audit failed");
    }
    tracing::warn!(
        tenant = tenant_id,
        action,
        target,
        "approval channel request refused"
    );
}

fn request_or_404(
    state: &MgmtState,
    tenant_id: &str,
    id: &str,
) -> Result<ApprovalRequest, Box<Response>> {
    state
        .approvals
        .get_request(tenant_id, id)
        .map(|(r, _)| r)
        .ok_or_else(|| Box::new(not_found("approval request")))
}

// ---------------------------------------------------------------- config

async fn get_config(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, perm(VIEW)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let cfg = state.approval_channels.config(&p.acting_tenant);
    (StatusCode::OK, axum::Json(cfg)).into_response()
}

async fn put_config(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match auth(&state, &headers, &Method::PUT, perm(MANAGE)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let cfg: ChannelConfig = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(e) = state
        .approval_channels
        .set_config(&p.acting_tenant, cfg.clone())
    {
        return channel_error(e);
    }
    if let Err(r) = audit_config(
        &state,
        &p,
        &headers,
        "approval_channel.config_updated",
        &p.acting_tenant,
        serde_json::to_value(&cfg).ok(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(cfg)).into_response()
}

async fn list_integrations(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, perm(VIEW)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items: Vec<_> = state
        .approval_channels
        .list_integrations(&p.acting_tenant)
        .iter()
        .map(super::ChannelIntegration::view)
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn create_integration(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, perm(MANAGE)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: IntegrationInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    if let IntegrationSpec::InboundWebhook {
        service_approver_id,
        ..
    } = &input.spec
    {
        let Some(user) = state
            .auth
            .get_user(service_approver_id)
            .filter(|u| u.tenant_id == p.acting_tenant)
        else {
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Validation failed",
                "service_approver_id must be a user of this tenant",
            );
        };
        if user.status != AccountStatus::Active
            || user.expires_at_secs.is_some_and(|exp| now >= exp)
        {
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Validation failed",
                "service_approver_id must be an active, non-expired user",
            );
        }
        if user.is_break_glass || user.is_instance_operator {
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Validation failed",
                "service_approver_id cannot be a break-glass or instance-operator account",
            );
        }
        let ancestors = state.tenants.ancestors_of(&p.acting_tenant);
        let target_perms =
            state
                .rbac
                .effective_permissions(&user.id, &p.acting_tenant, &ancestors, now);
        let over = crate::api_auth::grant_ceiling_violations(target_perms, p.permissions);
        if !over.is_empty() {
            return problem_resp(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                format!(
                    "cannot bind service_approver_id with permissions you do not hold: {}",
                    over.join(", ")
                ),
            );
        }
    }
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let (integration, secret) =
        match state
            .approval_channels
            .create_integration(&p.acting_tenant, id, input, now)
        {
            Ok(v) => v,
            Err(e) => return channel_error(e),
        };
    let view = integration.view();
    if let Err(r) = audit_config(
        &state,
        &p,
        &headers,
        "approval_channel.integration_created",
        &integration.id,
        serde_json::to_value(&view).ok(),
    )
    .await
    {
        return *r;
    }
    let mut out = serde_json::to_value(&view).unwrap_or_else(|_| json!({}));
    out["secret"] = Value::String(secret);
    (StatusCode::CREATED, axum::Json(out)).into_response()
}

async fn delete_integration(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match auth(&state, &headers, &Method::DELETE, perm(MANAGE)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(e) = state
        .approval_channels
        .delete_integration(&p.acting_tenant, &id)
    {
        return channel_error(e);
    }
    if let Err(r) = audit_config(
        &state,
        &p,
        &headers,
        "approval_channel.integration_deleted",
        &id,
        None,
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardInput {
    request_id: String,
}

async fn render_card(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, perm(VIEW)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: CardInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(integration) = state
        .approval_channels
        .tenant_integration(&p.acting_tenant, &id)
    else {
        return not_found("integration");
    };
    let IntegrationSpec::TeamChat {
        card_format,
        notification_only,
    } = integration.spec
    else {
        return problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Conflict",
            "integration is not a team-chat integration",
        );
    };
    let req = match request_or_404(&state, &p.acting_tenant, &input.request_id) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let cfg = state.approval_channels.config(&p.acting_tenant);
    let offer = channel_offer(&state, &cfg, &req, ChannelKind::TeamChat);
    let card = build_card(
        card_format,
        &CardSummary::from_request(&req),
        &offer,
        notification_only,
    );
    (StatusCode::OK, axum::Json(card)).into_response()
}

async fn list_decisions(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, perm(APPROVER)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.approval_channels.decisions(&p.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn get_offer(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> Response {
    let p = match auth(&state, &headers, &Method::GET, perm(APPROVER)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(q.as_deref());
    let channel = match q.get("channel").map(String::as_str) {
        None | Some("mobile_pwa") => ChannelKind::MobilePwa,
        Some("email_link") => ChannelKind::EmailLink,
        Some("team_chat") => ChannelKind::TeamChat,
        Some(_) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "channel must be email_link, mobile_pwa or team_chat",
            );
        }
    };
    let req = match request_or_404(&state, &p.acting_tenant, &id) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let cfg = state.approval_channels.config(&p.acting_tenant);
    let offer = quick_offer(&state, &cfg, &req, &p.id, channel);
    (StatusCode::OK, axum::Json(offer)).into_response()
}

// ---------------------------------------------------------------- email

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueLinksInput {
    approver_id: String,
}

async fn issue_email_links(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, perm(MANAGE)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: IssueLinksInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let req = match request_or_404(&state, &p.acting_tenant, &id) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    match issue_links(&state, &req, &input.approver_id) {
        Ok(links) => {
            if let Err(r) = audit_config(
                &state,
                &p,
                &headers,
                "approval_channel.email_links_issued",
                &req.id,
                Some(json!({
                    "approver_id": input.approver_id,
                    "approve": links.approve_token.is_some(),
                    "reject": links.reject_token.is_some(),
                    "expires_at": links.expires_at,
                })),
            )
            .await
            {
                return *r;
            }
            (StatusCode::CREATED, axum::Json(links)).into_response()
        }
        Err(e) => gateway_error(&e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenInput {
    token: String,
    #[serde(default)]
    comment: Option<String>,
}

const fn link_error_status(e: &LinkError) -> (StatusCode, &'static str) {
    match e {
        LinkError::Invalid => (StatusCode::BAD_REQUEST, "invalid-link"),
        LinkError::Expired | LinkError::AlreadyUsed => (StatusCode::GONE, "link-expired"),
        LinkError::WrongApprover | LinkError::WrongTenant => {
            (StatusCode::FORBIDDEN, "link-approver-mismatch")
        }
        LinkError::MfaTooOld => (StatusCode::FORBIDDEN, "step-up-required"),
        LinkError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal-error"),
    }
}

async fn link_refused(
    state: &MgmtState,
    p: &Principal,
    headers: &HeaderMap,
    token: &str,
    e: &LinkError,
) -> Response {
    audit_refusal(
        state,
        &p.acting_tenant,
        &p.id,
        p.actor_kind,
        &principal_ctx(p, headers),
        ChannelKind::EmailLink,
        "approval.channel.email_link_refused",
        &token_ref(token),
        json!({ "reason": e.to_string() }),
    )
    .await;
    let (status, slug) = link_error_status(e);
    problem_resp(status, slug, "Approval link refused", e.to_string())
}

/// The confirmation page: no state change (safe for link scanners).
async fn email_inspect(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match auth(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_session(&p) {
        return *r;
    }
    let input: TokenInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let claims =
        match state
            .approval_channels
            .email
            .inspect(&input.token, &p.id, &p.acting_tenant, now)
        {
            Ok(c) => c,
            Err(e) => return link_refused(&state, &p, &headers, &input.token, &e).await,
        };
    let req = match request_or_404(&state, &claims.tenant, &claims.request) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let cfg = state.approval_channels.config(&claims.tenant);
    let offer = quick_offer(&state, &cfg, &req, &p.id, ChannelKind::EmailLink);
    (
        StatusCode::OK,
        axum::Json(json!({
            "action": claims.action,
            "expires_at": claims.exp,
            "current": claims.revision == req.revision,
            "request": CardSummary::from_request(&req),
            "offer": offer,
        })),
    )
        .into_response()
}

async fn email_redeem(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    // POST + session cookie: `authorize_request` enforces the CSRF token.
    let p = match auth(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_session(&p) {
        return *r;
    }
    if let Err(r) = rate_limit(&state, &p.id, "approval_channel_decide", DECISIONS_PER_MIN) {
        return *r;
    }
    let input: TokenInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let max_age = state
        .approval_channels
        .config(&p.acting_tenant)
        .email
        .require_mfa_recent_mins
        .map(|m| i64::from(m) * 60);
    let claims = match state.approval_channels.email.redeem(
        &input.token,
        &p.id,
        &p.acting_tenant,
        now.saturating_sub(p.auth_time_secs),
        max_age,
        now,
    ) {
        Ok(c) => c,
        Err(e) => return link_refused(&state, &p, &headers, &input.token, &e).await,
    };
    let decision = ChannelDecisionInput {
        tenant_id: &claims.tenant,
        channel: ChannelKind::EmailLink,
        approver_id: &p.id,
        request_id: &claims.request,
        // Any state change since the email was sent invalidates the link.
        expected_revision: Some(claims.revision),
        outcome: claims.action.outcome(),
        comment: input.comment,
        meta: ChannelMeta {
            token_ref: Some(token_ref(&input.token)),
            ..ChannelMeta::default()
        },
        ctx: principal_ctx(&p, &headers),
    };
    match decide_via_channel(&state, decision).await {
        Ok(rec) => (StatusCode::OK, axum::Json(rec)).into_response(),
        Err(e) => gateway_error(&e),
    }
}

// ---------------------------------------------------------------- chat

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ChatCallbackBody {
    /// The chat user ran "link account".
    LinkStart { chat_user_id: String },
    /// A button press.
    Decision(ChatCallback),
}

#[allow(clippy::too_many_lines)]
async fn chat_callback(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(integration) = state.approval_channels.integration(&id) else {
        return not_found("integration");
    };
    let IntegrationSpec::TeamChat {
        card_format,
        notification_only,
    } = integration.spec
    else {
        return not_found("integration");
    };
    if body.len() > chat_cards::MAX_CALLBACK_BODY_LEN {
        return problem_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload-too-large",
            "Payload too large",
            "chat callback bodies are limited to 64 KiB",
        );
    }
    if let Err(r) = rate_limit(&state, &id, "approval_channel_chat", CALLBACKS_PER_MIN) {
        return *r;
    }
    let ctx = signed_ctx(&headers);
    let now = state.now_secs();
    let ts = header_str(&headers, TIMESTAMP_HEADER).and_then(|t| t.trim().parse::<i64>().ok());
    let sig = header_str(&headers, SIGNATURE_HEADER).unwrap_or_default();
    let verified = match ts {
        Some(ts) => chat_cards::verify_callback(integration.secret(), ts, &body, sig, now)
            .and_then(|canonical| {
                state
                    .approval_channels
                    .chat
                    .accept_once(&id, &canonical, now)
            }),
        None => Err(chat_cards::CallbackError::BadSignature),
    };
    if let Err(e) = verified {
        audit_refusal(
            &state,
            &integration.tenant_id,
            &format!("integration:{id}"),
            ActorKind::ApiClient,
            &ctx,
            ChannelKind::TeamChat,
            "approval.channel.callback_rejected",
            &id,
            json!({ "reason": e.to_string() }),
        )
        .await;
        return problem_resp(
            StatusCode::UNAUTHORIZED,
            "bad-signature",
            "Unauthorized",
            e.to_string(),
        );
    }
    let cb: ChatCallbackBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let cfg = state.approval_channels.config(&integration.tenant_id);
    match cb {
        ChatCallbackBody::LinkStart { chat_user_id } => {
            match state
                .approval_channels
                .chat
                .start_link(&id, &chat_user_id, now)
            {
                Ok(code) => (
                    StatusCode::OK,
                    axum::Json(json!({
                        "response_type": "ephemeral",
                        "text": format!(
                            "Sign in to the Palisade console and confirm link code {code} within 10 minutes."
                        ),
                        "link_code": code,
                        "confirm_path": format!("/api/v1/approvals/channels/chat/{id}/link/confirm"),
                    })),
                )
                    .into_response(),
                Err(m) => problem_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "validation",
                    "Validation failed",
                    m,
                ),
            }
        }
        ChatCallbackBody::Decision(cb) => {
            if notification_only {
                return problem_resp(
                    StatusCode::CONFLICT,
                    "notification-only",
                    "Conflict",
                    "this integration is notification-only; decide in the console",
                );
            }
            let approver = state
                .approval_channels
                .chat
                .linked_user(&id, &cb.chat_user_id)
                .or_else(|| {
                    cfg.chat
                        .trust_email_claim
                        .then(|| {
                            email_match(
                                &state,
                                &integration.tenant_id,
                                cb.chat_user_email.as_deref(),
                            )
                        })
                        .flatten()
                });
            let Some(approver) = approver else {
                audit_refusal(
                    &state,
                    &integration.tenant_id,
                    &format!("chat:{}", cb.chat_user_id),
                    ActorKind::ApiClient,
                    &ctx,
                    ChannelKind::TeamChat,
                    "approval.channel.chat_unlinked",
                    &cb.request_id,
                    json!({ "integration_id": id, "chat_user_id": cb.chat_user_id }),
                )
                .await;
                return (
                    StatusCode::OK,
                    axum::Json(link_account_message(card_format)),
                )
                    .into_response();
            };
            let decision = ChannelDecisionInput {
                tenant_id: &integration.tenant_id,
                channel: ChannelKind::TeamChat,
                approver_id: &approver,
                request_id: &cb.request_id,
                expected_revision: Some(cb.revision),
                outcome: cb.outcome,
                comment: None,
                meta: ChannelMeta {
                    integration_id: Some(id.clone()),
                    message_id: cb.message_id.clone(),
                    chat_user_id: Some(cb.chat_user_id.clone()),
                    ..ChannelMeta::default()
                },
                ctx,
            };
            match decide_via_channel(&state, decision).await {
                Ok(rec) => (
                    StatusCode::OK,
                    axum::Json(json!({
                        "decision": rec,
                        "card": build_outcome_card(card_format, &rec),
                    })),
                )
                    .into_response(),
                Err(e) => gateway_error(&e),
            }
        }
    }
}

/// Finds exactly one active user of the tenant with this email.
fn email_match(state: &MgmtState, tenant_id: &str, email: Option<&str>) -> Option<String> {
    let email = email?.trim();
    if email.is_empty() {
        return None;
    }
    let mut hits = state
        .auth
        .list_users(tenant_id)
        .into_iter()
        .filter(|u| u.email.eq_ignore_ascii_case(email));
    let first = hits.next()?;
    hits.next().is_none().then_some(first.id)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkConfirmInput {
    code: String,
}

async fn chat_link_confirm(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match auth(
        &state,
        &headers,
        &Method::POST,
        RouteAccess::AuthenticatedSelf,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_session(&p) {
        return *r;
    }
    if let Err(r) = rate_limit(&state, &p.id, "approval_channel_link", 10) {
        return *r;
    }
    let input: LinkConfirmInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if state
        .approval_channels
        .tenant_integration(&p.acting_tenant, &id)
        .is_none()
    {
        return not_found("integration");
    }
    match state
        .approval_channels
        .chat
        .confirm_link(&id, &input.code, &p.id, state.now_secs())
    {
        Ok(link) => {
            if let Err(r) = audit_config(
                &state,
                &p,
                &headers,
                "approval_channel.chat_account_linked",
                &id,
                Some(json!({ "chat_user_id": link.chat_user_id, "user_id": link.user_id })),
            )
            .await
            {
                return *r;
            }
            (StatusCode::OK, axum::Json(link)).into_response()
        }
        Err(m) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-link-code",
            "Validation failed",
            m,
        ),
    }
}

// ---------------------------------------------------------------- mobile

async fn mobile_queue(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = match auth(&state, &headers, &Method::GET, perm(APPROVER)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(q.as_deref());
    let view = match q.get("view").map(String::as_str) {
        None | Some("pending") => MobileView::Pending,
        Some("escalated") => MobileView::Escalated,
        Some("mine") => MobileView::Mine,
        Some("history") => MobileView::History,
        Some(_) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "view must be pending, escalated, mine or history",
            );
        }
    };
    let cfg = state.approval_channels.config(&p.acting_tenant);
    let items: Vec<MobileQueueItem> = state
        .approvals
        .list_requests(&p.acting_tenant, None)
        .into_iter()
        .filter(|r| view.matches(r, &p.id))
        .take(MAX_QUEUE_ITEMS)
        .map(|r| {
            let offer = quick_offer(&state, &cfg, &r, &p.id, ChannelKind::MobilePwa);
            MobileQueueItem::new(&r, offer)
        })
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "view": view, "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn mobile_decide(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, perm(APPROVER)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_session(&p) {
        return *r;
    }
    if let Err(r) = rate_limit(&state, &p.id, "approval_channel_decide", DECISIONS_PER_MIN) {
        return *r;
    }
    let input: MobileDecisionInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let cfg = state.approval_channels.config(&p.acting_tenant);
    if cfg.mobile.require_uv && !p.has_recent_step_up(state.now_secs(), cfg.mobile.uv_max_age_secs)
    {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "step-up-required",
            "User verification required",
            "verify with your platform authenticator via /api/v1/auth/step-up, then decide",
        );
    }
    let decision = ChannelDecisionInput {
        tenant_id: &p.acting_tenant,
        channel: ChannelKind::MobilePwa,
        approver_id: &p.id,
        request_id: &id,
        expected_revision: Some(input.revision),
        outcome: input.outcome,
        comment: input.comment,
        meta: ChannelMeta::default(),
        ctx: principal_ctx(&p, &headers),
    };
    match decide_via_channel(&state, decision).await {
        Ok(rec) => (StatusCode::OK, axum::Json(rec)).into_response(),
        Err(e) => gateway_error(&e),
    }
}

async fn list_push(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, perm(APPROVER)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items: Vec<_> = state
        .approval_channels
        .push
        .list(&p.acting_tenant, &p.id)
        .iter()
        .map(super::pwa_push::PushSubscription::view)
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn create_push(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match auth(&state, &headers, &Method::POST, perm(APPROVER)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_session(&p) {
        return *r;
    }
    let input: PushSubscriptionInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match state
        .approval_channels
        .push
        .subscribe(&p.acting_tenant, &p.id, input, state.now_secs())
    {
        Ok(sub) => (StatusCode::CREATED, axum::Json(sub.view())).into_response(),
        Err(m) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            m,
        ),
    }
}

async fn delete_push(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match auth(&state, &headers, &Method::DELETE, perm(APPROVER)).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if state
        .approval_channels
        .push
        .unsubscribe(&p.acting_tenant, &p.id, &id)
    {
        StatusCode::NO_CONTENT.into_response()
    } else {
        not_found("push subscription")
    }
}

// ---------------------------------------------------------------- inbound

#[allow(clippy::too_many_lines)]
async fn inbound(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(integration) = state.approval_channels.integration(&id) else {
        return not_found("integration");
    };
    let IntegrationSpec::InboundWebhook {
        service_approver_id,
        mapping,
    } = integration.spec.clone()
    else {
        return not_found("integration");
    };
    if body.len() > inbound_webhook::MAX_BODY_LEN {
        return problem_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload-too-large",
            "Payload too large",
            "inbound approval bodies are limited to 64 KiB",
        );
    }
    if let Err(r) = rate_limit(
        &state,
        &id,
        "approval_channel_inbound",
        inbound_webhook::RATE_LIMIT_PER_MIN,
    ) {
        return *r;
    }
    let ctx = signed_ctx(&headers);
    let now = state.now_secs();
    let ts = match inbound_webhook::verify(
        integration.secret(),
        header_str(&headers, SIGNATURE_HEADER),
        &body,
        now,
    ) {
        Ok(ts) => ts,
        Err(e) => {
            audit_refusal(
                &state,
                &integration.tenant_id,
                &format!("integration:{id}"),
                ActorKind::ApiClient,
                &ctx,
                ChannelKind::InboundWebhook,
                "approval.channel.inbound_rejected",
                &id,
                json!({ "reason": e.to_string() }),
            )
            .await;
            return problem_resp(
                StatusCode::UNAUTHORIZED,
                "bad-signature",
                "Unauthorized",
                e.to_string(),
            );
        }
    };
    let Some(key) = header_str(&headers, IDEMPOTENCY_HEADER)
        .map(str::trim)
        .filter(|k| valid_idempotency_key(k))
        .map(str::to_owned)
    else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "idempotency-key-required",
            "Validation failed",
            "an Idempotency-Key header of 1..=128 visible ASCII characters is required",
        );
    };
    let digest = sha256_hex(&body);
    match state
        .approval_channels
        .inbound
        .claim_signed(&id, ts, &key, &digest, now)
    {
        IdempotencyClaim::Fresh => {}
        IdempotencyClaim::Replay(stored) => {
            let status = StatusCode::from_u16(stored.status).unwrap_or(StatusCode::OK);
            let mut r = (status, axum::Json(stored.body)).into_response();
            r.headers_mut().insert(
                "idempotent-replayed",
                axum::http::HeaderValue::from_static("true"),
            );
            return r;
        }
        IdempotencyClaim::SignatureReplay => {
            audit_refusal(
                &state,
                &integration.tenant_id,
                &format!("integration:{id}"),
                ActorKind::ApiClient,
                &ctx,
                ChannelKind::InboundWebhook,
                "approval.channel.inbound_rejected",
                &id,
                json!({ "reason": "signed request replay with different Idempotency-Key" }),
            )
            .await;
            return problem_resp(
                StatusCode::UNAUTHORIZED,
                "replay-detected",
                "Unauthorized",
                "signed inbound request was already processed",
            );
        }
        IdempotencyClaim::Conflict | IdempotencyClaim::InFlight => {
            return problem_resp(
                StatusCode::CONFLICT,
                "idempotency-conflict",
                "Conflict",
                "this Idempotency-Key was already used with a different body or is in flight",
            );
        }
    }

    let (status, out) = inbound_decide(
        &state,
        &integration.tenant_id,
        &id,
        &service_approver_id,
        &mapping,
        &body,
        &key,
        ctx,
    )
    .await;
    if status.is_server_error() {
        state
            .approval_channels
            .inbound
            .release_signed(&id, ts, &key, &digest);
    } else {
        state.approval_channels.inbound.complete(
            &id,
            &key,
            &digest,
            status.as_u16(),
            out.clone(),
            now,
        );
    }
    (status, axum::Json(out)).into_response()
}

#[allow(clippy::too_many_arguments)]
async fn inbound_decide(
    state: &MgmtState,
    tenant_id: &str,
    integration_id: &str,
    service_approver_id: &str,
    mapping: &super::inbound_webhook::InboundMapping,
    body: &[u8],
    key: &str,
    ctx: ChannelRequestContext,
) -> (StatusCode, Value) {
    let problem = |status: StatusCode, slug: &str, detail: String| {
        (
            status,
            json!({ "type": format!("https://palisade.dev/problems/{slug}"), "status": status.as_u16(), "detail": detail }),
        )
    };
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "validation",
                format!("invalid JSON body: {e}"),
            );
        }
    };
    let extracted = match mapping.extract(&parsed) {
        Ok(d) => d,
        Err(m) => return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation", m),
    };
    let Some(outcome) = extracted.channel_outcome() else {
        return (
            StatusCode::ACCEPTED,
            json!({ "request_id": extracted.request_id, "action": "none", "reason": "pending" }),
        );
    };
    let decision = ChannelDecisionInput {
        tenant_id,
        channel: ChannelKind::InboundWebhook,
        approver_id: service_approver_id,
        request_id: &extracted.request_id,
        expected_revision: extracted.revision,
        outcome,
        comment: extracted.comment.clone(),
        meta: ChannelMeta {
            integration_id: Some(integration_id.to_owned()),
            ticket_id: extracted.ticket_id.clone(),
            idempotency_key: Some(key.to_owned()),
            ..ChannelMeta::default()
        },
        ctx,
    };
    match decide_via_channel(state, decision).await {
        Ok(rec) => (
            StatusCode::OK,
            serde_json::to_value(&rec).unwrap_or_else(|_| json!({})),
        ),
        Err(e) => problem(e.status(), e.slug(), e.to_string()),
    }
}
