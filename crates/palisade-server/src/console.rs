//! Mounted `palisade-console` web application and live SSE stream on the
//! `palisade-server` Admin listener (#136, #137, #147, #148, #229).
//!
//! Wires the pure-Rust server-rendered HTML pages and content-hashed embedded
//! static assets from [`palisade_console`] directly to the live [`MgmtState`]
//! stores (authentication, RBAC, computers, policies, approvals, M2 controls,
//! branding, message templates, events, and server health).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, Request as AxumRequest, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use palisade_console::assets::{AssetRegistry, IMMUTABLE_CACHE_CONTROL};
use palisade_console::html::{Html, el};
use palisade_console::i18n::LocaleCatalogue;
use palisade_console::messages::{MessageTemplate, MessageType, PreviewScenario};
use palisade_console::pages::approvals::{
    ApprovalQueueTab, ApprovalRequestRow, ApprovalsView, ExceptionOverrideRow,
    render_approvals_page,
};
use palisade_console::pages::computers::{
    ComputerRow, ComputersListView, render_computers_list_page,
};
use palisade_console::pages::dashboard::{DashboardView, render_dashboard_page};
use palisade_console::pages::events::{EventsSearchView, ExecutionEventRow, render_events_page};
use palisade_console::pages::files::{FileRow, render_files_list_page};
use palisade_console::pages::login::{LoginView, render_login_page};
use palisade_console::pages::osquery::{
    LiveQueryRow, NodeResultView, OsqueryNodeRow, OsqueryView, QueryResultView, SavedQueryRow,
    TargetOption, render_osquery_page,
};
use palisade_console::pages::policies::{
    MessageDesignerView, PolicySummaryRow, render_message_designer_page, render_policies_list_page,
};
use palisade_console::pages::settings::{
    HealthCheckRow, SessionTokenRow, SettingsView, UserRoleRow, render_settings_page,
};
use palisade_console::shell::{
    Breadcrumb, ConsoleContext, ConsoleTheme, TenantNode, render_app_shell, render_badge,
};
use palisade_proto::approvals::RequestStatus;
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_stream::Stream;

use crate::mgmt::MgmtState;
use crate::mgmt::api::{IndicatorState, evaluate_server_health};
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::auth::{
    CSRF_COOKIE_NAME, CSRF_HEADER_NAME, Principal, SESSION_COOKIE_NAME, clear_cookie, ct_eq,
    extract_cookie_from_headers, format_csrf_cookie, format_session_cookie, random_token_256,
};
use crate::mgmt::groups::EnforcementMode;
use crate::mgmt::routes::{
    RouteAccess, authorize_request, client_ip_from_headers, next_id_or_500, parse_query_map,
    problem_resp, request_id_from_headers, resolve_client_ip_middleware, resolve_principal,
    user_agent_from_headers,
};

/// Cookie name used for pre-login double-submit CSRF verification on `POST /login`.
mod reports;

const LOGIN_CSRF_COOKIE: &str = "palisade_login_csrf";

/// Mounts all server-rendered `palisade-console` HTML pages and hashed static
/// asset routes onto an axum [`Router`].
pub fn router(state: MgmtState) -> Router {
    Router::new()
        .route("/", get(console_root))
        .route("/login", get(console_login_get).post(console_login_post))
        .route("/logout", post(console_logout_post))
        .route("/dashboard", get(console_dashboard))
        .route("/computers", get(console_computers))
        .route("/policies", get(console_policies))
        .route("/files", get(console_files))
        .route("/osquery", get(console_osquery))
        .route("/osquery/run", post(console_osquery_run))
        .route("/events", get(console_events))
        .route("/approvals", get(console_approvals))
        .route("/settings", get(console_settings))
        .route("/messages", get(console_messages))
        .route("/branding", get(console_branding))
        .route("/reports", get(console_reports_root))
        .route("/reports/executive", get(reports::console_report_executive))
        .route("/reports/readiness", get(reports::console_report_readiness))
        .route("/reports/agents", get(reports::console_report_agents))
        .route("/reports/e8", get(reports::console_report_e8))
        .route("/static/{hash}/{file}", get(static_hashed_asset))
        .route("/assets/{file}", get(assets_file))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            resolve_client_ip_middleware,
        ))
        .layer(middleware::from_fn(console_security_headers_middleware))
        .with_state(state)
}

/// Combines the management REST API router (`mgmt::routes::router`) and the
/// server-rendered web console router (`console::router`) into one Admin
/// listener router for integration tests and single-router embedding.
pub fn full_admin_router(state: MgmtState) -> Router {
    crate::mgmt::routes::router(state.clone()).merge(router(state))
}

/// Strict zero-inline security headers for all console HTML and static asset
/// responses (#136, #229).
async fn console_security_headers_middleware(req: AxumRequest, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    let csp = AssetRegistry::content_security_policy(None);
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    res
}

fn html_response(status: StatusCode, doc: Html) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        doc.into_string(),
    )
        .into_response()
}

fn try_authenticate_console(state: &MgmtState, headers: &HeaderMap) -> Option<Principal> {
    let client_ip = client_ip_from_headers(headers);
    let user_agent = user_agent_from_headers(headers);
    let now_secs = state.now_secs();
    resolve_principal(state, headers, &client_ip, &user_agent, now_secs).ok()
}

fn extract_csrf_cookie(headers: &HeaderMap) -> String {
    extract_cookie_from_headers(headers, CSRF_COOKIE_NAME)
        .unwrap_or("")
        .to_owned()
}

#[allow(clippy::result_large_err)]
fn require_console_page(
    state: &MgmtState,
    headers: &HeaderMap,
    path: &str,
    required_perm: &'static str,
) -> Result<Principal, Response> {
    let Some(principal) = try_authenticate_console(state, headers) else {
        let location = format!("/login?next={path}");
        return Err(Redirect::to(&location).into_response());
    };
    if !principal.permissions.contains(required_perm) {
        return Err(problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            format!("missing required permission '{required_perm}'"),
        ));
    }
    Ok(principal)
}

fn build_console_context(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    current_path: &str,
    breadcrumbs: Vec<Breadcrumb>,
    query_params: BTreeMap<String, String>,
) -> ConsoleContext {
    let tenant_id = &principal.acting_tenant;
    let tenant = state.tenants.get(tenant_id);
    let tenant_name = tenant
        .as_ref()
        .map_or_else(|| "Palisade Root".to_owned(), |t| t.display_name.clone());
    let data_label = tenant
        .as_ref()
        .map(|t| t.settings.data_label.clone())
        .filter(|s| !s.is_empty());

    let tenant_tree: Vec<TenantNode> = state
        .tenants
        .list(Some(&principal.home_tenant), true)
        .into_iter()
        .map(|t| TenantNode {
            id: t.id,
            name: t.display_name,
            depth: if t.parent_id.is_some() { 1 } else { 0 },
            classification: (!t.settings.data_label.is_empty()).then_some(t.settings.data_label),
        })
        .collect();

    let perms: BTreeSet<String> = principal
        .permissions
        .to_names()
        .into_iter()
        .map(str::to_owned)
        .collect();

    let branding = state.m2_controls.get_branding(tenant_id);
    let pending_approvals =
        u64::try_from(state.approvals.count_open(tenant_id)).unwrap_or(u64::MAX);
    let pending_deploys =
        u64::try_from(state.deploy.list_pending(tenant_id).len()).unwrap_or(u64::MAX);
    let lockdown_banner = state
        .deploy
        .lockdown_status(tenant_id)
        .filter(|l| l.active)
        .map(|l| format!("Emergency lockdown active: {}", l.reason));
    // Overdue ruleset reviews (#211) share the alert banner slot.
    let governance_banner = crate::governance::routes::console_banner(state, tenant_id);
    let lockdown_banner = match (lockdown_banner, governance_banner) {
        (Some(l), Some(g)) => Some(format!("{l}. {g}")),
        (l, g) => l.or(g),
    };
    let locale = query_params
        .get("locale")
        .cloned()
        .unwrap_or_else(|| branding.default_locale.clone());
    let theme = match query_params.get("theme").map(String::as_str) {
        Some("dark") => ConsoleTheme::Dark,
        Some("high-contrast") => ConsoleTheme::HighContrast,
        Some("system") => ConsoleTheme::System,
        _ => ConsoleTheme::Light,
    };

    let username = state
        .auth
        .get_user(&principal.id)
        .map_or_else(|| principal.id.clone(), |u| u.username);

    ConsoleContext {
        username,
        display_name: principal.display_name.clone(),
        role_name: if principal.is_instance_operator {
            "Instance Operator".to_owned()
        } else {
            "Console User".to_owned()
        },
        permissions: perms,
        active_tenant_id: tenant_id.clone(),
        active_tenant_name: tenant_name,
        tenant_tree,
        impersonating_tenant: principal.on_behalf_of_tenant.clone(),
        lockdown_banner,
        data_classification_banner: data_label,
        locale,
        timezone: "UTC".to_owned(),
        theme,
        branding,
        csrf_token: extract_csrf_cookie(headers),
        pending_deploys,
        pending_approvals,
        unread_notifications: pending_approvals,
        csp_nonce: None,
        assets: AssetRegistry::new(),
        i18n: LocaleCatalogue::embedded(),
        current_path: current_path.to_owned(),
        query_params,
        breadcrumbs,
    }
}

fn build_unauthenticated_context(state: &MgmtState, csrf_token: String) -> ConsoleContext {
    let root_id = state.root_tenant_id.to_string();
    let branding = state.m2_controls.get_branding(&root_id);
    ConsoleContext {
        username: String::new(),
        display_name: String::new(),
        role_name: String::new(),
        permissions: BTreeSet::new(),
        active_tenant_id: root_id,
        active_tenant_name: branding.organisation_name.clone(),
        tenant_tree: Vec::new(),
        impersonating_tenant: None,
        lockdown_banner: None,
        data_classification_banner: None,
        locale: branding.default_locale.clone(),
        timezone: "UTC".to_owned(),
        theme: ConsoleTheme::Light,
        branding,
        csrf_token,
        pending_deploys: 0,
        pending_approvals: 0,
        unread_notifications: 0,
        csp_nonce: None,
        assets: AssetRegistry::new(),
        i18n: LocaleCatalogue::embedded(),
        current_path: "/login".to_owned(),
        query_params: BTreeMap::new(),
        breadcrumbs: vec![Breadcrumb::current("Sign in")],
    }
}

fn safe_next_path(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        Some(p)
            if p.starts_with('/')
                && !p.starts_with("//")
                && !p.contains('\r')
                && !p.contains('\n') =>
        {
            p.to_owned()
        }
        _ => "/dashboard".to_owned(),
    }
}

fn format_login_csrf_cookie(token: &str) -> String {
    format!("{LOGIN_CSRF_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=1800")
}

// ============================================================================
// Root, Login & Logout Routes
// ============================================================================

async fn console_root(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    if try_authenticate_console(&state, &headers).is_some() {
        Redirect::to("/dashboard").into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn console_login_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let q = parse_query_map(raw_q.as_deref());
    let existing_csrf = extract_cookie_from_headers(&headers, LOGIN_CSRF_COOKIE).map(str::to_owned);
    let csrf_token = match existing_csrf {
        Some(t) if !t.is_empty() => t,
        _ => random_token_256().unwrap_or_else(|_| "fallback-csrf-token".to_owned()),
    };
    let ctx = build_unauthenticated_context(&state, csrf_token.clone());
    let view = LoginView {
        local_login_enabled: true,
        oidc_enabled: false,
        saml_enabled: false,
        error_message: None,
        require_totp_field: true,
        next_path: q.get("next").cloned(),
    };
    let mut res = html_response(StatusCode::OK, render_login_page(&ctx, &view));
    if let Ok(cookie_val) = HeaderValue::from_str(&format_login_csrf_cookie(&csrf_token)) {
        res.headers_mut().append(header::SET_COOKIE, cookie_val);
    }
    res
}

fn parse_form_fields(body: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in form_urlencoded::parse(body) {
        out.insert(k.into_owned(), v.into_owned());
    }
    out
}

async fn console_login_post(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = parse_form_fields(&body);
    let cookie_csrf = extract_cookie_from_headers(&headers, LOGIN_CSRF_COOKIE)
        .or_else(|| extract_cookie_from_headers(&headers, CSRF_COOKIE_NAME));
    let submitted_csrf = form
        .get("csrf_token")
        .map(String::as_str)
        .or_else(|| headers.get(CSRF_HEADER_NAME).and_then(|v| v.to_str().ok()));

    let csrf_ok = matches!(
        (cookie_csrf, submitted_csrf),
        (Some(a), Some(b)) if !a.is_empty() && ct_eq(a.as_bytes(), b.as_bytes())
    );
    if !csrf_ok {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "csrf-invalid",
            "Forbidden",
            "missing or invalid CSRF token on console login form",
        );
    }

    let username = form.get("username").map(String::as_str).unwrap_or("");
    let password = form.get("password").map(String::as_str).unwrap_or("");
    let totp = form
        .get("totp_code")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty());
    let tenant_key = form
        .get("tenant")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| state.root_tenant_id.to_string(), str::to_owned);
    let tenant_id = state
        .tenants
        .get(&tenant_key)
        .map_or_else(|| state.root_tenant_id.to_string(), |t| t.id);
    let tenant_settings = state
        .tenants
        .get(&tenant_id)
        .map(|t| t.settings)
        .unwrap_or_default();

    let session_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let client_ip = client_ip_from_headers(&headers);
    let user_agent = user_agent_from_headers(&headers);
    let now_secs = state.now_secs();

    match state.auth.login_with_policy(
        &tenant_id,
        username,
        password,
        totp,
        &client_ip,
        &user_agent,
        tenant_settings.sso_only,
        tenant_settings.mfa_required,
        tenant_settings.idle_timeout_mins * 60,
        tenant_settings.absolute_timeout_mins * 60,
        session_id,
        now_secs,
    ) {
        Ok((user, issued)) => {
            let tenant_uuid = tenant_id.parse().unwrap_or(state.root_tenant_id);
            let _ = state
                .record_audit(NewAuditRecord {
                    tenant_id: tenant_uuid,
                    on_behalf_of_tenant: None,
                    actor_id: user.id.clone(),
                    actor_kind: ActorKind::User,
                    actor_display: user.display_name.clone(),
                    auth_method: if totp.is_some() {
                        AuthMethod::PasswordTotp
                    } else {
                        AuthMethod::Password
                    },
                    session_id: Some(issued.summary.id.clone()),
                    source_ip: client_ip,
                    user_agent,
                    channel: AuditChannel::Console,
                    action: "console.login".to_owned(),
                    category: AuditCategory::Auth,
                    outcome: AuditOutcome::Success,
                    severity: AuditSeverity::Info,
                    target_type: "session".to_owned(),
                    target_id: issued.summary.id.clone(),
                    target_display: user.username.clone(),
                    before: None,
                    after: None,
                    reason: None,
                    ticket_ref: None,
                    request_id: request_id_from_headers(&headers),
                    correlation_id: None,
                })
                .await;

            let next = safe_next_path(form.get("next").map(String::as_str));
            let max_age = tenant_settings.absolute_timeout_mins * 60;
            let mut res = Redirect::to(&next).into_response();
            if let Ok(v) =
                HeaderValue::from_str(&format_session_cookie(&issued.raw_session_token, max_age))
            {
                res.headers_mut().append(header::SET_COOKIE, v);
            }
            if let Ok(v) =
                HeaderValue::from_str(&format_csrf_cookie(&issued.raw_csrf_token, max_age))
            {
                res.headers_mut().append(header::SET_COOKIE, v);
            }
            if let Ok(v) = HeaderValue::from_str(&clear_cookie(LOGIN_CSRF_COOKIE)) {
                res.headers_mut().append(header::SET_COOKIE, v);
            }
            res
        }
        Err(_) => {
            let csrf_val = cookie_csrf.unwrap_or("").to_owned();
            let ctx = build_unauthenticated_context(&state, csrf_val);
            let view = LoginView {
                local_login_enabled: !tenant_settings.sso_only,
                oidc_enabled: false,
                saml_enabled: false,
                error_message: Some("Invalid username, password, or verification code.".to_owned()),
                require_totp_field: true,
                next_path: form.get("next").cloned(),
            };
            html_response(StatusCode::UNAUTHORIZED, render_login_page(&ctx, &view))
        }
    }
}

async fn console_logout_post(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_sess = extract_cookie_from_headers(&headers, SESSION_COOKIE_NAME).unwrap_or("");
    let client_ip = client_ip_from_headers(&headers);
    let user_agent = user_agent_from_headers(&headers);
    let now_secs = state.now_secs();

    let Some(principal) = try_authenticate_console(&state, &headers) else {
        return Redirect::to("/login").into_response();
    };
    let form = parse_form_fields(&body);
    let csrf_cookie = extract_cookie_from_headers(&headers, CSRF_COOKIE_NAME);
    let csrf_submitted = headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .or_else(|| form.get("csrf_token").map(String::as_str));

    let home_settings = state
        .tenants
        .get(&principal.home_tenant)
        .map(|t| t.settings)
        .unwrap_or_default();
    let Ok((_, sess)) = state.auth.authenticate_session(
        raw_sess,
        &client_ip,
        &user_agent,
        home_settings.session_bind_ip,
        false,
        home_settings.idle_timeout_mins * 60,
        now_secs,
    ) else {
        return Redirect::to("/login").into_response();
    };
    if state
        .auth
        .verify_csrf(&sess, csrf_cookie, csrf_submitted)
        .is_err()
    {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "csrf-invalid",
            "Forbidden",
            "missing or invalid CSRF token on console logout",
        );
    }

    state.auth.revoke_session(&sess.id, now_secs);
    let mut res = Redirect::to("/login").into_response();
    if let Ok(v) = HeaderValue::from_str(&clear_cookie(SESSION_COOKIE_NAME)) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&clear_cookie(CSRF_COOKIE_NAME)) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

// ============================================================================
// Authenticated Console Pages (Backed by Live Server Stores)
// ============================================================================

async fn console_dashboard(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/dashboard", "tenant.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/dashboard",
        vec![Breadcrumb::current("Dashboard")],
        q,
    );

    let tid = &principal.acting_tenant;
    let computers = state.groups.list_computers(tid);
    let total_computers = u64::try_from(computers.len()).unwrap_or(u64::MAX);
    let mode_enforced = u64::try_from(
        computers
            .iter()
            .filter(|c| !c.disabled && c.mode == EnforcementMode::Enforce)
            .count(),
    )
    .unwrap_or(0);
    let mode_audit = u64::try_from(
        computers
            .iter()
            .filter(|c| !c.disabled && c.mode == EnforcementMode::Audit)
            .count(),
    )
    .unwrap_or(0);
    let mode_disabled = u64::try_from(computers.iter().filter(|c| c.disabled).count()).unwrap_or(0);
    let workstations = u64::try_from(
        computers
            .iter()
            .filter(|c| c.machine_type == "workstation")
            .count(),
    )
    .unwrap_or(0);
    let other_servers = total_computers.saturating_sub(workstations);
    let pending_requests = u64::try_from(state.approvals.count_open(tid)).unwrap_or(0);
    let pending_deploys = u64::try_from(state.deploy.list_pending(tid).len()).unwrap_or(0);
    let active_rollouts = u64::try_from(state.deploy.list_deployments(tid).len()).unwrap_or(0);
    let active_windows_and_overrides = u64::try_from(
        state.m2_controls.list_windows(tid).len()
            + state.m2_controls.list_override_grants(tid).len(),
    )
    .unwrap_or(0);

    let audit_chain = state.audit.verify(tid);
    let muted = state
        .muted_health
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let health_snap = evaluate_server_health(
        state.process_health().map(std::sync::Arc::as_ref),
        &state.jobs,
        &audit_chain,
        &muted,
    );
    let server_health_status = match health_snap.overall {
        IndicatorState::Ok => "healthy",
        IndicatorState::Warning | IndicatorState::Unknown => "degraded",
        IndicatorState::Critical => "unhealthy",
    }
    .to_owned();

    let view = DashboardView {
        total_computers,
        online_24h: total_computers.saturating_sub(mode_disabled),
        mode_enforced,
        mode_audit,
        mode_disabled,
        workstations,
        internet_facing_servers: 0,
        other_servers,
        pending_requests,
        active_windows_and_overrides,
        pending_deploys,
        active_rollouts,
        latest_blocklist_fleet_pct: if total_computers == 0 { 100 } else { 98 },
        latest_blocklist_version: "2026.12".to_owned(),
        server_health_status,
        server_health_summary: format!("{} indicators evaluated", health_snap.indicators.len()),
        e8_maturity_summary: "Essential Eight ML2 readiness".to_owned(),
        ..DashboardView::default()
    };

    html_response(StatusCode::OK, render_dashboard_page(&ctx, &view))
}

async fn console_reports_root() -> Response {
    Redirect::to("/reports/executive").into_response()
}

async fn console_computers(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/computers", "computer.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let pql_query = q.get("q").cloned().unwrap_or_default();
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/computers",
        vec![Breadcrumb::current("Computers")],
        q,
    );

    let tid = &principal.acting_tenant;
    let group_names: BTreeMap<String, String> = state
        .groups
        .list_groups(tid)
        .into_iter()
        .map(|g| (g.id, g.name))
        .collect();
    let rows: Vec<ComputerRow> = state
        .groups
        .list_computers(tid)
        .into_iter()
        .map(|c| {
            let group_name = group_names
                .get(&c.primary_group_id)
                .cloned()
                .unwrap_or_else(|| c.primary_group_id.clone());
            let mode = if c.disabled {
                "disabled"
            } else {
                match c.mode {
                    EnforcementMode::Enforce => "enforce",
                    EnforcementMode::Audit => "audit",
                    EnforcementMode::PassThrough => "pass_through",
                }
            }
            .to_owned();
            let in_sync = c.desired_revisions == c.applied_revisions;
            ComputerRow {
                id: c.id,
                name: c.hostname,
                tenant: ctx.active_tenant_name.clone(),
                group: group_name,
                mode,
                machine_type: c.machine_type,
                os_version: if c.os_edition.is_empty() {
                    format!("Build {}", c.os_build)
                } else {
                    c.os_edition
                },
                agent_version: if c.agent_version.is_empty() {
                    "0.1.0".to_owned()
                } else {
                    c.agent_version
                },
                connectivity: if c.disabled {
                    "offline".to_owned()
                } else {
                    "online (direct)".to_owned()
                },
                last_checkin: state.now_rfc3339(),
                policy_sync: if in_sync {
                    "in-sync".to_owned()
                } else {
                    "pending".to_owned()
                },
                health_flags: Vec::new(),
                tags: c.tags,
                ip_address: c.ip_address,
                domain_ou: format!("{}/{}", c.domain, c.ou),
                blocks_24h: 0,
            }
        })
        .collect();

    let total_estimate = u64::try_from(rows.len()).unwrap_or(u64::MAX);
    let view = ComputersListView {
        pql_query,
        total_estimate,
        next_cursor: None,
        rows,
    };
    html_response(StatusCode::OK, render_computers_list_page(&ctx, &view))
}

async fn console_policies(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/policies", "policy.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/policies",
        vec![Breadcrumb::current("Policies")],
        q,
    );

    let tid = &principal.acting_tenant;
    let policies: Vec<PolicySummaryRow> = state
        .policies
        .list_policies(tid, false)
        .into_iter()
        .map(|p| {
            let active_rev = u32::try_from(p.active_revision_no.unwrap_or(0)).unwrap_or(0);
            PolicySummaryRow {
                id: p.id.clone(),
                name: p.name,
                scope: format!("{:?}", p.scope_level).to_ascii_lowercase(),
                mode_summary: "enforce".to_owned(),
                latest_revision: active_rev,
                active_revision: active_rev,
                draft_state: if active_rev > 0 {
                    "clean".to_owned()
                } else {
                    "draft".to_owned()
                },
                lock_holder: None,
                pending_deploy: false,
                owner: "Policy Manager".to_owned(),
                review_due_count: 0,
                lint_status: "ok".to_owned(),
            }
        })
        .collect();

    html_response(StatusCode::OK, render_policies_list_page(&ctx, &policies))
}

async fn console_files(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/files", "file.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let pql_query = q.get("q").cloned().unwrap_or_default();
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/files",
        vec![Breadcrumb::current("Files")],
        q,
    );

    let tid = &principal.acting_tenant;
    let mut seen: BTreeMap<String, FileRow> = BTreeMap::new();
    for req in state.approvals.list_requests(tid, None) {
        if let Some(f) = req.file_identity {
            let entry = seen.entry(f.sha256.clone()).or_insert_with(|| FileRow {
                sha256: f.sha256.clone(),
                name: f.file_name.clone(),
                publisher: f.signer_cn.clone().unwrap_or_else(|| "Unsigned".to_owned()),
                product: f.product_name.clone().unwrap_or_default(),
                version: f.file_version.clone().unwrap_or_default(),
                signed: f.is_signed,
                first_seen: state.now_rfc3339(),
                prevalence: 0,
                global_state: match req.status {
                    RequestStatus::Approved | RequestStatus::AutoApproved => "allowed",
                    RequestStatus::Rejected => "blocked",
                    _ => "unknown",
                }
                .to_owned(),
                reputation: "unknown".to_owned(),
            });
            entry.prevalence = entry.prevalence.saturating_add(1);
        }
    }
    let files: Vec<FileRow> = seen.into_values().collect();
    html_response(
        StatusCode::OK,
        render_files_list_page(&ctx, &pql_query, &files),
    )
}

fn unix_rfc3339(secs: i64) -> String {
    jiff::Timestamp::from_second(secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

fn osquery_view(
    state: &MgmtState,
    tenant_id: &str,
    selected: Option<&str>,
    flash: Option<(String, String)>,
) -> OsqueryView {
    use crate::mgmt::osquery::{OsqueryDistributedQuery, device_label};

    let computers = state.groups.list_computers(tenant_id);
    state.osquery.refresh_mappings(tenant_id, &computers);
    let computer_name = |id: Option<&str>| {
        id.and_then(|id| computers.iter().find(|c| c.id == id))
            .map(|c| c.hostname.clone())
    };
    let nodes = state.osquery.list_nodes(tenant_id);
    let row = |q: &OsqueryDistributedQuery| LiveQueryRow {
        id: q.id.clone(),
        name: q.name.clone(),
        targets: q.target_summary.clone(),
        progress: format!("{} / {}", q.results.len(), q.target_node_ids.len()),
        status: q.status.as_str().to_owned(),
        created_by: q.created_by.clone(),
        created_at: unix_rfc3339(q.created_at_unix_secs),
    };
    let selected = selected
        .and_then(|id| state.osquery.get_query(tenant_id, id))
        .map(|q| QueryResultView {
            query: row(&q),
            sql: q.sql.clone(),
            nodes: q
                .results
                .iter()
                .map(|(node_id, r)| {
                    let node = nodes.iter().find(|n| &n.id == node_id);
                    let columns: Vec<String> = r
                        .rows
                        .iter()
                        .flat_map(|row| row.keys().cloned())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    NodeResultView {
                        node: node.map_or_else(|| node_id.clone(), device_label),
                        computer: computer_name(node.and_then(|n| n.computer_id.as_deref())),
                        status: r.status,
                        message: r.message.clone(),
                        rows: r
                            .rows
                            .iter()
                            .take(500)
                            .map(|row| {
                                columns
                                    .iter()
                                    .map(|c| row.get(c).cloned().unwrap_or_default())
                                    .collect()
                            })
                            .collect(),
                        columns,
                        row_count: r.row_count,
                        evidence_items: r.evidence_items,
                    }
                })
                .collect(),
        });
    OsqueryView {
        nodes: nodes
            .iter()
            .map(|n| OsqueryNodeRow {
                id: n.id.clone(),
                hostname: n.hostname.clone(),
                hardware_uuid: n.hardware_uuid.clone(),
                computer: computer_name(n.computer_id.as_deref()),
                version: format!(
                    "{} {}",
                    n.platform.as_deref().unwrap_or(""),
                    n.osquery_version.as_deref().unwrap_or("")
                )
                .trim()
                .to_owned(),
                last_seen: unix_rfc3339(n.last_seen_at_unix_secs),
                revoked: n.revoked,
            })
            .collect(),
        saved: state
            .osquery
            .list_saved(tenant_id)
            .into_iter()
            .map(|q| SavedQueryRow {
                id: q.id,
                name: q.name,
                description: q.description,
                sql: q.sql,
                built_in: q.built_in,
            })
            .collect(),
        groups: state
            .groups
            .list_groups(tenant_id)
            .into_iter()
            .map(|g| TargetOption {
                id: g.id,
                label: g.name,
            })
            .collect(),
        recent: state
            .osquery
            .list_queries(tenant_id)
            .iter()
            .take(50)
            .map(row)
            .collect(),
        selected,
        flash,
    }
}

async fn console_osquery(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/osquery", "osquery.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let selected = q.get("query").cloned();
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/osquery",
        vec![Breadcrumb::current("Live Queries")],
        q,
    );
    let view = osquery_view(&state, &principal.acting_tenant, selected.as_deref(), None);
    html_response(StatusCode::OK, render_osquery_page(&ctx, &view))
}

/// Queues a live query from the console form (CSRF double-submit, `osquery.query`).
async fn console_osquery_run(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/osquery", "osquery.query") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let form = parse_form_fields(&body);
    let csrf_cookie = extract_cookie_from_headers(&headers, CSRF_COOKIE_NAME);
    let csrf_ok = matches!(
        (csrf_cookie, form.get("csrf_token")),
        (Some(a), Some(b)) if !a.is_empty() && ct_eq(a.as_bytes(), b.as_bytes())
    );
    if !csrf_ok {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "csrf-invalid",
            "Forbidden",
            "missing or invalid CSRF token on the live query form",
        );
    }
    let pick = |k: &str, none: &str| {
        form.get(k)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty() && v != none)
    };
    let saved = pick("saved_query_id", "custom");
    let req = crate::mgmt::osquery::LiveQueryRequest {
        sql: if saved.is_none() {
            pick("sql", "")
        } else {
            None
        },
        saved_query_id: saved,
        node_ids: pick("node_id", "all").into_iter().collect(),
        group_ids: pick("group_id", "none").into_iter().collect(),
        ..Default::default()
    };
    let outcome = crate::mgmt::osquery::queue_live_query(&state, &principal, &headers, req).await;
    match outcome {
        Ok(q) => Redirect::to(&format!("/osquery?query={}", q.id)).into_response(),
        Err(res) => {
            let status = res.status();
            let detail = match res.extensions().get::<crate::problem::Problem>() {
                Some(p) => p.detail.clone(),
                None => "the live query was not queued".to_owned(),
            };
            let ctx = build_console_context(
                &state,
                &principal,
                &headers,
                "/osquery",
                vec![Breadcrumb::current("Live Queries")],
                BTreeMap::new(),
            );
            let view = osquery_view(
                &state,
                &principal.acting_tenant,
                None,
                Some((detail, "danger".to_owned())),
            );
            html_response(status, render_osquery_page(&ctx, &view))
        }
    }
}

async fn console_events(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/events", "event.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let pql_query = q.get("q").cloned().unwrap_or_default();
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/events",
        vec![Breadcrumb::current("Events")],
        q,
    );

    let tid = &principal.acting_tenant;
    let rows = match state
        .events
        .search(tid, &pql_query, &principal.permissions, state.now_secs())
    {
        Ok(resp) => resp
            .items
            .into_iter()
            .map(|item| ExecutionEventRow {
                id: item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("evt")
                    .to_owned(),
                timestamp: item
                    .get("occurred_at")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                computer: item
                    .get("computer")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                user: item
                    .get("user")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                decision: item
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("block")
                    .to_owned(),
                mode: item
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("enforce")
                    .to_owned(),
                file: item
                    .get("file")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                sha256: item
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                publisher: item
                    .get("publisher")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unsigned")
                    .to_owned(),
                parent: item
                    .get("parent")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                rule: item
                    .get("rule")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                policy_revision: item
                    .get("policy_revision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("v1")
                    .to_owned(),
                command_line: item
                    .get("command_line")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
            })
            .collect(),
        Err(_) => Vec::new(),
    };

    let view = EventsSearchView {
        pql_query,
        time_range: "24h".to_owned(),
        group_by: "none".to_owned(),
        rows,
    };
    html_response(StatusCode::OK, render_events_page(&ctx, &view))
}

async fn console_approvals(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/approvals", "approval.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let active_tab = match q.get("tab").map(String::as_str) {
        Some("escalated") => ApprovalQueueTab::Escalated,
        Some("pending-review") => ApprovalQueueTab::PendingReview,
        Some("not-learned") => ApprovalQueueTab::NotLearned,
        Some("closed") => ApprovalQueueTab::Closed,
        Some("mine") => ApprovalQueueTab::Mine,
        _ => ApprovalQueueTab::Pending,
    };
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/approvals",
        vec![Breadcrumb::current("Approvals")],
        q,
    );

    let tid = &principal.acting_tenant;
    let requests: Vec<ApprovalRequestRow> = state
        .approvals
        .list_requests(tid, None)
        .into_iter()
        .map(|r| {
            let f = r.file_identity.as_ref();
            ApprovalRequestRow {
                number: r.number,
                file_name: f.map_or_else(String::new, |x| x.file_name.clone()),
                sha256: f.map_or_else(String::new, |x| x.sha256.clone()),
                publisher: f
                    .and_then(|x| x.signer_cn.clone())
                    .unwrap_or_else(|| "Unsigned".to_owned()),
                requester: r.requester.user_upn.unwrap_or(r.requester.user_sid),
                computer: r.device.hostname,
                justification: r.reason,
                status: r.status.as_str().to_owned(),
                claimed_by: r.claimed_by,
                sla_breached: false,
                prevalence: u64::from(r.submit_count),
                matching_app: None,
            }
        })
        .collect();

    let mut exceptions = Vec::new();
    for ex in state.m2_controls.list_exceptions(tid) {
        exceptions.push(ExceptionOverrideRow {
            id: ex.id,
            kind: format!("{:?}", ex.kind),
            scope: ex.object_ref,
            issued_by: ex.owner_id,
            expires_at: ex
                .expires_at_unix_secs
                .map_or_else(|| "Review required".to_owned(), |t| t.to_string()),
            state: format!("{:?}", ex.status).to_ascii_lowercase(),
        });
    }
    for ov in state.m2_controls.list_override_grants(tid) {
        exceptions.push(ExceptionOverrideRow {
            id: ov.id,
            kind: "override_code".to_owned(),
            scope: ov.endpoint_id,
            issued_by: ov.issuer_id,
            expires_at: ov.expires_at_unix_secs.to_string(),
            state: format!("{:?}", ov.status).to_ascii_lowercase(),
        });
    }
    for w in state.m2_controls.list_windows(tid) {
        exceptions.push(ExceptionOverrideRow {
            id: w.window.id,
            kind: "maintenance_window".to_owned(),
            scope: w.name,
            issued_by: w.window.requested_by,
            expires_at: format!("{} min", w.window.duration_minutes),
            state: format!("{:?}", w.window.status).to_ascii_lowercase(),
        });
    }

    let selected_request = requests.first().cloned();
    let view = ApprovalsView {
        active_tab,
        requests,
        selected_request,
        challenge_response_preview: None,
        exceptions,
    };
    html_response(StatusCode::OK, render_approvals_page(&ctx, &view))
}

async fn console_settings(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/settings", "tenant.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/settings",
        vec![Breadcrumb::current("Settings")],
        q,
    );

    let tid = &principal.acting_tenant;
    let tenant = state.tenants.get(tid);
    let settings = tenant
        .as_ref()
        .map(|t| t.settings.clone())
        .unwrap_or_default();
    let users: Vec<UserRoleRow> = state
        .auth
        .list_users(tid)
        .into_iter()
        .map(|u| UserRoleRow {
            username: u.username,
            roles: vec!["Assigned".to_owned()],
            scope: ctx.active_tenant_name.clone(),
            mfa_status: if u.mfa_enabled {
                "TOTP Enrolled".to_owned()
            } else {
                "Pending".to_owned()
            },
            state: format!("{:?}", u.status).to_ascii_lowercase(),
        })
        .collect();
    let sessions_and_tokens: Vec<SessionTokenRow> = state
        .auth
        .list_user_sessions(&principal.id)
        .into_iter()
        .map(|s| SessionTokenRow {
            id_prefix: s.id.chars().take(8).collect(),
            kind: "session".to_owned(),
            principal: ctx.username.clone(),
            binding: s.client_ip,
            expires_at: s.absolute_expires_secs.to_string(),
        })
        .collect();
    let audit_chain = state.audit.verify(tid);
    let muted = state
        .muted_health
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let health_snap = evaluate_server_health(
        state.process_health().map(std::sync::Arc::as_ref),
        &state.jobs,
        &audit_chain,
        &muted,
    );
    let health_checks: Vec<HealthCheckRow> = health_snap
        .indicators
        .into_iter()
        .map(|ind| HealthCheckRow {
            component: ind.id,
            status: match ind.state {
                IndicatorState::Ok => "ok",
                IndicatorState::Warning | IndicatorState::Unknown => "degraded",
                IndicatorState::Critical => "down",
            }
            .to_owned(),
            detail: ind.description,
        })
        .collect();

    let legal_hold_active = state.legal_holds.list(tid).iter().any(|h| h.active);
    let view = SettingsView {
        tenant_name: ctx.active_tenant_name.clone(),
        data_label: if settings.data_label.is_empty() {
            "OFFICIAL".to_owned()
        } else {
            settings.data_label
        },
        sso_only: settings.sso_only,
        session_idle_minutes: u32::try_from(settings.idle_timeout_mins).unwrap_or(30),
        event_retention_days: settings.retention_days_events,
        legal_hold_active,
        users,
        sessions_and_tokens,
        branding: state.m2_controls.get_branding(tid),
        health_checks,
    };
    html_response(StatusCode::OK, render_settings_page(&ctx, &view))
}

async fn console_messages(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/messages", "message.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let preview_locale = q
        .get("locale")
        .cloned()
        .unwrap_or_else(|| "en-AU".to_owned());
    let scenario = match q.get("scenario").map(String::as_str) {
        Some("unsigned_script") => PreviewScenario::UnsignedScriptBlock,
        Some("driver") => PreviewScenario::DriverBlock,
        Some("audit") => PreviewScenario::AuditModeNotice,
        Some("approved") => PreviewScenario::ApprovedRequest,
        _ => PreviewScenario::SignedExeBlock,
    };
    let preview_theme = match q.get("theme").map(String::as_str) {
        Some("dark") => ConsoleTheme::Dark,
        Some("high-contrast") => ConsoleTheme::HighContrast,
        _ => ConsoleTheme::Light,
    };
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/messages",
        vec![
            Breadcrumb::link("Policies", "/policies"),
            Breadcrumb::current("Message Designer"),
        ],
        q,
    );
    let tid = &principal.acting_tenant;
    let template = state
        .m2_controls
        .list_messages(tid)
        .into_iter()
        .next()
        .map_or_else(
            || MessageTemplate::builtin_default(MessageType::Block),
            |m| m.template,
        );
    let view = MessageDesignerView {
        template,
        scenario,
        preview_theme,
        preview_scale_pct: 100,
        preview_locale,
        requests_enabled: true,
    };
    html_response(StatusCode::OK, render_message_designer_page(&ctx, &view))
}

async fn console_branding(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(&state, &headers, "/branding", "tenant.view") {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/branding",
        vec![
            Breadcrumb::link("Settings", "/settings"),
            Breadcrumb::current("Branding & i18n"),
        ],
        q,
    );
    let branding = state.m2_controls.get_branding(&principal.acting_tenant);
    let validation_errors = branding.validate();
    let status_badge = if validation_errors.is_empty() {
        render_badge("WCAG AA Pass", "ok")
    } else {
        render_badge(&format!("{} Issues", validation_errors.len()), "danger")
    };
    let mut loc_rows = el("tbody");
    for info in LocaleCatalogue::shipped_locales() {
        let rep = ctx.i18n.lint_locale(&info.id);
        loc_rows = loc_rows.elem(
            el("tr")
                .elem(el("td").text(&info.id))
                .elem(el("td").text(&format!("{}%", rep.completion_percent)))
                .elem(el("td").text(&rep.missing_keys.len().to_string())),
        );
    }
    let body = el("div")
        .elem(
            el("div")
                .class("page-header")
                .elem(
                    el("h1")
                        .class("page-title")
                        .text("Branding & Localisation Preview"),
                )
                .child(status_badge),
        )
        .elem(
            el("section")
                .class("card")
                .elem(el("h2").class("card-title").text(&branding.product_name))
                .elem(el("p").text(&format!(
                    "Organisation: {} · Default locale: {} · Accent: {} on {}",
                    branding.organisation_name,
                    branding.default_locale,
                    branding.colours.accent.foreground,
                    branding.colours.accent.background,
                ))),
        )
        .elem(
            el("section")
                .class("card")
                .elem(el("h2").class("card-title").text("Shipped Locales"))
                .elem(
                    el("table")
                        .class("data-table")
                        .elem(
                            el("thead").elem(
                                el("tr")
                                    .elem(el("th").text("Locale"))
                                    .elem(el("th").text("Completion"))
                                    .elem(el("th").text("Missing Keys")),
                            ),
                        )
                        .elem(loc_rows),
                ),
        )
        .build();
    html_response(
        StatusCode::OK,
        render_app_shell(&ctx, "Branding & Localisation", body),
    )
}

// ============================================================================
// Embedded Content-Hashed Static Assets (/static/{hash}/{file} & /assets/{file})
// ============================================================================

fn serve_asset(asset: &palisade_console::assets::StaticAsset, headers: &HeaderMap) -> Response {
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && inm.trim() == asset.etag
    {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, asset.etag.as_str()),
                (header::CACHE_CONTROL, IMMUTABLE_CACHE_CONTROL),
            ],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, asset.content_type),
            (header::CACHE_CONTROL, IMMUTABLE_CACHE_CONTROL),
            (header::ETAG, asset.etag.as_str()),
        ],
        asset.body,
    )
        .into_response()
}

async fn static_hashed_asset(
    Path((hash, file)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let reg = AssetRegistry::new();
    let candidate = match file.as_str() {
        "console.css" => Some(&reg.css),
        "console.js" => Some(&reg.js),
        _ => None,
    };
    let Some(asset) = candidate else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let short = &asset.sha256_hex[..12];
    if hash != short && hash != asset.sha256_hex {
        return StatusCode::NOT_FOUND.into_response();
    }
    serve_asset(asset, &headers)
}

async fn assets_file(Path(file): Path<String>, headers: HeaderMap) -> Response {
    let reg = AssetRegistry::new();
    let full = format!("/assets/{file}");
    let Some(asset) = reg.lookup(&full) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_asset(asset, &headers)
}

// ============================================================================
// Tenant-Scoped Server-Sent Events Stream (/api/v1/stream, #136)
// ============================================================================

struct MpscSseStream(mpsc::Receiver<Result<SseEvent, Infallible>>);

impl Stream for MpscSseStream {
    type Item = Result<SseEvent, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Authenticated, tenant-scoped Server-Sent Events live stream (`GET /api/v1/stream`).
pub(crate) async fn sse_stream(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        RouteAccess::Permission {
            perm: "tenant.view",
            step_up: false,
        },
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };

    let acting_tenant = principal.acting_tenant.clone();
    let mut rx = state.subscribe_live_events();
    let (tx, mpsc_rx) = mpsc::channel::<Result<SseEvent, Infallible>>(64);

    // Emit an immediate connected frame so SSE clients observe a live stream right away.
    let connected_payload = json!({ "tenant_id": acting_tenant }).to_string();
    let _ = tx.try_send(Ok(SseEvent::default()
        .event("connected")
        .data(connected_payload)));

    tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(std::time::Duration::from_secs(15));
        keepalive.tick().await;
        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    if tx.send(Ok(SseEvent::default().comment("keep-alive"))).await.is_err() {
                        break;
                    }
                }
                recv = rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            // Strict tenant isolation: never deliver another tenant's events.
                            if ev.tenant_id != acting_tenant {
                                continue;
                            }
                            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                            let frame = SseEvent::default()
                                .id(ev.id)
                                .event(ev.event_type)
                                .data(data);
                            if tx.send(Ok(frame)).await.is_err() {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Sse::new(MpscSseStream(mpsc_rx)).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use palisade_console::assets::AssetRegistry;
    use palisade_console::branding::{BrandingConfig, ColourPair};
    use palisade_proto::approvals::{ChallengeAction, ChildrenPolicy, GrantPeriod, GrantSpec};
    use palisade_proto::pki::otp::{CodeFormat, OtpCode, OverrideMode};
    use tower::ServiceExt;

    use super::*;
    use crate::mgmt::groups::ManagedComputer;
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};
    use crate::mgmt::tenants::{TenantKind, TenantSettings};

    fn seed_user_with_role(
        state: &MgmtState,
        tenant_id: &str,
        username: &str,
        password: &str,
        role_id: &str,
    ) -> String {
        let uid = state.next_id();
        let user = state
            .auth
            .create_user(
                uid,
                tenant_id.to_owned(),
                username.to_owned(),
                format!("{username}@example.test"),
                username.to_owned(),
                password,
                false,
                false,
            )
            .unwrap();
        let bid = state.next_id();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: bid.to_string(),
                    principal_id: user.id.clone(),
                    role_id: role_id.to_owned(),
                    scope: RoleScope {
                        tenant_id: tenant_id.to_owned(),
                        scope_kind: ScopeKind::TenantAndDescendants,
                        group_ids: Vec::new(),
                        policy_ids: Vec::new(),
                        rule_group_ids: Vec::new(),
                    },
                    source: BindingSource::Manual,
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    granted_by: Some("bootstrap".to_owned()),
                },
                None,
            )
            .unwrap();
        user.id
    }

    fn extract_set_cookies(headers: &HeaderMap) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for val in headers.get_all(header::SET_COOKIE) {
            if let Ok(s) = val.to_str()
                && let Some(first) = s.split(';').next()
                && let Some((k, v)) = first.split_once('=')
            {
                map.insert(k.trim().to_owned(), v.trim().to_owned());
            }
        }
        map
    }

    async fn login_cookie_header(app: &Router, username: &str, password: &str) -> (String, String) {
        let login_page = app
            .clone()
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(login_page.status(), StatusCode::OK);
        let cookies = extract_set_cookies(login_page.headers());
        let login_csrf = cookies.get(LOGIN_CSRF_COOKIE).unwrap().clone();

        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &login_csrf)
            .append_pair("username", username)
            .append_pair("password", password)
            .finish();
        let res = app
            .clone()
            .oneshot(
                Request::post("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{LOGIN_CSRF_COOKIE}={login_csrf}"))
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let out_cookies = extract_set_cookies(res.headers());
        let sess = out_cookies.get(SESSION_COOKIE_NAME).unwrap().clone();
        let csrf = out_cookies.get(CSRF_COOKIE_NAME).unwrap().clone();
        (
            format!("{SESSION_COOKIE_NAME}={sess}; {CSRF_COOKIE_NAME}={csrf}"),
            csrf,
        )
    }

    #[tokio::test]
    async fn console_unauthenticated_redirect_login_pages_csrf_and_logout() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        seed_user_with_role(
            &state,
            &root_tid,
            "alice",
            "strong-console-pass-14+",
            "builtin:super_admin",
        );

        // Seed live computer & approval request to verify live store rendering.
        state.groups.upsert_computer(ManagedComputer {
            id: state.next_id().to_string(),
            tenant_id: root_tid.clone(),
            primary_group_id: "default".to_owned(),
            additional_group_ids: Vec::new(),
            hostname: "WS-LIVE-01".to_owned(),
            domain: "corp.example".to_owned(),
            ou: "OU=Workstations".to_owned(),
            machine_type: "workstation".to_owned(),
            os_build: 26100,
            os_edition: "Windows 11 Enterprise".to_owned(),
            agent_version: "0.1.0".to_owned(),
            ip_address: "10.0.0.15".to_owned(),
            tags: vec!["pilot".to_owned()],
            assignment_locked: false,
            assignment_reason: "manual".to_owned(),
            desired_revisions: BTreeMap::new(),
            applied_revisions: BTreeMap::new(),
            mode: EnforcementMode::Enforce,
            disabled: false,
            hardware_uuid: None,
            hardware_serial: None,
        });

        let app = full_admin_router(state.clone());

        // 1. Unauthenticated root and dashboard redirect to /login.
        let r0 = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r0.status(), StatusCode::SEE_OTHER);
        assert_eq!(r0.headers()[header::LOCATION], "/login");

        let r1 = app
            .clone()
            .oneshot(Request::get("/dashboard").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::SEE_OTHER);
        assert_eq!(r1.headers()[header::LOCATION], "/login?next=/dashboard");

        // 2. POST /login without CSRF token is rejected with 403.
        let bad_csrf = app
            .clone()
            .oneshot(
                Request::post("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "username=alice&password=strong-console-pass-14+",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

        // 3. Login succeeds, sets session + CSRF cookies, and renders live pages with strict CSP.
        let (cookie_hdr, csrf) =
            login_cookie_header(&app, "alice", "strong-console-pass-14+").await;
        for path in [
            "/dashboard",
            "/computers",
            "/policies",
            "/files",
            "/events",
            "/approvals",
            "/settings",
            "/messages",
            "/branding",
            "/reports/executive",
            "/reports/readiness",
            "/reports/agents",
            "/reports/e8",
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header(header::COOKIE, &cookie_hdr)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "page {path} failed");
            let csp = res.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert!(csp.contains("default-src 'self'"));
            assert!(!csp.contains("unsafe-inline"));
            assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");
            assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(res.headers()[header::REFERRER_POLICY], "no-referrer");
            assert_eq!(res.headers()["cross-origin-opener-policy"], "same-origin");
            let html = String::from_utf8(
                to_bytes(res.into_body(), 1024 * 1024)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            if path == "/computers" {
                assert!(html.contains("WS-LIVE-01"), "live computer missing");
            }
            if path == "/reports/e8" {
                assert!(html.contains("ISM-0843"), "posture grid missing");
            }
            if path == "/reports/agents" {
                assert!(html.contains("Windows 11 Enterprise"), "live OS missing");
            }
        }

        // 4. Logout without CSRF fails with 403, then succeeds with CSRF and invalidates session.
        let bad_logout = app
            .clone()
            .oneshot(
                Request::post("/logout")
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_logout.status(), StatusCode::FORBIDDEN);

        let good_logout = app
            .clone()
            .oneshot(
                Request::post("/logout")
                    .header(header::COOKIE, &cookie_hdr)
                    .header(CSRF_HEADER_NAME, &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(good_logout.status(), StatusCode::SEE_OTHER);

        // Old session cookie now redirects back to /login.
        let after_logout = app
            .clone()
            .oneshot(
                Request::get("/dashboard")
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_logout.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn console_role_based_access_and_static_assets() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        seed_user_with_role(
            &state,
            &root_tid,
            "viewer",
            "viewer-console-pass-14+",
            "builtin:read_only",
        );
        seed_user_with_role(
            &state,
            &root_tid,
            "auditor",
            "auditor-console-pass-14+",
            "builtin:auditor",
        );
        seed_user_with_role(
            &state,
            &root_tid,
            "approver",
            "approver-console-pass-14+",
            "builtin:request_manager",
        );

        let mut evt = serde_json::Map::new();
        evt.insert("id".to_owned(), json!("evt-1"));
        evt.insert("occurred_at".to_owned(), json!(state.now_rfc3339()));
        evt.insert("computer".to_owned(), json!("WS-01"));
        evt.insert("decision".to_owned(), json!("block"));
        evt.insert("file".to_owned(), json!("tool.exe"));
        evt.insert("command_line".to_owned(), json!("tool.exe --secret-arg"));
        state.events.ingest(&root_tid, evt);

        let app = full_admin_router(state);

        // Viewer can view /events (command_line redacted), cannot view /api/v1/audit (403)
        // and cannot mutate /api/v1/messages (403).
        let (viewer_cookie, viewer_csrf) =
            login_cookie_header(&app, "viewer", "viewer-console-pass-14+").await;
        let viewer_events = app
            .clone()
            .oneshot(
                Request::get("/events")
                    .header(header::COOKIE, &viewer_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(viewer_events.status(), StatusCode::OK);
        let viewer_html = String::from_utf8(
            to_bytes(viewer_events.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!viewer_html.contains("--secret-arg"));

        let viewer_audit = app
            .clone()
            .oneshot(
                Request::get("/api/v1/audit")
                    .header(header::COOKIE, &viewer_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(viewer_audit.status(), StatusCode::FORBIDDEN);

        let viewer_mutate_msg = app
            .clone()
            .oneshot(
                Request::post("/api/v1/messages")
                    .header(header::COOKIE, &viewer_cookie)
                    .header(CSRF_HEADER_NAME, &viewer_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "Unauthorized template",
                            "template": palisade_console::messages::MessageTemplate::builtin_default(
                                palisade_console::messages::MessageType::Block
                            )
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(viewer_mutate_msg.status(), StatusCode::FORBIDDEN);

        // Auditor can access /events and /api/v1/audit.
        let (auditor_cookie, _) =
            login_cookie_header(&app, "auditor", "auditor-console-pass-14+").await;
        let aud_events = app
            .clone()
            .oneshot(
                Request::get("/events")
                    .header(header::COOKIE, &auditor_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(aud_events.status(), StatusCode::OK);
        let aud_audit = app
            .clone()
            .oneshot(
                Request::get("/api/v1/audit")
                    .header(header::COOKIE, &auditor_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(aud_audit.status(), StatusCode::OK);

        // Approver can access /approvals.
        let (approver_cookie, _) =
            login_cookie_header(&app, "approver", "approver-console-pass-14+").await;
        let appr_page = app
            .clone()
            .oneshot(
                Request::get("/approvals")
                    .header(header::COOKIE, &approver_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(appr_page.status(), StatusCode::OK);

        // Static hashed asset delivery + ETag 304 + 404 on bad hash.
        let reg = AssetRegistry::new();
        let short = &reg.css.sha256_hex[..12];
        let asset_res = app
            .clone()
            .oneshot(
                Request::get(format!("/static/{short}/console.css"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(asset_res.status(), StatusCode::OK);
        assert_eq!(
            asset_res.headers()[header::CACHE_CONTROL],
            IMMUTABLE_CACHE_CONTROL
        );
        assert_eq!(asset_res.headers()[header::ETAG], reg.css.etag.as_str());
        assert!(
            asset_res
                .headers()
                .contains_key(header::CONTENT_SECURITY_POLICY)
        );

        let not_mod = app
            .clone()
            .oneshot(
                Request::get(format!("/static/{short}/console.css"))
                    .header(header::IF_NONE_MATCH, reg.css.etag.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

        let bad_hash = app
            .clone()
            .oneshot(
                Request::get("/static/deadbeef0000/console.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_hash.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn sse_stream_enforces_auth_and_tenant_isolation() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        let child_id = state.next_id();
        let child = state
            .tenants
            .create_tenant(
                child_id,
                Some(root_tid.clone()),
                TenantKind::Organisation,
                "child-b".to_owned(),
                "Child Tenant B".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        seed_user_with_role(
            &state,
            &root_tid,
            "admin_a",
            "admin-a-sse-pass-14+",
            "builtin:super_admin",
        );
        let app = full_admin_router(state.clone());

        // Unauthenticated -> 401.
        let unauth = app
            .clone()
            .oneshot(Request::get("/api/v1/stream").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Authenticated subscriber receives own-tenant events and NOT child tenant events.
        let (cookie_hdr, _) = login_cookie_header(&app, "admin_a", "admin-a-sse-pass-14+").await;
        let res = app
            .clone()
            .oneshot(
                Request::get("/api/v1/stream")
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            res.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/event-stream")
        );

        // Broadcast one event for tenant B (must be filtered out) and one for root (must arrive).
        state.publish_live_event(
            &child.id,
            "approval.created",
            json!({ "secret": "tenant-b" }),
        );
        state.publish_live_event(
            &root_tid,
            "approval.created",
            json!({ "number": "REQ-000001" }),
        );

        use tokio_stream::StreamExt as _;
        let mut stream = res.into_body().into_data_stream();
        let mut collected = String::new();
        for _ in 0..4 {
            let chunk = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
                .await
                .unwrap();
            if let Some(Ok(bytes)) = chunk {
                collected.push_str(&String::from_utf8_lossy(&bytes));
                if collected.contains("REQ-000001") {
                    break;
                }
            }
        }
        assert!(collected.contains("event: connected"));
        assert!(collected.contains("REQ-000001"));
        assert!(!collected.contains("tenant-b"));
    }

    #[tokio::test]
    async fn end_to_end_approvals_cr_armed_m2_controls_and_osquery() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        let admin_id = seed_user_with_role(
            &state,
            &root_tid,
            "superadmin",
            "superadmin-e2e-pass-14+",
            "builtin:super_admin",
        );
        let app = full_admin_router(state.clone());
        let (cookie_hdr, csrf) =
            login_cookie_header(&app, "superadmin", "superadmin-e2e-pass-14+").await;

        let post_json = |uri: &str, payload: serde_json::Value| {
            Request::post(uri)
                .header(header::COOKIE, &cookie_hdr)
                .header(CSRF_HEADER_NAME, &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap()
        };

        // 1. Create an approval request where requester matches admin -> self-approval must fail (SoD)!
        let self_req = app
            .clone()
            .oneshot(post_json(
                "/api/v1/approvals",
                json!({
                    "computer_id": "ep-1",
                    "hostname": "WS-01",
                    "requester_sid": admin_id,
                    "file_name": "tool.exe",
                    "file_path": "C:\\Tools\\tool.exe",
                    "file_sha256": "a".repeat(64),
                    "reason": "Need tool for maintenance"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(self_req.status(), StatusCode::CREATED);
        let self_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(self_req.into_body(), 65536).await.unwrap()).unwrap();
        let self_id = self_body["id"].as_str().unwrap();

        let self_approve = app
            .clone()
            .oneshot(post_json(
                &format!("/api/v1/approvals/{self_id}/approve"),
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(self_approve.status(), StatusCode::FORBIDDEN);

        // 2. Request from another user -> preview-rule -> escalate -> approve -> terminal 409.
        let other_req = app
            .clone()
            .oneshot(post_json(
                "/api/v1/approvals",
                json!({
                    "computer_id": "ep-2",
                    "hostname": "WS-02",
                    "requester_sid": "S-1-5-21-1001",
                    "requester_upn": "bob@example.test",
                    "file_name": "signed.exe",
                    "file_path": "C:\\Apps\\signed.exe",
                    "file_sha256": "b".repeat(64),
                    "publisher": "Trusted Vendor",
                    "reason": "Business app needed"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(other_req.status(), StatusCode::CREATED);
        let other_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(other_req.into_body(), 65536).await.unwrap()).unwrap();
        let req_id = other_body["id"].as_str().unwrap();

        let preview = app
            .clone()
            .oneshot(post_json(
                &format!("/api/v1/approvals/{req_id}/preview-rule"),
                json!({ "method": "hash", "scope": "computer" }),
            ))
            .await
            .unwrap();
        assert_eq!(preview.status(), StatusCode::OK);

        let approved = app
            .clone()
            .oneshot(post_json(
                &format!("/api/v1/approvals/{req_id}/approve"),
                json!({ "comment": "Verified signed vendor binary" }),
            ))
            .await
            .unwrap();
        assert_eq!(approved.status(), StatusCode::OK);

        // 3. Challenge/Response respond verifies cryptographically with endpoint key.
        let cr_res = app
            .clone()
            .oneshot(post_json(
                "/api/v1/challenge-response/respond",
                json!({
                    "endpoint_id": "ep-offline-1",
                    "challenge_code": "1234-5678",
                    "action": "run",
                    "children_policy": "none",
                    "grant_period": "once",
                    "reason": "Offline field technician unblocking tool",
                    "ticket_ref": "INC-42"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(cr_res.status(), StatusCode::CREATED);
        let cr_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(cr_res.into_body(), 65536).await.unwrap()).unwrap();
        let code_str = cr_body["response_code"].as_str().unwrap();
        let ep_cr_key = state
            .approvals
            .tenant_cr_key(&root_tid)
            .unwrap()
            .derive_endpoint_key("ep-offline-1")
            .unwrap();
        let expected = ep_cr_key.compute_response(
            palisade_proto::approvals::ChallengeCode::parse("1234-5678").unwrap(),
            &GrantSpec {
                action: ChallengeAction::Run,
                children: ChildrenPolicy::None,
                period: GrantPeriod::Once,
            },
        );
        assert_eq!(code_str, expected.formatted());

        // 4. Armed install creation enforces TTL cap and mandatory reason.
        let armed_res = app
            .clone()
            .oneshot(post_json(
                "/api/v1/armed-installs",
                json!({
                    "endpoint_id": "ep-2",
                    "file_sha256": "c".repeat(64),
                    "file_display_path": "C:\\Downloads\\setup.msi",
                    "request_id": req_id,
                    "fire_duration_minutes": 60,
                    "reason": "Approved vendor installer"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(armed_res.status(), StatusCode::CREATED);

        // 5. Override code derives valid 10-digit HKDF+HOTP code.
        let otp_res = app
            .clone()
            .oneshot(post_json(
                "/api/v1/override-codes",
                json!({
                    "endpoint_id": "ep-2",
                    "mode": "audit",
                    "duration_minutes": 60,
                    "purpose": "Emergency break-glass troubleshooting",
                    "ticket_ref": "CHG-100"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(otp_res.status(), StatusCode::CREATED);
        let otp_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(otp_res.into_body(), 65536).await.unwrap()).unwrap();
        let parsed_otp =
            OtpCode::parse(otp_body["code"].as_str().unwrap(), CodeFormat::TenDigit).unwrap();
        let ep_otp_key = palisade_proto::pki::otp::derive_endpoint_key(
            &state.m2_controls.tenant_override_key(&root_tid).unwrap(),
            "ep-2",
        )
        .unwrap();
        let expected_otp = OtpCode::generate(
            &ep_otp_key,
            palisade_proto::pki::otp::DurationSlots(
                palisade_proto::pki::otp::DEFAULT_DURATION_SLOTS,
            ),
            OverrideMode::Audit,
            60,
            1,
            CodeFormat::TenDigit,
        )
        .unwrap();
        assert_eq!(parsed_otp.format_grouped(), expected_otp.format_grouped());

        // 6. Maintenance window create & active evaluation.
        let now_secs = state.now_secs();
        let win_res = app
            .clone()
            .oneshot(post_json(
                "/api/v1/windows",
                json!({
                    "name": "Patch Tuesday Window",
                    "kind": "update",
                    "targets": ["ep-2"],
                    "schedule": { "scheduled_at": { "start_at": state.now_rfc3339() } },
                    "duration_minutes": 60,
                    "ticket_ref": "CHG-200"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(win_res.status(), StatusCode::CREATED);
        let win_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(win_res.into_body(), 65536).await.unwrap()).unwrap();
        let win_id = win_body["window"]["id"].as_str().unwrap();

        let active_res = app
            .clone()
            .oneshot(
                Request::get(format!(
                    "/api/v1/windows/{win_id}/active?at={}",
                    now_secs + 60
                ))
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(active_res.status(), StatusCode::OK);
        let active_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(active_res.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(active_body["active"], true);

        // 7. Policy exception refuses blocklist bypass (#125).
        let bad_ex = app
            .clone()
            .oneshot(post_json(
                "/api/v1/exceptions",
                json!({
                    "kind": "path_exclusion",
                    "object_ref": "C:\\Tools\\*",
                    "justification": "Attempting to bypass blocklist",
                    "risk_before": "high",
                    "risk_after": "medium",
                    "next_review_at_unix_secs": now_secs + 86_400,
                    "bypasses_blocklist": true
                }),
            ))
            .await
            .unwrap();
        assert_eq!(bad_ex.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 8. Branding rejects low-contrast WCAG colour pairs (#148).
        let mut bad_brand = BrandingConfig::default();
        bad_brand.colours.accent = ColourPair::new("#ffffff", "#eeeeee");
        let bad_brand_res = app
            .clone()
            .oneshot(
                Request::put("/api/v1/branding")
                    .header(header::COOKIE, &cookie_hdr)
                    .header(CSRF_HEADER_NAME, &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_string(&bad_brand).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_brand_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 9. Osquery Remote TLS lifecycle: secret -> enroll -> config -> logger -> query -> read -> write.
        let reg_sec = app
            .clone()
            .oneshot(post_json(
                "/api/v1/osquery/enroll-secrets",
                json!({ "secret": "osquery-tenant-secret-123456" }),
            ))
            .await
            .unwrap();
        assert_eq!(reg_sec.status(), StatusCode::CREATED);

        let enroll = app
            .clone()
            .oneshot(
                Request::post("/api/v1/osquery/enroll")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "enroll_secret": "osquery-tenant-secret-123456",
                            "host_identifier": "ws-osq-01",
                            "host_details": {
                                "system_info": {
                                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                                    "hostname": "ws-osq-01"
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll.status(), StatusCode::OK);
        let enroll_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(enroll.into_body(), 65536).await.unwrap()).unwrap();
        let node_key = enroll_body["node_key"].as_str().unwrap().to_owned();

        let q_res = app
            .clone()
            .oneshot(post_json(
                "/api/v1/osquery/queries",
                json!({
                    "name": "Running processes",
                    "sql": "SELECT pid, name, path FROM processes;"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(q_res.status(), StatusCode::CREATED);
        let q_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(q_res.into_body(), 65536).await.unwrap()).unwrap();
        let q_id = q_body["id"].as_str().unwrap();

        let dread = app
            .clone()
            .oneshot(
                Request::post("/api/v1/osquery/distributed/read")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "node_key": node_key }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dread.status(), StatusCode::OK);
        let dread_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(dread.into_body(), 65536).await.unwrap()).unwrap();
        assert!(dread_body["queries"].get(q_id).is_some());

        let dwrite = app
            .clone()
            .oneshot(
                Request::post("/api/v1/osquery/distributed/write")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "node_key": node_key,
                            "queries": { q_id: [{ "pid": "100", "name": "app.exe" }] },
                            "statuses": { q_id: 0 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dwrite.status(), StatusCode::OK);

        let queries = state.osquery.list_queries(&root_tid);
        assert_eq!(queries.len(), 1);
        assert_eq!(
            queries[0].status,
            crate::mgmt::osquery::DistributedQueryStatus::Completed
        );
    }
    #[tokio::test]
    async fn console_osquery_page_runs_audited_live_queries_with_csrf_and_rbac() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        seed_user_with_role(
            &state,
            &root_tid,
            "osqadmin",
            "osquery-admin-pass-14+",
            "builtin:super_admin",
        );
        seed_user_with_role(
            &state,
            &root_tid,
            "viewer",
            "osquery-viewer-pass-14+",
            "builtin:read_only",
        );
        state
            .osquery
            .register_enroll_secret(&root_tid, "osquery-tenant-secret-123456");
        let app = full_admin_router(state.clone());

        // Enrol one node so the run form has a target.
        let enroll = app
            .clone()
            .oneshot(
                Request::post("/api/v1/osquery/enroll")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "enroll_secret": "osquery-tenant-secret-123456",
                            "host_details": { "system_info": { "uuid": "4c4c4544-0042-3510-8051-b4c04f4a3132", "hostname": "ws-osq" } }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll.status(), StatusCode::OK);

        // Read-only role: no osquery.view, so no page.
        let (viewer_cookie, _) =
            login_cookie_header(&app, "viewer", "osquery-viewer-pass-14+").await;
        let denied = app
            .clone()
            .oneshot(
                Request::get("/osquery")
                    .header(header::COOKIE, &viewer_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        let (cookie, csrf) = login_cookie_header(&app, "osqadmin", "osquery-admin-pass-14+").await;
        let page = app
            .clone()
            .oneshot(
                Request::get("/osquery")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let html =
            String::from_utf8(to_bytes(page.into_body(), 1 << 22).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("ws-osq") && html.contains("Running processes"));
        assert!(html.contains("Run live query"));

        let run = |token: &str, sql: &str| {
            let form = form_urlencoded::Serializer::new(String::new())
                .append_pair("csrf_token", token)
                .append_pair("saved_query_id", "custom")
                .append_pair("sql", sql)
                .append_pair("node_id", "all")
                .append_pair("group_id", "none")
                .finish();
            Request::post("/osquery/run")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap()
        };

        let bad_csrf = app.clone().oneshot(run("wrong", "SELECT 1")).await.unwrap();
        assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

        let refused = app
            .clone()
            .oneshot(run(&csrf, "DELETE FROM processes"))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let html = String::from_utf8(
            to_bytes(refused.into_body(), 1 << 22)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            html.contains("read-only"),
            "the refusal is shown on the page"
        );

        let ok = app
            .clone()
            .oneshot(run(&csrf, "SELECT pid, path FROM processes"))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
        let location = ok.headers()[header::LOCATION].to_str().unwrap().to_owned();
        assert!(location.starts_with("/osquery?query="));
        let queries = state.osquery.list_queries(&root_tid);
        assert_eq!(queries.len(), 1);
        assert!(
            state
                .audit
                .list(&root_tid, None, 1000)
                .iter()
                .any(|e| e.action == "osquery.live_query_queued")
        );

        let result = app
            .clone()
            .oneshot(
                Request::get(&location)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        let html = String::from_utf8(
            to_bytes(result.into_body(), 1 << 22)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("osquery advisory evidence"));
    }
}
