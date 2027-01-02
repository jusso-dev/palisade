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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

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
    ApprovalQueueTab, ApprovalRequestRow, ApprovalsSection, ApprovalsView, ExceptionOverrideRow,
    render_approvals_page,
};
use palisade_console::pages::computers::{
    ComputerRow, ComputersListView, render_computers_list_page,
};
use palisade_console::pages::dashboard::{DashboardView, RankedCount, render_dashboard_page};
use palisade_console::pages::events::{EventsSearchView, ExecutionEventRow, render_events_page};
use palisade_console::pages::files::render_files_list_page;
use palisade_console::pages::login::{
    LoginView, SsoProviderButton, TotpEnrolmentView, render_login_page, render_totp_enrolment_page,
};
use palisade_console::pages::osquery::{
    LiveQueryRow, NodeResultView, OsqueryNodeRow, OsqueryView, QueryResultView, SavedQueryRow,
    TargetOption, render_osquery_page,
};
use palisade_console::pages::policies::{
    MessageDesignerView, PolicyProblem, PolicySummaryRow, render_message_designer_page,
    render_policies_list_page,
};
use palisade_console::pages::settings::{
    HealthCheckRow, PersonalTokenRow, RoleBindingRow, RoleOption, SessionTokenRow, SettingsView,
    UserRoleRow, render_settings_page,
};
use palisade_console::shell::{
    Breadcrumb, ConsoleContext, ConsoleTheme, TenantNode, render_app_shell, render_badge,
    render_error_page,
};
use palisade_policy::exceptions::register::ExceptionStatus;
use palisade_policy::exceptions::windows::WindowStatus;
use palisade_policy::static_lint::LintReport;
use palisade_proto::approvals::governance::SlaState;
use palisade_proto::approvals::{ApprovalRequest, RequestStatus};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_stream::Stream;

use crate::mgmt::MgmtState;
use crate::mgmt::api::{IndicatorState, evaluate_server_health};
use crate::mgmt::approvals::sla_for_request;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::auth::{
    AccountStatus, AuthError, CSRF_COOKIE_NAME, CSRF_HEADER_NAME, Principal, SESSION_COOKIE_NAME,
    TotpAlgorithm, clear_cookie, ct_eq, extract_cookie_from_headers, format_csrf_cookie,
    format_session_cookie, ip_matches_binding, random_token_256,
};
use crate::mgmt::deploy::DeploymentState;
use crate::mgmt::groups::{EnforcementMode, ManagedComputer};
use crate::mgmt::identity::ConnectionKind;
use crate::mgmt::m2_controls::{
    MaintenanceWindowRecord, OverrideCodeGrantRecord, OverrideCodeStatus,
};
use crate::mgmt::policy_lifecycle::{DraftStatus, ManagedPolicy};
use crate::mgmt::pql::PqlDomain;
use crate::mgmt::rbac::{PermSet, ScopeKind};
use crate::mgmt::routes::{
    RouteAccess, audit_action, authorize_request, client_ip_from_headers, next_id_or_500,
    parse_query_map, problem_resp, request_id_from_headers, resolve_client_ip_middleware,
    resolve_principal, user_agent_from_headers,
};
use crate::mgmt::tenants::{SupportAccessVerdict, check_ip_access, evaluate_support_access};

mod pages;
mod reports;

/// Cookie holding the tenant selected with the console's tenant switcher.
const TENANT_COOKIE: &str = "__Host-palisade_tenant";

/// Cookie name used for pre-login double-submit CSRF verification on `POST /login`.
const LOGIN_CSRF_COOKIE: &str = "palisade_login_csrf";

/// Mounts all server-rendered `palisade-console` HTML pages and hashed static
/// asset routes onto an axum [`Router`].
pub fn router(state: MgmtState) -> Router {
    Router::new()
        .route("/", get(console_root))
        .route("/login", get(console_login_get).post(console_login_post))
        .route("/logout", post(console_logout_post))
        .route(
            "/mfa/enrol",
            get(console_mfa_enrol_get).post(console_mfa_enrol_post),
        )
        .route("/dashboard", get(console_dashboard))
        .route("/tenant", post(pages::console_tenant_post))
        .route(
            "/tenant/reset",
            get(pages::console_tenant_reset_get).post(pages::console_tenant_reset_post),
        )
        .route("/live/summary", get(pages::console_live_summary))
        .route("/search", get(pages::console_search))
        .route("/computers", get(console_computers))
        .route("/computers/groups", get(pages::console_groups))
        .route("/computers/assignment-rules", get(pages::console_groups))
        .route("/computers/groups/{id}", get(pages::console_group_detail))
        .route("/computers/enrolment", get(pages::console_enrolment))
        .route("/computers/{id}", get(pages::console_computer_detail))
        .route("/policies", get(console_policies))
        .route("/policies/rule-groups", get(pages::console_policy_feeds))
        .route("/policies/blocklists", get(pages::console_policy_feeds))
        .route("/policies/deployments", get(pages::console_policy_feeds))
        .route("/policies/messages", get(pages::console_policy_messages))
        .route("/policies/{id}", get(pages::console_policy_detail))
        .route("/policies/{id}/rules", post(pages::console_policy_add_rule))
        .route("/files", get(console_files))
        .route("/files/publishers", get(pages::console_publishers))
        .route("/files/applications", get(pages::console_publishers))
        .route("/files/{sha}", get(pages::console_file_detail))
        .route("/osquery", get(console_osquery))
        .route("/osquery/run", post(console_osquery_run))
        .route("/events", get(console_events))
        .route("/events/export", get(pages::console_events_export))
        .route("/events/audit", get(pages::console_admin_audit))
        .route("/events/saved-searches", get(pages::console_saved_searches))
        .route("/events/{id}", get(pages::console_event_detail))
        .route("/approvals", get(console_approvals))
        .route("/approvals/exceptions", get(pages::console_exceptions))
        .route(
            "/approvals/challenge-response",
            get(pages::console_challenge_response),
        )
        .route("/approvals/catalogue", get(pages::console_catalogue))
        .route("/approvals/{number}", get(pages::console_approval_detail))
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
        // Outside everything that reads state, credentials included.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::mgmt::persist::layer,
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
        // An error page is meant for the reader, so the server must not
        // replace it with a problem document.
        axum::Extension(crate::http::ProtocolErrorBody),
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

/// Adds the tenant chosen in the switcher as the API's tenant header, so
/// console pages and the management API resolve and check it the same way.
fn with_selected_tenant(headers: &HeaderMap) -> HeaderMap {
    let mut out = headers.clone();
    if !out.contains_key("palisade-tenant")
        && !out.contains_key("x-palisade-tenant")
        && let Some(v) = extract_cookie_from_headers(headers, TENANT_COOKIE)
            .filter(|v| !v.is_empty())
            .and_then(|v| HeaderValue::from_str(v).ok())
    {
        out.insert("palisade-tenant", v);
    }
    out
}

/// `Set-Cookie` value selecting `tenant`, or clearing the selection.
fn tenant_cookie(tenant: Option<&str>) -> String {
    tenant.map_or_else(
        || clear_cookie(TENANT_COOKIE),
        |t| format!("{TENANT_COOKIE}={t}; Path=/; Secure; HttpOnly; SameSite=Strict"),
    )
}

/// Renders an HTML error page for a console request.
fn console_error(
    state: &MgmtState,
    headers: &HeaderMap,
    status: StatusCode,
    title: &str,
    detail: &str,
) -> Response {
    let ctx = build_unauthenticated_context(state, extract_csrf_cookie(headers));
    let back = if extract_cookie_from_headers(headers, TENANT_COOKIE).is_some_and(|v| !v.is_empty())
    {
        ("/tenant/reset", "Back to your own tenant")
    } else {
        ("/dashboard", "Back to dashboard")
    };
    html_response(status, render_error_page(&ctx, title, detail, back))
}

/// Turns an API refusal into a sign-in redirect or an HTML error page.
fn console_denied(
    state: &MgmtState,
    headers: &HeaderMap,
    path: &str,
    raw_q: Option<&str>,
    refused: Response,
) -> Response {
    let status = refused.status();
    if status == StatusCode::UNAUTHORIZED {
        let target = match raw_q.filter(|q| !q.is_empty()) {
            Some(q) => format!("{path}?{q}"),
            None => path.to_owned(),
        };
        let next = palisade_console::html::url_encode(&target).replace("%2F", "/");
        return Redirect::to(&format!("/login?next={next}")).into_response();
    }
    let problem = refused.extensions().get::<crate::problem::Problem>();
    let mut res = console_error(
        state,
        headers,
        status,
        problem.map_or("Request refused", |p| p.title),
        problem.map_or("The server refused this request.", |p| p.detail.as_str()),
    );
    if let Some(v) = refused.headers().get(header::RETRY_AFTER) {
        res.headers_mut().insert(header::RETRY_AFTER, v.clone());
    }
    res
}

/// Authorises a console page exactly as the management API authorises a
/// route: rate limit, session, selected tenant, tenant network policy,
/// support access and role scope. Pages show tenant-wide data, so a role
/// scoped to single groups or policies does not open them.
#[allow(clippy::result_large_err)]
async fn require_console_page(
    state: &MgmtState,
    headers: &HeaderMap,
    path: &str,
    raw_q: Option<&str>,
    required_perm: &'static str,
) -> Result<Principal, Response> {
    authorize_request(
        state,
        &with_selected_tenant(headers),
        &Method::GET,
        RouteAccess::Permission {
            perm: required_perm,
            step_up: false,
        },
        None,
    )
    .await
    .map_err(|r| console_denied(state, headers, path, raw_q, *r))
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
        .filter(|t| {
            t.id == principal.home_tenant
                || t.id == principal.acting_tenant
                || principal.permissions.contains("tenant.impersonate")
                || state.rbac.principal_has_binding_in_tenant(
                    &principal.id,
                    &t.id,
                    &state.tenants.ancestors_of(&t.id),
                    state.now_secs(),
                )
        })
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
            role_names(state, &principal.id)
        },
        permissions: perms,
        active_tenant_id: tenant_id.clone(),
        active_tenant_name: tenant_name,
        tenant_tree,
        impersonating_tenant: principal.on_behalf_of_tenant.as_ref().map(|id| {
            state
                .tenants
                .get(id)
                .map_or_else(|| id.clone(), |t| t.display_name)
        }),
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

/// The roles bound to a principal, for display.
fn role_names(state: &MgmtState, principal_id: &str) -> String {
    let names: BTreeSet<String> = state
        .rbac
        .bindings_for_principal(principal_id)
        .into_iter()
        .map(|b| {
            state
                .rbac
                .get_role(&b.role_id)
                .map_or(b.role_id, |r| r.name)
        })
        .collect();
    if names.is_empty() {
        "No role".to_owned()
    } else {
        names.into_iter().collect::<Vec<_>>().join(", ")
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

/// A same-origin path to return to after sign-in. Browsers read `\\` as `/`
/// and drop tabs and newlines, so `/\\host` and `/<tab>/host` leave the site
/// just as `//host` does.
fn safe_next_path(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        Some(p)
            if p.starts_with('/')
                && !p.starts_with("//")
                && !p.contains('\\')
                && !p.chars().any(char::is_control) =>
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

fn login_sso_providers(state: &MgmtState, tenant_id: &str) -> (bool, bool, Vec<SsoProviderButton>) {
    let mut providers: Vec<SsoProviderButton> = state
        .identity
        .list_connections(tenant_id)
        .into_iter()
        .filter(|c| c.enabled)
        .filter_map(|c| {
            let protocol = match c.kind {
                ConnectionKind::Oidc(_) => "oidc",
                ConnectionKind::Saml(_) => "saml",
                ConnectionKind::Ldap(_) | ConnectionKind::Scim(_) => return None,
            };
            Some(SsoProviderButton {
                id: c.id,
                label: c.name,
                protocol: protocol.to_owned(),
            })
        })
        .collect();
    providers.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.id.cmp(&b.id)));
    let oidc_enabled = providers.iter().any(|p| p.protocol == "oidc");
    let saml_enabled = providers.iter().any(|p| p.protocol == "saml");
    (oidc_enabled, saml_enabled, providers)
}

/// Whether everyone in the tenant may sign in with a password, not only its
/// break-glass administrators.
fn password_for_all(state: &MgmtState, tenant_id: &str) -> bool {
    state
        .tenants
        .get(tenant_id)
        .is_none_or(|t| !t.settings.sso_only)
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
        _ => match random_token_256() {
            Ok(t) => t,
            // Without randomness a token would be guessable: refuse instead.
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
    };
    let root_id = state.root_tenant_id.to_string();
    let tenant_id = q
        .get("tenant")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .and_then(|k| state.tenants.get(k))
        .map_or(root_id, |t| t.id);
    let tenant_settings = state
        .tenants
        .get(&tenant_id)
        .map(|t| t.settings)
        .unwrap_or_default();
    let (oidc_enabled, saml_enabled, sso_providers) = login_sso_providers(&state, &tenant_id);
    let ctx = build_unauthenticated_context(&state, csrf_token.clone());
    let view = LoginView {
        local_login_enabled: !tenant_settings.sso_only,
        oidc_enabled,
        saml_enabled,
        sso_providers,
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

    let client_ip = client_ip_from_headers(&headers);
    let user_agent = user_agent_from_headers(&headers);
    let now_secs = state.now_secs();
    let csrf_val = cookie_csrf.unwrap_or("").to_owned();

    if let Err(retry_after_secs) =
        state
            .rate_limiter
            .check_and_record(&client_ip, "auth_login", 60, now_secs)
    {
        let root_id = state.root_tenant_id.to_string();
        let (oidc_enabled, saml_enabled, sso_providers) = login_sso_providers(&state, &root_id);
        let ctx = build_unauthenticated_context(&state, csrf_val);
        let view = LoginView {
            local_login_enabled: password_for_all(&state, &root_id),
            oidc_enabled,
            saml_enabled,
            sso_providers,
            error_message: Some("Too many sign-in attempts. Please wait and try again.".to_owned()),
            require_totp_field: true,
            next_path: form.get("next").cloned(),
        };
        let mut res = html_response(
            StatusCode::TOO_MANY_REQUESTS,
            render_login_page(&ctx, &view),
        );
        if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
            res.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return res;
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
    let Some(tenant) = state.tenants.get(&tenant_key) else {
        let root_id = state.root_tenant_id.to_string();
        let (oidc_enabled, saml_enabled, sso_providers) = login_sso_providers(&state, &root_id);
        let ctx = build_unauthenticated_context(&state, csrf_val);
        let view = LoginView {
            local_login_enabled: password_for_all(&state, &root_id),
            oidc_enabled,
            saml_enabled,
            sso_providers,
            error_message: Some("Invalid username, password, or verification code.".to_owned()),
            require_totp_field: true,
            next_path: form.get("next").cloned(),
        };
        return html_response(StatusCode::UNAUTHORIZED, render_login_page(&ctx, &view));
    };
    let tenant_id = tenant.id;
    let tenant_settings = tenant.settings;
    let (oidc_enabled, saml_enabled, sso_providers) = login_sso_providers(&state, &tenant_id);

    if !check_ip_access(&tenant_settings, &client_ip) {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "ip-restricted",
            "Forbidden",
            "source IP is blocked by tenant policy",
        );
    }

    let session_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };

    match state
        .auth
        .login_with_policy_async(
            tenant_id.clone(),
            username.to_owned(),
            password.to_owned(),
            totp.map(str::to_owned),
            client_ip.clone(),
            user_agent.clone(),
            tenant_settings.sso_only,
            tenant_settings.mfa_required,
            tenant_settings.idle_timeout_mins * 60,
            tenant_settings.absolute_timeout_mins * 60,
            session_id,
            now_secs,
        )
        .await
    {
        Ok((user, issued)) => {
            let tenant_uuid = tenant_id.parse().unwrap_or(state.root_tenant_id);
            let _ = state
                .record_audit(NewAuditRecord {
                    tenant_id: tenant_uuid,
                    on_behalf_of_tenant: None,
                    actor_id: user.id.clone(),
                    actor_kind: ActorKind::User,
                    actor_display: user.display_name.clone(),
                    auth_method: if issued.summary.auth_method == "password+totp" {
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
                    severity: if user.is_break_glass {
                        AuditSeverity::Critical
                    } else {
                        AuditSeverity::Info
                    },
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
            for name in [LOGIN_CSRF_COOKIE, TENANT_COOKIE] {
                if let Ok(v) = HeaderValue::from_str(&clear_cookie(name)) {
                    res.headers_mut().append(header::SET_COOKIE, v);
                }
            }
            res
        }
        Err(AuthError::LockedOut { retry_after_secs }) => {
            let ctx = build_unauthenticated_context(&state, csrf_val);
            let view = LoginView {
                local_login_enabled: !tenant_settings.sso_only,
                oidc_enabled,
                saml_enabled,
                sso_providers,
                error_message: Some(
                    "Too many failed sign-in attempts. Please wait and try again.".to_owned(),
                ),
                require_totp_field: true,
                next_path: form.get("next").cloned(),
            };
            let mut res = html_response(
                StatusCode::TOO_MANY_REQUESTS,
                render_login_page(&ctx, &view),
            );
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
            res
        }
        Err(err) => {
            if err == AuthError::InvalidCredentials {
                let target_user: String = username.chars().take(256).collect();
                let _ = state
                    .record_audit(NewAuditRecord {
                        tenant_id: tenant_id.parse().unwrap_or(state.root_tenant_id),
                        on_behalf_of_tenant: None,
                        actor_id: "unknown".to_owned(),
                        actor_kind: ActorKind::User,
                        actor_display: target_user.clone(),
                        auth_method: AuthMethod::Password,
                        session_id: None,
                        source_ip: client_ip,
                        user_agent,
                        channel: AuditChannel::Console,
                        action: "console.login.failure".to_owned(),
                        category: AuditCategory::Auth,
                        outcome: AuditOutcome::Failed,
                        severity: AuditSeverity::Warning,
                        target_type: "session".to_owned(),
                        target_id: String::new(),
                        target_display: target_user,
                        before: None,
                        after: None,
                        reason: None,
                        ticket_ref: None,
                        request_id: request_id_from_headers(&headers),
                        correlation_id: None,
                    })
                    .await;
            }
            // With `sso_only`, any other answer to a right password would tell
            // whether the account is a break-glass one.
            let (status, message) = match err {
                AuthError::MfaEnrollmentRequired if !tenant_settings.sso_only => (
                    StatusCode::FORBIDDEN,
                    "Multi-factor authentication enrolment is required for this tenant.",
                ),
                AuthError::MfaRequired if !tenant_settings.sso_only => (
                    StatusCode::UNAUTHORIZED,
                    "Enter your 6-digit verification code or recovery code to sign in.",
                ),
                _ => (
                    StatusCode::UNAUTHORIZED,
                    "Invalid username, password, or verification code.",
                ),
            };
            let ctx = build_unauthenticated_context(&state, csrf_val);
            let view = LoginView {
                local_login_enabled: !tenant_settings.sso_only,
                oidc_enabled,
                saml_enabled,
                sso_providers,
                error_message: Some(message.to_owned()),
                require_totp_field: true,
                next_path: form.get("next").cloned(),
            };
            html_response(status, render_login_page(&ctx, &view))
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
    audit_action(
        &state,
        &principal,
        &headers,
        "console.logout",
        AuditCategory::Auth,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "session",
        &sess.id,
        &principal.username,
        None,
        None,
        None,
        None,
    )
    .await;
    let mut res = Redirect::to("/login").into_response();
    if let Ok(v) = HeaderValue::from_str(&clear_cookie(SESSION_COOKIE_NAME)) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    for name in [CSRF_COOKIE_NAME, TENANT_COOKIE] {
        if let Ok(v) = HeaderValue::from_str(&clear_cookie(name)) {
            res.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    res
}

async fn console_mfa_enrol_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let Some(principal) = try_authenticate_console(&state, &headers) else {
        return Redirect::to("/login?next=/mfa/enrol").into_response();
    };
    let q = parse_query_map(raw_q.as_deref());
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/mfa/enrol",
        vec![
            Breadcrumb::link("Settings", "/settings"),
            Breadcrumb::current("Enrol MFA"),
        ],
        q,
    );
    let enrolled = state.auth.user_has_verified_mfa(&principal.id);
    let card = el("section")
        .class("card")
        .elem(
            el("div")
                .class("card-header")
                .elem(
                    el("h1")
                        .class("card-title")
                        .text("Set up TOTP Multi-Factor Authentication"),
                )
                .child(if enrolled {
                    render_badge("Authenticator active", "ok")
                } else {
                    render_badge("Authenticator not set up", "warn")
                }),
        )
        .elem(el("p").text(
            "Generate a new TOTP secret, QR code, and 10 single-use recovery codes. \
             Your authenticator becomes active once you verify a live 6-digit code.",
        ))
        .elem(
            el("form")
                .class("inline-form")
                .attr("method", "post")
                .attr("action", "/mfa/enrol")
                .elem(
                    el("input")
                        .attr("type", "hidden")
                        .attr("name", "csrf_token")
                        .attr("value", &ctx.csrf_token),
                )
                .elem(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text("Generate QR Code & Recovery Codes"),
                )
                .text(" ")
                .elem(
                    el("a")
                        .class("btn")
                        .attr("href", "/settings")
                        .text("Back to Settings"),
                ),
        )
        .build();
    html_response(StatusCode::OK, render_app_shell(&ctx, "Enrol MFA", card))
}

async fn console_mfa_enrol_post(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_sess = extract_cookie_from_headers(&headers, SESSION_COOKIE_NAME).unwrap_or("");
    let client_ip = client_ip_from_headers(&headers);
    let user_agent = user_agent_from_headers(&headers);
    let now_secs = state.now_secs();

    let Some(principal) = try_authenticate_console(&state, &headers) else {
        return Redirect::to("/login?next=/mfa/enrol").into_response();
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
        return Redirect::to("/login?next=/mfa/enrol").into_response();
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
            "missing or invalid CSRF token on MFA enrolment",
        );
    }

    let factor_id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let label = form
        .get("label")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.chars().count() <= 100 && !s.chars().any(char::is_control))
        .unwrap_or("Authenticator")
        .to_owned();
    let resp = match state.auth.enrol_totp(
        factor_id,
        &principal.id,
        "Palisade",
        label,
        TotpAlgorithm::Sha1,
    ) {
        Ok(r) => r,
        Err(e) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "MFA enrolment failed",
                e.to_string(),
            );
        }
    };
    audit_action(
        &state,
        &principal,
        &headers,
        "auth.mfa.enrolled",
        AuditCategory::Auth,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "mfa_factor",
        &resp.factor_id,
        &principal.username,
        None,
        None,
        None,
        None,
    )
    .await;
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/mfa/enrol",
        vec![
            Breadcrumb::link("Settings", "/settings"),
            Breadcrumb::current("Enrol MFA"),
        ],
        BTreeMap::new(),
    );
    let view = TotpEnrolmentView {
        factor_id: resp.factor_id,
        account_name: ctx.username.clone(),
        otpauth_uri: resp.otpauth_uri,
        secret_base32: resp.secret_base32,
        recovery_codes: resp.recovery_codes,
    };
    html_response(StatusCode::OK, render_totp_enrolment_page(&ctx, &view))
}

// ============================================================================
// Authenticated Console Pages (Backed by Live Server Stores)
// ============================================================================

async fn console_dashboard(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(
        &state,
        &headers,
        "/dashboard",
        raw_q.as_deref(),
        "tenant.view",
    )
    .await
    {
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
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let now = state.now_secs();
    let active_rollouts = count(
        state
            .deploy
            .list_deployments(tid)
            .iter()
            .filter(|d| {
                matches!(
                    d.state,
                    DeploymentState::Queued | DeploymentState::InProgress | DeploymentState::Paused
                )
            })
            .count(),
    );
    let active_windows_and_overrides = count(
        state
            .m2_controls
            .list_windows(tid)
            .iter()
            .filter(|w| window_open(w))
            .count()
            + state
                .m2_controls
                .list_override_grants(tid)
                .iter()
                .filter(|g| override_open(g, now))
                .count(),
    );
    let groups = state.groups.list_groups(tid);
    let default_groups: BTreeSet<&str> = groups
        .iter()
        .filter(|g| g.built_in && matches!(g.name.as_str(), "Default" | "Unmanaged"))
        .map(|g| g.id.as_str())
        .collect();
    let policies = state.policies.list_policies(tid, false);
    let revisions: Vec<_> = policies
        .iter()
        .filter_map(|p| state.policies.active_revision(tid, &p.id))
        .collect();
    let self_approving: BTreeSet<&str> = groups
        .iter()
        .filter(|g| {
            revisions.iter().any(|r| {
                r.document.self_approval_enabled && g.assigned_policy_ids.contains(&r.policy_id)
            })
        })
        .map(|g| g.id.as_str())
        .collect();
    let today = unix_rfc3339(now).chars().take(10).collect::<String>();
    let rules_due_for_review = count(
        revisions
            .iter()
            .flat_map(|r| &r.document.rules)
            .filter(|r| r.enabled && r.review_by.as_deref().is_some_and(|d| d <= today.as_str()))
            .count(),
    );
    let expiring_exceptions = count(
        state
            .m2_controls
            .list_exceptions(tid)
            .iter()
            .filter(|e| {
                matches!(
                    e.effective_status(now),
                    ExceptionStatus::Active | ExceptionStatus::Expiring
                ) && e
                    .expires_at_unix_secs
                    .is_some_and(|t| t.saturating_sub(now) <= 7 * 86_400)
            })
            .count(),
    );
    let sla_breached_requests = count(
        state
            .approvals
            .list_requests(tid, None)
            .iter()
            .filter(|r| r.status.is_open() && sla_for_request(r, now) == SlaState::Breached)
            .count(),
    );
    let internet_facing_servers = count(
        computers
            .iter()
            .filter(|c| c.machine_type != "workstation" && reports::is_internet_facing(c))
            .count(),
    );
    let servers: BTreeSet<String> = computers
        .iter()
        .filter(|c| c.machine_type != "workstation")
        .map(|c| c.hostname.to_ascii_lowercase())
        .collect();
    // Event-derived figures need the event permission as well.
    let day = if principal.permissions.contains("event.view") {
        reports::day_activity(&state, &principal, &servers)
    } else {
        reports::DayActivity::default()
    };
    let known_rules = if day.rules.is_empty() {
        BTreeMap::new()
    } else {
        reports::known_rules(&state, tid)
    };
    let ranked = |rows: Vec<(String, u64)>, field: &str| -> Vec<RankedCount> {
        rows.into_iter()
            .map(|(label, count)| RankedCount {
                href: format!(
                    "/events?pql={}",
                    palisade_console::html::url_encode(&format!(
                        r#"decision = "block" AND {} = {}"#,
                        match field {
                            "file" => "file.path",
                            "rule" => "rule.id",
                            other => other,
                        },
                        pql_string(&label)
                    ))
                ),
                detail: label.clone(),
                // Paths show their file name; the full path is the tooltip.
                label: match field {
                    "file" => label.rsplit(['\\', '/']).next().filter(|n| !n.is_empty()),
                    "rule" => known_rules.get(&label).map(|r| r.name.as_str()),
                    _ => None,
                }
                .unwrap_or(&label)
                .to_owned(),
                count,
            })
            .collect()
    };
    let e8 = reports::build_e8(&state, &principal);
    let e8_maturity_summary = e8.strategies.first().map_or_else(String::new, |s| {
        format!(
            "{}: ML{} of target ML{}",
            s.name,
            s.achieved_ml(),
            s.target_ml
        )
    });

    let audit_chain = pages::chain_status(&state, tid).await;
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
        online_24h: day.active_hosts,
        mode_enforced,
        mode_audit,
        mode_disabled,
        workstations,
        internet_facing_servers,
        other_servers: other_servers.saturating_sub(internet_facing_servers),
        gap_default_or_unmanaged: count(
            computers
                .iter()
                .filter(|c| default_groups.contains(c.primary_group_id.as_str()))
                .count(),
        ),
        gap_outdated_policy: count(computers.iter().filter(|c| c.policy_outdated()).count()),
        gap_self_approval_enabled: count(
            computers
                .iter()
                .filter(|c| self_approving.contains(c.primary_group_id.as_str()))
                .count(),
        ),
        blocks_24h: day.blocks,
        audit_would_block_24h: day.would_block,
        new_unsigned_24h: day.new_unsigned,
        new_unsigned_servers_24h: day.new_unsigned_servers,
        top_blocked_files: ranked(day.files, "file"),
        top_blocking_rules: ranked(day.rules, "rule"),
        top_blocked_computers: ranked(day.hosts, "computer"),
        sla_breached_requests,
        expiring_exceptions,
        rules_due_for_review,
        pending_requests,
        active_windows_and_overrides,
        pending_deploys,
        active_rollouts,
        server_health_status,
        server_health_summary: format!("{} indicators evaluated", health_snap.indicators.len()),
        e8_maturity_summary,
        ..DashboardView::default()
    };

    html_response(StatusCode::OK, render_dashboard_page(&ctx, &view))
}

async fn console_reports_root() -> Response {
    Redirect::to("/reports/executive").into_response()
}

/// Rows per page of the computers list.
const COMPUTERS_PAGE: usize = 200;

/// Quotes a value as a PQL string literal.
fn pql_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Whether a maintenance window can still take effect.
fn window_open(w: &MaintenanceWindowRecord) -> bool {
    matches!(
        w.window.status,
        WindowStatus::Scheduled | WindowStatus::Armed | WindowStatus::Active
    )
}

/// Whether an issued override code can still be used.
fn override_open(g: &OverrideCodeGrantRecord, now: i64) -> bool {
    matches!(
        g.status,
        OverrideCodeStatus::AwaitingUse | OverrideCodeStatus::Active
    ) && g.expires_at_unix_secs > now
}

fn or_dash(s: String) -> String {
    if s.is_empty() { "—".to_owned() } else { s }
}

fn computer_row(
    tenant: &str,
    c: ManagedComputer,
    group_names: &BTreeMap<String, String>,
    activity: &BTreeMap<String, reports::HostActivity>,
) -> ComputerRow {
    let mode = if c.disabled {
        "disabled"
    } else {
        match c.mode {
            EnforcementMode::Enforce => "enforce",
            EnforcementMode::Audit => "audit",
            EnforcementMode::PassThrough => "pass_through",
        }
    };
    let outdated = c.policy_outdated();
    let seen = activity.get(&c.hostname.to_ascii_lowercase());
    let mut health_flags = Vec::new();
    if let Some(d) = &c.device {
        if d.quarantined {
            health_flags.push("quarantined".to_owned());
        }
        if d.duplicate_suspected {
            health_flags.push("possible duplicate".to_owned());
        }
        health_flags.extend(d.health.clone().filter(|h| h != "healthy"));
    }
    ComputerRow {
        group: group_names
            .get(&c.primary_group_id)
            .cloned()
            .unwrap_or_else(|| c.primary_group_id.clone()),
        id: c.id,
        name: c.hostname,
        tenant: tenant.to_owned(),
        mode: mode.to_owned(),
        machine_type: c.machine_type,
        os_version: if c.os_edition.is_empty() {
            format!("Build {}", c.os_build)
        } else {
            c.os_edition
        },
        agent_version: if c.agent_version.is_empty() {
            "unknown".to_owned()
        } else {
            c.agent_version
        },
        connectivity: match &c.device {
            Some(d) => d.connectivity.clone(),
            None if c.disabled => "disabled".to_owned(),
            None => "enrolled".to_owned(),
        },
        last_checkin: match &c.device {
            Some(d) => d
                .last_checkin
                .clone()
                .unwrap_or_else(|| "Not checked in yet".to_owned()),
            None => seen.map_or_else(
                || "No events in 30 days".to_owned(),
                |a| unix_rfc3339(a.last_seen_secs),
            ),
        },
        policy_sync: if outdated {
            "Update pending"
        } else if c.device.as_ref().map_or_else(
            || c.applied_revisions.is_empty(),
            |d| d.desired_policy_version.is_none(),
        ) {
            "No policy"
        } else {
            "Up to date"
        }
        .to_owned(),
        health_flags,
        tags: c.tags,
        ip_address: c.ip_address,
        domain_ou: [c.domain, c.ou]
            .iter()
            .filter(|s| !s.is_empty() && s.as_str() != "none")
            .cloned()
            .collect::<Vec<_>>()
            .join("/"),
        blocks_24h: seen.map_or(0, |a| a.blocks_24h),
    }
}

async fn console_computers(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(
        &state,
        &headers,
        "/computers",
        raw_q.as_deref(),
        "computer.view",
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let pql_query = pages::filter_text(&q);
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/computers",
        vec![Breadcrumb::current("Computers")],
        q,
    );

    let tid = &principal.acting_tenant;
    let group_names = pages::group_names(&state, tid);
    let (mut matched, query_error) = pages::filter_items(
        PqlDomain::Computer,
        &pql_query,
        &principal.permissions,
        state.now_secs(),
        state.groups.list_computers(tid),
        |c| {
            let mut m = c.to_pql_map();
            // Reports link by group ID; people type the name they see.
            let name = group_names.get(&c.primary_group_id);
            m.insert("group".to_owned(), json!([Some(&c.primary_group_id), name]));
            m
        },
    );
    matched.sort_by(|a, b| a.hostname.cmp(&b.hostname).then_with(|| a.id.cmp(&b.id)));
    let total_estimate = u64::try_from(matched.len()).unwrap_or(u64::MAX);
    let offset = ctx
        .query_params
        .get("cursor")
        .and_then(|c| c.parse::<usize>().ok())
        .unwrap_or(0);
    let next = offset.saturating_add(COMPUTERS_PAGE);
    let next_cursor = (next < matched.len()).then(|| next.to_string());
    let activity = if principal.permissions.contains("event.view") {
        reports::host_activity(&state, &principal)
    } else {
        BTreeMap::new()
    };
    let rows = matched
        .into_iter()
        .skip(offset)
        .take(COMPUTERS_PAGE)
        .map(|c| computer_row(&ctx.active_tenant_name, c, &group_names, &activity))
        .collect();
    let view = ComputersListView {
        pql_query,
        total_estimate,
        next_cursor,
        query_error,
        rows,
    };
    html_response(StatusCode::OK, render_computers_list_page(&ctx, &view))
}

/// Lint findings as display lines, worst first.
/// Lint findings of one kind together, worst first.
fn policy_problems(report: &LintReport) -> Vec<PolicyProblem> {
    let mut found: Vec<_> = report.diagnostics.iter().collect();
    found.sort_by_key(|d| std::cmp::Reverse(d.severity));
    let mut out: Vec<PolicyProblem> = Vec::new();
    for d in found {
        if let Some(p) = out.iter_mut().find(|p| p.code == d.id) {
            p.messages.push(d.message.clone());
        } else {
            out.push(PolicyProblem {
                code: d.id.clone(),
                severity: format!("{:?}", d.severity).to_lowercase(),
                messages: vec![d.message.clone()],
                fix: d.fix_hint.clone(),
            });
        }
    }
    out
}

fn policy_row(state: &MgmtState, p: ManagedPolicy) -> PolicySummaryRow {
    let active = state.policies.active_revision(&p.tenant_id, &p.id);
    let draft = state.policies.active_draft(&p.tenant_id, &p.id);
    let mode = active
        .as_ref()
        .map(|r| r.document.mode)
        .or_else(|| draft.as_ref().map(|d| d.document.mode));
    let latest = state
        .policies
        .list_revisions(&p.tenant_id, &p.id)
        .iter()
        .map(|r| r.revision_no)
        .max()
        .unwrap_or(0);
    let owners: BTreeSet<String> = active
        .iter()
        .flat_map(|r| &r.document.rules)
        .map(|r| r.owner.clone())
        .filter(|o| !o.is_empty())
        .collect();
    let horizon = unix_rfc3339(state.now_secs())
        .chars()
        .take(10)
        .collect::<String>();
    let review_due = active
        .iter()
        .flat_map(|r| &r.document.rules)
        .filter(|r| {
            r.enabled
                && r.review_by
                    .as_deref()
                    .is_some_and(|d| d <= horizon.as_str())
        })
        .count();
    let lint = state.policy_lint.latest_summary(&p.tenant_id, &p.id);
    PolicySummaryRow {
        scope: format!("{:?}", p.scope_level).to_ascii_lowercase(),
        mode_summary: match mode {
            Some(EnforcementMode::Enforce) => "enforce",
            Some(EnforcementMode::Audit) => "audit",
            Some(EnforcementMode::PassThrough) => "pass_through",
            None => "—",
        }
        .to_owned(),
        latest_revision: u32::try_from(latest).unwrap_or(0),
        active_revision: active
            .as_ref()
            .and_then(|r| u32::try_from(r.revision_no).ok())
            .unwrap_or(0),
        draft_state: match draft.as_ref().map(|d| d.status) {
            Some(DraftStatus::Editing) => "editing",
            Some(DraftStatus::InReview) => "in_review",
            Some(DraftStatus::Approved) => "approved",
            Some(DraftStatus::ChangesRequested) => "changes_requested",
            Some(DraftStatus::Rejected) => "rejected",
            Some(DraftStatus::Published) | None => "none",
        }
        .to_owned(),
        lock_holder: state
            .policies
            .current_lock(&p.tenant_id, &p.id, state.now_secs())
            .map(|l| l.holder_display),
        pending_deploy: state
            .deploy
            .list_pending(&p.tenant_id)
            .iter()
            .any(|i| i.policy_id == p.id),
        owner: or_dash(owners.into_iter().collect::<Vec<_>>().join(", ")),
        review_due_count: u64::try_from(review_due).unwrap_or(0),
        lint_status: match lint {
            None => "not run",
            Some(l) if !l.error_ids.is_empty() => "errors",
            Some(l) if !l.warning_ids.is_empty() => "warnings",
            Some(_) => "ok",
        }
        .to_owned(),
        id: p.id,
        name: p.name,
    }
}

async fn console_policies(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(
        &state,
        &headers,
        "/policies",
        raw_q.as_deref(),
        "policy.view",
    )
    .await
    {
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
        .map(|p| policy_row(&state, p))
        .collect();

    html_response(StatusCode::OK, render_policies_list_page(&ctx, &policies))
}

async fn console_files(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal =
        match require_console_page(&state, &headers, "/files", raw_q.as_deref(), "file.view").await
        {
            Ok(p) => p,
            Err(r) => return r,
        };
    let q = parse_query_map(raw_q.as_deref());
    let pql_query = pages::filter_text(&q);
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/files",
        vec![Breadcrumb::current("Files")],
        q,
    );

    let tid = &principal.acting_tenant;
    let (files, query_error) = pages::filter_items(
        PqlDomain::File,
        &pql_query,
        &principal.permissions,
        state.now_secs(),
        pages::collect_files(&state, tid, pages::exact_hash(&pql_query)).await,
        pages::file_record,
    );
    html_response(
        StatusCode::OK,
        render_files_list_page(&ctx, &pql_query, query_error.as_deref(), &files),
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
    let principal = match require_console_page(
        &state,
        &headers,
        "/osquery",
        raw_q.as_deref(),
        "osquery.view",
    )
    .await
    {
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
    let form = parse_form_fields(&body);
    // A plain HTML form cannot set the CSRF header, so its hidden field stands
    // in for it; the write is then authorised like any API mutation.
    let mut scoped = with_selected_tenant(&headers);
    scoped.remove(CSRF_HEADER_NAME);
    if let Some(v) = form
        .get("csrf_token")
        .and_then(|t| HeaderValue::from_str(t).ok())
    {
        scoped.insert(CSRF_HEADER_NAME, v);
    }
    let principal = match authorize_request(
        &state,
        &scoped,
        &Method::POST,
        RouteAccess::Permission {
            perm: "osquery.query",
            step_up: false,
        },
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return console_denied(&state, &headers, "/osquery", None, *r),
    };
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

/// Most events the Events page renders; exports return more.
const EVENTS_PAGE: usize = 500;

/// The selected time range, limited to the drop-down's values.
fn event_range(q: &BTreeMap<String, String>) -> &'static str {
    match q.get("range").map(String::as_str) {
        Some("15m") => "15m",
        Some("1h") => "1h",
        Some("7d") => "7d",
        Some("30d") => "30d",
        _ => "24h",
    }
}

/// The name of a built-in Windows account, or the SID itself.
fn account_name(sid: &str) -> &str {
    match sid {
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "LOCAL SERVICE",
        "S-1-5-20" => "NETWORK SERVICE",
        other => other,
    }
}

fn event_row(
    item: &serde_json::Value,
    rules: &BTreeMap<String, reports::KnownRule>,
) -> ExecutionEventRow {
    let rule = reports::str_field(item, &["rule", "rule.id", "rule_id"]);
    let field = |keys: &[&str]| or_dash(reports::str_field(item, keys).to_owned());
    let revision = ["policy_revision", "policy.revision"]
        .iter()
        .find_map(|k| item.get(*k));
    ExecutionEventRow {
        id: reports::str_field(item, &["id"]).to_owned(),
        timestamp: field(&["occurred_at", "time"]),
        computer: field(&["computer", "hostname"]),
        user: match reports::str_field(item, &["user", "user_name"]) {
            "" => or_dash(account_name(reports::str_field(item, &["user_sid"])).to_owned()),
            name => name.to_owned(),
        },
        decision: match reports::str_field(item, &["decision", "outcome"]) {
            // Nothing was decided, so say what happened.
            "" | "info" => match reports::str_field(item, &["event_type"]) {
                "process.created" => "started".to_owned(),
                "process.exited" => "ended".to_owned(),
                other => or_dash(other.to_owned()),
            },
            decision => decision.to_owned(),
        },
        mode: field(&["mode"]),
        file: field(&["file", "file.path", "file.name", "file_path", "file_name"]),
        sha256: field(&["sha256", "file.sha256", "file_sha256"]),
        publisher: field(&["publisher", "file.publisher", "file_publisher"]),
        parent: field(&["parent", "parent.path", "parent_path"]),
        rule: or_dash(rules.get(rule).map_or(rule, |r| r.name.as_str()).to_owned()),
        policy_revision: match revision {
            Some(serde_json::Value::Number(n)) => format!("r{n}"),
            Some(serde_json::Value::String(v)) => v.clone(),
            _ => "—".to_owned(),
        },
        command_line: item
            .get("command_line")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
    }
}

async fn console_events(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal =
        match require_console_page(&state, &headers, "/events", raw_q.as_deref(), "event.view")
            .await
        {
            Ok(p) => p,
            Err(r) => return r,
        };
    let q = parse_query_map(raw_q.as_deref());
    let pql_query = pages::filter_text(&q);
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/events",
        vec![Breadcrumb::current("Events")],
        q,
    );

    let tid = &principal.acting_tenant;
    let range = event_range(&ctx.query_params).to_owned();
    let group_by = ctx
        .query_params
        .get("group_by")
        .filter(|g| matches!(g.as_str(), "file" | "rule" | "computer"))
        .cloned()
        .unwrap_or_else(|| "none".to_owned());
    let query = pages::compose_event_query(&pql_query, &range, &group_by, &principal.permissions);
    let mut view = EventsSearchView {
        pql_query,
        time_range: range,
        group_by,
        ..EventsSearchView::default()
    };
    match state
        .search_events(tid, &query, &principal.permissions)
        .await
    {
        Ok(resp) => {
            if !view.pql_query.is_empty() {
                audit_action(
                    &state,
                    &principal,
                    &headers,
                    "admin.events.searched",
                    AuditCategory::Audit,
                    AuditOutcome::Success,
                    AuditSeverity::Info,
                    "events",
                    tid,
                    "event_search",
                    None,
                    Some(json!({ "query": query, "total": resp.total })),
                    None,
                    None,
                )
                .await;
            }
            view.stats = resp
                .stats_field
                .zip(resp.stats)
                .map(|(field, buckets)| pages::stats_rows(field, buckets));
            let rules = reports::known_rules(&state, tid);
            let mut rows: Vec<ExecutionEventRow> =
                resp.items.iter().map(|i| event_row(i, &rules)).collect();
            if !view.pql_query.contains('|') {
                rows.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
            }
            rows.truncate(EVENTS_PAGE);
            view.rows = rows;
        }
        Err(e) => view.query_error = Some(e.to_string()),
    }
    html_response(StatusCode::OK, render_events_page(&ctx, &view))
}

async fn console_approvals(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    approvals_page(
        state,
        headers,
        raw_q,
        "/approvals",
        ApprovalsSection::Queue,
        None,
    )
    .await
}

fn in_tab(r: &ApprovalRequest, tab: ApprovalQueueTab, me: &str) -> bool {
    match tab {
        ApprovalQueueTab::Pending => {
            matches!(r.status, RequestStatus::Pending | RequestStatus::InReview)
        }
        ApprovalQueueTab::Escalated => r.status == RequestStatus::Escalated,
        ApprovalQueueTab::PendingReview => r.status == RequestStatus::PendingReview,
        ApprovalQueueTab::NotLearned => r.status == RequestStatus::NotLearned,
        ApprovalQueueTab::Closed => !r.status.is_open(),
        ApprovalQueueTab::Mine => r.claimed_by.as_deref() == Some(me),
    }
}

/// Renders the approvals area. `selected` names one request (`REQ-…` or its
/// ID) to open; its queue tab is chosen to match.
async fn approvals_page(
    state: MgmtState,
    headers: HeaderMap,
    raw_q: Option<String>,
    path: &str,
    section: ApprovalsSection,
    selected: Option<String>,
) -> Response {
    let need = match section {
        ApprovalsSection::Queue => "approval.view",
        ApprovalsSection::Exceptions => "exception.view",
        ApprovalsSection::ChallengeResponse => "override.generate",
    };
    let principal = match require_console_page(&state, &headers, path, raw_q.as_deref(), need).await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let tid = principal.acting_tenant.clone();
    let tid = &tid;
    let mut all = if principal.permissions.contains("approval.view") {
        state.approvals.list_requests(tid, None)
    } else {
        Vec::new()
    };
    all.sort_by(|a, b| {
        b.created_at_unix_secs
            .cmp(&a.created_at_unix_secs)
            .then_with(|| b.number.cmp(&a.number))
    });
    let chosen = match &selected {
        Some(key) => match all.iter().find(|r| r.number == *key || r.id == *key) {
            Some(r) => Some(r.clone()),
            None => {
                return console_error(
                    &state,
                    &headers,
                    StatusCode::NOT_FOUND,
                    "Not found",
                    "That request does not exist, or belongs to another tenant.",
                );
            }
        },
        None => None,
    };
    let active_tab = match q.get("tab").map(String::as_str) {
        None if chosen.is_some() => ApprovalQueueTab::ALL
            .iter()
            .map(|(tab, _, _)| *tab)
            .find(|tab| {
                chosen
                    .as_ref()
                    .is_some_and(|r| in_tab(r, *tab, &principal.id))
            })
            .unwrap_or(ApprovalQueueTab::Closed),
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
        path,
        match section {
            ApprovalsSection::Queue if chosen.is_none() => vec![Breadcrumb::current("Approvals")],
            _ => vec![
                Breadcrumb::link("Approvals", "/approvals"),
                Breadcrumb::current(match (section, &chosen) {
                    (ApprovalsSection::Exceptions, _) => "Exceptions & Overrides".to_owned(),
                    (ApprovalsSection::ChallengeResponse, _) => "Response Codes".to_owned(),
                    (ApprovalsSection::Queue, r) => {
                        r.as_ref().map_or_else(String::new, |r| r.number.clone())
                    }
                }),
            ],
        },
        q,
    );

    let now = state.now_secs();
    let display = |id: &str| {
        state
            .auth
            .get_user(id)
            .map_or_else(|| id.to_owned(), |u| u.username)
    };
    let request_row = |r: ApprovalRequest| {
        let sla_breached = r.status.is_open() && sla_for_request(&r, now) == SlaState::Breached;
        let hosts: BTreeSet<String> = r
            .file_identity
            .as_ref()
            .map(|f| {
                all.iter()
                    .filter(|o| {
                        o.file_identity
                            .as_ref()
                            .is_some_and(|x| x.sha256 == f.sha256)
                    })
                    .map(|o| o.device.hostname.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        let f = r.file_identity.as_ref();
        ApprovalRequestRow {
            id: r.id.clone(),
            revision: r.revision,
            open: r.status.is_open(),
            number: r.number.clone(),
            file_name: f.map_or_else(String::new, |x| x.file_name.clone()),
            sha256: f.map_or_else(String::new, |x| x.sha256.clone()),
            publisher: f
                .and_then(|x| x.signer_cn.clone())
                .unwrap_or_else(|| "Unsigned".to_owned()),
            matching_app: f.and_then(|x| x.product_name.clone()),
            requester: r.requester.user_upn.unwrap_or(r.requester.user_sid),
            computer: r.device.hostname,
            justification: r.reason,
            status: r.status.as_str().to_owned(),
            claimed_by: r.claimed_by.as_deref().map(display),
            sla_breached,
            prevalence: u64::try_from(hosts.len()).unwrap_or(0),
        }
    };
    let requests: Vec<ApprovalRequestRow> = all
        .iter()
        .filter(|r| in_tab(r, active_tab, &principal.id))
        .take(500)
        .cloned()
        .map(request_row)
        .collect();

    let mut exceptions = Vec::new();
    for ex in state.m2_controls.list_exceptions(tid) {
        let status = ex.effective_status(now);
        exceptions.push(ExceptionOverrideRow {
            id: ex.id,
            kind: format!("{:?}", ex.kind),
            scope: ex.object_ref,
            issued_by: display(&ex.owner_id),
            expires_at: ex
                .expires_at_unix_secs
                .map_or_else(|| "No expiry".to_owned(), unix_rfc3339),
            state: format!("{status:?}").to_ascii_lowercase(),
            revocable: !matches!(status, ExceptionStatus::Revoked | ExceptionStatus::Expired),
        });
    }
    for ov in state.m2_controls.list_override_grants(tid) {
        let open = override_open(&ov, now);
        exceptions.push(ExceptionOverrideRow {
            id: ov.id,
            kind: "override_code".to_owned(),
            scope: ov.endpoint_id,
            issued_by: display(&ov.issuer_id),
            expires_at: unix_rfc3339(ov.expires_at_unix_secs),
            state: format!("{:?}", ov.status).to_ascii_lowercase(),
            revocable: open,
        });
    }
    for w in state.m2_controls.list_windows(tid) {
        let open = window_open(&w);
        exceptions.push(ExceptionOverrideRow {
            id: w.window.id,
            kind: "maintenance_window".to_owned(),
            scope: w.name,
            issued_by: display(&w.window.requested_by),
            expires_at: format!("{} min", w.window.duration_minutes),
            state: format!("{:?}", w.window.status).to_ascii_lowercase(),
            revocable: open,
        });
    }

    let selected_request = chosen
        .map(request_row)
        .or_else(|| requests.first().cloned());
    let view = ApprovalsView {
        section,
        active_tab,
        requests,
        selected_request,
        exceptions,
    };
    html_response(StatusCode::OK, render_approvals_page(&ctx, &view))
}

async fn console_settings(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(
        &state,
        &headers,
        "/settings",
        raw_q.as_deref(),
        "tenant.view",
    )
    .await
    {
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
    let users: Vec<UserRoleRow> = if principal.permissions.contains("user.view") {
        state
            .auth
            .list_users(tid)
            .into_iter()
            .map(|u| UserRoleRow {
                roles: vec![role_names(&state, &u.id)],
                scope: ctx.active_tenant_name.clone(),
                mfa_status: if u.mfa_enabled {
                    "TOTP Enrolled".to_owned()
                } else {
                    "Not enrolled".to_owned()
                },
                state: format!("{:?}", u.status).to_ascii_lowercase(),
                id: u.id,
                username: u.username,
                is_break_glass: u.is_break_glass,
                mfa_enrolled: u.mfa_enabled,
            })
            .collect()
    } else {
        Vec::new()
    };
    let available_roles: Vec<RoleOption> = if principal.permissions.contains("role_binding.manage")
    {
        let ancestors = state.tenants.ancestors_of(tid);
        state
            .rbac
            .list_roles_in_scope(tid, &ancestors)
            .into_iter()
            .map(|r| RoleOption {
                id: r.id,
                name: r.name,
            })
            .collect()
    } else {
        Vec::new()
    };
    let bindings: Vec<RoleBindingRow> = if principal.permissions.contains("role_binding.view") {
        state
            .rbac
            .list_bindings(tid)
            .into_iter()
            .map(|b| {
                let principal_label = state
                    .auth
                    .get_user(&b.principal_id)
                    .map_or_else(|| b.principal_id.clone(), |u| u.username);
                let role_name = state
                    .rbac
                    .get_role(&b.role_id)
                    .map_or_else(|| b.role_id.clone(), |r| r.name);
                let scope = match b.scope.scope_kind {
                    ScopeKind::TenantOnly => "Tenant".to_owned(),
                    ScopeKind::TenantAndDescendants => "Tenant + Descendants".to_owned(),
                    ScopeKind::DescendantsOnly => "Descendants Only".to_owned(),
                };
                RoleBindingRow {
                    id: b.id,
                    principal: principal_label,
                    role_name,
                    scope,
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let sessions_and_tokens: Vec<SessionTokenRow> = state
        .auth
        .list_user_sessions(&principal.id)
        .into_iter()
        .map(|s| SessionTokenRow {
            id_prefix: s.id.chars().take(8).collect(),
            id: s.id,
            kind: "session".to_owned(),
            principal: ctx.username.clone(),
            binding: s.client_ip,
            expires_at: unix_rfc3339(s.absolute_expires_secs),
        })
        .collect();
    let personal_tokens: Vec<PersonalTokenRow> = if principal.token_id.is_none() {
        state
            .api_auth
            .list_pats(&principal.id)
            .into_iter()
            .map(|p| PersonalTokenRow {
                id: p.id,
                name: p.name,
                redacted: p.redacted,
                scopes: p.scopes,
                expires_at: unix_rfc3339(p.expires_at),
                revoked: p.revoked_at.is_some(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let audit_chain = pages::chain_status(&state, tid).await;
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
        tenant_id: tid.clone(),
        tenant_name: ctx.active_tenant_name.clone(),
        data_label: settings.data_label,
        sso_only: settings.sso_only,
        session_idle_minutes: u32::try_from(settings.idle_timeout_mins).unwrap_or(30),
        event_retention_days: settings.retention_days_events,
        audit_retention_days: settings.retention_days_audit,
        legal_hold_active,
        current_user_id: principal.id.clone(),
        current_user_mfa_enabled: state.auth.user_has_verified_mfa(&principal.id),
        users,
        available_roles,
        bindings,
        sessions_and_tokens,
        personal_tokens,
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
    let principal = match require_console_page(
        &state,
        &headers,
        "/messages",
        raw_q.as_deref(),
        "message.view",
    )
    .await
    {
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
    let saved = state.m2_controls.list_messages(tid).into_iter().next();
    let stored = saved.is_some();
    let template = saved.map_or_else(
        || MessageTemplate::builtin_default(MessageType::Block),
        |m| m.template,
    );
    let view = MessageDesignerView {
        stored,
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
    let principal = match require_console_page(
        &state,
        &headers,
        "/branding",
        raw_q.as_deref(),
        "tenant.view",
    )
    .await
    {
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
        .class("page-stack")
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

/// Default SSE keepalive and credential re-validation interval.
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum concurrent SSE streams allowed per server instance.
const MAX_GLOBAL_SSE_CONNECTIONS: usize = 1024;
/// Maximum concurrent SSE streams allowed per tenant.
const MAX_TENANT_SSE_CONNECTIONS: usize = 128;
/// Maximum concurrent SSE streams allowed per authenticated principal.
const MAX_PRINCIPAL_SSE_CONNECTIONS: usize = 8;

#[derive(Clone, Copy, Debug)]
struct SseConnectionLimits {
    max_global: usize,
    max_per_tenant: usize,
    max_per_principal: usize,
}

impl SseConnectionLimits {
    const DEFAULT: Self = Self {
        max_global: MAX_GLOBAL_SSE_CONNECTIONS,
        max_per_tenant: MAX_TENANT_SSE_CONNECTIONS,
        max_per_principal: MAX_PRINCIPAL_SSE_CONNECTIONS,
    };
}

#[derive(Default)]
struct SseInstanceCounts {
    global: usize,
    per_tenant: BTreeMap<String, usize>,
    per_principal: BTreeMap<String, usize>,
}

#[derive(Default)]
struct SseConnectionRegistry {
    instances: Mutex<BTreeMap<usize, SseInstanceCounts>>,
}

impl SseConnectionRegistry {
    fn global() -> &'static Self {
        static REGISTRY: OnceLock<SseConnectionRegistry> = OnceLock::new();
        REGISTRY.get_or_init(Self::default)
    }

    fn try_acquire(
        &'static self,
        instance_id: usize,
        tenant_id: String,
        principal_id: String,
        limits: SseConnectionLimits,
    ) -> Result<SseConnectionGuard, &'static str> {
        let mut guard = self
            .instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entry(instance_id).or_default();
        if entry.global >= limits.max_global {
            return Err("global live-stream connection limit reached");
        }
        let tenant_count = entry.per_tenant.get(&tenant_id).copied().unwrap_or(0);
        if tenant_count >= limits.max_per_tenant {
            return Err("tenant live-stream connection limit reached");
        }
        let principal_count = entry.per_principal.get(&principal_id).copied().unwrap_or(0);
        if principal_count >= limits.max_per_principal {
            return Err("principal live-stream connection limit reached");
        }
        entry.global += 1;
        entry.per_tenant.insert(tenant_id.clone(), tenant_count + 1);
        entry
            .per_principal
            .insert(principal_id.clone(), principal_count + 1);
        Ok(SseConnectionGuard {
            slot: Arc::new(SseConnectionSlot {
                registry: self,
                instance_id,
                tenant_id,
                principal_id,
                released: AtomicBool::new(false),
            }),
        })
    }

    fn release(&self, instance_id: usize, tenant_id: &str, principal_id: &str) {
        let mut guard = self
            .instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let remove_instance = if let Some(entry) = guard.get_mut(&instance_id) {
            entry.global = entry.global.saturating_sub(1);
            decrement_map_entry(&mut entry.per_tenant, tenant_id);
            decrement_map_entry(&mut entry.per_principal, principal_id);
            entry.global == 0 && entry.per_tenant.is_empty() && entry.per_principal.is_empty()
        } else {
            false
        };
        if remove_instance {
            guard.remove(&instance_id);
        }
    }
}

fn decrement_map_entry(map: &mut BTreeMap<String, usize>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(key);
        }
    }
}

struct SseConnectionSlot {
    registry: &'static SseConnectionRegistry,
    instance_id: usize,
    tenant_id: String,
    principal_id: String,
    released: AtomicBool,
}

impl SseConnectionSlot {
    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.registry
                .release(self.instance_id, &self.tenant_id, &self.principal_id);
        }
    }
}

impl Drop for SseConnectionSlot {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone)]
struct SseConnectionGuard {
    slot: Arc<SseConnectionSlot>,
}

impl SseConnectionGuard {
    fn release(&self) {
        self.slot.release();
    }
}

struct MpscSseStream {
    rx: mpsc::Receiver<Result<SseEvent, Infallible>>,
    guard: SseConnectionGuard,
}

impl Stream for MpscSseStream {
    type Item = Result<SseEvent, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

impl Drop for MpscSseStream {
    fn drop(&mut self) {
        self.guard.release();
    }
}

/// Returns the RBAC permission required to receive a [`LiveEvent`] of type
/// `event_type` over SSE, or `None` for any unmapped/unknown event type
/// (fail-closed: unknown events are never forwarded).
#[must_use]
fn sse_event_required_permission(event_type: &str) -> Option<&'static str> {
    match event_type {
        "approval.created"
        | "approval.updated"
        | "approval.escalated"
        | "armed_install.created" => Some("approval.view"),
        "override_code.issued" => Some("override.view_usage"),
        "window.created" => Some("maintenance.start_end"),
        "exception.created" | "exception.expired" => Some("exception.view"),
        "dev_exception.created"
        | "dev_exception.approved"
        | "dev_exception.retired"
        | "dev_exception.expired" => Some("policy.view"),
        "branding.updated" => Some("tenant.view"),
        "policy.published" | "policy.rolled_back" => Some("policy.view"),
        "deployment.started" | "deployment.updated" => Some("deploy.view"),
        "identity.sync.completed" => Some("idp.view"),
        "devmode.requested" | "devmode.activated" | "devmode.renewed" | "devmode.ended"
        | "devmode.expired" | "devmode.suspended" => Some("elevation.view"),
        "governance.campaign_completed" | "governance.notification" => Some("governance.view"),
        "gitops.drift_detected" | "gitops.sync_failed" | "gitops.sync_succeeded" => {
            Some("policy.view")
        }
        "itsm.sync_failed" => Some("integration.view"),
        _ => None,
    }
}

/// Verifies that the SSE credential is still active and returns
/// `(principal_id, home_tenant, is_instance_operator, token_perms)` without
/// extending session idle timeouts.
fn revalidate_sse_identity(
    state: &MgmtState,
    initial: &Principal,
    auth_headers: &HeaderMap,
    client_ip: &str,
    user_agent: &str,
    now_secs: i64,
) -> Option<(String, String, bool, Option<PermSet>)> {
    if let Some(session_id) = initial.session_id.as_deref() {
        // Read-only session verification so periodic SSE keepalive ticks do
        // not extend `idle_expires_secs` indefinitely.
        let user = state.auth.get_user(&initial.id)?;
        if user.status != AccountStatus::Active {
            return None;
        }
        let sess = state
            .auth
            .list_user_sessions(&initial.id)
            .into_iter()
            .find(|s| s.id == session_id)?;
        if sess.revoked
            || now_secs >= sess.idle_expires_secs
            || now_secs >= sess.absolute_expires_secs
        {
            return None;
        }
        let home_settings = state
            .tenants
            .get(&user.tenant_id)
            .map(|t| t.settings)
            .unwrap_or_default();
        if !ip_matches_binding(home_settings.session_bind_ip, &sess.client_ip, client_ip) {
            return None;
        }
        Some((user.id, user.tenant_id, user.is_instance_operator, None))
    } else {
        let live = resolve_principal(state, auth_headers, client_ip, user_agent, now_secs).ok()?;
        Some((
            live.id,
            live.home_tenant,
            live.is_instance_operator,
            Some(live.permissions),
        ))
    }
}

/// Re-validates the SSE subscriber's session/token, tenant network/support
/// policies, and current tenant-wide RBAC permissions without extending session
/// idle timeouts. Returns `None` once the credential is expired, revoked,
/// disabled, or loses `tenant.view` on `acting_tenant`.
fn revalidate_sse_permissions(
    state: &MgmtState,
    initial: &Principal,
    auth_headers: &HeaderMap,
    acting_tenant: &str,
) -> Option<PermSet> {
    let now_secs = state.now_secs();
    let client_ip = client_ip_from_headers(auth_headers);
    let user_agent = user_agent_from_headers(auth_headers);
    let (principal_id, home_tenant, is_instance_operator, token_perms) = revalidate_sse_identity(
        state,
        initial,
        auth_headers,
        &client_ip,
        &user_agent,
        now_secs,
    )?;

    let tenant = state.tenants.get(acting_tenant)?;
    if !check_ip_access(&tenant.settings, &client_ip) {
        return None;
    }
    if is_instance_operator {
        if evaluate_support_access(&tenant.settings, false, now_secs)
            != SupportAccessVerdict::Allowed
        {
            return None;
        }
        if tenant.settings.support_pin_hash.is_some() {
            let supplied = auth_headers
                .get("x-palisade-support-pin")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .unwrap_or("");
            if supplied.is_empty() || !state.tenants.verify_support_pin(&tenant.id, supplied) {
                return None;
            }
        }
    }

    let acting_ancestors = state.tenants.ancestors_of(acting_tenant);
    let perms = if acting_tenant == home_tenant {
        match token_perms {
            Some(p) => p,
            None => state.rbac.effective_tenant_permissions(
                &principal_id,
                acting_tenant,
                &acting_ancestors,
                now_secs,
            ),
        }
    } else {
        let direct_wide = state.rbac.effective_tenant_permissions(
            &principal_id,
            acting_tenant,
            &acting_ancestors,
            now_secs,
        );
        let home_wide = match token_perms {
            Some(p) => p,
            None => {
                let home_ancestors = state.tenants.ancestors_of(&home_tenant);
                state.rbac.effective_tenant_permissions(
                    &principal_id,
                    &home_tenant,
                    &home_ancestors,
                    now_secs,
                )
            }
        };
        if state.tenants.is_descendant(&home_tenant, acting_tenant)
            && home_wide.contains("tenant.impersonate")
        {
            home_wide.union(direct_wide)
        } else if !direct_wide.to_names().is_empty() {
            direct_wide
        } else {
            return None;
        }
    };

    perms.contains("tenant.view").then_some(perms)
}

/// Authenticated, tenant-scoped Server-Sent Events live stream (`GET /api/v1/stream`).
pub(crate) async fn sse_stream(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    sse_stream_with_options(
        state,
        headers,
        SseConnectionLimits::DEFAULT,
        SSE_KEEPALIVE_INTERVAL,
    )
    .await
}

async fn sse_stream_with_options(
    state: MgmtState,
    headers: HeaderMap,
    limits: SseConnectionLimits,
    keepalive_interval: Duration,
) -> Response {
    // `EventSource` cannot send headers, so honour the tenant switcher's cookie.
    let auth_headers = with_selected_tenant(&headers);
    let principal = match authorize_request(
        &state,
        &auth_headers,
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
    let instance_id = Arc::as_ptr(&state.auth) as usize;
    let stream_guard = match SseConnectionRegistry::global().try_acquire(
        instance_id,
        acting_tenant.clone(),
        principal.id.clone(),
        limits,
    ) {
        Ok(g) => g,
        Err(detail) => {
            return problem_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "too-many-streams",
                "Too many requests",
                detail,
            );
        }
    };
    let task_guard = stream_guard.clone();
    let mut rx = state.subscribe_live_events();
    let (tx, mpsc_rx) = mpsc::channel::<Result<SseEvent, Infallible>>(64);

    // Emit an immediate connected frame so SSE clients observe a live stream right away.
    let connected_payload = json!({ "tenant_id": acting_tenant }).to_string();
    let _ = tx.try_send(Ok(SseEvent::default()
        .event("connected")
        .data(connected_payload)));

    tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(keepalive_interval);
        keepalive.tick().await;
        loop {
            tokio::select! {
                () = tx.closed() => break,
                _ = keepalive.tick() => {
                    if revalidate_sse_permissions(&state, &principal, &auth_headers, &acting_tenant).is_none() {
                        break;
                    }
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
                            let Some(perms) = revalidate_sse_permissions(
                                &state,
                                &principal,
                                &auth_headers,
                                &acting_tenant,
                            ) else {
                                break;
                            };
                            let Some(required_perm) = sse_event_required_permission(&ev.event_type) else {
                                continue;
                            };
                            if !perms.contains(required_perm) {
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
        task_guard.release();
    });

    Sse::new(MpscSseStream {
        rx: mpsc_rx,
        guard: stream_guard,
    })
    .into_response()
}

#[cfg(test)]
mod route_tests;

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

    pub(super) fn seed_user_with_role(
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

    pub(super) async fn login_cookie_header(
        app: &Router,
        username: &str,
        password: &str,
    ) -> (String, String) {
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

    async fn body_text(res: Response) -> String {
        let body = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn sso_only_keeps_an_emergency_sign_in_that_does_not_say_who_may_use_it() {
        const PASSWORD: &str = "strong-console-pass-14+";
        let state = MgmtState::for_tests();
        let root = state.root_tenant_id.to_string();
        let set_policy = |mfa_required: bool| {
            let mut tenant = state.tenants.get(&root).unwrap();
            tenant.settings.sso_only = true;
            tenant.settings.mfa_required = mfa_required;
            state.tenants.upsert_hydrated(tenant);
        };
        set_policy(true);
        for (name, break_glass) in [("rescue", true), ("carol", false)] {
            state
                .auth
                .create_user(
                    state.next_id(),
                    root.clone(),
                    name.to_owned(),
                    format!("{name}@example.test"),
                    name.to_owned(),
                    PASSWORD,
                    break_glass,
                    false,
                )
                .unwrap();
        }
        let app = full_admin_router(state.clone());

        let res = app
            .clone()
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csrf = extract_set_cookies(res.headers())[LOGIN_CSRF_COOKIE].clone();
        let page = body_text(res).await;
        assert!(page.contains("<details><summary>"), "{page}");
        assert!(page.contains("action=\"/login\""), "{page}");

        // The right password of either account, a wrong one, an unknown
        // account and an unknown tenant all get the same page.
        let mut answers = Vec::new();
        for (name, password, tenant) in [
            ("rescue", PASSWORD, ""),
            ("carol", PASSWORD, ""),
            ("rescue", "not-the-password-14+", ""),
            ("nobody", PASSWORD, ""),
            ("rescue", PASSWORD, "no-such-tenant"),
        ] {
            let form = form_urlencoded::Serializer::new(String::new())
                .append_pair("csrf_token", &csrf)
                .append_pair("username", name)
                .append_pair("password", password)
                .append_pair("tenant", tenant)
                .finish();
            let res = app
                .clone()
                .oneshot(
                    Request::post("/login")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header(header::COOKIE, format!("{LOGIN_CSRF_COOKIE}={csrf}"))
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{name} {tenant}");
            answers.push(body_text(res).await);
        }
        assert!(answers[0].contains("<details open>"), "{}", answers[0]);
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:#?}");

        // The break-glass account does get in.
        set_policy(false);
        let (cookies, _) = login_cookie_header(&app, "rescue", PASSWORD).await;
        assert!(cookies.contains(SESSION_COOKIE_NAME));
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
            device: None,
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

    #[tokio::test]
    async fn console_login_rejects_unknown_tenant_enforces_ip_audits_and_renders_sso_links() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        let bg_id = state.next_id();
        state
            .auth
            .create_user(
                bg_id,
                root_tid.clone(),
                "breakglass".to_owned(),
                "bg@palisade.test".to_owned(),
                "Break Glass".to_owned(),
                "break-glass-passphrase-14+",
                true,
                false,
            )
            .unwrap();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: bg_id.to_string(),
                    role_id: "builtin:super_admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: root_tid.clone(),
                        scope_kind: ScopeKind::TenantAndDescendants,
                        group_ids: Vec::new(),
                        policy_ids: Vec::new(),
                        rule_group_ids: Vec::new(),
                    },
                    source: BindingSource::Manual,
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    granted_by: Some("seed".to_owned()),
                },
                None,
            )
            .unwrap();

        // Register an enabled OIDC provider and verify GET /login links to `/api/v1/sso/{id}/login`.
        let conn = state
            .identity
            .create_connection(
                state.next_id().to_string(),
                &root_tid,
                crate::mgmt::identity::ConnectionSpec {
                    name: "Corp OIDC".to_owned(),
                    enabled: true,
                    jit_provisioning: false,
                    network_allowlist: Vec::new(),
                    kind: crate::mgmt::identity::ConnectionKind::Oidc(
                        crate::mgmt::identity::OidcSettings {
                            issuer: "https://idp.example.test".to_owned(),
                            client_id: "palisade".to_owned(),
                            client_auth: crate::mgmt::identity::OidcClientAuthMethod::None,
                            client_secret_ref: None,
                            redirect_uri: "https://console.example.test/api/v1/sso/callback"
                                .to_owned(),
                            scopes: vec![
                                "openid".to_owned(),
                                "profile".to_owned(),
                                "email".to_owned(),
                            ],
                            groups_claim: "groups".to_owned(),
                            email_claim: "email".to_owned(),
                            name_claim: "name".to_owned(),
                            step_up_acr_values: Vec::new(),
                        },
                    ),
                },
                state.now_secs(),
            )
            .unwrap();

        let app = full_admin_router(state.clone());
        let login_page = app
            .clone()
            .oneshot(Request::get("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(login_page.status(), StatusCode::OK);
        let cookies = extract_set_cookies(login_page.headers());
        let login_csrf = cookies.get(LOGIN_CSRF_COOKIE).unwrap().clone();
        let login_html = String::from_utf8(
            to_bytes(login_page.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            login_html.contains(&format!("/api/v1/sso/{}/login", conn.id)),
            "expected real SSO route in login page"
        );
        assert!(!login_html.contains("/api/v1/auth/oidc/start"));

        // Explicit unknown tenant is rejected instead of falling back to root.
        let unknown_tenant_form = form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &login_csrf)
            .append_pair("tenant", "does-not-exist")
            .append_pair("username", "breakglass")
            .append_pair("password", "break-glass-passphrase-14+")
            .finish();
        let bad_tenant = app
            .clone()
            .oneshot(
                Request::post("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{LOGIN_CSRF_COOKIE}={login_csrf}"))
                    .body(Body::from(unknown_tenant_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_tenant.status(), StatusCode::UNAUTHORIZED);

        // Failed login records `console.login.failure`.
        let wrong_pw = form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &login_csrf)
            .append_pair("username", "breakglass")
            .append_pair("password", "wrong-passphrase-14+")
            .finish();
        let failed = app
            .clone()
            .oneshot(
                Request::post("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{LOGIN_CSRF_COOKIE}={login_csrf}"))
                    .body(Body::from(wrong_pw))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
        assert!(
            state
                .audit
                .list(&root_tid, None, 100)
                .iter()
                .any(|e| e.action == "console.login.failure")
        );

        // Break-glass login succeeds and is audited with Critical severity; logout is audited too.
        let (cookie_hdr, csrf) =
            login_cookie_header(&app, "breakglass", "break-glass-passphrase-14+").await;
        assert!(state.audit.list(&root_tid, None, 100).iter().any(|e| {
            e.action == "console.login" && e.severity == AuditSeverity::Critical.as_str()
        }));
        let logout_form = form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf)
            .finish();
        let logout_res = app
            .clone()
            .oneshot(
                Request::post("/logout")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, &cookie_hdr)
                    .body(Body::from(logout_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_res.status(), StatusCode::SEE_OTHER);
        assert!(
            state
                .audit
                .list(&root_tid, None, 100)
                .iter()
                .any(|e| e.action == "console.logout")
        );

        // Tenant IP allowlist blocks disallowed client IPs on POST /login.
        let mut settings = state.tenants.get(&root_tid).unwrap().settings;
        settings.ip_allowlist = vec!["198.51.100.0/24".to_owned()];
        state
            .tenants
            .update_tenant(&root_tid, None, Some(settings), None)
            .unwrap();
        let ok_form = form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &login_csrf)
            .append_pair("username", "breakglass")
            .append_pair("password", "break-glass-passphrase-14+")
            .finish();
        let blocked = app
            .clone()
            .oneshot(
                Request::post("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, format!("{LOGIN_CSRF_COOKIE}={login_csrf}"))
                    .body(Body::from(ok_form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sse_stream_enforces_per_event_rbac_and_fail_closed_unknown_events() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        let minimal_role = state
            .rbac
            .create_role(
                state.next_id(),
                root_tid.clone(),
                "Tenant View Only".to_owned(),
                String::new(),
                vec!["tenant.view".to_owned()],
                false,
                false,
                None,
            )
            .unwrap();
        let policy_role = state
            .rbac
            .create_role(
                state.next_id(),
                root_tid.clone(),
                "Policy Viewer".to_owned(),
                String::new(),
                vec!["tenant.view".to_owned(), "policy.view".to_owned()],
                false,
                false,
                None,
            )
            .unwrap();
        seed_user_with_role(
            &state,
            &root_tid,
            "tenant_viewer",
            "tenant-view-pass-14+",
            &minimal_role.id,
        );
        seed_user_with_role(
            &state,
            &root_tid,
            "policy_viewer",
            "policy-view-pass-14+",
            &policy_role.id,
        );
        let app = full_admin_router(state.clone());

        let (min_cookie, _) =
            login_cookie_header(&app, "tenant_viewer", "tenant-view-pass-14+").await;
        let (pol_cookie, _) =
            login_cookie_header(&app, "policy_viewer", "policy-view-pass-14+").await;

        let min_res = app
            .clone()
            .oneshot(
                Request::get("/api/v1/stream")
                    .header(header::COOKIE, &min_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(min_res.status(), StatusCode::OK);

        let pol_res = app
            .clone()
            .oneshot(
                Request::get("/api/v1/stream")
                    .header(header::COOKIE, &pol_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pol_res.status(), StatusCode::OK);

        // Publish privileged and unmapped events followed by a `branding.updated` sentinel.
        state.publish_live_event(
            &root_tid,
            "override_code.issued",
            json!({ "marker": "SECRET-OVERRIDE" }),
        );
        state.publish_live_event(
            &root_tid,
            "window.created",
            json!({ "marker": "SECRET-WINDOW" }),
        );
        state.publish_live_event(
            &root_tid,
            "exception.created",
            json!({ "marker": "SECRET-EXCEPTION" }),
        );
        state.publish_live_event(
            &root_tid,
            "approval.created",
            json!({ "marker": "SECRET-APPROVAL" }),
        );
        state.publish_live_event(
            &root_tid,
            "policy.published",
            json!({ "marker": "POLICY-EVENT" }),
        );
        state.publish_live_event(
            &root_tid,
            "unmapped.future_secret_event",
            json!({ "marker": "UNKNOWN-EVENT" }),
        );
        state.publish_live_event(
            &root_tid,
            "branding.updated",
            json!({ "marker": "BRANDING-SENTINEL" }),
        );

        use tokio_stream::StreamExt as _;
        let mut min_stream = min_res.into_body().into_data_stream();
        let mut min_collected = String::new();
        for _ in 0..8 {
            let chunk = tokio::time::timeout(Duration::from_secs(2), min_stream.next())
                .await
                .unwrap();
            if let Some(Ok(bytes)) = chunk {
                min_collected.push_str(&String::from_utf8_lossy(&bytes));
                if min_collected.contains("BRANDING-SENTINEL") {
                    break;
                }
            }
        }
        assert!(min_collected.contains("BRANDING-SENTINEL"));
        assert!(!min_collected.contains("SECRET-OVERRIDE"));
        assert!(!min_collected.contains("SECRET-WINDOW"));
        assert!(!min_collected.contains("SECRET-EXCEPTION"));
        assert!(!min_collected.contains("SECRET-APPROVAL"));
        assert!(!min_collected.contains("POLICY-EVENT"));
        assert!(!min_collected.contains("UNKNOWN-EVENT"));

        let mut pol_stream = pol_res.into_body().into_data_stream();
        let mut pol_collected = String::new();
        for _ in 0..8 {
            let chunk = tokio::time::timeout(Duration::from_secs(2), pol_stream.next())
                .await
                .unwrap();
            if let Some(Ok(bytes)) = chunk {
                pol_collected.push_str(&String::from_utf8_lossy(&bytes));
                if pol_collected.contains("BRANDING-SENTINEL") {
                    break;
                }
            }
        }
        assert!(pol_collected.contains("POLICY-EVENT"));
        assert!(pol_collected.contains("BRANDING-SENTINEL"));
        assert!(!pol_collected.contains("SECRET-OVERRIDE"));
        assert!(!pol_collected.contains("UNKNOWN-EVENT"));
    }

    #[tokio::test]
    async fn sse_stream_terminates_on_logout_disable_idle_expiry_and_rbac_revocation() {
        use tokio_stream::StreamExt as _;

        #[derive(Debug)]
        struct StepClock(Mutex<i64>);
        impl palisade_proto::pki::Clock for StepClock {
            fn now(&self) -> palisade_proto::events::Timestamp {
                let secs = *self.0.lock().unwrap();
                palisade_proto::events::Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
            }
        }

        let clock = Arc::new(StepClock(Mutex::new(1_780_000_000)));
        let state = MgmtState::new(
            crate::mgmt::auth::Argon2Params::for_tests(),
            Arc::new(crate::token::MemoryTokenStore::default()),
            None,
            None,
            clock.clone(),
        );
        let root_tid = state.root_tenant_id.to_string();
        let uid = seed_user_with_role(
            &state,
            &root_tid,
            "sse_user",
            "sse-lifecycle-pass-14+",
            "builtin:super_admin",
        );
        let app = full_admin_router(state.clone());

        // 1. Logout / session revocation terminates stream on next keepalive tick.
        let (cookie_hdr, _) = login_cookie_header(&app, "sse_user", "sse-lifecycle-pass-14+").await;
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::COOKIE, HeaderValue::from_str(&cookie_hdr).unwrap());
        let res = sse_stream_with_options(
            state.clone(),
            hdrs.clone(),
            SseConnectionLimits::DEFAULT,
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let mut stream = res.into_body().into_data_stream();
        let first = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&first).contains("event: connected"));

        // Keepalive tick must NOT extend `idle_expires_secs`.
        let initial_idle = state.auth.list_user_sessions(&uid)[0].idle_expires_secs;
        let _ka = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let after_ka_idle = state.auth.list_user_sessions(&uid)[0].idle_expires_secs;
        assert_eq!(
            after_ka_idle, initial_idle,
            "SSE keepalive must not extend idle session timeout"
        );

        // Revoke session -> stream closes promptly without delivering new events.
        let sess_id = state.auth.list_user_sessions(&uid)[0].id.clone();
        assert!(state.auth.revoke_session(&sess_id, state.now_secs()));
        state.publish_live_event(&root_tid, "policy.published", json!({ "after": "revoke" }));
        let mut saw_after_revoke = false;
        let mut ended = false;
        for _ in 0..4 {
            match tokio::time::timeout(Duration::from_secs(1), stream.next())
                .await
                .unwrap()
            {
                Some(Ok(bytes)) => {
                    if String::from_utf8_lossy(&bytes).contains("after") {
                        saw_after_revoke = true;
                    }
                }
                None => {
                    ended = true;
                    break;
                }
                Some(Err(e)) => panic!("unexpected stream error: {e}"),
            }
        }
        assert!(!saw_after_revoke);
        assert!(
            ended,
            "stream must terminate promptly after session revocation"
        );

        // 2. Idle expiry terminates stream when clock advances past idle timeout.
        let (cookie2, _) = login_cookie_header(&app, "sse_user", "sse-lifecycle-pass-14+").await;
        let mut hdrs2 = HeaderMap::new();
        hdrs2.insert(header::COOKIE, HeaderValue::from_str(&cookie2).unwrap());
        let res2 = sse_stream_with_options(
            state.clone(),
            hdrs2,
            SseConnectionLimits::DEFAULT,
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(res2.status(), StatusCode::OK);
        let mut stream2 = res2.into_body().into_data_stream();
        let _ = tokio::time::timeout(Duration::from_secs(1), stream2.next())
            .await
            .unwrap();
        *clock.0.lock().unwrap() += 3600;
        let mut ended2 = false;
        for _ in 0..4 {
            if tokio::time::timeout(Duration::from_secs(1), stream2.next())
                .await
                .unwrap()
                .is_none()
            {
                ended2 = true;
                break;
            }
        }
        assert!(
            ended2,
            "stream must terminate when session idle timeout expires"
        );

        // 3. Dynamic RBAC permission revocation stops delivery of revoked domain events
        //    and terminates the stream once `tenant.view` is revoked.
        let role_pol = state
            .rbac
            .create_role(
                state.next_id(),
                root_tid.clone(),
                "Dynamic Policy".to_owned(),
                String::new(),
                vec!["policy.view".to_owned()],
                false,
                false,
                None,
            )
            .unwrap();
        let role_ten = state
            .rbac
            .create_role(
                state.next_id(),
                root_tid.clone(),
                "Dynamic Tenant".to_owned(),
                String::new(),
                vec!["tenant.view".to_owned()],
                false,
                false,
                None,
            )
            .unwrap();
        let uid2 = seed_user_with_role(
            &state,
            &root_tid,
            "rbac_user",
            "sse-rbac-revoke-14+",
            &role_ten.id,
        );
        let pol_binding_id = state.next_id().to_string();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: pol_binding_id.clone(),
                    principal_id: uid2.clone(),
                    role_id: role_pol.id,
                    scope: RoleScope {
                        tenant_id: root_tid.clone(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: Vec::new(),
                        policy_ids: Vec::new(),
                        rule_group_ids: Vec::new(),
                    },
                    source: BindingSource::Manual,
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    granted_by: Some("seed".to_owned()),
                },
                None,
            )
            .unwrap();
        let (cookie3, _) = login_cookie_header(&app, "rbac_user", "sse-rbac-revoke-14+").await;
        let mut hdrs3 = HeaderMap::new();
        hdrs3.insert(header::COOKIE, HeaderValue::from_str(&cookie3).unwrap());
        let res3 = sse_stream_with_options(
            state.clone(),
            hdrs3,
            SseConnectionLimits::DEFAULT,
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(res3.status(), StatusCode::OK);
        let mut stream3 = res3.into_body().into_data_stream();
        let _ = tokio::time::timeout(Duration::from_secs(1), stream3.next())
            .await
            .unwrap();

        // Revoke `policy.view` binding while keeping `tenant.view`.
        assert!(state.rbac.revoke_binding(&pol_binding_id));
        state.publish_live_event(
            &root_tid,
            "policy.published",
            json!({ "marker": "REVOKED-POL" }),
        );
        state.publish_live_event(
            &root_tid,
            "branding.updated",
            json!({ "marker": "STILL-ALLOWED" }),
        );
        let mut collected3 = String::new();
        for _ in 0..8 {
            if let Some(Ok(bytes)) = tokio::time::timeout(Duration::from_secs(1), stream3.next())
                .await
                .unwrap()
            {
                collected3.push_str(&String::from_utf8_lossy(&bytes));
                if collected3.contains("STILL-ALLOWED") {
                    break;
                }
            }
        }
        assert!(collected3.contains("STILL-ALLOWED"));
        assert!(!collected3.contains("REVOKED-POL"));

        // Disable user -> stream terminates immediately on next event/keepalive.
        assert!(
            state
                .auth
                .set_user_active(&uid2, false, state.now_secs())
                .is_ok()
        );
        state.publish_live_event(
            &root_tid,
            "branding.updated",
            json!({ "marker": "POST-DISABLE" }),
        );
        let mut ended3 = false;
        for _ in 0..4 {
            match tokio::time::timeout(Duration::from_secs(1), stream3.next())
                .await
                .unwrap()
            {
                Some(Ok(bytes)) => {
                    assert!(!String::from_utf8_lossy(&bytes).contains("POST-DISABLE"));
                }
                None => {
                    ended3 = true;
                    break;
                }
                Some(Err(e)) => panic!("unexpected stream error: {e}"),
            }
        }
        assert!(
            ended3,
            "stream must terminate once user account is disabled"
        );
    }

    #[tokio::test]
    async fn sse_stream_enforces_global_tenant_and_principal_connection_caps_with_raii_release() {
        let state = MgmtState::for_tests();
        let root_tid = state.root_tenant_id.to_string();
        let child = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(root_tid.clone()),
                TenantKind::Organisation,
                "sse-child".to_owned(),
                "SSE Child".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        let app = full_admin_router(state.clone());

        let make_headers = |username: &str, tenant_id: &str| {
            seed_user_with_role(
                &state,
                tenant_id,
                username,
                "sse-cap-passphrase-14+",
                "builtin:super_admin",
            );
            (username.to_owned(), tenant_id.to_owned())
        };
        let u1 = make_headers("cap_u1", &root_tid);
        let u2 = make_headers("cap_u2", &root_tid);
        let u3 = make_headers("cap_u3", &root_tid);
        let c1 = make_headers("cap_c1", &child.id);
        let c2 = make_headers("cap_c2", &child.id);

        let login_hdrs = |user: (String, String)| {
            let app = app.clone();
            async move {
                let form = form_urlencoded::Serializer::new(String::new())
                    .append_pair("csrf_token", "cap-csrf")
                    .append_pair("tenant", &user.1)
                    .append_pair("username", &user.0)
                    .append_pair("password", "sse-cap-passphrase-14+")
                    .finish();
                let res = app
                    .oneshot(
                        Request::post("/login")
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .header(header::COOKIE, format!("{LOGIN_CSRF_COOKIE}=cap-csrf"))
                            .body(Body::from(form))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::SEE_OTHER);
                let cookies = extract_set_cookies(res.headers());
                let sess = cookies.get(SESSION_COOKIE_NAME).unwrap();
                let csrf = cookies.get(CSRF_COOKIE_NAME).unwrap();
                let mut h = HeaderMap::new();
                h.insert(
                    header::COOKIE,
                    HeaderValue::from_str(&format!(
                        "{SESSION_COOKIE_NAME}={sess}; {CSRF_COOKIE_NAME}={csrf}"
                    ))
                    .unwrap(),
                );
                h
            }
        };

        let h_u1 = login_hdrs(u1).await;
        let h_u2 = login_hdrs(u2).await;
        let h_u3 = login_hdrs(u3).await;
        let h_c1 = login_hdrs(c1).await;
        let h_c2 = login_hdrs(c2).await;

        let limits = SseConnectionLimits {
            max_global: 3,
            max_per_tenant: 2,
            max_per_principal: 1,
        };

        // Principal cap: u1 gets 1 stream, 2nd returns 429.
        let s_u1 =
            sse_stream_with_options(state.clone(), h_u1.clone(), limits, Duration::from_secs(15))
                .await;
        assert_eq!(s_u1.status(), StatusCode::OK);
        let s_u1_dup =
            sse_stream_with_options(state.clone(), h_u1.clone(), limits, Duration::from_secs(15))
                .await;
        assert_eq!(s_u1_dup.status(), StatusCode::TOO_MANY_REQUESTS);

        // Tenant cap (2): u2 succeeds, u3 in same tenant returns 429.
        let s_u2 =
            sse_stream_with_options(state.clone(), h_u2.clone(), limits, Duration::from_secs(15))
                .await;
        assert_eq!(s_u2.status(), StatusCode::OK);
        let s_u3 =
            sse_stream_with_options(state.clone(), h_u3.clone(), limits, Duration::from_secs(15))
                .await;
        assert_eq!(s_u3.status(), StatusCode::TOO_MANY_REQUESTS);

        // Global cap (3): c1 in child tenant succeeds, c2 in child tenant returns 429.
        let s_c1 =
            sse_stream_with_options(state.clone(), h_c1.clone(), limits, Duration::from_secs(15))
                .await;
        assert_eq!(s_c1.status(), StatusCode::OK);
        let s_c2 =
            sse_stream_with_options(state.clone(), h_c2.clone(), limits, Duration::from_secs(15))
                .await;
        assert_eq!(s_c2.status(), StatusCode::TOO_MANY_REQUESTS);

        // Dropping s_u1 releases the RAII guard immediately so u1 can reconnect.
        drop(s_u1);
        let s_u1_again =
            sse_stream_with_options(state.clone(), h_u1, limits, Duration::from_secs(15)).await;
        assert_eq!(s_u1_again.status(), StatusCode::OK);
        drop((s_u1_again, s_u2, s_c1));
    }
}
