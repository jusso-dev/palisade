//! HTTP surface of API credentials (#187).
//!
//! Public:
//! - `POST /api/v1/oauth/token`: OAuth2 client credentials (HTTP Basic or
//!   form `client_id`/`client_secret`), returning an Ed25519 JWT.
//! - `GET /.well-known/jwks.json`: the signing keys.
//!
//! Authenticated (listed in `ROUTE_SPECS`):
//! - `GET /api/v1/me`: principal, permissions, tenants, expiry, rate tier.
//! - `/api/v1/api-clients[/{id}]` with `actions/rotate`, `actions/disable`,
//!   `actions/enable`.
//! - `/api/v1/tokens[/{id}]` (personal access tokens of the caller).
//! - `POST /api/v1/oauth/revoke`: add an access token `jti` to the
//!   revocation list.
//!
//! `credential_middleware` runs before every management handler. For a
//! bearer credential from this module it checks the IP allowlists,
//! certificate binding and rate limits, records last use, and adds the
//! `RateLimit-*` headers. Handlers then see it as a [`Principal`] via
//! `principal_for`.

#![forbid(unsafe_code)]

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use super::oauth::{AccessClaims, Confirmation};
use super::ratelimit::{self, Decision};
use super::{
    ApiAuthError, ApiClient, CredentialError, NewApiClient, NewPersonalToken, RequestFacts,
    ResolvedCredential, expand_scopes, grant_ceiling_violations, restricted_violations, tokens,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::auth::Principal;
use crate::mgmt::rbac::PermSet;
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, client_ip_from_headers, problem_resp,
    request_id_from_headers, user_agent_from_headers,
};
use crate::problem::Problem;

/// `RateLimit-Limit` (IETF draft).
pub const RATELIMIT_LIMIT: HeaderName = HeaderName::from_static("ratelimit-limit");
/// `RateLimit-Remaining` (IETF draft).
pub const RATELIMIT_REMAINING: HeaderName = HeaderName::from_static("ratelimit-remaining");
/// `RateLimit-Reset` (IETF draft).
pub const RATELIMIT_RESET: HeaderName = HeaderName::from_static("ratelimit-reset");
/// Longest form body accepted by the token endpoint.
const MAX_TOKEN_BODY: usize = 8 * 1024;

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

/// The routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route("/.well-known/jwks.json", get(jwks))
        .route("/api/v1/oauth/token", post(oauth_token))
        .route("/api/v1/oauth/revoke", post(oauth_revoke))
        .route("/api/v1/me", get(me))
        .route(
            "/api/v1/api-clients",
            get(clients_list).post(clients_create),
        )
        .route(
            "/api/v1/api-clients/{id}",
            get(clients_get).delete(clients_delete),
        )
        .route(
            "/api/v1/api-clients/{id}/actions/rotate",
            post(clients_rotate),
        )
        .route(
            "/api/v1/api-clients/{id}/actions/disable",
            post(clients_disable),
        )
        .route(
            "/api/v1/api-clients/{id}/actions/enable",
            post(clients_enable),
        )
        .route("/api/v1/tokens", get(pats_list).post(pats_create))
        .route("/api/v1/tokens/{id}", axum::routing::delete(pats_revoke))
}

// ---------------------------------------------------------------------------
// Credential resolution shared with `mgmt::routes`.
// ---------------------------------------------------------------------------

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.trim().split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

fn requested_tenant(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("palisade-tenant")
        .or_else(|| headers.get("x-palisade-tenant"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Internal header carrying the client certificate thumbprint from
/// [`credential_middleware`] to handlers; a caller-supplied copy is removed.
const CERT_THUMBPRINT_HEADER: HeaderName = HeaderName::from_static("x-palisade-internal-cert-x5t");

fn facts<'a>(headers: &'a HeaderMap, ip: &'a str, ua: &'a str, now: i64) -> RequestFacts<'a> {
    RequestFacts {
        ip,
        user_agent: ua,
        cert_thumbprint: headers
            .get(&CERT_THUMBPRINT_HEADER)
            .and_then(|v| v.to_str().ok()),
        requested_tenant: requested_tenant(headers),
        now,
    }
}

/// Resolves a bearer credential of this module into a [`Principal`].
/// Returns `None` when the request carries no such credential, so legacy
/// admin tokens and sessions take their usual path.
pub(crate) fn principal_for(
    state: &MgmtState,
    headers: &HeaderMap,
    client_ip: &str,
    user_agent: &str,
    now: i64,
) -> Option<Result<Principal, Box<Response>>> {
    let raw = bearer(headers)?;
    if !super::is_api_credential(raw) {
        return None;
    }
    Some(
        super::resolve(state, raw, &facts(headers, client_ip, user_agent, now))
            .map(|c| to_principal(&c, client_ip, user_agent, now))
            .map_err(|e| Box::new(credential_error_response(&e))),
    )
}

fn to_principal(c: &ResolvedCredential, ip: &str, ua: &str, now: i64) -> Principal {
    let (auth_method, actor_kind) = match c.kind {
        super::CredentialKind::Pat => (AuthMethod::Token, ActorKind::User),
        super::CredentialKind::ClientSecret => (AuthMethod::Token, ActorKind::ServiceAccount),
        super::CredentialKind::OauthAccessToken => (AuthMethod::OauthClient, ActorKind::ApiClient),
    };
    Principal {
        id: c.actor_id.clone(),
        username: c.display.clone(),
        display_name: c.display.clone(),
        home_tenant: c.tenant_id.clone(),
        acting_tenant: c.tenant_id.clone(),
        on_behalf_of_tenant: None,
        auth_method,
        actor_kind,
        channel: AuditChannel::Api,
        session_id: None,
        token_id: Some(c.token_id.clone()),
        auth_time_secs: now,
        is_cookie_auth: false,
        is_instance_operator: false,
        permissions: c.permissions,
        source_ip: ip.to_owned(),
        user_agent: ua.to_owned(),
    }
}

fn credential_error_response(e: &CredentialError) -> Response {
    match e {
        CredentialError::IpNotAllowed { .. } => problem_resp(
            StatusCode::FORBIDDEN,
            "ip-not-allowed",
            "IP address not allowed",
            e.to_string(),
        ),
        CredentialError::TenantNotBound => problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            e.to_string(),
        ),
        _ => {
            let mut res = problem_resp(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Unauthenticated",
                e.to_string(),
            );
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"palisade\", error=\"invalid_token\""),
            );
            res
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn system_audit(
    state: &MgmtState,
    tenant_id: &str,
    actor_id: &str,
    actor_display: &str,
    actor_kind: ActorKind,
    token_id: Option<String>,
    headers: &HeaderMap,
    action: &str,
    outcome: AuditOutcome,
    severity: AuditSeverity,
    target_id: &str,
    detail: Value,
) -> NewAuditRecord {
    NewAuditRecord {
        tenant_id: tenant_id.parse().unwrap_or(state.root_tenant_id),
        on_behalf_of_tenant: None,
        actor_id: actor_id.to_owned(),
        actor_kind,
        actor_display: actor_display.to_owned(),
        auth_method: AuthMethod::Token,
        session_id: token_id,
        source_ip: client_ip_from_headers(headers),
        user_agent: user_agent_from_headers(headers),
        channel: AuditChannel::Api,
        action: action.to_owned(),
        category: AuditCategory::Auth,
        outcome,
        severity,
        target_type: "api_credential".to_owned(),
        target_id: target_id.to_owned(),
        target_display: target_id.to_owned(),
        before: None,
        after: Some(detail),
        reason: None,
        ticket_ref: None,
        request_id: request_id_from_headers(headers),
        correlation_id: None,
    }
}

fn set_rate_headers(res: &mut Response, d: &Decision) {
    let h = res.headers_mut();
    for (name, v) in [
        (RATELIMIT_LIMIT, u64::from(d.limit)),
        (RATELIMIT_REMAINING, d.remaining),
        (RATELIMIT_RESET, d.reset_secs),
    ] {
        if let Ok(val) = HeaderValue::from_str(&v.to_string()) {
            h.insert(name, val);
        }
    }
}

fn rate_limited(d: &Decision, detail: &str) -> Response {
    let mut res = Problem {
        status: StatusCode::TOO_MANY_REQUESTS,
        slug: "rate-limited",
        title: "Too many requests",
        detail: detail.to_owned(),
        extensions: serde_json::Map::new(),
    }
    .with_extension("retry_after", json!(d.retry_after_secs))
    .into_response();
    set_rate_headers(&mut res, d);
    if let Ok(v) = HeaderValue::from_str(&d.retry_after_secs.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, v);
    }
    res
}

/// Request middleware for credentials of this module: IP allowlist (403
/// `ip-not-allowed`, audited), per-tenant ceiling and per-credential
/// token bucket (429 with `Retry-After`), last-use tracking and
/// `RateLimit-*` headers. Other requests pass through untouched.
pub(crate) async fn credential_middleware(
    State(state): State<MgmtState>,
    mut req: Request,
    next: Next,
) -> Response {
    req.headers_mut().remove(&CERT_THUMBPRINT_HEADER);
    if let Some(cert) = req.extensions().get::<crate::http::ClientCert>()
        && let Ok(v) = HeaderValue::from_str(&super::oauth::cert_thumbprint(&cert.0))
    {
        req.headers_mut().insert(CERT_THUMBPRINT_HEADER, v);
    }
    let Some(raw) = bearer(req.headers()).filter(|r| super::is_api_credential(r)) else {
        return next.run(req).await;
    };
    let now = state.now_secs();
    let ip = client_ip_from_headers(req.headers());
    let ua = user_agent_from_headers(req.headers());
    let resolved = super::resolve(&state, raw, &facts(req.headers(), &ip, &ua, now));
    let cred = match resolved {
        Ok(c) => c,
        Err(e) => {
            if let CredentialError::IpNotAllowed {
                credential_id,
                tenant_id,
            } = &e
            {
                let rec = system_audit(
                    &state,
                    tenant_id,
                    credential_id,
                    credential_id,
                    ActorKind::ApiClient,
                    None,
                    req.headers(),
                    "api.credential.ip_denied",
                    AuditOutcome::Denied,
                    AuditSeverity::Warning,
                    credential_id,
                    json!({ "ip": ip, "token_redacted": tokens::redact(raw) }),
                );
                let _ = state.record_audit(rec).await;
            }
            tracing::info!(token = %tokens::redact(raw), error = %e, "api credential refused");
            return credential_error_response(&e);
        }
    };

    let class = ratelimit::classify(req.method().as_str(), req.uri().path());
    let now_ms = state.clock.now().unix_micros() / 1000;
    let tenant_key = format!("tenant:{}", cred.tenant_id);
    let ceiling = state
        .api_auth
        .limiter
        .check(&tenant_key, cred.limits.tenant_ceiling, now_ms);
    if !ceiling.allowed {
        return rate_limited(&ceiling, "tenant API request ceiling exceeded");
    }
    let key = format!("cred:{}:{}", cred.credential_id, class.as_str());
    let d = state
        .api_auth
        .limiter
        .check(&key, cred.limits.for_class(class), now_ms);
    if !d.allowed {
        return rate_limited(
            &d,
            &format!("{} rate limit exceeded for this credential", class.as_str()),
        );
    }
    state.api_auth.touch(&cred.credential_id, &ip, &ua, now);
    let mut res = next.run(req).await;
    set_rate_headers(&mut res, &d);
    res
}

// ---------------------------------------------------------------------------
// OAuth2 token endpoint, revocation and JWKS.
// ---------------------------------------------------------------------------

async fn jwks(State(state): State<MgmtState>) -> Response {
    (
        [(header::CACHE_CONTROL, "public, max-age=300")],
        axum::Json(state.api_auth.signer.jwks()),
    )
        .into_response()
}

fn oauth_error(status: StatusCode, code: &'static str, desc: &str) -> Response {
    let mut res = (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(json!({ "error": code, "error_description": desc })),
    )
        .into_response();
    // RFC 6749 section 5.2 defines this body; keep it as-is.
    res.extensions_mut().insert(crate::http::ProtocolErrorBody);
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"palisade\""),
        );
    }
    res
}

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b64) = v.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(b64.trim()).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    let id: String = form_urlencoded::parse(format!("x={id}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())?;
    Some((id, secret.to_owned()))
}

async fn oauth_token(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    if body.len() > MAX_TOKEN_BODY {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "request too large",
        );
    }
    let form: std::collections::BTreeMap<String, String> = form_urlencoded::parse(&body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if form.get("grant_type").map(String::as_str) != Some("client_credentials") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "only grant_type=client_credentials is supported",
        );
    }
    let (client_id, secret) = match (
        basic_credentials(&headers),
        form.get("client_id"),
        form.get("client_secret"),
    ) {
        (Some(c), None, None) => c,
        (None, Some(id), Some(s)) => (id.clone(), s.clone()),
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "send client credentials once, via HTTP Basic or the form body",
            );
        }
    };
    let now = state.now_secs();
    let ip = client_ip_from_headers(&headers);
    let ua = user_agent_from_headers(&headers);
    let client_key = client_id.chars().take(64).collect::<String>();
    let now_ms = state.clock.now().unix_micros() / 1000;

    if let Some(left) = state.api_auth.brute_force.locked(&client_key, &ip, now) {
        let d = Decision {
            allowed: false,
            limit: ratelimit::AUTH_PER_USER_PER_MIN,
            remaining: 0,
            reset_secs: u64::try_from(left).unwrap_or(0),
            retry_after_secs: u64::try_from(left).unwrap_or(1),
        };
        return rate_limited(&d, "too many failed authentication attempts");
    }
    for (key, limit) in [
        (format!("auth-ip:{ip}"), ratelimit::AUTH_PER_IP_PER_MIN),
        (
            format!("auth-user:{client_key}"),
            ratelimit::AUTH_PER_USER_PER_MIN,
        ),
    ] {
        let d = state.api_auth.limiter.check(&key, limit, now_ms);
        if !d.allowed {
            return rate_limited(&d, "token endpoint rate limit exceeded");
        }
    }

    let authed = state.api_auth.authenticate_client(&client_id, &secret, now);
    let (client, secret_id) = match authed {
        Ok(v) => v,
        Err(e) => {
            state
                .api_auth
                .brute_force
                .record_failure(&client_key, &ip, now);
            let tenant = state
                .api_auth
                .get_client(&client_key)
                .map_or_else(|| state.root_tenant_id.to_string(), |c| c.tenant_id);
            let rec = system_audit(
                &state,
                &tenant,
                &client_key,
                &client_key,
                ActorKind::ApiClient,
                None,
                &headers,
                "api.oauth.token_failed",
                AuditOutcome::Denied,
                AuditSeverity::Warning,
                &client_key,
                json!({ "reason": e.to_string(), "token_redacted": tokens::redact(&secret) }),
            );
            let _ = state.record_audit(rec).await;
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication failed",
            );
        }
    };
    state.api_auth.brute_force.record_success(&client_key);

    let cert = headers
        .get(&CERT_THUMBPRINT_HEADER)
        .and_then(|v| v.to_str().ok());
    let f = RequestFacts {
        ip: &ip,
        user_agent: &ua,
        cert_thumbprint: cert,
        requested_tenant: form.get("tenant").map(String::as_str),
        now,
    };
    let tenant_id = match super::client_acting_tenant(&state, &client, f.requested_tenant) {
        Ok(t) => t,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "the client has no binding for the requested tenant",
            );
        }
    };
    if let Err(e) = super::check_ip(&state, &client.allowed_cidrs, &client.id, &tenant_id, &ip) {
        return credential_error_response(&e);
    }
    if super::check_cert(client.cert_thumbprint.as_deref(), cert).is_err() {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "a bound client certificate is required",
        );
    }
    let held = super::client_permissions(&state, &client, &tenant_id);
    let granted = match form.get("scope").filter(|s| !s.trim().is_empty()) {
        None => held,
        Some(s) => {
            let names: Vec<&str> = s.split_whitespace().collect();
            match expand_scopes(&names) {
                Ok(req) if req.is_subset_of(held) => req,
                _ => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_scope",
                        "the requested scope exceeds the client's grants",
                    );
                }
            }
        }
    };
    let Ok(jti) = super::oauth::new_jti() else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "CSPRNG failure",
        );
    };
    let claims = AccessClaims {
        iss: state.api_auth.signer.issuer().to_owned(),
        sub: client.id.clone(),
        aud: super::oauth::AUDIENCE.to_owned(),
        tenant: tenant_id.clone(),
        scope: granted.to_names().join(" "),
        jti: jti.clone(),
        iat: now,
        nbf: now,
        exp: now + client.token_ttl_secs,
        cnf: client.cert_thumbprint.as_ref().map(|t| Confirmation {
            x5t_s256: t.clone(),
        }),
    };
    let Ok(token) = state.api_auth.signer.sign(&claims) else {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "signing failed",
        );
    };
    state.api_auth.touch(&client.id, &ip, &ua, now);
    let rec = system_audit(
        &state,
        &tenant_id,
        &client.id,
        &client.name,
        ActorKind::ApiClient,
        Some(secret_id),
        &headers,
        "api.oauth.token_issued",
        AuditOutcome::Success,
        AuditSeverity::Info,
        &client.id,
        json!({ "jti": jti, "tenant": tenant_id, "exp": claims.exp }),
    );
    if state.record_audit(rec).await.is_err() {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "audit failed",
        );
    }
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        axum::Json(json!({
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": client.token_ttl_secs,
            "scope": claims.scope,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct RevokeReq {
    token: String,
}

async fn oauth_revoke(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("api_client.manage_any"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Ok(req) = serde_json::from_slice::<RevokeReq>(&body) else {
        return validation("body must be {\"token\": \"<access token>\"}");
    };
    // Revoke regardless of expiry; a forged token is refused.
    let far_future = state.now_secs() + super::oauth::MAX_ACCESS_TOKEN_TTL_SECS;
    let claims = match state.api_auth.signer.verify(&req.token, state.now_secs()) {
        Ok(c) => c,
        Err(super::oauth::JwtError::Expired) => {
            return (
                StatusCode::OK,
                axum::Json(json!({ "revoked": false, "reason": "expired" })),
            )
                .into_response();
        }
        Err(_) => return validation("not a valid access token"),
    };
    let in_scope = state.api_auth.get_client(&claims.sub).is_some_and(|c| {
        c.tenant_id == principal.acting_tenant
            || state
                .tenants
                .is_descendant(&principal.acting_tenant, &c.tenant_id)
    });
    if !in_scope {
        return not_found();
    }
    state
        .api_auth
        .revoke_jti(&claims.jti, claims.exp.min(far_future), state.now_secs());
    if let Err(r) = audit(
        &state,
        &principal,
        &headers,
        "api.oauth.token_revoked",
        AuditOutcome::Success,
        &claims.sub,
        json!({ "jti": claims.jti }),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(json!({ "revoked": true }))).into_response()
}

// ---------------------------------------------------------------------------
// Introspection.
// ---------------------------------------------------------------------------

async fn me(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        RouteAccess::AuthenticatedSelf,
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let ip = client_ip_from_headers(&headers);
    let ua = user_agent_from_headers(&headers);
    let cred = bearer(&headers)
        .filter(|r| super::is_api_credential(r))
        .and_then(|raw| super::resolve(&state, raw, &facts(&headers, &ip, &ua, now)).ok());
    let (kind, tenants, expires_at, tier, limits) = match &cred {
        Some(c) => (
            json!(c.kind),
            c.tenants.clone(),
            c.expires_at,
            c.tier,
            Some(c.limits),
        ),
        None if principal.is_cookie_auth => (
            json!("session"),
            vec![principal.acting_tenant.clone()],
            None,
            "console",
            None,
        ),
        None => (
            json!("admin_token"),
            vec![principal.acting_tenant.clone()],
            None,
            "default",
            None,
        ),
    };
    axum::Json(json!({
        "principal": {
            "id": principal.id,
            "display_name": principal.display_name,
            "kind": kind,
            "actor_kind": principal.actor_kind,
            "token_id": principal.token_id,
            "user_id": cred.as_ref().and_then(|c| c.user_id.clone()),
        },
        "acting_tenant": principal.acting_tenant,
        "tenants": tenants,
        "permissions": principal.permissions.to_names(),
        "expires_at": expires_at,
        "rate_limit": { "tier": tier, "limits": limits },
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// API client management.
// ---------------------------------------------------------------------------

fn validation(detail: impl Into<String>) -> Response {
    problem_resp(
        StatusCode::UNPROCESSABLE_ENTITY,
        "validation",
        "Validation failed",
        detail,
    )
}

fn not_found() -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        "credential not found",
    )
}

fn store_error(e: &ApiAuthError) -> Response {
    match e {
        ApiAuthError::NotFound => not_found(),
        ApiAuthError::Validation(m) => validation(m.clone()),
        ApiAuthError::Forbidden(p) => Problem {
            status: StatusCode::FORBIDDEN,
            slug: "forbidden",
            title: "Forbidden",
            detail: e.to_string(),
            extensions: serde_json::Map::new(),
        }
        .with_extension("missing_permission", json!(p.first()))
        .with_extension("missing_permissions", json!(p))
        .into_response(),
        ApiAuthError::Internal(m) => problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            *m,
        ),
    }
}

async fn audit(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    action: &str,
    outcome: AuditOutcome,
    target_id: &str,
    after: Value,
) -> Result<(), Box<Response>> {
    audit_action_required(
        state,
        principal,
        headers,
        action,
        AuditCategory::Auth,
        outcome,
        AuditSeverity::Notice,
        "api_credential",
        target_id,
        target_id,
        None,
        Some(after),
        None,
        None,
    )
    .await
}

/// Client summary without secret digests.
fn client_view(c: &ApiClient, now: i64) -> Value {
    let expiry_badge = match c.expires_at {
        None => "none",
        Some(e) if now >= e => "expired",
        Some(e) if e - now <= 14 * 86_400 => "expiring",
        Some(_) => "ok",
    };
    let mut v = serde_json::to_value(c).unwrap_or_default();
    if let Value::Object(m) = &mut v {
        m.insert("expiry_badge".to_owned(), json!(expiry_badge));
        m.insert(
            "active_secrets".to_owned(),
            json!(c.secrets.iter().filter(|s| s.is_active(now)).count()),
        );
    }
    v
}

/// The client `id` if it is owned by the principal's tenant or a
/// descendant, and the principal may manage it.
fn client_in_scope(
    state: &MgmtState,
    p: &Principal,
    id: &str,
    manage: bool,
) -> Result<ApiClient, Box<Response>> {
    let c = state.api_auth.get_client(id).ok_or_else(not_found)?;
    let visible = c.tenant_id == p.acting_tenant
        || state.tenants.is_descendant(&p.acting_tenant, &c.tenant_id);
    if !visible {
        return Err(Box::new(not_found()));
    }
    if manage && !p.permissions.contains("api_client.manage_any") && c.owner_user_id != p.id {
        return Err(Box::new(crate::mgmt::routes::forbidden_missing_perm(
            "api_client.manage_any",
        )));
    }
    Ok(c)
}

/// Permissions an API client would get from `bindings` (roles and
/// scopes), and the permissions named explicitly as scopes. Binding tenants
/// must be the principal's acting tenant or its descendants. Each binding's
/// `tenant_id` is canonicalized from slug/alias to its canonical tenant UUID.
fn requested_client_perms(
    state: &MgmtState,
    p: &Principal,
    bindings: &mut [super::CredentialBinding],
) -> Result<(PermSet, PermSet), Box<Response>> {
    let mut total = PermSet::empty();
    let mut explicit = PermSet::empty();
    for b in bindings.iter_mut() {
        let Some(t) = state.tenants.get(&b.tenant_id) else {
            return Err(Box::new(validation(format!(
                "unknown tenant '{}'",
                b.tenant_id
            ))));
        };
        if t.id != p.acting_tenant && !state.tenants.is_descendant(&p.acting_tenant, &t.id) {
            return Err(Box::new(not_found()));
        }
        b.tenant_id = t.id.clone();
        let ancestors = state.tenants.ancestors_of(&t.id);
        if let Some(r) = &b.role {
            let Some(role) = state.rbac.resolve_enabled_role(r, &t.id, &ancestors) else {
                return Err(Box::new(validation(format!("unknown role '{r}'"))));
            };
            total = total.union(role.perm_set());
        }
        let (set, ids) = scope_sets(&b.scopes)?;
        total = total.union(set);
        explicit = explicit.union(ids);
    }
    Ok((total, explicit))
}

/// Union of effective permissions across ALL of `client.bindings`, regardless
/// of whether a binding targets `client.tenant_id`, child tenants, or
/// `DescendantsOnly`.
fn client_all_binding_permissions(state: &MgmtState, client: &ApiClient) -> PermSet {
    let mut total = PermSet::empty();
    for b in &client.bindings {
        let target_tid = state
            .tenants
            .get(&b.tenant_id)
            .map_or_else(|| b.tenant_id.clone(), |t| t.id);
        let ancestors = state.tenants.ancestors_of(&target_tid);
        let mut b_perms = PermSet::empty();
        if let Some(role) = b
            .role
            .as_deref()
            .and_then(|r| state.rbac.resolve_enabled_role(r, &target_tid, &ancestors))
        {
            b_perms = b_perms.union(role.perm_set());
        }
        if let Ok(scoped) = expand_scopes(&b.scopes) {
            b_perms = b_perms.union(scoped);
        }
        total = total.union(super::mask_restricted(state, b_perms, &target_tid));
        if matches!(
            b.scope_kind,
            crate::mgmt::rbac::ScopeKind::TenantAndDescendants
                | crate::mgmt::rbac::ScopeKind::DescendantsOnly
        ) {
            for t in state.tenants.list(Some(&target_tid), true) {
                if t.id != target_tid {
                    total = total.union(super::client_permissions(state, client, &t.id));
                }
            }
        }
    }
    total
}

/// Expanded scopes, and the subset named as explicit permission IDs.
fn scope_sets(scopes: &[String]) -> Result<(PermSet, PermSet), Box<Response>> {
    let all = expand_scopes(scopes)
        .map_err(|u| Box::new(validation(format!("unknown scopes: {}", u.join(", ")))))?;
    let ids: Vec<&str> = scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.contains(':'))
        .collect();
    Ok((all, expand_scopes(&ids).unwrap_or_default()))
}

/// "Can't grant what you don't have" over `granted`, and the restricted
/// permission guard over `explicit` (shorthands and roles silently drop
/// restricted permissions when the credential is used).
fn check_grant(
    state: &MgmtState,
    p: &Principal,
    granted: PermSet,
    explicit: PermSet,
    tenant_id: &str,
) -> Result<(), Box<Response>> {
    let allow = state
        .api_auth
        .tenant_settings(tenant_id)
        .allow_restricted_permissions;
    let restricted = restricted_violations(explicit, allow);
    if !restricted.is_empty() {
        return Err(Box::new(Problem {
            status: StatusCode::FORBIDDEN,
            slug: "forbidden",
            title: "Forbidden",
            detail: format!(
                "these permissions cannot be granted to API credentials unless the tenant enables it: {}",
                restricted.join(", ")
            ),
            extensions: serde_json::Map::new(),
        }
        .with_extension("restricted_permissions", json!(restricted))
        .into_response()));
    }
    let effective = if allow {
        granted
    } else {
        super::without(granted, super::restricted_set())
    };
    let over = grant_ceiling_violations(effective, p.permissions);
    if !over.is_empty() {
        return Err(Box::new(store_error(&ApiAuthError::Forbidden(
            over.into_iter().map(str::to_owned).collect(),
        ))));
    }
    Ok(())
}

/// "Can't grant what you don't have", per binding: the caller's delegable
/// permissions must cover every target tenant and scope kind a binding
/// reaches, without short-circuiting on `tenant.impersonate`.
fn check_binding_reach(
    state: &MgmtState,
    p: &Principal,
    bindings: &[super::CredentialBinding],
) -> Result<(), Box<Response>> {
    for b in bindings {
        let Some(t) = state.tenants.get(&b.tenant_id) else {
            return Err(Box::new(validation(format!(
                "unknown tenant '{}'",
                b.tenant_id
            ))));
        };
        if t.id != p.acting_tenant && !state.tenants.is_descendant(&p.acting_tenant, &t.id) {
            return Err(Box::new(not_found()));
        }
        let ancestors = state.tenants.ancestors_of(&t.id);
        let mut wanted = PermSet::empty();
        if let Some(role) = b
            .role
            .as_deref()
            .and_then(|r| state.rbac.resolve_enabled_role(r, &t.id, &ancestors))
        {
            wanted = wanted.union(role.perm_set());
        }
        wanted = super::mask_restricted(state, wanted.union(scope_sets(&b.scopes)?.0), &t.id);
        let held = if p.token_id.is_some() {
            // A token acts in its own tenant only.
            if t.id == p.acting_tenant && b.scope_kind == crate::mgmt::rbac::ScopeKind::TenantOnly {
                p.permissions
            } else {
                PermSet::empty()
            }
        } else if p.on_behalf_of_tenant.is_some()
            && t.id == p.acting_tenant
            && b.scope_kind == crate::mgmt::rbac::ScopeKind::TenantOnly
        {
            p.permissions
        } else {
            let scope = crate::mgmt::rbac::RoleScope {
                tenant_id: t.id.clone(),
                scope_kind: b.scope_kind,
                group_ids: Vec::new(),
                policy_ids: Vec::new(),
                rule_group_ids: Vec::new(),
            };
            state
                .rbac
                .delegable_permissions(&p.id, &scope, &ancestors, state.now_secs())
                .unwrap_or_default()
        };
        let over = grant_ceiling_violations(wanted, held);
        if !over.is_empty() {
            return Err(Box::new(store_error(&ApiAuthError::Forbidden(
                over.into_iter().map(str::to_owned).collect(),
            ))));
        }
    }
    Ok(())
}

async fn clients_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("api_client.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let items: Vec<Value> = state
        .api_auth
        .list_clients(&p.acting_tenant)
        .iter()
        .map(|c| client_view(c, now))
        .collect();
    axum::Json(json!({ "total": items.len(), "items": items })).into_response()
}

async fn clients_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("api_client.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match client_in_scope(&state, &p, &id, false) {
        Ok(c) => axum::Json(client_view(&c, state.now_secs())).into_response(),
        Err(r) => *r,
    }
}

async fn clients_create(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("api_client.manage_own"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut req: NewApiClient = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return validation(format!("invalid body: {e}")),
    };
    if req
        .owner_user_id
        .as_deref()
        .is_some_and(|o| o != p.id && !p.permissions.contains("api_client.manage_any"))
    {
        return crate::mgmt::routes::forbidden_missing_perm("api_client.manage_any");
    }
    let (granted, explicit) = match requested_client_perms(&state, &p, &mut req.bindings) {
        Ok(r) => r,
        Err(r) => return *r,
    };
    if let Err(r) = check_grant(&state, &p, granted, explicit, &p.acting_tenant) {
        return *r;
    }
    if let Err(r) = check_binding_reach(&state, &p, &req.bindings) {
        return *r;
    }
    let now = state.now_secs();
    let root = p.acting_tenant == state.root_tenant_id.to_string();
    let (client, secret, warnings) =
        match state
            .api_auth
            .create_client(&p.acting_tenant, root, req, &p.id, now)
        {
            Ok(v) => v,
            Err(e) => return store_error(&e),
        };
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "api.client.created",
        AuditOutcome::Success,
        &client.id,
        json!({ "name": client.name, "bindings": client.bindings, "secret_redacted": client.secrets.first().map(|s| s.redacted.clone()) }),
    )
    .await
    {
        state.api_auth.delete_client(&client.id).ok();
        return *r;
    }
    let mut v = client_view(&client, now);
    if let Value::Object(m) = &mut v {
        m.insert("client_secret".to_owned(), json!(secret.expose()));
        m.insert("warnings".to_owned(), json!(warnings));
    }
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(v),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct RotateReq {
    #[serde(default)]
    overlap_secs: Option<i64>,
}

async fn clients_rotate(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("api_client.manage_own"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let client = match client_in_scope(&state, &p, &id, true) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    // Rotation hands out a working secret, so every caller (including a
    // downgraded owner) is held to the full grant ceiling and per-target
    // binding reach across ALL of the client's bindings.
    let held = client_all_binding_permissions(&state, &client);
    let over = grant_ceiling_violations(held, p.permissions);
    if !over.is_empty() {
        return store_error(&ApiAuthError::Forbidden(
            over.into_iter().map(str::to_owned).collect(),
        ));
    }
    if let Err(r) = check_binding_reach(&state, &p, &client.bindings) {
        return *r;
    }
    let req: RotateReq = if body.is_empty() {
        RotateReq::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return validation(format!("invalid body: {e}")),
        }
    };
    let now = state.now_secs();
    let (secret, raw) = match state.api_auth.rotate_secret(&id, req.overlap_secs, now) {
        Ok(v) => v,
        Err(e) => return store_error(&e),
    };
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "api.client.secret_rotated",
        AuditOutcome::Success,
        &id,
        json!({ "secret_id": secret.id, "secret_redacted": secret.redacted, "overlap_secs": req.overlap_secs.unwrap_or(super::DEFAULT_ROTATION_OVERLAP_SECS) }),
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(json!({
            "client_id": id,
            "secret_id": secret.id,
            "client_secret": raw.expose(),
            "overlap_secs": req.overlap_secs.unwrap_or(super::DEFAULT_ROTATION_OVERLAP_SECS),
        })),
    )
        .into_response()
}

async fn set_disabled(
    state: MgmtState,
    headers: HeaderMap,
    id: String,
    disabled: bool,
) -> Response {
    let access = if disabled {
        perm("api_client.manage_own")
    } else {
        perm_step_up("api_client.manage_own")
    };
    let p = match authorize_request(&state, &headers, &Method::POST, access, None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let client = match client_in_scope(&state, &p, &id, true) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if !disabled {
        // Re-enabling revives existing client secrets, so every caller
        // (including a downgraded owner) is held to the full grant ceiling and
        // per-target binding reach across ALL of the client's bindings.
        let held = client_all_binding_permissions(&state, &client);
        let over = grant_ceiling_violations(held, p.permissions);
        if !over.is_empty() {
            return store_error(&ApiAuthError::Forbidden(
                over.into_iter().map(str::to_owned).collect(),
            ));
        }
        if let Err(r) = check_binding_reach(&state, &p, &client.bindings) {
            return *r;
        }
    }
    let was_disabled = client.disabled;
    let c = match state
        .api_auth
        .set_client_disabled(&id, disabled, state.now_secs())
    {
        Ok(c) => c,
        Err(e) => return store_error(&e),
    };
    let action = if disabled {
        "api.client.disabled"
    } else {
        "api.client.enabled"
    };
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        action,
        AuditOutcome::Success,
        &id,
        json!({ "disabled": disabled }),
    )
    .await
    {
        if !disabled && was_disabled {
            let _ = state
                .api_auth
                .set_client_disabled(&id, true, state.now_secs());
        }
        return *r;
    }
    axum::Json(client_view(&c, state.now_secs())).into_response()
}

async fn clients_disable(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    set_disabled(state, headers, id, true).await
}

async fn clients_enable(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    set_disabled(state, headers, id, false).await
}

async fn clients_delete(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_step_up("api_client.manage_own"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = client_in_scope(&state, &p, &id, true) {
        return *r;
    }
    if let Err(e) = state.api_auth.delete_client(&id) {
        return store_error(&e);
    }
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "api.client.deleted",
        AuditOutcome::Success,
        &id,
        json!({}),
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

// ---------------------------------------------------------------------------
// Personal access tokens.
// ---------------------------------------------------------------------------

/// PATs are issued to people, never through another token.
fn require_user(p: &Principal) -> Result<(), Box<Response>> {
    if p.token_id.is_some() {
        return Err(Box::new(problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "personal access tokens are managed from a console session",
        )));
    }
    Ok(())
}

async fn pats_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match authorize_request(&state, &headers, &Method::GET, perm("api.use"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_user(&p) {
        return *r;
    }
    let items = state.api_auth.list_pats(&p.id);
    axum::Json(json!({ "total": items.len(), "items": items })).into_response()
}

async fn pats_create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("api_client.manage_own"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_user(&p) {
        return *r;
    }
    let req: NewPersonalToken = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return validation(format!("invalid body: {e}")),
    };
    let (requested, explicit) = match scope_sets(&req.scopes) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    // Shorthand scopes may name more than the user holds; the token gets the
    // intersection. Explicit permission IDs must be held.
    if let Err(r) = check_grant(&state, &p, explicit, explicit, &p.acting_tenant) {
        return *r;
    }
    if requested.intersection(p.permissions).is_empty() {
        return validation("the scopes grant none of your permissions");
    }
    let now = state.now_secs();
    let (pat, raw) = match state.api_auth.create_pat(&p.id, &p.acting_tenant, req, now) {
        Ok(v) => v,
        Err(e) => return store_error(&e),
    };
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "api.pat.created",
        AuditOutcome::Success,
        &pat.id,
        json!({ "name": pat.name, "scopes": pat.scopes, "expires_at": pat.expires_at, "token_redacted": pat.redacted }),
    )
    .await
    {
        state.api_auth.revoke_pat(&p.id, &pat.id, now).ok();
        return *r;
    }
    let mut v = serde_json::to_value(&pat).unwrap_or_default();
    if let Value::Object(m) = &mut v {
        m.insert("token".to_owned(), json!(raw.expose()));
    }
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(v),
    )
        .into_response()
}

async fn pats_revoke(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(&state, &headers, &Method::DELETE, perm("api.use"), None).await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if let Err(r) = require_user(&p) {
        return *r;
    }
    let now = state.now_secs();
    let pat = match state.api_auth.revoke_pat(&p.id, &id, now) {
        Ok(v) => v,
        Err(e) => return store_error(&e),
    };
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "api.pat.revoked",
        AuditOutcome::Success,
        &pat.id,
        json!({ "token_redacted": pat.redacted }),
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}
