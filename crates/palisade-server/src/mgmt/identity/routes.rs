//! HTTP routes for directory and identity integration (#204).
//!
//! Admin (RBAC-gated, listed in `ROUTE_SPECS`):
//! - `/api/v1/identity/connections[/{id}]` CRUD (`idp.view` / `idp.manage`,
//!   step-up for changes), SCIM token issue (`scim.manage`, step-up),
//!   directory sync ingest (`directory_connector.manage`, step-up) and
//!   status,
//!   privileged-account feed;
//! - `/api/v1/identity/role-mappings` (+ `/preview`), `/api/v1/identity/sso-policy`.
//!
//! Public SSO wire endpoints (authenticated by the protocol itself):
//! - `GET /api/v1/sso/{id}/login`, `GET /api/v1/sso/oidc/{id}/callback`,
//!   `POST /api/v1/sso/saml/{id}/acs`, `GET /api/v1/sso/saml/{id}/metadata`.
//!
//! SCIM 2.0 (per-connection bearer token): `/scim/v2/...`.

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::MgmtState;
use super::super::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use super::super::auth::{format_csrf_cookie, format_session_cookie, random_token_256, sha256_hex};
use super::super::rbac::BindingSource;
use super::super::routes::{
    RouteAccess, audit_action_required, authorize_request, client_ip_from_headers,
    decode_json_body, next_id_or_500, parse_query_map, problem_resp, request_id_from_headers,
    user_agent_from_headers,
};
use super::{
    Connection, ConnectionKind, ConnectionSpec, DirectorySnapshot, IdentityError, MappingInput,
    MappingRule, OidcClientAuthMethod, SsoPolicy, apply_mapping, evaluate_rules, net, oidc, saml,
    scim, validate_rules,
};

/// Browser-binding cookie set when an SSO flow starts.
const SSO_BINDING_COOKIE: &str = "__Host-palisade_sso";
/// Most members a SCIM group may hold across `POST`, `PUT`, and `PATCH`.
const MAX_SCIM_GROUP_MEMBERS: usize = 10_000;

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

/// Identity routes merged into the management router.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/identity/connections",
            get(list_connections).post(create_connection),
        )
        .route(
            "/api/v1/identity/connections/{id}",
            get(get_connection)
                .put(update_connection)
                .delete(delete_connection),
        )
        .route(
            "/api/v1/identity/connections/{id}/scim-token",
            post(issue_scim_token),
        )
        .route(
            "/api/v1/identity/connections/{id}/directory-sync",
            get(sync_status).post(directory_sync),
        )
        .route(
            "/api/v1/identity/connections/{id}/privileged-accounts",
            get(privileged_accounts),
        )
        .route(
            "/api/v1/identity/role-mappings",
            get(get_rules).put(put_rules),
        )
        .route(
            "/api/v1/identity/role-mappings/preview",
            post(preview_rules),
        )
        .route(
            "/api/v1/identity/sso-policy",
            get(get_policy).put(put_policy),
        )
        // Public SSO wire endpoints.
        .route("/api/v1/sso/{id}/login", get(sso_login))
        .route("/api/v1/sso/oidc/{id}/callback", get(oidc_callback))
        .route("/api/v1/sso/saml/{id}/acs", post(saml_acs))
        .route("/api/v1/sso/saml/{id}/metadata", get(saml_metadata))
        // SCIM 2.0
        .route("/scim/v2/ServiceProviderConfig", get(scim_spc))
        .route("/scim/v2/ResourceTypes", get(scim_resource_types))
        .route("/scim/v2/Schemas", get(scim_schemas))
        .route(
            "/scim/v2/Users",
            get(scim_list_users).post(scim_create_user),
        )
        .route(
            "/scim/v2/Users/{id}",
            get(scim_get_user)
                .put(scim_replace_user)
                .patch(scim_patch_user)
                .delete(scim_delete_user),
        )
        .route(
            "/scim/v2/Groups",
            get(scim_list_groups).post(scim_create_group),
        )
        .route(
            "/scim/v2/Groups/{id}",
            get(scim_get_group)
                .put(scim_replace_group)
                .patch(scim_patch_group)
                .delete(scim_delete_group),
        )
}

fn id_err(e: &IdentityError) -> Response {
    match e {
        IdentityError::Validation(m) => problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            m.clone(),
        ),
        IdentityError::NotFound(m) => {
            problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", m.clone())
        }
        IdentityError::Conflict(m) => {
            problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", m.clone())
        }
    }
}

fn not_found() -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        "identity connection not found",
    )
}

fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

#[allow(clippy::too_many_arguments)]
async fn audit(
    state: &MgmtState,
    p: &super::super::auth::Principal,
    headers: &HeaderMap,
    action: &str,
    target_type: &str,
    target_id: &str,
    target_display: &str,
    before: Option<Value>,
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
        target_type,
        target_id,
        target_display,
        before,
        after,
        None,
        None,
    )
    .await
}

// ============================================================================
// Admin: connections
// ============================================================================

async fn list_connections(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match authorize_request(&state, &headers, &Method::GET, perm("idp.view"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items: Vec<Value> = state
        .identity
        .list_connections(&p.acting_tenant)
        .iter()
        .map(|c| serde_json::to_value(c.view()).unwrap_or(Value::Null))
        .collect();
    json_resp(StatusCode::OK, json!({ "items": items }))
}

async fn create_connection(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("idp.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let spec: ConnectionSpec = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(r) = require_kind_permission(&p, &spec.kind) {
        return *r;
    }
    if !spec.network_allowlist.is_empty() && !p.is_instance_operator {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "only instance operators may configure network_allowlist",
        );
    }
    let id = match next_id_or_500(&state) {
        Ok(i) => i.to_string(),
        Err(r) => return *r,
    };
    let c = match state
        .identity
        .create_connection(id, &p.acting_tenant, spec, state.now_secs())
    {
        Ok(c) => c,
        Err(e) => return id_err(&e),
    };
    let view = serde_json::to_value(c.view()).unwrap_or(Value::Null);
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "identity.connection.created",
        "identity_connection",
        &c.id,
        &c.name,
        None,
        Some(view.clone()),
    )
    .await
    {
        let _ = state
            .identity
            .delete_connection(&p.acting_tenant, &c.id, false);
        return *r;
    }
    json_resp(StatusCode::CREATED, view)
}

/// The extra permission a connection kind needs beyond `idp.manage`, for
/// every change to it (create, update, delete).
const fn kind_permission(kind: &ConnectionKind) -> Option<&'static str> {
    match kind {
        ConnectionKind::Scim(_) => Some("scim.manage"),
        ConnectionKind::Ldap(_) => Some("directory_connector.manage"),
        ConnectionKind::Oidc(_) | ConnectionKind::Saml(_) => None,
    }
}

fn require_kind_permission(
    p: &super::super::auth::Principal,
    kind: &ConnectionKind,
) -> Result<(), Box<Response>> {
    match kind_permission(kind) {
        Some(perm) if !p.permissions.contains(perm) => {
            Err(Box::new(super::super::routes::forbidden_missing_perm(perm)))
        }
        _ => Ok(()),
    }
}

fn sso_required(state: &MgmtState, tenant_id: &str) -> bool {
    state
        .tenants
        .get(tenant_id)
        .is_some_and(|t| t.settings.sso_only)
}

async fn get_connection(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(&state, &headers, &Method::GET, perm("idp.view"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.identity.get_connection(&p.acting_tenant, &id) {
        Some(c) => {
            let mut v = serde_json::to_value(c.view()).unwrap_or(Value::Null);
            if matches!(c.kind, ConnectionKind::Ldap(_)) {
                v["sync_status"] =
                    serde_json::to_value(state.identity.sync_status(&c.id)).unwrap_or(Value::Null);
            }
            json_resp(StatusCode::OK, v)
        }
        None => not_found(),
    }
}

async fn update_connection(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm_step_up("idp.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let spec: ConnectionSpec = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(existing) = state.identity.get_connection(&p.acting_tenant, &id) else {
        return not_found();
    };
    if let Err(r) = require_kind_permission(&p, &existing.kind) {
        return *r;
    }
    if spec.network_allowlist != existing.network_allowlist && !p.is_instance_operator {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "only instance operators may modify network_allowlist",
        );
    }
    let update = match state.identity.update_connection(
        &p.acting_tenant,
        &id,
        spec,
        sso_required(&state, &p.acting_tenant),
        state.now_secs(),
    ) {
        Ok(x) => x,
        Err(e) => return id_err(&e),
    };
    let after_v = serde_json::to_value(update.after.view()).unwrap_or(Value::Null);
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "identity.connection.updated",
        "identity_connection",
        &id,
        &update.after.name,
        serde_json::to_value(update.before.view()).ok(),
        Some(after_v.clone()),
    )
    .await
    {
        // An unaudited change must not stay active (unless superseded).
        state.identity.revert_connection_update(update);
        return *r;
    }
    json_resp(StatusCode::OK, after_v)
}

async fn delete_connection(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_step_up("idp.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(existing) = state.identity.get_connection(&p.acting_tenant, &id) else {
        return not_found();
    };
    if let Err(r) = require_kind_permission(&p, &existing.kind) {
        return *r;
    }
    let removed = match state.identity.delete_connection(
        &p.acting_tenant,
        &id,
        sso_required(&state, &p.acting_tenant),
    ) {
        Ok(r) => r,
        Err(e) => return id_err(&e),
    };
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "identity.connection.deleted",
        "identity_connection",
        &id,
        &removed.connection.name,
        serde_json::to_value(removed.connection.view()).ok(),
        None,
    )
    .await
    {
        // Put the connection and its data back so a retry can succeed.
        state.identity.restore_connection(removed);
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn issue_scim_token(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("scim.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(c) = state.identity.get_connection(&p.acting_tenant, &id) else {
        return not_found();
    };
    if !matches!(c.kind, ConnectionKind::Scim(_)) {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            "SCIM tokens are issued for SCIM connections only",
        );
    }
    let raw = match random_token_256() {
        Ok(t) => format!("pscim_{t}"),
        Err(m) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Internal server error",
                m,
            );
        }
    };
    let new_hash = sha256_hex(&raw);
    // Compare-and-set against the hash read above, so two concurrent
    // rotations cannot both succeed.
    if let Err(e) = state.identity.set_scim_token_hash(
        &p.acting_tenant,
        &id,
        c.scim_token_hash.as_deref(),
        new_hash.clone(),
    ) {
        return id_err(&e);
    }
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "identity.scim_token.issued",
        "identity_connection",
        &id,
        &c.name,
        None,
        Some(json!({ "rotated": c.scim_token_hash.is_some() })),
    )
    .await
    {
        // Keep the previous token working: restore it, but only if no
        // other rotation replaced ours in the meantime.
        if let Some(old) = c.scim_token_hash.clone() {
            let _ = state
                .identity
                .set_scim_token_hash(&p.acting_tenant, &id, Some(&new_hash), old);
        } else {
            state
                .identity
                .clear_scim_token_hash_if(&p.acting_tenant, &id, &new_hash);
        }
        return *r;
    }
    // Shown once; only the SHA-256 hash is stored.
    let mut res = json_resp(
        StatusCode::CREATED,
        json!({ "token": raw, "connection_id": id }),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

async fn directory_sync(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_step_up("directory_connector.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(c) = state.identity.get_connection(&p.acting_tenant, &id) else {
        return not_found();
    };
    if !matches!(c.kind, ConnectionKind::Ldap(_)) {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            "directory sync applies to LDAP connections only",
        );
    }
    let now = state.now_secs();
    let snap: DirectorySnapshot = match serde_json::from_slice(&body) {
        Ok(s) => s,
        Err(e) => {
            state
                .identity
                .record_sync_failure(&id, "invalid sync payload", now);
            let _ = audit(
                &state,
                &p,
                &headers,
                "identity.sync.failed",
                "identity_connection",
                &id,
                &c.name,
                None,
                Some(json!({ "error": "invalid sync payload" })),
            )
            .await;
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                format!("invalid sync payload: {e}"),
            );
        }
    };
    if snap.users.len() + snap.groups.len() + snap.computers.len() > 500_000 {
        return problem_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too-large",
            "Payload too large",
            "sync batch is too large",
        );
    }
    for sid in snap
        .users
        .iter()
        .map(|u| &u.sid)
        .chain(snap.groups.iter().map(|g| &g.sid))
        .chain(snap.computers.iter().map(|c| &c.sid))
    {
        if !super::is_sid(sid) {
            state
                .identity
                .record_sync_failure(&id, "object without a valid SID", now);
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Validation failed",
                "every directory object needs a valid objectSid; targeting is by SID only",
            );
        }
    }
    let (status, undo) = state.identity.apply_directory_snapshot(&id, snap, now);
    let status_v = serde_json::to_value(&status).unwrap_or(Value::Null);
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "identity.sync.completed",
        "identity_connection",
        &id,
        &c.name,
        None,
        Some(status_v.clone()),
    )
    .await
    {
        // Keep the previous snapshot and status (unless a newer sync landed).
        state.identity.undo_directory_snapshot(undo);
        return *r;
    }
    state.publish_live_event(
        &p.acting_tenant,
        "identity.sync.completed",
        json!({ "connection_id": id }),
    );
    json_resp(StatusCode::OK, status_v)
}

async fn sync_status(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(&state, &headers, &Method::GET, perm("idp.view"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if state
        .identity
        .get_connection(&p.acting_tenant, &id)
        .is_none()
    {
        return not_found();
    }
    let groups: Vec<Value> = state
        .identity
        .directory_groups(&id)
        .into_iter()
        .take(1000)
        .map(|g| json!({ "sid": g.sid, "name": g.name, "dn": g.dn }))
        .collect();
    json_resp(
        StatusCode::OK,
        json!({ "status": state.identity.sync_status(&id), "groups": groups }),
    )
}

async fn privileged_accounts(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match authorize_request(&state, &headers, &Method::GET, perm("idp.view"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if state
        .identity
        .get_connection(&p.acting_tenant, &id)
        .is_none()
    {
        return not_found();
    }
    json_resp(
        StatusCode::OK,
        json!({ "items": state.identity.privileged_findings(&id, state.now_secs()) }),
    )
}

// ============================================================================
// Admin: role mappings and SSO policy
// ============================================================================

async fn get_rules(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match authorize_request(&state, &headers, &Method::GET, perm("idp.view"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    json_resp(
        StatusCode::OK,
        json!({ "rules": state.identity.rules(&p.acting_tenant) }),
    )
}

#[derive(Deserialize)]
struct RulesBody {
    rules: Vec<MappingRule>,
}

fn role_visible(state: &MgmtState, tenant: &str, role: &str) -> bool {
    let ancestors = state.tenants.ancestors_of(tenant);
    state
        .rbac
        .resolve_enabled_role(role, tenant, &ancestors)
        .is_some()
}

async fn put_rules(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm_step_up("role_binding.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if !p.permissions.contains("idp.manage") {
        return super::super::routes::forbidden_missing_perm("idp.manage");
    }
    let req: RulesBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let tenant = p.acting_tenant.clone();
    if let Err(e) = validate_rules(&req.rules, |r| role_visible(&state, &tenant, r)) {
        return id_err(&e);
    }
    // Grant ceiling. Roles resolve exactly as sign-in binds them (one shared
    // resolver), the permission check uses that resolved role, and the
    // rule stores its canonical ID, so the role checked is the role granted.
    // The requested scope must also be within the caller's own bindings (or
    // credential bindings for API tokens/clients), as for manual grants.
    let ancestors = state.tenants.ancestors_of(&tenant);
    let now = state.now_secs();
    let mut rules = req.rules;
    for rule in &mut rules {
        let scope = super::super::rbac::RoleScope {
            tenant_id: tenant.clone(),
            scope_kind: rule.scope.scope_kind,
            group_ids: rule.scope.group_ids.clone(),
            policy_ids: Vec::new(),
            rule_group_ids: Vec::new(),
        };
        let ceiling = match super::super::routes::evaluate_delegation_ceiling(
            &state, &p, &scope, &ancestors, now,
        ) {
            Ok(c) => c,
            Err(detail) => {
                return problem_resp(StatusCode::FORBIDDEN, "grant-ceiling", "Forbidden", detail);
            }
        };
        let held = ceiling.max_permissions;
        for role in &mut rule.roles {
            let Some(r) = state.rbac.resolve_enabled_role(role, &tenant, &ancestors) else {
                return id_err(&IdentityError::Validation(format!("unknown role '{role}'")));
            };
            let missing = r.perm_set().difference_names(&held);
            if !missing.is_empty() {
                return problem_resp(
                    StatusCode::FORBIDDEN,
                    "grant-ceiling",
                    "Forbidden",
                    format!(
                        "role '{role}' grants permissions you do not hold: {}",
                        missing.join(", ")
                    ),
                );
            }
            *role = r.id;
        }
    }
    for r in &mut rules {
        if r.id.is_empty() {
            r.id = match next_id_or_500(&state) {
                Ok(i) => i.to_string(),
                Err(r) => return *r,
            };
        }
    }
    let before = state.identity.replace_rules(&tenant, rules.clone());
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "identity.role_mapping.changed",
        "role_mapping",
        &tenant,
        "role mapping rules",
        serde_json::to_value(&before).ok(),
        serde_json::to_value(&rules).ok(),
    )
    .await
    {
        state.identity.replace_rules(&tenant, before);
        return *r;
    }
    json_resp(StatusCode::OK, json!({ "rules": rules }))
}

fn merge_keyed(into: &mut BTreeMap<String, Vec<String>>, from: BTreeMap<String, Vec<String>>) {
    for (k, v) in from {
        let e = into.entry(k).or_default();
        for x in v {
            if !e.contains(&x) {
                e.push(x);
            }
        }
    }
}

#[derive(Deserialize)]
struct PreviewBody {
    /// Evaluate for an existing console user (SCIM groups and LDAP groups
    /// are looked up), merged with `input`.
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    input: MappingInput,
    /// Evaluate a draft rule list instead of the saved one.
    #[serde(default)]
    rules: Option<Vec<MappingRule>>,
}

async fn preview_rules(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match authorize_request(&state, &headers, &Method::POST, perm("idp.view"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PreviewBody = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let mut input = req.input;
    if let Some(uid) = &req.user_id {
        let Some(u) = state
            .auth
            .get_user(uid)
            .filter(|u| u.tenant_id == p.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "user not found",
            );
        };
        // Stored group facts keep the connection they came from, so a
        // connection-scoped rule only matches its own connection's groups.
        merge_keyed(
            &mut input.scim_groups_by_connection,
            state.identity.scim_groups_for_user(&p.acting_tenant, uid),
        );
        merge_keyed(
            &mut input.ldap_groups_by_connection,
            state
                .identity
                .ldap_groups_for_login(&p.acting_tenant, &u.username),
        );
        if !u.email.is_empty() {
            merge_keyed(
                &mut input.ldap_groups_by_connection,
                state
                    .identity
                    .ldap_groups_for_login(&p.acting_tenant, &u.email),
            );
        }
    }
    let rules = req
        .rules
        .unwrap_or_else(|| state.identity.rules(&p.acting_tenant));
    json_resp(
        StatusCode::OK,
        serde_json::to_value(evaluate_rules(&rules, &input)).unwrap_or(Value::Null),
    )
}

async fn get_policy(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match authorize_request(&state, &headers, &Method::GET, perm("idp.view"), None).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(t) = state.tenants.get(&p.acting_tenant) else {
        return not_found();
    };
    json_resp(
        StatusCode::OK,
        serde_json::to_value(SsoPolicy::from_settings(&t.settings)).unwrap_or(Value::Null),
    )
}

async fn put_policy(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm_step_up("idp.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let pol: SsoPolicy = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(e) = pol.validate() {
        return id_err(&e);
    }
    let Some(t) = state.tenants.get(&p.acting_tenant) else {
        return not_found();
    };
    if pol.sso_required
        && !state.identity.list_connections(&t.id).iter().any(|c| {
            c.enabled && matches!(c.kind, ConnectionKind::Oidc(_) | ConnectionKind::Saml(_))
        })
    {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            "sso_required needs at least one enabled OIDC or SAML connection",
        );
    }
    let before = SsoPolicy::from_settings(&t.settings);
    let mut settings = t.settings.clone();
    pol.apply_to(&mut settings);
    // Optimistic concurrency on the tenant revision, so the rollback below
    // can never overwrite a newer change.
    let updated = match state
        .tenants
        .update_tenant(&t.id, None, Some(settings), Some(t.revision))
    {
        Ok(u) => u,
        Err(e) => {
            return problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", e.to_string());
        }
    };
    if let Err(r) = audit(
        &state,
        &p,
        &headers,
        "identity.sso_policy.changed",
        "tenant",
        &t.id,
        &t.display_name,
        serde_json::to_value(&before).ok(),
        serde_json::to_value(&pol).ok(),
    )
    .await
    {
        // An unaudited policy change must not stay active.
        let _ = state.tenants.update_tenant(
            &t.id,
            None,
            Some(t.settings.clone()),
            Some(updated.revision),
        );
        return *r;
    }
    json_resp(
        StatusCode::OK,
        serde_json::to_value(&pol).unwrap_or(Value::Null),
    )
}

// ============================================================================
// Public SSO flows
// ============================================================================

fn redirect(location: &str) -> Response {
    let mut res = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        res.headers_mut().insert(header::LOCATION, v);
    }
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn sso_fail() -> Response {
    // One generic answer for every failure, so responses do not reveal
    // which check failed; details go to the audit log.
    problem_resp(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "Sign-in failed",
        "single sign-on could not be completed",
    )
}

fn sso_rate_limited(state: &MgmtState, headers: &HeaderMap) -> Option<Response> {
    let ip = client_ip_from_headers(headers);
    state
        .rate_limiter
        .check_and_record(&ip, "sso", 60, state.now_secs())
        .err()
        .map(|retry| {
            let mut r = problem_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited",
                "Too many requests",
                "too many sign-in attempts",
            );
            if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            r
        })
}

#[allow(clippy::too_many_arguments)]
async fn audit_sso(
    state: &MgmtState,
    headers: &HeaderMap,
    tenant_id: &str,
    actor_id: &str,
    actor_display: &str,
    method: AuthMethod,
    action: &str,
    outcome: AuditOutcome,
    session_id: Option<String>,
    detail: Option<Value>,
) {
    let tenant = tenant_id.parse().unwrap_or(state.root_tenant_id);
    let _ = state
        .record_audit(NewAuditRecord {
            tenant_id: tenant,
            on_behalf_of_tenant: None,
            actor_id: actor_id.to_owned(),
            actor_kind: ActorKind::User,
            actor_display: actor_display.to_owned(),
            auth_method: method,
            session_id: session_id.clone(),
            source_ip: client_ip_from_headers(headers),
            user_agent: user_agent_from_headers(headers),
            channel: AuditChannel::Console,
            action: action.to_owned(),
            category: AuditCategory::Auth,
            outcome,
            severity: if outcome == AuditOutcome::Success {
                AuditSeverity::Info
            } else {
                AuditSeverity::Warning
            },
            target_type: "session".to_owned(),
            target_id: session_id.unwrap_or_default(),
            target_display: actor_display.to_owned(),
            before: None,
            after: detail,
            reason: None,
            ticket_ref: None,
            request_id: request_id_from_headers(headers),
            correlation_id: None,
        })
        .await;
}

fn new_secret() -> Result<String, Box<Response>> {
    random_token_256().map_err(|m| {
        Box::new(problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            m,
        ))
    })
}

/// Starts SP-initiated SSO. Query: `step_up=1` (re-authenticate the current
/// session via `prompt=login`/`max_age=0` or SAML `ForceAuthn`),
/// `login_hint`.
async fn sso_login(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> Response {
    if let Some(r) = sso_rate_limited(&state, &headers) {
        return r;
    }
    let q = parse_query_map(q.as_deref());
    let Some(c) = state.identity.connection_by_id(&id).filter(|c| c.enabled) else {
        return not_found();
    };
    let now = state.now_secs();
    let step_up = q.get("step_up").is_some_and(|v| v == "1" || v == "true");
    // Step-up binds the flow to the caller's current session.
    let step_up_session = if step_up {
        match authorize_request(
            &state,
            &headers,
            &Method::GET,
            RouteAccess::AuthenticatedSelf,
            None,
        )
        .await
        {
            Ok(p) if p.is_cookie_auth && p.home_tenant == c.tenant_id => p.session_id,
            Ok(_) => return sso_fail(),
            Err(r) => return *r,
        }
    } else {
        None
    };
    let (state_key, binding) = match (new_secret(), new_secret()) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    let mut pending = oidc::PendingAuth {
        connection_id: c.id.clone(),
        tenant_id: c.tenant_id.clone(),
        code_verifier: String::new(),
        nonce: String::new(),
        max_age_secs: step_up.then_some(0),
        acr_values: Vec::new(),
        step_up_session,
        saml_request_id: None,
        browser_binding: sha256_hex(&binding),
        created_at: now,
    };
    let location = match &c.kind {
        ConnectionKind::Oidc(o) => {
            let (meta, _) = match oidc_provider(&state, &c, o, now).await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(connection = %c.id, error = %e, "OIDC discovery failed");
                    return problem_resp(
                        StatusCode::BAD_GATEWAY,
                        "idp-unavailable",
                        "Identity provider unavailable",
                        "the identity provider could not be reached",
                    );
                }
            };
            let (verifier, nonce) = match (new_secret(), new_secret()) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(r), _) | (_, Err(r)) => return *r,
            };
            pending.code_verifier = verifier;
            pending.nonce = nonce;
            if step_up {
                pending.acr_values.clone_from(&o.step_up_acr_values);
            }
            oidc::authorization_url(&oidc::AuthRequest {
                authorization_endpoint: &meta.authorization_endpoint,
                client_id: &o.client_id,
                redirect_uri: &o.redirect_uri,
                scopes: &o.scopes,
                state: &state_key,
                nonce: &pending.nonce,
                code_verifier: &pending.code_verifier,
                max_age_secs: pending.max_age_secs,
                acr_values: &pending.acr_values,
                prompt_login: step_up,
                login_hint: q.get("login_hint").map(String::as_str),
            })
        }
        ConnectionKind::Saml(s) => {
            let req_id = match new_secret() {
                Ok(v) => format!("_{}", sha256_hex(&v)),
                Err(r) => return *r,
            };
            pending.saml_request_id = Some(req_id.clone());
            saml::authn_request_redirect(
                &s.idp_sso_url,
                &s.sp_entity_id,
                &s.acs_url,
                &req_id,
                &state.now_rfc3339(),
                &state_key,
                step_up,
            )
        }
        ConnectionKind::Ldap(_) | ConnectionKind::Scim(_) => {
            return problem_resp(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation",
                "Validation failed",
                "this connection does not support console sign-in",
            );
        }
    };
    if let Err(e) = state
        .identity
        .put_pending(sha256_hex(&state_key), pending, now)
    {
        return id_err(&e);
    }
    let mut res = redirect(&location);
    if let Ok(v) = HeaderValue::from_str(&binding_cookie(&c.kind, &binding)) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

/// The browser-binding cookie for a new flow.
///
/// OIDC returns with a top-level GET, which `SameSite=Lax` cookies survive.
/// SAML returns with a cross-site HTTP-POST from the IdP, where browsers
/// drop `Lax` cookies, so the short-lived SAML binding cookie is
/// `SameSite=None` (it stays `Secure`, `HttpOnly` and `__Host-`, and the ACS
/// still checks its hash and the request ID).
fn binding_cookie(kind: &ConnectionKind, binding: &str) -> String {
    let same_site = if matches!(kind, ConnectionKind::Saml(_)) {
        "None"
    } else {
        "Lax"
    };
    format!(
        "{SSO_BINDING_COOKIE}={binding}; Path=/; Secure; HttpOnly; SameSite={same_site}; Max-Age={}",
        super::PENDING_TTL_SECS
    )
}

async fn oidc_provider(
    state: &MgmtState,
    c: &Connection,
    o: &super::OidcSettings,
    now: i64,
) -> Result<(oidc::ProviderMetadata, oidc::Jwks), String> {
    // `c` is the connection as read at the start of this request. If it has
    // changed since, refuse rather than use (or cache) superseded endpoints.
    if state.identity.connection_revision(&c.id) != Some(c.revision) {
        return Err("the connection changed during sign-in; try again".to_owned());
    }
    if let Some(x) = state.identity.cached_oidc(&c.id, c.revision, now) {
        return Ok(x);
    }
    let fetch = |url: String| net::FetchRequest {
        url,
        form_body: None,
        authorization: None,
        network_allowlist: c.network_allowlist.clone(),
    };
    let disco_url = format!(
        "{}/.well-known/openid-configuration",
        o.issuer.trim_end_matches('/')
    );
    let raw = state
        .identity
        .fetch
        .fetch(fetch(disco_url))
        .await
        .map_err(|e| e.0)?;
    let meta: oidc::ProviderMetadata =
        serde_json::from_slice(&raw).map_err(|_| "discovery document is malformed".to_owned())?;
    meta.validate(&o.issuer).map_err(|e| e.0)?;
    let raw = state
        .identity
        .fetch
        .fetch(fetch(meta.jwks_uri.clone()))
        .await
        .map_err(|e| e.0)?;
    let jwks: oidc::Jwks =
        serde_json::from_slice(&raw).map_err(|_| "JWKS is malformed".to_owned())?;
    if jwks.keys.is_empty() || jwks.keys.len() > 50 {
        return Err("JWKS has no usable keys".to_owned());
    }
    // Cached only if the connection is still at the revision the fetch was
    // made for; a fetch that raced an update is discarded.
    if !state
        .identity
        .cache_oidc(&c.id, c.revision, now, meta.clone(), jwks.clone())
    {
        return Err("the connection changed during sign-in; try again".to_owned());
    }
    Ok((meta, jwks))
}

fn take_pending_checked(
    state: &MgmtState,
    headers: &HeaderMap,
    state_key: &str,
    connection_id: &str,
    now: i64,
) -> Option<oidc::PendingAuth> {
    let p = state.identity.take_pending(&sha256_hex(state_key), now)?;
    let cookie = super::super::auth::extract_cookie_from_headers(headers, SSO_BINDING_COOKIE)?;
    let ok = p.connection_id == connection_id
        && super::super::auth::ct_eq(sha256_hex(cookie).as_bytes(), p.browser_binding.as_bytes());
    ok.then_some(p)
}

async fn oidc_callback(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> Response {
    if let Some(r) = sso_rate_limited(&state, &headers) {
        return r;
    }
    let q = parse_query_map(q.as_deref());
    let now = state.now_secs();
    let Some(c) = state.identity.connection_by_id(&id).filter(|c| c.enabled) else {
        return not_found();
    };
    let ConnectionKind::Oidc(o) = &c.kind else {
        return not_found();
    };
    let fail_audit = |reason: &str| json!({ "connection_id": c.id, "reason": reason });
    let (Some(state_key), Some(code)) = (q.get("state"), q.get("code")) else {
        audit_sso(
            &state,
            &headers,
            &c.tenant_id,
            "unknown",
            "unknown",
            AuthMethod::Oidc,
            "admin.login.failure",
            AuditOutcome::Failed,
            None,
            Some(fail_audit("missing state or code (or IdP error)")),
        )
        .await;
        return sso_fail();
    };
    let Some(pending) = take_pending_checked(&state, &headers, state_key, &c.id, now) else {
        audit_sso(
            &state,
            &headers,
            &c.tenant_id,
            "unknown",
            "unknown",
            AuthMethod::Oidc,
            "admin.login.failure",
            AuditOutcome::Failed,
            None,
            Some(fail_audit(
                "unknown, expired, replayed or cross-browser state",
            )),
        )
        .await;
        return sso_fail();
    };
    let result = oidc_exchange(&state, &c, o, code, &pending, now).await;
    let token = match result {
        Ok(t) => t,
        Err(reason) => {
            audit_sso(
                &state,
                &headers,
                &c.tenant_id,
                "unknown",
                "unknown",
                AuthMethod::Oidc,
                "admin.login.failure",
                AuditOutcome::Failed,
                None,
                Some(fail_audit(&reason)),
            )
            .await;
            return sso_fail();
        }
    };
    // An address the provider marks as unverified (boolean false, string "false",
    // numeric 0, null, or any non-true value when `email_verified` is present)
    // is never used to identify or provision a console account.
    let email_unverified = token.claims.get("email_verified").is_some_and(|v| match v {
        Value::Bool(b) => !*b,
        Value::String(s) => !s.trim().eq_ignore_ascii_case("true"),
        _ => true,
    });
    let email = if email_unverified {
        String::new()
    } else {
        oidc::claim_strings(&token.claims, &o.email_claim)
            .into_iter()
            .next()
            .unwrap_or_default()
    };
    let name = oidc::claim_strings(&token.claims, &o.name_claim)
        .into_iter()
        .next()
        .unwrap_or_else(|| email.clone());
    let mut claims_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for k in token.claims.keys() {
        let v = oidc::claim_strings(&token.claims, k);
        if !v.is_empty() {
            claims_map.insert(k.clone(), v);
        }
    }
    let groups = oidc::claim_strings(&token.claims, &o.groups_claim);
    claims_map.insert(o.groups_claim.clone(), groups);
    let input = MappingInput {
        connection_id: Some(c.id.clone()),
        oidc_claims: claims_map,
        ..MappingInput::default()
    };
    complete_sso(
        &state,
        &headers,
        &c,
        AuthMethod::Oidc,
        &token.sub,
        &email,
        &name,
        token.auth_time,
        input,
        pending,
        now,
    )
    .await
}

async fn oidc_exchange(
    state: &MgmtState,
    c: &Connection,
    o: &super::OidcSettings,
    code: &str,
    pending: &oidc::PendingAuth,
    now: i64,
) -> Result<oidc::IdToken, String> {
    let (meta, mut jwks) = oidc_provider(state, c, o, now).await?;
    // The reference resolves only in this tenant's namespace for this
    // credential type, so a tenant admin cannot point it at another
    // tenant's IdP secret or at a server secret.
    let secret = match (&o.client_auth, &o.client_secret_ref) {
        (OidcClientAuthMethod::None, _) => None,
        (method, Some(r)) => Some(
            state
                .identity
                .secrets
                .resolve(&super::SecretBinding {
                    tenant_id: &c.tenant_id,
                    purpose: if *method == OidcClientAuthMethod::PrivateKeyJwt {
                        super::SecretPurpose::OidcClientKey
                    } else {
                        super::SecretPurpose::OidcClientSecret
                    },
                    name: &r.name,
                })
                .ok_or("client secret reference is not configured")?,
        ),
        (_, None) => return Err("client secret reference missing".to_owned()),
    };
    let assertion;
    let auth = match o.client_auth {
        OidcClientAuthMethod::None => oidc::ClientAuth::None,
        OidcClientAuthMethod::ClientSecretBasic => {
            let s = secret.as_ref().ok_or("client secret missing")?;
            oidc::ClientAuth::SecretBasic(
                std::str::from_utf8(s.expose()).map_err(|_| "client secret is not UTF-8")?,
            )
        }
        OidcClientAuthMethod::PrivateKeyJwt => {
            let s = secret.as_ref().ok_or("client key missing")?;
            let der = super::der::pem_or_der(s.expose(), None).map_err(|e| e.0.to_owned())?;
            let jti = random_token_256().map_err(str::to_owned)?;
            assertion = oidc::private_key_jwt(&der, &o.client_id, &meta.token_endpoint, &jti, now)
                .map_err(|e| e.0)?;
            oidc::ClientAuth::PrivateKeyJwt(&assertion)
        }
    };
    let (body, authz) = oidc::token_request(
        &o.client_id,
        code,
        &o.redirect_uri,
        &pending.code_verifier,
        auth,
    );
    let raw = state
        .identity
        .fetch
        .fetch(net::FetchRequest {
            url: meta.token_endpoint.clone(),
            form_body: Some(body),
            authorization: authz,
            network_allowlist: c.network_allowlist.clone(),
        })
        .await
        .map_err(|e| e.0)?;
    let tr: oidc::TokenResponse =
        serde_json::from_slice(&raw).map_err(|_| "token response is malformed".to_owned())?;
    let expect = oidc::IdTokenExpectations {
        issuer: &o.issuer,
        client_id: &o.client_id,
        nonce: &pending.nonce,
        max_age_secs: pending.max_age_secs,
        acr_values: &pending.acr_values,
    };
    match oidc::validate_id_token(&tr.id_token, &jwks, &expect, now) {
        Ok(t) => Ok(t),
        Err(e) if e.0.contains("no JWKS key matches") => {
            // Key rollover: refresh once.
            state.identity.invalidate_oidc(&c.id);
            jwks = oidc_provider(state, c, o, now).await?.1;
            oidc::validate_id_token(&tr.id_token, &jwks, &expect, now).map_err(|e| e.0)
        }
        Err(e) => Err(e.0),
    }
}

#[derive(Deserialize)]
struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(rename = "RelayState", default)]
    relay_state: Option<String>,
}

async fn saml_acs(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Some(r) = sso_rate_limited(&state, &headers) {
        return r;
    }
    let now = state.now_secs();
    let Some(c) = state.identity.connection_by_id(&id).filter(|c| c.enabled) else {
        return not_found();
    };
    let ConnectionKind::Saml(s) = &c.kind else {
        return not_found();
    };
    let fail_audit = |reason: &str| json!({ "connection_id": c.id, "reason": reason });
    let form: AcsForm = match serde_json::to_value(
        form_urlencoded::parse(&body)
            .into_owned()
            .collect::<BTreeMap<String, String>>(),
    )
    .ok()
    .and_then(|v| serde_json::from_value(v).ok())
    {
        Some(f) => f,
        None => return sso_fail(),
    };
    // SP-initiated: RelayState carries our state key. Unsolicited responses
    // are only considered when the connection allows IdP-initiated SSO.
    let pending = form
        .relay_state
        .as_deref()
        .and_then(|k| take_pending_checked(&state, &headers, k, &c.id, now));
    let request_id = pending.as_ref().and_then(|p| p.saml_request_id.clone());
    let trust = match saml::active_idp_keys(&s.idp_signing_certs, now) {
        Ok(keys) => saml::SamlTrust {
            sp_entity_id: s.sp_entity_id.clone(),
            acs_url: s.acs_url.clone(),
            idp_entity_id: s.idp_entity_id.clone(),
            idp_keys: keys,
            allow_idp_initiated: s.allow_idp_initiated,
            require_encrypted: s.require_encrypted_assertions,
        },
        Err(e) => {
            audit_sso(
                &state,
                &headers,
                &c.tenant_id,
                "unknown",
                "unknown",
                AuthMethod::Saml,
                "admin.login.failure",
                AuditOutcome::Failed,
                None,
                Some(fail_audit(&e.0)),
            )
            .await;
            return sso_fail();
        }
    };
    let sp_key = match &s.sp_decryption_key_ref {
        Some(r) => match state
            .identity
            .secrets
            .resolve(&super::SecretBinding {
                tenant_id: &c.tenant_id,
                purpose: super::SecretPurpose::SamlSpKey,
                name: &r.name,
            })
            .map(|k| saml::load_sp_private_key(k.expose()))
        {
            Some(Ok(k)) => Some(k),
            _ => {
                audit_sso(
                    &state,
                    &headers,
                    &c.tenant_id,
                    "unknown",
                    "unknown",
                    AuthMethod::Saml,
                    "admin.login.failure",
                    AuditOutcome::Failed,
                    None,
                    Some(fail_audit("SP decryption key is not configured")),
                )
                .await;
                return sso_fail();
            }
        },
        None => None,
    };
    let assertion = match saml::validate_response(
        &trust,
        &form.saml_response,
        request_id.as_deref(),
        sp_key.as_ref(),
        now,
    ) {
        Ok(a) => a,
        Err(e) => {
            audit_sso(
                &state,
                &headers,
                &c.tenant_id,
                "unknown",
                "unknown",
                AuthMethod::Saml,
                "admin.login.failure",
                AuditOutcome::Failed,
                None,
                Some(fail_audit(&e.0)),
            )
            .await;
            return sso_fail();
        }
    };
    if !state.identity.replay.check_and_insert(
        &format!("{}:{}", c.id, assertion.assertion_id),
        assertion.replay_until,
        now,
    ) {
        audit_sso(
            &state,
            &headers,
            &c.tenant_id,
            "unknown",
            &assertion.name_id,
            AuthMethod::Saml,
            "admin.login.failure",
            AuditOutcome::Denied,
            None,
            Some(fail_audit("assertion replay detected")),
        )
        .await;
        return sso_fail();
    }
    let email = s
        .email_attribute
        .as_ref()
        .and_then(|a| assertion.attributes.get(a))
        .and_then(|v| v.first().cloned())
        .unwrap_or_else(|| assertion.name_id.clone());
    let name = assertion
        .attributes
        .get(&s.name_attribute)
        .and_then(|v| v.first().cloned())
        .unwrap_or_else(|| email.clone());
    let input = MappingInput {
        connection_id: Some(c.id.clone()),
        saml_attributes: assertion.attributes.clone(),
        ..MappingInput::default()
    };
    let pending = pending.unwrap_or(oidc::PendingAuth {
        connection_id: c.id.clone(),
        tenant_id: c.tenant_id.clone(),
        code_verifier: String::new(),
        nonce: String::new(),
        max_age_secs: None,
        acr_values: Vec::new(),
        step_up_session: None,
        saml_request_id: None,
        browser_binding: String::new(),
        created_at: now,
    });
    if pending.max_age_secs.is_some() && now - assertion.authn_instant > saml::CLOCK_SKEW_SECS * 2 {
        audit_sso(
            &state,
            &headers,
            &c.tenant_id,
            "unknown",
            &assertion.name_id,
            AuthMethod::Saml,
            "admin.login.failure",
            AuditOutcome::Failed,
            None,
            Some(fail_audit("IdP did not re-authenticate for step-up")),
        )
        .await;
        return sso_fail();
    }
    complete_sso(
        &state,
        &headers,
        &c,
        AuthMethod::Saml,
        &assertion.name_id,
        &email,
        &name,
        assertion.authn_instant,
        input,
        pending,
        now,
    )
    .await
}

async fn saml_metadata(State(state): State<MgmtState>, Path(id): Path<String>) -> Response {
    let Some(c) = state.identity.connection_by_id(&id) else {
        return not_found();
    };
    let ConnectionKind::Saml(s) = &c.kind else {
        return not_found();
    };
    let mut res = saml::sp_metadata(&s.sp_entity_id, &s.acs_url, None).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml"),
    );
    res
}

/// Shared tail of OIDC and SAML sign-in: user lookup / JIT, domain policy,
/// role mapping, session issuance (or step-up), cookies, audit.
#[allow(clippy::too_many_arguments)]
async fn complete_sso(
    state: &MgmtState,
    headers: &HeaderMap,
    c: &Connection,
    method: AuthMethod,
    subject: &str,
    email: &str,
    name: &str,
    auth_time: i64,
    mut input: MappingInput,
    pending: oidc::PendingAuth,
    now: i64,
) -> Response {
    let Some(tenant) = state.tenants.get(&c.tenant_id) else {
        return sso_fail();
    };
    let fail = |reason: &'static str| json!({ "connection_id": c.id, "reason": reason });
    let policy = SsoPolicy::from_settings(&tenant.settings);
    if !super::super::tenants::check_ip_access(&tenant.settings, &client_ip_from_headers(headers)) {
        return problem_resp(
            StatusCode::FORBIDDEN,
            "ip-restricted",
            "Forbidden",
            "source IP is blocked by tenant policy",
        );
    }
    if email.is_empty() || !policy.email_allowed(email) {
        audit_sso(
            state,
            headers,
            &c.tenant_id,
            "unknown",
            email,
            method,
            "admin.login.failure",
            AuditOutcome::Denied,
            None,
            Some(fail("email domain is not allowed")),
        )
        .await;
        return sso_fail();
    }
    // Resolve the console user: an existing link, else a directory-managed
    // (SCIM-provisioned) user with the same username, else JIT. A local
    // password account is never claimed by an IdP assertion (takeover).
    let user = state
        .identity
        .linked_user(&c.id, subject)
        .and_then(|u| state.auth.get_user(&u))
        .or_else(|| {
            state.auth.find_user(&c.tenant_id, email).filter(|u| {
                !u.is_break_glass
                    && !u.is_instance_operator
                    && state.identity.scim_user_meta(&u.id).is_some()
            })
        });
    let user = match user {
        Some(u) => u,
        None if c.jit_provisioning => {
            let new_id = match next_id_or_500(state) {
                Ok(i) => i,
                Err(r) => return *r,
            };
            match state.auth.upsert_directory_user(
                None,
                new_id,
                &c.tenant_id,
                email,
                email,
                name,
                true,
            ) {
                Ok(u) => u,
                Err(_) => return sso_fail(),
            }
        }
        None => {
            audit_sso(
                state,
                headers,
                &c.tenant_id,
                "unknown",
                email,
                method,
                "admin.login.failure",
                AuditOutcome::Denied,
                None,
                Some(fail("no console account and JIT provisioning is off")),
            )
            .await;
            return sso_fail();
        }
    };
    if user.is_break_glass || user.is_instance_operator {
        // Break-glass accounts are local only; never let an IdP claim them.
        audit_sso(
            state,
            headers,
            &c.tenant_id,
            &user.id,
            email,
            method,
            "admin.login.failure",
            AuditOutcome::Denied,
            None,
            Some(fail(
                "break-glass and operator accounts cannot sign in through SSO",
            )),
        )
        .await;
        return sso_fail();
    }
    state.identity.link(&c.id, subject, &user.id);

    // Step-up: refresh auth_time on the bound session only.
    if let Some(sess) = &pending.step_up_session {
        let owner = state.auth.session_owner(sess);
        if owner.as_ref().map(|(u, _)| u.as_str()) != Some(user.id.as_str()) {
            audit_sso(
                state,
                headers,
                &c.tenant_id,
                &user.id,
                email,
                method,
                "admin.login.failure",
                AuditOutcome::Denied,
                None,
                Some(fail("step-up identity does not match the session")),
            )
            .await;
            return sso_fail();
        }
        if state
            .auth
            .step_up_session_sso(sess, &user.id, auth_time, now)
            .is_err()
        {
            return sso_fail();
        }
        audit_sso(
            state,
            headers,
            &c.tenant_id,
            &user.id,
            &user.display_name,
            method,
            "admin.step_up.success",
            AuditOutcome::Success,
            Some(sess.clone()),
            None,
        )
        .await;
        return redirect("/dashboard");
    }

    // Role mapping (union of all matching rules). Sign-in stores only
    // IdP-owned grants; SCIM-group grants are owned by SCIM bindings, which
    // SCIM recomputes on every membership change, so no copy survives a
    // removal. SCIM groups are still supplied so `exclusive` stops on
    // SCIM-group rules apply in order. Group facts keep their connection.
    input.scim_groups_by_connection = state.identity.scim_groups_for_user(&c.tenant_id, &user.id);
    input.ldap_groups_by_connection = state.identity.ldap_groups_for_login(&c.tenant_id, email);
    let ancestors = state.tenants.ancestors_of(&c.tenant_id);
    let mapped = apply_mapping(
        &state.identity,
        &state.rbac,
        super::MappingTarget {
            tenant_id: &c.tenant_id,
            tenant_ancestors: &ancestors,
            user_id: &user.id,
            source: BindingSource::Idp,
            now,
        },
        &input,
        || state.next_id().to_string(),
    );
    let roles: Vec<String> = match &mapped {
        Ok((o, _)) => o.grants.iter().map(|g| g.role.clone()).collect(),
        Err(e) => {
            tracing::warn!(error = %e, "role mapping failed during SSO");
            Vec::new()
        }
    };

    let sess_id = match next_id_or_500(state) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let idle = tenant.settings.idle_timeout_mins * 60;
    let abs = tenant.settings.absolute_timeout_mins * 60;
    let issued = match state.auth.issue_sso_session(
        &user.id,
        method,
        auth_time,
        &client_ip_from_headers(headers),
        &user_agent_from_headers(headers),
        idle,
        abs,
        sess_id,
        now,
    ) {
        Ok(s) => s,
        Err(_) => {
            audit_sso(
                state,
                headers,
                &c.tenant_id,
                &user.id,
                email,
                method,
                "admin.login.failure",
                AuditOutcome::Denied,
                None,
                Some(fail("account is disabled or expired")),
            )
            .await;
            return sso_fail();
        }
    };
    audit_sso(
        state,
        headers,
        &c.tenant_id,
        &user.id,
        &user.display_name,
        method,
        "admin.login.success",
        AuditOutcome::Success,
        Some(issued.summary.id.clone()),
        Some(json!({ "connection_id": c.id, "mapped_roles": roles })),
    )
    .await;
    let mut res = redirect("/dashboard");
    for cookie in [
        format_session_cookie(&issued.raw_session_token, abs),
        format_csrf_cookie(&issued.raw_csrf_token, abs),
        format!(
            "{SSO_BINDING_COOKIE}=; Path=/; Secure; HttpOnly; SameSite={}; Max-Age=0",
            if method == AuthMethod::Saml {
                "None"
            } else {
                "Lax"
            }
        ),
    ] {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            res.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    res
}

// ============================================================================
// SCIM 2.0
// ============================================================================

const SCIM_CT: &str = "application/scim+json";

fn scim_json(status: StatusCode, v: &Value) -> Response {
    let mut res = (status, v.to_string()).into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(SCIM_CT));
    if status.is_client_error() || status.is_server_error() {
        // SCIM errors use the RFC 7644 error schema, not problem documents.
        res.extensions_mut().insert(crate::http::ProtocolErrorBody);
    }
    res
}

fn scim_err(e: &scim::ScimError) -> Response {
    scim_json(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
        &e.body(),
    )
}

fn scim_status(status: u16, detail: &str) -> Response {
    scim_err(&scim::ScimError {
        status,
        scim_type: None,
        detail: detail.to_owned(),
    })
}

/// Base for SCIM resource links. The bearer token selects the connection,
/// so links address the real endpoint paths (no fragment, which a client
/// would never send).
fn scim_base(_c: &Connection) -> String {
    "/scim/v2".to_owned()
}

/// Authenticates a SCIM request by its per-connection bearer token.
fn scim_auth(state: &MgmtState, headers: &HeaderMap) -> Result<Connection, Box<Response>> {
    let ip = client_ip_from_headers(headers);
    if let Err(retry) = state
        .rate_limiter
        .check_and_record(&ip, "scim", 1200, state.now_secs())
    {
        let mut r = scim_status(429, "too many requests");
        if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return Err(Box::new(r));
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with("pscim_") && t.len() < 256);
    let unauthorized = || {
        let mut r = scim_status(401, "a valid SCIM bearer token is required");
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"palisade-scim\""),
        );
        r
    };
    let Some(token) = token else {
        return Err(Box::new(unauthorized()));
    };
    let c = state
        .identity
        .connection_for_scim_token(&sha256_hex(token))
        .filter(|c| matches!(c.kind, ConnectionKind::Scim(_)))
        .ok_or_else(unauthorized)?;
    let Some(tenant) = state.tenants.get(&c.tenant_id) else {
        return Err(Box::new(unauthorized()));
    };
    if !super::super::tenants::check_ip_access(&tenant.settings, &ip) {
        return Err(Box::new(scim_status(
            403,
            "source IP is blocked by tenant policy",
        )));
    }
    Ok(c)
}

#[allow(clippy::too_many_arguments)]
async fn scim_audit(
    state: &MgmtState,
    headers: &HeaderMap,
    c: &Connection,
    action: &str,
    target_type: &str,
    target_id: &str,
    display: &str,
    after: Option<Value>,
) -> Result<(), Box<Response>> {
    state
        .record_audit(NewAuditRecord {
            tenant_id: c.tenant_id.parse().unwrap_or(state.root_tenant_id),
            on_behalf_of_tenant: None,
            actor_id: format!("scim:{}", c.id),
            actor_kind: ActorKind::Scim,
            actor_display: c.name.clone(),
            auth_method: AuthMethod::Token,
            session_id: None,
            source_ip: client_ip_from_headers(headers),
            user_agent: user_agent_from_headers(headers),
            channel: AuditChannel::Scim,
            action: action.to_owned(),
            category: AuditCategory::User,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: target_type.to_owned(),
            target_id: target_id.to_owned(),
            target_display: display.to_owned(),
            before: None,
            after,
            reason: None,
            ticket_ref: None,
            request_id: request_id_from_headers(headers),
            correlation_id: None,
        })
        .await
        .map(|_| ())
        .map_err(|_| Box::new(scim_status(500, "audit persistence failed")))
}

async fn scim_spc(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    match scim_auth(&state, &headers) {
        Ok(c) => scim_json(
            StatusCode::OK,
            &scim::service_provider_config(&scim_base(&c)),
        ),
        Err(r) => *r,
    }
}

async fn scim_resource_types(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    match scim_auth(&state, &headers) {
        Ok(c) => scim_json(StatusCode::OK, &scim::resource_types(&scim_base(&c))),
        Err(r) => *r,
    }
}

async fn scim_schemas(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    match scim_auth(&state, &headers) {
        Ok(c) => scim_json(StatusCode::OK, &scim::schemas(&scim_base(&c))),
        Err(r) => *r,
    }
}

fn user_fields(
    state: &MgmtState,
    user_id: &str,
) -> Option<(scim::UserFields, super::ScimUserMeta, i64)> {
    let u = state.auth.get_user(user_id)?;
    let m = state.identity.scim_user_meta(user_id)?;
    Some((
        scim::UserFields {
            user_name: u.username.clone(),
            external_id: m.external_id.clone(),
            display_name: u.display_name.clone(),
            given_name: m.given_name.clone(),
            family_name: m.family_name.clone(),
            email: u.email.clone(),
            active: u.status == super::super::auth::AccountStatus::Active,
        },
        m,
        u.revision,
    ))
}

fn render_user(state: &MgmtState, c: &Connection, id: &str) -> Option<Value> {
    let (f, m, rev) = user_fields(state, id)?;
    (m.connection_id == c.id)
        .then(|| scim::user_resource(id, &f, m.created, m.modified, rev, &scim_base(c)))
}

fn paging(q: &BTreeMap<String, String>) -> (usize, usize) {
    let start = q
        .get("startIndex")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let count = q
        .get("count")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .min(scim::MAX_PAGE);
    (start, count)
}

async fn scim_list_users(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let q = parse_query_map(q.as_deref());
    let filter = match q.get("filter").map(|f| scim::parse_filter(f)).transpose() {
        Ok(f) => f,
        Err(e) => return scim_err(&e),
    };
    let mut items: Vec<(String, scim::UserFields)> = state
        .identity
        .scim_user_ids(&c.id)
        .into_iter()
        .filter_map(|id| user_fields(&state, &id).map(|(f, _, _)| (id, f)))
        .filter(|(id, f)| {
            filter.as_ref().is_none_or(|flt| {
                scim::eval_filter(flt, &|attr: &str| match attr {
                    "id" => vec![id.clone()],
                    "username" => vec![f.user_name.clone()],
                    "externalid" => f.external_id.clone().into_iter().collect(),
                    "displayname" => vec![f.display_name.clone()],
                    "emails.value" | "emails" => vec![f.email.clone()],
                    "active" => vec![f.active.to_string()],
                    "name.givenname" => f.given_name.clone().into_iter().collect(),
                    "name.familyname" => f.family_name.clone().into_iter().collect(),
                    _ => Vec::new(),
                })
            })
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let total = items.len();
    let (start, count) = paging(&q);
    let page: Vec<Value> = items
        .iter()
        .skip(start - 1)
        .take(count)
        .filter_map(|(id, _)| render_user(&state, &c, id))
        .collect();
    scim_json(StatusCode::OK, &scim::list_response(total, start, page))
}

async fn scim_get_user(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    render_user(&state, &c, &id).map_or_else(
        || scim_status(404, "user not found"),
        |v| scim_json(StatusCode::OK, &v),
    )
}

/// Writes `f` to the console account (create or update), deactivating
/// immediately revokes sessions, then recomputes SCIM-group role mapping.
async fn scim_store_user(
    state: &MgmtState,
    headers: &HeaderMap,
    c: &Connection,
    existing: Option<&str>,
    f: &scim::UserFields,
) -> Result<String, Box<Response>> {
    let now = state.now_secs();
    let new_id = next_id_or_500(state).map_err(|r| *r)?;
    let user = state
        .auth
        .upsert_directory_user(
            existing,
            new_id,
            &c.tenant_id,
            &f.user_name,
            &f.email,
            &f.display_name,
            f.active,
        )
        .map_err(|e| match e {
            super::super::auth::AuthError::DuplicateUser(_) => scim_err(&scim::ScimError {
                status: 409,
                scim_type: Some("uniqueness"),
                detail: "userName is already in use".to_owned(),
            }),
            _ => scim_status(400, "invalid user"),
        })?;
    if user.is_break_glass || user.is_instance_operator {
        return Err(Box::new(scim_status(
            403,
            "break-glass and operator accounts are not managed by SCIM",
        )));
    }
    let prev = state.identity.scim_user_meta(&user.id);
    state.identity.set_scim_user_meta(
        &user.id,
        super::ScimUserMeta {
            connection_id: c.id.clone(),
            external_id: f.external_id.clone(),
            given_name: f.given_name.clone(),
            family_name: f.family_name.clone(),
            created: prev.as_ref().map_or(now, |p| p.created),
            modified: now,
        },
    );
    if !f.active {
        // Personal access tokens in this tenant stop working with the account (#187).
        for pat in state.api_auth.list_pats(&user.id) {
            if pat.tenant_id == c.tenant_id {
                let _ = state.api_auth.revoke_pat(&user.id, &pat.id, now);
            }
        }
        let revoked = state
            .auth
            .set_user_active(&user.id, false, now)
            .unwrap_or(0);
        if revoked > 0 {
            scim_audit(
                state,
                headers,
                c,
                "admin.session.revoked",
                "user",
                &user.id,
                &user.username,
                Some(json!({ "reason": "scim_deactivated", "sessions": revoked })),
            )
            .await?;
        }
    }
    remap_scim_user(state, c, &user.id);
    Ok(user.id)
}

/// Recomputes a user's SCIM-owned bindings over every SCIM group they are in
/// (from any connection in the tenant), each fact labelled with its own
/// connection: connection-scoped rules match only their connection's
/// groups, and grants from other connections are kept.
fn remap_scim_user(state: &MgmtState, c: &Connection, user_id: &str) {
    let input = MappingInput {
        scim_groups_by_connection: state.identity.scim_groups_for_user(&c.tenant_id, user_id),
        ..MappingInput::default()
    };
    let ancestors = state.tenants.ancestors_of(&c.tenant_id);
    if let Err(e) = apply_mapping(
        &state.identity,
        &state.rbac,
        super::MappingTarget {
            tenant_id: &c.tenant_id,
            tenant_ancestors: &ancestors,
            user_id,
            source: BindingSource::Scim,
            now: state.now_secs(),
        },
        &input,
        || state.next_id().to_string(),
    ) {
        tracing::warn!(error = %e, "SCIM role mapping failed");
    }
}

fn scim_body(body: &Bytes) -> Result<Value, Box<Response>> {
    serde_json::from_slice(body).map_err(|_| {
        Box::new(scim_err(&scim::ScimError::bad(
            "invalidSyntax",
            "body is not valid JSON",
        )))
    })
}

async fn scim_create_user(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let v = match scim_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let f = match scim::UserFields::from_resource(&v) {
        Ok(f) => f,
        Err(e) => return scim_err(&e),
    };
    if state.auth.find_user(&c.tenant_id, &f.user_name).is_some() {
        return scim_err(&scim::ScimError {
            status: 409,
            scim_type: Some("uniqueness"),
            detail: "userName is already in use".to_owned(),
        });
    }
    let id = match scim_store_user(&state, &headers, &c, None, &f).await {
        Ok(id) => id,
        Err(r) => return *r,
    };
    if let Err(r) = scim_audit(
        &state,
        &headers,
        &c,
        "identity.scim.user.created",
        "user",
        &id,
        &f.user_name,
        None,
    )
    .await
    {
        return *r;
    }
    render_user(&state, &c, &id).map_or_else(
        || scim_status(500, "user vanished"),
        |v| scim_json(StatusCode::CREATED, &v),
    )
}

async fn scim_replace_user(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if render_user(&state, &c, &id).is_none() {
        return scim_status(404, "user not found");
    }
    let v = match scim_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let f = match scim::UserFields::from_resource(&v) {
        Ok(f) => f,
        Err(e) => return scim_err(&e),
    };
    if let Err(r) = scim_store_user(&state, &headers, &c, Some(&id), &f).await {
        return *r;
    }
    if let Err(r) = scim_audit(
        &state,
        &headers,
        &c,
        "identity.scim.user.updated",
        "user",
        &id,
        &f.user_name,
        Some(json!({ "active": f.active })),
    )
    .await
    {
        return *r;
    }
    render_user(&state, &c, &id).map_or_else(
        || scim_status(404, "user not found"),
        |v| scim_json(StatusCode::OK, &v),
    )
}

async fn scim_patch_user(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some((mut f, m, _)) = user_fields(&state, &id).filter(|(_, m, _)| m.connection_id == c.id)
    else {
        return scim_status(404, "user not found");
    };
    let _ = m;
    let v = match scim_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(e) = f.apply_patch(&v) {
        return scim_err(&e);
    }
    if let Err(r) = scim_store_user(&state, &headers, &c, Some(&id), &f).await {
        return *r;
    }
    if let Err(r) = scim_audit(
        &state,
        &headers,
        &c,
        "identity.scim.user.updated",
        "user",
        &id,
        &f.user_name,
        Some(json!({ "active": f.active })),
    )
    .await
    {
        return *r;
    }
    render_user(&state, &c, &id).map_or_else(
        || scim_status(404, "user not found"),
        |v| scim_json(StatusCode::OK, &v),
    )
}

async fn scim_delete_user(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some(user) = state.auth.get_user(&id) else {
        return scim_status(404, "user not found");
    };
    if user.tenant_id != c.tenant_id || render_user(&state, &c, &id).is_none() {
        return scim_status(404, "user not found");
    }
    if user.is_break_glass || user.is_instance_operator {
        return scim_status(403, "this account cannot be deleted through SCIM");
    }
    let now = state.now_secs();
    if !state.auth.delete_user(&id, now) {
        return scim_status(403, "this account cannot be deleted through SCIM");
    }
    for b in state.rbac.bindings_for_principal(&id) {
        if b.scope.tenant_id == c.tenant_id {
            state.rbac.revoke_binding(&b.id);
        }
    }
    state.identity.remove_scim_user(&id);
    for pat in state.api_auth.list_pats(&id) {
        if pat.tenant_id == c.tenant_id {
            let _ = state.api_auth.revoke_pat(&id, &pat.id, now);
        }
    }
    if let Err(r) = scim_audit(
        &state,
        &headers,
        &c,
        "identity.scim.user.deleted",
        "user",
        &id,
        &id,
        None,
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

fn is_scim_managed_member(state: &MgmtState, c: &Connection, user_id: &str) -> bool {
    let Some(u) = state.auth.get_user(user_id) else {
        return false;
    };
    if u.tenant_id != c.tenant_id || u.is_break_glass || u.is_instance_operator {
        return false;
    }
    state
        .identity
        .scim_user_meta(user_id)
        .is_some_and(|m| m.connection_id == c.id)
}

fn render_group(state: &MgmtState, c: &Connection, g: &super::ScimGroup) -> Value {
    scim::group_resource(
        g,
        &|uid: &str| {
            is_scim_managed_member(state, c, uid)
                .then(|| state.auth.get_user(uid).map(|u| u.display_name))
                .flatten()
        },
        &scim_base(c),
    )
}

fn group_from_resource(
    v: &Value,
) -> Result<(String, Option<String>, Vec<String>), scim::ScimError> {
    let name = scim::get_ci(v, "displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .ok_or_else(|| scim::ScimError::bad("invalidValue", "displayName is required"))?;
    let ext = scim::get_ci(v, "externalId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let members = match scim::get_ci(v, "members") {
        Some(m) => scim::member_ids(m)?,
        None => Vec::new(),
    };
    if members.len() > MAX_SCIM_GROUP_MEMBERS {
        return Err(scim::ScimError::bad("tooMany", "too many members"));
    }
    Ok((name.to_owned(), ext, members))
}

fn valid_members(
    state: &MgmtState,
    c: &Connection,
    ids: Vec<String>,
) -> Result<BTreeSet<String>, Box<Response>> {
    let mut out = BTreeSet::new();
    for id in ids {
        if !is_scim_managed_member(state, c, &id) {
            return Err(Box::new(scim_err(&scim::ScimError::bad(
                "invalidValue",
                "a member is not a SCIM-managed user in this connection",
            ))));
        }
        out.insert(id);
    }
    Ok(out)
}

async fn group_changed(
    state: &MgmtState,
    headers: &HeaderMap,
    c: &Connection,
    action: &str,
    g: &super::ScimGroup,
    affected: &BTreeSet<String>,
) -> Result<(), Box<Response>> {
    for uid in affected {
        remap_scim_user(state, c, uid);
    }
    scim_audit(
        state,
        headers,
        c,
        action,
        "scim_group",
        &g.id,
        &g.display_name,
        Some(json!({ "members": g.members.len() })),
    )
    .await
}

async fn scim_list_groups(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let q = parse_query_map(q.as_deref());
    let filter = match q.get("filter").map(|f| scim::parse_filter(f)).transpose() {
        Ok(f) => f,
        Err(e) => return scim_err(&e),
    };
    let mut items: Vec<super::ScimGroup> = state
        .identity
        .scim_groups(&c.id)
        .into_iter()
        .filter(|g| {
            filter.as_ref().is_none_or(|flt| {
                scim::eval_filter(flt, &|attr: &str| match attr {
                    "id" => vec![g.id.clone()],
                    "displayname" => vec![g.display_name.clone()],
                    "externalid" => g.external_id.clone().into_iter().collect(),
                    "members.value" | "members" => g.members.iter().cloned().collect(),
                    _ => Vec::new(),
                })
            })
        })
        .collect();
    items.sort_by(|a, b| a.id.cmp(&b.id));
    let total = items.len();
    let (start, count) = paging(&q);
    let page: Vec<Value> = items
        .iter()
        .skip(start - 1)
        .take(count)
        .map(|g| render_group(&state, &c, g))
        .collect();
    scim_json(StatusCode::OK, &scim::list_response(total, start, page))
}

async fn scim_get_group(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    state.identity.scim_group(&c.id, &id).map_or_else(
        || scim_status(404, "group not found"),
        |g| scim_json(StatusCode::OK, &render_group(&state, &c, &g)),
    )
}

async fn scim_create_group(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let v = match scim_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (name, ext, members) = match group_from_resource(&v) {
        Ok(x) => x,
        Err(e) => return scim_err(&e),
    };
    if state
        .identity
        .scim_groups(&c.id)
        .iter()
        .any(|g| g.display_name.eq_ignore_ascii_case(&name))
    {
        return scim_err(&scim::ScimError {
            status: 409,
            scim_type: Some("uniqueness"),
            detail: "displayName is already in use".to_owned(),
        });
    }
    let members = match valid_members(&state, &c, members) {
        Ok(m) => m,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(i) => i.to_string(),
        Err(r) => return *r,
    };
    let g = super::ScimGroup {
        id,
        tenant_id: c.tenant_id.clone(),
        connection_id: c.id.clone(),
        display_name: name,
        external_id: ext,
        members: members.clone(),
        version: 1,
    };
    state.identity.put_scim_group(g.clone());
    if let Err(r) = group_changed(
        &state,
        &headers,
        &c,
        "identity.scim.group.created",
        &g,
        &members,
    )
    .await
    {
        return *r;
    }
    scim_json(StatusCode::CREATED, &render_group(&state, &c, &g))
}

async fn scim_replace_group(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some(mut g) = state.identity.scim_group(&c.id, &id) else {
        return scim_status(404, "group not found");
    };
    let v = match scim_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (name, ext, members) = match group_from_resource(&v) {
        Ok(x) => x,
        Err(e) => return scim_err(&e),
    };
    let members = match valid_members(&state, &c, members) {
        Ok(m) => m,
        Err(r) => return *r,
    };
    if !g.display_name.eq_ignore_ascii_case(&name)
        && state
            .identity
            .scim_groups(&c.id)
            .iter()
            .any(|x| x.id != g.id && x.display_name.eq_ignore_ascii_case(&name))
    {
        return scim_err(&scim::ScimError {
            status: 409,
            scim_type: Some("uniqueness"),
            detail: "displayName is already in use".to_owned(),
        });
    }
    let read_version = g.version;
    let affected: BTreeSet<String> = g.members.union(&members).cloned().collect();
    g.display_name = name;
    g.external_id = ext;
    g.members = members;
    g.version += 1;
    if let Err(e) = state
        .identity
        .put_scim_group_if_version(g.clone(), read_version)
    {
        return match e {
            IdentityError::Conflict(m) => scim_err(&scim::ScimError {
                status: 409,
                scim_type: None,
                detail: m,
            }),
            _ => scim_status(404, "group not found"),
        };
    }
    if let Err(r) = group_changed(
        &state,
        &headers,
        &c,
        "identity.scim.group.updated",
        &g,
        &affected,
    )
    .await
    {
        return *r;
    }
    scim_json(StatusCode::OK, &render_group(&state, &c, &g))
}

async fn scim_patch_group(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some(mut g) = state.identity.scim_group(&c.id, &id) else {
        return scim_status(404, "group not found");
    };
    let v = match scim_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let ops = match scim::patch_ops(&v) {
        Ok(o) => o,
        Err(e) => return scim_err(&e),
    };
    let read_version = g.version;
    let before = g.members.clone();
    let before_name = g.display_name.clone();
    let members_of = |value: &Value| -> Result<BTreeSet<String>, Box<Response>> {
        let ids = scim::member_ids(value).map_err(|e| Box::new(scim_err(&e)))?;
        if ids.len() > MAX_SCIM_GROUP_MEMBERS {
            return Err(Box::new(scim_err(&scim::ScimError::bad(
                "tooMany",
                "too many members",
            ))));
        }
        valid_members(&state, &c, ids)
    };
    for (op, path, value) in ops {
        let path_l = path
            .as_deref()
            .map(|p| scim::strip_core_schema(&p.to_ascii_lowercase()).to_owned());
        match (op.as_str(), path_l.as_deref()) {
            ("add", Some("members")) => match members_of(&value) {
                Ok(m) => {
                    g.members.extend(m);
                    if g.members.len() > MAX_SCIM_GROUP_MEMBERS {
                        return scim_err(&scim::ScimError::bad("tooMany", "too many members"));
                    }
                }
                Err(r) => return *r,
            },
            ("replace", Some("members")) => match members_of(&value) {
                Ok(m) => {
                    if m.len() > MAX_SCIM_GROUP_MEMBERS {
                        return scim_err(&scim::ScimError::bad("tooMany", "too many members"));
                    }
                    g.members = m;
                }
                Err(r) => return *r,
            },
            ("remove", Some("members")) => {
                let ids = match scim::member_ids(&value) {
                    Ok(ids) => ids,
                    Err(e) => return scim_err(&e),
                };
                if ids.is_empty() {
                    g.members.clear();
                } else {
                    for i in ids {
                        g.members.remove(&i);
                    }
                }
            }
            ("remove", Some(_)) if path.as_deref().and_then(scim::member_path_id).is_some() => {
                if let Some(mid) = path.as_deref().and_then(scim::member_path_id) {
                    g.members.remove(&mid);
                }
            }
            ("replace" | "add", Some("displayname")) => match value.as_str() {
                Some(n) if !n.trim().is_empty() && n.len() <= 256 => {
                    g.display_name = n.trim().to_owned();
                }
                _ => {
                    return scim_err(&scim::ScimError::bad(
                        "invalidValue",
                        "displayName must be a string",
                    ));
                }
            },
            ("replace" | "add", Some("externalid")) => {
                g.external_id = value.as_str().map(str::to_owned);
            }
            ("replace", None) => {
                if let Some(n) = scim::get_ci(&value, "displayName") {
                    match n.as_str() {
                        Some(n) if !n.trim().is_empty() && n.len() <= 256 => {
                            g.display_name = n.trim().to_owned();
                        }
                        _ => {
                            return scim_err(&scim::ScimError::bad(
                                "invalidValue",
                                "displayName must be a string",
                            ));
                        }
                    }
                }
                if let Some(m) = scim::get_ci(&value, "members") {
                    match members_of(m) {
                        Ok(m) => g.members = m,
                        Err(r) => return *r,
                    }
                }
            }
            _ => {
                return scim_err(&scim::ScimError::bad(
                    "invalidPath",
                    "unsupported group PATCH operation",
                ));
            }
        }
    }
    if g.display_name != before_name
        && state
            .identity
            .scim_groups(&c.id)
            .iter()
            .any(|x| x.id != g.id && x.display_name.eq_ignore_ascii_case(&g.display_name))
    {
        return scim_err(&scim::ScimError {
            status: 409,
            scim_type: Some("uniqueness"),
            detail: "displayName is already in use".to_owned(),
        });
    }
    g.version += 1;
    // A rename changes what name-based rules match, so every member (kept,
    // added or removed) is remapped; otherwise only changed members are.
    let affected: BTreeSet<String> = if g.display_name == before_name {
        before.symmetric_difference(&g.members).cloned().collect()
    } else {
        before.union(&g.members).cloned().collect()
    };
    // Optimistic concurrency: the write succeeds only if nobody changed the
    // group since it was read, so concurrent PATCHes never lose updates.
    if let Err(e) = state
        .identity
        .put_scim_group_if_version(g.clone(), read_version)
    {
        return match e {
            IdentityError::Conflict(m) => scim_err(&scim::ScimError {
                status: 409,
                scim_type: None,
                detail: m,
            }),
            _ => scim_status(404, "group not found"),
        };
    }
    if let Err(r) = group_changed(
        &state,
        &headers,
        &c,
        "identity.scim.group.updated",
        &g,
        &affected,
    )
    .await
    {
        return *r;
    }
    scim_json(StatusCode::OK, &render_group(&state, &c, &g))
}

async fn scim_delete_group(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let c = match scim_auth(&state, &headers) {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let Some(g) = state.identity.delete_scim_group(&c.id, &id) else {
        return scim_status(404, "group not found");
    };
    if let Err(r) = group_changed(
        &state,
        &headers,
        &c,
        "identity.scim.group.deleted",
        &g,
        &g.members,
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests;
