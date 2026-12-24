//! Enrolment codes, and what an administrator does to enrolled computers.

use std::collections::BTreeSet;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::types::Uuid;

use super::FleetLink;
use crate::db::{DbError, TenantTx};
use crate::enrol::{CodeRecord, IpNet, PgEnrolStore};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use crate::mgmt::auth::Principal;
use crate::mgmt::groups::ManagedComputer;
use crate::mgmt::persist::change_tx;
use crate::mgmt::pql::{self, PqlDomain, PqlExecResult};
use crate::mgmt::rbac::ResourceRef;
use crate::mgmt::routes::{
    audit_action, authenticate_request_context, authorize_object_request, authorize_request,
    decode_json_body, forbidden_missing_perm, parse_query_map, perm, pql_err_response,
    principal_can_on_resource, problem_resp,
};

/// The longest an enrolment code can be valid.
const MAX_CODE_HOURS: u32 = 24 * 365;
/// The most computers moved at once.
const MAX_MOVE: usize = 1000;
/// How long a check-in request stays valid for the agent.
const CHECKIN_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// The routes, which `ROUTE_SPECS` describes.
pub fn router() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/enrolment-codes",
            get(codes_list).post(codes_create),
        )
        .route("/api/v1/enrolment-codes/{hash}", delete(codes_revoke))
        .route("/api/v1/computers", get(computers_list))
        .route("/api/v1/computers/move", post(computers_move))
        .route("/api/v1/computers/{id}", get(computers_get))
        .route("/api/v1/computers/{id}/check-in", post(computers_checkin))
        .route(
            "/api/v1/computers/{id}/quarantine",
            post(computers_quarantine),
        )
        .route("/api/v1/computers/{id}/retire", post(computers_retire))
        .route(
            "/api/v1/computers/{id}/unlock-token",
            post(computers_unlock_token),
        )
}

fn unavailable(e: &DbError) -> Response {
    tracing::error!(error = %e, "the enrolment tables are unavailable");
    problem_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "Unavailable",
        "The enrolment data cannot be read or saved right now. Nothing was changed.",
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

fn not_found(what: &str) -> Response {
    problem_resp(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not found",
        format!("{what} not found"),
    )
}

/// The connection to enrolled devices, or the answer when there is none.
fn link(state: &MgmtState) -> Result<&FleetLink, Box<Response>> {
    state.fleet.get().map(AsRef::as_ref).ok_or_else(|| {
        Box::new(problem_resp(
            StatusCode::CONFLICT,
            "enrolment-not-configured",
            "Enrolment is not configured",
            "This server has no [enrol] section or no [database] section, so computers cannot enrol.",
        ))
    })
}

fn tenant_of(principal: &Principal) -> Result<TenantId, Box<Response>> {
    principal
        .acting_tenant
        .parse()
        .map(TenantId)
        .map_err(|_| Box::new(invalid("the acting tenant's ID is not a UUIDv7")))
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

/// The group a request body names, to authorise it before anything else is
/// said about the body.
fn group_in(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| Some(v.get("group_id")?.as_str()?.to_owned()))
        .unwrap_or_default()
}

fn group_ref(tenant: &str, group: &str) -> ResourceRef {
    ResourceRef {
        tenant_id: tenant.to_owned(),
        group_id: Some(group.to_owned()),
        ..ResourceRef::default()
    }
}

// ============================================================================
// Enrolment codes
// ============================================================================

/// An enrolment code as the console lists it.
#[derive(Debug, Clone, Serialize)]
pub struct EnrolmentCode {
    /// Identifies the code. The code cannot be worked out from it.
    pub hash: String,
    /// The group that computers join.
    pub group_id: String,
    /// When it expires, as RFC 3339 UTC.
    pub expires_at: Option<String>,
    /// How many computers may use it.
    pub max_uses: Option<u32>,
    /// How many have.
    pub uses: u32,
    /// `active`, `expired`, `used_up` or `revoked`.
    pub status: &'static str,
    /// Networks that may enrol. Empty means any.
    pub allowed_sources: Vec<String>,
    /// Whether the computer's key must be in hardware.
    pub require_hardware_key: bool,
}

/// A tenant's enrolment codes, newest expiry first.
pub(crate) async fn codes(
    link: &FleetLink,
    tenant: TenantId,
) -> Result<Vec<EnrolmentCode>, DbError> {
    let Some(pg) = link.service.postgres() else {
        return Ok(Vec::new());
    };
    let now = link.service.now();
    let mut codes: Vec<EnrolmentCode> = pg
        .codes(tenant)
        .await?
        .into_iter()
        .map(|entry| {
            let r = entry.record;
            EnrolmentCode {
                hash: entry.hash.to_string(),
                group_id: r.group.to_string(),
                status: if r.revoked {
                    "revoked"
                } else if r.expires_at.is_some_and(|e| e <= now) {
                    "expired"
                } else if r.max_uses.is_some_and(|m| r.uses >= m) {
                    "used_up"
                } else {
                    "active"
                },
                expires_at: r.expires_at.map(|t| t.to_string()),
                max_uses: r.max_uses,
                uses: r.uses,
                allowed_sources: r.allowed_sources.iter().map(ToString::to_string).collect(),
                require_hardware_key: r.require_hardware_key,
            }
        })
        .collect();
    codes.sort_by(|a, b| {
        (a.status != "active", &b.expires_at, &a.hash).cmp(&(
            b.status != "active",
            &a.expires_at,
            &b.hash,
        ))
    });
    Ok(codes)
}

async fn codes_list(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("group.manage_enrolment_key"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let (link, tenant) = match (link(&state), tenant_of(&principal)) {
        (Ok(l), Ok(t)) => (l, t),
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    match codes(link, tenant).await {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(e) => unavailable(&e),
    }
}

const fn default_hours() -> u32 {
    24
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCode {
    group_id: String,
    #[serde(default = "default_hours")]
    expires_in_hours: u32,
    #[serde(default)]
    max_uses: Option<u32>,
    #[serde(default)]
    allowed_sources: Vec<String>,
    #[serde(default)]
    require_hardware_key: bool,
}

async fn codes_create(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("group.manage_enrolment_key"),
        |tenant| group_ref(tenant, &group_in(&body)),
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: CreateCode = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (link, tenant) = match (link(&state), tenant_of(&principal)) {
        (Ok(l), Ok(t)) => (l, t),
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    let Some(group) = state
        .groups
        .get_group(&principal.acting_tenant, &req.group_id)
    else {
        return not_found("group");
    };
    if group.staging_only {
        return invalid("computers cannot join the Staging group");
    }
    if req.expires_in_hours == 0 || req.expires_in_hours > MAX_CODE_HOURS {
        return invalid(format!(
            "expires_in_hours must be from 1 to {MAX_CODE_HOURS}"
        ));
    }
    if req.max_uses == Some(0) {
        return invalid("max_uses must be at least 1");
    }
    let mut allowed_sources = Vec::new();
    for source in &req.allowed_sources {
        match source.trim().parse::<IpNet>() {
            Ok(net) => allowed_sources.push(net),
            Err(e) => return invalid(format!("allowed_sources: {e}")),
        }
    }
    let Ok(group_id) = group.id.parse::<Uuid7>() else {
        return invalid("the group's ID is not a UUIDv7");
    };
    let expires_at = Timestamp::from_unix_micros(
        link.service
            .now()
            .unix_micros()
            .saturating_add(i64::from(req.expires_in_hours) * 3_600_000_000),
    );
    let (code, hash) = match link.service.new_code() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = e, "cannot make an enrolment code");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let record = CodeRecord {
        tenant,
        group: group_id,
        expires_at,
        max_uses: req.max_uses,
        uses: 0,
        revoked: false,
        allowed_sources,
        require_hardware_key: req.require_hardware_key,
        permit_replace: false,
    };
    let saved = async {
        let mut change = change_tx().await?;
        PgEnrolStore::add_code_in(change.tx()?, hash, &record).await
    }
    .await;
    if let Err(e) = saved {
        return unavailable(&e);
    }
    audit_action(
        &state,
        &principal,
        &headers,
        "enrolment_code.create",
        AuditCategory::Group,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "enrolment_code",
        &hash.to_string(),
        &group.name,
        None,
        Some(json!({
            "group_id": group.id, "expires_at": expires_at, "max_uses": req.max_uses,
            "allowed_sources": req.allowed_sources,
            "require_hardware_key": req.require_hardware_key,
        })),
        None,
        None,
    )
    .await;
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "code": code.expose(),
            "hash": hash,
            "group_id": group.id,
            "group_name": group.name,
            "expires_at": expires_at,
            "max_uses": req.max_uses,
            "server_url": link.server_url(),
            "ca_pin": link.ca_pin(),
        })),
    )
        .into_response()
}

/// The group that the code with `hash` lets computers join.
async fn code_group(
    state: &MgmtState,
    tenant: &str,
    hash: &str,
) -> Result<Option<String>, DbError> {
    let (Some(link), Ok(tenant)) = (state.fleet.get(), tenant.parse()) else {
        return Ok(None);
    };
    let codes = codes(link, TenantId(tenant)).await?;
    Ok(codes
        .into_iter()
        .find(|c| c.hash == hash)
        .map(|c| c.group_id))
}

async fn codes_revoke(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> Response {
    // Whoever manages one group's codes can revoke those, so the code's group
    // is needed to decide.
    let group = match authenticate_request_context(&state, &headers, &Method::DELETE) {
        Ok(ctx) => match code_group(&state, &ctx.principal.acting_tenant, &hash).await {
            Ok(group) => group.unwrap_or_default(),
            Err(e) => return unavailable(&e),
        },
        Err(r) => return *r,
    };
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::DELETE,
        perm("group.manage_enrolment_key"),
        |tenant| group_ref(tenant, &group),
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let tenant = match (link(&state), tenant_of(&principal)) {
        (Ok(_), Ok(t)) => t,
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    let Ok(parsed) = hash.parse::<Sha256Hex>() else {
        return not_found("enrolment code");
    };
    let revoked = async {
        let mut change = change_tx().await?;
        PgEnrolStore::revoke_code_in(change.tx()?, tenant, &parsed).await
    }
    .await;
    match revoked {
        Ok(true) => {}
        Ok(false) => return not_found("enrolment code"),
        Err(e) => return unavailable(&e),
    }
    audit_action(
        &state,
        &principal,
        &headers,
        "enrolment_code.revoke",
        AuditCategory::Group,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "enrolment_code",
        &hash,
        &hash,
        None,
        None,
        None,
        None,
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// Computers
// ============================================================================

async fn computers_list(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("computer.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw.as_deref());
    let query = match pql::parse_and_validate(
        q.get("q").map_or("", String::as_str),
        PqlDomain::Computer,
        &principal.permissions,
    ) {
        Ok(query) => query,
        Err(e) => return pql_err_response(e),
    };
    let mut computers = state.groups.list_computers(&principal.acting_tenant);
    computers.sort_by(|a, b| (&a.hostname, &a.id).cmp(&(&b.hostname, &b.id)));
    let records: Vec<Map<String, Value>> = computers
        .iter()
        .map(|c| {
            let mut m = c.to_pql_map();
            m.insert("_id".to_owned(), json!(c.id));
            m
        })
        .collect();
    match pql::execute_in_memory(&query, &records, state.now_secs()) {
        PqlExecResult::Records(rows) => {
            let ids: Vec<&str> = rows
                .iter()
                .filter_map(|r| r.get("_id").and_then(Value::as_str))
                .collect();
            let by_id: std::collections::HashMap<&str, &ManagedComputer> =
                computers.iter().map(|c| (c.id.as_str(), c)).collect();
            let items: Vec<&ManagedComputer> =
                ids.iter().filter_map(|id| by_id.get(id).copied()).collect();
            Json(json!({ "total": items.len(), "items": items })).into_response()
        }
        PqlExecResult::Stats { field, buckets } => {
            Json(json!({ "stats_field": field, "stats": buckets })).into_response()
        }
    }
}

async fn computers_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm("computer.view_details"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.groups.get_computer(&principal.acting_tenant, &id) {
        Some(c) => Json(c).into_response(),
        None => not_found("computer"),
    }
}

/// Puts devices into `group`. Their policy follows in the same change.
pub(crate) async fn place(
    tx: &mut TenantTx,
    tenant: TenantId,
    devices: &[Uuid],
    group: Uuid7,
    placement: &str,
    locked: Option<bool>,
) -> Result<u64, DbError> {
    let placement: String = placement.chars().take(200).collect();
    let done = sqlx::query(
        "UPDATE palisade.device SET group_id = $3, placement = $4,
             placement_locked = COALESCE($5, placement_locked)
         WHERE tenant_id = $1 AND id = ANY ($2) AND NOT revoked",
    )
    .bind(uuid(tenant.0))
    .bind(devices)
    .bind(uuid(group))
    .bind(placement)
    .bind(locked)
    .execute(tx.conn())
    .await?;
    Ok(done.rows_affected())
}

/// Moves a group's enrolled computers to the tenant's Default group, before
/// the group is deleted.
pub(crate) async fn empty_group(
    state: &MgmtState,
    tenant: &str,
    group: &str,
) -> Result<(), DbError> {
    let Some(link) = state.fleet.get() else {
        return Ok(());
    };
    let default = state
        .groups
        .list_groups(tenant)
        .into_iter()
        .find(|g| g.built_in && g.name == "Default")
        .and_then(|g| g.id.parse::<Uuid7>().ok());
    let (Ok(tenant), Some(default)) = (tenant.parse().map(TenantId), default) else {
        return Err(DbError("the tenant has no Default group".to_owned()));
    };
    let devices: Vec<Uuid> = state
        .groups
        .list_computers(&tenant.0.to_string())
        .into_iter()
        .filter(|c| c.device.is_some() && c.primary_group_id == group)
        .filter_map(|c| c.id.parse().ok())
        .collect();
    if devices.is_empty() {
        return Ok(());
    }
    let mut change = change_tx().await?;
    let tx = change.tx()?;
    place(tx, tenant, &devices, default, "its group was deleted", None).await?;
    let computers = super::computers::read(tx, &link.service, link.service.now()).await?;
    state.groups.set_enrolled(computers);
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveComputers {
    computer_ids: Vec<String>,
    group_id: String,
    /// Keep assignment rules from moving them again.
    #[serde(default)]
    lock: Option<bool>,
}

async fn computers_move(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_object_request(
        &state,
        &headers,
        &Method::POST,
        perm("computer.move_group"),
        |tenant| group_ref(tenant, &group_in(&body)),
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: MoveComputers = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let tenant = match (link(&state), tenant_of(&principal)) {
        (Ok(_), Ok(t)) => t,
        (Err(r), _) | (_, Err(r)) => return *r,
    };
    if req.computer_ids.is_empty() || req.computer_ids.len() > MAX_MOVE {
        return invalid(format!("computer_ids must hold 1 to {MAX_MOVE} IDs"));
    }
    let Some(group) = state
        .groups
        .get_group(&principal.acting_tenant, &req.group_id)
    else {
        return not_found("group");
    };
    if group.staging_only {
        return invalid("the Staging group cannot hold computers");
    }
    // Moving a computer takes it away from its group too.
    let sources: BTreeSet<String> = req
        .computer_ids
        .iter()
        .filter_map(|id| state.groups.get_computer(&principal.acting_tenant, id))
        .map(|c| c.primary_group_id)
        .collect();
    let may_take_from = |group: &String| {
        principal_can_on_resource(
            &state,
            &principal,
            "computer.move_group",
            &group_ref(&principal.acting_tenant, group),
            state.now_secs(),
        )
    };
    if !sources.iter().all(may_take_from) {
        return forbidden_missing_perm("computer.move_group");
    }
    let mut devices = Vec::new();
    let mut before = Vec::new();
    for id in &req.computer_ids {
        let Some(c) = state
            .groups
            .get_computer(&principal.acting_tenant, id)
            .filter(|c| c.device.is_some())
        else {
            return not_found(&format!("computer '{id}'"));
        };
        if let Ok(id) = c.id.parse::<Uuid>() {
            devices.push(id);
        }
        before.push(
            json!({ "computer_id": c.id, "hostname": c.hostname, "group_id": c.primary_group_id }),
        );
    }
    let Ok(group_id) = group.id.parse::<Uuid7>() else {
        return invalid("the group's ID is not a UUIDv7");
    };
    let moved = async {
        let mut change = change_tx().await?;
        place(
            change.tx()?,
            tenant,
            &devices,
            group_id,
            &format!("moved by {}", principal.display_name),
            req.lock,
        )
        .await
    }
    .await;
    let moved = match moved {
        Ok(n) => n,
        Err(e) => return unavailable(&e),
    };
    audit_action(
        &state,
        &principal,
        &headers,
        "computer.move_group",
        AuditCategory::Group,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "computer_group",
        &group.id,
        &group.name,
        Some(json!(before)),
        Some(json!({ "group_id": group.id, "moved": moved })),
        None,
        None,
    )
    .await;
    Json(json!({ "moved": moved, "group_id": group.id })).into_response()
}

/// An enrolled computer the caller may act on.
async fn target(
    state: &MgmtState,
    headers: &HeaderMap,
    permission: &'static str,
    id: &str,
) -> Result<(Principal, TenantId, HostId, ManagedComputer), Box<Response>> {
    let principal =
        authorize_object_request(state, headers, &Method::POST, perm(permission), |tenant| {
            let group = state
                .groups
                .get_computer(tenant, id)
                .map(|c| c.primary_group_id);
            ResourceRef {
                tenant_id: tenant.to_owned(),
                group_id: group,
                ..ResourceRef::default()
            }
        })
        .await?;
    link(state)?;
    let tenant = tenant_of(&principal)?;
    let computer = state
        .groups
        .get_computer(&principal.acting_tenant, id)
        .filter(|c| c.device.is_some())
        .ok_or_else(|| Box::new(not_found("computer")))?;
    let device = id
        .parse()
        .map(HostId)
        .map_err(|_| Box::new(not_found("computer")))?;
    Ok((principal, tenant, device, computer))
}

async fn computers_checkin(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (principal, tenant, device, computer) =
        match target(&state, &headers, "computer.force_checkin", &id).await {
            Ok(t) => t,
            Err(r) => return *r,
        };
    let link = match link(&state) {
        Ok(l) => l,
        Err(r) => return *r,
    };
    let queued = link
        .service
        .queue_signed_command(
            tenant,
            device,
            palisade_proto::comms::commands::CommandAction::ForceCheckIn,
            CHECKIN_TTL,
        )
        .await;
    let command = match queued {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "cannot queue a check-in request");
            return problem_resp(
                StatusCode::CONFLICT,
                "not-queued",
                "Check-in not requested",
                "The request could not be signed and queued.",
            );
        }
    };
    audit_action(
        &state,
        &principal,
        &headers,
        "computer.force_checkin",
        AuditCategory::Group,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "computer",
        &id,
        &computer.hostname,
        None,
        Some(json!({ "command_id": command })),
        None,
        None,
    )
    .await;
    (
        StatusCode::ACCEPTED,
        Json(json!({ "computer_id": id, "command_id": command })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Quarantine {
    quarantined: bool,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retire {
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnlockToken {
    /// Names from [`palisade_proto::pki::unlock::Operation::label`].
    operations: Vec<String>,
    reason: String,
    #[serde(default)]
    ticket_ref: Option<String>,
    #[serde(default)]
    valid_minutes: Option<u32>,
}

/// Signs a single-use token that lets an administrator of the computer stop,
/// upgrade or remove its agent.
async fn computers_unlock_token(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    use crate::unlock::{IssueOutcome, IssueTokenRequest, UnlockError};
    use palisade_proto::pki::unlock::{Operation, Operations};

    let (principal, tenant, device, computer) =
        match target(&state, &headers, "computer.uninstall_token", &id).await {
            Ok(t) => t,
            Err(r) => return *r,
        };
    let req: UnlockToken = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let ops: Option<Vec<_>> = req
        .operations
        .iter()
        .map(|label| Operation::from_label(label))
        .collect();
    let Some(ops) = ops.and_then(|ops| Operations::new(&ops)) else {
        return invalid("operations must name at least one of: stop, uninstall, downgrade");
    };
    let person = state.api_auth.person_behind(&principal.id);
    let Some(issuer) = crate::unlock::person_id(tenant, &person) else {
        return invalid("an unlock token needs a person who issues it");
    };
    let Some(unlock) = state.fleet.get().and_then(|l| l.service.unlock()) else {
        return problem_resp(
            StatusCode::CONFLICT,
            "unlock-not-configured",
            "Unlock tokens are not configured",
            "This server has no enrol.unlock_key_file, so it cannot sign unlock tokens.",
        );
    };
    let issued = unlock
        .issue_token(IssueTokenRequest {
            tenant,
            device,
            issuer,
            ops,
            reason: req.reason.clone(),
            ticket: req.ticket_ref.clone(),
            lifetime_secs: req.valid_minutes.map(|m| u64::from(m) * 60),
            single_use: true,
        })
        .await;
    let issued = match issued {
        Ok(IssueOutcome::Issued(t)) => t,
        Ok(IssueOutcome::PendingApproval(_)) => {
            return problem_resp(
                StatusCode::CONFLICT,
                "approval-needed",
                "Approval needed",
                "A second administrator has to approve this token.",
            );
        }
        Err(e @ (UnlockError::InvalidRequest(_) | UnlockError::TicketRequired)) => {
            return invalid(e.to_string());
        }
        Err(e) => return unavailable(&DbError(e.to_string())),
    };
    audit_action(
        &state,
        &principal,
        &headers,
        "computer.uninstall_token",
        AuditCategory::Group,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "computer",
        &id,
        &computer.hostname,
        None,
        Some(json!({
            "token_id": issued.record.id.to_string(),
            "operations": req.operations,
            "expires_at": issued.record.expires.to_string(),
        })),
        Some(req.reason),
        req.ticket_ref,
    )
    .await;
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "id": issued.record.id.to_string(),
            "token": issued.token.expose(),
            "expires_at": issued.record.expires.to_string(),
        })),
    )
        .into_response()
}

async fn computers_quarantine(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let (principal, tenant, device, computer) =
        match target(&state, &headers, "computer.set_mode", &id).await {
            Ok(t) => t,
            Err(r) => return *r,
        };
    let req: Quarantine = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if req.reason.trim().is_empty() {
        return invalid("a reason is required");
    }
    let saved = async {
        let mut change = change_tx().await?;
        sqlx::query(
            "UPDATE palisade.device SET quarantined = $3
             WHERE tenant_id = $1 AND id = $2 AND NOT revoked",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(device.0))
        .bind(req.quarantined)
        .execute(change.tx()?.conn())
        .await?;
        Ok::<_, DbError>(())
    }
    .await;
    if let Err(e) = saved {
        return unavailable(&e);
    }
    audit_action(
        &state,
        &principal,
        &headers,
        if req.quarantined {
            "computer.quarantine"
        } else {
            "computer.release"
        },
        AuditCategory::Group,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "computer",
        &id,
        &computer.hostname,
        None,
        Some(json!({ "quarantined": req.quarantined })),
        Some(req.reason),
        None,
    )
    .await;
    Json(json!({ "computer_id": id, "quarantined": req.quarantined })).into_response()
}

async fn computers_retire(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let (principal, tenant, device, computer) =
        match target(&state, &headers, "computer.archive", &id).await {
            Ok(t) => t,
            Err(r) => return *r,
        };
    let req: Retire = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if req.reason.trim().is_empty() {
        return invalid("a reason is required");
    }
    let now = match link(&state) {
        Ok(l) => l.service.now(),
        Err(r) => return *r,
    };
    let revoked = async {
        let mut change = change_tx().await?;
        PgEnrolStore::revoke_device_in(change.tx()?, tenant, device, now).await
    }
    .await;
    match revoked {
        Ok(true) => {}
        Ok(false) => return not_found("computer"),
        Err(e) => return unavailable(&e),
    }
    audit_action(
        &state,
        &principal,
        &headers,
        "computer.retire",
        AuditCategory::Group,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "computer",
        &id,
        &computer.hostname,
        serde_json::to_value(&computer).ok(),
        None,
        Some(req.reason),
        None,
    )
    .await;
    Json(json!({ "computer_id": id, "status": "retired" })).into_response()
}
