//! Authenticated operator routes for enrolment codes, device lifecycle
//! management (revoke, quarantine, stale cleanup) and revocation list
//! inspection (#223).

#![forbid(unsafe_code)]

use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use palisade_proto::comms::{KeyProtection, code};
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::DeviceStore;
use super::EnrolService;
use super::store::{CodeRecord, DeviceRecord, DeviceStatus, IpNet};
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};

/// Scope required to list registration codes.
pub const SCOPE_ENROL_READ: &str = "enrol:read";
/// Scope required to create or revoke registration codes.
pub const SCOPE_ENROL_WRITE: &str = "enrol:write";
/// Scope required to list enrolled devices and read the revocation list.
pub const SCOPE_DEVICES_READ: &str = "devices:read";
/// Scope required to revoke, quarantine, unquarantine or sweep stale devices.
pub const SCOPE_DEVICES_WRITE: &str = "devices:write";

type AdminState = (Arc<EnrolService>, Arc<dyn TokenStore>);

/// Mounts the authenticated operator enrolment and device-lifecycle routes.
pub(super) fn routes(service: Arc<EnrolService>, tokens: Arc<dyn TokenStore>) -> Router {
    let policy = if service.policy_db.get().is_some() {
        Router::new().route(
            "/api/v1/groups/{group}/policy/enforce",
            post(super::publication::publish),
        )
    } else {
        Router::new()
    };
    let routes = if matches!(&service.store, DeviceStore::Postgres(_)) {
        policy
            .route(
                "/api/v1/groups/{group}/readiness/replay",
                get(super::readiness::collect),
            )
            .route(
                "/api/v1/groups/{group}/readiness/reports",
                post(super::readiness::collect),
            )
    } else {
        policy
    };
    routes
        .route("/api/v1/enrol/codes", post(create_code).get(list_codes))
        .route("/api/v1/enrol/codes/{hash}", delete(revoke_code))
        .route("/api/v1/devices", get(list_devices))
        .route("/api/v1/devices/cleanup-stale", post(cleanup_stale))
        .route("/api/v1/devices/{id}/revoke", post(revoke_device))
        .route("/api/v1/devices/{id}/quarantine", post(quarantine_device))
        .route(
            "/api/v1/devices/{id}/unquarantine",
            post(unquarantine_device),
        )
        .route("/api/v1/revocations", get(list_revocations))
        .with_state((service, tokens))
}

struct AuthFailure(StatusCode, &'static str);

impl IntoResponse for AuthFailure {
    fn into_response(self) -> Response {
        Problem::for_status(self.0)
            .with_detail(self.1)
            .into_response()
    }
}

fn authenticate(
    headers: &HeaderMap,
    tokens: &Arc<dyn TokenStore>,
    service: &EnrolService,
    required_scope: &str,
) -> Result<VerifiedToken, AuthFailure> {
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(AuthFailure(
            StatusCode::UNAUTHORIZED,
            "missing authorization header",
        ));
    };
    match tokens.verify_authorization_header(auth, Some(required_scope), service.clock.now()) {
        Ok(verified) => Ok(verified),
        Err(VerifyRejection::MissingScope) => Err(AuthFailure(
            StatusCode::FORBIDDEN,
            "operator token lacks required scope",
        )),
        Err(_) => Err(AuthFailure(
            StatusCode::UNAUTHORIZED,
            "invalid or expired operator token",
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCodeRequest {
    group: Uuid7,
    #[serde(default)]
    expires_at: Option<Timestamp>,
    #[serde(default)]
    max_uses: Option<u32>,
    #[serde(default)]
    allowed_sources: Vec<String>,
    #[serde(default)]
    require_hardware_key: bool,
    #[serde(default)]
    permit_replace: bool,
}

#[derive(Debug, Serialize)]
struct CreatedCodeResponse {
    code: String,
    hash: Sha256Hex,
    group: Uuid7,
    expires_at: Option<Timestamp>,
    max_uses: Option<u32>,
    uses: u32,
    revoked: bool,
    allowed_sources: Vec<String>,
    require_hardware_key: bool,
    permit_replace: bool,
}

#[derive(Debug, Serialize)]
struct CodeSummary {
    hash: Sha256Hex,
    group: Uuid7,
    expires_at: Option<Timestamp>,
    max_uses: Option<u32>,
    uses: u32,
    revoked: bool,
    active: bool,
    allowed_sources: Vec<String>,
    require_hardware_key: bool,
    permit_replace: bool,
}

#[derive(Debug, Serialize)]
struct ListCodesResponse {
    codes: Vec<CodeSummary>,
    has_active_codes: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct DeviceView {
    device_id: HostId,
    group_id: Uuid7,
    hostname: String,
    key_protection: KeyProtection,
    status: DeviceStatus,
    quarantined: bool,
    duplicate_suspected: bool,
    revoked: bool,
    vdi_clone: bool,
    enrolled_at: Timestamp,
    last_seen: Option<Timestamp>,
    cert_expires_at: Option<Timestamp>,
    stale_at: Option<Timestamp>,
    replaced_by: Option<HostId>,
}

impl From<DeviceRecord> for DeviceView {
    fn from(d: DeviceRecord) -> Self {
        let status = d.status();
        Self {
            device_id: d.device,
            group_id: d.group,
            hostname: d.hostname,
            key_protection: d.key_protection,
            status,
            quarantined: d.quarantined,
            duplicate_suspected: d.duplicate_suspected,
            revoked: d.revoked,
            vdi_clone: d.vdi_clone,
            enrolled_at: d.enrolled_at,
            last_seen: d.last_seen,
            cert_expires_at: d.cert_expires_at,
            stale_at: d.stale_at,
            replaced_by: d.replaced_by,
        }
    }
}

#[derive(Debug, Serialize)]
struct ListDevicesResponse {
    devices: Vec<DeviceView>,
}

async fn create_code(
    State((service, tokens)): State<AdminState>,
    headers: HeaderMap,
    Json(req): Json<CreateCodeRequest>,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_ENROL_WRITE) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    let mut allowed_sources = Vec::with_capacity(req.allowed_sources.len());
    for raw in &req.allowed_sources {
        match IpNet::from_str(raw) {
            Ok(net) => allowed_sources.push(net),
            Err(e) => {
                return Problem::for_status(StatusCode::BAD_REQUEST)
                    .with_detail(format!("invalid allowed_sources entry: {e}"))
                    .into_response();
            }
        }
    }
    let generated = match code::generate(code::DEFAULT_LEN) {
        Ok(c) => c,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let hash = service.pepper.hash(&generated);
    let record = CodeRecord {
        tenant: caller.tenant,
        group: req.group,
        expires_at: req.expires_at,
        max_uses: req.max_uses,
        uses: 0,
        revoked: false,
        allowed_sources: allowed_sources.clone(),
        require_hardware_key: req.require_hardware_key,
        permit_replace: req.permit_replace,
    };
    match &service.store {
        DeviceStore::Postgres(pg) => store_result!(pg.add_code(hash, &record).await),
        DeviceStore::Local(store) => store.register_code(hash, record),
    };
    tracing::info!(
        event = "enrol.code_created",
        tenant = %caller.tenant.0,
        group = %req.group,
        actor = %caller.created_by,
        require_hardware_key = req.require_hardware_key,
        permit_replace = req.permit_replace,
        "registration code created"
    );
    let body = CreatedCodeResponse {
        code: generated.expose().to_owned(),
        hash,
        group: req.group,
        expires_at: req.expires_at,
        max_uses: req.max_uses,
        uses: 0,
        revoked: false,
        allowed_sources: allowed_sources.iter().map(ToString::to_string).collect(),
        require_hardware_key: req.require_hardware_key,
        permit_replace: req.permit_replace,
    };
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response()
}

async fn list_codes(State((service, tokens)): State<AdminState>, headers: HeaderMap) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_ENROL_READ) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    let now = service.clock.now();
    let entries = match &service.store {
        DeviceStore::Postgres(pg) => store_result!(pg.codes(caller.tenant).await),
        DeviceStore::Local(store) => store.list_codes(caller.tenant),
    };
    let mut has_active_codes = false;
    let codes: Vec<CodeSummary> = entries
        .into_iter()
        .map(|entry| {
            let r = entry.record;
            let active = !r.revoked
                && r.expires_at.is_none_or(|e| now < e)
                && r.max_uses.is_none_or(|m| r.uses < m);
            if active {
                has_active_codes = true;
            }
            CodeSummary {
                hash: entry.hash,
                group: r.group,
                expires_at: r.expires_at,
                max_uses: r.max_uses,
                uses: r.uses,
                revoked: r.revoked,
                active,
                allowed_sources: r.allowed_sources.iter().map(ToString::to_string).collect(),
                require_hardware_key: r.require_hardware_key,
                permit_replace: r.permit_replace,
            }
        })
        .collect();
    let warning = (!has_active_codes).then_some("no_active_codes");
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(ListCodesResponse {
            codes,
            has_active_codes,
            warning,
        }),
    )
        .into_response()
}

async fn revoke_code(
    State((service, tokens)): State<AdminState>,
    Path(hash): Path<String>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_ENROL_WRITE) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    let Ok(hash) = hash.parse::<Sha256Hex>() else {
        return Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("code hash must be 64 lowercase hex characters")
            .into_response();
    };
    if match &service.store {
        DeviceStore::Postgres(pg) => store_result!(pg.revoke_code(caller.tenant, &hash).await),
        DeviceStore::Local(store) => store.revoke_code_in_tenant(caller.tenant, &hash),
    } {
        tracing::info!(
            event = "enrol.code_revoked",
            tenant = %caller.tenant.0,
            actor = %caller.created_by,
            "registration code revoked"
        );
        StatusCode::NO_CONTENT.into_response()
    } else {
        Problem::for_status(StatusCode::NOT_FOUND)
            .with_detail("registration code not found")
            .into_response()
    }
}

async fn list_devices(State((service, tokens)): State<AdminState>, headers: HeaderMap) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_DEVICES_READ) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    let devices: Vec<DeviceView> = match &service.store {
        DeviceStore::Postgres(pg) => store_result!(pg.devices(caller.tenant).await),
        DeviceStore::Local(store) => store.list_devices(caller.tenant),
    }
    .into_iter()
    .map(DeviceView::from)
    .collect();
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(ListDevicesResponse { devices }),
    )
        .into_response()
}

async fn revoke_device(
    State((service, tokens)): State<AdminState>,
    Path(id): Path<HostId>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_DEVICES_WRITE) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    if !store_result!(service.revoke_device(caller.tenant, id).await) {
        return Problem::for_status(StatusCode::NOT_FOUND)
            .with_detail("device not found")
            .into_response();
    };

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "device_id": id,
            "status": DeviceStatus::Revoked,
        })),
    )
        .into_response()
}

async fn quarantine_device(
    State((service, tokens)): State<AdminState>,
    Path(id): Path<HostId>,
    headers: HeaderMap,
) -> Response {
    set_quarantine(service, tokens, id, headers, true).await
}

async fn unquarantine_device(
    State((service, tokens)): State<AdminState>,
    Path(id): Path<HostId>,
    headers: HeaderMap,
) -> Response {
    set_quarantine(service, tokens, id, headers, false).await
}

async fn set_quarantine(
    service: Arc<EnrolService>,
    tokens: Arc<dyn TokenStore>,
    id: HostId,
    headers: HeaderMap,
    quarantined: bool,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_DEVICES_WRITE) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    if !match &service.store {
        DeviceStore::Postgres(pg) => {
            store_result!(pg.quarantine(caller.tenant, id, quarantined).await)
        }
        DeviceStore::Local(store) => store.quarantine_device(caller.tenant, id, quarantined),
    } {
        return Problem::for_status(StatusCode::NOT_FOUND)
            .with_detail("active device not found")
            .into_response();
    }
    tracing::info!(
        event = if quarantined {
            "device.quarantined"
        } else {
            "device.unquarantined"
        },
        device = %id.0,
        tenant = %caller.tenant.0,
        actor = %caller.created_by,
        "device quarantine state updated"
    );
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "device_id": id,
            "quarantined": quarantined,
        })),
    )
        .into_response()
}

async fn cleanup_stale(
    State((service, tokens)): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_DEVICES_WRITE) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    let report = store_result!(service.sweep_stale(caller.tenant).await);
    ([(header::CACHE_CONTROL, "no-store")], Json(report)).into_response()
}

async fn list_revocations(
    State((service, tokens)): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_DEVICES_READ) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    match service.build_revocation_list(caller.tenant).await {
        Some(list) => ([(header::CACHE_CONTROL, "no-store")], Json(list)).into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
