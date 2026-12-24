//! Authenticated operator routes for enrolment codes, device lifecycle
//! management (revoke, quarantine, stale cleanup) and revocation list
//! inspection (#223).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, btree_map::Entry};
use std::str::FromStr;
use std::sync::{Arc, PoisonError};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use palisade_policy::bundle::{Target, TargetScope};
use palisade_policy::model::{Mode, ObjectType};
use palisade_proto::comms::overlay::Via;
use palisade_proto::comms::{KeyProtection, ModeReport, code};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::policy_bundle::content_hash;
use serde::{Deserialize, Serialize};

use super::DeviceStore;
use super::EnrolService;
use super::connectivity::{self, Connectivity};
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
    let policy = if matches!(service.policy_store(), DeviceStore::Postgres(_)) {
        Router::new()
            .route(
                "/api/v1/groups/{group}/policy/mode-history",
                get(super::publication::history::get),
            )
            .route(
                "/api/v1/groups/{group}/policy/readiness-gate",
                get(super::publication::gate_settings::get)
                    .put(super::publication::gate_settings::set),
            )
            .route(
                "/api/v1/groups/{group}/policy/enforce",
                post(super::publication::publish),
            )
            .route(
                "/api/v1/groups/{group}/policy/learning/end",
                post(super::publication::end_learning),
            )
    } else {
        Router::new()
    };
    let routes = if matches!(&service.store, DeviceStore::Postgres(_)) {
        policy
            .route(
                "/api/v1/groups/{group}/inbox",
                get(super::readiness::list_inbox),
            )
            .route(
                "/api/v1/groups/{group}/inbox/refresh",
                post(super::readiness::refresh_inbox),
            )
            .route(
                "/api/v1/groups/{group}/inbox/actions",
                post(super::readiness::act_inbox),
            )
            .route(
                "/api/v1/groups/{group}/inbox/coverage",
                get(super::readiness::group_inbox_coverage),
            )
            .route(
                "/api/v1/groups/{group}/inbox/trend",
                get(super::readiness::group_inbox_trend),
            )
            .route(
                "/api/v1/groups/{group}/inbox/{id}",
                get(super::readiness::get_inbox_item),
            )
            .route(
                "/api/v1/inbox/tenant-coverage",
                get(super::readiness::tenant_inbox_coverage),
            )
            .route(
                "/api/v1/inbox/tenant-trend",
                get(super::readiness::tenant_inbox_trend),
            )
            .route(
                "/api/v1/groups/{group}/analytics/files/{sha256}",
                get(super::file_metrics::report),
            )
            .route(
                "/api/v1/analytics/files/{sha256}",
                get(super::file_metrics::report),
            )
            .route(
                "/api/v1/groups/{group}/analytics/prevalence",
                post(super::file_metrics::prevalence),
            )
            .route(
                "/api/v1/analytics/prevalence",
                post(super::file_metrics::prevalence),
            )
            .route(
                "/api/v1/groups/{group}/analytics/prevalence/top",
                post(super::file_metrics::ranking::top),
            )
            .route(
                "/api/v1/analytics/prevalence/top",
                post(super::file_metrics::ranking::top),
            )
            .route(
                "/api/v1/groups/{group}/analytics/meter",
                post(super::meter::report),
            )
            .route(
                "/api/v1/groups/{group}/analytics/hygiene",
                get(super::hygiene::report),
            )
            .route(
                "/api/v1/groups/{group}/analytics/hygiene/retire",
                post(super::hygiene::retirement::create),
            )
            .route(
                "/api/v1/groups/{group}/analytics/hygiene/retire/{change}",
                get(super::hygiene::retirement::read),
            )
            .route(
                "/api/v1/groups/{group}/readiness/replay",
                get(super::readiness::collect),
            )
            .route(
                "/api/v1/groups/{group}/readiness/reports",
                get(super::readiness::list_reports).post(super::readiness::collect),
            )
            .route("/api/v1/readiness/{id}", get(super::readiness::get_report))
            .route(
                "/api/v1/readiness/{id}/items",
                get(super::readiness::report_items),
            )
            .route(
                "/api/v1/readiness/{id}/export.csv",
                get(super::readiness::export_report_csv),
            )
            .route(
                "/api/v1/groups/{group}/events",
                get(super::readiness::query_group_events),
            )
            .route(
                "/api/v1/groups/{group}/policy/test",
                post(super::readiness::test_group_policy),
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
        .route("/api/v1/devices/{id}/check-in", post(request_checkin))
        .route(
            "/api/v1/devices/{id}/commands/{command}",
            get(command_status),
        )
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
    /// The source address of the device's latest check-in, as the server saw it.
    last_ip: Option<std::net::IpAddr>,
    last_reported_mode: Option<ReportedMode>,
    desired_policy_mode: Option<DesiredMode>,
    /// Route of the last authenticated connection, from its source address
    /// (`direct` or `overlay`, #239).
    via: Option<Via>,
    /// Source address of the last authenticated check-in.
    source_address: Option<std::net::IpAddr>,
    /// `online` (push channel up), `polling`, `offline` or `stale` (#239).
    connectivity: Connectivity,
}

#[derive(Debug, Serialize)]
struct ReportedMode {
    received_at: Timestamp,
    stale: bool,
    #[serde(flatten)]
    report: ModeReport,
}

#[derive(Clone, Debug, Serialize)]
struct DesiredMode {
    source: &'static str,
    policy_version: u64,
    bundle_hash: Sha256Hex,
    base_mode: Mode,
    mode_by_type: BTreeMap<ObjectType, Mode>,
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
            last_ip: d.last_ip,
            last_reported_mode: None,
            desired_policy_mode: None,
            via: connectivity::via(d.last_ip),
            source_address: d.last_ip,
            connectivity: if status == DeviceStatus::Stale {
                Connectivity::Stale
            } else {
                Connectivity::Offline
            },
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
    let mut devices: Vec<DeviceView> = match &service.store {
        DeviceStore::Postgres(pg) => store_result!(pg.devices(caller.tenant).await),
        DeviceStore::Local(store) => store.list_devices(caller.tenant),
    }
    .into_iter()
    .map(DeviceView::from)
    .collect();
    let ids: Vec<_> = devices
        .iter()
        .filter(|d| !d.revoked && super::health::can_read(&caller, d.group_id))
        .map(|d| d.device_id)
        .collect();
    let mut observations =
        store_result!(service.health().reported_modes(caller.tenant, &ids).await);
    let now = service.clock.now();
    let can_read_policy = caller.has_scope("policy:read");
    let own = match &service.store {
        DeviceStore::Postgres(pg) if can_read_policy => {
            store_result!(super::tracks::stored(pg, caller.tenant).await)
        }
        _ => BTreeMap::new(),
    };
    let mut policies = BTreeMap::new();
    for device in &mut devices {
        device.connectivity = connectivity::classify(
            !device.revoked && service.push_streams.connected(device.device_id),
            device.last_seen,
            device.status == DeviceStatus::Stale,
            now,
            service.settings.checkin_interval_s,
        );
        // A check-in racing the list may belong to a newer group membership.
        if let Some((received_at, report)) = observations.remove(&device.device_id)
            && Some(received_at) <= device.last_seen
        {
            let stale = super::health::mode_stale(
                &report,
                received_at,
                now,
                device.last_seen,
                device.stale_at.is_some(),
                service.settings.checkin_interval_s,
            );
            device.last_reported_mode = Some(ReportedMode {
                received_at,
                stale,
                report,
            });
        }
        if device.revoked || !can_read_policy {
            continue;
        }
        if let Some((group, published)) = own.get(&device.device_id) {
            let source = if device.quarantined {
                "quarantine"
            } else {
                "device"
            };
            device.desired_policy_mode =
                read_mode(&service, caller.tenant, *group, source, published, now);
        } else {
            let desired = match policies.entry((device.group_id, device.quarantined)) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let policy = desired_mode(&service, caller.tenant, device, now).await;
                    entry.insert(store_result!(policy))
                }
            };
            device.desired_policy_mode.clone_from(desired);
        }
    }
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(ListDevicesResponse { devices }),
    )
        .into_response()
}

async fn desired_mode(
    service: &EnrolService,
    tenant: TenantId,
    device: &DeviceView,
    now: Timestamp,
) -> Result<Option<DesiredMode>, crate::db::DbError> {
    let group = device.group_id;
    let (source, published) = if device.quarantined {
        // A list read must not trigger policy signing. Delivery caches the signed lockdown bundle.
        let cached = service
            .quarantine_policies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ("quarantine", cached.get(&(tenant, group)).cloned())
    } else {
        let group_policy = match service.policy_store() {
            DeviceStore::Postgres(pg) => pg.published(tenant, group).await?,
            DeviceStore::Local(store) => store.published(tenant, group),
        };
        ("group", group_policy)
    };
    Ok(published.and_then(|p| read_mode(service, tenant, group, source, &p, now)))
}

/// The mode in a published bundle, if it verifies and is addressed to `group`.
fn read_mode(
    service: &EnrolService,
    tenant: TenantId,
    group: Uuid7,
    source: &'static str,
    published: &super::Published,
    now: Timestamp,
) -> Option<DesiredMode> {
    let bundle = super::publication::verified(&service.authority, &published.envelope, now).ok()?;
    let target = Target {
        tenant: tenant.0,
        scope: TargetScope::Group(group),
    };
    if bundle.header.target != target
        || bundle.header.policy_version != published.version
        || !bundle
            .to_bytes()
            .is_ok_and(|bytes| content_hash(&bytes) == published.bundle_hash)
    {
        return None;
    }
    let policy = &bundle.body.document().policy;
    Some(DesiredMode {
        source,
        policy_version: published.version,
        bundle_hash: published.bundle_hash,
        base_mode: policy.mode,
        mode_by_type: policy.mode_options.mode_by_type.clone(),
    })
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

/// How long a remote check-in request stays valid for the agent.
const CHECKIN_REQUEST_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// `POST /api/v1/devices/{id}/check-in`: queue a signed request that the
/// device check in now (#240's remote console). The device is nudged over
/// its push stream and acknowledges the command on that check-in.
async fn request_checkin(
    State((service, tokens)): State<AdminState>,
    Path(id): Path<HostId>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_DEVICES_WRITE) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    // Unknown or revoked is a 404; a store fault is not an absent device.
    match service.scoped_device(caller.tenant, id).await {
        Ok(Some(d)) if !d.revoked => {}
        Ok(_) => {
            return Problem::for_status(StatusCode::NOT_FOUND)
                .with_detail("active device not found")
                .into_response();
        }
        Err(e) => {
            tracing::error!(
                event = "device.checkin_request_failed",
                device = %id.0,
                error = %e,
                "cannot look up the device for a remote check-in"
            );
            return Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
                .with_detail("the device store is unavailable")
                .into_response();
        }
    }
    match service
        .queue_signed_command(
            caller.tenant,
            id,
            palisade_proto::comms::commands::CommandAction::ForceCheckIn,
            CHECKIN_REQUEST_TTL,
        )
        .await
    {
        Ok(command_id) => {
            tracing::info!(
                event = "device.checkin_requested",
                device = %id.0,
                tenant = %caller.tenant.0,
                actor = %caller.created_by,
                command = %command_id,
                "remote check-in requested"
            );
            (
                StatusCode::ACCEPTED,
                [(header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "device_id": id, "command_id": command_id })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(
                event = "device.checkin_request_failed",
                device = %id.0,
                error = %e,
                "cannot queue a remote check-in"
            );
            Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR)
                .with_detail("cannot queue the check-in request")
                .into_response()
        }
    }
}

/// `GET /api/v1/devices/{id}/commands/{command}`: where a signed command
/// queued for the device stands (#240's remote console). `pending` until
/// the device acknowledges it; then the agent's ack `status` and
/// `acked_at`, the server time the acknowledgement arrived. The device
/// fetches and acknowledges commands inside a check-in, so a check-in
/// after `acked_at` ran after the command executed. `404` for a command
/// the server does not know.
async fn command_status(
    State((service, tokens)): State<AdminState>,
    Path((id, command)): Path<(HostId, Uuid7)>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate(&headers, &tokens, &service, SCOPE_DEVICES_READ) {
        Ok(c) => c,
        Err(r) => return r.into_response(),
    };
    let body = match service.signed_command_state(caller.tenant, id, command) {
        None => {
            return Problem::for_status(StatusCode::NOT_FOUND)
                .with_detail("command not found")
                .into_response();
        }
        Some(super::commands::CommandState::Pending) => serde_json::json!({
            "device_id": id,
            "command_id": command,
            "state": "pending",
        }),
        Some(super::commands::CommandState::Acknowledged(ack, acked_at)) => serde_json::json!({
            "device_id": id,
            "command_id": command,
            "state": "acknowledged",
            "status": ack.status,
            "acked_at": acked_at,
        }),
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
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
