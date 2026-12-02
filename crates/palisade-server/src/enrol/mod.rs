//! Device enrolment and check-in (#223, #62): the server side.
//!
//! - `POST /v1/enrol` is served on the **admin** listener, which asks for no
//!   client certificate. It checks, in order: the source rate limit, the
//!   proof of possession over the bytes received, the payload's age and
//!   nonce (replay), the per-code rate limit, then the code itself (known,
//!   not revoked, not expired, uses left, source allowed, hardware key if
//!   required). Only then does it assign a device ID and issue a device
//!   certificate for the key in the request. Every refusal is logged as one
//!   of the `enrol.rejected.*` reasons and answered with a problem document
//!   carrying an [`ErrorCode`]; nothing about the code is echoed.
//! - `POST /v1/checkin`, `GET /v1/policy` and `GET /v1/trust` are served on
//!   the **agent** listener, which requires a client certificate chaining to
//!   the issuing CA. Each request's certificate must also be the current
//!   certificate of an enrolled, unrevoked device: the serial and the key
//!   hash are looked up in the store on every request, so a revocation takes
//!   effect at once (#223). The device's tenant comes from that record,
//!   never from the request (ADR 0016).
//!
//! - A retired leaf can only repeat its last renewal, with a fresh nonce and
//!   proof of the same replacement key, for up to 24 hours or its expiry.
//!   The server returns the original issuance. Revocation ends recovery.
//!
//! - `POST /v1/events`, also on the agent listener and under the same
//!   device check, ingests event batches into an [`EventStore`] when one is
//!   configured ([`events`]; the development server's is in memory).
//!
//! - The file repository routes (#64) are in [`repo`], on the agent
//!   listener with the same device check.
//!
//! State is behind [`EnrolStore`] and [`FileRepository`]; the development
//! server uses [`MemoryStore`] and [`MemoryRepository`]. The certificate
//! authority is [`Authority`].

pub mod authority;
pub mod commands;
pub mod dev;
pub mod events;
pub mod health;
pub mod inventory;
pub mod limit;
pub mod pg_store;
mod push;
pub mod repo;
pub mod store;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_fileid::authenticode::CertSummary;
use palisade_proto::comms::{
    self, Base64, CheckIn, CheckInResponse, ENROL_MAX_AGE, EnrolRequest, EnrolResponse, ErrorCode,
    RenewRequest, RenewResponse, code,
};
use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
use palisade_proto::pki::{Clock, spki_sha256};
use serde_json::json;

use crate::http::{ClientCert, Peer};
use crate::problem::Problem;

pub use authority::Authority;
pub use events::{EventStore, MemoryEvents};
pub use inventory::{
    DeviceInventoryEntry, DeviceInventorySnapshot, DeviceInventoryStore, MemoryDeviceInventory,
    PgDeviceInventory,
};
pub use pg_store::{DeviceCertificateRecord, PgEnrolStore};
pub use repo::{FileRepository, MemoryRepository};
pub use store::{CodeRecord, CodeRefusal, DeviceRecord, EnrolStore, IpNet, MemoryStore, Published};

use limit::Limiter;

/// Enrolments allowed per source address per minute (#223).
pub const SOURCE_LIMIT_PER_MINUTE: u32 = 10;
/// Enrolments allowed per code per hour (#223).
pub const CODE_LIMIT_PER_HOUR: u32 = 100;
/// The default device certificate lifetime, in days (#223).
pub const DEFAULT_CERT_DAYS: u16 = 30;
/// Time for an interrupted renewal to recover its already-issued certificate.
const RENEWAL_RECOVERY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

/// Settings for the enrolment service.
#[derive(Debug, Clone)]
pub struct EnrolSettings {
    /// Device certificate lifetime in days, 1 to 90.
    pub cert_days: u16,
    /// The check-in interval sent to agents.
    pub checkin_interval_s: u32,
    /// The agent listener's URL, sent in the enrolment reply.
    pub checkin_url: Option<String>,
}

impl Default for EnrolSettings {
    fn default() -> Self {
        Self {
            cert_days: DEFAULT_CERT_DAYS,
            checkin_interval_s: comms::DEFAULT_CHECKIN_INTERVAL_S,
            checkin_url: None,
        }
    }
}

/// Everything the handlers share.
pub struct EnrolService {
    store: Arc<dyn EnrolStore>,
    repo: Arc<dyn FileRepository>,
    authority: Arc<Authority>,
    pepper: code::Pepper,
    clock: Arc<dyn Clock + Send + Sync>,
    settings: EnrolSettings,
    signed_commands: commands::CommandStore,
    command_nudges: tokio::sync::broadcast::Sender<(TenantId, HostId)>,
    by_source: Limiter<IpAddr>,
    by_code: Limiter<Sha256Hex>,
    health: std::sync::OnceLock<health::Store>,
    events: std::sync::OnceLock<Arc<dyn EventStore>>,
    inventory: std::sync::OnceLock<Arc<dyn DeviceInventoryStore>>,
    unlock: std::sync::OnceLock<Arc<crate::unlock::UnlockService>>,
    updates: std::sync::OnceLock<Arc<crate::update::MemoryUpdateStore>>,
}

impl std::fmt::Debug for EnrolService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrolService")
            .field("store", &self.store)
            .field("repo", &self.repo)
            .field("authority", &self.authority)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl EnrolService {
    /// A service over `store`, `repo` and `authority`.
    pub fn new(
        store: Arc<dyn EnrolStore>,
        repo: Arc<dyn FileRepository>,
        authority: Arc<Authority>,
        pepper: code::Pepper,
        clock: Arc<dyn Clock + Send + Sync>,
        settings: EnrolSettings,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            repo,
            authority,
            pepper,
            clock,
            settings,
            signed_commands: commands::CommandStore::default(),
            command_nudges: tokio::sync::broadcast::channel(256).0,
            by_source: Limiter::new(SOURCE_LIMIT_PER_MINUTE, Duration::from_secs(60)),
            by_code: Limiter::new(CODE_LIMIT_PER_HOUR, Duration::from_secs(3600)),
            health: std::sync::OnceLock::new(),
            events: std::sync::OnceLock::new(),
            inventory: std::sync::OnceLock::new(),
            unlock: std::sync::OnceLock::new(),
            updates: std::sync::OnceLock::new(),
        })
    }

    fn health(&self) -> &health::Store {
        self.health.get_or_init(health::Store::default)
    }

    /// Selects persistent health storage before serving the first check-in.
    pub fn set_health_store(&self, store: health::Store) -> bool {
        self.health.set(store).is_ok()
    }

    /// Turns on event ingest into `events`. Until it is called,
    /// `POST /v1/events` answers `not_found`. Returns `false`, changing
    /// nothing, if ingest was already on.
    pub fn set_events(&self, events: Arc<dyn EventStore>) -> bool {
        self.events.set(events).is_ok()
    }

    /// Turns on full per-device inventory ingest (#480). Until it is called,
    /// `POST /v1/inventory` answers `not_found`.
    pub fn set_inventory(&self, store: Arc<dyn DeviceInventoryStore>) -> bool {
        self.inventory.set(store).is_ok()
    }

    /// Attaches the break-glass unlock service (#222) so enrolment provisions
    /// per-device offline daily-code secrets and check-ins deliver and confirm
    /// unlock-token revocations.
    pub fn set_unlock(&self, unlock: Arc<crate::unlock::UnlockService>) -> bool {
        self.unlock.set(unlock).is_ok()
    }

    /// Attaches the signed agent update store (#66) so check-ins exchange
    /// update offers/reports and `/v1/update/{root,manifest,package}` serve
    /// verified artefacts to authenticated devices.
    pub fn set_updates(&self, updates: Arc<crate::update::MemoryUpdateStore>) -> bool {
        self.updates.set(updates).is_ok()
    }

    pub(super) fn inventory_store(&self) -> Option<&Arc<dyn DeviceInventoryStore>> {
        self.inventory.get()
    }

    /// The routes for the admin listener: enrolment.
    pub fn admin_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route(comms::PATH_ENROL, post(enrol))
            .with_state(Arc::clone(self))
    }

    /// The routes for the agent listener: check-in, renewal, policy, trust set,
    /// signed update artefacts (#66) and the file repository (#64).
    pub fn agent_routes(self: &Arc<Self>) -> Router {
        let uploads = Router::new()
            .route(comms::ingest::PATH_EVENTS, post(ingest_events))
            .route(comms::inventory::PATH_INVENTORY, post(inventory::ingest))
            .route(
                comms::inventory::PATH_TEMPLATE_INVENTORY,
                post(inventory::seed),
            )
            .route(comms::repo::PATH_REPO_HAVE, post(repo::have))
            .route(comms::repo::PATH_REPO_IDENTITIES, post(repo::identities))
            .route(comms::repo::PATH_REPO_FILE, post(repo::file_chunk))
            .route(
                comms::repo::PATH_REPO_FILE_REFUSED,
                post(repo::file_refused),
            )
            .route(
                comms::repo::PATH_REPO_IDENTITY_UNAVAILABLE,
                post(repo::identity_unavailable),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                Arc::clone(self),
                upload_encoding,
            ))
            .layer(axum::extract::DefaultBodyLimit::max(
                comms::compression::MAX_UPLOAD,
            ));
        let bulk_rpc = comms::grpc::agent_service_server::AgentServiceServer::new(push::Service(
            Arc::clone(self),
        ))
        .max_decoding_message_size(comms::compression::MAX_UPLOAD + 16)
        .max_encoding_message_size(comms::ingest::MAX_ACK_BODY + 16);
        Router::new()
            .route_service(
                "/palisade.agent.v1.AgentService/UploadEvents",
                bulk_rpc.clone(),
            )
            .route_service("/palisade.agent.v1.AgentService/UploadInventory", bulk_rpc)
            .route_service(
                "/palisade.agent.v1.AgentService/{method}",
                comms::grpc::agent_service_server::AgentServiceServer::new(push::Service(
                    Arc::clone(self),
                ))
                .max_decoding_message_size(comms::MAX_CHECKIN_BODY)
                .max_encoding_message_size(
                    palisade_policy::bundle::BundleLimits::DEFAULT.max_bytes
                        + palisade_proto::policy_bundle::envelope::MAX_OVERHEAD
                        + 16,
                ),
            )
            .route(comms::PATH_CHECKIN, post(check_in))
            .route(comms::PATH_RENEW, post(renew))
            .route(comms::PATH_POLICY, get(policy))
            .route(comms::PATH_TRUST, get(trust))
            .route(comms::commands::PATH_COMMANDS, get(commands::get_commands))
            .route(
                comms::commands::PATH_COMMANDS_ACK,
                post(commands::ack_commands),
            )
            .route(palisade_proto::update::PATH_UPDATE_ROOT, get(update_root))
            .route(
                palisade_proto::update::PATH_UPDATE_MANIFEST,
                get(update_manifest),
            )
            .route(
                palisade_proto::update::PATH_UPDATE_PACKAGE,
                get(update_package),
            )
            .merge(uploads)
            .with_state(Arc::clone(self))
    }

    /// Queues a command for `device`, delivered with its next check-in.
    /// Returns `false` if the device is not enrolled or is revoked. File
    /// requests are logged for the admin audit.
    pub fn queue_command(&self, device: HostId, command: comms::repo::Command) -> bool {
        let Some(record) = self.store.device(device).filter(|d| !d.revoked) else {
            return false;
        };
        if let comms::repo::Command::UploadFile(request) = &command {
            repo::log_request(device, request);
        }
        self.repo.queue_command(record.tenant, device, command);
        let _ = self.command_nudges.send((record.tenant, device));
        true
    }

    /// Signs and queues a server command for `device` (`GetCommands` / `AckCommands`, #62).
    ///
    /// # Errors
    ///
    /// Returns [`authority::AuthorityError`] if the device is unknown/revoked,
    /// the TTL is invalid, or signing fails.
    pub fn queue_signed_command(
        &self,
        device: HostId,
        action: comms::commands::CommandAction,
        ttl: Duration,
    ) -> Result<Uuid7, authority::AuthorityError> {
        let Some(record) = self.store.device(device).filter(|d| !d.revoked) else {
            return Err(authority::AuthorityError(
                "device is unknown or revoked".to_owned(),
            ));
        };
        let now = self.clock.now();
        let command_id = new_device_id(now)
            .ok_or_else(|| authority::AuthorityError("cannot allocate command ID".to_owned()))?
            .0;
        let ttl_micros = i64::try_from(ttl.as_micros())
            .map_err(|_| authority::AuthorityError("command TTL out of range".to_owned()))?;
        let expires_at = Timestamp::from_unix_micros(now.unix_micros().saturating_add(ttl_micros))
            .ok_or_else(|| authority::AuthorityError("command expiry out of range".to_owned()))?;
        let nonce = comms::commands::random_nonce()
            .map_err(|e| authority::AuthorityError(format!("command nonce: {e}")))?;
        let payload = comms::commands::CommandPayload {
            version: comms::commands::COMMAND_FORMAT_VERSION,
            command_id,
            tenant_id: record.tenant,
            device_id: device,
            nonce: Base64::new(nonce.to_vec())
                .map_err(|e| authority::AuthorityError(format!("command nonce: {e}")))?,
            issued_at: now,
            expires_at,
            action,
        };
        let envelope = self.authority.sign_command(&payload)?;
        self.signed_commands
            .enqueue(record.tenant, device, command_id, envelope);
        let _ = self.command_nudges.send((record.tenant, device));
        Ok(command_id)
    }

    /// Queues a pre-constructed [`comms::commands::CommandEnvelope`] for
    /// `device` (for example, externally signed commands or negative tests).
    pub fn queue_signed_envelope(
        &self,
        device: HostId,
        command_id: Uuid7,
        envelope: comms::commands::CommandEnvelope,
    ) -> bool {
        let Some(record) = self.store.device(device).filter(|d| !d.revoked) else {
            return false;
        };
        self.signed_commands
            .enqueue(record.tenant, device, command_id, envelope);
        let _ = self.command_nudges.send((record.tenant, device));
        true
    }

    /// Returns recorded signed-command acknowledgements for `(tenant, device)`.
    #[must_use]
    pub fn signed_command_acks(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Vec<comms::commands::CommandAck> {
        self.signed_commands.acks(tenant, device)
    }

    /// The device this request's client certificate belongs to.
    fn device(&self, cert: Option<&ClientCert>) -> Result<DeviceRecord, Refusal> {
        let (presented, _) = presented_certificate(cert)?;
        self.current_device(&presented).inspect_err(|_| {
            tracing::warn!(
                event = "device.rejected",
                "a certificate that is not a current device certificate was refused"
            );
        })
    }

    fn current_device(
        &self,
        presented: &store::PresentedCertificate,
    ) -> Result<DeviceRecord, Refusal> {
        self.store
            .device_by_certificate(&presented.serial, &presented.key_sha256)
            .filter(|d| d.device == presented.device)
            .ok_or(Refusal(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected))
    }
}

fn presented_certificate(
    cert: Option<&ClientCert>,
) -> Result<(store::PresentedCertificate, i64), Refusal> {
    let invalid = || Refusal(StatusCode::UNAUTHORIZED, ErrorCode::DeviceRejected);
    let cert = cert.ok_or_else(invalid)?;
    let summary = CertSummary::from_der(&cert.0).map_err(|_| invalid())?;
    let device = summary
        .subject
        .common_name()
        .and_then(|cn| cn.parse().ok())
        .map(HostId)
        .ok_or_else(invalid)?;
    let serial = decode_hex(&summary.serial).ok_or_else(invalid)?;
    let key_sha256 = summary.spki_sha256.parse().map_err(|_| invalid())?;
    Ok((
        store::PresentedCertificate {
            device,
            serial,
            key_sha256,
        },
        summary.not_after,
    ))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
        .collect()
}

/// A refusal before it becomes a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal(StatusCode, ErrorCode);

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        refuse(self.0, self.1)
    }
}

/// A refusal: a problem document with a machine-readable `code`.
fn refuse(status: StatusCode, code: ErrorCode) -> Response {
    let mut p = Problem::for_status(status);
    p = p.with_extension("code", json!(code));
    p.into_response()
}

fn rate_limited(retry_after: Duration) -> Response {
    let mut res = refuse(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited);
    let secs = retry_after.as_secs().max(1);
    if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, v);
    }
    res
}

fn json_response<T: serde::Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn binary_response(body: &[u8]) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        body.to_vec(),
    )
        .into_response()
}

/// A fresh UUIDv7 for a device: 48 bits of milliseconds, the version, and
/// random bits.
fn new_device_id(now: Timestamp) -> Option<HostId> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let millis = u64::try_from(now.unix_micros() / 1000).ok()?;
    let ms = millis.to_be_bytes();
    bytes.get_mut(..6)?.copy_from_slice(ms.get(2..)?);
    if let Some(b) = bytes.get_mut(6) {
        *b = 0x70 | (*b & 0x0f);
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = 0x80 | (*b & 0x3f);
    }
    Uuid7::from_bytes(bytes).map(HostId)
}

async fn enrol(
    State(svc): State<Arc<EnrolService>>,
    Extension(Peer(peer)): Extension<Peer>,
    body: Bytes,
) -> Response {
    let now = svc.clock.now();
    let source = peer.ip();
    if let Err(retry) = svc.by_source.check(&source, now) {
        tracing::warn!(event = "enrol.rejected.ratelimit", %source, "enrolment rate limit (source)");
        return rate_limited(retry);
    }
    if body.len() > comms::MAX_ENROL_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(request) = serde_json::from_slice::<EnrolRequest>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let Ok((payload, key)) = request.open() else {
        tracing::warn!(event = "enrol.rejected.code", %source, "enrolment refused: malformed request or bad proof of possession");
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let age = now
        .unix_micros()
        .saturating_sub(payload.created_at.unix_micros());
    if age.abs() > ENROL_MAX_AGE * 1_000_000 {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    let Some(nonce_expiry) = Timestamp::from_unix_micros(
        now.unix_micros()
            .saturating_add(2 * ENROL_MAX_AGE * 1_000_000),
    ) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if !svc
        .store
        .remember_nonce(payload.nonce.as_bytes(), now, nonce_expiry)
    {
        tracing::warn!(event = "enrol.rejected.replay", %source, "enrolment refused: replayed request");
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    let Ok(code) = code::normalise(payload.code.as_str()) else {
        tracing::warn!(event = "enrol.rejected.code", %source, "enrolment refused: code");
        return refuse(StatusCode::FORBIDDEN, ErrorCode::CodeRejected);
    };
    let hash = svc.pepper.hash(&code);
    if let Err(retry) = svc.by_code.check(&hash, now) {
        tracing::warn!(event = "enrol.rejected.ratelimit", %source, "enrolment rate limit (code)");
        return rate_limited(retry);
    }
    let record = match svc
        .store
        .consume_code(&hash, source, payload.key_protection, now)
    {
        Ok(r) => r,
        Err(CodeRefusal::Rejected) => {
            tracing::warn!(event = "enrol.rejected.code", %source, "enrolment refused: code");
            return refuse(StatusCode::FORBIDDEN, ErrorCode::CodeRejected);
        }
        Err(CodeRefusal::Source) => {
            tracing::warn!(event = "enrol.rejected.source", %source, "enrolment refused: source address");
            return refuse(StatusCode::FORBIDDEN, ErrorCode::SourceRejected);
        }
        Err(CodeRefusal::HardwareKey) => {
            tracing::warn!(event = "enrol.rejected.hardware_key", %source, "enrolment refused: software key");
            return refuse(StatusCode::FORBIDDEN, ErrorCode::HardwareKeyRequired);
        }
    };
    let Some(device) = new_device_id(now) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let cert =
        match svc
            .authority
            .issue_device(&key, device, record.tenant, now, svc.settings.cert_days)
        {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = %e, "device certificate issuance failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
    svc.store.add_device(DeviceRecord {
        device,
        tenant: record.tenant,
        group: record.group,
        key_sha256: spki_sha256(key.spki_der()),
        serial: cert.serial().to_vec(),
        key_protection: payload.key_protection,
        hostname: payload.facts.hostname.to_string(),
        vdi_clone: false,
        template_id: None,
        enrolled_at: now,
        last_seen: None,
        revoked: false,
    });
    tracing::info!(
        event = "enrol.succeeded",
        device = %device.0,
        tenant = %record.tenant.0,
        group = %record.group,
        %source,
        "device enrolled"
    );
    let daily_code_secret = match svc.unlock.get() {
        Some(unlock) => match unlock.enroll_device_daily_secret(record.tenant, device, device.0) {
            Ok(secret) => match Base64::new(secret.as_bytes().to_vec()) {
                Ok(encoded) => Some(encoded),
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            },
            Err(e) => {
                tracing::error!(
                    error = %e,
                    device = %device.0,
                    "failed to escrow per-device daily-code secret at enrolment"
                );
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        },
        None => None,
    };
    let mut chain = vec![cert.der().to_vec()];
    chain.extend(svc.authority.chain());
    let response = (|| {
        Some(EnrolResponse {
            device_id: device,
            tenant_id: record.tenant,
            group_id: record.group,
            chain: BoundedVec::new(
                chain
                    .into_iter()
                    .map(Base64::new)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()?,
            )
            .ok()?,
            root_key: Base64::new(svc.authority.root_key().spki_der().to_vec()).ok()?,
            trust_set: Base64::new(svc.authority.trust_set().to_vec()).ok()?,
            checkin_url: match &svc.settings.checkin_url {
                Some(u) => Some(Text::new(u.clone()).ok()?),
                None => None,
            },
            daily_code_secret,
        })
    })();
    match response {
        Some(r) => json_response(&r),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn renew(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let (presented, not_after) = match presented_certificate(cert.as_ref().map(|e| &e.0)) {
        Ok(cert) => cert,
        Err(r) => return r.into_response(),
    };
    if body.len() > comms::MAX_ENROL_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(request) = serde_json::from_slice::<RenewRequest>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let Ok((payload, key)) = request.open() else {
        tracing::warn!(
            event = "renew.rejected.proof",
            device = %presented.device.0,
            "certificate renewal refused: malformed request or bad proof of possession"
        );
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let now = svc.clock.now();
    let age = now
        .unix_micros()
        .saturating_sub(payload.created_at.unix_micros());
    if age.abs() > ENROL_MAX_AGE * 1_000_000 {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    if now.unix_micros() >= not_after.saturating_mul(1_000_000) {
        return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected);
    }
    let replacement = spki_sha256(key.spki_der());
    let current = svc.current_device(&presented);
    let recover = || {
        svc.store
            .recover_renewal(&presented, &replacement, payload.key_protection, now)
    };
    let recovered = if current.is_err() {
        match recover() {
            Some(reply) => Some(reply),
            None => return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected),
        }
    } else {
        None
    };
    let Some(nonce_expiry) = Timestamp::from_unix_micros(
        now.unix_micros()
            .saturating_add(2 * ENROL_MAX_AGE * 1_000_000),
    ) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if !svc
        .store
        .remember_nonce(payload.nonce.as_bytes(), now, nonce_expiry)
    {
        tracing::warn!(
            event = "renew.rejected.replay",
            device = %presented.device.0,
            "certificate renewal refused: replayed request"
        );
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    if let Some(reply) = recovered {
        return json_response(reply.as_ref());
    }
    let device = match current {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let cert = match svc.authority.issue_device(
        &key,
        device.device,
        device.tenant,
        now,
        svc.settings.cert_days,
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, device = %device.device.0, "device certificate renewal failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let mut chain = vec![cert.der().to_vec()];
    chain.extend(svc.authority.chain());
    let response = (|| {
        Some(RenewResponse {
            chain: BoundedVec::new(
                chain
                    .into_iter()
                    .map(Base64::new)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()?,
            )
            .ok()?,
            trust_set: Some(Base64::new(svc.authority.trust_set().to_vec()).ok()?),
        })
    })();
    let Some(response) = response.map(Arc::new) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // Never extend the predecessor's TLS validity, including on an already
    // established connection. Retries cannot refresh this one-day window.
    let Some(expires) = Timestamp::from_unix_micros(
        now.unix_micros()
            .saturating_add(RENEWAL_RECOVERY_MICROS)
            .min(not_after.saturating_mul(1_000_000)),
    ) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if !svc.store.rotate_certificate(
        &device,
        replacement,
        cert.serial().to_vec(),
        payload.key_protection,
        expires,
        response.clone(),
    ) {
        // A concurrent retry with a fresh nonce may have committed first.
        return match recover() {
            Some(winner) => json_response(winner.as_ref()),
            None => refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected),
        };
    }
    tracing::info!(event = "device.cert_renewed", device = %device.device.0,
        tenant = %device.tenant.0, "device certificate renewed");
    json_response(response.as_ref())
}

async fn check_in(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)) {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > comms::MAX_CHECKIN_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(report) = serde_json::from_slice::<CheckIn>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let now = svc.clock.now();
    let origin = headers
        .get(comms::IMAGE_ORIGIN_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(comms::ImageOrigin::parse);
    // Health is diagnostic. Bound the wait even when the database stops
    // replying; the next full check-in carries current diagnostics again.
    let health_write = svc.health().record(
        device.tenant,
        device.device,
        now,
        report.health,
        report.detail.as_ref(),
    );
    if !matches!(
        tokio::time::timeout(std::time::Duration::from_secs(1), health_write).await,
        Ok(Ok(()))
    ) {
        tracing::warn!(event = "agent.health_write_failed", device = %device.device.0,
            "could not store the check-in health report");
    }
    svc.store.touch_with_origin(device.device, now, origin);
    tracing::info!(
        event = "agent.checkin",
        device = %device.device.0,
        policy_version = report.policy_version,
        bundle_hash = ?report.bundle_hash,
        signature_mode = ?report.signature_mode,
        policy_status = ?report.policy_status,
        trust_version = report.trust_version,
        health = ?report.health,
        "check-in"
    );
    let revoked_unlock_nonces = if let Some(unlock) = svc.unlock.get() {
        let confirmed: Vec<[u8; 16]> = report
            .confirmed_unlock_revocations
            .iter()
            .filter_map(|b| <[u8; 16]>::try_from(b.as_bytes()).ok())
            .collect();
        if !confirmed.is_empty() {
            let _ = unlock.confirm_revocations(device.tenant, device.device, &confirmed);
        }
        let pending: Vec<Base64<16>> = unlock
            .pending_revocations(device.tenant, device.device)
            .into_iter()
            .take(comms::MAX_UNLOCK_REVOCATIONS)
            .filter_map(|n| Base64::new(n.to_vec()).ok())
            .collect();
        BoundedVec::new(pending).unwrap_or_default()
    } else {
        BoundedVec::default()
    };
    let update_offer = if let Some(updates) = svc.updates.get() {
        let ctx = report
            .arch
            .zip(report.agent_version.as_str().parse().ok())
            .map(
                |(arch, running_version)| crate::update::DeviceOfferContext {
                    tenant: device.tenant,
                    device: device.device,
                    group: Some(device.group),
                    running_version,
                    arch,
                    fleet_size: svc.store.active_device_count(device.tenant),
                    now,
                },
            );
        let update_report = report.update_report.as_ref();
        let (outcome, offer) = match updates.check_in(
            device.tenant,
            device.device,
            now,
            update_report,
            ctx.as_ref(),
        ) {
            Ok(result) => result,
            Err(e) => {
                tracing::error!(error = %e, "rollout storage unavailable");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
        if let (Some(ur), Some(outcome)) = (update_report, outcome)
            && outcome.recorded
        {
            tracing::info!(
                event = "agent.update_report",
                device = %device.device.0,
                version = %ur.version,
                state = ?ur.state,
                rollout_halted = outcome.halted_reason.is_some(),
                "agent update report recorded"
            );
        }
        offer
    } else {
        None
    };
    let published = svc.store.published(device.tenant, device.group);
    let commands = if headers
        .get("palisade-defer-uploads")
        .is_some_and(|value| value == "1")
    {
        Vec::new()
    } else {
        svc.repo.take_commands(
            device.tenant,
            device.device,
            comms::repo::MAX_COMMANDS,
            repo::COMMAND_BUDGET,
            report
                .identity_room
                .map_or(usize::MAX, |r| usize::try_from(r).unwrap_or(usize::MAX)),
        )
    };
    let mut response = json_response(&CheckInResponse {
        server_time: now,
        policy_version: published.as_ref().map(|p| p.version),
        bundle_hash: published.as_ref().map(|p| p.bundle_hash),
        trust_version: svc.authority.trust_version(),
        next_checkin_s: svc.settings.checkin_interval_s,
        // Taken at most `MAX_COMMANDS`, so this cannot fail.
        commands: BoundedVec::new(commands).unwrap_or_default(),
        revoked_unlock_nonces,
        update_offer,
    });
    response
        .headers_mut()
        .insert("palisade-push", HeaderValue::from_static("grpc"));
    response
        .headers_mut()
        .insert(header::ACCEPT_ENCODING, HeaderValue::from_static("zstd"));
    response
}

async fn update_root(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
) -> Response {
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)) {
        return r.into_response();
    }
    let Some(store) = svc.updates.get() else {
        return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    };
    crate::update::routes::serve_root(store)
}

async fn update_manifest(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)) {
        return r.into_response();
    }
    let Some(store) = svc.updates.get() else {
        return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    };
    crate::update::routes::serve_manifest(store, query.as_deref())
}

async fn update_package(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)) {
        return r.into_response();
    }
    let Some(store) = svc.updates.get() else {
        return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    };
    crate::update::routes::serve_package(store, query.as_deref())
}

async fn policy(
    State(svc): State<Arc<EnrolService>>,
    RawQuery(query): RawQuery,
    cert: Option<Extension<ClientCert>>,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)) {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let base = query
        .as_deref()
        .and_then(|q| q.strip_prefix("base="))
        .and_then(|hash| hash.parse().ok());
    match svc.store.policy_bytes(device.tenant, device.group, base) {
        Some(envelope) => binary_response(&envelope),
        None => refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound),
    }
}

async fn trust(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
) -> Response {
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)) {
        return r.into_response();
    }
    binary_response(&svc.authority.trust_set())
}

/// Decodes uploads only after the request's device certificate is verified.
async fn upload_encoding(
    State(svc): State<Arc<EnrolService>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(encoding) = req.headers().get(header::CONTENT_ENCODING) else {
        return next.run(req).await;
    };
    if req
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .count()
        != 1
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if encoding.as_bytes().eq_ignore_ascii_case(b"identity") {
        return next.run(req).await;
    }
    if !encoding.as_bytes().eq_ignore_ascii_case(b"zstd") {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if let Err(response) = svc.device(req.extensions().get::<ClientCert>()) {
        return response.into_response();
    }
    let Some(limit) = comms::compression::limit(req.uri().path()) else {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    };
    let (mut parts, body) = req.into_parts();
    let Ok(wire) = axum::body::to_bytes(body, limit).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let clear =
        match tokio::task::spawn_blocking(move || comms::compression::decode(&wire, limit)).await {
            Ok(Ok(clear)) => clear,
            Ok(Err(_)) => return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.remove(header::CONTENT_LENGTH);
    next.run(axum::extract::Request::from_parts(parts, clear.into()))
        .await
}

async fn ingest_events(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)) {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let Some(store) = svc.events.get().map(Arc::as_ref) else {
        return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    };
    let tenant = device.tenant;
    let id = device.device;
    match events::ingest(store, tenant, id, &body) {
        Ok(ack) => json_response(&ack),
        Err(events::BatchRefusal::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(events::BatchRefusal::Malformed) => {
            refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest)
        }
    }
}
