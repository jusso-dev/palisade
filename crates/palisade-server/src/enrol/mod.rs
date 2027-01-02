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
//!   device check, commits event batches to PostgreSQL. Local services can
//!   attach an [`EventStore`] for development ingest.
//!
//! - The file repository routes (#64) are in [`repo`], on the agent
//!   listener with the same device check.
//!
//! State is behind [`EnrolStore`] and [`FileRepository`]; the development
//! server uses [`MemoryStore`] and [`MemoryRepository`]. The certificate
//! authority is [`Authority`].

// HTTP handlers must fail closed on storage errors, including code consumption
// and nonce checks. Keep the protocol's credential refusals for actual denials.
macro_rules! store_result {
    ($result:expr) => {
        match $result {
            Ok(value) => value,
            Err(error) => return crate::enrol::store_failure(error).into_response(),
        }
    };
}

pub mod admin;
pub mod authority;
pub mod commands;
pub mod connectivity;
pub mod dev;
pub mod events;
mod file_metrics;
pub mod health;
mod hygiene;
pub mod inventory;
pub mod limit;
mod meter;
pub mod pg_store;
pub(crate) use pg_store::learning_daily;
pub mod production;
pub(crate) mod publication;
pub(crate) use publication::verified_group;
mod push;
mod readiness;
pub mod repo;
pub mod store;
pub(crate) mod tracks;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_fileid::authenticode::CertSummary;
use palisade_proto::comms::{
    self, Base64, CheckIn, CheckInResponse, DeregisterRequest, DeregisterResponse, ENROL_MAX_AGE,
    EnrolRequest, EnrolResponse, ErrorCode, EscrowKeyResponse, MAX_REVOCATION_ENTRIES,
    ReenrolRequest, RenewRequest, RenewResponse, RevocationListResponse, RevokedSerialEntry, code,
};
use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp, Uuid7};
use palisade_proto::pki::escrow::{EscrowSealed, EscrowSession};
use palisade_proto::pki::issue::Revoked;
use palisade_proto::pki::{Clock, spki_sha256};
use serde_json::json;

use crate::http::{ClientCert, Peer};
use crate::problem::Problem;

pub use authority::{Authority, AuthorityFiles};
pub use events::{EventStore, MemoryEvents};
pub use inventory::{
    DeviceInventoryEntry, DeviceInventorySnapshot, DeviceInventoryStore, MemoryDeviceInventory,
    PgDeviceInventory,
};
pub use pg_store::{DeviceCertificateRecord, PgEnrolStore};
pub use repo::{FileRepository, MemoryRepository};
pub use store::{
    CodeEntry, CodeRecord, CodeRefusal, DeviceRecord, DeviceStatus, DuplicateReason, EnrolStore,
    IpNet, MemoryStore, Published, RevokedCertEntry, StaleCleanupReport,
};

use limit::Limiter;

/// Enrolments allowed per source address per minute (#223).
pub const SOURCE_LIMIT_PER_MINUTE: u32 = 10;
/// Enrolments allowed per code per hour (#223).
pub const CODE_LIMIT_PER_HOUR: u32 = 100;
/// The default device certificate lifetime, in days (#223).
pub const DEFAULT_CERT_DAYS: u16 = 30;
/// Default grace window for expired-certificate re-enrolment, in days (#223).
pub const DEFAULT_REENROL_GRACE_DAYS: u16 = 90;
/// Default concurrent-IP / MAC-mismatch clone detection window, in seconds (#223).
pub const DEFAULT_DUPLICATE_WINDOW_SECS: u64 = 300;
/// Default inactivity threshold after which devices are marked stale, in days (#223).
pub const DEFAULT_STALE_AFTER_DAYS: u16 = 30;
/// Default inactivity threshold after which stale devices are deleted, in days (#223).
pub const DEFAULT_DELETE_STALE_AFTER_DAYS: u16 = 90;
/// Time for an interrupted renewal to recover its already-issued certificate.
const RENEWAL_RECOVERY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;
/// Lifetime of an ephemeral enrolment escrow session (5 minutes).
const ESCROW_SESSION_TTL_MICROS: i64 = 5 * 60 * 1_000_000;
/// Maximum concurrent pending enrolment escrow sessions held in memory.
const MAX_ESCROW_SESSIONS: usize = 4096;
/// Microseconds in one day.
const MICROS_PER_DAY: i64 = 86_400 * 1_000_000;
/// CRL validity horizon returned by `GET /v1/revocations` (1 hour).
const CRL_NEXT_UPDATE_MICROS: i64 = 3600 * 1_000_000;

/// Settings for the enrolment service.
#[derive(Debug, Clone)]
pub struct EnrolSettings {
    /// Device certificate lifetime in days, 1 to 90.
    pub cert_days: u16,
    /// The check-in interval sent to agents.
    pub checkin_interval_s: u32,
    /// The agent listener's URL, sent in the enrolment reply.
    pub checkin_url: Option<String>,
    /// Allow expired-certificate grace-period re-enrolment (`POST /v1/reenrol`, #223).
    pub allow_reenrol_on_expiry: bool,
    /// Maximum days after certificate expiry during which grace re-enrolment is accepted (#223).
    pub reenrol_grace_days: u16,
    /// Window (in seconds) within which concurrent check-ins from distinct IPs or
    /// disjoint MACs flag `device.duplicate_suspected` (#223).
    pub duplicate_window_secs: u64,
    /// Automatically place suspected duplicate devices into `quarantine` (#223).
    pub auto_quarantine_duplicates: bool,
    /// Days of inactivity before a device is marked stale (#223).
    pub stale_after_days: u16,
    /// Days of inactivity before a stale device is deleted (#223).
    pub delete_stale_after_days: u16,
    /// Enrolment requests allowed per source address per minute (#223);
    /// [`SOURCE_LIMIT_PER_MINUTE`] unless a development lab raises it (#240).
    pub enrol_per_source_per_minute: u32,
}

impl Default for EnrolSettings {
    fn default() -> Self {
        Self {
            cert_days: DEFAULT_CERT_DAYS,
            checkin_interval_s: comms::DEFAULT_CHECKIN_INTERVAL_S,
            checkin_url: None,
            allow_reenrol_on_expiry: true,
            reenrol_grace_days: DEFAULT_REENROL_GRACE_DAYS,
            duplicate_window_secs: DEFAULT_DUPLICATE_WINDOW_SECS,
            auto_quarantine_duplicates: false,
            stale_after_days: DEFAULT_STALE_AFTER_DAYS,
            delete_stale_after_days: DEFAULT_DELETE_STALE_AFTER_DAYS,
            enrol_per_source_per_minute: SOURCE_LIMIT_PER_MINUTE,
        }
    }
}

struct PendingEscrow {
    session: EscrowSession,
    expires_at: Timestamp,
}

#[derive(Clone, Debug)]
enum DeviceStore {
    Local(Arc<dyn EnrolStore>),
    Postgres(PgEnrolStore),
}

/// Everything the handlers share.
pub struct EnrolService {
    store: DeviceStore,
    repo: Arc<dyn FileRepository>,
    authority: Arc<Authority>,
    pepper: code::Pepper,
    clock: Arc<dyn Clock + Send + Sync>,
    settings: EnrolSettings,
    signed_commands: commands::CommandStore,
    command_nudges: tokio::sync::broadcast::Sender<(TenantId, HostId)>,
    by_source: Limiter<IpAddr>,
    by_code: Limiter<Sha256Hex>,
    escrow_sessions: Mutex<BTreeMap<[u8; palisade_proto::pki::escrow::KEY_ID_LEN], PendingEscrow>>,
    quarantine_policies: Mutex<BTreeMap<(TenantId, Uuid7), Published>>,
    policy_db: std::sync::OnceLock<PgEnrolStore>,
    policy_nudges: tokio::sync::broadcast::Sender<(TenantId, Uuid7)>,
    health: std::sync::OnceLock<health::Store>,
    events: std::sync::OnceLock<Arc<dyn EventStore>>,
    hits: std::sync::OnceLock<Arc<crate::analytics::routes::MemoryHitStore>>,
    inventory: std::sync::OnceLock<Arc<dyn DeviceInventoryStore>>,
    unlock: std::sync::OnceLock<Arc<crate::unlock::UnlockService>>,
    updates: std::sync::OnceLock<Arc<crate::update::MemoryUpdateStore>>,
    push_streams: Arc<connectivity::PushRegistry>,
    syslog_output: std::sync::OnceLock<Arc<crate::forward::Forwarder>>,
    event_sink: std::sync::OnceLock<EventSink>,
}

/// Told about every newly stored agent event.
pub(crate) type EventSink = Arc<dyn Fn(TenantId, &palisade_proto::events::Event) + Send + Sync>;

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
        Self::with_store(
            DeviceStore::Local(store),
            repo,
            authority,
            pepper,
            clock,
            settings,
        )
    }

    /// A Postgres-backed service over `db`, `repo` and `authority`.
    pub fn new_postgres(
        db: crate::db::Database,
        repo: Arc<dyn FileRepository>,
        authority: Arc<Authority>,
        pepper: code::Pepper,
        clock: Arc<dyn Clock + Send + Sync>,
        settings: EnrolSettings,
    ) -> Arc<Self> {
        Self::with_store(
            DeviceStore::Postgres(PgEnrolStore::new(db)),
            repo,
            authority,
            pepper,
            clock,
            settings,
        )
    }

    fn with_store(
        store: DeviceStore,
        repo: Arc<dyn FileRepository>,
        authority: Arc<Authority>,
        pepper: code::Pepper,
        clock: Arc<dyn Clock + Send + Sync>,
        settings: EnrolSettings,
    ) -> Arc<Self> {
        let per_source = settings.enrol_per_source_per_minute.max(1);
        Arc::new(Self {
            store,
            repo,
            authority,
            pepper,
            clock,
            settings,
            signed_commands: commands::CommandStore::default(),
            command_nudges: tokio::sync::broadcast::channel(256).0,
            by_source: Limiter::new(per_source, Duration::from_secs(60)),
            by_code: Limiter::new(CODE_LIMIT_PER_HOUR, Duration::from_secs(3600)),
            escrow_sessions: Mutex::default(),
            quarantine_policies: Mutex::default(),
            policy_db: std::sync::OnceLock::new(),
            policy_nudges: tokio::sync::broadcast::channel(256).0,
            health: std::sync::OnceLock::new(),
            events: std::sync::OnceLock::new(),
            hits: std::sync::OnceLock::new(),
            inventory: std::sync::OnceLock::new(),
            unlock: std::sync::OnceLock::new(),
            updates: std::sync::OnceLock::new(),
            push_streams: Arc::default(),
            syslog_output: std::sync::OnceLock::new(),
            event_sink: std::sync::OnceLock::new(),
        })
    }

    async fn scoped_device(
        &self,
        tenant: TenantId,
        id: HostId,
    ) -> Result<Option<DeviceRecord>, crate::db::DbError> {
        match &self.store {
            DeviceStore::Postgres(pg) => pg.device(tenant, id).await,
            DeviceStore::Local(store) => Ok(store.device(id).filter(|r| r.tenant == tenant)),
        }
    }

    async fn remember_nonce(
        &self,
        nonce: &[u8],
        now: Timestamp,
        expires: Timestamp,
    ) -> Result<bool, crate::db::DbError> {
        match &self.store {
            DeviceStore::Postgres(pg) => pg.remember_nonce(nonce, now, expires).await,
            DeviceStore::Local(store) => Ok(store.remember_nonce(nonce, now, expires)),
        }
    }

    async fn revocations(
        &self,
        tenant: TenantId,
    ) -> Result<(u64, Vec<RevokedCertEntry>), crate::db::DbError> {
        match &self.store {
            DeviceStore::Postgres(pg) => pg.revocations(tenant).await,
            DeviceStore::Local(store) => Ok(store.revocation_snapshot(Some(tenant))),
        }
    }

    /// The authority that signs policy.
    pub(crate) fn authority(&self) -> &Authority {
        &self.authority
    }

    /// The Postgres store, if devices are kept there.
    pub(crate) fn postgres(&self) -> Option<&PgEnrolStore> {
        match &self.store {
            DeviceStore::Postgres(pg) => Some(pg),
            DeviceStore::Local(_) => None,
        }
    }

    /// The server's clock.
    pub(crate) fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Whether `device` holds a push stream to this server.
    pub(crate) fn push_connected(&self, device: HostId) -> bool {
        self.push_streams.connected(device)
    }

    /// The check-in interval agents are given, in seconds.
    pub(crate) const fn checkin_interval_s(&self) -> u32 {
        self.settings.checkin_interval_s
    }

    /// Makes a registration code. Only its hash is kept.
    pub(crate) fn new_code(&self) -> Result<(code::Code, Sha256Hex), String> {
        let code = code::generate(code::DEFAULT_LEN).map_err(|e| format!("{e:?}"))?;
        let hash = self.pepper.hash(&code);
        Ok((code, hash))
    }

    /// Tells a device, or the connected devices of a group, to fetch their
    /// policy.
    pub(crate) fn nudge_policy(&self, tenant: TenantId, device_or_group: Uuid7) {
        let _ = self.policy_nudges.send((tenant, device_or_group));
    }

    fn health(&self) -> &health::Store {
        self.health.get_or_init(health::Store::default)
    }

    /// Selects the PostgreSQL signed policy store for operator publication and device delivery.
    pub fn set_policy_database(&self, db: crate::db::Database) -> bool {
        matches!(&self.store, DeviceStore::Local(_))
            && self.policy_db.set(PgEnrolStore::new(db)).is_ok()
    }

    fn policy_store(&self) -> DeviceStore {
        self.policy_db.get().map_or_else(
            || self.store.clone(),
            |pg| DeviceStore::Postgres(pg.clone()),
        )
    }

    /// The bundle `device` should run.
    async fn device_bundle(
        &self,
        device: &DeviceRecord,
        base: Option<Sha256Hex>,
    ) -> Result<Option<Published>, crate::db::DbError> {
        if let DeviceStore::Postgres(pg) = &self.store {
            return self.device_policy(pg, device).await;
        }
        if device.quarantined {
            return Ok(self.quarantine_policy(device.tenant, device.group));
        }
        match self.policy_store() {
            DeviceStore::Postgres(pg) => pg.published(device.tenant, device.group).await,
            DeviceStore::Local(store) => {
                Ok(store
                    .published(device.tenant, device.group)
                    .map(|published| Published {
                        envelope: store
                            .policy_bytes(device.tenant, device.group, base)
                            .unwrap_or_else(|| Arc::clone(&published.envelope)),
                        ..published
                    }))
            }
        }
    }

    async fn policy_head(
        &self,
        device: &DeviceRecord,
    ) -> Result<Option<(u64, Sha256Hex)>, crate::db::DbError> {
        Ok(self
            .device_bundle(device, None)
            .await?
            .map(|p| (p.version, p.bundle_hash)))
    }

    /// Selects persistent health storage before serving the first check-in.
    pub fn set_health_store(&self, store: health::Store) -> bool {
        self.health.set(store).is_ok()
    }

    /// Turns on local event ingest into `events`. Until it is called on a local store,
    /// `POST /v1/events` answers `not_found`. Returns `false`, changing
    /// nothing, if ingest was already on.
    pub fn set_events(&self, events: Arc<dyn EventStore>) -> bool {
        matches!(&self.store, DeviceStore::Local(_)) && self.events.set(events).is_ok()
    }

    /// Forwards every newly stored agent event to syslog (#198). Returns
    /// `false`, changing nothing, if a forwarder was attached already.
    pub fn set_syslog_output(&self, forwarder: Arc<crate::forward::Forwarder>) -> bool {
        self.syslog_output.set(forwarder).is_ok()
    }

    /// Calls `sink` with every newly stored agent event. Only the first call
    /// has an effect.
    pub(crate) fn set_event_sink(&self, sink: EventSink) {
        let _ = self.event_sink.set(sink);
    }

    /// Enables local hit ingestion. PostgreSQL-backed devices always use durable history.
    pub fn set_hits(&self, hits: Arc<crate::analytics::routes::MemoryHitStore>) -> bool {
        matches!(&self.store, DeviceStore::Local(_)) && self.hits.set(hits).is_ok()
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

    /// The break-glass unlock service, when `enrol.unlock_key_file` is set.
    pub(crate) fn unlock(&self) -> Option<&Arc<crate::unlock::UnlockService>> {
        self.unlock.get()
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

    /// The routes for the admin listener: enrolment, device-secret escrow key
    /// exchange, and expired-certificate grace re-enrolment.
    pub fn admin_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route(comms::PATH_ESCROW_KEY, get(escrow_key))
            .route(comms::PATH_ENROL, post(enrol))
            .route(comms::PATH_REENROL, post(reenrol))
            .with_state(Arc::clone(self))
    }

    /// Authenticated operator management routes for registration codes, device
    /// lifecycle (revoke, quarantine, unquarantine, stale cleanup), and
    /// revocation list inspection (#223).
    pub fn operator_routes(self: &Arc<Self>, tokens: Arc<dyn crate::token::TokenStore>) -> Router {
        admin::routes(Arc::clone(self), tokens)
    }

    /// The routes for the agent listener: check-in, renewal, policy, trust set,
    /// relay revocation sync (#223), signed update artefacts (#66) and the file
    /// repository (#64).
    pub fn agent_routes(self: &Arc<Self>) -> Router {
        let uploads = Router::new()
            .route(comms::ingest::PATH_EVENTS, post(ingest_events))
            .route(comms::inventory::PATH_INVENTORY, post(inventory::ingest))
            .route(
                comms::inventory::PATH_INVENTORY_RECONCILE,
                post(inventory::reconcile),
            )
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
            .route(comms::PATH_DEREGISTER, post(deregister))
            .route(comms::PATH_HITS, post(ingest_hits))
            .route(comms::PATH_RENEW, post(renew))
            .route(comms::PATH_POLICY, get(policy))
            .route(comms::PATH_TRUST, get(trust))
            .route(comms::PATH_REVOCATIONS, get(revocations))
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
            .route(
                palisade_proto::pki::unlock::recovery::PATH_RECOVERY_GRANT,
                post(recovery_grant),
            )
            .merge(uploads)
            .with_state(Arc::clone(self))
    }

    /// Revokes `device` at the current clock time, updating the relay
    /// revocation list immediately (#223).
    pub async fn revoke_device(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<bool, crate::db::DbError> {
        let now = self.clock.now();
        let revoked = match &self.store {
            DeviceStore::Postgres(pg) => pg.revoke_device(tenant, device, now).await?,
            DeviceStore::Local(store) => {
                self.scoped_device(tenant, device).await?.is_some()
                    && store.revoke_device_at(device, now)
            }
        };
        if revoked {
            tracing::info!(
                event = "device.revoked",
                device = %device.0,
                "device revoked"
            );
        }
        Ok(revoked)
    }

    /// Runs the stale-device cleanup sweep using the configured thresholds (#223).
    pub async fn sweep_stale(
        &self,
        tenant: TenantId,
    ) -> Result<StaleCleanupReport, crate::db::DbError> {
        let now = self.clock.now();
        let stale_micros = i64::from(self.settings.stale_after_days).saturating_mul(MICROS_PER_DAY);
        let delete_micros =
            i64::from(self.settings.delete_stale_after_days).saturating_mul(MICROS_PER_DAY);
        let report = match &self.store {
            DeviceStore::Postgres(pg) => pg.sweep(tenant, now, stale_micros, delete_micros).await?,
            DeviceStore::Local(store) => {
                store.sweep_stale(Some(tenant), now, stale_micros, delete_micros)
            }
        };
        if !report.marked_stale.is_empty() || !report.deleted.is_empty() {
            tracing::info!(
                event = "device.stale_sweep",
                marked_stale = report.marked_stale.len(),
                deleted = report.deleted.len(),
                "stale device cleanup sweep completed"
            );
        }
        Ok(report)
    }

    /// Returns a signed lockdown policy bundle for a quarantined device's
    /// `(tenant, group)`, caching it per `(tenant, group)`.
    pub(super) fn quarantine_policy(&self, tenant: TenantId, group: Uuid7) -> Option<Published> {
        {
            let guard = self
                .quarantine_policies
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = guard.get(&(tenant, group)) {
                return Some(cached.clone());
            }
        }
        if !self.authority.can_sign_policy() {
            return None;
        }
        let published =
            match self
                .authority
                .sign_quarantine_lockdown_policy(tenant, group, self.clock.now())
            {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(error = %e, "failed to sign quarantine lockdown policy");
                    return None;
                }
            };
        let mut guard = self
            .quarantine_policies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert((tenant, group), published.clone());
        Some(published)
    }

    /// Builds a signed revocation list for one tenant for relay sync (#223).
    pub(super) async fn build_revocation_list(
        &self,
        tenant: TenantId,
    ) -> Option<RevocationListResponse> {
        let now = self.clock.now();
        let next_update =
            Timestamp::from_unix_micros(now.unix_micros().saturating_add(CRL_NEXT_UPDATE_MICROS))?;
        let (version, entries) = self.revocations(tenant).await.ok()?;
        let crl_entries: Vec<Revoked> = entries
            .iter()
            .map(|e| Revoked {
                serial: e.serial.clone(),
                revoked_at: e.revoked_at,
                reason: None,
            })
            .collect();
        let crl_der = self
            .authority
            .issue_crl(version.max(1), now, next_update, &crl_entries)
            .ok()?;
        let revoked: Vec<RevokedSerialEntry> = entries
            .into_iter()
            .take(MAX_REVOCATION_ENTRIES)
            .filter_map(|e| {
                Some(RevokedSerialEntry {
                    device_id: e.device,
                    serial_hex: Text::new(encode_hex(&e.serial)).ok()?,
                    revoked_at: e.revoked_at,
                })
            })
            .collect();
        Some(RevocationListResponse {
            version,
            issued_at: now,
            next_update,
            crl_der: Base64::new(crl_der).ok()?,
            revoked: BoundedVec::new(revoked).ok()?,
        })
    }

    /// Queues a command for `device`, delivered with its next check-in.
    /// Returns `false` if the device is not enrolled or is revoked. File
    /// requests are logged for the admin audit.
    pub async fn queue_command(
        &self,
        tenant: TenantId,
        device: HostId,
        command: comms::repo::Command,
    ) -> Result<bool, crate::db::DbError> {
        let Some(record) = self
            .scoped_device(tenant, device)
            .await?
            .filter(|d| !d.revoked)
        else {
            return Ok(false);
        };
        if let comms::repo::Command::UploadFile(request) = &command {
            repo::log_request(device, request);
        }
        self.repo.queue_command(record.tenant, device, command);
        let _ = self.command_nudges.send((record.tenant, device));
        Ok(true)
    }

    /// Signs and queues a server command for `device` (`GetCommands` / `AckCommands`, #62).
    ///
    /// # Errors
    ///
    /// Returns [`authority::AuthorityError`] if the device is unknown/revoked,
    /// the TTL is invalid, or signing fails.
    pub async fn queue_signed_command(
        &self,
        tenant: TenantId,
        device: HostId,
        action: comms::commands::CommandAction,
        ttl: Duration,
    ) -> Result<Uuid7, authority::AuthorityError> {
        let Some(record) = self
            .scoped_device(tenant, device)
            .await
            .map_err(|e| authority::AuthorityError(e.to_string()))?
            .filter(|d| !d.revoked)
        else {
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
    pub async fn queue_signed_envelope(
        &self,
        tenant: TenantId,
        device: HostId,
        command_id: Uuid7,
        envelope: comms::commands::CommandEnvelope,
    ) -> Result<bool, crate::db::DbError> {
        let Some(record) = self
            .scoped_device(tenant, device)
            .await?
            .filter(|d| !d.revoked)
        else {
            return Ok(false);
        };
        self.signed_commands
            .enqueue(record.tenant, device, command_id, envelope);
        let _ = self.command_nudges.send((record.tenant, device));
        Ok(true)
    }

    /// Where signed command `command_id` for `(tenant, device)` stands, or
    /// `None` when it is unknown (#240's remote console confirms a
    /// requested check-in by it).
    #[must_use]
    pub fn signed_command_state(
        &self,
        tenant: TenantId,
        device: HostId,
        command_id: Uuid7,
    ) -> Option<commands::CommandState> {
        self.signed_commands.state(tenant, device, command_id)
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
    async fn device(&self, cert: Option<&ClientCert>) -> Result<DeviceRecord, Refusal> {
        let (presented, _) = presented_certificate(cert)?;
        self.current_device(&presented).await.inspect_err(|e| {
            if *e == Refusal::Rejected {
                tracing::warn!(
                    event = "device.rejected",
                    "a certificate that is not a current device certificate was refused"
                );
            }
        })
    }

    async fn current_device(
        &self,
        presented: &store::PresentedCertificate,
    ) -> Result<DeviceRecord, Refusal> {
        let record = match &self.store {
            DeviceStore::Postgres(pg) => match pg.issuer(presented).await.map_err(Refusal::from)? {
                Some(tenant) => pg
                    .device(tenant, presented.device)
                    .await
                    .map_err(Refusal::from)?,
                None => None,
            },
            DeviceStore::Local(store) => {
                store.device_by_certificate(&presented.serial, &presented.key_sha256)
            }
        };
        record
            .filter(|d| {
                !d.revoked
                    && d.device == presented.device
                    && d.serial == presented.serial
                    && d.key_sha256 == presented.key_sha256
            })
            .ok_or(Refusal::Rejected)
    }
}

fn store_failure(error: crate::db::DbError) -> StatusCode {
    tracing::error!(%error, "enrolment store unavailable");
    StatusCode::SERVICE_UNAVAILABLE
}

fn presented_certificate(
    cert: Option<&ClientCert>,
) -> Result<(store::PresentedCertificate, i64), Refusal> {
    let invalid = || Refusal::Unauthorized;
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

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// A refusal before it becomes a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Unauthorized,
    Rejected,
    Unavailable,
}

impl From<crate::db::DbError> for Refusal {
    fn from(error: crate::db::DbError) -> Self {
        store_failure(error);
        Self::Unavailable
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => refuse(StatusCode::UNAUTHORIZED, ErrorCode::DeviceRejected),
            Self::Rejected => refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected),
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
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

async fn escrow_key(
    State(svc): State<Arc<EnrolService>>,
    Extension(Peer(peer)): Extension<Peer>,
) -> Response {
    let now = svc.clock.now();
    let source = peer.ip();
    if let Err(retry) = svc.by_source.check(&source, now) {
        tracing::warn!(event = "enrol.rejected.ratelimit", %source, "escrow-key rate limit (source)");
        return rate_limited(retry);
    }
    let Ok(session) = EscrowSession::generate() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let offer = session.offer();
    let Some(expires_at) =
        Timestamp::from_unix_micros(now.unix_micros().saturating_add(ESCROW_SESSION_TTL_MICROS))
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    {
        let mut guard = svc
            .escrow_sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, entry| entry.expires_at > now);
        if guard.len() >= MAX_ESCROW_SESSIONS
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key_id, _)| *key_id)
        {
            guard.remove(&oldest);
        }
        guard.insert(
            offer.key_id,
            PendingEscrow {
                session,
                expires_at,
            },
        );
    }
    let response = (|| {
        Some(EscrowKeyResponse {
            key_id: Base64::new(offer.key_id.to_vec()).ok()?,
            public_key: Base64::new(offer.public_point.to_vec()).ok()?,
            expires_at,
        })
    })();
    match response {
        Some(r) => json_response(&r),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn enrol(
    State(svc): State<Arc<EnrolService>>,
    Extension(Peer(peer)): Extension<Peer>,
    headers: HeaderMap,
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
    if !store_result!(
        svc.remember_nonce(payload.nonce.as_bytes(), now, nonce_expiry)
            .await
    ) {
        tracing::warn!(event = "enrol.rejected.replay", %source, "enrolment refused: replayed request");
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    let key_sha256 = spki_sha256(key.spki_der());
    let escrowed_device_secret = if let Some(escrowed) = &payload.escrowed_secret {
        let Ok(key_id): Result<[u8; palisade_proto::pki::escrow::KEY_ID_LEN], _> =
            escrowed.key_id.as_bytes().try_into()
        else {
            return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
        };
        let Ok(ephemeral_point): Result<[u8; 97], _> = escrowed.ephemeral_key.as_bytes().try_into()
        else {
            return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
        };
        let pending = {
            let mut guard = svc
                .escrow_sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.retain(|_, entry| entry.expires_at > now);
            guard.remove(&key_id)
        };
        let Some(pending) = pending else {
            tracing::warn!(
                event = "enrol.rejected.escrow",
                %source,
                "enrolment refused: unknown or expired escrow session"
            );
            return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
        };
        let sealed = EscrowSealed {
            key_id,
            ephemeral_point,
            ciphertext: escrowed.ciphertext.as_bytes().to_vec(),
        };
        let Ok(secret) = pending.session.open(&key_sha256, &sealed) else {
            tracing::warn!(
                event = "enrol.rejected.escrow",
                %source,
                "enrolment refused: invalid escrowed device secret"
            );
            return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
        };
        Some(secret)
    } else {
        None
    };
    let Ok(code) = code::normalise(payload.code.as_str()) else {
        tracing::warn!(event = "enrol.rejected.code", %source, "enrolment refused: code");
        return refuse(StatusCode::FORBIDDEN, ErrorCode::CodeRejected);
    };
    let hash = svc.pepper.hash(&code);
    if let Err(retry) = svc.by_code.check(&hash, now) {
        tracing::warn!(event = "enrol.rejected.ratelimit", %source, "enrolment rate limit (code)");
        return rate_limited(retry);
    }
    enum Admission<'a> {
        Local(&'a dyn EnrolStore),
        Postgres(crate::db::TenantTx),
    }
    let permit = match &svc.store {
        DeviceStore::Postgres(pg) => pg
            .begin_enrol(&hash, source, payload.key_protection, now)
            .await
            .map(|(r, tx)| (r, Admission::Postgres(tx))),
        DeviceStore::Local(store) => store
            .consume_code(&hash, source, payload.key_protection, now)
            .map(|r| (r, Admission::Local(store.as_ref())))
            .map_err(Ok),
    };
    let (record, mut transaction) = match permit {
        Ok(permit) => permit,
        Err(Err(e)) => return store_failure(e).into_response(),
        Err(Ok(CodeRefusal::Rejected)) => {
            tracing::warn!(event = "enrol.rejected.code", %source, "enrolment refused: code");
            return refuse(StatusCode::FORBIDDEN, ErrorCode::CodeRejected);
        }
        Err(Ok(CodeRefusal::Source)) => {
            tracing::warn!(event = "enrol.rejected.source", %source, "enrolment refused: source address");
            return refuse(StatusCode::FORBIDDEN, ErrorCode::SourceRejected);
        }
        Err(Ok(CodeRefusal::HardwareKey)) => {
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
    let enrolled = DeviceRecord {
        device,
        tenant: record.tenant,
        group: record.group,
        key_sha256,
        serial: cert.serial().to_vec(),
        key_protection: payload.key_protection,
        hostname: payload.facts.hostname.to_string(),
        vdi_clone: false,
        template_id: None,
        enrolled_at: now,
        last_seen: None,
        revoked: false,
        quarantined: false,
        duplicate_suspected: false,
        smbios_uuid: payload
            .facts
            .smbios_uuid
            .as_ref()
            .map(|u| u.as_str().to_owned()),
        macs: payload
            .facts
            .macs
            .iter()
            .map(|m| m.as_str().to_owned())
            .collect(),
        last_ip: Some(source),
        cert_expires_at: Some(cert.validity().not_after()),
        stale_at: None,
        replaced_by: None,
    };
    let retired_count = match &mut transaction {
        Admission::Postgres(tx) => {
            let arch = payload
                .facts
                .arch
                .as_ref()
                .map(|value| crate::baseline::signed::normalise_arch(value.as_str()))
                .filter(|arch| !arch.is_empty() && !arch.chars().any(char::is_control));
            let domain = payload
                .facts
                .domain
                .as_ref()
                .map(|value| value.as_str().trim())
                .filter(|d| !d.is_empty() && !d.chars().any(char::is_control));
            let hardware_serial = payload
                .facts
                .serial
                .as_ref()
                .map(|value| value.as_str().trim())
                .filter(|s| !s.is_empty() && !s.chars().any(char::is_control));
            let meta = pg_store::EnrolMetadata {
                arch: arch.as_deref(),
                domain,
                hardware_serial,
            };
            store_result!(
                PgEnrolStore::enrol_device(tx, &enrolled, meta, record.permit_replace).await
            )
        }
        Admission::Local(store) => {
            let count = if record.permit_replace {
                store
                    .replace_vdi_hostname(
                        record.tenant,
                        record.group,
                        &enrolled.hostname,
                        device,
                        now,
                    )
                    .len() as u64
            } else {
                0
            };
            store.add_device(enrolled.clone());
            count
        }
    };
    let daily_code_secret = {
        let pg_tx = match &mut transaction {
            Admission::Postgres(tx) => Some(tx),
            Admission::Local(_) => None,
        };
        match (svc.unlock.get(), escrowed_device_secret) {
            (Some(unlock), Some(secret)) => {
                if let Err(e) = unlock
                    .escrow_device_daily_secret_in_tx(
                        record.tenant,
                        device,
                        device.0,
                        secret,
                        pg_tx,
                    )
                    .await
                {
                    tracing::error!(
                        error = %e,
                        device = %device.0,
                        "failed to store device-escrowed daily-code secret at enrolment"
                    );
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                None
            }
            (Some(unlock), None) => {
                match unlock
                    .enroll_device_daily_secret_in_tx(record.tenant, device, device.0, pg_tx)
                    .await
                {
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
                }
            }
            (None, _) => None,
        }
    };
    let mut chain = vec![cert.der().to_vec()];
    chain.extend(svc.authority.chain());
    let response = (|| {
        Some(EnrolResponse {
            policy_head: None,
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
    let Some(response) = response else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if let Admission::Postgres(tx) = transaction {
        store_result!(tx.commit().await);
    }
    if retired_count > 0 {
        tracing::info!(
            event = "device.vdi_replaced", device = %device.0, tenant = %record.tenant.0,
            group = %record.group, retired_count, "VDI permit_replace retired prior device record(s)"
        );
    }
    tracing::info!(
        event = "enrol.succeeded", device = %device.0, tenant = %record.tenant.0,
        group = %record.group, key_protection = ?payload.key_protection, %source, "device enrolled"
    );
    let mut response = response;
    if headers
        .get(comms::ENROL_POLICY_HEADER)
        .is_some_and(|v| v == "1")
    {
        // Admission has committed. An unavailable optional publication store must
        // not lose the newly issued credential or the registration code use.
        match svc.policy_head(&enrolled).await {
            Ok(head) => {
                response.policy_head = head.map(|(version, bundle_hash)| comms::PolicyHead {
                    version,
                    bundle_hash,
                })
            }
            Err(error) => tracing::warn!(%error, "group policy head unavailable at enrolment"),
        }
    }
    json_response(&response)
}

async fn reenrol(
    State(svc): State<Arc<EnrolService>>,
    Extension(Peer(peer)): Extension<Peer>,
    body: Bytes,
) -> Response {
    let now = svc.clock.now();
    let source = peer.ip();
    if let Err(retry) = svc.by_source.check(&source, now) {
        tracing::warn!(event = "enrol.rejected.ratelimit", %source, "re-enrolment rate limit (source)");
        return rate_limited(retry);
    }
    if !svc.settings.allow_reenrol_on_expiry {
        tracing::warn!(event = "reenrol.rejected.disabled", %source, "expired-certificate grace re-enrolment is disabled");
        return refuse(StatusCode::FORBIDDEN, ErrorCode::ReenrolDisabled);
    }
    if body.len() > comms::MAX_ENROL_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(request) = serde_json::from_slice::<ReenrolRequest>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let Ok((payload, new_key, prev_key)) = request.open() else {
        tracing::warn!(event = "reenrol.rejected.proof", %source, "re-enrolment refused: invalid dual proof of possession");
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
    if !store_result!(
        svc.remember_nonce(payload.nonce.as_bytes(), now, nonce_expiry)
            .await
    ) {
        tracing::warn!(event = "reenrol.rejected.replay", %source, "re-enrolment refused: replayed request");
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    }
    let old_serial = payload.expired_serial.as_bytes();
    let old_key_sha256 = spki_sha256(prev_key.spki_der());
    let new_key_sha256 = spki_sha256(new_key.spki_der());
    let grace_micros = i64::from(svc.settings.reenrol_grace_days).saturating_mul(MICROS_PER_DAY);
    let existing = match &svc.store {
        DeviceStore::Postgres(pg) => {
            let presented = store::PresentedCertificate {
                device: payload.device_id,
                serial: old_serial.to_vec(),
                key_sha256: old_key_sha256,
            };
            match store_result!(pg.issuer(&presented).await) {
                Some(tenant) => store_result!(pg.device(tenant, payload.device_id).await),
                None => None,
            }
        }
        DeviceStore::Local(store) => store.device(payload.device_id),
    };
    let Some(existing) = existing else {
        return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected);
    };
    if existing.revoked
        || existing.serial.as_slice() != old_serial
        || existing.key_sha256 != old_key_sha256
    {
        tracing::warn!(
            event = "reenrol.rejected.device",
            device = %payload.device_id.0,
            %source,
            "re-enrolment refused: revoked or unknown device certificate"
        );
        return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected);
    }
    if existing.key_protection == comms::KeyProtection::Hardware
        && payload.key_protection != comms::KeyProtection::Hardware
    {
        tracing::warn!(
            event = "reenrol.rejected.hardware_downgrade",
            device = %payload.device_id.0,
            %source,
            "re-enrolment refused: cannot downgrade hardware-backed key to software"
        );
        return refuse(StatusCode::FORBIDDEN, ErrorCode::HardwareKeyRequired);
    }
    let Some(exp) = existing.cert_expires_at else {
        tracing::warn!(
            event = "reenrol.rejected.no_expiry",
            device = %payload.device_id.0,
            %source,
            "re-enrolment refused: device certificate has no recorded expiry"
        );
        return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected);
    };
    let past_expiry = now.unix_micros().saturating_sub(exp.unix_micros());
    if past_expiry < 0 || past_expiry > grace_micros {
        tracing::warn!(
            event = if past_expiry < 0 {
                "reenrol.rejected.not_expired"
            } else {
                "reenrol.rejected.grace_expired"
            },
            device = %payload.device_id.0,
            %source,
            "re-enrolment refused: certificate not within expired grace period"
        );
        return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected);
    }
    let cert = match svc.authority.issue_device(
        &new_key,
        existing.device,
        existing.tenant,
        now,
        svc.settings.cert_days,
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, device = %existing.device.0, "device re-enrolment issuance failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let renewed = match &svc.store {
        DeviceStore::Postgres(pg) => store_result!(
            pg.rotate_current(
                &existing,
                new_key_sha256,
                cert.serial(),
                payload.key_protection,
                cert.validity().not_after(),
                now,
                None,
                Some(grace_micros)
            )
            .await
        ),
        DeviceStore::Local(store) => store
            .reenrol_expired(
                existing.device,
                old_serial,
                &old_key_sha256,
                new_key_sha256,
                cert.serial().to_vec(),
                payload.key_protection,
                cert.validity().not_after(),
                now,
                grace_micros,
            )
            .is_some(),
    };
    if !renewed {
        return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected);
    }
    tracing::info!(
        event = "device.cert_reenrolled",
        device = %existing.device.0,
        tenant = %existing.tenant.0,
        %source,
        "expired device certificate re-enrolled within grace period"
    );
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
    let current = svc.current_device(&presented).await;
    if let Err(r @ Refusal::Unavailable) = current {
        return r.into_response();
    }
    let recover = || async {
        match &svc.store {
            DeviceStore::Postgres(pg) => match pg.issuer(&presented).await? {
                Some(t) => {
                    pg.recover(t, &presented, &replacement, payload.key_protection, now)
                        .await
                }
                None => Ok(None),
            },
            DeviceStore::Local(store) => {
                Ok(store.recover_renewal(&presented, &replacement, payload.key_protection, now))
            }
        }
    };
    let recovered = if current.is_err() {
        match store_result!(recover().await) {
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
    if !store_result!(
        svc.remember_nonce(payload.nonce.as_bytes(), now, nonce_expiry)
            .await
    ) {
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
    if device.key_protection == comms::KeyProtection::Hardware
        && payload.key_protection != comms::KeyProtection::Hardware
    {
        tracing::warn!(
            event = "renew.rejected.hardware_downgrade",
            device = %device.device.0,
            "certificate renewal refused: cannot downgrade hardware-backed key to software"
        );
        return refuse(StatusCode::FORBIDDEN, ErrorCode::HardwareKeyRequired);
    }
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
    let rotated = match &svc.store {
        DeviceStore::Postgres(pg) => store_result!(
            pg.rotate_current(
                &device,
                replacement,
                cert.serial(),
                payload.key_protection,
                cert.validity().not_after(),
                now,
                Some((expires, &response)),
                None
            )
            .await
        ),
        DeviceStore::Local(store) => store.rotate_certificate(
            &device,
            replacement,
            cert.serial().to_vec(),
            payload.key_protection,
            expires,
            response.clone(),
        ),
    };
    if !rotated {
        // A concurrent retry with a fresh nonce may have committed first.
        return match store_result!(recover().await) {
            Some(winner) => json_response(winner.as_ref()),
            None => refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected),
        };
    }
    if let DeviceStore::Local(store) = &svc.store {
        store.update_cert_expiry(device.device, cert.validity().not_after());
    }
    tracing::info!(event = "device.cert_renewed", device = %device.device.0,
        tenant = %device.tenant.0, "device certificate renewed");
    json_response(response.as_ref())
}

async fn deregister(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > comms::MAX_DEREGISTER_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(request) = serde_json::from_slice::<DeregisterRequest>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let already_revoked = !store_result!(svc.revoke_device(device.tenant, device.device).await);
    tracing::info!(
        event = "device.deregistered",
        device = %device.device.0,
        tenant = %device.tenant.0,
        reason = request.reason.as_str(),
        agent_version = request.agent_version.as_str(),
        already_revoked,
        "device deregistered on authorised uninstall"
    );
    json_response(&DeregisterResponse {
        device_id: device.device,
        already_revoked,
    })
}

async fn check_in(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    peer: Option<Extension<Peer>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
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
    if let Some(defaults) = report.mode.as_ref().and_then(|m| m.class_defaults.as_ref()) {
        let mut seen = std::collections::BTreeSet::new();
        if Some(defaults.policy_version) != report.policy_version
            || Some(defaults.bundle_hash) != report.bundle_hash
            || defaults.modes.is_empty()
            || !defaults
                .modes
                .iter()
                .all(|entry| seen.insert(entry.object_type))
        {
            return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
        }
    }
    let origin = headers
        .get(comms::IMAGE_ORIGIN_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(comms::ImageOrigin::parse);
    let ip = peer.map(|Extension(Peer(addr))| addr.ip());
    let macs: Vec<String> = report.macs.iter().map(|m| m.as_str().to_owned()).collect();
    let window = i64::try_from(svc.settings.duplicate_window_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000_000);
    let smbios = report.smbios_uuid.as_ref().map(|u| u.as_str());
    let (device, reason) = match &svc.store {
        DeviceStore::Postgres(pg) => match store_result!(
            pg.check_in(
                &device,
                now,
                origin,
                ip,
                smbios,
                &macs,
                window,
                svc.settings.auto_quarantine_duplicates,
                &report,
            )
            .await
        ) {
            Some(result) => result,
            None => return refuse(StatusCode::FORBIDDEN, ErrorCode::DeviceRejected),
        },
        DeviceStore::Local(store) => {
            let reason = ip.and_then(|ip| {
                store.record_checkin_fingerprint(
                    device.device,
                    now,
                    ip,
                    smbios,
                    &macs,
                    window,
                    svc.settings.auto_quarantine_duplicates,
                )
            });
            store.touch_with_origin(device.device, now, origin);
            (store.device(device.device).unwrap_or(device), reason)
        }
    };
    if let Some(reason) = reason {
        tracing::warn!(
            event = "device.duplicate_suspected",
            device = %device.device.0,
            tenant = %device.tenant.0,
            reason = reason.as_str(),
            auto_quarantined = svc.settings.auto_quarantine_duplicates,
            "suspected duplicate / cloned device identity detected"
        );
    }
    // Health is diagnostic. Bound the wait even when the database stops
    // replying; the next full check-in carries current diagnostics again.
    let health_write = svc.health().record_checkin(
        device.tenant,
        device.device,
        now,
        report.health,
        report.detail.as_ref(),
        report.health_version,
        report.health_delta.as_ref(),
        report.mode.as_ref(),
    );
    let resync_health =
        match tokio::time::timeout(std::time::Duration::from_secs(1), health_write).await {
            Ok(Ok(needs_resync)) => needs_resync,
            _ => {
                tracing::warn!(event = "agent.health_write_failed", device = %device.device.0,
                "could not store the check-in health report");
                false
            }
        };
    tracing::info!(
        event = "agent.checkin",
        device = %device.device.0,
        policy_version = report.policy_version,
        bundle_hash = ?report.bundle_hash,
        signature_mode = ?report.signature_mode,
        device_mode = ?report.mode.as_ref().map(|mode| mode.mode),
        policy_status = ?report.policy_status,
        trust_version = report.trust_version,
        health = ?report.health,
        quarantined = device.quarantined,
        "check-in"
    );
    let policy_head = match svc.policy_head(&device).await {
        Ok(head) => head,
        Err(e) => return store_failure(e).into_response(),
    };
    let (revoked_unlock_nonces, cli_lockout_reset_id, release_command) =
        if let Some(unlock) = svc.unlock.get() {
            let confirmed: Vec<[u8; 16]> = report
                .confirmed_unlock_revocations
                .iter()
                .filter_map(|b| <[u8; 16]>::try_from(b.as_bytes()).ok())
                .collect();
            if !confirmed.is_empty()
                && unlock
                    .confirm_revocations(device.tenant, device.device, &confirmed)
                    .await
                    .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            if let Some(reset_id) = report.confirmed_cli_lockout_reset
                && unlock
                    .confirm_cli_lockout_reset(device.tenant, device.device, reset_id)
                    .await
                    .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            if let Some(nonce_b64) = &report.confirmed_release_nonce
                && let Ok(nonce) = <[u8; 16]>::try_from(nonce_b64.as_bytes())
                && unlock
                    .confirm_release_command(device.tenant, device.device, &nonce)
                    .await
                    .is_err()
            {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let Ok(pending) = unlock
                .pending_revocations(device.tenant, device.device)
                .await
            else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let pending: Vec<Base64<16>> = pending
                .into_iter()
                .take(comms::MAX_UNLOCK_REVOCATIONS)
                .filter_map(|n| Base64::new(n.to_vec()).ok())
                .collect();
            let Ok(reset) = unlock
                .pending_cli_lockout_reset(device.tenant, device.device)
                .await
            else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let Ok(release_bytes) = unlock
                .pending_release_command(device.tenant, device.device)
                .await
            else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let release = release_bytes.and_then(|bytes| Base64::new(bytes).ok());
            (BoundedVec::new(pending).unwrap_or_default(), reset, release)
        } else {
            (BoundedVec::default(), None, None)
        };
    let update_offer = if let Some(updates) = svc.updates.get() {
        let fleet_size = match &svc.store {
            DeviceStore::Postgres(pg) => store_result!(pg.active_count(device.tenant).await),
            DeviceStore::Local(store) => store.active_device_count(device.tenant),
        };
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
                    fleet_size,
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
            // Reasons are bounded endpoint diagnostics. Use the same credential
            // scrubber as health reports before admitting them to server logs.
            let failure_reason = ur
                .reason
                .as_ref()
                .filter(|_| ur.state == palisade_proto::update::UpdateState::Failed)
                .and_then(|reason| {
                    comms::health::privacy::health_redactor()
                        .ok()
                        .map(|r| r.redact(reason.as_str()))
                });
            tracing::info!(
                event = "agent.update_report",
                tenant = %device.tenant.0,
                rollout = outcome.matched_rollout.as_ref().map(tracing::field::display),
                reason = failure_reason.as_deref(),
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
    let revocation_version = match &svc.store {
        DeviceStore::Postgres(pg) => store_result!(pg.revocation_version(device.tenant).await),
        DeviceStore::Local(store) => store.revocation_snapshot(Some(device.tenant)).0,
    };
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
    let commands = match &svc.store {
        DeviceStore::Postgres(pg) => {
            repo::authorize_refreshes(pg, &*svc.repo, &device, commands).await
        }
        DeviceStore::Local(_) => commands,
    };
    let mut response = json_response(&CheckInResponse {
        server_time: now,
        policy_version: policy_head.map(|(version, _)| version),
        bundle_hash: policy_head.map(|(_, hash)| hash),
        trust_version: svc.authority.trust_version(),
        next_checkin_s: svc.settings.checkin_interval_s,
        // Taken at most `MAX_COMMANDS`, so this cannot fail.
        commands: BoundedVec::new(commands).unwrap_or_default(),
        revoked_unlock_nonces,
        update_offer,
        revocation_version,
        quarantined: device.quarantined,
        cli_lockout_reset_id,
        release_command,
        resync_health,
    });
    response
        .headers_mut()
        .insert("palisade-push", HeaderValue::from_static("grpc"));
    response
        .headers_mut()
        .insert(header::ACCEPT_ENCODING, HeaderValue::from_static("zstd"));
    response.headers_mut().insert(
        comms::CLASS_MODES_HEADER,
        HeaderValue::from_static(comms::CLASS_MODES_VERSION),
    );
    response.headers_mut().insert(
        comms::ingest::summary_chain::HEADER,
        HeaderValue::from_static(comms::ingest::summary_chain::VERSION),
    );
    response
}

async fn recovery_grant(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) if !d.quarantined => d,
        Ok(_) => return StatusCode::FORBIDDEN.into_response(),
        Err(r) => return r.into_response(),
    };
    if body.len() > 2048 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(scope) = serde_json::from_slice(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (Some(updates), Some(unlock)) = (svc.updates.get(), svc.unlock.get()) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    match updates.matches_recovery_offer(device.tenant, device.device, &scope) {
        Ok(true) => {}
        Ok(false) => return StatusCode::NO_CONTENT.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    match unlock
        .recovery_grant(device.tenant, device.device, &scope)
        .await
    {
        Ok(Some(mut grant)) => (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONTENT_TYPE, "application/octet-stream"),
            ],
            std::mem::take(grant.expose_mut()),
        )
            .into_response(),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(crate::unlock::UnlockError::InvalidState(_)) => StatusCode::CONFLICT.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn update_root(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
) -> Response {
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)).await {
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
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)).await {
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
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)).await {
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
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let base = query
        .as_deref()
        .and_then(|q| q.strip_prefix("base="))
        .and_then(|hash| hash.parse().ok());
    match svc.device_bundle(&device, base).await {
        Err(e) => store_failure(e).into_response(),
        Ok(Some(published)) => binary_response(&published.envelope),
        Ok(None) => refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound),
    }
}

async fn revocations(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    match svc.build_revocation_list(device.tenant).await {
        Some(list) => json_response(&list),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn trust(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
) -> Response {
    if let Err(r) = svc.device(cert.as_ref().map(|e| &e.0)).await {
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
    if let Err(response) = svc.device(req.extensions().get::<ClientCert>()).await {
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
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    let tenant = device.tenant;
    let id = device.device;
    let forwarder = svc.syslog_output.get();
    let ack = match &svc.store {
        DeviceStore::Postgres(pg) => match events::Batch::read(tenant, id, &body) {
            Ok(batch) => match pg
                .ingest_events(&device, &batch, &svc.authority, svc.clock.now())
                .await
            {
                Ok(Some((ack, new))) => {
                    if let Some(sink) = svc.event_sink.get() {
                        for event in batch.events().filter(|e| new.contains(&e.seq)) {
                            sink(tenant, event);
                        }
                    }
                    if let Some(fwd) = forwarder {
                        let fresh: Vec<_> = batch
                            .events()
                            .filter(|e| new.contains(&e.seq))
                            .cloned()
                            .collect();
                        fwd.offer_many(&fresh);
                    }
                    Ok(ack)
                }
                Ok(None) => return Refusal::Rejected.into_response(),
                Err(e) => return store_failure(e).into_response(),
            },
            Err(e) => Err(e),
        },
        DeviceStore::Local(_) => {
            let Some(store) = svc.events.get() else {
                return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
            };
            match forwarder {
                Some(fwd) => events::ingest(
                    &crate::forward::ForwardingStore {
                        inner: store.as_ref(),
                        forwarder: fwd,
                    },
                    tenant,
                    id,
                    &body,
                ),
                None => events::ingest(store.as_ref(), tenant, id, &body),
            }
        }
    };
    match ack {
        Ok(ack) => json_response(&ack),
        Err(events::BatchRefusal::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(events::BatchRefusal::Malformed) => {
            refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest)
        }
    }
}

async fn ingest_hits(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > comms::MAX_HITS_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(report) =
        serde_json::from_slice::<palisade_policy::lifecycle::counters::HitReport>(&body)
    else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    match &svc.store {
        DeviceStore::Postgres(pg) => match pg.record_hits(&device, &report).await {
            Ok(true) => {}
            Ok(false) => return Refusal::Rejected.into_response(),
            Err(e) => return store_failure(e).into_response(),
        },
        DeviceStore::Local(_) => {
            let Some(store) = svc.hits.get() else {
                return refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound);
            };
            store.record(
                device.tenant,
                device.group,
                crate::analytics::DeviceHits {
                    device: device.device,
                    report,
                },
            );
        }
    }
    json_response(&serde_json::json!({ "recorded": true }))
}
