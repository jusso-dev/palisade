//! Optional osquery companion (#370, ADR 0022).
//!
//! Architectural boundary (owner decision 2026-11-28):
//! - osquery is strictly a **server-side companion**; `palisade-agent` never
//!   bundles, launches, links, or communicates with `osqueryd`.
//! - Endpoints that already run `osqueryd` (deployed by the operator) point
//!   its TLS plugins at Palisade's `/api/v1/osquery/*` remote API, with a
//!   tenant enrolment secret separate from agent mTLS (#223) and a per-node
//!   key the server issues (stored only as its SHA-256).
//! - Administrators run live, read-only SQL ([`sql`]) against chosen nodes,
//!   computers or groups, or one of the [`builtin`] saved queries, from the
//!   API and the console. Each live query is audited (#132) and needs the
//!   `osquery.query` permission.
//! - Live results and scheduled logger results feed discovery (#73) as
//!   [`DiscoverySource::Osquery`] imports: lower confidence than agent
//!   evidence, never a trusted signer or path rule, and never auto-approved
//!   on their own ([`crate::discovery`]). osquery data never makes an allow
//!   or deny decision.
//! - Nodes map to Palisade computers by SMBIOS UUID, else serial, never by
//!   host name ([`map_to_computer`]).

#![forbid(unsafe_code)]

pub mod builtin;
pub mod sql;

use crate::mgmt::tracked::{Part, Tracked, hidden, lock_tracked, part};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::discovery::osquery_remote::{
    self as wire, LogType, Row, WireError, WireLimits,
};
use palisade_proto::discovery::{DiscoverySource, Limits};
use palisade_proto::events::{TenantId, Uuid7};
use palisade_proto::mapping::MappingSet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub use builtin::{SavedQuery, builtin_queries};

use super::MgmtState;
use super::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use super::auth::Principal;
use super::groups::ManagedComputer;
use super::routes::{
    RouteAccess, audit_action_required, authorize_request, client_ip_from_headers,
    decode_json_body, next_id_or_500, problem_resp,
};
use crate::discovery::store::{ImportStore, MemoryImports};

/// Evidence tag on everything osquery reports: advisory, below the agent.
pub const EVIDENCE_SOURCE: &str = "osquery_advisory";

/// Live queries are not dispatched after this long (24 hours).
pub const QUERY_TTL_SECS: i64 = 24 * 60 * 60;
/// The most nodes one live query may target.
pub const MAX_TARGET_NODES: usize = 1000;
/// The most rows kept per live query across all nodes; the rest are counted.
pub const MAX_STORED_ROWS_PER_QUERY: usize = 50_000;
/// The most live queries kept per tenant; the oldest finished ones go first.
pub const MAX_QUERIES_PER_TENANT: usize = 500;
/// The most saved queries per tenant (built-in ones not counted).
pub const MAX_SAVED_PER_TENANT: usize = 200;
/// The most active enrolment secrets a tenant may keep at once.
pub const MAX_ENROLL_SECRETS_PER_TENANT: usize = 32;
/// The most logger records kept in memory across tenants.
pub const MAX_LOG_RECORDS: usize = 1024;
/// Remote API calls allowed per node per minute.
pub const NODE_REQUESTS_PER_MINUTE: usize = 120;
/// Enrolment attempts allowed per client IP per minute.
pub const ENROLL_PER_MINUTE: usize = 30;
/// Live queries an administrator may queue per minute.
pub const LIVE_QUERIES_PER_MINUTE: usize = 30;

/// Discovery limits for one osquery evidence import.
const EVIDENCE_LIMITS: Limits = Limits {
    max_bytes: 8 * 1024 * 1024,
    max_items: 10_000,
    max_rejected_listed: 100,
};

/// An enrolled external `osqueryd` node, mapped by hardware identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsqueryNodeRecord {
    /// Node UUIDv7 (kept across re-enrolment of the same hardware).
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// SHA-256 hex of the per-node key (the key itself is never stored or returned).
    #[serde(default, skip_serializing_if = "hidden")]
    pub node_key_hash: String,
    /// SMBIOS system UUID reported at enrolment.
    pub hardware_uuid: String,
    /// Hardware serial number, if reported.
    pub hardware_serial: Option<String>,
    /// Reported host name (display only, never identity).
    pub hostname: String,
    /// Reported platform.
    #[serde(default)]
    pub platform: Option<String>,
    /// Reported `osqueryd` version.
    pub osquery_version: Option<String>,
    /// The Palisade computer this node maps to, by hardware UUID or serial.
    #[serde(default)]
    pub computer_id: Option<String>,
    /// First enrolment (Unix seconds UTC).
    #[serde(default)]
    pub enrolled_at_unix_secs: i64,
    /// Last contact (Unix seconds UTC).
    pub last_seen_at_unix_secs: i64,
    /// Whether the node key was revoked.
    pub revoked: bool,
}

/// Status of a live (distributed) query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistributedQueryStatus {
    /// Waiting for target nodes to poll.
    Queued,
    /// Delivered to at least one node.
    Dispatched,
    /// Every target answered, at least one successfully.
    Completed,
    /// Every target answered and every one failed.
    Failed,
    /// Cancelled before completion.
    Cancelled,
}

impl DistributedQueryStatus {
    /// Whether the query takes no more answers.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Stable lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Dispatched => "dispatched",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One node's answer to a live query.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeResult {
    /// `osqueryd`'s status code; `0` is success.
    pub status: i64,
    /// `osqueryd`'s error message, if any.
    pub message: Option<String>,
    /// The rows kept.
    pub rows: Vec<Row>,
    /// Rows the node sent, kept or not.
    pub row_count: u64,
    /// Rows beyond [`MAX_STORED_ROWS_PER_QUERY`] were dropped.
    pub truncated: bool,
    /// When the answer arrived (Unix seconds UTC).
    pub received_at_unix_secs: i64,
    /// The discovery import the rows fed, if any file evidence came of them.
    pub evidence_import_id: Option<String>,
    /// Discovery items that import kept.
    pub evidence_items: u64,
}

/// A live (distributed) SQL query.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsqueryDistributedQuery {
    /// Query UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// The SQL dispatched (checked read-only).
    pub sql: String,
    /// The saved query it came from, if any.
    pub saved_query_id: Option<String>,
    /// How the administrator chose targets, for display.
    pub target_summary: String,
    /// The nodes it was sent to, fixed when it was queued.
    pub target_node_ids: Vec<String>,
    /// Nodes it has been delivered to.
    pub dispatched_to: BTreeSet<String>,
    /// Who queued it.
    pub created_by: String,
    /// Lifecycle state.
    pub status: DistributedQueryStatus,
    /// Answers by node ID.
    pub results: BTreeMap<String, NodeResult>,
    /// Created (Unix seconds UTC).
    pub created_at_unix_secs: i64,
    /// Not dispatched after this (Unix seconds UTC).
    pub expires_at_unix_secs: i64,
    /// Always [`EVIDENCE_SOURCE`].
    pub evidence_source: String,
}

impl OsqueryDistributedQuery {
    fn stored_rows(&self) -> usize {
        self.results.values().map(|r| r.rows.len()).sum()
    }

    /// The record without rows, for lists.
    #[must_use]
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "sql": self.sql,
            "saved_query_id": self.saved_query_id,
            "target_summary": self.target_summary,
            "targets": self.target_node_ids.len(),
            "dispatched": self.dispatched_to.len(),
            "answered": self.results.len(),
            "failed": self.results.values().filter(|r| r.status != 0).count(),
            "rows": self.results.values().map(|r| r.row_count).sum::<u64>(),
            "status": self.status,
            "created_by": self.created_by,
            "created_at_unix_secs": self.created_at_unix_secs,
            "expires_at_unix_secs": self.expires_at_unix_secs,
            "evidence_source": self.evidence_source,
        })
    }
}

/// An advisory logger batch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsqueryLogRecord {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Reporting node ID.
    pub node_id: String,
    /// Always [`EVIDENCE_SOURCE`].
    pub evidence_source: String,
    /// `result`, `status` or another log type.
    pub log_type: String,
    /// Records received.
    pub records: u64,
    /// Records refused.
    pub rejected: u64,
    /// The discovery import the results fed, if any.
    pub evidence_import_id: Option<String>,
    /// Received (Unix seconds UTC).
    pub received_at_unix_secs: i64,
}

/// Failure registering a tenant osquery enrolment secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollSecretError {
    /// The secret hash is already registered (by this or another tenant).
    AlreadyRegistered,
    /// The tenant already holds [`MAX_ENROLL_SECRETS_PER_TENANT`] secrets.
    LimitReached,
}

/// Tenant-scoped state of the osquery companion (#370).
#[derive(Debug)]
pub struct OsqueryStore {
    /// `sha256_hex(enroll_secret) -> tenant_id`.
    enroll_secrets: Tracked<BTreeMap<String, String>>,
    /// `node_key_hash -> node`.
    nodes: Tracked<BTreeMap<String, OsqueryNodeRecord>>,
    /// `query_id -> query`.
    queries: Tracked<BTreeMap<String, OsqueryDistributedQuery>>,
    /// `saved_query_id -> saved query` (tenant-written ones only).
    saved: Tracked<BTreeMap<String, SavedQuery>>,
    /// Bounded logger history.
    logs: Mutex<Vec<OsqueryLogRecord>>,
    /// Where osquery evidence goes: the discovery import store (#73).
    imports: RwLock<Arc<dyn ImportStore>>,
}

impl Default for OsqueryStore {
    fn default() -> Self {
        Self {
            enroll_secrets: Tracked::default(),
            nodes: Tracked::default(),
            queries: Tracked::default(),
            saved: Tracked::default(),
            logs: Mutex::default(),
            imports: RwLock::new(Arc::new(MemoryImports::default())),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl OsqueryStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.enroll_secrets, "osquery_secret", self, |_, _| None),
            part!(self.nodes, "osquery_node", self, |_, v| Some(
                v.tenant_id.clone()
            )),
            part!(self.queries, "osquery_query", self, |_, v| Some(
                v.tenant_id.clone()
            )),
            part!(self.saved, "osquery_saved", self, |_, v| Some(
                v.tenant_id.clone()
            )),
        ]
    }

    /// Sends osquery evidence to `imports` (the server's discovery store)
    /// instead of the in-memory default.
    pub fn attach_import_store(&self, imports: Arc<dyn ImportStore>) {
        *self.imports.write().unwrap_or_else(PoisonError::into_inner) = imports;
    }

    /// The discovery store osquery evidence goes to.
    #[must_use]
    pub fn import_store(&self) -> Arc<dyn ImportStore> {
        Arc::clone(&self.imports.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Registers an enrolment secret for `tenant_id` (storing only its SHA-256),
    /// returning its SHA-256 hex identifier.
    ///
    /// Refuses duplicate hashes across all tenants so one tenant cannot overwrite
    /// another tenant's secret mapping, and enforces
    /// [`MAX_ENROLL_SECRETS_PER_TENANT`].
    ///
    /// # Errors
    ///
    /// Returns [`EnrollSecretError::AlreadyRegistered`] when the secret is
    /// already registered or [`EnrollSecretError::LimitReached`] when
    /// `tenant_id` already has [`MAX_ENROLL_SECRETS_PER_TENANT`] secrets.
    pub fn try_register_enroll_secret(
        &self,
        tenant_id: &str,
        secret: &str,
    ) -> Result<String, EnrollSecretError> {
        let hash = sha256_hex(secret.trim().as_bytes());
        let mut guard = lock_tracked(&self.enroll_secrets);
        if guard.contains_key(&hash) {
            return Err(EnrollSecretError::AlreadyRegistered);
        }
        if guard
            .values()
            .filter(|tid| tid.as_str() == tenant_id)
            .count()
            >= MAX_ENROLL_SECRETS_PER_TENANT
        {
            return Err(EnrollSecretError::LimitReached);
        }
        guard.insert(hash.clone(), tenant_id.to_owned());
        Ok(hash)
    }

    /// Registers an enrolment secret for `tenant_id` (storing only its SHA-256).
    ///
    /// Ignores duplicate or per-tenant-cap conflicts; prefer
    /// [`Self::try_register_enroll_secret`] when handling conflicts explicitly.
    pub fn register_enroll_secret(&self, tenant_id: &str, secret: &str) {
        let _ = self.try_register_enroll_secret(tenant_id, secret);
    }

    /// Revokes an enrolment secret for `tenant_id` by its plaintext value.
    /// Returns `false` when unknown or owned by another tenant.
    pub fn revoke_enroll_secret(&self, tenant_id: &str, secret: &str) -> bool {
        let hash = sha256_hex(secret.trim().as_bytes());
        self.revoke_enroll_secret_by_hash(tenant_id, &hash)
    }

    /// Revokes an enrolment secret for `tenant_id` by its SHA-256 hex identifier.
    /// Returns `false` when unknown or owned by another tenant.
    pub fn revoke_enroll_secret_by_hash(&self, tenant_id: &str, secret_hash: &str) -> bool {
        let key = secret_hash.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        let mut guard = lock_tracked(&self.enroll_secrets);
        if guard.get(&key).is_some_and(|tid| tid == tenant_id) {
            guard.remove(&key);
            true
        } else {
            false
        }
    }

    /// Number of active enrolment secrets registered for `tenant_id`.
    #[must_use]
    pub fn enroll_secret_count(&self, tenant_id: &str) -> usize {
        lock_tracked(&self.enroll_secrets)
            .values()
            .filter(|tid| tid.as_str() == tenant_id)
            .count()
    }

    /// Enrolled nodes of `tenant_id`, revoked ones included, by host name.
    #[must_use]
    pub fn list_nodes(&self, tenant_id: &str) -> Vec<OsqueryNodeRecord> {
        let mut out: Vec<_> = lock_tracked(&self.nodes)
            .values()
            .filter(|n| n.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.hostname.cmp(&b.hostname).then(a.id.cmp(&b.id)));
        out
    }

    /// Live queries of `tenant_id`, newest first.
    #[must_use]
    pub fn list_queries(&self, tenant_id: &str) -> Vec<OsqueryDistributedQuery> {
        let mut out: Vec<_> = lock_tracked(&self.queries)
            .values()
            .filter(|q| q.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| b.id.cmp(&a.id));
        out
    }

    /// One live query of `tenant_id`.
    #[must_use]
    pub fn get_query(&self, tenant_id: &str, id: &str) -> Option<OsqueryDistributedQuery> {
        lock_tracked(&self.queries)
            .get(id)
            .filter(|q| q.tenant_id == tenant_id)
            .cloned()
    }

    /// Built-in queries, then `tenant_id`'s saved ones by name.
    #[must_use]
    pub fn list_saved(&self, tenant_id: &str) -> Vec<SavedQuery> {
        let mut own: Vec<_> = lock_tracked(&self.saved)
            .values()
            .filter(|q| q.tenant_id == tenant_id)
            .cloned()
            .collect();
        own.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = builtin_queries();
        out.extend(own);
        out
    }

    /// One saved or built-in query visible to `tenant_id`.
    #[must_use]
    pub fn get_saved(&self, tenant_id: &str, id: &str) -> Option<SavedQuery> {
        if let Some(b) = builtin_queries().into_iter().find(|q| q.id == id) {
            return Some(b);
        }
        lock_tracked(&self.saved)
            .get(id)
            .filter(|q| q.tenant_id == tenant_id)
            .cloned()
    }

    /// Logger history of `tenant_id`.
    #[must_use]
    pub fn list_logs(&self, tenant_id: &str) -> Vec<OsqueryLogRecord> {
        lock(&self.logs)
            .iter()
            .filter(|l| l.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Re-maps `tenant_id`'s nodes to `computers` by hardware identity.
    pub fn refresh_mappings(&self, tenant_id: &str, computers: &[ManagedComputer]) {
        for n in lock_tracked(&self.nodes)
            .values_mut()
            .filter(|n| n.tenant_id == tenant_id)
        {
            n.computer_id =
                map_to_computer(&n.hardware_uuid, n.hardware_serial.as_deref(), computers);
        }
    }

    fn authenticate_node(&self, node_key: &str, now_secs: i64) -> Option<OsqueryNodeRecord> {
        let mut guard = lock_tracked(&self.nodes);
        let node = guard.get_mut(&sha256_hex(node_key.as_bytes()))?;
        if node.revoked {
            return None;
        }
        node.last_seen_at_unix_secs = now_secs;
        Some(node.clone())
    }

    /// Revokes the key of `node_id` in `tenant_id`; `false` when unknown.
    pub fn revoke_node(&self, tenant_id: &str, node_id: &str) -> bool {
        let mut guard = lock_tracked(&self.nodes);
        match guard
            .values_mut()
            .find(|n| n.tenant_id == tenant_id && n.id == node_id)
        {
            Some(n) => {
                n.revoked = true;
                true
            }
            None => false,
        }
    }
}

/// Placeholder hardware identities firmware ships when it has none: they
/// would map unrelated machines together, so they map nothing.
fn placeholder_identity(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || v.chars().all(|c| matches!(c, '0' | 'f' | 'F' | '-' | ' ')) {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    [
        "to be filled by o.e.m.",
        "default string",
        "system serial number",
        "not specified",
        "none",
        "n/a",
        "0123456789",
    ]
    .contains(&lower.as_str())
}

/// The computer a node with `hardware_uuid` (and `serial`) is: the one
/// computer reporting the same SMBIOS UUID, else the one reporting the same
/// serial. Placeholder values, ties and host names never map.
#[must_use]
pub fn map_to_computer(
    hardware_uuid: &str,
    serial: Option<&str>,
    computers: &[ManagedComputer],
) -> Option<String> {
    let unique = |pick: &dyn Fn(&ManagedComputer) -> bool| {
        let mut hits = computers.iter().filter(|c| pick(c));
        match (hits.next(), hits.next()) {
            (Some(c), None) => Some(c.id.clone()),
            _ => None,
        }
    };
    if !placeholder_identity(hardware_uuid) {
        let uuid = hardware_uuid.trim();
        let by_uuid = |c: &ManagedComputer| {
            c.hardware_uuid
                .as_deref()
                .is_some_and(|u| u.trim().eq_ignore_ascii_case(uuid))
        };
        if computers.iter().any(by_uuid) {
            return unique(&by_uuid);
        }
    }
    let serial = serial.map(str::trim).filter(|s| !placeholder_identity(s))?;
    unique(&|c: &ManagedComputer| {
        c.hardware_serial
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(serial))
    })
}

/// Mounts the remote API and the RBAC-protected management routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        // osquery remote TLS API (enrolment secret / node key).
        .route("/api/v1/osquery/enroll", post(osquery_enroll))
        .route("/api/v1/osquery/config", post(osquery_config))
        .route("/api/v1/osquery/logger", post(osquery_logger))
        .route(
            "/api/v1/osquery/distributed/read",
            post(osquery_distributed_read),
        )
        .route(
            "/api/v1/osquery/distributed/write",
            post(osquery_distributed_write),
        )
        // Management (RBAC).
        .route("/api/v1/osquery/nodes", get(list_osquery_nodes))
        .route(
            "/api/v1/osquery/nodes/{id}/revoke",
            post(revoke_osquery_node),
        )
        .route(
            "/api/v1/osquery/enroll-secrets",
            post(register_enroll_secret).delete(revoke_enroll_secret),
        )
        .route(
            "/api/v1/osquery/enroll-secrets/{id}",
            axum::routing::delete(revoke_enroll_secret_by_id),
        )
        .route(
            "/api/v1/osquery/saved-queries",
            get(list_saved_queries).post(create_saved_query),
        )
        .route(
            "/api/v1/osquery/saved-queries/{id}",
            axum::routing::delete(delete_saved_query),
        )
        .route(
            "/api/v1/osquery/queries",
            get(list_osquery_queries).post(create_osquery_query),
        )
        .route("/api/v1/osquery/queries/{id}", get(get_osquery_query))
        .route(
            "/api/v1/osquery/queries/{id}/cancel",
            post(cancel_osquery_query),
        )
}

const fn perm_access(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

fn node_invalid(status: StatusCode) -> Response {
    (status, axum::Json(json!({ "node_invalid": true }))).into_response()
}

fn wire_error(e: &WireError) -> Response {
    match e {
        WireError::TooLarge(n) => problem_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload-too-large",
            "Payload too large",
            format!("{n} bytes is larger than the osquery request limit"),
        ),
        WireError::Format(m) => problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            m.clone(),
        ),
    }
}

fn too_many(retry: i64) -> Response {
    let mut res = problem_resp(
        StatusCode::TOO_MANY_REQUESTS,
        "rate-limited",
        "Too many requests",
        format!("rate limit exceeded; retry after {retry}s"),
    );
    if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
        res.headers_mut().insert(header::RETRY_AFTER, v);
    }
    res
}

fn rate_limit(state: &MgmtState, key: &str, class: &str, max: usize) -> Result<(), Box<Response>> {
    state
        .rate_limiter
        .check_and_record(key, class, max, state.now_secs())
        .map_err(|retry| Box::new(too_many(retry)))
}

/// Authenticates a node key and applies the per-node rate limit.
fn node_from_key(state: &MgmtState, key: &str) -> Result<OsqueryNodeRecord, Box<Response>> {
    let Some(node) = state.osquery.authenticate_node(key, state.now_secs()) else {
        return Err(Box::new(node_invalid(StatusCode::UNAUTHORIZED)));
    };
    rate_limit(
        state,
        &format!("osquery-node:{}", node.id),
        "osquery_remote",
        NODE_REQUESTS_PER_MINUTE,
    )?;
    Ok(node)
}

/// The evidence device name of `node`: its host name (display) with its
/// hardware UUID, so two machines with one host name never merge.
#[must_use]
pub fn device_label(node: &OsqueryNodeRecord) -> String {
    let host: String = node.hostname.chars().take(96).collect();
    format!("{host} [{}]", node.hardware_uuid)
}

/// Imports `data` (osquery JSON rows or logger lines) as osquery discovery
/// evidence for `node`. Returns the import ID and items kept, or `None` when
/// nothing was kept or the store failed (logged).
async fn ingest_evidence(
    state: &MgmtState,
    node: &OsqueryNodeRecord,
    what: &str,
    data: &[u8],
) -> Option<(String, u64)> {
    let tenant = TenantId(node.tenant_id.parse::<Uuid7>().ok()?);
    let id = state.try_next_id().ok()?;
    let label = device_label(node);
    let uploader = format!("osquery node {}", node.id);
    let upload = crate::discovery::Upload {
        id,
        source: DiscoverySource::Osquery,
        file_name: what,
        uploaded_by: &uploader,
        at: state.clock.now(),
        device_name: Some(&label),
        csv_profile: None,
        scan_key_sha256: None,
    };
    let mut import =
        match crate::discovery::run(&upload, data, &MappingSet::default(), EVIDENCE_LIMITS) {
            Ok(i) => i,
            Err(e) => {
                tracing::warn!(node = %node.id, error = %e, "osquery evidence not imported");
                return None;
            }
        };
    if import.items.is_empty() && import.programs.is_empty() {
        return None;
    }
    let device_id = node
        .computer_id
        .clone()
        .unwrap_or_else(|| format!("osquery:{}", node.hardware_uuid));
    for it in &mut import.items {
        it.device_id = Some(device_id.clone());
    }
    let kept = import.items.len() as u64;
    if let Err(e) = state.osquery.import_store().save(tenant, &import).await {
        tracing::warn!(node = %node.id, error = %e, "osquery evidence not stored");
        return None;
    }
    Some((id.to_string(), kept))
}

fn parse_or<T>(r: Result<T, WireError>) -> Result<T, Box<Response>> {
    r.map_err(|e| Box::new(wire_error(&e)))
}

async fn osquery_enroll(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip_from_headers(&headers);
    if let Err(r) = rate_limit(&state, &ip, "osquery_enroll", ENROLL_PER_MINUTE) {
        return *r;
    }
    let req = match parse_or(wire::parse_enroll(&body, &WireLimits::DEFAULT)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let tenant_id = lock_tracked(&state.osquery.enroll_secrets)
        .get(&sha256_hex(req.enroll_secret.as_bytes()))
        .cloned();
    let Some(tenant_id) = tenant_id else {
        return node_invalid(StatusCode::UNAUTHORIZED);
    };
    // Map by hardware UUID, never by host name alone (#370).
    let Some(hardware_uuid) = req.hardware_uuid else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "missing-hardware-uuid",
            "Bad request",
            "osquery enrolment requires host_details.system_info.uuid or host_details.hardware_uuid",
        );
    };
    if placeholder_identity(&hardware_uuid) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "missing-hardware-uuid",
            "Bad request",
            "the reported hardware UUID is a firmware placeholder",
        );
    }

    let mut raw_key = [0u8; 32];
    if crate::tls::fill_random(&mut raw_key).is_err() {
        return problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            "CSPRNG unavailable",
        );
    }
    let node_key = hex_lower(&raw_key);
    let node_key_hash = sha256_hex(node_key.as_bytes());
    let fresh_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let computer_id = map_to_computer(
        &hardware_uuid,
        req.hardware_serial.as_deref(),
        &state.groups.list_computers(&tenant_id),
    );

    let node_id = {
        let mut nodes = lock_tracked(&state.osquery.nodes);
        // Revoked hardware must stay revoked; never let the static enroll secret
        // reset `revoked: false`.
        if nodes.values().any(|n| {
            n.tenant_id == tenant_id
                && n.hardware_uuid.eq_ignore_ascii_case(&hardware_uuid)
                && n.revoked
        }) {
            return node_invalid(StatusCode::FORBIDDEN);
        }
        // Re-enrolment of the same active hardware keeps its node ID and retires the old key.
        let previous = nodes
            .iter()
            .find(|(_, n)| {
                n.tenant_id == tenant_id && n.hardware_uuid.eq_ignore_ascii_case(&hardware_uuid)
            })
            .map(|(k, n)| (k.clone(), n.id.clone(), n.enrolled_at_unix_secs));
        let (id, enrolled_at) = match previous {
            Some((old_key, id, at)) => {
                nodes.remove(&old_key);
                (id, at)
            }
            None => (fresh_id, now),
        };
        nodes.insert(
            node_key_hash.clone(),
            OsqueryNodeRecord {
                id: id.clone(),
                tenant_id,
                node_key_hash,
                hardware_uuid,
                hardware_serial: req.hardware_serial,
                hostname: req
                    .hostname
                    .or(req.host_identifier)
                    .unwrap_or_else(|| "unknown".to_owned()),
                platform: req.platform,
                osquery_version: req.osquery_version,
                computer_id,
                enrolled_at_unix_secs: enrolled_at,
                last_seen_at_unix_secs: now,
                revoked: false,
            },
        );
        id
    };

    (
        StatusCode::OK,
        axum::Json(json!({
            "node_key": node_key,
            "node_invalid": false,
            "node_id": node_id,
        })),
    )
        .into_response()
}

async fn osquery_config(State(state): State<MgmtState>, body: Bytes) -> Response {
    let key = match parse_or(wire::parse_node_key(&body, &WireLimits::DEFAULT)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(r) = node_from_key(&state, &key) {
        return *r;
    }
    let pick = |id: &str| {
        builtin_queries()
            .into_iter()
            .find(|q| q.id == id)
            .map(|q| q.sql)
            .unwrap_or_default()
    };
    (
        StatusCode::OK,
        axum::Json(json!({
            "node_invalid": false,
            "options": {
                "distributed_plugin": "tls",
                "disable_distributed": false,
                "distributed_interval": 60,
                "logger_plugin": "tls"
            },
            "schedule": {
                "palisade_running_processes": {
                    "query": pick("builtin:running-processes"),
                    "interval": 3600,
                    "snapshot": true
                },
                "palisade_installed_programs": {
                    "query": pick("builtin:installed-programs"),
                    "interval": 86400,
                    "snapshot": true
                }
            }
        })),
    )
        .into_response()
}

async fn osquery_logger(State(state): State<MgmtState>, body: Bytes) -> Response {
    let payload = match parse_or(wire::parse_logger(&body, &WireLimits::DEFAULT)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let node = match node_from_key(&state, &payload.node_key) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let mut evidence_import_id = None;
    if payload.log_type == LogType::Result && !payload.records.is_empty() {
        // Results name the host `osqueryd` chose; evidence uses the hardware-keyed label.
        let label = Value::String(device_label(&node));
        let mut lines = Vec::new();
        for rec in &payload.records {
            let mut rec = rec.clone();
            rec.insert("hostIdentifier".to_owned(), label.clone());
            if let Ok(mut line) = serde_json::to_vec(&Value::Object(rec)) {
                line.push(b'\n');
                lines.extend_from_slice(&line);
            }
        }
        evidence_import_id = ingest_evidence(&state, &node, "osquery scheduled results", &lines)
            .await
            .map(|(id, _)| id);
    }
    let mut logs = lock(&state.osquery.logs);
    if logs.len() >= MAX_LOG_RECORDS {
        logs.remove(0);
    }
    logs.push(OsqueryLogRecord {
        tenant_id: node.tenant_id,
        node_id: node.id,
        evidence_source: EVIDENCE_SOURCE.to_owned(),
        log_type: payload.log_type.as_str().to_owned(),
        records: payload.records.len() as u64,
        rejected: payload.rejected,
        evidence_import_id,
        received_at_unix_secs: state.now_secs(),
    });
    (StatusCode::OK, axum::Json(json!({ "node_invalid": false }))).into_response()
}

async fn osquery_distributed_read(State(state): State<MgmtState>, body: Bytes) -> Response {
    let key = match parse_or(wire::parse_node_key(&body, &WireLimits::DEFAULT)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let node = match node_from_key(&state, &key) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let mut queries_out = BTreeMap::new();
    for q in lock_tracked(&state.osquery.queries).values_mut() {
        if q.tenant_id != node.tenant_id
            || q.status.is_final()
            || now > q.expires_at_unix_secs
            || !q.target_node_ids.contains(&node.id)
            || q.results.contains_key(&node.id)
        {
            continue;
        }
        q.status = DistributedQueryStatus::Dispatched;
        q.dispatched_to.insert(node.id.clone());
        queries_out.insert(q.id.clone(), q.sql.clone());
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "queries": queries_out, "node_invalid": false })),
    )
        .into_response()
}

async fn osquery_distributed_write(State(state): State<MgmtState>, body: Bytes) -> Response {
    let write = match parse_or(wire::parse_distributed_write(&body, &WireLimits::DEFAULT)) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let node = match node_from_key(&state, &write.node_key) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let mut to_ingest: Vec<(String, Vec<Row>)> = Vec::new();
    let mut accepted = 0_u64;
    {
        let mut guard = lock_tracked(&state.osquery.queries);
        for (qid, res) in write.results {
            // Only answers to queries this node was sent and has not answered.
            let Some(q) = guard.get_mut(&qid).filter(|q| {
                q.tenant_id == node.tenant_id
                    && !q.status.is_final()
                    && q.dispatched_to.contains(&node.id)
                    && !q.results.contains_key(&node.id)
            }) else {
                continue;
            };
            accepted += 1;
            let room = MAX_STORED_ROWS_PER_QUERY.saturating_sub(q.stored_rows());
            let row_count = res.rows.len() as u64;
            let truncated = res.rows.len() > room;
            let rows: Vec<Row> = res.rows.into_iter().take(room).collect();
            if res.status == 0 && !rows.is_empty() {
                to_ingest.push((qid.clone(), rows.clone()));
            }
            q.results.insert(
                node.id.clone(),
                NodeResult {
                    status: res.status,
                    message: res.message,
                    rows,
                    row_count,
                    truncated,
                    received_at_unix_secs: now,
                    evidence_import_id: None,
                    evidence_items: 0,
                },
            );
            if q.target_node_ids.iter().all(|t| q.results.contains_key(t)) {
                q.status = if q.results.values().all(|r| r.status != 0) {
                    DistributedQueryStatus::Failed
                } else {
                    DistributedQueryStatus::Completed
                };
            }
        }
    }
    for (qid, rows) in to_ingest {
        let Ok(data) = serde_json::to_vec(&rows) else {
            continue;
        };
        if let Some((import_id, items)) =
            ingest_evidence(&state, &node, &format!("osquery live query {qid}"), &data).await
            && let Some(r) = lock_tracked(&state.osquery.queries)
                .get_mut(&qid)
                .and_then(|q| q.results.get_mut(&node.id))
        {
            r.evidence_import_id = Some(import_id);
            r.evidence_items = items;
        }
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "node_invalid": false, "accepted": accepted })),
    )
        .into_response()
}

async fn list_osquery_nodes(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("osquery.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let tid = &principal.acting_tenant;
    state
        .osquery
        .refresh_mappings(tid, &state.groups.list_computers(tid));
    let items = state.osquery.list_nodes(tid);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn revoke_osquery_node(
    State(state): State<MgmtState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("osquery.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if !state.osquery.revoke_node(&principal.acting_tenant, &id) {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "osquery node not found",
        );
    }
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "osquery.node_revoked",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "osquery_node",
        &id,
        &id,
        None,
        Some(json!({ "revoked": true })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(json!({ "revoked": true }))).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterEnrollSecretInput {
    secret: String,
}

async fn register_enroll_secret(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("osquery.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: RegisterEnrollSecretInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let secret = input.secret.trim();
    if secret.chars().count() < 16
        || secret.chars().count() > wire::MAX_ENROLL_SECRET_CHARS
        || secret.chars().any(char::is_control)
    {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "osquery enrolment secret must be 16 to 1024 characters with no control characters",
        );
    }
    let hash = match state
        .osquery
        .try_register_enroll_secret(&principal.acting_tenant, secret)
    {
        Ok(h) => h,
        Err(EnrollSecretError::AlreadyRegistered) => {
            return problem_resp(
                StatusCode::CONFLICT,
                "conflict",
                "Conflict",
                "osquery enrolment secret is already registered",
            );
        }
        Err(EnrollSecretError::LimitReached) => {
            return problem_resp(
                StatusCode::CONFLICT,
                "limit-reached",
                "Limit reached",
                format!(
                    "a tenant may keep at most {MAX_ENROLL_SECRETS_PER_TENANT} osquery enrolment secrets"
                ),
            );
        }
    };
    let fingerprint: String = hash.chars().take(12).collect();
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "osquery.enroll_secret_registered",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "osquery",
        &principal.acting_tenant,
        "osquery_enroll_secret",
        None,
        Some(json!({ "registered": true, "fingerprint": fingerprint })),
        None,
        None,
    )
    .await
    {
        let _ = state
            .osquery
            .revoke_enroll_secret_by_hash(&principal.acting_tenant, &hash);
        return *r;
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({ "id": hash, "registered": true })),
    )
        .into_response()
}

async fn finish_revoke_enroll_secret(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    hash: String,
) -> Response {
    let fingerprint: String = hash.chars().take(12).collect();
    if let Err(r) = audit_action_required(
        state,
        principal,
        headers,
        "osquery.enroll_secret_revoked",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "osquery",
        &principal.acting_tenant,
        "osquery_enroll_secret",
        None,
        Some(json!({ "revoked": true, "fingerprint": fingerprint })),
        None,
        None,
    )
    .await
    {
        lock_tracked(&state.osquery.enroll_secrets)
            .entry(hash)
            .or_insert_with(|| principal.acting_tenant.clone());
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn revoke_enroll_secret(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_access("osquery.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: RegisterEnrollSecretInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let secret = input.secret.trim();
    if secret.is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "osquery enrolment secret must not be empty",
        );
    }
    let hash = sha256_hex(secret.as_bytes());
    if !state
        .osquery
        .revoke_enroll_secret_by_hash(&principal.acting_tenant, &hash)
    {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "osquery enrolment secret not found",
        );
    }
    finish_revoke_enroll_secret(&state, &principal, &headers, hash).await
}

async fn revoke_enroll_secret_by_id(
    State(state): State<MgmtState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_access("osquery.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let hash = id.trim().to_ascii_lowercase();
    if !state
        .osquery
        .revoke_enroll_secret_by_hash(&principal.acting_tenant, &hash)
    {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "osquery enrolment secret not found",
        );
    }
    finish_revoke_enroll_secret(&state, &principal, &headers, hash).await
}

async fn list_saved_queries(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("osquery.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.osquery.list_saved(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedQueryInput {
    name: String,
    #[serde(default)]
    description: String,
    sql: String,
}

fn bounded_label(what: &str, s: &str, max: usize) -> Result<String, Box<Response>> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > max || t.chars().any(char::is_control) {
        return Err(Box::new(problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!("{what} must be 1 to {max} characters with no control characters"),
        )));
    }
    Ok(t.to_owned())
}

fn checked_sql(sql: &str) -> Result<String, Box<Response>> {
    sql::check_read_only(sql).map_err(|e| {
        Box::new(problem_resp(
            StatusCode::BAD_REQUEST,
            "sql-not-allowed",
            "SQL not allowed",
            e,
        ))
    })
}

async fn create_saved_query(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("osquery.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: SavedQueryInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let checked = (|| {
        let name = bounded_label("name", &input.name, 128)?;
        let description = if input.description.trim().is_empty() {
            String::new()
        } else {
            bounded_label("description", &input.description, 1024)?
        };
        Ok::<_, Box<Response>>((name, description, checked_sql(&input.sql)?))
    })();
    let (name, description, sql) = match checked {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let tid = principal.acting_tenant.clone();
    let saved = SavedQuery {
        id: id.clone(),
        tenant_id: tid.clone(),
        name,
        description,
        sql,
        built_in: false,
        created_by: principal.id.clone(),
        created_at_unix_secs: state.now_secs(),
    };
    {
        let mut guard = lock_tracked(&state.osquery.saved);
        if guard.values().filter(|q| q.tenant_id == tid).count() >= MAX_SAVED_PER_TENANT {
            return problem_resp(
                StatusCode::CONFLICT,
                "limit-reached",
                "Limit reached",
                format!("a tenant may keep at most {MAX_SAVED_PER_TENANT} saved osquery queries"),
            );
        }
        guard.insert(id.clone(), saved.clone());
    }
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "osquery.saved_query_created",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "osquery_saved_query",
        &id,
        &saved.name,
        None,
        Some(json!({ "name": saved.name, "sql": saved.sql })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(saved)).into_response()
}

async fn delete_saved_query(
    State(state): State<MgmtState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_access("osquery.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let removed = {
        let mut guard = lock_tracked(&state.osquery.saved);
        match guard.get(&id) {
            Some(q) if q.tenant_id == principal.acting_tenant => guard.remove(&id),
            _ => None,
        }
    };
    let Some(removed) = removed else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "saved osquery query not found (built-in queries cannot be deleted)",
        );
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "osquery.saved_query_deleted",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "osquery_saved_query",
        &id,
        &removed.name,
        Some(json!({ "name": removed.name, "sql": removed.sql })),
        None,
        None,
        None,
    )
    .await
    {
        return *r;
    }
    StatusCode::NO_CONTENT.into_response()
}

/// What to run and where: the API body of `POST /api/v1/osquery/queries`
/// and the console's run form.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveQueryRequest {
    /// Display name; defaults to the saved query's.
    #[serde(default)]
    pub name: Option<String>,
    /// Ad-hoc SQL (checked read-only). Exactly one of this and `saved_query_id`.
    #[serde(default)]
    pub sql: Option<String>,
    /// A built-in or saved query to run.
    #[serde(default)]
    pub saved_query_id: Option<String>,
    /// Target osquery node IDs.
    #[serde(default)]
    pub node_ids: Vec<String>,
    /// Target Palisade computers (their mapped nodes).
    #[serde(default)]
    pub computer_ids: Vec<String>,
    /// Target computer groups (the mapped nodes of their computers).
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// Target every active node of the tenant. Also the default when no
    /// target is named.
    #[serde(default)]
    pub all_nodes: bool,
    /// Single-node form kept for older clients.
    #[serde(default)]
    pub target_node_id: Option<String>,
}

fn bad_request(detail: impl Into<String>) -> Box<Response> {
    Box::new(problem_resp(
        StatusCode::BAD_REQUEST,
        "validation",
        "Validation failed",
        detail,
    ))
}

/// The active node IDs `req` targets in `tenant_id`, and a summary.
fn resolve_targets(
    state: &MgmtState,
    tenant_id: &str,
    req: &LiveQueryRequest,
) -> Result<(Vec<String>, String), Box<Response>> {
    let mut node_ids: BTreeSet<&str> = req.node_ids.iter().map(String::as_str).collect();
    if let Some(n) = &req.target_node_id {
        node_ids.insert(n);
    }
    let named = node_ids.len() + req.computer_ids.len() + req.group_ids.len();
    if named > MAX_TARGET_NODES {
        return Err(bad_request(format!(
            "at most {MAX_TARGET_NODES} targets may be named"
        )));
    }
    let all = req.all_nodes || named == 0;
    let computers = state.groups.list_computers(tenant_id);
    for g in &req.group_ids {
        if state.groups.get_group(tenant_id, g).is_none() {
            return Err(bad_request(format!("unknown computer group {g:?}")));
        }
    }
    let group_ids: BTreeSet<&str> = req.group_ids.iter().map(String::as_str).collect();
    let mut computer_ids: BTreeSet<&str> = req.computer_ids.iter().map(String::as_str).collect();
    for c in &computers {
        if group_ids.contains(c.primary_group_id.as_str())
            || c.additional_group_ids
                .iter()
                .any(|g| group_ids.contains(g.as_str()))
        {
            computer_ids.insert(c.id.as_str());
        }
    }
    state.osquery.refresh_mappings(tenant_id, &computers);
    let nodes = state.osquery.list_nodes(tenant_id);
    for n in &node_ids {
        if !nodes.iter().any(|x| x.id == *n) {
            return Err(bad_request(format!("unknown osquery node {n:?}")));
        }
    }
    let targets: Vec<String> = nodes
        .iter()
        .filter(|n| !n.revoked)
        .filter(|n| {
            all || node_ids.contains(n.id.as_str())
                || n.computer_id
                    .as_deref()
                    .is_some_and(|c| computer_ids.contains(c))
        })
        .map(|n| n.id.clone())
        .take(MAX_TARGET_NODES + 1)
        .collect();
    if targets.is_empty() {
        return Err(bad_request(
            "no active osquery node matches the chosen targets",
        ));
    }
    if targets.len() > MAX_TARGET_NODES {
        return Err(bad_request(format!(
            "a live query may target at most {MAX_TARGET_NODES} nodes"
        )));
    }
    let summary = if all {
        "all nodes".to_owned()
    } else {
        let mut parts = Vec::new();
        if !node_ids.is_empty() {
            parts.push(format!("{} node(s)", node_ids.len()));
        }
        if !req.computer_ids.is_empty() {
            parts.push(format!("{} computer(s)", req.computer_ids.len()));
        }
        if !req.group_ids.is_empty() {
            parts.push(format!("{} group(s)", req.group_ids.len()));
        }
        parts.join(", ")
    };
    Ok((targets, summary))
}

/// Checks, targets, stores and audits a live query for `principal`, whose
/// `osquery.query` permission the caller has already checked.
///
/// # Errors
///
/// A problem response when the request is invalid, the caller is rate
/// limited, or the audit record cannot be written.
pub(crate) async fn queue_live_query(
    state: &MgmtState,
    principal: &Principal,
    headers: &HeaderMap,
    req: LiveQueryRequest,
) -> Result<OsqueryDistributedQuery, Box<Response>> {
    rate_limit(
        state,
        &format!("principal:{}", principal.id),
        "osquery_live_query",
        LIVE_QUERIES_PER_MINUTE,
    )?;
    let tid = principal.acting_tenant.clone();
    let (name, sql_text, saved_id) = match (&req.sql, &req.saved_query_id) {
        (Some(s), None) => (
            req.name
                .clone()
                .unwrap_or_else(|| "Ad-hoc query".to_owned()),
            s.clone(),
            None,
        ),
        (None, Some(id)) => {
            let Some(saved) = state.osquery.get_saved(&tid, id) else {
                return Err(bad_request(format!("unknown saved query {id:?}")));
            };
            (
                req.name.clone().unwrap_or(saved.name),
                saved.sql,
                Some(saved.id),
            )
        }
        _ => return Err(bad_request("give exactly one of sql and saved_query_id")),
    };
    let name = bounded_label("name", &name, 128)?;
    let sql = checked_sql(&sql_text)?;
    let (targets, target_summary) = resolve_targets(state, &tid, &req)?;
    let id = next_id_or_500(state)?.to_string();
    let now = state.now_secs();
    let q = OsqueryDistributedQuery {
        id: id.clone(),
        tenant_id: tid.clone(),
        name,
        sql,
        saved_query_id: saved_id,
        target_summary,
        target_node_ids: targets,
        dispatched_to: BTreeSet::new(),
        created_by: principal.id.clone(),
        status: DistributedQueryStatus::Queued,
        results: BTreeMap::new(),
        created_at_unix_secs: now,
        expires_at_unix_secs: now.saturating_add(QUERY_TTL_SECS),
        evidence_source: EVIDENCE_SOURCE.to_owned(),
    };
    {
        let mut guard = lock_tracked(&state.osquery.queries);
        let mut own: Vec<(String, bool)> = guard
            .values()
            .filter(|x| x.tenant_id == tid)
            .map(|x| (x.id.clone(), x.status.is_final()))
            .collect();
        if own.len() >= MAX_QUERIES_PER_TENANT {
            // Drop the oldest finished query; refuse when all are still running.
            own.sort();
            match own.iter().find(|(_, done)| *done) {
                Some((oldest, _)) => {
                    guard.remove(oldest);
                }
                None => {
                    return Err(Box::new(problem_resp(
                        StatusCode::CONFLICT,
                        "limit-reached",
                        "Limit reached",
                        "too many live osquery queries are still running; cancel some first",
                    )));
                }
            }
        }
        guard.insert(id.clone(), q.clone());
    }
    audit_action_required(
        state,
        principal,
        headers,
        "osquery.live_query_queued",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "osquery_query",
        &id,
        &q.name,
        None,
        Some(json!({
            "name": q.name,
            "sql": q.sql,
            "saved_query_id": q.saved_query_id,
            "targets": q.target_node_ids,
            "target_summary": q.target_summary,
        })),
        None,
        None,
    )
    .await?;
    Ok(q)
}

async fn list_osquery_queries(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("osquery.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items: Vec<Value> = state
        .osquery
        .list_queries(&principal.acting_tenant)
        .iter()
        .map(OsqueryDistributedQuery::summary)
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "total": items.len(), "items": items })),
    )
        .into_response()
}

async fn get_osquery_query(
    State(state): State<MgmtState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("osquery.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    match state.osquery.get_query(&principal.acting_tenant, &id) {
        Some(q) => (StatusCode::OK, axum::Json(q)).into_response(),
        None => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "osquery query not found",
        ),
    }
}

async fn create_osquery_query(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("osquery.query"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: LiveQueryRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match queue_live_query(&state, &principal, &headers, req).await {
        Ok(q) => (StatusCode::CREATED, axum::Json(q)).into_response(),
        Err(r) => *r,
    }
}

async fn cancel_osquery_query(
    State(state): State<MgmtState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("osquery.query"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let outcome = {
        let mut guard = lock_tracked(&state.osquery.queries);
        match guard
            .get_mut(&id)
            .filter(|q| q.tenant_id == principal.acting_tenant)
        {
            None => None,
            Some(q) if q.status.is_final() => Some(Err(q.status)),
            Some(q) => {
                q.status = DistributedQueryStatus::Cancelled;
                Some(Ok(q.name.clone()))
            }
        }
    };
    let name = match outcome {
        None => {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "osquery query not found",
            );
        }
        Some(Err(status)) => {
            return problem_resp(
                StatusCode::CONFLICT,
                "conflict",
                "Conflict",
                format!("the query is already {}", status.as_str()),
            );
        }
        Some(Ok(name)) => name,
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "osquery.live_query_cancelled",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "osquery_query",
        &id,
        &name,
        None,
        Some(json!({ "status": "cancelled" })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "id": id, "status": "cancelled" })),
    )
        .into_response()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests;
