//! Optional osquery Remote TLS companion API (#370).
//!
//! Architectural boundary (owner decision 2026-11-28):
//! - osquery is strictly a **server-side companion**; `palisade-agent` never
//!   bundles, launches, links, or communicates with `osqueryd`.
//! - Endpoints that already run `osqueryd` (deployed externally by the
//!   operator) may point their TLS plugins at Palisade's `/api/v1/osquery/*`
//!   endpoints using a dedicated tenant enrolment secret separate from agent
//!   mTLS (#223).
//! - All osquery observations are tagged as lower-confidence advisory evidence
//!   and never auto-approve policy rules or make execution decisions.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::MgmtState;
use super::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use super::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body, next_id_or_500,
    problem_resp,
};

/// Maximum accepted logger/distributed result payload size (1 MiB, #370).
const MAX_OSQUERY_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum SQL query length for a live distributed query.
const MAX_SQL_LEN: usize = 8 * 1024;

/// Enrolled external `osqueryd` node mapped by hardware UUID/serial (never hostname alone).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsqueryNodeRecord {
    /// Node UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// SHA-256 hex hash of the per-node bearer key (plaintext is never stored).
    pub node_key_hash: String,
    /// Stable hardware UUID reported at enrolment.
    pub hardware_uuid: String,
    /// Optional hardware serial number.
    pub hardware_serial: Option<String>,
    /// Reported hostname (display only, never sole identity).
    pub hostname: String,
    /// Reported `osqueryd` version.
    pub osquery_version: Option<String>,
    /// Last contact timestamp (Unix seconds UTC).
    pub last_seen_at_unix_secs: i64,
    /// Whether this node's key has been revoked.
    pub revoked: bool,
}

/// Status of a queued live osquery distributed query.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistributedQueryStatus {
    /// Waiting for target node(s) to poll `/distributed/read`.
    Queued,
    /// Delivered to at least one node.
    Dispatched,
    /// Results received via `/distributed/write`.
    Completed,
    /// Node reported a non-zero status code.
    Failed,
    /// Cancelled before completion.
    Cancelled,
}

/// Live distributed SQL query record (#370).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsqueryDistributedQuery {
    /// Query UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Optional single target node ID (`None` targets all tenant nodes).
    pub target_node_id: Option<String>,
    /// Human-readable query name.
    pub name: String,
    /// SQL statement dispatched to `osqueryd`.
    pub sql: String,
    /// Admin who queued this query.
    pub created_by: String,
    /// Current lifecycle state.
    pub status: DistributedQueryStatus,
    /// Collected rows grouped by reporting node ID (tagged advisory).
    pub results_by_node: BTreeMap<String, Vec<Value>>,
    /// Per-node osquery exit status codes (`0` = ok).
    pub statuses_by_node: BTreeMap<String, i64>,
    /// Created timestamp (Unix seconds UTC).
    pub created_at_unix_secs: i64,
}

/// Ingested osquery logger record tagged as lower-confidence advisory evidence.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OsqueryLogRecord {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Reporting node ID.
    pub node_id: String,
    /// Evidence confidence tag (always `"osquery_advisory"`).
    pub evidence_source: &'static str,
    /// Osquery log type (`result`, `status`, `snapshot`, etc.).
    pub log_type: String,
    /// Raw JSON data array from `osqueryd`.
    pub data: Vec<Value>,
    /// Received timestamp (Unix seconds UTC).
    pub received_at_unix_secs: i64,
}

/// Tenant-scoped store backing the optional osquery companion API (#370).
#[derive(Debug, Default)]
pub struct OsqueryStore {
    /// `sha256_hex(enroll_secret) -> tenant_id`.
    enroll_secrets: Mutex<BTreeMap<String, String>>,
    /// `node_key_hash -> node`.
    nodes: Mutex<BTreeMap<String, OsqueryNodeRecord>>,
    /// `query_id -> query`.
    queries: Mutex<BTreeMap<String, OsqueryDistributedQuery>>,
    /// Bounded advisory logger buffer.
    logs: Mutex<Vec<OsqueryLogRecord>>,
}

impl OsqueryStore {
    /// Registers an enrolment secret for `tenant_id` (storing only its SHA-256 hash).
    pub fn register_enroll_secret(&self, tenant_id: &str, secret: &str) {
        let hash = sha256_hex(secret.as_bytes());
        self.enroll_secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(hash, tenant_id.to_owned());
    }

    /// Lists enrolled osquery nodes for `tenant_id`.
    #[must_use]
    pub fn list_nodes(&self, tenant_id: &str) -> Vec<OsqueryNodeRecord> {
        self.nodes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|n| n.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Lists distributed queries for `tenant_id`.
    #[must_use]
    pub fn list_queries(&self, tenant_id: &str) -> Vec<OsqueryDistributedQuery> {
        self.queries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|q| q.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Lists advisory logger records for `tenant_id`.
    #[must_use]
    pub fn list_logs(&self, tenant_id: &str) -> Vec<OsqueryLogRecord> {
        self.logs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|l| l.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    fn authenticate_node(&self, node_key: &str, now_secs: i64) -> Option<OsqueryNodeRecord> {
        if node_key.trim().is_empty() {
            return None;
        }
        let hash = sha256_hex(node_key.as_bytes());
        let mut guard = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
        let node = guard.get_mut(&hash)?;
        if node.revoked {
            return None;
        }
        node.last_seen_at_unix_secs = now_secs;
        Some(node.clone())
    }
}

/// Mounts the osquery Remote TLS endpoints and RBAC-protected management routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        // Osquery Remote TLS wire endpoints (authenticated by enroll_secret / node_key)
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
        // Admin RBAC management endpoints
        .route("/api/v1/osquery/nodes", get(list_osquery_nodes))
        .route(
            "/api/v1/osquery/enroll-secrets",
            post(register_enroll_secret),
        )
        .route(
            "/api/v1/osquery/queries",
            get(list_osquery_queries).post(create_osquery_query),
        )
}

fn perm_access(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

#[derive(Debug, Deserialize)]
struct EnrollRequest {
    enroll_secret: String,
    host_identifier: Option<String>,
    #[serde(default)]
    host_details: Value,
}

#[derive(Debug, Deserialize)]
struct NodeKeyRequest {
    node_key: String,
}

#[derive(Debug, Deserialize)]
struct LoggerRequest {
    node_key: String,
    #[serde(default = "default_log_type")]
    log_type: String,
    #[serde(default)]
    data: Vec<Value>,
}

fn default_log_type() -> String {
    "result".to_owned()
}

#[derive(Debug, Deserialize)]
struct DistributedWriteRequest {
    node_key: String,
    #[serde(default)]
    queries: BTreeMap<String, Vec<Value>>,
    #[serde(default)]
    statuses: BTreeMap<String, i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterEnrollSecretInput {
    secret: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateQueryInput {
    name: String,
    sql: String,
    target_node_id: Option<String>,
}

async fn osquery_enroll(State(state): State<MgmtState>, body: Bytes) -> Response {
    if body.len() > MAX_OSQUERY_PAYLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(json!({ "node_invalid": true })),
        )
            .into_response();
    }
    let req: EnrollRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let secret_hash = sha256_hex(req.enroll_secret.as_bytes());
    let tenant_id = {
        let guard = state
            .osquery
            .enroll_secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(&secret_hash).cloned()
    };
    let Some(tenant_id) = tenant_id else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "node_invalid": true })),
        )
            .into_response();
    };

    // Map by hardware UUID (never hostname alone, #370).
    let hardware_uuid = req
        .host_details
        .get("system_info")
        .and_then(|s| s.get("uuid"))
        .and_then(Value::as_str)
        .or_else(|| {
            req.host_details
                .get("hardware_uuid")
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let Some(hardware_uuid) = hardware_uuid else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "missing-hardware-uuid",
            "Bad request",
            "osquery enrolment requires host_details.system_info.uuid or host_details.hardware_uuid",
        );
    };

    let hardware_serial = req
        .host_details
        .get("system_info")
        .and_then(|s| s.get("hardware_serial"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let hostname = req
        .host_details
        .get("system_info")
        .and_then(|s| s.get("hostname"))
        .and_then(Value::as_str)
        .or(req.host_identifier.as_deref())
        .unwrap_or("unknown")
        .to_owned();
    let osquery_version = req
        .host_details
        .get("osquery_info")
        .and_then(|s| s.get("version"))
        .and_then(Value::as_str)
        .map(str::to_owned);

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
    let node_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };

    let rec = OsqueryNodeRecord {
        id: node_id.clone(),
        tenant_id: tenant_id.clone(),
        node_key_hash: node_key_hash.clone(),
        hardware_uuid,
        hardware_serial,
        hostname,
        osquery_version,
        last_seen_at_unix_secs: state.now_secs(),
        revoked: false,
    };
    state
        .osquery
        .nodes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(node_key_hash, rec);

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
    let req: NodeKeyRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(_node) = state
        .osquery
        .authenticate_node(&req.node_key, state.now_secs())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "node_invalid": true })),
        )
            .into_response();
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
                    "query": "SELECT pid, name, path, cmdline, uid FROM processes;",
                    "interval": 3600
                },
                "palisade_installed_programs": {
                    "query": "SELECT name, version, publisher, install_location FROM programs;",
                    "interval": 86400
                }
            }
        })),
    )
        .into_response()
}

async fn osquery_logger(State(state): State<MgmtState>, body: Bytes) -> Response {
    if body.len() > MAX_OSQUERY_PAYLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(json!({ "node_invalid": false, "error": "payload exceeds 1 MiB limit" })),
        )
            .into_response();
    }
    let req: LoggerRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(node) = state
        .osquery
        .authenticate_node(&req.node_key, state.now_secs())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "node_invalid": true })),
        )
            .into_response();
    };
    let mut logs = state.osquery.logs.lock().unwrap_or_else(|e| e.into_inner());
    if logs.len() >= 1024 {
        logs.remove(0);
    }
    logs.push(OsqueryLogRecord {
        tenant_id: node.tenant_id,
        node_id: node.id,
        evidence_source: "osquery_advisory",
        log_type: req.log_type,
        data: req.data,
        received_at_unix_secs: state.now_secs(),
    });
    (StatusCode::OK, axum::Json(json!({ "node_invalid": false }))).into_response()
}

async fn osquery_distributed_read(State(state): State<MgmtState>, body: Bytes) -> Response {
    let req: NodeKeyRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(node) = state
        .osquery
        .authenticate_node(&req.node_key, state.now_secs())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "node_invalid": true })),
        )
            .into_response();
    };
    let mut queries_out = BTreeMap::new();
    let mut guard = state
        .osquery
        .queries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for q in guard.values_mut() {
        if q.tenant_id != node.tenant_id {
            continue;
        }
        if matches!(
            q.status,
            DistributedQueryStatus::Completed | DistributedQueryStatus::Cancelled
        ) {
            continue;
        }
        if q.target_node_id
            .as_deref()
            .is_some_and(|target| target != node.id)
        {
            continue;
        }
        if q.results_by_node.contains_key(&node.id) {
            continue;
        }
        q.status = DistributedQueryStatus::Dispatched;
        queries_out.insert(q.id.clone(), q.sql.clone());
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "queries": queries_out, "node_invalid": false })),
    )
        .into_response()
}

async fn osquery_distributed_write(State(state): State<MgmtState>, body: Bytes) -> Response {
    if body.len() > MAX_OSQUERY_PAYLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(json!({ "node_invalid": false, "error": "payload exceeds 1 MiB limit" })),
        )
            .into_response();
    }
    let req: DistributedWriteRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some(node) = state
        .osquery
        .authenticate_node(&req.node_key, state.now_secs())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "node_invalid": true })),
        )
            .into_response();
    };
    let mut guard = state
        .osquery
        .queries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (qid, rows) in req.queries {
        if let Some(q) = guard
            .get_mut(&qid)
            .filter(|q| q.tenant_id == node.tenant_id)
        {
            let status_code = req.statuses.get(&qid).copied().unwrap_or(0);
            q.results_by_node.insert(node.id.clone(), rows);
            q.statuses_by_node.insert(node.id.clone(), status_code);
            q.status = if status_code == 0 {
                DistributedQueryStatus::Completed
            } else {
                DistributedQueryStatus::Failed
            };
        }
    }
    (StatusCode::OK, axum::Json(json!({ "node_invalid": false }))).into_response()
}

async fn list_osquery_nodes(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("integration.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.osquery.list_nodes(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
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
        perm_access("integration.manage"),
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
    if input.secret.trim().len() < 16 {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "osquery enrolment secret must be at least 16 characters",
        );
    }
    state
        .osquery
        .register_enroll_secret(&principal.acting_tenant, &input.secret);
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
        Some(json!({ "registered": true })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({ "registered": true })),
    )
        .into_response()
}

async fn list_osquery_queries(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("integration.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.osquery.list_queries(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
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
        perm_access("integration.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: CreateQueryInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if input.name.trim().is_empty() || input.sql.trim().is_empty() || input.sql.len() > MAX_SQL_LEN
    {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "name and sql (1..=8192 chars) are required",
        );
    }
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let q = OsqueryDistributedQuery {
        id: id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        target_node_id: input.target_node_id,
        name: input.name,
        sql: input.sql,
        created_by: principal.id.clone(),
        status: DistributedQueryStatus::Queued,
        results_by_node: BTreeMap::new(),
        statuses_by_node: BTreeMap::new(),
        created_at_unix_secs: state.now_secs(),
    };
    state
        .osquery
        .queries
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), q.clone());
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "osquery.query_queued",
        AuditCategory::System,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "osquery_query",
        &id,
        &q.name,
        None,
        Some(json!({ "name": q.name, "sql": q.sql })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(q)).into_response()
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
