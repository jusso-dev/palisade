//! HTTP routes for serving signed agent update artefacts (`/v1/update/*`)
//! and managing staged rollouts (`/dev/v1/updates/*`) (#66).
//!
//! [`crate::enrol::EnrolService::agent_routes`] mounts the `/v1/update/*`
//! handlers behind mTLS device authentication once [`crate::enrol::EnrolService::set_updates`]
//! is configured, and [`crate::enrol::dev::DevServer::update_routes`] mounts
//! [`DevUpdateRoutes`] on the development admin listener.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use palisade_proto::update::{
    AgentVersion, Arch, PACKAGE_CHUNK, PATH_UPDATE_MANIFEST, PATH_UPDATE_PACKAGE, PATH_UPDATE_ROOT,
};
use serde::Deserialize;
use serde_json::json;

use super::{
    CreateRollout, HealthGate, MemoryUpdateStore, RingSchedule, RolloutRing, ThrottlePolicy,
    UpdateStoreError,
};
use crate::problem::Problem;
use crate::token::{TokenStore, VerifyRejection};

/// Operator token scope required to read agent update rollouts and device history.
pub const SCOPE_UPDATES_READ: &str = "updates:read";
/// Operator token scope required to create, evaluate, pause, resume, or halt rollouts.
pub const SCOPE_UPDATES_WRITE: &str = "updates:write";

/// Shared state for agent update artefact routes (`/v1/update/*`).
#[derive(Clone, Debug)]
pub struct UpdateAgentRoutes {
    /// Store holding the verified update root, signed manifests, and packages.
    pub store: Arc<MemoryUpdateStore>,
}

impl UpdateAgentRoutes {
    /// Mounts `/v1/update/root`, `/v1/update/manifest`, and `/v1/update/package`.
    pub fn routes(self) -> Router {
        Router::new()
            .route(PATH_UPDATE_ROOT, get(get_root))
            .route(PATH_UPDATE_MANIFEST, get(get_manifest))
            .route(PATH_UPDATE_PACKAGE, get(get_package))
            .with_state(self)
    }
}

/// Shared state for authenticated production rollout routes (`/api/v1/updates/*`).
#[derive(Clone)]
pub struct ProductionUpdateRoutes {
    /// Rollout and release store.
    pub store: Arc<MemoryUpdateStore>,
    /// Operator bearer-token verifier deriving the caller's tenant and scopes.
    pub tokens: Arc<dyn TokenStore>,
    /// Server clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for ProductionUpdateRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductionUpdateRoutes")
            .finish_non_exhaustive()
    }
}

impl ProductionUpdateRoutes {
    /// Mounts authenticated `/api/v1/updates/*` rollout and history routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route(
                "/api/v1/updates/rollouts",
                post(prod_create_rollout).get(prod_list_rollouts),
            )
            .route("/api/v1/updates/rollouts/{id}", get(prod_get_rollout))
            .route(
                "/api/v1/updates/rollouts/{id}/evaluate",
                post(prod_evaluate_rollout),
            )
            .route(
                "/api/v1/updates/rollouts/{id}/pause",
                post(prod_pause_rollout),
            )
            .route(
                "/api/v1/updates/rollouts/{id}/resume",
                post(prod_resume_rollout),
            )
            .route(
                "/api/v1/updates/rollouts/{id}/halt",
                post(prod_halt_rollout),
            )
            .route(
                "/api/v1/updates/devices/{id}/history",
                get(prod_get_device_history),
            )
            .with_state(self)
    }

    fn verify(&self, headers: &HeaderMap, scope: &str) -> Result<TenantId, Box<Response>> {
        let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Err(Box::new(problem(
                StatusCode::UNAUTHORIZED,
                "missing authorization header",
            )));
        };
        match self
            .tokens
            .verify_authorization_header(auth, Some(scope), self.clock.now())
        {
            Ok(verified) => Ok(verified.tenant),
            Err(VerifyRejection::MissingScope) => Err(Box::new(problem(
                StatusCode::FORBIDDEN,
                "operator token lacks required scope",
            ))),
            Err(_) => Err(Box::new(problem(
                StatusCode::UNAUTHORIZED,
                "invalid, expired, or revoked operator token",
            ))),
        }
    }
}

/// Shared state for development rollout management routes (`/dev/v1/updates/*`).
#[derive(Clone)]
pub struct DevUpdateRoutes {
    /// Tenant served by these routes.
    pub tenant: TenantId,
    /// Rollout and release store.
    pub store: Arc<MemoryUpdateStore>,
    /// Server clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevUpdateRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevUpdateRoutes")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl DevUpdateRoutes {
    /// Mounts `/dev/v1/updates/*` rollout and history routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route(
                "/dev/v1/updates/rollouts",
                post(create_rollout).get(list_rollouts),
            )
            .route("/dev/v1/updates/rollouts/{id}", get(get_rollout))
            .route(
                "/dev/v1/updates/rollouts/{id}/evaluate",
                post(evaluate_rollout),
            )
            .route("/dev/v1/updates/rollouts/{id}/pause", post(pause_rollout))
            .route("/dev/v1/updates/rollouts/{id}/resume", post(resume_rollout))
            .route("/dev/v1/updates/rollouts/{id}/halt", post(halt_rollout))
            .route(
                "/dev/v1/updates/devices/{id}/history",
                get(get_device_history),
            )
            .with_state(self)
    }
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

fn percent_decode(raw: &str) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err("malformed percent-encoding in query parameter");
            };
            let hex = [h1, h2];
            let Ok(s) = std::str::from_utf8(&hex) else {
                return Err("malformed percent-encoding in query parameter");
            };
            let Ok(val) = u8::from_str_radix(s, 16) else {
                return Err("malformed percent-encoding in query parameter");
            };
            out.push(val);
            i += 3;
        } else if b == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "query parameter is not valid UTF-8")
}

fn parse_query(query: Option<&str>) -> Result<BTreeMap<String, String>, &'static str> {
    let mut params = BTreeMap::new();
    let Some(q) = query else {
        return Ok(params);
    };
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(percent_decode(k)?, percent_decode(v)?);
    }
    Ok(params)
}

fn parse_arch(raw: Option<&str>) -> Result<Arch, &'static str> {
    match raw {
        None | Some("x86_64") => Ok(Arch::X86_64),
        Some("aarch64") => Ok(Arch::Aarch64),
        Some(_) => Err("arch must be `x86_64` or `aarch64`"),
    }
}

fn select_release(
    store: &MemoryUpdateStore,
    params: &BTreeMap<String, String>,
) -> Result<super::StoredRelease, (StatusCode, &'static str)> {
    let arch = parse_arch(params.get("arch").map(String::as_str))
        .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
    if let Some(raw_ver) = params.get("version") {
        let Ok(ver) = raw_ver.parse::<AgentVersion>() else {
            return Err((StatusCode::BAD_REQUEST, "invalid release version"));
        };
        store
            .release(ver, arch)
            .ok_or((StatusCode::NOT_FOUND, "update release not found"))
    } else {
        store
            .latest_release(arch)
            .ok_or((StatusCode::NOT_FOUND, "no update release published"))
    }
}

/// Serves the published update-root JSON bytes from `store`.
pub(crate) fn serve_root(store: &MemoryUpdateStore) -> Response {
    let Some(bytes) = store.root_bytes() else {
        return problem(StatusCode::NOT_FOUND, "no update root published");
    };
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        bytes,
    )
        .into_response()
}

/// Serves a signed manifest matching the optional `version` and `arch` query
/// parameters from `store`.
pub(crate) fn serve_manifest(store: &MemoryUpdateStore, query: Option<&str>) -> Response {
    let params = match parse_query(query) {
        Ok(p) => p,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let rel = match select_release(store, &params) {
        Ok(r) => r,
        Err((status, msg)) => return problem(status, msg),
    };
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        rel.manifest_bytes.as_ref().to_vec(),
    )
        .into_response()
}

/// Serves a resumable package chunk (`?offset=N`) matching the optional
/// `version` and `arch` query parameters from `store`.
pub(crate) fn serve_package(store: &MemoryUpdateStore, query: Option<&str>) -> Response {
    let params = match parse_query(query) {
        Ok(p) => p,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let offset = match params.get("offset") {
        None => 0usize,
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => match usize::try_from(v) {
                Ok(n) => n,
                Err(_) => return problem(StatusCode::RANGE_NOT_SATISFIABLE, "offset out of range"),
            },
            Err(_) => return problem(StatusCode::BAD_REQUEST, "invalid package offset"),
        },
    };
    let rel = match select_release(store, &params) {
        Ok(r) => r,
        Err((status, msg)) => return problem(status, msg),
    };
    let total = rel.package_bytes.len();
    if offset > total {
        return problem(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "offset exceeds package size",
        );
    }
    let end = offset.saturating_add(PACKAGE_CHUNK).min(total);
    let chunk = rel.package_bytes.get(offset..end).unwrap_or(&[]).to_vec();
    let total_hdr =
        HeaderValue::from_str(&total.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0"));
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (
                header::HeaderName::from_static("x-palisade-total-bytes"),
                total_hdr,
            ),
        ],
        chunk,
    )
        .into_response()
}

async fn get_root(State(s): State<UpdateAgentRoutes>) -> Response {
    serve_root(&s.store)
}

async fn get_manifest(State(s): State<UpdateAgentRoutes>, RawQuery(query): RawQuery) -> Response {
    serve_manifest(&s.store, query.as_deref())
}

async fn get_package(State(s): State<UpdateAgentRoutes>, RawQuery(query): RawQuery) -> Response {
    serve_package(&s.store, query.as_deref())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRolloutBody {
    target_version: AgentVersion,
    arch: Arch,
    #[serde(default)]
    schedule: RingSchedule,
    #[serde(default)]
    health_gate: HealthGate,
    #[serde(default)]
    throttle: ThrottlePolicy,
    #[serde(default)]
    group_rings: BTreeMap<Uuid7, RolloutRing>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HaltBody {
    reason: String,
}

fn new_uuid7(now: Timestamp) -> Option<Uuid7> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let ms = u64::try_from(now.unix_micros().div_euclid(1_000))
        .ok()?
        .to_be_bytes();
    bytes[..6].copy_from_slice(&ms[2..]);
    bytes[6] = 0x70 | (bytes[6] & 0x0f);
    bytes[8] = 0x80 | (bytes[8] & 0x3f);
    Uuid7::from_bytes(bytes)
}

fn map_store_error(err: UpdateStoreError) -> Response {
    match err {
        UpdateStoreError::Persistence(msg) => {
            tracing::error!(error = %msg, "rollout storage unavailable");
            problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "rollout storage unavailable",
            )
        }
        UpdateStoreError::InvalidConfig(msg) => problem(StatusCode::BAD_REQUEST, msg),
        UpdateStoreError::InvalidRoot(msg) | UpdateStoreError::InvalidRelease(msg) => {
            problem(StatusCode::BAD_REQUEST, msg)
        }
        UpdateStoreError::NoRoot
        | UpdateStoreError::ReleaseNotFound
        | UpdateStoreError::RolloutNotFound => problem(StatusCode::NOT_FOUND, err.to_string()),
        UpdateStoreError::InvalidState(msg) => problem(StatusCode::CONFLICT, msg),
    }
}

fn create_rollout_for(
    store: &MemoryUpdateStore,
    clock: &dyn Clock,
    tenant: TenantId,
    body: CreateRolloutBody,
) -> Response {
    let now = clock.now();
    let Some(id) = new_uuid7(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate rollout ID",
        );
    };
    let req = CreateRollout {
        id,
        tenant,
        target_version: body.target_version,
        arch: body.arch,
        schedule: body.schedule,
        health_gate: body.health_gate,
        throttle: body.throttle,
        group_rings: body.group_rings,
    };
    match store.create_rollout(req, now) {
        Ok(summary) => (StatusCode::CREATED, axum::Json(summary)).into_response(),
        Err(e) => map_store_error(e),
    }
}

fn list_rollouts_for(store: &MemoryUpdateStore, tenant: TenantId) -> Response {
    let rollouts = match store.list_rollouts(tenant) {
        Ok(result) => result,
        Err(e) => return map_store_error(e),
    };
    (StatusCode::OK, axum::Json(json!({ "rollouts": rollouts }))).into_response()
}

fn get_rollout_for(store: &MemoryUpdateStore, tenant: TenantId, id_str: &str) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid rollout ID");
    };
    match store.rollout(tenant, id) {
        Ok(summary) => (StatusCode::OK, axum::Json(summary)).into_response(),
        Err(e) => map_store_error(e),
    }
}

fn evaluate_rollout_for(
    store: &MemoryUpdateStore,
    clock: &dyn Clock,
    tenant: TenantId,
    id_str: &str,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid rollout ID");
    };
    match store.evaluate_promotion(tenant, id, clock.now()) {
        Ok(outcome) => (StatusCode::OK, axum::Json(outcome)).into_response(),
        Err(e) => map_store_error(e),
    }
}

fn pause_rollout_for(store: &MemoryUpdateStore, tenant: TenantId, id_str: &str) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid rollout ID");
    };
    match store.pause_rollout(tenant, id) {
        Ok(summary) => (StatusCode::OK, axum::Json(summary)).into_response(),
        Err(e) => map_store_error(e),
    }
}

fn resume_rollout_for(store: &MemoryUpdateStore, tenant: TenantId, id_str: &str) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid rollout ID");
    };
    match store.resume_rollout(tenant, id) {
        Ok(summary) => (StatusCode::OK, axum::Json(summary)).into_response(),
        Err(e) => map_store_error(e),
    }
}

fn halt_rollout_for(
    store: &MemoryUpdateStore,
    tenant: TenantId,
    id_str: &str,
    body: HaltBody,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid rollout ID");
    };
    let reason = body.reason.trim();
    if reason.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "halt reason must not be empty");
    }
    match store.halt_rollout(tenant, id, reason.to_owned()) {
        Ok(summary) => (StatusCode::OK, axum::Json(summary)).into_response(),
        Err(e) => map_store_error(e),
    }
}

fn get_device_history_for(store: &MemoryUpdateStore, tenant: TenantId, id_str: &str) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid device ID");
    };
    let history = match store.device_history(tenant, HostId(id)) {
        Ok(result) => result,
        Err(e) => return map_store_error(e),
    };
    (StatusCode::OK, axum::Json(json!({ "history": history }))).into_response()
}

async fn prod_create_rollout(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<CreateRolloutBody>,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_WRITE) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    create_rollout_for(&s.store, s.clock.as_ref(), tenant, body)
}

async fn prod_list_rollouts(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_READ) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    list_rollouts_for(&s.store, tenant)
}

async fn prod_get_rollout(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_READ) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    get_rollout_for(&s.store, tenant, &id_str)
}

async fn prod_evaluate_rollout(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_WRITE) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    evaluate_rollout_for(&s.store, s.clock.as_ref(), tenant, &id_str)
}

async fn prod_pause_rollout(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_WRITE) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    pause_rollout_for(&s.store, tenant, &id_str)
}

async fn prod_resume_rollout(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_WRITE) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    resume_rollout_for(&s.store, tenant, &id_str)
}

async fn prod_halt_rollout(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    axum::Json(body): axum::Json<HaltBody>,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_WRITE) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    halt_rollout_for(&s.store, tenant, &id_str, body)
}

async fn prod_get_device_history(
    State(s): State<ProductionUpdateRoutes>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let tenant = match s.verify(&headers, SCOPE_UPDATES_READ) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    get_device_history_for(&s.store, tenant, &id_str)
}

async fn create_rollout(
    State(s): State<DevUpdateRoutes>,
    axum::Json(body): axum::Json<CreateRolloutBody>,
) -> Response {
    create_rollout_for(&s.store, s.clock.as_ref(), s.tenant, body)
}

async fn list_rollouts(State(s): State<DevUpdateRoutes>) -> Response {
    list_rollouts_for(&s.store, s.tenant)
}

async fn get_rollout(State(s): State<DevUpdateRoutes>, Path(id_str): Path<String>) -> Response {
    get_rollout_for(&s.store, s.tenant, &id_str)
}

async fn evaluate_rollout(
    State(s): State<DevUpdateRoutes>,
    Path(id_str): Path<String>,
) -> Response {
    evaluate_rollout_for(&s.store, s.clock.as_ref(), s.tenant, &id_str)
}

async fn pause_rollout(State(s): State<DevUpdateRoutes>, Path(id_str): Path<String>) -> Response {
    pause_rollout_for(&s.store, s.tenant, &id_str)
}

async fn resume_rollout(State(s): State<DevUpdateRoutes>, Path(id_str): Path<String>) -> Response {
    resume_rollout_for(&s.store, s.tenant, &id_str)
}

async fn halt_rollout(
    State(s): State<DevUpdateRoutes>,
    Path(id_str): Path<String>,
    axum::Json(body): axum::Json<HaltBody>,
) -> Response {
    halt_rollout_for(&s.store, s.tenant, &id_str, body)
}

async fn get_device_history(
    State(s): State<DevUpdateRoutes>,
    Path(id_str): Path<String>,
) -> Response {
    get_device_history_for(&s.store, s.tenant, &id_str)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use palisade_proto::pki::{
        FixedClock, KeyPurpose, SignatureAlgorithm, Signer as _, SkewTolerance, SoftwareSigner,
    };
    use palisade_proto::update::{
        Channel, PackageDigests, SignedManifest, UpdateManifest, UpdateRoot,
    };
    use tower::ServiceExt as _;

    use super::*;
    use crate::update::root_pointer;

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[15] = n;
        b[6] = 0x70;
        b[8] = 0x80;
        Uuid7::from_bytes(b).unwrap()
    }

    fn ts() -> Timestamp {
        Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap()
    }

    #[tokio::test]
    async fn agent_artefact_routes_serve_verifiable_root_manifest_and_chunked_package() {
        let store = Arc::new(MemoryUpdateStore::default());
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
        let root_bytes = root.encode().unwrap();
        let ptr = root_pointer(1, &root_bytes);
        store.set_root(root_bytes, &ptr).unwrap();

        let pkg = vec![0x5Au8; 1024];
        let digests = PackageDigests::of(&pkg);
        let manifest = UpdateManifest {
            manifest_version: 1,
            version: "0.3.0".parse().unwrap(),
            channel: Channel::Stable,
            arch: Arch::X86_64,
            min_from_version: "0.1.0".parse().unwrap(),
            requires_reboot: false,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            issued_at: Timestamp::parse_utc("2026-11-30T11:00:00Z").unwrap(),
            expires_at: Timestamp::parse_utc("2026-12-30T12:00:00Z").unwrap(),
            release_notes_url: None,
        };
        let signed = SignedManifest::sign(&manifest, &signer, &[kid]).unwrap();
        store
            .publish_release(serde_json::to_vec(&signed).unwrap(), pkg.clone(), ts())
            .unwrap();

        let app = UpdateAgentRoutes {
            store: Arc::clone(&store),
        }
        .routes();

        // 1. Fetch update root and verify against pointer.
        let r_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(PATH_UPDATE_ROOT)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_resp.status(), StatusCode::OK);
        let r_body = axum::body::to_bytes(r_resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let verified_root = UpdateRoot::open(&r_body, Some(ptr)).unwrap();

        // 2. Fetch signed manifest and verify signatures.
        let m_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{PATH_UPDATE_MANIFEST}?version=0.3.0&arch=x86_64"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_resp.status(), StatusCode::OK);
        let m_body = axum::body::to_bytes(m_resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let decoded = SignedManifest::decode(&m_body).unwrap();
        let verified_manifest = decoded
            .verify(&verified_root, ts(), SkewTolerance::DEFAULT, None)
            .unwrap();
        assert_eq!(verified_manifest.version.to_string(), "0.3.0");

        // 3. Fetch package with offset=0, offset=512 (resumed), and out-of-range offset.
        let p0 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "{PATH_UPDATE_PACKAGE}?version=0.3.0&arch=x86_64&offset=0"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p0.status(), StatusCode::OK);
        let p0_body = axum::body::to_bytes(p0.into_body(), 1 << 20).await.unwrap();
        verified_manifest
            .check_package(&PackageDigests::of(&p0_body))
            .unwrap();

        let p_mid = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "{PATH_UPDATE_PACKAGE}?version=0.3.0&arch=x86_64&offset=512"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_mid.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(p_mid.into_body(), 1 << 20)
                .await
                .unwrap()
                .len(),
            512
        );

        let p_oob = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "{PATH_UPDATE_PACKAGE}?version=0.3.0&arch=x86_64&offset=2048"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        // 4. Bare `?arch` without a value is rejected as 400 Bad Request, while omitting `arch`
        //    continues to default to x86_64.
        let m_bare_arch = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{PATH_UPDATE_MANIFEST}?arch"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_bare_arch.status(), StatusCode::BAD_REQUEST);

        let m_default_arch = app
            .oneshot(
                Request::builder()
                    .uri(PATH_UPDATE_MANIFEST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_default_arch.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn dev_rollout_routes_create_pause_resume_and_halt() {
        let store = Arc::new(MemoryUpdateStore::default());
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
        let root_bytes = root.encode().unwrap();
        let ptr = root_pointer(1, &root_bytes);
        store.set_root(root_bytes, &ptr).unwrap();

        let pkg = b"installer-package-bytes".to_vec();
        let digests = PackageDigests::of(&pkg);
        let manifest = UpdateManifest {
            manifest_version: 1,
            version: "0.4.0".parse().unwrap(),
            channel: Channel::Stable,
            arch: Arch::X86_64,
            min_from_version: "0.1.0".parse().unwrap(),
            requires_reboot: false,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            issued_at: Timestamp::parse_utc("2026-11-30T11:00:00Z").unwrap(),
            expires_at: Timestamp::parse_utc("2026-12-30T12:00:00Z").unwrap(),
            release_notes_url: None,
        };
        let signed = SignedManifest::sign(&manifest, &signer, &[kid]).unwrap();
        store
            .publish_release(serde_json::to_vec(&signed).unwrap(), pkg, ts())
            .unwrap();

        let app = DevUpdateRoutes {
            tenant: TenantId(uuid(1)),
            store,
            clock: Arc::new(FixedClock(ts())),
        }
        .routes();

        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/updates/rollouts")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"target_version":"0.4.0","arch":"x86_64"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(created.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let id = body["id"].as_str().unwrap();

        let paused = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/dev/v1/updates/rollouts/{id}/pause"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paused.status(), StatusCode::OK);

        let resumed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/dev/v1/updates/rollouts/{id}/resume"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resumed.status(), StatusCode::OK);

        let halted = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/dev/v1/updates/rollouts/{id}/halt"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"operator abort"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(halted.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn production_rollout_routes_enforce_auth_scopes_and_tenant_isolation() {
        use crate::token::{CreateTokenRequest, MemoryTokenStore, TokenStore as _};

        let store = Arc::new(MemoryUpdateStore::default());
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
        let root_bytes = root.encode().unwrap();
        let ptr = root_pointer(1, &root_bytes);
        store.set_root(root_bytes, &ptr).unwrap();

        let pkg = vec![0x33u8; 256];
        let digests = PackageDigests::of(&pkg);
        let manifest = UpdateManifest {
            manifest_version: 1,
            version: "0.5.0".parse().unwrap(),
            channel: Channel::Stable,
            arch: Arch::X86_64,
            min_from_version: "0.1.0".parse().unwrap(),
            requires_reboot: false,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            issued_at: Timestamp::parse_utc("2026-11-30T11:00:00Z").unwrap(),
            expires_at: Timestamp::parse_utc("2026-12-30T12:00:00Z").unwrap(),
            release_notes_url: None,
        };
        let signed = SignedManifest::sign(&manifest, &signer, &[kid]).unwrap();
        store
            .publish_release(serde_json::to_vec(&signed).unwrap(), pkg, ts())
            .unwrap();

        let tokens = Arc::new(MemoryTokenStore::default());
        let tenant_a = TenantId(uuid(10));
        let tenant_b = TenantId(uuid(20));
        let issue = |tenant: TenantId, scopes: &[&str]| {
            tokens
                .issue(
                    CreateTokenRequest {
                        tenant,
                        env: "prod".into(),
                        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                        description: "test".into(),
                        created_by: "tester".into(),
                        expires_at: None,
                    },
                    ts(),
                )
                .unwrap()
                .token
        };
        let tok_a_read = issue(tenant_a, &[SCOPE_UPDATES_READ]);
        let tok_a_rw = issue(tenant_a, &[SCOPE_UPDATES_READ, SCOPE_UPDATES_WRITE]);
        let tok_b_read = issue(tenant_b, &[SCOPE_UPDATES_READ]);

        let app = ProductionUpdateRoutes {
            store,
            tokens,
            clock: Arc::new(FixedClock(ts())),
        }
        .routes();

        // Missing auth -> 401.
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/updates/rollouts")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Read-only token cannot create rollout -> 403.
        let forbidden = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/updates/rollouts")
                    .header("authorization", format!("Bearer {}", tok_a_read.expose()))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"target_version":"0.5.0","arch":"x86_64"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        // Writer token creates rollout in tenant A -> 201.
        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/updates/rollouts")
                    .header("authorization", format!("Bearer {}", tok_a_rw.expose()))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"target_version":"0.5.0","arch":"x86_64"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(created.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let id = body["id"].as_str().unwrap();

        // Tenant A read token sees the rollout; Tenant B read token gets 404.
        let ok_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/updates/rollouts/{id}"))
                    .header("authorization", format!("Bearer {}", tok_a_read.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_a.status(), StatusCode::OK);

        let isolated_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/updates/rollouts/{id}"))
                    .header("authorization", format!("Bearer {}", tok_b_read.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(isolated_b.status(), StatusCode::NOT_FOUND);

        // Evaluate, pause, resume, halt, and device history all work with proper scopes.
        for (method, path, auth, payload) in [
            (
                "POST",
                format!("/api/v1/updates/rollouts/{id}/evaluate"),
                tok_a_rw.expose(),
                "",
            ),
            (
                "POST",
                format!("/api/v1/updates/rollouts/{id}/pause"),
                tok_a_rw.expose(),
                "",
            ),
            (
                "POST",
                format!("/api/v1/updates/rollouts/{id}/resume"),
                tok_a_rw.expose(),
                "",
            ),
            (
                "POST",
                format!("/api/v1/updates/rollouts/{id}/halt"),
                tok_a_rw.expose(),
                r#"{"reason":"verified halt"}"#,
            ),
            (
                "GET",
                format!("/api/v1/updates/devices/{}/history", uuid(99)),
                tok_a_read.expose(),
                "",
            ),
        ] {
            let mut req = Request::builder()
                .method(method)
                .uri(&path)
                .header("authorization", format!("Bearer {auth}"));
            if !payload.is_empty() {
                req = req.header("content-type", "application/json");
            }
            let resp = app
                .clone()
                .oneshot(req.body(Body::from(payload.to_owned())).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{method} {path}");
        }
    }
}
