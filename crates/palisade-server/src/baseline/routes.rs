//! The development server's baseline and drift routes (#77).
//!
//! Like the other `/dev/v1` routes they have **no authentication**: the
//! development server binds to loopback only, and the real admin API,
//! with RBAC and audit, is #229. The creator is recorded as given in the
//! `x-palisade-uploader` header (default `dev`).
//!
//! Inventories come from the development tenant's file repository
//! observations and events (see the [module docs](super) on why they are
//! partial).
//!
//! - `POST /dev/v1/baselines/capture` with
//!   `{ "device": "<id>", "template_image": false, "meta": {...}, "filter": {...} }`:
//!   captures the device's inventory as the next version of `meta.name`,
//!   and stores the two preset reports for it (daily drift of the device's
//!   group, and new executables). `201` with the summary.
//! - `POST /dev/v1/baselines/import?name=...` with a
//!   signed .palscan archive or inventory JSON as the body. Optional
//!   `scan_key_sha256` pins the scanner public key and requires an archive.
//! - `GET /dev/v1/baselines` and `GET /dev/v1/baselines/{id}`.
//! - `GET /dev/v1/baselines/{a}/diff/{b}`: what image `b` changes against
//!   image `a`.
//! - `GET /dev/v1/baselines/{id}/recommendations`: the baseline's rule
//!   proposals and guardrail results for the default group or the `target_group`
//!   query parameter. Add `simulate=true` to preview the proposed
//!   allowlist against the baseline's distinct file identities.
//! - `POST /dev/v1/baselines/{id}/trust-source` with `{"target_arch":"x64"}`:
//!   compile rules for review from a complete device capture of matching architecture.
//! - `GET /dev/v1/baselines/{id}/drift?device=<id>`: one device against it
//!   (without `device`, every device).
//! - `POST /dev/v1/drift/reports` (a [`Definition`] without `id`,
//!   `created_at` and `created_by`), `GET /dev/v1/drift/reports`, and
//!   `DELETE /dev/v1/drift/reports/{id}`.
//! - `POST /dev/v1/drift/reports/{id}/run`: runs a report now and stores
//!   the run. `GET /dev/v1/drift/reports/{id}/runs` lists them;
//!   `GET /dev/v1/drift/reports/{id}/latest?view=device|file|application|csv|pdf`
//!   shows the newest.
//! - `POST /dev/v1/drift/scheduled`: runs every scheduled report that is
//!   due (the hook a job runner calls).

mod live_drift;
pub use super::live::LiveDrift;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use palisade_proto::discovery::Limits;
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;

use super::drift::{self, Definition, Options, Reference, ReferenceSpec, Target};
use super::store::BaselineStore;
use super::{
    Baseline, BaselineSource, Capture, Filter, Inventory, Meta, capture, device_inventory,
    full_device_inventory, scan_inventory, signed, source,
};
use crate::apps::{Evidence, grouping};
use crate::enrol::MemoryEvents;
use crate::enrol::inventory::DeviceInventoryStore;
use crate::enrol::repo::{FileRepository, MemoryRepository};
use crate::enrol::store::{DeviceRecord, EnrolStore, MemoryStore};
use crate::problem::Problem;
use crate::recommend::guard::{self, Destination};
use crate::recommend::review::store::ReviewStore;

/// What the routes read and write.
#[derive(Clone)]
pub struct DevBaselines {
    /// The tenant every request acts for.
    pub tenant: TenantId,
    /// Where baselines and reports go.
    pub store: Arc<dyn BaselineStore>,
    /// Recommendation profiles shared with the review routes.
    pub review: Arc<dyn ReviewStore>,
    /// Destination for proposals when no target group is requested.
    pub default_group: Uuid7,
    /// The enrolled devices.
    pub devices: Arc<MemoryStore>,
    /// The agents' events.
    pub events: Arc<MemoryEvents>,
    /// The file repository.
    pub repo: Arc<MemoryRepository>,
    /// Full per-device uploaded inventories (#480), when enabled.
    pub device_inventories: Option<Arc<dyn DeviceInventoryStore>>,
    /// Incremental comparison state for immutable captures.
    pub drift_cache: Arc<LiveDrift>,
    /// The clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The offline-scan import limits.
    pub limits: Limits,
}

impl std::fmt::Debug for DevBaselines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevBaselines")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl DevBaselines {
    /// The routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route("/dev/v1/baselines", get(list))
            .route("/dev/v1/baselines/capture", post(capture_device))
            .route(
                "/dev/v1/baselines/import",
                post(import_scan).layer(DefaultBodyLimit::disable()),
            )
            .route("/dev/v1/baselines/{id}", get(one))
            .route("/dev/v1/baselines/{a}/diff/{b}", get(diff))
            .route(
                "/dev/v1/baselines/{id}/recommendations",
                get(recommendations),
            )
            .route("/dev/v1/baselines/{id}/trust-source", post(trust_source))
            .route("/dev/v1/baselines/{id}/drift", get(drift_now))
            .route("/dev/v1/drift/reports", get(reports).post(new_report))
            .route("/dev/v1/drift/reports/{id}", delete(remove_report))
            .route("/dev/v1/drift/reports/{id}/run", post(run_report))
            .route("/dev/v1/drift/reports/{id}/runs", get(runs))
            .route("/dev/v1/drift/reports/{id}/latest", get(latest))
            .route("/dev/v1/drift/scheduled", post(scheduled))
            .with_state(self)
    }

    fn evidence(&self) -> Evidence {
        let mut ev = Evidence::default();
        for e in self.events.events() {
            if e.tenant_id == self.tenant {
                ev.add_event(&e);
            }
        }
        ev
    }

    pub(super) fn active_device(&self, device: HostId) -> Option<DeviceRecord> {
        self.devices
            .device(device)
            .filter(|d| d.tenant == self.tenant && !d.revoked)
    }

    async fn inventory(&self, device: HostId, evidence: &Evidence) -> Option<Inventory> {
        Some(
            self.inventory_for(self.active_device(device)?, evidence)
                .await,
        )
    }

    async fn inventory_for(&self, d: DeviceRecord, evidence: &Evidence) -> Inventory {
        let device = d.device;
        if let Some(store) = self.device_inventories.as_ref()
            && let Ok(Some(snap)) = store.device_inventory(self.tenant, device).await
        {
            return full_device_inventory(
                device,
                Some(d.hostname),
                Some(d.group),
                &snap,
                evidence,
                &|sha| self.repo.identity(self.tenant, sha).map(|i| i.content),
            );
        }
        self.observed_inventory(d, evidence)
    }

    fn observed_inventory(&self, d: DeviceRecord, evidence: &Evidence) -> Inventory {
        let device = d.device;
        let observed = self.repo.device_files(self.tenant, device);
        device_inventory(
            device,
            Some(d.hostname),
            Some(d.group),
            &observed,
            evidence,
            &|sha| self.repo.identity(self.tenant, sha).map(|i| i.content),
        )
    }

    async fn inventories(&self) -> Vec<Inventory> {
        let ev = self.evidence();
        let mut out = Vec::new();
        for d in self.devices.devices() {
            if let Some(inv) = self.inventory(d.device, &ev).await {
                out.push(inv);
            }
        }
        out
    }
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    detailed_problem(status, detail).into_response()
}

pub(super) fn detailed_problem(status: StatusCode, detail: impl Into<String>) -> Problem {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p
}

fn internal(e: &crate::db::DbError) -> Response {
    problem(StatusCode::INTERNAL_SERVER_ERROR, e.0.clone())
}

/// A refusal from a helper: a status and, unless bare, a problem detail.
/// Small, so helper results stay cheap to return.
pub(super) struct Refusal(StatusCode, Option<String>);

impl Refusal {
    pub(super) fn into_problem(self) -> Problem {
        detailed_problem(self.0, self.1.unwrap_or_default())
    }

    fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self(status, Some(detail.into()))
    }

    fn bare(status: StatusCode) -> Self {
        Self(status, None)
    }

    fn db(e: &crate::db::DbError) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, e.0.clone())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self.1 {
            Some(d) => problem(self.0, d),
            None => self.0.into_response(),
        }
    }
}

pub(super) fn query(raw: Option<&str>) -> BTreeMap<String, String> {
    raw.unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// Percent-decoding of a query value (`+` is a space).
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = b
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = hex {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(c);
                }
            }
            _ => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A fresh UUIDv7: 48 bits of milliseconds, the version, and random bits.
pub(super) fn new_id(now: Timestamp) -> Option<Uuid7> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let ms = u64::try_from(now.unix_micros().div_euclid(1000))
        .ok()?
        .to_be_bytes();
    bytes.get_mut(..6)?.copy_from_slice(ms.get(2..)?);
    if let Some(b) = bytes.get_mut(6) {
        *b = 0x70 | (*b & 0x0f);
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = 0x80 | (*b & 0x3f);
    }
    Uuid7::from_bytes(bytes)
}

/// IDs for a batch: `None` once the random source fails.
fn ids(now: Timestamp, n: usize) -> Option<Vec<Uuid7>> {
    (0..n).map(|_| new_id(now)).collect()
}

fn creator(headers: &HeaderMap) -> String {
    headers
        .get("x-palisade-uploader")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("dev")
        .to_owned()
}

fn parse_id(s: &str) -> Result<Uuid7, Refusal> {
    s.parse::<Uuid7>()
        .map_err(|_| Refusal::new(StatusCode::BAD_REQUEST, "the ID is not a UUIDv7"))
}

/// How many times a capture takes the next version when another capture
/// under the same name got there first.
const VERSION_ATTEMPTS: usize = 5;

/// Captures and stores the next version under `c.meta.name`, with the
/// reports `reports` makes for it, all in one write. Another capture taking
/// the same version first is retried with the next one; past
/// [`VERSION_ATTEMPTS`] it is a conflict.
async fn store_capture(
    s: &DevBaselines,
    c: &mut Capture<'_>,
    inventory: &Inventory,
    mut reports: impl FnMut(&Baseline) -> Option<Vec<Definition>> + Send,
) -> Result<(Baseline, Vec<Definition>), Refusal> {
    for _ in 0..VERSION_ATTEMPTS {
        c.version = s
            .store
            .latest_version(s.tenant, c.meta.name.trim())
            .await
            .map_err(|e| Refusal::db(&e))?
            .saturating_add(1);
        let b = capture(c, inventory)
            .map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
        let Some(defs) = reports(&b) else {
            return Err(Refusal::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "no report IDs",
            ));
        };
        if s.store
            .save_capture(s.tenant, &b, &defs)
            .await
            .map_err(|e| Refusal::db(&e))?
        {
            log_stored(&b);
            return Ok((b, defs));
        }
    }
    Err(Refusal::new(
        StatusCode::CONFLICT,
        "other captures under this name took every version tried; retry",
    ))
}

fn log_stored(b: &Baseline) {
    tracing::info!(
        baseline = %b.id,
        name = %b.name,
        version = b.version,
        source = b.source.as_str(),
        entries = b.entries.len(),
        created_by = %b.created_by,
        "baseline stored"
    );
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureRequest {
    device: Uuid7,
    #[serde(default)]
    template_image: bool,
    meta: Meta,
    #[serde(default)]
    filter: Filter,
}

async fn capture_device(
    State(s): State<DevBaselines>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: CaptureRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return problem(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let device = HostId(req.device);
    let ev = s.evidence();
    let Some(inv) = s.inventory(device, &ev).await else {
        return problem(StatusCode::NOT_FOUND, "no such device");
    };
    let by = creator(&headers);
    let at = s.clock.now();
    let Some(id) = new_id(at) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "no baseline ID");
    };
    let mut c = Capture {
        id,
        version: 1,
        meta: &req.meta,
        source: if req.template_image {
            BaselineSource::TemplateImage
        } else {
            BaselineSource::DeviceSnapshot
        },
        source_ref: device.0.to_string(),
        at,
        by: &by,
        filter: &req.filter,
    };
    // The preset reports, over the device's group, made before anything
    // is written and stored with the baseline.
    let target = inv
        .group
        .map_or(Target::All, |group| Target::Group { group });
    let reports = |b: &Baseline| {
        let mut fresh = ids(at, 2)?;
        let mut next = || fresh.pop().unwrap_or(id);
        Some(drift::presets(
            &b.summary(),
            &target,
            at,
            &b.created_by,
            &mut next,
        ))
    };
    let (b, presets) = match store_capture(&s, &mut c, &inv, reports).await {
        Ok(x) => x,
        Err(r) => return r.into_response(),
    };
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "baseline": b.summary(),
            "reports": presets.iter().map(|p| p.id).collect::<Vec<_>>(),
        })),
    )
        .into_response()
}

async fn import_scan(
    State(s): State<DevBaselines>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let q = query(raw.as_deref());
    let Some(name) = q.get("name") else {
        return problem(StatusCode::BAD_REQUEST, "`name` is required");
    };
    let limits = s.limits;
    let scan_key_sha256 = match q
        .get("scan_key_sha256")
        .map(|pin| pin.parse::<Sha256Hex>())
        .transpose()
    {
        Ok(pin) => pin,
        Err(_) => return problem(StatusCode::BAD_REQUEST, "invalid scan_key_sha256"),
    };
    let body =
        match crate::discovery::routes::read_body_bounded(&headers, body, limits.max_bytes).await {
            Ok(b) => b,
            Err(resp) => return *resp,
        };
    let parsed = tokio::task::spawn_blocking(move || {
        palisade_proto::discovery::scan::import_with_key(&body, limits, scan_key_sha256).map(
            |scan| {
                use sha2::Digest as _;
                let digest: [u8; 32] = sha2::Sha256::digest(&body).into();
                (scan, Sha256Hex::from_bytes(digest))
            },
        )
    })
    .await;
    let (scan, file_sha) = match parsed {
        Ok(Ok(x)) => x,
        Ok(Err(palisade_proto::discovery::ImportError::TooLarge(n))) => {
            return problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("{n} bytes is over the import limit"),
            );
        }
        Ok(Err(e)) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "the import failed"),
    };
    let meta = Meta {
        name: name.clone(),
        description: q.get("description").cloned(),
        os: scan.device.os.clone(),
        os_build: scan.device.os_build.clone(),
        arch: q.get("arch").cloned().or_else(|| scan.device.arch.clone()),
        tags: Vec::new(),
    };
    let at = s.clock.now();
    let Some(id) = new_id(at) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "no baseline ID");
    };
    let by = creator(&headers);
    let filter = Filter::default();
    let mut c = Capture {
        id,
        version: 1,
        meta: &meta,
        source: BaselineSource::OfflineScan,
        source_ref: file_sha.to_string(),
        at,
        by: &by,
        filter: &filter,
    };
    // A scan with rejected entries is stored as partial (see
    // `scan_inventory`): the rejected files are not in it.
    let inv = scan_inventory(s.tenant, &scan);
    let b = match store_capture(&s, &mut c, &inv, |_| Some(Vec::new())).await {
        Ok((b, _)) => b,
        Err(r) => return r.into_response(),
    };
    (
        StatusCode::CREATED,
        axum::Json(json!({
            "baseline": b.summary(),
            "rejected": scan.outcome.rejected,
        })),
    )
        .into_response()
}

async fn list(State(s): State<DevBaselines>) -> Response {
    match s.store.list(s.tenant).await {
        Ok(l) => axum::Json(json!({ "baselines": l })).into_response(),
        Err(e) => internal(&e),
    }
}

async fn load(s: &DevBaselines, id: &str) -> Result<Baseline, Refusal> {
    let id = parse_id(id)?;
    match s.store.get(s.tenant, id).await {
        Ok(Some(b)) => Ok(b),
        Ok(None) => Err(Refusal::bare(StatusCode::NOT_FOUND)),
        Err(e) => Err(Refusal::db(&e)),
    }
}

async fn one(State(s): State<DevBaselines>, Path(id): Path<String>) -> Response {
    match load(&s, &id).await {
        Ok(b) => axum::Json(b).into_response(),
        Err(r) => r.into_response(),
    }
}

async fn diff(State(s): State<DevBaselines>, Path((a, b)): Path<(String, String)>) -> Response {
    let (a, b) = match (load(&s, &a).await, load(&s, &b).await) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(r), _) | (_, Err(r)) => return r.into_response(),
    };
    let d = drift::diff(&a, &b, &Options::default());
    axum::Json(json!({ "from": a.summary(), "to": b.summary(), "diff": d })).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustTarget {
    target_arch: String,
}

async fn trust_source(
    State(s): State<DevBaselines>,
    Path(id): Path<String>,
    axum::Json(target): axum::Json<TrustTarget>,
) -> Response {
    let target_arch = match parse_target_arch(&target.target_arch) {
        Ok(arch) => arch,
        Err(e) => return e.into_response(),
    };
    let baseline = match load(&s, &id).await {
        Ok(b) => b,
        Err(r) => return r.into_response(),
    };
    if let Err(e) = check_capture_arch(baseline.arch.as_deref(), &target_arch) {
        return e.into_response();
    }
    match compile_for_review(baseline, s.clock.now(), move |b, compilation| {
        let simulation = super::simulation::inventory(b, &compilation)
            .map_err(|e| detailed_problem(StatusCode::UNPROCESSABLE_ENTITY, e))?;
        Ok(axum::Json(json!({
            "baseline": b.summary(), "target_arch": target_arch, "compilation": compilation,
            "isolated_rule_simulation": simulation,
        }))
        .into_response())
    })
    .await
    {
        Ok(response) => response,
        Err(r) => r.into_response(),
    }
}

pub(super) fn parse_target_arch(target: &str) -> Result<String, Problem> {
    let target = signed::normalise_arch(target);
    if target.is_empty() || target.len() > 32 || target.chars().any(char::is_control) {
        return Err(detailed_problem(
            StatusCode::BAD_REQUEST,
            "invalid target architecture",
        ));
    }
    Ok(target)
}

pub(super) fn check_capture_arch(capture_arch: Option<&str>, target: &str) -> Result<(), Problem> {
    let arch = capture_arch
        .filter(|a| !a.trim().is_empty())
        .ok_or_else(|| {
            detailed_problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "the capture has no recorded architecture",
            )
        })?;
    signed::validate_arch_assignment(Some(arch), Some(target))
        .map_err(|e| detailed_problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))
}

// Keep compilation and consumption of large rule sets off the HTTP executor.
pub(super) async fn compile_for_review<T: Send + 'static>(
    baseline: Baseline,
    now: Timestamp,
    review: impl FnOnce(&Baseline, signed::TrustSourceCompilation) -> Result<T, Problem>
    + Send
    + 'static,
) -> Result<T, Problem> {
    tokio::task::spawn_blocking(move || {
        let mut failed = false;
        let compiled = signed::compile_trust_source(&baseline, &mut || {
            new_id(now).unwrap_or_else(|| {
                failed = true;
                baseline.id
            })
        });
        if failed {
            return Err(detailed_problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "no rule IDs",
            ));
        }
        compiled
            .map_err(|e| detailed_problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))
            .and_then(|compilation| review(&baseline, compilation))
    })
    .await
    .map_err(|_| {
        detailed_problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "trust-source compilation failed",
        )
    })?
}

async fn recommendations(
    State(s): State<DevBaselines>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let query = query(raw.as_deref());
    let simulate = match query.get("simulate").map(String::as_str) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return problem(StatusCode::BAD_REQUEST, "`simulate` must be true or false"),
    };
    let group = match query.get("target_group").map(|id| id.parse()).transpose() {
        Ok(group) => group.unwrap_or(s.default_group),
        Err(_) => return problem(StatusCode::BAD_REQUEST, "`target_group` must be a UUIDv7"),
    };
    let b = match load(&s, &id).await {
        Ok(b) => b,
        Err(r) => return r.into_response(),
    };
    let settings = match s.review.group_profile(s.tenant, group).await {
        Ok(profile) => profile.map(|p| p.guardrails).unwrap_or_default(),
        Err(e) => {
            tracing::error!(error = %e, "recommendation profile lookup failed");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The review store failed.",
            );
        }
    };
    let destination = Destination {
        group: Some(group),
        devices: crate::lookback::routes::group_devices(&s.devices, s.tenant, group).len(),
        ..Destination::default()
    };
    let now = s.clock.now();
    let ran = tokio::task::spawn_blocking(move || {
        let mut failed = false;
        let mut next = || {
            new_id(now).unwrap_or_else(|| {
                failed = true;
                b.id
            })
        };
        let (proposals, ev) = source::propose(&b, None, now, &mut next);
        let out: Vec<serde_json::Value> = proposals
            .iter()
            .map(|p| {
                let ctx = guard::Context {
                    evidence: &ev,
                    current: None,
                    destination: &destination,
                    simulation: None,
                    catalogue: None,
                    malicious_files: None,
                    provenance: None,
                    reference_baseline: None,
                    reputation: None,
                };
                json!({
                    "proposal": p,
                    "guardrails": source::guardrails(p, &ctx, &settings),
                })
            })
            .collect();
        if failed {
            return Err("no rule IDs".to_owned());
        }
        let mut response = json!({ "recommendations": out });
        if simulate {
            response["inventory_preview"] = json!(source::preview_inventory(&proposals, &ev)?);
        }
        Ok(response)
    })
    .await;
    match ran {
        Ok(Ok(response)) => axum::Json(response).into_response(),
        Ok(Err(reason)) => problem(StatusCode::INTERNAL_SERVER_ERROR, reason),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "the run failed"),
    }
}

async fn drift_now(
    State(s): State<DevBaselines>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let b = match load(&s, &id).await {
        Ok(b) => b,
        Err(r) => return r.into_response(),
    };
    let q = query(raw.as_deref());
    let members = match q.get("device") {
        Some(d) => {
            let Ok(id) = d.parse::<Uuid7>() else {
                return problem(StatusCode::BAD_REQUEST, "`device` is not a UUIDv7");
            };
            let Some(member) = s.active_device(HostId(id)) else {
                return problem(StatusCode::NOT_FOUND, "no such device");
            };
            vec![member]
        }
        None => s
            .devices
            .devices()
            .into_iter()
            .filter(|d| d.tenant == s.tenant && !d.revoked)
            .collect(),
    };
    let evidence = s.report_evidence(None);
    let b = Arc::new(b);
    let mut devices = Vec::with_capacity(members.len());
    for member in members {
        match s
            .report_device(b.clone(), member, evidence.clone(), &Options::default())
            .await
        {
            Ok(drift) => devices.push(drift),
            Err(e) => return e.into_response(),
        }
    }
    axum::Json(json!({ "baseline": b.summary(), "devices": devices })).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewReport {
    name: String,
    target: Target,
    reference: ReferenceSpec,
    #[serde(default)]
    options: Options,
    #[serde(default)]
    schedule: Option<drift::Schedule>,
    #[serde(default)]
    thresholds: drift::Thresholds,
}

async fn new_report(State(s): State<DevBaselines>, headers: HeaderMap, body: Bytes) -> Response {
    let r: NewReport = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return problem(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let at = s.clock.now();
    let Some(id) = new_id(at) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "no report ID");
    };
    let d = Definition {
        id,
        name: r.name.trim().to_owned(),
        target: r.target,
        reference: r.reference,
        options: r.options,
        schedule: r.schedule,
        thresholds: r.thresholds,
        created_at: at,
        created_by: creator(&headers),
    };
    if let Err(m) = d.check() {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, m);
    }
    if let ReferenceSpec::Baseline { id } = d.reference {
        match s.store.get(s.tenant, id).await {
            Ok(Some(_)) => {}
            Ok(None) => return problem(StatusCode::UNPROCESSABLE_ENTITY, "no such baseline"),
            Err(e) => return internal(&e),
        }
    }
    if let Err(e) = s.store.save_report(s.tenant, &d).await {
        return internal(&e);
    }
    (StatusCode::CREATED, axum::Json(d)).into_response()
}

async fn reports(State(s): State<DevBaselines>) -> Response {
    match s.store.reports(s.tenant).await {
        Ok(l) => axum::Json(json!({ "reports": l })).into_response(),
        Err(e) => internal(&e),
    }
}

async fn remove_report(State(s): State<DevBaselines>, Path(id): Path<String>) -> Response {
    let id = match parse_id(&id) {
        Ok(i) => i,
        Err(r) => return r.into_response(),
    };
    match s.store.remove_report(s.tenant, id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal(&e),
    }
}

/// Runs one report now and stores the run.
async fn execute(s: &DevBaselines, d: &Definition) -> Result<drift::Run, Refusal> {
    let at = s.clock.now();
    let Some(id) = new_id(at) else {
        return Err(Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "no run ID"));
    };
    let inventories = match d.reference {
        ReferenceSpec::Baseline { .. } => Vec::new(),
        _ => s.inventories().await,
    };
    let evaluate = |entries: Vec<super::Entry>, filter: Filter, partial| {
        drift::evaluate(
            d,
            Reference {
                entries: &entries,
                filter: &filter,
            },
            partial,
            &inventories,
            id,
            at,
        )
    };
    let run = match d.reference {
        ReferenceSpec::None => evaluate(
            Vec::new(),
            Filter {
                exclude_user_profiles: false,
                exclude_temp: false,
                ..Filter::default()
            },
            false,
        ),
        ReferenceSpec::Baseline { id: capture } => {
            let baseline = Arc::new(
                s.store
                    .get(s.tenant, capture)
                    .await
                    .map_err(|e| Refusal::db(&e))?
                    .ok_or_else(|| {
                        Refusal::new(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "the report's baseline no longer exists",
                        )
                    })?,
            );
            let evidence = s.report_evidence(None);
            let mut devices = Vec::new();
            for member in s.devices.devices().into_iter().filter(|member| {
                member.tenant == s.tenant
                    && !member.revoked
                    && d.target.covers_member(member.device, Some(member.group))
            }) {
                devices.push(
                    s.report_device(baseline.clone(), member, evidence.clone(), &d.options)
                        .await?,
                );
            }
            drift::finish_run(d, baseline.entries.len(), baseline.partial, devices, id, at)
        }
        ReferenceSpec::Device { device } => {
            let Some(inv) = inventories.iter().find(|i| i.device == device) else {
                return Err(Refusal::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "the report's reference device is not enrolled",
                ));
            };
            let filter = Filter::default();
            let entries = super::reference_entries(inv, &filter);
            evaluate(entries, filter, inv.partial)
        }
        ReferenceSpec::Consensus { percent } => {
            let targeted: Vec<Inventory> = inventories
                .iter()
                .filter(|i| d.target.covers(i))
                .cloned()
                .collect();
            let filter = Filter::default();
            let entries: Vec<_> = drift::consensus(&targeted, percent)
                .into_iter()
                .filter(|e| filter.keeps(e))
                .collect();
            evaluate(entries, filter, targeted.iter().any(|i| i.partial))
        }
    };
    s.store
        .save_run(s.tenant, &run)
        .await
        .map_err(|e| Refusal::db(&e))?;
    for a in &run.alerts {
        // The alert route (E16) does not exist yet: logged for now.
        tracing::warn!(
            report = %d.id,
            device = ?a.device.map(|h| h.0.to_string()),
            metric = ?a.metric,
            value = a.value,
            threshold = a.threshold,
            "drift threshold exceeded"
        );
    }
    Ok(run)
}

async fn report_of(s: &DevBaselines, id: &str) -> Result<Definition, Refusal> {
    let id = parse_id(id)?;
    match s.store.report(s.tenant, id).await {
        Ok(Some(d)) => Ok(d),
        Ok(None) => Err(Refusal::bare(StatusCode::NOT_FOUND)),
        Err(e) => Err(Refusal::db(&e)),
    }
}

async fn run_report(State(s): State<DevBaselines>, Path(id): Path<String>) -> Response {
    let d = match report_of(&s, &id).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    match execute(&s, &d).await {
        Ok(run) => (StatusCode::CREATED, axum::Json(run)).into_response(),
        Err(r) => r.into_response(),
    }
}

async fn runs(State(s): State<DevBaselines>, Path(id): Path<String>) -> Response {
    let id = match parse_id(&id) {
        Ok(i) => i,
        Err(r) => return r.into_response(),
    };
    match s.store.runs(s.tenant, id, super::store::MAX_RUNS).await {
        Ok(v) => axum::Json(json!({ "runs": v })).into_response(),
        Err(e) => internal(&e),
    }
}

async fn latest(
    State(s): State<DevBaselines>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Response {
    let id = match parse_id(&id) {
        Ok(i) => i,
        Err(r) => return r.into_response(),
    };
    let run = match s.store.runs(s.tenant, id, 1).await {
        Ok(mut v) => match v.pop() {
            Some(r) => r,
            None => return StatusCode::NOT_FOUND.into_response(),
        },
        Err(e) => return internal(&e),
    };
    let q = query(raw.as_deref());
    match q.get("view").map_or("device", String::as_str) {
        "device" => axum::Json(run).into_response(),
        "file" => {
            axum::Json(json!({ "run": run.id, "files": drift::by_file(&run) })).into_response()
        }
        "application" => {
            let ev = s.evidence();
            let mut next = || new_id(run.at).unwrap_or(run.id);
            let apps = grouping::group(&ev, &[], &mut next).applications;
            axum::Json(json!({
                "run": run.id,
                "applications": drift::by_application(&run, &apps),
            }))
            .into_response()
        }
        "pdf" => super::pdf::saved(run).await.into_response(),
        "csv" => (
            [(header::CONTENT_TYPE, "text/csv; charset=utf-8")],
            drift::csv(&run),
        )
            .into_response(),
        _ => problem(
            StatusCode::BAD_REQUEST,
            "`view` is device, file, application, csv or pdf",
        ),
    }
}

async fn scheduled(State(s): State<DevBaselines>) -> Response {
    let (defs, last) = match (
        s.store.reports(s.tenant).await,
        s.store.last_runs(s.tenant).await,
    ) {
        (Ok(d), Ok(l)) => (d, l),
        (Err(e), _) | (_, Err(e)) => return internal(&e),
    };
    let due = drift::due(&defs, &last, s.clock.now());
    let mut ran = Vec::new();
    let mut failed = Vec::new();
    for d in defs.iter().filter(|d| due.contains(&d.id)) {
        match execute(&s, d).await {
            Ok(r) => ran.push(json!({ "report": d.id, "run": r.id, "alerts": r.alerts.len() })),
            // One report's failure does not stop the others.
            Err(_) => failed.push(d.id),
        }
    }
    axum::Json(json!({ "ran": ran, "failed": failed })).into_response()
}
