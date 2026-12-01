//! Development HTTP routes and hit-report store for prevalence, propagation,
//! software metering (JSON & CSV) and rule hygiene analytics (#76).
//!
//! Like the other `/dev/v1` endpoints, these routes are unauthenticated and
//! intended for the loopback development server (production RBAC/audit lives
//! in #229):
//!
//! - `GET /dev/v1/analytics/prevalence`: file, publisher, product and
//!   application prevalence tables over the tenant's evidence.
//! - `GET /dev/v1/analytics/propagation`: unapproved/blocked files spreading
//!   beyond thresholds (`?min_new_devices=N&min_new_percent=P&window_hours=H`).
//! - `POST /dev/v1/analytics/meter`: software metering over `[from, until)` in
//!   JSON or formula-safe CSV (`?format=csv`), with optional tenant-salted user
//!   pseudonymisation (`pseudonymise_users: true`).
//! - `POST /dev/v1/analytics/hits`: stores an agent rule [`HitReport`] for
//!   hygiene aggregation.
//! - `POST /dev/v1/analytics/hygiene`: flags unused, stale, over-broad,
//!   redundant and risky-coverage rules against the published (or supplied)
//!   policy without modifying it.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_policy::evaluate::Evaluator;
use palisade_policy::lifecycle::counters::HitReport;
use palisade_policy::model::PolicyDocument;
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::{
    DeviceHits, HygieneParams, MeterReport, MeterTarget, PropagationParams, hygiene, meter,
    prevalence, propagation, usage,
};
use crate::apps::{ApplicationStore as _, Evidence, MemoryApplications, Sighting};
use crate::enrol::{FileRepository as _, MemoryEvents, MemoryRepository, MemoryStore};
use crate::lookback::routes::published;
use crate::problem::Problem;

/// Maximum rule hit reports retained per tenant in [`MemoryHitStore`].
pub const MAX_TENANT_HIT_REPORTS: usize = 50_000;
/// Default metering lookback window when `from` is omitted (30 days, in seconds).
const DEFAULT_METER_WINDOW_SECS: i64 = 30 * 86_400;

/// Bounded in-memory store for agent rule hit reports (#76).
#[derive(Debug, Default)]
pub struct MemoryHitStore {
    inner: Mutex<BTreeMap<TenantId, VecDeque<DeviceHits>>>,
}

impl MemoryHitStore {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<TenantId, VecDeque<DeviceHits>>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends one device hit report for `tenant`, evicting the oldest report
    /// if the tenant reaches [`MAX_TENANT_HIT_REPORTS`].
    pub fn record(&self, tenant: TenantId, hits: DeviceHits) {
        let mut map = self.lock();
        let queue = map.entry(tenant).or_default();
        if queue.len() >= MAX_TENANT_HIT_REPORTS {
            queue.pop_front();
        }
        queue.push_back(hits);
    }

    /// Returns all stored hit reports for `tenant`.
    #[must_use]
    pub fn reports(&self, tenant: TenantId) -> Vec<DeviceHits> {
        self.lock()
            .get(&tenant)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Replaces raw user identifiers in `report.by_user` with deterministic
/// tenant-salted SHA-256 pseudonyms (`sha256:<16 hex>`), summing counts if two
/// keys ever collide.
pub fn pseudonymise_meter(report: &mut MeterReport, tenant: TenantId) {
    let mut mapped: BTreeMap<String, usize> = BTreeMap::new();
    for (user, count) in std::mem::take(&mut report.by_user) {
        let key = pseudonymise_user(tenant, &user);
        *mapped.entry(key).or_default() += count;
    }
    report.by_user = mapped;
}

fn pseudonymise_user(tenant: TenantId, user: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"palisade.analytics.user.v1\0");
    h.update(tenant.0.as_bytes());
    h.update(user.to_lowercase().as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let mut out = String::with_capacity("sha256:".len() + 16);
    out.push_str("sha256:");
    for b in &digest[..8] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Shared state for [`DevAnalytics::routes`].
#[derive(Clone)]
pub struct DevAnalytics {
    /// Tenant served by these development routes.
    pub tenant: TenantId,
    /// Group whose published policy is used by default.
    pub group: Uuid7,
    /// Enrolled devices and published policy.
    pub store: Arc<MemoryStore>,
    /// Ingested events.
    pub events: Arc<MemoryEvents>,
    /// Stored file identities and sightings.
    pub repo: Arc<MemoryRepository>,
    /// Persistent grouped applications.
    pub applications: Arc<MemoryApplications>,
    /// Accepted tenant catalogue used to identify vulnerable product versions.
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// Stored rule hit reports.
    pub hits: Arc<MemoryHitStore>,
    /// Server clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevAnalytics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevAnalytics")
            .field("tenant", &self.tenant)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl DevAnalytics {
    /// Mounts the `/dev/v1/analytics/*` routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route("/dev/v1/analytics/prevalence", get(get_prevalence))
            .route("/dev/v1/analytics/propagation", get(get_propagation))
            .route("/dev/v1/analytics/meter", post(post_meter))
            .route("/dev/v1/analytics/hits", post(post_hits))
            .route("/dev/v1/analytics/hygiene", post(post_hygiene))
            .with_state(self)
    }

    fn evidence(&self) -> Evidence {
        let mut ev = Evidence::default();
        for e in self.events.events() {
            if e.tenant_id == self.tenant {
                ev.add_event(&e);
            }
        }
        let shas: Vec<Sha256Hex> = ev.files.keys().copied().collect();
        for sha in &shas {
            if let Some(id) = self.repo.identity(self.tenant, sha) {
                ev.add_identity(*sha, &id.content);
            }
            for device in ev.devices_of(sha) {
                if let Some(obs) = self.repo.observation(self.tenant, device, sha) {
                    ev.add_sighting(*sha, Sighting::from_observation(device, &obs));
                }
            }
        }
        ev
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
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(percent_decode(k)?, percent_decode(v)?);
        }
    }
    Ok(params)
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

async fn grouped(
    s: &DevAnalytics,
    ev: &Evidence,
    now: Timestamp,
) -> Result<Vec<crate::apps::Application>, &'static str> {
    let mut id_failed = false;
    let fallback = Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
    let Some(fallback) = fallback else {
        return Err("could not initialise ID generator");
    };
    match crate::apps::regroup(&*s.applications, s.tenant, ev, &mut || {
        new_uuid7(now).unwrap_or_else(|| {
            id_failed = true;
            fallback
        })
    })
    .await
    {
        Ok(a) if !id_failed => Ok(a.applications),
        Ok(_) => Err("could not generate application ID"),
        Err(err) => {
            tracing::error!(error = %err, "analytics application grouping failed");
            Err("The application store failed.")
        }
    }
}

async fn get_prevalence(State(s): State<DevAnalytics>) -> Response {
    let now = s.clock.now();
    let ev = s.evidence();
    let apps = match grouped(&s, &ev, now).await {
        Ok(apps) => apps,
        Err(detail) => return problem(StatusCode::INTERNAL_SERVER_ERROR, detail),
    };
    let report = tokio::task::spawn_blocking(move || prevalence(&ev, &apps, now)).await;
    match report {
        Ok(r) => (StatusCode::OK, axum::Json(r)).into_response(),
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "prevalence calculation failed",
        ),
    }
}

async fn get_propagation(State(s): State<DevAnalytics>, RawQuery(query): RawQuery) -> Response {
    let params_map = match parse_query(query.as_deref()) {
        Ok(m) => m,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let mut params = PropagationParams::default();
    if let Some(raw) = params_map.get("min_new_devices") {
        let Ok(v) = raw.parse::<usize>() else {
            return problem(StatusCode::BAD_REQUEST, "invalid min_new_devices");
        };
        params.min_new_devices = v;
    }
    if let Some(raw) = params_map.get("min_new_percent") {
        let Ok(v) = raw.parse::<u8>() else {
            return problem(StatusCode::BAD_REQUEST, "invalid min_new_percent");
        };
        if v > 100 {
            return problem(
                StatusCode::BAD_REQUEST,
                "min_new_percent must be at most 100",
            );
        }
        params.min_new_percent = v;
    }
    if let Some(raw) = params_map.get("window_hours") {
        let Ok(v) = raw.parse::<u32>() else {
            return problem(StatusCode::BAD_REQUEST, "invalid window_hours");
        };
        if v == 0 || v > 24 * 90 {
            return problem(
                StatusCode::BAD_REQUEST,
                "window_hours must be between 1 and 2160",
            );
        }
        params.window_hours = v;
    }

    let now = s.clock.now();
    let ev = s.evidence();
    let current = match published(&s.store, s.tenant, s.group) {
        Ok(p) => p,
        Err(err) => {
            tracing::error!(error = %err, "failed to load published policy for propagation");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load published policy.",
            );
        }
    };
    let items = tokio::task::spawn_blocking(move || {
        let eval = current.as_ref().and_then(|(vp, _)| Evaluator::new(vp).ok());
        propagation(&ev, eval.as_ref(), &params, now)
    })
    .await;
    match items {
        Ok(propagating) => (
            StatusCode::OK,
            axum::Json(json!({ "propagating": propagating })),
        )
            .into_response(),
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "propagation calculation failed",
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeterRequest {
    target: MeterTarget,
    from: Option<Timestamp>,
    until: Option<Timestamp>,
    #[serde(default)]
    pseudonymise_users: bool,
}

async fn post_meter(
    State(s): State<DevAnalytics>,
    RawQuery(query): RawQuery,
    axum::Json(req): axum::Json<MeterRequest>,
) -> Response {
    let params_map = match parse_query(query.as_deref()) {
        Ok(m) => m,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let as_csv = match params_map.get("format").map(String::as_str) {
        None | Some("json") => false,
        Some("csv") => true,
        Some(_) => return problem(StatusCode::BAD_REQUEST, "format must be `json` or `csv`"),
    };

    let now = s.clock.now();
    let until = req.until.unwrap_or(now);
    let from = match req.from {
        Some(t) => t,
        None => Timestamp::from_unix_micros(
            until
                .unix_micros()
                .saturating_sub(DEFAULT_METER_WINDOW_SECS * 1_000_000),
        )
        .unwrap_or(until),
    };
    if from > until {
        return problem(StatusCode::BAD_REQUEST, "`from` must not be after `until`");
    }

    let ev = s.evidence();
    let apps = match s.applications.list(s.tenant).await {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "analytics metering failed reading applications");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The application store failed.",
            );
        }
    };
    let tenant = s.tenant;
    let target = req.target;
    let pseudo = req.pseudonymise_users;
    let result = tokio::task::spawn_blocking(move || {
        let mut r = meter(&target, &ev, &apps, from, until);
        if pseudo {
            pseudonymise_meter(&mut r, tenant);
        }
        r
    })
    .await;
    match result {
        Ok(report) if as_csv => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            )],
            report.to_csv(),
        )
            .into_response(),
        Ok(report) => (StatusCode::OK, axum::Json(report)).into_response(),
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "metering calculation failed",
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordHitsRequest {
    device: HostId,
    report: HitReport,
}

async fn post_hits(
    State(s): State<DevAnalytics>,
    axum::Json(req): axum::Json<RecordHitsRequest>,
) -> Response {
    s.hits.record(
        s.tenant,
        DeviceHits {
            device: req.device,
            report: req.report,
        },
    );
    (StatusCode::CREATED, axum::Json(json!({ "recorded": true }))).into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct HygieneRequest {
    policy: Option<PolicyDocument>,
    risky: BTreeSet<Sha256Hex>,
    unused_days: Option<i64>,
}

async fn post_hygiene(
    State(s): State<DevAnalytics>,
    body: Option<axum::Json<HygieneRequest>>,
) -> Response {
    let req = body.map(|axum::Json(r)| r).unwrap_or_default();
    let mut params = HygieneParams::default();
    if let Some(days) = req.unused_days {
        if !(1..=3650).contains(&days) {
            return problem(
                StatusCode::BAD_REQUEST,
                "unused_days must be between 1 and 3650",
            );
        }
        params.unused_days = days;
    }
    let doc = match req.policy {
        Some(d) => d,
        None => match published(&s.store, s.tenant, s.group) {
            Ok(Some((vp, _))) => vp.document().clone(),
            Ok(None) => {
                return problem(
                    StatusCode::NOT_FOUND,
                    "no policy is published for the group; pass `policy` in request body",
                );
            }
            Err(err) => {
                tracing::error!(error = %err, "failed loading published policy for hygiene");
                return problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not load published policy.",
                );
            }
        },
    };
    let now = s.clock.now();
    let ev = s.evidence();
    let reports = s.hits.reports(s.tenant);
    let mut risky = req.risky;
    let Ok(snapshot) = s.catalogues.read(s.tenant).await else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The catalogue store failed.",
        );
    };
    let catalogue = snapshot.state.effective();
    let business_weight = snapshot.state.business_weight_percent;
    let apps = if catalogue.iter().any(|entry| !entry.advisories.is_empty()) {
        match grouped(&s, &ev, now).await {
            Ok(apps) => apps,
            Err(detail) => return problem(StatusCode::INTERNAL_SERVER_ERROR, detail),
        }
    } else {
        Vec::new()
    };
    let out = tokio::task::spawn_blocking(move || {
        let matching = crate::catalogue::match_with_weight(&catalogue, &apps, &ev, business_weight);
        for assessment in matching.assessed {
            for risk in assessment.version_risks {
                risky.extend(risk.files);
            }
        }
        let u = usage(&reports, now);
        hygiene(&doc, &u, &risky, &ev, &params, now)
    })
    .await;
    match out {
        Ok(report) => (StatusCode::OK, axum::Json(report)).into_response(),
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "hygiene calculation failed",
        ),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use palisade_proto::events::Event;
    use palisade_proto::pki::FixedClock;
    use tower::ServiceExt as _;

    use super::*;
    use crate::enrol::EventStore as _;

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
    async fn prevalence_propagation_and_metering_json_csv_pseudonymised() {
        let tenant = TenantId(uuid(1));
        let group = uuid(2);
        let host = HostId(uuid(3));
        let events = Arc::new(MemoryEvents::default());
        let sha = "11".repeat(32);
        let raw_ev = format!(
            "{{\"schema_version\":\"1.0.0\",\"event_id\":\"{eid}\",\
              \"event_type\":\"exec.decision\",\"category\":\"execution\",\
              \"action\":\"execute\",\"outcome\":\"audited\",\"severity\":3,\
              \"description\":\"Audited execution.\",\
              \"ts\":\"2026-11-30T11:30:00.000000Z\",\"clock_synced\":true,\
              \"tenant_id\":\"{t}\",\"host\":{{\"id\":\"{h}\"}},\
              \"user\":{{\"sid\":\"S-1-5-21-100-200-300-1001\"}},\
              \"file\":{{\"path\":\"C:\\\\Tools\\\\tool.exe\",\"hashes\":{{\"sha256\":\"{sha}\"}},\
              \"user_writable_location\":false,\"device_type\":\"fixed\"}},\
              \"seq\":0}}",
            eid = uuid(10),
            t = tenant.0,
            h = host.0,
        );
        events
            .store(tenant, host, &Event::from_json(&raw_ev).unwrap())
            .unwrap();

        let app = DevAnalytics {
            tenant,
            group,
            store: Arc::new(MemoryStore::default()),
            events,
            repo: Arc::new(MemoryRepository::default()),
            applications: Arc::new(MemoryApplications::default()),
            catalogues: Arc::default(),
            hits: Arc::new(MemoryHitStore::default()),
            clock: Arc::new(FixedClock(ts())),
        }
        .routes();

        // 1. Prevalence returns the observed file.
        let prev = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/dev/v1/analytics/prevalence")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prev.status(), StatusCode::OK);
        let prev_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(prev.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(prev_json["active_devices"], 1);
        assert_eq!(prev_json["files"].as_array().unwrap().len(), 1);

        // 2. Propagation detects the unapproved file when min_new_devices=1.
        let prop = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/dev/v1/analytics/propagation?min_new_devices=1&window_hours=24")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prop.status(), StatusCode::OK);
        let prop_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(prop.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(prop_json["propagating"].as_array().unwrap().len(), 1);

        // 3. Metering CSV with pseudonymise_users=true never leaks raw SID.
        let csv_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/analytics/meter?format=csv")
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        "{{\"target\":{{\"by\":\"hash\",\"sha256\":\"{sha}\"}},\"pseudonymise_users\":true}}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csv_resp.status(), StatusCode::OK);
        assert_eq!(
            csv_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/csv; charset=utf-8")
        );
        let csv_text = String::from_utf8(
            axum::body::to_bytes(csv_resp.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(csv_text.contains("\"dimension\",\"key\",\"executions\""));
        assert!(csv_text.contains("\"user\",\"sha256:"));
        assert!(!csv_text.contains("S-1-5-21-100-200-300-1001"));

        // 4. Hygiene without published or supplied policy returns 404.
        let hyg = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/analytics/hygiene")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hyg.status(), StatusCode::NOT_FOUND);
    }
}
