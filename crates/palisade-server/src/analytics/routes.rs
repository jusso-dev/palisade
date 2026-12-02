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
//!   in the published policy group, with tenant-first sightings on servers, beyond thresholds (`?min_new_devices=N&min_new_percent=P&window_hours=H`).
//! - `POST /dev/v1/analytics/meter`: software metering over `[from, until)` in
//!   JSON, dimension CSV (`?format=csv`) or summary CSV (`?format=summary_csv`), with optional tenant-salted user
//!   pseudonymisation and a group filter (`pseudonymise_users: true`).
//! - `POST /dev/v1/analytics/hits`: stores an agent rule [`HitReport`] for
//!   hygiene aggregation.
//! - `POST /dev/v1/analytics/hygiene`: flags unused, stale, over-broad,
//!   redundant, expired temporary permits and risky-coverage rules against the published (or supplied)
//!   policy without modifying it.
//! - `POST /dev/v1/analytics/hygiene/retire`: checks selected rules against fresh
//!   usage and returns one validated draft and its lifecycle change set.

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
use palisade_policy::lifecycle::{BulkOp, RuleLocation, bulk};
use palisade_policy::model::{PolicyDocument, PolicyId, RuleId};
use palisade_proto::events::{EventType, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::{
    DeviceHits, HygieneParams, MeterReport, MeterTarget, PropagationParams, RuleActivity,
    group_usage, hygiene, meter, propagation,
};
use crate::apps::{ApplicationStore as _, Evidence, MemoryApplications};
use crate::enrol::{
    EnrolStore as _, FileRepository as _, MemoryEvents, MemoryRepository, MemoryStore,
};
use crate::lookback::routes::{group_devices, published};
use crate::problem::Problem;

/// Maximum rule hit reports retained per tenant in [`MemoryHitStore`].
pub const MAX_TENANT_HIT_REPORTS: usize = 50_000;
/// Default metering lookback window when `from` is omitted (30 days, in seconds).
const DEFAULT_METER_WINDOW_SECS: i64 = 30 * 86_400;

type HitReports = BTreeMap<TenantId, VecDeque<(Uuid7, Arc<DeviceHits>)>>;

/// Bounded in-memory store for agent rule hit reports (#76).
#[derive(Debug, Default)]
pub struct MemoryHitStore {
    inner: Mutex<HitReports>,
}

impl MemoryHitStore {
    fn lock(&self) -> MutexGuard<'_, HitReports> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends one device hit report for `tenant`, evicting the oldest report
    /// if the tenant reaches [`MAX_TENANT_HIT_REPORTS`].
    pub fn record(&self, tenant: TenantId, group: Uuid7, hits: DeviceHits) {
        let mut map = self.lock();
        let queue = map.entry(tenant).or_default();
        if queue
            .iter()
            .any(|(g, h)| *g == group && h.device == hits.device && h.report == hits.report)
        {
            return;
        }
        if queue.len() >= MAX_TENANT_HIT_REPORTS {
            queue.pop_front();
        }
        queue.push_back((group, Arc::new(hits)));
    }

    /// Reports for one tenant, group and policy across revisions.
    #[must_use]
    pub fn reports(
        &self,
        tenant: TenantId,
        group: Uuid7,
        policy: palisade_policy::model::PolicyId,
    ) -> Vec<DeviceHits> {
        self.group_reports(tenant, group, Some(policy))
            .into_iter()
            .map(|h| (*h).clone())
            .collect()
    }

    fn group_reports(
        &self,
        tenant: TenantId,
        group: Uuid7,
        policy: Option<PolicyId>,
    ) -> Vec<Arc<DeviceHits>> {
        self.lock()
            .get(&tenant)
            .map(|q| {
                q.iter()
                    .filter(|(g, h)| {
                        *g == group && policy.is_none_or(|id| h.report.policy_id == id)
                    })
                    .map(|(_, h)| h.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Replaces raw user identifiers in `report.by_user` with deterministic
/// tenant-salted SHA-256 pseudonyms (`sha256:<16 hex>`), summing counts if two
/// keys ever collide.
pub fn pseudonymise_meter(report: &mut MeterReport, tenant: TenantId) {
    let mut mapped: BTreeMap<String, u64> = BTreeMap::new();
    for (user, count) in std::mem::take(&mut report.by_user) {
        let key = pseudonymise_user(tenant, &user);
        let entry = mapped.entry(key).or_default();
        *entry = entry.saturating_add(count);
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
    /// Inventory snapshots, including files without execution events.
    pub inventory: Arc<crate::enrol::MemoryDeviceInventory>,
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
            .route(
                "/dev/v1/analytics/propagation/alerts",
                get(propagation_alerts),
            )
            .route("/dev/v1/analytics/meter", post(post_meter))
            .route("/dev/v1/analytics/hits", post(post_hits))
            .route("/dev/v1/analytics/hygiene", post(post_hygiene))
            .route("/dev/v1/analytics/hygiene/retire", post(retire))
            .with_state(self)
    }

    fn evidence(&self, devices: Option<&BTreeSet<HostId>>) -> Evidence {
        let mut ev = Evidence::default();
        let now = self.clock.now();
        for event in self.events.events() {
            if event.tenant_id == self.tenant
                && event.mode != Some(palisade_proto::events::EventMode::Simulate)
                && devices.is_none_or(|ids| ids.contains(&event.host.id))
            {
                // A future-dated exit cannot prove that an ongoing process has ended.
                if matches!(
                    event.event_type,
                    EventType::ProcessCreated | EventType::ProcessExited
                ) && event.ts > now
                {
                    continue;
                }
                ev.add_event(&event);
                ev.add_learning_sighting(&event);
            }
        }
        let enrolled = self
            .store
            .devices()
            .into_iter()
            .filter(|d| {
                d.tenant == self.tenant
                    && !d.revoked
                    && devices.is_none_or(|ids| ids.contains(&d.device))
            })
            .map(|d| d.device);
        ev.add_inventory(self.tenant, enrolled, &self.inventory, &*self.repo);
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
    let ev = s.evidence(None);
    let apps = match grouped(&s, &ev, now).await {
        Ok(apps) => apps,
        Err(detail) => return problem(StatusCode::INTERNAL_SERVER_ERROR, detail),
    };
    let devices: BTreeMap<_, _> = s
        .store
        .devices()
        .into_iter()
        .filter(|d| d.tenant == s.tenant)
        .map(|d| (d.device, d.group))
        .collect();
    let groups: BTreeSet<_> = devices.values().copied().collect();
    let mut policies = BTreeMap::new();
    for group in groups {
        match published(&s.store, s.tenant, group) {
            Ok(policy) => {
                policies.insert(group, policy);
            }
            Err(err) => return problem(StatusCode::CONFLICT, err),
        }
    }
    let report = tokio::task::spawn_blocking(move || {
        let evaluators: Result<BTreeMap<_, _>, _> = policies
            .iter()
            .map(|(group, policy)| {
                policy
                    .as_ref()
                    .map(|(p, sets)| Evaluator::with_library(p, sets))
                    .transpose()
                    .map(|e| (*group, e))
            })
            .collect();
        let evaluators = evaluators?;
        let report = super::prevalence_with_groups(&ev, &apps, now, &devices, &evaluators);
        Ok::<_, palisade_policy::evaluate::BuildError>(report)
    })
    .await;
    match report {
        Ok(Ok(r)) => (StatusCode::OK, axum::Json(r)).into_response(),
        Ok(Err(_)) => problem(
            StatusCode::CONFLICT,
            "The published policy cannot be evaluated.",
        ),
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "prevalence calculation failed",
        ),
    }
}

async fn propagation_alerts(State(s): State<DevAnalytics>) -> Response {
    axum::Json(s.events.propagation_alerts(s.tenant, s.group)).into_response()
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
    let devices = group_devices(&s.store, s.tenant, s.group);
    let tenant_evidence = s.evidence(None);
    let ev = s.evidence(Some(&devices));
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
        let eval = current
            .as_ref()
            .map(|(vp, sets)| Evaluator::with_library(vp, sets))
            .transpose()?;
        let first_seen =
            super::new_files_on_servers(&tenant_evidence, &devices, params.window_hours, now);
        Ok::<_, palisade_policy::evaluate::BuildError>((
            propagation(&ev, eval.as_ref(), &params, now),
            first_seen,
        ))
    })
    .await;
    match items {
        Ok(Ok((propagating, first_seen))) => (
            StatusCode::OK,
            axum::Json(json!({ "group": s.group, "propagating": propagating, "new_file_first_seen": first_seen })),
        )
            .into_response(),
        Ok(Err(_)) => problem(
            StatusCode::CONFLICT,
            "The published policy cannot be evaluated.",
        ),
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
    group: Option<Uuid7>,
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
    let format = params_map.get("format").map_or("json", String::as_str);
    if !matches!(format, "json" | "csv" | "summary_csv") {
        return problem(
            StatusCode::BAD_REQUEST,
            "format must be `json`, `csv` or `summary_csv`",
        );
    }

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

    let devices = req
        .group
        .map(|group| group_devices(&s.store, s.tenant, group));
    let mut ev = s.evidence(devices.as_ref());
    let process_images: BTreeSet<_> = ev
        .lifetimes
        .intervals()
        .filter(|(start, end)| from.max(start.at) < until.min(*end))
        .filter_map(|(start, _)| start.image)
        .collect();
    if matches!(req.target, MeterTarget::Product { .. }) {
        for sha in &process_images {
            if !ev.files.contains_key(sha)
                && let Some(identity) = s.repo.identity(s.tenant, sha)
            {
                ev.add_identity(*sha, &identity.content);
            }
        }
    }
    let groups: BTreeMap<_, _> = s
        .store
        .devices()
        .into_iter()
        .filter(|d| d.tenant == s.tenant)
        .map(|d| (d.device.0.to_string(), d.group))
        .collect();
    let mut apps = match s.applications.list(s.tenant).await {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "analytics metering failed reading applications");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The application store failed.",
            );
        }
    };
    if req.group.is_some() {
        for app in &mut apps {
            app.members.retain(|m| {
                ev.files.contains_key(&m.sha256)
                    || ev.sightings.contains_key(&m.sha256)
                    || process_images.contains(&m.sha256)
            });
        }
    }
    let tenant = s.tenant;
    let target = req.target;
    let pseudo = req.pseudonymise_users;
    let result = tokio::task::spawn_blocking(move || {
        let mut r = meter(&target, &ev, &apps, from, until);
        for (device, count) in &r.by_device {
            if let Some(group) = groups.get(device) {
                let total = r.by_group.entry(*group).or_default();
                *total = total.saturating_add(*count);
            }
        }
        if pseudo {
            pseudonymise_meter(&mut r, tenant);
        }
        r
    })
    .await;
    match result {
        Ok(report) if format != "json" => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            )],
            if format == "summary_csv" {
                report.summary_csv()
            } else {
                report.to_csv()
            },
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
    if !s
        .store
        .device(req.device)
        .is_some_and(|d| d.tenant == s.tenant && d.group == s.group && !d.revoked)
    {
        return problem(
            StatusCode::NOT_FOUND,
            "Device is not enrolled in this group.",
        );
    }
    s.hits.record(
        s.tenant,
        s.group,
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
    let published = if let Some(source) = s.store.published_source(s.tenant, s.group) {
        Some((*source).clone())
    } else {
        match published(&s.store, s.tenant, s.group) {
            Ok(p) => p.map(|(v, _)| v.into_document()),
            Err(err) => {
                tracing::error!(error = %err, "failed loading published policy for hygiene");
                return problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not load published policy.",
                );
            }
        }
    };
    // A supplied draft may contain rules that were never monitored, even
    // when its caller kept the published revision number.
    let observed_policy = req.policy.is_none() || req.policy == published;
    let Some(doc) = req.policy.or(published) else {
        return problem(
            StatusCode::NOT_FOUND,
            "no policy is published for the group; pass `policy` in request body",
        );
    };
    let now = s.clock.now();
    let devices = group_devices(&s.store, s.tenant, s.group);
    let ev = s.evidence(Some(&devices));
    let reports = s.hits.group_reports(s.tenant, s.group, None);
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
        match grouped(&s, &s.evidence(None), now).await {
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
        let observed = if observed_policy {
            devices
        } else {
            BTreeSet::new()
        };
        let u = group_usage(&doc, reports.iter().map(AsRef::as_ref), &observed, now);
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireRequest {
    policy_id: PolicyId,
    base_revision: u64,
    rules: BTreeSet<RuleId>,
    actor: String,
    reason: String,
    #[serde(default)]
    unused_days: Option<i64>,
}

/// Produces a reviewed draft for the existing publish path, bound to the
/// named base policy. All selections must still qualify at draft time.
async fn retire(
    State(s): State<DevAnalytics>,
    axum::Json(req): axum::Json<RetireRequest>,
) -> Response {
    match tokio::task::spawn_blocking(move || retirement_draft(&s, req)).await {
        Ok(response) => response,
        Err(_) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Retirement calculation failed.",
        ),
    }
}

fn retirement_draft(s: &DevAnalytics, req: RetireRequest) -> Response {
    let days = req
        .unused_days
        .unwrap_or(HygieneParams::default().unused_days);
    if req.rules.is_empty() || !(1..=3650).contains(&days) {
        return problem(
            StatusCode::BAD_REQUEST,
            "Select at least one rule and use an unused_days value from 1 to 3650.",
        );
    }
    let Some(source) = s.store.published_source(s.tenant, s.group) else {
        return problem(
            StatusCode::CONFLICT,
            "Retirement needs the published authoring document to preserve its governance metadata.",
        );
    };
    let mut doc = (*source).clone();
    if doc.policy.id != req.policy_id || doc.policy.revision != req.base_revision {
        return problem(
            StatusCode::CONFLICT,
            "Published policy has changed. Review hygiene again.",
        );
    }
    let Some(revision) = req.base_revision.checked_add(1) else {
        return problem(StatusCode::CONFLICT, "Policy revision exhausted.");
    };
    let now = s.clock.now();
    let reports = s.hits.group_reports(s.tenant, s.group, None);
    let devices = group_devices(&s.store, s.tenant, s.group);
    let usage = group_usage(&doc, reports.iter().map(AsRef::as_ref), &devices, now);
    let mut selected = Vec::new();
    for set in &doc.rule_sets {
        for rule in &set.rules {
            if req.rules.contains(&rule.id)
                && rule.enabled
                && !set.mandatory
                && usage
                    .get(&rule.id)
                    .is_some_and(|u| u.activity(days, now) == RuleActivity::Unused)
            {
                selected.push(RuleLocation {
                    rule_set_id: set.id,
                    rule_id: rule.id,
                });
            }
        }
    }
    if selected.len() != req.rules.len() {
        return problem(
            StatusCode::CONFLICT,
            "Selection includes a protected rule or a rule without sufficient evidence of inactivity.",
        );
    }
    let at = palisade_policy::model::Timestamp(now.unix_micros().div_euclid(1_000_000));
    let audit = match bulk(
        &mut doc,
        &selected,
        &BulkOp::Retire,
        &req.actor,
        &req.reason,
        at,
    ) {
        Ok(change) => change,
        Err(err) => return problem(StatusCode::BAD_REQUEST, err.to_string()),
    };
    doc.policy.revision = revision;
    match doc.validate() {
        Ok(draft) => {
            let change = json!(audit);
            tracing::info!(
                event = "dev.policy.retirement_drafted",
                tenant = %s.tenant.0,
                group = %s.group,
                policy_id = %req.policy_id,
                base_revision = req.base_revision,
                revision,
                unused_days = days,
                change = %change,
                "Reviewed bulk rule retirement"
            );
            axum::Json(json!({
                "base_revision": req.base_revision,
                "document": draft.document(),
                "change": change
            }))
            .into_response()
        }
        Err(_) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Retirement would produce an invalid policy.",
        ),
    }
}

#[cfg(test)]
mod tests {
    mod concurrency;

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

    fn enrol(store: &MemoryStore, tenant: TenantId, group: Uuid7, host: HostId) {
        store.add_device(crate::enrol::DeviceRecord {
            device: host,
            tenant,
            group,
            key_sha256: Sha256Hex::from_bytes([0; 32]),
            serial: vec![1],
            key_protection: palisade_proto::comms::KeyProtection::Software,
            hostname: "ws".into(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: ts(),
            last_seen: Some(ts()),
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: None,
            stale_at: None,
            replaced_by: None,
        });
    }

    async fn json_request(
        router: &Router,
        method: &str,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes))),
        )
    }

    #[tokio::test]
    async fn observed_ninety_day_selection_retires_in_one_publishable_change() {
        use crate::enrol::dev::{DEV_GROUP, DEV_TENANT, DevServer};
        use palisade_policy::model::Timestamp as CounterTime;
        let dir = std::env::temp_dir().join(format!("palisade-hygiene-{}", std::process::id()));
        let dev = DevServer::create_with_clock(
            &dir,
            &["localhost".parse().unwrap()],
            Default::default(),
            Arc::new(FixedClock(ts())),
        )
        .unwrap();
        let tenant = TenantId(DEV_TENANT.parse().unwrap());
        let group = DEV_GROUP.parse().unwrap();
        let doc = super::super::tests::hygiene_doc();
        dev.publish_input(&serde_json::to_vec(&doc).unwrap())
            .unwrap();
        let router = dev.analytics_routes();
        let validated = doc.clone().validate().unwrap();
        let evaluator = Evaluator::new(&validated).unwrap();
        let (old, never, recent, later) = {
            let r = &doc.rule_sets[0].rules;
            (r[0].id, r[1].id, r[2].id, r[3].id)
        };
        let base = ts().unix_micros() / 1_000_000;
        let cutoff = CounterTime(base - 90 * 86_400);
        let first = evaluator.counters();
        let second = evaluator.counters();
        for (host, counters) in [(1, &first), (2, &second)] {
            enrol(&dev.store, tenant, group, HostId(uuid(host)));
            assert_eq!(counters.report(cutoff).observed_since, Some(cutoff));
        }
        first.hit(first.ordinal(old).unwrap(), b"a", cutoff);
        second.hit(
            second.ordinal(recent).unwrap(),
            b"b",
            CounterTime(cutoff.0 + 1),
        );
        let report = |host, r| json!({"device": HostId(uuid(host)), "report": r});
        let hits = "/dev/v1/analytics/hits";
        let hygiene = "/dev/v1/analytics/hygiene";
        let retire = "/dev/v1/analytics/hygiene/retire";
        let selection = json!({"policy_id":doc.policy.id, "base_revision":1, "rules":[old,never],
            "actor":"Reviewer", "reason":"Quarterly review"});
        assert_eq!(
            json_request(
                &router,
                "POST",
                hits,
                report(1, first.report(CounterTime(base)))
            )
            .await
            .0,
            StatusCode::CREATED
        );
        assert_eq!(
            json_request(&router, "POST", hygiene, json!({})).await.1["unused"],
            0
        );
        assert_eq!(
            json_request(&router, "POST", retire, selection.clone())
                .await
                .0,
            StatusCode::CONFLICT
        );

        // Each device must cover the whole window.
        let refreshed = second.report(CounterTime(base - 1));
        assert_eq!(
            json_request(&router, "POST", hits, report(2, refreshed))
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            json_request(&router, "POST", hygiene, json!({})).await.1["unused"],
            0,
            "the common observation window is one second short"
        );
        second.hit(second.ordinal(later).unwrap(), b"c", CounterTime(base));
        assert_eq!(
            json_request(
                &router,
                "POST",
                hits,
                report(2, second.report(CounterTime(base)))
            )
            .await
            .0,
            StatusCode::CREATED
        );
        let (status, result) = json_request(&router, "POST", hygiene, json!({})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["unused"], 2, "{result}");
        let rows = result["rules"].as_array().unwrap();
        for (id, expected) in [
            (old, "unused"),
            (never, "unused"),
            (recent, "matched"),
            (later, "matched"),
        ] {
            assert_eq!(
                rows.iter().find(|r| r["rule_id"] == json!(id)).unwrap()["activity"],
                expected
            );
        }
        let mut mixed = selection.clone();
        mixed["rules"] = json!([never, later]);
        assert_eq!(
            json_request(&router, "POST", retire, mixed).await.0,
            StatusCode::CONFLICT
        );
        let (status, draft) = json_request(&router, "POST", retire, selection.clone()).await;
        assert_eq!(status, StatusCode::OK, "{draft}");
        let change = &draft["change"];
        assert_eq!(change["actor"], "Reviewer");
        assert_eq!(change["reason"], "Quarterly review");
        assert_eq!(change["at"], json!(CounterTime(base)));
        let changes = change["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2);
        assert!(changes.iter().all(|c| c["enabled"] == json!([true, false])));
        assert_eq!(draft["base_revision"], 1);
        assert_eq!(draft["document"]["policy"]["revision"], 2);
        let before = &doc.rule_sets[0].rules;
        let after: PolicyDocument = serde_json::from_value(draft["document"].clone()).unwrap();
        assert_eq!(&after.rule_sets[0].rules[2..], &before[2..]);
        for r in &after.rule_sets[0].rules[..2] {
            assert_eq!(r.metadata.last_reviewed_by.as_deref(), Some("Reviewer"));
            assert_eq!(r.metadata.last_reviewed_at, Some(CounterTime(base)));
            assert_eq!(r.metadata.updated_by.as_deref(), Some("Reviewer"));
            assert_eq!(r.metadata.updated_at, Some(CounterTime(base)));
            assert_eq!(
                r.metadata.comment.as_deref(),
                Some("retired: Quarterly review")
            );
        }
        assert_eq!(
            published(&dev.store, tenant, group)
                .unwrap()
                .unwrap()
                .0
                .document()
                .policy
                .revision,
            1
        );
        dev.publish_input(&serde_json::to_vec(&draft["document"]).unwrap())
            .unwrap();
        let (published, _) = published(&dev.store, tenant, group).unwrap().unwrap();
        for r in &published.document().rule_sets[0].rules[..4] {
            assert_eq!(r.enabled, r.id == recent || r.id == later);
        }
        assert_eq!(
            json_request(&router, "POST", retire, selection).await.0,
            StatusCode::CONFLICT
        );
        // Publishing a raw envelope replaces the authoring source atomically.
        let envelope = dev.store.published(tenant, group).unwrap();
        dev.store.publish(tenant, group, envelope);
        assert!(dev.store.published_source(tenant, group).is_none());
        drop(router);
        drop(dev);
        std::fs::remove_dir_all(dir).unwrap();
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

        let store = Arc::new(MemoryStore::default());
        enrol(&store, tenant, group, host);
        let app = DevAnalytics {
            tenant,
            group,
            store,
            inventory: Arc::default(),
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

    #[tokio::test]
    async fn policy_scopes_ignore_other_groups_and_tenants_and_retried_hit_reports() {
        use crate::apps::fixture::{event, sha};
        let own = TenantId(uuid(1));
        let other = TenantId(uuid(2));
        let home = uuid(3);
        let away = uuid(4);
        let state = DevAnalytics {
            tenant: own,
            group: home,
            store: Arc::default(),
            inventory: Arc::default(),
            events: Arc::default(),
            repo: Arc::default(),
            applications: Arc::default(),
            catalogues: Arc::default(),
            hits: Arc::default(),
            clock: Arc::new(FixedClock(ts())),
        };
        let foreign_hash = sha(2);
        for (seq, tenant, group, hash, count) in [
            (1, own, home, sha(1), 4),
            (2, own, away, sha(1), 9),
            (3, own, away, foreign_hash, 9),
            (4, other, home, foreign_hash, 8),
        ] {
            let host = HostId(uuid(seq));
            enrol(&state.store, tenant, group, host);
            let e = event(
                "exec.decision",
                0,
                json!({"event_id":uuid(10+seq), "tenant_id":tenant, "host":{"id":host},
                    "ts":"2026-11-30T11:30:00.000000Z","file":{"hashes":{"sha256":hash}},
                    "aggregate":{"kind":"summary","count":count,"window_secs":300,
                        "first_seen":"2026-11-30T11:29:00.000000Z","last_seen":"2026-11-30T11:30:00.000000Z"}
                }),
            );
            state.events.store(tenant, host, &e).unwrap();
        }
        let simulated = event(
            "exec.decision",
            0,
            json!({"event_id":uuid(23), "tenant_id":own, "host":{"id":HostId(uuid(1))},
                "ts":"2026-11-30T11:30:00.000000Z","mode":"simulate","file":{"hashes":{"sha256":sha(1)}}
            }),
        );
        state
            .events
            .store(own, HostId(uuid(1)), &simulated)
            .unwrap();
        let away_routes = DevAnalytics {
            group: away,
            ..state.clone()
        }
        .routes();
        let router = state.routes();
        let (_, fleet) =
            json_request(&router, "GET", "/dev/v1/analytics/prevalence", json!(null)).await;
        assert_eq!(fleet["active_devices"], 3);
        let file = &fleet["files"][0];
        assert_eq!(file["groups_present"], json!([home, away]));
        assert_eq!(
            file["approval_by_group"],
            json!({home.to_string():{"by":"unhandled"},away.to_string():{"by":"unhandled"}})
        );
        let (_, local) = json_request(
            &router,
            "GET",
            "/dev/v1/analytics/propagation?min_new_devices=1",
            json!(null),
        )
        .await;
        assert_eq!(local["propagating"].as_array().unwrap().len(), 1);
        assert_eq!(local["propagating"][0]["sha256"], json!(sha(1)));
        let target = json!({"by":"hash","sha256":sha(1)});
        let (_, all) = json_request(
            &router,
            "POST",
            "/dev/v1/analytics/meter",
            json!({"target":target}),
        )
        .await;
        assert_eq!(all["executions"], 13);
        assert_eq!(
            all.get("peak_concurrent_users"),
            Some(&serde_json::Value::Null)
        );
        assert_eq!(all["concurrency_coverage"], "unknown");
        assert_eq!(
            all["by_group"],
            json!({home.to_string():4, away.to_string():9})
        );
        let (_, scoped) = json_request(
            &router,
            "POST",
            "/dev/v1/analytics/meter",
            json!({"target":target,"group":home}),
        )
        .await;
        assert_eq!(scoped["executions"], 4);
        assert_eq!(scoped["by_device"], json!({uuid(1).to_string():4}));

        let policy = super::super::tests::hygiene_doc();
        let rule = policy.rule_sets[0].rules[0].id;
        let mut report =
            super::super::tests::hits(1, 28 * 86_400, &[(1, 4, Some(28 * 86_400))], false).report;
        report.policy_id = policy.policy.id;
        report.rules[0].rule_id = rule;
        let record =
            |device, report: &HitReport| json!({"device":HostId(uuid(device)),"report":report});
        for _ in 0..2 {
            assert_eq!(
                json_request(
                    &router,
                    "POST",
                    "/dev/v1/analytics/hits",
                    record(1, &report)
                )
                .await
                .0,
                StatusCode::CREATED
            );
        }
        assert_eq!(
            json_request(
                &router,
                "POST",
                "/dev/v1/analytics/hits",
                record(2, &report)
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            json_request(
                &router,
                "POST",
                "/dev/v1/analytics/hits",
                record(4, &report)
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            json_request(
                &away_routes,
                "POST",
                "/dev/v1/analytics/hits",
                record(2, &report)
            )
            .await
            .0,
            StatusCode::CREATED
        );
        report.policy_id = palisade_policy::model::PolicyId(uuid(99));
        assert_eq!(
            json_request(
                &router,
                "POST",
                "/dev/v1/analytics/hits",
                record(1, &report)
            )
            .await
            .0,
            StatusCode::CREATED
        );
        let (status, hygiene) = json_request(
            &router,
            "POST",
            "/dev/v1/analytics/hygiene",
            json!({"policy":policy, "risky":[foreign_hash]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let rows = hygiene["rules"].as_array().unwrap();
        let matched = rows.iter().find(|r| r["rule_id"] == json!(rule)).unwrap();
        assert_eq!(matched["usage"]["hits_7d"], 4);
        assert!(rows.iter().all(|r| {
            !r["flags"]
                .as_array()
                .unwrap()
                .contains(&json!("risky_coverage"))
        }));
    }
}
