//! The development server's readiness routes (#71).
//!
//! Like the other `/dev/v1` routes they have **no authentication**: the
//! development server binds to loopback only, and the real admin API, with
//! RBAC and audit, is #229. They read the events the development ingest
//! kept ([`MemoryEvents`]) and the policy published for the development
//! group, and keep reports in a [`ReportStore`].
//!
//! - `POST /dev/v1/readiness` runs an analysis and stores its report. The
//!   JSON body is optional and every field in it too: `policy` (a policy
//!   document; default the published one), `candidate` (a document to
//!   compare with), `devices` (default every enrolled, unrevoked device of
//!   the group), `until` (seconds; default now) and `params`
//!   ([`ReadinessParams`]). It answers `201` with the report and its `id`.
//! - `GET /dev/v1/readiness` lists report summaries, newest first.
//! - `GET /dev/v1/readiness/{id}` returns one report.
//! - `GET /dev/v1/readiness/{id}/items?simulated=true|false|any` returns
//!   the report's top items: those with simulated denies (`true`), those
//!   blocked outright (`false`), or both (`any`, the default).
//! - `GET /dev/v1/events?simulated=true|false|any` queries recorded events
//!   with simulated-deny metadata (`simulated`, `decision_trace_ref`,
//!   `rule_ids`, `mode_source`).
//! - `POST /dev/v1/policy/test` evaluates selected event IDs, inline events,
//!   file hashes, or file paths against a published policy version or draft
//!   policy, returning per-item decisions, full traces, and `unsimulatable`
//!   rule warnings.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_policy::bundle::{BundleLimits, BundleSets, PolicyBundle};
use palisade_policy::model::{Field, Mode, ObjectType, PolicyDocument};
use palisade_policy::trace::simulate::{
    FactsSnapshot, Simulator, SnapshotContext, SnapshotFacts, SnapshotPath, SnapshotState,
    SnapshotVolume,
};
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, HostId, TenantId, Uuid7};
use palisade_proto::pki::Clock;
use palisade_proto::policy_bundle::envelope::Envelope;
use serde::Deserialize;
use serde_json::json;

use super::policy_test::{
    MAX_TEST_ITEMS, SimulatedEventRecord, TestInputKind, TestItem, evaluate_items, project_event,
};
use super::store::{ReportStore, StoredReport, created_at};
use super::{PAGE_SIZE, ReadinessParams, Report, Request, analyse_pages, replay};
use crate::enrol::{EnrolStore, MemoryEvents, MemoryStore};
use crate::problem::Problem;

/// What the routes read and write.
#[derive(Clone)]
pub struct DevReadiness {
    /// The tenant every request acts for.
    pub tenant: TenantId,
    /// The group the published policy and the default devices come from.
    pub group: Uuid7,
    /// Enrolled devices and published policy.
    pub store: Arc<MemoryStore>,
    /// The ingested events.
    pub events: Arc<MemoryEvents>,
    /// The same application identities and triage items used by the live group inbox.
    pub inbox: crate::inbox::routes::DevInbox,
    /// Where reports go.
    pub reports: Arc<dyn ReportStore>,
    /// The clock, for `until` and report times.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevReadiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevReadiness")
            .field("tenant", &self.tenant)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl DevReadiness {
    /// The routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route("/dev/v1/readiness", get(list).post(run))
            .route("/dev/v1/readiness/{id}", get(one))
            .route("/dev/v1/readiness/{id}/items", get(items))
            .route("/dev/v1/events", get(query_events))
            .route("/dev/v1/policy/test", post(policy_test))
            .with_state(self)
    }

    fn devices(&self) -> BTreeSet<HostId> {
        group_devices(&self.store, self.tenant, self.group)
    }
}

/// The policy published for `group`, decoded and validated, with its
/// library sets; `None` when nothing is published.
pub(crate) fn published(
    store: &MemoryStore,
    tenant: TenantId,
    group: Uuid7,
) -> Result<Option<(ValidatedPolicy, BundleSets)>, String> {
    let Some(published) = store.published(tenant, group) else {
        return Ok(None);
    };
    decode_published(&published).map(Some)
}

pub(crate) fn decode_published(
    published: &crate::enrol::Published,
) -> Result<(ValidatedPolicy, BundleSets), String> {
    let limits = BundleLimits::DEFAULT;
    let envelope = Envelope::decode(&published.envelope, &limits)
        .map_err(|e| format!("the published envelope does not decode: {e}"))?;
    if palisade_proto::policy_bundle::content_hash(envelope.payload()) != published.bundle_hash {
        return Err("the published bundle does not match its digest".into());
    }
    let bundle = PolicyBundle::decode(envelope.payload(), &limits)
        .map_err(|e| format!("the published bundle does not decode: {e}"))?;
    let policy = bundle
        .validate()
        .map_err(|e| format!("the published policy is not valid: {} errors", e.len()))?;
    Ok((policy, BundleSets::new(&bundle)))
}

/// The enrolled, unrevoked devices of `group`.
pub(crate) fn group_devices<S: EnrolStore + ?Sized>(
    store: &Arc<S>,
    tenant: TenantId,
    group: Uuid7,
) -> BTreeSet<HostId> {
    store
        .list_devices(tenant)
        .into_iter()
        .filter(|d| d.group == group && !d.revoked)
        .map(|d| d.device)
        .collect()
}

/// SHA-256 of the sorted, fixed-width device IDs replayed for the group.
pub(crate) fn membership_hash(devices: &BTreeSet<HostId>) -> palisade_proto::events::Sha256Hex {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for device in devices {
        hash.update(device.0.as_bytes());
    }
    palisade_proto::events::Sha256Hex::from_bytes(hash.finalize().into())
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunBody {
    #[serde(default)]
    policy: Option<serde_json::Value>,
    #[serde(default)]
    candidate: Option<serde_json::Value>,
    #[serde(default)]
    devices: Option<Vec<HostId>>,
    #[serde(default)]
    until: Option<i64>,
    #[serde(default)]
    params: ReadinessParams,
    #[serde(default)]
    unresolved_triage_by_device: BTreeMap<HostId, u64>,
    #[serde(default)]
    inbox_coverage: Option<crate::inbox::scan::Coverage>,
}

pub(crate) fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

fn document(v: &serde_json::Value, what: &str) -> Result<PolicyDocument, Box<Response>> {
    PolicyDocument::from_json(&v.to_string()).map_err(|e| {
        Box::new(problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("`{what}` is not a policy document: {e}"),
        ))
    })
}

/// A fresh UUIDv7: 48 bits of milliseconds, the version, and random bits.
pub(crate) fn new_id(now_secs: i64) -> Option<Uuid7> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let ms = u64::try_from(now_secs.checked_mul(1000)?)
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

async fn run(State(s): State<DevReadiness>, body: Bytes) -> Response {
    let body: RunBody = if body.is_empty() {
        RunBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(e) => return problem(StatusCode::BAD_REQUEST, format!("bad body: {e}")),
        }
    };
    let mut base_hash = None;
    let (policy, sets) = match &body.policy {
        Some(v) => match document(v, "policy").map(|d| d.validate()) {
            Ok(Ok(p)) => (p, None),
            Ok(Err(errors)) => {
                return problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("`policy` is not valid: {} errors", errors.len()),
                );
            }
            Err(r) => return *r,
        },
        None => {
            let Some(base) = s.store.published(s.tenant, s.group) else {
                return problem(
                    StatusCode::CONFLICT,
                    "no policy is published for the group; send one as `policy`",
                );
            };
            base_hash = Some(base.bundle_hash);
            match decode_published(&base) {
                Ok((p, sets)) => (p, Some(sets)),
                Err(e) => return problem(StatusCode::CONFLICT, e),
            }
        }
    };
    let candidate = match &body.candidate {
        Some(v) => match document(v, "candidate") {
            Ok(d) => Some(d),
            Err(r) => return *r,
        },
        None => None,
    };
    let timestamp = s.clock.now();
    let now = created_at(timestamp);
    let observed_policy = body.candidate.is_none();
    let live_group = body.until.is_none() && body.devices.is_none() && body.policy.is_none();
    let group = s.devices();
    let devices = body
        .devices
        .map_or_else(|| group.clone(), |v| v.into_iter().collect());
    if !devices.is_subset(&group) {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "requested devices must belong to the active group",
        );
    }
    let until = body.until.unwrap_or(now);
    let params = body.params;
    if let Err(e) = params.check() {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string());
    }
    let cut = s.events.journal_cut(s.tenant);
    let mut unresolved_triage_by_device = body.unresolved_triage_by_device;
    let mut inbox_coverage = body.inbox_coverage;
    if live_group && let Some(library) = &sets {
        let store = s.events.clone();
        let evidence = tokio::task::spawn_blocking(move || {
            let mut evidence = crate::apps::Evidence::default();
            for page in store.pages(cut, PAGE_SIZE, |_| true) {
                for event in &page {
                    evidence.add_event(event);
                    evidence.add_learning_sighting(event);
                }
            }
            evidence
        })
        .await;
        let Ok(evidence) = evidence else {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the evidence scan failed",
            );
        };
        let snapshot = crate::inbox::routes::readiness_snapshot(
            &s.inbox, evidence, &policy, library, &devices, timestamp,
        )
        .await;
        let (coverage, counts) = match snapshot {
            Ok(snapshot) => snapshot,
            Err(response) => return *response,
        };
        // Current group reports always describe the server's own inventory and review state.
        unresolved_triage_by_device = counts;
        inbox_coverage = Some(coverage);
    }
    let store = s.events.clone();
    let analysed = tokio::task::spawn_blocking(move || {
        let req = Request {
            policy: &policy,
            library: sets.as_ref().map(|s| s as _),
            candidate,
            devices,
            until,
            params,
            unresolved_triage_by_device,
            inbox_coverage,
        };
        let (from, until) = params.window(until);
        let pages = store.pages(cut, PAGE_SIZE, |event| {
            req.devices.contains(&event.host.id)
                && (from..until).contains(&super::replay::event_secs(event))
        });
        analyse_pages(&req, pages.map(Ok))
    })
    .await;
    let report: Report = match analysed {
        Ok(Ok(r)) => r,
        Ok(Err(super::AnalysisError::Storage(e))) => {
            tracing::error!(error = %e, "historical replay scratch storage unavailable");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the analysis could not be completed",
            );
        }
        Ok(Err(e)) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "the analysis failed"),
    };
    let Some(id) = new_id(now) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "no report ID");
    };
    let mut stored = match StoredReport::new(id, Some(s.group), now, &report) {
        Ok(r) => r,
        Err(e) => return problem(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if live_group && observed_policy {
        stored.report["inbox_coverage_source"] = json!("live_group");
        // Ad hoc thresholds may tighten the default gate, never relax it.
        let defaults = ReadinessParams::default();
        if params.period_days == defaults.period_days
            && params.min_observation_days >= defaults.min_observation_days
            && params.max_would_blocks_per_device_per_day
                <= defaults.max_would_blocks_per_device_per_day
            && params.max_distinct_new_items_per_day <= defaults.max_distinct_new_items_per_day
        {
            stored.report["publication_members_hash"] = json!(membership_hash(&group));
            stored.report["publication_base_hash"] = json!(base_hash);
        }
    }
    if let Err(e) = s.reports.save(s.tenant, stored.clone()).await {
        tracing::error!(error = %e, "a readiness report could not be stored");
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the report could not be stored",
        );
    }
    (StatusCode::CREATED, axum::Json(stored)).into_response()
}

async fn list(State(s): State<DevReadiness>) -> Response {
    match s.reports.list(s.tenant, None, super::store::MAX_LIST).await {
        Ok(r) => axum::Json(json!({ "reports": r })).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "readiness reports could not be listed");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the reports could not be read",
            )
        }
    }
}

async fn fetch(
    reports: &dyn ReportStore,
    tenant: TenantId,
    id: &str,
) -> Result<StoredReport, Box<Response>> {
    let id: Uuid7 = id
        .parse()
        .map_err(|_| Box::new(problem(StatusCode::BAD_REQUEST, "the ID is not a UUIDv7")))?;
    match reports.get(tenant, id).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(Box::new(StatusCode::NOT_FOUND.into_response())),
        Err(e) => {
            tracing::error!(error = %e, "a readiness report could not be read");
            Err(Box::new(problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the report could not be read",
            )))
        }
    }
}

/// Download the immutable report selected by the authenticated tenant.
pub(crate) async fn export_csv(reports: &dyn ReportStore, tenant: TenantId, id: &str) -> Response {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
    let report = match fetch(reports, tenant, id).await {
        Ok(report) => report,
        Err(response) => return *response,
    };
    let Some(csv) = report.csv() else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid stored readiness report",
        );
    };
    (
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"readiness-{}.csv\"", report.id),
            ),
        ],
        csv,
    )
        .into_response()
}

async fn one(State(s): State<DevReadiness>, Path(id): Path<String>) -> Response {
    match fetch(s.reports.as_ref(), s.tenant, &id).await {
        Ok(r) => axum::Json(r).into_response(),
        Err(r) => *r,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimulatedFilter {
    Any,
    OnlySimulated,
    OnlyReal,
}

pub(crate) fn parse_simulated(value: &str) -> Option<SimulatedFilter> {
    match value {
        "any" => Some(SimulatedFilter::Any),
        "true" => Some(SimulatedFilter::OnlySimulated),
        "false" => Some(SimulatedFilter::OnlyReal),
        _ => None,
    }
}

pub(crate) fn filter_report_items(
    report: &StoredReport,
    filter: SimulatedFilter,
) -> Vec<serde_json::Value> {
    let field = match filter {
        SimulatedFilter::Any => None,
        SimulatedFilter::OnlySimulated => Some("would_block"),
        SimulatedFilter::OnlyReal => Some("blocked"),
    };
    let all = report
        .report
        .get("top_items")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    all.into_iter()
        .filter(|i| {
            field.is_none_or(|f| {
                i.pointer(&format!("/totals/{f}"))
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|n| n > 0)
            })
        })
        .collect()
}

async fn items(
    State(s): State<DevReadiness>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> Response {
    let mut filter = SimulatedFilter::Any;
    if let Some(raw) = q.as_deref()
        && !raw.is_empty()
    {
        for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
            if key == "simulated" {
                let Some(parsed) = parse_simulated(&value) else {
                    return problem(
                        StatusCode::BAD_REQUEST,
                        "`simulated` is `true`, `false` or `any`",
                    );
                };
                filter = parsed;
            } else {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "`simulated` is `true`, `false` or `any`",
                );
            }
        }
    }
    let report = match fetch(s.reports.as_ref(), s.tenant, &id).await {
        Ok(r) => r,
        Err(r) => return *r,
    };
    let items = filter_report_items(&report, filter);
    axum::Json(json!({ "items": items })).into_response()
}

const DEFAULT_EVENTS_LIMIT: usize = 200;
const MAX_EVENTS_LIMIT: usize = 1_000;

async fn query_events(State(s): State<DevReadiness>, RawQuery(q): RawQuery) -> Response {
    let mut filter = SimulatedFilter::Any;
    let mut device: Option<HostId> = None;
    let mut limit = DEFAULT_EVENTS_LIMIT;
    if let Some(raw) = q.as_deref()
        && !raw.is_empty()
    {
        for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
            match key.as_ref() {
                "simulated" => {
                    let Some(parsed) = parse_simulated(&value) else {
                        return problem(
                            StatusCode::BAD_REQUEST,
                            "`simulated` is `true`, `false` or `any`",
                        );
                    };
                    filter = parsed;
                }
                "device" => match value.parse::<Uuid7>() {
                    Ok(id) => device = Some(HostId(id)),
                    Err(_) => {
                        return problem(StatusCode::BAD_REQUEST, "`device` must be a UUIDv7");
                    }
                },
                "limit" => match value.parse::<usize>() {
                    Ok(n) if (1..=MAX_EVENTS_LIMIT).contains(&n) => limit = n,
                    _ => {
                        return problem(
                            StatusCode::BAD_REQUEST,
                            format!("`limit` must be 1 to {MAX_EVENTS_LIMIT}"),
                        );
                    }
                },
                other => {
                    return problem(
                        StatusCode::BAD_REQUEST,
                        format!("unknown query parameter `{other}`"),
                    );
                }
            }
        }
    }

    let published_policy = match published(&s.store, s.tenant, s.group) {
        Ok(p) => p,
        Err(e) => return problem(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let cut = s.events.journal_cut(s.tenant);
    let store = s.events.clone();
    let queried =
        tokio::task::spawn_blocking(move || -> Result<Vec<SimulatedEventRecord>, String> {
            let sim = published_policy
                .as_ref()
                .map(|(policy, sets)| Simulator::with_library(policy, sets))
                .transpose()
                .map_err(|e| format!("the published policy does not compile: {e:?}"))?;
            let ctx = published_policy
                .as_ref()
                .zip(sim.as_ref())
                .map(|((policy, _), sim)| (policy, sim));
            let mut records: Vec<SimulatedEventRecord> = Vec::new();
            for page in store.pages(cut, PAGE_SIZE, |ev| device.is_none_or(|d| ev.host.id == d)) {
                for event in &page {
                    let record = project_event(event, ctx);
                    let keep = match filter {
                        SimulatedFilter::Any => true,
                        SimulatedFilter::OnlySimulated => record.simulated,
                        SimulatedFilter::OnlyReal => !record.simulated,
                    };
                    if keep {
                        records.push(record);
                        if records.len() >= limit {
                            return Ok(records);
                        }
                    }
                }
            }
            Ok(records)
        })
        .await;

    match queried {
        Ok(Ok(events)) => axum::Json(json!({ "events": events })).into_response(),
        Ok(Err(e)) => problem(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "event query failed"),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyTestBody {
    #[serde(default)]
    pub(crate) policy: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) policy_version: Option<u64>,
    #[serde(default)]
    pub(crate) group: Option<Uuid7>,
    #[serde(default)]
    pub(crate) candidate: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) event_ids: Vec<Uuid7>,
    #[serde(default)]
    pub(crate) events: Vec<serde_json::Value>,
    #[serde(default)]
    pub(crate) hashes: Vec<String>,
    #[serde(default)]
    pub(crate) paths: Vec<String>,
    #[serde(default)]
    pub(crate) object_type: Option<ObjectType>,
    #[serde(default)]
    pub(crate) mode: Option<Mode>,
    #[serde(default)]
    pub(crate) user_writable: Option<bool>,
    #[serde(default)]
    pub(crate) volume: Option<SnapshotVolume>,
    #[serde(default)]
    pub(crate) variables: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub(crate) context: SnapshotContext,
    #[serde(default)]
    pub(crate) device_state: SnapshotState,
}

pub(crate) fn parse_policy_document(
    value: &serde_json::Value,
    name: &str,
) -> Result<PolicyDocument, (StatusCode, String)> {
    serde_json::from_value(value.clone()).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("bad `{name}`: {e}"),
        )
    })
}

pub(crate) fn build_static_test_items(
    body: &PolicyTestBody,
) -> Result<Vec<TestItem>, (StatusCode, String)> {
    let mut items = Vec::with_capacity(body.events.len() + body.hashes.len() + body.paths.len());
    for (idx, raw) in body.events.iter().enumerate() {
        let ev = Event::from_json(&raw.to_string()).map_err(|e| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("events[{idx}] is not a valid canonical event: {e}"),
            )
        })?;
        let Some(snap) = replay::snapshot(&ev) else {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "events[{idx}] ({}) is not a replayable file decision",
                    ev.event_id
                ),
            ));
        };
        items.push(TestItem {
            kind: TestInputKind::Event,
            input_ref: ev.event_id.to_string(),
            snapshot: snap,
        });
    }

    let object_type = body.object_type.unwrap_or(ObjectType::Executable);
    let mut base_state = body.device_state;
    if let Some(m) = body.mode {
        base_state.mode = Some(m);
    }
    for (idx, hash) in body.hashes.iter().enumerate() {
        let trimmed = hash.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("hashes[{idx}] must be 64 hexadecimal SHA-256 characters"),
            ));
        }
        let mut values = BTreeMap::new();
        values.insert(Field::HashSha256, trimmed.to_ascii_lowercase());
        items.push(TestItem {
            kind: TestInputKind::Hash,
            input_ref: trimmed.to_ascii_lowercase(),
            snapshot: FactsSnapshot {
                event_id: format!("hash:{idx}:{}", trimmed.to_ascii_lowercase()),
                device_id: None,
                timestamp: None,
                object_type,
                facts: SnapshotFacts {
                    values,
                    path: None,
                    signers: None,
                },
                variables: body.variables.clone(),
                context: body.context.clone(),
                device_state: base_state,
                recorded: None,
            },
        });
    }

    for (idx, raw_path) in body.paths.iter().enumerate() {
        if raw_path.trim().is_empty() {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("paths[{idx}] must not be empty"),
            ));
        }
        items.push(TestItem {
            kind: TestInputKind::Path,
            input_ref: raw_path.clone(),
            snapshot: FactsSnapshot {
                event_id: format!("path:{idx}:{raw_path}"),
                device_id: None,
                timestamp: None,
                object_type,
                facts: SnapshotFacts {
                    values: BTreeMap::new(),
                    path: Some(SnapshotPath {
                        path: raw_path.clone(),
                        alias: None,
                        short_name_unresolved: false,
                        fold_unknown: false,
                        user_writable: body.user_writable,
                        volume: body.volume,
                    }),
                    signers: None,
                },
                variables: body.variables.clone(),
                context: body.context.clone(),
                device_state: base_state,
                recorded: None,
            },
        });
    }
    Ok(items)
}

async fn policy_test(State(s): State<DevReadiness>, body: Bytes) -> Response {
    let body: PolicyTestBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return problem(StatusCode::BAD_REQUEST, format!("bad body: {e}")),
    };
    let total_requested =
        body.event_ids.len() + body.events.len() + body.hashes.len() + body.paths.len();
    if total_requested == 0 {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "supply at least one event_id, event, hash, or path to test",
        );
    }
    if total_requested > MAX_TEST_ITEMS {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("{total_requested} items exceeds the maximum of {MAX_TEST_ITEMS}"),
        );
    }

    let target_group = body.group.unwrap_or(s.group);
    let (policy, sets) = match &body.policy {
        Some(v) => match document(v, "policy").map(|d| d.validate()) {
            Ok(Ok(p)) => {
                if let Some(expected) = body.policy_version
                    && p.document().policy.revision != expected
                {
                    return problem(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!(
                            "`policy_version` ({expected}) does not match draft policy revision ({})",
                            p.document().policy.revision
                        ),
                    );
                }
                (p, None)
            }
            Ok(Err(errors)) => {
                return problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("`policy` is not valid: {} errors", errors.len()),
                );
            }
            Err(r) => return *r,
        },
        None => match published(&s.store, s.tenant, target_group) {
            Ok(Some((p, sets))) => {
                if let Some(expected) = body.policy_version
                    && p.document().policy.revision != expected
                {
                    return problem(
                        StatusCode::CONFLICT,
                        format!(
                            "published policy revision is {}, not requested policy_version {expected}",
                            p.document().policy.revision
                        ),
                    );
                }
                (p, Some(sets))
            }
            Ok(None) => {
                return problem(
                    StatusCode::CONFLICT,
                    "no policy is published for the group; send one as `policy`",
                );
            }
            Err(e) => return problem(StatusCode::CONFLICT, e),
        },
    };
    let candidate = match &body.candidate {
        Some(v) => match document(v, "candidate") {
            Ok(d) => Some(d),
            Err(r) => return *r,
        },
        None => None,
    };

    // Parse inline events up front so malformed JSON yields 422 cleanly.
    let mut inline_events = Vec::with_capacity(body.events.len());
    for (idx, raw) in body.events.iter().enumerate() {
        let ev = match Event::from_json(&raw.to_string()) {
            Ok(ev) => ev,
            Err(e) => {
                return problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("events[{idx}] is not a valid canonical event: {e}"),
                );
            }
        };
        let Some(snap) = replay::snapshot(&ev) else {
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "events[{idx}] ({}) is not a replayable file decision",
                    ev.event_id
                ),
            );
        };
        inline_events.push(TestItem {
            kind: TestInputKind::Event,
            input_ref: ev.event_id.to_string(),
            snapshot: snap,
        });
    }

    // Validate hash inputs up front.
    let object_type = body.object_type.unwrap_or(ObjectType::Executable);
    let mut base_state = body.device_state;
    if let Some(m) = body.mode {
        base_state.mode = Some(m);
    }
    let mut hash_items = Vec::with_capacity(body.hashes.len());
    for (idx, hash) in body.hashes.iter().enumerate() {
        let trimmed = hash.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("hashes[{idx}] must be 64 hexadecimal SHA-256 characters"),
            );
        }
        let mut values = BTreeMap::new();
        values.insert(Field::HashSha256, trimmed.to_ascii_lowercase());
        hash_items.push(TestItem {
            kind: TestInputKind::Hash,
            input_ref: trimmed.to_ascii_lowercase(),
            snapshot: FactsSnapshot {
                event_id: format!("hash:{idx}:{}", trimmed.to_ascii_lowercase()),
                device_id: None,
                timestamp: None,
                object_type,
                facts: SnapshotFacts {
                    values,
                    path: None,
                    signers: None,
                },
                variables: body.variables.clone(),
                context: body.context.clone(),
                device_state: base_state,
                recorded: None,
            },
        });
    }

    let mut path_items = Vec::with_capacity(body.paths.len());
    for (idx, raw_path) in body.paths.iter().enumerate() {
        if raw_path.trim().is_empty() {
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("paths[{idx}] must not be empty"),
            );
        }
        path_items.push(TestItem {
            kind: TestInputKind::Path,
            input_ref: raw_path.clone(),
            snapshot: FactsSnapshot {
                event_id: format!("path:{idx}:{raw_path}"),
                device_id: None,
                timestamp: None,
                object_type,
                facts: SnapshotFacts {
                    values: BTreeMap::new(),
                    path: Some(SnapshotPath {
                        path: raw_path.clone(),
                        alias: None,
                        short_name_unresolved: false,
                        fold_unknown: false,
                        user_writable: body.user_writable,
                        volume: body.volume,
                    }),
                    signers: None,
                },
                variables: body.variables.clone(),
                context: body.context.clone(),
                device_state: base_state,
                recorded: None,
            },
        });
    }

    let requested_ids = body.event_ids;
    let cut = s.events.journal_cut(s.tenant);
    let store = s.events.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut items = Vec::with_capacity(total_requested);
        if !requested_ids.is_empty() {
            let wanted: BTreeSet<Uuid7> = requested_ids.iter().copied().collect();
            let mut found: BTreeMap<Uuid7, Event> = BTreeMap::new();
            for page in store.pages(cut, PAGE_SIZE, |ev| wanted.contains(&ev.event_id)) {
                for ev in page {
                    found.entry(ev.event_id).or_insert(ev);
                }
            }
            for id in &requested_ids {
                let Some(ev) = found.get(id) else {
                    return Err((StatusCode::NOT_FOUND, format!("event {id} was not found")));
                };
                let Some(snap) = replay::snapshot(ev) else {
                    return Err((
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("event {id} is not a replayable file decision"),
                    ));
                };
                items.push(TestItem {
                    kind: TestInputKind::Event,
                    input_ref: id.to_string(),
                    snapshot: snap,
                });
            }
        }
        items.extend(inline_events);
        items.extend(hash_items);
        items.extend(path_items);
        evaluate_items(
            &policy,
            sets.as_ref().map(|b| b as _),
            candidate.as_ref(),
            &items,
        )
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))
    })
    .await;

    match result {
        Ok(Ok(response)) => axum::Json(response).into_response(),
        Ok(Err((status, detail))) => problem(status, detail),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "policy test failed"),
    }
}
