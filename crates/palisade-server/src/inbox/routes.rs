//! The development server's inbox routes (#79).
//!
//! The authenticated `/api/v1/inbox` routes act on the configured tenant
//! and group. The loopback `/dev/v1/inbox` routes support development.
//! Ticket requests require the authenticated admin route.
//!
//! - `POST /dev/v1/inbox/refresh` scans and merges the result into the
//!   inbox. Optional JSON body: `until` (a timestamp; default now),
//!   `weights` ([`Weights`]) and `escalation` ([`Escalation`]). Answers
//!   with the coverage and what changed.
//! - `GET /dev/v1/inbox?status=<status>` lists items, escalated open items
//!   first, then by score.
//! - `GET /dev/v1/inbox/coverage` returns the coverage now.
//! - `GET /dev/v1/inbox/{id}` returns an item, its history and its linked
//!   review items.
//! - `POST /dev/v1/inbox/actions` acts on items: `{"items": [ids], "actor",
//!   "reason", "action": {"type": "approve" | "deny" | "ignore" | "snooze"
//!   | "assign" | "reopen", ...}}`. Each item is acted on and saved on its
//!   own, and the answer lists each result. **Approve** runs the
//!   recommendation engine (#74) for the items' files, checks the
//!   guardrails with a replay of the recorded events (#75), takes the
//!   results into review, and links each item to the review items covering
//!   it; it never adds a rule. **Deny** stores validated deny-rule drafts
//!   on the item.

mod ticket;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use palisade_policy::bundle::BundleSets;
use palisade_policy::evaluate::Evaluator;
use palisade_policy::model::RuleSetId;
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::discovery::DiscoveryItem;
use palisade_proto::events::{Event, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;

use super::scan::{Coverage, Inputs, Scan, Scope};
use super::score::Weights;
use super::store::{GroupFilter, InboxStore, StoreError};
use super::{Escalation, Item, Status, Triage, TriageError};
use crate::apps::{Application, ApplicationStore, Evidence, MemoryApplications};
use crate::enrol::{MemoryEvents, MemoryRepository, MemoryStore};
use crate::lookback::routes::{group_devices, new_id, problem, published};
use crate::recommend::review::store::{ReviewStore, Step};
use crate::recommend::{self, guard, review};
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};

/// What the routes read and write.
#[derive(Clone)]
pub struct DevInbox {
    /// The tenant every request acts for.
    pub tenant: TenantId,
    /// The group whose published policy and devices are used.
    pub group: Uuid7,
    /// Enrolled devices and the published policy.
    pub store: Arc<MemoryStore>,
    /// The ingested events.
    pub events: Arc<MemoryEvents>,
    /// Stored identities and sightings.
    pub repo: Arc<MemoryRepository>,
    /// Latest completed inventory uploaded by each device.
    pub inventory: Arc<crate::enrol::inventory::MemoryDeviceInventory>,
    /// Grouped applications.
    pub applications: Arc<MemoryApplications>,
    /// Recommendation review (#75).
    pub review: Arc<dyn ReviewStore>,
    /// Accepted tenant catalogue and local overrides.
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// Tenant and group scoped discovery evidence.
    pub imports: Arc<dyn crate::discovery::store::ImportStore>,
    /// The inbox.
    pub inbox: Arc<dyn InboxStore>,
    /// Readiness reports with live coverage observations.
    pub reports: Arc<dyn crate::lookback::store::ReportStore>,
    /// The clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevInbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevInbox")
            .field("tenant", &self.tenant)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl DevInbox {
    /// The routes.
    pub fn routes(self) -> Router {
        Router::new()
            .route("/dev/v1/inbox", get(list))
            .route("/dev/v1/inbox/refresh", post(refresh))
            .route("/dev/v1/inbox/coverage", get(coverage))
            .route("/dev/v1/inbox/trend", get(trend))
            .route("/dev/v1/inbox/tenant-coverage", get(tenant_coverage))
            .route("/dev/v1/inbox/tenant-trend", get(tenant_trend))
            .route("/dev/v1/inbox/actions", post(actions))
            .route("/dev/v1/inbox/{id}", get(one))
            .with_state(self)
    }

    /// Inbox API for the configured tenant and group on the admin listener.
    pub fn admin_routes(self, tokens: Arc<dyn TokenStore>) -> Router {
        let auth = |read_scope| {
            (
                self.tenant,
                Arc::clone(&self.clock),
                Arc::clone(&tokens),
                read_scope,
            )
        };
        let tenant = Router::new()
            .route("/api/v1/readiness/{id}/export.csv", get(export_readiness))
            .route("/api/v1/inbox/tenant-coverage", get(tenant_coverage))
            .route("/api/v1/inbox/tenant-trend", get(tenant_trend))
            .route_layer(axum::middleware::from_fn_with_state(
                auth("inbox:tenant_read"),
                authenticate,
            ));
        Router::new()
            .route("/api/v1/inbox", get(list))
            .route("/api/v1/inbox/refresh", post(refresh))
            .route("/api/v1/inbox/coverage", get(coverage))
            .route("/api/v1/inbox/trend", get(trend))
            .route("/api/v1/inbox/actions", post(actions))
            .route("/api/v1/inbox/{id}", get(one))
            .route_layer(axum::middleware::from_fn_with_state(
                auth("inbox:read"),
                authenticate,
            ))
            .merge(tenant)
            .with_state(self)
    }
}

type InboxAuth = (
    TenantId,
    Arc<dyn Clock + Send + Sync>,
    Arc<dyn TokenStore>,
    &'static str,
);

pub(crate) async fn authenticate(
    State((tenant, clock, tokens, read_scope)): State<InboxAuth>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let scope = if request.method() == axum::http::Method::POST {
        "inbox:write"
    } else {
        read_scope
    };
    let Some(header) = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match tokens.verify_authorization_header(header, Some(scope), clock.now()) {
        Ok(caller) if caller.tenant == tenant => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Ok(_) | Err(VerifyRejection::MissingScope) => StatusCode::FORBIDDEN.into_response(),
        Err(_) => StatusCode::UNAUTHORIZED.into_response(),
    }
}

fn now_of(s: &DevInbox) -> Timestamp {
    s.clock.now()
}

/// A source of fresh IDs, and a flag it raises if one could not be made
/// (the random source failed). Handlers check the flag before saving, so
/// a fallback ID is never kept.
pub(crate) struct Ids {
    secs: i64,
    pub(crate) failed: bool,
}

impl Ids {
    pub(crate) fn new(now: Timestamp) -> Self {
        Self {
            secs: now.unix_micros().div_euclid(1_000_000),
            failed: false,
        }
    }

    pub(crate) fn next(&mut self) -> Uuid7 {
        new_id(self.secs).unwrap_or_else(|| {
            self.failed = true;
            FALLBACK_ID
        })
    }
}

/// Never saved: [`Ids::failed`] is checked first.
const FALLBACK_ID: Uuid7 =
    match Uuid7::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0]) {
        Some(id) => id,
        None => panic!("the fallback ID is a UUIDv7"),
    };

fn no_id() -> Response {
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "no fresh ID could be made",
    )
}

/// A response to send instead, boxed to keep `Result`s small.
type Fail = Box<Response>;

fn internal(what: &str, e: &dyn std::fmt::Display) -> Response {
    tracing::error!(error = %e, "{what}");
    problem(StatusCode::INTERNAL_SERVER_ERROR, what.to_owned())
}

/// What one request reads: the tenant's evidence, applications, the
/// published policy and the events.
struct World {
    imports: Vec<DiscoveryItem>,
    catalogue_revision: i64,
    entries: Vec<crate::catalogue::Entry>,
    matching: crate::catalogue::Matching,
    evidence: Evidence,
    applications: Vec<Application>,
    policy: Option<(ValidatedPolicy, BundleSets)>,
    events: Vec<Event>,
    devices: BTreeSet<HostId>,
}

impl World {
    fn evaluator(&self) -> Result<Option<Evaluator<'_>>, Fail> {
        self.policy
            .as_ref()
            .map(|(policy, library)| {
                Evaluator::with_library(policy, library).map_err(|e| {
                    Box::new(problem(
                        StatusCode::CONFLICT,
                        format!("the published policy cannot be evaluated: {e}"),
                    ))
                })
            })
            .transpose()
    }
}

async fn world(s: &DevInbox, now: Timestamp, persist_groups: bool) -> Result<World, Fail> {
    let mut events: Vec<Event> = s
        .events
        .events()
        .into_iter()
        .filter(|e| e.tenant_id == s.tenant)
        .collect();
    let (mut evidence, mut applications) =
        grouped_evidence(s, &events, now, persist_groups).await?;
    let devices = group_devices(&s.store, s.tenant, s.group);
    events.retain(|e| devices.contains(&e.host.id));
    let imports = group_imports(s, s.group).await?;
    scope_evidence(&mut evidence, &mut applications, &devices, &imports);
    let policy = published(&s.store, s.tenant, s.group)
        .map_err(|e| Box::new(problem(StatusCode::CONFLICT, e)))?;
    let snapshot = s
        .catalogues
        .read(s.tenant)
        .await
        .map_err(|e| Box::new(internal("the catalogue could not be read", &e)))?;
    let entries = snapshot.state.effective();
    let matching = crate::catalogue::match_with_weight(
        &entries,
        &applications,
        &evidence,
        snapshot.state.business_weight_percent,
    );
    Ok(World {
        imports,
        catalogue_revision: snapshot.revision,
        entries,
        matching,
        evidence,
        applications,
        policy,
        events,
        devices,
    })
}

async fn group_imports(s: &DevInbox, group: Uuid7) -> Result<Vec<DiscoveryItem>, Fail> {
    let items = s
        .imports
        .group_items(s.tenant, group)
        .await
        .map_err(|e| Box::new(internal("discovery imports could not be read", &e)))?;
    ordered_imports(items).map_err(|e| Box::new(internal("invalid stored observation", &e)))
}

pub(crate) fn ordered_imports(
    items: Vec<DiscoveryItem>,
) -> Result<Vec<DiscoveryItem>, serde_json::Error> {
    // Upload retries remain separate audit records. Count each distinct observation once.
    let mut unique = BTreeMap::new();
    for item in items {
        let key = serde_json::to_vec(&item)?;
        unique.entry(key).or_insert(item);
    }
    let mut items: Vec<_> = unique.into_values().collect();
    // Prefer a full identity and typed path when a hash has several imported records.
    items.sort_by_cached_key(|i| {
        (
            i.sha256.is_none(),
            i.identity.is_none(),
            i.path.as_deref().is_none_or(|p| {
                crate::discovery::kind_from_path(p).0 == crate::apps::FileKind::Other
            }),
            std::cmp::Reverse(crate::discovery::confidence(i.source)),
        )
    });
    Ok(items)
}

pub(crate) fn scope_evidence(
    evidence: &mut Evidence,
    applications: &mut Vec<Application>,
    devices: &BTreeSet<HostId>,
    imports: &[DiscoveryItem],
) {
    evidence.executions.retain(|e| devices.contains(&e.device));
    for sightings in evidence.sightings.values_mut() {
        sightings.retain(|s| devices.contains(&s.device));
    }
    // Bind membership used for app assessments and proposed rules to the group.
    // Keep tenant file facts available to guardrails that detect broader rule matches.
    let mut observed: BTreeSet<_> = evidence
        .sightings
        .iter()
        .filter(|(_, list)| !list.is_empty())
        .map(|(h, _)| *h)
        .chain(evidence.executions.iter().map(|e| e.sha256))
        .collect();
    for app in applications.iter_mut() {
        app.members.retain(|m| observed.contains(&m.sha256));
    }
    applications.retain(|a| !a.members.is_empty());
    // Only locally corroborated files keep agent identity for a group discovery.
    for item in imports {
        if let Some(hash) = item.key()
            && (observed.insert(hash) || !evidence.files.contains_key(&hash))
        {
            evidence.files.insert(hash, crate::discovery::facts(item));
        }
    }
}

async fn grouped_evidence(
    s: &DevInbox,
    events: &[Event],
    now: Timestamp,
    persist_groups: bool,
) -> Result<(Evidence, Vec<Application>), Fail> {
    let mut evidence = Evidence::default();
    for e in events {
        evidence.add_event(e);
        evidence.add_learning_sighting(e);
    }
    group_evidence(s, evidence, now, persist_groups).await
}

async fn group_evidence(
    s: &DevInbox,
    mut evidence: Evidence,
    now: Timestamp,
    persist_groups: bool,
) -> Result<(Evidence, Vec<Application>), Fail> {
    let devices = s
        .store
        .devices()
        .into_iter()
        .filter(|d| d.tenant == s.tenant && !d.revoked)
        .map(|d| d.device);
    evidence.add_inventory(s.tenant, devices, &s.inventory, &*s.repo);
    let mut ids = Ids::new(now);
    let grouping = if persist_groups {
        crate::apps::regroup(&*s.applications, s.tenant, &evidence, &mut || ids.next())
            .await
            .map_err(|e| Box::new(internal("the applications could not be grouped", &e)))?
    } else {
        let existing = s
            .applications
            .list(s.tenant)
            .await
            .map_err(|e| Box::new(internal("the applications could not be read", &e)))?;
        crate::apps::grouping::group(&evidence, &existing, &mut || ids.next())
    };
    if ids.failed {
        return Err(Box::new(no_id()));
    }
    Ok((evidence, grouping.applications))
}

fn scan_world(w: &World, group: Uuid7, weights: &Weights, now: Timestamp) -> Result<Scan, Fail> {
    let evaluator = w.evaluator()?;
    let propagating = crate::analytics::propagation(
        &w.evidence,
        evaluator.as_ref(),
        &crate::analytics::PropagationParams::default(),
        now,
    );
    // The lookback adds would-blocks replayed against the policy in force.
    // It is advisory here: without it scores only miss that signal.
    let report = w.policy.as_ref().and_then(|(p, library)| {
        let req = crate::lookback::Request {
            policy: p,
            library: Some(library),
            candidate: None,
            devices: w.devices.clone(),
            until: now.unix_micros().div_euclid(1_000_000),
            params: crate::lookback::ReadinessParams::default(),
            unresolved_triage_by_device: BTreeMap::new(),
            inbox_coverage: None,
        };
        crate::lookback::analyse(&req, &w.events).ok()
    });
    let inputs = Inputs {
        applications: &w.applications,
        current: evaluator.as_ref(),
        catalogue: Some(&w.matching),
        propagating: &propagating,
        lookback: report.as_ref(),
        weights,
    };
    let mut scan = super::scan::scan_with_imports(
        &w.evidence,
        &Scope {
            group: Some(group),
            devices: Some(w.devices.clone()),
        },
        &inputs,
        now,
        &w.imports,
    );
    super::context::link_events(&mut scan, &w.events);
    Ok(scan)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshBody {
    #[serde(default)]
    until: Option<Timestamp>,
    #[serde(default)]
    weights: Weights,
    #[serde(default)]
    escalation: Escalation,
}

fn body<T: Default + for<'de> Deserialize<'de>>(b: &Bytes) -> Result<T, Fail> {
    if b.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(b)
        .map_err(|e| Box::new(problem(StatusCode::BAD_REQUEST, format!("bad body: {e}"))))
}

fn store_error(e: &StoreError) -> Response {
    match e {
        StoreError::Stale(_) => problem(StatusCode::CONFLICT, e.to_string()),
        StoreError::Database(_) => internal("the inbox could not be read or written", e),
    }
}

async fn refresh(State(s): State<DevInbox>, b: Bytes) -> Response {
    let b: RefreshBody = match body(&b) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if let Err(e) = b.weights.check().and_then(|()| b.escalation.check()) {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, e);
    }
    let now = b.until.unwrap_or_else(|| now_of(&s));
    let w = match world(&s, now, true).await {
        Ok(w) => w,
        Err(r) => return *r,
    };
    let scan = match scan_world(&w, s.group, &b.weights, now) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let r = match project_refresh(&s, &scan, &b.escalation, now).await {
        Ok((_, changes)) => changes,
        Err(r) => return *r,
    };
    let count =
        |f: &dyn Fn(&super::Action) -> bool| r.entries.iter().filter(|e| f(&e.action)).count();
    let opened = count(&|a| matches!(a, super::Action::Opened));
    let resolved = count(&|a| matches!(a, super::Action::Resolved { .. }));
    let reopened = count(&|a| matches!(a, super::Action::Reopened { .. }));
    let escalated = count(&|a| matches!(a, super::Action::Escalated { .. }));
    if let Err(e) = s.inbox.commit(s.tenant, r.items, r.entries).await {
        return store_error(&e);
    }
    axum::Json(json!({
        "coverage": scan.coverage,
        "opened": opened,
        "resolved": resolved,
        "reopened": reopened,
        "escalated": escalated,
    }))
    .into_response()
}

async fn project_refresh(
    s: &DevInbox,
    scan: &Scan,
    escalation: &Escalation,
    now: Timestamp,
) -> Result<(Vec<Item>, super::Refresh), Fail> {
    let group = Some(s.group);
    let existing = match s.inbox.items(s.tenant, GroupFilter::Is(group)).await {
        Ok(i) => i,
        Err(e) => return Err(Box::new(store_error(&e))),
    };
    let reviews = match s.review.all_items(s.tenant).await {
        Ok(r) => r,
        Err(e) => return Err(Box::new(internal("the review items could not be read", &e))),
    };
    let mut ids = Ids::new(now);
    let r = super::refresh(
        &existing,
        scan,
        &reviews,
        group,
        escalation,
        now,
        &mut || ids.next(),
    );
    if ids.failed {
        return Err(Box::new(no_id()));
    }
    Ok((existing, r))
}

/// Compute live group coverage from the same event and policy snapshot as readiness.
/// Project current triage in memory so producing a report does not change the inbox.
pub(crate) async fn readiness_snapshot(
    s: &DevInbox,
    evidence: Evidence,
    policy: &ValidatedPolicy,
    library: &BundleSets,
    devices: &BTreeSet<HostId>,
    now: Timestamp,
) -> Result<(Coverage, BTreeMap<HostId, u64>), Fail> {
    let (evidence, applications) = group_evidence(s, evidence, now, false).await?;
    let scope = Scope {
        group: Some(s.group),
        devices: Some(devices.clone()),
    };
    let scan = coverage_scan(
        &evidence,
        &applications,
        &scope,
        Some((policy, library)),
        now,
        &group_imports(s, s.group).await?,
        None,
    )
    .map_err(|e| Box::new(problem(StatusCode::CONFLICT, e.to_string())))?;
    let (existing, changes) = project_refresh(s, &scan, &Escalation::default(), now).await?;
    let counts = projected_counts(&existing, &changes, &evidence, devices);
    Ok((scan.coverage, counts))
}

pub(crate) fn projected_counts(
    existing: &[Item],
    changes: &super::Refresh,
    evidence: &Evidence,
    devices: &BTreeSet<HostId>,
) -> BTreeMap<HostId, u64> {
    let items: BTreeMap<_, _> = existing
        .iter()
        .chain(&changes.items)
        .map(|item| (item.id, item))
        .collect();
    let mut counts = crate::lookback::unresolved_items(items.into_values(), evidence);
    counts.retain(|device, _| devices.contains(device));
    counts
}

/// Scan one group's evidence using its own published bundle and library.
pub(crate) fn coverage_scan(
    evidence: &Evidence,
    applications: &[Application],
    scope: &Scope,
    policy: Option<(&ValidatedPolicy, &BundleSets)>,
    now: Timestamp,
    imports: &[DiscoveryItem],
    catalogue: Option<&crate::catalogue::Matching>,
) -> Result<Scan, palisade_policy::evaluate::BuildError> {
    let evaluator = policy
        .map(|(p, lib)| Evaluator::with_library(p, lib))
        .transpose()?;
    Ok(super::scan::scan_with_imports(
        evidence,
        scope,
        &Inputs {
            applications,
            current: evaluator.as_ref(),
            catalogue,
            propagating: &[],
            lookback: None,
            weights: &Weights::default(),
        },
        now,
        imports,
    ))
}

fn enrolled_groups(s: &DevInbox) -> BTreeMap<Uuid7, BTreeSet<HostId>> {
    let mut groups: BTreeMap<Uuid7, BTreeSet<HostId>> = BTreeMap::new();
    for device in s
        .store
        .devices()
        .into_iter()
        .filter(|d| d.tenant == s.tenant && !d.revoked)
    {
        groups
            .entry(device.group)
            .or_default()
            .insert(device.device);
    }
    groups
}

async fn export_readiness(State(s): State<DevInbox>, Path(id): Path<String>) -> Response {
    crate::lookback::routes::export_csv(s.reports.as_ref(), s.tenant, &id).await
}

async fn tenant_coverage(State(s): State<DevInbox>) -> Response {
    match tenant_snapshot(&s, now_of(&s)).await {
        Ok(coverage) => axum::Json(coverage).into_response(),
        Err(response) => *response,
    }
}

async fn tenant_snapshot(s: &DevInbox, now: Timestamp) -> Result<Coverage, Fail> {
    let events: Vec<_> = s
        .events
        .events()
        .into_iter()
        .filter(|e| e.tenant_id == s.tenant)
        .collect();
    // Group the tenant once so shared applications have the same identity in every group.
    let (evidence, applications) = grouped_evidence(s, &events, now, false).await?;
    let mut tenant = super::tenant::TenantCoverage::default();
    let mut groups = enrolled_groups(s);
    for group in s
        .imports
        .groups(s.tenant)
        .await
        .map_err(|e| Box::new(internal("discovery groups could not be read", &e)))?
    {
        groups.entry(group).or_default();
    }
    for (group, devices) in groups {
        let imports = group_imports(s, group).await?;
        let policy = published(&s.store, s.tenant, group)
            .map_err(|e| Box::new(problem(StatusCode::CONFLICT, e)))?;
        let scope = Scope {
            group: Some(group),
            devices: Some(devices),
        };
        let scan = coverage_scan(
            &evidence,
            &applications,
            &scope,
            policy.as_ref().map(|(policy, library)| (policy, library)),
            now,
            &imports,
            None,
        )
        .map_err(|e| Box::new(problem(StatusCode::CONFLICT, e.to_string())))?;
        tenant.include(scan);
    }
    Ok(tenant.finish())
}

async fn trend(State(s): State<DevInbox>) -> Response {
    let devices = group_devices(&s.store, s.tenant, s.group);
    let group = s.group;
    replay_trend(s, Some(group), [(group, devices)].into()).await
}

async fn tenant_trend(State(s): State<DevInbox>) -> Response {
    let groups = enrolled_groups(&s);
    replay_trend(s, None, groups).await
}

async fn replay_trend(
    s: DevInbox,
    scope: Option<Uuid7>,
    groups: BTreeMap<Uuid7, BTreeSet<HostId>>,
) -> Response {
    let until = now_of(&s).unix_micros().div_euclid(1_000_000);
    let params = crate::lookback::ReadinessParams {
        period_days: 30,
        ..crate::lookback::ReadinessParams::default()
    };
    let history = match s
        .reports
        .coverage_observations(s.tenant, scope, params.window(until))
        .await
    {
        Ok(points) => points,
        Err(e) => return internal("historical coverage could not be read", &e),
    };
    // Policy simulation is CPU-bound, and a tenant query may replay several groups.
    match tokio::task::spawn_blocking(move || trend_points(&s, groups, until, params)).await {
        Ok(Ok(mut data)) => {
            data["group_coverage_observations"] = json!(history);
            data["observation_limit"] = json!(crate::lookback::store::MAX_LIST);
            axum::Json(data).into_response()
        }
        Ok(Err(e)) => *e,
        Err(e) => internal("the coverage trend could not be computed", &e),
    }
}

fn trend_points(
    s: &DevInbox,
    groups: BTreeMap<Uuid7, BTreeSet<HostId>>,
    until: i64,
    params: crate::lookback::ReadinessParams,
) -> Result<serde_json::Value, Fail> {
    use crate::lookback::{Daily, Request};
    let events: Vec<_> = s
        .events
        .events()
        .into_iter()
        .filter(|e| e.tenant_id == s.tenant)
        .collect();
    let mut days: BTreeMap<i64, Daily> = BTreeMap::new();
    let mut without_policy = Vec::new();
    let mut policies = BTreeMap::new();
    let mut unreplayable = 0;
    for (group, devices) in groups {
        let policy = published(&s.store, s.tenant, group)
            .map_err(|e| Box::new(problem(StatusCode::CONFLICT, e)))?;
        let Some((policy, library)) = policy else {
            without_policy.push(group);
            continue;
        };
        let req = Request {
            policy: &policy,
            library: Some(&library),
            candidate: None,
            devices,
            until,
            params,
            unresolved_triage_by_device: BTreeMap::new(),
            inbox_coverage: None,
        };
        let report = crate::lookback::analyse(&req, &events)
            .map_err(|e| Box::new(problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())))?;
        policies.insert(group, report.policy);
        unreplayable += report.unreplayable;
        for (start, day) in report.by_day {
            let total = days.entry(start).or_default();
            total.totals.events += day.totals.events;
            total.totals.would_block += day.totals.would_block;
            total.totals.blocked += day.totals.blocked;
            total.allowed_by_rule += day.allowed_by_rule;
        }
    }
    Ok(json!({
        "basis":"replay_under_current_group_policy", "window":params.window(until),
        "days":days, "groups_without_policy":without_policy, "policies":policies, "unreplayable":unreplayable,
        "apps_decided_target_pct":100,
    }))
}

async fn coverage(State(s): State<DevInbox>) -> Response {
    let now = now_of(&s);
    let w = match world(&s, now, false).await {
        Ok(w) => w,
        Err(r) => return *r,
    };
    match scan_world(&w, s.group, &Weights::default(), now) {
        Ok(scan) => {
            let c: Coverage = scan.coverage;
            axum::Json(c).into_response()
        }
        Err(r) => *r,
    }
}

async fn list(State(s): State<DevInbox>, RawQuery(q): RawQuery) -> Response {
    let filters = match super::views::Filters::parse(q.as_deref()) {
        Ok(filters) => filters,
        Err(e) => return problem(StatusCode::BAD_REQUEST, e),
    };
    let mut items = match s
        .inbox
        .items(s.tenant, GroupFilter::Is(Some(s.group)))
        .await
    {
        Ok(i) => i,
        Err(e) => return store_error(&e),
    };
    items.retain(|i| filters.matches(i));
    super::rank(&mut items);
    axum::Json(filters.response(items)).into_response()
}

async fn fetch(s: &DevInbox, id: &str) -> Result<Item, Fail> {
    let id: Uuid7 = id
        .parse()
        .map_err(|_| Box::new(problem(StatusCode::BAD_REQUEST, "the ID is not a UUIDv7")))?;
    match s.inbox.item(s.tenant, id).await {
        Ok(Some(i)) if i.group == Some(s.group) => Ok(i),
        Ok(_) => Err(Box::new(StatusCode::NOT_FOUND.into_response())),
        Err(e) => Err(Box::new(store_error(&e))),
    }
}

async fn one(State(s): State<DevInbox>, Path(id): Path<String>) -> Response {
    let item = match fetch(&s, &id).await {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let history = match s.inbox.history(s.tenant, item.id).await {
        Ok(h) => h,
        Err(e) => return store_error(&e),
    };
    let mut review_ids = item.linked.held_reviews.clone();
    if let Some(super::Decision::Approve { review_items }) = &item.decision {
        review_ids.extend(review_items.iter().copied());
    }
    let mut linked = Vec::new();
    for id in review_ids {
        match s.review.item(s.tenant, id).await {
            Ok(Some(r)) if r.destination.group == item.group => linked.push(r),
            Ok(_) => {}
            Err(e) => return internal("the review items could not be read", &e),
        }
    }
    let devices = group_devices(&s.store, s.tenant, s.group);
    let mut events: Vec<_> = s
        .events
        .events()
        .into_iter()
        .filter(|e| e.tenant_id == s.tenant && devices.contains(&e.host.id))
        .filter(|e| {
            e.file
                .as_ref()
                .and_then(|f| f.hashes.sha256)
                .is_some_and(|f| item.dimensions.files.contains(&f) || item.files.contains(&f))
        })
        .collect();
    events.sort_by_key(|e| (e.ts, e.event_id));
    axum::Json(
        json!({ "item": item, "history": history, "events": events, "review_items": linked }),
    )
    .into_response()
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ApprovalIdentity {
    Hash,
    PublisherProduct,
    InstallerProduct,
}

impl ApprovalIdentity {
    fn identity(self) -> recommend::Identity {
        match self {
            Self::Hash => recommend::Identity::Hash,
            Self::PublisherProduct => recommend::Identity::PublisherProduct,
            Self::InstallerProduct => recommend::Identity::InstallerProduct,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ActionBody {
    Approve {
        #[serde(default)]
        identity: Option<ApprovalIdentity>,
        #[serde(default)]
        allowlist: Option<RuleSetId>,
    },
    ApproveCatalogue {
        entry: String,
        template: crate::catalogue::RuleTemplate,
        revision: i64,
    },
    Deny,
    DenyCatalogue {
        entry: String,
        revision: i64,
    },
    OpenTicket {},
    RequestFile {
        #[serde(default)]
        sha256: Option<Sha256Hex>,
        #[serde(default)]
        device: Option<HostId>,
        max_bytes: u64,
    },
    #[serde(untagged)]
    Triage(Triage),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionsBody {
    items: Vec<Uuid7>,
    #[serde(default)]
    preview: bool,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    reason: Option<String>,
    action: ActionBody,
}

/// The most items one action request takes.
pub const MAX_BULK: usize = 500;

fn triage_status(e: &TriageError) -> StatusCode {
    match e {
        TriageError::Transition { .. } => StatusCode::CONFLICT,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

/// Takes recommendations for `files` into review and returns every live
/// review item that covers any of them.
async fn review_for(
    s: &DevInbox,
    w: &World,
    files: &BTreeSet<Sha256Hex>,
    action: &ActionBody,
    preview: bool,
    now: Timestamp,
) -> Result<Vec<review::Item>, Fail> {
    let allowlist = match action {
        ActionBody::Approve { allowlist, .. } => *allowlist,
        _ => None,
    };
    if let Some(target) = allowlist {
        let (policy, _) = w.policy.as_ref().ok_or_else(|| {
            Box::new(problem(
                StatusCode::CONFLICT,
                "no published policy contains the selected allowlist",
            ))
        })?;
        recommend::change::allowlist_position(policy.document(), target)
            .map_err(|e| Box::new(problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())))?;
    }
    // Keep imported virtual sightings inside recommendation review. Retrieval and
    // device metrics use the enrolled group's evidence in World.
    let mut evidence = std::borrow::Cow::Borrowed(&w.evidence);
    let provenance = (!w.imports.is_empty())
        .then(|| crate::discovery::merge(evidence.to_mut(), s.tenant, &w.imports));
    let evidence = evidence.as_ref();
    let evaluator = w.evaluator()?;
    // An administrator asked for these files: the evidence thresholds do
    // not apply, and the low-evidence guardrail (G013) holds them instead.
    let mut config = recommend::Config {
        selected: Some(
            files
                .iter()
                .filter(|f| !evidence.devices_of(f).is_empty())
                .copied()
                .collect(),
        ),
        ..recommend::Config::default()
    };
    if let ActionBody::Approve {
        identity: Some(identity),
        ..
    } = action
    {
        config.allowed = [identity.identity()].into();
    }
    let mut ids = Ids::new(now);
    let mut new = || ids.next();
    let mut report = recommend::recommend(
        evidence,
        &w.applications,
        evaluator.as_ref(),
        &config,
        now,
        &mut new,
    );
    if let ActionBody::ApproveCatalogue {
        entry,
        template,
        revision,
    } = action
    {
        let entry_id = entry.as_str();
        if *revision != w.catalogue_revision {
            return Err(Box::new(problem(
                StatusCode::CONFLICT,
                "the catalogue has changed",
            )));
        }
        let fail = |m: &str| Box::new(problem(StatusCode::UNPROCESSABLE_ENTITY, m.to_owned()));
        let entry = w
            .entries
            .iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| fail("the selected entry is unavailable"))?;
        report
            .recommendations
            .retain(|r| r.evidence.files.iter().any(|f| files.contains(f)));
        if report.recommendations.is_empty() {
            return Err(fail("no eligible recommendation for this entry"));
        }
        for rec in &mut report.recommendations {
            let matched = w.matching.for_subject(&rec.subject).is_some_and(|a| {
                a.entry == entry_id
                    && rec
                        .evidence
                        .files
                        .iter()
                        .all(|f| a.matched_files.contains(f))
            });
            if !matched {
                return Err(fail(
                    "every proposed file must match the selected catalogue entry",
                ));
            }
            recommend::select_template(rec, entry, *template, evidence, &config, now, &mut new)
                .map_err(|message| fail(&message))?;
        }
    }
    crate::catalogue::annotate(&mut report, &w.matching);
    let recs = report.recommendations;
    let destination = guard::Destination {
        group: Some(s.group),
        allowlist,
        global: false,
        devices: w.devices.len(),
    };
    let settings = s
        .review
        .group_profile(s.tenant, s.group)
        .await
        .map_err(|e| Box::new(internal("the review profile could not be read", &e)))?
        .unwrap_or_default()
        .guardrails;
    let mut checked = Vec::new();
    for rec in &recs {
        let simulation = w.policy.as_ref().and_then(|(p, library)| {
            let own: BTreeSet<Sha256Hex> = rec.evidence.files.iter().copied().collect();
            guard::simulate_with_library(
                p,
                library,
                allowlist,
                &rec.chosen.rules,
                &own,
                guard::Replay {
                    events: &w.events,
                    evidence: Some(&w.evidence),
                },
                &mut new,
            )
            .ok()
        });
        let ctx = guard::Context {
            evidence,
            current: evaluator.as_ref(),
            destination: &destination,
            simulation: simulation.as_ref(),
            catalogue: w.matching.for_subject(&rec.subject),
            malicious_files: Some(&w.matching.malicious_files),
            provenance: provenance.as_ref(),
            reference_baseline: None,
        };
        checked.push(review::Checked {
            recommendation: rec,
            guardrails: guard::check(rec, &ctx, &settings),
            simulation,
            destination: destination.clone(),
        });
    }
    let existing = s
        .review
        .all_items(s.tenant)
        .await
        .map_err(|e| Box::new(internal("the review items could not be read", &e)))?;
    let run = new();
    let intake = review::intake_with_settings(&existing, &checked, run, now, &settings, &mut new);
    if !intake.destination_conflicts.is_empty() {
        return Err(Box::new(problem(
            StatusCode::CONFLICT,
            "a recommendation for these files belongs to another destination",
        )));
    }
    if ids.failed {
        return Err(Box::new(no_id()));
    }
    let all = if preview {
        existing
            .into_iter()
            .chain(intake.items)
            .map(|r| (r.id, r))
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect()
    } else {
        s.review
            .commit(
                s.tenant,
                Step {
                    items: intake.items,
                    entries: intake.entries,
                    ..Step::default()
                },
            )
            .await
            .map_err(|e| Box::new(internal("the review items could not be saved", &e)))?;
        s.review
            .all_items(s.tenant)
            .await
            .map_err(|e| Box::new(internal("the review items could not be read", &e)))?
    };
    Ok(all
        .into_iter()
        .filter(|r| {
            r.destination == destination
                && !intake.hidden.contains(&r.key)
                && checked.iter().any(|current| {
                    let candidate = current.recommendation;
                    // A prior decision must have reviewed the current provenance.
                    let imported_hold =
                        |g: &guard::GuardrailResult| g.id == guard::GuardId::ImportedOnlyEvidence;
                    !current
                        .guardrails
                        .iter()
                        .any(|g| g.id == guard::GuardId::KnownMalicious)
                        && (!current.guardrails.iter().any(imported_hold)
                            || r.guardrails.iter().any(imported_hold))
                        && candidate.key == r.key
                        && candidate.chosen.identity == r.identity
                        && candidate.evidence.files == r.files
                })
        })
        .collect())
}

async fn actions(
    State(s): State<DevInbox>,
    caller: Option<Extension<VerifiedToken>>,
    b: Bytes,
) -> Response {
    let mut b: ActionsBody = match serde_json::from_slice(&b) {
        Ok(b) => b,
        Err(e) => return problem(StatusCode::BAD_REQUEST, format!("bad body: {e}")),
    };
    if matches!(b.action, ActionBody::OpenTicket {}) && caller.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if let Some(Extension(caller)) = caller {
        if !b.actor.is_empty() && b.actor != caller.created_by {
            return problem(
                StatusCode::FORBIDDEN,
                "the action actor must match the authenticated caller",
            );
        }
        b.actor = caller.created_by;
    }
    if b.actor.trim().is_empty() {
        return problem(StatusCode::BAD_REQUEST, "an action actor is required");
    }
    if b.items.iter().collect::<BTreeSet<_>>().len() != b.items.len() {
        return problem(StatusCode::BAD_REQUEST, "duplicate inbox item");
    }
    if b.items.is_empty() || b.items.len() > MAX_BULK {
        return problem(
            StatusCode::BAD_REQUEST,
            format!("`items` lists 1 to {MAX_BULK} items"),
        );
    }
    let now = now_of(&s);
    let mut items = Vec::new();
    for id in &b.items {
        match s.inbox.item(s.tenant, *id).await {
            Ok(Some(i)) if i.group == Some(s.group) => items.push(i),
            Ok(_) => return problem(StatusCode::NOT_FOUND, format!("no inbox item {id}")),
            Err(e) => return store_error(&e),
        }
    }
    let policy_action = matches!(
        b.action,
        ActionBody::Approve { .. }
            | ActionBody::ApproveCatalogue { .. }
            | ActionBody::Deny
            | ActionBody::DenyCatalogue { .. }
    );
    let needs_world = policy_action || matches!(b.action, ActionBody::RequestFile { .. });
    let w = if needs_world {
        match world(&s, now, false).await {
            Ok(w) => Some(w),
            Err(r) => return *r,
        }
    } else {
        None
    };
    if let (ActionBody::DenyCatalogue { entry, revision }, Some(w)) = (&b.action, &w) {
        if *revision != w.catalogue_revision {
            return problem(StatusCode::CONFLICT, "the catalogue has changed");
        }
        let offered = w.entries.iter().find(|e| {
            e.id == *entry
                && e.category == crate::catalogue::Category::KnownMalicious
                && e.recommended_rules
                    .contains(&crate::catalogue::RuleTemplate::DenyHash)
        });
        let Some(offered) = offered else {
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "no deny template from this catalogue entry",
            );
        };
        if items
            .iter()
            .flat_map(|i| &i.files)
            .any(|h| !w.evidence.files.get(h).is_some_and(|f| offered.matches(f)))
        {
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "every proposed hash must match the selected deny entry",
            );
        }
    }
    // The accepted release may have changed since the item's last refresh.
    // Never stage a review for newly identified malicious files, including fallback subjects.
    if let (ActionBody::Approve { .. } | ActionBody::ApproveCatalogue { .. }, Some(w)) =
        (&b.action, &w)
    {
        for item in &mut items {
            item.signals.malicious_file |= item
                .files
                .iter()
                .chain(&item.dimensions.files)
                .any(|hash| w.matching.malicious_files.contains(hash));
        }
    }
    let linked = match (&b.action, &w) {
        (action @ (ActionBody::Approve { .. } | ActionBody::ApproveCatalogue { .. }), Some(w)) => {
            let files: BTreeSet<Sha256Hex> = items
                .iter()
                .filter(|i| {
                    matches!(i.status, Status::Open | Status::Snoozed) && !i.known_malicious()
                })
                .flat_map(|i| i.files.iter().copied())
                .collect();
            match review_for(&s, w, &files, action, b.preview, now).await {
                Ok(l) => l,
                Err(r) => return *r,
            }
        }
        _ => Vec::new(),
    };
    let facts: BTreeMap<Sha256Hex, crate::apps::FileFacts> = w
        .as_ref()
        .map(|w| w.evidence.files.clone())
        .unwrap_or_default();
    let mut ids = Ids::new(now);
    let mut results = Vec::new();
    let mut projected = Vec::new();
    for mut item in items {
        let reason = b.reason.as_deref();
        let done = match &b.action {
            ActionBody::Approve { .. } | ActionBody::ApproveCatalogue { .. } => {
                let mine: Vec<review::Item> = linked
                    .iter()
                    .filter(|r| r.files.iter().any(|f| item.files.contains(f)))
                    .cloned()
                    .collect();
                super::approve(&mut item, &mine, &b.actor, reason, now)
            }
            ActionBody::Deny | ActionBody::DenyCatalogue { .. } => {
                super::deny(&mut item, &facts, &b.actor, reason, now, &mut || ids.next())
            }
            ActionBody::RequestFile {
                sha256,
                device,
                max_bytes,
            } => w
                .as_ref()
                .ok_or_else(|| TriageError::Draft("file evidence is unavailable".into()))
                .and_then(|world| {
                    plan_retrieval(
                        &mut item,
                        &world.evidence,
                        (*sha256, *device, *max_bytes),
                        &b.actor,
                        reason,
                        now,
                        &mut ids,
                    )
                }),
            ActionBody::OpenTicket {} => {
                results.push(ticket::request(&s, item, &b.actor, reason, now, b.preview).await);
                continue;
            }
            ActionBody::Triage(t) => super::act(&mut item, t.clone(), &b.actor, reason, now),
        };
        let id = item.id;
        let r = match done {
            Ok(_) if ids.failed => {
                ids.failed = false;
                json!({ "id": id, "status": 500, "detail": "no fresh ID could be made" })
            }
            Ok(_) if b.preview => {
                let result = json!({ "id": id, "status": 200, "item": item });
                projected.push(item);
                result
            }
            Ok(entry) => {
                let retrieval = match &entry.action {
                    super::Action::RequestFile(r) => Some(r.clone()),
                    _ => None,
                };
                match s.inbox.commit(s.tenant, vec![item], vec![entry]).await {
                    Ok(saved) => {
                        if let Some(r) = retrieval {
                            if !group_devices(&s.store, s.tenant, s.group).contains(&r.device) {
                                json!({"id":id, "status":409, "detail":"the device is no longer in this group"})
                            } else {
                                match s.repo.request_evidence(s.tenant, r.device, r.request) {
                                    Ok(state) => {
                                        json!({"id":id, "status":200, "item":saved.first(), "retrieval_status":state})
                                    }
                                    Err(e) => {
                                        json!({"id":id, "status":429, "item":saved.first(), "detail":e})
                                    }
                                }
                            }
                        } else {
                            json!({"id":id, "status":200, "item":saved.first()})
                        }
                    }
                    Err(e) => json!({ "id": id, "status": 409, "detail": e.to_string() }),
                }
            }
            Err(e) => {
                json!({ "id": id, "status": triage_status(&e).as_u16(), "detail": e.to_string() })
            }
        };
        results.push(r);
    }
    if b.preview {
        let simulation = match &w {
            Some(w) if policy_action => {
                match combined_preview(w, &projected, &linked, now, &mut ids) {
                    Ok(value) => value,
                    Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e),
                }
            }
            _ => json!({ "policy_change": false }),
        };
        if ids.failed {
            return no_id();
        }
        return axum::Json(json!({ "preview": true, "results": results, "simulation": simulation, "review_items": linked })).into_response();
    }
    axum::Json(json!({ "results": results })).into_response()
}

/// Build the command from scoped sightings. Explicit retries reuse the ID and never reset a partial upload.
fn plan_retrieval(
    item: &mut Item,
    evidence: &Evidence,
    selection: (Option<Sha256Hex>, Option<HostId>, u64),
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    ids: &mut Ids,
) -> Result<super::AuditEntry, TriageError> {
    use palisade_proto::comms::repo::{FileRequest, MAX_FILE};
    use palisade_proto::events::Text;
    let (hash, device, max_size) = selection;
    let actor = super::check_actor(actor)?;
    super::check_reason(reason, true)?;
    let reason = Text::new(reason.unwrap_or_default().trim()).map_err(|_| TriageError::Reason)?;
    let requested_by = Text::new(actor).map_err(|_| TriageError::Actor)?;
    if !(1..=MAX_FILE).contains(&max_size) {
        return Err(TriageError::Draft(format!(
            "max_bytes must be between 1 and {MAX_FILE}"
        )));
    }
    let hash = match (hash, item.files.as_slice()) {
        (Some(hash), _) if item.files.contains(&hash) => hash,
        (None, [hash]) => *hash,
        _ => {
            return Err(TriageError::Draft(
                "select an undecided member file by sha256".into(),
            ));
        }
    };
    let observed = evidence.devices_of(&hash);
    let device = device
        .or_else(|| observed.first().copied())
        .filter(|d| observed.contains(d))
        .ok_or_else(|| {
            TriageError::Draft(
                "the file was not observed on the selected device in this group".into(),
            )
        })?;
    let prior = item.retrieval.as_ref().filter(|p| {
        p.device == device
            && p.request.sha256 == hash
            && p.request.max_size == max_size
            && p.request.requested_by == requested_by
            && p.request.reason == reason
    });
    let retrieval = prior.cloned().unwrap_or_else(|| super::Retrieval {
        device,
        request: FileRequest {
            id: ids.next(),
            sha256: hash,
            max_size,
            path_hint: evidence
                .sightings
                .get(&hash)
                .into_iter()
                .flatten()
                .filter(|s| s.device == device)
                .find_map(|s| s.path.as_deref().and_then(|p| Text::new(p).ok())),
            reason,
            requested_by,
        },
    });
    item.retrieval = Some(retrieval.clone());
    Ok(super::entry(
        item,
        now,
        actor,
        super::Action::RequestFile(retrieval.clone()),
        Some(retrieval.request.reason.as_str()),
        Some(item.status),
    ))
}

/// Replay one candidate containing all successful proposed decisions using the published bundle sets.
fn combined_preview(
    w: &World,
    projected: &[Item],
    linked: &[review::Item],
    now: Timestamp,
    ids: &mut Ids,
) -> Result<serde_json::Value, String> {
    let Some((policy, library)) = &w.policy else {
        return Ok(json!({"available": false, "reason": "no published policy"}));
    };
    let mut approvals = BTreeSet::<Uuid7>::new();
    let mut denies = Vec::new();
    for item in projected {
        match &item.decision {
            Some(super::Decision::Approve { review_items }) => {
                approvals.extend(review_items.iter().copied())
            }
            Some(super::Decision::Deny { rules }) => denies.extend(rules.iter().cloned()),
            None => {}
        }
    }
    let mut allow = Vec::new();
    let mut destinations = BTreeMap::new();
    for review in linked.iter().filter(|r| approvals.contains(&r.id)) {
        if let Some(set) = review.destination.allowlist {
            destinations.extend(review.rules.iter().map(|r| (r.id, set)));
        }
        allow.extend(review.rules.iter().cloned());
    }
    if allow.is_empty() && denies.is_empty() {
        return Ok(json!({ "policy_change": false }));
    }
    let mut candidate = recommend::change::with_placement(
        policy.document(),
        &allow,
        &[],
        |id| destinations.get(&id).copied(),
        &mut || ids.next(),
    )
    .map_err(|e| e.to_string())?
    .document;
    super::append_denies(&mut candidate, ids.next(), denies)?;
    let req = crate::lookback::Request {
        policy,
        library: Some(library),
        candidate: Some(candidate),
        devices: w.devices.clone(),
        until: now.unix_micros().div_euclid(1_000_000),
        params: crate::lookback::ReadinessParams::default(),
        unresolved_triage_by_device: BTreeMap::new(),
        inbox_coverage: None,
    };
    let report = crate::lookback::analyse(&req, &w.events).map_err(|e| e.to_string())?;
    Ok(
        json!({"available": true, "policy_change": true, "events":report.totals.events, "unreplayable":report.unreplayable,
        "window":report.window, "candidate":report.candidate}),
    )
}
