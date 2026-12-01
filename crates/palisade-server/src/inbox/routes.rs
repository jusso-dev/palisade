//! The development server's inbox routes (#79).
//!
//! Like the other `/dev/v1` routes they have **no authentication**: the
//! development server binds to loopback only, and the real admin API, with
//! RBAC, is #229. They read the development tenant's ingested events and
//! stored identities, group them into applications, and check them against
//! the policy published for the development group.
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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_policy::evaluate::Evaluator;
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Deserialize;
use serde_json::json;

use super::scan::{Coverage, Inputs, Scan, Scope};
use super::score::Weights;
use super::store::{GroupFilter, InboxStore, StoreError};
use super::{Escalation, Item, Status, Triage, TriageError};
use crate::apps::{Application, Evidence, MemoryApplications, Sighting};
use crate::enrol::{FileRepository, MemoryEvents, MemoryRepository, MemoryStore};
use crate::lookback::routes::{group_devices, new_id, problem, published};
use crate::recommend::review::store::{ReviewStore, Step};
use crate::recommend::{self, guard, review};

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
    /// Grouped applications.
    pub applications: Arc<MemoryApplications>,
    /// Recommendation review (#75).
    pub review: Arc<dyn ReviewStore>,
    /// Accepted tenant catalogue and local overrides.
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// The inbox.
    pub inbox: Arc<dyn InboxStore>,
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
            .route("/dev/v1/inbox/actions", post(actions))
            .route("/dev/v1/inbox/{id}", get(one))
            .with_state(self)
    }
}

fn now_of(s: &DevInbox) -> Timestamp {
    s.clock.now()
}

/// A source of fresh IDs, and a flag it raises if one could not be made
/// (the random source failed). Handlers check the flag before saving, so
/// a fallback ID is never kept.
struct Ids {
    secs: i64,
    failed: bool,
}

impl Ids {
    fn new(now: Timestamp) -> Self {
        Self {
            secs: now.unix_micros().div_euclid(1_000_000),
            failed: false,
        }
    }

    fn next(&mut self) -> Uuid7 {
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
    catalogue_revision: i64,
    entries: Vec<crate::catalogue::Entry>,
    matching: crate::catalogue::Matching,
    evidence: Evidence,
    applications: Vec<Application>,
    policy: Option<ValidatedPolicy>,
    events: Vec<Event>,
    devices: BTreeSet<HostId>,
}

async fn world(s: &DevInbox, now: Timestamp) -> Result<World, Fail> {
    let events: Vec<Event> = s
        .events
        .events()
        .into_iter()
        .filter(|e| e.tenant_id == s.tenant)
        .collect();
    let mut evidence = Evidence::default();
    for e in &events {
        evidence.add_event(e);
    }
    let shas: Vec<Sha256Hex> = evidence.files.keys().copied().collect();
    for sha in &shas {
        if let Some(i) = s.repo.identity(s.tenant, sha) {
            evidence.add_identity(*sha, &i.content);
        }
        for d in evidence.devices_of(sha) {
            if let Some(o) = s.repo.observation(s.tenant, d, sha) {
                evidence.add_sighting(*sha, Sighting::from_observation(d, &o));
            }
        }
    }
    let mut ids = Ids::new(now);
    let grouping = crate::apps::regroup(&*s.applications, s.tenant, &evidence, &mut || ids.next())
        .await
        .map_err(|e| Box::new(internal("the applications could not be grouped", &e)))?;
    if ids.failed {
        return Err(Box::new(no_id()));
    }
    let policy = published(&s.store, s.tenant, s.group)
        .map_err(|e| Box::new(problem(StatusCode::CONFLICT, e)))?
        .map(|(p, _)| p);
    let snapshot = s
        .catalogues
        .read(s.tenant)
        .await
        .map_err(|e| Box::new(internal("the catalogue could not be read", &e)))?;
    let entries = snapshot.state.effective();
    let matching = crate::catalogue::match_with_weight(
        &entries,
        &grouping.applications,
        &evidence,
        snapshot.state.business_weight_percent,
    );
    Ok(World {
        catalogue_revision: snapshot.revision,
        entries,
        matching,
        evidence,
        applications: grouping.applications,
        policy,
        events,
        devices: group_devices(&s.store, s.tenant, s.group),
    })
}

fn scan_world(w: &World, weights: &Weights, now: Timestamp) -> Result<Scan, Fail> {
    let evaluator = match &w.policy {
        Some(p) => Some(Evaluator::new(p).map_err(|e| {
            Box::new(problem(
                StatusCode::CONFLICT,
                format!("the published policy cannot be evaluated: {e}"),
            ))
        })?),
        None => None,
    };
    let propagating = crate::analytics::propagation(
        &w.evidence,
        evaluator.as_ref(),
        &crate::analytics::PropagationParams::default(),
        now,
    );
    // The lookback adds would-blocks replayed against the policy in force.
    // It is advisory here: without it scores only miss that signal.
    let report = w.policy.as_ref().and_then(|p| {
        let req = crate::lookback::Request {
            policy: p,
            library: None,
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
    Ok(super::scan::scan(
        &w.evidence,
        &Scope::default(),
        &inputs,
        now,
    ))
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
    let w = match world(&s, now).await {
        Ok(w) => w,
        Err(r) => return *r,
    };
    let scan = match scan_world(&w, &b.weights, now) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let group = Some(s.group);
    let existing = match s.inbox.items(s.tenant, GroupFilter::Is(group)).await {
        Ok(i) => i,
        Err(e) => return store_error(&e),
    };
    let reviews = match s.review.items(s.tenant, &[]).await {
        Ok(r) => r,
        Err(e) => return internal("the review items could not be read", &e),
    };
    let mut ids = Ids::new(now);
    let r = super::refresh(
        &existing,
        &scan,
        &reviews,
        group,
        &b.escalation,
        now,
        &mut || ids.next(),
    );
    if ids.failed {
        return no_id();
    }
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

async fn coverage(State(s): State<DevInbox>) -> Response {
    let now = now_of(&s);
    let w = match world(&s, now).await {
        Ok(w) => w,
        Err(r) => return *r,
    };
    match scan_world(&w, &Weights::default(), now) {
        Ok(scan) => {
            let c: Coverage = scan.coverage;
            axum::Json(c).into_response()
        }
        Err(r) => *r,
    }
}

async fn list(State(s): State<DevInbox>, RawQuery(q): RawQuery) -> Response {
    let status = match q.as_deref() {
        None | Some("") => None,
        Some(q) => match q.strip_prefix("status=").and_then(Status::parse) {
            Some(st) => Some(st),
            None => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "`status` is open, awaiting_policy, snoozed, ignored or resolved",
                );
            }
        },
    };
    let mut items = match s
        .inbox
        .items(s.tenant, GroupFilter::Is(Some(s.group)))
        .await
    {
        Ok(i) => i,
        Err(e) => return store_error(&e),
    };
    items.retain(|i| status.is_none_or(|st| i.status == st));
    super::rank(&mut items);
    axum::Json(json!({ "items": items })).into_response()
}

async fn fetch(s: &DevInbox, id: &str) -> Result<Item, Fail> {
    let id: Uuid7 = id
        .parse()
        .map_err(|_| Box::new(problem(StatusCode::BAD_REQUEST, "the ID is not a UUIDv7")))?;
    match s.inbox.item(s.tenant, id).await {
        Ok(Some(i)) => Ok(i),
        Ok(None) => Err(Box::new(StatusCode::NOT_FOUND.into_response())),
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
    let mut linked = Vec::new();
    if let Some(super::Decision::Approve { review_items }) = &item.decision {
        for r in review_items {
            match s.review.item(s.tenant, *r).await {
                Ok(Some(r)) => linked.push(r),
                Ok(None) => {}
                Err(e) => return internal("the review items could not be read", &e),
            }
        }
    }
    axum::Json(json!({ "item": item, "history": history, "review_items": linked })).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ActionBody {
    Approve,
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
    #[serde(untagged)]
    Triage(Triage),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionsBody {
    items: Vec<Uuid7>,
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
    selection: Option<(&str, crate::catalogue::RuleTemplate, i64)>,
    now: Timestamp,
) -> Result<Vec<review::Item>, Fail> {
    let evaluator = match &w.policy {
        Some(p) => Some(Evaluator::new(p).map_err(|e| {
            Box::new(problem(
                StatusCode::CONFLICT,
                format!("the published policy cannot be evaluated: {e}"),
            ))
        })?),
        None => None,
    };
    // An administrator asked for these files: the evidence thresholds do
    // not apply, and the low-evidence guardrail (G013) holds them instead.
    let config = recommend::Config {
        min_devices: 1,
        min_executions: 1,
        ..recommend::Config::default()
    };
    let mut ids = Ids::new(now);
    let mut new = || ids.next();
    let mut report = recommend::recommend(
        &w.evidence,
        &w.applications,
        evaluator.as_ref(),
        &config,
        now,
        &mut new,
    );
    if let Some((entry_id, template, revision)) = selection {
        if revision != w.catalogue_revision {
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
            recommend::select_template(rec, entry, template, &w.evidence, &config, now, &mut new)
                .map_err(|message| fail(&message))?;
        }
    }
    crate::catalogue::annotate(&mut report, &w.matching);
    let recs: Vec<&recommend::Recommendation> = report
        .recommendations
        .iter()
        .filter(|r| r.evidence.files.iter().any(|f| files.contains(f)))
        .collect();
    let destination = guard::Destination {
        group: Some(s.group),
        global: false,
        devices: w.devices.len(),
    };
    let settings = guard::Settings::default();
    let mut checked = Vec::new();
    for rec in &recs {
        let simulation = w.policy.as_ref().and_then(|p| {
            let own: BTreeSet<Sha256Hex> = rec.evidence.files.iter().copied().collect();
            guard::simulate(p, &rec.chosen.rules, &own, &w.events, &mut new).ok()
        });
        let ctx = guard::Context {
            evidence: &w.evidence,
            current: evaluator.as_ref(),
            destination: &destination,
            simulation: simulation.as_ref(),
            catalogue: w.matching.for_subject(&rec.subject),
            provenance: None,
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
        .items(s.tenant, &[])
        .await
        .map_err(|e| Box::new(internal("the review items could not be read", &e)))?;
    let run = new();
    let intake = review::intake(&existing, &checked, run, now, &mut new);
    if ids.failed {
        return Err(Box::new(no_id()));
    }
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
    let all = s
        .review
        .items(s.tenant, &[])
        .await
        .map_err(|e| Box::new(internal("the review items could not be read", &e)))?;
    Ok(all
        .into_iter()
        .filter(|r| {
            r.files.iter().any(|f| files.contains(f))
                && (selection.is_none() || recs.iter().any(|rec| rec.key == r.key))
        })
        .collect())
}

async fn actions(State(s): State<DevInbox>, b: Bytes) -> Response {
    let b: ActionsBody = match serde_json::from_slice(&b) {
        Ok(b) => b,
        Err(e) => return problem(StatusCode::BAD_REQUEST, format!("bad body: {e}")),
    };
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
            Ok(Some(i)) => items.push(i),
            Ok(None) => return problem(StatusCode::NOT_FOUND, format!("no inbox item {id}")),
            Err(e) => return store_error(&e),
        }
    }
    let needs_world = matches!(
        b.action,
        ActionBody::Approve
            | ActionBody::ApproveCatalogue { .. }
            | ActionBody::Deny
            | ActionBody::DenyCatalogue { .. }
    );
    let w = if needs_world {
        match world(&s, now).await {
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
    let linked = match (&b.action, &w) {
        (action @ (ActionBody::Approve | ActionBody::ApproveCatalogue { .. }), Some(w)) => {
            let selection = match action {
                ActionBody::ApproveCatalogue {
                    entry,
                    template,
                    revision,
                } => Some((entry.as_str(), *template, *revision)),
                _ => None,
            };
            let files: BTreeSet<Sha256Hex> = items
                .iter()
                .filter(|i| !i.known_malicious())
                .flat_map(|i| i.files.iter().copied())
                .collect();
            match review_for(&s, w, &files, selection, now).await {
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
    for mut item in items {
        let reason = b.reason.as_deref();
        let done = match &b.action {
            ActionBody::Approve | ActionBody::ApproveCatalogue { .. } => {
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
            ActionBody::Triage(t) => super::act(&mut item, t.clone(), &b.actor, reason, now),
        };
        let id = item.id;
        let r = match done {
            Ok(_) if ids.failed => {
                ids.failed = false;
                json!({ "id": id, "status": 500, "detail": "no fresh ID could be made" })
            }
            Ok(entry) => match s.inbox.commit(s.tenant, vec![item], vec![entry]).await {
                Ok(saved) => json!({ "id": id, "status": 200, "item": saved.first() }),
                Err(e) => json!({ "id": id, "status": 409, "detail": e.to_string() }),
            },
            Err(e) => {
                json!({ "id": id, "status": triage_status(&e).as_u16(), "detail": e.to_string() })
            }
        };
        results.push(r);
    }
    axum::Json(json!({ "results": results })).into_response()
}
