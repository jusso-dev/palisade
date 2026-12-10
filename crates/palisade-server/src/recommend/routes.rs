//! HTTP routes for running and reviewing rule recommendations (#74, #75).
//!
//! Development routes (`/dev/v1/recommendations...`, matching the other
//! `/dev/v1` endpoints) and authenticated admin routes
//! (`/api/v1/recommendations...`, bearer token scopes `recommend:read` and
//! `recommend:write`):
//!
//! - `POST /recommendations/run`: runs [`super::recommend`] over the tenant's
//!   event stream using the target group's saved [`GroupProfile`] (if any),
//!   replays events with the `#71` simulator, attaches `#76` prevalence hints
//!   and `#78` catalogue context, evaluates guardrails ([`super::guard::check`]),
//!   persists review items via [`super::review::intake_with_settings`], and
//!   returns the run summary and stored items.
//! - `GET /recommendations`: lists stored review items with optional `status`,
//!   `group`, `trust_type`, `risk`, `application`, and `category` query filters.
//! - `GET /recommendations/{id}`: returns one item and its audit history.
//! - `POST /recommendations/{id}/act`: performs a review action (`approve` /
//!   `accept`, `reject`, `hold`, `dismiss`, `restore`) with optional review-time
//!   `rule_name`, `review_by`, and `destination` metadata edits.
//! - `POST /recommendations/{id}/edit`: edits rule name, `review_by`, and/or
//!   destination without deciding the item yet.
//! - `POST /recommendations/{id}/revert`: undoes one applied recommendation
//!   within a multi-item change while preserving sibling rules.
//! - `POST /recommendations/investigate`: single-item "recommend rule" flow
//!   for one file or application, comparing available trust methods.
//! - `POST /recommendations/bulk/preview`: combined `#71` simulation preview
//!   across multiple review items.
//! - `POST /recommendations/bulk/act`: applies one review action to multiple
//!   items, returning per-item results.
//! - `GET` / `PUT /recommendations/groups/{group_id}/profile`: reads or updates
//!   the per-group recommendation profile (engine config, guardrail settings,
//!   auto-apply settings, and incremental schedule).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use palisade_policy::bundle::BundleSets;
use palisade_policy::evaluate::Evaluator;
use palisade_policy::model::PolicyDocument;
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::explain::ExplanationProvider;
use super::guard::{self, Destination, Settings, Severity};
use super::profile::GroupProfile;
use super::review::store::{ReviewStore, Step, StoreError};
use super::review::{self, Action, Checked, DismissScope, Item, Status};
use super::{
    Config, Identity, InvestigationTarget, Preference, Recommendation, annotate_prevalence,
    apply_explanations, recommend, recommend_for_item,
};
use crate::apps::{Evidence, MemoryApplications};
use crate::catalogue::Category;
use crate::enrol::{
    FileRepository as _, MemoryDeviceInventory, MemoryEvents, MemoryRepository, MemoryStore,
};
use crate::lookback::routes::published;
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken, VerifyRejection};

/// Shared state for [`DevRecommendations::routes`] and
/// [`DevRecommendations::admin_routes`].
#[derive(Clone)]
pub struct DevRecommendations {
    /// Tenant served by these routes.
    pub tenant: TenantId,
    /// Optional default computer group used for policy lookup when a request
    /// omits `target_group`.
    pub default_group: Option<Uuid7>,
    /// Persistent or in-memory review store.
    pub store: Arc<dyn ReviewStore>,
    /// Grouped applications persisted across runs so application IDs and
    /// `app:{id}` recommendation keys stay stable.
    pub applications: Arc<MemoryApplications>,
    /// Verified file identities for signer-based application grouping and matching.
    pub repo: Arc<MemoryRepository>,
    /// Accepted tenant catalogue and local overrides.
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// Enrolled devices contributing inventory to the shared application groups.
    pub devices: Arc<MemoryStore>,
    /// Latest completed per-device snapshots.
    pub inventory: Arc<MemoryDeviceInventory>,
    /// Agent event stream.
    pub events: Arc<MemoryEvents>,
    /// Optional LLM explanation provider (#74); strictly disabled (`None`) by
    /// default so recommendation runs make zero outbound network calls.
    pub explain_provider: Option<Arc<dyn ExplanationProvider>>,
    /// Server clock.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for DevRecommendations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevRecommendations")
            .field("tenant", &self.tenant)
            .field("default_group", &self.default_group)
            .field("explain_enabled", &self.explain_provider.is_some())
            .finish_non_exhaustive()
    }
}

/// Summary of an executed scheduled incremental recommendation run (#74).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScheduledRunOutcome {
    /// Run identifier.
    pub run_id: Uuid7,
    /// Target group whose schedule triggered this run.
    pub group: Uuid7,
    /// Number of candidate recommendations generated.
    pub generated: usize,
    /// Number of subjects skipped.
    pub skipped: usize,
    /// Number of items hidden by prior dismissals.
    pub hidden: usize,
    /// Number of review items created or updated.
    pub stored: usize,
    /// Number of items auto-applied, if auto-apply was enabled.
    pub auto_applied: usize,
}

impl DevRecommendations {
    /// Mounts the unauthenticated development routes under `/dev/v1/recommendations`.
    pub fn routes(self) -> Router {
        route_group("/dev/v1/recommendations").with_state(self)
    }

    /// Mounts the authenticated admin API under `/api/v1/recommendations`.
    ///
    /// `GET` routes require scope `recommend:read`; `POST` and `PUT` routes
    /// require scope `recommend:write`.
    pub fn admin_routes(self, tokens: Arc<dyn TokenStore>) -> Router {
        let auth = (self.tenant, Arc::clone(&self.clock), tokens);
        route_group("/api/v1/recommendations")
            .route_layer(axum::middleware::from_fn_with_state(auth, authenticate))
            .with_state(self)
    }

    /// Runs an incremental recommendation pass for `group` if its saved
    /// [`GroupProfile::schedule`] is due at the current clock time (#74).
    ///
    /// Incremental runs window events to [`Config::analysis_period_days`],
    /// preserve stable recommendation IDs across runs via
    /// [`review::intake_with_settings`], and update
    /// [`GroupProfile::last_scheduled_run_at`].
    ///
    /// # Errors
    ///
    /// Returns a message if reading/saving the profile or running the engine
    /// fails.
    pub async fn run_scheduled_if_due(
        &self,
        group: Uuid7,
    ) -> Result<Option<ScheduledRunOutcome>, String> {
        let now = self.clock.now();
        let Some(mut profile) = self
            .store
            .group_profile(self.tenant, group)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        if !profile.schedule.is_due(profile.last_scheduled_run_at, now) {
            return Ok(None);
        }
        let Some(run_id) = new_uuid7(now) else {
            return Err("could not generate run ID".to_owned());
        };
        let window_days = profile.config.analysis_period_days;
        let since = (window_days > 0).then(|| {
            let delta = window_days.saturating_mul(86_400_000_000);
            Timestamp::from_unix_micros(now.unix_micros().saturating_sub(delta))
                .unwrap_or(Timestamp::MIN)
        });
        let exec = self
            .execute_run(
                run_id,
                now,
                Some(group),
                profile.config.clone(),
                profile.guardrails.clone(),
                since,
            )
            .await?;
        let stored_items = if exec.step.items.is_empty() {
            Vec::new()
        } else {
            self.store
                .commit(self.tenant, exec.step)
                .await
                .map_err(|e| e.to_string())?
        };
        let mut auto_applied = 0usize;
        if profile.auto_apply.mode == review::Mode::AutoApply {
            let mut pending = self
                .store
                .items(self.tenant, &[Status::Proposed, Status::Held])
                .await
                .map_err(|e| e.to_string())?;
            let since_day = Timestamp::from_unix_micros(now.unix_micros() - 86_400_000_000)
                .unwrap_or(Timestamp::MIN);
            let applied_today = self
                .store
                .auto_applied_since(self.tenant, since_day)
                .await
                .map_err(|e| e.to_string())?;
            let policy_doc = self
                .effective_policy_doc(Some(group))
                .map_err(|e| format!("policy lookup failed: {e}"))?;
            let mut id_failed = false;
            let mut next = || {
                new_uuid7(now).unwrap_or_else(|| {
                    id_failed = true;
                    run_id
                })
            };
            if let Ok(Some((selection, step))) = review::auto_apply(
                &policy_doc,
                &mut pending,
                &profile.auto_apply,
                applied_today,
                now,
                &mut next,
            ) && !id_failed
            {
                auto_applied = selection.chosen.len();
                self.store
                    .commit(self.tenant, step)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        profile.last_scheduled_run_at = Some(now);
        self.store
            .save_group_profile(self.tenant, group, profile)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Some(ScheduledRunOutcome {
            run_id,
            group,
            generated: exec.generated,
            skipped: exec.skipped,
            hidden: exec.hidden,
            stored: stored_items.len(),
            auto_applied,
        }))
    }

    fn tenant_events(&self, since: Option<Timestamp>) -> Vec<Event> {
        self.events
            .events()
            .into_iter()
            .filter(|e| {
                e.tenant_id == self.tenant
                    && e.mode != Some(palisade_proto::events::EventMode::Simulate)
                    && since.is_none_or(|cut| e.ts >= cut)
            })
            .collect()
    }

    fn evidence_from(&self, events: &[Event]) -> Evidence {
        let mut ev = Evidence::default();
        for e in events {
            ev.add_event(e);
            ev.add_learning_sighting(e);
        }
        // Regrouping replaces heuristic groups. Include inventory-only applications
        // so an event-only run cannot delete the IDs used by their dismissals.
        let devices = self
            .devices
            .devices()
            .into_iter()
            .filter(|d| d.tenant == self.tenant && !d.revoked)
            .map(|d| d.device);
        ev.add_inventory(self.tenant, devices, &self.inventory, &*self.repo);
        ev
    }

    fn published_policy(
        &self,
        group: Option<Uuid7>,
    ) -> Result<Option<(ValidatedPolicy, BundleSets)>, String> {
        let Some(g) = group.or(self.default_group) else {
            return Ok(None);
        };
        published(&self.devices, self.tenant, g)
    }

    fn effective_policy_doc(&self, group: Option<Uuid7>) -> Result<PolicyDocument, String> {
        if let Some((validated, _)) = self.published_policy(group)? {
            Ok(validated.document().clone())
        } else {
            Ok(empty_baseline_policy()?.document().clone())
        }
    }

    async fn execute_run(
        &self,
        run_id: Uuid7,
        now: Timestamp,
        target_group: Option<Uuid7>,
        cfg: Config,
        settings: Settings,
        since: Option<Timestamp>,
    ) -> Result<RunComputation, String> {
        let existing = self
            .store
            .all_items(self.tenant)
            .await
            .map_err(|e| e.to_string())?;
        let raw_events = self.tenant_events(since);
        let ev = self.evidence_from(&raw_events);
        let group_devices = target_group
            .or(self.default_group)
            .map(|g| crate::lookback::routes::group_devices(&self.devices, self.tenant, g).len())
            .unwrap_or_default();
        let destination = Destination {
            group: target_group,
            devices: group_devices,
            ..Destination::default()
        };
        let mut id_failed = false;
        let apps = crate::apps::regroup(&*self.applications, self.tenant, &ev, &mut || {
            new_uuid7(now).unwrap_or_else(|| {
                id_failed = true;
                run_id
            })
        })
        .await
        .map_err(|e| format!("application store failed: {e}"))?;
        if id_failed {
            return Err("could not generate application ID".to_owned());
        }
        let snapshot = self
            .catalogues
            .read(self.tenant)
            .await
            .map_err(|e| format!("catalogue store failed: {e}"))?;
        let published_pair = self.published_policy(target_group)?;
        let explain_provider = self.explain_provider.clone();
        tokio::task::spawn_blocking(move || {
            let mut failed = false;
            let mut next = || {
                new_uuid7(now).unwrap_or_else(|| {
                    failed = true;
                    run_id
                })
            };
            let baseline = empty_baseline_policy()?;
            let matching = crate::catalogue::match_with_weight(
                &snapshot.state.effective(),
                &apps.applications,
                &ev,
                snapshot.state.business_weight_percent,
            );
            let evaluator = published_pair
                .as_ref()
                .map(|(policy, sets)| Evaluator::with_library(policy, sets))
                .transpose()
                .map_err(|e| e.to_string())?;
            let mut report = recommend(
                &ev,
                &apps.applications,
                evaluator.as_ref(),
                &cfg,
                now,
                &mut next,
            );
            crate::catalogue::annotate(&mut report, &matching);
            let prev_report = crate::analytics::prevalence(&ev, &apps.applications, now);
            annotate_prevalence(&mut report, &prev_report);
            apply_explanations(&mut report, explain_provider.as_deref());

            let mut checked = Vec::with_capacity(report.recommendations.len());
            for rec in &report.recommendations {
                let simulation = replay_proposal(
                    rec,
                    published_pair.as_ref(),
                    &baseline,
                    &destination,
                    guard::Replay {
                        events: &raw_events,
                        evidence: Some(&ev),
                    },
                    &mut next,
                );
                let guardrails = guard::check(
                    rec,
                    &guard::Context {
                        evidence: &ev,
                        current: evaluator.as_ref(),
                        destination: &destination,
                        simulation: Some(&simulation),
                        catalogue: matching.for_subject(&rec.subject),
                        malicious_files: Some(&matching.malicious_files),
                        provenance: None,
                        reference_baseline: None,
                        reputation: None,
                    },
                    &settings,
                );
                checked.push(Checked {
                    recommendation: rec,
                    guardrails,
                    simulation: Some(simulation),
                    destination: destination.clone(),
                });
            }
            let intake = review::intake_with_settings(
                &existing, &checked, run_id, now, &settings, &mut next,
            );
            let step = Step {
                max_per_day: None,
                changes: Vec::new(),
                items: intake.items.clone(),
                entries: intake.entries.clone(),
            };
            if failed {
                return Err("could not generate recommendation ID".to_owned());
            }
            Ok(RunComputation {
                step,
                destination_conflicts: !intake.destination_conflicts.is_empty(),
                generated: report.recommendations.len(),
                skipped: report.skipped.len(),
                hidden: intake.hidden.len(),
            })
        })
        .await
        .map_err(|e| format!("recommendation worker failed: {e}"))?
    }
}

/// Use the published scope library for both policy evaluations. An unpublished
/// destination uses the same empty enforce policy as the review workflow.
pub(crate) fn replay_proposal(
    rec: &Recommendation,
    published: Option<&(ValidatedPolicy, BundleSets)>,
    baseline: &ValidatedPolicy,
    destination: &Destination,
    replay: guard::Replay<'_>,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> guard::Simulation {
    let (policy, library): (_, &dyn palisade_policy::scope::ScopeLibrary) = match published {
        Some((policy, sets)) => (policy, sets),
        None => (baseline, &palisade_policy::scope::NoLibrary),
    };
    let own = rec.evidence.files.iter().copied().collect();
    guard::simulate_with_library(
        policy,
        library,
        destination.allowlist,
        &rec.chosen.rules,
        &own,
        replay,
        new_id,
    )
    .unwrap_or_else(|error| guard::Simulation {
        error: Some(error),
        ..guard::Simulation::default()
    })
}

struct RunComputation {
    step: Step,
    destination_conflicts: bool,
    generated: usize,
    skipped: usize,
    hidden: usize,
}

fn route_group(prefix: &str) -> Router<DevRecommendations> {
    Router::new()
        .route(&format!("{prefix}/run"), post(run_recommendations))
        .route(prefix, get(list_recommendations))
        .route(
            &format!("{prefix}/investigate"),
            post(investigate_recommendation),
        )
        .route(&format!("{prefix}/bulk/preview"), post(preview_bulk_route))
        .route(&format!("{prefix}/bulk/act"), post(bulk_act_route))
        .route(
            &format!("{prefix}/groups/{{group_id}}/profile"),
            get(get_group_profile).put(put_group_profile),
        )
        .route(&format!("{prefix}/{{id}}"), get(get_recommendation))
        .route(&format!("{prefix}/{{id}}/act"), post(act_on_recommendation))
        .route(&format!("{prefix}/{{id}}/edit"), post(edit_recommendation))
        .route(
            &format!("{prefix}/{{id}}/revert"),
            post(revert_recommendation),
        )
}

type RecommendAuth = (TenantId, Arc<dyn Clock + Send + Sync>, Arc<dyn TokenStore>);

async fn authenticate(
    State((tenant, clock, tokens)): State<RecommendAuth>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let scope = match *request.method() {
        axum::http::Method::GET | axum::http::Method::HEAD => "recommend:read",
        _ => "recommend:write",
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

pub(crate) fn empty_baseline_policy() -> Result<ValidatedPolicy, String> {
    let raw = json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "Baseline (default deny)",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": []
        },
        "rule_sets": []
    });
    PolicyDocument::from_json(&raw.to_string())
        .map_err(|e| e.to_string())?
        .validate()
        .map_err(|e| format!("baseline policy failed validation ({} errors)", e.len()))
}

fn actor_of(caller: Option<&Extension<VerifiedToken>>, headers: &HeaderMap) -> String {
    if let Some(Extension(token)) = caller {
        return token.created_by.clone();
    }
    headers
        .get("x-palisade-actor")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("dev-admin")
        .to_owned()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RunRequest {
    pub(crate) preference: Option<String>,
    pub(crate) min_executions: Option<usize>,
    pub(crate) min_devices: Option<usize>,
    pub(crate) min_days_observed: Option<i64>,
    pub(crate) analysis_period_days: Option<i64>,
    pub(crate) target_group: Option<Uuid7>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActRequest {
    pub(crate) action: String,
    pub(crate) reason: Option<String>,
    pub(crate) dismiss_scope: Option<DismissScope>,
    pub(crate) rule_name: Option<String>,
    pub(crate) review_by: Option<String>,
    pub(crate) destination: Option<Destination>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EditRequest {
    pub(crate) rule_name: Option<String>,
    pub(crate) review_by: Option<String>,
    pub(crate) destination: Option<Destination>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RevertRequest {
    pub(crate) reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InvestigateRequest {
    pub(crate) target: InvestigationTarget,
    pub(crate) preference: Option<String>,
    pub(crate) target_group: Option<Uuid7>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BulkPreviewRequest {
    pub(crate) items: Vec<Uuid7>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BulkActRequest {
    pub(crate) items: Vec<Uuid7>,
    pub(crate) action: String,
    pub(crate) reason: Option<String>,
    pub(crate) dismiss_scope: Option<DismissScope>,
    pub(crate) rule_name: Option<String>,
    pub(crate) review_by: Option<String>,
}

pub(crate) fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut p = Problem::for_status(status);
    p.detail = detail.into();
    p.into_response()
}

pub(crate) fn parse_preference(raw: &str) -> Result<Preference, String> {
    match raw {
        "strongest" => Ok(Preference::Strongest),
        "update_tolerant" => Ok(Preference::UpdateTolerant),
        _ => Err("preference must be `strongest` or `update_tolerant`".to_owned()),
    }
}

pub(crate) fn parse_action(
    raw: &str,
    dismiss_scope: Option<DismissScope>,
) -> Result<Action, String> {
    match raw {
        "approve" | "accept" => Ok(Action::Approve),
        "reject" => Ok(Action::Reject),
        "hold" => Ok(Action::Hold),
        "dismiss" => Ok(Action::Dismiss {
            scope: dismiss_scope.unwrap_or(DismissScope::Recommendation),
        }),
        "restore" => Ok(Action::Restore),
        _ => {
            Err("action must be one of: approve, accept, reject, hold, dismiss, restore".to_owned())
        }
    }
}

pub(crate) fn parse_review_by(
    raw: Option<String>,
) -> Result<Option<palisade_policy::model::Date>, String> {
    match raw {
        None => Ok(None),
        Some(s) => palisade_policy::model::Date::parse(&s)
            .map(Some)
            .ok_or_else(|| format!("invalid review_by date `{s}` (expected YYYY-MM-DD)")),
    }
}

async fn run_recommendations(
    State(s): State<DevRecommendations>,
    body: Option<axum::Json<RunRequest>>,
) -> Response {
    let req = body.map(|axum::Json(r)| r).unwrap_or_default();
    let profile = match destination_profile(&s, req.target_group).await {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };
    let mut cfg = profile.config;
    if let Some(pref_str) = req.preference.as_deref() {
        match parse_preference(pref_str) {
            Ok(p) => cfg.preference = p,
            Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
        }
    }
    if let Some(min_exec) = req.min_executions {
        cfg.min_executions = min_exec;
    }
    if let Some(min_dev) = req.min_devices {
        cfg.min_devices = min_dev;
    }
    if let Some(min_days) = req.min_days_observed {
        cfg.min_days_observed = min_days;
    }
    if let Some(days) = req.analysis_period_days {
        cfg.analysis_period_days = days;
    }

    let now = s.clock.now();
    let Some(run_id) = new_uuid7(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate run ID",
        );
    };
    let since = (cfg.analysis_period_days > 0).then(|| {
        let delta = cfg.analysis_period_days.saturating_mul(86_400_000_000);
        Timestamp::from_unix_micros(now.unix_micros().saturating_sub(delta))
            .unwrap_or(Timestamp::MIN)
    });
    let computed = match s
        .execute_run(
            run_id,
            now,
            req.target_group,
            cfg,
            profile.guardrails,
            since,
        )
        .await
    {
        Ok(c) => c,
        Err(msg) => {
            tracing::error!(error = %msg, "recommendation run failed");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "recommendation run failed",
            );
        }
    };

    if computed.destination_conflicts {
        return problem(
            StatusCode::CONFLICT,
            "a recommendation for these files belongs to another destination",
        );
    }
    let stored_items = if computed.step.items.is_empty() {
        Vec::new()
    } else {
        match s.store.commit(s.tenant, computed.step).await {
            Ok(saved) => saved,
            Err(e) => return store_err(e),
        }
    };

    (
        StatusCode::OK,
        axum::Json(json!({
            "run_id": run_id,
            "generated": computed.generated,
            "skipped": computed.skipped,
            "hidden": computed.hidden,
            "stored_items": stored_items,
        })),
    )
        .into_response()
}

#[derive(Default)]
pub(crate) struct ListFilter {
    pub(crate) statuses: Vec<Status>,
    pub(crate) group: Option<Uuid7>,
    trust_types: Vec<Identity>,
    risk: Option<RiskFilter>,
    application: Option<String>,
    categories: Vec<Category>,
}

enum RiskFilter {
    Clean,
    Severity(Severity),
    Band(RiskBand),
}

enum RiskBand {
    Low,
    Medium,
    High,
}

impl ListFilter {
    pub(crate) fn matches(&self, item: &Item) -> bool {
        if let Some(group) = self.group
            && item.destination.group != Some(group)
        {
            return false;
        }
        if !self.trust_types.is_empty() && !self.trust_types.contains(&item.identity) {
            return false;
        }
        if let Some(risk) = &self.risk {
            let matches_risk = match risk {
                RiskFilter::Clean => item.worst().is_none(),
                RiskFilter::Severity(sev) => item.worst() == Some(*sev),
                RiskFilter::Band(RiskBand::Low) => item.risk_score() <= 15,
                RiskFilter::Band(RiskBand::Medium) => {
                    let score = item.risk_score();
                    score > 15 && score < 60
                }
                RiskFilter::Band(RiskBand::High) => item.risk_score() >= 60,
            };
            if !matches_risk {
                return false;
            }
        }
        if let Some(app) = &self.application {
            let id_match = item.application_id().is_some_and(|u| u.to_string() == *app);
            let cluster_match = item.cluster == *app || item.key == *app;
            if !id_match && !cluster_match {
                return false;
            }
        }
        self.categories.is_empty()
            || item
                .category
                .is_some_and(|cat| self.categories.contains(&cat))
    }
}

async fn list_recommendations(
    State(s): State<DevRecommendations>,
    RawQuery(query): RawQuery,
) -> Response {
    let filter = match parse_list_filter(query.as_deref()) {
        Ok(v) => v,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    match s.store.items(s.tenant, &filter.statuses).await {
        Ok(items) => {
            let filtered: Vec<Item> = items
                .into_iter()
                .filter(|item| filter.matches(item))
                .collect();
            (StatusCode::OK, axum::Json(json!({ "items": filtered }))).into_response()
        }
        Err(e) => store_err(e),
    }
}

async fn get_recommendation(
    State(s): State<DevRecommendations>,
    Path(id_str): Path<String>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let item = match s.store.item(s.tenant, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let history = match s.store.history(s.tenant, id).await {
        Ok(h) => h,
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        axum::Json(json!({ "item": item, "history": history })),
    )
        .into_response()
}

async fn check_malicious_for_approve(
    s: &DevRecommendations,
    item: &Item,
) -> Result<(), Box<Response>> {
    let Ok(snapshot) = s.catalogues.read(s.tenant).await else {
        return Err(Box::new(problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The catalogue store failed.",
        )));
    };
    let entries = snapshot.state.effective();
    let malicious: Vec<_> = entries
        .iter()
        .filter(|e| e.category == Category::KnownMalicious)
        .collect();
    if !malicious.is_empty()
        && item.files.iter().any(|hash| {
            let mut facts = s
                .repo
                .identity(s.tenant, hash)
                .map(|i| crate::apps::FileFacts::from_content(&i.content))
                .unwrap_or_default();
            facts.sha256 = Some(*hash);
            malicious.iter().any(|entry| entry.matches(&facts))
        })
    {
        return Err(Box::new(problem(
            StatusCode::CONFLICT,
            "G018: a reviewed file currently matches a known-malicious catalogue entry",
        )));
    }
    Ok(())
}

// Unqualified and legacy proposals use the same group as published_policy.
async fn destination_profile(
    s: &DevRecommendations,
    group: Option<Uuid7>,
) -> Result<GroupProfile, StoreError> {
    let Some(destination) = group.or(s.default_group) else {
        return Ok(GroupProfile::default());
    };
    let mut profile = s
        .store
        .group_profile(s.tenant, destination)
        .await?
        .unwrap_or_default();
    // An unscoped run still generates with its original selection settings.
    if group.is_none() {
        profile.config = Config::default();
    }
    Ok(profile)
}

async fn act_on_recommendation(
    State(s): State<DevRecommendations>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<ActRequest>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let action = match parse_action(&req.action, req.dismiss_scope) {
        Ok(a) => a,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let review_by = match parse_review_by(req.review_by) {
        Ok(v) => v,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let actor = actor_of(caller.as_ref(), &headers);

    let mut item = match s.store.item(s.tenant, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let now = s.clock.now();
    let original_group = item.destination.group;
    let mut settings = match destination_profile(&s, item.destination.group).await {
        Ok(p) => p.guardrails,
        Err(e) => return store_err(e),
    };
    let mut entries = Vec::new();
    if req.rule_name.is_some() || review_by.is_some() || req.destination.is_some() {
        match review::edit_metadata(
            &mut item,
            req.rule_name.as_deref(),
            review_by,
            req.destination,
            &actor,
            now,
        ) {
            Ok(e) => entries.push(e),
            Err(e) => return problem(StatusCode::CONFLICT, e.to_string()),
        }
    }
    if matches!(action, Action::Approve) && item.destination.group != original_group {
        let target = match destination_profile(&s, item.destination.group).await {
            Ok(p) => p.guardrails,
            Err(e) => return store_err(e),
        };
        // Moving a proposal must satisfy both groups' approval requirements.
        settings.blocked_parents.extend(target.blocked_parents);
        settings
            .require_dual_approval_for
            .extend(target.require_dual_approval_for);
    }
    if matches!(action, Action::Approve)
        && let Err(resp) = check_malicious_for_approve(&s, &item).await
    {
        return *resp;
    }
    let entry = match review::act_with_settings(
        &mut item,
        action,
        &actor,
        req.reason.as_deref(),
        now,
        &settings,
    ) {
        Ok(e) => e,
        Err(e) => return problem(StatusCode::CONFLICT, e.to_string()),
    };
    entries.push(entry.clone());
    let step = Step {
        max_per_day: None,
        changes: Vec::new(),
        items: vec![item.clone()],
        entries,
    };
    let saved = match s.store.commit(s.tenant, step).await {
        Ok(items) => items.into_iter().next().unwrap_or(item),
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        axum::Json(json!({ "item": saved, "audit": entry })),
    )
        .into_response()
}

async fn edit_recommendation(
    State(s): State<DevRecommendations>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<EditRequest>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let review_by = match parse_review_by(req.review_by) {
        Ok(v) => v,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    if req.rule_name.is_none() && review_by.is_none() && req.destination.is_none() {
        return problem(
            StatusCode::BAD_REQUEST,
            "provide at least one of `rule_name`, `review_by`, or `destination`",
        );
    }
    let actor = actor_of(caller.as_ref(), &headers);
    let mut item = match s.store.item(s.tenant, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let now = s.clock.now();
    let entry = match review::edit_metadata(
        &mut item,
        req.rule_name.as_deref(),
        review_by,
        req.destination,
        &actor,
        now,
    ) {
        Ok(e) => e,
        Err(e) => return problem(StatusCode::CONFLICT, e.to_string()),
    };
    let step = Step {
        max_per_day: None,
        changes: Vec::new(),
        items: vec![item.clone()],
        entries: vec![entry.clone()],
    };
    let saved = match s.store.commit(s.tenant, step).await {
        Ok(items) => items.into_iter().next().unwrap_or(item),
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        axum::Json(json!({ "item": saved, "audit": entry })),
    )
        .into_response()
}

async fn revert_recommendation(
    State(s): State<DevRecommendations>,
    Path(id_str): Path<String>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    body: Option<axum::Json<RevertRequest>>,
) -> Response {
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let req = body.map(|axum::Json(r)| r).unwrap_or_default();
    let actor = actor_of(caller.as_ref(), &headers);
    let mut item = match s.store.item(s.tenant, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let Some(change_id) = item.change else {
        return problem(
            StatusCode::CONFLICT,
            "recommendation has no applied change to revert",
        );
    };
    let orig_change = match s.store.change(s.tenant, change_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "applied change record not found"),
        Err(e) => return store_err(e),
    };
    let now = s.clock.now();
    let Some(fallback_id) = new_uuid7(now) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not generate change ID",
        );
    };
    let mut id_failed = false;
    let mut next = || {
        new_uuid7(now).unwrap_or_else(|| {
            id_failed = true;
            fallback_id
        })
    };
    let current_doc = orig_change.change.document.clone();
    let (undo_record, entry) = match review::revert_item(
        &current_doc,
        &orig_change,
        &mut item,
        &actor,
        req.reason.as_deref(),
        now,
        &mut next,
    ) {
        Ok(r) if !id_failed => r,
        Ok(_) => {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not generate change ID",
            );
        }
        Err(e) => return problem(StatusCode::CONFLICT, e.to_string()),
    };
    let step = Step {
        max_per_day: None,
        changes: vec![undo_record.clone()],
        items: vec![item.clone()],
        entries: vec![entry.clone()],
    };
    let saved = match s.store.commit(s.tenant, step).await {
        Ok(items) => items.into_iter().next().unwrap_or(item),
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        axum::Json(json!({
            "item": saved,
            "change": undo_record,
            "audit": entry,
        })),
    )
        .into_response()
}

async fn investigate_recommendation(
    State(s): State<DevRecommendations>,
    axum::Json(req): axum::Json<InvestigateRequest>,
) -> Response {
    let profile = match destination_profile(&s, req.target_group).await {
        Ok(p) => p,
        Err(e) => return store_err(e),
    };
    let mut cfg = profile.config;
    if let Some(pref_str) = req.preference.as_deref() {
        match parse_preference(pref_str) {
            Ok(p) => cfg.preference = p,
            Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
        }
    }
    let now = s.clock.now();
    let Some(seed_id) = new_uuid7(now) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "could not generate ID");
    };
    let raw_events = s.tenant_events(None);
    let ev = s.evidence_from(&raw_events);
    let mut id_failed = false;
    let apps = match crate::apps::regroup(&*s.applications, s.tenant, &ev, &mut || {
        new_uuid7(now).unwrap_or_else(|| {
            id_failed = true;
            seed_id
        })
    })
    .await
    {
        Ok(a) if !id_failed => a,
        _ => {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The application store failed.",
            );
        }
    };
    let Ok(snapshot) = s.catalogues.read(s.tenant).await else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The catalogue store failed.",
        );
    };
    let published_pair = match s.published_policy(req.target_group) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "published policy lookup failed");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "published policy lookup failed",
            );
        }
    };
    let destination = Destination {
        group: req.target_group,
        ..Destination::default()
    };
    let computed = tokio::task::spawn_blocking(move || {
        let mut failed = false;
        let mut next = || {
            new_uuid7(now).unwrap_or_else(|| {
                failed = true;
                seed_id
            })
        };
        let baseline = empty_baseline_policy()?;
        let evaluator = published_pair
            .as_ref()
            .map(|(policy, sets)| Evaluator::with_library(policy, sets))
            .transpose()
            .map_err(|e| e.to_string())?;
        let mut result = recommend_for_item(
            &ev,
            &apps.applications,
            evaluator.as_ref(),
            req.target,
            &cfg,
            now,
            &mut next,
        );
        let matching = crate::catalogue::match_with_weight(
            &snapshot.state.effective(),
            &apps.applications,
            &ev,
            snapshot.state.business_weight_percent,
        );
        let prev_report = crate::analytics::prevalence(&ev, &apps.applications, now);
        for rec in &mut result.recommendations {
            rec.prevalence = super::profile::PrevalenceHint::from_report(
                &prev_report,
                &rec.subject,
                &rec.evidence.files,
            );
            let simulation = replay_proposal(
                rec,
                published_pair.as_ref(),
                &baseline,
                &destination,
                guard::Replay {
                    events: &raw_events,
                    evidence: Some(&ev),
                },
                &mut next,
            );
            rec.guardrails = guard::check(
                rec,
                &guard::Context {
                    evidence: &ev,
                    current: evaluator.as_ref(),
                    destination: &destination,
                    simulation: Some(&simulation),
                    catalogue: matching.for_subject(&rec.subject),
                    malicious_files: Some(&matching.malicious_files),
                    provenance: None,
                    reference_baseline: None,
                    reputation: None,
                },
                &profile.guardrails,
            );
            rec.simulation = Some(simulation);
            super::explain::apply_explanation(rec, s.explain_provider.as_deref());
        }
        if failed {
            return Err("could not generate rule ID".to_owned());
        }
        Ok(result)
    })
    .await;

    match computed {
        Ok(Ok(result)) => {
            // Older clients read the primary proposal at the top level.
            let primary = result.recommendations.first();
            (
                StatusCode::OK,
                axum::Json(json!({
                    "result": result,
                    "guardrails": primary.map_or(&[][..], |r| r.guardrails.as_slice()),
                    "simulation": primary.and_then(|r| r.simulation.as_ref()),
                })),
            )
                .into_response()
        }
        Ok(Err(msg)) => {
            tracing::error!(error = %msg, "recommendation investigation failed");
            problem(StatusCode::INTERNAL_SERVER_ERROR, "investigation failed")
        }
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "investigation failed"),
    }
}

async fn preview_bulk_route(
    State(s): State<DevRecommendations>,
    axum::Json(req): axum::Json<BulkPreviewRequest>,
) -> Response {
    if req.items.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "items must not be empty");
    }
    let mut items = Vec::with_capacity(req.items.len());
    for id in &req.items {
        match s.store.item(s.tenant, *id).await {
            Ok(Some(it)) => items.push(it),
            Ok(None) => {
                return problem(
                    StatusCode::NOT_FOUND,
                    format!("recommendation {id} not found"),
                );
            }
            Err(e) => return store_err(e),
        }
    }
    let group = items.first().and_then(|i| i.destination.group);
    let published_pair = match s.published_policy(group) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "published policy lookup failed");
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "published policy lookup failed",
            );
        }
    };
    let now = s.clock.now();
    let Some(seed_id) = new_uuid7(now) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "could not generate ID");
    };
    let raw_events = s.tenant_events(None);
    let ev = s.evidence_from(&raw_events);
    let computed = tokio::task::spawn_blocking(move || {
        let mut failed = false;
        let mut next = || {
            new_uuid7(now).unwrap_or_else(|| {
                failed = true;
                seed_id
            })
        };
        let item_refs: Vec<&Item> = items.iter().collect();
        let preview = if let Some((policy, sets)) = &published_pair {
            review::preview_bulk(policy, sets, &item_refs, &raw_events, Some(&ev), &mut next)?
        } else {
            let baseline = empty_baseline_policy()?;
            review::preview_bulk(
                &baseline,
                &palisade_policy::scope::NoLibrary,
                &item_refs,
                &raw_events,
                Some(&ev),
                &mut next,
            )?
        };
        if failed {
            return Err("could not generate ID".to_owned());
        }
        Ok(preview)
    })
    .await;

    match computed {
        Ok(Ok(preview)) => {
            (StatusCode::OK, axum::Json(json!({ "preview": preview }))).into_response()
        }
        Ok(Err(msg)) => problem(StatusCode::CONFLICT, msg),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "bulk preview failed"),
    }
}

async fn bulk_act_route(
    State(s): State<DevRecommendations>,
    caller: Option<Extension<VerifiedToken>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<BulkActRequest>,
) -> Response {
    if req.items.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "items must not be empty");
    }
    let action = match parse_action(&req.action, req.dismiss_scope) {
        Ok(a) => a,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let review_by = match parse_review_by(req.review_by) {
        Ok(v) => v,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    let actor = actor_of(caller.as_ref(), &headers);
    let now = s.clock.now();
    let mut results = Vec::with_capacity(req.items.len());
    for id in req.items {
        let mut item = match s.store.item(s.tenant, id).await {
            Ok(Some(it)) => it,
            Ok(None) => {
                results.push(json!({
                    "id": id,
                    "status": 404,
                    "error": "recommendation not found",
                }));
                continue;
            }
            Err(e) => {
                results.push(json!({
                    "id": id,
                    "status": 500,
                    "error": e.to_string(),
                }));
                continue;
            }
        };
        let settings = match destination_profile(&s, item.destination.group).await {
            Ok(p) => p.guardrails,
            Err(_) => {
                results.push(json!({
                    "id": id,
                    "status": 500,
                    "error": "could not load group guardrails",
                }));
                continue;
            }
        };
        let mut entries = Vec::new();
        if req.rule_name.is_some() || review_by.is_some() {
            match review::edit_metadata(
                &mut item,
                req.rule_name.as_deref(),
                review_by,
                None,
                &actor,
                now,
            ) {
                Ok(e) => entries.push(e),
                Err(e) => {
                    results.push(json!({
                        "id": id,
                        "status": 409,
                        "error": e.to_string(),
                    }));
                    continue;
                }
            }
        }
        if matches!(action, Action::Approve)
            && check_malicious_for_approve(&s, &item).await.is_err()
        {
            results.push(json!({
                "id": id,
                "status": 409,
                "error": "G018: a reviewed file currently matches a known-malicious catalogue entry",
            }));
            continue;
        }
        let entry = match review::act_with_settings(
            &mut item,
            action.clone(),
            &actor,
            req.reason.as_deref(),
            now,
            &settings,
        ) {
            Ok(e) => e,
            Err(e) => {
                results.push(json!({
                    "id": id,
                    "status": 409,
                    "error": e.to_string(),
                }));
                continue;
            }
        };
        entries.push(entry.clone());
        let step = Step {
            max_per_day: None,
            changes: Vec::new(),
            items: vec![item.clone()],
            entries,
        };
        match s.store.commit(s.tenant, step).await {
            Ok(saved) => {
                let saved_item = saved.into_iter().next().unwrap_or(item);
                results.push(json!({
                    "id": id,
                    "status": 200,
                    "item": saved_item,
                    "audit": entry,
                }));
            }
            Err(StoreError::Stale(_)) => {
                results.push(json!({
                    "id": id,
                    "status": 409,
                    "error": format!("stale item {id}"),
                }));
            }
            Err(_) => {
                results.push(json!({
                    "id": id,
                    "status": 500,
                    "error": "The review store failed.",
                }));
            }
        }
    }
    (StatusCode::OK, axum::Json(json!({ "results": results }))).into_response()
}

async fn get_group_profile(
    State(s): State<DevRecommendations>,
    Path(group_str): Path<String>,
) -> Response {
    let Ok(group) = group_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid group ID");
    };
    match s.store.group_profile(s.tenant, group).await {
        Ok(Some(profile)) => (
            StatusCode::OK,
            axum::Json(json!({ "group": group, "saved": true, "profile": profile })),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::OK,
            axum::Json(
                json!({ "group": group, "saved": false, "profile": GroupProfile::default() }),
            ),
        )
            .into_response(),
        Err(e) => store_err(e),
    }
}

async fn put_group_profile(
    State(s): State<DevRecommendations>,
    Path(group_str): Path<String>,
    axum::Json(profile): axum::Json<GroupProfile>,
) -> Response {
    let Ok(group) = group_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid group ID");
    };
    if let Err(msg) = profile.check() {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }
    if let Err(e) = s
        .store
        .save_group_profile(s.tenant, group, profile.clone())
        .await
    {
        return store_err(e);
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "group": group, "saved": true, "profile": profile })),
    )
        .into_response()
}

fn percent_decode(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err("malformed percent-encoding in query parameter".to_owned());
            };
            let hex = [h1, h2];
            let Ok(s) = std::str::from_utf8(&hex) else {
                return Err("malformed percent-encoding in query parameter".to_owned());
            };
            let Ok(val) = u8::from_str_radix(s, 16) else {
                return Err("malformed percent-encoding in query parameter".to_owned());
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
    String::from_utf8(out).map_err(|_| "query parameter is not valid UTF-8".to_owned())
}

pub(crate) fn parse_list_filter(query: Option<&str>) -> Result<ListFilter, String> {
    let mut filter = ListFilter::default();
    let Some(q) = query else {
        return Ok(filter);
    };
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(percent_decode(k)?, percent_decode(v)?);
        }
    }
    if let Some(raw) = params.get("status") {
        for part in raw.split(',').filter(|p| !p.is_empty()) {
            let st = Status::parse(part).ok_or_else(|| format!("unknown status `{part}`"))?;
            filter.statuses.push(st);
        }
    }
    if let Some(raw) = params.get("group")
        && !raw.is_empty()
    {
        let group = raw
            .parse::<Uuid7>()
            .map_err(|_| format!("invalid group ID `{raw}`"))?;
        filter.group = Some(group);
    }
    if let Some(raw) = params.get("trust_type") {
        for part in raw.split(',').filter(|p| !p.is_empty()) {
            let id: Identity = serde_json::from_value(serde_json::Value::String(part.to_owned()))
                .map_err(|_| format!("unknown trust_type `{part}`"))?;
            filter.trust_types.push(id);
        }
    }
    if let Some(raw) = params.get("risk")
        && !raw.is_empty()
    {
        filter.risk = Some(match raw.as_str() {
            "clean" => RiskFilter::Clean,
            "warn" => RiskFilter::Severity(Severity::Warn),
            "hold" => RiskFilter::Severity(Severity::Hold),
            "block" => RiskFilter::Severity(Severity::Block),
            "low" => RiskFilter::Band(RiskBand::Low),
            "medium" => RiskFilter::Band(RiskBand::Medium),
            "high" => RiskFilter::Band(RiskBand::High),
            other => {
                return Err(format!(
                    "unknown risk `{other}` (use clean, warn, hold, block, low, medium, high)"
                ));
            }
        });
    }
    if let Some(raw) = params.get("application")
        && !raw.is_empty()
    {
        filter.application = Some(raw.clone());
    }
    if let Some(raw) = params.get("category") {
        for part in raw.split(',').filter(|p| !p.is_empty()) {
            let cat: Category = serde_json::from_value(serde_json::Value::String(part.to_owned()))
                .map_err(|_| format!("unknown category `{part}`"))?;
            filter.categories.push(cat);
        }
    }
    Ok(filter)
}

pub(crate) fn store_err(err: StoreError) -> Response {
    match err {
        StoreError::AutoApplyLimit => problem(StatusCode::CONFLICT, err.to_string()),
        StoreError::Stale(id) => problem(StatusCode::CONFLICT, format!("stale item {id}")),
        StoreError::Database(msg) => {
            tracing::error!(error = %msg, "recommendation review store failed");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "The review store failed.",
            )
        }
    }
}

pub(crate) fn new_uuid7(now: Timestamp) -> Option<Uuid7> {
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

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use palisade_proto::events::{Event, HostId};
    use palisade_proto::pki::FixedClock;
    use tower::ServiceExt as _;

    use super::*;
    use crate::enrol::EventStore as _;
    use crate::recommend::profile::{Schedule, ScheduleCadence};
    use crate::recommend::review::store::MemoryReview;
    use crate::token::{CreateTokenRequest, MemoryTokenStore};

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

    fn dev_state(tenant: TenantId, events: Arc<MemoryEvents>) -> DevRecommendations {
        DevRecommendations {
            tenant,
            default_group: None,
            store: Arc::new(MemoryReview::default()),
            applications: Arc::new(MemoryApplications::default()),
            repo: Arc::new(MemoryRepository::default()),
            catalogues: Arc::default(),
            devices: Arc::default(),
            inventory: Arc::default(),
            events,
            explain_provider: None,
            clock: Arc::new(FixedClock(ts())),
        }
    }

    fn make_exec_at(
        tenant: TenantId,
        host: HostId,
        seq: u64,
        eid: Uuid7,
        sha: &str,
        path: &str,
        ts_str: &str,
    ) -> Event {
        let prev = if seq == 0 {
            String::new()
        } else {
            format!(",\"prev_hash\":\"{}\"", "aa".repeat(32))
        };
        let raw = format!(
            "{{\"schema_version\":\"1.0.0\",\"event_id\":\"{eid}\",\
              \"event_type\":\"exec.decision\",\"category\":\"execution\",\
              \"action\":\"execute\",\"outcome\":\"audited\",\"severity\":3,\
              \"description\":\"Audited execution.\",\
              \"ts\":\"{ts_str}\",\"clock_synced\":true,\
              \"tenant_id\":\"{t}\",\"host\":{{\"id\":\"{h}\"}},\
              \"file\":{{\"path\":\"{path}\",\"hashes\":{{\"sha256\":\"{sha}\"}},\
              \"user_writable_location\":false,\"device_type\":\"fixed\"}},\
              \"seq\":{seq}{prev}}}",
            t = tenant.0,
            h = host.0,
        );
        Event::from_json(&raw).unwrap()
    }

    fn make_exec(
        tenant: TenantId,
        host: HostId,
        seq: u64,
        eid: Uuid7,
        sha: &str,
        path: &str,
    ) -> Event {
        make_exec_at(
            tenant,
            host,
            seq,
            eid,
            sha,
            path,
            "2026-11-30T12:00:00.000000Z",
        )
    }

    mod ancestor_trust;
    mod every_recommendation;
    mod guardrail_floors;
    mod hosted;
    mod paired_pilot;

    #[tokio::test]
    async fn run_list_and_validation_over_http() {
        let tenant = TenantId(uuid(1));
        let events = Arc::new(MemoryEvents::default());
        let app = dev_state(tenant, events).routes();

        let run_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/recommendations/run")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"preference":"strongest","min_executions":1}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_bytes = axum::body::to_bytes(run_resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let run_json: serde_json::Value = serde_json::from_slice(&run_bytes).unwrap();
        assert!(run_json["run_id"].is_string());

        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/dev/v1/recommendations?status=proposed%2Cheld")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);

        // Database error detail is never leaked in RFC 9457 Problem responses.
        let db_err_resp = store_err(StoreError::Database(
            "database error 42P01: relation palisade.secret does not exist".to_owned(),
        ));
        assert_eq!(db_err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let err_bytes = axum::body::to_bytes(db_err_resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let err_text = String::from_utf8(err_bytes.to_vec()).unwrap();
        assert!(!err_text.contains("42P01"), "{err_text}");
        assert!(!err_text.contains("palisade.secret"), "{err_text}");

        // Unknown status returns 400.
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/dev/v1/recommendations?status=nonexistent")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // Missing recommendation returns 404.
        let missing = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/dev/v1/recommendations/{}", uuid(99)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn repeated_runs_preserve_app_keys_and_return_committed_revisions() {
        let tenant = TenantId(uuid(1));
        let host = HostId(uuid(2));
        let events = Arc::new(MemoryEvents::default());
        let sha_a = "11".repeat(32);
        let sha_b = "22".repeat(32);
        events
            .store(
                tenant,
                host,
                &make_exec(
                    tenant,
                    host,
                    0,
                    uuid(10),
                    &sha_a,
                    r"C:\\Program Files\\Acme\\app.exe",
                ),
            )
            .unwrap();
        events
            .store(
                tenant,
                host,
                &make_exec(
                    tenant,
                    host,
                    1,
                    uuid(11),
                    &sha_b,
                    r"C:\\Program Files\\Acme\\helper.exe",
                ),
            )
            .unwrap();

        let app = dev_state(tenant, events).routes();

        let run1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/recommendations/run")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"preference":"strongest","min_executions":1,"min_devices":1}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run1.status(), StatusCode::OK);
        let body1: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(run1.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let stored1 = body1["stored_items"].as_array().unwrap();
        assert_eq!(stored1.len(), 1);
        assert_eq!(stored1[0]["revision"], 1);
        // #71 simulation and #76 prevalence are wired into run_recommendations!
        assert_eq!(stored1[0]["simulation"]["events"], 2);
        assert_eq!(stored1[0]["simulation"]["newly_allowed"], 2);
        assert!(stored1[0]["prevalence"].is_object());
        let item_id = stored1[0]["id"].as_str().unwrap().to_owned();
        let key1 = stored1[0]["key"].as_str().unwrap().to_owned();
        assert!(key1.starts_with("app:"), "expected app key, got {key1}");

        // Dismiss the recommendation and verify the committed revision increments to 2.
        let act = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/dev/v1/recommendations/{item_id}/act"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"action":"dismiss","reason":"not needed","dismiss_scope":"recommendation"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(act.status(), StatusCode::OK);
        let act_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(act.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(act_body["item"]["revision"], 2);
        assert_eq!(act_body["item"]["status"], "dismissed");

        // Second run over unchanged evidence keeps the same app ID and suppresses the dismissed item.
        let run2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/dev/v1/recommendations/run")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"preference":"strongest","min_executions":1,"min_devices":1}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run2.status(), StatusCode::OK);
        let body2: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(run2.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body2["hidden"], 1);
        assert_eq!(body2["stored_items"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn authenticated_api_filters_profiles_investigate_edit_bulk_and_schedule() {
        let tenant = TenantId(uuid(1));
        let group = uuid(77);
        let host1 = HostId(uuid(2));
        let host2 = HostId(uuid(3));
        let events = Arc::new(MemoryEvents::default());
        let sha_a = "11".repeat(32);
        let sha_b = "22".repeat(32);
        // 3 executions across 2 devices and 2 calendar days for each app so G013 LowEvidence does not hold them.
        events
            .store(
                tenant,
                host1,
                &make_exec_at(
                    tenant,
                    host1,
                    0,
                    uuid(10),
                    &sha_a,
                    r"C:\\Program Files\\Alpha\\a.exe",
                    "2026-11-28T12:00:00.000000Z",
                ),
            )
            .unwrap();
        events
            .store(
                tenant,
                host1,
                &make_exec(
                    tenant,
                    host1,
                    1,
                    uuid(11),
                    &sha_a,
                    r"C:\\Program Files\\Alpha\\a.exe",
                ),
            )
            .unwrap();
        events
            .store(
                tenant,
                host2,
                &make_exec(
                    tenant,
                    host2,
                    0,
                    uuid(12),
                    &sha_a,
                    r"C:\\Program Files\\Alpha\\a.exe",
                ),
            )
            .unwrap();
        events
            .store(
                tenant,
                host1,
                &make_exec_at(
                    tenant,
                    host1,
                    2,
                    uuid(13),
                    &sha_b,
                    r"C:\\Program Files\\Beta\\b.exe",
                    "2026-11-28T12:00:00.000000Z",
                ),
            )
            .unwrap();
        events
            .store(
                tenant,
                host1,
                &make_exec(
                    tenant,
                    host1,
                    3,
                    uuid(14),
                    &sha_b,
                    r"C:\\Program Files\\Beta\\b.exe",
                ),
            )
            .unwrap();
        events
            .store(
                tenant,
                host2,
                &make_exec(
                    tenant,
                    host2,
                    1,
                    uuid(15),
                    &sha_b,
                    r"C:\\Program Files\\Beta\\b.exe",
                ),
            )
            .unwrap();

        let state = dev_state(tenant, events);
        let tokens = Arc::new(MemoryTokenStore::default());
        let read_tok = tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "dev".to_owned(),
                    description: "reader".to_owned(),
                    scopes: vec!["recommend:read".to_owned()],
                    expires_at: None,
                    created_by: "reader-bot".to_owned(),
                },
                ts(),
            )
            .unwrap();
        let write_tok = tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "dev".to_owned(),
                    description: "writer".to_owned(),
                    scopes: vec!["recommend:read".to_owned(), "recommend:write".to_owned()],
                    expires_at: None,
                    created_by: "sec-ops".to_owned(),
                },
                ts(),
            )
            .unwrap();
        let unattributed = tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "dev".into(),
                    description: "unattributed writer".into(),
                    scopes: vec!["recommend:write".into()],
                    expires_at: None,
                    created_by: String::new(),
                },
                ts(),
            )
            .unwrap();
        let app = state.clone().admin_routes(tokens);

        // Unauthenticated fails with 401.
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/recommendations")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Read-only token cannot POST /run (403).
        let forbidden = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/recommendations/run")
                    .header(
                        "authorization",
                        format!("Bearer {}", read_tok.token.expose()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        // Save a per-group profile with daily schedule (hour 10 UTC -> due at 12:00 UTC) and min_executions=1.
        let mut profile = GroupProfile::default();
        profile.config.min_executions = 1;
        profile.config.min_devices = 1;
        profile.schedule = Schedule {
            cadence: ScheduleCadence::Daily,
            hour_utc: 10,
            weekday: None,
        };
        let put_prof = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/v1/recommendations/groups/{group}/profile"))
                    .header(
                        "authorization",
                        format!("Bearer {}", write_tok.token.expose()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&profile).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_prof.status(), StatusCode::OK);

        // Scheduled incremental run executes once, persists items, and does not re-run immediately.
        let sched1 = state.run_scheduled_if_due(group).await.unwrap().unwrap();
        assert_eq!(sched1.generated, 2);
        assert_eq!(sched1.stored, 2);
        assert!(state.run_scheduled_if_due(group).await.unwrap().is_none());

        // Filter list by group and trust_type=hash.
        let list = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/v1/recommendations?group={group}&trust_type=hash&risk=clean"
                    ))
                    .header(
                        "authorization",
                        format!("Bearer {}", read_tok.token.expose()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list.status(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(list.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let items = list_json["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let id1 = items[0]["id"].as_str().unwrap().to_owned();
        let id2 = items[1]["id"].as_str().unwrap().to_owned();

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/recommendations/{id1}/act"))
                    .header(
                        "authorization",
                        format!("Bearer {}", unattributed.token.expose()),
                    )
                    .header("x-palisade-actor", "reviewer")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"action":"approve"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(
            state
                .store
                .item(tenant, id1.parse().unwrap())
                .await
                .unwrap()
                .unwrap()
                .approvals
                .is_empty()
        );

        // Single-item investigation endpoint returns trust comparisons + simulation.
        let inv = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/recommendations/investigate")
                    .header(
                        "authorization",
                        format!("Bearer {}", write_tok.token.expose()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"target": {"kind": "file", "sha256": sha_a}, "target_group": group})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inv.status(), StatusCode::OK);
        let inv_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(inv.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            !inv_json["result"]["trust_comparison"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(inv_json["simulation"]["events"], 6);

        // Edit rule name and review_by on item 1.
        let edit_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/recommendations/{id1}/edit"))
                    .header(
                        "authorization",
                        format!("Bearer {}", write_tok.token.expose()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"rule_name":"Allow Alpha (edited)","review_by":"2027-06-01"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(edit_resp.status(), StatusCode::OK);
        let edit_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(edit_resp.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            edit_json["item"]["rules"][0]["name"],
            "Allow Alpha (edited)"
        );
        assert_eq!(edit_json["audit"]["actor"], "sec-ops");

        // Bulk simulation preview combines both items in one replay.
        let prev = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/recommendations/bulk/preview")
                    .header(
                        "authorization",
                        format!("Bearer {}", write_tok.token.expose()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"items": [id1, id2]}).to_string()))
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
        assert_eq!(prev_json["preview"]["rule_count"], 2);
        assert_eq!(prev_json["preview"]["simulation"]["newly_allowed"], 6);

        // Bulk accept approves both items under authenticated actor `sec-ops`.
        let bulk = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/recommendations/bulk/act")
                    .header(
                        "authorization",
                        format!("Bearer {}", write_tok.token.expose()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"items": [id1, id2], "action": "accept"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bulk.status(), StatusCode::OK);
        let bulk_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(bulk.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap();
        let rows = bulk_json["results"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r["status"] == 200));
        assert!(rows.iter().all(|r| r["item"]["status"] == "approved"));
        // The editor accepts destination metadata only. Moving one approved item
        // reopens it without changing the sibling approved in the same batch.
        let edit = |body: serde_json::Value| {
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/recommendations/{id1}/edit"))
                    .header(
                        "authorization",
                        format!("Bearer {}", write_tok.token.expose()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
        };
        let before: Item = serde_json::from_value(rows[0]["item"].clone()).unwrap();
        assert_eq!(
            edit(json!({"rules": before.rules})).await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            state.store.item(tenant, before.id).await.unwrap(),
            Some(before.clone())
        );
        let moved = Destination {
            group: Some(uuid(78)),
            ..before.destination
        };
        assert_eq!(
            edit(json!({"destination": moved})).await.unwrap().status(),
            StatusCode::OK
        );
        let current = state.store.item(tenant, before.id).await.unwrap().unwrap();
        assert_eq!(current.status, Status::Proposed);
        assert!(current.approvals.is_empty());
        assert!(current.simulation.is_none());
        let sibling: Item = serde_json::from_value(rows[1]["item"].clone()).unwrap();
        assert_eq!(
            state.store.item(tenant, sibling.id).await.unwrap(),
            Some(sibling)
        );
    }
}
