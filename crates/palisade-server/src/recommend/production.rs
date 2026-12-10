//! Production Postgres-backed recommendation engine routes and scheduled
//! incremental worker (#74, #75).
//!
//! Mounted by [`crate::enrol::production::ProductionEnrol::mount`] when a
//! PostgreSQL database is configured. Every route authenticates a bearer
//! token with `recommend:read`/`recommend:write` or group-scoped
//! `recommend:group_read:{group}`/`recommend:group_write:{group}` scopes and
//! runs inside tenant-scoped RLS transactions.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use palisade_policy::bundle::BundleSets;
use palisade_policy::evaluate::Evaluator;
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::guard::{self, Destination};
use super::profile::GroupProfile;
use super::review::store::{PgReview, ReviewStore as _, Step};
use super::review::{self, Checked, Item, Status};
use super::routes::{
    ActRequest, BulkActRequest, BulkPreviewRequest, EditRequest, InvestigateRequest, RevertRequest,
    RunRequest, ScheduledRunOutcome, empty_baseline_policy, new_uuid7, parse_action,
    parse_list_filter, parse_preference, parse_review_by, problem, replay_proposal, store_err,
};
use super::{Config, annotate_prevalence, apply_explanations, recommend, recommend_for_item};
use crate::apps::{Evidence, PgApplications};
use crate::db::{Database, DbError, TenantScope};
use crate::enrol::PgEnrolStore;
use crate::lookback::ReadinessParams;
use crate::lookback::postgres::DecisionWindow;
use crate::lookback::routes::decode_published;
use crate::token::{TokenStore, VerifiedToken};

const MAX_RECOMMEND_EVENTS: i64 = 50_000;

#[derive(Clone)]
struct Api {
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl Api {
    fn authorize(
        &self,
        headers: &HeaderMap,
        group: Uuid7,
        write: bool,
    ) -> Result<VerifiedToken, StatusCode> {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let caller = self
            .tokens
            .verify_authorization_header(auth, None, self.clock.now())
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let tenant_grant =
            caller.has_scope("recommend:write") || (!write && caller.has_scope("recommend:read"));
        let group_grant = caller.has_scope(&format!("recommend:group_write:{group}"))
            || (!write && caller.has_scope(&format!("recommend:group_read:{group}")));
        if !(tenant_grant || group_grant) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(caller)
    }

    fn review(&self) -> PgReview {
        PgReview::new(self.db.clone())
    }
}

/// Mounts the production Postgres-backed recommendation routes (#74, #75).
pub fn routes(
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Router {
    let api = Api { db, tokens, clock };
    Router::new()
        .route(
            "/api/v1/groups/{group}/recommendations/run",
            post(run_group),
        )
        .route("/api/v1/groups/{group}/recommendations", get(list_group))
        .route(
            "/api/v1/groups/{group}/recommendations/investigate",
            post(investigate_group),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/bulk/preview",
            post(preview_bulk_group),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/bulk/act",
            post(bulk_act_group),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/profile",
            get(get_profile).put(put_profile),
        )
        .route(
            "/api/v1/recommendations/groups/{group}/profile",
            get(get_profile).put(put_profile),
        )
        .route("/api/v1/groups/{group}/recommendations/{id}", get(get_item))
        .route(
            "/api/v1/groups/{group}/recommendations/{id}/act",
            post(act_item),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/{id}/edit",
            post(edit_item),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/{id}/revert",
            post(revert_item),
        )
        .with_state(api)
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

struct GroupContext {
    device_count: usize,
    raw_events: Vec<Event>,
    evidence: Evidence,
    published: Option<(ValidatedPolicy, BundleSets)>,
}

async fn load_group_context(
    db: &Database,
    tenant: TenantId,
    group: Uuid7,
    since: Option<Timestamp>,
    now: Timestamp,
) -> Result<GroupContext, String> {
    let until_secs = now.unix_micros().div_euclid(1_000_000);
    let mut window =
        DecisionWindow::open(db, tenant, group, until_secs, ReadinessParams::default())
            .await
            .map_err(|e| format!("could not open group snapshot: {e}"))?;
    let device_count = window.members().len();
    let published_raw = window
        .published()
        .await
        .map_err(|e| format!("could not read published policy: {e}"))?;
    let since_micros = since.map_or(i64::MIN, Timestamp::unix_micros);
    let envelopes: Vec<String> = sqlx::query_scalar(
        "SELECT e.envelope FROM palisade.agent_event e
         JOIN palisade.device d ON (d.tenant_id,d.id,d.group_id)=(e.tenant_id,e.device_id,e.group_id)
         WHERE e.tenant_id = $1 AND e.group_id = $2 AND NOT d.revoked
           AND e.event_micros >= $3
         ORDER BY e.event_micros ASC, e.device_id ASC, e.seq ASC
         LIMIT $4",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .bind(since_micros)
    .bind(MAX_RECOMMEND_EVENTS)
    .fetch_all(window.tx.conn())
    .await
    .map_err(|e| format!("could not read group events: {e}"))?;

    let mut evidence = Evidence::default();
    let _ = window
        .inventory_sightings(&mut evidence)
        .await
        .map_err(|e| format!("could not read group inventory: {e}"))?;
    let mut raw_events = Vec::with_capacity(envelopes.len());
    for raw in envelopes {
        if let Ok(ev) = Event::from_json(&raw) {
            evidence.add_event(&ev);
            evidence.add_learning_sighting(&ev);
            raw_events.push(ev);
        }
    }
    let _ = window
        .resolve_identities(&mut evidence)
        .await
        .map_err(|e| format!("could not resolve file identities: {e}"))?;
    let _ = window.load_file_rarity(&mut evidence).await;
    window
        .finish(None)
        .await
        .map_err(|e| format!("could not finish group snapshot: {e}"))?;

    let published = published_raw.as_ref().map(decode_published).transpose()?;

    Ok(GroupContext {
        device_count,
        raw_events,
        evidence,
        published,
    })
}

struct GroupRunRequest {
    tenant: TenantId,
    group: Uuid7,
    run_id: Uuid7,
    now: Timestamp,
    cfg: Config,
    settings: guard::Settings,
    since: Option<Timestamp>,
}

async fn execute_group_run(
    db: &Database,
    req: GroupRunRequest,
) -> Result<(Step, bool, usize, usize, usize), String> {
    let GroupRunRequest {
        tenant,
        group,
        run_id,
        now,
        cfg,
        settings,
        since,
    } = req;
    let store = PgReview::new(db.clone());
    let existing = store.all_items(tenant).await.map_err(|e| e.to_string())?;
    let ctx = load_group_context(db, tenant, group, since, now).await?;
    let destination = Destination {
        group: Some(group),
        devices: ctx.device_count,
        ..Destination::default()
    };
    let apps_store = PgApplications::new(db.clone());
    let mut id_failed = false;
    let apps = crate::apps::regroup(&apps_store, tenant, &ctx.evidence, &mut || {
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
    let cat_store = crate::catalogue::store::Store::postgres(db.clone());
    let snapshot = cat_store
        .read(tenant)
        .await
        .map_err(|e| format!("catalogue store failed: {e}"))?;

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
            &ctx.evidence,
            snapshot.state.business_weight_percent,
        );
        let evaluator = ctx
            .published
            .as_ref()
            .map(|(policy, sets)| Evaluator::with_library(policy, sets))
            .transpose()
            .map_err(|e| e.to_string())?;
        let mut report = recommend(
            &ctx.evidence,
            &apps.applications,
            evaluator.as_ref(),
            &cfg,
            now,
            &mut next,
        );
        crate::catalogue::annotate(&mut report, &matching);
        let prev_report = crate::analytics::prevalence(&ctx.evidence, &apps.applications, now);
        annotate_prevalence(&mut report, &prev_report);
        apply_explanations(&mut report, None);

        let mut checked = Vec::with_capacity(report.recommendations.len());
        for rec in &report.recommendations {
            let simulation = replay_proposal(
                rec,
                ctx.published.as_ref(),
                &baseline,
                &destination,
                guard::Replay {
                    events: &ctx.raw_events,
                    evidence: Some(&ctx.evidence),
                },
                &mut next,
            );
            let guardrails = guard::check(
                rec,
                &guard::Context {
                    evidence: &ctx.evidence,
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
        let intake =
            review::intake_with_settings(&existing, &checked, run_id, now, &settings, &mut next);
        let step = Step {
            max_per_day: None,
            changes: Vec::new(),
            items: intake.items,
            entries: intake.entries,
        };
        if failed {
            return Err("could not generate recommendation ID".to_owned());
        }
        Ok((
            step,
            !intake.destination_conflicts.is_empty(),
            report.recommendations.len(),
            report.skipped.len(),
            intake.hidden.len(),
        ))
    })
    .await
    .map_err(|e| format!("recommendation worker failed: {e}"))?
}

async fn run_group(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    body: Option<Json<RunRequest>>,
) -> Response {
    let caller = match api.authorize(&headers, group, true) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    if let Some(target_group) = req.target_group
        && target_group != group
    {
        return problem(
            StatusCode::BAD_REQUEST,
            "body `target_group` must match route `group`",
        );
    }
    let store = api.review();
    let profile = match store.group_profile(caller.tenant, group).await {
        Ok(p) => p.unwrap_or_default(),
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
    if let Some(period) = req.analysis_period_days {
        cfg.analysis_period_days = period;
    }
    let now = api.clock.now();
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
    let (step, dest_conflict, generated, skipped, hidden) = match execute_group_run(
        &api.db,
        GroupRunRequest {
            tenant: caller.tenant,
            group,
            run_id,
            now,
            cfg,
            settings: profile.guardrails,
            since,
        },
    )
    .await
    {
        Ok(res) => res,
        Err(msg) => {
            tracing::error!(error = %msg, "production recommendation run failed");
            return problem(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
    };
    if dest_conflict {
        return problem(
            StatusCode::CONFLICT,
            "a recommendation for these files belongs to another destination",
        );
    }
    let stored_items = if step.items.is_empty() {
        Vec::new()
    } else {
        match store.commit(caller.tenant, step).await {
            Ok(saved) => saved,
            Err(e) => return store_err(e),
        }
    };
    (
        StatusCode::OK,
        Json(json!({
            "run_id": run_id,
            "generated": generated,
            "skipped": skipped,
            "hidden": hidden,
            "stored_items": stored_items,
        })),
    )
        .into_response()
}

async fn list_group(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let caller = match api.authorize(&headers, group, false) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let mut filter = match parse_list_filter(query.as_deref()) {
        Ok(v) => v,
        Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
    };
    filter.group = Some(group);
    match api.review().items(caller.tenant, &filter.statuses).await {
        Ok(items) => {
            let filtered: Vec<Item> = items
                .into_iter()
                .filter(|item| filter.matches(item))
                .collect();
            (StatusCode::OK, Json(json!({ "items": filtered }))).into_response()
        }
        Err(e) => store_err(e),
    }
}

async fn get_item(
    State(api): State<Api>,
    Path((group, id_str)): Path<(Uuid7, String)>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.authorize(&headers, group, false) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let store = api.review();
    let item = match store.group_item(caller.tenant, group, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let history = match store.history(caller.tenant, id).await {
        Ok(h) => h,
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        Json(json!({ "item": item, "history": history })),
    )
        .into_response()
}

async fn act_item(
    State(api): State<Api>,
    Path((group, id_str)): Path<(Uuid7, String)>,
    headers: HeaderMap,
    Json(req): Json<ActRequest>,
) -> Response {
    let caller = match api.authorize(&headers, group, true) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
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
    let store = api.review();
    let mut item = match store.group_item(caller.tenant, group, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    if let Some(ref dest) = req.destination
        && dest.global
        && !caller.has_scope("recommend:write")
    {
        return problem(
            StatusCode::FORBIDDEN,
            "tenant-level recommend:write is required for global destinations",
        );
    }
    let now = api.clock.now();
    let settings = match store.group_profile(caller.tenant, group).await {
        Ok(p) => p.unwrap_or_default().guardrails,
        Err(e) => return store_err(e),
    };
    let mut entries = Vec::new();
    if req.rule_name.is_some() || review_by.is_some() || req.destination.is_some() {
        match review::edit_metadata(
            &mut item,
            req.rule_name.as_deref(),
            review_by,
            req.destination,
            &caller.created_by,
            now,
        ) {
            Ok(e) => entries.push(e),
            Err(e) => return problem(StatusCode::CONFLICT, e.to_string()),
        }
    }
    let entry = match review::act_with_settings(
        &mut item,
        action,
        &caller.created_by,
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
    let saved = match store.commit(caller.tenant, step).await {
        Ok(items) => items.into_iter().next().unwrap_or(item),
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        Json(json!({ "item": saved, "audit": entry })),
    )
        .into_response()
}

async fn edit_item(
    State(api): State<Api>,
    Path((group, id_str)): Path<(Uuid7, String)>,
    headers: HeaderMap,
    Json(req): Json<EditRequest>,
) -> Response {
    let caller = match api.authorize(&headers, group, true) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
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
    if let Some(ref dest) = req.destination
        && dest.global
        && !caller.has_scope("recommend:write")
    {
        return problem(
            StatusCode::FORBIDDEN,
            "tenant-level recommend:write is required for global destinations",
        );
    }
    let store = api.review();
    let mut item = match store.group_item(caller.tenant, group, id).await {
        Ok(Some(it)) => it,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "recommendation not found"),
        Err(e) => return store_err(e),
    };
    let now = api.clock.now();
    let entry = match review::edit_metadata(
        &mut item,
        req.rule_name.as_deref(),
        review_by,
        req.destination,
        &caller.created_by,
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
    let saved = match store.commit(caller.tenant, step).await {
        Ok(items) => items.into_iter().next().unwrap_or(item),
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        Json(json!({ "item": saved, "audit": entry })),
    )
        .into_response()
}

async fn revert_item(
    State(api): State<Api>,
    Path((group, id_str)): Path<(Uuid7, String)>,
    headers: HeaderMap,
    body: Option<Json<RevertRequest>>,
) -> Response {
    let caller = match api.authorize(&headers, group, true) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    let Ok(id) = id_str.parse::<Uuid7>() else {
        return problem(StatusCode::BAD_REQUEST, "invalid recommendation ID");
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let store = api.review();
    let mut item = match store.group_item(caller.tenant, group, id).await {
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
    let orig_change = match store.change(caller.tenant, change_id).await {
        Ok(Some(c)) => c,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "applied change record not found"),
        Err(e) => return store_err(e),
    };
    let now = api.clock.now();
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
        &caller.created_by,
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
    let saved = match store.commit(caller.tenant, step).await {
        Ok(items) => items.into_iter().next().unwrap_or(item),
        Err(e) => return store_err(e),
    };
    (
        StatusCode::OK,
        Json(json!({
            "item": saved,
            "change": undo_record,
            "audit": entry,
        })),
    )
        .into_response()
}

async fn investigate_group(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<InvestigateRequest>,
) -> Response {
    let caller = match api.authorize(&headers, group, false) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    if let Some(tg) = req.target_group
        && tg != group
    {
        return problem(
            StatusCode::BAD_REQUEST,
            "body `target_group` must match route `group`",
        );
    }
    let profile = match api.review().group_profile(caller.tenant, group).await {
        Ok(p) => p.unwrap_or_default(),
        Err(e) => return store_err(e),
    };
    let mut cfg = profile.config;
    if let Some(pref_str) = req.preference.as_deref() {
        match parse_preference(pref_str) {
            Ok(p) => cfg.preference = p,
            Err(msg) => return problem(StatusCode::BAD_REQUEST, msg),
        }
    }
    let now = api.clock.now();
    let Some(seed_id) = new_uuid7(now) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "could not generate ID");
    };
    let ctx = match load_group_context(&api.db, caller.tenant, group, None, now).await {
        Ok(c) => c,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let apps_store = PgApplications::new(api.db.clone());
    let mut id_failed = false;
    let apps = match crate::apps::regroup(&apps_store, caller.tenant, &ctx.evidence, &mut || {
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
    let cat_store = crate::catalogue::store::Store::postgres(api.db.clone());
    let Ok(snapshot) = cat_store.read(caller.tenant).await else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The catalogue store failed.",
        );
    };
    let destination = Destination {
        group: Some(group),
        devices: ctx.device_count,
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
        let evaluator = ctx
            .published
            .as_ref()
            .map(|(policy, sets)| Evaluator::with_library(policy, sets))
            .transpose()
            .map_err(|e| e.to_string())?;
        let mut result = recommend_for_item(
            &ctx.evidence,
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
            &ctx.evidence,
            snapshot.state.business_weight_percent,
        );
        let prev_report = crate::analytics::prevalence(&ctx.evidence, &apps.applications, now);
        let mut guardrails_by_rec = Vec::new();
        let mut simulations = Vec::new();
        for rec in &mut result.recommendations {
            rec.prevalence = super::profile::PrevalenceHint::from_report(
                &prev_report,
                &rec.subject,
                &rec.evidence.files,
            );
            let sim = replay_proposal(
                rec,
                ctx.published.as_ref(),
                &baseline,
                &destination,
                guard::Replay {
                    events: &ctx.raw_events,
                    evidence: Some(&ctx.evidence),
                },
                &mut next,
            );
            let gs = guard::check(
                rec,
                &guard::Context {
                    evidence: &ctx.evidence,
                    current: evaluator.as_ref(),
                    destination: &destination,
                    simulation: Some(&sim),
                    catalogue: matching.for_subject(&rec.subject),
                    malicious_files: Some(&matching.malicious_files),
                    provenance: None,
                    reference_baseline: None,
                    reputation: None,
                },
                &profile.guardrails,
            );
            guardrails_by_rec.push(gs);
            simulations.push(sim);
        }
        if failed {
            return Err("could not generate ID".to_owned());
        }
        Ok(json!({
            "recommendations": result.recommendations,
            "skipped": result.skipped,
            "guardrails": guardrails_by_rec,
            "simulations": simulations,
        }))
    })
    .await;

    match computed {
        Ok(Ok(payload)) => (StatusCode::OK, Json(payload)).into_response(),
        Ok(Err(msg)) => problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "investigation failed"),
    }
}

async fn preview_bulk_group(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<BulkPreviewRequest>,
) -> Response {
    let caller = match api.authorize(&headers, group, false) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    if req.items.is_empty() {
        return problem(StatusCode::BAD_REQUEST, "items must not be empty");
    }
    let store = api.review();
    let mut items = Vec::with_capacity(req.items.len());
    for id in &req.items {
        match store.group_item(caller.tenant, group, *id).await {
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
    let now = api.clock.now();
    let Some(seed_id) = new_uuid7(now) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "could not generate ID");
    };
    let ctx = match load_group_context(&api.db, caller.tenant, group, None, now).await {
        Ok(c) => c,
        Err(msg) => return problem(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let computed = tokio::task::spawn_blocking(move || {
        let mut failed = false;
        let mut next = || {
            new_uuid7(now).unwrap_or_else(|| {
                failed = true;
                seed_id
            })
        };
        let item_refs: Vec<&Item> = items.iter().collect();
        let preview = if let Some((policy, sets)) = &ctx.published {
            review::preview_bulk(
                policy,
                sets,
                &item_refs,
                &ctx.raw_events,
                Some(&ctx.evidence),
                &mut next,
            )?
        } else {
            let baseline = empty_baseline_policy()?;
            review::preview_bulk(
                &baseline,
                &palisade_policy::scope::NoLibrary,
                &item_refs,
                &ctx.raw_events,
                Some(&ctx.evidence),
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
        Ok(Ok(preview)) => (StatusCode::OK, Json(json!({ "preview": preview }))).into_response(),
        Ok(Err(msg)) => problem(StatusCode::CONFLICT, msg),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "bulk preview failed"),
    }
}

async fn bulk_act_group(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<BulkActRequest>,
) -> Response {
    let caller = match api.authorize(&headers, group, true) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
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
    let store = api.review();
    let settings = match store.group_profile(caller.tenant, group).await {
        Ok(p) => p.unwrap_or_default().guardrails,
        Err(e) => return store_err(e),
    };
    let now = api.clock.now();
    let mut results: Vec<Value> = Vec::with_capacity(req.items.len());
    for id in req.items {
        let mut item = match store.group_item(caller.tenant, group, id).await {
            Ok(Some(it)) => it,
            Ok(None) => {
                results.push(json!({ "id": id, "ok": false, "error": "recommendation not found" }));
                continue;
            }
            Err(e) => {
                results.push(json!({ "id": id, "ok": false, "error": e.to_string() }));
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
                &caller.created_by,
                now,
            ) {
                Ok(e) => entries.push(e),
                Err(e) => {
                    results.push(json!({ "id": id, "ok": false, "error": e.to_string() }));
                    continue;
                }
            }
        }
        let entry = match review::act_with_settings(
            &mut item,
            action.clone(),
            &caller.created_by,
            req.reason.as_deref(),
            now,
            &settings,
        ) {
            Ok(e) => e,
            Err(e) => {
                results.push(json!({ "id": id, "ok": false, "error": e.to_string() }));
                continue;
            }
        };
        entries.push(entry);
        let step = Step {
            max_per_day: None,
            changes: Vec::new(),
            items: vec![item.clone()],
            entries,
        };
        match store.commit(caller.tenant, step).await {
            Ok(saved) => {
                let updated = saved.into_iter().next().unwrap_or(item);
                results.push(json!({ "id": id, "ok": true, "item": updated }));
            }
            Err(e) => {
                results.push(json!({ "id": id, "ok": false, "error": e.to_string() }));
            }
        }
    }
    (StatusCode::OK, Json(json!({ "results": results }))).into_response()
}

async fn get_profile(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.authorize(&headers, group, false) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    match api.review().group_profile(caller.tenant, group).await {
        Ok(Some(profile)) => (
            StatusCode::OK,
            Json(json!({ "group": group, "saved": true, "profile": profile })),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::OK,
            Json(json!({ "group": group, "saved": false, "profile": GroupProfile::default() })),
        )
            .into_response(),
        Err(e) => store_err(e),
    }
}

async fn put_profile(
    State(api): State<Api>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(profile): Json<GroupProfile>,
) -> Response {
    let caller = match api.authorize(&headers, group, true) {
        Ok(c) => c,
        Err(status) => return status.into_response(),
    };
    if let Err(msg) = profile.check() {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }
    if let Err(e) = api
        .review()
        .save_group_profile(caller.tenant, group, profile.clone())
        .await
    {
        return store_err(e);
    }
    (
        StatusCode::OK,
        Json(json!({ "group": group, "saved": true, "profile": profile })),
    )
        .into_response()
}

/// Background scheduler for Postgres group recommendation profiles (#74, #75).
pub(crate) struct Worker {
    pub(crate) db: Database,
    pub(crate) clock: Arc<dyn Clock + Send + Sync>,
}

impl Worker {
    /// Periodically checks every configured tenant's saved recommendation
    /// profiles and executes incremental runs when due.
    pub(crate) async fn run(self, tenants: &[TenantId]) {
        let mut timer = tokio::time::interval(Duration::from_secs(60));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            for &tenant in tenants {
                if let Err(e) = self.tick_tenant(tenant).await {
                    tracing::error!(tenant = %tenant.0, error = %e, "scheduled recommendation tick failed");
                }
            }
        }
    }

    async fn tick_tenant(&self, tenant: TenantId) -> Result<(), DbError> {
        let mut tx = self.db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?;
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT k
             FROM palisade.tenant,
                  jsonb_object_keys(
                      CASE
                          WHEN jsonb_typeof(settings->'recommend_groups') = 'object'
                          THEN settings->'recommend_groups'
                          ELSE '{}'::jsonb
                      END
                  ) AS k
             WHERE id = $1 AND status = 'active'
             ORDER BY k",
        )
        .bind(uuid(tenant.0))
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        for raw_key in keys {
            let Ok(group) = raw_key.parse::<Uuid7>() else {
                continue;
            };
            if let Err(e) = self.run_scheduled_if_due(tenant, group).await {
                tracing::error!(tenant = %tenant.0, %group, error = %e, "scheduled recommendation run failed");
            }
        }
        Ok(())
    }

    /// Runs an incremental recommendation pass for `(tenant, group)` when its
    /// saved [`GroupProfile::schedule`] is due at the current clock time.
    pub(crate) async fn run_scheduled_if_due(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> Result<Option<ScheduledRunOutcome>, String> {
        let store = PgReview::new(self.db.clone());
        let now = self.clock.now();
        let Some(mut profile) = store
            .group_profile(tenant, group)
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
        let (step, _conflict, generated, skipped, hidden) = execute_group_run(
            &self.db,
            GroupRunRequest {
                tenant,
                group,
                run_id,
                now,
                cfg: profile.config.clone(),
                settings: profile.guardrails.clone(),
                since,
            },
        )
        .await?;
        let stored_items = if step.items.is_empty() {
            Vec::new()
        } else {
            store
                .commit(tenant, step)
                .await
                .map_err(|e| e.to_string())?
        };
        let mut auto_applied = 0usize;
        if profile.auto_apply.mode == review::Mode::AutoApply {
            let mut pending: Vec<Item> = store
                .items(tenant, &[Status::Proposed, Status::Held])
                .await
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|it| it.destination.group == Some(group))
                .collect();
            let since_day = Timestamp::from_unix_micros(now.unix_micros() - 86_400_000_000)
                .unwrap_or(Timestamp::MIN);
            let applied_today = store
                .auto_applied_since(tenant, since_day)
                .await
                .map_err(|e| e.to_string())?;
            let mut tx = self
                .db
                .tenant_snapshot(&TenantScope::one(uuid(tenant.0)))
                .await
                .map_err(|e| e.to_string())?;
            let published_raw = PgEnrolStore::published_in(&mut tx, tenant, group)
                .await
                .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            let policy_doc = match published_raw {
                Some(p) => decode_published(&p)?.0.document().clone(),
                None => empty_baseline_policy()?.document().clone(),
            };
            let mut id_failed = false;
            let mut next = || {
                new_uuid7(now).unwrap_or_else(|| {
                    id_failed = true;
                    run_id
                })
            };
            if let Ok(Some((selection, auto_step))) = review::auto_apply(
                &policy_doc,
                &mut pending,
                &profile.auto_apply,
                applied_today,
                now,
                &mut next,
            ) && !id_failed
            {
                auto_applied = selection.chosen.len();
                store
                    .commit(tenant, auto_step)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        profile.last_scheduled_run_at = Some(now);
        store
            .save_group_profile(tenant, group, profile)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Some(ScheduledRunOutcome {
            run_id,
            group,
            generated,
            skipped,
            hidden,
            stored: stored_items.len(),
            auto_applied,
        }))
    }
}
