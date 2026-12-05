//! Authenticated decision replay and immutable group readiness observations (#71).
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use palisade_policy::bundle::PolicyBundle;
use palisade_policy::trace::simulate::Simulator;
use palisade_proto::events::{Event, HostId, TenantId, Timestamp, Uuid7};
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::{DeviceStore, EnrolService, PgEnrolStore, verified_group};
use crate::{
    db::TenantScope,
    lookback::{
        NotReady, ReadinessParams,
        policy_test::{
            MAX_TEST_ITEMS, SimulatedEventRecord, TestInputKind, TestItem, evaluate_items,
            project_event,
        },
        postgres::DecisionWindow,
        replay,
        routes::{
            PolicyTestBody, SimulatedFilter, build_static_test_items, decode_published,
            filter_report_items, membership_hash, new_id, parse_policy_document, parse_simulated,
        },
        store::{MAX_LIST as MAX_REPORTS_LIST, PgReports, ReportStore as _, StoredReport},
    },
    problem::Problem,
    token::{TokenStore, VerifiedToken},
};

fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "group evidence unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

pub(super) async fn collect(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), Problem> {
    let now = svc.clock.now();
    let save = method == Method::POST;
    let permission = if save { "write" } else { "read" };
    let tenant = authorized_tenant(
        tokens.as_ref(),
        &headers,
        group,
        now,
        "readiness",
        permission,
    )?;
    let promotion = save && query.as_deref() == Some("purpose=enforce");
    let current = promotion || query.as_deref().is_none_or(str::is_empty);
    if !body.is_empty() || (save && !current) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("saved reports accept only an empty body and optional purpose=enforce"));
    }
    let now_secs = now.unix_micros().div_euclid(1_000_000);
    let until = match query.as_deref() {
        Some(q) if !current => q
            .strip_prefix("until=")
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| {
                Problem::for_status(StatusCode::BAD_REQUEST)
                    .with_detail("expected until as Unix seconds")
            })?,
        _ => now_secs,
    };
    if until > now_secs {
        return Err(
            Problem::for_status(StatusCode::BAD_REQUEST).with_detail("window ends in the future")
        );
    }
    let (mut window, published, bundle) = signed_window(
        &svc,
        tenant,
        group,
        until,
        now,
        ReadinessParams {
            max_unresolved_triage_items: current.then_some(0),
            ..ReadinessParams::default()
        },
        save,
    )
    .await?;
    if promotion {
        window.use_group_gate().await.map_err(unavailable)?;
    }
    let active_devices = window.members().len();
    let devices_with_inventory = window.devices_with_inventory().await.map_err(unavailable)?;
    let live = if !current {
        Err("historical_inbox_snapshot")
    } else {
        window
            .current_evidence(&bundle, now, devices_with_inventory)
            .await
            .map_err(unavailable)?
            .map(|(live, _)| live)
    };
    let members_hash = membership_hash(window.members());
    let counts = live.as_ref().ok().map(|e| {
        window
            .members()
            .iter()
            .map(|id| (*id, e.unresolved.get(id).copied().unwrap_or(0)))
            .collect::<std::collections::BTreeMap<_, _>>()
    });
    let mut report = window
        .analyse(bundle, live.as_ref().ok())
        .await
        .map_err(unavailable)?;
    if current && live.is_err() {
        for device in &mut report.devices {
            device.ready = false;
            if !device.reasons.contains(&NotReady::InsufficientData) {
                device.reasons.push(NotReady::InsufficientData);
            }
        }
        report.devices_ready = 0;
        report.devices_insufficient_data = active_devices as u64;
        report.ready_share = 0.0;
    }
    let status = if live.is_err() || report.devices_insufficient_data > 0 {
        "insufficient_data"
    } else if report.all_ready() {
        "ready"
    } else {
        "not_ready"
    };
    let inventory = json!({"active_devices":active_devices,"devices_with_completed_inventory":devices_with_inventory});
    let missing: Vec<_> = live.as_ref().err().copied().into_iter().collect();
    let mark_unknown = |replay: &mut Value| {
        if live.is_err()
            && let Some(devices) = replay["devices"].as_array_mut()
        {
            for device in devices {
                device["unresolved_triage_items"] = Value::Null;
            }
        }
    };
    if save {
        let id = new_id(now_secs).ok_or_else(|| unavailable("no fresh report ID"))?;
        let mut stored =
            StoredReport::new(id, Some(group), now_secs, &report).map_err(unavailable)?;
        let replay = &mut stored.report;
        mark_unknown(replay);
        replay["publication_base_hash"] = json!(published.bundle_hash);
        // A newer incomplete observation supersedes earlier evidence. Only a complete
        // projection carries the live provenance and membership required by publication.
        if live.is_ok() {
            replay["publication_members_hash"] = json!(members_hash);
            replay["inbox_coverage_source"] = json!("live_group");
        }
        replay["readiness_status"] = json!(status);
        replay["missing_evidence"] = json!(missing);
        replay["current_inventory"] = inventory;
        replay["unresolved_triage_by_device"] = json!(counts);
        window
            .finish(Some(&mut stored))
            .await
            .map_err(unavailable)?;
        return Ok((
            StatusCode::CREATED,
            Json(serde_json::to_value(stored).map_err(unavailable)?),
        ));
    }
    window.finish(None).await.map_err(unavailable)?;
    let mut replay = serde_json::to_value(report).map_err(unavailable)?;
    mark_unknown(&mut replay);
    Ok((
        StatusCode::OK,
        Json(json!({
            "group_id":group, "policy_hash":published.bundle_hash, "decision_replay":replay,
            "current_inventory":inventory, "unresolved_triage_by_device":counts,
            "readiness_status":status, "missing_evidence":missing
        })),
    ))
}

pub(super) fn authorized_tenant(
    tokens: &dyn TokenStore,
    headers: &HeaderMap,
    group: Uuid7,
    now: Timestamp,
    resource: &str,
    permission: &str,
) -> Result<TenantId, Problem> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(auth, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    if !caller.has_scope(&format!("{resource}:tenant_{permission}"))
        && !caller.has_scope(&format!("{resource}:group_{permission}:{group}"))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    Ok(caller.tenant)
}

async fn signed_window(
    svc: &EnrolService,
    tenant: TenantId,
    group: Uuid7,
    until: i64,
    now: Timestamp,
    params: ReadinessParams,
    save: bool,
) -> Result<(DecisionWindow, super::Published, PolicyBundle), Problem> {
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let mut window = DecisionWindow::for_request(&pg.db, tenant, group, until, params, save)
        .await
        .map_err(unavailable)?;
    let published = window
        .published()
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            Problem::for_status(StatusCode::NOT_FOUND).with_detail("no published group policy")
        })?;
    let bundle = verified_group(&svc.authority, &published, tenant, group, now)?;
    Ok((window, published, bundle))
}

/// Read the last committed group inbox without recomputing policy coverage.
pub(super) async fn list_inbox(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    use crate::inbox::{
        Filters,
        store::{MAX_LIST, PgInbox},
    };

    let tenant = authorized_tenant(
        tokens.as_ref(),
        &headers,
        group,
        svc.clock.now(),
        "inbox",
        "read",
    )?;
    let filters = Filters::parse(query.as_deref())
        .map_err(|e| Problem::for_status(StatusCode::BAD_REQUEST).with_detail(e))?;
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let items = PgInbox::new(pg.db.clone())
        .group_items(tenant, group)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    if items.len() > MAX_LIST {
        return Err(
            Problem::for_status(StatusCode::CONFLICT).with_detail(format!(
                "group inbox exceeds the {MAX_LIST}-item listing limit"
            )),
        );
    }
    Ok(Json(filters.response(items)))
}

/// Materialise current rule-based triage using the same snapshot as group readiness.
pub(super) async fn refresh_inbox(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, Problem> {
    use crate::inbox::{
        Action,
        store::{PgInbox, StoreError},
    };
    let now = svc.clock.now();
    let tenant = authorized_tenant(tokens.as_ref(), &headers, group, now, "inbox", "write")?;
    if !body.is_empty() || query.as_deref().is_some_and(|q| !q.is_empty()) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("refresh accepts an empty body and no query parameters"));
    }
    let (mut window, _, bundle) = signed_window(
        &svc,
        tenant,
        group,
        now.unix_micros().div_euclid(1_000_000),
        now,
        ReadinessParams::default(),
        true,
    )
    .await?;
    super::publication::require_current(&bundle, now)?;
    let complete = window.devices_with_inventory().await.map_err(unavailable)?;
    let (live, changes) = window
        .current_evidence(&bundle, now, complete)
        .await
        .map_err(unavailable)?
        .map_err(|reason| Problem::for_status(StatusCode::CONFLICT).with_detail(reason))?;
    let opened = changes
        .entries
        .iter()
        .filter(|e| matches!(e.action, Action::Opened))
        .count();
    let resolved = changes
        .entries
        .iter()
        .filter(|e| matches!(e.action, Action::Resolved { .. }))
        .count();
    PgInbox::commit_in(&mut window.tx, tenant, changes.items, changes.entries)
        .await
        .map_err(|e| match e {
            StoreError::Stale(_) => Problem::for_status(StatusCode::CONFLICT)
                .with_detail("triage changed; retry refresh"),
            e => unavailable(e),
        })?;
    window.finish(None).await.map_err(unavailable)?;
    Ok(Json(
        json!({"coverage":live.coverage, "opened":opened, "resolved":resolved}),
    ))
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn verify_caller(
    tokens: &dyn TokenStore,
    headers: &HeaderMap,
    now: Timestamp,
) -> Result<VerifiedToken, Problem> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    tokens
        .verify_authorization_header(auth, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))
}

fn has_any_readiness_read(caller: &VerifiedToken) -> bool {
    caller.has_scope("readiness:tenant_read")
        || caller
            .scopes
            .iter()
            .any(|s| s.starts_with("readiness:group_read:"))
}

fn can_read_report(caller: &VerifiedToken, report: &StoredReport) -> bool {
    caller.has_scope("readiness:tenant_read")
        || report
            .group
            .is_some_and(|g| caller.has_scope(&format!("readiness:group_read:{g}")))
}

async fn load_authorized_report(
    svc: &EnrolService,
    tokens: &dyn TokenStore,
    headers: &HeaderMap,
    id: &str,
) -> Result<StoredReport, Problem> {
    let caller = verify_caller(tokens, headers, svc.clock.now())?;
    if !has_any_readiness_read(&caller) {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let id: Uuid7 = id.parse().map_err(|_| {
        Problem::for_status(StatusCode::BAD_REQUEST).with_detail("the ID is not a UUIDv7")
    })?;
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let report = PgReports::new(pg.db.clone())
        .get(caller.tenant, id)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    if !can_read_report(&caller, &report) {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    Ok(report)
}

/// Lists stored readiness reports for one group, newest first (#71).
pub(super) async fn list_reports(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let tenant = authorized_tenant(
        tokens.as_ref(),
        &headers,
        group,
        svc.clock.now(),
        "readiness",
        "read",
    )?;
    let mut limit = MAX_REPORTS_LIST;
    if let Some(raw) = query.as_deref()
        && !raw.is_empty()
    {
        for (k, v) in form_urlencoded::parse(raw.as_bytes()) {
            if k == "limit" {
                match v.parse::<usize>() {
                    Ok(n) if (1..=MAX_REPORTS_LIST).contains(&n) => limit = n,
                    _ => {
                        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
                            .with_detail(format!("`limit` must be 1 to {MAX_REPORTS_LIST}")));
                    }
                }
            } else {
                return Err(Problem::for_status(StatusCode::BAD_REQUEST)
                    .with_detail(format!("unknown query parameter `{k}`")));
            }
        }
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let reports = PgReports::new(pg.db.clone())
        .list(tenant, Some(group), limit)
        .await
        .map_err(unavailable)?;
    Ok(Json(json!({ "reports": reports })))
}

/// Returns one stored readiness report by ID (#71).
pub(super) async fn get_report(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<StoredReport>, Problem> {
    let report = load_authorized_report(&svc, tokens.as_ref(), &headers, &id).await?;
    Ok(Json(report))
}

/// Returns a stored readiness report's top items filtered by `simulated=true|false|any` (#71).
pub(super) async fn report_items(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let mut filter = SimulatedFilter::Any;
    if let Some(raw) = query.as_deref()
        && !raw.is_empty()
    {
        for (k, v) in form_urlencoded::parse(raw.as_bytes()) {
            if k == "simulated" {
                filter = parse_simulated(&v).ok_or_else(|| {
                    Problem::for_status(StatusCode::BAD_REQUEST)
                        .with_detail("`simulated` is `true`, `false` or `any`")
                })?;
            } else {
                return Err(Problem::for_status(StatusCode::BAD_REQUEST)
                    .with_detail("`simulated` is `true`, `false` or `any`"));
            }
        }
    }
    let report = load_authorized_report(&svc, tokens.as_ref(), &headers, &id).await?;
    let items = filter_report_items(&report, filter);
    Ok(Json(json!({ "items": items })))
}

/// Exports one stored readiness report as RFC 4180 CSV (#71).
pub(super) async fn export_report_csv(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let report = match load_authorized_report(&svc, tokens.as_ref(), &headers, &id).await {
        Ok(r) => r,
        Err(p) => return p.into_response(),
    };
    let Some(csv) = report.to_csv() else {
        return Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR)
            .with_detail("invalid stored readiness report")
            .into_response();
    };
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"readiness-{}.csv\"", report.id),
            ),
        ],
        csv,
    )
        .into_response()
}

const DEFAULT_EVENTS_LIMIT: usize = 200;
const MAX_EVENTS_LIMIT: usize = 1_000;
const MAX_EVENTS_SCAN: i64 = 10_000;

/// Queries recorded group events from Postgres with `simulated=true|false|any` filtering (#71).
pub(super) async fn query_group_events(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let tenant = authorized_tenant(
        tokens.as_ref(),
        &headers,
        group,
        svc.clock.now(),
        "readiness",
        "read",
    )?;
    let mut filter = SimulatedFilter::Any;
    let mut device: Option<HostId> = None;
    let mut limit = DEFAULT_EVENTS_LIMIT;
    if let Some(raw) = query.as_deref()
        && !raw.is_empty()
    {
        for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
            match key.as_ref() {
                "simulated" => {
                    filter = parse_simulated(&value).ok_or_else(|| {
                        Problem::for_status(StatusCode::BAD_REQUEST)
                            .with_detail("`simulated` is `true`, `false` or `any`")
                    })?;
                }
                "device" => {
                    let id: Uuid7 = value.parse().map_err(|_| {
                        Problem::for_status(StatusCode::BAD_REQUEST)
                            .with_detail("`device` must be a UUIDv7")
                    })?;
                    device = Some(HostId(id));
                }
                "limit" => match value.parse::<usize>() {
                    Ok(n) if (1..=MAX_EVENTS_LIMIT).contains(&n) => limit = n,
                    _ => {
                        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
                            .with_detail(format!("`limit` must be 1 to {MAX_EVENTS_LIMIT}")));
                    }
                },
                other => {
                    return Err(Problem::for_status(StatusCode::BAD_REQUEST)
                        .with_detail(format!("unknown query parameter `{other}`")));
                }
            }
        }
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let mut tx = pg
        .db
        .tenant_snapshot(&TenantScope::one(uuid(tenant.0)))
        .await
        .map_err(unavailable)?;
    let published = PgEnrolStore::published_in(&mut tx, tenant, group)
        .await
        .map_err(unavailable)?;
    let envelopes: Vec<String> = if let Some(dev) = device {
        sqlx::query_scalar(
            "SELECT envelope FROM palisade.agent_event
             WHERE tenant_id = $1 AND group_id = $2 AND device_id = $3
             ORDER BY event_micros DESC, seq DESC
             LIMIT $4",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .bind(uuid(dev.0))
        .bind(MAX_EVENTS_SCAN)
        .fetch_all(tx.conn())
        .await
        .map_err(unavailable)?
    } else {
        sqlx::query_scalar(
            "SELECT envelope FROM palisade.agent_event
             WHERE tenant_id = $1 AND group_id = $2
             ORDER BY event_micros DESC, seq DESC
             LIMIT $3",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .bind(MAX_EVENTS_SCAN)
        .fetch_all(tx.conn())
        .await
        .map_err(unavailable)?
    };
    tx.commit().await.map_err(unavailable)?;

    let published_policy = published
        .as_ref()
        .map(decode_published)
        .transpose()
        .map_err(unavailable)?;

    let events =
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
            let mut records = Vec::new();
            for raw in envelopes {
                let Ok(event) = Event::from_json(&raw) else {
                    continue;
                };
                let record = project_event(&event, ctx);
                let keep = match filter {
                    SimulatedFilter::Any => true,
                    SimulatedFilter::OnlySimulated => record.simulated,
                    SimulatedFilter::OnlyReal => !record.simulated,
                };
                if keep {
                    records.push(record);
                    if records.len() >= limit {
                        break;
                    }
                }
            }
            Ok(records)
        })
        .await
        .map_err(|e| unavailable(format!("event query task failed: {e}")))?
        .map_err(unavailable)?;

    Ok(Json(json!({ "events": events })))
}

/// Evaluates selected event IDs, inline events, file hashes, or paths against
/// the group's published policy or an inline draft policy (#71).
pub(super) async fn test_group_policy(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, Problem> {
    let tenant = authorized_tenant(
        tokens.as_ref(),
        &headers,
        group,
        svc.clock.now(),
        "readiness",
        "read",
    )?;
    let body: PolicyTestBody = serde_json::from_slice(&body).map_err(|e| {
        Problem::for_status(StatusCode::BAD_REQUEST).with_detail(format!("bad body: {e}"))
    })?;
    if let Some(body_group) = body.group
        && body_group != group
    {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("body `group` must match the route group"));
    }
    let total_requested =
        body.event_ids.len() + body.events.len() + body.hashes.len() + body.paths.len();
    if total_requested == 0 {
        return Err(Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY)
            .with_detail("supply at least one event_id, event, hash, or path to test"));
    }
    if total_requested > MAX_TEST_ITEMS {
        return Err(
            Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY).with_detail(format!(
                "{total_requested} items exceeds the maximum of {MAX_TEST_ITEMS}"
            )),
        );
    }

    let static_items = build_static_test_items(&body)
        .map_err(|(status, detail)| Problem::for_status(status).with_detail(detail))?;
    let candidate = body
        .candidate
        .as_ref()
        .map(|v| parse_policy_document(v, "candidate"))
        .transpose()
        .map_err(|(status, detail)| Problem::for_status(status).with_detail(detail))?;

    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let mut tx = pg
        .db
        .tenant_snapshot(&TenantScope::one(uuid(tenant.0)))
        .await
        .map_err(unavailable)?;

    let (policy, sets) = match &body.policy {
        Some(v) => {
            let doc = parse_policy_document(v, "policy")
                .map_err(|(status, detail)| Problem::for_status(status).with_detail(detail))?;
            let validated = doc.validate().map_err(|errors| {
                Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY)
                    .with_detail(format!("`policy` is not valid: {} errors", errors.len()))
            })?;
            if let Some(expected) = body.policy_version
                && validated.document().policy.revision != expected
            {
                return Err(
                    Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY).with_detail(format!(
                        "`policy_version` ({expected}) does not match draft policy revision ({})",
                        validated.document().policy.revision
                    )),
                );
            }
            (validated, None)
        }
        None => {
            let published = PgEnrolStore::published_in(&mut tx, tenant, group)
                .await
                .map_err(unavailable)?
                .ok_or_else(|| {
                    Problem::for_status(StatusCode::CONFLICT)
                        .with_detail("no policy is published for the group; send one as `policy`")
                })?;
            let (validated, sets) = decode_published(&published)
                .map_err(|e| Problem::for_status(StatusCode::CONFLICT).with_detail(e))?;
            if let Some(expected) = body.policy_version
                && validated.document().policy.revision != expected
            {
                return Err(
                    Problem::for_status(StatusCode::CONFLICT).with_detail(format!(
                        "published policy revision is {}, not requested policy_version {expected}",
                        validated.document().policy.revision
                    )),
                );
            }
            (validated, Some(sets))
        }
    };

    let mut fetched_events = BTreeMap::new();
    if !body.event_ids.is_empty() {
        let wanted: Vec<String> = body
            .event_ids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| id.to_string())
            .collect();
        let envelopes: Vec<String> = sqlx::query_scalar(
            "SELECT envelope FROM palisade.agent_event
             WHERE tenant_id = $1 AND group_id = $2
               AND (envelope::jsonb->>'event_id') = ANY($3)",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .bind(&wanted)
        .fetch_all(tx.conn())
        .await
        .map_err(unavailable)?;
        for raw in envelopes {
            if let Ok(ev) = Event::from_json(&raw) {
                fetched_events.entry(ev.event_id).or_insert(ev);
            }
        }
    }
    tx.commit().await.map_err(unavailable)?;

    let requested_ids = body.event_ids;
    let response = tokio::task::spawn_blocking(move || {
        let mut items = Vec::with_capacity(total_requested);
        for id in &requested_ids {
            let Some(ev) = fetched_events.get(id) else {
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
        items.extend(static_items);
        evaluate_items(
            &policy,
            sets.as_ref().map(|b| b as _),
            candidate.as_ref(),
            &items,
        )
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))
    })
    .await
    .map_err(|e| unavailable(format!("policy test task failed: {e}")))?
    .map_err(|(status, detail)| Problem::for_status(status).with_detail(detail))?;

    Ok(Json(serde_json::to_value(response).map_err(unavailable)?))
}

/// Returns one stored inbox item, its audit history, and linked review items (#79).
pub(super) async fn get_inbox_item(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path((group, id_str)): Path<(Uuid7, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    use crate::inbox::store::{InboxStore as _, PgInbox};
    use crate::recommend::review::store::PgReview;

    let tenant = authorized_tenant(
        tokens.as_ref(),
        &headers,
        group,
        svc.clock.now(),
        "inbox",
        "read",
    )?;
    let id: Uuid7 = id_str.parse().map_err(|_| {
        Problem::for_status(StatusCode::BAD_REQUEST).with_detail("the ID is not a UUIDv7")
    })?;
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let inbox = PgInbox::new(pg.db.clone());
    let item = inbox
        .item(tenant, id)
        .await
        .map_err(unavailable)?
        .filter(|i| i.group == Some(group))
        .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    let history = inbox.history(tenant, id).await.map_err(unavailable)?;
    let review_store = PgReview::new(pg.db.clone());
    let mut linked = Vec::new();
    if let Some(crate::inbox::Decision::Approve { review_items }) = &item.decision {
        for &rid in review_items {
            if let Some(r) = review_store
                .group_item(tenant, group, rid)
                .await
                .map_err(unavailable)?
            {
                linked.push(r);
            }
        }
    }
    Ok(Json(json!({
        "item": item,
        "history": history,
        "review_items": linked,
    })))
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ProdInboxAction {
    Approve {
        #[serde(default)]
        review_items: Vec<Uuid7>,
    },
    Deny,
    OpenTicket {},
    #[serde(untagged)]
    Triage(crate::inbox::Triage),
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProdInboxActionsBody {
    items: Vec<Uuid7>,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    reason: Option<String>,
    action: ProdInboxAction,
}

/// Applies one triage action (including `add_to_application`, `start_learning_window`,
/// `ignore`, `snooze`, `assign`, `reopen`, `open_ticket`, `deny`, `approve`) to one
/// or more stored Postgres inbox items (#79).
pub(super) async fn act_inbox(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, Problem> {
    use crate::inbox::routes::MAX_BULK;
    use crate::inbox::store::{InboxStore as _, PgInbox, StoreError};
    use crate::recommend::review::store::{PgReview, ReviewStore as _};

    let now = svc.clock.now();
    let caller = verify_caller(tokens.as_ref(), &headers, now)?;
    if !caller.has_scope("inbox:tenant_write")
        && !caller.has_scope(&format!("inbox:group_write:{group}"))
        && !caller.has_scope("inbox:write")
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let tenant = caller.tenant;
    let mut req: ProdInboxActionsBody = serde_json::from_slice(&body).map_err(|e| {
        Problem::for_status(StatusCode::BAD_REQUEST).with_detail(format!("bad body: {e}"))
    })?;
    if !req.actor.is_empty() && req.actor != caller.created_by {
        return Err(Problem::for_status(StatusCode::FORBIDDEN)
            .with_detail("the action actor must match the authenticated caller"));
    }
    req.actor = caller.created_by;
    if req.items.is_empty() || req.items.len() > MAX_BULK {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail(format!("`items` lists 1 to {MAX_BULK} items")));
    }
    if req.items.iter().collect::<BTreeSet<_>>().len() != req.items.len() {
        return Err(
            Problem::for_status(StatusCode::BAD_REQUEST).with_detail("duplicate inbox item")
        );
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let inbox = PgInbox::new(pg.db.clone());
    let mut loaded = Vec::with_capacity(req.items.len());
    for id in &req.items {
        let item = inbox
            .item(tenant, *id)
            .await
            .map_err(unavailable)?
            .filter(|i| i.group == Some(group))
            .ok_or_else(|| {
                Problem::for_status(StatusCode::NOT_FOUND)
                    .with_detail(format!("no inbox item {id}"))
            })?;
        loaded.push(item);
    }

    let mut facts_map = BTreeMap::new();
    if matches!(req.action, ProdInboxAction::Deny) {
        let mut window = DecisionWindow::open(
            &pg.db,
            tenant,
            group,
            now.unix_micros().div_euclid(1_000_000),
            ReadinessParams::default(),
        )
        .await
        .map_err(unavailable)?;
        let mut ev = crate::apps::Evidence::default();
        for item in &loaded {
            for &hash in &item.files {
                ev.files.entry(hash).or_default();
            }
        }
        let _ = window
            .resolve_identities(&mut ev)
            .await
            .map_err(unavailable)?;
        window.finish(None).await.map_err(unavailable)?;
        facts_map = ev.files;
    }

    let linked_reviews = match &req.action {
        ProdInboxAction::Approve { review_items } => {
            let review_store = PgReview::new(pg.db.clone());
            let mut out = Vec::new();
            if review_items.is_empty() {
                for r in review_store.items(tenant, &[]).await.map_err(unavailable)? {
                    if r.destination.group == Some(group) {
                        out.push(r);
                    }
                }
            } else {
                for &rid in review_items {
                    if let Some(r) = review_store
                        .group_item(tenant, group, rid)
                        .await
                        .map_err(unavailable)?
                    {
                        out.push(r);
                    }
                }
            }
            out
        }
        _ => Vec::new(),
    };

    let mut ids = crate::inbox::routes::Ids::new(now);
    let mut results = Vec::with_capacity(loaded.len());
    for mut item in loaded {
        let id = item.id;
        let audit_res = match &req.action {
            ProdInboxAction::Triage(triage) => crate::inbox::act(
                &mut item,
                triage.clone(),
                &req.actor,
                req.reason.as_deref(),
                now,
            )
            .map(Some),
            ProdInboxAction::Approve { .. } => crate::inbox::approve(
                &mut item,
                &linked_reviews,
                &req.actor,
                req.reason.as_deref(),
                now,
            )
            .map(Some),
            ProdInboxAction::Deny => crate::inbox::deny(
                &mut item,
                &facts_map,
                &req.actor,
                req.reason.as_deref(),
                now,
                &mut || ids.next(),
            )
            .map(Some),
            ProdInboxAction::OpenTicket {} => {
                if item.ticket_request.is_some() {
                    Ok(None)
                } else {
                    item.ticket_request = Some(crate::inbox::TicketRequest {
                        requested_by: req.actor.clone(),
                        requested_at: now,
                        reason: req.reason.clone(),
                        delivery: crate::inbox::TicketDelivery::Unavailable,
                    });
                    Ok(Some(crate::inbox::AuditEntry {
                        item: item.id,
                        key: item.key.clone(),
                        at: now,
                        actor: req.actor.clone(),
                        action: crate::inbox::Action::TicketRequested,
                        reason: req.reason.clone(),
                        from: Some(item.status),
                        to: item.status,
                    }))
                }
            }
        };
        if ids.failed {
            return Err(Problem::for_status(StatusCode::INTERNAL_SERVER_ERROR)
                .with_detail("no fresh ID could be made"));
        }
        match audit_res {
            Ok(Some(entry)) => match inbox.commit(tenant, vec![item], vec![entry]).await {
                Ok(mut saved) => {
                    let updated = saved.pop();
                    results.push(json!({ "id": id, "ok": true, "item": updated }));
                }
                Err(StoreError::Stale(_)) => {
                    results
                        .push(json!({ "id": id, "ok": false, "error": "stale inbox item; retry" }));
                }
                Err(e) => return Err(unavailable(e)),
            },
            Ok(None) => {
                results.push(json!({ "id": id, "ok": true, "item": item }));
            }
            Err(e) => {
                results.push(json!({ "id": id, "ok": false, "error": e.to_string() }));
            }
        }
    }
    Ok(Json(json!({ "results": results })))
}

/// Computes live group policy coverage from Postgres inventory and published policy (#79).
pub(super) async fn group_inbox_coverage(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let now = svc.clock.now();
    let tenant = authorized_tenant(tokens.as_ref(), &headers, group, now, "inbox", "read")?;
    let (mut window, _, bundle) = signed_window(
        &svc,
        tenant,
        group,
        now.unix_micros().div_euclid(1_000_000),
        now,
        ReadinessParams::default(),
        false,
    )
    .await?;
    let complete = window.devices_with_inventory().await.map_err(unavailable)?;
    let (live, _) = window
        .current_evidence(&bundle, now, complete)
        .await
        .map_err(unavailable)?
        .map_err(|reason| Problem::for_status(StatusCode::CONFLICT).with_detail(reason))?;
    window.finish(None).await.map_err(unavailable)?;
    Ok(Json(json!({ "coverage": live.coverage })))
}

fn parse_trend_days(query: Option<&str>) -> Result<i64, Problem> {
    let mut days = 90i64;
    if let Some(raw) = query
        && !raw.is_empty()
    {
        for (k, v) in form_urlencoded::parse(raw.as_bytes()) {
            if k == "days" {
                match v.parse::<i64>() {
                    Ok(n) if (1..=365).contains(&n) => days = n,
                    _ => {
                        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
                            .with_detail("`days` must be between 1 and 365"));
                    }
                }
            } else {
                return Err(Problem::for_status(StatusCode::BAD_REQUEST)
                    .with_detail(format!("unknown query parameter `{k}`")));
            }
        }
    }
    Ok(days)
}

/// Returns historical coverage trend points for one group from `PgReports` (#79).
pub(super) async fn group_inbox_trend(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let now = svc.clock.now();
    let tenant = authorized_tenant(tokens.as_ref(), &headers, group, now, "inbox", "read")?;
    let days = parse_trend_days(query.as_deref())?;
    let until = now.unix_micros().div_euclid(1_000_000);
    let from = until.saturating_sub(days.saturating_mul(86_400));
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let points = PgReports::new(pg.db.clone())
        .coverage_observations(tenant, Some(group), (from, until))
        .await
        .map_err(unavailable)?;
    Ok(Json(json!({ "points": points, "window": [from, until] })))
}

/// Computes tenant-wide policy coverage across all active groups in Postgres (#79).
pub(super) async fn tenant_inbox_coverage(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let now = svc.clock.now();
    let caller = verify_caller(tokens.as_ref(), &headers, now)?;
    if !caller.has_scope("inbox:tenant_read") {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let tenant = caller.tenant;
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let mut tx = pg
        .db
        .tenant_snapshot(&TenantScope::one(uuid(tenant.0)))
        .await
        .map_err(unavailable)?;
    let group_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM palisade.computer_group WHERE tenant_id = $1 ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .fetch_all(tx.conn())
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;

    let mut per_group = Vec::new();
    let mut apps_detected = 0usize;
    let mut apps_decided = 0usize;
    let mut apps_denied = 0usize;
    let mut apps_unmanaged = 0usize;
    let mut files_detected = 0usize;
    let mut files_decided = 0usize;
    let mut executions = 0u64;
    let mut executions_decided = 0u64;
    let mut executions_allowed = 0u64;
    let mut executions_denied = 0u64;
    let mut devices = 0usize;
    let mut devices_decided = 0usize;
    let mut groups_with_policy = 0usize;
    let total_groups = group_ids.len();

    for raw_gid in group_ids {
        let Some(gid) = Uuid7::from_bytes(*raw_gid.as_bytes()) else {
            continue;
        };
        let Ok((mut window, _, bundle)) = signed_window(
            &svc,
            tenant,
            gid,
            now.unix_micros().div_euclid(1_000_000),
            now,
            ReadinessParams::default(),
            false,
        )
        .await
        else {
            continue;
        };
        let complete = window.devices_with_inventory().await.map_err(unavailable)?;
        let evidence = window
            .current_evidence(&bundle, now, complete)
            .await
            .map_err(unavailable)?;
        window.finish(None).await.map_err(unavailable)?;
        if let Ok((live, _)) = evidence {
            let c = live.coverage;
            if c.policy {
                groups_with_policy += 1;
            }
            apps_detected += c.apps_detected;
            apps_decided += c.apps_decided;
            apps_denied += c.apps_denied;
            apps_unmanaged += c.apps_unmanaged;
            files_detected += c.files_detected;
            files_decided += c.files_decided;
            executions += c.executions;
            executions_decided += c.executions_decided;
            executions_allowed += c.executions_allowed;
            executions_denied += c.executions_denied;
            devices += c.devices;
            devices_decided += c.devices_decided;
            per_group.push(json!({ "group": gid, "coverage": c }));
        }
    }

    let mut summary = crate::inbox::scan::Coverage {
        policy: total_groups > 0 && groups_with_policy == total_groups,
        apps_detected,
        apps_decided,
        apps_denied,
        apps_unmanaged,
        files_detected,
        files_decided,
        executions,
        executions_decided,
        executions_allowed,
        executions_denied,
        devices,
        devices_decided,
        ..crate::inbox::scan::Coverage::default()
    };
    summary.update_percentages();
    Ok(Json(json!({
        "coverage": summary,
        "groups": per_group,
    })))
}

/// Returns tenant-wide historical coverage trend points from `PgReports` (#79).
pub(super) async fn tenant_inbox_trend(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let now = svc.clock.now();
    let caller = verify_caller(tokens.as_ref(), &headers, now)?;
    if !caller.has_scope("inbox:tenant_read") {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let days = parse_trend_days(query.as_deref())?;
    let until = now.unix_micros().div_euclid(1_000_000);
    let from = until.saturating_sub(days.saturating_mul(86_400));
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let points = PgReports::new(pg.db.clone())
        .coverage_observations(caller.tenant, None, (from, until))
        .await
        .map_err(unavailable)?;
    Ok(Json(json!({ "points": points, "window": [from, until] })))
}
