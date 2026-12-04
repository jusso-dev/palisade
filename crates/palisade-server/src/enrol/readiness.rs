//! Authenticated decision replay and immutable group readiness observations (#71).
use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, Method, StatusCode, header},
};
use palisade_policy::bundle::PolicyBundle;
use palisade_proto::events::{TenantId, Timestamp, Uuid7};
use serde_json::{Value, json};

use super::{DeviceStore, EnrolService, verified_group};
use crate::{
    lookback::{
        NotReady, ReadinessParams,
        postgres::DecisionWindow,
        routes::{membership_hash, new_id},
        store::StoredReport,
    },
    problem::Problem,
    token::TokenStore,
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
