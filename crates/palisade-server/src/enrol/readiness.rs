//! Authenticated decision replay and immutable group readiness observations (#71).
use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, Method, StatusCode, header},
};
use palisade_policy::bundle::{Target, TargetScope};
use palisade_proto::{events::Uuid7, policy_bundle::content_hash};
use serde_json::{Value, json};

use super::{DeviceStore, EnrolService, publication::verified};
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
    tracing::error!(error = %e, "readiness replay unavailable");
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
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(auth, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    let save = method == Method::POST;
    let permission = if save { "write" } else { "read" };
    if !caller.has_scope(&format!("readiness:tenant_{permission}"))
        && !caller.has_scope(&format!("readiness:group_{permission}:{group}"))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let promotion = save && query.as_deref() == Some("purpose=enforce");
    let current = promotion || query.as_deref().is_none_or(str::is_empty);
    if !body.is_empty() || (save && !current) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("saved reports accept only an empty body and optional purpose=enforce"));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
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
    let mut window = DecisionWindow::for_request(
        &pg.db,
        caller.tenant,
        group,
        until,
        ReadinessParams {
            max_unresolved_triage_items: current.then_some(0),
            ..ReadinessParams::default()
        },
        save,
    )
    .await
    .map_err(unavailable)?;
    let published = window
        .published()
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            Problem::for_status(StatusCode::NOT_FOUND).with_detail("no published group policy")
        })?;
    let bundle = verified(&svc.authority, &published.envelope, now)?;
    if bundle.header.target
        != (Target {
            tenant: caller.tenant.0,
            scope: TargetScope::Group(group),
        })
        || bundle.header.policy_version != published.version
        || content_hash(&bundle.to_bytes().map_err(unavailable)?) != published.bundle_hash
    {
        return Err(Problem::for_status(StatusCode::CONFLICT)
            .with_detail("signed policy differs from group publication"));
    }
    if promotion {
        window.use_group_gate().await.map_err(unavailable)?;
    }
    let active_devices = window.members().len();
    let devices_with_inventory = window.devices_with_inventory().await.map_err(unavailable)?;
    let live = if !current {
        Err("historical_inbox_snapshot")
    } else if active_devices == 0 {
        Err("active_group_members")
    } else if usize::try_from(devices_with_inventory).ok() != Some(active_devices) {
        Err("completed_device_inventory")
    } else {
        window
            .live_evidence(&bundle, now)
            .await
            .map_err(unavailable)?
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
