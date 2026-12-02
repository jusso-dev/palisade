//! Read-only decision component of #71. Full promotion evidence also requires
//! live inventory/triage collection. This route never issues a publication report.
use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
};
use palisade_policy::bundle::{Target, TargetScope};
use palisade_proto::{events::Uuid7, policy_bundle::content_hash};
use serde_json::{Value, json};

use super::{DeviceStore, EnrolService, publication::verified};
use crate::{
    lookback::{ReadinessParams, postgres::DecisionWindow},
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
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let now = svc.clock.now();
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(auth, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    if !caller.has_scope("readiness:tenant_read")
        && !caller.has_scope(&format!("readiness:group_read:{group}"))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let now_secs = now.unix_micros().div_euclid(1_000_000);
    let until = match query.as_deref() {
        None | Some("") => now_secs,
        Some(q) => q
            .strip_prefix("until=")
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| {
                Problem::for_status(StatusCode::BAD_REQUEST)
                    .with_detail("expected until as Unix seconds")
            })?,
    };
    if until > now_secs {
        return Err(
            Problem::for_status(StatusCode::BAD_REQUEST).with_detail("window ends in the future")
        );
    }
    let mut window = DecisionWindow::open(
        &pg.db,
        caller.tenant,
        group,
        until,
        ReadinessParams::default(),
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
    let active_devices = window.members().len();
    let devices_with_inventory = window.devices_with_inventory().await.map_err(unavailable)?;
    let report = window.analyse(bundle).await.map_err(unavailable)?;
    let mut replay = serde_json::to_value(report).map_err(unavailable)?;
    // Event replay cannot observe the number of unresolved inbox items.
    if let Some(devices) = replay["devices"].as_array_mut() {
        for device in devices {
            device["unresolved_triage_items"] = Value::Null;
        }
    }
    Ok(Json(json!({
        "group_id":group, "policy_hash":published.bundle_hash, "decision_replay":replay,
        "current_inventory":{"active_devices":active_devices,"devices_with_completed_inventory":devices_with_inventory},
        "readiness_status":"insufficient_data", "missing_evidence":["inbox_coverage","unresolved_triage_items"]
    })))
}
