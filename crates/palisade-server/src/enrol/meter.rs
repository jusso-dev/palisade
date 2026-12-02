//! Operator software metering over the enrolled group's durable journal.
use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use palisade_proto::events::{Event, EventMode, EventType, Timestamp, Uuid7};
use serde::Deserialize;
use sqlx::types::Uuid;
use tokio_stream::StreamExt;

use super::{DeviceStore, EnrolService, readiness::authorized_tenant};
use crate::{
    analytics::{MeterReport, MeterTarget, meter, routes::pseudonymise_meter},
    apps::{Evidence, evidence::Execution},
    db::TenantScope,
    problem::Problem,
    token::TokenStore,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    target: MeterTarget,
    from: Timestamp,
    until: Timestamp,
}

fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "group meter unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

pub(super) async fn report(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<Request>,
) -> Result<Json<MeterReport>, Problem> {
    let now = svc.clock.now();
    let tenant = authorized_tenant(&*tokens, &headers, group, now, "analytics", "read")?;
    let MeterTarget::Hash { sha256 } = req.target else {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("group metering requires a hash target"));
    };
    if req.from > req.until {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("from must not be after until"));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let org = Uuid::from_bytes(*tenant.0.as_bytes());
    let gid = Uuid::from_bytes(*group.as_bytes());
    let mut tx = pg
        .db
        .tenant_snapshot(&TenantScope::one(org))
        .await
        .map_err(unavailable)?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM palisade.computer_group WHERE tenant_id=$1 AND id=$2)",
    )
    .bind(org)
    .bind(gid)
    .fetch_one(tx.conn())
    .await
    .map_err(unavailable)?;
    if !exists {
        return Err(Problem::for_status(StatusCode::NOT_FOUND));
    }

    // Summary observation bounds can differ from envelope time. Process endpoints
    // can straddle the whole window. Neither can be trimmed by event_micros alone.
    let mut rows = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT e.device_id,e.envelope FROM palisade.agent_event e JOIN palisade.device d
         ON (d.tenant_id,d.id,d.group_id)=(e.tenant_id,e.device_id,e.group_id)
         WHERE e.tenant_id=$1 AND e.group_id=$2 AND NOT d.revoked",
    )
    .bind(org)
    .bind(gid)
    .fetch(tx.conn());
    let mut evidence = Evidence::default();
    let mut budget = 64_usize * 1024 * 1024;
    while let Some((device, raw)) = rows.try_next().await.map_err(unavailable)? {
        budget = budget.checked_sub(raw.len()).ok_or_else(|| {
            Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY)
                .with_detail("group journal exceeds the meter scan limit")
        })?;
        let event = Event::from_json(&raw).map_err(|_| unavailable("invalid stored event"))?;
        if event.tenant_id != tenant || event.host.id.0.as_bytes() != device.as_bytes() {
            return Err(unavailable("stored event scope mismatch"));
        }
        if event.mode == Some(EventMode::Simulate)
            || palisade_proto::discovery::is_forwarded_event(&event)
        {
            continue;
        }
        if matches!(
            event.event_type,
            EventType::ProcessCreated | EventType::ProcessExited
        ) {
            if event.ts <= now {
                evidence.lifetimes.observe(&event);
            }
        } else if event.file.as_ref().and_then(|f| f.hashes.sha256) == Some(sha256)
            && let Some((execution, _)) = Execution::from_event(&event)
        {
            evidence.executions.push(execution);
        }
    }
    drop(rows);
    tx.commit().await.map_err(unavailable)?;
    tokio::task::spawn_blocking(move || {
        let mut report = meter(&req.target, &evidence, &[], req.from, req.until);
        if report.executions > 0 {
            report.by_group.insert(group, report.executions);
        }
        pseudonymise_meter(&mut report, tenant);
        Json(report)
    })
    .await
    .map_err(unavailable)
}
