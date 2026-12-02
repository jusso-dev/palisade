//! Operator software metering over the enrolled group's durable journal.
use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use palisade_proto::events::{Event, EventMode, EventType, Sha256Hex, TenantId, Timestamp, Uuid7};
use serde::Deserialize;
use sqlx::types::Uuid;
use tokio_stream::StreamExt;

use super::{DeviceStore, EnrolService, PgEnrolStore, readiness::authorized_tenant};
use crate::{
    analytics::{
        MeterTarget, file_name_matcher, meter_for_files,
        routes::{MeterFormat, pseudonymise_meter},
    },
    apps::{
        Evidence,
        evidence::{Execution, FileFacts},
    },
    db::{TenantScope, TenantTx},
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

fn charge(budget: &mut usize, bytes: usize) -> Result<(), Problem> {
    *budget = budget.checked_sub(bytes).ok_or_else(|| {
        Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY)
            .with_detail("group evidence exceeds the meter scan limit")
    })?;
    Ok(())
}

// The tenant's repository and application membership are shared across groups.
// Look up only hashes observed in the authorized group's requested window.
async fn resolve_files(
    tx: &mut TenantTx,
    tenant: TenantId,
    req: &Request,
    evidence: &Evidence,
    mut files: BTreeSet<Sha256Hex>,
    budget: &mut usize,
) -> Result<BTreeSet<Sha256Hex>, Problem> {
    let observed_hashes = || {
        let candidates: BTreeSet<_> = evidence
            .executions
            .iter()
            .map(|e| e.sha256)
            .chain(
                evidence
                    .lifetimes
                    .intervals()
                    .filter(|(start, end)| req.from.max(start.at) < req.until.min(*end))
                    .filter_map(|(start, _)| start.image),
            )
            .collect();
        candidates
            .iter()
            .map(|h| h.as_bytes().to_vec())
            .collect::<Vec<_>>()
    };
    match &req.target {
        MeterTarget::Product { publisher, product } => {
            // Each identity can be 256 KiB. Bound the database work per query
            // as well as the cumulative bytes consumed by this report.
            for hashes in observed_hashes().chunks(128) {
                let mut rows = PgEnrolStore::file_identities_in(tx, tenant, hashes);
                while let Some(row) = rows.try_next().await.map_err(unavailable)? {
                    if let Some((hash, content, bytes)) = row {
                        charge(budget, bytes)?;
                        if FileFacts::from_content(&content).matches_product(publisher, product) {
                            files.insert(hash);
                        }
                    }
                }
            }
        }
        MeterTarget::Application { id } => {
            let mut rows = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT sha256 FROM palisade.application_member
                 WHERE tenant_id=$1 AND application_id=$2 AND sha256=ANY($3)",
            )
            .bind(Uuid::from_bytes(*tenant.0.as_bytes()))
            .bind(Uuid::from_bytes(*id.as_bytes()))
            .bind(observed_hashes())
            .fetch(tx.conn());
            while let Some(bytes) = rows.try_next().await.map_err(unavailable)? {
                charge(budget, bytes.len())?;
                files.insert(Sha256Hex::from_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| unavailable("invalid application member hash"))?,
                ));
            }
        }
        MeterTarget::Hash { sha256 } => {
            files.insert(*sha256);
        }
        MeterTarget::FileName { .. } => {}
    }
    Ok(files)
}

async fn journal_evidence(
    tx: &mut TenantTx,
    tenant: TenantId,
    gid: Uuid,
    req: &Request,
    now: Timestamp,
    budget: &mut usize,
) -> Result<(Evidence, BTreeSet<Sha256Hex>), Problem> {
    // Summary observation bounds can differ from envelope time. Process endpoints
    // can straddle the whole window. Neither can be trimmed by event_micros alone.
    let mut rows = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT e.device_id,e.envelope FROM palisade.agent_event e JOIN palisade.device d
         ON (d.tenant_id,d.id,d.group_id)=(e.tenant_id,e.device_id,e.group_id)
         WHERE e.tenant_id=$1 AND e.group_id=$2 AND NOT d.revoked",
    )
    .bind(Uuid::from_bytes(*tenant.0.as_bytes()))
    .bind(gid)
    .fetch(tx.conn());
    let mut evidence = Evidence::default();
    let mut files = BTreeSet::new();
    let path_match = match &req.target {
        MeterTarget::FileName { name, directory } => {
            Some(file_name_matcher(name, directory.as_deref()))
        }
        _ => None,
    };
    while let Some((device, raw)) = rows.try_next().await.map_err(unavailable)? {
        charge(budget, raw.len())?;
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
        } else if let Some((execution, _)) = Execution::from_event(&event) {
            let (first, last, _) = execution.observations();
            if req.from >= req.until || last < req.from || first >= req.until {
                continue;
            }
            if let MeterTarget::Hash { sha256 } = &req.target
                && execution.sha256 != *sha256
            {
                continue;
            }
            if let Some(matches) = &path_match {
                let path = event
                    .file
                    .as_ref()
                    .and_then(|file| file.path_normalised.as_ref().or(file.path.as_ref()));
                if !path.is_some_and(|path| matches(path.as_str())) {
                    continue;
                }
                files.insert(execution.sha256);
            }
            evidence.executions.push(execution);
        }
    }
    Ok((evidence, files))
}

pub(super) async fn report(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    Json(req): Json<Request>,
) -> Result<Response, Problem> {
    let now = svc.clock.now();
    let tenant = authorized_tenant(&*tokens, &headers, group, now, "analytics", "read")?;
    let format = MeterFormat::parse(query.as_deref())
        .map_err(|msg| Problem::for_status(StatusCode::BAD_REQUEST).with_detail(msg))?;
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

    let mut budget = 64_usize * 1024 * 1024;
    let (evidence, files) = journal_evidence(&mut tx, tenant, gid, &req, now, &mut budget).await?;
    let files = resolve_files(&mut tx, tenant, &req, &evidence, files, &mut budget).await?;
    tx.commit().await.map_err(unavailable)?;
    tokio::task::spawn_blocking(move || {
        let mut report = meter_for_files(&req.target, files, &evidence, req.from, req.until);
        if report.executions > 0 {
            report.by_group.insert(group, report.executions);
        }
        pseudonymise_meter(&mut report, tenant);
        format.response(report)
    })
    .await
    .map_err(unavailable)
}
