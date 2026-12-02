//! Produce one attributable draft from an exact single-policy group publication.
use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use palisade_policy::{
    bundle::Body,
    model::{PolicyDocument, RuleId},
};
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::unavailable;
use crate::{
    analytics::{HygieneParams, retirement},
    db::TenantScope,
    enrol::{
        DeviceStore, EnrolService, PgEnrolStore,
        publication::{group_operator, request_digest, require_current, verified_group},
    },
    problem::Problem,
    token::TokenStore,
};

type AdminState = (Arc<EnrolService>, Arc<dyn TokenStore>);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::enrol) struct Request {
    change_id: Uuid7,
    base_hash: Sha256Hex,
    source: Option<PolicyDocument>,
    rules: BTreeSet<RuleId>,
    reason: String,
}

fn conflict(detail: &str) -> Problem {
    Problem::for_status(StatusCode::CONFLICT).with_detail(detail)
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

pub(in crate::enrol) async fn read(
    State((svc, tokens)): State<AdminState>,
    Path((group, change)): Path<(Uuid7, Uuid7)>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let caller = group_operator(tokens.as_ref(), &headers, group, svc.clock.now(), "read")?;
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let tenant = uuid(caller.tenant.0);
    let mut tx = pg
        .db
        .tenant_tx(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    let receipt = sqlx::query_scalar(
        "SELECT receipt FROM palisade.group_retirement
         WHERE tenant_id=$1 AND group_id=$2 AND id=$3",
    )
    .bind(tenant)
    .bind(uuid(group))
    .bind(uuid(change))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    Ok(Json(receipt))
}

pub(in crate::enrol) async fn create(
    State((svc, tokens)): State<AdminState>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<Request>,
) -> Result<Json<Value>, Problem> {
    let authorize = || group_operator(tokens.as_ref(), &headers, group, svc.clock.now(), "draft");
    let caller = authorize()?;
    if req.rules.is_empty() || req.reason.trim().is_empty() {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("select rules and give a reason"));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let tenant = uuid(caller.tenant.0);
    let digest = request_digest(&caller, &req)?;
    let mut tx = pg
        .db
        .read_committed_tx(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    // Same exclusive lock as authored approval. Read at READ COMMITTED only
    // after preceding membership, publication and counter writers finish.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 7501))")
        .bind(tenant)
        .execute(tx.conn())
        .await
        .map_err(unavailable)?;
    if authorize()? != caller {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let previous: Option<(Vec<u8>, Value)> = sqlx::query_as(
        "SELECT request_hash, receipt FROM palisade.group_retirement
         WHERE tenant_id=$1 AND group_id=$2 AND id=$3",
    )
    .bind(tenant)
    .bind(uuid(group))
    .bind(uuid(req.change_id))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?;
    if let Some((hash, receipt)) = previous {
        if hash != digest.as_bytes() {
            return Err(conflict("change ID already used for another request"));
        }
        return Ok(Json(receipt));
    }

    let now = svc.clock.now();
    let published = PgEnrolStore::published_in(&mut tx, caller.tenant, group)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    if req.base_hash != published.bundle_hash {
        return Err(conflict("published group policy changed"));
    }
    let base = verified_group(&svc.authority, &published, caller.tenant, group, now)?;
    require_current(&base, now)?;
    let sources = base.body.source_revisions();
    let doc = req
        .source
        .unwrap_or_else(|| base.body.document().clone())
        .validate()
        .map_err(|_| conflict("invalid authored source"))?
        .into_document();
    let revision = doc.policy.revision;
    if sources.policies != [(doc.policy.id, revision)]
        || Body::new(doc.clone(), base.body.libraries().to_vec(), sources.clone())
            .map_err(|_| conflict("invalid authored source"))?
            != base.body
    {
        return Err(conflict(
            "authored source must reproduce the signed single-policy group body including governance metadata",
        ));
    }
    let members = PgEnrolStore::group_members(&mut tx, caller.tenant, group)
        .await
        .map_err(unavailable)?;
    let hash = req.base_hash.to_string();
    let generated = Timestamp::from_unix_micros(base.header.generated_at)
        .ok_or_else(|| conflict("invalid signed publication time"))?;
    let mut evidence = PgEnrolStore::rule_usage(
        &mut tx,
        caller.tenant,
        group,
        &doc,
        &members,
        now,
        Some((&hash, generated)),
    )
    .await
    .map_err(unavailable)?;
    let days = HygieneParams::default().unused_days;
    evidence.retain(|id, _| req.rules.contains(id));
    let cadence = i64::from(doc.policy.governance.counter_report_hours) * 3_600_000_000;
    let (draft, change) = retirement::draft(
        doc,
        &req.rules,
        &evidence,
        days,
        now,
        &caller.created_by,
        &req.reason,
    )?;
    let receipt = json!({
        "change_id":req.change_id, "tenant_id":caller.tenant, "group_id":group, "token_id":caller.id,
        "base_hash":req.base_hash, "policy_version":published.version, "base_revision":revision,
        "unused_days":days, "active_devices":members.len(), "evidence":evidence,
        "document":draft, "change":change
    });
    sqlx::query(
        "INSERT INTO palisade.group_retirement (tenant_id,group_id,id,request_hash,receipt)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(tenant)
    .bind(uuid(group))
    .bind(uuid(req.change_id))
    .bind(digest.as_bytes().as_slice())
    .bind(&receipt)
    .execute(tx.conn())
    .await
    .map_err(unavailable)?;

    if authorize()? != caller {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let end = svc.clock.now();
    if end != now {
        verified_group(&svc.authority, &published, caller.tenant, group, end)?;
        require_current(&base, end)?;
    }
    if end < now
        || evidence.values().any(|u| {
            u.coverage
                .is_none_or(|w| end.unix_micros() - w.through.unix_micros() > cadence)
        })
    {
        return Err(conflict("counter coverage expired during review"));
    }
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(receipt))
}
