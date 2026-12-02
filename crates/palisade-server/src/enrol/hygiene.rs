//! Read-only group hygiene from the signed publication and authenticated counters.
use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
};
use palisade_policy::{
    analysis,
    model::{Date, RuleId},
};
use palisade_proto::events::Uuid7;
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::{
    DeviceStore, EnrolService, PgEnrolStore,
    publication::{require_current, verified_group},
};
use crate::{
    analytics::{Flag, HygieneParams, hygiene_with_review_dates},
    db::TenantScope,
    problem::Problem,
    token::TokenStore,
};

fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "group hygiene report unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

pub(super) async fn report(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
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
    if !caller.has_scope("analytics:tenant_read")
        && !caller.has_scope(&format!("analytics:group_read:{group}"))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let tenant = caller.tenant;
    let mut tx = pg
        .db
        .tenant_snapshot(&TenantScope::one(Uuid::from_bytes(*tenant.0.as_bytes())))
        .await
        .map_err(unavailable)?;
    let published = PgEnrolStore::published_in(&mut tx, tenant, group)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            Problem::for_status(StatusCode::NOT_FOUND).with_detail("no published group policy")
        })?;
    let bundle = verified_group(&svc.authority, &published, tenant, group, now)?;
    require_current(&bundle, now)?;
    let members = PgEnrolStore::group_members(&mut tx, tenant, group)
        .await
        .map_err(unavailable)?;
    let doc = bundle.body.document();
    let usage = PgEnrolStore::rule_usage(&mut tx, tenant, group, doc, &members, now)
        .await
        .map_err(unavailable)?;
    let dates = sqlx::query_scalar::<_, sqlx::types::Json<BTreeMap<RuleId, Date>>>(
        "SELECT review_dates FROM palisade.published_policy
         WHERE tenant_id=$1 AND group_id=$2 AND review_dates_hash=$3",
    )
    .bind(Uuid::from_bytes(*tenant.0.as_bytes()))
    .bind(Uuid::from_bytes(*group.as_bytes()))
    .bind(published.bundle_hash.as_bytes().as_slice())
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let active_devices = members.len();
    tokio::task::spawn_blocking(move || {
        let doc = bundle.body.document();
        let params = HygieneParams::default();
        let report = hygiene_with_review_dates(
            doc,
            &usage,
            &Default::default(),
            &Default::default(),
            &params,
            now,
            |rule| analysis::due(rule).or_else(|| dates.as_ref()?.get(&rule.id).copied()),
        );
        let mut unassessed = Vec::new();
        if report.rules.iter().any(|rule| rule.review_due.is_none()) {
            unassessed.push(Flag::Stale);
        }
        unassessed.push(Flag::RiskyCoverage);
        Json(json!({
            "group_id":group, "as_of":now, "active_devices":active_devices, "unused_days":params.unused_days,
            "policy_id":doc.policy.id, "revision":doc.policy.revision, "policy_version":published.version,
            "policy_hash":published.bundle_hash, "rules":report.rules, "unused":report.unused,
            "unassessed_flags":unassessed
        }))
    }).await.map_err(unavailable)
}
