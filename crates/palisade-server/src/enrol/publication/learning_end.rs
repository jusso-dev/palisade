//! Restore the signed base mode by closing its active Learning time box.
use super::{conflict, lock_group, publisher, request_digest, unavailable, uuid, write_signed};
use crate::{enrol::EnrolService, problem::Problem, token::TokenStore};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use palisade_policy::bundle::BundleLimits;
use palisade_policy::bundle::compile::compile_learning_end;
use palisade_policy::model::Mode;
use palisade_proto::events::{Sha256Hex, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::enrol) struct EndLearning {
    base_hash: Sha256Hex,
    reason: String,
    ticket: Option<String>,
}

pub(in crate::enrol) async fn end_learning(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<EndLearning>,
) -> Result<Json<Value>, Problem> {
    let caller = publisher(tokens.as_ref(), &headers, group, svc.clock.now())?;
    if caller.created_by.trim().is_empty() {
        return Err(conflict("publication requires an identifiable actor"));
    }
    if req.reason.trim().is_empty()
        || req.reason.chars().count() > 1024
        || req
            .ticket
            .as_ref()
            .is_some_and(|t| t.trim().is_empty() || t.chars().count() > 128)
    {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST).with_detail(
            "supply a nonblank reason (up to 1024 characters) and optional ticket (up to 128)",
        ));
    }
    let tenant = caller.tenant.0;
    let (mut tx, locked) = lock_group(&svc, tenant, group).await?;
    let request_hash = request_digest(&caller, &req)?;
    let previous: Option<(Vec<u8>, Value)> = sqlx::query_as(
        "SELECT request_hash, receipt FROM palisade.group_learning_end
         WHERE tenant_id=$1 AND group_id=$2 AND base_hash=$3",
    )
    .bind(uuid(tenant))
    .bind(uuid(group))
    .bind(req.base_hash.as_bytes().as_slice())
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?;
    if let Some((prior, receipt)) = previous {
        if prior != request_hash.as_bytes() {
            return Err(conflict(
                "Learning window already closed by a different request",
            ));
        }
        return Ok(Json(receipt));
    }
    let now = svc.clock.now();
    let base = locked.verify(&svc.authority, tenant, group, req.base_hash, now)?;
    // This restores the already-authorized base, including Enforce. The
    // readiness gate applies to a new promotion (mode::machine), not restoration.
    let compiled = compile_learning_end(&base, now.unix_micros(), &BundleLimits::DEFAULT)
        .map_err(|e| conflict(&e.to_string()))?;
    let (mut tx, review_items) = crate::learning::close_review::save(
        tx,
        caller.tenant,
        group,
        &base,
        req.base_hash,
        now,
        crate::learning::close_review::Trigger::OperatorClose {
            published_at: locked.published_at,
        },
    )
    .await?;
    // Closing the time box preserves every rule and the signed governance digest.
    let (version, bundle_hash) =
        write_signed(&mut tx, &svc.authority, tenant, group, &compiled, None, now).await?;
    let policy = &base.body.document().policy;
    let receipt = json!({
        "tenant_id":tenant, "group_id":group, "policy_id":policy.id,
        "base_version":base.header.policy_version, "base_hash":req.base_hash, "base_revision":policy.revision,
        "version":version, "bundle_hash":bundle_hash, "revision":compiled.bundle.body.document().policy.revision,
        "window":policy.mode_options.time_box, "old_mode":Mode::Learning, "new_mode":policy.mode,
        "review_items":review_items, "actor":caller.created_by, "token_id":caller.id, "reason":req.reason, "ticket":req.ticket, "published_at":now
    });
    sqlx::query(
        "INSERT INTO palisade.group_learning_end
         (tenant_id, group_id, base_hash, version, request_hash, receipt)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(uuid(tenant))
    .bind(uuid(group))
    .bind(req.base_hash.as_bytes().as_slice())
    .bind(version)
    .bind(request_hash.as_bytes().as_slice())
    .bind(&receipt)
    .execute(tx.conn())
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let _ = svc.policy_nudges.send((caller.tenant, group));
    Ok(Json(receipt))
}
