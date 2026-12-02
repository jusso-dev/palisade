//! Commit human signoffs on individually replayed authored revisions.
use super::{Api, Target, replay, review, save_items_in, unavailable};
use crate::{
    db::TenantScope,
    enrol::Authority,
    lookback::{ReadinessParams, postgres::DecisionWindow},
    problem::Problem,
    recommend::review::store::StoreError,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use palisade_policy::model::RuleId;
use palisade_proto::events::{Sha256Hex, Uuid7};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::Uuid;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    revision: u64,
    evaluation_hash: Sha256Hex,
    reason: Option<String>,
}

pub(super) async fn approve(
    State((api, authority)): State<(Api, Arc<Authority>)>,
    Path(target): Path<Target>,
    headers: HeaderMap,
    Json(req): Json<Request>,
) -> Result<Json<Value>, Problem> {
    let (revision, audit) = approve_one(&api, &authority, target, &headers, req).await?;
    Ok(Json(
        json!({"revision":revision,"status":audit.to,"audit":audit}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BulkRequest {
    items: Vec<BulkItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BulkItem {
    id: Uuid7,
    rule: RuleId,
    approval: Request,
}

pub(super) async fn approve_bulk(
    State((api, authority)): State<(Api, Arc<Authority>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<BulkRequest>,
) -> Result<Json<Value>, Problem> {
    api.authorize(&headers, group, true)?;
    let limit = crate::inbox::routes::MAX_BULK;
    if !(1..=limit).contains(&req.items.len()) {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail(format!("items must contain 1 to {limit} entries")));
    }
    let mut results = Vec::with_capacity(req.items.len());
    for BulkItem { id, rule, approval } in req.items {
        let target = Target {
            group,
            item: id,
            rule,
        };
        let result = match approve_one(&api, &authority, target, &headers, approval).await {
            Ok((revision, audit)) => json!({
                "id":id, "rule":rule, "status":200, "revision":revision,
                "review_status":audit.to, "audit":audit,
            }),
            Err(e) => json!({"id":id, "rule":rule, "status":e.status.as_u16(), "error":e.detail}),
        };
        results.push(result);
    }
    Ok(Json(json!({"results":results})))
}

async fn approve_one(
    api: &Api,
    authority: &Authority,
    target: Target,
    headers: &HeaderMap,
    req: Request,
) -> Result<(u64, review::AuditEntry), Problem> {
    let scoped = api.load(headers, target, true).await?;
    let caller = &scoped.caller;
    let tenant = caller.tenant;
    let item = &scoped.item;
    let tenant_id = Uuid::from_bytes(*tenant.0.as_bytes());
    let base = item
        .authored_from_revision
        .ok_or_else(|| replay::conflict("no authored revision"))?;
    if item.revision != req.revision {
        return Err(replay::conflict("review revision changed"));
    }
    let mut tx = api
        .db
        .read_committed_tx(&TenantScope::one(tenant_id))
        .await
        .map_err(unavailable)?;
    // Exclusive counterpart to the input-write triggers. Read membership and
    // evidence only after all writers preceding us have committed.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 7501))")
        .bind(tenant_id)
        .execute(tx.conn())
        .await
        .map_err(unavailable)?;
    let now = api.clock.now();
    let window = DecisionWindow::in_transaction(
        tx,
        tenant,
        target.group,
        now.unix_micros().div_euclid(1_000_000),
        ReadinessParams::default(),
    )
    .await
    .map_err(unavailable)?;
    let checked = replay::inspect(
        window,
        authority,
        target,
        &scoped,
        req.revision,
        now,
        replay::Purpose::Signoff,
    )
    .await?;
    if req.evaluation_hash != checked.evaluation_hash {
        return Err(replay::conflict(
            "replay changed; inspect the current revision",
        ));
    }
    if checked
        .authors
        .values()
        .any(|author| caller.created_by.trim().eq_ignore_ascii_case(author.trim()))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN)
            .with_detail("approval requires a reviewer other than the author"));
    }
    let published = checked
        .published
        .as_ref()
        .ok_or_else(|| replay::conflict("signed group policy required"))?;
    let receipt = review::AuthoredApproval {
        group: target.group,
        rule: target.rule,
        authored_from_revision: base,
        reviewed_revision: req.revision,
        evaluation_hash: checked.evaluation_hash,
        context_hash: checked.context_hash,
        policy_hash: published.bundle_hash,
        evidence_hash: checked
            .evidence_hash
            .ok_or_else(|| replay::conflict("complete scoped evidence required"))?,
    };
    let mut item = scoped.item;
    item.guardrails = checked.findings;
    item.simulation = checked.simulation;
    if !checked.carry_approval {
        item.approvals.clear();
    }
    let audit = review::approve_authored(
        &mut item,
        receipt,
        &caller.created_by,
        req.reason.as_deref(),
        now,
        &checked.settings,
    )
    .map_err(|e| replay::conflict(&e.to_string()))?;
    let mut tx = checked
        .tx
        .ok_or_else(|| unavailable("approval requires a writable window"))?;
    let saved = save_items_in(&mut tx, tenant, vec![item], vec![audit.clone()])
        .await
        .map_err(|e| match e {
            StoreError::Stale(_) => replay::conflict("review revision changed"),
            _ => unavailable(e),
        })?;
    // The publication row remains fenced. Trust validity, token expiry and
    // membership of the sliding time window can still advance during replay.
    let verified_at = api.clock.now();
    if verified_at != now {
        crate::enrol::verified_group(authority, published, tenant, target.group, verified_at)?;
    }
    if &api.authorize(headers, target.group, true)? != caller {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let end = api.clock.now();
    if end < now
        || checked
            .valid_until
            .is_some_and(|until| end.unix_micros() >= until)
    {
        return Err(replay::conflict(
            "replay window or signed policy changed during review",
        ));
    }
    tx.commit().await.map_err(unavailable)?;
    Ok((saved[0].revision, audit))
}
