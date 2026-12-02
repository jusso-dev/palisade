//! Assemble exact human-approved revisions on their signed group base.
use super::{Api, ScopedItem, Target, replay, review, save_items_in, unavailable};
use crate::{
    db::TenantScope,
    enrol::{
        Authority, PgEnrolStore,
        publication::{
            authored_source, group_operator, request_digest, require_current, verified_group,
        },
    },
    inbox::routes::{Ids, MAX_BULK},
    lookback::{ReadinessParams, postgres::DecisionWindow},
    problem::Problem,
    recommend::review::store::{StoreError, insert_change_in},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use palisade_policy::model::{PolicyDocument, RuleId};
use palisade_proto::events::{Sha256Hex, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::{Json as DbJson, Uuid};
use std::sync::Arc;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    base_hash: Sha256Hex,
    source: Option<PolicyDocument>,
    items: Vec<Selection>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    id: Uuid7,
    rule: RuleId,
    revision: u64,
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn missing() -> Problem {
    Problem::for_status(StatusCode::NOT_FOUND)
}

pub(super) async fn read(
    State((api, _)): State<(Api, Arc<Authority>)>,
    Path((group, change)): Path<(Uuid7, Uuid7)>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let caller = group_operator(
        api.tokens.as_ref(),
        &headers,
        group,
        api.clock.now(),
        "read",
    )?;
    let tenant = uuid(caller.tenant.0);
    let mut tx = api
        .db
        .tenant_tx(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    let record = sqlx::query_scalar(
        "SELECT record FROM palisade.recommendation_change
         WHERE tenant_id=$1 AND id=$2 AND record->>'group_id'=$3",
    )
    .bind(tenant)
    .bind(uuid(change))
    .bind(group.to_string())
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(missing)?;
    Ok(Json(record))
}

pub(super) async fn create(
    State((api, authority)): State<(Api, Arc<Authority>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(mut req): Json<Request>,
) -> Result<Json<Value>, Problem> {
    let authorize = || {
        group_operator(
            api.tokens.as_ref(),
            &headers,
            group,
            api.clock.now(),
            "draft",
        )
    };
    let caller = authorize()?;
    review::check_actor(&caller.created_by)
        .map_err(|_| Problem::for_status(StatusCode::FORBIDDEN))?;
    req.items.sort_by_key(|s| s.id);
    if !(1..=MAX_BULK).contains(&req.items.len())
        || req.items.windows(2).any(|p| p[0].id == p[1].id)
    {
        return Err(
            Problem::for_status(StatusCode::BAD_REQUEST).with_detail(format!(
                "select 1 to {MAX_BULK} distinct recommendation IDs"
            )),
        );
    }
    let digest = request_digest(&caller, &req)?;
    let tenant = uuid(caller.tenant.0);
    let mut tx = api
        .db
        .read_committed_tx(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    // Same fence as approval and its evidence writers. Concurrent retries see the committed change.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 7501))")
        .bind(tenant)
        .execute(tx.conn())
        .await
        .map_err(unavailable)?;
    if authorize()? != caller {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let prior: Option<Value> = sqlx::query_scalar(
        "SELECT c.record FROM palisade.recommendation_audit a
         JOIN palisade.recommendation_change c
           ON c.tenant_id=a.tenant_id AND c.id=(a.entry->'action'->>'change')::uuid
         WHERE a.tenant_id=$1 AND a.item_id=$2 AND a.entry->'action'->>'type'='apply'
           AND c.record->>'group_id'=$3 AND c.record->>'request_hash'=$4",
    )
    .bind(tenant)
    .bind(uuid(req.items[0].id))
    .bind(group.to_string())
    .bind(digest.to_string())
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?;
    if let Some(record) = prior {
        return Ok(Json(record));
    }

    let now = api.clock.now();
    let published = PgEnrolStore::published_in(&mut tx, caller.tenant, group)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
    if published.bundle_hash != req.base_hash {
        return Err(replay::conflict("published group policy changed"));
    }
    let base = verified_group(&authority, &published, caller.tenant, group, now)?;
    require_current(&base, now)?;
    let doc = authored_source(&base, req.source)?;
    let mut items = Vec::with_capacity(req.items.len());
    let mut deadline = base.header.expires_at;
    for selection in &req.items {
        let (DbJson(mut item), revision): (DbJson<review::Item>, i64) = sqlx::query_as(
            "SELECT item, revision FROM palisade.recommendation_item
             WHERE tenant_id=$1 AND id=$2 AND item->'destination'->>'group'=$3
               AND item->'destination'->>'global'='false' FOR UPDATE",
        )
        .bind(tenant)
        .bind(uuid(selection.id))
        .bind(group.to_string())
        .fetch_optional(tx.conn())
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
        item.revision = u64::try_from(revision).map_err(unavailable)?;
        let target = Target {
            group,
            item: selection.id,
            rule: selection.rule,
        };
        let index = item
            .rules
            .iter()
            .position(|r| r.id == target.rule)
            .ok_or_else(missing)?;
        let scoped = ScopedItem {
            caller: caller.clone(),
            item,
            index,
        };
        let window = DecisionWindow::in_transaction(
            tx,
            caller.tenant,
            group,
            now.unix_micros().div_euclid(1_000_000),
            ReadinessParams::default(),
        )
        .await
        .map_err(unavailable)?;
        let checked = replay::inspect(
            window,
            &authority,
            target,
            &scoped,
            selection.revision,
            now,
            replay::Purpose::Assemble,
        )
        .await?;
        deadline = [deadline, checked.valid_until].into_iter().flatten().min();
        tx = checked
            .tx
            .ok_or_else(|| unavailable("draft requires a writable window"))?;
        items.push(scoped.item);
    }
    let mut ids = Ids::new(now);
    let (change, audits) = review::apply(&doc, &mut items, &caller.created_by, now, &mut || {
        ids.next()
    })
    .map_err(|e| replay::conflict(&e.to_string()))?;
    if ids.failed {
        return Err(unavailable("no fresh change ID"));
    }
    // Keep the existing ChangeRecord representation readable by the review store.
    let mut record = serde_json::to_value(&change).map_err(unavailable)?;
    record["group_id"] = json!(group);
    record["tenant_id"] = json!(caller.tenant);
    record["token_id"] = json!(caller.id);
    record["base_hash"] = json!(req.base_hash);
    record["approved_revisions"] = json!(req.items);
    record["request_hash"] = json!(digest);
    if !insert_change_in(&mut tx, caller.tenant, &change, &record)
        .await
        .map_err(unavailable)?
    {
        return Err(unavailable("no fresh change ID"));
    }
    save_items_in(&mut tx, caller.tenant, items, audits)
        .await
        .map_err(|e| match e {
            StoreError::Stale(_) => replay::conflict("review revision changed"),
            _ => unavailable(e),
        })?;
    if authorize()? != caller {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let end = api.clock.now();
    if end < now || deadline.is_some_and(|until| end.unix_micros() >= until) {
        return Err(replay::conflict(
            "replay window or signed policy changed during assembly",
        ));
    }
    if end != now {
        verified_group(&authority, &published, caller.tenant, group, end)?;
    }
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(record))
}
