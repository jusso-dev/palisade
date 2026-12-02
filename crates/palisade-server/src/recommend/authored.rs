//! Propose a new inline match on a stored recommendation under its destination group.

mod approval;
mod assembly;
mod replay;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use palisade_policy::model::{Match, RuleId};
use palisade_proto::{events::Uuid7, pki::Clock};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::{Json as DbJson, Uuid};

use super::{
    draft,
    guard::{self, GuardId, Severity},
    profile::GroupProfile,
    review::{
        self, Item, MatchEdit,
        store::{PgReview, StoreError, save_items_in},
    },
};
use crate::{
    db::{Database, TenantScope},
    problem::Problem,
    token::{TokenStore, VerifiedToken},
};

#[derive(Clone)]
struct Api {
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
}

/// Database-backed operator resource for inspecting and proposing changes to a rule.
pub fn routes(
    db: Database,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Router {
    Router::new()
        .route(
            "/api/v1/groups/{group}/recommendations/{item}/rules/{rule}",
            get(read).post(propose),
        )
        .with_state(Api { db, tokens, clock })
}

pub(crate) fn production_routes(
    db: Database,
    authority: Arc<crate::enrol::Authority>,
    tokens: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Router {
    let rules = routes(db.clone(), tokens.clone(), clock.clone());
    let replay = Router::new()
        .route(
            "/api/v1/groups/{group}/recommendations/{item}/rules/{rule}/replay",
            get(replay::read),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/{item}/rules/{rule}/approve",
            post(approval::approve),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/bulk/approve",
            post(approval::approve_bulk),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/drafts",
            post(assembly::create),
        )
        .route(
            "/api/v1/groups/{group}/recommendations/drafts/{change}",
            get(assembly::read),
        )
        .with_state((Api { db, tokens, clock }, authority));
    rules.merge(replay)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    base_revision: u64,
    #[serde(rename = "match")]
    proposed: Match,
}

#[derive(Clone, Copy, Deserialize)]
struct Target {
    group: Uuid7,
    item: Uuid7,
    rule: RuleId,
}

struct ScopedItem {
    caller: VerifiedToken,
    item: Item,
    index: usize,
}

impl Api {
    async fn load(
        &self,
        headers: &HeaderMap,
        target: Target,
        write: bool,
    ) -> Result<ScopedItem, Problem> {
        let caller = self.authorize(headers, target.group, write)?;
        let group = target.group;
        let tenant_grant =
            caller.has_scope("recommend:write") || (!write && caller.has_scope("recommend:read"));
        let missing = || Problem::for_status(StatusCode::NOT_FOUND);
        let item = PgReview::new(self.db.clone())
            .group_item(caller.tenant, group, target.item)
            .await
            .map_err(unavailable)?
            .ok_or_else(missing)?;
        if item.destination.global && !tenant_grant {
            return Err(missing());
        }
        let index = item
            .rules
            .iter()
            .position(|r| r.id == target.rule)
            .ok_or_else(missing)?;
        Ok(ScopedItem {
            caller,
            item,
            index,
        })
    }

    fn authorize(
        &self,
        headers: &HeaderMap,
        group: Uuid7,
        write: bool,
    ) -> Result<VerifiedToken, Problem> {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let caller = self
            .tokens
            .verify_authorization_header(auth, None, self.clock.now())
            .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
        let tenant_grant =
            caller.has_scope("recommend:write") || (!write && caller.has_scope("recommend:read"));
        let group_grant = caller.has_scope(&format!("recommend:group_write:{group}"))
            || (!write && caller.has_scope(&format!("recommend:group_read:{group}")));
        if !(tenant_grant || group_grant)
            || (write && review::check_actor(&caller.created_by).is_err())
        {
            return Err(Problem::for_status(StatusCode::FORBIDDEN));
        }
        Ok(caller)
    }
}

fn unavailable(error: impl std::fmt::Display) -> Problem {
    tracing::error!(%error, "recommendation review storage unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

async fn read(
    State(api): State<Api>,
    Path(target): Path<Target>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let ScopedItem { item, index, .. } = api.load(&headers, target, false).await?;
    Ok(Json(json!({
        "revision": item.revision,
        "rule": item.rules[index],
        "status": item.status,
        "guardrails": item.guardrails,
    })))
}

async fn propose(
    State(api): State<Api>,
    Path(target): Path<Target>,
    headers: HeaderMap,
    Json(req): Json<Proposal>,
) -> Result<Json<Value>, Problem> {
    let ScopedItem {
        caller,
        mut item,
        index,
    } = api.load(&headers, target, true).await?;
    let conflict = |detail: &str| Problem::for_status(StatusCode::CONFLICT).with_detail(detail);
    if item.revision != req.base_revision || req.base_revision == 0 {
        return Err(conflict("review revision changed"));
    }
    if item.change.is_some() || item.rules[index].match_ == req.proposed {
        return Err(conflict("rule already applied or match unchanged"));
    }
    let invalid =
        |detail: &str| Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY).with_detail(detail);
    let mut rules = item.rules.clone();
    let previous = std::mem::replace(&mut rules[index].match_, req.proposed.clone());
    draft::validate(&rules).map_err(|errors| invalid(&errors.join("; ")))?;
    if uses_set(&req.proposed) {
        return Err(invalid("authored match must use inline criteria"));
    }

    // Lock the destination and its settings through the item CAS and audit insert.
    let tenant = Uuid::from_bytes(*caller.tenant.0.as_bytes());
    let mut tx = api
        .db
        .read_committed_tx(&TenantScope::one(tenant))
        .await
        .map_err(unavailable)?;
    let row: Option<(Option<DbJson<GroupProfile>>,)> = sqlx::query_as(
        "SELECT NULLIF(t.settings->'recommend_groups'->($2::uuid::text), 'null'::jsonb)
         FROM palisade.tenant t JOIN palisade.computer_group g ON g.tenant_id=t.id
         WHERE t.id=$1 AND g.id=$2 FOR SHARE OF t, g",
    )
    .bind(tenant)
    .bind(Uuid::from_bytes(*target.group.as_bytes()))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?;
    let (profile,) = row.ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    let profile = profile.map(|p| p.0).unwrap_or_default();
    profile.check().map_err(unavailable)?;

    let mut findings: Vec<_> = rules
        .iter()
        .flat_map(|r| guard::check_rule(r, &profile.guardrails))
        .collect();
    // Editing the rule text cannot change the baseline that originated it.
    findings.extend(
        item.guardrails
            .iter()
            .filter(|g| g.id == GuardId::UnverifiedBaseline)
            .cloned(),
    );
    // The previous replay and contextual checks describe a different body.
    // Persist the block so that earlier reviewers also require a fresh evaluation.
    let mut pending = profile.guardrails.result(
        GuardId::SimulationUnavailable,
        "authored match awaits destination evidence checks and replay".to_owned(),
    );
    pending.severity = Severity::Block;
    findings.push(pending);
    let mut audit = review::edit_with_settings(
        &mut item,
        rules,
        findings,
        None,
        &caller.created_by,
        api.clock.now(),
        &profile.guardrails,
    )
    .map_err(|e| conflict(&e.to_string()))?;
    item.authored_from_revision = Some(req.base_revision);
    audit.match_edit = Some(Box::new(MatchEdit {
        base_revision: req.base_revision,
        group: target.group,
        rule: target.rule,
        previous,
        proposed: req.proposed,
    }));
    let saved = save_items_in(&mut tx, caller.tenant, vec![item], vec![audit.clone()])
        .await
        .map_err(|e| match e {
            StoreError::Stale(_) => conflict("review revision changed"),
            _ => unavailable(e),
        })?;
    tx.commit().await.map_err(unavailable)?;
    Ok(Json(json!({"revision":saved[0].revision, "audit":audit})))
}

fn uses_set(tree: &Match) -> bool {
    matches!(tree, Match::Criterion(c) if c.set.is_some()) || tree.children().iter().any(uses_set)
}
