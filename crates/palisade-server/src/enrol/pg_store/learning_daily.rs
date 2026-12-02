//! Periodic review of authenticated Learning observations, one transaction per group.
use std::{sync::Arc, time::Duration};

use palisade_policy::model::AutoPromote;
use palisade_proto::{
    events::{TenantId, Uuid7},
    pki::Clock,
};
use sqlx::types::Uuid;

use super::{DbError, PgEnrolStore, scope, sha256, ts, uuid, uuid7};
use crate::{
    db::Database,
    enrol::{Authority, publication},
    learning::close_review::{self, Trigger},
    problem::Problem,
    recommend::promote::{
        DAILY_INTERVAL_MICROS, PromotionTrigger, policy_auto_promote, should_auto_promote,
    },
};

pub(crate) struct Worker {
    pub db: Database,
    pub authority: Arc<Authority>,
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl Worker {
    pub(crate) async fn run(self, tenants: &[TenantId]) {
        let mut timer = tokio::time::interval(Duration::from_secs(60));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            for &tenant in tenants {
                if let Err(e) = self.tick(tenant).await {
                    tracing::error!(%e, tenant = %tenant.0, "could not list Daily learning groups");
                }
            }
        }
    }

    async fn tick(&self, tenant: TenantId) -> Result<(), DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let groups: Vec<Uuid> = sqlx::query_scalar(
            "SELECT g.id FROM palisade.computer_group g JOIN palisade.tenant t ON t.id=g.tenant_id
             LEFT JOIN palisade.group_learning_daily d ON (d.tenant_id,d.group_id)=(g.tenant_id,g.id)
             WHERE g.tenant_id=$1 AND t.status='active' AND
               (d.last_run_micros IS NULL OR d.last_run_micros <= $2)
               AND EXISTS (SELECT FROM palisade.agent_event e WHERE e.tenant_id=$1 AND e.group_id=g.id
                           AND e.envelope::jsonb->>'event_type'='learning.item')
             ORDER BY g.id",
        )
        .bind(uuid(tenant.0))
        .bind(self.clock.now().unix_micros().saturating_sub(DAILY_INTERVAL_MICROS))
        .fetch_all(tx.conn()).await?;
        tx.commit().await?;
        for group in groups {
            if let Err(e) = self.group(tenant, uuid7(group, "group_id")?).await {
                tracing::warn!(%e, tenant = %tenant.0, %group, "Daily learning review will retry");
            }
        }
        Ok(())
    }

    async fn group(&self, tenant: TenantId, group: Uuid7) -> Result<(), DbError> {
        let now = self.clock.now();
        let mut tx = self.db.read_committed_tx(&scope(tenant)).await?;
        // Recheck the interval while claiming the group. A concurrent startup
        // either skips this row or sees the committed cursor.
        let claimed: Option<Uuid> = sqlx::query_scalar(
            "SELECT g.id FROM palisade.computer_group g JOIN palisade.tenant t ON t.id=g.tenant_id
             WHERE g.tenant_id=$1 AND g.id=$2 AND t.status='active'
             FOR NO KEY UPDATE OF g SKIP LOCKED FOR SHARE OF t SKIP LOCKED",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_optional(tx.conn())
        .await?;
        if claimed.is_none() {
            return Ok(());
        }
        // A fresh READ COMMITTED statement also sees a worker that finished
        // between our claim statement's snapshot and its group row lock.
        let last: Option<i64> = sqlx::query_scalar(
            "SELECT last_run_micros FROM palisade.group_learning_daily WHERE tenant_id=$1 AND group_id=$2",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_optional(tx.conn()).await?;
        let last = last
            .map(|us| ts(us, "last Daily learning pass"))
            .transpose()?;
        if !should_auto_promote(AutoPromote::Daily, PromotionTrigger::DailyTick, last, now) {
            return Ok(());
        }
        close_review::fence(&mut tx, tenant)
            .await
            .map_err(storage)?;
        let Some(head) = PgEnrolStore::published_in(&mut tx, tenant, group).await? else {
            return Ok(());
        };
        let current = publication::verified_group(&self.authority, &head, tenant, group, now)
            .map_err(storage)?;
        publication::require_current(&current, now).map_err(storage)?;
        // Observation time, not upload order, determines eligibility. Revisit
        // retained digests so a late offline batch can join the next pass.
        let hashes: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT p.bundle_hash FROM (
                 SELECT bundle_hash FROM palisade.published_policy WHERE tenant_id=$1 AND group_id=$2
                 UNION
                 SELECT bundle_hash FROM palisade.group_policy_archive WHERE tenant_id=$1 AND group_id=$2
             ) p WHERE EXISTS (
                 SELECT FROM palisade.agent_event e WHERE e.tenant_id=$1 AND e.group_id=$2
                   AND e.envelope::jsonb->>'event_type'='learning.item'
                   AND e.envelope::jsonb#>>'{policy,hash}'=encode(p.bundle_hash,'hex')
                   AND e.envelope::jsonb#>>'{learning,status}'='learned' AND e.event_micros <= $3
             ) ORDER BY p.bundle_hash",
        )
        .bind(uuid(tenant.0)).bind(uuid(group)).bind(now.unix_micros())
        .fetch_all(tx.conn()).await?;
        let mut ran = false;
        for hash in hashes {
            let hash = sha256(&hash, "observed group policy digest")?;
            let Some((published, published_at, closed_at)) =
                PgEnrolStore::observed_policy_in(&mut tx, tenant, group, hash).await?
            else {
                continue;
            };
            let historical;
            let base = if hash == head.bundle_hash {
                &current
            } else {
                historical = match publication::verified_group(
                    &self.authority,
                    &published,
                    tenant,
                    group,
                    now,
                ) {
                    Ok(bundle) => bundle,
                    Err(e) if e.status == axum::http::StatusCode::CONFLICT => continue,
                    Err(e) => return Err(storage(e)),
                };
                &historical
            };
            if policy_auto_promote(base.body.document()) != AutoPromote::Daily {
                continue;
            }
            let trigger = Trigger::Daily {
                published_at,
                closed_at,
                successor: (hash != head.bundle_hash).then_some(&current),
            };
            (tx, _) = close_review::save(tx, tenant, group, base, hash, now, trigger)
                .await
                .map_err(storage)?;
            ran = true;
        }
        if ran {
            sqlx::query(
                "INSERT INTO palisade.group_learning_daily (tenant_id,group_id,last_run_micros) VALUES ($1,$2,$3)
                 ON CONFLICT (tenant_id,group_id) DO UPDATE SET last_run_micros=EXCLUDED.last_run_micros",
            )
            .bind(uuid(tenant.0))
            .bind(uuid(group))
            .bind(now.unix_micros())
            .execute(tx.conn()).await?;
        }
        tx.commit().await
    }
}

fn storage(e: Problem) -> DbError {
    DbError(format!("Daily learning review: {}", e.detail))
}
