//! Resume a signed Learning window from one member's authenticated journal.
use std::collections::BTreeMap;

use palisade_policy::model::{AutoPromote, Mode};
use palisade_proto::events::{
    Event, EventType, LearningStatus, ModeChangeCause, Sha256Hex, Timestamp, Uuid7,
};

use super::{DbError, DeviceRecord, PgEnrolStore, uuid};
use crate::{
    db::TenantTx,
    enrol::{Authority, Published, publication},
    learning::close_review::{self, Expiry},
    problem::Problem,
};

pub(super) struct Reconnect<'a> {
    pub authority: &'a Authority,
    pub device: &'a DeviceRecord,
    pub group: Uuid7,
    pub membership_since: i64,
    pub now: Timestamp,
}

impl Reconnect<'_> {
    pub async fn review<'e>(
        &self,
        mut tx: TenantTx,
        new: impl Iterator<Item = &'e Event>,
    ) -> Result<TenantTx, DbError> {
        let mut windows = BTreeMap::<Sha256Hex, Vec<&Event>>::new();
        for event in new {
            let relevant = match event.event_type {
                EventType::PolicyModeChanged => event.mode_change.as_ref().is_some_and(|m| {
                    m.learning_ended
                        && m.old == Mode::Learning
                        && m.cause == ModeChangeCause::TimeBoxEnded
                }),
                EventType::LearningItem => event
                    .learning
                    .as_ref()
                    .is_some_and(|l| l.status == LearningStatus::Learned),
                _ => false,
            };
            if relevant
                && event.clock_synced
                && !palisade_proto::discovery::is_forwarded_event(event)
                && let Some(hash) = event.policy.as_ref().and_then(|p| p.hash)
            {
                windows.entry(hash).or_default().push(event);
            }
        }
        for (hash, events) in windows {
            tx = self.window(tx, hash, &events).await?;
        }
        Ok(tx)
    }

    async fn window(
        &self,
        mut tx: TenantTx,
        hash: Sha256Hex,
        events: &[&Event],
    ) -> Result<TenantTx, DbError> {
        let tenant = self.device.tenant;
        let group = self.group;
        let device = self.device.device;
        let bytes = hash.as_bytes().as_slice();
        let proven: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM palisade.device_learning_expiry WHERE
             tenant_id=$1 AND group_id=$2 AND bundle_hash=$3 AND device_id=$4 AND membership_since=$5)",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .bind(bytes)
        .bind(uuid(device.0))
        .bind(self.membership_since)
        .fetch_one(tx.conn())
        .await?;
        if !proven
            && !events
                .iter()
                .any(|e| e.event_type == EventType::PolicyModeChanged)
        {
            return Ok(tx);
        }

        // Journal insert holds the shared evidence lock. Upgrade before reading
        // publications so a new deny cannot race the destination evaluation.
        close_review::fence(&mut tx, tenant)
            .await
            .map_err(storage)?;

        // The old head is archived in the same transaction that replaces it.
        // An operator closure has its own intake and immutable receipt.
        let rows: Vec<(i64, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT version,envelope,(extract(epoch from published_at)*1000000)::bigint FROM (
                SELECT tenant_id,group_id,bundle_hash,version,envelope,published_at FROM palisade.published_policy
                UNION ALL
                SELECT tenant_id,group_id,bundle_hash,version,envelope,published_at FROM palisade.group_policy_archive
             ) p WHERE tenant_id=$1 AND group_id=$2 AND bundle_hash=$3 AND NOT EXISTS (
                SELECT FROM palisade.group_learning_end WHERE tenant_id=$1 AND group_id=$2 AND base_hash=$3)",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .bind(bytes)
        .fetch_all(tx.conn())
        .await?;
        let Ok([(version, envelope, published_at)]) = <[_; 1]>::try_from(rows) else {
            return Ok(tx);
        };
        let published = Published {
            version: u64::try_from(version)
                .map_err(|_| DbError("invalid publication version".into()))?,
            bundle_hash: hash,
            envelope: envelope.into(),
        };
        let verify = |p: &Published| match publication::verified_group(
            self.authority,
            p,
            tenant,
            group,
            self.now,
        ) {
            Ok(bundle) => Ok(Some(bundle)),
            Err(e) if e.status == axum::http::StatusCode::CONFLICT => Ok(None),
            Err(e) => Err(storage(e)),
        };
        let Some(base) = verify(&published)? else {
            return Ok(tx);
        };
        let policy = &base.body.document().policy;
        let options = &policy.mode_options;
        let Some(window) = &options.time_box else {
            return Ok(tx);
        };
        let deadline = window.until.0.saturating_mul(1_000_000);
        // The item does not date an initial-learning completion or a conditional
        // trigger. Only an unambiguous group time box authorizes this intake.
        if window.mode != Mode::Learning
            || !matches!(policy.mode, Mode::Audit | Mode::Enforce)
            || options.initial_learning_hours != 0
            || !options.learning.as_ref().is_some_and(|l| {
                l.auto_promote == AutoPromote::OnWindowEnd && l.triggers.is_empty()
            })
            || deadline > self.now.unix_micros()
            || self
                .membership_since
                .max(published_at)
                .max(base.header.generated_at)
                >= deadline
            || base.header.expires_at.is_some_and(|end| end <= deadline)
        {
            return Ok(tx);
        }
        if !proven {
            let marker = events.iter().find(|e| {
                e.event_type == EventType::PolicyModeChanged
                    && e.policy.as_ref().is_some_and(|p| {
                        p.version == Some(published.version)
                            && p.id.is_none_or(|id| id == policy.id)
                    })
                    && (deadline..=self.now.unix_micros()).contains(&e.ts.unix_micros())
                    && base
                        .header
                        .expires_at
                        .is_none_or(|end| e.ts.unix_micros() < end)
                    && e.mode_change.as_ref().is_some_and(|m| {
                        m.new == policy.mode
                            && m.until.is_none()
                            && m.reason.as_ref().map(|s| s.as_str()) == Some(window.reason.as_str())
                            && m.ticket.as_ref().map(|s| s.as_str()) == window.ticket.as_deref()
                    })
            });
            let Some(marker) = marker else { return Ok(tx) };
            sqlx::query(
                "INSERT INTO palisade.device_learning_expiry
                 (tenant_id, group_id, bundle_hash, device_id, membership_since, seq)
                 VALUES ($1, $2, $3, $4, $5, $6::text::numeric)",
            )
            .bind(uuid(tenant.0))
            .bind(uuid(group))
            .bind(bytes)
            .bind(uuid(device.0))
            .bind(self.membership_since)
            .bind(marker.seq.to_string())
            .execute(tx.conn())
            .await?;
        }

        let Some(head) = PgEnrolStore::published_in(&mut tx, tenant, group).await? else {
            return Ok(tx);
        };
        let successor = if head.bundle_hash != hash {
            let Some(current) = verify(&head)? else {
                return Ok(tx);
            };
            Some(current)
        } else {
            None
        };
        let current = successor.as_ref().unwrap_or(&base);
        if publication::require_current(current, self.now).is_err() {
            return Ok(tx);
        }
        let sequences = events
            .iter()
            .filter(|e| e.event_type == EventType::LearningItem)
            .map(|e| e.seq)
            .collect();
        let expiry = Expiry {
            successor,
            published_at,
            device,
            new_proof: !proven,
            sequences,
        };
        let (tx, _) = close_review::save(tx, tenant, group, &base, hash, self.now, Some(expiry))
            .await
            .map_err(storage)?;
        Ok(tx)
    }
}

fn storage(e: Problem) -> DbError {
    DbError(format!("Learning expiry review: {}", e.detail))
}
