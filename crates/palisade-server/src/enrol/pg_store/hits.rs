//! Authenticated counter history. Preserve same-second conflicts and deduplicate retries.
use super::{DbError, DeviceRecord, PgEnrolStore, TenantTx, scope, uuid, uuid7};
use crate::analytics::{GroupUsage, RuleUsage};
use palisade_policy::{
    lifecycle::counters::HitReport,
    model::{PolicyDocument, RuleId},
};
use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use sha2::{Digest, Sha256};
use sqlx::{
    FromRow,
    types::{Json, Uuid},
};
use std::collections::{BTreeMap, BTreeSet};
use tokio_stream::StreamExt;

#[derive(FromRow)]
struct StoredReport {
    device_id: Uuid,
    digest: Vec<u8>,
    report: Json<HitReport>,
    current_membership: bool,
    membership_since: Option<i64>,
    enrolled_at: i64,
}

impl PgEnrolStore {
    pub(in crate::enrol) async fn record_hits(
        &self,
        device: &DeviceRecord,
        report: &HitReport,
    ) -> Result<bool, DbError> {
        let bytes = serde_json::to_vec(report).map_err(|e| DbError(e.to_string()))?;
        let digest = Sha256::digest(&bytes);
        let mut tx = self.db.tenant_tx(&scope(device.tenant)).await?;
        let Some((group, membership_since)) = Self::lock_device_group(&mut tx, device).await?
        else {
            return Ok(false);
        };
        sqlx::query(
            "INSERT INTO palisade.rule_hit_report (tenant_id,device_id,group_id,digest,report,membership_since)
             VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (tenant_id,device_id,digest) DO NOTHING",
        )
        .bind(uuid(device.tenant.0))
        .bind(uuid(device.device.0))
        .bind(group)
        .bind(digest.as_slice())
        .bind(Json(report))
        .bind(membership_since)
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(in crate::enrol) async fn rule_usage(
        tx: &mut TenantTx,
        tenant: TenantId,
        group: Uuid7,
        doc: &PolicyDocument,
        members: &BTreeSet<HostId>,
        now: Timestamp,
        required_bundle: Option<(&str, Timestamp)>,
    ) -> Result<BTreeMap<RuleId, RuleUsage>, DbError> {
        let mut usage = GroupUsage::new(doc, members, now);
        let required_hash = required_bundle.map(|(hash, generated)| {
            // The observed interval cannot predate the signed bundle.
            let micros = generated.unix_micros();
            let first_second =
                micros.div_euclid(1_000_000) + i64::from(micros.rem_euclid(1_000_000) != 0);
            usage.require_observation_after(palisade_policy::model::Timestamp(first_second));
            hash
        });
        let mut rows = sqlx::query_as::<_, StoredReport>(
            "SELECT r.device_id, r.digest, r.report, r.membership_since,
                    r.membership_since IS NOT DISTINCT FROM d.counter_group_since AS current_membership,
                    (EXTRACT(EPOCH FROM d.enrolled_at) * 1000000)::bigint AS enrolled_at
             FROM palisade.rule_hit_report r
             JOIN palisade.device d ON (d.tenant_id,d.id)=(r.tenant_id,r.device_id)
             WHERE r.tenant_id=$1 AND r.group_id=$2",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch(tx.conn());
        while let Some(row) = rows.try_next().await? {
            let host = HostId(uuid7(row.device_id, "rule_hit_report.device_id")?);
            let mut report = row.report.0;
            if let Some(since) = row.membership_since {
                restrict_to_membership(&mut report, since);
            } else if let Some(start) = &mut report.observed_since {
                // Never count time before the device's first enrollment as observed.
                let enrolled = row.enrolled_at.div_euclid(1_000_000)
                    + i64::from(row.enrolled_at.rem_euclid(1_000_000) != 0);
                start.0 = start.0.max(enrolled);
            }
            // A revision number may be reused in another bundle. Legacy or
            // different-bundle reports can disprove inactivity, never prove it.
            if required_hash.is_some_and(|hash| {
                report.bundle_hash.as_deref() != Some(hash)
                    || report.policy_id != doc.policy.id
                    || report.revision != doc.policy.revision
                    || report.snapshot
            }) {
                report.observed_since = None;
            }
            if (row.membership_since.is_some() || required_hash.is_some())
                && row.current_membership
                && members.contains(&host)
                && report.observed_since.is_none()
            {
                // A later report cannot retroactively establish coverage through this gap.
                usage.require_observation_after(report.at);
            }
            usage.record(host, &report, row.digest, row.current_membership);
        }
        Ok(usage.finish())
    }
}

// A queued report can arrive after a move. Retain dated matches inside the
// membership, but only attribute deltas from a counter period begun inside it.
fn restrict_to_membership(report: &mut HitReport, since: i64) {
    let belongs = |t: palisade_policy::model::Timestamp| {
        t.0.checked_mul(1_000_000)
            .is_some_and(|micros| micros >= since)
    };
    let continuous = report
        .observed_since
        .is_some_and(|start| belongs(start) && start <= report.at);
    if !continuous {
        report.observed_since = None;
    }
    report.rules.retain_mut(|rule| {
        if !continuous {
            rule.hits_since_report = 0;
        }
        if rule
            .last_matched_at
            .is_some_and(|t| belongs(t) && t <= report.at)
        {
            return true;
        }
        // Restored totals can include matches from a prior group. A positive
        // delta or ambiguous match time inside a known period still bars retirement.
        let ambiguous = rule.last_matched_at.is_none_or(|t| t > report.at);
        rule.last_matched_at = None;
        continuous && (rule.hits_since_report > 0 || ambiguous)
    });
}
