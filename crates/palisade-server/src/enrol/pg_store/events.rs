//! Persist a certificate-authenticated batch as one transaction. The device lock
//! serializes neighboring chain checks, renewal and group changes with ingestion.
use std::collections::HashSet;

use super::{DbError, DeviceRecord, PgEnrolStore, learning_expiry::Reconnect, scope, uuid, uuid7};
use crate::enrol::Authority;
use crate::enrol::events::{Batch, Stored};
use palisade_proto::comms::ingest::EventAck;
use palisade_proto::events::Timestamp;
use sha2::{Digest, Sha256};

impl PgEnrolStore {
    pub(in crate::enrol) async fn ingest_events(
        &self,
        device: &DeviceRecord,
        batch: &Batch,
        authority: &Authority,
        now: Timestamp,
    ) -> Result<Option<(EventAck, HashSet<u64>)>, DbError> {
        let mut tx = self.db.read_committed_tx(&scope(device.tenant)).await?;
        let tenant = uuid(device.tenant.0);
        let host = uuid(device.device.0);
        let group = Self::lock_device_group(&mut tx, device).await?;
        let Some((group, membership_since)) = group else {
            return Ok(None);
        };
        let mut sequences = Vec::new();
        let mut timestamps = Vec::new();
        let mut replayable = Vec::new();
        let mut digests = Vec::new();
        let mut previous = Vec::new();
        let mut envelopes = Vec::new();
        for event in batch.events() {
            let envelope = event
                .to_canonical_json()
                .map_err(|e| DbError(e.to_string()))?;
            digests.push(Sha256::digest(envelope.as_bytes()).to_vec());
            previous.push(event.prev_hash.map(|h| h.as_bytes().to_vec()));
            sequences.push(event.seq.to_string());
            timestamps.push(event.ts.unix_micros());
            replayable.push(crate::lookback::replay::is_replayable(event));
            envelopes.push(envelope);
        }
        let inserted: Vec<String> = sqlx::query_scalar(
            "INSERT INTO palisade.agent_event
             (tenant_id,device_id,group_id,seq,event_micros,replayable,digest,prev_hash,envelope,received_micros,
              metric_hash,metric_first,metric_last,metric_runs,metric_user,metric_period)
             SELECT $1,$2,$3,seq::numeric,ts,replayable,digest,prev_hash,envelope,$11,
                    m.hash,m.first_at,m.last_at,m.runs,m.user_hash,m.period
             FROM unnest($4::text[], $5::bigint[], $6::boolean[], $7::bytea[], $8::bytea[], $9::text[])
                AS e(seq,ts,replayable,digest,prev_hash,envelope)
             LEFT JOIN LATERAL palisade.file_decision_metric($1,e.envelope,e.ts,$10,$11) m ON true
             WHERE NOT EXISTS (SELECT FROM palisade.retired_event_sequence r
                WHERE r.tenant_id=$1 AND r.device_id=$2 AND r.block=div(e.seq::numeric,1024)::bigint
                  AND get_bit(r.claimed,mod(e.seq::numeric,1024)::integer)=1)
             ON CONFLICT (tenant_id,device_id,seq) DO NOTHING RETURNING seq::text",
        )
        .bind(tenant)
        .bind(host)
        .bind(group)
        .bind(sequences)
        .bind(timestamps)
        .bind(replayable)
        .bind(digests)
        .bind(previous)
        .bind(envelopes)
        .bind(membership_since.unwrap_or(0))
        .bind(now.unix_micros())
        .fetch_all(tx.conn())
        .await?;
        // Check both sides of new entries, including a successor that arrived
        // in an earlier priority batch. Preserve both envelopes on a break.
        let broken: Vec<String> = sqlx::query_scalar(
            "WITH inserted AS (SELECT unnest($3::text[])::numeric AS seq),
                  links AS (SELECT seq FROM inserted UNION SELECT seq+1 FROM inserted)
             SELECT e.seq::text FROM links l
             JOIN palisade.agent_event e ON e.tenant_id=$1 AND e.device_id=$2 AND e.seq=l.seq
             JOIN palisade.agent_event p ON p.tenant_id=$1 AND p.device_id=$2 AND p.seq=l.seq-1
             WHERE e.prev_hash IS DISTINCT FROM p.digest",
        )
        .bind(tenant)
        .bind(host)
        .bind(&inserted)
        .fetch_all(tx.conn())
        .await?;
        let new: HashSet<_> = inserted.into_iter().collect();
        let reconnect = Reconnect {
            authority,
            device,
            group: uuid7(group, "device.group_id")?,
            membership_since: membership_since
                .unwrap_or(i64::MIN)
                .max(device.enrolled_at.unix_micros()),
            now,
        };
        let tx = reconnect
            .review(
                tx,
                batch.events().filter(|e| new.contains(&e.seq.to_string())),
            )
            .await?;
        tx.commit().await?;
        for seq in broken {
            tracing::warn!(event="events.chain_break", %tenant, device=%host, %seq,
                "event prev_hash does not match predecessor canonical digest");
        }
        let ack = batch.acknowledge(device.device, |event| {
            Ok(if new.contains(&event.seq.to_string()) {
                Stored::New
            } else {
                Stored::Duplicate
            })
        });
        // The newly stored sequence numbers, for syslog forwarding (#198).
        let new = new.iter().filter_map(|s| s.parse().ok()).collect();
        Ok(Some((ack, new)))
    }
}
