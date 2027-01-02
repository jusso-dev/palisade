//! Transactional device lifecycle operations used by the production listeners.
use super::*;
use crate::enrol::store::{
    CodeEntry, DuplicateReason, PresentedCertificate, RevokedCertEntry, StaleCleanupReport,
};
use palisade_proto::comms::{ImageOrigin, RenewResponse};
use std::collections::BTreeSet;

impl PgEnrolStore {
    pub(in crate::enrol) async fn begin_enrol(
        &self,
        hash: &Sha256Hex,
        source: IpAddr,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Result<(CodeRecord, TenantTx), Result<CodeRefusal, DbError>> {
        let id: Option<Uuid> = sqlx::query_scalar("SELECT palisade.code_issuer($1)")
            .bind(hash.as_bytes().as_slice())
            .fetch_one(self.db.pool())
            .await
            .map_err(|e| Err(e.into()))?;
        let tenant =
            TenantId(uuid7(id.ok_or(Ok(CodeRefusal::Rejected))?, "code issuer").map_err(Err)?);
        let mut tx = self.db.tenant_tx(&scope(tenant)).await.map_err(Err)?;
        let code = Self::consume_in(&mut tx, tenant, hash, source, protection, now).await?;
        Ok((code, tx))
    }

    pub(in crate::enrol) async fn enrol_device(
        tx: &mut TenantTx,
        record: &DeviceRecord,
        meta: EnrolMetadata<'_>,
        replace: bool,
    ) -> Result<u64, DbError> {
        let tenant = uuid(record.tenant.0);
        let group = uuid(record.group);
        if replace {
            sqlx::query(
                "SELECT id FROM palisade.computer_group WHERE tenant_id=$1 AND id=$2 FOR UPDATE",
            )
            .bind(tenant)
            .bind(group)
            .execute(tx.conn())
            .await?;
        }
        Self::add_in(tx, record, meta).await?;
        if replace {
            let result = sqlx::query(
                "WITH retired AS (
                    UPDATE palisade.device SET revoked = true, replaced_by = $3
                    WHERE tenant_id = $1 AND group_id = $2 AND id <> $3
                      AND lower(hostname) = lower($4) AND NOT revoked
                    RETURNING id
                )
                UPDATE palisade.device_certificate
                SET revoked_at = 'epoch'::timestamptz + $5::bigint * interval '1 microsecond'
                WHERE tenant_id = $1 AND device_id IN (SELECT id FROM retired)
                  AND superseded_at IS NULL AND revoked_at IS NULL",
            )
            .bind(tenant)
            .bind(group)
            .bind(uuid(record.device.0))
            .bind(&record.hostname)
            .bind(record.enrolled_at.unix_micros())
            .execute(tx.conn())
            .await?;
            return Ok(result.rows_affected());
        }
        Ok(0)
    }

    /// Updates operator-managed directory metadata (`ou` and/or `tags`) on an
    /// active enrolled device inside `tx`.
    pub(crate) async fn update_directory_metadata(
        tx: &mut TenantTx,
        tenant: TenantId,
        device: HostId,
        ou: Option<&str>,
        tags: Option<&[String]>,
    ) -> Result<bool, DbError> {
        let done = sqlx::query(
            "UPDATE palisade.device
             SET ou = COALESCE($3, ou),
                 tags = COALESCE($4, tags)
             WHERE tenant_id = $1 AND id = $2 AND NOT revoked",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(device.0))
        .bind(ou)
        .bind(tags)
        .execute(tx.conn())
        .await?;
        Ok(done.rows_affected() == 1)
    }

    pub(in crate::enrol) async fn issuer(
        &self,
        cert: &PresentedCertificate,
    ) -> Result<Option<TenantId>, DbError> {
        let tenant: Option<Uuid> = sqlx::query_scalar("SELECT palisade.device_issuer($1,$2,$3)")
            .bind(uuid(cert.device.0))
            .bind(&cert.serial)
            .bind(cert.key_sha256.as_bytes().as_slice())
            .fetch_one(self.db.pool())
            .await?;
        tenant
            .map(|id| uuid7(id, "device issuer").map(TenantId))
            .transpose()
    }

    pub(crate) async fn codes(&self, tenant: TenantId) -> Result<Vec<CodeEntry>, DbError> {
        #[derive(FromRow)]
        struct Entry {
            code_hash: Vec<u8>,
            #[sqlx(flatten)]
            code: CodeRow,
        }
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let rows: Vec<Entry> = sqlx::query_as(
            "SELECT code_hash, group_id,
                    (extract(epoch FROM expires_at) * 1000000)::bigint AS expires_at_micros,
                    max_uses, uses, revoked, allowed_sources, require_hardware_key, permit_replace
             FROM palisade.registration_code WHERE tenant_id = $1 ORDER BY code_hash",
        )
        .bind(uuid(tenant.0))
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|e| {
                Ok(CodeEntry {
                    hash: sha256(&e.code_hash, "code hash")?,
                    record: e.code.into_record(tenant)?,
                })
            })
            .collect()
    }

    pub(in crate::enrol) async fn active_count(&self, tenant: TenantId) -> Result<usize, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM palisade.device WHERE tenant_id=$1 AND NOT revoked",
        )
        .bind(uuid(tenant.0))
        .fetch_one(tx.conn())
        .await?;
        tx.commit().await?;
        usize::try_from(count.max(1)).map_err(|_| DbError("device count overflow".into()))
    }

    pub(in crate::enrol) async fn devices(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<DeviceRecord>, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let rows: Vec<DeviceRow> =
            sqlx::query_as(concat!(device_rows!(), " WHERE tenant_id=$1 ORDER BY id"))
                .bind(uuid(tenant.0))
                .fetch_all(tx.conn())
                .await?;
        tx.commit().await?;
        rows.into_iter().map(DeviceRow::into_record).collect()
    }

    /// Active members of exactly one tenant and group in the caller's snapshot.
    pub async fn group_members(
        tx: &mut TenantTx,
        tenant: TenantId,
        group: Uuid7,
    ) -> Result<BTreeSet<HostId>, DbError> {
        let rows: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM palisade.device WHERE tenant_id=$1 AND group_id=$2 AND NOT revoked",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_all(tx.conn())
        .await?;
        rows.into_iter()
            .map(|id| uuid7(id, "device.id").map(HostId))
            .collect()
    }

    pub(in crate::enrol) async fn quarantine(
        &self,
        tenant: TenantId,
        device: HostId,
        set: bool,
    ) -> Result<bool, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let updated = sqlx::query(
            "UPDATE palisade.device SET quarantined = $3
             WHERE tenant_id = $1 AND id = $2 AND NOT revoked",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(device.0))
        .bind(set)
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(updated.rows_affected() == 1)
    }

    pub(in crate::enrol) async fn revocation_version(
        &self,
        tenant: TenantId,
    ) -> Result<u64, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let count:i64=sqlx::query_scalar(
            "SELECT count(*) FROM palisade.device_certificate WHERE tenant_id=$1 AND revoked_at IS NOT NULL",
        )
            .bind(uuid(tenant.0))
        .fetch_one(tx.conn())
        .await?;
        tx.commit().await?;
        u64::try_from(count).map_err(|_| DbError("invalid revocation count".into()))
    }

    pub(in crate::enrol) async fn revocations(
        &self,
        tenant: TenantId,
    ) -> Result<(u64, Vec<RevokedCertEntry>), DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let rows:Vec<(Uuid,Vec<u8>,i64)>=sqlx::query_as(
            "SELECT device_id, serial, (extract(epoch FROM revoked_at) * 1000000)::bigint
             FROM palisade.device_certificate
             WHERE tenant_id = $1 AND revoked_at IS NOT NULL ORDER BY revoked_at, device_id, serial",
        )
            .bind(uuid(tenant.0))
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        let entries = rows
            .into_iter()
            .map(|(id, serial, at)| {
                Ok(RevokedCertEntry {
                    tenant,
                    device: HostId(uuid7(id, "device.id")?),
                    serial,
                    revoked_at: ts(at, "revoked_at")?,
                })
            })
            .collect::<Result<Vec<_>, DbError>>()?;
        Ok((entries.len() as u64, entries))
    }

    pub(in crate::enrol) async fn sweep(
        &self,
        tenant: TenantId,
        now: Timestamp,
        stale: i64,
        delete: i64,
    ) -> Result<StaleCleanupReport, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let deleted: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM palisade.device
             WHERE tenant_id = $1 AND NOT revoked AND coalesce(last_seen, enrolled_at)
                 <= 'epoch'::timestamptz + $2::bigint * interval '1 microsecond'
             RETURNING id",
        )
        .bind(uuid(tenant.0))
        .bind(now.unix_micros().saturating_sub(delete))
        .fetch_all(tx.conn())
        .await?;
        let marked:Vec<Uuid>=sqlx::query_scalar(
            "UPDATE palisade.device
             SET stale_at = 'epoch'::timestamptz + $3::bigint * interval '1 microsecond'
             WHERE tenant_id = $1 AND NOT revoked AND stale_at IS NULL AND coalesce(last_seen, enrolled_at)
                 <= 'epoch'::timestamptz + $2::bigint * interval '1 microsecond'
             RETURNING id",
        )
            .bind(uuid(tenant.0))
        .bind(now.unix_micros().saturating_sub(stale))
        .bind(now.unix_micros())
        .fetch_all(tx.conn())
        .await?;
        let ids = |rows: Vec<Uuid>| {
            rows.into_iter()
                .map(|id| uuid7(id, "device.id").map(HostId))
                .collect::<Result<Vec<_>, _>>()
        };
        let report = StaleCleanupReport {
            deleted: ids(deleted)?,
            marked_stale: ids(marked)?,
        };
        tx.commit().await?;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::enrol) async fn check_in(
        &self,
        device: &DeviceRecord,
        now: Timestamp,
        origin: Option<ImageOrigin>,
        ip: Option<IpAddr>,
        smbios: Option<&str>,
        macs: &[String],
        window: i64,
        quarantine: bool,
        report: &palisade_proto::comms::CheckIn,
    ) -> Result<Option<(DeviceRecord, Option<DuplicateReason>)>, DbError> {
        let mut tx = self.db.tenant_tx(&scope(device.tenant)).await?;
        let row: Option<DeviceRow> = sqlx::query_as(concat!(
            device_rows!(),
            " WHERE tenant_id=$1 AND id=$2 AND cert_serial=$3 AND NOT revoked FOR UPDATE"
        ))
        .bind(uuid(device.tenant.0))
        .bind(uuid(device.device.0))
        .bind(&device.serial)
        .fetch_optional(tx.conn())
        .await?;
        let Some(row) = row else { return Ok(None) };
        let mut record = row.into_record()?;
        let reason =
            ip.and_then(|ip| record.check_fingerprint(now, ip, smbios, macs, window, quarantine));
        let parent = match origin {
            Some(ImageOrigin::Template(id)) => Some(uuid(id.0)),
            _ => None,
        };
        sqlx::query(
            "UPDATE palisade.device d
             SET last_seen = greatest(last_seen, 'epoch'::timestamptz + $3::bigint * interval '1 microsecond'),
                 smbios_uuid = $4, macs = $5, last_ip = $6, duplicate_suspected = $7,
                 quarantined = $8, stale_at = CASE WHEN $9 THEN NULL ELSE stale_at END,
                 vdi_clone = vdi_clone OR $10,
                 agent_version = $12, os_build = coalesce($13, os_build),
                 reported_policy_version = $14, reported_bundle_hash = $15,
                 template_id = coalesce(template_id, (
                     SELECT p.id FROM palisade.device p
                     WHERE p.tenant_id = d.tenant_id AND p.group_id = d.group_id
                       AND p.id = $11 AND p.id <> d.id))
             WHERE tenant_id = $1 AND id = $2",
        )
            .bind(uuid(device.tenant.0))
        .bind(uuid(device.device.0))
        .bind(now.unix_micros())
        .bind(&record.smbios_uuid)
            .bind(&record.macs)
        .bind(record.last_ip.map(|v|v.to_string()))
        .bind(record.duplicate_suspected)
        .bind(record.quarantined)
        .bind(ip.is_some())
        .bind(origin.is_some())
        .bind(parent)
        .bind(Some(report.agent_version.as_str()).filter(|v| !v.is_empty()))
        .bind(report.os_build.as_ref().map(|v| v.as_str()).filter(|v| !v.is_empty()))
        .bind(report.policy_version.and_then(|v| i64::try_from(v).ok()))
        .bind(report.bundle_hash.map(|h| h.as_bytes().to_vec()))
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(Some((record, reason)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::enrol) async fn rotate_current(
        &self,
        expected: &DeviceRecord,
        key: Sha256Hex,
        serial: &[u8],
        protection: KeyProtection,
        not_after: Timestamp,
        now: Timestamp,
        recovery: Option<(Timestamp, &RenewResponse)>,
        grace: Option<i64>,
    ) -> Result<bool, DbError> {
        if expected.key_protection == KeyProtection::Hardware
            && protection != KeyProtection::Hardware
        {
            return Ok(false);
        }
        let mut tx = self.db.tenant_tx(&scope(expected.tenant)).await?;
        let updated = sqlx::query(
            "UPDATE palisade.device
             SET key_sha256 = $5, cert_serial = $6, key_protection = $7,
                 cert_expires_at = 'epoch'::timestamptz + $8::bigint * interval '1 microsecond',
                 last_seen = CASE WHEN $9::bigint IS NULL THEN last_seen
                     ELSE 'epoch'::timestamptz + $10::bigint * interval '1 microsecond' END,
                 stale_at = CASE WHEN $9 IS NULL THEN stale_at ELSE NULL END
             WHERE tenant_id = $1 AND id = $2 AND NOT revoked AND cert_serial = $3 AND key_sha256 = $4
               AND (key_protection <> 'hardware' OR $7 = 'hardware')
               AND ($9 IS NULL OR $10 - (extract(epoch FROM cert_expires_at) * 1000000)::bigint BETWEEN 0 AND $9)",
        )
            .bind(uuid(expected.tenant.0))
        .bind(uuid(expected.device.0))
        .bind(&expected.serial)
        .bind(expected.key_sha256.as_bytes().as_slice())
            .bind(key.as_bytes().as_slice())
        .bind(serial)
        .bind(protection_str(protection))
        .bind(not_after.unix_micros())
        .bind(grace)
        .bind(now.unix_micros())
        .execute(tx.conn())
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(false);
        }
        Self::rotate_history(
            &mut tx,
            expected.tenant,
            expected.device,
            key,
            serial,
            protection,
            now,
        )
        .await?;
        if let Some((until, response)) = recovery {
            sqlx::query(
                "UPDATE palisade.device_certificate
                 SET recovery_until = 'epoch'::timestamptz + $4::bigint * interval '1 microsecond',
                     renewal_response = $5
                 WHERE tenant_id = $1 AND device_id = $2 AND serial = $3",
            )
            .bind(uuid(expected.tenant.0))
            .bind(uuid(expected.device.0))
            .bind(&expected.serial)
            .bind(until.unix_micros())
            .bind(sqlx::types::Json(response))
            .execute(tx.conn())
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub(in crate::enrol) async fn recover(
        &self,
        tenant: TenantId,
        old: &PresentedCertificate,
        new_key: &Sha256Hex,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Result<Option<Arc<RenewResponse>>, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let reply: Option<sqlx::types::Json<RenewResponse>> = sqlx::query_scalar(
            "SELECT c.renewal_response FROM palisade.device_certificate c
             JOIN palisade.device d ON (d.tenant_id, d.id) = (c.tenant_id, c.device_id)
             WHERE c.tenant_id = $1 AND c.device_id = $2 AND c.serial = $3 AND c.key_sha256 = $4
               AND d.key_sha256 = $5 AND d.key_protection = $6 AND NOT d.revoked
               AND c.recovery_until > 'epoch'::timestamptz + $7::bigint * interval '1 microsecond'",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(old.device.0))
        .bind(&old.serial)
        .bind(old.key_sha256.as_bytes().as_slice())
        .bind(new_key.as_bytes().as_slice())
        .bind(protection_str(protection))
        .bind(now.unix_micros())
        .fetch_optional(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(reply.map(|r| Arc::new(r.0)))
    }
}
