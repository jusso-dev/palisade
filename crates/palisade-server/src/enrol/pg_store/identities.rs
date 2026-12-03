//! Tenant-scoped file identities. Serialize negotiation and upload batches within a
//! tenant so competing devices agree on claim ownership, the version and the receipt.
use super::{DbError, DeviceRecord, PgEnrolStore, TenantTx, Uuid, scope, uuid};
use crate::enrol::{
    Refusal,
    repo::{CLAIM_TTL_MICROS, MAX_CLAIMS_PER_TENANT, MAX_REFRESHES, Stored},
};
use palisade_proto::{
    comms::repo::{HaveIdentities, IdentityContent, IdentityUpload, LibVersion},
    events::{Sha256Hex, TenantId, Timestamp},
};
use std::collections::BTreeSet;
use tokio_stream::{Stream, StreamExt};

fn version(raw: &str) -> Result<LibVersion, DbError> {
    LibVersion::new(raw).map_err(|_| DbError("invalid stored identity library version".into()))
}

impl PgEnrolStore {
    /// Read requested hashes on this snapshot, with stored byte lengths for scan budgets.
    pub(crate) fn file_identities_in<'a>(
        tx: &'a mut TenantTx,
        tenant: TenantId,
        hashes: &'a [Vec<u8>],
    ) -> impl Stream<Item = Result<Option<(Sha256Hex, IdentityContent, usize)>, DbError>> + Unpin + 'a
    {
        sqlx::query_as::<_, (Vec<u8>, Option<String>)>(
            "SELECT wanted.sha256,i.content FROM unnest($2::bytea[]) AS wanted(sha256)
             LEFT JOIN palisade.file_identity i ON i.tenant_id=$1 AND i.sha256=wanted.sha256
             ORDER BY wanted.sha256",
        )
        .bind(uuid(tenant.0))
        .bind(hashes)
        .fetch(tx.conn())
        .map(|row| {
            let (hash, raw) = row?;
            let Some(raw) = raw else { return Ok(None) };
            let hash = super::sha256(&hash, "file_identity")?;
            let content: IdentityContent =
                serde_json::from_str(&raw).map_err(|e| DbError(e.to_string()))?;
            if content.sha256() != Some(hash) || content.lib_version().is_none() {
                return Err(DbError("invalid stored file identity".into()));
            }
            Ok(Some((hash, content, raw.len())))
        })
    }

    pub(in crate::enrol) async fn identity_tx(
        &self,
        device: &DeviceRecord,
    ) -> Result<TenantTx, Refusal> {
        let mut tx = self.db.tenant_tx(&scope(device.tenant)).await?;
        let current = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM palisade.device WHERE tenant_id=$1 AND id=$2 AND NOT revoked
               AND cert_serial=$3 AND key_sha256=$4 FOR SHARE",
        )
        .bind(uuid(device.tenant.0))
        .bind(uuid(device.device.0))
        .bind(&device.serial)
        .bind(device.key_sha256.as_bytes().as_slice())
        .fetch_optional(tx.conn())
        .await
        .map_err(DbError::from)?;
        if current.is_none() {
            return Err(Refusal::Rejected);
        }
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 64))")
            .bind(uuid(device.tenant.0))
            .execute(tx.conn())
            .await
            .map_err(DbError::from)?;
        Ok(tx)
    }

    pub(in crate::enrol) async fn claim_identities(
        &self,
        device: &DeviceRecord,
        request: &HaveIdentities,
        now: Timestamp,
    ) -> Result<Option<Vec<Sha256Hex>>, Refusal> {
        let mut tx = self.identity_tx(device).await?;
        let tenant = uuid(device.tenant.0);
        let host = uuid(device.device.0);
        let mut missing: BTreeSet<_> = request.hashes.iter().copied().collect();
        let hashes: Vec<_> = missing.iter().map(|h| h.as_bytes().to_vec()).collect();
        let known: Vec<(Vec<u8>, String)> = sqlx::query_as(
            "SELECT sha256,lib_version FROM palisade.file_identity
             WHERE tenant_id=$1 AND sha256=ANY($2)",
        )
        .bind(tenant)
        .bind(&hashes)
        .fetch_all(tx.conn())
        .await
        .map_err(DbError::from)?;
        for (hash, lib) in known {
            if !version(&lib)?.cmp_numbers(&request.lib_version).is_lt() {
                missing.remove(&super::sha256(&hash, "file_identity")?);
            }
        }
        if missing.is_empty() {
            return Ok(Some(Vec::new()));
        }
        sqlx::query(
            "DELETE FROM palisade.file_identity_claim WHERE tenant_id=$1 AND expires_micros <= $2",
        )
        .bind(tenant)
        .bind(now.unix_micros())
        .execute(tx.conn())
        .await
        .map_err(DbError::from)?;
        let hashes: Vec<_> = missing.iter().map(|h| h.as_bytes().to_vec()).collect();
        let mut write = missing.clone();
        let claims: Vec<(Vec<u8>, Uuid, String)> = sqlx::query_as(
            "SELECT sha256,device_id,lib_version FROM palisade.file_identity_claim
             WHERE tenant_id=$1 AND sha256=ANY($2)",
        )
        .bind(tenant)
        .bind(&hashes)
        .fetch_all(tx.conn())
        .await
        .map_err(DbError::from)?;
        let new = missing.len() - claims.len();
        for (hash, owner, lib) in claims {
            let hash = super::sha256(&hash, "file_identity_claim")?;
            if owner != host {
                return Ok(None);
            }
            if !version(&lib)?.cmp_numbers(&request.lib_version).is_lt() {
                write.remove(&hash);
            }
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM palisade.file_identity_claim WHERE tenant_id=$1",
        )
        .bind(tenant)
        .fetch_one(tx.conn())
        .await
        .map_err(DbError::from)?;
        if usize::try_from(count)
            .unwrap_or(usize::MAX)
            .saturating_add(new)
            > MAX_CLAIMS_PER_TENANT
        {
            return Ok(None);
        }
        let hashes: Vec<_> = write.iter().map(|h| h.as_bytes().to_vec()).collect();
        sqlx::query(
            "INSERT INTO palisade.file_identity_claim (tenant_id,device_id,sha256,lib_version,expires_micros)
             SELECT $1,$2,unnest($3::bytea[]),$4,$5 ON CONFLICT (tenant_id,sha256)
             DO UPDATE SET lib_version=EXCLUDED.lib_version",
        )
        .bind(tenant)
        .bind(host)
        .bind(&hashes)
        .bind(request.lib_version.as_str())
        .bind(now.unix_micros().saturating_add(CLAIM_TTL_MICROS))
        .execute(tx.conn())
        .await
        .map_err(DbError::from)?;
        tx.commit().await?;
        Ok(Some(missing.into_iter().collect()))
    }

    pub(in crate::enrol) async fn store_identity(
        tx: &mut TenantTx,
        device: &DeviceRecord,
        upload: &IdentityUpload,
        lib: &LibVersion,
        now: Timestamp,
    ) -> Result<Stored, DbError> {
        let tenant = uuid(device.tenant.0);
        let host = uuid(device.device.0);
        let hash = upload.sha256.as_bytes().as_slice();
        let claim: Option<String> = sqlx::query_scalar(
            "SELECT lib_version FROM palisade.file_identity_claim WHERE tenant_id=$1 AND sha256=$2",
        )
        .bind(tenant)
        .bind(hash)
        .fetch_optional(tx.conn())
        .await?;
        if let Some(claim) = claim
            && !lib.cmp_numbers(&version(&claim)?).is_lt()
        {
            sqlx::query(
                "DELETE FROM palisade.file_identity_claim WHERE tenant_id=$1 AND sha256=$2",
            )
            .bind(tenant)
            .bind(hash)
            .execute(tx.conn())
            .await?;
        }
        let refresh = upload.refresh && Self::retire_refresh(tx, device, &upload.sha256).await?;
        let old: Option<String> = sqlx::query_scalar(
            "SELECT lib_version FROM palisade.file_identity WHERE tenant_id=$1 AND sha256=$2",
        )
        .bind(tenant)
        .bind(hash)
        .fetch_optional(tx.conn())
        .await?;
        let old = old.as_deref().map(version).transpose()?;
        let receipt = Stored::for_upload(old.as_ref(), lib, refresh);
        if receipt == Stored::New {
            sqlx::query(
                "INSERT INTO palisade.file_identity (tenant_id,sha256,lib_version,content,first_stored_micros)
                 VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id,sha256) DO UPDATE
                 SET lib_version=EXCLUDED.lib_version, content=EXCLUDED.content",
            )
            .bind(tenant)
            .bind(hash)
            .bind(lib.as_str())
            .bind(serde_json::to_string(&upload.content).map_err(|e| DbError(e.to_string()))?)
            .bind(now.unix_micros())
            .execute(tx.conn())
            .await?;
        }
        if let Some(observation) = &upload.observation {
            if let Some(at) = observation.first_seen.filter(|at| *at <= now) {
                sqlx::query("SELECT palisade.observe_file($1,$2,$3,
                    CASE WHEN counter_group_since>$4 THEN -1 ELSE coalesce(counter_group_since,0) END,$4,$4)
                    FROM palisade.device WHERE tenant_id=$1 AND id=$2")
                    .bind(tenant).bind(host).bind(hash).bind(at.unix_micros()).execute(tx.conn()).await?;
            }
            sqlx::query(
                "INSERT INTO palisade.file_observation (tenant_id,device_id,sha256,observation)
                 VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id,device_id,sha256) DO UPDATE
                 SET observation=EXCLUDED.observation",
            )
            .bind(tenant)
            .bind(host)
            .bind(hash)
            .bind(serde_json::to_string(observation).map_err(|e| DbError(e.to_string()))?)
            .execute(tx.conn())
            .await?;
        }
        Ok(receipt)
    }

    pub(in crate::enrol) async fn grant_refreshes(
        &self,
        device: &DeviceRecord,
        hashes: &[Sha256Hex],
    ) -> Result<BTreeSet<Sha256Hex>, Refusal> {
        let mut tx = self.identity_tx(device).await?;
        let tenant = uuid(device.tenant.0);
        let host = uuid(device.device.0);
        let requested: Vec<_> = hashes.iter().map(|h| h.as_bytes().to_vec()).collect();
        let (count, existing): (i64, Vec<Vec<u8>>) = sqlx::query_as(
            "SELECT count(*), coalesce(array_agg(sha256) FILTER (
                 WHERE device_id=$2 AND sha256=ANY($3)), ARRAY[]::bytea[])
             FROM palisade.file_identity_refresh WHERE tenant_id=$1",
        )
        .bind(tenant)
        .bind(host)
        .bind(&requested)
        .fetch_one(tx.conn())
        .await
        .map_err(DbError::from)?;
        let room = MAX_REFRESHES.saturating_sub(usize::try_from(count).unwrap_or(usize::MAX));
        let mut allowed = existing
            .iter()
            .map(|h| super::sha256(h, "file_identity_refresh"))
            .collect::<Result<BTreeSet<_>, _>>()?;
        // Spend remaining slots in command order. Duplicate requests consume one slot.
        let mut new = Vec::new();
        for hash in hashes {
            if new.len() < room && allowed.insert(*hash) {
                new.push(hash.as_bytes().to_vec());
            }
        }
        sqlx::query(
            "INSERT INTO palisade.file_identity_refresh (tenant_id,device_id,sha256)
             SELECT $1,$2,unnest($3::bytea[])",
        )
        .bind(tenant)
        .bind(host)
        .bind(&new)
        .execute(tx.conn())
        .await
        .map_err(DbError::from)?;
        tx.commit().await?;
        Ok(allowed)
    }

    pub(in crate::enrol) async fn retire_refresh(
        tx: &mut TenantTx,
        device: &DeviceRecord,
        hash: &Sha256Hex,
    ) -> Result<bool, DbError> {
        let removed = sqlx::query(
            "DELETE FROM palisade.file_identity_refresh WHERE tenant_id=$1 AND device_id=$2 AND sha256=$3",
        )
        .bind(uuid(device.tenant.0))
        .bind(uuid(device.device.0))
        .bind(hash.as_bytes().as_slice())
        .execute(tx.conn())
        .await?;
        Ok(removed.rows_affected() > 0)
    }
}
