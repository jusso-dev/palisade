//! PostgreSQL persistence for break-glass unlock state (#222): recovery
//! approvals (`0026_recovery_approval.sql`), standard unlock tokens, group
//! stop-code hashes, escrowed daily secrets, pending lockout resets, pending
//! release commands, and append-only audit entries (`0044_unlock_store.sql`),
//! and four-eyes pending release requests
//! (`0056_device_pending_release_request.sql`).
//! Each change commits its audit entry in the same tenant-scoped transaction.
use super::*;
use crate::db::{Database, DbError, TenantScope, TenantTx};
use serde::de::Error as _;
use sqlx::types::Uuid;

pub(super) enum RecoveryStore {
    Memory,
    Production {
        db: Option<Database>,
        stable_kek: bool,
    },
}

impl RecoveryStore {
    pub(super) fn database(&self) -> Option<&Database> {
        match self {
            Self::Production { db, .. } => db.as_ref(),
            Self::Memory => None,
        }
    }

    pub(super) fn require_issuance(&self) -> Result<(), UnlockError> {
        match self {
            Self::Memory
            | Self::Production {
                db: Some(_),
                stable_kek: true,
            } => Ok(()),
            _ => Err(UnlockError::Storage),
        }
    }
}

pub(super) mod kid {
    use super::*;
    pub fn serialize<S: serde::Serializer>(kid: &Kid, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(kid)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Kid, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
}

pub(super) mod operations {
    use super::*;
    pub fn serialize<S: serde::Serializer>(ops: &Operations, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u16(ops.bits())
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Operations, D::Error> {
        Operations::from_bits(u16::deserialize(d)?)
            .ok_or_else(|| D::Error::custom("invalid operations"))
    }
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

fn uuid7(id: Uuid) -> Result<Uuid7, UnlockError> {
    Uuid7::from_bytes(*id.as_bytes()).ok_or(UnlockError::Storage)
}

fn encode(value: &impl Serialize) -> Result<String, UnlockError> {
    serde_json::to_string(value).map_err(|_| UnlockError::Storage)
}

fn decode<T: serde::de::DeserializeOwned>(json: String) -> Result<T, UnlockError> {
    serde_json::from_str(&json).map_err(|_| UnlockError::Storage)
}

impl From<DbError> for UnlockError {
    fn from(_: DbError) -> Self {
        Self::Storage
    }
}
impl From<sqlx::Error> for UnlockError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

async fn begin(db: &Database, tenant: TenantId) -> Result<TenantTx, UnlockError> {
    Ok(db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?)
}

async fn recovery_audit(
    tx: &mut TenantTx,
    tenant: TenantId,
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    sqlx::query(
        "INSERT INTO palisade.recovery_approval_audit (tenant_id, entry) VALUES ($1,$2::text::jsonb)",
    )
    .bind(uuid(tenant.0))
    .bind(encode(entry)?)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn standard_audit(
    tx: &mut TenantTx,
    tenant: TenantId,
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    sqlx::query("INSERT INTO palisade.unlock_audit (tenant_id, entry) VALUES ($1,$2::text::jsonb)")
        .bind(uuid(tenant.0))
        .bind(encode(entry)?)
        .execute(tx.conn())
        .await?;
    Ok(())
}

impl UnlockService {
    pub(super) async fn get_token(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> Result<Option<UnlockTokenRecord>, UnlockError> {
        let Some(db) = self.recovery_store.database() else {
            return Ok(self.store.get_token(tenant, id));
        };
        let mut tx = begin(db, tenant).await?;
        let std_row: Option<String> = sqlx::query_scalar(
            "SELECT metadata::text FROM palisade.unlock_token WHERE tenant_id=$1 AND id=$2",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(id))
        .fetch_optional(tx.conn())
        .await?;
        if let Some(json) = std_row {
            tx.commit().await?;
            return Ok(Some(decode(json)?));
        }
        let rec_row: Option<String> = sqlx::query_scalar(
            "SELECT metadata::text FROM palisade.recovery_approval WHERE tenant_id=$1 AND id=$2",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(id))
        .fetch_optional(tx.conn())
        .await?;
        tx.commit().await?;
        rec_row.map(decode).transpose()
    }

    pub(super) async fn save_token(
        &self,
        record: &UnlockTokenRecord,
        previous: Option<&UnlockTokenRecord>,
        entry: UnlockAuditEntry,
    ) -> Result<(), UnlockError> {
        let conflict = UnlockError::InvalidState("unlock token state changed concurrently");
        let Some(db) = self.recovery_store.database() else {
            if let Some(prev) = previous {
                if !self
                    .store
                    .compare_and_update_token(prev.status, record.clone())
                {
                    return Err(conflict);
                }
            } else {
                self.store.insert_token(record.clone());
            }
            self.store.append_audit(entry);
            return Ok(());
        };
        let mut tx = begin(db, record.tenant).await?;
        if record.recovery.is_some() {
            let sealed = record.delivery.as_ref().map(EncryptedField::encode);
            if let Some(prev) = previous {
                let result = sqlx::query(
                    "UPDATE palisade.recovery_approval SET metadata=$3::text::jsonb, sealed_grant=$4
                     WHERE tenant_id=$1 AND id=$2 AND metadata=$5::text::jsonb",
                )
                .bind(uuid(record.tenant.0))
                .bind(uuid(record.id))
                .bind(encode(record)?)
                .bind(sealed)
                .bind(encode(prev)?)
                .execute(tx.conn())
                .await?;
                if result.rows_affected() != 1 {
                    return Err(conflict);
                }
            } else {
                sqlx::query(
                    "INSERT INTO palisade.recovery_approval (tenant_id,id,device_id,metadata,sealed_grant)
                     VALUES ($1,$2,$3,$4::text::jsonb,$5)",
                )
                .bind(uuid(record.tenant.0))
                .bind(uuid(record.id))
                .bind(uuid(record.device.0))
                .bind(encode(record)?)
                .bind(sealed)
                .execute(tx.conn())
                .await?;
            }
            recovery_audit(&mut tx, record.tenant, &entry).await?;
        } else {
            if let Some(prev) = previous {
                let result = sqlx::query(
                    "UPDATE palisade.unlock_token SET metadata=$3::text::jsonb
                     WHERE tenant_id=$1 AND id=$2 AND metadata=$4::text::jsonb",
                )
                .bind(uuid(record.tenant.0))
                .bind(uuid(record.id))
                .bind(encode(record)?)
                .bind(encode(prev)?)
                .execute(tx.conn())
                .await?;
                if result.rows_affected() != 1 {
                    return Err(conflict);
                }
            } else {
                sqlx::query(
                    "INSERT INTO palisade.unlock_token (tenant_id,id,device_id,nonce,metadata)
                     VALUES ($1,$2,$3,$4,$5::text::jsonb)",
                )
                .bind(uuid(record.tenant.0))
                .bind(uuid(record.id))
                .bind(uuid(record.device.0))
                .bind(record.nonce.as_slice())
                .bind(encode(record)?)
                .execute(tx.conn())
                .await?;
            }
            standard_audit(&mut tx, record.tenant, &entry).await?;
        }
        Ok(tx.commit().await?)
    }

    pub(super) async fn audit_denial(
        &self,
        record: &UnlockTokenRecord,
        entry: UnlockAuditEntry,
    ) -> Result<(), UnlockError> {
        let Some(db) = self.recovery_store.database() else {
            self.store.append_audit(entry);
            return Ok(());
        };
        let mut tx = begin(db, record.tenant).await?;
        if record.recovery.is_some() {
            recovery_audit(&mut tx, record.tenant, &entry).await?;
        } else {
            standard_audit(&mut tx, record.tenant, &entry).await?;
        }
        Ok(tx.commit().await?)
    }
}

pub(super) async fn for_delivery(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    scope: &RecoveryScope,
) -> Result<Vec<UnlockTokenRecord>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let rows: Vec<(String, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT metadata::text, sealed_grant FROM palisade.recovery_approval WHERE tenant_id=$1 AND device_id=$2
         AND metadata->'recovery'=$3::text::jsonb AND metadata->>'status' IN ('active','pending_approval') ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(encode(scope)?)
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.into_iter()
        .map(|(json, sealed)| {
            let mut record: UnlockTokenRecord = decode(json)?;
            record.delivery = sealed
                .map(|b| EncryptedField::decode(&b).map_err(|_| UnlockError::Storage))
                .transpose()?;
            Ok(record)
        })
        .collect()
}

pub(super) async fn list(
    db: &Database,
    tenant: TenantId,
    device: Option<HostId>,
) -> Result<Vec<UnlockTokenRecord>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let mut rows: Vec<String> = sqlx::query_scalar(
        "SELECT metadata::text FROM palisade.unlock_token WHERE tenant_id=$1 AND ($2::uuid IS NULL OR device_id=$2) ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .bind(device.map(|d| uuid(d.0)))
    .fetch_all(tx.conn())
    .await?;
    let recovery_rows: Vec<String> = sqlx::query_scalar(
        "SELECT metadata::text FROM palisade.recovery_approval WHERE tenant_id=$1 AND ($2::uuid IS NULL OR device_id=$2) ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .bind(device.map(|d| uuid(d.0)))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.extend(recovery_rows);
    let mut records: Vec<UnlockTokenRecord> = rows
        .into_iter()
        .map(decode)
        .collect::<Result<Vec<_>, _>>()?;
    records.sort_by_key(|r| r.id);
    Ok(records)
}

pub(super) async fn audit_entries(
    db: &Database,
    tenant: TenantId,
) -> Result<Vec<UnlockAuditEntry>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let mut rows: Vec<String> = sqlx::query_scalar(
        "SELECT entry::text FROM palisade.unlock_audit WHERE tenant_id=$1 ORDER BY sequence",
    )
    .bind(uuid(tenant.0))
    .fetch_all(tx.conn())
    .await?;
    let recovery_rows: Vec<String> = sqlx::query_scalar(
        "SELECT entry::text FROM palisade.recovery_approval_audit WHERE tenant_id=$1 ORDER BY sequence",
    )
    .bind(uuid(tenant.0))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.extend(recovery_rows);
    let mut entries: Vec<UnlockAuditEntry> = rows
        .into_iter()
        .map(decode)
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.at.parse::<Timestamp>().ok());
    Ok(entries)
}

pub(super) async fn pending(
    db: &Database,
    tenant: TenantId,
    device: HostId,
) -> Result<Vec<[u8; 16]>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let std_rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT nonce FROM palisade.unlock_token
         WHERE tenant_id=$1 AND device_id=$2 AND metadata->>'status'='revoked_pending_checkin' ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .fetch_all(tx.conn())
    .await?;
    let rec_rows: Vec<String> = sqlx::query_scalar(
        "SELECT (metadata->'nonce')::text FROM palisade.recovery_approval
         WHERE tenant_id=$1 AND device_id=$2 AND metadata->>'status'='revoked_pending_checkin' ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    let mut nonces = Vec::with_capacity(std_rows.len() + rec_rows.len());
    for raw in std_rows {
        let arr: [u8; 16] = raw.try_into().map_err(|_| UnlockError::Storage)?;
        nonces.push(arr);
    }
    for row in rec_rows {
        nonces.push(decode(row)?);
    }
    Ok(nonces)
}

pub(super) async fn confirm(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    nonces: &[[u8; 16]],
    now: Timestamp,
) -> Result<Vec<Uuid7>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let mut ids = Vec::new();

    let std_rows: Vec<String> = sqlx::query_scalar(
        "UPDATE palisade.unlock_token SET metadata=jsonb_set(metadata,'{status}','\"revoked\"')
         WHERE tenant_id=$1 AND device_id=$2 AND metadata->>'status'='revoked_pending_checkin'
         AND metadata->'nonce' IN (SELECT jsonb_array_elements($3::text::jsonb)) RETURNING metadata::text",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(encode(&nonces)?)
    .fetch_all(tx.conn())
    .await?;
    for row in std_rows {
        let rec: UnlockTokenRecord = decode(row)?;
        standard_audit(
            &mut tx,
            tenant,
            &rec.device_audit(UnlockAuditAction::TokenRevocationConfirmed, now),
        )
        .await?;
        ids.push(rec.id);
    }

    let rec_rows: Vec<String> = sqlx::query_scalar(
        "UPDATE palisade.recovery_approval SET metadata=jsonb_set(metadata,'{status}','\"revoked\"')
         WHERE tenant_id=$1 AND device_id=$2 AND metadata->>'status'='revoked_pending_checkin'
         AND metadata->'nonce' IN (SELECT jsonb_array_elements($3::text::jsonb)) RETURNING metadata::text",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(encode(&nonces)?)
    .fetch_all(tx.conn())
    .await?;
    for row in rec_rows {
        let rec: UnlockTokenRecord = decode(row)?;
        recovery_audit(
            &mut tx,
            tenant,
            &rec.device_audit(UnlockAuditAction::TokenRevocationConfirmed, now),
        )
        .await?;
        ids.push(rec.id);
    }

    tx.commit().await?;
    Ok(ids)
}

pub(super) async fn mark_used(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    nonce: &[u8; 16],
    now: Timestamp,
) -> Result<Option<UnlockTokenRecord>, UnlockError> {
    let mut tx = begin(db, tenant).await?;

    let std_row: Option<String> = sqlx::query_scalar(
        "UPDATE palisade.unlock_token SET metadata=metadata ||
         jsonb_build_object(
            'used_at',$4::text,
            'status',CASE
                WHEN metadata->>'status' IN ('revoked_pending_checkin','revoked') THEN metadata->>'status'
                WHEN metadata->'single_use' = 'true'::jsonb THEN 'used'
                ELSE metadata->>'status'
            END
         )
         WHERE tenant_id=$1 AND device_id=$2 AND nonce=$3
         AND (metadata->'single_use' != 'true'::jsonb OR metadata->>'used_at' IS NULL)
         RETURNING metadata::text",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(nonce.as_slice())
    .bind(now.to_string())
    .fetch_optional(tx.conn())
    .await?;
    if let Some(json) = std_row {
        let rec: UnlockTokenRecord = decode(json)?;
        standard_audit(
            &mut tx,
            tenant,
            &rec.device_audit(UnlockAuditAction::TokenUsed, now),
        )
        .await?;
        tx.commit().await?;
        return Ok(Some(rec));
    }

    let rec_row: Option<String> = sqlx::query_scalar(
        "UPDATE palisade.recovery_approval SET sealed_grant=NULL, metadata=metadata ||
         jsonb_build_object('used_at',$4::text,'status',CASE WHEN metadata->>'status' IN ('revoked_pending_checkin','revoked')
         THEN metadata->>'status' ELSE 'used' END) WHERE tenant_id=$1 AND device_id=$2 AND metadata->'nonce'=$3::text::jsonb
         AND metadata->>'used_at' IS NULL RETURNING metadata::text",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(encode(nonce)?)
    .bind(now.to_string())
    .fetch_optional(tx.conn())
    .await?;
    let record: Option<UnlockTokenRecord> = rec_row.map(decode).transpose()?;
    if let Some(rec) = &record {
        recovery_audit(
            &mut tx,
            tenant,
            &rec.device_audit(UnlockAuditAction::TokenUsed, now),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(record)
}

pub(super) async fn rotate_group_stop_code(
    db: &Database,
    mut record: GroupStopCodeRecord,
    entry: &UnlockAuditEntry,
) -> Result<GroupStopCodeRecord, UnlockError> {
    let mut tx = begin(db, record.tenant).await?;
    let version: i64 = sqlx::query_scalar(
        "INSERT INTO palisade.group_stop_code (tenant_id, group_id, version, hash_encoded, rotated_at, rotated_by)
         VALUES ($1, $2, 1, $3, $4, $5)
         ON CONFLICT (tenant_id, group_id) DO UPDATE
         SET version = palisade.group_stop_code.version + 1,
             hash_encoded = EXCLUDED.hash_encoded,
             rotated_at = EXCLUDED.rotated_at,
             rotated_by = EXCLUDED.rotated_by
         RETURNING version",
    )
    .bind(uuid(record.tenant.0))
    .bind(uuid(record.group_id))
    .bind(record.hash.to_encoded())
    .bind(record.rotated_at.to_string())
    .bind(uuid(record.rotated_by))
    .fetch_one(tx.conn())
    .await?;
    record.version = u64::try_from(version).map_err(|_| UnlockError::Storage)?;
    standard_audit(&mut tx, record.tenant, entry).await?;
    tx.commit().await?;
    Ok(record)
}

pub(super) async fn get_group_stop_code(
    db: &Database,
    tenant: TenantId,
    group_id: Uuid7,
) -> Result<Option<GroupStopCodeRecord>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let row: Option<(i64, String, String, Uuid)> = sqlx::query_as(
        "SELECT version, hash_encoded, rotated_at, rotated_by
         FROM palisade.group_stop_code WHERE tenant_id=$1 AND group_id=$2",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group_id))
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    row.map(|(version, hash_encoded, rotated_at, rotated_by)| {
        let version = u64::try_from(version).map_err(|_| UnlockError::Storage)?;
        let hash = SecretCodeHash::parse(&hash_encoded).map_err(|_| UnlockError::Storage)?;
        let rotated_at = rotated_at
            .parse::<Timestamp>()
            .map_err(|_| UnlockError::Storage)?;
        let rotated_by = uuid7(rotated_by)?;
        Ok(GroupStopCodeRecord {
            tenant,
            group_id,
            hash,
            version,
            rotated_at,
            rotated_by,
        })
    })
    .transpose()
}

pub(super) async fn upgrade_group_stop_code_hash(
    db: &Database,
    tenant: TenantId,
    group_id: Uuid7,
    expected_version: u64,
    upgraded: &SecretCodeHash,
) -> Result<bool, UnlockError> {
    let expected = i64::try_from(expected_version).map_err(|_| UnlockError::Storage)?;
    let mut tx = begin(db, tenant).await?;
    let result = sqlx::query(
        "UPDATE palisade.group_stop_code SET hash_encoded=$4
         WHERE tenant_id=$1 AND group_id=$2 AND version=$3",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group_id))
    .bind(expected)
    .bind(upgraded.to_encoded())
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(result.rows_affected() == 1)
}

pub(super) async fn put_device_secret_in_tx(
    tx: &mut TenantTx,
    tenant: TenantId,
    device: HostId,
    sealed: &EncryptedField,
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    sqlx::query(
        "INSERT INTO palisade.device_daily_secret (tenant_id, device_id, sealed)
         VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET sealed = EXCLUDED.sealed",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(sealed.encode())
    .execute(tx.conn())
    .await?;
    standard_audit(tx, tenant, entry).await?;
    Ok(())
}

pub(super) async fn put_device_secret(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    sealed: &EncryptedField,
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    let mut tx = begin(db, tenant).await?;
    put_device_secret_in_tx(&mut tx, tenant, device, sealed, entry).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn get_device_secret(
    db: &Database,
    tenant: TenantId,
    device: HostId,
) -> Result<Option<EncryptedField>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let row: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed FROM palisade.device_daily_secret WHERE tenant_id=$1 AND device_id=$2",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    row.map(|raw| EncryptedField::decode(&raw).map_err(|_| UnlockError::Storage))
        .transpose()
}

pub(super) async fn append_standard_audit(
    db: &Database,
    tenant: TenantId,
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    let mut tx = begin(db, tenant).await?;
    standard_audit(&mut tx, tenant, entry).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn set_pending_cli_lockout_reset(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    reset_id: Uuid7,
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    let mut tx = begin(db, tenant).await?;
    sqlx::query(
        "INSERT INTO palisade.device_cli_lockout_reset (tenant_id, device_id, reset_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET reset_id = EXCLUDED.reset_id",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(uuid(reset_id))
    .execute(tx.conn())
    .await?;
    standard_audit(&mut tx, tenant, entry).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn pending_cli_lockout_reset(
    db: &Database,
    tenant: TenantId,
    device: HostId,
) -> Result<Option<Uuid7>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let row: Option<Uuid> = sqlx::query_scalar(
        "SELECT reset_id FROM palisade.device_cli_lockout_reset WHERE tenant_id=$1 AND device_id=$2",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    row.map(uuid7).transpose()
}

pub(super) async fn confirm_cli_lockout_reset(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    reset_id: Uuid7,
    entry: &UnlockAuditEntry,
) -> Result<bool, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let result = sqlx::query(
        "DELETE FROM palisade.device_cli_lockout_reset
         WHERE tenant_id=$1 AND device_id=$2 AND reset_id=$3",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(uuid(reset_id))
    .execute(tx.conn())
    .await?;
    let confirmed = result.rows_affected() == 1;
    if confirmed {
        standard_audit(&mut tx, tenant, entry).await?;
    }
    tx.commit().await?;
    Ok(confirmed)
}

pub(super) async fn set_pending_release(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    nonce: [u8; 16],
    encoded: &[u8],
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    let mut tx = begin(db, tenant).await?;
    sqlx::query(
        "INSERT INTO palisade.device_pending_release (tenant_id, device_id, nonce, encoded)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, device_id) DO UPDATE
         SET nonce = EXCLUDED.nonce, encoded = EXCLUDED.encoded",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(nonce.as_slice())
    .bind(encoded)
    .execute(tx.conn())
    .await?;
    standard_audit(&mut tx, tenant, entry).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn pending_release(
    db: &Database,
    tenant: TenantId,
    device: HostId,
) -> Result<Option<([u8; 16], Vec<u8>)>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT nonce, encoded FROM palisade.device_pending_release WHERE tenant_id=$1 AND device_id=$2",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    row.map(|(raw_nonce, encoded)| {
        let nonce: [u8; 16] = raw_nonce.try_into().map_err(|_| UnlockError::Storage)?;
        Ok((nonce, encoded))
    })
    .transpose()
}

pub(super) async fn confirm_release(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    nonce: &[u8; 16],
    entry: &UnlockAuditEntry,
) -> Result<bool, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let result = sqlx::query(
        "DELETE FROM palisade.device_pending_release
         WHERE tenant_id=$1 AND device_id=$2 AND nonce=$3",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(nonce.as_slice())
    .execute(tx.conn())
    .await?;
    let confirmed = result.rows_affected() == 1;
    if confirmed {
        standard_audit(&mut tx, tenant, entry).await?;
    }
    tx.commit().await?;
    Ok(confirmed)
}

pub(super) async fn insert_pending_release_request(
    db: &Database,
    record: &PendingReleaseRecord,
    max_per_tenant: usize,
    entry: &UnlockAuditEntry,
) -> Result<(), UnlockError> {
    let mut tx = begin(db, record.tenant).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 22201))")
        .bind(uuid(record.tenant.0))
        .execute(tx.conn())
        .await?;
    let pending_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM palisade.device_pending_release_request
         WHERE tenant_id = $1 AND status = 'pending_approval'",
    )
    .bind(uuid(record.tenant.0))
    .fetch_one(tx.conn())
    .await?;
    if usize::try_from(pending_count).unwrap_or(usize::MAX) >= max_per_tenant {
        return Err(UnlockError::InvalidState(
            "too many pending device release requests for tenant",
        ));
    }
    sqlx::query(
        "INSERT INTO palisade.device_pending_release_request
            (tenant_id, id, device_id, issuer_id, approver_id, status, metadata)
         VALUES ($1, $2, $3, $4, NULL, 'pending_approval', $5::text::jsonb)",
    )
    .bind(uuid(record.tenant.0))
    .bind(uuid(record.id))
    .bind(uuid(record.device.0))
    .bind(uuid(record.issuer))
    .bind(encode(record)?)
    .execute(tx.conn())
    .await?;
    standard_audit(&mut tx, record.tenant, entry).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn get_pending_release_request(
    db: &Database,
    tenant: TenantId,
    release_id: Uuid7,
) -> Result<Option<PendingReleaseRecord>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let row: Option<String> = sqlx::query_scalar(
        "SELECT metadata::text FROM palisade.device_pending_release_request
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(release_id))
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    row.map(decode).transpose()
}

pub(super) async fn approve_pending_release_request(
    db: &Database,
    tenant: TenantId,
    release_id: Uuid7,
    approver: Uuid7,
    now: Timestamp,
    denial_audit: ReleaseDenialAuditFn<'_>,
    issue: ReleaseIssueFn<'_>,
) -> Result<IssuedReleaseCommand, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let row: Option<String> = sqlx::query_scalar(
        "SELECT metadata::text FROM palisade.device_pending_release_request
         WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(release_id))
    .fetch_optional(tx.conn())
    .await?;
    let Some(json) = row else {
        return Err(UnlockError::NotFound("device release request"));
    };
    let mut record: PendingReleaseRecord = decode(json)?;
    if record.status != TokenStatus::PendingApproval {
        return Err(UnlockError::InvalidState(
            "device release request is not pending approval",
        ));
    }
    if record.issuer == approver {
        let denial = denial_audit(&record);
        standard_audit(&mut tx, tenant, &denial).await?;
        tx.commit().await?;
        return Err(UnlockError::SelfApprovalForbidden);
    }
    let (issued, audit_entry) = issue(&record)?;
    record.status = TokenStatus::Active;
    record.approver = Some(approver);
    record.approved_at = Some(now);
    let result = sqlx::query(
        "UPDATE palisade.device_pending_release_request
         SET status = 'active', approver_id = $3, metadata = $4::text::jsonb
         WHERE tenant_id = $1 AND id = $2
           AND status = 'pending_approval'
           AND issuer_id <> $3",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(release_id))
    .bind(uuid(approver))
    .bind(encode(&record)?)
    .execute(tx.conn())
    .await?;
    if result.rows_affected() != 1 {
        return Err(UnlockError::InvalidState(
            "device release request is not pending approval",
        ));
    }
    sqlx::query(
        "INSERT INTO palisade.device_pending_release (tenant_id, device_id, nonce, encoded)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, device_id) DO UPDATE
         SET nonce = EXCLUDED.nonce, encoded = EXCLUDED.encoded",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(record.device.0))
    .bind(issued.nonce.as_slice())
    .bind(&issued.command_bytes)
    .execute(tx.conn())
    .await?;
    standard_audit(&mut tx, tenant, &audit_entry).await?;
    tx.commit().await?;
    Ok(issued)
}
