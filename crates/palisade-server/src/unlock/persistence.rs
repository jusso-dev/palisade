//! PostgreSQL is authoritative for production recovery approvals. Each change
//! commits its audit entry in the same tenant-scoped transaction.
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

async fn audit(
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

impl UnlockService {
    pub(super) async fn get_token(
        &self,
        tenant: TenantId,
        id: Uuid7,
    ) -> Result<Option<UnlockTokenRecord>, UnlockError> {
        if let Some(record) = self.store.get_token(tenant, id) {
            return Ok(Some(record));
        }
        let Some(db) = self.recovery_store.database() else {
            return Ok(None);
        };
        let mut tx = begin(db, tenant).await?;
        let record: Option<String> = sqlx::query_scalar(
            "SELECT metadata::text FROM palisade.recovery_approval WHERE tenant_id=$1 AND id=$2",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(id))
        .fetch_optional(tx.conn())
        .await?;
        tx.commit().await?;
        record.map(decode).transpose()
    }

    pub(super) async fn save_token(
        &self,
        record: &UnlockTokenRecord,
        previous: Option<&UnlockTokenRecord>,
        entry: UnlockAuditEntry,
    ) -> Result<(), UnlockError> {
        let conflict = UnlockError::InvalidState("unlock token state changed concurrently");
        let Some(db) = self
            .recovery_store
            .database()
            .filter(|_| record.recovery.is_some())
        else {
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
        audit(&mut tx, record.tenant, &entry).await?;
        Ok(tx.commit().await?)
    }

    pub(super) async fn audit_denial(
        &self,
        record: &UnlockTokenRecord,
        entry: UnlockAuditEntry,
    ) -> Result<(), UnlockError> {
        if let Some(db) = self
            .recovery_store
            .database()
            .filter(|_| record.recovery.is_some())
        {
            let mut tx = begin(db, record.tenant).await?;
            audit(&mut tx, record.tenant, &entry).await?;
            tx.commit().await?;
        } else {
            self.store.append_audit(entry);
        }
        Ok(())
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
    let rows = sqlx::query_scalar(
        "SELECT metadata::text FROM palisade.recovery_approval WHERE tenant_id=$1 AND ($2::uuid IS NULL OR device_id=$2) ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .bind(device.map(|d| uuid(d.0)))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.into_iter().map(decode).collect()
}

pub(super) async fn audit_entries(
    db: &Database,
    tenant: TenantId,
) -> Result<Vec<UnlockAuditEntry>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let rows = sqlx::query_scalar(
        "SELECT entry::text FROM palisade.recovery_approval_audit WHERE tenant_id=$1 ORDER BY sequence",
    )
    .bind(uuid(tenant.0))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.into_iter().map(decode).collect()
}

pub(super) async fn pending(
    db: &Database,
    tenant: TenantId,
    device: HostId,
) -> Result<Vec<[u8; 16]>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let rows = sqlx::query_scalar(
        "SELECT (metadata->'nonce')::text FROM palisade.recovery_approval
         WHERE tenant_id=$1 AND device_id=$2 AND metadata->>'status'='revoked_pending_checkin' ORDER BY id",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.into_iter().map(decode).collect()
}

pub(super) async fn confirm(
    db: &Database,
    tenant: TenantId,
    device: HostId,
    nonces: &[[u8; 16]],
    now: Timestamp,
) -> Result<Vec<Uuid7>, UnlockError> {
    let mut tx = begin(db, tenant).await?;
    let rows = sqlx::query_scalar(
        "UPDATE palisade.recovery_approval SET metadata=jsonb_set(metadata,'{status}','\"revoked\"')
         WHERE tenant_id=$1 AND device_id=$2 AND metadata->>'status'='revoked_pending_checkin'
         AND metadata->'nonce' IN (SELECT jsonb_array_elements($3::text::jsonb)) RETURNING metadata::text",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(device.0))
    .bind(encode(&nonces)?)
    .fetch_all(tx.conn())
    .await?;
    let mut ids = Vec::new();
    for row in rows {
        let rec: UnlockTokenRecord = decode(row)?;
        audit(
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
    let row = sqlx::query_scalar(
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
    let record: Option<UnlockTokenRecord> = row.map(decode).transpose()?;
    if let Some(rec) = &record {
        audit(
            &mut tx,
            tenant,
            &rec.device_audit(UnlockAuditAction::TokenUsed, now),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(record)
}
