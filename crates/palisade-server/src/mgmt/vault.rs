//! Encrypted rows outside `palisade.mgmt_object` (ADR 0023): the tables of
//! migration `0052`, whose contents are files, queues and logs.

use std::sync::Arc;

use palisade_proto::events::{TenantId, Uuid7};
use palisade_proto::secrets::envelope::{EncryptedField, KekProvider, RowContext};
use sqlx::types::Uuid;

use super::MgmtState;
use super::persist::StateTx;
use crate::db::{Database, DbError, TenantScope};

/// Rows encrypted again in one transaction after a key rotation.
const RESEAL_BATCH: i64 = 200;

/// A table with an encrypted column, and how each row is named in the
/// encryption, as SQL expressions.
struct SealedTable {
    name: &'static str,
    column: &'static str,
    row: &'static str,
}

const SEALED: &[SealedTable] = &[
    SealedTable {
        name: "mgmt_blob",
        column: "kind",
        row: "key",
    },
    SealedTable {
        name: "webhook_delivery",
        column: "'delivery'",
        row: "id::text",
    },
    SealedTable {
        name: "elevation_log",
        column: "'pseudonym_key'",
        row: "'key'",
    },
    SealedTable {
        name: "elevation_event",
        column: "'event'",
        row: "seq::text",
    },
];

/// Names a row in its encryption, so a value moved elsewhere does not open.
#[derive(Clone, Copy)]
pub(crate) struct Place<'a> {
    pub tenant: Uuid,
    pub table: &'static str,
    pub column: &'a str,
    pub row: &'a str,
}

impl Place<'_> {
    fn context(&self) -> Result<RowContext<'_>, DbError> {
        let id = Uuid7::from_bytes(*self.tenant.as_bytes())
            .ok_or_else(|| DbError(format!("tenant {} is not a UUIDv7", self.tenant)))?;
        Ok(RowContext {
            tenant_id: TenantId(id),
            table: self.table,
            column: self.column,
            row_id: self.row,
        })
    }
}

/// The database and the key that encrypts these tables.
#[derive(Clone)]
pub(crate) struct Vault {
    pub db: Database,
    keys: Arc<dyn KekProvider>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Vault")
    }
}

impl Vault {
    pub fn new(db: Database, keys: Arc<dyn KekProvider>) -> Self {
        Self { db, keys }
    }

    /// The ID of the key that [`Self::seal`] uses.
    pub fn kek(&self) -> String {
        self.keys.active_kek_id().as_str().to_owned()
    }

    pub fn seal(&self, place: Place<'_>, body: &[u8]) -> Result<Vec<u8>, DbError> {
        EncryptedField::seal(&place.context()?, body, self.keys.as_ref())
            .map(|f| f.encode())
            .map_err(|e| DbError(format!("cannot encrypt a row of {}: {e}", place.table)))
    }

    pub fn open(&self, place: Place<'_>, sealed: &[u8]) -> Result<Vec<u8>, DbError> {
        EncryptedField::decode(sealed)
            .and_then(|f| {
                let context = place.context().map_err(|_| {
                    palisade_proto::secrets::envelope::EnvelopeError::InvalidContext("tenant")
                })?;
                f.open(&context, self.keys.as_ref())
            })
            .map(|plain| plain.to_vec())
            .map_err(|e| {
                DbError(format!(
                    "cannot decrypt a row of {} with management.kek_file: {e}",
                    place.table
                ))
            })
    }

    /// Encrypts every row under an older key again under the current one.
    pub async fn reseal(&self, scope: &TenantScope) -> Result<(), DbError> {
        let kek = self.kek();
        for t in SEALED {
            let (name, column, row) = (t.name, t.column, t.row);
            let select = format!(
                "SELECT tenant_id, {column} AS place, {row} AS row_id, sealed, ctid::text AS at
                 FROM palisade.{name} WHERE kek <> $1 LIMIT $2 FOR UPDATE"
            );
            let update = format!(
                "UPDATE palisade.{name} SET sealed = $1, kek = $2 WHERE ctid = $3::text::tid"
            );
            loop {
                let mut tx = self.db.read_committed_tx(scope).await?;
                let rows: Vec<OldRow> = sqlx::query_as(sqlx::AssertSqlSafe(select.clone()))
                    .bind(&kek)
                    .bind(RESEAL_BATCH)
                    .fetch_all(tx.conn())
                    .await?;
                if rows.is_empty() {
                    break;
                }
                for old in &rows {
                    let place = Place {
                        tenant: old.tenant_id,
                        table: name,
                        column: &old.place,
                        row: &old.row_id,
                    };
                    let body = zeroize::Zeroizing::new(self.open(place, &old.sealed)?);
                    sqlx::query(sqlx::AssertSqlSafe(update.clone()))
                        .bind(self.seal(place, &body)?)
                        .bind(&kek)
                        .bind(&old.at)
                        .execute(tx.conn())
                        .await?;
                }
                tx.commit().await?;
            }
        }
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct OldRow {
    tenant_id: Uuid,
    place: String,
    row_id: String,
    sealed: Vec<u8>,
    at: String,
}

/// Parses a tenant ID for a query.
pub(crate) fn tenant_uuid(tenant: &str) -> Result<Uuid, DbError> {
    tenant
        .parse()
        .map_err(|_| DbError("a tenant ID is not a UUID".to_owned()))
}

/// Stores a file, in the running change if there is one.
pub(crate) async fn put_blob(
    state: &MgmtState,
    vault: &Vault,
    tenant: &str,
    kind: &'static str,
    key: &str,
    body: &[u8],
    expires_at: i64,
) -> Result<(), DbError> {
    let id = tenant_uuid(tenant)?;
    let place = Place {
        tenant: id,
        table: "mgmt_blob",
        column: kind,
        row: key,
    };
    let sealed = vault.seal(place, body)?;
    let mut tx = StateTx::open(state, vault, id).await?;
    sqlx::query(
        "INSERT INTO palisade.mgmt_blob (tenant_id, kind, key, sealed, kek, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, kind, key) DO UPDATE SET
             sealed = EXCLUDED.sealed, kek = EXCLUDED.kek, expires_at = EXCLUDED.expires_at",
    )
    .bind(id)
    .bind(kind)
    .bind(key)
    .bind(sealed)
    .bind(vault.kek())
    .bind(expires_at)
    .execute(tx.conn()?)
    .await?;
    tx.done().await
}

/// Reads a file.
pub(crate) async fn get_blob(
    state: &MgmtState,
    vault: &Vault,
    tenant: &str,
    kind: &'static str,
    key: &str,
) -> Result<Option<Vec<u8>>, DbError> {
    let id = tenant_uuid(tenant)?;
    let mut tx = StateTx::open(state, vault, id).await?;
    let row: Option<(Vec<u8>,)> = sqlx::query_as(
        "SELECT sealed FROM palisade.mgmt_blob
         WHERE tenant_id = $1 AND kind = $2 AND key = $3",
    )
    .bind(id)
    .bind(kind)
    .bind(key)
    .fetch_optional(tx.conn()?)
    .await?;
    tx.done().await?;
    let place = Place {
        tenant: id,
        table: "mgmt_blob",
        column: kind,
        row: key,
    };
    row.map(|(sealed,)| vault.open(place, &sealed)).transpose()
}

/// Deletes a file, in the running change if there is one.
pub(crate) async fn delete_blob(
    state: &MgmtState,
    vault: &Vault,
    tenant: &str,
    kind: &'static str,
    key: &str,
) -> Result<(), DbError> {
    let id = tenant_uuid(tenant)?;
    let mut tx = StateTx::open(state, vault, id).await?;
    sqlx::query("DELETE FROM palisade.mgmt_blob WHERE tenant_id = $1 AND kind = $2 AND key = $3")
        .bind(id)
        .bind(kind)
        .bind(key)
        .execute(tx.conn()?)
        .await?;
    tx.done().await
}

/// Deletes the files whose time is over.
pub(crate) async fn expire_blobs(
    vault: &Vault,
    scope: &TenantScope,
    now: i64,
) -> Result<u64, DbError> {
    let mut tx = vault.db.tenant_tx(scope).await?;
    let gone = sqlx::query("DELETE FROM palisade.mgmt_blob WHERE expires_at <= $1")
        .bind(now)
        .execute(tx.conn())
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(gone)
}
