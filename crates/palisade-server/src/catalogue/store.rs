//! Tenant-scoped catalogue acceptance and overlay persistence (#78).
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use palisade_proto::events::TenantId;
use serde::Serialize;
use sqlx::types::{Json, Uuid};

use super::State;
use crate::db::{Database, DbError, TenantScope, TenantTx};

/// A consistent view. Revision zero means this tenant has never saved a catalogue.
#[derive(Clone, Debug, Serialize)]
pub struct Snapshot {
    /// Optimistic lock shared by staging, acceptance and local edits.
    pub revision: i64,
    /// Catalogue and tenant settings at that revision.
    pub state: State,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            revision: 0,
            state: State::new(),
        }
    }
}

#[derive(Debug)]
enum Backend {
    Memory(Mutex<BTreeMap<TenantId, Snapshot>>),
    Postgres(Database),
}

/// Tenant-isolated storage for one catalogue snapshot per tenant.
#[derive(Debug)]
pub struct Store(Backend);

impl Default for Store {
    fn default() -> Self {
        Self(Backend::Memory(Mutex::default()))
    }
}

impl Store {
    /// Opens the persistent store over a migrated runtime database.
    #[must_use]
    pub fn postgres(db: Database) -> Self {
        Self(Backend::Postgres(db))
    }

    /// Reads the latest snapshot or the initial tenant defaults.
    ///
    /// # Errors
    /// Returns a database error when the state cannot be read.
    pub async fn read(&self, tenant: TenantId) -> Result<Snapshot, DbError> {
        match &self.0 {
            Backend::Memory(rows) => Ok(rows
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&tenant)
                .cloned()
                .unwrap_or_default()),
            Backend::Postgres(db) => {
                let id = Uuid::from_bytes(*tenant.0.as_bytes());
                let mut tx = db.tenant_tx(&TenantScope::one(id)).await?;
                let snapshot = Self::read_in(&mut tx, tenant).await?;
                tx.commit().await?;
                Ok(snapshot)
            }
        }
    }

    pub(crate) async fn read_in(tx: &mut TenantTx, tenant: TenantId) -> Result<Snapshot, DbError> {
        let id = Uuid::from_bytes(*tenant.0.as_bytes());
        let row: Option<(i64, Json<State>)> =
            sqlx::query_as("SELECT revision, state FROM palisade.catalogue WHERE tenant_id = $1")
                .bind(id)
                .fetch_optional(tx.conn())
                .await?;
        Ok(row
            .map(|(revision, Json(state))| Snapshot { revision, state })
            .unwrap_or_default())
    }

    /// Saves a validated transition if its original revision is still current.
    /// Returns the new revision, or `None` if another writer got there first.
    ///
    /// # Errors
    /// Returns a database error when persistence fails.
    pub async fn save(&self, tenant: TenantId, snapshot: Snapshot) -> Result<Option<i64>, DbError> {
        let Snapshot { revision, state } = snapshot;
        let next = revision
            .checked_add(1)
            .ok_or_else(|| DbError("catalogue revision overflow".into()))?;
        match &self.0 {
            Backend::Memory(rows) => {
                let mut rows = rows.lock().unwrap_or_else(PoisonError::into_inner);
                if rows.get(&tenant).map_or(0, |s| s.revision) != revision {
                    return Ok(None);
                }
                rows.insert(
                    tenant,
                    Snapshot {
                        revision: next,
                        state,
                    },
                );
                Ok(Some(next))
            }
            Backend::Postgres(db) => {
                let id = Uuid::from_bytes(*tenant.0.as_bytes());
                let mut tx = db.tenant_tx(&TenantScope::one(id)).await?;
                let query = if revision == 0 {
                    sqlx::query("INSERT INTO palisade.catalogue(tenant_id,state,revision) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
                        .bind(id).bind(Json(state)).bind(next)
                } else {
                    sqlx::query("UPDATE palisade.catalogue SET state=$2, revision=$3 WHERE tenant_id=$1 AND revision=$4")
                        .bind(id).bind(Json(state)).bind(next).bind(revision)
                };
                let written = query.execute(tx.conn()).await?.rows_affected();
                tx.commit().await?;
                Ok((written == 1).then_some(next))
            }
        }
    }
}
