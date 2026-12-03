//! Rollout metadata for the loopback development server. The SQLite row is
//! the transaction boundary for one tenant. Packages remain in the pinned
//! source and never enter this database.

use std::collections::BTreeMap;
use std::path::Path;

use palisade_proto::events::TenantId;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

use super::{Decisions, UpdateStoreError};

pub(super) enum Backend {
    Memory(BTreeMap<TenantId, Decisions>),
    Sqlite(Connection),
}

impl Default for Backend {
    fn default() -> Self {
        Self::Memory(BTreeMap::new())
    }
}

fn storage(error: impl std::fmt::Display) -> UpdateStoreError {
    UpdateStoreError::Persistence(error.to_string())
}

fn load(conn: &Connection, tenant: TenantId) -> Result<Option<Vec<u8>>, UpdateStoreError> {
    conn.query_row(
        "SELECT state FROM rollout_v1 WHERE tenant = ?1",
        [tenant.0.to_string()],
        |row| row.get(0),
    )
    .optional()
    .map_err(storage)
}

fn decode(bytes: Option<&[u8]>) -> Result<Decisions, UpdateStoreError> {
    bytes
        .map(serde_json::from_slice)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(storage)
}

impl Backend {
    pub(super) fn open(path: &Path) -> Result<Self, UpdateStoreError> {
        let conn = Connection::open(path).map_err(storage)?;
        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS rollout_v1 (tenant TEXT PRIMARY KEY, state BLOB NOT NULL);",
        )
        .map_err(storage)?;
        Ok(Self::Sqlite(conn))
    }

    pub(super) fn read<T>(
        &self,
        tenant: TenantId,
        f: impl FnOnce(&Decisions) -> T,
    ) -> Result<T, UpdateStoreError> {
        match self {
            Self::Memory(tenants) => Ok(match tenants.get(&tenant) {
                Some(state) => f(state),
                None => f(&Decisions::default()),
            }),
            Self::Sqlite(conn) => Ok(f(&decode(load(conn, tenant)?.as_deref())?)),
        }
    }

    pub(super) fn change<T>(
        &mut self,
        tenant: TenantId,
        f: impl FnOnce(&mut Decisions) -> T,
    ) -> Result<T, UpdateStoreError> {
        let conn = match self {
            Self::Memory(tenants) => return Ok(f(tenants.entry(tenant).or_default())),
            Self::Sqlite(conn) => conn,
        };
        // Acquire the writer lock before reading so retries and concurrent
        // connections always evaluate the latest committed reservations.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let before = load(&tx, tenant)?;
        let mut state = decode(before.as_deref())?;
        let result = f(&mut state);
        let after = serde_json::to_vec(&state).map_err(storage)?;
        if Some(after.as_slice()) != before.as_deref() {
            tx.execute(
                "INSERT INTO rollout_v1 (tenant, state) VALUES (?1, ?2)
                 ON CONFLICT(tenant) DO UPDATE SET state = excluded.state",
                params![tenant.0.to_string(), after],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(result)
    }
}
