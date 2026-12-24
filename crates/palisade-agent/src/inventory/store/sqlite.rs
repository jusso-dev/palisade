//! The installed agent's rebuildable file inventory. Entries and their
//! scan/journal positions commit together in the SQLite write-ahead log.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use palisade_core::platform::UtcTime;
use palisade_fileid::fsctx::{fold_case, volume::LocationClass};
use rusqlite::{Connection, OptionalExtension, Row, params};
use sha2::{Digest as _, Sha256};

use super::{InventoryStore, JournalCursor, ScanCheckpoint, StoreError};
use crate::inventory::entry::{Discovery, EntryKey, EntryState, InvEntry};

mod backup;

#[cfg(test)]
pub(in crate::inventory) mod tests;

/// A database owned by the inventory worker. The external store mutex also
/// gives repository readers a consistent view of its current transaction.
#[derive(Debug)]
pub struct SqliteStore {
    db: Connection,
    path: PathBuf,
    next_snapshot: Instant,
    // Prevent a second service from racing a repair or backup rotation.
    _ownership: fs::File,
}

const SCHEMA: &str = "
    CREATE TABLE directories(id INTEGER PRIMARY KEY, prefix TEXT NOT NULL UNIQUE);
    CREATE TABLE files(
        volume BLOB NOT NULL, file_id BLOB NOT NULL, directory INTEGER NOT NULL REFERENCES directories(id),
        name TEXT NOT NULL, history BLOB, identity BLOB, first_seen INTEGER NOT NULL,
        modified INTEGER, executed INTEGER, discovery INTEGER NOT NULL, existing_install INTEGER NOT NULL,
        fixed INTEGER, writable INTEGER, state INTEGER NOT NULL, deleted_at INTEGER, stale INTEGER NOT NULL,
        exec_count_7d INTEGER NOT NULL DEFAULT 0, writer BLOB, software_id TEXT,
        location_class INTEGER, suppressed_upload INTEGER NOT NULL DEFAULT 0,
        aged_out INTEGER NOT NULL DEFAULT 0, policy_eval BLOB,
        path_key INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(volume, file_id)
    ) WITHOUT ROWID;
    CREATE INDEX retention ON files(deleted_at) WHERE deleted_at IS NOT NULL;
    CREATE INDEX by_path ON files(path_key);
    CREATE VIEW inventory AS SELECT volume, file_id, prefix || name AS path,
        history, identity, first_seen, modified, executed, discovery, existing_install,
        fixed, writable, state, deleted_at, stale,
        exec_count_7d, writer, software_id, location_class, suppressed_upload, aged_out, policy_eval, path_key
        FROM files JOIN directories ON directories.id = files.directory;
    CREATE TABLE positions(volume BLOB PRIMARY KEY, cursor BLOB, checkpoint BLOB) WITHOUT ROWID;
    PRAGMA application_id=0x50494e56;
    PRAGMA user_version=4;";

const MIGRATE_V1_TO_V2: &str = "
    ALTER TABLE files ADD COLUMN exec_count_7d INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE files ADD COLUMN writer BLOB;
    ALTER TABLE files ADD COLUMN software_id TEXT;
    ALTER TABLE files ADD COLUMN location_class INTEGER;
    ALTER TABLE files ADD COLUMN suppressed_upload INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE files ADD COLUMN aged_out INTEGER NOT NULL DEFAULT 0;
    DROP VIEW inventory;
    CREATE VIEW inventory AS SELECT volume, file_id, prefix || name AS path,
        history, identity, first_seen, modified, executed, discovery, existing_install,
        fixed, writable, state, deleted_at, stale,
        exec_count_7d, writer, software_id, location_class, suppressed_upload, aged_out
        FROM files JOIN directories ON directories.id = files.directory;
    PRAGMA user_version=2;";

const MIGRATE_V2_TO_V3: &str = "
    ALTER TABLE files ADD COLUMN policy_eval BLOB;
    DROP VIEW inventory;
    CREATE VIEW inventory AS SELECT volume, file_id, prefix || name AS path,
        history, identity, first_seen, modified, executed, discovery, existing_install,
        fixed, writable, state, deleted_at, stale,
        exec_count_7d, writer, software_id, location_class, suppressed_upload, aged_out, policy_eval
        FROM files JOIN directories ON directories.id = files.directory;
    PRAGMA user_version=3;";

const MIGRATE_V3_TO_V4: &str = "
    ALTER TABLE files ADD COLUMN path_key INTEGER NOT NULL DEFAULT 0;
    DROP VIEW inventory;
    CREATE VIEW inventory AS SELECT volume, file_id, prefix || name AS path,
        history, identity, first_seen, modified, executed, discovery, existing_install,
        fixed, writable, state, deleted_at, stale,
        exec_count_7d, writer, software_id, location_class, suppressed_upload, aged_out, policy_eval, path_key
        FROM files JOIN directories ON directories.id = files.directory;
    PRAGMA user_version=4;";

pub(super) const SCHEMA_VERSION: u32 = 4;
const APPLICATION_ID: u32 = 0x5049_4e56;

/// Locate the current inventory or an earlier installation's root-level store.
/// A failure to inspect the current store must remain visible to diagnostics.
pub(crate) fn diagnostic_path(dir: &Path) -> std::io::Result<Option<PathBuf>> {
    for path in [
        dir.join("inventory/inventory.sqlite3"),
        dir.join("inventory.sqlite3"),
    ] {
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => return Ok(Some(path)),
            Ok(_) => return Err(std::io::Error::other("inventory store is not a file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// Committed inventory counts. Contains no per-file or per-volume identifiers.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct InventoryStats {
    /// Total inventory rows, including retained tombstones.
    pub entries: u64,
    /// Entries observed as present.
    pub present: u64,
    /// Retained deletion records.
    pub deleted: u64,
    /// Entries the scanner could not read.
    pub unreadable: u64,
    /// Entries whose inspection was deferred.
    pub deferred: u64,
    /// Volumes with a saved change-journal cursor.
    pub journal_cursors: u64,
    /// Volumes with a saved scan checkpoint.
    pub scans_in_progress: u64,
}

/// Read committed counts from the installed inventory, including a live store's WAL.
/// Returns `None` when neither supported database location exists.
///
/// # Errors
///
/// Returns an error for an inaccessible, unrecognised or unreadable inventory.
pub fn diagnostic_stats(dir: &Path) -> std::io::Result<Option<InventoryStats>> {
    let Some(path) = diagnostic_path(dir)? else {
        return Ok(None);
    };
    stats_at(&path).map(Some)
}

pub(crate) fn stats_at(path: &Path) -> std::io::Result<InventoryStats> {
    let sqlite_error = |_| std::io::Error::other("cannot read inventory database");
    let mut db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sqlite_error)?;
    db.execute_batch("PRAGMA trusted_schema=OFF")
        .map_err(sqlite_error)?;
    let tx = db.transaction().map_err(sqlite_error)?;
    let app: u32 = tx
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(sqlite_error)?;
    let version: u32 = tx
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(sqlite_error)?;
    if app != APPLICATION_ID || !matches!(version, 1..=SCHEMA_VERSION) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported inventory database",
        ));
    }
    tx.query_row(
        "SELECT count(*), count(*) FILTER (WHERE state=0), count(*) FILTER (WHERE state=1),
                count(*) FILTER (WHERE state=2), count(*) FILTER (WHERE state=3),
                (SELECT count(cursor) FROM positions), (SELECT count(checkpoint) FROM positions)
         FROM files",
        [],
        |r| {
            // SQLite COUNT is a nonnegative signed 64-bit integer.
            let count = |column: usize| r.get::<_, i64>(column).map(i64::cast_unsigned);
            Ok(InventoryStats {
                entries: count(0)?,
                present: count(1)?,
                deleted: count(2)?,
                unreadable: count(3)?,
                deferred: count(4)?,
                journal_cursors: count(5)?,
                scans_in_progress: count(6)?,
            })
        },
    )
    .map_err(sqlite_error)
}

/// Searches the committed SQLite inventory database read-only for entries
/// matching `query` by path, file name, SHA-256 prefix, publisher, or product
/// name (`palctl inventory find`, #67).
#[cfg(any(windows, test))]
pub(crate) fn search_at(
    path: &Path,
    query: &str,
    limit: usize,
) -> std::io::Result<Vec<crate::inventory::files::InventoryMatch>> {
    let cap = limit.clamp(1, 500);
    let needle = query.trim();
    let sqlite_error = |_| std::io::Error::other("cannot read inventory database");
    let mut db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sqlite_error)?;
    db.execute_batch("PRAGMA trusted_schema=OFF")
        .map_err(sqlite_error)?;
    let tx = db.transaction().map_err(sqlite_error)?;
    let app: u32 = tx
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(sqlite_error)?;
    let version: u32 = tx
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(sqlite_error)?;
    if app != APPLICATION_ID || !matches!(version, 1 | 3..=SCHEMA_VERSION) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported inventory database",
        ));
    }
    let mut stmt = tx
        .prepare("SELECT * FROM inventory ORDER BY volume, file_id")
        .map_err(sqlite_error)?;
    let rows = stmt.query_map([], entry).map_err(sqlite_error)?;
    let mut out = Vec::new();
    for row in rows {
        let inv = row.map_err(sqlite_error)?;
        if crate::inventory::files::entry_matches_query(&inv, needle) {
            out.push(crate::inventory::files::entry_to_match(&inv));
            if out.len() >= cap {
                break;
            }
        }
    }
    Ok(out)
}

fn err(e: impl std::fmt::Display) -> StoreError {
    StoreError(format!("inventory database: {e}"))
}

fn decode<T: serde::de::DeserializeOwned>(
    row: &Row<'_>,
    column: usize,
) -> rusqlite::Result<Option<T>> {
    row.get::<_, Option<Vec<u8>>>(column)?
        .map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    column,
                    rusqlite::types::Type::Blob,
                    Box::new(e),
                )
            })
        })
        .transpose()
}

fn encode_location_class(c: LocationClass) -> u8 {
    match c {
        LocationClass::OsVolume => 0,
        LocationClass::OtherFixed => 1,
        LocationClass::Removable => 2,
        LocationClass::Optical => 3,
        LocationClass::Network => 4,
        LocationClass::RamDisk => 5,
        LocationClass::VirtualDisk => 6,
        LocationClass::Unknown => 7,
    }
}

fn decode_location_class(n: u8) -> rusqlite::Result<LocationClass> {
    match n {
        0 => Ok(LocationClass::OsVolume),
        1 => Ok(LocationClass::OtherFixed),
        2 => Ok(LocationClass::Removable),
        3 => Ok(LocationClass::Optical),
        4 => Ok(LocationClass::Network),
        5 => Ok(LocationClass::RamDisk),
        6 => Ok(LocationClass::VirtualDisk),
        7 => Ok(LocationClass::Unknown),
        other => Err(rusqlite::Error::IntegralValueOutOfRange(
            18,
            i64::from(other),
        )),
    }
}

fn entry(row: &Row<'_>) -> rusqlite::Result<InvEntry> {
    let discovery = match row.get::<_, u8>(8)? {
        0 => Discovery::InitialScan,
        1 => Discovery::Change,
        2 => Discovery::Execution,
        3 => Discovery::Removable,
        4 => Discovery::Rescan,
        n => return Err(rusqlite::Error::IntegralValueOutOfRange(8, i64::from(n))),
    };
    let state = match row.get::<_, u8>(12)? {
        0 => EntryState::Present,
        1 => EntryState::Deleted,
        2 => EntryState::Unreadable,
        3 => EntryState::Deferred,
        n => return Err(rusqlite::Error::IntegralValueOutOfRange(12, i64::from(n))),
    };
    let location_class = row
        .get::<_, Option<u8>>(18)?
        .map(decode_location_class)
        .transpose()?;
    Ok(InvEntry {
        key: EntryKey {
            volume_serial: u64::from_be_bytes(row.get(0)?),
            file_id: row.get(1)?,
        },
        path: row.get(2)?,
        path_history: decode(row, 3)?.unwrap_or_default(),
        identity: decode(row, 4)?,
        first_seen: UtcTime(row.get(5)?),
        last_modified: row.get::<_, Option<i64>>(6)?.map(UtcTime),
        last_executed: row.get::<_, Option<i64>>(7)?.map(UtcTime),
        exec_count_7d: row.get(15)?,
        writer: decode(row, 16)?,
        software_id: row.get(17)?,
        discovery,
        existing_at_install: row.get(9)?,
        fixed_volume: row.get(10)?,
        location_class,
        user_writable_location: row.get(11)?,
        state,
        deleted_at: row.get::<_, Option<i64>>(13)?.map(UtcTime),
        stale: row.get(14)?,
        suppressed_from_upload: row.get(19)?,
        aged_out: row.get(20)?,
        policy_eval: decode(row, 21)?,
    })
}

/// What `path` is looked up by: 64 bits of a hash of the path with its case
/// folded. SQLite itself only folds ASCII. Readers compare the path as well.
fn path_key(path: &str) -> i64 {
    let [a, b, c, d, e, f, g, h, ..] = <[u8; 32]>::from(Sha256::digest(fold_case(path.trim())));
    i64::from_be_bytes([a, b, c, d, e, f, g, h])
}

/// Fills in `path_key` for the entries of an older database.
fn index_paths(db: &Connection) -> rusqlite::Result<()> {
    let mut read = db.prepare("SELECT volume, file_id, path FROM inventory")?;
    let keys = read
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                path_key(&r.get::<_, String>(2)?),
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut write = db.prepare("UPDATE files SET path_key=?3 WHERE volume=?1 AND file_id=?2")?;
    for (volume, file_id, key) in keys {
        write.execute(params![volume, file_id, key])?;
    }
    db.execute_batch("CREATE INDEX by_path ON files(path_key)")
}

impl SqliteStore {
    /// Opens or creates a file inventory in an agent-owned directory.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable, damaged, or newer databases.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let ownership = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_added_extension("lock"))
            .map_err(err)?;
        ownership.try_lock().map_err(err)?;
        let db = backup::open(path)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON")
            .map_err(err)?;
        let version: u32 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(err)?;
        let id: u32 = db
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(err)?;
        match version {
            0 if id == 0 => {
                let occupied: bool = db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%')",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(err)?;
                if occupied {
                    return Err(err("the file contains another database"));
                }
            }
            1..=SCHEMA_VERSION if id == APPLICATION_ID => {}
            _ => return Err(err(format!("unsupported schema version {version}"))),
        }
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL")
            .map_err(err)?;
        if version == 0 {
            db.execute_batch("BEGIN IMMEDIATE").map_err(err)?;
            db.execute_batch(SCHEMA).map_err(err)?;
            db.execute_batch("COMMIT").map_err(err)?;
        } else if version < SCHEMA_VERSION {
            db.execute_batch("BEGIN IMMEDIATE").map_err(err)?;
            if version == 1 {
                db.execute_batch(MIGRATE_V1_TO_V2).map_err(err)?;
            }
            if version <= 2 {
                db.execute_batch(MIGRATE_V2_TO_V3).map_err(err)?;
            }
            db.execute_batch(MIGRATE_V3_TO_V4).map_err(err)?;
            index_paths(&db).map_err(err)?;
            db.execute_batch("COMMIT").map_err(err)?;
        }
        db.execute_batch("BEGIN").map_err(err)?;
        let age = fs::metadata(backup::latest(path))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .unwrap_or(Duration::MAX);
        let next_snapshot = Instant::now() + backup::INTERVAL.saturating_sub(age);
        Ok(Self {
            db,
            path: path.to_owned(),
            next_snapshot,
            _ownership: ownership,
        })
    }

    /// Flush records before making the cursor covering them durable.
    fn commit(&self) -> Result<(), StoreError> {
        self.db.execute_batch("COMMIT; BEGIN").map_err(err)
    }

    fn positioned<T: serde::de::DeserializeOwned>(
        &self,
        query: &str,
        serial: u64,
    ) -> Result<Option<T>, StoreError> {
        self.db
            .query_row(query, [serial.to_be_bytes()], |row| decode(row, 0))
            .optional()
            .map(Option::flatten)
            .map_err(err)
    }
}

impl InventoryStore for SqliteStore {
    fn get(&self, key: &EntryKey) -> Result<Option<InvEntry>, StoreError> {
        self.db
            .query_row(
                "SELECT * FROM inventory WHERE volume=? AND file_id=?",
                params![key.volume_serial.to_be_bytes(), key.file_id],
                entry,
            )
            .optional()
            .map_err(err)
    }

    fn put(&mut self, e: InvEntry) -> Result<(), StoreError> {
        let (dir, name) = e
            .path
            .rfind(['\\', '/'])
            .map_or(("", e.path.as_str()), |at| e.path.split_at(at + 1));
        let history = if e.path_history.is_empty() {
            None
        } else {
            Some(serde_json::to_vec(&e.path_history).map_err(err)?)
        };
        let identity = e
            .identity
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(err)?;
        let discovery = match e.discovery {
            Discovery::InitialScan => 0,
            Discovery::Change => 1,
            Discovery::Execution => 2,
            Discovery::Removable => 3,
            Discovery::Rescan => 4,
        };
        let state = match e.state {
            EntryState::Present => 0,
            EntryState::Deleted => 1,
            EntryState::Unreadable => 2,
            EntryState::Deferred => 3,
        };
        let writer = e
            .writer
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(err)?;
        let policy_eval = e
            .policy_eval
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(err)?;
        let location_class = e.location_class.map(encode_location_class);
        self.db
            .execute("INSERT OR IGNORE INTO directories(prefix) VALUES(?)", [dir])
            .map_err(err)?;
        self.db.execute(
            "INSERT OR REPLACE INTO files VALUES(?1,?2,(SELECT id FROM directories WHERE prefix=?3),?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)",
            params![e.key.volume_serial.to_be_bytes(), e.key.file_id, dir, name, history, identity,
                e.first_seen.0, e.last_modified.map(|t|t.0), e.last_executed.map(|t|t.0),
                discovery, e.existing_at_install, e.fixed_volume, e.user_writable_location, state,
                e.deleted_at.map(|t|t.0), e.stale, e.exec_count_7d, writer, e.software_id,
                location_class, e.suppressed_from_upload, e.aged_out, policy_eval, path_key(&e.path)]).map_err(err)?;
        Ok(())
    }

    fn remove(&mut self, key: &EntryKey) -> Result<(), StoreError> {
        self.db
            .execute(
                "DELETE FROM files WHERE volume=? AND file_id=?",
                params![key.volume_serial.to_be_bytes(), key.file_id],
            )
            .map_err(err)?;
        Ok(())
    }

    fn keys_on(&self, volume_serial: u64) -> Result<Vec<EntryKey>, StoreError> {
        let mut stmt = self
            .db
            .prepare("SELECT file_id FROM files WHERE volume=? ORDER BY file_id")
            .map_err(err)?;
        stmt.query_map([volume_serial.to_be_bytes()], |row| {
            Ok(EntryKey {
                volume_serial,
                file_id: row.get(0)?,
            })
        })
        .map_err(err)?
        .collect::<Result<_, _>>()
        .map_err(err)
    }

    fn entries_after(
        &self,
        after: Option<&EntryKey>,
        max: usize,
    ) -> Result<Vec<InvEntry>, StoreError> {
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        let (sql, params) = match after {
            Some(key) => (
                "SELECT * FROM inventory WHERE (volume,file_id)>(?2,?3) ORDER BY volume,file_id LIMIT ?1",
                vec![
                    rusqlite::types::Value::Integer(max),
                    key.volume_serial.to_be_bytes().to_vec().into(),
                    key.file_id.to_vec().into(),
                ],
            ),
            None => (
                "SELECT * FROM inventory ORDER BY volume,file_id LIMIT ?1",
                vec![max.into()],
            ),
        };
        self.db
            .prepare(sql)
            .map_err(err)?
            .query_map(rusqlite::params_from_iter(params), entry)
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)
    }

    fn entries_at(&self, path: &str) -> Result<Vec<InvEntry>, StoreError> {
        let wanted = fold_case(path.trim());
        self.db
            .prepare("SELECT * FROM inventory WHERE path_key=?")
            .map_err(err)?
            .query_map([path_key(path)], entry)
            .map_err(err)?
            .filter(|e| e.as_ref().map_or(true, |e| fold_case(&e.path) == wanted))
            .collect::<Result<_, _>>()
            .map_err(err)
    }

    fn len(&self) -> Result<usize, StoreError> {
        let count: i64 = self
            .db
            .query_row("SELECT count(*) FROM files", [], |r| r.get(0))
            .map_err(err)?;
        usize::try_from(count).map_err(err)
    }

    fn cursor(&self, volume_serial: u64) -> Result<Option<JournalCursor>, StoreError> {
        self.positioned("SELECT cursor FROM positions WHERE volume=?", volume_serial)
    }

    fn set_cursor(&mut self, volume_serial: u64, cursor: JournalCursor) -> Result<(), StoreError> {
        self.db.execute("INSERT INTO positions(volume,cursor) VALUES(?,?) ON CONFLICT(volume) DO UPDATE SET cursor=excluded.cursor",
            params![volume_serial.to_be_bytes(),serde_json::to_vec(&cursor).map_err(err)?]).map_err(err)?;
        self.commit()
    }

    fn clear_cursor(&mut self, volume_serial: u64) -> Result<(), StoreError> {
        self.db
            .execute(
                "UPDATE positions SET cursor=NULL WHERE volume=?",
                [volume_serial.to_be_bytes()],
            )
            .map_err(err)?;
        self.commit()
    }

    fn checkpoint(&self, volume_serial: u64) -> Result<Option<ScanCheckpoint>, StoreError> {
        self.positioned(
            "SELECT checkpoint FROM positions WHERE volume=?",
            volume_serial,
        )
    }

    fn set_checkpoint(
        &mut self,
        volume_serial: u64,
        checkpoint: Option<ScanCheckpoint>,
    ) -> Result<(), StoreError> {
        let bytes = checkpoint
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(err)?;
        self.db.execute("INSERT INTO positions(volume,checkpoint) VALUES(?,?) ON CONFLICT(volume) DO UPDATE SET checkpoint=excluded.checkpoint",
            params![volume_serial.to_be_bytes(),bytes]).map_err(err)?;
        self.commit()
    }

    fn purge_deleted(&mut self, before: UtcTime) -> Result<usize, StoreError> {
        let n = self
            .db
            .execute(
                "DELETE FROM files WHERE state=1 AND deleted_at < ?",
                [before.0],
            )
            .map_err(err)?;
        self.commit()?;
        if Instant::now() >= self.next_snapshot {
            let complete: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM files) AND NOT EXISTS(SELECT 1 FROM positions WHERE checkpoint IS NOT NULL)",
                [], |r|r.get(0)).map_err(err)?;
            if complete {
                self.db.execute_batch("COMMIT").map_err(err)?;
                let result = backup::save(&self.db, &self.path);
                self.db.execute_batch("BEGIN").map_err(err)?;
                // A transient failure should not cause a backup every poll.
                self.next_snapshot = Instant::now()
                    + if result.is_ok() {
                        backup::INTERVAL
                    } else {
                        Duration::from_secs(300)
                    };
                result?;
            }
        }
        Ok(n)
    }

    fn reset(&mut self) -> Result<usize, StoreError> {
        // A prior SQLite storage error (e.g. SQLITE_FULL/SQLITE_IOERR) can
        // roll back the open transaction and return the connection to
        // autocommit mode; ensure a transaction is active before deleting so
        // retries commit cleanly (#68).
        if self.db.is_autocommit() {
            self.db.execute_batch("BEGIN").map_err(err)?;
        }
        let removed = self.len()?;
        self.db.execute("DELETE FROM files", []).map_err(err)?;
        self.db
            .execute("DELETE FROM directories", [])
            .map_err(err)?;
        self.db.execute("DELETE FROM positions", []).map_err(err)?;
        self.commit()?;
        // Invalidate recovery snapshots before reporting success so recovery
        // cannot resurrect the discarded template inventory (#68).
        backup::purge(&self.path)?;
        Ok(removed)
    }
}
