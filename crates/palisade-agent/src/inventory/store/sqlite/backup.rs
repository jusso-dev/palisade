//! Two compact snapshots for inventory corruption recovery.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::{StoreError, err};

pub(super) const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

pub(super) fn latest(path: &Path) -> PathBuf {
    path.with_added_extension("latest")
}

fn previous(path: &Path) -> PathBuf {
    path.with_added_extension("previous")
}

fn check(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row("PRAGMA quick_check(1)", [], |r| {
        Ok(r.get::<_, String>(0)? == "ok")
    })
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Removes all persisted recovery snapshots so a discarded inventory database
/// (e.g. under `clone_mode = "full_rescan"`, #68) cannot be resurrected by
/// corruption recovery.
pub(super) fn purge(path: &Path) -> Result<(), StoreError> {
    for candidate in [
        latest(path),
        previous(path),
        path.with_added_extension("snapshot.tmp"),
    ] {
        remove_if_present(&candidate).map_err(err)?;
    }
    Ok(())
}

pub(super) fn save(db: &Connection, path: &Path) -> Result<(), StoreError> {
    let tmp = path.with_added_extension("snapshot.tmp");
    remove_if_present(&tmp).map_err(err)?;
    db.execute(
        "VACUUM INTO ?1",
        [tmp.to_str()
            .ok_or_else(|| err("snapshot path is not Unicode"))?],
    )
    .map_err(err)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&tmp)
        .and_then(|f| f.sync_all())
        .map_err(err)?;
    let current = latest(path);
    match fs::rename(&current, previous(path)) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        result => result.map_err(err)?,
    }
    fs::rename(tmp, current).map_err(err)
}

pub(super) fn open(path: &Path) -> Result<Connection, StoreError> {
    match fs::metadata(path) {
        Err(e)
            if e.kind() == ErrorKind::NotFound
                && !latest(path).try_exists().map_err(err)?
                && !previous(path).try_exists().map_err(err)? =>
        {
            return Connection::open(path).map_err(err);
        }
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(err(e)),
        Ok(m) if m.len() != 0 => {
            let db = Connection::open(path).map_err(err)?;
            match check(&db) {
                Ok(true) => return Ok(db),
                Ok(false) => {}
                Err(e)
                    if matches!(
                        e.sqlite_error_code(),
                        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
                    ) => {}
                Err(e) => return Err(err(e)),
            }
        }
        _ => {}
    }
    // The source may be truncated, or a previous restoration interrupted.
    // Only replace it with a checked snapshot of the schema we understand.
    for source in [latest(path), previous(path)] {
        if !source.try_exists().map_err(err)? {
            continue;
        }
        let candidate =
            Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(err)?;
        let version = candidate.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0));
        let id = candidate.query_row("PRAGMA application_id", [], |r| r.get::<_, u32>(0));
        if !matches!(version, Ok(1 | super::SCHEMA_VERSION))
            || !matches!(id, Ok(super::APPLICATION_ID))
            || !matches!(check(&candidate), Ok(true))
        {
            continue;
        }
        drop(candidate);
        let staged = path.with_added_extension("restore.tmp");
        remove_if_present(&staged).map_err(err)?;
        fs::copy(&source, &staged).map_err(err)?;
        {
            let staging = Connection::open(&staged).map_err(err)?;
            // A snapshot may predate a journal wrap. Always reconcile all
            // volumes after restoring, even across a second crash.
            staging
                .execute_batch(
                    "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; DELETE FROM positions;",
                )
                .map_err(err)?;
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut companion = path.as_os_str().to_owned();
            companion.push(suffix);
            remove_if_present(Path::new(&companion)).map_err(err)?;
        }
        fs::rename(staged, path).map_err(err)?;
        tracing::warn!(snapshot=%source.display(),"restored damaged inventory; reconciling all volumes");
        return Connection::open(path).map_err(err);
    }
    Err(err("damaged inventory and no valid backup snapshot"))
}
