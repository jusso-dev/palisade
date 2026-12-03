//! Cold capture. The helper stops the watchdog and service before either operation.
//! Only the inventory owner and this helper may acquire the inventory lock.
//! Spool copies are recovery evidence: rewinding them could resend acknowledged
//! records and discard records first produced by the candidate.

use super::{RollbackCache, SnapshotFile, StoreSnapshot};
use crate::pipeline::{
    crypto::SPOOL_KEYRING_FILE,
    storage::{FileStorage, SegmentId},
};
use crate::tamper::state::STATE_FILE;
use palisade_proto::{
    events::{Sha256Hex, Timestamp},
    update::AgentVersion,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

const LEGACY: &[&str] = &[
    "policy",
    "record",
    "identity.sealed",
    "identity.pending",
    STATE_FILE,
];
const DBS: &[&str] = &["inventory/inventory.sqlite3", "inventory.sqlite3"];
const DB_SUFFIXES: &[&str] = &["", "-wal", "-journal", "-shm", ".latest", ".previous"];
// Bound disk, manifest memory, and directory traversal independently.
const MAX_BYTES: u64 = 8 << 30;
const MAX_FILES: usize = 16_384;
const MAX_MANIFEST: u64 = 8 << 20;

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if m.file_attributes() & 0x400 != 0 {
                    return Err(invalid("snapshot path is a reparse point"));
                }
            }
            if m.is_symlink() || !(m.is_dir() || m.is_file()) {
                return Err(invalid("unexpected snapshot file type"));
            }
            Ok(Some(m))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn dir(path: &Path) -> io::Result<bool> {
    match metadata(path)? {
        Some(m) if !m.is_dir() => Err(invalid("expected snapshot directory")),
        m => Ok(m.is_some()),
    }
}

fn spool_file(name: &str) -> bool {
    matches!(name, FileStorage::STATE | SPOOL_KEYRING_FILE)
        || SegmentId::from_file_name(name).is_some()
}

fn spool_path(rel: &str) -> bool {
    rel.split_once('/')
        .is_some_and(|(root, name)| matches!(root, "spool" | "installed-spool") && spool_file(name))
}

fn read_watermark(dir: &Path) -> io::Result<Option<Vec<u8>>> {
    let path = dir.join(FileStorage::STATE);
    if metadata(&path)?.is_none() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    stream(&path, &mut bytes, 4096)?;
    Ok(Some(bytes))
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.ends_with([' ', '.'])
        && !name.contains(['/', '\\', ':', '\0'])
}

fn allowed(rel: &str, format: u8) -> bool {
    if rel.len() > 1024 || !rel.split('/').all(safe_name) {
        return false;
    }
    if let Some((root, _)) = rel.split_once('/') {
        if matches!(root, "policy" | "record") {
            return true;
        }
    } else if LEGACY.contains(&rel) {
        return true;
    }
    format == 1
        && (rel == crate::comms::identity::IDENTITY_FILE
            || spool_path(rel)
            || DBS.iter().any(|db| {
                rel.strip_prefix(db)
                    .is_some_and(|s| ["", ".latest", ".previous"].contains(&s))
            }))
}

fn stream(src: &Path, dst: &mut dyn Write, limit: u64) -> io::Result<(u64, Sha256Hex)> {
    if !metadata(src)?.is_some_and(|m| m.is_file() && m.len() <= limit) {
        return Err(invalid("snapshot file missing, oversized or not regular"));
    }
    let mut file = File::open(src)?;
    let mut hash = Sha256::new();
    let mut size = 0;
    let mut buf = [0; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > limit {
            return Err(invalid("snapshot byte limit exceeded"));
        }
        hash.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    Ok((size, Sha256Hex::from_bytes(hash.finalize().into())))
}

fn copy(src: &Path, dst: &Path, limit: u64) -> io::Result<(u64, Sha256Hex)> {
    fs::create_dir_all(
        dst.parent()
            .ok_or_else(|| invalid("missing snapshot parent"))?,
    )?;
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut out = opts.write(true).create_new(true).open(dst)?;
    let entry = stream(src, &mut out, limit)?;
    out.sync_all()?;
    Ok(entry)
}

// Walk only the two legacy owned trees. Never follow a link or recurse
// through an inventory directory containing unrelated databases or locks.
fn walk(root: &Path, rel: &str, paths: &mut Vec<String>, visits: &mut usize) -> io::Result<()> {
    *visits += 1;
    if *visits > MAX_FILES || rel.split('/').count() > 16 || !allowed(rel, 0) {
        return Err(invalid(
            "snapshot tree exceeds limits or contains unsupported name",
        ));
    }
    let path = root.join(rel);
    let Some(m) = metadata(&path)? else {
        return Ok(());
    };
    if m.is_file() {
        paths.push(rel.to_owned());
    } else if matches!(rel.split('/').next(), Some("policy" | "record")) {
        for child in fs::read_dir(path)? {
            let name = child?
                .file_name()
                .into_string()
                .map_err(|_| invalid("non-Unicode store name"))?;
            walk(root, &format!("{rel}/{name}"), paths, visits)?;
        }
    } else {
        return Err(invalid("expected regular store file"));
    }
    Ok(())
}

fn store_paths(root: &Path, format: u8) -> io::Result<Vec<String>> {
    let mut paths = Vec::new();
    let mut visits = 0;
    for target in LEGACY {
        walk(root, target, &mut paths, &mut visits)?;
    }
    if format == 1 {
        let identity = crate::comms::identity::IDENTITY_FILE;
        if metadata(&root.join(identity))?.is_some() {
            paths.push(identity.to_owned());
        }
        for db in DBS {
            for suffix in DB_SUFFIXES {
                let rel = format!("{db}{suffix}");
                if metadata(&root.join(&rel))?.is_some() {
                    paths.push(rel);
                }
            }
        }
    }
    Ok(paths)
}

fn spool_owners(
    local: &Path,
    installed: Option<&Path>,
) -> io::Result<Vec<(&'static str, FileStorage)>> {
    let mut owners = Vec::new();
    for (scope, path) in [("spool", Some(local)), ("installed-spool", installed)] {
        let Some(path) = path else {
            continue;
        };
        if !dir(path)? {
            continue;
        }
        let path = fs::canonicalize(path)?;
        if owners
            .iter()
            .any(|(_, owner): &(_, FileStorage)| owner.dir() == path)
        {
            continue;
        }
        metadata(&path.join(FileStorage::LOCK))?;
        owners.push((scope, FileStorage::open(path)?));
    }
    Ok(owners)
}

fn inventory_locks(root: &Path) -> io::Result<Vec<File>> {
    let mut locks = Vec::new();
    for db in DBS {
        let path = root.join(db);
        let parent = path
            .parent()
            .ok_or_else(|| invalid("missing inventory directory"))?;
        if !dir(parent)? {
            continue;
        }
        let lock = path.with_added_extension("lock");
        if metadata(&lock)?.is_none()
            && !DB_SUFFIXES.iter().try_fold(false, |found, suffix| {
                metadata(&root.join(format!("{db}{suffix}"))).map(|m| found || m.is_some())
            })?
        {
            continue;
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock)?;
        file.try_lock().map_err(io::Error::from)?;
        locks.push(file);
    }
    Ok(locks)
}

fn publish(from: &Path, to: &Path) -> io::Result<()> {
    let parent = to
        .parent()
        .ok_or_else(|| invalid("missing publication directory"))?;
    crate::policy_cache::store::replace_durably(from, to, parent)
}

// Fsync nested directory entries before publishing a whole tree by rename.
// Windows uses write-through renames for publication.
#[cfg(unix)]
fn sync_tree(path: &Path) -> io::Result<()> {
    for child in fs::read_dir(path)? {
        let child = child?;
        if child.file_type()?.is_dir() {
            sync_tree(&child.path())?;
        }
    }
    File::open(path)?.sync_all()
}

fn fresh_dir(path: &Path) -> io::Result<()> {
    if dir(path)? {
        fs::remove_dir_all(path)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)
}

impl RollbackCache {
    /// Captures the stopped service's protected data and data-local spool.
    pub fn take_snapshot(
        &self,
        from_version: AgentVersion,
        now: Timestamp,
    ) -> io::Result<StoreSnapshot> {
        self.capture(from_version, now, None)
    }

    pub(in crate::update) fn capture(
        &self,
        from_version: AgentVersion,
        now: Timestamp,
        installed_spool: Option<&Path>,
    ) -> io::Result<StoreSnapshot> {
        dir(&self.update_dir())?;
        let _locks = inventory_locks(&self.data_dir)?;
        let tmp = self.update_dir().join("snapshot.tmp");
        fresh_dir(&tmp)?;
        let files = tmp.join("files");
        fs::create_dir(&files)?;
        let mut paths = store_paths(&self.data_dir, 1)?
            .into_iter()
            .map(|rel| (self.data_dir.join(&rel), rel))
            .collect::<Vec<_>>();
        let spools = spool_owners(&self.data_dir.join("spool"), installed_spool)?;
        for (scope, owner) in &spools {
            let path = owner.dir();
            crate::pipeline::spool::check_rollback_state(None, read_watermark(path)?.as_deref())?;
            for (i, child) in fs::read_dir(path)?.enumerate() {
                if i >= MAX_FILES {
                    return Err(invalid("spool directory exceeds snapshot limit"));
                }
                let child = child?;
                if let Some(name) = child.file_name().to_str().filter(|s| spool_file(s)) {
                    paths.push((child.path(), format!("{scope}/{name}")));
                }
            }
        }
        if paths.len() > MAX_FILES {
            return Err(invalid("snapshot file limit exceeded"));
        }
        let mut remaining = MAX_BYTES;
        let mut entries = Vec::new();
        for (src, rel) in paths {
            // SQLite rebuilds shared memory from the WAL under its own locks.
            if rel.ends_with("-shm") && DBS.iter().any(|db| rel == format!("{db}-shm")) {
                continue;
            }
            let (size, sha256) = copy(&src, &files.join(&rel), remaining)?;
            remaining -= size;
            entries.push(SnapshotFile {
                relative_path: rel,
                size,
                sha256,
            });
        }
        // Recover/checkpoint a private copy, never open or repair the originals.
        // Publish a single checked DB including every committed WAL transaction.
        for db in DBS {
            let path = files.join(db);
            if !path.try_exists()? {
                if entries.iter().any(|e| {
                    e.relative_path
                        .strip_prefix(db)
                        .is_some_and(|s| matches!(s, "-wal" | "-journal"))
                }) {
                    return Err(invalid("inventory sidecar without primary database"));
                }
                continue;
            }
            let conn = rusqlite::Connection::open(&path).map_err(io::Error::other)?;
            let mode: String = conn
                .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
                .map_err(io::Error::other)?;
            let check: String = conn
                .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
                .map_err(io::Error::other)?;
            if mode != "delete" || check != "ok" {
                return Err(invalid("inventory checkpoint failed integrity check"));
            }
            drop(conn);
            entries.retain(|e| {
                !e.relative_path
                    .strip_prefix(db)
                    .is_some_and(|s| matches!(s, "" | "-wal" | "-journal"))
            });
            let (size, sha256) = stream(&path, &mut io::sink(), MAX_BYTES)?;
            fs::OpenOptions::new().write(true).open(&path)?.sync_all()?;
            entries.push(SnapshotFile {
                relative_path: (*db).into(),
                size,
                sha256,
            });
        }
        entries.sort_by_key(|e| e.relative_path.to_lowercase());
        if entries.windows(2).any(|pair| {
            pair[0].relative_path.to_lowercase() == pair[1].relative_path.to_lowercase()
        }) {
            return Err(invalid("ambiguous snapshot paths"));
        }
        let snapshot = StoreSnapshot {
            format: 1,
            from_version,
            created_at: now,
            files: entries,
        };
        let manifest = serde_json::to_vec(&snapshot).map_err(io::Error::other)?;
        if manifest.len() as u64 > MAX_MANIFEST
            || snapshot.files.iter().map(|f| f.size).sum::<u64>() > MAX_BYTES
        {
            return Err(invalid("snapshot exceeds publication limits"));
        }
        super::write_atomic(&tmp.join("snapshot.json"), &manifest)?;
        #[cfg(unix)]
        sync_tree(&tmp)?;
        let old = self.update_dir().join("snapshot.old");
        if dir(&self.snapshot_dir())? {
            if dir(&old)? {
                fs::remove_dir_all(&old)?;
            }
            publish(&self.snapshot_dir(), &old)?;
        }
        if let Err(e) = publish(&tmp, &self.snapshot_dir()) {
            if dir(&old)? {
                publish(&old, &self.snapshot_dir())?;
            }
            return Err(e);
        }
        if dir(&old)? {
            fs::remove_dir_all(old)?;
        }
        Ok(snapshot)
    }

    /// Loads a size-limited manifest. Format zero has the original capture scope.
    pub fn load_snapshot(&self) -> io::Result<Option<StoreSnapshot>> {
        dir(&self.update_dir())?;
        dir(&self.snapshot_dir())?;
        let path = self.snapshot_dir().join("snapshot.json");
        let Some(m) = metadata(&path)? else {
            return Ok(None);
        };
        if m.len() > MAX_MANIFEST {
            return Err(invalid("oversized snapshot manifest"));
        }
        let snapshot: StoreSnapshot =
            serde_json::from_reader(File::open(path)?.take(MAX_MANIFEST + 1))
                .map_err(io::Error::other)?;
        if snapshot.format > 1 || snapshot.files.len() > MAX_FILES {
            return Err(invalid("unsupported snapshot manifest"));
        }
        Ok(Some(snapshot))
    }

    /// Verifies and stages the complete snapshot before displacing any live file.
    /// A retry rebuilds staging from the immutable snapshot. First-displaced
    /// originals stay alongside the snapshot for recovery after any failure.
    pub fn restore_snapshot(&self) -> io::Result<StoreSnapshot> {
        self.restore(None, None)
    }

    pub(in crate::update) fn restore(
        &self,
        installed_spool: Option<&Path>,
        expected_version: Option<AgentVersion>,
    ) -> io::Result<StoreSnapshot> {
        let snapshot = self
            .load_snapshot()?
            .ok_or_else(|| invalid("missing rollback snapshot"))?;
        if expected_version.is_some_and(|v| v != snapshot.from_version) {
            return Err(invalid("snapshot version differs from rollback journal"));
        }
        let _locks = if snapshot.format == 1 {
            inventory_locks(&self.data_dir)?
        } else {
            vec![]
        };
        let files = self.snapshot_dir().join("files");
        let staged = self.update_dir().join("restore.tmp");
        fresh_dir(&staged)?;
        let mut keep = BTreeMap::new();
        let mut remaining = MAX_BYTES;
        for e in &snapshot.files {
            let rel = &e.relative_path;
            if !allowed(rel, snapshot.format)
                || keep.insert(rel.to_lowercase(), rel).is_some()
                || e.size > remaining
            {
                return Err(invalid("invalid snapshot manifest entry"));
            }
            remaining -= e.size;
            let src = files.join(rel);
            for parent in src
                .ancestors()
                .skip(1)
                .take_while(|p| p.starts_with(&files))
            {
                dir(parent)?;
            }
            // Rewinding tamper state would undo delivered revocations, spent
            // nonces and the trusted-time floor. Verify its snapshot as evidence.
            if rel == STATE_FILE
                && !metadata(&self.data_dir.join(rel))?.is_some_and(|m| m.is_file())
            {
                return Err(invalid("live tamper state missing"));
            }
            let (size, hash) = if rel == STATE_FILE || spool_path(rel) {
                stream(&src, &mut io::sink(), e.size)?
            } else {
                copy(&src, &staged.join(rel), e.size)?
            };
            if size != e.size || hash != e.sha256 {
                return Err(invalid("snapshot file failed integrity verification"));
            }
        }
        let spools = if snapshot.format == 1 {
            spool_owners(&self.data_dir.join("spool"), installed_spool)?
        } else {
            vec![]
        };
        if snapshot.format == 1 {
            for scope in ["spool", "installed-spool"] {
                let saved = files.join(scope);
                let Some((_, owner)) = spools.iter().find(|(name, _)| *name == scope) else {
                    if dir(&saved)? {
                        return Err(invalid("captured spool is missing"));
                    }
                    continue;
                };
                let live = owner.dir();
                if metadata(&saved.join(SPOOL_KEYRING_FILE))?.is_some()
                    && metadata(&live.join(SPOOL_KEYRING_FILE))?.is_none()
                {
                    return Err(invalid("live spool keyring missing"));
                }
                crate::pipeline::spool::check_rollback_state(
                    read_watermark(&saved)?.as_deref(),
                    read_watermark(live)?.as_deref(),
                )?;
            }
        }
        let live = store_paths(&self.data_dir, snapshot.format)?;
        let displaced = self.snapshot_dir().join("displaced");
        if !dir(&displaced)? {
            let tmp = self.update_dir().join("displaced.tmp");
            fresh_dir(&tmp)?;
            let mut budget = MAX_BYTES;
            for rel in &live {
                let (size, _) = copy(&self.data_dir.join(rel), &tmp.join(rel), budget)?;
                budget -= size;
            }
            #[cfg(unix)]
            sync_tree(&tmp)?;
            publish(&tmp, &displaced)?;
        }
        // Flush any candidate WAL/hot journal before replacing the main file.
        // If interrupted after this step, either main file stands on its own.
        // A busy or unreadable family remains recoverable from displaced/.
        if snapshot.format == 1 {
            for db in DBS {
                let path = self.data_dir.join(db);
                if ["-wal", "-journal", "-shm"]
                    .iter()
                    .any(|suffix| live.contains(&format!("{db}{suffix}")))
                {
                    if !path.is_file() {
                        return Err(invalid("live inventory sidecar without primary database"));
                    }
                    let conn = rusqlite::Connection::open_with_flags(
                        &path,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
                    )
                    .map_err(io::Error::other)?;
                    let mode: String = conn
                        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
                        .map_err(io::Error::other)?;
                    if mode != "delete" {
                        return Err(invalid("live inventory is busy"));
                    }
                }
            }
        }
        for rel in live {
            if rel == STATE_FILE {
                continue;
            }
            if keep.get(&rel.to_lowercase()) != Some(&&rel) {
                let src = self.data_dir.join(&rel);
                let trash = self.update_dir().join("restore.tmp/pruned").join(&rel);
                fs::create_dir_all(
                    trash
                        .parent()
                        .ok_or_else(|| invalid("missing prune directory"))?,
                )?;
                match publish(&src, &trash) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    result => result?,
                }
            }
        }
        for e in &snapshot.files {
            if e.relative_path == STATE_FILE || spool_path(&e.relative_path) {
                continue;
            }
            let dst = self.data_dir.join(&e.relative_path);
            fs::create_dir_all(
                dst.parent()
                    .ok_or_else(|| invalid("missing store parent"))?,
            )?;
            publish(&staged.join(&e.relative_path), &dst)?;
        }
        #[cfg(unix)]
        {
            // Publish newly created ancestors and persist removals from the live tree.
            for tree in ["record", "policy", "inventory"] {
                let path = self.data_dir.join(tree);
                if metadata(&path)?.is_some_and(|m| m.is_dir()) {
                    if tree == "inventory" {
                        File::open(path)?.sync_all()?;
                    } else {
                        sync_tree(&path)?;
                    }
                }
            }
            File::open(&self.data_dir)?.sync_all()?;
        }
        fs::remove_dir_all(staged)?;
        Ok(snapshot)
    }
}
