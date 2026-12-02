//! Durable per-host set of already-seen object SHA-256 hashes (#197).
//!
//! In `Summary` mode with `first_seen_ever_full`, the first execution on a
//! host of a previously unseen SHA-256 is emitted in full so initial sighting
//! evidence is never delayed or collapsed, while subsequent runs of that hash
//! (across windows and agent restarts) collapse into summaries.
//!
//! On disk, entries are stored in an append-only file (`seen_hashes.bin`) with
//! a magic header and a CRC-32C per 32-byte digest (`[sha256: 32][crc32c: 4]`).
//! Torn or corrupt tails are truncated on recovery. When the bounded cap
//! ([`DEFAULT_MAX_SEEN_HASHES`]) is exceeded, oldest entries are evicted FIFO
//! and the file is atomically compacted.

#![forbid(unsafe_code)]

use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use palisade_proto::events::Event;

use super::crc32c::crc32c;

/// Default maximum distinct SHA-256 hashes retained per host (~8 MiB in memory).
pub const DEFAULT_MAX_SEEN_HASHES: usize = 250_000;

/// File name inside the spool directory.
pub const SEEN_HASHES_FILE: &str = "seen_hashes.bin";

const MAGIC: [u8; 9] = *b"PALSEEN\x00\x01";
const RECORD_LEN: usize = 32 + 4;
/// Upper bound on bytes read from disk (~36 MiB = 1M records).
const MAX_FILE_READ: u64 = 36 << 20;

/// Backing storage for [`SeenHashTracker`].
pub trait SeenHashStore: Send {
    /// Reads all valid persisted hashes in insertion order, repairing any torn
    /// or corrupt tail on disk.
    ///
    /// # Errors
    ///
    /// Underlying I/O failure.
    fn load(&mut self) -> io::Result<Vec<[u8; 32]>>;

    /// Appends one newly seen hash record.
    ///
    /// # Errors
    ///
    /// Underlying I/O failure.
    fn append(&mut self, hash: &[u8; 32]) -> io::Result<()>;

    /// Atomically rewrites the entire file with `hashes` (used on compaction).
    ///
    /// # Errors
    ///
    /// Underlying I/O failure.
    fn rewrite(&mut self, hashes: &[[u8; 32]]) -> io::Result<()>;

    /// Flushes appended records durably to storage.
    ///
    /// # Errors
    ///
    /// Underlying I/O failure.
    fn sync(&mut self) -> io::Result<()>;
}

fn encode_record(hash: &[u8; 32]) -> [u8; RECORD_LEN] {
    let mut rec = [0u8; RECORD_LEN];
    rec[..32].copy_from_slice(hash);
    rec[32..].copy_from_slice(&crc32c(hash).to_le_bytes());
    rec
}

fn decode_all(bytes: &[u8]) -> (Vec<[u8; 32]>, usize, bool) {
    if bytes.is_empty() {
        return (Vec::new(), 0, false);
    }
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC.as_slice() {
        return (Vec::new(), 0, true);
    }
    let mut out = Vec::new();
    let mut at = MAGIC.len();
    while at + RECORD_LEN <= bytes.len() {
        let Some(rec) = bytes.get(at..at + RECORD_LEN) else {
            break;
        };
        let Ok(hash): Result<[u8; 32], _> = rec[..32].try_into() else {
            break;
        };
        let Ok(crc_bytes): Result<[u8; 4], _> = rec[32..].try_into() else {
            break;
        };
        if crc32c(&hash) != u32::from_le_bytes(crc_bytes) {
            return (out, at, true);
        }
        out.push(hash);
        at += RECORD_LEN;
    }
    let damaged = at != bytes.len();
    (out, at, damaged)
}

/// Disk-backed [`SeenHashStore`] in `<dir>/seen_hashes.bin`.
#[derive(Debug)]
pub struct FileSeenHashStore {
    path: PathBuf,
    file: Option<File>,
}

impl FileSeenHashStore {
    /// Creates a store rooted at `dir` (creating `dir` if missing).
    ///
    /// # Errors
    ///
    /// If `dir` cannot be created.
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        Ok(Self {
            path: dir.join(SEEN_HASHES_FILE),
            file: None,
        })
    }

    fn ensure_open(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            let exists = self.path.exists();
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            if !exists || file.metadata()?.len() == 0 {
                file.write_all(&MAGIC)?;
                file.sync_all()?;
            }
            self.file = Some(file);
        }
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("seen-hash file not open"))
    }
}

impl SeenHashStore for FileSeenHashStore {
    fn load(&mut self) -> io::Result<Vec<[u8; 32]>> {
        let bytes = match File::open(&self.path) {
            Ok(f) => {
                let mut buf = Vec::new();
                f.take(MAX_FILE_READ).read_to_end(&mut buf)?;
                buf
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let (hashes, valid_len, damaged) = decode_all(&bytes);
        if damaged {
            self.file = None;
            if valid_len == 0 {
                self.rewrite(&[])?;
            } else {
                let file = OpenOptions::new().write(true).open(&self.path)?;
                file.set_len(u64::try_from(valid_len).unwrap_or(u64::MAX))?;
                file.sync_all()?;
            }
        }
        Ok(hashes)
    }

    fn append(&mut self, hash: &[u8; 32]) -> io::Result<()> {
        let rec = encode_record(hash);
        self.ensure_open()?.write_all(&rec)
    }

    fn rewrite(&mut self, hashes: &[[u8; 32]]) -> io::Result<()> {
        self.file = None;
        let tmp = self.path.with_extension("bin.tmp");
        let mut file = File::create(&tmp)?;
        file.write_all(&MAGIC)?;
        for hash in hashes {
            file.write_all(&encode_record(hash))?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            file.sync_data()?;
        }
        Ok(())
    }
}

/// In-memory [`SeenHashStore`] whose clones share state, for deterministic
/// restart and crash tests.
#[derive(Clone, Debug, Default)]
pub struct MemorySeenHashStore(Arc<Mutex<Vec<u8>>>);

impl MemorySeenHashStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<u8>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Corrupts or truncates the raw persisted bytes for recovery tests.
    pub fn edit_raw(&self, f: impl FnOnce(&mut Vec<u8>)) {
        f(&mut self.lock());
    }
}

impl SeenHashStore for MemorySeenHashStore {
    fn load(&mut self) -> io::Result<Vec<[u8; 32]>> {
        let mut bytes = self.lock();
        let (hashes, valid_len, damaged) = decode_all(&bytes);
        if damaged {
            bytes.truncate(valid_len);
        }
        Ok(hashes)
    }

    fn append(&mut self, hash: &[u8; 32]) -> io::Result<()> {
        let mut bytes = self.lock();
        if bytes.is_empty() {
            bytes.extend_from_slice(&MAGIC);
        }
        bytes.extend_from_slice(&encode_record(hash));
        Ok(())
    }

    fn rewrite(&mut self, hashes: &[[u8; 32]]) -> io::Result<()> {
        let mut bytes = self.lock();
        bytes.clear();
        bytes.extend_from_slice(&MAGIC);
        for hash in hashes {
            bytes.extend_from_slice(&encode_record(hash));
        }
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Bounded durable set of SHA-256 digests already observed on this host (#197).
pub struct SeenHashTracker {
    store: Box<dyn SeenHashStore>,
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    max_entries: usize,
    dirty: bool,
}

impl std::fmt::Debug for SeenHashTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeenHashTracker")
            .field("len", &self.set.len())
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl SeenHashTracker {
    /// Opens a tracker over `store`, loading any persisted hashes and keeping
    /// at most `max_entries` (clamped to at least 1).
    ///
    /// # Errors
    ///
    /// If loading from `store` fails.
    pub fn open(mut store: Box<dyn SeenHashStore>, max_entries: usize) -> io::Result<Self> {
        let max_entries = max_entries.max(1);
        let loaded = store.load()?;
        let mut set = HashSet::with_capacity(loaded.len().min(max_entries));
        let mut order = VecDeque::with_capacity(loaded.len().min(max_entries));
        for hash in loaded {
            if set.insert(hash) {
                order.push_back(hash);
                while order.len() > max_entries {
                    if let Some(evicted) = order.pop_front() {
                        set.remove(&evicted);
                    }
                }
            }
        }
        Ok(Self {
            store,
            set,
            order,
            max_entries,
            dirty: false,
        })
    }

    /// Records `hash`. Returns `true` if `hash` had never been seen before on
    /// this host (and is now tracked), or `false` if it was already known.
    pub fn observe(&mut self, hash: [u8; 32]) -> bool {
        if !self.set.insert(hash) {
            return false;
        }
        self.order.push_back(hash);
        if self.order.len() > self.max_entries {
            while self.order.len() > self.max_entries {
                if let Some(evicted) = self.order.pop_front() {
                    self.set.remove(&evicted);
                }
            }
            let snapshot: Vec<[u8; 32]> = self.order.iter().copied().collect();
            if let Err(e) = self.store.rewrite(&snapshot) {
                tracing::warn!(error = %e, "could not compact seen-hash store");
            }
            self.dirty = false;
        } else {
            if let Err(e) = self.store.append(&hash) {
                tracing::warn!(error = %e, "could not persist newly seen hash");
            }
            self.dirty = true;
        }
        true
    }

    /// Whether `hash` has already been seen on this host.
    #[must_use]
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.set.contains(hash)
    }

    /// Number of tracked hashes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Whether no hashes have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Syncs any appended hashes durably to storage.
    ///
    /// # Errors
    ///
    /// Underlying storage sync error.
    pub fn sync(&mut self) -> io::Result<()> {
        if self.dirty {
            self.store.sync()?;
            self.dirty = false;
        }
        Ok(())
    }
}

/// Extracts the primary content SHA-256 hash of an event's target object, if
/// present (file SHA-256, script content SHA-256, or process image SHA-256).
#[must_use]
pub fn event_object_hash(event: &Event) -> Option<[u8; 32]> {
    event
        .file
        .as_ref()
        .and_then(|f| f.hashes.sha256)
        .or_else(|| event.script.as_ref().and_then(|s| s.content_sha256))
        .or_else(|| event.process.as_ref().and_then(|p| p.hashes.sha256))
        .map(|h| *h.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_persists_across_restarts_and_repairs_torn_tail() {
        let backing = MemorySeenHashStore::default();
        let mut tracker = SeenHashTracker::open(Box::new(backing.clone()), 100).unwrap();
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert!(tracker.observe(a));
        assert!(!tracker.observe(a));
        assert!(tracker.observe(b));
        tracker.sync().unwrap();
        drop(tracker);

        // Append a torn partial record.
        backing.edit_raw(|buf| buf.extend_from_slice(&[9, 9, 9, 9, 9]));
        let mut reopened = SeenHashTracker::open(Box::new(backing.clone()), 100).unwrap();
        assert_eq!(reopened.len(), 2);
        assert!(reopened.contains(&a));
        assert!(reopened.contains(&b));
        assert!(!reopened.observe(a));
        assert!(reopened.observe([3u8; 32]));
    }

    #[test]
    fn tracker_enforces_fifo_cap_and_compacts_on_disk() {
        let dir = std::env::temp_dir().join(format!("palisade-seen-hashes-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = FileSeenHashStore::open(&dir).unwrap();
        let mut tracker = SeenHashTracker::open(Box::new(store), 3).unwrap();
        for i in 1u8..=5 {
            assert!(tracker.observe([i; 32]));
        }
        tracker.sync().unwrap();
        assert_eq!(tracker.len(), 3);
        assert!(!tracker.contains(&[1u8; 32]));
        assert!(!tracker.contains(&[2u8; 32]));
        assert!(tracker.contains(&[3u8; 32]));
        assert!(tracker.contains(&[5u8; 32]));
        drop(tracker);

        let reopened =
            SeenHashTracker::open(Box::new(FileSeenHashStore::open(&dir).unwrap()), 3).unwrap();
        assert_eq!(reopened.len(), 3);
        assert!(reopened.contains(&[3u8; 32]));
        assert!(reopened.contains(&[4u8; 32]));
        assert!(reopened.contains(&[5u8; 32]));
        let _ = fs::remove_dir_all(&dir);
    }
}
