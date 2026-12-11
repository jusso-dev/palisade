//! The first-offence buffer (#180).
//!
//! Before an unauthorised process may destroy the original of a file with a
//! protected extension (overwrite, rename or delete), wherever it is, the
//! agent copies the original into a
//! protected cache, for the first [`config::Buffer::files_per_tree`] files
//! of each process tree. So when a detection fires after a few files, those
//! files can be put back.
//!
//! **This is best-effort.** It is size-capped (default 512 MiB), oldest
//! copies are dropped first when the cap is reached, a file bigger than the
//! cap is not copied, only the first files of a tree are kept, copies
//! expire, and a file the agent cannot read is skipped. It complements
//! backups; it does not replace them.
//!
//! The cache itself is behind [`BackupStore`]; the OS store keeps copies in
//! the agent's data folder, which only SYSTEM can read.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use palisade_core::platform::{MonotonicTime, ProcessKey, Result};

use super::{config, fold_path};

/// Where kept originals go.
pub trait BackupStore {
    /// Copies the file at `path` into the cache under `id`. Returns its size.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or the copy written.
    fn copy_in(&mut self, id: u64, path: &str) -> Result<u64>;
    /// The size of `path`, to check it fits before copying.
    ///
    /// # Errors
    ///
    /// When the file cannot be inspected.
    fn size_of(&self, path: &str) -> Result<u64>;
    /// Removes the copy `id`.
    ///
    /// # Errors
    ///
    /// When it cannot be removed.
    fn discard(&mut self, id: u64) -> Result<()>;
}

/// One kept original.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The copy's ID in the store.
    pub id: u64,
    /// The original path.
    pub path: String,
    /// The process tree that touched it.
    pub tree: ProcessKey,
    /// Its size.
    pub size: u64,
    /// When it was kept.
    pub at: MonotonicTime,
}

/// What [`FirstOffenceBuffer::preserve`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Preserve {
    /// The original was copied.
    Kept(u64),
    /// It was already kept for this tree.
    AlreadyKept,
    /// The tree has had its quota of files.
    QuotaReached,
    /// The file is larger than the cache.
    TooLarge,
    /// The buffer is off.
    Disabled,
    /// The copy failed.
    Failed(String),
}

/// The buffer's bookkeeping.
#[derive(Debug)]
pub struct FirstOffenceBuffer {
    enabled: bool,
    per_tree: usize,
    max_bytes: u64,
    retain_us: u64,
    used: u64,
    next_id: u64,
    kept: VecDeque<Kept>,
    per_tree_paths: BTreeMap<ProcessKey, BTreeSet<String>>,
}

impl FirstOffenceBuffer {
    /// A buffer with `settings`.
    #[must_use]
    pub fn new(settings: &config::Buffer) -> Self {
        Self {
            enabled: settings.enabled,
            per_tree: usize::try_from(settings.files_per_tree).unwrap_or(usize::MAX),
            max_bytes: settings.max_bytes(),
            retain_us: u64::from(settings.retain_secs).saturating_mul(1_000_000),
            used: 0,
            next_id: 1,
            kept: VecDeque::new(),
            per_tree_paths: BTreeMap::new(),
        }
    }

    /// The bytes in use.
    #[must_use]
    pub const fn used(&self) -> u64 {
        self.used
    }

    /// The kept originals, oldest first.
    pub fn kept(&self) -> impl Iterator<Item = &Kept> {
        self.kept.iter()
    }

    /// The originals kept for `tree`.
    #[must_use]
    pub fn kept_for(&self, tree: ProcessKey) -> Vec<String> {
        self.kept
            .iter()
            .filter(|k| k.tree == tree)
            .map(|k| k.path.clone())
            .collect()
    }

    /// Keeps a copy of `path` for `tree`, if the tree's quota and the cap
    /// allow.
    pub fn preserve<S: BackupStore + ?Sized>(
        &mut self,
        store: &mut S,
        tree: ProcessKey,
        path: &str,
        now: MonotonicTime,
    ) -> Preserve {
        if !self.enabled {
            return Preserve::Disabled;
        }
        self.expire(store, now);
        let key = fold_path(path);
        let seen = self.per_tree_paths.entry(tree).or_default();
        if seen.contains(&key) {
            return Preserve::AlreadyKept;
        }
        if seen.len() >= self.per_tree {
            return Preserve::QuotaReached;
        }
        let size = match store.size_of(path) {
            Ok(s) => s,
            Err(e) => return Preserve::Failed(e.to_string()),
        };
        if size > self.max_bytes {
            return Preserve::TooLarge;
        }
        while self.used.saturating_add(size) > self.max_bytes {
            if !self.drop_oldest(store) {
                break;
            }
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        match store.copy_in(id, path) {
            Ok(actual) => {
                self.used = self.used.saturating_add(actual);
                self.per_tree_paths.entry(tree).or_default().insert(key);
                self.kept.push_back(Kept {
                    id,
                    path: path.to_owned(),
                    tree,
                    size: actual,
                    at: now,
                });
                while self.used > self.max_bytes {
                    if !self.drop_oldest(store) {
                        break;
                    }
                }
                Preserve::Kept(id)
            }
            Err(e) => Preserve::Failed(e.to_string()),
        }
    }

    /// Drops copies older than the retention time.
    pub fn expire<S: BackupStore + ?Sized>(&mut self, store: &mut S, now: MonotonicTime) {
        while self
            .kept
            .front()
            .is_some_and(|k| now.0.saturating_sub(k.at.0) > self.retain_us)
        {
            self.drop_oldest(store);
        }
        let live: BTreeSet<ProcessKey> = self.kept.iter().map(|k| k.tree).collect();
        self.per_tree_paths.retain(|t, _| live.contains(t));
    }

    fn drop_oldest<S: BackupStore + ?Sized>(&mut self, store: &mut S) -> bool {
        let Some(old) = self.kept.pop_front() else {
            return false;
        };
        // A copy that cannot be removed is still forgotten: the store's own
        // cleanup removes orphans, and the cap must hold.
        let _ = store.discard(old.id);
        self.used = self.used.saturating_sub(old.size);
        true
    }
}
