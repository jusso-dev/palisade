//! Behavioural encryption detection (#180).
//!
//! Scoring is per process tree, over a sliding window (default 30 s). Each
//! file event may raise a [`Signal`]; a file with at least one signal is a
//! *suspicious file*. A detection fires when the tree has
//! [`config::Behaviour::threshold`] suspicious files within
//! `trigger_secs` (default 3 in 10 s), or when a tree-wide pattern fires:
//! a mass rename to one unknown extension, a ransom note, or a wide
//! traversal with suspicious files.
//!
//! The signals:
//!
//! - [`Signal::HighEntropyOverwrite`]: an existing file was overwritten
//!   with data above the entropy threshold (7.5 bits per byte over the
//!   first 4 KiB) that does not start with a compressed format's magic.
//! - [`Signal::ExtensionChanged`]: a file with a known type was renamed to
//!   a new extension that is not a known type (`report.docx` to
//!   `report.docx.locked`).
//! - [`Signal::MassRename`]: many files gained the same unknown extension.
//! - [`Signal::ReadWriteDelete`]: a file was read, a new file in the same
//!   folder was written with high-entropy data that is not a compressed
//!   format, and the original was deleted (copy-encrypt-delete). A
//!   safe-save (write a temporary copy, delete the original, rename) writes
//!   a document format, so it does not match.
//! - [`Signal::MagicMismatch`]: after a write, the file no longer starts
//!   with the magic bytes its extension promises.
//! - [`Signal::RansomNote`]: the same new file name was created in many
//!   folders.
//! - [`Signal::WideTraversal`]: the tree modified files in many folders.
//!
//! Memory is bounded: per tree at most [`MAX_FILES_PER_TREE`] files and
//! [`MAX_NAMES_PER_TREE`] created names are tracked, at most
//! [`MAX_TREES`] trees, and anything older than the window is dropped.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, VecDeque};

use palisade_core::platform::{MonotonicTime, ProcessKey};
use serde::{Deserialize, Serialize};

use super::{
    config, entropy, extension, file_name, fold_path, locations::is_shell_file, parent_dir,
};

/// The most files tracked per tree in one window.
pub const MAX_FILES_PER_TREE: usize = 4096;
/// The most created file names tracked per tree in one window.
pub const MAX_NAMES_PER_TREE: usize = 1024;
/// The most process trees tracked at once. Past it, the tree seen least
/// recently is dropped.
pub const MAX_TREES: usize = 2048;

/// A behavioural signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    /// An existing file was overwritten with high-entropy data.
    HighEntropyOverwrite,
    /// A file was renamed to a new, unknown extension.
    ExtensionChanged,
    /// Many files gained the same unknown extension.
    MassRename,
    /// Read, write a new file, delete the original.
    ReadWriteDelete,
    /// The file no longer matches its extension's format.
    MagicMismatch,
    /// The same new file name was created in many folders.
    RansomNote,
    /// Files were modified in many folders.
    WideTraversal,
}

/// One file event for scoring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileEvent {
    /// The file was read.
    Read {
        /// The file.
        path: String,
    },
    /// A file was created (or opened for writing for the first time).
    Create {
        /// The file.
        path: String,
    },
    /// Data was written. `head` and `tail` are the first and last 4 KiB of
    /// the write stream (they may overlap or be empty).
    Write {
        /// The file.
        path: String,
        /// Whether the file had data before.
        overwrite: bool,
        /// The first bytes written.
        head: Vec<u8>,
        /// The last bytes written.
        tail: Vec<u8>,
    },
    /// The file was renamed.
    Rename {
        /// The old path.
        from: String,
        /// The new path.
        to: String,
    },
    /// The file was deleted.
    Delete {
        /// The file.
        path: String,
    },
}

impl FileEvent {
    /// The path the event is about (the new path for a rename).
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Read { path }
            | Self::Create { path }
            | Self::Write { path, .. }
            | Self::Delete { path } => path,
            Self::Rename { to, .. } => to,
        }
    }
}

/// Operation counts in the window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// Reads.
    pub reads: u32,
    /// Writes (and creates).
    pub writes: u32,
    /// Renames.
    pub renames: u32,
    /// Deletes.
    pub deletes: u32,
}

/// A file and the signals it raised, for the evidence bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedFile {
    /// The file (the last path it had).
    pub path: String,
    /// Its signals.
    pub signals: Vec<Signal>,
    /// The highest entropy seen written to it, in millibits per byte.
    pub entropy_millibits: u32,
}

/// What [`Scorer::observe`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observation {
    /// The signals this event raised.
    pub signals: Vec<Signal>,
    /// Set when the tree crossed the threshold with this event.
    pub triggered: Option<Trigger>,
}

/// A threshold crossing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trigger {
    /// Every signal seen in the window.
    pub signals: Vec<Signal>,
    /// The suspicious files in the trigger interval.
    pub score: u32,
    /// The files most affected.
    pub top_files: Vec<AffectedFile>,
    /// Operation counts.
    pub counts: Counts,
    /// When the oldest counted event happened.
    pub first_seen: MonotonicTime,
}

#[derive(Clone, Debug)]
struct FileState {
    display: String,
    read_at: Option<MonotonicTime>,
    signals: BTreeSet<Signal>,
    entropy_millibits: u32,
    /// High-entropy data that is not a compressed format was written.
    random_write: bool,
    flagged: bool,
    last: MonotonicTime,
}

#[derive(Debug)]
struct TreeState {
    files: HashMap<String, FileState>,
    /// Folded created name to the folders it was created in.
    names: HashMap<String, BTreeSet<String>>,
    /// Unknown extension to the files renamed to it.
    new_extensions: HashMap<String, BTreeSet<String>>,
    /// Folders modified in the window, with the last time.
    dirs: HashMap<String, MonotonicTime>,
    /// Times files became suspicious, oldest first.
    flagged: VecDeque<MonotonicTime>,
    counts: Counts,
    /// When the counts started.
    since: MonotonicTime,
    tree_signals: BTreeSet<Signal>,
    last: MonotonicTime,
    triggered: bool,
}

impl TreeState {
    fn new(now: MonotonicTime) -> Self {
        Self {
            files: HashMap::new(),
            names: HashMap::new(),
            new_extensions: HashMap::new(),
            dirs: HashMap::new(),
            flagged: VecDeque::new(),
            counts: Counts::default(),
            since: now,
            tree_signals: BTreeSet::new(),
            last: now,
            triggered: false,
        }
    }
}

/// The scoring settings, apart from the per-tree state so both can be
/// borrowed at once.
#[derive(Debug)]
struct Settings {
    window_us: u64,
    trigger_us: u64,
    threshold: u32,
    entropy_millibits: u32,
    mass_rename_files: usize,
    ransom_note_dirs: usize,
    traversal_dirs: usize,
    top_files: usize,
}

/// The per-tree scorer.
#[derive(Debug)]
pub struct Scorer {
    settings: Settings,
    trees: HashMap<ProcessKey, TreeState>,
}

impl Scorer {
    /// A scorer with `settings`, listing up to `top_files` files in a trigger.
    #[must_use]
    pub fn new(settings: &config::Behaviour, top_files: u32) -> Self {
        let size = |v: u32| usize::try_from(v).unwrap_or(usize::MAX);
        Self {
            settings: Settings {
                window_us: u64::from(settings.window_secs).saturating_mul(1_000_000),
                trigger_us: u64::from(settings.trigger_secs).saturating_mul(1_000_000),
                threshold: settings.threshold().max(1),
                entropy_millibits: settings.entropy_millibits,
                mass_rename_files: size(settings.mass_rename_files),
                ransom_note_dirs: size(settings.ransom_note_dirs),
                traversal_dirs: size(settings.traversal_dirs),
                top_files: size(top_files),
            },
            trees: HashMap::new(),
        }
    }

    /// The trees being tracked.
    #[must_use]
    pub fn tracked_trees(&self) -> usize {
        self.trees.len()
    }

    /// Forgets `tree` (it was contained, or exited).
    pub fn forget(&mut self, tree: ProcessKey) {
        self.trees.remove(&tree);
    }

    /// Scores `event` by `tree` at `now`. A tree triggers once: later events
    /// still raise signals but do not trigger again until [`Self::forget`].
    pub fn observe(
        &mut self,
        tree: ProcessKey,
        now: MonotonicTime,
        event: &FileEvent,
    ) -> Observation {
        self.evict(tree, now);
        let cfg = &self.settings;
        let state = self
            .trees
            .entry(tree)
            .or_insert_with(|| TreeState::new(now));
        state.last = now;
        prune(state, now, cfg.window_us);

        let mut signals = BTreeSet::new();
        let mut flag_paths: Vec<&str> = Vec::new();
        match event {
            FileEvent::Read { path } => {
                state.counts.reads = state.counts.reads.saturating_add(1);
                if let Some(f) = file(state, path, now) {
                    f.read_at = Some(now);
                }
            }
            FileEvent::Create { path } => {
                state.counts.writes = state.counts.writes.saturating_add(1);
                note_dir(state, path, now);
                note_name(state, cfg, path, &mut signals);
            }
            FileEvent::Write {
                path,
                overwrite,
                head,
                tail,
            } => {
                state.counts.writes = state.counts.writes.saturating_add(1);
                note_dir(state, path, now);
                let bits = entropy::shannon(head).max(entropy::shannon(tail));
                let millibits = entropy::to_millibits(bits);
                let compressed = entropy::compressed_format(head).is_some();
                let random = !compressed && millibits > cfg.entropy_millibits;
                if *overwrite && random {
                    signals.insert(Signal::HighEntropyOverwrite);
                }
                if let Some(ext) = extension(path)
                    && entropy::magic_mismatch(&ext, head).is_some()
                    && (*overwrite || random)
                {
                    signals.insert(Signal::MagicMismatch);
                }
                if let Some(f) = file(state, path, now) {
                    f.entropy_millibits = f.entropy_millibits.max(millibits);
                    f.random_write |= random;
                }
                if !*overwrite {
                    note_name(state, cfg, path, &mut signals);
                }
                flag_paths.push(path);
            }
            FileEvent::Rename { from, to } => {
                state.counts.renames = state.counts.renames.saturating_add(1);
                note_dir(state, to, now);
                let mut moved = state
                    .files
                    .remove(&fold_path(from))
                    .unwrap_or_else(|| FileState::new(to, now));
                moved.display.clone_from(to);
                moved.last = now;
                if state.files.len() < MAX_FILES_PER_TREE {
                    state.files.insert(fold_path(to), moved);
                }
                let old_ext = extension(from);
                let new_ext = extension(to);
                if new_ext != old_ext
                    && old_ext.as_deref().is_some_and(is_known_extension)
                    && let Some(ext) = new_ext
                    && !is_known_extension(&ext)
                {
                    signals.insert(Signal::ExtensionChanged);
                    let renamed = state.new_extensions.entry(ext).or_default();
                    if renamed.len() < MAX_FILES_PER_TREE {
                        renamed.insert(fold_path(to));
                    }
                    if renamed.len() >= cfg.mass_rename_files {
                        signals.insert(Signal::MassRename);
                    }
                }
                flag_paths.push(to);
            }
            FileEvent::Delete { path } => {
                state.counts.deletes = state.counts.deletes.saturating_add(1);
                note_dir(state, path, now);
                let key = fold_path(path);
                let was_read = state.files.get(&key).is_some_and(|f| f.read_at.is_some());
                let dir = fold_path(parent_dir(path));
                let encrypted_sibling = state.files.iter().any(|(k, f)| {
                    *k != key
                        && f.random_write
                        && f.read_at.is_none()
                        && fold_path(parent_dir(k)) == dir
                });
                if was_read && encrypted_sibling {
                    signals.insert(Signal::ReadWriteDelete);
                    flag_paths.push(path);
                }
            }
        }

        if state.dirs.len() >= cfg.traversal_dirs {
            state.tree_signals.insert(Signal::WideTraversal);
        }
        let file_signals: Vec<Signal> = signals
            .iter()
            .copied()
            .filter(|s| *s != Signal::RansomNote)
            .collect();
        if !file_signals.is_empty() {
            for p in flag_paths {
                if let Some(f) = file(state, p, now) {
                    f.signals.extend(file_signals.iter().copied());
                    if !f.flagged {
                        f.flagged = true;
                        state.flagged.push_back(now);
                    }
                }
            }
        }
        state.tree_signals.extend(signals.iter().copied());

        let triggered = check_trigger(state, cfg, now);
        Observation {
            signals: signals.into_iter().collect(),
            triggered,
        }
    }

    fn evict(&mut self, keep: ProcessKey, now: MonotonicTime) {
        let window_us = self.settings.window_us;
        self.trees
            .retain(|k, t| *k == keep || now.0.saturating_sub(t.last.0) <= window_us);
        if self.trees.len() >= MAX_TREES && !self.trees.contains_key(&keep) {
            let oldest = self
                .trees
                .iter()
                .min_by_key(|(_, t)| t.last)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.trees.remove(&k);
            }
        }
    }
}

impl FileState {
    fn new(path: &str, now: MonotonicTime) -> Self {
        Self {
            display: path.to_owned(),
            read_at: None,
            signals: BTreeSet::new(),
            entropy_millibits: 0,
            random_write: false,
            flagged: false,
            last: now,
        }
    }
}

fn note_dir(state: &mut TreeState, path: &str, now: MonotonicTime) {
    let dir = fold_path(parent_dir(path));
    if state.dirs.len() < MAX_FILES_PER_TREE || state.dirs.contains_key(&dir) {
        state.dirs.insert(dir, now);
    }
}

fn note_name(state: &mut TreeState, cfg: &Settings, path: &str, signals: &mut BTreeSet<Signal>) {
    if is_shell_file(path) {
        return;
    }
    let name = file_name(path).to_lowercase();
    if !state.names.contains_key(&name) && state.names.len() >= MAX_NAMES_PER_TREE {
        return;
    }
    let dirs = state.names.entry(name).or_default();
    dirs.insert(fold_path(parent_dir(path)));
    if dirs.len() >= cfg.ransom_note_dirs {
        signals.insert(Signal::RansomNote);
    }
}

fn check_trigger(state: &mut TreeState, cfg: &Settings, now: MonotonicTime) -> Option<Trigger> {
    if state.triggered {
        return None;
    }
    let since = now.0.saturating_sub(cfg.trigger_us);
    let recent = state.flagged.iter().filter(|t| t.0 >= since).count();
    let score = u32::try_from(recent).unwrap_or(u32::MAX);
    let ts = &state.tree_signals;
    // Tree-wide patterns: a mass rename alone, or a ransom note or a wide
    // traversal together with suspicious files.
    let pattern = ts.contains(&Signal::MassRename)
        || (ts.contains(&Signal::RansomNote) && score >= 1)
        || (ts.contains(&Signal::WideTraversal) && score >= 2);
    if score < cfg.threshold && !pattern {
        return None;
    }
    state.triggered = true;
    let mut files: Vec<AffectedFile> = state
        .files
        .values()
        .filter(|f| !f.signals.is_empty())
        .map(|f| AffectedFile {
            path: f.display.clone(),
            signals: f.signals.iter().copied().collect(),
            entropy_millibits: f.entropy_millibits,
        })
        .collect();
    files.sort_by(|a, b| {
        b.signals
            .len()
            .cmp(&a.signals.len())
            .then(b.entropy_millibits.cmp(&a.entropy_millibits))
            .then_with(|| a.path.cmp(&b.path))
    });
    files.truncate(cfg.top_files);
    let first_seen = state
        .flagged
        .front()
        .map_or(state.since, |t| (*t).min(state.since));
    Some(Trigger {
        signals: state.tree_signals.iter().copied().collect(),
        score,
        top_files: files,
        counts: state.counts,
        first_seen,
    })
}

/// The file state for `path`, created if there is room.
fn file<'a>(state: &'a mut TreeState, path: &str, now: MonotonicTime) -> Option<&'a mut FileState> {
    let key = fold_path(path);
    if !state.files.contains_key(&key) && state.files.len() >= MAX_FILES_PER_TREE {
        return None;
    }
    let f = state
        .files
        .entry(key)
        .or_insert_with(|| FileState::new(path, now));
    f.last = now;
    Some(f)
}

/// Drops what is older than the window. A tree that has gone quiet for a
/// whole window starts again from nothing (unless it already triggered).
fn prune(state: &mut TreeState, now: MonotonicTime, window_us: u64) {
    let cutoff = now.0.saturating_sub(window_us);
    state.files.retain(|_, f| f.last.0 >= cutoff);
    state.dirs.retain(|_, t| t.0 >= cutoff);
    while state.flagged.front().is_some_and(|t| t.0 < cutoff) {
        state.flagged.pop_front();
    }
    if state.files.is_empty()
        && state.dirs.is_empty()
        && state.flagged.is_empty()
        && !state.triggered
    {
        *state = TreeState::new(now);
    }
}

/// Extensions of ordinary document, media, archive and temporary files: a
/// rename to one of these is not suspicious by itself.
#[must_use]
pub fn is_known_extension(ext: &str) -> bool {
    config::DEFAULT_PROTECTED_EXTENSIONS.contains(&ext)
        || KNOWN_EXTRA.contains(&ext)
        || ext.chars().all(|c| c.is_ascii_digit())
}

const KNOWN_EXTRA: &[&str] = &[
    "tmp",
    "temp",
    "part",
    "partial",
    "crdownload",
    "download",
    "old",
    "orig",
    "bak",
    "backup",
    "log",
    "lock",
    "swp",
    "exe",
    "dll",
    "msi",
    "lnk",
    "url",
    "ini",
    "cfg",
    "dat",
    "mp3",
    "mp4",
    "mov",
    "avi",
    "wav",
    "flac",
    "ogg",
    "m4a",
    "mkv",
    "wmv",
    "htm",
    "rtf",
    "ics",
    "vcf",
    "key",
    "pages",
    "numbers",
    "o",
    "obj",
    "pdb",
    "lib",
    "a",
    "so",
    "rlib",
    "rmeta",
    "d",
    "class",
    "pyc",
    "map",
    "cache",
    "idx",
    "pack",
    "new",
    "sig",
    "asc",
];
