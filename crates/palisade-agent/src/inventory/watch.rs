//! Directory watching and non-USN volume / UNC network-path enumeration (#60).
//!
//! Volumes without an NTFS/ReFS USN journal (FAT32, exFAT, SMB/UNC network
//! shares) use [`DirectoryWatcher`] for incremental change notifications
//! (`ReadDirectoryChangesW` on Windows via `WindowsDirectoryWatcher`, or
//! [`PollingWatcher`] as a portable fallback) combined with periodic rescans
//! and [`DirectoryVolumeSource`] enumeration that never follows symlinks or
//! junctions.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use palisade_core::platform::Clock as _;
use palisade_fileid::fsctx::fold_case;
use palisade_fileid::fsctx::ntfs::JournalData;
use palisade_fileid::fsctx::volume::LocationClass;
use palisade_fileid::identity::{Tier, Tiers, identify};
use sha2::{Digest as _, Sha256};

use super::ResolvedIdentityEnv;
use super::engine::{Identified, Identifier, Listed, SourceError, VolumeSource};
use super::entry::{EntryKey, IdentitySummary};
use super::store::JournalCursor;
use super::track::{Change, ChangeFlags};
use crate::platform::SystemClock;
use crate::policy_cache::PolicyCache;

/// Maximum depth walked when enumerating a directory tree (cycle guard).
const MAX_WALK_DEPTH: usize = 128;

/// Page size returned by [`DirectoryVolumeSource::list`].
const LIST_PAGE_SIZE: usize = 2_048;

/// Kind of filesystem change reported by a [`DirectoryWatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatchEventKind {
    /// A file or directory was created.
    Added,
    /// A file or directory was removed.
    Removed,
    /// A file or directory was modified.
    Modified,
    /// The old path of a rename (paired with [`Self::RenamedNew`]).
    RenamedOld,
    /// The new path of a rename.
    RenamedNew,
    /// The kernel or watcher buffer overflowed; a full rescan is required.
    Overflow,
}

/// One change notification produced by a [`DirectoryWatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    /// Full path of the affected file or directory (empty for [`WatchEventKind::Overflow`]).
    pub path: String,
    /// What happened.
    pub kind: WatchEventKind,
}

/// Failure reading events from a [`DirectoryWatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchError(pub String);

impl std::fmt::Display for WatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WatchError {}

/// Incremental directory change source for non-USN volumes and UNC shares (#60).
pub trait DirectoryWatcher: Send {
    /// Root path being watched.
    fn root(&self) -> &str;

    /// Returns any newly observed events without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`WatchError`] if the underlying watcher failed.
    fn poll_events(&mut self) -> Result<Vec<WatchEvent>, WatchError>;
}

/// Deterministic 128-bit synthetic file ID derived from a case-folded path,
/// used on file systems without stable 128-bit file IDs (FAT, exFAT, UNC).
#[must_use]
pub fn synthetic_file_id(path: &str) -> [u8; 16] {
    let folded = fold_case(path);
    let digest = Sha256::digest([b"palisade-path-id-v1\0".as_slice(), folded.as_bytes()].concat());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Deterministic 64-bit synthetic volume serial derived from a normalised root
/// path (for UNC shares or file systems without a hardware volume serial).
#[must_use]
pub fn synthetic_volume_serial(root: &str) -> u64 {
    let folded = fold_case(root.trim_end_matches(['\\', '/']));
    let digest =
        Sha256::digest([b"palisade-vol-serial-v1\0".as_slice(), folded.as_bytes()].concat());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(bytes).max(1)
}

/// Parses a raw Windows `FILE_NOTIFY_INFORMATION` byte buffer returned by
/// `ReadDirectoryChangesW` into portable [`WatchEvent`]s.
///
/// Layout of each entry (4-byte aligned):
/// - `0..4`: `NextEntryOffset: u32` (0 for the last record)
/// - `4..8`: `Action: u32` (`1=ADDED`, `2=REMOVED`, `3=MODIFIED`,
///   `4=RENAMED_OLD_NAME`, `5=RENAMED_NEW_NAME`)
/// - `8..12`: `FileNameLength: u32` (bytes, must be even)
/// - `12..12+FileNameLength`: UTF-16LE relative path (not NUL-terminated)
///
/// # Errors
///
/// Returns [`WatchError`] if a record is truncated, misaligned, or contains
/// invalid UTF-16.
pub fn parse_file_notify_info(root: &str, bytes: &[u8]) -> Result<Vec<WatchEvent>, WatchError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let base = root.trim_end_matches(['\\', '/']);
    let mut offset = 0usize;
    let mut out = Vec::new();
    let mut visited = 0usize;

    loop {
        visited += 1;
        if visited > 16_384 {
            return Err(WatchError(
                "notify record chain exceeded safety bound".into(),
            ));
        }
        let header = bytes
            .get(offset..offset.saturating_add(12))
            .ok_or_else(|| WatchError("truncated FILE_NOTIFY_INFORMATION header".into()))?;
        let next_offset = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let action = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let name_len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let name_len = usize::try_from(name_len)
            .map_err(|_| WatchError("FILE_NOTIFY_INFORMATION name length overflow".into()))?;
        if name_len % 2 != 0 {
            return Err(WatchError(
                "FILE_NOTIFY_INFORMATION odd UTF-16 length".into(),
            ));
        }
        let name_start = offset
            .checked_add(12)
            .ok_or_else(|| WatchError("FILE_NOTIFY_INFORMATION offset overflow".into()))?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| WatchError("FILE_NOTIFY_INFORMATION length overflow".into()))?;
        let name_bytes = bytes
            .get(name_start..name_end)
            .ok_or_else(|| WatchError("truncated FILE_NOTIFY_INFORMATION name".into()))?;
        let units: Vec<u16> = name_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let rel = String::from_utf16(&units)
            .map_err(|_| WatchError("invalid UTF-16 in FILE_NOTIFY_INFORMATION".into()))?;
        let kind = match action {
            1 => WatchEventKind::Added,
            2 => WatchEventKind::Removed,
            3 => WatchEventKind::Modified,
            4 => WatchEventKind::RenamedOld,
            5 => WatchEventKind::RenamedNew,
            other => {
                return Err(WatchError(format!(
                    "unknown FILE_NOTIFY_INFORMATION action {other}"
                )));
            }
        };
        let full = if base.is_empty() {
            rel
        } else {
            format!("{base}\\{rel}")
        };
        out.push(WatchEvent { path: full, kind });

        if next_offset == 0 {
            break;
        }
        let step = usize::try_from(next_offset)
            .map_err(|_| WatchError("FILE_NOTIFY_INFORMATION next offset overflow".into()))?;
        if step < 12 || step % 4 != 0 {
            return Err(WatchError(
                "invalid FILE_NOTIFY_INFORMATION next offset".into(),
            ));
        }
        offset = offset
            .checked_add(step)
            .ok_or_else(|| WatchError("FILE_NOTIFY_INFORMATION offset overflow".into()))?;
        if offset >= bytes.len() {
            return Err(WatchError(
                "FILE_NOTIFY_INFORMATION next offset out of bounds".into(),
            ));
        }
    }
    Ok(out)
}

/// Translates [`WatchEvent`]s into inventory [`Change`]s for `volume_serial`.
/// Returns `(changes, overflow)` where `overflow == true` signals that a
/// reconciliation rescan should run.
#[must_use]
pub fn events_to_changes(volume_serial: u64, events: &[WatchEvent]) -> (Vec<Change>, bool) {
    let mut out = Vec::new();
    let mut overflow = false;
    for ev in events {
        let flags = match ev.kind {
            WatchEventKind::Overflow => {
                overflow = true;
                continue;
            }
            WatchEventKind::Added => ChangeFlags::CREATED | ChangeFlags::CLOSED,
            WatchEventKind::Modified => ChangeFlags::CONTENT | ChangeFlags::CLOSED,
            WatchEventKind::Removed => ChangeFlags::DELETED,
            WatchEventKind::RenamedOld => ChangeFlags::DELETED,
            WatchEventKind::RenamedNew => ChangeFlags::CREATED | ChangeFlags::CLOSED,
        };
        let key = EntryKey {
            volume_serial,
            file_id: synthetic_file_id(&ev.path),
        };
        out.push(Change {
            key,
            flags,
            directory: false,
            path: Some(ev.path.clone()),
        });
    }
    (out, overflow)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    size: u64,
    modified_nanos: u128,
}

/// Walks `root` without following symlinks or junctions, collecting regular
/// files and their `(size, mtime)` stamps. Uses a depth limit and canonical
/// directory set to prevent cycles.
fn snapshot_tree(root: &Path) -> BTreeMap<String, FileStamp> {
    let mut out = BTreeMap::new();
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        if let Ok(canon) = std::fs::canonicalize(&dir)
            && !visited_dirs.insert(canon)
        {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // symlink_metadata never follows symlinks or NTFS junctions.
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push((path, depth + 1));
            } else if ft.is_file() {
                let modified_nanos = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                let text = path.to_string_lossy().into_owned();
                out.insert(
                    text,
                    FileStamp {
                        size: meta.len(),
                        modified_nanos,
                    },
                );
            }
        }
    }
    out
}

/// Portable polling [`DirectoryWatcher`] fallback for platforms or file systems
/// without `ReadDirectoryChangesW` support (#60).
#[derive(Debug)]
pub struct PollingWatcher {
    root: String,
    last: BTreeMap<String, FileStamp>,
    seeded: bool,
}

impl PollingWatcher {
    /// Creates a polling watcher rooted at `root`. The first poll establishes
    /// the baseline snapshot; subsequent polls report additions, modifications,
    /// and removals.
    #[must_use]
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            last: BTreeMap::new(),
            seeded: false,
        }
    }

    /// Creates a polling watcher already seeded from the current on-disk tree
    /// so the very next poll reports changes made after construction.
    #[must_use]
    pub fn seeded(root: impl Into<String>) -> Self {
        let root = root.into();
        let last = snapshot_tree(Path::new(&root));
        Self {
            root,
            last,
            seeded: true,
        }
    }
}

impl DirectoryWatcher for PollingWatcher {
    fn root(&self) -> &str {
        &self.root
    }

    fn poll_events(&mut self) -> Result<Vec<WatchEvent>, WatchError> {
        let current = snapshot_tree(Path::new(&self.root));
        if !self.seeded {
            self.last = current;
            self.seeded = true;
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        for (path, stamp) in &current {
            match self.last.get(path) {
                None => events.push(WatchEvent {
                    path: path.clone(),
                    kind: WatchEventKind::Added,
                }),
                Some(prev) if prev != stamp => events.push(WatchEvent {
                    path: path.clone(),
                    kind: WatchEventKind::Modified,
                }),
                Some(_) => {}
            }
        }
        for path in self.last.keys() {
            if !current.contains_key(path) {
                events.push(WatchEvent {
                    path: path.clone(),
                    kind: WatchEventKind::Removed,
                });
            }
        }
        self.last = current;
        Ok(events)
    }
}

/// Windows [`DirectoryWatcher`] using overlapped `ReadDirectoryChangesW`
/// ([`crate::ffi::DirChangeStream`]), automatically falling back to
/// [`PollingWatcher`] if the target volume or network share refuses change
/// notifications (#60).
#[cfg(windows)]
pub struct WindowsDirectoryWatcher {
    root: String,
    inner: WindowsWatcherBackend,
}

#[cfg(windows)]
enum WindowsWatcherBackend {
    Native(crate::ffi::DirChangeStream),
    Fallback(PollingWatcher),
}

#[cfg(windows)]
impl WindowsDirectoryWatcher {
    /// Opens a watcher for `root`. Uses `ReadDirectoryChangesW` when supported
    /// by the file system / redirector, and falls back to [`PollingWatcher`]
    /// otherwise.
    #[must_use]
    pub fn open(root: impl Into<String>) -> Self {
        let root = root.into();
        match crate::ffi::DirChangeStream::open(&root) {
            Ok(stream) => Self {
                root,
                inner: WindowsWatcherBackend::Native(stream),
            },
            Err(error) => {
                tracing::debug!(
                    %root,
                    %error,
                    "ReadDirectoryChangesW unavailable; using polling directory watcher"
                );
                let fallback = PollingWatcher::seeded(root.clone());
                Self {
                    root,
                    inner: WindowsWatcherBackend::Fallback(fallback),
                }
            }
        }
    }
}

#[cfg(windows)]
impl DirectoryWatcher for WindowsDirectoryWatcher {
    fn root(&self) -> &str {
        &self.root
    }

    fn poll_events(&mut self) -> Result<Vec<WatchEvent>, WatchError> {
        match &mut self.inner {
            WindowsWatcherBackend::Native(stream) => match stream.poll() {
                Ok(crate::ffi::DirChangePoll::Pending) => Ok(Vec::new()),
                Ok(crate::ffi::DirChangePoll::Overflow) => Ok(vec![WatchEvent {
                    path: String::new(),
                    kind: WatchEventKind::Overflow,
                }]),
                Ok(crate::ffi::DirChangePoll::Records(bytes)) => {
                    parse_file_notify_info(&self.root, &bytes)
                }
                Err(error) => {
                    tracing::warn!(
                        root = %self.root,
                        %error,
                        "ReadDirectoryChangesW failed; switching to polling fallback"
                    );
                    self.inner =
                        WindowsWatcherBackend::Fallback(PollingWatcher::seeded(self.root.clone()));
                    Ok(vec![WatchEvent {
                        path: String::new(),
                        kind: WatchEventKind::Overflow,
                    }])
                }
            },
            WindowsWatcherBackend::Fallback(polling) => polling.poll_events(),
        }
    }
}

/// [`VolumeSource`] for non-USN volumes (FAT, exFAT) and configured UNC
/// `network_paths`, enumerating without following symlinks or junctions (#60).
pub struct DirectoryVolumeSource {
    root: String,
    serial: u64,
    fixed_volume: Option<bool>,
    location_class: LocationClass,
    cached_listing: Vec<Listed>,
    paths_by_id: BTreeMap<[u8; 16], String>,
}

impl DirectoryVolumeSource {
    /// Creates a directory-walk [`VolumeSource`] rooted at `root`.
    #[must_use]
    pub fn new(
        root: impl Into<String>,
        serial: Option<u64>,
        fixed_volume: Option<bool>,
        location_class: LocationClass,
    ) -> Self {
        let root = root.into();
        let serial = serial.unwrap_or_else(|| synthetic_volume_serial(&root));
        Self {
            root,
            serial,
            fixed_volume,
            location_class,
            cached_listing: Vec::new(),
            paths_by_id: BTreeMap::new(),
        }
    }

    /// The root path of this source.
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Registers a known `(file_id, path)` mapping (for example from a watcher
    /// event) so [`VolumeSource::resolve`] can resolve it.
    pub fn remember(&mut self, file_id: [u8; 16], path: String) {
        self.paths_by_id.insert(file_id, path);
    }

    fn refresh_listing(&mut self) {
        let tree = snapshot_tree(Path::new(&self.root));
        self.cached_listing.clear();
        for path in tree.into_keys() {
            let file_id = synthetic_file_id(&path);
            self.paths_by_id.insert(file_id, path.clone());
            self.cached_listing.push(Listed {
                file_id,
                path: Some(path),
                directory: false,
            });
        }
    }
}

impl VolumeSource for DirectoryVolumeSource {
    fn serial(&self) -> u64 {
        self.serial
    }

    fn is_fixed_volume(&self) -> Option<bool> {
        self.fixed_volume
    }

    fn location_class(&self) -> Option<LocationClass> {
        Some(self.location_class)
    }

    fn journal(&mut self) -> Result<Option<JournalData>, SourceError> {
        Ok(None)
    }

    fn list(
        &mut self,
        start: u64,
        _high_usn: i64,
    ) -> Result<Option<(u64, Vec<Listed>)>, SourceError> {
        if start == 0 {
            self.refresh_listing();
        }
        let idx = usize::try_from(start).unwrap_or(usize::MAX);
        if idx >= self.cached_listing.len() {
            return Ok(None);
        }
        let end = idx
            .saturating_add(LIST_PAGE_SIZE)
            .min(self.cached_listing.len());
        let page = self.cached_listing[idx..end].to_vec();
        Ok(Some((u64::try_from(end).unwrap_or(u64::MAX), page)))
    }

    fn changes(&mut self, _cursor: JournalCursor) -> Result<(i64, Vec<Change>), SourceError> {
        Err(SourceError::Other(
            "directory volume has no USN change journal".into(),
        ))
    }

    fn resolve(&mut self, file_id: [u8; 16]) -> Option<String> {
        self.paths_by_id.get(&file_id).cloned()
    }
}

/// Path-based [`Identifier`] for non-USN volumes and UNC `network_paths` (#60).
pub struct PathIdentifier {
    root: String,
    paths_by_id: BTreeMap<[u8; 16], String>,
    policy_cache: Option<Arc<PolicyCache>>,
}

impl PathIdentifier {
    /// Creates an identifier for files under `root`.
    #[must_use]
    pub fn new(root: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            paths_by_id: BTreeMap::new(),
            policy_cache: None,
        }
    }

    /// Attaches a [`PolicyCache`] so trust anchors, admin SIDs, and hash size
    /// limits come from the active signed policy (#60, #61).
    #[must_use]
    pub fn with_policy_cache(mut self, cache: Option<Arc<PolicyCache>>) -> Self {
        self.policy_cache = cache;
        self
    }

    /// Records the path for `file_id` so [`Identifier::identify`] can locate it.
    pub fn register_path(&mut self, file_id: [u8; 16], path: String) {
        self.paths_by_id.insert(file_id, path);
    }

    fn find_path(&mut self, file_id: [u8; 16]) -> Option<String> {
        if let Some(p) = self.paths_by_id.get(&file_id) {
            return Some(p.clone());
        }
        for path in snapshot_tree(Path::new(&self.root)).into_keys() {
            let id = synthetic_file_id(&path);
            self.paths_by_id.insert(id, path);
        }
        self.paths_by_id.get(&file_id).cloned()
    }
}

impl Identifier for PathIdentifier {
    fn identify(&mut self, key: EntryKey) -> Identified {
        let Some(path) = self.find_path(key.file_id) else {
            return Identified::Gone;
        };
        let p = Path::new(&path);
        if !p.exists() {
            return Identified::Gone;
        }
        let env = ResolvedIdentityEnv::from_cache(
            self.policy_cache.as_deref(),
            SystemClock.now_utc().unix_secs(),
        );
        let ctx = env.context();
        let tiers = Tiers::only(Tier::Classify)
            .union(Tiers::only(Tier::Hash))
            .union(Tiers::only(Tier::Trust))
            .union(Tiers::only(Tier::Context));
        match identify(p, tiers, &ctx) {
            Ok(id) => {
                let user_writable = id.fs.user_writable.computed().map(|w| w.path_user_writable);
                Identified::Known {
                    summary: Box::new(IdentitySummary::from_identity(&id)),
                    user_writable,
                }
            }
            Err(e) => Identified::Unreadable(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_notify_record(next_offset: u32, action: u32, name: &str) -> Vec<u8> {
        let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let name_len = u32::try_from(utf16.len()).unwrap();
        let mut buf = Vec::new();
        buf.extend_from_slice(&next_offset.to_le_bytes());
        buf.extend_from_slice(&action.to_le_bytes());
        buf.extend_from_slice(&name_len.to_le_bytes());
        buf.extend_from_slice(&utf16);
        while next_offset != 0 && buf.len() < usize::try_from(next_offset).unwrap() {
            buf.push(0);
        }
        buf
    }

    #[test]
    fn parses_file_notify_information_records_and_maps_changes() {
        let mut raw = encode_notify_record(32, 1, r"sub\a.exe");
        raw.extend_from_slice(&encode_notify_record(32, 3, r"sub\a.exe"));
        raw.extend_from_slice(&encode_notify_record(0, 2, r"sub\old.dll"));

        let events = parse_file_notify_info(r"E:\", &raw).unwrap();
        assert_eq!(
            events,
            vec![
                WatchEvent {
                    path: r"E:\sub\a.exe".into(),
                    kind: WatchEventKind::Added
                },
                WatchEvent {
                    path: r"E:\sub\a.exe".into(),
                    kind: WatchEventKind::Modified
                },
                WatchEvent {
                    path: r"E:\sub\old.dll".into(),
                    kind: WatchEventKind::Removed
                },
            ]
        );
        let (changes, overflow) = events_to_changes(42, &events);
        assert!(!overflow);
        assert_eq!(changes.len(), 3);
        assert!(changes[0].flags.contains(ChangeFlags::CREATED));
        assert!(changes[1].flags.contains(ChangeFlags::CONTENT));
        assert!(changes[2].flags.contains(ChangeFlags::DELETED));

        // Overflow flags a rescan.
        let (_, ov) = events_to_changes(
            42,
            &[WatchEvent {
                path: String::new(),
                kind: WatchEventKind::Overflow,
            }],
        );
        assert!(ov);

        // Truncated or unknown action fails cleanly.
        assert!(parse_file_notify_info(r"E:\", &[0; 4]).is_err());
        let bad_action = encode_notify_record(0, 99, "x.exe");
        assert!(parse_file_notify_info(r"E:\", &bad_action).is_err());
    }

    #[test]
    fn polling_watcher_and_directory_source_track_disk_changes() {
        let dir = std::env::temp_dir().join(format!("palisade-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.to_string_lossy().into_owned();

        let mut watcher = PollingWatcher::seeded(root.clone());
        assert!(watcher.poll_events().unwrap().is_empty());

        let file = dir.join("script.ps1");
        std::fs::write(&file, b"Write-Host 'v1'\n").unwrap();
        let added = watcher.poll_events().unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].kind, WatchEventKind::Added);

        // Modify size so timestamp granularity on fast filesystems still registers.
        std::fs::write(&file, b"Write-Host 'version-2-longer'\n").unwrap();
        let modified = watcher.poll_events().unwrap();
        assert_eq!(modified.len(), 1);
        assert_eq!(modified[0].kind, WatchEventKind::Modified);

        // DirectoryVolumeSource enumerates the file without a journal.
        let mut src =
            DirectoryVolumeSource::new(root.clone(), None, Some(false), LocationClass::Network);
        assert_eq!(src.journal().unwrap(), None);
        let (_, listed) = src.list(0, i64::MAX).unwrap().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(src.list(1, i64::MAX).unwrap().is_none());

        std::fs::remove_file(&file).unwrap();
        let removed = watcher.poll_events().unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].kind, WatchEventKind::Removed);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
