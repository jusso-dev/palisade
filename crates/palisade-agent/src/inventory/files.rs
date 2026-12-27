//! The inventory as the file repository's file access (#64): which files
//! the device has, by content hash, and their full identity records.
//!
//! [`InventoryFiles::discover`] walks the inventory's summaries in pages
//! and offers the SHA-256 of each present, current, executable entry, so
//! finding new content reads no file. Only when the server lacks a hash is
//! its record computed ([`InventoryFiles::identity`]): the file is
//! identified again with `palisade_fileid`, and the record is used only if
//! its content still has that hash. An upload opens the file once, with the
//! platform's shared open so programs and installers are never blocked, and
//! reads the hash pass and every chunk through that one handle. The path the
//! handle resolves to (links and junctions followed) is what the exclusions
//! are checked against: on Windows from the handle itself, elsewhere by
//! canonicalising, and the file must still be the one opened.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};

use crate::comms::repo::OpenedFile;
use palisade_core::platform::{Clock as _, FileSystem as _, OpenFile as _};
use palisade_fileid::identity::{IdentityContext, Tier, Tiers, identify};
use palisade_proto::events::Sha256Hex;

use super::entry::{EntryKey, EntryState, InvEntry};
use super::store::{InventoryStore, MemoryStore, SharedStore};
use crate::comms::repo::{FileAccess, Located};
use crate::platform::{StdFileSystem, SystemClock};

/// Entries read per page while discovering.
const PAGE: usize = 1_000;

/// One inventory entry matched by `palctl inventory find` (#67).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct InventoryMatch {
    /// Full file path.
    pub path: String,
    /// Content SHA-256 hex, if hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Present / deleted / unreadable / deferred.
    pub state: &'static str,
    /// Observed file size in bytes.
    pub size: u64,
    /// Signing publisher, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Product name metadata, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
}

pub(crate) fn entry_state_str(state: EntryState) -> &'static str {
    match state {
        EntryState::Present => "present",
        EntryState::Deleted => "deleted",
        EntryState::Unreadable => "unreadable",
        EntryState::Deferred => "deferred",
    }
}

pub(crate) fn entry_matches_query(entry: &InvEntry, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let lower = needle.to_ascii_lowercase();
    if entry.path.to_ascii_lowercase().contains(&lower) {
        return true;
    }
    if let Some(id) = entry.current_identity() {
        if id
            .sha256
            .as_deref()
            .is_some_and(|h| h.to_ascii_lowercase().starts_with(&lower))
        {
            return true;
        }
        if id
            .signer
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().contains(&lower))
        {
            return true;
        }
        if id
            .product
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().contains(&lower))
        {
            return true;
        }
    }
    false
}

pub(crate) fn entry_to_match(entry: &InvEntry) -> InventoryMatch {
    let id = entry.current_identity();
    InventoryMatch {
        path: entry.path.clone(),
        sha256: id.and_then(|i| i.sha256.clone()),
        state: entry_state_str(entry.state),
        size: id.and_then(|i| i.size).unwrap_or(0),
        publisher: id.and_then(|i| i.signer.clone()),
        product_name: id.and_then(|i| i.product.clone()),
    }
}

/// [`FileAccess`] over the inventory store.
#[derive(Clone)]
pub struct InventoryFiles {
    store: Arc<Mutex<dyn InventoryStore>>,
    policy_cache: Option<Arc<crate::policy_cache::PolicyCache>>,
    /// Where the next discovery page starts.
    cursor: Arc<Mutex<Option<EntryKey>>>,
    /// Set once every volume's initial baseline scan has finished (#480).
    ready: Arc<AtomicBool>,
}

impl std::fmt::Debug for InventoryFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InventoryFiles").finish_non_exhaustive()
    }
}

impl InventoryFiles {
    /// Access over `store` (already ready for tests and callers without a
    /// live [`InventorySubsystem`](super::subsystem::InventorySubsystem)).
    #[must_use]
    pub fn new(store: Arc<Mutex<MemoryStore>>) -> Self {
        Self::with_ready(store, Arc::new(AtomicBool::new(true)))
    }

    /// Access over `store` gated on `ready` for full-device inventory uploads
    /// (#480).
    #[must_use]
    pub fn with_ready(store: Arc<Mutex<MemoryStore>>, ready: Arc<AtomicBool>) -> Self {
        Self::from_store(store, ready)
    }

    pub(crate) fn from_store(
        store: Arc<Mutex<dyn InventoryStore>>,
        ready: Arc<AtomicBool>,
    ) -> Self {
        Self {
            store,
            policy_cache: None,
            cursor: Arc::new(Mutex::new(None)),
            ready,
        }
    }

    pub(crate) fn with_policy_cache(
        mut self,
        cache: Option<Arc<crate::policy_cache::PolicyCache>>,
    ) -> Self {
        self.policy_cache = cache;
        self
    }

    /// The first entry for `sha256`, or the one at `hint` if there is one;
    /// stops at the first match without a hint, or at the hinted match.
    fn find(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<InvEntry> {
        let store = SharedStore(Arc::clone(&self.store));
        let mut first = None;
        let mut after = None;
        loop {
            let Ok(page) = store.entries_after(after.as_ref(), PAGE) else {
                return first;
            };
            let Some(last) = page.last().map(|e| e.key) else {
                return first;
            };
            for e in page {
                let matches = e
                    .current_identity()
                    .and_then(|i| i.sha256.as_deref())
                    .and_then(|s| s.parse::<Sha256Hex>().ok())
                    == Some(*sha256);
                if !matches {
                    continue;
                }
                match hint {
                    Some(h) if e.path.eq_ignore_ascii_case(h) => return Some(e),
                    Some(_) => {
                        first.get_or_insert(e);
                    }
                    None => return Some(e),
                }
            }
            after = Some(last);
        }
    }

    /// Enumerates executable files discovered during the initial baseline scan
    /// (#60) that remain present and unchanged, as candidates for
    /// `implicit_baseline_on_enforce: existing_at_install` (#69).
    #[must_use]
    pub fn existing_at_install_candidates(
        &self,
    ) -> Vec<palisade_policy::mode::implicit_baseline::BaselineCandidate> {
        let store = SharedStore(Arc::clone(&self.store));
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let Ok(page) = store.entries_after(after.as_ref(), PAGE) else {
                return out;
            };
            let Some(last) = page.last().map(|e| e.key) else {
                return out;
            };
            for e in page {
                if e.state != EntryState::Present || !e.existing_at_install {
                    continue;
                }
                let unchanged = e.last_modified.is_none() && !e.stale;
                if let Some(id) = e.current_identity()
                    && id.executable_content == Some(true)
                    && let Some(sha256) = &id.sha256
                {
                    out.push(
                        palisade_policy::mode::implicit_baseline::BaselineCandidate {
                            sha256: sha256.clone(),
                            path: e.path.clone(),
                            existing_at_install: true,
                            unchanged,
                        },
                    );
                }
            }
            after = Some(last);
        }
    }

    /// Path and content hash of the present files whose summary passes
    /// `wanted`, at most `max`, one for each content.
    pub(crate) fn candidates(
        &self,
        max: usize,
        wanted: impl Fn(&super::entry::IdentitySummary) -> bool,
    ) -> Vec<(String, String)> {
        let mut out = std::collections::BTreeMap::new();
        self.each_present(|path, id| {
            if let Some(sha256) = &id.sha256
                && wanted(id)
            {
                out.entry(sha256.to_ascii_lowercase())
                    .or_insert_with(|| path.to_owned());
            }
            out.len() < max
        });
        out.into_iter()
            .map(|(sha256, path)| (path, sha256))
            .collect()
    }

    /// Where each present executable content is, by its hash.
    pub(crate) fn content_paths(&self) -> std::collections::BTreeMap<String, String> {
        self.candidates(usize::MAX, |s| s.executable_content != Some(false))
            .into_iter()
            .map(|(path, sha256)| (sha256, path))
            .collect()
    }

    /// Calls `f` with each present, identified file until it returns `false`.
    /// The store is free between pages, so a long inventory does not hold up
    /// the scan that fills it.
    fn each_present(&self, mut f: impl FnMut(&str, &super::entry::IdentitySummary) -> bool) {
        let mut after = None;
        loop {
            let page = {
                let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                store.entries_after(after.as_ref(), PAGE)
            };
            let Ok(page) = page else { return };
            let Some(last) = page.last().map(|e| e.key) else {
                return;
            };
            for e in &page {
                if e.state == EntryState::Present
                    && let Some(id) = e.current_identity()
                    && !f(&e.path, id)
                {
                    return;
                }
            }
            after = Some(last);
        }
    }

    /// Searches the live inventory store by path, file name, SHA-256 prefix,
    /// publisher, or product name (case-insensitive, bounded by `limit`, #67).
    #[must_use]
    pub fn search(&self, query: &str, limit: usize) -> Vec<InventoryMatch> {
        let cap = limit.clamp(1, 500);
        let needle = query.trim();
        let store = SharedStore(Arc::clone(&self.store));
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let Ok(page) = store.entries_after(after.as_ref(), PAGE) else {
                return out;
            };
            let Some(last) = page.last().map(|e| e.key) else {
                return out;
            };
            for e in page {
                if entry_matches_query(&e, needle) {
                    out.push(entry_to_match(&e));
                    if out.len() >= cap {
                        return out;
                    }
                }
            }
            after = Some(last);
        }
    }

    #[cfg(test)]
    fn entries(&self, f: impl Fn(&InvEntry) -> bool, max: usize) -> Vec<InvEntry> {
        let store = SharedStore(Arc::clone(&self.store));
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let Ok(page) = store.entries_after(after.as_ref(), PAGE) else {
                return out;
            };
            let Some(last) = page.last().map(|e| e.key) else {
                return out;
            };
            out.extend(page.into_iter().filter(|e| f(e)));
            if out.len() >= max {
                out.truncate(max);
                return out;
            }
            after = Some(last);
        }
    }
}

/// The content hash of an entry, if it is present, current and can run
/// code (including via an executable alternate data stream).
fn executable_sha(e: &InvEntry) -> Option<Sha256Hex> {
    if e.aged_out || e.suppressed_from_upload {
        return None;
    }
    let id = e.current_identity()?;
    if !id.has_executable_content() {
        return None;
    }
    id.sha256.as_deref()?.parse().ok()
}

impl FileAccess for InventoryFiles {
    fn identity_policy(&self) -> std::sync::Weak<crate::policy_cache::Active> {
        self.policy_cache
            .as_ref()
            .map_or_else(std::sync::Weak::new, |cache| {
                Arc::downgrade(&cache.current())
            })
    }

    #[cfg(windows)]
    fn notify_upload(&self) -> bool {
        crate::ffi::notify_file_upload()
    }

    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
        let pick = self.find(sha256, hint)?;
        let id = pick.current_identity()?;
        Some(Located {
            path: pick.path.clone(),
            size: id.size?,
            executable: id.executable_content == Some(true),
        })
    }

    fn open(&self, path: &str) -> std::io::Result<Box<dyn OpenedFile>> {
        let f = StdFileSystem
            .open(path)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if f.metadata()
            .map_err(|e| std::io::Error::other(e.to_string()))?
            .is_dir
        {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        Ok(Box::new(Opened {
            path: path.to_owned(),
            file: f,
        }))
    }

    fn identity(&self, sha256: &Sha256Hex, _recompute: bool) -> Option<serde_json::Value> {
        // Every record here is computed fresh, so `recompute` changes
        // nothing.
        let located = self.locate(sha256, None)?;
        let active = self.policy_cache.as_ref().map(|cache| cache.current());
        let mut ctx = IdentityContext::untrusted(SystemClock.now_utc().unix_secs());
        if let Some(policy) = active.as_deref()
            && let Some(trust) = &policy.file_signing
        {
            ctx.code_trust = &trust.trust;
            ctx.tsa_trust = &trust.tsa_trust;
            ctx.revocation = &trust.revocation;
            ctx.clock_floor = policy
                .header()
                .map(|h| h.generated_at.div_euclid(1_000_000));
        }
        let tiers = Tiers::only(Tier::Classify)
            .union(Tiers::only(Tier::Hash))
            .union(Tiers::only(Tier::Trust))
            .union(Tiers::only(Tier::Context));
        let id = identify(std::path::Path::new(&located.path), tiers, &ctx).ok()?;
        // The file may have changed since the inventory saw it.
        if id.content_sha256.as_deref() != Some(sha256.to_string().as_str()) {
            return None;
        }
        serde_json::to_value(&id).ok()
    }

    fn discover(&self, known: &dyn Fn(&Sha256Hex) -> bool, max: usize) -> Vec<Sha256Hex> {
        // The baseline may hold the store for a whole volume scan. Retry
        // discovery on the next check-in so policy and shutdown can progress.
        let store = match self.store.try_lock() {
            Ok(store) => store,
            Err(TryLockError::WouldBlock) => return Vec::new(),
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
        };
        let mut cursor = self.cursor.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<Sha256Hex> = Vec::new();
        // One pass at most: start where the last call stopped, wrap once.
        let mut wrapped = cursor.is_none();
        while out.len() < max {
            let Ok(page) = store.entries_after(cursor.as_ref(), PAGE) else {
                break;
            };
            let Some(last) = page.last().map(|e| e.key) else {
                if wrapped {
                    break;
                }
                wrapped = true;
                *cursor = None;
                continue;
            };
            for h in page.iter().filter_map(executable_sha) {
                if out.len() < max && !known(&h) && !out.contains(&h) {
                    out.push(h);
                }
            }
            *cursor = Some(last);
        }
        out
    }
}

impl crate::comms::inventory::InventorySource for InventoryFiles {
    fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn snapshot(&self) -> Result<crate::comms::inventory::InventoryListing, String> {
        let store = SharedStore(Arc::clone(&self.store));
        let mut listing = crate::comms::inventory::InventoryListing::default();
        let mut after = None;
        loop {
            let page = store
                .entries_after(after.as_ref(), PAGE)
                .map_err(|e| format!("inventory store read failed: {e}"))?;
            let Some(last) = page.last().map(|e| e.key) else {
                break;
            };
            for e in page {
                if e.state == EntryState::Deleted || e.aged_out {
                    continue;
                }
                if e.suppressed_from_upload {
                    listing.suppressed_os_vendor_count =
                        listing.suppressed_os_vendor_count.saturating_add(1);
                    continue;
                }
                if let Some(id) = e.current_identity() {
                    if !id.has_executable_content() && id.executable_content == Some(false) {
                        continue;
                    }
                    if let Some(sha256) = id.sha256.as_deref().and_then(|s| s.parse().ok()) {
                        let authenticode_sha256 = id
                            .authenticode_sha256
                            .as_deref()
                            .and_then(|s| s.parse().ok());
                        listing
                            .identified
                            .push(crate::comms::inventory::SnapshotItem {
                                path: e.path.clone(),
                                sha256,
                                authenticode_sha256,
                                size: id.size,
                                fixed_volume: e.fixed_volume,
                                user_writable: e.user_writable_location,
                            });
                    } else {
                        listing.present_unidentified.push(e.path.clone());
                    }
                } else {
                    // Present on disk (or unreadable/stale), not confirmed deleted:
                    // keep it out of removal tombstones until absence is confirmed.
                    listing.present_unidentified.push(e.path.clone());
                }
            }
            after = Some(last);
        }
        Ok(listing)
    }
}

/// One file opened for an upload.
struct Opened {
    path: String,
    file: crate::platform::StdFile,
}

impl OpenedFile for Opened {
    fn final_path(&self) -> Option<String> {
        #[cfg(windows)]
        {
            let _ = &self.path;
            // A final path describes only one name. Another hard link can be under
            // an excluded folder; fail closed if the object has no unique name.
            if palisade_fileid::win::links::hard_link_count(self.file.file()).ok()? != 1 {
                return None;
            }
            palisade_fileid::win::links::final_path_of(self.file.file())
                .ok()
                .map(|p| p.to_win32_string())
        }
        #[cfg(not(windows))]
        {
            // No handle query here: canonicalise, then make sure the path
            // still names the object that is open.
            use std::os::unix::fs::MetadataExt as _;
            let canonical = std::fs::canonicalize(&self.path).ok()?;
            let named = std::fs::metadata(&canonical).ok()?;
            let open = self.file.file().metadata().ok()?;
            (open.nlink() == 1 && named.dev() == open.dev() && named.ino() == open.ino())
                .then(|| canonical.to_string_lossy().into_owned())
        }
    }

    fn size(&self) -> std::io::Result<u64> {
        self.file
            .metadata()
            .map(|m| m.size)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file
            .read_at(offset, buf)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use palisade_core::platform::UtcTime;

    use super::*;
    use crate::inventory::entry::{Discovery, EntryState, IdentitySummary};

    fn entry(n: u8, path: &str, sha: &str, executable: bool) -> InvEntry {
        let mut e = InvEntry::new(
            EntryKey {
                volume_serial: 1,
                file_id: [n; 16],
            },
            path.into(),
            UtcTime(0),
            Discovery::InitialScan,
        );
        e.stale = false;
        e.identity = Some(IdentitySummary {
            executable_content: Some(executable),
            sha256: Some(sha.into()),
            size: Some(3),
            ..IdentitySummary::default()
        });
        e
    }

    fn sha(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    #[test]
    fn discovery_defers_a_busy_store_and_retries_on_the_next_check_in() {
        let store = Arc::new(Mutex::new(MemoryStore::default()));
        let files = InventoryFiles::new(Arc::clone(&store));
        let mut scan = store.lock().unwrap();
        scan.put(entry(1, "a.exe", &sha(1), true)).unwrap();

        std::thread::scope(|scope| {
            let (sender, receiver) = std::sync::mpsc::channel();
            let files = &files;
            scope.spawn(move || sender.send(files.discover(&|_| false, 1)).unwrap());
            let first = receiver.recv_timeout(std::time::Duration::from_secs(5));
            drop(scan);
            assert!(first.unwrap().is_empty());
        });
        assert_eq!(files.discover(&|_| false, 1), vec![sha(1).parse().unwrap()]);
    }

    #[test]
    fn discovery_offers_present_executable_content_once_in_pages() {
        let store = Arc::new(Mutex::new(MemoryStore::default()));
        {
            let mut s = store.lock().unwrap();
            for n in 0..10u8 {
                s.put(entry(n, &format!("C:\\a{n}.exe"), &sha(n % 5), true))
                    .unwrap();
            }
            s.put(entry(20, "C:\\b.txt", &sha(20), false)).unwrap();
            let mut gone = entry(21, "C:\\gone.exe", &sha(21), true);
            gone.state = EntryState::Deleted;
            s.put(gone).unwrap();
            s.put(entry(22, "C:\\bad.exe", "not hex", true)).unwrap();
        }
        let files = InventoryFiles::new(store.clone());
        let known = |h: &Sha256Hex| h.to_string() == sha(0);
        let mut found = files.discover(&known, 2);
        found.extend(files.discover(&known, 100));
        let mut found: Vec<String> = found.iter().map(ToString::to_string).collect();
        found.sort();
        found.dedup();
        assert_eq!(found, (1..5u8).map(sha).collect::<Vec<_>>());
        assert!(files.discover(&known, 0).is_empty());
        // An empty store finds nothing and stops.
        let empty = InventoryFiles::new(Arc::new(Mutex::new(MemoryStore::default())));
        assert!(empty.discover(&|_| false, 10).is_empty());
    }

    #[test]
    fn locate_prefers_the_hint_and_reads_real_files() {
        let dir = std::env::temp_dir().join(format!("palisade-invfiles-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tool.exe");
        std::fs::write(&path, b"MZ!").unwrap();
        let p = path.to_str().unwrap().to_owned();
        let store = Arc::new(Mutex::new(MemoryStore::default()));
        {
            let mut s = store.lock().unwrap();
            s.put(entry(1, "C:\\other.exe", &sha(1), true)).unwrap();
            s.put(entry(2, &p, &sha(1), true)).unwrap();
        }
        let files = InventoryFiles::new(store);
        let s1: Sha256Hex = sha(1).parse().unwrap();
        assert_eq!(files.locate(&s1, None).unwrap().path, "C:\\other.exe");
        let hinted = files.locate(&s1, Some(&p.to_uppercase())).unwrap();
        assert_eq!(hinted.path, p);
        assert_eq!((hinted.size, hinted.executable), (3, true));
        assert!(files.locate(&sha(9).parse().unwrap(), None).is_none());
        let mut buf = [0u8; 8];
        let mut opened = files.open(&p).unwrap();
        assert_eq!(opened.read_at(1, &mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"Z!");
        assert_eq!(opened.size().unwrap(), 3);
        let canonical = std::fs::canonicalize(&path).unwrap();
        // Windows returns the plain form; `canonicalize` the `\\?\` one.
        // Compare normalized Win32 strings directly (case-folded) so temp
        // directories containing 8.3-looking components (e.g. `FOO~1`) do not
        // fail `match_key()`.
        let key = |p: &str| {
            #[cfg(windows)]
            {
                normalize_for_test(p)
            }
            #[cfg(not(windows))]
            {
                p.to_owned()
            }
        };
        assert_eq!(
            key(&opened.final_path().unwrap()),
            key(canonical.to_str().unwrap())
        );
        assert!(files.open("relative").is_err());
        assert!(files.open(dir.to_str().unwrap()).is_err());
        // Path exclusions cannot be proven from one name of a multiply linked file.
        let second = dir.join("second.exe");
        std::fs::hard_link(&path, &second).unwrap();
        assert_eq!(opened.final_path(), None);
        assert_eq!(
            files.open(second.to_str().unwrap()).unwrap().final_path(),
            None
        );
        std::fs::remove_file(second).unwrap();
        #[cfg(windows)]
        {
            use crate::comms::repo::policy::FileUploadPolicy;
            let excluded = dir.join("site-private");
            std::fs::create_dir(&excluded).unwrap();
            std::fs::write(excluded.join("fixture.exe"), b"MZ synthetic").unwrap();
            let junction = dir.join("site-link");
            let result = std::process::Command::new("cmd")
                .args(["/D", "/C", "mklink", "/J"])
                .arg(&junction)
                .arg(&excluded)
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            let via = junction.join("fixture.exe");
            let target = files
                .open(via.to_str().unwrap())
                .unwrap()
                .final_path()
                .unwrap();
            let policy = FileUploadPolicy {
                exclude_paths: vec![normalize_for_test(
                    std::fs::canonicalize(&excluded).unwrap().to_str().unwrap(),
                )],
                ..Default::default()
            };
            assert!(!policy.excluded(via.to_str().unwrap()));
            assert!(policy.excluded(&target), "{target}");
            std::fs::remove_dir(junction).unwrap();
        }
        // A link resolves to its target.
        #[cfg(unix)]
        {
            let link = dir.join("link.exe");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            let via = files.open(link.to_str().unwrap()).unwrap();
            assert_eq!(via.final_path().unwrap(), canonical.to_str().unwrap());
            // Replaced after opening: the path names another object.
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, b"MZ?").unwrap();
            assert_eq!(via.final_path(), None);
        }
        // The hinted match and the fallback when the hint matches nothing.
        assert_eq!(
            files.locate(&s1, Some("C:\\nowhere.exe")).unwrap().path,
            "C:\\other.exe"
        );
        assert_eq!(files.entries(|_| true, 1).len(), 1);
        // The record names other content than the inventory said: none.
        assert!(files.identity(&s1, false).is_none());
        // With the right hash, the record comes back.
        std::fs::write(&path, b"MZ!").unwrap();
        let real = palisade_proto::comms::repo::content_sha256(b"MZ!");
        {
            let mut s = files.store.lock().unwrap();
            s.put(entry(3, &p, &real.to_string(), true)).unwrap();
        }
        let r = files.identity(&real, true).unwrap();
        assert_eq!(r["schema"], "fileid.v1");
        assert!(files.identity(&sha(9).parse().unwrap(), false).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn normalize_for_test(p: &str) -> String {
        palisade_fileid::fsctx::normalize_win32(p)
            .unwrap()
            .to_win32_string()
            .to_ascii_lowercase()
    }

    #[test]
    fn win32_path_comparison_handles_short_name_components() {
        let plain = r"C:\Users\FOO~1\AppData\Local\Temp\Tool.exe";
        let verbatim = r"\\?\C:\Users\FOO~1\AppData\Local\Temp\tool.exe";
        assert!(
            palisade_fileid::fsctx::normalize_win32(plain)
                .unwrap()
                .match_key()
                .is_err()
        );
        assert_eq!(normalize_for_test(plain), normalize_for_test(verbatim));
    }

    #[test]
    fn snapshot_excludes_confirmed_non_executable_entries() {
        use crate::comms::inventory::InventorySource as _;
        use crate::inventory::entry::StreamSummary;

        let store = Arc::new(Mutex::new(MemoryStore::default()));
        {
            let mut s = store.lock().unwrap();
            s.put(entry(1, r"C:\Apps\tool.exe", &sha(1), true)).unwrap();
            s.put(entry(2, r"C:\Users\alice\secret.docx", &sha(2), false))
                .unwrap();
            let mut ads_exec = entry(3, r"C:\Users\alice\notes.txt", &sha(3), false);
            ads_exec
                .identity
                .as_mut()
                .unwrap()
                .alternate_streams
                .push(StreamSummary {
                    name: "hidden.exe".into(),
                    size: 512,
                    executable_content: Some(true),
                });
            s.put(ads_exec).unwrap();
        }
        let files = InventoryFiles::new(store);
        let listing = files.snapshot().unwrap();
        let paths: Vec<&str> = listing.identified.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![r"C:\Apps\tool.exe", r"C:\Users\alice\notes.txt"]
        );
        assert!(listing.present_unidentified.is_empty());
    }
}
