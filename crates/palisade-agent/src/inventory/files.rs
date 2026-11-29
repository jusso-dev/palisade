//! The inventory as the file repository's file access (#64): which files
//! the device has, by content hash, and their full identity records.
//!
//! [`InventoryFiles::discover`] walks the inventory's summaries in pages
//! and offers the SHA-256 of each present, current, executable entry, so
//! finding new content reads no file. Only when the server lacks a hash is
//! its record computed ([`InventoryFiles::identity`]): the file is
//! identified again with `palisade_fileid`, and the record is used only if
//! its content still has that hash. Reads for an upload open the path with
//! the platform's shared open, so programs and installers are never
//! blocked; the repository client re-hashes every byte it sends.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, PoisonError};

use palisade_core::platform::{Clock as _, FileSystem as _, OpenFile as _};
use palisade_fileid::identity::{IdentityContext, Tier, Tiers, identify};
use palisade_proto::events::Sha256Hex;

use super::entry::{EntryKey, InvEntry};
use super::store::{InventoryStore, MemoryStore};
use crate::comms::repo::{FileAccess, Located};
use crate::platform::{StdFileSystem, SystemClock};

/// Entries read per page while discovering.
const PAGE: usize = 1_000;

/// [`FileAccess`] over the inventory store.
#[derive(Debug, Clone)]
pub struct InventoryFiles {
    store: Arc<Mutex<MemoryStore>>,
    /// Where the next discovery page starts.
    cursor: Arc<Mutex<Option<EntryKey>>>,
}

impl InventoryFiles {
    /// Access over `store`.
    #[must_use]
    pub fn new(store: Arc<Mutex<MemoryStore>>) -> Self {
        Self {
            store,
            cursor: Arc::new(Mutex::new(None)),
        }
    }

    fn entries(&self, f: impl Fn(&InvEntry) -> bool, max: usize) -> Vec<InvEntry> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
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
/// code.
fn executable_sha(e: &InvEntry) -> Option<Sha256Hex> {
    let id = e.current_identity()?;
    if id.executable_content != Some(true) {
        return None;
    }
    id.sha256.as_deref()?.parse().ok()
}

impl FileAccess for InventoryFiles {
    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
        let matching = |e: &InvEntry| {
            e.current_identity()
                .and_then(|i| i.sha256.as_deref())
                .and_then(|s| s.parse::<Sha256Hex>().ok())
                == Some(*sha256)
        };
        let found = self.entries(matching, usize::MAX);
        let pick = hint
            .and_then(|h| found.iter().find(|e| e.path.eq_ignore_ascii_case(h)))
            .or_else(|| found.first())?;
        let id = pick.current_identity()?;
        Some(Located {
            path: pick.path.clone(),
            size: id.size?,
            executable: id.executable_content == Some(true),
        })
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut f = StdFileSystem
            .open(path)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if f.metadata()
            .map_err(|e| std::io::Error::other(e.to_string()))?
            .is_dir
        {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        f.read_at(offset, buf)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn identity(&self, sha256: &Sha256Hex, _recompute: bool) -> Option<serde_json::Value> {
        // Every record here is computed fresh, so `recompute` changes
        // nothing.
        let located = self.locate(sha256, None)?;
        // The trust anchors and catalogs come with the policy cache (#61);
        // until then nothing is trusted, which only fails closed.
        let ctx = IdentityContext::untrusted(SystemClock.now_utc().unix_secs());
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
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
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
        assert_eq!(files.read_at(&p, 1, &mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"Z!");
        assert!(files.read_at("relative", 0, &mut buf).is_err());
        assert!(files.read_at(dir.to_str().unwrap(), 0, &mut buf).is_err());
        // The record names other content than the inventory said: none.
        assert!(files.identity(&s1, false).is_none());
        // With the right hash, the record comes back.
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
}
