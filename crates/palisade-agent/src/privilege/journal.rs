//! The admin journal (`%ProgramData%\Palisade\state\admin-journal`): an
//! append-only, sealed record of membership snapshots and of every change
//! the agent makes to a privileged group (#161).
//!
//! Each line is one JSON [`Entry`] followed by a MAC: HMAC-SHA256 under a
//! per-device key, over the previous line's MAC and this entry. So an entry
//! cannot be edited, removed from the middle or reordered without
//! [`Journal::open`] refusing the file. The key is sealed by the platform
//! [`Protector`] (machine-scope DPAPI on Windows) and kept next to the
//! journal in the SYSTEM-only data folder (E18).
//!
//! The journal is written *before* each change ([`Entry::Intent`]) and
//! after it ([`Entry::Done`]). On start, [`Journal::pending`] lists intents
//! without a result: a crash mid-sweep. The sweep then reads the group again
//! and records what it finds, so the journal and the OS agree.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::policy_cache::Protector;

/// The journal's file name in the state folder.
pub const JOURNAL_FILE: &str = "admin-journal";
/// The sealed MAC key's file name in the state folder.
pub const KEY_FILE: &str = "admin-journal.key";
/// The protection purpose of the MAC key.
pub const KEY_PURPOSE: &[u8] = b"palisade-admin-journal-key-v1";
/// The largest journal read, in bytes (16 MiB).
pub const MAX_JOURNAL_BYTES: u64 = 16 << 20;

/// One membership snapshot, taken before the first removal on a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Snapshot ID: `snap-<seconds>-<n>`.
    pub id: String,
    /// When, UTC seconds.
    pub at: i64,
    /// Group (SID or configured name) to sorted member SIDs.
    pub groups: BTreeMap<String, Vec<String>>,
    /// Built-in administrator SID and whether it was enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_admin: Option<(String, bool)>,
}

/// What a change does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Remove a member from a group.
    Remove,
    /// Add a member to a group.
    Add,
    /// Disable a local user.
    Disable,
    /// Enable a local user.
    Enable,
}

/// One journal entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry", rename_all = "snake_case")]
pub enum Entry {
    /// A snapshot of the swept groups.
    Snapshot(Snapshot),
    /// A change is about to be made.
    Intent {
        /// Sequence number of the change.
        seq: u64,
        /// What.
        op: Op,
        /// The group, or empty for a user change.
        group: String,
        /// The member or user SID.
        sid: String,
        /// Why (`sweep`, `revert`, `restore:<snapshot>`).
        cause: String,
        /// When, UTC seconds.
        at: i64,
    },
    /// The change `seq` finished.
    Done {
        /// The intent's sequence number.
        seq: u64,
        /// Whether it succeeded.
        ok: bool,
        /// The error, if not.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// A snapshot was restored.
    Restored {
        /// The snapshot.
        snapshot: String,
        /// When, UTC seconds.
        at: i64,
    },
    /// `remove_once` completed for this policy revision.
    RemovedOnce {
        /// The policy revision.
        policy_version: u64,
    },
}

/// Why the journal could not be read.
#[derive(Debug)]
pub enum JournalError {
    /// File I/O.
    Io(io::Error),
    /// A line's MAC does not verify: the file was changed.
    Tampered {
        /// The 1-based line.
        line: usize,
    },
    /// A line is not an entry.
    Malformed {
        /// The 1-based line.
        line: usize,
    },
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "admin journal: {e}"),
            Self::Tampered { line } => write!(f, "admin journal line {line} fails its seal"),
            Self::Malformed { line } => write!(f, "admin journal line {line} is malformed"),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<io::Error> for JournalError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn hmac(key: &[u8; 32], prev: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for (i, k) in key.iter().enumerate() {
        if let (Some(a), Some(b)) = (ipad.get_mut(i), opad.get_mut(i)) {
            *a ^= k;
            *b ^= k;
        }
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(prev)
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

struct State {
    entries: Vec<Entry>,
    last_mac: [u8; 32],
    next_seq: u64,
}

/// The open journal.
pub struct Journal {
    path: Option<PathBuf>,
    key: Zeroizing<[u8; 32]>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Journal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal").field("path", &self.path).finish()
    }
}

impl Journal {
    /// A journal kept only in memory, for tests and for devices with no
    /// data folder.
    #[must_use]
    pub fn in_memory(key: [u8; 32]) -> Self {
        Self {
            path: None,
            key: Zeroizing::new(key),
            state: Mutex::new(State {
                entries: Vec::new(),
                last_mac: [0; 32],
                next_seq: 1,
            }),
        }
    }

    /// Opens (or creates) the journal in `dir`, its key sealed by
    /// `protector`, made with `random` on first use.
    ///
    /// # Errors
    ///
    /// I/O, a key that does not unseal, or a journal that fails its seal.
    pub fn open(
        dir: &Path,
        protector: &dyn Protector,
        random: impl Fn(&mut [u8]) -> io::Result<()>,
    ) -> Result<Self, JournalError> {
        fs::create_dir_all(dir)?;
        let key_path = dir.join(KEY_FILE);
        let key = match fs::read(&key_path) {
            Ok(sealed) => {
                let plain = Zeroizing::new(protector.unprotect(&sealed, KEY_PURPOSE)?);
                let k: [u8; 32] = plain.as_slice().try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "admin journal key is malformed")
                })?;
                k
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if dir.join(JOURNAL_FILE).exists() {
                    // A journal without its key: never start a new chain
                    // over it, which is what deleting the key would want.
                    return Err(JournalError::Tampered { line: 0 });
                }
                let mut k = Zeroizing::new([0u8; 32]);
                random(k.as_mut_slice())?;
                fs::write(&key_path, protector.protect(k.as_slice(), KEY_PURPOSE)?)?;
                *k
            }
            Err(e) => return Err(e.into()),
        };
        let journal = Self {
            path: Some(dir.join(JOURNAL_FILE)),
            key: Zeroizing::new(key),
            state: Mutex::new(State {
                entries: Vec::new(),
                last_mac: [0; 32],
                next_seq: 1,
            }),
        };
        journal.load()?;
        Ok(journal)
    }

    fn load(&self) -> Result<(), JournalError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = match fs::metadata(path) {
            Ok(m) if m.len() > MAX_JOURNAL_BYTES => {
                return Err(
                    io::Error::new(io::ErrorKind::InvalidData, "admin journal too large").into(),
                );
            }
            Ok(_) => fs::read(path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        // Every entry ends in a newline, written last. An unfinished one was cut
        // short by a crash or a full disk before its change was made, so the
        // file ends at the entry before it.
        let whole = bytes
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |end| end + 1);
        if whole < bytes.len() {
            tracing::warn!("dropped an unfinished last entry from the admin journal");
            let f = OpenOptions::new().write(true).open(path)?;
            f.set_len(whole as u64)?;
            f.sync_data()?;
        }
        let text = std::str::from_utf8(&bytes[..whole])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut state = self.lock();
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            if line.is_empty() {
                continue;
            }
            let (body, mac) = line
                .rsplit_once('\t')
                .ok_or(JournalError::Malformed { line: n })?;
            let mac = unhex(mac).ok_or(JournalError::Malformed { line: n })?;
            if hmac(&self.key, &state.last_mac, body.as_bytes()) != mac {
                return Err(JournalError::Tampered { line: n });
            }
            let entry: Entry =
                serde_json::from_str(body).map_err(|_| JournalError::Malformed { line: n })?;
            if let Entry::Intent { seq, .. } = &entry {
                state.next_seq = state.next_seq.max(seq.saturating_add(1));
            }
            state.entries.push(entry);
            state.last_mac = mac;
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Appends `entry`, durably.
    ///
    /// # Errors
    ///
    /// The I/O error; the entry is then not recorded.
    pub fn append(&self, entry: Entry) -> io::Result<()> {
        let body = serde_json::to_string(&entry).map_err(io::Error::other)?;
        let mut state = self.lock();
        let mac = hmac(&self.key, &state.last_mac, body.as_bytes());
        if let Some(path) = &self.path {
            let mut f = OpenOptions::new().create(true).append(true).open(path)?;
            let before = f.metadata()?.len();
            let line = format!("{body}\t{}\n", hex(&mac));
            if let Err(e) = f.write_all(line.as_bytes()).and_then(|()| f.sync_data()) {
                // Later entries must not follow a half-written one.
                let _ = f.set_len(before);
                return Err(e);
            }
        }
        state.last_mac = mac;
        if let Entry::Intent { seq, .. } = &entry {
            state.next_seq = state.next_seq.max(seq.saturating_add(1));
        }
        state.entries.push(entry);
        Ok(())
    }

    /// The next change sequence number.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.lock().next_seq
    }

    /// Every entry, oldest first.
    #[must_use]
    pub fn entries(&self) -> Vec<Entry> {
        self.lock().entries.clone()
    }

    /// The first snapshot: the membership before the first removal.
    #[must_use]
    pub fn first_snapshot(&self) -> Option<Snapshot> {
        self.lock().entries.iter().find_map(|e| match e {
            Entry::Snapshot(s) => Some(s.clone()),
            _ => None,
        })
    }

    /// The snapshot `id`.
    #[must_use]
    pub fn snapshot(&self, id: &str) -> Option<Snapshot> {
        self.lock().entries.iter().find_map(|e| match e {
            Entry::Snapshot(s) if s.id == id => Some(s.clone()),
            _ => None,
        })
    }

    /// Whether the first snapshot was restored since it was taken, so that
    /// a new sweep takes a new one.
    #[must_use]
    pub fn active_snapshot(&self) -> Option<Snapshot> {
        let state = self.lock();
        let mut current: Option<Snapshot> = None;
        for e in &state.entries {
            match e {
                Entry::Snapshot(s) if current.is_none() => current = Some(s.clone()),
                Entry::Restored { snapshot, .. }
                    if current.as_ref().is_some_and(|c| &c.id == snapshot) =>
                {
                    current = None;
                }
                _ => {}
            }
        }
        current
    }

    /// Whether `remove_once` already ran for `policy_version`.
    #[must_use]
    pub fn removed_once(&self, policy_version: u64) -> bool {
        self.lock()
            .entries
            .iter()
            .any(|e| matches!(e, Entry::RemovedOnce { policy_version: v } if *v == policy_version))
    }

    /// Intents with no [`Entry::Done`]: changes a crash interrupted.
    #[must_use]
    pub fn pending(&self) -> Vec<Entry> {
        let state = self.lock();
        state
            .entries
            .iter()
            .filter(|e| match e {
                Entry::Intent { seq, .. } => !state
                    .entries
                    .iter()
                    .any(|d| matches!(d, Entry::Done { seq: s, .. } if s == seq)),
                _ => false,
            })
            .cloned()
            .collect()
    }
}
