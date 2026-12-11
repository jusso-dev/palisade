//! HMAC-sealed local store for ephemeral build trust entries (#168).
//!
//! Persisted snapshots are authenticated with HMAC-SHA256 (verified in constant
//! time before deserialisation) and sealed at rest through [`Protector`]
//! (machine-scope DPAPI on Windows; [`crate::policy_cache::MemoryProtector`] in
//! portable builds and tests).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use palisade_fileid::authenticode::{
    ImageHashOptions, ImageHashStatus, hash_image_file, hash_image_reader,
};
use palisade_fileid::hash::{AlgorithmSet, DEFAULT_BUFFER_SIZE, HashAlgorithm, HashOptions};
use palisade_policy::ephemeral_trust::{
    EphemeralTrustEntry, FileId, SelfAuthoriseRemember, normalize_path,
};
use palisade_policy::model::Timestamp;
use palisade_proto::approvals::elevation_cr_crypto as prim;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::policy_cache::Protector;

/// Domain-separated [`Protector`] purpose for the sealed ephemeral trust store.
pub const EPHEMERAL_TRUST_STORE_PURPOSE: &[u8] = b"palisade-ephemeral-trust-store-v1";

const ENVELOPE_MAGIC: [u8; 4] = *b"PLET";
const ENVELOPE_VERSION: u16 = 1;
const HMAC_TAG_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 2 + HMAC_TAG_LEN;
const HMAC_DOMAIN: &[u8] = b"palisade-ephemeral-trust-hmac-v1\0";

/// 256-bit per-device HMAC key authenticating persisted ephemeral trust store blobs.
#[derive(Clone)]
pub struct EphemeralTrustHmacKey(Zeroizing<[u8; 32]>);

impl EphemeralTrustHmacKey {
    /// Generates a fresh 256-bit random HMAC key from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`EphemeralTrustStoreError::Crypto`] if the CSPRNG fails.
    pub fn generate() -> Result<Self, EphemeralTrustStoreError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        prim::fill_random(raw.as_mut_slice()).map_err(|e| EphemeralTrustStoreError::Crypto(e.0))?;
        Ok(Self(raw))
    }

    /// Wraps raw 32-byte key material (zeroized on drop).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    fn sign(&self, payload: &[u8]) -> [u8; HMAC_TAG_LEN] {
        let mut msg = Vec::with_capacity(HMAC_DOMAIN.len() + payload.len());
        msg.extend_from_slice(HMAC_DOMAIN);
        msg.extend_from_slice(payload);
        prim::hmac_sha256(&self.0, &msg)
    }

    fn verify(&self, payload: &[u8], tag: &[u8]) -> bool {
        if tag.len() != HMAC_TAG_LEN {
            return false;
        }
        let expected = self.sign(payload);
        prim::constant_time_eq(&expected, tag)
    }
}

impl fmt::Debug for EphemeralTrustHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EphemeralTrustHmacKey(..)")
    }
}

/// Errors produced by [`EphemeralTrustStore`] and post-close hashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EphemeralTrustStoreError {
    /// Underlying cryptographic primitive failure.
    Crypto(&'static str),
    /// Sealed blob could not be opened or failed HMAC authentication (tampered).
    Tampered(String),
    /// Persistence backend I/O error.
    Storage(String),
    /// Serialisation or deserialisation error.
    Codec(String),
    /// File exceeded the configured `max_file_size_bytes` limit.
    FileTooLarge {
        /// Observed size in bytes.
        size: u64,
        /// Configured limit in bytes.
        limit: u64,
    },
    /// Post-close file hashing failed.
    HashFailed(String),
}

impl fmt::Display for EphemeralTrustStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(msg) => write!(f, "ephemeral trust crypto error: {msg}"),
            Self::Tampered(msg) => write!(f, "ephemeral trust store integrity failure: {msg}"),
            Self::Storage(msg) => write!(f, "ephemeral trust storage error: {msg}"),
            Self::Codec(msg) => write!(f, "ephemeral trust codec error: {msg}"),
            Self::FileTooLarge { size, limit } => {
                write!(
                    f,
                    "file size {size} bytes exceeds ephemeral trust limit of {limit} bytes"
                )
            }
            Self::HashFailed(msg) => write!(f, "post-close file hashing failed: {msg}"),
        }
    }
}

impl std::error::Error for EphemeralTrustStoreError {}

/// Persistence backend for sealed ephemeral trust store bytes.
pub trait SealedStoreBackend: Send + Sync {
    /// Loads the persisted sealed bytes, or `Ok(None)` if no snapshot exists yet.
    ///
    /// # Errors
    ///
    /// Returns an error string on I/O failure.
    fn load_sealed(&self) -> Result<Option<Vec<u8>>, String>;

    /// Atomically persists `sealed` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error string on I/O failure.
    fn save_sealed(&mut self, sealed: &[u8]) -> Result<(), String>;
}

/// In-memory sealed backend for deterministic tests.
#[derive(Clone, Debug, Default)]
pub struct MemorySealedStoreBackend {
    blob: Option<Vec<u8>>,
}

impl MemorySealedStoreBackend {
    /// Returns the raw sealed bytes currently stored (to assert ciphertext / HMAC integrity).
    #[must_use]
    pub fn raw_sealed_bytes(&self) -> Option<&[u8]> {
        self.blob.as_deref()
    }

    /// Overwrites the raw sealed bytes directly to simulate on-disk tampering in tests.
    pub fn overwrite_raw_bytes(&mut self, bytes: Vec<u8>) {
        self.blob = Some(bytes);
    }
}

impl SealedStoreBackend for MemorySealedStoreBackend {
    fn load_sealed(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.blob.clone())
    }

    fn save_sealed(&mut self, sealed: &[u8]) -> Result<(), String> {
        self.blob = Some(sealed.to_vec());
        Ok(())
    }
}

/// File-backed sealed backend writing atomically via a temporary sibling file.
#[derive(Clone, Debug)]
pub struct FileSealedStoreBackend {
    path: PathBuf,
}

impl FileSealedStoreBackend {
    /// Creates a file-backed sealed backend at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the backing file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl SealedStoreBackend for FileSealedStoreBackend {
    fn load_sealed(&self) -> Result<Option<Vec<u8>>, String> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read {}: {e}", self.path.display())),
        }
    }

    fn save_sealed(&mut self, sealed: &[u8]) -> Result<(), String> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, sealed).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &self.path)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), self.path.display()))?;
        Ok(())
    }
}

/// Flat SHA-256 and optional PE Authenticode SHA-256 computed after file close.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostCloseDigest {
    /// Lowercase 64-char hex flat SHA-256 digest.
    pub sha256: String,
    /// Optional lowercase 64-char hex Authenticode SHA-256 digest (for PE images).
    pub authenticode_sha256: Option<String>,
    /// Exact byte size hashed.
    pub size: u64,
}

fn image_hash_options(max_file_size_bytes: u64) -> ImageHashOptions {
    ImageHashOptions {
        hash: HashOptions {
            algorithms: AlgorithmSet::SHA256,
            buffer_size: DEFAULT_BUFFER_SIZE,
            max_hash_size: max_file_size_bytes,
        },
        authenticode_extra: AlgorithmSet::EMPTY,
        parallel: false,
    }
}

/// Computes single-pass post-close flat SHA-256 and (for PE images) Authenticode
/// SHA-256 from an on-disk file, enforcing `max_file_size_bytes`.
///
/// # Errors
///
/// Returns [`EphemeralTrustStoreError::FileTooLarge`] when the file exceeds
/// `max_file_size_bytes`, or [`EphemeralTrustStoreError::HashFailed`] on I/O failure.
pub fn hash_file_post_close(
    path: &Path,
    max_file_size_bytes: u64,
) -> Result<PostCloseDigest, EphemeralTrustStoreError> {
    let meta = fs::metadata(path).map_err(|e| {
        EphemeralTrustStoreError::HashFailed(format!("stat {}: {e}", path.display()))
    })?;
    if meta.len() > max_file_size_bytes {
        return Err(EphemeralTrustStoreError::FileTooLarge {
            size: meta.len(),
            limit: max_file_size_bytes,
        });
    }
    let options = image_hash_options(max_file_size_bytes);
    match hash_image_file(path, &options)
        .map_err(|e| EphemeralTrustStoreError::HashFailed(e.to_string()))?
    {
        ImageHashStatus::TooLarge { limit } => Err(EphemeralTrustStoreError::FileTooLarge {
            size: meta.len(),
            limit,
        }),
        ImageHashStatus::Complete(hashes) => {
            let sha256 = hashes
                .flat
                .get(HashAlgorithm::Sha256)
                .map(ToString::to_string)
                .ok_or_else(|| {
                    EphemeralTrustStoreError::HashFailed("missing SHA-256 digest".to_owned())
                })?;
            let authenticode_sha256 = hashes
                .authenticode
                .as_ref()
                .and_then(|a| a.sha256())
                .map(ToString::to_string);
            Ok(PostCloseDigest {
                sha256,
                authenticode_sha256,
                size: hashes.flat.size,
            })
        }
        _ => Err(EphemeralTrustStoreError::HashFailed(
            "unexpected image hash status".to_owned(),
        )),
    }
}

/// Computes single-pass post-close flat SHA-256 and (for PE images) Authenticode
/// SHA-256 over in-memory bytes, enforcing `max_file_size_bytes`.
///
/// # Errors
///
/// Returns [`EphemeralTrustStoreError::FileTooLarge`] when `bytes.len()` exceeds
/// `max_file_size_bytes`, or [`EphemeralTrustStoreError::HashFailed`] on error.
pub fn hash_bytes_post_close(
    bytes: &[u8],
    max_file_size_bytes: u64,
) -> Result<PostCloseDigest, EphemeralTrustStoreError> {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if len > max_file_size_bytes {
        return Err(EphemeralTrustStoreError::FileTooLarge {
            size: len,
            limit: max_file_size_bytes,
        });
    }
    let options = image_hash_options(max_file_size_bytes);
    match hash_image_reader(Cursor::new(bytes), len, &options)
        .map_err(|e| EphemeralTrustStoreError::HashFailed(e.to_string()))?
    {
        ImageHashStatus::TooLarge { limit } => {
            Err(EphemeralTrustStoreError::FileTooLarge { size: len, limit })
        }
        ImageHashStatus::Complete(hashes) => {
            let sha256 = hashes
                .flat
                .get(HashAlgorithm::Sha256)
                .map(ToString::to_string)
                .ok_or_else(|| {
                    EphemeralTrustStoreError::HashFailed("missing SHA-256 digest".to_owned())
                })?;
            let authenticode_sha256 = hashes
                .authenticode
                .as_ref()
                .and_then(|a| a.sha256())
                .map(ToString::to_string);
            Ok(PostCloseDigest {
                sha256,
                authenticode_sha256,
                size: hashes.flat.size,
            })
        }
        _ => Err(EphemeralTrustStoreError::HashFailed(
            "unexpected image hash status".to_owned(),
        )),
    }
}

/// Stored wrapper around [`EphemeralTrustEntry`] holding LRU metadata and optional
/// self-authorisation retention mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEntry {
    /// Monotonic store-local entry identifier.
    pub id: u64,
    /// Policy-level ephemeral trust entry.
    pub entry: EphemeralTrustEntry,
    /// Last time this entry was created or used (for LRU eviction).
    pub last_used_at: Timestamp,
    /// Tie-breaking monotonic sequence number for LRU eviction.
    pub last_used_seq: u64,
    /// Creation sequence number for deterministic expiry eviction ordering.
    pub created_seq: u64,
    /// Retention mode when `entry.source == SelfAuthorised`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_auth_remember: Option<SelfAuthoriseRemember>,
}

/// Outcome of inserting or refreshing an entry in [`EphemeralTrustStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpsertOutcome {
    /// A brand-new entry was stored.
    Inserted {
        /// Assigned store-local entry identifier.
        entry_id: u64,
        /// Number of expired entries evicted to stay within `max_entries_per_user`.
        evicted_expired: usize,
        /// Number of unexpired LRU entries evicted to stay within `max_entries_per_user`.
        evicted_lru: usize,
    },
    /// An existing entry for the same `file_id` was refreshed in place (e.g. `/INCREMENTAL` link).
    Refreshed {
        /// Assigned store-local entry identifier.
        entry_id: u64,
        /// Previous SHA-256 digest replaced by the refreshed build.
        previous_sha256: String,
        /// Number of expired entries evicted.
        evicted_expired: usize,
        /// Number of unexpired LRU entries evicted.
        evicted_lru: usize,
    },
}

#[derive(Default)]
struct UserIndex {
    /// `(effective_expires_at, created_seq, entry_id)` — earliest expiry first.
    by_expiry: BTreeSet<(Timestamp, u64, u64)>,
    /// `(last_used_at, last_used_seq, entry_id)` — least recently used first.
    by_lru: BTreeSet<(Timestamp, u64, u64)>,
}

#[derive(Serialize, Deserialize)]
struct PersistedStoreV1 {
    next_id: u64,
    next_seq: u64,
    entries: Vec<StoredEntry>,
}

/// Sealed local store of [`EphemeralTrustEntry`] records indexed by `sha256`,
/// `authenticode_sha256`, `file_id`, and normalised path.
pub struct EphemeralTrustStore {
    entries: HashMap<u64, StoredEntry>,
    by_sha256: HashMap<String, Vec<u64>>,
    by_auth_sha256: HashMap<String, Vec<u64>>,
    by_file_id: HashMap<FileId, u64>,
    by_path: HashMap<String, Vec<u64>>,
    by_user: HashMap<String, UserIndex>,
    next_id: u64,
    next_seq: u64,
    protector: Arc<dyn Protector>,
    hmac_key: EphemeralTrustHmacKey,
    backend: Box<dyn SealedStoreBackend>,
}

impl fmt::Debug for EphemeralTrustStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralTrustStore")
            .field("entry_count", &self.entries.len())
            .field("user_count", &self.by_user.len())
            .finish_non_exhaustive()
    }
}

impl EphemeralTrustStore {
    /// Opens an [`EphemeralTrustStore`], loading and authenticating any existing
    /// sealed snapshot from `backend`.
    ///
    /// # Errors
    ///
    /// Returns [`EphemeralTrustStoreError::Tampered`] if an existing snapshot
    /// fails protector unsealing or HMAC-SHA256 verification.
    pub fn open(
        protector: Arc<dyn Protector>,
        hmac_key: EphemeralTrustHmacKey,
        backend: Box<dyn SealedStoreBackend>,
    ) -> Result<Self, EphemeralTrustStoreError> {
        let mut store = Self {
            entries: HashMap::new(),
            by_sha256: HashMap::new(),
            by_auth_sha256: HashMap::new(),
            by_file_id: HashMap::new(),
            by_path: HashMap::new(),
            by_user: HashMap::new(),
            next_id: 1,
            next_seq: 1,
            protector,
            hmac_key,
            backend,
        };
        store.reload()?;
        Ok(store)
    }

    /// Reloads and authenticates the sealed snapshot from the underlying backend.
    ///
    /// # Errors
    ///
    /// Returns [`EphemeralTrustStoreError::Tampered`] on authentication failure,
    /// or [`EphemeralTrustStoreError::Storage`] on backend I/O error.
    pub fn reload(&mut self) -> Result<(), EphemeralTrustStoreError> {
        let Some(sealed) = self
            .backend
            .load_sealed()
            .map_err(EphemeralTrustStoreError::Storage)?
        else {
            return Ok(());
        };
        let framed = self
            .protector
            .unprotect(&sealed, EPHEMERAL_TRUST_STORE_PURPOSE)
            .map_err(|e| EphemeralTrustStoreError::Tampered(format!("unprotect failed: {e}")))?;
        if framed.len() < HEADER_LEN {
            return Err(EphemeralTrustStoreError::Tampered(
                "sealed envelope truncated".to_owned(),
            ));
        }
        if framed[..4] != ENVELOPE_MAGIC {
            return Err(EphemeralTrustStoreError::Tampered(
                "invalid ephemeral trust envelope magic".to_owned(),
            ));
        }
        let version = u16::from_le_bytes([framed[4], framed[5]]);
        if version != ENVELOPE_VERSION {
            return Err(EphemeralTrustStoreError::Tampered(format!(
                "unsupported envelope version {version}"
            )));
        }
        let tag = &framed[6..HEADER_LEN];
        let payload = &framed[HEADER_LEN..];
        if !self.hmac_key.verify(payload, tag) {
            return Err(EphemeralTrustStoreError::Tampered(
                "HMAC-SHA256 verification failed".to_owned(),
            ));
        }
        let persisted: PersistedStoreV1 = serde_json::from_slice(payload)
            .map_err(|e| EphemeralTrustStoreError::Codec(e.to_string()))?;

        self.entries.clear();
        self.by_sha256.clear();
        self.by_auth_sha256.clear();
        self.by_file_id.clear();
        self.by_path.clear();
        self.by_user.clear();
        self.next_id = persisted.next_id.max(1);
        self.next_seq = persisted.next_seq.max(1);
        for item in persisted.entries {
            self.index_entry(item);
        }
        Ok(())
    }

    /// Authenticates and seals the current store state to the persistence backend.
    ///
    /// # Errors
    ///
    /// Returns [`EphemeralTrustStoreError`] if serialisation, protection, or
    /// backend write fails.
    pub fn persist(&mut self) -> Result<(), EphemeralTrustStoreError> {
        let mut entries: Vec<StoredEntry> = self.entries.values().cloned().collect();
        entries.sort_by_key(|e| e.id);
        let persisted = PersistedStoreV1 {
            next_id: self.next_id,
            next_seq: self.next_seq,
            entries,
        };
        let payload = serde_json::to_vec(&persisted)
            .map_err(|e| EphemeralTrustStoreError::Codec(e.to_string()))?;
        let tag = self.hmac_key.sign(&payload);
        let mut framed = Vec::with_capacity(HEADER_LEN + payload.len());
        framed.extend_from_slice(&ENVELOPE_MAGIC);
        framed.extend_from_slice(&ENVELOPE_VERSION.to_le_bytes());
        framed.extend_from_slice(&tag);
        framed.extend_from_slice(&payload);
        let sealed = self
            .protector
            .protect(&framed, EPHEMERAL_TRUST_STORE_PURPOSE)
            .map_err(|e| EphemeralTrustStoreError::Storage(format!("protect failed: {e}")))?;
        self.backend
            .save_sealed(&sealed)
            .map_err(EphemeralTrustStoreError::Storage)
    }

    /// Total number of stored entries across all users.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of entries currently held for `user_sid`.
    #[must_use]
    pub fn user_entry_count(&self, user_sid: &str) -> usize {
        let key = user_sid.to_ascii_lowercase();
        self.by_user.get(&key).map_or(0, |idx| idx.by_lru.len())
    }

    /// Looks up the entry currently indexed at `file_id`, if any.
    #[must_use]
    pub fn get_by_file_id(&self, file_id: FileId) -> Option<&StoredEntry> {
        let id = self.by_file_id.get(&file_id)?;
        self.entries.get(id)
    }

    /// Returns all entries matching `sha256` or `authenticode_sha256`.
    #[must_use]
    pub fn lookup_candidates(
        &self,
        sha256: &str,
        authenticode_sha256: Option<&str>,
    ) -> Vec<StoredEntry> {
        let mut ids: Vec<u64> = Vec::new();
        if !sha256.is_empty()
            && let Some(list) = self.by_sha256.get(&sha256.to_ascii_lowercase())
        {
            ids.extend_from_slice(list);
        }
        if let Some(auth) = authenticode_sha256
            && !auth.is_empty()
            && let Some(list) = self.by_auth_sha256.get(&auth.to_ascii_lowercase())
        {
            for &id in list {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
        ids.into_iter()
            .filter_map(|id| self.entries.get(&id).cloned())
            .collect()
    }

    /// Inserts or refreshes an entry for `entry.file_id`, enforcing
    /// `max_file_size_bytes` and `max_entries_per_user` (evicting expired entries
    /// first, then least-recently-used unexpired entries).
    ///
    /// # Errors
    ///
    /// Returns [`EphemeralTrustStoreError::FileTooLarge`] if `entry.size` exceeds
    /// `max_file_size_bytes`.
    pub fn upsert_entry(
        &mut self,
        mut entry: EphemeralTrustEntry,
        now: Timestamp,
        max_entries_per_user: usize,
        max_file_size_bytes: u64,
        self_auth_remember: Option<SelfAuthoriseRemember>,
    ) -> Result<UpsertOutcome, EphemeralTrustStoreError> {
        if entry.size > max_file_size_bytes {
            return Err(EphemeralTrustStoreError::FileTooLarge {
                size: entry.size,
                limit: max_file_size_bytes,
            });
        }
        entry.sha256 = entry.sha256.to_ascii_lowercase();
        entry.authenticode_sha256 = entry.authenticode_sha256.map(|h| h.to_ascii_lowercase());

        // Incremental-linker refresh: if an entry already exists for this file_id,
        // remove the old mapping cleanly so stale pre-link digests are invalidated.
        let previous_sha256 = self
            .remove_by_file_id(entry.file_id)
            .map(|old| old.entry.sha256);

        let user_key = entry.user_sid.to_ascii_lowercase();
        let (evicted_expired, evicted_lru) =
            self.evict_for_user(&user_key, now, max_entries_per_user.saturating_sub(1));

        let entry_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let stored = StoredEntry {
            id: entry_id,
            entry,
            last_used_at: now,
            last_used_seq: seq,
            created_seq: seq,
            self_auth_remember,
        };
        self.index_entry(stored);

        Ok(match previous_sha256 {
            Some(prev) => UpsertOutcome::Refreshed {
                entry_id,
                previous_sha256: prev,
                evicted_expired,
                evicted_lru,
            },
            None => UpsertOutcome::Inserted {
                entry_id,
                evicted_expired,
                evicted_lru,
            },
        })
    }

    /// Updates LRU timestamps and optionally extends `expires_at` (for sliding TTL)
    /// after an entry allows execution or image load.
    pub fn record_use(
        &mut self,
        entry_id: u64,
        now: Timestamp,
        sliding_new_expires_at: Option<Timestamp>,
    ) -> bool {
        let Some(existing) = self.entries.get(&entry_id) else {
            return false;
        };
        let user_key = existing.entry.user_sid.to_ascii_lowercase();
        let old_exp = existing.entry.effective_expires_at();
        let old_created_seq = existing.created_seq;
        let old_lru_at = existing.last_used_at;
        let old_lru_seq = existing.last_used_seq;

        let new_seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        if let Some(item) = self.entries.get_mut(&entry_id) {
            item.last_used_at = now;
            item.last_used_seq = new_seq;
            if let Some(ext) = sliding_new_expires_at {
                item.entry.expires_at = ext.min(item.entry.max_expires_at);
            }
            let new_exp = item.entry.effective_expires_at();
            if let Some(user_idx) = self.by_user.get_mut(&user_key) {
                user_idx.by_lru.remove(&(old_lru_at, old_lru_seq, entry_id));
                user_idx.by_lru.insert((now, new_seq, entry_id));
                if new_exp != old_exp {
                    user_idx
                        .by_expiry
                        .remove(&(old_exp, old_created_seq, entry_id));
                    user_idx
                        .by_expiry
                        .insert((new_exp, old_created_seq, entry_id));
                }
            }
            return true;
        }
        false
    }

    /// Removes and returns an entry by its internal `entry_id`.
    pub fn remove_by_id(&mut self, entry_id: u64) -> Option<StoredEntry> {
        let removed = self.entries.remove(&entry_id)?;
        remove_id_from_vec_map(&mut self.by_sha256, &removed.entry.sha256, entry_id);
        if let Some(auth) = &removed.entry.authenticode_sha256 {
            remove_id_from_vec_map(&mut self.by_auth_sha256, auth, entry_id);
        }
        if self.by_file_id.get(&removed.entry.file_id) == Some(&entry_id) {
            self.by_file_id.remove(&removed.entry.file_id);
        }
        if let Some(norm) = normalize_path(&removed.entry.path) {
            remove_id_from_vec_map(&mut self.by_path, &norm, entry_id);
        }
        let user_key = removed.entry.user_sid.to_ascii_lowercase();
        if let Some(user_idx) = self.by_user.get_mut(&user_key) {
            user_idx.by_expiry.remove(&(
                removed.entry.effective_expires_at(),
                removed.created_seq,
                entry_id,
            ));
            user_idx
                .by_lru
                .remove(&(removed.last_used_at, removed.last_used_seq, entry_id));
            if user_idx.by_lru.is_empty() {
                self.by_user.remove(&user_key);
            }
        }
        Some(removed)
    }

    /// Removes and returns the entry indexed by `file_id`, if present.
    pub fn remove_by_file_id(&mut self, file_id: FileId) -> Option<StoredEntry> {
        let id = *self.by_file_id.get(&file_id)?;
        self.remove_by_id(id)
    }

    /// Removes and returns all entries indexed at normalised `path`.
    pub fn remove_by_path(&mut self, path: &str) -> Vec<StoredEntry> {
        let Some(norm) = normalize_path(path) else {
            return Vec::new();
        };
        let ids = self.by_path.get(&norm).cloned().unwrap_or_default();
        ids.into_iter()
            .filter_map(|id| self.remove_by_id(id))
            .collect()
    }

    /// Removes and returns all entries matching `predicate`.
    pub fn remove_matching<F>(&mut self, mut predicate: F) -> Vec<StoredEntry>
    where
        F: FnMut(&StoredEntry) -> bool,
    {
        let ids: Vec<u64> = self
            .entries
            .values()
            .filter(|s| predicate(s))
            .map(|s| s.id)
            .collect();
        ids.into_iter()
            .filter_map(|id| self.remove_by_id(id))
            .collect()
    }

    /// Removes and returns all entries expired at `now`.
    pub fn sweep_expired(&mut self, now: Timestamp) -> Vec<StoredEntry> {
        let mut expired_ids = Vec::new();
        for user_idx in self.by_user.values() {
            for &(exp, _, id) in &user_idx.by_expiry {
                if exp <= now {
                    expired_ids.push(id);
                } else {
                    break;
                }
            }
        }
        expired_ids
            .into_iter()
            .filter_map(|id| self.remove_by_id(id))
            .collect()
    }

    fn evict_for_user(
        &mut self,
        user_key: &str,
        now: Timestamp,
        target_max: usize,
    ) -> (usize, usize) {
        let mut evicted_expired = 0usize;
        let mut evicted_lru = 0usize;
        loop {
            let current_len = self.by_user.get(user_key).map_or(0, |idx| idx.by_lru.len());
            if current_len <= target_max {
                break;
            }
            let next_expired = self
                .by_user
                .get(user_key)
                .and_then(|idx| idx.by_expiry.first().copied())
                .filter(|(exp, _, _)| *exp <= now);
            if let Some((_, _, id)) = next_expired {
                self.remove_by_id(id);
                evicted_expired += 1;
                continue;
            }
            let next_lru = self
                .by_user
                .get(user_key)
                .and_then(|idx| idx.by_lru.first().copied());
            let Some((_, _, id)) = next_lru else {
                break;
            };
            self.remove_by_id(id);
            evicted_lru += 1;
        }
        (evicted_expired, evicted_lru)
    }

    fn index_entry(&mut self, item: StoredEntry) {
        let id = item.id;
        self.by_sha256
            .entry(item.entry.sha256.clone())
            .or_default()
            .push(id);
        if let Some(auth) = &item.entry.authenticode_sha256 {
            self.by_auth_sha256
                .entry(auth.clone())
                .or_default()
                .push(id);
        }
        self.by_file_id.insert(item.entry.file_id, id);
        if let Some(norm) = normalize_path(&item.entry.path) {
            self.by_path.entry(norm).or_default().push(id);
        }
        let user_key = item.entry.user_sid.to_ascii_lowercase();
        let user_idx = self.by_user.entry(user_key).or_default();
        user_idx
            .by_expiry
            .insert((item.entry.effective_expires_at(), item.created_seq, id));
        user_idx
            .by_lru
            .insert((item.last_used_at, item.last_used_seq, id));
        self.entries.insert(id, item);
    }
}

fn remove_id_from_vec_map(map: &mut HashMap<String, Vec<u64>>, key: &str, id: u64) {
    if let Some(list) = map.get_mut(key) {
        list.retain(|&x| x != id);
        if list.is_empty() {
            map.remove(key);
        }
    }
}
