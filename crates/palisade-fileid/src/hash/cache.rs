//! Bounded LRU hash cache with HMAC-authenticated persistence and verify-on-launch (#46).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Mutex;
use std::time::Instant;

use super::mac::{MAC_LEN, MacKey};
use super::metrics::HashMetrics;
use super::stamp::{FileKey, FileStamp, FileTime};
use super::{Digest, FlatHashes, HashAlgorithm};
use crate::fsctx::LocationClass;

/// Version of the flat-hash tier; bumped to invalidate stale cached flat digests.
pub const FLAT_TIER_VERSION: u32 = 1;
/// Version of the Authenticode image-digest tier.
pub const IMAGE_TIER_VERSION: u32 = 1;
/// Crate version recorded alongside cached values.
pub const FILEID_LIB_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default [`CacheConfig::max_entries`].
pub const DEFAULT_MAX_ENTRIES: usize = 1_000_000;
/// Default [`CacheConfig::max_bytes`] (256 MiB).
pub const DEFAULT_MAX_BYTES: usize = 256 * 1024 * 1024;
/// Maximum rehash retries in [`hash_through`] before returning [`Through::Unstable`].
pub const MAX_UNSTABLE_RETRIES: u32 = 3;

const MAX_RECORD_PATH: usize = 32_767 * 3;
const RECORD_MAGIC: &[u8; 4] = b"PHC1";
const RECORD_FORMAT: u8 = 1;
const ENTRY_OVERHEAD: usize = 96;

/// Cached flat hashes for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatTier {
    /// Tier version ([`FLAT_TIER_VERSION`]).
    pub version: u32,
    /// Computed flat hashes.
    pub hashes: FlatHashes,
}

/// Cached Authenticode image digests for a PE file (#47).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageTier {
    /// Tier version ([`IMAGE_TIER_VERSION`]).
    pub version: u32,
    /// Image digests in [`HashAlgorithm::ALL`] order.
    pub digests: Vec<Digest>,
    /// Whether the PE image layout was Authenticode-conformant.
    pub conformant: bool,
}

impl ImageTier {
    /// Returns the image digest for `alg`, if present.
    #[must_use]
    pub fn get(&self, alg: HashAlgorithm) -> Option<&Digest> {
        self.digests.iter().find(|d| d.algorithm() == alg)
    }

    /// Builds a current-version tier from [`crate::authenticode::AuthenticodeHashes`].
    #[must_use]
    pub fn from_authenticode(hashes: &crate::authenticode::AuthenticodeHashes) -> Self {
        Self {
            version: IMAGE_TIER_VERSION,
            digests: hashes.digests.clone(),
            conformant: hashes.status.is_conformant(),
        }
    }
}

/// Tiered cached value for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheValue {
    /// Cached flat-hash tier, if computed.
    pub flat: Option<FlatTier>,
    /// Cached Authenticode image-digest tier, if computed.
    pub image: Option<ImageTier>,
    /// Library version that produced this value ([`FILEID_LIB_VERSION`]).
    pub fileid_lib_version: String,
    /// File-type classifier version active at computation time.
    pub classifier_version: u32,
    /// Timestamp when computed.
    pub computed_at: FileTime,
}

impl CacheValue {
    /// Creates a current-version value holding only flat hashes.
    #[must_use]
    pub fn from_flat(hashes: FlatHashes, classifier_version: u32, computed_at: FileTime) -> Self {
        Self {
            flat: Some(FlatTier {
                version: FLAT_TIER_VERSION,
                hashes,
            }),
            image: None,
            fileid_lib_version: FILEID_LIB_VERSION.to_owned(),
            classifier_version,
            computed_at,
        }
    }

    /// Strips any tiers whose version differs from the current constants.
    #[must_use]
    pub fn current(mut self) -> Self {
        self.flat = self.flat.filter(|t| t.version == FLAT_TIER_VERSION);
        self.image = self.image.filter(|t| t.version == IMAGE_TIER_VERSION);
        self
    }

    /// Returns whether no tiers remain.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.flat.is_none() && self.image.is_none()
    }

    fn weight(&self) -> usize {
        let digests = |d: &[Digest]| {
            d.iter()
                .fold(0_usize, |n, d| n.saturating_add(16 + d.as_bytes().len()))
        };
        let flat = self.flat.as_ref().map_or(0, |t| digests(&t.hashes.digests));
        let image = self.image.as_ref().map_or(0, |t| digests(&t.digests));
        flat.saturating_add(image)
            .saturating_add(self.fileid_lib_version.len())
    }
}

/// Capacity bounds for a [`HashCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Maximum entry count (at least 1).
    pub max_entries: usize,
    /// Maximum estimated byte footprint (at least one entry is always retained).
    pub max_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Identity {
    File {
        volume_serial: u64,
        file_id: [u8; 16],
    },
    Path(String),
}

impl Identity {
    fn of(key: &FileKey) -> Self {
        match key {
            FileKey::Strong {
                volume_serial,
                file_id,
                ..
            } => Self::File {
                volume_serial: *volume_serial,
                file_id: *file_id,
            },
            FileKey::Weak { path, .. } => Self::Path(path.clone()),
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    key: FileKey,
    path: Option<String>,
    value: CacheValue,
    tick: u64,
    weight: usize,
}

/// Reason a [`HashCache::get`] lookup missed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Miss {
    /// No entry exists for the file.
    NotCached,
    /// An entry existed but its key differed; the stale entry was dropped.
    Changed,
}

/// Unsynchronised bounded LRU cache of file hashes (wrap in [`Mutex`] for sharing).
#[derive(Debug)]
pub struct HashCache {
    config: CacheConfig,
    entries: HashMap<Identity, Entry>,
    order: BTreeMap<u64, Identity>,
    tick: u64,
    bytes: usize,
    metrics: HashMetrics,
}

impl HashCache {
    /// Creates an empty cache with bounds clamped to at least 1.
    #[must_use]
    pub fn new(config: CacheConfig) -> Self {
        Self {
            config: CacheConfig {
                max_entries: config.max_entries.max(1),
                max_bytes: config.max_bytes.max(1),
            },
            entries: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            bytes: 0,
            metrics: HashMetrics::default(),
        }
    }

    /// Counters updated by this cache.
    #[must_use]
    pub const fn metrics(&self) -> &HashMetrics {
        &self.metrics
    }

    /// Number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the cache holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Estimated bytes currently held in the cache.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// Looks up `key`, updating recency, optional latest `path`, and metrics.
    pub fn get(&mut self, key: &FileKey, path: Option<&str>) -> Result<&CacheValue, Miss> {
        let id = Identity::of(key);
        let Some(entry) = self.entries.get(&id) else {
            self.metrics.record_miss();
            return Err(Miss::NotCached);
        };
        if entry.key != *key {
            self.remove(&id);
            self.metrics.record_miss();
            return Err(Miss::Changed);
        }
        self.metrics.record_hit();
        let tick = self.next_tick();
        let Some(entry) = self.entries.get_mut(&id) else {
            return Err(Miss::NotCached);
        };
        self.order.remove(&entry.tick);
        self.order.insert(tick, id.clone());
        entry.tick = tick;
        if let Some(p) = path.filter(|p| entry.path.as_deref() != Some(*p)) {
            let old = entry.path.as_ref().map_or(0, String::len);
            entry.path = Some(p.to_owned());
            entry.weight = entry.weight.saturating_sub(old).saturating_add(p.len());
            self.bytes = self.bytes.saturating_sub(old).saturating_add(p.len());
            self.enforce_bounds();
        }
        self.entries
            .get(&id)
            .map(|e| &e.value)
            .ok_or(Miss::NotCached)
    }

    /// Non-mutating lookup for `key` (does not affect metrics or recency).
    #[must_use]
    pub fn peek(&self, key: &FileKey) -> Option<&CacheValue> {
        self.entries
            .get(&Identity::of(key))
            .filter(|e| e.key == *key)
            .map(|e| &e.value)
    }

    /// Latest path recorded for the file identified by `key`, if cached.
    #[must_use]
    pub fn path_of(&self, key: &FileKey) -> Option<&str> {
        self.entries.get(&Identity::of(key))?.path.as_deref()
    }

    /// Inserts or replaces the entry for `key`, discarding outdated tiers.
    pub fn insert(&mut self, key: FileKey, path: Option<String>, value: CacheValue) {
        let id = Identity::of(&key);
        self.remove(&id);
        let value = value.current();
        if value.is_empty() {
            return;
        }
        let weight = ENTRY_OVERHEAD
            .saturating_add(key.weight())
            .saturating_add(path.as_ref().map_or(0, String::len))
            .saturating_add(value.weight());
        let tick = self.next_tick();
        self.order.insert(tick, id.clone());
        self.bytes = self.bytes.saturating_add(weight);
        self.entries.insert(
            id,
            Entry {
                key,
                path,
                value,
                tick,
                weight,
            },
        );
        self.enforce_bounds();
    }

    /// Cached [`FileKey`] for a journalled file ID, if present.
    #[must_use]
    pub fn key_of(&self, volume_serial: u64, file_id: [u8; 16]) -> Option<&FileKey> {
        self.entries
            .get(&Identity::File {
                volume_serial,
                file_id,
            })
            .map(|e| &e.key)
    }

    /// Carries over a strong entry across a pure rename (`new` must share file/journal/mtime/size with a greater USN).
    pub fn rekey_after_rename(&mut self, new: FileKey, new_path: Option<String>) -> bool {
        let id = Identity::of(&new);
        let carried = matches!(
            (self.entries.get(&id).map(|e| &e.key), &new),
            (
                Some(FileKey::Strong { usn_journal_id: j1, usn: u1, last_write: w1, size: s1, .. }),
                FileKey::Strong { usn_journal_id: j2, usn: u2, last_write: w2, size: s2, .. },
            ) if j1 == j2 && u1 < u2 && w1 == w2 && s1 == s2
        );
        match self.entries.get(&id).map(|e| e.value.clone()) {
            Some(value) if carried => {
                self.insert(new, new_path, value);
                true
            }
            _ => {
                self.remove(&id);
                false
            }
        }
    }

    fn enforce_bounds(&mut self) {
        while self.entries.len() > self.config.max_entries
            || (self.bytes > self.config.max_bytes && self.entries.len() > 1)
        {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some(e) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(e.weight);
                self.metrics.record_eviction();
            }
        }
    }

    /// Evicts the strong-key entry for `(volume_serial, file_id)`, returning whether one existed.
    pub fn evict_file(&mut self, volume_serial: u64, file_id: [u8; 16]) -> bool {
        self.remove(&Identity::File {
            volume_serial,
            file_id,
        })
    }

    /// Evicts the weak-key entry for the exact normalised `path`, returning whether one existed.
    pub fn evict_path(&mut self, path: &str) -> bool {
        self.remove(&Identity::Path(path.to_owned()))
    }

    /// Removes all cached entries.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.bytes = 0;
    }

    /// Exports all entries in LRU-first order for persistence.
    #[must_use]
    pub fn export(&self) -> Vec<CacheRecord> {
        self.order
            .values()
            .filter_map(|id| self.entries.get(id))
            .map(|e| CacheRecord {
                key: e.key.clone(),
                path: e.path.clone(),
                value: e.value.clone(),
            })
            .collect()
    }

    /// Verifies and imports a persisted record, counting MAC failures as tamper events.
    pub fn import(&mut self, bytes: &[u8], mac_key: &MacKey) -> Result<(), RecordError> {
        match CacheRecord::decode(bytes, mac_key) {
            Ok(record) => {
                self.insert(record.key, record.path, record.value);
                Ok(())
            }
            Err(e) => {
                if e == RecordError::BadMac {
                    self.metrics.record_tamper();
                }
                Err(e)
            }
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn remove(&mut self, id: &Identity) -> bool {
        match self.entries.remove(id) {
            Some(e) => {
                self.order.remove(&e.tick);
                self.bytes = self.bytes.saturating_sub(e.weight);
                true
            }
            None => false,
        }
    }
}

impl Default for HashCache {
    fn default() -> Self {
        Self::new(CacheConfig::default())
    }
}

/// Persisted representation of one cache entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheRecord {
    /// File key at computation time.
    pub key: FileKey,
    /// Latest observed path.
    pub path: Option<String>,
    /// Cached value.
    pub value: CacheValue,
}

/// Error returned when decoding a persisted [`CacheRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// HMAC tag verification failed (tamper event).
    BadMac,
    /// Authenticated payload failed structural decoding.
    Malformed,
}

crate::impl_display_error!(RecordError => {
    Self::BadMac => "hash cache record failed its MAC check";
    Self::Malformed => "hash cache record is malformed";
});

impl CacheRecord {
    /// Encodes the record with a trailing HMAC-SHA-256 tag.
    #[must_use]
    pub fn encode(&self, mac_key: &MacKey) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(RECORD_MAGIC);
        out.push(RECORD_FORMAT);
        self.key.encode(&mut out);
        match self.path.as_deref() {
            None => out.push(0),
            Some(s) => {
                out.push(1);
                put_str(&mut out, s);
            }
        }
        put_str(&mut out, &self.value.fileid_lib_version);
        out.extend_from_slice(&self.value.classifier_version.to_le_bytes());
        out.extend_from_slice(&self.value.computed_at.0.to_le_bytes());
        match &self.value.flat {
            None => out.push(0),
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&t.version.to_le_bytes());
                out.extend_from_slice(&t.hashes.size.to_le_bytes());
                out.push(u8::from(t.hashes.empty));
                put_digests(&mut out, &t.hashes.digests);
            }
        }
        match &self.value.image {
            None => out.push(0),
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&t.version.to_le_bytes());
                out.push(u8::from(t.conformant));
                put_digests(&mut out, &t.digests);
            }
        }
        let tag = mac_key.tag(&out);
        out.extend_from_slice(&tag);
        out
    }

    /// Verifies the HMAC tag before decoding the record payload.
    pub fn decode(bytes: &[u8], mac_key: &MacKey) -> Result<Self, RecordError> {
        let split = bytes
            .len()
            .checked_sub(MAC_LEN)
            .ok_or(RecordError::BadMac)?;
        let (body, tag) = bytes.split_at(split);
        if !mac_key.verify(body, tag) {
            return Err(RecordError::BadMac);
        }
        decode_body(body).ok_or(RecordError::Malformed)
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&u32::try_from(s.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn alg_code(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha256 => 1,
        HashAlgorithm::Sha1 => 2,
        HashAlgorithm::Md5 => 3,
        HashAlgorithm::Sha384 => 4,
        HashAlgorithm::Sha512 => 5,
    }
}

fn put_digests(out: &mut Vec<u8>, digests: &[Digest]) {
    out.push(u8::try_from(digests.len()).unwrap_or(u8::MAX));
    for d in digests {
        out.push(alg_code(d.algorithm()));
        out.extend_from_slice(d.as_bytes());
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    fn flag(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn string(&mut self, max: usize) -> Option<String> {
        let len = usize::try_from(self.u32()?).ok()?;
        (len <= max)
            .then(|| String::from_utf8(self.take(len)?.to_vec()).ok())
            .flatten()
    }

    fn digests(&mut self) -> Option<Vec<Digest>> {
        let n = usize::from(self.u8()?);
        if n > HashAlgorithm::ALL.len() {
            return None;
        }
        let mut out: Vec<Digest> = Vec::with_capacity(n);
        for _ in 0..n {
            let code = self.u8()?;
            let alg = HashAlgorithm::ALL
                .into_iter()
                .find(|a| alg_code(*a) == code)?;
            let d = Digest::new(alg, self.take(alg.digest_len())?).ok()?;
            if out.last().is_some_and(|p| alg_code(p.algorithm()) >= code) {
                return None;
            }
            out.push(d);
        }
        Some(out)
    }
}

fn decode_body(body: &[u8]) -> Option<CacheRecord> {
    let mut r = Reader(body);
    if r.take(4)? != RECORD_MAGIC || r.u8()? != RECORD_FORMAT {
        return None;
    }
    let key = match r.u8()? {
        1 => FileKey::Strong {
            volume_serial: r.u64()?,
            file_id: r.array()?,
            usn_journal_id: r.u64()?,
            usn: i64::from_le_bytes(r.array()?),
            last_write: FileTime(r.u64()?),
            size: r.u64()?,
        },
        2 => {
            let len = usize::try_from(r.u64()?).ok()?;
            if len > MAX_RECORD_PATH {
                return None;
            }
            FileKey::Weak {
                path: String::from_utf8(r.take(len)?.to_vec()).ok()?,
                size: r.u64()?,
                last_write: FileTime(r.u64()?),
                creation: FileTime(r.u64()?),
            }
        }
        _ => return None,
    };
    let path = if r.flag()? {
        Some(r.string(MAX_RECORD_PATH)?)
    } else {
        None
    };
    let fileid_lib_version = r.string(64)?;
    let classifier_version = r.u32()?;
    let computed_at = FileTime(r.u64()?);
    let flat = if r.flag()? {
        Some(FlatTier {
            version: r.u32()?,
            hashes: FlatHashes {
                size: r.u64()?,
                empty: r.flag()?,
                digests: r.digests()?,
            },
        })
    } else {
        None
    };
    let image = if r.flag()? {
        Some(ImageTier {
            version: r.u32()?,
            conformant: r.flag()?,
            digests: r.digests()?,
        })
    } else {
        None
    };
    r.0.is_empty().then_some(CacheRecord {
        key,
        path,
        value: CacheValue {
            flat,
            image,
            fileid_lib_version,
            classifier_version,
            computed_at,
        },
    })
}

/// Policy setting controlling whether cached digests may be reused on launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HashVerifyMode {
    /// Trust cached entries whenever the file key matches (default).
    #[default]
    Cached,
    /// Always rehash on launch and compare against the cached value.
    Recompute,
    /// Rehash files in untrusted/user-writable/non-fixed locations or with weak keys.
    RecomputeUntrustedLocations,
}

/// File location metadata for [`HashVerifyMode::RecomputeUntrustedLocations`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileLocation {
    /// Volume location class.
    pub class: Option<LocationClass>,
    /// Whether a non-administrator can write the file or an ancestor folder.
    pub user_writable: Option<bool>,
}

impl HashVerifyMode {
    /// Returns whether `key` at `location` must be rehashed instead of served from cache.
    #[must_use]
    pub fn must_recompute(self, key: &FileKey, location: &FileLocation) -> bool {
        match self {
            Self::Cached => false,
            Self::Recompute => true,
            Self::RecomputeUntrustedLocations => {
                key.is_weak()
                    || location.user_writable != Some(false)
                    || location
                        .class
                        .is_none_or(LocationClass::is_untrusted_location)
            }
        }
    }
}

/// Origin of a value returned by [`hash_through`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueSource {
    /// Returned from cache without reading the file.
    Cache,
    /// Freshly computed by reading the file.
    Computed,
}

/// Outcome of [`hash_through`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Through {
    /// Stable value obtained from cache or freshly hashed.
    Done {
        /// Resulting cache value.
        value: CacheValue,
        /// Whether it came from cache or fresh computation.
        source: ValueSource,
        /// True when a recomputed SHA-256 differed from a cached value with the same key.
        cache_disagreed: bool,
    },
    /// File kept changing across retries or hashed size mismatched key size.
    Unstable {
        /// Number of hashing attempts made.
        attempts: u32,
    },
}

/// Error returned by [`hash_through`].
#[derive(Debug)]
pub enum ThroughError<S, H> {
    /// Opening, rewinding, or stamping the file failed.
    Stamp(S),
    /// Computing the file's hash failed.
    Hash(H),
}

impl<S: fmt::Display, H: fmt::Display> fmt::Display for ThroughError<S, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stamp(e) => write!(f, "could not read the file's stamp: {e}"),
            Self::Hash(e) => write!(f, "could not hash the file: {e}"),
        }
    }
}

impl<S: fmt::Debug + fmt::Display, H: fmt::Debug + fmt::Display> std::error::Error
    for ThroughError<S, H>
{
}

/// Serves a file's cached value or computes, validates stability, and caches it using one handle.
pub fn hash_through<S, H, F>(
    cache: &Mutex<HashCache>,
    stamps: &S,
    path: &str,
    mode: HashVerifyMode,
    location: &FileLocation,
    mut compute: F,
) -> Result<Through, ThroughError<S::Error, H>>
where
    S: FileStamp,
    F: FnMut(&S::File) -> Result<CacheValue, H>,
{
    let file = stamps.open(path).map_err(ThroughError::Stamp)?;
    let mut key = stamps.stamp(&file).map_err(ThroughError::Stamp)?;
    if !mode.must_recompute(&key, location)
        && let Ok(value) = lock(cache).get(&key, Some(path))
    {
        return Ok(Through::Done {
            value: value.clone(),
            source: ValueSource::Cache,
            cache_disagreed: false,
        });
    }
    let sha256 = |v: &CacheValue| {
        v.flat
            .as_ref()
            .and_then(|t| t.hashes.get(HashAlgorithm::Sha256).cloned())
    };
    let mut attempts = 0;
    loop {
        attempts += 1;
        stamps.rewind(&file).map_err(ThroughError::Stamp)?;
        let started = Instant::now();
        let value = compute(&file).map_err(ThroughError::Hash)?;
        let elapsed = started.elapsed();
        let after = stamps.stamp(&file).map_err(ThroughError::Stamp)?;
        let hashed = value.flat.as_ref().map(|t| t.hashes.size);
        lock(cache)
            .metrics
            .record_hash(hashed.unwrap_or(0), elapsed);
        if after == key && hashed.is_none_or(|n| n == after.size()) {
            let mut guard = lock(cache);
            let cache_disagreed = guard
                .peek(&key)
                .and_then(sha256)
                .zip(sha256(&value))
                .is_some_and(|(cached, fresh)| cached != fresh);
            guard.insert(key, Some(path.to_owned()), value.clone());
            return Ok(Through::Done {
                value,
                source: ValueSource::Computed,
                cache_disagreed,
            });
        }
        if attempts > MAX_UNSTABLE_RETRIES || after == key {
            let mut guard = lock(cache);
            guard.metrics.record_unstable();
            guard.remove(&Identity::of(&key));
            guard.remove(&Identity::of(&after));
            return Ok(Through::Unstable { attempts });
        }
        key = after;
    }
}

fn lock(cache: &Mutex<HashCache>) -> std::sync::MutexGuard<'_, HashCache> {
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
