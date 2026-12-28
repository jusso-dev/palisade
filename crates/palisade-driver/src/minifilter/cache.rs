//! Per-stream verdict cache (`StreamContext`) with write/rename/link/disposition/generation
//! invalidation and **Second look** policy-update re-evaluation (#110).
//!
//! Each cached stream is keyed by `(volume_serial, file_id, stream_hash)` so
//! alternate data streams never alias the primary `$DATA` stream on the same
//! file. Every modification (`IRP_MJ_WRITE`), rename/hard-link/delete disposition
//! (`IRP_MJ_SET_INFORMATION`), post-write `IRP_MJ_CLEANUP`, USN/last-write change,
//! or TTL expiry invalidates the entry and wipes any cached SHA-256 digest.
//!
//! When policy generation changes (or while a policy update is actively in
//! progress), cached entries undergo a **Second look** re-evaluation within
//! `second_look_window_secs` (default 10 seconds) so newly added deny rules take
//! effect promptly while preserving the file's cached SHA-256 digest for fast
//! agent re-evaluation.

#![forbid(unsafe_code)]

use palisade_core::driver_abi::VerdictAction;

/// Default **Second look** re-evaluation window in seconds after a policy-generation change.
pub const DEFAULT_SECOND_LOOK_WINDOW_SECS: u64 = 10;

/// Default capacity of the bounded `StreamContext` verdict cache.
pub const DEFAULT_CACHE_CAPACITY: usize = 512;

/// Unique key identifying a single file stream on a volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StreamKey {
    /// Target volume serial number.
    pub volume_serial: u64,
    /// 128-bit NTFS/ReFS file ID.
    pub file_id: [u8; 16],
    /// Case-folded 64-bit hash of the stream name (`0` for the default `$DATA` stream).
    pub stream_hash: u64,
}

/// Normalises an NTFS stream name (such as `FLT_FILE_NAME_INFORMATION.Stream`),
/// stripping any leading `:` prefix and trailing `:$DATA` suffix (ASCII
/// case-insensitive). Returns `None` for the default `$DATA` stream
/// (including `""`, `"$DATA"`, `":$DATA"`, and `"::$DATA"`).
#[must_use]
pub fn normalize_stream_name(stream_name: Option<&str>) -> Option<&str> {
    let s = stream_name?;
    let without_suffix = if s.len() >= 6
        && s.as_bytes()
            .get(s.len() - 6..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(b":$DATA"))
    {
        s.get(..s.len() - 6).unwrap_or(s)
    } else {
        s
    };
    let trimmed = without_suffix.trim_start_matches(':');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("$DATA") {
        None
    } else {
        Some(trimmed)
    }
}

impl StreamKey {
    /// Builds a [`StreamKey`] from volume serial, 128-bit file ID, and optional stream name.
    #[must_use]
    pub fn new(volume_serial: u64, file_id: [u8; 16], stream_name: Option<&str>) -> Self {
        let stream_hash = match normalize_stream_name(stream_name) {
            Some(name) => fnv1a_ascii_ci(name),
            None => 0,
        };
        Self {
            volume_serial,
            file_id,
            stream_hash,
        }
    }
}

/// Computes a deterministic 64-bit FNV-1a hash folded to ASCII lowercase.
///
/// Guarantees a non-zero result for non-empty inputs so named streams never
/// collide with the `0` sentinel reserved for the default `$DATA` stream.
#[must_use]
pub fn fnv1a_ascii_ci(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if hash == 0 { 1 } else { hash }
}

/// Cached per-stream verdict state analogous to a Filter Manager `StreamContext`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamContext {
    /// Unique `(volume_serial, file_id, stream_hash)` key.
    pub key: StreamKey,
    /// 128-bit NTFS/ReFS file ID (mirrored for direct inspection).
    pub file_id: [u8; 16],
    /// File USN or last-write FILETIME recorded when the verdict was cached.
    pub usn_or_last_write: i64,
    /// Cached enforcement verdict.
    pub verdict: VerdictAction,
    /// Policy generation under which `verdict` was evaluated.
    pub policy_generation: u64,
    /// Matching rule UUID (all zeroes when implicit).
    pub rule_id: [u8; 16],
    /// Agent reason code.
    pub reason_code: u32,
    /// Optional cached SHA-256 digest of the stream contents.
    pub hash_cached: Option<[u8; 32]>,
    /// Monotonic timestamp (ms) when this entry was inserted or refreshed.
    pub cached_at_ms: u64,
    /// Cache TTL in seconds (`0` means valid until write/rename/link/disposition/generation change).
    pub ttl_secs: u32,
    /// PID that most recently wrote to this file, if observed by `IRP_MJ_WRITE`.
    pub origin_pid: Option<u32>,
    /// Hash of the owner/writer SID recorded by `IRP_MJ_WRITE` / `IRP_MJ_CLEANUP`.
    pub owner_sid_hash: u64,
    /// Monotonic access sequence used for deterministic eviction when full.
    last_access_seq: u64,
}

impl StreamContext {
    /// Constructs a new cache entry from an agent verdict.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        key: StreamKey,
        usn_or_last_write: i64,
        verdict: VerdictAction,
        policy_generation: u64,
        rule_id: [u8; 16],
        reason_code: u32,
        hash_cached: Option<[u8; 32]>,
        cached_at_ms: u64,
        ttl_secs: u32,
    ) -> Self {
        Self {
            key,
            file_id: key.file_id,
            usn_or_last_write,
            verdict,
            policy_generation,
            rule_id,
            reason_code,
            hash_cached,
            cached_at_ms,
            ttl_secs,
            origin_pid: None,
            owner_sid_hash: 0,
            last_access_seq: 0,
        }
    }
}

/// Why a cached `StreamContext` entry was invalidated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidationReason {
    /// File contents were modified (`IRP_MJ_WRITE`).
    FileWrite,
    /// File was renamed (`IRP_MJ_SET_INFORMATION` rename).
    Rename,
    /// Hard link was created (`IRP_MJ_SET_INFORMATION` link).
    HardLink,
    /// File disposition / delete was set (`IRP_MJ_SET_INFORMATION` disposition).
    Disposition,
    /// Post-write handle cleanup (`IRP_MJ_CLEANUP` with dirty handle).
    CleanupAfterWrite,
    /// Active policy generation advanced past the entry's generation.
    PolicyGenerationChange,
    /// File USN or last-write timestamp changed on disk.
    UsnOrLastWriteChanged,
    /// Entry exceeded its `cache_ttl_secs`.
    TtlExpired,
    /// Explicit cache flush.
    ManualFlush,
}

/// Why a cached entry triggered a **Second look** re-evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondLookReason {
    /// Entry was evaluated under an older generation within `second_look_window_secs`
    /// of a policy-generation change.
    PolicyGenerationWindow,
    /// A policy update is currently in progress.
    UpdateInProgress,
}

/// Why a lookup missed the `StreamContext` cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMissReason {
    /// No entry exists for this stream.
    NotFound,
    /// File USN or last-write timestamp changed since caching.
    UsnOrLastWriteChanged,
    /// Entry TTL expired.
    TtlExpired,
    /// Entry belongs to an older policy generation outside the second-look window.
    PolicyGenerationChanged,
}

/// Outcome of querying [`StreamContextCache::lookup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheLookup {
    /// Valid cache hit; caller may use the cached verdict without waking the agent.
    Hit(StreamContext),
    /// Entry exists and file is unchanged, but **Second look** re-evaluation is required.
    ///
    /// Carries the previous [`StreamContext`] (including any `hash_cached`) so the agent
    /// can re-evaluate policy without re-hashing the file.
    SecondLookRequired {
        /// Prior cached context.
        cached: StreamContext,
        /// Trigger for the second look.
        reason: SecondLookReason,
    },
    /// Cache miss; caller must normalize the name and query the agent.
    Miss(CacheMissReason),
}

/// Cumulative telemetry counters for [`StreamContextCache`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Fast-path cache hits.
    pub hits: u64,
    /// Full cache misses.
    pub misses: u64,
    /// Second-look re-evaluations triggered.
    pub second_looks: u64,
    /// Entries invalidated by `IRP_MJ_WRITE`.
    pub invalidations_write: u64,
    /// Entries invalidated by rename.
    pub invalidations_rename: u64,
    /// Entries invalidated by hard link creation.
    pub invalidations_link: u64,
    /// Entries invalidated by delete disposition.
    pub invalidations_disposition: u64,
    /// Entries invalidated by post-write cleanup.
    pub invalidations_cleanup: u64,
    /// Entries invalidated by policy generation expiry.
    pub invalidations_generation: u64,
    /// Entries invalidated by USN / last-write mismatch.
    pub invalidations_usn: u64,
    /// Entries invalidated by TTL expiry.
    pub invalidations_ttl: u64,
    /// Entries evicted due to fixed capacity pressure.
    pub evictions: u64,
}

/// Origin/owner attribution recorded when a file is written and closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileOriginRecord {
    /// Target volume serial number.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// PID that performed the write.
    pub origin_pid: u32,
    /// Hash of the writer/owner SID.
    pub owner_sid_hash: u64,
    /// Timestamp (ms) of the write or cleanup.
    pub observed_at_ms: u64,
}

/// Fixed-capacity `StreamContext` verdict cache (zero heap allocations, `no_std`).
#[derive(Debug)]
pub struct StreamContextCache<const N: usize = DEFAULT_CACHE_CAPACITY> {
    slots: [Option<StreamContext>; N],
    len: usize,
    access_seq: u64,
    current_policy_generation: u64,
    generation_changed_at_ms: Option<u64>,
    policy_update_in_progress: bool,
    second_look_window_ms: u64,
    stats: CacheStats,
    /// Most recent file origin/owner records observed on write/cleanup (bounded ring).
    origins: [Option<FileOriginRecord>; 64],
    origin_cursor: usize,
}

impl<const N: usize> Default for StreamContextCache<N> {
    fn default() -> Self {
        Self::new(DEFAULT_SECOND_LOOK_WINDOW_SECS)
    }
}

impl<const N: usize> StreamContextCache<N> {
    /// Creates an empty cache with the given `second_look_window_secs` (default 10s).
    #[must_use]
    pub const fn new(second_look_window_secs: u64) -> Self {
        Self {
            slots: [None; N],
            len: 0,
            access_seq: 0,
            current_policy_generation: 1,
            generation_changed_at_ms: None,
            policy_update_in_progress: false,
            second_look_window_ms: second_look_window_secs.saturating_mul(1_000),
            stats: CacheStats {
                hits: 0,
                misses: 0,
                second_looks: 0,
                invalidations_write: 0,
                invalidations_rename: 0,
                invalidations_link: 0,
                invalidations_disposition: 0,
                invalidations_cleanup: 0,
                invalidations_generation: 0,
                invalidations_usn: 0,
                invalidations_ttl: 0,
                evictions: 0,
            },
            origins: [None; 64],
            origin_cursor: 0,
        }
    }

    /// Number of live cached entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the cache holds no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Active policy generation tracked by the cache.
    #[must_use]
    pub const fn policy_generation(&self) -> u64 {
        self.current_policy_generation
    }

    /// Whether a policy update is currently marked in progress.
    #[must_use]
    pub const fn policy_update_in_progress(&self) -> bool {
        self.policy_update_in_progress
    }

    /// Configured **Second look** re-evaluation window in milliseconds.
    #[must_use]
    pub const fn second_look_window_ms(&self) -> u64 {
        self.second_look_window_ms
    }

    /// Updates the **Second look** re-evaluation window in seconds.
    pub fn set_second_look_window_secs(&mut self, second_look_window_secs: u64) {
        self.second_look_window_ms = second_look_window_secs.saturating_mul(1_000);
    }

    /// Snapshot of cumulative cache statistics.
    #[must_use]
    pub const fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Marks the start of a policy update; while active, cached lookups require a
    /// **Second look** re-evaluation.
    pub fn begin_policy_update(&mut self, _now_ms: u64) {
        self.policy_update_in_progress = true;
    }

    /// Marks the completion of a policy update, advancing the active generation if
    /// `new_generation` differs and starting the `second_look_window_secs` window.
    pub fn end_policy_update(&mut self, new_generation: u64, now_ms: u64) {
        self.policy_update_in_progress = false;
        if new_generation != self.current_policy_generation {
            self.on_policy_generation_change(new_generation, now_ms);
        }
    }

    /// Advances the active policy generation and opens the **Second look** window.
    pub fn on_policy_generation_change(&mut self, new_generation: u64, now_ms: u64) {
        if new_generation != self.current_policy_generation {
            self.current_policy_generation = new_generation;
            self.generation_changed_at_ms = Some(now_ms);
        }
    }

    /// Looks up a stream in the cache, checking USN/last-write freshness, TTL,
    /// in-progress updates, and the **Second look** policy-generation window.
    pub fn lookup(
        &mut self,
        key: StreamKey,
        current_usn_or_last_write: i64,
        now_ms: u64,
    ) -> CacheLookup {
        let Some(idx) = self.find_index(key) else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return CacheLookup::Miss(CacheMissReason::NotFound);
        };

        let Some(entry) = self.slots.get(idx).and_then(|s| *s) else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return CacheLookup::Miss(CacheMissReason::NotFound);
        };

        if entry.usn_or_last_write != current_usn_or_last_write {
            self.remove_at(idx, InvalidationReason::UsnOrLastWriteChanged);
            self.stats.misses = self.stats.misses.saturating_add(1);
            return CacheLookup::Miss(CacheMissReason::UsnOrLastWriteChanged);
        }

        if entry.ttl_secs > 0 {
            let ttl_ms = u64::from(entry.ttl_secs).saturating_mul(1_000);
            if now_ms.saturating_sub(entry.cached_at_ms) >= ttl_ms {
                self.remove_at(idx, InvalidationReason::TtlExpired);
                self.stats.misses = self.stats.misses.saturating_add(1);
                return CacheLookup::Miss(CacheMissReason::TtlExpired);
            }
        }

        if self.policy_update_in_progress {
            self.stats.second_looks = self.stats.second_looks.saturating_add(1);
            return CacheLookup::SecondLookRequired {
                cached: entry,
                reason: SecondLookReason::UpdateInProgress,
            };
        }

        if entry.policy_generation != self.current_policy_generation {
            let within_window = self.generation_changed_at_ms.is_some_and(|changed_at| {
                now_ms.saturating_sub(changed_at) <= self.second_look_window_ms
            });
            if within_window {
                self.stats.second_looks = self.stats.second_looks.saturating_add(1);
                return CacheLookup::SecondLookRequired {
                    cached: entry,
                    reason: SecondLookReason::PolicyGenerationWindow,
                };
            }
            self.remove_at(idx, InvalidationReason::PolicyGenerationChange);
            self.stats.misses = self.stats.misses.saturating_add(1);
            return CacheLookup::Miss(CacheMissReason::PolicyGenerationChanged);
        }

        self.access_seq = self.access_seq.saturating_add(1);
        if let Some(Some(slot)) = self.slots.get_mut(idx) {
            slot.last_access_seq = self.access_seq;
        }
        self.stats.hits = self.stats.hits.saturating_add(1);
        CacheLookup::Hit(entry)
    }

    /// Inserts or updates a [`StreamContext`] entry.
    ///
    /// When the cache is at capacity, evicts the least-recently-used slot so
    /// kernel memory usage stays strictly bounded.
    pub fn insert(&mut self, mut entry: StreamContext) {
        if N == 0 {
            return;
        }
        self.access_seq = self.access_seq.saturating_add(1);
        entry.last_access_seq = self.access_seq;

        if let Some(origin) = self.latest_origin(entry.key.volume_serial, entry.key.file_id) {
            entry.origin_pid = Some(origin.origin_pid);
            entry.owner_sid_hash = origin.owner_sid_hash;
        }

        if let Some(idx) = self.find_index(entry.key) {
            if let Some(slot) = self.slots.get_mut(idx) {
                *slot = Some(entry);
            }
            return;
        }

        if let Some(empty_idx) = self.slots.iter().position(Option::is_none) {
            if let Some(slot) = self.slots.get_mut(empty_idx) {
                *slot = Some(entry);
                self.len += 1;
            }
            return;
        }

        // Cache full: evict entry with smallest `last_access_seq`.
        let mut victim_idx = 0usize;
        let mut min_seq = u64::MAX;
        for (i, slot) in self.slots.iter().enumerate() {
            if let Some(existing) = slot
                && existing.last_access_seq < min_seq
            {
                min_seq = existing.last_access_seq;
                victim_idx = i;
            }
        }
        if let Some(slot) = self.slots.get_mut(victim_idx) {
            *slot = Some(entry);
            self.stats.evictions = self.stats.evictions.saturating_add(1);
        }
    }

    /// Invalidates every cached stream belonging to `(volume_serial, file_id)`.
    ///
    /// Returns the number of entries removed.
    pub fn invalidate_file(
        &mut self,
        volume_serial: u64,
        file_id: [u8; 16],
        reason: InvalidationReason,
    ) -> usize {
        let mut removed = 0usize;
        for idx in 0..N {
            let matches =
                self.slots.get(idx).and_then(|s| *s).is_some_and(|e| {
                    e.key.volume_serial == volume_serial && e.key.file_id == file_id
                });
            if matches {
                self.remove_at(idx, reason);
                removed += 1;
            }
        }
        removed
    }

    /// Invalidates a single stream entry.
    pub fn invalidate_stream(&mut self, key: StreamKey, reason: InvalidationReason) -> bool {
        if let Some(idx) = self.find_index(key) {
            self.remove_at(idx, reason);
            true
        } else {
            false
        }
    }

    /// Records origin/owner metadata from `IRP_MJ_WRITE` or `IRP_MJ_CLEANUP` and
    /// invalidates all cached verdicts (and cached hashes) for the file.
    pub fn record_write_origin(
        &mut self,
        volume_serial: u64,
        file_id: [u8; 16],
        origin_pid: u32,
        owner_sid_hash: u64,
        observed_at_ms: u64,
        reason: InvalidationReason,
    ) -> usize {
        let removed = self.invalidate_file(volume_serial, file_id, reason);
        let record = FileOriginRecord {
            volume_serial,
            file_id,
            origin_pid,
            owner_sid_hash,
            observed_at_ms,
        };
        if let Some(slot) = self.origins.get_mut(self.origin_cursor) {
            *slot = Some(record);
            self.origin_cursor = (self.origin_cursor + 1) % self.origins.len();
        }
        removed
    }

    /// Looks up the most recently recorded origin/owner attribution for a file.
    #[must_use]
    pub fn latest_origin(&self, volume_serial: u64, file_id: [u8; 16]) -> Option<FileOriginRecord> {
        let mut best: Option<FileOriginRecord> = None;
        for rec in self.origins.iter().flatten() {
            if rec.volume_serial == volume_serial && rec.file_id == file_id {
                let replace = best.is_none_or(|b| rec.observed_at_ms >= b.observed_at_ms);
                if replace {
                    best = Some(*rec);
                }
            }
        }
        best
    }

    /// Flushes all entries in the cache.
    pub fn flush(&mut self) {
        for idx in 0..N {
            if self.slots.get(idx).and_then(|s| *s).is_some() {
                self.remove_at(idx, InvalidationReason::ManualFlush);
            }
        }
    }

    fn find_index(&self, key: StreamKey) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.is_some_and(|e| e.key == key))
    }

    fn remove_at(&mut self, idx: usize, reason: InvalidationReason) {
        if let Some(slot) = self.slots.get_mut(idx)
            && slot.take().is_some()
        {
            self.len = self.len.saturating_sub(1);
            match reason {
                InvalidationReason::FileWrite => {
                    self.stats.invalidations_write =
                        self.stats.invalidations_write.saturating_add(1);
                }
                InvalidationReason::Rename => {
                    self.stats.invalidations_rename =
                        self.stats.invalidations_rename.saturating_add(1);
                }
                InvalidationReason::HardLink => {
                    self.stats.invalidations_link = self.stats.invalidations_link.saturating_add(1);
                }
                InvalidationReason::Disposition => {
                    self.stats.invalidations_disposition =
                        self.stats.invalidations_disposition.saturating_add(1);
                }
                InvalidationReason::CleanupAfterWrite => {
                    self.stats.invalidations_cleanup =
                        self.stats.invalidations_cleanup.saturating_add(1);
                }
                InvalidationReason::PolicyGenerationChange => {
                    self.stats.invalidations_generation =
                        self.stats.invalidations_generation.saturating_add(1);
                }
                InvalidationReason::UsnOrLastWriteChanged => {
                    self.stats.invalidations_usn = self.stats.invalidations_usn.saturating_add(1);
                }
                InvalidationReason::TtlExpired => {
                    self.stats.invalidations_ttl = self.stats.invalidations_ttl.saturating_add(1);
                }
                InvalidationReason::ManualFlush => {}
            }
        }
    }
}
