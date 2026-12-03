//! Monotonic hashing and cache counters for health reporting (#46, #67).

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Atomic counters updated by [`super::HashCache`] and [`super::cache::hash_through`].
#[derive(Debug, Default)]
pub struct HashMetrics {
    bytes_hashed: AtomicU64,
    hashes: AtomicU64,
    hash_nanos: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    tamper_events: AtomicU64,
    unstable: AtomicU64,
}

/// Point-in-time snapshot of [`HashMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashMetricsSnapshot {
    /// Total bytes read and hashed.
    pub bytes_hashed: u64,
    /// Total hashing attempts (including discarded retries).
    pub hashes: u64,
    /// Cumulative wall time spent hashing.
    pub hash_time: Duration,
    /// Cache hits.
    pub hits: u64,
    /// Cache misses.
    pub misses: u64,
    /// Entries evicted due to cache bounds.
    pub evictions: u64,
    /// Persisted records rejected due to invalid MAC.
    pub tamper_events: u64,
    /// Files that remained unstable across all retries.
    pub unstable: u64,
}

impl HashMetricsSnapshot {
    /// Cache hit ratio in `0.0..=1.0`, or `None` if no lookups occurred.
    #[must_use]
    pub fn hit_ratio(&self) -> Option<f64> {
        let lookups = self.hits.saturating_add(self.misses);
        (lookups > 0).then(|| to_f64(self.hits) / to_f64(lookups))
    }

    /// Mean hashing duration, or `None` if no hashes completed.
    #[must_use]
    pub fn average_latency(&self) -> Option<Duration> {
        (self.hashes > 0).then(|| {
            let nanos = self.hash_time.as_nanos() / u128::from(self.hashes);
            Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
        })
    }
}

#[allow(clippy::cast_precision_loss)]
const fn to_f64(n: u64) -> f64 {
    n as f64
}

impl HashMetrics {
    /// Captures the current counter values.
    #[must_use]
    pub fn snapshot(&self) -> HashMetricsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        HashMetricsSnapshot {
            bytes_hashed: get(&self.bytes_hashed),
            hashes: get(&self.hashes),
            hash_time: Duration::from_nanos(get(&self.hash_nanos)),
            hits: get(&self.hits),
            misses: get(&self.misses),
            evictions: get(&self.evictions),
            tamper_events: get(&self.tamper_events),
            unstable: get(&self.unstable),
        }
    }

    /// Records one completed hash attempt of `bytes` taking `elapsed`.
    pub fn record_hash(&self, bytes: u64, elapsed: Duration) {
        add(&self.bytes_hashed, bytes);
        add(&self.hashes, 1);
        add(
            &self.hash_nanos,
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
        );
    }

    pub(crate) fn record_hit(&self) {
        add(&self.hits, 1);
    }
    pub(crate) fn record_miss(&self) {
        add(&self.misses, 1);
    }
    pub(crate) fn record_eviction(&self) {
        add(&self.evictions, 1);
    }
    pub(crate) fn record_tamper(&self) {
        add(&self.tamper_events, 1);
    }
    pub(crate) fn record_unstable(&self) {
        add(&self.unstable, 1);
    }
}

fn add(counter: &AtomicU64, n: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    while let Err(actual) = counter.compare_exchange_weak(
        current,
        current.saturating_add(n),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        current = actual;
    }
}
