//! Token-bucket rate limiting per `(credential, endpoint class)` with a
//! per-tenant ceiling, and brute-force lockout for the token endpoint
//! (#187).
//!
//! Buckets use integer arithmetic: one request costs 60 000 units, a
//! bucket holds `limit * COST` units and refills `limit` units per
//! millisecond, so a full bucket refills in exactly one minute.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Units one request costs (one minute in milliseconds).
const COST: u64 = 60_000;
/// Bucket count above which idle, fully refilled buckets are dropped.
const MAX_BUCKETS: usize = 50_000;

/// Failures per client ID inside [`BRUTE_FORCE_WINDOW_SECS`] that lock it.
pub const MAX_USER_FAILURES: usize = 10;
/// Failures per source IP inside [`BRUTE_FORCE_WINDOW_SECS`] that block it.
pub const MAX_IP_FAILURES: usize = 30;
/// Sliding window for counting authentication failures.
pub const BRUTE_FORCE_WINDOW_SECS: i64 = 180;
/// First lockout duration; each further lockout doubles it.
pub const BASE_LOCKOUT_SECS: i64 = 900;
/// Longest lockout.
pub const MAX_LOCKOUT_SECS: i64 = 14_400;
/// Token endpoint requests per minute per client ID.
pub const AUTH_PER_USER_PER_MIN: u32 = 10;
/// Token endpoint requests per minute per source IP.
pub const AUTH_PER_IP_PER_MIN: u32 = 30;

/// Endpoint classes with separate buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointClass {
    /// Reads (`GET`, `HEAD`).
    Read,
    /// Mutations.
    Write,
    /// Bulk exports and downloads.
    Export,
    /// Expensive work: simulate, import, compile, search, jobs.
    Heavy,
    /// Authentication endpoints.
    Auth,
}

impl EndpointClass {
    /// Stable lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Export => "export",
            Self::Heavy => "heavy",
            Self::Auth => "auth",
        }
    }
}

/// Classifies a request by method and path.
#[must_use]
pub fn classify(method: &str, path: &str) -> EndpointClass {
    let p = path.to_ascii_lowercase();
    if p.starts_with("/api/v1/oauth/") || p.starts_with("/api/v1/auth/") {
        return EndpointClass::Auth;
    }
    if p.contains("export") || p.ends_with("/download") || p.contains("evidence-packs") {
        return EndpointClass::Export;
    }
    if p.contains("simulat")
        || p.contains("/import")
        || p.contains("compile")
        || p.ends_with("/search")
        || p.contains("/pql")
        || (p.starts_with("/api/v1/jobs") && method.eq_ignore_ascii_case("POST"))
    {
        return EndpointClass::Heavy;
    }
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        EndpointClass::Read
    } else {
        EndpointClass::Write
    }
}

/// Per-minute limits for one credential tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RateLimits {
    /// Reads per minute.
    pub read: u32,
    /// Writes per minute.
    pub write: u32,
    /// Exports per minute.
    pub export: u32,
    /// Heavy operations per minute.
    pub heavy: u32,
    /// All credential requests per minute for the whole tenant.
    pub tenant_ceiling: u32,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            read: 600,
            write: 120,
            export: 30,
            heavy: 10,
            tenant_ceiling: 6_000,
        }
    }
}

impl RateLimits {
    /// The per-minute limit for `class`.
    #[must_use]
    pub const fn for_class(&self, class: EndpointClass) -> u32 {
        match class {
            EndpointClass::Read => self.read,
            EndpointClass::Write => self.write,
            EndpointClass::Export => self.export,
            EndpointClass::Heavy => self.heavy,
            EndpointClass::Auth => AUTH_PER_USER_PER_MIN,
        }
    }
}

/// Outcome of one bucket check, with the IETF `RateLimit-*` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// Whether the request may proceed.
    pub allowed: bool,
    /// `RateLimit-Limit`: requests per window.
    pub limit: u32,
    /// `RateLimit-Remaining`: requests left now.
    pub remaining: u64,
    /// `RateLimit-Reset`: seconds until the bucket is full again.
    pub reset_secs: u64,
    /// `Retry-After` when denied: seconds until one request is allowed.
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    units: u64,
    last_ms: i64,
}

/// In-memory token-bucket limiter keyed by arbitrary strings.
#[derive(Debug)]
pub struct TokenBucketLimiter {
    buckets: Mutex<BTreeMap<String, Bucket>>,
    max_buckets: usize,
}

impl Default for TokenBucketLimiter {
    fn default() -> Self {
        Self {
            buckets: Mutex::new(BTreeMap::new()),
            max_buckets: MAX_BUCKETS,
        }
    }
}

fn ceil_div(a: u64, b: u64) -> u64 {
    if b == 0 { 0 } else { a.div_ceil(b) }
}

impl TokenBucketLimiter {
    #[cfg(test)]
    pub(crate) fn with_max_buckets(max_buckets: usize) -> Self {
        Self {
            buckets: Mutex::new(BTreeMap::new()),
            max_buckets: max_buckets.max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Bucket>> {
        self.buckets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes one request from bucket `key` holding `limit_per_min`.
    pub fn check(&self, key: &str, limit_per_min: u32, now_ms: i64) -> Decision {
        let limit = u64::from(limit_per_min.max(1));
        let capacity = limit.saturating_mul(COST);
        let mut guard = self.lock();
        if !guard.contains_key(key) && guard.len() >= self.max_buckets {
            // A bucket idle for a full minute has refilled completely, so
            // dropping it is indistinguishable from keeping it.
            guard.retain(|_, b| now_ms.saturating_sub(b.last_ms) < 60_000);
            if guard.len() >= self.max_buckets {
                // Hard cap under an active unique-key flood: evict oldest
                // `last_ms` buckets down to 90% of capacity (at least 1).
                let target = (self.max_buckets * 9) / 10;
                let to_evict = guard
                    .len()
                    .saturating_sub(target)
                    .max(guard.len().saturating_sub(self.max_buckets) + 1)
                    .min(guard.len());
                let mut oldest: Vec<(i64, String)> =
                    guard.iter().map(|(k, b)| (b.last_ms, k.clone())).collect();
                oldest.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                for (_, evict_key) in oldest.into_iter().take(to_evict) {
                    guard.remove(&evict_key);
                }
            }
        }
        let bucket = guard.entry(key.to_owned()).or_insert(Bucket {
            units: capacity,
            last_ms: now_ms,
        });
        let elapsed = u64::try_from(now_ms.saturating_sub(bucket.last_ms)).unwrap_or(0);
        bucket.units = bucket
            .units
            .saturating_add(elapsed.saturating_mul(limit))
            .min(capacity);
        bucket.last_ms = bucket.last_ms.max(now_ms);
        let allowed = bucket.units >= COST;
        if allowed {
            bucket.units -= COST;
        }
        let retry_after_secs = if allowed {
            0
        } else {
            ceil_div(ceil_div(COST - bucket.units, limit), 1000).max(1)
        };
        Decision {
            allowed,
            limit: limit_per_min.max(1),
            remaining: bucket.units / COST,
            reset_secs: ceil_div(ceil_div(capacity - bucket.units, limit), 1000),
            retry_after_secs,
        }
    }
}

#[derive(Debug, Default)]
struct FailureBucket {
    failures: VecDeque<i64>,
    lockouts: u32,
    locked_until: i64,
    last_failure_secs: i64,
}

impl FailureBucket {
    fn prune(&mut self, now: i64) {
        let cutoff = now.saturating_sub(BRUTE_FORCE_WINDOW_SECS);
        while self.failures.front().is_some_and(|&t| t < cutoff) {
            self.failures.pop_front();
        }
    }

    fn record(&mut self, now: i64, threshold: usize) {
        self.prune(now);
        self.last_failure_secs = self.last_failure_secs.max(now);
        self.failures.push_back(now);
        if self.failures.len() >= threshold {
            let shift = self.lockouts.min(8);
            let secs = BASE_LOCKOUT_SECS
                .saturating_mul(1_i64 << shift)
                .min(MAX_LOCKOUT_SECS);
            self.locked_until = now.saturating_add(secs);
            self.lockouts = self.lockouts.saturating_add(1);
            self.failures.clear();
        }
    }
}

fn prune_and_bound_failures(
    map: &mut BTreeMap<String, FailureBucket>,
    incoming_key: &str,
    max_buckets: usize,
    now: i64,
) {
    if map.contains_key(incoming_key) || map.len() < max_buckets {
        return;
    }
    // Step 1: prune expired failure windows and remove only expired lockouts
    // / stale entries, preserving active multi-failure and locked victims.
    map.retain(|_, b| {
        b.prune(now);
        b.locked_until > now || !b.failures.is_empty()
    });
    if map.len() < max_buckets {
        return;
    }
    // Step 2: still at capacity under an active unique-key flood. Evict
    // lowest-priority entries first: single-failure (tier 0) before
    // unlocked multi-failure victims (tier 1) before actively locked entries
    // (tier 2), breaking ties by oldest `last_failure_secs`.
    let target = (max_buckets * 9) / 10;
    let to_evict = map
        .len()
        .saturating_sub(target)
        .max(map.len().saturating_sub(max_buckets) + 1)
        .min(map.len());
    let mut ranked: Vec<((u8, usize, i64, i64), String)> = map
        .iter()
        .map(|(k, b)| {
            let tier: u8 = if b.locked_until > now {
                2
            } else if b.failures.len() > 1 {
                1
            } else {
                0
            };
            (
                (tier, b.failures.len(), b.last_failure_secs, b.locked_until),
                k.clone(),
            )
        })
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, evict_key) in ranked.into_iter().take(to_evict) {
        map.remove(&evict_key);
    }
}

#[derive(Debug, Default)]
struct GuardState {
    users: BTreeMap<String, FailureBucket>,
    ips: BTreeMap<String, FailureBucket>,
}

/// Brute-force protection: 10 failures per client ID in 3 minutes lock it
/// for 15 minutes, 30 failures per IP in 3 minutes block the IP. Repeat
/// lockouts double, up to [`MAX_LOCKOUT_SECS`].
#[derive(Debug)]
pub struct BruteForceGuard {
    state: Mutex<GuardState>,
    max_buckets: usize,
}

impl Default for BruteForceGuard {
    fn default() -> Self {
        Self {
            state: Mutex::new(GuardState::default()),
            max_buckets: MAX_BUCKETS,
        }
    }
}

impl BruteForceGuard {
    #[cfg(test)]
    pub(crate) fn with_max_buckets(max_buckets: usize) -> Self {
        Self {
            state: Mutex::new(GuardState::default()),
            max_buckets: max_buckets.max(1),
        }
    }

    #[cfg(test)]
    pub(crate) fn user_bucket_count(&self) -> usize {
        self.lock().users.len()
    }

    #[cfg(test)]
    pub(crate) fn ip_bucket_count(&self) -> usize {
        self.lock().ips.len()
    }

    fn lock(&self) -> MutexGuard<'_, GuardState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Seconds left on a lock of `user` or a block of `ip`, if any.
    #[must_use]
    pub fn locked(&self, user: &str, ip: &str, now: i64) -> Option<i64> {
        let guard = self.lock();
        let u = guard
            .users
            .get(user)
            .map_or(0, |b| b.locked_until.saturating_sub(now));
        let i = guard
            .ips
            .get(ip)
            .map_or(0, |b| b.locked_until.saturating_sub(now));
        let left = u.max(i);
        (left > 0).then_some(left)
    }

    /// Records a failed attempt.
    pub fn record_failure(&self, user: &str, ip: &str, now: i64) {
        let mut guard = self.lock();
        prune_and_bound_failures(&mut guard.users, user, self.max_buckets, now);
        prune_and_bound_failures(&mut guard.ips, ip, self.max_buckets, now);
        guard
            .users
            .entry(user.to_owned())
            .or_default()
            .record(now, MAX_USER_FAILURES);
        guard
            .ips
            .entry(ip.to_owned())
            .or_default()
            .record(now, MAX_IP_FAILURES);
    }

    /// Clears the failure count of `user` after a success.
    pub fn record_success(&self, user: &str) {
        let mut guard = self.lock();
        if let Some(b) = guard.users.get_mut(user) {
            b.failures.clear();
        }
    }
}
