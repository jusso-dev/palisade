//! Bounded directory group-membership cache with TTL and offline behaviour (#61).
//!
//! Policy rules can scope to Active Directory / directory group memberships.
//! When the domain controller or directory provider is unreachable,
//! [`GroupOfflineBehavior`] controls whether the agent serves expired cached
//! memberships, fails closed, or skips group-scoped conditions.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

/// Default cache TTL for directory group memberships: 1 hour (in microseconds).
pub const DEFAULT_TTL_MICROS: u64 = 3_600 * 1_000_000;
/// Maximum number of distinct users cached in memory.
pub const MAX_CACHED_USERS: usize = 4_096;
/// Maximum number of group identifiers retained per user.
pub const MAX_GROUPS_PER_USER: usize = 1_024;

/// How group-scoped conditions behave when directory resolution is offline and
/// no fresh cached entry exists (#61 `group_resolution_offline`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GroupOfflineBehavior {
    /// Serve the last known cached group list even after TTL expiry (default).
    #[default]
    UseCached,
    /// Fail closed: report the lookup as denied offline so rules requiring
    /// directory groups cannot match leniently.
    FailClosed,
    /// Treat group conditions as skipped while offline.
    SkipGroupConditions,
}

/// Outcome of a [`GroupCache::resolve`] lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupResolution {
    /// A cached entry within its TTL.
    Fresh(Arc<[String]>),
    /// A cached entry past its TTL, served because the directory is offline
    /// and [`GroupOfflineBehavior::UseCached`] is configured.
    CachedStale(Arc<[String]>),
    /// Directory is offline and [`GroupOfflineBehavior::SkipGroupConditions`]
    /// is configured.
    Skipped,
    /// Directory is offline and [`GroupOfflineBehavior::FailClosed`] is
    /// configured (or no cached entry exists under `UseCached`).
    DeniedOffline,
    /// Directory is online, but no fresh entry is cached (caller should query
    /// the directory and call [`GroupCache::put`]).
    Miss,
}

/// Counters for [`GroupCache`] observability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupCacheStats {
    /// Fresh cache hits.
    pub hits: u64,
    /// Stale cache hits served while offline.
    pub stale_hits: u64,
    /// Cache misses (online lookup required).
    pub misses: u64,
    /// Lookups denied offline (fail-closed or uncached while offline).
    pub denied_offline: u64,
    /// Lookups skipped offline.
    pub skipped_offline: u64,
    /// Evictions caused by hitting [`MAX_CACHED_USERS`].
    pub evictions: u64,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    groups: Arc<[String]>,
    fetched_at_micros: u64,
    last_used_micros: u64,
}

/// Bounded per-user directory group membership cache (#61).
#[derive(Debug)]
pub struct GroupCache {
    ttl_micros: u64,
    max_users: usize,
    entries: BTreeMap<String, CacheEntry>,
    stats: GroupCacheStats,
}

impl Default for GroupCache {
    fn default() -> Self {
        Self::new(DEFAULT_TTL_MICROS)
    }
}

impl GroupCache {
    /// Creates a cache with `ttl_micros` entry lifetime and the default
    /// capacity ([`MAX_CACHED_USERS`]).
    #[must_use]
    pub const fn new(ttl_micros: u64) -> Self {
        Self::with_capacity(ttl_micros, MAX_CACHED_USERS)
    }

    /// Creates a cache with explicit `ttl_micros` and `max_users` cap.
    #[must_use]
    pub const fn with_capacity(ttl_micros: u64, max_users: usize) -> Self {
        Self {
            ttl_micros,
            max_users,
            entries: BTreeMap::new(),
            stats: GroupCacheStats {
                hits: 0,
                stale_hits: 0,
                misses: 0,
                denied_offline: 0,
                skipped_offline: 0,
                evictions: 0,
            },
        }
    }

    /// Stores a fresh group list for `user_sid` at monotonic time `now_micros`.
    ///
    /// Group lists longer than [`MAX_GROUPS_PER_USER`] are truncated; empty
    /// user SIDs are ignored.
    pub fn put<I, S>(&mut self, user_sid: &str, groups: I, now_micros: u64)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let key = normalise_sid(user_sid);
        if key.is_empty() || self.max_users == 0 {
            return;
        }
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.max_users
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_micros)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
            self.stats.evictions = self.stats.evictions.saturating_add(1);
        }
        let mut dedup: Vec<String> = groups
            .into_iter()
            .map(Into::into)
            .filter(|g| !g.trim().is_empty())
            .take(MAX_GROUPS_PER_USER)
            .collect();
        dedup.sort();
        dedup.dedup();
        self.entries.insert(
            key,
            CacheEntry {
                groups: Arc::from(dedup.into_boxed_slice()),
                fetched_at_micros: now_micros,
                last_used_micros: now_micros,
            },
        );
    }

    /// Resolves `user_sid`'s group memberships at monotonic time `now_micros`.
    ///
    /// When `online` is `true`, expired entries return [`GroupResolution::Miss`]
    /// so the caller refreshes from the directory. When `online` is `false`,
    /// `offline` governs expired or absent entries.
    pub fn resolve(
        &mut self,
        user_sid: &str,
        now_micros: u64,
        online: bool,
        offline: GroupOfflineBehavior,
    ) -> GroupResolution {
        let key = normalise_sid(user_sid);
        if let Some(entry) = self.entries.get_mut(&key) {
            let age = now_micros.saturating_sub(entry.fetched_at_micros);
            if age <= self.ttl_micros {
                entry.last_used_micros = now_micros;
                self.stats.hits = self.stats.hits.saturating_add(1);
                return GroupResolution::Fresh(Arc::clone(&entry.groups));
            }
            if !online {
                return match offline {
                    GroupOfflineBehavior::UseCached => {
                        entry.last_used_micros = now_micros;
                        self.stats.stale_hits = self.stats.stale_hits.saturating_add(1);
                        GroupResolution::CachedStale(Arc::clone(&entry.groups))
                    }
                    GroupOfflineBehavior::FailClosed => {
                        self.stats.denied_offline = self.stats.denied_offline.saturating_add(1);
                        GroupResolution::DeniedOffline
                    }
                    GroupOfflineBehavior::SkipGroupConditions => {
                        self.stats.skipped_offline = self.stats.skipped_offline.saturating_add(1);
                        GroupResolution::Skipped
                    }
                };
            }
            self.stats.misses = self.stats.misses.saturating_add(1);
            return GroupResolution::Miss;
        }

        if online {
            self.stats.misses = self.stats.misses.saturating_add(1);
            GroupResolution::Miss
        } else {
            match offline {
                GroupOfflineBehavior::SkipGroupConditions => {
                    self.stats.skipped_offline = self.stats.skipped_offline.saturating_add(1);
                    GroupResolution::Skipped
                }
                GroupOfflineBehavior::UseCached | GroupOfflineBehavior::FailClosed => {
                    self.stats.denied_offline = self.stats.denied_offline.saturating_add(1);
                    GroupResolution::DeniedOffline
                }
            }
        }
    }

    /// Removes one user's cached memberships (for example on logon/token
    /// refresh).
    pub fn invalidate(&mut self, user_sid: &str) -> bool {
        self.entries.remove(&normalise_sid(user_sid)).is_some()
    }

    /// Removes entries older than `max_age_micros` at monotonic time `now_micros`.
    pub fn prune_older_than(&mut self, now_micros: u64, max_age_micros: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, e| now_micros.saturating_sub(e.fetched_at_micros) <= max_age_micros);
        before.saturating_sub(self.entries.len())
    }

    /// Number of users currently cached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current observability counters.
    #[must_use]
    pub const fn stats(&self) -> GroupCacheStats {
        self.stats
    }
}

fn normalise_sid(sid: &str) -> String {
    sid.trim().to_ascii_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_hit_and_online_expiry_miss() {
        let mut cache = GroupCache::new(1_000);
        cache.put(
            "s-1-5-21-100-1001",
            ["Domain Users", "Admins", "Admins"],
            100,
        );
        let res = cache.resolve(
            "S-1-5-21-100-1001",
            1_100,
            true,
            GroupOfflineBehavior::UseCached,
        );
        assert_eq!(
            res,
            GroupResolution::Fresh(Arc::from(vec![
                "Admins".to_owned(),
                "Domain Users".to_owned()
            ]))
        );
        // Past TTL while online -> miss so caller refreshes.
        let expired = cache.resolve(
            "S-1-5-21-100-1001",
            1_101,
            true,
            GroupOfflineBehavior::UseCached,
        );
        assert_eq!(expired, GroupResolution::Miss);
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn offline_behaviors_govern_stale_and_absent_entries() {
        let mut cache = GroupCache::new(500);
        cache.put("S-1-5-21-1-1000", ["Finance"], 0);

        // Stale entry while offline with UseCached returns CachedStale.
        assert_eq!(
            cache.resolve(
                "S-1-5-21-1-1000",
                1_000,
                false,
                GroupOfflineBehavior::UseCached
            ),
            GroupResolution::CachedStale(Arc::from(vec!["Finance".to_owned()]))
        );
        // FailClosed denies stale entries offline.
        assert_eq!(
            cache.resolve(
                "S-1-5-21-1-1000",
                1_000,
                false,
                GroupOfflineBehavior::FailClosed
            ),
            GroupResolution::DeniedOffline
        );
        // SkipGroupConditions skips stale entries offline.
        assert_eq!(
            cache.resolve(
                "S-1-5-21-1-1000",
                1_000,
                false,
                GroupOfflineBehavior::SkipGroupConditions
            ),
            GroupResolution::Skipped
        );
        // Unknown user while offline with UseCached fails closed.
        assert_eq!(
            cache.resolve(
                "S-1-5-21-1-9999",
                1_000,
                false,
                GroupOfflineBehavior::UseCached
            ),
            GroupResolution::DeniedOffline
        );
    }

    #[test]
    fn capacity_evicts_least_recently_used_entry() {
        let mut cache = GroupCache::with_capacity(10_000, 2);
        cache.put("S-1-5-1", ["A"], 10);
        cache.put("S-1-5-2", ["B"], 20);
        // Touch S-1-5-1 at t=30 so S-1-5-2 becomes least recently used.
        assert!(matches!(
            cache.resolve("S-1-5-1", 30, true, GroupOfflineBehavior::UseCached),
            GroupResolution::Fresh(_)
        ));
        cache.put("S-1-5-3", ["C"], 40);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.stats().evictions, 1);
        assert_eq!(
            cache.resolve("S-1-5-2", 40, true, GroupOfflineBehavior::UseCached),
            GroupResolution::Miss
        );
        assert!(matches!(
            cache.resolve("S-1-5-1", 40, true, GroupOfflineBehavior::UseCached),
            GroupResolution::Fresh(_)
        ));
    }
}
