//! The reputation cache: one verdict per file, provider and scope, until it
//! expires.
//!
//! Every answer is cached, `unknown` included (negative caching), so a file
//! no provider knows is not asked about again until its shorter TTL runs out.
//! A tenant's answers are its own. Answers from a public provider are also
//! kept in a shared scope when the tenant opted in, and only tenants that
//! opted in read that scope.
//!
//! The in-memory map mirrors table `reputation_cache` (migration
//! `0048_reputation_cache.sql`), whose rows carry the same key and
//! `expires_at`.

use std::collections::BTreeMap;

use palisade_proto::events::{Sha256Hex, TenantId, Timestamp};
use serde::{Deserialize, Serialize};

use super::{DAY_SECS, ProviderId, Status, Verdict};

/// Cache lifetimes by status, in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TtlPolicy {
    /// Clean answers (default 7 days).
    pub clean_secs: i64,
    /// Unknown answers: the negative cache (default 1 day).
    pub unknown_secs: i64,
    /// Potentially unwanted and suspicious answers (default 1 day, so they
    /// settle quickly).
    pub suspicious_secs: i64,
    /// Malicious answers (default 30 days).
    pub malicious_secs: i64,
}

impl Default for TtlPolicy {
    fn default() -> Self {
        Self {
            clean_secs: 7 * DAY_SECS,
            unknown_secs: DAY_SECS,
            suspicious_secs: DAY_SECS,
            malicious_secs: 30 * DAY_SECS,
        }
    }
}

impl TtlPolicy {
    /// The lifetime of an answer with `status`, at least one second.
    #[must_use]
    pub fn for_status(&self, status: Status) -> i64 {
        match status {
            Status::Clean => self.clean_secs,
            Status::Unknown => self.unknown_secs,
            Status::Pua | Status::Suspicious => self.suspicious_secs,
            Status::Malicious => self.malicious_secs,
        }
        .max(1)
    }
}

/// Who may read a cached answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CacheScope {
    /// One tenant.
    Tenant(TenantId),
    /// Every tenant that opted in to sharing public-provider answers.
    Shared,
}

impl CacheScope {
    /// Where a fresh answer goes.
    #[must_use]
    pub const fn for_lookup(tenant: TenantId, share: bool) -> Self {
        if share {
            Self::Shared
        } else {
            Self::Tenant(tenant)
        }
    }
}

type Key = (CacheScope, Sha256Hex, ProviderId);

/// Cached verdicts.
#[derive(Clone, Debug, Default)]
pub struct ReputationCache {
    entries: BTreeMap<Key, Verdict>,
}

impl ReputationCache {
    /// Stores `verdict` in `scope`, replacing an earlier one.
    pub fn put(&mut self, scope: CacheScope, verdict: Verdict) {
        self.entries
            .insert((scope, verdict.hash, verdict.provider.clone()), verdict);
    }

    /// A fresh answer for `tenant`: its own first, then the shared scope
    /// when `shared` (the tenant opted in and the provider is public).
    #[must_use]
    pub fn get(
        &self,
        tenant: TenantId,
        shared: bool,
        hash: &Sha256Hex,
        provider: &ProviderId,
        now: Timestamp,
    ) -> Option<&Verdict> {
        let fresh = |scope| {
            self.entries
                .get(&(scope, *hash, provider.clone()))
                .filter(|v| v.expires_at() > now)
        };
        fresh(CacheScope::Tenant(tenant)).or_else(|| shared.then(|| fresh(CacheScope::Shared))?)
    }

    /// Every answer `tenant` may read about `hash`, fresh or not, for display.
    pub fn about<'a>(
        &'a self,
        tenant: TenantId,
        shared: bool,
        hash: &'a Sha256Hex,
    ) -> impl Iterator<Item = &'a Verdict> + 'a {
        self.entries
            .iter()
            .filter(move |((scope, h, _), _)| {
                h == hash
                    && match scope {
                        CacheScope::Tenant(t) => *t == tenant,
                        CacheScope::Shared => shared,
                    }
            })
            .map(|(_, v)| v)
    }

    /// Drops expired answers and returns how many.
    pub fn purge(&mut self, now: Timestamp) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, v| v.expires_at() > now);
        before - self.entries.len()
    }

    /// The number of cached answers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
