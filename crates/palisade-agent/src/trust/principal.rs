//! Local group membership cache with TTL and [`TrustedPrincipal`] evaluator (#118).

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::platform::UtcTime;
use palisade_policy::trust::lineage::{PrincipalGrant, TrustedPrincipal};

/// Default TTL for cached local group memberships (15 minutes, #118).
pub const DEFAULT_LOCAL_GROUP_CACHE_TTL_SECS: u64 = 15 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedGroups {
    groups: Vec<String>,
    refreshed_at: UtcTime,
}

/// TTL-bounded cache of local group memberships keyed by lowercase user SID (#118).
///
/// Mirrors Windows `NetUserGetLocalGroups` caching (refreshed on agent start and
/// every 15 minutes by default). Expired entries fail closed (`None`) until refreshed.
#[derive(Clone, Debug)]
pub struct LocalGroupCache {
    ttl_micros: i64,
    entries: BTreeMap<String, CachedGroups>,
}

impl Default for LocalGroupCache {
    fn default() -> Self {
        Self::new(DEFAULT_LOCAL_GROUP_CACHE_TTL_SECS)
    }
}

impl LocalGroupCache {
    /// Creates a new cache whose entries expire after `ttl_secs` seconds.
    #[must_use]
    pub fn new(ttl_secs: u64) -> Self {
        let ttl_micros = i64::try_from(ttl_secs.max(1))
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        Self {
            ttl_micros,
            entries: BTreeMap::new(),
        }
    }

    /// Inserts or refreshes the local group names for `user_sid` at `now`.
    pub fn update(&mut self, user_sid: &str, local_groups: Vec<String>, now: UtcTime) {
        self.entries.insert(
            user_sid.trim().to_ascii_lowercase(),
            CachedGroups {
                groups: local_groups,
                refreshed_at: now,
            },
        );
    }

    /// Returns cached local group names for `user_sid` if present and not expired at `now`.
    #[must_use]
    pub fn groups_for(&self, user_sid: &str, now: UtcTime) -> Option<&[String]> {
        let entry = self.entries.get(&user_sid.trim().to_ascii_lowercase())?;
        let age = now.0.saturating_sub(entry.refreshed_at.0);
        if age < 0 || age >= self.ttl_micros {
            return None;
        }
        Some(&entry.groups)
    }

    /// Invalidates cached groups for one user SID.
    pub fn invalidate(&mut self, user_sid: &str) {
        self.entries.remove(&user_sid.trim().to_ascii_lowercase());
    }

    /// Evicts all expired entries at `now` and returns how many were removed.
    pub fn evict_expired(&mut self, now: UtcTime) -> usize {
        let before = self.entries.len();
        let ttl = self.ttl_micros;
        self.entries.retain(|_, v| {
            let age = now.0.saturating_sub(v.refreshed_at.0);
            age >= 0 && age < ttl
        });
        before.saturating_sub(self.entries.len())
    }
}

/// Token and identity attributes of the running process evaluated against [`TrustedPrincipal`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalEvalInput<'a> {
    /// Canonical user SID from the process token.
    pub user_sid: &'a str,
    /// Enabled group SIDs present in the process token (domain and built-in groups).
    pub token_group_sids: &'a [String],
    /// Whether the process token is elevated (UAC full token).
    pub elevated: bool,
    /// Whether the process runs at High or System integrity level.
    pub high_or_system_integrity: bool,
}

/// Reason why a [`TrustedPrincipal`] evaluation did not grant the requested capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrincipalDenyReason {
    /// No configured trusted principal matched the user or their groups.
    NotMatched,
    /// A matching grant exists, but `require_elevated` was not met.
    ElevationRequired,
    /// A matching grant existed, but had expired at `now`.
    Expired,
    /// A matching grant existed, but did not include the requested [`PrincipalGrant`].
    GrantNotHeld,
    /// A matching grant had been explicitly revoked.
    Revoked,
}

/// Outcome of evaluating [`TrustedPrincipal`] rules for a process token (#118).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalEvalOutcome {
    /// Whether the requested capability was granted.
    pub allowed: bool,
    /// Identifier of the granting [`TrustedPrincipal`], if allowed.
    pub matched_grant_id: Option<String>,
    /// Failure reason when `allowed == false`.
    pub deny_reason: Option<PrincipalDenyReason>,
}

/// Evaluates `rules` for `input` and `requested_grant` using both token group SIDs
/// and non-expired entries in `local_cache` (#118).
#[must_use]
pub fn evaluate_trusted_principal(
    rules: &[TrustedPrincipal],
    input: &PrincipalEvalInput<'_>,
    requested_grant: PrincipalGrant,
    local_cache: &LocalGroupCache,
    revoked_ids: &BTreeSet<String>,
    now: UtcTime,
) -> PrincipalEvalOutcome {
    let now_secs = now.0 / 1_000_000;
    let cached_local = local_cache.groups_for(input.user_sid, now).unwrap_or(&[]);
    let mut best_deny = PrincipalDenyReason::NotMatched;

    for rule in rules {
        if !principal_matches(&rule.principal, input, cached_local) {
            continue;
        }
        if revoked_ids.contains(&rule.id) {
            best_deny = PrincipalDenyReason::Revoked;
            continue;
        }
        if rule.expires_at_unix_secs.is_some_and(|exp| now_secs >= exp) {
            best_deny = PrincipalDenyReason::Expired;
            continue;
        }
        if !rule.grants.contains(&requested_grant) {
            best_deny = PrincipalDenyReason::GrantNotHeld;
            continue;
        }
        if rule.require_elevated && !(input.elevated && input.high_or_system_integrity) {
            best_deny = PrincipalDenyReason::ElevationRequired;
            continue;
        }
        return PrincipalEvalOutcome {
            allowed: true,
            matched_grant_id: Some(rule.id.clone()),
            deny_reason: None,
        };
    }

    PrincipalEvalOutcome {
        allowed: false,
        matched_grant_id: None,
        deny_reason: Some(best_deny),
    }
}

fn principal_matches(
    rule_principal: &str,
    input: &PrincipalEvalInput<'_>,
    cached_local_groups: &[String],
) -> bool {
    let trimmed = rule_principal.trim();
    if let Some(group) = trimmed
        .strip_prefix("LOCALGROUP\\")
        .or_else(|| trimmed.strip_prefix("localgroup\\"))
    {
        return cached_local_groups
            .iter()
            .any(|g| g.trim().eq_ignore_ascii_case(group.trim()));
    }
    if input.user_sid.trim().eq_ignore_ascii_case(trimmed) {
        return true;
    }
    input
        .token_group_sids
        .iter()
        .any(|sid| sid.trim().eq_ignore_ascii_case(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant_sid(id: &str, principal: &str, require_elevated: bool, exp: i64) -> TrustedPrincipal {
        TrustedPrincipal {
            id: id.to_owned(),
            principal: principal.to_owned(),
            display_name: "Breakglass".to_owned(),
            grants: vec![PrincipalGrant::InstallTrust],
            require_elevated,
            revoke_terminates: false,
            revoke_untags: false,
            expires_at_unix_secs: Some(exp),
            register: None,
        }
    }

    #[test]
    fn requires_elevation_and_resolves_local_group_cache_with_ttl() {
        let now = UtcTime(1_000_000_000); // 1000s
        let mut cache = LocalGroupCache::new(900); // 15 min
        cache.update("S-1-5-21-1-2-3-1001", vec!["DeployAdmins".to_owned()], now);

        let rules = vec![grant_sid(
            "tp-local",
            r"LOCALGROUP\DeployAdmins",
            true,
            5000,
        )];
        let revoked = BTreeSet::new();

        // Elevated + high integrity -> Allowed
        let elevated_input = PrincipalEvalInput {
            user_sid: "S-1-5-21-1-2-3-1001",
            token_group_sids: &[],
            elevated: true,
            high_or_system_integrity: true,
        };
        let res = evaluate_trusted_principal(
            &rules,
            &elevated_input,
            PrincipalGrant::InstallTrust,
            &cache,
            &revoked,
            UtcTime(1_100_000_000),
        );
        assert!(res.allowed);
        assert_eq!(res.matched_grant_id.as_deref(), Some("tp-local"));

        // Unelevated admin -> denied with ElevationRequired!
        let unelevated_input = PrincipalEvalInput {
            elevated: false,
            ..elevated_input
        };
        let res_un = evaluate_trusted_principal(
            &rules,
            &unelevated_input,
            PrincipalGrant::InstallTrust,
            &cache,
            &revoked,
            UtcTime(1_100_000_000),
        );
        assert!(!res_un.allowed);
        assert_eq!(
            res_un.deny_reason,
            Some(PrincipalDenyReason::ElevationRequired)
        );

        // After TTL expires (> 900s) -> cached local group is no longer returned -> NotMatched!
        let expired_ttl = evaluate_trusted_principal(
            &rules,
            &elevated_input,
            PrincipalGrant::InstallTrust,
            &cache,
            &revoked,
            UtcTime(2_000_000_000),
        );
        assert!(!expired_ttl.allowed);
        assert_eq!(
            expired_ttl.deny_reason,
            Some(PrincipalDenyReason::NotMatched)
        );
        assert_eq!(cache.evict_expired(UtcTime(2_000_000_000)), 1);
    }
}
