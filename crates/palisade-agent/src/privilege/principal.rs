//! Which members are preserved: the policy's `preserve` list with its host
//! filters and review dates, and the safeguards the policy cannot turn off.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use palisade_policy::model::privilege::{AdminRemovalSettings, PreservedPrincipal};
use palisade_policy::native::simulate::wildcard_match_ci;

use super::{
    AccountKind, BUILTIN_ADMIN_RID, DOMAIN_ADMINS_RID, EPHEMERAL_ACCOUNT_PREFIX, Member, domain_of,
    rid,
};

/// Why a member stays.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreserveReason {
    /// The built-in Administrator account (RID 500). Hard-coded.
    BuiltinAdmin,
    /// `SYSTEM` or another well-known OS principal. Hard-coded.
    WellKnown,
    /// The device's break-glass account. Hard-coded once configured.
    BreakGlass,
    /// A Palisade ephemeral elevation account (#158). Hard-coded.
    Ephemeral,
    /// The domain's `Domain Admins` group (`preserve_domain_admins`).
    DomainAdmins,
    /// Entry `index` of `preserve`.
    Policy(usize),
}

impl PreserveReason {
    /// A short stable label for reports.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::BuiltinAdmin => "builtin_admin".into(),
            Self::WellKnown => "well_known".into(),
            Self::BreakGlass => "break_glass".into(),
            Self::Ephemeral => "ephemeral".into(),
            Self::DomainAdmins => "domain_admins".into(),
            Self::Policy(i) => format!("preserve/{i}"),
        }
    }

    /// Whether this principal can recover the device (sign in and
    /// administer it): everything but well-known OS principals and the
    /// short-lived ephemeral accounts.
    #[must_use]
    pub const fn is_recovery(&self) -> bool {
        !matches!(self, Self::WellKnown | Self::Ephemeral)
    }
}

/// The preservation rules for one device at one time.
#[derive(Debug)]
pub struct Preserver<'a> {
    settings: &'a AdminRemovalSettings,
    machine_domain: Option<String>,
    joined_domain: Option<String>,
    host: String,
    today: i64,
    active_ephemeral_accounts: BTreeSet<String>,
}

/// One preserved principal whose review date has passed (ISM-1647).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiredReview {
    /// Index in `preserve`.
    pub index: usize,
    /// The principal pattern.
    pub principal: String,
    /// Whether it is no longer preserved (`auto_remove_on_expiry`).
    pub removed: bool,
}

impl<'a> Preserver<'a> {
    /// Rules for a device whose account domain is `machine_domain`, joined
    /// to `joined_domain`, named `host`, on UTC day `today` (days since
    /// 1970-01-01).
    #[must_use]
    pub fn new(
        settings: &'a AdminRemovalSettings,
        machine_domain: Option<String>,
        joined_domain: Option<String>,
        host: impl Into<String>,
        today: i64,
    ) -> Self {
        Self {
            settings,
            machine_domain,
            joined_domain,
            host: host.into(),
            today,
            active_ephemeral_accounts: BTreeSet::new(),
        }
    }

    /// Registers the exact local ephemeral account names currently provisioned
    /// by Palisade (empty by default when ephemeral-admin mode is disabled).
    ///
    /// Only bare local account names starting with [`EPHEMERAL_ACCOUNT_PREFIX`]
    /// are accepted; qualified `DOMAIN\name` strings are ignored.
    #[must_use]
    pub fn with_active_ephemeral_accounts<I, S>(mut self, accounts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.active_ephemeral_accounts = normalize_ephemeral_account_names(accounts);
        self
    }

    /// Whether `sid` belongs to this computer's local account domain.
    /// Fails closed (`false`) when the machine domain SID is unknown.
    #[must_use]
    pub fn is_machine_local_sid(&self, sid: &str) -> bool {
        let Some(machine) = &self.machine_domain else {
            return false;
        };
        rid(sid).is_some()
            && sid
                .get(..9)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("s-1-5-21-"))
            && domain_of(sid).is_some_and(|d| d.eq_ignore_ascii_case(machine))
    }

    /// Whether `(sid, name)` is a machine-local account in the exact set of
    /// active ephemeral accounts currently registered on this [`Preserver`].
    #[must_use]
    pub fn is_active_ephemeral(&self, sid: &str, name: Option<&str>) -> bool {
        self.is_active_ephemeral_in(sid, name, &self.active_ephemeral_accounts)
    }

    /// Whether `(sid, name)` is a machine-local account in `active_accounts`
    /// (normalized lowercase bare `palisade-elev-*` names).
    #[must_use]
    pub fn is_active_ephemeral_in(
        &self,
        sid: &str,
        name: Option<&str>,
        active_accounts: &BTreeSet<String>,
    ) -> bool {
        if active_accounts.is_empty() || !self.is_machine_local_sid(sid) {
            return false;
        }
        let Some(raw_name) = name else {
            return false;
        };
        let bare = match raw_name.rsplit_once('\\') {
            Some((dom, bare)) => {
                if !self.host.is_empty() && !dom.eq_ignore_ascii_case(&self.host) {
                    return false;
                }
                bare
            }
            None => raw_name,
        };
        let lower = bare.to_ascii_lowercase();
        lower.starts_with(EPHEMERAL_ACCOUNT_PREFIX) && active_accounts.contains(&lower)
    }

    /// Why `member` stays, or `None` if the policy lets it go.
    #[must_use]
    pub fn reason(&self, member: &Member) -> Option<PreserveReason> {
        if self.is_builtin_admin(&member.sid) {
            return Some(PreserveReason::BuiltinAdmin);
        }
        if member.kind == AccountKind::WellKnown || is_os_principal(&member.sid) {
            return Some(PreserveReason::WellKnown);
        }
        if let Some(bg) = &self.settings.break_glass_account
            && matches_principal(bg, member)
        {
            return Some(PreserveReason::BreakGlass);
        }
        if member.kind == AccountKind::User
            && self.is_active_ephemeral(&member.sid, member.name.as_deref())
        {
            return Some(PreserveReason::Ephemeral);
        }
        if self.settings.preserve_domain_admins && self.is_domain_admins(&member.sid) {
            return Some(PreserveReason::DomainAdmins);
        }
        self.settings
            .preserve
            .iter()
            .enumerate()
            .find(|(_, p)| self.applies(p) && matches_principal(&p.principal, member))
            .map(|(i, _)| PreserveReason::Policy(i))
    }

    /// Whether `sid` is this computer's built-in Administrator.
    #[must_use]
    pub fn is_builtin_admin(&self, sid: &str) -> bool {
        rid(sid) == Some(BUILTIN_ADMIN_RID)
            && match &self.machine_domain {
                Some(d) => domain_of(sid).is_some_and(|s| s.eq_ignore_ascii_case(d)),
                // Unknown machine domain: any local-looking RID 500 is kept,
                // which errs on the safe side.
                None => sid.starts_with("S-1-5-21-"),
            }
    }

    fn is_domain_admins(&self, sid: &str) -> bool {
        rid(sid) == Some(DOMAIN_ADMINS_RID)
            && sid.starts_with("S-1-5-21-")
            && self
                .machine_domain
                .as_deref()
                .is_none_or(|m| domain_of(sid).is_some_and(|d| !d.eq_ignore_ascii_case(m)))
            && self
                .joined_domain
                .as_deref()
                .is_none_or(|j| domain_of(sid).is_some_and(|d| d.eq_ignore_ascii_case(j)))
    }

    /// Whether entry `p` applies on this device today.
    fn applies(&self, p: &PreservedPrincipal) -> bool {
        let host_ok =
            p.hosts.is_empty() || p.hosts.iter().any(|h| wildcard_match_ci(h, &self.host));
        host_ok && !(p.auto_remove_on_expiry && self.expired(p))
    }

    fn expired(&self, p: &PreservedPrincipal) -> bool {
        p.preserve_review_by.is_some_and(|d| d.0 < self.today)
    }

    /// The preserved principals whose review date has passed.
    #[must_use]
    pub fn expired_reviews(&self) -> Vec<ExpiredReview> {
        self.settings
            .preserve
            .iter()
            .enumerate()
            .filter(|(_, p)| self.expired(p))
            .map(|(index, p)| ExpiredReview {
                index,
                principal: p.principal.clone(),
                removed: p.auto_remove_on_expiry,
            })
            .collect()
    }
}

/// Well-known OS principals that live in privileged groups by design:
/// `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, and the service and
/// virtual-account authorities.
fn is_os_principal(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || sid.starts_with("S-1-5-80-")
        || sid.starts_with("S-1-5-83-")
        || sid.starts_with("S-1-5-32-")
}

/// Normalizes bare local ephemeral account names starting with
/// [`EPHEMERAL_ACCOUNT_PREFIX`] to lowercase, rejecting qualified
/// `DOMAIN\name` entries and empty suffixes.
#[must_use]
pub(super) fn normalize_ephemeral_account_names<I, S>(accounts: I) -> BTreeSet<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    accounts
        .into_iter()
        .filter_map(|s| {
            let raw = s.as_ref().trim();
            if raw.contains('\\') {
                return None;
            }
            let lower = raw.to_ascii_lowercase();
            (lower.starts_with(EPHEMERAL_ACCOUNT_PREFIX)
                && lower.len() > EPHEMERAL_ACCOUNT_PREFIX.len())
            .then_some(lower)
        })
        .collect()
}

fn bare_name(qualified: &str) -> &str {
    qualified.rsplit_once('\\').map_or(qualified, |(_, n)| n)
}

/// Whether the policy pattern `pattern` names `member`: a SID matches its
/// SID exactly, a name without a domain matches the bare name, and anything
/// else is a case-insensitive wildcard over the qualified name.
#[must_use]
pub fn matches_principal(pattern: &str, member: &Member) -> bool {
    if pattern.len() > 2 && pattern[..2].eq_ignore_ascii_case("s-") {
        return palisade_policy::context::normalize_sid(pattern)
            .is_some_and(|p| p.eq_ignore_ascii_case(&member.sid));
    }
    let Some(name) = &member.name else {
        return false;
    };
    if pattern.contains('\\') {
        wildcard_match_ci(pattern, name)
    } else {
        wildcard_match_ci(pattern, bare_name(name))
    }
}
