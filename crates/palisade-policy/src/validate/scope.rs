//! Validation of scopes (#38).

use std::collections::{BTreeMap, BTreeSet};

use super::{ErrorCode, Validator};
use crate::context::{normalize_object_id, normalize_sid};
use crate::hierarchy::limits::MAX_CONTRIBUTING_POLICIES;
use crate::model::limits::MAX_NAME_CHARS;
use crate::model::{ActionKind, PolicyDocument, RuleSetId};
use crate::scope::limits::{
    MAX_ASSIGNMENT_SCOPES, MAX_DATE_RANGES, MAX_EFFECTIVE_ASSIGNMENT_SCOPES, MAX_GRACE_SECS,
    MAX_LOCATION_PROFILES, MAX_PROFILE_REFS, MAX_SCOPE_ENTRIES, MAX_WINDOWS,
};
use crate::scope::text::{self, IpRange, Wildcard};
use crate::scope::{
    ClientFilter, CloudObject, DateRange, DeviceRef, NetworkRef, OnWindowClose, PrincipalRef,
    RefList, Schedule, Scope,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Covered {
    pub(super) permits: bool,
    pub(super) restricts: bool,
    pub(super) only_allows: bool,
}

impl Covered {
    pub(super) const fn of(kind: ActionKind) -> Self {
        Self {
            permits: kind.needs_identity(),
            restricts: matches!(kind, ActionKind::Deny),
            only_allows: kind.permits(),
        }
    }

    pub(super) fn of_all(kinds: impl IntoIterator<Item = ActionKind>) -> Self {
        let (mut out, mut any) = (
            Self {
                permits: false,
                restricts: false,
                only_allows: true,
            },
            false,
        );
        for k in kinds {
            any = true;
            let c = Self::of(k);
            out.permits |= c.permits;
            out.restricts |= c.restricts;
            out.only_allows &= c.only_allows;
        }
        if !any {
            out.permits = true;
        }
        out
    }
}

impl Validator {
    fn check_max<T: Ord + core::fmt::Display>(
        &mut self,
        code: ErrorCode,
        path: &str,
        value: T,
        max: T,
        noun: &str,
    ) {
        if value > max {
            self.push(
                code,
                path,
                format!("{value} {noun}; at most {max} are allowed"),
            );
        }
    }

    fn check_nonempty_max(&mut self, path: &str, len: usize, max: usize, noun: &str) {
        if len == 0 || len > max {
            self.push(
                ErrorCode::InvalidScope,
                path,
                format!("{len} {noun}; from 1 to {max} are allowed"),
            );
        }
    }

    pub(super) fn policy_scopes(&mut self, doc: &PolicyDocument) -> BTreeSet<String> {
        let policy = &doc.policy;
        let sets: BTreeMap<RuleSetId, &crate::model::RuleSet> =
            doc.rule_sets.iter().map(|s| (s.id, s)).collect();
        let referenced: BTreeSet<RuleSetId> = policy.rule_sets.iter().copied().collect();
        let profiles = self.location_profiles(doc);

        let kinds_of = |ids: &mut dyn Iterator<Item = &RuleSetId>| -> Vec<ActionKind> {
            ids.filter_map(|id| sets.get(id))
                .flat_map(|s| s.rules.iter())
                .map(|r| r.action.kind())
                .collect()
        };
        let unknown_permits = policy.unknown.permits();
        if let Some(scope) = &policy.scope {
            let mut kinds = kinds_of(&mut policy.rule_sets.iter());
            if unknown_permits {
                kinds.push(ActionKind::Allow);
            }
            self.scope("/policy/scope", scope, Covered::of_all(kinds), &profiles);
        }

        let unknown_scopes = &policy.unknown.scopes;
        self.check_max(
            ErrorCode::InvalidScope,
            "/policy/unknown/scopes",
            unknown_scopes.len(),
            MAX_SCOPE_ENTRIES,
            "scopes",
        );
        let covered = Covered {
            permits: unknown_permits,
            restricts: false,
            only_allows: false,
        };
        for (i, scope) in unknown_scopes.iter().enumerate() {
            self.scope(
                &format!("/policy/unknown/scopes/{i}"),
                scope,
                covered,
                &profiles,
            );
        }

        let limits = &policy.unknown.scope_limits;
        if self.compile_values && !limits.is_empty() {
            self.push(
                ErrorCode::InvalidScope,
                "/policy/unknown/scope_limits",
                "`scope_limits` is written by the hierarchy for an effective policy; limit a policy with `policy.scope` and `unknown.scopes`",
            );
        }
        if limits.len() > MAX_CONTRIBUTING_POLICIES {
            self.push(
                ErrorCode::InvalidScope,
                "/policy/unknown/scope_limits",
                format!("{} limits; an effective policy has at most one per contributing policy, {MAX_CONTRIBUTING_POLICIES}", limits.len()),
            );
        }
        for (i, l) in limits.iter().enumerate() {
            let base = format!("/policy/unknown/scope_limits/{i}");
            if l.all_of.len() > 1 {
                self.push(
                    ErrorCode::InvalidScope,
                    &format!("{base}/all_of"),
                    format!(
                        "{} scopes; a limit holds one policy's scope, at most 1",
                        l.all_of.len()
                    ),
                );
            }
            self.check_max(
                ErrorCode::InvalidScope,
                &format!("{base}/any_of"),
                l.any_of.len(),
                MAX_SCOPE_ENTRIES,
                "scopes",
            );
            for (j, scope) in l.all_of.iter().enumerate() {
                self.scope(&format!("{base}/all_of/{j}"), scope, covered, &profiles);
            }
            for (j, scope) in l.any_of.iter().enumerate() {
                self.scope(&format!("{base}/any_of/{j}"), scope, covered, &profiles);
            }
        }

        let mut seen = BTreeSet::new();
        let max_assign = if self.compile_values {
            MAX_ASSIGNMENT_SCOPES
        } else {
            MAX_EFFECTIVE_ASSIGNMENT_SCOPES
        };
        for (i, a) in policy.rule_set_scopes.iter().enumerate() {
            let base = format!("/policy/rule_set_scopes/{i}");
            if !referenced.contains(&a.rule_set) {
                self.push(
                    ErrorCode::UnknownRuleSet,
                    &format!("{base}/rule_set"),
                    format!("rule set {} is not referenced by the policy", a.rule_set),
                );
            }
            if !seen.insert(a.rule_set) {
                self.push(
                    ErrorCode::DuplicateRuleSetRef,
                    &format!("{base}/rule_set"),
                    format!("rule set {} already has an assignment scope; put every scope in one `scopes` list", a.rule_set),
                );
            }
            self.check_nonempty_max(
                &format!("{base}/scopes"),
                a.scopes.len(),
                max_assign,
                "scopes",
            );
            let covered = Covered::of_all(kinds_of(&mut core::iter::once(&a.rule_set)));
            for (j, scope) in a.scopes.iter().enumerate() {
                self.scope(&format!("{base}/scopes/{j}"), scope, covered, &profiles);
            }
        }
        profiles
    }

    fn location_profiles(&mut self, doc: &PolicyDocument) -> BTreeSet<String> {
        let profiles = &doc.policy.location_profiles;
        let mut names = BTreeSet::new();
        self.check_max(
            ErrorCode::InvalidScope,
            "/policy/location_profiles",
            profiles.len(),
            MAX_LOCATION_PROFILES,
            "profiles",
        );
        for (i, p) in profiles.iter().enumerate() {
            let base = format!("/policy/location_profiles/{i}");
            if !is_profile_name(&p.name) {
                self.push(
                    ErrorCode::InvalidScope,
                    &format!("{base}/name"),
                    "a profile name is 1 to 64 ASCII letters, digits, `_`, `.` or `-`",
                );
            } else if !names.insert(text::group_name(&p.name)) {
                self.push(
                    ErrorCode::DuplicateId,
                    &format!("{base}/name"),
                    format!("location profile `{}` is defined more than once", p.name),
                );
            }
            self.check_nonempty_max(
                &format!("{base}/all"),
                p.all.len(),
                MAX_PROFILE_REFS,
                "tests",
            );
            for (j, r) in p.all.iter().enumerate() {
                let path = format!("{base}/all/{j}");
                if matches!(r, NetworkRef::LocationProfile(_)) {
                    self.push(
                        ErrorCode::InvalidScope,
                        &path,
                        "a location profile cannot test another profile",
                    );
                } else {
                    self.network_ref(&path, r, &BTreeSet::new());
                }
            }
        }
        names
    }

    pub(super) fn scope(
        &mut self,
        base: &str,
        scope: &Scope,
        covered: Covered,
        profiles: &BTreeSet<String>,
    ) {
        if let Some(p) = &scope.principals {
            let path = format!("{base}/principals");
            self.list_len(&path, p);
            for (list, include) in [("include", true), ("exclude", false)] {
                let entries = if include { &p.include } else { &p.exclude };
                let positive = include != scope.negate;
                for (i, r) in entries.iter().enumerate() {
                    let at = format!("{path}/{list}/{i}");
                    self.principal_ref(&at, r);
                    if let PrincipalRef::UserPattern(_) = r
                        && ((covered.permits && positive) || (covered.restricts && !positive))
                    {
                        self.push(
                            ErrorCode::UserPatternNotAllowed,
                            &at,
                            "account names can be spoofed, so `user_pattern` may only exclude principals from a rule that lets an object run, and only add principals to a deny; use a SID or a group for this position",
                        );
                    }
                }
            }
        }
        if let Some(d) = &scope.devices {
            let path = format!("{base}/devices");
            self.list_len(&path, d);
            for (list, entries) in [("include", &d.include), ("exclude", &d.exclude)] {
                for (i, r) in entries.iter().enumerate() {
                    self.device_ref(&format!("{path}/{list}/{i}"), r);
                }
            }
        }
        if let Some(n) = &scope.network {
            let path = format!("{base}/network");
            self.list_len(&path, n);
            for (list, entries) in [("include", &n.include), ("exclude", &n.exclude)] {
                for (i, r) in entries.iter().enumerate() {
                    self.network_ref(&format!("{path}/{list}/{i}"), r, profiles);
                }
            }
        }
        if let Some(s) = &scope.sessions {
            let path = format!("{base}/sessions");
            let mut seen = BTreeSet::new();
            for (i, t) in s.types.iter().enumerate() {
                if !seen.insert(t.as_str()) {
                    self.push(
                        ErrorCode::InvalidScope,
                        &format!("{path}/types/{i}"),
                        format!("session type `{}` is listed more than once", t.as_str()),
                    );
                }
            }
            if let Some(c) = &s.client {
                self.client(&format!("{path}/client"), c);
            }
        }
        if scope.schedule.is_some() && scope.schedule_set.is_some() {
            self.push(
                ErrorCode::InvalidScope,
                &format!("{base}/schedule_set"),
                "set `schedule` or `schedule_set`, not both",
            );
        }
        if let Some(s) = &scope.schedule {
            self.schedule(&format!("{base}/schedule"), s, covered);
            if s.on_window_close != OnWindowClose::None
                && (scope.negate || scope.combine == crate::scope::Combine::Any)
            {
                self.push(
                    ErrorCode::InvalidSchedule,
                    &format!("{base}/schedule/on_window_close"),
                    "`on_window_close` needs `combine: all` and no `negate`, so that the rule stops applying when the schedule closes",
                );
            }
        }
        if scope.max_instances_per_session > 0 && !covered.only_allows {
            self.push(
                ErrorCode::InvalidScope,
                &format!("{base}/max_instances_per_session"),
                "an instance limit only applies to rules that allow (`allow`, `allow_contained`, `allow_elevated`)",
            );
        }
        if scope.negate && !scope.has_dimension() {
            self.push(
                ErrorCode::InvalidScope,
                &format!("{base}/negate"),
                "a negated scope with no dimension never matches; remove `negate` or the rule",
            );
        }
    }

    fn list_len<T>(&mut self, path: &str, list: &RefList<T>) {
        for (name, len) in [
            ("include", list.include.len()),
            ("exclude", list.exclude.len()),
        ] {
            if len > MAX_SCOPE_ENTRIES {
                self.push(
                    ErrorCode::InvalidScope,
                    &format!("{path}/{name}"),
                    format!("{len} entries; at most {MAX_SCOPE_ENTRIES} are allowed, so use a library set (#37) for larger lists"),
                );
            }
        }
    }

    fn scope_value(&mut self, path: &str, result: Result<(), String>) {
        if let Err(problem) = result {
            self.push(ErrorCode::InvalidScope, path, problem);
        }
    }

    fn principal_ref(&mut self, path: &str, r: &PrincipalRef) {
        let sid = |s: &str, what: &str| {
            normalize_sid(s)
                .map(|_| ())
                .ok_or_else(|| format!("`{s}` is not a {what} SID"))
        };
        let result = match r {
            PrincipalRef::Sid(s) => sid(s, "user or group"),
            PrincipalRef::WellKnown(_) | PrincipalRef::PrincipalSet(_) => Ok(()),
            PrincipalRef::LocalGroup(name) => text::plain(name),
            PrincipalRef::DirectoryGroup(g) => sid(&g.sid, "group").and_then(|()| match &g.name {
                Some(n) if n.chars().count() > MAX_NAME_CHARS => Err(format!(
                    "{} characters; at most {MAX_NAME_CHARS} are allowed",
                    n.chars().count()
                )),
                Some(n) => text::plain(n),
                None => Ok(()),
            }),
            PrincipalRef::CloudGroup(c) => cloud(c),
            PrincipalRef::UserPattern(p) => user_pattern(p),
        };
        self.scope_value(path, result);
    }

    fn device_ref(&mut self, path: &str, r: &DeviceRef) {
        let result = match r {
            DeviceRef::DeviceId(_) | DeviceRef::DeviceSet(_) => Ok(()),
            DeviceRef::HostnamePattern(p) => Wildcard::new(p, false).map(|_| ()),
            DeviceRef::DirectoryComputerGroup(s) => normalize_sid(s)
                .map(|_| ())
                .ok_or_else(|| format!("`{s}` is not a group SID")),
            DeviceRef::CloudDeviceGroup(c) => cloud(c),
            DeviceRef::Ou(ou) => text::plain(&ou.dn).and_then(|()| {
                text::dn(&ou.dn).map(|_| ()).ok_or_else(|| {
                    format!(
                        "`{}` is not a distinguished name such as `OU=Finance,DC=corp,DC=example`",
                        ou.dn
                    )
                })
            }),
            DeviceRef::Tag(t) => text::plain(t),
        };
        self.scope_value(path, result);
    }

    fn network_ref(&mut self, path: &str, r: &NetworkRef, profiles: &BTreeSet<String>) {
        let result = match r {
            NetworkRef::Cidr(s) => IpRange::cidr(s).map(|_| ()),
            NetworkRef::Range(s) => IpRange::range(s).map(|_| ()),
            NetworkRef::DnsSuffix(s) => text::dns_suffix(s).map(|_| ()),
            NetworkRef::GatewayMac(s) => text::mac(s).map(|_| ()),
            NetworkRef::ServerReachable(_) | NetworkRef::NetworkSet(_) => Ok(()),
            NetworkRef::LocationProfile(name) if profiles.contains(&text::group_name(name)) => {
                Ok(())
            }
            NetworkRef::LocationProfile(name) => Err(format!(
                "location profile `{name}` is not defined in `policy.location_profiles`"
            )),
        };
        self.scope_value(path, result);
    }

    fn client(&mut self, path: &str, c: &ClientFilter) {
        for (name, len) in [
            ("hostname", c.hostname.len()),
            ("ip", c.ip.len()),
            ("device_sets", c.device_sets.len()),
        ] {
            self.check_max(
                ErrorCode::InvalidScope,
                &format!("{path}/{name}"),
                len,
                MAX_SCOPE_ENTRIES,
                "entries",
            );
        }
        for (i, p) in c.hostname.iter().enumerate() {
            self.scope_value(
                &format!("{path}/hostname/{i}"),
                Wildcard::new(p, false).map(|_| ()),
            );
        }
        for (i, s) in c.ip.iter().enumerate() {
            self.scope_value(
                &format!("{path}/ip/{i}"),
                IpRange::block_or_range(s).map(|_| ()),
            );
        }
    }

    fn schedule(&mut self, path: &str, s: &Schedule, covered: Covered) {
        self.check_max(
            ErrorCode::InvalidSchedule,
            &format!("{path}/windows"),
            s.windows.len(),
            MAX_WINDOWS,
            "windows",
        );
        for (i, w) in s.windows.iter().enumerate() {
            let at = format!("{path}/windows/{i}");
            let mut days = BTreeSet::new();
            if w.days.is_empty() || w.days.iter().any(|d| !days.insert(*d)) {
                self.push(
                    ErrorCode::InvalidSchedule,
                    &format!("{at}/days"),
                    "a window needs at least one day, each listed once",
                );
            }
            if w.start.minutes() >= 1440 {
                self.push(
                    ErrorCode::InvalidSchedule,
                    &format!("{at}/start"),
                    "a window starts from 00:00 to 23:59",
                );
            }
            let shape_ok =
                !w.days.is_empty() && days.len() == w.days.len() && w.start.minutes() < 1440;
            if shape_ok && w.minutes().is_none() {
                self.push(
                    ErrorCode::InvalidSchedule,
                    &at,
                    "a window needs exactly one of `end` and `duration_mins`, and lasts from 1 minute to 7 days",
                );
            }
        }
        for (name, ranges) in [("dates", &s.dates), ("except_dates", &s.except_dates)] {
            self.date_ranges(&format!("{path}/{name}"), ranges);
        }
        if s.on_window_close != OnWindowClose::None && !covered.only_allows {
            self.push(
                ErrorCode::InvalidSchedule,
                &format!("{path}/on_window_close"),
                "`on_window_close` only applies to rules that allow (`allow`, `allow_contained`, `allow_elevated`)",
            );
        }
        if let Some(g) = s.grace_secs {
            if s.on_window_close != OnWindowClose::WarnThenTerminate {
                self.push(
                    ErrorCode::InvalidSchedule,
                    &format!("{path}/grace_secs"),
                    "`grace_secs` only applies with `on_window_close: warn_then_terminate`",
                );
            } else {
                self.check_max(
                    ErrorCode::InvalidSchedule,
                    &format!("{path}/grace_secs"),
                    g,
                    MAX_GRACE_SECS,
                    "seconds",
                );
            }
        }
    }

    fn date_ranges(&mut self, path: &str, ranges: &[DateRange]) {
        self.check_max(
            ErrorCode::InvalidSchedule,
            path,
            ranges.len(),
            MAX_DATE_RANGES,
            "date ranges",
        );
        for (i, r) in ranges.iter().enumerate() {
            if r.last() < r.from {
                self.push(
                    ErrorCode::InvalidSchedule,
                    &format!("{path}/{i}/to"),
                    format!(
                        "the range ends ({}) before it starts ({})",
                        r.last(),
                        r.from
                    ),
                );
            }
        }
    }
}

fn cloud(c: &CloudObject) -> Result<(), String> {
    for v in [&c.tenant_id, &c.object_id] {
        if normalize_object_id(v).is_none() {
            return Err(format!("`{v}` is not a GUID"));
        }
    }
    Ok(())
}

fn user_pattern(p: &str) -> Result<(), String> {
    Wildcard::new(p, false)?;
    match p.split_once('\\') {
        Some((domain, user)) if !domain.is_empty() && !user.is_empty() && !user.contains('\\') => {
            Ok(())
        }
        _ => Err(format!(
            "`{p}` is not a `DOMAIN\\user` pattern such as `*\\svc_*`"
        )),
    }
}

fn is_profile_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests;
