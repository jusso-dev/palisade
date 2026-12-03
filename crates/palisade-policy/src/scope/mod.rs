//! Rule scoping: who, where, and when a rule applies (#38).
//!
//! Scopes attach at policy, rule-set assignment ([`RuleSetScope`]), and rule levels, intersecting
//! down the chain under Kleene three-valued logic. Ambiguous facts take restrictive readings per
//! action bias.

pub mod facts;
pub mod location;
pub mod model;
pub mod schedule;
pub mod text;

pub(crate) mod compile;

pub(crate) use compile::{Bias, CompiledScope, eval_chain};
pub use facts::{CachedGroups, Gap, Held, LocalGroup, ScopeFacts, Token, TrustedTime};
pub use location::{CompiledProfiles, DEBOUNCE_MS, HEARTBEAT_SECS, LocationTracker};
pub use model::{
    ClientFilter, CloudObject, Combine, Date, DateRange, DeviceRef, DirectoryGroup,
    LocationProfile, NetworkRef, OnWindowClose, OuRef, Pin, PrincipalRef, RefList, RuleSetScope,
    Schedule, Scope, ScopeSubject, SessionFilter, SetRef, TimeOfDay, Weekday, WellKnown, Window,
    limits,
};
pub use schedule::CompiledSchedule;

use serde::Serialize;

use crate::library::{Catalogue, LibraryContent, LibraryKind, Visibility};
use crate::model::{ActionKind, Field, PolicyDocument, RuleSet, TimeZoneBasis};
use crate::ops::Tri;

/// Default `group_cache_max_age_secs` (24 hours).
pub const DEFAULT_GROUP_CACHE_MAX_AGE_SECS: u32 = 86_400;
/// Minimum `group_cache_max_age_secs` (1 hour).
pub const MIN_GROUP_CACHE_MAX_AGE_SECS: u32 = 3_600;
/// Maximum size in bytes of a schedule-set JSON entry.
pub const MAX_SCHEDULE_ENTRY_BYTES: usize = 1 << 20;

/// Library set resolver consulted when compiling scopes and hash-set criteria (#37).
pub trait ScopeLibrary: core::fmt::Debug + Sync {
    /// Returns principal SIDs and cloud object IDs for a principal set.
    fn principal_set(&self, set: &SetRef) -> Option<Vec<String>>;
    /// Returns address blocks, ranges, and DNS suffixes for a network set.
    fn network_set(&self, set: &SetRef) -> Option<Vec<String>>;
    /// Returns the schedule stored in a schedule set.
    fn schedule_set(&self, set: &SetRef) -> Option<Schedule>;
    /// Returns digests of a pinned hash set on `field` (#368), or `None` if unresolved.
    fn hash_set(&self, set: &SetRef, field: Field) -> Option<crate::hashset::Digests> {
        let _ = (set, field);
        None
    }
}

fn push_list_refs<T>(
    list: Option<&RefList<T>>,
    seg: &str,
    leaf: &str,
    kind: LibraryKind,
    extract: impl Fn(&T) -> Option<SetRef>,
    out: &mut Vec<(String, SetRef, LibraryKind)>,
) {
    let Some(l) = list else { return };
    for (side, entries) in [("include", &l.include), ("exclude", &l.exclude)] {
        for (i, r) in entries.iter().enumerate() {
            if let Some(s) = extract(r) {
                out.push((format!("/{seg}/{side}/{i}/{leaf}"), s, kind));
            }
        }
    }
}

fn visit_list_refs<T>(
    list: Option<&mut RefList<T>>,
    mut extract: impl FnMut(&mut T) -> Option<&mut SetRef>,
    f: &mut impl FnMut(&mut SetRef),
) {
    if let Some(l) = list {
        for r in l.include.iter_mut().chain(l.exclude.iter_mut()) {
            if let Some(s) = extract(r) {
                f(s);
            }
        }
    }
}

/// Returns every library set reference in `scope` with its relative JSON Pointer and kind.
#[must_use]
pub fn set_refs(scope: &Scope) -> Vec<(String, SetRef, LibraryKind)> {
    let mut out = Vec::new();
    push_list_refs(
        scope.principals.as_ref(),
        "principals",
        "principal_set",
        LibraryKind::PrincipalSet,
        |r| match r {
            PrincipalRef::PrincipalSet(s) => Some(*s),
            _ => None,
        },
        &mut out,
    );
    push_list_refs(
        scope.devices.as_ref(),
        "devices",
        "device_set",
        LibraryKind::DeviceSet,
        |r| match r {
            DeviceRef::DeviceSet(s) => Some(*s),
            _ => None,
        },
        &mut out,
    );
    push_list_refs(
        scope.network.as_ref(),
        "network",
        "network_set",
        LibraryKind::NetworkSet,
        |r| match r {
            NetworkRef::NetworkSet(s) => Some(*s),
            _ => None,
        },
        &mut out,
    );
    if let Some(c) = scope.sessions.as_ref().and_then(|s| s.client.as_ref()) {
        for (i, &s) in c.device_sets.iter().enumerate() {
            out.push((
                format!("/sessions/client/device_sets/{i}"),
                s,
                LibraryKind::DeviceSet,
            ));
        }
    }
    if let Some(&s) = scope.schedule_set.as_ref() {
        out.push(("/schedule_set".to_owned(), s, LibraryKind::ScheduleSet));
    }
    out
}

/// Calls `f` on every library set reference in `scope`, in [`set_refs`] order.
pub fn for_each_set_ref(scope: &mut Scope, mut f: impl FnMut(&mut SetRef)) {
    visit_list_refs(
        scope.principals.as_mut(),
        |r| match r {
            PrincipalRef::PrincipalSet(s) => Some(s),
            _ => None,
        },
        &mut f,
    );
    visit_list_refs(
        scope.devices.as_mut(),
        |r| match r {
            DeviceRef::DeviceSet(s) => Some(s),
            _ => None,
        },
        &mut f,
    );
    visit_list_refs(
        scope.network.as_mut(),
        |r| match r {
            NetworkRef::NetworkSet(s) => Some(s),
            _ => None,
        },
        &mut f,
    );
    if let Some(c) = scope.sessions.as_mut().and_then(|s| s.client.as_mut()) {
        c.device_sets.iter_mut().for_each(&mut f);
    }
    if let Some(s) = &mut scope.schedule_set {
        f(s);
    }
}

/// Returns every scope in `doc` with its JSON Pointer.
#[must_use]
pub fn document_scopes(doc: &PolicyDocument) -> Vec<(String, &Scope)> {
    let mut out = Vec::new();
    if let Some(s) = &doc.policy.scope {
        out.push(("/policy/scope".to_owned(), s));
    }
    let u = &doc.policy.unknown;
    for (i, s) in u.scopes.iter().enumerate() {
        out.push((format!("/policy/unknown/scopes/{i}"), s));
    }
    for (i, l) in u.scope_limits.iter().enumerate() {
        for (j, s) in l.all_of.iter().enumerate() {
            out.push((format!("/policy/unknown/scope_limits/{i}/all_of/{j}"), s));
        }
        for (j, s) in l.any_of.iter().enumerate() {
            out.push((format!("/policy/unknown/scope_limits/{i}/any_of/{j}"), s));
        }
    }
    for (i, a) in doc.policy.rule_set_scopes.iter().enumerate() {
        for (j, s) in a.scopes.iter().enumerate() {
            out.push((format!("/policy/rule_set_scopes/{i}/scopes/{j}"), s));
        }
    }
    for (i, set) in doc.rule_sets.iter().enumerate() {
        out.extend(
            rule_set_scopes(set)
                .into_iter()
                .map(|(p, s)| (format!("/rule_sets/{i}{p}"), s)),
        );
    }
    out
}

/// Returns every library set reference in `doc`'s scopes and location profiles.
#[must_use]
pub fn document_set_refs(doc: &PolicyDocument) -> Vec<(String, SetRef, LibraryKind)> {
    let mut out: Vec<_> = document_scopes(doc)
        .into_iter()
        .flat_map(|(at, scope)| {
            set_refs(scope)
                .into_iter()
                .map(move |(p, r, k)| (format!("{at}{p}"), r, k))
        })
        .collect();
    for (i, p) in doc.policy.location_profiles.iter().enumerate() {
        for (j, t) in p.all.iter().enumerate() {
            if let NetworkRef::NetworkSet(r) = t {
                out.push((
                    format!("/policy/location_profiles/{i}/all/{j}/network_set"),
                    *r,
                    LibraryKind::NetworkSet,
                ));
            }
        }
    }
    out
}

/// Calls `f` on every library set reference in `doc`, in [`document_set_refs`] order.
pub fn for_each_document_set_ref(doc: &mut PolicyDocument, mut f: impl FnMut(&mut SetRef)) {
    let p = &mut doc.policy;
    let mut scopes: Vec<&mut Scope> = Vec::new();
    scopes.extend(p.scope.as_mut());
    scopes.extend(p.unknown.scopes.iter_mut());
    for l in &mut p.unknown.scope_limits {
        scopes.extend(l.all_of.iter_mut().chain(l.any_of.iter_mut()));
    }
    for a in &mut p.rule_set_scopes {
        scopes.extend(a.scopes.iter_mut());
    }
    for set in &mut doc.rule_sets {
        scopes.extend(set.rules.iter_mut().filter_map(|r| r.scope.as_deref_mut()));
    }
    for scope in scopes {
        for_each_set_ref(scope, &mut f);
    }
    for profile in &mut p.location_profiles {
        for test in &mut profile.all {
            if let NetworkRef::NetworkSet(r) = test {
                f(r);
            }
        }
    }
}

/// Returns every rule scope in `set` with its JSON Pointer relative to the rule set.
#[must_use]
pub fn rule_set_scopes(set: &RuleSet) -> Vec<(String, &Scope)> {
    set.rules
        .iter()
        .enumerate()
        .filter_map(|(i, r)| r.scope.as_deref().map(|s| (format!("/rules/{i}/scope"), s)))
        .collect()
}

/// [`ScopeLibrary`] backed by a [`Catalogue`] seen from one [`Visibility`] (#37).
#[derive(Clone, Copy, Debug)]
pub struct CatalogueLibrary<'c> {
    /// The library catalogue.
    pub catalogue: &'c Catalogue,
    /// Visibility scope for resolving references.
    pub from: Visibility,
}

impl ScopeLibrary for CatalogueLibrary<'_> {
    fn principal_set(&self, set: &SetRef) -> Option<Vec<String>> {
        match &self.catalogue.resolve(set, self.from).ok()?.content {
            LibraryContent::PrincipalSet { principals } => Some(principals.clone()),
            _ => None,
        }
    }

    fn network_set(&self, set: &SetRef) -> Option<Vec<String>> {
        match &self.catalogue.resolve(set, self.from).ok()?.content {
            LibraryContent::NetworkSet { entries } => Some(entries.clone()),
            _ => None,
        }
    }

    fn schedule_set(&self, set: &SetRef) -> Option<Schedule> {
        match &self.catalogue.resolve(set, self.from).ok()?.content {
            LibraryContent::ScheduleSet { entries } if entries.len() == 1 => {
                serde_json::from_str(&entries[0]).ok()
            }
            _ => None,
        }
    }

    fn hash_set(&self, set: &SetRef, field: Field) -> Option<crate::hashset::Digests> {
        if set.pin == crate::library::Pin::Latest {
            return None;
        }
        self.catalogue
            .resolve(set, self.from)
            .ok()?
            .hash_digests(field)
    }
}

/// Returns an error description if `entry` is not a valid IP block, IP range, or DNS suffix.
#[must_use]
pub fn network_entry_problem(entry: &str) -> Option<String> {
    (text::IpRange::block_or_range(entry).is_err() && text::dns_suffix(entry).is_err())
        .then(|| format!("`{entry}` is not an address block, an address range or a DNS suffix"))
}

/// Returns an error description if `entry` is not a valid schedule-set JSON entry.
#[must_use]
pub fn schedule_entry_problem(entry: &str) -> Option<String> {
    if entry.len() > MAX_SCHEDULE_ENTRY_BYTES {
        return Some(format!(
            "{} bytes; a schedule entry is at most {MAX_SCHEDULE_ENTRY_BYTES}",
            entry.len()
        ));
    }
    let schedule: Schedule = match serde_json::from_str(entry) {
        Ok(s) => s,
        Err(e) => return Some(format!("not a schedule: {e}")),
    };
    if schedule.on_window_close != OnWindowClose::None || schedule.grace_secs.is_some() {
        return Some("a schedule set cannot set `on_window_close` or `grace_secs`; set them on an inline schedule".to_owned());
    }
    (!CompiledSchedule::compile(&schedule, TimeZoneBasis::Utc).is_valid()).then(|| {
        "the schedule is not well formed: check its windows (days, start, and one of `end` or `duration_mins`), its date ranges and its limits".to_owned()
    })
}

/// A [`ScopeLibrary`] that resolves no sets.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoLibrary;

impl ScopeLibrary for NoLibrary {
    fn principal_set(&self, _: &SetRef) -> Option<Vec<String>> {
        None
    }
    fn network_set(&self, _: &SetRef) -> Option<Vec<String>> {
        None
    }
    fn schedule_set(&self, _: &SetRef) -> Option<Schedule> {
        None
    }
}

/// Diagnostic note recorded during scope evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ScopeNote {
    /// A required scope fact was not collected.
    FactMissing = 0,
    /// A scope fact was malformed.
    FactMalformed = 1,
    /// Cached group membership was stale, future-dated, or read with an untrusted clock.
    ScopeStale = 2,
    /// Trusted time or schedule time zone was unavailable; restrictive reading used.
    ClockUntrusted = 3,
    /// A deny-only group in a filtered token was read restrictively.
    DenyOnlyGroup = 4,
    /// A library set reference could not be resolved.
    SetUnresolved = 5,
    /// A `user_local` schedule fell back to the device time zone.
    TimezoneFallback = 6,
    /// An allow's per-session instance limit blocked or could not be verified.
    InstanceLimit = 7,
}

impl ScopeNote {
    /// Every [`ScopeNote`] variant in code order.
    pub const ALL: [Self; 8] = [
        Self::FactMissing,
        Self::FactMalformed,
        Self::ScopeStale,
        Self::ClockUntrusted,
        Self::DenyOnlyGroup,
        Self::SetUnresolved,
        Self::TimezoneFallback,
        Self::InstanceLimit,
    ];

    /// Stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FactMissing => "fact_missing",
            Self::FactMalformed => "fact_malformed",
            Self::ScopeStale => "scope_stale",
            Self::ClockUntrusted => "clock_untrusted",
            Self::DenyOnlyGroup => "deny_only_group",
            Self::SetUnresolved => "set_unresolved",
            Self::TimezoneFallback => "timezone_fallback",
            Self::InstanceLimit => "instance_limit",
        }
    }
}

/// Compact bitset of [`ScopeNote`] values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScopeNotes(u16);

impl ScopeNotes {
    /// Inserts `note` into the set.
    pub fn insert(&mut self, note: ScopeNote) {
        self.0 |= 1 << (note as u8);
    }
    /// Unions `other` into the set.
    pub fn extend(&mut self, other: Self) {
        self.0 |= other.0;
    }
    /// Returns whether `note` is present.
    #[must_use]
    pub const fn contains(self, note: ScopeNote) -> bool {
        self.0 & (1 << (note as u8)) != 0
    }
    /// Returns whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// Iterates over present notes in code order.
    pub fn iter(self) -> impl Iterator<Item = ScopeNote> {
        ScopeNote::ALL
            .into_iter()
            .filter(move |n| self.contains(*n))
    }
}

/// Level at which a scope is attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeLevel {
    /// Policy-level `scope`.
    Policy,
    /// Rule-set assignment scope (`rule_set_scopes`).
    RuleSet,
    /// Rule-level `scope`.
    Rule,
}

/// Dimension of a [`Scope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    /// `principals` dimension.
    Principals,
    /// `devices` dimension.
    Devices,
    /// `network` dimension.
    Network,
    /// `sessions` dimension.
    Sessions,
    /// `schedule` or `schedule_set` dimension.
    Schedule,
}

/// First scope in a chain that failed to match, for decision tracing (#41).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct ScopeFailure {
    /// Level of the failing scope.
    pub level: ScopeLevel,
    /// Failing dimension if one decided alone, else `None`.
    pub dimension: Option<Dimension>,
}

/// Result of evaluating a rule's scope chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeEvaluation {
    /// Three-valued AND across all scopes in the chain.
    pub result: Tri,
    /// Notes recorded during evaluation.
    pub notes: ScopeNotes,
    /// First failing scope if `result == Tri::NoMatch`.
    pub failure: Option<ScopeFailure>,
}

impl ScopeEvaluation {
    /// Unconditional match for an unscoped rule.
    pub const MATCH: Self = Self {
        result: Tri::Match,
        notes: ScopeNotes(0),
        failure: None,
    };
}

pub(crate) const fn rank(t: Tri) -> u8 {
    match t {
        Tri::NoMatch => 0,
        Tri::Unknown => 1,
        Tri::Match => 2,
    }
}

impl Bias {
    #[must_use]
    pub(crate) const fn of(kind: ActionKind) -> Self {
        if kind.needs_identity() {
            Self::Permissive
        } else {
            Self::Restrictive
        }
    }
}

#[cfg(test)]
mod tests;
