//! Rule-hit analysis (#212, ISM-0955).
//!
//! Agents count rule triggers per rule ID and send them as hit reports
//! (`palisade_policy::lifecycle::counters`): every 24 hours, or on a
//! check-in when that is cheap. The server folds them into hourly buckets
//! per rule, host group and mode ([`HitStore::ingest`]), keeps a year of
//! them ([`RETENTION_DAYS`], [`HitStore::prune`]), and reports:
//!
//! - hits per rule over a chosen window, by host group;
//! - zero-hit rules (no hit in the window, given a full window of
//!   reports);
//! - the last-hit time;
//! - rules that only ever matched in audit mode.
//!
//! The same data feeds stale-rule detection (#211) and campaign signals.
//!
//! # Counter safety
//!
//! Counts saturate rather than wrap, a restart snapshot is never counted
//! as new hits, and a report is ingested at most once per host, bundle
//! and report time, so a resend after a lost acknowledgement does not
//! double-count while two bundles' reports from one check-in both count.
//!
//! # Coverage
//!
//! A store holds one policy ([`HitStore::for_policy`]); reports of
//! another policy are refused, and a report for another policy is
//! refused. Per host and bundle it keeps the continuous observation
//! interval of the counters that reported: a report whose counters
//! started after the previous report (a restart, a new bundle) begins a
//! new interval. A rule is only zero-hit when, on every host, the latest
//! interval of a bundle that contains the rule covers the whole zero-hit
//! period, and that period is within retained history.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::lifecycle::counters::HitReport;
use palisade_policy::model::{PolicyDocument, PolicyId, RuleId, RuleSetId};
use palisade_proto::events::{HostId, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::{DAY_MICROS, HOUR_MICROS, csv_row};

/// How long hourly summaries are kept, in days.
pub const RETENTION_DAYS: i64 = 366;

/// How often agents flush counters, in hours.
pub const FLUSH_HOURS: i64 = 24;

/// The mode a host's rules decided in when it reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitMode {
    /// Decisions took effect.
    Enforce,
    /// Audit, monitor or learning: would-block decisions only.
    Audit,
}

/// One received hit report with its context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received<'a> {
    /// The host.
    pub host: HostId,
    /// Its group, when it has one.
    pub group: Option<Uuid7>,
    /// The mode it was in.
    pub mode: HitMode,
    /// The report.
    pub report: &'a HitReport,
}

/// Why a report was not counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skipped {
    /// A restart snapshot, not a sent report.
    Snapshot,
    /// Its time is after `now`, or cannot be represented.
    BadTime,
    /// Older than retention.
    Expired,
    /// Already ingested (a resend).
    Duplicate,
    /// For another policy than the store's.
    OtherPolicy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Bucket {
    hits: u64,
    /// Hits whose report gave no usable match time, so only the flush
    /// hour dates them.
    undated: u64,
}

type Key = (RuleId, i64, Option<Uuid7>, HitMode);

/// A bundle a host ran: its revision and, when known, its hash.
type Bundle = (u64, Option<String>);

/// A continuous observation by one set of counters.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Interval {
    start: Timestamp,
    end: Timestamp,
    /// Every rule the counters held. A hit report lists only rules with
    /// hits, so this is the rules of the policy document at ingest when
    /// the bundle is the current revision, else `None` (unknown).
    rules: Option<BTreeSet<RuleId>>,
}

/// The latest match seen for a rule on a host, and in which mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Contribution {
    at: Timestamp,
    mode: HitMode,
}

/// Hourly rule-hit summaries of one policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HitStore {
    policy: PolicyId,
    buckets: BTreeMap<Key, Bucket>,
    /// The latest match of each rule on each host, with its mode.
    matches: BTreeMap<RuleId, BTreeMap<HostId, Contribution>>,
    /// The hour of the latest counted hit of each rule on each host.
    counted: BTreeMap<RuleId, BTreeMap<HostId, i64>>,
    seen: BTreeSet<(HostId, Bundle, i64)>,
    /// Observation intervals per host and bundle, oldest first.
    intervals: BTreeMap<(HostId, Bundle), Vec<Interval>>,
    last_report: BTreeMap<HostId, Timestamp>,
}

fn to_proto(t: palisade_policy::model::Timestamp) -> Option<Timestamp> {
    Timestamp::from_unix_micros(t.0.checked_mul(1_000_000)?)
}

fn hour_of(t: Timestamp) -> i64 {
    t.unix_micros().div_euclid(HOUR_MICROS)
}

/// The first hour retention keeps at `now`.
fn retention_cutoff(now: Timestamp) -> i64 {
    hour_of(now).saturating_sub(RETENTION_DAYS.saturating_mul(24))
}

impl HitStore {
    /// An empty store for `policy`'s reports.
    #[must_use]
    pub fn for_policy(policy: PolicyId) -> Self {
        Self {
            policy,
            buckets: BTreeMap::new(),
            matches: BTreeMap::new(),
            counted: BTreeMap::new(),
            seen: BTreeSet::new(),
            intervals: BTreeMap::new(),
            last_report: BTreeMap::new(),
        }
    }

    /// The policy the store holds.
    #[must_use]
    pub const fn policy(&self) -> PolicyId {
        self.policy
    }

    /// Folds one report into its hour, with `doc` the store's policy as
    /// the server holds it now (it says which rules a current-revision
    /// bundle holds). A restart snapshot, a report from the future or
    /// older than retention, one already ingested (same host, bundle and
    /// time) or one of another policy is skipped.
    ///
    /// # Errors
    ///
    /// [`Skipped`]: why the report was not counted.
    pub fn ingest(
        &mut self,
        r: &Received<'_>,
        doc: &PolicyDocument,
        now: Timestamp,
    ) -> Result<(), Skipped> {
        if r.report.policy_id != self.policy {
            return Err(Skipped::OtherPolicy);
        }
        if r.report.snapshot {
            return Err(Skipped::Snapshot);
        }
        let Some(at) = to_proto(r.report.at).filter(|t| *t <= now) else {
            return Err(Skipped::BadTime);
        };
        let cutoff = retention_cutoff(now);
        let hour = hour_of(at);
        if hour < cutoff {
            return Err(Skipped::Expired);
        }
        let bundle: Bundle = (r.report.revision, r.report.bundle_hash.clone());
        if !self.seen.insert((r.host, bundle.clone(), at.unix_micros())) {
            return Err(Skipped::Duplicate);
        }
        let start = r
            .report
            .observed_since
            .and_then(to_proto)
            .unwrap_or(at)
            .min(at);
        let rules = (doc.policy.id == self.policy && doc.policy.revision == r.report.revision)
            .then(|| {
                doc.rule_sets
                    .iter()
                    .flat_map(|rs| &rs.rules)
                    .map(|x| x.id)
                    .collect()
            });
        let ivs = self.intervals.entry((r.host, bundle)).or_default();
        // A report whose counters started at or before the end of an
        // interval continues it; a later start is a fresh counter.
        match ivs
            .iter_mut()
            .find(|iv| start >= iv.start && start <= iv.end)
        {
            Some(iv) => {
                iv.end = iv.end.max(at);
                if iv.rules.is_none() {
                    iv.rules = rules;
                }
            }
            None => {
                ivs.push(Interval {
                    start,
                    end: at,
                    rules,
                });
                ivs.sort_by_key(|iv| iv.start);
            }
        }
        let last = self.last_report.entry(r.host).or_insert(at);
        *last = (*last).max(at);
        let cutoff_at = cutoff.saturating_mul(HOUR_MICROS);
        for h in &r.report.rules {
            let matched = h.last_matched_at.and_then(to_proto).filter(|t| *t <= at);
            if h.hits_since_report > 0 {
                let b = self
                    .buckets
                    .entry((h.rule_id, hour, r.group, r.mode))
                    .or_default();
                b.hits = b.hits.saturating_add(h.hits_since_report);
                if matched.is_none() {
                    b.undated = b.undated.saturating_add(h.hits_since_report);
                }
                let c = self
                    .counted
                    .entry(h.rule_id)
                    .or_default()
                    .entry(r.host)
                    .or_insert(hour);
                *c = (*c).max(hour);
            }
            // A match time is evidence of a hit on its own, even when this
            // report counted none; it never comes after the report, and an
            // expired one is no evidence.
            if let Some(t) = matched.filter(|t| t.unix_micros() >= cutoff_at) {
                let c = self
                    .matches
                    .entry(h.rule_id)
                    .or_default()
                    .entry(r.host)
                    .or_insert(Contribution {
                        at: t,
                        mode: r.mode,
                    });
                if t >= c.at {
                    *c = Contribution {
                        at: t,
                        mode: r.mode,
                    };
                }
            }
        }
        Ok(())
    }

    /// Drops buckets, match times, intervals and resend keys older than
    /// [`RETENTION_DAYS`] before `now`; returns how many buckets were
    /// dropped.
    pub fn prune(&mut self, now: Timestamp) -> usize {
        let cutoff = retention_cutoff(now);
        let cutoff_micros = cutoff.saturating_mul(HOUR_MICROS);
        let before = self.buckets.len();
        self.buckets.retain(|(_, hour, _, _), _| *hour >= cutoff);
        for hosts in self.counted.values_mut() {
            hosts.retain(|_, hour| *hour >= cutoff);
        }
        self.counted.retain(|_, hosts| !hosts.is_empty());
        for hosts in self.matches.values_mut() {
            hosts.retain(|_, c| c.at.unix_micros() >= cutoff_micros);
        }
        self.matches.retain(|_, hosts| !hosts.is_empty());
        self.seen.retain(|(_, _, t)| *t >= cutoff_micros);
        let floor = Timestamp::from_unix_micros(cutoff_micros).unwrap_or(Timestamp::MIN);
        for ivs in self.intervals.values_mut() {
            ivs.retain(|iv| iv.end >= floor);
            // Coverage never reaches back past what is retained.
            for iv in ivs.iter_mut() {
                iv.start = iv.start.max(floor);
            }
        }
        self.intervals.retain(|_, v| !v.is_empty());
        before - self.buckets.len()
    }

    /// The number of hourly buckets held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Whether every reporting host's latest interval of a bundle holding
    /// `rule` began by `from` and is fresh at `now`.
    fn covers(&self, rule: RuleId, from: Timestamp, now: Timestamp) -> bool {
        let fresh = |t: Timestamp| {
            now.unix_micros().saturating_sub(t.unix_micros())
                <= FLUSH_HOURS.saturating_mul(2).saturating_mul(HOUR_MICROS)
        };
        let mut any = false;
        for host in self.last_report.keys() {
            // The latest interval, across this host's bundles, that holds
            // the rule; an unknown rule list is not proof.
            let latest = self
                .intervals
                .range((*host, (0, None))..)
                .take_while(|((h, _), _)| h == host)
                .flat_map(|(_, ivs)| ivs.last())
                .filter(|iv| iv.rules.as_ref().is_some_and(|r| r.contains(&rule)))
                .max_by_key(|iv| iv.end);
            match latest {
                Some(iv) if iv.start <= from && fresh(iv.end) => any = true,
                _ => return false,
            }
        }
        any
    }
}

/// Report settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Params {
    /// The window, in days, ending at `now`.
    pub window_days: i64,
    /// A rule with no hit for this many days is zero-hit.
    pub zero_hit_days: i64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            window_days: 30,
            zero_hit_days: 90,
        }
    }
}

/// Whether a rule has hits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Activity {
    /// A hit within the zero-hit period.
    Active,
    /// No hit for the zero-hit period, with reports covering all of it.
    ZeroHit,
    /// Reports do not yet cover the zero-hit period.
    Unknown,
}

/// One rule's hits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHitStats {
    /// Its rule set.
    pub rule_set_id: RuleSetId,
    /// The rule.
    pub rule_id: RuleId,
    /// Its name.
    pub name: String,
    /// Whether it is enabled.
    pub enabled: bool,
    /// Hits in the window.
    pub hits: u64,
    /// Hits in the window by host group (`None` is ungrouped hosts).
    pub by_group: BTreeMap<String, u64>,
    /// Hits in the window by mode.
    pub by_mode: BTreeMap<HitMode, u64>,
    /// The latest match time in retention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit: Option<Timestamp>,
    /// Hosts with a counted hit or a match time in retention.
    pub hosts: u64,
    /// Zero-hit, active or unknown.
    pub activity: Activity,
    /// Every hit and match in retention was in audit mode.
    pub audit_only: bool,
}

/// The rule-hit report of one policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitReportView {
    /// The policy.
    pub policy_id: PolicyId,
    /// When.
    pub at: Timestamp,
    /// The window's start.
    pub since: Timestamp,
    /// The latest start of the hosts' current observation intervals: the
    /// time from which every host has reported continuously.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_since: Option<Timestamp>,
    /// Every rule, most hits first.
    pub rules: Vec<RuleHitStats>,
    /// The zero-hit rules.
    pub zero_hit: Vec<RuleId>,
    /// The audit-only rules.
    pub audit_only: Vec<RuleId>,
}

fn group_key(g: Option<Uuid7>) -> String {
    g.map_or_else(|| "none".to_owned(), |g| g.to_string())
}

/// The query cannot be answered from hourly summaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// `doc` is not the policy the store holds.
    OtherPolicy {
        /// The store's policy.
        store: PolicyId,
        /// The document's.
        doc: PolicyId,
    },
    /// The store holds a report after `now`, so the summaries would mix a
    /// later view into this one; ask at or after the latest report.
    AsOfBeforeData {
        /// The latest report held.
        latest: Timestamp,
    },
}

impl core::fmt::Display for QueryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OtherPolicy { store, doc } => {
                write!(f, "the hit store holds policy {store}, not {doc}")
            }
            Self::AsOfBeforeData { latest } => write!(
                f,
                "hourly summaries cannot be read as of a time before their latest report ({latest})"
            ),
        }
    }
}

impl std::error::Error for QueryError {}

/// The hits of every rule of `doc` in the window ending at `now`.
///
/// # Errors
///
/// [`QueryError`] when `doc` is not the store's policy, or `now` is
/// before a report the store holds.
pub fn report(
    store: &HitStore,
    doc: &PolicyDocument,
    params: &Params,
    now: Timestamp,
) -> Result<HitReportView, QueryError> {
    if doc.policy.id != store.policy {
        return Err(QueryError::OtherPolicy {
            store: store.policy,
            doc: doc.policy.id,
        });
    }
    if let Some(latest) = store.last_report.values().max().copied()
        && latest > now
    {
        return Err(QueryError::AsOfBeforeData { latest });
    }
    let now_hour = hour_of(now);
    let window_from = now_hour.saturating_sub(params.window_days.saturating_mul(24));
    let zero_from = now
        .unix_micros()
        .saturating_sub(params.zero_hit_days.saturating_mul(DAY_MICROS));
    let zero_from_t = Timestamp::from_unix_micros(zero_from).unwrap_or(Timestamp::MIN);
    // The zero-hit period must be within retained history.
    let retained_from = retention_cutoff(now).saturating_mul(HOUR_MICROS);
    let within_retention = zero_from >= retained_from;
    let observed_since = store
        .intervals
        .values()
        .filter_map(|ivs| ivs.last())
        .map(|iv| iv.start)
        .max();
    let since = Timestamp::from_unix_micros(window_from.saturating_mul(HOUR_MICROS))
        .unwrap_or(Timestamp::MIN);

    let mut rules = Vec::new();
    for rs in super::referenced_rule_sets(doc) {
        for r in &rs.rules {
            let hosts: BTreeSet<HostId> = of_rule(&store.matches, r.id)
                .map(|(h, _)| h)
                .chain(of_rule(&store.counted, r.id).map(|(h, _)| h))
                .collect();
            let mut s = RuleHitStats {
                rule_set_id: rs.id,
                rule_id: r.id,
                name: r.name.clone(),
                enabled: r.enabled,
                hits: 0,
                by_group: BTreeMap::new(),
                by_mode: BTreeMap::new(),
                last_hit: None,
                hosts: hosts.len() as u64,
                activity: Activity::Unknown,
                audit_only: false,
            };
            let (mut audit, mut enforce) = (0u64, 0u64);
            for ((_, hour, group, mode), b) in rule_buckets(store, r.id, i64::MIN) {
                match mode {
                    HitMode::Audit => audit = audit.saturating_add(b.hits),
                    HitMode::Enforce => enforce = enforce.saturating_add(b.hits),
                }
                if *hour >= window_from && *hour <= now_hour {
                    s.hits = s.hits.saturating_add(b.hits);
                    let g = s.by_group.entry(group_key(*group)).or_default();
                    *g = g.saturating_add(b.hits);
                    let m = s.by_mode.entry(*mode).or_default();
                    *m = m.saturating_add(b.hits);
                }
            }
            // Match times: the last hit, and evidence of the mode a hit
            // was in even when its report counted none.
            let (mut matched_audit, mut matched_enforce) = (false, false);
            for (_, c) in of_rule(&store.matches, r.id) {
                s.last_hit = Some(s.last_hit.map_or(c.at, |l: Timestamp| l.max(c.at)));
                match c.mode {
                    HitMode::Audit => matched_audit = true,
                    HitMode::Enforce => matched_enforce = true,
                }
            }
            s.audit_only = (audit > 0 || matched_audit) && enforce == 0 && !matched_enforce;
            // A known match time decides; a counted hit with no usable
            // match time falls back to the hour it was flushed in.
            let recent = s.last_hit.is_some_and(|t| t.unix_micros() > zero_from)
                || undated_hit_since(store, r.id, zero_from);
            s.activity = if recent {
                Activity::Active
            } else if within_retention && store.covers(r.id, zero_from_t, now) {
                Activity::ZeroHit
            } else {
                Activity::Unknown
            };
            rules.push(s);
        }
    }
    rules.sort_by(|a, b| {
        b.hits
            .cmp(&a.hits)
            .then(a.rule_set_id.cmp(&b.rule_set_id))
            .then(a.rule_id.cmp(&b.rule_id))
    });
    let zero_hit = rules
        .iter()
        .filter(|r| r.enabled && r.activity == Activity::ZeroHit)
        .map(|r| r.rule_id)
        .collect();
    let audit_only = rules
        .iter()
        .filter(|r| r.audit_only)
        .map(|r| r.rule_id)
        .collect();
    Ok(HitReportView {
        policy_id: doc.policy.id,
        at: now,
        since,
        observed_since,
        rules,
        zero_hit,
        audit_only,
    })
}

/// The per-host entries of `rule`.
fn of_rule<V>(
    map: &BTreeMap<RuleId, BTreeMap<HostId, V>>,
    rule: RuleId,
) -> impl Iterator<Item = (HostId, &V)> {
    map.get(&rule)
        .into_iter()
        .flat_map(|hosts| hosts.iter().map(|(h, v)| (*h, v)))
}

/// `rule`'s buckets from `from_hour` on, in key order.
fn rule_buckets(
    store: &HitStore,
    rule: RuleId,
    from_hour: i64,
) -> impl Iterator<Item = (&Key, &Bucket)> {
    // `None` sorts before every group and `Enforce` before `Audit`, so
    // this is the first key of the rule at `from_hour`.
    store
        .buckets
        .range((rule, from_hour, None, HitMode::Enforce)..)
        .take_while(move |((r, _, _, _), _)| *r == rule)
}

/// Whether `rule` has an undated hit (no usable match time) flushed in an
/// hour after `from_micros`. A dated hit is no later than its report's
/// match time, which [`report`] reads instead.
fn undated_hit_since(store: &HitStore, rule: RuleId, from_micros: i64) -> bool {
    rule_buckets(store, rule, from_micros.div_euclid(HOUR_MICROS)).any(|(_, b)| b.undated > 0)
}

impl HitReportView {
    /// One row per rule and host group, plus a total row per rule.
    #[must_use]
    pub fn csv(&self) -> String {
        let mut out = csv_row([
            "rule_set_id",
            "rule_id",
            "rule",
            "enabled",
            "group",
            "hits",
            "enforce_hits",
            "audit_hits",
            "last_hit",
            "hosts",
            "activity",
            "audit_only",
        ]);
        for r in &self.rules {
            let last = r.last_hit.map(|t| t.to_string()).unwrap_or_default();
            let mode = |m| r.by_mode.get(&m).copied().unwrap_or(0).to_string();
            out.push_str(&csv_row([
                r.rule_set_id.to_string(),
                r.rule_id.to_string(),
                r.name.clone(),
                r.enabled.to_string(),
                "all".to_owned(),
                r.hits.to_string(),
                mode(HitMode::Enforce),
                mode(HitMode::Audit),
                last.clone(),
                r.hosts.to_string(),
                super::serde_name(&r.activity),
                r.audit_only.to_string(),
            ]));
            for (g, n) in &r.by_group {
                out.push_str(&csv_row([
                    r.rule_set_id.to_string(),
                    r.rule_id.to_string(),
                    r.name.clone(),
                    r.enabled.to_string(),
                    g.clone(),
                    n.to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ]));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
