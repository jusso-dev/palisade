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
//! as new hits, and a report is ingested at most once per host and report
//! time, so a resend after a lost acknowledgement does not double-count.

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Bucket {
    hits: u64,
    last: Option<Timestamp>,
}

type Key = (RuleId, i64, Option<Uuid7>, HitMode);

/// Hourly rule-hit summaries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HitStore {
    buckets: BTreeMap<Key, Bucket>,
    hosts: BTreeMap<RuleId, BTreeSet<HostId>>,
    seen: BTreeSet<(HostId, i64)>,
    first_report: BTreeMap<HostId, Timestamp>,
    last_report: BTreeMap<HostId, Timestamp>,
}

fn to_proto(t: palisade_policy::model::Timestamp) -> Option<Timestamp> {
    Timestamp::from_unix_micros(t.0.checked_mul(1_000_000)?)
}

fn hour_of(t: Timestamp) -> i64 {
    t.unix_micros().div_euclid(HOUR_MICROS)
}

impl HitStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Folds one report into its hour. A restart snapshot, a report from
    /// the future or a report already ingested (same host and time) is
    /// skipped; returns whether it was counted.
    pub fn ingest(&mut self, r: &Received<'_>, now: Timestamp) -> bool {
        let Some(at) = to_proto(r.report.at) else {
            return false;
        };
        if r.report.snapshot || at > now || !self.seen.insert((r.host, at.unix_micros())) {
            return false;
        }
        let first = self.first_report.entry(r.host).or_insert(at);
        *first = (*first).min(r.report.observed_since.and_then(to_proto).unwrap_or(at));
        let last = self.last_report.entry(r.host).or_insert(at);
        *last = (*last).max(at);
        let hour = hour_of(at);
        for h in &r.report.rules {
            if h.hits_since_report == 0 && h.last_matched_at.is_none() {
                continue;
            }
            let b = self
                .buckets
                .entry((h.rule_id, hour, r.group, r.mode))
                .or_default();
            b.hits = b.hits.saturating_add(h.hits_since_report);
            if let Some(t) = h.last_matched_at.and_then(to_proto).filter(|t| *t <= at) {
                b.last = Some(b.last.map_or(t, |l| l.max(t)));
            }
            if h.hits_since_report > 0 || h.hits_total > 0 {
                self.hosts.entry(h.rule_id).or_default().insert(r.host);
            }
        }
        true
    }

    /// Drops buckets older than [`RETENTION_DAYS`] before `now`; returns
    /// how many were dropped.
    pub fn prune(&mut self, now: Timestamp) -> usize {
        let cutoff = hour_of(now).saturating_sub(RETENTION_DAYS.saturating_mul(24));
        let before = self.buckets.len();
        self.buckets.retain(|(_, hour, _, _), _| *hour >= cutoff);
        let cutoff_micros = cutoff.saturating_mul(HOUR_MICROS);
        self.seen.retain(|(_, t)| *t >= cutoff_micros);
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
    /// The last hit in retention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit: Option<Timestamp>,
    /// Hosts that reported a hit, in retention.
    pub hosts: u64,
    /// Zero-hit, active or unknown.
    pub activity: Activity,
    /// Every hit in retention was in audit mode.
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
    /// The earliest continuous report coverage across hosts.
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

/// The hits of every rule of `doc` in the window ending at `now`.
#[must_use]
pub fn report(
    store: &HitStore,
    doc: &PolicyDocument,
    params: &Params,
    now: Timestamp,
) -> HitReportView {
    let now_hour = hour_of(now);
    let window_from = now_hour.saturating_sub(params.window_days.saturating_mul(24));
    let zero_from = now
        .unix_micros()
        .saturating_sub(params.zero_hit_days.saturating_mul(DAY_MICROS));
    // Coverage: the latest first report across hosts, so every host has
    // reported since; and a report recent enough that the last flush is in.
    let observed_since = store.first_report.values().max().copied();
    let fresh = store.last_report.values().min().is_some_and(|t| {
        now.unix_micros().saturating_sub(t.unix_micros())
            <= FLUSH_HOURS.saturating_mul(2).saturating_mul(HOUR_MICROS)
    });
    let covered = fresh && observed_since.is_some_and(|s| s.unix_micros() <= zero_from);
    let since = Timestamp::from_unix_micros(window_from.saturating_mul(HOUR_MICROS))
        .unwrap_or(Timestamp::MIN);

    let mut rules = Vec::new();
    for rs in &doc.rule_sets {
        for r in &rs.rules {
            let mut s = RuleHitStats {
                rule_set_id: rs.id,
                rule_id: r.id,
                name: r.name.clone(),
                enabled: r.enabled,
                hits: 0,
                by_group: BTreeMap::new(),
                by_mode: BTreeMap::new(),
                last_hit: None,
                hosts: store.hosts.get(&r.id).map_or(0, |h| h.len() as u64),
                activity: Activity::Unknown,
                audit_only: false,
            };
            let (mut audit, mut enforce) = (0u64, 0u64);
            for ((_, hour, group, mode), b) in rule_buckets(store, r.id, i64::MIN) {
                match mode {
                    HitMode::Audit => audit = audit.saturating_add(b.hits),
                    HitMode::Enforce => enforce = enforce.saturating_add(b.hits),
                }
                if let Some(t) = b.last {
                    s.last_hit = Some(s.last_hit.map_or(t, |l: Timestamp| l.max(t)));
                }
                if *hour >= window_from && *hour <= now_hour {
                    s.hits = s.hits.saturating_add(b.hits);
                    let g = s.by_group.entry(group_key(*group)).or_default();
                    *g = g.saturating_add(b.hits);
                    let m = s.by_mode.entry(*mode).or_default();
                    *m = m.saturating_add(b.hits);
                }
            }
            s.audit_only = audit > 0 && enforce == 0;
            let recent = s.last_hit.is_some_and(|t| t.unix_micros() > zero_from)
                || hit_since(store, r.id, zero_from);
            s.activity = if recent {
                Activity::Active
            } else if covered {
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
    HitReportView {
        policy_id: doc.policy.id,
        at: now,
        since,
        observed_since,
        rules,
        zero_hit,
        audit_only,
    }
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

/// Whether `rule` has a counted hit in an hour after `from_micros`.
fn hit_since(store: &HitStore, rule: RuleId, from_micros: i64) -> bool {
    rule_buckets(store, rule, from_micros.div_euclid(HOUR_MICROS)).any(|(_, b)| b.hits > 0)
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
