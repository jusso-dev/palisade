//! The streaming rule engine and back-testing (#201).
//!
//! [`Engine::process`] evaluates one canonical event (JSON) against every
//! enabled rule of a tenant and returns a [`Detection`] for each rule that
//! fires:
//!
//! - **match only**: the rule fires on every matching event;
//! - **aggregation**: matching events are kept per `(rule, group key)` in a
//!   time-ordered window. Late and out-of-order events are inserted at their
//!   timestamp; the rule fires when any window of the configured length
//!   that contains the new event reaches the threshold. Events older than
//!   the window plus [`EngineConfig::late_tolerance_secs`] behind the
//!   tenant's watermark are dropped;
//! - **correlation**: a per-`(rule, same key)` state machine advances
//!   through the steps in timestamp order and fires when the last step
//!   matches within `within` of the first. States expire after `within`
//!   (their TTL).
//!
//! The engine also keeps a per-host **threat score**: each detection adds
//! the rule's `threat_score_delta`, and the score halves every
//! [`ThreatConfig::half_life_secs`] (default 24 h). Rules can test
//! `host.threat_score` and `host.threat_level`.
//!
//! [`backtest`] runs historic events through a fresh engine and alert book
//! with exactly the same code path, so its results match live evaluation
//! for the same data.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::expr::{EvalContext, Field, first_string, resolve};
use super::incidents::{AlertBook, IdSource};
use super::model::{CompiledRule, KeyPart, RuleMode, Severity, Threshold};
use crate::mgmt::tracked::{TouchMap, key_text};

/// Most events kept per aggregation window.
pub const MAX_EVENTS_PER_WINDOW: usize = 10_000;
/// Most evidence event IDs carried by one detection.
pub const MAX_EVIDENCE: usize = 50;
/// Maximum seconds an event timestamp may lie ahead of server time (`now_secs`)
/// before being clamped, preventing a compromised endpoint from poisoning the
/// tenant-wide watermark.
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Threat score decay and thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ThreatConfig {
    /// The score halves every this many seconds (default 24 h).
    pub half_life_secs: u64,
    /// The least score that counts as `low` (default 1).
    pub low: f64,
    /// The least score that counts as `medium` (default 100).
    pub medium: f64,
    /// The least score that counts as `high` (default 200).
    pub high: f64,
}

impl Default for ThreatConfig {
    fn default() -> Self {
        Self {
            half_life_secs: 24 * 60 * 60,
            low: 1.0,
            medium: 100.0,
            high: 200.0,
        }
    }
}

/// A host's threat level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatLevel {
    /// Below the low threshold.
    None,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

impl ThreatLevel {
    /// The stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl ThreatConfig {
    /// The level for `score`.
    #[must_use]
    pub fn level(&self, score: f64) -> ThreatLevel {
        if score >= self.high {
            ThreatLevel::High
        } else if score >= self.medium {
            ThreatLevel::Medium
        } else if score >= self.low {
            ThreatLevel::Low
        } else {
            ThreatLevel::None
        }
    }

    fn decay(&self, score: f64, elapsed_secs: i64) -> f64 {
        if elapsed_secs <= 0 || self.half_life_secs == 0 {
            return score;
        }
        #[allow(clippy::cast_precision_loss)]
        let halves = elapsed_secs as f64 / self.half_life_secs as f64;
        score * 0.5_f64.powf(halves)
    }
}

/// Engine settings.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Threat score settings.
    pub threat: ThreatConfig,
    /// How far behind the watermark (beyond the window) a late event is
    /// still counted.
    pub late_tolerance_secs: i64,
    /// Most aggregation groups or correlation keys per rule.
    pub max_keys_per_rule: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            threat: ThreatConfig::default(),
            late_tolerance_secs: 300,
            max_keys_per_rule: 50_000,
        }
    }
}

/// One rule firing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    /// The rule.
    pub rule_id: String,
    /// The rule name.
    pub rule_name: String,
    /// The rule severity.
    pub severity: Severity,
    /// The rule mode in effect.
    pub mode: RuleMode,
    /// The event time, seconds since the epoch.
    pub event_secs: i64,
    /// The rendered dedup key.
    pub dedup_key: String,
    /// The aggregation or correlation key, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    /// The event's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// The event's host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /// The event's user (SID, else name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The process key, for `kill_process`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_key: Option<String>,
    /// The file SHA-256, for `block_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The events behind the detection.
    pub evidence: Vec<String>,
    /// Events counted (aggregation) or steps matched (correlation).
    pub count: u64,
    /// The host threat score after this detection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_score: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct WindowEntry {
    ts: i64,
    id: String,
    distinct: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Window {
    entries: VecDeque<WindowEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Sequence {
    next: usize,
    started: i64,
    last: i64,
    evidence: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) struct HostScore {
    score: f64,
    at: i64,
}

/// Serializable engine state, for periodic checkpoints.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Checkpoint {
    watermark: i64,
    windows: Vec<(String, String, Window)>,
    sequences: Vec<(String, String, Sequence)>,
    scores: Vec<(String, HostScore)>,
}

/// One tenant's streaming engine.
#[derive(Clone, Debug, Default)]
pub struct Engine {
    /// Settings.
    pub config: EngineConfig,
    rules: Vec<CompiledRule>,
    /// By rule and group key.
    pub(super) windows: TouchMap<(String, String), Window>,
    /// By rule and correlation key.
    pub(super) sequences: TouchMap<(String, String), Sequence>,
    /// By host.
    pub(super) scores: TouchMap<String, HostScore>,
    watermark: i64,
}

/// Whether `rule` has as many keys as it may have.
fn is_full<V>(map: &TouchMap<(String, String), V>, rule: &str, max: usize) -> bool {
    let first = (rule.to_owned(), String::new());
    map.len() >= max
        && map
            .range(first..)
            .take_while(|((r, _), _)| r == rule)
            .count()
            >= max
}

static HOST_ID: std::sync::LazyLock<Option<Field>> =
    std::sync::LazyLock::new(|| Field::parse("host.id").ok());
static HOST_NAME: std::sync::LazyLock<Option<Field>> =
    std::sync::LazyLock::new(|| Field::parse("host.name").ok());
static HOST_GROUPS: std::sync::LazyLock<Option<Field>> =
    std::sync::LazyLock::new(|| Field::parse("host.groups").ok());
static USER_SID: std::sync::LazyLock<Option<Field>> =
    std::sync::LazyLock::new(|| Field::parse("user.sid").ok());
static USER_NAME: std::sync::LazyLock<Option<Field>> =
    std::sync::LazyLock::new(|| Field::parse("user.name").ok());
static PROCESS_KEY: std::sync::LazyLock<Option<Field>> =
    std::sync::LazyLock::new(|| Field::parse("process.process_key").ok());
static SHA256: std::sync::LazyLock<Option<Field>> =
    std::sync::LazyLock::new(|| Field::parse("file.hashes.sha256").ok());

fn field_str(event: &Value, field: &std::sync::LazyLock<Option<Field>>) -> Option<String> {
    field.as_ref().and_then(|f| first_string(event, f))
}

/// The event's timestamp in seconds: `ts`, `time`, `occurred_at` or
/// `@timestamp`, as RFC 3339 or a number of seconds.
#[must_use]
pub fn event_secs(event: &Value) -> Option<i64> {
    ["ts", "time", "occurred_at", "@timestamp"]
        .iter()
        .find_map(|k| match event.get(*k)? {
            Value::String(s) => crate::mgmt::pql::parse_timestamp_secs(s),
            Value::Number(n) => n.as_i64(),
            _ => None,
        })
}

/// The event's ID: `event_id` or `id`.
#[must_use]
pub fn event_id(event: &Value) -> Option<String> {
    ["event_id", "id"]
        .iter()
        .find_map(|k| event.get(*k).and_then(Value::as_str).map(str::to_owned))
}

fn key_of(event: &Value, fields: &[Field]) -> String {
    fields
        .iter()
        .map(|f| first_string(event, f).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("|")
}

fn render_dedup(rule: &CompiledRule, event: &Value) -> String {
    let mut out = String::new();
    for part in &rule.dedup {
        match part {
            KeyPart::Text(t) => out.push_str(t),
            KeyPart::RuleId => out.push_str(&rule.rule.id),
            KeyPart::Field(f) => out.push_str(&first_string(event, f).unwrap_or_default()),
        }
    }
    out
}

fn in_scope(rule: &CompiledRule, event: &Value) -> bool {
    let groups = &rule.rule.scope.host_groups;
    if groups.is_empty() {
        return true;
    }
    let Some(field) = HOST_GROUPS.as_ref() else {
        return false;
    };
    resolve(event, field).iter().any(|v| {
        v.as_str()
            .is_some_and(|g| groups.iter().any(|want| want.eq_ignore_ascii_case(g)))
    })
}

/// The largest number of entries (or distinct values) in any window of
/// `width` seconds that contains `t`, over `entries` sorted by time.
fn best_window(entries: &VecDeque<WindowEntry>, t: i64, width: i64, distinct: bool) -> u64 {
    let lo = entries.partition_point(|e| e.ts < t.saturating_sub(width));
    let hi = entries.partition_point(|e| e.ts <= t.saturating_add(width));
    let slice: Vec<&WindowEntry> = entries.range(lo..hi).collect();
    let mut best = 0_u64;
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut j = 0_usize;
    for (i, start) in slice.iter().enumerate() {
        if start.ts > t {
            break;
        }
        if j < i {
            j = i;
            counts.clear();
        }
        while let Some(e) = slice.get(j) {
            if e.ts > start.ts.saturating_add(width) {
                break;
            }
            if let Some(d) = &e.distinct {
                *counts.entry(d.as_str()).or_default() += 1;
            }
            j += 1;
        }
        let end_ts = slice.get(j.saturating_sub(1)).map_or(start.ts, |e| e.ts);
        if end_ts >= t {
            let n = if distinct {
                counts.len() as u64
            } else {
                (j - i) as u64
            };
            best = best.max(n);
        }
        if let Some(d) = &start.distinct
            && let Some(c) = counts.get_mut(d.as_str())
        {
            *c -= 1;
            if *c == 0 {
                counts.remove(d.as_str());
            }
        }
    }
    best
}

impl Engine {
    /// A new engine with `config` and no rules.
    #[must_use]
    pub fn new(config: EngineConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    /// Replaces the rules. State of rules that were removed or changed is
    /// dropped; state of unchanged rules is kept.
    pub fn set_rules(&mut self, mut rules: Vec<CompiledRule>) {
        rules.sort_by(|a, b| a.rule.id.cmp(&b.rule.id));
        let keep: BTreeSet<String> = rules
            .iter()
            .filter(|r| {
                self.rules
                    .iter()
                    .any(|old| old.rule.id == r.rule.id && old.rule == r.rule)
            })
            .map(|r| r.rule.id.clone())
            .collect();
        self.windows.retain(|(id, _), _| keep.contains(id));
        self.sequences.retain(|(id, _), _| keep.contains(id));
        self.rules = rules;
    }

    /// Takes over what was loaded from the database: `rules`, and the state
    /// already in the maps. Whoever changed a rule dropped its state too.
    pub(super) fn loaded(&mut self, mut rules: Vec<CompiledRule>) {
        rules.sort_by(|a, b| a.rule.id.cmp(&b.rule.id));
        self.rules = rules;
        let windows = self.windows.values().filter_map(|w| w.entries.back());
        let newest = windows
            .map(|e| e.ts)
            .chain(self.sequences.values().map(|s| s.last))
            .chain(self.scores.values().map(|s| s.at))
            .max();
        self.watermark = self.watermark.max(newest.unwrap_or(0));
    }

    /// The compiled rules.
    #[must_use]
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// The latest event time seen.
    #[must_use]
    pub const fn watermark(&self) -> i64 {
        self.watermark
    }

    /// The host's threat score and level at `at_secs`.
    #[must_use]
    pub fn threat(&self, host_id: &str, at_secs: i64) -> (f64, ThreatLevel) {
        let score = self.scores.get(&*key_text(host_id)).map_or(0.0, |s| {
            self.config
                .threat
                .decay(s.score, at_secs.saturating_sub(s.at))
        });
        (score, self.config.threat.level(score))
    }

    /// Every host with a score of at least the low threshold at `at_secs`.
    #[must_use]
    pub fn threat_scores(&self, at_secs: i64) -> Vec<(String, f64, ThreatLevel)> {
        let mut out: Vec<_> = self
            .scores
            .keys()
            .map(|h| {
                let (s, l) = self.threat(h, at_secs);
                (h.clone(), s, l)
            })
            .filter(|(_, _, l)| *l != ThreatLevel::None)
            .collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1));
        out
    }

    fn add_score(&mut self, host: &str, delta: f64, ts: i64) -> f64 {
        let cfg = self.config.threat;
        let host = &*key_text(host);
        if !self.scores.contains_key(host) {
            self.scores
                .insert(host.to_owned(), HostScore { score: 0.0, at: ts });
        }
        let Some(entry) = self.scores.get_mut(host) else {
            return 0.0;
        };
        if ts >= entry.at {
            entry.score = cfg.decay(entry.score, ts.saturating_sub(entry.at)) + delta;
            entry.at = ts;
        } else {
            // A late event adds its contribution as already decayed.
            entry.score += cfg.decay(delta, entry.at.saturating_sub(ts));
        }
        entry.score = entry.score.max(0.0);
        entry.score
    }

    /// Evaluates one event. `now_secs` decides `auto_activate_at` and bounds
    /// future clock skew (`now_secs + MAX_FUTURE_SKEW_SECS`); events without a
    /// timestamp are taken to happen at `now_secs`.
    pub fn process(&mut self, event: &Value, now_secs: i64) -> Vec<Detection> {
        let max_ts = now_secs.saturating_add(MAX_FUTURE_SKEW_SECS);
        let ts = event_secs(event).unwrap_or(now_secs).min(max_ts);
        self.watermark = self.watermark.max(ts);
        let id = event_id(event).unwrap_or_else(|| format!("event@{ts}"));
        let host = field_str(event, &HOST_ID);
        let mut out = Vec::new();
        for idx in 0..self.rules.len() {
            let Some(rule) = self.rules.get(idx) else {
                break;
            };
            if !rule.rule.enabled || !in_scope(rule, event) {
                continue;
            }
            let (score, level) = host
                .as_deref()
                .map_or((0.0, ThreatLevel::None), |h| self.threat(h, ts));
            let ctx = EvalContext {
                event_secs: Some(ts),
                threat_score: Some(score),
                threat_level: Some(level.as_str()),
            };
            let rule = rule.clone();
            if !rule.matcher.eval(event, &ctx) {
                continue;
            }
            let fired = if rule.rule.aggregation.is_some() {
                self.aggregate(&rule, event, ts, &id)
            } else if rule.rule.correlation.is_some() {
                self.correlate(&rule, event, &ctx, ts, &id)
            } else {
                Some((None, vec![id.clone()], 1))
            };
            let Some((group_key, evidence, count)) = fired else {
                continue;
            };
            let threat_score = match (rule.rule.threat_score_delta, host.as_deref()) {
                (Some(delta), Some(h)) => Some(self.add_score(h, delta, ts)),
                _ => None,
            };
            out.push(Detection {
                rule_id: rule.rule.id.clone(),
                rule_name: rule.rule.name.clone(),
                severity: rule.rule.severity,
                mode: rule.effective_mode(now_secs),
                event_secs: ts,
                dedup_key: render_dedup(&rule, event),
                group_key,
                host_id: host.clone(),
                host_name: field_str(event, &HOST_NAME),
                user: field_str(event, &USER_SID).or_else(|| field_str(event, &USER_NAME)),
                process_key: field_str(event, &PROCESS_KEY),
                sha256: field_str(event, &SHA256),
                evidence,
                count,
                threat_score,
            });
        }
        out
    }

    fn aggregate(
        &mut self,
        rule: &CompiledRule,
        event: &Value,
        ts: i64,
        id: &str,
    ) -> Option<(Option<String>, Vec<String>, u64)> {
        let agg = rule.rule.aggregation.as_ref()?;
        let width = i64::try_from(agg.window.secs()).unwrap_or(i64::MAX);
        let horizon = self
            .watermark
            .saturating_sub(width)
            .saturating_sub(self.config.late_tolerance_secs.max(0));
        if ts < horizon {
            return None;
        }
        let key = key_of(event, &rule.group_by);
        let max_keys = self.config.max_keys_per_rule;
        let rule_id = &rule.rule.id;
        let at = (rule_id.clone(), key_text(&key).into_owned());
        if !self.windows.contains_key(&at) && is_full(&self.windows, rule_id, max_keys) {
            self.windows.retain(|(r, _), w| {
                r != rule_id || w.entries.back().is_some_and(|e| e.ts >= horizon)
            });
            if is_full(&self.windows, rule_id, max_keys) {
                return None;
            }
        }
        let window = self.windows.or_default(at);
        while window.entries.front().is_some_and(|e| e.ts < horizon) {
            window.entries.pop_front();
        }
        if window.entries.iter().any(|e| e.id == id && e.ts == ts) {
            return None;
        }
        let distinct = rule.distinct.as_ref().map(|f| first_string(event, f));
        let entry = WindowEntry {
            ts,
            id: id.to_owned(),
            distinct: distinct.clone().flatten(),
        };
        let pos = window.entries.partition_point(|e| e.ts <= ts);
        window.entries.insert(pos, entry);
        if window.entries.len() > MAX_EVENTS_PER_WINDOW {
            window.entries.pop_front();
        }
        let (min, is_distinct) = match &agg.threshold {
            Threshold::Count { min } => (*min, false),
            Threshold::Distinct { min, .. } => (*min, true),
        };
        let n = best_window(&window.entries, ts, width, is_distinct);
        if n < min {
            return None;
        }
        let evidence: Vec<String> = window
            .entries
            .iter()
            .filter(|e| e.ts.abs_diff(ts) <= agg.window.secs())
            .rev()
            .take(MAX_EVIDENCE)
            .map(|e| e.id.clone())
            .collect();
        Some((Some(key), evidence, n))
    }

    fn correlate(
        &mut self,
        rule: &CompiledRule,
        event: &Value,
        ctx: &EvalContext,
        ts: i64,
        id: &str,
    ) -> Option<(Option<String>, Vec<String>, u64)> {
        let corr = rule.rule.correlation.as_ref()?;
        let within = i64::try_from(corr.within.secs()).unwrap_or(i64::MAX);
        let key = key_of(event, &rule.same);
        let max_keys = self.config.max_keys_per_rule;
        let rule_id = &rule.rule.id;
        let at = (rule_id.clone(), key_text(&key).into_owned());
        let states = &mut self.sequences;
        if states
            .get(&at)
            .is_some_and(|s| ts.saturating_sub(s.started) > within)
        {
            states.remove(&at);
        }
        let first = rule.steps.first()?;
        let advances = states.get(&at).is_some_and(|state| {
            ts >= state.last
                && rule
                    .steps
                    .get(state.next)
                    .is_some_and(|step| step.eval(event, ctx))
        });
        if advances && let Some(state) = states.get_mut(&at) {
            state.next += 1;
            state.last = ts;
            if state.evidence.len() < MAX_EVIDENCE {
                state.evidence.push(id.to_owned());
            }
            if state.next >= rule.steps.len() {
                let done = states.remove(&at)?;
                return Some((Some(key), done.evidence, rule.steps.len() as u64));
            }
            return None;
        }
        if first.eval(event, ctx) {
            let restart = states.get(&at).is_none_or(|s| s.next <= 1);
            if restart {
                if !states.contains_key(&at) && is_full(states, rule_id, max_keys) {
                    let wm = self.watermark;
                    states
                        .retain(|(r, _), s| r != rule_id || wm.saturating_sub(s.started) <= within);
                    if is_full(states, rule_id, max_keys) {
                        return None;
                    }
                }
                states.insert(
                    at,
                    Sequence {
                        next: 1,
                        started: ts,
                        last: ts,
                        evidence: vec![id.to_owned()],
                    },
                );
            }
        }
        None
    }

    /// Drops expired windows and correlation states (their TTL).
    pub fn sweep(&mut self) {
        let wm = self.watermark;
        let late = self.config.late_tolerance_secs;
        let rules: HashMap<&str, &CompiledRule> =
            self.rules.iter().map(|r| (r.rule.id.as_str(), r)).collect();
        let mut expired = Vec::new();
        for (at, w) in &self.windows {
            let horizon = rules
                .get(at.0.as_str())
                .and_then(|r| r.rule.aggregation.as_ref())
                .map(|a| {
                    wm.saturating_sub(i64::try_from(a.window.secs()).unwrap_or(i64::MAX))
                        .saturating_sub(late.max(0))
                });
            if horizon.is_none_or(|h| w.entries.front().is_none_or(|e| e.ts < h)) {
                expired.push((at.clone(), horizon));
            }
        }
        for (at, horizon) in expired {
            let empty = match (horizon, self.windows.get_mut(&at)) {
                (Some(h), Some(w)) => {
                    while w.entries.front().is_some_and(|e| e.ts < h) {
                        w.entries.pop_front();
                    }
                    w.entries.is_empty()
                }
                _ => true,
            };
            if empty {
                self.windows.remove(&at);
            }
        }
        self.sequences.retain(|(rule_id, _), s| {
            rules
                .get(rule_id.as_str())
                .and_then(|r| r.rule.correlation.as_ref())
                .map(|c| i64::try_from(c.within.secs()).unwrap_or(i64::MAX))
                .is_some_and(|within| wm.saturating_sub(s.started) <= within)
        });
        let cfg = self.config.threat;
        self.scores
            .retain(|_, s| cfg.decay(s.score, wm.saturating_sub(s.at)) >= cfg.low / 2.0);
    }

    /// Correlation states and window groups currently held.
    #[must_use]
    pub fn state_size(&self) -> (usize, usize) {
        (self.windows.len(), self.sequences.len())
    }

    /// The window, correlation and score state, for a checkpoint.
    #[must_use]
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            watermark: self.watermark,
            windows: self
                .windows
                .iter()
                .map(|((r, k), w)| (r.clone(), k.clone(), w.clone()))
                .collect(),
            sequences: self
                .sequences
                .iter()
                .map(|((r, k), s)| (r.clone(), k.clone(), s.clone()))
                .collect(),
            scores: self.scores.iter().map(|(h, s)| (h.clone(), *s)).collect(),
        }
    }

    /// Restores state from a checkpoint. State for unknown rules is dropped.
    pub fn restore(&mut self, cp: Checkpoint) {
        let known: BTreeSet<String> = self.rules.iter().map(|r| r.rule.id.clone()).collect();
        self.watermark = self.watermark.max(cp.watermark);
        for (r, k, w) in cp.windows {
            if known.contains(r.as_str()) {
                self.windows.insert((r, k), w);
            }
        }
        for (r, k, s) in cp.sequences {
            if known.contains(r.as_str()) {
                self.sequences.insert((r, k), s);
            }
        }
        for (host, score) in cp.scores {
            self.scores.insert(host, score);
        }
    }
}

/// A back-test result.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BacktestReport {
    /// Events evaluated.
    pub events: u64,
    /// Detections (rule firings) before deduplication.
    pub detections: u64,
    /// Alerts after deduplication.
    pub alerts: u64,
    /// Detections per rule.
    pub per_rule: BTreeMap<String, u64>,
    /// Alerts per rule.
    pub alerts_per_rule: BTreeMap<String, u64>,
    /// Up to 100 alert summaries.
    pub sample: Vec<Value>,
}

/// Runs `rules` over historic `events` (sorted by timestamp first) with
/// the live engine and alert book, without running any action.
#[must_use]
pub fn backtest(rules: &[CompiledRule], events: &[Value], config: EngineConfig) -> BacktestReport {
    let mut ordered: Vec<&Value> = events.iter().collect();
    ordered.sort_by_key(|e| event_secs(e).unwrap_or(0));
    let mut engine = Engine::new(config);
    engine.set_rules(rules.to_vec());
    let mut book = AlertBook::new(IdSource::Sequential("bt"));
    let mut report = BacktestReport::default();
    for event in ordered {
        report.events += 1;
        let ts = event_secs(event).unwrap_or(0);
        for d in engine.process(event, ts) {
            report.detections += 1;
            *report.per_rule.entry(d.rule_id.clone()).or_default() += 1;
            let rule = rules.iter().find(|r| r.rule.id == d.rule_id);
            let quiet = rule.map_or(super::model::DEFAULT_QUIET_SECS, |r| {
                r.rule.suppression.quiet_period.secs()
            });
            let outcome = book.record(&d, quiet, ts);
            if outcome.created {
                report.alerts += 1;
                *report.alerts_per_rule.entry(d.rule_id.clone()).or_default() += 1;
            }
        }
    }
    report.sample = book
        .alerts()
        .take(100)
        .map(|a| {
            serde_json::json!({
                "rule_id": a.rule_id,
                "dedup_key": a.dedup_key,
                "occurrences": a.occurrences,
                "first_seen_secs": a.first_seen_secs,
                "last_seen_secs": a.last_seen_secs,
                "hosts": a.hosts,
            })
        })
        .collect();
    report
}
