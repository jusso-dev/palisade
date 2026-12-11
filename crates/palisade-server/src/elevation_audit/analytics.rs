//! Console analytics over the elevation event log (#162).
//!
//! Every panel is a pure function of the stored events and a [`Filter`],
//! so the same code serves the console, the REST API and the fixture tests.
//! Per-user counts use [`ElevationEvent::user_key`], which is a keyed
//! pseudonym for anonymous events, so counts stay exact either way.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::elevation_events::{
    DecisionOutcome, ElevationEvent, EventKind, ProcessInfo, UserType,
};
use serde::Serialize;

use super::store::{StoredEvent, month_key};

/// Default number of rows in a top-N panel.
pub const DEFAULT_TOP: usize = 10;
/// Largest top-N a caller may ask for.
pub const MAX_TOP: usize = 100;

const SECS_PER_DAY: i64 = 86_400;

/// How the console treats events that matched through child inheritance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InheritanceFilter {
    /// Count every event.
    #[default]
    Include,
    /// Leave out events matched through child inheritance.
    Exclude,
    /// Count only events matched through child inheritance.
    Only,
}

impl InheritanceFilter {
    /// Parses `include`, `exclude` or `only`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "include" => Some(Self::Include),
            "exclude" => Some(Self::Exclude),
            "only" => Some(Self::Only),
            _ => None,
        }
    }
}

/// Time series granularity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Bucket {
    /// UTC days.
    #[default]
    Day,
    /// ISO weeks starting Monday (UTC).
    Week,
    /// UTC months.
    Month,
}

impl Bucket {
    /// Parses `day`, `week` or `month`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "day" => Some(Self::Day),
            "week" => Some(Self::Week),
            "month" => Some(Self::Month),
            _ => None,
        }
    }

    /// The bucket label for a Unix time.
    #[must_use]
    pub fn key(self, secs: i64) -> String {
        match self {
            Self::Day => day_key(secs),
            Self::Week => {
                let days = secs.div_euclid(SECS_PER_DAY);
                // 1970-01-01 was a Thursday; step back to Monday.
                let monday = days - (days + 3).rem_euclid(7);
                day_key(monday * SECS_PER_DAY)
            }
            Self::Month => month_key(secs),
        }
    }
}

fn day_key(secs: i64) -> String {
    jiff::Timestamp::from_second(secs).map_or_else(
        |_| "0000-00-00".to_owned(),
        |t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::UTC)
                .date()
                .to_string()
        },
    )
}

/// Which events a panel looks at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Only events at or after this time (Unix seconds).
    pub from: Option<i64>,
    /// Only events before this time (Unix seconds).
    pub to: Option<i64>,
    /// Child-inheritance handling.
    pub inheritance: InheritanceFilter,
    /// Only this device.
    pub device_id: Option<String>,
    /// Only this rule.
    pub rule_id: Option<String>,
}

impl Filter {
    /// Whether an event passes the filter.
    #[must_use]
    pub fn matches(&self, s: &StoredEvent) -> bool {
        let via = s.event.via_inheritance();
        self.from.is_none_or(|f| s.ts_secs >= f)
            && self.to.is_none_or(|t| s.ts_secs < t)
            && match self.inheritance {
                InheritanceFilter::Include => true,
                InheritanceFilter::Exclude => !via,
                InheritanceFilter::Only => via,
            }
            && self
                .device_id
                .as_deref()
                .is_none_or(|d| s.event.device.id == d)
            && self
                .rule_id
                .as_deref()
                .is_none_or(|r| s.event.rule.as_ref().is_some_and(|x| x.id == r))
    }

    /// The events that pass, oldest first.
    pub fn apply<'a>(&self, events: &'a [StoredEvent]) -> impl Iterator<Item = &'a StoredEvent> {
        events.iter().filter(move |s| self.matches(s))
    }
}

/// One labelled count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Count {
    /// The label.
    pub key: String,
    /// The count.
    pub count: u64,
}

fn top(counts: BTreeMap<String, u64>, n: usize) -> Vec<Count> {
    let mut v: Vec<Count> = counts
        .into_iter()
        .map(|(key, count)| Count { key, count })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    v.truncate(n);
    v
}

fn decision(s: &StoredEvent) -> Option<DecisionOutcome> {
    (s.event.kind == EventKind::Decision)
        .then_some(s.event.outcome)
        .flatten()
}

/// One time bucket of decision outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VolumePoint {
    /// The bucket label.
    pub bucket: String,
    /// Count per outcome.
    pub outcomes: BTreeMap<String, u64>,
    /// Total decisions.
    pub total: u64,
}

/// Elevation decision volume by outcome over time.
#[must_use]
pub fn volume_by_outcome(events: &[StoredEvent], f: &Filter, bucket: Bucket) -> Vec<VolumePoint> {
    let mut series: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    for s in f.apply(events) {
        if let Some(o) = decision(s) {
            *series
                .entry(bucket.key(s.ts_secs))
                .or_default()
                .entry(o.as_str().to_owned())
                .or_default() += 1;
        }
    }
    series
        .into_iter()
        .map(|(bucket, outcomes)| VolumePoint {
            total: outcomes.values().sum(),
            bucket,
            outcomes,
        })
        .collect()
}

/// An elevated application, grouped by publisher and product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppByPublisher {
    /// The signer.
    pub publisher: String,
    /// The product.
    pub product: String,
    /// Elevations.
    pub count: u64,
    /// Distinct versions seen.
    pub versions: Vec<String>,
}

/// An elevated application, grouped by file hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppByHash {
    /// The SHA-256.
    pub sha256: String,
    /// A path it ran from.
    pub sample_path: String,
    /// Elevations.
    pub count: u64,
}

/// Top elevated applications both ways.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TopApps {
    /// By publisher and product (unsigned files are `(unsigned)`).
    pub by_publisher_product: Vec<AppByPublisher>,
    /// By hash.
    pub by_hash: Vec<AppByHash>,
}

fn elevated(s: &StoredEvent) -> Option<&ProcessInfo> {
    decision(s)
        .filter(|o| o.is_elevation())
        .and(s.event.process.as_ref())
}

/// The applications elevated most often.
#[must_use]
pub fn top_apps(events: &[StoredEvent], f: &Filter, n: usize) -> TopApps {
    let mut pubs: BTreeMap<(String, String), (u64, BTreeSet<String>)> = BTreeMap::new();
    let mut hashes: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for p in f.apply(events).filter_map(elevated) {
        let key = (
            p.signer.clone().unwrap_or_else(|| "(unsigned)".to_owned()),
            p.product.clone().unwrap_or_else(|| "(unknown)".to_owned()),
        );
        let e = pubs.entry(key).or_default();
        e.0 += 1;
        if let Some(v) = &p.version {
            e.1.insert(v.clone());
        }
        if let Some(h) = &p.sha256 {
            hashes
                .entry(h.clone())
                .or_insert_with(|| (0, p.path.clone()))
                .0 += 1;
        }
    }
    let mut by_publisher_product: Vec<AppByPublisher> = pubs
        .into_iter()
        .map(|((publisher, product), (count, versions))| AppByPublisher {
            publisher,
            product,
            count,
            versions: versions.into_iter().collect(),
        })
        .collect();
    by_publisher_product.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| (&a.publisher, &a.product).cmp(&(&b.publisher, &b.product)))
    });
    by_publisher_product.truncate(n);
    let mut by_hash: Vec<AppByHash> = hashes
        .into_iter()
        .map(|(sha256, (count, sample_path))| AppByHash {
            sha256,
            sample_path,
            count,
        })
        .collect();
    by_hash.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.sha256.cmp(&b.sha256)));
    by_hash.truncate(n);
    TopApps {
        by_publisher_product,
        by_hash,
    }
}

/// The users who elevate most often (pseudonyms for anonymous events).
#[must_use]
pub fn top_users(events: &[StoredEvent], f: &Filter, n: usize) -> Vec<Count> {
    let mut counts = BTreeMap::new();
    for s in f.apply(events) {
        if decision(s).is_some_and(DecisionOutcome::is_elevation)
            && let Some(u) = s.event.user_key()
        {
            *counts.entry(u.to_owned()).or_default() += 1;
        }
    }
    top(counts, n)
}

/// De-elevation hits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeElevationHits {
    /// Total.
    pub total: u64,
    /// Per mode (`drop_admin`, `enforce_default`).
    pub by_mode: BTreeMap<String, u64>,
    /// Per rule.
    pub by_rule: Vec<Count>,
}

/// How often rules dropped admin rights.
#[must_use]
pub fn de_elevation_hits(events: &[StoredEvent], f: &Filter, n: usize) -> DeElevationHits {
    let mut by_mode = BTreeMap::new();
    let mut by_rule = BTreeMap::new();
    let mut total = 0;
    for s in f.apply(events) {
        if decision(s) != Some(DecisionOutcome::DeElevated) {
            continue;
        }
        total += 1;
        if let Some(m) = s.event.de_elevation {
            *by_mode.entry(m.as_str().to_owned()).or_default() += 1;
        }
        if let Some(r) = &s.event.rule {
            *by_rule.entry(r.id.clone()).or_default() += 1;
        }
    }
    DeElevationHits {
        total,
        by_mode,
        by_rule: top(by_rule, n),
    }
}

/// Cancelled, timed-out, locked-out and blocked elevations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UserFriction {
    /// Total friction events.
    pub total: u64,
    /// Per outcome.
    pub by_outcome: BTreeMap<String, u64>,
    /// Users with the most friction.
    pub top_users: Vec<Count>,
    /// Applications with the most friction (by path).
    pub top_apps: Vec<Count>,
}

/// Where users did not get what they asked for.
#[must_use]
pub fn user_friction(events: &[StoredEvent], f: &Filter, n: usize) -> UserFriction {
    let mut by_outcome = BTreeMap::new();
    let mut users = BTreeMap::new();
    let mut apps = BTreeMap::new();
    let mut total = 0;
    for s in f.apply(events) {
        let Some(o) = decision(s).filter(|o| o.is_friction()) else {
            continue;
        };
        total += 1;
        *by_outcome.entry(o.as_str().to_owned()).or_default() += 1;
        if let Some(u) = s.event.user_key() {
            *users.entry(u.to_owned()).or_default() += 1;
        }
        if let Some(p) = &s.event.process {
            *apps.entry(p.path.clone()).or_default() += 1;
        }
    }
    UserFriction {
        total,
        by_outcome,
        top_users: top(users, n),
        top_apps: top(apps, n),
    }
}

/// Risk-check denials by check.
#[must_use]
pub fn risk_denials(events: &[StoredEvent], f: &Filter) -> Vec<Count> {
    // A decision repeats its risk results; count them only where no
    // risk-check event carried them, so a denial is counted once.
    let checked: BTreeSet<&str> = events
        .iter()
        .filter(|s| s.event.kind == EventKind::RiskCheck)
        .filter_map(|s| s.event.elevation_id.as_deref())
        .collect();
    let mut counts = BTreeMap::new();
    for s in f.apply(events) {
        let counted = match s.event.kind {
            EventKind::RiskCheck => true,
            EventKind::Decision => s
                .event
                .elevation_id
                .as_deref()
                .is_none_or(|id| !checked.contains(id)),
            _ => false,
        };
        if !counted {
            continue;
        }
        for r in s.event.risk_results.iter().filter(|r| r.is_denial()) {
            *counts.entry(r.check.clone()).or_default() += 1;
        }
    }
    top(counts, usize::MAX)
}

/// Summary statistics of a duration sample, in seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DurationStats {
    /// Sample size.
    pub count: u64,
    /// Mean.
    pub mean_secs: i64,
    /// Median.
    pub median_secs: i64,
    /// 90th percentile (nearest rank).
    pub p90_secs: i64,
    /// Maximum.
    pub max_secs: i64,
}

fn duration_stats(mut v: Vec<i64>) -> DurationStats {
    if v.is_empty() {
        return DurationStats::default();
    }
    v.sort_unstable();
    let n = v.len();
    let rank = |pct: usize| -> i64 {
        let idx = (pct * n).div_ceil(100).saturating_sub(1).min(n - 1);
        v.get(idx).copied().unwrap_or_default()
    };
    let sum: i128 = v.iter().map(|&x| i128::from(x)).sum();
    let len = i128::try_from(n).unwrap_or(i128::MAX);
    DurationStats {
        count: u64::try_from(n).unwrap_or(u64::MAX),
        mean_secs: i64::try_from(sum / len).unwrap_or(i64::MAX),
        median_secs: rank(50),
        p90_secs: rank(90),
        max_secs: v.last().copied().unwrap_or_default(),
    }
}

/// The JIT grant lifecycle funnel.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct GrantFunnel {
    /// Grants requested.
    pub requested: u64,
    /// Grants approved (by an approver, the requester or triage).
    pub approved: u64,
    /// Of those, self-approved.
    pub self_approved: u64,
    /// Of those, auto-approved.
    pub auto_approved: u64,
    /// Grants delivered to the device.
    pub armed: u64,
    /// Grants used at least once.
    pub used: u64,
    /// Grants that expired.
    pub expired: u64,
    /// Grants revoked.
    pub revoked: u64,
    /// Time from request to approval.
    pub time_to_approve: DurationStats,
}

/// Grants requested → approved → armed → used, and time to approve.
#[must_use]
pub fn grant_funnel(events: &[StoredEvent], f: &Filter) -> GrantFunnel {
    #[derive(Default)]
    struct G {
        created: Option<i64>,
        approved: Option<i64>,
        self_approved: bool,
        auto_approved: bool,
        armed: bool,
        used: bool,
        expired: bool,
        revoked: bool,
    }
    let mut grants: BTreeMap<&str, G> = BTreeMap::new();
    for s in f.apply(events) {
        let Some(id) = s.event.grant_id.as_deref() else {
            continue;
        };
        if !s.event.kind.is_grant() {
            continue;
        }
        let g = grants.entry(id).or_default();
        let t = s.ts_secs;
        match s.event.kind {
            EventKind::GrantCreated => g.created = Some(g.created.map_or(t, |c| c.min(t))),
            EventKind::GrantApproved
            | EventKind::GrantSelfApproved
            | EventKind::GrantAutoApproved => {
                g.approved = Some(g.approved.map_or(t, |a| a.min(t)));
                g.self_approved |= s.event.kind == EventKind::GrantSelfApproved;
                g.auto_approved |= s.event.kind == EventKind::GrantAutoApproved;
            }
            EventKind::GrantArmed => g.armed = true,
            EventKind::GrantUsed => g.used = true,
            EventKind::GrantExpired => g.expired = true,
            EventKind::GrantRevoked => g.revoked = true,
            _ => {}
        }
    }
    let mut out = GrantFunnel::default();
    let mut waits = Vec::new();
    for g in grants.values() {
        out.requested += u64::from(g.created.is_some());
        out.approved += u64::from(g.approved.is_some());
        out.self_approved += u64::from(g.self_approved);
        out.auto_approved += u64::from(g.auto_approved);
        out.armed += u64::from(g.armed);
        out.used += u64::from(g.used);
        out.expired += u64::from(g.expired);
        out.revoked += u64::from(g.revoked);
        if let (Some(c), Some(a)) = (g.created, g.approved) {
            waits.push(a.saturating_sub(c).max(0));
        }
    }
    out.time_to_approve = duration_stats(waits);
    out
}

/// Challenge/response usage.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ChallengeUsage {
    /// Challenges shown to users.
    pub issued: u64,
    /// Responses accepted.
    pub succeeded: u64,
    /// Responses rejected.
    pub failed: u64,
    /// Lockouts after too many failures.
    pub locked_out: u64,
    /// Response codes generated by help desk operators.
    pub generated: u64,
}

/// How challenge/response is used.
#[must_use]
pub fn challenge_usage(events: &[StoredEvent], f: &Filter) -> ChallengeUsage {
    let mut u = ChallengeUsage::default();
    for s in f.apply(events) {
        match s.event.kind {
            EventKind::ChallengeIssued => u.issued += 1,
            EventKind::ChallengeSucceeded => u.succeeded += 1,
            EventKind::ChallengeFailed => u.failed += 1,
            EventKind::ChallengeLockedOut => u.locked_out += 1,
            EventKind::ChallengeGenerated => u.generated += 1,
            _ => {}
        }
    }
    u
}

/// One session-admin grant in the non-compliant panel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionAdminEntry {
    /// The grant.
    pub grant_id: String,
    /// The device.
    pub device_id: String,
    /// The user (a pseudonym for anonymous events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// When it started (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<String>,
    /// When it ended or was revoked (RFC 3339).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    /// `active`, `ended`, `revoked` or `cleanup_failed`.
    pub state: String,
    /// How many times it was extended.
    pub extensions: u64,
    /// The ticket reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Always `false`: session admin is not Essential Eight compliant.
    pub e8_compliant: bool,
}

/// The non-compliant session-admin panel, newest first.
#[must_use]
pub fn session_admin_panel(events: &[StoredEvent], f: &Filter) -> Vec<SessionAdminEntry> {
    let mut map: BTreeMap<String, SessionAdminEntry> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for s in f.apply(events) {
        let e = &s.event;
        if !e.kind.is_session_admin() {
            continue;
        }
        let Some(grant) = e.grant_id.clone() else {
            continue;
        };
        let entry = map.entry(grant.clone()).or_insert_with(|| {
            order.push(grant.clone());
            SessionAdminEntry {
                grant_id: grant,
                device_id: e.device.id.clone(),
                user: e.user_key().map(str::to_owned),
                started: None,
                ended: None,
                state: "active".to_owned(),
                extensions: 0,
                ticket_ref: None,
                e8_compliant: false,
            }
        });
        if entry.ticket_ref.is_none() {
            entry.ticket_ref.clone_from(&e.ticket_ref);
        }
        match e.kind {
            EventKind::SessionAdminStarted => entry.started = Some(e.ts.clone()),
            EventKind::SessionAdminExtended => entry.extensions += 1,
            EventKind::SessionAdminEnded => {
                entry.ended = Some(e.ts.clone());
                "ended".clone_into(&mut entry.state);
            }
            EventKind::SessionAdminRevoked => {
                entry.ended = Some(e.ts.clone());
                "revoked".clone_into(&mut entry.state);
            }
            EventKind::SessionAdminCleanupFailed => {
                "cleanup_failed".clone_into(&mut entry.state);
            }
            _ => {}
        }
    }
    order
        .into_iter()
        .rev()
        .filter_map(|g| map.remove(&g))
        .collect()
}

/// Logons by user type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LogonsByType {
    /// Logons per user type.
    pub logons: BTreeMap<String, u64>,
    /// Distinct users per user type.
    pub distinct_users: BTreeMap<String, u64>,
    /// Logons per session type.
    pub by_session_type: BTreeMap<String, u64>,
}

/// Endpoint logons by local admin, domain admin and standard users.
#[must_use]
pub fn logons_by_user_type(events: &[StoredEvent], f: &Filter) -> LogonsByType {
    let mut logons: BTreeMap<String, u64> = BTreeMap::new();
    let mut users: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_session_type: BTreeMap<String, u64> = BTreeMap::new();
    for t in [
        UserType::Standard,
        UserType::LocalAdmin,
        UserType::DomainAdmin,
    ] {
        logons.insert(t.as_str().to_owned(), 0);
        users.insert(t.as_str().to_owned(), BTreeSet::new());
    }
    for s in f.apply(events) {
        let Some(l) = s
            .event
            .logon
            .as_ref()
            .filter(|_| s.event.kind == EventKind::UserLogon)
        else {
            continue;
        };
        let t = l.user_type.as_str().to_owned();
        *logons.entry(t.clone()).or_default() += 1;
        if let Some(u) = s.event.user_key() {
            users.entry(t).or_default().insert(u.to_owned());
        }
        if let Some(st) = &s.event.session.session_type {
            *by_session_type.entry(st.clone()).or_default() += 1;
        }
    }
    LogonsByType {
        logons,
        distinct_users: users
            .into_iter()
            .map(|(k, v)| (k, u64::try_from(v.len()).unwrap_or(u64::MAX)))
            .collect(),
        by_session_type,
    }
}

/// Every console panel at once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dashboard {
    /// The inheritance filter applied.
    pub inheritance: InheritanceFilter,
    /// Volume by outcome over time.
    pub volume: Vec<VolumePoint>,
    /// Top elevated apps.
    pub top_apps: TopApps,
    /// Top users.
    pub top_users: Vec<Count>,
    /// De-elevation hits.
    pub de_elevation: DeElevationHits,
    /// User friction.
    pub user_friction: UserFriction,
    /// Risk-check denials.
    pub risk_denials: Vec<Count>,
    /// Grant funnel and time to approve.
    pub grants: GrantFunnel,
    /// Challenge/response usage.
    pub challenges: ChallengeUsage,
    /// Non-compliant session-admin use.
    pub session_admin: Vec<SessionAdminEntry>,
    /// Logons by user type.
    pub logons: LogonsByType,
}

/// Builds every panel.
#[must_use]
pub fn dashboard(events: &[StoredEvent], f: &Filter, bucket: Bucket, n: usize) -> Dashboard {
    Dashboard {
        inheritance: f.inheritance,
        volume: volume_by_outcome(events, f, bucket),
        top_apps: top_apps(events, f, n),
        top_users: top_users(events, f, n),
        de_elevation: de_elevation_hits(events, f, n),
        user_friction: user_friction(events, f, n),
        risk_denials: risk_denials(events, f),
        grants: grant_funnel(events, f),
        challenges: challenge_usage(events, f),
        session_admin: session_admin_panel(events, f),
        logons: logons_by_user_type(events, f),
    }
}

/// The condition a draft rule matches on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DraftCondition {
    /// Signer, product and (when known) minimum version.
    Publisher {
        /// The signer.
        publisher: String,
        /// The product.
        product: String,
        /// The lowest version seen, when every selected event had one.
        #[serde(skip_serializing_if = "Option::is_none")]
        min_version: Option<String>,
    },
    /// A file hash, for unsigned or unnamed files.
    Hash {
        /// The SHA-256.
        sha256: String,
    },
}

/// A draft elevation rule pre-filled from events. It is a draft: a human
/// reviews and publishes it through the policy lifecycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DraftRule {
    /// A suggested name.
    pub name: String,
    /// What it matches.
    pub condition: DraftCondition,
    /// The suggested action.
    pub action: &'static str,
    /// Suggested child handling.
    pub children_policy: &'static str,
    /// The events it was built from.
    pub source_seqs: Vec<u64>,
    /// Example paths, for the reviewer only; never matched on.
    pub sample_paths: Vec<String>,
}

/// Why an event cannot seed a draft rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DraftRejection {
    /// The event.
    pub seq: u64,
    /// Why.
    pub reason: String,
}

/// The result of "Add to policy from event".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DraftResult {
    /// One draft per distinct condition.
    pub drafts: Vec<DraftRule>,
    /// Events that could not be used.
    pub rejected: Vec<DraftRejection>,
}

/// Compares dotted numeric versions; falls back to text order.
fn version_lt(a: &str, b: &str) -> bool {
    let parse = |s: &str| -> Option<Vec<u64>> { s.split('.').map(|p| p.parse().ok()).collect() };
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => x < y,
        _ => a < b,
    }
}

/// Builds draft rules from selected events (multi-select). Only blocked or
/// requires-elevation decisions and `privilege.process_admin_token` events
/// qualify. Publisher + product (+ version) is preferred; files without a
/// signer and product fall back to their hash. Path-only drafts are never
/// produced.
#[must_use]
pub fn draft_rules(events: &[StoredEvent], seqs: &[u64]) -> DraftResult {
    let mut out = DraftResult::default();
    let mut drafts: BTreeMap<DraftCondition, DraftRule> = BTreeMap::new();
    // Per publisher draft, whether every event had a version.
    let mut versions_complete: BTreeMap<DraftCondition, bool> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for &seq in seqs {
        if !seen.insert(seq) {
            continue;
        }
        let reject = |reason: &str| DraftRejection {
            seq,
            reason: reason.to_owned(),
        };
        let Some(s) = events.iter().find(|e| e.seq == seq) else {
            out.rejected
                .push(reject("no stored event with that sequence number"));
            continue;
        };
        let e: &ElevationEvent = &s.event;
        let eligible = match e.kind {
            EventKind::Decision => matches!(
                e.outcome,
                Some(DecisionOutcome::Blocked | DecisionOutcome::RequiresElevationDetected)
            ),
            EventKind::ProcessAdminToken => true,
            _ => false,
        };
        if !eligible {
            out.rejected.push(reject(
                "only blocked or requires-elevation decisions and process admin token events can seed a rule",
            ));
            continue;
        }
        let Some(p) = &e.process else {
            out.rejected.push(reject("event has no process"));
            continue;
        };
        let (base, version) = match (&p.signer, &p.product, &p.sha256) {
            (Some(publisher), Some(product), _) if !publisher.is_empty() && !product.is_empty() => {
                (
                    DraftCondition::Publisher {
                        publisher: publisher.clone(),
                        product: product.clone(),
                        min_version: None,
                    },
                    p.version.clone(),
                )
            }
            (_, _, Some(sha256)) if !sha256.is_empty() => (
                DraftCondition::Hash {
                    sha256: sha256.to_lowercase(),
                },
                None,
            ),
            _ => {
                out.rejected.push(reject(
                    "no publisher, product or hash; path-only rules are not allowed",
                ));
                continue;
            }
        };
        let is_publisher = matches!(base, DraftCondition::Publisher { .. });
        let draft = drafts.entry(base.clone()).or_insert_with(|| DraftRule {
            name: match &base {
                DraftCondition::Publisher {
                    publisher, product, ..
                } => format!("Elevate {product} ({publisher})"),
                DraftCondition::Hash { sha256 } => {
                    format!(
                        "Elevate {} [{}]",
                        p.original_filename.as_deref().unwrap_or("file"),
                        sha256.get(..12).unwrap_or(sha256)
                    )
                }
            },
            condition: base.clone(),
            action: "elevate",
            children_policy: "none",
            source_seqs: Vec::new(),
            sample_paths: Vec::new(),
        });
        draft.source_seqs.push(seq);
        if !draft.sample_paths.contains(&p.path) && draft.sample_paths.len() < 5 {
            draft.sample_paths.push(p.path.clone());
        }
        if is_publisher {
            let complete = versions_complete.entry(base).or_insert(true);
            match version {
                None => *complete = false,
                Some(v) => {
                    if let DraftCondition::Publisher { min_version, .. } = &mut draft.condition
                        && min_version.as_deref().is_none_or(|m| version_lt(&v, m))
                    {
                        *min_version = Some(v);
                    }
                }
            }
        }
    }
    for (key, complete) in versions_complete {
        if !complete
            && let Some(DraftRule {
                condition: DraftCondition::Publisher { min_version, .. },
                ..
            }) = drafts.get_mut(&key)
        {
            *min_version = None;
        }
    }
    out.drafts = drafts.into_values().collect();
    out
}
