//! Prevalence, propagation, software metering and rule hygiene (#76).
//!
//! Everything here is a pure function of what the server already holds:
//! the evidence (#72: stored identities, sightings, executions and module
//! loads), the applications grouped from it, the policy in force, and the
//! rule hit reports agents send (#40, `palisade_policy::lifecycle::counters`).
//! The caller supplies the time, so results are deterministic and testable.
//!
//! - [`prevalence`]: per file, per publisher, per publisher and product,
//!   and per application: devices present and executed (1, 7, 30 days and
//!   all time), users, executions, first and last seen, prevalence and
//!   rarity.
//! - [`propagation`]: files with no allow coverage, or blocked, whose
//!   device count grew past a threshold within a window, with the spread
//!   timeline.
//! - [`meter`]: executions over time for a file, a publisher and product,
//!   an application or a file name, by day, user and device, with unique
//!   users, peak daily users, observed peak concurrent users and a CSV export.
//! - [`hygiene`]: per rule, hits in 7, 30 and 90 days, devices hit and
//!   last hit, merged across hit reports; and the rules that are unused
//!   (no hits for N days), stale (past `review_by`), over-broad (the
//!   policy assistant's findings), redundant (shadowed or duplicate) or
//!   covering risky files, and enabled temporary allows past expiry.
//!
//! # Never automatic
//!
//! Hygiene only flags. An unused rule is listed for review with the date
//! of its last hit; retiring, deleting or extending it is a person's bulk
//! action through the policy lifecycle (`palisade_policy::lifecycle::bulk`),
//! which records one change for the whole selection. Nothing here edits a
//! policy.
//!
//! # Fail closed
//!
//! Classifying a rule as unused requires a full observation window on every
//! current group device. A file whose allow coverage cannot
//! be decided (no policy given) counts as unapproved for propagation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use palisade_policy::analysis::{self, FindingCode};
use palisade_policy::evaluate::Evaluator;
use palisade_policy::lifecycle::counters::HitReport;
use palisade_policy::model::{Date, PolicyDocument, Rule, RuleId, RuleSetId};
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use crate::apps::{Application, Evidence};

const DAY: i64 = 86_400 * 1_000_000;

fn age_days(t: Timestamp, now: Timestamp) -> i64 {
    (now.unix_micros() - t.unix_micros()).div_euclid(DAY)
}

fn within(t: Timestamp, now: Timestamp, days: i64) -> bool {
    t <= now && age_days(t, now) < days
}

/// Device counts by window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Windows {
    /// In the last day.
    pub d1: usize,
    /// In the last 7 days.
    pub d7: usize,
    /// In the last 30 days.
    pub d30: usize,
    /// Ever.
    pub all: usize,
}

/// How rare something is in the tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rarity {
    /// On one device.
    Singleton,
    /// On two devices at most ([`RARE_DEVICES`]).
    Rare,
    /// On more.
    Common,
}

/// At most this many devices is rare.
pub const RARE_DEVICES: usize = 2;

impl Rarity {
    /// The rarity of something on `devices` devices.
    #[must_use]
    pub const fn of(devices: usize) -> Self {
        match devices {
            1 => Self::Singleton,
            n if n <= RARE_DEVICES => Self::Rare,
            _ => Self::Common,
        }
    }
}

/// Prevalence of one subject: a file, a publisher, a publisher and
/// product, or an application.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Prevalence {
    /// What it is about: `sha256:…`, `publisher:…`, `product:<publisher>|<product>`
    /// or `app:<id>`.
    pub key: String,
    /// Devices it is on (seen or ran).
    pub devices_present: usize,
    /// Devices it ran or loaded on, by window.
    pub devices_executed: Windows,
    /// Enrolled groups with an observed copy.
    #[serde(default)]
    pub groups_present: BTreeSet<Uuid7>,
    /// Current published-policy evaluation for a file in each observed group.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub approval_by_group: BTreeMap<Uuid7, crate::inbox::scan::FileDecision>,
    /// Distinct users who ran it.
    pub users: usize,
    /// Executions and loads in the last 7 days, assigning aggregate counts to their last observation.
    pub executions_7d: u64,
    /// Executions and loads in the last 30 days.
    pub executions_30d: u64,
    /// The first timestamp reported by each device with dated evidence.
    #[serde(default)]
    pub first_seen_device: BTreeMap<HostId, Timestamp>,
    /// First seen anywhere in the tenant.
    pub first_seen: Option<Timestamp>,
    /// Last seen anywhere in the tenant.
    pub last_seen: Option<Timestamp>,
    /// `devices_present` over the active devices, in percent.
    pub prevalence_pct: f64,
    /// How rare it is.
    pub rarity: Rarity,
    /// Distinct files (publishers, products and applications only).
    pub distinct_files: usize,
    /// Distinct file versions (publishers, products and applications only).
    pub distinct_versions: usize,
    /// For an application: devices per version, by version text.
    pub versions: BTreeMap<String, usize>,
}

/// The tenant's prevalence tables.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PrevalenceReport {
    /// Devices with any execution or sighting in the last 30 days.
    pub active_devices: usize,
    /// Per file, by hash.
    pub files: Vec<Prevalence>,
    /// Per trusted publisher.
    pub publishers: Vec<Prevalence>,
    /// Per trusted publisher and product.
    pub products: Vec<Prevalence>,
    /// Per application.
    pub applications: Vec<Prevalence>,
}

#[derive(Default)]
struct Tally {
    groups: BTreeSet<Uuid7>,
    present: BTreeSet<HostId>,
    executed: BTreeMap<HostId, Timestamp>,
    users: BTreeSet<String>,
    e7: u64,
    e30: u64,
    first_devices: BTreeMap<HostId, Timestamp>,
    first: Option<Timestamp>,
    last: Option<Timestamp>,
    files: BTreeSet<Sha256Hex>,
    versions: BTreeSet<String>,
    by_version: BTreeMap<String, BTreeSet<HostId>>,
}

impl Tally {
    fn seen(&mut self, device: HostId, t: Option<Timestamp>) {
        if let Some(t) = t {
            self.first_devices
                .entry(device)
                .and_modify(|v| *v = (*v).min(t))
                .or_insert(t);
            self.first = Some(self.first.map_or(t, |f| f.min(t)));
            self.last = Some(self.last.map_or(t, |l| l.max(t)));
        }
    }

    fn finish(self, key: String, active: usize, now: Timestamp, group: bool) -> Prevalence {
        let count = |days: i64| {
            self.executed
                .values()
                .filter(|t| within(**t, now, days))
                .count()
        };
        let devices_present = self.present.len();
        Prevalence {
            key,
            devices_present,
            groups_present: self.groups,
            approval_by_group: BTreeMap::new(),
            devices_executed: Windows {
                d1: count(1),
                d7: count(7),
                d30: count(30),
                all: self.executed.len(),
            },
            users: self.users.len(),
            executions_7d: self.e7,
            executions_30d: self.e30,
            first_seen_device: self.first_devices,
            first_seen: self.first,
            last_seen: self.last,
            #[expect(
                clippy::cast_precision_loss,
                reason = "device counts are far below 2^52"
            )]
            prevalence_pct: if active == 0 {
                0.0
            } else {
                devices_present as f64 * 100.0 / active as f64
            },
            rarity: Rarity::of(devices_present),
            distinct_files: if group { self.files.len() } else { 0 },
            distinct_versions: if group { self.versions.len() } else { 0 },
            versions: self
                .by_version
                .into_iter()
                .map(|(v, d)| (v, d.len()))
                .collect(),
        }
    }
}

/// Every device with an execution or sighting in the last 30 days.
#[must_use]
pub fn active_devices(evidence: &Evidence, now: Timestamp) -> BTreeSet<HostId> {
    let mut out: BTreeSet<HostId> = evidence
        .executions
        .iter()
        .filter(|x| within(x.aggregate.map_or(x.at, |w| w.last), now, 30))
        .map(|x| x.device)
        .collect();
    out.extend(
        evidence
            .sightings
            .values()
            .flatten()
            .filter(|s| s.first_seen.is_some_and(|t| within(t, now, 30)))
            .map(|s| s.device),
    );
    out
}

/// The prevalence tables at `now`.
#[must_use]
pub fn prevalence(
    evidence: &Evidence,
    applications: &[Application],
    now: Timestamp,
) -> PrevalenceReport {
    prevalence_with_groups(
        evidence,
        applications,
        now,
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
}

fn file_approvals(
    sha: Sha256Hex,
    evidence: &Evidence,
    present: &BTreeSet<Uuid7>,
    groups: &BTreeMap<HostId, Uuid7>,
    evaluators: &BTreeMap<Uuid7, Option<Evaluator<'_>>>,
) -> BTreeMap<Uuid7, crate::inbox::scan::FileDecision> {
    use crate::inbox::scan::{FileDecision, decide};
    let mut locations: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for sighting in evidence.sightings.get(&sha).into_iter().flatten() {
        if let Some(group) = groups.get(&sighting.device) {
            locations.entry(*group).or_default().push(sighting.clone());
        }
    }
    present
        .iter()
        .map(|group| {
            let decision = evidence
                .files
                .get(&sha)
                .map_or(FileDecision::Unhandled, |f| {
                    decide(
                        evaluators.get(group).and_then(Option::as_ref),
                        f,
                        locations.get(group).map(Vec::as_slice).unwrap_or_default(),
                    )
                });
            (*group, decision)
        })
        .collect()
}

fn prevalence_with_groups(
    evidence: &Evidence,
    applications: &[Application],
    now: Timestamp,
    groups: &BTreeMap<HostId, Uuid7>,
    evaluators: &BTreeMap<Uuid7, Option<Evaluator<'_>>>,
) -> PrevalenceReport {
    let active = active_devices(evidence, now).len();
    let app_of: BTreeMap<Sha256Hex, &Application> = applications
        .iter()
        .flat_map(|a| a.members.iter().map(move |m| (m.sha256, a)))
        .collect();
    let mut files: BTreeMap<Sha256Hex, Tally> = BTreeMap::new();
    let mut publishers: BTreeMap<String, Tally> = BTreeMap::new();
    let mut products: BTreeMap<String, Tally> = BTreeMap::new();
    let mut apps: BTreeMap<Uuid7, Tally> = BTreeMap::new();

    let keys = |sha: &Sha256Hex| {
        let f = evidence.files.get(sha);
        let publisher = f.and_then(|f| f.publisher.clone());
        let product = f.and_then(|f| {
            Some(format!(
                "{}|{}",
                f.publisher.as_deref()?,
                f.product()?.to_owned()
            ))
        });
        let version = f.and_then(|f| f.file_version.clone());
        (publisher, product, version, app_of.get(sha).map(|a| a.id))
    };

    let all: BTreeSet<Sha256Hex> = evidence
        .files
        .keys()
        .chain(evidence.sightings.keys())
        .chain(evidence.executions.iter().map(|x| &x.sha256))
        .copied()
        .collect();
    for sha in &all {
        let (publisher, product, version, app) = keys(sha);
        let mut tallies: Vec<&mut Tally> = vec![files.entry(*sha).or_default()];
        if let Some(p) = &publisher {
            tallies.push(publishers.entry(p.clone()).or_default());
        }
        if let Some(p) = &product {
            tallies.push(products.entry(p.clone()).or_default());
        }
        if let Some(a) = app {
            tallies.push(apps.entry(a).or_default());
        }
        for t in tallies {
            t.files.insert(*sha);
            if let Some(v) = &version {
                t.versions.insert(v.clone());
            }
        }
    }
    let mut each = |sha: &Sha256Hex, f: &mut dyn FnMut(&mut Tally)| {
        let (publisher, product, _, app) = keys(sha);
        f(files.entry(*sha).or_default());
        if let Some(p) = publisher {
            f(publishers.entry(p).or_default());
        }
        if let Some(p) = product {
            f(products.entry(p).or_default());
        }
        if let Some(a) = app {
            f(apps.entry(a).or_default());
        }
    };
    for (sha, list) in &evidence.sightings {
        let version = evidence.files.get(sha).and_then(|f| f.file_version.clone());
        for s in list {
            each(sha, &mut |t| {
                t.present.insert(s.device);
                t.groups.extend(groups.get(&s.device).copied());
                t.seen(s.device, s.first_seen);
                if let Some(v) = &version {
                    t.by_version.entry(v.clone()).or_default().insert(s.device);
                }
            });
        }
    }
    for x in &evidence.executions {
        let version = evidence
            .files
            .get(&x.sha256)
            .and_then(|f| f.file_version.clone());
        each(&x.sha256, &mut |t| {
            t.present.insert(x.device);
            t.groups.extend(groups.get(&x.device).copied());
            let (first, last, count) = x.observations();
            t.seen(x.device, Some(first));
            t.seen(x.device, Some(last));
            if !x.prevented {
                let latest = t.executed.entry(x.device).or_insert(last);
                *latest = (*latest).max(last);
                if let Some(u) = &x.user {
                    t.users.insert(u.clone());
                }
                if within(last, now, 7) {
                    t.e7 = t.e7.saturating_add(count);
                }
                if within(last, now, 30) {
                    t.e30 = t.e30.saturating_add(count);
                }
            }
            if let Some(v) = &version {
                t.by_version.entry(v.clone()).or_default().insert(x.device);
            }
        });
    }
    let sort = |mut v: Vec<Prevalence>| {
        v.sort_by(|a, b| {
            b.devices_present
                .cmp(&a.devices_present)
                .then_with(|| a.key.cmp(&b.key))
        });
        v
    };
    PrevalenceReport {
        active_devices: active,
        files: sort(
            files
                .into_iter()
                .map(|(k, t)| {
                    let mut p = t.finish(format!("sha256:{k}"), active, now, false);
                    p.approval_by_group =
                        file_approvals(k, evidence, &p.groups_present, groups, evaluators);
                    p.versions.clear();
                    p
                })
                .collect(),
        ),
        publishers: sort(
            publishers
                .into_iter()
                .map(|(k, t)| {
                    let mut p = t.finish(format!("publisher:{k}"), active, now, true);
                    p.versions.clear();
                    p
                })
                .collect(),
        ),
        products: sort(
            products
                .into_iter()
                .map(|(k, t)| t.finish(format!("product:{k}"), active, now, true))
                .collect(),
        ),
        applications: sort(
            apps.into_iter()
                .map(|(k, t)| t.finish(format!("app:{k}"), active, now, true))
                .collect(),
        ),
    }
}

/// Propagation thresholds (#76 defaults).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PropagationParams {
    /// Growth of at least this many devices within the window...
    pub min_new_devices: usize,
    /// ...or of at least this share of active devices, in percent.
    pub min_new_percent: u8,
    /// The window, in hours.
    pub window_hours: u32,
}

impl PropagationParams {
    fn threshold(&self, active: usize) -> usize {
        let percent = active
            .saturating_mul(usize::from(self.min_new_percent))
            .div_ceil(100);
        self.min_new_devices.min(percent.max(1)).max(1)
    }
}

impl Default for PropagationParams {
    fn default() -> Self {
        Self {
            min_new_devices: 5,
            min_new_percent: 2,
            window_hours: 24,
        }
    }
}

/// A file spreading without approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Propagating {
    /// The file.
    pub sha256: Sha256Hex,
    /// Its file name, if known.
    pub file_name: Option<String>,
    /// Devices it reached within the window.
    pub new_devices: usize,
    /// Devices it is on in total.
    pub devices: usize,
    /// Each device's first appearance, oldest first.
    pub timeline: Vec<(Timestamp, HostId)>,
    /// Whether the policy in force blocks it, rather than leaving it
    /// unapproved.
    pub blocked: bool,
}

fn first_observations(
    evidence: &Evidence,
    now: Timestamp,
) -> BTreeMap<Sha256Hex, BTreeMap<HostId, Timestamp>> {
    let mut first: BTreeMap<Sha256Hex, BTreeMap<HostId, Timestamp>> = BTreeMap::new();
    let mut note = |sha: Sha256Hex, d: HostId, t: Timestamp| {
        if t > now {
            return;
        }
        let e = first.entry(sha).or_default().entry(d).or_insert(t);
        *e = (*e).min(t);
    };
    for x in &evidence.executions {
        note(x.sha256, x.device, x.aggregate.map_or(x.at, |w| w.first));
    }
    for (sha, list) in &evidence.sightings {
        for s in list {
            if let Some(t) = s.first_seen {
                note(*sha, s.device, t);
            }
        }
    }
    first
}

/// A tenant's earliest dated evidence for a file came from a server in the selected group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewFileFirstSeen {
    /// Newly observed file.
    pub sha256: Sha256Hex,
    /// Earliest observation anywhere in the tenant.
    pub at: Timestamp,
    /// Group members with a server-class OS at that earliest timestamp.
    pub servers: Vec<HostId>,
}

/// First sightings in the window, using all tenant evidence to establish novelty.
/// The latest OS report identifies a server; a missing OS report produces no signal.
#[must_use]
pub fn new_files_on_servers(
    evidence: &Evidence,
    group: &BTreeSet<HostId>,
    window_hours: u32,
    now: Timestamp,
) -> Vec<NewFileFirstSeen> {
    let from = now
        .unix_micros()
        .saturating_sub(i64::from(window_hours).saturating_mul(3_600_000_000));
    first_observations(evidence, now)
        .into_iter()
        .filter_map(|(sha256, sightings)| {
            let at = sightings.values().min().copied()?;
            if at.unix_micros() < from {
                return None;
            }
            let servers: Vec<_> = sightings
                .into_iter()
                .filter(|(device, first)| {
                    *first == at && group.contains(device) && evidence.is_server(*device)
                })
                .map(|(device, _)| device)
                .collect();
            (!servers.is_empty()).then_some(NewFileFirstSeen {
                sha256,
                at,
                servers,
            })
        })
        .collect()
}

/// Files with no allow coverage (or blocked) that reached at least the
/// thresholds' number of new devices in the window ending at `now`.
/// Without `current`, every file counts as unapproved.
#[must_use]
pub fn propagation(
    evidence: &Evidence,
    current: Option<&Evaluator<'_>>,
    params: &PropagationParams,
    now: Timestamp,
) -> Vec<Propagating> {
    let active = active_devices(evidence, now).len();
    let window = i64::from(params.window_hours).saturating_mul(3_600_000_000);
    let from = now.unix_micros().saturating_sub(window);
    let threshold = params.threshold(active);
    let first = first_observations(evidence, now);
    let blocked: BTreeSet<_> = evidence
        .executions
        .iter()
        .filter(|x| x.blocked && x.at <= now && x.at.unix_micros() >= from)
        .map(|x| x.sha256)
        .collect();
    let mut out = Vec::new();
    for (sha, devices) in first {
        let f = evidence.files.get(&sha);
        use crate::inbox::scan::{FileDecision, decide};
        let decision = f.map_or(FileDecision::Unhandled, |facts| {
            decide(
                current,
                facts,
                evidence
                    .sightings
                    .get(&sha)
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            )
        });
        let is_blocked = blocked.contains(&sha) || matches!(decision, FileDecision::Denied { .. });
        let audit_or_learning = current.is_none_or(|e| {
            matches!(
                e.policy().mode,
                palisade_policy::model::Mode::Audit | palisade_policy::model::Mode::Learning
            )
        });
        if !is_blocked && (!audit_or_learning || matches!(decision, FileDecision::Allowed { .. })) {
            continue;
        }
        let new_devices = devices
            .values()
            .filter(|t| t.unix_micros() >= from && **t <= now)
            .count();
        if new_devices < threshold {
            continue;
        }
        let mut timeline: Vec<(Timestamp, HostId)> =
            devices.iter().map(|(d, t)| (*t, *d)).collect();
        timeline.sort();
        out.push(Propagating {
            sha256: sha,
            file_name: f.and_then(|f| f.file_name.clone()),
            new_devices,
            devices: devices.len(),
            timeline,
            blocked: is_blocked,
        });
    }
    out.sort_by(|a, b| {
        b.new_devices
            .cmp(&a.new_devices)
            .then(a.sha256.cmp(&b.sha256))
    });
    out
}

/// What a software meter counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum MeterTarget {
    /// One file.
    Hash {
        /// Its SHA-256.
        sha256: Sha256Hex,
    },
    /// A trusted publisher's product.
    Product {
        /// The publisher.
        publisher: String,
        /// The product name.
        product: String,
    },
    /// An application's files.
    Application {
        /// Its ID.
        id: Uuid7,
    },
    /// A file name, optionally under a directory (case-insensitive).
    FileName {
        /// The name.
        name: String,
        /// Only under this directory, if given.
        directory: Option<String>,
    },
}

/// How much the observed process intervals establish about concurrent use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConcurrencyCoverage {
    /// No attributable, completed interval overlapped the window.
    #[default]
    Unknown,
    /// Peak over the completed intervals. Other processes may also have run.
    ObservedLowerBound,
}

/// A software meter's report over a window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterReport {
    /// The files the meter matched.
    pub files: Vec<Sha256Hex>,
    /// Executions in the window (module loads are not executions).
    pub executions: u64,
    /// Occurrences in batches crossing a requested interval boundary. The wire
    /// format has no individual timestamps. Such batches count at their last observation.
    #[serde(default)]
    pub boundary_occurrences: u64,
    /// Distinct users.
    pub unique_users: usize,
    /// The most users observed on one day. Batch counts belong to their last observed day.
    pub peak_daily_users: usize,
    /// Maximum distinct SIDs with overlapping observed process lifetimes.
    #[serde(default)]
    pub peak_concurrent_users: Option<usize>,
    /// Whether paired process evidence supplied a lower bound.
    #[serde(default)]
    pub concurrency_coverage: ConcurrencyCoverage,
    /// Executions per day, by the day's first second (Unix seconds).
    pub by_day: BTreeMap<i64, u64>,
    /// Executions per user.
    pub by_user: BTreeMap<String, u64>,
    /// Executions per device.
    pub by_device: BTreeMap<String, u64>,
    /// Executions attributed to enrolled groups by the server.
    #[serde(default)]
    pub by_group: BTreeMap<Uuid7, u64>,
}

fn meter_files(
    target: &MeterTarget,
    evidence: &Evidence,
    applications: &[Application],
) -> BTreeSet<Sha256Hex> {
    match target {
        MeterTarget::Hash { sha256 } => [*sha256].into(),
        MeterTarget::Product { publisher, product } => evidence
            .files
            .iter()
            .filter(|(_, f)| f.matches_product(publisher, product))
            .map(|(s, _)| *s)
            .collect(),
        MeterTarget::Application { id } => applications
            .iter()
            .filter(|a| a.id == *id)
            .flat_map(|a| a.members.iter().map(|m| m.sha256))
            .collect(),
        MeterTarget::FileName { name, directory } => {
            let matches = file_name_matcher(name, directory.as_deref());
            evidence
                .sightings
                .iter()
                .filter(|(_, list)| list.iter().any(|s| s.path.as_deref().is_some_and(&matches)))
                .map(|(s, _)| *s)
                .collect()
        }
    }
}

impl MeterTarget {
    pub(crate) fn path_matcher(&self) -> Option<impl Fn(&str) -> bool> {
        match self {
            Self::FileName { name, directory } => {
                Some(file_name_matcher(name, directory.as_deref()))
            }
            _ => None,
        }
    }
}

fn file_name_matcher(name: &str, directory: Option<&str>) -> impl Fn(&str) -> bool {
    let name = name.to_lowercase();
    let normalize = |path: &str| path.to_lowercase().replace('/', "\\");
    let directory = directory.map(|dir| normalize(dir.trim_end_matches(['\\', '/'])));
    move |path| {
        let path = normalize(path);
        let (folder, file) = path
            .rsplit_once('\\')
            .map_or((None, path.as_str()), |(dir, file)| (Some(dir), file));
        file == name
            && directory.as_ref().is_none_or(|dir| {
                folder.is_some_and(|f| {
                    f == dir
                        || f.strip_prefix(dir)
                            .is_some_and(|suffix| suffix.starts_with('\\'))
                })
            })
    }
}

fn observed_peak(
    target: &MeterTarget,
    files: &mut BTreeSet<Sha256Hex>,
    evidence: &Evidence,
    from: Timestamp,
    until: Timestamp,
) -> Option<usize> {
    let path_filter = target.path_matcher();
    let mut endpoints = Vec::new();
    for (start, end) in evidence.lifetimes.intervals() {
        let (left, right) = (from.max(start.at), until.min(end));
        if left >= right {
            continue;
        }
        let matches = match &path_filter {
            Some(matches_path) => start.path.as_deref().is_some_and(matches_path),
            None => start.image.is_some_and(|hash| files.contains(&hash)),
        };
        if matches {
            if path_filter.is_some() {
                files.extend(start.image);
            }
            endpoints.push((left, true, &start.user));
            endpoints.push((right, false, &start.user));
        }
    }
    // Exits sort before starts at the same instant for half-open intervals.
    endpoints.sort_unstable();
    let mut active = BTreeMap::new();
    let mut peak = None;
    for (_, entering, sid) in endpoints {
        if entering {
            *active.entry(sid).or_insert(0usize) += 1;
            peak = peak.max(Some(active.len()));
        } else if let std::collections::btree_map::Entry::Occupied(mut entry) = active.entry(sid) {
            *entry.get_mut() -= 1;
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
    peak
}

/// Meters `target` over `[from, until)`.
#[must_use]
pub fn meter(
    target: &MeterTarget,
    evidence: &Evidence,
    applications: &[Application],
    from: Timestamp,
    until: Timestamp,
) -> MeterReport {
    meter_for_files(
        target,
        meter_files(target, evidence, applications),
        evidence,
        from,
        until,
    )
}

/// Count an already scoped set of meter files using the same observation rules.
pub(crate) fn meter_for_files(
    target: &MeterTarget,
    mut files: BTreeSet<Sha256Hex>,
    evidence: &Evidence,
    from: Timestamp,
    until: Timestamp,
) -> MeterReport {
    let mut r = MeterReport::default();
    let mut users = BTreeSet::new();
    let mut daily: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
    let matches_path = target.path_matcher();
    for x in evidence
        .executions
        .iter()
        .filter(|x| !x.prevented && !x.load)
    {
        let (first, last, count) = x.observations();
        if from >= until || first >= until || last < from {
            continue;
        }
        if let Some(matches) = &matches_path {
            if !x.path.as_deref().is_some_and(matches) {
                continue;
            }
            files.insert(x.sha256);
        } else if !files.contains(&x.sha256) {
            continue;
        }
        if first < from || last >= until {
            r.boundary_occurrences = r.boundary_occurrences.saturating_add(count);
        }
        if last >= until {
            continue;
        }
        r.executions = r.executions.saturating_add(count);
        let day = last.unix_micros().div_euclid(DAY) * 86_400;
        let per_day = r.by_day.entry(day).or_default();
        *per_day = per_day.saturating_add(count);
        let per_device = r.by_device.entry(x.device.0.to_string()).or_default();
        *per_device = per_device.saturating_add(count);
        if let Some(u) = &x.user {
            users.insert(u.clone());
            let per_user = r.by_user.entry(u.clone()).or_default();
            *per_user = per_user.saturating_add(count);
            daily.entry(day).or_default().insert(u.clone());
        }
    }
    r.peak_concurrent_users = observed_peak(target, &mut files, evidence, from, until);
    r.files = files.into_iter().collect();
    if r.peak_concurrent_users.is_some() {
        r.concurrency_coverage = ConcurrencyCoverage::ObservedLowerBound;
    }
    r.unique_users = users.len();
    r.peak_daily_users = daily.values().map(BTreeSet::len).max().unwrap_or(0);
    r
}

pub(crate) fn csv_field(s: &str) -> String {
    // Quote every field, double inner quotes, and keep spreadsheet formula
    // characters from being interpreted.
    let s = if s.starts_with(['\t', '\r', '\n']) || s.trim_start().starts_with(['=', '+', '-', '@'])
    {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    format!("\"{}\"", s.replace('"', "\"\""))
}

impl MeterReport {
    /// Single-row software meter totals, including the coverage of the observed peak.
    #[must_use]
    pub fn summary_csv(&self) -> String {
        let peak = self
            .peak_concurrent_users
            .map(|n| n.to_string())
            .unwrap_or_default();
        let coverage = match self.concurrency_coverage {
            ConcurrencyCoverage::Unknown => "unknown",
            ConcurrencyCoverage::ObservedLowerBound => "observed_lower_bound",
        };
        format!(
            "executions,unique_users,peak_daily_users,peak_concurrent_users,concurrency_coverage\n{},{},{},{peak},{coverage}\n",
            self.executions, self.unique_users, self.peak_daily_users
        )
    }

    /// The report as CSV: one row per day, user and device.
    #[must_use]
    pub fn to_csv(&self) -> String {
        let mut out = String::from("\"dimension\",\"key\",\"executions\"\n");
        for (d, n) in &self.by_day {
            let _ = writeln!(out, "\"day\",\"{d}\",\"{n}\"");
        }
        for (u, n) in &self.by_user {
            let _ = writeln!(out, "\"user\",{},\"{n}\"", csv_field(u));
        }
        for (d, n) in &self.by_device {
            let _ = writeln!(out, "\"device\",{},\"{n}\"", csv_field(d));
        }
        for (g, n) in &self.by_group {
            let _ = writeln!(out, "\"group\",\"{g}\",\"{n}\"");
        }
        out
    }
}

/// One rule's usage, merged across devices and reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleUsage {
    /// The last match on any device.
    pub last_hit: Option<Timestamp>,
    /// Hits in the last 7 days.
    pub hits_7d: u64,
    /// Hits in the last 30 days.
    pub hits_30d: u64,
    /// Hits in the last 90 days.
    pub hits_90d: u64,
    /// Devices that reported a hit.
    pub devices_hit: usize,
    /// The common observation window on all current group devices.
    #[serde(default)]
    pub coverage: Option<ObservationWindow>,
    /// Latest report of positive counters without a usable match time.
    #[serde(default)]
    pub undated_hit_report: Option<Timestamp>,
}

/// Intersection of device counter lifetimes for this policy revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationWindow {
    /// Latest start among the devices.
    pub since: Timestamp,
    /// Earliest latest report among the devices.
    pub through: Timestamp,
}

/// One device's hit report, as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceHits {
    /// The device.
    pub device: HostId,
    /// Its report.
    pub report: HitReport,
}

fn proto_time(t: palisade_policy::model::Timestamp) -> Option<Timestamp> {
    Timestamp::from_unix_micros(t.0.checked_mul(1_000_000)?)
}

/// Merges hit reports into per-rule usage at `now`. Each report's
/// `hits_since_report` is counted at the report's time; snapshots
/// (restored counters, not new hits) are skipped. Use [`group_usage`] to
/// establish observation coverage for a hygiene review.
#[must_use]
pub fn usage(reports: &[DeviceHits], now: Timestamp) -> BTreeMap<RuleId, RuleUsage> {
    let mut usage = UsageTotals::default();
    for r in reports {
        usage.record(r.device, &r.report, now);
    }
    usage.finish()
}

#[derive(Default)]
struct UsageTotals {
    rules: BTreeMap<RuleId, RuleUsage>,
    devices: BTreeMap<RuleId, BTreeSet<HostId>>,
}

impl UsageTotals {
    fn record(&mut self, device: HostId, report: &HitReport, now: Timestamp) {
        let Some(at) = proto_time(report.at) else {
            return;
        };
        if report.snapshot || at > now {
            return;
        }
        for h in &report.rules {
            let u = self.rules.entry(h.rule_id).or_default();
            if within(at, now, 7) {
                u.hits_7d = u.hits_7d.saturating_add(h.hits_since_report);
            }
            if within(at, now, 30) {
                u.hits_30d = u.hits_30d.saturating_add(h.hits_since_report);
            }
            if within(at, now, 90) {
                u.hits_90d = u.hits_90d.saturating_add(h.hits_since_report);
            }
            if let Some(t) = h.last_matched_at.and_then(proto_time).filter(|t| *t <= at) {
                u.last_hit = Some(u.last_hit.map_or(t, |l| l.max(t)));
            } else if h.hits_total > 0 || h.hits_since_report > 0 {
                u.undated_hit_report = Some(u.undated_hit_report.map_or(at, |l| l.max(at)));
            }
            if h.hits_total > 0 {
                self.devices.entry(h.rule_id).or_default().insert(device);
            }
        }
    }

    fn finish(mut self) -> BTreeMap<RuleId, RuleUsage> {
        for (id, devices) in self.devices {
            if let Some(rule) = self.rules.get_mut(&id) {
                rule.devices_hit = devices.len();
            }
        }
        self.rules
    }
}

/// Accumulates one group's history incrementally. Keep only the identity and
/// coverage of each member's latest report so PostgreSQL can stream large reports.
pub(crate) struct GroupUsage<'a, K> {
    doc: &'a PolicyDocument,
    members: &'a BTreeSet<HostId>,
    now: Timestamp,
    usage: UsageTotals,
    latest: BTreeMap<HostId, LatestReport<K>>,
    coverage_floor: Option<Timestamp>,
}

struct LatestReport<K> {
    at: palisade_policy::model::Timestamp,
    identity: K,
    coverage: Option<ObservationWindow>,
}

impl<'a, K: Eq> GroupUsage<'a, K> {
    pub(crate) fn new(
        doc: &'a PolicyDocument,
        members: &'a BTreeSet<HostId>,
        now: Timestamp,
    ) -> Self {
        Self {
            doc,
            members,
            now,
            usage: UsageTotals::default(),
            latest: BTreeMap::new(),
            coverage_floor: None,
        }
    }

    pub(crate) fn require_observation_after(&mut self, at: palisade_policy::model::Timestamp) {
        if let Some(at) = proto_time(at) {
            self.coverage_floor = Some(self.coverage_floor.map_or(at, |t| t.max(at)));
        }
    }

    pub(crate) fn record(
        &mut self,
        device: HostId,
        report: &HitReport,
        identity: K,
        current_membership: bool,
    ) {
        if report.policy_id == self.doc.policy.id {
            self.usage.record(device, report, self.now);
        }
        if !current_membership || !self.members.contains(&device) {
            return;
        }
        if let Some(previous) = self.latest.get_mut(&device) {
            if previous.at == report.at && previous.identity != identity {
                previous.coverage = None;
            }
            if previous.at >= report.at {
                return;
            }
        }
        let cadence = i64::from(self.doc.policy.governance.counter_report_hours) * 3_600_000_000;
        let coverage = report
            .observed_since
            .and_then(proto_time)
            .zip(proto_time(report.at))
            .filter(|(start, end)| {
                !report.snapshot
                    && report.policy_id == self.doc.policy.id
                    && report.revision == self.doc.policy.revision
                    && start <= end
                    && *end <= self.now
                    && self.now.unix_micros() - end.unix_micros() <= cadence
            })
            .map(|(since, through)| ObservationWindow { since, through });
        self.latest.insert(
            device,
            LatestReport {
                at: report.at,
                identity,
                coverage,
            },
        );
    }

    pub(crate) fn finish(self) -> BTreeMap<RuleId, RuleUsage> {
        let mut usage = self.usage.finish();
        let mut since = None;
        let mut through = self.now;
        for device in self.members {
            let Some(w) = self.latest.get(device).and_then(|r| r.coverage) else {
                return usage;
            };
            since = Some(since.map_or(w.since, |t: Timestamp| t.max(w.since)));
            through = through.min(w.through);
        }
        if let Some(since) = since.filter(|t| *t <= through) {
            let since = self.coverage_floor.map_or(since, |floor| floor.max(since));
            if since > through {
                return usage;
            }
            let window = ObservationWindow { since, through };
            for set in &self.doc.rule_sets {
                if self.doc.policy.rule_sets.contains(&set.id) {
                    for rule in &set.rules {
                        if rule.enabled
                            && !matches!(rule.action, palisade_policy::model::Action::Defer {})
                        {
                            usage.entry(rule.id).or_default().coverage = Some(window);
                        }
                    }
                }
            }
        }
        usage
    }
}

/// Usage of one policy across revisions, and coverage from the most recent
/// live report on every enrolled device. A newer restart snapshot or different
/// policy/revision, ambiguous clock, stale device or legacy report breaks coverage.
/// Supply all reports from this tenant and group, across policies and revisions.
#[must_use]
pub fn group_usage<'a>(
    doc: &PolicyDocument,
    reports: impl Iterator<Item = &'a DeviceHits>,
    devices: &BTreeSet<HostId>,
    now: Timestamp,
) -> BTreeMap<RuleId, RuleUsage> {
    let mut usage = GroupUsage::new(doc, devices, now);
    for r in reports {
        usage.record(r.device, &r.report, &r.report, true);
    }
    usage.finish()
}

/// A hygiene flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Flag {
    /// No hit for the unused threshold.
    Unused,
    /// Past its `review_by` date.
    Stale,
    /// The policy assistant finds it broad: a broad wildcard, a
    /// restricted publisher, a user-writable path, a weak identity.
    OverBroad,
    /// Another rule always decides first, or it duplicates one.
    Redundant,
    /// An expired temporary allow or exception remains enabled in the document.
    ExceptionAgeing,
    /// It covers a file now flagged as risky.
    RiskyCoverage,
}

/// Hygiene settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HygieneParams {
    /// A rule without a hit for this many days is unused.
    pub unused_days: i64,
}

impl Default for HygieneParams {
    fn default() -> Self {
        Self { unused_days: 90 }
    }
}

/// One rule's hygiene.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHygiene {
    /// Its rule set.
    pub rule_set_id: RuleSetId,
    /// The rule.
    pub rule_id: RuleId,
    /// Its name.
    pub name: String,
    /// Its usage.
    pub usage: RuleUsage,
    /// Whether there is sufficient evidence to classify the rule's use.
    #[serde(default)]
    pub activity: RuleActivity,
    /// Effective UTC review date. Unknown when no authoritative date is available.
    #[serde(default)]
    pub review_due: Option<Date>,
    /// Its flags; empty for a healthy rule.
    pub flags: Vec<Flag>,
    /// Why, one note per flag.
    pub notes: Vec<String>,
}

/// Activity during the requested lookback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleActivity {
    /// At least one confirmed match during the lookback.
    Matched,
    /// Sufficient coverage with no match during the requested lookback ending at `through`.
    Unused,
    /// Missing, short, stale or ambiguous history.
    #[default]
    Unknown,
}

impl RuleUsage {
    fn activity(&self, days: i64, now: Timestamp) -> RuleActivity {
        if self.last_hit.is_some_and(|t| within(t, now, days)) {
            return RuleActivity::Matched;
        }
        if let Some(w) = self.coverage
            && age_days(w.since, w.through) >= days
            && self
                .last_hit
                .into_iter()
                .chain(self.undated_hit_report)
                .all(|t| age_days(t, w.through) >= days)
        {
            return RuleActivity::Unused;
        }
        RuleActivity::Unknown
    }
}

/// The hygiene report: every enabled rule of the policy, flagged rules
/// first. A report for review only; see the module docs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneReport {
    /// The rules.
    pub rules: Vec<RuleHygiene>,
    /// How many are unused.
    pub unused: usize,
}

/// The hygiene of `doc`'s enabled rules at `now`. `risky` is the set of
/// files now flagged risky (a vulnerability match, a revoked signer, a
/// reputation change or a catalogue risk rating at or over the tenant's
/// threshold); `evidence` gives their facts, so the rules that would allow
/// them can be found.
#[must_use]
pub fn hygiene(
    doc: &PolicyDocument,
    usage: &BTreeMap<RuleId, RuleUsage>,
    risky: &BTreeSet<Sha256Hex>,
    evidence: &Evidence,
    params: &HygieneParams,
    now: Timestamp,
) -> HygieneReport {
    hygiene_with_review_dates(doc, usage, risky, evidence, params, now, analysis::due).0
}

pub(crate) fn hygiene_with_review_dates(
    doc: &PolicyDocument,
    usage: &BTreeMap<RuleId, RuleUsage>,
    risky: &BTreeSet<Sha256Hex>,
    evidence: &Evidence,
    params: &HygieneParams,
    now: Timestamp,
    due: impl Fn(&Rule) -> Option<Date>,
) -> (HygieneReport, bool) {
    let secs = now.unix_micros().div_euclid(1_000_000);
    let findings = analysis::analyse(
        doc,
        &analysis::Facts::default(),
        palisade_policy::model::Timestamp(secs),
    );
    let today = Date(now.unix_micros().div_euclid(DAY));
    let mut flagged: BTreeMap<RuleId, Vec<(Flag, String)>> = BTreeMap::new();
    for f in &findings {
        let flag = match f.code {
            FindingCode::BroadWildcard
            | FindingCode::RestrictedPublisherBroad
            | FindingCode::UserWritablePathAllow
            | FindingCode::WeakIdentity => Flag::OverBroad,
            FindingCode::Shadowed | FindingCode::DuplicateRule => Flag::Redundant,
            _ => continue,
        };
        if let Some(r) = f.rule_refs.first() {
            flagged
                .entry(r.rule_id)
                .or_default()
                .push((flag, f.message.clone()));
        }
    }
    let mut risk_assessed = true;
    // Risky coverage: evaluate each rule alone against each risky file.
    for set in &doc.rule_sets {
        for rule in set
            .rules
            .iter()
            .filter(|r| r.enabled && r.action.kind().permits())
        {
            if risky.is_empty() {
                break;
            }
            let Ok(validated) = crate::recommend::draft::validate(std::slice::from_ref(rule))
            else {
                risk_assessed = false;
                continue;
            };
            let Ok(e) = Evaluator::new(&validated) else {
                risk_assessed = false;
                continue;
            };
            let hits: Vec<&Sha256Hex> = risky
                .iter()
                .filter(|s| {
                    evidence
                        .files
                        .get(s)
                        .is_some_and(|f| crate::recommend::draft::allows(&e, f, None))
                })
                .collect();
            if let Some(first) = hits.first() {
                flagged.entry(rule.id).or_default().push((
                    Flag::RiskyCoverage,
                    format!("allows {} risky file(s), such as {first}", hits.len()),
                ));
            } else if risk_assessed {
                risk_assessed = excludes_risky_files(rule, risky, evidence);
            }
        }
    }
    let mut rules = Vec::new();
    for set in &doc.rule_sets {
        for rule in set.rules.iter().filter(|r| r.enabled) {
            let u = usage.get(&rule.id).cloned().unwrap_or_default();
            let mut notes: Vec<(Flag, String)> = flagged.remove(&rule.id).unwrap_or_default();
            let activity = u.activity(params.unused_days, now);
            if activity == RuleActivity::Unused {
                notes.push((
                    Flag::Unused,
                    match u.last_hit {
                        Some(t) => format!("last hit {} days ago", age_days(t, now)),
                        None => format!("no hit during {} observed days", params.unused_days),
                    },
                ));
            }
            if rule.action.kind().permits()
                && rule.expires_at.is_some_and(|expiry| expiry.0 <= secs)
            {
                notes.push((
                    Flag::ExceptionAgeing,
                    "enabled allow past its expiry".to_owned(),
                ));
            }
            let review_due = due(rule);
            if review_due.is_some_and(|d| d < today) {
                notes.push((Flag::Stale, "past its review date".to_owned()));
            }
            notes.sort();
            notes.dedup_by(|a, b| a.0 == b.0);
            rules.push(RuleHygiene {
                rule_set_id: set.id,
                rule_id: rule.id,
                name: rule.name.clone(),
                usage: u,
                activity,
                review_due,
                flags: notes.iter().map(|n| n.0).collect(),
                notes: notes.into_iter().map(|n| n.1).collect(),
            });
        }
    }
    rules.sort_by(|a, b| {
        b.flags
            .len()
            .cmp(&a.flags.len())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    (
        HygieneReport {
            unused: rules
                .iter()
                .filter(|r| r.flags.contains(&Flag::Unused))
                .count(),
            rules,
        },
        risk_assessed,
    )
}

/// A missing path, signer or execution context cannot establish a negative.
fn excludes_risky_files(rule: &Rule, risky: &BTreeSet<Sha256Hex>, evidence: &Evidence) -> bool {
    use crate::recommend::draft;
    use palisade_policy::{
        condition::CompiledMatch,
        ops::{EvalContext, Tri},
    };

    let Ok(tree) = CompiledMatch::compile(&rule.match_) else {
        return false;
    };
    let context = EvalContext {
        action: rule.action.kind(),
        variables: &Default::default(),
        context: &Default::default(),
    };
    risky.iter().all(|hash| {
        let Some(file) = evidence.files.get(hash) else {
            return false;
        };
        let Some(kind) = draft::object_type(file) else {
            return false;
        };
        (!rule.object_types.is_empty() && !rule.object_types.contains(&kind))
            || tree.eval(&draft::object_facts(file, None), &context).result == Tri::NoMatch
    })
}

pub mod alerts;
pub mod inventory;
pub(crate) mod inventory_alerts;
pub(crate) mod pg_propagation;
pub mod rarity;
pub(crate) mod retirement;
pub mod routes;

#[cfg(test)]
mod tests;
