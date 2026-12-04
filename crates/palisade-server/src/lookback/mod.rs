//! Lookback analysis, the simulated-deny view and the enforcement
//! readiness report (#71): what enforce mode would have blocked, replayed
//! from recorded events.
//!
//! [`analyse`] takes the decision events a scope of devices recorded over
//! a window and replays each one through `palisade_policy`'s simulator,
//! the evaluator the agent runs, against a policy: the group's published
//! policy, or a draft that is not published yet. It reports:
//!
//! - **Simulated denies.** Every event the policy would block in enforce
//!   mode but the device's mode let run (`would_block`, `simulated: true`),
//!   kept apart from events the policy blocks outright (`blocked`), and
//!   grouped by item (SHA-256, else path), publisher, directory and object
//!   class, so script and library would-blocks are separate from
//!   executables.
//! - **Readiness, per device and for the scope.** Each device's observation
//!   days, would-blocks (total and per day), distinct would-block items,
//!   the share of its executions an allow rule covers, its top blockers,
//!   and `ready` with the reasons it is not. The scope rolls this up into
//!   the share of devices ready.
//! - **A diff against a candidate.** With a candidate policy the same
//!   events are run under both, and the items the candidate newly blocks
//!   or newly allows are listed.
//! - **Replay determinism.** Events recorded under the same policy revision
//!   are checked against the replay: a mismatch means the recorded facts
//!   were not enough to reproduce the decision.
//!
//! The replay mapping, and what it leaves unknown, is [`replay`]. Reports
//! are kept behind [`store::ReportStore`], in memory for development and
//! in Postgres ([`store::PgReports`], migration `0003`).
//!
//! # Fail closed
//!
//! A device is ready only when every condition holds: at least
//! `min_observation_days` days with events, and would-blocks and distinct
//! would-block items per observed day within their limits. A device with
//! too few days is `insufficient_data`, never ready. Facts an event did not
//! record are unknown in the replay, so an allow rule that needs them does
//! not apply and the event counts as a would-block: missing facts can only
//! over-report would-blocks.

mod export;
mod journal;
pub use journal::analyse_journal;
pub mod policy_test;
pub mod postgres;
pub mod replay;
pub mod routes;
mod scratch;
pub mod store;

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::decision::{Decision, Outcome, ReasonCode};
use palisade_policy::mode::machine::Governance;
use palisade_policy::model::PolicyDocument;
use palisade_policy::scope::{NoLibrary, ScopeLibrary};
use palisade_policy::trace::simulate::{
    Candidate, Change, DiffSummary, FactsSnapshot, SimOutcome, Simulator,
};
pub use palisade_policy::trace::simulate::{
    FidelityAccumulator, FidelityIndex, UnsimulatableRule, mode_source_of,
};
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, HostId};
use serde::{Deserialize, Serialize};

use crate::apps::Evidence;
use crate::inbox::{self, scan::Coverage};

/// The most items listed in each top list.
pub const MAX_TOP: usize = 25;
/// The most top blockers listed per device.
pub const MAX_DEVICE_BLOCKERS: usize = 5;
/// The most items listed in a candidate diff, per direction.
pub const MAX_DIFF_ITEMS: usize = 100;
/// The longest lookback window, in days.
pub const MAX_PERIOD_DAYS: u32 = 90;

/// Most replayable events accepted in one historical report.
pub const MAX_REPLAY_EVENTS: usize = 10_000_000;
const PAGE_SIZE: std::num::NonZeroUsize = std::num::NonZeroUsize::MIN.saturating_add(2047);

const DAY: i64 = 86_400;

/// The readiness thresholds (#71). Every field has the issue's default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReadinessParams {
    /// The lookback window, in days: 1 to [`MAX_PERIOD_DAYS`].
    pub period_days: u32,
    /// A device is ready with at most this many would-blocks per observed
    /// day, on average.
    pub max_would_blocks_per_device_per_day: u32,
    /// A device is ready with at most this many distinct would-block items
    /// per observed day, on average.
    pub max_distinct_new_items_per_day: u32,
    /// A device with events on fewer days is `insufficient_data`.
    pub min_observation_days: u32,
    /// Optional cap on unresolved inbox triage items per device (#71, #79).
    /// When set, any device above this limit is marked
    /// [`NotReady::UnresolvedTriageItems`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unresolved_triage_items: Option<u64>,
}

impl Default for ReadinessParams {
    fn default() -> Self {
        Self {
            period_days: 14,
            max_would_blocks_per_device_per_day: 2,
            max_distinct_new_items_per_day: 2,
            min_observation_days: 7,
            max_unresolved_triage_items: None,
        }
    }
}

/// Why an analysis could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnalysisError {
    /// A parameter is out of range.
    Params(String),
    /// More events than one run replays: narrow the scope or the window.
    TooManyEvents(usize),
    /// A recorded journal entry could not be read.
    Journal(String),
    /// Local temporary replay storage is unavailable.
    Storage(String),
    /// The policy or the candidate cannot be used.
    Policy(String),
}

impl std::fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Params(m) | Self::Policy(m) | Self::Storage(m) | Self::Journal(m) => {
                f.write_str(m)
            }
            Self::TooManyEvents(n) => write!(
                f,
                "{n} events are more than one analysis replays ({MAX_REPLAY_EVENTS}); narrow the scope or the window"
            ),
        }
    }
}

impl std::error::Error for AnalysisError {}

/// What to analyse.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The policy the events are replayed against.
    pub policy: &'a ValidatedPolicy,
    /// The library sets the policy's scopes read, if any.
    pub library: Option<&'a dyn ScopeLibrary>,
    /// A candidate to compare with, such as an edited draft.
    pub candidate: Option<PolicyDocument>,
    /// The devices in scope. Events of other devices are ignored.
    pub devices: BTreeSet<HostId>,
    /// The end of the window, in seconds since the Unix epoch (exclusive).
    pub until: i64,
    /// The thresholds.
    pub params: ReadinessParams,
    /// Optional per-device count of unresolved inbox triage items (#71, #79).
    pub unresolved_triage_by_device: BTreeMap<HostId, u64>,
    /// Optional application-inbox policy coverage snapshot (#79).
    pub inbox_coverage: Option<Coverage>,
}

/// Would-blocks and blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Events replayed.
    pub events: u64,
    /// Enforce mode would block them, but the device's mode let them run
    /// (`simulated: true`).
    pub would_block: u64,
    /// The policy blocks them in the device's own mode (`simulated:
    /// false`).
    pub blocked: u64,
}

/// A UTC day's decision events replayed under the selected policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Daily {
    /// Number of replayable events, including simulated and enforced blocks.
    #[serde(flatten)]
    pub totals: Totals,
    /// Events decided by an explicit allow rule.
    pub allowed_by_rule: u64,
}

/// One item: a file, by its best identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Item {
    /// `sha256:<hex>`, or `path:<path>` when the event has no hash.
    pub key: String,
    /// The object class.
    pub object_type: String,
    /// The publisher of its first signature, if the event recorded one.
    pub publisher: Option<String>,
    /// A path it was seen at.
    pub path: Option<String>,
    /// Would-blocks and blocks.
    pub totals: Totals,
    /// On how many devices.
    pub devices: u64,
    /// The first and last time it was seen, in seconds.
    pub first_seen: i64,
    /// See `first_seen`.
    pub last_seen: i64,
    /// The rule that would block it, or `null` for the implicit deny.
    pub rule_id: Option<String>,
    /// Whether this item has simulated denies (`would_block > 0`).
    pub simulated: bool,
    /// Deterministic decision trace reference for a representative event.
    pub decision_trace_ref: Option<String>,
    /// Distinct deciding rule IDs seen for this item (empty for implicit deny).
    pub rule_ids: Vec<String>,
    /// Source of the effective enforcement mode for the representative event.
    pub mode_source: Option<String>,
}

/// A count for one key of a grouping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Group {
    /// The publisher or directory.
    pub key: String,
    /// Would-blocks and blocks.
    pub totals: Totals,
    /// Distinct items.
    pub items: u64,
}

/// Why a device is not ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotReady {
    /// Events on fewer than `min_observation_days` days: new or offline.
    InsufficientData,
    /// More would-blocks per observed day than allowed.
    TooManyWouldBlocks,
    /// More distinct would-block items per observed day than allowed.
    TooManyNewItems,
    /// More unresolved inbox triage items than `max_unresolved_triage_items` (#71, #79).
    UnresolvedTriageItems,
}

/// One device.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DeviceReport {
    /// The device.
    pub device_id: String,
    /// Would-blocks and blocks.
    pub totals: Totals,
    /// Days with at least one event.
    pub observation_days: u32,
    /// Would-blocks per observed day.
    pub would_block_per_day: f64,
    /// Distinct would-block items.
    pub distinct_items: u64,
    /// The share of its events an explicit allow rule decided, 0 to 1.
    pub coverage: f64,
    /// The items with the most would-blocks.
    pub top_blockers: Vec<String>,
    /// Unresolved inbox triage items affecting this device (#71, #79).
    pub unresolved_triage_items: u64,
    /// Every condition holds.
    pub ready: bool,
    /// The conditions that do not.
    pub reasons: Vec<NotReady>,
}

/// The items a candidate changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CandidateDiff {
    /// The candidate's revision.
    pub revision: Option<u64>,
    /// The counts.
    pub summary: DiffSummary,
    /// Items it newly blocks, at most [`MAX_DIFF_ITEMS`].
    pub newly_blocked: Vec<String>,
    /// Items it newly allows, at most [`MAX_DIFF_ITEMS`].
    pub newly_allowed: Vec<String>,
}

/// The report.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Report {
    /// The policy's ID and revision.
    pub policy: (String, u64),
    /// The window, in seconds: `[from, until)`.
    pub window: (i64, i64),
    /// The thresholds.
    pub params: ReadinessParams,
    /// Every decision event replayed.
    pub totals: Totals,
    /// UTC day starts in Unix seconds. Includes only days with replayable events.
    pub by_day: BTreeMap<i64, Daily>,
    /// Per object class (`executable`, `library`, `script.powershell` ...).
    pub by_class: BTreeMap<String, Totals>,
    /// Events whose facts could not be read, not counted above.
    pub unreplayable: u64,
    /// Events whose recorded and replayed outcomes differ for the same revision.
    /// A recorded policy ID, when present, must also match.
    pub replay_mismatches: u64,
    /// The items with the most would-blocks, then blocks.
    pub top_items: Vec<Item>,
    /// By publisher (`(unsigned or unknown)` when there is none).
    pub by_publisher: Vec<Group>,
    /// By directory.
    pub by_directory: Vec<Group>,
    /// The devices in scope with events, by device ID.
    pub devices: Vec<DeviceReport>,
    /// Devices in scope with no event in the window.
    pub devices_without_events: Vec<String>,
    /// Ready devices.
    pub devices_ready: u64,
    /// Devices that are `insufficient_data`, including those without
    /// events.
    pub devices_insufficient_data: u64,
    /// The share of devices in scope that are ready, 0 to 1.
    pub ready_share: f64,
    /// The share of events an explicit allow rule decided, 0 to 1.
    pub coverage: f64,
    /// Optional application-inbox policy coverage snapshot (#79).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_coverage: Option<Coverage>,
    /// The diff against the candidate, if one was given.
    pub candidate: Option<CandidateDiff>,
    /// Active policy rules that relied on runtime facts absent from one or
    /// more replayed events (`unsimulatable`, #71).
    #[serde(default)]
    pub unsimulatable_rules: Vec<UnsimulatableRule>,
}

impl Report {
    /// Whether every device in scope is ready.
    #[must_use]
    pub fn all_ready(&self) -> bool {
        self.devices_without_events.is_empty()
            && !self.devices.is_empty()
            && self.devices.iter().all(|d| d.ready)
    }

    /// Whether a move to `enforce` mode requires an explicit `readiness_ack`
    /// under the #69 mode transition machine.
    #[must_use]
    pub fn readiness_ack_required(&self) -> bool {
        !self.all_ready()
    }

    /// Projects this readiness report onto a #69 mode-transition [`Governance`]
    /// configuration.
    ///
    /// Monotonically fail-closed: if `base.readiness_ack_required` is already
    /// `true`, it remains `true` even when this report is ready.
    #[must_use]
    pub fn governance(&self, base: Governance) -> Governance {
        Governance {
            readiness_ack_required: base.readiness_ack_required || self.readiness_ack_required(),
            ..base
        }
    }
}

/// Counts unresolved inbox triage items (`Open`, `AwaitingPolicy`, or
/// `Snoozed`) affecting each device in `evidence` (#71, #79).
///
/// Each unresolved inbox item is counted at most once per device, even if the
/// device has multiple files belonging to that item.
#[must_use]
pub fn unresolved_triage_by_device(
    items: &[inbox::Item],
    evidence: &Evidence,
) -> BTreeMap<HostId, u64> {
    unresolved_items(items, evidence)
}

pub(crate) fn unresolved_items<'a>(
    items: impl IntoIterator<Item = &'a inbox::Item>,
    evidence: &Evidence,
) -> BTreeMap<HostId, u64> {
    let mut file_devices: BTreeMap<palisade_proto::events::Sha256Hex, BTreeSet<HostId>> =
        BTreeMap::new();
    for (sha, sightings) in &evidence.sightings {
        let entry = file_devices.entry(*sha).or_default();
        for s in sightings {
            entry.insert(s.device);
        }
    }
    for exec in &evidence.executions {
        file_devices
            .entry(exec.sha256)
            .or_default()
            .insert(exec.device);
    }

    let mut counts: BTreeMap<HostId, u64> = BTreeMap::new();
    for item in items {
        if !matches!(
            item.status,
            inbox::Status::Open | inbox::Status::AwaitingPolicy | inbox::Status::Snoozed
        ) {
            continue;
        }
        let mut affected: BTreeSet<HostId> = BTreeSet::new();
        for sha in &item.files {
            if let Some(devs) = file_devices.get(sha) {
                affected.extend(devs.iter().copied());
            }
        }
        for dev in affected {
            *counts.entry(dev).or_default() += 1;
        }
    }
    counts
}

impl ReadinessParams {
    /// Checks the ranges.
    ///
    /// # Errors
    ///
    /// [`AnalysisError::Params`] naming the first value out of range.
    pub fn check(&self) -> Result<(), AnalysisError> {
        if !(1..=MAX_PERIOD_DAYS).contains(&self.period_days) {
            return Err(AnalysisError::Params(format!(
                "period_days must be 1 to {MAX_PERIOD_DAYS}"
            )));
        }
        if self.min_observation_days > self.period_days {
            return Err(AnalysisError::Params(
                "min_observation_days must not exceed period_days".to_owned(),
            ));
        }
        Ok(())
    }

    /// The window that ends at `until`: `[until - period_days, until)`.
    #[must_use]
    pub fn window(&self, until: i64) -> (i64, i64) {
        (
            until.saturating_sub(i64::from(self.period_days).saturating_mul(DAY)),
            until,
        )
    }
}

#[derive(Default)]
struct DeviceTally {
    totals: Totals,
    days: BTreeSet<i64>,
    allowed_by_rule: u64,
}

/// Replays `events` and reports (see the module docs). Events outside the
/// window or the scope, and events that are not file decisions, are
/// ignored.
///
/// # Errors
///
/// [`AnalysisError`] if a parameter is out of range, there are too many
/// events, or the policy or the candidate cannot be used.
pub fn analyse(req: &Request<'_>, events: &[Event]) -> Result<Report, AnalysisError> {
    analyse_pages(req, events.chunks(PAGE_SIZE.get()).map(Ok))
}

/// The journal and the slice adapter supply bounded pages, in stable source order.
fn analyse_pages<B: AsRef<[Event]>>(
    req: &Request<'_>,
    pages: impl IntoIterator<Item = Result<B, AnalysisError>>,
) -> Result<Report, AnalysisError> {
    req.params.check()?;
    let (from, until) = req.params.window(req.until);
    let scratch = scratch::Scratch::open()?;
    let mut unreplayable = 0u64;
    let library = req.library.unwrap_or(&NoLibrary);
    let sim = Simulator::with_library(req.policy, library)
        .map_err(|e| AnalysisError::Policy(format!("the policy does not compile: {e:?}")))?;
    let candidate_policy = req
        .candidate
        .as_ref()
        .map(|doc| Candidate::Document(Box::new(doc.clone())).resolve(req.policy))
        .transpose()
        .map_err(|e| AnalysisError::Policy(format!("the candidate cannot be used: {e}")))?;
    let candidate_sim = candidate_policy
        .as_ref()
        .map(|p| Simulator::with_library(p, library))
        .transpose()
        .map_err(|e| AnalysisError::Policy(format!("the candidate cannot be used: {e:?}")))?;
    let doc = &req.policy.document().policy;
    let mut newly_blocked = BTreeSet::new();
    let mut newly_allowed = BTreeSet::new();
    let mut summary = DiffSummary::default();

    let mut totals = Totals::default();
    let mut by_day: BTreeMap<i64, Daily> = BTreeMap::new();
    let mut by_class: BTreeMap<String, Totals> = BTreeMap::new();
    let mut devices: BTreeMap<String, DeviceTally> = BTreeMap::new();
    let mut allowed_by_rule = 0u64;
    let mut replay_mismatches = 0u64;
    let fidelity = FidelityIndex::new(req.policy);
    let mut fidelity_acc = FidelityAccumulator::default();
    for page in pages {
        let page = page?;
        scratch.begin_page()?;
        let mut snapshots = Vec::new();
        let mut same_revision = Vec::new();
        for e in page.as_ref() {
            let t = replay::event_secs(e);
            if t < from || t >= until || !req.devices.contains(&e.host.id) {
                continue;
            }
            if scratch.first_event(e.event_id)?
                && let Some(s) = replay::snapshot(e)
            {
                snapshots.push(s);
                same_revision.push(e.policy.as_ref().is_some_and(|p| {
                    p.version == Some(doc.revision) && p.id.is_none_or(|id| id == doc.id)
                }));
            }
        }
        let decisions = sim
            .replay_batch(&snapshots, candidate_sim.as_ref())
            .map_err(|e| AnalysisError::Policy(e.to_string()))?;
        for ((s, same_revision), result) in snapshots.iter().zip(same_revision).zip(decisions) {
            let Ok(result) = result else {
                unreplayable += 1;
                continue;
            };
            if totals.events >= MAX_REPLAY_EVENTS as u64 {
                return Err(AnalysisError::TooManyEvents(MAX_REPLAY_EVENTS + 1));
            }
            fidelity_acc.tally(&fidelity, s);
            if candidate_sim.is_some() {
                summary.record(result.change);
                let list = match result.change {
                    Change::NewlyBlocked => Some(&mut newly_blocked),
                    Change::NewlyAllowed => Some(&mut newly_allowed),
                    _ => None,
                };
                if let Some(list) = list {
                    list.insert(item_key(s));
                    if list.len() > MAX_DIFF_ITEMS {
                        list.pop_last();
                    }
                }
            }
            let d = result.current;
            let (would, blocked) = classify(d.as_ref());
            let add = |t: &mut Totals| {
                t.events += 1;
                t.would_block += u64::from(would);
                t.blocked += u64::from(blocked);
            };
            add(&mut totals);
            add(by_class.entry(s.object_type.to_string()).or_default());
            let device = s.device_id.clone().unwrap_or_default();
            let t = s.timestamp.unwrap_or(from);
            let dev = devices.entry(device.clone()).or_default();
            add(&mut dev.totals);
            dev.days.insert(t.div_euclid(DAY));
            let by_rule = d
                .as_ref()
                .is_some_and(|d| d.reason_code() == ReasonCode::ExplicitAllow);
            let day = by_day.entry(t.div_euclid(DAY) * DAY).or_default();
            add(&mut day.totals);
            day.allowed_by_rule += u64::from(by_rule);
            dev.allowed_by_rule += u64::from(by_rule);
            allowed_by_rule += u64::from(by_rule);
            if same_revision
                && let Some(r) = s.recorded
                && r.outcome != SimOutcome::of(d.as_ref())
            {
                replay_mismatches += 1;
            }
            if would || blocked {
                let source = mode_source_of(req.policy, s, d.as_ref());
                scratch.block(s, d.as_ref(), &device, t, would, source)?;
            }
        }
        scratch.commit_page()?;
    }

    let unresolved_by_id: BTreeMap<String, u64> = req
        .unresolved_triage_by_device
        .iter()
        .map(|(h, &count)| (h.0.to_string(), count))
        .collect();

    let devices_without_events: Vec<String> = req
        .devices
        .iter()
        .map(|d| d.0.to_string())
        .filter(|d| !devices.contains_key(d))
        .collect();
    let device_reports = device_reports(devices, &req.params, &unresolved_by_id, &scratch)?;
    let devices_ready = device_reports.iter().filter(|d| d.ready).count() as u64;
    let devices_insufficient_data = device_reports
        .iter()
        .filter(|d| d.reasons.contains(&NotReady::InsufficientData))
        .count() as u64
        + devices_without_events.len() as u64;
    let candidate = candidate_policy.as_ref().map(|p| CandidateDiff {
        revision: Some(p.document().policy.revision),
        newly_blocked: newly_blocked.into_iter().collect(),
        newly_allowed: newly_allowed.into_iter().collect(),
        summary,
    });
    Ok(Report {
        policy: (doc.id.to_string(), doc.revision),
        window: (from, until),
        params: req.params,
        totals,
        by_day,
        by_class,
        unreplayable,
        replay_mismatches,
        by_publisher: scratch.groups(true)?,
        by_directory: scratch.groups(false)?,
        top_items: scratch.top_items()?,
        ready_share: share(devices_ready, req.devices.len() as u64),
        coverage: share(allowed_by_rule, totals.events),
        inbox_coverage: req.inbox_coverage.clone(),
        devices: device_reports,
        devices_without_events,
        devices_ready,
        devices_insufficient_data,
        candidate,
        unsimulatable_rules: fidelity_acc.finish(&fidelity),
    })
}

/// `(would_block, blocked)` for one decision. A disabled device decides
/// nothing: neither.
fn classify(d: Option<&Decision>) -> (bool, bool) {
    match d {
        Some(d) if d.outcome() == Outcome::AllowedAudit && d.would_have_been().stops() => {
            (true, false)
        }
        Some(d) if d.outcome().stops() => (false, true),
        _ => (false, false),
    }
}

/// The item's key: its SHA-256, else its path (case-folded), else its
/// event, so items without an identity are never merged.
fn item_key(s: &FactsSnapshot) -> String {
    use palisade_policy::model::Field;
    if let Some(h) = s.facts.values.get(&Field::HashSha256) {
        return format!("sha256:{}", h.to_ascii_lowercase());
    }
    match &s.facts.path {
        Some(p) => format!("path:{}", p.path.to_lowercase()),
        None => format!("event:{}", s.event_id),
    }
}

fn publisher(s: &FactsSnapshot) -> Option<String> {
    s.facts
        .signers
        .as_ref()?
        .first()?
        .publisher
        .clone()
        .filter(|p| !p.is_empty())
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a share for display; counts far below 2^52"
)]
fn share(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

fn device_reports(
    devices: BTreeMap<String, DeviceTally>,
    params: &ReadinessParams,
    unresolved_triage: &BTreeMap<String, u64>,
    scratch: &scratch::Scratch,
) -> Result<Vec<DeviceReport>, AnalysisError> {
    devices
        .into_iter()
        .map(|(device_id, d)| {
            let days = u32::try_from(d.days.len()).unwrap_or(u32::MAX);
            let (distinct, top_blockers) = scratch.blockers(&device_id)?;
            let unresolved = unresolved_triage.get(&device_id).copied().unwrap_or(0);
            let mut reasons = Vec::new();
            if days < params.min_observation_days {
                reasons.push(NotReady::InsufficientData);
            }
            // Integer comparisons: an average above the limit is a total
            // above limit × days.
            let max = |per_day: u32| u64::from(per_day).saturating_mul(u64::from(days.max(1)));
            if d.totals.would_block > max(params.max_would_blocks_per_device_per_day) {
                reasons.push(NotReady::TooManyWouldBlocks);
            }
            if distinct > max(params.max_distinct_new_items_per_day) {
                reasons.push(NotReady::TooManyNewItems);
            }
            if params
                .max_unresolved_triage_items
                .is_some_and(|limit| unresolved > limit)
            {
                reasons.push(NotReady::UnresolvedTriageItems);
            }
            Ok(DeviceReport {
                device_id,
                totals: d.totals,
                observation_days: days,
                would_block_per_day: share(d.totals.would_block, u64::from(days)),
                distinct_items: distinct,
                coverage: share(d.allowed_by_rule, d.totals.events),
                top_blockers,
                unresolved_triage_items: unresolved,
                ready: reasons.is_empty(),
                reasons,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
