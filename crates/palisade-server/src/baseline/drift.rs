//! Drift (#77): how far devices have moved from a reference.
//!
//! [`compare`] diffs one device's [`Inventory`] against a [`Reference`]
//! (a baseline's entries, a group consensus, or another baseline for a
//! baseline-to-baseline comparison) and returns a [`DeviceDrift`]:
//!
//! - `added`: on the device, not in the reference;
//! - `changed`: the same path, other content;
//! - `missing`: in the reference, nowhere on the device;
//! - `moved`: the same content at a path the reference does not have.
//!
//! Each [`Finding`] carries both identities and a [`Severity`]: an
//! unsigned program, library, script or driver that appeared or changed in
//! a protected location (the Windows or program-files folders) ranks
//! highest, as does anything that looks like a masquerade.
//!
//! Metrics, per device and in total: `drift` (added + changed + missing),
//! `weighted_drift` (each finding weighted by kind, [`Weights`]) and
//! `risk_drift` (weighted by being unsigned, in a user-writable location,
//! a masquerade or executed, [`RiskWeights`]).
//!
//! A partial inventory (see the [module docs](super)) cannot show that a
//! file is gone, so `missing` is not reported for it and the result says
//! so ([`DeviceDrift::missing_unknown`]).
//!
//! [`Definition`] is a saved report: a target, a reference, how files
//! match, filters, a schedule and alert thresholds. [`evaluate`] runs one
//! into a [`Run`]; [`due`] is the scheduling hook a job runner calls.

pub mod cache;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::evaluate::Evaluator;
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::signed::ArchMismatch;
use super::{Baseline, Entry, Filter, Inventory, InventoryFile, in_protected_location, path_under};
use crate::apps::{Application, FileFacts, FileKind};
pub use cache::{DriftCache, DriftDelta};

/// How a device's files are matched with the reference's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchBy {
    /// By content anywhere: only added and missing.
    Content,
    /// By path: added, changed and missing.
    Location,
    /// By path and content: added, changed, missing and moved (the
    /// default).
    #[default]
    ContentAndLocation,
}

/// The kind of difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// On the device, not in the reference.
    Added,
    /// The same path, other content.
    Changed,
    /// In the reference, not on the device.
    Missing,
    /// The same content at another path.
    Moved,
}

/// How much a finding matters, mildest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Not a kind that runs.
    Info,
    /// A file that runs went missing, or moved with a trusted signer.
    Low,
    /// A signed file that runs appeared or changed, or an unsigned one
    /// moved.
    Medium,
    /// An unsigned file that runs appeared or changed outside the
    /// protected locations, or a signed driver appeared or changed.
    High,
    /// An unsigned file that runs appeared or changed in a protected
    /// location, an unsigned driver appeared or changed, or the file looks
    /// like a masquerade.
    Critical,
}

/// Weights by kind, for `weighted_drift`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Weights {
    /// Drivers.
    pub driver: u32,
    /// Programs.
    pub exe: u32,
    /// Libraries.
    pub dll: u32,
    /// Scripts.
    pub script: u32,
    /// Installers and packaged apps.
    pub installer: u32,
    /// Anything else.
    pub other: u32,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            driver: 10,
            exe: 5,
            dll: 3,
            script: 3,
            installer: 2,
            other: 1,
        }
    }
}

impl Weights {
    /// The weight of `kind`.
    #[must_use]
    pub const fn of(&self, kind: FileKind) -> u32 {
        match kind {
            FileKind::Driver => self.driver,
            FileKind::Exe => self.exe,
            FileKind::Dll => self.dll,
            FileKind::Script => self.script,
            FileKind::Installer | FileKind::Package => self.installer,
            FileKind::Other => self.other,
        }
    }
}

/// Risk weights, for `risk_drift`. A finding's risk is 1 plus each weight
/// that applies to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskWeights {
    /// A file that runs, with no trusted signer.
    pub unsigned: u32,
    /// In a location a non-administrator can write.
    pub user_writable: u32,
    /// Looks like a masquerade.
    pub masquerade: u32,
    /// It ran or loaded on the device.
    pub executed: u32,
}

impl Default for RiskWeights {
    fn default() -> Self {
        Self {
            unsigned: 4,
            user_writable: 3,
            masquerade: 5,
            executed: 2,
        }
    }
}

/// Which findings a report keeps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Filters {
    /// Only these kinds; empty is every kind.
    pub kinds: BTreeSet<FileKind>,
    /// Only files that ran or loaded (missing files never ran, so this
    /// drops them).
    pub executed_only: bool,
    /// Report missing files (the default).
    pub include_removals: bool,
    /// Only these kinds of change; empty is every kind.
    pub changes: BTreeSet<Change>,
    /// Only signed (`Some(true)`) or unsigned (`Some(false)`) files.
    pub signed: Option<bool>,
    /// Select approved or unapproved entries, using the same approval source
    /// as the execution mismatch report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_state: Option<bool>,
    /// Only files under one of these paths.
    pub path_prefixes: Vec<String>,
    /// Never files under one of these paths.
    pub exclude_paths: Vec<String>,
}

impl Default for Filters {
    fn default() -> Self {
        Self {
            kinds: BTreeSet::new(),
            executed_only: false,
            include_removals: true,
            changes: BTreeSet::new(),
            signed: None,
            approved_state: None,
            path_prefixes: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

impl Filters {
    fn accepts_approval(&self, approved: bool) -> bool {
        self.approved_state.is_none_or(|wanted| wanted == approved)
    }

    pub(crate) fn keeps(&self, f: &Finding) -> bool {
        let e = f.current.as_ref().or(f.reference.as_ref());
        let Some(e) = e else {
            return false;
        };
        entry_matches_filters(e, self)
            && (!self.executed_only || f.executed)
            && (self.include_removals || f.change != Change::Missing)
            && (self.changes.is_empty() || self.changes.contains(&f.change))
    }
}

/// One difference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// What kind.
    pub change: Change,
    /// How much it matters.
    pub severity: Severity,
    /// Its risk, for `risk_drift`.
    pub risk: u32,
    /// Its kind weight, for `weighted_drift`.
    pub weight: u32,
    /// Why it has that severity, for reading.
    pub reasons: Vec<String>,
    /// The file on the device (absent when missing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<Entry>,
    /// The reference's file (absent when added).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<Entry>,
    /// It ran or loaded on the device.
    pub executed: bool,
}

impl Finding {
    /// The file it is about: the device's, else the reference's.
    #[must_use]
    pub fn entry(&self) -> Option<&Entry> {
        self.current.as_ref().or(self.reference.as_ref())
    }
}

/// Drift metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    /// Added, changed and missing files.
    pub drift: u64,
    /// The same, each weighted by kind.
    pub weighted_drift: u64,
    /// The same, each weighted by risk.
    pub risk_drift: u64,
}

impl Metrics {
    fn add(&mut self, o: Self) {
        self.drift = self.drift.saturating_add(o.drift);
        self.weighted_drift = self.weighted_drift.saturating_add(o.weighted_drift);
        self.risk_drift = self.risk_drift.saturating_add(o.risk_drift);
    }

    /// The value of `m`.
    #[must_use]
    pub const fn get(&self, m: Metric) -> u64 {
        match m {
            Metric::Drift => self.drift,
            Metric::WeightedDrift => self.weighted_drift,
            Metric::RiskDrift => self.risk_drift,
        }
    }
}

/// Kind of execution-status mismatch comparing per-device approved vs executed
/// state (#77, #481).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecMismatchKind {
    /// A file executed on the device even though it is not approved by the
    /// reference baseline or active policy (for example under audit mode).
    ExecutedNotApproved,
    /// A file approved by the reference baseline or active policy was blocked
    /// when attempting to run on the device (for example due to stale policy).
    ApprovedButBlocked,
}

/// One execution-status mismatch on a device (#77, #481).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecMismatch {
    /// The kind of mismatch.
    pub kind: ExecMismatchKind,
    /// How severe the mismatch is.
    pub severity: Severity,
    /// The file on the device.
    pub entry: Entry,
    /// Whether the file ran or loaded on the device without prevention.
    pub executed: bool,
    /// Whether the file is approved by the reference baseline or policy.
    pub approved: bool,
    /// Human-readable explanation.
    pub reason: String,
}

/// One device against the reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDrift {
    /// The device.
    pub device: HostId,
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Every finding, most severe first.
    pub findings: Vec<Finding>,
    /// Execution-status mismatches comparing per-device approved vs executed state.
    #[serde(default)]
    pub exec_mismatch: Vec<ExecMismatch>,
    /// Added files.
    pub added: u64,
    /// Changed files.
    pub changed: u64,
    /// Missing files.
    pub missing: u64,
    /// Moved files.
    pub moved: u64,
    /// The metrics.
    pub metrics: Metrics,
    /// The device's inventory is partial, so missing files were not
    /// looked for.
    pub missing_unknown: bool,
}

/// What a device is compared with.
#[derive(Clone, Copy, Debug)]
pub struct Reference<'a> {
    /// The reference files.
    pub entries: &'a [Entry],
    /// The filter they were captured with; applied to the device too.
    pub filter: &'a Filter,
}

/// How a comparison runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    /// How files match.
    pub match_by: MatchBy,
    /// Which findings are kept.
    pub filters: Filters,
    /// Kind weights.
    pub weights: Weights,
    /// Risk weights.
    pub risk: RiskWeights,
}

fn runs(kind: FileKind) -> bool {
    kind != FileKind::Other
}

pub(crate) fn rate(
    change: Change,
    e: &Entry,
    executed: bool,
    o: &Options,
) -> (Severity, u32, u32, Vec<String>) {
    let mut reasons = Vec::new();
    let unsigned = runs(e.kind) && e.signer.is_none();
    let protected = e.path.as_deref().is_some_and(in_protected_location);
    let writable = e.user_writable == Some(true);
    let masquerade = e.masquerade >= MASQUERADE_THRESHOLD;
    let mut risk: u32 = 1;
    if unsigned {
        reasons.push("no trusted signer".to_owned());
        risk = risk.saturating_add(o.risk.unsigned);
    }
    if writable {
        reasons.push("a non-administrator can write its location".to_owned());
        risk = risk.saturating_add(o.risk.user_writable);
    }
    if masquerade {
        reasons.push(format!("masquerade score {}", e.masquerade));
        risk = risk.saturating_add(o.risk.masquerade);
    }
    if executed {
        reasons.push("it ran or loaded".to_owned());
        risk = risk.saturating_add(o.risk.executed);
    }
    if protected {
        reasons.push("in a protected location".to_owned());
    }
    let appeared = matches!(change, Change::Added | Change::Changed);
    let severity = if masquerade && change != Change::Missing {
        Severity::Critical
    } else if !runs(e.kind) {
        Severity::Info
    } else if appeared && unsigned && (protected || e.kind == FileKind::Driver) {
        Severity::Critical
    } else if appeared && (unsigned || e.kind == FileKind::Driver) {
        Severity::High
    } else if appeared || (change == Change::Moved && unsigned) {
        Severity::Medium
    } else {
        Severity::Low
    };
    (severity, risk, o.weights.of(e.kind), reasons)
}

fn finding(
    change: Change,
    current: Option<Entry>,
    reference: Option<Entry>,
    executed: bool,
    o: &Options,
) -> Option<Finding> {
    let (severity, risk, weight, reasons) = rate(
        change,
        current.as_ref().or(reference.as_ref())?,
        executed,
        o,
    );
    Some(Finding {
        change,
        severity,
        risk,
        weight,
        reasons,
        current,
        reference,
        executed,
    })
}

/// Compares `inventory` with `reference`.
#[must_use]
pub fn compare(reference: Reference<'_>, inventory: &Inventory, o: &Options) -> DeviceDrift {
    compare_in(reference, inventory, None, None, o)
}

/// Compares `inventory` with `reference`, using `policy` (when provided) as
/// the authoritative approval source for [`DeviceDrift::exec_mismatch`].
#[must_use]
pub fn compare_with_policy(
    reference: Reference<'_>,
    inventory: &Inventory,
    policy: Option<&Evaluator<'_>>,
    o: &Options,
) -> DeviceDrift {
    compare_in(reference, inventory, None, policy, o)
}

/// Validates architecture compatibility between `baseline` and `inventory`,
/// then runs [`compare`] (#481).
///
/// # Errors
///
/// [`ArchMismatch`] when both `baseline.arch` and `inventory.arch` are present
/// and differ after normalisation.
pub fn compare_checked(
    baseline: &Baseline,
    inventory: &Inventory,
    o: &Options,
) -> Result<DeviceDrift, ArchMismatch> {
    baseline.validate_arch(inventory.arch.as_deref())?;
    Ok(compare(
        Reference {
            entries: &baseline.entries,
            filter: &baseline.filter,
        },
        inventory,
        o,
    ))
}

fn entry_matches_filters(e: &Entry, filters: &Filters) -> bool {
    let path = e.path.as_deref();
    (filters.kinds.is_empty() || filters.kinds.contains(&e.kind))
        && filters.signed.is_none_or(|s| s == e.signer.is_some())
        && (filters.path_prefixes.is_empty()
            || path.is_some_and(|p| filters.path_prefixes.iter().any(|x| path_under(p, x))))
        && !path.is_some_and(|p| filters.exclude_paths.iter().any(|x| path_under(p, x)))
}

fn entry_policy_approved(policy: &Evaluator<'_>, e: &Entry, physical_path: Option<&str>) -> bool {
    use crate::recommend::draft;
    use palisade_core::path::VolumeMap;
    use palisade_policy::facts::PathFact;
    use palisade_policy::unknown::VolumeKind;
    let facts = FileFacts {
        sha256: Some(e.sha256),
        kind: Some(e.kind),
        script_kind: e.script_kind.clone(),
        publisher: e.signer.clone(),
        product_name: e.resource_product().map(str::to_owned),
        file_version: e.version.clone(),
        masquerade: e.masquerade,
        ..FileFacts::default()
    };
    let Some(kind) = draft::object_type(&facts) else {
        return false;
    };
    let mut object = draft::object_facts(&facts, None);
    object.path = physical_path.map(|path| {
        let mut fact = PathFact::new(path, &VolumeMap::default());
        fact.user_writable = e.user_writable;
        fact.volume = e
            .fixed_volume
            .filter(|fixed| *fixed)
            .map(|_| VolumeKind::Fixed);
        fact
    });
    draft::allows_object(policy, kind, &object, &Default::default())
}

pub(crate) fn entry_exec_mismatches(
    e: &Entry,
    executed: bool,
    blocked: bool,
    approved: bool,
    o: &Options,
) -> Vec<ExecMismatch> {
    if (o.filters.executed_only && !executed)
        || !o.filters.accepts_approval(approved)
        || !entry_matches_filters(e, &o.filters)
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    if executed && !approved {
        let unsigned = runs(e.kind) && e.signer.is_none();
        let protected = e.path.as_deref().is_some_and(in_protected_location);
        let masquerade = e.masquerade >= MASQUERADE_THRESHOLD;
        let severity = if masquerade {
            Severity::Critical
        } else if !runs(e.kind) {
            Severity::Info
        } else if unsigned && (protected || e.kind == FileKind::Driver) {
            Severity::Critical
        } else if unsigned || e.kind == FileKind::Driver {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(ExecMismatch {
            kind: ExecMismatchKind::ExecutedNotApproved,
            severity,
            entry: e.clone(),
            executed: true,
            approved: false,
            reason: "file executed on device without approval".to_owned(),
        });
    }
    if blocked && approved {
        out.push(ExecMismatch {
            kind: ExecMismatchKind::ApprovedButBlocked,
            severity: Severity::Medium,
            entry: e.clone(),
            executed,
            approved: true,
            reason: "approved file was blocked on device".to_owned(),
        });
    }
    out
}

/// Most drift first: `risk_drift`, then `drift`, then device ID.
pub(crate) fn sort_devices(devices: &mut [DeviceDrift]) {
    devices.sort_by(|a, b| {
        b.metrics
            .risk_drift
            .cmp(&a.metrics.risk_drift)
            .then_with(|| b.metrics.drift.cmp(&a.metrics.drift))
            .then_with(|| a.device.cmp(&b.device))
    });
}

pub(crate) fn sort_findings(out: &mut [Finding]) {
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.risk.cmp(&a.risk))
            .then_with(|| {
                let p = |f: &Finding| f.entry().and_then(|e| e.path.clone());
                p(a).cmp(&p(b))
            })
            .then_with(|| a.change.cmp(&b.change))
            .then_with(|| {
                let s = |f: &Finding| f.entry().map(|e| e.sha256);
                s(a).cmp(&s(b))
            })
    });
}

pub(crate) fn sort_exec_mismatches(out: &mut [ExecMismatch]) {
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.entry.path.cmp(&b.entry.path))
            .then_with(|| a.entry.sha256.cmp(&b.entry.sha256))
            .then_with(|| a.kind.cmp(&b.kind))
    });
}

// Keep one deterministic location for a content-only bucket. Within that
// location, every physical copy contributes its fixed-volume and ACL evidence.
// The raw path breaks ties between otherwise identical template paths.
struct CurrentCopy<'a> {
    entry: Entry,
    raw_path: Option<&'a str>,
}

impl<'a> CurrentCopy<'a> {
    fn include(&mut self, entry: &Entry, raw_path: Option<&'a str>) {
        let same_location = entry.path == self.entry.path;
        let rank = (entry.path.is_none(), &entry.path, raw_path);
        let prior = (self.entry.path.is_none(), &self.entry.path, self.raw_path);
        if rank < prior {
            let mut next = entry.clone();
            if same_location {
                next.merge_location(&self.entry);
            }
            self.entry = next;
            self.raw_path = raw_path;
        } else if same_location {
            self.entry.merge_location(entry);
        }
    }
}

/// [`compare`], looking for missing files only among the reference's
/// entries `scope` keeps (when the device's side was itself captured with
/// a filter, files outside it were never looked for).
fn compare_in(
    reference: Reference<'_>,
    inventory: &Inventory,
    scope: Option<&Filter>,
    policy: Option<&Evaluator<'_>>,
    o: &Options,
) -> DeviceDrift {
    let content_only = o.match_by == MatchBy::Content;
    // The device's files, as entries, through the capture's filter.
    // One per path and hash (per hash when matching by content only);
    // executed / blocked if any copy ran / was blocked.
    let mut by: BTreeMap<(Option<String>, Sha256Hex), (CurrentCopy<'_>, bool, bool)> =
        BTreeMap::new();
    let mut cur_hashes = BTreeSet::new();
    let mut cur_paths = BTreeSet::new();
    let mut policy_mismatches = BTreeMap::new();
    for f in &inventory.files {
        let e = Entry::from_file(f);
        if reference.filter.keeps(&e) {
            let path = e.path.clone().filter(|_| !content_only);
            // Presence is independent of report filters. Otherwise filtering
            // out a changed file could make its reference look missing.
            cur_hashes.insert(e.sha256);
            if let Some(path) = &path {
                cur_paths.insert(path.clone());
            }
            let raw_path = f.path.as_deref();
            if let Some(eval) = policy {
                // Path rules can give two copies of the same bytes opposite
                // decisions. Assess execution evidence at its own location.
                let approved = entry_policy_approved(eval, &e, raw_path);
                if !o.filters.accepts_approval(approved) {
                    continue;
                }
                for mismatch in entry_exec_mismatches(&e, f.executed, f.blocked, approved, o) {
                    policy_mismatches
                        .entry((e.path.clone(), e.sha256, mismatch.kind))
                        .and_modify(|old: &mut ExecMismatch| {
                            old.executed |= mismatch.executed;
                            old.entry.merge_location(&mismatch.entry);
                            old.severity = old.severity.max(mismatch.severity);
                        })
                        .or_insert(mismatch);
                }
            }
            by.entry((path, e.sha256))
                .and_modify(|(copy, executed, blocked)| {
                    copy.include(&e, raw_path);
                    *executed |= f.executed;
                    *blocked |= f.blocked;
                })
                .or_insert((CurrentCopy { entry: e, raw_path }, f.executed, f.blocked));
        }
    }
    // The first reference entry of each hash, for moved files.
    let ref_by_hash: BTreeMap<Sha256Hex, &Entry> =
        reference.entries.iter().fold(BTreeMap::new(), |mut m, e| {
            m.entry(e.sha256).or_insert(e);
            m
        });
    let ref_paths: BTreeMap<&str, Vec<&Entry>> =
        reference.entries.iter().fold(BTreeMap::new(), |mut m, e| {
            if let Some(p) = e.path.as_deref() {
                m.entry(p).or_insert_with(Vec::new).push(e);
            }
            m
        });
    let by_path = o.match_by != MatchBy::Content;
    let by_content = o.match_by != MatchBy::Location;

    let mut out: Vec<Finding> = Vec::new();
    let mut exec_mismatch: Vec<_> = policy_mismatches.into_values().collect();
    for (copy, executed, blocked) in by.into_values() {
        let e = &copy.entry;
        let at_path = e
            .path
            .as_deref()
            .filter(|_| by_path)
            .map(|p| ref_paths.get(p));
        let f = match at_path {
            // Compared by path: same content, changed content or new.
            Some(Some(list)) if list.iter().any(|r| r.sha256 == e.sha256) => None,
            Some(Some(list)) => finding(
                Change::Changed,
                Some(e.clone()),
                list.first().map(|r| (*r).clone()),
                executed,
                o,
            ),
            Some(None) if by_content && ref_by_hash.contains_key(&e.sha256) => {
                let from = ref_by_hash.get(&e.sha256).map(|r| (*r).clone());
                finding(Change::Moved, Some(e.clone()), from, executed, o)
            }
            Some(None) => finding(Change::Added, Some(e.clone()), None, executed, o),
            // No path, or content only.
            None if ref_by_hash.contains_key(&e.sha256) => None,
            None => finding(Change::Added, Some(e.clone()), None, executed, o),
        };
        if policy.is_none() {
            let approved = f.is_none();
            exec_mismatch.extend(entry_exec_mismatches(e, executed, blocked, approved, o));
            if !o.filters.accepts_approval(approved) {
                continue;
            }
        }
        out.extend(f.filter(|f| o.filters.keeps(f)));
    }
    let missing_unknown = inventory.partial;
    if !missing_unknown {
        // Matching by content only, a hash goes missing once.
        let mut gone_hashes = BTreeSet::new();
        for r in reference.entries {
            if scope.is_some_and(|f| !f.keeps(r)) {
                continue;
            }
            let path_here = r
                .path
                .as_deref()
                .filter(|_| by_path)
                .map(|p| cur_paths.contains(p));
            let gone = match path_here {
                // The path holds other content: reported as changed.
                Some(true) => false,
                // Gone from its path; still elsewhere means moved.
                Some(false) => !by_content || !cur_hashes.contains(&r.sha256),
                None => !cur_hashes.contains(&r.sha256),
            };
            if gone {
                // Missing entries belong to the reference. An explicit policy
                // can still deny them independently of inventory membership.
                if o.filters.approved_state.is_some_and(|wanted| {
                    policy.is_none_or(|eval| entry_policy_approved(eval, r, r.path.as_deref()))
                        != wanted
                }) {
                    continue;
                }
                if content_only && gone_hashes.contains(&r.sha256) {
                    continue;
                }
                if let Some(f) = finding(Change::Missing, None, Some(r.clone()), false, o)
                    .filter(|f| o.filters.keeps(f))
                {
                    if content_only {
                        gone_hashes.insert(r.sha256);
                    }
                    out.push(f);
                }
            }
        }
    }
    sort_findings(&mut out);
    sort_exec_mismatches(&mut exec_mismatch);
    let count = |c: Change| out.iter().filter(|f| f.change == c).count() as u64;
    let mut metrics = Metrics::default();
    for f in out.iter().filter(|f| f.change != Change::Moved) {
        metrics.drift = metrics.drift.saturating_add(1);
        metrics.weighted_drift = metrics.weighted_drift.saturating_add(u64::from(f.weight));
        metrics.risk_drift = metrics.risk_drift.saturating_add(u64::from(f.risk));
    }
    DeviceDrift {
        device: inventory.device,
        name: inventory.name.clone(),
        added: count(Change::Added),
        changed: count(Change::Changed),
        missing: count(Change::Missing),
        moved: count(Change::Moved),
        findings: out,
        exec_mismatch,
        metrics,
        missing_unknown,
    }
}

/// The inventory a baseline stands for, to compare one baseline with
/// another (image v1 against v2): complete, with nothing executed.
#[must_use]
pub fn as_inventory(b: &Baseline) -> Inventory {
    Inventory {
        device: HostId(b.id),
        name: Some(format!("{} v{}", b.name, b.version)),
        group: None,
        arch: b.arch.clone(),
        files: b
            .entries
            .iter()
            .map(|e| InventoryFile {
                sha256: e.sha256,
                authenticode_sha256: e.authenticode_sha256,
                path: e.path.clone(),
                facts: crate::apps::FileFacts {
                    sha256: Some(e.sha256),
                    kind: Some(e.kind),
                    script_kind: e.script_kind.clone(),
                    publisher: e.signer.clone(),
                    signer_product: e.version_product.as_ref().and(e.product.clone()),
                    product_name: e.resource_product().map(str::to_owned),
                    file_version: e.version.clone(),
                    masquerade: e.masquerade,
                    ..crate::apps::FileFacts::default()
                },
                size: e.size,
                fixed_volume: e.fixed_volume,
                user_writable: e.user_writable,
                executed: false,
                blocked: false,
            })
            .collect(),
        partial: b.partial,
    }
}

/// What image `b` changes against image `a`: `b`'s files compared with
/// `a`'s. `a`'s filter applies to `b`'s files, and only `a`'s files that
/// `b`'s filter keeps can be missing: `b`'s capture never looked for the
/// others.
#[must_use]
pub fn diff(a: &Baseline, b: &Baseline, o: &Options) -> DeviceDrift {
    compare_in(
        Reference {
            entries: &a.entries,
            filter: &a.filter,
        },
        &as_inventory(b),
        Some(&b.filter),
        None,
        o,
    )
}

/// The default share of a group's devices a file must be on to be in its
/// consensus, in percent.
pub const DEFAULT_CONSENSUS_PERCENT: u8 = 90;

/// A group's consensus: every file (by path and content) present on at
/// least `percent` of `inventories` (rounded up, at least one device), as
/// entries, sorted. Use it when no golden image exists. Partial
/// inventories make it smaller than it should be, never larger.
#[must_use]
pub fn consensus(inventories: &[Inventory], percent: u8) -> Vec<Entry> {
    let n = inventories.len();
    let need = (n * usize::from(percent.clamp(1, 100)))
        .div_ceil(100)
        .max(1);
    let mut count: BTreeMap<(Option<String>, Sha256Hex), (usize, Entry)> = BTreeMap::new();
    for inv in inventories {
        let mut seen = BTreeSet::new();
        for f in &inv.files {
            let e = Entry::from_file(f);
            let key = (e.path.clone(), e.sha256);
            let first_on_device = seen.insert(key.clone());
            let (devices, _) = count
                .entry(key)
                .and_modify(|(_, prior)| prior.merge_location(&e))
                .or_insert((0, e));
            *devices += usize::from(first_on_device);
        }
    }
    count
        .into_values()
        .filter(|(c, _)| *c >= need)
        .map(|(_, e)| e)
        .collect()
}

/// Which devices a report covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    /// These devices.
    Devices {
        /// The devices.
        devices: BTreeSet<HostId>,
    },
    /// Every device in a group.
    Group {
        /// The group.
        group: Uuid7,
    },
    /// Every device of the tenant.
    All,
}

impl Target {
    /// Whether the target covers `inv`.
    #[must_use]
    pub fn covers(&self, inv: &Inventory) -> bool {
        self.covers_member(inv.device, inv.group)
    }

    pub(super) fn covers_member(&self, device: HostId, member_group: Option<Uuid7>) -> bool {
        match self {
            Self::Devices { devices } => devices.contains(&device),
            Self::Group { group } => member_group == Some(*group),
            Self::All => true,
        }
    }
}

/// What a report compares with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReferenceSpec {
    /// An empty reference. Lists current inventory additions within report filters.
    None,
    /// A stored baseline.
    Baseline {
        /// Its ID.
        id: Uuid7,
    },
    /// A device's current inventory.
    Device {
        /// The device.
        device: HostId,
    },
    /// The consensus of the target's devices ([`consensus`]).
    Consensus {
        /// The share of devices, in percent.
        #[serde(default = "default_percent")]
        percent: u8,
    },
}

const fn default_percent() -> u8 {
    DEFAULT_CONSENSUS_PERCENT
}

/// The longest gap between scheduled runs, in hours.
pub const MAX_EVERY_HOURS: u32 = 24 * 31;

/// When a report runs by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// Every this many hours, 1 to [`MAX_EVERY_HOURS`].
    pub every_hours: u32,
}

/// A metric thresholds apply to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    /// `drift`.
    Drift,
    /// `weighted_drift`.
    WeightedDrift,
    /// `risk_drift`.
    RiskDrift,
}

/// Alert thresholds. Each is the highest value that raises no alert.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    /// Per device.
    pub device: BTreeMap<Metric, u64>,
    /// For all the target's devices together.
    pub total: BTreeMap<Metric, u64>,
}

/// A threshold that was exceeded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// The device, or `None` for the total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<HostId>,
    /// The metric.
    pub metric: Metric,
    /// Its value.
    pub value: u64,
    /// The threshold.
    pub threshold: u64,
}

/// The longest report name, in characters.
pub const MAX_NAME_CHARS: usize = 200;

/// A saved drift report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Definition {
    /// Its ID.
    pub id: Uuid7,
    /// Its name.
    pub name: String,
    /// The devices.
    pub target: Target,
    /// What they are compared with.
    pub reference: ReferenceSpec,
    /// How the comparison runs.
    #[serde(default)]
    pub options: Options,
    /// When it runs by itself; `None` is on demand only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// Alert thresholds.
    #[serde(default)]
    pub thresholds: Thresholds,
    /// When it was made.
    pub created_at: Timestamp,
    /// Who made it.
    pub created_by: String,
}

impl Definition {
    /// Checks a definition before it is stored.
    ///
    /// # Errors
    ///
    /// A message naming the problem.
    pub fn check(&self) -> Result<(), String> {
        let n = self.name.trim();
        if n.is_empty() || n.chars().count() > MAX_NAME_CHARS || n.chars().any(char::is_control) {
            return Err(format!(
                "a report name is 1 to {MAX_NAME_CHARS} characters with no control characters"
            ));
        }
        super::check_text("the creator", &self.created_by).map_err(|e| e.to_string())?;
        if let Some(s) = self.schedule
            && !(1..=MAX_EVERY_HOURS).contains(&s.every_hours)
        {
            return Err(format!(
                "a schedule runs every 1 to {MAX_EVERY_HOURS} hours"
            ));
        }
        if let ReferenceSpec::Consensus { percent } = self.reference
            && !(1..=100).contains(&percent)
        {
            return Err("a consensus share is 1 to 100 percent".to_owned());
        }
        if let Target::Devices { devices } = &self.target
            && devices.is_empty()
        {
            return Err("a device target names at least one device".to_owned());
        }
        let f = &self.options.filters;
        if f.path_prefixes.len() + f.exclude_paths.len() > 64 {
            return Err("at most 64 path filters".to_owned());
        }
        Ok(())
    }
}

/// The two reports every baseline comes with: drift against it, and new
/// programs since it (added and executed only). Both run daily.
#[must_use]
pub fn presets(
    baseline: &super::BaselineSummary,
    target: &Target,
    at: Timestamp,
    by: &str,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Vec<Definition> {
    let daily = Some(Schedule { every_hours: 24 });
    let make = |name: String, filters: Filters, id: Uuid7| Definition {
        id,
        name,
        target: target.clone(),
        reference: ReferenceSpec::Baseline { id: baseline.id },
        options: Options {
            filters,
            ..Options::default()
        },
        schedule: daily,
        thresholds: Thresholds::default(),
        created_at: at,
        created_by: by.to_owned(),
    };
    vec![
        make(
            format!(
                "Daily drift against {} v{}",
                baseline.name, baseline.version
            ),
            Filters::default(),
            new_id(),
        ),
        make(
            format!(
                "New executables since {} v{}",
                baseline.name, baseline.version
            ),
            Filters {
                // Every kind that runs; an unclassified file is no
                // executable.
                kinds: [
                    FileKind::Exe,
                    FileKind::Dll,
                    FileKind::Driver,
                    FileKind::Script,
                    FileKind::Installer,
                    FileKind::Package,
                ]
                .into(),
                changes: [Change::Added].into(),
                executed_only: true,
                ..Filters::default()
            },
            new_id(),
        ),
    ]
}

/// One run of a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    /// Its ID.
    pub id: Uuid7,
    /// The report.
    pub report: Uuid7,
    /// When.
    pub at: Timestamp,
    /// The reference's files.
    pub reference_entries: u64,
    /// Each device, highest drift first.
    pub devices: Vec<DeviceDrift>,
    /// The totals.
    pub totals: Metrics,
    /// Thresholds exceeded.
    pub alerts: Vec<Alert>,
    /// A device's inventory, or the reference, was partial.
    pub partial: bool,
}

/// Runs `def` with `reference` over the inventories it targets.
#[must_use]
pub fn evaluate(
    def: &Definition,
    reference: Reference<'_>,
    reference_partial: bool,
    inventories: &[Inventory],
    id: Uuid7,
    at: Timestamp,
) -> Run {
    evaluate_with_policy(def, reference, reference_partial, inventories, None, id, at)
}

/// Runs `def` with `reference` and optional live `policy` evaluator (for
/// [`DeviceDrift::exec_mismatch`]) over the inventories it targets.
#[must_use]
pub fn evaluate_with_policy(
    def: &Definition,
    reference: Reference<'_>,
    reference_partial: bool,
    inventories: &[Inventory],
    policy: Option<&Evaluator<'_>>,
    id: Uuid7,
    at: Timestamp,
) -> Run {
    let devices = inventories
        .iter()
        .filter(|i| def.target.covers(i))
        .map(|i| compare_with_policy(reference, i, policy, &def.options))
        .collect();
    finish_run(
        def,
        reference.entries.len(),
        reference_partial,
        devices,
        id,
        at,
    )
}

pub(super) fn finish_run(
    def: &Definition,
    reference_entries: usize,
    reference_partial: bool,
    mut devices: Vec<DeviceDrift>,
    id: Uuid7,
    at: Timestamp,
) -> Run {
    sort_devices(&mut devices);
    let mut totals = Metrics::default();
    let mut alerts = Vec::new();
    for d in &devices {
        totals.add(d.metrics);
        for (m, t) in &def.thresholds.device {
            let v = d.metrics.get(*m);
            if v > *t {
                alerts.push(Alert {
                    device: Some(d.device),
                    metric: *m,
                    value: v,
                    threshold: *t,
                });
            }
        }
    }
    for (m, t) in &def.thresholds.total {
        let v = totals.get(*m);
        if v > *t {
            alerts.push(Alert {
                device: None,
                metric: *m,
                value: v,
                threshold: *t,
            });
        }
    }
    let partial = reference_partial || devices.iter().any(|d| d.missing_unknown);
    Run {
        id,
        report: def.id,
        at,
        reference_entries: reference_entries as u64,
        devices,
        totals,
        alerts,
        partial,
    }
}

/// Validates architecture compatibility between `baseline` and every targeted
/// inventory before evaluating `def` (#481).
///
/// # Errors
///
/// [`ArchMismatch`] for the first targeted device whose recorded `arch`
/// conflicts with `baseline.arch`.
pub fn evaluate_checked(
    def: &Definition,
    baseline: &Baseline,
    inventories: &[Inventory],
    policy: Option<&Evaluator<'_>>,
    id: Uuid7,
    at: Timestamp,
) -> Result<Run, ArchMismatch> {
    for inv in inventories.iter().filter(|i| def.target.covers(i)) {
        baseline.validate_arch(inv.arch.as_deref())?;
    }
    Ok(evaluate_with_policy(
        def,
        Reference {
            entries: &baseline.entries,
            filter: &baseline.filter,
        },
        baseline.partial,
        inventories,
        policy,
        id,
        at,
    ))
}

/// The scheduled reports due at `now`, given each one's last run: a
/// report that never ran is due at once. This is the hook a job runner
/// (#126) calls periodically.
#[must_use]
pub fn due(
    defs: &[Definition],
    last_run: &BTreeMap<Uuid7, Timestamp>,
    now: Timestamp,
) -> Vec<Uuid7> {
    defs.iter()
        .filter_map(|d| {
            let s = d.schedule?;
            let every = i64::from(s.every_hours).saturating_mul(3_600_000_000);
            let ready = last_run
                .get(&d.id)
                .is_none_or(|t| now.unix_micros().saturating_sub(t.unix_micros()) >= every);
            ready.then_some(d.id)
        })
        .collect()
}

/// One file across a run: how many devices have each change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FileDrift {
    /// The file.
    pub sha256: Sha256Hex,
    /// Its path, as normalised, when the findings agree on one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The highest severity.
    pub severity: Severity,
    /// Devices, by change.
    pub devices: BTreeMap<Change, u64>,
}

/// The run by file, most severe first.
#[must_use]
pub fn by_file(run: &Run) -> Vec<FileDrift> {
    let mut by: BTreeMap<Sha256Hex, (FileDrift, BTreeMap<Change, BTreeSet<HostId>>)> =
        BTreeMap::new();
    for d in &run.devices {
        for f in &d.findings {
            let Some(e) = f.entry() else { continue };
            let (x, devices) = by.entry(e.sha256).or_insert_with(|| {
                (
                    FileDrift {
                        sha256: e.sha256,
                        path: e.path.clone(),
                        severity: f.severity,
                        devices: BTreeMap::new(),
                    },
                    BTreeMap::new(),
                )
            });
            if x.path != e.path {
                x.path = None;
            }
            x.severity = x.severity.max(f.severity);
            // A device with the file at two paths is one device.
            devices.entry(f.change).or_default().insert(d.device);
        }
    }
    let mut out: Vec<FileDrift> = by
        .into_values()
        .map(|(mut x, devices)| {
            x.devices = devices
                .into_iter()
                .map(|(c, set)| (c, set.len() as u64))
                .collect();
            x
        })
        .collect();
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.sha256.cmp(&b.sha256)));
    out
}

/// One application across a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppDrift {
    /// The application, or `None` for files in no application.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<Uuid7>,
    /// Its name.
    pub name: String,
    /// The highest severity.
    pub severity: Severity,
    /// Its files with a finding.
    pub files: u64,
    /// Devices with a finding about it.
    pub devices: u64,
    /// Findings, by change.
    pub findings: BTreeMap<Change, u64>,
}

/// The run by application (#72), most severe first.
#[must_use]
pub fn by_application(run: &Run, apps: &[Application]) -> Vec<AppDrift> {
    let mut of: BTreeMap<Sha256Hex, &Application> = BTreeMap::new();
    for a in apps {
        for m in &a.members {
            of.entry(m.sha256).or_insert(a);
        }
    }
    type Acc = (
        Severity,
        BTreeSet<Sha256Hex>,
        BTreeSet<HostId>,
        BTreeMap<Change, u64>,
    );
    let mut by: BTreeMap<Option<Uuid7>, (String, Acc)> = BTreeMap::new();
    for d in &run.devices {
        for f in &d.findings {
            let Some(e) = f.entry() else { continue };
            let app = of.get(&e.sha256);
            let key = app.map(|a| a.id);
            let (_, acc) = by.entry(key).or_insert_with(|| {
                (
                    app.map_or_else(|| "(no application)".to_owned(), |a| a.name.clone()),
                    (
                        f.severity,
                        BTreeSet::new(),
                        BTreeSet::new(),
                        BTreeMap::new(),
                    ),
                )
            });
            acc.0 = acc.0.max(f.severity);
            acc.1.insert(e.sha256);
            acc.2.insert(d.device);
            *acc.3.entry(f.change).or_default() += 1;
        }
    }
    let mut out: Vec<AppDrift> = by
        .into_iter()
        .map(
            |(application, (name, (severity, files, devices, findings)))| AppDrift {
                application,
                name,
                severity,
                files: files.len() as u64,
                devices: devices.len() as u64,
                findings,
            },
        )
        .collect();
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.name.cmp(&b.name)));
    out
}

fn csv_field(s: &str) -> String {
    // A leading formula character is neutralised for spreadsheets.
    let s = if s.starts_with(['\t', '\r', '\n']) || s.trim_start().starts_with(['=', '+', '-', '@'])
    {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// The run's findings as CSV: one row per device and finding.
#[must_use]
pub fn csv(run: &Run) -> String {
    let mut out = String::from(
        "device,device_name,change,severity,risk,kind,path,sha256,reference_sha256,signer,product,version,executed\n",
    );
    for d in &run.devices {
        for f in &d.findings {
            let Some(e) = f.entry() else { continue };
            let reference_sha = match (&f.current, &f.reference) {
                (Some(_), Some(r)) => r.sha256.to_string(),
                _ => String::new(),
            };
            let kind = serde_json::to_value(e.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let change = serde_json::to_value(f.change)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let severity = serde_json::to_value(f.severity)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let cols = [
                d.device.0.to_string(),
                d.name.clone().unwrap_or_default(),
                change,
                severity,
                f.risk.to_string(),
                kind,
                e.path.clone().unwrap_or_default(),
                e.sha256.to_string(),
                reference_sha,
                e.signer.clone().unwrap_or_default(),
                e.product.clone().unwrap_or_default(),
                e.version.clone().unwrap_or_default(),
                f.executed.to_string(),
            ];
            let row: Vec<String> = cols.iter().map(|c| csv_field(c)).collect();
            let _ = writeln!(out, "{}", row.join(","));
        }
    }
    out
}

#[cfg(test)]
mod tests;
