//! Finding what no rule handles: every executable file in scope evaluated
//! against the policy in force, rolled up into subjects (applications,
//! then publisher and product, then file), with the policy-coverage
//! metric computed in the same pass.

use std::collections::{BTreeMap, BTreeSet};

use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::TraceId;
use palisade_policy::evaluate::{Evaluator, Subject as EvalSubject};
use palisade_policy::facts::PathVariables;
use palisade_policy::model::{ActionKind, RuleId};
use palisade_proto::discovery::{DiscoveryItem, DiscoverySource};
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::score::{self, Band, Signals, Weights};
use super::{CatalogueView, Dimensions, EvidenceSource, Kind, Subject};
use crate::analytics::Propagating;
use crate::apps::{Application, Evidence, FileFacts};
use crate::catalogue::{Category, Matching};
use crate::lookback;
use crate::recommend::draft;

const DAY: i64 = 86_400 * 1_000_000;

/// The window executions are counted over, in days.
pub const WINDOW_DAYS: i64 = 30;

/// How the policy in force decides one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum FileDecision {
    /// An explicit allow rule decides it.
    Allowed {
        /// The rule.
        rule: RuleId,
    },
    /// An explicit deny rule decides it.
    Denied {
        /// The rule.
        rule: RuleId,
    },
    /// Another explicit rule (`ignore`, `audit` and so on) decides it.
    Other {
        /// The rule.
        rule: RuleId,
    },
    /// No rule decides it: the default (unknown-application policy or the
    /// implicit deny) does.
    Unhandled,
}

impl FileDecision {
    pub(crate) fn from_decision(d: &palisade_policy::decision::Decision) -> Self {
        match d.matched_rule() {
            None => Self::Unhandled,
            Some(r) if d.action().permits() => Self::Allowed { rule: r.rule_id },
            Some(r) if d.action() == ActionKind::Deny => Self::Denied { rule: r.rule_id },
            Some(r) => Self::Other { rule: r.rule_id },
        }
    }

    /// The deciding rule, if a rule decides.
    #[must_use]
    pub const fn rule(self) -> Option<RuleId> {
        match self {
            Self::Allowed { rule } | Self::Denied { rule } | Self::Other { rule } => Some(rule),
            Self::Unhandled => None,
        }
    }
}

fn evaluate(e: &Evaluator<'_>, f: &FileFacts, path: Option<&str>) -> FileDecision {
    let Some(object_type) = draft::object_type(f) else {
        return FileDecision::Unhandled;
    };
    let facts = draft::object_facts(f, path);
    let variables = PathVariables::default();
    let context = EvaluationContext::default();
    let d = e.evaluate(
        &EvalSubject {
            object_type,
            facts: &facts,
            variables: &variables,
            context: &context,
        },
        TraceId([0; 16]),
    );
    FileDecision::from_decision(&d)
}

/// How `current` decides the file. Without a policy every file is
/// unhandled. The file is first evaluated without a path; if no rule
/// decides it, and every place it was seen is a fixed disk users cannot
/// write, it is evaluated at each place and is decided only if one rule
/// kind decides it everywhere. A path that is not proven safe is never
/// claimed, so a path rule only counts where its path is.
#[must_use]
pub fn decide(
    current: Option<&Evaluator<'_>>,
    f: &FileFacts,
    sightings: &[crate::apps::Sighting],
) -> FileDecision {
    decide_sightings(current, f, sightings)
}

/// Evaluates locations lazily when evidence comes from the retained event journal.
pub(crate) fn decide_sightings<S: std::borrow::Borrow<crate::apps::Sighting>>(
    current: Option<&Evaluator<'_>>,
    f: &FileFacts,
    sightings: impl IntoIterator<Item = S>,
) -> FileDecision {
    let Some(e) = current else {
        return FileDecision::Unhandled;
    };
    let mut decision = SightingDecision::new(e, f);
    if !decision.complete {
        for location in sightings {
            let s = location.borrow();
            decision.observe(e, f, s.path.as_deref(), s.fixed_volume, s.user_writable);
            if decision.complete {
                break;
            }
        }
    }
    decision.result()
}

/// Incremental form of the path-coverage check for streamed inventory reads.
pub(crate) struct SightingDecision {
    matched: Option<FileDecision>,
    pub(crate) complete: bool,
}

impl SightingDecision {
    pub(crate) fn new(e: &Evaluator<'_>, f: &FileFacts) -> Self {
        let plain = evaluate(e, f, None);
        Self {
            matched: (plain != FileDecision::Unhandled).then_some(plain),
            complete: plain != FileDecision::Unhandled,
        }
    }

    pub(crate) fn observe(
        &mut self,
        e: &Evaluator<'_>,
        f: &FileFacts,
        path: Option<&str>,
        fixed: Option<bool>,
        writable: Option<bool>,
    ) {
        let next = path
            .filter(|_| fixed == Some(true) && writable == Some(false))
            .map_or(FileDecision::Unhandled, |path| evaluate(e, f, Some(path)));
        if next == FileDecision::Unhandled
            || self.matched.is_some_and(|previous| {
                std::mem::discriminant(&previous) != std::mem::discriminant(&next)
            })
        {
            self.matched = None;
            self.complete = true;
        } else {
            self.matched.get_or_insert(next);
        }
    }

    pub(crate) fn result(&self) -> FileDecision {
        self.matched.unwrap_or(FileDecision::Unhandled)
    }
}

/// The devices and time an inbox build looks at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// The group, if the scope is one.
    pub group: Option<Uuid7>,
    /// Only these devices; every device when `None`.
    pub devices: Option<BTreeSet<HostId>>,
}

impl Scope {
    fn has(&self, d: HostId) -> bool {
        self.devices.as_ref().is_none_or(|s| s.contains(&d))
    }
}

/// Everything a scan reads besides the evidence.
#[derive(Clone, Copy)]
pub struct Inputs<'a> {
    /// The grouped applications (#72).
    pub applications: &'a [Application],
    /// The policy in force for the scope, if any.
    pub current: Option<&'a Evaluator<'a>>,
    /// The catalogue's matching of the applications (#78), if any.
    pub catalogue: Option<&'a Matching>,
    /// Files spreading without approval (#76), if computed.
    pub propagating: &'a [Propagating],
    /// A lookback report for the scope (#71), if one ran: its top items'
    /// would-blocks and blocks add to what the evidence shows.
    pub lookback: Option<&'a lookback::Report>,
    /// The score weights.
    pub weights: &'a Weights,
}

/// A subject no rule fully handles: what the scan found, before it is
/// merged with the stored inbox.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Candidate {
    /// `app:<id>`, `product:<publisher>|<product>` or `file:<sha256>`.
    pub key: String,
    /// What it is.
    pub subject: Subject,
    /// What kind of item.
    pub kind: Kind,
    /// Its files no rule decides.
    pub files: Vec<Sha256Hex>,
    /// Its files a rule decides.
    pub decided_files: usize,
    /// Devices its files are on.
    pub devices: u64,
    /// Users who ran its files.
    pub users: u64,
    /// Executions and loads in the last 30 days.
    pub executions: u64,
    /// Blocked and would-block executions.
    pub would_block: u64,
    /// First seen.
    pub first_seen: Option<Timestamp>,
    /// Last seen.
    pub last_seen: Option<Timestamp>,
    /// Learning and approval context from scoped events.
    pub linked: super::LinkedEvidence,
    /// Values behind the available inbox views and filters.
    pub dimensions: Dimensions,
    /// What the score read.
    pub signals: SignalView,
    /// The catalogue's view, if it matched.
    pub catalogue: Option<CatalogueView>,
    /// The priority score.
    pub score: u64,
    /// Its band.
    pub band: Band,
}

/// The risk flags behind a score, for display.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalView {
    /// A file has no trusted publisher.
    pub unsigned: bool,
    /// A file was seen in a folder users can write.
    pub user_writable: bool,
    /// A file masquerades.
    pub masquerade: bool,
    /// A file is spreading without approval.
    pub propagating: bool,
    /// Tenant inventory flags for the undecided files. Old records have unknown flags.
    #[serde(flatten)]
    pub rarity: crate::analytics::rarity::FileRarity,
    /// Largest observed member masquerade score, from 0 to 100.
    #[serde(default)]
    pub masquerade_max: u8,
    /// A member file matched an accepted known-malicious catalogue entry.
    #[serde(default)]
    pub malicious_file: bool,
    /// A scoped host reported a Windows Server edition.
    #[serde(default)]
    pub server_device: bool,
    /// Every file has a trusted publisher and product name.
    pub publisher_product: bool,
}

/// A subject every file of which a rule decides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decided {
    /// The subject's key.
    pub key: String,
    /// Files observed for this subject in this scope.
    pub files: Vec<Sha256Hex>,
    /// The deciding rules.
    pub rules: Vec<RuleId>,
    /// Every file is denied.
    pub denied: bool,
}

/// Policy coverage for one scope (#79): the share of applications,
/// executions and devices explicit rules decide.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Coverage {
    /// The group, if the scope is one.
    pub group: Option<Uuid7>,
    /// Whether every represented group has a policy in force.
    pub policy: bool,
    /// Subjects (applications, publisher and product, files) seen.
    pub apps_detected: usize,
    /// Of those, every file decided by an explicit rule.
    pub apps_decided: usize,
    /// Of those decided, every file denied.
    pub apps_denied: usize,
    /// Subjects with a file no rule decides.
    pub apps_unmanaged: usize,
    /// `apps_decided` over `apps_detected`, in percent; 100 with nothing
    /// detected.
    pub coverage_pct: f64,
    /// Executable files seen.
    pub files_detected: usize,
    /// Of those, decided by an explicit rule.
    pub files_decided: usize,
    /// Executions and loads in the last 30 days.
    pub executions: u64,
    /// Of those, of files any explicit rule decides.
    #[serde(default)]
    pub executions_decided: u64,
    /// Of those, of files an explicit allow rule decides.
    pub executions_allowed: u64,
    /// Of those, of files an explicit deny rule decides.
    pub executions_denied: u64,
    /// `executions_allowed` over `executions`, in percent: what runs
    /// because a person decided it should (#79 `executions_covered_pct`).
    pub executions_covered_pct: f64,
    /// Executions of files any explicit rule decides, in percent.
    pub executions_decided_pct: f64,
    /// Devices with executions in the last 30 days.
    pub devices: usize,
    /// Of those, devices whose every execution is of a decided file.
    pub devices_decided: usize,
    /// `devices_decided` over `devices`, in percent.
    pub devices_decided_pct: f64,
}

impl Coverage {
    pub(crate) fn update_percentages(&mut self) {
        self.coverage_pct = pct(usize64(self.apps_decided), usize64(self.apps_detected));
        self.executions_covered_pct = pct(self.executions_allowed, self.executions);
        self.executions_decided_pct = pct(self.executions_decided, self.executions);
        self.devices_decided_pct = pct(usize64(self.devices_decided), usize64(self.devices));
    }
}

/// What a scan found.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Scan {
    /// Subjects no rule fully handles, highest score first.
    pub candidates: Vec<Candidate>,
    /// Subjects rules fully handle.
    pub decided: Vec<Decided>,
    /// The coverage metric.
    pub coverage: Coverage,
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a share for display; counts far below 2^52"
)]
fn pct(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        100.0
    } else {
        part as f64 * 100.0 / whole as f64
    }
}

fn usize64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn within(t: Timestamp, now: Timestamp) -> bool {
    t <= now && now.unix_micros() - t.unix_micros() < WINDOW_DAYS * DAY
}

#[derive(Default)]
struct Tally {
    devices: BTreeSet<HostId>,
    users: BTreeSet<String>,
    decision_event: bool,
    imported: BTreeMap<DiscoverySource, u8>,
    executions: u64,
    would_block: u64,
    first: Option<Timestamp>,
    last: Option<Timestamp>,
}

impl Tally {
    fn seen(&mut self, t: Option<Timestamp>) {
        if let Some(t) = t {
            self.first = Some(self.first.map_or(t, |f| f.min(t)));
            self.last = Some(self.last.map_or(t, |l| l.max(t)));
        }
    }
}

/// Scans `evidence` within `scope`: every executable file's decision under
/// the policy in force, rolled up into subjects. An application is one
/// subject; a file in no application falls back to its trusted publisher
/// and product, and then to the file itself.
#[must_use]
pub fn scan(evidence: &Evidence, scope: &Scope, inputs: &Inputs<'_>, now: Timestamp) -> Scan {
    scan_with_imports(evidence, scope, inputs, now, &[])
}

pub(super) fn scan_with_imports(
    evidence: &Evidence,
    scope: &Scope,
    inputs: &Inputs<'_>,
    now: Timestamp,
    imports: &[DiscoveryItem],
) -> Scan {
    // Per file, in scope.
    let mut tallies: BTreeMap<Sha256Hex, Tally> = BTreeMap::new();
    let mut device_execs: BTreeMap<HostId, Vec<Sha256Hex>> = BTreeMap::new();
    for (sha, list) in &evidence.sightings {
        for s in list.iter().filter(|s| scope.has(s.device)) {
            let t = tallies.entry(*sha).or_default();
            t.devices.insert(s.device);
            t.seen(s.first_seen);
        }
    }
    let mut blocked = BTreeSet::new();
    for x in evidence.executions.iter().filter(|x| scope.has(x.device)) {
        if x.prevented {
            blocked.insert(x.sha256);
        }
        let t = tallies.entry(x.sha256).or_default();
        t.decision_event = true;
        t.devices.insert(x.device);
        t.seen(Some(x.at));
        if within(x.at, now) {
            t.executions += 1;
            device_execs.entry(x.device).or_default().push(x.sha256);
            if let Some(u) = &x.user {
                t.users.insert(u.clone());
            }
        }
        if x.blocked {
            t.would_block += 1;
        }
    }
    if let Some(r) = inputs.lookback {
        for item in &r.top_items {
            let Some(sha) = item
                .key
                .strip_prefix("sha256:")
                .and_then(|h| h.parse::<Sha256Hex>().ok())
            else {
                continue;
            };
            if let Some(t) = tallies.get_mut(&sha) {
                t.would_block = t
                    .would_block
                    .max(item.totals.would_block + item.totals.blocked);
            }
            if item.totals.blocked > 0 {
                blocked.insert(sha);
            }
        }
    }
    // Uploaded device names and reported outcomes do not count as enrolled hosts or agent runs.
    let mut imported_facts = BTreeMap::new();
    for item in imports {
        let Some(hash) = item.key() else { continue };
        let tally = tallies.entry(hash).or_default();
        tally
            .imported
            .insert(item.source, crate::discovery::confidence(item.source));
        tally.seen(item.time);
        if tally.devices.is_empty() || !evidence.files.contains_key(&hash) {
            imported_facts
                .entry(hash)
                .or_insert_with(|| crate::discovery::facts(item));
        }
    }
    // Untyped discoveries still need triage, even when they cannot supply a rule.
    let files: BTreeMap<Sha256Hex, &FileFacts> = tallies
        .iter()
        .filter_map(|(hash, tally)| {
            let facts = imported_facts
                .get(hash)
                .or_else(|| evidence.files.get(hash))?;
            (!tally.imported.is_empty() || (!facts.empty && draft::object_type(facts).is_some()))
                .then_some((*hash, facts))
        })
        .collect();
    let decisions: BTreeMap<Sha256Hex, FileDecision> = files
        .iter()
        .map(|(s, f)| {
            // Imported locations carry no verified path safety facts.
            let allow_paths = tallies.get(s).is_none_or(|t| t.imported.is_empty());
            let sightings = evidence
                .sightings
                .get(s)
                .into_iter()
                .flatten()
                .filter(|entry| allow_paths && scope.has(entry.device));
            (*s, decide_sightings(inputs.current, f, sightings))
        })
        .collect();
    let propagating: BTreeSet<Sha256Hex> = inputs.propagating.iter().map(|p| p.sha256).collect();

    // Subjects.
    let mut subjects: Vec<(String, Subject, Vec<Sha256Hex>, Option<Uuid7>)> = Vec::new();
    let mut placed = BTreeSet::new();
    for a in inputs.applications {
        let members: Vec<Sha256Hex> = a
            .members
            .iter()
            .map(|m| m.sha256)
            .filter(|s| files.contains_key(s) && !imported_facts.contains_key(s))
            .collect();
        if members.is_empty() {
            continue;
        }
        placed.extend(members.iter().copied());
        subjects.push((
            format!("app:{}", a.id),
            Subject::Application {
                id: a.id,
                name: a.name.clone(),
            },
            members,
            Some(a.id),
        ));
    }
    let mut products: BTreeMap<(String, String), Vec<Sha256Hex>> = BTreeMap::new();
    for (sha, f) in files.iter().filter(|(s, _)| !placed.contains(*s)) {
        match (f.publisher.as_deref(), f.product()) {
            (Some(p), Some(n)) => products
                .entry((p.to_owned(), n.to_owned()))
                .or_default()
                .push(*sha),
            _ => subjects.push((
                format!("file:{sha}"),
                Subject::File {
                    sha256: *sha,
                    name: f.file_name.clone(),
                },
                vec![*sha],
                None,
            )),
        }
    }
    for ((publisher, product), list) in products {
        subjects.push((
            format!("product:{publisher}|{product}"),
            Subject::Product { publisher, product },
            list,
            None,
        ));
    }

    let mut out = Scan::default();
    for (key, subject, members, app) in subjects {
        let undecided: Vec<Sha256Hex> = members
            .iter()
            .filter(|s| decisions.get(s).is_none_or(|d| d.rule().is_none()))
            .copied()
            .collect();
        if undecided.is_empty() {
            let rules: BTreeSet<RuleId> = members
                .iter()
                .filter_map(|s| decisions.get(s).and_then(|d| d.rule()))
                .collect();
            let denied = members
                .iter()
                .all(|s| matches!(decisions.get(s), Some(FileDecision::Denied { .. })));
            out.decided.push(Decided {
                key,
                files: members,
                rules: rules.into_iter().collect(),
                denied,
            });
            continue;
        }
        let mut t = Tally::default();
        let mut dimensions = Dimensions {
            files: members.iter().copied().collect(),
            ..Dimensions::default()
        };
        let mut signals = Signals::default();
        let mut view = SignalView {
            rarity: crate::analytics::rarity::FileRarity::any(
                &undecided,
                &evidence.tenant_file_rarity,
            ),
            publisher_product: true,
            ..SignalView::default()
        };
        for s in &members {
            let Some(ft) = tallies.get(s) else { continue };
            t.devices.extend(ft.devices.iter().copied());
            t.users.extend(ft.users.iter().cloned());
            if !ft.imported.is_empty() {
                dimensions.sources.insert(EvidenceSource::ImportedDiscovery);
                dimensions.imported.insert(*s, ft.imported.clone());
            }
            if ft.decision_event {
                dimensions.sources.insert(EvidenceSource::DecisionEvent);
            }
            t.executions += ft.executions;
            t.would_block += ft.would_block;
            t.seen(ft.first);
            t.seen(ft.last);
            let f = files.get(s);
            if let Some(publisher) = f.and_then(|f| f.publisher.as_ref()) {
                dimensions.publishers.insert(publisher.clone());
            }
            dimensions
                .signatures
                .insert(f.map(|f| f.signature).unwrap_or_default());
            view.unsigned |= f.is_some_and(|f| f.publisher.is_none());
            view.publisher_product &=
                f.is_some_and(|f| f.publisher.is_some() && f.product().is_some());
            view.masquerade_max = view.masquerade_max.max(f.map_or(0, |f| f.masquerade));
            view.masquerade = view.masquerade_max >= MASQUERADE_THRESHOLD;
            view.propagating |= propagating.contains(s);
            for sighting in evidence
                .sightings
                .get(s)
                .into_iter()
                .flatten()
                .filter(|x| scope.has(x.device))
            {
                dimensions.sources.insert(EvidenceSource::FileSighting);
                view.user_writable |= sighting.user_writable == Some(true);
                if let Some(path) = &sighting.path {
                    let mut fact = palisade_policy::facts::PathFact::new(
                        path,
                        &palisade_core::path::VolumeMap::default(),
                    );
                    fact.user_writable = sighting.user_writable;
                    let volume = (sighting.fixed_volume == Some(true))
                        .then_some(palisade_policy::unknown::VolumeKind::Fixed);
                    let classes = palisade_policy::unknown::location::classify(
                        &fact,
                        &PathVariables::default(),
                        volume,
                        &[],
                    );
                    dimensions.locations.extend(classes.classes.matching());
                }
            }
        }
        let catalogue = app.and_then(|id| {
            inputs
                .catalogue?
                .assessed
                .iter()
                .find(|a| a.application == id)
                .map(|a| CatalogueView {
                    entry: a.entry.clone(),
                    name: a.name.clone(),
                    category: a.category,
                    combined: a.combined,
                    review_priority: a.review_priority,
                    end_of_life: a.end_of_life,
                    known_malicious: a.category == Category::KnownMalicious,
                    version_risks: a.version_risks.clone(),
                })
        });
        view.malicious_file = inputs
            .catalogue
            .is_some_and(|m| members.iter().any(|h| m.malicious_files.contains(h)));
        if view.malicious_file {
            dimensions.sources.insert(EvidenceSource::Catalogue);
        }
        signals.known_malicious = view.malicious_file;
        view.server_device = t.devices.iter().any(|d| evidence.is_server(*d));
        signals.server_device = view.server_device;
        signals.rarity = view.rarity;
        signals.devices = usize64(t.devices.len());
        signals.executions = t.executions;
        signals.would_block = t.would_block;
        signals.unsigned = view.unsigned;
        signals.user_writable = view.user_writable;
        signals.masquerade = view.masquerade;
        signals.propagating = view.propagating;
        signals.publisher_product = view.publisher_product;
        if let Some(c) = &catalogue {
            dimensions.sources.insert(EvidenceSource::Catalogue);
            signals.catalogue_combined = c.combined;
            signals.review_priority = c.review_priority || c.combined.is_none();
            signals.end_of_life = c.end_of_life;
            signals.known_malicious |= c.known_malicious;
        }
        let score = score::score(&signals, inputs.weights);
        let kind = if members.iter().any(|s| blocked.contains(s)) {
            Kind::Blocked
        } else if view.propagating {
            Kind::Propagating
        } else if t.would_block > 0 {
            Kind::WouldBlock
        } else if !dimensions.imported.is_empty() && t.devices.is_empty() {
            Kind::ImportedDiscovery
        } else {
            Kind::Unmanaged
        };
        out.candidates.push(Candidate {
            key,
            subject,
            kind,
            decided_files: members.len() - undecided.len(),
            files: undecided,
            devices: signals.devices,
            users: usize64(t.users.len()),
            executions: t.executions,
            would_block: t.would_block,
            first_seen: t.first,
            last_seen: t.last,
            linked: super::LinkedEvidence::default(),
            dimensions: Dimensions {
                devices: t.devices,
                users: t.users,
                ..dimensions
            },
            signals: view,
            catalogue,
            score,
            band: inputs.weights.band(score),
        });
    }
    out.candidates
        .sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.key.cmp(&b.key)));
    out.decided.sort_by(|a, b| a.key.cmp(&b.key));

    // Coverage.
    let mut c = Coverage {
        group: scope.group,
        policy: inputs.current.is_some(),
        apps_detected: out.candidates.len() + out.decided.len(),
        apps_decided: out.decided.len(),
        apps_denied: out.decided.iter().filter(|d| d.denied).count(),
        apps_unmanaged: out.candidates.len(),
        files_detected: decisions.len(),
        files_decided: decisions.values().filter(|d| d.rule().is_some()).count(),
        ..Coverage::default()
    };
    for list in device_execs.values() {
        let mut all_decided = true;
        let mut counted = false;
        for s in list {
            let Some(d) = decisions.get(s) else { continue };
            counted = true;
            c.executions += 1;
            c.executions_decided += u64::from(d.rule().is_some());
            match d {
                FileDecision::Allowed { .. } => c.executions_allowed += 1,
                FileDecision::Denied { .. } => c.executions_denied += 1,
                FileDecision::Other { .. } => {}
                FileDecision::Unhandled => all_decided = false,
            }
        }
        if counted {
            c.devices += 1;
            c.devices_decided += usize::from(all_decided);
        }
    }
    c.update_percentages();
    out.coverage = c;
    out
}
