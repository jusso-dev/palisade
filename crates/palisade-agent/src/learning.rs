//! Scoped learning on the agent (#70): records the learning candidates a
//! learning window sees, learned or not, and reports them through the
//! event pipeline.
//!
//! The policy decides what is learnable (`palisade_policy::learning`);
//! this module feeds it what the device sees and keeps the bookkeeping.
//! [`LearningRecorder::observe`] takes one execution or image load, with
//! the facts known about the file:
//!
//! 1. It does nothing unless the device's mode is `learning` (from the
//!    mode controller, #69) and learning is open: a scope with triggers
//!    opens only once one fires ([`LearningRecorder::process_started`]),
//!    for `post_trigger_secs` of trusted time.
//! 2. The running policy evaluates the file. Only a learning candidate
//!    (an object only the implicit deny would block) goes further: a
//!    file an allow already covers needs no learning, and a file a deny
//!    rule blocks, a mandatory blocklist above all, is never learned.
//! 3. The scope and the location rules sort it: out of scope (dropped),
//!    learned, or not learned with a reason.
//! 4. Each distinct file and assessment (by SHA-256, else path) is reported once per
//!    window as a `learning.item` event; later sightings only count.
//!    A library loaded by a learned process is in scope too
//!    (`capture_modules`), but still goes through the location rules.
//!
//! # Bounds
//!
//! At most [`Limits::max_items_per_window`] items per window, and at most
//! [`Limits::max_items_per_device_per_hour`] new items an hour. Past
//! either, learning is paused for the window: one `over_limit` item says
//! so, and health is degraded until the window changes.
//!
//! # Fail closed (ADR 0018)
//!
//! Without trusted time a trigger cannot open learning. A file the policy
//! could not decide (no decision, a disabled device) is not a learning
//! candidate. A location that cannot be established is `unknown_location`,
//! never learned. The recorder only ever reports: it changes no decision.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use palisade_core::platform::{ProcessKey, UserFolderResolver};
use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::context::{EvaluationContext, UserContext};
use palisade_policy::decision::TraceId;
use palisade_policy::evaluate::Subject;
use palisade_policy::facts::{ObjectFacts, PathVariables};
use palisade_policy::learning::{
    Assessment, Candidate, CompiledScope, DeniedLocationExceptions, NotLearnedReason, TriggerEvent,
    TriggerState,
};
use palisade_policy::mode::DeviceState;
use palisade_policy::mode::implicit_baseline::BaselineCandidate;
use palisade_policy::model::{Field, Mode, ObjectType};
use palisade_policy::unknown::VolumeKind;
use palisade_proto::events::{
    BoundedVec, DeviceType, Event, EventType, File, Hashes, Learning, LearningStatus, LongText,
    Outcome, PolicyRef, Sha256Hex, Sid, Timestamp, Token, User,
};

use crate::pipeline::core::new_event;
use crate::platform::apply_user_folders;
use crate::subsystem::Health;

/// The default most items per window (#70).
pub const DEFAULT_MAX_ITEMS_PER_WINDOW: u64 = 50_000;
/// The default most new items per hour (#70).
pub const DEFAULT_MAX_ITEMS_PER_HOUR: u64 = 5_000;
/// The most ancestors recorded per item.
pub const MAX_ANCESTRY: usize = 8;

/// The recorder's bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most items reported in one window.
    pub max_items_per_window: u64,
    /// Most new items reported in one hour.
    pub max_items_per_device_per_hour: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_items_per_window: DEFAULT_MAX_ITEMS_PER_WINDOW,
            max_items_per_device_per_hour: DEFAULT_MAX_ITEMS_PER_HOUR,
        }
    }
}

/// Where the reports go: the event pipeline's intake, or a test sink.
pub trait LearningSink: Send + Sync {
    /// Offers one event. Returns `false` if it was refused; the caller
    /// counts it.
    fn offer(&self, event: Event) -> bool;
}

impl LearningSink for crate::pipeline::intake::Intake {
    fn offer(&self, event: Event) -> bool {
        Self::offer(self, event)
    }
}

/// First opening under a newly activated, signed policy. Shared by every
/// observation of that snapshot, even if the recorder sees an older view.
#[derive(Debug)]
pub struct LearningActivation {
    at: Timestamp,
    first: std::sync::OnceLock<Option<palisade_proto::events::LearningTriggerEvidence>>,
}

impl LearningActivation {
    pub(crate) fn new(at: Timestamp) -> Self {
        Self {
            at,
            first: Default::default(),
        }
    }
}

/// The running policy and the device's state, as the recorder needs them.
#[derive(Clone, Copy, Debug)]
pub struct PolicyView<'a> {
    /// The compiled policy.
    pub snapshot: &'a palisade_policy::engine::Snapshot,
    /// The device's state: its base mode (learning or not).
    pub state: &'a DeviceState,
    /// The policy's revision, which names the window.
    pub revision: u64,
    /// Digest of the bundle used for this observation, absent for a built-in policy.
    pub bundle_hash: Option<Sha256Hex>,
    /// Present only when this process witnessed a new signed activation.
    pub activation: Option<&'a LearningActivation>,
    /// Trusted time, in seconds since the epoch, if the agent has it.
    pub trusted_now: Option<i64>,
}

/// One execution, image load, or installer file write.
#[derive(Clone, Debug)]
pub struct Observation {
    /// An executable started, or a library, driver, script or installer was
    /// loaded or written.
    pub object_type: ObjectType,
    /// The file's facts: path (with its volume and ACL facts), hashes and
    /// signers, as far as they are known.
    pub facts: ObjectFacts,
    /// The path variables for the user it ran as (machine variables when a
    /// [`UserFolderResolver`] is attached to the recorder).
    pub variables: PathVariables,
    /// The user, as a SID.
    pub user_sid: Option<String>,
    /// The image paths of the processes above it, nearest first (for a file
    /// write, the writer process first). `None` when not known.
    pub ancestors: Option<Vec<String>>,
    /// The process that loaded it was itself learned in this window (for
    /// `capture_modules`).
    pub loaded_by_learned: bool,
    /// True when the file was captured as written by a scoped installer or
    /// window process tree rather than observed executing (#70).
    pub written_by_window_process: bool,
    /// True when the file matched an explicitly opted-in curated catalogue
    /// entry (#78) eligible for the denied-location exception.
    pub catalogue_match: bool,
    /// Masquerade score (`0..=100`, #55) of the file or the process that
    /// spawned/loaded it. Scores at or above [`MASQUERADE_THRESHOLD`] are
    /// never learned (#69).
    pub masquerade_score: Option<u8>,
    /// When it happened, wall clock, for the event.
    pub at: Timestamp,
}

/// One file written during an active learning window (Kernel-File / USN, #70).
///
/// Only files written by a scoped installer or window process (or one of its
/// verified descendants) are captured; unrelated concurrent writers are
/// excluded with [`Observed::OutOfScope`].
#[derive(Clone, Debug)]
pub struct FileWriteObservation {
    /// The kind of executable, library, driver, script or installer written.
    pub object_type: ObjectType,
    /// The written file's facts: path (with volume and ACL facts), hashes and
    /// signers, as far as they are known.
    pub facts: ObjectFacts,
    /// The path variables for the user whose process wrote the file (or
    /// machine variables when a [`UserFolderResolver`] is attached).
    pub variables: PathVariables,
    /// The writer process's user SID, if known.
    pub user_sid: Option<String>,
    /// The writer process's unique [`ProcessKey`], if known.
    pub writer_key: Option<ProcessKey>,
    /// Verified ancestor [`ProcessKey`]s of the writer process, nearest first.
    pub writer_ancestry_keys: Vec<ProcessKey>,
    /// The writer process's image path followed by its verified ancestor
    /// image paths, nearest first.
    pub writer_ancestry: Vec<String>,
    /// True when the written file matched an explicitly opted-in curated
    /// catalogue entry (#78).
    pub catalogue_match: bool,
    /// When the file write completed, wall clock, for the event.
    pub at: Timestamp,
}

/// What [`LearningRecorder::observe`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observed {
    /// Not learning, learning not open, or not a learning candidate.
    Skipped,
    /// Outside the scope.
    OutOfScope,
    /// Reported now, learned.
    Learned,
    /// Reported now, not learned.
    NotLearned(NotLearnedReason),
    /// Already reported in this window: counted.
    Seen,
    /// Paused at a limit.
    OverLimit,
    /// The sink refused the event.
    Dropped,
}

#[derive(Debug, Default)]
struct Window {
    revision: u64,
    bundle_hash: Option<Sha256Hex>,
    scope: Option<Arc<CompiledScope>>,
    trigger: TriggerState,
    evidence: Option<palisade_proto::events::LearningTriggerEvidence>,
    /// Every item reported in the window, with its count.
    items: BTreeMap<(String, Assessment), u64>,
    /// Items learned in the window, by path, for `capture_modules`.
    learned_paths: BTreeSet<String>,
    /// Verified process keys belonging to the scoped installer / window
    /// process tree (roots that matched scope or fired a trigger, plus their
    /// verified descendants) for `written_by_window_process` attribution.
    // The value permits this instance to pass its membership to descendants.
    window_process_keys: BTreeMap<ProcessKey, bool>,
    /// Distinct learned items by SHA-256 -> observed path, for
    /// `implicit_baseline_on_enforce: seen_during_learning` (#69).
    learned_hashes: BTreeMap<String, String>,
    reported: u64,
    hour: Option<(i64, u64)>,
    paused: bool,
    dropped: u64,
}

impl Window {
    // Only the first match opens the recorder. A later, better identified
    // match cannot replace an undated or unverified opening.
    fn witness(&mut self, matched: usize, at: i64, view: &PolicyView<'_>) {
        if self.trigger.fired_at.is_some() {
            return;
        }
        let seconds = at.div_euclid(1_000_000);
        self.trigger
            .fire(view.trusted_now.map(|now| now.min(seconds)));
        if let (Some(activation), Some(fired)) = (view.activation, self.trigger.fired_at) {
            let proof = Timestamp::from_unix_micros(at)
                .filter(|at| view.bundle_hash.is_some() && fired == seconds && *at >= activation.at)
                .zip(u32::try_from(matched).ok())
                .map(|(at, index)| palisade_proto::events::LearningTriggerEvidence { at, index });
            if *activation.first.get_or_init(|| proof) == proof {
                self.evidence = proof;
            }
        }
    }
}

/// The recorder (see the module docs).
pub struct LearningRecorder {
    sink: Arc<dyn LearningSink>,
    limits: Limits,
    exceptions: DeniedLocationExceptions,
    user_folders: Option<Arc<dyn UserFolderResolver>>,
    window: Mutex<Window>,
}

impl std::fmt::Debug for LearningRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LearningRecorder")
            .field("limits", &self.limits)
            .field("has_exceptions", &!self.exceptions.is_empty())
            .field("has_user_folders", &self.user_folders.is_some())
            .finish_non_exhaustive()
    }
}

impl LearningRecorder {
    /// A recorder reporting to `sink`, within `limits`.
    pub fn new(sink: Arc<dyn LearningSink>, limits: Limits) -> Self {
        Self {
            sink,
            limits,
            exceptions: DeniedLocationExceptions::default(),
            user_folders: None,
            window: Mutex::default(),
        }
    }

    /// Attaches explicit opt-in denied-location exceptions (#70, #78).
    /// Exempted files are always learned strictly as `hash_or_publisher` and
    /// flagged on the emitted `learning.item` event.
    #[must_use]
    pub fn with_denied_location_exceptions(mut self, exceptions: DeniedLocationExceptions) -> Self {
        self.exceptions = exceptions;
        self
    }

    /// Attaches a per-user [`UserFolderResolver`] (#70) so observations
    /// resolve `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%` and `%TEMP%`
    /// for the acting user SID before scope and location evaluation.
    #[must_use]
    pub fn with_user_folders(mut self, resolver: Arc<dyn UserFolderResolver>) -> Self {
        self.user_folders = Some(resolver);
        self
    }

    fn resolve_variables(&self, base: &PathVariables, user_sid: Option<&str>) -> PathVariables {
        let Some(resolver) = &self.user_folders else {
            return base.clone();
        };
        let folders = user_sid.and_then(|sid| resolver.resolve(sid).ok().flatten());
        apply_user_folders(base, folders.as_ref())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a new window when the policy revision or bundle changes, and compiles
    /// its scope. A scope that does not compile (validation rules this out)
    /// leaves learning closed.
    fn sync(&self, w: &mut Window, view: &PolicyView<'_>) {
        if w.scope.is_some() && w.revision == view.revision && w.bundle_hash == view.bundle_hash {
            return;
        }
        let scope = match &view
            .snapshot
            .policy()
            .document()
            .policy
            .mode_options
            .learning
        {
            None => Some(CompiledScope::default()),
            Some(s) => CompiledScope::compile(s).ok(),
        };
        *w = Window {
            revision: view.revision,
            bundle_hash: view.bundle_hash,
            scope: scope.map(Arc::new),
            ..Window::default()
        };
    }

    /// A reported name can request identity tiers early. Only a verified
    /// process start can actually open the window in the live evaluator.
    pub(crate) fn may_trigger_start(
        &self,
        view: &PolicyView<'_>,
        image: &str,
        variables: &PathVariables,
    ) -> bool {
        if view.state.mode != Mode::Learning {
            return false;
        }
        let mut w = self.lock();
        self.sync(&mut w, view);
        w.trigger.fired_at.is_none()
            && w.scope
                .as_ref()
                .is_some_and(|scope| scope.fires(TriggerEvent::ProcessStart(image), variables))
    }

    /// A process started: it may fire a trigger.
    pub fn process_started(&self, view: &PolicyView<'_>, image: &str, variables: &PathVariables) {
        let mut w = self.lock();
        self.sync(&mut w, view);
        let Some(scope) = w.scope.clone() else {
            return;
        };
        if view.state.mode == Mode::Learning
            && scope.fires(TriggerEvent::ProcessStart(image), variables)
        {
            w.trigger.fire(view.trusted_now);
        }
    }

    /// Registers a started process with its verified [`ProcessKey`] and
    /// verified ancestor keys/paths so files written by the scoped installer
    /// or its verified descendants are attributed with
    /// `written_by_window_process = true` (#70).
    pub fn register_window_process(
        &self,
        view: &PolicyView<'_>,
        key: ProcessKey,
        image: &str,
        _ancestors: Option<&[String]>,
        ancestor_keys: &[ProcessKey],
        variables: &PathVariables,
    ) -> bool {
        let mut w = self.lock();
        self.sync(&mut w, view);
        let Some(scope) = w.scope.clone() else {
            return false;
        };
        if view.state.mode != Mode::Learning {
            return false;
        }
        let matched = scope.matching_trigger(TriggerEvent::ProcessStart(image), variables);
        if let Some(index) = matched {
            w.witness(index, key.created.0, view);
        }
        let inherited = ancestor_keys
            .iter()
            .any(|k| w.window_process_keys.get(k) == Some(&true));
        let membership = if inherited {
            Some(true)
        } else if scope.has_process_filter() {
            scope.root_descendants(image, variables)
        } else {
            matched.map(|_| true)
        };
        if let Some(descendants) = membership {
            w.window_process_keys.insert(key, descendants);
        }
        membership.is_some()
    }

    /// A file was written: it may fire a trigger.
    pub fn path_written(&self, view: &PolicyView<'_>, path: &str, variables: &PathVariables) {
        let mut w = self.lock();
        self.sync(&mut w, view);
        let Some(scope) = w.scope.clone() else {
            return;
        };
        if view.state.mode == Mode::Learning
            && scope.fires(TriggerEvent::PathWrite(path), variables)
        {
            w.trigger.fire(view.trusted_now);
        }
    }

    /// Positive write by a tracked process, dated at the kernel observation.
    pub(crate) fn witnessed_write(
        &self,
        view: &PolicyView<'_>,
        path: &str,
        variables: &PathVariables,
        at: Timestamp,
    ) {
        let mut w = self.lock();
        self.sync(&mut w, view);
        if view.state.mode == Mode::Learning
            && let Some(index) = w
                .scope
                .as_ref()
                .and_then(|s| s.matching_trigger(TriggerEvent::PathWrite(path), variables))
        {
            w.witness(index, at.unix_micros(), view);
        }
    }

    /// Captures a file written during an active learning window
    /// (`written_by_window_process = true`, #70).
    ///
    /// Files written by the scoped installer process or its verified
    /// descendants are evaluated against policy, scope and location rules and
    /// reported with `written_by_window_process = true`. Files written by
    /// unrelated concurrent processes are excluded with
    /// [`Observed::OutOfScope`].
    pub fn observe_file_write(
        &self,
        view: &PolicyView<'_>,
        write: &FileWriteObservation,
    ) -> Observed {
        let effective_vars = self.resolve_variables(&write.variables, write.user_sid.as_deref());
        let obs = Observation {
            object_type: write.object_type,
            facts: write.facts.clone(),
            variables: effective_vars,
            user_sid: write.user_sid.clone(),
            ancestors: Some(write.writer_ancestry.clone()),
            loaded_by_learned: false,
            written_by_window_process: true,
            catalogue_match: write.catalogue_match,
            masquerade_score: None,
            at: write.at,
        };
        self.record_file_write(view, write.writer_key, &obs, || is_candidate(view, &obs))
            .0
    }

    pub(crate) fn record_file_write(
        &self,
        view: &PolicyView<'_>,
        writer: Option<ProcessKey>,
        obs: &Observation,
        candidate: impl FnOnce() -> bool,
    ) -> (Observed, bool) {
        let mut w = self.lock();
        self.sync(&mut w, view);
        let Some(scope) = w.scope.clone() else {
            return (Observed::Skipped, false);
        };
        if view.state.mode != Mode::Learning {
            return (Observed::Skipped, false);
        }
        // Never let a missing, reused or unregistered process identity stand
        // in for the installer, even when the supplied ancestry names it.
        if !writer.is_some_and(|key| {
            key.pid != std::process::id()
                && key.created.0 <= obs.at.unix_micros()
                && w.window_process_keys.contains_key(&key)
        }) {
            return (Observed::OutOfScope, false);
        }
        let event_secs = obs.at.unix_micros().div_euclid(1_000_000);
        if let Some(p) = &obs.facts.path
            && let Some(index) =
                scope.matching_trigger(TriggerEvent::PathWrite(p.path.as_str()), &obs.variables)
        {
            w.witness(index, obs.at.unix_micros(), view);
        }
        if !w.trigger.open(&scope, view.trusted_now) || !w.trigger.open(&scope, Some(event_secs)) {
            return (Observed::Skipped, false);
        }
        if !candidate() {
            return (Observed::Skipped, false);
        }
        self.record_locked(&mut w, &scope, view, obs)
    }

    /// An execution learned through the policy and scope checks may also be
    /// the root of a write capture in a window without a process filter.
    pub(crate) fn learned_process(&self, revision: u64, key: ProcessKey) {
        let mut w = self.lock();
        if w.revision == revision && w.scope.as_ref().is_some_and(|s| !s.has_process_filter()) {
            w.window_process_keys.insert(key, true);
        }
    }

    pub(crate) fn forget_process(&self, key: ProcessKey) {
        self.lock().window_process_keys.remove(&key);
    }

    /// Whether `key` is currently tracked as a scoped window process.
    #[must_use]
    pub fn is_window_process(&self, key: ProcessKey) -> bool {
        self.lock().window_process_keys.contains_key(&key)
    }

    /// Whether the recorder needs identity and location facts for this window.
    pub(crate) fn open(&self, view: &PolicyView<'_>) -> bool {
        if view.state.mode != Mode::Learning {
            return false;
        }
        let mut w = self.lock();
        self.sync(&mut w, view);
        w.scope
            .as_ref()
            .is_some_and(|s| w.trigger.open(s, view.trusted_now))
    }

    /// Both the observation and the trusted processing time must fall in the
    /// trigger window. A delayed event cannot extend or predate the trigger.
    pub(crate) fn open_at(&self, view: &PolicyView<'_>, at: Timestamp) -> bool {
        if view.state.mode != Mode::Learning {
            return false;
        }
        let mut w = self.lock();
        self.sync(&mut w, view);
        w.scope.as_ref().is_some_and(|s| {
            w.trigger.open(s, view.trusted_now)
                && w.trigger
                    .open(s, Some(at.unix_micros().div_euclid(1_000_000)))
        })
    }

    /// Records one execution or image load (see the module docs).
    pub fn observe(&self, view: &PolicyView<'_>, o: &Observation) -> Observed {
        if self.user_folders.is_some() {
            let mut resolved = o.clone();
            resolved.variables = self.resolve_variables(&o.variables, o.user_sid.as_deref());
            return self
                .record(view, &resolved, || is_candidate(view, &resolved))
                .0;
        }
        self.record(view, o, || is_candidate(view, o)).0
    }

    /// The live caller supplies its decision, including token and session context.
    /// The second result tracks this process instance even on a repeat sighting.
    pub(crate) fn record(
        &self,
        view: &PolicyView<'_>,
        o: &Observation,
        candidate: impl FnOnce() -> bool,
    ) -> (Observed, bool) {
        let mut w = self.lock();
        self.sync(&mut w, view);
        let Some(scope) = w.scope.clone() else {
            return (Observed::Skipped, false);
        };
        if view.state.mode != Mode::Learning
            || !w.trigger.open(&scope, view.trusted_now)
            || !candidate()
        {
            return (Observed::Skipped, false);
        }
        self.record_locked(&mut w, &scope, view, o)
    }

    fn record_locked(
        &self,
        w: &mut Window,
        scope: &CompiledScope,
        view: &PolicyView<'_>,
        o: &Observation,
    ) -> (Observed, bool) {
        let candidate = Candidate {
            object_type: o.object_type,
            facts: &o.facts,
            variables: &o.variables,
            user_sid: o.user_sid.as_deref(),
            ancestors: o.ancestors.as_deref(),
            written_by_window_process: o.written_by_window_process,
            catalogue_match: o.catalogue_match,
        };
        let captured = o.loaded_by_learned
            && scope.capture_modules()
            && matches!(o.object_type, ObjectType::Library);
        let masquerading = o
            .masquerade_score
            .is_some_and(|score| score >= MASQUERADE_THRESHOLD);
        if masquerading && o.written_by_window_process && !scope.in_scope(&candidate) {
            return (Observed::OutOfScope, false);
        }
        let assessment = if masquerading {
            // Safety rule (#55, #69): refuse to learn from files or processes
            // whose masquerade score is at or above threshold.
            Assessment::NotLearned {
                reason: NotLearnedReason::Masquerade,
                location: scope.location(&o.facts, &o.variables),
            }
        } else if captured {
            scope.place_with_exceptions(&candidate, &self.exceptions)
        } else {
            scope.assess_with_exceptions(&candidate, &self.exceptions)
        };
        if assessment == Assessment::OutOfScope {
            return (Observed::OutOfScope, false);
        }
        let key = (item_key(&o.facts), assessment);
        if let Some(n) = w.items.get_mut(&key) {
            *n = n.saturating_add(1);
            return (
                Observed::Seen,
                matches!(assessment, Assessment::Learn { .. }),
            );
        }
        if w.paused {
            return (Observed::OverLimit, false);
        }
        if self.over_limit(w, view.trusted_now) {
            w.paused = true;
            let event = item_event(view, o, &assessment, Some("over_limit"), w.evidence);
            if let Some(e) = event
                && !self.sink.offer(e)
            {
                w.dropped = w.dropped.saturating_add(1);
            }
            tracing::warn!(
                event = "learning.paused",
                window = view.revision,
                reported = w.reported,
                "learning paused at its item limit"
            );
            return (Observed::OverLimit, false);
        }
        let Some(event) = item_event(view, o, &assessment, None, w.evidence) else {
            return (Observed::Dropped, false);
        };
        if !self.sink.offer(event) {
            w.dropped = w.dropped.saturating_add(1);
            return (Observed::Dropped, false);
        }
        w.items.insert(key, 1);
        w.reported = w.reported.saturating_add(1);
        if let Some((_, n)) = w.hour.as_mut() {
            *n = n.saturating_add(1);
        }
        match assessment {
            Assessment::Learn { .. } => {
                if !o.written_by_window_process
                    && let Some(p) = &o.facts.path
                {
                    w.learned_paths.insert(p.path.as_str().to_lowercase());
                }
                if let Some(hash) = o.facts.get(Field::HashSha256) {
                    let path = o
                        .facts
                        .path
                        .as_ref()
                        .map_or_else(String::new, |p| p.path.as_str().to_owned());
                    w.learned_hashes
                        .entry(hash.to_ascii_lowercase())
                        .or_insert(path);
                }
                (Observed::Learned, true)
            }
            Assessment::NotLearned { reason, .. } => (Observed::NotLearned(reason), false),
            Assessment::OutOfScope => (Observed::OutOfScope, false),
        }
    }

    /// Whether `image` (a process) was learned in the current window, so
    /// the libraries it loads are captured.
    #[must_use]
    pub fn learned(&self, image: &str) -> bool {
        self.lock().learned_paths.contains(&image.to_lowercase())
    }

    /// Whether the next item would pass a limit; rolls the hour.
    fn over_limit(&self, w: &mut Window, now: Option<i64>) -> bool {
        if w.reported >= self.limits.max_items_per_window {
            return true;
        }
        // The hour is trusted time when there is some, else it counts on
        // from the last hour seen, so a missing clock never resets it.
        let hour = now.map(|t| t.div_euclid(3_600));
        match (&mut w.hour, hour) {
            (Some((h, n)), Some(now)) if *h != now => {
                *h = now;
                *n = 0;
            }
            (None, Some(now)) => w.hour = Some((now, 0)),
            (None, None) => w.hour = Some((i64::MIN, 0)),
            _ => {}
        }
        w.hour
            .is_some_and(|(_, n)| n >= self.limits.max_items_per_device_per_hour)
    }

    /// The recorder's health: degraded while paused or dropping.
    #[must_use]
    pub fn health(&self) -> Health {
        let w = self.lock();
        let mut reasons = Vec::new();
        if w.paused {
            reasons.push(format!(
                "learning paused at its limit after {} items in window {}",
                w.reported, w.revision
            ));
        }
        if w.dropped > 0 {
            reasons.push(format!("{} learning items could not be queued", w.dropped));
        }
        if reasons.is_empty() {
            Health::Healthy
        } else {
            Health::Degraded(reasons.join("; "))
        }
    }

    /// Items reported in the current window, and how often each was seen.
    #[must_use]
    pub fn items(&self) -> BTreeMap<String, u64> {
        let mut counts = BTreeMap::<String, u64>::new();
        for ((key, _), count) in &self.lock().items {
            let total = counts.entry(key.clone()).or_default();
            *total = total.saturating_add(*count);
        }
        counts
    }

    /// Learned items in the current window as [`BaselineCandidate`]s for
    /// `implicit_baseline_on_enforce: seen_during_learning` (#69).
    #[must_use]
    pub fn learned_candidates(&self) -> Vec<BaselineCandidate> {
        self.lock()
            .learned_hashes
            .iter()
            .map(|(sha256, path)| BaselineCandidate {
                sha256: sha256.clone(),
                path: path.clone(),
                existing_at_install: false,
                unchanged: true,
            })
            .collect()
    }
}

/// What a capture-station learning window targets (#72).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureTarget {
    /// Captures a new application installed during the learning window.
    NewApplication,
}

/// Scope of a capture-station learning window (#72).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureScope {
    /// Scoped to this single packaging device.
    Device,
}

/// Configuration for a packaging-machine install-capture window that reuses
/// `#70` scoped learning (`target = NewApplication`, `scope = Device`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureStationSession {
    /// Application name being captured.
    pub application_name: String,
    /// Target of the capture window (`NewApplication`).
    pub target: CaptureTarget,
    /// Scope of the capture window (`Device`).
    pub scope: CaptureScope,
    /// Compiled `#70` learning scope applied while the capture session is open.
    pub learning_scope: palisade_policy::model::LearningScope,
}

impl CaptureStationSession {
    /// Builds a device-scoped new-application capture session for a
    /// `capture_station` agent, reusing `#70` learning windows with module
    /// capture enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if the agent is not configured with
    /// `capture_station = true`, the application name is empty, or the
    /// underlying `#70` learning scope fails to compile.
    pub fn new(
        config: &crate::config::AgentConfig,
        application_name: impl Into<String>,
        install_paths: Vec<String>,
        installer_trigger: bool,
    ) -> Result<Self, String> {
        if !config.capture_station {
            return Err(
                "capture sessions require capture_station = true in agent config".to_owned(),
            );
        }
        let name = application_name.into();
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("capture session application name cannot be empty".to_owned());
        }
        let triggers = if installer_trigger {
            vec![palisade_policy::model::LearningTrigger::InstallDetected]
        } else {
            Vec::new()
        };
        let learning_scope = palisade_policy::model::LearningScope {
            paths: install_paths,
            triggers,
            capture_modules: true,
            ..palisade_policy::model::LearningScope::default()
        };
        CompiledScope::compile(&learning_scope).map_err(|errs| {
            errs.into_iter()
                .map(|e| format!("{}: {}", e.path, e.message))
                .collect::<Vec<_>>()
                .join("; ")
        })?;
        Ok(Self {
            application_name: trimmed.to_owned(),
            target: CaptureTarget::NewApplication,
            scope: CaptureScope::Device,
            learning_scope,
        })
    }
}

/// Whether the policy would make `o` a learning candidate: it decides it
/// in the device's (learning) state, and only the implicit deny would
/// block it.
fn is_candidate(view: &PolicyView<'_>, o: &Observation) -> bool {
    let context = EvaluationContext {
        user: UserContext {
            sid: o.user_sid.clone(),
            ..UserContext::default()
        },
        ..EvaluationContext::default()
    };
    let subject = Subject {
        object_type: o.object_type,
        facts: &o.facts,
        variables: &o.variables,
        context: &context,
    };
    view.snapshot
        .evaluator()
        .evaluate_in(&subject, view.state, TraceId([0; 16]))
        .is_some_and(|d| d.learning_candidate())
}

/// The key that makes a file one item: its SHA-256, else its path.
fn item_key(facts: &ObjectFacts) -> String {
    if let Some(h) = facts.get(Field::HashSha256) {
        return format!("sha256:{}", h.to_ascii_lowercase());
    }
    facts.path.as_ref().map_or_else(
        || "unknown".to_owned(),
        |p| format!("path:{}", p.path.as_str().to_lowercase()),
    )
}

/// The `learning.item` event for `o`. `reason` overrides the assessment's.
fn item_event(
    view: &PolicyView<'_>,
    o: &Observation,
    assessment: &Assessment,
    reason: Option<&str>,
    trigger: Option<palisade_proto::events::LearningTriggerEvidence>,
) -> Option<Event> {
    let (status, learn_as, why, location, exception) = match assessment {
        Assessment::Learn {
            how,
            location,
            exception,
        } => (
            LearningStatus::Learned,
            Some(how.as_str()),
            None,
            location.as_str(),
            *exception,
        ),
        Assessment::NotLearned { reason, location } => (
            LearningStatus::NotLearned,
            None,
            Some(reason.as_str()),
            location.as_str(),
            None,
        ),
        Assessment::OutOfScope => return None,
    };
    let (status, learn_as, why, exception) = match reason {
        Some(hold) => (LearningStatus::NotLearned, None, Some(hold), None),
        None => (status, learn_as, why, exception),
    };
    let description = match status {
        LearningStatus::Learned => "A file was learned during a learning window.",
        LearningStatus::NotLearned => {
            "A file seen during a learning window was not learned and waits for a decision."
        }
    };
    let mut e = new_event(
        EventType::LearningItem,
        Outcome::Info,
        "learn",
        description,
        o.at,
    )?;
    e.policy = view.bundle_hash.map(|hash| PolicyRef {
        version: Some(view.revision),
        hash: Some(hash),
        ..PolicyRef::default()
    });
    e.mode = Some(palisade_proto::events::EventMode::Learning);
    let path = o
        .facts
        .path
        .as_ref()
        .and_then(|p| LongText::new(p.path.as_str()).ok());
    let device_type = o
        .facts
        .path
        .as_ref()
        .and_then(|p| p.volume)
        .map(|v| match v {
            VolumeKind::Fixed => DeviceType::Fixed,
            VolumeKind::Removable => DeviceType::Removable,
            VolumeKind::Optical => DeviceType::Cdrom,
            VolumeKind::Network => DeviceType::Network,
        });
    e.file = Some(File {
        path_normalised: path,
        object_type: Some(o.object_type),
        hashes: Hashes {
            sha256: o
                .facts
                .get(Field::HashSha256)
                .and_then(|h| h.parse::<Sha256Hex>().ok()),
            ..Hashes::default()
        },
        device_type,
        user_writable_location: o.facts.path.as_ref().and_then(|p| p.user_writable),
        ..File::default()
    });
    e.user = o
        .user_sid
        .as_deref()
        .and_then(|s| s.parse::<Sid>().ok())
        .map(|sid| User {
            sid: Some(sid),
            ..User::default()
        });
    let ancestry: Vec<LongText> = o
        .ancestors
        .iter()
        .flatten()
        .take(MAX_ANCESTRY)
        .filter_map(|a| LongText::new(a.as_str()).ok())
        .collect();
    e.learning = Some(Learning {
        status,
        learn_as: learn_as.and_then(|t| t.parse::<Token>().ok()),
        reason: why.and_then(|t| t.parse::<Token>().ok()),
        location: location.parse::<Token>().ok()?,
        ancestry: BoundedVec::new(ancestry).ok()?,
        count: core::num::NonZeroU64::MIN,
        first_seen: o.at,
        window_revision: Some(view.revision),
        written_by_window_process: o.written_by_window_process,
        denied_location_exception: exception.and_then(|ex| ex.as_str().parse::<Token>().ok()),
        trigger: view.activation.and(trigger),
    });
    Some(e)
}

#[cfg(test)]
mod tests;
