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

use palisade_policy::context::{EvaluationContext, UserContext};
use palisade_policy::decision::TraceId;
use palisade_policy::evaluate::Subject;
use palisade_policy::facts::{ObjectFacts, PathVariables};
use palisade_policy::learning::{
    Assessment, Candidate, CompiledScope, NotLearnedReason, TriggerEvent, TriggerState,
};
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{Field, Mode, ObjectType};
use palisade_proto::events::{
    BoundedVec, Event, EventType, File, Hashes, Learning, LearningStatus, LongText, Outcome,
    Sha256Hex, Sid, Timestamp, Token, User,
};

use crate::pipeline::core::new_event;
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

/// The running policy and the device's state, as the recorder needs them.
#[derive(Clone, Copy, Debug)]
pub struct PolicyView<'a> {
    /// The compiled policy.
    pub snapshot: &'a palisade_policy::engine::Snapshot,
    /// The device's state: its base mode (learning or not).
    pub state: &'a DeviceState,
    /// The policy's revision, which names the window.
    pub revision: u64,
    /// Trusted time, in seconds since the epoch, if the agent has it.
    pub trusted_now: Option<i64>,
}

/// One execution or image load.
#[derive(Clone, Debug)]
pub struct Observation {
    /// An executable started, or a library or driver was loaded.
    pub object_type: ObjectType,
    /// The file's facts: path (with its volume and ACL facts), hashes and
    /// signers, as far as they are known.
    pub facts: ObjectFacts,
    /// The path variables for the user it ran as.
    pub variables: PathVariables,
    /// The user, as a SID.
    pub user_sid: Option<String>,
    /// The image paths of the processes above it, nearest first. `None`
    /// when not known.
    pub ancestors: Option<Vec<String>>,
    /// The process that loaded it was itself learned in this window (for
    /// `capture_modules`).
    pub loaded_by_learned: bool,
    /// When it happened, wall clock, for the event.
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
    scope: Option<Arc<CompiledScope>>,
    trigger: TriggerState,
    /// Every item reported in the window, with its count.
    items: BTreeMap<(String, Assessment), u64>,
    /// Items learned in the window, by path, for `capture_modules`.
    learned_paths: BTreeSet<String>,
    reported: u64,
    hour: Option<(i64, u64)>,
    paused: bool,
    dropped: u64,
}

/// The recorder (see the module docs).
pub struct LearningRecorder {
    sink: Arc<dyn LearningSink>,
    limits: Limits,
    window: Mutex<Window>,
}

impl std::fmt::Debug for LearningRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LearningRecorder")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl LearningRecorder {
    /// A recorder reporting to `sink`, within `limits`.
    pub fn new(sink: Arc<dyn LearningSink>, limits: Limits) -> Self {
        Self {
            sink,
            limits,
            window: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a new window when the policy revision changes, and compiles
    /// its scope. A scope that does not compile (validation rules this out)
    /// leaves learning closed.
    fn sync(&self, w: &mut Window, view: &PolicyView<'_>) {
        if w.scope.is_some() && w.revision == view.revision {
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
            scope: scope.map(Arc::new),
            ..Window::default()
        };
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

    /// Records one execution or image load (see the module docs).
    pub fn observe(&self, view: &PolicyView<'_>, o: &Observation) -> Observed {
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
        let candidate = Candidate {
            object_type: o.object_type,
            facts: &o.facts,
            variables: &o.variables,
            user_sid: o.user_sid.as_deref(),
            ancestors: o.ancestors.as_deref(),
        };
        let captured = o.loaded_by_learned
            && scope.capture_modules()
            && matches!(o.object_type, ObjectType::Library);
        let assessment = if captured {
            scope.place(&candidate)
        } else {
            scope.assess(&candidate)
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
        if self.over_limit(&mut w, view.trusted_now) {
            w.paused = true;
            let event = item_event(view.revision, o, &assessment, Some("over_limit"));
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
        let Some(event) = item_event(view.revision, o, &assessment, None) else {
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
                if let Some(p) = &o.facts.path {
                    w.learned_paths.insert(p.path.as_str().to_lowercase());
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
    revision: u64,
    o: &Observation,
    assessment: &Assessment,
    reason: Option<&str>,
) -> Option<Event> {
    let (status, learn_as, why, location) = match assessment {
        Assessment::Learn { how, location } => (
            LearningStatus::Learned,
            Some(how.as_str()),
            None,
            location.as_str(),
        ),
        Assessment::NotLearned { reason, location } => (
            LearningStatus::NotLearned,
            None,
            Some(reason.as_str()),
            location.as_str(),
        ),
        Assessment::OutOfScope => return None,
    };
    let (status, learn_as, why) = match reason {
        Some(hold) => (LearningStatus::NotLearned, None, Some(hold)),
        None => (status, learn_as, why),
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
    e.mode = Some(palisade_proto::events::EventMode::Learning);
    let path = o
        .facts
        .path
        .as_ref()
        .and_then(|p| LongText::new(p.path.as_str()).ok());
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
        window_revision: Some(revision),
    });
    Some(e)
}

#[cfg(test)]
mod tests;
