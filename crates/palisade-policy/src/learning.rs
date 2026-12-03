//! Scoped learning and location heuristics (#70): decides whether a learning
//! candidate is in scope, how it may be learned (`path`/`publisher`/`hash` vs
//! `hash`/`publisher` only), or why it goes to the not-learned queue.
//!
//! Never learns path rules where standard users can or might write (ADR 0018,
//! ISM-1392); triggers open learning windows at trusted time (#69).

use std::collections::BTreeSet;

use palisade_core::path::{NormalizedPath, PathKind, VolumeMap};
use serde::{Deserialize, Serialize};

use crate::context::{EvaluationContext, normalize_sid};
use crate::facts::{ObjectFacts, PathFact, PathVariable, PathVariables, SignerStatus};
use crate::model::{
    ActionKind, Criterion, Field, LearningScope, LearningTrigger, LocationClass, ObjectType,
    Operator,
};
use crate::ops::{CompiledCriterion, EvalContext, Tri};
use crate::unknown::location::{Hints, classify_with};

/// Masquerade score at or above which learning refuses to learn an item (#55, #69).
pub const MASQUERADE_THRESHOLD: u8 = 50;

macro_rules! impl_as_str {
    ($ty:ty, $doc:literal, { $($pat:pat => $val:expr),+ $(,)? }) => {
        impl $ty {
            #[doc = $doc]
            #[must_use]
            pub const fn as_str(self) -> &'static str { match self { $($pat => $val),+ } }
        }
    };
}

/// How a learned file may be allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearnAs {
    /// By path, publisher, or hash (admin-only location).
    PathPublisherOrHash,
    /// By hash or publisher only, never by path.
    HashOrPublisher,
}

impl_as_str!(LearnAs, "The stable `snake_case` name.", {
    Self::PathPublisherOrHash => "path_publisher_or_hash",
    Self::HashOrPublisher => "hash_or_publisher",
});

/// Why an in-scope candidate was sent to the not-learned queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotLearnedReason {
    /// A location that is never learned.
    DeniedLocation,
    /// A missing fact leaves the location open.
    UnknownLocation,
    /// Could only be learned by hash or publisher, and has neither.
    NoIdentity,
    /// Masquerade score is at or above [`MASQUERADE_THRESHOLD`] (#55, #69).
    Masquerade,
}

impl_as_str!(NotLearnedReason, "The stable `snake_case` name.", {
    Self::DeniedLocation => "denied_location",
    Self::UnknownLocation => "unknown_location",
    Self::NoIdentity => "no_identity",
    Self::Masquerade => "masquerade",
});

/// Where a file is, for learning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// The Windows or program-files folders, admin-only.
    Protected,
    /// The Windows or program-files folders, where users can or might write.
    ProtectedWritable,
    /// A per-user program folder.
    PerUserPrograms,
    /// Elsewhere on a fixed volume.
    Other,
    /// A location that is never learned, by its class.
    Denied(Denied),
    /// A missing fact leaves it open.
    Unknown,
}

/// Which never-learned location.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Denied {
    /// A removable, optical, or network volume.
    Volume,
    /// An alternate data stream.
    Stream,
    /// A temporary or cache folder.
    Temp,
    /// A user's profile.
    UserProfile,
    /// A drive or share root.
    Root,
    /// An `extra_denied` pattern.
    Policy,
}

impl_as_str!(Location, "The stable `snake_case` name, for events.", {
    Self::Protected => "protected", Self::ProtectedWritable => "protected_writable",
    Self::PerUserPrograms => "per_user_programs", Self::Other => "other",
    Self::Denied(Denied::Volume) => "denied_volume", Self::Denied(Denied::Stream) => "denied_stream",
    Self::Denied(Denied::Temp) => "denied_temp", Self::Denied(Denied::UserProfile) => "denied_user_profile",
    Self::Denied(Denied::Root) => "denied_root", Self::Denied(Denied::Policy) => "denied_policy",
    Self::Unknown => "unknown",
});

/// Why a file in a denied location was exempted as hash/publisher-only for review (#70, #78).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeniedLocationException {
    /// Matched an explicitly opted-in curated catalogue entry (#78).
    CatalogueEntry,
    /// Signed by an explicitly opted-in trusted publisher.
    TrustedPublisher,
}

impl_as_str!(DeniedLocationException, "The stable `snake_case` name, for events and reports.", {
    Self::CatalogueEntry => "catalogue_entry",
    Self::TrustedPublisher => "trusted_publisher",
});

/// Opt-in exceptions allowing known files in denied locations as hash/publisher rules (#70, #78).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeniedLocationExceptions {
    /// Opted-in trusted publisher names (matched case-insensitively on verified signers).
    pub trusted_publishers: BTreeSet<String>,
    /// Opted-in leaf certificate TBS SHA-256 hex digests (matched case-insensitively).
    pub trusted_signer_tbs: BTreeSet<String>,
    /// Whether curated catalogue matches ([`Candidate::catalogue_match`]) exempt denied locations.
    pub allow_catalogue_entries: bool,
}

impl DeniedLocationExceptions {
    /// Whether no exception is enabled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.allow_catalogue_entries
            && self.trusted_publishers.is_empty()
            && self.trusted_signer_tbs.is_empty()
    }

    /// Opts in a trusted publisher name (trimmed and normalised).
    #[must_use]
    pub fn with_trusted_publisher(mut self, publisher: impl AsRef<str>) -> Self {
        let p = publisher.as_ref().trim();
        if !p.is_empty() {
            self.trusted_publishers.insert(p.to_ascii_lowercase());
        }
        self
    }

    /// Opts in a trusted leaf signer TBS SHA-256 hex digest.
    #[must_use]
    pub fn with_trusted_signer_tbs(mut self, tbs_hex: impl AsRef<str>) -> Self {
        let h = tbs_hex.as_ref().trim();
        if valid_tbs_digest(h) {
            self.trusted_signer_tbs.insert(h.to_ascii_lowercase());
        }
        self
    }

    /// Opts in explicitly matched curated catalogue entries (#78).
    #[must_use]
    pub const fn with_catalogue_entries(mut self, allow: bool) -> Self {
        self.allow_catalogue_entries = allow;
        self
    }

    /// Returns which exception applies to `facts` (and `catalogue_match`), if any.
    #[must_use]
    pub fn matches(
        &self,
        facts: &ObjectFacts,
        catalogue_match: bool,
    ) -> Option<DeniedLocationException> {
        if self.allow_catalogue_entries && catalogue_match {
            return Some(DeniedLocationException::CatalogueEntry);
        }
        if self.trusted_publishers.is_empty() && self.trusted_signer_tbs.is_empty() {
            return None;
        }
        let trusted_match = facts.signers.as_ref().is_some_and(|signers| {
            signers.iter().any(|s| {
                if !trusted(s.status) {
                    return false;
                }
                let pub_hit = s.publisher.as_deref().is_some_and(|p| {
                    let norm = p.trim();
                    !norm.is_empty()
                        && self
                            .trusted_publishers
                            .iter()
                            .any(|a| a.trim().eq_ignore_ascii_case(norm))
                });
                let tbs_hit = s.details.leaf_tbs_hash.as_deref().is_some_and(|h| {
                    let norm = h.trim();
                    valid_tbs_digest(norm)
                        && self
                            .trusted_signer_tbs
                            .iter()
                            .any(|a| a.trim().eq_ignore_ascii_case(norm))
                });
                pub_hit || tbs_hit
            })
        });
        trusted_match.then_some(DeniedLocationException::TrustedPublisher)
    }
}

fn valid_tbs_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What to do with one candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Assessment {
    /// Outside the scope's filters: neither learned nor queued.
    OutOfScope,
    /// Learned.
    Learn {
        /// How it may be allowed.
        how: LearnAs,
        /// Where it is.
        location: Location,
        /// Applied denied-location exception, flagging the result for review.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exception: Option<DeniedLocationException>,
    },
    /// In scope but not learned: the not-learned queue.
    NotLearned {
        /// Why.
        reason: NotLearnedReason,
        /// Where it is.
        location: Location,
    },
}

/// One learning candidate, as the agent saw it.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    /// What kind of object.
    pub object_type: ObjectType,
    /// Its facts: path, hashes, and signers as far as they are known.
    pub facts: &'a ObjectFacts,
    /// The path variables, for the user it ran as.
    pub variables: &'a PathVariables,
    /// The user it ran as, as a SID, if known.
    pub user_sid: Option<&'a str>,
    /// Ancestor process image paths, nearest first (`None` if unknown).
    pub ancestors: Option<&'a [String]>,
    /// True when this candidate is a file written during the learning window.
    pub written_by_window_process: bool,
    /// True when the file matched an opted-in curated catalogue entry (#78).
    pub catalogue_match: bool,
}

/// Something that can fire a trigger.
#[derive(Clone, Copy, Debug)]
pub enum TriggerEvent<'a> {
    /// A process started, with this image path.
    ProcessStart(&'a str),
    /// A file was written at this path.
    PathWrite(&'a str),
}

/// A pattern that did not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeError {
    /// A JSON Pointer below `/policy/mode_options/learning`.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

#[derive(Clone, Debug)]
enum CompiledTrigger {
    ProcessStart(CompiledCriterion),
    PathWrite(CompiledCriterion),
    InstallDetected,
}

/// A learning scope, compiled.
#[derive(Clone, Debug)]
pub struct CompiledScope {
    paths: Vec<CompiledCriterion>,
    processes: Vec<(CompiledCriterion, bool)>,
    users: BTreeSet<String>,
    object_types: BTreeSet<ObjectType>,
    signed_only: bool,
    triggers: Vec<CompiledTrigger>,
    post_trigger_secs: u32,
    capture_modules: bool,
    extra_denied: Vec<CompiledCriterion>,
}

impl Default for CompiledScope {
    fn default() -> Self {
        Self::compile(&LearningScope::default()).unwrap_or_else(|_| Self {
            paths: Vec::new(),
            processes: Vec::new(),
            users: BTreeSet::new(),
            object_types: BTreeSet::new(),
            signed_only: false,
            triggers: Vec::new(),
            post_trigger_secs: crate::model::learning::limits::POST_TRIGGER_DEFAULT_SECS,
            capture_modules: true,
            extra_denied: Vec::new(),
        })
    }
}

fn pattern(value: &str, path: String) -> Result<CompiledCriterion, ScopeError> {
    if value.trim().is_empty() {
        return Err(ScopeError {
            path,
            message: "a pattern must not be empty".to_owned(),
        });
    }
    let c = Criterion::new(Field::PathFull, Operator::Wildcard, [value]);
    CompiledCriterion::compile(&c).map_err(|e| ScopeError {
        path,
        message: e
            .first()
            .map_or_else(|| "not a path pattern".to_owned(), |e| e.kind.to_string()),
    })
}

impl CompiledScope {
    /// Compiles `scope`.
    ///
    /// # Errors
    /// Returns every invalid `path.full` wildcard pattern or non-SID user entry.
    pub fn compile(scope: &LearningScope) -> Result<Self, Vec<ScopeError>> {
        let mut errors = Vec::new();
        let mut each = |values: &[String], at: &str| -> Vec<CompiledCriterion> {
            values
                .iter()
                .enumerate()
                .filter_map(|(i, v)| {
                    pattern(v, format!("/{at}/{i}"))
                        .map_err(|e| errors.push(e))
                        .ok()
                })
                .collect()
        };
        let paths = each(&scope.paths, "paths");
        let extra_denied = each(&scope.extra_denied, "extra_denied");
        let mut processes = Vec::new();
        for (i, p) in scope.processes.iter().enumerate() {
            match pattern(&p.path, format!("/processes/{i}/path")) {
                Ok(c) => processes.push((c, p.descendants)),
                Err(e) => errors.push(e),
            }
        }
        let mut users = BTreeSet::new();
        for (i, u) in scope.users.iter().enumerate() {
            match normalize_sid(u) {
                Some(s) => {
                    users.insert(s);
                }
                None => errors.push(ScopeError {
                    path: format!("/users/{i}"),
                    message: format!("`{u}` is not a SID"),
                }),
            }
        }
        let mut triggers = Vec::new();
        for (i, t) in scope.triggers.iter().enumerate() {
            let at = format!("/triggers/{i}");
            let compiled = match t {
                LearningTrigger::ProcessStart(p) => {
                    pattern(p, at).map(CompiledTrigger::ProcessStart)
                }
                LearningTrigger::PathWrite(p) => pattern(p, at).map(CompiledTrigger::PathWrite),
                LearningTrigger::InstallDetected => Ok(CompiledTrigger::InstallDetected),
            };
            match compiled {
                Ok(c) => triggers.push(c),
                Err(e) => errors.push(e),
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(Self {
            paths,
            processes,
            users,
            object_types: scope.object_types.iter().copied().collect(),
            signed_only: scope.signed_only,
            triggers,
            post_trigger_secs: scope.post_trigger(),
            capture_modules: scope.capture_modules,
            extra_denied,
        })
    }

    /// Whether learning waits for a trigger.
    #[must_use]
    pub fn has_triggers(&self) -> bool {
        !self.triggers.is_empty()
    }

    /// How long learning lasts after a trigger, in seconds.
    #[must_use]
    pub const fn post_trigger_secs(&self) -> u32 {
        self.post_trigger_secs
    }

    /// Whether libraries loaded by a learned process are learned too.
    #[must_use]
    pub const fn capture_modules(&self) -> bool {
        self.capture_modules
    }

    /// Whether `event` fires one of the triggers.
    #[must_use]
    pub fn fires(&self, event: TriggerEvent<'_>, variables: &PathVariables) -> bool {
        self.matching_trigger(event, variables).is_some()
    }

    /// Index of the first matching trigger in the validated signed scope.
    #[must_use]
    pub fn matching_trigger(
        &self,
        event: TriggerEvent<'_>,
        variables: &PathVariables,
    ) -> Option<usize> {
        self.triggers.iter().position(|t| match (t, event) {
            (CompiledTrigger::ProcessStart(c), TriggerEvent::ProcessStart(p))
            | (CompiledTrigger::PathWrite(c), TriggerEvent::PathWrite(p)) => {
                matches(c, p, variables) == Tri::Match
            }
            (CompiledTrigger::InstallDetected, TriggerEvent::ProcessStart(p)) => {
                installer(p, variables)
            }
            _ => false,
        })
    }

    /// Whether `c` is inside the scope's filters (missing facts exclude).
    #[must_use]
    pub fn in_scope(&self, c: &Candidate<'_>) -> bool {
        if !self.object_types.is_empty() && !self.object_types.contains(&c.object_type) {
            return false;
        }
        if !self.users.is_empty()
            && !c
                .user_sid
                .and_then(normalize_sid)
                .is_some_and(|s| self.users.contains(&s))
        {
            return false;
        }
        if self.signed_only && !signed(c.facts) {
            return false;
        }
        if !self.paths.is_empty() {
            let Some(path) = &c.facts.path else {
                return false;
            };
            if !self
                .paths
                .iter()
                .any(|p| eval(p, path.clone(), c.variables) == Tri::Match)
            {
                return false;
            }
        }
        self.processes.is_empty() || self.in_process_tree(c)
    }

    /// Whether this scope constrains learning to specific root processes.
    #[must_use]
    pub fn has_process_filter(&self) -> bool {
        !self.processes.is_empty()
    }

    /// Whether `image` (or any ancestor with `descendants`) matches a `processes` filter.
    #[must_use]
    pub fn matches_process_tree(
        &self,
        image: &str,
        ancestors: Option<&[String]>,
        variables: &PathVariables,
    ) -> bool {
        self.root_descendants(image, variables).is_some()
            || ancestors.is_some_and(|chain| {
                chain
                    .iter()
                    .any(|a| self.root_descendants(a, variables) == Some(true))
            })
    }

    /// For a matching root image, whether any matching process filter captures descendants.
    #[must_use]
    pub fn root_descendants(&self, image: &str, variables: &PathVariables) -> Option<bool> {
        self.processes
            .iter()
            .filter(|(p, _)| matches(p, image, variables) == Tri::Match)
            .map(|(_, descendants)| *descendants)
            .max()
    }

    fn in_process_tree(&self, c: &Candidate<'_>) -> bool {
        let own = c.object_type == ObjectType::Executable && !c.written_by_window_process;
        self.processes.iter().any(|(p, descendants)| {
            if own
                && let Some(path) = &c.facts.path
                && eval(p, path.clone(), c.variables) == Tri::Match
            {
                return true;
            }
            let Some(chain) = c.ancestors else {
                return false;
            };
            let take = if *descendants { chain.len() } else { 1 };
            chain
                .iter()
                .take(take)
                .any(|a| matches(p, a, c.variables) == Tri::Match)
        })
    }

    /// Where `facts`' file is, for learning.
    #[must_use]
    pub fn location(&self, facts: &ObjectFacts, variables: &PathVariables) -> Location {
        location(
            facts.path.as_ref(),
            variables,
            &self.extra_denied,
            facts.location_class.as_ref(),
        )
    }

    /// Assesses candidate `c` with no denied-location exceptions.
    #[must_use]
    pub fn assess(&self, c: &Candidate<'_>) -> Assessment {
        self.assess_with_exceptions(c, &DeniedLocationExceptions::default())
    }

    /// Assesses candidate `c`, applying opted-in denied-location `exceptions` (#70, #78).
    #[must_use]
    pub fn assess_with_exceptions(
        &self,
        c: &Candidate<'_>,
        exceptions: &DeniedLocationExceptions,
    ) -> Assessment {
        if !self.in_scope(c) {
            return Assessment::OutOfScope;
        }
        self.place_with_exceptions(c, exceptions)
    }

    /// Applies location rules to an already in-scope candidate with no exceptions.
    #[must_use]
    pub fn place(&self, c: &Candidate<'_>) -> Assessment {
        self.place_with_exceptions(c, &DeniedLocationExceptions::default())
    }

    /// Applies location rules to an in-scope candidate with opted-in `exceptions` (#70, #78).
    #[must_use]
    pub fn place_with_exceptions(
        &self,
        c: &Candidate<'_>,
        exceptions: &DeniedLocationExceptions,
    ) -> Assessment {
        let location = self.location(c.facts, c.variables);
        let (how, exception) = match location {
            Location::Protected => (LearnAs::PathPublisherOrHash, None),
            Location::ProtectedWritable | Location::PerUserPrograms | Location::Other => {
                (LearnAs::HashOrPublisher, None)
            }
            Location::Denied(denied) => {
                let eligible = !matches!(denied, Denied::Stream | Denied::Policy);
                if eligible && let Some(exc) = exceptions.matches(c.facts, c.catalogue_match) {
                    (LearnAs::HashOrPublisher, Some(exc))
                } else {
                    return Assessment::NotLearned {
                        reason: NotLearnedReason::DeniedLocation,
                        location,
                    };
                }
            }
            Location::Unknown => {
                return Assessment::NotLearned {
                    reason: NotLearnedReason::UnknownLocation,
                    location,
                };
            }
        };
        if how == LearnAs::HashOrPublisher && !has_identity(c.facts) {
            return Assessment::NotLearned {
                reason: NotLearnedReason::NoIdentity,
                location,
            };
        }
        Assessment::Learn {
            how,
            location,
            exception,
        }
    }
}

/// Where learning stands after triggers, at trusted time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct TriggerState {
    /// When the first trigger fired for this window, in trusted seconds.
    pub fired_at: Option<i64>,
}

impl TriggerState {
    /// Opens an armed window once; subsequent events cannot move its deadline.
    pub const fn fire(&mut self, now: Option<i64>) {
        if self.fired_at.is_none() {
            self.fired_at = now;
        }
    }

    /// Whether learning is open at trusted time `now` under `scope`.
    #[must_use]
    pub fn open(&self, scope: &CompiledScope, now: Option<i64>) -> bool {
        if !scope.has_triggers() {
            return true;
        }
        match (self.fired_at, now) {
            (Some(at), Some(t)) => {
                t >= at && t < at.saturating_add(i64::from(scope.post_trigger_secs))
            }
            _ => false,
        }
    }
}

fn installer(image: &str, variables: &PathVariables) -> bool {
    pattern("%SYSTEM32%\\msiexec.exe", String::new())
        .is_ok_and(|c| matches(&c, image, variables) == Tri::Match)
}

fn eval(c: &CompiledCriterion, path: PathFact, variables: &PathVariables) -> Tri {
    let mut facts = ObjectFacts::new();
    facts.path = Some(path);
    let context = EvaluationContext::default();
    let ctx = EvalContext {
        action: ActionKind::Audit,
        variables,
        context: &context,
    };
    c.eval(&facts, &ctx).result
}

fn matches(c: &CompiledCriterion, path: &str, variables: &PathVariables) -> Tri {
    eval(c, PathFact::new(path, &VolumeMap::new()), variables)
}

const fn trusted(status: SignerStatus) -> bool {
    matches!(
        status,
        SignerStatus::Valid | SignerStatus::ValidExpiredTimestamped | SignerStatus::CatalogSigned
    )
}

fn signed(facts: &ObjectFacts) -> bool {
    facts
        .signers
        .as_ref()
        .is_some_and(|s| s.iter().any(|x| trusted(x.status)))
}

fn has_identity(facts: &ObjectFacts) -> bool {
    facts.get(Field::HashSha256).is_some_and(valid_tbs_digest)
        || facts.signers.as_ref().is_some_and(|s| {
            s.iter().any(|x| {
                trusted(x.status) && x.publisher.as_deref().is_some_and(|p| !p.trim().is_empty())
            })
        })
}

/// Classifies a file's location for learning; unknown `extra_denied` matches count as denied.
#[must_use]
pub fn location(
    path: Option<&PathFact>,
    variables: &PathVariables,
    extra_denied: &[CompiledCriterion],
    agent_classes: Option<&BTreeSet<LocationClass>>,
) -> Location {
    use LocationClass as L;
    let Some(path) = path else {
        return Location::Unknown;
    };
    if extra_denied
        .iter()
        .any(|p| eval(p, path.clone(), variables) != Tri::NoMatch)
    {
        return Location::Denied(Denied::Policy);
    }
    let classes = classes(path, variables, agent_classes);
    let any = |list: &[L]| {
        list.iter()
            .map(|c| classes.get(*c))
            .fold(Tri::NoMatch, Tri::or)
    };
    let p = &path.path;
    if any(&[L::Removable, L::Optical, L::Network]) == Tri::Match {
        return Location::Denied(Denied::Volume);
    }
    if classes.get(L::Ads) == Tri::Match {
        return Location::Denied(Denied::Stream);
    }
    if classes.get(L::Temp) == Tri::Match {
        return Location::Denied(Denied::Temp);
    }
    if p.is_resolved() && at_root(p) {
        return Location::Denied(Denied::Root);
    }
    let per_user_programs = per_user_programs(p, variables);
    if classes.get(L::UserProfile) == Tri::Match {
        return if per_user_programs == Tri::Match
            && any(&[L::Removable, L::Optical, L::Network]) == Tri::NoMatch
            && path.volume.is_some()
        {
            Location::PerUserPrograms
        } else {
            Location::Denied(Denied::UserProfile)
        };
    }
    if any(&[L::ProgramFiles, L::Windows]) == Tri::Match {
        return if classes.get(L::UserWritableOther) == Tri::NoMatch
            && classes.get(L::Temp) == Tri::NoMatch
            && path.acl_proven()
        {
            Location::Protected
        } else {
            Location::ProtectedWritable
        };
    }
    let open = any(&[
        L::Removable,
        L::Optical,
        L::Network,
        L::Ads,
        L::Temp,
        L::UserProfile,
    ]);
    if open == Tri::NoMatch && classes.get(L::OtherFixed) == Tri::Match {
        Location::Other
    } else {
        Location::Unknown
    }
}

fn classes(
    path: &PathFact,
    variables: &PathVariables,
    agent: Option<&BTreeSet<LocationClass>>,
) -> crate::unknown::Classes<LocationClass> {
    match agent {
        Some(set) if !set.is_empty() => crate::unknown::Classes::certain(&LocationClass::ALL, set),
        _ => {
            classify_with(
                path,
                variables,
                &Hints {
                    volume: path.volume,
                    writable_dirs: &[],
                    temp_dirs: &[],
                },
            )
            .classes
        }
    }
}

fn at_root(p: &NormalizedPath) -> bool {
    matches!(p.kind(), PathKind::Drive | PathKind::Unc) && p.directory() == Some(p.root())
}

fn per_user_programs(p: &NormalizedPath, variables: &PathVariables) -> Tri {
    let file = crate::ops::fold_path(p.without_stream(), false);
    let under = |base: &str| {
        let base = crate::ops::fold_path(base.trim_end_matches('\\'), false);
        !base.is_empty()
            && file
                .strip_prefix(base.as_str())
                .is_some_and(|r| r.starts_with('\\'))
    };
    let local = variables.get(PathVariable::LocalAppData);
    if !local.is_empty() {
        return Tri::from_bool(
            local
                .iter()
                .any(|l| under(&format!("{}\\Programs", l.as_str().trim_end_matches('\\')))),
        );
    }
    if p.kind() != PathKind::Drive {
        return Tri::NoMatch;
    }
    let body = &file[p.root().len().min(file.len())..];
    let parts: Vec<&str> = body.split('\\').filter(|s| !s.is_empty()).collect();
    Tri::from_bool(
        parts.len() > 5
            && parts.first() == Some(&"USERS")
            && parts.get(2) == Some(&"APPDATA")
            && parts.get(3) == Some(&"LOCAL")
            && parts.get(4) == Some(&"PROGRAMS"),
    )
}

#[cfg(test)]
mod tests;
