//! Unknown and unhandled applications: stage 6 of the pipeline (#39).
//!
//! When stages 1 to 5 decide nothing, [`UnknownPolicy`] resolves the strictest
//! applicable level (`block`, `restrict`, `prompt`, `detect`, `allow`) across
//! object type, location class, and origin, failing closed on missing facts.

pub mod baseline;
pub mod location;
pub mod selfpin;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::Serialize;

use crate::context::{BootPhase, EvaluationContext, SessionType};
use crate::decision::{
    Containment, Decision, Directives, Outcome, ReasonCode, RequestDirective, TraceId,
};
use crate::facts::{ObjectFacts, PathVariables};
use crate::model::{
    ActionKind, ApprovalScope, DriverBootPolicy, Effects, EventSeverity, Field, Level,
    LocationClass, LogLevel, Notify, ObjectType, OriginClass, PreexistingPolicy, PromptOption,
    Reauth, UnknownPolicy, Upload,
};
use crate::ops::Tri;
use crate::scope::{Bias, CompiledScope, ScopeLevel, ScopeNotes, eval_chain};

pub use baseline::{SystemBaseline, system_baseline};
pub use location::{Classified, VolumeKind, classify};
pub use selfpin::SelfImage;

/// Which kind of entry of an [`UnknownPolicy`] applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// `default`: no other entry applied.
    Default,
    /// A `by_type` entry.
    Type,
    /// A `by_location` entry.
    Location,
    /// A `by_origin` entry.
    Origin,
}

/// One entry that applied to the object, for the decision trace (#41).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct AppliedEntry {
    /// Which map the entry is in.
    pub kind: EntryKind,
    /// The key: an object type, location class, origin name, or `default`.
    pub key: String,
    /// The entry's level.
    pub level: Level,
    /// True when the entry came from an `Unknown` class and tightened the decision.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub possible: bool,
}

/// Why stage 6 did not apply the level it resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    /// A blocklist rule matched the object, so it cannot be prompted for.
    Blocklisted,
    /// Libraries and drivers cannot be prompted for.
    NotPromptableType,
    /// The session has no interactive user to ask.
    NonInteractive,
    /// The object's type cannot be contained.
    RestrictNotValidForType,
    /// The containment component is not known to be installed.
    RestrictUnavailable,
    /// The object was preexisting and only the baseline may allow it.
    PreexistingBaselineOnly,
    /// The subject is outside the policy's scope, so the built-in implicit deny decides.
    PolicyOutOfScope,
    /// A missing fact left a class `Unknown` and tightened the applied level.
    MissingFact,
}

/// A fact whose absence left a location or origin class `Unknown` (#39).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingFact {
    /// The object's path, or a usable expanded drive/UNC path.
    Path,
    /// The kind of volume the file is on ([`crate::facts::PathFact::volume`]).
    VolumeKind,
    /// Whether a non-administrator can write the file.
    UserWritable,
    /// `%WINDIR%`.
    Windir,
    /// `%PROGRAMFILES%`.
    ProgramFiles,
    /// `%USERPROFILE%`.
    UserProfile,
    /// `%APPDATA%`.
    AppData,
    /// `%LOCALAPPDATA%`.
    LocalAppData,
    /// `%PUBLIC%`.
    Public,
    /// `%TEMP%`.
    Temp,
    /// Where the object came from ([`ObjectFacts::origin`]).
    Origin,
}

impl MissingFact {
    /// The missing fact of an unset path variable the classifier reads.
    #[must_use]
    pub const fn variable(v: crate::facts::PathVariable) -> Option<Self> {
        use crate::facts::PathVariable as V;
        Some(match v {
            V::Windir => Self::Windir,
            V::ProgramFiles => Self::ProgramFiles,
            V::UserProfile => Self::UserProfile,
            V::AppData => Self::AppData,
            V::LocalAppData => Self::LocalAppData,
            V::Public => Self::Public,
            V::Temp => Self::Temp,
            V::System32 | V::ProgramData | V::OsDrive | V::Removable | V::Hot => return None,
        })
    }

    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::VolumeKind => "volume_kind",
            Self::UserWritable => "user_writable",
            Self::Windir => "windir",
            Self::ProgramFiles => "program_files",
            Self::UserProfile => "user_profile",
            Self::AppData => "app_data",
            Self::LocalAppData => "local_app_data",
            Self::Public => "public",
            Self::Temp => "temp",
            Self::Origin => "origin",
        }
    }
}

/// Kleene three-valued membership for each class of one kind (location or origin).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classes<K: Ord + Copy> {
    map: BTreeMap<K, Tri>,
}

impl<K: Ord + Copy> Classes<K> {
    /// `f` of every class in `all`.
    #[must_use]
    pub fn new(all: &[K], f: impl Fn(K) -> Tri) -> Self {
        Self {
            map: all.iter().map(|k| (*k, f(*k))).collect(),
        }
    }

    /// The classes established by `set`, with all others `NoMatch`.
    #[must_use]
    pub fn certain(all: &[K], set: &BTreeSet<K>) -> Self {
        Self::new(all, |k| Tri::from_bool(set.contains(&k)))
    }

    /// What the facts say about `k`. A class not listed is `NoMatch`.
    #[must_use]
    pub fn get(&self, k: K) -> Tri {
        self.map.get(&k).copied().unwrap_or(Tri::NoMatch)
    }

    /// The classes that are `Match`.
    #[must_use]
    pub fn matching(&self) -> BTreeSet<K> {
        self.with(Tri::Match)
    }

    /// The classes that are `Unknown`.
    #[must_use]
    pub fn unknown(&self) -> BTreeSet<K> {
        self.with(Tri::Unknown)
    }

    fn with(&self, t: Tri) -> BTreeSet<K> {
        self.map
            .iter()
            .filter(|(_, v)| **v == t)
            .map(|(k, _)| *k)
            .collect()
    }
}

/// How stage 6 handled an object, carried by its [`Decision`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct UnknownHandling {
    /// The level the entries resolved to.
    pub resolved: Level,
    /// The level applied, after any fallback.
    pub applied: Level,
    /// Why the applied level differs from the resolved one, if it does.
    pub fallback: Option<FallbackReason>,
    /// The entries that applied, sorted. Only `default` when none did.
    pub entries: Vec<AppliedEntry>,
    /// The location classes the facts establish, sorted.
    pub locations: Vec<LocationClass>,
    /// The origins the facts establish, sorted.
    pub origins: Vec<OriginClass>,
    /// The location classes a missing fact left `Unknown`, sorted.
    pub unknown_locations: Vec<LocationClass>,
    /// The origins a missing fact left `Unknown`, sorted.
    pub unknown_origins: Vec<OriginClass>,
    /// The facts that were missing, sorted.
    pub missing_facts: Vec<MissingFact>,
}

/// Strictest entry across `by_type`, `locations`, and `origins`, or `default` when none apply.
#[must_use]
pub fn resolve_level(
    policy: &UnknownPolicy,
    t: ObjectType,
    locations: &BTreeSet<LocationClass>,
    origins: &BTreeSet<OriginClass>,
) -> (Level, Vec<AppliedEntry>) {
    let mut entries = Vec::new();
    let mut push = |kind, key: String, level| {
        entries.push(AppliedEntry {
            kind,
            key,
            level,
            possible: false,
        });
    };
    if let Some(&l) = policy.by_type.get(&t) {
        push(EntryKind::Type, t.to_string(), l);
    }
    for c in locations {
        if let Some(&l) = policy.by_location.get(c) {
            push(EntryKind::Location, c.as_str().to_owned(), l);
        }
    }
    for o in origins {
        if let Some(&l) = policy.by_origin.get(o) {
            push(EntryKind::Origin, o.as_str().to_owned(), l);
        }
    }
    let Some(level) = entries.iter().map(|e| e.level).max() else {
        let def = AppliedEntry {
            kind: EntryKind::Default,
            key: "default".to_owned(),
            level: policy.default,
            possible: false,
        };
        return (policy.default, vec![def]);
    };
    entries.sort();
    (level, entries)
}

/// The object types `restrict` may contain: executables, scripts, and installers.
#[must_use]
pub const fn restrict_valid_for(t: ObjectType) -> bool {
    matches!(
        t,
        ObjectType::Executable | ObjectType::Script(_) | ObjectType::Installer
    )
}

/// The object types a prompt may be shown for: every type except libraries and drivers.
#[must_use]
pub const fn prompt_valid_for(t: ObjectType) -> bool {
    !matches!(t, ObjectType::Library | ObjectType::Driver)
}

/// Whether the session has an interactive non-system user (`console` or `rdp`).
#[must_use]
pub fn interactive(context: &EvaluationContext) -> bool {
    matches!(
        context.session.session_type,
        Some(SessionType::Console | SessionType::Rdp)
    ) && context.user.is_system != Some(true)
}

const TEMPORARY_ORIGINS: [OriginClass; 5] = [
    OriginClass::Internet,
    OriginClass::EmailAttachment,
    OriginClass::RemovableCopy,
    OriginClass::NetworkShare,
    OriginClass::Unknown,
];

const TEMPORARY_LOCATIONS: [LocationClass; 3] = [
    LocationClass::Removable,
    LocationClass::Network,
    LocationClass::Optical,
];

/// What happens when a prompt is not answered, or cannot be shown.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct PromptFallback {
    /// The level applied.
    pub level: Level,
    /// What happens to the object.
    pub outcome: Outcome,
    /// Why.
    pub reason_code: ReasonCode,
    /// The containment profile, when the fallback is `restrict`.
    pub containment: Option<Containment>,
}

/// The prompt a `pending_user` decision asks the agent to show (#11).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct PromptDirective {
    /// Offered answers in policy order (`allow_always_local` omitted without SHA-256).
    pub options: Vec<PromptOption>,
    /// The user must give a reason.
    pub require_justification: bool,
    /// What the user must do again before an answer counts.
    pub reauth: Reauth,
    /// How long the prompt waits, in seconds.
    pub timeout_secs: u32,
    /// What happens on a timeout, or when the prompt cannot be shown.
    pub fallback: PromptFallback,
    /// Who an `allow_always_local` approval applies to.
    pub local_approval_scope: ApprovalScope,
    /// Expiry in days for `allow_always_local` on temporary origins/locations, or `null`.
    pub temp_approval_days: Option<u16>,
    /// The object's SHA-256, lowercase hex, if known.
    pub sha256: Option<String>,
}

/// Compiled policy `scope`, `unknown.scopes`, and `unknown.scope_limits` (#38).
#[derive(Debug, Default)]
pub(crate) struct UnknownScope {
    policy: Option<Arc<CompiledScope>>,
    any_of: Vec<Arc<CompiledScope>>,
    limits: Vec<CompiledLimit>,
}

/// One compiled [`ScopeLimit`](crate::model::ScopeLimit): `all_of`, then `any_of`.
pub(crate) type CompiledLimit = (Vec<Arc<CompiledScope>>, Vec<Arc<CompiledScope>>);

impl UnknownScope {
    pub(crate) const fn new(
        policy: Option<Arc<CompiledScope>>,
        any_of: Vec<Arc<CompiledScope>>,
        limits: Vec<CompiledLimit>,
    ) -> Self {
        Self {
            policy,
            any_of,
            limits,
        }
    }

    fn applies(&self, context: &EvaluationContext) -> (bool, ScopeNotes) {
        let mut notes = ScopeNotes::default();
        let mut fold = |scopes: &[Arc<CompiledScope>], all: bool| {
            let init = if all { Tri::Match } else { Tri::NoMatch };
            scopes.iter().fold(init, |acc, s| {
                let e = eval_chain(
                    &[(ScopeLevel::Policy, Arc::clone(s))],
                    context,
                    Bias::Permissive,
                );
                notes.extend(e.notes);
                if all {
                    acc.and(e.result)
                } else {
                    acc.or(e.result)
                }
            })
        };
        let mut result = self
            .policy
            .as_ref()
            .map_or(Tri::Match, |s| fold(core::slice::from_ref(s), true));
        if !self.any_of.is_empty() {
            result = result.and(fold(&self.any_of, false));
        }
        if !self.limits.is_empty() {
            let any = self
                .limits
                .iter()
                .fold(Tri::NoMatch, |acc, (all_of, any_of)| {
                    let mut holds = fold(all_of, true);
                    if !any_of.is_empty() {
                        holds = holds.and(fold(any_of, false));
                    }
                    acc.or(holds)
                });
            result = result.and(any);
        }
        (result == Tri::Match, notes)
    }
}

/// Inputs to stage 6, evaluated lazily only when stages 1-5 do not decide.
#[derive(Debug)]
pub(crate) struct StageSix<'a> {
    policy: &'a UnknownPolicy,
    scope: &'a UnknownScope,
    object_type: ObjectType,
    facts: &'a ObjectFacts,
    variables: &'a PathVariables,
    context: &'a EvaluationContext,
    blocklisted: bool,
    pub(crate) boot_audit: bool,
}

struct Known<'a> {
    six: &'a StageSix<'a>,
    policy: &'a UnknownPolicy,
    out_of_scope: bool,
    locations: Classes<LocationClass>,
    origins: Classes<OriginClass>,
    missing: BTreeSet<MissingFact>,
    interactive: bool,
    containment: bool,
    sha256: Option<String>,
}

impl<'a> StageSix<'a> {
    pub(crate) fn new(
        policy: &'a UnknownPolicy,
        scope: &'a UnknownScope,
        object_type: ObjectType,
        facts: &'a ObjectFacts,
        variables: &'a PathVariables,
        context: &'a EvaluationContext,
        blocklisted: bool,
    ) -> Self {
        let boot_audit = object_type == ObjectType::Driver
            && context.device.boot_phase == Some(BootPhase::Early)
            && policy.driver_boot_policy == DriverBootPolicy::Audit;
        Self {
            policy,
            scope,
            object_type,
            facts,
            variables,
            context,
            blocklisted,
            boot_audit,
        }
    }

    pub(crate) fn decide(&self, trace_id: TraceId) -> Decision {
        let (in_scope, notes) = self.scope.applies(self.context);
        if in_scope {
            return self.decide_with(self.policy, false, trace_id);
        }
        self.decide_with(&UnknownPolicy::default(), true, trace_id)
            .with_scope_notes(notes)
    }

    fn decide_with(
        &self,
        policy: &UnknownPolicy,
        out_of_scope: bool,
        trace_id: TraceId,
    ) -> Decision {
        let facts = self.facts;
        let Classified {
            classes: locations,
            mut missing,
        } = match &facts.location_class {
            Some(set) if !set.is_empty() => Classified {
                classes: Classes::certain(&LocationClass::ALL, set),
                missing: BTreeSet::new(),
            },
            _ => facts
                .path
                .as_ref()
                .map_or_else(location::unclassified, |p| {
                    classify(p, self.variables, p.volume, &[])
                }),
        };
        let origins = match &facts.origin {
            Some(set) if !set.is_empty() => Classes::certain(&OriginClass::ALL, set),
            Some(_) => Classes::certain(&OriginClass::ALL, &BTreeSet::from([OriginClass::Unknown])),
            None => {
                missing.insert(MissingFact::Origin);
                Classes::new(&OriginClass::ALL, |_| Tri::Unknown)
            }
        };
        let sha256 = facts
            .get(Field::HashSha256)
            .and_then(crate::ops::normalize_hex)
            .filter(|h| h.len() == 64);
        Known {
            six: self,
            policy,
            out_of_scope,
            locations,
            origins,
            missing,
            interactive: interactive(self.context),
            containment: self.context.device.containment_available == Some(true),
            sha256,
        }
        .decide(trace_id)
    }
}

impl Known<'_> {
    fn levels(&self) -> (Level, Level, Option<FallbackReason>, Vec<AppliedEntry>) {
        let known_locations = self.locations.matching();
        let known_origins = self.origins.matching();
        let (resolved, mut entries) = resolve_level(
            self.six.policy,
            self.six.object_type,
            &known_locations,
            &known_origins,
        );
        if self.out_of_scope {
            return (
                resolved,
                Level::Block,
                Some(FallbackReason::PolicyOutOfScope),
                entries,
            );
        }
        let baseline_only = self.policy.preexisting_policy == PreexistingPolicy::BaselineOnly;
        let (mut applied, mut fallback) = if baseline_only
            && known_origins.contains(&OriginClass::Preexisting)
            && resolved != Level::Block
        {
            (Level::Block, Some(FallbackReason::PreexistingBaselineOnly))
        } else {
            self.applicable(resolved)
        };
        let entry = |kind, key: &str, level: Option<Level>| match level {
            Some(level) => AppliedEntry {
                kind,
                key: key.to_owned(),
                level,
                possible: true,
            },
            None => AppliedEntry {
                kind: EntryKind::Default,
                key: "default".to_owned(),
                level: self.policy.default,
                possible: true,
            },
        };
        let mut candidates: Vec<AppliedEntry> = self
            .locations
            .unknown()
            .into_iter()
            .map(|c| {
                entry(
                    EntryKind::Location,
                    c.as_str(),
                    self.policy.by_location.get(&c).copied(),
                )
            })
            .chain(self.origins.unknown().into_iter().map(|o| {
                entry(
                    EntryKind::Origin,
                    o.as_str(),
                    self.policy.by_origin.get(&o).copied(),
                )
            }))
            .collect();
        if baseline_only && self.origins.get(OriginClass::Preexisting) == Tri::Unknown {
            candidates.push(AppliedEntry {
                kind: EntryKind::Origin,
                key: OriginClass::Preexisting.as_str().to_owned(),
                level: Level::Block,
                possible: true,
            });
        }
        let definite = applied;
        let mut decisive: Vec<(AppliedEntry, Option<FallbackReason>)> = Vec::new();
        for c in candidates {
            let (candidate, reason) = self.applicable(c.level);
            if candidate > definite {
                if candidate > applied {
                    applied = candidate;
                    decisive.clear();
                }
                if candidate == applied {
                    decisive.push((c, reason));
                }
            }
        }
        if applied > definite {
            fallback = decisive
                .iter()
                .find_map(|(_, r)| match r {
                    Some(
                        r @ (FallbackReason::RestrictUnavailable
                        | FallbackReason::RestrictNotValidForType),
                    ) => Some(*r),
                    _ => None,
                })
                .filter(|_| decisive.iter().all(|(c, _)| c.level == Level::Restrict))
                .or(Some(FallbackReason::MissingFact));
        }
        for (e, _) in decisive {
            if !entries.contains(&e) {
                entries.push(e);
            }
        }
        entries.sort();
        (resolved, applied, fallback, entries)
    }

    const fn prompt_fallback_level(&self) -> Level {
        match self.policy.prompt.fallback {
            Level::Prompt => Level::Block,
            other => other,
        }
    }

    fn applicable(&self, level: Level) -> (Level, Option<FallbackReason>) {
        match level {
            Level::Prompt => {
                let reason = if self.six.blocklisted {
                    Some(FallbackReason::Blocklisted)
                } else if !prompt_valid_for(self.six.object_type) {
                    Some(FallbackReason::NotPromptableType)
                } else if !self.interactive {
                    Some(FallbackReason::NonInteractive)
                } else {
                    None
                };
                match reason {
                    None => (Level::Prompt, None),
                    Some(r) => {
                        let (applied, second) = self.applicable(self.prompt_fallback_level());
                        (applied, second.or(Some(r)))
                    }
                }
            }
            Level::Restrict if !restrict_valid_for(self.six.object_type) => {
                (Level::Block, Some(FallbackReason::RestrictNotValidForType))
            }
            Level::Restrict if !self.containment || self.policy.restrict_profile.is_none() => {
                (Level::Block, Some(FallbackReason::RestrictUnavailable))
            }
            other => (other, None),
        }
    }

    fn decide(&self, trace_id: TraceId) -> Decision {
        let (resolved, applied, fallback, entries) = self.levels();
        let handling = UnknownHandling {
            resolved,
            applied,
            fallback,
            entries,
            locations: self.locations.matching().into_iter().collect(),
            origins: self.origins.matching().into_iter().collect(),
            unknown_locations: self.locations.unknown().into_iter().collect(),
            unknown_origins: self.origins.unknown().into_iter().collect(),
            missing_facts: self.missing.iter().copied().collect(),
        };
        let restrict_unavailable = matches!(
            fallback,
            Some(FallbackReason::RestrictUnavailable | FallbackReason::RestrictNotValidForType)
        );
        let (outcome, action, reason) = self.shape(applied, restrict_unavailable);
        let effects = self.effects(applied);
        let mut directives = Directives::default();
        match applied {
            Level::Block if self.policy.allow_request && effects.notify != Notify::None => {
                directives.request = Some(RequestDirective { template: None });
            }
            Level::Restrict => {
                directives.containment = self
                    .six
                    .policy
                    .restrict_profile
                    .map(|profile_id| Containment { profile_id });
            }
            Level::Prompt => directives.prompt = Some(self.prompt_directive()),
            Level::Block | Level::Detect | Level::Allow => {}
        }
        Decision::unknown_handling(
            outcome, action, directives, effects, reason, handling, trace_id,
        )
    }

    const fn shape(
        &self,
        applied: Level,
        restrict_unavailable: bool,
    ) -> (Outcome, ActionKind, ReasonCode) {
        match applied {
            Level::Block if restrict_unavailable => (
                Outcome::Blocked,
                ActionKind::Deny,
                ReasonCode::RestrictUnavailable,
            ),
            Level::Block => (
                Outcome::Blocked,
                ActionKind::Deny,
                ReasonCode::ImplicitDenyUnknown,
            ),
            Level::Restrict => (
                Outcome::Allowed,
                ActionKind::AllowContained,
                ReasonCode::UnknownRestricted,
            ),
            Level::Prompt => (
                Outcome::PendingUser,
                ActionKind::Deny,
                ReasonCode::UnknownPrompt,
            ),
            Level::Detect => (
                Outcome::Allowed,
                ActionKind::Allow,
                ReasonCode::UnknownDetected,
            ),
            Level::Allow => (
                Outcome::Allowed,
                ActionKind::Allow,
                ReasonCode::UnknownAllowed,
            ),
        }
    }

    fn effects(&self, applied: Level) -> crate::model::ResolvedEffects {
        let mut e: Effects = self.policy.effects.clone();
        let kind = match applied {
            Level::Block | Level::Prompt => ActionKind::Deny,
            Level::Restrict => ActionKind::AllowContained,
            Level::Detect | Level::Allow => ActionKind::Allow,
        };
        if matches!(applied, Level::Restrict | Level::Detect) {
            e.log.get_or_insert(LogLevel::Always);
            e.upload.get_or_insert(Upload::Immediate);
            e.severity.get_or_insert(EventSeverity::Medium);
        }
        let mut r = e.resolve(kind);
        if applied == Level::Prompt {
            r.notify = Notify::None;
        }
        if r.notify == Notify::None {
            r.notification_text = None;
            r.help_url = None;
        }
        r
    }

    fn prompt_directive(&self) -> PromptDirective {
        let p = &self.policy.prompt;
        let (level, reason) = self.applicable(self.prompt_fallback_level());
        let (outcome, _, reason_code) = self.shape(level, reason.is_some());
        let fallback = PromptFallback {
            level,
            outcome,
            reason_code,
            containment: (level == Level::Restrict)
                .then_some(self.policy.restrict_profile)
                .flatten()
                .map(|profile_id| Containment { profile_id }),
        };
        let mut options = Vec::new();
        for o in &p.options {
            if (*o != PromptOption::AllowAlwaysLocal || self.sha256.is_some())
                && !options.contains(o)
            {
                options.push(*o);
            }
        }
        if options.is_empty() {
            options.push(PromptOption::Block);
        }
        PromptDirective {
            options,
            require_justification: p.require_justification,
            reauth: p.reauth,
            timeout_secs: p.timeout_secs,
            fallback,
            local_approval_scope: p.local_approval_scope,
            temp_approval_days: self.temporary().then_some(p.temp_approval_days),
            sha256: self.sha256.clone(),
        }
    }

    fn temporary(&self) -> bool {
        TEMPORARY_ORIGINS
            .iter()
            .any(|o| self.origins.get(*o) != Tri::NoMatch)
            || TEMPORARY_LOCATIONS
                .iter()
                .any(|l| self.locations.get(*l) != Tri::NoMatch)
    }
}

/// The user's answer to a prompt, or why there is none.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PromptAnswer {
    /// The user chose an option.
    Chose {
        /// The option.
        option: PromptOption,
        /// The reason the user gave, if any.
        justification: Option<String>,
        /// Whether the user completed required re-authentication.
        reauthenticated: bool,
    },
    /// The prompt timed out.
    TimedOut,
    /// The prompt could not be shown.
    NotShown,
}

/// What the agent does after a prompt.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AnswerResult {
    /// What happens to the object.
    pub outcome: Outcome,
    /// Why.
    pub reason_code: ReasonCode,
    /// The containment profile to run it under, if any.
    pub containment: Option<Containment>,
    /// The device-local approval to store and upload for review.
    pub approval: Option<LocalApproval>,
    /// Raise an approval request (#11).
    pub request_approval: bool,
}

/// A device-local approval of one exact file, from `allow_always_local` (#39).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct LocalApproval {
    /// The approved file's SHA-256, lowercase hex.
    pub sha256: String,
    /// Who it applies to.
    pub scope: ApprovalScope,
    /// The user it applies to, for scope `user`.
    pub user_sid: Option<String>,
    /// When it was given, in wall-clock seconds since 1970.
    pub approved_at: i64,
    /// When it ends, in wall-clock seconds, or `null` if it does not.
    pub expires_at: Option<i64>,
    /// The reason the user gave.
    pub justification: Option<String>,
    /// Always `true`: uploaded to the server for review.
    pub upload_for_review: bool,
}

impl LocalApproval {
    /// Whether this approval applies to `sha256` for `user_sid` at wall-clock time `now`.
    #[must_use]
    pub fn applies(&self, sha256: &str, user_sid: Option<&str>, now: i64) -> bool {
        let hash = crate::ops::normalize_hex(sha256).filter(|h| h.len() == 64);
        hash.is_some()
            && hash == crate::ops::normalize_hex(&self.sha256)
            && self.expires_at.is_none_or(|end| now < end)
            && match self.scope {
                ApprovalScope::Device => true,
                ApprovalScope::User => {
                    let want = self
                        .user_sid
                        .as_deref()
                        .and_then(crate::context::normalize_sid);
                    want.is_some() && want == user_sid.and_then(crate::context::normalize_sid)
                }
            }
    }
}

/// An answer that does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnswerError {
    /// The decision is not a prompt.
    NotAPrompt,
    /// The option was not offered.
    NotOffered,
    /// A reason is required, and none was given.
    JustificationRequired,
    /// The user did not re-authenticate as required.
    ReauthRequired,
    /// A user-scoped approval needs the user's SID.
    UserUnknown,
    /// The approval's end is past the largest representable time.
    TimeOverflow,
    /// The reason is too long or contains forbidden control or bidi characters.
    InvalidJustification,
}

impl core::fmt::Display for AnswerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotAPrompt => "the decision is not a prompt",
            Self::NotOffered => "the option was not offered",
            Self::JustificationRequired => "a reason is required",
            Self::ReauthRequired => "re-authentication is required",
            Self::UserUnknown => "a user-scoped approval needs the user's SID",
            Self::TimeOverflow => "the approval's end is out of range",
            Self::InvalidJustification => "the reason is too long or holds control characters",
        })
    }
}

impl std::error::Error for AnswerError {}

/// Resolves the user's answer to a `pending_user` decision at anchored time `now`.
///
/// # Errors
/// Returns [`AnswerError`] if the decision is not a prompt or the answer is invalid.
pub fn answer(
    decision: &Decision,
    answer: &PromptAnswer,
    user_sid: Option<&str>,
    now: i64,
) -> Result<AnswerResult, AnswerError> {
    let prompt = decision
        .directives()
        .prompt
        .as_ref()
        .filter(|_| decision.outcome() == Outcome::PendingUser)
        .ok_or(AnswerError::NotAPrompt)?;
    let PromptAnswer::Chose {
        option,
        justification,
        reauthenticated,
    } = answer
    else {
        return Ok(AnswerResult {
            outcome: prompt.fallback.outcome,
            reason_code: prompt.fallback.reason_code,
            containment: prompt.fallback.containment,
            approval: None,
            request_approval: false,
        });
    };
    if !prompt.options.contains(option) {
        return Err(AnswerError::NotOffered);
    }
    let justification = justification
        .as_deref()
        .map(str::trim)
        .filter(|j| !j.is_empty())
        .map(str::to_owned);
    if let Some(j) = &justification
        && (j.chars().count() > crate::model::limits::MAX_TEXT_CHARS
            || j.chars().any(|c| {
                (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                    || crate::validate::is_bidi_control(c)
            }))
    {
        return Err(AnswerError::InvalidJustification);
    }
    if prompt.require_justification
        && justification.is_none()
        && matches!(
            option,
            PromptOption::AllowOnce
                | PromptOption::AllowAlwaysLocal
                | PromptOption::RequestApproval
        )
    {
        return Err(AnswerError::JustificationRequired);
    }
    if prompt.reauth != Reauth::None && !reauthenticated && *option != PromptOption::Block {
        return Err(AnswerError::ReauthRequired);
    }
    let result = |outcome, approval, request_approval| AnswerResult {
        outcome,
        reason_code: ReasonCode::UnknownPrompt,
        containment: None,
        approval,
        request_approval,
    };
    Ok(match option {
        PromptOption::AllowOnce => result(Outcome::Allowed, None, false),
        PromptOption::Block => result(Outcome::Blocked, None, false),
        PromptOption::RequestApproval => result(Outcome::Blocked, None, true),
        PromptOption::AllowAlwaysLocal => {
            let sha256 = prompt.sha256.clone().ok_or(AnswerError::NotOffered)?;
            let user_sid = match prompt.local_approval_scope {
                ApprovalScope::Device => None,
                ApprovalScope::User => Some(
                    user_sid
                        .and_then(crate::context::normalize_sid)
                        .ok_or(AnswerError::UserUnknown)?,
                ),
            };
            let expires_at = match prompt.temp_approval_days {
                None => None,
                Some(days) => Some(
                    now.checked_add(i64::from(days) * 86_400)
                        .ok_or(AnswerError::TimeOverflow)?,
                ),
            };
            result(
                Outcome::Allowed,
                Some(LocalApproval {
                    sha256,
                    scope: prompt.local_approval_scope,
                    user_sid,
                    approved_at: now,
                    expires_at,
                    justification,
                    upload_for_review: true,
                }),
                false,
            )
        }
    })
}

#[cfg(test)]
mod previous_classifier;
#[cfg(test)]
mod tests;
