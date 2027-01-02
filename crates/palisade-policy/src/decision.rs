//! Typed output of an evaluation (#34), with stable JSON field order (`tests/snapshots/decision/`).
//!
//! Builds enforce-mode decisions ([`Decision::from_rule`], [`Decision::implicit_deny`]);
//! [`crate::evaluate`] attaches annotations, overridden rules, and trust grants, and
//! [`crate::mode`] relaxes enforcing outcomes while preserving [`Decision::would_have_been`].

use core::fmt;

use serde::{Serialize, Serializer};

use crate::model::{
    Action, ActionKind, ContainmentDirective, ContainmentProfileRef, Effects, ElevationAuth,
    ElevationCondition, ElevationDirective, Mode, Notify, Policy, PolicyId, RequestTemplateRef,
    ResolvedEffects, Rule, RuleId, RuleSet, RuleSetId, TokenProfileRef, TrustMode,
    TrustSourceDirective,
};
use crate::scope::{OnWindowClose, ScopeNote, ScopeNotes};

/// What happened to the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It runs.
    Allowed,
    /// It does not run.
    Blocked,
    /// It runs, but would have been blocked in enforce mode.
    AllowedAudit,
    /// It runs because an override session relaxes a block (#9).
    AllowedOverride,
    /// Excluded by an `ignore` rule; no decision is logged.
    Ignored,
    /// Waiting for the user to answer [`Directives::prompt`] (#39, #11).
    PendingUser,
}

impl Outcome {
    /// Whether the object does not run (`blocked` or `pending_user`).
    #[must_use]
    pub const fn stops(self) -> bool {
        matches!(self, Self::Blocked | Self::PendingUser)
    }
}

/// Why the decision was made. The `snake_case` name is part of the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// An allow rule decided.
    ExplicitAllow,
    /// A deny rule decided.
    ExplicitDeny,
    /// A rule in a mandatory rule set decided (ADR 0004).
    MandatoryDeny,
    /// No rule decided, and unknown objects are denied (#39).
    ImplicitDenyUnknown,
    /// A non-enforcing mode allowed what enforce mode would block (#36).
    AuditModeWouldBlock,
    /// An override session allowed what would have been blocked (#9).
    OverrideSession,
    /// An `ignore` rule excluded the object.
    Exclusion,
    /// The deciding allow's per-session instance limit was reached or unknown (#38).
    InstanceLimit,
    /// Unknown-application policy runs the object contained (`restrict`, #39).
    UnknownRestricted,
    /// Unknown-application policy prompts the user (`prompt`, #39).
    UnknownPrompt,
    /// Unknown-application policy allows and reports as unhandled (`detect`, #39).
    UnknownDetected,
    /// Unknown-application policy lets the object run (`allow`, #39).
    UnknownAllowed,
    /// Unknown policy requested `restrict` but containment is unavailable (#39).
    RestrictUnavailable,
    /// One of Palisade's own pinned images, which tenant rules cannot block (#39).
    SelfAllow,
    /// Evaluation exceeded its time budget and fell back (#42).
    EvalTimeout,
}

macro_rules! impl_serialize_display {
    ($($t:ty),+ $(,)?) => {$(
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(self) }
        }
    )+};
}

/// A rule's human short ID (`R-` + 6 to 12 digits), kept compact so [`RuleRef`] stays `Copy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DisplayId {
    number: u64,
    digits: u8,
}

impl DisplayId {
    /// Parses `R-` followed by 6 to 12 ASCII digits.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.strip_prefix("R-")?;
        if !(6..=12).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Self {
            number: digits.parse().ok()?,
            digits: u8::try_from(digits.len()).ok()?,
        })
    }
}

impl fmt::Display for DisplayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "R-{:0width$}",
            self.number,
            width = usize::from(self.digits)
        )
    }
}

/// Which rule, in which revision of which policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct RuleRef {
    /// The rule's stable ID.
    pub rule_id: RuleId,
    /// The rule's human short ID, if it has one.
    pub display_id: Option<DisplayId>,
    /// The rule set that holds the rule.
    pub rule_set_id: RuleSetId,
    /// The policy that references the rule set.
    pub policy_id: PolicyId,
    /// The policy revision the decision was made under.
    pub policy_revision: u64,
}

impl RuleRef {
    /// Refers to `rule` in `set` under `policy`, omitting any malformed `display_id`.
    #[must_use]
    pub fn new(policy: &Policy, set: &RuleSet, rule: &Rule) -> Self {
        Self {
            rule_id: rule.id,
            display_id: rule.display_id.as_deref().and_then(DisplayId::parse),
            rule_set_id: set.id,
            policy_id: policy.id,
            policy_revision: policy.revision,
        }
    }
}

/// Caller-supplied 16-byte evaluation trace ID, formatted as 32 lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TraceId(pub [u8; 16]);

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl_serialize_display!(DisplayId, TraceId);

/// An approval request the user may raise against a block (#11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct RequestDirective {
    /// The request template, or `null` for the default.
    pub template: Option<RequestTemplateRef>,
}

/// Run inside a containment profile (#14), as a decision carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Containment {
    /// The containment profile.
    pub profile_id: ContainmentProfileRef,
}

impl From<&ContainmentDirective> for Containment {
    fn from(d: &ContainmentDirective) -> Self {
        Self {
            profile_id: d.profile_id,
        }
    }
}

/// Run with an elevated token (#12), as a decision carries it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Elevation {
    /// The access token profile.
    pub token_profile: TokenProfileRef,
    /// When to elevate.
    pub condition: ElevationCondition,
    /// The reason prompt, or `null` if no reason is asked for.
    pub reason_prompt: Option<String>,
    /// The confirmation asked for.
    pub auth: ElevationAuth,
}

impl From<&ElevationDirective> for Elevation {
    fn from(d: &ElevationDirective) -> Self {
        Self {
            token_profile: d.token_profile,
            condition: d.condition,
            reason_prompt: d.reason_prompt.clone(),
            auth: d.auth,
        }
    }
}

/// A trust-source designation that applies to the object (#9).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct TrustGrant {
    /// The `trust_source` rule.
    pub rule: RuleRef,
    /// Which writes are trusted.
    pub mode: TrustMode,
    /// The folders whose new content becomes trusted.
    pub scope_paths: Vec<String>,
    /// Whether written files get a persistent trust claim.
    pub tag_output: bool,
}

impl TrustGrant {
    /// The grant of a `trust_source` rule's directive.
    #[must_use]
    pub fn new(rule: RuleRef, d: &TrustSourceDirective) -> Self {
        Self {
            rule,
            mode: d.mode,
            scope_paths: d.scope_paths.clone(),
            tag_output: d.tag_output,
        }
    }
}

/// Directives a decision carries for acting components, with every JSON field present.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Directives {
    /// Run inside this containment profile (#14).
    pub containment: Option<Containment>,
    /// Run with this elevation (#12).
    pub elevation: Option<Elevation>,
    /// Matching `trust_source` grants by rule ID, only for allowed objects (#9, #35).
    pub trust_sources: Vec<TrustGrant>,
    /// Terminate running instances that match.
    pub kill_running: bool,
    /// The user may ask for approval.
    pub request: Option<RequestDirective>,
    /// Action when the deciding allow's schedule closes (#38).
    pub window_close: Option<WindowClose>,
    /// The prompt to show for a `pending_user` decision (#39).
    pub prompt: Option<crate::unknown::PromptDirective>,
}

/// Action taken when the deciding allow's schedule closes (#38, #4, #11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct WindowClose {
    /// Warn, or warn and then terminate.
    pub action: OnWindowClose,
    /// Seconds between the warning and termination.
    pub grace_secs: u32,
    /// Schedule close time in seconds since Unix epoch, or `null` if not yet known.
    pub closes_at: Option<i64>,
}

impl Directives {
    /// The directives of the action of a deciding rule.
    #[must_use]
    pub fn of(action: &Action) -> Self {
        let mut d = Self::default();
        match action {
            Action::Deny(o) => {
                d.kill_running = o.kill_running;
                d.request = o.allow_request.then_some(RequestDirective {
                    template: o.request_template,
                });
            }
            Action::AllowContained(c) => d.containment = Some(c.into()),
            Action::AllowElevated(e) => d.elevation = Some(e.into()),
            Action::Allow {}
            | Action::Audit {}
            | Action::TrustSource(_)
            | Action::Ignore {}
            | Action::Defer {} => {}
        }
        d
    }
}

/// Inline rule-reference list (up to [`RULE_REFS_INLINE`] without heap allocation, #42).
pub(crate) type RuleRefs = smallvec::SmallVec<[RuleRef; RULE_REFS_INLINE]>;

/// How many rules a decision's lists hold inline.
pub(crate) const RULE_REFS_INLINE: usize = 8;

/// The typed result of evaluating one object, with stable JSON field order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    outcome: Outcome,
    would_have_been: Outcome,
    action: ActionKind,
    matched_rule: Option<RuleRef>,
    overridden: RuleRefs,
    annotations: RuleRefs,
    mode: Mode,
    learning_candidate: bool,
    directives: Directives,
    effects: ResolvedEffects,
    reason_code: ReasonCode,
    scope_notes: Vec<ScopeNote>,
    unknown: Option<crate::unknown::UnknownHandling>,
    trace_id: TraceId,
    #[serde(skip)]
    withheld: Option<Box<Directives>>,
    #[serde(skip)]
    mandatory_overridden: Option<Box<RuleRefs>>,
}

impl Decision {
    fn new_base(
        outcome: Outcome,
        action: ActionKind,
        directives: Directives,
        effects: ResolvedEffects,
        reason_code: ReasonCode,
        trace_id: TraceId,
    ) -> Self {
        Self {
            outcome,
            would_have_been: outcome,
            action,
            matched_rule: None,
            overridden: RuleRefs::new(),
            annotations: RuleRefs::new(),
            mode: Mode::Enforce,
            learning_candidate: false,
            directives,
            effects,
            reason_code,
            scope_notes: Vec::new(),
            unknown: None,
            trace_id,
            withheld: None,
            mandatory_overridden: None,
        }
    }

    /// Enforce-mode decision for a winning terminal rule, or `None` if disabled or non-terminal.
    #[must_use]
    pub fn from_rule(
        policy: &Policy,
        set: &RuleSet,
        rule: &Rule,
        trace_id: TraceId,
    ) -> Option<Self> {
        if !rule.enabled {
            return None;
        }
        let kind = rule.action.kind();
        let (outcome, reason_code) = match kind {
            ActionKind::Allow | ActionKind::AllowContained | ActionKind::AllowElevated => {
                (Outcome::Allowed, ReasonCode::ExplicitAllow)
            }
            ActionKind::Deny if set.mandatory => (Outcome::Blocked, ReasonCode::MandatoryDeny),
            ActionKind::Deny => (Outcome::Blocked, ReasonCode::ExplicitDeny),
            ActionKind::Ignore => (Outcome::Ignored, ReasonCode::Exclusion),
            ActionKind::Audit | ActionKind::Defer | ActionKind::TrustSource => return None,
        };
        let mut d = Self::new_base(
            outcome,
            kind,
            Directives::of(&rule.action),
            rule.effects.resolve(kind),
            reason_code,
            trace_id,
        );
        d.matched_rule = Some(RuleRef::new(policy, set, rule));
        Some(d)
    }

    /// Enforce-mode implicit deny when no rule decides (#39).
    #[must_use]
    pub fn implicit_deny(trace_id: TraceId) -> Self {
        Self::new_base(
            Outcome::Blocked,
            ActionKind::Deny,
            Directives::default(),
            Effects::default().resolve(ActionKind::Deny),
            ReasonCode::ImplicitDenyUnknown,
            trace_id,
        )
    }

    /// Enforce-mode decision built by stage 6 ([`crate::unknown`], #39).
    pub(crate) fn unknown_handling(
        outcome: Outcome,
        action: ActionKind,
        directives: Directives,
        effects: ResolvedEffects,
        reason_code: ReasonCode,
        handling: crate::unknown::UnknownHandling,
        trace_id: TraceId,
    ) -> Self {
        let mut d = Self::new_base(outcome, action, directives, effects, reason_code, trace_id);
        d.unknown = Some(handling);
        d
    }

    /// Enforce-mode allow for one of Palisade's own pinned images (#39).
    pub(crate) fn self_allow(trace_id: TraceId) -> Self {
        Self::new_base(
            Outcome::Allowed,
            ActionKind::Allow,
            Directives::default(),
            Effects::default().resolve(ActionKind::Allow),
            ReasonCode::SelfAllow,
            trace_id,
        )
    }

    /// What happened to the object, in the effective mode.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// The outcome in enforce mode, used by readiness reports (#41, #5).
    #[must_use]
    pub const fn would_have_been(&self) -> Outcome {
        self.would_have_been
    }

    /// The action that decided (`deny` for the implicit deny).
    #[must_use]
    pub const fn action(&self) -> ActionKind {
        self.action
    }

    /// The deciding rule, or `None` for stage 6 or a pinned Palisade image.
    #[must_use]
    pub const fn matched_rule(&self) -> Option<&RuleRef> {
        self.matched_rule.as_ref()
    }

    /// Matching rules that lost to [`matched_rule`](Self::matched_rule), sorted by rule ID (#35).
    #[must_use]
    pub fn overridden(&self) -> &[RuleRef] {
        &self.overridden
    }

    /// Additional matching mandatory blocklist rules that lost to
    /// [`matched_rule`](Self::matched_rule), sorted by rule ID (#125).
    #[must_use]
    pub(crate) fn mandatory_overridden(&self) -> &[RuleRef] {
        self.mandatory_overridden
            .as_deref()
            .map_or(&[], RuleRefs::as_slice)
    }

    /// Matching `audit` rules, sorted by rule ID.
    #[must_use]
    pub fn annotations(&self) -> &[RuleRef] {
        &self.annotations
    }

    /// The effective mode the decision was made in (#36).
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether the object is a learning candidate in `learning` mode (#36, #5, #69).
    #[must_use]
    pub const fn learning_candidate(&self) -> bool {
        self.learning_candidate
    }

    /// What the acting components must do.
    #[must_use]
    pub const fn directives(&self) -> &Directives {
        &self.directives
    }

    /// The effect flags, with defaults applied.
    #[must_use]
    pub const fn effects(&self) -> &ResolvedEffects {
        &self.effects
    }

    /// Why the decision was made.
    #[must_use]
    pub const fn reason_code(&self) -> ReasonCode {
        self.reason_code
    }

    /// Sorted scope notes observed during evaluation (#38).
    #[must_use]
    pub fn scope_notes(&self) -> &[ScopeNote] {
        &self.scope_notes
    }

    /// Stage-6 handling details when no rule decided (#39), else `None`.
    #[must_use]
    pub const fn unknown(&self) -> Option<&crate::unknown::UnknownHandling> {
        self.unknown.as_ref()
    }

    /// Whether no rule decided the object (handled by stage 6, #39).
    #[must_use]
    pub const fn unhandled(&self) -> bool {
        self.unknown.is_some()
    }

    /// The trace ID of the evaluation.
    #[must_use]
    pub const fn trace_id(&self) -> TraceId {
        self.trace_id
    }

    pub(crate) fn with_context(
        mut self,
        mut overridden: RuleRefs,
        mut annotations: RuleRefs,
        mut trust_sources: Vec<TrustGrant>,
    ) -> Self {
        overridden.sort_by_key(|r| r.rule_id);
        annotations.sort_by_key(|r| r.rule_id);
        trust_sources.sort_by_key(|g| g.rule.rule_id);
        self.overridden = overridden;
        self.annotations = annotations;
        self.directives.trust_sources = trust_sources;
        self
    }

    pub(crate) fn with_mandatory_overridden(mut self, mut mandatory: RuleRefs) -> Self {
        if mandatory.is_empty() {
            self.mandatory_overridden = None;
        } else {
            mandatory.sort_by_key(|r| r.rule_id);
            self.mandatory_overridden = Some(Box::new(mandatory));
        }
        self
    }

    pub(crate) fn with_overridden(mut self, more: impl IntoIterator<Item = RuleRef>) -> Self {
        let before = self.overridden.len();
        self.overridden.extend(more);
        if self.overridden.len() != before {
            self.overridden.sort_by_key(|r| r.rule_id);
        }
        self
    }

    pub(crate) fn with_annotations(mut self, more: impl IntoIterator<Item = RuleRef>) -> Self {
        for r in more {
            if !self.annotations.contains(&r) {
                self.annotations.push(r);
            }
        }
        self.annotations.sort_by_key(|r| r.rule_id);
        self
    }

    pub(crate) fn with_scope_notes(mut self, notes: ScopeNotes) -> Self {
        let mut all = ScopeNotes::default();
        for n in &self.scope_notes {
            all.insert(*n);
        }
        all.extend(notes);
        self.scope_notes = all.iter().collect();
        self
    }

    pub(crate) fn with_window_close(mut self, close: WindowClose) -> Self {
        self.directives.window_close = Some(close);
        self
    }

    /// Converts an allow into a block due to its per-session instance limit (#38).
    pub(crate) fn instance_limit(mut self) -> Self {
        self.outcome = Outcome::Blocked;
        self.would_have_been = Outcome::Blocked;
        self.reason_code = ReasonCode::InstanceLimit;
        let tags = core::mem::take(&mut self.effects.tags);
        self.effects = Effects::default().resolve(ActionKind::Deny);
        self.effects.tags = tags;
        if let Some(rule) = self.matched_rule {
            self.overridden.extend(
                self.directives
                    .trust_sources
                    .iter()
                    .map(|g| g.rule)
                    .filter(|r| *r != rule),
            );
            self.overridden.sort_by_key(|r| r.rule_id);
        }
        self.withheld = Some(Box::new(core::mem::take(&mut self.directives)));
        self
    }

    pub(crate) fn runnable_directives(&self) -> Directives {
        match (&self.withheld, self.outcome) {
            (Some(d), _) => (**d).clone(),
            (None, Outcome::Allowed) => self.directives.clone(),
            (None, _) => Directives::default(),
        }
    }

    pub(crate) fn in_mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }
    pub(crate) const fn with_learning(mut self, learning: bool) -> Self {
        self.learning_candidate = learning;
        self
    }
    #[must_use]
    pub(crate) const fn with_reason(mut self, reason_code: ReasonCode) -> Self {
        self.reason_code = reason_code;
        self
    }

    /// Relaxes a block under a non-enforcing mode or override session (#36).
    pub(crate) fn relaxed(
        mut self,
        mode: crate::mode::EffectiveMode,
        directives: Directives,
        learning: bool,
    ) -> Self {
        let (outcome, reason_code) = if mode.by_session {
            (Outcome::AllowedOverride, ReasonCode::OverrideSession)
        } else {
            (Outcome::AllowedAudit, ReasonCode::AuditModeWouldBlock)
        };
        self.outcome = outcome;
        self.reason_code = reason_code;
        self.mode = mode.mode;
        self.learning_candidate = learning;
        self.overridden
            .retain(|r| !directives.trust_sources.iter().any(|g| g.rule == *r));
        self.directives = directives;
        self.withheld = None;
        self.effects.notify = Notify::None;
        self.effects.notification_text = None;
        self.effects.help_url = None;
        self
    }

    #[must_use]
    pub(crate) fn timed_out_audit(self) -> Self {
        self.relaxed(
            crate::mode::EffectiveMode {
                mode: Mode::Audit,
                by_session: false,
            },
            Directives::default(),
            false,
        )
    }

    /// Clones with `overridden`, `annotations`, and `trust_sources` truncated to `n`, returning cut counts.
    pub(crate) fn with_lists_cut(&self, n: usize) -> (Self, [usize; 3]) {
        let mut d = self.clone();
        let cut = [
            d.overridden.len().saturating_sub(n),
            d.annotations.len().saturating_sub(n),
            d.directives.trust_sources.len().saturating_sub(n),
        ];
        d.overridden.truncate(n);
        d.annotations.truncate(n);
        d.directives.trust_sources.truncate(n);
        (d, cut)
    }
}

#[cfg(test)]
mod tests;
