//! Six-stage evaluation pipeline: from one object to one [`Decision`] (#35, ADR 0004).
//!
//! Stages in order: (1) Mandatory deny, (self-allow pin), (2) Exclusion (`ignore`),
//! (3) Override session, (4) Policy precedence (`system_baseline` and `catch_all` floors),
//! (5) Post-allow attribute rules, (6) Unknown-application policy.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::condition::{CompiledMatch, TreeError, Unparseable};
use crate::context::EvaluationContext;
use crate::decision::{
    Decision, Directives, Outcome, ReasonCode, RuleRef, RuleRefs, TraceId, TrustGrant, WindowClose,
};
use crate::demand::FactSet;
use crate::exceptions::{
    BlocklistExemption, BlocklistScreened, RelaxationKind, ScreenedDecision, SuppressedRelaxation,
};
use crate::facts::{ObjectFacts, PathVariables};
use crate::lifecycle::{Activity, Counters, RuleClock, activity_at};
use crate::mode::{self, DeviceState, EffectiveMode};
use crate::model::{
    Action, ActionKind, CaseSensitivityFamily, Field, FieldClass, Level, Match, Mode, ObjectType,
    OnExpire, Operator, Policy, Rule, RuleId, RuleSet, RuleSetId, RuleSetKind, UnknownAs,
};
use crate::ops::{EvalContext, Tri};
use crate::precedence::{Candidate, Precedence, Resolver, Spec, Verdict, most_specific};
use crate::scope::compile::Env;
use crate::scope::{
    Bias, CompiledScope, NoLibrary, OnWindowClose, ScopeEvaluation, ScopeLevel, ScopeLibrary,
    ScopeNote, ScopeNotes, eval_chain,
};
use crate::unknown::{SelfImage, StageSix, UnknownScope};
use crate::validate::ValidatedPolicy;

pub mod index;

#[cfg(test)]
pub(crate) use index::tests as index_tests;

pub use index::{ALWAYS_EVAL_WARN, IndexStats, NeedFacts, RequiredFacts};

type Rules<'a, 'p> = smallvec::SmallVec<[&'a Compiled<'p>; 16]>;
type Candidates = smallvec::SmallVec<[Candidate; 16]>;

/// The object being decided, and what is known about it.
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    /// Object type; only rules whose `object_types` are empty or include it apply.
    pub object_type: ObjectType,
    /// Facts about the object.
    pub facts: &'a ObjectFacts,
    /// Path variables for the process user.
    pub variables: &'a PathVariables,
    /// User, device, and session context.
    pub context: &'a EvaluationContext,
}

/// Error returned if a rule's match tree fails to compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildError {
    /// Rule whose tree failed to compile.
    pub rule_id: RuleId,
    /// Compilation errors for the tree.
    pub errors: Vec<TreeError>,
}

impl core::fmt::Display for BuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "rule {}: the match tree does not compile", self.rule_id)
    }
}

impl std::error::Error for BuildError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Mandatory,
    Exclusion,
    Policy(Verdict),
    Annotation,
    Trust,
    Attribute { deny: bool },
}

#[derive(Debug)]
enum Tree<'p> {
    Compiled(CompiledMatch),
    Hash {
        field: Field,
        hex_len: usize,
        values: &'p [String],
    },
}

impl Tree<'_> {
    fn compile<'p>(
        rule: &'p Rule,
        sets: &dyn ScopeLibrary,
        case_defaults: &BTreeMap<CaseSensitivityFamily, bool>,
    ) -> Result<Tree<'p>, Vec<TreeError>> {
        if let Match::Criterion(c) = &rule.match_
            && let (FieldClass::Hash { hex_len }, Operator::Equals, None, false) = (
                c.field.class(),
                c.operator,
                c.case_sensitive,
                c.safety_critical,
            )
            && !c.field.is_signer()
            && !c.values.is_empty()
            && c.values.iter().all(|v| {
                v.len() == hex_len
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Ok(Tree::Hash {
                field: c.field,
                hex_len,
                values: &c.values,
            });
        }
        CompiledMatch::compile_with_defaults(&rule.match_, sets, case_defaults).map(Tree::Compiled)
    }

    fn eval(
        &self,
        facts: &ObjectFacts,
        ctx: &EvalContext<'_>,
        unparseable: Unparseable,
        mandatory: bool,
    ) -> Tri {
        match self {
            Self::Compiled(t) if mandatory => t.eval_mandatory(facts, ctx, unparseable).result,
            Self::Compiled(t) => t.eval_with(facts, ctx, unparseable).result,
            Self::Hash {
                field,
                hex_len,
                values,
            } => match facts.get(*field) {
                Some(f) if f.len() == *hex_len && f.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    Tri::from_bool(values.iter().any(|v| f.eq_ignore_ascii_case(v)))
                }
                _ => Tri::Unknown,
            },
        }
    }
}

#[derive(Debug)]
struct Compiled<'p> {
    set: &'p RuleSet,
    rule: &'p Rule,
    tree: Tree<'p>,
    role: Role,
    spec: Spec,
    unknown_as: UnknownAs,
    unparseable: Unparseable,
    reference: RuleRef,
    scopes: Vec<(ScopeLevel, Arc<CompiledScope>)>,
    bias: Bias,
    floor: bool,
    catch_all: bool,
    timed: bool,
    twin: bool,
}

impl Compiled<'_> {
    fn candidate(&self, verdict: Verdict) -> Candidate {
        Candidate {
            rule: self.reference,
            verdict,
            spec: self.spec,
            order: self.rule.order,
            priority: self.rule.priority,
            curated: self.set.read_only,
            band: self.set.band,
        }
    }

    pub(crate) fn scope_eval(&self, subject: &Subject<'_>) -> ScopeEvaluation {
        if self.scopes.is_empty() {
            ScopeEvaluation::MATCH
        } else {
            eval_chain(&self.scopes, subject.context, self.bias)
        }
    }

    fn applies(&self, subject: &Subject<'_>, notes: &mut ScopeNotes) -> bool {
        if !self.rule.object_types.is_empty()
            && !self.rule.object_types.contains(&subject.object_type)
        {
            return false;
        }
        let scope = self.scope_eval(subject);
        if scope.result == Tri::NoMatch && scope.notes.is_empty() {
            return false;
        }
        let ctx = EvalContext {
            action: self.rule.action.kind(),
            variables: subject.variables,
            context: subject.context,
        };
        let tree = self.tree.eval(
            subject.facts,
            &ctx,
            self.unparseable,
            self.role == Role::Mandatory,
        );
        if tree == Tri::NoMatch {
            return false;
        }
        notes.extend(scope.notes);
        match scope.result.and(tree) {
            Tri::Match => true,
            Tri::Unknown => self.unknown_as == UnknownAs::Match,
            Tri::NoMatch => false,
        }
    }

    fn instance_limit(&self) -> Option<u32> {
        self.scopes
            .iter()
            .map(|(_, s)| s.max_instances_per_session())
            .filter(|&n| n > 0)
            .min()
    }

    fn window_close(&self, subject: &Subject<'_>) -> Option<WindowClose> {
        let facts = &subject.context.scope;
        let mut out: Option<WindowClose> = None;
        for (_, scope) in &self.scopes {
            let Some(sched) = scope.closing_schedule() else {
                continue;
            };
            if sched.on_window_close() == OnWindowClose::None {
                continue;
            }
            let closes_at = facts.time.filter(|t| t.trusted).and_then(|t| {
                let (tz, _) = sched.zone(facts).ok()?;
                sched.closes_at(t.unix_secs, &tz)
            });
            let this = WindowClose {
                action: sched.on_window_close(),
                grace_secs: sched.grace_secs(),
                closes_at,
            };
            out = Some(match out {
                None => this,
                Some(o) => WindowClose {
                    action: o.action.max(this.action),
                    grace_secs: match (o.action, this.action) {
                        (OnWindowClose::WarnThenTerminate, OnWindowClose::WarnThenTerminate) => {
                            o.grace_secs.min(this.grace_secs)
                        }
                        (OnWindowClose::WarnThenTerminate, _) => o.grace_secs,
                        (_, OnWindowClose::WarnThenTerminate) => this.grace_secs,
                        _ => o.grace_secs.min(this.grace_secs),
                    },
                    closes_at: match (o.closes_at, this.closes_at) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    },
                },
            });
        }
        out
    }
}

struct Layer<'a, 'p> {
    decision: Decision,
    winner: Option<&'a Compiled<'p>>,
    kept: Rules<'a, 'p>,
    dropped: smallvec::SmallVec<[RuleRef; 4]>,
    blocks: bool,
}

impl Layer<'_, '_> {
    fn directives(&self) -> Directives {
        self.decision.runnable_directives()
    }
}

/// Evaluates objects against one validated policy.
#[derive(Debug)]
pub struct Evaluator<'p> {
    policy: &'p Policy,
    rules: Vec<Compiled<'p>>,
    resolver: Resolver,
    self_images: Vec<SelfImage>,
    unknown_scope: UnknownScope,
    clock: Option<RuleClock>,
    index: index::RuleIndex,
    cache_unsafe: bool,
    prompts: bool,
    by_location: bool,
}

struct Inputs<'a> {
    six: StageSix<'a>,
    pinned: bool,
}

impl<'p> Evaluator<'p> {
    /// Compiles every enabled rule referenced by `validated` with no scope library.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a match tree fails to compile.
    pub fn new(validated: &'p ValidatedPolicy) -> Result<Self, BuildError> {
        Self::with_library(validated, &NoLibrary)
    }

    /// Compiles every enabled rule referenced by `validated`, resolving library sets via `library`.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a match tree fails to compile.
    pub fn with_library(
        validated: &'p ValidatedPolicy,
        library: &dyn ScopeLibrary,
    ) -> Result<Self, BuildError> {
        let doc = validated.document();
        let policy = &doc.policy;
        let sets: BTreeMap<RuleSetId, &RuleSet> = doc.rule_sets.iter().map(|s| (s.id, s)).collect();
        let env = Env {
            library,
            basis: policy.settings.time_zone_basis,
        };
        let compile = |s| {
            Arc::new(CompiledScope::compile(
                s,
                env,
                policy.settings.group_cache_max_age_secs,
            ))
        };
        let policy_scope = policy.scope.as_ref().map(compile);
        let case_defaults = &policy.settings.case_sensitivity_defaults;
        let compile_tree = |rule: &'p Rule| {
            Tree::compile(rule, library, case_defaults).map_err(|errors| BuildError {
                rule_id: rule.id,
                errors,
            })
        };

        let (mut rules, mut twins) = (Vec::new(), Vec::new());
        for id in &policy.rule_sets {
            let Some(&set) = sets.get(id) else { continue };
            let mut chain: Vec<(ScopeLevel, Arc<CompiledScope>)> = Vec::new();
            if let Some(s) = &policy_scope {
                chain.push((ScopeLevel::Policy, Arc::clone(s)));
            }
            for a in policy.rule_set_scopes.iter().filter(|a| a.rule_set == *id) {
                chain.extend(a.scopes.iter().map(|s| (ScopeLevel::RuleSet, compile(s))));
            }
            for rule in set.rules.iter().filter(|r| r.enabled) {
                let role = match &rule.action {
                    _ if set.mandatory => Role::Mandatory,
                    Action::Deny(_) if rule.attribute => Role::Attribute { deny: true },
                    Action::Audit {} if rule.attribute => Role::Attribute { deny: false },
                    _ if rule.attribute => continue,
                    Action::Ignore {} => Role::Exclusion,
                    Action::Audit {} => Role::Annotation,
                    Action::TrustSource(_) => Role::Trust,
                    Action::Defer {} => continue,
                    action => match Verdict::of(action) {
                        Some(v) => Role::Policy(v),
                        None => continue,
                    },
                };
                let tree = compile_tree(rule)?;
                let (unknown_as, unparseable) = match &rule.action {
                    Action::Deny(o) => (
                        o.unknown_as,
                        match o.on_unparseable {
                            UnknownAs::Match => Unparseable::FavourMatch,
                            UnknownAs::NoMatch => Unparseable::Unknown,
                        },
                    ),
                    _ => (UnknownAs::NoMatch, Unparseable::Unknown),
                };
                let timed = rule.activates_at.is_some() || rule.expires_at.is_some();
                let converts = rule.expires_at.is_some()
                    && rule.on_expire == OnExpire::ConvertToAudit
                    && !set.mandatory;
                let mut scopes = chain.clone();
                if let Some(s) = &rule.scope {
                    scopes.push((ScopeLevel::Rule, compile(s)));
                }
                let compiled = Compiled {
                    set,
                    rule,
                    tree,
                    role,
                    spec: Spec::of(&rule.match_),
                    unknown_as,
                    unparseable,
                    reference: RuleRef::new(policy, set, rule),
                    scopes,
                    bias: Bias::of(rule.action.kind()),
                    floor: crate::unknown::baseline::is_system_baseline(set),
                    catch_all: rule.catch_all,
                    timed,
                    twin: false,
                };
                if converts {
                    twins.push(Compiled {
                        set,
                        rule,
                        tree: compile_tree(rule)?,
                        role: if rule.attribute {
                            Role::Attribute { deny: false }
                        } else {
                            Role::Annotation
                        },
                        spec: compiled.spec,
                        unknown_as: UnknownAs::NoMatch,
                        unparseable: Unparseable::Unknown,
                        reference: compiled.reference,
                        scopes: compiled.scopes.clone(),
                        bias: Bias::of(ActionKind::Audit),
                        floor: false,
                        catch_all: false,
                        timed: true,
                        twin: true,
                    });
                }
                rules.push(compiled);
            }
        }
        let u = &policy.unknown;
        let unknown_scope = UnknownScope::new(
            policy_scope,
            u.scopes.iter().map(compile).collect(),
            u.scope_limits
                .iter()
                .map(|l| {
                    (
                        l.all_of.iter().map(compile).collect(),
                        l.any_of.iter().map(compile).collect(),
                    )
                })
                .collect(),
        );
        // Twins come last so real-rule ordinals match policy positions.
        rules.extend(twins);
        let index = index::RuleIndex::build(&rules);
        let cache_unsafe = policy.scope.is_some()
            || !policy.rule_set_scopes.is_empty()
            || rules.iter().any(|r| !r.scopes.is_empty() || r.timed);
        let prompts = u.default == Level::Prompt
            || u.by_location.values().any(|&l| l == Level::Prompt)
            || u.by_origin.values().any(|&l| l == Level::Prompt)
            || u.by_type.values().any(|&l| l == Level::Prompt);
        Ok(Self {
            policy,
            rules,
            resolver: Resolver::new(policy.precedence_model, &policy.precedence_options),
            self_images: Vec::new(),
            unknown_scope,
            clock: None,
            index,
            cache_unsafe,
            prompts,
            by_location: !u.by_location.is_empty(),
        })
    }

    /// Returns this evaluator deciding at `clock` for rule activity windows (#40).
    #[must_use]
    pub const fn at(mut self, clock: RuleClock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Returns hit counters for this evaluator's real rules, by ordinal (#40).
    #[must_use]
    pub fn counters(&self) -> Counters {
        Counters::new(
            self.policy.id,
            self.policy.revision,
            self.rules
                .iter()
                .filter(|r| !r.twin)
                .map(|r| r.reference)
                .collect(),
        )
    }

    /// Sets the clock used to evaluate rule activity windows (#40).
    pub const fn set_clock(&mut self, clock: RuleClock) {
        self.clock = Some(clock);
    }

    /// Returns whether `rule` is active at this evaluator's clock (#40).
    #[must_use]
    pub fn activity_of(&self, rule: &Rule) -> Activity {
        activity_at(rule, self.clock.as_ref())
    }

    fn live(&self, r: &Compiled<'_>) -> bool {
        if !r.timed {
            return true;
        }
        let a = self.activity_of(r.rule);
        if r.twin {
            a == Activity::Expired
        } else {
            a == Activity::Active
        }
    }

    /// Returns this evaluator with Palisade's own images pinned after stage 1 (#39).
    #[must_use]
    pub fn with_self_images(mut self, images: Vec<SelfImage>) -> Self {
        self.self_images = images;
        self
    }

    fn inputs<'a>(&'a self, subject: &Subject<'a>, matched: &[&Compiled<'p>]) -> Inputs<'a> {
        let blocklisted = matched.iter().any(|r| {
            !r.twin
                && (matches!(r.role, Role::Mandatory | Role::Policy(Verdict::Deny))
                    || (r.role == Role::Annotation && r.set.kind == RuleSetKind::Blocklist))
        });
        Inputs {
            six: StageSix::new(
                &self.policy.unknown,
                &self.unknown_scope,
                subject.object_type,
                subject.facts,
                subject.variables,
                subject.context,
                blocklisted,
            ),
            pinned: self
                .self_images
                .iter()
                .any(|i| i.matches(subject.object_type, subject.facts)),
        }
    }

    /// Returns the policy being evaluated.
    #[must_use]
    pub const fn policy(&self) -> &'p Policy {
        self.policy
    }

    /// Decides one object as enforce mode sees it, ignoring policy mode settings.
    #[must_use]
    pub fn evaluate(&self, subject: &Subject<'_>, trace_id: TraceId) -> Decision {
        let sel = self.select_all(subject);
        let inputs = self.inputs(subject, &sel.matched);
        self.run(&sel.matched, subject, &inputs, trace_id)
            .0
            .with_scope_notes(sel.notes)
    }

    /// Returns whether the supplied facts determine which explicit deciding rules apply.
    #[must_use]
    pub fn explicit_matches_known(&self, subject: &Subject<'_>) -> bool {
        self.rules.iter().all(|r| {
            if !self.live(r)
                || (!r.rule.object_types.is_empty()
                    && !r.rule.object_types.contains(&subject.object_type))
                || matches!(
                    r.role,
                    Role::Annotation | Role::Trust | Role::Attribute { deny: false }
                )
            {
                return true;
            }
            let scope = r.scope_eval(subject);
            if scope.result == Tri::NoMatch && scope.notes.is_empty() {
                return true;
            }
            let ctx = EvalContext {
                action: r.rule.action.kind(),
                variables: subject.variables,
                context: subject.context,
            };
            match r
                .tree
                .eval(subject.facts, &ctx, Unparseable::Unknown, false)
            {
                Tri::NoMatch => true,
                Tri::Unknown => false,
                Tri::Match => {
                    scope.result == Tri::Match
                        && scope.notes.is_empty()
                        && (r.instance_limit().is_none()
                            || subject.context.scope.instances_in_session.is_some())
                }
            }
        })
    }

    /// Decides one object under `state`, applying effective modes and override sessions; `None` if disabled.
    #[must_use]
    pub fn evaluate_in(
        &self,
        subject: &Subject<'_>,
        state: &DeviceState,
        trace_id: TraceId,
    ) -> Option<Decision> {
        if mode::device_mode(self.policy, state) == Mode::Disabled {
            return None;
        }
        let sel = self.select_all(subject);
        Some(
            self.decide_in(subject, &sel.matched, state, trace_id)
                .with_scope_notes(sel.notes),
        )
    }

    /// Evaluates one object through the stage-1 blocklist screening gate (#125),
    /// returning a [`ScreenedDecision<BlocklistScreened>`] that guarantees no
    /// [`crate::exceptions::Relaxation`] can be applied before stage-1 mandatory
    /// blocklist screening completes.
    ///
    /// Validated, active, entry-scoped, two-person-approved [`BlocklistExemption`]s
    /// (evaluated at `now`) are the sole mechanism that may exempt a matching
    /// mandatory blocklist entry. Any allow, ignore, trust-source, or override
    /// session suppressed by a mandatory blocklist deny is recorded in
    /// [`ScreenedDecision::suppressed_relaxations`].
    #[must_use]
    pub fn evaluate_screened(
        &self,
        subject: &Subject<'_>,
        state: &DeviceState,
        trace_id: TraceId,
        exemptions: &[BlocklistExemption],
        now: Option<crate::model::Timestamp>,
    ) -> Option<ScreenedDecision<BlocklistScreened>> {
        if mode::device_mode(self.policy, state) == Mode::Disabled {
            return None;
        }
        let sel = self.select_all(subject);
        let mut applied_exemption: Option<String> = None;
        let mut filtered: Rules<'_, 'p> = Rules::new();

        for &r in &sel.matched {
            if r.role == Role::Mandatory
                && let Some(ts) = now
                && let Some(ex) = exemptions
                    .iter()
                    .find(|e| e.matches_mandatory(r.set.id, r.rule.id, subject, ts))
            {
                if applied_exemption.is_none() {
                    applied_exemption = Some(ex.id.clone());
                }
                continue;
            }
            filtered.push(r);
        }

        let decision = self
            .decide_in(subject, &filtered, state, trace_id)
            .with_scope_notes(sel.notes);

        let mandatory_hit = (decision.reason_code() == ReasonCode::MandatoryDeny
            && decision.outcome() == Outcome::Blocked)
            .then(|| decision.matched_rule().copied())
            .flatten();

        let mut suppressed = Vec::new();
        if mandatory_hit.is_some() {
            for &r in &filtered {
                let kind = match r.role {
                    Role::Exclusion => Some(RelaxationKind::IgnoreRule),
                    Role::Policy(v) if v.allows() => Some(RelaxationKind::AllowRule),
                    Role::Trust => Some(RelaxationKind::OriginTrust),
                    _ => None,
                };
                if let Some(kind) = kind {
                    let id = r
                        .rule
                        .display_id
                        .clone()
                        .unwrap_or_else(|| r.rule.id.to_string());
                    let entry = SuppressedRelaxation::new(kind, id);
                    if !suppressed.contains(&entry) {
                        suppressed.push(entry);
                    }
                }
            }
            if let Some(session_kind) = state.session {
                let detail = match session_kind {
                    crate::mode::SessionKind::Audit => "audit",
                    crate::mode::SessionKind::FullBypass => "full_bypass",
                };
                suppressed.push(
                    SuppressedRelaxation::new(RelaxationKind::OtpSession, "active")
                        .with_detail(detail),
                );
            }
        }

        Some(ScreenedDecision::from_evaluator(
            decision,
            mandatory_hit,
            if mandatory_hit.is_none() {
                applied_exemption
            } else {
                None
            },
            suppressed,
        ))
    }

    /// Decides one object with lazy fact computation (`computed`); returns `None` if disabled.
    ///
    /// # Errors
    ///
    /// Returns [`NeedFacts`] when a potentially matching rule reads an uncomputed fact class.
    pub fn evaluate_with(
        &self,
        subject: &Subject<'_>,
        computed: FactSet,
        state: &DeviceState,
        trace_id: TraceId,
    ) -> Result<Option<Decision>, NeedFacts> {
        match self.evaluate_watched(subject, computed, state, trace_id, &mut |_| false) {
            Ok(d) => Ok(d.map(|(d, _)| d)),
            Err(index::Stop::Need(need)) => Err(need),
            Err(index::Stop::Timeout(t)) => Ok(Some(self.timed_out(subject, &t, true, trace_id))),
        }
    }

    pub(crate) fn evaluate_watched(
        &self,
        subject: &Subject<'_>,
        computed: FactSet,
        state: &DeviceState,
        trace_id: TraceId,
        expired: &mut dyn FnMut(&RuleRef) -> bool,
    ) -> Result<Option<(Decision, bool)>, index::Stop> {
        if mode::device_mode(self.policy, state) == Mode::Disabled {
            return Ok(None);
        }
        let sel = self.select(subject, computed, expired)?;
        let decision = self
            .decide_in(subject, &sel.matched, state, trace_id)
            .with_scope_notes(sel.notes);
        Ok(Some((decision, sel.unknown || self.cache_unsafe)))
    }

    pub(crate) fn timed_out(
        &self,
        subject: &Subject<'_>,
        timeout: &index::Timeout,
        block: bool,
        trace_id: TraceId,
    ) -> Decision {
        let mandatory: Rules<'_, 'p> = timeout
            .mandatory
            .iter()
            .filter_map(|&i| self.rules.get(i as usize))
            .collect();
        if !mandatory.is_empty() {
            let inputs = self.inputs(subject, &mandatory);
            return self.run(&mandatory, subject, &inputs, trace_id).0;
        }
        let blocked = Decision::implicit_deny(trace_id).with_reason(ReasonCode::EvalTimeout);
        if block || !timeout.mandatory_done {
            blocked
        } else {
            blocked
                .timed_out_audit()
                .with_reason(ReasonCode::EvalTimeout)
        }
    }

    #[cfg(test)]
    pub(crate) fn evaluate_linear(&self, subject: &Subject<'_>, trace_id: TraceId) -> Decision {
        let (matched, notes) = self.matching_with_notes(subject);
        let inputs = self.inputs(subject, &matched);
        self.run(&matched, subject, &inputs, trace_id)
            .0
            .with_scope_notes(notes)
    }

    /// Returns the fact classes the policy can read.
    #[must_use]
    pub const fn required_facts(&self) -> RequiredFacts {
        self.index.required()
    }

    /// Returns statistics describing the candidate indexes.
    #[must_use]
    pub const fn index_stats(&self) -> IndexStats {
        self.index.stats()
    }

    fn decide_in(
        &self,
        subject: &Subject<'_>,
        matched: &[&Compiled<'p>],
        state: &DeviceState,
        trace_id: TraceId,
    ) -> Decision {
        let t = subject.object_type;
        let inputs = self.inputs(subject, matched);
        let (full, winner) = self.run(matched, subject, &inputs, trace_id);
        // T-engine-05, ADR 0004: callers have checked for a disabled device.
        // Neither mode nor a session can relax a mandatory deny. Keep the full
        // stage-1 evidence without cloning it for either enforcement layer.
        if full.reason_code() == ReasonCode::MandatoryDeny {
            return full;
        }
        let unhandled = full.unhandled();
        let boot = inputs.six.boot_audit && unhandled;
        if !full.outcome().stops() {
            let mode = self.mode_of(t, winner, state, boot).mode;
            return full
                .in_mode(mode)
                .with_learning(mode == Mode::Learning && unhandled);
        }
        // Layer 1: effective modes without override session.
        let base = DeviceState {
            session: None,
            ..*state
        };
        let one = self.enforcing(
            subject,
            matched,
            (full.clone(), winner),
            &base,
            &inputs,
            trace_id,
        );
        if !one.blocks {
            let eff = self.mode_of(t, winner, &base, boot);
            return full
                .relaxed(
                    eff,
                    one.directives(),
                    eff.mode == Mode::Learning && unhandled,
                )
                .with_annotations(one.decision.annotations().iter().copied());
        }
        if state.session.is_none() {
            return one
                .decision
                .with_overridden(one.dropped)
                .in_mode(Mode::Enforce);
        }
        // Layer 2: override session relaxation of what layer 1 enforced.
        let two = self.enforcing(
            subject,
            &one.kept,
            (one.decision.clone(), one.winner),
            state,
            &inputs,
            trace_id,
        );
        let mut dropped = one.dropped.clone();
        dropped.extend(two.dropped.iter().copied());
        if two.blocks {
            return two.decision.with_overridden(dropped).in_mode(Mode::Enforce);
        }
        let eff = self.mode_of(t, one.winner, state, boot);
        one.decision
            .with_overridden(one.dropped)
            .relaxed(eff, two.directives(), false)
            .with_annotations(two.decision.annotations().iter().copied())
    }

    fn mode_of(
        &self,
        t: ObjectType,
        rule: Option<&Compiled<'_>>,
        state: &DeviceState,
        boot_audit: bool,
    ) -> EffectiveMode {
        let mut m = mode::resolve(self.policy, t, rule.map(|r| (r.set, r.rule)), state);
        if rule.is_none() && boot_audit && !state.lockdown {
            m.mode = mode::capped(m.mode, Mode::Audit);
            m.by_session = false;
        }
        m
    }

    fn enforcing<'a>(
        &self,
        subject: &Subject<'_>,
        rules: &[&'a Compiled<'p>],
        (decision, winner): (Decision, Option<&'a Compiled<'p>>),
        state: &DeviceState,
        inputs: &Inputs<'_>,
        trace_id: TraceId,
    ) -> Layer<'a, 'p> {
        let t = subject.object_type;
        let enforces = |d: &Decision, r: Option<&Compiled<'_>>| {
            self.mode_of(t, r, state, inputs.six.boot_audit && d.unhandled())
                .mode
                == Mode::Enforce
        };
        if decision.outcome().stops() && enforces(&decision, winner) {
            return Layer {
                decision,
                winner,
                kept: rules.iter().copied().collect(),
                dropped: smallvec::SmallVec::new(),
                blocks: true,
            };
        }
        let (mut kept, mut dropped) = (Rules::new(), smallvec::SmallVec::new());
        for &r in rules {
            if matches!(
                r.role,
                Role::Policy(Verdict::Deny) | Role::Attribute { deny: true }
            ) && !enforces(&decision, Some(r))
            {
                dropped.push(r.reference);
            } else {
                kept.push(r);
            }
        }
        let (decision, winner) = self.run(&kept, subject, inputs, trace_id);
        let blocks = decision.outcome().stops() && enforces(&decision, winner);
        Layer {
            decision,
            winner,
            kept,
            dropped,
            blocks,
        }
    }

    #[allow(dead_code)]
    fn matching(&self, subject: &Subject<'_>) -> Vec<&Compiled<'p>> {
        self.select_all(subject).matched.into_vec()
    }

    fn matching_with_notes(&self, subject: &Subject<'_>) -> (Vec<&Compiled<'p>>, ScopeNotes) {
        let mut notes = ScopeNotes::default();
        let matched = self
            .rules
            .iter()
            .filter(|r| self.live(r) && r.applies(subject, &mut notes))
            .collect();
        (matched, notes)
    }

    #[cfg(test)]
    fn matching_linear(&self, subject: &Subject<'_>) -> Vec<&Compiled<'p>> {
        self.matching_with_notes(subject).0
    }

    fn run<'a>(
        &self,
        matched: &[&'a Compiled<'p>],
        subject: &Subject<'_>,
        inputs: &Inputs<'_>,
        trace_id: TraceId,
    ) -> (Decision, Option<&'a Compiled<'p>>) {
        let (mut mandatory, mut exclusions, mut trust, mut attribute) =
            (Rules::new(), Rules::new(), Rules::new(), Rules::new());
        let mut policy: smallvec::SmallVec<[(&Compiled<'p>, Verdict); 16]> =
            smallvec::SmallVec::new();
        let mut annotations = RuleRefs::new();
        for &rule in matched {
            match rule.role {
                Role::Mandatory => mandatory.push(rule),
                Role::Exclusion => exclusions.push(rule),
                Role::Policy(v) => policy.push((rule, v)),
                Role::Annotation => annotations.push(rule.reference),
                Role::Trust => trust.push(rule),
                Role::Attribute { .. } => attribute.push(rule),
            }
        }

        // Stages 1 (mandatory) and 2 (exclusion), with pinned self-images between them.
        for (n, stage) in [&mandatory, &exclusions].into_iter().enumerate() {
            if n == 1 && inputs.pinned {
                let overridden = exclusions
                    .iter()
                    .chain(policy.iter().map(|(r, _)| r))
                    .chain(trust.iter())
                    .map(|r| r.reference)
                    .collect();
                return (
                    Decision::self_allow(trace_id).with_context(
                        overridden,
                        annotations,
                        Vec::new(),
                    ),
                    None,
                );
            }
            let set: Candidates = stage.iter().map(|r| r.candidate(Verdict::Deny)).collect();
            if let Some(i) = most_specific(&set) {
                let winner = stage[i];
                let overridden = mandatory
                    .iter()
                    .chain(&exclusions)
                    .chain(policy.iter().map(|(r, _)| r))
                    .chain(trust.iter())
                    .filter(|r| r.rule.id != winner.rule.id)
                    .map(|r| r.reference)
                    .collect();
                let mut decision =
                    self.decide(winner, trace_id)
                        .with_context(overridden, annotations, Vec::new());
                if n == 0 && mandatory.len() > 1 {
                    let mandatory_overridden = mandatory
                        .iter()
                        .filter(|r| r.rule.id != winner.rule.id)
                        .map(|r| r.reference)
                        .collect();
                    decision = decision.with_mandatory_overridden(mandatory_overridden);
                }
                return (decision, Some(winner));
            }
        }

        // Stage 4: precedence over the highest populated tier (tenant < system_baseline < catch_all).
        let tier = |r: &Compiled<'_>| u8::from(r.floor) + 2 * u8::from(r.catch_all);
        let top = policy.iter().map(|(r, _)| tier(r)).min();
        let deciding: smallvec::SmallVec<[(&Compiled<'p>, Verdict); 16]> = policy
            .iter()
            .filter(|(r, _)| Some(tier(r)) == top)
            .copied()
            .collect();
        let set: Candidates = deciding.iter().map(|(r, v)| r.candidate(*v)).collect();
        let Some(i) = self.resolver.pick(&set) else {
            let overridden = trust.iter().map(|r| r.reference).collect();
            return (
                inputs
                    .six
                    .decide(trace_id)
                    .with_context(overridden, annotations, Vec::new()),
                None,
            );
        };
        let (winner, verdict) = deciding[i];

        // Stage 5: post-allow attribute rules (#329).
        if verdict.allows() {
            let denies: Rules = attribute
                .iter()
                .copied()
                .filter(|r| r.role == Role::Attribute { deny: true })
                .collect();
            let set: Candidates = denies.iter().map(|r| r.candidate(Verdict::Deny)).collect();
            if let Some(j) = most_specific(&set) {
                let blocker = denies[j];
                let overridden = policy
                    .iter()
                    .map(|(r, _)| r)
                    .chain(trust.iter())
                    .chain(denies.iter())
                    .filter(|r| r.rule.id != blocker.rule.id)
                    .map(|r| r.reference)
                    .collect();
                return (
                    self.decide(blocker, trace_id).with_context(
                        overridden,
                        annotations,
                        Vec::new(),
                    ),
                    Some(blocker),
                );
            }
            annotations.extend(
                attribute
                    .iter()
                    .filter(|r| r.role == Role::Attribute { deny: false })
                    .map(|r| r.reference),
            );
        }

        let mut overridden: RuleRefs = policy
            .iter()
            .filter(|(r, _)| r.rule.id != winner.rule.id)
            .map(|(r, _)| r.reference)
            .collect();
        let grants = if verdict.allows() {
            trust
                .iter()
                .filter_map(|r| match &r.rule.action {
                    Action::TrustSource(d) => Some(TrustGrant::new(r.reference, d)),
                    _ => None,
                })
                .collect()
        } else {
            overridden.extend(trust.iter().map(|r| r.reference));
            Vec::new()
        };
        let mut d = self
            .decide(winner, trace_id)
            .with_context(overridden, annotations, grants);
        if verdict.allows() {
            if let Some(close) = winner.window_close(subject) {
                d = d.with_window_close(close);
            }
            if let Some(limit) = winner.instance_limit()
                && subject
                    .context
                    .scope
                    .instances_in_session
                    .is_none_or(|n| n >= limit)
            {
                return (
                    d.instance_limit()
                        .with_scope_notes(note(ScopeNote::InstanceLimit)),
                    Some(winner),
                );
            }
        }
        (d, Some(winner))
    }

    fn decide(&self, winner: &Compiled<'_>, trace_id: TraceId) -> Decision {
        Decision::from_rule(self.policy, winner.set, winner.rule, trace_id)
            .unwrap_or_else(|| Decision::implicit_deny(trace_id))
    }

    pub(crate) fn evaluate_in_with_matched(
        &self,
        subject: &Subject<'_>,
        state: &DeviceState,
        trace_id: TraceId,
    ) -> Option<(Decision, Vec<RuleId>)> {
        if mode::device_mode(self.policy, state) == Mode::Disabled {
            return None;
        }
        let sel = self.select_all(subject);
        let matched_ids = sel.matched.iter().map(|r| r.rule.id).collect();
        Some((
            self.decide_in(subject, &sel.matched, state, trace_id)
                .with_scope_notes(sel.notes),
            matched_ids,
        ))
    }

    pub(crate) fn rule_indices(&self) -> HashMap<RuleId, usize> {
        self.rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.rule.id, i))
            .collect()
    }

    pub(crate) fn rule_has_scopes(&self, idx: usize) -> bool {
        self.rules.get(idx).is_some_and(|r| !r.scopes.is_empty())
    }

    pub(crate) fn scope_at(&self, idx: usize, subject: &Subject<'_>) -> Option<ScopeEvaluation> {
        self.rules.get(idx).map(|r| r.scope_eval(subject))
    }

    #[cfg(test)]
    pub(crate) fn scope_of(&self, rule: RuleId, subject: &Subject<'_>) -> Option<ScopeEvaluation> {
        self.rules
            .iter()
            .find(|r| r.rule.id == rule)
            .map(|r| r.scope_eval(subject))
    }

    #[cfg(test)]
    pub(crate) fn matching_ids(&self, subject: &Subject<'_>) -> Vec<RuleId> {
        self.matching(subject).iter().map(|r| r.rule.id).collect()
    }
}

fn note(n: ScopeNote) -> ScopeNotes {
    let mut notes = ScopeNotes::default();
    notes.insert(n);
    notes
}

#[cfg(test)]
mod tests;
