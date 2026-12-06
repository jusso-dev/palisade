//! The decision trace, explanations and policy simulation (#41).
//!
//! Every decision can be explained. This module has three parts:
//!
//! - **Trace** ([`Tracer`], [`Trace`]): a structured, bounded record of one
//!   evaluation. It lists the stages that ran, the rules that matched and
//!   the part each played, the rules that nearly matched and the criteria
//!   that failed them, the rules that would have matched but are disabled,
//!   the facts that were missing and what that did to the decision, the
//!   warnings, the effective mode with each step of its resolution, and the
//!   decision itself. Its JSON form is versioned
//!   ([`TRACE_SCHEMA_VERSION`]) and snapshot-tested.
//! - **Explain** ([`explain`]): turns a trace into paragraphs and a table
//!   for people, rendered as plain text, Markdown or one short sentence,
//!   with localisable message templates.
//! - **Simulate** ([`simulate`], [`readiness`], [`policy_test`],
//!   [`effective`]): runs a policy, or a proposed change to it, over
//!   recorded facts and reports what would change, how ready devices are
//!   for enforce mode, whether policy-as-code tests pass, and what a device
//!   enforces.
//!
//! # The trace is the evaluator's
//!
//! [`Tracer::trace`] calls [`Evaluator::evaluate_in`], and the trace
//! embeds that decision unchanged. The set of rules that matched is taken
//! from the evaluator too. The trace then explains each rule by evaluating
//! its criteria one by one, with the same compiled criteria and the same
//! three-valued logic, without stopping early. It never decides anything
//! itself. Tests check over random policies, facts and device states that
//! the trace and the evaluator agree.
//!
//! # Levels
//!
//! | Level | Contents |
//! |---|---|
//! | `minimal` | The decision, the deciding rule and the effective mode. Built from the decision alone, with no further evaluation. |
//! | `standard` | Adds the stages, every rule that matched, the deciding rule's criteria, disabled rules that would have matched, rules whose scope excluded the subject, unknown facts, warnings, mode resolution steps, provenance, and a draft rule that would allow a blocked object. |
//! | `full` | Adds near misses, with the failing criteria and the observed and expected values, and every fact the evaluation read. |
//!
//! [`LevelPolicy`] chooses the level the agent records: `minimal` for an
//! object that runs, `standard` for a block or a would-block, and `full`
//! with a per-device debug flag or during a time-boxed diagnostic session.
//! The simulator always records `full`.
//!
//! # Bounds
//!
//! A trace never grows with the size of the policy. Each list has a limit
//! ([`limits`]), and what was left out is counted in [`Trace::omitted`]
//! and in each entry's `*_omitted` field. Every value is cut to
//! [`privacy::MAX_VALUE_CHARS`] characters, and at most
//! [`privacy::MAX_VALUES`] values of one fact are written. The JSON of a
//! trace is at most [`limits::MAX_TRACE_BYTES`]; a test builds the largest
//! trace the limits allow and checks it.
//!
//! # Privacy
//!
//! Facts are written as [`Privacy`] allows, when the trace is built: see
//! [`privacy`]. The defaults write object facts and paths, withhold the
//! user, device and session, and redact nothing.

pub mod effective;
mod explain;
pub mod fidelity;
pub mod groups;
mod modes;
pub mod policy_test;
pub mod privacy;
pub mod readiness;
mod record;
pub mod script_readiness;
pub mod simulate;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;

use crate::decision::{Decision, RuleRef, TraceId};
use crate::evaluate::{BuildError, Evaluator, Subject};
use crate::mode::DeviceState;
use crate::model::{
    ActionKind, Field, Mode, ObjectType, Operator, Policy, PolicyId, PrecedenceModel, RuleId,
    UnknownAs,
};
use crate::ops::signer::Selector;
use crate::ops::{Note, Tri};
use crate::validate::ValidatedPolicy;

pub use explain::{
    Catalog, ExplainDoc, Message, TableRow, Verbosity, explain, render_markdown, render_text,
    render_tray,
};
pub use modes::{ModeStep, ModeStepKind, mode_source};
pub use privacy::{Observed, Privacy, Redactor};
pub use record::{RuleStage, TriState};

use privacy::clip;
use record::{RuleResult, TracedRule};

/// The version of the trace JSON. The major version changes when a field
/// is removed or changes meaning; the minor version when one is added.
///
/// 1.1.0 added the hierarchy steps of [`Trace::inheritance`] (each step's
/// `via`, `outcome` and `template_for`) and `omitted.inheritance`.
pub const TRACE_SCHEMA_VERSION: &str = "1.1.0";

/// The limits that bound a trace.
pub mod limits {
    /// The most matched rules listed.
    pub const MAX_MATCHED: usize = 64;
    /// The most near misses listed (#41: "capped at 10").
    pub const MAX_NEAR_MISSES: usize = 10;
    /// The most failing criteria listed per near miss.
    pub const MAX_FAILING: usize = 8;
    /// The most disabled rules that would have matched, listed.
    pub const MAX_INACTIVE: usize = 16;
    /// The most scope rejections listed.
    pub const MAX_SCOPE_REJECTIONS: usize = 16;
    /// The most steps of the deciding rule's provenance: the hierarchy
    /// nodes it came from (#37) and the policy, rule set and rule. A
    /// hierarchy is at most 8 groups deep, so 32 steps hold every layer
    /// and its template.
    pub const MAX_INHERITANCE: usize = 32;
    /// The most rules named by one unknown fact or one warning.
    pub const MAX_RULES_PER_ENTRY: usize = 10;
    /// The most entries of each list of the decision, in the trace's JSON.
    pub const MAX_DECISION_LIST: usize = 10;
    /// The most bytes of a trace's JSON (compact form), for the largest
    /// trace the other limits allow.
    pub const MAX_TRACE_BYTES: usize = 1024 * 1024;
}

use limits::{
    MAX_FAILING, MAX_INACTIVE, MAX_INHERITANCE, MAX_MATCHED, MAX_NEAR_MISSES, MAX_RULES_PER_ENTRY,
};

/// How much a trace records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceLevel {
    /// The decision, the deciding rule and the effective mode.
    Minimal,
    /// Adds what matched and why, unknown facts and warnings.
    Standard,
    /// Adds near misses and the facts used.
    Full,
}

/// The default length of a diagnostic session, in seconds (30 minutes).
pub const DIAGNOSTIC_SESSION_SECS: u64 = 30 * 60;

/// How an agent chooses the trace level of each decision (#41).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LevelPolicy {
    /// The device's debug flag: every decision is traced at `full`.
    pub debug_full: bool,
    /// The end of a diagnostic session, on the agent's monotonic clock in
    /// seconds. Until then, every decision is traced at `full`.
    pub diagnostic_until: Option<u64>,
}

impl LevelPolicy {
    /// A diagnostic session from `now_monotonic` for `secs` seconds
    /// ([`DIAGNOSTIC_SESSION_SECS`] by default).
    #[must_use]
    pub const fn with_diagnostic_session(mut self, now_monotonic: u64, secs: u64) -> Self {
        self.diagnostic_until = Some(now_monotonic.saturating_add(secs));
        self
    }

    /// The level for a decision made at `now_monotonic`: `full` with the
    /// debug flag or in a diagnostic session; otherwise `standard` for a
    /// block or a would-block, and `minimal` for anything else. A device
    /// that is disabled has no decision and gets `minimal`.
    #[must_use]
    pub fn level_for(&self, decision: Option<&Decision>, now_monotonic: u64) -> TraceLevel {
        if self.debug_full || self.diagnostic_until.is_some_and(|end| now_monotonic < end) {
            return TraceLevel::Full;
        }
        match decision {
            Some(d) if d.outcome().stops() || d.would_have_been().stops() => TraceLevel::Standard,
            _ => TraceLevel::Minimal,
        }
    }
}

/// What a trace is built with.
#[derive(Clone, Debug)]
pub struct TraceOptions {
    /// How much to record.
    pub level: TraceLevel,
    /// What may be said about the facts.
    pub privacy: Privacy,
    /// The decision-relevant hash of the policy bundle the decision was
    /// made under, if the caller has one (#43).
    pub bundle_hash: Option<String>,
}

impl TraceOptions {
    /// `level`, with the default privacy settings and no bundle hash.
    #[must_use]
    pub const fn at(level: TraceLevel) -> Self {
        Self {
            level,
            privacy: Privacy::DEFAULT,
            bundle_hash: None,
        }
    }
}

/// A check the agent relaxed when it verified a signature (#50, #256),
/// because a certificate option of the policy allowed it. The trace warns
/// about every one, so an allow that rests on a relaxed signature is
/// visible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
pub struct SignatureRelaxation {
    /// The index of the signature in [`ObjectFacts::signers`](crate::facts::ObjectFacts::signers).
    pub signature: usize,
    /// The relaxation used.
    pub flag: RelaxationFlag,
    /// The failure it suppressed.
    pub suppressed: palisade_core::VerificationError,
}

/// A certificate option that relaxes one signature check (#256).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelaxationFlag {
    /// An expired certificate was accepted.
    IgnoreExpiry,
    /// A certificate whose revocation could not be checked was accepted.
    IgnoreRevocationUnknown,
    /// A certificate with the wrong key usage was accepted.
    IgnoreInvalidUsage,
    /// A complete chain to an untrusted root was accepted.
    AllowUntrustedRoot,
}

/// What the agent knows about the object besides its facts, for the trace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectExtras {
    /// The signature checks that were relaxed.
    pub signature_relaxations: Vec<SignatureRelaxation>,
    /// Active non-rule relaxations (OTP sessions, maintenance windows,
    /// exclusions, grants) that would have applied to this object, so a
    /// stage-1 mandatory blocklist deny records them in
    /// [`Trace::suppressed_relaxations`] (#125).
    pub active_relaxations: Vec<crate::exceptions::SuppressedRelaxation>,
}

/// A source of monotonic nanoseconds, for stage timing. Evaluation reads no
/// clock; a caller that wants timing passes one to [`Tracer::trace_timed`].
pub trait NanoClock {
    /// The current reading, in nanoseconds since an arbitrary origin.
    fn now_ns(&self) -> u64;
}

/// One evaluation, explained. Build one with [`Tracer::trace`].
///
/// Every field is always present, in declaration order: lists are empty
/// and absent values `null` when the level does not record them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Trace {
    /// [`TRACE_SCHEMA_VERSION`].
    pub trace_schema_version: &'static str,
    /// The trace ID, the same as the decision's.
    pub trace_id: TraceId,
    /// The level recorded.
    pub level: TraceLevel,
    /// The policy.
    pub policy_id: PolicyId,
    /// The policy's revision.
    pub policy_revision: u64,
    /// The bundle hash, if the caller supplied one (#43).
    pub bundle_hash: Option<String>,
    /// The object's type.
    pub object_type: ObjectType,
    /// The effective mode of the decision: `disabled` when the device is
    /// disabled and nothing was decided.
    pub effective_mode: Mode,
    /// How the effective mode was resolved, step by step (#36). Standard
    /// and full.
    pub mode_resolution: Vec<ModeStep>,
    /// The policy's precedence model (#35).
    pub precedence_model: PrecedenceModel,
    /// The pipeline stages, in order. Standard and full.
    pub stages: Vec<StageTrace>,
    /// The deciding rule, or `null` for the implicit deny or a disabled
    /// device. Its criteria are listed at standard and full.
    pub decisive: Option<DecisiveRule>,
    /// Every rule that matched, by rule ID. Standard and full.
    pub matched: Vec<MatchedRule>,
    /// Rules whose identity anchor matched but another criterion did not,
    /// most nearly matching first. Full.
    pub near_misses: Vec<NearMiss>,
    /// Disabled rules that would have matched. Standard and full.
    pub inactive_matches: Vec<InactiveMatch>,
    /// Rules whose tree matched but whose scope excluded the subject.
    /// Standard and full: every enabled rule whose tree matched but whose
    /// scopes (#38) took it out, by rule ID. Such a rule behaves as
    /// absent, so it is in no other list.
    pub scope_rejections: Vec<ScopeRejection>,
    /// Facts the evaluation needed but did not have, and what that did to
    /// the decision. Standard and full.
    pub unknown_facts: Vec<UnknownFact>,
    /// Every fact the evaluated criteria read, by field. Full.
    pub facts_used: Vec<Observed>,
    /// Warnings, by code. Standard and full.
    pub warnings: Vec<Warning>,
    /// Where the deciding rule comes from, outermost first (#37). Standard
    /// and full.
    pub inheritance: Vec<InheritanceStep>,
    /// The smallest allow rule that would match a blocked object, as a
    /// draft for approvals and recommendations (#5, #11). Standard and
    /// full, for a block or a would-block only. The trace never creates a
    /// rule.
    pub allow_suggestion: Option<RuleDraft>,
    /// Every allow, ignore, exception, window, or override relaxation that
    /// *would* have applied to this object but was suppressed by a stage-1
    /// mandatory blocklist deny (#125). Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed_relaxations: Vec<crate::exceptions::SuppressedRelaxation>,
    /// What the limits left out.
    pub omitted: Omitted,
    /// The decision, exactly as the evaluator made it, or `null` for a
    /// disabled device. Its JSON is the decision's stable form (#34), in
    /// the same field order, with
    /// `overridden`, `annotations` and `directives.trust_sources` cut to
    /// [`limits::MAX_DECISION_LIST`] entries and the number left out added
    /// as `overridden_omitted`, `annotations_omitted` and
    /// `trust_sources_omitted`, so a decision over many rules cannot make
    /// the trace unbounded. The Rust value is never cut.
    #[serde(serialize_with = "bounded_decision")]
    pub decision: Option<Decision>,
}

/// What the limits left out of a trace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Omitted {
    /// Matched rules past [`limits::MAX_MATCHED`].
    pub matched: u32,
    /// Near misses past [`limits::MAX_NEAR_MISSES`].
    pub near_misses: u32,
    /// Inactive matches past [`limits::MAX_INACTIVE`].
    pub inactive_matches: u32,
    /// Scope rejections past [`limits::MAX_INACTIVE`].
    pub scope_rejections: u32,
    /// Provenance steps past [`limits::MAX_INHERITANCE`]. Written only
    /// when some were left out.
    #[serde(skip_serializing_if = "is_zero")]
    pub inheritance: u32,
}

/// serde's `skip_serializing_if` passes a reference.
const fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A pipeline stage (#35).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageName {
    /// 1: mandatory denies.
    MandatoryDeny,
    /// 2: exclusions.
    Exclusion,
    /// 3: override sessions, which lower the mode of stages 4 and 6.
    SessionOverride,
    /// 4: the precedence model.
    Policy,
    /// 5: post-allow attribute rules (#33, #329).
    Attribute,
    /// 6: the unknown-application policy (#39), whose default is the
    /// implicit deny.
    Unknown,
}

/// What a stage did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    /// It decided.
    Decided,
    /// It ran and passed to the next stage.
    Passed,
    /// It did not run.
    Skipped,
}

/// One stage of one evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct StageTrace {
    /// The stage.
    pub name: StageName,
    /// What it did.
    pub outcome: StageOutcome,
    /// How many matching rules took part in it.
    pub candidates: u32,
    /// The time the trace's recording pass spent evaluating the stage's
    /// rules, if a clock was given ([`Tracer::trace_timed`]). The recording
    /// pass evaluates every criterion without stopping early, so this is an
    /// upper bound on the evaluator's own time. `null` without a clock.
    pub duration_ns: Option<u64>,
}

/// The deciding rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DecisiveRule {
    /// The rule.
    pub rule: RuleRef,
    /// Its name.
    pub name: String,
    /// The stage it decided in.
    pub stage: RuleStage,
    /// Its action.
    pub action: ActionKind,
    /// Its specificity tier, 1 (hash) to 7 (#35).
    pub specificity_tier: u8,
    /// Its criteria and their results. Standard and full.
    pub criteria: Vec<CriterionTrace>,
}

/// The part a matching rule played.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchRole {
    /// It decided.
    Decided,
    /// It lost to the deciding rule, or was set aside by a mode (#35, #36).
    Overridden,
    /// An `audit` rule: an annotation.
    Annotation,
    /// A `trust_source` rule whose grant the object carries.
    Granted,
}

/// A rule that matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MatchedRule {
    /// The rule.
    pub rule: RuleRef,
    /// Its name.
    pub name: String,
    /// Its stage.
    pub stage: RuleStage,
    /// Its action.
    pub action: ActionKind,
    /// Its specificity tier, 1 to 7.
    pub specificity_tier: u8,
    /// In tier 6, the depth of its directory.
    pub specificity_depth: u16,
    /// Its `order`, if any.
    pub order: Option<u32>,
    /// Its `priority`, if any.
    pub priority: Option<i32>,
    /// The part it played.
    pub role: MatchRole,
    /// It applied because its tree was unknown and it is a deny with
    /// `unknown_as: match`.
    pub via_unknown: bool,
}

/// One criterion of a rule, and its result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CriterionTrace {
    /// Where it is, as a JSON Pointer relative to the rule.
    pub pointer: String,
    /// The field.
    pub field: Field,
    /// The operator.
    pub operator: Operator,
    /// It is under an odd number of `not` nodes.
    pub under_not: bool,
    /// The result the tree used.
    pub result: TriState,
    /// The result the rule needed from it: `match`, or `no_match` under
    /// `not`.
    pub needed: TriState,
    /// The criterion's own result, which differs from `result` only when
    /// a deny reads an unparseable version as matching, or an unknown
    /// `safety_critical` criterion of a mandatory deny fails closed.
    pub raw_result: TriState,
    /// What the evaluation noticed (`fact_missing`, `path_acl_unsafe` and
    /// so on).
    pub notes: Vec<&'static str>,
    /// The rule's values, redacted and cut like observed values.
    pub expected: Vec<String>,
    /// Some expected values were cut or left out.
    pub expected_truncated: bool,
    /// Whether its result is part of why the tree has its result. A
    /// criterion in a branch that the tree's logic absorbed (an `all` that
    /// another child already failed, an `any` that another child already
    /// matched) does not count.
    pub contributing: bool,
    /// The object's fact, as privacy allows. Full only.
    pub observed: Option<Observed>,
}

/// A rule whose identity anchor matched, but which did not apply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NearMiss {
    /// The rule.
    pub rule: RuleRef,
    /// Its name.
    pub name: String,
    /// Its stage.
    pub stage: RuleStage,
    /// Its action.
    pub action: ActionKind,
    /// Its tree's result.
    pub tree: TriState,
    /// How many of its criteria pulled it towards matching.
    pub matched_criteria: u32,
    /// How many criteria it has.
    pub total_criteria: u32,
    /// The criteria that kept it from matching, in document order.
    pub failing: Vec<CriterionTrace>,
    /// Failing criteria past [`limits::MAX_FAILING`].
    pub failing_omitted: u32,
}

/// Why a rule that would have matched did not take part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InactiveReason {
    /// The rule is disabled.
    Disabled,
    /// `activates_at` has not been reached at the evaluator's clock (#40).
    NotYetActive,
    /// `expires_at` has passed at the evaluator's clock (#40).
    Expired,
}

/// A rule that would have matched but is inactive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InactiveMatch {
    /// The rule.
    pub rule: RuleRef,
    /// Its name.
    pub name: String,
    /// Its action.
    pub action: ActionKind,
    /// Why it is inactive.
    pub reason: InactiveReason,
}

/// A rule whose tree matched but whose scope excluded the subject (#38).
///
/// A rule outside its schedule is one of these, with dimension `schedule`,
/// not an [`InactiveMatch`]. #41 lists "out-of-schedule" among the inactive
/// reasons, but a schedule is part of a rule's scope, next to who and
/// where (#38), and is judged with it: a scope's dimensions combine with
/// `combine` and `negate` and are three-valued, so an untrusted or
/// unknown time narrows an allow and widens a deny like any other unknown
/// scope fact. The activity window (`activates_at`, `expires_at`, #40) is a
/// property of the rule itself, and the clock rules for it are different
/// (the floor and the anchor). Listing one rule in both places would count
/// it twice, so a schedule stays a scope dimension, and the explanation
/// says "outside its schedule".
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScopeRejection {
    /// The rule.
    pub rule: RuleRef,
    /// Its name.
    pub name: String,
    /// Where the scope that excluded it is: `policy`, `rule_set` or `rule`.
    pub level: &'static str,
    /// The dimension that excluded it, if one did alone.
    pub dimension: Option<&'static str>,
}

/// What an unknown fact did to one rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownEffect {
    /// A rule that would let the object run, trust it or exclude it did not
    /// apply (it fails closed).
    AllowNotApplied,
    /// A deny did not apply (`unknown_as: no_match`, the default).
    DenyNotApplied,
    /// A deny applied (`unknown_as: match`: it fails closed).
    DenyAppliedFailClosed,
    /// An `audit` rule did not annotate.
    AnnotationNotApplied,
}

/// A fact some rule needed, and did not have or could not trust.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnknownFact {
    /// The field.
    pub field: Field,
    /// Why it was unknown.
    pub notes: Vec<&'static str>,
    /// What it did, over every rule whose result it left unknown.
    pub effects: Vec<UnknownEffect>,
    /// Those rules, by rule ID.
    pub rules: Vec<RuleRef>,
    /// Rules past [`limits::MAX_RULES_PER_ENTRY`].
    pub rules_omitted: u32,
}

/// A warning code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    /// A path test in a rule that lets an object run matched a path users
    /// may be able to write, so it did not count.
    PathAclUnsafe,
    /// The path has a short (8.3) name the agent could not expand.
    ShortNameUnresolved,
    /// The path is on a volume whose case folding is not known, so a path
    /// test could not be decided by its folded key (#399).
    FoldUnknown,
    /// Group membership used by a scope is stale (#38).
    ScopeStale,
    /// A condition ran out of time (#33).
    ConditionTimeout,
    /// A criterion read context the user controls (#33).
    UserControlledContext,
    /// The clock is not trusted (ADR 0012, #38).
    ClockUntrusted,
    /// A signature was accepted only because a certificate option relaxed
    /// a check (#256).
    SignatureRelaxed,
}

/// A warning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Warning {
    /// The code.
    pub code: WarningCode,
    /// The rules it concerns, by rule ID.
    pub rules: Vec<RuleRef>,
    /// Rules past [`limits::MAX_RULES_PER_ENTRY`].
    pub rules_omitted: u32,
    /// Details, such as the relaxed checks.
    pub details: Vec<String>,
}

/// One level of where a rule comes from.
///
/// With group provenance ([`groups::GroupProvenance`]), the steps of the
/// hierarchy nodes go first, outermost node first: `node` is the node's
/// kind, and `via`, `outcome` and `template_for` say how it took part.
/// The policy, rule set and rule steps follow, without those fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InheritanceStep {
    /// `global`, `tenant`, `group`, `dynamic_group`, `template` or `device`
    /// for a hierarchy node (#37), then `policy`, `rule_set` or `rule`.
    pub node: &'static str,
    /// Its ID.
    pub id: String,
    /// Its name, redacted and cut as the privacy settings say.
    pub name: String,
    /// For a hierarchy node: how it contributed the rule set, such as
    /// `policy <id> (slot 0)` or `library <id> v3`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// For a hierarchy node: `contributed`, `suppressed` (it disabled the
    /// rule with `suppress_inherited`) or `suppression_overridden` (it
    /// tried, but it or a nearer layer contributes the rule set too).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<&'static str>,
    /// For a template's layer: the node that links to the template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_for: Option<String>,
}

impl InheritanceStep {
    /// A step of the policy document itself: `policy`, `rule_set` or
    /// `rule`, with its name redacted and cut as `privacy` says.
    #[must_use]
    pub fn document(node: &'static str, id: String, name: &str, privacy: &Privacy) -> Self {
        Self {
            node,
            id,
            name: privacy.text(name).0,
            via: None,
            outcome: None,
            template_for: None,
        }
    }
}

/// How firmly a [`RuleDraft`] identifies the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftIdentity {
    /// A file hash.
    Hash,
    /// A publisher with a product name and a file version.
    PublisherProductVersion,
    /// A publisher with a product name.
    PublisherProduct,
    /// A publisher alone.
    Publisher,
    /// A full path users cannot write.
    Path,
}

/// A draft allow rule. Never applied by the engine: the approval and
/// recommendation flows (#5, #11) decide what to do with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleDraft {
    /// `allow`.
    pub action: ActionKind,
    /// The object's type.
    pub object_types: Vec<ObjectType>,
    /// The identity used.
    pub identity: DraftIdentity,
    /// The match tree, as a policy document writes it.
    pub r#match: crate::model::Match,
    /// Why the draft may not be enough: `mandatory_deny_matched` (nothing
    /// overrides it) and `deny_rule_matched` (under `deny_wins` the deny
    /// always wins; under the other models it may).
    pub caveats: Vec<&'static str>,
}

/// Precomputed per-rule index so [`Tracer::trace`] skips rules that
/// mathematically cannot match, produce unknowns, emit warnings, or be near
/// misses for a given subject, while staying bit-for-bit identical to a full
/// linear scan.
#[derive(Debug)]
struct TraceIndex {
    /// O(1) index into `Evaluator::rules` for each `TracedRule`.
    eval_idx: Vec<Option<usize>>,
    /// Rules grouped by `RuleStage` for `trace_timed`.
    by_stage: [Vec<usize>; 6],
    /// Rules that are disabled or carry an activity window.
    inactive_or_timed: Vec<usize>,
    /// Enabled rules that carry at least one scope.
    scoped: Vec<usize>,
    /// Rules with a user-controlled context leaf.
    user_controlled: Vec<usize>,
    /// Active unscoped rules whose unknown/warning behavior cannot be ruled out
    /// by the fast cleanliness bitmask alone.
    always_eval: Vec<usize>,
    /// Active unscoped simple rules grouped by which clean-fact bit rules out
    /// any `Unknown` result or warning on them:
    /// 0 = valid sha256, 1 = clean signer publisher, 2 = meta.product_name present,
    /// 3 = clean path present (non-unresolved, non-fold-unknown, ASCII, with dir if needed).
    /// Note: `!path.acl_proven()` only emits `PathAclUnsafe` on rules whose path
    /// actually matches, which are indexed in `path_full_idx` / `path_dir_idx`.
    clean_buckets: [Vec<usize>; 4],
    /// Indexed `PathFull` and `PathDirectory` rules (for both near-misses AND
    /// `PathAclUnsafe` when `!path.acl_proven()`).
    path_full_idx: HashMap<String, Vec<usize>>,
    path_dir_idx: HashMap<String, Vec<usize>>,
    /// Precomputed `facts_used` for always-active unscoped rules, per `ObjectType`.
    static_used_by_type: BTreeMap<ObjectType, BTreeSet<(Field, Selector)>>,
    /// Multi-leaf rules whose near-miss eligibility is indexed by positive
    /// identity leaves (or unindexed fallback).
    nm_sha256: HashMap<String, Vec<usize>>,
    nm_publisher: HashMap<String, Vec<usize>>,
    nm_meta_product: HashMap<String, Vec<usize>>,
    nm_unindexed: Vec<usize>,
}

const STAGE_ORDER: [RuleStage; 6] = [
    RuleStage::MandatoryDeny,
    RuleStage::Exclusion,
    RuleStage::Policy,
    RuleStage::Annotation,
    RuleStage::TrustSource,
    RuleStage::Attribute,
];

const fn stage_slot(stage: RuleStage) -> usize {
    match stage {
        RuleStage::MandatoryDeny => 0,
        RuleStage::Exclusion => 1,
        RuleStage::Policy => 2,
        RuleStage::Annotation => 3,
        RuleStage::TrustSource => 4,
        RuleStage::Attribute => 5,
    }
}

/// Returns which cleanliness bit (0..4) guarantees a leaf never evaluates to
/// `Tri::Unknown` (except `PathAclUnsafe` on an actual path hit, which is
/// covered by `path_full_idx`/`path_dir_idx`) and never emits any trace warning.
fn simple_leaf_bucket(leaf: &record::Leaf<'_>) -> Option<usize> {
    if leaf.negated {
        return None;
    }
    let c = leaf.criterion;
    if c.set.is_some() || c.safety_critical || crate::context::probe::is_user_controlled(c) {
        return None;
    }
    match (c.field, c.operator) {
        (Field::HashSha256, Operator::Equals) => Some(0),
        (Field::SignerPublisher, Operator::Equals) if c.signer.is_none() => Some(1),
        (Field::MetaProductName, Operator::Equals) => Some(2),
        (Field::PathFull | Field::PathDirectory, Operator::Equals | Operator::StartsWith)
            if c.match_ads != Some(true)
                && c.values.iter().all(|v| !v.contains('%') && v.is_ascii()) =>
        {
            Some(3)
        }
        _ => None,
    }
}

fn subject_clean_flags(subject: &Subject<'_>) -> [bool; 4] {
    let sha256_ok = subject
        .facts
        .get(Field::HashSha256)
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    let signer_pub_ok = subject.facts.signers.as_deref().is_some_and(|signers| {
        signers
            .iter()
            .all(|s| !s.status.is_trusted() || s.publisher.is_some())
    });
    let meta_product_ok = subject.facts.get(Field::MetaProductName).is_some();
    let path_ok = subject.facts.path.as_ref().is_some_and(|p| {
        !p.short_name_unresolved
            && !p.fold_unknown
            && p.alias.is_none()
            && p.path.is_resolved()
            && p.path.file_name().is_some()
            && p.path.as_str().is_ascii()
            && p.path.stream().is_none()
    });
    [sha256_ok, signer_pub_ok, meta_product_ok, path_ok]
}

fn index_path_leaf(map: &mut HashMap<String, Vec<usize>>, c: &crate::model::Criterion, i: usize) {
    for v in &c.values {
        let folded = crate::ops::fold_path(v, false);
        let key = folded.trim_end_matches('\\').to_owned();
        map.entry(key).or_default().push(i);
    }
}

impl TraceIndex {
    fn build(
        evaluator: &Evaluator<'_>,
        rules: &[TracedRule<'_>],
        case_defaults: &BTreeMap<crate::model::CaseSensitivityFamily, bool>,
    ) -> Self {
        let eval_map = evaluator.rule_indices();
        let mut eval_idx = Vec::with_capacity(rules.len());
        let mut by_stage: [Vec<usize>; 6] = Default::default();
        let mut inactive_or_timed = Vec::new();
        let mut scoped = Vec::new();
        let mut user_controlled = Vec::new();
        let mut always_eval = Vec::new();
        let mut clean_buckets: [Vec<usize>; 4] = Default::default();
        let mut path_full_idx: HashMap<String, Vec<usize>> = HashMap::new();
        let mut path_dir_idx: HashMap<String, Vec<usize>> = HashMap::new();
        let mut static_used_by_type: BTreeMap<ObjectType, BTreeSet<(Field, Selector)>> =
            BTreeMap::new();
        let mut nm_sha256: HashMap<String, Vec<usize>> = HashMap::new();
        let mut nm_publisher: HashMap<String, Vec<usize>> = HashMap::new();
        let mut nm_meta_product: HashMap<String, Vec<usize>> = HashMap::new();
        let mut nm_unindexed = Vec::new();

        for (i, r) in rules.iter().enumerate() {
            let eidx = eval_map.get(&r.rule.id).copied();
            eval_idx.push(eidx);
            by_stage[stage_slot(r.stage)].push(i);

            let has_scope = eidx.is_some_and(|idx| evaluator.rule_has_scopes(idx));
            let timed_or_off =
                !r.rule.enabled || r.rule.activates_at.is_some() || r.rule.expires_at.is_some();
            if timed_or_off {
                inactive_or_timed.push(i);
            }
            if has_scope {
                scoped.push(i);
            }
            if r.leaves
                .iter()
                .any(|l| crate::context::probe::is_user_controlled(l.criterion))
            {
                user_controlled.push(i);
            }

            // Precompute static `facts_used` for always-active unscoped rules.
            if !timed_or_off && !has_scope {
                let types: &[ObjectType] = if r.rule.object_types.is_empty() {
                    &ObjectType::ALL
                } else {
                    &r.rule.object_types
                };
                for &ot in types {
                    let entry = static_used_by_type.entry(ot).or_default();
                    for leaf in &r.leaves {
                        entry.insert((leaf.criterion.field, Selector::of(leaf.criterion)));
                    }
                }
            }

            // Classify unknown/warning eligibility for active unscoped rules.
            if !timed_or_off && !has_scope {
                let mut mask = 0u8;
                let mut simple = !r.leaves.is_empty();
                for leaf in &r.leaves {
                    if let Some(b) = simple_leaf_bucket(leaf) {
                        mask |= 1u8 << b;
                    } else {
                        simple = false;
                        break;
                    }
                }
                if simple {
                    for (b, bucket) in clean_buckets.iter_mut().enumerate() {
                        if mask & (1u8 << b) != 0 {
                            bucket.push(i);
                        }
                    }
                    // Index simple path leaves so `!path.acl_proven()` only
                    // evaluates path rules whose prefix actually matches.
                    for leaf in &r.leaves {
                        match leaf.criterion.field {
                            Field::PathFull => {
                                index_path_leaf(&mut path_full_idx, leaf.criterion, i)
                            }
                            Field::PathDirectory => {
                                index_path_leaf(&mut path_dir_idx, leaf.criterion, i);
                            }
                            _ => {}
                        }
                    }
                } else {
                    always_eval.push(i);
                }
            } else if !has_scope && r.rule.enabled {
                always_eval.push(i);
            }

            // Near-miss index: a rule with <= 1 positive non-negated leaf cannot
            // be a near miss when it did not match (its tree equals that leaf).
            let has_pos_id = r.leaves.iter().any(|l| {
                !l.negated
                    && l.criterion.operator.is_positive()
                    && l.criterion.field.strength().is_some()
            });
            if has_pos_id {
                let single_positive_leaf = r.leaves.len() == 1
                    && !r.leaves[0].negated
                    && r.stage != RuleStage::MandatoryDeny;
                if !single_positive_leaf {
                    let mut all_indexed = true;
                    let mut indexed_any = false;
                    for leaf in &r.leaves {
                        if leaf.negated
                            || !leaf.criterion.operator.is_positive()
                            || leaf.criterion.field.strength().is_none()
                        {
                            continue;
                        }
                        let c = leaf.criterion;
                        if c.set.is_some() {
                            all_indexed = false;
                            break;
                        }
                        let cs = crate::ops::effective_case_sensitive(c, case_defaults);
                        match (c.field, c.operator) {
                            (Field::HashSha256, Operator::Equals) => {
                                indexed_any = true;
                                for v in &c.values {
                                    nm_sha256.entry(v.to_ascii_lowercase()).or_default().push(i);
                                }
                            }
                            (Field::SignerPublisher, Operator::Equals)
                                if c.signer.is_none() && !cs =>
                            {
                                indexed_any = true;
                                for v in &c.values {
                                    nm_publisher
                                        .entry(crate::ops::fold(v, false))
                                        .or_default()
                                        .push(i);
                                }
                            }
                            (Field::MetaProductName, Operator::Equals) if !cs => {
                                indexed_any = true;
                                for v in &c.values {
                                    nm_meta_product
                                        .entry(crate::ops::fold(v, false))
                                        .or_default()
                                        .push(i);
                                }
                            }
                            (Field::PathFull, Operator::Equals | Operator::StartsWith)
                                if c.match_ads != Some(true)
                                    && c.values
                                        .iter()
                                        .all(|v| !v.contains('%') && v.is_ascii()) =>
                            {
                                indexed_any = true;
                                index_path_leaf(&mut path_full_idx, c, i);
                            }
                            (Field::PathDirectory, Operator::Equals | Operator::StartsWith)
                                if c.match_ads != Some(true)
                                    && c.values
                                        .iter()
                                        .all(|v| !v.contains('%') && v.is_ascii()) =>
                            {
                                indexed_any = true;
                                index_path_leaf(&mut path_dir_idx, c, i);
                            }
                            _ => {
                                all_indexed = false;
                                break;
                            }
                        }
                    }
                    if !all_indexed || !indexed_any {
                        nm_unindexed.push(i);
                    }
                }
            }
        }

        // Deduplicate index buckets so a rule isn't inserted twice.
        for map in [
            &mut path_full_idx,
            &mut path_dir_idx,
            &mut nm_sha256,
            &mut nm_publisher,
            &mut nm_meta_product,
        ] {
            for v in map.values_mut() {
                v.sort_unstable();
                v.dedup();
            }
        }

        Self {
            eval_idx,
            by_stage,
            inactive_or_timed,
            scoped,
            user_controlled,
            always_eval,
            clean_buckets,
            path_full_idx,
            path_dir_idx,
            static_used_by_type,
            nm_sha256,
            nm_publisher,
            nm_meta_product,
            nm_unindexed,
        }
    }

    fn probe_paths(&self, subject: &Subject<'_>, out: &mut Vec<usize>) {
        let Some(pf) = subject.facts.path.as_ref() else {
            return;
        };
        let mut probe_one = |p: &palisade_core::path::NormalizedPath| {
            if !self.path_full_idx.is_empty() {
                crate::ops::scratch::with_path_folded(p.as_str(), false, |folded| {
                    for prefix in crate::ops::anchor::probe_prefixes(folded) {
                        if let Some(list) = self.path_full_idx.get(prefix) {
                            out.extend_from_slice(list);
                        }
                    }
                });
            }
            if !self.path_dir_idx.is_empty()
                && let Some(dir) = p.directory()
            {
                crate::ops::scratch::with_path_folded(dir, false, |folded| {
                    for prefix in crate::ops::anchor::probe_prefixes(folded) {
                        if let Some(list) = self.path_dir_idx.get(prefix) {
                            out.extend_from_slice(list);
                        }
                    }
                });
            }
        };
        probe_one(&pf.path);
        if let Some(alias) = pf.alias.as_ref() {
            probe_one(alias);
        }
    }

    fn probe_near_misses(&self, subject: &Subject<'_>, out: &mut Vec<usize>) {
        out.extend_from_slice(&self.nm_unindexed);
        if !self.nm_sha256.is_empty()
            && let Some(h) = subject.facts.get(Field::HashSha256)
        {
            crate::ops::scratch::with_buffer(|buf| {
                buf.push_str(h);
                buf.make_ascii_lowercase();
                if let Some(list) = self.nm_sha256.get(buf.as_str()) {
                    out.extend_from_slice(list);
                }
            });
        }
        if !self.nm_publisher.is_empty()
            && let Some(signers) = subject.facts.signers.as_deref()
        {
            for s in signers {
                if s.status.is_trusted()
                    && let Some(pub_name) = s.publisher.as_deref()
                {
                    crate::ops::scratch::with_folded(pub_name, false, |folded| {
                        if let Some(list) = self.nm_publisher.get(folded) {
                            out.extend_from_slice(list);
                        }
                    });
                }
            }
        }
        if !self.nm_meta_product.is_empty()
            && let Some(prod) = subject.facts.get(Field::MetaProductName)
        {
            crate::ops::scratch::with_folded(prod, false, |folded| {
                if let Some(list) = self.nm_meta_product.get(folded) {
                    out.extend_from_slice(list);
                }
            });
        }
        self.probe_paths(subject, out);
    }
}

/// Builds traces for one policy. It holds an [`Evaluator`], which makes
/// every decision, and its own view of every rule for the explanations.
#[derive(Debug)]
pub struct Tracer<'p> {
    evaluator: Evaluator<'p>,
    policy: &'p Policy,
    rules: Vec<TracedRule<'p>>,
    by_id: HashMap<RuleId, usize>,
    index: TraceIndex,
    groups: Option<groups::GroupProvenance>,
}

impl<'p> Tracer<'p> {
    /// Compiles the policy for evaluation and tracing.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a tree does not compile, which validation
    /// rules out.
    pub fn new(validated: &'p ValidatedPolicy) -> Result<Self, BuildError> {
        Self::with_library(validated, &crate::scope::NoLibrary)
    }

    /// Compiles the policy for evaluation and tracing, resolving the
    /// library sets scopes reference through `library` (#37, #38), as
    /// [`Evaluator::with_library`] does.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a tree does not compile, which validation
    /// rules out.
    pub fn with_library(
        validated: &'p ValidatedPolicy,
        library: &dyn crate::scope::ScopeLibrary,
    ) -> Result<Self, BuildError> {
        let evaluator = Evaluator::with_library(validated, library)?;
        let doc = validated.document();
        let policy = &doc.policy;
        let sets: BTreeMap<_, _> = doc.rule_sets.iter().map(|s| (s.id, s)).collect();
        let mut rules = Vec::new();
        for id in &policy.rule_sets {
            let Some(set) = sets.get(id).copied() else {
                continue;
            };
            for rule in &set.rules {
                if let Some(traced) = TracedRule::build(policy, set, rule, library)? {
                    rules.push(traced);
                }
            }
        }
        let by_id: HashMap<RuleId, usize> = rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.rule.id, i))
            .collect();
        let index = TraceIndex::build(
            &evaluator,
            &rules,
            &policy.settings.case_sensitivity_defaults,
        );
        Ok(Self {
            evaluator,
            policy,
            rules,
            by_id,
            index,
            groups: None,
        })
    }

    /// The same tracer, naming the hierarchy nodes each rule came from
    /// (#37) in [`Trace::inheritance`]. Build `groups` from the effective
    /// policy the tracer's policy is ([`groups::GroupProvenance::new`]).
    #[must_use]
    pub fn with_groups(mut self, groups: groups::GroupProvenance) -> Self {
        self.groups = Some(groups);
        self
    }

    /// The same tracer, with Palisade's own images pinned in its evaluator
    /// (#39, [`Evaluator::with_self_images`]).
    #[must_use]
    pub fn with_self_images(mut self, images: Vec<crate::unknown::SelfImage>) -> Self {
        self.evaluator = self.evaluator.with_self_images(images);
        self
    }

    /// The same tracer, deciding at `clock`: rules outside their activity
    /// window are absent, and listed as inactive (#40,
    /// [`Evaluator::at`]).
    #[must_use]
    pub fn at(mut self, clock: crate::lifecycle::RuleClock) -> Self {
        self.evaluator.set_clock(clock);
        self
    }

    /// Sets the clock rules are judged at ([`Evaluator::set_clock`]).
    pub const fn set_clock(&mut self, clock: crate::lifecycle::RuleClock) {
        self.evaluator.set_clock(clock);
    }

    /// Whether a rule takes part, as the evaluator judges it.
    fn active(&self, rule: &crate::model::Rule) -> bool {
        self.evaluator.activity_of(rule).is_active()
    }

    /// The evaluator every decision comes from.
    #[must_use]
    pub const fn evaluator(&self) -> &Evaluator<'p> {
        &self.evaluator
    }

    /// Decides one object on a device in `state`, and traces the decision.
    #[must_use]
    pub fn trace(
        &self,
        subject: &Subject<'_>,
        extras: &ObjectExtras,
        state: &DeviceState,
        trace_id: TraceId,
        options: &TraceOptions,
    ) -> Trace {
        self.trace_inner(subject, extras, state, trace_id, options, None)
    }

    /// The same as [`trace`](Self::trace), timing each stage of the
    /// recording pass with `clock`.
    #[must_use]
    pub fn trace_timed(
        &self,
        subject: &Subject<'_>,
        extras: &ObjectExtras,
        state: &DeviceState,
        trace_id: TraceId,
        options: &TraceOptions,
        clock: &dyn NanoClock,
    ) -> Trace {
        self.trace_inner(subject, extras, state, trace_id, options, Some(clock))
    }

    fn traced(&self, id: RuleId) -> Option<&TracedRule<'p>> {
        self.by_id.get(&id).map(|&i| &self.rules[i])
    }

    fn trace_inner(
        &self,
        subject: &Subject<'_>,
        extras: &ObjectExtras,
        state: &DeviceState,
        trace_id: TraceId,
        options: &TraceOptions,
        clock: Option<&dyn NanoClock>,
    ) -> Trace {
        let eval_out = self
            .evaluator
            .evaluate_in_with_matched(subject, state, trace_id);
        let (decision, matched_vec) = match eval_out {
            Some((d, m)) => (Some(d), m),
            None => (None, Vec::new()),
        };
        let decider = decision
            .as_ref()
            .and_then(|d| d.matched_rule())
            .and_then(|r| self.traced(r.rule_id));
        let mut trace = Trace {
            trace_schema_version: TRACE_SCHEMA_VERSION,
            trace_id,
            level: options.level,
            policy_id: self.policy.id,
            policy_revision: self.policy.revision,
            bundle_hash: options.bundle_hash.as_deref().map(|h| clip(h).0),
            object_type: subject.object_type,
            effective_mode: decision.as_ref().map_or(Mode::Disabled, Decision::mode),
            mode_resolution: Vec::new(),
            precedence_model: self.policy.precedence_model,
            stages: Vec::new(),
            decisive: decider.map(|r| DecisiveRule {
                rule: r.reference,
                name: clip(&r.rule.name).0,
                stage: r.stage,
                action: r.action(),
                specificity_tier: r.spec.tier.number(),
                criteria: Vec::new(),
            }),
            matched: Vec::new(),
            near_misses: Vec::new(),
            inactive_matches: Vec::new(),
            scope_rejections: Vec::new(),
            unknown_facts: Vec::new(),
            facts_used: Vec::new(),
            warnings: Vec::new(),
            inheritance: Vec::new(),
            allow_suggestion: None,
            suppressed_relaxations: Vec::new(),
            omitted: Omitted::default(),
            decision: None,
        };
        if options.level == TraceLevel::Minimal {
            trace.decision = decision;
            return trace;
        }
        // A disabled device consults no rule (#36): there is nothing to
        // explain but the mode.
        if decision.is_none() {
            trace.mode_resolution = modes::disabled_steps(state);
            trace.stages = stages(None, None, &[], state, &BTreeMap::new());
            return trace;
        }
        let full = options.level == TraceLevel::Full;
        let privacy = &options.privacy;

        let matched_ids: BTreeSet<RuleId> = matched_vec.into_iter().collect();
        let decision_ref = decision.as_ref();

        // Recording pass: when timed (`clock.is_some()`), evaluate every rule
        // grouped by stage (1xN via `by_stage`). Otherwise evaluate only the
        // sound candidate subset that can match, reject by scope, produce
        // unknowns/warnings, or qualify as a near miss.
        let mut durations: BTreeMap<RuleStage, u64> = BTreeMap::new();
        let mut evaluated_indices: Vec<usize> = Vec::new();
        let mut sparse_results: HashMap<usize, RuleResult> = HashMap::new();
        let is_timed = clock.is_some();
        if let Some(c) = clock {
            sparse_results.reserve(self.rules.len());
            evaluated_indices.reserve(self.rules.len());
            for (slot, &stage) in STAGE_ORDER.iter().enumerate() {
                let start = c.now_ns();
                for &i in &self.index.by_stage[slot] {
                    sparse_results.insert(i, self.rules[i].evaluate(subject));
                    evaluated_indices.push(i);
                }
                durations.insert(stage, c.now_ns().saturating_sub(start));
            }
        } else {
            for id in &matched_ids {
                if let Some(&i) = self.by_id.get(id) {
                    evaluated_indices.push(i);
                }
            }
            if let Some(d) = decider
                && let Some(&i) = self.by_id.get(&d.rule.id)
            {
                evaluated_indices.push(i);
            }
            evaluated_indices.extend_from_slice(&self.index.inactive_or_timed);
            evaluated_indices.extend_from_slice(&self.index.scoped);
            evaluated_indices.extend_from_slice(&self.index.user_controlled);
            evaluated_indices.extend_from_slice(&self.index.always_eval);
            let clean = subject_clean_flags(subject);
            for (b, &ok) in clean.iter().enumerate() {
                if !ok {
                    evaluated_indices.extend_from_slice(&self.index.clean_buckets[b]);
                }
            }
            if !subject
                .facts
                .path
                .as_ref()
                .is_some_and(crate::facts::PathFact::acl_proven)
            {
                self.index.probe_paths(subject, &mut evaluated_indices);
            }
            if full {
                self.index
                    .probe_near_misses(subject, &mut evaluated_indices);
            }
            evaluated_indices.sort_unstable();
            evaluated_indices.dedup();
            sparse_results.reserve(evaluated_indices.len());
            for &i in &evaluated_indices {
                sparse_results.insert(i, self.rules[i].evaluate(subject));
            }
        }
        let result = |i: usize| sparse_results.get(&i);

        // Evaluate scopes in O(1) ONLY for rules that actually carry scopes.
        let mut scopes: HashMap<usize, crate::scope::ScopeEvaluation> =
            HashMap::with_capacity(self.index.scoped.len());
        for &i in &self.index.scoped {
            let r = &self.rules[i];
            if r.rule.enabled
                && result(i).is_some_and(|x| x.type_applies)
                && let Some(eidx) = self.index.eval_idx[i]
                && let Some(sc) = self.evaluator.scope_at(eidx, subject)
            {
                scopes.insert(i, sc);
            }
        }
        let out_of_scope = |i: usize| scopes.get(&i).is_some_and(|s| s.result == Tri::NoMatch);
        // A rule whose scopes are not `Match` cannot be a near miss: its
        // criteria are not what kept it from applying.
        let scope_open = |i: usize| scopes.get(&i).is_none_or(|s| s.result == Tri::Match);
        let scope_unknown = |i: usize| scopes.get(&i).is_some_and(|s| s.result == Tri::Unknown);

        // The deciding rule's criteria.
        if let (Some(d), Some(r)) = (trace.decisive.as_mut(), decider)
            && let Some(res) = self.by_id.get(&r.rule.id).and_then(|&i| result(i))
        {
            d.criteria = criteria(r, res, subject, privacy, full, None);
        }

        // Matched rules, by rule ID.
        let mut matched: Vec<&TracedRule<'p>> = matched_ids
            .iter()
            .filter_map(|id| self.traced(*id))
            .collect();
        matched.sort_by_key(|r| r.rule.id);
        trace.omitted.matched = count(matched.len().saturating_sub(MAX_MATCHED));
        trace.matched = matched
            .iter()
            .take(MAX_MATCHED)
            .map(|r| {
                let i = self.by_id.get(&r.rule.id).copied();
                let res = i.and_then(result);
                // It applied only through an unknown: its tree's, or its
                // scopes' (a deny with `unknown_as: match`).
                let via_unknown = res.is_some_and(|x| x.applies && x.tree == Tri::Unknown)
                    || i.is_some_and(scope_unknown);
                MatchedRule {
                    rule: r.reference,
                    name: clip(&r.rule.name).0,
                    stage: r.stage,
                    action: r.action(),
                    specificity_tier: r.spec.tier.number(),
                    specificity_depth: r.spec.depth,
                    order: r.rule.order,
                    priority: r.rule.priority,
                    role: role_of(r.reference, decision_ref),
                    via_unknown,
                }
            })
            .collect();

        // Stages.
        trace.stages = stages(decision_ref, decider, &matched, state, &durations);

        // Inactive matches: rules outside their activity window (disabled,
        // not yet active or expired) whose tree matches.
        let mut inactive: Vec<&TracedRule<'p>> = self
            .index
            .inactive_or_timed
            .iter()
            .filter_map(|&i| {
                let r = &self.rules[i];
                (!self.active(r.rule) && result(i).is_some_and(|x| x.tree == Tri::Match))
                    .then_some(r)
            })
            .collect();
        inactive.sort_by_key(|r| r.rule.id);
        trace.omitted.inactive_matches = count(inactive.len().saturating_sub(MAX_INACTIVE));
        trace.inactive_matches = inactive
            .iter()
            .take(MAX_INACTIVE)
            .map(|r| InactiveMatch {
                rule: r.reference,
                name: clip(&r.rule.name).0,
                action: r.action(),
                reason: match self.evaluator.activity_of(r.rule) {
                    crate::lifecycle::Activity::NotYetActive => InactiveReason::NotYetActive,
                    crate::lifecycle::Activity::Expired => InactiveReason::Expired,
                    crate::lifecycle::Activity::Disabled | crate::lifecycle::Activity::Active => {
                        InactiveReason::Disabled
                    }
                },
            })
            .collect();

        // Scope rejections: the tree matched, the scopes did not.
        let mut rejected: Vec<(&TracedRule<'p>, crate::scope::ScopeFailure)> = self
            .index
            .scoped
            .iter()
            .filter(|&&i| result(i).is_some_and(|x| x.tree == Tri::Match))
            .filter_map(|&i| Some((&self.rules[i], scopes.get(&i)?.failure?)))
            .collect();
        rejected.sort_by_key(|(r, _)| r.rule.id);
        trace.omitted.scope_rejections = count(rejected.len().saturating_sub(MAX_INACTIVE));
        trace.scope_rejections = rejected
            .iter()
            .take(MAX_INACTIVE)
            .map(|(r, f)| ScopeRejection {
                rule: r.reference,
                name: clip(&r.rule.name).0,
                level: scope_level_name(f.level),
                dimension: f.dimension.map(dimension_name),
            })
            .collect();

        // Unknown facts and warnings, over the enabled rules in scope.
        let mut unknown: BTreeMap<Field, UnknownTally> = BTreeMap::new();
        let mut warn: BTreeMap<WarningCode, BTreeMap<RuleId, RuleRef>> = BTreeMap::new();
        // A signer field read with several components or positions is
        // reported once for each.
        let mut used: BTreeSet<(Field, Selector)> = if full && !is_timed {
            self.index
                .static_used_by_type
                .get(&subject.object_type)
                .cloned()
                .unwrap_or_default()
        } else {
            BTreeSet::new()
        };
        for &i in &evaluated_indices {
            let r = &self.rules[i];
            let Some(res) = result(i) else { continue };
            if !self.active(r.rule) || !res.type_applies {
                continue;
            }
            // A scope note is worth a warning on a rule whose tree did not
            // rule it out: the note is why it applied or not.
            if let Some(s) = scopes.get(&i).filter(|_| res.tree != Tri::NoMatch) {
                for (note, code) in [
                    (crate::scope::ScopeNote::ScopeStale, WarningCode::ScopeStale),
                    (
                        crate::scope::ScopeNote::ClockUntrusted,
                        WarningCode::ClockUntrusted,
                    ),
                ] {
                    if s.notes.contains(note) {
                        warn.entry(code)
                            .or_default()
                            .insert(r.reference.rule_id, r.reference);
                    }
                }
            }
            if out_of_scope(i) {
                continue;
            }
            // Attribute rules are consulted only after a stage-4 allow
            // (#329); otherwise their unknowns had no effect.
            let consulted = r.stage != RuleStage::Attribute || after_allow(decider);
            let need_contrib = consulted && res.tree == Tri::Unknown;
            let contributing = need_contrib.then(|| r.contributing(res));
            for (li, (leaf, lr)) in r.leaves.iter().zip(&res.leaves).enumerate() {
                if full {
                    used.insert((leaf.criterion.field, Selector::of(leaf.criterion)));
                }
                if lr.notes.contains(Note::PathAclUnsafe) {
                    warn.entry(WarningCode::PathAclUnsafe)
                        .or_default()
                        .insert(r.reference.rule_id, r.reference);
                }
                // A criterion on context a user controls (#329) that was
                // evaluated: whatever it found, a user could change it.
                if lr.effective != Tri::Unknown
                    && crate::context::probe::is_user_controlled(leaf.criterion)
                {
                    warn.entry(WarningCode::UserControlledContext)
                        .or_default()
                        .insert(r.reference.rule_id, r.reference);
                }
                // A timeout in a rule the decision never consulted (an
                // attribute rule without a stage-4 allow) had no effect.
                if consulted && lr.notes.contains(Note::ConditionTimeout) {
                    warn.entry(WarningCode::ConditionTimeout)
                        .or_default()
                        .insert(r.reference.rule_id, r.reference);
                }
                if lr.notes.contains(Note::ShortNameUnresolved) {
                    warn.entry(WarningCode::ShortNameUnresolved)
                        .or_default()
                        .insert(r.reference.rule_id, r.reference);
                }
                if lr.notes.contains(Note::FoldUnknown) {
                    warn.entry(WarningCode::FoldUnknown)
                        .or_default()
                        .insert(r.reference.rule_id, r.reference);
                }
                // Only an unknown that left the rule's result unknown had an
                // effect on it: one Kleene logic did not absorb.
                if need_contrib
                    && contributing.as_ref().is_some_and(|c| c[li])
                    && lr.effective == Tri::Unknown
                {
                    let e = unknown.entry(leaf.criterion.field).or_default();
                    e.0.extend(lr.notes.iter().map(Note::as_str));
                    e.1.insert(unknown_effect(r));
                    e.2.insert(r.reference.rule_id, r.reference);
                }
            }
        }
        trace.unknown_facts = unknown
            .into_iter()
            .map(|(field, (notes, effects, rules))| {
                let (rules, rules_omitted) = capped_rules(rules);
                UnknownFact {
                    field,
                    notes: notes.into_iter().collect(),
                    effects: effects.into_iter().collect(),
                    rules,
                    rules_omitted,
                }
            })
            .collect();
        let mut warnings: Vec<Warning> = warn
            .into_iter()
            .map(|(code, rules)| {
                let (rules, rules_omitted) = capped_rules(rules);
                Warning {
                    code,
                    rules,
                    rules_omitted,
                    details: Vec::new(),
                }
            })
            .collect();
        if !extras.signature_relaxations.is_empty() {
            let mut details: Vec<String> = extras
                .signature_relaxations
                .iter()
                .take(MAX_RULES_PER_ENTRY)
                .map(|x| {
                    format!(
                        "signature {}: {} suppressed {} ({})",
                        x.signature,
                        relaxation_name(x.flag),
                        x.suppressed.as_str(),
                        x.suppressed.code()
                    )
                })
                .collect();
            details.sort();
            details.dedup();
            // The rules that rest on a signer: every matched rule that has a
            // signer criterion that matched.
            let signer_rules: BTreeMap<RuleId, RuleRef> = matched
                .iter()
                .filter(|r| {
                    self.by_id
                        .get(&r.rule.id)
                        .and_then(|&i| result(i))
                        .is_some_and(|res| {
                            r.leaves.iter().zip(&res.leaves).any(|(l, lr)| {
                                l.criterion.field.is_signer() && lr.effective == Tri::Match
                            })
                        })
                })
                .map(|r| (r.rule.id, r.reference))
                .collect();
            let (rules, rules_omitted) = capped_rules(signer_rules);
            warnings.push(Warning {
                code: WarningCode::SignatureRelaxed,
                rules,
                rules_omitted,
                details,
            });
            warnings.sort_by_key(|w| w.code);
        }
        trace.warnings = warnings;

        // Mode resolution.
        if let Some(d) = decision_ref {
            trace.mode_resolution = modes::steps(
                self.policy,
                subject,
                decider.map(|r| (r.set, r.rule)),
                state,
                d,
            );
        } else {
            trace.mode_resolution = modes::disabled_steps(state);
        }

        // Provenance of the deciding rule: the hierarchy nodes it came
        // from, if the tracer has them (#37), then the policy document.
        if let Some(r) = decider {
            let mut steps = self
                .groups
                .as_ref()
                .map(|g| g.steps(r.set.id, r.rule.id, privacy))
                .unwrap_or_default();
            steps.extend([
                InheritanceStep::document(
                    "policy",
                    self.policy.id.to_string(),
                    &self.policy.name,
                    privacy,
                ),
                InheritanceStep::document("rule_set", r.set.id.to_string(), &r.set.name, privacy),
                InheritanceStep::document("rule", r.rule.id.to_string(), &r.rule.name, privacy),
            ]);
            trace.omitted.inheritance = count(steps.len().saturating_sub(MAX_INHERITANCE));
            steps.truncate(MAX_INHERITANCE);
            trace.inheritance = steps;
        }

        // A draft allow for a block or a would-block, a prompt included.
        // Not for an instance limit (#38): an allow already decided, and
        // another allow would not change what limits it.
        if decision_ref.is_some_and(|d| {
            d.would_have_been().stops()
                && d.reason_code() != crate::decision::ReasonCode::InstanceLimit
        }) {
            trace.allow_suggestion = suggest(subject, privacy, &matched, extras);
        }

        // #125: record every relaxation suppressed by a stage-1 mandatory blocklist deny.
        if decision_ref.is_some_and(|d| {
            d.reason_code() == crate::decision::ReasonCode::MandatoryDeny
                && d.outcome() == crate::decision::Outcome::Blocked
        }) {
            use crate::exceptions::{RelaxationKind, SuppressedRelaxation};
            let mut suppressed: Vec<SuppressedRelaxation> = Vec::new();
            for r in &matched {
                let kind = match r.stage {
                    RuleStage::Exclusion => Some(RelaxationKind::IgnoreRule),
                    RuleStage::Policy
                        if matches!(
                            r.action(),
                            ActionKind::Allow
                                | ActionKind::AllowContained
                                | ActionKind::AllowElevated
                        ) =>
                    {
                        Some(RelaxationKind::AllowRule)
                    }
                    RuleStage::TrustSource => Some(RelaxationKind::OriginTrust),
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
            for extra in &extras.active_relaxations {
                if !suppressed.contains(extra) {
                    suppressed.push(extra.clone());
                }
            }
            if let Some(session) = state.session
                && !suppressed
                    .iter()
                    .any(|s| s.kind == RelaxationKind::OtpSession)
            {
                let detail = match session {
                    crate::mode::SessionKind::Audit => "audit",
                    crate::mode::SessionKind::FullBypass => "full_bypass",
                };
                suppressed.push(
                    SuppressedRelaxation::new(RelaxationKind::OtpSession, "active")
                        .with_detail(detail),
                );
            }
            suppressed.truncate(MAX_MATCHED);
            trace.suppressed_relaxations = suppressed;
        }

        if full {
            trace.near_misses = self.near_misses(
                &evaluated_indices,
                &sparse_results,
                scope_open,
                &matched_ids,
                subject,
                privacy,
                &mut trace.omitted,
            );
            trace.facts_used = used
                .into_iter()
                .map(|(f, sel)| Observed::new(f, observe(f, sel, subject), privacy))
                .collect();
        }
        trace.decision = decision;
        trace
    }

    #[allow(clippy::too_many_arguments)]
    fn near_misses(
        &self,
        evaluated: &[usize],
        results: &HashMap<usize, RuleResult>,
        scope_open: impl Fn(usize) -> bool,
        matched: &BTreeSet<RuleId>,
        subject: &Subject<'_>,
        privacy: &Privacy,
        omitted: &mut Omitted,
    ) -> Vec<NearMiss> {
        let mut candidates: Vec<(usize, &TracedRule<'p>, &RuleResult)> = evaluated
            .iter()
            .filter_map(|&i| {
                if !scope_open(i) {
                    return None;
                }
                let r = &self.rules[i];
                let res = results.get(&i)?;
                (self.active(r.rule)
                    && res.type_applies
                    && !matched.contains(&r.rule.id)
                    && r.anchor_matched(res))
                .then(|| (r.satisfied_count(res), r, res))
            })
            .collect();
        // Most matched criteria first, then the lowest rule ID.
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.rule.id.cmp(&b.1.rule.id)));
        omitted.near_misses = count(candidates.len().saturating_sub(MAX_NEAR_MISSES));
        candidates
            .into_iter()
            .take(MAX_NEAR_MISSES)
            .map(|(n, r, res)| {
                let failing = r.failing(res);
                let failing_omitted = count(failing.len().saturating_sub(MAX_FAILING));
                let keep: BTreeSet<usize> =
                    failing.iter().take(MAX_FAILING).map(|(i, _)| *i).collect();
                NearMiss {
                    rule: r.reference,
                    name: clip(&r.rule.name).0,
                    stage: r.stage,
                    action: r.action(),
                    tree: res.tree.into(),
                    matched_criteria: count(n),
                    total_criteria: count(r.leaves.len()),
                    failing: criteria(r, res, subject, privacy, true, Some(&keep)),
                    failing_omitted,
                }
            })
            .collect()
    }
}

/// The name of a scope level in a trace.
const fn scope_level_name(l: crate::scope::ScopeLevel) -> &'static str {
    match l {
        crate::scope::ScopeLevel::Policy => "policy",
        crate::scope::ScopeLevel::RuleSet => "rule_set",
        crate::scope::ScopeLevel::Rule => "rule",
    }
}

/// The name of a scope dimension in a trace.
const fn dimension_name(d: crate::scope::Dimension) -> &'static str {
    match d {
        crate::scope::Dimension::Principals => "principals",
        crate::scope::Dimension::Devices => "devices",
        crate::scope::Dimension::Network => "network",
        crate::scope::Dimension::Sessions => "sessions",
        crate::scope::Dimension::Schedule => "schedule",
    }
}

/// Per unknown field: its notes, its effects and the rules it affected.
type UnknownTally = (
    BTreeSet<&'static str>,
    BTreeSet<UnknownEffect>,
    BTreeMap<RuleId, RuleRef>,
);

/// The traced criteria of `rule`: all of them, or those in `only`.
fn criteria(
    rule: &TracedRule<'_>,
    res: &RuleResult,
    subject: &Subject<'_>,
    privacy: &Privacy,
    with_observed: bool,
    only: Option<&BTreeSet<usize>>,
) -> Vec<CriterionTrace> {
    let contributing = rule.contributing(res);
    rule.leaves
        .iter()
        .zip(&res.leaves)
        .enumerate()
        .filter(|(i, _)| only.is_none_or(|o| o.contains(i)))
        .map(|(i, (leaf, lr))| {
            let c = leaf.criterion;
            let mut expected_truncated = c.values.len() > privacy::MAX_VALUES;
            let expected = c
                .values
                .iter()
                .take(privacy::MAX_VALUES)
                .map(|v| {
                    // The policy's values pass the same redactor as the
                    // facts: a path criterion can name a user as well.
                    let (t, cut) = privacy.text(v);
                    expected_truncated |= cut;
                    t
                })
                .collect();
            CriterionTrace {
                pointer: leaf.pointer.clone(),
                field: c.field,
                operator: c.operator,
                under_not: leaf.negated,
                result: lr.effective.into(),
                needed: if leaf.negated {
                    TriState::NoMatch
                } else {
                    TriState::Match
                },
                raw_result: lr.raw.into(),
                notes: lr.notes.iter().map(Note::as_str).collect(),
                expected,
                expected_truncated,
                contributing: contributing.get(i).copied().unwrap_or(false),
                observed: with_observed.then(|| {
                    Observed::new(c.field, observe(c.field, Selector::of(c), subject), privacy)
                }),
            }
        })
        .collect()
}

/// The raw values of a fact, or `None` if it is unknown. `sel` picks the
/// part of a signature a signer criterion reads, so the trace shows the
/// value that was compared.
fn observe(field: Field, sel: Selector, subject: &Subject<'_>) -> Option<Vec<String>> {
    use crate::context::ContextFact;
    let facts = subject.facts;
    if field.is_context() {
        return Some(match subject.context.fact(field)? {
            ContextFact::Text(t) => vec![t.to_owned()],
            ContextFact::Names(a, u) => a.into_iter().chain(u).map(str::to_owned).collect(),
            ContextFact::Set(s) => s.to_vec(),
            ContextFact::Bool(b) => vec![b.to_string()],
            ContextFact::Session(s) => vec![s.as_str().to_owned()],
            ContextFact::Number(n) => vec![n.to_string()],
            ContextFact::Level(l) => vec![l.as_str().to_owned()],
            ContextFact::Ip(ip) => vec![ip.to_string()],
            ContextFact::Ips(ips) => ips.iter().map(ToString::to_string).collect(),
            ContextFact::Macs(macs) => macs
                .iter()
                .map(|m| {
                    m.iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":")
                })
                .collect(),
            ContextFact::Weekday(d) => vec![d.as_str().to_owned()],
            ContextFact::Minute(m) => vec![format!("{:02}:{:02}", m / 60, m % 60)],
            ContextFact::Date(d) => vec![d.to_string()],
            ContextFact::Args(a) => a.to_vec(),
            ContextFact::TextList(items) => items.to_vec(),
            ContextFact::Ancestors(proc_ctx, attr) => {
                let mut out = Vec::new();
                for a in proc_ctx
                    .ancestors
                    .iter()
                    .take(crate::context::MAX_ANCESTOR_DEPTH)
                {
                    if let Some(v) = a.attr(attr) {
                        out.push(v.to_owned());
                    }
                }
                for a in [&proc_ctx.parent, &proc_ctx.grandparent, &proc_ctx.creator] {
                    if let Some(v) = a.attr(attr) {
                        out.push(v.to_owned());
                    }
                }
                out
            }
        });
    }
    match field {
        field if field.is_signer() => {
            let signers = facts.signers.as_ref()?;
            Some(
                signers
                    .iter()
                    .map(|s| {
                        let v = crate::ops::signer::observed(field, sel, s);
                        let v = v.as_deref().unwrap_or("(none)");
                        if s.status.is_trusted() {
                            v.to_owned()
                        } else {
                            format!("{v} ({})", signer_status(s.status))
                        }
                    })
                    .collect(),
            )
        }
        Field::PathFull | Field::PathDirectory | Field::PathFileName | Field::PathExtension => {
            let p = facts.path.as_ref()?;
            let pick = |n: &palisade_core::path::NormalizedPath| -> String {
                match field {
                    Field::PathFull => n.as_str().to_owned(),
                    Field::PathDirectory => n.directory().unwrap_or("").to_owned(),
                    Field::PathFileName => n.file_name().unwrap_or("").to_owned(),
                    _ => n.extension().unwrap_or("").to_owned(),
                }
            };
            Some(std::iter::once(&p.path).chain(&p.alias).map(pick).collect())
        }
        Field::PathRequested => {
            let requested = facts
                .path
                .as_ref()?
                .requested
                .as_deref()
                .filter(|s| !s.is_empty())?;
            Some(vec![requested.to_owned()])
        }
        field if field.is_path_location() => match facts.path.as_ref()?.location(field) {
            crate::facts::PathLocation::Text(t) => t.map(|t| vec![t.to_owned()]),
            crate::facts::PathLocation::Bool(b) => b.map(|b| vec![b.to_string()]),
            crate::facts::PathLocation::None => Some(Vec::new()),
        },
        _ => facts.get(field).map(|v| vec![v.to_owned()]),
    }
}

const fn signer_status(s: crate::facts::SignerStatus) -> &'static str {
    use crate::facts::SignerStatus as S;
    match s {
        S::Valid => "valid",
        S::ValidExpiredTimestamped => "valid_expired_timestamped",
        S::CatalogSigned => "catalog_signed",
        S::Expired => "expired",
        S::Revoked => "revoked",
        S::UntrustedRoot => "untrusted_root",
        S::DigestMismatch => "digest_mismatch",
    }
}

const fn relaxation_name(f: RelaxationFlag) -> &'static str {
    match f {
        RelaxationFlag::IgnoreExpiry => "ignore_expiry",
        RelaxationFlag::IgnoreRevocationUnknown => "ignore_revocation_unknown",
        RelaxationFlag::IgnoreInvalidUsage => "ignore_invalid_usage",
        RelaxationFlag::AllowUntrustedRoot => "allow_untrusted_root",
    }
}

fn unknown_effect(r: &TracedRule<'_>) -> UnknownEffect {
    match r.action() {
        ActionKind::Deny => {
            if matches!(&r.rule.action, crate::model::Action::Deny(o) if o.unknown_as == UnknownAs::Match)
            {
                UnknownEffect::DenyAppliedFailClosed
            } else {
                UnknownEffect::DenyNotApplied
            }
        }
        ActionKind::Audit => UnknownEffect::AnnotationNotApplied,
        _ => UnknownEffect::AllowNotApplied,
    }
}

fn role_of(r: RuleRef, decision: Option<&Decision>) -> MatchRole {
    let Some(d) = decision else {
        return MatchRole::Overridden;
    };
    if d.matched_rule() == Some(&r) {
        MatchRole::Decided
    } else if d.annotations().contains(&r) {
        MatchRole::Annotation
    } else if d.directives().trust_sources.iter().any(|g| g.rule == r) {
        MatchRole::Granted
    } else {
        MatchRole::Overridden
    }
}

/// Whether stage 4 allowed the object, so stage 5 ran (#329): an allow
/// decided at stage 4, or an attribute deny that blocked one.
fn after_allow(decider: Option<&TracedRule<'_>>) -> bool {
    decider.is_some_and(|r| match r.stage {
        RuleStage::Attribute => true,
        RuleStage::Policy => {
            crate::precedence::Verdict::of(&r.rule.action).is_some_and(|v| v.allows())
        }
        _ => false,
    })
}

fn stages(
    decision: Option<&Decision>,
    decider: Option<&TracedRule<'_>>,
    matched: &[&TracedRule<'_>],
    state: &DeviceState,
    durations: &BTreeMap<RuleStage, u64>,
) -> Vec<StageTrace> {
    let n = |s: RuleStage| count(matched.iter().filter(|r| r.stage == s).count());
    let decided = match (decision, decider) {
        (None, _) => None,
        (Some(_), Some(r)) => Some(match r.stage {
            RuleStage::MandatoryDeny => StageName::MandatoryDeny,
            RuleStage::Exclusion => StageName::Exclusion,
            RuleStage::Attribute => StageName::Attribute,
            _ => StageName::Policy,
        }),
        // A pinned Palisade image is allowed right after stage 1 (#39).
        (Some(d), None) if d.reason_code() == crate::decision::ReasonCode::SelfAllow => {
            Some(StageName::Exclusion)
        }
        (Some(_), None) => Some(StageName::Unknown),
    };
    let order = [
        StageName::MandatoryDeny,
        StageName::Exclusion,
        StageName::SessionOverride,
        StageName::Policy,
        StageName::Attribute,
        StageName::Unknown,
    ];
    let position = decided.and_then(|d| order.iter().position(|s| *s == d));
    order
        .iter()
        .enumerate()
        .map(|(i, &name)| {
            let outcome = match position {
                None => StageOutcome::Skipped,
                Some(p) if i == p => StageOutcome::Decided,
                // Attribute rules only run after a stage-4 allow (#329):
                // then stage 5 ran and passed it on.
                Some(_) if name == StageName::Attribute && after_allow(decider) => {
                    StageOutcome::Passed
                }
                // A session stage only runs with a session.
                Some(p) if i < p => match name {
                    // Stage 5 is only reached by an allow, which is a
                    // later stage only when stage 6 decided: never.
                    StageName::Attribute => StageOutcome::Skipped,
                    // Lockdown suspends every session (#36).
                    StageName::SessionOverride if state.session.is_none() || state.lockdown => {
                        StageOutcome::Skipped
                    }
                    _ => StageOutcome::Passed,
                },
                Some(_) => StageOutcome::Skipped,
            };
            let (candidates, duration_ns) = match name {
                StageName::MandatoryDeny => (
                    n(RuleStage::MandatoryDeny),
                    durations.get(&RuleStage::MandatoryDeny).copied(),
                ),
                StageName::Exclusion => (
                    n(RuleStage::Exclusion),
                    durations.get(&RuleStage::Exclusion).copied(),
                ),
                StageName::Policy => (
                    n(RuleStage::Policy),
                    durations.get(&RuleStage::Policy).copied(),
                ),
                StageName::Attribute => (
                    n(RuleStage::Attribute),
                    durations.get(&RuleStage::Attribute).copied(),
                ),
                _ => (0, None),
            };
            StageTrace {
                name,
                outcome,
                candidates,
                duration_ns,
            }
        })
        .collect()
}

/// The smallest allow rule that identifies the subject, from the strongest
/// identity the privacy settings let the trace reveal.
fn suggest(
    subject: &Subject<'_>,
    privacy: &Privacy,
    matched: &[&TracedRule<'_>],
    extras: &ObjectExtras,
) -> Option<RuleDraft> {
    use crate::model::{Criterion, Match};
    let facts = subject.facts;
    // A criterion is offered only if validation would accept it: the value
    // is revealed and unchanged by redaction, not empty, has no control
    // character, is within the size limit, and the criterion compiles. If
    // not, the next identity is tried.
    let clean = |field: Field, v: &str| {
        privacy.reveals(field)
            && privacy.redactor.redact(v) == v
            && !v.is_empty()
            && !v.chars().any(char::is_control)
            && v.len() <= crate::model::limits::MAX_VALUE_BYTES
    };
    let criterion = |field: Field, operator: Operator, v: &str| -> Option<Match> {
        let c = Criterion::new(field, operator, [v]);
        (clean(field, v) && crate::ops::CompiledCriterion::compile(&c).is_ok())
            .then_some(Match::Criterion(c))
    };
    let hash = [
        Field::HashSha256,
        Field::HashAuthenticodeSha256,
        Field::HashSha384,
        Field::HashSha512,
    ]
    .into_iter()
    .find_map(|f| {
        // The fact must be what the matcher accepts: bare hex digits of the
        // field's length (a `0x` prefix makes it malformed, so no criterion
        // could match it). The criterion is written in lowercase.
        let raw = facts.get(f)?;
        match f.class() {
            crate::model::FieldClass::Hash { hex_len }
                if raw.len() == hex_len && raw.bytes().all(|b| b.is_ascii_hexdigit()) => {}
            _ => return None,
        }
        if !clean(f, raw) {
            return None;
        }
        criterion(f, Operator::Equals, &raw.to_ascii_lowercase())
    });
    // A signer is only offered if no check of its signature was relaxed.
    let relaxed: BTreeSet<usize> = extras
        .signature_relaxations
        .iter()
        .map(|r| r.signature)
        .collect();
    let publisher = facts.signers.as_ref().and_then(|s| {
        s.iter()
            .enumerate()
            .filter(|(i, s)| s.status.is_trusted() && !relaxed.contains(i))
            .find_map(|(_, s)| {
                criterion(
                    Field::SignerPublisher,
                    Operator::Equals,
                    s.publisher.as_deref()?,
                )
            })
    });
    let product = facts
        .get(Field::MetaProductName)
        .and_then(|v| criterion(Field::MetaProductName, Operator::Equals, v));
    // The recorded version must itself be revealed and unredacted; the
    // draft uses its numeric part.
    let version = facts
        .get(Field::MetaFileVersion)
        .filter(|v| clean(Field::MetaFileVersion, v))
        .and_then(crate::ops::Version::parse_fact)
        .and_then(|(v, _)| criterion(Field::MetaFileVersion, Operator::VersionGe, &v.to_string()));
    let (identity, tree) = if let Some(h) = hash {
        (DraftIdentity::Hash, h)
    } else if let Some(p) = publisher {
        match (product, version) {
            (Some(pr), Some(v)) => (
                DraftIdentity::PublisherProductVersion,
                Match::All(vec![p, pr, v]),
            ),
            (Some(pr), None) => (DraftIdentity::PublisherProduct, Match::All(vec![p, pr])),
            _ => (DraftIdentity::Publisher, p),
        }
    } else {
        // A rule value is NFC-normalised when compiled but a path fact is
        // not (#399), so a spelling NFC changes would give a draft that
        // does not match its own subject: offer no path draft for it.
        let p = facts
            .path
            .as_ref()
            .filter(|p| p.acl_proven() && p.keys_reliable())
            .filter(|p| unicode_normalization::is_nfc(p.path.as_str()))?;
        (
            DraftIdentity::Path,
            criterion(Field::PathFull, Operator::Equals, p.path.as_str())?,
        )
    };
    let mut caveats = Vec::new();
    if matched.iter().any(|r| r.stage == RuleStage::MandatoryDeny) {
        caveats.push("mandatory_deny_matched");
    }
    if matched
        .iter()
        .any(|r| r.stage == RuleStage::Policy && r.action() == ActionKind::Deny)
    {
        caveats.push("deny_rule_matched");
    }
    Some(RuleDraft {
        action: ActionKind::Allow,
        object_types: vec![subject.object_type],
        identity,
        r#match: tree,
        caveats,
    })
}

/// The decision's JSON with its lists cut ([`Trace::decision`]): the
/// decision's own fields in their stable order, then the counts.
fn bounded_decision<S: serde::Serializer>(d: &Option<Decision>, s: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Bounded {
        #[serde(flatten)]
        decision: Decision,
        overridden_omitted: usize,
        annotations_omitted: usize,
        trust_sources_omitted: usize,
    }
    match d {
        None => s.serialize_none(),
        Some(d) => {
            let (decision, [o, a, t]) = d.with_lists_cut(limits::MAX_DECISION_LIST);
            Bounded {
                decision,
                overridden_omitted: o,
                annotations_omitted: a,
                trust_sources_omitted: t,
            }
            .serialize(s)
        }
    }
}

fn capped_rules(rules: BTreeMap<RuleId, RuleRef>) -> (Vec<RuleRef>, u32) {
    let mut v: Vec<RuleRef> = rules.into_values().collect();
    let omitted = count(v.len().saturating_sub(MAX_RULES_PER_ENTRY));
    v.truncate(MAX_RULES_PER_ENTRY);
    (v, omitted)
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
