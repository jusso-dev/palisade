//! Deterministic test builders for policies, rule sets, rules, match trees, facts, and contexts (#25).
//!
//! Only compiled with `test-util` (dev-dependencies only):
//!
//! ```toml
//! [dev-dependencies]
//! palisade-policy = { workspace = true, features = ["test-util"] }
//! ```
//!
//! ```
//! use palisade_policy::model::ObjectType;
//! use palisade_policy::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, facts, hash, subject};
//!
//! let policy = PolicyBuilder::new()
//!     .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
//!     .validate();
//! let facts = facts().sha256('a');
//! let decision = subject(&facts).object_type(ObjectType::Executable).decide(&policy);
//! assert_eq!(decision.outcome(), palisade_policy::decision::Outcome::Allowed);
//! ```

#![allow(
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "test builders panic with a message when a test builds something invalid"
)]

use palisade_core::path::VolumeMap;
use palisade_core::{PolicyId, RuleId, RuleSetId, SchemaVersion, Uuid7};

use crate::context::EvaluationContext;
use crate::decision::{Decision, TraceId};
use crate::evaluate::{Evaluator, Subject};
use crate::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use crate::mode::DeviceState;
use crate::model::{
    Action, Criterion, Effects, EnforcementOverride, Field, GovernanceSettings, Match, Metadata,
    Mode, ModeOptions, ObjectType, OnExpire, Operator, OriginClass, Os, PerfExclusions,
    PerfSettings, Policy, PolicyDocument, PolicySettings, PrecedenceModel, PrecedenceOptions, Rule,
    RuleMetadata, RuleSet, RuleSetKind, UnknownPolicy,
};
use crate::unknown::VolumeKind;
use crate::validate::ValidatedPolicy;

/// Reproducible trace ID used by [`SubjectBuilder`] helpers.
pub const TRACE: TraceId = TraceId([7; 16]);

fn uuid7(kind: u16, n: u32) -> Uuid7 {
    format!("01936b2e-8c4a-7{:03x}-9f21-0000{n:08x}", kind & 0xfff)
        .parse()
        .expect("a valid UUIDv7")
}

/// Deterministic ID for policy `n`.
#[must_use]
pub fn policy_id(n: u32) -> PolicyId {
    PolicyId::from(uuid7(1, n))
}
/// Deterministic ID for rule set `n`.
#[must_use]
pub fn rule_set_id(n: u32) -> RuleSetId {
    RuleSetId::from(uuid7(2, n))
}
/// Deterministic ID for rule `n`.
#[must_use]
pub fn rule_id(n: u32) -> RuleId {
    RuleId::from(uuid7(3, n))
}

/// Returns a 64-character lowercase SHA-256 hex string repeating `digit`.
#[must_use]
pub fn sha256_of(digit: char) -> String {
    assert!(digit.is_ascii_hexdigit(), "{digit:?} is not a hex digit");
    std::iter::repeat_n(digit.to_ascii_lowercase(), 64).collect()
}

/// Builds a single criterion node.
#[must_use]
pub fn criterion(field: Field, operator: Operator, values: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, operator, values.iter().copied()))
}
/// Builds `hash.sha256 equals` [`sha256_of`]`(digit)`.
#[must_use]
pub fn hash(digit: char) -> Match {
    criterion(Field::HashSha256, Operator::Equals, &[&sha256_of(digit)])
}
/// Builds `signer.publisher equals publisher`.
#[must_use]
pub fn publisher(publisher: &str) -> Match {
    criterion(Field::SignerPublisher, Operator::Equals, &[publisher])
}
/// Builds `path.directory starts_with dir`.
#[must_use]
pub fn under(dir: &str) -> Match {
    criterion(Field::PathDirectory, Operator::StartsWith, &[dir])
}
/// Builds a [`Match::All`] node.
#[must_use]
pub fn all(children: Vec<Match>) -> Match {
    Match::All(children)
}
/// Builds a [`Match::Any`] node.
#[must_use]
pub fn any(children: Vec<Match>) -> Match {
    Match::Any(children)
}
/// Builds a [`Match::Not`] node.
#[must_use]
pub fn not(child: Match) -> Match {
    Match::Not(Box::new(child))
}

/// Builder for a [`Rule`] (enabled, executables & installers by default).
#[derive(Clone, Debug)]
#[must_use]
pub struct RuleBuilder(Rule);

impl RuleBuilder {
    /// Creates rule `n` matching `tree` with `action`.
    pub fn new(n: u32, tree: Match, action: Action) -> Self {
        Self(Rule {
            id: rule_id(n),
            display_id: None,
            name: format!("Rule {n}"),
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: OnExpire::default(),
            object_types: vec![ObjectType::Executable, ObjectType::Installer],
            match_: tree,
            catch_all: false,
            attribute: false,
            action,
            effects: Effects::default(),
            order: None,
            priority: None,
            enforcement_override: EnforcementOverride::default(),
            scope: None,
            metadata: RuleMetadata::default(),
        })
    }
    /// Creates an allow rule.
    pub fn allow(n: u32, tree: Match) -> Self {
        Self::new(n, tree, Action::Allow {})
    }
    /// Creates a deny rule with default options.
    pub fn deny(n: u32, tree: Match) -> Self {
        Self::new(n, tree, Action::deny())
    }
    /// Creates an audit rule.
    pub fn audit(n: u32, tree: Match) -> Self {
        Self::new(n, tree, Action::Audit {})
    }
    /// Sets applicable object types (empty means all types).
    pub fn object_types(mut self, types: &[ObjectType]) -> Self {
        self.0.object_types = types.to_vec();
        self
    }
    /// Disables the rule.
    pub fn disabled(mut self) -> Self {
        self.0.enabled = false;
        self
    }
    /// Sets the `first_match` order.
    pub fn order(mut self, order: u32) -> Self {
        self.0.order = Some(order);
        self
    }
    /// Sets the `priority` model priority.
    pub fn priority(mut self, priority: i32) -> Self {
        self.0.priority = Some(priority);
        self
    }
    /// Builds the [`Rule`].
    pub fn build(self) -> Rule {
        self.0
    }
}

/// Builder for a [`RuleSet`] (empty, Windows, non-mandatory by default).
#[derive(Clone, Debug)]
#[must_use]
pub struct RuleSetBuilder(RuleSet);

impl RuleSetBuilder {
    /// Creates rule set `n` of `kind`.
    pub fn new(n: u32, kind: RuleSetKind) -> Self {
        Self(RuleSet {
            id: rule_set_id(n),
            name: format!("Rule set {n}"),
            description: None,
            version: None,
            kind,
            mandatory: false,
            os: Os::default(),
            read_only: false,
            hidden: false,
            mode_override: None,
            allow_child_suppress: None,
            category_path: None,
            band: 0,
            rules: Vec::new(),
            metadata: Metadata::default(),
        })
    }
    /// Creates an allowlist rule set.
    pub fn allowlist(n: u32) -> Self {
        Self::new(n, RuleSetKind::Allowlist)
    }
    /// Creates a blocklist rule set.
    pub fn blocklist(n: u32) -> Self {
        Self::new(n, RuleSetKind::Blocklist)
    }
    /// Creates a mandatory blocklist rule set (ADR 0004).
    pub fn mandatory_blocklist(n: u32) -> Self {
        let mut b = Self::blocklist(n);
        b.0.mandatory = true;
        b
    }
    /// Creates a mixed rule set.
    pub fn mixed(n: u32) -> Self {
        Self::new(n, RuleSetKind::Mixed)
    }
    /// Appends a rule.
    pub fn rule(mut self, rule: RuleBuilder) -> Self {
        self.0.rules.push(rule.build());
        self
    }
    /// Marks the rule set read-only (curated).
    pub fn read_only(mut self) -> Self {
        self.0.read_only = true;
        self
    }
    /// Builds the [`RuleSet`].
    pub fn build(self) -> RuleSet {
        self.0
    }
}

/// Builder for a [`PolicyDocument`] (policy 1, rev 1, `enforce`, `deny_wins`).
#[derive(Clone, Debug)]
#[must_use]
pub struct PolicyBuilder(PolicyDocument);

impl Default for PolicyBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyBuilder {
    /// Creates the smallest valid policy document.
    pub fn new() -> Self {
        Self(PolicyDocument {
            schema_version: crate::schema::CURRENT,
            policy: Policy {
                id: policy_id(1),
                name: "Test policy".to_owned(),
                description: None,
                revision: 1,
                precedence_model: PrecedenceModel::default(),
                precedence_options: PrecedenceOptions::default(),
                mode: Mode::Enforce,
                mode_options: ModeOptions::default(),
                settings: PolicySettings::default(),
                unknown: UnknownPolicy::default(),
                governance: GovernanceSettings::default(),
                perf: PerfSettings::default(),
                exclusions: PerfExclusions::default(),
                rule_sets: Vec::new(),
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Metadata::default(),
            },
            rule_sets: Vec::new(),
        })
    }
    /// Sets the precedence model.
    pub fn precedence(mut self, model: PrecedenceModel) -> Self {
        self.0.policy.precedence_model = model;
        self
    }
    /// Sets the base policy mode.
    pub fn mode(mut self, mode: Mode) -> Self {
        self.0.policy.mode = mode;
        self
    }
    /// Sets the document schema version.
    pub fn schema_version(mut self, version: SchemaVersion) -> Self {
        self.0.schema_version = version;
        self
    }
    /// Adds a rule set and references it from the policy.
    pub fn rule_set(mut self, set: RuleSetBuilder) -> Self {
        let set = set.build();
        self.0.policy.rule_sets.push(set.id);
        self.0.rule_sets.push(set);
        self
    }
    /// Builds the unvalidated [`PolicyDocument`].
    pub fn build(self) -> PolicyDocument {
        self.0
    }
    /// Validates and builds the policy, panicking on validation errors.
    pub fn validate(self) -> ValidatedPolicy {
        match self.0.validate() {
            Ok(policy) => policy,
            Err(errors) => panic!("the test policy is not valid: {errors:#?}"),
        }
    }
}

/// Builder for [`ObjectFacts`].
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct FactsBuilder(ObjectFacts);

/// Starts a [`FactsBuilder`].
pub fn facts() -> FactsBuilder {
    FactsBuilder::default()
}

impl FactsBuilder {
    /// Sets a `hash.*` or `meta.*` fact, panicking for other fields.
    pub fn with(mut self, field: Field, value: &str) -> Self {
        assert!(
            self.0.set(field, value),
            "{field:?} is not a stored fact; use .path(..), .signer(..) or context() instead"
        );
        self
    }
    /// Sets `hash.sha256` to [`sha256_of`]`(digit)`.
    pub fn sha256(self, digit: char) -> Self {
        self.with(Field::HashSha256, &sha256_of(digit))
    }
    /// Sets a non-user-writable path on a fixed volume.
    pub fn path(mut self, path: &str) -> Self {
        self.0 = self.0.with_path(
            PathFact::new(path, &VolumeMap::new())
                .with_user_writable(false)
                .with_volume(VolumeKind::Fixed),
        );
        self
    }
    /// Sets a user-writable path.
    pub fn user_writable_path(mut self, path: &str) -> Self {
        self.0 = self
            .0
            .with_path(PathFact::new(path, &VolumeMap::new()).with_user_writable(true));
        self
    }
    /// Sets the volume kind of an already-configured path.
    pub fn volume(mut self, volume: VolumeKind) -> Self {
        let path = self.0.path.take().expect("set the path before its volume");
        self.0 = self.0.with_path(path.with_volume(volume));
        self
    }
    /// Sets the collected origins for stage 6 (#39).
    pub fn origins(mut self, origins: &[OriginClass]) -> Self {
        self.0 = self.0.with_origin(origins.iter().copied());
        self
    }
    /// Appends one valid embedded signature by `publisher`.
    pub fn signed_by(self, publisher: &str) -> Self {
        self.signer(SignerStatus::Valid, publisher)
    }
    /// Appends one embedded signature by `publisher` with `status`.
    pub fn signer(mut self, status: SignerStatus, publisher: &str) -> Self {
        let mut signers = self.0.signers.clone().unwrap_or_default();
        signers.push(SignerFact {
            status,
            source: SignatureSource::Embedded,
            publisher: Some(publisher.to_owned()),
            issuer: None,
            leaf_thumbprint_sha256: None,
            details: Default::default(),
        });
        self.0 = self.0.with_signers(signers);
        self
    }
    /// Builds the [`ObjectFacts`].
    pub fn build(self) -> ObjectFacts {
        self.0
    }
}

/// Builder for [`EvaluationContext`].
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct ContextBuilder(EvaluationContext);

/// Starts a [`ContextBuilder`].
pub fn context() -> ContextBuilder {
    ContextBuilder::default()
}

impl ContextBuilder {
    /// Sets the user's SID and groups.
    pub fn user(mut self, sid: &str, groups: &[&str]) -> Self {
        self.0.user.sid = Some(sid.to_owned());
        self.0.user.groups = Some(groups.iter().map(|g| (*g).to_owned()).collect());
        self
    }
    /// Sets whether the user is an administrator.
    pub fn admin(mut self, is_admin: bool) -> Self {
        self.0.user.is_admin = Some(is_admin);
        self
    }
    /// Sets the device hostname.
    pub fn hostname(mut self, hostname: &str) -> Self {
        self.0.device.hostname = Some(hostname.to_owned());
        self
    }
    /// Sets the device tags.
    pub fn device_tags(mut self, tags: &[&str]) -> Self {
        self.0.device.tags = Some(tags.iter().map(|t| (*t).to_owned()).collect());
        self
    }
    /// Builds the [`EvaluationContext`].
    pub fn build(self) -> EvaluationContext {
        self.0
    }
}

/// Builder for a [`Subject`] (executable, empty context and variables by default).
#[derive(Debug)]
#[must_use]
pub struct SubjectBuilder<'a> {
    facts: &'a ObjectFacts,
    object_type: ObjectType,
    context: EvaluationContext,
    variables: PathVariables,
}

/// Starts a [`SubjectBuilder`] over `facts`.
pub fn subject<F: AsRef<ObjectFacts> + ?Sized>(facts: &F) -> SubjectBuilder<'_> {
    SubjectBuilder {
        facts: facts.as_ref(),
        object_type: ObjectType::Executable,
        context: EvaluationContext::new(),
        variables: PathVariables::new(),
    }
}

impl AsRef<ObjectFacts> for FactsBuilder {
    fn as_ref(&self) -> &ObjectFacts {
        &self.0
    }
}

impl<'a> SubjectBuilder<'a> {
    /// Sets the object type.
    pub fn object_type(mut self, object_type: ObjectType) -> Self {
        self.object_type = object_type;
        self
    }
    /// Sets the evaluation context.
    pub fn context(mut self, context: ContextBuilder) -> Self {
        self.context = context.build();
        self
    }
    /// Sets the path variables.
    pub fn variables(mut self, variables: PathVariables) -> Self {
        self.variables = variables;
        self
    }

    fn as_subject(&self) -> Subject<'_> {
        Subject {
            object_type: self.object_type,
            facts: self.facts,
            variables: &self.variables,
            context: &self.context,
        }
    }
    /// Evaluates the subject against `policy` in enforce mode with [`TRACE`].
    #[must_use]
    pub fn decide(&self, policy: &ValidatedPolicy) -> Decision {
        Evaluator::new(policy)
            .expect("a validated policy compiles")
            .evaluate(&self.as_subject(), TRACE)
    }
    /// Evaluates the subject in the policy's own mode with [`TRACE`].
    #[must_use]
    pub fn decide_in_mode(&self, policy: &ValidatedPolicy) -> Option<Decision> {
        self.decide_on(policy, &DeviceState::of(&policy.document().policy))
    }
    /// Evaluates the subject under `state` with [`TRACE`].
    #[must_use]
    pub fn decide_on(&self, policy: &ValidatedPolicy, state: &DeviceState) -> Option<Decision> {
        Evaluator::new(policy)
            .expect("a validated policy compiles")
            .evaluate_in(&self.as_subject(), state, TRACE)
    }
}

#[cfg(test)]
mod tests;
