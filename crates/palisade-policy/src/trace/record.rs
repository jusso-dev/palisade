//! Non-short-circuiting match-tree view used by the decision trace to explain every leaf.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::condition::{CompiledMatch, TreeError, Unparseable};
use crate::decision::RuleRef;
use crate::evaluate::{BuildError, Subject};
use crate::model::{
    Action, ActionKind, CaseSensitivityFamily, Criterion, Field, Match, Operator, Policy, Rule,
    RuleSet, UnknownAs,
};
use crate::ops::{CompiledCriterion, EvalContext, Note, Notes, Tri};
use crate::precedence::Spec;
use crate::scope::ScopeLibrary;

/// Three-valued result as serialized in a decision trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TriState {
    /// Criterion or group matched.
    Match,
    /// Criterion or group did not match.
    NoMatch,
    /// Required fact was missing or untrusted.
    Unknown,
}

impl From<Tri> for TriState {
    fn from(t: Tri) -> Self {
        match t {
            Tri::Match => Self::Match,
            Tri::NoMatch => Self::NoMatch,
            Tri::Unknown => Self::Unknown,
        }
    }
}

/// Pipeline stage a rule participates in (#35).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStage {
    /// Stage 1: mandatory deny rule set.
    MandatoryDeny,
    /// Stage 2: `ignore` exclusion rule.
    Exclusion,
    /// Stage 4: precedence-resolved allow or deny.
    Policy,
    /// `audit` annotation rule.
    Annotation,
    /// `trust_source` grant rule.
    TrustSource,
    /// Stage 5: post-allow attribute rule (#329).
    Attribute,
}

impl RuleStage {
    pub(crate) const fn of(set: &RuleSet, rule: &Rule) -> Option<Self> {
        if set.mandatory {
            return Some(Self::MandatoryDeny);
        }
        if rule.attribute {
            return match rule.action {
                Action::Deny(_) | Action::Audit {} => Some(Self::Attribute),
                _ => None,
            };
        }
        Some(match rule.action {
            Action::Ignore {} => Self::Exclusion,
            Action::Audit {} => Self::Annotation,
            Action::TrustSource(_) => Self::TrustSource,
            Action::Defer {} => return None,
            Action::Allow {}
            | Action::Deny(_)
            | Action::AllowContained(_)
            | Action::AllowElevated(_) => Self::Policy,
        })
    }
}

#[derive(Clone, Debug)]
enum Node {
    All(Vec<u32>),
    Any(Vec<u32>),
    Not(u32),
    Leaf(u32),
}

#[derive(Debug)]
pub(crate) struct Leaf<'p> {
    pub criterion: &'p Criterion,
    pub compiled: CompiledCriterion,
    pub pointer: String,
    pub negated: bool,
}

#[derive(Debug)]
pub(crate) struct TracedRule<'p> {
    pub set: &'p RuleSet,
    pub rule: &'p Rule,
    pub stage: RuleStage,
    pub spec: Spec,
    pub reference: RuleRef,
    unknown_as: UnknownAs,
    unparseable: Unparseable,
    nodes: Vec<Node>,
    pub leaves: Vec<Leaf<'p>>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LeafResult {
    pub raw: Tri,
    pub effective: Tri,
    pub notes: Notes,
}

impl LeafResult {
    pub fn satisfied(&self, negated: bool) -> bool {
        self.effective == if negated { Tri::NoMatch } else { Tri::Match }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RuleResult {
    pub type_applies: bool,
    pub tree: Tri,
    pub applies: bool,
    nodes: Vec<Tri>,
    pub leaves: Vec<LeafResult>,
}

impl<'p> TracedRule<'p> {
    pub fn build(
        policy: &Policy,
        set: &'p RuleSet,
        rule: &'p Rule,
        sets: &dyn ScopeLibrary,
    ) -> Result<Option<Self>, BuildError> {
        let Some(stage) = RuleStage::of(set, rule) else {
            return Ok(None);
        };
        let case_defaults = &policy.settings.case_sensitivity_defaults;
        let map_err = |errors| BuildError {
            rule_id: rule.id,
            errors,
        };
        CompiledMatch::compile_with_case_defaults(&rule.match_, case_defaults).map_err(map_err)?;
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
        let mut out = Self {
            set,
            rule,
            stage,
            spec: Spec::of(&rule.match_),
            reference: RuleRef::new(policy, set, rule),
            unknown_as,
            unparseable,
            nodes: Vec::new(),
            leaves: Vec::new(),
        };
        out.add(
            &rule.match_,
            "/match".to_owned(),
            false,
            sets,
            case_defaults,
        )
        .map_err(map_err)?;
        Ok(Some(out))
    }

    fn add(
        &mut self,
        node: &'p Match,
        pointer: String,
        negated: bool,
        sets: &dyn ScopeLibrary,
        case_defaults: &BTreeMap<CaseSensitivityFamily, bool>,
    ) -> Result<u32, Vec<TreeError>> {
        let entry = match node {
            Match::All(items) | Match::Any(items) => {
                let is_all = matches!(node, Match::All(_));
                let key = if is_all { "all" } else { "any" };
                let mut ids = Vec::with_capacity(items.len());
                for (i, child) in items.iter().enumerate() {
                    ids.push(self.add(
                        child,
                        format!("{pointer}/{key}/{i}"),
                        negated,
                        sets,
                        case_defaults,
                    )?);
                }
                if is_all {
                    Node::All(ids)
                } else {
                    Node::Any(ids)
                }
            }
            Match::Not(child) => Node::Not(self.add(
                child,
                format!("{pointer}/not"),
                !negated,
                sets,
                case_defaults,
            )?),
            Match::Ref(_) => {
                return Err(vec![TreeError::UnresolvedRef {
                    pointer: format!("{pointer}/ref"),
                }]);
            }
            Match::Criterion(c) => {
                let ptr = format!("{pointer}/criterion");
                let mut compiled = CompiledCriterion::compile_with_defaults(c, case_defaults)
                    .map_err(|errors| {
                        vec![TreeError::Criterion {
                            pointer: ptr.clone(),
                            errors,
                        }]
                    })?;
                compiled.bind_set(sets);
                self.leaves.push(Leaf {
                    criterion: c,
                    compiled,
                    pointer: ptr,
                    negated,
                });
                Node::Leaf(index(self.leaves.len() - 1))
            }
        };
        self.nodes.push(entry);
        Ok(index(self.nodes.len() - 1))
    }

    pub fn action(&self) -> ActionKind {
        self.rule.action.kind()
    }

    pub fn evaluate(&self, subject: &Subject<'_>) -> RuleResult {
        if !self.rule.object_types.is_empty()
            && !self.rule.object_types.contains(&subject.object_type)
        {
            return RuleResult {
                type_applies: false,
                tree: Tri::NoMatch,
                applies: false,
                nodes: Vec::new(),
                leaves: Vec::new(),
            };
        }
        let ctx = EvalContext {
            action: self.rule.action.kind(),
            variables: subject.variables,
            context: subject.context,
        };
        let mut nodes = vec![Tri::Unknown; self.nodes.len()];
        let leaves: Vec<LeafResult> = self
            .leaves
            .iter()
            .map(|leaf| {
                let e = leaf.compiled.eval_under(subject.facts, &ctx, leaf.negated);
                let favour = e.result == Tri::Unknown
                    && ((self.stage == RuleStage::MandatoryDeny
                        && leaf.compiled.safety_critical())
                        || (self.unparseable == Unparseable::FavourMatch
                            && e.notes.contains(Note::VersionUnparseable)));
                let effective = if favour {
                    Tri::from_bool(!leaf.negated)
                } else {
                    e.result
                };
                LeafResult {
                    raw: e.result,
                    effective,
                    notes: e.notes,
                }
            })
            .collect();
        for (i, node) in self.nodes.iter().enumerate() {
            nodes[i] = match node {
                Node::All(c) => c
                    .iter()
                    .fold(Tri::Match, |acc, &n| acc.and(nodes[n as usize])),
                Node::Any(c) => c
                    .iter()
                    .fold(Tri::NoMatch, |acc, &n| acc.or(nodes[n as usize])),
                Node::Not(n) => nodes[*n as usize].not(),
                Node::Leaf(l) => leaves[*l as usize].effective,
            };
        }
        let tree = nodes.last().copied().unwrap_or(Tri::Unknown);
        let applies = match tree {
            Tri::Match => true,
            Tri::Unknown => self.unknown_as == UnknownAs::Match,
            Tri::NoMatch => false,
        };
        RuleResult {
            type_applies: true,
            tree,
            applies,
            nodes,
            leaves,
        }
    }

    pub fn failing(&self, result: &RuleResult) -> Vec<(usize, Tri)> {
        let mut out = Vec::new();
        if result.type_applies && !self.nodes.is_empty() {
            self.collect_failing(index(self.nodes.len() - 1), Tri::Match, result, &mut out);
        }
        out.sort_by_key(|(leaf, _)| *leaf);
        out
    }

    fn collect_failing(&self, id: u32, want: Tri, r: &RuleResult, out: &mut Vec<(usize, Tri)>) {
        if r.nodes[id as usize] == want {
            return;
        }
        match &self.nodes[id as usize] {
            Node::All(children) | Node::Any(children) => {
                for &c in children {
                    self.collect_failing(c, want, r, out);
                }
            }
            Node::Not(child) => self.collect_failing(*child, want.not(), r, out),
            Node::Leaf(l) => out.push((*l as usize, want)),
        }
    }

    pub fn contributing(&self, result: &RuleResult) -> Vec<bool> {
        let mut out = vec![false; self.leaves.len()];
        if result.type_applies && !self.nodes.is_empty() {
            self.mark(index(self.nodes.len() - 1), result, &mut out);
        }
        out
    }

    fn mark(&self, id: u32, r: &RuleResult, out: &mut [bool]) {
        let mine = r.nodes[id as usize];
        match &self.nodes[id as usize] {
            Node::All(children) | Node::Any(children) => {
                for &c in children {
                    if r.nodes[c as usize] == mine {
                        self.mark(c, r, out);
                    }
                }
            }
            Node::Not(child) => self.mark(*child, r, out),
            Node::Leaf(l) => {
                if let Some(slot) = out.get_mut(*l as usize) {
                    *slot = true;
                }
            }
        }
    }

    pub fn anchor_matched(&self, result: &RuleResult) -> bool {
        self.leaves.iter().zip(&result.leaves).any(|(leaf, r)| {
            !leaf.negated
                && leaf.criterion.operator.is_positive()
                && leaf.criterion.field.strength().is_some()
                && r.effective == Tri::Match
        })
    }

    pub fn satisfied_count(&self, result: &RuleResult) -> usize {
        self.leaves
            .iter()
            .zip(&result.leaves)
            .filter(|(leaf, r)| r.satisfied(leaf.negated))
            .count()
    }
}

fn serde_name<T: Serialize + core::fmt::Debug>(v: T) -> String {
    match serde_json::to_value(&v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => format!("{v:?}"),
    }
}

pub(crate) fn field_name(field: Field) -> String {
    serde_name(field)
}

pub(crate) fn operator_name(operator: Operator) -> String {
    serde_name(operator)
}

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}
