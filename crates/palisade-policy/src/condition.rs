//! Match tree compilation and Kleene three-valued evaluation (#33).
//!
//! [`CompiledMatch`] flattens a [`Match`] into a bounded node arena so evaluation requires no
//! recursion limit. `all` short-circuits on `NoMatch`, `any` on `Match`, and `not` swaps them
//! while preserving `Unknown`. Deny rules may enable [`Unparseable::FavourMatch`] and mandatory
//! denies fail closed on `safety_critical` criteria via [`CompiledMatch::eval_mandatory`].

use std::collections::BTreeMap;

use crate::facts::ObjectFacts;
use crate::model::limits::{MAX_CRITERIA_PER_RULE, MAX_TREE_DEPTH};
use crate::model::{CaseSensitivityFamily, Match};
use crate::ops::{CompileError, CompiledCriterion, EvalContext, Note, Notes, Tri};
use crate::scope::ScopeLibrary;

/// Compiled arena representation of a [`Match`] tree.
#[derive(Clone, Debug)]
pub struct CompiledMatch {
    nodes: Vec<Node>,
    children: Vec<u32>,
    leaves: Vec<CompiledCriterion>,
}

#[derive(Clone, Copy, Debug)]
enum Node {
    All { start: u32, len: u32 },
    Any { start: u32, len: u32 },
    Not(u32),
    Leaf(u32),
}

/// Error produced when compiling a [`Match`] tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeError {
    /// Tree depth exceeds [`MAX_TREE_DEPTH`].
    TooDeep,
    /// Criterion count exceeds [`MAX_CRITERIA_PER_RULE`].
    TooManyCriteria,
    /// An `all` or `any` group has no children.
    EmptyGroup {
        /// JSON Pointer relative to the tree root.
        pointer: String,
    },
    /// Tree still contains an unresolved library reference (#37).
    UnresolvedRef {
        /// JSON Pointer relative to the tree root.
        pointer: String,
    },
    /// One criterion failed to compile.
    Criterion {
        /// JSON Pointer relative to the tree root.
        pointer: String,
        /// Criterion compilation errors.
        errors: Vec<CompileError>,
    },
}

impl core::fmt::Display for TreeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooDeep => write!(f, "the tree is nested more than {MAX_TREE_DEPTH} deep"),
            Self::TooManyCriteria => {
                write!(
                    f,
                    "the tree holds more than {MAX_CRITERIA_PER_RULE} criteria"
                )
            }
            Self::EmptyGroup { pointer } => {
                write!(f, "{pointer}: a group needs at least one condition")
            }
            Self::UnresolvedRef { pointer } => {
                write!(f, "{pointer}: a library reference was not resolved")
            }
            Self::Criterion { pointer, errors } => {
                write!(f, "{pointer}: ")?;
                for (i, e) in errors.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    match e.value {
                        Some(v) => write!(f, "value {v}: {}", e.kind)?,
                        None => write!(f, "{}", e.kind)?,
                    }
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for TreeError {}

/// How criteria with unparseable version facts are interpreted (#32, #35).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Unparseable {
    /// Treat unparseable versions as `Unknown` (default).
    #[default]
    Unknown,
    /// Favour matching (`Match`, or `NoMatch` under odd `not` depth) for deny `on_unparseable: match`.
    FavourMatch,
}

/// Result and diagnostic notes of evaluating a [`CompiledMatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeEvaluation {
    /// Three-valued evaluation result.
    pub result: Tri,
    /// Diagnostic notes collected from evaluated criteria.
    pub notes: Notes,
}

impl TreeEvaluation {
    /// Returns `true` iff `self.result == Tri::Match`.
    #[must_use]
    pub fn matches(&self) -> bool {
        self.result == Tri::Match
    }
}

impl CompiledMatch {
    /// Compiles `tree` with default case-sensitivity settings.
    ///
    /// # Errors
    ///
    /// Returns limit violations, empty groups, unresolved refs, or criterion compile errors.
    pub fn compile(tree: &Match) -> Result<Self, Vec<TreeError>> {
        Self::compile_with_case_defaults(tree, &BTreeMap::new())
    }

    /// Compiles `tree` applying `defaults` when criterion `case_sensitive` is unset (#328).
    ///
    /// # Errors
    ///
    /// As [`compile`](Self::compile).
    pub fn compile_with_case_defaults(
        tree: &Match,
        defaults: &BTreeMap<CaseSensitivityFamily, bool>,
    ) -> Result<Self, Vec<TreeError>> {
        let mut errors = Vec::new();
        if tree.depth() > MAX_TREE_DEPTH {
            errors.push(TreeError::TooDeep);
        }
        if leaf_count(tree) > MAX_CRITERIA_PER_RULE {
            errors.push(TreeError::TooManyCriteria);
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut out = Self {
            nodes: Vec::new(),
            children: Vec::new(),
            leaves: Vec::new(),
        };
        out.add(tree, String::new(), defaults, &mut errors);
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(errors)
        }
    }

    fn add(
        &mut self,
        node: &Match,
        pointer: String,
        defaults: &BTreeMap<CaseSensitivityFamily, bool>,
        errors: &mut Vec<TreeError>,
    ) -> u32 {
        let entry = match node {
            Match::All(items) | Match::Any(items) => {
                let is_all = matches!(node, Match::All(_));
                let key = if is_all { "all" } else { "any" };
                if items.is_empty() && !(pointer.is_empty() && is_all) {
                    errors.push(TreeError::EmptyGroup {
                        pointer: format!("{pointer}/{key}"),
                    });
                }
                let ids: Vec<u32> = items
                    .iter()
                    .enumerate()
                    .map(|(i, c)| self.add(c, format!("{pointer}/{key}/{i}"), defaults, errors))
                    .collect();
                let (start, len) = (index(self.children.len()), index(ids.len()));
                self.children.extend(ids);
                if is_all {
                    Node::All { start, len }
                } else {
                    Node::Any { start, len }
                }
            }
            Match::Not(c) => Node::Not(self.add(c, format!("{pointer}/not"), defaults, errors)),
            Match::Ref(_) => {
                errors.push(TreeError::UnresolvedRef {
                    pointer: format!("{pointer}/ref"),
                });
                Node::Leaf(u32::MAX)
            }
            Match::Criterion(c) => match CompiledCriterion::compile_with_defaults(c, defaults) {
                Ok(compiled) => {
                    self.leaves.push(compiled);
                    Node::Leaf(index(self.leaves.len() - 1))
                }
                Err(e) => {
                    errors.push(TreeError::Criterion {
                        pointer: format!("{pointer}/criterion"),
                        errors: e,
                    });
                    Node::Leaf(u32::MAX)
                }
            },
        };
        self.nodes.push(entry);
        index(self.nodes.len() - 1)
    }

    /// Returns compiled criteria in document order.
    #[must_use]
    pub fn criteria(&self) -> &[CompiledCriterion] {
        &self.leaves
    }

    /// Compiles `tree` and binds library hash sets from `sets` (#368).
    ///
    /// # Errors
    ///
    /// As [`compile`](Self::compile).
    pub fn compile_with(tree: &Match, sets: &dyn ScopeLibrary) -> Result<Self, Vec<TreeError>> {
        Self::compile_with_defaults(tree, sets, &BTreeMap::new())
    }

    /// Compiles `tree` with `defaults` and binds library hash sets from `sets` (#368, #328).
    ///
    /// # Errors
    ///
    /// As [`compile`](Self::compile).
    pub fn compile_with_defaults(
        tree: &Match,
        sets: &dyn ScopeLibrary,
        defaults: &BTreeMap<CaseSensitivityFamily, bool>,
    ) -> Result<Self, Vec<TreeError>> {
        let mut out = Self::compile_with_case_defaults(tree, defaults)?;
        out.bind_sets(sets);
        Ok(out)
    }

    /// Binds every library hash-set criterion from `sets` (#368).
    pub fn bind_sets(&mut self, sets: &dyn ScopeLibrary) {
        for leaf in &mut self.leaves {
            leaf.bind_set(sets);
        }
    }

    /// Evaluates the tree against `facts` and `ctx`.
    #[must_use]
    pub fn eval(&self, facts: &ObjectFacts, ctx: &EvalContext<'_>) -> TreeEvaluation {
        self.eval_with(facts, ctx, Unparseable::Unknown)
    }

    /// Evaluates the tree using `unparseable` for unparseable version facts.
    #[must_use]
    pub fn eval_with(
        &self,
        facts: &ObjectFacts,
        ctx: &EvalContext<'_>,
        unparseable: Unparseable,
    ) -> TreeEvaluation {
        self.eval_full(facts, ctx, unparseable, false)
    }

    /// Evaluates a mandatory-deny tree, failing closed on unknown `safety_critical` criteria (#32, #87).
    #[must_use]
    pub fn eval_mandatory(
        &self,
        facts: &ObjectFacts,
        ctx: &EvalContext<'_>,
        unparseable: Unparseable,
    ) -> TreeEvaluation {
        self.eval_full(facts, ctx, unparseable, true)
    }

    fn eval_full(
        &self,
        facts: &ObjectFacts,
        ctx: &EvalContext<'_>,
        unparseable: Unparseable,
        safety_critical: bool,
    ) -> TreeEvaluation {
        let mut eval = Eval {
            facts,
            ctx,
            unparseable,
            safety_critical,
            notes: Notes::default(),
        };
        let result = self.eval_node(index(self.nodes.len() - 1), false, &mut eval);
        TreeEvaluation {
            result,
            notes: eval.notes,
        }
    }

    fn eval_node(&self, id: u32, negated: bool, eval: &mut Eval<'_, '_>) -> Tri {
        match self.nodes[id as usize] {
            Node::All { start, len } => {
                let mut result = Tri::Match;
                for &child in self.group(start, len) {
                    result = result.and(self.eval_node(child, negated, eval));
                    if result == Tri::NoMatch {
                        break;
                    }
                }
                result
            }
            Node::Any { start, len } => {
                let mut result = Tri::NoMatch;
                for &child in self.group(start, len) {
                    result = result.or(self.eval_node(child, negated, eval));
                    if result == Tri::Match {
                        break;
                    }
                }
                result
            }
            Node::Not(child) => self.eval_node(child, !negated, eval).not(),
            Node::Leaf(leaf) => {
                let criterion = &self.leaves[leaf as usize];
                let e = criterion.eval_under(eval.facts, eval.ctx, negated);
                eval.notes.extend(e.notes);
                let favour = e.result == Tri::Unknown
                    && ((eval.safety_critical && criterion.safety_critical())
                        || (eval.unparseable == Unparseable::FavourMatch
                            && e.notes.contains(Note::VersionUnparseable)));
                if favour {
                    Tri::from_bool(!negated)
                } else {
                    e.result
                }
            }
        }
    }

    fn group(&self, start: u32, len: u32) -> &[u32] {
        &self.children[start as usize..(start + len) as usize]
    }
}

struct Eval<'f, 'c> {
    facts: &'f ObjectFacts,
    ctx: &'f EvalContext<'c>,
    unparseable: Unparseable,
    safety_critical: bool,
    notes: Notes,
}

fn leaf_count(tree: &Match) -> usize {
    let (mut count, mut stack) = (0usize, vec![tree]);
    while let Some(node) = stack.pop() {
        if matches!(node, Match::Criterion(_)) {
            count += 1;
        }
        stack.extend(node.children());
    }
    count
}

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
