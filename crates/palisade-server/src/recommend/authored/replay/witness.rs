//! Evidence for each trust alternative in an enabled rule. An observation
//! counts only inside branches that matched that same attributed execution.
use super::{Problem, conflict};
use palisade_policy::{
    condition::CompiledMatch,
    facts::ObjectFacts,
    model::{CaseSensitivityFamily, Criterion, Field, Match, Operator},
    ops::{CompiledCriterion, EvalContext, Tri},
};
use std::collections::{BTreeMap, BTreeSet};

type Defaults = BTreeMap<CaseSensitivityFamily, bool>;

#[derive(Default)]
pub(super) struct Witness {
    criteria: Vec<(Field, CompiledCriterion)>,
    branches: Vec<(CompiledMatch, Witness)>,
}

impl Witness {
    pub(super) fn new(tree: &Match, defaults: &Defaults) -> Result<Self, Problem> {
        let mut witness = Self::default();
        witness.collect(tree, false, defaults)?;
        Ok(witness)
    }

    fn collect(&mut self, tree: &Match, negated: bool, defaults: &Defaults) -> Result<(), Problem> {
        match tree {
            Match::Not(child) => self.collect(child, !negated, defaults)?,
            Match::All(children) | Match::Any(children) => {
                let alternatives = matches!(tree, Match::Any(_)) != negated;
                for child in children {
                    if alternatives {
                        let gate = if negated {
                            Match::Not(Box::new(child.clone()))
                        } else {
                            child.clone()
                        };
                        let gate = CompiledMatch::compile_with_case_defaults(&gate, defaults)
                            .map_err(|_| conflict("invalid stored trust alternative"))?;
                        let mut branch = Self::default();
                        branch.collect(child, negated, defaults)?;
                        self.branches.push((gate, branch));
                    } else {
                        self.collect(child, negated, defaults)?;
                    }
                }
            }
            Match::Criterion(c) if c.operator.is_positive() != negated => {
                let mut criterion = c.clone();
                criterion.operator = c.operator.positive();
                // Ranges and all_of must be observed together. Each alternative
                // of an any-value comparison needs its own witness.
                if c.values.len() > 1
                    && criterion.value_count().0 == 1
                    && criterion.operator != Operator::AllOf
                {
                    for value in &c.values {
                        criterion.values = vec![value.clone()];
                        self.require(&criterion, defaults)?;
                    }
                } else {
                    self.require(&criterion, defaults)?;
                }
            }
            Match::Criterion(_) => {}
            Match::Ref(_) => return Err(conflict("unresolved rule fragment")),
        }
        Ok(())
    }

    fn require(&mut self, criterion: &Criterion, defaults: &Defaults) -> Result<(), Problem> {
        let compiled = CompiledCriterion::compile_with_defaults(criterion, defaults)
            .map_err(|_| conflict("invalid stored trust criterion"))?;
        self.criteria.push((criterion.field, compiled));
        Ok(())
    }

    pub(super) fn observe(&mut self, facts: &ObjectFacts, context: &EvalContext<'_>) -> bool {
        self.criteria
            .retain(|(_, c)| c.eval(facts, context).result != Tri::Match);
        self.branches.retain_mut(|(gate, branch)| {
            !gate.eval(facts, context).matches() || !branch.observe(facts, context)
        });
        self.criteria.is_empty() && self.branches.is_empty()
    }

    pub(super) fn missing(&self, gaps: &mut BTreeSet<&'static str>) {
        for (field, _) in &self.criteria {
            gaps.insert(match field {
                Field::HashSha256 | Field::ParentHashSha256 | Field::GrandparentHashSha256 => {
                    "unobserved_authored_hash"
                }
                _ => "unobserved_authored_criterion",
            });
        }
        for (_, branch) in &self.branches {
            gaps.insert("unobserved_authored_alternative");
            branch.missing(gaps);
        }
    }
}
