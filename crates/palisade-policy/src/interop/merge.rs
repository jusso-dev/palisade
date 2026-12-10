//! Merging an imported draft into an existing document (#194).
//!
//! - **merge** (the default) adds the draft's rules and updates the ones
//!   that already exist: a rule matches an existing one by stable ID, or,
//!   when no ID matches, by match equivalence (the same match tree, object
//!   types and action).
//! - **replace** replaces the rules of every rule set the draft targets.
//!
//! A draft rule set targets the existing rule set with the same ID, or
//! else the same name; a draft rule set with no target is added. The
//! [`ChangeSet`] lists what was created, updated and removed, so a dry run
//! can report it without writing anything. The merged document is
//! validated and its revision raised by one.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{DraftFinding, ImportError};
use crate::model::{PolicyDocument, Rule, RuleId, RuleSet, RuleSetId};

/// How the draft is combined with the existing document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMode {
    /// Add new rules and update matching ones.
    #[default]
    Merge,
    /// Replace the targeted rule sets' rules entirely.
    Replace,
}

/// One change to one rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleChange {
    /// The rule set.
    pub rule_set: RuleSetId,
    /// The rule.
    pub rule: RuleId,
    /// The rule's name.
    pub name: String,
}

/// What a merge changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeSet {
    /// Rule sets added.
    pub created_rule_sets: Vec<RuleSetId>,
    /// Rules added.
    pub created: Vec<RuleChange>,
    /// Rules whose content changed.
    pub updated: Vec<RuleChange>,
    /// Rules that matched and did not change.
    pub unchanged: usize,
    /// Rules removed (replace mode).
    pub removed: Vec<RuleChange>,
}

impl ChangeSet {
    /// Whether nothing changes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.created_rule_sets.is_empty()
            && self.created.is_empty()
            && self.updated.is_empty()
            && self.removed.is_empty()
    }
}

/// The match-equivalence key of a rule: its match tree, object types and
/// action, as canonical JSON.
fn equivalence(rule: &Rule) -> String {
    let mut types: Vec<String> = rule.object_types.iter().map(ToString::to_string).collect();
    types.sort();
    let tree = serde_json::to_string(&rule.match_).unwrap_or_default();
    let action = serde_json::to_string(&rule.action).unwrap_or_default();
    format!("{tree}|{}|{action}", types.join(","))
}

fn change(set: RuleSetId, r: &Rule) -> RuleChange {
    RuleChange {
        rule_set: set,
        rule: r.id,
        name: r.name.clone(),
    }
}

/// Merges `draft` into `existing` and returns the result and its changes.
/// The result validates.
///
/// # Errors
///
/// Returns [`ImportError::Invalid`] if the merged document does not
/// validate, for example because the draft's rules collide with another
/// rule set's IDs (use regenerated IDs) or exceed a limit.
pub fn merge(
    existing: &PolicyDocument,
    draft: &PolicyDocument,
    mode: MergeMode,
) -> Result<(PolicyDocument, ChangeSet), ImportError> {
    let mut out = existing.clone();
    let mut changes = ChangeSet::default();
    for dset in &draft.rule_sets {
        let target = out
            .rule_sets
            .iter()
            .position(|s| s.id == dset.id)
            .or_else(|| out.rule_sets.iter().position(|s| s.name == dset.name));
        let Some(ti) = target else {
            changes.created_rule_sets.push(dset.id);
            for r in &dset.rules {
                changes.created.push(change(dset.id, r));
            }
            out.rule_sets.push(dset.clone());
            if !out.policy.rule_sets.contains(&dset.id) {
                out.policy.rule_sets.push(dset.id);
            }
            continue;
        };
        let tset: &mut RuleSet = &mut out.rule_sets[ti];
        let tid = tset.id;
        match mode {
            MergeMode::Replace => {
                let new_ids: BTreeMap<RuleId, &Rule> =
                    dset.rules.iter().map(|r| (r.id, r)).collect();
                for r in &tset.rules {
                    match new_ids.get(&r.id) {
                        Some(n) if *n == r => changes.unchanged += 1,
                        Some(_) => changes.updated.push(change(tid, r)),
                        None => changes.removed.push(change(tid, r)),
                    }
                }
                for r in &dset.rules {
                    if !tset.rules.iter().any(|o| o.id == r.id) {
                        changes.created.push(change(tid, r));
                    }
                }
                tset.rules.clone_from(&dset.rules);
            }
            MergeMode::Merge => {
                for r in &dset.rules {
                    let by_id = tset.rules.iter().position(|o| o.id == r.id);
                    let pos = by_id.or_else(|| {
                        let key = equivalence(r);
                        tset.rules.iter().position(|o| equivalence(o) == key)
                    });
                    match pos {
                        Some(p) => {
                            let mut updated = r.clone();
                            // Keep the existing stable ID when matched by
                            // equivalence, so reporting history follows it.
                            updated.id = tset.rules[p].id;
                            if tset.rules[p] == updated {
                                changes.unchanged += 1;
                            } else {
                                changes.updated.push(change(tid, &updated));
                                tset.rules[p] = updated;
                            }
                        }
                        None => {
                            changes.created.push(change(tid, r));
                            tset.rules.push(r.clone());
                        }
                    }
                }
            }
        }
    }
    if !changes.is_empty() {
        out.policy.revision = out.policy.revision.saturating_add(1);
    }
    match out.clone().validate() {
        Ok(_) => Ok((out, changes)),
        Err(errors) => Err(ImportError::Invalid(
            errors
                .iter()
                .map(DraftFinding::from)
                .filter(|f| f.severity == "error")
                .collect(),
        )),
    }
}
