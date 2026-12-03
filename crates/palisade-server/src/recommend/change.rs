//! Turning accepted recommendations into a policy change (#75), and back.
//!
//! An accepted rule never edits a published policy in place. [`with_rules`]
//! takes the published document and returns a **draft**: a copy at the
//! next revision with the rules added to the tenant's recommended-rules
//! allowlist (made if there is none), validated with `palisade-policy`.
//! The draft then goes through the normal publish path (analysis gate,
//! signing, distribution) like any other edit.
//!
//! [`revert`] is the forward change that undoes an applied one: a new draft
//! without the rules it added, and without the rule set if it made one and
//! the set is now empty. Reverting the latest change gives back the
//! previous document exactly, apart from the revision.

use std::collections::BTreeSet;

use palisade_policy::model::{
    Action, Metadata, PolicyDocument, Rule, RuleId, RuleSet, RuleSetId, RuleSetKind,
};
use palisade_policy::validate::ValidationError;
use palisade_proto::events::Uuid7;
use serde::{Deserialize, Serialize};

/// The name of the allowlist accepted recommendations go into.
pub const RECOMMENDED_SET: &str = "Recommended rules";

/// The tag on that allowlist, which is how it is found again.
pub const RECOMMENDED_TAG: &str = "palisade:recommended";

/// Why a change could not be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeError {
    /// A rule to add is not an allow rule.
    NotAnAllow(RuleId),
    /// A rule to add has the ID of a rule the policy already has.
    Duplicate(RuleId),
    /// The selected set is absent, inactive, protected or not an allowlist.
    Allowlist(RuleSetId),
    /// The draft does not validate.
    Invalid(Vec<String>),
    /// The policy is at the last revision.
    Revision,
}

impl std::fmt::Display for ChangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnAllow(id) => write!(f, "rule {id} is not an allow rule"),
            Self::Duplicate(id) => write!(f, "the policy already has a rule {id}"),
            Self::Allowlist(id) => write!(f, "rule set {id} is not an active, writable allowlist"),
            Self::Invalid(e) => write!(f, "the draft does not validate: {}", e.join("; ")),
            Self::Revision => f.write_str("the policy is at its last revision"),
        }
    }
}

impl std::error::Error for ChangeError {}

/// A draft and what changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChange {
    /// The revision the draft was made from.
    pub base_revision: u64,
    /// The draft, at `base_revision + 1`. Not published.
    pub document: PolicyDocument,
    /// Rules added.
    pub added: Vec<RuleId>,
    /// Rules removed.
    pub removed: Vec<RuleId>,
    /// The recommended-rules allowlist, if this change made it.
    pub created_set: Option<RuleSetId>,
}

fn is_recommended_set(s: &RuleSet) -> bool {
    s.kind == RuleSetKind::Allowlist
        && !s.mandatory
        && !s.read_only
        && s.metadata.tags.iter().any(|t| t == RECOMMENDED_TAG)
}

fn rule_ids(doc: &PolicyDocument) -> BTreeSet<RuleId> {
    doc.rule_sets
        .iter()
        .flat_map(|s| s.rules.iter().map(|r| r.id))
        .collect()
}

fn invalid(errs: Vec<ValidationError>) -> ChangeError {
    ChangeError::Invalid(errs.into_iter().map(|e| e.to_string()).collect())
}

/// A draft of `doc` at the next revision with `add` in the recommended-rules
/// allowlist and the rules in `remove` gone from every rule set that is not
/// mandatory or read-only. `new_id` names the allowlist if it is made.
///
/// # Errors
///
/// [`ChangeError`]: a rule to add that is not an allow or whose ID is
/// taken, or a draft that does not validate.
pub fn with_rules(
    doc: &PolicyDocument,
    add: &[Rule],
    remove: &[RuleId],
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<PolicyChange, ChangeError> {
    with_placement(doc, add, remove, |_| None, new_id)
}

pub(crate) fn allowlist_position(
    doc: &PolicyDocument,
    id: RuleSetId,
) -> Result<usize, ChangeError> {
    doc.rule_sets
        .iter()
        .position(|s| {
            s.id == id
                && s.kind == RuleSetKind::Allowlist
                && !s.mandatory
                && !s.read_only
                && doc.policy.rule_sets.contains(&id)
        })
        .ok_or(ChangeError::Allowlist(id))
}

/// Place each rule into its reviewed destination. Unspecified rules use the recommended set.
pub(crate) fn with_placement(
    doc: &PolicyDocument,
    add: &[Rule],
    remove: &[RuleId],
    destination: impl Fn(RuleId) -> Option<RuleSetId>,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<PolicyChange, ChangeError> {
    let existing = rule_ids(doc);
    let mut seen = BTreeSet::new();
    for r in add {
        if !matches!(r.action, Action::Allow {}) {
            return Err(ChangeError::NotAnAllow(r.id));
        }
        if existing.contains(&r.id) && !remove.contains(&r.id) || !seen.insert(r.id) {
            return Err(ChangeError::Duplicate(r.id));
        }
    }
    let mut draft = doc.clone();
    draft.policy.revision = doc
        .policy
        .revision
        .checked_add(1)
        .ok_or(ChangeError::Revision)?;
    let gone: BTreeSet<RuleId> = remove.iter().copied().collect();
    let mut removed = Vec::new();
    for set in draft
        .rule_sets
        .iter_mut()
        .filter(|s| !s.mandatory && !s.read_only)
    {
        set.rules.retain(|r| {
            let drop = gone.contains(&r.id);
            if drop {
                removed.push(r.id);
            }
            !drop
        });
    }
    let mut created_set = None;
    let mut unplaced = Vec::new();
    for rule in add {
        if let Some(id) = destination(rule.id) {
            let index = allowlist_position(&draft, id)?;
            draft.rule_sets[index].rules.push(rule.clone());
        } else {
            unplaced.push(rule.clone());
        }
    }
    if !unplaced.is_empty() {
        // Reusing an inactive set would leave every new rule unreachable.
        // Activating that set could also enable unrelated historical rules.
        let at = match draft
            .rule_sets
            .iter()
            .position(|set| is_recommended_set(set) && draft.policy.rule_sets.contains(&set.id))
        {
            Some(i) => i,
            None => {
                let id = RuleSetId(new_id());
                created_set = Some(id);
                draft.rule_sets.push(RuleSet {
                    id,
                    name: RECOMMENDED_SET.to_owned(),
                    description: Some(
                        "Allow rules accepted from recommendations (#75).".to_owned(),
                    ),
                    version: None,
                    kind: RuleSetKind::Allowlist,
                    mandatory: false,
                    os: palisade_policy::model::Os::default(),
                    read_only: false,
                    hidden: false,
                    mode_override: None,
                    allow_child_suppress: None,
                    category_path: None,
                    band: 0,
                    rules: Vec::new(),
                    metadata: Metadata {
                        tags: vec![RECOMMENDED_TAG.to_owned()],
                        ..Metadata::default()
                    },
                });
                draft.policy.rule_sets.push(id);
                draft.rule_sets.len() - 1
            }
        };
        if let Some(set) = draft.rule_sets.get_mut(at) {
            set.rules.extend(unplaced);
        }
    }
    let draft = draft.validate().map_err(invalid)?.into_document();
    removed.sort();
    Ok(PolicyChange {
        base_revision: doc.policy.revision,
        document: draft,
        added: add.iter().map(|r| r.id).collect(),
        removed,
        created_set,
    })
}

/// The forward change that undoes `applied` on `doc` (the policy now in
/// force, which may have moved on since): the rules it added are removed,
/// and the allowlist it made is removed too if nothing else is in it.
///
/// # Errors
///
/// [`ChangeError::Invalid`] if the draft does not validate.
pub fn revert(
    doc: &PolicyDocument,
    applied: &PolicyChange,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<PolicyChange, ChangeError> {
    let mut change = with_rules(doc, &[], &applied.added, new_id)?;
    if let Some(set) = applied.created_set {
        let empty = change
            .document
            .rule_sets
            .iter()
            .any(|s| s.id == set && s.rules.is_empty());
        if empty {
            change.document.rule_sets.retain(|s| s.id != set);
            change.document.policy.rule_sets.retain(|s| *s != set);
            change.document = change.document.validate().map_err(invalid)?.into_document();
        }
    }
    Ok(change)
}

#[cfg(test)]
mod tests;
