//! Shared lifecycle edit for a human's entire selection against a known source.
use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use palisade_policy::{
    lifecycle::{BulkOp, ChangeSet, RuleLocation, bulk},
    model::{PolicyDocument, RuleId, Timestamp as PolicyTime},
};
use palisade_proto::events::Timestamp;

use super::{RuleActivity, RuleUsage};
use crate::problem::Problem;

pub(crate) fn draft(
    mut doc: PolicyDocument,
    rules: &BTreeSet<RuleId>,
    usage: &BTreeMap<RuleId, RuleUsage>,
    days: i64,
    now: Timestamp,
    actor: &str,
    reason: &str,
) -> Result<(PolicyDocument, ChangeSet), Problem> {
    let revision = doc.policy.revision.checked_add(1).ok_or_else(|| {
        Problem::for_status(StatusCode::CONFLICT).with_detail("Policy revision exhausted.")
    })?;
    let mut selected = Vec::new();
    for set in &doc.rule_sets {
        for rule in &set.rules {
            if rules.contains(&rule.id)
                && rule.enabled
                && !set.mandatory
                && usage
                    .get(&rule.id)
                    .is_some_and(|u| u.activity(days, now) == RuleActivity::Unused)
            {
                selected.push(RuleLocation {
                    rule_set_id: set.id,
                    rule_id: rule.id,
                });
            }
        }
    }
    if selected.is_empty() || selected.len() != rules.len() {
        return Err(Problem::for_status(StatusCode::CONFLICT).with_detail(
            "Selection includes a protected rule or a rule without sufficient evidence of inactivity."));
    }
    let at = PolicyTime(now.unix_micros().div_euclid(1_000_000));
    let change = bulk(&mut doc, &selected, &BulkOp::Retire, actor, reason, at)
        .map_err(|e| Problem::for_status(StatusCode::BAD_REQUEST).with_detail(e.to_string()))?;
    doc.policy.revision = revision;
    let draft = doc.validate().map_err(|_| {
        Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY)
            .with_detail("Retirement would produce an invalid policy.")
    })?;
    Ok((draft.into_document(), change))
}
