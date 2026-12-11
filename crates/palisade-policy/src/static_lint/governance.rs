//! Governance lint pass (`PAL3001`–`PAL3008`; `PAL3009` is emitted during
//! inline suppression validation in `profiles.rs`) (#191).

#![forbid(unsafe_code)]

use crate::lifecycle::is_exception;
use crate::model::lifecycle::DAY_SECS;
use crate::model::lifecycle::limits::{MAX_EXCEPTION_DAYS, REVIEW_PERIOD_DAYS};
use crate::model::{ActionKind, Rule};

use super::{LintCheck, LintEnv, RawDiagnostic};

/// Default staleness threshold in days (`PAL3008`).
pub const DEFAULT_STALE_DAYS: u32 = 180;

/// Governance pass implementing `PAL3001`–`PAL3008`.
pub struct GovernancePass;

impl LintCheck for GovernancePass {
    fn check(&self, env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
        let now = env.ctx.now;
        let today = now.date();
        let stale_days = env
            .fleet()
            .map(|f| f.stale_threshold_days)
            .filter(|&d| d > 0)
            .unwrap_or(DEFAULT_STALE_DAYS);

        for (set_idx, set) in env.doc.rule_sets.iter().enumerate() {
            for (rule_idx, rule) in set.rules.iter().enumerate() {
                if !rule.enabled {
                    continue;
                }

                // PAL3008: stale rule (applies to any rule with server hit telemetry).
                if let Some(fleet) = env.fleet()
                    && let Some(hit) = fleet.rule_hits.get(&rule.id)
                {
                    let is_stale = match hit.last_hit_at {
                        None => hit.days_observed >= stale_days,
                        Some(last) => {
                            now.0.saturating_sub(last.0) >= i64::from(stale_days) * DAY_SECS
                        }
                    };
                    if is_stale {
                        out.push(
                            RawDiagnostic::new(
                                "PAL3008",
                                format!(
                                    "rule `{}` has had no execution hits in at least {stale_days} days",
                                    rule.name
                                ),
                            )
                            .on_rule(set.id, rule.id, set_idx, rule_idx),
                        );
                    }
                }

                let exception = rule.metadata.exception || is_exception(rule);
                if !requires_governance_metadata(rule, exception) {
                    continue;
                }

                // PAL3001: missing owner.
                if is_blank(rule.metadata.owner.as_deref()) {
                    out.push(
                        RawDiagnostic::new(
                            "PAL3001",
                            format!("rule `{}` is missing `metadata.owner`", rule.name),
                        )
                        .on_rule(set.id, rule.id, set_idx, rule_idx),
                    );
                }

                // PAL3002: missing justification.
                if is_blank(rule.metadata.justification.as_deref()) {
                    out.push(
                        RawDiagnostic::new(
                            "PAL3002",
                            format!("rule `{}` is missing `metadata.justification`", rule.name),
                        )
                        .on_rule(set.id, rule.id, set_idx, rule_idx),
                    );
                }

                // PAL3003: missing ticket reference.
                if is_blank(rule.metadata.ticket_ref.as_deref()) {
                    out.push(
                        RawDiagnostic::new(
                            "PAL3003",
                            format!("rule `{}` is missing `metadata.ticket_ref`", rule.name),
                        )
                        .on_rule(set.id, rule.id, set_idx, rule_idx),
                    );
                }

                // PAL3004 / PAL3005 / PAL3006: review date checks.
                match rule.metadata.review_by {
                    None => {
                        out.push(
                            RawDiagnostic::new(
                                "PAL3004",
                                format!("rule `{}` is missing `metadata.review_by`", rule.name),
                            )
                            .on_rule(set.id, rule.id, set_idx, rule_idx),
                        );
                    }
                    Some(review_date) => {
                        if review_date < today {
                            out.push(
                                RawDiagnostic::new(
                                    "PAL3005",
                                    format!(
                                        "rule `{}` review date {review_date} is overdue (today is {today})",
                                        rule.name
                                    ),
                                )
                                .on_rule(set.id, rule.id, set_idx, rule_idx),
                            );
                        }
                        let anchor = rule
                            .metadata
                            .approved_at
                            .or(rule.metadata.created_at)
                            .map_or(today, |ts| ts.date());
                        if review_date.0.saturating_sub(anchor.0) > REVIEW_PERIOD_DAYS {
                            out.push(
                                RawDiagnostic::new(
                                    "PAL3006",
                                    format!(
                                        "rule `{}` review date {review_date} is more than 1 year after {anchor}",
                                        rule.name
                                    ),
                                )
                                .on_rule(set.id, rule.id, set_idx, rule_idx),
                            );
                        }
                    }
                }

                // PAL3007: exception completeness (scope, compensating controls, risk, approver, expiry <= 1y).
                if exception {
                    let mut missing = Vec::new();
                    if rule.scope.as_deref().is_none_or(|s| !s.has_dimension()) {
                        missing.push("scope");
                    }
                    if is_blank(rule.metadata.compensating_controls.as_deref()) {
                        missing.push("compensating_controls");
                    }
                    if rule.metadata.risk_rating.is_none() {
                        missing.push("risk_rating");
                    }
                    if is_blank(rule.metadata.approved_by.as_deref()) {
                        missing.push("approved_by");
                    }
                    let anchor_ts = rule
                        .metadata
                        .approved_at
                        .or(rule.metadata.created_at)
                        .unwrap_or(now);
                    match rule.expires_at {
                        None => missing.push("expires_at"),
                        Some(exp)
                            if exp.0.saturating_sub(anchor_ts.0)
                                > MAX_EXCEPTION_DAYS * DAY_SECS =>
                        {
                            missing.push("expires_at<=1y");
                        }
                        Some(_) => {}
                    }
                    if !missing.is_empty() {
                        out.push(
                            RawDiagnostic::new(
                                "PAL3007",
                                format!(
                                    "exception rule `{}` is missing or violates required fields: {}",
                                    rule.name,
                                    missing.join(", ")
                                ),
                            )
                            .on_rule(set.id, rule.id, set_idx, rule_idx),
                        );
                    }
                }
            }
        }
    }
}

fn requires_governance_metadata(rule: &Rule, is_exc: bool) -> bool {
    is_exc
        || matches!(
            rule.action.kind(),
            ActionKind::Allow
                | ActionKind::AllowContained
                | ActionKind::AllowElevated
                | ActionKind::TrustSource
                | ActionKind::Ignore
        )
}

fn is_blank(value: Option<&str>) -> bool {
    value.is_none_or(|s| s.trim().is_empty())
}
