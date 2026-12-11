//! The elevation phase (#151): runs after the execution decision, chooses
//! one elevation rule and returns the token, the gates and the trace.
//!
//! Hard invariant: elevation never turns an execution block into a run. In
//! [`ExecutionCoupling::Coupled`] mode the application must be explicitly
//! allowed before any elevation rule is evaluated; in
//! [`ExecutionCoupling::OutOfBand`] mode the rules are evaluated for the
//! trace, and an execution block still wins.

use core::cmp::Ordering;

use serde::Serialize;

use super::matcher::{LaunchFacts, MatcherMiss, ScopeFacts, match_file, scope_matches};
use super::model::{
    DEFAULT_TOKEN_PROFILE, ElevationAction, ElevationPolicy, ElevationPrecedence, ElevationRule,
    ExecutionCoupling, LaunchSource, STANDARD_TOKEN_PROFILE,
};
use crate::model::Timestamp;

/// What the execution phase (E02) decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionVerdict {
    /// An execution rule explicitly allows it.
    Allowed,
    /// It runs because nothing blocks it (default allow or audit mode).
    DefaultAllowed,
    /// It does not run.
    Denied,
}

/// The effect of the elevation phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationOutcome {
    /// No change: the native OS path applies.
    NoChange,
    /// Runs with the decision's token profile.
    Elevated,
    /// Elevates after a just-in-time approval.
    PendingApproval,
    /// Runs with the standard token, administrator rights removed.
    Deelevated,
    /// Runs, but never elevated.
    ElevationBlocked,
    /// The execution phase blocks it; elevation does not apply.
    ExecutionDenied,
    /// Coupled mode, and no execution rule explicitly allows it.
    NotAllowlisted,
    /// The built-in protection rule refused to elevate it.
    Protected,
}

/// Why the built-in protection rule refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    /// Palisade binaries are never elevated.
    PalisadeBinary,
    /// The requester's session is locked or disconnected.
    SessionLocked,
}

/// What happened to one rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "verdict", content = "detail")]
pub enum RuleVerdict {
    /// The rule is disabled.
    Disabled,
    /// The rule expired.
    Expired,
    /// The rule's container scope did not match.
    ContainerOutOfScope,
    /// The rule's own scope did not match.
    OutOfScope,
    /// The rule's matcher did not match.
    NoMatch(MatcherMiss),
    /// An `on_demand_elevate` rule, and the user did not choose the verb.
    NeedsOnDemandVerb,
    /// The rule matched and won.
    Winner,
    /// The rule matched and lost to this rule.
    Overridden(String),
}

/// One rule in the trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleTrace {
    /// The container it is in.
    pub container_id: String,
    /// The rule.
    pub rule_id: String,
    /// What happened.
    pub verdict: RuleVerdict,
}

/// Why the decision is what it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ElevationTrace {
    /// The execution phase's verdict.
    pub execution: ExecutionVerdict,
    /// The policy's precedence model.
    pub precedence: ElevationPrecedence,
    /// The policy's execution coupling.
    pub coupling: ExecutionCoupling,
    /// Every rule evaluated, in policy order.
    pub rules: Vec<RuleTrace>,
    /// The rule that matched but was set aside because execution blocks the
    /// launch (out-of-band mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed_by_execution: Option<String>,
    /// The built-in protection that applied, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection: Option<Protection>,
}

/// The elevation phase's result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ElevationDecision {
    /// The effect.
    pub outcome: ElevationOutcome,
    /// The winning rule's action.
    pub action: Option<ElevationAction>,
    /// The winning rule.
    pub rule_id: Option<String>,
    /// The effective token profile; `None` leaves the token alone.
    pub token_profile_id: Option<String>,
    /// The prompt the user must complete first.
    pub prompt_id: Option<String>,
    /// A just-in-time approval is required first.
    pub approval_required: bool,
    /// The child-process inheritance policy.
    pub children: Option<String>,
    /// The process hardening profile.
    pub hardening: Option<String>,
    /// Why.
    pub trace: ElevationTrace,
}

struct Candidate<'a> {
    index: usize,
    rule: &'a ElevationRule,
}

fn rule_verdict(
    rule: &ElevationRule,
    container_in_scope: bool,
    launch: &LaunchFacts,
    scope: &ScopeFacts,
    now: Timestamp,
) -> Option<RuleVerdict> {
    if !rule.enabled {
        return Some(RuleVerdict::Disabled);
    }
    if rule.expires_at.is_some_and(|t| t <= now) {
        return Some(RuleVerdict::Expired);
    }
    if !container_in_scope {
        return Some(RuleVerdict::ContainerOutOfScope);
    }
    if rule
        .scope
        .as_ref()
        .is_some_and(|f| !scope_matches(f, scope, now))
    {
        return Some(RuleVerdict::OutOfScope);
    }
    if let Err(miss) = match_file(&rule.matcher, launch) {
        return Some(RuleVerdict::NoMatch(miss));
    }
    if rule.action == ElevationAction::OnDemandElevate
        && launch.launch_source != LaunchSource::OnDemand
    {
        return Some(RuleVerdict::NeedsOnDemandVerb);
    }
    None
}

fn band_order(a: &Candidate<'_>, b: &Candidate<'_>) -> Ordering {
    (a.rule.priority, a.rule.action.rank(), &a.rule.id, a.index).cmp(&(
        b.rule.priority,
        b.rule.action.rank(),
        &b.rule.id,
        b.index,
    ))
}

/// Runs the elevation phase for `launch` by the user and device in `scope`
/// at `now`, after the execution phase decided `execution`.
#[must_use]
pub fn evaluate(
    policy: &ElevationPolicy,
    execution: ExecutionVerdict,
    launch: &LaunchFacts,
    scope: &ScopeFacts,
    now: Timestamp,
) -> ElevationDecision {
    let mut trace = ElevationTrace {
        execution,
        precedence: policy.precedence,
        coupling: policy.coupling,
        rules: Vec::new(),
        suppressed_by_execution: None,
        protection: None,
    };
    let refuse = |outcome, trace| ElevationDecision {
        outcome,
        action: None,
        rule_id: None,
        token_profile_id: None,
        prompt_id: None,
        approval_required: false,
        children: None,
        hardening: None,
        trace,
    };
    if policy.coupling == ExecutionCoupling::Coupled {
        match execution {
            ExecutionVerdict::Allowed => {}
            ExecutionVerdict::DefaultAllowed => {
                return refuse(ElevationOutcome::NotAllowlisted, trace);
            }
            ExecutionVerdict::Denied => return refuse(ElevationOutcome::ExecutionDenied, trace),
        }
    }

    let mut candidates = Vec::new();
    for container in &policy.containers {
        let container_in_scope = container
            .scope
            .as_ref()
            .is_none_or(|f| scope_matches(f, scope, now));
        for rule in &container.rules {
            let verdict = rule_verdict(rule, container_in_scope, launch, scope, now);
            if verdict.is_none() {
                candidates.push(Candidate {
                    index: trace.rules.len(),
                    rule,
                });
            }
            trace.rules.push(RuleTrace {
                container_id: container.id.clone(),
                rule_id: rule.id.clone(),
                verdict: verdict.unwrap_or(RuleVerdict::Winner),
            });
        }
    }
    if policy.precedence == ElevationPrecedence::PriorityBands {
        candidates.sort_by(band_order);
    }
    let Some(winner) = candidates.first() else {
        let outcome = if execution == ExecutionVerdict::Denied {
            ElevationOutcome::ExecutionDenied
        } else {
            ElevationOutcome::NoChange
        };
        return refuse(outcome, trace);
    };
    let rule = winner.rule;
    for loser in &candidates[1..] {
        trace.rules[loser.index].verdict = RuleVerdict::Overridden(rule.id.clone());
    }
    if execution == ExecutionVerdict::Denied {
        trace.suppressed_by_execution = Some(rule.id.clone());
        return refuse(ElevationOutcome::ExecutionDenied, trace);
    }

    let mut outcome = match rule.action {
        ElevationAction::Elevate | ElevationAction::OnDemandElevate => ElevationOutcome::Elevated,
        ElevationAction::ElevateIfRequired if launch.requires_elevation() => {
            ElevationOutcome::Elevated
        }
        ElevationAction::ElevateIfRequired | ElevationAction::Passive => ElevationOutcome::NoChange,
        ElevationAction::Request => ElevationOutcome::PendingApproval,
        ElevationAction::EnforceDefault | ElevationAction::DropAdmin => {
            ElevationOutcome::Deelevated
        }
        ElevationAction::BlockElevation => ElevationOutcome::ElevationBlocked,
    };
    if matches!(
        outcome,
        ElevationOutcome::Elevated | ElevationOutcome::PendingApproval
    ) {
        trace.protection = if launch.palisade_binary {
            Some(Protection::PalisadeBinary)
        } else if scope.session_locked {
            Some(Protection::SessionLocked)
        } else {
            None
        };
        if trace.protection.is_some() {
            outcome = ElevationOutcome::Protected;
        }
    }
    let elevating = matches!(
        outcome,
        ElevationOutcome::Elevated | ElevationOutcome::PendingApproval
    );
    let token_profile_id = match outcome {
        ElevationOutcome::Elevated | ElevationOutcome::PendingApproval => Some(
            rule.token_profile_id
                .clone()
                .unwrap_or_else(|| DEFAULT_TOKEN_PROFILE.to_owned()),
        ),
        ElevationOutcome::Deelevated
        | ElevationOutcome::ElevationBlocked
        | ElevationOutcome::Protected => Some(STANDARD_TOKEN_PROFILE.to_owned()),
        _ => None,
    };
    let when = |v: &Option<String>| if elevating { v.clone() } else { None };
    ElevationDecision {
        outcome,
        action: Some(rule.action),
        rule_id: Some(rule.id.clone()),
        token_profile_id,
        prompt_id: when(&rule.prompt_id),
        approval_required: outcome == ElevationOutcome::PendingApproval,
        children: when(&rule.children),
        hardening: when(&rule.hardening),
        trace,
    }
}
