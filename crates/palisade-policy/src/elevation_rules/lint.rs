//! The elevation policy linter (#151). Errors block publishing
//! ([`is_publishable`]).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::matcher::DAY_MINUTES;
use super::model::{
    DEFAULT_TOKEN_PROFILE, ElevationAction, ElevationPolicy, ElevationPrecedence, ElevationRule,
    LaunchSource, RuleContainer, ScopeFilter,
};
use crate::child_process::matcher::compile_bounded_regex;
use crate::elevation::{LintSeverity, ProfileSet};
use crate::model::Timestamp;

/// The furthest a time window's offset may be from UTC, in minutes.
pub const MAX_UTC_OFFSET_MINUTES: i16 = 14 * 60;

/// What a finding is about.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "code", content = "detail")]
pub enum RuleLintCode {
    /// Two rules share this ID.
    DuplicateRuleId(String),
    /// An elevating rule pins the file by neither hash nor publisher and
    /// product, and asks the user nothing first.
    WeakIdentityStrongElevation,
    /// An elevating rule with a weak identity matcher, behind a prompt.
    WeakIdentityBehindPrompt,
    /// The rule has no `review_by` date (ISM-1582).
    MissingReviewBy,
    /// The rule's `review_by` date has passed.
    ReviewOverdue,
    /// The rule has no owner.
    MissingOwner,
    /// The rule's `expires_at` has passed.
    Expired,
    /// An earlier or higher-precedence rule always wins over this one.
    Shadowed(String),
    /// The rule names a token profile that does not exist.
    UnknownProfile(String),
    /// An elevating rule's profile does not carry administrator rights.
    ProfileNotElevated(String),
    /// A token profile on an action that never elevates.
    ProfileWithoutElevation,
    /// A prompt, children or hardening reference on an action that never
    /// elevates.
    GateWithoutElevation,
    /// An `on_demand_elevate` rule whose launch sources exclude the verb.
    OnDemandUnreachable,
    /// A command-line expression that does not compile.
    InvalidCommandLine(String),
    /// A time window minute past the end of the day.
    InvalidTimeWindow,
    /// A time window offset further than 14 hours from UTC.
    InvalidUtcOffset,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleLintFinding {
    /// What it is about.
    #[serde(flatten)]
    pub code: RuleLintCode,
    /// How serious it is.
    pub severity: LintSeverity,
    /// The rule ID, or the container ID for a container-scope finding.
    pub at: String,
}

/// Whether no finding is an error.
#[must_use]
pub fn is_publishable(findings: &[RuleLintFinding]) -> bool {
    findings.iter().all(|f| f.severity != LintSeverity::Error)
}

fn lint_scope(filter: &ScopeFilter, at: &str, out: &mut Vec<RuleLintFinding>) {
    match filter {
        ScopeFilter::All(fs) | ScopeFilter::Any(fs) => {
            for f in fs {
                lint_scope(f, at, out);
            }
        }
        ScopeFilter::Not(f) => lint_scope(f, at, out),
        ScopeFilter::TimeWindow(w) => {
            if w.start > DAY_MINUTES || w.end > DAY_MINUTES {
                out.push(error(RuleLintCode::InvalidTimeWindow, at));
            }
            if w.utc_offset_minutes.unsigned_abs() > MAX_UTC_OFFSET_MINUTES.unsigned_abs() {
                out.push(error(RuleLintCode::InvalidUtcOffset, at));
            }
        }
        _ => {}
    }
}

fn error(code: RuleLintCode, at: &str) -> RuleLintFinding {
    RuleLintFinding {
        code,
        severity: LintSeverity::Error,
        at: at.to_owned(),
    }
}

fn warning(code: RuleLintCode, at: &str) -> RuleLintFinding {
    RuleLintFinding {
        code,
        severity: LintSeverity::Warning,
        at: at.to_owned(),
    }
}

fn lint_rule(
    rule: &ElevationRule,
    profiles: &ProfileSet,
    now: Timestamp,
    out: &mut Vec<RuleLintFinding>,
) {
    let at = rule.id.as_str();
    let elevates = rule.action.elevates();
    if rule.owner.trim().is_empty() {
        out.push(warning(RuleLintCode::MissingOwner, at));
    }
    match rule.review_by {
        None => out.push(warning(RuleLintCode::MissingReviewBy, at)),
        Some(d) if d < now.date() => out.push(warning(RuleLintCode::ReviewOverdue, at)),
        Some(_) => {}
    }
    if rule.expires_at.is_some_and(|t| t <= now) {
        out.push(warning(RuleLintCode::Expired, at));
    }
    for p in &rule.matcher.command_lines {
        if compile_bounded_regex(p, false).is_err() {
            out.push(error(RuleLintCode::InvalidCommandLine(p.clone()), at));
        }
    }
    if let Some(scope) = &rule.scope {
        lint_scope(scope, at, out);
    }
    if rule.action == ElevationAction::OnDemandElevate
        && !rule.matcher.launch_sources.is_empty()
        && !rule
            .matcher
            .launch_sources
            .contains(&LaunchSource::OnDemand)
    {
        out.push(error(RuleLintCode::OnDemandUnreachable, at));
    }

    if !elevates {
        if rule.token_profile_id.is_some() {
            out.push(error(RuleLintCode::ProfileWithoutElevation, at));
        }
        if rule.prompt_id.is_some() || rule.children.is_some() || rule.hardening.is_some() {
            out.push(warning(RuleLintCode::GateWithoutElevation, at));
        }
        return;
    }
    let name = rule
        .token_profile_id
        .as_deref()
        .unwrap_or(DEFAULT_TOKEN_PROFILE);
    match profiles.get(name) {
        None => out.push(error(RuleLintCode::UnknownProfile(name.to_owned()), at)),
        Some(p) if !p.is_admin() => {
            out.push(error(RuleLintCode::ProfileNotElevated(name.to_owned()), at));
        }
        Some(_) => {}
    }
    // `on_demand_elevate` and `request` already ask the user or an approver.
    let gated = rule.prompt_id.is_some()
        || matches!(
            rule.action,
            ElevationAction::OnDemandElevate | ElevationAction::Request
        );
    if !rule.matcher.has_strong_identity() {
        if gated {
            out.push(warning(RuleLintCode::WeakIdentityBehindPrompt, at));
        } else {
            out.push(error(RuleLintCode::WeakIdentityStrongElevation, at));
        }
    }
}

/// Whether `a`'s matches always include `b`'s: every constraint of `a` is
/// also a constraint of `b`, and `a` is always eligible when `b` is.
fn covers(
    a: &ElevationRule,
    a_box: &RuleContainer,
    b: &ElevationRule,
    b_box: &RuleContainer,
) -> bool {
    let list = |x: &Vec<String>, y: &Vec<String>| x.is_empty() || x == y;
    let (am, bm) = (&a.matcher, &b.matcher);
    a.enabled
        && a.expires_at.is_none()
        && (a.action != ElevationAction::OnDemandElevate
            || b.action == ElevationAction::OnDemandElevate)
        && (a_box.scope.is_none() || a_box.scope == b_box.scope)
        && (a.scope.is_none() || a.scope == b.scope)
        && list(&am.paths, &bm.paths)
        && list(&am.file_names, &bm.file_names)
        && list(&am.publishers, &bm.publishers)
        && list(&am.products, &bm.products)
        && list(&am.sha256, &bm.sha256)
        && list(&am.command_lines, &bm.command_lines)
        && list(&am.parent_elevation_ids, &bm.parent_elevation_ids)
        && (am.launch_sources.is_empty() || am.launch_sources == bm.launch_sources)
        && (am.requires_elevation.is_none() || am.requires_elevation == bm.requires_elevation)
}

fn band_key(r: &ElevationRule) -> (u32, u8, &str) {
    (r.priority, r.action.rank(), r.id.as_str())
}

fn lint_shadowing(policy: &ElevationPolicy, out: &mut Vec<RuleLintFinding>) {
    let all: Vec<(&RuleContainer, &ElevationRule)> = policy
        .containers
        .iter()
        .flat_map(|c| c.rules.iter().map(move |r| (c, r)))
        .collect();
    for (i, (b_box, b)) in all.iter().enumerate() {
        if !b.enabled {
            continue;
        }
        let shadow = all.iter().enumerate().find(|(j, (a_box, a))| {
            let before = match policy.precedence {
                ElevationPrecedence::OrderedFirstMatch => *j < i,
                ElevationPrecedence::PriorityBands => *j != i && band_key(a) < band_key(b),
            };
            before && covers(a, a_box, b, b_box)
        });
        if let Some((_, (_, a))) = shadow {
            out.push(warning(RuleLintCode::Shadowed(a.id.clone()), &b.id));
        }
    }
}

/// Lints `policy` against `profiles` at `now`.
#[must_use]
pub fn lint_policy(
    policy: &ElevationPolicy,
    profiles: &ProfileSet,
    now: Timestamp,
) -> Vec<RuleLintFinding> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for container in &policy.containers {
        if let Some(scope) = &container.scope {
            lint_scope(scope, &container.id, &mut out);
        }
        for rule in &container.rules {
            if !seen.insert(rule.id.as_str()) {
                out.push(error(
                    RuleLintCode::DuplicateRuleId(rule.id.clone()),
                    &rule.id,
                ));
            }
            lint_rule(rule, profiles, now, &mut out);
        }
    }
    lint_shadowing(policy, &mut out);
    out
}
