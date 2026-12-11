//! Elevation rules: model, actions, scoping and precedence (#151).
//!
//! The elevation phase runs after the execution decision (E02) and answers
//! "for this launch, by this user, on this device, right now, which token
//! profile applies, and what must the user do first?"
//!
//! - [`model`]: [`ElevationRule`] with its governance fields, elevation-only
//!   matchers ([`FileMatcher`]), `all`/`any`/`not` [`ScopeFilter`]s, the
//!   [`ElevationAction`]s and the [`ElevationPolicy`] settings.
//! - [`matcher`]: the launch and scope facts and how rules test them.
//! - [`evaluate`](mod@evaluate): the deterministic precedence engine
//!   (ordered first-match containers or priority bands) and its coupling to
//!   the execution decision. Elevation never turns an execution block into
//!   a run.
//! - [`lint`]: weak identity with strong elevation, governance dates,
//!   shadowed rules and invalid action/profile combinations.
//!
//! Everything here is pure data and logic (ADR 0003).

#![forbid(unsafe_code)]

pub mod evaluate;
pub mod lint;
pub mod matcher;
pub mod model;

#[cfg(test)]
mod tests;

pub use evaluate::{
    ElevationDecision, ElevationOutcome, ElevationTrace, ExecutionVerdict, Protection, RuleTrace,
    RuleVerdict, evaluate,
};
pub use lint::{RuleLintCode, RuleLintFinding, is_publishable, lint_policy};
pub use matcher::{LaunchFacts, MatcherMiss, ScopeFacts, in_window, match_file, scope_matches};
pub use model::{
    DEFAULT_TOKEN_PROFILE, DevicePosture, ElevationAction, ElevationPolicy, ElevationPrecedence,
    ElevationRule, ExecutionCoupling, ExecutionLevel, FileMatcher, LaunchSource, NetworkLocation,
    RuleContainer, STANDARD_TOKEN_PROFILE, ScopeFilter, TimeWindow, Weekday,
};
