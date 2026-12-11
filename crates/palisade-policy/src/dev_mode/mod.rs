//! Developer device profiles and audited developer mode (#163).
//!
//! Gives developers a dedicated policy layer scoped by device group/hostname
//! and user group on top of the organisation baseline, together with an
//! explicit, time-boxed, session-scoped **developer mode** that activates
//! reviewed supplemental rule sets without ever disabling application control
//! or tamper protection.
//!
//! - [`model`]: [`DeveloperProfile`], supplemental rule set references, hard
//!   device-tag guard, working-hours windows, 14-day developer audit window
//!   configuration, and discovery-to-toolchain-proposal hooks.
//! - [`state`]: clock-jump resilient session-scoped state machine
//!   (`Off -> Requested -> Active -> Expiring -> Off`, plus `Suspended` on
//!   high device risk) and `devmode.*` lifecycle events.
//! - [`lint`]: developer profile linter rejecting bare-filename or
//!   `any_application` allow rules, flagging `entry = always` as a standing
//!   exception, and warning on missing or overdue `review_by` dates (ISM-1582).

#![forbid(unsafe_code)]

pub mod lint;
pub mod model;
pub mod state;

#[cfg(test)]
mod tests;

pub use lint::{
    DevProfileLintCode, DevProfileLintFinding, DevProfileLintReport, lint_developer_profile,
};
pub use model::{
    ActivationMode, DEFAULT_AUDIT_WINDOW_DAYS, DEFAULT_EXPIRING_LEAD_SECS,
    DEFAULT_SESSION_DURATION_SECS, DevModePolicySettings, DevProfileRule, DevRuleAction,
    DevRuleMatcher, DeveloperAuditWindowConfig, DeveloperProfile, DeviceContext, DeviceTarget,
    DiscoveredExecution, EntryMethod, FORBIDDEN_DEVICE_TAGS, ForbiddenDeviceTag,
    MAX_CLOCK_JUMP_DRIFT_SECS, MAX_TENANT_DURATION_SECS, MIN_SESSION_DURATION_SECS,
    ProfileAppliesTo, ProfileMatchResult, ProposalMatcher, SupplementalRuleSetKind,
    SupplementalRuleSetRef, ToolchainProposal, UserContext, UserTarget, WorkingHoursWindow,
    check_device_guard, glob_matches_ci, propose_toolchain_rules,
};
pub use state::{
    ActivationRequest, ClockSample, DevModeEndReason, DevModeError, DevModeEventKind,
    DevModeSession, DevModeState, DevModeTransitionEvent, DeviceRiskLevel, RenewalRequest,
};
