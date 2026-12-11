//! UAC consent replacement and on-demand (right-click) elevation (#155).
//!
//! - [`model`]: the `uac` policy block ([`UacPolicy`]): which users get the
//!   Palisade prompt instead of the native one, what an unmatched request
//!   does, the native-prompt options, the exclusion table, the elevation
//!   rules (with the catch-all [`TargetMatcher::AnyUacPrompt`] and
//!   [`TargetMatcher::AnySignedUacPrompt`] groups) and the message template
//!   bindings ([`MessageTemplate`]).
//! - [`evaluate`]: [`UacPolicy::evaluate`], which decides one elevation
//!   request ([`UacRequest`]) for a standard or an admin-approval-mode user.
//!   Admins can be de-elevated: a `drop_admin` rule denies them, and a
//!   `reduced_profile` rule gives them a reduced token instead of the full
//!   linked one.
//! - [`on_demand`]: the Explorer verb ([`OnDemandPolicy`]): the localised
//!   verb text, the visibility modes, the file types it covers, the
//!   file-association guard, the native "Run as administrator" handling and
//!   the decision for a request made through the verb or `pal elevate`.
//!
//! Everything here is pure (ADR 0003): no registry, file system, IPC or
//! clock access. The agent (`palisade_agent::uac_consent`) reads the facts,
//! brokers the launch and applies the decisions.

#![forbid(unsafe_code)]

pub mod evaluate;
pub mod model;
pub mod on_demand;

pub use evaluate::{UacDecision, UacOutcome, UacReason, UacRequest, UacTarget, UacTargetKind};
pub use model::{
    MessageBinding, MessageTemplate, ReplacementScope, TargetMatcher, UacAction, UacExclusion,
    UacPolicy, UacPolicyError, UacRule, UnmatchedBehaviour, UserKind,
};
pub use on_demand::{
    Association, ChildRuleSet, DEFAULT_VERB_TEXT, FileType, LaunchSource, MAX_VERB_TEXT_CHARS,
    NativeRunAsHandling, OnDemandDecision, OnDemandOutcome, OnDemandPolicy, OnDemandRule,
    OnDemandUnmatched, SHELL_IPC_TIMEOUT, VERB_CACHE_TTL, VerbHidden, VerbQuery, VerbVisibility,
    VerbVisibilityMode, child_rule_order,
};

#[cfg(test)]
mod tests;
