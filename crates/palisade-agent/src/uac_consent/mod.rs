//! UAC consent replacement and on-demand elevation on the endpoint (#155).
//!
//! The decisions are pure and live in [`palisade_policy::uac_consent`].
//! This module is the glue around them:
//!
//! - [`consent`]: the [`consent::ConsentIntegration`] seam to the OS
//!   consent path, the mechanism choice (the pre-launch broker; the IFEO
//!   `Debugger` redirect of the consent binary is rejected), the entry
//!   points it can and cannot intercept, and the [`consent::ConsentBroker`]
//!   that turns a decision into a launch, a message or a hand-off.
//! - [`uac_health`]: the UAC compliance check (`EnableLUA`,
//!   `ConsentPromptBehaviorUser`), drift, the pending-reboot state and the
//!   E17 evidence.
//! - [`shell_verb`]: the agent side of the Explorer verb: the association
//!   reader behind the file-association guard, the answer cache, the
//!   200 ms fail-to-hidden contract, the native "Run as" plan and the
//!   `pal elevate` helper.
//!
//! Everything here is testable on any OS through the platform traits in
//! `palisade_core` and the mocks in its `test-util`.

#![forbid(unsafe_code)]

pub mod consent;
pub mod shell_verb;
pub mod uac_health;

#[cfg(test)]
mod tests;
