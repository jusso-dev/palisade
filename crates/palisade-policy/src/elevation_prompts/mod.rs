//! Elevation prompt definitions, step-expression evaluation, and policy
//! linting (#156).
//!
//! This module models the user-interaction layer that an elevation rule can
//! require before an elevated token is minted:
//!
//! - [`model`]: reusable [`PromptDefinition`] objects, `all_of` / `any_of`
//!   step trees, localisation, suppression windows, and step configurations
//!   (`confirm`, `justification`, `user_reauth`, `designated_authoriser`,
//!   `mfa_oidc`, `mfa_radius`, `totp_offline`, `challenge_response`).
//! - [`eval`]: pure, deterministic evaluator for prompt step trees,
//!   justification rules, session-SID matching, live authoriser group
//!   membership, and distinct `cancelled_by_user` / `timed_out` outcomes.
//! - [`lint`]: static validation and safety warnings (for example, blocking
//!   `secure_desktop = true` with browser-based OIDC MFA, and warning on
//!   `run_as_authoriser` and OS biometric re-verification limits).

#![forbid(unsafe_code)]

pub mod eval;
pub mod lint;
pub mod model;

#[cfg(test)]
mod tests;

pub use eval::{
    AuthoriserVerification, JustificationSubmission, OidcVerificationSummary, PromptEvalOutcome,
    PromptEvaluation, PromptStepEvidence, PromptUserAction, RadiusVerificationSummary,
    StepFailureReason, UserReauthVerification, evaluate_prompt,
};
pub use lint::{
    PromptLintCode, PromptLintFinding, PromptLintSeverity, is_prompt_publishable, lint_prompt,
};
pub use model::{
    AuthoriserMode, AuthoriserPrincipal, ChallengeResponseStep, ConfirmStep, ContactCapture,
    DEFAULT_JUSTIFICATION_MAX_LEN, DEFAULT_JUSTIFICATION_MIN_LEN, DEFAULT_OTHER_MIN_LEN,
    DEFAULT_TIMEOUT_SECS, DesignatedAuthoriserStep, HeaderStyle, JustificationMode,
    JustificationStep, MAX_JUSTIFICATION_LIMIT, MAX_STEP_TREE_DEPTH, MAX_SUPPRESS_MINUTES,
    MAX_TIMEOUT_SECS, MfaOidcStep, MfaRadiusStep, OidcFlow, PredefinedReason, PrincipalScope,
    PromptButtons, PromptDefinition, PromptKind, PromptLocale, PromptStep, PromptStepExpr,
    RadiusAuthProtocol, RadiusServerConfig, ReauthMethod, ResolvedPromptText, TotpAlgorithm,
    TotpOfflineStep, UserReauthStep, render_template,
};
