//! Static linter for [`PromptDefinition`] objects (#156).
//!
//! Errors block publishing; warnings surface operational or security trade-offs
//! such as `run_as_authoriser` attribution breakage or OS biometric
//! re-verification limits.

use serde::{Deserialize, Serialize};

use super::eval::compile_ticket_regex;
use super::model::{
    AuthoriserMode, JustificationMode, MAX_JUSTIFICATION_LIMIT, MAX_STEP_TREE_DEPTH,
    MAX_SUPPRESS_MINUTES, MAX_TIMEOUT_SECS, OidcFlow, PromptDefinition, PromptKind, PromptStep,
    PromptStepExpr, ReauthMethod,
};

/// Severity of a prompt lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptLintSeverity {
    /// Advisory warning; publishing is still permitted.
    Warning,
    /// Hard validation failure; blocks publishing.
    Error,
}

/// Machine-readable lint code for a [`PromptDefinition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptLintCode {
    /// `id` is empty or whitespace-only.
    EmptyPromptId,
    /// `name` is empty or whitespace-only.
    EmptyPromptName,
    /// `title` is empty or whitespace-only.
    EmptyTitle,
    /// `timeout_seconds` is 0 or exceeds [`MAX_TIMEOUT_SECS`].
    TimeoutOutOfRange,
    /// `suppress_for_minutes` exceeds [`MAX_SUPPRESS_MINUTES`] (720).
    SuppressMinutesOutOfRange,
    /// Step expression tree exceeds [`MAX_STEP_TREE_DEPTH`].
    StepTreeTooDeep,
    /// An `all_of` or `any_of` combinator has no children.
    EmptyStepGroup,
    /// `secure_desktop = true` cannot be combined with browser-based OIDC MFA;
    /// switch the OIDC step to `device_code` flow or disable `secure_desktop`.
    SecureDesktopWithBrowserOidc,
    /// `secure_desktop = true` cannot be combined with an embedded webview.
    SecureDesktopWithEmbeddedWebview,
    /// `run_as_authoriser` runs the app under the authoriser's logon token,
    /// breaking HKCU profile expectations and user attribution.
    RunAsAuthoriserAttribution,
    /// OS biometric re-verification returns only verified/not-verified for the
    /// current session user.
    BiometricReverificationLimitation,
    /// `secure_desktop = true` combined with OS biometric prompts may fail on
    /// devices whose biometric prompt cannot render on the secure desktop.
    SecureDesktopWithBiometric,
    /// Justification min/max bounds are inverted or exceed the ceiling.
    InvalidJustificationBounds,
    /// `reasons_list` or `reasons_list_plus_other` has no predefined reasons.
    EmptyReasonsList,
    /// `ticket_ref_pattern` failed linear-time regex compilation.
    InvalidTicketRegex,
    /// `user_reauth` has no allowed authentication methods.
    EmptyReauthMethods,
    /// `designated_authoriser` has no permitted principals.
    EmptyAuthoriserPrincipals,
    /// OIDC step is missing an `https://` authority or `client_id`.
    InvalidOidcConfig,
    /// RADIUS step is missing servers, secret reference, port, or timeout.
    InvalidRadiusConfig,
    /// TOTP step has invalid digits (`6..=8`), zero period, or excessive skew.
    InvalidTotpConfig,
    /// `toast_info` prompts are informational and should not carry interactive
    /// authentication steps.
    ToastInfoWithInteractiveSteps,
}

/// One lint finding raised against a [`PromptDefinition`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptLintFinding {
    /// Warning or error.
    pub severity: PromptLintSeverity,
    /// Stable diagnostic code.
    pub code: PromptLintCode,
    /// Human-readable explanation.
    pub message: String,
}

impl PromptLintFinding {
    fn error(code: PromptLintCode, message: impl Into<String>) -> Self {
        Self {
            severity: PromptLintSeverity::Error,
            code,
            message: message.into(),
        }
    }

    fn warning(code: PromptLintCode, message: impl Into<String>) -> Self {
        Self {
            severity: PromptLintSeverity::Warning,
            code,
            message: message.into(),
        }
    }
}

/// Lints a [`PromptDefinition`] and returns every error and warning found.
#[must_use]
pub fn lint_prompt(def: &PromptDefinition) -> Vec<PromptLintFinding> {
    let mut findings = Vec::new();

    if def.id.trim().is_empty() {
        findings.push(PromptLintFinding::error(
            PromptLintCode::EmptyPromptId,
            "prompt definition id must not be empty",
        ));
    }
    if def.name.trim().is_empty() {
        findings.push(PromptLintFinding::error(
            PromptLintCode::EmptyPromptName,
            "prompt definition name must not be empty",
        ));
    }
    if def.title.trim().is_empty() {
        findings.push(PromptLintFinding::error(
            PromptLintCode::EmptyTitle,
            "prompt definition title must not be empty",
        ));
    }
    if def.timeout_seconds == 0 || def.timeout_seconds > MAX_TIMEOUT_SECS {
        findings.push(PromptLintFinding::error(
            PromptLintCode::TimeoutOutOfRange,
            format!("timeout_seconds must be within 1..={MAX_TIMEOUT_SECS}"),
        ));
    }
    if def.suppress_for_minutes > MAX_SUPPRESS_MINUTES {
        findings.push(PromptLintFinding::error(
            PromptLintCode::SuppressMinutesOutOfRange,
            format!("suppress_for_minutes must be within 0..={MAX_SUPPRESS_MINUTES}"),
        ));
    }
    if def.steps.depth() > MAX_STEP_TREE_DEPTH {
        findings.push(PromptLintFinding::error(
            PromptLintCode::StepTreeTooDeep,
            format!("step expression depth exceeds maximum {MAX_STEP_TREE_DEPTH}"),
        ));
    }

    lint_expr(&def.steps, def, &mut findings);

    findings
}

/// Returns `true` when `def` has no [`PromptLintSeverity::Error`] findings.
#[must_use]
pub fn is_prompt_publishable(def: &PromptDefinition) -> bool {
    !lint_prompt(def)
        .iter()
        .any(|f| f.severity == PromptLintSeverity::Error)
}

fn lint_expr(expr: &PromptStepExpr, def: &PromptDefinition, findings: &mut Vec<PromptLintFinding>) {
    match expr {
        PromptStepExpr::AllOf(children) | PromptStepExpr::AnyOf(children) => {
            if children.is_empty() {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::EmptyStepGroup,
                    "all_of/any_of step group must contain at least one child",
                ));
            }
            for child in children {
                lint_expr(child, def, findings);
            }
        }
        PromptStepExpr::Step(step) => lint_step(step, def, findings),
    }
}

fn lint_step(step: &PromptStep, def: &PromptDefinition, findings: &mut Vec<PromptLintFinding>) {
    if def.kind == PromptKind::ToastInfo && !matches!(step, PromptStep::Confirm(_)) {
        findings.push(PromptLintFinding::warning(
            PromptLintCode::ToastInfoWithInteractiveSteps,
            "toast_info prompts are informational; use modal for interactive verification steps",
        ));
    }

    match step {
        PromptStep::Confirm(_) | PromptStep::ChallengeResponse(_) => {}
        PromptStep::Justification(cfg) => {
            if cfg.max_length > MAX_JUSTIFICATION_LIMIT
                || cfg.min_length > cfg.max_length
                || cfg.other_min_length > cfg.max_length
            {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::InvalidJustificationBounds,
                    format!(
                        "justification lengths must satisfy min <= max <= {MAX_JUSTIFICATION_LIMIT}"
                    ),
                ));
            }
            if matches!(
                cfg.mode,
                JustificationMode::ReasonsList | JustificationMode::ReasonsListPlusOther
            ) && cfg.reasons.is_empty()
            {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::EmptyReasonsList,
                    "reasons_list justification mode requires at least one predefined reason",
                ));
            }
            if let Some(pattern) = &cfg.ticket_ref_pattern
                && compile_ticket_regex(pattern).is_err()
            {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::InvalidTicketRegex,
                    "ticket_ref_pattern is not a valid linear-time regular expression",
                ));
            }
        }
        PromptStep::UserReauth(cfg) => {
            if cfg.methods.is_empty() {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::EmptyReauthMethods,
                    "user_reauth requires at least one authentication method",
                ));
            }
            if cfg.methods.contains(&ReauthMethod::OsBiometricPin) {
                findings.push(PromptLintFinding::warning(
                    PromptLintCode::BiometricReverificationLimitation,
                    "OS biometric re-verification returns only verified/not-verified for the current user",
                ));
                if def.secure_desktop {
                    findings.push(PromptLintFinding::warning(
                        PromptLintCode::SecureDesktopWithBiometric,
                        "secure_desktop may be incompatible with OS biometric prompts on some devices",
                    ));
                }
            }
        }
        PromptStep::DesignatedAuthoriser(cfg) => {
            if cfg.principals.is_empty() || cfg.principals.iter().any(|p| p.sid.trim().is_empty()) {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::EmptyAuthoriserPrincipals,
                    "designated_authoriser requires at least one principal with a non-empty SID",
                ));
            }
            if cfg.mode == AuthoriserMode::RunAsAuthoriser {
                findings.push(PromptLintFinding::warning(
                    PromptLintCode::RunAsAuthoriserAttribution,
                    "run_as_authoriser runs the app under the authoriser's logon token, breaking HKCU and user attribution",
                ));
            }
        }
        PromptStep::MfaOidc(cfg) => {
            if !cfg.authority.starts_with("https://") || cfg.client_id.trim().is_empty() {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::InvalidOidcConfig,
                    "mfa_oidc requires an https:// authority and a non-empty client_id",
                ));
            }
            if def.secure_desktop && cfg.flow != OidcFlow::DeviceCode {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::SecureDesktopWithBrowserOidc,
                    "secure_desktop=true is incompatible with browser-based mfa_oidc; use device_code flow or disable secure_desktop",
                ));
            }
            if def.secure_desktop && cfg.use_embedded_webview {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::SecureDesktopWithEmbeddedWebview,
                    "embedded webview cannot be used when secure_desktop=true",
                ));
            }
        }
        PromptStep::MfaRadius(cfg) => {
            let bad_server = cfg.servers.is_empty()
                || cfg
                    .servers
                    .iter()
                    .any(|s| s.host.trim().is_empty() || s.port == 0);
            if bad_server || cfg.secret_ref.trim().is_empty() || cfg.timeout_seconds == 0 {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::InvalidRadiusConfig,
                    "mfa_radius requires at least one valid server, a secret_ref, and timeout_seconds > 0",
                ));
            }
        }
        PromptStep::TotpOffline(cfg) => {
            if !(6..=8).contains(&cfg.digits) || cfg.period_seconds == 0 || cfg.skew_steps > 5 {
                findings.push(PromptLintFinding::error(
                    PromptLintCode::InvalidTotpConfig,
                    "totp_offline requires 6..=8 digits, period_seconds > 0, and skew_steps <= 5",
                ));
            }
        }
    }
}
