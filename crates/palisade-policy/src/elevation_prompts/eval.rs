//! Pure, deterministic evaluator for elevation prompt step trees (#156).

use std::collections::BTreeSet;

use regex_automata::meta::Regex;
use serde::{Deserialize, Serialize};

use super::model::{
    AuthoriserMode, ContactCapture, DesignatedAuthoriserStep, JustificationMode, JustificationStep,
    MfaOidcStep, PromptDefinition, PromptStep, PromptStepExpr, ReauthMethod, UserReauthStep,
};

/// Upper bound on compiled ticket-reference regex memory (256 KiB).
const MAX_TICKET_REGEX_SIZE: usize = 256 * 1024;

/// How the user concluded the prompt interaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptUserAction {
    /// The user submitted the prompt (`Enter` / primary button).
    Submit,
    /// The user cancelled the prompt (`Esc` / cancel button).
    Cancel,
    /// The prompt closed because its timeout expired.
    Timeout,
}

/// High-level outcome of evaluating an elevation prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptEvalOutcome {
    /// Every required step in the expression tree passed (or was validly suppressed).
    Satisfied,
    /// One or more required steps failed verification or validation.
    Unsatisfied,
    /// The user explicitly cancelled the prompt (#162 distinct outcome).
    CancelledByUser,
    /// The prompt timed out (which cancels elevation).
    TimedOut,
}

/// User-submitted business justification fields.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JustificationSubmission {
    /// Selected predefined reason ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_reason_id: Option<String>,
    /// Whether the user chose the "Other" option in `reasons_list_plus_other`.
    #[serde(default)]
    pub is_other: bool,
    /// Free-text justification body.
    #[serde(default)]
    pub text: String,
    /// Optional ticket or change reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Optional email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Optional phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

/// Agent-verified result of user re-authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserReauthVerification {
    /// Method used to re-authenticate.
    pub method: ReauthMethod,
    /// SID verified by the OS logon / credential API.
    pub verified_sid: String,
    /// SID of the active session user requesting elevation.
    pub session_user_sid: String,
}

/// Agent-verified result of designated-authoriser authentication and live
/// group-membership resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoriserVerification {
    /// SID of the authenticating authoriser account.
    pub authoriser_sid: String,
    /// Live group SIDs held by the authoriser at verification time.
    #[serde(default)]
    pub verified_group_sids: Vec<String>,
    /// Whether the agent verified the authoriser's credentials directly.
    pub credentials_verified: bool,
}

/// Agent-verified OIDC ID-token summary (no raw tokens or secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcVerificationSummary {
    /// Whether signature, issuer, audience, nonce, `max_age`, `acr`, and
    /// required claims all passed agent-side verification.
    pub verified: bool,
    /// Verified `iss` claim.
    pub issuer: String,
    /// Verified `sub` claim.
    pub subject: String,
    /// Verified `acr` claim, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Verified `amr` claim values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// Whether the OIDC identity maps to the active session user.
    pub identity_matches_session: bool,
}

/// Agent-verified RADIUS authentication summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiusVerificationSummary {
    /// Whether a RADIUS server returned a cryptographically authenticated
    /// `Access-Accept`.
    pub verified: bool,
    /// Responding RADIUS server host.
    pub server: String,
}

/// Agent-verified evidence collected for a prompt evaluation.
///
/// The agent builds this structure from its own cryptographic and OS
/// verifiers — never blindly from a tray "approved" flag.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PromptStepEvidence {
    /// Confirmation choice (`Some(true)` = confirmed, `Some(false)` = declined).
    pub confirmed: Option<bool>,
    /// Business justification submission.
    pub justification: Option<JustificationSubmission>,
    /// Agent-verified user re-authentication.
    pub user_reauth: Option<UserReauthVerification>,
    /// Agent-verified designated authoriser credentials and live groups.
    pub designated_authoriser: Option<AuthoriserVerification>,
    /// Agent-verified OIDC step-up MFA summary.
    pub mfa_oidc: Option<OidcVerificationSummary>,
    /// Agent-verified RADIUS step-up MFA summary.
    pub mfa_radius: Option<RadiusVerificationSummary>,
    /// Agent-verified offline TOTP result.
    pub totp_offline: Option<bool>,
    /// Agent-verified challenge/response result (#159).
    pub challenge_response: Option<bool>,
    /// Suppressible step kind names currently covered by an active in-memory
    /// `suppress_for_minutes` cache entry for `(user, app_hash, rule)`.
    pub suppressed_steps: BTreeSet<String>,
}

/// Specific reason a prompt step or step group failed evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "code", content = "detail")]
pub enum StepFailureReason {
    /// Required evidence for the named step was not supplied.
    NotProvided(String),
    /// User declined a confirmation step.
    ConfirmationDeclined,
    /// Justification text was shorter than the configured minimum.
    JustificationTooShort {
        /// Actual trimmed character count.
        actual: usize,
        /// Configured minimum character count.
        min: usize,
    },
    /// Justification text exceeded the configured maximum.
    JustificationTooLong {
        /// Actual trimmed character count.
        actual: usize,
        /// Configured maximum character count.
        max: usize,
    },
    /// Selected reason ID was missing or not in the configured list.
    InvalidReasonSelection(String),
    /// A ticket reference was required but missing or blank.
    MissingTicketRef,
    /// The ticket reference did not match the configured regex pattern.
    InvalidTicketRef,
    /// The configured ticket regex could not be compiled safely.
    InvalidTicketRegex,
    /// Email was required but missing or blank.
    MissingEmail,
    /// Supplied email failed format validation.
    InvalidEmail,
    /// Phone number was required but missing or blank.
    MissingPhone,
    /// Supplied phone number failed format validation.
    InvalidPhone,
    /// Re-authentication used a method not allowed by the step.
    DisallowedReauthMethod(ReauthMethod),
    /// Verified re-authentication SID did not match the session user's SID.
    ReauthSidMismatch,
    /// Authoriser credentials were not verified by the agent.
    AuthoriserCredentialsNotVerified,
    /// Authoriser is neither a permitted principal nor a member of any
    /// permitted authoriser group.
    AuthoriserNotAuthorized,
    /// OIDC step-up MFA was not verified.
    OidcNotVerified,
    /// Verified OIDC identity did not match the session user and delegation is
    /// disallowed.
    OidcIdentityMismatch,
    /// RADIUS step-up MFA was not verified.
    RadiusNotVerified,
    /// Offline TOTP code was not verified.
    TotpNotVerified,
    /// Challenge/response code was not verified.
    ChallengeResponseNotVerified,
    /// Step tree contained an empty `all_of` or `any_of` group.
    EmptyStepGroup,
}

/// Detailed result of evaluating a [`PromptDefinition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptEvaluation {
    /// Overall prompt evaluation outcome.
    pub outcome: PromptEvalOutcome,
    /// Step kinds present in the prompt expression tree.
    pub steps_presented: Vec<&'static str>,
    /// Step kinds that passed verification.
    pub steps_passed: Vec<&'static str>,
    /// Step kinds satisfied by an active in-memory suppression window.
    pub steps_suppressed: Vec<&'static str>,
    /// Failure reasons when `outcome == PromptEvalOutcome::Unsatisfied`.
    pub failures: Vec<StepFailureReason>,
    /// Verified authoriser SID, if a designated-authoriser step passed.
    pub effective_authoriser_sid: Option<String>,
    /// Whether the passing designated-authoriser step requested `run_as_authoriser`.
    pub run_as_authoriser: bool,
}

/// Evaluates `def` against the user's concluding action and agent-verified
/// `evidence`.
#[must_use]
pub fn evaluate_prompt(
    def: &PromptDefinition,
    user_action: PromptUserAction,
    evidence: &PromptStepEvidence,
) -> PromptEvaluation {
    let mut steps_presented = Vec::new();
    def.steps.visit_steps(&mut |step| {
        let name = step.kind_name();
        if !steps_presented.contains(&name) {
            steps_presented.push(name);
        }
    });

    match user_action {
        PromptUserAction::Cancel => {
            return PromptEvaluation {
                outcome: PromptEvalOutcome::CancelledByUser,
                steps_presented,
                steps_passed: Vec::new(),
                steps_suppressed: Vec::new(),
                failures: Vec::new(),
                effective_authoriser_sid: None,
                run_as_authoriser: false,
            };
        }
        PromptUserAction::Timeout => {
            return PromptEvaluation {
                outcome: PromptEvalOutcome::TimedOut,
                steps_presented,
                steps_passed: Vec::new(),
                steps_suppressed: Vec::new(),
                failures: Vec::new(),
                effective_authoriser_sid: None,
                run_as_authoriser: false,
            };
        }
        PromptUserAction::Submit => {}
    }

    let allow_suppression = def.suppress_for_minutes > 0;
    let res = eval_expr(&def.steps, evidence, allow_suppression);

    PromptEvaluation {
        outcome: if res.passed {
            PromptEvalOutcome::Satisfied
        } else {
            PromptEvalOutcome::Unsatisfied
        },
        steps_presented,
        steps_passed: res.steps_passed,
        steps_suppressed: res.steps_suppressed,
        failures: res.failures,
        effective_authoriser_sid: res.authoriser_sid,
        run_as_authoriser: res.run_as_authoriser,
    }
}

struct ExprOutcome {
    passed: bool,
    steps_passed: Vec<&'static str>,
    steps_suppressed: Vec<&'static str>,
    failures: Vec<StepFailureReason>,
    authoriser_sid: Option<String>,
    run_as_authoriser: bool,
}

fn push_unique(list: &mut Vec<&'static str>, value: &'static str) {
    if !list.contains(&value) {
        list.push(value);
    }
}

fn eval_expr(
    expr: &PromptStepExpr,
    evidence: &PromptStepEvidence,
    allow_suppression: bool,
) -> ExprOutcome {
    match expr {
        PromptStepExpr::Step(step) => eval_step(step, evidence, allow_suppression),
        PromptStepExpr::AllOf(children) => {
            if children.is_empty() {
                return ExprOutcome {
                    passed: false,
                    steps_passed: Vec::new(),
                    steps_suppressed: Vec::new(),
                    failures: vec![StepFailureReason::EmptyStepGroup],
                    authoriser_sid: None,
                    run_as_authoriser: false,
                };
            }
            let mut all_passed = true;
            let mut steps_passed = Vec::new();
            let mut steps_suppressed = Vec::new();
            let mut failures = Vec::new();
            let mut authoriser_sid = None;
            let mut run_as_authoriser = false;

            for child in children {
                let child_out = eval_expr(child, evidence, allow_suppression);
                if !child_out.passed {
                    all_passed = false;
                }
                for s in child_out.steps_passed {
                    push_unique(&mut steps_passed, s);
                }
                for s in child_out.steps_suppressed {
                    push_unique(&mut steps_suppressed, s);
                }
                failures.extend(child_out.failures);
                if child_out.authoriser_sid.is_some() {
                    authoriser_sid = child_out.authoriser_sid;
                    run_as_authoriser = child_out.run_as_authoriser;
                }
            }

            ExprOutcome {
                passed: all_passed,
                steps_passed,
                steps_suppressed,
                failures,
                authoriser_sid,
                run_as_authoriser,
            }
        }
        PromptStepExpr::AnyOf(children) => {
            if children.is_empty() {
                return ExprOutcome {
                    passed: false,
                    steps_passed: Vec::new(),
                    steps_suppressed: Vec::new(),
                    failures: vec![StepFailureReason::EmptyStepGroup],
                    authoriser_sid: None,
                    run_as_authoriser: false,
                };
            }
            let mut collected_failures = Vec::new();
            for child in children {
                let child_out = eval_expr(child, evidence, allow_suppression);
                if child_out.passed {
                    return child_out;
                }
                collected_failures.extend(child_out.failures);
            }
            ExprOutcome {
                passed: false,
                steps_passed: Vec::new(),
                steps_suppressed: Vec::new(),
                failures: collected_failures,
                authoriser_sid: None,
                run_as_authoriser: false,
            }
        }
    }
}

fn eval_step(
    step: &PromptStep,
    evidence: &PromptStepEvidence,
    allow_suppression: bool,
) -> ExprOutcome {
    let kind = step.kind_name();
    if allow_suppression && step.is_suppressible() && evidence.suppressed_steps.contains(kind) {
        return ExprOutcome {
            passed: true,
            steps_passed: vec![kind],
            steps_suppressed: vec![kind],
            failures: Vec::new(),
            authoriser_sid: None,
            run_as_authoriser: false,
        };
    }

    match step {
        PromptStep::Confirm(_) => match evidence.confirmed {
            Some(true) => passed_step(kind),
            Some(false) => failed_step(vec![StepFailureReason::ConfirmationDeclined]),
            None => failed_step(vec![StepFailureReason::NotProvided(kind.to_owned())]),
        },
        PromptStep::Justification(cfg) => match &evidence.justification {
            None => failed_step(vec![StepFailureReason::NotProvided(kind.to_owned())]),
            Some(sub) => {
                let errs = validate_justification(cfg, sub);
                if errs.is_empty() {
                    passed_step(kind)
                } else {
                    failed_step(errs)
                }
            }
        },
        PromptStep::UserReauth(cfg) => eval_user_reauth(cfg, evidence.user_reauth.as_ref()),
        PromptStep::DesignatedAuthoriser(cfg) => {
            eval_designated_authoriser(cfg, evidence.designated_authoriser.as_ref())
        }
        PromptStep::MfaOidc(cfg) => eval_mfa_oidc(cfg, evidence.mfa_oidc.as_ref()),
        PromptStep::MfaRadius(_) => match &evidence.mfa_radius {
            Some(r) if r.verified => passed_step(kind),
            Some(_) => failed_step(vec![StepFailureReason::RadiusNotVerified]),
            None => failed_step(vec![StepFailureReason::NotProvided(kind.to_owned())]),
        },
        PromptStep::TotpOffline(_) => match evidence.totp_offline {
            Some(true) => passed_step(kind),
            Some(false) => failed_step(vec![StepFailureReason::TotpNotVerified]),
            None => failed_step(vec![StepFailureReason::NotProvided(kind.to_owned())]),
        },
        PromptStep::ChallengeResponse(_) => match evidence.challenge_response {
            Some(true) => passed_step(kind),
            Some(false) => failed_step(vec![StepFailureReason::ChallengeResponseNotVerified]),
            None => failed_step(vec![StepFailureReason::NotProvided(kind.to_owned())]),
        },
    }
}

fn passed_step(kind: &'static str) -> ExprOutcome {
    ExprOutcome {
        passed: true,
        steps_passed: vec![kind],
        steps_suppressed: Vec::new(),
        failures: Vec::new(),
        authoriser_sid: None,
        run_as_authoriser: false,
    }
}

fn failed_step(failures: Vec<StepFailureReason>) -> ExprOutcome {
    ExprOutcome {
        passed: false,
        steps_passed: Vec::new(),
        steps_suppressed: Vec::new(),
        failures,
        authoriser_sid: None,
        run_as_authoriser: false,
    }
}

fn validate_justification(
    cfg: &JustificationStep,
    sub: &JustificationSubmission,
) -> Vec<StepFailureReason> {
    let mut errs = Vec::new();
    let trimmed_len = sub.text.trim().chars().count();

    match cfg.mode {
        JustificationMode::FreeText => {
            check_text_bounds(trimmed_len, cfg.min_length, cfg.max_length, &mut errs);
        }
        JustificationMode::ReasonsList => {
            validate_selected_reason(cfg, sub.selected_reason_id.as_deref(), &mut errs);
        }
        JustificationMode::ReasonsListPlusOther => {
            if sub.is_other {
                check_text_bounds(trimmed_len, cfg.other_min_length, cfg.max_length, &mut errs);
            } else {
                validate_selected_reason(cfg, sub.selected_reason_id.as_deref(), &mut errs);
            }
        }
    }

    if cfg.require_ticket_ref {
        match sub.ticket_ref.as_deref().map(str::trim) {
            None | Some("") => errs.push(StepFailureReason::MissingTicketRef),
            Some(ticket) => {
                if let Some(pattern) = &cfg.ticket_ref_pattern {
                    match compile_ticket_regex(pattern) {
                        Ok(re) => {
                            if !re.is_match(ticket) {
                                errs.push(StepFailureReason::InvalidTicketRef);
                            }
                        }
                        Err(()) => errs.push(StepFailureReason::InvalidTicketRegex),
                    }
                }
            }
        }
    }

    validate_contact_email(cfg.capture_email, sub.email.as_deref(), &mut errs);
    validate_contact_phone(cfg.capture_phone, sub.phone.as_deref(), &mut errs);

    errs
}

fn check_text_bounds(len: usize, min: usize, max: usize, errs: &mut Vec<StepFailureReason>) {
    if len < min {
        errs.push(StepFailureReason::JustificationTooShort { actual: len, min });
    }
    if len > max {
        errs.push(StepFailureReason::JustificationTooLong { actual: len, max });
    }
}

fn validate_selected_reason(
    cfg: &JustificationStep,
    selected: Option<&str>,
    errs: &mut Vec<StepFailureReason>,
) {
    match selected {
        Some(id) if cfg.reasons.iter().any(|r| r.id == id) => {}
        Some(id) => errs.push(StepFailureReason::InvalidReasonSelection(id.to_owned())),
        None => errs.push(StepFailureReason::InvalidReasonSelection(String::new())),
    }
}

pub(crate) fn compile_ticket_regex(pattern: &str) -> Result<Regex, ()> {
    let mut builder = Regex::builder();
    builder.configure(
        Regex::config()
            .nfa_size_limit(Some(MAX_TICKET_REGEX_SIZE))
            .dfa_size_limit(Some(MAX_TICKET_REGEX_SIZE)),
    );
    builder.build(pattern).map_err(|_| ())
}

fn validate_contact_email(
    capture: ContactCapture,
    value: Option<&str>,
    errs: &mut Vec<StepFailureReason>,
) {
    let trimmed = value.map(str::trim).filter(|s| !s.is_empty());
    match (capture, trimmed) {
        (ContactCapture::Hidden, _) | (ContactCapture::Optional, None) => {}
        (ContactCapture::Required, None) => errs.push(StepFailureReason::MissingEmail),
        (ContactCapture::Optional | ContactCapture::Required, Some(email)) => {
            if !is_plausible_email(email) {
                errs.push(StepFailureReason::InvalidEmail);
            }
        }
    }
}

fn is_plausible_email(email: &str) -> bool {
    if email.len() > 254 || email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn validate_contact_phone(
    capture: ContactCapture,
    value: Option<&str>,
    errs: &mut Vec<StepFailureReason>,
) {
    let trimmed = value.map(str::trim).filter(|s| !s.is_empty());
    match (capture, trimmed) {
        (ContactCapture::Hidden, _) | (ContactCapture::Optional, None) => {}
        (ContactCapture::Required, None) => errs.push(StepFailureReason::MissingPhone),
        (ContactCapture::Optional | ContactCapture::Required, Some(phone)) => {
            if !is_plausible_phone(phone) {
                errs.push(StepFailureReason::InvalidPhone);
            }
        }
    }
}

fn is_plausible_phone(phone: &str) -> bool {
    if phone.len() > 32 {
        return false;
    }
    let mut digits = 0usize;
    for ch in phone.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
        } else if !matches!(ch, '+' | '-' | ' ' | '(' | ')') {
            return false;
        }
    }
    digits >= 7
}

fn eval_user_reauth(cfg: &UserReauthStep, ver: Option<&UserReauthVerification>) -> ExprOutcome {
    let Some(ver) = ver else {
        return failed_step(vec![StepFailureReason::NotProvided(
            "user_reauth".to_owned(),
        )]);
    };
    let mut errs = Vec::new();
    if !cfg.methods.contains(&ver.method) {
        errs.push(StepFailureReason::DisallowedReauthMethod(ver.method));
    }
    let sid_ok = !ver.verified_sid.trim().is_empty()
        && !ver.session_user_sid.trim().is_empty()
        && ver
            .verified_sid
            .trim()
            .eq_ignore_ascii_case(ver.session_user_sid.trim());
    if !sid_ok {
        errs.push(StepFailureReason::ReauthSidMismatch);
    }
    if errs.is_empty() {
        passed_step("user_reauth")
    } else {
        failed_step(errs)
    }
}

fn eval_designated_authoriser(
    cfg: &DesignatedAuthoriserStep,
    ver: Option<&AuthoriserVerification>,
) -> ExprOutcome {
    let Some(ver) = ver else {
        return failed_step(vec![StepFailureReason::NotProvided(
            "designated_authoriser".to_owned(),
        )]);
    };
    if !ver.credentials_verified {
        return failed_step(vec![StepFailureReason::AuthoriserCredentialsNotVerified]);
    }
    let auth_sid = ver.authoriser_sid.trim();
    let authorized = !auth_sid.is_empty()
        && cfg.principals.iter().any(|p| {
            let p_sid = p.sid.trim();
            !p_sid.is_empty()
                && (p_sid.eq_ignore_ascii_case(auth_sid)
                    || ver
                        .verified_group_sids
                        .iter()
                        .any(|g| g.trim().eq_ignore_ascii_case(p_sid)))
        });

    if !authorized {
        return failed_step(vec![StepFailureReason::AuthoriserNotAuthorized]);
    }

    ExprOutcome {
        passed: true,
        steps_passed: vec!["designated_authoriser"],
        steps_suppressed: Vec::new(),
        failures: Vec::new(),
        authoriser_sid: Some(auth_sid.to_owned()),
        run_as_authoriser: cfg.mode == AuthoriserMode::RunAsAuthoriser,
    }
}

fn eval_mfa_oidc(cfg: &MfaOidcStep, ver: Option<&OidcVerificationSummary>) -> ExprOutcome {
    let Some(ver) = ver else {
        return failed_step(vec![StepFailureReason::NotProvided("mfa_oidc".to_owned())]);
    };
    if !ver.verified {
        return failed_step(vec![StepFailureReason::OidcNotVerified]);
    }
    if !cfg.allow_different_identity && !ver.identity_matches_session {
        return failed_step(vec![StepFailureReason::OidcIdentityMismatch]);
    }
    passed_step("mfa_oidc")
}
