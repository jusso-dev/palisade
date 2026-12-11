//! Policy-compiler activation gating, expiry enforcement, and Essential Eight
//! device outcome labelling for developer exceptions (#172).

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::mode::capped;
use crate::model::Mode;

use super::exceptions::DeveloperException;
use super::table::{DevExceptionCategory, ExpiryAction};

/// Input rule handed to [`compile_with_exception_gating`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GatedRuleInput {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Enforcement mode requested by the policy author.
    pub requested_mode: Mode,
    /// Optional linked developer exception identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_exception_id: Option<String>,
    /// Developer mechanism category when the rule requires a developer
    /// exception (even if no exception ID was linked yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<DevExceptionCategory>,
}

/// Compilation outcome for one rule after developer-exception gating.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompiledRuleOutcome {
    /// Rule compiled in `Enforce` mode (active exception verified or non-dev rule).
    Enforced,
    /// Rule was downgraded to `Audit` mode due to missing, non-active, or expired exception.
    DowngradedToAudit,
    /// Rule was disabled/dropped because its linked exception expired with [`ExpiryAction::Disable`].
    Disabled,
    /// Rule compiled unchanged in its requested non-enforce mode.
    Unchanged,
}

/// Structured machine-readable diagnostic code emitted by exception gating.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompileDiagnosticCode {
    /// Developer allowance rule has no linked exception record.
    MissingException,
    /// Linked exception is `Draft`, `PendingApproval`, or `Retired`.
    ExceptionNotActive,
    /// Linked exception expired and was downgraded to `Audit`.
    ExceptionExpiredDowngraded,
    /// Linked exception expired and was disabled completely.
    ExceptionExpiredDisabled,
    /// Rule references an exception ID not found in the register.
    UnresolvedExceptionReference,
}

/// Severity of a [`CompileDiagnostic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// Non-fatal downgrade or advisory warning.
    Warning,
    /// Blocking or disabling compilation error diagnostic.
    Error,
}

/// Structured policy-compiler diagnostic produced by developer-exception gating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompileDiagnostic {
    /// Machine-readable diagnostic code.
    pub code: CompileDiagnosticCode,
    /// Severity level.
    pub severity: DiagnosticSeverity,
    /// Rule identifier affected.
    pub rule_id: String,
    /// Linked exception identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Developer exception category, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<DevExceptionCategory>,
    /// Mode requested by the policy.
    pub requested_mode: Mode,
    /// Mode produced after gating (`None` when disabled/dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_mode: Option<Mode>,
    /// Actionable human-readable explanation.
    pub message: String,
}

/// Structured expiry event emitted when an expired exception downgrades or
/// disables linked allowances (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpiryEvent {
    /// Expired exception identifier.
    pub exception_id: String,
    /// Exception category.
    pub category: DevExceptionCategory,
    /// Action enforced on linked rules (`Audit` or `Disable`).
    pub action_taken: ExpiryAction,
    /// Rule IDs downgraded or disabled by this expiry.
    pub affected_rule_ids: Vec<String>,
    /// Timestamp when the expiry was observed (Unix seconds).
    pub observed_at: i64,
    /// Human-readable event summary.
    pub message: String,
}

/// One compiled rule output after developer-exception gating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GatedRule {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Effective compiled mode (`None` when disabled/dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_mode: Option<Mode>,
    /// Compilation outcome classification.
    pub outcome: CompiledRuleOutcome,
    /// Linked exception ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
}

/// Complete output of [`compile_with_exception_gating`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GatingResult {
    /// Compiled rules in input order.
    pub rules: Vec<GatedRule>,
    /// Structured compiler diagnostics for downgraded, disabled, or unapproved rules.
    pub diagnostics: Vec<CompileDiagnostic>,
    /// Expiry events aggregated per expired exception.
    pub expiry_events: Vec<ExpiryEvent>,
}

/// Applies developer-exception activation gating to a list of rules at
/// `now_secs` (#172).
///
/// - Rules with no linked exception and no developer category pass through unchanged.
/// - Developer rules linked to an active (`status == Active && now_secs < review_by`)
///   exception compile in their requested mode (including `Enforce`).
/// - Developer rules linked to a `Draft`, `PendingApproval`, or `Retired` exception
///   (or missing/unresolved exception) compile downgraded to `Audit` when `Enforce`
///   was requested, with a structured [`CompileDiagnostic`]. Audit-mode activation
///   is allowed with a warning diagnostic.
/// - Rules linked to an expired exception are either downgraded to `Audit` or
///   disabled (`effective_mode = None`) according to the exception's
///   [`ExpiryAction`], producing both diagnostics and [`ExpiryEvent`] records.
#[must_use]
pub fn compile_with_exception_gating(
    rules: &[GatedRuleInput],
    exceptions: &[DeveloperException],
    now_secs: i64,
) -> GatingResult {
    let by_id: BTreeMap<&str, &DeveloperException> =
        exceptions.iter().map(|e| (e.id.as_str(), e)).collect();

    let mut compiled = Vec::with_capacity(rules.len());
    let mut diagnostics = Vec::new();
    let mut expired_rules_by_exc: BTreeMap<&str, (&DeveloperException, Vec<String>)> =
        BTreeMap::new();

    for rule in rules {
        match (&rule.linked_exception_id, rule.category) {
            (None, None) => {
                let outcome = if rule.requested_mode == Mode::Enforce {
                    CompiledRuleOutcome::Enforced
                } else {
                    CompiledRuleOutcome::Unchanged
                };
                compiled.push(GatedRule {
                    rule_id: rule.rule_id.clone(),
                    effective_mode: Some(rule.requested_mode),
                    outcome,
                    exception_id: None,
                });
            }
            (None, Some(cat)) => {
                let (effective, outcome) = downgrade_if_enforce(rule.requested_mode);
                diagnostics.push(CompileDiagnostic {
                    code: CompileDiagnosticCode::MissingException,
                    severity: DiagnosticSeverity::Warning,
                    rule_id: rule.rule_id.clone(),
                    exception_id: None,
                    category: Some(cat),
                    requested_mode: rule.requested_mode,
                    effective_mode: Some(effective),
                    message: format!(
                        "developer allowance `{}` ({}) has no linked exception; compiled in `{}` mode until approved",
                        rule.rule_id,
                        cat.as_str(),
                        format_mode(effective),
                    ),
                });
                compiled.push(GatedRule {
                    rule_id: rule.rule_id.clone(),
                    effective_mode: Some(effective),
                    outcome,
                    exception_id: None,
                });
            }
            (Some(exc_id), cat_hint) => {
                let Some(&exc) = by_id.get(exc_id.as_str()) else {
                    let (effective, outcome) = downgrade_if_enforce(rule.requested_mode);
                    let severity = if rule.requested_mode == Mode::Enforce {
                        DiagnosticSeverity::Error
                    } else {
                        DiagnosticSeverity::Warning
                    };
                    diagnostics.push(CompileDiagnostic {
                        code: CompileDiagnosticCode::UnresolvedExceptionReference,
                        severity,
                        rule_id: rule.rule_id.clone(),
                        exception_id: Some(exc_id.clone()),
                        category: cat_hint,
                        requested_mode: rule.requested_mode,
                        effective_mode: Some(effective),
                        message: format!(
                            "rule `{}` references unknown developer exception `{exc_id}`; compiled in `{}` mode",
                            rule.rule_id,
                            format_mode(effective),
                        ),
                    });
                    compiled.push(GatedRule {
                        rule_id: rule.rule_id.clone(),
                        effective_mode: Some(effective),
                        outcome,
                        exception_id: Some(exc_id.clone()),
                    });
                    continue;
                };

                if exc.is_active_at(now_secs) {
                    let outcome = if rule.requested_mode == Mode::Enforce {
                        CompiledRuleOutcome::Enforced
                    } else {
                        CompiledRuleOutcome::Unchanged
                    };
                    compiled.push(GatedRule {
                        rule_id: rule.rule_id.clone(),
                        effective_mode: Some(rule.requested_mode),
                        outcome,
                        exception_id: Some(exc.id.clone()),
                    });
                } else if exc.is_expired_at(now_secs) {
                    expired_rules_by_exc
                        .entry(exc.id.as_str())
                        .or_insert_with(|| (exc, Vec::new()))
                        .1
                        .push(rule.rule_id.clone());

                    match exc.expiry_action {
                        ExpiryAction::Disable => {
                            diagnostics.push(CompileDiagnostic {
                                code: CompileDiagnosticCode::ExceptionExpiredDisabled,
                                severity: DiagnosticSeverity::Error,
                                rule_id: rule.rule_id.clone(),
                                exception_id: Some(exc.id.clone()),
                                category: Some(exc.category),
                                requested_mode: rule.requested_mode,
                                effective_mode: None,
                                message: format!(
                                    "developer exception `{}` ({}) expired at {}; rule `{}` disabled",
                                    exc.id,
                                    exc.category.as_str(),
                                    exc.review_by,
                                    rule.rule_id,
                                ),
                            });
                            compiled.push(GatedRule {
                                rule_id: rule.rule_id.clone(),
                                effective_mode: None,
                                outcome: CompiledRuleOutcome::Disabled,
                                exception_id: Some(exc.id.clone()),
                            });
                        }
                        ExpiryAction::Audit => {
                            let effective = capped(rule.requested_mode, Mode::Audit);
                            diagnostics.push(CompileDiagnostic {
                                code: CompileDiagnosticCode::ExceptionExpiredDowngraded,
                                severity: DiagnosticSeverity::Warning,
                                rule_id: rule.rule_id.clone(),
                                exception_id: Some(exc.id.clone()),
                                category: Some(exc.category),
                                requested_mode: rule.requested_mode,
                                effective_mode: Some(effective),
                                message: format!(
                                    "developer exception `{}` ({}) expired at {}; rule `{}` downgraded to `{}` mode",
                                    exc.id,
                                    exc.category.as_str(),
                                    exc.review_by,
                                    rule.rule_id,
                                    format_mode(effective),
                                ),
                            });
                            compiled.push(GatedRule {
                                rule_id: rule.rule_id.clone(),
                                effective_mode: Some(effective),
                                outcome: CompiledRuleOutcome::DowngradedToAudit,
                                exception_id: Some(exc.id.clone()),
                            });
                        }
                    }
                } else {
                    let (effective, outcome) = downgrade_if_enforce(rule.requested_mode);
                    diagnostics.push(CompileDiagnostic {
                        code: CompileDiagnosticCode::ExceptionNotActive,
                        severity: DiagnosticSeverity::Warning,
                        rule_id: rule.rule_id.clone(),
                        exception_id: Some(exc.id.clone()),
                        category: Some(exc.category),
                        requested_mode: rule.requested_mode,
                        effective_mode: Some(effective),
                        message: format!(
                            "developer exception `{}` is `{}` (not active); rule `{}` compiled in `{}` mode",
                            exc.id,
                            exc.status.as_str(),
                            rule.rule_id,
                            format_mode(effective),
                        ),
                    });
                    compiled.push(GatedRule {
                        rule_id: rule.rule_id.clone(),
                        effective_mode: Some(effective),
                        outcome,
                        exception_id: Some(exc.id.clone()),
                    });
                }
            }
        }
    }

    let expiry_events = expired_rules_by_exc
        .into_values()
        .map(|(exc, affected_rule_ids)| ExpiryEvent {
            exception_id: exc.id.clone(),
            category: exc.category,
            action_taken: exc.expiry_action,
            message: format!(
                "developer exception `{}` ({}) expired; applied `{}` to {} rule(s)",
                exc.id,
                exc.category.as_str(),
                exc.expiry_action.as_str(),
                affected_rule_ids.len(),
            ),
            affected_rule_ids,
            observed_at: now_secs,
        })
        .collect();

    GatingResult {
        rules: compiled,
        diagnostics,
        expiry_events,
    }
}

const fn downgrade_if_enforce(requested: Mode) -> (Mode, CompiledRuleOutcome) {
    if matches!(requested, Mode::Enforce) {
        (Mode::Audit, CompiledRuleOutcome::DowngradedToAudit)
    } else {
        (requested, CompiledRuleOutcome::Unchanged)
    }
}

fn format_mode(mode: Mode) -> String {
    format!("{mode:?}").to_ascii_lowercase()
}

/// Essential Eight assessment outcome label for a developer workstation (#172).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceE8Outcome {
    /// Device is enforcing with no developer deviations.
    Effective,
    /// Device's only deviation is active, documented, governed developer exceptions.
    EffectiveWithDocumentedExceptions,
    /// Device carries an active ISM-1544 recommended-blocklist conflict exception.
    AlternateControl,
    /// Device is not enforcing or carries an expired developer exception.
    Ineffective,
}

impl DeviceE8Outcome {
    /// Canonical `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Effective => "effective",
            Self::EffectiveWithDocumentedExceptions => "effective_with_documented_exceptions",
            Self::AlternateControl => "alternate_control",
            Self::Ineffective => "ineffective",
        }
    }

    /// Official Essential Eight Assessment Process Guide display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Effective => "Effective",
            Self::EffectiveWithDocumentedExceptions => "Effective with documented exceptions",
            Self::AlternateControl => "Alternate control",
            Self::Ineffective => "Ineffective",
        }
    }
}

impl fmt::Display for DeviceE8Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Per-device Essential Eight outcome report accounting for developer
/// exceptions (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceOutcomeReport {
    /// Managed device identifier.
    pub device_id: String,
    /// Overall E8 outcome label for the device.
    pub overall_outcome: DeviceE8Outcome,
    /// Specific ISM-1544 recommended-blocklist outcome for the device.
    pub ism_1544_outcome: DeviceE8Outcome,
    /// Active developer exceptions scoped to this device.
    pub active_exception_ids: Vec<String>,
    /// Expired developer exceptions scoped to this device.
    pub expired_exception_ids: Vec<String>,
    /// Active `BlocklistConflict` exception IDs scoped to this device.
    pub blocklist_conflict_ids: Vec<String>,
    /// Human-readable rationale for assessors.
    pub explanation: String,
}

/// Evaluates the Essential Eight outcome label for a single device at
/// `now_secs` (#172).
///
/// - Non-enforcing devices -> [`DeviceE8Outcome::Ineffective`].
/// - Devices with any expired exception -> [`DeviceE8Outcome::Ineffective`].
/// - Devices with an active `BlocklistConflict` exception (and no expired
///   exceptions) -> [`DeviceE8Outcome::AlternateControl`] (for ISM-1544 and
///   overall device label).
/// - Devices whose only deviation is active governed developer exceptions ->
///   [`DeviceE8Outcome::EffectiveWithDocumentedExceptions`].
/// - Enforcing devices with no active or expired developer exceptions ->
///   [`DeviceE8Outcome::Effective`].
#[must_use]
pub fn evaluate_device_outcome(
    device_id: &str,
    device_groups: &[String],
    base_enforcing: bool,
    exceptions: &[DeveloperException],
    now_secs: i64,
) -> DeviceOutcomeReport {
    let mut active_ids = Vec::new();
    let mut expired_ids = Vec::new();
    let mut blocklist_conflict_ids = Vec::new();
    let mut expired_blocklist = false;

    for exc in exceptions {
        if !exc.scope.matches_device(device_id, device_groups) {
            continue;
        }
        if exc.is_active_at(now_secs) {
            active_ids.push(exc.id.clone());
            if exc.category == DevExceptionCategory::BlocklistConflict {
                blocklist_conflict_ids.push(exc.id.clone());
            }
        } else if exc.is_expired_at(now_secs) {
            expired_ids.push(exc.id.clone());
            if exc.category == DevExceptionCategory::BlocklistConflict {
                expired_blocklist = true;
            }
        }
    }

    let (overall_outcome, ism_1544_outcome, explanation) = if !base_enforcing {
        (
            DeviceE8Outcome::Ineffective,
            DeviceE8Outcome::Ineffective,
            "device is not in enforce mode".to_owned(),
        )
    } else if !expired_ids.is_empty() {
        let ism = if expired_blocklist {
            DeviceE8Outcome::Ineffective
        } else if !blocklist_conflict_ids.is_empty() {
            DeviceE8Outcome::AlternateControl
        } else {
            DeviceE8Outcome::Effective
        };
        (
            DeviceE8Outcome::Ineffective,
            ism,
            format!(
                "device has {} expired developer exception(s) awaiting resolution",
                expired_ids.len()
            ),
        )
    } else if !blocklist_conflict_ids.is_empty() {
        (
            DeviceE8Outcome::AlternateControl,
            DeviceE8Outcome::AlternateControl,
            format!(
                "device has {} active ISM-1544 recommended-blocklist conflict exception(s); assessed as Alternate control",
                blocklist_conflict_ids.len()
            ),
        )
    } else if !active_ids.is_empty() {
        (
            DeviceE8Outcome::EffectiveWithDocumentedExceptions,
            DeviceE8Outcome::Effective,
            format!(
                "device enforces application control with {} active governed developer exception(s)",
                active_ids.len()
            ),
        )
    } else {
        (
            DeviceE8Outcome::Effective,
            DeviceE8Outcome::Effective,
            "device enforces application control with no developer exceptions".to_owned(),
        )
    };

    DeviceOutcomeReport {
        device_id: device_id.to_owned(),
        overall_outcome,
        ism_1544_outcome,
        active_exception_ids: active_ids,
        expired_exception_ids: expired_ids,
        blocklist_conflict_ids,
        explanation,
    }
}
