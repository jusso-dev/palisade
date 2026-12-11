//! Linter for [`DeveloperProfile`] definitions (#163).
//!
//! Enforces:
//! - Hard error on `allow` rules matched only by bare filename or `any_application`.
//! - Hard error on baseline-deny overrides lacking a named exception record (#172).
//! - Hard error on duplicate rule IDs, invalid duration limits, or malformed working-hours windows.
//! - Warning + standing-exception flag on `entry = always`.
//! - Warning on missing or overdue `review_by` dates (ISM-1582).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::model::{
    DevRuleAction, DevRuleMatcher, DeveloperProfile, EntryMethod, MAX_TENANT_DURATION_SECS,
    MIN_SESSION_DURATION_SECS,
};
use crate::elevation::LintSeverity;
use crate::model::Date;

/// Categorised lint finding code for a [`DeveloperProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum DevProfileLintCode {
    /// An `allow` rule matches solely by bare file name.
    BareFilenameAllowRule {
        /// Rule identifier.
        rule_id: String,
    },
    /// An `allow` rule matches `any_application`.
    AnyApplicationAllowRule {
        /// Rule identifier.
        rule_id: String,
    },
    /// Rule overrides a baseline `final` deny rule without naming an exception record (#172).
    BaselineDenyOverrideWithoutException {
        /// Rule identifier.
        rule_id: String,
    },
    /// Two inline rules in the same profile share an identifier.
    DuplicateRuleId {
        /// Duplicate rule identifier.
        rule_id: String,
    },
    /// Configured default or maximum session duration violates tenant bounds.
    InvalidDurationBounds {
        /// Configured default duration in seconds.
        default_secs: u64,
        /// Configured max duration in seconds.
        max_secs: u64,
    },
    /// Scheduled entry window has invalid weekdays, minutes, or UTC offset.
    InvalidWorkingHoursWindow,
    /// `entry = always` keeps `dev_mode_only` rule sets permanently active (standing exception).
    EntryAlwaysStandingException,
    /// Profile omits a `review_by` date (ISM-1582).
    MissingReviewBy,
    /// Profile's `review_by` date has passed (ISM-1582).
    ReviewOverdue {
        /// Past-due review date.
        review_by: Date,
    },
    /// `requires_both` is disabled, allowing a developer's credentials to match on non-dev devices.
    RequiresBothDisabled,
}

/// One lint finding emitted for a [`DeveloperProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevProfileLintFinding {
    /// Structured finding code.
    pub code: DevProfileLintCode,
    /// Severity (`Error` blocks publishing; `Warning` allows publishing).
    pub severity: LintSeverity,
    /// Marks findings that represent a standing governance exception.
    pub standing_exception: bool,
    /// Human-readable explanation.
    pub message: String,
}

/// Complete lint report for one [`DeveloperProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevProfileLintReport {
    /// Profile identifier that was checked.
    pub profile_id: String,
    /// All emitted findings.
    pub findings: Vec<DevProfileLintFinding>,
    /// `true` if the profile carries a standing exception (such as `entry = always`).
    pub standing_exception: bool,
}

impl DevProfileLintReport {
    /// Returns `true` if any finding has [`LintSeverity::Error`].
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == LintSeverity::Error)
    }

    /// Returns `true` when the profile passes all blocking lint checks.
    #[must_use]
    pub fn is_publishable(&self) -> bool {
        !self.has_errors()
    }

    /// Iterates over blocking lint errors.
    pub fn errors(&self) -> impl Iterator<Item = &DevProfileLintFinding> {
        self.findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Error)
    }

    /// Iterates over non-blocking lint warnings.
    pub fn warnings(&self) -> impl Iterator<Item = &DevProfileLintFinding> {
        self.findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Warning)
    }
}

/// Lints `profile` against security and governance rules as of `today` (UTC calendar date).
#[must_use]
pub fn lint_developer_profile(profile: &DeveloperProfile, today: Date) -> DevProfileLintReport {
    let mut findings = Vec::new();
    let mut seen_rule_ids = BTreeSet::new();

    for rule in &profile.rules {
        if !seen_rule_ids.insert(rule.id.as_str()) {
            findings.push(DevProfileLintFinding {
                code: DevProfileLintCode::DuplicateRuleId {
                    rule_id: rule.id.clone(),
                },
                severity: LintSeverity::Error,
                standing_exception: false,
                message: format!("duplicate rule id '{}' in developer profile", rule.id),
            });
        }

        if rule.action == DevRuleAction::Allow {
            match &rule.matcher {
                DevRuleMatcher::BareFileName { file_name } => {
                    findings.push(DevProfileLintFinding {
                        code: DevProfileLintCode::BareFilenameAllowRule {
                            rule_id: rule.id.clone(),
                        },
                        severity: LintSeverity::Error,
                        standing_exception: false,
                        message: format!(
                            "allow rule '{}' matches only by bare file name '{file_name}'; pin a hash, publisher+product, or scoped path",
                            rule.id
                        ),
                    });
                }
                DevRuleMatcher::AnyApplication => {
                    findings.push(DevProfileLintFinding {
                        code: DevProfileLintCode::AnyApplicationAllowRule {
                            rule_id: rule.id.clone(),
                        },
                        severity: LintSeverity::Error,
                        standing_exception: false,
                        message: format!(
                            "allow rule '{}' uses forbidden 'any_application' matcher in a developer profile",
                            rule.id
                        ),
                    });
                }
                DevRuleMatcher::PinnedHash { .. }
                | DevRuleMatcher::PublisherProduct { .. }
                | DevRuleMatcher::ScopedPath { .. } => {}
            }
        }

        if rule.overrides_baseline_deny
            && rule
                .exception_record_id
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            findings.push(DevProfileLintFinding {
                code: DevProfileLintCode::BaselineDenyOverrideWithoutException {
                    rule_id: rule.id.clone(),
                },
                severity: LintSeverity::Error,
                standing_exception: false,
                message: format!(
                    "rule '{}' overrides a baseline deny rule without a named exception_record_id",
                    rule.id
                ),
            });
        }
    }

    let settings = &profile.dev_mode;
    if settings.max_duration_secs < MIN_SESSION_DURATION_SECS
        || settings.max_duration_secs > MAX_TENANT_DURATION_SECS
        || settings.default_duration_secs < MIN_SESSION_DURATION_SECS
        || settings.default_duration_secs > settings.max_duration_secs
    {
        findings.push(DevProfileLintFinding {
            code: DevProfileLintCode::InvalidDurationBounds {
                default_secs: settings.default_duration_secs,
                max_secs: settings.max_duration_secs,
            },
            severity: LintSeverity::Error,
            standing_exception: false,
            message: format!(
                "developer mode durations (default={}s, max={}s) must stay within [{MIN_SESSION_DURATION_SECS}s, {MAX_TENANT_DURATION_SECS}s] with default <= max",
                settings.default_duration_secs, settings.max_duration_secs
            ),
        });
    }

    match &settings.entry {
        EntryMethod::Always { .. } => {
            findings.push(DevProfileLintFinding {
                code: DevProfileLintCode::EntryAlwaysStandingException,
                severity: LintSeverity::Warning,
                standing_exception: true,
                message: "entry method 'always' keeps dev_mode_only rule sets permanently active; recorded as a standing exception".to_owned(),
            });
        }
        EntryMethod::Scheduled { window } if !window.is_valid() => {
            findings.push(DevProfileLintFinding {
                code: DevProfileLintCode::InvalidWorkingHoursWindow,
                severity: LintSeverity::Error,
                standing_exception: false,
                message: "scheduled developer mode working-hours window is invalid".to_owned(),
            });
        }
        EntryMethod::SelfService { .. }
        | EntryMethod::Approval { .. }
        | EntryMethod::Scheduled { .. } => {}
    }

    if !profile.requires_both {
        findings.push(DevProfileLintFinding {
            code: DevProfileLintCode::RequiresBothDisabled,
            severity: LintSeverity::Warning,
            standing_exception: false,
            message: "requires_both is false; developer credentials could match outside designated developer devices".to_owned(),
        });
    }

    match profile.review_by {
        None => {
            findings.push(DevProfileLintFinding {
                code: DevProfileLintCode::MissingReviewBy,
                severity: LintSeverity::Warning,
                standing_exception: false,
                message: "developer profile is missing a review_by date (ISM-1582)".to_owned(),
            });
        }
        Some(review_by) if review_by < today => {
            findings.push(DevProfileLintFinding {
                code: DevProfileLintCode::ReviewOverdue { review_by },
                severity: LintSeverity::Warning,
                standing_exception: false,
                message: format!(
                    "developer profile review_by date {review_by} is overdue (ISM-1582)"
                ),
            });
        }
        Some(_) => {}
    }

    let standing_exception = findings.iter().any(|f| f.standing_exception);
    DevProfileLintReport {
        profile_id: profile.id.clone(),
        findings,
        standing_exception,
    }
}
