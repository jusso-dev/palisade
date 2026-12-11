//! Strict restrictiveness linter for pre-elevation risk checks and decision hooks (#157).
//!
//! Enforces that:
//! - Every configured `downgrade` and `escalate` target is **strictly more
//!   restrictive** than the rule's base action (risk checks can never widen).
//! - Decision hook `max_outcome` never widens past the rule's base action.
//! - Decision hook `fallback_outcome` is strictly more restrictive than the
//!   effective `max_outcome` (or `block` when `max_outcome` is already `block`).
//! - Hook timeouts, integrity digests, HTTP allowlists, PowerShell signing
//!   requirements and high-risk device revocation invariants hold before
//!   policy publication.

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::checks::{RevocationNetworkFailure, RiskCheckConfig, TimeWindow};
use super::hook::{
    DecisionHookConfig, HookOutcome, HookRuntimeDescriptor, MAX_HOOK_TIMEOUT_MS,
    effective_max_outcome,
};
use super::{ElevationAction, ElevationRiskRule, ElevationSource, RiskVerdict};

/// Severity of a risk-policy lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLintSeverity {
    /// Policy cannot be published until fixed.
    Error,
    /// Advisory warning for operators.
    Warning,
}

/// Machine-readable lint code for elevation risk policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLintCode {
    /// A downgrade target is not strictly more restrictive than the rule action.
    WideningDowngradeTarget,
    /// An escalate target is not strictly more restrictive than the rule action.
    WideningEscalateTarget,
    /// Hook `max_outcome` is less restrictive than the rule action.
    WideningHookMaxOutcome,
    /// Hook `fallback_outcome` is not strictly more restrictive than `max_outcome`.
    WideningHookFallbackOutcome,
    /// Hook `timeout_ms` is zero or exceeds [`MAX_HOOK_TIMEOUT_MS`].
    HookTimeoutOutOfRange,
    /// Hook SHA-256 digest is missing or not 64 hex characters.
    HookInvalidSha256,
    /// PowerShell hook lacks trusted publishers or disables constrained language mode.
    PowerShellHookUntrusted,
    /// Advisory: WASM hooks are preferred over PowerShell hooks.
    PowerShellHookAdvisory,
    /// `reputation.min_score` exceeds 100.
    ReputationInvalidThreshold,
    /// `rate_limit.max_per_hour` is zero.
    ZeroRateLimit,
    /// `recent_detections.lookback_days` is zero.
    ZeroDetectionLookback,
    /// `time_and_network.schedule` has invalid minute bounds.
    InvalidTimeWindow,
    /// `device_risk_level` high risk must deny elevation and revoke active JIT grants.
    DeviceRiskHighNotDenied,
    /// Advisory: `revocation_network_failure: fail_open` weakens elevation assurance.
    RevocationFailOpenAdvisory,
    /// Same check kind appears more than once in the chain.
    DuplicateCheckId,
    /// `http_get.allowed_hosts` contains an invalid or overly broad host entry.
    InvalidHttpAllowlistEntry,
    /// Advisory: on-demand/request/self-service rule omits `deny_os_shells`.
    MissingDenyOsShells,
}

/// One diagnostic finding produced by [`lint_elevation_risk_rule`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskLintFinding {
    /// Finding severity.
    pub severity: RiskLintSeverity,
    /// Stable finding code.
    pub code: RiskLintCode,
    /// Rule or check field path where the problem occurred.
    pub location: String,
    /// Human-readable explanation.
    pub message: String,
}

impl RiskLintFinding {
    fn error(code: RiskLintCode, location: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: RiskLintSeverity::Error,
            code,
            location: location.into(),
            message: message.into(),
        }
    }

    fn warning(
        code: RiskLintCode,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: RiskLintSeverity::Warning,
            code,
            location: location.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for RiskLintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            RiskLintSeverity::Error => "error",
            RiskLintSeverity::Warning => "warning",
        };
        write!(f, "[{sev}] {}: {}", self.location, self.message)
    }
}

/// Returns `true` if any finding has [`RiskLintSeverity::Error`].
#[must_use]
pub fn has_lint_errors(findings: &[RiskLintFinding]) -> bool {
    findings
        .iter()
        .any(|f| f.severity == RiskLintSeverity::Error)
}

/// Lints an [`ElevationRiskRule`] for strict restrictiveness and safety invariants.
#[must_use]
pub fn lint_elevation_risk_rule(rule: &ElevationRiskRule) -> Vec<RiskLintFinding> {
    let mut findings = Vec::new();
    let mut seen_checks = BTreeSet::new();
    let mut has_deny_os_shells = false;

    for (idx, check) in rule.risk_checks.iter().enumerate() {
        let id = check.id();
        let loc = format!("risk_checks[{idx}]({id})");
        if !seen_checks.insert(id) {
            findings.push(RiskLintFinding::warning(
                RiskLintCode::DuplicateCheckId,
                &loc,
                format!("risk check '{id}' is configured more than once"),
            ));
        }
        if id == "deny_os_shells" {
            has_deny_os_shells = true;
        }
        lint_check(&rule.base_action, check, &loc, &mut findings);
    }

    if matches!(
        rule.source,
        ElevationSource::OnDemand | ElevationSource::Request | ElevationSource::SelfService
    ) && !has_deny_os_shells
    {
        findings.push(RiskLintFinding::warning(
            RiskLintCode::MissingDenyOsShells,
            "risk_checks",
            format!(
                "elevation rule for source '{}' omits 'deny_os_shells'",
                rule.source
            ),
        ));
    }

    if let Some(hook) = rule.decision_hook.as_ref() {
        lint_decision_hook(&rule.base_action, hook, &mut findings);
    }

    findings
}

fn lint_verdict_strictness(
    base_action: &ElevationAction,
    verdict: &RiskVerdict,
    location: &str,
    findings: &mut Vec<RiskLintFinding>,
) {
    let Some(target_action) = verdict.to_action() else {
        return;
    };
    if matches!(verdict, RiskVerdict::Deny) {
        return;
    }
    if target_action.restrictiveness_rank() <= base_action.restrictiveness_rank() {
        let (code, kind) = match verdict {
            RiskVerdict::Downgrade(_) => (RiskLintCode::WideningDowngradeTarget, "downgrade"),
            _ => (RiskLintCode::WideningEscalateTarget, "escalate"),
        };
        findings.push(RiskLintFinding::error(
            code,
            location,
            format!(
                "{kind} target '{target_action}' is not strictly more restrictive than base action '{base_action}'"
            ),
        ));
    }
}

fn lint_check(
    base: &ElevationAction,
    check: &RiskCheckConfig,
    loc: &str,
    findings: &mut Vec<RiskLintFinding>,
) {
    match check {
        RiskCheckConfig::DenyOsShells(c) => {
            lint_verdict_strictness(base, &c.outcome, &format!("{loc}.outcome"), findings);
        }
        RiskCheckConfig::SignatureRequired(c) => {
            lint_verdict_strictness(base, &c.on_failure, &format!("{loc}.on_failure"), findings);
            if c.revocation_network_failure == RevocationNetworkFailure::FailOpen {
                findings.push(RiskLintFinding::warning(
                    RiskLintCode::RevocationFailOpenAdvisory,
                    format!("{loc}.revocation_network_failure"),
                    "revocation_network_failure is fail_open; fail_closed is recommended for elevation",
                ));
            }
        }
        RiskCheckConfig::Provenance(c) => {
            lint_verdict_strictness(
                base,
                &c.internet_outcome,
                &format!("{loc}.internet_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.removable_outcome,
                &format!("{loc}.removable_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.network_share_outcome,
                &format!("{loc}.network_share_outcome"),
                findings,
            );
        }
        RiskCheckConfig::UserWritableLocation(c) => {
            lint_verdict_strictness(base, &c.outcome, &format!("{loc}.outcome"), findings);
        }
        RiskCheckConfig::DeviceRiskLevel(c) => {
            lint_verdict_strictness(
                base,
                &c.low_outcome,
                &format!("{loc}.low_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.medium_outcome,
                &format!("{loc}.medium_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.high_outcome,
                &format!("{loc}.high_outcome"),
                findings,
            );
            if c.high_outcome != RiskVerdict::Deny || !c.revoke_jit_on_high {
                findings.push(RiskLintFinding::error(
                    RiskLintCode::DeviceRiskHighNotDenied,
                    loc,
                    "device_risk_level high risk must deny all elevation and set revoke_jit_on_high=true",
                ));
            }
        }
        RiskCheckConfig::RecentDetections(c) => {
            lint_verdict_strictness(base, &c.outcome, &format!("{loc}.outcome"), findings);
            if c.lookback_days == 0 {
                findings.push(RiskLintFinding::error(
                    RiskLintCode::ZeroDetectionLookback,
                    format!("{loc}.lookback_days"),
                    "recent_detections lookback_days must be at least 1",
                ));
            }
        }
        RiskCheckConfig::VulnerabilityContext(c) => {
            lint_verdict_strictness(
                base,
                &c.on_high_severity,
                &format!("{loc}.on_high_severity"),
                findings,
            );
        }
        RiskCheckConfig::Reputation(c) => {
            if c.min_score > 100 {
                findings.push(RiskLintFinding::error(
                    RiskLintCode::ReputationInvalidThreshold,
                    format!("{loc}.min_score"),
                    format!("reputation min_score {} exceeds maximum 100", c.min_score),
                ));
            }
            lint_verdict_strictness(
                base,
                &c.below_threshold_outcome,
                &format!("{loc}.below_threshold_outcome"),
                findings,
            );
            lint_verdict_strictness(base, &c.on_unknown, &format!("{loc}.on_unknown"), findings);
        }
        RiskCheckConfig::LocalReputationScore(c) => {
            lint_verdict_strictness(
                base,
                &c.high_band_outcome,
                &format!("{loc}.high_band_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.medium_band_outcome,
                &format!("{loc}.medium_band_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.low_band_outcome,
                &format!("{loc}.low_band_outcome"),
                findings,
            );
        }
        RiskCheckConfig::UserRisk(c) => {
            lint_verdict_strictness(
                base,
                &c.low_outcome,
                &format!("{loc}.low_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.medium_outcome,
                &format!("{loc}.medium_outcome"),
                findings,
            );
            lint_verdict_strictness(
                base,
                &c.high_outcome,
                &format!("{loc}.high_outcome"),
                findings,
            );
        }
        RiskCheckConfig::RateLimit(c) => {
            if c.max_per_hour == 0 {
                findings.push(RiskLintFinding::error(
                    RiskLintCode::ZeroRateLimit,
                    format!("{loc}.max_per_hour"),
                    "rate_limit max_per_hour must be at least 1",
                ));
            }
            lint_verdict_strictness(
                base,
                &c.on_exceeded,
                &format!("{loc}.on_exceeded"),
                findings,
            );
        }
        RiskCheckConfig::TimeAndNetwork(c) => {
            if let Some(window) = c.schedule.as_ref() {
                lint_time_window(window, &format!("{loc}.schedule"), findings);
            }
            lint_verdict_strictness(
                base,
                &c.on_violation,
                &format!("{loc}.on_violation"),
                findings,
            );
        }
    }
}

fn lint_time_window(window: &TimeWindow, loc: &str, findings: &mut Vec<RiskLintFinding>) {
    if window.start_minute_utc >= 1440
        || window.end_minute_utc == 0
        || window.end_minute_utc > 1440
        || window.start_minute_utc == window.end_minute_utc
    {
        findings.push(RiskLintFinding::error(
            RiskLintCode::InvalidTimeWindow,
            loc,
            format!(
                "invalid schedule window {}..{} (expected start 0..1440, end 1..=1440, start != end)",
                window.start_minute_utc, window.end_minute_utc
            ),
        ));
    }
}

fn lint_decision_hook(
    base: &ElevationAction,
    hook: &DecisionHookConfig,
    findings: &mut Vec<RiskLintFinding>,
) {
    if hook.timeout_ms == 0 || hook.timeout_ms > MAX_HOOK_TIMEOUT_MS {
        findings.push(RiskLintFinding::error(
            RiskLintCode::HookTimeoutOutOfRange,
            "decision_hook.timeout_ms",
            format!(
                "hook timeout_ms {} must be in 1..={MAX_HOOK_TIMEOUT_MS}",
                hook.timeout_ms
            ),
        ));
    }

    let rule_cap = HookOutcome::from_elevation_action(base);
    if let Some(max_out) = hook.max_outcome.as_ref()
        && !max_out.is_at_least_as_restrictive_as(&rule_cap)
    {
        findings.push(RiskLintFinding::error(
            RiskLintCode::WideningHookMaxOutcome,
            "decision_hook.max_outcome",
            format!(
                "hook max_outcome '{max_out}' is less restrictive than base rule ceiling '{rule_cap}'"
            ),
        ));
    }

    let eff_max = effective_max_outcome(base, hook.max_outcome.as_ref());
    let fallback_valid = if eff_max == HookOutcome::Block {
        hook.fallback_outcome == HookOutcome::Block
    } else {
        hook.fallback_outcome.restrictiveness_rank() > eff_max.restrictiveness_rank()
    };
    if !fallback_valid {
        findings.push(RiskLintFinding::error(
            RiskLintCode::WideningHookFallbackOutcome,
            "decision_hook.fallback_outcome",
            format!(
                "hook fallback_outcome '{}' must be strictly more restrictive than effective max_outcome '{eff_max}'",
                hook.fallback_outcome
            ),
        ));
    }

    if !is_valid_sha256_hex(hook.runtime.sha256()) {
        findings.push(RiskLintFinding::error(
            RiskLintCode::HookInvalidSha256,
            "decision_hook.runtime.sha256",
            "hook runtime sha256 must be a 64-character hexadecimal digest",
        ));
    }

    match &hook.runtime {
        HookRuntimeDescriptor::Wasm(wasm) => {
            for (idx, host) in wasm.capabilities.http_get.allowed_hosts.iter().enumerate() {
                if !is_valid_host_pattern(host) {
                    findings.push(RiskLintFinding::error(
                        RiskLintCode::InvalidHttpAllowlistEntry,
                        format!("decision_hook.runtime.capabilities.http_get.allowed_hosts[{idx}]"),
                        format!("invalid HTTP allowlist host pattern '{host}'"),
                    ));
                }
            }
        }
        HookRuntimeDescriptor::PowerShell(ps) => {
            findings.push(RiskLintFinding::warning(
                RiskLintCode::PowerShellHookAdvisory,
                "decision_hook.runtime",
                "PowerShell decision hooks carry higher attack surface; WASM hooks are preferred",
            ));
            let has_valid_publisher = !ps.trusted_publishers.is_empty()
                && ps.trusted_publishers.iter().all(|p| !p.trim().is_empty());
            if !has_valid_publisher || !ps.constrained_language {
                findings.push(RiskLintFinding::error(
                    RiskLintCode::PowerShellHookUntrusted,
                    "decision_hook.runtime",
                    "PowerShell hooks require non-empty trusted_publishers and constrained_language=true",
                ));
            }
        }
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_host_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed == "*."
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        !rest.is_empty() && !rest.contains('*')
    } else {
        !trimmed.contains('*')
    }
}
