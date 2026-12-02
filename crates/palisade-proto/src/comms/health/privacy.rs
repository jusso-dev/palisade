//! Shared diagnostic scrubbing for local snapshots and authenticated health reports.
use palisade_policy::trace::privacy::Redactor;

// Quoted values can contain escapes or end mid-value when a diagnostic is clipped.
macro_rules! credential_pattern {
    ($prefix:literal) => {
        concat!(
            $prefix,
            r#"(?:"(?:[^"\\\r\n]|\\[^\r\n])*["\\]?|'(?:[^'\\\r\n]|\\[^\r\n])*['\\]?|\S+)"#
        )
    };
}

/// Built-in patterns for credentials in command lines.
pub const DEFAULT_PATTERNS: &[&str] = &[
    // `password=x`, `pwd: x`, `token=x`, `secret=x`, `apikey=x`, ...
    credential_pattern!(
        r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[=:]\s*"
    ),
    // `-p x`, `/p x`, `--password x`, `-password x`, `/password:x`
    credential_pattern!(r"(?:^|\s)(?:-p|/p|--?password|/password)(?:\s+|:)"),
];

/// The secret patterns removed from logs: the command-line defaults, plus
/// credentials and tokens in headers and settings.
pub const LOG_PATTERNS: &[&str] = &[
    // A bare Palisade API token in a diagnostic from an older endpoint.
    r"pal_[a-z0-9]+_[a-z0-9]{8}_[a-z0-9]+",
    // HTTP credentials.
    r"(?:bearer|basic)\s+[A-Za-z0-9+/=._~-]+",
    // User information in a proxy or endpoint URL echoed by a component.
    r#"https?://[^\s/"'?#@]+@"#,
    // Registration codes, break-glass stop/daily codes, enrolment tokens and other named secrets.
    credential_pattern!(
        r"(?:regcode|reg[_-]?code|registration[_ -]?code|(?:stop|daily|unlock)[_ -]?code|(?:enrol|enroll|enrolment|enrollment)[_ -]?token|authorization|cookie|private[_ -]?key)\s*[=:]\s*"
    ),
    // A size-bounded diagnostic or a rotated log may end before the footer.
    r"-----BEGIN[^-\r\n]*PRIVATE KEY-----(?s:.*?)(?:-----END[^-\r\n]*PRIVATE KEY-----|\z)",
    // The same names as quoted keys, as in JSON (`{"authToken":"x"}`,
    // `"password": "x"`, `'apiKey': 'x'`, or `\"token\":\"x\"` escaped
    // inside a JSON string), with any prefix or suffix on the name. A
    // quoted value is removed up to its closing quote, or to the end of the
    // line when it is cut off.
    concat!(
        r#"\\?["'][A-Za-z0-9_.-]*"#,
        r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|regcode|reg[_-]?code|registration[_-]?code|(?:stop|daily|unlock)[_-]?code|authorization|cookie|credentials?)",
        r#"[A-Za-z0-9_.-]*\\?["']\s*[=:]\s*"#,
        r#"(?:\\?"(?:[^"\\\n]|\\[^\n])*"?|'[^'\n]*'?|[^\s,;}\]]+)"#,
    ),
];

/// The redactor for logs and other text that goes into a bundle.
///
/// # Errors
///
/// Diagnostics must stop if a built-in pattern fails to compile.
pub fn redactor() -> Result<Redactor, String> {
    let mut patterns: Vec<&str> = DEFAULT_PATTERNS.to_vec();
    patterns.extend(LOG_PATTERNS);
    Redactor::new(&patterns).map_err(|_| "diagnostic redaction unavailable".to_owned())
}

/// Compile the built-in diagnostic redaction rules once for periodic checks.
pub fn health_redactor() -> std::io::Result<&'static Redactor> {
    static RULES: std::sync::LazyLock<Result<Redactor, String>> =
        std::sync::LazyLock::new(redactor);
    RULES
        .as_ref()
        .map_err(|_| std::io::Error::other("diagnostic redaction unavailable"))
}

/// The same privacy policy applies to check-ins and locally collected snapshots.
pub fn redact_health_detail(redactor: &Redactor, d: &super::HealthDetail) -> super::HealthDetail {
    use super::{HealthDetail, SubsystemHealth, clip};
    use crate::events::BoundedVec;
    let marker = || palisade_policy::trace::privacy::REDACTED;
    let reasons = d
        .degraded_reasons
        .iter()
        .filter_map(|t| scrub_text(redactor, t))
        .collect();
    let rows = d
        .subsystems
        .iter()
        .filter_map(|row| {
            Some(SubsystemHealth {
                name: scrub_text(redactor, &row.name).or_else(|| clip(marker()))?,
                status: row.status,
                message: row.message.as_ref().and_then(|m| scrub_text(redactor, m)),
                restarts: row.restarts,
            })
        })
        .collect();
    HealthDetail {
        native_policies: d
            .native_policies
            .as_ref()
            .map(|inventory| redact_native_inventory(redactor, inventory)),
        state: d.state,
        protection: d.protection,
        // Never longer than the lists they come from.
        degraded_reasons: BoundedVec::new(reasons).unwrap_or_default(),
        subsystems: BoundedVec::new(rows).unwrap_or_default(),
        selftest: d
            .selftest
            .as_ref()
            .map(|summary| redact_selftest(redactor, summary)),
    }
}

/// Scrubs free-text fields in a compact [`super::HealthDelta`] before sending
/// or storing it.
pub fn redact_health_delta(redactor: &Redactor, d: &super::HealthDelta) -> super::HealthDelta {
    use super::{HealthDelta, NativePolicyPatch, SelftestPatch, SubsystemHealth, clip};
    use crate::events::BoundedVec;
    let marker = || palisade_policy::trace::privacy::REDACTED;
    let degraded_reasons = d.degraded_reasons.as_ref().map(|list| {
        BoundedVec::new(
            list.iter()
                .filter_map(|t| scrub_text(redactor, t))
                .collect(),
        )
        .unwrap_or_default()
    });
    let subsystems_changed = BoundedVec::new(
        d.subsystems_changed
            .iter()
            .filter_map(|row| {
                Some(SubsystemHealth {
                    name: scrub_text(redactor, &row.name).or_else(|| clip(marker()))?,
                    status: row.status,
                    message: row.message.as_ref().and_then(|m| scrub_text(redactor, m)),
                    restarts: row.restarts,
                })
            })
            .collect(),
    )
    .unwrap_or_default();
    let subsystems_removed = BoundedVec::new(
        d.subsystems_removed
            .iter()
            .filter_map(|name| scrub_text(redactor, name))
            .collect(),
    )
    .unwrap_or_default();
    let native_policies = d.native_policies.as_ref().map(|patch| match patch {
        NativePolicyPatch::Set { value } => NativePolicyPatch::Set {
            value: redact_native_inventory(redactor, value),
        },
        NativePolicyPatch::Clear => NativePolicyPatch::Clear,
    });
    let selftest = d.selftest.as_ref().map(|patch| match patch {
        SelftestPatch::Set { value } => SelftestPatch::Set {
            value: redact_selftest(redactor, value),
        },
        SelftestPatch::Clear => SelftestPatch::Clear,
    });
    HealthDelta {
        base_version: d.base_version,
        version: d.version,
        state: d.state,
        protection: d.protection,
        degraded_reasons,
        subsystems_changed,
        subsystems_removed,
        native_policies,
        selftest,
    }
}

fn scrub_text<const MAX: usize>(
    r: &Redactor,
    t: &crate::events::Text<MAX>,
) -> Option<crate::events::Text<MAX>> {
    super::clip(&r.redact(t.as_str()))
}

// Friendly names and native tool errors are arbitrary OS text. A path
// can contain a username or share name with no credential-shaped token.
fn native_text<const MAX: usize>(
    r: &Redactor,
    t: &crate::events::Text<MAX>,
) -> Option<crate::events::Text<MAX>> {
    if t.as_str().contains(['\\', '/']) {
        return super::clip(palisade_policy::trace::privacy::REDACTED);
    }
    scrub_text(r, t)
}

fn redact_native_inventory(
    redactor: &Redactor,
    inventory: &super::NativePolicyInventory,
) -> super::NativePolicyInventory {
    use super::{NativePolicy, NativePolicyInventory};
    use crate::events::BoundedVec;
    NativePolicyInventory {
        policies: BoundedVec::new(
            inventory
                .policies
                .iter()
                .map(|policy| NativePolicy {
                    name: policy.name.as_ref().and_then(|s| native_text(redactor, s)),
                    ..policy.clone()
                })
                .collect(),
        )
        .unwrap_or_default(),
        detail: inventory
            .detail
            .as_ref()
            .and_then(|s| native_text(redactor, s)),
        ..inventory.clone()
    }
}

fn redact_selftest(
    redactor: &Redactor,
    summary: &super::SelftestSummary,
) -> super::SelftestSummary {
    use super::{SelftestCheck, SelftestSummary, clip};
    use crate::events::BoundedVec;
    let marker = || palisade_policy::trace::privacy::REDACTED;
    let checks = summary
        .checks
        .iter()
        .filter_map(|c| {
            Some(SelftestCheck {
                name: scrub_text(redactor, &c.name).or_else(|| clip(marker()))?,
                status: c.status,
                message: c.message.as_ref().and_then(|m| scrub_text(redactor, m)),
                duration_ms: c.duration_ms,
            })
        })
        .collect();
    SelftestSummary {
        ran_at: summary.ran_at,
        overall: summary.overall,
        checks: BoundedVec::new(checks).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::health_redactor;

    #[test]
    fn quoted_credentials_are_scrubbed_through_escapes_and_clipping() {
        let rules = health_redactor().unwrap();
        for prefix in ["password=", "--password ", "regcode: "] {
            for value in [r#""one \"Sensitive tail""#, r#"'one \'Sensitive tail'"#] {
                let text = format!("{prefix}{value} visible");
                let safe = rules.redact(&text);
                assert!(safe.ends_with(" visible"));
                assert!(!safe.contains("Sensitive"));
            }
            for value in [
                r#""one \"Sensitive tail"#,
                "'one Sensitive tail",
                "\"one Sensitive\\",
            ] {
                let safe = rules.redact(&format!("{prefix}{value}\nnext line"));
                assert!(safe.ends_with("\nnext line"));
                assert!(!safe.contains("Sensitive"));
            }
        }
    }
}
