//! Shared diagnostic scrubbing for local snapshots and authenticated health reports.

use palisade_policy::trace::privacy::Redactor;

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
    credential_pattern!(
        r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[=:]\s*"
    ),
    credential_pattern!(r"(?:^|\s)(?:-p|/p|--?password|/password)(?:\s+|:)"),
];

/// The secret patterns removed from logs: the command-line defaults, plus credentials and tokens.
pub const LOG_PATTERNS: &[&str] = &[
    r"pal_[a-z0-9]+_[a-z0-9]{8}_[a-z0-9]+",
    r"(?:bearer|basic)\s+[A-Za-z0-9+/=._~-]+",
    r#"https?://[^\s/"'?#@]+@"#,
    credential_pattern!(
        r"(?:regcode|reg[_-]?code|registration[_ -]?code|(?:stop|daily|unlock)[_ -]?code|(?:enrol|enroll|enrolment|enrollment)[_ -]?token|authorization|cookie|private[_ -]?key)\s*[=:]\s*"
    ),
    r"-----BEGIN[^-\r\n]*PRIVATE KEY-----(?s:.*?)(?:-----END[^-\r\n]*PRIVATE KEY-----|\z)",
    concat!(
        r#"\\?["'][A-Za-z0-9_.-]*"#,
        r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|regcode|reg[_-]?code|registration[_-]?code|(?:stop|daily|unlock)[_-]?code|authorization|cookie|credentials?)",
        r#"[A-Za-z0-9_.-]*\\?["']\s*[=:]\s*"#,
        r#"(?:\\?"(?:[^"\\\n]|\\[^\n])*"?|'[^'\n]*'?|[^\s,;}\]]+)"#,
    ),
];

/// The redactor for logs and other text that goes into a bundle.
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

fn redact_subsystems(
    r: &Redactor,
    rows: &[super::SubsystemHealth],
) -> crate::events::BoundedVec<super::SubsystemHealth, { super::MAX_HEALTH_ITEMS }> {
    let marker = palisade_policy::trace::privacy::REDACTED;
    crate::events::BoundedVec::new(
        rows.iter()
            .filter_map(|row| {
                Some(super::SubsystemHealth {
                    name: scrub_text(r, &row.name).or_else(|| super::clip(marker))?,
                    status: row.status,
                    message: row.message.as_ref().and_then(|m| scrub_text(r, m)),
                    restarts: row.restarts,
                })
            })
            .collect(),
    )
    .unwrap_or_default()
}

fn redact_texts<const N: usize, const M: usize>(
    r: &Redactor,
    list: &[crate::events::Text<N>],
) -> crate::events::BoundedVec<crate::events::Text<N>, M> {
    crate::events::BoundedVec::new(list.iter().filter_map(|t| scrub_text(r, t)).collect())
        .unwrap_or_default()
}

/// The same privacy policy applies to check-ins and locally collected snapshots.
pub fn redact_health_detail(r: &Redactor, d: &super::HealthDetail) -> super::HealthDetail {
    super::HealthDetail {
        native_policies: d
            .native_policies
            .as_ref()
            .map(|inv| redact_native_inventory(r, inv)),
        state: d.state,
        protection: d.protection,
        degraded_reasons: redact_texts(r, d.degraded_reasons.as_slice()),
        subsystems: redact_subsystems(r, d.subsystems.as_slice()),
        selftest: d.selftest.as_ref().map(|s| redact_selftest(r, s)),
    }
}

/// Scrubs free-text fields in a compact [`super::HealthDelta`] before sending or storing it.
pub fn redact_health_delta(r: &Redactor, d: &super::HealthDelta) -> super::HealthDelta {
    super::HealthDelta {
        base_version: d.base_version,
        version: d.version,
        state: d.state,
        protection: d.protection,
        degraded_reasons: d
            .degraded_reasons
            .as_ref()
            .map(|l| redact_texts(r, l.as_slice())),
        subsystems_changed: redact_subsystems(r, d.subsystems_changed.as_slice()),
        subsystems_removed: redact_texts(r, d.subsystems_removed.as_slice()),
        native_policies: d.native_policies.as_ref().map(|p| match p {
            super::NativePolicyPatch::Set { value } => super::NativePolicyPatch::Set {
                value: redact_native_inventory(r, value),
            },
            super::NativePolicyPatch::Clear => super::NativePolicyPatch::Clear,
        }),
        selftest: d.selftest.as_ref().map(|p| match p {
            super::SelftestPatch::Set { value } => super::SelftestPatch::Set {
                value: redact_selftest(r, value),
            },
            super::SelftestPatch::Clear => super::SelftestPatch::Clear,
        }),
    }
}

fn scrub_text<const MAX: usize>(
    r: &Redactor,
    t: &crate::events::Text<MAX>,
) -> Option<crate::events::Text<MAX>> {
    super::clip(&r.redact(t.as_str()))
}

fn native_text<const MAX: usize>(
    r: &Redactor,
    t: &crate::events::Text<MAX>,
) -> Option<crate::events::Text<MAX>> {
    if t.as_str().contains(['\\', '/']) {
        super::clip(palisade_policy::trace::privacy::REDACTED)
    } else {
        scrub_text(r, t)
    }
}

fn redact_native_inventory(
    r: &Redactor,
    inv: &super::NativePolicyInventory,
) -> super::NativePolicyInventory {
    super::NativePolicyInventory {
        policies: crate::events::BoundedVec::new(
            inv.policies
                .iter()
                .map(|p| super::NativePolicy {
                    name: p.name.as_ref().and_then(|s| native_text(r, s)),
                    ..p.clone()
                })
                .collect(),
        )
        .unwrap_or_default(),
        detail: inv.detail.as_ref().and_then(|s| native_text(r, s)),
        ..inv.clone()
    }
}

fn redact_selftest(r: &Redactor, summary: &super::SelftestSummary) -> super::SelftestSummary {
    let marker = palisade_policy::trace::privacy::REDACTED;
    let checks = summary
        .checks
        .iter()
        .filter_map(|c| {
            Some(super::SelftestCheck {
                name: scrub_text(r, &c.name).or_else(|| super::clip(marker))?,
                status: c.status,
                message: c.message.as_ref().and_then(|m| scrub_text(r, m)),
                duration_ms: c.duration_ms,
            })
        })
        .collect();
    super::SelftestSummary {
        ran_at: summary.ran_at,
        overall: summary.overall,
        checks: crate::events::BoundedVec::new(checks).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::health_redactor;

    #[test]
    fn quoted_credentials_are_scrubbed_through_escapes_and_clipping() {
        let rules = health_redactor().unwrap();
        for prefix in ["password=", "--password ", "regcode: "] {
            for val in [r#""one \"Sensitive tail""#, r#"'one \'Sensitive tail'"#] {
                let safe = rules.redact(&format!("{prefix}{val} visible"));
                assert!(safe.ends_with(" visible") && !safe.contains("Sensitive"));
            }
            for val in [
                r#""one \"Sensitive tail"#,
                "'one Sensitive tail",
                "\"one Sensitive\\",
            ] {
                let safe = rules.redact(&format!("{prefix}{val}\nnext line"));
                assert!(safe.ends_with("\nnext line") && !safe.contains("Sensitive"));
            }
        }
    }
}
