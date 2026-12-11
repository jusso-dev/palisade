//! Policy linter for brokered service control and content rules (#153).
//!
//! [`lint_policy`] inspects every rule in a [`BrokeredAccessPolicy`] in a
//! single pass and returns findings with a stable [`LintCode`], [`Severity`],
//! RFC 6901 JSON pointer, and actionable message. Policies with any
//! [`Severity::Error`] finding must be rejected before publication.

use std::collections::BTreeSet;
use std::fmt;

use super::content::{ContentRuleAction, MAX_GRANT_TTL_SECONDS, is_blocked_executable_for_write};
use super::service::{
    MAX_DACL_TTL_SECONDS, ServiceConfigField, ServiceRuleAction, ServiceRuleScope,
    is_builtin_protected_service,
};
use super::{BrokeredAccessPolicy, is_valid_sha256_hex};
use crate::containment_access::env::expand;
use crate::exceptions::windows::wildcard_fold_match;
use crate::validate::Severity;

macro_rules! lint_codes {
    ($( $(#[$meta:meta])* $var:ident => $name:literal $([$sev:ident])? ),+ $(,)?) => {
        /// Stable identifier for a brokered-access lint finding.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum LintCode {
            $( $(#[$meta])* $var ),+
        }

        impl LintCode {
            /// The stable `snake_case` name.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$var => $name),+ }
            }

            /// The severity associated with this lint code.
            #[must_use]
            pub const fn severity(self) -> Severity {
                match self { $(Self::$var => lint_codes!(@sev $($sev)?)),+ }
            }
        }
    };
    (@sev warn) => { Severity::Warning };
    (@sev) => { Severity::Error };
}

lint_codes! {
    /// A rule has a blank or whitespace-only ID.
    EmptyRuleId => "brokered_empty_rule_id",
    /// Two rules in the same section share an ID.
    DuplicateRuleId => "brokered_duplicate_rule_id",
    /// A service rule specifies no service name, display name, or binary matcher.
    EmptyServiceMatcher => "service_empty_matcher",
    /// A rule specifies an empty action/operation list.
    EmptyOperations => "brokered_empty_operations",
    /// A service rule attempts to permit `bin_path` in `allowed_config_fields`.
    BinPathConfigForbidden => "service_bin_path_forbidden",
    /// A service rule has an out-of-range temporary DACL TTL.
    InvalidDaclTtl => "service_invalid_dacl_ttl",
    /// A binary or process SHA-256 matcher is not 64 hex characters.
    InvalidSha256 => "brokered_invalid_sha256",
    /// An allow/prompt rule targets a built-in or tenant protected service for a disruptive action.
    ProtectedServiceTargeted => "service_protected_service_targeted" [warn],
    /// A `block` rule on a protected service uses `standard_users` instead of `all_users`.
    ProtectedBlockNarrowScope => "service_protected_block_narrow_scope" [warn],
    /// A content rule has an empty `controlling_process` matcher (mandatory).
    EmptyControllingProcess => "content_empty_controlling_process",
    /// A content rule specifies no target paths or registry keys.
    EmptyPaths => "content_empty_paths",
    /// A file path pattern is empty, relative, or has an invalid env-var macro.
    InvalidPathPattern => "content_invalid_path_pattern",
    /// An `elevate_access` write/create/move rule targets an excluded executable extension.
    ExecutableWriteExcluded => "content_executable_write_excluded",
    /// `allow_library_content` is enabled without a non-empty justification.
    LibraryContentMissingJustification => "content_library_missing_justification",
    /// A content rule path uses a drive letter where UNC is preferred.
    DriveLetterOverUnc => "content_drive_letter_over_unc" [warn],
    /// A content rule has an out-of-range grant TTL.
    InvalidGrantTtl => "content_invalid_grant_ttl",
    /// A `registry_access` key does not start with a recognised registry hive prefix.
    InvalidRegistryKey => "content_invalid_registry_key",
}

/// One finding produced by [`lint_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintFinding {
    /// Stable lint code.
    pub code: LintCode,
    /// Finding severity (`Error` blocks publication; `Warning` is advisory).
    pub severity: Severity,
    /// RFC 6901 JSON Pointer relative to [`BrokeredAccessPolicy`].
    pub pointer: String,
    /// Human-readable description of the problem.
    pub message: String,
}

impl fmt::Display for LintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {}: {}",
            self.code.as_str(),
            self.pointer,
            self.message
        )
    }
}

/// Returns `true` if any finding in `findings` has [`Severity::Error`].
#[must_use]
pub fn has_errors(findings: &[LintFinding]) -> bool {
    findings.iter().any(|f| f.severity == Severity::Error)
}

struct Linter {
    out: Vec<LintFinding>,
}

impl Linter {
    fn push(&mut self, code: LintCode, pointer: String, message: impl Into<String>) {
        self.out.push(LintFinding {
            code,
            severity: code.severity(),
            pointer,
            message: message.into(),
        });
    }
}

fn is_valid_registry_prefix(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    [
        r"HKLM\",
        r"HKEY_LOCAL_MACHINE\",
        r"HKCU\",
        r"HKEY_CURRENT_USER\",
        r"HKU\",
        r"HKEY_USERS\",
        r"HKCR\",
        r"HKEY_CLASSES_ROOT\",
        r"HKCC\",
        r"HKEY_CURRENT_CONFIG\",
        r"\REGISTRY\",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
}

fn looks_like_drive_letter(path: &str) -> bool {
    let bytes = path.trim().as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_absolute_expanded(expanded: &str) -> bool {
    let s = expanded.trim();
    s.starts_with(r"\\")
        || s.starts_with(r"\Device\")
        || s.starts_with(r"\device\")
        || looks_like_drive_letter(s)
}

/// Lints `policy` and returns every error and warning finding in one pass.
#[must_use]
pub fn lint_policy(policy: &BrokeredAccessPolicy) -> Vec<LintFinding> {
    let mut linter = Linter { out: Vec::new() };
    lint_service_section(&mut linter, policy);
    lint_file_content_section(&mut linter, policy);
    lint_registry_content_section(&mut linter, policy);
    linter.out
}

fn lint_service_section(linter: &mut Linter, policy: &BrokeredAccessPolicy) {
    let mut seen_ids = BTreeSet::new();
    for (idx, rule) in policy.service.rules.iter().enumerate() {
        let base = format!("/service/rules/{idx}");
        if rule.id.trim().is_empty() {
            linter.push(
                LintCode::EmptyRuleId,
                format!("{base}/id"),
                "service rule id must not be empty",
            );
        } else if !seen_ids.insert(rule.id.clone()) {
            linter.push(
                LintCode::DuplicateRuleId,
                format!("{base}/id"),
                format!("duplicate service rule id '{}'", rule.id),
            );
        }

        let no_binary = rule
            .binary
            .as_ref()
            .is_none_or(super::service::ServiceBinaryMatcher::is_empty);
        if rule.service_name.is_none() && rule.display_name.is_none() && no_binary {
            linter.push(
                LintCode::EmptyServiceMatcher,
                base.clone(),
                "service rule must specify service_name, display_name, or binary matcher",
            );
        }

        if let Some(sha) = rule.binary.as_ref().and_then(|b| b.sha256.as_deref())
            && !is_valid_sha256_hex(sha.trim())
        {
            linter.push(
                LintCode::InvalidSha256,
                format!("{base}/binary/sha256"),
                "service binary sha256 must be 64 hexadecimal characters",
            );
        }

        if rule.actions.is_empty() {
            linter.push(
                LintCode::EmptyOperations,
                format!("{base}/actions"),
                "service rule must list at least one action",
            );
        }

        if rule
            .allowed_config_fields
            .contains(&ServiceConfigField::BinPath)
        {
            linter.push(
                LintCode::BinPathConfigForbidden,
                format!("{base}/allowed_config_fields"),
                "changing bin_path is hard-coded forbidden via brokered configure",
            );
        }

        if let Some(ttl) = rule.dacl_ttl_seconds
            && (ttl == 0 || ttl > MAX_DACL_TTL_SECONDS)
        {
            linter.push(
                LintCode::InvalidDaclTtl,
                format!("{base}/dacl_ttl_seconds"),
                format!("dacl_ttl_seconds must be between 1 and {MAX_DACL_TTL_SECONDS}"),
            );
        }

        if let Some(name) = &rule.service_name {
            let targets_protected = is_builtin_protected_service(name)
                || policy
                    .service
                    .protected_services
                    .iter()
                    .any(|p| wildcard_fold_match(p, name));
            if targets_protected {
                if matches!(
                    rule.outcome,
                    ServiceRuleAction::AllowBrokered | ServiceRuleAction::Prompt
                ) && rule.actions.iter().any(|a| a.is_disruptive())
                {
                    linter.push(
                        LintCode::ProtectedServiceTargeted,
                        format!("{base}/service_name"),
                        "disruptive action on a protected service requires an active support token at runtime",
                    );
                } else if rule.outcome == ServiceRuleAction::Block
                    && rule.scope == ServiceRuleScope::StandardUsers
                {
                    linter.push(
                        LintCode::ProtectedBlockNarrowScope,
                        format!("{base}/scope"),
                        "block rule on a protected service should use scope=all_users",
                    );
                }
            }
        }
    }
}

fn lint_file_content_section(linter: &mut Linter, policy: &BrokeredAccessPolicy) {
    let mut seen_ids = BTreeSet::new();
    for (idx, rule) in policy.content.file_rules.iter().enumerate() {
        let base = format!("/content/file_rules/{idx}");
        if rule.id.trim().is_empty() {
            linter.push(
                LintCode::EmptyRuleId,
                format!("{base}/id"),
                "file content rule id must not be empty",
            );
        } else if !seen_ids.insert(rule.id.clone()) {
            linter.push(
                LintCode::DuplicateRuleId,
                format!("{base}/id"),
                format!("duplicate file content rule id '{}'", rule.id),
            );
        }

        if rule.controlling_process.is_empty() {
            linter.push(
                LintCode::EmptyControllingProcess,
                format!("{base}/controlling_process"),
                "controlling_process matcher is mandatory and must specify at least one criterion",
            );
        }

        if let Some(sha) = rule.controlling_process.sha256.as_deref()
            && !is_valid_sha256_hex(sha.trim())
        {
            linter.push(
                LintCode::InvalidSha256,
                format!("{base}/controlling_process/sha256"),
                "controlling_process sha256 must be 64 hexadecimal characters",
            );
        }

        if rule.paths.is_empty() {
            linter.push(
                LintCode::EmptyPaths,
                format!("{base}/paths"),
                "file content rule must specify at least one path",
            );
        }

        if rule.operations.is_empty() {
            linter.push(
                LintCode::EmptyOperations,
                format!("{base}/operations"),
                "file content rule must list at least one operation",
            );
        }

        if rule.allow_library_content && !rule.has_library_justification() {
            linter.push(
                LintCode::LibraryContentMissingJustification,
                format!("{base}/library_content_justification"),
                "allow_library_content requires a non-empty justification",
            );
        }

        if let Some(ttl) = rule.grant_ttl_seconds
            && (ttl == 0 || ttl > MAX_GRANT_TTL_SECONDS)
        {
            linter.push(
                LintCode::InvalidGrantTtl,
                format!("{base}/grant_ttl_seconds"),
                format!("grant_ttl_seconds must be between 1 and {MAX_GRANT_TTL_SECONDS}"),
            );
        }

        let elevates_write = rule.action == ContentRuleAction::ElevateAccess
            && rule.operations.iter().any(|op| op.is_write_or_create());

        for (pidx, entry) in rule.paths.iter().enumerate() {
            let ptr = format!("{base}/paths/{pidx}/pattern");
            let trimmed = entry.pattern.trim();
            if trimmed.is_empty() {
                linter.push(
                    LintCode::InvalidPathPattern,
                    ptr,
                    "path pattern must not be empty",
                );
                continue;
            }
            match expand(trimmed, None) {
                Err(_) => {
                    linter.push(
                        LintCode::InvalidPathPattern,
                        ptr,
                        format!("invalid environment macro in path pattern '{trimmed}'"),
                    );
                    continue;
                }
                Ok(expanded) => {
                    if !is_absolute_expanded(&expanded) {
                        linter.push(
                            LintCode::InvalidPathPattern,
                            ptr.clone(),
                            format!("path pattern '{trimmed}' must be absolute"),
                        );
                    }
                }
            }

            if looks_like_drive_letter(trimmed) {
                linter.push(
                    LintCode::DriveLetterOverUnc,
                    ptr.clone(),
                    "prefer UNC or environment-variable paths over raw drive letters",
                );
            }

            if elevates_write
                && is_blocked_executable_for_write(
                    trimmed,
                    rule.allow_library_content,
                    rule.has_library_justification(),
                )
            {
                linter.push(
                    LintCode::ExecutableWriteExcluded,
                    ptr,
                    format!(
                        "executable content pattern '{trimmed}' is excluded from elevate_access write/create/move"
                    ),
                );
            }
        }
    }
}

fn lint_registry_content_section(linter: &mut Linter, policy: &BrokeredAccessPolicy) {
    let mut seen_ids = BTreeSet::new();
    for (idx, rule) in policy.content.registry_rules.iter().enumerate() {
        let base = format!("/content/registry_rules/{idx}");
        if rule.id.trim().is_empty() {
            linter.push(
                LintCode::EmptyRuleId,
                format!("{base}/id"),
                "registry content rule id must not be empty",
            );
        } else if !seen_ids.insert(rule.id.clone()) {
            linter.push(
                LintCode::DuplicateRuleId,
                format!("{base}/id"),
                format!("duplicate registry content rule id '{}'", rule.id),
            );
        }

        if rule.controlling_process.is_empty() {
            linter.push(
                LintCode::EmptyControllingProcess,
                format!("{base}/controlling_process"),
                "controlling_process matcher is mandatory",
            );
        }

        if rule.keys.is_empty() {
            linter.push(
                LintCode::EmptyPaths,
                format!("{base}/keys"),
                "registry content rule must specify at least one key",
            );
        }

        if rule.operations.is_empty() {
            linter.push(
                LintCode::EmptyOperations,
                format!("{base}/operations"),
                "registry content rule must list at least one operation",
            );
        }

        for (kidx, key) in rule.keys.iter().enumerate() {
            if !is_valid_registry_prefix(key) {
                linter.push(
                    LintCode::InvalidRegistryKey,
                    format!("{base}/keys/{kidx}"),
                    format!("registry key '{key}' must start with a recognised hive prefix"),
                );
            }
        }
    }
}
