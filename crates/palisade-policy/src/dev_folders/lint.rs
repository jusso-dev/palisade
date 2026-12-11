//! Pre-publication linter for development folders and performance exclusions (#164).
//!
//! Enforces hard security invariants before policy publication:
//! - Rejects UNC paths, relative roots, and non-final-segment wildcards.
//! - Rejects hard-coded dangerous roots (`Downloads`, `Desktop`, `%TEMP%`,
//!   browser caches, email attachment folders).
//! - Rejects `msi` in `allowed_types`.
//! - Requires non-empty `created_by` toolchain matchers and warns if VCS clients
//!   are included.
//! - Rejects hash-only or publisher-only `perf_exclusion` process matchers;
//!   requires `(path OR signer) + product_name`.
//! - Rejects any attempt to relax enforcement via `perf_exclusion`, detach the
//!   filter on OS developer volumes, or bypass ACL validation.

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::Timestamp;

use super::model::{
    AllowedType, DevFolder, ProcessMatcher, is_hardcoded_denied_root, is_unc_path,
    is_vcs_client_matcher, normalize_path,
};
use super::perf::{DevFoldersPolicy, PerfExclusion, is_executable_ignore_pattern};

/// Severity of a dev-folder or performance-exclusion lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Policy cannot be published until resolved.
    Error,
    /// Security advisory for policy reviewers.
    Warning,
}

/// Stable machine-readable code for a lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintCode {
    /// Missing identifier.
    EmptyId,
    /// Duplicate identifier across rules.
    DuplicateId,
    /// UNC network share root is prohibited.
    UncRootNotAllowed,
    /// Root must be an absolute path or start with `%ENV%`.
    RelativeRootNotAllowed,
    /// Wildcards are permitted only in the final path segment (and never `**`).
    WildcardNotInFinalSegment,
    /// Root points to a hard-coded denied location (Downloads, Desktop, Temp, browser/email cache).
    HardcodedDeniedRoot,
    /// Windows Installer (`msi`) is never allowed in a development folder.
    MsiNotAllowed,
    /// `allowed_types` cannot be empty.
    EmptyAllowedTypes,
    /// `created_by` toolchain matcher group is required and must be non-empty.
    EmptyCreatedBy,
    /// Advisory: including a VCS client in `created_by` allows committed binaries.
    VcsClientInCreatedBy,
    /// A process matcher specifies no criteria.
    EmptyMatcher,
    /// A SHA-256 matcher value is not 64 hex characters.
    InvalidSha256,
    /// Required exception metadata (`exception_id`, `owner`, `justification`) is missing.
    MissingExceptionMetadata,
    /// `review_by` exceeds `expires_at` or the exemption is already expired.
    InvalidReviewOrExpiry,
    /// Advisory: disabling `requires_dev_mode` weakens developer-mode gating.
    DevModeDisabledWarning,
    /// A performance exclusion specifies neither `process` nor `paths`.
    PerfExclusionEmptyScope,
    /// A performance exclusion process matcher lacks `(path || signer) + product_name`.
    PerfExclusionWeakProcessMatcher,
    /// Performance exclusions are tracking-only and may never relax enforcement.
    PerfExclusionEnforcementRelaxed,
    /// Performance exclusion is missing `owner` or `justification`.
    PerfExclusionMissingMetadata,
    /// Intermediate ignore list includes an executable or script extension.
    IntermediateIgnoreExecutable,
    /// OS developer volumes must attach the Palisade filter by default.
    DevVolumeFilterDetached,
    /// Trusted developer volume must keep ACL validation enabled.
    DevVolumeAclBypassed,
    /// Trusted developer volume references an unknown `dev_folder_id`.
    DevVolumeUnknownFolderRef,
}

/// One diagnostic produced by the dev-folder / performance-exclusion linter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    /// Finding severity.
    pub severity: LintSeverity,
    /// Machine-readable code.
    pub code: LintCode,
    /// Field path where the issue was found.
    pub location: String,
    /// Human-readable explanation.
    pub message: String,
}

impl LintFinding {
    fn error(code: LintCode, location: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: LintSeverity::Error,
            code,
            location: location.into(),
            message: message.into(),
        }
    }

    fn warning(code: LintCode, location: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: LintSeverity::Warning,
            code,
            location: location.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for LintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = match self.severity {
            LintSeverity::Error => "error",
            LintSeverity::Warning => "warning",
        };
        write!(f, "[{sev}] {}: {}", self.location, self.message)
    }
}

/// Returns `true` if `findings` contains at least one [`LintSeverity::Error`].
#[must_use]
pub fn has_errors(findings: &[LintFinding]) -> bool {
    findings.iter().any(|f| f.severity == LintSeverity::Error)
}

/// Lints a single [`DevFolder`] definition.
#[must_use]
pub fn lint_dev_folder(folder: &DevFolder, now: Option<Timestamp>) -> Vec<LintFinding> {
    let mut findings = Vec::new();
    let prefix = if folder.id.trim().is_empty() {
        findings.push(LintFinding::error(
            LintCode::EmptyId,
            "dev_folder.id",
            "development folder id must not be empty",
        ));
        "dev_folder".to_owned()
    } else {
        format!("dev_folder({})", folder.id)
    };

    lint_root(&folder.root, &format!("{prefix}.root"), &mut findings);

    if folder.allowed_types.is_empty() {
        findings.push(LintFinding::error(
            LintCode::EmptyAllowedTypes,
            format!("{prefix}.allowed_types"),
            "allowed_types must contain at least one executable type",
        ));
    }
    if folder.allowed_types.contains(&AllowedType::Msi) {
        findings.push(LintFinding::error(
            LintCode::MsiNotAllowed,
            format!("{prefix}.allowed_types"),
            "msi installers are never allowed in a development folder",
        ));
    }

    if folder.created_by.matchers.is_empty() {
        findings.push(LintFinding::error(
            LintCode::EmptyCreatedBy,
            format!("{prefix}.created_by"),
            "created_by toolchain matcher group is required and must not be empty",
        ));
    } else {
        for (idx, matcher) in folder.created_by.matchers.iter().enumerate() {
            let loc = format!("{prefix}.created_by.matchers[{idx}]");
            lint_process_matcher(matcher, &loc, &mut findings);
            if is_vcs_client_matcher(matcher) {
                findings.push(LintFinding::warning(
                    LintCode::VcsClientInCreatedBy,
                    loc,
                    format!(
                        "VCS client '{}' in created_by would allow committed repository binaries",
                        matcher.name
                    ),
                ));
            }
        }
    }

    if let Some(launched) = &folder.launched_by {
        for (idx, matcher) in launched.matchers.iter().enumerate() {
            let loc = format!("{prefix}.launched_by.matchers[{idx}]");
            lint_process_matcher(matcher, &loc, &mut findings);
        }
    }

    if !folder.requires_dev_mode {
        findings.push(LintFinding::warning(
            LintCode::DevModeDisabledWarning,
            format!("{prefix}.requires_dev_mode"),
            "requires_dev_mode is false; dev folders should normally require active developer mode",
        ));
    }

    if folder.exception.exception_id.trim().is_empty()
        || folder.exception.owner.trim().is_empty()
        || folder.exception.justification.trim().is_empty()
    {
        findings.push(LintFinding::error(
            LintCode::MissingExceptionMetadata,
            format!("{prefix}.exception"),
            "exception_id, owner, and justification are all required",
        ));
    }

    if folder.exception.review_by > folder.exception.expires_at.date() {
        findings.push(LintFinding::error(
            LintCode::InvalidReviewOrExpiry,
            format!("{prefix}.exception.review_by"),
            "review_by date cannot be later than expires_at",
        ));
    }
    if let Some(now_ts) = now
        && folder.exception.expires_at <= now_ts
    {
        findings.push(LintFinding::error(
            LintCode::InvalidReviewOrExpiry,
            format!("{prefix}.exception.expires_at"),
            "development folder exemption is already expired",
        ));
    }

    findings
}

/// Lints a single [`PerfExclusion`] definition.
#[must_use]
pub fn lint_perf_exclusion(excl: &PerfExclusion, now: Option<Timestamp>) -> Vec<LintFinding> {
    let mut findings = Vec::new();
    let prefix = if excl.id.trim().is_empty() {
        findings.push(LintFinding::error(
            LintCode::EmptyId,
            "perf_exclusion.id",
            "performance exclusion id must not be empty",
        ));
        "perf_exclusion".to_owned()
    } else {
        format!("perf_exclusion({})", excl.id)
    };

    if !excl.tracking_only {
        findings.push(LintFinding::error(
            LintCode::PerfExclusionEnforcementRelaxed,
            format!("{prefix}.tracking_only"),
            "performance exclusions are tracking-only and may never relax enforcement",
        ));
    }

    if excl.process.is_none() && excl.paths.is_empty() {
        findings.push(LintFinding::error(
            LintCode::PerfExclusionEmptyScope,
            prefix.clone(),
            "performance exclusion must specify a process matcher and/or path patterns",
        ));
    }

    if let Some(proc_matcher) = &excl.process {
        if !proc_matcher.has_strong_identity() {
            findings.push(LintFinding::error(
                LintCode::PerfExclusionWeakProcessMatcher,
                format!("{prefix}.process"),
                "process matcher must include (path_pattern or signer_subject) plus product_name; hash-only or publisher-only matchers are rejected",
            ));
        }
        if let Some(hash) = &proc_matcher.sha256
            && !is_valid_sha256(hash)
        {
            findings.push(LintFinding::error(
                LintCode::InvalidSha256,
                format!("{prefix}.process.sha256"),
                "sha256 must be exactly 64 hexadecimal characters",
            ));
        }
    }

    if excl.owner.trim().is_empty() || excl.justification.trim().is_empty() {
        findings.push(LintFinding::error(
            LintCode::PerfExclusionMissingMetadata,
            prefix.clone(),
            "performance exclusion requires non-empty owner and justification",
        ));
    }

    if let Some(now_ts) = now
        && excl.expires_at <= now_ts
    {
        findings.push(LintFinding::error(
            LintCode::InvalidReviewOrExpiry,
            format!("{prefix}.expires_at"),
            "performance exclusion is already expired",
        ));
    }

    findings
}

/// Lints an entire [`DevFoldersPolicy`] bundle.
#[must_use]
pub fn lint_policy(policy: &DevFoldersPolicy, now: Option<Timestamp>) -> Vec<LintFinding> {
    let mut findings = Vec::new();
    let mut folder_ids = BTreeSet::new();

    for folder in &policy.dev_folders {
        findings.extend(lint_dev_folder(folder, now));
        if !folder.id.trim().is_empty() && !folder_ids.insert(folder.id.clone()) {
            findings.push(LintFinding::error(
                LintCode::DuplicateId,
                format!("dev_folder({})", folder.id),
                format!("duplicate dev_folder id '{}'", folder.id),
            ));
        }
    }

    let mut excl_ids = BTreeSet::new();
    for excl in &policy.perf_exclusions {
        findings.extend(lint_perf_exclusion(excl, now));
        if !excl.id.trim().is_empty() && !excl_ids.insert(excl.id.clone()) {
            findings.push(LintFinding::error(
                LintCode::DuplicateId,
                format!("perf_exclusion({})", excl.id),
                format!("duplicate perf_exclusion id '{}'", excl.id),
            ));
        }
    }

    for (idx, pat) in policy.intermediate_ignores.patterns.iter().enumerate() {
        if is_executable_ignore_pattern(pat) {
            findings.push(LintFinding::error(
                LintCode::IntermediateIgnoreExecutable,
                format!("intermediate_ignores.patterns[{idx}]"),
                format!("intermediate ignore pattern '{pat}' cannot cover executable extensions"),
            ));
        }
    }

    if !policy.dev_volume_policy.attach_filter_by_default {
        findings.push(LintFinding::error(
            LintCode::DevVolumeFilterDetached,
            "dev_volume_policy.attach_filter_by_default",
            "OS developer volumes must attach the Palisade filter by default",
        ));
    }

    for (idx, vol) in policy.dev_volume_policy.trusted_volumes.iter().enumerate() {
        let loc = format!("dev_volume_policy.trusted_volumes[{idx}]");
        if !vol.require_acl_validation {
            findings.push(LintFinding::error(
                LintCode::DevVolumeAclBypassed,
                format!("{loc}.require_acl_validation"),
                "trusted_dev_volume must enforce continuous ACL validation",
            ));
        }
        if !folder_ids.contains(&vol.dev_folder_id) {
            findings.push(LintFinding::error(
                LintCode::DevVolumeUnknownFolderRef,
                format!("{loc}.dev_folder_id"),
                format!(
                    "trusted_dev_volume references unknown dev_folder_id '{}'",
                    vol.dev_folder_id
                ),
            ));
        }
    }

    findings
}

fn lint_root(root: &str, location: &str, findings: &mut Vec<LintFinding>) {
    let norm = normalize_path(root);
    if norm.is_empty() {
        findings.push(LintFinding::error(
            LintCode::RelativeRootNotAllowed,
            location,
            "root path must not be empty",
        ));
        return;
    }

    if is_unc_path(&norm) {
        findings.push(LintFinding::error(
            LintCode::UncRootNotAllowed,
            location,
            "UNC network share paths are not allowed as dev-folder roots",
        ));
        return;
    }

    if !is_absolute_or_env_root(&norm) {
        findings.push(LintFinding::error(
            LintCode::RelativeRootNotAllowed,
            location,
            "root must be an absolute path (e.g. D:\\dev) or start with an environment variable (e.g. %USERPROFILE%\\source)",
        ));
    }

    let segments: Vec<&str> = norm.split('\\').collect();
    if let Some((last, parents)) = segments.split_last() {
        let wildcard_in_parent = parents.iter().any(|s| s.contains('*') || s.contains('?'));
        if wildcard_in_parent || last.contains("**") {
            findings.push(LintFinding::error(
                LintCode::WildcardNotInFinalSegment,
                location,
                "wildcards are allowed only in the final segment and recursive '**' is disallowed in roots",
            ));
        }
    }

    if let Some(reason) = is_hardcoded_denied_root(&norm) {
        findings.push(LintFinding::error(
            LintCode::HardcodedDeniedRoot,
            location,
            format!("root targets a hard-coded denied location: {reason}"),
        ));
    }
}

fn is_absolute_or_env_root(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return true;
    }
    if let Some(rest) = norm.strip_prefix('%')
        && let Some(end) = rest.find('%')
    {
        return end > 0;
    }
    false
}

fn lint_process_matcher(matcher: &ProcessMatcher, location: &str, findings: &mut Vec<LintFinding>) {
    if !matcher.has_any_criterion() {
        findings.push(LintFinding::error(
            LintCode::EmptyMatcher,
            location,
            "process matcher must define at least one criterion",
        ));
    }
    if let Some(hash) = &matcher.sha256
        && !is_valid_sha256(hash)
    {
        findings.push(LintFinding::error(
            LintCode::InvalidSha256,
            format!("{location}.sha256"),
            "sha256 must be exactly 64 hexadecimal characters",
        ));
    }
}

fn is_valid_sha256(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}
