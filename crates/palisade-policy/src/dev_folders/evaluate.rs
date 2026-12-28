//! Deterministic evaluator for scoped development-folder executions and
//! tracking-only performance exclusions (#164).
//!
//! Evaluation is pure and fail-closed: callers supply runtime facts, ACL safety
//! status, origin verification status, and timestamps.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::Timestamp;

use super::model::{
    AllowedType, DevFolder, FileOriginKind, ProcessFacts, canonicalize_path, expand_env_vars_raw,
    glob_match, is_hardcoded_denied_root, is_unc_path, path_under_root,
};
use super::perf::DevFoldersPolicy;

/// Continuous ACL safety state reported by the endpoint agent for a dev-folder root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclSafetyStatus {
    /// Effective permissions verified safe (no non-owner write/DACL/owner access, no reparse/removable risk).
    Safe,
    /// Dev folder has been suspended due to an ACL or filesystem safety violation.
    Suspended {
        /// Reason the root was suspended.
        reason: String,
    },
    /// ACL validation has not yet succeeded (fails closed).
    Unchecked,
}

/// Cryptographic verification status of a file's origin tag against the signed local origin DB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginVerificationStatus {
    /// Origin tag authenticated against the HMAC-verified local origin database.
    Verified,
    /// ADS tag failed HMAC verification or did not match the signed local origin database.
    ForgedOrTampered,
    /// No origin record exists for this file.
    Missing,
    /// Minifilter unavailable (ETW best-effort fallback): dev folder operates in audit-only mode.
    DegradedAuditOnly,
}

/// Facts supplied to [`DevFolderEvaluator::evaluate`] for one execution attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionRequest {
    /// Full path of the file being executed or loaded.
    pub file_path: String,
    /// Classified executable type of the target file.
    pub file_type: AllowedType,
    /// File creation or last-modified timestamp.
    pub file_modified_at: Timestamp,
    /// Current evaluation timestamp.
    pub now: Timestamp,
    /// Whether developer mode is currently active on the device (#163).
    pub dev_mode_active: bool,
    /// Continuous ACL safety state of the matching dev-folder root.
    pub acl_status: AclSafetyStatus,
    /// Origin classification recorded for the file.
    pub origin_kind: FileOriginKind,
    /// Cryptographic verification status of the file's origin tag.
    pub origin_status: OriginVerificationStatus,
    /// Process that created the file, if known.
    pub creator: Option<ProcessFacts>,
    /// Parent process launching the file, if known.
    pub launcher: Option<ProcessFacts>,
    /// True when `origin_kind == ArchiveExtractor` and the extractor is part of the approved toolchain.
    pub archive_extractor_is_toolchain: bool,
    /// Environment variables for expanding `%USERPROFILE%`, `%USERNAME%`, etc.
    pub env_vars: BTreeMap<String, String>,
}

/// Specific reason a development-folder exemption did not allow an execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevFolderDenyReason {
    /// File path is not inside any configured development folder.
    NoMatchingDevFolder,
    /// Windows Installer packages (`.msi`) are never allowed in development folders.
    MsiNeverAllowed,
    /// Target file type is not in `allowed_types`.
    FileTypeNotAllowed,
    /// File matched an `exclude_patterns` entry.
    ExcludedByPattern {
        /// Pattern that blocked the file.
        pattern: String,
    },
    /// Exemption requires developer mode, which is currently inactive.
    DevModeInactive,
    /// Root is suspended due to an ACL or safety violation.
    AclSuspended {
        /// Suspension detail from the ACL validator.
        reason: String,
    },
    /// Root ACL has not been validated (fails closed).
    AclUnchecked,
    /// Exemption has passed its `expires_at` timestamp.
    ExceptionExpired,
    /// File exceeds `max_file_age_hours` (or has a future timestamp).
    FileTooOld {
        /// Computed age in whole hours (or `u64::MAX` if timestamp is in the future).
        age_hours: u64,
        /// Configured maximum age in hours.
        max_hours: u32,
    },
    /// File origin is excluded from development-folder coverage (browser, email, archive, unknown, removable).
    OriginDisallowed {
        /// Disallowed origin kind.
        origin: FileOriginKind,
    },
    /// Origin tag was missing or failed HMAC/database verification.
    OriginNotVerified {
        /// Verification status that caused denial.
        status: OriginVerificationStatus,
    },
    /// Creating process did not match the required `created_by` toolchain group.
    CreatorMismatch,
    /// Launching parent process did not match the configured `launched_by` group.
    LauncherMismatch,
}

/// Full, unsampled audit metadata emitted for every dev-folder allow decision (#164).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowAuditRecord {
    /// Always `"dev_folder"`.
    pub allow_reason: String,
    /// Identifier of the matching [`DevFolder`].
    pub dev_folder_id: String,
    /// Linked exception record identifier (#172).
    pub exception_id: String,
    /// Executed file path.
    pub file_path: String,
    /// Classified executable type.
    pub file_type: AllowedType,
    /// Verified file origin kind.
    pub origin_kind: FileOriginKind,
    /// Image path of the creating toolchain process.
    pub created_by_process: String,
    /// Image path of the launching process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launched_by_process: Option<String>,
    /// True when the allowed file is a script still governed by E07 script policy.
    pub script_policy_required: bool,
    /// Always `false`: dev-folder allows are never sampled.
    pub sampled: bool,
    /// UTC timestamp of the decision.
    pub timestamp: Timestamp,
}

/// Evaluation verdict for an execution attempt against scoped development folders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevFolderDecision {
    /// Execution is allowed under the scoped dev-folder exemption with full audit logging.
    Allow(AllowAuditRecord),
    /// Minifilter is unavailable (degraded ETW mode); recorded as audit-only rather than an enforced allow.
    AuditOnly {
        /// Full unsampled audit record for observability.
        record: AllowAuditRecord,
        /// Reason the decision was downgraded to audit-only.
        degraded_reason: String,
    },
    /// Execution is not allowed by any dev-folder exemption.
    Deny {
        /// Matching dev-folder identifier, if the file fell inside one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dev_folder_id: Option<String>,
        /// Reason for denial.
        reason: DevFolderDenyReason,
    },
}

/// Tracking decision returned for a file write under [`DevFoldersPolicy`].
///
/// Always keeps `enforce_execution == true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerfTrackingDecision {
    /// Skip Palisade origin tagging on this write.
    pub skip_origin_tagging: bool,
    /// Skip write-time SHA-256 computation.
    pub skip_write_hash: bool,
    /// Skip file-inventory update.
    pub skip_inventory_update: bool,
    /// Matched performance-exclusion ID, if any.
    pub matched_exclusion_id: Option<String>,
    /// True if matched by the intermediate non-executable ignore list.
    pub matched_intermediate_ignore: bool,
    /// Always `true`: execution enforcement is never relaxed by performance exclusions.
    pub enforce_execution: bool,
}

/// Pure, deterministic evaluator for [`DevFoldersPolicy`].
#[derive(Clone, Debug)]
pub struct DevFolderEvaluator<'a> {
    policy: &'a DevFoldersPolicy,
}

impl<'a> DevFolderEvaluator<'a> {
    /// Creates a new evaluator bound to `policy`.
    #[must_use]
    pub const fn new(policy: &'a DevFoldersPolicy) -> Self {
        Self { policy }
    }

    /// Evaluates an execution attempt against all configured development folders.
    #[must_use]
    pub fn evaluate(&self, req: &ExecutionRequest) -> DevFolderDecision {
        if req.file_type == AllowedType::Msi
            || AllowedType::from_path(&req.file_path) == AllowedType::Msi
        {
            return DevFolderDecision::Deny {
                dev_folder_id: None,
                reason: DevFolderDenyReason::MsiNeverAllowed,
            };
        }

        let Some(folder) = self.find_matching_folder(&req.file_path, &req.env_vars) else {
            return DevFolderDecision::Deny {
                dev_folder_id: None,
                reason: DevFolderDenyReason::NoMatchingDevFolder,
            };
        };

        evaluate_against_folder(folder, req)
    }

    /// Evaluates tracking-only performance exclusions for a file write.
    ///
    /// Never relaxes execution enforcement (`enforce_execution` is unconditionally `true`).
    #[must_use]
    pub fn evaluate_perf_tracking(
        &self,
        file_path: &str,
        writer: &ProcessFacts,
        now: Timestamp,
    ) -> PerfTrackingDecision {
        if self.policy.intermediate_ignores.matches(file_path) {
            return PerfTrackingDecision {
                skip_origin_tagging: true,
                skip_write_hash: true,
                skip_inventory_update: true,
                matched_exclusion_id: None,
                matched_intermediate_ignore: true,
                enforce_execution: true,
            };
        }

        for excl in &self.policy.perf_exclusions {
            if excl.matches_write(file_path, writer, now) {
                let eff = excl.tracking_effect();
                return PerfTrackingDecision {
                    skip_origin_tagging: eff.skip_origin_tagging,
                    skip_write_hash: eff.skip_write_hash,
                    skip_inventory_update: eff.skip_inventory_update,
                    matched_exclusion_id: Some(excl.id.clone()),
                    matched_intermediate_ignore: false,
                    enforce_execution: !eff.relax_enforcement,
                };
            }
        }

        PerfTrackingDecision {
            skip_origin_tagging: false,
            skip_write_hash: false,
            skip_inventory_update: false,
            matched_exclusion_id: None,
            matched_intermediate_ignore: false,
            enforce_execution: true,
        }
    }

    fn find_matching_folder(
        &self,
        file_path: &str,
        env_vars: &BTreeMap<String, String>,
    ) -> Option<&'a DevFolder> {
        if is_unc_path(file_path) || canonicalize_path(file_path).is_none() {
            return None;
        }
        for folder in &self.policy.dev_folders {
            if is_unc_path(&folder.root)
                || is_hardcoded_denied_root(&folder.root).is_some()
                || canonicalize_path(&folder.root).is_none()
            {
                continue;
            }
            let Ok(raw_expanded) = expand_env_vars_raw(&folder.root, env_vars) else {
                continue;
            };
            let Some(expanded) = canonicalize_path(&raw_expanded) else {
                continue;
            };
            if is_unc_path(&expanded) || is_hardcoded_denied_root(&expanded).is_some() {
                continue;
            }
            if path_under_root(&expanded, file_path) {
                return Some(folder);
            }
        }
        None
    }
}

fn evaluate_against_folder(folder: &DevFolder, req: &ExecutionRequest) -> DevFolderDecision {
    let deny = |reason: DevFolderDenyReason| DevFolderDecision::Deny {
        dev_folder_id: Some(folder.id.clone()),
        reason,
    };

    if req.now >= folder.exception.expires_at {
        return deny(DevFolderDenyReason::ExceptionExpired);
    }

    for pattern in &folder.exclude_patterns {
        if glob_match(pattern, &req.file_path) {
            return deny(DevFolderDenyReason::ExcludedByPattern {
                pattern: pattern.clone(),
            });
        }
    }

    if folder.requires_dev_mode && !req.dev_mode_active {
        return deny(DevFolderDenyReason::DevModeInactive);
    }

    match &req.acl_status {
        AclSafetyStatus::Safe => {}
        AclSafetyStatus::Suspended { reason } => {
            return deny(DevFolderDenyReason::AclSuspended {
                reason: reason.clone(),
            });
        }
        AclSafetyStatus::Unchecked => return deny(DevFolderDenyReason::AclUnchecked),
    }

    if !folder.allowed_types.contains(&req.file_type) {
        return deny(DevFolderDenyReason::FileTypeNotAllowed);
    }

    if let Some(max_hours) = folder.max_file_age_hours {
        let max_secs = u64::from(max_hours).saturating_mul(3_600);
        match req
            .now
            .0
            .checked_sub(req.file_modified_at.0)
            .and_then(|s| u64::try_from(s).ok())
        {
            Some(age_secs) if age_secs <= max_secs => {}
            Some(age_secs) => {
                return deny(DevFolderDenyReason::FileTooOld {
                    age_hours: age_secs / 3_600,
                    max_hours,
                });
            }
            None => {
                return deny(DevFolderDenyReason::FileTooOld {
                    age_hours: u64::MAX,
                    max_hours,
                });
            }
        }
    }

    if req.origin_kind.is_always_disallowed()
        || (req.origin_kind == FileOriginKind::ArchiveExtractor
            && !req.archive_extractor_is_toolchain)
    {
        return deny(DevFolderDenyReason::OriginDisallowed {
            origin: req.origin_kind,
        });
    }

    match req.origin_status {
        OriginVerificationStatus::Verified | OriginVerificationStatus::DegradedAuditOnly => {}
        status @ (OriginVerificationStatus::ForgedOrTampered
        | OriginVerificationStatus::Missing) => {
            return deny(DevFolderDenyReason::OriginNotVerified { status });
        }
    }

    let Some(creator) = &req.creator else {
        return deny(DevFolderDenyReason::CreatorMismatch);
    };
    if !folder.created_by.matches(creator) {
        return deny(DevFolderDenyReason::CreatorMismatch);
    }

    if let Some(launched_by) = &folder.launched_by {
        let Some(launcher) = &req.launcher else {
            return deny(DevFolderDenyReason::LauncherMismatch);
        };
        if !launched_by.matches(launcher) {
            return deny(DevFolderDenyReason::LauncherMismatch);
        }
    }

    let record = AllowAuditRecord {
        allow_reason: "dev_folder".to_owned(),
        dev_folder_id: folder.id.clone(),
        exception_id: folder.exception.exception_id.clone(),
        file_path: req.file_path.clone(),
        file_type: req.file_type,
        origin_kind: req.origin_kind,
        created_by_process: creator.image_path.clone(),
        launched_by_process: req.launcher.as_ref().map(|l| l.image_path.clone()),
        script_policy_required: req.file_type.is_script(),
        sampled: false,
        timestamp: req.now,
    };

    if req.origin_status == OriginVerificationStatus::DegradedAuditOnly {
        return DevFolderDecision::AuditOnly {
            record,
            degraded_reason: "minifilter unavailable; origin attribution is best-effort ETW only"
                .to_owned(),
        };
    }

    DevFolderDecision::Allow(record)
}
