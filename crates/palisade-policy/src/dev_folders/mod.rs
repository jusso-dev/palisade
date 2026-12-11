//! Scoped development-folder exemptions and performance exclusions (#164).
//!
//! Enables developers to execute toolchain-built binaries from tightly scoped
//! per-user or shared-group roots while maintaining continuous ACL safety,
//! cryptographic origin verification, developer-mode gating, and full unsampled
//! audit logging.
//!
//! Also provides tracking-only performance exclusions, an editable intermediate
//! build-artefact ignore list, host-bound compiler temp-folder library rules,
//! and OS developer-volume attachment policies that **never** relax execution
//! enforcement.
//!
//! - [`model`]: policy data types, hard-coded root deny list, path expansion,
//!   and toolchain process matchers.
//! - [`perf`]: tracking-only [`PerfExclusion`], [`IntermediateIgnoreList`],
//!   host-bound [`CompilerTempRule`], and [`DevVolumePolicy`].
//! - [`lint`]: pre-publication safety and hygiene linter for dev folders and
//!   performance exclusions.
//! - [`evaluate`]: pure, deterministic evaluator for dev-folder executions and
//!   tracking decisions with full unsampled audit metadata.

#![forbid(unsafe_code)]

pub mod evaluate;
pub mod lint;
pub mod model;
pub mod perf;

pub use evaluate::{
    AclSafetyStatus, AllowAuditRecord, DevFolderDecision, DevFolderDenyReason, DevFolderEvaluator,
    ExecutionRequest, OriginVerificationStatus, PerfTrackingDecision,
};
pub use lint::{
    LintCode, LintFinding, LintSeverity, has_errors, lint_dev_folder, lint_perf_exclusion,
    lint_policy,
};
pub use model::{
    AllowedType, DENIED_ROOT_PATTERNS, DevFolder, DevScriptKind, ExceptionMetadata, FileOriginKind,
    OwnerScope, PathExpandError, ProcessFacts, ProcessMatcher, ToolchainMatcherGroup,
    VCS_CLIENT_NAMES, expand_env_vars, glob_match, is_hardcoded_denied_root, is_unc_path,
    is_vcs_client_matcher, normalize_path,
};
pub use perf::{
    CompilerTempDecision, CompilerTempDenyReason, CompilerTempLoadRequest, CompilerTempRule,
    DEFAULT_BUILD_CACHE_PATHS, DEFAULT_INTERMEDIATE_IGNORE_PATTERNS, DevFoldersPolicy,
    DevVolumeDecision, DevVolumePolicy, IntermediateIgnoreError, IntermediateIgnoreList,
    PerfExclusion, PerfProcessMatcher, TrackingEffect, TrustedDevVolume,
};

#[cfg(test)]
mod tests;
