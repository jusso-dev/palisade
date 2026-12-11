//! GitOps repository layout, reconciliation planning, drift export, and CI/CD
//! PR reporting (#193).
//!
//! Shared between push-mode CLI workflows (`pal policy init|plan|apply|drift`,
//! `pal ci report|comment`) and pull-mode server synchronisation so both sides
//! compute identical plans and diffs.

#![forbid(unsafe_code)]

pub mod layout;
pub mod plan;
pub mod report;

#[cfg(test)]
mod tests;

pub use layout::{
    CANONICAL_DIRS, CONFIG_FILE, EnvironmentConfig, GITATTRIBUTES_FILE, LINT_CONFIG_FILE,
    LayoutError, LintConfig, LoadedBundle, PolicyPatch, PromotionStrategy, RepoConfig,
    ScaffoldOptions, ServerConfig, SimulationThresholds, TenantMapping, load_layout_from_map,
    scaffold_repo,
};
pub use plan::{
    DriftItem, DriftReport, FieldDiff, GitOpsExitCode, MANAGED_BY_ANNOTATION, MANAGED_BY_PREFIX,
    ManagedObject, PlanAction, PlanActionKind, PlanError, PlanFile, PlanOptions, PlanSummary,
    ResourceKind, StalePlanError, StaleRevisionConflict, SuggestedRulePatch, check_stale_revisions,
    compute_bundle_hash, compute_plan, detect_drift, diff_json_values, evaluate_gate_exit_code,
    export_drift_patch, export_suggested_patch, is_managed_by, managed_by_owner, managed_by_value,
};
pub use report::{
    ChangeKind, CiGateInput, CiGateResult, CiReportInput, CommentForge, CommentOutcome,
    DEFAULT_COMMENT_MARKER_PREFIX, EnvSimulationImpact, ExistingComment, ForgeKind, GateCheck,
    LintDiagnostic, LintSeverity, LintSummary, PrCommentTarget, ReportError, RiskFlag,
    SemanticObjectDiff, SemanticRuleChange, SimulationImpact, TestFailure, TestSummary,
    comment_marker, compute_semantic_diff, detect_risky_rule_change, evaluate_ci_gates,
    is_user_writable_path, post_or_update_sticky_comment, render_markdown_report,
};
