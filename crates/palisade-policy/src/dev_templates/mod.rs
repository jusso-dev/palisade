//! Curated, versioned developer policy templates including AI coding assistants
//! and local stdio MCP tooling (#171).
//!
//! This module ties developer workspace trust, toolchain allowlisting,
//! containment, and E07 AI-agent shell controls into ready-to-adopt persona
//! templates (`templates/developer/v1/...`):
//!
//! - [`model`]: template structures, `pal template apply <id> --dry-run`
//!   preview ([`apply_dry_run`]), version upgrade diffing
//!   ([`diff_template_versions`], never auto-applied), YAML rendering
//!   ([`render_template_yaml`]), and embedded `pal policy test` execution
//!   ([`run_template_tests`]).
//! - [`personas`]: all eight curated personas (`dev-dotnet-cpp`, `dev-web`,
//!   `dev-rust-go`, `dev-python-data`, `dev-jvm`, `dev-driver`,
//!   `dev-containers`, and `build-agent`).
//! - [`ai_assistants`]: `ai_tool.detected` discovery rules, non-elevated
//!   containment and child-process rules, E07 shell argument restrictions,
//!   local stdio MCP server allowlisting, project-local shims, `ai_tooling`
//!   draft exceptions, and the AI control dashboard summary aggregator.
//! - [`validate`]: structural and security-invariant validators for templates,
//!   packs, and `ai-assistants` policies.
//!
//! ```
//! use palisade_policy::dev_templates::{
//!     DryRunOptions, PersonaId, TemplateMode, apply_dry_run, dev_template_for_persona,
//!     run_template_tests,
//! };
//!
//! let rust_go = dev_template_for_persona(PersonaId::DevRustGo);
//! let preview = apply_dry_run(&rust_go, &DryRunOptions::default());
//! assert_eq!(preview.effective_mode, TemplateMode::Audit);
//! assert!(!preview.impact.blocks_on_apply);
//! assert!(preview.impact.full_allow_logging);
//! assert!(run_template_tests(&rust_go).is_ok());
//! ```

#![forbid(unsafe_code)]

pub mod ai_assistants;
pub mod model;
pub mod personas;
pub mod validate;

#[cfg(test)]
mod tests;

pub use ai_assistants::{
    AI_ASSISTANT_PROFILE_ID, AI_ASSISTANT_PROFILE_NAME, AI_TOOL_DETECTED_EVENT, AiAssistantPolicy,
    AiContainmentProfile, AiControlDashboardSummary, AiCoverageState, AiDiscoveryRule,
    AiEvalOutcome, AiTelemetryEvent, AiToolDashboardRow, AiToolDetectedEvent, AiToolFamily,
    AllowedChildrenPolicy, ChildTokenMode, DiscoveryProbe, DiscoveryStrength, InstallScriptPolicy,
    McpServerAllowEntry, McpServerPolicy, PackageManagerPolicy, PrivilegeEnforcement,
    ProjectShimRule, ShellArgumentPolicy, ShellBlockReason, ToolCoverageCounts,
    aggregate_ai_dashboard, ai_assistant_policy, ai_assistants_rule_set,
};
pub use model::{
    AI_TOOLING_EXCEPTION_CATEGORY, CompensatingControl, DevTemplate, DraftException, DryRunOptions,
    DryRunPreview, ExceptionDraftStatus, ExpectedDecision, ExpectedImpact, PersonaId, RuleAction,
    TEMPLATE_PACK_PREFIX, TEMPLATE_PACK_SEMVER, TEMPLATE_PACK_VERSION, TemplateMode, TemplateRule,
    TemplateRuleSet, TemplateTestCase, TemplateTestFailure, TemplateTestReport,
    TemplateVersionDiff, TestEventKind, apply_dry_run, diff_template_versions,
    evaluate_template_case, render_template_yaml, run_all_template_tests, run_template_tests,
};
pub use personas::{all_dev_templates, dev_template_by_id, dev_template_for_persona};
pub use validate::{
    TemplateValidationError, validate_ai_assistant_policy, validate_template,
    validate_template_pack,
};
