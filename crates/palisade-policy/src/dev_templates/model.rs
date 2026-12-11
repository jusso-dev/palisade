//! Data model, dry-run preview engine, version diffing, and embedded test
//! runner for versioned developer policy templates (#171).
//!
//! Templates are versioned (`templates/developer/v1/...`), ship in `audit`
//! mode for interactive developer personas and `enforce` mode for
//! `build-agent`, auto-create required exceptions as drafts, and carry an
//! embedded `pal policy test` suite that verifies each persona's intended
//! allows and blocks.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::ai_assistants::{AiAssistantPolicy, AiEvalOutcome, ai_assistant_policy};

/// Template pack major version tag used in module paths.
pub const TEMPLATE_PACK_VERSION: &str = "v1";

/// Semantic version of the curated developer template pack.
pub const TEMPLATE_PACK_SEMVER: &str = "1.0.0";

/// Module path prefix for the versioned template pack.
pub const TEMPLATE_PACK_PREFIX: &str = "templates/developer/v1";

/// Exception category reserved for AI coding assistants and MCP tooling (#172).
pub const AI_TOOLING_EXCEPTION_CATEGORY: &str = "ai_tooling";

/// Enforcement mode for a developer policy template.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateMode {
    /// Monitor-only: log allow and would-block decisions without blocking.
    #[default]
    Audit,
    /// Block policy violations and enforce containment boundaries.
    Enforce,
}

impl TemplateMode {
    /// Canonical lowercase token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

impl fmt::Display for TemplateMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The eight curated developer personas in the `v1` pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PersonaId {
    /// IDE, platform build engine, C/C++ compiler, and debugger profiles.
    DevDotnetCpp,
    /// JS runtime, package managers, browser dev tools, and local web server URL ACL task.
    DevWeb,
    /// `rustup`, `cargo`, and Go toolchain.
    DevRustGo,
    /// Python, `pip`/`venv`, notebooks, and interpreter restrictions.
    DevPythonData,
    /// JDK and build wrappers.
    DevJvm,
    /// Driver toolchain with test-signing governance (#169).
    DevDriver,
    /// Container runtime and Linux-subsystem allowances (#170).
    DevContainers,
    /// Self-hosted CI build machine: enforce mode, no interactive dev mode, CI signing only (#167).
    BuildAgent,
}

impl PersonaId {
    /// Every persona in declaration order.
    pub const ALL: [Self; 8] = [
        Self::DevDotnetCpp,
        Self::DevWeb,
        Self::DevRustGo,
        Self::DevPythonData,
        Self::DevJvm,
        Self::DevDriver,
        Self::DevContainers,
        Self::BuildAgent,
    ];

    /// Stable kebab-case identifier used in CLI commands and module paths.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DevDotnetCpp => "dev-dotnet-cpp",
            Self::DevWeb => "dev-web",
            Self::DevRustGo => "dev-rust-go",
            Self::DevPythonData => "dev-python-data",
            Self::DevJvm => "dev-jvm",
            Self::DevDriver => "dev-driver",
            Self::DevContainers => "dev-containers",
            Self::BuildAgent => "build-agent",
        }
    }

    /// Parses a kebab-case persona identifier.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == id)
    }

    /// Whether this persona targets an interactive developer workstation.
    #[must_use]
    pub const fn is_interactive(self) -> bool {
        !matches!(self, Self::BuildAgent)
    }
}

impl fmt::Display for PersonaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Action taken by a rule inside a developer template.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Permit execution or access.
    Allow,
    /// Permit under a named containment profile.
    AllowContained,
    /// Log without blocking.
    Audit,
    /// Deny execution or access.
    Deny,
}

impl RuleAction {
    /// Canonical `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AllowContained => "allow_contained",
            Self::Audit => "audit",
            Self::Deny => "deny",
        }
    }
}

/// One policy rule shipped inside a template rule set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateRule {
    /// Stable rule identifier unique within the template.
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Rule action.
    pub action: RuleAction,
    /// Short summary of what the rule matches (publisher+product, path, runtime, etc.).
    pub matcher_summary: String,
    /// Attached containment profile name, if `action` is `AllowContained`.
    pub containment_profile: Option<String>,
    /// Forces standard rights (`enforce_default`) even for local admins (#151).
    pub never_elevated: bool,
    /// Re-evaluates child process tokens (`children: reevaluate`, #154).
    pub children_reevaluate: bool,
    /// Applies the shell and living-off-the-land binary guard (#154).
    pub shell_guard: bool,
    /// Review cadence in days so template-derived rules carry review dates (ISM-1582).
    pub review_interval_days: u16,
    /// Essential Eight / ISM control identifiers mapped to this rule.
    pub ism_controls: Vec<String>,
}

/// A named rule set included in a developer template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateRuleSet {
    /// Stable dotted rule-set identifier (e.g. `dev.toolchain.rust-go`).
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Purpose of the rule set.
    pub description: String,
    /// Rules contained in this set.
    pub rules: Vec<TemplateRule>,
}

/// Lifecycle state of a template-generated exception (#172).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionDraftStatus {
    /// Auto-created as a draft awaiting administrator review and approval.
    #[default]
    Draft,
    /// Explicitly approved by an administrator after review.
    Approved,
}

/// Required exception automatically created in draft state when a template is applied (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftException {
    /// Stable exception identifier.
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Exception category (`developer_tooling`, `dev_folder`, `ai_tooling`, etc.).
    pub category: String,
    /// Always [`ExceptionDraftStatus::Draft`] when generated from a template.
    pub status: ExceptionDraftStatus,
    /// Scoped path, principal, or runtime pattern the exception covers.
    pub scope: String,
    /// Plain-language justification for reviewers.
    pub justification: String,
    /// Review interval in days (ISM-1582).
    pub review_interval_days: u16,
    /// Whether the exception lives in a separately reviewed list (required for `ai_tooling`).
    pub requires_separate_review: bool,
}

/// Compensating control that offsets developer-workflow allowances.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensatingControl {
    /// Stable control identifier.
    pub id: String,
    /// Plain-language description of the compensating control.
    pub description: String,
    /// ISM / Essential Eight references.
    pub ism_refs: Vec<String>,
}

/// Sample event evaluated by the embedded `pal policy test` suite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TestEventKind {
    /// Launching an executable or script.
    ProcessExecute {
        /// Full path or binary name being launched.
        image_path: String,
        /// Full command line, including arguments.
        command_line: String,
        /// Parent process image, if relevant (e.g. an AI coding assistant).
        parent_image: Option<String>,
        /// Package manager or tool that created the file, if tracked (#164).
        created_by: Option<String>,
        /// Whether the target resides inside a declared dev folder (#164).
        in_dev_folder: bool,
        /// Authenticode publisher CN, if signed.
        signed_publisher: Option<String>,
        /// PE product name, if signed.
        product_name: Option<String>,
        /// SHA-256 hex digest, if known.
        sha256: Option<String>,
        /// Whether the process requested elevation.
        elevation_requested: bool,
    },
    /// Reading or writing a file path from an AI assistant or contained tool.
    FileAccess {
        /// Acting process image or tool family identifier.
        actor_image: String,
        /// Target file path.
        path: String,
        /// `true` for write/create/delete/rename; `false` for read.
        write: bool,
        /// Whether `path` lies inside a declared dev folder.
        in_dev_folder: bool,
    },
    /// Outbound network connection from a contained tool.
    NetworkConnect {
        /// Acting process image.
        actor_image: String,
        /// Destination DNS domain.
        domain: String,
    },
    /// Launching a local stdio MCP server child from an AI coding assistant.
    McpServerLaunch {
        /// Parent AI assistant identifier.
        parent_agent: String,
        /// MCP server executable or runtime image.
        server_image: String,
        /// Optional script runtime (`node.exe`, `python.exe`).
        runtime: Option<String>,
        /// Command-line arguments passed to the MCP server.
        args: String,
        /// Publisher CN, if signed.
        signed_publisher: Option<String>,
        /// Product name, if signed.
        product_name: Option<String>,
        /// SHA-256 digest of the server binary, if known.
        sha256: Option<String>,
    },
    /// Attempting to write into another process's memory.
    ProcessMemoryWrite {
        /// Acting process image.
        actor_image: String,
        /// Target process image.
        target_image: String,
    },
    /// Attempting to register persistence (scheduled task, run key, service).
    PersistenceAttempt {
        /// Acting process image.
        actor_image: String,
        /// Persistence target path or command.
        target: String,
    },
}

/// Expected outcome of an embedded template test case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedDecision {
    /// Allowed without extra containment.
    Allow,
    /// Allowed inside the `ai_assistant` or persona containment boundary.
    AllowContained,
    /// Logged in audit mode without blocking.
    AuditLog,
    /// Blocked in enforce mode.
    Deny,
}

impl ExpectedDecision {
    /// Canonical `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AllowContained => "allow_contained",
            Self::AuditLog => "audit_log",
            Self::Deny => "deny",
        }
    }
}

impl fmt::Display for ExpectedDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One fixture inside a template's embedded `pal policy test` suite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateTestCase {
    /// Unique test-case name within the template.
    pub name: String,
    /// Short explanation of what the test verifies.
    pub description: String,
    /// Mode under which this case is evaluated (`Audit` or `Enforce`).
    pub mode: TemplateMode,
    /// Simulated event to evaluate.
    pub event: TestEventKind,
    /// Expected policy decision.
    pub expected: ExpectedDecision,
    /// Whether an audit/decision event must be emitted.
    pub expect_event_emitted: bool,
}

/// A versioned developer policy template from the curated pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevTemplate {
    /// Stable template identifier (matches [`PersonaId::as_str`]).
    pub id: String,
    /// Persona classification.
    pub persona: PersonaId,
    /// Versioned module path (`templates/developer/v1/<id>.yaml`).
    pub pack_path: String,
    /// Semantic version of this template (`major.minor.patch`).
    pub version: String,
    /// Pack major version (`v1`).
    pub pack_version: String,
    /// Plain-language description of the developer persona.
    pub persona_description: String,
    /// Included rule sets.
    pub included_rule_sets: Vec<TemplateRuleSet>,
    /// Default enforcement mode (`Audit` for interactive dev personas; `Enforce` for `build-agent`).
    pub default_mode: TemplateMode,
    /// Whether interactive developer mode (#163) is permitted (`false` for `build-agent`).
    pub interactive_dev_mode_allowed: bool,
    /// Whether code signing is restricted to CI build signing only (`true` for `build-agent`, #167).
    pub ci_signing_only: bool,
    /// Whether the dedicated `ai-assistants` section is bundled with this persona.
    pub includes_ai_assistants: bool,
    /// Required exceptions, auto-created as drafts (#172).
    pub required_exceptions: Vec<DraftException>,
    /// Compensating controls documented alongside the template.
    pub compensating_controls: Vec<CompensatingControl>,
    /// Plain-language "what this allows" summary for administrators and reviewers.
    pub plain_language_summary: String,
    /// Step-by-step verification checklist for rollout teams.
    pub test_checklist: Vec<String>,
    /// Embedded `pal policy test` fixtures.
    pub test_cases: Vec<TemplateTestCase>,
    /// Essential Eight / ISM control mappings.
    pub ism_mappings: Vec<String>,
}

impl DevTemplate {
    /// Returns every rule across all included rule sets, in declaration order.
    #[must_use]
    pub fn all_rules(&self) -> Vec<TemplateRule> {
        self.included_rule_sets
            .iter()
            .flat_map(|rs| rs.rules.iter().cloned())
            .collect()
    }
}

/// Options supplied to [`apply_dry_run`] (`pal template apply <id> --dry-run`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DryRunOptions {
    /// Optional mode override; defaults to the template's `default_mode`.
    pub target_mode: Option<TemplateMode>,
    /// Previously applied template version, if checking an upgrade diff.
    pub existing_template: Option<DevTemplate>,
    /// Declared dev folders on target endpoints (defaults to `["C:\\dev"]` when empty).
    pub dev_folders: Vec<String>,
}

/// Diff between an already-applied template version and an available release.
///
/// Palisade never auto-applies template upgrades: `auto_apply` is always `false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateVersionDiff {
    /// Currently applied template version.
    pub from_version: String,
    /// Available release template version.
    pub to_version: String,
    /// Rule IDs newly introduced in `to_version`.
    pub added_rule_ids: Vec<String>,
    /// Rule IDs removed in `to_version`.
    pub removed_rule_ids: Vec<String>,
    /// Rule IDs present in both versions whose definitions changed.
    pub modified_rule_ids: Vec<String>,
    /// Draft exception IDs newly introduced in `to_version`.
    pub added_exception_ids: Vec<String>,
    /// Draft exception IDs removed in `to_version`.
    pub removed_exception_ids: Vec<String>,
    /// Set when the template's default mode changed between versions.
    pub mode_changed: Option<(TemplateMode, TemplateMode)>,
    /// Always `false`: template upgrades require explicit administrator approval.
    pub auto_apply: bool,
}

/// Expected operational impact of applying a template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedImpact {
    /// Mode that will take effect on target endpoints.
    pub effective_mode: TemplateMode,
    /// `false` in `Audit` mode (no blocks); `true` in `Enforce` mode.
    pub blocks_on_apply: bool,
    /// Whether full allow and audit decision logging is active.
    pub full_allow_logging: bool,
    /// Number of rules added by the template.
    pub added_rule_count: usize,
    /// Number of draft exceptions created for review.
    pub draft_exception_count: usize,
    /// Number of draft exceptions placed in the separate `ai_tooling` category.
    pub ai_tooling_exception_count: usize,
    /// Human-readable impact summary.
    pub summary: String,
}

/// Preview produced by `pal template apply <id> --dry-run`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DryRunPreview {
    /// Template identifier.
    pub template_id: String,
    /// Template semantic version.
    pub template_version: String,
    /// Versioned module path.
    pub pack_path: String,
    /// Effective mode that would be applied.
    pub effective_mode: TemplateMode,
    /// Rules that would be added.
    pub added_rules: Vec<TemplateRule>,
    /// Exceptions that would be created in `Draft` status.
    pub draft_exceptions: Vec<DraftException>,
    /// Version upgrade diff when `existing_template` was provided.
    pub version_diff: Option<TemplateVersionDiff>,
    /// Expected impact on target endpoints.
    pub impact: ExpectedImpact,
    /// Rollout warnings (for example, overriding a `build-agent` to `Audit`).
    pub warnings: Vec<String>,
    /// Always `false` because dry-run never mutates active policy.
    pub applied: bool,
}

/// Computes the version upgrade diff between `current` and `available`.
///
/// The returned [`TemplateVersionDiff`] always sets `auto_apply = false` so
/// administrators review and approve every template upgrade explicitly.
#[must_use]
pub fn diff_template_versions(
    current: &DevTemplate,
    available: &DevTemplate,
) -> TemplateVersionDiff {
    let cur_rules: BTreeMap<String, TemplateRule> = current
        .all_rules()
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();
    let new_rules: BTreeMap<String, TemplateRule> = available
        .all_rules()
        .into_iter()
        .map(|r| (r.id.clone(), r))
        .collect();

    let added_rule_ids: Vec<String> = new_rules
        .keys()
        .filter(|id| !cur_rules.contains_key(*id))
        .cloned()
        .collect();
    let removed_rule_ids: Vec<String> = cur_rules
        .keys()
        .filter(|id| !new_rules.contains_key(*id))
        .cloned()
        .collect();
    let modified_rule_ids: Vec<String> = new_rules
        .iter()
        .filter_map(|(id, new_r)| {
            cur_rules
                .get(id)
                .filter(|old_r| *old_r != new_r)
                .map(|_| id.clone())
        })
        .collect();

    let cur_ex: BTreeSet<&str> = current
        .required_exceptions
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    let new_ex: BTreeSet<&str> = available
        .required_exceptions
        .iter()
        .map(|e| e.id.as_str())
        .collect();

    let added_exception_ids: Vec<String> = new_ex
        .difference(&cur_ex)
        .map(|id| (*id).to_owned())
        .collect();
    let removed_exception_ids: Vec<String> = cur_ex
        .difference(&new_ex)
        .map(|id| (*id).to_owned())
        .collect();

    let mode_changed = (current.default_mode != available.default_mode)
        .then_some((current.default_mode, available.default_mode));

    TemplateVersionDiff {
        from_version: current.version.clone(),
        to_version: available.version.clone(),
        added_rule_ids,
        removed_rule_ids,
        modified_rule_ids,
        added_exception_ids,
        removed_exception_ids,
        mode_changed,
        auto_apply: false,
    }
}

/// Previews applying `template` without modifying active policy
/// (`pal template apply <id> --dry-run`).
#[must_use]
pub fn apply_dry_run(template: &DevTemplate, options: &DryRunOptions) -> DryRunPreview {
    let effective_mode = options.target_mode.unwrap_or(template.default_mode);
    let added_rules = template.all_rules();
    let mut draft_exceptions = template.required_exceptions.clone();
    for ex in &mut draft_exceptions {
        ex.status = ExceptionDraftStatus::Draft;
    }

    let ai_tooling_exception_count = draft_exceptions
        .iter()
        .filter(|e| e.category == AI_TOOLING_EXCEPTION_CATEGORY)
        .count();

    let version_diff = options
        .existing_template
        .as_ref()
        .map(|existing| diff_template_versions(existing, template));

    let mut warnings = Vec::new();
    if template.persona == PersonaId::BuildAgent && effective_mode != TemplateMode::Enforce {
        warnings.push(
            "build-agent is designed for enforce mode; running in audit weakens CI toolchain integrity"
                .to_owned(),
        );
    }
    if template.persona.is_interactive() && effective_mode == TemplateMode::Enforce {
        warnings.push(
            "interactive developer templates ship in audit mode first; verify audit telemetry before enforcing"
                .to_owned(),
        );
    }
    if version_diff.is_some() {
        warnings.push(
            "template upgrade diff is preview-only and is never auto-applied; review and approve explicitly"
                .to_owned(),
        );
    }

    let blocks_on_apply = effective_mode == TemplateMode::Enforce;
    let dev_folder_note = if options.dev_folders.is_empty() {
        r"C:\dev".to_owned()
    } else {
        options.dev_folders.join(", ")
    };

    let summary = if blocks_on_apply {
        format!(
            "Applying `{}` ({}) in enforce mode adds {} rules and {} draft exceptions ({} ai_tooling) scoped to [{}]; violations will block and emit audit events.",
            template.id,
            template.version,
            added_rules.len(),
            draft_exceptions.len(),
            ai_tooling_exception_count,
            dev_folder_note,
        )
    } else {
        format!(
            "Applying `{}` ({}) in audit mode adds {} rules and {} draft exceptions ({} ai_tooling) scoped to [{}]; produces no blocks and full allow logging.",
            template.id,
            template.version,
            added_rules.len(),
            draft_exceptions.len(),
            ai_tooling_exception_count,
            dev_folder_note,
        )
    };

    DryRunPreview {
        template_id: template.id.clone(),
        template_version: template.version.clone(),
        pack_path: template.pack_path.clone(),
        effective_mode,
        impact: ExpectedImpact {
            effective_mode,
            blocks_on_apply,
            full_allow_logging: true,
            added_rule_count: added_rules.len(),
            draft_exception_count: draft_exceptions.len(),
            ai_tooling_exception_count,
            summary,
        },
        added_rules,
        draft_exceptions,
        version_diff,
        warnings,
        applied: false,
    }
}

/// Renders a deterministic E15-style YAML module representation for a template.
#[must_use]
pub fn render_template_yaml(template: &DevTemplate) -> String {
    let mut out = String::new();
    out.push_str("# Palisade Developer Policy Template (E15 YAML DSL)\n");
    out.push_str(&format!("pack_version: {}\n", template.pack_version));
    out.push_str(&format!("pack_path: {}\n", template.pack_path));
    out.push_str(&format!("id: {}\n", template.id));
    out.push_str(&format!("version: {}\n", template.version));
    out.push_str(&format!("default_mode: {}\n", template.default_mode));
    out.push_str(&format!(
        "interactive_dev_mode_allowed: {}\n",
        template.interactive_dev_mode_allowed
    ));
    out.push_str(&format!("ci_signing_only: {}\n", template.ci_signing_only));
    out.push_str(&format!(
        "includes_ai_assistants: {}\n",
        template.includes_ai_assistants
    ));
    out.push_str("rule_sets:\n");
    for rs in &template.included_rule_sets {
        out.push_str(&format!("  - id: {}\n", rs.id));
        out.push_str(&format!("    name: \"{}\"\n", rs.name));
        out.push_str("    rules:\n");
        for rule in &rs.rules {
            out.push_str(&format!("      - id: {}\n", rule.id));
            out.push_str(&format!("        action: {}\n", rule.action.as_str()));
            out.push_str(&format!(
                "        review_interval_days: {}\n",
                rule.review_interval_days
            ));
        }
    }
    out.push_str("draft_exceptions:\n");
    for ex in &template.required_exceptions {
        out.push_str(&format!("  - id: {}\n", ex.id));
        out.push_str(&format!("    category: {}\n", ex.category));
        out.push_str("    status: draft\n");
        out.push_str(&format!(
            "    requires_separate_review: {}\n",
            ex.requires_separate_review
        ));
    }
    out
}

/// Details of one failing embedded template test case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateTestFailure {
    /// Failing test case name.
    pub case_name: String,
    /// Expected decision.
    pub expected: ExpectedDecision,
    /// Actual decision produced by the evaluator.
    pub actual: ExpectedDecision,
    /// Human-readable reason.
    pub reason: String,
}

/// Summary report returned by [`run_template_tests`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateTestReport {
    /// Template identifier.
    pub template_id: String,
    /// Total test cases executed.
    pub total: usize,
    /// Test cases that passed.
    pub passed: usize,
    /// Test cases that failed.
    pub failed: usize,
    /// Detailed failures, if any.
    pub failures: Vec<TemplateTestFailure>,
}

impl TemplateTestReport {
    /// Returns `true` when every embedded test case passed and at least one ran.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.total > 0 && self.failed == 0
    }
}

/// Evaluates a single [`TemplateTestCase`] against `template` and the curated
/// `ai-assistants` policy.
#[must_use]
pub fn evaluate_template_case(
    template: &DevTemplate,
    case: &TemplateTestCase,
) -> (ExpectedDecision, bool, String) {
    let ai_policy = ai_assistant_policy();
    evaluate_template_case_with_ai(template, case, &ai_policy)
}

fn evaluate_template_case_with_ai(
    template: &DevTemplate,
    case: &TemplateTestCase,
    ai_policy: &AiAssistantPolicy,
) -> (ExpectedDecision, bool, String) {
    match &case.event {
        TestEventKind::FileAccess {
            actor_image,
            path,
            write,
            in_dev_folder,
        } => {
            let outcome = ai_policy.evaluate_file_access(
                actor_image,
                path,
                *write,
                *in_dev_folder,
                case.mode,
            );
            map_ai_outcome(outcome)
        }
        TestEventKind::NetworkConnect {
            actor_image,
            domain,
        } => {
            let outcome = ai_policy.evaluate_network_access(actor_image, domain, case.mode);
            map_ai_outcome(outcome)
        }
        TestEventKind::McpServerLaunch {
            parent_agent,
            server_image,
            runtime,
            args,
            signed_publisher,
            product_name,
            sha256,
        } => {
            let outcome = ai_policy.evaluate_mcp_launch(
                parent_agent,
                server_image,
                runtime.as_deref(),
                args,
                signed_publisher.as_deref(),
                product_name.as_deref(),
                sha256.as_deref(),
                case.mode,
            );
            map_ai_outcome(outcome)
        }
        TestEventKind::ProcessMemoryWrite {
            actor_image,
            target_image,
        } => {
            let outcome =
                ai_policy.evaluate_process_memory_write(actor_image, target_image, case.mode);
            map_ai_outcome(outcome)
        }
        TestEventKind::PersistenceAttempt {
            actor_image,
            target,
        } => {
            let outcome = ai_policy.evaluate_persistence_attempt(actor_image, target, case.mode);
            map_ai_outcome(outcome)
        }
        TestEventKind::ProcessExecute {
            image_path,
            command_line,
            parent_image,
            created_by,
            in_dev_folder,
            signed_publisher,
            product_name,
            sha256: _,
            elevation_requested,
        } => evaluate_process_execute(
            template,
            ai_policy,
            case.mode,
            image_path,
            command_line,
            parent_image.as_deref(),
            created_by.as_deref(),
            *in_dev_folder,
            signed_publisher.as_deref(),
            product_name.as_deref(),
            *elevation_requested,
        ),
    }
}

fn map_ai_outcome(outcome: AiEvalOutcome) -> (ExpectedDecision, bool, String) {
    let decision = match outcome.action {
        RuleAction::Allow => ExpectedDecision::Allow,
        RuleAction::AllowContained => ExpectedDecision::AllowContained,
        RuleAction::Audit => ExpectedDecision::AuditLog,
        RuleAction::Deny => ExpectedDecision::Deny,
    };
    (decision, outcome.event_emitted, outcome.reason)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper mirrors TestEventKind::ProcessExecute fields"
)]
fn evaluate_process_execute(
    template: &DevTemplate,
    ai_policy: &AiAssistantPolicy,
    mode: TemplateMode,
    image_path: &str,
    command_line: &str,
    parent_image: Option<&str>,
    created_by: Option<&str>,
    in_dev_folder: bool,
    signed_publisher: Option<&str>,
    product_name: Option<&str>,
    elevation_requested: bool,
) -> (ExpectedDecision, bool, String) {
    // 1. If launched by an AI assistant parent, delegate to the AI child-process evaluator.
    if let Some(parent) = parent_image
        && ai_policy.is_ai_assistant_image(parent)
    {
        if !template.includes_ai_assistants {
            let decision = if mode == TemplateMode::Enforce {
                ExpectedDecision::Deny
            } else {
                ExpectedDecision::AuditLog
            };
            return (
                decision,
                true,
                "AI assistants are not permitted on this persona".to_owned(),
            );
        }
        let outcome = ai_policy.evaluate_child_process(
            image_path,
            command_line,
            created_by,
            in_dev_folder,
            elevation_requested,
            mode,
        );
        return map_ai_outcome(outcome);
    }

    // 2. Build-agent strict invariants: no interactive dev mode, CI signing only.
    if template.persona == PersonaId::BuildAgent {
        let lower_cmd = command_line.to_ascii_lowercase();
        let lower_img = image_path.to_ascii_lowercase();
        if !template.interactive_dev_mode_allowed
            && (lower_cmd.contains("dev-mode") || lower_img.contains("ide"))
        {
            let decision = if mode == TemplateMode::Enforce {
                ExpectedDecision::Deny
            } else {
                ExpectedDecision::AuditLog
            };
            return (
                decision,
                true,
                "interactive developer mode is disabled on build-agent".to_owned(),
            );
        }
        if template.ci_signing_only && lower_cmd.contains("sign") && signed_publisher.is_none() {
            let decision = if mode == TemplateMode::Enforce {
                ExpectedDecision::Deny
            } else {
                ExpectedDecision::AuditLog
            };
            return (
                decision,
                true,
                "build-agent permits CI signing via approved signing service only".to_owned(),
            );
        }
    }

    // 3. Project-local shims inside dev folders require package-manager provenance (#164).
    if ai_policy.is_project_shim_path(image_path) {
        if ai_policy.is_allowed_shim(image_path, in_dev_folder, created_by) {
            return (
                ExpectedDecision::AllowContained,
                true,
                "project-local shim allowed in dev folder with package-manager provenance"
                    .to_owned(),
            );
        }
        let decision = if mode == TemplateMode::Enforce {
            ExpectedDecision::Deny
        } else {
            ExpectedDecision::AuditLog
        };
        return (
            decision,
            true,
            "project-local shim requires dev folder scope and package-manager provenance"
                .to_owned(),
        );
    }

    // 4. Match against the persona's declared rules.
    let img_base = basename_lower(image_path);
    for rule in template.all_rules() {
        let matcher_lower = rule.matcher_summary.to_ascii_lowercase();
        let binary_hit = matcher_lower.contains(&img_base);
        let pub_hit = signed_publisher.zip(product_name).is_some_and(|(p, prod)| {
            matcher_lower.contains(&p.to_ascii_lowercase())
                && matcher_lower.contains(&prod.to_ascii_lowercase())
        });
        if binary_hit || pub_hit {
            if rule.never_elevated && elevation_requested {
                let decision = if mode == TemplateMode::Enforce {
                    ExpectedDecision::Deny
                } else {
                    ExpectedDecision::AuditLog
                };
                return (
                    decision,
                    true,
                    format!("rule `{}` forbids elevation (enforce_default)", rule.id),
                );
            }
            let decision = match rule.action {
                RuleAction::Allow => ExpectedDecision::Allow,
                RuleAction::AllowContained => ExpectedDecision::AllowContained,
                RuleAction::Audit => ExpectedDecision::AuditLog,
                RuleAction::Deny => {
                    if mode == TemplateMode::Enforce {
                        ExpectedDecision::Deny
                    } else {
                        ExpectedDecision::AuditLog
                    }
                }
            };
            return (decision, true, format!("matched rule `{}`", rule.id));
        }
    }

    // 5. Default fallback when no persona rule matches.
    let decision = if mode == TemplateMode::Enforce {
        ExpectedDecision::Deny
    } else {
        ExpectedDecision::AuditLog
    };
    (decision, true, format!("no rule matched `{img_base}`"))
}

/// Runs every embedded [`TemplateTestCase`] in `template` (`pal policy test`).
#[must_use]
pub fn run_template_tests(template: &DevTemplate) -> TemplateTestReport {
    let ai_policy = ai_assistant_policy();
    let mut passed = 0usize;
    let mut failures = Vec::new();

    for case in &template.test_cases {
        let (actual, emitted, reason) = evaluate_template_case_with_ai(template, case, &ai_policy);
        if actual == case.expected && emitted == case.expect_event_emitted {
            passed += 1;
        } else {
            failures.push(TemplateTestFailure {
                case_name: case.name.clone(),
                expected: case.expected,
                actual,
                reason: format!(
                    "{reason} (event_emitted={emitted}, expected_event={})",
                    case.expect_event_emitted
                ),
            });
        }
    }

    let total = template.test_cases.len();
    let failed = failures.len();
    TemplateTestReport {
        template_id: template.id.clone(),
        total,
        passed,
        failed,
        failures,
    }
}

/// Runs embedded test suites across a slice of templates.
#[must_use]
pub fn run_all_template_tests(templates: &[DevTemplate]) -> Vec<TemplateTestReport> {
    templates.iter().map(run_template_tests).collect()
}

pub(crate) fn basename_lower(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}
