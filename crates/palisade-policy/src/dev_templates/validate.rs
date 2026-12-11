//! Structural and security invariant validation for developer policy templates
//! and the `ai-assistants` section (#171).

use core::fmt;
use std::collections::BTreeSet;

use super::ai_assistants::{
    AI_ASSISTANT_PROFILE_NAME, AiAssistantPolicy, ChildTokenMode, DiscoveryStrength,
    InstallScriptPolicy,
};
use super::model::{
    AI_TOOLING_EXCEPTION_CATEGORY, DevTemplate, ExceptionDraftStatus, PersonaId, RuleAction,
    TEMPLATE_PACK_PREFIX, TemplateMode,
};

/// A validation error discovered in a developer template or `ai-assistants` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplateValidationError {
    /// Template ID does not match its declared [`PersonaId`].
    PersonaIdMismatch {
        /// Declared ID.
        id: String,
        /// Expected persona ID.
        expected: PersonaId,
    },
    /// Pack path does not begin with `templates/developer/v1/`.
    InvalidPackPath(String),
    /// Semantic version is not `major.minor.patch`.
    InvalidVersion(String),
    /// A required descriptive or metadata field is empty.
    EmptyRequiredField(&'static str),
    /// Two rules in the same template share a rule ID.
    DuplicateRuleId(String),
    /// A rule has `review_interval_days == 0`, violating ISM-1582.
    MissingReviewInterval(String),
    /// A template exception was not created in `Draft` status.
    ExceptionNotDraft(String),
    /// An `ai_tooling` exception failed to require separate review (#172).
    AiExceptionRequiresSeparateReview(String),
    /// Interactive developer template did not default to `Audit` mode.
    InteractiveMustDefaultToAudit(String),
    /// `build-agent` violated enforce-only / no-interactive-dev / CI-signing-only invariants.
    BuildAgentInvariant(&'static str),
    /// An `ai-assistants` security invariant was violated.
    AiPolicyInvariant(&'static str),
    /// The template pack is missing one or more required personas or contains duplicates.
    IncompletePack(String),
}

impl fmt::Display for TemplateValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PersonaIdMismatch { id, expected } => {
                write!(f, "template id `{id}` does not match persona `{expected}`")
            }
            Self::InvalidPackPath(p) => {
                write!(
                    f,
                    "pack path `{p}` must start with `{TEMPLATE_PACK_PREFIX}/`"
                )
            }
            Self::InvalidVersion(v) => {
                write!(f, "template version `{v}` must be major.minor.patch")
            }
            Self::EmptyRequiredField(field) => {
                write!(f, "required template field `{field}` must not be empty")
            }
            Self::DuplicateRuleId(id) => write!(f, "duplicate rule id `{id}`"),
            Self::MissingReviewInterval(id) => {
                write!(
                    f,
                    "item `{id}` must specify a non-zero review interval (ISM-1582)"
                )
            }
            Self::ExceptionNotDraft(id) => {
                write!(f, "template exception `{id}` must start in draft status")
            }
            Self::AiExceptionRequiresSeparateReview(id) => {
                write!(
                    f,
                    "ai_tooling exception `{id}` must set requires_separate_review = true"
                )
            }
            Self::InteractiveMustDefaultToAudit(id) => {
                write!(f, "interactive template `{id}` must default to audit mode")
            }
            Self::BuildAgentInvariant(msg) => write!(f, "build-agent invariant violated: {msg}"),
            Self::AiPolicyInvariant(msg) => write!(f, "ai-assistants invariant violated: {msg}"),
            Self::IncompletePack(msg) => write!(f, "developer template pack incomplete: {msg}"),
        }
    }
}

impl std::error::Error for TemplateValidationError {}

fn valid_semver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Validates a single [`DevTemplate`] against structural and security invariants.
///
/// # Errors
///
/// Returns every [`TemplateValidationError`] found.
pub fn validate_template(template: &DevTemplate) -> Result<(), Vec<TemplateValidationError>> {
    let mut errors = Vec::new();

    if template.id != template.persona.as_str() {
        errors.push(TemplateValidationError::PersonaIdMismatch {
            id: template.id.clone(),
            expected: template.persona,
        });
    }
    if !template
        .pack_path
        .starts_with(&format!("{TEMPLATE_PACK_PREFIX}/"))
    {
        errors.push(TemplateValidationError::InvalidPackPath(
            template.pack_path.clone(),
        ));
    }
    if !valid_semver(&template.version) {
        errors.push(TemplateValidationError::InvalidVersion(
            template.version.clone(),
        ));
    }
    if template.persona_description.trim().is_empty() {
        errors.push(TemplateValidationError::EmptyRequiredField(
            "persona_description",
        ));
    }
    if template.plain_language_summary.trim().is_empty() {
        errors.push(TemplateValidationError::EmptyRequiredField(
            "plain_language_summary",
        ));
    }
    if template.included_rule_sets.is_empty() {
        errors.push(TemplateValidationError::EmptyRequiredField(
            "included_rule_sets",
        ));
    }
    if template.compensating_controls.is_empty() {
        errors.push(TemplateValidationError::EmptyRequiredField(
            "compensating_controls",
        ));
    }
    if template.test_checklist.is_empty() {
        errors.push(TemplateValidationError::EmptyRequiredField(
            "test_checklist",
        ));
    }
    if template.test_cases.is_empty() {
        errors.push(TemplateValidationError::EmptyRequiredField("test_cases"));
    }

    let mut rule_ids = BTreeSet::new();
    for rule in template.all_rules() {
        if !rule_ids.insert(rule.id.clone()) {
            errors.push(TemplateValidationError::DuplicateRuleId(rule.id.clone()));
        }
        if rule.review_interval_days == 0 {
            errors.push(TemplateValidationError::MissingReviewInterval(rule.id));
        }
    }

    for ex in &template.required_exceptions {
        if ex.status != ExceptionDraftStatus::Draft {
            errors.push(TemplateValidationError::ExceptionNotDraft(ex.id.clone()));
        }
        if ex.review_interval_days == 0 {
            errors.push(TemplateValidationError::MissingReviewInterval(
                ex.id.clone(),
            ));
        }
        if ex.category == AI_TOOLING_EXCEPTION_CATEGORY && !ex.requires_separate_review {
            errors.push(TemplateValidationError::AiExceptionRequiresSeparateReview(
                ex.id.clone(),
            ));
        }
    }

    if template.persona == PersonaId::BuildAgent {
        if template.default_mode != TemplateMode::Enforce {
            errors.push(TemplateValidationError::BuildAgentInvariant(
                "must default to enforce mode",
            ));
        }
        if template.interactive_dev_mode_allowed {
            errors.push(TemplateValidationError::BuildAgentInvariant(
                "interactive dev mode must be disabled",
            ));
        }
        if !template.ci_signing_only {
            errors.push(TemplateValidationError::BuildAgentInvariant(
                "must restrict signing to CI signing only (#167)",
            ));
        }
        if template.includes_ai_assistants {
            errors.push(TemplateValidationError::BuildAgentInvariant(
                "must not bundle interactive ai-assistants",
            ));
        }
    } else if template.default_mode != TemplateMode::Audit {
        errors.push(TemplateValidationError::InteractiveMustDefaultToAudit(
            template.id.clone(),
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validates an [`AiAssistantPolicy`] against all #171 security invariants.
///
/// # Errors
///
/// Returns every [`TemplateValidationError`] found.
pub fn validate_ai_assistant_policy(
    policy: &AiAssistantPolicy,
) -> Result<(), Vec<TemplateValidationError>> {
    let mut errors = Vec::new();

    if !policy.privilege.never_elevated {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "never_elevated must be true (ISM-1508)",
        ));
    }
    if !policy.privilege.enforce_default_for_local_admins {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "enforce_default_for_local_admins must be true (#151)",
        ));
    }
    if policy.privilege.children_mode != ChildTokenMode::Reevaluate {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "children_mode must be reevaluate (#154)",
        ));
    }
    if !policy.privilege.shell_guard_enabled {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "shell_guard_enabled must be true (#154)",
        ));
    }

    if !(policy.shell_policy.block_encoded_commands
        && policy.shell_policy.block_download_cradles
        && policy.shell_policy.block_credential_dumping
        && policy.shell_policy.block_persistence)
    {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "all E07 shell argument restrictions must be enabled (ISM-1491)",
        ));
    }

    if policy
        .allowed_children
        .approved_package_managers
        .iter()
        .any(|pm| pm.install_scripts != InstallScriptPolicy::Contain)
    {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "approved package managers must use install_scripts: contain (#165)",
        ));
    }

    if policy.containment.profile_name != AI_ASSISTANT_PROFILE_NAME {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "containment profile must be named ai_assistant",
        ));
    }
    if !policy.containment.block_cross_process_memory_write {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "block_cross_process_memory_write must be true",
        ));
    }
    if !policy.containment.block_persistence {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "containment block_persistence must be true",
        ));
    }
    if policy.containment.network_allowlist.is_empty() {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "network_allowlist must not be empty",
        ));
    }

    const REQUIRED_SENSITIVE_MARKERS: &[&str] = &[
        ".ssh",
        "credentials",
        "protect",
        "login data",
        "cookies",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
    ];
    for marker in REQUIRED_SENSITIVE_MARKERS {
        let covered = policy
            .containment
            .denied_read_paths
            .iter()
            .any(|p| p.to_ascii_lowercase().contains(marker));
        if !covered {
            errors.push(TemplateValidationError::AiPolicyInvariant(
                "denied_read_paths must cover .ssh, OS credentials, DPAPI, browser stores, .git-credentials, .npmrc, and .pypirc",
            ));
            break;
        }
    }

    if policy.mcp_servers.inherit_containment_profile != AI_ASSISTANT_PROFILE_NAME {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "MCP servers must inherit the ai_assistant containment profile",
        ));
    }
    if policy.mcp_servers.unknown_action_enforce != RuleAction::Deny {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "unknown MCP servers must be denied in enforce mode",
        ));
    }

    if policy
        .project_shims
        .iter()
        .any(|s| !s.require_dev_folder || s.created_by_package_managers.is_empty())
    {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "project-local shims must require dev folders and created_by package managers",
        ));
    }

    if policy.discovery_rules.iter().any(|r| {
        r.strength == DiscoveryStrength::WeakUserProfileRuntimeFallback
            && r.weakness_note
                .as_deref()
                .is_none_or(|n| n.trim().is_empty())
    }) {
        errors.push(TemplateValidationError::AiPolicyInvariant(
            "weak user-profile fallback discovery rules must document weakness_note",
        ));
    }

    for ex in &policy.draft_exceptions {
        if ex.category != AI_TOOLING_EXCEPTION_CATEGORY || !ex.requires_separate_review {
            errors.push(TemplateValidationError::AiExceptionRequiresSeparateReview(
                ex.id.clone(),
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validates a full developer template pack, ensuring all eight personas are
/// present without duplicates and each template passes [`validate_template`].
///
/// # Errors
///
/// Returns every [`TemplateValidationError`] found across the pack.
pub fn validate_template_pack(
    templates: &[DevTemplate],
) -> Result<(), Vec<TemplateValidationError>> {
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();

    for tmpl in templates {
        if !seen.insert(tmpl.persona) {
            errors.push(TemplateValidationError::IncompletePack(format!(
                "duplicate persona `{}`",
                tmpl.persona
            )));
        }
        if let Err(mut e) = validate_template(tmpl) {
            errors.append(&mut e);
        }
    }

    for required in PersonaId::ALL {
        if !seen.contains(&required) {
            errors.push(TemplateValidationError::IncompletePack(format!(
                "missing persona `{required}`"
            )));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
