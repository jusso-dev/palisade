//! Brokered service control and file-level elevated access (content rules) (#153).
//!
//! Some administrative tasks do not require elevating an entire process:
//! restarting a single named service or editing one protected configuration
//! file through a verified controlling process (ISM-1508). Granting persistent
//! ACL modifications widens the attack surface for path rules (ISM-1392 /
//! ISM-1746), so Palisade favours brokered, temporary, audited operations.
//!
//! - [`service`]: `service_action` rules matching service name, display name,
//!   binary identity and action, with brokered and temporary DACL delivery
//!   modes, hard-coded `binPath` prohibition, and self-protection for Palisade
//!   and core OS security services (overridable only with a verified support
//!   token).
//! - [`content`]: `file_access` (and optional `registry_access`) rules
//!   requiring a verified `controlling_process`, env-var expansion with UNC
//!   preference, drive-type filtering, dual source+destination matching for
//!   moves/renames, and a hard-coded executable write/create exclusion.
//! - [`lint`]: policy validation catching forbidden `binPath` config fields,
//!   executable write/create rules, missing justifications, empty controlling
//!   processes, and drive-letter warnings.
//!
//! Evaluation is pure and deterministic (ADR 0003): no clock reads, filesystem
//! access, or process queries occur inside this module.

#![forbid(unsafe_code)]

pub mod content;
pub mod lint;
pub mod service;

#[cfg(test)]
mod tests;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use content::{
    ContentDecision, ContentDecisionReason, ContentOperation, ContentPathEntry, ContentPolicy,
    ContentRuleAction, ContentVerdict, ControllingProcess, DEFAULT_GRANT_TTL_SECONDS,
    DEFAULT_MAX_HASH_BYTES, EXECUTABLE_EXTENSIONS, FileAccessRequest, FileAccessRule,
    LIBRARY_EXTENSION, MAX_GRANT_TTL_SECONDS, PathMatchKind, ProcessMatcher, RegistryAccessRequest,
    RegistryAccessRule, RegistryContentOperation, evaluate_file_access, evaluate_registry_access,
    extract_extension, is_blocked_executable_for_write, is_executable_extension,
};
pub use lint::{LintCode, LintFinding, has_errors, lint_policy};
pub use service::{
    BUILTIN_PROTECTED_SERVICES, DEFAULT_DACL_TTL_SECONDS, MAX_DACL_TTL_SECONDS, ServiceBinaryInfo,
    ServiceBinaryMatcher, ServiceConfigField, ServiceControlAction, ServiceControlDecision,
    ServiceControlPolicy, ServiceControlRequest, ServiceControlRule, ServiceControlVerdict,
    ServiceDecisionReason, ServiceDeliveryMode, ServiceRuleAction, ServiceRuleScope, SupportToken,
    evaluate_service_control, is_builtin_protected_service,
};

/// Event kind names emitted by brokered service control and content rules (#153, #162).
pub mod events {
    /// A brokered or temporary-DACL service control operation was allowed.
    pub const SERVICE_CONTROL_ALLOWED: &str = "service.control.allowed";
    /// A service control operation was blocked by rule, self-protection, or `binPath` ban.
    pub const SERVICE_CONTROL_BLOCKED: &str = "service.control.blocked";
    /// A prompted service control operation was cancelled by the user.
    pub const SERVICE_CONTROL_CANCELLED: &str = "service.control.cancelled";
    /// A prompted service control operation was completed by an authoriser.
    pub const SERVICE_CONTROL_RUN_AS_AUTHORISER: &str = "service.control.run_as_authoriser";
    /// An elevated file or registry content access was granted.
    pub const CONTENT_ELEVATED: &str = "content.elevated";
    /// A content access was blocked by policy, executable exclusion, or PID-reuse check.
    pub const CONTENT_BLOCKED: &str = "content.blocked";
    /// A prompted content access was cancelled by the user.
    pub const CONTENT_CANCELLED: &str = "content.cancelled";

    /// Every brokered-access event kind.
    pub const ALL: [&str; 7] = [
        SERVICE_CONTROL_ALLOWED,
        SERVICE_CONTROL_BLOCKED,
        SERVICE_CONTROL_CANCELLED,
        SERVICE_CONTROL_RUN_AS_AUTHORISER,
        CONTENT_ELEVATED,
        CONTENT_BLOCKED,
        CONTENT_CANCELLED,
    ];
}

/// Interactive prompt configuration attached to a service or content rule (#156).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromptConfig {
    /// Message shown to the user (for example, `"Reason for editing hosts?"`).
    pub message: String,
    /// Whether the user must provide a non-empty justification string.
    #[serde(default)]
    pub require_reason: bool,
    /// Whether an authoriser may approve with alternate credentials (`run_as_authoriser`).
    #[serde(default)]
    pub allow_run_as_authoriser: bool,
}

/// Top-level policy section combining brokered service control and content rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrokeredAccessPolicy {
    /// Service control rules and tenant-protected services.
    #[serde(default)]
    pub service: ServiceControlPolicy,
    /// File-level and optional registry-level elevated content rules.
    #[serde(default)]
    pub content: ContentPolicy,
}

impl BrokeredAccessPolicy {
    /// Validates both service and content sections and returns all lint findings.
    #[must_use]
    pub fn lint(&self) -> Vec<LintFinding> {
        lint_policy(self)
    }
}

/// Checks whether `hex` is a valid 64-character hexadecimal SHA-256 digest.
#[must_use]
pub(crate) fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}
