//! Sandboxed decision hook contract and clamping policy (#157).
//!
//! A rule may attach an optional `decision_hook` evaluated after the risk-check
//! chain. This module defines the pure policy descriptors, JSON input/output
//! schema, allowlisted HTTP host verification, strict `max_outcome` clamping
//! and fallback semantics. Actual runtime execution lives in `palisade-agent`.

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{DeviceRiskLevel, ElevationAction, RiskCheckResult, UserRiskLevel};

/// Default hook execution timeout in milliseconds (5 seconds).
pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 5_000;
/// Maximum permitted hook execution timeout in milliseconds (30 seconds).
pub const MAX_HOOK_TIMEOUT_MS: u64 = 30_000;
/// Default maximum response size in bytes for allowlisted `http_get` calls.
pub const DEFAULT_HTTP_MAX_RESPONSE_BYTES: usize = 65_536;

/// Outcome a sandboxed decision hook may return.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "name")]
pub enum HookOutcome {
    /// Grant full elevation.
    Elevate,
    /// Grant elevation using a named custom access token profile.
    CustomToken(String),
    /// Allow execution without granting additional elevation.
    Allow,
    /// Escalate to an approval request.
    Request,
    /// Run passively (standard user / drop admin / monitor-only).
    Passive,
    /// Block execution or elevation outright (default fail-closed fallback).
    #[default]
    Block,
}

impl HookOutcome {
    /// Numeric restrictiveness rank (higher = more restrictive).
    #[must_use]
    pub const fn restrictiveness_rank(&self) -> u8 {
        match self {
            Self::Elevate => 10,
            Self::CustomToken(_) => 20,
            Self::Allow => 30,
            Self::Request => 50,
            Self::Passive => 70,
            Self::Block => 100,
        }
    }

    /// Returns `true` if `self` is at least as restrictive as `reference`
    /// (never widening). Distinct named custom tokens are treated as
    /// incomparable and return `false`.
    #[must_use]
    pub fn is_at_least_as_restrictive_as(&self, reference: &Self) -> bool {
        let my_rank = self.restrictiveness_rank();
        let ref_rank = reference.restrictiveness_rank();
        if my_rank > ref_rank {
            true
        } else if my_rank == ref_rank {
            self == reference
        } else {
            false
        }
    }

    /// Maps an [`ElevationAction`] to the corresponding [`HookOutcome`] ceiling.
    #[must_use]
    pub fn from_elevation_action(action: &ElevationAction) -> Self {
        match action {
            ElevationAction::Elevate => Self::Elevate,
            ElevationAction::CustomToken(name) => Self::CustomToken(name.clone()),
            ElevationAction::LaunchFromProtectedCopy
            | ElevationAction::PromptJustification
            | ElevationAction::PromptMfa
            | ElevationAction::PromptJustificationAndMfa => Self::Allow,
            ElevationAction::RequestApproval => Self::Request,
            ElevationAction::DropAdmin | ElevationAction::Passive => Self::Passive,
            ElevationAction::Deny => Self::Block,
        }
    }

    /// Stable human-readable label.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Elevate => "elevate".to_owned(),
            Self::CustomToken(name) => format!("custom_token({name})"),
            Self::Allow => "allow".to_owned(),
            Self::Request => "request".to_owned(),
            Self::Passive => "passive".to_owned(),
            Self::Block => "block".to_owned(),
        }
    }
}

impl fmt::Display for HookOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

/// Allowlist policy for the sandboxed `http_get` host function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpGetPolicy {
    /// Whether `http_get` is enabled for this hook (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Allowlisted hostnames (exact host or `*.suffix` wildcard).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Require `https://` scheme (default `true`).
    #[serde(default = "default_true")]
    pub require_https: bool,
    /// Maximum response payload bytes accepted by the host bridge.
    #[serde(default = "default_http_max_bytes")]
    pub max_response_bytes: usize,
}

impl Default for HttpGetPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_hosts: Vec::new(),
            require_https: true,
            max_response_bytes: DEFAULT_HTTP_MAX_RESPONSE_BYTES,
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_http_max_bytes() -> usize {
    DEFAULT_HTTP_MAX_RESPONSE_BYTES
}

const fn default_timeout_ms() -> u64 {
    DEFAULT_HOOK_TIMEOUT_MS
}

/// Error returned when a hook attempts an `http_get` to a disallowed URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostCheckError {
    /// `http_get` capability is disabled for this hook.
    Disabled,
    /// URL scheme is missing, unsupported, or violates `require_https`.
    DisallowedScheme(String),
    /// URL contains embedded credentials (`user@host`), which is forbidden.
    EmbeddedCredentials,
    /// URL host component is missing or malformed.
    InvalidHost,
    /// Extracted host is not present in `allowed_hosts`.
    HostNotAllowlisted(String),
}

impl fmt::Display for HostCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("hook http_get capability is disabled"),
            Self::DisallowedScheme(s) => write!(f, "disallowed URL scheme: {s}"),
            Self::EmbeddedCredentials => {
                f.write_str("embedded userinfo credentials in hook URL are forbidden")
            }
            Self::InvalidHost => f.write_str("invalid or empty URL host"),
            Self::HostNotAllowlisted(h) => write!(f, "host '{h}' is not in the hook allowlist"),
        }
    }
}

impl std::error::Error for HostCheckError {}

/// Validates that `url` is permitted by `policy` and returns the normalised lowercase host.
pub fn check_http_host_allowed(
    policy: &HttpGetPolicy,
    url: &str,
) -> Result<String, HostCheckError> {
    if !policy.enabled {
        return Err(HostCheckError::Disabled);
    }

    let trimmed = url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| HostCheckError::DisallowedScheme(String::new()))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "https" => {}
        "http" if !policy.require_https => {}
        _ => return Err(HostCheckError::DisallowedScheme(scheme_lower)),
    }

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(HostCheckError::EmbeddedCredentials);
    }
    if authority.is_empty() {
        return Err(HostCheckError::InvalidHost);
    }

    let host_raw = if let Some(after_open) = authority.strip_prefix('[') {
        after_open
            .split_once(']')
            .map(|(h, _)| h)
            .ok_or(HostCheckError::InvalidHost)?
    } else {
        authority.split(':').next().unwrap_or("")
    };

    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(HostCheckError::InvalidHost);
    }

    let allowed = policy
        .allowed_hosts
        .iter()
        .any(|entry| host_matches_pattern(&host, entry));
    if allowed {
        Ok(host)
    } else {
        Err(HostCheckError::HostNotAllowlisted(host))
    }
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || pat == "*" {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host == pat
    }
}

/// Host function capabilities granted to a sandboxed WASM decision hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookHostCapabilities {
    /// Allow structured logging via `log`.
    #[serde(default = "default_true")]
    pub allow_log: bool,
    /// Allow reading per-hook sealed settings via `get_setting`.
    #[serde(default = "default_true")]
    pub allow_get_setting: bool,
    /// Allow hashing target/auxiliary files via `hash_file`.
    #[serde(default)]
    pub allow_hash_file: bool,
    /// Allow displaying tray-relayed dialogs via `show_dialog`.
    #[serde(default)]
    pub allow_show_dialog: bool,
    /// Optional allowlisted HTTP GET capability.
    #[serde(default)]
    pub http_get: HttpGetPolicy,
}

impl Default for HookHostCapabilities {
    fn default() -> Self {
        Self {
            allow_log: true,
            allow_get_setting: true,
            allow_hash_file: false,
            allow_show_dialog: false,
            http_get: HttpGetPolicy::default(),
        }
    }
}

/// Policy descriptor for a sandboxed WASM decision hook (preferred runtime).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmHookPolicy {
    /// Path or repository identifier of the compiled WASM module.
    pub module_path: String,
    /// Expected SHA-256 hex digest of the module bytes.
    pub sha256: String,
    /// Explicit host capabilities (no ambient authority).
    #[serde(default)]
    pub capabilities: HookHostCapabilities,
}

/// Execution identity for a signed PowerShell decision hook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerShellRunAs {
    /// Run inside a constrained runspace as the requesting user.
    #[default]
    User,
    /// Run inside a constrained runspace as SYSTEM.
    System,
}

/// Policy descriptor for a signed PowerShell decision hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerShellHookPolicy {
    /// Path to the signed PowerShell script.
    pub script_path: String,
    /// Expected SHA-256 hex digest of the script bytes.
    pub sha256: String,
    /// Publishers trusted to sign this hook script (must be non-empty).
    pub trusted_publishers: Vec<String>,
    /// Execution context for the constrained runspace.
    #[serde(default)]
    pub run_as: PowerShellRunAs,
    /// Constrained language mode flag (must remain `true`).
    #[serde(default = "default_true")]
    pub constrained_language: bool,
}

/// Runtime family of a decision hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookRuntimeKind {
    /// Sandboxed WebAssembly module (`wasmtime`, no ambient authority).
    Wasm,
    /// Signed PowerShell script in a constrained runspace.
    PowerShell,
}

/// Runtime policy descriptor for a decision hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "runtime")]
pub enum HookRuntimeDescriptor {
    /// Preferred sandboxed WASM runtime.
    Wasm(WasmHookPolicy),
    /// Signed PowerShell script runtime.
    PowerShell(PowerShellHookPolicy),
}

impl HookRuntimeDescriptor {
    /// Returns the runtime kind.
    #[must_use]
    pub const fn kind(&self) -> HookRuntimeKind {
        match self {
            Self::Wasm(_) => HookRuntimeKind::Wasm,
            Self::PowerShell(_) => HookRuntimeKind::PowerShell,
        }
    }

    /// Returns the expected SHA-256 hex digest of the hook artefact.
    #[must_use]
    pub fn sha256(&self) -> &str {
        match self {
            Self::Wasm(w) => &w.sha256,
            Self::PowerShell(p) => &p.sha256,
        }
    }

    /// Returns the host capabilities (for WASM) or conservative defaults (for PowerShell).
    #[must_use]
    pub fn capabilities(&self) -> HookHostCapabilities {
        match self {
            Self::Wasm(w) => w.capabilities.clone(),
            Self::PowerShell(_) => HookHostCapabilities::default(),
        }
    }
}

/// Device sealing scheme for per-hook encrypted settings blobs (E18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsSealScheme {
    /// Windows machine-scope DPAPI envelope.
    DpapiMachine,
    /// Agent device-key AEAD envelope.
    AgentDeviceKey,
}

/// Encrypted per-hook settings blob sealed to the endpoint device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedHookSettings {
    /// Sealing mechanism used to protect the blob.
    pub scheme: SettingsSealScheme,
    /// Identifier of the sealing key / rotation epoch.
    pub key_id: String,
    /// Base64-encoded ciphertext (never plaintext).
    pub ciphertext_b64: String,
}

/// Per-rule decision hook configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionHookConfig {
    /// Unique identifier for this hook.
    pub id: String,
    /// Runtime descriptor (WASM or signed PowerShell).
    pub runtime: HookRuntimeDescriptor,
    /// Optional per-hook encrypted settings sealed to the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_settings: Option<SealedHookSettings>,
    /// Execution timeout in milliseconds (default 5000, max 30000).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Outcome applied on timeout, error, crash or invalid output (default `block`).
    #[serde(default)]
    pub fallback_outcome: HookOutcome,
    /// Optional upper bound on what the hook may grant (default = rule action).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_outcome: Option<HookOutcome>,
}

impl DecisionHookConfig {
    /// Returns the effective timeout clamped to `1..=MAX_HOOK_TIMEOUT_MS`.
    #[must_use]
    pub fn effective_timeout_ms(&self) -> u64 {
        self.timeout_ms.clamp(1, MAX_HOOK_TIMEOUT_MS)
    }
}

/// Target file metadata passed to the decision hook as JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookTargetFile {
    /// Normalised path of the target file.
    pub path: String,
    /// Basename of the target file.
    pub file_name: String,
    /// Lowercase hex SHA-256 hash of the target file, if computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified signer publisher, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Version-resource product name, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Version-resource file version, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
}

/// One node in the parent process chain supplied to the decision hook.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookProcessNode {
    /// Process ID.
    pub pid: u32,
    /// Image path or file name.
    pub image: String,
    /// Verified signer publisher, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

/// User context passed to the decision hook.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookUserInfo {
    /// User SID or principal ID.
    pub sid: String,
    /// Display or account name.
    pub name: String,
    /// Group memberships.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Effective user risk level.
    #[serde(default)]
    pub risk_level: UserRiskLevel,
}

/// Device context passed to the decision hook.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookDeviceInfo {
    /// Stable device ID.
    pub device_id: String,
    /// Hostname.
    pub hostname: String,
    /// Current device risk level.
    #[serde(default)]
    pub risk_level: DeviceRiskLevel,
    /// Whether the device is on a corporate network.
    #[serde(default)]
    pub is_corporate_network: bool,
    /// Optional network zone label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_zone: Option<String>,
}

/// Rule summary passed to the decision hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRuleInfo {
    /// Rule identifier.
    pub rule_id: String,
    /// Human-readable rule name.
    pub rule_name: String,
    /// Rule's base elevation action.
    pub base_action: ElevationAction,
    /// Effective maximum outcome ceiling enforced after hook evaluation.
    pub max_outcome: HookOutcome,
}

/// JSON input context passed to a sandboxed decision hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookInput {
    /// Target executable or installer identity.
    pub target: HookTargetFile,
    /// Command line being launched, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// Parent process ancestry chain (nearest parent first).
    #[serde(default)]
    pub parent_chain: Vec<HookProcessNode>,
    /// Requesting user details.
    pub user: HookUserInfo,
    /// Endpoint device details.
    pub device: HookDeviceInfo,
    /// Ordered results of all risk checks that ran before the hook.
    #[serde(default)]
    pub risk_results: Vec<RiskCheckResult>,
    /// Matching elevation rule summary.
    pub rule: HookRuleInfo,
}

/// JSON output returned by a sandboxed decision hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookOutput {
    /// Proposed outcome (always clamped to `max_outcome`).
    pub outcome: HookOutcome,
    /// Optional user-facing or audit message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Optional run-as principal hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    /// Arbitrary key-value annotations recorded in the decision trace.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// Result of clamping a [`HookOutput`] against the rule's maximum allowed outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClampedHookOutput {
    /// Effective hook output after clamping.
    pub output: HookOutput,
    /// Original outcome proposed by the hook before clamping.
    pub original_outcome: HookOutcome,
    /// `true` if clamping narrowed the hook's proposed outcome.
    pub was_clamped: bool,
}

/// Computes the effective maximum outcome a hook may grant for a rule.
///
/// Even if `configured_max` is mistakenly less restrictive than `rule_action`,
/// this returns the more restrictive of the two so a hook can never widen a rule.
#[must_use]
pub fn effective_max_outcome(
    rule_action: &ElevationAction,
    configured_max: Option<&HookOutcome>,
) -> HookOutcome {
    let rule_cap = HookOutcome::from_elevation_action(rule_action);
    match configured_max {
        Some(cfg) if cfg.is_at_least_as_restrictive_as(&rule_cap) => cfg.clone(),
        _ => rule_cap,
    }
}

/// Clamps `output` so its outcome is never less restrictive than `max_outcome`.
#[must_use]
pub fn clamp_hook_output(mut output: HookOutput, max_outcome: &HookOutcome) -> ClampedHookOutput {
    let original_outcome = output.outcome.clone();
    if output.outcome.is_at_least_as_restrictive_as(max_outcome) {
        ClampedHookOutput {
            output,
            original_outcome,
            was_clamped: false,
        }
    } else {
        output.outcome = max_outcome.clone();
        output
            .annotations
            .insert("hook_clamped_from".to_owned(), original_outcome.label());
        output
            .annotations
            .insert("hook_clamped_to".to_owned(), max_outcome.label());
        ClampedHookOutput {
            output,
            original_outcome,
            was_clamped: true,
        }
    }
}

/// Terminal status of executing a decision hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookExecutionStatus {
    /// Hook succeeded and its outcome respected `max_outcome`.
    Completed,
    /// Hook succeeded but its outcome was clamped to `max_outcome`.
    Clamped,
    /// Hook exceeded `timeout_ms` and fell back to `fallback_outcome`.
    TimedOut,
    /// Hook failed or crashed at runtime and fell back to `fallback_outcome`.
    RuntimeError,
    /// Hook returned malformed JSON and fell back to `fallback_outcome`.
    InvalidOutput,
    /// Hook failed pre-execution policy verification (e.g. untrusted script signer).
    PolicyDenied,
}

/// Audit event emitted whenever a decision hook executes, clamps, times out, or errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookEvent {
    /// Hook identifier.
    pub hook_id: String,
    /// Runtime kind that executed (or was rejected).
    pub runtime: HookRuntimeKind,
    /// Execution status.
    pub status: HookExecutionStatus,
    /// Effective outcome applied after fallback/clamping.
    pub effective_outcome: HookOutcome,
    /// Original outcome returned by the hook, if it produced valid output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_outcome: Option<HookOutcome>,
    /// Elapsed execution time in milliseconds.
    pub elapsed_ms: u64,
    /// Human-readable detail or error message.
    pub detail: String,
}
