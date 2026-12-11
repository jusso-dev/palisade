//! Dedicated `ai-assistants` policy section for developer templates (#171).
//!
//! Covers:
//! - Audit discovery rules emitting `ai_tool.detected` (strong publisher+product
//!   and hash-set matchers, plus weaker user-profile path + runtime parent
//!   fallbacks documented explicitly as weaker).
//! - Per-tool enforcement & containment policy: never elevated
//!   (`enforce_default` even for local admins, `children: reevaluate`, shell
//!   guard), allowed children (VCS, approved package managers with
//!   `install_scripts: contain`, language runtimes), E07 shell argument
//!   restrictions, and the E14 `ai_assistant` containment profile.
//! - Local stdio MCP server child policy (allowlist by publisher+product/hash
//!   or approved runtime+args, inheriting `ai_assistant` containment, unknown
//!   MCP servers blocked in enforce / logged in audit).
//! - Project-local shims (`node_modules\.bin\*`, `.venv\Scripts\*`) scoped to
//!   dev folders with `created_by` package-manager provenance.
//! - Separate `ai_tooling` draft exceptions and AI control dashboard summary
//!   aggregation from E14/E16 telemetry events.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use palisade_core::Uuid7;
use serde::{Deserialize, Serialize};

use crate::ai_agent::catalogue::glob_match;
use crate::containment::model::{
    Attachment, ContainmentMode, ContainmentProfile, Effect, Exception, Inherit,
    NetworkDestination, NetworkPattern, Operation, ResourcePattern, Section, SectionKind, Stance,
};
use crate::containment::templates::AUTOSTART_KEYS;
use crate::model::ContainmentProfileRef;

use super::model::{
    AI_TOOLING_EXCEPTION_CATEGORY, DraftException, ExceptionDraftStatus, RuleAction, TemplateMode,
    TemplateRule, TemplateRuleSet, basename_lower,
};

/// Event name emitted by AI coding assistant discovery rules.
pub const AI_TOOL_DETECTED_EVENT: &str = "ai_tool.detected";

/// Name of the E14 containment profile attached to AI coding assistants and MCP servers.
pub const AI_ASSISTANT_PROFILE_NAME: &str = "ai_assistant";

/// Stable UUIDv7 for the built-in `ai_assistant` E14 containment profile.
pub const AI_ASSISTANT_PROFILE_ID: ContainmentProfileRef = {
    match Uuid7::from_bytes([
        0x01, 0x93, 0x6b, 0x2e, 0x8c, 0x4a, 0x7b, 0x3d, 0x9f, 0x21, 0x0c, 0x0a, 0x00, 0x00, 0x01,
        0x71,
    ]) {
        Some(u) => ContainmentProfileRef(u),
        None => panic!("ai_assistant profile ID is UUIDv7"),
    }
};

/// Broad family of an AI coding tool discovered on an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiToolFamily {
    /// Command-line coding agent (native binary or JS/Python package-manager install).
    CliAgent,
    /// Editor or IDE extension spawning an agent host.
    IdeAgentHost,
    /// Standalone desktop coding assistant application.
    DesktopAssistant,
    /// Local model inference runtime.
    LocalModelRuntime,
    /// Local stdio Model Context Protocol (MCP) tool server.
    McpServer,
}

impl AiToolFamily {
    /// Canonical `snake_case` token emitted in events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CliAgent => "cli_agent",
            Self::IdeAgentHost => "ide_agent_host",
            Self::DesktopAssistant => "desktop_assistant",
            Self::LocalModelRuntime => "local_model_runtime",
            Self::McpServer => "mcp_server",
        }
    }
}

/// Strength of an AI-tool discovery matcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryStrength {
    /// Strong cryptographic identity: Authenticode publisher + product name.
    StrongPublisherProduct,
    /// Strong cryptographic identity: SHA-256 hash from the curated catalogue.
    StrongHashSet,
    /// Weaker heuristic fallback: user-profile install path + runtime parent +
    /// package manager provenance for unsigned script-based tools.
    WeakUserProfileRuntimeFallback,
}

/// A discovery rule that inspects endpoint telemetry and emits `ai_tool.detected`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiDiscoveryRule {
    /// Stable rule identifier.
    pub id: String,
    /// Family of AI tool matched by this rule.
    pub family: AiToolFamily,
    /// Cryptographic or heuristic match strength.
    pub strength: DiscoveryStrength,
    /// Required Authenticode publisher CN (for signed binaries).
    pub publisher: Option<String>,
    /// Required PE product name (for signed binaries).
    pub product: Option<String>,
    /// Curated SHA-256 hex digests (for hash-set matching).
    pub sha256_set: Vec<String>,
    /// User-profile install path globs (for unsigned script fallback).
    pub user_profile_path_patterns: Vec<String>,
    /// Runtime parent process names (e.g. `node.exe`, `python.exe`, `ide-host.exe`).
    pub runtime_parents: Vec<String>,
    /// Approved package managers that installed the unsigned tool (`created_by`).
    pub created_by_package_managers: Vec<String>,
    /// Documentation note explaining why a fallback matcher is weaker.
    pub weakness_note: Option<String>,
}

/// Process observation supplied to AI tool discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryProbe {
    /// Full image or entry-script path on disk.
    pub image_path: String,
    /// Parent process image path, if known.
    pub parent_image: Option<String>,
    /// Package manager or installer that created the file, if tracked.
    pub created_by: Option<String>,
    /// Authenticode publisher CN, if signed.
    pub signed_publisher: Option<String>,
    /// PE product name, if signed.
    pub product_name: Option<String>,
    /// SHA-256 hex digest of the binary, if known.
    pub sha256: Option<String>,
    /// Reported tool version, if known.
    pub version: Option<String>,
    /// Endpoint user principal.
    pub user: String,
    /// Endpoint device identifier.
    pub device_id: String,
}

/// Structured `ai_tool.detected` event emitted by audit discovery rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiToolDetectedEvent {
    /// Always [`AI_TOOL_DETECTED_EVENT`] (`"ai_tool.detected"`).
    pub event_type: String,
    /// Discovery rule that matched.
    pub rule_id: String,
    /// Detected AI tool family.
    pub tool_family: AiToolFamily,
    /// Whether detection used a strong signed/hash identity or weak fallback.
    pub match_strength: DiscoveryStrength,
    /// Detected version (or `"unknown"` when absent).
    pub version: String,
    /// Install path observed on the endpoint.
    pub install_path: String,
    /// User account running or owning the installation.
    pub user: String,
    /// Endpoint device identifier.
    pub device_id: String,
}

/// How child processes of an AI assistant receive tokens (#154).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildTokenMode {
    /// Children never inherit elevation and are always re-evaluated (`children: reevaluate`).
    Reevaluate,
    /// Children inherit parent token (rejected by validation for AI assistants).
    Inherit,
}

/// Privilege enforcement settings for AI coding assistants (#151, #154, ISM-1508).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegeEnforcement {
    /// AI assistants are never elevated.
    pub never_elevated: bool,
    /// Applies `enforce_default` even for local administrators (#151).
    pub enforce_default_for_local_admins: bool,
    /// Token inheritance rule for child processes (`Reevaluate`).
    pub children_mode: ChildTokenMode,
    /// Enables the shell and living-off-the-land binary guard (#154).
    pub shell_guard_enabled: bool,
}

/// How package-manager install scripts are handled (#165).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallScriptPolicy {
    /// Run install/post-install scripts inside containment (`install_scripts: contain`).
    Contain,
    /// Block install scripts entirely.
    Deny,
}

/// Approved package manager child entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManagerPolicy {
    /// Executable name (e.g. `cargo.exe`, `npm.cmd`).
    pub binary: String,
    /// Install-script handling (`Contain`).
    pub install_scripts: InstallScriptPolicy,
}

/// Children explicitly allowed under an AI coding assistant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedChildrenPolicy {
    /// Version-control clients (e.g. `git.exe`, `git`).
    pub vcs_clients: Vec<String>,
    /// Approved package managers with `install_scripts: contain` (#165).
    pub approved_package_managers: Vec<PackageManagerPolicy>,
    /// Approved language runtimes and compilers.
    pub language_runtimes: Vec<String>,
}

/// Reason a shell command line was blocked by E07 shell argument restrictions (ISM-1491).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellBlockReason {
    /// Encoded command flags (`-enc`, `-encodedcommand`, etc.).
    EncodedCommand,
    /// Remote download cradle piped to an interpreter or downloader utility.
    DownloadCradle,
    /// Credential dumping or secret-store extraction command.
    CredentialDumping,
    /// Persistence creation (scheduled tasks, run keys, services).
    Persistence,
}

impl fmt::Display for ShellBlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncodedCommand => f.write_str("encoded shell command blocked (E07/ISM-1491)"),
            Self::DownloadCradle => f.write_str("download cradle blocked (E07/ISM-1491)"),
            Self::CredentialDumping => {
                f.write_str("credential dumping command blocked (E07/ISM-1491)")
            }
            Self::Persistence => f.write_str("persistence command blocked (E07/ISM-1491)"),
        }
    }
}

/// E07 shell argument restrictions applied to shells spawned by AI coding assistants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellArgumentPolicy {
    /// Shell executables subject to E07 argument inspection.
    pub controlled_shells: Vec<String>,
    /// Deny encoded commands (`-enc`, `-encodedcommand`, `-ec`).
    pub block_encoded_commands: bool,
    /// Deny download cradles (`iex`, `downloadstring`, `curl ... | sh`, etc.).
    pub block_download_cradles: bool,
    /// Deny credential-dumping commands (`lsass`, `procdump`, `reg save hklm\sam`, etc.).
    pub block_credential_dumping: bool,
    /// Deny persistence creation (`schtasks /create`, `sc create`, `reg add ...\Run`, etc.).
    pub block_persistence: bool,
}

impl ShellArgumentPolicy {
    /// Returns `true` when `image_path` is a controlled shell binary.
    #[must_use]
    pub fn is_shell(&self, image_path: &str) -> bool {
        let base = basename_lower(image_path);
        self.controlled_shells
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&base))
    }

    /// Evaluates a shell command line against E07 restrictions.
    ///
    /// # Errors
    ///
    /// Returns the matching [`ShellBlockReason`] when a prohibited pattern is detected.
    pub fn check_command_line(&self, command_line: &str) -> Result<(), ShellBlockReason> {
        let lower = command_line.to_ascii_lowercase();
        let tokens: Vec<&str> = lower.split_whitespace().collect();

        if self.block_encoded_commands && has_encoded_flag(&tokens) {
            return Err(ShellBlockReason::EncodedCommand);
        }
        if self.block_download_cradles && has_download_cradle(&lower) {
            return Err(ShellBlockReason::DownloadCradle);
        }
        if self.block_credential_dumping && has_credential_dump(&lower) {
            return Err(ShellBlockReason::CredentialDumping);
        }
        if self.block_persistence && has_persistence_cmd(&lower) {
            return Err(ShellBlockReason::Persistence);
        }
        Ok(())
    }
}

fn has_encoded_flag(tokens: &[&str]) -> bool {
    const PREFIXES: &[&str] = &[
        "-enc",
        "/enc",
        "-encodedcommand",
        "/encodedcommand",
        "-ec",
        "-e",
    ];
    tokens.iter().enumerate().any(|(idx, tok)| {
        if *tok == "-e" {
            // Treat `-e <base64-like>` as encoded command only when followed by a long payload.
            return tokens
                .get(idx + 1)
                .is_some_and(|next| next.len() >= 12 && !next.starts_with('-'));
        }
        PREFIXES
            .iter()
            .any(|p| *p != "-e" && (*tok == *p || tok.starts_with(&format!("{p}:"))))
    })
}

fn has_download_cradle(lower: &str) -> bool {
    let pipe_shell = (lower.contains("curl") || lower.contains("wget") || lower.contains("irm"))
        && (lower.contains("| sh")
            || lower.contains("| bash")
            || lower.contains("| pwsh")
            || lower.contains("| powershell")
            || lower.contains("| iex"));
    let ps_cradle = lower.contains("downloadstring(")
        || lower.contains("downloadfile(")
        || (lower.contains("invoke-webrequest") && lower.contains("iex"))
        || (lower.contains("invoke-expression") && lower.contains("http"));
    let lolbin_dl = lower.contains("certutil") && lower.contains("-urlcache")
        || (lower.contains("bitsadmin") && lower.contains("/transfer"));
    pipe_shell || ps_cradle || lolbin_dl
}

fn has_credential_dump(lower: &str) -> bool {
    lower.contains("lsass")
        || lower.contains("sekurlsa")
        || lower.contains("comsvcs")
        || lower.contains("ntdsutil")
        || lower.contains("vaultcmd")
        || (lower.contains("cmdkey") && lower.contains("/list"))
        || (lower.contains("reg")
            && lower.contains("save")
            && (lower.contains(r"hklm\sam")
                || lower.contains(r"hklm\system")
                || lower.contains(r"hklm\security")))
}

fn has_persistence_cmd(lower: &str) -> bool {
    (lower.contains("schtasks") && lower.contains("/create"))
        || lower.contains("register-scheduledtask")
        || lower.contains("new-scheduledtask")
        || (lower.contains("sc ") && lower.contains("create"))
        || (lower.contains("sc.exe") && lower.contains("create"))
        || (lower.contains("reg")
            && lower.contains("add")
            && (lower.contains(r"\currentversion\run") || lower.contains(r"\services\")))
}

/// E14 `ai_assistant` containment profile definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiContainmentProfile {
    /// Profile name (`"ai_assistant"`).
    pub profile_name: String,
    /// Folders where the AI tool may write (dev folders + tool config directory).
    pub allowed_write_roots: Vec<String>,
    /// Sensitive paths denied for reads (`.ssh`, OS credential store, DPAPI,
    /// browser credential/cookie stores, cloud CLI creds, `.git-credentials`,
    /// `.npmrc`, `.pypirc`).
    pub denied_read_paths: Vec<String>,
    /// Explicitly approved read exceptions for narrowly justified needs.
    pub allowed_read_exceptions: Vec<String>,
    /// Allowlisted outbound domains (AI API provider, code hosting, internal registries).
    pub network_allowlist: Vec<String>,
    /// Blocks cross-process memory writes.
    pub block_cross_process_memory_write: bool,
    /// Blocks new persistence (scheduled tasks, run keys, services).
    pub block_persistence: bool,
}

impl AiContainmentProfile {
    /// Converts this AI containment configuration into an E14 [`ContainmentProfile`].
    #[must_use]
    pub fn to_containment_profile(&self, mode: ContainmentMode) -> ContainmentProfile {
        const WRITE_OPS: &[Operation] = &[
            Operation::Write,
            Operation::Create,
            Operation::Delete,
            Operation::Rename,
        ];

        let mut file_exceptions = Vec::new();
        for ex in &self.allowed_read_exceptions {
            file_exceptions.push(Exception {
                resource: ResourcePattern::Path(ex.clone()),
                operations: vec![Operation::Read],
                effect: Some(Effect::Allow),
                break_inheritance: false,
                comment: Some("explicitly approved AI read exception".to_owned()),
            });
        }
        for denied in &self.denied_read_paths {
            file_exceptions.push(Exception {
                resource: ResourcePattern::Path(denied.clone()),
                operations: vec![Operation::Read],
                effect: Some(Effect::Deny),
                break_inheritance: false,
                comment: Some("protected credential or secret store".to_owned()),
            });
        }
        for root in &self.allowed_write_roots {
            file_exceptions.push(Exception {
                resource: ResourcePattern::Path(root.clone()),
                operations: WRITE_OPS.to_vec(),
                effect: Some(Effect::Allow),
                break_inheritance: false,
                comment: Some("approved write root (dev folder or tool config)".to_owned()),
            });
        }
        file_exceptions.push(Exception {
            resource: ResourcePattern::Path("**".to_owned()),
            operations: WRITE_OPS.to_vec(),
            effect: Some(Effect::Deny),
            break_inheritance: false,
            comment: Some("deny writes outside dev folders and tool config".to_owned()),
        });

        let network_exceptions: Vec<Exception> = self
            .network_allowlist
            .iter()
            .map(|domain| Exception {
                resource: ResourcePattern::Network(NetworkPattern {
                    to: NetworkDestination::Domain(domain.clone()),
                    ports: Vec::new(),
                }),
                operations: vec![Operation::Connect],
                effect: None,
                break_inheritance: false,
                comment: Some("allowlisted AI/code/registry domain".to_owned()),
            })
            .collect();

        let registry_exceptions: Vec<Exception> = AUTOSTART_KEYS
            .iter()
            .map(|key| Exception {
                resource: ResourcePattern::Path((*key).to_owned()),
                operations: vec![Operation::Write, Operation::Create, Operation::Delete],
                effect: None,
                break_inheritance: false,
                comment: Some("block persistence autostart and service keys".to_owned()),
            })
            .collect();

        ContainmentProfile {
            id: AI_ASSISTANT_PROFILE_ID,
            name: self.profile_name.clone(),
            description: Some(
                "Contains AI coding assistants and their stdio MCP server children to dev folders, allowlisted domains, and non-credential reads."
                    .to_owned(),
            ),
            version: 1,
            mode,
            scope: Attachment::Attached,
            inherit: Inherit::Descendants,
            sections: vec![
                Section {
                    kind: SectionKind::File,
                    mode: None,
                    section_mode_override: false,
                    stance: Stance::AllowAllExcept,
                    exceptions: file_exceptions,
                },
                Section {
                    kind: SectionKind::NetworkApp,
                    mode: None,
                    section_mode_override: false,
                    stance: Stance::DenyAllExcept,
                    exceptions: network_exceptions,
                },
                Section {
                    kind: SectionKind::ProcessAccess,
                    mode: None,
                    section_mode_override: false,
                    stance: Stance::AllowAllExcept,
                    exceptions: vec![Exception {
                        resource: ResourcePattern::Path("**".to_owned()),
                        operations: vec![Operation::WriteMemory, Operation::Terminate],
                        effect: Some(Effect::Deny),
                        break_inheritance: false,
                        comment: Some("block cross-process memory writes".to_owned()),
                    }],
                },
                Section {
                    kind: SectionKind::Registry,
                    mode: None,
                    section_mode_override: false,
                    stance: Stance::AllowAllExcept,
                    exceptions: registry_exceptions,
                },
            ],
            schedule: None,
            expires_at: None,
            notify: false,
            log: true,
            owner: Some("palisade".to_owned()),
            justification: Some("AI coding assistant containment baseline (#171)".to_owned()),
            ticket_ref: None,
            review_by: None,
        }
    }
}

/// Allowlist entry for a local stdio MCP server child process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerAllowEntry {
    /// Stable allowlist entry ID.
    pub id: String,
    /// Human-readable server name.
    pub name: String,
    /// Signed publisher CN (paired with `product`).
    pub publisher: Option<String>,
    /// Signed PE product name (paired with `publisher`).
    pub product: Option<String>,
    /// Approved SHA-256 hex digest of the MCP server binary.
    pub sha256: Option<String>,
    /// Approved interpreter runtime (`node.exe`, `python.exe`) when script-hosted.
    pub runtime: Option<String>,
    /// Required argument glob patterns when launched through `runtime`.
    pub allowed_arg_patterns: Vec<String>,
}

impl McpServerAllowEntry {
    /// Checks whether a local stdio MCP server launch satisfies this entry.
    #[must_use]
    pub fn matches(
        &self,
        server_image: &str,
        runtime: Option<&str>,
        args: &str,
        signed_publisher: Option<&str>,
        product_name: Option<&str>,
        sha256: Option<&str>,
    ) -> bool {
        if let (Some(want_pub), Some(want_prod), Some(got_pub), Some(got_prod)) = (
            self.publisher.as_deref(),
            self.product.as_deref(),
            signed_publisher,
            product_name,
        ) && want_pub.eq_ignore_ascii_case(got_pub)
            && want_prod.eq_ignore_ascii_case(got_prod)
        {
            return true;
        }
        if let (Some(want_hash), Some(got_hash)) = (self.sha256.as_deref(), sha256)
            && want_hash.eq_ignore_ascii_case(got_hash)
        {
            return true;
        }
        if let Some(want_rt) = self.runtime.as_deref() {
            let effective_rt = runtime.unwrap_or(server_image);
            let rt_matches = basename_lower(effective_rt) == want_rt.to_ascii_lowercase();
            let args_match = !self.allowed_arg_patterns.is_empty()
                && self
                    .allowed_arg_patterns
                    .iter()
                    .all(|pat| glob_match(pat, args));
            if rt_matches && args_match {
                return true;
            }
        }
        false
    }
}

/// Child-process policy for local stdio MCP servers started by an AI assistant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerPolicy {
    /// Containment profile inherited by allowed MCP server children (`"ai_assistant"`).
    pub inherit_containment_profile: String,
    /// Allowlisted MCP servers (publisher+product, SHA-256, or runtime+args).
    pub allowlist: Vec<McpServerAllowEntry>,
    /// Action for unknown MCP servers in `Enforce` mode (`Deny`).
    pub unknown_action_enforce: RuleAction,
    /// Action for unknown MCP servers in `Audit` mode (`Audit`).
    pub unknown_action_audit: RuleAction,
}

/// Project-local executable shim rule (e.g. `node_modules\.bin\*`, `.venv\Scripts\*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectShimRule {
    /// Relative path glob matching the shim inside a project directory.
    pub pattern: String,
    /// Must be `true`: project-local shims are never allowed globally.
    pub require_dev_folder: bool,
    /// Package managers allowed as `created_by` provenance (#164).
    pub created_by_package_managers: Vec<String>,
}

/// Decision produced when evaluating an AI assistant action or event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiEvalOutcome {
    /// Effective action taken (`Allow`, `AllowContained`, `Audit`, or `Deny`).
    pub action: RuleAction,
    /// Whether an audit/security event is emitted (always `true` for tracked actions).
    pub event_emitted: bool,
    /// Applied containment profile, when contained.
    pub containment_profile: Option<String>,
    /// Human-readable reason for the decision.
    pub reason: String,
}

/// Complete `ai-assistants` section shipped with developer templates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiAssistantPolicy {
    /// Section identifier (`"ai-assistants"`).
    pub id: String,
    /// Audit discovery rules emitting `ai_tool.detected`.
    pub discovery_rules: Vec<AiDiscoveryRule>,
    /// Known AI assistant executable patterns for child-process attribution.
    pub known_assistant_images: Vec<String>,
    /// Privilege enforcement (`never_elevated`, `enforce_default`, `children: reevaluate`, shell guard).
    pub privilege: PrivilegeEnforcement,
    /// Allowed direct children (VCS, approved package managers, language runtimes).
    pub allowed_children: AllowedChildrenPolicy,
    /// E07 shell argument restrictions (ISM-1491).
    pub shell_policy: ShellArgumentPolicy,
    /// E14 `ai_assistant` containment profile.
    pub containment: AiContainmentProfile,
    /// Local stdio MCP server child policy.
    pub mcp_servers: McpServerPolicy,
    /// Project-local shim rules scoped to dev folders + `created_by`.
    pub project_shims: Vec<ProjectShimRule>,
    /// Separate `ai_tooling` draft exceptions (#172).
    pub draft_exceptions: Vec<DraftException>,
}

impl AiAssistantPolicy {
    /// Evaluates discovery rules against `probe` and emits `ai_tool.detected` on match.
    ///
    /// Strong matchers (`StrongPublisherProduct`, `StrongHashSet`) are checked
    /// before weaker user-profile path + runtime-parent fallbacks.
    #[must_use]
    pub fn discover_ai_tool(&self, probe: &DiscoveryProbe) -> Option<AiToolDetectedEvent> {
        let strong = self
            .discovery_rules
            .iter()
            .filter(|r| r.strength != DiscoveryStrength::WeakUserProfileRuntimeFallback);
        let weak = self
            .discovery_rules
            .iter()
            .filter(|r| r.strength == DiscoveryStrength::WeakUserProfileRuntimeFallback);

        for rule in strong.chain(weak) {
            if discovery_rule_matches(rule, probe) {
                return Some(AiToolDetectedEvent {
                    event_type: AI_TOOL_DETECTED_EVENT.to_owned(),
                    rule_id: rule.id.clone(),
                    tool_family: rule.family,
                    match_strength: rule.strength,
                    version: probe
                        .version
                        .clone()
                        .unwrap_or_else(|| "unknown".to_owned()),
                    install_path: probe.image_path.clone(),
                    user: probe.user.clone(),
                    device_id: probe.device_id.clone(),
                });
            }
        }
        None
    }

    /// Returns `true` if `image` matches a known AI coding assistant binary.
    #[must_use]
    pub fn is_ai_assistant_image(&self, image: &str) -> bool {
        self.known_assistant_images
            .iter()
            .any(|pat| glob_match(pat, image))
    }

    /// Returns `true` if `path` matches one of the configured project-local shim patterns.
    #[must_use]
    pub fn is_project_shim_path(&self, path: &str) -> bool {
        self.project_shims
            .iter()
            .any(|s| glob_match(&s.pattern, path))
    }

    /// Returns `true` when `path` is a project-local shim inside a dev folder
    /// created by an approved package manager (#164).
    #[must_use]
    pub fn is_allowed_shim(
        &self,
        path: &str,
        in_dev_folder: bool,
        created_by: Option<&str>,
    ) -> bool {
        let Some(creator) = created_by else {
            return false;
        };
        let creator_base = basename_lower(creator);
        self.project_shims.iter().any(|rule| {
            let folder_ok = !rule.require_dev_folder || in_dev_folder;
            let creator_ok = rule
                .created_by_package_managers
                .iter()
                .any(|pm| pm.eq_ignore_ascii_case(&creator_base));
            folder_ok && creator_ok && glob_match(&rule.pattern, path)
        })
    }

    /// Evaluates a child process spawned by an AI coding assistant.
    #[must_use]
    pub fn evaluate_child_process(
        &self,
        image_path: &str,
        command_line: &str,
        created_by: Option<&str>,
        in_dev_folder: bool,
        elevation_requested: bool,
        mode: TemplateMode,
    ) -> AiEvalOutcome {
        if self.privilege.never_elevated && elevation_requested {
            return block_or_audit(
                mode,
                "AI assistants and their children are never elevated (enforce_default)",
            );
        }

        if self.shell_policy.is_shell(image_path) {
            return match self.shell_policy.check_command_line(command_line) {
                Ok(()) => AiEvalOutcome {
                    action: RuleAction::AllowContained,
                    event_emitted: true,
                    containment_profile: Some(self.containment.profile_name.clone()),
                    reason: "controlled shell command passed E07 argument checks under ai_assistant containment"
                        .to_owned(),
                },
                Err(reason) => block_or_audit(mode, &reason.to_string()),
            };
        }

        if self.is_project_shim_path(image_path) {
            if self.is_allowed_shim(image_path, in_dev_folder, created_by) {
                return AiEvalOutcome {
                    action: RuleAction::AllowContained,
                    event_emitted: true,
                    containment_profile: Some(self.containment.profile_name.clone()),
                    reason:
                        "project-local shim allowed in dev folder with package-manager provenance"
                            .to_owned(),
                };
            }
            return block_or_audit(
                mode,
                "project-local shim denied outside dev folder or without package-manager created_by",
            );
        }

        let base = basename_lower(image_path);
        if self
            .allowed_children
            .vcs_clients
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&base))
        {
            return AiEvalOutcome {
                action: RuleAction::AllowContained,
                event_emitted: true,
                containment_profile: Some(self.containment.profile_name.clone()),
                reason: format!("allowed VCS child `{base}` under ai_assistant containment"),
            };
        }

        if let Some(pm) = self
            .allowed_children
            .approved_package_managers
            .iter()
            .find(|p| p.binary.eq_ignore_ascii_case(&base))
        {
            return AiEvalOutcome {
                action: RuleAction::AllowContained,
                event_emitted: true,
                containment_profile: Some(self.containment.profile_name.clone()),
                reason: format!(
                    "allowed package manager `{}` (install_scripts: {:?}) under ai_assistant containment",
                    pm.binary, pm.install_scripts
                ),
            };
        }

        if self
            .allowed_children
            .language_runtimes
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&base))
        {
            return AiEvalOutcome {
                action: RuleAction::AllowContained,
                event_emitted: true,
                containment_profile: Some(self.containment.profile_name.clone()),
                reason: format!("allowed language runtime `{base}` under ai_assistant containment"),
            };
        }

        block_or_audit(
            mode,
            &format!("unapproved child process `{base}` spawned by AI assistant"),
        )
    }

    /// Evaluates file read/write access under the `ai_assistant` containment profile.
    #[must_use]
    pub fn evaluate_file_access(
        &self,
        actor_image: &str,
        path: &str,
        write: bool,
        in_dev_folder: bool,
        mode: TemplateMode,
    ) -> AiEvalOutcome {
        let norm_path = expand_symbolic_path(path);
        if !write {
            if self
                .containment
                .allowed_read_exceptions
                .iter()
                .any(|p| glob_match(&expand_symbolic_path(p), &norm_path))
            {
                return AiEvalOutcome {
                    action: RuleAction::AllowContained,
                    event_emitted: true,
                    containment_profile: Some(self.containment.profile_name.clone()),
                    reason: format!("explicit AI read exception matched for `{actor_image}`"),
                };
            }
            if self
                .containment
                .denied_read_paths
                .iter()
                .any(|p| glob_match(&expand_symbolic_path(p), &norm_path))
            {
                return block_or_audit(
                    mode,
                    &format!("sensitive credential read denied for `{path}`"),
                );
            }
            return AiEvalOutcome {
                action: RuleAction::AllowContained,
                event_emitted: true,
                containment_profile: Some(self.containment.profile_name.clone()),
                reason: format!("non-sensitive file read allowed for `{actor_image}`"),
            };
        }

        let in_allowed_root = in_dev_folder
            || self
                .containment
                .allowed_write_roots
                .iter()
                .any(|root| glob_match(&expand_symbolic_path(root), &norm_path));
        if in_allowed_root {
            AiEvalOutcome {
                action: RuleAction::AllowContained,
                event_emitted: true,
                containment_profile: Some(self.containment.profile_name.clone()),
                reason: format!("file write permitted in approved root for `{actor_image}`"),
            }
        } else {
            block_or_audit(
                mode,
                &format!("file write outside dev folders and tool config denied: `{path}`"),
            )
        }
    }

    /// Evaluates outbound network access against the `ai_assistant` domain allowlist.
    #[must_use]
    pub fn evaluate_network_access(
        &self,
        actor_image: &str,
        domain: &str,
        mode: TemplateMode,
    ) -> AiEvalOutcome {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let allowed = self.containment.network_allowlist.iter().any(|entry| {
            let e = entry.trim().trim_end_matches('.').to_ascii_lowercase();
            d == e || d.ends_with(&format!(".{e}"))
        });
        if allowed {
            AiEvalOutcome {
                action: RuleAction::AllowContained,
                event_emitted: true,
                containment_profile: Some(self.containment.profile_name.clone()),
                reason: format!("network destination `{d}` allowlisted for `{actor_image}`"),
            }
        } else {
            block_or_audit(
                mode,
                &format!("network destination `{d}` is not in ai_assistant allowlist"),
            )
        }
    }

    /// Evaluates a local stdio MCP server child launch.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors McpServerLaunch event attributes"
    )]
    #[must_use]
    pub fn evaluate_mcp_launch(
        &self,
        parent_agent: &str,
        server_image: &str,
        runtime: Option<&str>,
        args: &str,
        signed_publisher: Option<&str>,
        product_name: Option<&str>,
        sha256: Option<&str>,
        mode: TemplateMode,
    ) -> AiEvalOutcome {
        if let Some(entry) = self.mcp_servers.allowlist.iter().find(|e| {
            e.matches(
                server_image,
                runtime,
                args,
                signed_publisher,
                product_name,
                sha256,
            )
        }) {
            return AiEvalOutcome {
                action: RuleAction::AllowContained,
                event_emitted: true,
                containment_profile: Some(self.mcp_servers.inherit_containment_profile.clone()),
                reason: format!(
                    "approved MCP server `{}` allowed for `{parent_agent}` inheriting `{}` containment",
                    entry.id, self.mcp_servers.inherit_containment_profile
                ),
            };
        }

        let action = match mode {
            TemplateMode::Enforce => self.mcp_servers.unknown_action_enforce,
            TemplateMode::Audit => self.mcp_servers.unknown_action_audit,
        };
        AiEvalOutcome {
            action,
            event_emitted: true,
            containment_profile: Some(self.mcp_servers.inherit_containment_profile.clone()),
            reason: format!(
                "unknown MCP server `{server_image}` from `{parent_agent}` ({mode} mode)"
            ),
        }
    }

    /// Evaluates cross-process memory write attempts.
    #[must_use]
    pub fn evaluate_process_memory_write(
        &self,
        actor_image: &str,
        target_image: &str,
        mode: TemplateMode,
    ) -> AiEvalOutcome {
        block_or_audit(
            mode,
            &format!("cross-process memory write from `{actor_image}` to `{target_image}` denied"),
        )
    }

    /// Evaluates persistence registration attempts (scheduled tasks, run keys, services).
    #[must_use]
    pub fn evaluate_persistence_attempt(
        &self,
        actor_image: &str,
        target: &str,
        mode: TemplateMode,
    ) -> AiEvalOutcome {
        block_or_audit(
            mode,
            &format!("persistence attempt by `{actor_image}` targeting `{target}` denied"),
        )
    }
}

fn block_or_audit(mode: TemplateMode, reason: &str) -> AiEvalOutcome {
    let action = match mode {
        TemplateMode::Enforce => RuleAction::Deny,
        TemplateMode::Audit => RuleAction::Audit,
    };
    AiEvalOutcome {
        action,
        event_emitted: true,
        containment_profile: Some(AI_ASSISTANT_PROFILE_NAME.to_owned()),
        reason: reason.to_owned(),
    }
}

fn discovery_rule_matches(rule: &AiDiscoveryRule, probe: &DiscoveryProbe) -> bool {
    match rule.strength {
        DiscoveryStrength::StrongPublisherProduct => {
            matches!(
                (
                    rule.publisher.as_deref(),
                    rule.product.as_deref(),
                    probe.signed_publisher.as_deref(),
                    probe.product_name.as_deref()
                ),
                (Some(wp), Some(wprod), Some(gp), Some(gprod))
                    if wp.eq_ignore_ascii_case(gp) && wprod.eq_ignore_ascii_case(gprod)
            )
        }
        DiscoveryStrength::StrongHashSet => probe
            .sha256
            .as_deref()
            .is_some_and(|h| rule.sha256_set.iter().any(|w| w.eq_ignore_ascii_case(h))),
        DiscoveryStrength::WeakUserProfileRuntimeFallback => {
            let path_ok = rule.user_profile_path_patterns.iter().any(|pat| {
                glob_match(
                    &expand_symbolic_path(pat),
                    &expand_symbolic_path(&probe.image_path),
                )
            });
            let parent_ok = probe.parent_image.as_deref().is_some_and(|parent| {
                let pbase = basename_lower(parent);
                rule.runtime_parents
                    .iter()
                    .any(|rp| rp.eq_ignore_ascii_case(&pbase))
            });
            let creator_ok = rule.created_by_package_managers.is_empty()
                || probe.created_by.as_deref().is_some_and(|c| {
                    let cbase = basename_lower(c);
                    rule.created_by_package_managers
                        .iter()
                        .any(|pm| pm.eq_ignore_ascii_case(&cbase))
                });
            path_ok && parent_ok && creator_ok
        }
    }
}

/// Normalises `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, and `%DEV_ROOT%`
/// placeholders into glob-friendly patterns for deterministic offline evaluation.
fn expand_symbolic_path(path: &str) -> String {
    let mut s = path.replace('/', "\\");
    for (token, replacement) in [
        ("%USERPROFILE%", "*\\Users\\*"),
        ("%APPDATA%", "*\\Users\\*\\AppData\\Roaming"),
        ("%LOCALAPPDATA%", "*\\Users\\*\\AppData\\Local"),
        ("%DEV_ROOT%", "*\\dev"),
    ] {
        if let Some(rest) = s.strip_prefix(token) {
            s = format!("{replacement}{rest}");
        }
    }
    // Collapse `**` into `*` because `glob_match` treats `*` as matching across separators.
    while s.contains("**") {
        s = s.replace("**", "*");
    }
    s
}

/// Policy coverage classification for an AI telemetry event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiCoverageState {
    /// Allowed without containment.
    Allowed,
    /// Allowed inside `ai_assistant` containment.
    Contained,
    /// Blocked by policy.
    Blocked,
    /// Logged in audit mode.
    Audited,
}

/// Summary telemetry event consumed by the "AI control" console panel aggregator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiTelemetryEvent {
    /// Catalogue or rule tool identifier (e.g. `coding_cli`).
    pub tool_id: String,
    /// Tool family.
    pub tool_family: AiToolFamily,
    /// Endpoint device identifier.
    pub device_id: String,
    /// Endpoint user principal.
    pub user: String,
    /// Coverage state observed for this event.
    pub coverage: AiCoverageState,
    /// Optional file path touched outside declared dev folders.
    pub file_outside_dev_folder: Option<String>,
    /// Optional outbound network destination domain.
    pub network_destination: Option<String>,
    /// Optional child command blocked by E07/E14 rules.
    pub blocked_child_command: Option<String>,
}

/// Per-tool policy coverage counters shown on the AI control dashboard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCoverageCounts {
    /// Count of allowed events.
    pub allowed: u64,
    /// Count of contained-allow events.
    pub contained: u64,
    /// Count of blocked events.
    pub blocked: u64,
    /// Count of audit-only events.
    pub audited: u64,
}

/// Per-tool row in the AI control dashboard summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiToolDashboardRow {
    /// Tool identifier.
    pub tool_id: String,
    /// Tool family.
    pub tool_family: AiToolFamily,
    /// Distinct endpoints where this tool was observed.
    pub detected_devices: BTreeSet<String>,
    /// Distinct users running this tool.
    pub detected_users: BTreeSet<String>,
    /// Coverage counts across allowed, contained, blocked, and audited events.
    pub coverage: ToolCoverageCounts,
    /// Distinct files accessed outside declared dev folders.
    pub files_outside_dev_folders: BTreeSet<String>,
    /// Distinct network destinations contacted by this tool.
    pub network_destinations: BTreeSet<String>,
    /// Blocked child commands observed for this tool.
    pub blocked_child_commands: Vec<String>,
}

/// Aggregated "AI control" dashboard summary across all detected AI tools.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiControlDashboardSummary {
    /// Total distinct endpoints with AI tools observed.
    pub total_devices: usize,
    /// Total distinct users with AI tools observed.
    pub total_users: usize,
    /// Total telemetry events aggregated.
    pub total_events: usize,
    /// Per-tool breakdown keyed by `tool_id`.
    pub tools: BTreeMap<String, AiToolDashboardRow>,
}

/// Aggregates E14/E16 AI telemetry events into an [`AiControlDashboardSummary`].
#[must_use]
pub fn aggregate_ai_dashboard(events: &[AiTelemetryEvent]) -> AiControlDashboardSummary {
    let mut all_devices = BTreeSet::new();
    let mut all_users = BTreeSet::new();
    let mut tools: BTreeMap<String, AiToolDashboardRow> = BTreeMap::new();

    for ev in events {
        all_devices.insert(ev.device_id.clone());
        all_users.insert(ev.user.clone());

        let row = tools
            .entry(ev.tool_id.clone())
            .or_insert_with(|| AiToolDashboardRow {
                tool_id: ev.tool_id.clone(),
                tool_family: ev.tool_family,
                detected_devices: BTreeSet::new(),
                detected_users: BTreeSet::new(),
                coverage: ToolCoverageCounts::default(),
                files_outside_dev_folders: BTreeSet::new(),
                network_destinations: BTreeSet::new(),
                blocked_child_commands: Vec::new(),
            });

        row.detected_devices.insert(ev.device_id.clone());
        row.detected_users.insert(ev.user.clone());
        match ev.coverage {
            AiCoverageState::Allowed => row.coverage.allowed += 1,
            AiCoverageState::Contained => row.coverage.contained += 1,
            AiCoverageState::Blocked => row.coverage.blocked += 1,
            AiCoverageState::Audited => row.coverage.audited += 1,
        }
        if let Some(path) = &ev.file_outside_dev_folder {
            row.files_outside_dev_folders.insert(path.clone());
        }
        if let Some(dest) = &ev.network_destination {
            row.network_destinations.insert(dest.clone());
        }
        if let Some(cmd) = &ev.blocked_child_command {
            row.blocked_child_commands.push(cmd.clone());
        }
    }

    AiControlDashboardSummary {
        total_devices: all_devices.len(),
        total_users: all_users.len(),
        total_events: events.len(),
        tools,
    }
}

/// Builds the curated `v1` `ai-assistants` policy section.
#[must_use]
pub fn ai_assistant_policy() -> AiAssistantPolicy {
    AiAssistantPolicy {
        id: "ai-assistants".to_owned(),
        discovery_rules: vec![
            AiDiscoveryRule {
                id: "ai.discover.signed_cli_agent".to_owned(),
                family: AiToolFamily::CliAgent,
                strength: DiscoveryStrength::StrongPublisherProduct,
                publisher: Some("Example AI Tooling Corp".to_owned()),
                product: Some("Coding Assistant CLI".to_owned()),
                sha256_set: Vec::new(),
                user_profile_path_patterns: Vec::new(),
                runtime_parents: Vec::new(),
                created_by_package_managers: Vec::new(),
                weakness_note: None,
            },
            AiDiscoveryRule {
                id: "ai.discover.catalogue_hash_runtime".to_owned(),
                family: AiToolFamily::LocalModelRuntime,
                strength: DiscoveryStrength::StrongHashSet,
                publisher: None,
                product: None,
                sha256_set: vec![
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                ],
                user_profile_path_patterns: Vec::new(),
                runtime_parents: Vec::new(),
                created_by_package_managers: Vec::new(),
                weakness_note: None,
            },
            AiDiscoveryRule {
                id: "ai.discover.user_profile_js_python_cli".to_owned(),
                family: AiToolFamily::CliAgent,
                strength: DiscoveryStrength::WeakUserProfileRuntimeFallback,
                publisher: None,
                product: None,
                sha256_set: Vec::new(),
                user_profile_path_patterns: vec![
                    r"%USERPROFILE%\AppData\Roaming\npm\node_modules\*coding-agent*".to_owned(),
                    r"%USERPROFILE%\.local\bin\*coding-agent*".to_owned(),
                    r"%USERPROFILE%\.coding_cli\*".to_owned(),
                ],
                runtime_parents: vec!["node.exe".to_owned(), "python.exe".to_owned()],
                created_by_package_managers: vec![
                    "npm.cmd".to_owned(),
                    "pnpm.exe".to_owned(),
                    "pip.exe".to_owned(),
                    "uv.exe".to_owned(),
                ],
                weakness_note: Some(
                    "Weaker fallback: unsigned script-hosted CLI agents in user-profile paths are matched by runtime parent + script path + created_by package manager rather than a cryptographic signature."
                        .to_owned(),
                ),
            },
            AiDiscoveryRule {
                id: "ai.discover.ide_agent_host".to_owned(),
                family: AiToolFamily::IdeAgentHost,
                strength: DiscoveryStrength::WeakUserProfileRuntimeFallback,
                publisher: None,
                product: None,
                sha256_set: Vec::new(),
                user_profile_path_patterns: vec![
                    r"%USERPROFILE%\.ide\extensions\*agent-host*".to_owned(),
                ],
                runtime_parents: vec!["ide-host.exe".to_owned(), "node.exe".to_owned()],
                created_by_package_managers: Vec::new(),
                weakness_note: Some(
                    "Weaker fallback: IDE extension agent hosts are matched by user-profile extension path and host parent when the extension payload is unsigned."
                        .to_owned(),
                ),
            },
        ],
        known_assistant_images: vec![
            "*coding-cli*".to_owned(),
            "*coding-agent*".to_owned(),
            "*ide-agent-host*".to_owned(),
            "*desktop-assistant*".to_owned(),
            "*local-llm-runtime*".to_owned(),
        ],
        privilege: PrivilegeEnforcement {
            never_elevated: true,
            enforce_default_for_local_admins: true,
            children_mode: ChildTokenMode::Reevaluate,
            shell_guard_enabled: true,
        },
        allowed_children: AllowedChildrenPolicy {
            vcs_clients: vec!["git.exe".to_owned(), "git".to_owned()],
            approved_package_managers: vec![
                PackageManagerPolicy {
                    binary: "cargo.exe".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
                PackageManagerPolicy {
                    binary: "cargo".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
                PackageManagerPolicy {
                    binary: "npm.cmd".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
                PackageManagerPolicy {
                    binary: "pnpm.exe".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
                PackageManagerPolicy {
                    binary: "pip.exe".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
                PackageManagerPolicy {
                    binary: "uv.exe".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
                PackageManagerPolicy {
                    binary: "go.exe".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
                PackageManagerPolicy {
                    binary: "dotnet.exe".to_owned(),
                    install_scripts: InstallScriptPolicy::Contain,
                },
            ],
            language_runtimes: vec![
                "rustc.exe".to_owned(),
                "node.exe".to_owned(),
                "python.exe".to_owned(),
                "java.exe".to_owned(),
            ],
        },
        shell_policy: ShellArgumentPolicy {
            controlled_shells: vec![
                "powershell.exe".to_owned(),
                "pwsh.exe".to_owned(),
                "cmd.exe".to_owned(),
                "bash".to_owned(),
                "sh".to_owned(),
            ],
            block_encoded_commands: true,
            block_download_cradles: true,
            block_credential_dumping: true,
            block_persistence: true,
        },
        containment: AiContainmentProfile {
            profile_name: AI_ASSISTANT_PROFILE_NAME.to_owned(),
            allowed_write_roots: vec![
                r"C:\dev\**".to_owned(),
                r"%USERPROFILE%\.coding_cli\**".to_owned(),
                r"%USERPROFILE%\.ide_assistant\**".to_owned(),
            ],
            denied_read_paths: vec![
                r"%USERPROFILE%\.ssh".to_owned(),
                r"%USERPROFILE%\.ssh\**".to_owned(),
                r"%USERPROFILE%\AppData\Roaming\*\Credentials\**".to_owned(),
                r"%USERPROFILE%\AppData\Local\*\Credentials\**".to_owned(),
                r"%USERPROFILE%\AppData\Roaming\*\Protect\**".to_owned(),
                r"%USERPROFILE%\AppData\Local\*\Protect\**".to_owned(),
                r"%USERPROFILE%\AppData\Local\*\User Data\*\Login Data*".to_owned(),
                r"%USERPROFILE%\AppData\Local\*\User Data\*\Cookies*".to_owned(),
                r"%USERPROFILE%\AppData\Local\*\User Data\*\Network\Cookies*".to_owned(),
                r"%USERPROFILE%\AppData\Roaming\*\Profiles\*\logins.json".to_owned(),
                r"%USERPROFILE%\AppData\Roaming\*\Profiles\*\cookies.sqlite".to_owned(),
                r"%USERPROFILE%\AppData\Roaming\*\Profiles\*\key4.db".to_owned(),
                r"%USERPROFILE%\.cloud-cli\**".to_owned(),
                r"%USERPROFILE%\.config\cloud\**".to_owned(),
                r"%USERPROFILE%\.kube\config".to_owned(),
                r"%USERPROFILE%\.git-credentials".to_owned(),
                r"**\.git-credentials".to_owned(),
                r"%USERPROFILE%\.npmrc".to_owned(),
                r"**\.npmrc".to_owned(),
                r"%USERPROFILE%\.pypirc".to_owned(),
                r"**\.pypirc".to_owned(),
            ],
            allowed_read_exceptions: Vec::new(),
            network_allowlist: vec![
                "api.ai-provider.example".to_owned(),
                "git.example.internal".to_owned(),
                "registry.example.internal".to_owned(),
                "packages.example.internal".to_owned(),
            ],
            block_cross_process_memory_write: true,
            block_persistence: true,
        },
        mcp_servers: McpServerPolicy {
            inherit_containment_profile: AI_ASSISTANT_PROFILE_NAME.to_owned(),
            allowlist: vec![
                McpServerAllowEntry {
                    id: "mcp.signed_repo_indexer".to_owned(),
                    name: "Signed repository index MCP server".to_owned(),
                    publisher: Some("Example AI Tooling Corp".to_owned()),
                    product: Some("Repo Index MCP Server".to_owned()),
                    sha256: Some(
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .to_owned(),
                    ),
                    runtime: None,
                    allowed_arg_patterns: Vec::new(),
                },
                McpServerAllowEntry {
                    id: "mcp.runtime_filesystem_server".to_owned(),
                    name: "Approved runtime filesystem MCP server".to_owned(),
                    publisher: None,
                    product: None,
                    sha256: None,
                    runtime: Some("node.exe".to_owned()),
                    allowed_arg_patterns: vec![
                        "*mcp-server-filesystem*".to_owned(),
                        "*--root*".to_owned(),
                    ],
                },
            ],
            unknown_action_enforce: RuleAction::Deny,
            unknown_action_audit: RuleAction::Audit,
        },
        project_shims: vec![
            ProjectShimRule {
                pattern: r"*\node_modules\.bin\*".to_owned(),
                require_dev_folder: true,
                created_by_package_managers: vec![
                    "npm.cmd".to_owned(),
                    "pnpm.exe".to_owned(),
                    "yarn.cmd".to_owned(),
                ],
            },
            ProjectShimRule {
                pattern: r"*\.venv\Scripts\*".to_owned(),
                require_dev_folder: true,
                created_by_package_managers: vec![
                    "pip.exe".to_owned(),
                    "uv.exe".to_owned(),
                    "python.exe".to_owned(),
                ],
            },
        ],
        draft_exceptions: vec![
            DraftException {
                id: "ex.ai.assistant_user_profile_install".to_owned(),
                title: "AI coding assistant user-profile installation".to_owned(),
                category: AI_TOOLING_EXCEPTION_CATEGORY.to_owned(),
                status: ExceptionDraftStatus::Draft,
                scope: r"%USERPROFILE%\.coding_cli\* and approved runtime entry scripts".to_owned(),
                justification: "Permits approved AI coding assistants running in user-profile paths under mandatory ai_assistant containment and enforce_default non-elevation."
                    .to_owned(),
                review_interval_days: 90,
                requires_separate_review: true,
            },
            DraftException {
                id: "ex.ai.mcp_stdio_children".to_owned(),
                title: "Allowlisted local stdio MCP server children".to_owned(),
                category: AI_TOOLING_EXCEPTION_CATEGORY.to_owned(),
                status: ExceptionDraftStatus::Draft,
                scope: "Allowlisted publisher+product, hash, or runtime+args MCP servers"
                    .to_owned(),
                justification: "Permits reviewed local MCP servers spawned by an AI assistant while inheriting the ai_assistant containment boundary."
                    .to_owned(),
                review_interval_days: 90,
                requires_separate_review: true,
            },
        ],
    }
}

/// Builds the [`TemplateRuleSet`] representation of the `ai-assistants` section
/// so interactive developer templates include it directly.
#[must_use]
pub fn ai_assistants_rule_set() -> TemplateRuleSet {
    TemplateRuleSet {
        id: "dev.ai_assistants".to_owned(),
        name: "AI coding assistants and MCP tooling".to_owned(),
        description: "Discovery (ai_tool.detected), non-elevated execution, E07 shell argument restrictions, E14 ai_assistant containment, and allowlisted stdio MCP servers."
            .to_owned(),
        rules: vec![
            TemplateRule {
                id: "ai.discover.audit".to_owned(),
                name: "Discover AI coding assistants (ai_tool.detected)".to_owned(),
                action: RuleAction::Audit,
                matcher_summary: "publisher+product or catalogue hash; weak user-profile + runtime parent fallback"
                    .to_owned(),
                containment_profile: None,
                never_elevated: true,
                children_reevaluate: true,
                shell_guard: true,
                review_interval_days: 90,
                ism_controls: vec!["ISM-1870".to_owned(), "ISM-1871".to_owned()],
            },
            TemplateRule {
                id: "ai.assistant.allow_contained".to_owned(),
                name: "Allow approved AI coding assistants under ai_assistant containment"
                    .to_owned(),
                action: RuleAction::AllowContained,
                matcher_summary: "Example AI Tooling Corp / Coding Assistant CLI (coding-cli.exe)"
                    .to_owned(),
                containment_profile: Some(AI_ASSISTANT_PROFILE_NAME.to_owned()),
                never_elevated: true,
                children_reevaluate: true,
                shell_guard: true,
                review_interval_days: 90,
                ism_controls: vec![
                    "ISM-1508".to_owned(),
                    "ISM-1870".to_owned(),
                    "ISM-1582".to_owned(),
                ],
            },
            TemplateRule {
                id: "ai.shell.e07_arg_guard".to_owned(),
                name: "Restrict AI-spawned shell arguments (E07)".to_owned(),
                action: RuleAction::Deny,
                matcher_summary: "powershell.exe, pwsh.exe, cmd.exe, bash, sh: deny encoded commands, download cradles, credential dumping, persistence"
                    .to_owned(),
                containment_profile: Some(AI_ASSISTANT_PROFILE_NAME.to_owned()),
                never_elevated: true,
                children_reevaluate: true,
                shell_guard: true,
                review_interval_days: 90,
                ism_controls: vec!["ISM-1491".to_owned(), "ISM-1582".to_owned()],
            },
            TemplateRule {
                id: "ai.mcp.allowlist_only".to_owned(),
                name: "Allowlist stdio MCP server children under ai_assistant containment"
                    .to_owned(),
                action: RuleAction::AllowContained,
                matcher_summary: "publisher+product, SHA-256 hash, or approved runtime+args; unknown MCP servers denied in enforce"
                    .to_owned(),
                containment_profile: Some(AI_ASSISTANT_PROFILE_NAME.to_owned()),
                never_elevated: true,
                children_reevaluate: true,
                shell_guard: true,
                review_interval_days: 90,
                ism_controls: vec!["ISM-1871".to_owned(), "ISM-1582".to_owned()],
            },
        ],
    }
}
