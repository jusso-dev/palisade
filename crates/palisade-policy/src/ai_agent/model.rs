//! The `ai_agent` policy section, as written (#102).
//!
//! The section is separate from the human policy. Its default action is
//! `deny`, a small built-in read-only allow set covers inspection commands,
//! and the [`Guardrail`]s apply to every agent session before any allow
//! rule. A guardrail can be relaxed only by an explicit rule that names it,
//! is scoped to at least one binary, and carries a justification.

use serde::{Deserialize, Serialize};

use super::steering::SteeringTemplate;

/// Most rules in one section.
pub const MAX_RULES: usize = 1024;

/// Default deepest agent descendant generation allowed.
pub const DEFAULT_MAX_DEPTH: u32 = 8;

/// Default exit code of a process-level deny stub.
pub const DEFAULT_DENY_EXIT_CODE: i32 = 126;

/// What a rule, or the default, does with a proposed command.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AgentAction {
    /// Permit it.
    Allow,
    /// Permit it, and report it.
    Audit,
    /// Permit it under a containment profile: writes limited to project
    /// roots, network limited to the allowlist, no credential-store reads.
    AllowContained,
    /// Hold it until a human approves. Agents cannot approve.
    RequireHumanApproval,
    /// Refuse it.
    #[default]
    Deny,
}

impl AgentAction {
    /// How restrictive the action is, `allow` 0 to `deny` 4. Where several
    /// rules match, the most restrictive wins.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Audit => 1,
            Self::AllowContained => 2,
            Self::RequireHumanApproval => 3,
            Self::Deny => 4,
        }
    }

    /// Whether the command is refused or held.
    #[must_use]
    pub const fn blocks(self) -> bool {
        matches!(self, Self::RequireHumanApproval | Self::Deny)
    }

    /// The token used in events and hook responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Audit => "audit",
            Self::AllowContained => "allow_contained",
            Self::RequireHumanApproval => "require_human_approval",
            Self::Deny => "deny",
        }
    }
}

/// Whether the section blocks, or only reports what it would block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    /// Report decisions without blocking (monitor-only).
    #[default]
    Audit,
    /// Block.
    Enforce,
}

/// A non-overridable default for agent sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Guardrail {
    /// No elevation from an agent session; elevation is stripped.
    NoElevation,
    /// No writes to policy, agent or Palisade paths.
    ProtectPalisadePaths,
    /// No access to credential stores, key folders or browser profiles.
    NoCredentialAccess,
    /// No piping a download into a shell or interpreter.
    NoPipeToShell,
    /// No stopping or disabling security tools or logs.
    NoSecurityToolTampering,
    /// Network destinations must be on the allowlist.
    NetworkAllowlist,
    /// Working folder and written paths must be inside project roots.
    ProjectConfinement,
}

impl Guardrail {
    /// Every guardrail.
    pub const ALL: [Self; 7] = [
        Self::NoElevation,
        Self::ProtectPalisadePaths,
        Self::NoCredentialAccess,
        Self::NoPipeToShell,
        Self::NoSecurityToolTampering,
        Self::NetworkAllowlist,
        Self::ProjectConfinement,
    ];

    /// The token used in events and as a rule ID (`guardrail.<token>`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoElevation => "no_elevation",
            Self::ProtectPalisadePaths => "protect_palisade_paths",
            Self::NoCredentialAccess => "no_credential_access",
            Self::NoPipeToShell => "no_pipe_to_shell",
            Self::NoSecurityToolTampering => "no_security_tool_tampering",
            Self::NetworkAllowlist => "network_allowlist",
            Self::ProjectConfinement => "project_confinement",
        }
    }
}

/// Which commands a rule matches. Empty lists do not constrain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CommandMatch {
    /// Binary names, without folder or extension, case-insensitive.
    pub binaries: Vec<String>,
    /// Leading subcommand word sequences, such as `status` or `run test`;
    /// any one must be the start of the non-flag arguments.
    pub subcommands: Vec<String>,
    /// Argument glob patterns; at least one argument must match one.
    pub args_any: Vec<String>,
    /// Argument glob patterns; no argument may match any.
    pub args_none: Vec<String>,
}

/// One rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentRule {
    /// Stable identifier, reported in decisions.
    pub id: String,
    /// Name shown to admins and in explanations.
    pub name: String,
    /// Agents the rule applies to. Empty is every agent.
    pub agent_ids: Vec<String>,
    /// The command.
    pub command: CommandMatch,
    /// If set, whether the working folder must (or must not) be inside a
    /// project root.
    pub cwd_in_project: Option<bool>,
    /// If set, whether every path argument must be inside a project root.
    pub targets_in_project: Option<bool>,
    /// If set, the deepest agent generation the rule applies to.
    pub max_depth: Option<u32>,
    /// If set, whether the command must (or must not) be a network tool.
    pub network_intent: Option<bool>,
    /// The action.
    pub action: AgentAction,
    /// The explanation returned to the agent when the action blocks.
    pub steering: Option<SteeringTemplate>,
    /// Guardrails this rule relaxes for what it matches. Needs a
    /// justification and at least one binary.
    pub relaxes: Vec<Guardrail>,
    /// Why the relaxation is acceptable.
    pub justification: Option<String>,
}

/// An agent blocked outright, whatever the rules allow.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlocklistEntry {
    /// Agent ID, if blocked by catalogue identity.
    pub agent_id: Option<String>,
    /// Signer certificate thumbprint, hex, if blocked by signer.
    pub signer_thumbprint: Option<String>,
    /// Why the agent is blocked.
    pub reason: String,
}

/// An expiring exception to the blocklist. Kept apart from the blocklist
/// so managed blocklist updates never drop an admin's exception, and an
/// exception never edits the managed list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlocklistException {
    /// Agent ID the exception covers.
    pub agent_id: Option<String>,
    /// Signer thumbprint the exception covers.
    pub signer_thumbprint: Option<String>,
    /// Unix time, in seconds, at which the exception lapses.
    pub expires_at: i64,
    /// Why the exception is needed.
    pub justification: String,
}

/// Repeated-deny escalation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimit {
    /// Denies of the same command in one session before escalating to `stop`.
    pub max_denies: u32,
    /// The window, in seconds.
    pub window_secs: u32,
    /// Most commands an agent session may propose per minute. 0 is no limit.
    pub max_commands_per_minute: u32,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            max_denies: 5,
            window_secs: 60,
            max_commands_per_minute: 120,
        }
    }
}

/// The `ai_agent` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentPolicySection {
    /// Block, or only report.
    pub mode: PolicyMode,
    /// Action for commands no rule matches.
    pub default_action: AgentAction,
    /// Whether the built-in read-only allow set applies.
    pub builtin_read_only: bool,
    /// Declared project roots (absolute).
    pub project_roots: Vec<String>,
    /// Declared test runner commands (such as `cargo test`), allowed with
    /// the read-only set.
    pub test_runners: Vec<String>,
    /// Rules.
    pub rules: Vec<AgentRule>,
    /// Agents blocked outright.
    pub blocklist: Vec<BlocklistEntry>,
    /// Expiring exceptions to the blocklist.
    pub blocklist_exceptions: Vec<BlocklistException>,
    /// Network domains agents may reach; a domain also allows subdomains.
    pub network_allowlist: Vec<String>,
    /// Extra sensitive path patterns, on top of the built-in ones.
    pub sensitive_paths: Vec<String>,
    /// Extra protected path patterns (no writes), on top of the built-in ones.
    pub protected_paths: Vec<String>,
    /// Explanation used when a blocking decision has none of its own.
    pub default_steering: Option<SteeringTemplate>,
    /// Repeated-deny escalation and command rate.
    pub rate_limit: RateLimit,
    /// Deepest agent generation allowed at all.
    pub max_depth: u32,
    /// Whether a process-level deny runs a stub that writes the explanation
    /// to stderr.
    pub stub_on_deny: bool,
    /// Exit code of the deny stub.
    pub deny_exit_code: i32,
}

impl Default for AgentPolicySection {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Enforce,
            default_action: AgentAction::Deny,
            builtin_read_only: true,
            project_roots: Vec::new(),
            test_runners: Vec::new(),
            rules: Vec::new(),
            blocklist: Vec::new(),
            blocklist_exceptions: Vec::new(),
            network_allowlist: Vec::new(),
            sensitive_paths: Vec::new(),
            protected_paths: Vec::new(),
            default_steering: None,
            rate_limit: RateLimit::default(),
            max_depth: DEFAULT_MAX_DEPTH,
            stub_on_deny: true,
            deny_exit_code: DEFAULT_DENY_EXIT_CODE,
        }
    }
}
