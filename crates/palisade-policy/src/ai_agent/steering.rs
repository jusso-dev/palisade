//! Explained denials ("steering") for AI agents (#102).
//!
//! When the agent policy blocks a command it returns a structured,
//! admin-authored [`SteeringResponse`]: why it was blocked, an approved
//! alternative, and what to do next. Two invariants hold:
//!
//! - **Guidance never widens policy.** A response is built only from a
//!   blocking decision and has no field that grants anything; the
//!   alternatives it offers are re-checked against the policy, and any the
//!   policy would not allow are dropped (`evaluate`).
//! - **An agent asking for approval is not approval.** An
//!   [`ApprovalRequest`] raised by an agent can only be granted by an
//!   [`Approver`] whose actor is [`Actor::Human`] and who is not the agent.
//!
//! Explanations are plain text (no Markdown), at most
//! [`MAX_EXPLANATION_CHARS`] characters, and templated only with the safe
//! variables `{command}`, `{rule_name}`, `{agent}` and `{project_root}`.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

/// Longest explanation or guidance note, in characters.
pub const MAX_EXPLANATION_CHARS: usize = 2000;

/// Most alternatives in one template.
pub const MAX_ALTERNATIVES: usize = 16;

/// Longest command echoed into an explanation, in characters.
pub const MAX_ECHOED_COMMAND_CHARS: usize = 256;

/// What the agent should do after a deny.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextStep {
    /// Ask the human; do not retry until they approve.
    AskHuman,
    /// Use one of the approved alternatives instead.
    UseAlternative,
    /// Stop the current task.
    #[default]
    Stop,
}

impl NextStep {
    /// The token used in hook responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AskHuman => "ask_human",
            Self::UseAlternative => "retry_with_alternative",
            Self::Stop => "stop",
        }
    }
}

/// Why a command was blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// No rule allowed it and the default is deny.
    DefaultDeny,
    /// A rule denied it.
    RuleDeny,
    /// A rule requires human approval.
    ApprovalRequired,
    /// The agent is on the blocklist.
    AgentBlocked,
    /// Elevation was requested.
    Elevation,
    /// A credential store, key folder or browser profile was targeted.
    SensitivePath,
    /// A policy, agent or Palisade path was targeted for writing.
    ProtectedPath,
    /// A download was piped into a shell.
    PipeToShell,
    /// A security tool would be stopped or disabled.
    SecurityTampering,
    /// A network destination is not on the allowlist.
    NetworkDestination,
    /// The working folder or a target is outside the project roots.
    OutsideProject,
    /// The command is too deep below the agent root.
    DepthExceeded,
    /// The agent proposes commands too fast, or repeats a denied one.
    RateLimited,
}

impl ReasonCode {
    /// The token used in events and hook responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefaultDeny => "default_deny",
            Self::RuleDeny => "rule_deny",
            Self::ApprovalRequired => "approval_required",
            Self::AgentBlocked => "agent_blocked",
            Self::Elevation => "elevation",
            Self::SensitivePath => "sensitive_path",
            Self::ProtectedPath => "protected_path",
            Self::PipeToShell => "pipe_to_shell",
            Self::SecurityTampering => "security_tampering",
            Self::NetworkDestination => "network_destination",
            Self::OutsideProject => "outside_project",
            Self::DepthExceeded => "depth_exceeded",
            Self::RateLimited => "rate_limited",
        }
    }

    /// The built-in explanation for this reason, used when no rule or
    /// section default supplies one.
    #[must_use]
    pub const fn default_explanation(self) -> &'static str {
        match self {
            Self::DefaultDeny => {
                "Palisade blocked {command}: commands from {agent} are denied unless an agent rule allows them."
            }
            Self::RuleDeny => "Palisade blocked {command} under rule {rule_name}.",
            Self::ApprovalRequired => {
                "Palisade is holding {command}: rule {rule_name} needs a human to approve it. Approval requested; do not retry until approved."
            }
            Self::AgentBlocked => "Palisade blocks {agent} on this device.",
            Self::Elevation => "Palisade blocked {command}: agent sessions cannot elevate.",
            Self::SensitivePath => {
                "Palisade blocked {command}: agent sessions cannot read credential stores, key folders or browser profiles."
            }
            Self::ProtectedPath => {
                "Palisade blocked {command}: agent sessions cannot change security or policy files."
            }
            Self::PipeToShell => {
                "Palisade blocked {command}: piping a download into a shell is not allowed from agent sessions."
            }
            Self::SecurityTampering => {
                "Palisade blocked {command}: agent sessions cannot stop or disable security tools."
            }
            Self::NetworkDestination => {
                "Palisade blocked {command}: the network destination is not on the agent allowlist."
            }
            Self::OutsideProject => {
                "Palisade blocked {command}: agent commands must stay inside {project_root}."
            }
            Self::DepthExceeded => {
                "Palisade blocked {command}: it is nested too deeply below the agent."
            }
            Self::RateLimited => {
                "Palisade stopped {agent}: the same command was denied repeatedly. Stop and ask a human."
            }
        }
    }

    /// The default next step for this reason.
    #[must_use]
    pub const fn default_next_step(self) -> NextStep {
        match self {
            Self::ApprovalRequired => NextStep::AskHuman,
            Self::AgentBlocked | Self::RateLimited | Self::SecurityTampering => NextStep::Stop,
            Self::DefaultDeny
            | Self::RuleDeny
            | Self::Elevation
            | Self::SensitivePath
            | Self::ProtectedPath
            | Self::PipeToShell
            | Self::NetworkDestination
            | Self::OutsideProject
            | Self::DepthExceeded => NextStep::AskHuman,
        }
    }
}

/// An admin-authored explanation, attached to a rule or the section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SteeringTemplate {
    /// Plain text with `{command}`, `{rule_name}`, `{agent}` and
    /// `{project_root}` placeholders.
    pub explanation: String,
    /// Suggested commands. Offered only if the policy allows them.
    pub alternatives: Vec<String>,
    /// What the agent should do next. Defaults by reason.
    pub next_step: Option<NextStep>,
    /// An optional extra note, plain text, same placeholders.
    pub guidance_note: Option<String>,
}

/// A problem with a steering template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SteeringError {
    /// The explanation or note is longer than [`MAX_EXPLANATION_CHARS`].
    TooLong,
    /// The text has Markdown or control characters.
    NotPlainText,
    /// More than [`MAX_ALTERNATIVES`] alternatives.
    TooManyAlternatives,
    /// A placeholder other than the safe variables.
    UnknownVariable(String),
    /// `next_step` is `use_alternative` with no alternatives.
    NoAlternative,
}

impl std::fmt::Display for SteeringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => write!(
                f,
                "explanation longer than {MAX_EXPLANATION_CHARS} characters"
            ),
            Self::NotPlainText => write!(f, "explanation must be plain text, without Markdown"),
            Self::TooManyAlternatives => write!(f, "more than {MAX_ALTERNATIVES} alternatives"),
            Self::UnknownVariable(v) => write!(f, "unknown template variable `{{{v}}}`"),
            Self::NoAlternative => write!(f, "next_step use_alternative needs an alternative"),
        }
    }
}

impl std::error::Error for SteeringError {}

const SAFE_VARS: [&str; 4] = ["command", "rule_name", "agent", "project_root"];

fn check_text(text: &str) -> Result<(), SteeringError> {
    if text.chars().count() > MAX_EXPLANATION_CHARS {
        return Err(SteeringError::TooLong);
    }
    let markdown = ["```", "**", "](", "<", ">"];
    if text.chars().any(|c| c.is_control() && c != '\n')
        || markdown.iter().any(|m| text.contains(m))
        || text.lines().any(|l| l.trim_start().starts_with('#'))
    {
        return Err(SteeringError::NotPlainText);
    }
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let close = after.find('}').unwrap_or(after.len());
        let var = &after[..close];
        if !SAFE_VARS.contains(&var) {
            return Err(SteeringError::UnknownVariable(var.to_owned()));
        }
        rest = after.get(close + 1..).unwrap_or("");
    }
    Ok(())
}

impl SteeringTemplate {
    /// Checks length, plain text, placeholders and alternatives.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), SteeringError> {
        check_text(&self.explanation)?;
        if let Some(note) = &self.guidance_note {
            check_text(note)?;
        }
        if self.alternatives.len() > MAX_ALTERNATIVES {
            return Err(SteeringError::TooManyAlternatives);
        }
        if self.next_step == Some(NextStep::UseAlternative) && self.alternatives.is_empty() {
            return Err(SteeringError::NoAlternative);
        }
        Ok(())
    }
}

/// The values substituted into a template.
#[derive(Clone, Copy, Debug, Default)]
pub struct SteeringVars<'a> {
    /// The proposed command, truncated before use.
    pub command: &'a str,
    /// The rule's name.
    pub rule_name: &'a str,
    /// The agent's ID.
    pub agent: &'a str,
    /// The first project root.
    pub project_root: &'a str,
}

/// Substitutes the safe variables. The command is truncated, stripped of
/// control characters, and never re-expanded.
#[must_use]
pub fn render(template: &str, vars: &SteeringVars<'_>) -> String {
    let command: String = vars
        .command
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ECHOED_COMMAND_CHARS)
        .collect();
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        match &after[..close] {
            "command" => out.push_str(&command),
            "rule_name" => out.push_str(vars.rule_name),
            "agent" => out.push_str(vars.agent),
            "project_root" => out.push_str(vars.project_root),
            other => {
                out.push('{');
                out.push_str(other);
                out.push('}');
            }
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// The explanation returned to the agent with a blocking decision. It has
/// no field that grants anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringResponse {
    /// Why the command was blocked.
    pub reason_code: ReasonCode,
    /// The rendered explanation.
    pub explanation: String,
    /// The first approved alternative, if any.
    pub approved_alternative: Option<String>,
    /// Every approved alternative.
    pub alternatives: Vec<String>,
    /// What the agent should do next.
    pub next_step: NextStep,
    /// The rule that blocked it (`default`, `guardrail.<name>`,
    /// `blocklist`, `rate_limit` or an admin rule ID).
    pub policy_rule_id: String,
    /// An optional extra note.
    pub guidance_note: Option<String>,
}

impl SteeringResponse {
    /// Builds a response. `template` is the rule's, the section's default,
    /// or none for the built-in text; alternatives are passed already
    /// checked against the policy.
    #[must_use]
    pub fn build(
        reason: ReasonCode,
        rule_id: &str,
        template: Option<&SteeringTemplate>,
        approved_alternatives: Vec<String>,
        vars: &SteeringVars<'_>,
    ) -> Self {
        let text = template
            .map(|t| t.explanation.as_str())
            .filter(|t| !t.is_empty())
            .unwrap_or(reason.default_explanation());
        let mut next_step = template
            .and_then(|t| t.next_step)
            .unwrap_or(reason.default_next_step());
        // Never tell the agent to use an alternative there is none of.
        if next_step == NextStep::UseAlternative && approved_alternatives.is_empty() {
            next_step = reason.default_next_step();
        }
        // An approval hold always says to wait for the human.
        if reason == ReasonCode::ApprovalRequired {
            next_step = NextStep::AskHuman;
        }
        Self {
            reason_code: reason,
            explanation: render(text, vars),
            approved_alternative: approved_alternatives.first().cloned(),
            alternatives: approved_alternatives,
            next_step,
            policy_rule_id: rule_id.to_owned(),
            guidance_note: template
                .and_then(|t| t.guidance_note.as_deref())
                .map(|n| render(n, vars)),
        }
    }

    /// The line a process-level deny stub writes to stderr.
    #[must_use]
    pub fn stub_message(&self) -> String {
        format!("Palisade: blocked - {}", self.explanation)
    }
}

/// Who did something.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    /// A person.
    Human,
    /// A local AI agent.
    AiAgent,
}

impl Actor {
    /// The token used in events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AiAgent => "ai_agent",
        }
    }
}

/// Where an approval request stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// Waiting for a human.
    Pending,
    /// A human approved it.
    Approved,
    /// A human refused it.
    Refused,
}

/// Someone answering an approval request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approver {
    /// Human or agent.
    pub actor: Actor,
    /// The approver's identity (user name, or agent session ID).
    pub identity: String,
}

/// Why an approval answer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    /// The approver is an AI agent. Agents cannot approve.
    AgentCannotApprove,
    /// The approver is the session that asked.
    SelfApproval,
    /// The request was already answered.
    AlreadyDecided,
}

impl std::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AgentCannotApprove => "an AI agent cannot approve its own or another request",
            Self::SelfApproval => "the requester cannot approve its own request",
            Self::AlreadyDecided => "the request was already decided",
        })
    }
}

impl std::error::Error for ApprovalError {}

/// A request for a human to approve a held command, tagged with the actor
/// that asked. Raising one never allows anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Who asked.
    pub actor: Actor,
    /// The requester's identity (agent session ID for agents).
    pub requester: String,
    /// The agent's ID, for agent requests.
    pub agent_id: Option<String>,
    /// The held command.
    pub command: String,
    /// The rule that held it.
    pub policy_rule_id: String,
    /// Where it stands.
    pub state: ApprovalState,
    /// Who answered, if anyone.
    pub decided_by: Option<String>,
}

impl ApprovalRequest {
    /// A pending request raised by an agent session.
    #[must_use]
    pub fn from_agent(session_id: &str, agent_id: &str, command: &str, rule_id: &str) -> Self {
        Self {
            actor: Actor::AiAgent,
            requester: session_id.to_owned(),
            agent_id: Some(agent_id.to_owned()),
            command: command.to_owned(),
            policy_rule_id: rule_id.to_owned(),
            state: ApprovalState::Pending,
            decided_by: None,
        }
    }

    /// Answers the request. Only a human other than the requester may.
    ///
    /// # Errors
    ///
    /// The approver is an agent, is the requester, or the request was
    /// already answered. The request is unchanged on error.
    pub fn decide(&mut self, approver: &Approver, approve: bool) -> Result<(), ApprovalError> {
        if approver.actor != Actor::Human {
            return Err(ApprovalError::AgentCannotApprove);
        }
        if approver.identity == self.requester {
            return Err(ApprovalError::SelfApproval);
        }
        if self.state != ApprovalState::Pending {
            return Err(ApprovalError::AlreadyDecided);
        }
        self.state = if approve {
            ApprovalState::Approved
        } else {
            ApprovalState::Refused
        };
        self.decided_by = Some(approver.identity.clone());
        Ok(())
    }

    /// Whether a human approved it.
    #[must_use]
    pub fn is_approved(&self) -> bool {
        self.state == ApprovalState::Approved && self.decided_by.is_some()
    }
}

/// Counts denies of the same command in one session and says when to
/// escalate to `stop` (default: more than 5 in 60 s). Pure: the caller
/// passes the time in seconds.
#[derive(Clone, Debug, Default)]
pub struct DenyRateLimiter {
    max: u32,
    window: i64,
    seen: BTreeMap<(String, String), VecDeque<i64>>,
}

impl DenyRateLimiter {
    /// A limiter escalating after more than `max` denies in `window_secs`.
    #[must_use]
    pub fn new(max: u32, window_secs: u32) -> Self {
        Self {
            max,
            window: i64::from(window_secs),
            seen: BTreeMap::new(),
        }
    }

    /// Records a deny of `command` in `session` at `now`, and returns
    /// whether the session should now be told to stop.
    pub fn record(&mut self, session: &str, command: &str, now: i64) -> bool {
        let q = self
            .seen
            .entry((session.to_owned(), command.to_owned()))
            .or_default();
        while q.front().is_some_and(|&t| now - t >= self.window) {
            q.pop_front();
        }
        q.push_back(now);
        u32::try_from(q.len()).unwrap_or(u32::MAX) > self.max
    }

    /// Forgets a session.
    pub fn end_session(&mut self, session: &str) {
        self.seen.retain(|(s, _), _| s != session);
    }

    /// Escalates `response` to `stop` with the rate-limit reason, keeping
    /// the original rule ID in the guidance note.
    #[must_use]
    pub fn escalate(response: SteeringResponse, vars: &SteeringVars<'_>) -> SteeringResponse {
        let mut out = SteeringResponse::build(
            ReasonCode::RateLimited,
            "rate_limit",
            None,
            Vec::new(),
            vars,
        );
        out.guidance_note = Some(format!(
            "Repeatedly denied by {}: {}",
            response.policy_rule_id, response.explanation
        ));
        out
    }
}
