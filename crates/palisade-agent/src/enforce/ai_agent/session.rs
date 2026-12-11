//! AI-agent session attribution and history (#102).
//!
//! An agent session is rooted at a process whose identity matches a
//! catalogue entry. Every descendant (shells, interpreters, package
//! runners, tool servers and their children) is attributed to it through
//! the process lineage, with its depth below the root, so attribution
//! survives intermediate shells such as `bash -c` or `cmd /c`. A tool server
//! started inside a session stays in that session and is recorded as one
//! of its tool servers.
//!
//! A session ends when its root exits, or after an idle timeout (default
//! 30 minutes). The history records each command with its decision, rule,
//! the explanation shown, exit code and duration, and any model, token and
//! cost metadata the harness reports. That metadata is stored as-is and
//! never used for a decision.

use std::collections::BTreeMap;

use palisade_policy::ai_agent::evaluate::binary_name;
use palisade_policy::ai_agent::{
    AgentAction, AgentCatalogue, AgentDecision, AgentRule, CommandMatch, ProcessIdentity,
};
use serde::Serialize;

use super::discovery::is_tool_server;

/// Default idle timeout, in seconds.
pub const DEFAULT_IDLE_TIMEOUT_SECS: i64 = 30 * 60;

/// Most commands kept per session; older ones are dropped first.
pub const MAX_COMMANDS_PER_SESSION: usize = 10_000;

/// A process's place in an agent session: the event fields `actor`,
/// `agent_id`, `agent_session_id`, `agent_depth` and `human_user`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Attribution {
    /// Always `ai_agent`.
    pub actor: &'static str,
    /// The agent's catalogue ID.
    pub agent_id: String,
    /// The session.
    pub agent_session_id: String,
    /// Generations below the agent root (0 is the root).
    pub agent_depth: u32,
    /// The token owner.
    pub human_user: String,
}

/// Model, token and cost metadata reported by a hook-capable harness.
/// Stored as-is; never trusted for decisions.
#[derive(Clone, Debug, Default, PartialEq, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TokenUsage {
    /// The model name the harness reports.
    pub model: Option<String>,
    /// Input tokens.
    pub input_tokens: Option<u64>,
    /// Output tokens.
    pub output_tokens: Option<u64>,
    /// Estimated cost, in the harness's currency.
    pub estimated_cost: Option<f64>,
}

/// One command in a session's history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CommandRecord {
    /// The command line.
    pub command: String,
    /// The working folder.
    pub cwd: String,
    /// Depth below the agent root.
    pub depth: u32,
    /// The policy action.
    pub action: AgentAction,
    /// Whether it was blocked.
    pub blocked: bool,
    /// The deciding rule.
    pub rule_id: String,
    /// The explanation shown to the agent, if any.
    pub explanation: Option<String>,
    /// Unix time, in seconds, it was decided.
    pub at: i64,
    /// Exit code, once known.
    pub exit_code: Option<i32>,
    /// Duration in milliseconds, once known.
    pub duration_ms: Option<u64>,
}

impl CommandRecord {
    /// A record of a decision.
    #[must_use]
    pub fn from_decision(command: &str, cwd: &str, depth: u32, d: &AgentDecision, at: i64) -> Self {
        Self {
            command: command.to_owned(),
            cwd: cwd.to_owned(),
            depth,
            action: d.action,
            blocked: d.blocks,
            rule_id: d.rule_id.clone(),
            explanation: d.steering.as_ref().map(|s| s.explanation.clone()),
            at,
            exit_code: None,
            duration_ms: None,
        }
    }
}

/// An agent session.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AgentSession {
    /// Session ID.
    pub session_id: String,
    /// The agent's catalogue ID.
    pub agent_id: String,
    /// Harness token.
    pub harness: &'static str,
    /// The root process.
    pub root_pid: u32,
    /// Unix time it started.
    pub started_at: i64,
    /// Unix time it ended, once ended.
    pub ended_at: Option<i64>,
    /// Unix time of the last activity.
    pub last_activity: i64,
    /// The token owner.
    pub human_user: String,
    /// The host.
    pub host: String,
    /// Project roots in effect.
    pub project_roots: Vec<String>,
    /// Commands, oldest first.
    pub commands: Vec<CommandRecord>,
    /// Tool servers started inside the session.
    pub tool_servers: Vec<u32>,
    /// Harness-reported usage, stored as-is.
    pub usage: Vec<TokenUsage>,
    /// Commands dropped because the history was full.
    pub dropped_commands: u64,
}

impl AgentSession {
    /// Total input and output tokens reported, saturating.
    #[must_use]
    pub fn total_tokens(&self) -> u64 {
        self.usage.iter().fold(0u64, |acc, u| {
            acc.saturating_add(u.input_tokens.unwrap_or(0))
                .saturating_add(u.output_tokens.unwrap_or(0))
        })
    }

    /// Commands blocked so far.
    #[must_use]
    pub fn blocked_count(&self) -> usize {
        self.commands.iter().filter(|c| c.blocked).count()
    }
}

#[derive(Clone, Debug)]
struct Member {
    session: String,
    depth: u32,
}

/// Tracks agent sessions and attributes processes to them.
#[derive(Debug)]
pub struct SessionTracker {
    catalogue: AgentCatalogue,
    host: String,
    project_roots: Vec<String>,
    idle_timeout: i64,
    next_id: u64,
    members: BTreeMap<u32, Member>,
    sessions: BTreeMap<String, AgentSession>,
    ended: Vec<AgentSession>,
}

impl SessionTracker {
    /// A tracker for this host.
    #[must_use]
    pub fn new(catalogue: AgentCatalogue, host: &str, project_roots: Vec<String>) -> Self {
        Self {
            catalogue,
            host: host.to_owned(),
            project_roots,
            idle_timeout: DEFAULT_IDLE_TIMEOUT_SECS,
            next_id: 0,
            members: BTreeMap::new(),
            sessions: BTreeMap::new(),
            ended: Vec::new(),
        }
    }

    /// Sets the idle timeout, in seconds.
    #[must_use]
    pub fn with_idle_timeout(mut self, secs: i64) -> Self {
        self.idle_timeout = secs;
        self
    }

    /// Records a process start. A child of an attributed process joins its
    /// parent's session one generation deeper; otherwise a process matching
    /// the catalogue roots a new session. Returns the attribution, if any.
    pub fn on_process_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        identity: &ProcessIdentity,
        human_user: &str,
        now: i64,
    ) -> Option<Attribution> {
        if let Some(parent) = self.members.get(&parent_pid).cloned()
            && let Some(s) = self.sessions.get_mut(&parent.session)
        {
            s.last_activity = now;
            if self
                .catalogue
                .identify(identity)
                .is_some_and(|e| is_tool_server(e.harness_type))
            {
                s.tool_servers.push(pid);
            }
            let m = Member {
                session: parent.session,
                depth: parent.depth.saturating_add(1),
            };
            self.members.insert(pid, m.clone());
            return self.attribution(&m);
        }
        let entry = self.catalogue.identify(identity)?;
        self.next_id += 1;
        let id = format!("agent-session-{}-{}", self.host, self.next_id);
        self.sessions.insert(
            id.clone(),
            AgentSession {
                session_id: id.clone(),
                agent_id: entry.agent_id.clone(),
                harness: entry.harness_type.as_str(),
                root_pid: pid,
                started_at: now,
                ended_at: None,
                last_activity: now,
                human_user: human_user.to_owned(),
                host: self.host.clone(),
                project_roots: self.project_roots.clone(),
                commands: Vec::new(),
                tool_servers: Vec::new(),
                usage: Vec::new(),
                dropped_commands: 0,
            },
        );
        let m = Member {
            session: id,
            depth: 0,
        };
        self.members.insert(pid, m.clone());
        self.attribution(&m)
    }

    fn attribution(&self, m: &Member) -> Option<Attribution> {
        let s = self.sessions.get(&m.session)?;
        Some(Attribution {
            actor: "ai_agent",
            agent_id: s.agent_id.clone(),
            agent_session_id: s.session_id.clone(),
            agent_depth: m.depth,
            human_user: s.human_user.clone(),
        })
    }

    /// The attribution of a live process, if it is in a session.
    #[must_use]
    pub fn attribution_of(&self, pid: u32) -> Option<Attribution> {
        self.attribution(self.members.get(&pid)?)
    }

    /// Records a process exit. The root's exit ends its session.
    pub fn on_process_exit(&mut self, pid: u32, now: i64) {
        let Some(m) = self.members.remove(&pid) else {
            return;
        };
        if self
            .sessions
            .get(&m.session)
            .is_some_and(|s| s.root_pid == pid && m.depth == 0)
        {
            self.end(&m.session, now);
        }
    }

    fn end(&mut self, id: &str, now: i64) {
        if let Some(mut s) = self.sessions.remove(id) {
            s.ended_at = Some(now);
            self.members.retain(|_, m| m.session != id);
            self.ended.push(s);
        }
    }

    /// Ends sessions idle for longer than the timeout.
    pub fn expire_idle(&mut self, now: i64) {
        let idle: Vec<String> = self
            .sessions
            .values()
            .filter(|s| now - s.last_activity > self.idle_timeout)
            .map(|s| s.session_id.clone())
            .collect();
        for id in idle {
            self.end(&id, now);
        }
    }

    /// Appends a command record to a live session. Returns whether the
    /// session exists.
    pub fn record_command(&mut self, session_id: &str, record: CommandRecord) -> bool {
        let Some(s) = self.sessions.get_mut(session_id) else {
            return false;
        };
        s.last_activity = s.last_activity.max(record.at);
        if s.commands.len() >= MAX_COMMANDS_PER_SESSION {
            s.commands.remove(0);
            s.dropped_commands += 1;
        }
        s.commands.push(record);
        true
    }

    /// Sets the exit code and duration of the most recent matching command
    /// still without an outcome. Returns whether one was updated.
    pub fn record_outcome(
        &mut self,
        session_id: &str,
        command: &str,
        exit_code: i32,
        duration_ms: u64,
    ) -> bool {
        let Some(c) = self.sessions.get_mut(session_id).and_then(|s| {
            s.commands
                .iter_mut()
                .rev()
                .find(|c| c.command == command && c.exit_code.is_none())
        }) else {
            return false;
        };
        c.exit_code = Some(exit_code);
        c.duration_ms = Some(duration_ms);
        true
    }

    /// Stores harness-reported usage, as-is. Returns whether the session
    /// exists.
    pub fn record_usage(&mut self, session_id: &str, usage: TokenUsage) -> bool {
        self.sessions
            .get_mut(session_id)
            .map(|s| s.usage.push(usage))
            .is_some()
    }

    /// A live session.
    #[must_use]
    pub fn session(&self, session_id: &str) -> Option<&AgentSession> {
        self.sessions.get(session_id)
    }

    /// Live sessions.
    pub fn sessions(&self) -> impl Iterator<Item = &AgentSession> {
        self.sessions.values()
    }

    /// Takes ended sessions, for reporting.
    pub fn drain_ended(&mut self) -> Vec<AgentSession> {
        std::mem::take(&mut self.ended)
    }
}

/// A command-line rule pre-filled from a recorded command ("create rule
/// from command"): the binary and leading subcommand, scoped to the agent
/// and the project, allowing nothing until an admin picks the action.
#[must_use]
pub fn rule_from_command(session: &AgentSession, record: &CommandRecord) -> AgentRule {
    let mut words = record.command.split_whitespace();
    let binary = words.next().map(binary_name).unwrap_or_default();
    let sub = words.find(|w| !w.starts_with('-')).map(str::to_owned);
    AgentRule {
        id: format!("from_{}_{}", session.session_id, record.at),
        name: format!("{binary} from {}", session.agent_id),
        agent_ids: vec![session.agent_id.clone()],
        command: CommandMatch {
            binaries: vec![binary],
            subcommands: sub.into_iter().collect(),
            ..CommandMatch::default()
        },
        cwd_in_project: Some(true),
        action: AgentAction::Audit,
        ..AgentRule::default()
    }
}
