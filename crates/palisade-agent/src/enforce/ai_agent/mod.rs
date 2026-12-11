//! AI-agent sessions, discovery and the pre-execution hook (#102).
//!
//! The policy and its evaluation are `palisade_policy::ai_agent`; this
//! module is the agent's side:
//!
//! - [`discovery`]: inventories installed agents from their configuration
//!   folders under each user profile and from running processes, for the
//!   `ai_agent_inventory` report.
//! - [`session`]: attributes process trees, including tool-server children,
//!   to an [`session::AgentSession`] rooted at a process matching a
//!   catalogue identity, and records each command's decision, outcome and
//!   any token or cost metadata the harness reports (stored, never trusted).
//! - [`hook`]: the pre-execution hook protocol (JSON request on stdin, JSON
//!   response) for harnesses that support it, and the process-interception
//!   fallback. The process-level check is authoritative: a hook answer
//!   never grants anything the process-level check refuses.
//!
//! Live wiring (the driver's process-creation callback, the named pipe the
//! `pal agent-hook` helper talks to, the console timeline) is follow-up work.

#![forbid(unsafe_code)]

pub mod discovery;
pub mod hook;
pub mod session;

pub use discovery::{DiscoveredAgent, DiscoverySource, discover_config_dirs, discover_processes};
pub use hook::{HookError, HookRequest, HookResponse, HookService, ProcessVerdict};
pub use session::{
    AgentSession, Attribution, CommandRecord, SessionTracker, TokenUsage, rule_from_command,
};

#[cfg(test)]
mod tests;
