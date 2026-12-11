//! Starter `ai_agent` sections (#102). Every preset ships in audit
//! (monitor-only) mode: it reports what it would block until an admin
//! switches it to enforce.
//!
//! - [`coding_agent_read_only`]: git read, search and the declared tests.
//! - [`coding_agent_project_contained`]: writes and package installs inside
//!   the project roots, network limited to package registries and source
//!   hosts. The contained coding-agent bundle.
//! - [`mcp_server_contained`]: no shell children unless allowlisted.
//! - [`local_llm_runtime`]: no child processes, network localhost only.

use super::model::{AgentAction, AgentPolicySection, AgentRule, CommandMatch, PolicyMode};
use super::steering::{NextStep, SteeringTemplate};

/// Package registries and source hosts the contained bundle allows. The
/// names are neutral placeholders; admins replace them with their own.
pub const DEFAULT_SOURCE_HOSTS: &[&str] = &[
    "registry.example.internal",
    "packages.example.internal",
    "git.example.internal",
];

/// Every preset name, as used in `default_policy_ref`.
pub const PRESET_NAMES: &[&str] = &[
    "coding_agent_read_only",
    "coding_agent_project_contained",
    "mcp_server_contained",
    "local_llm_runtime",
];

fn steering(text: &str, alternatives: &[&str], next: NextStep) -> Option<SteeringTemplate> {
    Some(SteeringTemplate {
        explanation: text.to_owned(),
        alternatives: alternatives.iter().map(|s| (*s).to_owned()).collect(),
        next_step: Some(next),
        guidance_note: None,
    })
}

fn base(roots: &[String], tests: &[String]) -> AgentPolicySection {
    AgentPolicySection {
        mode: PolicyMode::Audit,
        project_roots: roots.to_vec(),
        test_runners: tests.to_vec(),
        default_steering: steering(
            "Palisade allows {agent} read-only commands in {project_root}. {command} is not one of them.",
            &["git status"],
            NextStep::AskHuman,
        ),
        ..AgentPolicySection::default()
    }
}

/// Coding agent, read-only: git read, search and tests only.
#[must_use]
pub fn coding_agent_read_only(roots: &[String], tests: &[String]) -> AgentPolicySection {
    base(roots, tests)
}

/// Coding agent, project-contained: writes and package installs inside
/// the project, network limited to package registries and source hosts.
#[must_use]
pub fn coding_agent_project_contained(roots: &[String], tests: &[String]) -> AgentPolicySection {
    let rule = |id: &str, bins: &[&str], subs: &[&str]| AgentRule {
        id: id.to_owned(),
        name: id.replace('_', " "),
        command: CommandMatch {
            binaries: bins.iter().map(|s| (*s).to_owned()).collect(),
            subcommands: subs.iter().map(|s| (*s).to_owned()).collect(),
            ..CommandMatch::default()
        },
        cwd_in_project: Some(true),
        targets_in_project: Some(true),
        action: AgentAction::AllowContained,
        ..AgentRule::default()
    };
    AgentPolicySection {
        network_allowlist: DEFAULT_SOURCE_HOSTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        rules: vec![
            rule(
                "contained_git_write",
                &["git"],
                &[
                    "add", "commit", "checkout", "switch", "branch", "stash", "restore", "fetch",
                    "pull",
                ],
            ),
            rule(
                "contained_file_edit",
                &["mkdir", "touch", "cp", "mv", "rm", "sed", "tee"],
                &[],
            ),
            rule(
                "contained_package_install",
                &["npm", "pnpm", "yarn", "pip", "cargo"],
                &["install", "i", "add", "build", "run", "test", "ci"],
            ),
            AgentRule {
                id: "push_needs_human".to_owned(),
                name: "push needs a human".to_owned(),
                command: CommandMatch {
                    binaries: vec!["git".to_owned()],
                    subcommands: vec!["push".to_owned()],
                    ..CommandMatch::default()
                },
                action: AgentAction::RequireHumanApproval,
                steering: steering(
                    "Pushing from {agent} needs a human to approve it.",
                    &[],
                    NextStep::AskHuman,
                ),
                ..AgentRule::default()
            },
        ],
        ..base(roots, tests)
    }
}

/// Tool server, contained: no shell children unless allowlisted.
#[must_use]
pub fn mcp_server_contained(roots: &[String], allowed: &[String]) -> AgentPolicySection {
    AgentPolicySection {
        builtin_read_only: false,
        max_depth: 1,
        rules: if allowed.is_empty() {
            Vec::new()
        } else {
            vec![AgentRule {
                id: "mcp_allowlisted_children".to_owned(),
                name: "allowlisted tool server children".to_owned(),
                command: CommandMatch {
                    binaries: allowed.to_vec(),
                    ..CommandMatch::default()
                },
                cwd_in_project: Some(true),
                action: AgentAction::AllowContained,
                ..AgentRule::default()
            }]
        },
        default_steering: steering(
            "Palisade does not let the tool server {agent} start {command}.",
            &[],
            NextStep::Stop,
        ),
        ..base(roots, &[])
    }
}

/// Local model runtime: no child processes; network localhost only.
#[must_use]
pub fn local_llm_runtime() -> AgentPolicySection {
    AgentPolicySection {
        builtin_read_only: false,
        max_depth: 0,
        network_allowlist: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
        default_steering: steering(
            "Palisade does not let the local model runtime start processes.",
            &[],
            NextStep::Stop,
        ),
        ..base(&[], &[])
    }
}

/// The preset with this name, built for the given roots and test runners.
#[must_use]
pub fn by_name(name: &str, roots: &[String], tests: &[String]) -> Option<AgentPolicySection> {
    match name {
        "coding_agent_read_only" => Some(coding_agent_read_only(roots, tests)),
        "coding_agent_project_contained" => Some(coding_agent_project_contained(roots, tests)),
        "mcp_server_contained" => Some(mcp_server_contained(roots, &[])),
        "local_llm_runtime" => Some(local_llm_runtime()),
        _ => None,
    }
}
