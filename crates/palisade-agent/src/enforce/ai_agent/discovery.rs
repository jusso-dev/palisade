//! AI-agent discovery (#102).
//!
//! Inventories installed agents for the per-host `ai_agent_inventory`
//! report from two sources: the configuration folders each catalogue entry
//! names under every user profile (for example `<profile>/.coding_cli`),
//! and running processes whose identity matches an entry. File-system
//! access goes through a caller-supplied probe, so tests need no real
//! profiles.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use palisade_policy::ai_agent::{AgentCatalogue, HarnessType, ProcessIdentity};

/// How an agent was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoverySource {
    /// A configuration folder under a user profile.
    ConfigDir,
    /// A running process.
    Process,
}

impl DiscoverySource {
    /// The token used in inventory.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfigDir => "config_dir",
            Self::Process => "process",
        }
    }
}

/// One discovered agent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DiscoveredAgent {
    /// Catalogue ID.
    pub agent_id: String,
    /// Harness token.
    pub harness: &'static str,
    /// How it was found.
    pub source: DiscoverySource,
    /// The folder or image path.
    pub location: String,
    /// The profile it belongs to, for config folders.
    pub profile: Option<String>,
}

/// Every catalogue configuration folder that exists under each profile,
/// in catalogue order. `is_dir` is the file-system probe.
#[must_use]
pub fn discover_config_dirs(
    catalogue: &AgentCatalogue,
    profiles: &[PathBuf],
    is_dir: impl Fn(&Path) -> bool,
) -> Vec<DiscoveredAgent> {
    let mut out = Vec::new();
    for profile in profiles {
        for entry in &catalogue.entries {
            for dir in &entry.config_dirs {
                let path = profile.join(dir.replace('\\', "/"));
                if is_dir(&path) {
                    out.push(DiscoveredAgent {
                        agent_id: entry.agent_id.clone(),
                        harness: entry.harness_type.as_str(),
                        source: DiscoverySource::ConfigDir,
                        location: path.to_string_lossy().into_owned(),
                        profile: Some(profile.to_string_lossy().into_owned()),
                    });
                }
            }
        }
    }
    out
}

/// Every running process that matches a catalogue identity, one entry
/// per agent and image.
#[must_use]
pub fn discover_processes(
    catalogue: &AgentCatalogue,
    processes: &[ProcessIdentity],
) -> Vec<DiscoveredAgent> {
    let mut seen = BTreeSet::new();
    processes
        .iter()
        .filter_map(|p| {
            let e = catalogue.identify(p)?;
            seen.insert((e.agent_id.clone(), p.image_path.clone()))
                .then(|| DiscoveredAgent {
                    agent_id: e.agent_id.clone(),
                    harness: e.harness_type.as_str(),
                    source: DiscoverySource::Process,
                    location: p.image_path.clone(),
                    profile: None,
                })
        })
        .collect()
}

/// Whether the harness type is a tool server, whose children are tracked
/// as tool calls.
#[must_use]
pub const fn is_tool_server(h: HarnessType) -> bool {
    matches!(h, HarnessType::McpServer)
}
