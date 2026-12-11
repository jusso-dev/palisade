//! The versioned AI-agent catalogue (#102).
//!
//! Each [`CatalogueEntry`] names an agent, says how to recognise its
//! process ([`IdentityMatcher`]), where its configuration lives under the
//! user profile, and what kind of harness it is. The catalogue is managed
//! content: [`AgentCatalogue::builtin`] ships vendor-neutral templates that
//! admins copy and adapt, and [`AgentCatalogue::with_custom`] adds their own
//! definitions.
//!
//! Identity is matched on signer thumbprints, the PE original file name,
//! the SHA-256 of the image, image path patterns, and, for interpreter-hosted
//! agents, the entry script path under a known host image. Any one list
//! matching identifies the agent.

use serde::{Deserialize, Serialize};

/// The catalogue format version this build understands.
pub const CATALOGUE_VERSION: u32 = 1;

/// Longest agent identifier, in bytes.
pub const MAX_AGENT_ID_LEN: usize = 64;

/// Most entries in one catalogue.
pub const MAX_ENTRIES: usize = 512;

/// What kind of harness an agent runs in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessType {
    /// A command-line tool in a terminal.
    #[default]
    Cli,
    /// An extension inside an editor or IDE.
    IdeExtension,
    /// A desktop application.
    DesktopApp,
    /// A tool server speaking the Model Context Protocol.
    McpServer,
    /// A model runtime serving inference on the local machine.
    LocalLlmRuntime,
    /// An admin-defined harness.
    Custom,
}

impl HarnessType {
    /// The token used in events and inventory.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::IdeExtension => "ide_extension",
            Self::DesktopApp => "desktop_app",
            Self::McpServer => "mcp_server",
            Self::LocalLlmRuntime => "local_llm_runtime",
            Self::Custom => "custom",
        }
    }
}

/// The facts about a process that identity matching uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Full image path.
    pub image_path: String,
    /// The PE `OriginalFileName`, if known.
    pub original_file_name: Option<String>,
    /// SHA-256 of the image, lowercase hex, if known.
    pub sha256: Option<String>,
    /// Signer certificate thumbprint, hex, if signed.
    pub signer_thumbprint: Option<String>,
    /// For interpreter hosts, the entry script path, if known.
    pub entry_script: Option<String>,
}

impl ProcessIdentity {
    /// An identity with only an image path.
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        Self {
            image_path: path.to_owned(),
            ..Self::default()
        }
    }
}

/// How to recognise an agent's process. Any non-empty list matching is a
/// match; an empty matcher never matches.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityMatcher {
    /// Signer certificate thumbprints (hex, any case).
    pub signer_thumbprints: Vec<String>,
    /// PE original file names (case-insensitive).
    pub original_file_names: Vec<String>,
    /// SHA-256 hashes of the image (hex, any case).
    pub sha256: Vec<String>,
    /// Image path patterns: `*` any run, `?` one character,
    /// case-insensitive, `\` and `/` equivalent.
    pub path_patterns: Vec<String>,
    /// Entry script path patterns, for interpreter-hosted agents.
    pub entry_scripts: Vec<String>,
    /// Host image names an entry script must run under, such as an
    /// interpreter. Empty means any host.
    pub host_images: Vec<String>,
}

impl IdentityMatcher {
    /// Whether the matcher has nothing to match on.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.signer_thumbprints.is_empty()
            && self.original_file_names.is_empty()
            && self.sha256.is_empty()
            && self.path_patterns.is_empty()
            && self.entry_scripts.is_empty()
    }

    /// Whether `id` matches.
    #[must_use]
    pub fn matches(&self, id: &ProcessIdentity) -> bool {
        let eq = |list: &[String], value: Option<&String>| {
            value.is_some_and(|v| list.iter().any(|x| x.eq_ignore_ascii_case(v)))
        };
        if eq(&self.signer_thumbprints, id.signer_thumbprint.as_ref())
            || eq(&self.original_file_names, id.original_file_name.as_ref())
            || eq(&self.sha256, id.sha256.as_ref())
        {
            return true;
        }
        if self
            .path_patterns
            .iter()
            .any(|p| glob_match(p, &id.image_path))
        {
            return true;
        }
        let Some(script) = &id.entry_script else {
            return false;
        };
        let host = base_name(&id.image_path);
        let host_ok = self.host_images.is_empty()
            || self
                .host_images
                .iter()
                .any(|h| base_name(h).eq_ignore_ascii_case(host));
        host_ok && self.entry_scripts.iter().any(|p| glob_match(p, script))
    }
}

/// One agent in the catalogue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueEntry {
    /// Stable identifier: lowercase ASCII letters, digits, `_` and `-`.
    pub agent_id: String,
    /// Name shown to admins.
    pub display_name: String,
    /// How to recognise the agent's process.
    pub identity: IdentityMatcher,
    /// Configuration folders relative to the user profile, such as
    /// `.coding_cli`. Used for discovery and as default contained-write roots.
    #[serde(default)]
    pub config_dirs: Vec<String>,
    /// The kind of harness.
    pub harness_type: HarnessType,
    /// Whether the agent exposes a pre-execution hook Palisade can use.
    #[serde(default)]
    pub hook_support: bool,
    /// The preset or policy applied by default, if any.
    #[serde(default)]
    pub default_policy_ref: Option<String>,
    /// Whether an admin defined the entry (as opposed to managed content).
    #[serde(default)]
    pub custom: bool,
}

/// A problem with a catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogueError {
    /// The catalogue's version is newer than this build understands.
    UnsupportedVersion(u32),
    /// Too many entries.
    TooManyEntries,
    /// An agent ID is empty, too long or has characters outside the set.
    InvalidAgentId(String),
    /// Two entries share an agent ID.
    DuplicateAgentId(String),
    /// An entry has no identity matcher.
    EmptyIdentity(String),
    /// A config folder is absolute or climbs out of the profile.
    InvalidConfigDir {
        /// The entry.
        agent_id: String,
        /// The folder.
        dir: String,
    },
}

impl std::fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported catalogue version {v}"),
            Self::TooManyEntries => write!(f, "more than {MAX_ENTRIES} catalogue entries"),
            Self::InvalidAgentId(id) => write!(f, "invalid agent id `{id}`"),
            Self::DuplicateAgentId(id) => write!(f, "duplicate agent id `{id}`"),
            Self::EmptyIdentity(id) => write!(f, "agent `{id}` has no identity matcher"),
            Self::InvalidConfigDir { agent_id, dir } => {
                write!(
                    f,
                    "agent `{agent_id}`: config dir `{dir}` must be profile-relative"
                )
            }
        }
    }
}

impl std::error::Error for CatalogueError {}

/// Whether `id` is a valid agent identifier.
#[must_use]
pub fn valid_agent_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_AGENT_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The agent catalogue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCatalogue {
    /// Format version.
    pub version: u32,
    /// Entries, in match order.
    pub entries: Vec<CatalogueEntry>,
}

impl AgentCatalogue {
    /// The built-in, vendor-neutral templates.
    #[must_use]
    pub fn builtin() -> Self {
        let entry = |id: &str,
                     name: &str,
                     harness: HarnessType,
                     hook: bool,
                     identity: IdentityMatcher,
                     dir: &str,
                     preset: &str| CatalogueEntry {
            agent_id: id.to_owned(),
            display_name: name.to_owned(),
            identity,
            config_dirs: vec![dir.to_owned()],
            harness_type: harness,
            hook_support: hook,
            default_policy_ref: Some(preset.to_owned()),
            custom: false,
        };
        let paths = |p: &[&str]| IdentityMatcher {
            path_patterns: p.iter().map(|s| (*s).to_owned()).collect(),
            ..IdentityMatcher::default()
        };
        Self {
            version: CATALOGUE_VERSION,
            entries: vec![
                entry(
                    "coding_cli",
                    "Coding agent CLI (template)",
                    HarnessType::Cli,
                    true,
                    IdentityMatcher {
                        entry_scripts: vec!["*/node_modules/coding-cli/*".to_owned()],
                        path_patterns: vec!["*/.coding_cli/bin/coding-cli*".to_owned()],
                        ..IdentityMatcher::default()
                    },
                    ".coding_cli",
                    "coding_agent_read_only",
                ),
                entry(
                    "ide_assistant",
                    "IDE coding assistant extension (template)",
                    HarnessType::IdeExtension,
                    false,
                    paths(&["*/extensions/ide-assistant-*/*"]),
                    ".ide_assistant",
                    "coding_agent_project_contained",
                ),
                entry(
                    "desktop_assistant",
                    "Desktop assistant app (template)",
                    HarnessType::DesktopApp,
                    false,
                    paths(&["*/desktop-assistant/desktop-assistant*"]),
                    ".desktop_assistant",
                    "coding_agent_read_only",
                ),
                entry(
                    "mcp_tool_server",
                    "MCP tool server (template)",
                    HarnessType::McpServer,
                    false,
                    IdentityMatcher {
                        entry_scripts: vec![
                            "*/mcp-server-*".to_owned(),
                            "*/mcp_server_*".to_owned(),
                        ],
                        ..IdentityMatcher::default()
                    },
                    ".mcp_tool_server",
                    "mcp_server_contained",
                ),
                entry(
                    "local_llm_runtime",
                    "Local model runtime (template)",
                    HarnessType::LocalLlmRuntime,
                    false,
                    paths(&["*/local-llm-runtime/*"]),
                    ".local_llm_runtime",
                    "local_llm_runtime",
                ),
            ],
        }
    }

    /// Checks the version, IDs, identities and config folders.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        if self.version > CATALOGUE_VERSION {
            return Err(CatalogueError::UnsupportedVersion(self.version));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(CatalogueError::TooManyEntries);
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.entries {
            if !valid_agent_id(&e.agent_id) {
                return Err(CatalogueError::InvalidAgentId(e.agent_id.clone()));
            }
            if !seen.insert(e.agent_id.as_str()) {
                return Err(CatalogueError::DuplicateAgentId(e.agent_id.clone()));
            }
            if e.identity.is_empty() {
                return Err(CatalogueError::EmptyIdentity(e.agent_id.clone()));
            }
            if let Some(dir) = e.config_dirs.iter().find(|d| !profile_relative(d)) {
                return Err(CatalogueError::InvalidConfigDir {
                    agent_id: e.agent_id.clone(),
                    dir: dir.clone(),
                });
            }
        }
        Ok(())
    }

    /// The catalogue with an admin-defined entry added (marked custom),
    /// replacing any entry with the same ID.
    ///
    /// # Errors
    ///
    /// The catalogue with the entry fails [`Self::validate`].
    pub fn with_custom(mut self, mut entry: CatalogueEntry) -> Result<Self, CatalogueError> {
        entry.custom = true;
        self.entries.retain(|e| e.agent_id != entry.agent_id);
        self.entries.push(entry);
        self.validate()?;
        Ok(self)
    }

    /// The entry with this ID.
    #[must_use]
    pub fn get(&self, agent_id: &str) -> Option<&CatalogueEntry> {
        self.entries.iter().find(|e| e.agent_id == agent_id)
    }

    /// The first entry whose identity matches the process. Custom entries
    /// are tried first, so admins can override managed content.
    #[must_use]
    pub fn identify(&self, id: &ProcessIdentity) -> Option<&CatalogueEntry> {
        self.entries
            .iter()
            .filter(|e| e.custom)
            .chain(self.entries.iter().filter(|e| !e.custom))
            .find(|e| e.identity.matches(id))
    }
}

fn profile_relative(dir: &str) -> bool {
    let d = dir.replace('\\', "/");
    !d.is_empty()
        && !d.starts_with('/')
        && !d.starts_with('~')
        && d.as_bytes().get(1) != Some(&b':')
        && !d.split('/').any(|c| c == "..")
}

/// The last path component of `path`, either separator.
#[must_use]
pub fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Case-insensitive glob match: `*` matches any run (separators too), `?`
/// one character, and `\` matches `/`. Linear backtracking, no recursion.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let norm = |s: &str| -> Vec<char> {
        s.chars()
            .map(|c| {
                if c == '\\' {
                    '/'
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect()
    };
    let (p, t) = (norm(pattern), norm(text));
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(&c) if c == '?' || c == t[ti] => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}
