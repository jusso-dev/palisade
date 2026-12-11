//! The `child_process` and `app_interaction` sections, as written (#175).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Most entries in one section.
pub const MAX_ENTRIES: usize = 1024;

/// Most values in one list of an [`ImageMatch`] or [`CmdlineMatch`].
pub const MAX_VALUES: usize = 256;

/// Longest single pattern or value, in characters.
pub const MAX_VALUE_CHARS: usize = 1024;

/// What happens to a launch or interaction that no entry matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListMode {
    /// Allow everything except what a `deny` entry matches.
    #[default]
    AllowAllExcept,
    /// Deny everything except what an `allow` entry matches.
    DenyAllExcept,
}

/// What an entry does when it matches.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EntryAction {
    /// Permit it.
    Allow,
    /// Permit it, and report that it would have been blocked.
    Audit,
    /// Fail it: process creation fails, or the handle rights are removed.
    #[default]
    Deny,
    /// Fail the launch and terminate the process that asked for it. Opt-in,
    /// for high-confidence chains only, and logged prominently. Not valid
    /// in `app_interaction`.
    DenyAndKillParent,
}

impl EntryAction {
    /// How restrictive the action is: `allow` 0 to `deny_and_kill_parent` 3.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Audit => 1,
            Self::Deny => 2,
            Self::DenyAndKillParent => 3,
        }
    }

    /// The token used in events and traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Audit => "audit",
            Self::Deny => "deny",
            Self::DenyAndKillParent => "deny_and_kill_parent",
        }
    }
}

/// Which ancestors of the launch an entry looks at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Depth {
    /// Only the process that asked for the launch (its creator, which
    /// parent-process spoofing cannot change).
    #[default]
    Immediate,
    /// That process or any of its ancestors, up to 16 generations.
    AnyDescendant,
}

impl Depth {
    /// The token used in events and traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::AnyDescendant => "any_descendant",
        }
    }
}

/// An operation one process performs on another (`app_interaction`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum InteractionOp {
    /// Start the target application.
    Spawn,
    /// Open the target with `PROCESS_TERMINATE`.
    Terminate,
    /// Open the target with `PROCESS_VM_READ`.
    VmRead,
    /// Open the target with `PROCESS_VM_WRITE`.
    VmWrite,
    /// Open the target with `PROCESS_VM_OPERATION`.
    VmOperation,
    /// Open the target with `PROCESS_CREATE_THREAD`.
    CreateThread,
    /// Synthesise input into the target's windows (`SendInput`), where
    /// detectable.
    SendInput,
    /// Post or send window messages to the target across processes
    /// (`PostMessage`), where detectable.
    PostMessage,
}

impl InteractionOp {
    /// Every operation.
    pub const ALL: [Self; 8] = [
        Self::Spawn,
        Self::Terminate,
        Self::VmRead,
        Self::VmWrite,
        Self::VmOperation,
        Self::CreateThread,
        Self::SendInput,
        Self::PostMessage,
    ];

    /// The process access right this operation stands for, if it is an
    /// open-process operation.
    #[must_use]
    pub const fn access_right(self) -> Option<u32> {
        match self {
            Self::Terminate => Some(access::PROCESS_TERMINATE),
            Self::CreateThread => Some(access::PROCESS_CREATE_THREAD),
            Self::VmOperation => Some(access::PROCESS_VM_OPERATION),
            Self::VmRead => Some(access::PROCESS_VM_READ),
            Self::VmWrite => Some(access::PROCESS_VM_WRITE),
            Self::Spawn | Self::SendInput | Self::PostMessage => None,
        }
    }

    /// The open-process operations an access mask asks for.
    #[must_use]
    pub fn from_access_mask(mask: u32) -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|op| op.access_right().is_some_and(|r| mask & r != 0))
            .collect()
    }

    /// The token used in events and traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spawn => "spawn",
            Self::Terminate => "terminate",
            Self::VmRead => "vm_read",
            Self::VmWrite => "vm_write",
            Self::VmOperation => "vm_operation",
            Self::CreateThread => "create_thread",
            Self::SendInput => "send_input",
            Self::PostMessage => "post_message",
        }
    }
}

/// Windows process access rights that `app_interaction` controls.
pub mod access {
    /// `PROCESS_TERMINATE`.
    pub const PROCESS_TERMINATE: u32 = 0x0001;
    /// `PROCESS_CREATE_THREAD`.
    pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
    /// `PROCESS_VM_OPERATION`.
    pub const PROCESS_VM_OPERATION: u32 = 0x0008;
    /// `PROCESS_VM_READ`.
    pub const PROCESS_VM_READ: u32 = 0x0010;
    /// `PROCESS_VM_WRITE`.
    pub const PROCESS_VM_WRITE: u32 = 0x0020;
}

/// Identifies a process image (the E02 file and application match). Every
/// list that is set must match (one value of it is enough); an empty match
/// is invalid. Names and paths are case-insensitive wildcards (`*`, `?`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ImageMatch {
    /// Image file names, such as `cmd.exe`. `*` matches any image.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Full image paths, such as `C:\Windows\System32\*.exe`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Original file names from the version resource, which survive a
    /// rename.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub original_filenames: Vec<String>,
    /// SHA-256 digests of the image, hex.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sha256: Vec<String>,
    /// The signing publisher (wildcard). Only a trusted signature counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product name from the version resource (wildcard). Only with
    /// `publisher`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Whether the image is in a location a standard user can write to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_writable: Option<bool>,
}

impl ImageMatch {
    /// A match on image file names.
    #[must_use]
    pub fn names<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            names: names.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Whether no criterion is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
            && self.paths.is_empty()
            && self.original_filenames.is_empty()
            && self.sha256.is_empty()
            && self.publisher.is_none()
            && self.product.is_none()
            && self.user_writable.is_none()
    }

    /// Whether this matches any image: a `*` name and nothing else.
    #[must_use]
    pub fn is_wildcard_any(&self) -> bool {
        self.names.iter().any(|n| n.trim() == "*")
            && self.paths.is_empty()
            && self.original_filenames.is_empty()
            && self.sha256.is_empty()
            && self.publisher.is_none()
            && self.user_writable.is_none()
    }
}

/// Tests the command line after normalisation (see
/// [`super::normalize::LaunchCommandLine`]). Every part that is set must
/// hold. Comparison is case-insensitive unless `case_sensitive`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CmdlineMatch {
    /// At least one of these substrings occurs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contains: Vec<String>,
    /// None of these substrings occurs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_contains: Vec<String>,
    /// At least one of these regular expressions finds a match, unanchored,
    /// in the canonical command line. A linear-time engine; no look-around
    /// or back-references.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub regex: Vec<String>,
    /// These argument patterns occur in this order, not necessarily next
    /// to each other. `/x` and `-x` are the same switch.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub args_in_order: Vec<String>,
    /// At least one of these switches is present: a name such as
    /// `urlcache`, or `name:value` with a wildcard value, such as `i:http*`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub present: Vec<String>,
    /// None of these switches is present.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub absent: Vec<String>,
    /// For `cmd /c`: none of the commands it runs is one of these images.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub runs_none_of: Vec<String>,
    /// Compare case-sensitively.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub case_sensitive: bool,
}

impl CmdlineMatch {
    /// Whether no criterion is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.contains.is_empty()
            && self.not_contains.is_empty()
            && self.regex.is_empty()
            && self.args_in_order.is_empty()
            && self.present.is_empty()
            && self.absent.is_empty()
            && self.runs_none_of.is_empty()
    }
}

/// Tests the user the launch runs as. Every part that is set must hold;
/// an unknown fact makes the entry not match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UserMatch {
    /// The user's SID is one of these.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sids: Vec<String>,
    /// The token holds one of these group SIDs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// The user is (or is not) a local administrator. `false` targets
    /// standard users (ISM-1491).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin: Option<bool>,
    /// The token is (or is not) elevated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
}

impl UserMatch {
    /// Whether no criterion is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sids.is_empty()
            && self.groups.is_empty()
            && self.admin.is_none()
            && self.elevated.is_none()
    }
}

/// One entry of a `child_process` or `app_interaction` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControlEntry {
    /// A stable ID, unique in the section, used in events.
    pub id: String,
    /// What to do on a match.
    pub action: EntryAction,
    /// The image being started (`child_process`), or the target process
    /// (`app_interaction`).
    #[serde(alias = "target_match")]
    pub child_match: ImageMatch,
    /// The process that acts (`child_process`: the parent, or the
    /// requester of a brokered launch). Absent means any process: the
    /// section already applies only inside its containment profile.
    #[serde(
        default,
        alias = "source_match",
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_match: Option<ImageMatch>,
    /// A test on the child's (or target's) command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_match: Option<CmdlineMatch>,
    /// A test on the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_match: Option<UserMatch>,
    /// Which ancestors `parent_match` looks at.
    #[serde(default)]
    pub depth: Depth,
    /// Evaluation order: lower first. Ties keep the written order.
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// `app_interaction` only: the operations covered. Empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<InteractionOp>,
    /// `child_process` only: also test the commands a `cmd /c` child runs
    /// (deny and audit entries only).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub through_shell: bool,
    /// Shipped library rules this `allow` entry is an exception to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides_library: Vec<String>,
    /// Off entries are ignored.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Shown to the user on a block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

const fn default_priority() -> u32 {
    100
}

const fn default_true() -> bool {
    true
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if signature"
)]
const fn is_true(b: &bool) -> bool {
    *b
}

impl ControlEntry {
    /// An entry with the defaults: priority 100, immediate, enabled.
    #[must_use]
    pub fn new(id: impl Into<String>, action: EntryAction, child_match: ImageMatch) -> Self {
        Self {
            id: id.into(),
            action,
            child_match,
            parent_match: None,
            cmdline_match: None,
            user_match: None,
            depth: Depth::Immediate,
            priority: default_priority(),
            operations: Vec::new(),
            through_shell: true,
            overrides_library: Vec::new(),
            enabled: true,
            message: None,
        }
    }
}

/// The state of one shipped library rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    /// Not evaluated.
    Off,
    /// Matches are reported, never blocked.
    Audit,
    /// Matches are blocked.
    Enforce,
    /// Matches are blocked and the requesting process terminated. Only for
    /// rules the library marks as eligible.
    EnforceAndKillParent,
}

/// Which shipped attack-chain rules apply, and how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LibrarySelection {
    /// Whether the library applies at all.
    pub enabled: bool,
    /// The library version the policy was written against. A newer library
    /// adds rules in their default state; an older agent library than this
    /// is reported by validation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The state of each rule not in `rules`; absent means each rule's own
    /// default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_state: Option<RuleState>,
    /// The state of individual rules, by rule ID.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, RuleState>,
}

impl Default for LibrarySelection {
    fn default() -> Self {
        Self {
            enabled: true,
            version: None,
            default_state: None,
            rules: BTreeMap::new(),
        }
    }
}

/// The `child_process` section: which processes a contained application
/// may launch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ChildProcessSection {
    /// What happens when no entry matches.
    pub default: ListMode,
    /// The entries, evaluated by priority.
    pub entries: Vec<ControlEntry>,
    /// The shipped attack-chain rules.
    pub library: LibrarySelection,
}

/// The `app_interaction` section: which applications a contained
/// application may start, open or send input to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AppInteractionSection {
    /// What happens when no entry matches.
    pub default: ListMode,
    /// The entries, evaluated by priority.
    pub entries: Vec<ControlEntry>,
}
