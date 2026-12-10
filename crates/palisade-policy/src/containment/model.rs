//! The containment profile document model (#173).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{ContainmentProfileRef, RuleId, Timestamp};
use crate::scope::{Schedule, Scope};

/// Limits on a containment profile, enforced by [`validate()`](super::validate()).
pub mod limits {
    /// Longest profile name, in Unicode scalar values.
    pub const MAX_NAME_CHARS: usize = 128;
    /// Longest free text (description, justification, comments).
    pub const MAX_TEXT_CHARS: usize = 4096;
    /// Most exceptions in one section.
    pub const MAX_EXCEPTIONS_PER_SECTION: usize = 4096;
    /// Longest resource pattern, in UTF-8 bytes.
    pub const MAX_PATTERN_BYTES: usize = 1024;
    /// Most values in a standalone target.
    pub const MAX_TARGET_VALUES: usize = 256;
    /// Most port ranges on one network exception.
    pub const MAX_PORT_RANGES: usize = 32;
    /// Most profiles one [`ProfileSet`](crate::containment::ProfileSet) compiles.
    pub const MAX_PROFILES: usize = 4096;
}

/// A containment profile: what an *allowed* process, and the processes it
/// starts, may do once running.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainmentProfile {
    /// The stable ID.
    pub id: ContainmentProfileRef,
    /// Display name.
    #[schemars(length(min = 1, max = 128))]
    pub name: String,
    /// What the profile is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Incremented on every edit, so agents can tell edits apart.
    pub version: u64,
    /// The profile's mode. Sections may raise it, or replace it with
    /// `section_mode_override`.
    pub mode: ContainmentMode,
    /// How the profile is attached to processes.
    pub scope: Attachment,
    /// Which processes started by a contained process are contained too.
    #[serde(default)]
    pub inherit: Inherit,
    /// The boundaries, at most one per [`SectionKind`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sections: Vec<Section>,
    /// When the profile applies. Unset means always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<ProfileSchedule>,
    /// The profile stops applying at this instant, and the server emits
    /// `containment.profile.expired`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Notify the interactive user of enforced denies.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub notify: bool,
    /// Emit `containment.decision` events.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub log: bool,
    /// Who owns the profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Why the profile exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    /// A change or ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// When the profile is due for review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_by: Option<Timestamp>,
}

const fn default_true() -> bool {
    true
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_true(b: &bool) -> bool {
    *b
}

/// A containment mode. Declared from weakest to strongest, so the derived
/// ordering ranks them.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentMode {
    /// Not evaluated.
    Off,
    /// Evaluated; a deny is reported as `audit` and the operation proceeds.
    Audit,
    /// Evaluated; a deny blocks the operation.
    Enforce,
}

/// How a profile is attached to processes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "attachment", rename_all = "snake_case", deny_unknown_fields)]
pub enum Attachment {
    /// Referenced from an `allow_contained` rule (`profile_id`). It applies
    /// whenever that rule authorised the process.
    Attached,
    /// Has its own targeting.
    Standalone {
        /// Which processes the profile targets.
        target: Target,
        /// Optional targeting conditions: users and groups, devices,
        /// network location, session type and time windows, as on a rule.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conditions: Option<Box<Scope>>,
    },
}

/// The processes a standalone profile targets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// Processes of these catalogue applications.
    AppRef {
        /// Catalogue application IDs.
        apps: Vec<String>,
    },
    /// Processes these rules authorised.
    RuleRef {
        /// Rule IDs.
        rules: Vec<RuleId>,
    },
    /// Every process a rule permitted.
    AnyPermitted,
    /// Every process no rule permitted (audit-only, or restrict mode for
    /// unknown applications).
    AnyUnpermitted,
    /// The process tree rooted at a process whose image matches.
    ProcessTreeOf {
        /// Image path patterns, as in a `file` section.
        images: Vec<String>,
    },
    /// Processes whose image came from one of these origins.
    FileOrigin {
        /// The origins.
        origins: Vec<FileOrigin>,
    },
}

/// Where an executable came from.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FileOrigin {
    /// Downloaded from the internet (it carries the zone identifier
    /// stream the OS writes on download).
    Internet,
    /// A removable drive.
    Removable,
    /// A network share.
    NetworkShare,
}

/// Which processes started by a contained process are contained too.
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
pub enum Inherit {
    /// Only the targeted process.
    None,
    /// The targeted process and its direct children.
    Children,
    /// The whole tree below the targeted process.
    #[default]
    Descendants,
}

/// When a profile applies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileSchedule {
    /// The clock the windows are read on.
    #[serde(default)]
    pub zone: ScheduleZone,
    /// The weekly windows and dates. Its `timezone_basis` must be unset:
    /// `zone` says which clock applies.
    pub when: Schedule,
}

/// The clock a profile schedule is read on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleZone {
    /// The endpoint's local time zone.
    #[default]
    EndpointLocal,
    /// A fixed IANA time zone, such as `Australia/Sydney`.
    Fixed(String),
}

/// The kind of boundary a section controls.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SectionKind {
    /// Files and folders.
    File,
    /// Registry keys and values.
    Registry,
    /// Opening other processes, and their memory.
    ProcessAccess,
    /// Starting child processes.
    ChildProcess,
    /// Input and window messages to other applications' windows.
    AppInteraction,
    /// Network destinations (#176).
    NetworkApp,
    /// Devices (#178).
    Device,
    /// Reserved: accepted in the schema, never enforced.
    Clipboard,
}

impl SectionKind {
    /// Every kind, in declaration order.
    pub const ALL: [Self; 8] = [
        Self::File,
        Self::Registry,
        Self::ProcessAccess,
        Self::ChildProcess,
        Self::AppInteraction,
        Self::NetworkApp,
        Self::Device,
        Self::Clipboard,
    ];

    /// The operations a request or exception in this section may name.
    #[must_use]
    pub const fn operations(self) -> &'static [Operation] {
        use Operation as O;
        match self {
            Self::File => &[
                O::Read,
                O::Write,
                O::Create,
                O::Delete,
                O::Rename,
                O::Execute,
            ],
            Self::Registry => &[O::Read, O::Write, O::Create, O::Delete],
            Self::ProcessAccess => &[O::OpenProcess, O::ReadMemory, O::WriteMemory, O::Terminate],
            Self::ChildProcess => &[O::Launch],
            Self::AppInteraction => &[O::SendInput, O::SendMessage],
            Self::NetworkApp => &[O::Connect, O::Listen],
            Self::Device => &[O::Read, O::Write, O::Execute],
            Self::Clipboard => &[O::Read, O::Write],
        }
    }

    /// The kind of resource a request or exception in this section names.
    #[must_use]
    pub const fn resource_kind(self) -> ResourceKind {
        match self {
            Self::File | Self::ChildProcess | Self::ProcessAccess | Self::AppInteraction => {
                ResourceKind::FilePath
            }
            Self::Registry => ResourceKind::RegistryPath,
            Self::NetworkApp => ResourceKind::Network,
            Self::Device => ResourceKind::Device,
            Self::Clipboard => ResourceKind::None,
        }
    }

    /// Whether the agent enforces this section today. `clipboard` is
    /// reserved and never is.
    #[must_use]
    pub const fn is_enforced(self) -> bool {
        !matches!(self, Self::Clipboard)
    }

    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Registry => "registry",
            Self::ProcessAccess => "process_access",
            Self::ChildProcess => "child_process",
            Self::AppInteraction => "app_interaction",
            Self::NetworkApp => "network_app",
            Self::Device => "device",
            Self::Clipboard => "clipboard",
        }
    }
}

/// The kind of resource a section names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    /// A file-system path; for `child_process`, `process_access` and
    /// `app_interaction` it is the other process's image path.
    FilePath,
    /// A registry path such as `HKLM\SYSTEM\CurrentControlSet\Services`.
    RegistryPath,
    /// A network destination.
    Network,
    /// A device instance ID or class.
    Device,
    /// No resource (the reserved clipboard section).
    None,
}

/// An operation on a resource.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Read data.
    Read,
    /// Write or modify data.
    Write,
    /// Create a file, folder or key.
    Create,
    /// Delete.
    Delete,
    /// Rename or move.
    Rename,
    /// Map or run as code.
    Execute,
    /// Start a child process.
    Launch,
    /// Open a handle to another process.
    OpenProcess,
    /// Read another process's memory.
    ReadMemory,
    /// Write another process's memory.
    WriteMemory,
    /// Terminate another process.
    Terminate,
    /// Send synthesised input to another application's window.
    SendInput,
    /// Send window messages to another application's window.
    SendMessage,
    /// Open an outbound connection.
    Connect,
    /// Accept inbound connections.
    Listen,
}

impl Operation {
    /// A bit unique to the operation, for operation masks.
    #[must_use]
    pub const fn bit(self) -> u32 {
        1 << (self as u32)
    }

    /// Whether the operation changes the resource.
    #[must_use]
    pub const fn is_modifying(self) -> bool {
        matches!(
            self,
            Self::Write | Self::Create | Self::Delete | Self::Rename | Self::WriteMemory
        )
    }
}

/// What a section does when no exception matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Stance {
    /// Allow, except what an exception denies.
    AllowAllExcept,
    /// Deny, except what an exception allows.
    DenyAllExcept,
}

impl Stance {
    /// The effect when no exception matches.
    #[must_use]
    pub const fn default_effect(self) -> Effect {
        match self {
            Self::AllowAllExcept => Effect::Allow,
            Self::DenyAllExcept => Effect::Deny,
        }
    }

    /// The effect of an exception that does not set its own.
    #[must_use]
    pub const fn exception_effect(self) -> Effect {
        match self {
            Self::AllowAllExcept => Effect::Deny,
            Self::DenyAllExcept => Effect::Allow,
        }
    }
}

/// Allow or deny.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// The operation may proceed.
    Allow,
    /// The operation is denied (or reported, in audit mode).
    Deny,
}

/// One boundary of a profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Section {
    /// What the section controls.
    pub kind: SectionKind,
    /// The section's own mode. Unset means the profile's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ContainmentMode>,
    /// Use `mode` as is, rather than the stricter of it and the profile's.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub section_mode_override: bool,
    /// What happens when no exception matches.
    pub stance: Stance,
    /// Exceptions, in order: the first that matches decides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
}

/// One exception in a section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// The resources it covers.
    pub resource: ResourcePattern,
    /// The operations it covers. Empty means every operation of the
    /// section.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<Operation>,
    /// Its effect. Unset means the opposite of the section's stance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<Effect>,
    /// Only in `child_process`: a child this exception allows starts
    /// without this profile. Every use is audited.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub break_inheritance: bool,
    /// A note for administrators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// The resources an exception covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourcePattern {
    /// A file or registry path pattern. Components are compared without
    /// case. `*` matches any run of characters within one component, `?`
    /// one character, and a `**` component any number of components. A
    /// pattern may start with `%APPDIR%` (the folder of the contained
    /// process's image), `%TEMP%` or `%USERPROFILE%`, which the agent
    /// resolves per process.
    Path(String),
    /// A network destination.
    Network(NetworkPattern),
    /// A device instance ID or class pattern, with `*` and `?`.
    Device(String),
}

/// A network destination pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkPattern {
    /// The destination.
    pub to: NetworkDestination,
    /// Ports. Empty means every port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortRange>,
}

/// A network destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkDestination {
    /// A CIDR block, such as `10.0.0.0/8` or `2001:db8::/32`.
    Cidr(String),
    /// A DNS name and every name below it, such as `example.org`.
    Domain(String),
    /// A class of addresses.
    Class(NetworkClass),
}

/// A class of network addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NetworkClass {
    /// The loopback addresses.
    Loopback,
    /// Private, link-local, shared and unique-local addresses.
    Intranet,
    /// Every other unicast address.
    Internet,
}

/// An inclusive port range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    /// The first port.
    pub from: u16,
    /// The last port. Unset means `from` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<u16>,
}

impl PortRange {
    /// The last port in the range.
    #[must_use]
    pub fn last(self) -> u16 {
        self.to.unwrap_or(self.from)
    }

    /// Whether `port` is in the range.
    #[must_use]
    pub fn contains(self, port: u16) -> bool {
        (self.from..=self.last()).contains(&port)
    }
}

/// How several standalone profiles that match one process combine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CombinePrecedence {
    /// Any deny wins.
    #[default]
    DenyWins,
    /// The most specific matching exception wins; a tie goes to the deny.
    MostSpecificWins,
}

/// What happens to a process whose lineage the agent does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnknownLineageStance {
    /// Contain it with every `descendants` profile in force.
    Contain,
    /// Treat it as uncontained.
    Ignore,
}

/// Tenant-wide containment settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainmentSettings {
    /// How matching standalone profiles combine.
    #[serde(default)]
    pub precedence: CombinePrecedence,
    /// Apply the requesting process's containment to a child that a
    /// broker (WMI, the task scheduler, the service manager, an
    /// out-of-process COM server, the shell or the secondary logon
    /// service) started on its behalf.
    #[serde(default = "default_true")]
    pub follow_brokered_launches: bool,
    /// Unset means `contain` when any profile inherits to `descendants`,
    /// and `ignore` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_lineage_stance: Option<UnknownLineageStance>,
    /// Run unknown and unhandled applications in the built-in restrict
    /// profile ([`super::templates::restrict_profile`]).
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub restrict_unknown: bool,
    /// Seconds between two `containment.decision` events for one
    /// process, profile and resource.
    #[serde(default = "default_rate_limit")]
    pub event_rate_limit_secs: u32,
}

const fn default_rate_limit() -> u32 {
    60
}

impl Default for ContainmentSettings {
    fn default() -> Self {
        Self {
            precedence: CombinePrecedence::default(),
            follow_brokered_launches: true,
            unknown_lineage_stance: None,
            restrict_unknown: false,
            event_rate_limit_secs: default_rate_limit(),
        }
    }
}
