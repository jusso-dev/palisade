//! The elevation rule schema (#151): governance metadata, elevation-only
//! matchers, scope filters, actions and the per-policy precedence and
//! execution-coupling settings.

use serde::{Deserialize, Serialize};

use crate::model::{Date, Timestamp};

/// The token profile an elevating rule gets when it names none.
pub const DEFAULT_TOKEN_PROFILE: &str = "reduced_admin";

/// The token profile of de-elevated and elevation-blocked launches.
pub const STANDARD_TOKEN_PROFILE: &str = "standard";

/// The execution level an application's embedded manifest asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionLevel {
    /// Runs with the caller's token.
    AsInvoker,
    /// Runs with the highest token the user can get.
    HighestAvailable,
    /// Needs an administrator token.
    RequireAdministrator,
}

/// How the launch reached the agent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchSource {
    /// An ordinary launch.
    #[default]
    Normal,
    /// The OS consent prompt (UAC) was about to appear.
    Uac,
    /// The user chose the elevate verb explicitly.
    OnDemand,
    /// A command-line elevation tool.
    Cli,
    /// The child of an already elevated process.
    ChildOfElevated,
    /// An elevated COM object activation.
    Com,
    /// A scheduled task.
    Scheduled,
}

/// The network the device is on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkLocation {
    /// Not known.
    #[default]
    Unknown,
    /// The organisation's own network.
    Corporate,
    /// A VPN into the organisation's network.
    Vpn,
    /// Any other network.
    Public,
    /// No network.
    Offline,
}

/// The device's compliance posture, as last reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePosture {
    /// Not known.
    #[default]
    Unknown,
    /// Fails at least one compliance check.
    NonCompliant,
    /// Passes every compliance check.
    Compliant,
}

/// A day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

impl Weekday {
    /// Every day, Monday first.
    pub const ALL: [Self; 7] = [
        Self::Mon,
        Self::Tue,
        Self::Wed,
        Self::Thu,
        Self::Fri,
        Self::Sat,
        Self::Sun,
    ];
}

/// A weekly window: on `days`, from minute `start` (inclusive) to minute
/// `end` (exclusive) of the day, at `utc_offset_minutes` from UTC. A window
/// with `start > end` wraps past midnight into the next day; `start == end`
/// is empty. No `days` means every day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeWindow {
    /// The days the window opens on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<Weekday>,
    /// The minute of the day it opens.
    pub start: u16,
    /// The minute of the day it closes.
    pub end: u16,
    /// The offset from UTC the minutes are in.
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

/// A rule-level or container-level scope filter. `all` of nothing is true
/// and `any` of nothing is false. Text compares case-insensitively.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeFilter {
    /// Every filter matches.
    All(Vec<ScopeFilter>),
    /// At least one filter matches.
    Any(Vec<ScopeFilter>),
    /// The filter does not match.
    Not(Box<ScopeFilter>),
    /// The user's SID or account name is one of these.
    Accounts(Vec<String>),
    /// The user is in one of these groups (SID or name, expanded by the agent).
    Groups(Vec<String>),
    /// The user is, or is not, a local administrator.
    AdminUser(bool),
    /// The computer name matches one of these `*`/`?` wildcards.
    Computers(Vec<String>),
    /// The computer is in one of these device groups.
    ComputerGroups(Vec<String>),
    /// The device has one of these tags.
    DeviceTags(Vec<String>),
    /// The device is on one of these networks.
    NetworkLocations(Vec<NetworkLocation>),
    /// The device has one of these postures.
    DevicePostures(Vec<DevicePosture>),
    /// The launch falls in this weekly window.
    TimeWindow(TimeWindow),
}

/// What a rule matches on the launched file and its launch. Every set field
/// must match; within a list, any entry may. An empty matcher matches every
/// launch (the `any_application` group).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMatcher {
    /// Full-path `*`/`?` wildcards.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// File-name `*`/`?` wildcards.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_names: Vec<String>,
    /// Verified publishers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub publishers: Vec<String>,
    /// Product names from the version resource.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub products: Vec<String>,
    /// SHA-256 file hashes, in hex.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sha256: Vec<String>,
    /// Case-insensitive regular expressions on the command line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_lines: Vec<String>,
    /// Whether the file must, or must not, need elevation (manifest or
    /// installer detection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_elevation: Option<bool>,
    /// How the launch must have reached the agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launch_sources: Vec<LaunchSource>,
    /// The elevation session ID the parent process must run under.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_elevation_ids: Vec<String>,
}

impl FileMatcher {
    /// Whether the matcher pins the file by hash or by publisher and product.
    #[must_use]
    pub fn has_strong_identity(&self) -> bool {
        !self.sha256.is_empty() || (!self.publishers.is_empty() && !self.products.is_empty())
    }
}

/// What an elevation rule does with a launch it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationAction {
    /// Always runs with the rule's token profile.
    Elevate,
    /// Elevates only when the file needs it; otherwise runs normally.
    ElevateIfRequired,
    /// Elevates only when the user chose the elevate verb.
    OnDemandElevate,
    /// Audit only: no change.
    Passive,
    /// Runs with the default (standard) token, even for administrators.
    EnforceDefault,
    /// Runs with the administrator rights removed.
    DropAdmin,
    /// Runs, but never elevated.
    BlockElevation,
    /// Elevates after a just-in-time approval.
    Request,
}

impl ElevationAction {
    /// The priority-band tiebreak rank: lower wins. In order:
    /// `block_elevation`, then `drop_admin` and `enforce_default` (equal),
    /// `elevate`, `elevate_if_required`, `on_demand_elevate`, `request`,
    /// `passive`. Equal ranks fall back to the rule ID.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::BlockElevation => 0,
            Self::DropAdmin | Self::EnforceDefault => 1,
            Self::Elevate => 2,
            Self::ElevateIfRequired => 3,
            Self::OnDemandElevate => 4,
            Self::Request => 5,
            Self::Passive => 6,
        }
    }

    /// Whether the action can produce an elevated token.
    #[must_use]
    pub const fn elevates(self) -> bool {
        matches!(
            self,
            Self::Elevate | Self::ElevateIfRequired | Self::OnDemandElevate | Self::Request
        )
    }
}

const fn default_true() -> bool {
    true
}

const fn is_true(b: &bool) -> bool {
    *b
}

/// An elevation rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevationRule {
    /// Stable identifier, unique in the policy.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Whether the rule takes part in evaluation.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// What the rule is for.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Who answers for the rule.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    /// The change ticket that approved it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// When it must next be reviewed (ISM-1582).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_by: Option<Date>,
    /// When it stops applying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// The priority band, lower wins (`priority_bands` only).
    #[serde(default)]
    pub priority: u32,
    /// What the rule matches.
    #[serde(default, rename = "match")]
    pub matcher: FileMatcher,
    /// Who, where and when the rule applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ScopeFilter>,
    /// What it does.
    pub action: ElevationAction,
    /// The token profile an elevating action uses ([`DEFAULT_TOKEN_PROFILE`]
    /// when unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_profile_id: Option<String>,
    /// The prompt the user must complete first (#156).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<String>,
    /// The child-process inheritance policy (#154).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub children: Option<String>,
    /// The process hardening profile (#154).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardening: Option<String>,
}

/// A filtered container of ordered rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleContainer {
    /// Stable identifier.
    pub id: String,
    /// Who, where and when every rule in it applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ScopeFilter>,
    /// The rules, in order.
    #[serde(default)]
    pub rules: Vec<ElevationRule>,
}

/// How one rule is chosen among the matching ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationPrecedence {
    /// Containers then rules in order; the first enabled matching rule wins.
    #[default]
    OrderedFirstMatch,
    /// The lowest `priority` wins; ties go to [`ElevationAction::rank`],
    /// then the rule ID, then policy order.
    PriorityBands,
}

/// How elevation relates to the execution decision. Either way, elevation
/// never turns an execution block into a run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCoupling {
    /// The application must be explicitly allowed to run before any
    /// elevation rule is evaluated.
    #[default]
    Coupled,
    /// Elevation rules are evaluated independently; an execution block
    /// still wins.
    OutOfBand,
}

/// An elevation policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevationPolicy {
    /// How a rule is chosen.
    #[serde(default)]
    pub precedence: ElevationPrecedence,
    /// How elevation relates to execution.
    #[serde(default)]
    pub coupling: ExecutionCoupling,
    /// The rule containers, in order.
    #[serde(default)]
    pub containers: Vec<RuleContainer>,
}
