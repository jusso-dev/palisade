//! Fleet coverage and enforcement posture (#209): where application control
//! is actually in force.
//!
//! [`evaluate`] is a pure function of the host inventory (directory sync,
//! asset feeds and agent check-ins), the compiled effective policy assigned
//! to each host, the blocklist content packs, the settings and the time the
//! caller supplies. Every list in the [`CoverageReport`] is sorted, so the
//! same inputs always give the same report, byte for byte.
//!
//! # What is computed
//!
//! - **Asset class** per host ([`AssetClass`]), derived from the OS product
//!   type and raised to internet-facing by a tag, a host group, a public IP
//!   on an interface, an externally reachable listener or an attestation.
//!   Hosts that cannot be classified are listed for an administrator.
//! - **Host status**: a host with no agent, or whose agent has not checked
//!   in for [`CoverageSettings::unregulated_after_days`], is `unregulated`;
//!   one quiet for longer than [`CoverageSettings::stale_after_secs`] is
//!   `stale`.
//! - **File types** ([`FileType`]): each extension maps to the object types
//!   that govern it and the enforcement domain responsible. `.cpl` is only
//!   covered when both the control panel applet and the module load are
//!   governed; `.chm` and `.hta` are their own object types, so a policy or
//!   agent that leaves them out shows a gap.
//! - **Location classes** ([`LocationGroup`]): an active allow whose
//!   strongest guaranteed identity is a path, and whose path reaches a
//!   user-writable location (user profiles, temporary folders, removable
//!   media, network shares, alternate data streams, or a directory the
//!   writable-path scan flagged), makes that location `not_covered`, with
//!   the rule cited. So does an unknown-object level of `allow` or `detect`
//!   for the location.
//! - **Blocklists** ([`BlocklistPosture`]): the recommended block list and
//!   the vulnerable driver blocklist, from content packs referenced by the
//!   policy (version, release date, enforced, precedence over allows), or
//!   for drivers the OS-native evidence the agent reports.
//! - **Driver control**: drivers enforced, and an approved-driver inventory.
//! - **Degradation flags** ([`DegradationFlag`]).
//! - **Rule methods** ([`RuleFinding`]): allows that rely only on easily
//!   changed attributes, and publisher allows with no product name.
//! - **Control outcomes** ([`ControlResult`]) for the control catalogue
//!   evaluators (#208), with a deterministic posture score.
//!
//! # Fail closed
//!
//! The server computes coverage from the compiled policy, not from what the
//! agent says alone. Where the agent reports a weaker mode than the policy
//! gives, the weaker one counts and the mismatch is flagged. A stale host is
//! never counted as enforced, and an unregulated host covers nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use palisade_policy::analysis::identity::{Guaranteed, weakest_identity};
use palisade_policy::mode::{
    Connectivity, DeviceState, SessionKind, capped, control_level, device_mode, object_mode,
    resolve, strictness,
};
use palisade_policy::model::{
    ActionKind, ControlLevel, Criterion, Field, Level, LocationClass, Match, Mode, ObjectType,
    PolicyDocument, PolicyId, PrecedenceModel, Rule, RuleId, RuleSet, RuleSetId, RuleSetKind,
    ScriptKind,
};
use palisade_policy::unknown::resolve_level;
use serde::Serialize;

const SECS_PER_HOUR: i64 = 3_600;
const SECS_PER_DAY: i64 = 86_400;
/// Basis points in one whole: 10000 bps is 100%.
pub const BPS_WHOLE: u32 = 10_000;

/// Thresholds for status and degradation. The defaults are the issue's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageSettings {
    /// A host quiet for longer than this is stale (default 24 hours).
    pub stale_after_secs: i64,
    /// A host with no check-in for this many days is unregulated (default 7).
    pub unregulated_after_days: u32,
    /// A host more than this many revisions behind the latest is degraded
    /// (default 2).
    pub max_revisions_behind: u64,
    /// A host that has not applied a revision published this many days ago
    /// is degraded (default 7).
    pub max_policy_age_days: u32,
    /// A maintenance, learning, OTP or tamper-off window open longer than
    /// this many hours is degraded (default 24).
    pub max_window_hours: u32,
    /// A host in a non-enforcing mode for longer than this many days is
    /// degraded (default 21).
    pub max_audit_days: u32,
    /// Host groups whose members are internet-facing.
    pub internet_facing_groups: BTreeSet<String>,
    /// Directories the writable-path scan (#212) flagged as writable by
    /// non-administrators. Path allows that reach them are failures.
    pub writable_dirs: BTreeSet<String>,
}

impl Default for CoverageSettings {
    fn default() -> Self {
        Self {
            stale_after_secs: 24 * SECS_PER_HOUR,
            unregulated_after_days: 7,
            max_revisions_behind: 2,
            max_policy_age_days: 7,
            max_window_hours: 24,
            max_audit_days: 21,
            internet_facing_groups: BTreeSet::new(),
            writable_dirs: BTreeSet::new(),
        }
    }
}

/// The tag that marks a host internet-facing.
pub const INTERNET_FACING_TAG: &str = "internet-facing";

/// The OS product type a host reports or the directory records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OsProductType {
    /// A client operating system.
    Workstation,
    /// A server operating system.
    Server,
    /// A server that is a domain controller.
    DomainController,
    /// Not known.
    #[default]
    Unknown,
}

/// The asset class of a host. Assessors look at workstations first, then
/// internet-facing servers, then other servers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetClass {
    /// A workstation.
    Workstation,
    /// A server reachable from the internet.
    InternetFacingServer,
    /// Any other server.
    NonInternetFacingServer,
    /// Not classified: listed for an administrator to resolve.
    Unknown,
}

impl AssetClass {
    /// Every class, in report order.
    pub const ALL: [Self; 4] = [
        Self::Workstation,
        Self::InternetFacingServer,
        Self::NonInternetFacingServer,
        Self::Unknown,
    ];
}

/// Why a host has its asset class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetClassSource {
    /// An administrator set it.
    Override,
    /// From the OS product type alone.
    OsProductType,
    /// The [`INTERNET_FACING_TAG`] tag.
    Tag,
    /// Membership of an internet-facing host group.
    HostGroup,
    /// A public IP address on an interface.
    PublicIp,
    /// An inbound listening port reachable from outside.
    ExternalListener,
    /// A manual attestation.
    Attestation,
    /// Nothing classified it.
    Unclassified,
}

/// The kind of a window that relaxes or suspends protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    /// A maintenance window (#122): enforcement relaxed to audit.
    Maintenance,
    /// A learning window: the device learns rather than enforces.
    Learning,
    /// A one-time override code session (#120): relaxed to audit.
    Otp,
    /// Tamper protection is off.
    TamperOff,
}

/// A window open on a host, as the agent reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveWindow {
    /// What kind of window.
    pub kind: WindowKind,
    /// When it opened, in Unix seconds.
    pub since: i64,
}

/// What the agent reported at its last check-in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentReport {
    /// Last successful check-in, in Unix seconds.
    pub last_check_in: i64,
    /// Agent version.
    pub agent_version: String,
    /// Whether the kernel driver is loaded.
    pub driver_loaded: bool,
    /// The kernel driver's version, if loaded.
    pub driver_version: Option<String>,
    /// The policy the agent has loaded.
    pub loaded_policy: Option<PolicyId>,
    /// The revision of that policy the agent has applied.
    pub applied_revision: Option<u64>,
    /// The base mode the agent says it is in.
    pub reported_mode: Option<Mode>,
    /// When the device entered its current mode, in Unix seconds.
    pub mode_since: Option<i64>,
    /// Enforcement was disabled by a local override on the device.
    pub local_override: bool,
    /// Windows open on the device.
    pub windows: Vec<ActiveWindow>,
    /// Object types the agent reports it does not intercept, such as a
    /// control panel host it has not hooked.
    pub unhandled_types: BTreeSet<ObjectType>,
    /// Memory integrity (hypervisor-enforced code integrity) is on (#210).
    pub memory_integrity: Option<bool>,
    /// The OS-native vulnerable driver blocklist is enforced: its code
    /// integrity policy activation event was seen.
    pub os_driver_blocklist_active: Option<bool>,
    /// The OS-native vulnerable driver blocklist version, if known.
    pub os_driver_blocklist_version: Option<String>,
}

/// One host, merged from directory sync, asset feeds and agent check-ins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostInput {
    /// Host name, the report key.
    pub host: String,
    /// The directory organisational unit, if the directory knows the host.
    pub ou: Option<String>,
    /// The OS product type.
    pub os_product_type: OsProductType,
    /// An administrator's classification, overriding every rule.
    pub class_override: Option<AssetClass>,
    /// Host tags.
    pub tags: BTreeSet<String>,
    /// Host groups.
    pub groups: BTreeSet<String>,
    /// Interface addresses.
    pub interface_ips: Vec<IpAddr>,
    /// An inbound listening port is reachable from outside.
    pub external_listener: bool,
    /// An administrator attested the host is internet-facing.
    pub attested_internet_facing: bool,
    /// The assigned effective policy.
    pub policy: Option<PolicyId>,
    /// The agent's last report; `None` when no agent has ever checked in.
    pub agent: Option<AgentReport>,
}

/// A compiled effective policy and when its current revision was published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedPolicy {
    /// The compiled effective policy (E02/E06).
    pub document: PolicyDocument,
    /// When `document.policy.revision` was published, in Unix seconds.
    pub published_at: i64,
}

/// A blocklist kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistKind {
    /// The recommended block list (ISM-1544).
    RecommendedBlockList,
    /// The vulnerable driver blocklist (ISM-1659).
    VulnerableDriverBlocklist,
}

impl BlocklistKind {
    /// Both kinds.
    pub const ALL: [Self; 2] = [Self::RecommendedBlockList, Self::VulnerableDriverBlocklist];

    const fn object_type(self) -> ObjectType {
        match self {
            Self::RecommendedBlockList => ObjectType::Executable,
            Self::VulnerableDriverBlocklist => ObjectType::Driver,
        }
    }
}

/// A content pack: a rule set that ships a blocklist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentPack {
    /// The rule set the pack installs.
    pub rule_set: RuleSetId,
    /// Which blocklist it is.
    pub kind: BlocklistKind,
    /// The content-pack version.
    pub version: String,
    /// The release date, `YYYY-MM-DD`.
    pub released: String,
}

/// Everything [`evaluate`] reads.
#[derive(Clone, Debug, Default)]
pub struct CoverageInput {
    /// Every host known from any source.
    pub hosts: Vec<HostInput>,
    /// Compiled effective policies by ID.
    pub policies: BTreeMap<PolicyId, PublishedPolicy>,
    /// Blocklist content packs.
    pub content_packs: Vec<ContentPack>,
}

/// The status of a host's agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    /// Checked in within the stale threshold.
    Active,
    /// Quiet for longer than the stale threshold.
    Stale,
    /// No agent, or quiet for longer than the unregulated threshold.
    Unregulated,
}

/// How far application control is in force on a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostEnforcement {
    /// Every governed file type and location class is enforced.
    Enforced,
    /// The device enforces, but some file type or location is not.
    Partial,
    /// The device is in audit, learning or monitor.
    Audit,
    /// The device is disabled, or has no policy.
    Disabled,
    /// Stale: what it enforces cannot be verified.
    Unverified,
    /// No agent.
    Unregulated,
}

/// The coverage state of a file type or location on a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// Blocked unless allowed by an adequate rule.
    Enforced,
    /// Evaluated, but would-block decisions are only reported.
    Audit,
    /// Not governed.
    NotCovered,
}

/// The enforcement domain responsible for a file type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementDomain {
    /// Process creation, and content hosted by a process.
    Exe,
    /// Module loads.
    Dll,
    /// Interpreted scripts.
    Script,
    /// Installer packages.
    Msi,
    /// Kernel drivers.
    Driver,
    /// Packaged-app activation.
    PackagedApp,
}

/// A file type an assessor checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    /// `.exe`.
    Exe,
    /// `.com`.
    Com,
    /// `.dll`.
    Dll,
    /// `.ocx`.
    Ocx,
    /// `.ps1`.
    Ps1,
    /// `.bat`.
    Bat,
    /// `.cmd`.
    Cmd,
    /// `.vbs`.
    Vbs,
    /// `.js`.
    Js,
    /// `.wsf`.
    Wsf,
    /// `.msi`.
    Msi,
    /// `.msp`.
    Msp,
    /// `.mst`.
    Mst,
    /// `.chm`.
    Chm,
    /// `.hta`.
    Hta,
    /// `.cpl`.
    Cpl,
    /// `.sys`.
    Sys,
    /// `.msix`.
    Msix,
}

impl FileType {
    /// Every file type, in report order.
    pub const ALL: [Self; 18] = [
        Self::Exe,
        Self::Com,
        Self::Dll,
        Self::Ocx,
        Self::Ps1,
        Self::Bat,
        Self::Cmd,
        Self::Vbs,
        Self::Js,
        Self::Wsf,
        Self::Msi,
        Self::Msp,
        Self::Mst,
        Self::Chm,
        Self::Hta,
        Self::Cpl,
        Self::Sys,
        Self::Msix,
    ];

    /// The domain responsible for the type.
    #[must_use]
    pub const fn domain(self) -> EnforcementDomain {
        match self {
            Self::Exe | Self::Com | Self::Chm | Self::Hta => EnforcementDomain::Exe,
            Self::Dll | Self::Ocx | Self::Cpl => EnforcementDomain::Dll,
            Self::Ps1 | Self::Bat | Self::Cmd | Self::Vbs | Self::Js | Self::Wsf => {
                EnforcementDomain::Script
            }
            Self::Msi | Self::Msp | Self::Mst => EnforcementDomain::Msi,
            Self::Sys => EnforcementDomain::Driver,
            Self::Msix => EnforcementDomain::PackagedApp,
        }
    }

    /// The object types that must all be governed for the type to be
    /// covered. A control panel applet is opened through the control panel
    /// host and also loaded as a module, so `.cpl` needs both.
    #[must_use]
    pub fn object_types(self) -> Vec<ObjectType> {
        match self {
            Self::Exe | Self::Com => vec![ObjectType::Executable],
            Self::Dll | Self::Ocx => vec![ObjectType::Library],
            Self::Ps1 => vec![ObjectType::Script(ScriptKind::Powershell)],
            Self::Bat => vec![ObjectType::Script(ScriptKind::Batch)],
            Self::Cmd => vec![ObjectType::Script(ScriptKind::Cmd)],
            Self::Vbs => vec![ObjectType::Script(ScriptKind::Vbscript)],
            Self::Js => vec![ObjectType::Script(ScriptKind::Jscript)],
            Self::Wsf => vec![ObjectType::Script(ScriptKind::Wsf)],
            Self::Msi | Self::Msp | Self::Mst => vec![ObjectType::Installer],
            Self::Chm => vec![ObjectType::CompiledHtml],
            Self::Hta => vec![ObjectType::HtmlApplication],
            Self::Cpl => vec![ObjectType::ControlPanelApplet, ObjectType::Library],
            Self::Sys => vec![ObjectType::Driver],
            Self::Msix => vec![ObjectType::PackagedApp],
        }
    }
}

/// A location class an assessor checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationGroup {
    /// `%USERPROFILE%`, `%TEMP%`, `%TMP%`, `%WINDIR%\Temp`, and browser and
    /// mail download and cache folders (ISM-1870).
    UserProfileAndTemp,
    /// Every other fixed location (ISM-1871).
    OtherFixed,
    /// Removable media.
    Removable,
    /// Network shares.
    Network,
    /// Alternate data streams.
    AlternateDataStreams,
}

impl LocationGroup {
    /// Every group, in report order.
    pub const ALL: [Self; 5] = [
        Self::UserProfileAndTemp,
        Self::OtherFixed,
        Self::Removable,
        Self::Network,
        Self::AlternateDataStreams,
    ];

    const fn classes(self) -> &'static [LocationClass] {
        match self {
            Self::UserProfileAndTemp => &[LocationClass::UserProfile, LocationClass::Temp],
            Self::OtherFixed => &[LocationClass::OtherFixed, LocationClass::UserWritableOther],
            Self::Removable => &[LocationClass::Removable, LocationClass::Optical],
            Self::Network => &[LocationClass::Network],
            Self::AlternateDataStreams => &[LocationClass::Ads],
        }
    }
}

/// One file type on one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FileTypeCoverage {
    /// The file type.
    pub file_type: FileType,
    /// The domain responsible.
    pub domain: EnforcementDomain,
    /// The state.
    pub state: CoverageState,
    /// Why it is not enforced, if it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Rules that cause the gap.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleId>,
}

/// One location class on one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LocationCoverage {
    /// The location class.
    pub location: LocationGroup,
    /// The state.
    pub state: CoverageState,
    /// Why it is not enforced, if it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Path-only allows that make the location executable.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleId>,
}

/// Where blocklist evidence comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistEvidence {
    /// Deny rules from a content pack in the compiled policy.
    PolicyRules,
    /// Memory integrity on, plus the OS blocklist activation event.
    OsNative,
    /// None.
    Absent,
}

/// A blocklist on one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlocklistPosture {
    /// Which blocklist.
    pub kind: BlocklistKind,
    /// Where the evidence comes from.
    pub evidence: BlocklistEvidence,
    /// The rule set, for policy evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_set: Option<RuleSetId>,
    /// The applied version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The content-pack release date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released: Option<String>,
    /// Its denies block, rather than only report.
    pub enforced: bool,
    /// Its denies win over every allow.
    pub precedence_over_allow: bool,
}

impl BlocklistPosture {
    /// Present, enforced, and winning over allows.
    #[must_use]
    pub const fn effective(&self) -> bool {
        !matches!(self.evidence, BlocklistEvidence::Absent)
            && self.enforced
            && self.precedence_over_allow
    }
}

/// Driver control on one host (ISM-1658).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DriverControl {
    /// The driver domain's state.
    pub state: CoverageState,
    /// Active allows for drivers that name a publisher or a hash.
    pub approved_drivers: usize,
}

/// Why a host's coverage is degraded.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DegradationFlag {
    /// The agent has been quiet longer than the stale threshold.
    AgentStale {
        /// Hours since the last check-in.
        hours: u64,
    },
    /// The host is behind the latest policy revision.
    PolicyBehind {
        /// The applied revision, if known.
        applied: Option<u64>,
        /// The latest revision.
        latest: u64,
    },
    /// The agent has a different policy loaded than the server assigned.
    PolicyMismatch {
        /// The assigned policy.
        assigned: Option<PolicyId>,
        /// The loaded policy.
        loaded: Option<PolicyId>,
    },
    /// The agent reports a different mode than the policy gives.
    ModeMismatch {
        /// The mode from the compiled policy.
        computed: Mode,
        /// The mode the agent reported.
        reported: Mode,
    },
    /// Enforcement was disabled by a local override.
    LocalOverride,
    /// A window has been open too long.
    WindowTooLong {
        /// Which window.
        window: WindowKind,
        /// Hours it has been open.
        hours: u64,
    },
    /// The host has not enforced for too long.
    AuditTooLong {
        /// Days in the non-enforcing mode.
        days: u64,
    },
    /// The policy permits everything for some types or locations.
    PermitAll {
        /// Catch-all or identity-less allows.
        rules: Vec<RuleId>,
        /// Unknown objects are allowed by default.
        unknown_allowed: bool,
    },
    /// Path-only allows on user-writable paths.
    PathOnlyUserWritable {
        /// The rules.
        rules: Vec<RuleId>,
    },
}

/// Coverage of one host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HostCoverage {
    /// Host name.
    pub host: String,
    /// Directory OU.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ou: Option<String>,
    /// Asset class.
    pub asset_class: AssetClass,
    /// Why.
    pub asset_class_source: AssetClassSource,
    /// Agent status.
    pub status: HostStatus,
    /// Overall enforcement.
    pub enforcement: HostEnforcement,
    /// Last check-in, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check_in: Option<i64>,
    /// Agent version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    /// Kernel driver loaded.
    pub driver_loaded: bool,
    /// Kernel driver version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    /// Assigned policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyId>,
    /// Latest revision of the assigned policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_revision: Option<u64>,
    /// Revision the agent applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_revision: Option<u64>,
    /// The device mode used for coverage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_mode: Option<Mode>,
    /// The weakest mode per enforcement domain.
    pub domain_modes: BTreeMap<EnforcementDomain, Mode>,
    /// Per file type.
    pub file_types: Vec<FileTypeCoverage>,
    /// Per location class.
    pub locations: Vec<LocationCoverage>,
    /// Per blocklist.
    pub blocklists: Vec<BlocklistPosture>,
    /// Driver control.
    pub driver_control: DriverControl,
    /// Degradation flags, sorted.
    pub flags: Vec<DegradationFlag>,
}

/// Counts for one asset class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClassSummary {
    /// The class.
    pub asset_class: AssetClass,
    /// Hosts.
    pub total: usize,
    /// Fully enforced hosts.
    pub enforced: usize,
    /// Partially enforced hosts.
    pub partial: usize,
    /// Hosts in audit, learning or monitor.
    pub audit: usize,
    /// Disabled hosts.
    pub disabled: usize,
    /// Stale hosts.
    pub stale: usize,
    /// Unregulated hosts.
    pub unregulated: usize,
    /// `enforced / total`, in basis points.
    pub enforced_bps: u32,
}

/// An unregulated host, for the report by OU and class.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct UnregulatedHost {
    /// The OU, or empty when the directory does not know it.
    pub ou: String,
    /// The class.
    pub asset_class: AssetClass,
    /// The host.
    pub host: String,
}

/// What a rule-method finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleFindingKind {
    /// An allow that relies only on easily changed attributes: file name,
    /// package name, description or internal name (ISM-0955).
    Unsuitable,
    /// A publisher allow with no product name (ISM-1471).
    PublisherWithoutProduct,
}

/// A rule-method finding.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RuleFinding {
    /// The policy.
    pub policy: PolicyId,
    /// The rule.
    pub rule: RuleId,
    /// What is wrong.
    pub kind: RuleFindingKind,
}

/// A control the coverage feeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum ControlId {
    /// Application control on workstations.
    #[serde(rename = "ISM-0843")]
    Ism0843,
    /// Application control on internet-facing servers.
    #[serde(rename = "ISM-1490")]
    Ism1490,
    /// Application control on non-internet-facing servers.
    #[serde(rename = "ISM-1656")]
    Ism1656,
    /// User profiles and temporary folders.
    #[serde(rename = "ISM-1870")]
    Ism1870,
    /// All other locations.
    #[serde(rename = "ISM-1871")]
    Ism1871,
    /// Executables, libraries, scripts, installers, compiled HTML, HTML
    /// applications and control panel applets.
    #[serde(rename = "ISM-1657")]
    Ism1657,
    /// The recommended block list.
    #[serde(rename = "ISM-1544")]
    Ism1544,
    /// Drivers.
    #[serde(rename = "ISM-1658")]
    Ism1658,
    /// The vulnerable driver blocklist.
    #[serde(rename = "ISM-1659")]
    Ism1659,
    /// No local bypass.
    #[serde(rename = "ISM-0846")]
    Ism0846,
    /// Suitable rule methods.
    #[serde(rename = "ISM-0955")]
    Ism0955,
    /// Publisher rules include a product name.
    #[serde(rename = "ISM-1471")]
    Ism1471,
}

impl ControlId {
    /// Every control, in report order.
    pub const ALL: [Self; 12] = [
        Self::Ism0843,
        Self::Ism1490,
        Self::Ism1656,
        Self::Ism1870,
        Self::Ism1871,
        Self::Ism1657,
        Self::Ism1544,
        Self::Ism1658,
        Self::Ism1659,
        Self::Ism0846,
        Self::Ism0955,
        Self::Ism1471,
    ];
}

/// The outcome of one control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlOutcome {
    /// Met everywhere it applies.
    Effective,
    /// Not met somewhere.
    Ineffective,
    /// Nothing in scope.
    NotApplicable,
}

/// A control outcome with its evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ControlResult {
    /// The control.
    pub control: ControlId,
    /// The outcome.
    pub outcome: ControlOutcome,
    /// Hosts the control was assessed on.
    pub hosts_in_scope: usize,
    /// Why it is ineffective: one line per host or rule, sorted.
    pub evidence: Vec<String>,
    /// Rules cited.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleId>,
}

/// The fleet report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CoverageReport {
    /// When it was computed, Unix seconds.
    pub evaluated_at: i64,
    /// Per host, by host name.
    pub hosts: Vec<HostCoverage>,
    /// Per asset class.
    pub by_class: Vec<ClassSummary>,
    /// Unregulated hosts, by OU, class and name.
    pub unregulated: Vec<UnregulatedHost>,
    /// Hosts whose class is unknown.
    pub unknown_class: Vec<String>,
    /// Rule-method findings.
    pub rule_findings: Vec<RuleFinding>,
    /// Share of active allows that are file-name-only, in basis points.
    pub file_name_only_bps: u32,
    /// Control outcomes.
    pub controls: Vec<ControlResult>,
    /// Effective controls among applicable ones, in basis points.
    pub score_bps: u32,
}

/// Computes the fleet coverage report at `now` (Unix seconds).
#[must_use]
pub fn evaluate(input: &CoverageInput, settings: &CoverageSettings, now: i64) -> CoverageReport {
    let mut hosts: Vec<HostCoverage> = input
        .hosts
        .iter()
        .map(|h| evaluate_host(h, input, settings, now))
        .collect();
    hosts.sort_by(|a, b| a.host.cmp(&b.host));

    let by_class = AssetClass::ALL
        .into_iter()
        .map(|class| summarise(class, &hosts))
        .collect();
    let mut unregulated: Vec<UnregulatedHost> = hosts
        .iter()
        .filter(|h| h.status == HostStatus::Unregulated)
        .map(|h| UnregulatedHost {
            ou: h.ou.clone().unwrap_or_default(),
            asset_class: h.asset_class,
            host: h.host.clone(),
        })
        .collect();
    unregulated.sort();
    let unknown_class = hosts
        .iter()
        .filter(|h| h.asset_class == AssetClass::Unknown)
        .map(|h| h.host.clone())
        .collect();

    let (rule_findings, file_name_only_bps, permitting) = inspect_rules(input, now);
    let controls: Vec<ControlResult> = ControlId::ALL
        .into_iter()
        .map(|c| control(c, &hosts, &rule_findings, permitting))
        .collect();
    let applicable = controls
        .iter()
        .filter(|c| c.outcome != ControlOutcome::NotApplicable)
        .count();
    let effective = controls
        .iter()
        .filter(|c| c.outcome == ControlOutcome::Effective)
        .count();
    CoverageReport {
        evaluated_at: now,
        hosts,
        by_class,
        unregulated,
        unknown_class,
        rule_findings,
        file_name_only_bps,
        score_bps: bps(effective, applicable),
        controls,
    }
}

/// `part / whole` in basis points; 0 when `whole` is 0.
#[must_use]
pub fn bps(part: usize, whole: usize) -> u32 {
    if whole == 0 {
        return 0;
    }
    let part = u64::try_from(part).unwrap_or(u64::MAX);
    let whole = u64::try_from(whole).unwrap_or(u64::MAX);
    let value = part.saturating_mul(u64::from(BPS_WHOLE)) / whole;
    u32::try_from(value).unwrap_or(BPS_WHOLE)
}

fn whole_units(secs: i64, unit: i64) -> u64 {
    u64::try_from(secs.max(0) / unit).unwrap_or(0)
}

/// The asset class of a host, and why.
#[must_use]
pub fn classify(host: &HostInput, settings: &CoverageSettings) -> (AssetClass, AssetClassSource) {
    if let Some(class) = host.class_override {
        return (class, AssetClassSource::Override);
    }
    match host.os_product_type {
        OsProductType::Workstation => (AssetClass::Workstation, AssetClassSource::OsProductType),
        OsProductType::Unknown => (AssetClass::Unknown, AssetClassSource::Unclassified),
        OsProductType::Server | OsProductType::DomainController => {
            let source = if host.tags.contains(INTERNET_FACING_TAG) {
                Some(AssetClassSource::Tag)
            } else if !host.groups.is_disjoint(&settings.internet_facing_groups) {
                Some(AssetClassSource::HostGroup)
            } else if host.interface_ips.iter().copied().any(is_public) {
                Some(AssetClassSource::PublicIp)
            } else if host.external_listener {
                Some(AssetClassSource::ExternalListener)
            } else if host.attested_internet_facing {
                Some(AssetClassSource::Attestation)
            } else {
                None
            };
            match source {
                Some(s) => (AssetClass::InternetFacingServer, s),
                None => (
                    AssetClass::NonInternetFacingServer,
                    AssetClassSource::OsProductType,
                ),
            }
        }
    }
}

/// Whether an address is globally routable: not private, loopback,
/// link-local, shared (CGNAT), documentation, unique-local, multicast or
/// unspecified.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..=127).contains(&b);
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || shared)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let documentation = v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || documentation)
        }
    }
}

fn status(host: &HostInput, settings: &CoverageSettings, now: i64) -> HostStatus {
    let Some(agent) = &host.agent else {
        return HostStatus::Unregulated;
    };
    let quiet = now.saturating_sub(agent.last_check_in);
    if quiet > i64::from(settings.unregulated_after_days).saturating_mul(SECS_PER_DAY) {
        HostStatus::Unregulated
    } else if quiet > settings.stale_after_secs {
        HostStatus::Stale
    } else {
        HostStatus::Active
    }
}

/// The device state the server computes for a host: the policy's mode,
/// weakened to what the agent reports and by any relaxing window.
fn device_state(doc: &PolicyDocument, agent: &AgentReport, stale: bool) -> DeviceState {
    let mut state = DeviceState::of(&doc.policy);
    if let Some(reported) = agent.reported_mode
        && strictness(reported) < strictness(state.mode)
    {
        state.mode = reported;
    }
    if agent.local_override {
        state.mode = Mode::Disabled;
    }
    for w in &agent.windows {
        match w.kind {
            WindowKind::Maintenance | WindowKind::Otp => state.session = Some(SessionKind::Audit),
            WindowKind::Learning if state.mode != Mode::Disabled => {
                state.mode = capped(state.mode, Mode::Learning);
            }
            WindowKind::Learning | WindowKind::TamperOff => {}
        }
    }
    if stale {
        state.connectivity = Connectivity::Disconnected;
    }
    state
}

/// The effective mode of an object type, with any override session applied.
fn type_mode(doc: &PolicyDocument, state: &DeviceState, t: ObjectType) -> Mode {
    let mode = object_mode(&doc.policy, state, t);
    if state.session.is_some() {
        capped(mode, Mode::Audit)
    } else {
        mode
    }
}

fn is_active(rule: &Rule, now: i64) -> bool {
    rule.enabled
        && rule.activates_at.is_none_or(|t| t.0 <= now)
        && rule.expires_at.is_none_or(|t| t.0 > now)
}

/// The active rules of the rule sets the policy references, with their set.
fn active_rules(doc: &PolicyDocument, now: i64) -> Vec<(&RuleSet, &Rule)> {
    let referenced: BTreeSet<RuleSetId> = doc.policy.rule_sets.iter().copied().collect();
    let mut out: Vec<(&RuleSet, &Rule)> = doc
        .rule_sets
        .iter()
        .filter(|s| referenced.contains(&s.id))
        .flat_map(|s| s.rules.iter().map(move |r| (s, r)))
        .filter(|(_, r)| is_active(r, now))
        .collect();
    out.sort_by_key(|(_, r)| r.id);
    out
}

fn applies_to(rule: &Rule, t: ObjectType) -> bool {
    rule.object_types.is_empty() || rule.object_types.contains(&t)
}

/// A permitting rule that applies to every object of its types: a
/// catch-all allow, or an allow that checks no identity.
fn permits_all(rule: &Rule) -> bool {
    rule.action.kind().permits()
        && !rule.attribute
        && (rule.catch_all || weakest_identity(&rule.match_) == Guaranteed::None)
}

/// Whether every match of `tree` must satisfy a positive criterion for
/// which `pred` holds.
fn requires(tree: &Match, pred: &impl Fn(&Criterion) -> bool) -> bool {
    match tree {
        Match::Criterion(c) => c.operator.is_positive() && pred(c),
        Match::All(children) => children.iter().any(|m| requires(m, pred)),
        Match::Any(children) => !children.is_empty() && children.iter().all(|m| requires(m, pred)),
        Match::Not(_) | Match::Ref(_) => false,
    }
}

/// Positive path criteria anywhere in `tree` (under an even number of
/// `not` nodes).
fn path_criteria(tree: &Match) -> Vec<&Criterion> {
    let mut out = Vec::new();
    let mut stack = vec![(tree, true)];
    while let Some((node, positive)) = stack.pop() {
        match node {
            Match::All(c) | Match::Any(c) => stack.extend(c.iter().map(|m| (m, positive))),
            Match::Not(c) => stack.push((c, !positive)),
            Match::Ref(_) => {}
            Match::Criterion(c) => {
                if positive
                    && c.operator.is_positive()
                    && matches!(
                        c.field,
                        Field::PathFull | Field::PathDirectory | Field::PathRequested
                    )
                {
                    out.push(c);
                }
            }
        }
    }
    out
}

fn normalise(path: &str) -> String {
    path.trim().replace('/', "\\").to_ascii_lowercase()
}

const USER_PROFILE_AND_TEMP: [&str; 15] = [
    "%userprofile%",
    "%temp%",
    "%tmp%",
    "%windir%\\temp",
    "%systemroot%\\temp",
    "%localappdata%",
    "%appdata%",
    "%public%",
    "%homepath%",
    "%homedrive%%homepath%",
    "%osdrive%\\users",
    "c:\\users",
    "c:\\windows\\temp",
    "\\users\\",
    "\\temp\\",
];

/// The user-writable location groups a path value reaches, for an allow.
fn reached_groups(value: &str, match_ads: bool, writable: &[String]) -> BTreeSet<LocationGroup> {
    let p = normalise(value);
    let mut out = BTreeSet::new();
    if match_ads || p.get(2..).is_some_and(|rest| rest.contains(':')) {
        out.insert(LocationGroup::AlternateDataStreams);
    }
    // A pattern starting with a wildcard, or a bare drive root wildcard,
    // reaches every location.
    let everywhere = p.starts_with('*')
        || p.starts_with('?')
        || matches!(p.as_str(), "c:\\*" | "c:\\**" | "c:\\")
        || p.starts_with("%osdrive%\\*")
        || p.starts_with("%systemdrive%\\*");
    if everywhere {
        out.extend(LocationGroup::ALL);
        return out;
    }
    if p.starts_with("\\\\") {
        out.insert(LocationGroup::Network);
    }
    if USER_PROFILE_AND_TEMP
        .iter()
        .any(|prefix| p.starts_with(prefix) || (prefix.starts_with('\\') && p.contains(prefix)))
    {
        out.insert(LocationGroup::UserProfileAndTemp);
    }
    if writable
        .iter()
        .any(|d| p.starts_with(d.as_str()) || d.starts_with(p.trim_end_matches(['*', '\\'])))
    {
        out.insert(LocationGroup::OtherFixed);
    }
    out
}

/// Path-only allows and the location groups each makes executable.
fn path_only_allows(
    rules: &[(&RuleSet, &Rule)],
    writable: &[String],
) -> BTreeMap<LocationGroup, BTreeSet<RuleId>> {
    let mut out: BTreeMap<LocationGroup, BTreeSet<RuleId>> = BTreeMap::new();
    for (_, rule) in rules {
        if !rule.action.kind().permits() || rule.attribute {
            continue;
        }
        if weakest_identity(&rule.match_) != Guaranteed::Path {
            continue;
        }
        for c in path_criteria(&rule.match_) {
            for v in &c.values {
                for g in reached_groups(v, c.match_ads == Some(true), writable) {
                    out.entry(g).or_default().insert(rule.id);
                }
            }
        }
    }
    out
}

const fn allows_unknown(level: Level) -> bool {
    matches!(level, Level::Allow | Level::Detect)
}

struct Evaluated {
    state: CoverageState,
    reason: Option<String>,
    rules: Vec<RuleId>,
}

fn type_coverage(
    doc: &PolicyDocument,
    state: &DeviceState,
    agent: &AgentReport,
    rules: &[(&RuleSet, &Rule)],
    t: ObjectType,
) -> Evaluated {
    let gap = |reason: String, rules: Vec<RuleId>| Evaluated {
        state: CoverageState::NotCovered,
        reason: Some(reason),
        rules,
    };
    if agent.unhandled_types.contains(&t) {
        return gap(format!("the agent does not intercept `{t}`"), Vec::new());
    }
    if control_level(&doc.policy, t) == ControlLevel::Off {
        return gap(format!("control for `{t}` is off"), Vec::new());
    }
    let (level, _) = resolve_level(&doc.policy.unknown, t, &BTreeSet::new(), &BTreeSet::new());
    if allows_unknown(level) {
        return gap(
            format!("unknown `{t}` objects are allowed ({level})"),
            Vec::new(),
        );
    }
    let permit: Vec<RuleId> = rules
        .iter()
        .filter(|(_, r)| applies_to(r, t) && permits_all(r))
        .map(|(_, r)| r.id)
        .collect();
    if !permit.is_empty() {
        return gap(format!("an allow permits every `{t}` object"), permit);
    }
    let mode = type_mode(doc, state, t);
    if mode == Mode::Enforce {
        Evaluated {
            state: CoverageState::Enforced,
            reason: None,
            rules: Vec::new(),
        }
    } else {
        Evaluated {
            state: CoverageState::Audit,
            reason: Some(format!("`{t}` is in {}", snake(mode))),
            rules: Vec::new(),
        }
    }
}

/// Combines the evaluations of several object types: the weakest wins.
fn weakest_of(items: Vec<Evaluated>) -> Evaluated {
    let rank = |s: CoverageState| match s {
        CoverageState::NotCovered => 0,
        CoverageState::Audit => 1,
        CoverageState::Enforced => 2,
    };
    let mut items = items;
    items.sort_by_key(|e| rank(e.state));
    let mut iter = items.into_iter();
    let Some(mut first) = iter.next() else {
        return Evaluated {
            state: CoverageState::NotCovered,
            reason: Some("no object type".to_owned()),
            rules: Vec::new(),
        };
    };
    for other in iter.filter(|e| e.state == first.state) {
        first.rules.extend(other.rules);
    }
    first.rules.sort();
    first.rules.dedup();
    first
}

fn location_coverage(
    doc: &PolicyDocument,
    state: &DeviceState,
    path_allows: &BTreeMap<LocationGroup, BTreeSet<RuleId>>,
    group: LocationGroup,
) -> LocationCoverage {
    let gap = |reason: String, rules: Vec<RuleId>| LocationCoverage {
        location: group,
        state: CoverageState::NotCovered,
        reason: Some(reason),
        rules,
    };
    if let Some(rules) = path_allows.get(&group) {
        return gap(
            "a path-only allow makes this location executable without a hash or publisher match"
                .to_owned(),
            rules.iter().copied().collect(),
        );
    }
    for class in group.classes() {
        let locations = BTreeSet::from([*class]);
        let (level, _) = resolve_level(
            &doc.policy.unknown,
            ObjectType::Executable,
            &locations,
            &BTreeSet::new(),
        );
        if allows_unknown(level) {
            return gap(
                format!(
                    "unknown executables in `{}` are allowed ({level})",
                    class.as_str()
                ),
                Vec::new(),
            );
        }
    }
    if type_mode(doc, state, ObjectType::Executable) == Mode::Enforce {
        LocationCoverage {
            location: group,
            state: CoverageState::Enforced,
            reason: None,
            rules: Vec::new(),
        }
    } else {
        LocationCoverage {
            location: group,
            state: CoverageState::Audit,
            reason: Some("executables are not enforced".to_owned()),
            rules: Vec::new(),
        }
    }
}

fn blocklist_posture(
    doc: &PolicyDocument,
    state: &DeviceState,
    agent: &AgentReport,
    rules: &[(&RuleSet, &Rule)],
    packs: &[ContentPack],
    kind: BlocklistKind,
) -> BlocklistPosture {
    let t = kind.object_type();
    let mut candidates: Vec<(&ContentPack, &RuleSet, &Rule)> = packs
        .iter()
        .filter(|p| p.kind == kind)
        .filter_map(|p| {
            rules
                .iter()
                .find(|(s, r)| {
                    s.id == p.rule_set
                        && s.kind == RuleSetKind::Blocklist
                        && r.action.kind() == ActionKind::Deny
                        && applies_to(r, t)
                })
                .map(|(s, r)| (p, *s, *r))
        })
        .collect();
    // Prefer a mandatory set, then the newest release, then the ID.
    candidates.sort_by(|a, b| {
        b.1.mandatory
            .cmp(&a.1.mandatory)
            .then_with(|| b.0.released.cmp(&a.0.released))
            .then_with(|| a.1.id.cmp(&b.1.id))
    });
    if let Some((pack, set, rule)) = candidates.first() {
        let enforced = resolve(&doc.policy, t, Some((set, rule)), state).mode == Mode::Enforce;
        let precedence_over_allow =
            set.mandatory || doc.policy.precedence_model == PrecedenceModel::DenyWins;
        return BlocklistPosture {
            kind,
            evidence: BlocklistEvidence::PolicyRules,
            rule_set: Some(set.id),
            version: Some(pack.version.clone()),
            released: Some(pack.released.clone()),
            enforced,
            precedence_over_allow,
        };
    }
    if kind == BlocklistKind::VulnerableDriverBlocklist
        && agent.memory_integrity == Some(true)
        && agent.os_driver_blocklist_active == Some(true)
    {
        return BlocklistPosture {
            kind,
            evidence: BlocklistEvidence::OsNative,
            rule_set: None,
            version: agent.os_driver_blocklist_version.clone(),
            released: None,
            enforced: true,
            // The OS blocklist is evaluated by the OS before any allow.
            precedence_over_allow: true,
        };
    }
    absent_blocklist(kind)
}

const fn absent_blocklist(kind: BlocklistKind) -> BlocklistPosture {
    BlocklistPosture {
        kind,
        evidence: BlocklistEvidence::Absent,
        rule_set: None,
        version: None,
        released: None,
        enforced: false,
        precedence_over_allow: false,
    }
}

fn approved_drivers(rules: &[(&RuleSet, &Rule)]) -> usize {
    rules
        .iter()
        .filter(|(_, r)| {
            r.action.kind().permits()
                && r.object_types.contains(&ObjectType::Driver)
                && weakest_identity(&r.match_) >= Guaranteed::Publisher
        })
        .count()
}

fn flags(
    host: &HostInput,
    agent: &AgentReport,
    published: Option<&PublishedPolicy>,
    rules: &[(&RuleSet, &Rule)],
    path_allows: &BTreeMap<LocationGroup, BTreeSet<RuleId>>,
    settings: &CoverageSettings,
    now: i64,
) -> Vec<DegradationFlag> {
    let mut out = Vec::new();
    let computed = published.map(|p| {
        let policy = &p.document.policy;
        device_mode(policy, &DeviceState::of(policy))
    });
    let quiet = now.saturating_sub(agent.last_check_in);
    if quiet > settings.stale_after_secs {
        out.push(DegradationFlag::AgentStale {
            hours: whole_units(quiet, SECS_PER_HOUR),
        });
    }
    if agent.loaded_policy != host.policy {
        out.push(DegradationFlag::PolicyMismatch {
            assigned: host.policy,
            loaded: agent.loaded_policy,
        });
    }
    if let Some(p) = published {
        let latest = p.document.policy.revision;
        let applied = agent.applied_revision;
        let behind = latest.saturating_sub(applied.unwrap_or(0));
        let overdue = now.saturating_sub(p.published_at)
            > i64::from(settings.max_policy_age_days).saturating_mul(SECS_PER_DAY);
        if behind > 0 && (behind > settings.max_revisions_behind || overdue) {
            out.push(DegradationFlag::PolicyBehind { applied, latest });
        }
    }
    if let (Some(computed), Some(reported)) = (computed, agent.reported_mode)
        && computed != reported
    {
        out.push(DegradationFlag::ModeMismatch { computed, reported });
    }
    if agent.local_override {
        out.push(DegradationFlag::LocalOverride);
    }
    for w in &agent.windows {
        let open = now.saturating_sub(w.since);
        if open > i64::from(settings.max_window_hours).saturating_mul(SECS_PER_HOUR) {
            out.push(DegradationFlag::WindowTooLong {
                window: w.kind,
                hours: whole_units(open, SECS_PER_HOUR),
            });
        }
    }
    let effective = agent.reported_mode.or(computed);
    if let (Some(mode), Some(since)) = (effective, agent.mode_since)
        && matches!(mode, Mode::Audit | Mode::Learning | Mode::Monitor)
    {
        let days = now.saturating_sub(since);
        if days > i64::from(settings.max_audit_days).saturating_mul(SECS_PER_DAY) {
            out.push(DegradationFlag::AuditTooLong {
                days: whole_units(days, SECS_PER_DAY),
            });
        }
    }
    if let Some(p) = published {
        let permit: BTreeSet<RuleId> = rules
            .iter()
            .filter(|(_, r)| permits_all(r))
            .map(|(_, r)| r.id)
            .collect();
        let unknown_allowed = allows_unknown(p.document.policy.unknown.default);
        if !permit.is_empty() || unknown_allowed {
            out.push(DegradationFlag::PermitAll {
                rules: permit.into_iter().collect(),
                unknown_allowed,
            });
        }
    }
    let user_writable: BTreeSet<RuleId> = path_allows.values().flatten().copied().collect();
    if !user_writable.is_empty() {
        out.push(DegradationFlag::PathOnlyUserWritable {
            rules: user_writable.into_iter().collect(),
        });
    }
    out.sort();
    out
}

fn evaluate_host(
    host: &HostInput,
    input: &CoverageInput,
    settings: &CoverageSettings,
    now: i64,
) -> HostCoverage {
    let (asset_class, asset_class_source) = classify(host, settings);
    let status = status(host, settings, now);
    let published = host.policy.and_then(|id| input.policies.get(&id));
    let mut out = HostCoverage {
        host: host.host.clone(),
        ou: host.ou.clone(),
        asset_class,
        asset_class_source,
        status,
        enforcement: HostEnforcement::Unregulated,
        last_check_in: host.agent.as_ref().map(|a| a.last_check_in),
        agent_version: host.agent.as_ref().map(|a| a.agent_version.clone()),
        driver_loaded: host.agent.as_ref().is_some_and(|a| a.driver_loaded),
        driver_version: host.agent.as_ref().and_then(|a| a.driver_version.clone()),
        policy: host.policy,
        latest_revision: published.map(|p| p.document.policy.revision),
        applied_revision: host.agent.as_ref().and_then(|a| a.applied_revision),
        device_mode: None,
        domain_modes: BTreeMap::new(),
        file_types: Vec::new(),
        locations: Vec::new(),
        blocklists: BlocklistKind::ALL
            .into_iter()
            .map(absent_blocklist)
            .collect(),
        driver_control: DriverControl {
            state: CoverageState::NotCovered,
            approved_drivers: 0,
        },
        flags: Vec::new(),
    };
    let not_covered = |reason: &str| {
        let files = FileType::ALL
            .into_iter()
            .map(|f| FileTypeCoverage {
                file_type: f,
                domain: f.domain(),
                state: CoverageState::NotCovered,
                reason: Some(reason.to_owned()),
                rules: Vec::new(),
            })
            .collect();
        let locations = LocationGroup::ALL
            .into_iter()
            .map(|g| LocationCoverage {
                location: g,
                state: CoverageState::NotCovered,
                reason: Some(reason.to_owned()),
                rules: Vec::new(),
            })
            .collect();
        (files, locations)
    };
    let (Some(agent), true) = (&host.agent, status != HostStatus::Unregulated) else {
        (out.file_types, out.locations) = not_covered("no agent has checked in");
        return out;
    };
    let rules = published.map_or_else(Vec::new, |p| active_rules(&p.document, now));
    let writable: Vec<String> = settings
        .writable_dirs
        .iter()
        .map(|d| normalise(d))
        .collect();
    let path_allows = path_only_allows(&rules, &writable);
    out.flags = flags(host, agent, published, &rules, &path_allows, settings, now);
    let Some(published) = published else {
        out.enforcement = HostEnforcement::Disabled;
        (out.file_types, out.locations) = not_covered("no policy is assigned");
        return out;
    };
    let doc = &published.document;
    let state = device_state(doc, agent, status == HostStatus::Stale);
    let mode = device_mode(&doc.policy, &state);
    out.device_mode = Some(mode);
    if mode == Mode::Disabled {
        out.enforcement = HostEnforcement::Disabled;
        (out.file_types, out.locations) = not_covered("the device is disabled");
        return out;
    }

    for f in FileType::ALL {
        let types = f.object_types();
        let e = weakest_of(
            types
                .iter()
                .map(|&t| type_coverage(doc, &state, agent, &rules, t))
                .collect(),
        );
        for &t in &types {
            let m = type_mode(doc, &state, t);
            out.domain_modes
                .entry(f.domain())
                .and_modify(|cur| {
                    if strictness(m) < strictness(*cur) {
                        *cur = m;
                    }
                })
                .or_insert(m);
        }
        out.file_types.push(FileTypeCoverage {
            file_type: f,
            domain: f.domain(),
            state: e.state,
            reason: e.reason,
            rules: e.rules,
        });
    }
    out.locations = LocationGroup::ALL
        .into_iter()
        .map(|g| location_coverage(doc, &state, &path_allows, g))
        .collect();
    out.blocklists = BlocklistKind::ALL
        .into_iter()
        .map(|k| blocklist_posture(doc, &state, agent, &rules, &input.content_packs, k))
        .collect();
    out.driver_control = DriverControl {
        state: out
            .file_types
            .iter()
            .find(|f| f.file_type == FileType::Sys)
            .map_or(CoverageState::NotCovered, |f| f.state),
        approved_drivers: approved_drivers(&rules),
    };

    let all_enforced = out
        .file_types
        .iter()
        .map(|f| f.state)
        .chain(out.locations.iter().map(|l| l.state))
        .all(|s| s == CoverageState::Enforced);
    out.enforcement = if status == HostStatus::Stale {
        HostEnforcement::Unverified
    } else if type_mode(doc, &state, ObjectType::Executable) != Mode::Enforce {
        HostEnforcement::Audit
    } else if all_enforced {
        HostEnforcement::Enforced
    } else {
        HostEnforcement::Partial
    };
    out
}

fn summarise(class: AssetClass, hosts: &[HostCoverage]) -> ClassSummary {
    let in_class: Vec<&HostCoverage> = hosts.iter().filter(|h| h.asset_class == class).collect();
    let count = |e: HostEnforcement| in_class.iter().filter(|h| h.enforcement == e).count();
    let enforced = count(HostEnforcement::Enforced);
    ClassSummary {
        asset_class: class,
        total: in_class.len(),
        enforced,
        partial: count(HostEnforcement::Partial),
        audit: count(HostEnforcement::Audit),
        disabled: count(HostEnforcement::Disabled),
        stale: count(HostEnforcement::Unverified),
        unregulated: count(HostEnforcement::Unregulated),
        enforced_bps: bps(enforced, in_class.len()),
    }
}

/// Rule-method findings over every policy, the share of active allows that
/// are file-name-only (bps), and the number of active allows inspected.
fn inspect_rules(input: &CoverageInput, now: i64) -> (Vec<RuleFinding>, u32, usize) {
    let mut findings = Vec::new();
    let mut permitting = 0usize;
    let mut unsuitable = 0usize;
    for (id, p) in &input.policies {
        for (_, rule) in active_rules(&p.document, now) {
            if !rule.action.kind().permits() || rule.catch_all || rule.attribute {
                continue;
            }
            permitting += 1;
            match weakest_identity(&rule.match_) {
                Guaranteed::None | Guaranteed::Weak => {
                    unsuitable += 1;
                    findings.push(RuleFinding {
                        policy: *id,
                        rule: rule.id,
                        kind: RuleFindingKind::Unsuitable,
                    });
                }
                Guaranteed::Publisher
                    if !requires(&rule.match_, &|c| c.field == Field::MetaProductName) =>
                {
                    findings.push(RuleFinding {
                        policy: *id,
                        rule: rule.id,
                        kind: RuleFindingKind::PublisherWithoutProduct,
                    });
                }
                _ => {}
            }
        }
    }
    findings.sort();
    findings.dedup();
    (findings, bps(unsuitable, permitting), permitting)
}

fn host_line(h: &HostCoverage, what: &str) -> String {
    format!("{}: {what}", h.host)
}

fn enforcement_text(e: HostEnforcement) -> &'static str {
    match e {
        HostEnforcement::Enforced => "enforced",
        HostEnforcement::Partial => "partially enforced",
        HostEnforcement::Audit => "audit only",
        HostEnforcement::Disabled => "disabled",
        HostEnforcement::Unverified => "stale agent, unverified",
        HostEnforcement::Unregulated => "unregulated, no agent",
    }
}

/// The serialised name of a unit enum variant.
fn snake<T: Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Whether an item's state fails a per-type or per-location control. A
/// host wholly in audit already fails its asset-class control, so here
/// only a gap the policy leaves (`not_covered`), or audit on a host that
/// otherwise enforces, counts.
fn item_fails(h: &HostCoverage, state: CoverageState) -> bool {
    match state {
        CoverageState::Enforced => false,
        CoverageState::NotCovered => true,
        CoverageState::Audit => matches!(
            h.enforcement,
            HostEnforcement::Enforced | HostEnforcement::Partial
        ),
    }
}

fn control(
    id: ControlId,
    hosts: &[HostCoverage],
    findings: &[RuleFinding],
    permitting: usize,
) -> ControlResult {
    // Unregulated hosts fail the asset-class controls; the per-type,
    // per-location and blocklist controls assess the hosts with an agent.
    let managed: Vec<&HostCoverage> = hosts
        .iter()
        .filter(|h| h.status != HostStatus::Unregulated)
        .collect();
    let class_hosts = |class: AssetClass| -> Vec<&HostCoverage> {
        hosts.iter().filter(|h| h.asset_class == class).collect()
    };
    let mut evidence = Vec::new();
    let mut rules = BTreeSet::new();
    let scope: Vec<&HostCoverage> = match id {
        ControlId::Ism0843 | ControlId::Ism1490 | ControlId::Ism1656 => {
            let class = match id {
                ControlId::Ism0843 => AssetClass::Workstation,
                ControlId::Ism1490 => AssetClass::InternetFacingServer,
                _ => AssetClass::NonInternetFacingServer,
            };
            let scope = class_hosts(class);
            for h in &scope {
                if h.enforcement != HostEnforcement::Enforced {
                    evidence.push(host_line(h, enforcement_text(h.enforcement)));
                }
            }
            scope
        }
        ControlId::Ism1870 | ControlId::Ism1871 => {
            let groups: &[LocationGroup] = if id == ControlId::Ism1870 {
                &[LocationGroup::UserProfileAndTemp]
            } else {
                &[
                    LocationGroup::OtherFixed,
                    LocationGroup::Removable,
                    LocationGroup::Network,
                    LocationGroup::AlternateDataStreams,
                ]
            };
            for h in &managed {
                for l in h.locations.iter().filter(|l| groups.contains(&l.location)) {
                    if item_fails(h, l.state) {
                        rules.extend(l.rules.iter().copied());
                        evidence.push(host_line(
                            h,
                            &format!(
                                "{} {}",
                                snake(l.location),
                                l.reason.as_deref().unwrap_or("not enforced")
                            ),
                        ));
                    }
                }
            }
            managed.clone()
        }
        ControlId::Ism1657 => {
            for h in &managed {
                for f in &h.file_types {
                    if item_fails(h, f.state) {
                        rules.extend(f.rules.iter().copied());
                        evidence.push(host_line(
                            h,
                            &format!(
                                ".{} {}",
                                snake(f.file_type),
                                f.reason.as_deref().unwrap_or("not enforced")
                            ),
                        ));
                    }
                }
            }
            managed.clone()
        }
        ControlId::Ism1544 | ControlId::Ism1659 => {
            let kind = if id == ControlId::Ism1544 {
                BlocklistKind::RecommendedBlockList
            } else {
                BlocklistKind::VulnerableDriverBlocklist
            };
            for h in &managed {
                let Some(b) = h.blocklists.iter().find(|b| b.kind == kind) else {
                    continue;
                };
                if !b.effective() {
                    let why = match (b.evidence, b.enforced, b.precedence_over_allow) {
                        (BlocklistEvidence::Absent, ..) => "blocklist absent",
                        (_, false, _) => "blocklist not enforced",
                        _ => "blocklist does not take precedence over allows",
                    };
                    evidence.push(host_line(h, why));
                }
            }
            managed.clone()
        }
        ControlId::Ism1658 => {
            for h in &managed {
                if item_fails(h, h.driver_control.state) {
                    evidence.push(host_line(h, "drivers not enforced"));
                } else if h.driver_control.approved_drivers == 0 {
                    evidence.push(host_line(h, "no approved-driver inventory"));
                }
            }
            managed.clone()
        }
        ControlId::Ism0846 => {
            for h in &managed {
                for f in &h.flags {
                    match f {
                        DegradationFlag::LocalOverride => {
                            evidence.push(host_line(h, "enforcement disabled by local override"));
                        }
                        DegradationFlag::WindowTooLong {
                            window: window @ (WindowKind::Otp | WindowKind::TamperOff),
                            hours,
                        } => evidence.push(host_line(
                            h,
                            &format!("{} window open for {hours} h", snake(*window)),
                        )),
                        _ => {}
                    }
                }
            }
            managed.clone()
        }
        ControlId::Ism0955 | ControlId::Ism1471 => {
            let kind = if id == ControlId::Ism0955 {
                RuleFindingKind::Unsuitable
            } else {
                RuleFindingKind::PublisherWithoutProduct
            };
            for f in findings.iter().filter(|f| f.kind == kind) {
                rules.insert(f.rule);
                evidence.push(format!("policy {}: rule {}", f.policy, f.rule));
            }
            let outcome = if permitting == 0 {
                ControlOutcome::NotApplicable
            } else if evidence.is_empty() {
                ControlOutcome::Effective
            } else {
                ControlOutcome::Ineffective
            };
            evidence.sort();
            return ControlResult {
                control: id,
                outcome,
                hosts_in_scope: 0,
                evidence,
                rules: rules.into_iter().collect(),
            };
        }
    };
    evidence.sort();
    evidence.dedup();
    let outcome = if scope.is_empty() {
        ControlOutcome::NotApplicable
    } else if evidence.is_empty() {
        ControlOutcome::Effective
    } else {
        ControlOutcome::Ineffective
    };
    ControlResult {
        control: id,
        outcome,
        hosts_in_scope: scope.len(),
        evidence,
        rules: rules.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests;
