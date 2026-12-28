//! Access token profile schema and core value types (#150).
//!
//! A [`TokenProfile`] declaratively describes the exact security token and
//! process/thread object DACL the elevation broker must produce for a launched
//! process. All types here are pure data and work in `no_std` + `alloc` builds.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::ParseError;
use crate::guid::Guid;
use crate::id::Uuid7;

use super::privileges::PrivilegePolicy;

/// Maximum total group entries (`groups_add` + `groups_remove`) permitted in one profile (#150).
pub const MAX_GROUP_ENTRIES: usize = 64;

/// Maximum number of token profiles permitted in one policy (#150).
pub const MAX_PROFILES_PER_POLICY: usize = 256;

/// Well-known SID for the local `Administrators` group.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// Well-known SID for the local `Users` group.
pub const USERS_SID: &str = "S-1-5-32-545";
/// Well-known SID for the local `Power Users` group.
pub const POWER_USERS_SID: &str = "S-1-5-32-547";
/// Well-known SID for the local `Account Operators` group.
pub const ACCOUNT_OPERATORS_SID: &str = "S-1-5-32-548";
/// Well-known SID for the local `Server Operators` group.
pub const SERVER_OPERATORS_SID: &str = "S-1-5-32-549";
/// Well-known SID for the local `Print Operators` group.
pub const PRINT_OPERATORS_SID: &str = "S-1-5-32-550";
/// Well-known SID for the local `Backup Operators` group.
pub const BACKUP_OPERATORS_SID: &str = "S-1-5-32-551";
/// Well-known SID for the local `Replicator` group.
pub const REPLICATOR_SID: &str = "S-1-5-32-552";
/// Well-known SID for the local `Remote Desktop Users` group.
pub const REMOTE_DESKTOP_USERS_SID: &str = "S-1-5-32-555";
/// Well-known SID for the local `Network Configuration Operators` group.
pub const NETWORK_CONFIGURATION_OPERATORS_SID: &str = "S-1-5-32-556";
/// Well-known SID for the local `Performance Monitor Users` group.
pub const PERFORMANCE_MONITOR_USERS_SID: &str = "S-1-5-32-558";
/// Well-known SID for the local `Performance Log Users` group.
pub const PERFORMANCE_LOG_USERS_SID: &str = "S-1-5-32-559";
/// Well-known SID for the local `Cryptographic Operators` group.
pub const CRYPTOGRAPHIC_OPERATORS_SID: &str = "S-1-5-32-569";
/// Well-known SID for the local `Event Log Readers` group.
pub const EVENT_LOG_READERS_SID: &str = "S-1-5-32-573";
/// Well-known SID for the local `Hyper-V Administrators` group.
pub const HYPER_V_ADMINISTRATORS_SID: &str = "S-1-5-32-578";
/// Well-known SID for `NT AUTHORITY\SYSTEM`.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// Well-known SID for `NT AUTHORITY\LOCAL SERVICE`.
pub const LOCAL_SERVICE_SID: &str = "S-1-5-19";
/// Well-known SID for `NT AUTHORITY\NETWORK SERVICE`.
pub const NETWORK_SERVICE_SID: &str = "S-1-5-20";
/// Well-known SID for `NT AUTHORITY\Authenticated Users`.
pub const AUTHENTICATED_USERS_SID: &str = "S-1-5-11";
/// Well-known SID for `Everyone` (`World`).
pub const EVERYONE_SID: &str = "S-1-1-0";
/// Well-known SID for `NT AUTHORITY\INTERACTIVE`.
pub const INTERACTIVE_SID: &str = "S-1-5-4";
/// Well-known SID for `NT AUTHORITY\SELF` (`PRINCIPAL_SELF`).
pub const PRINCIPAL_SELF_SID: &str = "S-1-5-10";
/// Well-known SID for `OWNER RIGHTS`.
pub const OWNER_RIGHTS_SID: &str = "S-1-3-4";

/// Privileged local groups downgraded to `deny_only` under [`TokenProfileBase::DropAdmin`].
pub const PRIVILEGED_LOCAL_GROUP_SIDS: [&str; 10] = [
    ADMINISTRATORS_SID,
    POWER_USERS_SID,
    ACCOUNT_OPERATORS_SID,
    SERVER_OPERATORS_SID,
    PRINT_OPERATORS_SID,
    BACKUP_OPERATORS_SID,
    REPLICATOR_SID,
    NETWORK_CONFIGURATION_OPERATORS_SID,
    CRYPTOGRAPHIC_OPERATORS_SID,
    HYPER_V_ADMINISTRATORS_SID,
];

/// Stable UUID identifying a [`TokenProfile`].
///
/// Built-in profiles carry fixed compile-time UUIDs; custom profiles use
/// caller-assigned canonical lowercase UUIDs (v4 or v7).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TokenProfileId(pub Guid);

impl TokenProfileId {
    /// Const-parses a canonical UUID literal at compile time.
    ///
    /// # Panics
    ///
    /// Panics if `s` is not a valid 36-character hyphenated UUID.
    #[must_use]
    pub const fn parse_const(s: &str) -> Self {
        Self(Guid::parse_const(s))
    }

    /// Returns the underlying [`Guid`].
    #[must_use]
    pub const fn as_guid(self) -> Guid {
        self.0
    }
}

impl From<Guid> for TokenProfileId {
    fn from(id: Guid) -> Self {
        Self(id)
    }
}

impl From<Uuid7> for TokenProfileId {
    fn from(id: Uuid7) -> Self {
        Self(Guid::from_bytes(*id.as_bytes()))
    }
}

impl FromStr for TokenProfileId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self)
    }
}

impl fmt::Display for TokenProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for TokenProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenProfileId({})", self.0)
    }
}

/// The starting token transformation before profile-specific groups, privileges,
/// and integrity overrides are applied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TokenProfileBase {
    /// Minimal starting point: user identity and logon SID only, no extra groups or
    /// privileges unless explicitly added by the profile.
    Blank,
    /// User's token upgraded with the `Administrators` group enabled and the full
    /// administrator privilege set present (disabled by default, except `SeChangeNotifyPrivilege`).
    AddAdmin,
    /// User's token stripped of administrator rights: privileged local groups become
    /// deny-only, privileges are reduced to the standard-user set, and integrity is Medium.
    DropAdmin,
    /// Start from the user's current token without adding or removing admin rights.
    #[default]
    Current,
}

impl TokenProfileBase {
    /// Every base mode, in declaration order.
    pub const ALL: [Self; 4] = [Self::Blank, Self::AddAdmin, Self::DropAdmin, Self::Current];

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blank => "blank",
            Self::AddAdmin => "add_admin",
            Self::DropAdmin => "drop_admin",
            Self::Current => "current",
        }
    }
}

impl fmt::Display for TokenProfileBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TokenProfileBase {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "blank" => Ok(Self::Blank),
            "add_admin" => Ok(Self::AddAdmin),
            "drop_admin" => Ok(Self::DropAdmin),
            "current" => Ok(Self::Current),
            _ => Err(ParseError(
                "expected one of: blank, add_admin, drop_admin, current",
            )),
        }
    }
}

/// Windows well-known security groups that can be referenced symbolically in a [`GroupEntry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WellKnownGroup {
    /// `BUILTIN\Administrators` (`S-1-5-32-544`).
    Administrators,
    /// `BUILTIN\Users` (`S-1-5-32-545`).
    Users,
    /// `BUILTIN\Power Users` (`S-1-5-32-547`).
    PowerUsers,
    /// `BUILTIN\Account Operators` (`S-1-5-32-548`).
    AccountOperators,
    /// `BUILTIN\Server Operators` (`S-1-5-32-549`).
    ServerOperators,
    /// `BUILTIN\Print Operators` (`S-1-5-32-550`).
    PrintOperators,
    /// `BUILTIN\Backup Operators` (`S-1-5-32-551`).
    BackupOperators,
    /// `BUILTIN\Replicator` (`S-1-5-32-552`).
    Replicator,
    /// `BUILTIN\Remote Desktop Users` (`S-1-5-32-555`).
    RemoteDesktopUsers,
    /// `BUILTIN\Network Configuration Operators` (`S-1-5-32-556`).
    NetworkConfigurationOperators,
    /// `BUILTIN\Performance Monitor Users` (`S-1-5-32-558`).
    PerformanceMonitorUsers,
    /// `BUILTIN\Performance Log Users` (`S-1-5-32-559`).
    PerformanceLogUsers,
    /// `BUILTIN\Cryptographic Operators` (`S-1-5-32-569`).
    CryptographicOperators,
    /// `BUILTIN\Event Log Readers` (`S-1-5-32-573`).
    EventLogReaders,
    /// `BUILTIN\Hyper-V Administrators` (`S-1-5-32-578`).
    HyperVAdministrators,
    /// `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
    LocalSystem,
    /// `NT AUTHORITY\LOCAL SERVICE` (`S-1-5-19`).
    LocalService,
    /// `NT AUTHORITY\NETWORK SERVICE` (`S-1-5-20`).
    NetworkService,
    /// `NT AUTHORITY\Authenticated Users` (`S-1-5-11`).
    AuthenticatedUsers,
    /// `Everyone` (`S-1-1-0`).
    Everyone,
    /// `NT AUTHORITY\INTERACTIVE` (`S-1-5-4`).
    Interactive,
    /// `NT AUTHORITY\SELF` (`S-1-5-10`).
    PrincipalSelf,
    /// `OWNER RIGHTS` (`S-1-3-4`).
    OwnerRights,
}

impl WellKnownGroup {
    /// Every well-known group variant, in declaration order.
    pub const ALL: [Self; 23] = [
        Self::Administrators,
        Self::Users,
        Self::PowerUsers,
        Self::AccountOperators,
        Self::ServerOperators,
        Self::PrintOperators,
        Self::BackupOperators,
        Self::Replicator,
        Self::RemoteDesktopUsers,
        Self::NetworkConfigurationOperators,
        Self::PerformanceMonitorUsers,
        Self::PerformanceLogUsers,
        Self::CryptographicOperators,
        Self::EventLogReaders,
        Self::HyperVAdministrators,
        Self::LocalSystem,
        Self::LocalService,
        Self::NetworkService,
        Self::AuthenticatedUsers,
        Self::Everyone,
        Self::Interactive,
        Self::PrincipalSelf,
        Self::OwnerRights,
    ];

    /// The canonical Windows SID for this well-known group.
    #[must_use]
    pub const fn sid(self) -> &'static str {
        match self {
            Self::Administrators => ADMINISTRATORS_SID,
            Self::Users => USERS_SID,
            Self::PowerUsers => POWER_USERS_SID,
            Self::AccountOperators => ACCOUNT_OPERATORS_SID,
            Self::ServerOperators => SERVER_OPERATORS_SID,
            Self::PrintOperators => PRINT_OPERATORS_SID,
            Self::BackupOperators => BACKUP_OPERATORS_SID,
            Self::Replicator => REPLICATOR_SID,
            Self::RemoteDesktopUsers => REMOTE_DESKTOP_USERS_SID,
            Self::NetworkConfigurationOperators => NETWORK_CONFIGURATION_OPERATORS_SID,
            Self::PerformanceMonitorUsers => PERFORMANCE_MONITOR_USERS_SID,
            Self::PerformanceLogUsers => PERFORMANCE_LOG_USERS_SID,
            Self::CryptographicOperators => CRYPTOGRAPHIC_OPERATORS_SID,
            Self::EventLogReaders => EVENT_LOG_READERS_SID,
            Self::HyperVAdministrators => HYPER_V_ADMINISTRATORS_SID,
            Self::LocalSystem => LOCAL_SYSTEM_SID,
            Self::LocalService => LOCAL_SERVICE_SID,
            Self::NetworkService => NETWORK_SERVICE_SID,
            Self::AuthenticatedUsers => AUTHENTICATED_USERS_SID,
            Self::Everyone => EVERYONE_SID,
            Self::Interactive => INTERACTIVE_SID,
            Self::PrincipalSelf => PRINCIPAL_SELF_SID,
            Self::OwnerRights => OWNER_RIGHTS_SID,
        }
    }

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Administrators => "administrators",
            Self::Users => "users",
            Self::PowerUsers => "power_users",
            Self::AccountOperators => "account_operators",
            Self::ServerOperators => "server_operators",
            Self::PrintOperators => "print_operators",
            Self::BackupOperators => "backup_operators",
            Self::Replicator => "replicator",
            Self::RemoteDesktopUsers => "remote_desktop_users",
            Self::NetworkConfigurationOperators => "network_configuration_operators",
            Self::PerformanceMonitorUsers => "performance_monitor_users",
            Self::PerformanceLogUsers => "performance_log_users",
            Self::CryptographicOperators => "cryptographic_operators",
            Self::EventLogReaders => "event_log_readers",
            Self::HyperVAdministrators => "hyper_v_administrators",
            Self::LocalSystem => "local_system",
            Self::LocalService => "local_service",
            Self::NetworkService => "network_service",
            Self::AuthenticatedUsers => "authenticated_users",
            Self::Everyone => "everyone",
            Self::Interactive => "interactive",
            Self::PrincipalSelf => "principal_self",
            Self::OwnerRights => "owner_rights",
        }
    }

    /// Whether this well-known group is one of the privileged local groups
    /// downgraded under [`TokenProfileBase::DropAdmin`].
    #[must_use]
    pub const fn is_privileged_local_group(self) -> bool {
        matches!(
            self,
            Self::Administrators
                | Self::PowerUsers
                | Self::AccountOperators
                | Self::ServerOperators
                | Self::PrintOperators
                | Self::BackupOperators
                | Self::Replicator
                | Self::NetworkConfigurationOperators
                | Self::CryptographicOperators
                | Self::HyperVAdministrators
        )
    }
}

impl fmt::Display for WellKnownGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WellKnownGroup {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut i = 0;
        while i < Self::ALL.len() {
            if Self::ALL[i].as_str().as_bytes() == s.as_bytes() {
                return Ok(Self::ALL[i]);
            }
            i += 1;
        }
        Err(ParseError("unknown well-known group name"))
    }
}

/// Identifies a group in [`TokenProfile::groups_add`] or [`TokenProfile::groups_remove`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum GroupTarget {
    /// A literal Windows SID such as `S-1-5-32-544`.
    Sid(String),
    /// A symbolic Windows well-known group.
    WellKnown(WellKnownGroup),
    /// A local SAM group name resolved on the endpoint (e.g. `AppOperators`).
    LocalName(String),
    /// A directory or cloud-directory group reference resolved to a SID at policy compile time.
    DirectoryRef(String),
}

/// Windows `SE_GROUP_*` attributes applied to a group entry in `TOKEN_GROUPS`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum GroupAttributes {
    /// Group is enabled for access checks (`SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT`).
    #[default]
    Enabled,
    /// Group is used only for access-denied ACEs (`SE_GROUP_USE_FOR_DENY_ONLY`).
    DenyOnly,
    /// Group is mandatory and cannot be disabled (`SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT`).
    Mandatory,
}

impl GroupAttributes {
    /// Windows `SE_GROUP_*` attribute bitmask.
    #[must_use]
    pub const fn win32_flags(self) -> u32 {
        match self {
            // SE_GROUP_ENABLED_BY_DEFAULT (0x2) | SE_GROUP_ENABLED (0x4)
            Self::Enabled => 0x0000_0006,
            // SE_GROUP_USE_FOR_DENY_ONLY (0x10)
            Self::DenyOnly => 0x0000_0010,
            // SE_GROUP_MANDATORY (0x1) | SE_GROUP_ENABLED_BY_DEFAULT (0x2) | SE_GROUP_ENABLED (0x4)
            Self::Mandatory => 0x0000_0007,
        }
    }

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::DenyOnly => "deny_only",
            Self::Mandatory => "mandatory",
        }
    }
}

impl fmt::Display for GroupAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One group entry in [`TokenProfile::groups_add`] or [`TokenProfile::groups_remove`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupEntry {
    /// Which group is targeted (`sid`, `well_known`, `local_name`, or `directory_ref`).
    #[cfg_attr(feature = "serde", serde(flatten))]
    pub target: GroupTarget,
    /// `TOKEN_GROUPS` attribute mode (`enabled`, `deny_only`, or `mandatory`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub attributes: GroupAttributes,
}

impl GroupEntry {
    /// Creates a group entry targeting a literal SID.
    #[must_use]
    pub fn sid(sid: impl Into<String>, attributes: GroupAttributes) -> Self {
        Self {
            target: GroupTarget::Sid(sid.into()),
            attributes,
        }
    }

    /// Creates a group entry targeting a well-known Windows group.
    #[must_use]
    pub const fn well_known(group: WellKnownGroup, attributes: GroupAttributes) -> Self {
        Self {
            target: GroupTarget::WellKnown(group),
            attributes,
        }
    }

    /// Creates a group entry targeting a local group name.
    #[must_use]
    pub fn local_name(name: impl Into<String>, attributes: GroupAttributes) -> Self {
        Self {
            target: GroupTarget::LocalName(name.into()),
            attributes,
        }
    }

    /// Creates a group entry targeting a directory reference resolved at policy compile time.
    #[must_use]
    pub fn directory_ref(reference: impl Into<String>, attributes: GroupAttributes) -> Self {
        Self {
            target: GroupTarget::DirectoryRef(reference.into()),
            attributes,
        }
    }
}

/// Mandatory integrity level configured on a [`TokenProfile`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum IntegrityLevel {
    /// `S-1-16-0` (`SECURITY_MANDATORY_UNTRUSTED_RID`, `0x0000`).
    Untrusted,
    /// `S-1-16-4096` (`SECURITY_MANDATORY_LOW_RID`, `0x1000`).
    Low,
    /// `S-1-16-8192` (`SECURITY_MANDATORY_MEDIUM_RID`, `0x2000`).
    Medium,
    /// `S-1-16-8448` (`SECURITY_MANDATORY_MEDIUM_PLUS_RID`, `0x2100`).
    MediumPlus,
    /// `S-1-16-12288` (`SECURITY_MANDATORY_HIGH_RID`, `0x3000`).
    High,
    /// `S-1-16-16384` (`SECURITY_MANDATORY_SYSTEM_RID`, `0x4000`).
    System,
    /// Keep the integrity level of the base token unchanged.
    #[default]
    Keep,
}

impl IntegrityLevel {
    /// Every integrity level, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::Untrusted,
        Self::Low,
        Self::Medium,
        Self::MediumPlus,
        Self::High,
        Self::System,
        Self::Keep,
    ];

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::MediumPlus => "medium_plus",
            Self::High => "high",
            Self::System => "system",
            Self::Keep => "keep",
        }
    }

    /// Windows mandatory integrity SID (`S-1-16-*`), or `None` for [`Self::Keep`].
    #[must_use]
    pub const fn sid(self) -> Option<&'static str> {
        match self {
            Self::Untrusted => Some("S-1-16-0"),
            Self::Low => Some("S-1-16-4096"),
            Self::Medium => Some("S-1-16-8192"),
            Self::MediumPlus => Some("S-1-16-8448"),
            Self::High => Some("S-1-16-12288"),
            Self::System => Some("S-1-16-16384"),
            Self::Keep => None,
        }
    }

    /// Numeric Windows mandatory integrity RID, or `None` for [`Self::Keep`].
    #[must_use]
    pub const fn rid(self) -> Option<u32> {
        match self {
            Self::Untrusted => Some(0x0000),
            Self::Low => Some(0x1000),
            Self::Medium => Some(0x2000),
            Self::MediumPlus => Some(0x2100),
            Self::High => Some(0x3000),
            Self::System => Some(0x4000),
            Self::Keep => None,
        }
    }
}

impl fmt::Display for IntegrityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IntegrityLevel {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "untrusted" => Ok(Self::Untrusted),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "medium_plus" => Ok(Self::MediumPlus),
            "high" => Ok(Self::High),
            "system" => Ok(Self::System),
            "keep" => Ok(Self::Keep),
            _ => Err(ParseError(
                "expected one of: untrusted, low, medium, medium_plus, high, system, keep",
            )),
        }
    }
}

/// Which principal becomes `TOKEN_OWNER` on objects created by the process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TokenOwner {
    /// Always set the user's own SID as `TOKEN_OWNER`, keeping created files user-owned.
    User,
    /// Set `BUILTIN\Administrators` (`S-1-5-32-544`) as `TOKEN_OWNER` (supports owner-based trust).
    Administrators,
    /// Keep the owner from the base token.
    #[default]
    Keep,
}

impl TokenOwner {
    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Administrators => "administrators",
            Self::Keep => "keep",
        }
    }
}

impl fmt::Display for TokenOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy for `TOKEN_DEFAULT_DACL`, controlling ACLs on newly created objects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DefaultDacl {
    /// Keep the default DACL from the base token.
    #[default]
    Keep,
    /// Grant full control to the user's SID and `NT AUTHORITY\SYSTEM`.
    UserAndSystem,
    /// Grant full control to `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM`.
    AdminsAndSystem,
}

impl DefaultDacl {
    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::UserAndSystem => "user_and_system",
            Self::AdminsAndSystem => "admins_and_system",
        }
    }
}

impl fmt::Display for DefaultDacl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Windows `TOKEN_MANDATORY_POLICY` setting enforced by mandatory integrity control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MandatoryPolicy {
    /// Prevent lower-integrity processes from modifying the object (`TOKEN_MANDATORY_POLICY_NO_WRITE_UP`).
    #[default]
    NoWriteUp,
    /// Prevent lower-integrity processes from reading or modifying the object
    /// (`TOKEN_MANDATORY_POLICY_NO_WRITE_UP | TOKEN_MANDATORY_POLICY_NO_READ_UP`).
    NoReadUp,
}

impl MandatoryPolicy {
    /// Windows `TOKEN_MANDATORY_POLICY_*` bitmask.
    #[must_use]
    pub const fn win32_flags(self) -> u32 {
        match self {
            // TOKEN_MANDATORY_POLICY_NO_WRITE_UP (0x1)
            Self::NoWriteUp => 0x0000_0001,
            // TOKEN_MANDATORY_POLICY_NO_WRITE_UP (0x1) | TOKEN_MANDATORY_POLICY_NO_READ_UP (0x2)
            Self::NoReadUp => 0x0000_0003,
        }
    }

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoWriteUp => "no_write_up",
            Self::NoReadUp => "no_read_up",
        }
    }
}

impl fmt::Display for MandatoryPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Process or thread access right denied to non-elevated principals by [`ProcessProtection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProcessAccessRight {
    /// `PROCESS_VM_WRITE` (`0x0020`).
    ProcessVmWrite,
    /// `PROCESS_VM_OPERATION` (`0x0008`).
    ProcessVmOperation,
    /// `PROCESS_CREATE_THREAD` (`0x0002`).
    ProcessCreateThread,
    /// `PROCESS_DUP_HANDLE` (`0x0040`).
    ProcessDupHandle,
    /// `PROCESS_SET_INFORMATION` (`0x0200`).
    ProcessSetInformation,
    /// `PROCESS_SUSPEND_RESUME` (`0x0800`).
    ProcessSuspendResume,
    /// `PROCESS_TERMINATE` (`0x0001`).
    ProcessTerminate,
    /// `THREAD_SET_CONTEXT` (`0x0010`).
    ThreadSetContext,
    /// `THREAD_SET_INFORMATION` (`0x0020`).
    ThreadSetInformation,
    /// `THREAD_SUSPEND_RESUME` (`0x0002`).
    ThreadSuspendResume,
    /// `THREAD_TERMINATE` (`0x0001`).
    ThreadTerminate,
}

impl ProcessAccessRight {
    /// All supported process and thread anti-injection access rights.
    pub const ALL: [Self; 11] = [
        Self::ProcessVmWrite,
        Self::ProcessVmOperation,
        Self::ProcessCreateThread,
        Self::ProcessDupHandle,
        Self::ProcessSetInformation,
        Self::ProcessSuspendResume,
        Self::ProcessTerminate,
        Self::ThreadSetContext,
        Self::ThreadSetInformation,
        Self::ThreadSuspendResume,
        Self::ThreadTerminate,
    ];

    /// The default 8 access rights denied to non-elevated principals (#150).
    pub const DEFAULT_DENIED: [Self; 8] = [
        Self::ProcessVmWrite,
        Self::ProcessVmOperation,
        Self::ProcessCreateThread,
        Self::ProcessDupHandle,
        Self::ProcessSetInformation,
        Self::ProcessSuspendResume,
        Self::ThreadSetContext,
        Self::ThreadSetInformation,
    ];

    /// Whether this right applies to Windows process objects.
    #[must_use]
    pub const fn is_process_right(self) -> bool {
        matches!(
            self,
            Self::ProcessVmWrite
                | Self::ProcessVmOperation
                | Self::ProcessCreateThread
                | Self::ProcessDupHandle
                | Self::ProcessSetInformation
                | Self::ProcessSuspendResume
                | Self::ProcessTerminate
        )
    }

    /// Whether this right applies to Windows thread objects.
    #[must_use]
    pub const fn is_thread_right(self) -> bool {
        !self.is_process_right()
    }

    /// The Windows `ACCESS_MASK` bit for this right.
    #[must_use]
    pub const fn access_mask(self) -> u32 {
        match self {
            Self::ProcessVmWrite => 0x0020,
            Self::ProcessVmOperation => 0x0008,
            Self::ProcessCreateThread => 0x0002,
            Self::ProcessDupHandle => 0x0040,
            Self::ProcessSetInformation => 0x0200,
            Self::ProcessSuspendResume => 0x0800,
            Self::ProcessTerminate => 0x0001,
            Self::ThreadSetContext => 0x0010,
            Self::ThreadSetInformation => 0x0020,
            Self::ThreadSuspendResume => 0x0002,
            Self::ThreadTerminate => 0x0001,
        }
    }

    /// The Windows API constant name (e.g. `"PROCESS_VM_WRITE"`).
    #[must_use]
    pub const fn win32_name(self) -> &'static str {
        match self {
            Self::ProcessVmWrite => "PROCESS_VM_WRITE",
            Self::ProcessVmOperation => "PROCESS_VM_OPERATION",
            Self::ProcessCreateThread => "PROCESS_CREATE_THREAD",
            Self::ProcessDupHandle => "PROCESS_DUP_HANDLE",
            Self::ProcessSetInformation => "PROCESS_SET_INFORMATION",
            Self::ProcessSuspendResume => "PROCESS_SUSPEND_RESUME",
            Self::ProcessTerminate => "PROCESS_TERMINATE",
            Self::ThreadSetContext => "THREAD_SET_CONTEXT",
            Self::ThreadSetInformation => "THREAD_SET_INFORMATION",
            Self::ThreadSuspendResume => "THREAD_SUSPEND_RESUME",
            Self::ThreadTerminate => "THREAD_TERMINATE",
        }
    }
}

impl fmt::Display for ProcessAccessRight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.win32_name())
    }
}

/// Anti-injection process and thread DACL configuration applied to the target process
/// before its initial thread is resumed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProcessProtection {
    /// Access rights denied to non-elevated principals on the process and its threads.
    #[cfg_attr(feature = "serde", serde(default = "default_denied_rights"))]
    pub denied_rights: BTreeSet<ProcessAccessRight>,
    /// Also deny `PROCESS_TERMINATE` and `THREAD_TERMINATE` to non-elevated principals.
    #[cfg_attr(feature = "serde", serde(default))]
    pub deny_terminate: bool,
}

fn default_denied_rights() -> BTreeSet<ProcessAccessRight> {
    ProcessAccessRight::DEFAULT_DENIED.into_iter().collect()
}

impl Default for ProcessProtection {
    fn default() -> Self {
        Self::default_hardened()
    }
}

impl ProcessProtection {
    /// The default anti-injection deny list (8 rights, terminate allowed).
    #[must_use]
    pub fn default_hardened() -> Self {
        Self {
            denied_rights: default_denied_rights(),
            deny_terminate: false,
        }
    }

    /// No extra process/thread deny ACEs (used by passive / non-elevated profiles).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            denied_rights: BTreeSet::new(),
            deny_terminate: false,
        }
    }

    /// Enables or disables denying `PROCESS_TERMINATE` and `THREAD_TERMINATE`.
    #[must_use]
    pub const fn with_deny_terminate(mut self, deny: bool) -> Self {
        self.deny_terminate = deny;
        self
    }

    /// Complete set of denied access rights, expanding [`Self::deny_terminate`].
    #[must_use]
    pub fn effective_denied_rights(&self) -> BTreeSet<ProcessAccessRight> {
        let mut rights = self.denied_rights.clone();
        if self.deny_terminate {
            rights.insert(ProcessAccessRight::ProcessTerminate);
            rights.insert(ProcessAccessRight::ThreadTerminate);
        }
        rights
    }

    /// Combined `ACCESS_MASK` of process rights denied to non-elevated principals.
    #[must_use]
    pub fn process_deny_mask(&self) -> u32 {
        self.effective_denied_rights()
            .into_iter()
            .filter(|r| r.is_process_right())
            .fold(0u32, |acc, r| acc | r.access_mask())
    }

    /// Combined `ACCESS_MASK` of thread rights denied to non-elevated principals.
    #[must_use]
    pub fn thread_deny_mask(&self) -> u32 {
        self.effective_denied_rights()
            .into_iter()
            .filter(|r| r.is_thread_right())
            .fold(0u32, |acc, r| acc | r.access_mask())
    }
}

/// Complete declarative access token profile (#150).
///
/// Serialised in policy YAML documents under `token_profiles:`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TokenProfile {
    /// Stable profile UUID.
    pub id: TokenProfileId,
    /// Unique profile name (e.g. `reduced_admin` or `custom_installer`).
    pub name: String,
    /// Human-readable description of what the profile grants and why.
    pub description: String,
    /// Starting token transformation before overrides.
    #[cfg_attr(feature = "serde", serde(default))]
    pub base: TokenProfileBase,
    /// Immutable profile schema revision (`>= 1`). Built-in profiles are never
    /// mutated in place; breaking changes ship as a new version.
    pub version: u32,
    /// Groups added (or whose attributes are updated) in `TOKEN_GROUPS`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub groups_add: Vec<GroupEntry>,
    /// Groups removed or forced deny-only in `TOKEN_GROUPS`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub groups_remove: Vec<GroupEntry>,
    /// Per-privilege four-state overrides and optional strip-first flag.
    #[cfg_attr(feature = "serde", serde(default))]
    pub privileges: PrivilegePolicy,
    /// Target mandatory integrity level.
    #[cfg_attr(feature = "serde", serde(default))]
    pub integrity: IntegrityLevel,
    /// Force Medium integrity even when the resulting token holds `Administrators`
    /// (compatibility switch for legacy admin apps that misbehave at High integrity).
    #[cfg_attr(feature = "serde", serde(default))]
    pub force_medium_for_admin: bool,
    /// Owner recorded in `TOKEN_OWNER` for objects created by the process.
    #[cfg_attr(feature = "serde", serde(default))]
    pub owner: TokenOwner,
    /// Default DACL recorded in `TOKEN_DEFAULT_DACL` for newly created objects.
    #[cfg_attr(feature = "serde", serde(default))]
    pub default_dacl: DefaultDacl,
    /// Process and thread anti-injection DACL denying access to non-elevated principals.
    #[cfg_attr(feature = "serde", serde(default))]
    pub process_protection: ProcessProtection,
    /// Exempt the process from Palisade anti-tamper protections.
    /// Defaults to `false`; only allowed on rules requiring MFA or challenge/response.
    #[cfg_attr(feature = "serde", serde(default))]
    pub anti_tamper_exempt: bool,
    /// Set `TokenUIAccess` for assistive-technology tools. Triggers a lint warning.
    #[cfg_attr(feature = "serde", serde(default))]
    pub ui_access: bool,
    /// Mandatory integrity policy (`no_write_up` by default, or `no_read_up`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub mandatory_policy: MandatoryPolicy,
    /// Block the OS native elevation path (UAC) for processes running under this profile.
    #[cfg_attr(feature = "serde", serde(default))]
    pub block_native_elevation: bool,
    /// Enrol the process in Palisade anti-tamper protection.
    #[cfg_attr(feature = "serde", serde(default))]
    pub anti_tamper_tracking: bool,
    /// Enrol the process in parent/child lineage tracking.
    #[cfg_attr(feature = "serde", serde(default))]
    pub lineage_tracking: bool,
    /// Whether this profile is an immutable built-in shipped with Palisade.
    #[cfg_attr(feature = "serde", serde(default))]
    pub builtin: bool,
}

impl TokenProfile {
    /// Total number of group entries across [`Self::groups_add`] and [`Self::groups_remove`].
    #[must_use]
    pub fn total_group_entries(&self) -> usize {
        self.groups_add.len() + self.groups_remove.len()
    }
}

/// Maximum valid 48-bit Windows `SID_IDENTIFIER_AUTHORITY` value (`2^48 - 1`).
const MAX_SID_AUTHORITY: u64 = (1u64 << 48) - 1;

/// Maximum number of sub-authorities in a Windows SID (`SID_MAX_SUB_AUTHORITIES`).
const MAX_SID_SUB_AUTHORITIES: usize = 15;

/// Parses a decimal SID component consisting exclusively of ASCII digits.
/// When `canonical_only` is `true`, leading zeroes on multi-digit numbers are rejected.
fn parse_sid_u64(part: &str, canonical_only: bool) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if canonical_only && part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Parses a `u32` decimal SID sub-authority consisting exclusively of ASCII digits.
fn parse_sid_u32(part: &str, canonical_only: bool) -> Option<u32> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if canonical_only && part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u32>().ok()
}

/// Parses `S-1-<authority>-<sub1>[-<sub2>...]` into `(authority, sub_authorities, count)`.
fn parse_sid_components(
    s: &str,
    canonical_only: bool,
) -> Option<(u64, [u32; MAX_SID_SUB_AUTHORITIES], usize)> {
    let rest = s.strip_prefix("S-1-").or_else(|| s.strip_prefix("s-1-"))?;
    let mut parts = rest.split('-');
    let authority = parse_sid_u64(parts.next()?, canonical_only)?;
    if authority > MAX_SID_AUTHORITY {
        return None;
    }
    let mut subs = [0u32; MAX_SID_SUB_AUTHORITIES];
    let mut sub_count = 0usize;
    for sub in parts {
        let val = parse_sid_u32(sub, canonical_only)?;
        let slot = subs.get_mut(sub_count)?;
        *slot = val;
        sub_count += 1;
    }
    if sub_count == 0 {
        return None;
    }
    Some((authority, subs, sub_count))
}

/// Checks whether `s` has valid canonical Windows string-SID syntax
/// (`S-1-<authority>-<subauth>[-...]`), rejecting signed components, leading
/// zeros on multi-digit numbers, authorities exceeding 48 bits, and more than
/// 15 sub-authorities.
#[must_use]
pub fn is_valid_sid_syntax(s: &str) -> bool {
    parse_sid_components(s, true).is_some()
}

/// Returns `true` if `sid` is a Windows logon session SID (`S-1-5-5-X-Y`).
///
/// Parses decimal authority and sub-authority components numerically so
/// non-canonical leading-zero spellings cannot bypass logon-SID protection,
/// while rejecting signed or non-digit components.
#[must_use]
pub fn is_logon_sid(sid: &str) -> bool {
    let Some((authority, subs, sub_count)) = parse_sid_components(sid.trim(), false) else {
        return false;
    };
    authority == 5 && sub_count == 3 && subs[0] == 5
}

/// Returns `true` if `sid` is a privileged local group SID.
///
/// Compares parsed numeric SID components against [`PRIVILEGED_LOCAL_GROUP_SIDS`]
/// so non-canonical leading-zero spellings cannot bypass privileged-group checks.
#[must_use]
pub fn is_privileged_local_group_sid(sid: &str) -> bool {
    let Some(parsed) = parse_sid_components(sid.trim(), false) else {
        return false;
    };
    PRIVILEGED_LOCAL_GROUP_SIDS
        .iter()
        .any(|known| parse_sid_components(known, true) == Some(parsed))
}
