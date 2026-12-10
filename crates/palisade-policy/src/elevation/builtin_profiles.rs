//! Built-in access token profiles (#150), with the developer profiles of #169.
//!
//! A [`TokenProfile`] is data: the base token it starts from, the integrity
//! level, the privileges it adds (enabled) and the groups it adds, plus the
//! [`ProfileRequirements`] the elevation linter enforces on any rule that
//! uses it. [`TokenProfile::build`] turns a profile into the [`TokenSpec`]
//! the broker would create, so tests can assert on the token without an OS.
//!
//! The three base profiles (`standard`, `reduced_admin`, `full_admin`) are the
//! minimum #169 needs; #150 owns their final definition.
//!
//! # When the debug privilege is actually needed
//!
//! A debugger attaching to processes of the **same user** at the same or a
//! lower integrity level does not need `SeDebugPrivilege`: the process DACL
//! already grants the owner full access. The privilege is needed to open
//! processes of **other users**, services, processes at a higher integrity
//! level, and handles the DACL would otherwise refuse. Grant `dev_debugger`
//! only to debugger hosts that need that, and prefer plain standard tokens
//! for everyday same-user debugging.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::context::IntegrityLevel;
use crate::exceptions::RiskLevel;

/// The well-known SID of the local Administrators group.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// The well-known SID of the local performance-log users group.
pub const PERFORMANCE_LOG_USERS_SID: &str = "S-1-5-32-559";
/// The device group a device must be in to use kernel and driver tooling.
pub const DRIVER_DEV_GROUP: &str = "driver_dev";
/// The longest `run_duration_limit` any profile allows: 24 hours.
pub const MAX_RUN_DURATION_SECS: u64 = 24 * 3600;

/// A token privilege, by its OS constant name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Privilege {
    /// Bypass traverse checking. Every token has it.
    SeChangeNotifyPrivilege,
    /// Shut down the system.
    SeShutdownPrivilege,
    /// Remove the computer from a docking station.
    SeUndockPrivilege,
    /// Increase a process working set.
    SeIncreaseWorkingSetPrivilege,
    /// Change the time zone.
    SeTimeZonePrivilege,
    /// Adjust memory quotas for a process.
    SeIncreaseQuotaPrivilege,
    /// Manage auditing and the security log.
    SeSecurityPrivilege,
    /// Take ownership of files or other objects.
    SeTakeOwnershipPrivilege,
    /// Load and unload device drivers.
    SeLoadDriverPrivilege,
    /// Profile system performance.
    SeSystemProfilePrivilege,
    /// Change the system time.
    SeSystemtimePrivilege,
    /// Profile a single process.
    SeProfileSingleProcessPrivilege,
    /// Increase scheduling priority.
    SeIncreaseBasePriorityPrivilege,
    /// Create a pagefile.
    SeCreatePagefilePrivilege,
    /// Back up files and directories.
    SeBackupPrivilege,
    /// Restore files and directories.
    SeRestorePrivilege,
    /// Debug programs: open any process regardless of its DACL.
    SeDebugPrivilege,
    /// Modify firmware environment values.
    SeSystemEnvironmentPrivilege,
    /// Force shutdown from a remote system.
    SeRemoteShutdownPrivilege,
    /// Perform volume maintenance tasks.
    SeManageVolumePrivilege,
    /// Impersonate a client after authentication.
    SeImpersonatePrivilege,
    /// Create global objects.
    SeCreateGlobalPrivilege,
    /// Create symbolic links.
    SeCreateSymbolicLinkPrivilege,
    /// Obtain an impersonation token for another user in the same session.
    SeDelegateSessionUserImpersonatePrivilege,
}

impl Privilege {
    /// The privileges of a standard user's token. Only
    /// `SeChangeNotifyPrivilege` is enabled by default.
    pub const STANDARD_USER: [Self; 5] = [
        Self::SeChangeNotifyPrivilege,
        Self::SeShutdownPrivilege,
        Self::SeUndockPrivilege,
        Self::SeIncreaseWorkingSetPrivilege,
        Self::SeTimeZonePrivilege,
    ];

    /// The privileges an administrator's full token adds to a standard one.
    pub const ADMIN_ADDED: [Self; 19] = [
        Self::SeIncreaseQuotaPrivilege,
        Self::SeSecurityPrivilege,
        Self::SeTakeOwnershipPrivilege,
        Self::SeLoadDriverPrivilege,
        Self::SeSystemProfilePrivilege,
        Self::SeSystemtimePrivilege,
        Self::SeProfileSingleProcessPrivilege,
        Self::SeIncreaseBasePriorityPrivilege,
        Self::SeCreatePagefilePrivilege,
        Self::SeBackupPrivilege,
        Self::SeRestorePrivilege,
        Self::SeDebugPrivilege,
        Self::SeSystemEnvironmentPrivilege,
        Self::SeRemoteShutdownPrivilege,
        Self::SeManageVolumePrivilege,
        Self::SeImpersonatePrivilege,
        Self::SeCreateGlobalPrivilege,
        Self::SeCreateSymbolicLinkPrivilege,
        Self::SeDelegateSessionUserImpersonatePrivilege,
    ];

    /// The privileges `reduced_admin` removes from a full administrator
    /// token: debug, driver load, and the privileges that bypass object
    /// security or reach firmware, so a compromised elevated tool has less
    /// power.
    pub const REDUCED_ADMIN_REMOVED: [Self; 6] = [
        Self::SeDebugPrivilege,
        Self::SeLoadDriverPrivilege,
        Self::SeTakeOwnershipPrivilege,
        Self::SeBackupPrivilege,
        Self::SeRestorePrivilege,
        Self::SeSystemEnvironmentPrivilege,
    ];
}

/// Whether a privilege present in a token is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeState {
    /// Present, but must be enabled before use.
    Disabled,
    /// Present and enabled.
    Enabled,
}

/// The token a profile starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenBase {
    /// The user's own standard (filtered) token, medium integrity.
    Standard,
    /// An administrator token without debug, driver-load and object-security
    /// bypass privileges, high integrity.
    ReducedAdmin,
    /// A full administrator token, high integrity.
    FullAdmin,
}

/// What a rule using a profile must also require. The elevation linter
/// ([`lint_rule`](super::rules::lint_rule)) rejects a rule that does not.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRequirements {
    /// The user must pass a multi-factor challenge.
    #[serde(default)]
    pub mfa: bool,
    /// The user must give a justification.
    #[serde(default)]
    pub justification: bool,
    /// The rule may only apply inside an audited developer-mode session (#163).
    #[serde(default)]
    pub dev_mode_session: bool,
    /// The rule must set a `run_duration_limit`.
    #[serde(default)]
    pub run_duration_limit: bool,
    /// The longest `run_duration_limit` allowed, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_run_duration_secs: Option<u64>,
    /// Device groups the rule must require membership of.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_groups: Vec<String>,
}

/// An access token profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenProfile {
    /// The profile name, unique among profiles.
    pub name: String,
    /// What the profile is for.
    pub description: String,
    /// The token it starts from.
    pub base: TokenBase,
    /// The integrity level of the token.
    #[serde(with = "integrity_serde")]
    pub integrity: IntegrityLevel,
    /// Privileges added to the base token, enabled.
    #[serde(default)]
    pub add_privileges: BTreeSet<Privilege>,
    /// Group SIDs added to the base token. The Administrators SID is never
    /// added as a group: administrator rights come from [`Self::base`]
    /// alone, and [`Self::build`] drops it here.
    #[serde(default)]
    pub add_groups: BTreeSet<String>,
    /// Group SIDs a rule may choose to add (for example the performance-log
    /// users group for `dev_profiler`). The Administrators SID is dropped
    /// here too.
    #[serde(default)]
    pub optional_groups: BTreeSet<String>,
    /// What any rule using this profile must require.
    #[serde(default)]
    pub requirements: ProfileRequirements,
    /// The risk of granting this profile, for the exception register.
    pub risk: RiskLevel,
}

/// Serialises an [`IntegrityLevel`] by its criterion name.
pub(crate) mod integrity_serde {
    use serde::{Deserialize as _, Deserializer, Serializer};

    use crate::context::IntegrityLevel;

    pub(crate) fn serialize<S: Serializer>(
        level: &IntegrityLevel,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.serialize_str(level.as_str())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<IntegrityLevel, D::Error> {
        let name = String::deserialize(d)?;
        IntegrityLevel::from_name(&name)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown integrity level `{name}`")))
    }
}

/// The token a profile produces, for assertions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TokenSpec {
    /// The integrity level.
    #[serde(with = "integrity_serde")]
    pub integrity: IntegrityLevel,
    /// Whether the Administrators group is present and usable (not deny-only).
    pub administrators: bool,
    /// Every privilege present, with whether it is enabled.
    pub privileges: BTreeMap<Privilege, PrivilegeState>,
    /// Group SIDs added beyond the user's own groups.
    pub added_groups: BTreeSet<String>,
}

impl TokenSpec {
    /// The user's own standard token.
    #[must_use]
    pub fn standard() -> Self {
        let mut privileges = BTreeMap::new();
        for p in Privilege::STANDARD_USER {
            privileges.insert(p, PrivilegeState::Disabled);
        }
        privileges.insert(Privilege::SeChangeNotifyPrivilege, PrivilegeState::Enabled);
        Self {
            integrity: IntegrityLevel::Medium,
            administrators: false,
            privileges,
            added_groups: BTreeSet::new(),
        }
    }

    /// Whether `privilege` is present and enabled.
    #[must_use]
    pub fn has_enabled(&self, privilege: Privilege) -> bool {
        self.privileges.get(&privilege) == Some(&PrivilegeState::Enabled)
    }

    /// Whether `privilege` is present at all.
    #[must_use]
    pub fn has(&self, privilege: Privilege) -> bool {
        self.privileges.contains_key(&privilege)
    }

    /// Whether this is exactly the user's standard token.
    #[must_use]
    pub fn is_standard(&self) -> bool {
        *self == Self::standard()
    }
}

impl TokenProfile {
    /// The token this profile produces. `with_optional_groups` adds the
    /// profile's optional groups too.
    #[must_use]
    pub fn build(&self, with_optional_groups: bool) -> TokenSpec {
        let mut token = TokenSpec::standard();
        match self.base {
            TokenBase::Standard => {}
            TokenBase::ReducedAdmin | TokenBase::FullAdmin => {
                token.administrators = true;
                for p in Privilege::ADMIN_ADDED {
                    token.privileges.insert(p, PrivilegeState::Disabled);
                }
                if self.base == TokenBase::ReducedAdmin {
                    for p in Privilege::REDUCED_ADMIN_REMOVED {
                        token.privileges.remove(&p);
                    }
                }
            }
        }
        for p in &self.add_privileges {
            token.privileges.insert(*p, PrivilegeState::Enabled);
        }
        token.integrity = self.integrity;
        let optional = self.optional_groups.iter().filter(|_| with_optional_groups);
        token.added_groups = self
            .add_groups
            .iter()
            .chain(optional)
            .filter(|sid| !is_administrators_sid(sid))
            .cloned()
            .collect();
        token
    }

    /// Whether the profile lists the Administrators SID among its added or
    /// optional groups. [`Self::build`] ignores it; the linter reports it
    /// ([`LintCode::AdministratorsGroupInProfile`](super::rules::LintCode)).
    #[must_use]
    pub fn lists_administrators_group(&self) -> bool {
        self.add_groups
            .iter()
            .chain(&self.optional_groups)
            .any(|sid| is_administrators_sid(sid))
    }

    /// Whether the token this profile builds carries administrator rights.
    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.base != TokenBase::Standard
    }
}

/// Whether `sid` is the Administrators SID (SIDs compare case-insensitively).
fn is_administrators_sid(sid: &str) -> bool {
    sid.trim().eq_ignore_ascii_case(ADMINISTRATORS_SID)
}

fn profile(
    name: &str,
    description: &str,
    base: TokenBase,
    integrity: IntegrityLevel,
    add: &[Privilege],
    risk: RiskLevel,
) -> TokenProfile {
    TokenProfile {
        name: name.to_owned(),
        description: description.to_owned(),
        base,
        integrity,
        add_privileges: add.iter().copied().collect(),
        add_groups: BTreeSet::new(),
        optional_groups: BTreeSet::new(),
        requirements: ProfileRequirements::default(),
        risk,
    }
}

/// The names of every built-in profile, in a stable order.
pub const BUILTIN_PROFILE_NAMES: [&str; 8] = [
    "standard",
    "reduced_admin",
    "full_admin",
    "dev_debugger",
    "dev_debugger_high",
    "dev_profiler",
    "dev_symlink",
    "dev_kernel_tools",
];

/// Every built-in profile, in [`BUILTIN_PROFILE_NAMES`] order.
#[must_use]
pub fn builtin_profiles() -> Vec<TokenProfile> {
    use IntegrityLevel::{High, Medium};
    use Privilege::{
        SeCreateSymbolicLinkPrivilege, SeDebugPrivilege, SeLoadDriverPrivilege,
        SeProfileSingleProcessPrivilege, SeSystemProfilePrivilege,
    };
    use TokenBase::{FullAdmin, ReducedAdmin, Standard};

    let standard = profile(
        "standard",
        "The user's standard token.",
        Standard,
        Medium,
        &[],
        RiskLevel::Low,
    );
    let reduced_admin = profile(
        "reduced_admin",
        "Administrator without debug, driver-load or object-security bypass privileges.",
        ReducedAdmin,
        High,
        &[],
        RiskLevel::Medium,
    );
    let full_admin = profile(
        "full_admin",
        "A full administrator token, including the driver-load privilege.",
        FullAdmin,
        High,
        &[],
        RiskLevel::High,
    );

    let dev_debugger = profile(
        "dev_debugger",
        "Standard token plus the debug privilege, medium integrity, no Administrators group: \
         user-mode debuggers attaching to processes the debug privilege allows.",
        Standard,
        Medium,
        &[SeDebugPrivilege],
        RiskLevel::Medium,
    );

    let mut dev_debugger_high = profile(
        "dev_debugger_high",
        "reduced_admin plus the debug privilege, high integrity: debugging elevated processes.",
        ReducedAdmin,
        High,
        &[SeDebugPrivilege],
        RiskLevel::High,
    );
    dev_debugger_high.requirements.mfa = true;

    let mut dev_profiler = profile(
        "dev_profiler",
        "Standard token plus the system and single-process profiling privileges.",
        Standard,
        Medium,
        &[SeSystemProfilePrivilege, SeProfileSingleProcessPrivilege],
        RiskLevel::Low,
    );
    dev_profiler
        .optional_groups
        .insert(PERFORMANCE_LOG_USERS_SID.to_owned());

    let dev_symlink = profile(
        "dev_symlink",
        "Standard token plus the symbolic-link privilege, for build tools when the OS \
         developer setting is off. Prefer the governed developer-mode toggle. Low priority.",
        Standard,
        Medium,
        &[SeCreateSymbolicLinkPrivilege],
        RiskLevel::Low,
    );

    let mut dev_kernel_tools = profile(
        "dev_kernel_tools",
        "full_admin (with the driver-load privilege) for kernel and driver tooling only.",
        FullAdmin,
        High,
        &[SeLoadDriverPrivilege],
        RiskLevel::Critical,
    );
    dev_kernel_tools.requirements = ProfileRequirements {
        mfa: true,
        justification: true,
        dev_mode_session: true,
        run_duration_limit: true,
        max_run_duration_secs: Some(8 * 3600),
        device_groups: vec![DRIVER_DEV_GROUP.to_owned()],
    };

    vec![
        standard,
        reduced_admin,
        full_admin,
        dev_debugger,
        dev_debugger_high,
        dev_profiler,
        dev_symlink,
        dev_kernel_tools,
    ]
}

/// A set of profiles by name: the built-ins plus any custom ones (#150).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileSet {
    profiles: BTreeMap<String, TokenProfile>,
}

impl ProfileSet {
    /// The built-in profiles.
    #[must_use]
    pub fn builtin() -> Self {
        let mut set = Self::default();
        for p in builtin_profiles() {
            set.profiles.insert(p.name.clone(), p);
        }
        set
    }

    /// Adds or replaces a custom profile. A custom profile cannot replace a
    /// built-in one; it returns `false` and leaves the set unchanged.
    pub fn insert_custom(&mut self, profile: TokenProfile) -> bool {
        if BUILTIN_PROFILE_NAMES.contains(&profile.name.as_str()) {
            return false;
        }
        self.profiles.insert(profile.name.clone(), profile);
        true
    }

    /// The profile named `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&TokenProfile> {
        self.profiles.get(name)
    }

    /// Every profile, by name.
    pub fn iter(&self) -> impl Iterator<Item = &TokenProfile> {
        self.profiles.values()
    }
}
