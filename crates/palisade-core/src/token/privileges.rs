//! Complete Windows `Se*` access token privilege catalogue and four-state policy model (#150).
//!
//! Windows access tokens carry a set of named privileges (`Se*Privilege`). Each
//! privilege in a [`PrivilegePolicy`] can be placed in one of four states
//! ([`PrivilegeState`]):
//!
//! - [`PrivilegeState::NoChange`]: preserve whatever the base token has.
//! - [`PrivilegeState::Enabled`]: ensure the privilege is present and enabled.
//! - [`PrivilegeState::Disabled`]: ensure the privilege is present but disabled.
//! - [`PrivilegeState::Removed`]: irreversibly remove the privilege so it is absent.
//!
//! Setting [`PrivilegePolicy::clear_all_first`] strips every privilege from the
//! base token before applying the per-privilege overrides in
//! [`PrivilegePolicy::entries`].

use alloc::collections::BTreeMap;
use core::fmt;
use core::str::FromStr;

use crate::ParseError;

/// The four-state transition for a single privilege in a token profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PrivilegeState {
    /// Leave the privilege unchanged from the base token.
    #[default]
    NoChange,
    /// Ensure the privilege is present and enabled (`SE_PRIVILEGE_ENABLED`).
    Enabled,
    /// Ensure the privilege is present and disabled.
    Disabled,
    /// Irreversibly remove the privilege (`SE_PRIVILEGE_REMOVED`); absent from the token.
    Removed,
}

impl PrivilegeState {
    /// Every privilege state, in declaration order.
    pub const ALL: [Self; 4] = [Self::NoChange, Self::Enabled, Self::Disabled, Self::Removed];

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoChange => "no_change",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Removed => "removed",
        }
    }
}

impl fmt::Display for PrivilegeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PrivilegeState {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "no_change" => Ok(Self::NoChange),
            "enabled" => Ok(Self::Enabled),
            "disabled" => Ok(Self::Disabled),
            "removed" => Ok(Self::Removed),
            _ => Err(ParseError(
                "expected one of: no_change, enabled, disabled, removed",
            )),
        }
    }
}

/// Risk classification of a Windows access token privilege.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PrivilegeRisk {
    /// Routine user or performance-measurement privilege with narrow blast radius.
    Low,
    /// Administrative privilege that alters system state, logs, or object namespaces.
    Medium,
    /// High-risk privilege enabling credential theft, kernel code execution,
    /// DACL/integrity bypass, or arbitrary impersonation/token minting.
    High,
}

impl PrivilegeRisk {
    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for PrivilegeRisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete catalogue of the 35 standard Windows `Se*` access token privileges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WindowsPrivilege {
    /// Replace a process-level token (`SE_ASSIGNPRIMARYTOKEN_NAME`).
    SeAssignPrimaryTokenPrivilege,
    /// Generate security audit log entries (`SE_AUDIT_NAME`).
    SeAuditPrivilege,
    /// Back up files and directories, bypassing read ACLs (`SE_BACKUP_NAME`).
    SeBackupPrivilege,
    /// Bypass traverse checking (`SE_CHANGE_NOTIFY_NAME`).
    SeChangeNotifyPrivilege,
    /// Create global kernel objects (`SE_CREATE_GLOBAL_NAME`).
    SeCreateGlobalPrivilege,
    /// Create a pagefile (`SE_CREATE_PAGEFILE_NAME`).
    SeCreatePagefilePrivilege,
    /// Create permanent shared kernel objects (`SE_CREATE_PERMANENT_NAME`).
    SeCreatePermanentPrivilege,
    /// Create symbolic links (`SE_CREATE_SYMBOLIC_LINK_NAME`).
    SeCreateSymbolicLinkPrivilege,
    /// Create a primary or impersonation token object (`SE_CREATE_TOKEN_NAME`).
    SeCreateTokenPrivilege,
    /// Debug programs, bypassing process DACLs (`SE_DEBUG_NAME`).
    SeDebugPrivilege,
    /// Obtain an impersonation token for another user in the same session.
    SeDelegateSessionUserImpersonatePrivilege,
    /// Enable computer and user accounts to be trusted for delegation (`SE_ENABLE_DELEGATION_NAME`).
    SeEnableDelegationPrivilege,
    /// Impersonate a client after authentication (`SE_IMPERSONATE_NAME`).
    SeImpersonatePrivilege,
    /// Increase scheduling priority (`SE_INC_BASE_PRIORITY_NAME`).
    SeIncreaseBasePriorityPrivilege,
    /// Adjust memory quotas for a process (`SE_INCREASE_QUOTA_NAME`).
    SeIncreaseQuotaPrivilege,
    /// Increase a process working set (`SE_INC_WORKING_SET_NAME`).
    SeIncreaseWorkingSetPrivilege,
    /// Load and unload kernel-mode device drivers (`SE_LOAD_DRIVER_NAME`).
    SeLoadDriverPrivilege,
    /// Lock pages in physical memory (`SE_LOCK_MEMORY_NAME`).
    SeLockMemoryPrivilege,
    /// Add workstations to an Active Directory domain (`SE_MACHINE_ACCOUNT_NAME`).
    SeMachineAccountPrivilege,
    /// Perform volume maintenance tasks (`SE_MANAGE_VOLUME_NAME`).
    SeManageVolumePrivilege,
    /// Profile single process performance (`SE_PROF_SINGLE_PROCESS_NAME`).
    SeProfileSingleProcessPrivilege,
    /// Modify an object's mandatory integrity label (`SE_RELABEL_NAME`).
    SeRelabelPrivilege,
    /// Force shutdown from a remote system (`SE_REMOTE_SHUTDOWN_NAME`).
    SeRemoteShutdownPrivilege,
    /// Restore files and directories, bypassing write ACLs (`SE_RESTORE_NAME`).
    SeRestorePrivilege,
    /// Manage auditing and the security event log (`SE_SECURITY_NAME`).
    SeSecurityPrivilege,
    /// Shut down the local system (`SE_SHUTDOWN_NAME`).
    SeShutdownPrivilege,
    /// Synchronise directory service data (`SE_SYNC_AGENT_NAME`).
    SeSyncAgentPrivilege,
    /// Modify firmware environment variables (`SE_SYSTEM_ENVIRONMENT_NAME`).
    SeSystemEnvironmentPrivilege,
    /// Profile system-wide performance (`SE_SYSTEM_PROFILE_NAME`).
    SeSystemProfilePrivilege,
    /// Change the system clock (`SE_SYSTEMTIME_NAME`).
    SeSystemtimePrivilege,
    /// Take ownership of files or other securable objects (`SE_TAKE_OWNERSHIP_NAME`).
    SeTakeOwnershipPrivilege,
    /// Act as part of the operating system (`SE_TCB_NAME`).
    SeTcbPrivilege,
    /// Change the system time zone (`SE_TIME_ZONE_NAME`).
    SeTimeZonePrivilege,
    /// Access Credential Manager as a trusted caller (`SE_TRUSTED_CREDMAN_ACCESS_NAME`).
    SeTrustedCredManAccessPrivilege,
    /// Remove the computer from a docking station (`SE_UNDOCK_NAME`).
    SeUndockPrivilege,
}

/// Documentation and risk metadata for one [`WindowsPrivilege`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivilegeDoc {
    /// The privilege enum variant.
    pub privilege: WindowsPrivilege,
    /// Exact Windows OS constant string (e.g. `"SeDebugPrivilege"`).
    pub os_name: &'static str,
    /// One-line description of what Windows allows holders to do.
    pub summary: &'static str,
    /// Risk tier used by the policy linter and documentation views.
    pub risk: PrivilegeRisk,
    /// Security rationale explaining why the privilege is classified at [`Self::risk`].
    pub rationale: &'static str,
}

impl WindowsPrivilege {
    /// Complete catalogue of all 35 Windows `Se*` privileges, sorted alphabetically.
    pub const ALL: [Self; 35] = [
        Self::SeAssignPrimaryTokenPrivilege,
        Self::SeAuditPrivilege,
        Self::SeBackupPrivilege,
        Self::SeChangeNotifyPrivilege,
        Self::SeCreateGlobalPrivilege,
        Self::SeCreatePagefilePrivilege,
        Self::SeCreatePermanentPrivilege,
        Self::SeCreateSymbolicLinkPrivilege,
        Self::SeCreateTokenPrivilege,
        Self::SeDebugPrivilege,
        Self::SeDelegateSessionUserImpersonatePrivilege,
        Self::SeEnableDelegationPrivilege,
        Self::SeImpersonatePrivilege,
        Self::SeIncreaseBasePriorityPrivilege,
        Self::SeIncreaseQuotaPrivilege,
        Self::SeIncreaseWorkingSetPrivilege,
        Self::SeLoadDriverPrivilege,
        Self::SeLockMemoryPrivilege,
        Self::SeMachineAccountPrivilege,
        Self::SeManageVolumePrivilege,
        Self::SeProfileSingleProcessPrivilege,
        Self::SeRelabelPrivilege,
        Self::SeRemoteShutdownPrivilege,
        Self::SeRestorePrivilege,
        Self::SeSecurityPrivilege,
        Self::SeShutdownPrivilege,
        Self::SeSyncAgentPrivilege,
        Self::SeSystemEnvironmentPrivilege,
        Self::SeSystemProfilePrivilege,
        Self::SeSystemtimePrivilege,
        Self::SeTakeOwnershipPrivilege,
        Self::SeTcbPrivilege,
        Self::SeTimeZonePrivilege,
        Self::SeTrustedCredManAccessPrivilege,
        Self::SeUndockPrivilege,
    ];

    /// The 11 high-risk privileges flagged by the policy linter (#150).
    pub const HIGH_RISK: [Self; 11] = [
        Self::SeDebugPrivilege,
        Self::SeLoadDriverPrivilege,
        Self::SeTcbPrivilege,
        Self::SeCreateTokenPrivilege,
        Self::SeAssignPrimaryTokenPrivilege,
        Self::SeImpersonatePrivilege,
        Self::SeTakeOwnershipPrivilege,
        Self::SeRestorePrivilege,
        Self::SeBackupPrivilege,
        Self::SeManageVolumePrivilege,
        Self::SeRelabelPrivilege,
    ];

    /// The 5 privileges present in a standard user's filtered token.
    /// Only [`Self::SeChangeNotifyPrivilege`] is enabled by default.
    pub const STANDARD_USER: [Self; 5] = [
        Self::SeChangeNotifyPrivilege,
        Self::SeShutdownPrivilege,
        Self::SeUndockPrivilege,
        Self::SeIncreaseWorkingSetPrivilege,
        Self::SeTimeZonePrivilege,
    ];

    /// The 19 additional privileges carried by a full local administrator token.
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

    /// The 6 high-risk privileges removed by the default `reduced_admin` profile (#150).
    pub const REDUCED_ADMIN_REMOVED: [Self; 6] = [
        Self::SeDebugPrivilege,
        Self::SeLoadDriverPrivilege,
        Self::SeTcbPrivilege,
        Self::SeCreateTokenPrivilege,
        Self::SeAssignPrimaryTokenPrivilege,
        Self::SeImpersonatePrivilege,
    ];

    /// Documentation and risk classification table for all 35 Windows privileges.
    pub const CATALOGUE: [PrivilegeDoc; 35] = [
        PrivilegeDoc {
            privilege: Self::SeAssignPrimaryTokenPrivilege,
            os_name: "SeAssignPrimaryTokenPrivilege",
            summary: "Replace a process-level access token.",
            risk: PrivilegeRisk::High,
            rationale: "Allows launching processes under another security context, enabling SYSTEM escalation.",
        },
        PrivilegeDoc {
            privilege: Self::SeAuditPrivilege,
            os_name: "SeAuditPrivilege",
            summary: "Generate security audit log entries.",
            risk: PrivilegeRisk::Medium,
            rationale: "Can flood or spoof Security event log entries to obscure attacker activity.",
        },
        PrivilegeDoc {
            privilege: Self::SeBackupPrivilege,
            os_name: "SeBackupPrivilege",
            summary: "Back up files and directories regardless of read DACLs.",
            risk: PrivilegeRisk::High,
            rationale: "Bypasses NTFS read ACLs, allowing extraction of SAM, SYSTEM, and NTDS credential hives.",
        },
        PrivilegeDoc {
            privilege: Self::SeChangeNotifyPrivilege,
            os_name: "SeChangeNotifyPrivilege",
            summary: "Bypass traverse checking when walking directory paths.",
            risk: PrivilegeRisk::Low,
            rationale: "Granted and enabled on every standard user token; required by normal Win32 path access.",
        },
        PrivilegeDoc {
            privilege: Self::SeCreateGlobalPrivilege,
            os_name: "SeCreateGlobalPrivilege",
            summary: "Create named objects in the Global kernel namespace.",
            risk: PrivilegeRisk::Medium,
            rationale: "Can plant cross-session shared sections or synchronization objects.",
        },
        PrivilegeDoc {
            privilege: Self::SeCreatePagefilePrivilege,
            os_name: "SeCreatePagefilePrivilege",
            summary: "Create and resize system paging files.",
            risk: PrivilegeRisk::Medium,
            rationale: "Modifies low-level virtual memory configuration and disk layout.",
        },
        PrivilegeDoc {
            privilege: Self::SeCreatePermanentPrivilege,
            os_name: "SeCreatePermanentPrivilege",
            summary: "Create permanent shared objects in the kernel object directory.",
            risk: PrivilegeRisk::Medium,
            rationale: "Allows persisting kernel namespace objects across process lifetimes.",
        },
        PrivilegeDoc {
            privilege: Self::SeCreateSymbolicLinkPrivilege,
            os_name: "SeCreateSymbolicLinkPrivilege",
            summary: "Create NTFS file and directory symbolic links.",
            risk: PrivilegeRisk::Medium,
            rationale: "Can redirect privileged file operations if paired with writable directories.",
        },
        PrivilegeDoc {
            privilege: Self::SeCreateTokenPrivilege,
            os_name: "SeCreateTokenPrivilege",
            summary: "Create an arbitrary primary or impersonation access token.",
            risk: PrivilegeRisk::High,
            rationale: "Equivalent to full SYSTEM control; allows minting tokens with any SID and privilege set.",
        },
        PrivilegeDoc {
            privilege: Self::SeDebugPrivilege,
            os_name: "SeDebugPrivilege",
            summary: "Open and debug processes owned by any account, bypassing process DACLs.",
            risk: PrivilegeRisk::High,
            rationale: "Enables reading LSASS memory for credential extraction and injecting code into SYSTEM processes.",
        },
        PrivilegeDoc {
            privilege: Self::SeDelegateSessionUserImpersonatePrivilege,
            os_name: "SeDelegateSessionUserImpersonatePrivilege",
            summary: "Obtain an impersonation token for another user in the same session.",
            risk: PrivilegeRisk::Medium,
            rationale: "Permits impersonating same-session users without their credentials.",
        },
        PrivilegeDoc {
            privilege: Self::SeEnableDelegationPrivilege,
            os_name: "SeEnableDelegationPrivilege",
            summary: "Mark user and computer accounts as trusted for delegation.",
            risk: PrivilegeRisk::Medium,
            rationale: "Can enable Kerberos delegation abuse in Active Directory environments.",
        },
        PrivilegeDoc {
            privilege: Self::SeImpersonatePrivilege,
            os_name: "SeImpersonatePrivilege",
            summary: "Impersonate a client token after authentication.",
            risk: PrivilegeRisk::High,
            rationale: "Commonly abused via coerced authentication to escalate from service or admin to SYSTEM.",
        },
        PrivilegeDoc {
            privilege: Self::SeIncreaseBasePriorityPrivilege,
            os_name: "SeIncreaseBasePriorityPrivilege",
            summary: "Raise process base scheduling priority class.",
            risk: PrivilegeRisk::Low,
            rationale: "Only affects CPU scheduling priority; worst impact is local CPU starvation.",
        },
        PrivilegeDoc {
            privilege: Self::SeIncreaseQuotaPrivilege,
            os_name: "SeIncreaseQuotaPrivilege",
            summary: "Adjust memory and handle quotas assigned to a process.",
            risk: PrivilegeRisk::Medium,
            rationale: "Required alongside token assignment when creating processes with custom tokens.",
        },
        PrivilegeDoc {
            privilege: Self::SeIncreaseWorkingSetPrivilege,
            os_name: "SeIncreaseWorkingSetPrivilege",
            summary: "Adjust the working set size of a process.",
            risk: PrivilegeRisk::Low,
            rationale: "Granted to standard users by default; limited to local memory-management tuning.",
        },
        PrivilegeDoc {
            privilege: Self::SeLoadDriverPrivilege,
            os_name: "SeLoadDriverPrivilege",
            summary: "Load and unload kernel-mode device drivers.",
            risk: PrivilegeRisk::High,
            rationale: "Allows loading vulnerable signed drivers to achieve arbitrary kernel read/write and bypass controls.",
        },
        PrivilegeDoc {
            privilege: Self::SeLockMemoryPrivilege,
            os_name: "SeLockMemoryPrivilege",
            summary: "Lock virtual memory pages in physical RAM.",
            risk: PrivilegeRisk::Medium,
            rationale: "Allows pinning large memory allocations so the kernel cannot page them out.",
        },
        PrivilegeDoc {
            privilege: Self::SeMachineAccountPrivilege,
            os_name: "SeMachineAccountPrivilege",
            summary: "Join workstations to an Active Directory domain.",
            risk: PrivilegeRisk::Medium,
            rationale: "Allows creating computer accounts in the directory, which can aid relay attacks.",
        },
        PrivilegeDoc {
            privilege: Self::SeManageVolumePrivilege,
            os_name: "SeManageVolumePrivilege",
            summary: "Perform raw NTFS volume maintenance operations.",
            risk: PrivilegeRisk::High,
            rationale: "Permits raw volume handle access that can bypass NTFS file ACLs and read/modify protected files.",
        },
        PrivilegeDoc {
            privilege: Self::SeProfileSingleProcessPrivilege,
            os_name: "SeProfileSingleProcessPrivilege",
            summary: "Collect performance profiling samples for a single process.",
            risk: PrivilegeRisk::Low,
            rationale: "Used by developer performance profilers; does not grant write access to other processes.",
        },
        PrivilegeDoc {
            privilege: Self::SeRelabelPrivilege,
            os_name: "SeRelabelPrivilege",
            summary: "Modify the mandatory integrity label (SACL) of an object.",
            risk: PrivilegeRisk::High,
            rationale: "Can lower mandatory integrity labels on protected objects to bypass mandatory integrity controls.",
        },
        PrivilegeDoc {
            privilege: Self::SeRemoteShutdownPrivilege,
            os_name: "SeRemoteShutdownPrivilege",
            summary: "Force a shutdown or restart from a remote system.",
            risk: PrivilegeRisk::Medium,
            rationale: "Allows disrupting host availability over the network.",
        },
        PrivilegeDoc {
            privilege: Self::SeRestorePrivilege,
            os_name: "SeRestorePrivilege",
            summary: "Restore files and directories regardless of write DACLs and set arbitrary owners.",
            risk: PrivilegeRisk::High,
            rationale: "Bypasses NTFS write ACLs, enabling modification of system binaries, services, and policy files.",
        },
        PrivilegeDoc {
            privilege: Self::SeSecurityPrivilege,
            os_name: "SeSecurityPrivilege",
            summary: "Manage auditing policies and read or clear the Security event log.",
            risk: PrivilegeRisk::Medium,
            rationale: "Permits reading SACLs and clearing or tampering with Security audit logs.",
        },
        PrivilegeDoc {
            privilege: Self::SeShutdownPrivilege,
            os_name: "SeShutdownPrivilege",
            summary: "Shut down or restart the local computer.",
            risk: PrivilegeRisk::Low,
            rationale: "Granted to interactive standard users on workstations by default.",
        },
        PrivilegeDoc {
            privilege: Self::SeSyncAgentPrivilege,
            os_name: "SeSyncAgentPrivilege",
            summary: "Read all directory objects and properties for directory synchronisation.",
            risk: PrivilegeRisk::Medium,
            rationale: "Grants broad read access to directory data on domain controllers.",
        },
        PrivilegeDoc {
            privilege: Self::SeSystemEnvironmentPrivilege,
            os_name: "SeSystemEnvironmentPrivilege",
            summary: "Modify UEFI/firmware environment variables.",
            risk: PrivilegeRisk::Medium,
            rationale: "Alters firmware boot entries and NVRAM variables outside the OS volume.",
        },
        PrivilegeDoc {
            privilege: Self::SeSystemProfilePrivilege,
            os_name: "SeSystemProfilePrivilege",
            summary: "Collect system-wide kernel and process performance samples.",
            risk: PrivilegeRisk::Low,
            rationale: "Read-only performance sampling; minor side-channel exposure of kernel addresses.",
        },
        PrivilegeDoc {
            privilege: Self::SeSystemtimePrivilege,
            os_name: "SeSystemtimePrivilege",
            summary: "Change the operating system wall-clock time.",
            risk: PrivilegeRisk::Medium,
            rationale: "Can disrupt certificate validity checks, Kerberos tickets, and audit log timestamps.",
        },
        PrivilegeDoc {
            privilege: Self::SeTakeOwnershipPrivilege,
            os_name: "SeTakeOwnershipPrivilege",
            summary: "Take ownership of files, registry keys, or other securable objects.",
            risk: PrivilegeRisk::High,
            rationale: "Taking ownership lets the holder rewrite DACLs on protected system files and registry keys.",
        },
        PrivilegeDoc {
            privilege: Self::SeTcbPrivilege,
            os_name: "SeTcbPrivilege",
            summary: "Act as part of the operating system (Trusted Computing Base).",
            risk: PrivilegeRisk::High,
            rationale: "Full operating system trust; can forge logon sessions and bypass virtually every security check.",
        },
        PrivilegeDoc {
            privilege: Self::SeTimeZonePrivilege,
            os_name: "SeTimeZonePrivilege",
            summary: "Change the local display time zone.",
            risk: PrivilegeRisk::Low,
            rationale: "Granted to standard users by default; does not change UTC system time.",
        },
        PrivilegeDoc {
            privilege: Self::SeTrustedCredManAccessPrivilege,
            os_name: "SeTrustedCredManAccessPrivilege",
            summary: "Access Credential Manager backup/restore APIs as a trusted caller.",
            risk: PrivilegeRisk::Medium,
            rationale: "Intended only for Winlogon/LSASS backup routines; broadens access to stored credentials.",
        },
        PrivilegeDoc {
            privilege: Self::SeUndockPrivilege,
            os_name: "SeUndockPrivilege",
            summary: "Eject a portable computer from its docking station.",
            risk: PrivilegeRisk::Low,
            rationale: "Granted to interactive standard users by default; no security boundary impact.",
        },
    ];

    /// The exact Windows OS constant name (e.g. `"SeDebugPrivilege"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.doc().os_name
    }

    /// The documentation and risk record for this privilege.
    #[must_use]
    pub const fn doc(self) -> &'static PrivilegeDoc {
        &Self::CATALOGUE[self as usize]
    }

    /// The risk classification of this privilege.
    #[must_use]
    pub const fn risk(self) -> PrivilegeRisk {
        self.doc().risk
    }

    /// Whether this privilege belongs to the high-risk set flagged by the linter.
    #[must_use]
    pub const fn is_high_risk(self) -> bool {
        matches!(self.risk(), PrivilegeRisk::High)
    }
}

impl fmt::Display for WindowsPrivilege {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WindowsPrivilege {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut i = 0;
        while i < Self::CATALOGUE.len() {
            if Self::CATALOGUE[i].os_name.as_bytes() == s.as_bytes() {
                return Ok(Self::CATALOGUE[i].privilege);
            }
            i += 1;
        }
        Err(ParseError("unknown Windows Se* privilege name"))
    }
}

/// Per-privilege overrides and optional strip-first behaviour for a [`super::TokenProfile`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PrivilegePolicy {
    /// When `true`, strip every existing privilege from the base token before
    /// applying [`Self::entries`].
    #[cfg_attr(feature = "serde", serde(default))]
    pub clear_all_first: bool,
    /// Explicit per-privilege state transitions.
    #[cfg_attr(feature = "serde", serde(default))]
    pub entries: BTreeMap<WindowsPrivilege, PrivilegeState>,
}

impl PrivilegePolicy {
    /// An empty privilege policy (`clear_all_first = false`, all privileges `NoChange`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            clear_all_first: false,
            entries: BTreeMap::new(),
        }
    }

    /// Sets [`Self::clear_all_first`] to `true`.
    #[must_use]
    pub const fn clear_all_first(mut self) -> Self {
        self.clear_all_first = true;
        self
    }

    /// Sets the desired [`PrivilegeState`] for `privilege`.
    #[must_use]
    pub fn with(mut self, privilege: WindowsPrivilege, state: PrivilegeState) -> Self {
        self.entries.insert(privilege, state);
        self
    }

    /// Returns the configured [`PrivilegeState`] for `privilege`, defaulting to
    /// [`PrivilegeState::NoChange`].
    #[must_use]
    pub fn state_for(&self, privilege: WindowsPrivilege) -> PrivilegeState {
        self.entries
            .get(&privilege)
            .copied()
            .unwrap_or(PrivilegeState::NoChange)
    }
}
