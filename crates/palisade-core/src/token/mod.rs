//! Access token profile types and Windows `Se*` privilege catalogue (#150).
//!
//! This module defines the shared, `no_std`-compatible data model for access
//! token profiles:
//!
//! - [`privileges`]: the complete 35-entry Windows `Se*` privilege catalogue,
//!   risk classification, documentation table, and four-state [`PrivilegePolicy`].
//! - [`profile`]: the declarative [`TokenProfile`] schema, group targets and
//!   attributes, integrity levels, token ownership, default DACL, mandatory
//!   policy, and anti-injection [`ProcessProtection`].

pub mod privileges;
pub mod profile;

#[cfg(test)]
mod tests;

pub use privileges::{
    PrivilegeDoc, PrivilegePolicy, PrivilegeRisk, PrivilegeState, WindowsPrivilege,
};
pub use profile::{
    ACCOUNT_OPERATORS_SID, ADMINISTRATORS_SID, AUTHENTICATED_USERS_SID, BACKUP_OPERATORS_SID,
    CRYPTOGRAPHIC_OPERATORS_SID, DefaultDacl, EVENT_LOG_READERS_SID, EVERYONE_SID, GroupAttributes,
    GroupEntry, GroupTarget, HYPER_V_ADMINISTRATORS_SID, INTERACTIVE_SID, IntegrityLevel,
    LOCAL_SERVICE_SID, LOCAL_SYSTEM_SID, MAX_GROUP_ENTRIES, MAX_PROFILES_PER_POLICY,
    MandatoryPolicy, NETWORK_CONFIGURATION_OPERATORS_SID, NETWORK_SERVICE_SID, OWNER_RIGHTS_SID,
    PERFORMANCE_LOG_USERS_SID, PERFORMANCE_MONITOR_USERS_SID, POWER_USERS_SID, PRINCIPAL_SELF_SID,
    PRINT_OPERATORS_SID, PRIVILEGED_LOCAL_GROUP_SIDS, ProcessAccessRight, ProcessProtection,
    REMOTE_DESKTOP_USERS_SID, REPLICATOR_SID, SERVER_OPERATORS_SID, TokenOwner, TokenProfile,
    TokenProfileBase, TokenProfileId, USERS_SID, WellKnownGroup, is_logon_sid,
    is_privileged_local_group_sid, is_valid_sid_syntax,
};
