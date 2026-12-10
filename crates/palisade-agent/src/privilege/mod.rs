//! Local administrator removal, privileged-group protection and
//! privileged-account hygiene (#161).
//!
//! The pieces, each testable on any OS with [`mock::MockAccounts`]:
//!
//! - [`LocalAccounts`], the seam to the OS: list, add and remove local
//!   group members, read and disable local users. On Windows it is
//!   [`windows::NetApiAccounts`] (the network management API).
//! - [`plan`]: from the policy and the current membership, the exact
//!   change list. `report_only` stops here and reports it (the "backup
//!   report").
//! - [`journal`]: an append-only, MAC-sealed record of every snapshot and
//!   change, so membership can be restored exactly and a crash mid-sweep is
//!   reconciled on the next start.
//! - [`sweep`]: applies a plan through [`LocalAccounts`], journalling before
//!   each change, and emits `privilege.admin_removed` /
//!   `privilege.admin_restored` events with the membership before and after.
//! - [`guard`]: detect-and-revert protection of the privileged groups and of
//!   local account creation (`privilege.group_change_reverted`).
//! - [`hygiene`]: verification evidence for ISM-1647, ISM-1648 and ISM-1685.
//!
//! # Safeguards that the policy cannot turn off
//!
//! - The built-in Administrator account (RID 500) is never removed.
//! - The break-glass account, the Palisade ephemeral elevation accounts
//!   (#158, named `palisade-elev-*`), the device's own `SYSTEM` and the
//!   domain's `Domain Admins` (unless `preserve_domain_admins` is off) are
//!   never removed.
//! - At least one recovery principal stays in `Administrators`: a sweep that
//!   would leave none removes nothing and reports why.
//! - `builtin_admin: disable` only disables RID 500 once a recovery path is
//!   verified (an OS-native local administrator password solution, or a
//!   preserved directory principal staying in `Administrators`).
//!
//! # Tokens
//!
//! Removing a signed-in user from `Administrators` does not change the
//! token they already have: their running processes keep administrative
//! rights until they sign out. The sweep therefore notifies them
//! (`notify_logoff`), and can sign them out after a delay or end their
//! elevated processes, as the policy says.

#![forbid(unsafe_code)]

pub mod controller;
pub mod guard;
pub mod hygiene;
pub mod journal;
#[cfg(any(test, feature = "test-util"))]
pub mod mock;
#[cfg(windows)]
pub mod os_ids;
pub mod plan;
pub mod principal;
pub mod subsystem;
pub mod sweep;
#[cfg(windows)]
pub mod windows;

use std::fmt;

/// The RID of the built-in Administrator account.
pub const BUILTIN_ADMIN_RID: u32 = 500;
/// The RID of the domain's `Domain Admins` group.
pub const DOMAIN_ADMINS_RID: u32 = 512;
/// The name prefix of the Palisade ephemeral elevation accounts (#158).
pub const EPHEMERAL_ACCOUNT_PREFIX: &str = "palisade-elev-";

/// Why an account operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    /// The group or account does not exist.
    NotFound(String),
    /// The caller lacks the rights.
    AccessDenied(String),
    /// Any other OS failure.
    Os(String),
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::AccessDenied(m) => write!(f, "access denied: {m}"),
            Self::Os(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for AccountError {}

/// The kind of account a SID names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccountKind {
    /// A user account (local or directory).
    User,
    /// A group (local alias, directory or cloud-directory group).
    Group,
    /// A well-known principal such as `SYSTEM` or `INTERACTIVE`.
    WellKnown,
    /// A SID nothing resolves (a deleted account, or a directory that
    /// cannot be reached).
    Unknown,
}

/// One member of a local group.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Member {
    /// Canonical SID text.
    pub sid: String,
    /// `DOMAIN\name`, when it resolves.
    pub name: Option<String>,
    /// What it is.
    pub kind: AccountKind,
}

/// A local user account, for hygiene and for the RID-500 checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalUser {
    /// Canonical SID text.
    pub sid: String,
    /// The account name.
    pub name: String,
    /// Whether the account is enabled.
    pub enabled: bool,
    /// When the account last signed in, UTC seconds; `None` if never.
    pub last_logon: Option<i64>,
    /// When the password was last set, UTC seconds.
    pub password_last_set: Option<i64>,
    /// Whether the password never expires.
    pub password_never_expires: bool,
}

/// The OS seam for local groups and users. Every SID is canonical text.
pub trait LocalAccounts: Send + Sync {
    /// The direct members of the local group `group` (a SID, or a name).
    ///
    /// # Errors
    ///
    /// [`AccountError::NotFound`] if there is no such local group.
    fn members(&self, group: &str) -> Result<Vec<Member>, AccountError>;
    /// Adds `member` (a SID) to `group`. Already a member is success.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn add_member(&self, group: &str, member: &str) -> Result<(), AccountError>;
    /// Removes `member` (a SID) from `group`. Not a member is success.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn remove_member(&self, group: &str, member: &str) -> Result<(), AccountError>;
    /// The local user accounts.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn users(&self) -> Result<Vec<LocalUser>, AccountError>;
    /// Enables or disables the local user `sid`.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn set_enabled(&self, sid: &str, enabled: bool) -> Result<(), AccountError>;
    /// The SID of this computer's account domain (`S-1-5-21-a-b-c`), whose
    /// RID 500 is the built-in Administrator.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn machine_domain_sid(&self) -> Result<String, AccountError>;
    /// The SID of the device's directory domain, if it is joined to one.
    fn joined_domain_sid(&self) -> Option<String>;
    /// The device's host name.
    fn host_name(&self) -> String;
    /// The interactive sessions of `user_sid` that are signed in now.
    fn sessions_of(&self, user_sid: &str) -> Vec<u32>;
    /// Shows `text` in session `session`. Best effort.
    fn notify_session(&self, session: u32, title: &str, text: &str) -> bool;
    /// Signs session `session` out. Best effort.
    fn logoff_session(&self, session: u32) -> bool;
    /// Ends the elevated processes of `user_sid`, returning how many.
    fn kill_elevated_processes(&self, user_sid: &str) -> usize;
}

/// The last sub-authority (RID) of `sid`, if it has one.
#[must_use]
pub fn rid(sid: &str) -> Option<u32> {
    let mut parts = sid.split('-');
    if !parts.next()?.eq_ignore_ascii_case("s") || parts.clone().count() < 3 {
        return None;
    }
    parts.next_back()?.parse().ok()
}

/// `sid` without its RID: the domain it belongs to.
#[must_use]
pub fn domain_of(sid: &str) -> Option<&str> {
    sid.rsplit_once('-').map(|(domain, _)| domain)
}

/// Whether `sid` is a cloud-directory principal (`S-1-12-1-…`), handled
/// like a directory group or user.
#[must_use]
pub fn is_cloud_sid(sid: &str) -> bool {
    sid.starts_with("S-1-12-1-")
}

/// Fixed time source for the subsystem, in UTC seconds.
pub trait Now: Send + Sync {
    /// UTC seconds now.
    fn now_secs(&self) -> i64;
}

impl<C: palisade_core::platform::Clock + Send + Sync> Now for C {
    fn now_secs(&self) -> i64 {
        self.now_utc().unix_secs()
    }
}

#[cfg(test)]
mod tests;
