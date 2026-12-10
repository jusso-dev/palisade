//! Restrict administrative privileges: evaluators and evidence (#218).
//!
//! The evaluators read a [`RapSnapshot`]: the elevation events Palisade
//! recorded (E12), their approval and ticket records (E11, #203), local
//! Administrators group changes (#179, #207), per-host probe results (#210),
//! the directory feed (#204) and, when ingested, Security event 4624/4672
//! logons. Each returns a [`ControlResult`] for the ISM controls it covers.
//!
//! | Evaluator | Controls | What fails it |
//! |---|---|---|
//! | [`evaluate_elevation_approvals`] | ISM-1507 | an elevation that needs approval with no approval evidence, or a denied one |
//! | [`evaluate_audit_policy`] | ISM-1509, ISM-1650 | a host missing Success and Failure auditing for a required subcategory |
//! | [`evaluate_jit`] | ISM-1649 | session-wide group-membership elevation; a JIT grant with no time box |
//! | [`evaluate_least_privilege`] | ISM-1508 | standard users in local Administrators; an enabled built-in Administrator; privileged service accounts with interactive logon |
//! | [`evaluate_local_admin_credentials`] | ISM-1685 | a host without local admin password management |
//! | [`evaluate_privileged_mail`] | ISM-1175 | a privileged account with a mailbox or `mail` attribute |
//! | [`evaluate_inactivity`] | ISM-1648 | a privileged account inactive for more than 45 days |
//! | [`evaluate_revalidation`] | ISM-1647 | a privileged account not revalidated in 12 months |
//! | [`evaluate_platform_protections`] | ISM-1896, 1861, 1686, 1897 | a host with the protection off |
//! | [`evaluate_environment`] | ISM-1689, 1688, 1387 | a privileged account logging on to a workstation; the rest are **No visibility** |
//!
//! Controls Palisade cannot observe are **No visibility** and get a manual
//! attestation slot in the [`report`].
//!
//! # The 45-day computation
//!
//! The directory's replicated `lastLogonTimestamp` is only updated when the
//! previous value is more than about 14 days old, so it can lag the true last
//! logon by up to 14 days. When a domain controller's 4624 logons are
//! ingested, [`DirectoryAccount::last_logon_observed`] refines it and the later
//! of the two is used. Flags that rest on the replicated value alone, and fall
//! inside the imprecision band, say so.

#![forbid(unsafe_code)]

mod accounts;
pub mod demo;
mod elevation;
mod hosts;
pub mod report;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

pub use palisade_proto::events::ElevationMethod;
use palisade_proto::events::{Sha256Hex, Timestamp};
use serde::{Deserialize, Serialize};

pub use accounts::{
    AccountFlag, AccountRow, account_rows, evaluate_inactivity, evaluate_privileged_mail,
    evaluate_revalidation, is_privileged,
};
pub use elevation::{
    ApprovalLink, ElevationFilter, ElevationRow, JitSummary, PrivilegeOpsRow, SessionWideElevation,
    SessionWideOrigin, elevation_log, evaluate_elevation_approvals, evaluate_jit, jit_summary,
    privilege_monitoring, session_wide_elevations,
};
pub use hosts::{
    HostAdminRow, HostAuditRow, HostProtectionRow, REQUIRED_AUDIT, evaluate_audit_policy,
    evaluate_environment, evaluate_least_privilege, evaluate_local_admin_credentials,
    evaluate_platform_protections, host_admin_rows, host_audit_rows, host_protection_rows,
};

use crate::compliance::ControlResult;

/// Microseconds in a minute.
pub const MICROS_PER_MINUTE: i64 = 60 * 1_000_000;

/// Microseconds in a day.
pub const MICROS_PER_DAY: i64 = 24 * 60 * MICROS_PER_MINUTE;

/// The label on designs ASD says do not restrict administrative privileges.
pub const DOES_NOT_MEET_INTENT: &str = "does not meet E8 intent";

/// Tunable thresholds and tenant configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RapConfig {
    /// Days of inactivity after which privileged access must be disabled
    /// (ISM-1648).
    pub inactivity_days: u32,
    /// How far the replicated `lastLogonTimestamp` can lag, in days.
    pub replication_lag_days: u32,
    /// Days within which privileged access must be revalidated (ISM-1647).
    pub revalidation_days: u32,
    /// An add to an administrative group reverted within this many minutes
    /// is treated as session-wide elevation.
    pub session_revert_window_minutes: u32,
    /// Directory groups whose members are privileged, besides `adminCount=1`.
    pub privileged_groups: Vec<String>,
    /// Local Administrators members that are approved, by name, besides the
    /// built-in Administrator, privileged groups and privileged accounts.
    pub approved_local_admins: Vec<String>,
}

impl Default for RapConfig {
    fn default() -> Self {
        Self {
            inactivity_days: 45,
            replication_lag_days: 14,
            revalidation_days: 365,
            session_revert_window_minutes: 240,
            privileged_groups: vec![
                "Domain Admins".to_owned(),
                "Enterprise Admins".to_owned(),
                "Schema Admins".to_owned(),
                "Administrators".to_owned(),
            ],
            approved_local_admins: Vec::new(),
        }
    }
}

/// Whether an elevation ran one process elevated or the whole session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationScope {
    /// Only the approved process (and, if allowed, its children) ran elevated.
    PerProcess,
    /// The user's whole session was elevated.
    SessionWide,
}

/// The application an elevation applied to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AppIdentity {
    /// The full path.
    pub path: String,
    /// The file hash, when known.
    pub sha256: Option<Sha256Hex>,
    /// The signing publisher, when signed.
    pub publisher: Option<String>,
}

/// What a privileged operation touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    /// A file or folder.
    File,
    /// A registry key or value.
    Registry,
    /// A service.
    Service,
}

/// An operation by an elevated process that would fail as a standard user,
/// from E12 privilege discovery.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrivilegedOperation {
    /// What it touched.
    pub kind: OperationKind,
    /// The object, such as a path, key or service name.
    pub target: String,
}

/// One elevation event (E12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationRecord {
    /// The event ID.
    pub event_id: String,
    /// When it started.
    pub at: Timestamp,
    /// The host.
    pub host: String,
    /// The user who ran it.
    pub user: String,
    /// The application.
    pub app: AppIdentity,
    /// How it was obtained, when recorded.
    pub method: Option<ElevationMethod>,
    /// Per-process or session-wide.
    pub scope: ElevationScope,
    /// Who approved it, as recorded on the event.
    pub approver: Option<String>,
    /// The request it fulfils, linking to an [`ApprovalRecord`].
    pub request_id: Option<String>,
    /// The ticket reference, as recorded on the event.
    pub ticket: Option<String>,
    /// The time box, in seconds.
    pub duration_seconds: Option<u64>,
    /// Whether child processes inherit the elevated token.
    pub child_processes_inherit: Option<bool>,
    /// The user's justification.
    pub justification: Option<String>,
    /// When the grant ended.
    pub ended_at: Option<Timestamp>,
    /// Whether the grant ended by expiring, not by being revoked or closed.
    pub auto_expired: bool,
    /// Operations that would have failed as a standard user.
    pub privileged_operations: Vec<PrivilegedOperation>,
}

/// An approval decision (E11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approved.
    Approved,
    /// Denied.
    Denied,
    /// Not decided yet.
    Pending,
}

/// An elevation request and its approval (E11, #203).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    /// The request ID.
    pub request_id: String,
    /// Who asked.
    pub requested_by: String,
    /// When they asked.
    pub requested_at: Timestamp,
    /// Who decided.
    pub approver: Option<String>,
    /// When it was decided.
    pub decided_at: Option<Timestamp>,
    /// The decision.
    pub decision: ApprovalDecision,
    /// The ITSM ticket reference.
    pub ticket: Option<String>,
}

/// Whether a member was added to or removed from a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    /// Added.
    Added,
    /// Removed.
    Removed,
}

/// What made a group change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeSource {
    /// Palisade.
    Palisade,
    /// Anything else Palisade observed.
    Other,
}

/// A local group membership change (#179, #207).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LocalGroupChange {
    /// The host.
    pub host: String,
    /// When it happened.
    pub at: Timestamp,
    /// The group.
    pub group: String,
    /// Whether the group grants administrative rights.
    pub admin_group: bool,
    /// The member.
    pub member: String,
    /// Added or removed.
    pub action: ChangeAction,
    /// What made the change.
    pub source: ChangeSource,
}

/// The kind of a local Administrators member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    /// A local account or group.
    Local,
    /// A domain account or group.
    Domain,
    /// The built-in local Administrator account.
    BuiltIn,
}

/// One member of a host's local Administrators group (#210).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LocalAdminMember {
    /// The member's name.
    pub name: String,
    /// Local, domain or built-in.
    pub kind: MemberKind,
    /// Whether it is a group rather than an account.
    pub is_group: bool,
    /// Whether the account is enabled.
    pub enabled: bool,
}

/// An audit policy subcategory that ISM-1509 and ISM-1650 depend on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSubcategory {
    /// Sensitive Privilege Use.
    SensitivePrivilegeUse,
    /// Logon.
    Logon,
    /// Other Logon/Logoff Events.
    OtherLogonLogoff,
    /// Special Logon.
    SpecialLogon,
    /// User Account Management.
    UserAccountManagement,
    /// Computer Account Management.
    ComputerAccountManagement,
    /// Security Group Management.
    SecurityGroupManagement,
}

impl AuditSubcategory {
    /// The display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SensitivePrivilegeUse => "Sensitive Privilege Use",
            Self::Logon => "Logon",
            Self::OtherLogonLogoff => "Other Logon/Logoff Events",
            Self::SpecialLogon => "Special Logon",
            Self::UserAccountManagement => "User Account Management",
            Self::ComputerAccountManagement => "Computer Account Management",
            Self::SecurityGroupManagement => "Security Group Management",
        }
    }
}

/// An audit subcategory's setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuditSetting {
    /// Success is audited.
    pub success: bool,
    /// Failure is audited.
    pub failure: bool,
}

/// The ML3 platform protections (#210). `None` means not probed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlatformProtections {
    /// Hypervisor-enforced code integrity, ISM-1896.
    pub hypervisor_code_integrity: Option<bool>,
    /// LSA protection, ISM-1861.
    pub lsa_protection: Option<bool>,
    /// Virtualisation-based credential isolation, ISM-1686.
    pub credential_isolation: Option<bool>,
    /// Remote credential protection for remote desktop sessions, ISM-1897.
    pub remote_credential_protection: Option<bool>,
}

/// What a host is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRole {
    /// A user workstation: an unprivileged operating environment.
    Workstation,
    /// A server.
    Server,
}

/// One host's probe results (#210). `None` fields were not probed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProbe {
    /// The host.
    pub host: String,
    /// What it is for.
    pub role: HostRole,
    /// When it was probed.
    pub probed_at: Timestamp,
    /// The local Administrators membership.
    pub local_admins: Option<Vec<LocalAdminMember>>,
    /// Whether local admin passwords are managed (rotated, unique).
    pub local_admin_password_managed: Option<bool>,
    /// The audit policy.
    pub audit_policy: Option<BTreeMap<AuditSubcategory, AuditSetting>>,
    /// The platform protections.
    pub protections: PlatformProtections,
}

/// One directory account (#204).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryAccount {
    /// The account name.
    pub sam_account_name: String,
    /// `adminCount=1`.
    pub admin_count: bool,
    /// Group memberships, by name.
    pub groups: Vec<String>,
    /// The `mail` attribute.
    pub mail: Option<String>,
    /// Whether it has a mailbox.
    pub has_mailbox: bool,
    /// `accountExpires`; `None` means never.
    pub account_expires: Option<Timestamp>,
    /// The replicated `lastLogonTimestamp`.
    pub last_logon_timestamp: Option<Timestamp>,
    /// The last logon seen in ingested domain controller 4624 events.
    pub last_logon_observed: Option<Timestamp>,
    /// When privilege was last revalidated, from a `privileged_accounts`
    /// review campaign (#211).
    pub last_revalidated: Option<Timestamp>,
    /// When the account was created.
    pub created_at: Option<Timestamp>,
    /// Whether it is enabled.
    pub enabled: bool,
    /// Whether it is a service account.
    pub is_service: bool,
    /// Whether it may log on interactively.
    pub interactive_logon_allowed: bool,
    /// Whether it is a credential lure (#181); excluded from findings.
    pub is_lure: bool,
}

/// A directory sync (#204).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    /// When the directory was last synced.
    pub synced_at: Timestamp,
    /// The accounts.
    pub accounts: Vec<DirectoryAccount>,
}

/// A logon from ingested Security events 4624 and 4672.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrivilegedLogon {
    /// The host logged on to.
    pub host: String,
    /// The account.
    pub account: String,
    /// When.
    pub at: Timestamp,
    /// The Security event ID, 4624 or 4672.
    pub event_id: u16,
}

/// A manual attestation for a control Palisade cannot observe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// Who attested.
    pub attested_by: String,
    /// When.
    pub attested_at: Timestamp,
    /// What they attest.
    pub statement: String,
}

/// Everything the evaluators read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RapSnapshot {
    /// The time the evaluation is for.
    pub now: Timestamp,
    /// The start of the reporting window.
    pub window_start: Timestamp,
    /// Elevation events in the window.
    pub elevations: Vec<ElevationRecord>,
    /// Elevation requests and approvals.
    pub approvals: Vec<ApprovalRecord>,
    /// Local group changes in the window.
    pub group_changes: Vec<LocalGroupChange>,
    /// Host probe results.
    pub hosts: Vec<HostProbe>,
    /// The directory, if synced.
    pub directory: Option<DirectorySnapshot>,
    /// Ingested 4624/4672 logons; `None` when not ingested.
    pub logons: Option<Vec<PrivilegedLogon>>,
    /// Manual attestations, by control ID.
    pub attestations: BTreeMap<String, Attestation>,
}

/// Runs every evaluator, in a fixed order.
#[must_use]
pub fn evaluate_all(snapshot: &RapSnapshot, config: &RapConfig) -> Vec<ControlResult> {
    let mut results = vec![
        evaluate_elevation_approvals(snapshot),
        evaluate_audit_policy(snapshot),
        evaluate_jit(snapshot, config),
        evaluate_least_privilege(snapshot, config),
        evaluate_local_admin_credentials(snapshot),
        evaluate_privileged_mail(snapshot, config),
        evaluate_inactivity(snapshot, config),
        evaluate_revalidation(snapshot, config),
    ];
    results.extend(evaluate_platform_protections(snapshot));
    results.extend(evaluate_environment(snapshot, config));
    results
}

/// Whole days from `from` to `to`, rounded down; 0 if `to` is earlier.
#[must_use]
pub(crate) fn days_between(from: Timestamp, to: Timestamp) -> u64 {
    u64::try_from((to.unix_micros() - from.unix_micros()) / MICROS_PER_DAY).unwrap_or(0)
}

/// Whole minutes from `from` to `to`, rounded down; 0 if `to` is earlier.
#[must_use]
pub(crate) fn minutes_between(from: Timestamp, to: Timestamp) -> u64 {
    u64::try_from((to.unix_micros() - from.unix_micros()) / MICROS_PER_MINUTE).unwrap_or(0)
}

/// A case-insensitive name comparison.
#[must_use]
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The label for an elevation method.
#[must_use]
pub const fn method_label(method: Option<ElevationMethod>) -> &'static str {
    match method {
        Some(ElevationMethod::Jit) => "jit",
        Some(ElevationMethod::OnDemand) => "on_demand",
        Some(ElevationMethod::Auto) => "auto",
        Some(ElevationMethod::ChallengeResponse) => "challenge_response",
        Some(ElevationMethod::UacReplacement) => "uac_replacement",
        None => "unknown",
    }
}
