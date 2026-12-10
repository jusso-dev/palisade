//! Local administrator removal, privileged-group protection and
//! privileged-account hygiene settings (#161).
//!
//! Three optional blocks in [`super::PolicySettings`]:
//!
//! - `admin_removal` ([`AdminRemovalSettings`]): which members of the local
//!   privileged groups the agent removes, which it always keeps, and what it
//!   does to the removed accounts.
//! - `privileged_groups` ([`PrivilegedGroupProtection`]): which group changes
//!   made after the sweep are detected and reverted.
//! - `admin_hygiene` ([`AdminHygieneSettings`]): the evidence the agent
//!   reports for the Essential Eight "Restrict administrative privileges"
//!   assessment (ISM-1647, ISM-1648, ISM-1685). Verification only: Palisade
//!   never rotates or vaults passwords.
//!
//! Some principals are never removed, whatever the policy says: the
//! built-in Administrator account (RID 500), the device's break-glass
//! account, the Palisade ephemeral elevation accounts (#158), and at least
//! one recovery principal. The agent enforces those safeguards
//! (`palisade_agent::privilege`); the policy cannot turn them off.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::lifecycle::Date;

/// Limits on the privileged-access settings, used by the schema and validation.
pub mod limits {
    /// Most preserved principals.
    pub const MAX_PRESERVE: usize = 1024;
    /// Most groups in each group list.
    pub const MAX_GROUPS: usize = 32;
    /// Most host filters on one preserved principal.
    pub const MAX_HOST_FILTERS: usize = 64;
    /// Longest principal, group or host pattern, in Unicode scalar values.
    pub const MAX_PATTERN_CHARS: usize = 256;
    /// Longest review justification, in Unicode scalar values.
    pub const MAX_JUSTIFICATION_CHARS: usize = 1024;
    /// Shortest sweep interval, in minutes.
    pub const SWEEP_MINUTES_MIN: u16 = 5;
    /// Longest sweep interval, in minutes (one day).
    pub const SWEEP_MINUTES_MAX: u16 = 1440;
    /// The default sweep interval, in minutes.
    pub const SWEEP_MINUTES_DEFAULT: u16 = 60;
    /// Longest forced-logoff delay, in minutes (seven days).
    pub const LOGOFF_MINUTES_MAX: u32 = 10_080;
    /// Longest review period for a preserved principal, in days (ISM-1647: 12 months).
    pub const MAX_REVIEW_DAYS: i64 = 366;
    /// Default inactivity threshold, in days (ISM-1648).
    pub const INACTIVE_DAYS_DEFAULT: u16 = 45;
    /// Longest inactivity threshold, in days.
    pub const INACTIVE_DAYS_MAX: u16 = 3650;
    /// Default maximum built-in administrator password age, in days.
    pub const PASSWORD_AGE_DAYS_DEFAULT: u16 = 30;
    /// Longest maximum built-in administrator password age, in days.
    pub const PASSWORD_AGE_DAYS_MAX: u16 = 365;
}

use limits::{INACTIVE_DAYS_DEFAULT, PASSWORD_AGE_DAYS_DEFAULT, SWEEP_MINUTES_DEFAULT};

/// What the agent does about members of the local privileged groups.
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
pub enum AdminRemovalMode {
    /// Nothing. The default.
    #[default]
    Off,
    /// Work out the exact change list for the device and report it, without
    /// changing anything (dry run, the "backup report").
    ReportOnly,
    /// Remove the members once, then only report until the policy changes.
    RemoveOnce,
    /// Remove the members on agent start, on policy apply, on group-change
    /// events and every `sweep_minutes`.
    Enforce,
}

impl AdminRemovalMode {
    /// Whether the agent changes group membership in this mode.
    #[must_use]
    pub const fn changes_membership(self) -> bool {
        matches!(self, Self::RemoveOnce | Self::Enforce)
    }
}

/// A well-known local privileged group, named by role so it matches on
/// every language edition of the OS.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedGroup {
    /// `BUILTIN\Administrators` (`S-1-5-32-544`).
    Administrators,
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
    /// `BUILTIN\RAS and IAS Servers` (`S-1-5-32-553`).
    RasAndIasServers,
    /// `BUILTIN\Network Configuration Operators` (`S-1-5-32-556`).
    NetworkConfigurationOperators,
    /// `BUILTIN\Remote Desktop Users` (`S-1-5-32-555`).
    RemoteDesktopUsers,
    /// `BUILTIN\Hyper-V Administrators` (`S-1-5-32-578`).
    HyperVAdministrators,
    /// `BUILTIN\Remote Management Users` (`S-1-5-32-580`).
    RemoteManagementUsers,
}

impl PrivilegedGroup {
    /// Every group, in declaration order.
    pub const ALL: [Self; 11] = [
        Self::Administrators,
        Self::PowerUsers,
        Self::AccountOperators,
        Self::ServerOperators,
        Self::PrintOperators,
        Self::BackupOperators,
        Self::RasAndIasServers,
        Self::NetworkConfigurationOperators,
        Self::RemoteDesktopUsers,
        Self::HyperVAdministrators,
        Self::RemoteManagementUsers,
    ];

    /// The group's well-known SID.
    #[must_use]
    pub const fn sid(self) -> &'static str {
        match self {
            Self::Administrators => "S-1-5-32-544",
            Self::PowerUsers => "S-1-5-32-547",
            Self::AccountOperators => "S-1-5-32-548",
            Self::ServerOperators => "S-1-5-32-549",
            Self::PrintOperators => "S-1-5-32-550",
            Self::BackupOperators => "S-1-5-32-551",
            Self::RasAndIasServers => "S-1-5-32-553",
            Self::NetworkConfigurationOperators => "S-1-5-32-556",
            Self::RemoteDesktopUsers => "S-1-5-32-555",
            Self::HyperVAdministrators => "S-1-5-32-578",
            Self::RemoteManagementUsers => "S-1-5-32-580",
        }
    }

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Administrators => "administrators",
            Self::PowerUsers => "power_users",
            Self::AccountOperators => "account_operators",
            Self::ServerOperators => "server_operators",
            Self::PrintOperators => "print_operators",
            Self::BackupOperators => "backup_operators",
            Self::RasAndIasServers => "ras_and_ias_servers",
            Self::NetworkConfigurationOperators => "network_configuration_operators",
            Self::RemoteDesktopUsers => "remote_desktop_users",
            Self::HyperVAdministrators => "hyper_v_administrators",
            Self::RemoteManagementUsers => "remote_management_users",
        }
    }
}

/// The well-known SID of `BUILTIN\Users`, the group removed interactive
/// members are moved to.
pub const USERS_GROUP_SID: &str = "S-1-5-32-545";

/// What happens to a member that is removed from a privileged group.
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
pub enum MemberAction {
    /// Remove it from the group only.
    Remove,
    /// Remove it, and make sure every removed local or directory user is a
    /// member of `Users`, so it can still sign in interactively. The default.
    #[default]
    MoveToUsers,
}

/// What happens to the built-in Administrator account (RID 500). It is
/// never removed from `Administrators`.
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
pub enum BuiltinAdmin {
    /// Leave it as it is. The default.
    #[default]
    Keep,
    /// Disable it, but only when the agent verifies a recovery path: an
    /// OS-native local administrator password solution is configured, or a
    /// preserved directory principal stays in `Administrators`. Otherwise it
    /// is kept and the sweep reports why.
    Disable,
}

/// A principal that is never removed from the privileged groups.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreservedPrincipal {
    #[doc = "The user or group: a SID (`S-1-5-21-…-1104`, `S-1-12-1-…` for a\ncloud-directory principal), a name (`helpdesk`), a qualified name\n(`CORP\\\\Domain Admins`), or a case-insensitive wildcard over the qualified\nname (`CORP\\\\it-*`). A name without a domain matches any domain."]
    #[schemars(length(min = 1, max = 256))]
    pub principal: String,
    #[doc = "Only on devices whose host name matches one of these case-insensitive\nwildcards. Empty: every device."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64), inner(length(min = 1, max = 256)))]
    pub hosts: Vec<String>,
    /// Why the principal keeps administrative rights (ISM-1647).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 1024))]
    pub preserve_justification: Option<String>,
    /// Who is accountable for the principal's rights (ISM-1647).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    pub preserve_owner: Option<String>,
    #[doc = "When the principal's rights must next be revalidated, at most 12\nmonths ahead (ISM-1647). After this date the agent reports an expired\nreview."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserve_review_by: Option<Date>,
    /// Stop preserving the principal once `preserve_review_by` has passed.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub auto_remove_on_expiry: bool,
}

impl PreservedPrincipal {
    /// A preserved principal with no host filter or review data.
    #[must_use]
    pub fn new(principal: impl Into<String>) -> Self {
        Self {
            principal: principal.into(),
            hosts: Vec::new(),
            preserve_justification: None,
            preserve_owner: None,
            preserve_review_by: None,
            auto_remove_on_expiry: false,
        }
    }
}

const fn yes() -> bool {
    true
}

fn default_groups() -> Vec<PrivilegedGroup> {
    vec![PrivilegedGroup::Administrators]
}

/// Removal of standing local administrator rights (`admin_removal`, #161).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminRemovalSettings {
    /// What the agent does. Off by default.
    #[serde(default)]
    pub mode: AdminRemovalMode,
    /// The well-known groups that are swept. Default: `administrators`.
    #[serde(default = "default_groups")]
    #[schemars(length(max = 11))]
    pub groups: Vec<PrivilegedGroup>,
    /// More local groups to sweep, by SID or by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32), inner(length(min = 1, max = 256)))]
    pub custom_groups: Vec<String>,
    /// Principals that are never removed (exclusions).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 1024))]
    pub preserve: Vec<PreservedPrincipal>,
    #[doc = "Preserve the domain's `Domain Admins` group (RID 512) and the\ndomain-joined device's own administrator principals. On by default."]
    #[serde(default = "yes")]
    pub preserve_domain_admins: bool,
    #[doc = "The device's break-glass account, by SID or name. Always preserved,\nand never disabled."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    pub break_glass_account: Option<String>,
    /// What happens to a removed member. Default: `move_to_users`.
    #[serde(default)]
    pub action_on_member: MemberAction,
    /// What happens to the built-in Administrator account. Default: `keep`.
    #[serde(default)]
    pub builtin_admin: BuiltinAdmin,
    #[doc = "Ask removed users who are signed in to sign out, since their current\ntoken keeps administrative rights until they do. On by default."]
    #[serde(default = "yes")]
    pub notify_logoff: bool,
    #[doc = "Sign removed users out this many minutes after removal (1 to 10080).\nOff by default."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 10_080))]
    pub force_logoff_after_minutes: Option<u32>,
    /// End the elevated processes of removed users at once. Off by default.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub kill_elevated_processes_of_removed_users: bool,
    #[doc = "Restore the snapshot taken before the first removal when the policy\nturns removal off. On by default."]
    #[serde(default = "yes")]
    pub restore_on_disable: bool,
    #[doc = "Restore the snapshot when the agent is uninstalled. Off by default:\nan uninstall is often an attacker's goal, and restoring standing admin\nrights on the way out would reward it."]
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub restore_on_uninstall: bool,
    /// Minutes between sweeps in `enforce` mode: 5 to 1440, default 60.
    #[serde(default = "default_sweep_minutes")]
    #[schemars(range(min = 5, max = 1440))]
    pub sweep_minutes: u16,
}

const fn default_sweep_minutes() -> u16 {
    SWEEP_MINUTES_DEFAULT
}

impl Default for AdminRemovalSettings {
    fn default() -> Self {
        Self {
            mode: AdminRemovalMode::Off,
            groups: default_groups(),
            custom_groups: Vec::new(),
            preserve: Vec::new(),
            preserve_domain_admins: true,
            break_glass_account: None,
            action_on_member: MemberAction::MoveToUsers,
            builtin_admin: BuiltinAdmin::Keep,
            notify_logoff: true,
            force_logoff_after_minutes: None,
            kill_elevated_processes_of_removed_users: false,
            restore_on_disable: true,
            restore_on_uninstall: false,
            sweep_minutes: SWEEP_MINUTES_DEFAULT,
        }
    }
}

/// Who may add members to the protected groups.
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
pub enum ProtectionMode {
    /// No protection. The default.
    #[default]
    Off,
    /// Processes elevated by Palisade, or running in a session-admin grant
    /// (#158), may not add members: their additions are reverted.
    ElevatedApps,
    /// Every addition is reverted, also by real administrators, unless the
    /// actor is preserved in `admin_removal.preserve` or uses a support token.
    EveryoneExceptPreserved,
}

fn default_protected_groups() -> Vec<PrivilegedGroup> {
    PrivilegedGroup::ALL.to_vec()
}

/// Privileged-group protection (`privileged_groups`, #161).
///
/// Detect and revert: when a protected group gains a member (event-log
/// 4732, 4728 or 4756, or a difference between two polls) that the mode does
/// not allow, the agent removes the member at once and reports
/// `privilege.group_change_reverted` with the actor. This leaves a short
/// window in which the member is in the group. Intercepting the OS's account
/// database calls would close it, but needs hooks inside the OS security
/// process and does not work with LSA protection, so it is not done.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrivilegedGroupProtection {
    /// Who may add members. Off by default.
    #[serde(default)]
    pub mode: ProtectionMode,
    /// The protected well-known groups. Default: all of them.
    #[serde(default = "default_protected_groups")]
    #[schemars(length(max = 11))]
    pub groups: Vec<PrivilegedGroup>,
    /// More protected local groups, by SID or by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 32), inner(length(min = 1, max = 256)))]
    pub custom_groups: Vec<String>,
    #[doc = "Also detect local accounts created by processes the mode does not\nallow, and disable them."]
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub protect_local_account_creation: bool,
}

impl Default for PrivilegedGroupProtection {
    fn default() -> Self {
        Self {
            mode: ProtectionMode::Off,
            groups: default_protected_groups(),
            custom_groups: Vec::new(),
            protect_local_account_creation: false,
        }
    }
}

const fn default_inactive_days() -> u16 {
    INACTIVE_DAYS_DEFAULT
}

const fn default_password_age_days() -> u16 {
    PASSWORD_AGE_DAYS_DEFAULT
}

/// Privileged-account hygiene evidence (`admin_hygiene`, #161). The agent
/// verifies and reports; it never changes passwords.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminHygieneSettings {
    /// Report hygiene evidence. On by default once the block is present.
    #[serde(default = "yes")]
    pub enabled: bool,
    #[doc = "Flag local administrators that have not signed in for longer than\nthis, in days (ISM-1648): 1 to 3650, default 45."]
    #[serde(default = "default_inactive_days")]
    #[schemars(range(min = 1, max = 3650))]
    pub inactive_days: u16,
    #[doc = "Flag the built-in administrator password when it is older than this,\nin days: 1 to 365, default 30."]
    #[serde(default = "default_password_age_days")]
    #[schemars(range(min = 1, max = 365))]
    pub builtin_admin_password_max_age_days: u16,
    #[doc = "Report a failure when no OS-native local administrator password\nsolution is configured (ISM-1685). On by default."]
    #[serde(default = "yes")]
    pub require_password_solution: bool,
}

impl Default for AdminHygieneSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            inactive_days: INACTIVE_DAYS_DEFAULT,
            builtin_admin_password_max_age_days: PASSWORD_AGE_DAYS_DEFAULT,
            require_password_solution: true,
        }
    }
}

/// Why a CSV row of preserved principals was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvError {
    /// The 1-based line.
    pub line: usize,
    /// What was wrong.
    pub message: String,
}

impl core::fmt::Display for CsvError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for CsvError {}

/// Reads preserved principals from CSV, for import into `preserve`.
///
/// Columns: `principal,hosts,justification,owner,review_by`. Only
/// `principal` is required; `hosts` is a `;`-separated list of wildcards and
/// `review_by` a `YYYY-MM-DD` date. A first line whose first field is
/// `principal` is a header. Fields may be quoted with `"`, with `""` for a
/// quote. Blank lines and lines starting with `#` are skipped. At most
/// [`limits::MAX_PRESERVE`] rows.
///
/// # Errors
///
/// The first malformed row.
pub fn preserve_from_csv(text: &str) -> Result<Vec<PreservedPrincipal>, CsvError> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let err = |message: &str| CsvError {
            line,
            message: message.to_owned(),
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields = split_csv(trimmed).ok_or_else(|| err("unbalanced quotes"))?;
        if fields.len() > 5 {
            return Err(err("more than 5 fields"));
        }
        let field = |i: usize| {
            fields
                .get(i)
                .map(|f| f.trim())
                .filter(|f| !f.is_empty())
                .map(str::to_owned)
        };
        let Some(principal) = field(0) else {
            return Err(err("the principal is empty"));
        };
        if out.is_empty() && principal.eq_ignore_ascii_case("principal") {
            continue;
        }
        if principal.chars().count() > limits::MAX_PATTERN_CHARS
            || principal.chars().any(char::is_control)
        {
            return Err(err("the principal is too long or has control characters"));
        }
        let hosts = field(1)
            .map(|h| {
                h.split(';')
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let review_by = match field(4) {
            Some(d) => Some(Date::parse(&d).ok_or_else(|| err("review_by is not YYYY-MM-DD"))?),
            None => None,
        };
        if out.len() == limits::MAX_PRESERVE {
            return Err(err("too many rows"));
        }
        out.push(PreservedPrincipal {
            principal,
            hosts,
            preserve_justification: field(2),
            preserve_owner: field(3),
            preserve_review_by: review_by,
            auto_remove_on_expiry: false,
        });
    }
    Ok(out)
}

/// Splits one CSV line; `None` if a quote is not closed.
fn split_csv(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                chars.next();
                cur.push('"');
            }
            ('"', true) => quoted = false,
            ('"', false) if cur.trim().is_empty() => {
                cur.clear();
                quoted = true;
            }
            (',', false) => fields.push(core::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if quoted {
        return None;
    }
    fields.push(cur);
    Some(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe() {
        let r = AdminRemovalSettings::default();
        assert_eq!(r.mode, AdminRemovalMode::Off);
        assert_eq!(r.groups, [PrivilegedGroup::Administrators]);
        assert_eq!(r.action_on_member, MemberAction::MoveToUsers);
        assert_eq!(r.builtin_admin, BuiltinAdmin::Keep);
        assert!(r.restore_on_disable && !r.restore_on_uninstall);
        assert_eq!(r.sweep_minutes, 60);
        let parsed: AdminRemovalSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, r);
        let p: PrivilegedGroupProtection = serde_json::from_str("{}").unwrap();
        assert_eq!(p.groups.len(), 11);
        assert_eq!(p.mode, ProtectionMode::Off);
        let h: AdminHygieneSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(
            (h.inactive_days, h.builtin_admin_password_max_age_days),
            (45, 30)
        );
    }

    #[test]
    fn group_names_and_sids_are_stable() {
        for g in PrivilegedGroup::ALL {
            let json = serde_json::to_value(g).unwrap();
            assert_eq!(json, g.as_str());
            assert!(g.sid().starts_with("S-1-5-32-"));
        }
        assert_eq!(PrivilegedGroup::RasAndIasServers.sid(), "S-1-5-32-553");
    }

    #[test]
    fn unknown_fields_are_refused() {
        assert!(serde_json::from_str::<AdminRemovalSettings>(r#"{"nope":1}"#).is_err());
        assert!(serde_json::from_str::<PreservedPrincipal>(r#"{"principal":"a","x":1}"#).is_err());
    }

    #[test]
    fn csv_import_reads_rows_and_header() {
        let csv = "principal,hosts,justification,owner,review_by\n\
                   # comment\n\
                   S-1-5-21-1-2-3-1104,,\"Helpdesk, tier 1\",it-ops,2027-06-30\n\
                   CORP\\it-*,ws-*;lab-01,,,\n";
        let rows = preserve_from_csv(csv).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].principal, "S-1-5-21-1-2-3-1104");
        assert_eq!(
            rows[0].preserve_justification.as_deref(),
            Some("Helpdesk, tier 1")
        );
        assert_eq!(
            rows[0].preserve_review_by.unwrap().to_string(),
            "2027-06-30"
        );
        assert_eq!(rows[1].hosts, ["ws-*", "lab-01"]);
        assert_eq!(rows[1].preserve_owner, None);
    }

    #[test]
    fn csv_import_refuses_bad_rows() {
        for (csv, line) in [
            ("a,b,c,d,e,f", 1),
            ("ok\n\"open", 2),
            ("x,,,,2027-13-01", 1),
            (",nohost", 1),
        ] {
            assert_eq!(preserve_from_csv(csv).unwrap_err().line, line, "{csv}");
        }
        let long = "a".repeat(limits::MAX_PATTERN_CHARS + 1);
        let e = preserve_from_csv(&long).unwrap_err();
        assert_eq!(
            e.to_string(),
            "line 1: the principal is too long or has control characters"
        );
        let many: String = (0..=limits::MAX_PRESERVE)
            .map(|i| format!("p{i}\n"))
            .collect();
        let e = preserve_from_csv(&many).unwrap_err();
        assert_eq!((e.line, e.message.as_str()), (1025, "too many rows"));
    }

    #[test]
    fn csv_import_unescapes_doubled_quotes() {
        let rows = preserve_from_csv(r#""CORP\""odd""",,"say ""hi""""#).unwrap();
        assert_eq!(rows[0].principal, r#"CORP\"odd""#);
        assert_eq!(
            rows[0].preserve_justification.as_deref(),
            Some(r#"say "hi""#)
        );
    }

    #[test]
    fn constructors_and_defaults_match_serde() {
        let p = PreservedPrincipal::new("CORP\\it-ops");
        let parsed: PreservedPrincipal =
            serde_json::from_str(r#"{"principal":"CORP\\it-ops"}"#).unwrap();
        assert_eq!(p, parsed);
        let g: PrivilegedGroupProtection = serde_json::from_str("{}").unwrap();
        assert_eq!(PrivilegedGroupProtection::default(), g);
        let h: AdminHygieneSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(AdminHygieneSettings::default(), h);
        assert!(h.enabled && h.require_password_solution);
    }
}
