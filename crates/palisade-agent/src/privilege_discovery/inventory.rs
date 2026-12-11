//! Local-administrator and privileged-group inventory (#160).
//!
//! Snapshots membership of `Administrators` and other privileged local groups
//! on an endpoint, classifies built-in / domain / local / cloud / well-known /
//! orphaned SIDs, resolves nested directory groups when online, captures
//! built-in Administrator posture (ISM-1685), detects group membership changes
//! (Security log 4728/4729/4732/4733/4756/4757 or 5-minute poll diffing), and
//! generates pre-removal backup snapshot reports (#161).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::EVENT_GROUP_MEMBERSHIP_CHANGED;
use crate::privilege::hygiene::PasswordSolution;
use crate::privilege::{
    AccountKind, BUILTIN_ADMIN_RID, LocalAccounts, LocalUser, Member, domain_of, is_cloud_sid, rid,
};

const SECS_PER_DAY: i64 = 86_400;
/// Maximum recursion depth when expanding nested directory groups.
pub const MAX_NESTED_GROUP_DEPTH: u8 = 8;
/// Default poll interval for fallback group-change detection, in minutes.
pub const DEFAULT_INVENTORY_POLL_MINUTES: u16 = 5;
/// Default maximum password age for the built-in Administrator (ISM-1685).
pub const DEFAULT_BUILTIN_ADMIN_MAX_PASSWORD_AGE_DAYS: u16 = 30;
/// Well-known SID for `BUILTIN\Administrators`.
pub const ADMINISTRATORS_GROUP_SID: &str = "S-1-5-32-544";

/// Specification of a privileged local group to inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryGroupSpec {
    /// Group SID or local group name.
    pub sid: String,
    /// Human-readable display name.
    pub name: String,
}

/// Default privileged local groups inventoried on every endpoint (#160).
pub const DEFAULT_INVENTORY_GROUPS: &[(&str, &str)] = &[
    ("S-1-5-32-544", "Administrators"),
    ("S-1-5-32-547", "Power Users"),
    ("S-1-5-32-555", "Remote Desktop Users"),
    ("S-1-5-32-551", "Backup Operators"),
    ("S-1-5-32-556", "Network Configuration Operators"),
    ("S-1-5-32-578", "Hyper-V Administrators"),
    ("S-1-5-32-580", "Remote Management Users"),
    ("S-1-5-32-573", "Event Log Readers"),
    ("S-1-5-32-562", "Distributed COM Users"),
];

/// Configuration for local-admin and privileged-group inventory collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryConfig {
    /// Standard privileged groups to inspect (defaults to [`DEFAULT_INVENTORY_GROUPS`]).
    pub groups: Vec<InventoryGroupSpec>,
    /// Additional tenant-configured group SIDs or names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_groups: Vec<String>,
    /// Maximum password age for built-in Administrator in days (ISM-1685).
    #[serde(default = "default_max_pw_age")]
    pub builtin_admin_max_password_age_days: u16,
    /// Fallback poll interval in minutes when Security log subscription is unavailable.
    #[serde(default = "default_poll_minutes")]
    pub poll_interval_minutes: u16,
}

const fn default_max_pw_age() -> u16 {
    DEFAULT_BUILTIN_ADMIN_MAX_PASSWORD_AGE_DAYS
}

const fn default_poll_minutes() -> u16 {
    DEFAULT_INVENTORY_POLL_MINUTES
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self {
            groups: DEFAULT_INVENTORY_GROUPS
                .iter()
                .map(|(sid, name)| InventoryGroupSpec {
                    sid: (*sid).to_owned(),
                    name: (*name).to_owned(),
                })
                .collect(),
            custom_groups: Vec::new(),
            builtin_admin_max_password_age_days: DEFAULT_BUILTIN_ADMIN_MAX_PASSWORD_AGE_DAYS,
            poll_interval_minutes: DEFAULT_INVENTORY_POLL_MINUTES,
        }
    }
}

/// Classification of a privileged group member's SID and account origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberClassification {
    /// Built-in local Administrator account (RID 500 on machine domain).
    Builtin,
    /// Active Directory / domain user account.
    DomainUser,
    /// Active Directory / domain security group.
    DomainGroup,
    /// Local user account on the machine.
    LocalUser,
    /// Local group / alias on the machine.
    LocalGroup,
    /// Cloud-directory user or group (`S-1-12-1-...`).
    CloudPrincipal,
    /// Well-known OS principal (`SYSTEM`, `S-1-5-32-*`, virtual/service SIDs).
    WellKnown,
    /// Unresolvable / orphaned SID (deleted account or unreachable directory).
    OrphanedSid,
}

/// How a principal gained membership in a local privileged group.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MembershipSource {
    /// Direct member of the local group.
    Direct,
    /// Inherited via a nested directory group resolved while online.
    NestedViaGroup {
        /// SID of the containing parent group.
        parent_group_sid: String,
        /// Display name of the containing parent group, when resolved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_group_name: Option<String>,
        /// Nesting depth (1 = direct child of a direct domain group member).
        depth: u8,
    },
}

/// One member entry inside a [`PrivilegedGroupSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberEntry {
    /// Canonical SID text.
    pub sid: String,
    /// Resolved `DOMAIN\name` or `HOST\name`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Origin / type classification.
    pub classification: MemberClassification,
    /// Whether the account is enabled (populated for local accounts or resolved users).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Last interactive logon timestamp (UTC epoch seconds, local accounts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_logon_secs: Option<i64>,
    /// Last password change timestamp (UTC epoch seconds, local accounts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_last_set_secs: Option<i64>,
    /// Direct or nested membership origin.
    pub source: MembershipSource,
}

/// Snapshot of one privileged local group on a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedGroupSnapshot {
    /// Group SID or custom identifier.
    pub group_sid: String,
    /// Group display name.
    pub group_name: String,
    /// Direct and resolved nested members.
    pub members: Vec<GroupMemberEntry>,
}

/// Posture of the machine's built-in Administrator account (RID 500, ISM-1685).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinAdminPosture {
    /// Canonical SID of the built-in Administrator account.
    pub sid: String,
    /// Account name (may be renamed from `Administrator`).
    pub name: String,
    /// Whether the built-in Administrator account is enabled.
    pub enabled: bool,
    /// Timestamp when the password was last set (UTC epoch seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_last_set_secs: Option<i64>,
    /// Age of the password in days at capture time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_age_days: Option<i64>,
    /// Whether an OS-native local administrator password solution is configured.
    pub password_solution_present: bool,
    /// Whether the password age satisfies policy (None if account disabled or unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_age_within_policy: Option<bool>,
}

/// Complete per-host local-admin and privileged-group inventory snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAdminInventorySnapshot {
    /// Unique endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Machine account domain SID (`S-1-5-21-...`), when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_domain_sid: Option<String>,
    /// Joined directory domain SID, if domain-joined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joined_domain_sid: Option<String>,
    /// Snapshot capture time (UTC epoch seconds).
    pub captured_at_secs: i64,
    /// Snapshots for each configured privileged group.
    pub groups: Vec<PrivilegedGroupSnapshot>,
    /// Direct members in `Administrators` (excluding well-known OS principals).
    pub direct_admin_count: usize,
    /// Unique effective members in `Administrators` including resolved nested
    /// domain group members (excluding well-known OS principals).
    pub local_admin_count: usize,
    /// Number of orphaned/unresolvable SIDs across all inspected groups.
    pub orphaned_sid_count: usize,
    /// Built-in Administrator posture (ISM-1685).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_admin: Option<BuiltinAdminPosture>,
}

impl HostAdminInventorySnapshot {
    /// Generates a pre-removal backup snapshot report (#160 / #161) sealed with
    /// a SHA-256 integrity digest.
    #[must_use]
    pub fn to_backup_report(&self, reason: impl Into<String>) -> PreRemovalBackupReport {
        let payload = serde_json::to_vec(self).unwrap_or_default();
        let digest = sha256_hex(&payload);
        PreRemovalBackupReport {
            format_version: "1.0".to_owned(),
            generated_at_secs: self.captured_at_secs,
            reason: reason.into(),
            snapshot_sha256: digest,
            snapshot: self.clone(),
        }
    }
}

/// Pre-removal backup snapshot report exported before standing admin removal (#161).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreRemovalBackupReport {
    /// Backup format version.
    pub format_version: String,
    /// Generation timestamp (UTC epoch seconds).
    pub generated_at_secs: i64,
    /// Operator or automation reason for generating the backup.
    pub reason: String,
    /// Lowercase hex SHA-256 digest of the serialised [`HostAdminInventorySnapshot`].
    pub snapshot_sha256: String,
    /// Captured host inventory snapshot.
    pub snapshot: HostAdminInventorySnapshot,
}

impl PreRemovalBackupReport {
    /// Renders a CSV export of every group member captured in the backup snapshot.
    #[must_use]
    pub fn to_csv(&self) -> String {
        let mut out = String::from(
            "host_id,hostname,group_sid,group_name,member_sid,member_name,classification,source,enabled,last_logon_secs\n",
        );
        for g in &self.snapshot.groups {
            for m in &g.members {
                let source_label = match &m.source {
                    MembershipSource::Direct => "direct".to_owned(),
                    MembershipSource::NestedViaGroup {
                        parent_group_sid,
                        depth,
                        ..
                    } => format!("nested:{parent_group_sid}:d{depth}"),
                };
                let class_str = serde_json::to_value(m.classification)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "unknown".to_owned());
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{}\n",
                    csv_escape(&self.snapshot.host_id),
                    csv_escape(&self.snapshot.hostname),
                    csv_escape(&g.group_sid),
                    csv_escape(&g.group_name),
                    csv_escape(&m.sid),
                    csv_escape(m.name.as_deref().unwrap_or("")),
                    csv_escape(&class_str),
                    csv_escape(&source_label),
                    m.enabled.map_or(String::new(), |b| b.to_string()),
                    m.last_logon_secs.map_or(String::new(), |t| t.to_string()),
                ));
            }
        }
        out
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

/// Seam for resolving nested directory group memberships when the endpoint is online.
pub trait DomainGroupResolver: Send + Sync {
    /// Returns the direct members of directory group `group_sid`, or `None` if
    /// offline or unresolvable.
    fn resolve_group_members(&self, group_sid: &str) -> Option<Vec<Member>>;
}

/// Offline / no-op directory group resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDomainResolver;

impl DomainGroupResolver for NoDomainResolver {
    fn resolve_group_members(&self, _group_sid: &str) -> Option<Vec<Member>> {
        None
    }
}

/// Classifies a member SID given machine/joined domain context.
#[must_use]
pub fn classify_member(
    member: &Member,
    machine_domain_sid: Option<&str>,
    joined_domain_sid: Option<&str>,
) -> MemberClassification {
    let sid = member.sid.as_str();
    if member.kind == AccountKind::WellKnown || is_well_known_os_sid(sid) {
        return MemberClassification::WellKnown;
    }
    if is_cloud_sid(sid) {
        return MemberClassification::CloudPrincipal;
    }
    if member.kind == AccountKind::Unknown && member.name.is_none() {
        return MemberClassification::OrphanedSid;
    }

    let sid_domain = domain_of(sid);
    let is_machine =
        machine_domain_sid.is_some_and(|m| sid_domain.is_some_and(|d| d.eq_ignore_ascii_case(m)));
    let is_joined =
        joined_domain_sid.is_some_and(|j| sid_domain.is_some_and(|d| d.eq_ignore_ascii_case(j)));

    if is_machine && rid(sid) == Some(BUILTIN_ADMIN_RID) {
        return MemberClassification::Builtin;
    }
    if is_machine {
        return match member.kind {
            AccountKind::Group => MemberClassification::LocalGroup,
            AccountKind::User => MemberClassification::LocalUser,
            AccountKind::WellKnown => MemberClassification::WellKnown,
            AccountKind::Unknown => MemberClassification::OrphanedSid,
        };
    }
    if is_joined || sid.starts_with("S-1-5-21-") {
        return match member.kind {
            AccountKind::Group => MemberClassification::DomainGroup,
            AccountKind::User => MemberClassification::DomainUser,
            AccountKind::WellKnown => MemberClassification::WellKnown,
            AccountKind::Unknown => MemberClassification::OrphanedSid,
        };
    }
    MemberClassification::OrphanedSid
}

fn is_well_known_os_sid(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || sid.starts_with("S-1-5-80-")
        || sid.starts_with("S-1-5-83-")
        || sid.starts_with("S-1-5-32-")
}

/// Collects a full [`HostAdminInventorySnapshot`] from [`LocalAccounts`],
/// optional nested [`DomainGroupResolver`], and [`PasswordSolution`] posture.
#[must_use]
pub fn collect_host_inventory(
    host_id: impl Into<String>,
    accounts: &dyn LocalAccounts,
    domain_resolver: &dyn DomainGroupResolver,
    password_solution: &PasswordSolution,
    config: &InventoryConfig,
    now_secs: i64,
) -> HostAdminInventorySnapshot {
    let hostname = accounts.host_name();
    let machine_domain_sid = accounts.machine_domain_sid().ok();
    let joined_domain_sid = accounts.joined_domain_sid();
    let local_users = accounts.users().unwrap_or_default();
    let local_user_map: BTreeMap<String, &LocalUser> = local_users
        .iter()
        .map(|u| (u.sid.to_ascii_lowercase(), u))
        .collect();

    let mut all_specs: Vec<InventoryGroupSpec> = config.groups.clone();
    for custom in &config.custom_groups {
        let trimmed = custom.trim();
        if !trimmed.is_empty()
            && !all_specs.iter().any(|g| {
                g.sid.eq_ignore_ascii_case(trimmed) || g.name.eq_ignore_ascii_case(trimmed)
            })
        {
            all_specs.push(InventoryGroupSpec {
                sid: trimmed.to_owned(),
                name: trimmed.to_owned(),
            });
        }
    }

    let mut groups = Vec::new();
    let mut orphaned_sid_count: usize = 0;
    let mut direct_admin_sids: BTreeSet<String> = BTreeSet::new();
    let mut effective_admin_sids: BTreeSet<String> = BTreeSet::new();

    for spec in &all_specs {
        let direct_members = match accounts.members(&spec.sid) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let mut entries = Vec::new();
        let mut visited_groups: BTreeSet<String> = BTreeSet::new();
        visited_groups.insert(spec.sid.to_ascii_lowercase());

        for m in &direct_members {
            let entry = build_member_entry(
                m,
                MembershipSource::Direct,
                machine_domain_sid.as_deref(),
                joined_domain_sid.as_deref(),
                &local_user_map,
            );
            if entry.classification == MemberClassification::OrphanedSid {
                orphaned_sid_count += 1;
            }
            let is_admins = spec.sid.eq_ignore_ascii_case(ADMINISTRATORS_GROUP_SID)
                || spec.name.eq_ignore_ascii_case("administrators");
            if is_admins && entry.classification != MemberClassification::WellKnown {
                direct_admin_sids.insert(entry.sid.to_ascii_lowercase());
                effective_admin_sids.insert(entry.sid.to_ascii_lowercase());
            }
            let should_expand = matches!(
                entry.classification,
                MemberClassification::DomainGroup | MemberClassification::CloudPrincipal
            ) && m.kind == AccountKind::Group;
            entries.push(entry);

            if should_expand {
                expand_nested_group(
                    m,
                    1,
                    domain_resolver,
                    machine_domain_sid.as_deref(),
                    joined_domain_sid.as_deref(),
                    &local_user_map,
                    &mut visited_groups,
                    &mut entries,
                    &mut orphaned_sid_count,
                    is_admins.then_some(&mut effective_admin_sids),
                );
            }
        }

        groups.push(PrivilegedGroupSnapshot {
            group_sid: spec.sid.clone(),
            group_name: spec.name.clone(),
            members: entries,
        });
    }

    let builtin_admin = local_users
        .iter()
        .find(|u| {
            rid(&u.sid) == Some(BUILTIN_ADMIN_RID)
                && machine_domain_sid
                    .as_deref()
                    .is_none_or(|m| domain_of(&u.sid).is_some_and(|d| d.eq_ignore_ascii_case(m)))
        })
        .map(|u| {
            let password_age_days = u
                .password_last_set
                .map(|t| (now_secs - t).div_euclid(SECS_PER_DAY));
            let password_age_within_policy = if u.enabled {
                Some(password_age_days.is_some_and(|age| {
                    age <= i64::from(config.builtin_admin_max_password_age_days)
                }))
            } else {
                None
            };
            BuiltinAdminPosture {
                sid: u.sid.clone(),
                name: u.name.clone(),
                enabled: u.enabled,
                password_last_set_secs: u.password_last_set,
                password_age_days,
                password_solution_present: password_solution.configured,
                password_age_within_policy,
            }
        });

    HostAdminInventorySnapshot {
        host_id: host_id.into(),
        hostname,
        machine_domain_sid,
        joined_domain_sid,
        captured_at_secs: now_secs,
        groups,
        direct_admin_count: direct_admin_sids.len(),
        local_admin_count: effective_admin_sids.len(),
        orphaned_sid_count,
        builtin_admin,
    }
}

#[expect(clippy::too_many_arguments, reason = "recursive group expansion state")]
fn expand_nested_group(
    parent: &Member,
    depth: u8,
    resolver: &dyn DomainGroupResolver,
    machine_domain_sid: Option<&str>,
    joined_domain_sid: Option<&str>,
    local_user_map: &BTreeMap<String, &LocalUser>,
    visited_groups: &mut BTreeSet<String>,
    out: &mut Vec<GroupMemberEntry>,
    orphaned_sid_count: &mut usize,
    mut effective_admin_sids: Option<&mut BTreeSet<String>>,
) {
    if depth > MAX_NESTED_GROUP_DEPTH {
        return;
    }
    let parent_key = parent.sid.to_ascii_lowercase();
    if !visited_groups.insert(parent_key) {
        return;
    }
    let Some(children) = resolver.resolve_group_members(&parent.sid) else {
        return;
    };
    for child in &children {
        let source = MembershipSource::NestedViaGroup {
            parent_group_sid: parent.sid.clone(),
            parent_group_name: parent.name.clone(),
            depth,
        };
        let entry = build_member_entry(
            child,
            source,
            machine_domain_sid,
            joined_domain_sid,
            local_user_map,
        );
        if entry.classification == MemberClassification::OrphanedSid {
            *orphaned_sid_count += 1;
        }
        if let Some(ref mut set) = effective_admin_sids
            && entry.classification != MemberClassification::WellKnown
        {
            set.insert(entry.sid.to_ascii_lowercase());
        }
        let recurse = child.kind == AccountKind::Group
            && matches!(
                entry.classification,
                MemberClassification::DomainGroup | MemberClassification::CloudPrincipal
            );
        out.push(entry);
        if recurse {
            expand_nested_group(
                child,
                depth.saturating_add(1),
                resolver,
                machine_domain_sid,
                joined_domain_sid,
                local_user_map,
                visited_groups,
                out,
                orphaned_sid_count,
                effective_admin_sids.as_deref_mut(),
            );
        }
    }
}

fn build_member_entry(
    member: &Member,
    source: MembershipSource,
    machine_domain_sid: Option<&str>,
    joined_domain_sid: Option<&str>,
    local_user_map: &BTreeMap<String, &LocalUser>,
) -> GroupMemberEntry {
    let classification = classify_member(member, machine_domain_sid, joined_domain_sid);
    let local = local_user_map
        .get(&member.sid.to_ascii_lowercase())
        .copied();
    GroupMemberEntry {
        sid: member.sid.clone(),
        name: member
            .name
            .clone()
            .or_else(|| local.map(|u| u.name.clone())),
        classification,
        enabled: local.map(|u| u.enabled),
        last_logon_secs: local.and_then(|u| u.last_logon),
        password_last_set_secs: local.and_then(|u| u.password_last_set),
        source,
    }
}

/// Direction of a privileged-group membership change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupChangeKind {
    /// Member was added to the privileged group.
    Added,
    /// Member was removed from the privileged group.
    Removed,
}

/// Raw Windows Security log group-change event (4728/4729/4732/4733/4756/4757).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityGroupEvent {
    /// Windows Security event ID (`4728`, `4732`, `4756` = add; `4729`, `4733`, `4757` = remove).
    pub event_id: u32,
    /// UTC epoch seconds of the event.
    pub timestamp_secs: i64,
    /// Target group SID.
    pub group_sid: String,
    /// Target group display name.
    pub group_name: String,
    /// Added or removed member SID.
    pub member_sid: String,
    /// Added or removed member display name, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    /// Subject / actor SID who performed the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_sid: Option<String>,
    /// Subject / actor account name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_name: Option<String>,
    /// Actor process path or image name (e.g. `C:\Windows\System32\net1.exe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_process: Option<String>,
}

/// Canonical `privilege.group_membership_changed` event emitted on group additions/removals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMembershipChangeEvent {
    /// Canonical event type (`privilege.group_membership_changed`).
    pub event_type: String,
    /// Host identifier.
    pub host_id: String,
    /// Hostname.
    pub hostname: String,
    /// UTC epoch seconds when the change occurred or was detected.
    pub timestamp_secs: i64,
    /// Group SID.
    pub group_sid: String,
    /// Group display name.
    pub group_name: String,
    /// Member SID.
    pub member_sid: String,
    /// Member display name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    /// Added or removed.
    pub change: GroupChangeKind,
    /// Actor SID who made the change, when known from Security log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_sid: Option<String>,
    /// Actor display name, when known from Security log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_name: Option<String>,
    /// Actor process path/name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_process: Option<String>,
    /// Security log event ID (`4728`/`4729`/`4732`/`4733`/`4756`/`4757`), or `None` if poll-detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_event_id: Option<u32>,
}

/// Translates a Windows Security log event (`4728`/`4732`/`4756` added;
/// `4729`/`4733`/`4757` removed) into a [`GroupMembershipChangeEvent`].
/// Returns `None` for unrelated event IDs.
#[must_use]
pub fn from_security_event(
    host_id: impl Into<String>,
    hostname: impl Into<String>,
    event: &SecurityGroupEvent,
) -> Option<GroupMembershipChangeEvent> {
    let change = match event.event_id {
        4728 | 4732 | 4756 => GroupChangeKind::Added,
        4729 | 4733 | 4757 => GroupChangeKind::Removed,
        _ => return None,
    };
    Some(GroupMembershipChangeEvent {
        event_type: EVENT_GROUP_MEMBERSHIP_CHANGED.to_owned(),
        host_id: host_id.into(),
        hostname: hostname.into(),
        timestamp_secs: event.timestamp_secs,
        group_sid: event.group_sid.clone(),
        group_name: event.group_name.clone(),
        member_sid: event.member_sid.clone(),
        member_name: event.member_name.clone(),
        change,
        actor_sid: event.actor_sid.clone(),
        actor_name: event.actor_name.clone(),
        actor_process: event.actor_process.clone(),
        security_event_id: Some(event.event_id),
    })
}

/// Computes poll-based [`GroupMembershipChangeEvent`]s by diffing direct members
/// between two consecutive [`HostAdminInventorySnapshot`]s (5-minute poll fallback).
#[must_use]
pub fn diff_snapshots(
    previous: &HostAdminInventorySnapshot,
    current: &HostAdminInventorySnapshot,
    detected_at_secs: i64,
) -> Vec<GroupMembershipChangeEvent> {
    let mut prev_map: BTreeMap<String, BTreeMap<String, &GroupMemberEntry>> = BTreeMap::new();
    for g in &previous.groups {
        let entry = prev_map
            .entry(g.group_sid.to_ascii_lowercase())
            .or_default();
        for m in &g.members {
            if matches!(m.source, MembershipSource::Direct) {
                entry.insert(m.sid.to_ascii_lowercase(), m);
            }
        }
    }

    let mut events = Vec::new();
    let mut seen_groups: BTreeSet<String> = BTreeSet::new();

    for g in &current.groups {
        let gkey = g.group_sid.to_ascii_lowercase();
        seen_groups.insert(gkey.clone());
        let prev_members = prev_map.get(&gkey);
        let mut cur_members: BTreeMap<String, &GroupMemberEntry> = BTreeMap::new();

        for m in &g.members {
            if !matches!(m.source, MembershipSource::Direct) {
                continue;
            }
            let mkey = m.sid.to_ascii_lowercase();
            cur_members.insert(mkey.clone(), m);
            if prev_members.is_none_or(|pm| !pm.contains_key(&mkey)) {
                events.push(GroupMembershipChangeEvent {
                    event_type: EVENT_GROUP_MEMBERSHIP_CHANGED.to_owned(),
                    host_id: current.host_id.clone(),
                    hostname: current.hostname.clone(),
                    timestamp_secs: detected_at_secs,
                    group_sid: g.group_sid.clone(),
                    group_name: g.group_name.clone(),
                    member_sid: m.sid.clone(),
                    member_name: m.name.clone(),
                    change: GroupChangeKind::Added,
                    actor_sid: None,
                    actor_name: None,
                    actor_process: None,
                    security_event_id: None,
                });
            }
        }

        if let Some(pm) = prev_members {
            for (mkey, old_member) in pm {
                if !cur_members.contains_key(mkey) {
                    events.push(GroupMembershipChangeEvent {
                        event_type: EVENT_GROUP_MEMBERSHIP_CHANGED.to_owned(),
                        host_id: current.host_id.clone(),
                        hostname: current.hostname.clone(),
                        timestamp_secs: detected_at_secs,
                        group_sid: g.group_sid.clone(),
                        group_name: g.group_name.clone(),
                        member_sid: old_member.sid.clone(),
                        member_name: old_member.name.clone(),
                        change: GroupChangeKind::Removed,
                        actor_sid: None,
                        actor_name: None,
                        actor_process: None,
                        security_event_id: None,
                    });
                }
            }
        }
    }

    events
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
