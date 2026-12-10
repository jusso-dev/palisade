//! Host evaluators from the #210 probes: local Administrators, local admin
//! password management, audit policy readiness, platform protections and
//! privileged operating environment indicators.

use std::collections::BTreeMap;

use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};

use super::accounts::is_privileged;
use super::{
    AuditSetting, AuditSubcategory, HostProbe, HostRole, LocalAdminMember, LocalGroupChange,
    MemberKind, PlatformProtections, RapConfig, RapSnapshot, same_name,
};
use crate::compliance::{ControlResult, Outcome};

/// The audit subcategories ISM-1509 and ISM-1650 depend on; each needs
/// Success and Failure.
pub const REQUIRED_AUDIT: [AuditSubcategory; 7] = [
    AuditSubcategory::SensitivePrivilegeUse,
    AuditSubcategory::Logon,
    AuditSubcategory::OtherLogonLogoff,
    AuditSubcategory::SpecialLogon,
    AuditSubcategory::UserAccountManagement,
    AuditSubcategory::ComputerAccountManagement,
    AuditSubcategory::SecurityGroupManagement,
];

/// Whether a local Administrators member is approved: the built-in
/// Administrator, a configured approved name, a privileged directory group,
/// or a privileged directory account.
fn approved_member(m: &LocalAdminMember, snapshot: &RapSnapshot, config: &RapConfig) -> bool {
    if m.kind == MemberKind::BuiltIn {
        return true;
    }
    let short = m.name.rsplit('\\').next().unwrap_or(&m.name);
    if config
        .approved_local_admins
        .iter()
        .any(|a| same_name(a, &m.name) || same_name(a, short))
    {
        return true;
    }
    if m.kind != MemberKind::Domain {
        return false;
    }
    if m.is_group {
        return config.privileged_groups.iter().any(|g| same_name(g, short));
    }
    snapshot.directory.as_ref().is_some_and(|d| {
        d.accounts
            .iter()
            .any(|a| same_name(&a.sam_account_name, short) && is_privileged(a, config))
    })
}

/// One host's row in the local Administrators report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAdminRow {
    /// The host.
    pub host: String,
    /// When it was probed.
    pub probed_at: Timestamp,
    /// The membership, or `None` when not probed.
    pub members: Option<Vec<LocalAdminMember>>,
    /// Members that are standard users, not approved administrators.
    pub standard_user_admins: Vec<String>,
    /// Whether the built-in Administrator is enabled.
    pub builtin_admin_enabled: Option<bool>,
    /// Whether local admin passwords are managed.
    pub password_managed: Option<bool>,
    /// The membership changes in the window, oldest first.
    pub changes: Vec<LocalGroupChange>,
}

/// The local Administrators report, one row per host, ordered by host.
#[must_use]
pub fn host_admin_rows(snapshot: &RapSnapshot, config: &RapConfig) -> Vec<HostAdminRow> {
    let mut rows: Vec<HostAdminRow> = snapshot
        .hosts
        .iter()
        .map(|h| {
            let members = h.local_admins.clone().map(|mut m| {
                m.sort();
                m
            });
            let standard_user_admins = members
                .iter()
                .flatten()
                .filter(|m| m.enabled && !approved_member(m, snapshot, config))
                .map(|m| m.name.clone())
                .collect();
            let builtin_admin_enabled = members
                .as_ref()
                .map(|m| m.iter().any(|x| x.kind == MemberKind::BuiltIn && x.enabled));
            let mut changes: Vec<LocalGroupChange> = snapshot
                .group_changes
                .iter()
                .filter(|c| c.admin_group && same_name(&c.host, &h.host))
                .cloned()
                .collect();
            changes.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.cmp(b)));
            HostAdminRow {
                host: h.host.clone(),
                probed_at: h.probed_at,
                members,
                standard_user_admins,
                builtin_admin_enabled,
                password_managed: h.local_admin_password_managed,
                changes,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.host.cmp(&b.host));
    rows
}

/// ISM-1508: privileged access is limited to what duties need. Standard
/// users in local Administrators, an enabled built-in Administrator and
/// privileged service accounts that may log on interactively fail it.
#[must_use]
pub fn evaluate_least_privilege(snapshot: &RapSnapshot, config: &RapConfig) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1508"],
        "Privileged access is limited to that required for duties",
    );
    let rows = host_admin_rows(snapshot, config);
    let mut unprobed = 0usize;
    for row in &rows {
        if row.members.is_none() {
            unprobed += 1;
            continue;
        }
        for user in &row.standard_user_admins {
            r.fail(format!(
                "{user} is a member of local Administrators on {}",
                row.host
            ));
        }
        if row.builtin_admin_enabled == Some(true) {
            r.fail(format!(
                "the built-in Administrator is enabled on {}",
                row.host
            ));
        }
    }
    if let Some(dir) = &snapshot.directory {
        for a in &dir.accounts {
            if !a.is_lure
                && a.enabled
                && a.is_service
                && a.interactive_logon_allowed
                && is_privileged(a, config)
            {
                r.fail(format!(
                    "privileged service account {} may log on interactively",
                    a.sam_account_name
                ));
            }
        }
    }
    if rows.is_empty() || unprobed == rows.len() {
        r.degrade(
            Outcome::NoVisibility,
            "no host has reported its local Administrators membership",
        );
    } else if unprobed > 0 {
        r.note(format!(
            "{unprobed} of {} hosts have not reported local Administrators membership",
            rows.len()
        ));
    }
    r
}

/// ISM-1685: local administrator credentials are unique, unpredictable and
/// managed.
#[must_use]
pub fn evaluate_local_admin_credentials(snapshot: &RapSnapshot) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1685"],
        "Local administrator credentials are unique, unpredictable and managed",
    );
    let mut hosts: Vec<&HostProbe> = snapshot.hosts.iter().collect();
    hosts.sort_by(|a, b| a.host.cmp(&b.host));
    let mut probed = 0usize;
    for h in &hosts {
        match h.local_admin_password_managed {
            Some(true) => probed += 1,
            Some(false) => {
                probed += 1;
                r.fail(format!("{} has no local admin password management", h.host));
            }
            None => {}
        }
    }
    if probed == 0 {
        r.degrade(
            Outcome::NoVisibility,
            "no host has reported local admin password management",
        );
    } else if probed < hosts.len() {
        r.note(format!(
            "{} of {} hosts have not reported local admin password management",
            hosts.len() - probed,
            hosts.len()
        ));
    }
    r
}

/// One host's audit policy readiness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAuditRow {
    /// The host.
    pub host: String,
    /// The required subcategories and their setting; `None` if not probed.
    pub settings: Option<BTreeMap<AuditSubcategory, AuditSetting>>,
    /// The required subcategories missing Success or Failure.
    pub missing: Vec<AuditSubcategory>,
}

/// Audit policy readiness, one row per host, ordered by host.
#[must_use]
pub fn host_audit_rows(snapshot: &RapSnapshot) -> Vec<HostAuditRow> {
    let mut rows: Vec<HostAuditRow> = snapshot
        .hosts
        .iter()
        .map(|h| {
            let settings = h.audit_policy.as_ref().map(|p| {
                REQUIRED_AUDIT
                    .iter()
                    .map(|s| (*s, p.get(s).copied().unwrap_or_default()))
                    .collect::<BTreeMap<_, _>>()
            });
            let missing = settings
                .iter()
                .flatten()
                .filter(|(_, v)| !(v.success && v.failure))
                .map(|(k, _)| *k)
                .collect();
            HostAuditRow {
                host: h.host.clone(),
                settings,
                missing,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.host.cmp(&b.host));
    rows
}

/// ISM-1509 and ISM-1650: privileged access events, and privileged account
/// and security group changes, are logged. The audit policy must record
/// Success and Failure for every [`REQUIRED_AUDIT`] subcategory.
#[must_use]
pub fn evaluate_audit_policy(snapshot: &RapSnapshot) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1509", "ISM-1650"],
        "Privileged access events and privileged account and group changes are logged",
    );
    let rows = host_audit_rows(snapshot);
    let mut probed = 0usize;
    for row in &rows {
        if row.settings.is_none() {
            continue;
        }
        probed += 1;
        for s in &row.missing {
            r.fail(format!(
                "{} does not audit {} for Success and Failure",
                row.host,
                s.label()
            ));
        }
    }
    if probed == 0 {
        r.degrade(
            Outcome::NoVisibility,
            "no host has reported its audit policy",
        );
    } else if probed < rows.len() {
        r.note(format!(
            "{} of {} hosts have not reported their audit policy",
            rows.len() - probed,
            rows.len()
        ));
    }
    r.note("central logging of these events is evidenced by the event logging report");
    r
}

/// One host's platform protections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProtectionRow {
    /// The host.
    pub host: String,
    /// Its protections.
    pub protections: PlatformProtections,
}

/// Platform protections, one row per host, ordered by host.
#[must_use]
pub fn host_protection_rows(snapshot: &RapSnapshot) -> Vec<HostProtectionRow> {
    let mut rows: Vec<HostProtectionRow> = snapshot
        .hosts
        .iter()
        .map(|h| HostProtectionRow {
            host: h.host.clone(),
            protections: h.protections,
        })
        .collect();
    rows.sort_by(|a, b| a.host.cmp(&b.host));
    rows
}

type ProtectionField = fn(&PlatformProtections) -> Option<bool>;

const PROTECTIONS: [(&str, &str, ProtectionField); 4] = [
    ("ISM-1896", "Memory integrity is enabled", |p| {
        p.hypervisor_code_integrity
    }),
    (
        "ISM-1861",
        "Local Security Authority protection is enabled",
        |p| p.lsa_protection,
    ),
    ("ISM-1686", "Credential isolation is enabled", |p| {
        p.credential_isolation
    }),
    ("ISM-1897", "Remote credential protection is enabled", |p| {
        p.remote_credential_protection
    }),
];

/// ISM-1896, ISM-1861, ISM-1686 and ISM-1897: the ML3 platform protections,
/// one result per control.
#[must_use]
pub fn evaluate_platform_protections(snapshot: &RapSnapshot) -> Vec<ControlResult> {
    let rows = host_protection_rows(snapshot);
    PROTECTIONS
        .iter()
        .map(|(control, title, field)| {
            let mut r = ControlResult::new(&[control], title);
            let mut probed = 0usize;
            for row in &rows {
                match field(&row.protections) {
                    Some(true) => probed += 1,
                    Some(false) => {
                        probed += 1;
                        r.fail(format!("{} has it disabled", row.host));
                    }
                    None => {}
                }
            }
            if probed == 0 {
                r.degrade(
                    Outcome::NoVisibility,
                    "no host has reported this protection",
                );
            } else if probed < rows.len() {
                r.note(format!(
                    "{} of {} hosts have not reported this protection",
                    rows.len() - probed,
                    rows.len()
                ));
            }
            r
        })
        .collect()
}

/// ISM-1689, ISM-1688 and ISM-1387: privileged operating environment
/// indicators. These are informational. Privileged logons to workstations
/// come from ingested 4624/4672 events; without them, and for jump-server
/// use, the result is **No visibility** with a manual attestation slot.
#[must_use]
pub fn evaluate_environment(snapshot: &RapSnapshot, config: &RapConfig) -> Vec<ControlResult> {
    let mut logons = ControlResult::new(
        &["ISM-1689", "ISM-1688"],
        "Privileged accounts do not log on to unprivileged operating environments",
    );
    match (&snapshot.logons, &snapshot.directory) {
        (Some(events), Some(dir)) => {
            let roles: BTreeMap<String, HostRole> = snapshot
                .hosts
                .iter()
                .map(|h| (h.host.to_ascii_lowercase(), h.role))
                .collect();
            let mut seen: BTreeMap<(String, String), u64> = BTreeMap::new();
            for l in events {
                let workstation =
                    roles.get(&l.host.to_ascii_lowercase()) == Some(&HostRole::Workstation);
                let privileged = dir.accounts.iter().any(|a| {
                    !a.is_lure
                        && same_name(&a.sam_account_name, &l.account)
                        && is_privileged(a, config)
                });
                if workstation && privileged {
                    *seen
                        .entry((l.account.to_ascii_lowercase(), l.host.to_ascii_lowercase()))
                        .or_insert(0) += 1;
                }
            }
            for ((account, host), n) in seen {
                logons.fail(format!(
                    "privileged account {account} logged on to workstation {host} ({n} logons)"
                ));
            }
            logons.note(format!(
                "{} logon events from Security events 4624 and 4672 were analysed",
                events.len()
            ));
        }
        (None, _) => logons.degrade(
            Outcome::NoVisibility,
            "Security events 4624 and 4672 are not ingested",
        ),
        (Some(_), None) => logons.degrade(
            Outcome::NoVisibility,
            "the directory is not synced, so privileged accounts are unknown",
        ),
    }
    attest(&mut logons, snapshot);

    let mut jump = ControlResult::new(
        &["ISM-1387"],
        "Administrative activities are conducted through jump servers",
    );
    jump.degrade(
        Outcome::NoVisibility,
        "jump server use cannot be determined from endpoint evidence",
    );
    attest(&mut jump, snapshot);
    vec![logons, jump]
}

/// Adds any manual attestations for the result's controls as notes.
fn attest(r: &mut ControlResult, snapshot: &RapSnapshot) {
    for c in r.controls.clone() {
        if let Some(a) = snapshot.attestations.get(&c) {
            r.note(format!(
                "{c} manually attested by {} at {}: {}",
                a.attested_by, a.attested_at, a.statement
            ));
        }
    }
}
