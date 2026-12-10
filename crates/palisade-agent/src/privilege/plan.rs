//! The change list: from the policy and the current membership, what a
//! sweep removes, what it keeps and why. `report_only` reports exactly this.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_policy::model::privilege::{
    AdminRemovalSettings, BuiltinAdmin, MemberAction, PrivilegedGroup, USERS_GROUP_SID,
};

use super::principal::{PreserveReason, Preserver};
use super::{AccountError, AccountKind, LocalAccounts, Member};

/// The SID of `BUILTIN\Administrators`.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// One member the sweep keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The member.
    pub member: Member,
    /// Why.
    pub reason: PreserveReason,
}

/// One change to one group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// The member.
    pub member: Member,
    /// Also add it to `Users`, so it can still sign in interactively.
    pub move_to_users: bool,
}

/// The plan for one group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPlan {
    /// The group's SID (or the custom group's name, as configured).
    pub group: String,
    /// The membership now.
    pub before: Vec<Member>,
    /// Members that stay.
    pub kept: Vec<Kept>,
    /// Members that go.
    pub remove: Vec<Removal>,
}

impl GroupPlan {
    /// The membership after the plan is applied.
    #[must_use]
    pub fn after(&self) -> Vec<Member> {
        self.before
            .iter()
            .filter(|m| !self.remove.iter().any(|r| r.member.sid == m.sid))
            .cloned()
            .collect()
    }
}

/// Why the plan holds back a change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hold {
    /// No recovery principal would be left in `Administrators`; nothing is
    /// removed from it.
    NoRecoveryPrincipal,
    /// `builtin_admin: disable` was not applied because no recovery path
    /// was verified.
    BuiltinAdminKeptNoRecoveryPath,
}

impl Hold {
    /// A short stable label.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NoRecoveryPrincipal => "no_recovery_principal",
            Self::BuiltinAdminKeptNoRecoveryPath => "builtin_admin_kept_no_recovery_path",
        }
    }
}

/// The whole change list for one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// One entry per swept group that exists on the device.
    pub groups: Vec<GroupPlan>,
    /// The built-in Administrator's SID, to disable.
    pub disable_builtin_admin: Option<String>,
    /// Changes the safeguards held back.
    pub holds: Vec<Hold>,
    /// Groups that could not be read, with the error.
    pub unreadable: Vec<(String, String)>,
}

impl Plan {
    /// Whether the plan changes nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.iter().all(|g| g.remove.is_empty()) && self.disable_builtin_admin.is_none()
    }

    /// Every removal, with its group.
    pub fn removals(&self) -> impl Iterator<Item = (&str, &Removal)> {
        self.groups
            .iter()
            .flat_map(|g| g.remove.iter().map(move |r| (g.group.as_str(), r)))
    }

    /// The plan as a human-readable report, one line per change, sorted.
    /// This is the dry-run ("backup") report of `report_only`.
    #[must_use]
    pub fn report(&self) -> String {
        let mut lines = Vec::new();
        for g in &self.groups {
            for r in &g.remove {
                lines.push(format!(
                    "remove {} ({}) from {}{}",
                    r.member.sid,
                    r.member.name.as_deref().unwrap_or("?"),
                    g.group,
                    if r.move_to_users {
                        "; add to Users"
                    } else {
                        ""
                    }
                ));
            }
            for k in &g.kept {
                lines.push(format!(
                    "keep {} ({}) in {}: {}",
                    k.member.sid,
                    k.member.name.as_deref().unwrap_or("?"),
                    g.group,
                    k.reason.label()
                ));
            }
        }
        if let Some(sid) = &self.disable_builtin_admin {
            lines.push(format!("disable {sid}"));
        }
        for h in &self.holds {
            lines.push(format!("hold {}", h.as_str()));
        }
        for (g, e) in &self.unreadable {
            lines.push(format!("unreadable {g}: {e}"));
        }
        lines.sort();
        lines.join("\n")
    }
}

/// Whether a member is an interactive user that `move_to_users` should
/// keep able to sign in.
fn is_user(member: &Member) -> bool {
    matches!(member.kind, AccountKind::User | AccountKind::Unknown)
        && !member.sid.starts_with("S-1-5-32-")
}

/// The groups `settings` sweeps, as SIDs or configured names.
#[must_use]
pub fn swept_groups(settings: &AdminRemovalSettings) -> Vec<String> {
    let mut out: Vec<String> = settings.groups.iter().map(|g| g.sid().to_owned()).collect();
    for g in &settings.custom_groups {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(g)) {
            out.push(g.clone());
        }
    }
    out
}

/// Whether a recovery path for disabling the built-in Administrator is
/// verified: an OS-native local administrator password solution, or a
/// preserved directory principal staying in `Administrators`.
fn recovery_path(password_solution: bool, admins: Option<&GroupPlan>) -> bool {
    password_solution
        || admins.is_some_and(|g| {
            g.kept.iter().any(|k| {
                matches!(
                    k.reason,
                    PreserveReason::DomainAdmins | PreserveReason::Policy(_)
                ) && (k.member.sid.starts_with("S-1-5-21-") || super::is_cloud_sid(&k.member.sid))
            })
        })
}

/// Works out the plan. `password_solution` says whether an OS-native
/// local administrator password solution is configured (see
/// [`super::hygiene`]).
#[must_use]
pub fn plan(
    accounts: &dyn LocalAccounts,
    settings: &AdminRemovalSettings,
    preserver: &Preserver<'_>,
    password_solution: bool,
) -> Plan {
    let mut out = Plan::default();
    for group in swept_groups(settings) {
        let before = match accounts.members(&group) {
            Ok(m) => m,
            // A group that does not exist on this edition is not an error.
            Err(AccountError::NotFound(_)) => continue,
            Err(e) => {
                out.unreadable.push((group, e.to_string()));
                continue;
            }
        };
        let mut kept = Vec::new();
        let mut remove = Vec::new();
        for m in &before {
            match preserver.reason(m) {
                Some(reason) => kept.push(Kept {
                    member: m.clone(),
                    reason,
                }),
                None => remove.push(Removal {
                    member: m.clone(),
                    move_to_users: settings.action_on_member == MemberAction::MoveToUsers
                        && is_user(m),
                }),
            }
        }
        let is_admins = group.eq_ignore_ascii_case(ADMINISTRATORS_SID);
        if is_admins && !remove.is_empty() && !kept.iter().any(|k| k.reason.is_recovery()) {
            // Never leave Administrators without a way back in.
            out.holds.push(Hold::NoRecoveryPrincipal);
            for r in remove.drain(..) {
                kept.push(Kept {
                    member: r.member,
                    reason: PreserveReason::BuiltinAdmin,
                });
            }
        }
        out.groups.push(GroupPlan {
            group,
            before,
            kept,
            remove,
        });
    }
    // A member moved to Users that is still in another swept group is fine;
    // one already in Users needs no add.
    if let Ok(users) = accounts.members(USERS_GROUP_SID) {
        for g in &mut out.groups {
            for r in &mut g.remove {
                if users.iter().any(|u| u.sid == r.member.sid) {
                    r.move_to_users = false;
                }
            }
        }
    }
    if settings.builtin_admin == BuiltinAdmin::Disable {
        let admins = out
            .groups
            .iter()
            .find(|g| g.group.eq_ignore_ascii_case(ADMINISTRATORS_SID));
        let builtin = accounts
            .users()
            .ok()
            .and_then(|u| u.into_iter().find(|u| preserver.is_builtin_admin(&u.sid)));
        if let Some(builtin) = builtin.filter(|u| u.enabled) {
            if recovery_path(password_solution, admins) {
                out.disable_builtin_admin = Some(builtin.sid);
            } else {
                out.holds.push(Hold::BuiltinAdminKeptNoRecoveryPath);
            }
        }
    }
    out
}

/// The membership of each swept group, by group, for a snapshot.
#[must_use]
pub fn snapshot_of(plan: &Plan) -> BTreeMap<String, Vec<String>> {
    plan.groups
        .iter()
        .map(|g| {
            let mut sids: Vec<String> = g.before.iter().map(|m| m.sid.clone()).collect();
            sids.sort();
            (g.group.clone(), sids)
        })
        .collect()
}

/// The groups that are well-known privileged groups by SID, for the guard.
#[must_use]
pub fn well_known_sid(name_or_sid: &str) -> Option<PrivilegedGroup> {
    PrivilegedGroup::ALL
        .into_iter()
        .find(|g| g.sid().eq_ignore_ascii_case(name_or_sid))
}
