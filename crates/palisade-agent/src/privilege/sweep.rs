//! Applying a plan, restoring a snapshot, reconciling the journal after a
//! crash, and the `privilege.*` events they emit (#161).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_policy::model::privilege::{AdminRemovalSettings, USERS_GROUP_SID};
use palisade_proto::events::{
    Account, Event, EventType, Identity, MAX_GROUP_MEMBERS, Name, Outcome, Sid, SortedSet,
    Timestamp,
};

use super::journal::{Entry, Journal, Op, Snapshot};
use super::plan::{Plan, snapshot_of};
use super::{AccountError, LocalAccounts, Member};

/// Where `privilege.*` events go.
pub trait PrivilegeSink: Send + Sync {
    /// Offers one event; `false` if it was refused.
    fn emit(&self, event: Event) -> bool;
}

/// A sink that only logs, for builds with no pipeline.
#[derive(Debug, Default)]
pub struct LogSink;

impl PrivilegeSink for LogSink {
    fn emit(&self, event: Event) -> bool {
        tracing::info!(event = event.event_type.as_str(), action = %event.action, "privilege event");
        true
    }
}

/// What one sweep did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Members removed, as `(group, sid)`.
    pub removed: Vec<(String, String)>,
    /// Members added to `Users`.
    pub moved_to_users: Vec<String>,
    /// Whether the built-in Administrator was disabled.
    pub disabled_builtin_admin: bool,
    /// Changes that failed, as `(group or user, sid, error)`.
    pub failed: Vec<(String, String, String)>,
    /// Users whose sessions were asked to sign out.
    pub notified: Vec<u32>,
    /// Elevated processes ended.
    pub killed: usize,
    /// The snapshot the sweep took, if it took one.
    pub snapshot: Option<String>,
}

fn sids(members: &[Member]) -> Option<SortedSet<Sid, MAX_GROUP_MEMBERS>> {
    let list: Vec<Sid> = members
        .iter()
        .filter_map(|m| m.sid.parse::<Sid>().ok())
        .take(MAX_GROUP_MEMBERS)
        .collect();
    SortedSet::new(list).ok()
}

fn sid_texts(members: &[String]) -> Option<SortedSet<Sid, MAX_GROUP_MEMBERS>> {
    let list: Vec<Sid> = members
        .iter()
        .filter_map(|m| m.parse::<Sid>().ok())
        .take(MAX_GROUP_MEMBERS)
        .collect();
    SortedSet::new(list).ok()
}

fn account(sid: &str, name: Option<&str>) -> Account {
    let (domain, bare) = match name.and_then(|n| n.split_once('\\')) {
        Some((d, n)) => (Some(d), Some(n)),
        None => (None, name),
    };
    Account {
        sid: sid.parse().ok(),
        name: bare.and_then(|n| n.parse::<Name>().ok()),
        domain: domain.and_then(|d| d.parse::<Name>().ok()),
        distinguished_name: None,
    }
}

fn group_account(group: &str) -> Account {
    if group.len() > 2 && group[..2].eq_ignore_ascii_case("s-") {
        account(group, None)
    } else {
        account("", Some(group))
    }
}

/// Builds one `privilege.*` event. `None` only if a fixed text is invalid.
#[must_use]
pub fn privilege_event(
    ty: EventType,
    outcome: Outcome,
    action: &str,
    description: &str,
    at_secs: i64,
    identity: Identity,
) -> Option<Event> {
    let ts = at_secs
        .checked_mul(1_000_000)
        .and_then(Timestamp::from_unix_micros)?;
    let mut e = crate::pipeline::core::new_event(ty, outcome, action, description, ts)?;
    e.identity = Some(identity);
    Some(e)
}

/// The `privilege.admin_removed` event for one member: `outcome` is
/// `audited` in `report_only` (nothing changed), `allowed` when removed,
/// `failed` when the removal failed.
#[must_use]
pub fn removed_event(
    group: &str,
    member: &Member,
    before: &[Member],
    after: &[Member],
    outcome: Outcome,
    at_secs: i64,
) -> Option<Event> {
    let (action, description) = match outcome {
        Outcome::Audited => (
            "report_admin_removal",
            "Report only: this member would be removed from a local privileged group.",
        ),
        Outcome::Failed => (
            "remove_admin",
            "The agent could not remove a member from a local privileged group.",
        ),
        _ => (
            "remove_admin",
            "The agent removed a member from a local privileged group.",
        ),
    };
    privilege_event(
        EventType::PrivilegeAdminRemoved,
        outcome,
        action,
        description,
        at_secs,
        Identity {
            group: Some(group_account(group)),
            member: Some(account(&member.sid, member.name.as_deref())),
            members_before: sids(before),
            members_after: sids(after),
            ..Identity::default()
        },
    )
}

fn intent(
    journal: &Journal,
    op: Op,
    group: &str,
    sid: &str,
    cause: &str,
    at: i64,
) -> std::io::Result<u64> {
    let seq = journal.next_seq();
    journal.append(Entry::Intent {
        seq,
        op,
        group: group.to_owned(),
        sid: sid.to_owned(),
        cause: cause.to_owned(),
        at,
    })?;
    Ok(seq)
}

fn done(journal: &Journal, seq: u64, result: &Result<(), AccountError>) {
    let entry = Entry::Done {
        seq,
        ok: result.is_ok(),
        error: result.as_ref().err().map(ToString::to_string),
    };
    if let Err(e) = journal.append(entry) {
        tracing::warn!(error = %e, "cannot record a finished admin change");
    }
}

/// Runs `change` journalled: intent first, then the result. A change whose
/// intent cannot be written is not made.
fn journalled(
    journal: &Journal,
    op: Op,
    group: &str,
    sid: &str,
    cause: &str,
    at: i64,
    change: impl FnOnce() -> Result<(), AccountError>,
) -> Result<(), AccountError> {
    let seq = intent(journal, op, group, sid, cause, at)
        .map_err(|e| AccountError::Os(format!("admin journal: {e}")))?;
    let result = change();
    done(journal, seq, &result);
    result
}

/// Reports `plan` without changing anything (`report_only`): one audited
/// `privilege.admin_removed` per member that would go.
pub fn report(plan: &Plan, at: i64, sink: &dyn PrivilegeSink) -> usize {
    let mut n = 0;
    for g in &plan.groups {
        let after = g.after();
        for r in &g.remove {
            if let Some(e) =
                removed_event(&g.group, &r.member, &g.before, &after, Outcome::Audited, at)
                && sink.emit(e)
            {
                n += 1;
            }
        }
    }
    n
}

/// Applies `plan`: snapshots the groups once, then for each removal adds
/// the member to `Users` first (when asked, so a user is never left unable
/// to sign in), removes it, and emits `privilege.admin_removed`. Then
/// handles the removed users' sessions as `settings` says.
pub fn apply(
    accounts: &dyn LocalAccounts,
    journal: &Journal,
    settings: &AdminRemovalSettings,
    plan: &Plan,
    at: i64,
    sink: &dyn PrivilegeSink,
) -> SweepReport {
    let mut report = SweepReport::default();
    if plan.is_empty() {
        return report;
    }
    if journal.active_snapshot().is_none() {
        let builtin = plan.disable_builtin_admin.clone().map(|sid| (sid, true));
        let id = format!("snap-{at}-{}", journal.next_seq());
        let snapshot = Snapshot {
            id: id.clone(),
            at,
            groups: snapshot_of(plan),
            builtin_admin: builtin,
        };
        if let Err(e) = journal.append(Entry::Snapshot(snapshot)) {
            // No snapshot, no removal: restore must always be possible.
            tracing::error!(error = %e, "cannot snapshot the privileged groups; nothing removed");
            report
                .failed
                .push((String::new(), String::new(), e.to_string()));
            return report;
        }
        report.snapshot = Some(id);
    }
    let mut removed_users = Vec::new();
    for g in &plan.groups {
        let mut current = g.before.clone();
        for r in &g.remove {
            if r.move_to_users {
                let moved = journalled(
                    journal,
                    Op::Add,
                    USERS_GROUP_SID,
                    &r.member.sid,
                    "sweep",
                    at,
                    || accounts.add_member(USERS_GROUP_SID, &r.member.sid),
                );
                match moved {
                    Ok(()) => report.moved_to_users.push(r.member.sid.clone()),
                    Err(e) => {
                        // Leave the member where it is rather than lock it out.
                        report.failed.push((
                            USERS_GROUP_SID.into(),
                            r.member.sid.clone(),
                            e.to_string(),
                        ));
                        continue;
                    }
                }
            }
            let before = current.clone();
            let result = journalled(
                journal,
                Op::Remove,
                &g.group,
                &r.member.sid,
                "sweep",
                at,
                || accounts.remove_member(&g.group, &r.member.sid),
            );
            let outcome = match &result {
                Ok(()) => {
                    current.retain(|m| m.sid != r.member.sid);
                    report.removed.push((g.group.clone(), r.member.sid.clone()));
                    removed_users.push(r.member.sid.clone());
                    Outcome::Allowed
                }
                Err(e) => {
                    report
                        .failed
                        .push((g.group.clone(), r.member.sid.clone(), e.to_string()));
                    Outcome::Failed
                }
            };
            if let Some(e) = removed_event(&g.group, &r.member, &before, &current, outcome, at) {
                sink.emit(e);
            }
        }
    }
    if let Some(sid) = &plan.disable_builtin_admin {
        match journalled(journal, Op::Disable, "", sid, "sweep", at, || {
            accounts.set_enabled(sid, false)
        }) {
            Ok(()) => report.disabled_builtin_admin = true,
            Err(e) => report
                .failed
                .push((String::new(), sid.clone(), e.to_string())),
        }
    }
    removed_users.sort();
    removed_users.dedup();
    for sid in &removed_users {
        for session in accounts.sessions_of(sid) {
            if settings.notify_logoff
                && accounts.notify_session(
                    session,
                    "Palisade",
                    "Your administrator rights were removed. Please sign out to complete the change.",
                )
            {
                report.notified.push(session);
            }
        }
        if settings.kill_elevated_processes_of_removed_users {
            report.killed += accounts.kill_elevated_processes(sid);
        }
    }
    report
}

/// Signs out the sessions of `users` (for `force_logoff_after_minutes`,
/// once the delay has passed). Returns the sessions signed out.
pub fn force_logoff(accounts: &dyn LocalAccounts, users: &[String]) -> Vec<u32> {
    users
        .iter()
        .flat_map(|u| accounts.sessions_of(u))
        .filter(|s| accounts.logoff_session(*s))
        .collect()
}

/// What a restore did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Members added back, as `(group, sid)`.
    pub added: Vec<(String, String)>,
    /// Members removed that were not in the snapshot, as `(group, sid)`.
    pub removed: Vec<(String, String)>,
    /// Failures.
    pub failed: Vec<(String, String, String)>,
}

/// Puts each group in `snapshot` back to exactly its membership then:
/// adds the missing members and removes those added since. Re-enables the
/// built-in Administrator if the snapshot had it enabled. Emits one
/// `privilege.admin_restored` per group.
pub fn restore(
    accounts: &dyn LocalAccounts,
    journal: &Journal,
    snapshot: &Snapshot,
    at: i64,
    sink: &dyn PrivilegeSink,
) -> RestoreReport {
    let cause = format!("restore:{}", snapshot.id);
    let mut out = RestoreReport::default();
    let snapshot_groups: BTreeMap<_, _> = snapshot.groups.iter().collect();
    for (group, wanted) in snapshot_groups {
        let now: Vec<String> = match accounts.members(group) {
            Ok(m) => m.into_iter().map(|m| m.sid).collect(),
            Err(e) => {
                out.failed
                    .push((group.clone(), String::new(), e.to_string()));
                continue;
            }
        };
        for sid in wanted
            .iter()
            .filter(|w| !now.iter().any(|n| n.eq_ignore_ascii_case(w)))
        {
            match journalled(journal, Op::Add, group, sid, &cause, at, || {
                accounts.add_member(group, sid)
            }) {
                Ok(()) => out.added.push((group.clone(), sid.clone())),
                Err(e) => out.failed.push((group.clone(), sid.clone(), e.to_string())),
            }
        }
        for sid in now
            .iter()
            .filter(|n| !wanted.iter().any(|w| w.eq_ignore_ascii_case(n)))
        {
            match journalled(journal, Op::Remove, group, sid, &cause, at, || {
                accounts.remove_member(group, sid)
            }) {
                Ok(()) => out.removed.push((group.clone(), sid.clone())),
                Err(e) => out.failed.push((group.clone(), sid.clone(), e.to_string())),
            }
        }
        let after: Vec<String> = accounts
            .members(group)
            .map(|m| m.into_iter().map(|m| m.sid).collect())
            .unwrap_or_default();
        if let Some(e) = privilege_event(
            EventType::PrivilegeAdminRestored,
            if out.failed.iter().any(|f| &f.0 == group) {
                Outcome::Failed
            } else {
                Outcome::Allowed
            },
            "restore_admins",
            "The agent restored a privileged group's membership from a snapshot.",
            at,
            Identity {
                group: Some(group_account(group)),
                members_before: sid_texts(&now),
                members_after: sid_texts(&after),
                ..Identity::default()
            },
        ) {
            sink.emit(e);
        }
    }
    if let Some((sid, true)) = &snapshot.builtin_admin
        && let Err(e) = journalled(journal, Op::Enable, "", sid, &cause, at, || {
            accounts.set_enabled(sid, true)
        })
    {
        out.failed.push((String::new(), sid.clone(), e.to_string()));
    }
    if out.failed.is_empty()
        && let Err(e) = journal.append(Entry::Restored {
            snapshot: snapshot.id.clone(),
            at,
        })
    {
        out.failed
            .push((String::new(), String::new(), e.to_string()));
    }
    out
}

/// After a crash: for every change the journal started but did not finish,
/// reads the OS state and records whether the change took effect, so the
/// journal and the OS agree before the next sweep. Returns how many were
/// reconciled.
pub fn reconcile(accounts: &dyn LocalAccounts, journal: &Journal) -> usize {
    let mut n = 0;
    for entry in journal.pending() {
        let Entry::Intent {
            seq,
            op,
            group,
            sid,
            ..
        } = entry
        else {
            continue;
        };
        let took = match op {
            Op::Add | Op::Remove => accounts.members(&group).map(|m| {
                let present = m.iter().any(|m| m.sid.eq_ignore_ascii_case(&sid));
                present == (op == Op::Add)
            }),
            Op::Disable | Op::Enable => accounts.users().map(|u| {
                u.iter()
                    .find(|u| u.sid.eq_ignore_ascii_case(&sid))
                    .is_some_and(|u| u.enabled == (op == Op::Enable))
            }),
        };
        let result = match took {
            Ok(true) => Ok(()),
            Ok(false) => Err(AccountError::Os("interrupted before it took effect".into())),
            Err(e) => Err(e),
        };
        done(journal, seq, &result);
        n += 1;
    }
    n
}
