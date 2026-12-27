//! Protected local groups (#179, ISM-1650).
//!
//! Every membership change of a protected group, allowed or reverted,
//! raises `identity.local_group.changed`. A change comes from the
//! event log (Security 4732 and 4733, with the actor) through
//! [`GroupGuard::on_change`], or from a poll of the membership against the
//! last accepted baseline ([`GroupGuard::poll`], no actor).
//!
//! In user-mode-only builds this is detect-and-revert: the member is in
//! the group until the next event or poll. Prevention would need a hook in
//! the OS security process, which LSA protection forbids; with the driver,
//! a registry callback on `HKLM\SAM` blocks the write instead. Changes
//! through SAM RPC, `net localgroup`, `Add-LocalGroupMember` and the
//! local users console all end in the same membership change.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::sysctl::evaluate::{decide_group_change, protected_groups};
use palisade_policy::sysctl::{
    ControlKind, GroupChange, GroupDecision, LocalGroupControl, Override, RevertOp,
};
use palisade_proto::events::Outcome;

use super::{SysctlEvent, SysctlSink};
use crate::privilege::{AccountError, LocalAccounts};

/// What happened to one change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupResult {
    /// The change.
    pub change: GroupChange,
    /// The decision.
    pub decision: GroupDecision,
    /// The result of the revert, if one was applied.
    pub reverted: Option<Result<(), AccountError>>,
}

/// Detect-and-revert protection of local groups.
#[derive(Debug, Default)]
pub struct GroupGuard {
    baseline: BTreeMap<String, BTreeSet<String>>,
}

impl GroupGuard {
    /// A guard with no baseline: the first poll sets it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the current membership of every protected group as accepted.
    pub fn rebaseline(&mut self, control: &LocalGroupControl, accounts: &dyn LocalAccounts) {
        self.baseline.clear();
        for g in protected_groups(control) {
            if let Ok(members) = accounts.members(&g) {
                self.baseline
                    .insert(g, members.into_iter().map(|m| m.sid).collect());
            }
        }
    }

    /// The accepted members of `group`.
    #[must_use]
    pub fn accepted(&self, group: &str) -> Option<&BTreeSet<String>> {
        self.baseline.get(group)
    }

    /// Handles one change the event log reported.
    pub fn on_change(
        &mut self,
        control: &LocalGroupControl,
        accounts: &dyn LocalAccounts,
        sink: &dyn SysctlSink,
        change: GroupChange,
        overrides: &[Override],
        now: i64,
    ) -> GroupResult {
        let decision = decide_group_change(control, &change, overrides, now);
        let reverted = decision.revert.as_ref().map(|op| apply(accounts, op));
        let kept = match &reverted {
            // Never poison `self.baseline` when a revert fails transiently:
            // leaving the baseline untouched ensures future polls retry.
            Some(Ok(()) | Err(_)) => false,
            None => decision.protected,
        };
        if kept {
            let members = self.baseline.entry(change.group_sid.clone()).or_default();
            if change.added {
                members.insert(change.member_sid.clone());
            } else {
                members.remove(&change.member_sid);
            }
        }
        if let Some(ty) = decision.event {
            let outcome = match &reverted {
                Some(Ok(())) => Outcome::Blocked,
                Some(Err(_)) => Outcome::Failed,
                None if decision.would_revert && decision.override_source.is_none() => {
                    Outcome::Audited
                }
                None => Outcome::Allowed,
            };
            sink.emit(
                SysctlEvent::new(ty, ControlKind::LocalGroups, outcome, now)
                    .with("group.sid", Some(change.group_sid.as_str()))
                    .with("group.name", Some(change.group_name.as_str()))
                    .with("member.sid", Some(change.member_sid.as_str()))
                    .with(
                        "group.change",
                        Some(if change.added { "added" } else { "removed" }),
                    )
                    .with(
                        "group.reverted",
                        Some(matches!(reverted, Some(Ok(()))).to_string()),
                    )
                    .with(
                        "override.source",
                        decision
                            .override_source
                            .map(|s| format!("{s:?}").to_ascii_lowercase()),
                    ),
            );
        }
        GroupResult {
            change,
            decision,
            reverted,
        }
    }

    /// Compares every protected group with the baseline and handles each
    /// difference as a change with an unknown actor. The first poll of a
    /// group only records its membership.
    pub fn poll(
        &mut self,
        control: &LocalGroupControl,
        accounts: &dyn LocalAccounts,
        sink: &dyn SysctlSink,
        overrides: &[Override],
        now: i64,
    ) -> Vec<GroupResult> {
        let mut out = Vec::new();
        for group in protected_groups(control) {
            let Ok(members) = accounts.members(&group) else {
                continue;
            };
            let current: BTreeSet<String> = members.into_iter().map(|m| m.sid).collect();
            let Some(before) = self.baseline.get(&group).cloned() else {
                self.baseline.insert(group, current);
                continue;
            };
            let added = current.difference(&before).map(|m| (m.clone(), true));
            let removed = before.difference(&current).map(|m| (m.clone(), false));
            let changes: Vec<(String, bool)> = added.chain(removed).collect();
            for (member_sid, added) in changes {
                let change = GroupChange {
                    group_sid: group.clone(),
                    group_name: group.clone(),
                    member_sid,
                    added,
                    actor: None,
                };
                out.push(self.on_change(control, accounts, sink, change, overrides, now));
            }
        }
        out
    }
}

/// Applies one revert.
///
/// # Errors
///
/// The OS failure.
pub fn apply(accounts: &dyn LocalAccounts, op: &RevertOp) -> Result<(), AccountError> {
    match op {
        RevertOp::RemoveMember {
            group_sid,
            member_sid,
        } => accounts.remove_member(group_sid, member_sid),
        RevertOp::AddMember {
            group_sid,
            member_sid,
        } => accounts.add_member(group_sid, member_sid),
    }
}
