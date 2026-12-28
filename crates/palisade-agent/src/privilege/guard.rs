//! Privileged-group protection: detect and revert (#161).
//!
//! The guard keeps the membership it last accepted for each protected
//! group. A member that appears after that is a change. It comes either
//! from a poll ([`Guard::poll`]) or from an `identity.local_group.changed`
//! event (event-log 4732, 4728, 4756) through [`Guard::on_event`], which
//! also names the actor. Whether the change stays depends on the mode:
//!
//! - `elevated_apps`: reverted when the actor was elevated by Palisade or
//!   runs in a session-admin grant (#158), as [`ActorOracle`] says. A poll
//!   cannot name the actor, so in this mode a polled change is accepted
//!   and reported only by the next event or sweep.
//! - `everyone_except_preserved`: reverted unless the actor is preserved
//!   (or, for a poll with no actor, the member itself is preserved), or a
//!   support token is in use.
//!
//! A reverted change emits `privilege.group_change_reverted` with the actor
//! and the membership before and after. Detect and revert leaves a short
//! window in which the member is in the group: the time to the next event
//! or poll. Preventing the change outright would need hooks inside the OS's
//! security process, which LSA protection forbids, so it is not done. For
//! processes Palisade itself elevates, command-line rules (E07) can also
//! block `net localgroup … /add` and `Add-LocalGroupMember`, on a
//! best-effort basis.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::model::privilege::{
    AdminRemovalSettings, PrivilegedGroupProtection, ProtectionMode,
};
use palisade_proto::events::{
    Account, Event, EventType, Identity, Name, Outcome, Process, Sid, User,
};

use super::journal::{Entry, Journal, Op};
use super::principal::{Preserver, matches_principal, normalize_ephemeral_account_names};
use super::sweep::{PrivilegeSink, privilege_event};
use super::{AccountKind, LocalAccounts, LocalUser, Member};

/// Who made a change, as far as the agent knows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actor {
    /// The user's SID.
    pub user_sid: Option<String>,
    /// `DOMAIN\name`.
    pub user_name: Option<String>,
    /// The logon session ID.
    pub logon_id: Option<u64>,
    /// The process, when known.
    pub pid: Option<u32>,
    /// The process image path, when known.
    pub image: Option<String>,
}

/// What the agent knows about elevation (#158).
pub trait ActorOracle: Send + Sync {
    /// Whether `actor` runs elevated by Palisade, or in a session-admin
    /// grant.
    fn palisade_elevated(&self, actor: &Actor) -> bool;
    /// Whether a support token currently allows privileged-group changes.
    fn support_token_active(&self) -> bool;
    /// Exact bare names of local ephemeral accounts currently provisioned by
    /// Palisade (empty when ephemeral-admin mode is disabled).
    fn active_ephemeral_accounts(&self) -> Vec<String> {
        Vec::new()
    }
}

/// No elevation broker yet: nothing is elevated by Palisade.
#[derive(Debug, Default)]
pub struct NoElevation;

impl ActorOracle for NoElevation {
    fn palisade_elevated(&self, _: &Actor) -> bool {
        false
    }
    fn support_token_active(&self) -> bool {
        false
    }
}

/// What the guard decided about one change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The change stays; the baseline now includes it.
    Accepted,
    /// The change was reverted.
    Reverted,
    /// The revert failed, with the error.
    RevertFailed(String),
}

/// The guard's state.
#[derive(Debug, Default)]
pub struct Guard {
    /// Protected group (SID or name) to accepted member SIDs.
    baseline: BTreeMap<String, BTreeSet<String>>,
    /// Local user SIDs known to exist.
    users: Option<BTreeSet<String>>,
}

/// The protected groups, as SIDs or configured names.
#[must_use]
pub fn protected_groups(p: &PrivilegedGroupProtection) -> Vec<String> {
    let mut out: Vec<String> = p.groups.iter().map(|g| g.sid().to_owned()).collect();
    for g in &p.custom_groups {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(g)) {
            out.push(g.clone());
        }
    }
    out
}

fn decide(
    mode: ProtectionMode,
    actor: Option<&Actor>,
    member: &Member,
    removal: &AdminRemovalSettings,
    preserver: &Preserver<'_>,
    oracle: &dyn ActorOracle,
) -> bool {
    if oracle.support_token_active() {
        return false;
    }
    match mode {
        ProtectionMode::Off => false,
        ProtectionMode::ElevatedApps => actor.is_some_and(|a| oracle.palisade_elevated(a)),
        ProtectionMode::EveryoneExceptPreserved => match actor {
            Some(a) if oracle.palisade_elevated(a) => true,
            Some(a) => !actor_preserved(a, removal),
            // No actor: keep a member that is itself preserved or an active
            // Palisade-provisioned machine-local ephemeral account.
            None => {
                if preserver.reason(member).is_some() {
                    false
                } else if member.kind == AccountKind::User {
                    let oracle_ephemerals =
                        normalize_ephemeral_account_names(oracle.active_ephemeral_accounts());
                    !preserver.is_active_ephemeral_in(
                        &member.sid,
                        member.name.as_deref(),
                        &oracle_ephemerals,
                    )
                } else {
                    true
                }
            }
        },
    }
}

fn actor_preserved(actor: &Actor, removal: &AdminRemovalSettings) -> bool {
    let as_member = Member {
        sid: actor.user_sid.clone().unwrap_or_default(),
        name: actor.user_name.clone(),
        kind: AccountKind::User,
    };
    if as_member.sid.is_empty() && as_member.name.is_none() {
        return false;
    }
    // SYSTEM making the change is the OS (or the agent) itself.
    as_member.sid == "S-1-5-18"
        || removal
            .break_glass_account
            .as_deref()
            .is_some_and(|b| matches_principal(b, &as_member))
        || removal
            .preserve
            .iter()
            .any(|p| matches_principal(&p.principal, &as_member))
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

fn actor_fields(e: &mut Event, actor: Option<&Actor>) {
    let Some(a) = actor else { return };
    let (domain, name) = match a.user_name.as_deref().and_then(|n| n.split_once('\\')) {
        Some((d, n)) => (Some(d), Some(n)),
        None => (None, a.user_name.as_deref()),
    };
    e.user = Some(User {
        sid: a.user_sid.as_deref().and_then(|s| s.parse::<Sid>().ok()),
        name: name.and_then(|n| n.parse().ok()),
        domain: domain.and_then(|d| d.parse().ok()),
        logon_id: a.logon_id,
        ..User::default()
    });
    if a.pid.is_some() || a.image.is_some() {
        e.process = Some(Process {
            pid: a.pid,
            image_path: a.image.as_deref().and_then(|i| i.parse().ok()),
            ..Process::default()
        });
    }
}

impl Guard {
    /// A guard with no baseline: the first poll sets it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts the current membership of every protected group as the
    /// baseline (after a sweep, or on start).
    pub fn rebaseline(&mut self, accounts: &dyn LocalAccounts, groups: &[String]) {
        self.baseline.clear();
        for g in groups {
            if let Ok(m) = accounts.members(g) {
                self.baseline
                    .insert(g.clone(), m.into_iter().map(|m| m.sid).collect());
            }
        }
        self.users = accounts
            .users()
            .ok()
            .map(|u| u.into_iter().map(|u| u.sid).collect());
    }

    /// Whether the guard has a baseline.
    #[must_use]
    pub fn has_baseline(&self) -> bool {
        !self.baseline.is_empty()
    }

    #[expect(clippy::too_many_arguments, reason = "one call site per source")]
    fn handle(
        &mut self,
        accounts: &dyn LocalAccounts,
        journal: &Journal,
        protection: &PrivilegedGroupProtection,
        removal: &AdminRemovalSettings,
        preserver: &Preserver<'_>,
        oracle: &dyn ActorOracle,
        sink: &dyn PrivilegeSink,
        group: &str,
        member: &Member,
        actor: Option<&Actor>,
        at: i64,
    ) -> Verdict {
        let revert = decide(protection.mode, actor, member, removal, preserver, oracle);
        let base = self.baseline.entry(group.to_owned()).or_default();
        if !revert {
            base.insert(member.sid.clone());
            return Verdict::Accepted;
        }
        let before = accounts
            .members(group)
            .map(|m| m.into_iter().map(|m| m.sid).collect::<Vec<_>>())
            .unwrap_or_default();
        let seq = journal.next_seq();
        let journalled = journal.append(Entry::Intent {
            seq,
            op: Op::Remove,
            group: group.to_owned(),
            sid: member.sid.clone(),
            cause: "revert".into(),
            at,
        });
        let result = match journalled {
            Ok(()) => accounts.remove_member(group, &member.sid),
            Err(e) => Err(super::AccountError::Os(format!("admin journal: {e}"))),
        };
        let _ = journal.append(Entry::Done {
            seq,
            ok: result.is_ok(),
            error: result.as_ref().err().map(ToString::to_string),
        });
        let after: Vec<String> = before
            .iter()
            .filter(|s| result.is_err() || !s.eq_ignore_ascii_case(&member.sid))
            .cloned()
            .collect();
        let (outcome, verdict) = match &result {
            Ok(()) => (Outcome::Blocked, Verdict::Reverted),
            Err(e) => (Outcome::Failed, Verdict::RevertFailed(e.to_string())),
        };
        let to_set = |v: &[String]| {
            palisade_proto::events::SortedSet::new(
                v.iter().filter_map(|s| s.parse::<Sid>().ok()).collect(),
            )
            .ok()
        };
        if let Some(mut e) = privilege_event(
            EventType::PrivilegeGroupChangeReverted,
            outcome,
            "revert_group_change",
            "The agent reverted an unauthorised addition to a protected privileged group.",
            at,
            Identity {
                group: Some(account(group, None)),
                member: Some(account(&member.sid, member.name.as_deref())),
                members_before: to_set(&before),
                members_after: to_set(&after),
                ..Identity::default()
            },
        ) {
            actor_fields(&mut e, actor);
            sink.emit(e);
        }
        verdict
    }

    /// Compares every protected group with the baseline and handles each
    /// new member as a change with an unknown actor. Members that left are
    /// dropped from the baseline. Also detects new local accounts.
    #[expect(clippy::too_many_arguments, reason = "the guard's whole context")]
    pub fn poll(
        &mut self,
        accounts: &dyn LocalAccounts,
        journal: &Journal,
        protection: &PrivilegedGroupProtection,
        removal: &AdminRemovalSettings,
        preserver: &Preserver<'_>,
        oracle: &dyn ActorOracle,
        sink: &dyn PrivilegeSink,
        at: i64,
    ) -> Vec<(String, String, Verdict)> {
        let mut out = Vec::new();
        for group in protected_groups(protection) {
            let Ok(now) = accounts.members(&group) else {
                continue;
            };
            let Some(base) = self.baseline.get(&group).cloned() else {
                self.baseline
                    .insert(group.clone(), now.into_iter().map(|m| m.sid).collect());
                continue;
            };
            if let Some(b) = self.baseline.get_mut(&group) {
                b.retain(|s| now.iter().any(|m| &m.sid == s));
            }
            for m in now.iter().filter(|m| !base.contains(&m.sid)) {
                let v = self.handle(
                    accounts, journal, protection, removal, preserver, oracle, sink, &group, m,
                    None, at,
                );
                out.push((group.clone(), m.sid.clone(), v));
            }
        }
        if protection.protect_local_account_creation {
            self.poll_users(accounts, protection, preserver, oracle, sink, None, at);
        }
        out
    }

    /// Handles one canonical `identity.local_group.changed` event
    /// (`add_member`): when the group is protected and the member is new,
    /// decides with the event's actor.
    #[expect(clippy::too_many_arguments, reason = "the guard's whole context")]
    pub fn on_event(
        &mut self,
        accounts: &dyn LocalAccounts,
        journal: &Journal,
        protection: &PrivilegedGroupProtection,
        removal: &AdminRemovalSettings,
        preserver: &Preserver<'_>,
        oracle: &dyn ActorOracle,
        sink: &dyn PrivilegeSink,
        event: &Event,
        at: i64,
    ) -> Option<Verdict> {
        if event.event_type != EventType::IdentityLocalGroupChanged
            && event.event_type != EventType::IdentityGroupChanged
        {
            return None;
        }
        if event.action.as_str() != "add_member" {
            return None;
        }
        let identity = event.identity.as_ref()?;
        let group_sid = identity.group.as_ref()?.sid.as_ref()?.to_string();
        let group = protected_groups(protection)
            .into_iter()
            .find(|g| g.eq_ignore_ascii_case(&group_sid))?;
        let member_sid = identity.member.as_ref()?.sid.as_ref()?.to_string();
        if self
            .baseline
            .get(&group)
            .is_some_and(|b| b.contains(&member_sid))
        {
            return None;
        }
        let member = accounts
            .members(&group)
            .ok()
            .and_then(|m| m.into_iter().find(|m| m.sid == member_sid))
            .unwrap_or(Member {
                sid: member_sid,
                name: None,
                kind: AccountKind::Unknown,
            });
        let actor = event.user.as_ref().map(|u| Actor {
            user_sid: u.sid.as_ref().map(ToString::to_string),
            user_name: u.name.as_ref().map(|n| match &u.domain {
                Some(d) => format!("{d}\\{n}"),
                None => n.to_string(),
            }),
            logon_id: u.logon_id,
            pid: event.process.as_ref().and_then(|p| p.pid),
            image: event
                .process
                .as_ref()
                .and_then(|p| p.image_path.as_ref().map(ToString::to_string)),
        });
        Some(self.handle(
            accounts,
            journal,
            protection,
            removal,
            preserver,
            oracle,
            sink,
            &group,
            &member,
            actor.as_ref(),
            at,
        ))
    }

    /// Detects local users created since the last look and, when the mode
    /// says the creator may not create accounts, disables them. With no
    /// actor, only `everyone_except_preserved` disables.
    ///
    /// Only machine-local accounts matching the exact active ephemeral account
    /// set provisioned by Palisade are exempted from disabling. Any account
    /// whose disable call fails is omitted from `self.users` so the next poll
    /// retries disabling it.
    #[expect(clippy::too_many_arguments, reason = "the guard's whole context")]
    pub fn poll_users(
        &mut self,
        accounts: &dyn LocalAccounts,
        protection: &PrivilegedGroupProtection,
        preserver: &Preserver<'_>,
        oracle: &dyn ActorOracle,
        sink: &dyn PrivilegeSink,
        actor: Option<&Actor>,
        at: i64,
    ) -> Vec<LocalUser> {
        let Ok(users) = accounts.users() else {
            return Vec::new();
        };
        let mut next_known: BTreeSet<String> = users.iter().map(|u| u.sid.clone()).collect();
        let Some(known) = self.users.take() else {
            self.users = Some(next_known);
            return Vec::new();
        };
        let revert = !oracle.support_token_active()
            && match protection.mode {
                ProtectionMode::Off => false,
                ProtectionMode::ElevatedApps => actor.is_some_and(|a| oracle.palisade_elevated(a)),
                ProtectionMode::EveryoneExceptPreserved => actor.is_none_or(|a| {
                    oracle.palisade_elevated(a) || a.user_sid.as_deref() != Some("S-1-5-18")
                }),
            };
        let oracle_ephemerals =
            normalize_ephemeral_account_names(oracle.active_ephemeral_accounts());
        let is_active_ephemeral = |u: &LocalUser| -> bool {
            preserver.is_active_ephemeral(&u.sid, Some(&u.name))
                || preserver.is_active_ephemeral_in(&u.sid, Some(&u.name), &oracle_ephemerals)
        };
        let mut disabled = Vec::new();
        for u in users.into_iter().filter(|u| !known.contains(&u.sid)) {
            if !revert || is_active_ephemeral(&u) {
                continue;
            }
            let result = accounts.set_enabled(&u.sid, false);
            if let Some(mut e) = privilege_event(
                EventType::PrivilegeAccountCreationReverted,
                if result.is_ok() {
                    Outcome::Blocked
                } else {
                    Outcome::Failed
                },
                "disable_created_account",
                "The agent disabled a local account created by a process that may not create accounts.",
                at,
                Identity {
                    member: Some(account(&u.sid, Some(&u.name))),
                    ..Identity::default()
                },
            ) {
                actor_fields(&mut e, actor);
                sink.emit(e);
            }
            if result.is_ok() {
                disabled.push(u);
            } else {
                // Keep retrying on subsequent polls until the account is actually disabled.
                next_known.remove(&u.sid);
            }
        }
        self.users = Some(next_known);
        disabled
    }
}
