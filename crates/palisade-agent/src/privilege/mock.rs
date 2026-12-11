//! An in-memory [`LocalAccounts`] for tests on any OS.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::{AccountError, AccountKind, LocalAccounts, LocalUser, Member};

#[derive(Debug, Default)]
struct State {
    groups: BTreeMap<String, Vec<String>>,
    names: BTreeMap<String, (String, AccountKind)>,
    users: Vec<LocalUser>,
    sessions: BTreeMap<String, Vec<u32>>,
    notified: Vec<u32>,
    logged_off: Vec<u32>,
    killed: Vec<String>,
    fail_remove: Vec<String>,
    fail_after_changes: Option<usize>,
    changes: usize,
}

/// Scripted local groups and users.
#[derive(Debug)]
pub struct MockAccounts {
    state: Mutex<State>,
    machine: String,
    joined: Option<String>,
    host: String,
}

impl MockAccounts {
    /// An empty device with account domain `machine`.
    #[must_use]
    pub fn new(machine: &str, joined: Option<&str>, host: &str) -> Self {
        Self {
            state: Mutex::new(State::default()),
            machine: machine.to_owned(),
            joined: joined.map(str::to_owned),
            host: host.to_owned(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Names a SID.
    pub fn name(&self, sid: &str, name: &str, kind: AccountKind) {
        self.lock()
            .names
            .insert(sid.to_owned(), (name.to_owned(), kind));
    }

    /// Sets a group's members.
    pub fn set_group(&self, group: &str, members: &[&str]) {
        self.lock().groups.insert(
            group.to_owned(),
            members.iter().map(|s| (*s).to_owned()).collect(),
        );
    }

    /// Adds a local user.
    pub fn add_user(&self, user: LocalUser) {
        self.lock().users.push(user);
    }

    /// Signs `sid` in to `session`.
    pub fn sign_in(&self, sid: &str, session: u32) {
        self.lock()
            .sessions
            .entry(sid.to_owned())
            .or_default()
            .push(session);
    }

    /// Makes removing `sid` fail.
    pub fn fail_remove(&self, sid: &str) {
        self.lock().fail_remove.push(sid.to_owned());
    }

    /// Simulates a crash: after `n` more changes, every change fails
    /// before it is made.
    pub fn crash_after(&self, n: usize) {
        let mut s = self.lock();
        s.fail_after_changes = Some(s.changes + n);
    }

    /// Lifts [`Self::crash_after`].
    pub fn recover(&self) {
        self.lock().fail_after_changes = None;
    }

    /// The members of `group`, sorted.
    #[must_use]
    pub fn group(&self, group: &str) -> Vec<String> {
        let mut v = self.lock().groups.get(group).cloned().unwrap_or_default();
        v.sort();
        v
    }

    /// Sessions notified so far.
    #[must_use]
    pub fn notified(&self) -> Vec<u32> {
        self.lock().notified.clone()
    }

    /// Sessions signed out so far.
    #[must_use]
    pub fn logged_off(&self) -> Vec<u32> {
        self.lock().logged_off.clone()
    }

    /// Whether `sid` is enabled.
    #[must_use]
    pub fn enabled(&self, sid: &str) -> Option<bool> {
        self.lock()
            .users
            .iter()
            .find(|u| u.sid == sid)
            .map(|u| u.enabled)
    }

    fn change(&self) -> Result<(), AccountError> {
        let mut s = self.lock();
        if s.fail_after_changes.is_some_and(|n| s.changes >= n) {
            return Err(AccountError::Os("simulated crash".into()));
        }
        s.changes += 1;
        Ok(())
    }
}

impl LocalAccounts for MockAccounts {
    fn members(&self, group: &str) -> Result<Vec<Member>, AccountError> {
        let s = self.lock();
        let sids = s
            .groups
            .get(group)
            .ok_or_else(|| AccountError::NotFound(group.to_owned()))?;
        Ok(sids
            .iter()
            .map(|sid| {
                let (name, kind) = s
                    .names
                    .get(sid)
                    .map_or((None, AccountKind::Unknown), |(n, k)| (Some(n.clone()), *k));
                Member {
                    sid: sid.clone(),
                    name,
                    kind,
                }
            })
            .collect())
    }

    fn add_member(&self, group: &str, member: &str) -> Result<(), AccountError> {
        self.change()?;
        let mut s = self.lock();
        let g = s
            .groups
            .get_mut(group)
            .ok_or_else(|| AccountError::NotFound(group.to_owned()))?;
        if !g.iter().any(|m| m == member) {
            g.push(member.to_owned());
        }
        Ok(())
    }

    fn remove_member(&self, group: &str, member: &str) -> Result<(), AccountError> {
        self.change()?;
        let mut s = self.lock();
        if s.fail_remove.iter().any(|f| f == member) {
            return Err(AccountError::AccessDenied(member.to_owned()));
        }
        let g = s
            .groups
            .get_mut(group)
            .ok_or_else(|| AccountError::NotFound(group.to_owned()))?;
        g.retain(|m| m != member);
        Ok(())
    }

    fn users(&self) -> Result<Vec<LocalUser>, AccountError> {
        Ok(self.lock().users.clone())
    }

    fn set_enabled(&self, sid: &str, enabled: bool) -> Result<(), AccountError> {
        self.change()?;
        let mut s = self.lock();
        let u = s
            .users
            .iter_mut()
            .find(|u| u.sid == sid)
            .ok_or_else(|| AccountError::NotFound(sid.to_owned()))?;
        u.enabled = enabled;
        Ok(())
    }

    fn machine_domain_sid(&self) -> Result<String, AccountError> {
        Ok(self.machine.clone())
    }

    fn joined_domain_sid(&self) -> Option<String> {
        self.joined.clone()
    }

    fn host_name(&self) -> String {
        self.host.clone()
    }

    fn sessions_of(&self, user_sid: &str) -> Vec<u32> {
        self.lock()
            .sessions
            .get(user_sid)
            .cloned()
            .unwrap_or_default()
    }

    fn notify_session(&self, session: u32, _: &str, _: &str) -> bool {
        self.lock().notified.push(session);
        true
    }

    fn logoff_session(&self, session: u32) -> bool {
        self.lock().logged_off.push(session);
        true
    }

    fn kill_elevated_processes(&self, user_sid: &str) -> usize {
        self.lock().killed.push(user_sid.to_owned());
        1
    }
}
