//! The per-tick logic of admin removal, protection and hygiene (#161),
//! independent of the OS and of the supervisor, so it is tested on every
//! OS with [`super::mock::MockAccounts`].
//!
//! Each [`Controller::tick`] reads the running policy's settings and:
//!
//! 1. on its first run, reconciles the journal with the OS (crash
//!    consistency);
//! 2. when `admin_removal` went from a changing mode to `off` (or away) and
//!    `restore_on_disable` is set, restores the active snapshot;
//! 3. `report_only`: reports the change list once per policy revision;
//!    `remove_once`: applies it once per policy revision; `enforce`:
//!    applies it on start, on a policy change and every `sweep_minutes`;
//! 4. polls the protected groups when protection is on;
//! 5. reports hygiene evidence once a day.

#![forbid(unsafe_code)]

use std::sync::Arc;

use palisade_core::platform::Registry;
use palisade_policy::model::privilege::{
    AdminHygieneSettings, AdminRemovalMode, AdminRemovalSettings, PrivilegedGroupProtection,
    ProtectionMode,
};

use super::guard::{ActorOracle, Guard, NoElevation, protected_groups};
use super::journal::{Entry, Journal};
use super::plan::{ADMINISTRATORS_SID, plan, swept_groups};
use super::principal::Preserver;
use super::sweep::{self, PrivilegeSink, SweepReport};
use super::{LocalAccounts, hygiene};

/// The privileged-access settings of the running policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// `admin_removal`.
    pub removal: Option<AdminRemovalSettings>,
    /// `privileged_groups`.
    pub protection: Option<PrivilegedGroupProtection>,
    /// `admin_hygiene`.
    pub hygiene: Option<AdminHygieneSettings>,
    /// The policy revision.
    pub policy_version: u64,
}

impl Settings {
    /// From a policy's settings.
    #[must_use]
    pub fn from_policy(s: &palisade_policy::model::PolicySettings, policy_version: u64) -> Self {
        Self {
            removal: s.admin_removal.clone(),
            protection: s.privileged_groups.clone(),
            hygiene: s.admin_hygiene.clone(),
            policy_version,
        }
    }
}

/// What one tick did, for health and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Crash leftovers reconciled.
    pub reconciled: usize,
    /// A snapshot was restored.
    pub restored: bool,
    /// Report-only events emitted.
    pub reported: usize,
    /// The sweep, if one ran.
    pub sweep: Option<SweepReport>,
    /// Group changes the guard reverted.
    pub reverted: usize,
    /// Hygiene probes emitted.
    pub hygiene: usize,
}

/// The controller.
pub struct Controller {
    accounts: Arc<dyn LocalAccounts>,
    journal: Journal,
    sink: Arc<dyn PrivilegeSink>,
    oracle: Arc<dyn ActorOracle>,
    registry: Option<Arc<dyn Registry + Send + Sync>>,
    password_keys: &'static [(&'static str, &'static str)],
    guard: Guard,
    started: bool,
    last: Settings,
    last_sweep: Option<i64>,
    last_report_version: Option<u64>,
    last_hygiene: Option<i64>,
    pending_logoff: Vec<(i64, Vec<String>)>,
}

impl std::fmt::Debug for Controller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Controller")
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

const DAY: i64 = 86_400;

impl Controller {
    /// A controller over `accounts`, recording in `journal`, emitting into
    /// `sink`.
    #[must_use]
    pub fn new(
        accounts: Arc<dyn LocalAccounts>,
        journal: Journal,
        sink: Arc<dyn PrivilegeSink>,
    ) -> Self {
        Self {
            accounts,
            journal,
            sink,
            oracle: Arc::new(NoElevation),
            registry: None,
            password_keys: &[],
            guard: Guard::new(),
            started: false,
            last: Settings::default(),
            last_sweep: None,
            last_report_version: None,
            last_hygiene: None,
            pending_logoff: Vec::new(),
        }
    }

    /// Reads the password solution from `registry` at `keys`.
    #[must_use]
    pub fn with_registry(
        mut self,
        registry: Arc<dyn Registry + Send + Sync>,
        keys: &'static [(&'static str, &'static str)],
    ) -> Self {
        self.registry = Some(registry);
        self.password_keys = keys;
        self
    }

    /// Uses `oracle` to tell Palisade-elevated actors (#158).
    #[must_use]
    pub fn with_oracle(mut self, oracle: Arc<dyn ActorOracle>) -> Self {
        self.oracle = oracle;
        self
    }

    /// The journal.
    #[must_use]
    pub const fn journal(&self) -> &Journal {
        &self.journal
    }

    fn password_solution(&self) -> hygiene::PasswordSolution {
        self.registry
            .as_deref()
            .map(|r| hygiene::password_solution(r, self.password_keys))
            .unwrap_or_default()
    }

    /// Restores snapshot `id` (or the active one), for `pal admin restore`.
    ///
    /// # Errors
    ///
    /// No such snapshot.
    pub fn restore(&self, id: Option<&str>, now: i64) -> Result<sweep::RestoreReport, String> {
        let snap = match id {
            Some(id) => self.journal.snapshot(id),
            None => self.journal.active_snapshot(),
        }
        .ok_or_else(|| "no such snapshot".to_owned())?;
        Ok(sweep::restore(
            self.accounts.as_ref(),
            &self.journal,
            &snap,
            now,
            self.sink.as_ref(),
        ))
    }

    /// One pass. `now` is UTC seconds.
    pub fn tick(&mut self, settings: &Settings, now: i64) -> TickReport {
        let mut out = TickReport::default();
        let accounts = Arc::clone(&self.accounts);
        let accounts = accounts.as_ref();
        if !self.started {
            out.reconciled = sweep::reconcile(accounts, &self.journal);
        }
        let policy_changed = !self.started || settings.policy_version != self.last.policy_version;
        let default_removal = AdminRemovalSettings::default();
        let removal = settings.removal.as_ref().unwrap_or(&default_removal);
        let machine = accounts.machine_domain_sid().ok();
        let preserver = Preserver::new(
            removal,
            machine,
            accounts.joined_domain_sid(),
            accounts.host_name(),
            now.div_euclid(DAY),
        );

        // Restore when removal was turned off.
        let was_changing = self
            .last
            .removal
            .as_ref()
            .is_some_and(|r| r.mode.changes_membership());
        let restore_on_disable = self
            .last
            .removal
            .as_ref()
            .is_none_or(|r| r.restore_on_disable);
        if self.started
            && was_changing
            && !removal.mode.changes_membership()
            && restore_on_disable
            && let Some(snap) = self.journal.active_snapshot()
        {
            let r = sweep::restore(accounts, &self.journal, &snap, now, self.sink.as_ref());
            out.restored = r.failed.is_empty();
        }

        let interval = i64::from(removal.sweep_minutes.max(5)) * 60;
        match removal.mode {
            AdminRemovalMode::Off => {}
            AdminRemovalMode::ReportOnly => {
                if self.last_report_version != Some(settings.policy_version) {
                    let p = plan(
                        accounts,
                        removal,
                        &preserver,
                        self.password_solution().configured,
                    );
                    out.reported = sweep::report(&p, now, self.sink.as_ref());
                    self.last_report_version = Some(settings.policy_version);
                }
            }
            AdminRemovalMode::RemoveOnce => {
                if !self.journal.removed_once(settings.policy_version) {
                    let p = plan(
                        accounts,
                        removal,
                        &preserver,
                        self.password_solution().configured,
                    );
                    let r = sweep::apply(
                        accounts,
                        &self.journal,
                        removal,
                        &p,
                        now,
                        self.sink.as_ref(),
                    );
                    if r.failed.is_empty() {
                        let _ = self.journal.append(Entry::RemovedOnce {
                            policy_version: settings.policy_version,
                        });
                    }
                    self.after_sweep(removal, &r, now);
                    out.sweep = Some(r);
                }
            }
            AdminRemovalMode::Enforce => {
                if policy_changed || self.last_sweep.is_none_or(|t| now - t >= interval) {
                    let p = plan(
                        accounts,
                        removal,
                        &preserver,
                        self.password_solution().configured,
                    );
                    let r = sweep::apply(
                        accounts,
                        &self.journal,
                        removal,
                        &p,
                        now,
                        self.sink.as_ref(),
                    );
                    self.after_sweep(removal, &r, now);
                    self.last_sweep = Some(now);
                    out.sweep = Some(r);
                }
            }
        }

        // Forced sign-out after the configured delay.
        let due: Vec<String> = {
            let (ready, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_logoff)
                .into_iter()
                .partition(|(t, _)| *t <= now);
            self.pending_logoff = wait;
            ready.into_iter().flat_map(|(_, u)| u).collect()
        };
        if !due.is_empty() {
            sweep::force_logoff(accounts, &due);
        }

        // Protection.
        match &settings.protection {
            Some(p) if p.mode != ProtectionMode::Off => {
                if out.sweep.is_some() || !self.guard.has_baseline() || policy_changed {
                    self.guard.rebaseline(accounts, &protected_groups(p));
                }
                out.reverted = self
                    .guard
                    .poll(
                        accounts,
                        &self.journal,
                        p,
                        removal,
                        &preserver,
                        self.oracle.as_ref(),
                        self.sink.as_ref(),
                        now,
                    )
                    .iter()
                    .filter(|(_, _, v)| *v == super::guard::Verdict::Reverted)
                    .count();
            }
            _ => self.guard = Guard::new(),
        }

        // Hygiene, daily.
        if let Some(h) = settings.hygiene.as_ref().filter(|h| h.enabled)
            && (policy_changed || self.last_hygiene.is_none_or(|t| now - t >= DAY))
        {
            let admins: Vec<String> = accounts
                .members(ADMINISTRATORS_SID)
                .map(|m| m.into_iter().map(|m| m.sid).collect())
                .unwrap_or_default();
            let report = hygiene::report(
                accounts,
                h,
                self.password_solution(),
                &admins,
                settings.removal.as_ref().map(|_| &preserver),
                now,
            );
            for e in hygiene::events(&report, h, now) {
                if self.sink.emit(e) {
                    out.hygiene += 1;
                }
            }
            self.last_hygiene = Some(now);
        }

        self.started = true;
        self.last = settings.clone();
        out
    }

    fn after_sweep(&mut self, removal: &AdminRemovalSettings, r: &SweepReport, now: i64) {
        if let Some(minutes) = removal.force_logoff_after_minutes {
            let users: Vec<String> = r
                .removed
                .iter()
                .map(|(_, s)| s.clone())
                .filter(|s| !self.accounts.sessions_of(s).is_empty())
                .collect();
            if !users.is_empty() {
                self.pending_logoff
                    .push((now + i64::from(minutes) * 60, users));
            }
        }
    }

    /// Every group the controller may touch, for diagnostics.
    #[must_use]
    pub fn groups(settings: &Settings) -> Vec<String> {
        let mut g = settings
            .removal
            .as_ref()
            .map(swept_groups)
            .unwrap_or_default();
        if let Some(p) = &settings.protection {
            for x in protected_groups(p) {
                if !g.contains(&x) {
                    g.push(x);
                }
            }
        }
        g
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use palisade_policy::model::privilege::{
        AdminRemovalMode, AdminRemovalSettings, PrivilegedGroupProtection, ProtectionMode,
        USERS_GROUP_SID,
    };
    use palisade_proto::events::{Event, EventType};

    use super::*;
    use crate::privilege::AccountKind;
    use crate::privilege::mock::MockAccounts;

    const M: &str = "S-1-5-21-1-2-3";
    const RID500: &str = "S-1-5-21-1-2-3-500";
    const A: &str = "S-1-5-21-1-2-3-1001";
    const B: &str = "S-1-5-21-1-2-3-1002";

    #[derive(Default)]
    struct Sink(Mutex<Vec<Event>>);
    impl PrivilegeSink for Sink {
        fn emit(&self, e: Event) -> bool {
            self.0.lock().unwrap().push(e);
            true
        }
    }

    fn setup() -> (Arc<MockAccounts>, Arc<Sink>, Controller) {
        let m = Arc::new(MockAccounts::new(M, None, "ws1"));
        m.name(RID500, "ws1\\Administrator", AccountKind::User);
        m.name(A, "ws1\\a", AccountKind::User);
        m.name(B, "ws1\\b", AccountKind::User);
        m.set_group(ADMINISTRATORS_SID, &[RID500, A]);
        m.set_group(USERS_GROUP_SID, &[]);
        let sink = Arc::new(Sink::default());
        let c = Controller::new(m.clone(), Journal::in_memory([1; 32]), sink.clone());
        (m, sink, c)
    }

    fn with_mode(mode: AdminRemovalMode, version: u64) -> Settings {
        Settings {
            removal: Some(AdminRemovalSettings {
                mode,
                ..AdminRemovalSettings::default()
            }),
            policy_version: version,
            ..Settings::default()
        }
    }

    #[test]
    fn enforce_sweeps_on_start_and_on_the_interval_and_restores_when_turned_off() {
        let (m, _sink, mut c) = setup();
        let s = with_mode(AdminRemovalMode::Enforce, 1);
        assert!(c.tick(&s, 1000).sweep.is_some());
        assert_eq!(m.group(ADMINISTRATORS_SID), [RID500]);
        m.add_member(ADMINISTRATORS_SID, B).unwrap();
        // Before the interval: no sweep.
        assert!(c.tick(&s, 1000 + 60).sweep.is_none());
        // After it: B goes.
        let r = c.tick(&s, 1000 + 3600).sweep.unwrap();
        assert_eq!(r.removed.len(), 1);
        // Policy turns removal off: the original membership comes back.
        let off = with_mode(AdminRemovalMode::Off, 2);
        assert!(c.tick(&off, 5000).restored);
        assert_eq!(m.group(ADMINISTRATORS_SID), [A, RID500]);
    }

    #[test]
    fn report_only_reports_once_per_policy_revision() {
        let (m, sink, mut c) = setup();
        let s = with_mode(AdminRemovalMode::ReportOnly, 1);
        assert_eq!(c.tick(&s, 10).reported, 1);
        assert_eq!(c.tick(&s, 20).reported, 0);
        assert_eq!(
            c.tick(&with_mode(AdminRemovalMode::ReportOnly, 2), 30)
                .reported,
            1
        );
        assert_eq!(m.group(ADMINISTRATORS_SID), [A, RID500]);
        assert_eq!(sink.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn remove_once_does_not_repeat() {
        let (m, _sink, mut c) = setup();
        let s = with_mode(AdminRemovalMode::RemoveOnce, 1);
        assert!(c.tick(&s, 10).sweep.is_some());
        m.add_member(ADMINISTRATORS_SID, B).unwrap();
        assert!(c.tick(&s, 99_999).sweep.is_none());
        assert!(m.group(ADMINISTRATORS_SID).contains(&B.to_string()));
    }

    #[test]
    fn protection_reverts_within_one_tick_and_hygiene_reports_daily() {
        let (m, sink, mut c) = setup();
        let s = Settings {
            protection: Some(PrivilegedGroupProtection {
                mode: ProtectionMode::EveryoneExceptPreserved,
                ..PrivilegedGroupProtection::default()
            }),
            hygiene: Some(AdminHygieneSettings::default()),
            policy_version: 1,
            ..Settings::default()
        };
        m.set_group("S-1-5-32-551", &[]);
        let first = c.tick(&s, 100);
        assert!(first.hygiene >= 1);
        m.add_member("S-1-5-32-551", B).unwrap();
        // The subsystem ticks every 30 s while protection is on.
        assert_eq!(c.tick(&s, 130).reverted, 1);
        assert!(m.group("S-1-5-32-551").is_empty());
        assert_eq!(c.tick(&s, 160).hygiene, 0);
        assert!(c.tick(&s, 100 + DAY).hygiene >= 1);
        assert!(
            sink.0
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.event_type == EventType::PrivilegeGroupChangeReverted)
        );
    }
}
