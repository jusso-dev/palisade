//! Cross-platform tests of admin removal, protection and hygiene (#161),
//! on [`MockAccounts`]. Each acceptance criterion of the issue has a test.

use std::sync::Mutex;

use palisade_policy::model::lifecycle::Date;
use palisade_policy::model::privilege::{
    AdminHygieneSettings, AdminRemovalMode, AdminRemovalSettings, BuiltinAdmin, MemberAction,
    PreservedPrincipal, PrivilegedGroupProtection, ProtectionMode, USERS_GROUP_SID,
};
use palisade_proto::events::{Event, EventType, Outcome, ProbeStatus};

use super::guard::{Actor, ActorOracle, Guard, NoElevation, Verdict};
use super::journal::{Entry, Journal};
use super::mock::MockAccounts;
use super::plan::{ADMINISTRATORS_SID, Hold, plan};
use super::principal::{PreserveReason, Preserver};
use super::sweep::{self, PrivilegeSink};
use super::{AccountKind, LocalAccounts, LocalUser};

const MACHINE: &str = "S-1-5-21-100-200-300";
const DOMAIN: &str = "S-1-5-21-7-8-9";
const RID500: &str = "S-1-5-21-100-200-300-500";
const BREAK_GLASS: &str = "S-1-5-21-100-200-300-1001";
const ALICE: &str = "S-1-5-21-100-200-300-1002";
const BOB: &str = "S-1-5-21-7-8-9-3001";
const HELPDESK: &str = "S-1-5-21-7-8-9-4001";
const DOMAIN_ADMINS: &str = "S-1-5-21-7-8-9-512";
const CLOUD_GROUP: &str = "S-1-12-1-1111-2222-3333-4444";
const MALLORY: &str = "S-1-5-21-100-200-300-1003";
const DAY: i64 = 86_400;
const NOW: i64 = 1_796_000_000;

#[derive(Default)]
struct Sink(Mutex<Vec<Event>>);

impl PrivilegeSink for Sink {
    fn emit(&self, event: Event) -> bool {
        assert!(event.validate().is_ok(), "invalid event: {event:?}");
        self.0.lock().unwrap().push(event);
        true
    }
}

impl Sink {
    fn of(&self, ty: EventType) -> Vec<Event> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_type == ty)
            .cloned()
            .collect()
    }
}

fn user(sid: &str, name: &str, last_logon: Option<i64>) -> LocalUser {
    LocalUser {
        sid: sid.into(),
        name: name.into(),
        enabled: true,
        last_logon,
        password_last_set: Some(NOW - 10 * DAY),
        password_never_expires: false,
    }
}

/// A domain-joined VM: RID 500, break-glass, Domain Admins, a preserved
/// helpdesk group, and 3 extra admins (alice, bob, a cloud group).
fn device() -> MockAccounts {
    let m = MockAccounts::new(MACHINE, Some(DOMAIN), "WS-042");
    for (sid, name, kind) in [
        (RID500, "WS-042\\Administrator", AccountKind::User),
        (BREAK_GLASS, "WS-042\\breakglass", AccountKind::User),
        (ALICE, "WS-042\\alice", AccountKind::User),
        (BOB, "CORP\\bob", AccountKind::User),
        (HELPDESK, "CORP\\it-helpdesk", AccountKind::Group),
        (DOMAIN_ADMINS, "CORP\\Domain Admins", AccountKind::Group),
        (CLOUD_GROUP, "CloudDevAdmins", AccountKind::Group),
        (MALLORY, "WS-042\\mallory", AccountKind::User),
    ] {
        m.name(sid, name, kind);
    }
    m.set_group(
        ADMINISTRATORS_SID,
        &[
            RID500,
            BREAK_GLASS,
            DOMAIN_ADMINS,
            HELPDESK,
            ALICE,
            BOB,
            CLOUD_GROUP,
        ],
    );
    m.set_group(USERS_GROUP_SID, &["S-1-5-4", BOB]);
    m.set_group("S-1-5-32-547", &[]);
    for u in [
        user(RID500, "Administrator", Some(NOW - DAY)),
        user(BREAK_GLASS, "breakglass", Some(NOW - 46 * DAY)),
        user(ALICE, "alice", Some(NOW - DAY)),
        user(MALLORY, "mallory", None),
    ] {
        m.add_user(u);
    }
    m.sign_in(ALICE, 3);
    m
}

fn settings(mode: AdminRemovalMode) -> AdminRemovalSettings {
    let mut p = PreservedPrincipal::new("CORP\\it-*");
    p.preserve_justification = Some("Helpdesk".into());
    p.preserve_owner = Some("it-ops".into());
    p.preserve_review_by = Date::parse("2027-06-30");
    AdminRemovalSettings {
        mode,
        break_glass_account: Some("breakglass".into()),
        preserve: vec![p],
        ..AdminRemovalSettings::default()
    }
}

fn today() -> i64 {
    NOW.div_euclid(DAY)
}

fn preserver<'a>(m: &MockAccounts, s: &'a AdminRemovalSettings) -> Preserver<'a> {
    Preserver::new(
        s,
        m.machine_domain_sid().ok(),
        m.joined_domain_sid(),
        m.host_name(),
        today(),
    )
}

#[test]
fn report_only_lists_exactly_the_three_extra_admins() {
    let m = device();
    let s = settings(AdminRemovalMode::ReportOnly);
    let p = plan(&m, &s, &preserver(&m, &s), false);
    let mut removed: Vec<&str> = p.removals().map(|(_, r)| r.member.sid.as_str()).collect();
    removed.sort_unstable();
    assert_eq!(removed, [CLOUD_GROUP, ALICE, BOB]);
    let kept: Vec<(String, PreserveReason)> = p.groups[0]
        .kept
        .iter()
        .map(|k| (k.member.sid.clone(), k.reason.clone()))
        .collect();
    assert!(kept.contains(&(RID500.into(), PreserveReason::BuiltinAdmin)));
    assert!(kept.contains(&(BREAK_GLASS.into(), PreserveReason::BreakGlass)));
    assert!(kept.contains(&(DOMAIN_ADMINS.into(), PreserveReason::DomainAdmins)));
    assert!(kept.contains(&(HELPDESK.into(), PreserveReason::Policy(0))));

    let sink = Sink::default();
    assert_eq!(sweep::report(&p, NOW, &sink), 3);
    let events = sink.of(EventType::PrivilegeAdminRemoved);
    assert!(events.iter().all(|e| e.outcome == Outcome::Audited));
    // Nothing changed.
    assert_eq!(m.group(ADMINISTRATORS_SID).len(), 7);
    let report = p.report();
    assert!(report.contains(&format!(
        "remove {ALICE} (WS-042\\alice) from {ADMINISTRATORS_SID}; add to Users"
    )));
    assert!(!report.contains(&format!("remove {RID500}")));
}

#[test]
fn enforce_moves_members_to_users_and_reports_before_and_after() {
    let m = device();
    let s = settings(AdminRemovalMode::Enforce);
    let p = plan(&m, &s, &preserver(&m, &s), false);
    let j = Journal::in_memory([3; 32]);
    let sink = Sink::default();
    let r = sweep::apply(&m, &j, &s, &p, NOW, &sink);
    assert_eq!(r.removed.len(), 3);
    assert!(r.failed.is_empty());
    assert_eq!(
        m.group(ADMINISTRATORS_SID),
        [DOMAIN_ADMINS, HELPDESK, RID500, BREAK_GLASS]
            .iter()
            .map(|s| (*s).to_string())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    // Alice is a local user: moved to Users. Bob was already there. The
    // cloud group is a group: not moved.
    assert_eq!(r.moved_to_users, [ALICE]);
    assert!(m.group(USERS_GROUP_SID).contains(&ALICE.to_string()));
    assert!(!m.group(USERS_GROUP_SID).contains(&CLOUD_GROUP.to_string()));
    // Alice was signed in: told to sign out.
    assert_eq!(r.notified, [3]);
    let events = sink.of(EventType::PrivilegeAdminRemoved);
    assert_eq!(events.len(), 3);
    let first = events[0].identity.as_ref().unwrap();
    assert_eq!(first.members_before.as_ref().unwrap().as_slice().len(), 7);
    assert_eq!(first.members_after.as_ref().unwrap().as_slice().len(), 6);
    assert!(events.iter().all(|e| e.outcome == Outcome::Allowed));
    assert!(r.snapshot.is_some());
    assert!(j.pending().is_empty());
}

#[test]
fn a_readded_member_is_reverted_by_the_next_sweep() {
    let m = device();
    let s = settings(AdminRemovalMode::Enforce);
    let j = Journal::in_memory([3; 32]);
    let sink = Sink::default();
    let p = plan(&m, &s, &preserver(&m, &s), false);
    sweep::apply(&m, &j, &s, &p, NOW, &sink);
    // `net localgroup Administrators alice /add`
    m.add_member(ADMINISTRATORS_SID, ALICE).unwrap();
    let p = plan(&m, &s, &preserver(&m, &s), false);
    let r = sweep::apply(&m, &j, &s, &p, NOW + 60, &sink);
    assert_eq!(
        r.removed,
        [(ADMINISTRATORS_SID.to_string(), ALICE.to_string())]
    );
    // The first snapshot is kept: no second one.
    assert_eq!(r.snapshot, None);
}

#[test]
fn snapshot_restore_puts_back_the_original_membership_exactly() {
    let m = device();
    let original = m.group(ADMINISTRATORS_SID);
    let s = AdminRemovalSettings {
        builtin_admin: BuiltinAdmin::Disable,
        ..settings(AdminRemovalMode::Enforce)
    };
    let j = Journal::in_memory([3; 32]);
    let sink = Sink::default();
    let p = plan(&m, &s, &preserver(&m, &s), true);
    assert_eq!(p.disable_builtin_admin.as_deref(), Some(RID500));
    let r = sweep::apply(&m, &j, &s, &p, NOW, &sink);
    assert!(r.disabled_builtin_admin);
    assert_eq!(m.enabled(RID500), Some(false));
    // Someone adds mallory meanwhile; restore takes her out again.
    m.add_member(ADMINISTRATORS_SID, MALLORY).unwrap();
    let snap = j.active_snapshot().unwrap();
    let restored = sweep::restore(&m, &j, &snap, NOW + 100, &sink);
    assert!(restored.failed.is_empty(), "{restored:?}");
    assert_eq!(m.group(ADMINISTRATORS_SID), original);
    assert_eq!(m.enabled(RID500), Some(true));
    // One event per swept group in the snapshot (only Administrators here).
    assert_eq!(sink.of(EventType::PrivilegeAdminRestored).len(), 1);
    assert!(j.active_snapshot().is_none());
}

#[test]
fn rid_500_and_a_recovery_principal_are_always_kept() {
    let m = device();
    // A hostile policy: preserve nothing, not even Domain Admins.
    let s = AdminRemovalSettings {
        mode: AdminRemovalMode::Enforce,
        preserve_domain_admins: false,
        action_on_member: MemberAction::Remove,
        ..AdminRemovalSettings::default()
    };
    let p = plan(&m, &s, &preserver(&m, &s), false);
    assert!(p.removals().all(|(_, r)| r.member.sid != RID500));
    // RID 500 is a recovery principal, so the rest may go.
    assert!(p.holds.is_empty());

    // Without RID 500 in the group, nothing is removed from Administrators.
    m.set_group(ADMINISTRATORS_SID, &[ALICE, BOB]);
    let p = plan(&m, &s, &preserver(&m, &s), false);
    assert_eq!(p.holds, [Hold::NoRecoveryPrincipal]);
    assert!(p.is_empty());
}

#[test]
fn builtin_admin_is_disabled_only_with_a_verified_recovery_path() {
    let m = device();
    let mut s = AdminRemovalSettings {
        builtin_admin: BuiltinAdmin::Disable,
        preserve_domain_admins: false,
        ..settings(AdminRemovalMode::Enforce)
    };
    s.preserve.clear();
    // Break-glass is local, so it is not a directory recovery path, and no
    // password solution: kept.
    let p = plan(&m, &s, &preserver(&m, &s), false);
    assert_eq!(p.disable_builtin_admin, None);
    assert!(p.holds.contains(&Hold::BuiltinAdminKeptNoRecoveryPath));
    // With the password solution configured it is disabled.
    let p = plan(&m, &s, &preserver(&m, &s), true);
    assert_eq!(p.disable_builtin_admin.as_deref(), Some(RID500));
    // Or with a preserved directory group.
    s.preserve_domain_admins = true;
    let p = plan(&m, &s, &preserver(&m, &s), false);
    assert_eq!(p.disable_builtin_admin.as_deref(), Some(RID500));
}

#[test]
fn host_filters_review_expiry_and_cloud_sids() {
    let m = device();
    let mut s = settings(AdminRemovalMode::Enforce);
    s.preserve[0].hosts = vec!["lab-*".into()];
    s.preserve.push(PreservedPrincipal::new(CLOUD_GROUP));
    let mut expired = PreservedPrincipal::new("bob");
    expired.preserve_review_by = Date::parse("2026-01-01");
    expired.auto_remove_on_expiry = true;
    s.preserve.push(expired);
    let pr = preserver(&m, &s);
    let p = plan(&m, &s, &pr, false);
    let mut removed: Vec<&str> = p.removals().map(|(_, r)| r.member.sid.as_str()).collect();
    removed.sort_unstable();
    // Helpdesk is preserved only on lab-* hosts; bob's review expired.
    assert_eq!(removed, [ALICE, BOB, HELPDESK]);
    assert_eq!(pr.expired_reviews().len(), 1);
    assert!(pr.expired_reviews()[0].removed);
}

#[test]
fn a_crash_mid_sweep_is_reconciled_on_restart() {
    let m = device();
    let s = settings(AdminRemovalMode::Enforce);
    let dir = std::env::temp_dir().join(format!("palisade-admin-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let protector = crate::policy_cache::MemoryProtector::new().unwrap();
    let random = |b: &mut [u8]| {
        b.fill(9);
        Ok(())
    };
    {
        let j = Journal::open(&dir, &protector, random).unwrap();
        let p = plan(&m, &s, &preserver(&m, &s), false);
        // Alice: add to Users, then remove. Crash after the add.
        m.crash_after(1);
        let r = sweep::apply(&m, &j, &s, &p, NOW, &Sink::default());
        assert!(!r.failed.is_empty());
    }
    m.recover();
    let j = Journal::open(&dir, &protector, random).unwrap();
    // The failed changes were recorded as failed; nothing is pending.
    assert!(j.pending().is_empty());
    // A change interrupted between intent and result: simulate by writing
    // an intent with no result.
    j.append(Entry::Intent {
        seq: j.next_seq(),
        op: super::journal::Op::Remove,
        group: ADMINISTRATORS_SID.into(),
        sid: ALICE.into(),
        cause: "sweep".into(),
        at: NOW,
    })
    .unwrap();
    assert_eq!(j.pending().len(), 1);
    assert_eq!(sweep::reconcile(&m, &j), 1);
    assert!(j.pending().is_empty());
    // The next sweep finishes the job.
    let p = plan(&m, &s, &preserver(&m, &s), false);
    let r = sweep::apply(&m, &j, &s, &p, NOW + 60, &Sink::default());
    assert!(r.failed.is_empty(), "{r:?}");
    assert!(!m.group(ADMINISTRATORS_SID).contains(&ALICE.to_string()));
    // The first snapshot still holds the original membership.
    assert_eq!(
        j.first_snapshot().unwrap().groups[ADMINISTRATORS_SID].len(),
        7
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_tampered_journal_is_refused() {
    let dir = std::env::temp_dir().join(format!("palisade-admin-journal-t-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let protector = crate::policy_cache::MemoryProtector::new().unwrap();
    let random = |b: &mut [u8]| {
        b.fill(4);
        Ok(())
    };
    let j = Journal::open(&dir, &protector, random).unwrap();
    j.append(Entry::RemovedOnce { policy_version: 7 }).unwrap();
    j.append(Entry::RemovedOnce { policy_version: 8 }).unwrap();
    drop(j);
    assert!(
        Journal::open(&dir, &protector, random)
            .unwrap()
            .removed_once(8)
    );
    let path = dir.join(super::journal::JOURNAL_FILE);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replacen("\"policy_version\":7", "\"policy_version\":9", 1),
    )
    .unwrap();
    assert!(matches!(
        Journal::open(&dir, &protector, random),
        Err(super::journal::JournalError::Tampered { line: 1 })
    ));
    // Dropping a line breaks the chain too.
    let second = text.lines().nth(1).unwrap().to_owned() + "\n";
    std::fs::write(&path, second).unwrap();
    assert!(Journal::open(&dir, &protector, random).is_err());
    // Deleting the key never starts a new chain over the old journal.
    std::fs::remove_file(dir.join(super::journal::KEY_FILE)).unwrap();
    assert!(Journal::open(&dir, &protector, random).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A crash or a full disk can cut the last write anywhere. That entry's change
/// was not made yet, so the journal carries on from the entry before it:
/// refusing the file would switch admin removal off for good.
#[test]
fn a_journal_entry_cut_short_by_a_crash_is_dropped_and_the_rest_is_kept() {
    let dir = std::env::temp_dir().join(format!("palisade-admin-journal-c-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let protector = crate::policy_cache::MemoryProtector::new().unwrap();
    let random = |b: &mut [u8]| {
        b.fill(4);
        Ok(())
    };
    let path = dir.join(super::journal::JOURNAL_FILE);
    let j = Journal::open(&dir, &protector, random).unwrap();
    j.append(Entry::RemovedOnce { policy_version: 7 }).unwrap();
    let kept = std::fs::read(&path).unwrap();
    j.append(Entry::RemovedOnce { policy_version: 8 }).unwrap();
    drop(j);
    let whole = std::fs::read(&path).unwrap();
    for cut in kept.len() + 1..whole.len() {
        std::fs::write(&path, &whole[..cut]).unwrap();
        let j = Journal::open(&dir, &protector, random).unwrap();
        assert!(j.removed_once(7) && !j.removed_once(8), "cut at {cut}");
        j.append(Entry::RemovedOnce { policy_version: 9 }).unwrap();
        drop(j);
        let j = Journal::open(&dir, &protector, random).unwrap();
        assert!(j.removed_once(7) && j.removed_once(9), "cut at {cut}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

struct Elevated(Vec<u32>);

impl ActorOracle for Elevated {
    fn palisade_elevated(&self, actor: &Actor) -> bool {
        actor.pid.is_some_and(|p| self.0.contains(&p))
    }
    fn support_token_active(&self) -> bool {
        false
    }
}

fn group_add_event(member: &str, actor_sid: &str, pid: u32) -> Event {
    let json = serde_json::json!({
        "schema_version": "1.11.0", "event_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
        "event_type": "identity.local_group.changed", "category": "identity",
        "action": "add_member", "outcome": "info", "severity": 6,
        "description": "A member was added to a local security group.",
        "ts": "2026-12-10T00:00:00.000000Z", "clock_synced": true,
        "tenant_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
        "host": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f"}, "seq": 0,
        "user": {"sid": actor_sid, "name": "alice", "domain": "WS-042"},
        "process": {"pid": pid, "image_path": "C:\\Tools\\setup.exe"},
        "identity": {"group": {"sid": ADMINISTRATORS_SID}, "member": {"sid": member}}
    });
    Event::from_json(&json.to_string()).unwrap()
}

#[test]
fn an_elevated_app_adding_a_user_is_reverted_and_named() {
    let m = device();
    let s = settings(AdminRemovalMode::Off);
    let prot = PrivilegedGroupProtection {
        mode: ProtectionMode::ElevatedApps,
        ..PrivilegedGroupProtection::default()
    };
    let j = Journal::in_memory([3; 32]);
    let sink = Sink::default();
    let mut g = Guard::new();
    g.rebaseline(&m, &super::guard::protected_groups(&prot));
    let pr = preserver(&m, &s);
    let oracle = Elevated(vec![4242]);

    // An elevated app adds mallory.
    m.add_member(ADMINISTRATORS_SID, MALLORY).unwrap();
    let v = g.on_event(
        &m,
        &j,
        &prot,
        &s,
        &pr,
        &oracle,
        &sink,
        &group_add_event(MALLORY, ALICE, 4242),
        NOW,
    );
    assert_eq!(v, Some(Verdict::Reverted));
    assert!(!m.group(ADMINISTRATORS_SID).contains(&MALLORY.to_string()));
    let ev = sink.of(EventType::PrivilegeGroupChangeReverted);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].outcome, Outcome::Blocked);
    let proc_ = ev[0].process.as_ref().unwrap();
    assert_eq!(proc_.pid, Some(4242));
    assert_eq!(
        proc_.image_path.as_ref().unwrap().as_str(),
        "C:\\Tools\\setup.exe"
    );
    assert_eq!(
        ev[0].user.as_ref().unwrap().sid.as_ref().unwrap().as_str(),
        ALICE
    );

    // A real admin (not elevated by Palisade) adding a member is accepted
    // in `elevated_apps` mode.
    m.add_member(ADMINISTRATORS_SID, MALLORY).unwrap();
    let v = g.on_event(
        &m,
        &j,
        &prot,
        &s,
        &pr,
        &oracle,
        &sink,
        &group_add_event(MALLORY, ALICE, 7),
        NOW,
    );
    assert_eq!(v, Some(Verdict::Accepted));
    assert!(m.group(ADMINISTRATORS_SID).contains(&MALLORY.to_string()));
}

#[test]
fn everyone_except_preserved_reverts_polled_changes() {
    let m = device();
    let s = settings(AdminRemovalMode::Off);
    let prot = PrivilegedGroupProtection {
        mode: ProtectionMode::EveryoneExceptPreserved,
        protect_local_account_creation: true,
        ..PrivilegedGroupProtection::default()
    };
    let j = Journal::in_memory([3; 32]);
    let sink = Sink::default();
    let mut g = Guard::new();
    let pr = preserver(&m, &s);
    // First poll sets the baseline.
    assert!(
        g.poll(&m, &j, &prot, &s, &pr, &NoElevation, &sink, NOW)
            .is_empty()
    );
    m.add_member("S-1-5-32-547", MALLORY).unwrap();
    m.add_member(ADMINISTRATORS_SID, HELPDESK).unwrap();
    m.add_user(user("S-1-5-21-100-200-300-1099", "newbie", None));
    let out = g.poll(&m, &j, &prot, &s, &pr, &NoElevation, &sink, NOW + 30);
    assert_eq!(
        out,
        [("S-1-5-32-547".into(), MALLORY.into(), Verdict::Reverted)]
    );
    assert!(m.group("S-1-5-32-547").is_empty());
    assert_eq!(m.enabled("S-1-5-21-100-200-300-1099"), Some(false));
    assert_eq!(
        sink.of(EventType::PrivilegeAccountCreationReverted).len(),
        1
    );
}

#[test]
fn hygiene_flags_an_account_inactive_for_46_days() {
    let m = device();
    let s = settings(AdminRemovalMode::Off);
    let h = AdminHygieneSettings::default();
    let pr = preserver(&m, &s);
    let admins: Vec<String> = m.group(ADMINISTRATORS_SID);
    let report = super::hygiene::report(
        &m,
        &h,
        super::hygiene::PasswordSolution::default(),
        &admins,
        Some(&pr),
        NOW,
    );
    let bg = report
        .admins
        .iter()
        .find(|a| a.user.sid == BREAK_GLASS)
        .unwrap();
    assert!(bg.inactive);
    assert_eq!(bg.days_since_logon, Some(46));
    let alice = report.admins.iter().find(|a| a.user.sid == ALICE).unwrap();
    assert!(!alice.inactive);
    assert_eq!(report.builtin_password_too_old, Some(false));
    let events = super::hygiene::events(&report, &h, NOW);
    for e in &events {
        assert!(e.validate().is_ok(), "{e:?}");
    }
    let failing: Vec<&str> = events
        .iter()
        .filter(|e| e.probe.as_ref().unwrap().status == Some(ProbeStatus::Fail))
        .map(|e| e.probe.as_ref().unwrap().id.as_ref().unwrap().as_str())
        .collect();
    assert_eq!(
        failing,
        ["admin_password_solution", "admin_account_activity"]
    );
}

#[test]
fn password_solution_is_read_from_policy_before_local_config() {
    use palisade_core::platform::{Hive, RegistryValue};
    let mut reg = palisade_core::test_util::MockRegistry::new();
    let keys = [
        (r"SOFTWARE\Policy\Admin", "policy"),
        (r"SOFTWARE\Local\Admin", "local"),
    ];
    assert!(!super::hygiene::password_solution(&reg, &keys).configured);
    reg.set_value(
        Hive::LocalMachine,
        keys[1].0,
        "BackupDirectory",
        RegistryValue::Dword(2),
    );
    let found = super::hygiene::password_solution(&reg, &keys);
    assert_eq!((found.configured, found.source), (true, Some("local")));
    reg.set_value(
        Hive::LocalMachine,
        keys[0].0,
        "BackupDirectory",
        RegistryValue::Dword(0),
    );
    let found = super::hygiene::password_solution(&reg, &keys);
    assert_eq!((found.configured, found.source), (false, Some("policy")));
}

#[test]
fn ephemeral_and_well_known_accounts_are_never_removed() {
    let m = device();
    m.name(
        "S-1-5-21-100-200-300-1500",
        "WS-042\\palisade-elev-7",
        AccountKind::User,
    );
    m.set_group(
        ADMINISTRATORS_SID,
        &[RID500, "S-1-5-21-100-200-300-1500", "S-1-5-18", ALICE],
    );
    let s = AdminRemovalSettings {
        mode: AdminRemovalMode::Enforce,
        ..AdminRemovalSettings::default()
    };
    let pr = preserver(&m, &s).with_active_ephemeral_accounts(["palisade-elev-7"]);
    let p = plan(&m, &s, &pr, false);
    let removed: Vec<&str> = p.removals().map(|(_, r)| r.member.sid.as_str()).collect();
    assert_eq!(removed, [ALICE]);
}

#[test]
fn ephemeral_preservation_requires_active_set_and_machine_local_sid() {
    let m = device();
    let local_active_sid = "S-1-5-21-100-200-300-1500";
    let local_attacker_sid = "S-1-5-21-100-200-300-1501";
    let domain_spoof_sid = "S-1-5-21-7-8-9-1500";

    m.name(
        local_active_sid,
        "WS-042\\palisade-elev-7",
        AccountKind::User,
    );
    m.name(
        local_attacker_sid,
        "WS-042\\palisade-elev-rogue",
        AccountKind::User,
    );
    m.name(domain_spoof_sid, "CORP\\palisade-elev-7", AccountKind::User);
    m.set_group(
        ADMINISTRATORS_SID,
        &[
            RID500,
            local_active_sid,
            local_attacker_sid,
            domain_spoof_sid,
        ],
    );
    let s = AdminRemovalSettings {
        mode: AdminRemovalMode::Enforce,
        ..AdminRemovalSettings::default()
    };

    // Disabled (empty active set): NONE of the palisade-elev-* accounts are preserved.
    let disabled_pr = preserver(&m, &s);
    let p_disabled = plan(&m, &s, &disabled_pr, false);
    let mut removed_disabled: Vec<&str> = p_disabled
        .removals()
        .map(|(_, r)| r.member.sid.as_str())
        .collect();
    removed_disabled.sort_unstable();
    let mut expected_all = vec![local_active_sid, local_attacker_sid, domain_spoof_sid];
    expected_all.sort_unstable();
    assert_eq!(removed_disabled, expected_all);

    // Enabled with only "palisade-elev-7": ONLY the machine-local active account
    // is preserved; both DOMAIN\palisade-elev-7 and local attacker account are removed.
    let active_pr = preserver(&m, &s).with_active_ephemeral_accounts(["palisade-elev-7"]);
    let p_active = plan(&m, &s, &active_pr, false);
    let mut removed_active: Vec<&str> = p_active
        .removals()
        .map(|(_, r)| r.member.sid.as_str())
        .collect();
    removed_active.sort_unstable();
    let mut expected_spoofs = vec![local_attacker_sid, domain_spoof_sid];
    expected_spoofs.sort_unstable();
    assert_eq!(removed_active, expected_spoofs);
}

#[test]
fn guard_reverts_attacker_ephemeral_accounts_and_retries_failed_disables() {
    let m = device();
    let s = settings(AdminRemovalMode::Off);
    let prot = PrivilegedGroupProtection {
        mode: ProtectionMode::EveryoneExceptPreserved,
        protect_local_account_creation: true,
        ..PrivilegedGroupProtection::default()
    };
    let j = Journal::in_memory([5; 32]);
    let sink = Sink::default();
    let mut g = Guard::new();

    let active_pr = preserver(&m, &s).with_active_ephemeral_accounts(["palisade-elev-good"]);
    // Baseline poll.
    assert!(
        g.poll(&m, &j, &prot, &s, &active_pr, &NoElevation, &sink, NOW)
            .is_empty()
    );

    let good_sid = "S-1-5-21-100-200-300-1600";
    let rogue_sid = "S-1-5-21-100-200-300-1601";
    let domain_sid = "S-1-5-21-7-8-9-1600";
    m.name(good_sid, "WS-042\\palisade-elev-good", AccountKind::User);
    m.name(rogue_sid, "WS-042\\palisade-elev-rogue", AccountKind::User);
    m.name(domain_sid, "CORP\\palisade-elev-good", AccountKind::User);
    m.add_member(ADMINISTRATORS_SID, good_sid).unwrap();
    m.add_member(ADMINISTRATORS_SID, rogue_sid).unwrap();
    m.add_member(ADMINISTRATORS_SID, domain_sid).unwrap();
    m.add_user(user(good_sid, "palisade-elev-good", None));
    m.add_user(user(rogue_sid, "palisade-elev-rogue", None));

    let verdicts = g.poll(&m, &j, &prot, &s, &active_pr, &NoElevation, &sink, NOW + 30);
    assert!(verdicts.contains(&(
        ADMINISTRATORS_SID.into(),
        good_sid.into(),
        Verdict::Accepted
    )));
    assert!(verdicts.contains(&(
        ADMINISTRATORS_SID.into(),
        rogue_sid.into(),
        Verdict::Reverted
    )));
    assert!(verdicts.contains(&(
        ADMINISTRATORS_SID.into(),
        domain_sid.into(),
        Verdict::Reverted
    )));
    // Legitimate active local ephemeral stays enabled; rogue local ephemeral is disabled.
    assert_eq!(m.enabled(good_sid), Some(true));
    assert_eq!(m.enabled(rogue_sid), Some(false));

    // Transient failure in set_enabled omits the new user from self.users so
    // the next poll retries and disables it once the failure clears.
    let retry_sid = "S-1-5-21-100-200-300-1602";
    m.add_user(user(retry_sid, "palisade-elev-retry", None));
    m.crash_after(0);
    let disabled_first = g.poll_users(&m, &prot, &active_pr, &NoElevation, &sink, None, NOW + 60);
    assert!(disabled_first.is_empty());
    assert_eq!(m.enabled(retry_sid), Some(true));

    m.recover();
    let disabled_second = g.poll_users(&m, &prot, &active_pr, &NoElevation, &sink, None, NOW + 90);
    assert_eq!(disabled_second.len(), 1);
    assert_eq!(disabled_second[0].sid, retry_sid);
    assert_eq!(m.enabled(retry_sid), Some(false));
}

#[test]
fn is_machine_local_sid_handles_malformed_non_ascii_without_panic() {
    let m = device();
    let s = AdminRemovalSettings::default();
    let pr = preserver(&m, &s).with_active_ephemeral_accounts(["palisade-elev-7"]);
    // Byte index 9 falls inside the multi-byte UTF-8 character 'é'.
    assert!(!pr.is_machine_local_sid("S-1-5-21\u{00e9}-1-1001"));
    assert!(!pr.is_active_ephemeral("S-1-5-21\u{00e9}-1-1001", Some("palisade-elev-7")));
}

struct EphemeralOracle(Vec<String>);

impl ActorOracle for EphemeralOracle {
    fn palisade_elevated(&self, _: &Actor) -> bool {
        false
    }
    fn support_token_active(&self) -> bool {
        false
    }
    fn active_ephemeral_accounts(&self) -> Vec<String> {
        self.0.clone()
    }
}

#[test]
fn guard_poll_and_poll_users_honor_oracle_ephemeral_accounts_consistently() {
    let m = device();
    let s = settings(AdminRemovalMode::Off);
    let prot = PrivilegedGroupProtection {
        mode: ProtectionMode::EveryoneExceptPreserved,
        protect_local_account_creation: true,
        ..PrivilegedGroupProtection::default()
    };
    let j = Journal::in_memory([6; 32]);
    let sink = Sink::default();
    let mut g = Guard::new();

    // Preserver has NO active ephemeral accounts configured (like Controller::tick),
    // while the ActorOracle advertises one active ephemeral account.
    let pr = preserver(&m, &s);
    let oracle = EphemeralOracle(vec!["palisade-elev-oracle".to_owned()]);
    assert!(
        g.poll(&m, &j, &prot, &s, &pr, &oracle, &sink, NOW)
            .is_empty()
    );

    let oracle_local_sid = "S-1-5-21-100-200-300-1700";
    let rogue_local_sid = "S-1-5-21-100-200-300-1701";
    let domain_spoof_sid = "S-1-5-21-7-8-9-1700";
    m.name(
        oracle_local_sid,
        "WS-042\\palisade-elev-oracle",
        AccountKind::User,
    );
    m.name(
        rogue_local_sid,
        "WS-042\\palisade-elev-rogue",
        AccountKind::User,
    );
    m.name(
        domain_spoof_sid,
        "CORP\\palisade-elev-oracle",
        AccountKind::User,
    );
    m.add_member(ADMINISTRATORS_SID, oracle_local_sid).unwrap();
    m.add_member(ADMINISTRATORS_SID, rogue_local_sid).unwrap();
    m.add_member(ADMINISTRATORS_SID, domain_spoof_sid).unwrap();
    m.add_user(user(oracle_local_sid, "WS-042\\palisade-elev-oracle", None));
    m.add_user(user(rogue_local_sid, "palisade-elev-rogue", None));

    let verdicts = g.poll(&m, &j, &prot, &s, &pr, &oracle, &sink, NOW + 30);
    assert!(verdicts.contains(&(
        ADMINISTRATORS_SID.into(),
        oracle_local_sid.into(),
        Verdict::Accepted
    )));
    assert!(verdicts.contains(&(
        ADMINISTRATORS_SID.into(),
        rogue_local_sid.into(),
        Verdict::Reverted
    )));
    assert!(verdicts.contains(&(
        ADMINISTRATORS_SID.into(),
        domain_spoof_sid.into(),
        Verdict::Reverted
    )));
    // Oracle-registered machine-local account stays enabled even with HOST\name,
    // while unregistered rogue account is disabled.
    assert_eq!(m.enabled(oracle_local_sid), Some(true));
    assert_eq!(m.enabled(rogue_local_sid), Some(false));
}

#[test]
fn rid_helpers() {
    assert_eq!(super::rid(RID500), Some(500));
    assert_eq!(super::rid("S-1-5"), None);
    assert_eq!(super::domain_of(RID500), Some(MACHINE));
    assert!(super::is_cloud_sid(CLOUD_GROUP));
}
