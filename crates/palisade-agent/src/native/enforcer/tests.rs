use std::cell::Cell;
use std::fs;

use palisade_core::codeintegrity::RuleOption;
use palisade_policy::native::ci::baseline::apply_os_baseline;
use palisade_policy::native::ci::ir::deterministic_guid;
use palisade_policy::native::ci::multi::{
    ActivePolicyBudget, PlanStrategy, PolicyUnit, PolicyUnitKind, PolicyUnitRole,
};
use palisade_policy::native::ci::translate::TargetProfile;

use super::*;
use crate::native::compile::mark;
use crate::native::tool::ToolBackend;
use crate::native::tool::tests::{FakeOs, temp};

const T0: i64 = 1_000_000;
const SOAK: u64 = 1_800;

struct Rig {
    os: FakeOs,
    dir: PathBuf,
    enforcer: Enforcer<ToolBackend>,
    starts: Cell<bool>,
}

impl Rig {
    fn new() -> Self {
        let dir = temp("enforcer");
        let os = FakeOs::new(&dir.join("os"));
        let enforcer = Enforcer::open(os.backend(), &dir.join("state"), SOAK);
        Self {
            os,
            dir,
            enforcer,
            starts: Cell::new(true),
        }
    }

    /// The agent starts again.
    fn restart(&mut self) {
        self.enforcer = Enforcer::open(self.os.backend(), &self.dir.join("state"), SOAK);
    }

    /// One tick at `now`, with the server last reached at `contact`.
    fn tick(&mut self, now: i64, desired: Desired, contact: Option<i64>) -> Vec<Report> {
        self.signal(
            now,
            desired,
            &Signals {
                has_server: true,
                last_contact: contact,
                blocked_essential: None,
            },
        )
    }

    fn signal(&mut self, now: i64, desired: Desired, signals: &Signals) -> Vec<Report> {
        let starts = &self.starts;
        self.enforcer.tick(now, desired, signals, &|| {
            if starts.get() {
                Ok(())
            } else {
                Err("the policy blocks the agent's own program".to_owned())
            }
        });
        self.enforcer.take_reports()
    }

    fn active(&self) -> Vec<Guid> {
        self.os
            .state
            .lock()
            .unwrap()
            .active
            .keys()
            .copied()
            .collect()
    }

    fn phase(&self) -> Phase {
        self.enforcer.status().phase
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Bundle `version`; audit and enforce have a policy ID each, as the planner
/// gives them.
fn wanted(version: u64, enforcing: bool) -> Desired {
    with_content(version, enforcing, version)
}

fn id(enforcing: bool) -> Guid {
    deterministic_guid(if enforcing { "enforce" } else { "audit" })
}

fn with_content(version: u64, enforcing: bool, content: u64) -> Desired {
    let mut policy = CiPolicy::new_base(id(enforcing), format!("Content {content}"));
    policy.options.insert(RuleOption::EnabledUmci);
    policy.options.insert(RuleOption::EnabledUnsignedPolicy);
    if !enforcing {
        policy.options.insert(RuleOption::EnabledAuditMode);
    }
    mark(&mut policy);
    apply_os_baseline(&mut policy);
    let plan = MultiPolicyPlan {
        strategy: PlanStrategy::SingleBase,
        target: TargetProfile::server_2025(),
        units: vec![PolicyUnit {
            kind: PolicyUnitKind::Base,
            role: PolicyUnitRole::AllowlistBase,
            name: "policy".to_owned(),
            filename: PolicyUnit::canonical_filename(&policy),
            policy,
            mode: if enforcing {
                palisade_core::Mode::Enforce
            } else {
                palisade_core::Mode::Audit
            },
            signed: false,
            requires_reboot: false,
            target_profile: TargetProfile::server_2025(),
        }],
        slot_usage: ActivePolicyBudget::compute(1, 1, 0, None),
        diagnostics: Vec::new(),
        requires_reboot: false,
    };
    Desired::Policy(Box::new(Wanted {
        policy: PolicyRefs {
            id: PolicyId::from(
                "019ac000-0000-7000-8000-000000000001"
                    .parse::<palisade_core::Uuid7>()
                    .unwrap(),
            ),
            name: "Standard".to_owned(),
            version,
            bundle: Some(format!("{version:064}")),
        },
        native: Arc::new(NativePolicy {
            plan,
            enforcing,
            unenforced: Vec::new(),
            notes: Vec::new(),
            digest: format!("{enforcing}-{content}"),
        }),
    }))
}

fn deployed(reports: &[Report]) -> bool {
    matches!(reports, [Report::Deployed { .. }])
}

#[test]
fn a_policy_is_deployed_once_and_survives_a_restart_of_the_agent() {
    let mut rig = Rig::new();
    assert!(deployed(&rig.tick(T0, wanted(1, false), None)));
    assert_eq!(rig.phase(), Phase::Auditing);
    assert_eq!(rig.active(), [id(false)]);
    let updates = |rig: &Rig| {
        let st = rig.os.state.lock().unwrap();
        st.runs.iter().filter(|r| r.starts_with("--update")).count()
    };
    rig.restart();
    for i in 1..10 {
        assert!(rig.tick(T0 + i * 100, wanted(1, false), None).is_empty());
    }
    assert_eq!(updates(&rig), 1, "a restart does not deploy again");
    // A newer bundle that says the same needs no deployment either.
    assert!(
        rig.tick(T0 + 2_000, with_content(2, false, 1), None)
            .is_empty()
    );
    assert_eq!(rig.enforcer.status().policy.as_ref().unwrap().version, 2);
    assert_eq!(updates(&rig), 1);
}

#[test]
fn enforcing_replaces_auditing_and_is_proven_by_a_check_in() {
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, false), Some(T0));
    assert!(deployed(&rig.tick(T0 + 10, wanted(2, true), Some(T0 + 10))));
    assert_eq!(rig.active(), [id(true)], "the auditing policy is gone");
    assert_eq!(rig.phase(), Phase::Proving);
    // A check-in from before the deployment proves nothing, nor does one right
    // after it, however long ago that is.
    for contact in [T0 + 10, T0 + 30] {
        let reports = rig.tick(T0 + 100, wanted(2, true), Some(contact));
        assert!(reports.is_empty());
    }
    assert_eq!(
        rig.tick(T0 + 100, wanted(2, true), Some(T0 + 90)),
        [Report::Proven]
    );
    assert_eq!(rig.phase(), Phase::Enforcing);
    // From then on losing the server changes nothing.
    assert!(
        rig.tick(T0 + 90_000, wanted(2, true), Some(T0 + 90))
            .is_empty()
    );
    assert_eq!(rig.active(), [id(true)]);

    // Back to audit: the blocking policy goes.
    assert!(deployed(&rig.tick(T0 + 90_100, wanted(3, false), None)));
    assert_eq!(rig.active(), [id(false)]);
}

#[test]
fn an_unproven_deployment_is_rolled_back_and_tried_again_later() {
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, false), Some(T0));
    rig.tick(T0 + 10, wanted(2, true), Some(T0 + 10));
    let soak = i64::try_from(SOAK).unwrap();
    assert!(
        rig.tick(T0 + soak, wanted(2, true), Some(T0 + 10))
            .is_empty()
    );
    let end = T0 + 10 + soak;
    let reports = rig.tick(end, wanted(2, true), Some(T0 + 10));
    assert!(matches!(&reports[..], [Report::RolledBack { reason }] if reason.contains("server")));
    assert_eq!(rig.active(), [id(false)], "the previous policy is back");
    assert_eq!(rig.phase(), Phase::Failed);
    assert!(rig.enforcer.status().detail.contains("tried again in"));

    // Also after a restart, it is not deployed again at once.
    rig.restart();
    assert!(rig.tick(end + 60, wanted(2, true), Some(end)).is_empty());
    assert_eq!(rig.active(), [id(false)]);
    // Another policy is, and so is the same one after an hour.
    assert!(deployed(&rig.tick(
        end + RETRY_SECS,
        wanted(2, true),
        Some(end)
    )));
    assert_eq!(rig.active(), [id(true)]);
}

#[test]
fn a_first_deployment_that_fails_leaves_no_policy() {
    let mut rig = Rig::new();
    rig.starts.set(false);
    let reports = rig.tick(T0, wanted(1, true), None);
    assert!(
        matches!(&reports[..], [Report::Deployed { .. }, Report::RolledBack { reason }]
            if reason.contains("own program")),
        "{reports:?}"
    );
    assert!(rig.active().is_empty());
    // It would do the same again, so only another policy is tried.
    rig.starts.set(true);
    assert!(rig.tick(T0 + 1_000_000, wanted(1, true), None).is_empty());
    assert!(
        rig.enforcer
            .status()
            .detail
            .contains("when the policy changes")
    );
    assert!(deployed(&rig.tick(T0 + 1_000_010, wanted(2, true), None)));
}

#[test]
fn faults_during_the_trial_roll_back_at_once() {
    // The OS started with the policy in audit mode.
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, true), None);
    rig.os.state.lock().unwrap().audits = true;
    let reports = rig.tick(T0 + 5, wanted(1, true), None);
    assert!(matches!(&reports[..], [Report::RolledBack { reason }] if reason.contains("driver")));
    assert!(rig.active().is_empty());

    // The machine needs a file it blocked.
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, true), None);
    let signals = Signals {
        blocked_essential: Some(r"C:\Windows\System32\a.dll".to_owned()),
        ..Signals::default()
    };
    let reports = rig.signal(T0 + 5, wanted(1, true), &signals);
    assert!(matches!(&reports[..], [Report::RolledBack { reason }] if reason.contains("a.dll")));

    // The machine or the agent keeps restarting. One restart is ordinary.
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, true), None);
    for n in 1..=MAX_STARTS {
        rig.restart();
        let reports = rig.tick(T0 + 5 + i64::from(n), wanted(1, true), None);
        assert_eq!(!reports.is_empty(), n == MAX_STARTS, "start {n}");
    }
    assert!(rig.active().is_empty());
}

#[test]
fn a_removed_or_changed_policy_is_put_back() {
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, false), None);
    fs::remove_file(rig.os.file(id(false))).unwrap();
    rig.enforcer.check_soon();
    let reports = rig.tick(T0 + 5, wanted(1, false), None);
    assert!(matches!(&reports[..], [Report::Repaired { reason }] if reason.contains("removed")));
    assert!(rig.os.file(id(false)).exists());

    // Another policy under Palisade's ID.
    let Desired::Policy(other) = with_content(9, false, 9) else {
        unreachable!()
    };
    rig.os
        .install(&compile_cip(&other.native.plan.units[0].policy).unwrap());
    let reports = rig.tick(T0 + 5 + CHECK_SECS, wanted(1, false), None);
    assert!(matches!(&reports[..], [Report::Repaired { reason }] if reason.contains("changed")));
    assert!(
        rig.tick(T0 + 5 + 2 * CHECK_SECS, wanted(1, false), None)
            .is_empty()
    );
}

#[test]
fn holding_changes_nothing_and_removing_takes_only_palisades() {
    let mut rig = Rig::new();
    let mut foreign = CiPolicy::new_base(deterministic_guid("foreign"), "Foreign");
    foreign.options.insert(RuleOption::EnabledUmci);
    let foreign = rig.os.install(&compile_cip(&foreign).unwrap());
    rig.tick(T0, wanted(1, true), None);

    // Not even a file someone removed is put back (ADR 0018).
    fs::remove_file(rig.os.file(id(true))).unwrap();
    let runs = rig.os.state.lock().unwrap().runs.len();
    assert!(
        rig.tick(T0 + 9_999, Desired::Hold("emergency".into()), None)
            .is_empty()
    );
    assert_eq!(rig.os.state.lock().unwrap().runs.len(), runs);
    assert_eq!(rig.enforcer.status().detail, "emergency");

    // The policy's file is gone, but the state knows whose it is.
    let reports = rig.tick(T0 + 10_000, Desired::Remove("not enrolled".into()), None);
    assert!(matches!(&reports[..], [Report::Removed { .. }]));
    assert_eq!(rig.active(), [foreign]);
    assert_eq!(rig.phase(), Phase::Off);
    assert!(
        rig.tick(T0 + 20_000, Desired::Remove("same".into()), None)
            .is_empty()
    );
}

#[test]
fn policies_are_recognised_without_the_state() {
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, true), None);
    fs::write(rig.dir.join("state").join("state.json"), b"{").unwrap();
    rig.restart();
    rig.tick(T0 + 5, Desired::Remove("not enrolled".into()), None);
    assert!(rig.active().is_empty());
}

#[test]
fn a_refused_deployment_keeps_the_policy_before_it() {
    let mut rig = Rig::new();
    rig.tick(T0, wanted(1, false), None);
    rig.os.state.lock().unwrap().refuse.push(-1);
    let reports = rig.tick(T0 + 5, wanted(2, true), None);
    assert!(
        matches!(&reports[..], [Report::Refused { .. }]),
        "{reports:?}"
    );
    assert_eq!(rig.active(), [id(false)]);
    assert_eq!(rig.phase(), Phase::Failed);
    assert!(rig.enforcer.deployed().is_some_and(|d| !d.enforcing));
}

#[test]
fn a_policy_that_blocks_the_agent_is_not_deployed() {
    let mut rig = Rig::new();
    rig.enforcer.set_agent(Some(SimulatedFile {
        path: r"C:\Program Files\Palisade\palisade-agent.exe".to_owned(),
        hashes: vec!["ab".repeat(32)],
        ..SimulatedFile::default()
    }));
    let reports = rig.tick(T0, wanted(1, true), None);
    assert!(
        matches!(&reports[..], [Report::Refused { reason }] if reason.contains("NAT017")),
        "{reports:?}"
    );
    assert!(rig.active().is_empty());
}

#[test]
fn new_files_for_the_same_policy_need_no_new_trial() {
    let mut rig = Rig::new();
    rig.tick(T0, with_content(1, true, 1), Some(T0));
    assert_eq!(
        rig.tick(T0 + 100, with_content(1, true, 1), Some(T0 + 90)),
        [Report::Proven]
    );
    // A file the rules mean appeared: the policy gains its hash.
    assert!(
        rig.tick(T0 + 200, with_content(1, true, 2), Some(T0 + 90))
            .is_empty()
    );
    assert_eq!(rig.phase(), Phase::Enforcing);
    let soak = i64::try_from(SOAK).unwrap();
    rig.tick(T0 + 300 + soak, with_content(1, true, 2), Some(T0 + 90));
    assert_eq!(
        rig.active(),
        [id(true)],
        "no server for a while is no reason to roll back"
    );

    // During a trial it stays on trial, and what comes back is the policy
    // from before it.
    let mut rig = Rig::new();
    rig.tick(T0, with_content(1, true, 1), None);
    rig.tick(T0 + 10, with_content(1, true, 2), None);
    assert_eq!(rig.phase(), Phase::Proving);
    rig.tick(T0 + soak, with_content(1, true, 2), None);
    assert!(rig.active().is_empty());
}
