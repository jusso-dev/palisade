#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::str::FromStr;
use std::sync::Arc;

use palisade_core::Mode;
use palisade_proto::comms::HealthSummary;
use palisade_proto::comms::health::{AgentStatus, CheckStatus, ProtectionStatus};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Uuid7};
use palisade_proto::policy_bundle::select::Load;
use palisade_proto::policy_bundle::{BundleMeta, Scope, Target};
use tokio::sync::Notify;

use super::subsystem::{HealthSubsystem, worse};
use super::*;
use crate::lifecycle::AgentState;
use crate::subsystem::{Criticality, Health};
use crate::supervisor::{HealthReport, SubsystemReport, SubsystemStatus};

fn row(name: &'static str, status: SubsystemStatus, health: Option<Health>) -> SubsystemReport {
    SubsystemReport {
        name,
        criticality: Criticality::NonCritical,
        status,
        restarts: 2,
        recent_panics: 0,
        health,
    }
}

fn meta() -> BundleMeta {
    let id = Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap();
    BundleMeta {
        target: Target {
            tenant: TenantId(id),
            scope: Scope::Device(HostId(id)),
        },
        version: 3,
        sha256: Sha256Hex::from_bytes([1; 32]),
    }
}

fn facts(load: Load, stale: bool, mode: Mode) -> PolicyFacts {
    PolicyFacts { load, stale, mode }
}

#[test]
fn subsystem_rows_map_to_ok_warn_and_fail() {
    let cases = [
        (row("a", SubsystemStatus::Running, None), CheckStatus::Ok),
        (
            row("a", SubsystemStatus::Running, Some(Health::Healthy)),
            CheckStatus::Ok,
        ),
        (
            row(
                "a",
                SubsystemStatus::Running,
                Some(Health::Degraded("d".into())),
            ),
            CheckStatus::Warn,
        ),
        (
            row(
                "a",
                SubsystemStatus::Running,
                Some(Health::Unhealthy("u".into())),
            ),
            CheckStatus::Fail,
        ),
        (row("a", SubsystemStatus::Starting, None), CheckStatus::Warn),
        (
            row("a", SubsystemStatus::WaitingForDependencies, None),
            CheckStatus::Warn,
        ),
        (
            row(
                "a",
                SubsystemStatus::Restarting {
                    reason: "boom".into(),
                    retry_at: tokio::time::Instant::now(),
                },
                None,
            ),
            CheckStatus::Warn,
        ),
        (
            row("a", SubsystemStatus::Failed { reason: "x".into() }, None),
            CheckStatus::Fail,
        ),
        (row("a", SubsystemStatus::Stopping, None), CheckStatus::Warn),
        (row("a", SubsystemStatus::Stopped, None), CheckStatus::Fail),
    ];
    for (r, want) in cases {
        let (got, message) = check_status(&r);
        assert_eq!(got, want, "{r:?}");
        assert_eq!(message.is_none(), want == CheckStatus::Ok, "{r:?}");
    }
}

#[test]
fn protection_fails_closed() {
    let active = Load::Active {
        bundle: meta(),
        signed: true,
    };
    let running = AgentState::Running;
    let p = |s: &AgentState, f: Option<PolicyFacts>| protection(s, f.as_ref());
    assert_eq!(
        p(&running, Some(facts(active, false, Mode::Enforce))),
        ProtectionStatus::Protected
    );
    assert_eq!(
        p(&running, Some(facts(active, true, Mode::Enforce))),
        ProtectionStatus::OutOfDate
    );
    assert_eq!(
        p(
            &running,
            Some(facts(Load::Previous(meta()), false, Mode::Enforce))
        ),
        ProtectionStatus::OutOfDate
    );
    assert_eq!(
        p(&running, Some(facts(Load::Emergency, false, Mode::Enforce))),
        ProtectionStatus::OutOfDate
    );
    assert_eq!(
        p(
            &running,
            Some(facts(Load::FirstInstall, false, Mode::Enforce))
        ),
        ProtectionStatus::AuditOnly
    );
    for mode in [Mode::Monitor, Mode::Audit, Mode::Learning] {
        assert_eq!(
            p(&running, Some(facts(active, false, mode))),
            ProtectionStatus::AuditOnly
        );
    }
    assert_eq!(
        p(&running, Some(facts(active, false, Mode::Disabled))),
        ProtectionStatus::Unprotected
    );
    assert_eq!(p(&running, None), ProtectionStatus::Unknown);
    assert_eq!(
        p(
            &AgentState::Starting,
            Some(facts(active, false, Mode::Enforce))
        ),
        ProtectionStatus::Unknown
    );
    for s in [
        AgentState::FailSafe("x".into()),
        AgentState::Stopping,
        AgentState::Stopped,
    ] {
        assert_eq!(
            p(&s, Some(facts(active, false, Mode::Enforce))),
            ProtectionStatus::Unprotected
        );
    }
    // Degraded, safe mode and updating still say what the policy does.
    for s in [
        AgentState::Degraded(vec!["x".into()]),
        AgentState::SafeMode,
        AgentState::Updating,
    ] {
        assert_eq!(
            p(&s, Some(facts(active, false, Mode::Enforce))),
            ProtectionStatus::Protected
        );
    }
}

#[test]
fn the_detail_carries_state_reasons_and_rows_and_summarises() {
    let report = HealthReport {
        state: AgentState::Degraded(vec!["comms: down".into(), String::new()]),
        subsystems: vec![
            row("config", SubsystemStatus::Running, Some(Health::Healthy)),
            row(
                "comms",
                SubsystemStatus::Running,
                Some(Health::Degraded("x".repeat(2000))),
            ),
        ],
    };
    let d = detail(&report, None);
    assert_eq!(d.state, AgentStatus::Degraded);
    assert_eq!(d.protection, ProtectionStatus::Unknown);
    assert_eq!(d.degraded_reasons.len(), 1);
    assert_eq!(d.subsystems.len(), 2);
    assert_eq!(d.subsystems.as_slice()[1].restarts, 2);
    assert_eq!(
        d.subsystems.as_slice()[1]
            .message
            .as_ref()
            .unwrap()
            .as_str()
            .chars()
            .count(),
        palisade_proto::comms::health::MAX_HEALTH_TEXT
    );
    assert_eq!(d.summary(), HealthSummary::Degraded);

    let fail = HealthReport {
        state: AgentState::FailSafe("policy".into()),
        subsystems: (0..100)
            .map(|_| row("x", SubsystemStatus::Running, None))
            .collect(),
    };
    let d = detail(&fail, None);
    assert_eq!(d.state, AgentStatus::FailSafe);
    assert_eq!(d.protection, ProtectionStatus::Unprotected);
    assert_eq!(d.degraded_reasons.len(), 1);
    assert_eq!(
        d.subsystems.len(),
        palisade_proto::comms::health::MAX_HEALTH_ITEMS
    );
    assert_eq!(d.summary(), HealthSummary::Unhealthy);

    for (state, want) in [
        (AgentState::Starting, AgentStatus::Starting),
        (AgentState::Running, AgentStatus::Running),
        (AgentState::SafeMode, AgentStatus::SafeMode),
        (AgentState::Updating, AgentStatus::Updating),
        (AgentState::Stopping, AgentStatus::Stopping),
        (AgentState::Stopped, AgentStatus::Stopped),
    ] {
        assert_eq!(agent_status(&state), want);
    }
}

fn healthy_report() -> HealthReport {
    HealthReport {
        state: AgentState::Running,
        subsystems: vec![row("config", SubsystemStatus::Running, None)],
    }
}

fn degraded_report() -> HealthReport {
    HealthReport {
        state: AgentState::Running,
        subsystems: vec![row(
            "config",
            SubsystemStatus::Running,
            Some(Health::Degraded("d".into())),
        )],
    }
}

#[test]
fn worse_compares_summary_and_protection() {
    let h = detail(&healthy_report(), None);
    let d = detail(&degraded_report(), None);
    assert!(!worse(None, &d));
    assert!(worse(Some(&h), &d));
    assert!(!worse(Some(&d), &h));
    let mut unprotected = h.clone();
    unprotected.protection = ProtectionStatus::Unprotected;
    assert!(worse(Some(&h), &unprotected));
}

#[test]
fn the_health_subsystem_nudges_on_worse_and_writes_the_snapshot() {
    let dir = std::env::temp_dir().join(format!("palisade-health-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cache = Arc::new(crate::policy_cache::PolicyCache::unenrolled(
        palisade_policy::engine::EngineConfig::default(),
        Arc::new(crate::policy_cache::BoundedSink::default()),
    ));
    cache.load_startup(
        palisade_proto::events::Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap(),
    );
    let nudge = Arc::new(Notify::new());
    let sub = HealthSubsystem::new(
        Some(cache),
        Arc::new(crate::platform::SystemClock),
        Some(dir.clone()),
        Arc::clone(&nudge),
    );
    assert!(sub.last().is_none());
    let first = sub.check(&healthy_report());
    // An unenrolled cache runs the first-install policy: audit only.
    assert_eq!(first.protection, ProtectionStatus::AuditOnly);
    let snap = read_snapshot(&dir).unwrap().unwrap();
    assert_eq!(snap.detail, first);
    assert_eq!(snap.agent_version, env!("CARGO_PKG_VERSION"));

    // Getting worse stores a permit; staying the same or improving does not.
    sub.check(&degraded_report());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(1), nudge.notified())
            .await
            .unwrap();
    });
    sub.check(&degraded_report());
    sub.check(&healthy_report());
    rt.block_on(async {
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), nudge.notified())
                .await
                .is_err()
        );
    });
    assert_eq!(sub.last().unwrap().summary(), HealthSummary::Healthy);

    // An unwritable directory is logged, not fatal.
    let file = dir.join("not-a-dir");
    std::fs::write(&file, b"x").unwrap();
    let blocked = HealthSubsystem::new(
        None,
        Arc::new(crate::platform::SystemClock),
        Some(file.join("sub")),
        nudge,
    );
    assert_eq!(
        blocked.check(&healthy_report()).protection,
        ProtectionStatus::Unknown
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_check_in_carries_the_rows_and_self_test_of_the_local_checks() {
    let row = |name: &str| palisade_proto::comms::health::SubsystemHealth {
        name: palisade_proto::comms::health::clip(name).unwrap(),
        status: CheckStatus::Ok,
        message: palisade_proto::comms::health::clip("class=Server"),
        restarts: 0,
    };
    let sub = HealthSubsystem::new(
        None,
        Arc::new(crate::platform::SystemClock),
        None,
        Arc::new(Notify::new()),
    )
    .with_extra_rows(Arc::new(move || vec![row("platform_flags")]));
    let local = sub.check(&healthy_report());
    let sent = sub.supplement(detail(&healthy_report(), None));
    assert_eq!(sent, local);
    assert!(
        sent.subsystems
            .iter()
            .any(|r| r.name.as_str() == "platform_flags")
    );
}

#[test]
fn snapshots_round_trip_and_bad_files_are_errors() {
    let dir = std::env::temp_dir().join(format!("palisade-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(read_snapshot(&dir).unwrap().is_none());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(SNAPSHOT_FILE), b"{}").unwrap();
    assert_eq!(
        read_snapshot(&dir).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    std::fs::write(dir.join(SNAPSHOT_FILE), vec![b' '; 300 * 1024]).unwrap();
    assert_eq!(
        read_snapshot(&dir).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_data_dir_comes_from_the_environment_or_program_data() {
    let none = |_: &str| None::<String>;
    let custom = std::env::temp_dir().join("health");
    let set = |k: &str| (k == "PALISADE_DATA_DIR").then(|| custom.to_string_lossy().into_owned());
    assert_eq!(data_dir(set), Some(custom));
    if cfg!(windows) {
        let pd = |k: &str| (k == "ProgramData").then(|| r"C:\ProgramData".to_owned());
        assert_eq!(
            data_dir(pd),
            Some(std::path::PathBuf::from(r"C:\ProgramData\Palisade\data"))
        );
        assert_eq!(data_dir(none), None);
    } else {
        assert_eq!(data_dir(none), None);
    }
}

#[test]
fn a_problem_past_the_row_bound_still_sets_the_summary() {
    let n = palisade_proto::comms::health::MAX_HEALTH_ITEMS;
    let report = |late: Health| HealthReport {
        state: AgentState::Running,
        subsystems: (0..n + 6)
            .map(|i| {
                let health = if i == n + 5 {
                    late.clone()
                } else {
                    Health::Healthy
                };
                row("x", SubsystemStatus::Running, Some(health))
            })
            .collect(),
    };
    let active = Load::Active {
        bundle: meta(),
        signed: true,
    };
    let policy = facts(active, false, Mode::Enforce);

    let d = detail(&report(Health::Unhealthy("late".into())), Some(&policy));
    assert_eq!(d.subsystems.len(), n);
    assert_eq!(d.protection, ProtectionStatus::Protected);
    assert_eq!(d.summary(), HealthSummary::Unhealthy);

    let d = detail(&report(Health::Degraded("late".into())), Some(&policy));
    assert_eq!(d.subsystems.len(), n);
    assert_eq!(d.summary(), HealthSummary::Degraded);

    let d = detail(&report(Health::Healthy), Some(&policy));
    assert_eq!(d.summary(), HealthSummary::Healthy);
}

#[test]
fn a_subsystem_without_a_name_still_counts() {
    let report = HealthReport {
        state: AgentState::Running,
        subsystems: vec![
            row("config", SubsystemStatus::Running, Some(Health::Healthy)),
            row(
                "",
                SubsystemStatus::Running,
                Some(Health::Unhealthy("down".into())),
            ),
        ],
    };
    let active = Load::Active {
        bundle: meta(),
        signed: true,
    };
    let d = detail(&report, Some(&facts(active, false, Mode::Enforce)));
    assert_eq!(d.subsystems.len(), 2);
    assert_eq!(d.subsystems.as_slice()[1].name.as_str(), "<unnamed>");
    assert_eq!(d.summary(), HealthSummary::Unhealthy);
}

#[test]
fn journal_requests_live_checks_only_for_the_candidate_and_retries_failures() {
    use crate::health::selftest::{CheckOutcome, LocalSelftestProbe};
    use crate::subsystem::ReportSource;
    use crate::update::{TransactionJournal, TransactionPhase, UpdateTransaction};

    let dir = std::env::temp_dir().join(format!("palisade-candidate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let clock = Arc::new(crate::platform::SystemClock);
    let started = crate::policy_cache::clamp_now(clock.as_ref());
    let cache = Arc::new(crate::policy_cache::PolicyCache::unenrolled(
        Default::default(),
        Arc::new(crate::policy_cache::BoundedSink::default()),
    ));
    cache.load_startup(started);
    let spool = dir.join("pipeline-spool");
    std::fs::write(&spool, b"not a directory").unwrap();
    let mut probe = LocalSelftestProbe::offline(Some(cache.clone()), Some(dir.clone()), None);
    probe.spool_dir = Some(spool.clone());
    probe.etw_hook = Some(Arc::new(|| CheckOutcome::ok("live session")));
    let sub = HealthSubsystem::new(
        Some(cache),
        clock,
        Some(dir.clone()),
        Arc::new(Notify::new()),
    )
    .with_selftest_probe(Arc::new(probe))
    .watch_update_journal();
    let report: ReportSource = Arc::new(|| {
        let mut report = healthy_report();
        report.subsystems.push(row(
            crate::telemetry::NAME,
            SubsystemStatus::Running,
            Some(Health::Healthy),
        ));
        Some(report)
    });
    let journal = TransactionJournal::in_dir(&dir);
    let mut tx = UpdateTransaction {
        recovery_instance: None,
        publisher_pin: None,
        recovery_scope: None,
        from_version: "0.0.0".parse().unwrap(),
        to_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
        staged_msi: dir.join("candidate.msi"),
        rollout: None,
        rollback_manifest: None,
        package_sha256: Sha256Hex::from_bytes([1; 32]),
        started_at: started,
        phase: TransactionPhase::Installing,
        commit_timeout_secs: Some(180),
    };
    assert!(sub.sample(None, &report, false).is_none());
    journal.save(&tx).unwrap();
    assert!(sub.sample(None, &report, false).is_none());
    tx.phase = TransactionPhase::VerifyingCommit {
        installed_at: started,
        commit_timeout_secs: 180,
    };
    std::mem::swap(&mut tx.from_version, &mut tx.to_version);
    journal.save(&tx).unwrap();
    assert!(sub.sample(None, &report, false).is_none());
    assert!(read_snapshot(&dir).unwrap().is_none());
    std::mem::swap(&mut tx.from_version, &mut tx.to_version);
    journal.save(&tx).unwrap();
    let window = sub.sample(None, &report, false);
    assert!(window.is_some());
    let summary = || {
        read_snapshot(&dir)
            .unwrap()
            .unwrap()
            .detail
            .selftest
            .unwrap()
    };
    assert_eq!(summary().overall, CheckStatus::Fail);
    std::fs::remove_file(&spool).unwrap();
    // A minute tick can fall between the update tick and the detached
    // helper's next poll. It must publish the newly healthy checks.
    assert_eq!(sub.sample(window, &report, true), window);
    let passed = summary();
    assert_eq!(passed.overall, CheckStatus::Ok);
    assert_eq!(passed.checks.len(), 3);
    assert!(passed.ran_at >= started);
    assert!(spool.is_dir());
    let snapshot = read_snapshot(&dir).unwrap().unwrap();
    assert!(crate::update::helper::passes_candidate_checks(
        &snapshot,
        tx.to_version,
        started,
        snapshot.written_at,
    ));
    tx.phase = TransactionPhase::VerifyingCommit {
        installed_at: palisade_proto::events::Timestamp::MIN,
        commit_timeout_secs: 180,
    };
    journal.save(&tx).unwrap();
    assert!(sub.sample(window, &report, false).is_none());
    assert_eq!(passed, summary());
    assert!(sub.last_selftest().is_none());
    assert!(sub.sample(window, &report, true).is_none());
    assert!(
        read_snapshot(&dir)
            .unwrap()
            .unwrap()
            .detail
            .selftest
            .is_none()
    );
    std::fs::remove_dir_all(dir).unwrap();
}
