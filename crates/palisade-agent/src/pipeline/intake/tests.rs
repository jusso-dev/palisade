use std::time::Duration;

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_proto::policy_bundle::{BundleMeta, Rejection, select::CacheFile, stale::Staleness};

use super::*;
use crate::pipeline::testing::{event, exec};
use crate::telemetry::tree::{CommandLine, ProcInfo};

#[derive(Debug)]
struct Fixed;

impl WallClock for Fixed {
    fn now_micros(&self) -> i64 {
        1_700_000_000_000_000
    }
}

fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        created: UtcTime(1_700_000_000_000_000 + i64::from(pid)),
    }
}

/// The queues reserve all their slots at the start.
#[test]
fn empty_queues_take_little_memory() {
    let slot = size_of_val(&channel(1, 1).1.bulk.try_recv());
    let slots = super::PRIORITY_CAPACITY + super::BULK_CAPACITY;
    assert!(slot * slots < 2 * 1024 * 1024, "{slot} bytes a slot");
}

#[test]
fn priority_events_have_their_own_queue() {
    let (intake, outlet) = channel(1, 1);
    assert!(intake.offer(exec(Outcome::Allowed, 0, "C:\\a.exe")));
    assert!(
        !intake.offer(exec(Outcome::Allowed, 1, "C:\\a.exe")),
        "bulk full"
    );
    assert!(
        intake.offer(exec(Outcome::Blocked, 2, "C:\\x.exe")),
        "priority has room"
    );
    assert!(!intake.offer(event(EventType::AgentTamper, Outcome::Info, 3)));
    assert_eq!(
        outlet.take_refused(),
        [(Class::Allowed, 1), (Class::Security, 1)]
    );
    assert!(outlet.take_refused().is_empty());
    // Priority first.
    let first = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(first.outcome, Outcome::Blocked);
    assert_eq!(
        outlet.recv(Duration::ZERO).unwrap().outcome,
        Outcome::Allowed
    );
    assert!(outlet.recv(Duration::from_millis(1)).is_none());
    // A priority event that arrives while waiting is not lost.
    assert!(intake.offer(exec(Outcome::Blocked, 4, "C:\\x.exe")));
    assert!(outlet.recv(Duration::from_millis(1)).is_some());
    drop(outlet);
    assert!(
        !intake.offer(exec(Outcome::Blocked, 5, "C:\\x.exe")),
        "stopped"
    );
}

#[test]
fn process_starts_become_process_created_and_the_rest_is_counted() {
    let (intake, outlet) = channel(4, 4);
    let mut p = ProcInfo::new(key(10), 4, "C:\\Windows\\cmd.exe".into());
    p.command_line = CommandLine::Captured {
        text: "cmd /c dir".into(),
        truncated: false,
    };
    p.token.user_sid = Some("S-1-5-21-1-2-3-1001".into());
    p.session_id = Some(1);
    p.token.elevated = Some(false);
    assert!(TelemetrySink::offer(
        &intake,
        TelemetryEvent::ProcessStart {
            process: Box::new(p),
            ancestry: vec![key(4)],
        }
    ));
    let e = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(e.event_type, EventType::ProcessCreated);
    assert_eq!(e.validate(), Ok(()));
    let process = e.process.as_ref().unwrap();
    assert_eq!(process.pid, Some(10));
    assert_eq!(process.cmdline.as_ref().unwrap().as_str(), "cmd /c dir");
    assert_eq!(process.parent.as_ref().unwrap().pid, Some(4));
    let user = e.user.as_ref().unwrap();
    assert_eq!(user.session_id, Some(1));
    assert_eq!(user.elevated, Some(false));
    // A start without a parent or user.
    assert!(TelemetrySink::offer(
        &intake,
        TelemetryEvent::ProcessStart {
            process: Box::new(ProcInfo::new(key(11), 0, "C:\\a.exe".into())),
            ancestry: Vec::new(),
        }
    ));
    let e = outlet.recv(Duration::ZERO).unwrap();
    assert!(e.user.is_none() && e.process.as_ref().unwrap().parent.is_none());
    // A keyed stop carries the same instance and the kernel's exit time.
    let mut stopped = ProcInfo::new(key(10), 4, "x".into());
    let end = key(11).created;
    stopped.end_time = Some(end);
    assert!(TelemetrySink::offer(
        &intake,
        TelemetryEvent::ProcessStop {
            keyed: true,
            process: Box::new(stopped),
        }
    ));
    let exit = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(exit.validate(), Ok(()));
    assert_eq!(exit.event_type, EventType::ProcessExited);
    assert_eq!(exit.ts.unix_micros(), end.0);
    assert_eq!(
        exit.process.unwrap().process_key.unwrap(),
        process.process_key.clone().unwrap()
    );
    // A PID-only stop cannot attest the process instance.
    assert!(TelemetrySink::offer(
        &intake,
        TelemetryEvent::ProcessStop {
            keyed: false,
            process: Box::new(ProcInfo::new(key(10), 4, "x".into())),
        }
    ));
    assert!(TelemetrySink::offer(
        &intake,
        TelemetryEvent::ParentSpoof {
            child: key(1),
            parent_pid: 2,
            creator: key(3),
        }
    ));
    assert_eq!(intake.unmapped(), 2);
    assert!(outlet.recv(Duration::ZERO).is_none());
}

#[test]
fn event_log_events_go_in_unchanged_and_envelopes_are_placeholders() {
    let (mut intake, outlet) = channel(4, 4);
    let e = exec(Outcome::Audited, 0, "C:\\x.exe");
    assert!(EventSink::offer(&mut intake, e.clone()));
    assert_eq!(outlet.recv(Duration::ZERO).unwrap(), e);
    let env = EnvelopeSource::next(&mut intake);
    assert_eq!(env.seq, 0);
    assert_eq!(env.tenant_id, Identity::unenrolled().tenant);
}

#[test]
fn policy_events_become_canonical_events() {
    let meta = BundleMeta {
        target: palisade_proto::policy_bundle::Target {
            tenant: palisade_proto::events::TenantId(crate::pipeline::testing::uuid(1)),
            scope: palisade_proto::policy_bundle::Scope::Group(crate::pipeline::testing::uuid(2)),
        },
        version: 7,
        sha256: palisade_proto::events::Sha256Hex::from_bytes([1; 32]),
    };
    let ts = Timestamp::from_unix_micros(Fixed.now_micros()).unwrap();
    let cases = [
        Detail::Applied(meta),
        Detail::Rejected(Rejection::Rollback),
        Detail::Stale(Staleness {
            not_refreshed: true,
            expired: false,
        }),
        Detail::Tamper(Tamper::Memory),
        Detail::Tamper(Tamper::File(CacheFile::Active)),
        Detail::Emergency { enforced: true },
        Detail::Emergency { enforced: false },
        Detail::Finding(Finding::LkgLoaded),
        Detail::Finding(Finding::LoadedUnsigned),
        Detail::Finding(Finding::EmergencyLoaded),
        Detail::Finding(Finding::RollbackSuspected(Default::default())),
        Detail::Finding(Finding::Rejected {
            file: CacheFile::Previous,
            reason: Rejection::SignatureInvalid,
        }),
    ];
    for detail in cases {
        for load in [
            Load::Active {
                bundle: meta,
                signed: true,
            },
            Load::Emergency,
        ] {
            let pe = PolicyEvent {
                detail: detail.clone(),
                load,
            };
            let e = policy_event(&pe, ts).unwrap();
            assert_eq!(e.event_type, pe.event_type());
            assert_eq!(e.validate(), Ok(()), "{detail:?}");
        }
    }
    let applied = policy_event(
        &PolicyEvent {
            detail: Detail::Applied(meta),
            load: Load::FirstInstall,
        },
        ts,
    )
    .unwrap();
    assert_eq!(applied.policy.as_ref().unwrap().version, Some(7));
    // Tamper is security class: it goes in the priority queue.
    let (intake, outlet) = channel(1, 1);
    let sink = PolicySink::new(intake, Box::new(Fixed));
    assert!(sink.emit(PolicyEvent {
        detail: Detail::Tamper(Tamper::Memory),
        load: Load::Emergency,
    }));
    let e = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(e.event_type, EventType::AgentTamper);
    assert_eq!(classify(&e), Class::Security);
}

#[test]
fn mode_events_become_canonical_policy_mode_changed_events() {
    use palisade_policy::model::Mode;

    let ts = Timestamp::from_unix_micros(Fixed.now_micros()).unwrap();
    for cause in [
        ModeCause::Started,
        ModeCause::PolicyChanged,
        ModeCause::TimeBoxStarted,
        ModeCause::TimeBoxEnded,
        ModeCause::TimeBoxHeld,
    ] {
        let me = ModeEvent {
            old: Mode::Learning,
            new: Mode::Enforce,
            cause,
            reason: Some("learning window finished".into()),
            ticket: Some("CHG-447".into()),
            until: Some(1_700_003_600),
            learning_ended: matches!(cause, ModeCause::TimeBoxEnded),
            policy_version: 9,
            policy_hash: None,
            at: Some(1_700_000_123),
        };
        let e = mode_event(&me, ts).unwrap();
        assert_eq!(e.event_type, EventType::PolicyModeChanged);
        assert_eq!(e.validate(), Ok(()), "{cause:?}");
        assert_eq!(classify(&e), Class::Security);
        let mc = e.mode_change.as_ref().unwrap();
        assert_eq!(mc.old, Mode::Learning);
        assert_eq!(mc.new, Mode::Enforce);
        assert_eq!(
            mc.reason.as_ref().unwrap().as_str(),
            "learning window finished"
        );
        assert_eq!(mc.ticket.as_ref().unwrap().as_str(), "CHG-447");
        assert_eq!(mc.until.unwrap().unix_micros(), 1_700_003_600_000_000);
        assert_eq!(mc.learning_ended, matches!(cause, ModeCause::TimeBoxEnded));
        assert_eq!(e.policy.as_ref().unwrap().version, Some(9));
    }

    // ModeSink uses the trusted timestamp when present, otherwise WallClock,
    // and places events on the priority queue.
    let (intake, outlet) = channel(2, 1);
    let sink = ModeSink::new(intake, Box::new(Fixed));
    assert!(sink.emit(ModeEvent {
        old: Mode::Audit,
        new: Mode::Enforce,
        cause: ModeCause::TimeBoxEnded,
        reason: Some("end of pilot".into()),
        ticket: None,
        until: None,
        learning_ended: false,
        policy_version: 4,
        policy_hash: None,
        at: Some(1_700_000_500),
    }));
    let first = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(first.event_type, EventType::PolicyModeChanged);
    assert_eq!(first.ts.unix_micros(), 1_700_000_500_000_000);
    assert_eq!(first.validate(), Ok(()));

    assert!(sink.emit(ModeEvent {
        old: Mode::Enforce,
        new: Mode::Audit,
        cause: ModeCause::Started,
        reason: None,
        ticket: None,
        until: None,
        learning_ended: false,
        policy_version: 1,
        policy_hash: None,
        at: None,
    }));
    let second = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(second.ts.unix_micros(), Fixed.now_micros());
    assert_eq!(second.validate(), Ok(()));
}

#[test]
fn tamper_events_map_to_priority_canonical_events() {
    use crate::boot::BootMode;
    use crate::tamper::events::{
        EndReason, IntegrityFailureReason, Object, RestoreKind, RevivalReason, RevivedService,
        SwappableTamperSink,
    };
    use palisade_policy::model::TamperLevel;
    use palisade_proto::events::LabelKey;
    use palisade_proto::pki::unlock::Rejection;

    let kinds = [
        TamperEventKind::MaintenanceStarted { ops: 1 },
        TamperEventKind::MaintenanceEnded {
            ops: 1,
            reason: EndReason::Expired,
        },
        TamperEventKind::UnlockRejected(Some(Rejection::BadSignature)),
        TamperEventKind::ReplayRejected,
        TamperEventKind::UninstallBlocked,
        TamperEventKind::Detected {
            object: Object::Service,
            repaired: true,
        },
        TamperEventKind::Detected {
            object: Object::Registry,
            repaired: false,
        },
        TamperEventKind::CliLockedOut {
            failures: 5,
            duration_secs: 900,
        },
        TamperEventKind::DailyCodeUsed { ops: 1 },
        TamperEventKind::GroupStopCodeUsed { ops: 2 },
        TamperEventKind::CliPasswordUsed { ops: 4 },
        TamperEventKind::RevokedTokenRejected,
        TamperEventKind::OperationAuthorized { op: 1 },
        TamperEventKind::OperationDenied { op: 2 },
        TamperEventKind::CliAuthFailed { op: 1 },
        TamperEventKind::CliLockoutCleared,
        TamperEventKind::DeviceReleased,
        TamperEventKind::BinaryIntegrityFailed {
            reason: IntegrityFailureReason::HashMismatch,
        },
        TamperEventKind::FileRestored {
            kind: RestoreKind::Binary,
        },
        TamperEventKind::ServiceRevived {
            service: RevivedService::Watchdog,
            reason: RevivalReason::StoppedUnauthorized,
        },
        TamperEventKind::BootSafeMode {
            mode: BootMode::SafeNetwork,
        },
        TamperEventKind::LevelChanged {
            from: TamperLevel::Moderate,
            to: TamperLevel::Strong,
            reboot_required: true,
        },
        TamperEventKind::EventLogCleared { event_id: 1102 },
        TamperEventKind::DebuggerDetected { remote: true },
        TamperEventKind::ClockSkew { skew_secs: -600 },
    ];
    let subtype_key: LabelKey = "tamper.subtype".parse().unwrap();
    for kind in kinds {
        let te = TamperEvent {
            kind,
            at: Fixed.now_micros(),
        };
        let e = tamper_event(&te).unwrap();
        assert_eq!(e.event_type, EventType::AgentTamper);
        assert_eq!(e.validate(), Ok(()), "{kind:?}");
        assert_eq!(classify(&e), Class::Security, "{kind:?}");
        assert_eq!(
            e.labels.as_map().get(&subtype_key).map(Name::as_str),
            Some(kind.name())
        );
    }

    // SwappableTamperSink buffers startup tamper events and drains them into
    // TamperPipelineSink on attach, then forwards subsequent events live.
    let swappable = SwappableTamperSink::default();
    assert!(swappable.emit(TamperEvent {
        kind: TamperEventKind::BootSafeMode {
            mode: BootMode::SafeMinimal,
        },
        at: Fixed.now_micros(),
    }));
    let (intake, outlet) = channel(4, 1);
    swappable.attach(Arc::new(TamperPipelineSink::new(intake)));
    assert!(swappable.emit(TamperEvent {
        kind: TamperEventKind::ClockSkew { skew_secs: 420 },
        at: Fixed.now_micros() + 1_000,
    }));

    let first = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(first.event_type, EventType::AgentTamper);
    assert_eq!(
        first.labels.as_map().get(&subtype_key).map(Name::as_str),
        Some("tamper.boot.safe_mode")
    );
    let second = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(second.event_type, EventType::AgentTamper);
    assert_eq!(
        second.labels.as_map().get(&subtype_key).map(Name::as_str),
        Some("tamper.clock.skew")
    );
}
