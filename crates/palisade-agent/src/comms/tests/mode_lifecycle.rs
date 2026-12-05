//! Device-scoped signed policy, offline mode timer and enrolled reporting (#69).

use super::*;
use crate::learning::{LearningRecorder, Limits, Observed};
use crate::mode::{ModeController, ModeSubsystem};
use crate::pipeline::{chain::Chainer, intake, subsystem::ClockAdapter};
use crate::subsystem::{Subsystem, test_context};
use crate::telemetry::{
    eval::{ExecutionEvaluator, FsFileIdentifier},
    output::TelemetryEvent,
    tree::ProcInfo,
};
use palisade_core::platform::{Clock, MonotonicTime, ProcessKey, UtcTime};
use palisade_policy::{
    decision::ReasonCode,
    mode::ProtectionStatus,
    model::{Field, Mode, ModeTimeBox, ObjectType, Operator, ScriptKind, Timestamp as Seconds},
    test_util::{RuleBuilder, RuleSetBuilder, criterion},
};
use palisade_proto::events::{EventType, ModeChangeCause};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Default)]
struct DeviceClock(OnceLock<tokio::time::Instant>);

impl Clock for DeviceClock {
    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(
            self.0
                .get()
                .map_or(0, |at| at.elapsed().as_micros().try_into().unwrap()),
        )
    }
    fn now_utc(&self) -> UtcTime {
        UtcTime(now().unix_micros())
    }
}

fn assert_class_traces(
    dir: &Path,
    active: &crate::policy_cache::Active,
    hash: Sha256Hex,
    at: Timestamp,
) {
    for (file, expected, outcome, source) in [
        ("example.ps1", "audit", "allowed_audit", "object_type"),
        ("example.exe", "enforce", "blocked", "device_mode"),
    ] {
        let path = dir.join(file);
        std::fs::write(&path, b"unlisted file").unwrap();
        let explanation = crate::admin::explain_file(&path, active, None, at, true).unwrap();
        let value: serde_json::Value = serde_json::from_str(&explanation).unwrap();
        let trace = &value["trace"];
        assert_eq!(trace["bundle_hash"], hash.to_string());
        assert_eq!(trace["effective_mode"], expected);
        assert_eq!(trace["decision"]["outcome"], outcome);
        assert!(
            trace["mode_resolution"]
                .as_array()
                .unwrap()
                .iter()
                .any(|step| step["kind"] == source && step["mode"] == expected)
        );
    }
}

fn publish_window(server: &Server, start: i64, ends: i64, denied_hash: &str) -> Sha256Hex {
    let (hash, envelope) = policy_envelope_for(
        &server.pki,
        7,
        palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
        |doc| {
            doc.policy.mode_options.time_box = Some(ModeTimeBox {
                mode: Mode::Learning,
                from: Seconds(start),
                until: Seconds(ends),
                reason: "Pilot learning window".into(),
                ticket: Some("CHG-69".into()),
            });
            doc.policy
                .mode_options
                .mode_by_type
                .insert(ObjectType::Script(ScriptKind::Powershell), Mode::Audit);
            let deny = RuleSetBuilder::mandatory_blocklist(2)
                .rule(RuleBuilder::deny(
                    2,
                    criterion(Field::HashSha256, Operator::Equals, &[denied_hash]),
                ))
                .build();
            doc.policy.rule_sets.push(deny.id);
            doc.rule_sets.push(deny);
        },
    );
    {
        let mut server = server.state.lock().unwrap();
        server.policy = Some((7, hash, envelope));
        server.trust_version = 2;
        server.class_modes = true;
        server.server_time = Timestamp::from_unix_micros(start * 1_000_000 + 500_000);
    }
    hash
}

fn assert_blocklisted_file_skipped(
    blocked: &Path,
    cache: Arc<PolicyCache>,
    mode: Arc<ModeController>,
    clock: Arc<DeviceClock>,
    intake: &intake::Intake,
) {
    let recorder = Arc::new(LearningRecorder::new(
        Arc::new(intake.clone()),
        Limits::default(),
    ));
    let evaluator = ExecutionEvaluator::new(
        cache,
        Arc::new(FsFileIdentifier::new(clock.clone())),
        clock.clone(),
        Default::default(),
        Default::default(),
    )
    .with_mode(mode)
    .with_learning(recorder.clone());
    let decision = evaluator.evaluate_event(&TelemetryEvent::ProcessStart {
        process: Box::new(ProcInfo::new(
            ProcessKey {
                pid: 37,
                created: clock.now_utc(),
            },
            1,
            blocked.to_str().unwrap().into(),
        )),
        ancestry: vec![],
    });
    let verdict = decision.decision.unwrap();
    assert_eq!(verdict.reason_code(), ReasonCode::MandatoryDeny);
    assert_eq!(
        verdict.outcome(),
        palisade_policy::decision::Outcome::Blocked
    );
    assert_eq!(decision.learning, Some(Observed::Skipped));
    assert!(recorder.items().is_empty());

    for event in decision.events {
        assert!(intake.offer(event));
    }
}

#[tokio::test]
async fn signed_learning_window_expires_offline_and_reports_on_reconnect() {
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("signed-mode-window");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: super::super::tls::CryptoProfile::Default,
        trust_mode: super::super::tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("pilot").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let trust = Arc::new(arc_swap::ArcSwap::from_pointee(
        TrustSet::new(1, now(), &[SignatureAlgorithm::EcdsaP384Sha384]).unwrap(),
    ));
    let cache = cache(&dir, trust.clone());
    let mut ctx = context(
        &identity,
        store,
        &config,
        Some(trust),
        Some(cache.clone()),
        now(),
    )
    .unwrap();
    let start = now().unix_micros().div_euclid(1_000_000);
    let ends = start + 7200;
    let until = Timestamp::from_unix_micros(ends * 1_000_000).unwrap();
    let blocked = dir.join("denied.exe");
    let bytes = b"mandatory blocklist fixture";
    std::fs::write(&blocked, bytes).unwrap();
    let denied_hash = palisade_proto::comms::repo::content_sha256(bytes).to_string();
    let hash = publish_window(&env.server, start, ends, &denied_hash);
    let clock = Arc::new(DeviceClock::default());
    let live = Arc::new(events::LiveEventUploader::new());
    live.attach(ctx.client.clone(), tokio::runtime::Handle::current());
    let (intake, outlet) = intake::channel(8, 8);
    let intake = intake.with_uploader(live);
    let mode = Arc::new(ModeController::new(
        clock.clone(),
        Arc::new(intake::ModeSink::new(
            intake.clone(),
            Box::new(ClockAdapter(crate::platform::SystemClock)),
        )),
    ));
    ctx.mode = Some(mode.clone());
    assert!(matches!(
        ctx.round(now()).await,
        Round::Ok {
            trust_updated: true,
            policy_updated: true,
            ..
        }
    ));
    assert_eq!(cache.current().bundle_sha256(), Some(hash));

    // No check-in while the mode subsystem runs. Its first tick starts learning.
    tokio::time::pause();
    clock.0.set(tokio::time::Instant::now()).unwrap();
    let sub = Arc::new(ModeSubsystem::new(mode.clone(), cache.clone()));
    let (context, stop) = test_context("mode");
    let task = tokio::spawn(sub.run(context));
    tokio::task::yield_now().await;
    assert_eq!(mode.report().unwrap().until, Some(until));
    let started = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(started.mode_change.as_ref().unwrap().new, Mode::Learning);

    let before_window = Timestamp::from_unix_micros((start - 10) * 1_000_000).unwrap();
    mode.anchor(before_window);
    let pending = mode.checkin_report(&cache.current(), true).unwrap();
    assert_eq!(pending.mode, Mode::Enforce);
    assert_eq!(pending.until, None);
    assert_eq!(
        pending.class_defaults.unwrap().next_change_at,
        Timestamp::from_unix_micros(start * 1_000_000)
    );
    mode.anchor(Timestamp::from_unix_micros(start * 1_000_000 + 500_000).unwrap());
    let sampled = mode.checkin_report(&cache.current(), true).unwrap();
    assert_eq!(sampled.until, Some(until));
    assert!(
        sampled
            .class_defaults
            .unwrap()
            .modes
            .iter()
            .any(
                |entry| entry.object_type == ObjectType::Executable && entry.mode == Mode::Learning
            )
    );
    // The subsequent mandatory deny needs the file hash and overrides this default.
    assert_blocklisted_file_skipped(
        &blocked,
        cache.clone(),
        mode.clone(),
        clock.clone(),
        &intake,
    );
    let denied = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(denied.event_type, EventType::ExecDecision);
    assert_eq!(denied.action.as_str(), "would_block");

    // Jump near the deadline. At the periodic wake there is half a second left.
    tokio::time::advance(Duration::from_secs(7199)).await;
    tokio::task::yield_now().await;
    assert_eq!(mode.report().unwrap().mode, Mode::Learning);
    assert!(outlet.recv(Duration::ZERO).is_none());
    // Tokio rounds timer wakes up to a millisecond.
    tokio::time::advance(Duration::from_millis(501)).await;
    tokio::task::yield_now().await;
    let expired = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(expired.event_type, EventType::PolicyModeChanged);
    assert_eq!(expired.ts, until);
    let change = expired.mode_change.as_ref().unwrap();
    assert_eq!(
        (change.old, change.new, change.cause),
        (Mode::Learning, Mode::Enforce, ModeChangeCause::TimeBoxEnded)
    );
    assert!(change.learning_ended);
    assert_eq!(
        change.reason.as_ref().unwrap().as_str(),
        "Pilot learning window"
    );
    assert_eq!(change.ticket.as_ref().unwrap().as_str(), "CHG-69");
    assert_eq!(expired.policy.as_ref().unwrap().version, Some(7));
    assert_eq!(expired.policy.as_ref().unwrap().hash, Some(hash));
    let report = mode.report().unwrap();
    assert_eq!(report.mode, Mode::Enforce);
    assert_eq!(report.status, ProtectionStatus::ProtectedPartial);
    assert_eq!(report.until, None);
    stop();
    task.await.unwrap().unwrap();
    tokio::time::resume();
    assert_class_traces(&dir, &cache.current(), hash, until);

    {
        let mut server = env.server.state.lock().unwrap();
        assert_eq!(server.check_ins.len(), 1);
        assert!(server.batches.is_empty());
        server.server_time = Some(until);
    }
    let mut chain = Chainer::default();
    let stamped = [started, denied, expired].map(|e| chain.stamp(e).unwrap().canonical);
    let delivered = events::EventUploader::new(ctx.client.clone())
        .send(&stamped.each_ref().map(Vec::as_slice))
        .await
        .unwrap();
    assert!(
        matches!(delivered, events::Delivered::UpTo {seq: 2, ack} if ack.stored == 3 && ack.rejected.is_empty())
    );
    assert!(matches!(ctx.round(until).await, Round::Ok { .. }));
    let checked_in = env
        .server
        .state
        .lock()
        .unwrap()
        .last_checkin
        .clone()
        .unwrap();
    let mut observed = checked_in.mode.unwrap();
    let defaults = observed.class_defaults.take().unwrap();
    assert_eq!(observed, report);
    assert_eq!((defaults.policy_version, defaults.bundle_hash), (7, hash));
    assert_eq!(defaults.modes.len(), ObjectType::ALL.len());
    let class_mode = |ty| {
        defaults
            .modes
            .iter()
            .find(|c| c.object_type == ty)
            .unwrap()
            .mode
    };
    assert_eq!(class_mode(ObjectType::Executable), Mode::Enforce);
    assert_eq!(
        class_mode(ObjectType::Script(ScriptKind::Powershell)),
        Mode::Audit
    );
    // Downgrade after negotiation. The next attempt returns to the legacy body.
    env.server.state.lock().unwrap().class_modes = false;
    assert!(matches!(ctx.round(until).await, Round::Retry { .. }));
    assert!(matches!(ctx.round(until).await, Round::Ok { .. }));
    assert_eq!(
        env.server
            .state
            .lock()
            .unwrap()
            .last_checkin
            .as_ref()
            .unwrap()
            .mode
            .as_ref(),
        Some(&report)
    );
    std::fs::remove_dir_all(dir).unwrap();
}
