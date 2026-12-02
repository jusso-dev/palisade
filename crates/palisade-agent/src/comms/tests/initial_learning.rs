//! Group initial learning across authenticated enrolment, renewal and offline restarts.

use super::*;
use crate::mode::{LogModeSink, ModeController, ModeSubsystem};
use crate::policy_cache::BoundedSink;
use crate::subsystem::{Subsystem, test_context};
use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::model::Mode;
use std::time::Duration;

#[derive(Default)]
struct DeviceClock(std::sync::OnceLock<tokio::time::Instant>);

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

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(seconds * 1_000_000).unwrap()
}

async fn start_then_disconnect(
    config: &CommsConfig,
    machine: &Machine,
    clock: Arc<DeviceClock>,
) -> (Arc<ModeController>, Arc<PolicyCache>) {
    let mode = Arc::new(ModeController::new(clock.clone(), Arc::new(LogModeSink)));
    let cache = Arc::new(PolicyCache::unenrolled(
        Default::default(),
        Arc::new(BoundedSink::default()),
    ));
    let contacted = Arc::new(tokio::sync::Notify::new());
    let reply = contacted.clone();
    let machine = machine.clone();
    let comms = subsystem::CommsSubsystem::new(
        config.clone(),
        Box::new(move || Ok(Box::new(machine.clone()))),
        clock,
        "pilot".into(),
    )
    .with_mode(mode.clone())
    .with_enrolling_cache(cache.clone())
    .with_server_time(Arc::new(move |_| reply.notify_one()));
    let (ctx, stop) = test_context("comms");
    let task = tokio::spawn(Arc::new(comms).run(ctx));
    tokio::time::timeout(Duration::from_secs(15), contacted.notified())
        .await
        .unwrap();
    stop();
    task.await.unwrap().unwrap();
    assert_eq!(cache.current().policy_version(), 7);
    (mode, cache)
}

#[tokio::test]
async fn enrolled_agent_keeps_original_learning_deadline_across_renewal_restart_and_disconnect() {
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("initial-learning-origin");
    let mut config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, env.server.code, env.server.pki.pin())),
        ..Default::default()
    };
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let wall = now().unix_micros().div_euclid(1_000_000);
    let enrolled = wall - 3595;
    let deadline = enrolled + 3600;
    let (hash, bundle) = policy_envelope_for(
        &env.server.pki,
        7,
        palisade_policy::bundle::TargetScope::Group(uuid(GROUP)),
        |doc| {
            doc.policy.mode_options.initial_learning_hours = 1;
            doc.policy.mode_options.wait_for_baseline = false;
        },
    );
    {
        let mut server = env.server.state.lock().unwrap();
        // Same issuance contract as Authority::issue_device. The first check-in
        // is close enough to expiry to rotate to a distinct, longer-lived leaf.
        server.enrol_validity = Some(Validity::new(at(enrolled), at(wall + 300)).unwrap());
        server.server_time = Some(at(wall));
        server.policy = Some((7, hash, bundle));
    }
    let (mode, cache) = start_then_disconnect(&config, &machine, Default::default()).await;
    mode.tick(&cache);
    let report = mode.report().unwrap();
    assert_eq!(
        (report.mode, report.until),
        (Mode::Learning, Some(at(deadline)))
    );
    assert_eq!(env.server.state.lock().unwrap().renewals, 1);
    drop((mode, cache));

    // Cold boot with comms disabled: the cache loader restores the origin
    // but cannot grant learning before an authenticated check-in anchors time.
    let offline_mode = ModeController::new(Arc::new(DeviceClock::default()), Arc::new(LogModeSink));
    let offline_cache =
        PolicyCache::unenrolled(Default::default(), Arc::new(BoundedSink::default()));
    let setup = crate::admin::stored_policy_with_protector(
        &dir,
        now(),
        &Default::default(),
        offline_cache.events().clone(),
        &|| Ok(Box::new(machine.clone())),
        Some(&offline_mode),
    )
    .unwrap()
    .unwrap();
    offline_cache.attach(setup, now());
    offline_mode.tick(&offline_cache);
    let report = offline_mode.report().unwrap();
    assert_eq!((report.mode, report.until), (Mode::Enforce, None));
    assert!(report.time_box_held);

    config.enrol = None;
    let clock = Arc::new(DeviceClock::default());
    env.server.state.lock().unwrap().server_time = Some(at(deadline - 2));
    let (mode, cache) = start_then_disconnect(&config, &machine, clock.clone()).await;

    tokio::time::pause();
    clock.0.set(tokio::time::Instant::now()).unwrap();
    let (ctx, stop) = test_context("mode");
    let task = tokio::spawn(Arc::new(ModeSubsystem::new(mode.clone(), cache)).run(ctx));
    tokio::task::yield_now().await;
    let report = mode.report().unwrap();
    assert_eq!(
        (report.mode, report.until),
        (Mode::Learning, Some(at(deadline)))
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(mode.report().unwrap().mode, Mode::Learning);
    // Tokio rounds timer wakes up to the next millisecond.
    tokio::time::advance(Duration::from_millis(1001)).await;
    tokio::task::yield_now().await;
    assert_eq!(mode.report().unwrap().mode, Mode::Enforce);
    stop();
    task.await.unwrap().unwrap();
    tokio::time::resume();

    env.server.state.lock().unwrap().server_time = Some(at(deadline + 1));
    let (mode, cache) = start_then_disconnect(&config, &machine, Default::default()).await;
    mode.tick(&cache);
    let report = mode.report().unwrap();
    assert_eq!((report.mode, report.until), (Mode::Enforce, None));
    // Emulate the sealed v1 layout written before the origin was recorded.
    // The renewed leaf is recent enough that using it would reopen learning.
    let path = dir.join(identity::IDENTITY_FILE);
    let purpose = identity::IDENTITY_PURPOSE;
    let sealed = std::fs::read(&path).unwrap();
    let bytes = machine.unprotect(&sealed, purpose).unwrap();
    let mut legacy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        legacy
            .as_object_mut()
            .unwrap()
            .remove("enrolled_at_secs")
            .is_some()
    );
    std::fs::write(
        path,
        machine
            .protect(&serde_json::to_vec(&legacy).unwrap(), purpose)
            .unwrap(),
    )
    .unwrap();
    let (mode, cache) = start_then_disconnect(&config, &machine, Default::default()).await;
    mode.tick(&cache);
    let report = mode.report().unwrap();
    assert_eq!((report.mode, report.until), (Mode::Enforce, None));
    assert_eq!(env.server.state.lock().unwrap().enrolments, 1);
    std::fs::remove_dir_all(dir).unwrap();
}
