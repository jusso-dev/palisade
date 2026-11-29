//! Tests of the mode controller (#69).

use std::sync::Mutex;

use palisade_core::platform::{MonotonicTime, UtcTime};
use palisade_policy::model::{ModeTimeBox, PolicyDocument, Timestamp as PolicyTime};

use super::*;

const SEC: u64 = 1_000_000;
/// 2026-11-29T00:00:00Z.
const T0: i64 = 1_795_996_800;

/// A clock the controller and the test share.
#[derive(Debug)]
struct Shared(Arc<Mutex<MockClockState>>);

#[derive(Debug, Clone, Copy)]
struct MockClockState {
    utc: i64,
    monotonic: u64,
}

impl Clock for Shared {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.0.lock().unwrap().utc)
    }
    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.0.lock().unwrap().monotonic)
    }
}

fn clock() -> (Arc<Mutex<MockClockState>>, Arc<dyn Clock + Send + Sync>) {
    let state = Arc::new(Mutex::new(MockClockState {
        utc: T0 * 1_000_000,
        monotonic: 1_000 * SEC,
    }));
    (Arc::clone(&state), Arc::new(Shared(state)))
}

fn advance(state: &Mutex<MockClockState>, secs: u64) {
    let mut s = state.lock().unwrap();
    s.monotonic += secs * SEC;
    s.utc += i64::try_from(secs * SEC).unwrap();
}

/// Collects events.
#[derive(Debug, Default)]
struct Sink(Mutex<Vec<ModeEvent>>);

impl ModeEventSink for Sink {
    fn emit(&self, event: ModeEvent) -> bool {
        self.0.lock().unwrap().push(event);
        true
    }
}

impl Sink {
    fn take(&self) -> Vec<ModeEvent> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

fn policy(time_box: Option<(Mode, i64, i64)>) -> Policy {
    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "Modes",
            "revision": 1,
            "mode": "enforce",
            "mode_options": {"mode_by_type": {"script.powershell": "audit"}},
        },
    });
    let mut doc = PolicyDocument::from_json(&json.to_string()).unwrap();
    doc.policy.mode_options.time_box = time_box.map(|(mode, from, until)| ModeTimeBox {
        mode,
        from: PolicyTime(from),
        until: PolicyTime(until),
        reason: "pilot".to_owned(),
        ticket: Some("CHG-7".to_owned()),
    });
    // It must be a valid policy.
    doc.clone().validate().unwrap();
    doc.policy
}

fn server_time(secs: i64) -> Timestamp {
    Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
}

fn controller() -> (Arc<Mutex<MockClockState>>, Arc<Sink>, ModeController) {
    let (state, clock) = clock();
    let sink = Arc::new(Sink::default());
    let c = ModeController::new(clock, Arc::clone(&sink) as Arc<dyn ModeEventSink>);
    (state, sink, c)
}

fn now(state: &Mutex<MockClockState>) -> MonotonicTime {
    MonotonicTime(state.lock().unwrap().monotonic)
}

#[test]
fn before_the_first_tick_the_device_state_is_enforce() {
    let (_, _, c) = controller();
    assert_eq!(c.device_state().mode, Mode::Enforce);
    assert!(c.report().is_none());
}

/// The acceptance scenario: a 2-hour learning window reverts on time while
/// the device is offline, and the events show both transitions.
#[test]
fn a_two_hour_learning_window_reverts_offline_at_the_right_time() {
    let (state, sink, c) = controller();
    let p = policy(Some((Mode::Learning, T0, T0 + 7_200)));
    // One authenticated check-in, then the device goes offline.
    c.anchor(server_time(T0));
    assert_eq!(c.apply(&p, 3, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Learning);
    let events = sink.take();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].cause, ModeCause::Started);
    assert_eq!(events[0].new, Mode::Learning);
    assert_eq!(events[0].reason.as_deref(), Some("pilot"));
    assert_eq!(events[0].ticket.as_deref(), Some("CHG-7"));
    assert_eq!(events[0].until, Some(T0 + 7_200));
    let report = c.report().unwrap();
    assert_eq!(report.mode, Mode::Learning);
    assert_eq!(report.status, ProtectionStatus::Learning);
    assert_eq!(report.until, Some(server_time(T0 + 7_200)));
    assert!(!report.time_box_held);

    // Offline, with the wall clock set back an hour: only the monotonic
    // clock counts, so the box still ends on time.
    advance(&state, 7_199);
    state.lock().unwrap().utc -= 3_600 * 1_000_000;
    c.apply(&p, 3, now(&state));
    assert_eq!(c.device_state().mode, Mode::Learning);
    assert!(sink.take().is_empty());
    advance(&state, 1);
    c.apply(&p, 3, now(&state));
    assert_eq!(c.device_state().mode, Mode::Enforce);
    let events = sink.take();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(
        (e.old, e.new, e.cause),
        (Mode::Learning, Mode::Enforce, ModeCause::TimeBoxEnded)
    );
    assert!(e.learning_ended);
    assert_eq!(e.at, Some(T0 + 7_200));
    assert_eq!(e.until, None);
    let report = c.report().unwrap();
    assert_eq!(report.mode, Mode::Enforce);
    // PowerShell scripts are in audit, so enforce is only partial.
    assert_eq!(report.status, ProtectionStatus::ProtectedPartial);
    assert_eq!(report.until, None);
    // Ending is final: nothing changes on later ticks.
    advance(&state, 3_600);
    c.apply(&p, 3, now(&state));
    assert!(sink.take().is_empty());
}

#[test]
fn a_box_without_trusted_time_never_relaxes_the_device() {
    let (state, sink, c) = controller();
    let p = policy(Some((Mode::Audit, T0, T0 + 7_200)));
    // Offline-started: no check-in yet. The wall clock says the box is
    // running, but the wall clock does not count.
    let h = c.apply(&p, 1, now(&state));
    assert!(
        matches!(&h, Health::Degraded(m) if m.starts_with("ModeTimeBoxHeld")),
        "{h:?}"
    );
    assert_eq!(c.device_state().mode, Mode::Enforce);
    assert!(c.report().unwrap().time_box_held);
    assert_eq!(sink.take()[0].cause, ModeCause::Started);

    // A check-in anchors trusted time: the box starts.
    assert_eq!(c.trusted_now(), None);
    c.anchor(server_time(T0 + 60));
    assert_eq!(c.trusted_now(), Some(T0 + 60));
    assert_eq!(c.apply(&p, 1, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Audit);
    let e = sink.take();
    assert_eq!(
        (e[0].old, e[0].new, e[0].cause),
        (Mode::Enforce, Mode::Audit, ModeCause::TimeBoxStarted)
    );
    assert!(!e[0].learning_ended);

    // A resume from an uncounted sleep loses trusted time: back to enforce.
    c.invalidate();
    c.apply(&p, 1, now(&state));
    assert_eq!(c.device_state().mode, Mode::Enforce);
    let e = sink.take();
    assert_eq!(
        (e[0].old, e[0].new, e[0].cause),
        (Mode::Audit, Mode::Enforce, ModeCause::TimeBoxHeld)
    );
}

#[test]
fn a_monotonic_clock_that_went_backwards_is_not_trusted() {
    let t = TrustedTime::new();
    assert_eq!(t.now_secs(MonotonicTime(5 * SEC)), None);
    t.anchor(server_time(T0), MonotonicTime(10 * SEC));
    assert_eq!(t.now_secs(MonotonicTime(10 * SEC)), Some(T0));
    assert_eq!(t.now_secs(MonotonicTime(70 * SEC)), Some(T0 + 60));
    // Backwards: the anchor is forgotten, also for later readings.
    assert_eq!(t.now_secs(MonotonicTime(9 * SEC)), None);
    assert_eq!(t.now_secs(MonotonicTime(70 * SEC)), None);
    t.anchor(server_time(T0), MonotonicTime(10 * SEC));
    assert_eq!(
        t.now_secs(MonotonicTime(u64::MAX)).map(|s| s > T0),
        Some(true)
    );
    t.invalidate();
    assert_eq!(t.now_secs(MonotonicTime(70 * SEC)), None);
}

#[test]
fn a_pending_box_starts_on_time_and_a_new_policy_is_reported_as_such() {
    let (state, sink, c) = controller();
    c.anchor(server_time(T0));
    let p = policy(Some((Mode::Learning, T0 + 600, T0 + 1_800)));
    c.apply(&p, 1, now(&state));
    assert_eq!(c.device_state().mode, Mode::Enforce);
    // A held box is only reported without trusted time.
    assert!(!c.report().unwrap().time_box_held);
    sink.take();
    advance(&state, 600);
    c.apply(&p, 1, now(&state));
    assert_eq!(sink.take()[0].cause, ModeCause::TimeBoxStarted);
    // A new policy without the box: a policy change, not an expiry.
    let q = policy(None);
    c.apply(&q, 2, now(&state));
    let e = sink.take();
    assert_eq!(
        (e[0].old, e[0].new, e[0].cause),
        (Mode::Learning, Mode::Enforce, ModeCause::PolicyChanged)
    );
    assert!(e[0].learning_ended);
    assert_eq!(e[0].reason, None);
    assert_eq!(e[0].policy_version, 2);
    // The same mode under a new version is not an event.
    c.apply(&q, 3, now(&state));
    assert!(sink.take().is_empty());
}

#[test]
fn every_cause_has_a_name_and_the_log_sink_accepts_events() {
    let names: Vec<&str> = [
        ModeCause::Started,
        ModeCause::PolicyChanged,
        ModeCause::TimeBoxStarted,
        ModeCause::TimeBoxEnded,
        ModeCause::TimeBoxHeld,
    ]
    .iter()
    .map(|c| c.as_str())
    .collect();
    assert_eq!(
        names,
        [
            "started",
            "policy_changed",
            "time_box_started",
            "time_box_ended",
            "time_box_held"
        ]
    );
    assert!(LogModeSink.emit(ModeEvent {
        old: Mode::Audit,
        new: Mode::Enforce,
        cause: ModeCause::TimeBoxEnded,
        reason: None,
        ticket: None,
        until: None,
        learning_ended: false,
        policy_version: 0,
        at: None,
    }));
}

#[tokio::test(start_paused = true)]
async fn the_subsystem_applies_the_cached_policy_and_stops() {
    let cache = Arc::new(PolicyCache::unenrolled(
        palisade_policy::engine::EngineConfig::default(),
        Arc::new(crate::policy_cache::BoundedSink::default()),
    ));
    let sink = Arc::new(Sink::default());
    let clock: Arc<dyn Clock + Send + Sync> =
        Arc::new(Shared(Arc::new(Mutex::new(MockClockState {
            utc: T0 * 1_000_000,
            monotonic: 0,
        }))));
    let controller = Arc::new(ModeController::new(
        clock,
        Arc::clone(&sink) as Arc<dyn ModeEventSink>,
    ));
    let sub = Arc::new(ModeSubsystem::new(Arc::clone(&controller), cache));
    assert_eq!(sub.name(), ModeSubsystem::NAME);
    assert_eq!(sub.criticality(), Criticality::NonCritical);
    assert_eq!(sub.dependencies(), ["policy_cache"]);
    assert!(matches!(sub.health(), Health::Degraded(_)));
    assert!(Arc::ptr_eq(sub.controller(), &controller));
    let (ctx, stop) = crate::subsystem::test_context("mode");
    let run = tokio::spawn(Arc::clone(&sub).run(ctx));
    tokio::time::sleep(TICK_INTERVAL * 2).await;
    // The emergency policy enforces.
    assert_eq!(sub.health(), Health::Healthy);
    assert_eq!(controller.device_state().mode, Mode::Enforce);
    assert_eq!(sink.take()[0].cause, ModeCause::Started);
    assert!(format!("{sub:?}").contains("ModeSubsystem"));
    stop();
    run.await.unwrap().unwrap();
}

/// Unrelated host events never postpone the periodic tick, and lost events
/// forget trusted time, since a resume may have been among them.
#[tokio::test(start_paused = true)]
async fn the_timer_survives_unrelated_events_and_lag_forgets_trusted_time() {
    use crate::control::{HostEvent, SessionChange};

    let cache = Arc::new(PolicyCache::unenrolled(
        palisade_policy::engine::EngineConfig::default(),
        Arc::new(crate::policy_cache::BoundedSink::default()),
    ));
    let (state, clock) = clock();
    let controller = Arc::new(ModeController::new(
        clock,
        Arc::new(LogModeSink) as Arc<dyn ModeEventSink>,
    ));
    let sub = Arc::new(ModeSubsystem::new(Arc::clone(&controller), cache));
    let (ready, _) = tokio::sync::watch::channel(false);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(None);
    let (events, _) = tokio::sync::broadcast::channel(2);
    let ctx = SubsystemContext::new("mode", ready, stop_rx, events.clone());
    let run = tokio::spawn(Arc::clone(&sub).run(ctx));
    tokio::task::yield_now().await;
    controller.anchor(server_time(T0));
    // A session event every 5 s for longer than the tick interval: the
    // health is recomputed by the periodic tick regardless.
    *sub.health.lock().unwrap() = Health::Unhealthy("stale".into());
    for _ in 0..12 {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = events.send(HostEvent::Session {
            change: SessionChange::ConsoleConnect,
            session_id: 1,
        });
    }
    assert_eq!(sub.health(), Health::Healthy, "the tick still ran");
    assert!(controller.trusted_now().is_some());
    // Overflow the channel: the receiver lags and trusted time is gone.
    advance(&state, 1);
    for _ in 0..5 {
        let _ = events.send(HostEvent::TimeChange);
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(controller.trusted_now(), None);
    stop_tx.send_replace(Some(tokio::time::Instant::now()));
    run.await.unwrap().unwrap();
}
