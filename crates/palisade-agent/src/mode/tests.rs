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

fn enrolled_controller() -> (Arc<Mutex<MockClockState>>, Arc<Sink>, ModeController) {
    let (state, sink, controller) = controller();
    *controller.enrolled_at.lock().unwrap() = Some(T0);
    (state, sink, controller)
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
fn equally_numbered_replacement_is_a_policy_change_at_the_deadline() {
    let (_, sink, c) = controller();
    let p = policy(Some((Mode::Learning, T0, T0 + 7200)));
    let original = Sha256Hex::from_bytes([1; 32]);
    let replacement = Sha256Hex::from_bytes([2; 32]);
    c.apply_at(&p, 7, Some(original), Some(T0));
    c.apply_at(&p, 7, Some(replacement), Some(T0 + 7200));
    let events = sink.take();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].cause, ModeCause::PolicyChanged);
    assert_eq!(events[1].policy_hash, Some(replacement));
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
        ModeCause::InitialLearningEnded,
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
            "time_box_held",
            "initial_learning_ended",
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
        policy_hash: None,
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

#[test]
fn initial_learning_waits_for_baseline_and_transitions_once_scan_completes() {
    let (state, sink, c) = enrolled_controller();
    let mut p = policy(None);
    p.mode_options.initial_learning_hours = 2;
    p.mode_options.wait_for_baseline = true;

    c.set_baseline_complete(false);
    c.anchor(server_time(T0));

    // Device starts in Learning for 2 hours.
    assert_eq!(c.apply(&p, 1, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Learning);
    assert!(!c.waiting_for_baseline());
    assert_eq!(c.report().unwrap().until, Some(server_time(T0 + 7_200)));
    assert_eq!(sink.take()[0].new, Mode::Learning);

    // 2 hours pass, baseline scan still running -> waits in Learning and health
    // reports WaitingForBaseline.
    advance(&state, 7_200);
    let h = c.apply(&p, 1, now(&state));
    assert!(
        matches!(&h, Health::Degraded(m) if m.starts_with("WaitingForBaseline")),
        "{h:?}"
    );
    assert_eq!(c.device_state().mode, Mode::Learning);
    assert!(c.waiting_for_baseline());
    assert!(sink.take().is_empty());

    // Initial baseline scan completes -> next tick transitions to Enforce.
    c.set_baseline_complete(true);
    assert_eq!(c.apply(&p, 1, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Enforce);
    assert!(!c.waiting_for_baseline());
    let events = sink.take();
    assert_eq!(events.len(), 1);
    assert_eq!(
        (events[0].old, events[0].new, events[0].cause),
        (
            Mode::Learning,
            Mode::Enforce,
            ModeCause::InitialLearningEnded
        )
    );
    assert!(events[0].learning_ended);
}

#[test]
fn initial_learning_without_wait_for_baseline_transitions_at_deadline() {
    let (state, sink, c) = enrolled_controller();
    let mut p = policy(None);
    p.mode_options.initial_learning_hours = 1;
    p.mode_options.wait_for_baseline = false;

    c.set_baseline_complete(false);
    c.anchor(server_time(T0));
    assert_eq!(c.apply(&p, 1, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Learning);
    sink.take();

    advance(&state, 3_600);
    assert_eq!(c.apply(&p, 1, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Enforce);
    assert!(!c.waiting_for_baseline());
    assert_eq!(sink.take()[0].cause, ModeCause::InitialLearningEnded);
}

#[test]
fn implicit_baseline_on_enforce_materialises_visible_expiring_allows() {
    use crate::inventory::entry::{Discovery, EntryKey, IdentitySummary, InvEntry};
    use crate::inventory::files::InventoryFiles;
    use crate::inventory::store::{InventoryStore as _, MemoryStore};
    use palisade_policy::mode::implicit_baseline::LocalAllowOrigin;
    use palisade_policy::model::ImplicitBaselineOnEnforce;

    let sha = |b: u8| format!("{b:02x}").repeat(32);

    // Prepare an inventory store with:
    // 1. unchanged file from initial scan -> eligible for ExistingAtInstall
    // 2. modified file from initial scan -> NOT eligible
    // 3. file created after install -> NOT eligible
    let inv_store = Arc::new(Mutex::new(MemoryStore::default()));
    {
        let mut s = inv_store.lock().unwrap();
        let make = |n: u8, path: &str, disc: Discovery, modified: bool| {
            let mut e = InvEntry::new(
                EntryKey {
                    volume_serial: 1,
                    file_id: [n; 16],
                },
                path.to_owned(),
                UtcTime(T0 * 1_000_000),
                disc,
            );
            e.stale = false;
            if modified {
                e.last_modified = Some(UtcTime((T0 + 60) * 1_000_000));
            }
            e.identity = Some(IdentitySummary {
                executable_content: Some(true),
                sha256: Some(sha(n)),
                size: Some(1024),
                ..IdentitySummary::default()
            });
            e
        };
        s.put(make(
            1,
            r"C:\Program Files\Legacy\unchanged.exe",
            Discovery::InitialScan,
            false,
        ))
        .unwrap();
        s.put(make(
            2,
            r"C:\Program Files\Legacy\modified.exe",
            Discovery::InitialScan,
            true,
        ))
        .unwrap();
        s.put(make(
            3,
            r"C:\Program Files\Legacy\post_install.exe",
            Discovery::Change,
            false,
        ))
        .unwrap();
    }
    let inv_files = InventoryFiles::new(inv_store);

    // 1) ExistingAtInstall
    let (state, _, c) = enrolled_controller();
    let files_src = inv_files.clone();
    c.set_existing_at_install_source(Arc::new(move || files_src.existing_at_install_candidates()));
    c.set_local_allow_ttl_secs(Some(30 * 86_400));
    c.set_baseline_complete(true);
    c.anchor(server_time(T0));

    let mut p = policy(None);
    p.mode_options.initial_learning_hours = 1;
    p.mode_options.implicit_baseline_on_enforce = ImplicitBaselineOnEnforce::ExistingAtInstall;

    assert_eq!(c.apply(&p, 5, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Learning);
    assert!(c.local_allows().is_empty());

    // Transition to Enforce materialises only unchanged initial-scan file.
    advance(&state, 3_600);
    assert_eq!(c.apply(&p, 5, now(&state)), Health::Healthy);
    assert_eq!(c.device_state().mode, Mode::Enforce);
    assert_eq!(c.local_allows().len(), 1);
    assert!(c.is_locally_allowed(&sha(1)).is_some());
    assert!(c.is_locally_allowed(&sha(2)).is_none());
    assert!(c.is_locally_allowed(&sha(3)).is_none());

    let reg = c.exception_register();
    assert_eq!(reg.len(), 1);
    assert!(reg[0].visible);
    assert!(reg[0].active);
    assert!(!reg[0].expired);
    assert_eq!(reg[0].origin, LocalAllowOrigin::ExistingAtInstall);
    assert_eq!(reg[0].expires_at, T0 + 3_600 + 30 * 86_400);
    assert!(reg[0].review_by > reg[0].created_at && reg[0].review_by <= reg[0].expires_at);

    // After expiry, no longer active.
    advance(&state, 30 * 86_400);
    assert!(c.is_locally_allowed(&sha(1)).is_none());
    let expired_reg = c.exception_register();
    assert!(expired_reg[0].expired);
    assert!(!expired_reg[0].active);

    // 2) SeenDuringLearning
    let (state2, _, c2) = enrolled_controller();
    c2.set_learned_source(Arc::new(move || {
        vec![BaselineCandidate {
            sha256: sha(9),
            path: r"C:\Program Files\App\learned.exe".to_owned(),
            existing_at_install: false,
            unchanged: true,
        }]
    }));
    c2.set_baseline_complete(true);
    c2.anchor(server_time(T0));
    let mut p2 = policy(None);
    p2.mode_options.initial_learning_hours = 1;
    p2.mode_options.implicit_baseline_on_enforce = ImplicitBaselineOnEnforce::SeenDuringLearning;
    c2.apply(&p2, 6, now(&state2));
    advance(&state2, 3_600);
    c2.apply(&p2, 6, now(&state2));
    let reg2 = c2.exception_register();
    assert_eq!(reg2.len(), 1);
    assert_eq!(reg2[0].sha256, sha(9));
    assert_eq!(reg2[0].origin, LocalAllowOrigin::SeenDuringLearning);
    assert!(reg2[0].visible);

    // 3) None creates no allows.
    let (state3, _, c3) = enrolled_controller();
    c3.set_existing_at_install_source(Arc::new(move || inv_files.existing_at_install_candidates()));
    c3.set_baseline_complete(true);
    c3.anchor(server_time(T0));
    let mut p3 = policy(None);
    p3.mode_options.initial_learning_hours = 1;
    p3.mode_options.implicit_baseline_on_enforce = ImplicitBaselineOnEnforce::None;
    c3.apply(&p3, 7, now(&state3));
    advance(&state3, 3_600);
    c3.apply(&p3, 7, now(&state3));
    assert!(c3.local_allows().is_empty());
    assert!(c3.exception_register().is_empty());
}
