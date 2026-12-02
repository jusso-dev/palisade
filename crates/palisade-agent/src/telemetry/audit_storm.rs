//! Canonical audit observations used by the native and portable #59 fixtures.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::eval::{EvaluatingSink, ExecutionEvaluator, FsFileIdentifier};
use super::output::{TelemetryEvent, TelemetrySink};
use super::tree::key_text;
use crate::pipeline::intake::{Outlet, channel};
use crate::platform::SystemClock;
use crate::policy_cache::{BoundedSink, PolicyCache};
use palisade_core::path::VolumeMap;
use palisade_core::platform::{Clock, ProcessKey};
use palisade_policy::engine::EngineConfig;
use palisade_policy::facts::PathVariables;
use palisade_proto::events::{EventMode, EventType, Outcome, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const BATCH_SIZE: usize = 50;

// `/p` is also a password flag. Put the benign marker in the preceding
// assignment so each child can be verified after normal command-line redaction.
pub(super) fn cmd_args(marker: &str) -> [&str; 9] {
    [
        "/d",
        "/q",
        "/c",
        "set",
        marker,
        "&",
        "set",
        "/p",
        "PalisadeInput=",
    ]
}

// Keep unrelated host activity out of the audit intake. Raw ETW delivery,
// decoding and tree maintenance still run for the entire subscribed session.
struct ChildrenOfTest {
    parent: u32,
    audit: EvaluatingSink,
}

impl TelemetrySink for ChildrenOfTest {
    fn offer(&self, event: TelemetryEvent) -> bool {
        match &event {
            TelemetryEvent::ProcessStart { process, .. }
            | TelemetryEvent::ProcessStop { process, .. }
                if process.parent_pid == self.parent =>
            {
                self.audit.offer(event)
            }
            _ => true,
        }
    }
}

pub(super) fn audit_sink(parent: u32, volumes: VolumeMap) -> (Arc<dyn TelemetrySink>, Outlet) {
    let cache = Arc::new(PolicyCache::unenrolled(
        EngineConfig::default(),
        Arc::new(BoundedSink::default()),
    ));
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock);
    cache.load_startup(Timestamp::from_unix_micros(clock.now_utc().0).unwrap());
    let evaluator = ExecutionEvaluator::new(
        cache,
        Arc::new(FsFileIdentifier::new(Arc::clone(&clock))),
        clock,
        volumes,
        PathVariables::new(),
    );
    let (intake, outlet) = channel(BATCH_SIZE * 4, BATCH_SIZE * 4);
    let audit = EvaluatingSink::new(Arc::new(evaluator), intake);
    (Arc::new(ChildrenOfTest { parent, audit }), outlet)
}

pub(super) fn verify_batch(
    outlet: &Outlet,
    expected: &BTreeMap<u32, (String, String)>,
    parent: ProcessKey,
    grandparent: ProcessKey,
) -> (usize, usize) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut starts = BTreeSet::new();
    let mut decisions = BTreeSet::new();
    while starts.len() < expected.len() || decisions.len() < expected.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "batch timed out: {} starts and {} decisions for {} children",
            starts.len(),
            decisions.len(),
            expected.len()
        );
        let Some(event) = outlet.recv(remaining.min(Duration::from_millis(100))) else {
            continue;
        };
        let seen = match event.event_type {
            EventType::ProcessCreated => &mut starts,
            EventType::ExecDecision => {
                assert!(matches!(event.outcome, Outcome::Allowed | Outcome::Audited));
                &mut decisions
            }
            EventType::AgentTamper | EventType::ProcessExited => continue,
            other => panic!("unexpected event {other:?}"),
        };
        let process = event.process.as_ref().unwrap();
        let pid = process.pid.unwrap();
        let (key, marker) = expected.get(&pid).expect("unexpected child");
        assert!(
            seen.insert(pid),
            "duplicate {:?} for child {pid}",
            event.event_type
        );
        assert_eq!(process.process_key.as_ref().unwrap().as_str(), key);
        assert!(
            process.cmdline.as_ref().unwrap().as_str().contains(marker),
            "child {pid} command line"
        );
        let p = process.parent.as_ref().unwrap();
        let gp = process.grandparent.as_ref().unwrap();
        assert_eq!(p.pid, Some(parent.pid));
        assert_eq!(p.process_key.as_ref().unwrap().as_str(), key_text(parent));
        assert_eq!(gp.pid, Some(grandparent.pid));
        assert_eq!(
            gp.process_key.as_ref().unwrap().as_str(),
            key_text(grandparent)
        );
        assert_eq!(event.mode, Some(EventMode::Audit));
        assert!(event.policy.is_some());
    }
    (starts.len(), decisions.len())
}

// Repeat a PID in the next batch with a different birth time and marker.
// The same checks as the native fixture must validate both canonical events.
#[test]
fn audit_intake_preserves_process_incarnations_and_command_lines() {
    use super::cmdline::CmdlinePolicy;
    use super::tree::ProcInfo;
    use palisade_core::platform::UtcTime;

    let parent = ProcessKey {
        pid: 32,
        created: UtcTime(200),
    };
    let grandparent = ProcessKey {
        pid: 16,
        created: UtcTime(100),
    };
    let (sink, outlet) = audit_sink(parent.pid, VolumeMap::new());
    let cmdline = CmdlinePolicy::default();
    for round in 0..2 {
        let mut expected = BTreeMap::new();
        for pid in 100..150 {
            let key = ProcessKey {
                pid,
                created: UtcTime(300 + round),
            };
            let marker = format!("PalisadeEtwStorm={pid}_{round}");
            let mut process = ProcInfo::new(key, parent.pid, "absent-audit-fixture.exe".into());
            process.command_line =
                cmdline.apply(Some(&format!("cmd.exe {}", cmd_args(&marker).join(" "))));
            expected.insert(pid, (key_text(key), marker));
            assert!(sink.offer(TelemetryEvent::ProcessStart {
                process: Box::new(process),
                ancestry: vec![parent, grandparent],
            }));
        }
        assert_eq!(
            verify_batch(&outlet, &expected, parent, grandparent),
            (50, 50)
        );
    }
    assert!(outlet.take_refused().is_empty());
    assert!(outlet.recv(Duration::ZERO).is_none());
}
