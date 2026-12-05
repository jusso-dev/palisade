//! Native Windows ETW acceptance test for #59.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::telemetry::audit_storm::{BATCH_SIZE, audit_sink, cmd_args, verify_batch};
use crate::telemetry::kernel::{KERNEL_PROCESS, KEYWORD_IMAGE, KEYWORD_PROCESS};
use crate::telemetry::tree::key_text;
use palisade_proto::events::EventType;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

const BATCH_COUNT: usize = 20;

#[test]
#[ignore = "starts an administrator ETW session and 1,000 local child processes"]
fn native_spawn_storm() {
    let parent = WindowsProcesses.by_pid(std::process::id()).unwrap();
    let grandparent = WindowsProcesses
        .by_pid(parent.parent_pid.unwrap())
        .unwrap()
        .key;
    let name = format!("Palisade-Test-Trace-{}", parent.key.pid);
    let session = etw::Session::start(&name, BUFFERS).unwrap();
    session
        .enable(KERNEL_PROCESS, KEYWORD_PROCESS | KEYWORD_IMAGE)
        .unwrap();
    let counters = Arc::new(Counters::default());
    let (tx, rx) = sync_channel(QUEUE_CAPACITY);
    let cc = Arc::clone(&counters);
    let capture = std::thread::spawn(move || consumer(&name, tx, &cc));
    let volumes = volume_map();
    let (sink, outlet) = audit_sink(parent.key.pid, volumes.clone());
    let enricher = OsEnricher::new(Arc::new(WindowsIdentity::new()));
    let mut monitor = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings::default(),
        volumes,
        sink,
        Arc::clone(&counters),
    );
    monitor.snapshot(startup_snapshot(&enricher));
    let (ctx, _stop) = SubsystemContext::for_test();
    let decode = std::thread::spawn(move || monitor.run_queue(&rx, &enricher, &ctx, TICK));
    // `set /p` waits for stdin, so the worker can safely query the live child's
    // command line. On assertion failure the pipes close and the children exit.
    let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
    let mut start_count = 0;
    let mut decision_count = 0;
    for batch in 0..BATCH_COUNT {
        let mut children = Vec::new();
        let mut expected = BTreeMap::new();
        for offset in 0..BATCH_SIZE {
            let marker = format!("PalisadeEtwStorm={:04}", batch * BATCH_SIZE + offset);
            let child = Command::new(&cmd)
                .args(cmd_args(&marker))
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let handle = crate::ffi::Process::open(child.id()).unwrap();
            let key = ProcessKey {
                pid: child.id(),
                created: crate::platform::nt::filetime_to_utc(handle.creation_time().unwrap()),
            };
            assert!(
                expected
                    .insert(child.id(), (key_text(key), marker))
                    .is_none()
            );
            children.push(child);
        }
        let (starts, decisions) = verify_batch(&outlet, &expected, parent.key, grandparent);
        start_count += starts;
        decision_count += decisions;
        for mut child in children {
            child.stdin.take().unwrap().write_all(b"done\r\n").unwrap();
            assert!(child.wait().unwrap().success());
        }
    }
    let stats = session.stop_with_stats().unwrap();
    capture.join().unwrap().unwrap();
    decode.join().unwrap();
    assert_eq!(
        (
            stats.events_lost,
            stats.realtime_buffers_lost,
            stats.log_buffers_lost
        ),
        (0, 0, 0)
    );
    assert_eq!(Counters::get(&counters.queue_dropped), 0);
    assert_eq!(Counters::get(&counters.dropped), 0);
    assert!(outlet.take_refused().is_empty());
    while let Some(event) = outlet.recv(Duration::ZERO) {
        assert!(
            matches!(
                event.event_type,
                EventType::AgentTamper | EventType::ProcessExited
            ),
            "unexpected event after last batch: {:?}",
            event.event_type
        );
    }
    assert_eq!((start_count, decision_count), (1000, 1000));
    eprintln!(
        "{start_count} native process.created and {decision_count} audit decisions. \
         verified child, parent, grandparent and command line. \
         ETW events lost={}, realtime buffers lost={}, log buffers lost={}, queue drops={}, sink drops={}",
        stats.events_lost,
        stats.realtime_buffers_lost,
        stats.log_buffers_lost,
        Counters::get(&counters.queue_dropped),
        Counters::get(&counters.dropped)
    );
}
