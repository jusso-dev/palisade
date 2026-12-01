//! Native Windows ETW acceptance test for #59.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::telemetry::output::TelemetryEvent;
use std::collections::BTreeSet;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::mpsc;

struct ChildrenOfTest {
    parent: u32,
    starts: mpsc::Sender<(u32, Vec<ProcessKey>, Option<String>)>,
}

impl TelemetrySink for ChildrenOfTest {
    fn offer(&self, event: TelemetryEvent) -> bool {
        if let TelemetryEvent::ProcessStart { process, ancestry } = event
            && process.parent_pid == self.parent
        {
            return self
                .starts
                .send((
                    process.key.pid,
                    ancestry,
                    process.command_line.text().map(str::to_owned),
                ))
                .is_ok();
        }
        true
    }
}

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
    let (starts, observed) = mpsc::channel();
    let enricher = OsEnricher {
        processes: WindowsProcesses,
        identity: WindowsIdentity::new(),
    };
    let sink: Arc<dyn TelemetrySink> = Arc::new(ChildrenOfTest {
        parent: parent.key.pid,
        starts,
    });
    let mut monitor = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings::default(),
        volume_map(),
        sink,
        Arc::clone(&counters),
    );
    monitor.snapshot(startup_snapshot(&enricher));
    let decode = std::thread::spawn(move || worker(rx, monitor, enricher));
    // Keep each batch alive while the monitor queries its command lines.
    // Every child exits on stdin EOF, including on a failed assertion.
    let marker = "PalisadeEtwStorm";
    for _ in 0..20 {
        let mut children = Vec::new();
        let mut expected = BTreeSet::new();
        for _ in 0..50 {
            let child = Command::new("cmd.exe")
                .args(["/d", "/q", "/k", "rem", marker])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            expected.insert(child.id());
            children.push(child);
        }
        while !expected.is_empty() {
            let (pid, ancestry, cmd) = observed.recv_timeout(Duration::from_secs(30)).unwrap();
            assert!(expected.remove(&pid), "unexpected or repeated child {pid}");
            assert_eq!(ancestry.first(), Some(&parent.key), "child {pid}");
            assert_eq!(ancestry.get(1), Some(&grandparent), "child {pid}");
            assert!(
                cmd.as_deref().is_some_and(|c| c.contains(marker)),
                "child {pid} command line"
            );
        }
        for mut child in children {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"exit 0\r\n")
                .unwrap();
            assert!(child.wait().unwrap().success());
        }
    }
    let stats = session.stats().unwrap();
    session.stopper().stop();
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
    eprintln!(
        "1,000 real process starts with parent, grandparent and command line; zero lost records"
    );
}
