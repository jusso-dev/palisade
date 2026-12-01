//! Manual foreground-launch workload for #65. The files, hashing, process launches,
//! scheduler, scan engine, SQLite inventory and checkpoints are real. Session input
//! and the volume listing are supplied as fixtures so this also runs off Windows.

use super::*;
use crate::inventory::store::sqlite::{SqliteStore, tests::TestDb};
use crate::perf::governor::{Governor, Sample};
use crate::perf::throttle::{BudgetThrottle, Meter, Metered, SharedDecision};
use crate::platform::SystemClock;
use palisade_core::platform::Clock as _;
use std::process::{Command, Stdio};
use std::sync::{Arc, atomic::AtomicBool, mpsc};
use std::time::Instant;

struct DiskHashes {
    dir: std::path::PathBuf,
    started: Option<mpsc::Sender<()>>,
}

impl Identifier for DiskHashes {
    fn identify(&mut self, key: EntryKey) -> Identified {
        let n = u32::from_le_bytes(key.file_id[..4].try_into().unwrap());
        let bytes = std::fs::read(self.dir.join(format!("fixture-{n}.exe"))).unwrap();
        let hash = palisade_proto::comms::repo::content_sha256(&bytes);
        if let Some(tx) = self.started.take() {
            tx.send(()).unwrap();
        }
        Identified::Known {
            summary: Box::new(IdentitySummary {
                size: Some(bytes.len() as u64),
                sha256: Some(hash.to_string()),
                executable_content: Some(true),
                ..Default::default()
            }),
            user_writable: None,
        }
    }
}

/// Same executable and arguments for every fresh foreground process.
fn launch_times() -> Vec<u128> {
    let exe = std::env::current_exe().unwrap();
    (0..50)
        .map(|_| {
            let start = Instant::now();
            let status = Command::new(&exe)
                .args(["--exact", "foreground-launch-fixture"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
            start.elapsed().as_micros()
        })
        .collect()
}

#[test]
#[ignore = "manual file I/O, process-launch and inventory workload for #65"]
fn foreground_launches_during_an_initial_scan() {
    const FILES: u32 = 64;
    let temp = TestDb::new("foreground-latency");
    let db = temp.path();
    let dir = db.parent().unwrap();
    let mut volume = FakeVolume::with_journal();
    volume.batch = 2;
    let mut body = vec![0x41; 1 << 20];
    body[..2].copy_from_slice(b"MZ");
    let mut hashes = BTreeSet::new();
    for n in 1..=FILES {
        body[2..6].copy_from_slice(&n.to_le_bytes());
        hashes.insert(palisade_proto::comms::repo::content_sha256(&body).to_string());
        std::fs::write(dir.join(format!("fixture-{n}.exe")), &body).unwrap();
        volume = volume.file(n, &format!(r"C:\Tools\fixture-{n}.exe"));
    }
    let mut store = SqliteStore::open(&db).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let budgets = crate::perf::Budgets::for_class(crate::profile::DeviceClass::Workstation);
    let rate = budgets.io_bytes_per_sec();
    let decision = Arc::new(SharedDecision::new(budgets.cpu_burst_bp));
    let mut governor = Governor::new(budgets, 1);
    let meter = Arc::new(Meter::default());
    let (tx, rx) = mpsc::channel();
    let mut identifier = Metered::new(
        Box::new(DiskHashes {
            dir: dir.into(),
            started: Some(tx),
        }),
        meter.clone(),
    );
    let mut engine = Engine::new(&InventoryScope::default());
    let mut scan = || {
        let mut throttle = BudgetThrottle::new(
            stop.clone(),
            decision.clone(),
            meter.clone(),
            &SystemClock,
            rate,
        );
        engine
            .scan(
                &mut volume,
                &mut store,
                &mut identifier,
                &mut throttle,
                &|| (SystemClock.now_utc(), SystemClock.monotonic()),
                Discovery::InitialScan,
            )
            .unwrap()
    };

    let mut baseline = launch_times();
    let (first, mut active) = std::thread::scope(|s| {
        let worker = s.spawn(&mut scan);
        rx.recv_timeout(Duration::from_secs(30)).unwrap();
        let (pause, _) = governor.observe(
            &Sample {
                interactive_idle: Some(Duration::ZERO),
                ..Default::default()
            },
            SystemClock.monotonic(),
        );
        decision.set(pause);
        let times = launch_times();
        (worker.join().unwrap(), times)
    });
    assert!(!first.complete && first.added > 0 && first.added < u64::from(FILES));
    decision.set(
        governor
            .observe(&Sample::default(), SystemClock.monotonic())
            .0,
    );
    let rest = scan();
    assert!(rest.complete);
    assert_eq!(first.added + rest.added, u64::from(FILES));
    let observed = store
        .entries_after(None, FILES as usize)
        .unwrap()
        .into_iter()
        .map(|e| e.current_identity().unwrap().sha256.clone().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(observed, hashes);
    baseline.extend(launch_times());
    baseline.sort_unstable();
    active.sort_unstable();
    let percentile = |v: &[u128], p: usize| v[(p * v.len()).div_ceil(100) - 1];
    eprintln!(
        "launch microseconds; baseline n={} p50={} p95={}; active scan n={} p50={} p95={}; files before pause={} after resume={}",
        baseline.len(),
        percentile(&baseline, 50),
        percentile(&baseline, 95),
        active.len(),
        percentile(&active, 50),
        percentile(&active, 95),
        first.added,
        rest.added
    );
}
