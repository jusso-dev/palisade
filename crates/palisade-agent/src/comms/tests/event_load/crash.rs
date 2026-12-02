//! Parent owns the mTLS peer and offer witnesses across abrupt writer death.
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;

use super::*;
use crate::pipeline::storage::{MemoryStorage, Storage as _};
use crate::pipeline::subsystem::TICK;
use crate::pipeline::testing::{TrialDir, Writer};

const ROOT: &str = "PALISADE_LOAD_CRASH_DIR";
const TEST: &str = "comms::tests::event_load::crash::process_kill_under_load";
// After one second at the sustained fixture's rate, offer this many without
// pacing, then resume ten per millisecond. Only burst trials do this.
const BURST: usize = 60_000;
const GROUP: usize = 10;

async fn writer(root: &Path) {
    let config = CommsConfig {
        data_dir: root.join("device"),
        enrol: Some(loopback_enrol(
            std::env::var("PALISADE_LOAD_PORT")
                .unwrap()
                .parse()
                .unwrap(),
            "ABCDEFGHJKMN",
            std::env::var("PALISADE_LOAD_PIN").unwrap().parse().unwrap(),
        )),
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let ctx = boot(&config, &Machine(Arc::new(MemoryProtector::new().unwrap()))).await;
    let live = Arc::new(events::LiveEventUploader::new());
    live.attach(ctx.client, tokio::runtime::Handle::current());
    let pipe = Arc::new(EventPipeline::new(
        SystemClock,
        Some(root.join("spool")),
        live,
    ));
    let intake = pipe.intake();
    let (ctx, control) = SubsystemContext::for_test();
    let _worker = tokio::spawn(pipe.run(ctx));
    control.wait_ready().await;
    let cut: usize = std::env::var("PALISADE_LOAD_CUT").unwrap().parse().unwrap();
    let burst = std::env::var_os("PALISADE_LOAD_BURST").is_some();
    let (bulk, marker) = (template(false), template(true));
    println!("READY");
    let mut go = String::new();
    std::io::stdin().read_line(&mut go).unwrap();
    assert_eq!(go, "GO\n");
    let start = Instant::now();
    let mut next = start;
    for first in (0..cut).step_by(GROUP) {
        if !burst || !(RATE..RATE + BURST).contains(&first) {
            if burst && first == RATE + BURST {
                next = Instant::now();
            }
            std::thread::sleep(next.saturating_duration_since(Instant::now()));
            next += Duration::from_millis(1);
        }
        let before = start.elapsed().as_micros();
        let mut accepted = 0u16;
        for offset in 0..GROUP {
            if intake.offer(workload_event(first + offset, &bulk, &marker)) {
                accepted |= 1 << offset;
            }
        }
        println!(
            "OFFERS {first} {before} {} {accepted}",
            start.elapsed().as_micros()
        );
    }
    // No graceful drain or unwitnessed extra offers. Worker continues writing.
    std::thread::sleep(Duration::from_secs(30));
    panic!("parent did not terminate writer");
}

#[derive(Clone, Copy)]
struct Offer {
    accepted: bool,
    before_us: u128,
    after_us: u128,
}

fn kill_writer(env: &Env, root: &Path, burst: bool, cut: usize) -> (Vec<Offer>, u128) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", TEST, "--ignored", "--nocapture"])
        .env(ROOT, root)
        .env("PALISADE_LOAD_PORT", env.enrol_addr.port().to_string())
        .env("PALISADE_LOAD_PIN", env.server.pki.pin().to_string())
        .env("PALISADE_LOAD_CUT", cut.to_string())
        .env_remove("PALISADE_LOAD_BURST")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    if burst {
        cmd.env("PALISADE_LOAD_BURST", "1");
    }
    let mut child = Writer(cmd.spawn().unwrap());
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let read = || {
        rx.recv_timeout(Duration::from_secs(20))
            .expect("writer witness")
    };
    while read() != "READY" {}
    let go = Instant::now();
    child.0.stdin.take().unwrap().write_all(b"GO\n").unwrap();
    let mut offers = Vec::with_capacity(cut);
    while offers.len() < cut {
        let line = read();
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields[0], "OFFERS");
        assert_eq!(fields[1].parse::<usize>().unwrap(), offers.len());
        let before_us = fields[2].parse().unwrap();
        let after_us = fields[3].parse().unwrap();
        let mask: u16 = fields[4].parse().unwrap();
        offers.extend((0..GROUP).map(|bit| Offer {
            accepted: mask & (1 << bit) != 0,
            before_us,
            after_us,
        }));
    }
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    // Child origin is after GO. All offers finished before the kill request.
    // These two monotonic clocks need no shared epoch.
    let exit_us = go.elapsed().as_micros();
    (offers, exit_us)
}

async fn trial(stall: bool, burst: bool, cut: usize) -> bool {
    let env = start("ABCDEFGHJKMN").await;
    let dir = std::env::temp_dir().join(format!(
        "palisade-load-kill-{}-{cut}-{stall}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let dir = TrialDir(dir);
    let mut receipts = Receipts::new(cut);
    receipts.sequences = Some(Default::default());
    {
        let mut state = env.server.state.lock().unwrap();
        state.load_receipts = Some(receipts);
        state.withhold_event_ack = stall;
    }
    let (offers, exit_us) = kill_writer(&env, &dir.0, burst, cut);
    let peer = env
        .server
        .state
        .lock()
        .unwrap()
        .load_receipts
        .take()
        .unwrap();
    assert!(peer.unique > 0, "peer must receive a batch before the kill");
    if !stall {
        assert!(peer.first_bulk.is_some(), "online peer must receive bulk");
    }
    reconcile(&dir.0, &offers, exit_us, peer, stall, burst)
}

fn reconcile(
    root: &Path,
    offers: &[Offer],
    exit_us: u128,
    peer: Receipts,
    stall: bool,
    burst: bool,
) -> bool {
    let cut_us = offers.last().unwrap().after_us;
    let cut = offers.len();
    let limits = SpoolLimits::default();
    let mut files = FileStorage::open(root.join("spool")).unwrap();
    let mut state_only = MemoryStorage::default();
    state_only
        .write_state(&files.read_state().unwrap().unwrap())
        .unwrap();
    let (_, state) = SegmentSpool::open(state_only, limits).unwrap();
    let synced_seq = state.head.unwrap().0;
    let (mut spool, recovery) = SegmentSpool::open(files, limits).unwrap();
    assert_eq!(recovery.state, StateStatus::Intact);
    assert!(
        recovery
            .damaged
            .iter()
            .all(|d| d.tail == crate::pipeline::segment::Tail::Torn),
        "{recovery:?}"
    );
    let mut sequences = peer.sequences.unwrap();
    let mut synced = peer.seen.clone();
    let mut seen = peer.seen;
    let mut reports = peer.reports;
    let mut disk_only = 0;
    visit_pending(&mut spool, |e| {
        sequences.insert(e.seq);
        reports.record(e);
        if let Some(id) = workload_id(e) {
            if !std::mem::replace(&mut seen[id], true) {
                disk_only += 1;
            }
            synced[id] |= e.seq <= synced_seq;
        }
    });
    // No discarded sequence can hide among missing offers in these short,
    // sub-cap trials. A disk row and its peer receipt can legitimately overlap.
    assert!(sequences.iter().copied().eq(0..=recovery.head.unwrap().0));
    assert_eq!(reports.info_spool_full, 0);
    let refused = offers.iter().filter(|o| !o.accepted).count();
    let appended_beyond_sync = recovery.head.unwrap().0 - synced_seq;
    let missing = cut - refused - peer.unique - disk_only;
    let ages = |ledger: &[bool]| {
        let mut bounds = (0, 0);
        for (offer, &accounted) in offers.iter().zip(ledger) {
            assert!(!accounted || offer.accepted, "receipt for refused ID");
            if offer.accepted && !accounted {
                bounds.0 = bounds.0.max(cut_us - offer.after_us);
                bounds.1 = bounds.1.max(exit_us - offer.before_us);
            }
        }
        bounds
    };
    let (low, high) = ages(&seen);
    let (sync_low, sync_high) = ages(&synced);
    eprintln!(
        "stall={stall} burst={burst} offered={cut} refused={refused} peer={} disk_only={disk_only} missing={missing} oldest_missing_us={low}..{high} oldest_beyond_sync_us={sync_low}..{sync_high} appended_beyond_sync={appended_beyond_sync} torn_tails={}",
        peer.unique,
        recovery.damaged.len()
    );
    // At exactly 500 the writer may have died inside the sync.
    assert!(appended_beyond_sync <= crate::pipeline::core::SYNC_BATCH_RECORDS);
    high <= TICK.as_micros() && sync_high <= TICK.as_micros()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "kills disposable enrolled writers; run explicitly in release mode"]
async fn process_kill_under_load() {
    if let Some(dir) = std::env::var_os(ROOT) {
        writer(Path::new(&dir)).await;
        return;
    }
    let mut met_bound = true;
    for stall in [false, true] {
        for (burst, cut) in [
            (false, 7_930),
            (false, 14_410),
            (true, 73_130),
            (true, 75_670),
        ] {
            met_bound &= trial(stall, burst, cut).await;
        }
    }
    assert!(
        met_bound,
        "accepted offer exceeded or could not establish the 250 ms bound"
    );
}
