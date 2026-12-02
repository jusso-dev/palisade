//! Parent owns the mTLS peer and offer witnesses across abrupt writer death.
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use super::*;
use crate::pipeline::file_sink::LocalEventSink;
use crate::pipeline::storage::{MemoryStorage, Storage as _};
use crate::pipeline::subsystem::TICK;
use crate::pipeline::testing::{TrialDir, Writer};

const ROOT: &str = "PALISADE_LOAD_CRASH_DIR";
const TEST: &str = "comms::tests::event_load::crash::process_kill_under_load";
// After one second at the sustained fixture's rate, offer this many without
// pacing, then resume ten per millisecond. Only burst trials do this.
const BURST: usize = 60_000;
const GROUP: usize = 10;
const STALL_LOCAL: &str = "PALISADE_LOAD_STALL_LOCAL_WRITE";
const STALL_SPOOL: &str = "PALISADE_LOAD_STALL_SPOOL_APPEND";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stall {
    None,
    Peer,
    LocalWrite,
    SpoolAppend,
}

// Each writer runs one trial in a fresh process. Hold the 5,001st segment
// append before write_all, after enough records for an online delivery.
fn stall_spool_append() {
    static APPENDS: AtomicUsize = AtomicUsize::new(0);
    if APPENDS.fetch_add(1, Ordering::Relaxed) == RATE / 2 {
        println!("SPOOL_APPEND");
        loop {
            std::thread::park();
        }
    }
}

// Model a local mirror write that outlasts the kill. Let the first half
// second through so the peer and the spool both have a confirmed prefix.
#[derive(Default)]
struct StalledMirror(AtomicUsize);

impl LocalEventSink for StalledMirror {
    fn write_event(&self, _: &[u8]) -> std::io::Result<()> {
        if self.0.fetch_add(1, Ordering::Relaxed) == RATE / 2 {
            println!("LOCAL_WRITE");
            std::thread::sleep(Duration::from_secs(30));
        }
        Ok(())
    }

    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }
}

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
    let mut pipe = EventPipeline::new(SystemClock, Some(root.join("spool")), live);
    if std::env::var_os(STALL_LOCAL).is_some() {
        pipe = pipe.with_local_sink(Arc::new(StalledMirror::default()));
    }
    if std::env::var_os(STALL_SPOOL).is_some() {
        pipe.before_file_append = Some(stall_spool_append);
    }
    let pipe = Arc::new(pipe);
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
    let mut max_offer_ns = 0;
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
            let event = workload_event(first + offset, &bulk, &marker);
            let begin = Instant::now();
            let queued = intake.offer(event);
            max_offer_ns = max_offer_ns.max(begin.elapsed().as_nanos());
            if queued {
                accepted |= 1 << offset;
            }
        }
        println!(
            "OFFERS {first} {before} {} {accepted} {max_offer_ns}",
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

fn kill_writer(
    env: &Env,
    root: &Path,
    stall: Stall,
    burst: bool,
    cut: usize,
) -> (Vec<Offer>, u128, u128) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", TEST, "--ignored", "--nocapture"])
        .env(ROOT, root)
        .env("PALISADE_LOAD_PORT", env.enrol_addr.port().to_string())
        .env("PALISADE_LOAD_PIN", env.server.pki.pin().to_string())
        .env("PALISADE_LOAD_CUT", cut.to_string())
        .env_remove("PALISADE_LOAD_BURST")
        .env_remove(STALL_LOCAL)
        .env_remove(STALL_SPOOL)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    if burst {
        cmd.env("PALISADE_LOAD_BURST", "1");
    }
    if stall == Stall::LocalWrite {
        cmd.env(STALL_LOCAL, "1");
    }
    if stall == Stall::SpoolAppend {
        cmd.env(STALL_SPOOL, "1");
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
    let mut entered_local_write = false;
    let mut entered_spool_append = false;
    let mut max_offer_ns = 0;
    while offers.len() < cut {
        let line = read();
        if line == "LOCAL_WRITE" {
            entered_local_write = true;
            continue;
        }
        if line == "SPOOL_APPEND" {
            entered_spool_append = true;
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields[0], "OFFERS");
        assert_eq!(fields[1].parse::<usize>().unwrap(), offers.len());
        let before_us = fields[2].parse().unwrap();
        let after_us = fields[3].parse().unwrap();
        let mask: u16 = fields[4].parse().unwrap();
        max_offer_ns = fields[5].parse().unwrap();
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
    assert_eq!(
        entered_local_write,
        stall == Stall::LocalWrite,
        "local write witness"
    );
    assert_eq!(
        entered_spool_append,
        stall == Stall::SpoolAppend,
        "spool append witness"
    );
    (offers, exit_us, max_offer_ns)
}

async fn trial(stall: Stall, burst: bool, cut: usize) -> bool {
    let env = start("ABCDEFGHJKMN").await;
    let dir = std::env::temp_dir().join(format!(
        "palisade-load-kill-{}-{cut}-{stall:?}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let dir = TrialDir(dir);
    let mut receipts = Receipts::new(cut);
    receipts.sequences = Some(Default::default());
    {
        let mut state = env.server.state.lock().unwrap();
        state.load_receipts = Some(receipts);
        state.withhold_event_ack = stall == Stall::Peer;
    }
    let (offers, exit_us, max_offer_ns) = kill_writer(&env, &dir.0, stall, burst, cut);
    eprintln!("stall={stall:?} burst={burst} offered={cut} max_offer_ns={max_offer_ns}");
    let peer = env
        .server
        .state
        .lock()
        .unwrap()
        .load_receipts
        .take()
        .unwrap();
    assert!(peer.unique > 0, "peer must receive a batch before the kill");
    if stall != Stall::Peer {
        assert!(peer.first_bulk.is_some(), "online peer must receive bulk");
    }
    reconcile(&dir.0, &offers, exit_us, peer, stall, burst)
}

fn reconcile(
    root: &Path,
    offers: &[Offer],
    exit_us: u128,
    peer: Receipts,
    stall: Stall,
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
    let mut on_disk = vec![false; cut];
    let mut checkpointed_on_disk = 0;
    visit_pending(&mut spool, |e| {
        sequences.insert(e.seq);
        reports.record(e);
        if let Some(id) = workload_id(e) {
            assert!(
                !std::mem::replace(&mut on_disk[id], true),
                "duplicate spool ID {id}"
            );
            checkpointed_on_disk += usize::from(e.seq <= synced_seq);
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
    let priority = offers.iter().step_by(RATE);
    assert!(
        priority.clone().all(|offer| offer.accepted),
        "priority refusal"
    );
    let priority_seen = seen.iter().step_by(RATE).filter(|&&found| found).count();
    let appended_beyond_sync = recovery.head.unwrap().0 - synced_seq;
    let accepted = cut - refused;
    let outstanding = accepted - peer.unique;
    let missing = offers
        .iter()
        .zip(&seen)
        .filter(|(o, found)| o.accepted && !**found)
        .count();
    assert_eq!(outstanding, disk_only + missing);
    let reopened = on_disk.iter().filter(|&&present| present).count();
    let reported_refused = usize::try_from(reports.info_queue_full).unwrap();
    let unreported_refused = refused
        .checked_sub(reported_refused)
        .expect("excess queue loss reports");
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
        "stall={stall:?} burst={burst} offered={cut} accepted={accepted} refused={refused} peer={} outstanding={outstanding} reopened={reopened} checkpointed_on_disk={checkpointed_on_disk} disk_only={disk_only} missing={missing} oldest_missing_us={low}..{high} oldest_beyond_sync_us={sync_low}..{sync_high} appended_beyond_sync={appended_beyond_sync} torn_tails={} priority_seen={priority_seen}/{} reported_loss={} reported_refused={reported_refused} unreported_refused={unreported_refused}",
        peer.unique,
        recovery.damaged.len(),
        priority.count(),
        reports.total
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
    for stall in [Stall::None, Stall::Peer] {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "kills a disposable enrolled writer during a stalled local mirror write"]
async fn process_kill_during_local_write() {
    assert!(
        trial(Stall::LocalWrite, false, 10_100).await,
        "accepted offer exceeded or could not establish the 250 ms bound during a local write"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "kills disposable enrolled writers during a stalled authoritative append"]
async fn process_kill_during_spool_append() {
    let mut met_bound = trial(Stall::SpoolAppend, false, 10_100).await;
    met_bound &= trial(Stall::SpoolAppend, true, 75_670).await;
    assert!(
        met_bound,
        "accepted offer exceeded or could not establish the 250 ms bound during a spool append"
    );
}
