//! Opt-in, real-time #63 load trial. Run with scripts/event-pipeline-load.py.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::*;
use crate::pipeline::core::new_event;
use crate::pipeline::segment::Class;
use crate::pipeline::spool::{SegmentSpool, Spool, SpoolLimits, StateStatus};
use crate::pipeline::storage::FileStorage;
use crate::pipeline::subsystem::EventPipeline;
use crate::platform::SystemClock;
use crate::subsystem::{Subsystem, SubsystemContext};
use palisade_proto::events::{Event, EventType, Outcome, Process};

mod crash;
mod stop;

const RATE: usize = 10_000;
const CAP: u64 = 128 << 20;

// The peer tracks validated workload IDs for which it constructs successful
// ACKs. Pipeline-generated health and loss reports have other descriptions.
pub(super) struct Receipts {
    seen: Vec<bool>,
    unique: usize,
    duplicates: usize,
    first_bulk: Option<Instant>,
    priority: Vec<Option<Instant>>,
    reports: LossReports,
    // Only short crash trials need a complete set of issued sequences.
    sequences: Option<std::collections::BTreeSet<u64>>,
}

// Security records arrive oldest first, including replay of an ACK-lost
// prefix. Count each report once across peer receipts and reopened records.
#[derive(Default)]
struct LossReports {
    last_seq: Option<u64>,
    info_spool_full: u64,
    info_queue_full: u64,
    total: u64,
}

impl LossReports {
    fn record(&mut self, event: &Event) {
        if event.event_type != EventType::AgentDropped
            || self.last_seq.is_some_and(|s| event.seq <= s)
        {
            return;
        }
        let agent = event.agent.as_ref().unwrap();
        self.total += agent.dropped_count.unwrap();
        for loss in agent.losses.as_slice() {
            use palisade_proto::events::{LossClass, LossReason};
            match (loss.class, loss.reason) {
                (LossClass::Info, LossReason::SpoolFull) => {
                    self.info_spool_full += loss.count.get()
                }
                (LossClass::Info, LossReason::QueueFull) => {
                    self.info_queue_full += loss.count.get()
                }
                _ => {}
            }
        }
        self.last_seq = Some(event.seq);
    }
}

impl Receipts {
    fn new(target: usize) -> Self {
        Self {
            seen: vec![false; target],
            unique: 0,
            duplicates: 0,
            first_bulk: None,
            priority: vec![None; target.div_ceil(RATE)],
            reports: LossReports::default(),
            sequences: None,
        }
    }

    pub(super) fn record(&mut self, event: &Event) {
        self.reports.record(event);
        if let Some(sequences) = &mut self.sequences {
            sequences.insert(event.seq);
        }
        if let Some(id) = workload_id(event) {
            if std::mem::replace(&mut self.seen[id], true) {
                self.duplicates += 1;
            } else {
                self.unique += 1;
                if id.is_multiple_of(RATE) {
                    self.priority[id / RATE] = Some(Instant::now());
                } else if self.first_bulk.is_none() {
                    self.first_bulk = Some(Instant::now());
                }
            }
        }
    }
}

fn workload_id(event: &Event) -> Option<usize> {
    event
        .description
        .as_str()
        .strip_prefix("load ")?
        .parse()
        .ok()
}

fn template(priority: bool) -> Event {
    if priority {
        let mut e = audit_event();
        e.agent = Some(Default::default());
        e
    } else {
        let mut e = new_event(
            EventType::ProcessCreated,
            Outcome::Info,
            "start",
            "load",
            now(),
        )
        .unwrap();
        e.process = Some(Process::default());
        e
    }
}

fn workload_event(id: usize, bulk: &Event, marker: &Event) -> Event {
    let mut e = if id.is_multiple_of(RATE) {
        marker
    } else {
        bulk
    }
    .clone();
    e.description = format!("load {id}").parse().unwrap();
    e.ts = now();
    e
}

struct Offers {
    start: Instant,
    peak_sampled_bytes: u64,
    first_loss_sample_s: Option<u64>,
    accepted: Vec<bool>,
    buckets: Vec<usize>,
    priority: Vec<Instant>,
}

fn produce(pipe: &EventPipeline<SystemClock>, seconds: usize) -> Offers {
    let intake = pipe.intake();
    let (bulk, marker) = (template(false), template(true));
    let mut offers = Offers {
        start: Instant::now(),
        peak_sampled_bytes: 0,
        first_loss_sample_s: None,
        accepted: Vec::with_capacity(RATE * seconds),
        buckets: vec![0; seconds],
        priority: Vec::with_capacity(seconds),
    };
    let start = offers.start;
    for id in 0..RATE * seconds {
        // Ten offers per millisecond. Catch up after a scheduler delay only
        // inside the measurement window, never extend the deadline to drain debt.
        if id.is_multiple_of(10) {
            let due = start + Duration::from_millis((id / 10) as u64);
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
        }
        let priority = id.is_multiple_of(RATE);
        let e = workload_event(id, &bulk, &marker);
        let before = Instant::now();
        let second = usize::try_from((before - start).as_secs()).unwrap();
        let Some(count) = offers.buckets.get_mut(second) else {
            break;
        };
        offers.accepted.push(intake.offer(e));
        *count += 1;
        if priority {
            offers.priority.push(before);
            let (stats, spool) = pipe.stats();
            offers.peak_sampled_bytes = offers.peak_sampled_bytes.max(spool.bytes);
            if stats.lost > 0 {
                offers
                    .first_loss_sample_s
                    .get_or_insert(before.duration_since(start).as_secs());
            }
        }
        if id != 0 && id.is_multiple_of(60 * RATE) {
            eprintln!(
                "offered={} elapsed={:.3}s",
                id + 1,
                start.elapsed().as_secs_f64()
            );
        }
    }
    std::thread::sleep(Duration::from_secs(seconds as u64).saturating_sub(start.elapsed()));
    offers
}

fn visit_pending(spool: &mut dyn Spool, mut visit: impl FnMut(&Event)) {
    for class in Class::ALL {
        let mut after = None;
        loop {
            let rows = spool.pending(class, after, 1000, 1 << 20).unwrap();
            if rows.is_empty() {
                break;
            }
            for row in rows {
                after = Some(row.seq);
                let e = Event::from_json(std::str::from_utf8(&row.payload).unwrap()).unwrap();
                assert_eq!(row.seq, e.seq);
                e.validate().unwrap();
                visit(&e);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "10,000 offers/s for 600 real seconds; use scripts/event-pipeline-load.py"]
async fn sustained_event_load() {
    // Runner creates an empty, disposable directory after checking free space.
    let root = PathBuf::from(std::env::var_os("PALISADE_LOAD_DIR").expect("use the load runner"));
    let seconds: usize = std::env::var("PALISADE_LOAD_SECONDS")
        .map_or(600, |value| value.parse().expect("invalid duration"));
    assert!((1..=600).contains(&seconds));
    let target = RATE * seconds;
    let dir = root.join("spool");
    std::fs::create_dir(&dir).unwrap();
    let env = start("ABCDEFGHJKMN").await;
    env.server.state.lock().unwrap().load_receipts = Some(Receipts::new(target));
    let config = CommsConfig {
        data_dir: root.join("device"),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let ctx = boot(&config, &machine).await;
    let live = Arc::new(events::LiveEventUploader::new());
    live.attach(ctx.client, tokio::runtime::Handle::current());
    let limits = SpoolLimits {
        max_bytes: CAP,
        ..Default::default()
    };
    let pipe =
        Arc::new(EventPipeline::new(SystemClock, Some(dir.clone()), live).with_limits(limits));
    let (ctx, control) = SubsystemContext::for_test();
    let worker = tokio::spawn(pipe.clone().run(ctx));
    control.wait_ready().await;
    let offers = produce(&pipe, seconds);
    let offered = offers.accepted.len();
    let accepted = offers.accepted.iter().filter(|&&a| a).count();
    let refused = offered - accepted;
    let at_end = env
        .server
        .state
        .lock()
        .unwrap()
        .load_receipts
        .as_ref()
        .unwrap()
        .unique;
    let (_, cutoff) = pipe.stats();
    let drain = Instant::now();
    loop {
        let (stats, spool) = pipe.stats();
        if stats.submitted.values().sum::<u64>() >= accepted as u64 && spool.total_pending() == 0 {
            break;
        }
        if drain.elapsed() >= Duration::from_secs(150) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    control.stop();
    worker.await.unwrap().unwrap();
    let drain_secs = drain.elapsed().as_secs_f64();
    let (stats, _) = pipe.stats();
    let (mut spool, recovery) =
        SegmentSpool::open(FileStorage::open(dir).unwrap(), limits).unwrap();
    assert_eq!(recovery.state, StateStatus::Intact);
    assert!(recovery.damaged.is_empty());
    let peer = env
        .server
        .state
        .lock()
        .unwrap()
        .load_receipts
        .take()
        .unwrap();
    let mut reports = peer.reports;
    let mut accounted = peer.seen;
    let mut disk_only = 0;
    let mut overlap = 0;
    visit_pending(&mut spool, |e| {
        reports.record(e);
        if let Some(id) = workload_id(e) {
            if std::mem::replace(&mut accounted[id], true) {
                overlap += 1
            } else {
                disk_only += 1
            }
        }
    });
    for (id, &seen) in accounted.iter().enumerate() {
        assert!(
            !seen || offers.accepted.get(id) == Some(&true),
            "unexpected workload ID {id}"
        );
    }
    let accepted_missing = accepted - peer.unique - disk_only;
    let mut latency: Vec<_> = offers
        .priority
        .iter()
        .zip(&peer.priority)
        .filter_map(|(sent, seen)| seen.map(|ts| ts.duration_since(*sent).as_micros()))
        .collect();
    latency.sort_unstable();
    let percentile = |percent: usize| {
        let rank = (latency.len() * percent).div_ceil(100);
        rank.checked_sub(1)
            .and_then(|index| latency.get(index))
            .copied()
    };
    let priority_accepted = offers.accepted.iter().step_by(RATE).filter(|&&a| a).count();
    eprintln!(
        "first_bulk_receipt_ms={:?} peak_sampled_segment_bytes={} first_sample_with_loss_s={:?}",
        peer.first_bulk
            .map(|t| t.duration_since(offers.start).as_millis()),
        offers.peak_sampled_bytes.max(cutoff.bytes),
        offers.first_loss_sample_s,
    );
    eprintln!(
        "window_s={seconds} target={target} offered={offered} unoffered={} accepted={accepted} refused={refused} min_offers_per_s={} max_offers_per_s={}",
        target - offered,
        offers.buckets.iter().min().unwrap(),
        offers.buckets.iter().max().unwrap()
    );
    eprintln!(
        "peer_at_cutoff={at_end} last_published_pending_at_cutoff={} spool_bytes_at_snapshot={} drain_and_stop_s={drain_secs:.3}",
        cutoff.total_pending(),
        cutoff.bytes
    );
    eprintln!(
        "peer_unique={} peer_duplicate_receipts={} reopened_pending_all_classes={} reopened_workload_only={disk_only} reopened_already_seen={overlap} accepted_missing={accepted_missing} offered_lost={} pipeline_lost={} spool_errors={}",
        peer.unique,
        peer.duplicates,
        recovery.pending,
        refused + accepted_missing,
        stats.lost,
        stats.spool_errors
    );
    eprintln!(
        "priority_offered={} priority_accepted={priority_accepted} priority_received={} offer_to_peer_us p50={:?} p95={:?} p99={:?} max={:?}",
        offers.priority.len(),
        latency.len(),
        percentile(50),
        percentile(95),
        percentile(99),
        latency.last()
    );
    eprintln!(
        "reported_info_spool_full={} reported_all={} loss_counter_minus_offered_lost={}",
        reports.info_spool_full,
        reports.total,
        i128::from(stats.lost) - (refused + accepted_missing) as i128
    );
    assert_eq!(reports.total, stats.lost, "loss report reconciliation");
    assert_eq!(
        stats.lost,
        (refused + accepted_missing) as u64,
        "workload reconciliation"
    );
    assert_eq!(offered, target, "producer missed its rate target");
    assert!(!latency.is_empty(), "no priority marker reached the peer");
    assert!(
        peer.unique > latency.len(),
        "no bulk event reached the peer"
    );
}
