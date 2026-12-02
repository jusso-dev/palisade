//! Opt-in, disk-backed reconnect trials. Reproduction and scope in docs/testing.md.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{Files, frame, rows, run, xml};
use crate::comms::events::{Delivered, EventUploader, LiveEventUploader};
use crate::comms::{config_from_env, context, device_facts, load_or_enrol};
use crate::pipeline::aggregate::{AggregateSettings, AllowedMode, classify};
use crate::pipeline::core::{EventOwner, Identity, Pipeline, PipelineSettings, new_event};
use crate::pipeline::seen_hashes::{FileSeenHashStore, SeenHashTracker};
use crate::pipeline::segment::Class;
use crate::pipeline::spool::{SegmentSpool, SpoolLimits};
use crate::pipeline::storage::FileStorage;
use crate::pipeline::upload::{Delivery, DeliverySettings};
use crate::policy_cache::MemoryProtector;
use palisade_core::platform::Clock as _;
use palisade_proto::events::{
    Event, EventType, File, Hashes, LongText, LossClass, LossReason, Outcome, Process, Sha256Hex,
    Timestamp,
};

const EVENTS: u64 = 500_000;
const DAY: u64 = 86_400_000_000;
const START: i64 = 1_795_478_400_000_000;
const GIB: u64 = 1 << 30;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Read the one-use banner privately. Drain remaining stdout so logging cannot block ingest.
fn server(root: &Path) -> (Server, crate::comms::CommsConfig) {
    let binary = std::env::var_os("PALISADE_QUALIFICATION_SERVER")
        .expect("set path to built palisade-server");
    let free = || TcpListener::bind("127.0.0.1:0").unwrap();
    let (a, b) = (free(), free());
    let admin = a.local_addr().unwrap();
    let agent = b.local_addr().unwrap();
    drop((a, b));
    let mut child = Server(
        Command::new(binary)
            .arg("dev-server")
            .arg(root.join("server"))
            .args([
                "--admin-port",
                &admin.port().to_string(),
                "--agent-port",
                &agent.port().to_string(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let output = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut code, mut pin) = (None, None);
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            if let Some(value) = line.trim().strip_prefix("code:") {
                code = Some(value.trim().to_owned());
            }
            if let Some(value) = line.trim().strip_prefix("CA pin:") {
                pin = Some(value.trim().to_owned());
            }
            if code.is_some() && pin.is_some() {
                let _ = tx.send((code.take().unwrap(), pin.take().unwrap()));
            }
        }
    });
    let (code, pin) = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while TcpStream::connect(admin).is_err() {
        assert!(Instant::now() < deadline, "loopback listener did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    let config = config_from_env(|key| match key {
        "PALISADE_SERVER" => Some(format!("https://localhost:{}", admin.port())),
        "PALISADE_CA_PIN" => Some(pin.clone()),
        "PALISADE_REGCODE" => Some(code.clone()),
        "PALISADE_DATA_DIR" => Some(root.join("identity").to_str().unwrap().into()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    (child, config)
}

fn open(files: &Files, limits: SpoolLimits, mode: AllowedMode, owner: EventOwner) -> Pipeline {
    let (spool, recovery) = SegmentSpool::open(
        FileStorage::open(files.root.join("segments")).unwrap(),
        limits,
    )
    .unwrap();
    assert!(recovery.damaged.is_empty());
    let mut identity = Identity::unenrolled();
    identity.tenant = owner.tenant;
    identity.host.id = owner.device;
    let mut settings = PipelineSettings {
        aggregate: AggregateSettings {
            allowed: mode,
            dedup_window: Duration::ZERO,
            ..Default::default()
        },
        ..Default::default()
    };
    settings.throttle.per_hour = 0;
    Pipeline::new(identity, settings, Box::new(spool), &recovery, [1, 2, 3, 4]).with_seen_hashes(
        SeenHashTracker::open(
            Box::new(FileSeenHashStore::open(&files.root).unwrap()),
            1024,
        )
        .unwrap(),
    )
}

fn timestamp(offset: u64) -> Timestamp {
    Timestamp::from_unix_micros(START + i64::try_from(offset).unwrap()).unwrap()
}

// A repeatable long command line yields a real GiB of canonical JSON. This fixture
// measures capacity and exact rollups, not the distribution of a typical workstation.
fn execution(app: u8, args: &str, ts: Timestamp) -> Event {
    let mut e = new_event(
        EventType::ExecDecision,
        Outcome::Allowed,
        "allow",
        "Allowed execution.",
        ts,
    )
    .unwrap();
    let path = LongText::new(format!(r"C:\Apps\app{app}.exe")).unwrap();
    e.file = Some(File {
        path: Some(path.clone()),
        hashes: Hashes {
            sha256: Some(Sha256Hex::from_bytes([app; 32])),
            ..Default::default()
        },
        ..Default::default()
    });
    e.process = Some(Process {
        image_path: Some(path),
        cmdline: Some(LongText::new(args).unwrap()),
        ..Default::default()
    });
    e
}

#[derive(Default)]
struct Received {
    counts: BTreeMap<Class, u64>,
    allowed_bytes: u64,
    rollups: BTreeMap<Sha256Hex, u64>,
    lost: u64,
}

fn inspect(path: &Path, owner: EventOwner, urgent: u64) -> Received {
    let mut result = Received::default();
    let mut last = BTreeMap::new();
    let mut seen = vec![false; usize::try_from(urgent + 1).unwrap()];
    let mut ranges = Vec::new();
    let mut urgent_received = false;
    for line in BufReader::new(std::fs::File::open(path).unwrap()).lines() {
        let line = line.unwrap();
        let ev = Event::from_json(&line).unwrap();
        assert_eq!((ev.tenant_id, ev.host.id), (owner.tenant, owner.device));
        assert!(
            !std::mem::replace(&mut seen[usize::try_from(ev.seq).unwrap()], true),
            "duplicate server row"
        );
        let class = classify(&ev);
        assert!(
            last.insert(class, ev.seq)
                .is_none_or(|prior| prior < ev.seq)
        );
        *result.counts.entry(class).or_default() += 1;
        if matches!(class, Class::Allowed | Class::Summary) {
            result.allowed_bytes += line.len() as u64;
            let hash = ev.file.unwrap().hashes.sha256.unwrap();
            *result.rollups.entry(hash).or_default() += ev.aggregate.map_or(1, |a| a.count.get());
        }
        if ev.seq == urgent {
            assert_eq!(class, Class::Blocked);
            assert_eq!(
                ev.source.as_ref().and_then(|source| source.record_id),
                Some(41)
            );
            urgent_received = true;
        }
        if ev.event_type == EventType::AgentDropped {
            let info = ev.agent.unwrap();
            let mut total = 0;
            for loss in info.losses.iter() {
                assert_eq!(
                    (loss.class, loss.reason),
                    (LossClass::Allowed, LossReason::SpoolFull)
                );
                ranges.push((
                    loss.from_seq.unwrap(),
                    loss.to_seq.unwrap(),
                    loss.count.get(),
                ));
                total += loss.count.get();
            }
            assert_eq!(info.dropped_count, Some(total));
            result.lost += total;
        }
    }
    assert!(urgent_received);
    // A per-class loss range can enclose kept priority events. Count actual missing
    // sequence numbers, and reject overlapping claims or unexplained gaps.
    for (from, to, count) in ranges {
        let mut missing = 0;
        for present in &mut seen[usize::try_from(from).unwrap()..=usize::try_from(to).unwrap()] {
            if !*present {
                *present = true;
                missing += 1;
            }
        }
        assert_eq!(missing, count);
    }
    assert!(seen.into_iter().all(|present| present));
    result
}

fn enrol(
    rt: &tokio::runtime::Runtime,
    config: &crate::comms::CommsConfig,
) -> (EventOwner, crate::comms::transport::Client) {
    let now = Timestamp::from_unix_micros(crate::platform::SystemClock.now_utc().0).unwrap();
    let (id, store) = rt
        .block_on(load_or_enrol(
            config,
            Box::new(MemoryProtector::new().unwrap()),
            device_facts("qualification").unwrap(),
            now,
        ))
        .unwrap();
    let owner = EventOwner {
        tenant: id.tenant,
        device: id.device,
    };
    let client = context(&id, store, config, None, None, now).unwrap().client;
    (owner, client)
}

fn trial(mode: AllowedMode, days: u64, cap: u64) -> Received {
    let start = Instant::now();
    let files = Files::new();
    let (_server, config) = server(&files.root);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (owner, client) = enrol(&rt, &config);
    let limits = SpoolLimits {
        max_bytes: cap,
        ..SpoolLimits::default()
    };
    let mut pipe = open(&files, limits, mode, owner);
    let live = LiveEventUploader::new();
    let mut delivery = Delivery::new(DeliverySettings::default());
    let args = format!("app.exe {}", "--input=synthetic-fixture.dat ".repeat(59));
    let templates: Vec<_> = (0..8)
        .map(|app| execution(app, &args, timestamp(0)))
        .collect();
    let mut expected = BTreeMap::new();
    let mut audits = 0;
    let mut blocks = 0;
    let mut next_tick = 0;
    let mut high_water = 0;
    // Complete emits every occurrence on submit. Coalesce its fsync-only ticks in
    // virtual time; the crash trial exercises the real worker timer separately.
    let tick_us = if mode == AllowedMode::Summary {
        250_000
    } else {
        300_000_000
    };
    for i in 0..EVENTS {
        let mono = i * (days * DAY / EVENTS);
        while next_tick <= mono {
            pipe.tick(timestamp(next_tick), next_tick);
            next_tick += tick_us;
        }
        let mut event = templates[usize::try_from(i % 8).unwrap()].clone();
        event.ts = timestamp(mono);
        *expected
            .entry(event.file.as_ref().unwrap().hashes.sha256.unwrap())
            .or_insert(0) += 1;
        pipe.submit(event, mono);
        if i % 10_000 == 0 {
            for (outcome, count) in [
                (Outcome::Blocked, &mut blocks),
                (Outcome::Audited, &mut audits),
            ] {
                let mut priority = execution(9, "app9.exe", timestamp(mono));
                priority.outcome = outcome;
                priority.action = "decision".parse().unwrap();
                pipe.submit(priority, mono);
                *count += 1;
            }
            assert!(delivery.pump(pipe.spool_mut(), &live, mono).offline);
        }
        high_water = high_water.max(pipe.spool_stats().bytes);
    }
    pipe.flush(timestamp(days * DAY), days * DAY);
    let lost = pipe.stats().lost;
    let stats = pipe.spool_stats();
    let segment_bytes: u64 = std::fs::read_dir(files.root.join("segments"))
        .unwrap()
        .map(Result::unwrap)
        .filter(|e| e.path().extension().is_some_and(|x| x == "seg"))
        .map(|e| e.metadata().unwrap().len())
        .sum();
    assert_eq!(segment_bytes, stats.bytes);
    high_water = high_water.max(stats.bytes);
    assert!(high_water <= cap);
    assert_eq!(pipe.stats().spool_errors, 0);
    if cap == SpoolLimits::default().max_bytes {
        assert!(lost > 0);
    } else {
        assert_eq!(lost, 0);
    }
    drop(pipe);
    let mut pipe = open(&files, limits, mode, owner);
    assert_eq!(pipe.spool_stats().total_pending(), stats.total_pending());

    let record_time = start.elapsed();
    live.attach(client.clone(), rt.handle().clone());
    // Commit the first block batch but discard its ack. Delivery must retry it.
    let batch = pipe
        .spool_mut()
        .pending(Class::Blocked, None, 1000, 1 << 20)
        .unwrap();
    let bytes: Vec<_> = batch.iter().map(|r| r.payload.as_slice()).collect();
    let uploader = EventUploader::new(client);
    let mut duplicates = 0;
    for retry in [false, true] {
        let Delivered::UpTo { ack, .. } = rt.block_on(uploader.send(&bytes)).unwrap() else {
            panic!("missing ack");
        };
        assert!(ack.rejected.is_empty(), "{ack:?}");
        if retry {
            duplicates = u64::from(ack.duplicates);
            assert_eq!(duplicates, blocks);
        } else {
            assert_eq!(u64::from(ack.stored), blocks);
        }
    }
    let mut mono = days * DAY;
    let first = delivery.pump(pipe.spool_mut(), &live, mono);
    assert!(
        first.rejected.is_empty() && first.spool_error.is_none() && !first.offline,
        "{first:?}"
    );
    assert_eq!(first.acked.get(&Class::Blocked), Some(&blocks));
    let bulk = first
        .acked
        .iter()
        .filter(|(class, _)| !class.is_priority())
        .map(|(_, n)| *n)
        .sum::<u64>();
    assert_eq!(bulk, 2000);
    let remaining = pipe.spool_stats();
    let mut backlog_payload_bytes = 0_u64;
    let mut cursor = None;
    loop {
        let batch = pipe
            .spool_mut()
            .pending(Class::Allowed, cursor, 8192, 16 << 20)
            .unwrap();
        let Some(last) = batch.last() else { break };
        cursor = Some(last.seq);
        backlog_payload_bytes += batch.iter().map(|r| r.payload.len() as u64).sum::<u64>();
    }
    if mode == AllowedMode::Complete && cap > GIB {
        assert!(
            backlog_payload_bytes >= GIB,
            "{backlog_payload_bytes} canonical bytes waiting"
        );
    }
    // Real SQLite native record/bookmark transaction, close/reopen, project, sync
    // the prepared segment record, then drive it through the next live upload.
    let mut journal = files.journal();
    let captured = timestamp(days * DAY);
    let rendered = xml(41).replace("2026-11-24T03:15:22Z", &captured.to_string());
    let mut observation = frame(&rendered, "m41", owner);
    observation.received = captured.unix_micros() + 200;
    journal.capture(&observation).unwrap();
    drop(journal);
    let mut journal = files.journal();
    assert_eq!(
        journal.bookmark(super::CHANNEL).unwrap().as_deref(),
        Some("m41")
    );
    run(&mut journal, &mut pipe).unwrap();
    assert_eq!((rows(&journal, "raw"), rows(&journal, "outbox")), (0, 0));
    let urgent = pipe.spool_mut().head().unwrap().0;
    blocks += 1;
    let second = delivery.pump(pipe.spool_mut(), &live, mono);
    assert_eq!(second.acked.get(&Class::Blocked), Some(&1));
    assert_eq!(second.acked.len(), 1, "bulk replay tokens already spent");
    let path = files.root.join("server/events.jsonl");
    for _ in 0..=EVENTS / 2000 + 5 {
        assert!(path.metadata().unwrap().len() <= cap + (4 << 20));
        if pipe.spool_stats().total_pending() == 0 {
            break;
        }
        mono += 1_000_000;
        let p = delivery.pump(pipe.spool_mut(), &live, mono);
        assert!(
            !p.offline && p.rejected.is_empty() && p.spool_error.is_none(),
            "{p:?}"
        );
    }
    assert_eq!(pipe.spool_stats().total_pending(), 0);
    assert_eq!(pipe.spool_stats().bytes, 0);
    let received = inspect(&path, owner, urgent);
    assert_eq!(received.counts[&Class::Blocked], blocks);
    assert_eq!(received.counts[&Class::Audit], audits);
    assert_eq!(received.lost, lost);
    assert_eq!(received.rollups.values().sum::<u64>() + lost, EVENTS);
    if lost == 0 {
        assert_eq!(received.rollups, expected);
    }
    eprintln!(
        "mode={mode:?} days={days} cap={cap} pending={} segment_bytes={segment_bytes} sampled_high_water={high_water} after_first_pump_bytes={} allowed_backlog_payload={backlog_payload_bytes} lost={lost} duplicate_probe={duplicates} rows={:?} allowed_json_bytes={} journal_bytes={} record={record_time:.2?} total={:.2?}",
        stats.total_pending(),
        remaining.bytes,
        received.counts,
        received.allowed_bytes,
        path.metadata().unwrap().len(),
        start.elapsed()
    );
    received
}

#[test]
#[ignore = "requires local dev-server binary and up to 4 GiB disposable data"]
fn offline_reconnect_at_capacity() {
    let default = SpoolLimits::default();
    assert_eq!(
        (
            default.segment_bytes,
            default.max_bytes,
            default.soft_bytes()
        ),
        (4 << 20, 512 << 20, 510_027_366)
    );
    trial(AllowedMode::Complete, 7, default.max_bytes);
    let complete = trial(AllowedMode::Complete, 3, GIB + GIB / 2);
    let summary = trial(AllowedMode::Summary, 3, GIB + GIB / 2);
    assert_eq!(complete.rollups, summary.rollups);
    assert_eq!(summary.counts[&Class::Allowed], 8);
    let records = summary.counts[&Class::Allowed] + summary.counts[&Class::Summary];
    eprintln!(
        "72h Summary/Complete records={records}/{EVENTS} canonical_bytes={}/{}",
        summary.allowed_bytes, complete.allowed_bytes
    );
}

mod recorded;
