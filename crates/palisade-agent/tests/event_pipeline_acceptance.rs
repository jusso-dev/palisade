//! Milestone 1 acceptance proof tests for the agent event pipeline (#63, #197):
//!
//! 1. 50k/day Summary volume reduction (>=95% event and byte reduction vs Complete)
//!    with exact count conservation, 5-minute partial checkpoints, and durable
//!    first-seen-ever hash full emission.
//! 2. 7-day / 72-hour offline spooling with cap eviction preserving Blocked and
//!    Security events, explicit `agent.dropped` reporting, and rate-limited
//!    priority-interleaved replay with server `Throttle` handling.
//! 3. Crash recovery, truncated/bit-flipped segment repair, encrypted-at-rest
//!    (`SpoolCipher`) tamper detection, and <=5-minute partial checkpoint loss bound.
//! 4. High-rate burst throughput (5,000+ events/s) with zero drops in normal budget.
//! 5. End-to-end `ServerCorrected` time stamping (>2 min skew), OS time-sync
//!    drift (`>5s` -> `agent.clock_unsynced`), policy-delivered AND/OR event
//!    exclusion filters, local rotating `FileSink`, and signed `ChainReset`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "event_pipeline_acceptance/summary_restart.rs"]
mod summary_restart;
#[path = "event_pipeline_acceptance/volume.rs"]
mod volume;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use palisade_agent::pipeline::aggregate::{AggregateSettings, AllowedMode};
use palisade_agent::pipeline::chain;
use palisade_agent::pipeline::core::{Identity, Pipeline, PipelineSettings, new_event};
use palisade_agent::pipeline::crypto::SpoolCipher;
use palisade_agent::pipeline::file_sink::{FileSink, FileSinkConfig};
use palisade_agent::pipeline::intake;
use palisade_agent::pipeline::seen_hashes::{
    FileSeenHashStore, MemorySeenHashStore, SeenHashTracker,
};
use palisade_agent::pipeline::segment::{Class, MAGIC, StoredRecord, encode};
use palisade_agent::pipeline::spool::{SegmentSpool, Spool, SpoolLimits};
use palisade_agent::pipeline::storage::{FileStorage, MemoryStorage, SegmentId, Storage};
use palisade_agent::pipeline::throttle::ThrottleSettings;
use palisade_agent::pipeline::upload::{Delivery, DeliverySettings, RecordingUploader, Scripted};
use palisade_agent::policy_cache::{MemoryProtector, Protector};
use palisade_core::platform::{TimeSync as _, TimeSyncStatus};
use palisade_core::test_util::MockTimeSync;
use palisade_policy::model::{
    AllowedEventsMode, EventFieldPredicate, EventFilterExpr, EventFilterOp, EventSettings, Mode,
    Policy, PolicyDocument, PolicyId, PolicySettings, RuleId, SchemaVersion,
};
use palisade_proto::events::{
    AggregateKind, Event, EventType, File, Hashes, Host, HostId, LongText, Name, Outcome,
    PolicyRef, Process, Sha256Hex, TenantId, TimeSource, Timestamp, User, Uuid7,
};
use palisade_proto::pki::leaf_key::LeafKey;

struct TempDir(std::path::PathBuf);

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "palisade-m1-accept-{tag}-{}-{seq}",
            std::process::id(),
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn identity() -> Identity {
    let tenant = TenantId("019a0000-0000-7000-8000-0000000000aa".parse().unwrap());
    let host_id = HostId("019a0000-0000-7000-8000-000000000001".parse().unwrap());
    Identity {
        tenant,
        host: Host {
            id: host_id,
            name: Name::new("ws-01").ok(),
            fqdn: Name::new("ws-01.corp.example").ok(),
            domain: Name::new("corp.example").ok(),
            os: None,
            os_build: None,
            arch: None,
            agent_version: Name::new(env!("CARGO_PKG_VERSION")).ok(),
            ips: Default::default(),
            groups: Default::default(),
        },
    }
}

fn ts_secs(secs_since_base: i64) -> Timestamp {
    // 2026-11-24T00:00:00Z + secs
    Timestamp::from_unix_micros(1_795_478_400_000_000 + secs_since_base * 1_000_000).unwrap()
}

fn allowed_exec(app_idx: u8, cmd_variant: u8, ts: Timestamp) -> Event {
    let mut e = new_event(
        EventType::ExecDecision,
        Outcome::Allowed,
        "allow",
        "Allowed execution.",
        ts,
    )
    .unwrap();
    let hash = Sha256Hex::from_bytes([app_idx.wrapping_add(1); 32]);
    let path = format!("C:\\Program Files\\VendorApp{app_idx}\\app{app_idx}.exe");
    e.file = Some(File {
        path: LongText::new(&path).ok(),
        hashes: Hashes {
            sha256: Some(hash),
            ..Hashes::default()
        },
        ..File::default()
    });
    e.process = Some(Process {
        image_path: LongText::new(&path).ok(),
        cmdline: LongText::new(format!("\"{path}\" --worker={cmd_variant}")).ok(),
        ..Process::default()
    });
    e.user = Some(User {
        name: Name::new("alice").ok(),
        domain: Name::new("CORP").ok(),
        ..User::default()
    });
    e
}

fn blocked_exec(idx: u64, ts: Timestamp) -> Event {
    let mut e = new_event(
        EventType::ExecDecision,
        Outcome::Blocked,
        "block",
        "Blocked unapproved binary.",
        ts,
    )
    .unwrap();
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&idx.to_le_bytes());
    let path = format!("C:\\Users\\alice\\Downloads\\payload_{idx}.exe");
    e.file = Some(File {
        path: LongText::new(&path).ok(),
        hashes: Hashes {
            sha256: Some(Sha256Hex::from_bytes(bytes)),
            ..Hashes::default()
        },
        ..File::default()
    });
    e
}

fn drain_all_events(spool: &mut dyn Spool) -> Vec<(Class, Event, usize)> {
    let mut out = Vec::new();
    for class in Class::ALL {
        let mut after = None;
        loop {
            let batch = spool.pending(class, after, 1024, 16 << 20).unwrap();
            if batch.is_empty() {
                break;
            }
            for r in batch {
                after = Some(r.seq);
                let len = r.payload.len();
                let ev = Event::from_json(std::str::from_utf8(&r.payload).unwrap()).unwrap();
                out.push((class, ev, len));
            }
        }
    }
    out.sort_by_key(|(_, e, _)| e.seq);
    out
}

/// Acceptance proof #1: 50,000 allowed executions across a 24-hour day achieve
/// at least 95% event and byte volume reduction in Summary mode vs Complete
/// mode, conserve every single occurrence (sum == 50,000), emit 5-minute
/// partial summary checkpoints (`partial=true`), and emit first-seen-ever
/// hashes in full.
#[test]
fn summary_mode_50k_per_day_achieves_95_percent_reduction_with_partials_and_first_seen_ever() {
    const TOTAL_EVENTS: usize = 50_000;
    const DAY_SECS: i64 = 24 * 60 * 60;

    // 6 hot background/productivity binaries account for 45,000 events across
    // the full 24h day; 20 occasional apps account for 5,000 events concentrated
    // in single 5-minute bursts each.
    let mut workload: Vec<(u8, u8, i64)> = (0..TOTAL_EVENTS)
        .map(|i| {
            if i < 45_000 {
                let app = u8::try_from(i % 6).unwrap();
                let cmd = u8::try_from(i % 3).unwrap();
                let sec = i64::try_from(i).unwrap() * DAY_SECS / 45_000;
                (app, cmd, sec)
            } else {
                let j = i - 45_000;
                let app = u8::try_from(6 + (j % 20)).unwrap();
                let cmd = u8::try_from(j % 2).unwrap();
                // Each occasional app runs in its own 3-minute burst during the day.
                let sec = i64::from(app - 6) * 3600 + i64::try_from(j % 180).unwrap();
                (app, cmd, sec)
            }
        })
        .collect();

    workload.sort_by_key(|&(_, _, sec)| sec);

    // Baseline: AllowedMode::Complete (every allowed decision uploaded in full).
    let baseline_limits = SpoolLimits {
        max_bytes: 256 << 20,
        segment_bytes: 8 << 20,
        ..SpoolLimits::default()
    };
    let (complete_spool, complete_rec) =
        SegmentSpool::open(MemoryStorage::default(), baseline_limits).unwrap();
    let complete_settings = PipelineSettings {
        aggregate: AggregateSettings {
            allowed: AllowedMode::Complete,
            ..AggregateSettings::default()
        },
        throttle: ThrottleSettings {
            per_hour: 0, // disable throttling so Complete baseline records all 50k
            ..ThrottleSettings::default()
        },
    };
    let mut complete_pipe = Pipeline::new(
        identity(),
        complete_settings,
        Box::new(complete_spool),
        &complete_rec,
        [1, 2, 3, 4],
    );
    for &(app, cmd, sec) in &workload {
        let ts = ts_secs(sec);
        complete_pipe.submit(allowed_exec(app, cmd, ts), sec.cast_unsigned() * 1_000_000);
    }
    complete_pipe.flush(
        ts_secs(DAY_SECS + 60),
        (DAY_SECS.cast_unsigned() + 60) * 1_000_000,
    );
    let complete_events = drain_all_events(complete_pipe.spool_mut());
    assert_eq!(complete_events.len(), TOTAL_EVENTS);
    let complete_bytes: usize = complete_events.iter().map(|(_, _, len)| *len).sum();

    // Summary mode: 1-hour windows, 5-minute partial checkpoints, and durable
    // first-seen-ever hash full emission.
    let (summary_spool, summary_rec) =
        SegmentSpool::open(MemoryStorage::default(), baseline_limits).unwrap();
    let summary_settings = PipelineSettings {
        aggregate: AggregateSettings {
            allowed: AllowedMode::Summary,
            summary_window: Duration::from_secs(3600),
            partial_every: Duration::from_secs(5 * 60),
            ..AggregateSettings::default()
        },
        throttle: ThrottleSettings {
            per_hour: 0,
            ..ThrottleSettings::default()
        },
    };
    let tracker = SeenHashTracker::open(Box::new(MemorySeenHashStore::default()), 10_000).unwrap();
    let mut summary_pipe = Pipeline::new(
        identity(),
        summary_settings,
        Box::new(summary_spool),
        &summary_rec,
        [5, 6, 7, 8],
    )
    .with_seen_hashes(tracker);

    let mut next_tick_us = 250_000i64;
    for &(app, cmd, sec) in &workload {
        while sec * 1_000_000 >= next_tick_us {
            summary_pipe.tick(
                Timestamp::from_unix_micros(ts_secs(0).unix_micros() + next_tick_us).unwrap(),
                next_tick_us.cast_unsigned(),
            );
            next_tick_us += 250_000;
        }
        summary_pipe.submit(
            allowed_exec(app, cmd, ts_secs(sec)),
            sec.cast_unsigned() * 1_000_000,
        );
    }
    summary_pipe.flush(
        ts_secs(DAY_SECS + 3600),
        (DAY_SECS.cast_unsigned() + 3600) * 1_000_000,
    );

    let summary_events = drain_all_events(summary_pipe.spool_mut());
    let summary_bytes: usize = summary_events.iter().map(|(_, _, len)| *len).sum();

    // Exact count conservation across full first-seen events + partial + final summaries.
    // Each hash here identifies one tuple. Match each partial/final (and
    // each first sighting) to the actual timestamps in the Complete run.
    let mut by_hash = BTreeMap::<_, std::collections::VecDeque<_>>::new();
    for (_, event, _) in &complete_events {
        by_hash
            .entry(event.file.as_ref().unwrap().hashes.sha256.unwrap())
            .or_default()
            .push_back(event.ts);
    }
    let mut total_accounted = 0u64;
    let mut full_first_seen = BTreeSet::new();
    let mut partial_count = 0usize;
    let mut final_summary_count = 0usize;
    for (_, ev, _) in &summary_events {
        assert_eq!(ev.validate(), Ok(()));
        let times = by_hash
            .get_mut(&ev.file.as_ref().unwrap().hashes.sha256.unwrap())
            .unwrap();
        let (count, first, last) = ev.aggregate.as_ref().map_or((1, ev.ts, ev.ts), |a| {
            (
                usize::try_from(a.count.get()).unwrap(),
                a.first_seen,
                a.last_seen,
            )
        });
        assert_eq!(times.front(), Some(&first));
        assert_eq!(times.get(count - 1), Some(&last));
        times.drain(..count);
        if let Some(agg) = &ev.aggregate {
            assert_eq!(agg.kind, AggregateKind::Summary);
            total_accounted += agg.count.get();
            if agg.partial {
                partial_count += 1;
            } else {
                final_summary_count += 1;
            }
        } else {
            total_accounted += 1;
            let sha = ev.file.as_ref().unwrap().hashes.sha256.unwrap();
            assert!(
                full_first_seen.insert(sha),
                "each distinct hash emits full exactly once on first-seen-ever"
            );
        }
    }
    assert!(by_hash.values().all(|times| times.is_empty()));
    assert_eq!(total_accounted, TOTAL_EVENTS as u64);
    assert_eq!(
        full_first_seen.len(),
        26,
        "all 26 distinct binaries emitted full on first sighting"
    );
    assert!(
        partial_count > 100,
        "5-minute partial checkpoints must be emitted (got {partial_count})"
    );
    assert!(
        final_summary_count > 0,
        "final window summaries must be emitted"
    );

    eprintln!(
        "50k weekday Summary/Complete records={}/{} partials={partial_count} finals={final_summary_count} canonical_bytes={summary_bytes}/{complete_bytes}",
        summary_events.len(),
        complete_events.len()
    );
    volume::report(
        AllowedMode::Complete,
        complete_pipe.spool_mut(),
        ts_secs(0).unix_micros(),
        complete_bytes,
    );
    volume::report(
        AllowedMode::Summary,
        summary_pipe.spool_mut(),
        ts_secs(0).unix_micros(),
        summary_bytes,
    );
    let event_reduction_pct =
        100.0 * (1.0 - (summary_events.len() as f64 / complete_events.len() as f64));
    let byte_reduction_pct = 100.0 * (1.0 - (summary_bytes as f64 / complete_bytes as f64));
    assert!(
        event_reduction_pct >= 95.0,
        "expected >=95% event reduction, got {event_reduction_pct:.2}% ({} vs {})",
        summary_events.len(),
        complete_events.len()
    );
    assert!(
        byte_reduction_pct >= 95.0,
        "expected >=95% byte reduction, got {byte_reduction_pct:.2}% ({summary_bytes} vs {complete_bytes})"
    );
}

/// Acceptance proof #2: 7-day (168h) offline operation under a bounded spool cap
/// evicts lower-priority classes first while retaining 100% of Blocked/Security
/// events, reports every eviction in `agent.dropped`, and on reconnect replays
/// at bounded rate with priority classes interleaving immediately ahead of a
/// large allowed backlog (including handling server `Throttle`).
#[test]
fn seven_day_offline_and_priority_interleave_replay() {
    let limits = SpoolLimits {
        segment_bytes: 16 * 1024,
        max_bytes: 160 * 1024,
        soft_percent: 90,
        max_age: Duration::from_secs(30 * 24 * 60 * 60),
    };
    let (spool, rec) = SegmentSpool::open(MemoryStorage::default(), limits).unwrap();
    let settings = PipelineSettings {
        aggregate: AggregateSettings {
            allowed: AllowedMode::Complete,
            dedup_window: Duration::ZERO,
            ..AggregateSettings::default()
        },
        throttle: ThrottleSettings {
            per_hour: 0,
            ..ThrottleSettings::default()
        },
    };
    let mut pipe = Pipeline::new(identity(), settings, Box::new(spool), &rec, [9, 8, 7, 6]);

    // Simulate 7 full days (168 hours) offline: every hour produces several
    // allowed events (filling and overflowing the soft cap) plus 1 blocked event
    // every 8 hours (21 blocked events total) and 1 tamper event per day (7 total).
    let mut expected_blocked = 0usize;
    let mut expected_tamper = 0usize;
    for hour in 0..168i64 {
        let base = hour * 3600;
        for n in 0..8u8 {
            pipe.submit(
                allowed_exec(n, 0, ts_secs(base + i64::from(n))),
                base.cast_unsigned() * 1000,
            );
        }
        if hour % 8 == 0 {
            expected_blocked += 1;
            pipe.submit(
                blocked_exec(hour.cast_unsigned(), ts_secs(base + 100)),
                (base.cast_unsigned() + 100) * 1000,
            );
        }
        if hour % 24 == 0 {
            expected_tamper += 1;
            let tamper = new_event(
                EventType::AgentTamper,
                Outcome::Info,
                "tamper",
                "Integrity probe.",
                ts_secs(base + 200),
            )
            .unwrap();
            pipe.submit(tamper, (base.cast_unsigned() + 200) * 1000);
        }
        pipe.tick(ts_secs(base + 300), (base.cast_unsigned() + 300) * 1000);
    }
    pipe.flush(ts_secs(168 * 3600), 168 * 3600 * 1000);

    // Spool cap must be respected, and low-priority evictions must have occurred
    // and been explicitly reported as `agent.dropped`.
    assert!(pipe.spool_stats().bytes <= limits.max_bytes);
    assert!(
        pipe.stats().lost > 0,
        "7-day offline cap should evict allowed backlog"
    );

    // Reconnect and start rate-limited replay (200 events/s budget here so
    // multiple rounds are required to drain the backlog).
    let uploader = RecordingUploader::default();
    let mut delivery = Delivery::new(DeliverySettings {
        batch_events: 16,
        batch_bytes: 64 * 1024,
        replay_per_sec: 16,
    });

    // Pump 1 at t=0: priority classes (Security + Blocked) must upload FIRST,
    // before any bulk Allowed backlog.
    let first = delivery.pump(pipe.spool_mut(), &uploader, 0);
    assert!(!first.offline);
    let first_batches = uploader.batches();
    assert!(!first_batches.is_empty());
    assert!(
        first_batches
            .iter()
            .take(2)
            .all(|b| b.class == Class::Security || b.class == Class::Blocked),
        "priority classes must lead replay ahead of allowed backlog"
    );

    // Inject a server Throttle answer, verify delivery holds during the window,
    // then resumes cleanly afterwards.
    uploader.script([Scripted::Throttle(Duration::from_secs(10))]);
    let held = delivery.pump(pipe.spool_mut(), &uploader, 1_000_000);
    assert!(held.throttled.is_some());
    let still_held = delivery.pump(pipe.spool_mut(), &uploader, 5_000_000);
    assert!(still_held.throttled.is_some());

    // While a bulk backlog still sits in the spool, inject a fresh Blocked event
    // and verify it interleaves IMMEDIATELY on the very next unthrottled pump!
    expected_blocked += 1;
    let urgent_ts = ts_secs(169 * 3600);
    pipe.submit(blocked_exec(999_999, urgent_ts), 169 * 3600 * 1000);
    pipe.tick(urgent_ts, 169 * 3600 * 1000);

    let batches_before = uploader.batches().len();
    let resumed = delivery.pump(pipe.spool_mut(), &uploader, 12_000_000);
    assert!(resumed.throttled.is_none());
    let new_batches = &uploader.batches()[batches_before..];
    assert!(
        new_batches
            .iter()
            .any(|b| b.class == Class::Blocked && !b.events.is_empty()),
        "fresh Blocked event must interleave ahead of remaining backlog"
    );

    // Drain the rest of the backlog over simulated seconds.
    let mut mono = 13_000_000u64;
    for _ in 0..200 {
        if pipe.spool_stats().total_pending() == 0 {
            break;
        }
        delivery.pump(pipe.spool_mut(), &uploader, mono);
        mono += 1_000_000;
    }
    assert_eq!(pipe.spool_stats().total_pending(), 0);

    let all_delivered: Vec<Event> = uploader
        .batches()
        .into_iter()
        .flat_map(|b| b.events)
        .map(|r| Event::from_json(std::str::from_utf8(&r.payload).unwrap()).unwrap())
        .collect();
    let blocked_delivered = all_delivered
        .iter()
        .filter(|e| e.event_type == EventType::ExecDecision && e.outcome == Outcome::Blocked)
        .count();
    let tamper_delivered = all_delivered
        .iter()
        .filter(|e| e.event_type == EventType::AgentTamper)
        .count();
    let dropped_reports = all_delivered
        .iter()
        .filter(|e| e.event_type == EventType::AgentDropped)
        .count();

    assert_eq!(
        blocked_delivered, expected_blocked,
        "100% of Blocked events must survive 7-day offline cap eviction"
    );
    assert_eq!(
        tamper_delivered, expected_tamper,
        "100% of Security/Tamper events must survive 7-day offline cap eviction"
    );
    assert!(
        dropped_reports >= 1,
        "evictions must be explicitly reported via agent.dropped"
    );
}

/// Acceptance proof #3: Crash recovery & truncated/corrupted segment consistency,
/// including AES-256-GCM encrypted-at-rest spool (`SpoolCipher`), priority sync
/// survival, <=5-minute partial summary checkpoint bound, and hash-chain resumption.
#[test]
fn crash_recovery_truncated_segments_encrypted_spool_and_partial_bound() {
    let dir = TempDir::new("crash-encrypted");
    let protector: Arc<dyn Protector> = Arc::new(MemoryProtector::new().unwrap());
    let limits = SpoolLimits::default();

    // 1. Open encrypted spool on disk, write events with sensitive command lines
    //    plus 5-minute partial summary checkpoints, then simulate a crash!
    let cipher = SpoolCipher::open(&dir.0, Arc::clone(&protector)).unwrap();
    let (spool, rec) =
        SegmentSpool::open_encrypted(FileStorage::open(&dir.0).unwrap(), limits, cipher).unwrap();
    let settings = PipelineSettings {
        aggregate: AggregateSettings {
            allowed: AllowedMode::Summary,
            summary_window: Duration::from_secs(3600),
            partial_every: Duration::from_secs(300),
            dedup_window: Duration::ZERO,
            ..AggregateSettings::default()
        },
        throttle: ThrottleSettings::default(),
    };
    let mut pipe = Pipeline::new(identity(), settings, Box::new(spool), &rec, [4, 3, 2, 1]);

    // 10 executions in the first 5 minutes -> tick at t=300 writes a synced partial summary.
    for i in 0..10i64 {
        pipe.submit(allowed_exec(1, 0, ts_secs(i * 10)), i.cast_unsigned());
    }
    pipe.tick(ts_secs(300), 300_000_000);

    // 1 critical Blocked event (synced immediately by priority path).
    pipe.submit(blocked_exec(77, ts_secs(310)), 310_000_000);

    // 3 executions in the unsynced window after t=300 (lost on sudden power cut,
    // proving crash loss is bounded by the 5-minute partial checkpoint interval).
    for i in 0..3i64 {
        pipe.submit(
            allowed_exec(1, 0, ts_secs(320 + i * 5)),
            (320 + i).cast_unsigned(),
        );
    }
    drop(pipe); // Simulate abrupt crash (no flush() called!)

    // Verify raw segment files on disk do NOT contain plaintext JSON or paths!
    let mut seg_paths = Vec::new();
    for entry in std::fs::read_dir(&dir.0).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("seg") {
            let raw = std::fs::read(&path).unwrap();
            assert!(
                !raw.windows(b"VendorApp1".len()).any(|w| w == b"VendorApp1"),
                "encrypted spool segment must not contain plaintext paths"
            );
            assert!(
                !raw.windows(b"payload_77".len()).any(|w| w == b"payload_77"),
                "encrypted spool segment must not contain plaintext blocked payload"
            );
            seg_paths.push(path);
        }
    }
    assert!(!seg_paths.is_empty());

    // Append a torn tail + tamper-forged encrypted record (valid CRC-32C framing
    // wrapping corrupted ciphertext) to the blocked segment!
    let blocked_seg = dir.0.join("blocked-00000000000000000001.seg");
    let mut bytes = std::fs::read(&blocked_seg).unwrap();
    let good_len = bytes.len();
    let forged = StoredRecord {
        seq: 2,
        class: Class::Blocked,
        time: ts_secs(350).unix_micros(),
        chain: [0xaa; 32],
        payload: b"not-valid-aes-gcm-ciphertext".to_vec(),
    };
    encode(&forged, &mut bytes).unwrap();
    std::fs::write(&blocked_seg, &bytes).unwrap();

    // Reopen encrypted spool with the persisted keyring: tampered record must
    // be truncated and reported in `recovery.damaged`, while synced events survive!
    let cipher2 = SpoolCipher::open(&dir.0, Arc::clone(&protector)).unwrap();
    let (mut spool2, rec2) =
        SegmentSpool::open_encrypted(FileStorage::open(&dir.0).unwrap(), limits, cipher2).unwrap();
    assert_eq!(
        rec2.damaged.len(),
        1,
        "forged encrypted record must be caught and cut"
    );
    assert_eq!(std::fs::read(&blocked_seg).unwrap().len(), good_len);

    // Synced partial summary (count == 10) AND synced Blocked event (seq == 1) survived!
    let recovered_events = drain_all_events(&mut spool2);
    assert_eq!(recovered_events.len(), 2);
    assert_eq!(
        recovered_events[0]
            .1
            .aggregate
            .as_ref()
            .unwrap()
            .count
            .get(),
        10
    );
    assert!(recovered_events[0].1.aggregate.as_ref().unwrap().partial);
    assert_eq!(recovered_events[1].1.outcome, Outcome::Blocked);

    // Continuing the pipeline reports the corruption as `agent.dropped` and
    // continues the hash chain seamlessly from seq 2!
    let mut pipe2 = Pipeline::new(identity(), settings, Box::new(spool2), &rec2, [7, 7, 7, 7]);
    pipe2.tick(ts_secs(400), 400_000_000);
    let all_after = drain_all_events(pipe2.spool_mut());
    assert_eq!(all_after.len(), 3);
    assert_eq!(all_after[2].1.event_type, EventType::AgentDropped);
    assert_eq!(all_after[2].1.seq, 2);
    let chain_events: Vec<Event> = all_after.into_iter().map(|(_, e, _)| e).collect();
    assert!(
        chain::verify(None, &chain_events),
        "recovered + continued hash chain must verify"
    );

    // 2. Systematic truncation check across every single byte offset of a 4-record segment.
    let mut raw_seg = MAGIC.to_vec();
    let mut boundaries = BTreeSet::new();
    boundaries.insert(raw_seg.len());
    for seq in 0..4u64 {
        let r = StoredRecord {
            seq,
            class: Class::Info,
            time: ts_secs(seq.cast_signed()).unix_micros(),
            chain: [u8::try_from(seq).unwrap(); 32],
            payload: format!("{{\"seq\":{seq}}}").into_bytes(),
        };
        encode(&r, &mut raw_seg).unwrap();
        boundaries.insert(raw_seg.len());
    }
    for cut in 0..raw_seg.len() {
        let mut mem = MemoryStorage::default();
        let id = SegmentId {
            class: Class::Info,
            first_seq: 0,
        };
        mem.create(id, &raw_seg[..cut]).unwrap();
        mem.sync(id).unwrap();
        let (mut sp, r) = SegmentSpool::open(mem, SpoolLimits::default()).unwrap();
        let kept = sp.pending(Class::Info, None, 10, usize::MAX).unwrap();
        // Kept records are always a strict contiguous prefix 0..k; any cut
        // mid-record (not on a record boundary) is reported in `damaged`.
        for (i, rec) in kept.iter().enumerate() {
            assert_eq!(rec.seq, i as u64);
        }
        if cut > MAGIC.len() && !boundaries.contains(&cut) {
            assert!(
                !r.damaged.is_empty(),
                "mid-record cut at {cut} must report damage"
            );
        } else if boundaries.contains(&cut) {
            assert!(
                r.damaged.is_empty(),
                "exact record boundary at {cut} should be clean"
            );
        }
    }
}

/// Acceptance proof #4: High-rate burst throughput (5,000+ events/s) through
/// `Intake` -> `Pipeline` -> `SegmentSpool` with zero drops under normal budget
/// and an intact verified hash chain.
#[test]
fn high_rate_burst_exceeds_5k_events_per_second_with_zero_drops() {
    const BURST_EVENTS: usize = 6_000;

    let (tx, rx) = intake::channel(intake::PRIORITY_CAPACITY, 16_384);
    let (spool, rec) =
        SegmentSpool::open(MemoryStorage::default(), SpoolLimits::default()).unwrap();
    let settings = PipelineSettings {
        aggregate: AggregateSettings {
            allowed: AllowedMode::Summary,
            ..AggregateSettings::default()
        },
        throttle: ThrottleSettings::default(), // default 50,000 events/hr normal budget
    };
    let mut pipe = Pipeline::new(identity(), settings, Box::new(spool), &rec, [2, 4, 6, 8]);

    let prebuilt: Vec<Event> = (0..BURST_EVENTS)
        .map(|i| {
            // 100 distinct apps firing in a 1-second burst at 6,000 events/s
            allowed_exec(
                u8::try_from(i % 100).unwrap(),
                u8::try_from(i % 3).unwrap(),
                ts_secs(100),
            )
        })
        .collect();

    let start = Instant::now();
    for ev in prebuilt {
        assert!(
            tx.offer(ev),
            "intake queue must accept 6k burst without dropping"
        );
    }
    let mut drained = 0usize;
    while let Some(ev) = rx.recv(Duration::ZERO) {
        pipe.submit(ev, drained as u64);
        drained += 1;
    }
    pipe.flush(ts_secs(3800), 3_800_000_000);
    let elapsed = start.elapsed();

    assert_eq!(drained, BURST_EVENTS);
    assert!(
        rx.take_refused().is_empty(),
        "no intake refusals under 6k burst"
    );
    assert_eq!(pipe.stats().lost, 0, "zero drops allowed in normal budget");

    let rate = BURST_EVENTS as f64 / elapsed.as_secs_f64().max(1e-6);
    assert!(
        rate >= 5_000.0,
        "pipeline burst throughput must exceed 5,000 events/s (measured {rate:.0} events/s over {elapsed:?})"
    );

    let spooled = drain_all_events(pipe.spool_mut());
    let total_sum: u64 = spooled
        .iter()
        .map(|(_, e, _)| e.aggregate.as_ref().map_or(1, |a| a.count.get()))
        .sum();
    assert_eq!(total_sum, BURST_EVENTS as u64);
    let events: Vec<Event> = spooled.into_iter().map(|(_, e, _)| e).collect();
    assert!(chain::verify(None, &events));
}

/// Acceptance proof #5: End-to-end verification of `ServerCorrected` stamping
/// (>2 min skew), Windows OS time-service drift via `MockTimeSync` (>5s),
/// policy-delivered AND/OR exclusion filters + redaction, rotating `FileSink`,
/// and signed `ChainReset` verification.
#[test]
fn time_sync_policy_filters_file_sink_and_chain_reset_end_to_end() {
    let dir = TempDir::new("e2e-features");
    let sink_dir = dir.0.join("sink");
    let sink = Arc::new(
        FileSink::open(FileSinkConfig {
            dir: sink_dir.clone(),
            max_files: 4,
            max_file_bytes: 2048,
        })
        .unwrap(),
    );

    let (spool, rec) =
        SegmentSpool::open(FileStorage::open(&dir.0).unwrap(), SpoolLimits::default()).unwrap();
    let seen =
        SeenHashTracker::open(Box::new(FileSeenHashStore::open(&dir.0).unwrap()), 1000).unwrap();
    let mut pipe = Pipeline::new(
        identity(),
        PipelineSettings::default(),
        Box::new(spool),
        &rec,
        [1, 1, 1, 1],
    )
    .with_seen_hashes(seen)
    .with_local_sink(
        Arc::clone(&sink) as Arc<dyn palisade_agent::pipeline::file_sink::LocalEventSink>
    );

    // 1. Emit signed ChainReset at chain init (seq 0) and verify signature.
    let (leaf_key, _) = LeafKey::generate().unwrap();
    pipe.emit_chain_reset("reinstall", Some(42), &leaf_key, ts_secs(10), 10)
        .unwrap();

    // 2. Server time skew of +3 minutes (180s > 2 min, <= 5 min):
    //    `clock_synced` stays `true`, while `time_source = ServerCorrected` and
    //    `local_ts` holds the original local timestamp!
    let local_now = ts_secs(1000);
    let server_now = ts_secs(820); // local is +180s ahead of server
    let state = pipe.apply_server_time(local_now, server_now, 100);
    assert!(state.synced);
    assert_eq!(state.skew_ms, Some(180_000));

    let blocked = blocked_exec(1, local_now);
    pipe.submit(blocked, 101);

    // 3. OS time-service drift > 5 seconds via MockTimeSync emits `agent.clock_unsynced`.
    let mock_ts = MockTimeSync::new(TimeSyncStatus {
        synced: true,
        drift_ms: Some(12_500),
        source: Some("time.windows.com".into()),
    });
    let status = mock_ts.status().unwrap();
    assert!(!pipe.apply_os_time_sync(&status, ts_secs(1010), 102));

    // 4. Policy-delivered EventSettings: AND/OR exclusion filter, ignore_filters
    //    bypass, username hashing, and custom cmdline redaction.
    let bypass_rule =
        RuleId(Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 9]).unwrap());
    let doc = PolicyDocument {
        schema_version: SchemaVersion::new(1, 0, 0),
        policy: Policy {
            id: PolicyId(
                Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]).unwrap(),
            ),
            name: "event-filter-test".into(),
            description: None,
            revision: 1,
            precedence_model: Default::default(),
            precedence_options: Default::default(),
            mode: Mode::Enforce,
            mode_options: Default::default(),
            settings: PolicySettings {
                events: Some(EventSettings {
                    allowed_mode: Some(AllowedEventsMode::Complete),
                    first_seen_ever_full: false,
                    summary_window_secs: Some(3600),
                    block_dedup_window_secs: Some(0),
                    disabled_types: Vec::new(),
                    excluded_extensions: vec![".tmp".into()],
                    exclude_filters: vec![EventFilterExpr::All(vec![
                        EventFilterExpr::Predicate(EventFieldPredicate {
                            field: "user.name".into(),
                            op: EventFilterOp::Equals,
                            value: "svc_noise".into(),
                        }),
                        EventFilterExpr::Any(vec![
                            EventFilterExpr::Predicate(EventFieldPredicate {
                                field: "file.path".into(),
                                op: EventFilterOp::EndsWith,
                                value: "\\helper.exe".into(),
                            }),
                            EventFilterExpr::Predicate(EventFieldPredicate {
                                field: "process.cmdline".into(),
                                op: EventFilterOp::Contains,
                                value: "--health-ping".into(),
                            }),
                        ]),
                    ])],
                    ignore_filters_rules: vec![bypass_rule],
                    redact_cmdline_patterns: vec![r"(?i)api_secret=\S+".into()],
                    hash_usernames: true,
                    drop_fields: vec!["host.fqdn".into()],
                }),
                ..PolicySettings::default()
            },
            unknown: Default::default(),
            governance: Default::default(),
            perf: Default::default(),
            exclusions: Default::default(),
            rule_sets: Vec::new(),
            scope: None,
            rule_set_scopes: Vec::new(),
            location_profiles: Vec::new(),
            confirm_permit_all: None,
            metadata: Default::default(),
        },
        rule_sets: Vec::new(),
    };
    pipe.apply_policy(&doc, "tenant-salt".into(), ts_secs(1020), 103);

    // Matching AND/OR exclusion filter on an Allowed event -> DROPPED!
    let mut noisy = allowed_exec(5, 0, ts_secs(1030));
    noisy.user = Some(User {
        name: Name::new("svc_noise").ok(),
        ..User::default()
    });
    noisy.file.as_mut().unwrap().path = LongText::new("C:\\Tools\\helper.exe").ok();
    pipe.submit(noisy.clone(), 104);

    // Same event with `ignore_filters_rules` matching -> KEPT!
    let mut bypassed = noisy.clone();
    bypassed.policy = Some(PolicyRef {
        rule_id: Some(bypass_rule),
        ..PolicyRef::default()
    });
    bypassed.process.as_mut().unwrap().cmdline =
        LongText::new("helper.exe api_secret=TOPSECRET123").ok();
    pipe.submit(bypassed, 105);

    // Same path/user on a BLOCKED event -> NEVER dropped (security invariant)!
    let mut blocked_noisy = noisy;
    blocked_noisy.outcome = Outcome::Blocked;
    pipe.submit(blocked_noisy, 106);

    pipe.flush(ts_secs(1050), 107);

    let events = drain_all_events(pipe.spool_mut());
    // Expected:
    //   seq 0: agent.chain_reset (signed)
    //   seq 1: blocked_exec(1) with time_source=ServerCorrected, local_ts=1000, ts=820
    //   seq 2: agent.clock_unsynced (from MockTimeSync 12.5s drift)
    //   seq 3: bypassed allowed event (redacted secret, hashed username, dropped fqdn)
    //   seq 4: blocked_noisy (never dropped despite matching exclude_filters)
    assert_eq!(
        events.len(),
        5,
        "got {:?}",
        events
            .iter()
            .map(|(_, e, _)| (e.seq, e.event_type, e.outcome))
            .collect::<Vec<_>>()
    );
    assert_eq!(pipe.stats().filtered, 1);

    // Verify signed ChainReset at seq 0.
    let reset_ev = &events[0].1;
    assert_eq!(reset_ev.event_type, EventType::AgentChainReset);
    let reset = reset_ev
        .agent
        .as_ref()
        .unwrap()
        .chain_reset
        .as_ref()
        .unwrap();
    assert!(reset.verify(
        leaf_key.public_key(),
        reset_ev.tenant_id,
        reset_ev.host.id,
        reset_ev.seq,
        reset_ev.ts,
    ));

    // Verify ServerCorrected stamping at seq 1.
    let corrected_ev = &events[1].1;
    assert_eq!(corrected_ev.time_source, Some(TimeSource::ServerCorrected));
    assert_eq!(corrected_ev.local_ts, Some(local_now));
    assert_eq!(corrected_ev.ts, server_now);

    // Verify OS drift alert at seq 2.
    assert_eq!(events[2].1.event_type, EventType::AgentClockUnsynced);

    // Verify redaction, username hashing, and drop_fields at seq 3.
    let kept_bypass = &events[3].1;
    let cmd = kept_bypass
        .process
        .as_ref()
        .unwrap()
        .cmdline
        .as_ref()
        .unwrap()
        .as_str();
    assert!(
        !cmd.contains("TOPSECRET123"),
        "custom cmdline redaction must strip secret"
    );
    let uname = kept_bypass
        .user
        .as_ref()
        .unwrap()
        .name
        .as_ref()
        .unwrap()
        .as_str();
    assert!(
        uname.starts_with("sha256:"),
        "username must be pseudonymised"
    );
    assert!(kept_bypass.host.fqdn.is_none(), "host.fqdn must be dropped");

    // Verify security invariant at seq 4.
    assert_eq!(events[4].1.outcome, Outcome::Blocked);

    // Verify full chain integrity & FileSink mirror!
    let plain_events: Vec<Event> = events.iter().map(|(_, e, _)| e.clone()).collect();
    assert!(chain::verify(None, &plain_events));

    drop(pipe); // Give the optional mirror its bounded shutdown drain.
    let sink_stats = sink.stats();
    assert_eq!(sink_stats.events_written, 5);
    assert!(
        sink_stats.rotations >= 1,
        "2048-byte cap should rotate across 5 JSON events"
    );
    let mut mirrored = Vec::new();
    for index in (0..=usize::try_from(sink_stats.rotations).unwrap()).rev() {
        let text = std::fs::read_to_string(FileSink::path(&sink_dir, index)).unwrap();
        for line in text.lines() {
            mirrored.push(Event::from_json(line).unwrap());
        }
    }
    assert_eq!(mirrored, plain_events);
}
