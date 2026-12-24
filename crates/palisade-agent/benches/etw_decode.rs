//! Benchmarks for ETW kernel-process record decoding and process-monitor
//! ingestion throughput (#65).
//!
//! ```sh
//! cargo bench -p palisade-agent --bench etw_decode
//! ```
//!
//! Exercises [`palisade_agent::telemetry::kernel::decode`] on representative
//! synthetic `ProcessStart` (v4), `ProcessStop` (v2), and `ImageLoad` (v0)
//! records, as well as a mixed workload matching #65's reference server ratio
//! (1 process start + 1 process stop + 10 image loads per burst) through both
//! the decoder and [`palisade_agent::telemetry::monitor::ProcessMonitor`].

#![allow(missing_docs)]
#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use palisade_agent::telemetry::kernel::{
    ImageEvent, ProcessStart, ProcessStop, RawEvent, decode, encode,
};
use palisade_agent::telemetry::monitor::{MonitorSettings, NoEnrichment, ProcessMonitor};
use palisade_agent::telemetry::output::{Counters, DiscardSink};
use palisade_agent::telemetry::tree::ProcessTree;
use palisade_core::path::VolumeMap;
use palisade_core::platform::{Elevation, IntegrityLevel, UtcTime};

const BASE_UTC: UtcTime = UtcTime(1_795_564_800_000_000);

fn sample_start(pid: u32) -> RawEvent {
    let ts = encode::filetime(BASE_UTC);
    let start = ProcessStart {
        pid,
        sequence: Some(u64::from(pid)),
        created: BASE_UTC,
        logged: BASE_UTC,
        parent_pid: 4,
        parent_sequence: Some(1),
        session_id: 1,
        user_sid: None,
        flags: Some(0x10),
        elevation: Some(Elevation::Limited),
        elevated: Some(false),
        integrity: Some(IntegrityLevel::Medium),
        image_name: r"\Device\HarddiskVolume3\Program Files\Example\app.exe".to_owned(),
        image_checksum: Some(0x1234_5678),
        time_date_stamp: Some(0x6500_0000),
        package_full_name: Some(String::new()),
        package_app_id: Some(String::new()),
        security_mitigations: Some(0),
        creator_pid: 4,
    };
    encode::process_start(&start, 4, ts)
}

fn sample_stop(pid: u32) -> RawEvent {
    let exit_utc = UtcTime(BASE_UTC.0 + 5_000_000);
    let ts = encode::filetime(exit_utc);
    let stop = ProcessStop {
        pid,
        sequence: Some(u64::from(pid)),
        created: BASE_UTC,
        exited: exit_utc,
        exit_code: 0,
        image_name: "app.exe".to_owned(),
    };
    encode::process_stop(&stop, 2, ts)
}

fn sample_image_load(pid: u32, idx: u64) -> RawEvent {
    let image = ImageEvent {
        pid,
        base: 0x0000_7ff0_0000_0000 + idx * 0x100_000,
        size: 0x4_0000,
        checksum: 0xabcd_0000 + idx as u32,
        time_date_stamp: 0x6500_0000,
        default_base: 0x0000_7ff0_0000_0000,
        image_name: format!(r"\Device\HarddiskVolume3\Windows\System32\mod{idx}.dll"),
        timestamp: BASE_UTC,
    };
    encode::image_load(&image, 8)
}

fn etw_record_decode(c: &mut Criterion) {
    let start = sample_start(4000);
    let stop = sample_stop(4000);
    let image = sample_image_load(4000, 0);
    assert!(decode(&start).is_ok());
    assert!(decode(&stop).is_ok());
    assert!(decode(&image).is_ok());

    let mut group = c.benchmark_group("etw_decode");
    group.throughput(Throughput::Elements(1));
    group.bench_function("process_start_v4", |b| {
        b.iter(|| black_box(decode(black_box(&start)).unwrap()));
    });
    group.bench_function("process_stop_v2", |b| {
        b.iter(|| black_box(decode(black_box(&stop)).unwrap()));
    });
    group.bench_function("image_load_v0", |b| {
        b.iter(|| black_box(decode(black_box(&image)).unwrap()));
    });
    group.finish();

    // Mixed burst matching 1 process start : 10 image loads : 1 process stop
    // across 100 processes (1,200 records total).
    let mut batch = Vec::with_capacity(1_200);
    for p in 0..100u32 {
        let pid = 5_000 + p * 4;
        batch.push(sample_start(pid));
        for m in 0..10u64 {
            batch.push(sample_image_load(pid, m));
        }
        batch.push(sample_stop(pid));
    }

    let mut burst = c.benchmark_group("etw_burst_1200");
    burst.throughput(Throughput::Elements(batch.len() as u64));
    burst.bench_function("decode_only", |b| {
        b.iter(|| {
            let mut ok = 0u64;
            for raw in black_box(&batch) {
                if decode(raw).is_ok() {
                    ok += 1;
                }
            }
            black_box(ok)
        });
    });

    let settings = MonitorSettings::default();
    let mut volumes = VolumeMap::new();
    volumes.insert(r"\Device\HarddiskVolume3", 'C');
    burst.bench_function("monitor_handle", |b| {
        b.iter(|| {
            let mut monitor = ProcessMonitor::new(
                ProcessTree::new(2_048, Duration::from_secs(60)),
                settings.clone(),
                volumes.clone(),
                DiscardSink,
                Arc::new(Counters::default()),
            );
            for raw in black_box(&batch) {
                monitor.handle(raw, &NoEnrichment);
            }
            black_box(monitor.tree().len())
        });
    });
    burst.finish();
}

criterion_group!(benches, etw_record_decode);
criterion_main!(benches);
