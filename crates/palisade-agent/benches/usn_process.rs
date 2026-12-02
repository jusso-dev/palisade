//! Benchmarks for USN change-journal decoding and inventory change-coalescing
//! throughput (#65).
//!
//! ```sh
//! cargo bench -p palisade-agent --bench usn_process
//! ```
//!
//! Measures both stages of USN record processing:
//! 1. Parsing raw `USN_RECORD_V3` batches from `FSCTL_READ_USN_JOURNAL` via
//!    [`palisade_fileid::fsctx::ntfs::parse_read_journal`].
//! 2. Coalescing and applying the resulting [`Change`] events through
//!    [`palisade_agent::inventory::track::Coalescer`] and
//!    [`palisade_agent::inventory::track::apply`] into an in-memory
//!    [`MemoryStore`].

#![allow(missing_docs)]
#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use palisade_agent::inventory::entry::EntryKey;
use palisade_agent::inventory::store::MemoryStore;
use palisade_agent::inventory::track::{
    COALESCE_WINDOW, Change, ChangeFlags, Coalescer, apply, invalidate,
};
use palisade_core::platform::{MonotonicTime, UtcTime};
use palisade_fileid::fsctx::ntfs::{parse_read_journal, reason};

const RECORD_COUNT: usize = 512;
const NOW_UTC: UtcTime = UtcTime(1_795_564_800_000_000);

fn build_usn_v3_record(file_id: u64, parent_id: u64, usn: i64, flags: u32, name: &str) -> Vec<u8> {
    const HEADER: usize = 76;
    const REST: usize = 40;
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut r = vec![0_u8; HEADER];
    r[4..6].copy_from_slice(&3_u16.to_le_bytes());
    r[8..16].copy_from_slice(&file_id.to_le_bytes());
    r[24..32].copy_from_slice(&parent_id.to_le_bytes());
    r[REST..REST + 8].copy_from_slice(&usn.to_le_bytes());
    r[REST + 8..REST + 16].copy_from_slice(&133_000_000_000_000_000_i64.to_le_bytes());
    r[REST + 16..REST + 20].copy_from_slice(&flags.to_le_bytes());
    r[REST + 28..REST + 32].copy_from_slice(&0x20_u32.to_le_bytes());
    r[REST + 32..REST + 34].copy_from_slice(&u16::try_from(units.len() * 2).unwrap().to_le_bytes());
    r[REST + 34..REST + 36].copy_from_slice(&u16::try_from(HEADER).unwrap().to_le_bytes());
    for u in units {
        r.extend_from_slice(&u.to_le_bytes());
    }
    while !r.len().is_multiple_of(8) {
        r.push(0);
    }
    let len = u32::try_from(r.len()).unwrap();
    r[..4].copy_from_slice(&len.to_le_bytes());
    r
}

fn build_journal_buffer(count: usize) -> Vec<u8> {
    let mut buf = (i64::try_from(count).unwrap() * 128).to_le_bytes().to_vec();
    for i in 0..count {
        // 4 records per logical file (create, write, write, close) simulating
        // realistic build/installer churn before coalescing.
        let file_slot = (i / 4) as u64 + 1;
        let flags = match i % 4 {
            0 => reason::FILE_CREATE,
            1 | 2 => reason::DATA_EXTEND | reason::DATA_OVERWRITE,
            _ => reason::CLOSE,
        };
        let name = format!("module_{file_slot:04}.dll");
        buf.extend_from_slice(&build_usn_v3_record(
            file_slot,
            100,
            (i64::try_from(i).unwrap() + 1) * 128,
            flags,
            &name,
        ));
    }
    buf
}

fn map_reason(r: u32) -> ChangeFlags {
    let mut out = ChangeFlags::NONE;
    if r & reason::FILE_CREATE != 0 {
        out = out | ChangeFlags::CREATED;
    }
    if r & reason::CONTENT != 0 {
        out = out | ChangeFlags::CONTENT;
    }
    if r & reason::CLOSE != 0 {
        out = out | ChangeFlags::CLOSED;
    }
    if r & reason::FILE_DELETE != 0 {
        out = out | ChangeFlags::DELETED;
    }
    out
}

fn usn_processing(c: &mut Criterion) {
    let raw_journal = build_journal_buffer(RECORD_COUNT);
    let (next_usn, parsed) = parse_read_journal(&raw_journal).unwrap();
    assert_eq!(parsed.len(), RECORD_COUNT);
    assert!(next_usn > 0);

    let mut parse_group = c.benchmark_group("usn_parse_512");
    parse_group.throughput(Throughput::Elements(RECORD_COUNT as u64));
    parse_group.bench_function("parse_read_journal_v3", |b| {
        b.iter(|| black_box(parse_read_journal(black_box(&raw_journal)).unwrap()));
    });
    parse_group.finish();

    let changes: Vec<Change> = parsed
        .iter()
        .map(|rec| Change {
            key: EntryKey {
                volume_serial: 0xC001,
                file_id: rec.file_reference,
            },
            flags: map_reason(rec.reason),
            directory: rec.is_directory(),
            path: Some(format!(r"C:\Program Files\Example\{}", rec.name)),
        })
        .collect();
    let release_at = MonotonicTime(u64::try_from(COALESCE_WINDOW.as_micros()).unwrap() + 1);

    let mut coalesce_group = c.benchmark_group("usn_coalesce_and_apply_512");
    coalesce_group.throughput(Throughput::Elements(changes.len() as u64));
    coalesce_group.bench_function("coalesce_and_apply", |b| {
        b.iter_batched(
            || {
                (
                    Coalescer::default(),
                    MemoryStore::default(),
                    changes.clone(),
                )
            },
            |(mut coalescer, mut store, batch)| {
                for change in batch {
                    let key = change.key;
                    let inv = coalescer.push(change, MonotonicTime(0));
                    invalidate(&mut store, &key, inv).unwrap();
                }
                let ready = coalescer.ready(release_at);
                let mut applied = 0usize;
                for item in &ready {
                    let _ = black_box(apply(&mut store, item, NOW_UTC).unwrap());
                    applied += 1;
                }
                black_box(applied)
            },
            BatchSize::SmallInput,
        );
    });
    coalesce_group.finish();
}

criterion_group!(benches, usn_processing);
criterion_main!(benches);
