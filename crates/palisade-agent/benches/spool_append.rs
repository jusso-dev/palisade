//! Benchmarks for event spool append throughput (`SegmentSpool`, #65).
//!
//! ```sh
//! cargo bench -p palisade-agent --bench spool_append
//! ```
//!
//! Measures [`palisade_agent::pipeline::spool::SegmentSpool::append`] over
//! [`palisade_agent::pipeline::storage::MemoryStorage`] across representative
//! event payload sizes (256 B, 1 KiB, and 4 KiB), including CRC32C framing,
//! segment rotation, and periodic `sync`.

#![allow(missing_docs)]
#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use palisade_agent::pipeline::segment::{Class, StoredRecord};
use palisade_agent::pipeline::spool::{SegmentSpool, Spool, SpoolLimits};
use palisade_agent::pipeline::storage::MemoryStorage;

const T0: i64 = 1_795_564_800_000_000;
const BATCH_RECORDS: u64 = 256;

fn make_records(count: u64, payload_len: usize) -> Vec<StoredRecord> {
    (1..=count)
        .map(|seq| StoredRecord {
            seq,
            class: match seq % 4 {
                0 => Class::Blocked,
                1 => Class::Allowed,
                2 => Class::Audit,
                _ => Class::Info,
            },
            time: T0 + i64::try_from(seq).unwrap(),
            chain: [(seq % 251) as u8; 32],
            payload: vec![b'e'; payload_len],
        })
        .collect()
}

fn spool_append(c: &mut Criterion) {
    let limits = SpoolLimits {
        segment_bytes: 256 * 1024,
        max_bytes: 32 * 1024 * 1024,
        ..SpoolLimits::default()
    };

    let mut group = c.benchmark_group("spool_append_batch_256");
    for (label, payload_len) in [("256b", 256usize), ("1kib", 1_024), ("4kib", 4_096)] {
        let records = make_records(BATCH_RECORDS, payload_len);
        let total_bytes: u64 = records.iter().map(|r| r.encoded_len() as u64).sum();
        group.throughput(Throughput::Bytes(total_bytes));
        group.bench_function(label, |b| {
            b.iter_batched(
                || {
                    let (spool, _) = SegmentSpool::open(MemoryStorage::default(), limits).unwrap();
                    (spool, records.clone())
                },
                |(mut spool, batch)| {
                    for rec in batch {
                        let res = spool.append(black_box(rec)).unwrap();
                        black_box(res.stored);
                    }
                    spool.sync().unwrap();
                    black_box(spool.stats().bytes)
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, spool_append);
criterion_main!(benches);
