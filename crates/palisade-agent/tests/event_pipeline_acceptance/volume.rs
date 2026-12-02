//! Measure the same stored bytes at the normal upload cadence and on reconnect.
use std::collections::BTreeMap;

use palisade_agent::pipeline::aggregate::AllowedMode;
use palisade_agent::pipeline::segment::Class;
use palisade_agent::pipeline::spool::{SegmentSpool, Spool, SpoolLimits};
use palisade_agent::pipeline::storage::MemoryStorage;
use palisade_agent::pipeline::upload::{Batch, Delivery, DeliverySettings, RecordingUploader};
use palisade_policy::model::CommsSettings;
use palisade_proto::comms::{compression, ingest};

#[derive(Debug, Default)]
struct BodyBytes {
    requests: usize,
    rows: usize,
    canonical: usize,
    clear: usize,
    legacy: usize,
    chain_v1: usize,
}

fn measure(batches: &[Batch], expected_bytes: usize) -> BTreeMap<Class, BodyBytes> {
    let mut by_class = BTreeMap::<_, BodyBytes>::new();
    for batch in batches {
        let clear = ingest::write_batch(batch.events.iter().map(|r| r.payload.as_slice()));
        let encoded = compression::encode(&clear, ingest::MAX_EVENTS_BODY);
        if let Some(bytes) = &encoded {
            assert_eq!(
                compression::decode(bytes, ingest::MAX_EVENTS_BODY).unwrap(),
                clear
            );
        }
        let legacy = encoded.as_ref().map_or(clear.len(), Vec::len);
        let payloads: Vec<_> = batch
            .events
            .iter()
            .map(|record| record.payload.as_slice())
            .collect();
        let compact = (batch.class == Class::Summary)
            .then(|| ingest::summary_chain::encode(&payloads))
            .flatten();
        let negotiated = compact.map_or(legacy, |compact| {
            let wire = compression::encode(&compact, ingest::MAX_EVENTS_BODY);
            let size = wire.as_ref().map_or(compact.len(), Vec::len);
            let received = wire.map_or(compact, |bytes| {
                compression::decode(&bytes, ingest::MAX_EVENTS_BODY).unwrap()
            });
            assert_eq!(ingest::summary_chain::expand(&received).unwrap(), clear);
            size
        });
        let meter = by_class.entry(batch.class).or_default();
        meter.requests += 1;
        meter.rows += batch.events.len();
        meter.canonical += batch.bytes();
        meter.clear += clear.len();
        meter.legacy += legacy;
        meter.chain_v1 += negotiated;
    }
    assert_eq!(
        by_class.values().map(|m| m.canonical).sum::<usize>(),
        expected_bytes
    );
    for (class, meter) in &by_class {
        if *class == Class::Summary {
            assert!(meter.chain_v1 < meter.legacy, "{meter:?}");
        } else {
            assert_eq!(meter.chain_v1, meter.legacy);
        }
    }
    by_class
}

pub(super) fn report(mode: AllowedMode, spool: &mut dyn Spool, start: i64, expected_bytes: usize) {
    let mut delivery = Delivery::new(DeliverySettings::default());
    let capture = RecordingUploader::default();
    let mut now = 0;
    while spool.stats().total_pending() > 0 {
        let result = delivery.pump(spool, &capture, now);
        assert!(!result.acked.is_empty(), "{result:?}");
        now += 1_000_000;
    }
    let batches = capture.batches();
    eprintln!(
        "{mode:?} backlog upload bodies {:?}",
        measure(&batches, expected_bytes)
    );
    drop(capture);

    // The stored time on this chronological fixture is the actual append time,
    // including the timer tick that emitted each partial. At each 30s boundary
    // send all records available through that instant, just as a connected pump can.
    let mut records: Vec<_> = batches.into_iter().flat_map(|b| b.events).collect();
    records.sort_unstable_by_key(|r| r.seq);
    let mut delivery = Delivery::new(DeliverySettings::default());
    let capture = RecordingUploader::default();
    let interval = u64::from(CommsSettings::default().event_upload_interval_s) * 1_000_000;
    let mut next = interval;
    let (mut online, _) =
        SegmentSpool::open(MemoryStorage::default(), SpoolLimits::default()).unwrap();
    for record in records {
        let elapsed = u64::try_from(record.time - start).unwrap();
        while next < elapsed {
            delivery.pump(&mut online, &capture, next);
            next += interval;
        }
        assert!(online.append(record).unwrap().stored);
    }
    delivery.pump(&mut online, &capture, next);
    assert_eq!(online.stats().total_pending(), 0);
    eprintln!(
        "{mode:?} online upload bodies {:?}",
        measure(&capture.batches(), expected_bytes)
    );
}
