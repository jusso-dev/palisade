//! Exit without running destructors at the summary spool and acknowledgement boundaries.

use std::path::Path;
use std::process::Command;

use super::*;
use palisade_proto::comms::ingest::{self, summary_chain};

fn writer(dir: &Path, cut: &str) {
    let (spool, rec) =
        SegmentSpool::open(FileStorage::open(dir).unwrap(), SpoolLimits::default()).unwrap();
    let mut pipe = Pipeline::new(
        identity(),
        PipelineSettings::default(),
        Box::new(spool),
        &rec,
        [1; 4],
    );
    for sec in [0, 10, 20] {
        for app in 0..4 {
            pipe.submit(
                allowed_exec(app, 0, ts_secs(sec)),
                sec.cast_unsigned() * 1_000_000,
            );
        }
    }
    pipe.tick(ts_secs(300), 300_000_000);
    if cut == "checkpoint" {
        std::process::exit(73);
    }
    for app in 0..4 {
        pipe.submit(allowed_exec(app, 1, ts_secs(301)), 301_000_000);
    }
    pipe.tick(ts_secs(3600), 3_600_000_000);
    let spool = pipe.spool_mut();
    let rows = spool
        .pending(Class::Summary, None, 100, usize::MAX)
        .unwrap();
    let payloads: Vec<_> = rows.iter().map(|r| r.payload.as_slice()).collect();
    // Independent receiver's witness of the exact issued batch before the local ack.
    let wire = summary_chain::encode(&payloads).unwrap();
    let clear = summary_chain::expand(&wire).unwrap();
    std::fs::write(dir.join("received.json"), clear).unwrap();
    if cut == "prefix" || cut == "retired" {
        let through = if cut == "prefix" { 2 } else { 7 };
        spool.ack(Class::Summary, through).unwrap();
        spool.sync().unwrap();
    }
    std::process::exit(73);
}

#[test]
fn issued_summaries_survive_process_exit_and_prefix_ack() {
    const DIR: &str = "PALISADE_SUMMARY_RESTART_DIR";
    if let Some(dir) = std::env::var_os(DIR) {
        writer(
            Path::new(&dir),
            &std::env::var("PALISADE_SUMMARY_CUT").unwrap(),
        );
        unreachable!();
    }
    for (cut, retired) in [
        ("checkpoint", 0),
        ("issued", 0),
        ("prefix", 3),
        ("retired", 8),
    ] {
        let dir = TempDir::new(cut);
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "summary_restart::issued_summaries_survive_process_exit_and_prefix_ack",
            ])
            .env(DIR, &dir.0)
            .env("PALISADE_SUMMARY_CUT", cut)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let (mut spool, recovery) =
            SegmentSpool::open(FileStorage::open(&dir.0).unwrap(), SpoolLimits::default()).unwrap();
        assert!(recovery.damaged.is_empty());
        let rows = spool
            .pending(Class::Summary, None, 100, usize::MAX)
            .unwrap();
        if cut == "checkpoint" {
            assert_eq!(rows.len(), 4);
            for row in rows {
                let event = Event::from_json(std::str::from_utf8(&row.payload).unwrap()).unwrap();
                let aggregate = event.aggregate.unwrap();
                assert!(aggregate.partial);
                assert_eq!(aggregate.count.get(), 3);
            }
        } else {
            let expected = std::fs::read(dir.0.join("received.json")).unwrap();
            let items = ingest::read_batch(&expected).unwrap();
            assert_eq!(items.len(), 8);
            assert_eq!(spool.head().unwrap().0, 7);
            let events: Vec<_> = items
                .into_iter()
                .map(|item| match item {
                    ingest::Item::Event(event) => *event,
                    _ => panic!("invalid issued event"),
                })
                .collect();
            assert!(chain::verify(None, &events));
            for (i, event) in events.iter().enumerate() {
                let agg = event.aggregate.as_ref().unwrap();
                assert_eq!(
                    (agg.partial, agg.count.get()),
                    if i < 4 { (true, 3) } else { (false, 1) }
                );
            }
            assert_eq!(rows.len(), 8 - retired);
            for (row, event) in rows.iter().zip(&events[retired..]) {
                assert_eq!(row.seq, event.seq);
                assert_eq!(row.payload, event.to_canonical_json().unwrap().as_bytes());
            }
            if !rows.is_empty() {
                let suffix: Vec<_> = rows.iter().map(|r| r.payload.as_slice()).collect();
                let replay = summary_chain::encode(&suffix).unwrap();
                assert_eq!(
                    summary_chain::expand(&replay).unwrap(),
                    ingest::write_batch(suffix)
                );
            }
        }
    }
}
