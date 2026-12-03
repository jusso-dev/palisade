use super::*;

/// Each hash runs twice on its primary device, with one more device for
/// each older window it occupies. Every fifth hash also has an inventory copy.
pub(super) fn check_prevalence() {
    const HASHES: u32 = 100_000;
    let mut sample =
        crate::apps::fixture::event("exec.decision", 0, json!({"file": {"path": r"C:\app.exe"}}));
    let users: Vec<palisade_proto::events::User> = (0..4)
        .map(|i| {
            serde_json::from_value(json!({
                "sid": format!("S-1-5-21-{i}")
            }))
            .unwrap()
        })
        .collect();
    for fleet_size in [1_000, 10_000] {
        let devices: Vec<_> = (0..fleet_size).map(device).collect();
        let mut ev = Evidence::default();
        let mut seq = 0u32;
        for file in 0..HASHES {
            let mut bytes = [0; 32];
            bytes[28..].copy_from_slice(&file.to_be_bytes());
            let hash = Sha256Hex::from_bytes(bytes);
            sample.file.as_mut().unwrap().hashes.sha256 = Some(hash);
            let host = |offset| devices[((file + offset) % fleet_size) as usize];
            for (offset, days_ago) in [(0, 1), (0, 0), (1, 1), (2, 7), (3, 30)] {
                if offset <= file % 4 {
                    seq += 1;
                    sample.event_id = uuid(seq);
                    sample.seq = u64::from(seq);
                    sample.host.id = host(offset);
                    sample.ts = at((40 - days_ago) * D);
                    sample.user = Some(users[offset as usize].clone());
                    ev.add_event(&sample);
                }
            }
            if file % 5 == 0 {
                ev.add_sighting(
                    hash,
                    Sighting {
                        device: host(4),
                        path: None,
                        user_writable: None,
                        fixed_volume: None,
                        first_seen: Some(at(0)),
                    },
                );
            }
        }
        let started = std::time::Instant::now();
        let result = prevalence(&ev, &[], now());
        let elapsed = started.elapsed();
        assert_eq!(result.active_devices, fleet_size as usize);
        assert_eq!(result.files.len(), HASHES as usize);
        assert_eq!(ev.executions.len(), 350_000);
        let mut checked = vec![false; HASHES as usize];
        for f in &result.files {
            let file = u32::from_str_radix(&f.key[f.key.len() - 8..], 16).unwrap();
            assert_eq!(f.key, format!("sha256:{file:064x}"));
            assert!(!std::mem::replace(&mut checked[file as usize], true));
            let n = 1 + file % 4;
            let copies = n + u32::from(file % 5 == 0);
            assert_eq!((f.devices_present, f.users), (copies as usize, n as usize));
            let mut first = BTreeMap::new();
            for offset in 0..n {
                let days = [39, 39, 33, 10][offset as usize];
                first.insert(device((file + offset) % fleet_size), at(days * D));
            }
            if copies > n {
                first.insert(device((file + 4) % fleet_size), at(0));
            }
            assert_eq!(
                f.rarity,
                match copies {
                    1 => Rarity::Singleton,
                    2 => Rarity::Rare,
                    _ => Rarity::Common,
                }
            );
            assert_eq!(f.first_seen, first.values().min().copied());
            assert_eq!(f.first_seen_device, first);
            assert_eq!(f.last_seen, Some(now()));
            assert_eq!(
                f.devices_executed,
                Windows {
                    d1: 1,
                    d7: n.min(2) as usize,
                    d30: n.min(3) as usize,
                    all: n as usize,
                }
            );
            assert_eq!(
                (f.executions_7d, f.executions_30d),
                (1 + u64::from(n.min(2)), 1 + u64::from(n.min(3)))
            );
            let expected = f64::from(copies) * 100.0 / f64::from(fleet_size);
            assert!((f.prevalence_pct - expected).abs() < f64::EPSILON);
        }
        println!(
            "{fleet_size} devices, {HASHES} hashes, 350000 runs, 20000 inventory-only copies; all file rows exact; in-memory prevalence {elapsed:?}"
        );
    }
}

/// Replay canonical spool records at the same deduplication boundary as upload.
pub(super) fn check_summary_meter() {
    use crate::enrol::{EventStore, MemoryEvents, events::Stored};
    use palisade_proto::events::Event;

    let started = std::time::Instant::now();
    let store = MemoryEvents::default();
    let target = MeterTarget::Hash { sha256: sha(7) };
    let records =
        std::fs::read_to_string(std::env::var_os("PALISADE_FLEET_RECORDS").unwrap()).unwrap();
    assert_eq!(records.lines().count(), 12);
    for line in records.lines() {
        let event = Event::from_json(line).unwrap();
        for expected in [Stored::New, Stored::Duplicate] {
            assert_eq!(
                store.store(event.tenant_id, event.host.id, &event).unwrap(),
                expected
            );
        }
    }
    let mut ev = Evidence::default();
    for event in store.events() {
        ev.add_event(&event);
    }
    let report = meter(&target, &ev, &[], at(0), at(2 * D));
    let day = at(0).unix_micros() / 1_000_000;
    assert_eq!(report.executions, 4_000);
    assert_eq!(report.by_day, [(day, 2000), (day + D, 2000)].into());
    assert_eq!(
        report.by_user,
        [
            ("S-1-5-21-0".to_owned(), 2400),
            ("S-1-5-21-1".to_owned(), 1600)
        ]
        .into()
    );
    assert_eq!(
        report.by_device,
        (1..=4u64)
            .map(|dev| (format!("00000000-0000-7000-8000-{dev:012x}"), dev * 400))
            .collect()
    );
    assert_eq!((report.unique_users, report.peak_daily_users), (2, 2));
    assert_eq!(report.peak_concurrent_users, None);
    assert_eq!(report.concurrency_coverage, ConcurrencyCoverage::Unknown);
    for (from, until, expected) in [(D - 80, D, 1400), (D, D + 2, 2000)] {
        let window = meter(&target, &ev, &[], at(from), at(until));
        assert_eq!(
            (window.executions, window.boundary_occurrences),
            (expected, 0)
        );
    }
    println!(
        "Summary: 4000 launches, 4 devices, 2 users, 2 UTC days, 12 batches replayed twice; reported {}, absolute error {} (0%); ingest and meter {:?}",
        report.executions,
        report.executions.abs_diff(4000),
        started.elapsed()
    );
}
