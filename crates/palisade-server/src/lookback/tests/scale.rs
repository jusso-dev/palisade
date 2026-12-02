use super::*;
use crate::enrol::{EventStore, MemoryEvents};

#[test]
fn journal_pages_pin_the_tenant_prefix_across_interleaved_inserts() {
    let journal = MemoryEvents::default();
    let first = event(&ev(1, 1, 0, UNKNOWN));
    let last = event(&ev(7, 1, 0, ALLOWED));
    for e in [&first, &last] {
        journal.store(e.tenant_id, e.host.id, e).unwrap();
    }
    let mut foreign = first.clone();
    foreign.tenant_id = TenantId(host(8).0);
    journal
        .store(foreign.tenant_id, foreign.host.id, &foreign)
        .unwrap();
    let cut = journal.journal_cut(first.tenant_id);
    let mut pages = journal.pages(cut, 1.try_into().unwrap(), |_| true);
    assert_eq!(pages.next().unwrap()[0].event_id, first.event_id);
    for seq in [0, 4, 8] {
        let later = event(&ev(seq, 1, 0, DENIED));
        journal
            .store(later.tenant_id, later.host.id, &later)
            .unwrap();
    }
    assert_eq!(
        pages.flatten().map(|e| e.event_id).collect::<Vec<_>>(),
        [last.event_id]
    );
}

#[test]
fn page_boundaries_and_disk_index_preserve_first_evidence() {
    let p = policy("enforce");
    let mut req = request(&p, &[1]);
    req.candidate = Some(doc("enforce", 8, Some(UNKNOWN)));
    let mut first = ev(0, 1, 0, UNKNOWN);
    first.mode = Some("enforce");
    first.signer = Some(json!({"publisher": "Trusted Corp"}));
    let first = event(&first);
    let mut events = vec![first];
    let mut template = event(&ev(1, 1, 0, ALLOWED));
    for seq in 1..=9000u64 {
        template.event_id = id(seq);
        events.push(template.clone());
    }
    let mut duplicate = template;
    duplicate.event_id = events[0].event_id;
    events.push(duplicate);
    let report = analyse(&req, &events).unwrap();
    assert_eq!(report.totals.events, 9001);
    assert_eq!(report.totals.blocked, 1);
    assert_eq!(report.candidate.as_ref().unwrap().summary.newly_allowed, 1);
    assert_eq!(
        report,
        analyse_pages(&req, events.chunks(137).map(Ok)).unwrap()
    );
}

#[test]
fn journal_replay_scopes_before_dedup_and_fails_on_a_truncated_tail() {
    let p = policy("audit");
    let req = request(&p, &[1]);
    let own = event(&ev(1, 1, 0, UNKNOWN));
    let mut other_tenant = event(&ev(1, 1, 0, ALLOWED));
    other_tenant.tenant_id = TenantId(host(8).0);
    let other_device = event(&ev(2, 2, 0, DENIED));
    let jsonl = [other_tenant, other_device, own.clone()]
        .iter()
        .map(|e| e.to_canonical_json().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        analyse_journal(&req, own.tenant_id, jsonl.as_bytes()).unwrap(),
        analyse(&req, std::slice::from_ref(&own)).unwrap()
    );
    let truncated = format!("{jsonl}\n{{");
    assert!(
        matches!(analyse_journal(&req, own.tenant_id, truncated.as_bytes()),
                     Err(AnalysisError::Journal(message)) if message.contains("row 4"))
    );
    let crlf = format!("{}\r\n", own.to_canonical_json().unwrap());
    assert_eq!(
        analyse_journal(&req, own.tenant_id, crlf.as_bytes()).unwrap(),
        analyse(&req, std::slice::from_ref(&own)).unwrap()
    );
    let oversized = vec![b' '; palisade_proto::comms::ingest::MAX_EVENTS_BODY + 1];
    assert!(
        matches!(analyse_journal(&req, own.tenant_id, oversized.as_slice()),
                     Err(AnalysisError::Journal(message)) if message.contains("exceeds the ingest limit"))
    );
}

fn id(n: u64) -> Uuid7 {
    let mut bytes = [0; 16];
    bytes[6] = 0x70;
    bytes[8..].copy_from_slice(&(n | (1u64 << 63)).to_be_bytes());
    Uuid7::from_bytes(bytes).unwrap()
}

/// Opt-in load test. Writes ten million distinct synthetic event envelopes
/// to disk, drops the writer, then parses and replays the file in pages.
/// Run with an optimized build and about 10 GiB of free temporary space.
#[test]
#[ignore = "writes and replays a synthetic 10M-row event journal"]
fn replay_ten_million_recorded_events() {
    use std::fs::File;
    use std::io::{BufReader, BufWriter, Write};
    use std::time::Instant;

    struct Journal(std::path::PathBuf);
    impl Drop for Journal {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let path = std::env::temp_dir().join(format!("palisade-lookback-{}.jsonl", std::process::id()));
    let file = File::create_new(&path).unwrap();
    let journal = Journal(path);
    let mut writer = BufWriter::with_capacity(1 << 20, file);
    let devices: Vec<u8> = (1..=64).collect();
    let hosts: Vec<_> = devices.iter().copied().map(host).collect();
    let hashes: Vec<_> = (0..4096)
        .map(|n| format!("{n:064x}").parse().unwrap())
        .collect();
    let mut fixtures = [ALLOWED, DENIED, UNKNOWN, UNKNOWN].map(|sha| ev(0, 1, 0, sha));
    fixtures[0].outcome = "allowed";
    for f in &mut fixtures[1..3] {
        f.mode = Some("enforce");
        f.outcome = "blocked";
    }
    fixtures[2].signer = Some(json!({"publisher": "Trusted Corp"}));
    let mut templates = fixtures.map(|mut e| {
        e.revision = Some(7);
        event(&e)
    });
    let start = Instant::now();
    for n in 0..MAX_REPLAY_EVENTS {
        let kind = n % 4;
        let e = &mut templates[kind];
        let seq = u64::try_from(n).unwrap() + 1;
        e.event_id = id(seq);
        e.seq = seq;
        e.host.id = hosts[n / 4 % hosts.len()];
        e.ts = palisade_proto::events::Timestamp::from_unix_micros(
            DAY0 * 1_000_000 + i64::try_from(n).unwrap() * 100_000,
        )
        .unwrap();
        if kind == 3 {
            e.file.as_mut().unwrap().hashes.sha256 = Some(hashes[n / 4 % hashes.len()]);
        }
        serde_json::to_writer(&mut writer, e).unwrap();
        writer.write_all(b"\n").unwrap();
    }
    writer.flush().unwrap();
    drop(writer);
    let file = File::open(&journal.0).unwrap();
    eprintln!(
        "fixture={} bytes generation={:?}",
        file.metadata().unwrap().len(),
        start.elapsed()
    );
    let p = policy("enforce");
    let mut req = request(&p, &devices);
    req.candidate = Some(doc("enforce", 8, Some(UNKNOWN)));
    let start = Instant::now();
    let report = analyse_journal(
        &req,
        TenantId(TENANT.parse().unwrap()),
        BufReader::with_capacity(1 << 20, file),
    )
    .unwrap();
    let elapsed = start.elapsed();
    let diff = report.candidate.unwrap();
    eprintln!(
        "replay={elapsed:?} totals={:?} diff={:?} devices={} mismatches={} unreplayable={}",
        report.totals,
        diff.summary,
        report.devices.len(),
        report.replay_mismatches,
        report.unreplayable
    );
    assert_eq!(
        report.totals,
        Totals {
            events: 10_000_000,
            blocked: 5_000_000,
            would_block: 2_500_000
        }
    );
    assert_eq!(diff.summary.events, 10_000_000);
    assert_eq!(diff.summary.newly_allowed, 2_500_000);
    assert_eq!(diff.summary.unchanged, 7_500_000);
    assert_eq!(diff.newly_allowed, [format!("sha256:{UNKNOWN}")]);
    assert_eq!(report.devices.len(), 64);
    assert_eq!((report.unreplayable, report.replay_mismatches), (0, 0));
}
