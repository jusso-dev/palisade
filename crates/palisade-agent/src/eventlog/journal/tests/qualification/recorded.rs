//! Replay the retained Windows MSI and Script channel through enrolled event ingest.

use super::*;
use crate::eventlog::journal::{Journal, Observation};
use palisade_proto::eventlog::evtx;
use palisade_proto::events::{EventMode, SourceKind};
use std::collections::BTreeSet;

fn bookmark(channel: &str, id: u64) -> String {
    format!(
        r#"<BookmarkList><Bookmark Channel="{channel}" RecordId="{id}" IsCurrent="true"/></BookmarkList>"#
    )
}

fn capture(journal: &mut Journal, record: &evtx::Rendered, owner: EventOwner) {
    let channel = record.decoded.record.channel.as_deref().unwrap();
    journal
        .capture(&Observation {
            channel,
            bookmark: &bookmark(channel, record.record_id),
            xml: Ok(&record.xml),
            owner,
            // Replay the source timeline with a test identity bound for the entire capture.
            received: record.decoded.record.time_created.unix_micros(),
            owner_since: 0,
        })
        .unwrap();
}

fn drain(journal: &mut Journal, pipe: &mut Pipeline) {
    let mut depth = journal.pending_depth().unwrap();
    while depth > 0 {
        run(journal, pipe).unwrap();
        let remaining = journal.pending_depth().unwrap();
        assert!(remaining < depth, "journal stopped making progress");
        depth = remaining;
    }
}

fn check_server_rows(path: &Path, owner: EventOwner, channel: &str) {
    let mut seen = BTreeSet::new();
    for line in BufReader::new(std::fs::File::open(path).unwrap()).lines() {
        let event = Event::from_json(&line.unwrap()).unwrap();
        assert_eq!(EventOwner::of(&event), owner);
        let source = event.source.unwrap();
        assert_eq!(source.kind, SourceKind::OsLegacyRuleCollection);
        assert_eq!(source.channel.unwrap().as_str(), channel);
        let id = source.record_id.unwrap();
        assert!(seen.insert(id), "duplicate source record {id}");
        // Source IDs and digests were read independently with python-evtx 0.8.1.
        let (sha1, sha256, catalog) = match id {
            232 | 237 => (
                "b6b15369a326a07fe05c8b890998e056be709e8f",
                "d229de96a19e2760a8ea7e30b2c412580d2f7c21c503bb619477854a0631a72f",
                "d4ab47bcb9f319996dc9277827c9d39a2e5de9eedb4b3c5db596cc51461849f5",
            ),
            235 | 241 => (
                "c9fd8657fd8262ef19369b5fb6caa7cb7632fc87",
                "3881bd701a2b9de71742065aadc110fbffd17f127785fda4e17570a77fc3fa84",
                "9a71d576bc994b8c6dcfa683b38313596dce7774784d46efc5fe5d97724043bc",
            ),
            _ => {
                assert_eq!(source.event_id, Some(8037));
                assert_eq!(event.outcome, Outcome::Allowed);
                continue;
            }
        };
        assert_eq!(source.event_id, Some(8028));
        assert_eq!(event.event_type, EventType::InstallerDecision);
        assert_eq!(event.outcome, Outcome::Audited);
        assert_eq!(event.mode, Some(EventMode::Audit));
        let file = event.file.unwrap();
        assert_eq!(file.hashes.authenticode_sha1.unwrap().to_string(), sha1);
        assert_eq!(file.hashes.authenticode_sha256.unwrap().to_string(), sha256);
        assert!(file.hashes.sha256.is_none() && file.hashes.sha1.is_none());
        let native = event.native.unwrap();
        assert_eq!(native.catalog_sha1.unwrap().to_string(), sha1);
        assert_eq!(native.catalog_sha256.unwrap().to_string(), catalog);
        assert!(
            file.signers.is_empty(),
            "no companion supplies signer facts"
        );
    }
    // All record numbers are contiguous. These four companions belong to the audit rows.
    let expected: BTreeSet<_> = (1..=242)
        .filter(|id| ![233, 236, 238, 242].contains(id))
        .collect();
    assert_eq!(seen, expected);
}

#[test]
#[ignore = "requires local dev-server binary for enrolled event upload"]
fn recorded_installer_burst_restarts_between_decision_and_companion() {
    let files = Files::new();
    let (_server, config) = server(&files.root);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (owner, client) = enrol(&rt, &config);
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../palisade-proto/tests/fixtures/native-import/installer-client.evtx");
    let bytes = std::fs::read(path).unwrap();
    let records: Vec<_> = evtx::open(&bytes, evtx::Limits::DEFAULT)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(records.iter().map(|r| r.record_id).eq(1..=242));

    let channel = records[0].decoded.record.channel.as_deref().unwrap();
    assert!(channel.ends_with("/MSI and Script"));
    let pipeline = || open(&files, SpoolLimits::default(), AllowedMode::Complete, owner);
    let mut journal = files.journal();
    let mut pipe = pipeline();
    for record in &records[..234] {
        capture(&mut journal, record, owner);
    }
    drain(&mut journal, &mut pipe);
    capture(&mut journal, &records[234], owner);
    assert_eq!(rows(&journal, "raw"), 1);
    drop(journal);
    drop(pipe);

    let mut journal = files.journal();
    assert_eq!(
        journal.bookmark(channel).unwrap(),
        Some(bookmark(channel, 235))
    );
    let mut pipe = pipeline();
    // Redeliver both already-spooled decisions and the still-pending decision.
    for record in &records[229..235] {
        capture(&mut journal, record, owner);
    }
    assert_eq!(
        journal.bookmark(channel).unwrap(),
        Some(bookmark(channel, 235))
    );
    assert_eq!(rows(&journal, "raw"), 1);
    for record in &records[235..] {
        capture(&mut journal, record, owner);
    }
    assert_eq!(
        journal.bookmark(channel).unwrap(),
        Some(bookmark(channel, 242))
    );
    drain(&mut journal, &mut pipe);
    let losses: BTreeMap<_, _> = journal.losses().unwrap().into_iter().collect();
    assert_eq!(losses.get("invalid native signatures"), Some(&2));
    assert_eq!(losses.get("incomplete native groups"), Some(&2));
    let live = LiveEventUploader::new();
    live.attach(client, rt.handle().clone());
    let mut delivery = Delivery::new(DeliverySettings::default());
    for second in 0..5 {
        let progress = delivery.pump(pipe.spool_mut(), &live, second * 1_000_000);
        assert!(
            !progress.offline && progress.spool_error.is_none() && progress.rejected.is_empty(),
            "{progress:?}"
        );
        if pipe.spool_stats().total_pending() == 0 {
            break;
        }
    }
    assert_eq!(pipe.spool_stats().total_pending(), 0);
    check_server_rows(&files.root.join("server/events.jsonl"), owner, channel);
}
