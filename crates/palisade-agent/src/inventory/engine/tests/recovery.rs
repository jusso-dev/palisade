//! Compare a restarted scan with an uninterrupted scan of the same files.
//! A scripted volume supplies file IDs and journal records. Both runs hash
//! real file bytes and use the SQLite store and enrolled mTLS check-in client.
use super::*;
use crate::comms::tests::InventoryPeer;
use crate::inventory::files::InventoryFiles;
use crate::inventory::store::sqlite::{SqliteStore, tests::TestDb};
use palisade_proto::comms::inventory::{BatchKind, DeltaOp, InventoryBatch};
use palisade_proto::comms::repo::content_sha256;
use palisade_proto::events::Timestamp;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, atomic::AtomicBool};

const FILES: u8 = 8;

fn change_files(dir: &Path, vol: &mut FakeVolume) {
    fs::write(dir.join("fixture-1.exe"), b"changed while offline").unwrap();
    fs::remove_file(dir.join("fixture-2.exe")).unwrap();
    vol.files.remove(&2).unwrap();
    vol.changes = vec![
        change(1, ChangeFlags::CONTENT | ChangeFlags::CLOSED),
        change(2, ChangeFlags::DELETED | ChangeFlags::CLOSED),
    ];
    vol.journal.as_mut().unwrap().next_usn = 102;
}

async fn inventory_run(restart: bool, at: Timestamp) -> (Vec<InvEntry>, Vec<u8>, Vec<u8>) {
    let temp = TestDb::new(if restart { "restarted" } else { "one-pass" });
    let db = temp.path();
    let dir = db.parent().unwrap();
    let scope = InventoryScope::default();
    let mut vol = FakeVolume::with_journal();
    for n in 1..=FILES {
        fs::write(dir.join(format!("fixture-{n}.exe")), [n]).unwrap();
        vol = vol.file(u32::from(n), &format!(r"C:\Tools\fixture-{n}.exe"));
    }
    let (reads, _received) = mpsc::channel();
    let mut hashes = DiskHashes {
        dir: dir.into(),
        reads,
    };
    let mut store = SqliteStore::open(&db).unwrap();
    let mut engine = Engine::new(&scope);
    let scan_time = || (UtcTime(10), MonotonicTime(0));

    if restart {
        // Save after page one by elapsed time. Interrupt after page two,
        // before its rows or listing position have been committed.
        vol.fail_listing_at = Some(5);
        let mono = Cell::new(0);
        let result = engine.scan(
            &mut vol,
            &mut store,
            &mut hashes,
            &mut Unthrottled,
            &|| (UtcTime(10), MonotonicTime(mono.replace(30_000_000))),
            Discovery::InitialScan,
        );
        assert!(matches!(result, Err(ScanError::Source(_))));
        assert_eq!(store.len().unwrap(), 4);
        drop(store);
        change_files(dir, &mut vol);
        vol.fail_listing_at = None;

        store = SqliteStore::open(&db).unwrap();
        let checkpoint = store.checkpoint(SERIAL).unwrap().unwrap();
        assert_eq!((checkpoint.next_reference, checkpoint.files_seen), (3, 2));
        assert_eq!(store.len().unwrap(), 2);
        engine = Engine::new(&scope);
    }
    let report = engine
        .scan(
            &mut vol,
            &mut store,
            &mut hashes,
            &mut Unthrottled,
            &scan_time,
            Discovery::InitialScan,
        )
        .unwrap();
    assert!(report.complete);
    assert_eq!(
        report.listed,
        u64::from(FILES) - if restart { 2 } else { 0 }
    );
    assert_eq!(store.checkpoint(SERIAL).unwrap(), None);
    assert_eq!(store.cursor(SERIAL).unwrap().unwrap().next_usn, 100);
    if !restart {
        change_files(dir, &mut vol);
    }

    // A check-in between listing completion and journal catch-up can
    // acknowledge the scan-time snapshot. The next one must correct it.
    let store = Arc::new(Mutex::new(store));
    let files = InventoryFiles::from_store(store.clone(), Arc::new(AtomicBool::new(true)));
    let mut peer = InventoryPeer::new(dir, files).await;
    let [snapshot] = peer
        .round(at)
        .await
        .try_into()
        .expect("one acknowledged snapshot");
    {
        let mut store = store.lock().unwrap();
        for micros in [0, u64::try_from(COALESCE_WINDOW.as_micros()).unwrap()] {
            let outcome = engine
                .poll(
                    &mut vol,
                    &mut *store,
                    &mut hashes,
                    &mut Unthrottled,
                    &|| (UtcTime(20), MonotonicTime(micros)),
                )
                .unwrap();
            assert!(matches!(outcome, PollOutcome::Applied { .. }));
        }
        assert_eq!(store.cursor(SERIAL).unwrap().unwrap().next_usn, 102);
        assert_eq!(
            store.get(&key(2)).unwrap().unwrap().deleted_at,
            Some(UtcTime(20))
        );
    }
    let [delta] = peer
        .round(at)
        .await
        .try_into()
        .expect("one delta after journal replay");
    assert!(peer.round(at).await.is_empty());
    drop(peer);
    drop(store);
    let reopened = SqliteStore::open(&db).unwrap();
    (
        reopened.entries_after(None, usize::MAX).unwrap(),
        snapshot,
        delta,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_replay_matches_one_pass_through_authenticated_checkin() {
    use palisade_proto::pki::Clock as _;
    let at = palisade_proto::pki::SystemClock.now();
    let clean = inventory_run(false, at).await;
    let recovered = inventory_run(true, at).await;
    assert_eq!(recovered, clean, "durable rows and both on-wire bodies");
    let snapshot: InventoryBatch = serde_json::from_slice(&recovered.1).unwrap();
    assert_eq!(snapshot.kind, BatchKind::Snapshot { final_batch: true });
    assert_eq!(snapshot.entries.len(), usize::from(FILES));
    let delta: InventoryBatch = serde_json::from_slice(&recovered.2).unwrap();
    assert_eq!(
        (delta.kind, delta.seq, delta.generation),
        (BatchKind::Delta, 2, snapshot.generation)
    );
    let entries: BTreeMap<_, _> = delta
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), (entry.op, entry.sha256)))
        .collect();
    assert_eq!(delta.entries.len(), 2);
    assert_eq!(
        entries,
        BTreeMap::from([
            (
                r"C:\Tools\fixture-1.exe",
                (
                    DeltaOp::Present,
                    Some(content_sha256(b"changed while offline"))
                )
            ),
            (
                r"C:\Tools\fixture-2.exe",
                (DeltaOp::Removed, Some(content_sha256(&[2])))
            ),
        ])
    );
}
