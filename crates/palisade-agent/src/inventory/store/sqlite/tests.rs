use super::*;

pub(crate) struct TestDb(PathBuf);

impl TestDb {
    pub(crate) fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("palisade-inventory-{}-{label}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.0.join("inventory.sqlite3")
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn committed_entries_and_positions_reopen_together() {
    let temp = TestDb::new("commit");
    let path = temp.path();
    let mut store = SqliteStore::open(&path).unwrap();
    assert!(SqliteStore::open(&path).is_err());
    let key = EntryKey {
        volume_serial: u64::MAX,
        file_id: [255; 16],
    };
    let mut item = InvEntry::new(
        key,
        r"C:\Users\test\a.exe".into(),
        UtcTime(9),
        Discovery::InitialScan,
    );
    item.move_to(r"C:\Users\test\b.exe".into());
    item.fixed_volume = Some(true);
    item.last_executed = Some(UtcTime(11));
    item.identity = Some(crate::inventory::entry::IdentitySummary {
        sha256: Some("a".repeat(64)),
        ..Default::default()
    });
    let c = JournalCursor {
        journal_id: u64::MAX,
        next_usn: 13,
    };
    store.put(item.clone()).unwrap();
    store.set_cursor(u64::MAX, c).unwrap();
    store.remove(&key).unwrap(); // No cursor committed this deletion.
    drop(store);
    let store = SqliteStore::open(&path).unwrap();
    assert_eq!(store.get(&key).unwrap(), Some(item.clone()));
    assert_eq!(store.entries_after(None, 10).unwrap(), [item]);
    assert!(store.entries_after(Some(&key), 10).unwrap().is_empty());
    assert_eq!(store.keys_on(u64::MAX).unwrap(), [key]);
    assert_eq!(store.cursor(u64::MAX).unwrap(), Some(c));
}

#[test]
fn corrupt_primary_and_newest_snapshot_restore_previous_and_reconcile() {
    let temp = TestDb::new("repair");
    let path = temp.path();
    let mut store = SqliteStore::open(&path).unwrap();
    let key = EntryKey {
        volume_serial: 1,
        file_id: [1; 16],
    };
    let item = InvEntry::new(key, "a.exe".into(), UtcTime(0), Discovery::Change);
    store.put(item.clone()).unwrap();
    store
        .set_cursor(
            1,
            JournalCursor {
                journal_id: 3,
                next_usn: 6,
            },
        )
        .unwrap();
    store.purge_deleted(UtcTime(0)).unwrap();
    assert!(backup::latest(&path).is_file());
    let mut changed = item.clone();
    changed.move_to("b.exe".into());
    store.put(changed).unwrap();
    store.next_snapshot = Instant::now();
    store.purge_deleted(UtcTime(0)).unwrap();
    drop(store);
    fs::write(&path, []).unwrap();
    fs::write(backup::latest(&path), b"truncated snapshot").unwrap();
    let store = SqliteStore::open(&path).unwrap();
    assert_eq!(store.get(&key).unwrap(), Some(item));
    assert_eq!(store.cursor(1).unwrap(), None);
}

#[test]
fn sqlite_persists_enriched_m1_fields() {
    use crate::inventory::entry::WriterProcess;
    use palisade_fileid::fsctx::volume::LocationClass;

    let temp = TestDb::new("m1-fields");
    let path = temp.path();
    let key = EntryKey {
        volume_serial: 42,
        file_id: [7; 16],
    };
    let mut item = InvEntry::new(
        key,
        r"E:\USB\app.exe".into(),
        UtcTime(100),
        Discovery::Removable,
    );
    item.exec_count_7d = 5;
    item.writer = Some(WriterProcess {
        pid: 1234,
        created_micros: 90,
        image_path: r"C:\Windows\System32\msiexec.exe".into(),
        user_sid: Some("S-1-5-18".into()),
    });
    item.software_id = Some("App64".into());
    item.location_class = Some(LocationClass::Removable);
    item.suppressed_from_upload = true;
    item.aged_out = true;

    {
        let mut store = SqliteStore::open(&path).unwrap();
        store.put(item.clone()).unwrap();
        store
            .set_cursor(
                42,
                JournalCursor {
                    journal_id: 1,
                    next_usn: 2,
                },
            )
            .unwrap();
    }
    let reopened = SqliteStore::open(&path).unwrap();
    assert_eq!(reopened.get(&key).unwrap(), Some(item));
}
