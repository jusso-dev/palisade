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
fn diagnostics_read_committed_counts_from_the_installed_or_legacy_inventory() {
    let temp = TestDb::new("diagnostics");
    assert_eq!(diagnostic_stats(&temp.0).unwrap(), None);
    assert!(!temp.path().exists());
    let legacy = SqliteStore::open(&temp.path()).unwrap();
    assert_eq!(diagnostic_stats(&temp.0).unwrap().unwrap().entries, 0);

    let installed = temp.0.join("inventory");
    fs::create_dir(&installed).unwrap();
    let path = installed.join("inventory.sqlite3");
    let mut store = SqliteStore::open(&path).unwrap();
    let states = [
        EntryState::Present,
        EntryState::Deleted,
        EntryState::Unreadable,
        EntryState::Deferred,
    ];
    for (id, state) in (1u8..).zip(states) {
        let mut entry = InvEntry::new(
            EntryKey {
                volume_serial: 1,
                file_id: [id; 16],
            },
            format!("private-file-{id}.exe"),
            UtcTime(0),
            Discovery::InitialScan,
        );
        entry.state = state;
        store.put(entry).unwrap();
    }
    let cursor = JournalCursor {
        journal_id: 2,
        next_usn: 5,
    };
    store.set_cursor(1, cursor).unwrap();
    store
        .set_checkpoint(
            2,
            Some(ScanCheckpoint {
                reconcile: false,
                next_reference: 3,
                start: cursor,
                files_seen: 1,
            }),
        )
        .unwrap();
    store
        .remove(&EntryKey {
            volume_serial: 1,
            file_id: [1; 16],
        })
        .unwrap();
    let stats = diagnostic_stats(&temp.0).unwrap().unwrap();
    assert_eq!(
        stats,
        InventoryStats {
            entries: 4,
            present: 1,
            deleted: 1,
            unreadable: 1,
            deferred: 1,
            journal_cursors: 1,
            scans_in_progress: 1
        }
    );
    let platform = crate::admin::bundle_collect::LocalPlatformCollector {
        data_dir: Some(temp.0.clone()),
        policy_cache: None,
    };
    let bundle = crate::admin::bundle_collect::PlatformCollector::store_stats(&platform).unwrap();
    assert_eq!(bundle.inventory_entries, 4);
    drop(store);
    drop(legacy);
    // A damaged current database must not be masked by a healthy legacy one.
    fs::write(path, b"unreadable inventory").unwrap();
    assert!(diagnostic_stats(&temp.0).is_err());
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
    item.policy_eval = Some(crate::inventory::entry::PolicyEvalSummary {
        policy_version: 7,
        outcome: "allowed".into(),
        rule_id: Some("00000000-0000-0000-0000-000000000001".into()),
        evaluated_at_micros: 120,
    });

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

#[test]
fn a_v2_database_gains_policy_results_and_the_path_index() {
    use crate::inventory::entry::PolicyEvalSummary;

    let temp = TestDb::new("migrate-v2-v3");
    let path = temp.path();
    let v2_schema = "
        CREATE TABLE directories(id INTEGER PRIMARY KEY, prefix TEXT NOT NULL UNIQUE);
        CREATE TABLE files(
            volume BLOB NOT NULL, file_id BLOB NOT NULL, directory INTEGER NOT NULL REFERENCES directories(id),
            name TEXT NOT NULL, history BLOB, identity BLOB, first_seen INTEGER NOT NULL,
            modified INTEGER, executed INTEGER, discovery INTEGER NOT NULL, existing_install INTEGER NOT NULL,
            fixed INTEGER, writable INTEGER, state INTEGER NOT NULL, deleted_at INTEGER, stale INTEGER NOT NULL,
            exec_count_7d INTEGER NOT NULL DEFAULT 0, writer BLOB, software_id TEXT,
            location_class INTEGER, suppressed_upload INTEGER NOT NULL DEFAULT 0,
            aged_out INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(volume, file_id)
        ) WITHOUT ROWID;
        CREATE VIEW inventory AS SELECT volume, file_id, prefix || name AS path,
            history, identity, first_seen, modified, executed, discovery, existing_install,
            fixed, writable, state, deleted_at, stale,
            exec_count_7d, writer, software_id, location_class, suppressed_upload, aged_out
            FROM files JOIN directories ON directories.id = files.directory;
        CREATE TABLE positions(volume BLOB PRIMARY KEY, cursor BLOB, checkpoint BLOB) WITHOUT ROWID;
        PRAGMA application_id=0x50494e56;
        PRAGMA user_version=2;";
    {
        let db = Connection::open(&path).unwrap();
        db.execute_batch(v2_schema).unwrap();
        db.execute(
            "INSERT INTO directories(id, prefix) VALUES(1, 'C:\\Apps\\')",
            [],
        )
        .unwrap();
        let vol = 9u64.to_be_bytes();
        let fid = [3u8; 16];
        db.execute(
            "INSERT INTO files VALUES(?1,?2,1,'legacy.exe',NULL,NULL,50,NULL,NULL,0,1,1,0,0,NULL,0,2,NULL,NULL,0,0,0)",
            params![vol, fid],
        )
        .unwrap();
    }

    let key = EntryKey {
        volume_serial: 9,
        file_id: [3; 16],
    };
    {
        let mut store = SqliteStore::open(&path).unwrap();
        let mut existing = store.get(&key).unwrap().unwrap();
        assert_eq!(existing.path, r"C:\Apps\legacy.exe");
        assert_eq!(existing.exec_count_7d, 2);
        assert_eq!(existing.policy_eval, None);
        assert_eq!(
            store.entries_at(r"c:\apps\LEGACY.exe").unwrap(),
            [existing.clone()]
        );
        assert_eq!(store.entries_at(r"C:\Apps\other.exe").unwrap(), []);
        existing.set_policy_eval(PolicyEvalSummary {
            policy_version: 3,
            outcome: "allowed_audit".into(),
            rule_id: None,
            evaluated_at_micros: 99,
        });
        store.put(existing).unwrap();
        store
            .set_cursor(
                9,
                JournalCursor {
                    journal_id: 1,
                    next_usn: 1,
                },
            )
            .unwrap();
    }
    let reopened = SqliteStore::open(&path).unwrap();
    let plan: String = reopened
        .db
        .query_row(
            "EXPLAIN QUERY PLAN SELECT * FROM inventory WHERE path_key=1",
            [],
            |r| r.get(3),
        )
        .unwrap();
    assert!(plan.contains("by_path"), "{plan}");
    let migrated = reopened.get(&key).unwrap().unwrap();
    assert_eq!(
        migrated.policy_eval.as_ref().map(|e| e.outcome.as_str()),
        Some("allowed_audit")
    );
}

#[test]
fn reset_purges_recovery_backups_and_recovers_from_autocommit() {
    let temp = TestDb::new("reset-purges-backups");
    let path = temp.path();
    let mut store = SqliteStore::open(&path).unwrap();
    let key = EntryKey {
        volume_serial: 7,
        file_id: [9; 16],
    };
    store
        .put(InvEntry::new(
            key,
            r"C:\Apps\template.exe".into(),
            UtcTime(10),
            Discovery::InitialScan,
        ))
        .unwrap();
    store
        .set_cursor(
            7,
            JournalCursor {
                journal_id: 1,
                next_usn: 55,
            },
        )
        .unwrap();

    // Create both recovery snapshots (.latest and .previous) simulating a
    // sealed template image with backup snapshots.
    store.db.execute_batch("COMMIT").unwrap();
    backup::save(&store.db, &store.path).unwrap();
    backup::save(&store.db, &store.path).unwrap();
    // Leave the connection in autocommit mode (simulating an aborted
    // transaction after SQLITE_FULL/SQLITE_IOERR) and verify reset() recovers.
    assert!(store.db.is_autocommit());
    assert!(backup::latest(&path).exists());
    assert!(path.with_added_extension("previous").exists());

    let removed = store.reset().unwrap();
    assert_eq!(removed, 1);
    assert_eq!(store.len().unwrap(), 0);
    assert!(store.cursor(7).unwrap().is_none());
    assert!(!backup::latest(&path).exists());
    assert!(!path.with_added_extension("previous").exists());
    assert!(!store.db.is_autocommit());
}
