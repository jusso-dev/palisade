use super::*;
use crate::{
    comms::identity::{IDENTITY_FILE, tests::enrolled_store},
    inventory::{
        entry::{Discovery, EntryKey, InvEntry},
        store::{InventoryStore, JournalCursor, sqlite::SqliteStore},
    },
    pipeline::{
        crypto::SpoolCipher,
        segment::{Class, StoredRecord},
        spool::{SegmentSpool, Spool, SpoolLimits},
        storage::FileStorage,
    },
    policy_cache::{MemoryProtector, Protector},
};
use palisade_core::platform::UtcTime;
use std::{fs, path::Path, sync::Arc};

fn open_spool(path: &Path, protector: Arc<dyn Protector>) -> SegmentSpool<FileStorage> {
    let storage = FileStorage::open(path).unwrap();
    let cipher = SpoolCipher::open(path, protector).unwrap();
    SegmentSpool::open_encrypted(storage, SpoolLimits::default(), cipher)
        .unwrap()
        .0
}

fn append(spool: &mut impl Spool, seq: u8) {
    spool
        .append(StoredRecord {
            seq: seq.into(),
            class: Class::Info,
            time: seq.into(),
            chain: [seq; 32],
            payload: vec![seq],
        })
        .unwrap();
    spool.sync().unwrap();
}

fn key() -> EntryKey {
    EntryKey {
        volume_serial: 7,
        file_id: [8; 16],
    }
}
fn cursor(usn: i64) -> JournalCursor {
    JournalCursor {
        journal_id: 9,
        next_usn: usn,
    }
}
fn populate(path: &Path, name: &str, usn: i64) -> SqliteStore {
    let mut db = SqliteStore::open(path).unwrap();
    db.put(InvEntry::new(
        key(),
        name.into(),
        UtcTime(0),
        Discovery::Change,
    ))
    .unwrap();
    db.set_cursor(7, cursor(usn)).unwrap();
    db
}

// Freeze a transactionally idle writer's files while its latest commit is
// still exclusively in the WAL, then recreate last-close without checkpoint.
fn leave_crash_image(db: &Path, writer: SqliteStore) {
    let wal = db.with_file_name("inventory.sqlite3-wal");
    let shm = db.with_file_name("inventory.sqlite3-shm");
    let primary = fs::read(db).unwrap();
    let frames = fs::read(&wal).unwrap();
    let index = fs::read(&shm).unwrap();
    assert!(!frames.is_empty());
    drop(writer);
    fs::write(db, primary).unwrap();
    fs::write(wal, frames).unwrap();
    fs::write(shm, index).unwrap();
}

#[test]
fn interrupted_restore_keeps_enrolment_inventory_and_forward_spool() {
    let temp = TempDir::new("real-store-rollback");
    let data = temp.path().join("custom-data");
    let installed_spool = temp.path().join("Palisade/spool");
    seed_store(&data);
    let enrolled = enrolled_store(&data);
    let before = enrolled.load().unwrap().unwrap();
    let db = data.join("inventory/inventory.sqlite3");
    let inventory = db.parent().unwrap();
    fs::create_dir(inventory).unwrap();

    // Save a cold crash image of a real, committed WAL before last-close
    // checkpoint. The primary alone does not contain the new row/cursor.
    let writer = populate(&db, "original.exe", 11);
    let cache = RollbackCache::new(&data);
    assert!(
        cache.take_snapshot(v("0.1.0"), ts(0)).is_err(),
        "inventory is still owned"
    );
    leave_crash_image(&db, writer);

    let protector: Arc<dyn Protector> = Arc::new(MemoryProtector::new().unwrap());
    for path in [&installed_spool, &data.join("spool")] {
        let mut spool = open_spool(path, protector.clone());
        append(&mut spool, 1);
        append(&mut spool, 2);
    }
    let mut plan = make_helper_plan(&data, "0.1.0", "0.2.0", b"fixture msi", 1);
    let previous = temp.path().join("previous.msi");
    fs::write(&previous, b"msi-v0.1.0").unwrap();
    cache
        .cache_previous_msi(
            plan.from_version,
            &previous,
            plan.rollback_manifest.sha256,
            ts(0),
        )
        .unwrap();
    let (mut services, installed) = LinkedServices::new(plan.from_version);
    let scope = installed_recovery::trial_scope(
        &plan.rollback_manifest,
        b"fixture msi",
        plan.rollout.unwrap(),
    );
    let clock = StepClock::new(1_800_000_000);
    fs::remove_file(data.join(crate::tamper::state::STATE_FILE)).unwrap();
    services.recovery = Some(std::rc::Rc::new(RecoveryFixture::new(
        &data,
        &scope,
        clock.clone(),
    )));
    plan.recovery_scope = Some(scope);
    let msi = MockMsi {
        upgrade_version: plan.to_version,
        rollback_version: plan.from_version,
        installed_version_sink: installed,
        upgrade_exit: MsiExitCode::Success,
        rollback_exit: MsiExitCode::Success,
        calls: vec![],
        corrupt_store_file: None,
    };

    // The live candidate writes state before failing its commit check.
    struct Candidate<F>(Option<F>);
    impl<F: FnOnce()> CommitProbe for Candidate<F> {
        fn probe(&mut self, _: AgentVersion, _: Timestamp) -> Health {
            if let Some(run) = self.0.take() {
                run();
            }
            Health::default()
        }
    }
    let blocker = data.join("policy/active.bundle");
    let candidate = || {
        let snapshot = cache.load_snapshot().unwrap().unwrap();
        for rel in [
            "identity.bin",
            "inventory/inventory.sqlite3",
            "spool/spool.state",
            "installed-spool/spool.keyring",
            "installed-spool/info-00000000000000000001.seg",
        ] {
            assert!(
                snapshot.files.iter().any(|f| f.relative_path == rel),
                "{rel}"
            );
        }
        fs::write(data.join(IDENTITY_FILE), b"candidate-identity-fixture").unwrap();
        leave_crash_image(&db, populate(&db, "candidate.exe", 55));
        for path in [&installed_spool, &data.join("spool")] {
            let mut spool = open_spool(path, protector.clone());
            spool.ack(Class::Info, 1).unwrap();
            append(&mut spool, 3);
        }
        // Force a real rename failure after identity and DB publication.
        fs::remove_file(&blocker).unwrap();
        fs::create_dir(&blocker).unwrap();
    };
    let mut runner = UpdaterRunner::new(
        services,
        msi,
        Candidate(Some(candidate)),
        ReleaseVerifier,
        clock.clone(),
        clock,
    )
    .with_installed_spool(Some(installed_spool.clone()));
    let failed = runner.apply(&plan);
    assert_eq!(failed.state, UpdateState::Failed, "{:?}", failed.reason);
    assert_eq!(
        TransactionJournal::in_dir(&data).store_boot().unwrap(),
        journal::StoreBoot::RecoverFirst
    );
    assert!(!runner.services().is_running(AGENT_SERVICE).unwrap());
    assert!(matches!(
        TransactionJournal::in_dir(&data)
            .load()
            .unwrap()
            .unwrap()
            .phase,
        TransactionPhase::RestoringStore { .. }
    ));
    assert_eq!(
        enrolled.load().unwrap().unwrap().key.public_key(),
        before.key.public_key()
    );
    let displaced = cache.snapshot_dir().join("displaced");
    assert_eq!(
        fs::read(displaced.join(IDENTITY_FILE)).unwrap(),
        b"candidate-identity-fixture"
    );
    let candidate_db = SqliteStore::open(&displaced.join("inventory/inventory.sqlite3")).unwrap();
    assert_eq!(candidate_db.cursor(7).unwrap(), Some(cursor(55)));
    drop(candidate_db);
    assert_eq!(
        runner.apply(&plan).state,
        UpdateState::Failed,
        "pending restore owns the snapshot"
    );

    let retry_error = runner
        .recover_interrupted(&data, DEFAULT_MSI_TIMEOUT)
        .expect_err("recovery must report an unfinished store restore");
    assert!(
        retry_error
            .to_string()
            .contains("store snapshot restore failed")
    );
    assert_eq!(
        TransactionJournal::in_dir(&data).store_boot().unwrap(),
        journal::StoreBoot::RecoverFirst
    );

    fs::remove_dir(&blocker).unwrap();
    assert_eq!(runner.msi().calls.len(), 2);
    drop(runner);
    // Fresh process state: only the installed binaries and durable files survive.
    let (services, installed) = LinkedServices::new(plan.from_version);
    let msi = MockMsi {
        upgrade_version: plan.to_version,
        rollback_version: plan.from_version,
        installed_version_sink: installed,
        upgrade_exit: MsiExitCode::Failed(1),
        rollback_exit: MsiExitCode::Failed(1),
        calls: vec![],
        corrupt_store_file: None,
    };
    let clock = StepClock::new(1_800_000_100);
    let mut runner = UpdaterRunner::new(
        services,
        msi,
        MockProbe {
            polls: 0,
            healthy_after_poll: None,
            unhealthy_state: Health::default(),
        },
        StubVerifier::ok(),
        clock.clone(),
        clock,
    )
    .with_installed_spool(Some(installed_spool.clone()));
    let done = runner
        .recover_interrupted(&data, DEFAULT_MSI_TIMEOUT)
        .unwrap()
        .unwrap();
    assert_eq!(
        TransactionJournal::in_dir(&data).store_boot().unwrap(),
        journal::StoreBoot::Start
    );
    assert_eq!(done.state, UpdateState::RolledBack);
    assert!(runner.msi().calls.is_empty(), "resumed without reinstall");
    assert!(
        runner
            .recover_interrupted(&data, DEFAULT_MSI_TIMEOUT)
            .unwrap()
            .is_none()
    );
    assert_eq!(enrolled.load().unwrap().unwrap().device, before.device);
    let restored = SqliteStore::open(&db).unwrap();
    assert_eq!(restored.get(&key()).unwrap().unwrap().path, "original.exe");
    assert_eq!(restored.cursor(7).unwrap(), Some(cursor(11)));
    for path in [&installed_spool, &data.join("spool")] {
        let mut spool = open_spool(path, protector.clone());
        assert_eq!(spool.head(), Some((3, [3; 32])));
        assert_eq!(
            spool
                .pending(Class::Info, None, 10, 1024)
                .unwrap()
                .into_iter()
                .map(|r| (r.seq, r.payload))
                .collect::<Vec<_>>(),
            [(2, vec![2]), (3, vec![3])]
        );
    }
}

#[test]
fn legacy_inventory_and_old_manifest_have_separate_capture_scopes() {
    let temp = TempDir::new("legacy-store-scope");
    let data = temp.path();
    seed_store(data);
    let db = data.join("inventory.sqlite3");
    drop(populate(&db, "previous.exe", 2));
    let cache = RollbackCache::new(data);
    cache.take_snapshot(v("0.1.0"), ts(0)).unwrap();
    drop(populate(&db, "changed.exe", 7));
    cache.restore_snapshot().unwrap();
    assert_eq!(
        SqliteStore::open(&db).unwrap().cursor(7).unwrap(),
        Some(cursor(2))
    );

    let mut manifest = serde_json::to_value(cache.load_snapshot().unwrap().unwrap()).unwrap();
    manifest.as_object_mut().unwrap().remove("format");
    manifest["files"]
        .as_array_mut()
        .unwrap()
        .retain(|f| f["relative_path"].as_str().unwrap().starts_with("policy/"));
    fs::write(
        cache.snapshot_dir().join("snapshot.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(data.join(IDENTITY_FILE), b"live fixture").unwrap();
    drop(populate(&db, "changed.exe", 7));
    cache.restore_snapshot().unwrap();
    assert_eq!(fs::read(data.join(IDENTITY_FILE)).unwrap(), b"live fixture");
    assert_eq!(
        SqliteStore::open(&db).unwrap().cursor(7).unwrap(),
        Some(cursor(7))
    );
}

#[test]
fn active_spool_missing_watermark_and_oversized_files_preserve_originals() {
    let temp = TempDir::new("rollback-store-refusals");
    let data = temp.path();
    seed_store(data);
    let path = data.join("spool");
    let protector: Arc<dyn Protector> = Arc::new(MemoryProtector::new().unwrap());
    let mut spool = open_spool(&path, protector);
    append(&mut spool, 1);
    let stale = fs::read(path.join(FileStorage::STATE)).unwrap();
    spool.ack(Class::Info, 1).unwrap();
    let cache = RollbackCache::new(data);
    assert!(cache.take_snapshot(v("0.1.0"), ts(0)).is_err());
    drop(spool);
    let saved = cache.take_snapshot(v("0.1.0"), ts(1)).unwrap();
    // Unix set_len creates a sparse fixture without allocating 8 GiB.
    #[cfg(unix)]
    {
        let oversized = data.join("policy/oversized");
        fs::File::create(&oversized)
            .unwrap()
            .set_len((8 << 30) + 1)
            .unwrap();
        assert!(cache.take_snapshot(v("0.1.0"), ts(2)).is_err());

        fs::remove_file(oversized).unwrap();
    }
    assert_eq!(cache.load_snapshot().unwrap(), Some(saved));
    fs::write(data.join(IDENTITY_FILE), b"live fixture").unwrap();
    fs::write(path.join(FileStorage::STATE), stale).unwrap();
    assert!(
        cache.restore_snapshot().is_err(),
        "valid CRC with a regressed acknowledgement"
    );
    fs::remove_file(path.join(FileStorage::STATE)).unwrap();
    assert!(cache.restore_snapshot().is_err());
    assert_eq!(fs::read(data.join(IDENTITY_FILE)).unwrap(), b"live fixture");
    assert!(!path.join(FileStorage::STATE).exists());
    assert!(!cache.snapshot_dir().join("displaced").exists());
}
