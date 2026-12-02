//! Milestone 1 coverage tests for #60: ADS scan, OS-vendor count-only
//! suppression, PE-first >1,000-file folder ordering, execution/writer
//! enrichment, catalog-directory forwarding, non-USN watcher events, ageing
//! exclusion from uploads, and bounded high-churn coalescing/backpressure.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use palisade_core::platform::{MonotonicTime, UtcTime};
use palisade_fileid::fsctx::ntfs::JournalData;
use palisade_fileid::fsctx::volume::LocationClass;

use crate::comms::inventory::InventorySource as _;
use crate::inventory::consistency::age_entries;
use crate::inventory::engine::{
    CatalogChange, CatalogChangeKind, CatalogChangeSink, Engine, Identified, Identifier, Listed,
    PollOutcome, SourceError, Unthrottled, VolumeSource, record_execution_by_path,
    record_writer_by_path,
};
use crate::inventory::entry::{
    Discovery, EXEC_WINDOW_7D_MICROS, EntryKey, EntryState, IdentitySummary, InvEntry,
    StreamSummary, WriterProcess,
};
use crate::inventory::files::InventoryFiles;
use crate::inventory::scope::{InventoryScope, PE_FIRST_FOLDER_THRESHOLD};
use crate::inventory::store::{InventoryStore, JournalCursor, MemoryStore};
use crate::inventory::track::{COALESCE_WINDOW, Change, ChangeFlags, Coalescer, MAX_PENDING};
use crate::inventory::watch::{
    DirectoryWatcher, WatchError, WatchEvent, WatchEventKind, synthetic_file_id,
};
use crate::profile::os_ids::OS_VENDOR_PUBLISHERS;

const SERIAL: u64 = 99;

fn fid(n: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&n.to_le_bytes());
    out
}

fn key(n: u32) -> EntryKey {
    EntryKey {
        volume_serial: SERIAL,
        file_id: fid(n),
    }
}

fn sha(n: u32) -> String {
    format!("{n:064x}")
}

struct ScriptedVolume {
    files: Vec<Listed>,
    journal: Option<JournalData>,
    changes: Vec<Change>,
    location: LocationClass,
}

impl VolumeSource for ScriptedVolume {
    fn serial(&self) -> u64 {
        SERIAL
    }
    fn is_fixed_volume(&self) -> Option<bool> {
        Some(matches!(
            self.location,
            LocationClass::OsVolume | LocationClass::OtherFixed
        ))
    }
    fn location_class(&self) -> Option<LocationClass> {
        Some(self.location)
    }
    fn journal(&mut self) -> Result<Option<JournalData>, SourceError> {
        Ok(self.journal)
    }
    fn list(&mut self, start: u64, _: i64) -> Result<Option<(u64, Vec<Listed>)>, SourceError> {
        if start > 0 {
            return Ok(None);
        }
        Ok(Some((1, self.files.clone())))
    }
    fn changes(&mut self, cursor: JournalCursor) -> Result<(i64, Vec<Change>), SourceError> {
        let out = std::mem::take(&mut self.changes);
        let next = cursor.next_usn + i64::try_from(out.len()).unwrap();
        if let Some(j) = self.journal.as_mut() {
            j.next_usn = j.next_usn.max(next);
        }
        Ok((next, out))
    }
    fn resolve(&mut self, file_id: [u8; 16]) -> Option<String> {
        self.files
            .iter()
            .find(|f| f.file_id == file_id)
            .and_then(|f| f.path.clone())
    }
}

#[test]
fn pe_first_ordering_prioritises_pe_files_in_folders_over_1000_files() {
    let total = PE_FIRST_FOLDER_THRESHOLD + 200; // 1,200 files in one folder
    let mut files = Vec::with_capacity(total);
    let mut paths_by_id = BTreeMap::new();
    // Place non-PE files first and PE files at the very end to prove reordering.
    for i in 0..total {
        let ext = if i < 600 {
            "txt"
        } else if i < 900 {
            "ps1"
        } else if i < 1_050 {
            "msi"
        } else if i % 2 == 0 {
            "exe"
        } else {
            "dll"
        };
        let path = format!(r"C:\LargeFolder\file_{i:04}.{ext}");
        let id = fid(u32::try_from(i + 1).unwrap());
        paths_by_id.insert(id, path.clone());
        files.push(Listed {
            file_id: id,
            path: Some(path),
            directory: false,
        });
    }

    struct RecordingId {
        paths: BTreeMap<[u8; 16], String>,
        seen_order: Vec<String>,
    }
    impl Identifier for RecordingId {
        fn identify(&mut self, key: EntryKey) -> Identified {
            let path = self.paths.get(&key.file_id).cloned().unwrap_or_default();
            self.seen_order.push(path);
            let n = u32::from_le_bytes(key.file_id[..4].try_into().unwrap());
            Identified::Known {
                summary: Box::new(IdentitySummary {
                    executable_content: Some(true),
                    sha256: Some(sha(n)),
                    size: Some(64),
                    ..Default::default()
                }),
                user_writable: Some(false),
            }
        }
    }

    let mut vol = ScriptedVolume {
        files,
        journal: None,
        changes: Vec::new(),
        location: LocationClass::OsVolume,
    };
    let mut id = RecordingId {
        paths: paths_by_id,
        seen_order: Vec::new(),
    };
    let mut store = MemoryStore::default();
    let scope = InventoryScope {
        ads_scan: false,
        ..InventoryScope::default()
    };
    let mut engine = Engine::new(&scope);
    let clock = || (UtcTime(100), MonotonicTime(0));

    let report = engine
        .scan(
            &mut vol,
            &mut store,
            &mut id,
            &mut Unthrottled,
            &clock,
            Discovery::InitialScan,
        )
        .unwrap();
    assert!(report.complete);
    // 150 PE (.exe/.dll) + 300 scripts (.ps1) + 150 installers (.msi) = 600 candidates.
    assert_eq!(id.seen_order.len(), 600);
    // All 150 PE files MUST be processed first!
    for path in &id.seen_order[..150] {
        assert!(
            path.ends_with(".exe") || path.ends_with(".dll"),
            "expected PE first, got {path}"
        );
    }
    // Followed by all 300 scripts, then all 150 installers.
    for path in &id.seen_order[150..450] {
        assert!(path.ends_with(".ps1"), "expected script next, got {path}");
    }
    for path in &id.seen_order[450..600] {
        assert!(
            path.ends_with(".msi"),
            "expected installer last, got {path}"
        );
    }
}

#[test]
fn ads_scan_enumerates_and_retains_hidden_executable_streams() {
    struct AdsId {
        streams_by_id: BTreeMap<[u8; 16], Vec<StreamSummary>>,
        stream_calls: u32,
    }
    impl Identifier for AdsId {
        fn identify(&mut self, key: EntryKey) -> Identified {
            let n = u32::from_le_bytes(key.file_id[..4].try_into().unwrap());
            Identified::Known {
                summary: Box::new(IdentitySummary {
                    executable_content: Some(true),
                    sha256: Some(sha(n)),
                    size: Some(128),
                    ..Default::default()
                }),
                user_writable: Some(true),
            }
        }
        fn enumerate_streams(&mut self, key: EntryKey, _path: &str) -> Vec<StreamSummary> {
            self.stream_calls += 1;
            self.streams_by_id
                .get(&key.file_id)
                .cloned()
                .unwrap_or_default()
        }
    }

    let files = vec![
        Listed {
            file_id: fid(1),
            path: Some(r"C:\Users\Alice\notes.txt".into()),
            directory: false,
        },
        Listed {
            file_id: fid(2),
            path: Some(r"C:\Users\Alice\tool.exe".into()),
            directory: false,
        },
    ];
    let mut streams = BTreeMap::new();
    // Inert .txt file hiding an executable PE stream!
    streams.insert(
        fid(1),
        vec![StreamSummary {
            name: "hidden.exe".into(),
            size: 4096,
            executable_content: Some(true),
        }],
    );
    streams.insert(
        fid(2),
        vec![StreamSummary {
            name: "Zone.Identifier".into(),
            size: 28,
            executable_content: Some(false),
        }],
    );

    // 1. With ads_scan = true: hidden executable stream causes notes.txt to be inventoried.
    let mut vol = ScriptedVolume {
        files: files.clone(),
        journal: None,
        changes: Vec::new(),
        location: LocationClass::OsVolume,
    };
    let mut id = AdsId {
        streams_by_id: streams.clone(),
        stream_calls: 0,
    };
    let mut store = MemoryStore::default();
    let mut engine = Engine::new(&InventoryScope {
        ads_scan: true,
        ..InventoryScope::default()
    });
    let clock = || (UtcTime(10), MonotonicTime(0));
    let report = engine
        .scan(
            &mut vol,
            &mut store,
            &mut id,
            &mut Unthrottled,
            &clock,
            Discovery::InitialScan,
        )
        .unwrap();
    assert_eq!(report.added, 2);
    assert!(id.stream_calls >= 2);
    let txt = store.get(&key(1)).unwrap().unwrap();
    assert!(txt.identity.as_ref().unwrap().has_executable_content());
    assert_eq!(txt.identity.as_ref().unwrap().alternate_streams.len(), 1);
    let exe = store.get(&key(2)).unwrap().unwrap();
    assert_eq!(
        exe.identity.as_ref().unwrap().alternate_streams[0].name,
        "Zone.Identifier"
    );

    // 2. With ads_scan = false: inert .txt is skipped and no stream enumeration happens.
    let mut vol2 = ScriptedVolume {
        files,
        journal: None,
        changes: Vec::new(),
        location: LocationClass::OsVolume,
    };
    let mut id2 = AdsId {
        streams_by_id: streams,
        stream_calls: 0,
    };
    let mut store2 = MemoryStore::default();
    let mut engine2 = Engine::new(&InventoryScope {
        ads_scan: false,
        ..InventoryScope::default()
    });
    let report2 = engine2
        .scan(
            &mut vol2,
            &mut store2,
            &mut id2,
            &mut Unthrottled,
            &clock,
            Discovery::InitialScan,
        )
        .unwrap();
    assert_eq!(report2.added, 1);
    assert_eq!(id2.stream_calls, 0);
    assert!(store2.get(&key(1)).unwrap().is_none());
}

#[test]
fn skip_os_vendor_signed_in_windir_counts_without_uploading_individually() {
    let os_pub = OS_VENDOR_PUBLISHERS[0].to_owned();
    let mut by_id = BTreeMap::new();
    // 1. OS-vendor signed in C:\Windows\System32 -> suppressed & counted.
    by_id.insert(fid(1), ("trusted", Some(os_pub.clone())));
    // 2. OS-vendor signed in C:\Windows\WinSxS -> suppressed & counted.
    by_id.insert(fid(2), ("trusted", Some(os_pub.clone())));
    // 3. Unsigned in C:\Windows\System32 -> NOT suppressed (uploaded).
    by_id.insert(fid(3), ("unsigned", None));
    // 4. Third-party signed in C:\Windows\System32 -> NOT suppressed (uploaded).
    by_id.insert(fid(4), ("trusted", Some("Third Party Inc".into())));
    // 5. OS-vendor signed OUTSIDE \Windows -> NOT suppressed (uploaded).
    by_id.insert(fid(5), ("trusted", Some(os_pub)));

    struct SignId(BTreeMap<[u8; 16], (&'static str, Option<String>)>);
    impl Identifier for SignId {
        fn identify(&mut self, key: EntryKey) -> Identified {
            let n = u32::from_le_bytes(key.file_id[..4].try_into().unwrap());
            let (state, signer) = self.0.get(&key.file_id).cloned().unwrap();
            Identified::Known {
                summary: Box::new(IdentitySummary {
                    executable_content: Some(true),
                    sha256: Some(sha(n)),
                    size: Some(512),
                    signing_state: Some(state.into()),
                    signer,
                    ..Default::default()
                }),
                user_writable: Some(false),
            }
        }
    }

    let files = vec![
        Listed {
            file_id: fid(1),
            path: Some(r"C:\Windows\System32\notepad.exe".into()),
            directory: false,
        },
        Listed {
            file_id: fid(2),
            path: Some(r"C:\Windows\WinSxS\amd64_core\core.dll".into()),
            directory: false,
        },
        Listed {
            file_id: fid(3),
            path: Some(r"C:\Windows\System32\planted.exe".into()),
            directory: false,
        },
        Listed {
            file_id: fid(4),
            path: Some(r"C:\Windows\System32\driver.dll".into()),
            directory: false,
        },
        Listed {
            file_id: fid(5),
            path: Some(r"C:\Program Files\Tool\tool.exe".into()),
            directory: false,
        },
    ];

    let mut vol = ScriptedVolume {
        files,
        journal: None,
        changes: Vec::new(),
        location: LocationClass::OsVolume,
    };
    let mut id = SignId(by_id);
    let store = Arc::new(Mutex::new(MemoryStore::default()));
    let mut engine = Engine::new(&InventoryScope {
        skip_os_vendor_signed_in_windir: true,
        ..InventoryScope::default()
    });
    let clock = || (UtcTime(10), MonotonicTime(0));

    let report = {
        let mut s = store.lock().unwrap();
        engine
            .scan(
                &mut vol,
                &mut *s,
                &mut id,
                &mut Unthrottled,
                &clock,
                Discovery::InitialScan,
            )
            .unwrap()
    };
    assert_eq!(report.added, 5);
    assert_eq!(report.suppressed_os_vendor, 2);
    // Only the 3 non-suppressed files emit individual Added deltas.
    assert_eq!(report.deltas.len(), 3);

    // InventoryFiles::snapshot excludes the 2 suppressed files and reports their count.
    let inv_files = InventoryFiles::new(Arc::clone(&store));
    let listing = inv_files.snapshot().unwrap();
    assert_eq!(listing.suppressed_os_vendor_count, 2);
    assert_eq!(listing.identified.len(), 3);
    assert!(
        !listing
            .identified
            .iter()
            .any(|i| i.path.contains("notepad.exe") || i.path.contains("WinSxS"))
    );

    // Aged-out entries also leave the uploaded active set.
    {
        let mut s = store.lock().unwrap();
        let mut aged = s.get(&key(3)).unwrap().unwrap();
        aged.state = EntryState::Unreadable;
        aged.first_seen = UtcTime(0);
        s.put(aged).unwrap();
        let retired = age_entries(&mut *s, UtcTime(100 * 86_400_000_000), 90).unwrap();
        assert_eq!(retired, vec![key(3)]);
    }
    let after_age = inv_files.snapshot().unwrap();
    assert!(
        !after_age
            .present_unidentified
            .iter()
            .any(|p| p.contains("planted.exe"))
    );
}

#[test]
fn metadata_enrichment_joins_executions_writer_and_forwards_catalog_changes() {
    struct RecordingCatalog(Mutex<Vec<CatalogChange>>);
    impl CatalogChangeSink for RecordingCatalog {
        fn on_catalog_change(&self, change: CatalogChange) {
            self.0.lock().unwrap().push(change);
        }
    }

    let sink = Arc::new(RecordingCatalog(Mutex::new(Vec::new())));
    let mut store = MemoryStore::default();
    let mut entry = InvEntry::new(
        key(1),
        r"C:\Apps\tool.exe".into(),
        UtcTime(1_000_000),
        Discovery::InitialScan,
    );
    entry.stale = false;
    store.put(entry).unwrap();

    // Join execution events and verify rolling 7-day counter.
    let t0 = UtcTime(10 * 86_400_000_000);
    assert_eq!(
        record_execution_by_path(&mut store, r"c:\apps\TOOL.EXE", t0).unwrap(),
        1
    );
    assert_eq!(
        record_execution_by_path(&mut store, r"C:\Apps\tool.exe", UtcTime(t0.0 + 60_000_000))
            .unwrap(),
        1
    );
    let e = store.get(&key(1)).unwrap().unwrap();
    assert_eq!(e.exec_count_7d, 2);
    assert_eq!(e.last_executed, Some(UtcTime(t0.0 + 60_000_000)));

    // After >7 days, exec_count_7d rolls cleanly.
    let later = UtcTime(t0.0 + EXEC_WINDOW_7D_MICROS + 120_000_000);
    record_execution_by_path(&mut store, r"C:\Apps\tool.exe", later).unwrap();
    assert_eq!(store.get(&key(1)).unwrap().unwrap().exec_count_7d, 1);

    // Join Kernel-File ETW writer identity.
    let writer = WriterProcess {
        pid: 4242,
        created_micros: t0.0,
        image_path: r"C:\Windows\System32\msiexec.exe".into(),
        user_sid: Some("S-1-5-18".into()),
    };
    assert_eq!(
        record_writer_by_path(&mut store, r"C:\Apps\tool.exe", &writer).unwrap(),
        1
    );
    assert_eq!(
        store.get(&key(1)).unwrap().unwrap().writer.as_ref(),
        Some(&writer)
    );

    // Catalog directory .cat changes are forwarded to CatalogChangeSink.
    let cat_path = r"C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\pkg.cat";
    let mut vol = ScriptedVolume {
        files: vec![Listed {
            file_id: fid(10),
            path: Some(cat_path.into()),
            directory: false,
        }],
        journal: Some(JournalData {
            journal_id: 1,
            first_usn: 0,
            next_usn: 10,
            lowest_valid_usn: 0,
            max_usn: i64::MAX,
            maximum_size: 1 << 20,
        }),
        changes: vec![Change {
            key: key(10),
            flags: ChangeFlags::CREATED | ChangeFlags::CLOSED,
            directory: false,
            path: Some(cat_path.into()),
        }],
        location: LocationClass::OsVolume,
    };
    store
        .set_cursor(
            SERIAL,
            JournalCursor {
                journal_id: 1,
                next_usn: 10,
            },
        )
        .unwrap();

    struct NoopId;
    impl Identifier for NoopId {
        fn identify(&mut self, _: EntryKey) -> Identified {
            Identified::Known {
                summary: Box::new(IdentitySummary {
                    executable_content: Some(false),
                    ..Default::default()
                }),
                user_writable: Some(false),
            }
        }
    }

    let mut engine = Engine::new(&InventoryScope::default())
        .with_catalog_sink(Arc::clone(&sink) as Arc<dyn CatalogChangeSink>);
    let t = std::cell::Cell::new(0u64);
    let clock = || (UtcTime(100), MonotonicTime(t.get()));
    let _ = engine
        .poll(&mut vol, &mut store, &mut NoopId, &mut Unthrottled, &clock)
        .unwrap();
    t.set(u64::try_from(COALESCE_WINDOW.as_micros()).unwrap() + 1);
    let _ = engine
        .poll(&mut vol, &mut store, &mut NoopId, &mut Unthrottled, &clock)
        .unwrap();

    let recorded = sink.0.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![CatalogChange {
            path: cat_path.into(),
            kind: CatalogChangeKind::Added,
        }]
    );
}

#[test]
fn non_usn_watcher_polls_events_and_reconciles_on_overflow() {
    struct MockWatcher {
        batches: VecDeque<Vec<WatchEvent>>,
    }
    impl DirectoryWatcher for MockWatcher {
        fn root(&self) -> &str {
            r"\\fileserver\tools"
        }
        fn poll_events(&mut self) -> Result<Vec<WatchEvent>, WatchError> {
            Ok(self.batches.pop_front().unwrap_or_default())
        }
    }
    struct PeId;
    impl Identifier for PeId {
        fn identify(&mut self, key: EntryKey) -> Identified {
            Identified::Known {
                summary: Box::new(IdentitySummary {
                    executable_content: Some(true),
                    sha256: Some(format!("{:02x}", key.file_id[0]).repeat(32)),
                    size: Some(256),
                    ..Default::default()
                }),
                user_writable: Some(true),
            }
        }
    }

    let share_path = r"\\fileserver\tools\helper.exe";
    let mut vol = ScriptedVolume {
        files: vec![Listed {
            file_id: synthetic_file_id(share_path),
            path: Some(share_path.into()),
            directory: false,
        }],
        journal: None,
        changes: Vec::new(),
        location: LocationClass::Network,
    };
    let mut watcher = MockWatcher {
        batches: VecDeque::from([
            vec![WatchEvent {
                path: share_path.into(),
                kind: WatchEventKind::Added,
            }],
            Vec::new(),
            vec![WatchEvent {
                path: String::new(),
                kind: WatchEventKind::Overflow,
            }],
        ]),
    };
    let mut store = MemoryStore::default();
    let mut engine = Engine::new(&InventoryScope::default());
    let mono = std::cell::Cell::new(0u64);
    let clock = || (UtcTime(1_000), MonotonicTime(mono.get()));

    // First poll enqueues Added into coalescer.
    let p1 = engine
        .poll_watcher(
            &mut watcher,
            &mut vol,
            &mut store,
            &mut PeId,
            &mut Unthrottled,
            &clock,
        )
        .unwrap();
    assert!(matches!(p1, PollOutcome::Applied { deltas } if deltas.is_empty()));

    // Advance past coalesce window -> applied and tagged as Network.
    mono.set(u64::try_from(COALESCE_WINDOW.as_micros()).unwrap() + 10);
    let p2 = engine
        .poll_watcher(
            &mut watcher,
            &mut vol,
            &mut store,
            &mut PeId,
            &mut Unthrottled,
            &clock,
        )
        .unwrap();
    assert!(matches!(p2, PollOutcome::Applied { deltas } if deltas.len() == 1));
    let k = EntryKey {
        volume_serial: SERIAL,
        file_id: synthetic_file_id(share_path),
    };
    assert_eq!(
        store.get(&k).unwrap().unwrap().location_class,
        Some(LocationClass::Network)
    );

    // Overflow triggers reconciliation rescan.
    let p3 = engine
        .poll_watcher(
            &mut watcher,
            &mut vol,
            &mut store,
            &mut PeId,
            &mut Unthrottled,
            &clock,
        )
        .unwrap();
    assert!(matches!(p3, PollOutcome::Reconciled(r) if r.complete));
}

#[test]
fn bounded_high_churn_coalescing_and_backpressure_keeps_exact_final_state() {
    // Exercise rapid churn: create, overwrite multiple times, rename, and delete
    // across 2,500 files while staying bounded and producing exact final state.
    let mut coalescer = Coalescer::default();
    let mut store = MemoryStore::default();
    let mut mono = 0u64;
    let total_files = 2_500u32;

    for i in 0..total_files {
        let k = key(i + 1);
        let p = format!(r"C:\Temp\churn_{i:04}.exe");
        // Rapid burst of create + 3 content writes within <100ms.
        coalescer.push(
            Change {
                key: k,
                flags: ChangeFlags::CREATED,
                directory: false,
                path: Some(p.clone()),
            },
            MonotonicTime(mono),
        );
        for _ in 0..3 {
            mono += 10;
            coalescer.push(
                Change {
                    key: k,
                    flags: ChangeFlags::CONTENT,
                    directory: false,
                    path: None,
                },
                MonotonicTime(mono),
            );
        }
        // Even files are deleted immediately within the coalesce window (ephemeral temp files);
        // odd files are closed and survive.
        let end_flag = if i % 2 == 0 {
            ChangeFlags::DELETED | ChangeFlags::CLOSED
        } else {
            ChangeFlags::CLOSED
        };
        coalescer.push(
            Change {
                key: k,
                flags: end_flag,
                directory: false,
                path: None,
            },
            MonotonicTime(mono),
        );
    }

    assert!(coalescer.len() <= MAX_PENDING);
    // Advance past COALESCE_WINDOW so all 2,500 coalesced files release in one shot.
    mono += u64::try_from(COALESCE_WINDOW.as_micros()).unwrap() + 1;
    let ready = coalescer.ready(MonotonicTime(mono));
    assert_eq!(ready.len(), usize::try_from(total_files).unwrap());
    assert!(coalescer.is_empty());

    let mut added = 0usize;
    for c in &ready {
        let applied = crate::inventory::track::apply(&mut store, c, UtcTime(500)).unwrap();
        if applied.delta == Some(crate::inventory::track::DeltaKind::Added) {
            added += 1;
        }
    }
    // Ephemeral files created & deleted within the window never enter the store;
    // only the 1,250 surviving odd files are added!
    assert_eq!(added, 1_250);
    assert_eq!(store.len().unwrap(), 1_250);

    // Also verify hard backpressure cap above MAX_PENDING releases oldest forced entries.
    let overflow_count = MAX_PENDING + 25;
    for i in 0..overflow_count {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&u32::try_from(i).unwrap().to_le_bytes());
        coalescer.push(
            Change {
                key: EntryKey {
                    volume_serial: SERIAL,
                    file_id: id,
                },
                flags: ChangeFlags::CONTENT,
                directory: false,
                path: None,
            },
            MonotonicTime(u64::try_from(i).unwrap()),
        );
    }
    let evicted = coalescer.ready(MonotonicTime(u64::try_from(overflow_count).unwrap() + 1));
    assert_eq!(evicted.len(), 25);
    assert!(evicted.iter().all(|c| c.forced));
    assert_eq!(coalescer.len(), MAX_PENDING);
}
