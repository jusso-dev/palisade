use super::*;
use crate::inventory::engine::{Engine, PollOutcome, Unthrottled};
use crate::inventory::store::{InventoryStore, MemoryStore};
use crate::inventory::track::DeltaKind;
use std::fs;
use std::io::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Read the real journal, keeping only the file created by this test.
struct TestFile {
    source: JournalSource,
    id: [u8; 16],
}

impl VolumeSource for TestFile {
    fn serial(&self) -> u64 {
        self.source.serial()
    }
    fn journal(&mut self) -> Result<Option<JournalData>, SourceError> {
        self.source.journal()
    }
    fn list(&mut self, _: u64, _: i64) -> Result<Option<(u64, Vec<Listed>)>, SourceError> {
        panic!("the test must not scan other files on the runner")
    }
    fn changes(&mut self, cursor: JournalCursor) -> Result<(i64, Vec<Change>), SourceError> {
        let (next, mut changes) = self.source.changes(cursor)?;
        changes.retain(|change| change.key.file_id == self.id);
        Ok((next, changes))
    }
    fn resolve(&mut self, id: [u8; 16]) -> Option<String> {
        self.source.resolve(id)
    }
}

#[test]
fn ntfs_reports_an_owned_pe_creation_write_rename_and_deletion() {
    use crate::inventory::store::sqlite::tests::TestDb;
    let scratch = TestDb::new("native-usn");
    let dir = scratch.path().parent().unwrap().to_owned();
    let root = open_link_itself(&dir).unwrap();
    let opened = JournalVolume::of_file(&root).and_then(|v| v.query().map(|j| (v, j)));
    let (v, journal) = match opened {
        Ok(live) => live,
        Err(e) => {
            assert_ne!(
                std::env::var("PALISADE_REQUIRE_INVENTORY_JOURNAL").as_deref(),
                Ok("true"),
                "native NTFS journal required: {e}"
            );
            eprintln!("temp directory has no readable USN journal: {e}");
            return;
        }
    };
    let v = Arc::new(v);
    let command = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32/where.exe");
    let path = dir.join("first.exe");
    fs::copy(command, &path).unwrap();
    let meta = read_meta(&fs::File::open(&path).unwrap()).unwrap();
    let serial = meta.volume_serial.unwrap();
    let key = EntryKey {
        volume_serial: serial,
        file_id: meta.file_id.unwrap(),
    };
    let scope = InventoryScope::default();
    assert!(
        FixedVolumes
            .volumes(&scope)
            .iter()
            .any(|vol| vol.source.serial() == serial),
        "the installed file inventory must discover the native test volume"
    );
    let mut source = TestFile {
        source: JournalSource {
            volume: Arc::clone(&v),
            serial,
            fixed_volume: true,
            location_class: LocationClass::OsVolume,
        },
        id: key.file_id,
    };
    let mut identifier = FileidIdentifier {
        volume: v,
        policy_cache: None,
    };
    let mut engine = Engine::new(&scope);
    let mut store = MemoryStore::default();
    store
        .set_cursor(
            serial,
            JournalCursor {
                journal_id: journal.journal_id,
                next_usn: journal.next_usn,
            },
        )
        .unwrap();
    let mut observe = |want: DeltaKind| {
        let start = Instant::now();
        loop {
            let result = engine
                .poll(
                    &mut source,
                    &mut store,
                    &mut identifier,
                    &mut Unthrottled,
                    &|| (SystemClock.now_utc(), SystemClock.monotonic()),
                )
                .unwrap();
            if let PollOutcome::Applied { deltas } = result
                && deltas.contains(&(key, want))
            {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{want:?} did not reach inventory within five seconds"
            );
            std::thread::sleep(super::super::subsystem::POLL_INTERVAL);
        }
        store.get(&key).unwrap().unwrap()
    };
    let first = observe(DeltaKind::Added);
    let first_hash = first.current_identity().unwrap().sha256.clone().unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"inventory test")
        .unwrap();
    let modified = observe(DeltaKind::Modified);
    assert_ne!(
        modified.current_identity().unwrap().sha256.as_ref(),
        Some(&first_hash)
    );
    let renamed = dir.join("second.exe");
    fs::rename(path, &renamed).unwrap();
    assert!(observe(DeltaKind::Renamed).path.ends_with("second.exe"));
    fs::remove_file(renamed).unwrap();
    assert_eq!(
        observe(DeltaKind::Deleted).state,
        crate::inventory::entry::EntryState::Deleted
    );
}

#[test]
fn local_verbatim_stream_base_rejects_unc_and_existing_streams() {
    assert_eq!(
        local_verbatim_stream_base(r"C:\Users\alice\notes.txt").as_deref(),
        Some(r"\\?\C:\Users\alice\notes.txt")
    );
    assert_eq!(
        local_verbatim_stream_base(r"\\?\C:\Users\alice\notes.txt").as_deref(),
        Some(r"\\?\C:\Users\alice\notes.txt")
    );
    assert_eq!(
        local_verbatim_stream_base(r"\\?\Volume{1234}\notes.txt").as_deref(),
        Some(r"\\?\Volume{1234}\notes.txt")
    );
    for bad in [
        "",
        r"\\server\share\notes.txt",
        r"\\?\UNC\server\share\notes.txt",
        r"C:\Users\alice\",
        r"C:\Users\alice\notes.txt:Zone.Identifier",
        r"relative\notes.txt",
    ] {
        assert_eq!(local_verbatim_stream_base(bad), None, "{bad}");
    }
}
