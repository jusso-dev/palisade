//! Ransomware engine tests (#180): unit tests per layer, and scenario tests
//! that replay the shape of an attack (and of ordinary heavy use) through
//! the whole engine on in-memory doubles. Every payload is synthetic: the
//! "encrypted" data is pseudo-random bytes; nothing is encrypted.

// Tests may index: a panic is a test failure.
#![allow(clippy::indexing_slicing)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use palisade_core::{
    platform::{Clock, Hive, MonotonicTime, ProcessKey, RegistryValue, UserKnownFolders, UtcTime},
    test_util::MockRegistry,
};

use super::{
    behaviour::{FileEvent, Scorer, Signal},
    buffer::{FirstOffenceBuffer, Preserve},
    canary::{self, CanaryCheck, CanarySet},
    config::{self, Behaviour, CanaryAttribute, Sensitivity},
    engine::{self, HealthMonitor},
    locations::{self, FileOp, ProtectedSet, UserFolders},
    matcher::{AppMatch, path_under, wildcard_ci},
    memory::{MemoryFiles, MemoryStore, RecordingResponder, StepClock, pseudo_random},
    os_ids,
    recovery::{self, ServiceChange, Technique},
    response::{Connection, ResponseAction},
    *,
};

const DOCS: &str = r"C:\Users\alice\Documents";
const SECOND: u64 = 1_000_000;

fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        created: UtcTime(i64::from(pid) * 10),
    }
}

fn actor(pid: u32, image: &str) -> Actor {
    let mut a = Actor::new(key(pid), key(pid), image);
    a.sha256 = Some(format!("{pid:064x}"));
    a.user_sid = Some("S-1-5-21-1-2-3-1001".to_owned());
    a
}

fn child(pid: u32, root: u32, image: &str) -> Actor {
    let mut a = actor(pid, image);
    a.tree_root = key(root);
    a
}

fn signed(pid: u32, image: &str, publisher: &str, product: &str) -> Actor {
    let mut a = actor(pid, image);
    a.publisher = Some(publisher.to_owned());
    a.product = Some(product.to_owned());
    a
}

fn clock() -> StepClock {
    StepClock::new(1_765_000_000_000_000, 10 * SECOND)
}

fn alice() -> UserFolders {
    UserFolders {
        sid: "S-1-5-21-1-2-3-1001".to_owned(),
        folders: UserKnownFolders {
            user_profile: Some(r"C:\Users\alice".to_owned()),
            documents: Some(DOCS.to_owned()),
            desktop: Some(r"C:\Users\alice\Desktop".to_owned()),
            downloads: Some(r"D:\Downloads\alice".to_owned()),
            ..UserKnownFolders::default()
        },
    }
}

fn settings(mode: Mode) -> RansomwareProtection {
    let mut c = RansomwareProtection {
        mode,
        ..RansomwareProtection::default()
    };
    c.canary.folders = vec![DOCS.to_owned()];
    c
}

fn engine_with(config: RansomwareProtection) -> RansomwareEngine {
    let protected = ProtectedSet::resolve(&config, &[alice()], &MockRegistry::new(), &[]);
    let canaries = CanarySet::plan(
        &config.canary,
        &[r"C:\".to_owned()],
        &[alice()],
        b"device-secret",
    );
    RansomwareEngine::new(config, protected, canaries).unwrap()
}

fn engine(mode: Mode) -> RansomwareEngine {
    engine_with(settings(mode))
}

fn docx_original() -> Vec<u8> {
    let mut d = b"PK\x03\x04".to_vec();
    d.extend(b"word/document.xml ".repeat(200));
    d
}

fn overwrite(path: &str, seed: u64) -> Activity {
    Activity::File(FileEvent::Write {
        path: path.to_owned(),
        overwrite: true,
        head: pseudo_random(4096, seed),
        tail: pseudo_random(4096, seed.wrapping_add(99)),
    })
}

fn write_new(path: &str, head: Vec<u8>) -> Activity {
    Activity::File(FileEvent::Write {
        path: path.to_owned(),
        overwrite: false,
        head,
        tail: Vec::new(),
    })
}

fn file(event: FileEvent) -> Activity {
    Activity::File(event)
}

fn read(path: &str) -> Activity {
    file(FileEvent::Read {
        path: path.to_owned(),
    })
}

fn rename(from: &str, to: &str) -> Activity {
    file(FileEvent::Rename {
        from: from.to_owned(),
        to: to.to_owned(),
    })
}

fn delete(path: &str) -> Activity {
    file(FileEvent::Delete {
        path: path.to_owned(),
    })
}

const DATA: &str = r"D:\Data";

fn victim_files(store: &mut MemoryStore, n: usize) -> Vec<String> {
    victim_files_in(store, n, DOCS)
}

fn victim_files_in(store: &mut MemoryStore, n: usize, root: &str) -> Vec<String> {
    (0..n)
        .map(|i| {
            let path = format!(r"{root}\folder{}\report{i}.docx", i % 40);
            store.files.put(&path, docx_original());
            path
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

#[test]
fn wildcards_match_case_insensitively() {
    assert!(wildcard_ci("example*", "EXAMPLE Ltd"));
    assert!(wildcard_ci("a?c", "ABC"));
    assert!(wildcard_ci("*", ""));
    assert!(!wildcard_ci("a?c", "ac"));
    assert!(!wildcard_ci("abc", "abcd"));
    assert!(wildcard_ci("*tools*", "Example Tools Suite"));
}

#[test]
fn folders_cover_their_subtree_only() {
    assert!(path_under(DOCS, &format!(r"{DOCS}\a\b.docx")));
    assert!(path_under(
        r"c:\users\ALICE\documents",
        &format!(r"{DOCS}\x.pdf")
    ));
    assert!(path_under(
        r"?:\Users\*\Documents",
        r"E:\Users\bob\Documents\x.txt"
    ));
    assert!(path_under(DOCS, r"\\?\C:\Users\alice\Documents\x.txt"));
    assert!(path_under(DOCS, r"C:/Users/alice/Documents/x.txt"));
    assert!(!path_under(DOCS, r"C:\Users\alice\Documents2\x.txt"));
    assert!(!path_under(DOCS, r"C:\Users\alice\Documents\..\x.txt"));
    assert!(!path_under("", r"C:\x"));
}

#[test]
fn apps_match_by_publisher_and_product_or_hash_never_path() {
    let app = AppMatch::publisher("Example Ltd", "Example Editor");
    let mut a = signed(
        1,
        r"C:\Program Files\Editor\editor.exe",
        "Example Ltd",
        "Example Editor",
    );
    assert!(app.matches(&a));
    a.product = Some("Other".to_owned());
    assert!(!app.matches(&a));
    let unsigned = actor(2, r"C:\Program Files\Editor\editor.exe");
    assert!(!app.matches(&unsigned));
    let by_hash = AppMatch::Hash {
        sha256: format!("{:064X}", 2),
    };
    assert!(by_hash.matches(&unsigned));
}

#[test]
fn wildcard_only_publishers_and_bad_hashes_are_rejected() {
    assert!(AppMatch::publisher("*", "*").problem().is_some());
    assert!(AppMatch::publisher("  ", "x").problem().is_some());
    assert!(AppMatch::publisher("Example", "").problem().is_some());
    assert!(AppMatch::publisher("Example*", "*").problem().is_none());
    assert!(
        AppMatch::Hash {
            sha256: "abc".to_owned()
        }
        .problem()
        .is_some()
    );
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[test]
fn the_default_configuration_is_the_issue_default() {
    let c = RansomwareProtection::default();
    assert_eq!(c.mode, Mode::Detect);
    assert!(c.validate().is_ok());
    assert_eq!(c.behaviour.window_secs, 30);
    assert_eq!(
        (c.behaviour.trigger_files, c.behaviour.trigger_secs),
        (3, 10)
    );
    assert_eq!(c.behaviour.entropy_millibits, 7500);
    assert_eq!(c.buffer.files_per_tree, 10);
    assert_eq!(c.buffer.max_bytes(), 512 * 1024 * 1024);
    assert_eq!(c.response.detect, [ResponseAction::AlertOnly]);
    assert_eq!(c.response.restrict, [ResponseAction::KillTree]);
    assert!(!c.response.auto_block);
    assert!(!c.network_shares);
    for loc in [
        config::DOCUMENTS,
        config::DESKTOP,
        config::PICTURES,
        config::MUSIC,
        config::VIDEOS,
        config::DOWNLOADS,
        config::CLOUD_SYNC_ROOTS,
    ] {
        assert!(c.protected_locations.iter().any(|l| l == loc), "{loc}");
    }
    for ext in ["docx", "pdf", "jpg", "zip", "sqlite", "dwg", "rs", "vhdx"] {
        assert!(c.is_protected_extension(Some(ext)), "{ext}");
    }
    assert!(!c.is_protected_extension(Some("exe")));
    assert!(!c.is_protected_extension(None));
    assert_eq!(c.canary.file_types, ["docx", "xlsx", "pdf", "jpg"]);
    assert_eq!(c.canary.attribute, CanaryAttribute::Hidden);
}

#[test]
fn the_configuration_reads_from_toml_with_defaults() {
    let c: RansomwareProtection = toml::from_str(
        r#"
        mode = "restrict"
        network_shares = true
        protected_extensions = ["docx"]
        authorised_apps = [
            { by = "publisher", publisher = "Example Ltd", product = "Example Editor" },
            { by = "hash", sha256 = "0000000000000000000000000000000000000000000000000000000000000001" },
        ]
        [behaviour]
        sensitivity = "high"
        exclusions = [{ by = "publisher", publisher = "Example Backup Co", product = "*" }]
        [response]
        restrict = ["kill_tree", "isolate_host", "block_hash"]
        auto_block = true
        "#,
    )
    .unwrap();
    assert_eq!(c.mode, Mode::Restrict);
    assert_eq!(c.authorised_apps.len(), 2);
    assert_eq!(c.behaviour.sensitivity, Sensitivity::High);
    assert_eq!(c.behaviour.window_secs, 30);
    assert_eq!(c.response.restrict.len(), 3);
    assert!(c.validate().is_ok());
}

#[test]
fn unknown_keys_are_rejected() {
    assert!(toml::from_str::<RansomwareProtection>("mode_name = \"detect\"").is_err());
    assert!(toml::from_str::<RansomwareProtection>("[behaviour]\nwindow = 3").is_err());
    assert!(toml::from_str::<RansomwareProtection>("mode = \"block\"").is_err());
}

#[test]
fn every_invalid_setting_is_reported() {
    let mut c = RansomwareProtection::default();
    c.authorised_apps.push(AppMatch::publisher("*", "*"));
    c.protected_extensions.push(".DOCX".to_owned());
    c.behaviour.window_secs = 5;
    c.behaviour.trigger_secs = 10;
    c.behaviour.entropy_millibits = 9000;
    c.behaviour.mass_rename_files = 1;
    c.canary.file_types.push("exe".to_owned());
    c.canary.name_suffix = "a/b".to_owned();
    c.buffer.max_mib = 0;
    c.response.top_files = 0;
    let problems = c.validate().unwrap_err();
    assert_eq!(problems.len(), 9, "{problems:#?}");
    assert!(RansomwareEngine::new(c, ProtectedSet::default(), CanarySet::default()).is_err());
}

#[test]
fn sensitivity_scales_the_threshold() {
    let mut b = Behaviour::default();
    assert_eq!(b.threshold(), 3);
    b.sensitivity = Sensitivity::Low;
    assert_eq!(b.threshold(), 6);
    b.sensitivity = Sensitivity::High;
    assert_eq!(b.threshold(), 2);
    b.trigger_files = 1;
    assert_eq!(b.threshold(), 2);
}

// ---------------------------------------------------------------------------
// Protected locations
// ---------------------------------------------------------------------------

#[test]
fn placeholders_expand_to_each_users_folders_and_a_fallback() {
    let c = RansomwareProtection::default();
    let set = ProtectedSet::resolve(&c, &[alice()], &MockRegistry::new(), &[]);
    for path in [
        r"C:\Users\alice\Documents\a.docx",
        r"C:\Users\alice\Pictures\a.jpg",
        r"C:\Users\alice\Music\a.mp3",
        r"D:\Downloads\alice\a.pdf",
        r"C:\Users\carol\Desktop\a.docx",
    ] {
        assert!(set.in_location(path), "{path}");
    }
    assert!(!set.in_location(r"C:\Users\alice\AppData\Local\a.docx"));
    assert!(!set.in_location(r"C:\Temp\a.docx"));
}

#[test]
fn cloud_sync_roots_come_from_the_registrations() {
    let mut reg = MockRegistry::new();
    let base = os_ids::SYNC_ROOT_MANAGER;
    let p1 = format!(r"{base}\ExampleSync!S-1-5-21-1-2-3-1001!Personal\UserSyncRoots");
    let p2 = format!(r"{base}\OtherCloud!S-1-5-21-1-2-3-1001\UserSyncRoots");
    let p3 = format!(r"{base}\Broken\UserSyncRoots");
    reg.set_value(
        Hive::LocalMachine,
        &p1,
        "S-1-5-21-1-2-3-1001",
        RegistryValue::String(r"C:\Users\alice\ExampleSync".to_owned()),
    );
    reg.set_value(
        Hive::LocalMachine,
        &p2,
        "S-1-5-21-1-2-3-1001",
        RegistryValue::ExpandString(r"E:\Cloud\alice".to_owned()),
    );
    reg.set_value(
        Hive::LocalMachine,
        &p3,
        "S-1-5-21-1-2-3-1001",
        RegistryValue::String("relative\\path".to_owned()),
    );
    reg.set_value(
        Hive::LocalMachine,
        &p1,
        "S-1-5-21-9-9-9-9",
        RegistryValue::String(r"C:\Users\mallory\Sync".to_owned()),
    );
    let roots = locations::cloud_sync_roots(&reg, &[alice()]);
    assert_eq!(roots.len(), 2, "{roots:?}");
    let set = ProtectedSet::resolve(&RansomwareProtection::default(), &[alice()], &reg, &[]);
    assert!(set.in_location(r"E:\Cloud\alice\x.xlsx"));
    assert!(set.in_location(r"C:\Users\alice\ExampleSync\x.xlsx"));
    assert!(!set.in_location(r"C:\Users\mallory\Sync\x.xlsx"));
}

#[test]
fn missing_sync_root_registrations_are_not_an_error() {
    assert!(locations::cloud_sync_roots(&MockRegistry::new(), &[alice()]).is_empty());
}

#[test]
fn network_shares_are_protected_only_when_enabled() {
    let mut c = RansomwareProtection::default();
    let off = ProtectedSet::resolve(&c, &[], &MockRegistry::new(), &['Z']);
    assert!(!off.in_location(r"\\server\share\x.docx"));
    assert!(!off.in_location(r"Z:\x.docx"));
    c.network_shares = true;
    let on = ProtectedSet::resolve(&c, &[], &MockRegistry::new(), &['z']);
    assert!(on.in_location(r"\\server\share\x.docx"));
    assert!(on.in_location(r"Z:\x.docx"));
    assert!(!on.in_location(r"Y:\x.docx"));
}

#[test]
fn restrict_blocks_unauthorised_modification_and_detect_logs_it() {
    let set = ProtectedSet::from_folders(&[DOCS], false);
    let path = format!(r"{DOCS}\a.docx");
    let bad = actor(1, r"C:\Temp\tool.exe");
    for (mode, expected) in [
        (Mode::Restrict, Verdict::Block),
        (Mode::Detect, Verdict::Log),
        (Mode::Off, Verdict::Allow),
    ] {
        let c = settings(mode);
        for op in [
            FileOp::Create,
            FileOp::Write { overwrite: true },
            FileOp::Delete,
            FileOp::Rename {
                to: format!(r"{DOCS}\a.docx.locked"),
            },
        ] {
            assert_eq!(
                set.check(&c, &bad, &path, &op).0,
                expected,
                "{mode:?} {op:?}"
            );
        }
        assert_eq!(set.check(&c, &bad, &path, &FileOp::Read).0, Verdict::Allow);
    }
}

#[test]
fn moving_an_unprotected_file_into_a_protected_location_is_refused() {
    let set = ProtectedSet::from_folders(&[DOCS], false);
    let c = settings(Mode::Restrict);
    let bad = actor(1, r"C:\Temp\tool.exe");
    let (v, refusal) = set.check(
        &c,
        &bad,
        r"C:\Temp\payload.docx",
        &FileOp::Rename {
            to: format!(r"{DOCS}\report.docx"),
        },
    );
    assert_eq!(v, Verdict::Block);
    assert_eq!(refusal.unwrap().path, format!(r"{DOCS}\report.docx"));
}

#[test]
fn unprotected_extensions_and_locations_are_allowed() {
    let set = ProtectedSet::from_folders(&[DOCS], false);
    let c = settings(Mode::Restrict);
    let bad = actor(1, r"C:\Temp\tool.exe");
    let w = FileOp::Write { overwrite: true };
    assert_eq!(
        set.check(&c, &bad, &format!(r"{DOCS}\a.exe"), &w).0,
        Verdict::Allow
    );
    assert_eq!(set.check(&c, &bad, r"C:\Temp\a.docx", &w).0, Verdict::Allow);
}

#[test]
fn authorised_apps_and_trusted_writers_may_modify_protected_files() {
    let set = ProtectedSet::from_folders(&[DOCS], false);
    let mut c = settings(Mode::Restrict);
    c.authorised_apps
        .push(AppMatch::publisher("Example Ltd", "Example Editor"));
    let path = format!(r"{DOCS}\a.docx");
    let w = FileOp::Write { overwrite: true };
    let editor = signed(1, r"C:\Apps\editor.exe", "Example Ltd", "Example Editor");
    assert_eq!(set.check(&c, &editor, &path, &w).0, Verdict::Allow);
    let mut writer = actor(2, r"C:\Apps\sync.exe");
    writer.trusted_writer = true;
    assert_eq!(set.check(&c, &writer, &path, &w).0, Verdict::Allow);
    let mut agent = actor(3, r"C:\Program Files\Palisade\palisade-agent.exe");
    agent.is_agent = true;
    assert_eq!(set.check(&c, &agent, &path, &w).0, Verdict::Allow);
}

#[test]
fn a_path_never_authorises_a_process() {
    let set = ProtectedSet::from_folders(&[DOCS], false);
    let mut c = settings(Mode::Restrict);
    c.authorised_apps
        .push(AppMatch::publisher("Example Ltd", "Example Editor"));
    // Same path as the authorised editor, but unsigned.
    let imposter = actor(1, r"C:\Apps\editor.exe");
    let (v, _) = set.check(
        &c,
        &imposter,
        &format!(r"{DOCS}\a.docx"),
        &FileOp::Write { overwrite: true },
    );
    assert_eq!(v, Verdict::Block);
}

#[test]
fn signed_script_hosts_are_not_authorised_by_publisher() {
    let set = ProtectedSet::from_folders(&[DOCS], false);
    let c = settings(Mode::Restrict);
    let host = signed(
        1,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        os_ids::OS_PUBLISHER,
        os_ids::OS_PRODUCT,
    );
    let path = format!(r"{DOCS}\a.docx");
    let w = FileOp::Write { overwrite: true };
    assert_eq!(set.check(&c, &host, &path, &w).0, Verdict::Block);
    let shell = signed(
        2,
        r"C:\Windows\explorer.exe",
        os_ids::OS_PUBLISHER,
        os_ids::OS_PRODUCT,
    );
    assert_eq!(set.check(&c, &shell, &path, &w).0, Verdict::Allow);
}

#[test]
fn frozen_registry_keys_and_their_subkeys_are_protected() {
    let mut c = settings(Mode::Restrict);
    c.freeze_registry_keys = vec![r"HKLM\SOFTWARE\Example\Backup".to_owned()];
    let bad = actor(1, r"C:\Temp\tool.exe");
    assert_eq!(
        locations::check_registry(&c, &bad, r"hklm\software\example\backup\Schedule"),
        Verdict::Block
    );
    assert_eq!(
        locations::check_registry(&c, &bad, r"HKLM\SOFTWARE\Example\Backup"),
        Verdict::Block
    );
    assert_eq!(
        locations::check_registry(&c, &bad, r"HKLM\SOFTWARE\Example\BackupOther"),
        Verdict::Allow
    );
    c.mode = Mode::Detect;
    assert_eq!(
        locations::check_registry(&c, &bad, r"HKLM\SOFTWARE\Example\Backup"),
        Verdict::Log
    );
}

// ---------------------------------------------------------------------------
// Behaviour
// ---------------------------------------------------------------------------

fn scorer() -> Scorer {
    Scorer::new(&Behaviour::default(), 20)
}

fn write_event(path: &str, overwrite: bool, head: Vec<u8>) -> FileEvent {
    FileEvent::Write {
        path: path.to_owned(),
        overwrite,
        head,
        tail: Vec::new(),
    }
}

#[test]
fn three_high_entropy_overwrites_in_ten_seconds_trigger() {
    let mut s = scorer();
    let t = key(1);
    for i in 0..2_u64 {
        let o = s.observe(
            t,
            MonotonicTime(i * SECOND),
            &write_event(
                &format!(r"{DOCS}\{i}.txt"),
                true,
                pseudo_random(4096, i + 1),
            ),
        );
        assert_eq!(o.signals, [Signal::HighEntropyOverwrite]);
        assert!(o.triggered.is_none());
    }
    let o = s.observe(
        t,
        MonotonicTime(2 * SECOND),
        &write_event(&format!(r"{DOCS}\2.txt"), true, pseudo_random(4096, 9)),
    );
    let trig = o.triggered.unwrap();
    assert_eq!(trig.score, 3);
    assert_eq!(trig.top_files.len(), 3);
    assert_eq!(trig.counts.writes, 3);
}

#[test]
fn slow_suspicious_writes_do_not_trigger() {
    let mut s = scorer();
    for i in 0..10_u64 {
        let o = s.observe(
            key(1),
            MonotonicTime(i * 11 * SECOND),
            &write_event(
                &format!(r"{DOCS}\{i}.txt"),
                true,
                pseudo_random(4096, i + 1),
            ),
        );
        assert!(o.triggered.is_none(), "{i}");
    }
}

#[test]
fn compressed_and_low_entropy_writes_are_not_suspicious() {
    let mut s = scorer();
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend(pseudo_random(4092, 3));
    let mut jpeg = b"\xff\xd8\xff\xe0".to_vec();
    jpeg.extend(pseudo_random(4092, 4));
    let text = b"plain document text ".repeat(200);
    for (name, head) in [("a.docx", zip), ("b.jpg", jpeg), ("c.txt", text)] {
        let o = s.observe(
            key(1),
            MonotonicTime(0),
            &write_event(&format!(r"{DOCS}\{name}"), true, head),
        );
        assert!(o.signals.is_empty(), "{name}: {:?}", o.signals);
    }
}

#[test]
fn new_files_with_random_data_are_not_overwrites() {
    let mut s = scorer();
    for i in 0..10_u64 {
        let o = s.observe(
            key(1),
            MonotonicTime(i),
            &write_event(
                &format!(r"C:\Temp\blob{i}.bin"),
                false,
                pseudo_random(4096, i + 1),
            ),
        );
        assert!(o.signals.is_empty());
        assert!(o.triggered.is_none());
    }
}

#[test]
fn partial_encryption_of_the_first_four_kib_is_seen() {
    let mut s = scorer();
    let o = s.observe(
        key(1),
        MonotonicTime(0),
        &FileEvent::Write {
            path: format!(r"{DOCS}\a.docx"),
            overwrite: true,
            head: pseudo_random(4096, 5),
            tail: b"PK\x05\x06 central directory".repeat(100),
        },
    );
    assert!(o.signals.contains(&Signal::HighEntropyOverwrite));
    assert!(o.signals.contains(&Signal::MagicMismatch));
}

#[test]
fn renaming_to_a_new_unknown_extension_is_suspicious() {
    let mut s = scorer();
    let o = s.observe(
        key(1),
        MonotonicTime(0),
        &FileEvent::Rename {
            from: format!(r"{DOCS}\a.docx"),
            to: format!(r"{DOCS}\a.docx.locked"),
        },
    );
    assert_eq!(o.signals, [Signal::ExtensionChanged]);
    for (from, to) in [
        ("a.docx", "a.pdf"),
        ("a.tmp", "a.docx"),
        ("a.docx", "a.docx.bak"),
        ("noext", "noext.weird"),
    ] {
        let o = s.observe(
            key(2),
            MonotonicTime(0),
            &FileEvent::Rename {
                from: format!(r"{DOCS}\{from}"),
                to: format!(r"{DOCS}\{to}"),
            },
        );
        assert!(o.signals.is_empty(), "{from} -> {to}: {:?}", o.signals);
    }
}

#[test]
fn a_mass_rename_triggers_on_its_own() {
    let mut s = scorer();
    let mut triggered = None;
    for i in 0..5_u64 {
        let o = s.observe(
            key(1),
            MonotonicTime(i * 3 * SECOND),
            &FileEvent::Rename {
                from: format!(r"{DOCS}\{i}.xlsx"),
                to: format!(r"{DOCS}\{i}.xlsx.crypt"),
            },
        );
        if o.triggered.is_some() {
            triggered = Some((i, o));
            break;
        }
    }
    let (_, o) = triggered.unwrap();
    assert!(o.signals.contains(&Signal::ExtensionChanged));
    assert!(
        o.triggered
            .unwrap()
            .signals
            .contains(&Signal::ExtensionChanged)
    );
}

#[test]
fn copy_encrypt_delete_is_recognised() {
    let mut s = scorer();
    let t = key(1);
    let src = format!(r"{DOCS}\a.docx");
    s.observe(t, MonotonicTime(0), &FileEvent::Read { path: src.clone() });
    let o = s.observe(
        t,
        MonotonicTime(1),
        &write_event(
            &format!(r"{DOCS}\a.docx.enc"),
            false,
            pseudo_random(4096, 1),
        ),
    );
    assert!(o.signals.is_empty());
    let o = s.observe(t, MonotonicTime(2), &FileEvent::Delete { path: src });
    assert_eq!(o.signals, [Signal::ReadWriteDelete]);
}

#[test]
fn safe_save_is_not_copy_encrypt_delete() {
    let mut s = scorer();
    let t = key(1);
    let src = format!(r"{DOCS}\a.docx");
    s.observe(t, MonotonicTime(0), &FileEvent::Read { path: src.clone() });
    s.observe(
        t,
        MonotonicTime(1),
        &write_event(&format!(r"{DOCS}\~WRL0001.tmp"), false, docx_original()),
    );
    let o = s.observe(
        t,
        MonotonicTime(2),
        &FileEvent::Delete { path: src.clone() },
    );
    assert!(o.signals.is_empty());
    let o = s.observe(
        t,
        MonotonicTime(3),
        &FileEvent::Rename {
            from: format!(r"{DOCS}\~WRL0001.tmp"),
            to: src,
        },
    );
    assert!(o.signals.is_empty());
}

#[test]
fn a_ransom_note_in_many_folders_with_a_suspicious_file_triggers() {
    let mut s = scorer();
    let t = key(1);
    for i in 0..3_u64 {
        let o = s.observe(
            t,
            MonotonicTime(i),
            &FileEvent::Create {
                path: format!(r"{DOCS}\d{i}\README_RESTORE.txt"),
            },
        );
        assert!(o.triggered.is_none());
        if i == 2 {
            assert_eq!(o.signals, [Signal::RansomNote]);
        }
    }
    let o = s.observe(
        t,
        MonotonicTime(4),
        &write_event(&format!(r"{DOCS}\d0\a.txt"), true, pseudo_random(4096, 1)),
    );
    assert!(o.triggered.unwrap().signals.contains(&Signal::RansomNote));
}

#[test]
fn shell_files_in_many_folders_are_not_ransom_notes() {
    let mut s = scorer();
    for i in 0..30_u64 {
        let o = s.observe(
            key(1),
            MonotonicTime(i),
            &FileEvent::Create {
                path: format!(r"{DOCS}\d{i}\desktop.ini"),
            },
        );
        assert!(o.signals.is_empty());
    }
}

#[test]
fn signals_are_scored_per_process_tree() {
    let mut s = scorer();
    for i in 0..6_u64 {
        let o = s.observe(
            key(u32::try_from(i).unwrap() + 1),
            MonotonicTime(i),
            &write_event(
                &format!(r"{DOCS}\{i}.txt"),
                true,
                pseudo_random(4096, i + 1),
            ),
        );
        assert!(o.triggered.is_none());
    }
    assert_eq!(s.tracked_trees(), 6);
}

#[test]
fn a_tree_triggers_once_until_forgotten() {
    let mut s = scorer();
    let t = key(1);
    let mut triggers = 0;
    for i in 0..20_u64 {
        let o = s.observe(
            t,
            MonotonicTime(i),
            &write_event(
                &format!(r"{DOCS}\{i}.txt"),
                true,
                pseudo_random(4096, i + 1),
            ),
        );
        triggers += usize::from(o.triggered.is_some());
    }
    assert_eq!(triggers, 1);
    s.forget(t);
    assert_eq!(s.tracked_trees(), 0);
}

#[test]
fn idle_trees_are_evicted_after_the_window() {
    let mut s = scorer();
    s.observe(
        key(1),
        MonotonicTime(0),
        &FileEvent::Read {
            path: "C:\\a".to_owned(),
        },
    );
    s.observe(
        key(2),
        MonotonicTime(31 * SECOND),
        &FileEvent::Read {
            path: "C:\\b".to_owned(),
        },
    );
    assert_eq!(s.tracked_trees(), 1);
}

#[test]
fn tracked_trees_are_bounded() {
    let mut s = scorer();
    for pid in 0..u32::try_from(behaviour::MAX_TREES + 10).unwrap() {
        s.observe(
            key(pid),
            MonotonicTime(u64::from(pid)),
            &FileEvent::Read {
                path: "C:\\a".to_owned(),
            },
        );
    }
    assert!(s.tracked_trees() <= behaviour::MAX_TREES);
}

// ---------------------------------------------------------------------------
// Canaries
// ---------------------------------------------------------------------------

#[test]
fn canaries_sort_first_and_last_in_every_folder() {
    let c = settings(Mode::Detect).canary;
    let set = CanarySet::plan(&c, &[], &[alice()], b"s");
    assert_eq!(set.len(), 8);
    let names: Vec<String> = set.plans().map(|p| file_name(&p.path).to_owned()).collect();
    let mut listing = names.clone();
    listing.extend(["Budget.xlsx", "aaa.docx", "zzz.pdf", "~$lock.docx"].map(str::to_owned));
    listing.sort();
    assert!(listing.first().unwrap().starts_with("!!!"), "{listing:?}");
    assert!(listing.last().unwrap().starts_with("~~~"), "{listing:?}");
}

#[test]
fn canary_names_differ_between_devices_and_use_the_prefix_and_suffix() {
    let mut c = settings(Mode::Detect).canary;
    c.name_prefix = "Q3-".to_owned();
    c.name_suffix = "-final".to_owned();
    let a = CanarySet::plan(&c, &[], &[alice()], b"device-a");
    let b = CanarySet::plan(&c, &[], &[alice()], b"device-b");
    let pa: Vec<&str> = a.plans().map(|p| p.path.as_str()).collect();
    let pb: Vec<&str> = b.plans().map(|p| p.path.as_str()).collect();
    assert_ne!(pa, pb);
    assert!(
        pa.iter()
            .all(|p| p.contains("Q3-") && p.contains("-final."))
    );
    let again = CanarySet::plan(&c, &[], &[alice()], b"device-a");
    assert_eq!(a, again);
}

#[test]
fn canaries_go_in_volume_roots_documents_and_desktop_by_default() {
    let c = RansomwareProtection::default().canary;
    let set = CanarySet::plan(
        &c,
        &[r"C:\".to_owned(), r"D:\".to_owned()],
        &[alice()],
        b"s",
    );
    let dirs: std::collections::BTreeSet<String> = set
        .plans()
        .map(|p| parent_dir(&p.path).to_owned())
        .collect();
    assert_eq!(
        dirs.into_iter().collect::<Vec<_>>(),
        [
            "C:",
            r"C:\Users\alice\Desktop",
            r"C:\Users\alice\Documents",
            "D:"
        ]
    );
    assert_eq!(set.len(), 4 * 4 * 2);
}

#[test]
fn canary_content_is_a_valid_file_of_its_type() {
    for ext in canary::SUPPORTED_TYPES {
        let data = canary::content(ext).unwrap();
        assert_eq!(
            entropy::magic_mismatch(ext, &data),
            None,
            "{ext} must start with its own magic"
        );
    }
    let docx = canary::content("docx").unwrap();
    assert!(docx.ends_with(&[0, 0]) && docx.windows(4).any(|w| w == b"PK\x05\x06"));
    let jpeg = canary::content("jpg").unwrap();
    assert!(jpeg.ends_with(&[0xff, 0xd9]));
    assert!(canary::content("exe").is_none());
}

#[test]
fn canary_attributes_follow_the_setting_and_skip_indexing() {
    for (attr, hidden, system) in [
        (CanaryAttribute::Hidden, true, false),
        (CanaryAttribute::SystemHidden, true, true),
        (CanaryAttribute::Visible, false, false),
    ] {
        let a = canary::Attributes::from(attr);
        assert_eq!(
            (a.hidden, a.system, a.not_content_indexed),
            (hidden, system, true)
        );
    }
}

#[test]
fn touching_a_canary_is_a_detection_but_reading_is_logged() {
    let set = CanarySet::plan(&settings(Mode::Detect).canary, &[], &[alice()], b"s");
    let path = set.plans().next().unwrap().path.clone();
    let upper = path.to_uppercase();
    assert!(matches!(
        set.check(&path, &FileOp::Read, false),
        CanaryCheck::Read(_)
    ));
    for op in [
        FileOp::Write { overwrite: true },
        FileOp::Delete,
        FileOp::Rename { to: "x".to_owned() },
    ] {
        assert!(matches!(
            set.check(&upper, &op, false),
            CanaryCheck::Tripped { .. }
        ));
        assert_eq!(set.check(&path, &op, true), CanaryCheck::NotCanary);
    }
    assert!(set.is_canary(&upper));
    assert!(!set.is_canary(&format!(r"{DOCS}\report.docx")));
}

#[test]
fn missing_or_changed_canaries_are_planted_again() {
    let set = CanarySet::plan(&settings(Mode::Detect).canary, &[], &[alice()], b"s");
    let mut disk = MemoryFiles::new();
    let first = set.reseed(&mut disk);
    assert_eq!(first.planted.len(), set.len());
    assert!(set.reseed(&mut disk).planted.is_empty());
    let victim = set.plans().next().unwrap().path.clone();
    disk.remove(&victim);
    let other = set.plans().nth(1).unwrap().path.clone();
    disk.put(&other, pseudo_random(64, 1));
    let again = set.reseed(&mut disk);
    assert_eq!(again.planted.len(), 2);
    assert!(disk.attributes(&victim).unwrap().not_content_indexed);
    disk.remove(&victim);
    disk.read_only = true;
    let failed = set.reseed(&mut disk);
    assert_eq!(failed.failed.len(), 1);
}

// ---------------------------------------------------------------------------
// Recovery tamper
// ---------------------------------------------------------------------------

#[test]
fn shadow_copy_and_recovery_tampering_is_recognised() {
    let cases: &[(&str, Technique)] = &[
        (
            "vssadmin delete shadows /all /quiet",
            Technique::ShadowCopyDelete,
        ),
        (
            r#""C:\Windows\System32\VSSADMIN.EXE" Delete Shadows /For=C: /Oldest"#,
            Technique::ShadowCopyDelete,
        ),
        (
            "C:/Windows/System32/vssadmin.exe delete shadows /all",
            Technique::ShadowCopyDelete,
        ),
        (
            r#""C:/Windows/System32/VSSADMIN.EXE" delete shadows /all /quiet"#,
            Technique::ShadowCopyDelete,
        ),
        (
            "/Windows/System32/vssadmin.exe delete shadows /all",
            Technique::ShadowCopyDelete,
        ),
        (
            "C:\\Windows/System32\\wbadmin.exe delete catalog -quiet",
            Technique::BackupDelete,
        ),
        (
            "cmd.exe /c vssadmin.exe delete shadows /all",
            Technique::ShadowCopyDelete,
        ),
        (
            "v^ssadmin del^ete ^shadows /all",
            Technique::ShadowCopyDelete,
        ),
        (
            "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB",
            Technique::ShadowStorageResize,
        ),
        ("wmic shadowcopy delete", Technique::ShadowCopyDelete),
        (
            "wmic.exe /namespace:\\\\root\\cimv2 path win32_shadowcopy delete",
            Technique::ShadowCopyDelete,
        ),
        ("diskshadow delete shadows all", Technique::ShadowCopyDelete),
        ("wbadmin delete catalog -quiet", Technique::BackupDelete),
        (
            "wbadmin DELETE SYSTEMSTATEBACKUP -keepVersions:0",
            Technique::BackupDelete,
        ),
        (
            "bcdedit /set {default} recoveryenabled no",
            Technique::BootRecoveryDisabled,
        ),
        (
            "bcdedit.exe -set {default} recoveryenabled No",
            Technique::BootRecoveryDisabled,
        ),
        (
            "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
            Technique::BootFailuresIgnored,
        ),
        (
            "powershell -c \"Get-WmiObject Win32_ShadowCopy | Remove-WmiObject\"",
            Technique::ShadowCopyDelete,
        ),
        (
            "pwsh -c \"Get-CimInstance Win32_ShadowCopy | Remove-CimInstance\"",
            Technique::ShadowCopyDelete,
        ),
        (
            "powershell -c \"(Get-WmiObject Win32_ShadowCopy).Delete()\"",
            Technique::ShadowCopyDelete,
        ),
        (
            "powershell Remove-WBBackupSet -Force",
            Technique::BackupDelete,
        ),
        ("net stop vss", Technique::ServiceStopped),
        ("sc.exe stop wbengine", Technique::ServiceStopped),
        ("sc config vss start= disabled", Technique::ServiceDisabled),
        (
            "powershell Stop-Service -Name VSS -Force",
            Technique::ServiceStopped,
        ),
        (
            "powershell Set-Service -Name swprv -StartupType Disabled",
            Technique::ServiceDisabled,
        ),
    ];
    for (cmd, expected) in cases {
        assert_eq!(recovery::classify(cmd), Some(*expected), "{cmd}");
    }
}

#[test]
fn encoded_powershell_commands_are_decoded() {
    let script = "Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }";
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let b64 = STANDARD.encode(utf16);
    for switch in [
        "-EncodedCommand",
        "-enc",
        "-e",
        "-ec",
        "/EncodedCommand",
        "-e^nc",
        "-e`nc",
        "/E^nC",
        "-E^ncoded`Command",
    ] {
        let cmd = format!("powershell.exe -NoProfile {switch} {b64}");
        assert_eq!(
            recovery::classify(&cmd),
            Some(Technique::ShadowCopyDelete),
            "{switch}"
        );
    }
    for colon_form in [
        format!("powershell.exe -enc:{b64}"),
        format!("powershell.exe -EncodedCommand:{b64}"),
        format!("powershell.exe -ec:{b64}"),
        format!("powershell.exe -e:{b64}"),
        format!("powershell.exe /enc:{b64}"),
        format!("powershell.exe -e^nc:{b64}"),
        format!("powershell.exe -e`nc:'{b64}'"),
        format!(r#"powershell.exe -enc:"{b64}""#),
        format!("powershell.exe -enc: {b64}"),
    ] {
        assert_eq!(
            recovery::classify(&colon_form),
            Some(Technique::ShadowCopyDelete),
            "{colon_form}"
        );
    }
    // Carets inside the base64 payload itself must also be stripped before decoding.
    let obfuscated_b64 = format!("^{}^{}", &b64[..4], &b64[4..]);
    let caret_payload_cmd = format!("cmd /c powershell -e^nc {obfuscated_b64}");
    assert_eq!(
        recovery::classify(&caret_payload_cmd),
        Some(Technique::ShadowCopyDelete)
    );
    assert_eq!(recovery::classify("powershell -enc !!!notbase64"), None);
    assert_eq!(
        recovery::classify("powershell -ExecutionPolicy:Bypass -File C:/safe.ps1"),
        None
    );
}

#[test]
fn ordinary_commands_are_not_recovery_tampering() {
    for cmd in [
        "vssadmin list shadows",
        "vssadmin list shadowstorage",
        "wmic shadowcopy list brief",
        "wbadmin get versions",
        "bcdedit /enum",
        "bcdedit /set {default} recoveryenabled yes",
        "net stop spooler",
        "sc query vss",
        "notepad.exe delete_shadows_notes.txt",
        "git commit -m \"delete shadows of old branches\"",
        "",
    ] {
        assert_eq!(recovery::classify(cmd), None, "{cmd}");
    }
}

#[test]
fn very_long_command_lines_are_bounded() {
    let cmd = format!(
        "{} vssadmin delete shadows",
        "x ".repeat(recovery::MAX_COMMAND_LINE)
    );
    assert_eq!(recovery::classify(&cmd), None);

    // A multi-byte UTF-8 character straddling MAX_COMMAND_LINE must truncate
    // safely at the preceding char boundary instead of dropping the 32 KiB cap.
    let mut utf8_straddle = "a".repeat(recovery::MAX_COMMAND_LINE - 1);
    utf8_straddle.push('€'); // 3 bytes: spans MAX_COMMAND_LINE - 1 .. MAX_COMMAND_LINE + 2
    utf8_straddle.push_str(" vssadmin delete shadows /all");
    assert_eq!(recovery::classify(&utf8_straddle), None);

    // Malicious tokens before a straddling UTF-8 boundary are still detected.
    let prefix = "vssadmin delete shadows /all ";
    let mut early_match = String::from(prefix);
    early_match.push_str(&"a".repeat(recovery::MAX_COMMAND_LINE - 1 - prefix.len()));
    early_match.push('€');
    early_match.push_str(" trailing");
    assert_eq!(
        recovery::classify(&early_match),
        Some(Technique::ShadowCopyDelete)
    );
}

#[test]
fn recovery_rules_respect_mode_and_allowlist() {
    let mut c = settings(Mode::Restrict);
    let mut tool = actor(1, r"C:\Windows\System32\vssadmin.exe");
    tool.command_line = Some("vssadmin delete shadows /all /quiet".to_owned());
    assert_eq!(
        recovery::check_process(&c, &tool),
        Some((Technique::ShadowCopyDelete, Verdict::Block))
    );
    c.mode = Mode::Detect;
    assert_eq!(recovery::check_process(&c, &tool).unwrap().1, Verdict::Log);
    c.mode = Mode::Restrict;
    let backup = signed(
        2,
        r"C:\Apps\backup.exe",
        "Example Backup Co",
        "Example Backup",
    );
    c.recovery
        .allowlist
        .push(AppMatch::publisher("Example Backup Co", "*"));
    assert_eq!(recovery::check_api_delete(&c, &backup), None);
    assert_eq!(
        recovery::check_api_delete(&c, &tool),
        Some((Technique::ShadowApiDelete, Verdict::Block))
    );
    assert_eq!(
        recovery::check_service(&c, &tool, "VSS", ServiceChange::Stop),
        Some((Technique::ServiceStopped, Verdict::Block))
    );
    assert_eq!(
        recovery::check_service(&c, &tool, "SDRSVC", ServiceChange::Disable),
        Some((Technique::ServiceDisabled, Verdict::Block))
    );
    assert_eq!(
        recovery::check_service(&c, &tool, "spooler", ServiceChange::Stop),
        None
    );
    c.recovery.enabled = false;
    assert_eq!(recovery::check_process(&c, &tool), None);
}

// ---------------------------------------------------------------------------
// First-offence buffer
// ---------------------------------------------------------------------------

#[test]
fn the_buffer_keeps_the_first_files_of_each_tree() {
    let mut b = FirstOffenceBuffer::new(&config::Buffer {
        files_per_tree: 2,
        ..config::Buffer::default()
    });
    let mut store = MemoryStore::default();
    for i in 0..3 {
        store.files.put(&format!(r"{DOCS}\{i}.docx"), vec![1; 10]);
    }
    let now = MonotonicTime(0);
    assert!(matches!(
        b.preserve(&mut store, key(1), &format!(r"{DOCS}\0.docx"), now),
        Preserve::Kept(_)
    ));
    assert_eq!(
        b.preserve(&mut store, key(1), &format!(r"{DOCS}\0.DOCX"), now),
        Preserve::AlreadyKept
    );
    assert!(matches!(
        b.preserve(&mut store, key(1), &format!(r"{DOCS}\1.docx"), now),
        Preserve::Kept(_)
    ));
    assert_eq!(
        b.preserve(&mut store, key(1), &format!(r"{DOCS}\2.docx"), now),
        Preserve::QuotaReached
    );
    assert!(matches!(
        b.preserve(&mut store, key(2), &format!(r"{DOCS}\2.docx"), now),
        Preserve::Kept(_)
    ));
    assert_eq!(b.kept_for(key(1)).len(), 2);
    assert_eq!(store.copies.len(), 3);
    assert_eq!(b.used(), 30);
}

#[test]
fn the_buffer_is_size_capped_and_drops_the_oldest_first() {
    let mut b = FirstOffenceBuffer::new(&config::Buffer {
        files_per_tree: 100,
        max_mib: 1,
        ..config::Buffer::default()
    });
    let mut store = MemoryStore::default();
    let mib = 1024 * 1024;
    store.files.put(r"C:\a", vec![0; mib / 2]);
    store.files.put(r"C:\b", vec![0; mib / 2]);
    store.files.put(r"C:\c", vec![0; mib / 2]);
    store.files.put(r"C:\huge", vec![0; mib + 1]);
    for p in [r"C:\a", r"C:\b", r"C:\c"] {
        assert!(matches!(
            b.preserve(&mut store, key(1), p, MonotonicTime(0)),
            Preserve::Kept(_)
        ));
    }
    assert!(b.used() <= 1024 * 1024);
    let kept: Vec<&str> = b.kept().map(|k| k.path.as_str()).collect();
    assert_eq!(kept, [r"C:\b", r"C:\c"]);
    assert_eq!(store.copies.len(), 2);
    assert_eq!(
        b.preserve(&mut store, key(1), r"C:\huge", MonotonicTime(0)),
        Preserve::TooLarge
    );
}

#[test]
fn buffer_copies_expire_and_failures_are_reported() {
    let mut b = FirstOffenceBuffer::new(&config::Buffer {
        retain_secs: 60,
        ..config::Buffer::default()
    });
    let mut store = MemoryStore::default();
    store.files.put(r"C:\a", vec![1; 4]);
    store.files.unreadable.push(r"C:\locked".to_owned());
    store.files.put(r"C:\locked", vec![1; 4]);
    b.preserve(&mut store, key(1), r"C:\a", MonotonicTime(0));
    b.expire(&mut store, MonotonicTime(61 * SECOND));
    assert_eq!(b.used(), 0);
    assert!(store.copies.is_empty());
    assert!(matches!(
        b.preserve(&mut store, key(1), r"C:\locked", MonotonicTime(0)),
        Preserve::Failed(_)
    ));
    let mut off = FirstOffenceBuffer::new(&config::Buffer {
        enabled: false,
        ..config::Buffer::default()
    });
    assert_eq!(
        off.preserve(&mut store, key(1), r"C:\a", MonotonicTime(0)),
        Preserve::Disabled
    );
}

// ---------------------------------------------------------------------------
// Response
// ---------------------------------------------------------------------------

#[test]
fn detect_mode_never_runs_disruptive_actions() {
    for action in [
        ResponseAction::KillProcess,
        ResponseAction::KillTree,
        ResponseAction::SuspendTree,
        ResponseAction::IsolateHost,
        ResponseAction::LogOffUser,
        ResponseAction::Shutdown,
    ] {
        assert!(!action.allowed_in(Mode::Detect), "{action:?}");
        assert!(action.allowed_in(Mode::Restrict), "{action:?}");
    }
    assert!(ResponseAction::AlertOnly.allowed_in(Mode::Detect));
    assert!(ResponseAction::BlockHash.allowed_in(Mode::Detect));
}

#[test]
fn response_actions_read_from_snake_case() {
    let all: Vec<ResponseAction> = serde_json::from_str(
        r#"["alert_only","kill_process","kill_tree","suspend_tree","isolate_host","log_off_user","shutdown","block_hash"]"#,
    )
    .unwrap();
    assert_eq!(all.len(), 8);
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

#[test]
fn off_mode_does_nothing() {
    let mut e = engine(Mode::Off);
    let mut store = MemoryStore::default();
    let c = clock();
    let bad = actor(1, r"C:\Temp\x.exe");
    for i in 0..20 {
        let out = e.observe(
            &mut store,
            &c,
            &bad,
            &overwrite(&format!(r"{DOCS}\{i}.docx"), i),
        );
        assert_eq!(
            out,
            Outcome {
                verdict: Verdict::Allow,
                detection: None,
                logged: None,
                backed_up: false
            }
        );
    }
}

#[test]
fn the_agent_itself_is_never_judged() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let mut me = actor(1, r"C:\Program Files\Palisade\palisade-agent.exe");
    me.is_agent = true;
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let out = e.observe(&mut store, &clock(), &me, &overwrite(&canary, 1));
    assert_eq!(out.verdict, Verdict::Allow);
    assert!(out.detection.is_none());
}

#[test]
fn a_canary_rename_over_it_is_detected() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let out = e.observe(
        &mut store,
        &clock(),
        &actor(1, r"C:\Temp\x.exe"),
        &rename(r"C:\Temp\junk.docx", &canary),
    );
    assert_eq!(out.verdict, Verdict::Block);
    assert!(matches!(
        out.detection.unwrap().kind,
        DetectionKind::Canary { .. }
    ));
}

#[test]
fn a_canary_read_is_logged_only() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let out = e.observe(
        &mut store,
        &clock(),
        &actor(1, r"C:\Temp\x.exe"),
        &read(&canary),
    );
    assert_eq!(out.verdict, Verdict::Allow);
    assert!(out.detection.is_none());
    assert!(out.logged.unwrap().contains("canary read"));
}

#[test]
fn detect_mode_reports_a_canary_and_tells_the_user() {
    let mut e = engine(Mode::Detect);
    let mut store = MemoryStore::default();
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let out = e.observe(
        &mut store,
        &clock(),
        &actor(1, r"C:\Temp\x.exe"),
        &delete(&canary),
    );
    assert_eq!(out.verdict, Verdict::Log);
    let d = out.detection.unwrap();
    assert_eq!(d.severity, Severity::High);
    assert!(!d.blocked);
    assert_eq!(d.canary_hits, [canary]);
    assert!(d.user_notice.unwrap().contains("decoy file"));
    assert_eq!(d.actions, [ResponseAction::AlertOnly]);
}

#[test]
fn notices_are_left_out_when_notify_user_is_off() {
    let mut c = settings(Mode::Detect);
    c.notify_user = false;
    let mut e = engine_with(c);
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let out = e.observe(
        &mut MemoryStore::default(),
        &clock(),
        &actor(1, r"C:\Temp\x.exe"),
        &delete(&canary),
    );
    assert_eq!(out.detection.unwrap().user_notice, None);
}

#[test]
fn originals_are_kept_before_unauthorised_overwrites_in_detect() {
    let mut e = engine(Mode::Detect);
    let mut store = MemoryStore::default();
    let files = victim_files(&mut store, 1);
    let out = e.observe(
        &mut store,
        &clock(),
        &actor(1, r"C:\Temp\x.exe"),
        &overwrite(&files[0], 1),
    );
    assert_eq!(out.verdict, Verdict::Log);
    assert!(out.backed_up);
    assert_eq!(store.copies.values().next().unwrap().1, docx_original());
}

#[test]
fn authorised_writes_are_neither_logged_nor_backed_up() {
    let mut c = settings(Mode::Restrict);
    c.authorised_apps
        .push(AppMatch::publisher("Example Ltd", "Example Editor"));
    let mut e = engine_with(c);
    let mut store = MemoryStore::default();
    let files = victim_files(&mut store, 1);
    let editor = signed(1, r"C:\Apps\editor.exe", "Example Ltd", "Example Editor");
    let out = e.observe(
        &mut store,
        &clock(),
        &editor,
        &write_new(&files[0], docx_original()),
    );
    assert_eq!(out.verdict, Verdict::Allow);
    assert!(out.logged.is_none());
    assert!(!out.backed_up);
}

#[test]
fn frozen_registry_writes_go_through_the_engine() {
    let mut c = settings(Mode::Restrict);
    c.freeze_registry_keys = vec![r"HKLM\SOFTWARE\Example".to_owned()];
    let mut e = engine_with(c);
    let out = e.observe(
        &mut MemoryStore::default(),
        &clock(),
        &actor(1, r"C:\Temp\x.exe"),
        &Activity::RegistryWrite {
            key: r"HKLM\SOFTWARE\Example\Run".to_owned(),
        },
    );
    assert_eq!(out.verdict, Verdict::Block);
}

#[test]
fn behavioural_exclusions_are_not_scored() {
    let mut c = settings(Mode::Detect);
    c.behaviour
        .exclusions
        .push(AppMatch::publisher("Example Crypto Ltd", "Example Vault"));
    let mut e = engine_with(c);
    let mut store = MemoryStore::default();
    let files = victim_files(&mut store, 50);
    let tool = signed(
        1,
        r"C:\Apps\vault.exe",
        "Example Crypto Ltd",
        "Example Vault",
    );
    let clk = clock();
    for (i, f) in files.iter().enumerate() {
        let out = e.observe(&mut store, &clk, &tool, &overwrite(f, i as u64));
        assert!(out.detection.is_none());
        clk.advance(10_000);
    }
}

#[test]
fn the_self_test_passes_and_reports_health_every_two_minutes() {
    engine::self_test().unwrap();
    let mut h = HealthMonitor::new();
    assert_eq!(h.healthy(), None);
    assert!(h.tick(MonotonicTime(0)));
    assert_eq!(h.healthy(), Some(true));
    assert_eq!(h.failure(), None);
    assert!(!h.tick(MonotonicTime(119 * SECOND)));
    assert!(h.tick(MonotonicTime(120 * SECOND)));
    assert_eq!(engine::HEALTH_CHECK, "ransomware_engine_healthy");
}

#[test]
fn detections_serialise_for_upload() {
    let mut e = engine(Mode::Restrict);
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let d = e
        .observe(
            &mut MemoryStore::default(),
            &clock(),
            &actor(7, r"C:\Temp\x.exe"),
            &delete(&canary),
        )
        .detection
        .unwrap();
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(json["kind"]["kind"], "canary");
    assert_eq!(json["mode"], "restrict");
    assert_eq!(json["actions"][0], "kill_tree");
    let back: Detection = serde_json::from_value(json).unwrap();
    assert_eq!(back, d);
}

// ---------------------------------------------------------------------------
// Scenarios (#180 acceptance criteria and test plan)
// ---------------------------------------------------------------------------

/// The attack simulator's shape: each file is read, overwritten with
/// random-looking data and renamed to `.locked`, by a child of the root
/// process, as fast as the engine lets it.
struct Simulation {
    modified: usize,
    detection: Option<Detection>,
    detected_after: Option<usize>,
    started: MonotonicTime,
}

fn simulate(
    e: &mut RansomwareEngine,
    store: &mut MemoryStore,
    clk: &StepClock,
    files: &[String],
    style: &str,
) -> Simulation {
    let worker = child(101, 100, r"C:\Users\alice\AppData\Local\Temp\sim.exe");
    let mut sim = Simulation {
        modified: 0,
        detection: None,
        detected_after: None,
        started: clk.monotonic(),
    };
    for (i, path) in files.iter().enumerate() {
        let seed = i as u64 + 1;
        let steps: Vec<Activity> = match style {
            "in_place" => vec![
                read(path),
                overwrite(path, seed),
                rename(path, &format!("{path}.locked")),
            ],
            "copy_encrypt_delete" => vec![
                read(path),
                write_new(&format!("{path}.locked"), pseudo_random(4096, seed)),
                delete(path),
            ],
            "rename_only" => vec![rename(path, &format!("{path}.locked"))],
            "partial" => vec![Activity::File(FileEvent::Write {
                path: path.clone(),
                overwrite: true,
                head: pseudo_random(4096, seed),
                tail: Vec::new(),
            })],
            other => panic!("{other}"),
        };
        let mut blocked = false;
        for step in steps {
            let out = e.observe(store, clk, &worker, &step);
            if let Some(d) = out.detection {
                sim.detection.get_or_insert(d);
                sim.detected_after.get_or_insert(i + 1);
            }
            if out.verdict == Verdict::Block {
                blocked = true;
                break;
            }
            clk.advance(2_000);
        }
        if blocked {
            continue;
        }
        sim.modified += 1;
    }
    sim
}

#[test]
fn the_simulator_is_stopped_within_ten_files_in_restrict_mode() {
    // In a protected location, controlled folder access refuses the very
    // first write; elsewhere, behavioural detection stops it.
    for root in [DOCS, DATA] {
        for style in ["in_place", "copy_encrypt_delete", "partial"] {
            let mut e = engine(Mode::Restrict);
            let mut store = MemoryStore::default();
            let clk = clock();
            let files = victim_files_in(&mut store, 1000, root);
            let sim = simulate(&mut e, &mut store, &clk, &files, style);
            assert!(
                sim.modified <= 10,
                "{root} {style}: {} files modified before the stop",
                sim.modified
            );
            let d = sim.detection.unwrap();
            assert!(d.blocked, "{root} {style}");
            assert_eq!(d.tree_root_pid, 100, "{root} {style}");
            assert!(
                matches!(d.kind, DetectionKind::Behaviour { .. }),
                "{root} {style}"
            );
            assert!(!d.top_files.is_empty(), "{root} {style}");
            assert!(e.is_detected(key(100)));
        }
    }
}

#[test]
fn controlled_folder_access_lets_no_protected_file_change_in_restrict() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files = victim_files(&mut store, 100);
    let sim = simulate(&mut e, &mut store, &clk, &files, "in_place");
    assert_eq!(sim.modified, 0);
}

#[test]
fn a_rename_only_attack_is_stopped_by_the_mass_rename_rule() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files = victim_files(&mut store, 1000);
    let sim = simulate(&mut e, &mut store, &clk, &files, "rename_only");
    assert!(sim.modified <= 10, "{}", sim.modified);
    let DetectionKind::Behaviour { signals, .. } = sim.detection.unwrap().kind else {
        panic!("not behavioural");
    };
    assert!(signals.contains(&Signal::ExtensionChanged));
}

#[test]
fn renames_alone_trigger_through_the_mass_rename_rule_at_low_sensitivity() {
    let b = Behaviour {
        sensitivity: Sensitivity::Low,
        ..Behaviour::default()
    };
    let mut s = Scorer::new(&b, 20);
    let mut found = None;
    for i in 0..10_u64 {
        let o = s.observe(
            key(1),
            MonotonicTime(i * SECOND),
            &FileEvent::Rename {
                from: format!(r"{DOCS}\{i}.pdf"),
                to: format!(r"{DOCS}\{i}.pdf.locked"),
            },
        );
        if let Some(t) = o.triggered {
            found = Some((i, t));
            break;
        }
    }
    let (i, t) = found.unwrap();
    assert_eq!(i, 4, "the fifth rename to one unknown extension triggers");
    assert!(t.signals.contains(&Signal::MassRename));
}

#[test]
fn an_smb_target_is_protected_with_network_shares_on() {
    let mut c = settings(Mode::Restrict);
    c.network_shares = true;
    let mut e = engine_with(c);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files: Vec<String> = (0..1000)
        .map(|i| {
            let p = format!(r"\\fileserver\team\projects\p{}\plan{i}.xlsx", i % 30);
            store.files.put(&p, docx_original());
            p
        })
        .collect();
    let sim = simulate(&mut e, &mut store, &clk, &files, "in_place");
    assert!(sim.modified <= 10, "{}", sim.modified);
    assert!(sim.detection.unwrap().blocked);
}

#[test]
fn containment_kills_the_tree_and_uploads_evidence() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files = victim_files_in(&mut store, 1000, DATA);
    let sim = simulate(&mut e, &mut store, &clk, &files, "in_place");
    let d = sim.detection.unwrap();

    let mut os = RecordingResponder::new();
    os.spawn(100, Some(4), r"C:\Users\alice\Downloads\invoice.exe");
    os.spawn(101, Some(100), r"C:\Users\alice\AppData\Local\Temp\sim.exe");
    os.spawn(102, Some(101), r"C:\Windows\System32\cmd.exe");
    os.spawn(200, Some(4), r"C:\Apps\editor.exe");
    os.connections.push(Connection {
        pid: 101,
        remote_ip: "192.0.2.10".to_owned(),
        remote_port: 443,
    });
    os.connections.push(Connection {
        pid: 200,
        remote_ip: "198.51.100.1".to_owned(),
        remote_port: 443,
    });

    let bundle = e.contain(&mut os, &clk, &d, sim.started).unwrap();
    assert!(!os.alive(100) && !os.alive(101) && !os.alive(102));
    assert!(os.alive(200));
    assert_eq!(bundle.process_tree.len(), 3);
    assert_eq!(bundle.process_tree[0].pid, 100);
    assert_eq!(bundle.connections.len(), 1);
    assert_eq!(bundle.connections[0].remote_ip, "192.0.2.10");
    assert_eq!(bundle.actions.len(), 1);
    assert!(bundle.actions[0].ok);
    assert!(!bundle.backed_up.is_empty() && bundle.backed_up.len() <= 10);
    assert!(bundle.detection.counts.writes > 0);
    // Containment runs once per tree.
    assert!(e.contain(&mut os, &clk, &d, sim.started).is_none());
    let json = serde_json::to_string(&bundle).unwrap();
    assert!(json.contains("192.0.2.10"));
}

#[test]
fn the_first_offence_buffer_keeps_the_originals_of_the_first_files() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files = victim_files_in(&mut store, 1000, DATA);
    simulate(&mut e, &mut store, &clk, &files, "in_place");
    assert!(!store.copies.is_empty());
    assert!(store.copies.len() <= 10);
    for (path, data) in store.copies.values() {
        assert!(files.contains(path));
        assert_eq!(*data, docx_original());
    }
}

#[test]
fn detect_mode_reports_but_never_blocks_or_kills() {
    let mut e = engine(Mode::Detect);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files = victim_files(&mut store, 100);
    let sim = simulate(&mut e, &mut store, &clk, &files, "in_place");
    assert_eq!(sim.modified, 100);
    let d = sim.detection.unwrap();
    assert!(!d.blocked);
    let mut os = RecordingResponder::new();
    os.spawn(100, None, "a.exe");
    let bundle = e.contain(&mut os, &clk, &d, sim.started).unwrap();
    assert!(os.alive(100));
    assert_eq!(bundle.actions[0].action, ResponseAction::AlertOnly);
    assert!(os.ran.is_empty());
}

#[test]
fn every_configured_action_runs_and_failures_are_recorded() {
    let mut c = settings(Mode::Restrict);
    c.response.restrict = vec![
        ResponseAction::SuspendTree,
        ResponseAction::IsolateHost,
        ResponseAction::BlockHash,
        ResponseAction::LogOffUser,
        ResponseAction::Shutdown,
    ];
    let mut e = engine_with(c);
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let clk = clock();
    let d = e
        .observe(
            &mut MemoryStore::default(),
            &clk,
            &actor(5, r"C:\Temp\x.exe"),
            &delete(&canary),
        )
        .detection
        .unwrap();
    let mut os = RecordingResponder::new();
    os.failing.push(ResponseAction::IsolateHost);
    let bundle = e.contain(&mut os, &clk, &d, clk.monotonic()).unwrap();
    assert_eq!(os.ran.len(), 5);
    assert_eq!(
        bundle
            .actions
            .iter()
            .filter(|a| !a.ok)
            .map(|a| a.action)
            .collect::<Vec<_>>(),
        [ResponseAction::IsolateHost]
    );
    assert_eq!(os.blocked_hashes, [(format!("{:064x}", 5), false)]);
}

#[test]
fn touching_a_canary_is_detected_within_one_second() {
    let mut e = engine(Mode::Restrict);
    let clk = clock();
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let started = clk.monotonic();
    let out = e.observe(
        &mut MemoryStore::default(),
        &clk,
        &actor(9, r"C:\Temp\x.exe"),
        &overwrite(&canary, 1),
    );
    let d = out.detection.unwrap();
    assert!(clk.monotonic().0 - started.0 < SECOND);
    assert!(d.detected_at - d.first_seen < 1_000_000);
    assert!(d.blocked);
}

#[test]
fn shadow_copy_deletion_by_a_local_admin_is_blocked_in_restrict() {
    let mut e = engine(Mode::Restrict);
    let mut admin_shell = signed(
        30,
        r"C:\Windows\System32\vssadmin.exe",
        os_ids::OS_PUBLISHER,
        os_ids::OS_PRODUCT,
    );
    admin_shell.user_sid = Some("S-1-5-21-1-2-3-500".to_owned());
    admin_shell.command_line = Some("vssadmin.exe delete shadows /all /quiet".to_owned());
    let out = e.observe(
        &mut MemoryStore::default(),
        &clock(),
        &admin_shell,
        &Activity::ProcessStart,
    );
    assert_eq!(out.verdict, Verdict::Block);
    let d = out.detection.unwrap();
    assert_eq!(
        d.kind,
        DetectionKind::RecoveryTamper {
            technique: Technique::ShadowCopyDelete
        }
    );
    assert!(d.blocked);
}

#[test]
fn recovery_tamper_then_file_writes_by_the_same_tree_are_blocked() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let files = victim_files(&mut store, 1);
    let mut tool = child(31, 30, r"C:\Windows\System32\vssadmin.exe");
    tool.command_line = Some("vssadmin delete shadows /all".to_owned());
    e.observe(&mut store, &clock(), &tool, &Activity::ProcessStart);
    let sibling = child(32, 30, r"C:\Temp\enc.exe");
    let out = e.observe(
        &mut store,
        &clock(),
        &sibling,
        &write_new(r"C:\Temp\x.txt", vec![1]),
    );
    assert_eq!(out.verdict, Verdict::Block);
    let out = e.observe(&mut store, &clock(), &sibling, &read(&files[0]));
    assert_eq!(out.verdict, Verdict::Allow);
}

#[test]
fn shadow_copy_services_and_api_are_protected() {
    let mut e = engine(Mode::Restrict);
    let bad = actor(40, r"C:\Temp\x.exe");
    let clk = clock();
    let mut store = MemoryStore::default();
    for activity in [
        Activity::ShadowApiDelete,
        Activity::Service {
            name: "VSS".to_owned(),
            change: ServiceChange::Stop,
        },
        Activity::Service {
            name: "wbengine".to_owned(),
            change: ServiceChange::Disable,
        },
    ] {
        let out = e.observe(&mut store, &clk, &bad, &activity);
        assert_eq!(out.verdict, Verdict::Block, "{activity:?}");
    }
}

/// Heavy, ordinary use for an hour of simulated time: an office suite
/// saving documents, an archive tool extracting and creating archives, a
/// backup tool reading everything and writing compressed sets, a build
/// writing objects, and a photo export. None may raise a detection.
#[test]
fn heavy_ordinary_use_raises_no_false_positives() {
    let mut c = settings(Mode::Restrict);
    c.authorised_apps.extend([
        AppMatch::publisher("Example Office Co", "Example Office Suite"),
        AppMatch::publisher("Example Archive Co", "Example Archiver"),
        AppMatch::publisher("Example Photo Co", "Example Photo Studio"),
    ]);
    c.behaviour
        .exclusions
        .push(AppMatch::publisher("Example Backup Co", "*"));
    let mut e = engine_with(c);
    let mut store = MemoryStore::default();
    let clk = clock();

    let office = signed(
        10,
        r"C:\Apps\office.exe",
        "Example Office Co",
        "Example Office Suite",
    );
    let archiver = signed(
        11,
        r"C:\Apps\archiver.exe",
        "Example Archive Co",
        "Example Archiver",
    );
    let backup = signed(
        12,
        r"C:\Apps\backup.exe",
        "Example Backup Co",
        "Example Backup",
    );
    let photos = signed(
        13,
        r"C:\Apps\photos.exe",
        "Example Photo Co",
        "Example Photo Studio",
    );
    let compiler = actor(14, r"C:\Tools\compiler.exe");

    let mut docx = b"PK\x03\x04".to_vec();
    docx.extend(pseudo_random(4092, 77));
    let mut jpeg = b"\xff\xd8\xff\xe0".to_vec();
    jpeg.extend(pseudo_random(4092, 78));
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend(pseudo_random(4092, 79));
    let object = {
        let mut o = b"\x64\x86".to_vec();
        o.extend(b"\0\0.text\0\0".repeat(400));
        o
    };

    let mut detections = Vec::new();
    for minute in 0..60_u64 {
        for i in 0..20_u64 {
            let n = minute * 20 + i;
            let doc = format!(r"{DOCS}\project{}\notes{n}.docx", n % 15);
            let tmp = format!(r"{DOCS}\project{}\~WRL{n:04}.tmp", n % 15);
            // Office safe-save: read, write temporary, delete, rename.
            for a in [
                read(&doc),
                write_new(&tmp, docx.clone()),
                delete(&doc),
                rename(&tmp, &doc),
            ] {
                detections.extend(e.observe(&mut store, &clk, &office, &a).detection);
            }
            // Archive extraction into Documents, and archive creation.
            for a in [
                write_new(
                    &format!(r"{DOCS}\extracted{}\file{n}.pdf", n % 25),
                    b"%PDF-1.7 ".repeat(400),
                ),
                overwrite_with(&format!(r"{DOCS}\archives\set{n}.zip"), zip.clone()),
            ] {
                detections.extend(e.observe(&mut store, &clk, &archiver, &a).detection);
            }
            // Backup: reads everything, writes compressed random-looking sets.
            for a in [
                read(&doc),
                overwrite(&format!(r"D:\Backups\set{}.bkf", n % 3), n),
            ] {
                detections.extend(e.observe(&mut store, &clk, &backup, &a).detection);
            }
            // Photo export.
            detections.extend(
                e.observe(
                    &mut store,
                    &clk,
                    &photos,
                    &overwrite_with(
                        &format!(r"C:\Users\alice\Pictures\export\img{n}.jpg"),
                        jpeg.clone(),
                    ),
                )
                .detection,
            );
            // A build writing objects outside protected locations, and
            // replacing compressed caches.
            for a in [
                overwrite_with(
                    &format!(r"C:\src\app\target\debug\deps\unit{n}.o"),
                    object.clone(),
                ),
                rename(
                    &format!(r"C:\src\app\target\debug\unit{n}.tmp"),
                    &format!(r"C:\src\app\target\debug\unit{n}.rlib"),
                ),
                overwrite_with(&format!(r"C:\src\app\target\cache{}.gz", n % 4), {
                    let mut g = b"\x1f\x8b\x08".to_vec();
                    g.extend(pseudo_random(4093, n));
                    g
                }),
            ] {
                detections.extend(e.observe(&mut store, &clk, &compiler, &a).detection);
            }
            clk.advance(3 * SECOND);
        }
    }
    assert!(detections.is_empty(), "{detections:#?}");
}

fn overwrite_with(path: &str, head: Vec<u8>) -> Activity {
    Activity::File(FileEvent::Write {
        path: path.to_owned(),
        overwrite: true,
        head,
        tail: Vec::new(),
    })
}

/// The kill decision (the engine call that returns the detection) for the
/// in-place simulator, timed on the wall clock: comfortably inside 200 ms
/// even in a debug build.
#[test]
fn the_kill_decision_is_fast() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files = victim_files(&mut store, 20);
    let worker = child(101, 100, r"C:\Temp\sim.exe");
    let mut worst = std::time::Duration::ZERO;
    for (i, f) in files.iter().enumerate() {
        let a = overwrite(f, i as u64 + 1);
        let t = std::time::Instant::now();
        let out = e.observe(&mut store, &clk, &worker, &a);
        worst = worst.max(t.elapsed());
        clk.advance(1_000);
        if out.verdict == Verdict::Block {
            break;
        }
    }
    assert!(worst < std::time::Duration::from_millis(200), "{worst:?}");
}

#[test]
fn a_tree_that_exits_is_forgotten() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let clk = clock();
    let files = victim_files(&mut store, 20);
    simulate(&mut e, &mut store, &clk, &files, "in_place");
    assert!(e.is_detected(key(100)));
    e.tree_exited(key(100));
    assert!(!e.is_detected(key(100)));
}

#[test]
fn extension_strips_ntfs_streams_and_non_verbatim_trailing_dots_and_spaces() {
    for path in [
        r"C:\Users\alice\Documents\budget.docx::$DATA",
        r"C:\Users\alice\Documents\budget.DOCX::$data",
        r"C:\Users\alice\Documents\budget.docx:alt:$DATA",
        r"C:\Users\alice\Documents\budget.docx:alt",
        r"\\?\C:\Users\alice\Documents\budget.docx::$DATA",
        r"C:\Users\alice\Documents\budget.docx.",
        r"C:\Users\alice\Documents\budget.docx . ",
        r"C:\Users\alice\Documents\budget.docx . ::$DATA",
    ] {
        assert_eq!(extension(path).as_deref(), Some("docx"), "{path}");
    }
    assert_eq!(
        extension(r"\\?\C:\Users\alice\Documents\budget.docx."),
        None
    );
    assert_eq!(extension(r"C:\Users\alice\Documents\.gitignore"), None);
    assert_eq!(extension(r"C:\"), None);

    // In Mode::Restrict, NTFS ::$DATA and trailing-dot spellings of protected
    // documents must still be blocked by controlled folder access.
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let bad = actor(51, r"C:\Temp\tool.exe");
    for target in [
        format!(r"{DOCS}\budget.docx::$DATA"),
        format!(r"{DOCS}\budget.docx:stream"),
        format!(r"{DOCS}\budget.docx."),
        format!(r"{DOCS}\budget.docx   "),
    ] {
        let out = e.observe(&mut store, &clock(), &bad, &overwrite(&target, 7));
        assert_eq!(out.verdict, Verdict::Block, "{target}");
    }
}

#[test]
fn canary_trip_marks_process_tree_detected_and_blocks_subsequent_writes_in_restrict() {
    let mut e = engine(Mode::Restrict);
    let mut store = MemoryStore::default();
    let clk = clock();
    let canary = e.canaries().plans().next().unwrap().path.clone();
    let first = child(61, 60, r"C:\Temp\dropper.exe");

    let trip = e.observe(&mut store, &clk, &first, &overwrite(&canary, 1));
    assert_eq!(trip.verdict, Verdict::Block);
    assert!(matches!(
        trip.detection.map(|d| d.kind),
        Some(DetectionKind::Canary { .. })
    ));
    assert!(e.is_detected(key(60)));

    // Any subsequent write by a sibling in the same tree (even outside
    // protected folders) must be blocked immediately.
    let sibling = child(62, 60, r"C:\Temp\worker.exe");
    let later_write = e.observe(
        &mut store,
        &clk,
        &sibling,
        &write_new(r"C:\Temp\unprotected.bin", vec![1, 2, 3]),
    );
    assert_eq!(later_write.verdict, Verdict::Block);
    let later_read = e.observe(
        &mut store,
        &clk,
        &sibling,
        &read(r"C:\Temp\unprotected.bin"),
    );
    assert_eq!(later_read.verdict, Verdict::Allow);

    // Detect mode reports the canary without blocking subsequent writes.
    let mut det = engine(Mode::Detect);
    let det_trip = det.observe(&mut store, &clk, &first, &delete(&canary));
    assert_eq!(det_trip.verdict, Verdict::Log);
    assert!(!det.is_detected(key(60)));
}
