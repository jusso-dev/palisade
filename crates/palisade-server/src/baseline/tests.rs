use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use palisade_proto::comms::repo::{IdentityUpload, LibVersion, Observation, Trigger};
use palisade_proto::discovery::Limits;
use palisade_proto::events::{TenantId, Text, Timestamp};
use palisade_proto::pki::Clock;
use tower::ServiceExt as _;

use super::store::{BaselineStore, MemoryBaselines};
use super::*;
use crate::apps::fixture::{Rec, at, device, sha, uuid};
use crate::enrol::repo::{FileRepository, MemoryRepository};
use crate::enrol::store::{DeviceRecord, EnrolStore, MemoryStore};
use crate::recommend::guard::{GuardId, Severity};
use crate::recommend::profile::GroupProfile;
use palisade_proto::comms::KeyProtection;

fn tenant() -> TenantId {
    TenantId(uuid(0xaa))
}

fn file(n: u8, path: &str, kind: FileKind, signer: Option<&str>) -> InventoryFile {
    let mut f = InventoryFile::new(sha(n));
    f.path = Some(path.to_owned());
    f.facts.kind = Some(kind);
    f.facts.publisher = signer.map(str::to_owned);
    f.facts.product_name = Some(format!("Product {n}"));
    f
}

fn inv(files: Vec<InventoryFile>) -> Inventory {
    Inventory {
        device: device(1),
        name: Some("REF".into()),
        group: Some(uuid(0xbb)),
        arch: None,
        files,
        partial: false,
    }
}

fn meta(name: &str) -> Meta {
    Meta {
        name: name.into(),
        ..Meta::default()
    }
}

fn cap<'a>(m: &'a Meta, f: &'a Filter, source: BaselineSource) -> Capture<'a> {
    Capture {
        id: uuid(0x500),
        version: 1,
        meta: m,
        source,
        source_ref: "ref".into(),
        at: at(0),
        by: "alice",
        filter: f,
    }
}

#[test]
fn paths_are_normalised_with_variables() {
    for (raw, want) in [
        (r"C:\Windows\System32\x.dll", r"%system32%\x.dll"),
        (r"D:\WINDOWS\SysWOW64\X.DLL", r"%system32%\x.dll"),
        (r"C:\Windows\notepad.exe", r"%windir%\notepad.exe"),
        (r"C:\Program Files (x86)\A\a.exe", r"%programfiles%\a\a.exe"),
        (r"C:\Program Files\A\a.exe", r"%programfiles%\a\a.exe"),
        (r"C:\ProgramData\A\a.exe", r"%programdata%\a\a.exe"),
        (r"C:\Users\Public\a.exe", r"%public%\a.exe"),
        (r"C:\Users\bob\AppData\Local\Temp\x.exe", r"%temp%\x.exe"),
        (r"C:\Users\bob\AppData\Local\x.exe", r"%localappdata%\x.exe"),
        (r"C:\Users\bob\AppData\Roaming\x.exe", r"%appdata%\x.exe"),
        (
            r"C:\Users\bob\Desktop\x.exe",
            r"%userprofile%\desktop\x.exe",
        ),
        (r"C:\Users\bob", "%userprofile%"),
        (r"C:\Users", r"c:\users"),
        (r"C:\Windowsx\a.exe", r"c:\windowsx\a.exe"),
        (r"C:\Tools\a.exe", r"c:\tools\a.exe"),
        (r"\\server\share\a.exe", r"\\server\share\a.exe"),
        ("relative.exe", "relative.exe"),
    ] {
        assert_eq!(normalise_path(raw), want, "{raw}");
    }
}

#[test]
fn locations_are_classified() {
    assert!(in_user_profile(r"%appdata%\x.exe"));
    assert!(in_user_profile("%userprofile%"));
    assert!(!in_user_profile(r"%programfiles%\x.exe"));
    assert!(in_temp(r"%temp%\x.exe"));
    assert!(in_temp(r"%windir%\temp\x.exe"));
    assert!(in_temp(r"c:\build\tmp\x.exe"));
    assert!(in_protected_location(r"%system32%\x.dll"));
    assert!(in_protected_location(r"%programfiles%\a\a.exe"));
    assert!(!in_protected_location(r"%windir%\temp\x.exe"));
    assert!(!in_protected_location(r"c:\tools\a.exe"));
}

#[test]
fn the_default_filter_drops_profiles_and_temp() {
    let f = Filter::default();
    let e = |p: &str, kind| Entry::from_file(&file(1, p, kind, None));
    assert!(f.keeps(&e(r"C:\Windows\a.exe", FileKind::Exe)));
    assert!(!f.keeps(&e(r"C:\Users\bob\a.exe", FileKind::Exe)));
    assert!(!f.keeps(&e(r"C:\Windows\Temp\a.exe", FileKind::Exe)));
    assert!(f.keeps(&e(r"C:\ProgramData\a.exe", FileKind::Exe)));
    let data = Filter {
        exclude_data: true,
        ..Filter::default()
    };
    assert!(!data.keeps(&e(r"C:\ProgramData\a.exe", FileKind::Exe)));
    let kinds = Filter {
        kinds: [FileKind::Driver].into(),
        ..Filter::default()
    };
    assert!(!kinds.keeps(&e(r"C:\Windows\a.exe", FileKind::Exe)));
    let prefix = Filter {
        path_prefixes: vec![r"C:\Program Files".into()],
        ..Filter::default()
    };
    assert!(prefix.keeps(&e(r"C:\Program Files\A\a.exe", FileKind::Exe)));
    assert!(!prefix.keeps(&e(r"C:\Windows\a.exe", FileKind::Exe)));
    // An entry with no path is kept unless prefixes are asked for.
    let mut no_path = e(r"C:\x", FileKind::Exe);
    no_path.path = None;
    assert!(Filter::default().keeps(&no_path));
    assert!(!prefix.keeps(&no_path));
    let keep_all = Filter {
        exclude_user_profiles: false,
        exclude_temp: false,
        ..Filter::default()
    };
    assert!(keep_all.keeps(&e(r"C:\Users\bob\a.exe", FileKind::Exe)));
}

#[test]
fn a_folder_filter_keeps_what_normalising_renamed_below_it() {
    let e = |p: &str| Entry::from_file(&file(1, p, FileKind::Exe, None));
    let windows = Filter {
        path_prefixes: vec![r"C:\Windows".into()],
        ..Filter::default()
    };
    assert!(windows.keeps(&e(r"C:\Windows\System32\x.dll")));
    assert!(windows.keeps(&e(r"C:\Windows\SysWOW64\x.dll")));
    assert!(windows.keeps(&e(r"C:\Windows\notepad.exe")));
    assert!(!windows.keeps(&e(r"C:\Windowsx\a.exe")));
    assert!(!windows.keeps(&e(r"C:\Program Files\a.exe")));
    // A trailing separator, and another drive, name the same folder.
    let slash = Filter {
        path_prefixes: vec![r"D:\WINDOWS\".into()],
        ..Filter::default()
    };
    assert!(slash.keeps(&e(r"C:\Windows\System32\x.dll")));
    // A narrower prefix keeps only its own subtree.
    let sys = Filter {
        path_prefixes: vec![r"C:\Windows\System32".into()],
        ..Filter::default()
    };
    assert!(sys.keeps(&e(r"C:\Windows\System32\drivers\x.sys")));
    assert!(!sys.keeps(&e(r"C:\Windows\notepad.exe")));
    // Profiles: \Users covers every per-user folder when they are kept.
    let users = Filter {
        exclude_user_profiles: false,
        exclude_temp: false,
        path_prefixes: vec![r"C:\Users".into()],
        ..Filter::default()
    };
    assert!(users.keeps(&e(r"C:\Users\bob\AppData\Roaming\x.exe")));
    assert!(users.keeps(&e(r"C:\Users\Public\x.exe")));
    assert!(!users.keeps(&e(r"C:\Tools\x.exe")));
    // Plain folders still compare as before.
    let tools = Filter {
        path_prefixes: vec![r"C:\Tools".into()],
        ..Filter::default()
    };
    assert!(tools.keeps(&e(r"C:\Tools\a\x.exe")));
    assert!(!tools.keeps(&e(r"C:\Toolsx\x.exe")));
    assert!(!tools.keeps(&e(r"C:\Windows\x.exe")));
}

#[test]
fn capture_builds_a_sorted_deduplicated_baseline() {
    let m = Meta {
        name: "  Win11 image ".into(),
        description: Some("gold".into()),
        os: Some("Windows 11".into()),
        os_build: Some("26100".into()),
        arch: Some("x64".into()),
        tags: vec!["b".into(), "a".into(), "a".into()],
    };
    let f = Filter::default();
    let mut dup = file(2, r"C:\Windows\b.exe", FileKind::Exe, None);
    dup.path = Some(r"c:\windows\B.EXE".into());
    let i = inv(vec![
        file(2, r"C:\Windows\b.exe", FileKind::Exe, None),
        file(1, r"C:\Windows\a.exe", FileKind::Exe, Some("Pub")),
        dup,
        file(3, r"C:\Users\bob\x.exe", FileKind::Exe, None),
    ]);
    let b = capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).unwrap();
    assert_eq!(b.name, "Win11 image");
    assert_eq!(b.tags, ["a", "b"]);
    assert_eq!(b.entries.len(), 2);
    assert_eq!(b.entries[0].path.as_deref(), Some(r"%windir%\a.exe"));
    assert_eq!(b.entries[0].signer.as_deref(), Some("Pub"));
    assert_eq!(b.confidence, 100);
    assert!(!b.partial);
    assert_eq!(b.digest, digest(&b.entries));
    assert_eq!(b.summary().entries, 2);
    // The digest changes with the content.
    let mut other = b.entries.clone();
    other[0].sha256 = sha(9);
    assert_ne!(digest(&other), b.digest);
}

#[test]
fn capture_refuses_bad_labels_large_and_empty_inventories() {
    let f = Filter::default();
    let i = inv(vec![file(1, r"C:\Windows\a.exe", FileKind::Exe, None)]);
    for bad in ["", " ", "a\nb", &"x".repeat(MAX_TEXT_CHARS + 1)] {
        let m = meta(bad);
        assert!(matches!(
            capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i),
            Err(BaselineError::Text(_))
        ));
    }
    let mut m = meta("n");
    m.tags = (0..=MAX_TAGS).map(|n| n.to_string()).collect();
    assert!(capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).is_err());
    let mut m = meta("n");
    m.os = Some("\u{7}".into());
    assert!(capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).is_err());
    let m = meta("n");
    let mut c = cap(&m, &f, BaselineSource::DeviceSnapshot);
    c.by = "";
    assert!(capture(&c, &i).is_err());
    let only_profile = inv(vec![file(1, r"C:\Users\a\x.exe", FileKind::Exe, None)]);
    assert_eq!(
        capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &only_profile),
        Err(BaselineError::Empty)
    );
    let big = Inventory {
        files: vec![InventoryFile::new(sha(1)); MAX_ENTRIES + 1],
        ..inv(Vec::new())
    };
    assert_eq!(
        capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &big),
        Err(BaselineError::TooLarge(MAX_ENTRIES + 1))
    );
    assert!(BaselineError::Empty.to_string().contains("no file"));
    assert!(BaselineError::TooLarge(3).to_string().contains('3'));
}

#[test]
fn sources_and_confidence() {
    for s in [
        BaselineSource::DeviceSnapshot,
        BaselineSource::TemplateImage,
        BaselineSource::OfflineScan,
    ] {
        assert_eq!(BaselineSource::parse(s.as_str()), Some(s));
    }
    assert_eq!(BaselineSource::parse("x"), None);
    assert_eq!(BaselineSource::TemplateImage.confidence(), 100);
    assert_eq!(BaselineSource::OfflineScan.confidence(), 60);
    assert!(!BaselineSource::OfflineScan.agent_collected());
}

#[test]
fn an_entry_without_a_known_kind_takes_it_from_the_path() {
    let mut f = InventoryFile::new(sha(1));
    f.path = Some(r"C:\Windows\x.sys".into());
    assert_eq!(Entry::from_file(&f).kind, FileKind::Driver);
    f.path = None;
    assert_eq!(Entry::from_file(&f).kind, FileKind::Other);
}

fn scan_json() -> String {
    let id = Rec::pe(sha(2), "exe").signed("Pub", "P").content();
    serde_json::json!({
        "schema": "palisade.offline-scan.v1",
        "scanned_at": "2026-11-24T03:15:22Z",
        "device": { "name": "LAB-07", "os": "Windows 11", "os_build": "26100" },
        "entries": [
            { "path": r"C:\Windows\a.exe", "sha256": sha(1).to_string() },
            { "path": r"C:\Windows\b.exe", "sha256": sha(2).to_string(),
              "identity": serde_json::Value::Object(id.as_map().clone()) },
            { "path": r"C:\Windows\c.exe" }
        ]
    })
    .to_string()
}

#[test]
fn an_offline_scan_becomes_an_untrusted_inventory() {
    let scan =
        palisade_proto::discovery::scan::import(scan_json().as_bytes(), Limits::DEFAULT).unwrap();
    let i = scan_inventory(tenant(), &scan);
    assert_eq!(i.files.len(), 2);
    assert_eq!(i.name.as_deref(), Some("LAB-07"));
    assert!(i.files.iter().all(|f| !f.executed));
    // The scan's identity names a trusted signer; it is dropped.
    assert!(i.files.iter().all(|f| f.facts.publisher.is_none()));
    let m = meta("lab");
    let f = Filter::default();
    let b = capture(&cap(&m, &f, BaselineSource::OfflineScan), &i).unwrap();
    assert_eq!(b.confidence, 60);
    assert!(b.entries.iter().all(|e| e.signer.is_none()));
}

#[test]
fn a_scan_with_rejected_entries_is_partial() {
    // `scan_json` has an entry without a SHA-256: rejected, so partial.
    let scan =
        palisade_proto::discovery::scan::import(scan_json().as_bytes(), Limits::DEFAULT).unwrap();
    assert_eq!(scan.outcome.rejected_total, 1);
    assert!(!scan.outcome.truncated);
    assert!(scan_inventory(tenant(), &scan).partial);
    let m = meta("lab");
    let f = Filter::default();
    let i = scan_inventory(tenant(), &scan);
    assert!(
        capture(&cap(&m, &f, BaselineSource::OfflineScan), &i)
            .unwrap()
            .partial
    );
    // Every entry read: complete.
    let clean = serde_json::json!({
        "schema": "palisade.offline-scan.v1",
        "scanned_at": "2026-11-24T03:15:22Z",
        "device": { "name": "LAB-07" },
        "entries": [{ "path": r"C:\Windows\a.exe", "sha256": sha(1).to_string() }]
    })
    .to_string();
    let scan = palisade_proto::discovery::scan::import(clean.as_bytes(), Limits::DEFAULT).unwrap();
    assert!(!scan_inventory(tenant(), &scan).partial);
}

#[test]
fn a_scan_identity_keeps_its_size() {
    let mut r = Rec::pe(sha(2), "exe");
    let mut map = r.map().clone();
    map.insert(
        "hashes".into(),
        serde_json::json!({"status": "computed", "value": {
            "size": 42, "sha256": sha(2).to_string(), "empty": false}}),
    );
    r = Rec::from_map(map);
    let json = serde_json::json!({
        "schema": "palisade.offline-scan.v1",
        "scanned_at": "2026-11-24T03:15:22Z",
        "device": { "name": "LAB-07" },
        "entries": [
            { "path": r"C:\Windows\b.exe", "sha256": sha(2).to_string(),
              "identity": serde_json::Value::Object(r.map().clone()) },
            { "path": r"C:\Windows\a.exe", "sha256": sha(1).to_string() }
        ]
    })
    .to_string();
    let scan = palisade_proto::discovery::scan::import(json.as_bytes(), Limits::DEFAULT).unwrap();
    let i = scan_inventory(tenant(), &scan);
    let size = |s| i.files.iter().find(|f| f.sha256 == s).unwrap().size;
    assert_eq!(size(sha(2)), Some(42));
    assert_eq!(size(sha(1)), None);
    let m = meta("lab");
    let f = Filter::default();
    let b = capture(&cap(&m, &f, BaselineSource::OfflineScan), &i).unwrap();
    assert_eq!(
        b.entries.iter().find(|e| e.sha256 == sha(2)).unwrap().size,
        Some(42)
    );
}

#[test]
fn identity_extras_read_size_and_a_conformant_authenticode_hash() {
    let mut r = Rec::pe(sha(1), "exe");
    let auth = "AB".repeat(32);
    let content = |r: &Rec| r.content();
    let set = |r: &mut Rec, conformant: bool| {
        let mut m = r.map().clone();
        m.insert(
            "hashes".into(),
            serde_json::json!({"status": "computed", "value": {
                "size": 42, "sha256": sha(1).to_string(), "empty": false,
                "authenticode": {"status": "computed", "value": {
                    "sha256": auth, "conformant": conformant}}}}),
        );
        *r = Rec::from_map(m);
    };
    set(&mut r, true);
    let (size, a) = identity_extras(&content(&r));
    assert_eq!(size, Some(42));
    assert_eq!(a.map(|a| a.to_string()), Some("ab".repeat(32)));
    set(&mut r, false);
    assert_eq!(identity_extras(&content(&r)).1, None);
    assert_eq!(
        identity_extras(&Rec::kind(sha(1), "text").content()).0,
        None
    );
}

#[test]
fn device_inventory_merges_observations_and_events() {
    use crate::apps::evidence::{Execution, Sighting};
    let repo_files = vec![(
        sha(1),
        Observation {
            path: Some(Text::new(r"C:\Windows\a.exe").unwrap()),
            owner_sid: None,
            user_writable: Some(false),
            first_seen: None,
        },
    )];
    let mut ev = crate::apps::Evidence::default();
    ev.add_sighting(
        sha(2),
        Sighting {
            device: device(1),
            path: Some(r"C:\Tools\b.exe".into()),
            user_writable: Some(true),
            fixed_volume: None,
            first_seen: None,
        },
    );
    // Another device's sighting is not this device's.
    ev.add_sighting(
        sha(3),
        Sighting {
            device: device(2),
            path: Some(r"C:\Tools\c.exe".into()),
            user_writable: None,
            fixed_volume: None,
            first_seen: None,
        },
    );
    ev.executions.push(Execution {
        device: device(1),
        at: at(1),
        sha256: sha(2),
        load: false,
        host: None,
        user: None,
        blocked: false,
        prevented: false,
        path: None,
        aggregate: None,
    });
    ev.executions.push(Execution {
        device: device(1),
        at: at(1),
        sha256: sha(4),
        load: false,
        host: None,
        user: None,
        blocked: false,
        prevented: false,
        path: None,
        aggregate: None,
    });
    ev.files.insert(
        sha(2),
        crate::apps::FileFacts {
            kind: Some(FileKind::Exe),
            ..crate::apps::FileFacts::default()
        },
    );
    let id = Rec::pe(sha(1), "exe").signed("Pub", "P").content();
    let lookup = move |s: &Sha256Hex| (*s == sha(1)).then(|| id.clone());
    let i = device_inventory(device(1), None, None, &repo_files, &ev, &lookup);
    assert!(i.partial);
    let shas: Vec<_> = i.files.iter().map(|f| f.sha256).collect();
    assert_eq!(shas, [sha(1), sha(2), sha(4)]);
    assert_eq!(i.files[0].facts.publisher.as_deref(), Some("Pub"));
    assert_eq!(i.files[0].user_writable, Some(false));
    assert!(!i.files[0].executed);
    assert_eq!(i.files[1].facts.kind, Some(FileKind::Exe));
    assert!(i.files[1].executed);
    assert_eq!(i.files[1].user_writable, Some(true));
    assert_eq!(i.files[2].path, None);
}

fn sighting(n: u32, path: &str, writable: Option<bool>) -> crate::apps::evidence::Sighting {
    crate::apps::evidence::Sighting {
        device: device(n),
        path: Some(path.into()),
        user_writable: writable,
        fixed_volume: None,
        first_seen: None,
    }
}

#[test]
fn every_location_of_a_file_is_kept_with_its_own_writability() {
    // The repository has the file in a profile, writability unknown; an
    // event saw the same file in Program Files, not user-writable.
    let repo_files = vec![(
        sha(1),
        Observation {
            path: Some(Text::new(r"C:\Users\alice\x.exe").unwrap()),
            owner_sid: None,
            user_writable: None,
            first_seen: None,
        },
    )];
    let mut ev = crate::apps::Evidence::default();
    ev.add_sighting(
        sha(1),
        sighting(1, r"C:\Program Files\App\x.exe", Some(false)),
    );
    // The same location again, in other case: one record, gap filled.
    ev.add_sighting(
        sha(1),
        sighting(1, r"c:\program files\app\X.EXE", Some(false)),
    );
    let id = Rec::pe(sha(1), "exe").signed("Pub", "P").content();
    let lookup = move |s: &Sha256Hex| (*s == sha(1)).then(|| id.clone());
    let i = device_inventory(device(1), None, None, &repo_files, &ev, &lookup);
    let mut got: Vec<_> = i
        .files
        .iter()
        .map(|f| (f.path.clone().unwrap(), f.user_writable))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (r"C:\Program Files\App\x.exe".to_owned(), Some(false)),
            (r"C:\Users\alice\x.exe".to_owned(), None),
        ]
    );
    // Both share the identity facts.
    assert!(
        i.files
            .iter()
            .all(|f| f.facts.publisher.as_deref() == Some("Pub"))
    );
    // The default filter drops the profile copy, not the file.
    let m = meta("img");
    let f = Filter::default();
    let b = capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &inv(i.files)).unwrap();
    assert_eq!(b.entries.len(), 1);
    assert_eq!(
        b.entries[0].path.as_deref(),
        Some(r"%programfiles%\app\x.exe")
    );
    assert_eq!(b.entries[0].user_writable, Some(false));
}

#[test]
fn observed_inventory_keeps_drive_facts_and_capture_combines_template_copies() {
    let mut ev = crate::apps::Evidence::default();
    for (path, fixed, writable) in [
        (r"C:\Windows\tool.exe", Some(true), Some(false)),
        (r"D:\Windows\tool.exe", None, None),
        (r"e:/windows/TOOL.EXE", Some(true), Some(false)),
        (r"E:\Windows\tool.exe", Some(false), Some(true)),
    ] {
        let mut s = sighting(1, path, writable);
        s.fixed_volume = fixed;
        ev.add_sighting(sha(1), s);
    }
    let mut i = device_inventory(device(1), None, None, &[], &ev, &|_| None);
    let locations: Vec<_> = i
        .files
        .iter()
        .map(|f| (f.fixed_volume, f.user_writable))
        .collect();
    assert_eq!(
        locations,
        [
            (Some(true), Some(false)),
            (None, None),
            (Some(false), Some(true))
        ]
    );
    let m = meta("capture");
    let filter = Filter::default();
    let capture_locations = |inventory: &Inventory| {
        let b = capture(&cap(&m, &filter, BaselineSource::DeviceSnapshot), inventory).unwrap();
        assert_eq!(b.entries.len(), 1);
        (b.entries[0].fixed_volume, b.entries[0].user_writable)
    };
    assert_eq!(capture_locations(&i), (Some(false), Some(true)));
    i.files.reverse();
    assert_eq!(capture_locations(&i), (Some(false), Some(true)));
    i.files.remove(0);
    assert_eq!(capture_locations(&i), (None, None));
}

#[test]
fn an_enforced_block_is_not_an_execution() {
    use crate::apps::evidence::Execution;
    let mut ev = crate::apps::Evidence::default();
    let exec = |sha, blocked, prevented| Execution {
        device: device(1),
        at: at(1),
        sha256: sha,
        load: false,
        host: None,
        user: None,
        blocked,
        prevented,
        path: None,
        aggregate: None,
    };
    for n in 1..=3 {
        ev.add_sighting(sha(n), sighting(1, &format!(r"C:\Tools\{n}.exe"), None));
    }
    ev.executions.push(exec(sha(1), false, false)); // allowed
    ev.executions.push(exec(sha(2), true, false)); // audited: it ran
    ev.executions.push(exec(sha(3), true, true)); // enforced: it did not
    let i = device_inventory(device(1), None, None, &[], &ev, &|_| None);
    let ran: Vec<_> = i
        .files
        .iter()
        .filter(|f| f.executed)
        .map(|f| f.sha256)
        .collect();
    assert_eq!(ran, [sha(1), sha(2)]);
    // Only paths are listed: no extra path-less record for an execution.
    assert!(i.files.iter().all(|f| f.path.is_some()));
}

#[tokio::test]
async fn the_memory_store_versions_and_scopes_baselines() {
    use super::drift::{Definition, ReferenceSpec, Run, Target};
    let s = MemoryBaselines::default();
    let m = meta("img");
    let f = Filter::default();
    let i = inv(vec![file(1, r"C:\Windows\a.exe", FileKind::Exe, None)]);
    let b = capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).unwrap();
    s.save(tenant(), &b).await.unwrap();
    assert!(s.save(tenant(), &b).await.is_err());
    let mut same_version = b.clone();
    same_version.id = uuid(0x501);
    assert!(s.save(tenant(), &same_version).await.is_err());
    let mut v2 = same_version.clone();
    v2.version = 2;
    s.save(tenant(), &v2).await.unwrap();
    assert_eq!(s.latest_version(tenant(), "img").await.unwrap(), 2);
    assert_eq!(s.latest_version(tenant(), "none").await.unwrap(), 0);
    let l = s.list(tenant()).await.unwrap();
    assert_eq!(l.iter().map(|b| b.version).collect::<Vec<_>>(), [2, 1]);
    assert_eq!(s.get(tenant(), b.id).await.unwrap(), Some(b.clone()));
    let other = TenantId(uuid(0xcc));
    assert_eq!(s.get(other, b.id).await.unwrap(), None);
    assert!(s.list(other).await.unwrap().is_empty());

    let d = Definition {
        id: uuid(0x600),
        name: "r".into(),
        target: Target::All,
        reference: ReferenceSpec::Baseline { id: b.id },
        options: drift::Options::default(),
        schedule: None,
        thresholds: drift::Thresholds::default(),
        created_at: at(0),
        created_by: "a".into(),
    };
    let run = |id: u32, t: i64| Run {
        id: uuid(id),
        report: d.id,
        at: at(t),
        reference_entries: 1,
        devices: Vec::new(),
        totals: drift::Metrics::default(),
        alerts: Vec::new(),
        partial: false,
    };
    // A run needs its report.
    assert!(s.save_run(tenant(), &run(0x700, 1)).await.is_err());
    s.save_report(tenant(), &d).await.unwrap();
    assert_eq!(s.report(tenant(), d.id).await.unwrap(), Some(d.clone()));
    assert_eq!(s.reports(tenant()).await.unwrap(), std::slice::from_ref(&d));
    assert_eq!(s.report(other, d.id).await.unwrap(), None);
    s.save_run(tenant(), &run(0x700, 1)).await.unwrap();
    s.save_run(tenant(), &run(0x701, 5)).await.unwrap();
    assert!(s.save_run(tenant(), &run(0x701, 5)).await.is_err());
    let rs = s.runs(tenant(), d.id, 1).await.unwrap();
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].id, uuid(0x701));
    assert_eq!(s.last_runs(tenant()).await.unwrap()[&d.id], at(5));
    assert!(s.last_runs(other).await.unwrap().is_empty());
    assert!(s.remove_report(tenant(), d.id).await.unwrap());
    assert!(!s.remove_report(tenant(), d.id).await.unwrap());
    assert!(s.runs(tenant(), d.id, 10).await.unwrap().is_empty());

    // A capture is stored with its reports, or not at all.
    let mut v3 = b.clone();
    (v3.id, v3.version) = (uuid(0x502), 3);
    let theirs = Definition {
        id: uuid(0x601),
        ..d.clone()
    };
    s.save_report(other, &theirs).await.unwrap();
    let mine = Definition {
        id: uuid(0x602),
        ..d.clone()
    };
    let both = [mine.clone(), theirs.clone()];
    assert!(s.save_capture(tenant(), &v3, &both).await.is_err());
    assert_eq!(s.get(tenant(), v3.id).await.unwrap(), None);
    assert_eq!(s.report(tenant(), mine.id).await.unwrap(), None);
    assert_eq!(s.latest_version(tenant(), "img").await.unwrap(), 2);
    // A taken version writes nothing and says so.
    let mut taken = v3.clone();
    taken.version = 2;
    assert!(
        !s.save_capture(tenant(), &taken, std::slice::from_ref(&mine))
            .await
            .unwrap()
    );
    assert_eq!(s.report(tenant(), mine.id).await.unwrap(), None);
    assert!(
        s.save_capture(tenant(), &v3, std::slice::from_ref(&mine))
            .await
            .unwrap()
    );
    assert_eq!(s.report(tenant(), mine.id).await.unwrap(), Some(mine));
}

#[tokio::test]
async fn the_memory_store_limits_runs_before_copying() {
    use super::drift::{Definition, ReferenceSpec, Run, Target};
    let s = MemoryBaselines::default();
    let d = Definition {
        id: uuid(0x600),
        name: "r".into(),
        target: Target::All,
        reference: ReferenceSpec::Consensus { percent: 90 },
        options: drift::Options::default(),
        schedule: None,
        thresholds: drift::Thresholds::default(),
        created_at: at(0),
        created_by: "a".into(),
    };
    s.save_report(tenant(), &d).await.unwrap();
    // Saved out of order; two at the same time differ by ID.
    for (id, t) in [(0x700, 3), (0x701, 9), (0x702, 1), (0x704, 9), (0x703, 5)] {
        let run = Run {
            id: uuid(id),
            report: d.id,
            at: at(t),
            reference_entries: 0,
            devices: Vec::new(),
            totals: drift::Metrics::default(),
            alerts: Vec::new(),
            partial: false,
        };
        s.save_run(tenant(), &run).await.unwrap();
    }
    let ids = |v: Vec<Run>| v.into_iter().map(|r| r.id).collect::<Vec<_>>();
    assert_eq!(ids(s.runs(tenant(), d.id, 1).await.unwrap()), [uuid(0x704)]);
    assert_eq!(
        ids(s.runs(tenant(), d.id, 3).await.unwrap()),
        [uuid(0x704), uuid(0x701), uuid(0x703)]
    );
    assert_eq!(s.runs(tenant(), d.id, 0).await.unwrap(), Vec::new());
}

#[derive(Debug)]
struct Fixed;
impl Clock for Fixed {
    fn now(&self) -> Timestamp {
        at(1_000_000)
    }
}

struct Dev {
    routes: routes::DevBaselines,
    repo: Arc<MemoryRepository>,
    devices: Arc<MemoryStore>,
}

fn enrol(store: &MemoryStore, n: u32, t: TenantId) {
    store.add_device(DeviceRecord {
        device: device(n),
        tenant: t,
        group: uuid(0xbb),
        key_sha256: sha(0xee),
        serial: vec![u8::try_from(n).unwrap()],
        key_protection: KeyProtection::Software,
        hostname: format!("HOST-{n}"),
        vdi_clone: false,
        template_id: None,
        enrolled_at: at(0),
        last_seen: None,
        revoked: false,
        quarantined: false,
        duplicate_suspected: false,
        smbios_uuid: None,
        macs: Vec::new(),
        last_ip: None,
        cert_expires_at: None,
        stale_at: None,
        replaced_by: None,
    });
}

fn observe(repo: &MemoryRepository, n: u32, file: u8, path: &str, rec: Rec) {
    let content = rec.content();
    repo.put_identity(
        tenant(),
        device(n),
        &IdentityUpload {
            sha256: sha(file),
            trigger: Trigger::Inventory,
            content,
            observation: Some(Observation {
                path: Some(Text::new(path).unwrap()),
                owner_sid: None,
                user_writable: Some(false),
                first_seen: None,
            }),
            refresh: false,
        },
        LibVersion::new("0.1.0").unwrap(),
        at(0),
    );
}

fn dev() -> Dev {
    let repo = Arc::new(MemoryRepository::default());
    let devices = Arc::new(MemoryStore::default());
    Dev {
        routes: routes::DevBaselines {
            tenant: tenant(),
            store: Arc::new(MemoryBaselines::default()),
            review: Arc::new(crate::recommend::review::store::MemoryReview::default()),
            default_group: uuid(0xbb),
            devices: Arc::clone(&devices),
            events: Arc::new(crate::enrol::MemoryEvents::default()),
            repo: Arc::clone(&repo),
            drift_cache: Arc::default(),
            device_inventories: None,
            clock: Arc::new(Fixed),
            limits: Limits::DEFAULT,
        },
        repo,
        devices,
    }
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    // Bare routes attach a Problem for the HTTP middleware to render.
    let res = match res.extensions().get::<crate::problem::Problem>() {
        Some(problem) => problem.render("baseline-test"),
        None => res,
    };
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 1 << 24)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        text,
    )
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

fn post(uri: &str, body: impl Into<Body>) -> Request<Body> {
    Request::post(uri)
        .header("x-palisade-uploader", "alice")
        .body(body.into())
        .unwrap()
}

fn preview_trust(id: &str, arch: &str) -> Request<Body> {
    let mut request = post(
        &format!("/dev/v1/baselines/{id}/trust-source"),
        serde_json::json!({"target_arch": arch}).to_string(),
    );
    request
        .headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    request
}

async fn assert_baseline_guardrail(
    app: &axum::Router,
    id: &str,
    query: &str,
    source: BaselineSource,
    severity: Option<&str>,
) {
    let (status, result, _) = call(
        app,
        get(&format!("/dev/v1/baselines/{id}/recommendations{query}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let proposals = result["recommendations"].as_array().unwrap();
    assert!(!proposals.is_empty());
    for row in proposals {
        let p = &row["proposal"];
        assert_eq!(p["baseline"], id);
        assert_eq!(p["source"], source.as_str());
        assert_eq!(p["confidence"], source.confidence());
        assert_eq!(p["auto_approvable"], severity.is_none());
        let findings: Vec<_> = row["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["id"] == "unverified_baseline")
            .map(|g| g["severity"].as_str().unwrap())
            .collect();
        assert_eq!(findings.as_slice(), severity.as_slice());
    }
}

async fn save_baseline_severity(routes: &routes::DevBaselines, group: Uuid7, severity: Severity) {
    let mut profile = GroupProfile::default();
    profile
        .guardrails
        .set_severity(GuardId::UnverifiedBaseline, severity)
        .unwrap();
    routes
        .review
        .save_group_profile(routes.tenant, group, profile)
        .await
        .unwrap();
}

#[tokio::test]
async fn imported_baseline_uses_the_destination_profile_in_its_own_tenant() {
    let first = dev().routes;
    let second = routes::DevBaselines {
        tenant: TenantId(uuid(0xcc)),
        ..first.clone()
    };
    let group = uuid(0xdd);
    // Use the same destination ID in both tenants and share the profile store.
    // A complete offline scan still requires G020.
    let scan = serde_json::json!({
        "schema": "palisade.offline-scan.v1", "scanned_at": "2026-11-24T03:15:22Z",
        "device": {"name": "LAB"}, "entries": [{"path": "tool.exe", "sha256": sha(1)}]
    });
    for (routes, severity) in [(&first, Severity::Block), (&second, Severity::Hold)] {
        save_baseline_severity(routes, group, severity).await;
    }
    for (routes, expected) in [(first, "block"), (second, "hold")] {
        let app = routes.routes();
        let (status, body, _) = call(
            &app,
            post("/dev/v1/baselines/import?name=Lab", scan.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["baseline"]["partial"], false);
        let id = body["baseline"]["id"].as_str().unwrap();
        assert_baseline_guardrail(
            &app,
            id,
            &format!("?target_group={group}"),
            BaselineSource::OfflineScan,
            Some(expected),
        )
        .await;
        assert_baseline_guardrail(&app, id, "", BaselineSource::OfflineScan, Some("hold")).await;
        let bad = format!("/dev/v1/baselines/{id}/recommendations?target_group=invalid");
        assert_eq!(call(&app, get(&bad)).await.0, StatusCode::BAD_REQUEST);
    }
}

/// The acceptance scenario of #77: capture a baseline from a template
/// device, assign it to a group of clones, install an extra application
/// on two of them, and the drift report lists exactly that application's
/// files as added on those two devices; a threshold raises an alert.
#[tokio::test]
async fn dev_routes_capture_drift_and_alert() {
    let d = dev();
    save_baseline_severity(&d.routes, d.routes.default_group, Severity::Block).await;
    let app = d.routes.clone().routes();
    let image = [
        (1, r"C:\Windows\System32\kernel.dll", "dll"),
        (2, r"C:\Windows\explorer.exe", "exe"),
        (3, r"C:\Program Files\Office\word.exe", "exe"),
    ];
    // Device 1 is the template; 2 to 11 are clones.
    for n in 1..=11 {
        enrol(&d.devices, n, tenant());
        for (f, p, k) in image {
            observe(&d.repo, n, f, p, Rec::pe(sha(f), k).signed("Pub", "OS"));
        }
    }
    // Another tenant's device is never seen.
    enrol(&d.devices, 99, TenantId(uuid(0xcc)));

    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({
                "device": device(1).0.to_string(),
                "template_image": true,
                "meta": { "name": "Gold", "arch": "x64" },
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["baseline"]["source"], "template_image");
    assert_eq!(v["baseline"]["entries"], 3);
    assert_eq!(v["baseline"]["created_by"], "alice");
    assert_eq!(v["baseline"]["partial"], true);
    assert_eq!(v["reports"].as_array().unwrap().len(), 2);
    let id = v["baseline"]["id"].as_str().unwrap().to_owned();
    assert_baseline_guardrail(&app, &id, "", BaselineSource::TemplateImage, Some("block")).await;

    let (status, refused, _) = call(&app, preview_trust(&id, "x64")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert!(
        refused["detail"]
            .as_str()
            .unwrap()
            .contains("partial inventory")
    );

    // Two clones install an unsigned tool.
    for n in [4, 7] {
        observe(
            &d.repo,
            n,
            50,
            r"C:\Program Files\Tool\tool.exe",
            Rec::pe(sha(50), "exe"),
        );
        observe(
            &d.repo,
            n,
            51,
            r"C:\Program Files\Tool\tool.dll",
            Rec::pe(sha(51), "dll"),
        );
    }

    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({
                "name": "Gold drift",
                "target": { "kind": "group", "group": uuid(0xbb).to_string() },
                "reference": { "kind": "baseline", "id": id },
                "thresholds": { "device": { "drift": 1 } },
                "schedule": { "every_hours": 6 },
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let report = v["id"].as_str().unwrap().to_owned();

    let (s, run, _) = call(
        &app,
        post(&format!("/dev/v1/drift/reports/{report}/run"), ""),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{run}");
    let devices = run["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 11);
    let drifted: Vec<&serde_json::Value> = devices
        .iter()
        .filter(|d| d["metrics"]["drift"] != 0)
        .collect();
    assert_eq!(drifted.len(), 2);
    for x in &drifted {
        assert!(["HOST-4", "HOST-7"].contains(&x["name"].as_str().unwrap()));
        assert_eq!(x["added"], 2);
        assert_eq!(x["changed"], 0);
        // Partial inventories: missing files are not claimed.
        assert_eq!(x["missing_unknown"], true);
        let findings = x["findings"].as_array().unwrap();
        let shas: Vec<&str> = findings
            .iter()
            .map(|f| f["current"]["sha256"].as_str().unwrap())
            .collect();
        assert!(shas.contains(&sha(50).to_string().as_str()));
        assert!(shas.contains(&sha(51).to_string().as_str()));
        // Unsigned code in a protected location ranks highest.
        assert_eq!(findings[0]["severity"], "critical");
    }
    let alerts = run["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0]["metric"], "drift");

    // Views.
    let (s, v, _) = call(
        &app,
        get(&format!("/dev/v1/drift/reports/{report}/latest?view=file")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["files"].as_array().unwrap().len(), 2);
    assert_eq!(v["files"][0]["devices"]["added"], 2);
    let (s, v, _) = call(
        &app,
        get(&format!(
            "/dev/v1/drift/reports/{report}/latest?view=application"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!v["applications"].as_array().unwrap().is_empty());
    let (s, _, text) = call(
        &app,
        get(&format!("/dev/v1/drift/reports/{report}/latest?view=csv")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(text.lines().count(), 5);
    let pdf = || async {
        let res = app
            .clone()
            .oneshot(get(&format!(
                "/dev/v1/drift/reports/{report}/latest?view=pdf"
            )))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["content-type"], "application/pdf");
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 24)
            .await
            .unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        bytes
    };
    assert_eq!(pdf().await, pdf().await);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/drift/reports/{report}/latest"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["report"], report.as_str());
    let (s, _, _) = call(
        &app,
        get(&format!("/dev/v1/drift/reports/{report}/latest?view=x")),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/drift/reports/{report}/runs"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["runs"].as_array().unwrap().len(), 1);

    // Scheduled: the two presets never ran; ours ran just now.
    let (s, v, _) = call(&app, post("/dev/v1/drift/scheduled", "")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ran"].as_array().unwrap().len(), 2);
    let (_, v, _) = call(&app, post("/dev/v1/drift/scheduled", "")).await;
    assert!(v["ran"].as_array().unwrap().is_empty());

    // One device against the baseline, and every device.
    let (s, v, _) = call(
        &app,
        get(&format!(
            "/dev/v1/baselines/{id}/drift?device={}",
            device(4).0
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["devices"][0]["added"], 2);
    let (_, v, _) = call(&app, get(&format!("/dev/v1/baselines/{id}/drift"))).await;
    assert_eq!(v["devices"].as_array().unwrap().len(), 11);
    let (s, _, _) = call(&app, get(&format!("/dev/v1/baselines/{id}/drift?device=x"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(
        &app,
        get(&format!(
            "/dev/v1/baselines/{id}/drift?device={}",
            device(99).0
        )),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Delete the report: gone, with its runs.
    let del = |u: String| Request::delete(u).body(Body::empty()).unwrap();
    let (s, _, _) = call(&app, del(format!("/dev/v1/drift/reports/{report}"))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = call(&app, del(format!("/dev/v1/drift/reports/{report}"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, get(&format!("/dev/v1/drift/reports/{report}/latest"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn pinned_scan_import_previews_only_reviewable_hash_proposals() {
    use palisade_proto::discovery::scan::archive;

    let app = dev().routes.routes();
    let scan = scan_json();
    let signed = archive::pack(scan.as_bytes(), &Limits::DEFAULT).unwrap();
    let pin = signed.key_sha256;
    let endpoint = format!("/dev/v1/baselines/import?name=offline&scan_key_sha256={pin}");
    assert_eq!(
        call(&app, post(&endpoint, scan)).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let unpinned = format!(
        "/dev/v1/baselines/import?name=offline&scan_key_sha256={}",
        sha(9)
    );
    assert_eq!(
        call(&app, post(&unpinned, signed.bytes.clone())).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (status, body, _) = call(&app, post(&endpoint, signed.bytes)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let baseline = &body["baseline"];
    assert_eq!(baseline["source"], "offline_scan");
    assert_eq!(baseline["confidence"], 60);
    assert_eq!(baseline["version"], 1);
    let id = baseline["id"].as_str().unwrap();
    let (status, result, _) = call(
        &app,
        get(&format!(
            "/dev/v1/baselines/{id}/recommendations?simulate=true"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        result["inventory_preview"],
        serde_json::json!({"would_allow": 2, "would_block": 0, "unsupported": 0})
    );
    let recs = result["recommendations"].as_array().unwrap();
    assert!(!recs.is_empty());
    for rec in recs {
        assert_eq!(rec["proposal"]["chosen"]["identity"], "hash");
        assert_eq!(rec["proposal"]["auto_approvable"], false);
        assert!(
            rec["guardrails"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["severity"] == "hold")
        );
    }
}

#[tokio::test]
async fn dev_routes_import_list_diff_and_recommend() {
    let d = dev();
    let app = d.routes.clone().routes();
    let (s, v, _) = call(
        &app,
        post("/dev/v1/baselines/import?name=Lab%20image", scan_json()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["baseline"]["source"], "offline_scan");
    assert_eq!(v["baseline"]["confidence"], 60);
    assert_eq!(v["baseline"]["version"], 1);
    assert_eq!(v["baseline"]["os"], "Windows 11");
    assert_eq!(v["rejected"].as_array().unwrap().len(), 1);
    // A rejected entry is a file the baseline lacks: partial.
    assert_eq!(v["baseline"]["partial"], true);
    let v1 = v["baseline"]["id"].as_str().unwrap().to_owned();
    let (status, missing_arch, _) = call(&app, preview_trust(&v1, "x64")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        missing_arch["detail"]
            .as_str()
            .unwrap()
            .contains("no recorded architecture")
    );

    let (_, v, _) = call(
        &app,
        post(
            "/dev/v1/baselines/import?name=Lab%20image&arch=x64",
            scan_json(),
        ),
    )
    .await;
    assert_eq!(v["baseline"]["version"], 2);
    let v2 = v["baseline"]["id"].as_str().unwrap().to_owned();
    let (status, imported, _) = call(&app, preview_trust(&v2, "x64")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{imported}");
    assert!(
        imported["detail"]
            .as_str()
            .unwrap()
            .contains("offline_scan")
    );

    let (s, v, _) = call(&app, get("/dev/v1/baselines")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["baselines"].as_array().unwrap().len(), 2);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/baselines/{v1}"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/baselines/{v1}/diff/{v2}"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["diff"]["metrics"]["drift"], 0);

    // Imported: every proposal is held for a person.
    let (s, v, _) = call(
        &app,
        get(&format!("/dev/v1/baselines/{v1}/recommendations")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let recs = v["recommendations"].as_array().unwrap();
    assert!(!recs.is_empty());
    for r in recs {
        assert_eq!(r["proposal"]["auto_approvable"], false);
        assert_eq!(r["proposal"]["confidence"], 60);
        assert_eq!(r["proposal"]["chosen"]["identity"], "hash");
        assert!(
            r["guardrails"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["severity"] == "hold"
                    && g["message"].as_str().unwrap().contains("offline_scan"))
        );
    }

    // Bad requests.
    for (req, want) in [
        (
            post("/dev/v1/baselines/import", scan_json()),
            StatusCode::BAD_REQUEST,
        ),
        (
            post("/dev/v1/baselines/import?name=x", "{}"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            post("/dev/v1/baselines/import?name=%0A", scan_json()),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (get("/dev/v1/baselines/nope"), StatusCode::BAD_REQUEST),
        (
            get(&format!("/dev/v1/baselines/{}", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            get(&format!("/dev/v1/baselines/{v1}/diff/{}", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            get(&format!("/dev/v1/baselines/{}/recommendations", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            get(&format!("/dev/v1/baselines/{}/drift", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            post("/dev/v1/baselines/capture", "{"),
            StatusCode::BAD_REQUEST,
        ),
        (
            post(
                "/dev/v1/baselines/capture",
                serde_json::json!({"device": device(5).0.to_string(), "meta": {"name": "x"}})
                    .to_string(),
            ),
            StatusCode::NOT_FOUND,
        ),
        (post("/dev/v1/drift/reports", "{"), StatusCode::BAD_REQUEST),
        (
            post(
                "/dev/v1/drift/reports",
                serde_json::json!({"name": "", "target": {"kind": "all"},
                    "reference": {"kind": "consensus"}})
                .to_string(),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            post(
                "/dev/v1/drift/reports",
                serde_json::json!({"name": "r", "target": {"kind": "all"},
                    "reference": {"kind": "baseline", "id": uuid(1).to_string()}})
                .to_string(),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            post(&format!("/dev/v1/drift/reports/{}/run", uuid(1)), ""),
            StatusCode::NOT_FOUND,
        ),
        (
            post("/dev/v1/drift/reports/x/run", ""),
            StatusCode::BAD_REQUEST,
        ),
        (get("/dev/v1/drift/reports/x/runs"), StatusCode::BAD_REQUEST),
        (
            get("/dev/v1/drift/reports/x/latest"),
            StatusCode::BAD_REQUEST,
        ),
        (
            Request::delete("/dev/v1/drift/reports/x")
                .body(Body::empty())
                .unwrap(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let uri = req.uri().to_string();
        let (s, v, _) = call(&app, req).await;
        assert_eq!(s, want, "{uri}: {v}");
    }
    // A revoked device is not captured.
    enrol(&d.devices, 6, tenant());
    observe(&d.repo, 6, 1, r"C:\Windows\a.exe", Rec::pe(sha(1), "exe"));
    d.devices.revoke_device(device(6));
    let (s, _, _) = call(
        &app,
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({"device": device(6).0.to_string(), "meta": {"name": "x"}})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // A capture whose filter leaves nothing.
    enrol(&d.devices, 5, tenant());
    observe(&d.repo, 5, 9, r"C:\Users\bob\x.exe", Rec::pe(sha(9), "exe"));
    let (s, _, _) = call(
        &app,
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({"device": device(5).0.to_string(), "meta": {"name": "x"}})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn no_reference_reports_target_inventory_with_only_explicit_filters() {
    let d = dev();
    let app = d.routes.clone().routes();
    for n in 1..=2 {
        enrol(&d.devices, n, tenant());
        observe(
            &d.repo,
            n,
            1,
            r"C:\Users\alice\AppData\Local\Temp\tool.exe",
            Rec::pe(sha(1), "exe"),
        );
        observe(
            &d.repo,
            n,
            2,
            r"C:\Windows\other.dll",
            Rec::pe(sha(2), "dll"),
        );
    }
    let (s, report, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({
                "name": "Observed executables",
                "target": {"kind":"devices", "devices":[device(1)]},
                "reference": {"kind":"none"},
                "options": {"filters":{"kinds":["exe"]}}
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{report}");
    let id = report["id"].as_str().unwrap();
    let (s, run, _) = call(&app, post(&format!("/dev/v1/drift/reports/{id}/run"), "")).await;
    assert_eq!(s, StatusCode::CREATED, "{run}");
    assert_eq!(run["reference_entries"], 0);
    assert_eq!(run["devices"].as_array().unwrap().len(), 1);
    assert_eq!(run["devices"][0]["added"], 1);
    assert_eq!(
        run["devices"][0]["findings"][0]["current"]["path"],
        r"%temp%\tool.exe"
    );
}

#[tokio::test]
async fn dev_reports_against_a_device_and_a_consensus() {
    let d = dev();
    let app = d.routes.clone().routes();
    for n in 1..=3 {
        enrol(&d.devices, n, tenant());
        observe(&d.repo, n, 1, r"C:\Windows\a.exe", Rec::pe(sha(1), "exe"));
    }
    observe(&d.repo, 3, 2, r"C:\Tools\x.exe", Rec::pe(sha(2), "exe"));
    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({"name": "consensus", "target": {"kind": "all"},
                "reference": {"kind": "consensus", "percent": 60},
                "thresholds": {"total": {"risk_drift": 0}}})
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let (_, run, _) = call(&app, post(&format!("/dev/v1/drift/reports/{id}/run"), "")).await;
    assert_eq!(run["totals"]["drift"], 1);
    assert_eq!(run["alerts"][0]["metric"], "risk_drift");
    assert!(run["alerts"][0].get("device").is_none());

    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({"name": "vs device 1",
                "target": {"kind": "devices", "devices": [device(3).0.to_string()]},
                "reference": {"kind": "device", "device": device(1).0.to_string()}})
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let (_, run, _) = call(&app, post(&format!("/dev/v1/drift/reports/{id}/run"), "")).await;
    assert_eq!(run["devices"].as_array().unwrap().len(), 1);
    assert_eq!(run["devices"][0]["added"], 1);

    // A report on a device that is not enrolled cannot run.
    let (_, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({"name": "ghost", "target": {"kind": "all"},
                "reference": {"kind": "device", "device": device(42).0.to_string()}})
            .to_string(),
        ),
    )
    .await;
    let id = v["id"].as_str().unwrap().to_owned();
    let (s, _, _) = call(&app, post(&format!("/dev/v1/drift/reports/{id}/run"), "")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // The scheduled hook skips reports without a schedule.
    let (_, v, _) = call(&app, post("/dev/v1/drift/scheduled", "")).await;
    assert!(v["ran"].as_array().unwrap().is_empty());
    let (_, v, _) = call(&app, get("/dev/v1/drift/reports")).await;
    assert_eq!(v["reports"].as_array().unwrap().len(), 3);
}

#[test]
fn routes_debug_hides_state() {
    let d = dev();
    assert!(format!("{:?}", d.routes).contains("DevBaselines"));
}

/// A store whose `latest_version` answers 0 the first `stale` times, as if
/// another capture under the name committed in between.
#[derive(Debug, Default)]
struct Racing {
    inner: MemoryBaselines,
    stale: std::sync::Mutex<usize>,
}

impl BaselineStore for Racing {
    fn save_capture<'a>(
        &'a self,
        tenant: TenantId,
        b: &'a Baseline,
        reports: &'a [drift::Definition],
    ) -> crate::discovery::store::BoxFuture<'a, Result<bool, crate::db::DbError>> {
        self.inner.save_capture(tenant, b, reports)
    }
    fn get(
        &self,
        tenant: TenantId,
        id: palisade_proto::events::Uuid7,
    ) -> crate::discovery::store::BoxFuture<'_, Result<Option<Baseline>, crate::db::DbError>> {
        self.inner.get(tenant, id)
    }
    fn list(
        &self,
        tenant: TenantId,
    ) -> crate::discovery::store::BoxFuture<'_, Result<Vec<BaselineSummary>, crate::db::DbError>>
    {
        self.inner.list(tenant)
    }
    fn latest_version<'a>(
        &'a self,
        tenant: TenantId,
        name: &'a str,
    ) -> crate::discovery::store::BoxFuture<'a, Result<u32, crate::db::DbError>> {
        let stale = {
            let mut n = self.stale.lock().unwrap();
            let was = *n;
            *n = was.saturating_sub(1);
            was > 0
        };
        if stale {
            Box::pin(async { Ok(0) })
        } else {
            self.inner.latest_version(tenant, name)
        }
    }
    fn save_report<'a>(
        &'a self,
        tenant: TenantId,
        d: &'a drift::Definition,
    ) -> crate::discovery::store::BoxFuture<'a, Result<(), crate::db::DbError>> {
        self.inner.save_report(tenant, d)
    }
    fn report(
        &self,
        tenant: TenantId,
        id: palisade_proto::events::Uuid7,
    ) -> crate::discovery::store::BoxFuture<'_, Result<Option<drift::Definition>, crate::db::DbError>>
    {
        self.inner.report(tenant, id)
    }
    fn reports(
        &self,
        tenant: TenantId,
    ) -> crate::discovery::store::BoxFuture<'_, Result<Vec<drift::Definition>, crate::db::DbError>>
    {
        self.inner.reports(tenant)
    }
    fn remove_report(
        &self,
        tenant: TenantId,
        id: palisade_proto::events::Uuid7,
    ) -> crate::discovery::store::BoxFuture<'_, Result<bool, crate::db::DbError>> {
        self.inner.remove_report(tenant, id)
    }
    fn save_run<'a>(
        &'a self,
        tenant: TenantId,
        run: &'a drift::Run,
    ) -> crate::discovery::store::BoxFuture<'a, Result<(), crate::db::DbError>> {
        self.inner.save_run(tenant, run)
    }
    fn runs(
        &self,
        tenant: TenantId,
        report: palisade_proto::events::Uuid7,
        limit: usize,
    ) -> crate::discovery::store::BoxFuture<'_, Result<Vec<drift::Run>, crate::db::DbError>> {
        self.inner.runs(tenant, report, limit)
    }
    fn last_runs(
        &self,
        tenant: TenantId,
    ) -> crate::discovery::store::BoxFuture<
        '_,
        Result<
            std::collections::BTreeMap<palisade_proto::events::Uuid7, Timestamp>,
            crate::db::DbError,
        >,
    > {
        self.inner.last_runs(tenant)
    }
}

#[tokio::test]
async fn a_capture_racing_another_takes_the_next_version() {
    let mut d = dev();
    let store = Arc::new(Racing::default());
    d.routes.store = Arc::clone(&store) as Arc<dyn BaselineStore>;
    let app = d.routes.clone().routes();
    let import = || post("/dev/v1/baselines/import?name=Lab", scan_json());
    let (s, v, _) = call(&app, import()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["baseline"]["version"], 1);
    // The next import reads a stale latest version once: it retries.
    *store.stale.lock().unwrap() = 1;
    let (s, v, _) = call(&app, import()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["baseline"]["version"], 2);
    // A capture too, with its two reports stored once.
    enrol(&d.devices, 1, tenant());
    observe(&d.repo, 1, 1, r"C:\Windows\a.exe", Rec::pe(sha(1), "exe"));
    let capture = || {
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({"device": device(1).0.to_string(), "meta": {"name": "Lab"}})
                .to_string(),
        )
    };
    *store.stale.lock().unwrap() = 2;
    let (s, v, _) = call(&app, capture()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["baseline"]["version"], 3);
    assert_eq!(store.reports(tenant()).await.unwrap().len(), 2);
    // Always stale: a conflict, never a server error, and nothing written.
    *store.stale.lock().unwrap() = usize::MAX;
    let (s, v, _) = call(&app, capture()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(store.list(tenant()).await.unwrap().len(), 3);
    assert_eq!(store.reports(tenant()).await.unwrap().len(), 2);
}

#[tokio::test]
async fn full_device_inventory_enables_complete_baseline_and_missing_drift() {
    use crate::enrol::{DeviceInventoryStore, MemoryDeviceInventory};
    use palisade_proto::comms::inventory::{BatchKind, DeltaOp, InventoryBatch, InventoryDelta};
    use palisade_proto::events::BoundedVec;

    let mut d = dev();
    let inv_store = Arc::new(MemoryDeviceInventory::default());
    d.routes.device_inventories = Some(Arc::clone(&inv_store) as Arc<dyn DeviceInventoryStore>);

    enrol(&d.devices, 1, tenant());
    enrol(&d.devices, 2, tenant());
    // Seed content identities once in the repository (only device 1 uploaded them).
    observe(
        &d.repo,
        1,
        1,
        r"C:\Program Files\App\a.exe",
        Rec::pe(sha(1), "exe")
            .version("product_name", "Editor")
            .signed("Trusted Publisher", "Editor"),
    );
    observe(
        &d.repo,
        1,
        2,
        r"C:\Program Files\App\b.exe",
        Rec::pe(sha(2), "exe"),
    );
    observe(
        &d.repo,
        1,
        3,
        r"C:\Program Files\App\extra.exe",
        Rec::pe(sha(3), "exe"),
    );

    // Template device (device 1) uploads full snapshot with a.exe and b.exe.
    let template_snap = InventoryBatch {
        generation: 1,
        seq: 1,
        kind: BatchKind::Snapshot { final_batch: true },
        entries: BoundedVec::new(vec![
            InventoryDelta {
                op: DeltaOp::Present,
                path: Text::new(r"C:\Program Files\App\a.exe").unwrap(),
                sha256: Some(sha(1)),
                authenticode_sha256: None,
                size: Some(100),
                fixed_volume: Some(true),
                user_writable: Some(false),
                observed_at: at(10),
            },
            InventoryDelta {
                op: DeltaOp::Present,
                path: Text::new(r"C:\Program Files\App\b.exe").unwrap(),
                sha256: Some(sha(2)),
                authenticode_sha256: None,
                size: Some(200),
                fixed_volume: Some(true),
                user_writable: Some(false),
                observed_at: at(10),
            },
        ])
        .unwrap(),
    };
    let r = inv_store
        .apply_batch(tenant(), device(1), &template_snap, at(10))
        .await
        .unwrap();
    assert!(r.complete);

    // Clone device (device 2) starts identical, then removes b.exe (tombstone) and adds extra.exe.
    let r = inv_store
        .apply_batch(tenant(), device(2), &template_snap, at(11))
        .await
        .unwrap();
    assert!(r.complete);
    let clone_delta = InventoryBatch {
        generation: 1,
        seq: 2,
        kind: BatchKind::Delta,
        entries: BoundedVec::new(vec![
            InventoryDelta {
                op: DeltaOp::Removed,
                path: Text::new(r"C:\Program Files\App\b.exe").unwrap(),
                sha256: None,
                authenticode_sha256: None,
                size: None,
                fixed_volume: None,
                user_writable: None,
                observed_at: at(12),
            },
            InventoryDelta {
                op: DeltaOp::Present,
                path: Text::new(r"C:\Program Files\App\extra.exe").unwrap(),
                sha256: Some(sha(3)),
                authenticode_sha256: None,
                size: Some(300),
                fixed_volume: Some(true),
                user_writable: Some(false),
                observed_at: at(12),
            },
        ])
        .unwrap(),
    };
    let app = d.routes.clone().routes();
    // Capture template baseline: must be complete (partial = false) and carry fixed_volume.
    let (s, cap, _) = call(
        &app,
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({
                "device": device(1).0.to_string(),
                "template_image": true,
                "meta": {"name": "FullGold", "arch": "x86_64"}
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{cap}");
    assert_eq!(cap["baseline"]["partial"], false);
    let baseline_id = cap["baseline"]["id"].as_str().unwrap().to_owned();
    assert_baseline_guardrail(&app, &baseline_id, "", BaselineSource::TemplateImage, None).await;

    let (status, preview, _) = call(&app, preview_trust(&baseline_id, "AMD64")).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["target_arch"], "x64");
    assert_eq!(preview["baseline"]["id"], baseline_id);
    assert_eq!(
        preview["isolated_rule_simulation"],
        serde_json::json!({
            "evaluated":2, "outcomes":{"allowed":2}, "would_block":0,
            "signer_rule_allows":1, "hash_rule_allows":1
        })
    );
    let compiled = &preview["compilation"];
    assert_eq!(compiled["signer_rule_count"], 1);
    assert_eq!(compiled["hash_remainder_count"], 1);
    assert_eq!(compiled["large_hash_warning"], false);
    let rules =
        serde_json::from_value::<Vec<palisade_policy::model::Rule>>(compiled["rules"].clone())
            .unwrap();
    let policy = crate::recommend::draft::validate(&rules).unwrap();
    let evaluator = palisade_policy::evaluate::Evaluator::new(&policy).unwrap();
    for (n, expected) in [(1, true), (2, true), (3, false)] {
        let content = d.repo.identity(tenant(), &sha(n)).unwrap().content;
        let mut facts = crate::apps::FileFacts::from_content(&content);
        facts.sha256 = Some(sha(n));
        assert_eq!(
            crate::recommend::draft::allows(&evaluator, &facts, None),
            expected
        );
    }
    let (status, mismatch, _) = call(&app, preview_trust(&baseline_id, "arm64")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        mismatch["detail"]
            .as_str()
            .unwrap()
            .contains("does not match")
    );
    assert_eq!(
        call(&app, preview_trust(&baseline_id, " ")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&app, preview_trust(&uuid(0x99).to_string(), "x64"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Verify stored baseline carries fixed_volume and user_writable for #75 guardrails.
    let stored = d
        .routes
        .store
        .get(tenant(), baseline_id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.partial);
    assert!(stored.entries.iter().all(|e| e.fixed_volume == Some(true)));
    assert!(
        stored
            .entries
            .iter()
            .all(|e| e.user_writable == Some(false))
    );

    let path = format!(
        "/dev/v1/baselines/{baseline_id}/drift?device={}",
        device(2).0
    );
    let (status, clean, _) = call(&app, get(&path)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(clean["devices"][0]["metrics"]["drift"], 0);
    let full_reads = || {
        inv_store
            .snapshot_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let cold_reads = full_reads();
    let r = inv_store
        .apply_batch(tenant(), device(2), &clone_delta, at(12))
        .await
        .unwrap();
    assert!(r.complete);

    // Drift of device 2 against template baseline reports both Added (extra.exe) and Missing (b.exe)
    // with missing_unknown == false.
    let (s, drift_resp, _) = call(&app, get(&path)).await;
    assert_eq!(s, StatusCode::OK, "{drift_resp}");
    assert_eq!(
        full_reads(),
        cold_reads,
        "warm report read the whole inventory"
    );
    let dev_drift = &drift_resp["devices"][0];
    assert_eq!(dev_drift["missing_unknown"], false, "{dev_drift}");
    let changes: Vec<&str> = dev_drift["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["change"].as_str().unwrap())
        .collect();
    assert!(changes.contains(&"added"), "{dev_drift}");
    assert!(changes.contains(&"missing"), "{dev_drift}");

    // Same inventory sequence, new execution evidence. Rebuild to include it.
    let event = crate::apps::fixture::event(
        "exec.decision",
        2,
        serde_json::json!({
            "tenant_id": tenant(), "file": {"hashes": {"sha256": sha(3)}}
        }),
    );
    crate::enrol::EventStore::store(&*d.routes.events, tenant(), device(2), &event).unwrap();
    let (status, after, _) = call(&app, get(&path)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(full_reads(), cold_reads + 1);
    let drift = &after["devices"][0];
    assert!(
        drift["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["executed"] == true)
    );
    assert!(!drift["exec_mismatch"].as_array().unwrap().is_empty());

    // A late identity on the same hash can change severity and display facts.
    let refreshed = IdentityUpload {
        sha256: sha(3),
        trigger: Trigger::Inventory,
        content: Rec::pe(sha(3), "exe")
            .signed("New signer", "Suite")
            .content(),
        observation: None,
        refresh: false,
    };
    d.repo.put_identity(
        tenant(),
        device(2),
        &refreshed,
        LibVersion::new("0.2.0").unwrap(),
        at(15),
    );
    let (status, after, _) = call(&app, get(&path)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(full_reads(), cold_reads + 2);
    let mut facts = crate::apps::Evidence::default();
    facts.add_event(&event);
    let snapshot = inv_store.snapshot(tenant(), device(2)).unwrap();
    let inventory = full_device_inventory(
        device(2),
        Some("HOST-2".into()),
        Some(uuid(0xbb)),
        &snapshot,
        &facts,
        &|hash| d.repo.identity(tenant(), hash).map(|i| i.content),
    );
    let expected = drift::compare_checked(&stored, &inventory, &drift::Options::default()).unwrap();
    assert_eq!(after["devices"][0], serde_json::json!(expected));
}
