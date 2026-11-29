use serde_json::json;

use super::*;
use crate::apps::fixture::{Rec, at, device, sha, uuid};

fn file(n: u8, path: &str, rec: Rec, written: bool) -> CapturedFile {
    CapturedFile {
        sha256: sha(n),
        path: path.into(),
        identity: rec.content(),
        written,
    }
}

fn capture(kind: CaptureKind, files: Vec<CapturedFile>) -> CaptureFile {
    CaptureFile {
        schema: CAPTURE_SCHEMA.into(),
        kind,
        name: "Line of business app".into(),
        captured_at: at(0),
        root: Some(r"C:\Program Files\Lob".into()),
        files,
    }
}

fn install() -> CaptureFile {
    capture(
        CaptureKind::Install,
        vec![
            file(
                1,
                r"bin\lob.exe",
                Rec::pe(sha(1), "exe")
                    .product("Org", "Lob", "1.0")
                    .name("lob.exe"),
                true,
            ),
            file(2, r"bin\lob.dll", Rec::pe(sha(2), "dll"), true),
            file(3, r"readme.txt", Rec::kind(sha(3), "text"), true),
            // Loaded from the Windows directory during the session: noise.
            file(
                4,
                r"C:\Windows\System32\noise.dll",
                Rec::pe(sha(4), "dll"),
                false,
            ),
            // Written there by the installer: kept.
            file(
                5,
                r"C:\Windows\System32\lobdrv.sys",
                Rec::pe(sha(5), "driver"),
                true,
            ),
            // The same content twice.
            file(2, r"bin\copy\lob.dll", Rec::pe(sha(2), "dll"), true),
        ],
    )
}

#[test]
fn an_install_capture_becomes_a_pinned_application() {
    let c = install();
    c.check().unwrap();
    let mut ev = Evidence::default();
    c.add_to(&mut ev, device(9));
    let app = application(&c, uuid(1), &ev).unwrap();
    let shas: Vec<Sha256Hex> = app.members.iter().map(|m| m.sha256).collect();
    assert_eq!(shas.len(), 3);
    for s in [sha(1), sha(2), sha(5)] {
        assert!(shas.contains(&s), "{s}");
    }
    assert!(app.members.iter().all(|m| m.pinned && m.confidence == 100));
    assert_eq!(app.source, Source::Capture);
    assert_eq!(app.name, "Line of business app");
    assert!(app.custom_name);
    assert_eq!(app.main_exe().map(|m| m.sha256), Some(sha(1)));
    assert_eq!(app.member(&sha(5)).unwrap().role, Role::Driver);
    assert_eq!(app.tags, ["capture:install"]);
    assert_eq!(app.confidence, 100);
    assert_eq!(
        c.duplicates(),
        [(
            sha(2),
            vec![r"bin\lob.dll".into(), r"bin\copy\lob.dll".into()]
        )]
    );
}

#[test]
fn a_process_or_folder_capture_keeps_windows_directory_files() {
    let mut c = install();
    c.kind = CaptureKind::Process;
    assert!(c.executable_files().iter().any(|f| f.sha256 == sha(4)));
    let mut ev = Evidence::default();
    c.add_to(&mut ev, device(9));
    assert_eq!(
        application(&c, uuid(1), &ev).unwrap().tags,
        ["capture:process"]
    );
    c.kind = CaptureKind::Folder;
    assert_eq!(
        application(&c, uuid(1), &ev).unwrap().tags,
        ["capture:folder"]
    );
}

#[test]
fn bad_captures_are_refused() {
    let ok = serde_json::to_vec(&install()).unwrap();
    assert_eq!(CaptureFile::parse(&ok).unwrap(), install());
    assert!(matches!(
        CaptureFile::parse(b"{"),
        Err(CaptureError::Malformed(_))
    ));
    let mut v: serde_json::Value = serde_json::from_slice(&ok).unwrap();
    v["unknown"] = json!(1);
    assert!(matches!(
        CaptureFile::parse(&serde_json::to_vec(&v).unwrap()),
        Err(CaptureError::Malformed(_))
    ));

    let mut c = install();
    c.schema = "other".into();
    assert!(matches!(c.check(), Err(CaptureError::Schema(_))));
    let mut c = install();
    c.files.clear();
    assert_eq!(c.check(), Err(CaptureError::FileCount(0)));
    let mut c = install();
    c.name = "\t".into();
    assert!(matches!(c.check(), Err(CaptureError::Name(_))));
    let mut c = install();
    c.files[0].sha256 = sha(99);
    assert_eq!(c.check(), Err(CaptureError::HashMismatch(sha(99))));

    // Nothing executable: no application.
    let c = capture(
        CaptureKind::Folder,
        vec![file(3, "readme.txt", Rec::kind(sha(3), "text"), false)],
    );
    let ev = Evidence::default();
    assert_eq!(
        application(&c, uuid(1), &ev),
        Err(CaptureError::FileCount(0))
    );
    for (e, want) in [
        (CaptureError::Malformed("x".into()), "not a capture"),
        (CaptureError::Schema("x".into()), CAPTURE_SCHEMA),
        (CaptureError::FileCount(0), "1 to"),
        (CaptureError::HashMismatch(sha(1)), "another hash"),
    ] {
        assert!(e.to_string().contains(want));
    }
}

#[test]
fn a_rescan_lists_changed_unchanged_missing_and_new() {
    let before = install();
    let mut now = install();
    // lob.exe patched, lob.dll copy removed, a new plugin added.
    now.files[0] = file(11, r"BIN\LOB.EXE", Rec::pe(sha(11), "exe"), true);
    now.files.remove(5);
    now.files
        .push(file(12, r"bin\plugin.dll", Rec::pe(sha(12), "dll"), true));
    let lines = rescan(&before, &now);
    let by = |s: RescanStatus| -> Vec<&str> {
        lines
            .iter()
            .filter(|l| l.status == s)
            .map(|l| l.path.as_str())
            .collect()
    };
    assert_eq!(by(RescanStatus::Changed), [r"bin\lob.exe"]);
    assert_eq!(
        by(RescanStatus::Unchanged),
        [r"bin\lob.dll", r"c:\windows\system32\lobdrv.sys"]
    );
    assert_eq!(by(RescanStatus::Missing), [r"bin\copy\lob.dll"]);
    assert_eq!(by(RescanStatus::New), [r"bin\plugin.dll"]);
    let changed = lines
        .iter()
        .find(|l| l.status == RescanStatus::Changed)
        .unwrap();
    assert_eq!(
        (changed.before, changed.after),
        (Some(sha(1)), Some(sha(11)))
    );

    let csv = rescan_csv(&lines);
    let mut rows = csv.split("\r\n");
    assert_eq!(rows.next(), Some("status,path,before_sha256,after_sha256"));
    assert_eq!(
        rows.next().unwrap(),
        format!(r"unchanged,bin\lob.dll,{},{}", sha(2), sha(2))
    );
    assert!(csv.contains(&format!("missing,bin\\copy\\lob.dll,{},\r\n", sha(2))));
}

#[test]
fn csv_fields_are_quoted_and_formula_safe() {
    assert_eq!(csv_field("plain"), "plain");
    assert_eq!(csv_field("a,b"), "\"a,b\"");
    assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(csv_field("=cmd()"), "'=cmd()");
    assert_eq!(csv_field("-1,2"), "\"'-1,2\"");
    assert_eq!(csv_field("line\nbreak"), "\"line\nbreak\"");
}
