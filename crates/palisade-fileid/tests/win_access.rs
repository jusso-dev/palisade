//! Owners, writability and the OS access-check cross-check (#54), on real
//! NTFS folders with deliberately weak ACLs. Runs only on Windows with
//! `os-trust`, so on the Windows CI runners.
//!
//! The fixture tree is the one #54's acceptance criteria describe: a
//! locked-down "Program Files"-style folder with a user-writable folder
//! inside it, a folder whose inherited allow is blocked by an explicit
//! deny, and a file whose DACL grants `WRITE_DAC` to `BUILTIN\Users`. Each
//! folder's result is compared with the OS's own access check.

#![cfg(all(windows, feature = "os-trust"))]
#![allow(clippy::unwrap_used)]

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use palisade_fileid::fsctx::FsType;
use palisade_fileid::fsctx::acl::{EvaluationOptions, ObjectKind, OwnerTrustClass, WriteRights};
use palisade_fileid::fsctx::sid::well_known as wk;
use palisade_fileid::fsctx::writable::{
    AssessOptions, EnumerateOptions, WritabilityCache, enumerate_user_writable_dirs,
};
use palisade_fileid::win::access::{
    OsDirectories, assess_file, cross_check_writability, open_for_security, read_owner,
};
use palisade_fileid::win::security::{NameCache, read_descriptor, set_security_sddl};

/// A directory this test created, removed when dropped. Its DACLs are reset
/// first, so a locked-down fixture can still be deleted.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::process::Command::new("icacls")
            .arg(&self.0)
            .args(["/reset", "/T", "/C", "/Q"])
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fresh scratch folder, named by its long final path: `%TEMP%` on the
/// runners holds an 8.3 short name (`RUNNER~1`), while the assessment
/// reports final paths, so the fixture must use the same form.
fn scratch(name: &str) -> Scratch {
    let dir =
        std::env::temp_dir().join(format!("palisade-win-access-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let long = palisade_fileid::win::fsctx::final_path(&dir)
        .unwrap()
        .to_win32_string();
    Scratch(PathBuf::from(long))
}

/// Paths compared as the OS compares names.
fn same_path(a: &str, b: &Path) -> bool {
    a.eq_ignore_ascii_case(b.to_str().unwrap())
}

/// Opens `path` (file or folder) with `WRITE_OWNER` and `WRITE_DAC` to set
/// its owner and DACL.
fn open_for_dacl(path: &Path) -> File {
    OpenOptions::new()
        .access_mode(0x0008_0000 | 0x0004_0000 | 0x0002_0000) // WRITE_OWNER | WRITE_DAC | READ_CONTROL
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS
        .open(path)
        .unwrap()
}

/// SYSTEM and Administrators full control, inherited by children.
const ADMIN_ONLY: &str = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// Users read and execute, inherited.
const USERS_RX: &str = "(A;OICI;0x1200A9;;;BU)";
/// Users modify, inherited.
const USERS_MODIFY: &str = "(A;OICI;0x1301BF;;;BU)";

/// Builds the fixture tree under `root` and returns its paths:
/// `(pf, app, logs, denied, dac_file)`.
fn fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let pf = root.join("PF");
    let app = pf.join("App");
    let logs = app.join("logs");
    let denied = app.join("denied");
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    let dac_file = app.join("tool.exe");
    std::fs::write(&dac_file, b"MZ").unwrap();
    // Every fixture object is owned by BUILTIN\Administrators: an owner the
    // model counts as an administrator, so only the DACLs decide. The
    // scratch root itself is locked down too, so the walk up from the
    // fixture meets only folders the test controls until the temp folder.
    set_security_sddl(
        &open_for_dacl(root),
        &format!("O:BAD:P{ADMIN_ONLY}{USERS_RX}"),
    )
    .unwrap();
    set_security_sddl(
        &open_for_dacl(&pf),
        &format!("O:BAD:P{ADMIN_ONLY}{USERS_RX}"),
    )
    .unwrap();
    set_security_sddl(
        &open_for_dacl(&app),
        &format!("O:BAD:P{ADMIN_ONLY}{USERS_RX}"),
    )
    .unwrap();
    // A user-writable folder under the locked one.
    set_security_sddl(
        &open_for_dacl(&logs),
        &format!("O:BAD:P{ADMIN_ONLY}{USERS_MODIFY}"),
    )
    .unwrap();
    // Users may change the file's permissions, and nothing else.
    set_security_sddl(
        &open_for_dacl(&dac_file),
        &format!("O:BAD:P{ADMIN_ONLY}(A;;0x1200A9;;;BU)(A;;WD;;;BU)"),
    )
    .unwrap();
    // A child of `denied`, made (and given its owner) before the deny goes
    // on, since the deny stops anyone adding to `denied`. Setting the
    // parent's DACL then propagates the deny to it as an *inherited* ACE
    // (#54: "an inherited deny").
    let child = denied.join("child");
    std::fs::create_dir(&child).unwrap();
    // Owned by Administrators like the rest, without touching its
    // inherited DACL.
    assert!(
        std::process::Command::new("icacls")
            .arg(&child)
            .args(["/setowner", "*S-1-5-32-544", "/Q"])
            .status()
            .unwrap()
            .success()
    );
    // A deny for Everyone before an allow of Users modify: not writable.
    set_security_sddl(
        &open_for_dacl(&denied),
        &format!("O:BAD:P(D;OICI;0x000D0156;;;WD){ADMIN_ONLY}{USERS_MODIFY}"),
    )
    .unwrap();
    (pf, app, logs, denied, dac_file)
}

fn descriptor(path: &Path) -> Vec<u8> {
    read_descriptor(&open_for_security(path).unwrap()).unwrap()
}

fn kind(path: &Path) -> ObjectKind {
    if path.is_dir() {
        ObjectKind::Directory
    } else {
        ObjectKind::File
    }
}

#[test]
fn fixture_matches_the_os_access_check() {
    let dir = scratch("fixture");
    let (pf, app, logs, denied, dac_file) = fixture(&dir.0);
    let opts = EvaluationOptions::default();
    for (path, writable) in [
        (&pf, false),
        (&app, false),
        (&logs, true),
        (&denied, false),
        (&denied.join("child"), false),
        (&dac_file, true),
    ] {
        let check = cross_check_writability(&descriptor(path), kind(path), &opts).unwrap();
        assert!(
            check.missed().is_empty(),
            "{}: the evaluator missed {:?} that the OS grants",
            path.display(),
            check.missed()
        );
        assert!(check.agrees(), "{}: {check:?}", path.display());
        assert_eq!(
            !check.os.is_empty(),
            writable,
            "{}: {check:?}",
            path.display()
        );
    }
    // WRITE_DAC alone on the file.
    let check = cross_check_writability(&descriptor(&dac_file), ObjectKind::File, &opts).unwrap();
    assert_eq!(check.os, WriteRights::WRITE_DAC);
}

#[test]
fn path_assessment_of_the_fixture() {
    let dir = scratch("assess");
    let (_pf, app, logs, denied, dac_file) = fixture(&dir.0);
    let opts = EvaluationOptions::default();
    let mut cache = WritabilityCache::default();

    // A file inside the user-writable folder: its parent is the first
    // user-writable ancestor.
    let inside = logs.join("app.log");
    std::fs::write(&inside, b"x").unwrap();
    let w = assess_file(&inside, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(w.file_user_writable, "inherits Users modify");
    // The OS access check ran on every descriptor and was merged in; the
    // evaluator missed nothing it grants (#332).
    for o in std::iter::once(&w.target).chain(&w.ancestors) {
        match o.os_check {
            palisade_fileid::fsctx::acl::OsCheck::Ran { missed, .. } => {
                assert!(missed.is_empty(), "{o:?}");
            }
            // An ancestor that could not be read has no descriptor to check.
            _ => assert!(o.unreadable, "{o:?}"),
        }
    }
    assert!(cache.has_os_check());
    assert!(
        w.first_user_writable_ancestor
            .as_deref()
            .is_some_and(|a| same_path(a, &logs)),
        "{:?}",
        w.first_user_writable_ancestor
    );
    assert!(w.path_user_writable());
    assert!(
        w.principals_with_write
            .contains(&palisade_fileid::fsctx::acl::Principal::Sid(wk::USERS))
    );

    // The WRITE_DAC grant is a change-permissions finding and an
    // owner-trust blocker.
    let w = assess_file(&dac_file, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(w.file_user_writable);
    assert!(w.change_perms_by_non_admin);
    assert!(w.owner_trust_blockers.contains(WriteRights::WRITE_DAC));
    // Its folders up to the scratch root are locked; above that, the temp
    // folder is user-writable on any stock image.
    let first = w.first_user_writable_ancestor.clone().unwrap();
    let lower = first.to_ascii_lowercase();
    assert!(
        !lower.starts_with(&app.to_str().unwrap().to_ascii_lowercase())
            && !lower.starts_with(&dir.0.to_str().unwrap().to_ascii_lowercase()),
        "{first}"
    );

    // The denied folder is not writable itself, nor is its child, whose
    // deny is inherited (checked to be marked inherited on disk).
    let w = assess_file(&denied, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(!w.file_user_writable, "{:?}", w.target);
    let child = denied.join("child");
    let sd = palisade_fileid::fsctx::SecurityDescriptor::from_self_relative(&descriptor(&child))
        .unwrap();
    assert!(
        sd.dacl
            .unwrap()
            .iter()
            .any(|a| a.is_inherited()
                && matches!(a.kind, palisade_fileid::fsctx::acl::AceKind::Deny)),
        "the child's deny must be inherited"
    );
    let w = assess_file(&child, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(!w.file_user_writable, "{:?}", w.target);

    // Stopping early reads fewer ancestors and gives the same verdict.
    let early = assess_file(
        &inside,
        &opts,
        AssessOptions {
            stop_at_first_writable: true,
        },
        &mut cache,
    )
    .unwrap();
    assert_eq!(early.ancestors.len(), 1);
    assert!(early.path_user_writable());
    // Folders that share a descriptor were evaluated once.
    let (hits, _) = cache.stats();
    assert!(hits > 0);
}

#[test]
fn writable_dirs_under_the_fixture() {
    let dir = scratch("enum");
    let (pf, _app, logs, _denied, _file) = fixture(&dir.0);
    let opts = EvaluationOptions::default();
    let mut cache = WritabilityCache::default();
    let r = enumerate_user_writable_dirs(
        &[pf.to_str().unwrap().to_owned()],
        &mut OsDirectories,
        &opts,
        &EnumerateOptions::default(),
        &mut cache,
    )
    .unwrap();
    let paths: Vec<_> = r.dirs.iter().map(|d| d.path.as_str()).collect();
    assert_eq!(paths, [logs.to_str().unwrap()]);
    assert!(!r.truncated);
    assert_eq!(r.visited, 5, "PF, App, denied, logs, denied\\child");
    assert!(r.incomplete.is_empty(), "{:?}", r.incomplete);

    // A junction to the writable folder is never followed.
    let junction = pf.join("link");
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&logs)
        .status()
        .unwrap();
    assert!(status.success());
    let r = enumerate_user_writable_dirs(
        &[pf.to_str().unwrap().to_owned()],
        &mut OsDirectories,
        &opts,
        &EnumerateOptions::default(),
        &mut cache,
    )
    .unwrap();
    assert_eq!(r.dirs.len(), 1, "{r:?}");

    // A junction passed directly as a scan root must fail closed as unreadable
    // rather than trusting the junction's own admin-only ACL.
    let r_root = enumerate_user_writable_dirs(
        &[junction.to_str().unwrap().to_owned()],
        &mut OsDirectories,
        &opts,
        &EnumerateOptions::default(),
        &mut cache,
    )
    .unwrap();
    assert_eq!(r_root.dirs.len(), 1, "{r_root:?}");
    assert!(r_root.dirs[0].unreadable, "{r_root:?}");
    let _ = std::fs::remove_dir(&junction);
}

/// #54 acceptance: the folders the E8 guidance lists as default exceptions
/// are reported user-writable on a stock image when they are, and system
/// folders are not. The OS access check is the reference for each.
#[test]
fn stock_system_folders() {
    let windir = PathBuf::from(std::env::var_os("WINDIR").unwrap());
    let opts = EvaluationOptions::default();
    let candidates = [
        windir.join("Temp"),
        windir.join("Tasks"),
        windir.join(r"System32\spool\drivers\color"),
        windir.join(r"System32\Tasks"),
        windir.join("tracing"),
        windir.join(r"System32"),
        windir.join(r"System32\drivers"),
    ];
    let mut checked = 0;
    let mut writable = Vec::new();
    for path in candidates.iter().filter(|p| p.exists()) {
        // The CI runners run tests elevated, so every folder can be read.
        let bytes = read_descriptor(&open_for_security(path).unwrap()).unwrap();
        let check = cross_check_writability(&bytes, ObjectKind::Directory, &opts).unwrap();
        checked += 1;
        if !check.os.is_empty() {
            writable.push(path.clone());
            assert!(!check.portable.is_empty(), "{}: {check:?}", path.display());
        }
        assert!(
            check.missed().is_empty(),
            "{}: missed {:?} ({check:?})",
            path.display(),
            check.missed()
        );
    }
    assert!(checked >= 4, "only {checked} stock folders exist");
    // `%WINDIR%\Temp` lets standard users create files on a stock image,
    // and `System32\spool\drivers\color` does too: E8 lists both.
    assert!(
        writable
            .iter()
            .any(|p| p.ends_with("Temp") || p.ends_with("color")),
        "no E8 default exception was user-writable: {writable:?}"
    );
    // System32 itself is never user-writable on a stock image.
    let s32 = read_descriptor(&open_for_security(&windir.join("System32")).unwrap()).unwrap();
    let check = cross_check_writability(&s32, ObjectKind::Directory, &opts).unwrap();
    assert!(check.os.is_empty(), "{check:?}");
    assert!(check.portable.is_empty(), "{check:?}");
}

#[test]
fn owners() {
    let dir = scratch("owner");
    let path = dir.0.join("mine.txt");
    std::fs::write(&path, b"x").unwrap();
    let mut names = NameCache::default();
    let f = open_for_security(&path).unwrap();
    // On NTFS, a local disk: the creator (the test's user) owns it.
    let o = read_owner(&f, Some(&FsType::Ntfs), true, &mut names).unwrap();
    assert!(o.owner_supported);
    assert!(o.owner_sid.is_some());
    assert!(o.owner_name.is_some(), "{o:?}");
    // A system file is owned by an administrator-equivalent principal.
    let windir = PathBuf::from(std::env::var_os("WINDIR").unwrap());
    let cmd = open_for_security(&windir.join(r"System32\cmd.exe")).unwrap();
    let o = read_owner(&cmd, Some(&FsType::Ntfs), true, &mut names).unwrap();
    assert_eq!(
        o.owner_trust_class,
        OwnerTrustClass::AdminEquivalent,
        "{o:?}"
    );
    // Non-NTFS or non-local: owners are not reported.
    let o = read_owner(&f, Some(&FsType::Fat), true, &mut names).unwrap();
    assert!(!o.owner_supported && o.owner_sid.is_none());
    let o = read_owner(&f, Some(&FsType::Ntfs), false, &mut names).unwrap();
    assert!(!o.owner_supported);
}

/// A junction inside a locked folder that leads to a user-writable folder
/// must not hide it: the real folders the file lives in are assessed.
#[test]
fn links_cannot_hide_a_writable_folder() {
    let dir = scratch("links");
    let (pf, app, logs, _denied, _file) = fixture(&dir.0);
    let opts = EvaluationOptions::default();
    let mut cache = WritabilityCache::default();
    let payload = logs.join("payload.exe");
    std::fs::write(&payload, b"MZ").unwrap();
    // Lock the payload itself, so only its folder is writable.
    set_security_sddl(
        &open_for_dacl(&payload),
        &format!("O:BAD:P{ADMIN_ONLY}{USERS_RX}"),
    )
    .unwrap();

    // A junction under the locked `PF` that points at the writable `logs`.
    let junction = pf.join("Tools");
    assert!(
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&logs)
            .status()
            .unwrap()
            .success()
    );
    let through = junction.join("payload.exe");
    let w = assess_file(&through, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(!w.file_user_writable);
    assert!(
        w.path_user_writable(),
        "the junction hid {}: {w:?}",
        logs.display()
    );
    assert_eq!(
        w.first_user_writable_ancestor
            .as_deref()
            .map(str::to_ascii_lowercase),
        Some(logs.to_str().unwrap().to_ascii_lowercase())
    );
    let _ = std::fs::remove_dir(&junction);

    // A device path is rejected.
    assert!(
        assess_file(
            Path::new(r"\\.\pipe\x"),
            &opts,
            AssessOptions::default(),
            &mut cache
        )
        .is_err()
    );
    let _ = app;
}

/// The final component of a path being a link counts as writable: the link
/// object could be retargeted, whatever its target's DACL.
#[test]
fn a_final_link_is_never_trusted() {
    let dir = scratch("finallink");
    let (pf, app, _logs, _denied, _file) = fixture(&dir.0);
    let opts = EvaluationOptions::default();
    let mut cache = WritabilityCache::default();
    // A junction inside the locked `PF` to the locked `App`.
    let junction = pf.join("Alias");
    assert!(
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&app)
            .status()
            .unwrap()
            .success()
    );
    // `App` itself is locked, but reached through a link it is not trusted.
    let direct = assess_file(&app, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(!direct.file_user_writable, "{:?}", direct.target);
    let via = assess_file(&junction, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(
        via.file_user_writable,
        "a final junction must fail closed: {:?}",
        via.target
    );
    assert!(via.target.unreadable);
    let _ = std::fs::remove_dir(&junction);
}

#[test]
fn device_paths_are_rejected() {
    let opts = EvaluationOptions::default();
    let mut cache = WritabilityCache::default();
    for p in [
        r"\\.\pipe\x",
        r"\\?\GLOBALROOT\Device\NamedPipe\x",
        r"\\?\GLOBALROOT\Device\Mailslot\x",
        r"\\.\NUL",
    ] {
        assert!(
            assess_file(Path::new(p), &opts, AssessOptions::default(), &mut cache).is_err(),
            "{p}"
        );
    }
}

/// The race left open in #344 (#60): a file is held open, its path is
/// swapped for another file with a different ACL, and the assessment runs
/// meanwhile. Assessing through the handle judges the opened file, whatever
/// the path names now.
#[test]
fn assessing_an_open_file_ignores_a_swapped_path() {
    use palisade_fileid::win::access::assess_open_file;
    let dir = scratch("swap");
    let locked = dir.0.join("locked.exe");
    let writable = dir.0.join("writable.exe");
    std::fs::write(&locked, b"MZ").unwrap();
    std::fs::write(&writable, b"MZ").unwrap();
    set_security_sddl(
        &open_for_dacl(&locked),
        &format!("O:BAD:P{ADMIN_ONLY}(A;;0x1200A9;;;BU)"),
    )
    .unwrap();
    set_security_sddl(
        &open_for_dacl(&writable),
        &format!("O:BAD:P{ADMIN_ONLY}(A;;0x1301BF;;;BU)"),
    )
    .unwrap();
    let opts = EvaluationOptions::default();
    let mut cache = WritabilityCache::default();

    // GENERIC_READ (with READ_CONTROL), sharing delete so it can be moved.
    let open = OpenOptions::new()
        .read(true)
        .share_mode(0x7)
        .open(&locked)
        .unwrap();
    let before = assess_open_file(&open, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(!before.file_user_writable, "{:?}", before.target);

    // Move the opened file away and put the writable one at its name.
    let moved = dir.0.join("moved.exe");
    std::fs::rename(&locked, &moved).unwrap();
    std::fs::rename(&writable, &locked).unwrap();
    let by_path = assess_file(&locked, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(
        by_path.file_user_writable,
        "the path now names the other file"
    );
    let by_handle = assess_open_file(&open, &opts, AssessOptions::default(), &mut cache).unwrap();
    assert!(
        !by_handle.file_user_writable,
        "the handle still judges the opened file: {:?}",
        by_handle.target
    );
    drop(open);
}

/// A handle to a link itself, not its target, fails closed.
#[test]
fn assessing_an_open_link_itself_fails_closed() {
    use palisade_fileid::win::access::assess_open_file;
    let dir = scratch("openlink");
    let target = dir.0.join("target");
    std::fs::create_dir(&target).unwrap();
    let link = dir.0.join("junction");
    assert!(
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .unwrap()
            .success()
    );
    let stub = open_for_security(&link).unwrap();
    let w = assess_open_file(
        &stub,
        &EvaluationOptions::default(),
        AssessOptions::default(),
        &mut WritabilityCache::default(),
    )
    .unwrap();
    assert!(w.file_user_writable, "{:?}", w.target);
}
