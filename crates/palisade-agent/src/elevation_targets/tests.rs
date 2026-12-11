//! Tests for elevation target resolution and installer staging (#152).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use palisade_core::VerificationError;
use palisade_core::platform::{
    CertificateSummary, Hive, RegistryValue, SignatureResult, SignatureSource, UtcTime,
};
use palisade_core::test_util::{MockFile, MockFileSystem, MockRegistry, MockSignatures};
use palisade_fileid::fsctx::acl::{Ace, SecurityDescriptor, mask};
use palisade_fileid::fsctx::sid::well_known;
use palisade_policy::elevation_targets::{
    ComDecision, ComElevationRule, ComServerKind, InstallerOp, TargetAction, UninstallDecision,
    UninstallSource, UninstallerRule,
};
use sha2::{Digest as _, Sha256};

use super::resolver::{ancestor_dirs, expand_server_path};
use super::staging::{MAX_STAGED_BYTES, hash_file, hex, staging_dir_is_secure};
use super::*;
use crate::profile::os_ids::{UNINSTALL_32, UNINSTALL_64, USER_UNINSTALL_SUFFIX};

const USER: &str = "S-1-5-21-1-2-3-1001";
const PRODUCT: &str = "{11111111-2222-3333-4444-555555555555}";
const CLSID: &str = "{3AD05575-8857-4850-9277-11B85BDB8E09}";
const APPID: &str = "{9E5E8E25-1B4E-4B9C-9F6A-0D7E8C1A2B3C}";

fn admin_only() -> Vec<u8> {
    SecurityDescriptor::new(
        Some(well_known::ADMINISTRATORS),
        Some(vec![
            Ace::allow(well_known::LOCAL_SYSTEM, mask::FILE_ALL_ACCESS),
            Ace::allow(well_known::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
            Ace::allow(well_known::USERS, 0x0012_00a9),
        ]),
    )
    .to_self_relative()
    .unwrap()
}

fn users_writable() -> Vec<u8> {
    SecurityDescriptor::new(
        Some(well_known::ADMINISTRATORS),
        Some(vec![Ace::allow(well_known::USERS, mask::FILE_ALL_ACCESS)]),
    )
    .to_self_relative()
    .unwrap()
}

fn signed(subject: &str, status: VerificationError) -> SignatureResult {
    SignatureResult {
        source: SignatureSource::Embedded,
        status,
        chain: vec![CertificateSummary {
            subject: subject.into(),
            issuer: "Example CA".into(),
            sha256: [0; 32],
        }],
        signing_time: None,
    }
}

fn sha(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

// ---------------------------------------------------------------------------
// Staging
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemSink {
    dirs: Vec<PathBuf>,
    files: BTreeMap<PathBuf, Vec<u8>>,
    descriptor: Option<Vec<u8>>,
    fail_create_dir: bool,
    fail_descriptor: bool,
    fail_create: bool,
    fail_append: bool,
    fail_read: bool,
    corrupt: bool,
    removed: Vec<PathBuf>,
}

fn err() -> io::Error {
    io::Error::other("injected")
}

impl StagingSink for MemSink {
    fn create_admin_only_dir(&mut self, dir: &Path) -> io::Result<()> {
        if self.fail_create_dir {
            return Err(err());
        }
        self.dirs.push(dir.to_owned());
        Ok(())
    }
    fn dir_descriptor(&mut self, _dir: &Path) -> io::Result<Option<Vec<u8>>> {
        if self.fail_descriptor {
            return Err(err());
        }
        Ok(self.descriptor.clone())
    }
    fn create_file(&mut self, file: &Path) -> io::Result<()> {
        if self.fail_create {
            return Err(err());
        }
        self.files.insert(file.to_owned(), Vec::new());
        Ok(())
    }
    fn append(&mut self, file: &Path, data: &[u8]) -> io::Result<()> {
        if self.fail_append {
            return Err(err());
        }
        self.files.entry(file.to_owned()).or_default().extend(data);
        Ok(())
    }
    fn read_back(&mut self, file: &Path) -> io::Result<Vec<u8>> {
        if self.fail_read {
            return Err(err());
        }
        let mut data = self.files.get(file).cloned().unwrap_or_default();
        if self.corrupt {
            data.push(0);
        }
        Ok(data)
    }
    fn remove(&mut self, file: &Path) -> io::Result<()> {
        self.files.remove(file);
        self.removed.push(file.to_owned());
        Ok(())
    }
}

const PKG: &str = r"C:\Users\bob\Downloads\viewer.msi";
const PKG_DATA: &[u8] = b"installer package bytes";

fn pkg_fs() -> MockFileSystem {
    let mut fs = MockFileSystem::new();
    fs.insert(PKG, MockFile::new(PKG_DATA));
    fs
}

fn stager(sink: MemSink) -> InstallerStager<MemSink> {
    InstallerStager::new(PathBuf::from("staging"), sink).require_descriptor(true)
}

#[test]
fn stages_a_hash_verified_copy_in_an_admin_only_cache() {
    let fs = pkg_fs();
    let hash = sha(PKG_DATA);
    let mut s = stager(MemSink {
        descriptor: Some(admin_only()),
        ..MemSink::default()
    });
    let staged = s.stage(&fs, PKG, &hash.to_uppercase()).unwrap();
    assert_eq!(staged.sha256, hash);
    assert_eq!(staged.size, PKG_DATA.len() as u64);
    assert_eq!(
        staged.path,
        PathBuf::from("staging").join(&hash).join("viewer.msi")
    );
    assert_eq!(s.sink().files[&staged.path], PKG_DATA);
    assert_eq!(s.sink().dirs, vec![PathBuf::from("staging").join(&hash)]);
}

#[test]
fn staging_refusals() {
    let fs = pkg_fs();
    let hash = sha(PKG_DATA);
    let secure = || MemSink {
        descriptor: Some(admin_only()),
        ..MemSink::default()
    };
    let e = stager(secure())
        .stage(&fs, PKG, &"0".repeat(64))
        .unwrap_err();
    assert!(matches!(e, StagingError::SourceChanged { .. }));
    assert!(e.to_string().contains("changed"));
    let e = stager(secure())
        .stage(&fs, r"C:\missing.msi", &hash)
        .unwrap_err();
    assert!(matches!(e, StagingError::Source(_)));
    assert!(matches!(
        stager(secure()).stage(&fs, r"C:\dir\", &hash),
        Err(StagingError::BadName)
    ));
    assert!(matches!(
        stager(secure()).stage(&fs, r"C:\dir\..", &hash),
        Err(StagingError::BadName)
    ));

    let writable = MemSink {
        descriptor: Some(users_writable()),
        ..MemSink::default()
    };
    assert!(matches!(
        stager(writable).stage(&fs, PKG, &hash),
        Err(StagingError::InsecureStagingDir)
    ));
    assert!(matches!(
        stager(MemSink::default()).stage(&fs, PKG, &hash),
        Err(StagingError::InsecureStagingDir)
    ));
    // Without a required descriptor (portable hosts), a missing one passes.
    assert!(
        InstallerStager::new("s", MemSink::default())
            .require_descriptor(false)
            .stage(&fs, PKG, &hash)
            .is_ok()
    );

    for sink in [
        MemSink {
            fail_create_dir: true,
            ..secure()
        },
        MemSink {
            fail_descriptor: true,
            ..secure()
        },
        MemSink {
            fail_create: true,
            ..secure()
        },
        MemSink {
            fail_append: true,
            ..secure()
        },
        MemSink {
            fail_read: true,
            ..secure()
        },
    ] {
        let e = stager(sink).stage(&fs, PKG, &hash).unwrap_err();
        assert!(matches!(e, StagingError::Sink(_)), "{e}");
    }
    let mut s = stager(MemSink {
        corrupt: true,
        ..secure()
    });
    assert!(matches!(
        s.stage(&fs, PKG, &hash),
        Err(StagingError::CopyMismatch)
    ));
    assert_eq!(s.sink().removed.len(), 1);
}

#[test]
fn staging_error_messages() {
    for e in [
        StagingError::Source(palisade_core::platform::PlatformError::not_found("x")),
        StagingError::TooLarge(9),
        StagingError::Sink(err()),
        StagingError::InsecureStagingDir,
        StagingError::CopyMismatch,
        StagingError::BadName,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn hashing_bounds_and_descriptor_checks() {
    let fs = pkg_fs();
    let (h, n) = hash_file(&fs, PKG, MAX_STAGED_BYTES).unwrap();
    assert_eq!(h, sha(PKG_DATA));
    assert_eq!(n, PKG_DATA.len() as u64);
    assert!(matches!(
        hash_file(&fs, PKG, 4),
        Err(StagingError::TooLarge(_))
    ));
    let mut empty = MockFileSystem::new();
    empty.insert(r"C:\e.msi", MockFile::new(Vec::<u8>::new()));
    assert_eq!(hash_file(&empty, r"C:\e.msi", 10).unwrap().1, 0);
    let mut dir = MockFileSystem::new();
    dir.insert(r"C:\d", MockFile::directory());
    assert!(matches!(
        hash_file(&dir, r"C:\d", 10),
        Err(StagingError::Source(_))
    ));
    assert!(staging_dir_is_secure(Some(&admin_only()), true));
    assert!(!staging_dir_is_secure(Some(&users_writable()), true));
    assert!(!staging_dir_is_secure(Some(b"junk"), true));
    assert!(!staging_dir_is_secure(None, true));
    assert!(staging_dir_is_secure(None, false));
    assert_eq!(hex(&[0, 0xab]), "00ab");
    assert!(STAGING_DIR_SDDL.contains("D:P"));
}

#[test]
fn disk_sink_round_trip() {
    let root = std::env::temp_dir().join(format!("palisade-152-{}", std::process::id()));
    let mut sink = DiskStagingSink;
    sink.create_admin_only_dir(&root).unwrap();
    let file = root.join("a.msi");
    sink.create_file(&file).unwrap();
    sink.append(&file, b"ab").unwrap();
    sink.append(&file, b"c").unwrap();
    assert_eq!(sink.read_back(&file).unwrap(), b"abc");
    let _ = sink.dir_descriptor(&root).unwrap();
    sink.remove(&file).unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn temp_protection_lasts_the_tree_plus_grace() {
    let mut l = ProtectionLedger::new();
    assert!(l.is_empty());
    let t0 = UtcTime(1_800_000_000_000_000);
    l.begin(7);
    l.begin(7);
    l.record(7, r"C:\Users\bob\AppData\Local\Temp\MSI1.tmp\custom.dll");
    l.record(7, r"c:/users/bob/appdata/local/temp/msi1.tmp/custom.dll");
    l.record(99, r"C:\ignored");
    assert_eq!(l.len(), 1);
    let p = r"C:\USERS\bob\AppData\Local\Temp\MSI1.tmp\custom.dll";
    assert!(l.is_protected(p, t0));
    assert!(!l.is_protected(r"C:\ignored", t0));
    l.tree_exited(7, t0, 600);
    l.tree_exited(99, t0, 600);
    assert!(l.is_protected(p, t0.saturating_add_micros(599_000_000)));
    assert!(!l.is_protected(p, t0.saturating_add_micros(600_000_000)));
    assert_eq!(l.expire(t0), 0);
    assert_eq!(l.expire(t0.saturating_add_micros(600_000_000)), 1);
    assert!(l.is_empty());
    // A tree that never reports its exit stays protected (until reboot).
    l.begin(8);
    l.record(8, p);
    assert!(l.is_protected(p, UtcTime(i64::MAX)));
    l.tree_exited(8, t0, u64::MAX);
    assert!(l.is_protected(p, t0.saturating_add_micros(1_000_000_000)));
}

// ---------------------------------------------------------------------------
// Uninstall entries
// ---------------------------------------------------------------------------

fn sz(s: &str) -> RegistryValue {
    RegistryValue::String(s.into())
}

fn uninstall_registry() -> MockRegistry {
    let mut r = MockRegistry::new();
    let viewer = format!(r"{UNINSTALL_64}\ExampleViewer");
    r.set_value(
        Hive::LocalMachine,
        &viewer,
        "DisplayName",
        sz("Example Viewer"),
    );
    r.set_value(
        Hive::LocalMachine,
        &viewer,
        "Publisher",
        sz("Example Tools Ltd"),
    );
    r.set_value(Hive::LocalMachine, &viewer, "DisplayVersion", sz("4.2.1"));
    r.set_value(
        Hive::LocalMachine,
        &viewer,
        "UninstallString",
        RegistryValue::ExpandString(r#""C:\Program Files\Example Viewer\uninst.exe" /S"#.into()),
    );
    let msi = format!(r"{UNINSTALL_32}\{PRODUCT}");
    r.set_value(Hive::LocalMachine, &msi, "DisplayName", sz("Example Agent"));
    r.set_value(
        Hive::LocalMachine,
        &msi,
        "Publisher",
        sz("Example Tools Ltd"),
    );
    r.set_value(
        Hive::LocalMachine,
        &msi,
        "WindowsInstaller",
        RegistryValue::Dword(1),
    );
    let hidden = format!(r"{UNINSTALL_64}\Hidden");
    r.set_value(Hive::LocalMachine, &hidden, "DisplayName", sz("Hidden"));
    r.set_value(
        Hive::LocalMachine,
        &hidden,
        "SystemComponent",
        RegistryValue::Dword(1),
    );
    let nameless = format!(r"{UNINSTALL_64}\Nameless");
    r.set_value(Hive::LocalMachine, &nameless, "DisplayName", sz("  "));
    let odd = format!(r"{UNINSTALL_64}\Odd");
    r.set_value(Hive::LocalMachine, &odd, "DisplayName", sz("Odd"));
    r.set_value(
        Hive::LocalMachine,
        &odd,
        "Publisher",
        RegistryValue::Dword(3),
    );
    r.set_value(Hive::LocalMachine, &odd, "WindowsInstaller", sz("1"));
    let user = format!(r"{USER}\{USER_UNINSTALL_SUFFIX}\ExampleViewer");
    r.set_value(Hive::Users, &user, "DisplayName", sz("Example Viewer"));
    r.set_value(Hive::Users, &user, "Publisher", sz("Example Tools Ltd"));
    r.set_value(
        Hive::Users,
        &user,
        "UninstallString",
        sz(r"C:\Users\bob\u.exe"),
    );
    let user_only = format!(r"{USER}\{USER_UNINSTALL_SUFFIX}\Mine");
    r.set_value(Hive::Users, &user_only, "DisplayName", sz("Mine"));
    r
}

#[test]
fn reads_machine_and_user_uninstall_entries() {
    let r = uninstall_registry();
    let machine = uninstall_entries(&r, None).unwrap();
    let names: Vec<&str> = machine.iter().map(|e| e.display_name.as_str()).collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(names.contains(&"Example Viewer"));
    assert!(names.contains(&"Example Agent"));
    assert!(!names.contains(&"Hidden"));
    let odd = machine.iter().find(|e| e.display_name == "Odd").unwrap();
    assert_eq!(odd.publisher, None);
    assert!(!odd.windows_installer);
    let agent = machine
        .iter()
        .find(|e| e.display_name == "Example Agent")
        .unwrap();
    assert_eq!(agent.source, UninstallSource::Machine32);
    assert_eq!(agent.product_code().as_deref(), Some(PRODUCT));
    let all = uninstall_entries(&r, Some(USER)).unwrap();
    assert_eq!(all.len(), 5);
    // No user hive loaded.
    assert_eq!(uninstall_entries(&r, Some("S-1-5-21-9")).unwrap().len(), 3);
    assert!(
        uninstall_entries(&MockRegistry::new(), None)
            .unwrap()
            .is_empty()
    );

    // Machine entries win over a same-named user entry.
    let viewer = find_uninstall_entry(&all, "example viewer").unwrap();
    assert_eq!(viewer.source, UninstallSource::Machine64);
    assert_eq!(
        find_uninstall_entry(&all, "ExampleViewer").unwrap().source,
        UninstallSource::Machine64
    );
    assert_eq!(
        find_uninstall_entry(&all, &PRODUCT.to_lowercase())
            .unwrap()
            .display_name,
        "Example Agent"
    );
    assert_eq!(
        find_uninstall_entry(&all, "Mine").unwrap().source,
        UninstallSource::User
    );
    assert!(find_uninstall_entry(&all, "absent").is_none());
}

#[test]
fn uninstall_requests_run_the_registered_command() {
    let r = uninstall_registry();
    let elevate = UninstallerRule {
        publisher: Some("Example Tools*".into()),
        ..UninstallerRule::new("viewer", TargetAction::Elevate, "Example Viewer")
    };
    let outcome = uninstall_request(
        &r,
        Some(USER),
        std::slice::from_ref(&elevate),
        "Example Viewer",
        InstallerOp::Uninstall,
        false,
    )
    .unwrap();
    let UninstallRequestOutcome::Decided(UninstallDecision::Elevate { command, .. }) = outcome
    else {
        panic!("expected elevate, got {outcome:?}");
    };
    assert_eq!(command.image, r"C:\Program Files\Example Viewer\uninst.exe");
    assert_eq!(command.args, vec!["/S"]);

    // An uninstall restriction applies to everyone, admins included.
    let restrict = UninstallerRule::new("keep", TargetAction::Block, "Example *");
    assert_eq!(
        uninstall_request(
            &r,
            None,
            &[elevate, restrict],
            "Example Viewer",
            InstallerOp::Uninstall,
            false
        )
        .unwrap(),
        UninstallRequestOutcome::Decided(UninstallDecision::Blocked {
            rule_id: "keep".into()
        })
    );
    assert_eq!(
        uninstall_request(&r, None, &[], "absent", InstallerOp::Uninstall, false).unwrap(),
        UninstallRequestOutcome::NotFound
    );
}

// ---------------------------------------------------------------------------
// COM
// ---------------------------------------------------------------------------

fn folders() -> OsFolders {
    OsFolders {
        system_root: r"C:\Windows".into(),
        program_files: r"C:\Program Files".into(),
    }
}

const SERVER_DLL: &str = r"C:\Windows\System32\exfileop.dll";
const SERVER_DATA: &[u8] = b"server binary";

fn com_registry(server: &str, local: bool) -> MockRegistry {
    let mut r = MockRegistry::new();
    let key = format!(r"SOFTWARE\Classes\CLSID\{CLSID}");
    r.set_value(Hive::LocalMachine, &key, "", sz("Example File Operation"));
    r.set_value(Hive::LocalMachine, &key, "AppID", sz(&APPID.to_lowercase()));
    r.set_value(
        Hive::LocalMachine,
        &key,
        "LocalizedString",
        sz("@%SystemRoot%\\System32\\x.dll,-1"),
    );
    r.set_value(
        Hive::LocalMachine,
        &format!(r"{key}\Elevation"),
        "Enabled",
        RegistryValue::Dword(1),
    );
    let sub = if local {
        "LocalServer32"
    } else {
        "InprocServer32"
    };
    r.set_value(
        Hive::LocalMachine,
        &format!(r"{key}\{sub}"),
        "",
        RegistryValue::ExpandString(server.into()),
    );
    r
}

fn com_fs(path: &str, descriptor: Vec<u8>) -> MockFileSystem {
    let mut fs = MockFileSystem::new();
    fs.insert(path, MockFile::new(SERVER_DATA).descriptor(descriptor));
    for dir in ancestor_dirs(path) {
        fs.insert(&dir, MockFile::directory().descriptor(admin_only()));
    }
    fs
}

fn com_sigs(path: &str) -> MockSignatures {
    let mut s = MockSignatures::new();
    s.set_embedded(
        path,
        vec![signed("Example OS Publisher", VerificationError::Ok)],
    );
    s
}

#[test]
fn resolves_a_surrogate_com_class() {
    let r = com_registry(r"%SystemRoot%\System32\exfileop.dll", false);
    let fs = com_fs(SERVER_DLL, admin_only());
    let facts = resolve_com_class(&r, &fs, &com_sigs(SERVER_DLL), &folders(), CLSID, None).unwrap();
    assert_eq!(facts.kind, ComServerKind::Surrogate);
    assert_eq!(facts.server_path, SERVER_DLL);
    assert_eq!(facts.appid.as_deref(), Some(APPID));
    assert_eq!(
        facts.display_name.as_deref(),
        Some("Example File Operation")
    );
    assert_eq!(facts.server_sha256, sha(SERVER_DATA));
    assert_eq!(
        facts.server_publisher.as_deref(),
        Some("Example OS Publisher")
    );
    assert!(!facts.server_user_writable);
    assert!(facts.elevation_enabled);
    assert!(!facts.registered_per_user);
}

#[test]
fn shield_button_elevation_elevates_only_the_com_host() {
    let r = com_registry(r"%SystemRoot%\System32\exfileop.dll", false);
    let fs = com_fs(SERVER_DLL, admin_only());
    let rules = [ComElevationRule::for_clsid("fileop", CLSID, "Example OS*")];
    let d = com_elevation_request(
        &r,
        &fs,
        &com_sigs(SERVER_DLL),
        &folders(),
        &rules,
        &format!("Elevation:Administrator!new:{CLSID}"),
        None,
    )
    .unwrap();
    let ComDecision::Elevate { host, .. } = d else {
        panic!("expected elevate, got {d:?}");
    };
    assert_eq!(host.image, r"C:\Windows\System32\dllhost.exe");
    assert_eq!(host.args, vec![format!("/Processid:{APPID}")]);

    // A writable server folder refuses it.
    let fs = com_fs(SERVER_DLL, users_writable());
    assert!(matches!(
        com_elevation_request(
            &r,
            &fs,
            &com_sigs(SERVER_DLL),
            &folders(),
            &rules,
            &format!("Elevation:Administrator!new:{CLSID}"),
            None
        ),
        Ok(ComDecision::Refused { .. })
    ));
    assert!(matches!(
        com_elevation_request(
            &r,
            &fs,
            &com_sigs(SERVER_DLL),
            &folders(),
            &rules,
            "new:{x}",
            None
        ),
        Err(ComRequestError::Moniker(_))
    ));
    let other = "Elevation:Administrator!new:{00000000-0000-0000-0000-000000000001}";
    assert_eq!(
        com_elevation_request(
            &r,
            &fs,
            &com_sigs(SERVER_DLL),
            &folders(),
            &rules,
            other,
            None
        ),
        Err(ComRequestError::Resolve(ComResolveError::NotRegistered))
    );
}

#[test]
fn com_resolution_edge_cases() {
    // A local server with arguments under Program Files.
    let exe = r"C:\Program Files\Example\server.exe";
    let r = com_registry(r"%ProgramFiles%\Example\server.exe -Embedding", true);
    let fs = com_fs(exe, admin_only());
    let facts =
        resolve_com_class(&r, &fs, &MockSignatures::new(), &folders(), CLSID, None).unwrap();
    assert_eq!(facts.kind, ComServerKind::LocalServer);
    assert_eq!(facts.server_path, exe);
    assert_eq!(facts.server_publisher, None);

    // A user-hive registration is reported as per-user.
    let mut user = MockRegistry::new();
    let key = format!(r"{USER}_Classes\CLSID\{CLSID}");
    user.set_value(Hive::Users, &key, "", sz("User Class"));
    user.set_value(
        Hive::Users,
        &format!(r"{key}\InprocServer32"),
        "",
        sz(SERVER_DLL),
    );
    let fs = com_fs(SERVER_DLL, admin_only());
    let facts = resolve_com_class(
        &user,
        &fs,
        &MockSignatures::new(),
        &folders(),
        CLSID,
        Some(USER),
    )
    .unwrap();
    assert!(facts.registered_per_user);
    assert!(!facts.elevation_enabled);
    assert_eq!(facts.display_name.as_deref(), Some("User Class"));
    assert_eq!(
        resolve_com_class(
            &user,
            &fs,
            &MockSignatures::new(),
            &folders(),
            CLSID,
            Some("S-1-5-21-9")
        ),
        Err(ComResolveError::NotRegistered)
    );
    assert_eq!(
        resolve_com_class(&user, &fs, &MockSignatures::new(), &folders(), "x", None),
        Err(ComResolveError::BadClsid)
    );
    // No server registered.
    let mut bare = MockRegistry::new();
    bare.set_value(
        Hive::LocalMachine,
        &format!(r"SOFTWARE\Classes\CLSID\{CLSID}"),
        "",
        sz("Bare"),
    );
    assert_eq!(
        resolve_com_class(&bare, &fs, &MockSignatures::new(), &folders(), CLSID, None),
        Err(ComResolveError::NoServer)
    );
    // A missing server binary.
    let r = com_registry(r"C:\Windows\System32\missing.dll", false);
    assert!(matches!(
        resolve_com_class(&r, &fs, &MockSignatures::new(), &folders(), CLSID, None),
        Err(ComResolveError::Platform(_))
    ));
    let e: ComResolveError = palisade_core::platform::PlatformError::not_found("x").into();
    assert!(matches!(e, ComResolveError::Platform(_)));
}

#[test]
fn publishers_writability_and_paths() {
    let mut s = MockSignatures::new();
    s.set_embedded(
        r"C:\a.dll",
        vec![signed("Bad", VerificationError::from_code(1).unwrap())],
    );
    s.set_catalog(r"C:\a.dll", signed("Catalog Signer", VerificationError::Ok));
    assert_eq!(
        verified_publisher(&s, r"C:\a.dll").as_deref(),
        Some("Catalog Signer")
    );
    s.set_missing(r"C:\gone.dll");
    assert_eq!(verified_publisher(&s, r"C:\gone.dll"), None);
    assert_eq!(verified_publisher(&s, r"C:\unsigned.dll"), None);

    let fs = com_fs(SERVER_DLL, admin_only());
    assert!(!path_user_writable(&fs, SERVER_DLL));
    let fs = com_fs(SERVER_DLL, users_writable());
    assert!(path_user_writable(&fs, SERVER_DLL));
    // No descriptors at all: fail closed.
    assert!(path_user_writable(&MockFileSystem::new(), SERVER_DLL));

    assert_eq!(
        ancestor_dirs(r"C:\a\b\c.exe"),
        vec![r"C:\a\b".to_owned(), r"C:\a".into(), r"C:\".into()]
    );
    assert_eq!(ancestor_dirs(r"\x"), Vec::<String>::new());
    assert_eq!(ancestor_dirs("x"), Vec::<String>::new());
    assert_eq!(
        expand_server_path(r#""%windir%\x.exe" /a"#, r"C:\Windows", r"C:\PF"),
        r"C:\Windows\x.exe"
    );
    assert_eq!(
        expand_server_path(r"%ProgramFiles(x86)%\y.dll", r"C:\Windows", r"C:\PF"),
        r"C:\PF (x86)\y.dll"
    );
    assert_eq!(
        expand_server_path(r"%OTHER%\y.dll", r"C:\Windows", r"C:\PF"),
        r"%OTHER%\y.dll"
    );
}

// ---------------------------------------------------------------------------
// Installer identity mapping
// ---------------------------------------------------------------------------

#[test]
fn installer_facts_from_a_parsed_package() {
    let data =
        include_bytes!("../../../palisade-fileid/tests/fixtures/installer/product-sha256.msi");
    let identity = palisade_fileid::installer::parse_installer(data).unwrap();
    let facts = installer_facts(&identity, Some("Example".into()), InstallerOp::Install);
    assert_eq!(
        facts.kind,
        palisade_policy::elevation_targets::InstallerKind::Msi
    );
    assert_eq!(facts.op, InstallerOp::Install);
    assert_eq!(
        facts.product_code,
        identity
            .properties
            .product_code
            .as_ref()
            .and_then(|g| g.canonical())
    );
    assert_eq!(facts.product_name, identity.properties.product_name);
    assert_eq!(facts.publisher.as_deref(), Some("Example"));

    let mut patch = identity.clone();
    patch.kind = palisade_fileid::installer::InstallerKind::Msp;
    patch.properties.product_code = None;
    let facts = installer_facts(&patch, None, InstallerOp::Patch);
    assert_eq!(
        facts.kind,
        palisade_policy::elevation_targets::InstallerKind::Msp
    );
    assert_eq!(facts.product_code, None);
}
