//! Tests for the self-service installer and detection rules (#145).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use palisade_core::platform::{Hive, PlatformError, Registry, RegistryValue};
use sha2::{Digest as _, Sha256};

use super::detect::{
    Detection, DetectionHost, DetectionRule, FileState, RegistryDetection, RegistryState,
    compare_versions, evaluate, hklm_path,
};
use super::installer::{
    CatalogueServer, Downloader, Elevation, Entitlement, EntitlementCache, GrantApplier,
    GrantScope, InstallError, InstallGrant, InstallResult, InstallSource, InstallerRunner, Launch,
    Progress, SelfServiceInstaller, ServerDecision, ServerError, TamperSink, WindowRequest,
    check_grant, launch_for, sanitise_component, stage_and_hash,
};

const PAYLOAD: &[u8] = b"fake MSI installer payload";

fn sha(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "palisade-self-service-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn grant(item: &str, digest: &str) -> InstallGrant {
    InstallGrant {
        item_id: item.to_owned(),
        version: "1.0.0".to_owned(),
        install_source: InstallSource::Url {
            url: "https://downloads.example.test/app.msi".to_owned(),
            file_name: "app.msi".to_owned(),
            sha256: digest.to_owned(),
        },
        install_args: vec!["ALLUSERS=1".to_owned()],
        uninstall_command: Some("msiexec /x {12345678-1234-1234-1234-123456789ABC} /qn".to_owned()),
        scope: GrantScope {
            application_rule_ids: vec!["rule-1".to_owned()],
            install_window_secs: Some(1800),
            process_tree_only: true,
        },
        elevation: Elevation::InstallerOnly,
        detection_rule: Some(DetectionRule::MsiProductCode {
            product_code: "{12345678-1234-1234-1234-123456789ABC}".to_owned(),
        }),
    }
}

// ----- fakes ---------------------------------------------------------------

#[derive(Default)]
struct FakeHost {
    files: BTreeMap<String, Option<String>>,
    registry: BTreeMap<(String, Option<String>), RegistryState>,
    msi: RefCell<Vec<String>>,
    env: BTreeMap<String, String>,
}

impl DetectionHost for FakeHost {
    fn file(&self, path: &str) -> Result<FileState, String> {
        Ok(self
            .files
            .get(path)
            .map_or(FileState::Missing, |v| FileState::Present {
                version: v.clone(),
            }))
    }
    fn registry(&self, path: &str, name: Option<&str>) -> Result<RegistryState, String> {
        Ok(self
            .registry
            .get(&(path.to_owned(), name.map(str::to_owned)))
            .cloned()
            .unwrap_or(RegistryState::Missing))
    }
    fn msi_product_installed(&self, code: &str) -> Result<bool, String> {
        Ok(self
            .msi
            .borrow()
            .iter()
            .any(|c| c.eq_ignore_ascii_case(code)))
    }
    fn env_var(&self, name: &str) -> Option<String> {
        self.env.get(name).cloned()
    }
}

struct FakeServer {
    decision: Result<ServerDecision, ServerError>,
    reports: RefCell<Vec<InstallResult>>,
    uninstalls: RefCell<Vec<String>>,
}

impl FakeServer {
    fn new(decision: Result<ServerDecision, ServerError>) -> Self {
        Self {
            decision,
            reports: RefCell::new(Vec::new()),
            uninstalls: RefCell::new(Vec::new()),
        }
    }
}

impl CatalogueServer for FakeServer {
    fn request_install(&self, _: &str, _: &str, _: &str) -> Result<ServerDecision, ServerError> {
        self.decision.clone()
    }
    fn report_result(&self, _: &InstallGrant, result: &InstallResult) {
        self.reports.borrow_mut().push(result.clone());
    }
    fn report_uninstall(&self, item_id: &str) {
        self.uninstalls.borrow_mut().push(item_id.to_owned());
    }
}

struct FakeDownloader(Vec<u8>);

impl Downloader for FakeDownloader {
    fn open(&self, _: &InstallSource) -> Result<Box<dyn Read + Send>, String> {
        Ok(Box::new(io::Cursor::new(self.0.clone())))
    }
}

#[derive(Default)]
struct FakeGrants {
    events: RefCell<Vec<String>>,
    windows: RefCell<Vec<WindowRequest>>,
}

impl GrantApplier for FakeGrants {
    fn apply_rule_overlay(&self, item_id: &str, rule_ids: &[String]) -> Result<(), String> {
        self.events
            .borrow_mut()
            .push(format!("overlay {item_id} {}", rule_ids.join(",")));
        Ok(())
    }
    fn open_install_window(&self, req: &WindowRequest) -> Result<u64, String> {
        self.events
            .borrow_mut()
            .push(format!("window-open {}", req.duration_secs));
        self.windows.borrow_mut().push(req.clone());
        Ok(7)
    }
    fn close_install_window(&self, handle: u64) {
        self.events
            .borrow_mut()
            .push(format!("window-close {handle}"));
    }
    fn remove_rule_overlay(&self, item_id: &str) {
        self.events
            .borrow_mut()
            .push(format!("overlay-remove {item_id}"));
    }
}

struct FakeRunner<'a> {
    exit: i32,
    launches: RefCell<Vec<Launch>>,
    /// Product codes installed (or removed, for uninstall) when run.
    host: &'a FakeHost,
    staged_seen: RefCell<Option<bool>>,
}

impl InstallerRunner for FakeRunner<'_> {
    fn run(&self, launch: &Launch, progress: &mut dyn FnMut(Progress)) -> Result<i32, String> {
        progress(Progress::Installing { percent: Some(50) });
        if launch.command_line.is_some() {
            self.host.msi.borrow_mut().clear();
        } else {
            let staged = launch.args.get(1).map(PathBuf::from);
            *self.staged_seen.borrow_mut() = staged.map(|p| p.exists());
            if self.exit == 0 {
                self.host
                    .msi
                    .borrow_mut()
                    .push("{12345678-1234-1234-1234-123456789ABC}".to_owned());
            }
        }
        self.launches.borrow_mut().push(launch.clone());
        Ok(self.exit)
    }
}

#[derive(Default)]
struct FakeTamper(RefCell<Vec<(String, String, String)>>);

impl TamperSink for FakeTamper {
    fn installer_hash_mismatch(&self, item_id: &str, expected: &str, actual: &str) {
        self.0
            .borrow_mut()
            .push((item_id.to_owned(), expected.to_owned(), actual.to_owned()));
    }
}

struct Rig<'a> {
    server: &'a FakeServer,
    grants: FakeGrants,
    runner: FakeRunner<'a>,
    tamper: FakeTamper,
    downloader: FakeDownloader,
    staging: PathBuf,
}

impl<'a> Rig<'a> {
    fn new(
        server: &'a FakeServer,
        host: &'a FakeHost,
        payload: &[u8],
        exit: i32,
        tag: &str,
    ) -> Self {
        Self {
            server,
            grants: FakeGrants::default(),
            runner: FakeRunner {
                exit,
                launches: RefCell::new(Vec::new()),
                host,
                staged_seen: RefCell::new(None),
            },
            tamper: FakeTamper::default(),
            downloader: FakeDownloader(payload.to_vec()),
            staging: temp_dir(tag),
        }
    }

    fn installer(&'a self, host: &'a FakeHost) -> SelfServiceInstaller<'a> {
        SelfServiceInstaller {
            server: self.server,
            downloader: &self.downloader,
            grants: &self.grants,
            runner: &self.runner,
            detection: host,
            tamper: &self.tamper,
            staging_dir: self.staging.clone(),
            max_bytes: 1024 * 1024,
        }
    }
}

impl Drop for Rig<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.staging);
    }
}

// ----- detection -----------------------------------------------------------

#[test]
fn version_comparison() {
    assert_eq!(compare_versions("1.2.10", "1.2.9"), Some(Ordering::Greater));
    assert_eq!(compare_versions("1.2", "1.2.0.0"), Some(Ordering::Equal));
    assert_eq!(compare_versions("1.0", "2"), Some(Ordering::Less));
    assert_eq!(compare_versions("1.x", "1"), None);
    assert_eq!(compare_versions("1.2.3.4.5", "1"), None);
    assert_eq!(hklm_path("HKLM\\SOFTWARE\\X"), Some("SOFTWARE\\X"));
    assert_eq!(
        hklm_path("HKEY_LOCAL_MACHINE\\SOFTWARE\\X"),
        Some("SOFTWARE\\X")
    );
    assert_eq!(hklm_path("HKCU\\Software\\X"), None);
}

#[test]
fn file_rule_with_version_and_env_expansion() {
    let mut host = FakeHost::default();
    host.env
        .insert("ProgramFiles".to_owned(), "C:\\Program Files".to_owned());
    host.files.insert(
        "C:\\Program Files\\Reader\\reader.exe".to_owned(),
        Some("2.5.0.1".to_owned()),
    );
    host.files
        .insert("C:\\Tools\\noversion.exe".to_owned(), None);
    let rule = |min: Option<&str>| DetectionRule::File {
        path: "%ProgramFiles%\\Reader\\reader.exe".to_owned(),
        min_version: min.map(str::to_owned),
    };
    assert!(evaluate(&rule(None), &host).is_installed());
    assert!(evaluate(&rule(Some("2.5")), &host).is_installed());
    assert!(!evaluate(&rule(Some("3.0")), &host).is_installed());
    let missing = DetectionRule::File {
        path: "C:\\Missing\\x.exe".to_owned(),
        min_version: None,
    };
    assert!(!evaluate(&missing, &host).is_installed());
    let noversion = DetectionRule::File {
        path: "C:\\Tools\\noversion.exe".to_owned(),
        min_version: Some("1.0".to_owned()),
    };
    assert!(!evaluate(&noversion, &host).is_installed());
    let unresolved = DetectionRule::File {
        path: "%Unknown%\\x.exe".to_owned(),
        min_version: None,
    };
    assert!(matches!(
        evaluate(&unresolved, &host),
        Detection::NotInstalled(why) if why.contains("unresolved")
    ));
}

#[test]
fn registry_and_msi_rules() {
    let mut host = FakeHost::default();
    host.registry.insert(
        ("SOFTWARE\\Vendor\\App".to_owned(), None),
        RegistryState::KeyPresent,
    );
    host.registry.insert(
        (
            "SOFTWARE\\Vendor\\App".to_owned(),
            Some("Version".to_owned()),
        ),
        RegistryState::Value("4.1".to_owned()),
    );
    let key_only = DetectionRule::Registry {
        key: "HKLM\\SOFTWARE\\Vendor\\App".to_owned(),
        value_name: None,
        expected: None,
    };
    assert!(evaluate(&key_only, &host).is_installed());
    let value = |want: &str| DetectionRule::Registry {
        key: "HKLM\\SOFTWARE\\Vendor\\App".to_owned(),
        value_name: Some("Version".to_owned()),
        expected: Some(want.to_owned()),
    };
    assert!(evaluate(&value("4.1"), &host).is_installed());
    assert!(!evaluate(&value("4.2"), &host).is_installed());
    let hkcu = DetectionRule::Registry {
        key: "HKCU\\Software\\Vendor".to_owned(),
        value_name: None,
        expected: None,
    };
    assert!(!evaluate(&hkcu, &host).is_installed());

    let code = "{12345678-1234-1234-1234-123456789ABC}";
    let msi = DetectionRule::MsiProductCode {
        product_code: code.to_owned(),
    };
    assert!(!evaluate(&msi, &host).is_installed());
    host.msi.borrow_mut().push(code.to_owned());
    assert!(evaluate(&msi, &host).is_installed());
    let bad = DetectionRule::MsiProductCode {
        product_code: "not-a-guid".to_owned(),
    };
    assert!(!evaluate(&bad, &host).is_installed());
}

struct MapRegistry(BTreeMap<(String, String), RegistryValue>);

impl Registry for MapRegistry {
    fn key_exists(&self, hive: Hive, path: &str) -> palisade_core::platform::Result<bool> {
        assert_eq!(hive, Hive::LocalMachine);
        Ok(self.0.keys().any(|(p, _)| p == path))
    }
    fn value(
        &self,
        _: Hive,
        path: &str,
        name: &str,
    ) -> palisade_core::platform::Result<Option<RegistryValue>> {
        if path == "BROKEN" {
            return Err(PlatformError::not_found("broken"));
        }
        Ok(self.0.get(&(path.to_owned(), name.to_owned())).cloned())
    }
    fn subkeys(&self, _: Hive, _: &str) -> palisade_core::platform::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

#[test]
fn registry_adapter_renders_values() {
    let mut m = BTreeMap::new();
    m.insert(
        ("SOFTWARE\\A".to_owned(), "Installed".to_owned()),
        RegistryValue::Dword(1),
    );
    m.insert(
        ("SOFTWARE\\A".to_owned(), "Blob".to_owned()),
        RegistryValue::Binary(vec![1, 2]),
    );
    let reg = MapRegistry(m);
    let d = RegistryDetection { registry: &reg };
    assert_eq!(d.state("SOFTWARE\\A", None), Ok(RegistryState::KeyPresent));
    assert_eq!(d.state("SOFTWARE\\B", None), Ok(RegistryState::Missing));
    assert_eq!(
        d.state("SOFTWARE\\A", Some("Installed")),
        Ok(RegistryState::Value("1".to_owned()))
    );
    assert!(d.state("SOFTWARE\\A", Some("Blob")).is_err());
    assert!(d.state("BROKEN", Some("x")).is_err());
}

// ----- staging -------------------------------------------------------------

#[test]
fn streaming_hash_matches_and_size_limit_fails_closed() {
    let dir = temp_dir("stage");
    super::installer::ensure_staging_dir(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }
    let big: Vec<u8> = (0..200_000_u32).map(|i| (i % 251) as u8).collect();
    let dest = dir.join("big.bin");
    let mut seen = 0_u64;
    let (digest, n) = stage_and_hash(&mut io::Cursor::new(&big), &dest, 1 << 20, &mut |p| {
        if let Progress::Downloading { bytes } = p {
            seen = bytes;
        }
    })
    .unwrap();
    assert_eq!(digest, sha(&big));
    assert_eq!(n, 200_000);
    assert_eq!(seen, 200_000);
    // `create_new`: an existing file is never overwritten in place.
    assert!(stage_and_hash(&mut io::Cursor::new(b"x"), &dest, 10, &mut |_| {}).is_err());
    assert!(dest.exists());

    let small = dir.join("limited.bin");
    assert!(stage_and_hash(&mut io::Cursor::new(&big), &small, 1000, &mut |_| {}).is_err());
    assert!(!small.exists(), "partial file must be removed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn grant_checks_refuse_unsafe_grants() {
    let digest = sha(PAYLOAD);
    assert!(check_grant(&grant("a", &digest)).is_ok());

    let mut g = grant("a", "");
    assert!(matches!(check_grant(&g), Err(InstallError::UnsafeGrant(_))));
    g = grant("a", &digest);
    g.install_source = InstallSource::Url {
        url: "http://downloads.example.test/app.msi".to_owned(),
        file_name: "app.msi".to_owned(),
        sha256: digest.clone(),
    };
    assert!(check_grant(&g).is_err());
    g = grant("a", &digest);
    g.scope.process_tree_only = false;
    assert!(check_grant(&g).is_err());
    g = grant("a", &digest);
    g.scope.application_rule_ids.clear();
    g.scope.install_window_secs = None;
    assert!(
        check_grant(&g).is_err(),
        "a grant with no scope is a blanket allow"
    );
    g = grant("a", &digest);
    g.scope.install_window_secs = Some(24 * 3600);
    assert!(check_grant(&g).is_err());
    g = grant("a", &digest);
    g.detection_rule = None;
    assert!(check_grant(&g).is_err());
    g = grant("a", &digest);
    g.install_source = InstallSource::Uploaded {
        blob_id: "b".to_owned(),
        file_name: "..\\..\\Windows\\evil.exe".to_owned(),
        sha256: digest,
    };
    assert!(check_grant(&g).is_err());
    assert_eq!(sanitise_component("../x y"), "_x_y");
    assert_eq!(sanitise_component(".."), "_");
}

#[test]
fn msi_and_exe_launches() {
    let msi = launch_for(
        Path::new("C:\\stage\\app.MSI"),
        &["A=1".to_owned()],
        Elevation::InstallerOnly,
    );
    assert_eq!(msi.program, PathBuf::from("msiexec.exe"));
    assert_eq!(msi.args[0], "/i");
    assert_eq!(msi.args[2..], ["/qn", "/norestart", "A=1"]);
    assert!(msi.elevated);
    let exe = launch_for(
        Path::new("C:\\stage\\setup.exe"),
        &["/S".to_owned()],
        Elevation::None,
    );
    assert_eq!(exe.program, PathBuf::from("C:\\stage\\setup.exe"));
    assert_eq!(exe.args, ["/S"]);
    assert!(!exe.elevated);
}

// ----- install flow --------------------------------------------------------

#[test]
fn install_verifies_applies_scoped_grant_runs_and_detects() {
    let digest = sha(PAYLOAD);
    let host = FakeHost::default();
    let server = FakeServer::new(Ok(ServerDecision::Granted(Box::new(grant(
        "reader", &digest,
    )))));
    let rig = Rig::new(&server, &host, PAYLOAD, 0, "ok");
    let mut steps = Vec::new();
    let done = rig
        .installer(&host)
        .install(
            "reader",
            "dev-1",
            "alice",
            &EntitlementCache::default(),
            0,
            &mut |p| {
                steps.push(p);
            },
        )
        .unwrap();
    assert_eq!(done.exit_code, Some(0));
    assert!(!done.offline);
    assert_eq!(
        *rig.grants.events.borrow(),
        [
            "overlay reader rule-1",
            "window-open 1800",
            "window-close 7"
        ]
    );
    let window = &rig.grants.windows.borrow()[0];
    assert_eq!(window.root_sha256, digest);
    assert!(window.root_path.starts_with(&rig.staging));
    assert_eq!(*rig.runner.staged_seen.borrow(), Some(true));
    assert!(rig.runner.launches.borrow()[0].elevated);
    assert!(
        !window.root_path.exists(),
        "staged installer is removed afterwards"
    );
    assert_eq!(*server.reports.borrow(), [InstallResult::Success]);
    assert!(steps.contains(&Progress::Verified));
    assert!(steps.contains(&Progress::Detecting));
    let verified = steps.iter().position(|p| *p == Progress::Verified).unwrap();
    let applied = steps
        .iter()
        .position(|p| *p == Progress::GrantApplied)
        .unwrap();
    assert!(
        verified < applied,
        "trust is applied only after verification"
    );
}

#[test]
fn tampered_installer_is_refused_never_run_and_alerted() {
    let pinned = sha(PAYLOAD);
    let host = FakeHost::default();
    let server = FakeServer::new(Ok(ServerDecision::Granted(Box::new(grant(
        "reader", &pinned,
    )))));
    let tampered = b"tampered upstream payload";
    let rig = Rig::new(&server, &host, tampered, 0, "tamper");
    let err = rig
        .installer(&host)
        .install(
            "reader",
            "dev-1",
            "alice",
            &EntitlementCache::default(),
            0,
            &mut |_| {},
        )
        .unwrap_err();
    let actual = sha(tampered);
    assert_eq!(
        err,
        InstallError::Tampered {
            expected: pinned.clone(),
            actual: actual.clone()
        }
    );
    assert!(
        rig.runner.launches.borrow().is_empty(),
        "installer must never run"
    );
    assert!(rig.grants.events.borrow().is_empty(), "no trust is applied");
    assert_eq!(
        *rig.tamper.0.borrow(),
        [("reader".to_owned(), pinned, actual.clone())]
    );
    assert_eq!(
        *server.reports.borrow(),
        [InstallResult::HashMismatch {
            actual_sha256: actual
        }]
    );
    let staged = rig.staging.join("reader").join("app.msi");
    assert!(!staged.exists(), "tampered file is deleted");
}

#[test]
fn failed_installer_or_missed_detection_reports_failure_and_closes_window() {
    let digest = sha(PAYLOAD);
    let host = FakeHost::default();
    let server = FakeServer::new(Ok(ServerDecision::Granted(Box::new(grant(
        "reader", &digest,
    )))));
    let rig = Rig::new(&server, &host, PAYLOAD, 1603, "fail");
    let err = rig
        .installer(&host)
        .install(
            "reader",
            "dev-1",
            "alice",
            &EntitlementCache::default(),
            0,
            &mut |_| {},
        )
        .unwrap_err();
    assert!(matches!(err, InstallError::Installer(ref m) if m.contains("1603")));
    assert!(
        rig.grants
            .events
            .borrow()
            .contains(&"window-close 7".to_owned())
    );
    assert!(matches!(
        server.reports.borrow()[0],
        InstallResult::Failure { .. }
    ));

    // Exit 0 but the detection rule does not match.
    let host2 = FakeHost::default();
    let mut g = grant("reader", &digest);
    g.detection_rule = Some(DetectionRule::File {
        path: "C:\\Nowhere\\reader.exe".to_owned(),
        min_version: None,
    });
    let server2 = FakeServer::new(Ok(ServerDecision::Granted(Box::new(g))));
    let rig2 = Rig::new(&server2, &host2, PAYLOAD, 0, "nodetect");
    let err = rig2
        .installer(&host2)
        .install(
            "reader",
            "dev-1",
            "alice",
            &EntitlementCache::default(),
            0,
            &mut |_| {},
        )
        .unwrap_err();
    assert!(matches!(err, InstallError::NotDetected(_)));
}

#[test]
fn server_refusals_never_fall_back_to_the_cache() {
    let digest = sha(PAYLOAD);
    let host = FakeHost::default();
    let mut cache = EntitlementCache::default();
    cache.replace(vec![Entitlement {
        grant: grant("reader", &digest),
        device_id: "dev-1".to_owned(),
        expires_at: 1000,
    }]);
    for (decision, check) in [
        (
            Ok(ServerDecision::NoLicences {
                message: "No licences available \u{2013} request".to_owned(),
            }),
            "licences",
        ),
        (
            Ok(ServerDecision::ApprovalRequired {
                request_id: "req-1".to_owned(),
            }),
            "approval",
        ),
        (
            Err(ServerError::Refused("not visible".to_owned())),
            "entitled",
        ),
    ] {
        let server = FakeServer::new(decision);
        let rig = Rig::new(&server, &host, PAYLOAD, 0, check);
        let err = rig
            .installer(&host)
            .install("reader", "dev-1", "alice", &cache, 0, &mut |_| {})
            .unwrap_err();
        assert!(err.to_string().contains(check), "{err}");
        assert!(rig.runner.launches.borrow().is_empty());
    }
}

#[test]
fn offline_install_uses_a_live_cached_entitlement_only() {
    let digest = sha(PAYLOAD);
    let host = FakeHost::default();
    let server = FakeServer::new(Err(ServerError::Unreachable));
    let mut cache = EntitlementCache::default();
    cache.replace(vec![Entitlement {
        grant: grant("reader", &digest),
        device_id: "dev-1".to_owned(),
        expires_at: 1000,
    }]);
    let rig = Rig::new(&server, &host, PAYLOAD, 0, "offline");
    let inst = rig.installer(&host);
    // Another device, an expired entitlement, or an unknown item: refused.
    assert!(matches!(
        inst.install("reader", "dev-2", "alice", &cache, 0, &mut |_| {}),
        Err(InstallError::NotEntitled(_))
    ));
    assert!(matches!(
        inst.install("reader", "dev-1", "alice", &cache, 1000, &mut |_| {}),
        Err(InstallError::NotEntitled(_))
    ));
    assert!(matches!(
        inst.install("other", "dev-1", "alice", &cache, 0, &mut |_| {}),
        Err(InstallError::NotEntitled(_))
    ));
    let done = inst
        .install("reader", "dev-1", "alice", &cache, 999, &mut |_| {})
        .unwrap();
    assert!(done.offline);

    // The cached form round-trips from the bundle JSON.
    let json = serde_json::json!({
        "item_id": "reader", "version": "1.0.0", "device_id": "dev-1", "expires_at": 5,
        "install_source": { "kind": "url", "url": "https://x.test/a.msi", "file_name": "a.msi", "sha256": digest },
        "scope": { "application_rule_ids": ["r"], "install_window_secs": 60, "process_tree_only": true },
        "detection_rule": { "kind": "msi_product_code", "product_code": "{12345678-1234-1234-1234-123456789ABC}" },
        "elevation": { "mode": "none" }
    });
    let e: Entitlement = serde_json::from_value(json).unwrap();
    assert_eq!(e.grant.scope.install_window_secs, Some(60));
}

#[test]
fn existing_application_applies_only_the_rule_overlay() {
    let host = FakeHost::default();
    let g = InstallGrant {
        item_id: "unlock".to_owned(),
        version: "1".to_owned(),
        install_source: InstallSource::ExistingApplication {
            application_id: "app-1".to_owned(),
        },
        install_args: Vec::new(),
        uninstall_command: None,
        scope: GrantScope {
            application_rule_ids: vec!["rule-9".to_owned()],
            install_window_secs: None,
            process_tree_only: true,
        },
        elevation: Elevation::None,
        detection_rule: None,
    };
    let server = FakeServer::new(Ok(ServerDecision::Granted(Box::new(g))));
    let rig = Rig::new(&server, &host, b"", 0, "existing");
    let done = rig
        .installer(&host)
        .install(
            "unlock",
            "d",
            "u",
            &EntitlementCache::default(),
            0,
            &mut |_| {},
        )
        .unwrap();
    assert_eq!(done.exit_code, None);
    assert_eq!(*rig.grants.events.borrow(), ["overlay unlock rule-9"]);
    assert!(rig.runner.launches.borrow().is_empty());
}

#[test]
fn uninstall_runs_the_command_and_confirms_with_detection() {
    let digest = sha(PAYLOAD);
    let host = FakeHost::default();
    host.msi
        .borrow_mut()
        .push("{12345678-1234-1234-1234-123456789ABC}".to_owned());
    let server = FakeServer::new(Err(ServerError::Unreachable));
    let rig = Rig::new(&server, &host, PAYLOAD, 0, "uninstall");
    let g = grant("reader", &digest);
    rig.installer(&host).uninstall(&g, &mut |_| {}).unwrap();
    let launch = &rig.runner.launches.borrow()[0];
    assert_eq!(
        launch.command_line.as_deref(),
        g.uninstall_command.as_deref()
    );
    assert_eq!(*server.uninstalls.borrow(), ["reader"]);
    assert!(
        rig.grants
            .events
            .borrow()
            .contains(&"overlay-remove reader".to_owned())
    );

    let mut no_cmd = g;
    no_cmd.uninstall_command = None;
    assert!(
        rig.installer(&host)
            .uninstall(&no_cmd, &mut |_| {})
            .is_err()
    );
}
