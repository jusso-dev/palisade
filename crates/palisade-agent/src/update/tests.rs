#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::str::FromStr;

use palisade_proto::events::Uuid7;
use palisade_proto::pki::{KeyPurpose, Kid, SignatureAlgorithm, Signer as _, SoftwareSigner};
use palisade_proto::update::{Channel, UpdateManifest};

use super::*;

mod installed_recovery;
use installed_recovery::{RecoveryFixture, RecoveryInstaller, ReleaseVerifier};

const SEC: i64 = 1_000_000;

fn ts(s: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_800_000_000 * SEC + s * SEC).unwrap()
}

fn v(s: &str) -> AgentVersion {
    s.parse().unwrap()
}

struct Fixture {
    signer: SoftwareSigner,
    kid: Kid,
    root: Vec<u8>,
    pointer: UpdateRootPointer,
    package: Vec<u8>,
}

fn fixture() -> Fixture {
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(
            KeyPurpose::UpdateSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
    Fixture {
        root: root.encode().unwrap(),
        pointer: root.pointer().unwrap(),
        signer,
        kid,
        package: (0..10_000u32).map(|i| (i % 251) as u8).collect(),
    }
}

fn manifest(f: &Fixture, version: &str) -> UpdateManifest {
    release(version, Arch::X86_64, &f.package)
}

fn release(version: &str, arch: Arch, bytes: &[u8]) -> UpdateManifest {
    let d = PackageDigests::of(bytes);
    UpdateManifest {
        manifest_version: 1,
        version: v(version),
        channel: Channel::Stable,
        arch,
        min_from_version: v("0.1.0"),
        requires_reboot: false,
        sha256: d.sha256,
        sha512: d.sha512,
        size: d.size,
        release_notes_url: None,
        issued_at: ts(0),
        expires_at: ts(86_400),
    }
}

fn offer(version: &str, percent: u8) -> UpdateOffer {
    UpdateOffer {
        version: v(version),
        rollout: Uuid7::from_str("019a0000-0000-7000-8000-00000000a001").unwrap(),
        percent,
    }
}

fn device(n: u32) -> HostId {
    HostId(Uuid7::from_str(&format!("019a0000-0000-7000-8000-{n:012x}")).unwrap())
}

fn state() -> DeviceState {
    DeviceState {
        local_time: Some((2, 3)),
        free_disk: 1 << 30,
        battery_pct: None,
        on_mains: true,
        reboot_pending: false,
        do_not_disturb: false,
    }
}

fn auto() -> UpdatePolicy {
    UpdatePolicy {
        mode: Mode::Auto,
        ..UpdatePolicy::default()
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "a test helper that names every input"
)]
fn run_plan(
    policy: &UpdatePolicy,
    st: &DeviceState,
    f: &Fixture,
    signed: &SignedManifest,
    o: &UpdateOffer,
    running: &str,
    requested: bool,
    pointer: Option<UpdateRootPointer>,
) -> Result<Option<UpdateManifest>, Blocked> {
    plan(
        policy,
        st,
        &PlanInput {
            offer: o,
            requested,
            device: device(1),
            running: v(running),
            arch: Some(Arch::X86_64),
            pointer,
            root: &f.root,
            manifest: signed,
            previous: None,
            downgrade_authorised: false,
            now: ts(60),
        },
    )
}

#[test]
fn plans_follow_mode_rollout_trust_and_preflight() {
    let f = fixture();
    let m = manifest(&f, "0.2.0");
    let signed = SignedManifest::sign(&m, &f.signer, &[f.kid]).unwrap();
    let st = state();
    let p = Some(f.pointer);
    let go = |policy: &UpdatePolicy, o: &UpdateOffer, running: &str, req: bool| {
        run_plan(policy, &st, &f, &signed, o, running, req, p)
    };
    assert_eq!(
        go(&auto(), &offer("0.2.0", 100), "0.1.0", false),
        Ok(Some(m.clone()))
    );
    assert_eq!(go(&auto(), &offer("0.2.0", 100), "0.2.0", false), Ok(None));
    assert_eq!(
        go(&auto(), &offer("0.2.0", 0), "0.1.0", false),
        Err(Blocked::NotInRollout)
    );
    // An administrator's request skips the rollout percentage.
    assert!(
        go(&auto(), &offer("0.2.0", 0), "0.1.0", true)
            .unwrap()
            .is_some()
    );
    let off = UpdatePolicy {
        mode: Mode::Off,
        ..auto()
    };
    assert_eq!(
        go(&off, &offer("0.2.0", 100), "0.1.0", true),
        Err(Blocked::Off)
    );
    let manual = UpdatePolicy::default();
    assert_eq!(manual.mode, Mode::Manual);
    assert_eq!(
        go(&manual, &offer("0.2.0", 100), "0.1.0", false),
        Err(Blocked::NotRequested)
    );
    assert!(
        go(&manual, &offer("0.2.0", 100), "0.1.0", true)
            .unwrap()
            .is_some()
    );
    // A downgrade is refused without a token.
    assert_eq!(
        go(&auto(), &offer("0.2.0", 100), "0.3.0", false),
        Err(Blocked::Refused(UpdateError::Downgrade))
    );
    // No update root in the trust set: nothing is installed.
    assert_eq!(
        run_plan(
            &auto(),
            &st,
            &f,
            &signed,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            None
        ),
        Err(Blocked::Refused(UpdateError::NoRoot))
    );
    // A tampered manifest.
    let mut bad = signed.clone();
    let mut m2 = m.clone();
    m2.size += 1;
    bad.payload = palisade_proto::comms::Base64::new(serde_json::to_vec(&m2).unwrap()).unwrap();
    assert_eq!(
        run_plan(
            &auto(),
            &st,
            &f,
            &bad,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            p
        ),
        Err(Blocked::Refused(UpdateError::BadSignature))
    );
    // Pre-flight after the decision.
    let full = DeviceState {
        free_disk: 10,
        ..st
    };
    assert_eq!(
        run_plan(
            &auto(),
            &full,
            &f,
            &signed,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            p
        ),
        Err(Blocked::Disk)
    );
}

#[test]
fn preflight_checks_windows_power_reboot_and_quiet_time() {
    let mut policy = auto();
    let st = state();
    assert_eq!(preflight(&policy, &st, 100), Ok(()));
    // Monday to Friday, 01:00-05:00.
    policy.windows = vec![Window {
        days: 0b001_1111,
        start_hour: 1,
        end_hour: 5,
    }];
    assert_eq!(preflight(&policy, &st, 100), Ok(()));
    assert_eq!(
        preflight(
            &policy,
            &DeviceState {
                local_time: Some((2, 9)),
                ..st
            },
            100
        ),
        Err(Blocked::OutsideWindow)
    );
    assert_eq!(
        preflight(
            &policy,
            &DeviceState {
                local_time: Some((5, 3)),
                ..st
            },
            100
        ),
        Err(Blocked::OutsideWindow)
    );
    let battery = DeviceState {
        battery_pct: Some(20),
        on_mains: false,
        ..st
    };
    assert_eq!(preflight(&policy, &battery, 100), Err(Blocked::Battery));
    assert_eq!(
        preflight(
            &policy,
            &DeviceState {
                on_mains: true,
                ..battery
            },
            100
        ),
        Ok(())
    );
    assert_eq!(
        preflight(
            &policy,
            &DeviceState {
                reboot_pending: true,
                ..st
            },
            100
        ),
        Err(Blocked::RebootPending)
    );
    assert_eq!(
        preflight(
            &policy,
            &DeviceState {
                do_not_disturb: true,
                ..st
            },
            100
        ),
        Err(Blocked::DoNotDisturb)
    );
    assert_eq!(preflight(&policy, &st, 1 << 29), Err(Blocked::Disk));
    for b in [
        Blocked::Off,
        Blocked::NotRequested,
        Blocked::NotInRollout,
        Blocked::OutsideWindow,
        Blocked::Disk,
        Blocked::Battery,
        Blocked::RebootPending,
        Blocked::DoNotDisturb,
        Blocked::Refused(UpdateError::Expired),
    ] {
        assert!(!b.to_string().is_empty());
    }
}

#[test]
fn unknown_local_time_blocks_only_windowed_updates() {
    let mut policy = auto();
    let unknown = DeviceState {
        local_time: None,
        ..state()
    };
    assert_eq!(preflight(&policy, &unknown, 100), Ok(()));
    policy.windows.push(Window {
        days: 0x7f,
        start_hour: 23,
        end_hour: 2,
    });
    assert_eq!(
        preflight(&policy, &unknown, 100),
        Err(Blocked::OutsideWindow)
    );
}

#[cfg(unix)]
#[test]
fn default_probe_uses_device_zone_at_each_instant() {
    // Each child owns its TZ. Parallel tests keep their own device zone.
    const CHILD: &str = "PALISADE_TEST_DEVICE_ZONE";
    if std::env::var_os(CHILD).is_none() {
        for zone in ["Australia/Sydney", "Unknown/Palisade", "Etc/Unknown"] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "update::tests::default_probe_uses_device_zone_at_each_instant",
                ])
                .env(CHILD, "1")
                .env("TZ", zone)
                .status()
                .unwrap();
            assert!(status.success(), "{zone}");
        }
        return;
    }

    let known = std::env::var("TZ").unwrap() == "Australia/Sydney";
    for (instant, hour) in [
        // Sunday 02:00 repeats in autumn.
        ("2026-04-04T15:00:00Z", 2),
        ("2026-04-04T16:00:00Z", 2),
        // Saturday UTC becomes Sunday locally. Spring skips from 01:59 to 03:00.
        ("2026-10-03T15:59:59.999999Z", 1),
        ("2026-10-03T16:00:00Z", 3),
    ] {
        let at = Timestamp::parse_utc(instant).unwrap();
        let state = DefaultDeviceProbe.probe(Path::new("."), at);
        assert_eq!(state.local_time, known.then_some((6, hour)), "{instant}");
    }
}

#[test]
fn windows_wrap_past_midnight() {
    // Saturday 22:00 to 04:00.
    let w = Window {
        days: 1 << 5,
        start_hour: 22,
        end_hour: 4,
    };
    assert!(w.contains(5, 23));
    assert!(w.contains(6, 2));
    assert!(!w.contains(6, 4));
    assert!(!w.contains(6, 23));
    assert!(!w.contains(5, 21));
    assert!(!w.contains(0, 1));
}

#[derive(Default)]
struct MemStaging {
    bytes: Vec<u8>,
    fail_write: bool,
}

impl Staging for MemStaging {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn append(&mut self, b: &[u8]) -> std::io::Result<()> {
        if self.fail_write {
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        self.bytes.extend_from_slice(b);
        Ok(())
    }
    fn digests(&self) -> std::io::Result<PackageDigests> {
        Ok(PackageDigests::of(&self.bytes))
    }
    fn clear(&mut self) {
        self.bytes.clear();
    }
}

struct Server {
    package: Vec<u8>,
    chunk: usize,
    fail_at: Cell<Option<u64>>,
    calls: Cell<usize>,
    overflow: bool,
}

impl Downloader for Server {
    async fn fetch(&self, offset: u64, max: usize) -> Result<Vec<u8>, String> {
        self.calls.set(self.calls.get() + 1);
        if self.fail_at.get().is_some_and(|f| offset >= f) {
            self.fail_at.set(None);
            return Err("reset".into());
        }
        let start = usize::try_from(offset).unwrap();
        let n = if self.overflow {
            max + 1
        } else {
            self.chunk.min(max)
        };
        Ok(self
            .package
            .get(start..(start + n).min(self.package.len()))
            .unwrap_or_default()
            .to_vec())
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn downloads_resume_and_are_verified() {
    let f = fixture();
    let m = manifest(&f, "0.2.0");
    let server = Server {
        package: f.package.clone(),
        chunk: 3000,
        fail_at: Cell::new(Some(5000)),
        calls: Cell::new(0),
        overflow: false,
    };
    let mut staging = MemStaging::default();
    assert!(matches!(
        block_on(download(&m, &mut staging, &server)),
        Downloaded::Interrupted(_)
    ));
    assert_eq!(staging.len(), 6000);
    assert_eq!(
        block_on(download(&m, &mut staging, &server)),
        Downloaded::Verified
    );
    assert_eq!(staging.bytes, f.package);
    // Already complete: verified without fetching.
    let calls = server.calls.get();
    assert_eq!(
        block_on(download(&m, &mut staging, &server)),
        Downloaded::Verified
    );
    assert_eq!(server.calls.get(), calls);

    // Wrong bytes: deleted.
    let mut wrong = f.package.clone();
    wrong[0] ^= 1;
    let bad = Server {
        package: wrong,
        chunk: 4096,
        fail_at: Cell::new(None),
        calls: Cell::new(0),
        overflow: false,
    };
    let mut staging = MemStaging::default();
    assert_eq!(
        block_on(download(&m, &mut staging, &bad)),
        Downloaded::Corrupt
    );
    assert_eq!(staging.len(), 0);
    // A stale staging file longer than the package is dropped first.
    let mut long = MemStaging {
        bytes: vec![0; 20_000],
        fail_write: false,
    };
    assert_eq!(
        block_on(download(&m, &mut long, &server)),
        Downloaded::Verified
    );
    // A server that sends more than asked, or nothing, or a full disk.
    let over = Server {
        overflow: true,
        ..bad
    };
    assert_eq!(
        block_on(download(&m, &mut MemStaging::default(), &over)),
        Downloaded::Corrupt
    );
    let empty = Server {
        package: Vec::new(),
        chunk: 10,
        fail_at: Cell::new(None),
        calls: Cell::new(0),
        overflow: false,
    };
    assert!(matches!(
        block_on(download(&m, &mut MemStaging::default(), &empty)),
        Downloaded::Interrupted(_)
    ));
    let mut full = MemStaging {
        bytes: Vec::new(),
        fail_write: true,
    };
    assert!(matches!(
        block_on(download(&m, &mut full, &server)),
        Downloaded::Interrupted(_)
    ));
}

#[derive(Default)]
struct FakeInstaller {
    installed: RefCell<Vec<AgentVersion>>,
    rolled_back: Cell<usize>,
    fail_install: bool,
    fail_rollback: bool,
}

impl Installer for FakeInstaller {
    fn install(&mut self, m: &UpdateManifest) -> Result<(), String> {
        if self.fail_install {
            return Err("msi failed".into());
        }
        self.installed.borrow_mut().push(m.version);
        Ok(())
    }
    fn roll_back(&mut self) -> Result<(), String> {
        if self.fail_rollback {
            return Err("no cached package".into());
        }
        self.rolled_back.set(self.rolled_back.get() + 1);
        Ok(())
    }
}

#[test]
fn install_rehashes_and_commit_rolls_back_unhealthy_versions() {
    let f = fixture();
    let m = manifest(&f, "0.2.0");
    let mut staging = MemStaging {
        bytes: f.package.clone(),
        fail_write: false,
    };
    let mut inst = FakeInstaller::default();
    install(&m, &mut staging, &mut inst).unwrap();
    assert_eq!(*inst.installed.borrow(), vec![v("0.2.0")]);
    // Swapped after verification.
    staging.bytes[0] ^= 1;
    assert_eq!(
        install(&m, &mut staging, &mut inst).unwrap_err().0,
        UpdateState::Failed
    );
    assert!(staging.is_empty());
    let mut failing = FakeInstaller {
        fail_install: true,
        ..FakeInstaller::default()
    };
    let mut staging = MemStaging {
        bytes: f.package.clone(),
        fail_write: false,
    };
    assert_eq!(
        install(&m, &mut staging, &mut failing),
        Err((UpdateState::Failed, "msi failed".to_owned()))
    );
    assert!(Unsupported.install(&m).is_err());
    assert!(Unsupported.roll_back().is_err());

    let policy = UpdatePolicy::default();
    let healthy = Health {
        running: true,
        checked_in: true,
        self_tests: true,
    };
    assert_eq!(
        commit(&policy, Duration::from_secs(30), healthy, &mut inst),
        Some((UpdateState::Succeeded, None))
    );
    let broken = Health {
        running: true,
        checked_in: true,
        self_tests: false,
    };
    assert_eq!(
        commit(&policy, Duration::from_secs(30), broken, &mut inst),
        None
    );
    let (state, why) = commit(&policy, Duration::from_secs(600), broken, &mut inst).unwrap();
    assert_eq!(state, UpdateState::RolledBack);
    assert_eq!(why.as_deref(), Some("self-tests failed"));
    assert_eq!(inst.rolled_back.get(), 1);
    let mut stuck = FakeInstaller {
        fail_rollback: true,
        ..FakeInstaller::default()
    };
    let (state, why) = commit(
        &policy,
        Duration::from_secs(601),
        Health::default(),
        &mut stuck,
    )
    .unwrap();
    assert_eq!(state, UpdateState::Failed);
    assert!(
        why.unwrap()
            .contains("not running, no check-in, self-tests failed")
    );
}

#[test]
fn a_canary_ring_of_ten_promotes_and_a_broken_build_rolls_back_everywhere() {
    // Simulated fleet: 10 canary devices at 100% of the canary rollout.
    let f = fixture();
    let m = manifest(&f, "0.2.0");
    let signed = SignedManifest::sign(&m, &f.signer, &[f.kid]).unwrap();
    let policy = auto();
    for broken in [false, true] {
        let mut rolled = 0;
        for n in 0..10 {
            let input = PlanInput {
                offer: &offer("0.2.0", 100),
                requested: false,
                device: device(n),
                running: v("0.1.0"),
                arch: Some(Arch::X86_64),
                pointer: Some(f.pointer),
                root: &f.root,
                manifest: &signed,
                previous: None,
                downgrade_authorised: false,
                now: ts(60),
            };
            let m = plan(&policy, &state(), &input).unwrap().unwrap();
            let mut staging = MemStaging::default();
            let server = Server {
                package: f.package.clone(),
                chunk: 4096,
                fail_at: Cell::new(None),
                calls: Cell::new(0),
                overflow: false,
            };
            assert_eq!(
                block_on(download(&m, &mut staging, &server)),
                Downloaded::Verified
            );
            let mut inst = FakeInstaller::default();
            install(&m, &mut staging, &mut inst).unwrap();
            let health = Health {
                running: true,
                checked_in: true,
                self_tests: !broken,
            };
            let (state, _) = commit(&policy, policy.commit_timeout, health, &mut inst).unwrap();
            if state == UpdateState::RolledBack {
                rolled += 1;
            } else {
                assert_eq!(state, UpdateState::Succeeded);
            }
        }
        assert_eq!(rolled, if broken { 10 } else { 0 });
    }
}

#[test]
fn plans_refuse_a_replayed_older_or_different_manifest() {
    let f = fixture();
    let first = manifest(&f, "0.2.0");
    let signed = SignedManifest::sign(&first, &f.signer, &[f.kid]).unwrap();
    let input = |manifest: &SignedManifest, previous| {
        plan(
            &auto(),
            &state(),
            &PlanInput {
                offer: &offer("0.2.0", 100),
                requested: false,
                device: device(1),
                running: v("0.1.0"),
                arch: Some(Arch::X86_64),
                pointer: Some(f.pointer),
                root: &f.root,
                manifest,
                previous,
                downgrade_authorised: false,
                now: ts(60),
            },
        )
    };
    let m = input(&signed, None).unwrap().unwrap();
    let accepted = signed.accepted(&m);
    // The same manifest again goes ahead (a retry).
    assert!(input(&signed, Some(accepted)).unwrap().is_some());
    // A re-signed manifest with a higher version goes ahead.
    let mut later = first.clone();
    later.manifest_version = 2;
    let later = SignedManifest::sign(&later, &f.signer, &[f.kid]).unwrap();
    let m2 = input(&later, Some(accepted)).unwrap().unwrap();
    let accepted2 = later.accepted(&m2);
    // The first one replayed after it is a rollback.
    assert_eq!(
        input(&signed, Some(accepted2)),
        Err(Blocked::Refused(UpdateError::Rollback))
    );
    // A different manifest reusing an accepted version is refused.
    let mut other = first;
    other.requires_reboot = true;
    let other = SignedManifest::sign(&other, &f.signer, &[f.kid]).unwrap();
    assert_eq!(
        input(&other, Some(accepted)),
        Err(Blocked::Refused(UpdateError::Equivocation))
    );
}

// ---------------------------------------------------------------------------
// Extended #66 tests: helper runner, watchdog, snapshot/restore, hooks,
// power-loss recovery, Authenticode pinning, policy delivery, external update
// detection & blocking, 20-entry local history ring, and UpdateManager flow.
// ---------------------------------------------------------------------------

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "palisade-update-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Deterministic thread-safe test clock + waiter pair that advances monotonic
/// & UTC time instantaneously on every `sleep` call without wall-clock delays.
#[derive(Clone)]
struct StepClock {
    utc: std::sync::Arc<std::sync::atomic::AtomicI64>,
    mono: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl StepClock {
    fn new(start_utc_secs: i64) -> Self {
        Self {
            utc: std::sync::Arc::new(std::sync::atomic::AtomicI64::new(
                start_utc_secs * 1_000_000,
            )),
            mono: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1_000_000)),
        }
    }

    fn advance(&self, d: Duration) {
        use std::sync::atomic::Ordering;
        let micros = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        self.mono.fetch_add(micros, Ordering::Relaxed);
        self.utc
            .fetch_add(i64::try_from(micros).unwrap_or(i64::MAX), Ordering::Relaxed);
    }
}

impl palisade_core::platform::Clock for StepClock {
    fn now_utc(&self) -> palisade_core::platform::UtcTime {
        palisade_core::platform::UtcTime(self.utc.load(std::sync::atomic::Ordering::Relaxed))
    }
    fn monotonic(&self) -> palisade_core::platform::MonotonicTime {
        palisade_core::platform::MonotonicTime(self.mono.load(std::sync::atomic::Ordering::Relaxed))
    }
}

impl Waiter for StepClock {
    fn sleep(&mut self, duration: Duration) {
        self.advance(duration);
    }
}

struct MockServices {
    running: bool,
    watchdog_running: bool,
    installed: Option<AgentVersion>,
    unlocked_tokens: Vec<String>,
    fail_unlock: bool,
    fail_stop: bool,
    fail_start_version: Option<AgentVersion>,
    ops_log: Vec<String>,
}

impl MockServices {
    fn new(version: AgentVersion) -> Self {
        Self {
            running: true,
            watchdog_running: true,
            installed: Some(version),
            unlocked_tokens: Vec::new(),
            fail_unlock: false,
            fail_stop: false,
            fail_start_version: None,
            ops_log: Vec::new(),
        }
    }
}

impl ServiceOps for MockServices {
    fn unlock_for_update(&mut self, token: &str) -> Result<(), String> {
        self.ops_log.push(format!("unlock:{token}"));
        if self.fail_unlock {
            return Err("invalid unlock token".into());
        }
        self.unlocked_tokens.push(token.to_owned());
        Ok(())
    }

    fn stop_service(&mut self, service_name: &str, _timeout: Duration) -> Result<(), String> {
        self.ops_log.push(format!("stop:{service_name}"));
        if service_name == AGENT_SERVICE {
            if self.fail_stop {
                return Err("access denied".into());
            }
            self.running = false;
        } else if service_name == WATCHDOG_SERVICE {
            self.watchdog_running = false;
        }
        Ok(())
    }

    fn start_service(&mut self, service_name: &str, _timeout: Duration) -> Result<(), String> {
        self.ops_log.push(format!("start:{service_name}"));
        if service_name == AGENT_SERVICE {
            if self.fail_start_version == self.installed {
                return Err("service crashed during start".into());
            }
            self.running = true;
        } else if service_name == WATCHDOG_SERVICE {
            self.watchdog_running = true;
        }
        Ok(())
    }

    fn is_running(&self, service_name: &str) -> Result<bool, String> {
        Ok(match service_name {
            AGENT_SERVICE => self.running,
            WATCHDOG_SERVICE => self.watchdog_running,
            _ => false,
        })
    }

    fn installed_version(&self) -> Option<AgentVersion> {
        self.installed
    }
}

struct MockMsi {
    /// Target version installed on `MajorUpgrade`, and previous version installed on `Reinstall`.
    upgrade_version: AgentVersion,
    rollback_version: AgentVersion,
    /// Shared handle so MSI install can mutate the host's installed version and simulate
    /// store mutation by the new version.
    installed_version_sink: std::sync::Arc<std::sync::Mutex<Option<AgentVersion>>>,
    upgrade_exit: MsiExitCode,
    rollback_exit: MsiExitCode,
    calls: Vec<(std::path::PathBuf, MsiInstallMode)>,
    /// Optional store file to mutate on upgrade to prove rollback restores pre-update snapshot.
    corrupt_store_file: Option<(std::path::PathBuf, Vec<u8>)>,
}

impl MsiRunner for MockMsi {
    fn run_msi(
        &mut self,
        msi_path: &std::path::Path,
        mode: MsiInstallMode,
        _timeout: Duration,
    ) -> Result<MsiExitCode, String> {
        self.calls.push((msi_path.to_path_buf(), mode));
        match mode {
            MsiInstallMode::MajorUpgrade => {
                if self.upgrade_exit.is_success() {
                    *self.installed_version_sink.lock().unwrap() = Some(self.upgrade_version);
                    if let Some((path, data)) = &self.corrupt_store_file {
                        std::fs::write(path, data).unwrap();
                    }
                }
                Ok(self.upgrade_exit)
            }
            MsiInstallMode::Reinstall | MsiInstallMode::Recovery(_) => {
                if self.rollback_exit.is_success() {
                    *self.installed_version_sink.lock().unwrap() = Some(self.rollback_version);
                }
                Ok(self.rollback_exit)
            }
        }
    }
}

/// Service controller sharing installed version state with [`MockMsi`].
struct LinkedServices {
    recovery: Option<std::rc::Rc<RecoveryFixture>>,
    inner: MockServices,
    installed: std::sync::Arc<std::sync::Mutex<Option<AgentVersion>>>,
}

impl LinkedServices {
    fn new(
        version: AgentVersion,
    ) -> (Self, std::sync::Arc<std::sync::Mutex<Option<AgentVersion>>>) {
        let installed = std::sync::Arc::new(std::sync::Mutex::new(Some(version)));
        (
            Self {
                recovery: None,
                inner: MockServices::new(version),
                installed: std::sync::Arc::clone(&installed),
            },
            installed,
        )
    }
}

impl ServiceOps for LinkedServices {
    fn matches_installed_msi(&self, msi: &authenticode::RecoveryMsi) -> bool {
        self.installed_version()
            .is_some_and(|v| ReleaseVerifier::identity(v) == *msi)
    }
    fn redeem_recovery(
        &self,
        dir: &Path,
        rollout: Uuid7,
        scope: &palisade_proto::pki::unlock::recovery::RecoveryScope,
        journal: crate::tamper::state::JournalRecovery,
    ) -> Result<(), String> {
        self.recovery
            .as_ref()
            .unwrap()
            .redeem(dir, rollout, scope, journal)
    }
    fn unlock_for_update(&mut self, token: &str) -> Result<(), String> {
        self.inner.unlock_for_update(token)
    }
    fn stop_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String> {
        self.inner.stop_service(service_name, timeout)
    }
    fn start_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String> {
        self.inner.installed = *self.installed.lock().unwrap();
        self.inner.start_service(service_name, timeout)
    }
    fn is_running(&self, service_name: &str) -> Result<bool, String> {
        self.inner.is_running(service_name)
    }
    fn installed_version(&self) -> Option<AgentVersion> {
        *self.installed.lock().unwrap()
    }
}

struct MockProbe {
    polls: usize,
    healthy_after_poll: Option<usize>,
    unhealthy_state: Health,
}

impl CommitProbe for MockProbe {
    fn probe(&mut self, _expected: AgentVersion, _installed_at: Timestamp) -> Health {
        self.polls += 1;
        if self
            .healthy_after_poll
            .is_some_and(|threshold| self.polls >= threshold)
        {
            Health {
                running: true,
                checked_in: true,
                self_tests: true,
            }
        } else {
            self.unhealthy_state
        }
    }
}

struct StubVerifier {
    result: Result<VerifiedPackage, PackageSignatureError>,
}

impl StubVerifier {
    fn ok() -> Self {
        Self {
            result: Ok(VerifiedPackage {
                recovery_msi: None,
                publisher_cn: "Palisade Project".to_owned(),
                signer_spki_sha256: "a".repeat(64),
                os_verified: false,
            }),
        }
    }

    fn err(e: PackageSignatureError) -> Self {
        Self { result: Err(e) }
    }
}

impl PackageVerifier for StubVerifier {
    fn verify_package(
        &self,
        _path: &std::path::Path,
        pin: &PublisherPin,
    ) -> Result<VerifiedPackage, PackageSignatureError> {
        if !pin.is_configured() {
            return Err(PackageSignatureError::PinNotConfigured);
        }
        self.result.clone()
    }
}

struct RecordingHook {
    name: &'static str,
    log: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    fail_pre: bool,
}

impl UpdateHook for RecordingHook {
    fn name(&self) -> &'static str {
        self.name
    }

    fn pre_update(&self, _ctx: &HookContext) -> Result<(), HookError> {
        self.log.lock().unwrap().push(format!("pre:{}", self.name));
        if self.fail_pre {
            return Err(HookError::new(self.name, "driver busy"));
        }
        Ok(())
    }

    fn post_update(&self, _ctx: &HookContext, outcome: HookOutcome) -> Result<(), HookError> {
        self.log
            .lock()
            .unwrap()
            .push(format!("post:{}:{outcome:?}", self.name));
        Ok(())
    }
}

fn seed_store(data_dir: &std::path::Path) {
    std::fs::create_dir_all(data_dir.join("policy")).unwrap();
    std::fs::create_dir_all(data_dir.join("record")).unwrap();
    std::fs::write(data_dir.join("policy/active.bundle"), b"policy-v1-bytes").unwrap();
    std::fs::write(data_dir.join("record/floor.bin"), b"floor-v1").unwrap();
    std::fs::write(
        data_dir.join(crate::comms::identity::IDENTITY_FILE),
        b"sealed-identity-v1",
    )
    .unwrap();
    std::fs::write(data_dir.join("tamper.state"), b"tamper-v1").unwrap();
}

fn make_helper_plan(
    data_dir: &std::path::Path,
    from: &str,
    to: &str,
    msi_bytes: &[u8],
    commit_timeout_secs: u32,
) -> HelperPlan {
    let staging_dir = RollbackCache::new(data_dir).staging_dir();
    std::fs::create_dir_all(&staging_dir).unwrap();
    let staged_msi = staging_dir.join(format!("palisade-{to}.msi"));
    std::fs::write(&staged_msi, msi_bytes).unwrap();
    let digests = PackageDigests::of(msi_bytes);
    HelperPlan {
        recovery_scope: None,
        data_dir: data_dir.to_path_buf(),
        from_version: v(from),
        to_version: v(to),
        rollback_manifest: release(from, Arch::current().unwrap(), b"msi-v0.1.0"),
        rollout: Some(offer(to, 100).rollout),
        staged_msi,
        expected_size: digests.size,
        expected_sha256: digests.sha256,
        expected_sha512: digests.sha512,
        publisher_cn: Some("Palisade Project".to_owned()),
        signer_spki_sha256: None,
        commit_timeout_secs,
        msi_timeout_secs: 300,
        install_mode: MsiInstallMode::MajorUpgrade,
        unlock_token_file: None,
        download_ms: 250,
    }
}

#[test]
fn helper_commits_healthy_update_with_unlock_hooks_and_snapshot_cleanup() {
    let dir = TempDir::new("helper-commit");
    seed_store(dir.path());
    let prev_msi = dir.path().join("prev-0.1.0.msi");
    std::fs::write(&prev_msi, b"msi-v0.1.0").unwrap();
    let cache = RollbackCache::new(dir.path());
    cache
        .cache_previous_msi(
            v("0.1.0"),
            &prev_msi,
            PackageDigests::of(b"msi-v0.1.0").sha256,
            ts(0),
        )
        .unwrap();

    let mut plan = make_helper_plan(dir.path(), "0.1.0", "0.2.0", b"msi-v0.2.0-payload", 600);
    let token_path = dir.path().join("update/unlock.tok");
    std::fs::write(&token_path, "UNLOCK-TOKEN-ABCDE\n").unwrap();
    plan.unlock_token_file = Some(token_path.clone());

    let (services, installed) = LinkedServices::new(v("0.1.0"));
    let msi = MockMsi {
        upgrade_version: v("0.2.0"),
        rollback_version: v("0.1.0"),
        installed_version_sink: installed,
        upgrade_exit: MsiExitCode::Success,
        rollback_exit: MsiExitCode::Success,
        calls: Vec::new(),
        corrupt_store_file: None,
    };
    let probe = MockProbe {
        polls: 0,
        healthy_after_poll: Some(3),
        unhealthy_state: Health {
            running: true,
            checked_in: false,
            self_tests: false,
        },
    };
    let clock = StepClock::new(1_800_000_000);
    let hook_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut hooks = HookChain::new();
    hooks.push(Box::new(EnforcementContinuityHook));
    hooks.push(Box::new(RecordingHook {
        name: "driver_order",
        log: std::sync::Arc::clone(&hook_log),
        fail_pre: false,
    }));

    let mut runner = UpdaterRunner::new(
        services,
        msi,
        probe,
        StubVerifier::ok(),
        clock.clone(),
        clock,
    )
    .with_hooks(hooks);
    let outcome = runner.apply(&plan);

    assert_eq!(outcome.state, UpdateState::Succeeded);
    assert_eq!(outcome.active_version, v("0.2.0"));
    assert!(matches!(outcome.event, UpdateEvent::UpdateSucceeded { .. }));
    assert_eq!(
        runner.services().inner.unlocked_tokens,
        vec!["UNLOCK-TOKEN-ABCDE"]
    );
    // Unlock token file was wiped and removed after reading.
    assert!(!token_path.exists());
    // Hook ran pre then post(Committed), and continuity marker was cleaned up.
    assert_eq!(
        *hook_log.lock().unwrap(),
        vec!["pre:driver_order", "post:driver_order:Committed"]
    );
    assert!(
        !dir.path()
            .join("update")
            .join(CONTINUITY_MARKER_FILE)
            .exists()
    );
    // Newly committed MSI replaced the single cached previous MSI; snapshot cleared.
    let cached = cache.previous_msi().unwrap().unwrap();
    assert_eq!(cached.version, v("0.2.0"));
    assert!(cache.load_snapshot().unwrap().is_none());
    // Local history recorded Succeeded + queued pending report.
    let hist = UpdateHistoryStore::in_dir(dir.path()).load().unwrap();
    assert_eq!(hist.entries.len(), 1);
    assert_eq!(hist.entries[0].state, UpdateState::Succeeded);
    assert_eq!(hist.last_known_version, Some(v("0.2.0")));
    assert_eq!(hist.pending_report.unwrap().state, UpdateState::Succeeded);
}

#[test]
fn broken_build_rolls_back_within_commit_timeout_and_restores_store_snapshot() {
    check_broken_build_rollback(MsiExitCode::Success);
}

#[test]
fn refused_rollback_msi_keeps_journal_and_snapshot_on_retry() {
    // WiX returns 1603 when its downgrade gate refuses the install.
    check_broken_build_rollback(MsiExitCode::Failed(1603));
}

#[test]
fn interrupted_installed_downgrade_reopens_journal_and_receipt() {
    check_broken_build_rollback(MsiExitCode::TimedOut);
}

fn check_broken_build_rollback(rollback_exit: MsiExitCode) {
    let dir = TempDir::new("helper-rollback");
    seed_store(dir.path());
    let prev_msi = dir.path().join("prev-0.1.0.msi");
    std::fs::write(&prev_msi, b"msi-v0.1.0").unwrap();
    let cache = RollbackCache::new(dir.path());
    cache
        .cache_previous_msi(
            v("0.1.0"),
            &prev_msi,
            PackageDigests::of(b"msi-v0.1.0").sha256,
            ts(0),
        )
        .unwrap();

    use palisade_proto::pki::unlock::recovery::{RecoveryScope, rollout_transaction};
    let candidate = b"msi-v0.2.0-broken";
    let mut plan = make_helper_plan(dir.path(), "0.1.0", "0.2.0", candidate, 600);
    let scope = RecoveryScope {
        transaction: rollout_transaction(plan.rollout.unwrap(), device(1)),
        arch: plan.rollback_manifest.arch,
        source: (&release("0.2.0", plan.rollback_manifest.arch, candidate)).into(),
        destination: (&plan.rollback_manifest).into(),
    };
    plan.recovery_scope = Some(scope);
    let (mut services, installed) = LinkedServices::new(v("0.1.0"));
    let clock = StepClock::new(1_800_000_000);
    // seed_store's opaque v1 tamper fixture is not valid live protected state.
    std::fs::remove_file(dir.path().join(crate::tamper::state::STATE_FILE)).unwrap();
    let fixture = std::rc::Rc::new(RecoveryFixture::new(dir.path(), &scope, clock.clone()));
    services.recovery = Some(fixture.clone());
    let mut gate_services = LinkedServices::new(plan.from_version).0;
    gate_services.installed = installed.clone();
    gate_services.recovery = Some(fixture.clone());
    let msi = MockMsi {
        upgrade_version: v("0.2.0"),
        rollback_version: v("0.1.0"),
        installed_version_sink: installed,
        upgrade_exit: MsiExitCode::Success,
        rollback_exit,
        calls: Vec::new(),
        // Simulate the broken v0.2.0 mutating the local policy bundle on disk!
        corrupt_store_file: Some((
            dir.path().join("policy/active.bundle"),
            b"corrupted-by-v0.2.0".to_vec(),
        )),
    };
    let probe = MockProbe {
        polls: 0,
        healthy_after_poll: None, // Never passes self-tests!
        unhealthy_state: Health {
            running: true,
            checked_in: true,
            self_tests: false,
        },
    };
    let msi = RecoveryInstaller {
        verifier: ReleaseVerifier,
        inner: msi,
        dir: dir.path().into(),
        services: gate_services,
    };
    let mut hooks = HookChain::new();
    hooks.push(Box::new(EnforcementContinuityHook));

    let mut runner = UpdaterRunner::new(
        services,
        msi,
        probe,
        ReleaseVerifier,
        clock.clone(),
        clock.clone(),
    )
    .with_hooks(hooks);
    let outcome = runner.apply(&plan);

    if !rollback_exit.is_success() {
        assert_eq!(outcome.state, UpdateState::Failed);
        assert_eq!(outcome.active_version, plan.to_version);
        assert_eq!(runner.msi().inner.calls.len(), 2);
        if rollback_exit == MsiExitCode::TimedOut {
            drop(runner);
            let (mut services, installed) = LinkedServices::new(plan.to_version);
            services.recovery = Some(fixture.clone());
            let mut gate = LinkedServices::new(plan.to_version).0;
            gate.installed = installed.clone();
            gate.recovery = Some(fixture);
            let msi = RecoveryInstaller {
                verifier: ReleaseVerifier,
                dir: dir.path().into(),
                services: gate,
                inner: MockMsi {
                    upgrade_version: plan.to_version,
                    rollback_version: plan.from_version,
                    installed_version_sink: installed,
                    upgrade_exit: MsiExitCode::Failed(1603),
                    rollback_exit: MsiExitCode::Success,
                    calls: vec![],
                    corrupt_store_file: None,
                },
            };
            let mut restarted = UpdaterRunner::new(
                services,
                msi,
                RecoveredServiceProbe {
                    clock: clock.clone(),
                    healthy: false,
                },
                ReleaseVerifier,
                clock.clone(),
                clock,
            );
            let outcome = restarted
                .recover_interrupted(dir.path(), DEFAULT_MSI_TIMEOUT)
                .unwrap()
                .unwrap();
            assert_eq!(outcome.state, UpdateState::RolledBack);
            assert_eq!(
                restarted.msi().inner.calls,
                [(
                    cache.previous_msi_path(),
                    MsiInstallMode::Recovery(scope.transaction)
                )]
            );
            assert!(
                TransactionJournal::in_dir(dir.path())
                    .load()
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                std::fs::read(dir.path().join("policy/active.bundle")).unwrap(),
                b"policy-v1-bytes"
            );
            return;
        }
        let err = runner
            .recover_interrupted(dir.path(), DEFAULT_MSI_TIMEOUT)
            .unwrap_err();
        assert!(err.to_string().contains("1603"));
        assert_eq!(
            runner.msi().inner.calls[2..],
            runner.msi().inner.calls[1..2]
        );
        let tx = TransactionJournal::in_dir(dir.path())
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(tx.recovery_scope, Some(scope));
        assert!(matches!(tx.phase, TransactionPhase::RollingBack { .. }));
        assert!(cache.load_snapshot().unwrap().is_some());
        assert_eq!(
            std::fs::read(dir.path().join("policy/active.bundle")).unwrap(),
            b"corrupted-by-v0.2.0"
        );
        let hist = UpdateHistoryStore::in_dir(dir.path()).load().unwrap();
        assert_eq!(hist.pending_report.unwrap().state, UpdateState::Failed);
        let journal = TransactionJournal::in_dir(dir.path());
        let gate = |id, path: &Path| {
            recovery::authorize(
                dir.path(),
                id,
                true,
                path,
                runner.services(),
                &ReleaseVerifier,
            )
        };
        let previous = cache.previous_msi_path();
        assert!(
            gate(scope.transaction, &previous).is_err(),
            "released helper lock"
        );
        {
            let _owner = journal.lock().unwrap();
            let receipt = dir.path().join("recovery-redemptions.sealed");
            let saved = receipt.with_extension("saved");
            std::fs::rename(&receipt, &saved).unwrap();
            assert!(
                gate(scope.transaction, &previous)
                    .unwrap_err()
                    .contains("missing helper recovery receipt")
            );
            assert!(!receipt.exists());
            std::fs::rename(saved, receipt).unwrap();
            assert!(
                gate(plan.rollout.unwrap(), &previous).is_err(),
                "wrong transaction"
            );
            assert!(
                gate(scope.transaction, &prev_msi).is_err(),
                "non-cached database"
            );
            let mut replay = tx.clone();
            replay.recovery_instance = Some([0; 16]);
            journal.save(&replay).unwrap();
            assert!(
                recovery::authorize(
                    dir.path(),
                    scope.transaction,
                    false,
                    &previous,
                    runner.services(),
                    &ReleaseVerifier
                )
                .is_err(),
                "a new journal for the same plan cannot reuse a consumed grant"
            );
            let mut inactive = tx.clone();
            inactive.phase = TransactionPhase::Committed;
            journal.save(&inactive).unwrap();
            assert!(
                gate(scope.transaction, &previous).is_err(),
                "terminal journal"
            );
            journal.save(&tx).unwrap();
            std::fs::write(&plan.staged_msi, b"different candidate").unwrap();
            assert!(
                gate(scope.transaction, &previous).is_err(),
                "different candidate MSI"
            );
            std::fs::write(&plan.staged_msi, candidate).unwrap();
            let original = std::fs::read(&previous).unwrap();
            std::fs::write(&previous, b"different destination").unwrap();
            assert!(
                gate(scope.transaction, &previous).is_err(),
                "different prior MSI"
            );
            std::fs::write(&previous, original).unwrap();
            // The installed verifier also checks expiry on a previously redeemed grant.
            clock.advance(Duration::from_secs(3600));
            assert!(
                gate(scope.transaction, &previous).is_err(),
                "expired approval"
            );
            clock
                .utc
                .store(ts(660).unix_micros(), std::sync::atomic::Ordering::Relaxed);
            assert!(gate(scope.transaction, &previous).is_ok());
        }
        // Retry after a delivered revocation must fail before another MSI launch.
        fixture.revoke(dir.path());
        let err = runner
            .recover_interrupted(dir.path(), DEFAULT_MSI_TIMEOUT)
            .unwrap_err();
        assert!(err.to_string().contains("rollback incomplete"));
        assert_eq!(runner.msi().inner.calls.len(), 3);
        assert_eq!(
            TransactionJournal::in_dir(dir.path()).load().unwrap(),
            Some(tx)
        );
        return;
    }

    assert_eq!(outcome.state, UpdateState::RolledBack);
    assert_eq!(outcome.active_version, v("0.1.0"));
    assert!(matches!(
        outcome.event,
        UpdateEvent::UpdateRolledBack { .. }
    ));
    assert!(
        outcome
            .reason
            .as_deref()
            .unwrap()
            .contains("self-tests failed")
    );
    assert!(runner.services().is_running(AGENT_SERVICE).unwrap());
    // The prior product installs as a scoped major downgrade after the failed upgrade.
    assert_eq!(runner.msi().inner.calls.len(), 2);
    assert_eq!(runner.msi().inner.calls[0].1, MsiInstallMode::MajorUpgrade);
    assert_eq!(
        runner.msi().inner.calls[1].1,
        MsiInstallMode::Recovery(scope.transaction)
    );
    assert_eq!(runner.msi().inner.calls[1].0, cache.previous_msi_path());
    // Store snapshot was restored byte-for-byte!
    assert_eq!(
        std::fs::read(dir.path().join("policy/active.bundle")).unwrap(),
        b"policy-v1-bytes"
    );
    // History and pending report record RolledBack.
    let hist = UpdateHistoryStore::in_dir(dir.path()).load().unwrap();
    assert_eq!(hist.entries.len(), 1);
    assert_eq!(hist.entries[0].state, UpdateState::RolledBack);
    assert_eq!(hist.last_known_version, Some(v("0.1.0")));
    assert_eq!(hist.pending_report.unwrap().state, UpdateState::RolledBack);
}

struct RecoveredServiceProbe {
    clock: StepClock,
    healthy: bool,
}

impl CommitProbe for RecoveredServiceProbe {
    fn probe(&mut self, _: AgentVersion, since: Timestamp) -> Health {
        assert_eq!(since, ts(20), "require evidence from the restarted service");
        self.clock.advance(Duration::from_secs(1));
        Health {
            running: true,
            checked_in: self.healthy,
            self_tests: self.healthy,
        }
    }
}

#[test]
fn power_loss_recovers_each_phase_or_retains_an_unverifiable_rollback() {
    let phases = [
        (
            "staging",
            TransactionPhase::Staging,
            Some(v("0.1.0")),
            false,
            v("0.1.0"),
            UpdateState::Failed,
        ),
        (
            "snapshotted",
            TransactionPhase::Snapshotted,
            Some(v("0.1.0")),
            false,
            v("0.1.0"),
            UpdateState::Failed,
        ),
        (
            "stopping",
            TransactionPhase::StoppingService,
            Some(v("0.1.0")),
            false,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "installing_unhealthy",
            TransactionPhase::Installing,
            None,
            false,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "installing_completed_healthy",
            TransactionPhase::Installing,
            Some(v("0.2.0")),
            true,
            v("0.2.0"),
            UpdateState::Succeeded,
        ),
        (
            "installing_recovered_one_second_left",
            TransactionPhase::Installing,
            Some(v("0.2.0")),
            true,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "installing_recovered_after_window",
            TransactionPhase::Installing,
            Some(v("0.2.0")),
            true,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "legacy_install_without_signed_timeout",
            TransactionPhase::Installing,
            Some(v("0.2.0")),
            true,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "probe_finishes_at_deadline",
            TransactionPhase::VerifyingCommit {
                installed_at: ts(-159),
                commit_timeout_secs: 180,
            },
            Some(v("0.2.0")),
            true,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "verifying_healthy",
            TransactionPhase::VerifyingCommit {
                installed_at: ts(10),
                commit_timeout_secs: 600,
            },
            Some(v("0.2.0")),
            true,
            v("0.2.0"),
            UpdateState::Succeeded,
        ),
        (
            "verifying_expired_healthy",
            TransactionPhase::VerifyingCommit {
                installed_at: ts(-160),
                commit_timeout_secs: 180,
            },
            Some(v("0.2.0")),
            true,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "verifying_unhealthy",
            TransactionPhase::VerifyingCommit {
                installed_at: ts(10),
                commit_timeout_secs: 600,
            },
            Some(v("0.2.0")),
            false,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
        (
            "rolling_back",
            TransactionPhase::RollingBack {
                reason: "prior timeout".into(),
            },
            None,
            false,
            v("0.1.0"),
            UpdateState::RolledBack,
        ),
    ];

    for (label, phase, installed_after_crash, n_plus_1_healthy, want_version, want_state) in phases
    {
        let dir = TempDir::new(&format!("power-loss-{label}"));
        seed_store(dir.path());
        let cache = RollbackCache::new(dir.path());
        let prev_msi = dir.path().join("prev-0.1.0.msi");
        std::fs::write(&prev_msi, b"msi-v0.1.0").unwrap();
        cache
            .cache_previous_msi(
                v("0.1.0"),
                &prev_msi,
                PackageDigests::of(b"msi-v0.1.0").sha256,
                ts(0),
            )
            .unwrap();
        std::fs::remove_file(dir.path().join(crate::tamper::state::STATE_FILE)).unwrap();
        cache.take_snapshot(v("0.1.0"), ts(1)).unwrap();

        let staged = cache.staging_dir().join("palisade-0.2.0.msi");
        std::fs::create_dir_all(cache.staging_dir()).unwrap();
        std::fs::write(&staged, b"msi-v0.2.0").unwrap();

        let clock = StepClock::new(1_800_000_020);
        let rollout = offer("0.2.0", 100).rollout;
        let prior = release("0.1.0", Arch::current().unwrap(), b"msi-v0.1.0");
        let scope = (label != "legacy_install_without_signed_timeout")
            .then(|| installed_recovery::trial_scope(&prior, b"msi-v0.2.0", rollout));
        let tx = UpdateTransaction {
            recovery_instance: Some([17; 16]),
            publisher_pin: Some(PublisherPin::by_cn("Palisade Project")),
            recovery_scope: scope,
            from_version: v("0.1.0"),
            to_version: v("0.2.0"),
            rollout: Some(rollout),
            staged_msi: staged,
            rollback_manifest: Some(prior),
            package_sha256: PackageDigests::of(b"msi-v0.2.0").sha256,
            started_at: match label {
                "installing_recovered_after_window" => ts(-580),
                "installing_recovered_one_second_left" => ts(-579),
                _ => ts(2),
            },
            commit_timeout_secs: (label != "legacy_install_without_signed_timeout").then_some(600),
            phase,
        };
        TransactionJournal::in_dir(dir.path()).save(&tx).unwrap();

        // Simulate host reboot: service is stopped until recovery runs.
        let (mut services, installed) = LinkedServices::new(v("0.1.0"));
        services.inner.running = false;
        services.recovery =
            scope.map(|s| std::rc::Rc::new(RecoveryFixture::new(dir.path(), &s, clock.clone())));
        *installed.lock().unwrap() = installed_after_crash;
        let msi = MockMsi {
            upgrade_version: v("0.2.0"),
            rollback_version: v("0.1.0"),
            installed_version_sink: installed,
            upgrade_exit: MsiExitCode::Success,
            rollback_exit: MsiExitCode::Success,
            calls: Vec::new(),
            corrupt_store_file: None,
        };
        let probe = RecoveredServiceProbe {
            clock: clock.clone(),
            healthy: n_plus_1_healthy,
        };
        let elapsed = clock.clone();
        let mut runner =
            UpdaterRunner::new(services, msi, probe, ReleaseVerifier, clock.clone(), clock);

        if label == "rolling_back" {
            // Even a consistent cache cannot replace the release bound to this journal.
            let other = dir.path().join("other.msi");
            let bytes = b"another build of the same version";
            std::fs::write(&other, bytes).unwrap();
            cache
                .cache_previous_msi(
                    tx.from_version,
                    &other,
                    PackageDigests::of(bytes).sha256,
                    ts(3),
                )
                .unwrap();
            let err = runner
                .recover_interrupted(dir.path(), DEFAULT_MSI_TIMEOUT)
                .unwrap_err();
            assert!(err.to_string().contains("differs from signed release"));
            assert!(runner.msi().calls.is_empty());
            assert!(cache.load_snapshot().unwrap().is_some());
            cache
                .cache_previous_msi(
                    tx.from_version,
                    &prev_msi,
                    PackageDigests::of(b"msi-v0.1.0").sha256,
                    ts(4),
                )
                .unwrap();
        }
        if installed_after_crash.is_none() || scope.is_none() {
            let error = runner
                .recover_interrupted(dir.path(), DEFAULT_MSI_TIMEOUT)
                .unwrap_err();
            assert!(
                error.to_string().contains(if scope.is_none() {
                    "unsupported recovery"
                } else {
                    "installed candidate differs"
                }),
                "{label}: {error}"
            );
            assert!(runner.msi().calls.is_empty());
            assert!(cache.load_snapshot().unwrap().is_some());
            assert!(matches!(
                TransactionJournal::in_dir(dir.path())
                    .load()
                    .unwrap()
                    .unwrap()
                    .phase,
                TransactionPhase::RollingBack { .. }
            ));
            continue;
        }
        let outcome = runner
            .recover_interrupted(dir.path(), DEFAULT_MSI_TIMEOUT)
            .unwrap()
            .expect("incomplete transaction must be recovered");
        let waited = elapsed.mono.load(std::sync::atomic::Ordering::Relaxed) - 1_000_000;
        if label == "verifying_unhealthy" {
            assert_eq!(
                waited, 590_000_000,
                "resume with only the original remaining budget"
            );
        } else if label == "verifying_expired_healthy" {
            assert_eq!(waited, 0, "never reopen an expired window");
        }
        assert_eq!(outcome.active_version, want_version, "{label}");
        assert_eq!(outcome.state, want_state, "{label}");
        // Invariant: NEVER left with no running agent!
        assert!(
            runner.services().is_running(AGENT_SERVICE).unwrap(),
            "{label}: agent must be running after recovery"
        );
        // Journal cleared after recovery.
        assert!(
            TransactionJournal::in_dir(dir.path())
                .load()
                .unwrap()
                .is_none(),
            "{label}"
        );
    }
}

#[test]
fn tampered_package_and_bad_authenticode_are_refused_before_install() {
    let dir = TempDir::new("tampered-pkg");
    seed_store(dir.path());
    let plan = make_helper_plan(dir.path(), "0.1.0", "0.2.0", b"legit-msi-bytes", 600);

    // 1. Staged file swapped between download verification and helper launch (T-update-04).
    std::fs::write(&plan.staged_msi, b"tampered-msi-bytes").unwrap();
    let (services, installed) = LinkedServices::new(v("0.1.0"));
    let msi = MockMsi {
        upgrade_version: v("0.2.0"),
        rollback_version: v("0.1.0"),
        installed_version_sink: installed,
        upgrade_exit: MsiExitCode::Success,
        rollback_exit: MsiExitCode::Success,
        calls: Vec::new(),
        corrupt_store_file: None,
    };
    let clock = StepClock::new(1_800_000_000);
    let mut runner = UpdaterRunner::new(
        services,
        msi,
        MockProbe {
            polls: 0,
            healthy_after_poll: Some(1),
            unhealthy_state: Health::default(),
        },
        StubVerifier::ok(),
        clock.clone(),
        clock,
    );
    let outcome = runner.apply(&plan);
    assert_eq!(outcome.state, UpdateState::Failed);
    assert!(
        runner.msi().calls.is_empty(),
        "msiexec must never run on tampered package"
    );
    assert!(
        !plan.staged_msi.exists(),
        "tampered staged package must be deleted"
    );

    // Even a valid candidate cannot start when its rollback MSI is missing,
    // truncated, or replaced together with otherwise consistent cache metadata.
    std::fs::write(&plan.staged_msi, b"legit-msi-bytes").unwrap();
    let cache = RollbackCache::new(dir.path());
    let source = dir.path().join("old.msi");
    for invalid in [
        None,
        Some(b"short".as_slice()),
        Some(b"msi-v9.9.9".as_slice()),
    ] {
        if let Some(bytes) = invalid {
            std::fs::write(&source, bytes).unwrap();
            cache
                .cache_previous_msi(
                    plan.from_version,
                    &source,
                    PackageDigests::of(bytes).sha256,
                    ts(0),
                )
                .unwrap();
        }
        let failed = runner.apply(&plan);
        assert_eq!(failed.state, UpdateState::Failed);
        assert!(failed.reason.unwrap().contains("rollback preflight"));
        assert!(runner.services().inner.ops_log.is_empty());
        assert!(runner.msi().calls.is_empty());
        assert!(cache.load_snapshot().unwrap().is_none());
    }

    // 2. Publisher pin mismatch refused by PackageVerifier before install (T-update-01/09).
    let plan2 = make_helper_plan(dir.path(), "0.1.0", "0.2.0", b"wrong-signer-msi", 600);
    let (services2, installed2) = LinkedServices::new(v("0.1.0"));
    let msi2 = MockMsi {
        upgrade_version: v("0.2.0"),
        rollback_version: v("0.1.0"),
        installed_version_sink: installed2,
        upgrade_exit: MsiExitCode::Success,
        rollback_exit: MsiExitCode::Success,
        calls: Vec::new(),
        corrupt_store_file: None,
    };
    let clock2 = StepClock::new(1_800_000_000);
    let mut runner2 = UpdaterRunner::new(
        services2,
        msi2,
        MockProbe {
            polls: 0,
            healthy_after_poll: Some(1),
            unhealthy_state: Health::default(),
        },
        StubVerifier::err(PackageSignatureError::PublisherMismatch {
            expected: "Palisade Project".into(),
            actual: "Untrusted Corp".into(),
        }),
        clock2.clone(),
        clock2,
    );
    let outcome2 = runner2.apply(&plan2);
    assert_eq!(outcome2.state, UpdateState::Failed);
    assert!(runner2.msi().calls.is_empty());
    assert!(
        outcome2
            .reason
            .as_deref()
            .unwrap()
            .contains("does not match pinned")
    );

    // 3. Real FileidMsiVerifier refuses non-MSI bytes and unconfigured pin.
    let bad_file = dir.path().join("not-an.msi");
    std::fs::write(&bad_file, b"plain text not an msi").unwrap();
    assert!(matches!(
        FileidMsiVerifier.verify_package(&bad_file, &PublisherPin::by_cn("Palisade Project")),
        Err(PackageSignatureError::NotMsi(_))
    ));
    let empty_pin = PublisherPin {
        publisher_cn: None,
        signer_spki_sha256: None,
        require_sha2: true,
    };
    assert_eq!(
        FileidMsiVerifier.verify_package(&bad_file, &empty_pin),
        Err(PackageSignatureError::PinNotConfigured)
    );
}

#[test]
fn policy_delivery_enforces_pinned_version_windows_adoption_delay_and_downgrade() {
    use palisade_policy::model::{
        UpdateMode, UpdateRestartPolicy, UpdateSettings, UpdateTarget, UpdateWindow,
    };
    use palisade_policy::scope::Weekday;

    let f = fixture();
    let m = manifest(&f, "0.2.0");
    let signed = SignedManifest::sign(&m, &f.signer, &[f.kid]).unwrap();
    let st = state(); // day 2 (Wed), hour 3

    // Pinned to 0.3.0 refuses offer for 0.2.0.
    let settings = UpdateSettings {
        mode: UpdateMode::Auto,
        target: UpdateTarget::Pinned {
            pinned_version: "0.3.0".into(),
        },
        window: vec![UpdateWindow {
            days: vec![Weekday::Wed],
            start_hour: 1,
            end_hour: 5,
        }],
        max_concurrent_pct: 20,
        max_per_hour: 50,
        allow_downgrade: false,
        restart_policy: UpdateRestartPolicy::ForceInWindow,
        block_external_updates: true,
        commit_timeout_secs: 900,
        min_battery_pct: 40,
    };
    let policy = UpdatePolicy::from_settings(&settings);
    assert_eq!(policy.commit_timeout, Duration::from_secs(900));
    assert_eq!(policy.restart_policy, RestartPolicy::ForceInWindow);
    assert!(policy.block_external_updates);
    assert_eq!(
        run_plan(
            &policy,
            &st,
            &f,
            &signed,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            Some(f.pointer)
        ),
        Err(Blocked::NotTargetVersion {
            pinned: v("0.3.0"),
            offered: v("0.2.0"),
        })
    );

    // Pinned to 0.2.0 allows 0.2.0 inside Wednesday 01:00-05:00, blocks outside window.
    let pinned_ok = UpdatePolicy {
        target: Target::Pinned(v("0.2.0")),
        ..policy.clone()
    };
    assert!(
        run_plan(
            &pinned_ok,
            &st,
            &f,
            &signed,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            Some(f.pointer)
        )
        .unwrap()
        .is_some()
    );
    assert_eq!(
        run_plan(
            &pinned_ok,
            &DeviceState {
                local_time: Some((2, 12)),
                ..st
            },
            &f,
            &signed,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            Some(f.pointer)
        ),
        Err(Blocked::OutsideWindow)
    );

    // Adoption delay blocks until issued_at + adoption_delay_days elapses.
    let delayed = UpdatePolicy::from_settings(&UpdateSettings {
        mode: UpdateMode::Auto,
        target: UpdateTarget::Latest {
            adoption_delay_days: 3,
        },
        ..UpdateSettings::default()
    });
    assert_eq!(
        run_plan(
            &delayed,
            &st,
            &f,
            &signed,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            Some(f.pointer)
        ),
        Err(Blocked::AdoptionDelay)
    );
    // Once 3 days have elapsed (manifest issued at ts(0), expires extended), allowed.
    let mut long_m = manifest(&f, "0.2.0");
    long_m.expires_at = ts(10 * 86_400);
    let long_signed = SignedManifest::sign(&long_m, &f.signer, &[f.kid]).unwrap();
    let after_delay = PlanInput {
        offer: &offer("0.2.0", 100),
        requested: false,
        device: device(1),
        running: v("0.1.0"),
        arch: Some(Arch::X86_64),
        pointer: Some(f.pointer),
        root: &f.root,
        manifest: &long_signed,
        previous: None,
        downgrade_authorised: false,
        now: ts(3 * 86_400 + 1),
    };
    assert!(plan(&delayed, &st, &after_delay).unwrap().is_some());

    // Downgrade requires BOTH policy.allow_downgrade AND verified downgrade token.
    let downgrade_input = PlanInput {
        offer: &offer("0.2.0", 100),
        requested: true,
        device: device(1),
        running: v("0.3.0"),
        arch: Some(Arch::X86_64),
        pointer: Some(f.pointer),
        root: &f.root,
        manifest: &signed,
        previous: None,
        downgrade_authorised: true,
        now: ts(60),
    };
    assert_eq!(
        plan(&auto(), &st, &downgrade_input),
        Err(Blocked::Refused(UpdateError::Downgrade))
    );
    let allow_down = UpdatePolicy {
        allow_downgrade: true,
        ..auto()
    };
    assert!(plan(&allow_down, &st, &downgrade_input).unwrap().is_some());
}

#[test]
fn external_update_detection_and_blocking_work_and_emit_events() {
    let dir = TempDir::new("external-update");
    let store = UpdateHistoryStore::in_dir(dir.path());

    // First startup seeds last_known_version (no external event).
    assert!(
        store
            .detect_external_update(v("0.1.0"), ts(0))
            .unwrap()
            .is_none()
    );
    // Same version on restart: no external event.
    assert!(
        store
            .detect_external_update(v("0.1.0"), ts(10))
            .unwrap()
            .is_none()
    );

    // Version jumps to 0.2.0 with no recorded Palisade self-update -> external detected!
    let ev = store
        .detect_external_update(v("0.2.0"), ts(20))
        .unwrap()
        .expect("external upgrade must be detected");
    assert_eq!(ev.previous_version, v("0.1.0"));
    assert_eq!(ev.running_version, v("0.2.0"));
    assert!(!ev.is_downgrade);
    let state = store.load().unwrap();
    assert_eq!(state.entries.len(), 1);
    assert_eq!(state.entries[0].source, UpdateSource::External);
    assert!(state.pending_report.is_some());

    // A recorded Palisade self-update to 0.3.0 is NOT flagged as external.
    store
        .record(
            LocalUpdateRecord {
                from_version: v("0.2.0"),
                to_version: v("0.3.0"),
                state: UpdateState::Succeeded,
                source: UpdateSource::SelfUpdate,
                started_at: ts(30),
                finished_at: ts(40),
                timings: UpdateTimings::default(),
                rollout: None,
                package_sha256: None,
                reason: None,
            },
            None,
        )
        .unwrap();
    assert!(
        store
            .detect_external_update(v("0.3.0"), ts(50))
            .unwrap()
            .is_none()
    );

    // External downgrade to 0.2.0 is detected with is_downgrade = true.
    let ev2 = store
        .detect_external_update(v("0.2.0"), ts(60))
        .unwrap()
        .expect("external downgrade must be detected");
    assert!(ev2.is_downgrade);

    // Enforcement of update.block_external_updates.
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let events_sink = std::sync::Arc::clone(&events);
    let clock = std::sync::Arc::new(StepClock::new(1_800_000_000));
    let mut mgr = UpdateManager::new(dir.path(), device(1), v("0.2.0"), clock).with_event_sink(
        std::sync::Arc::new(move |e| events_sink.lock().unwrap().push(e)),
    );
    // Default policy has block_external_updates = true.
    assert_eq!(
        mgr.check_external_update_gate(false, ts(70)),
        Err(ExternalUpdateBlocked)
    );
    assert_eq!(mgr.check_external_update_gate(true, ts(71)), Ok(()));
    assert!(matches!(
        events.lock().unwrap().as_slice(),
        [UpdateEvent::ExternalUpdateBlocked { .. }]
    ));

    // When policy disables block_external_updates, no token is needed.
    mgr.apply_policy(Some(&palisade_policy::model::UpdateSettings {
        block_external_updates: false,
        ..palisade_policy::model::UpdateSettings::default()
    }));
    assert_eq!(mgr.check_external_update_gate(false, ts(72)), Ok(()));
}

#[test]
fn local_update_history_ring_keeps_strictly_last_twenty_entries() {
    let dir = TempDir::new("history-ring");
    let store = UpdateHistoryStore::in_dir(dir.path());
    for i in 1u32..=25 {
        store
            .record(
                LocalUpdateRecord {
                    from_version: AgentVersion {
                        major: 0,
                        minor: 1,
                        patch: i - 1,
                    },
                    to_version: AgentVersion {
                        major: 0,
                        minor: 1,
                        patch: i,
                    },
                    state: UpdateState::Succeeded,
                    source: UpdateSource::SelfUpdate,
                    started_at: ts(i64::from(i) * 10),
                    finished_at: ts(i64::from(i) * 10 + 5),
                    timings: UpdateTimings {
                        total_ms: 5_000,
                        download_ms: 1_000,
                        install_ms: 2_000,
                        commit_ms: 2_000,
                    },
                    rollout: None,
                    package_sha256: None,
                    reason: Some(format!("update #{i}")),
                },
                None,
            )
            .unwrap();
    }
    let loaded = store.load().unwrap();
    assert_eq!(loaded.entries.len(), MAX_LOCAL_HISTORY);
    assert_eq!(loaded.entries.front().unwrap().to_version, v("0.1.6"));
    assert_eq!(loaded.entries.back().unwrap().to_version, v("0.1.25"));
}

#[test]
fn hook_chain_aborts_in_reverse_and_snapshot_detects_tampering() {
    let dir = TempDir::new("hooks-and-snapshot");
    seed_store(dir.path());
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut chain = HookChain::new();
    chain.push(Box::new(RecordingHook {
        name: "h1",
        log: std::sync::Arc::clone(&log),
        fail_pre: false,
    }));
    chain.push(Box::new(RecordingHook {
        name: "h2",
        log: std::sync::Arc::clone(&log),
        fail_pre: false,
    }));
    chain.push(Box::new(RecordingHook {
        name: "h3",
        log: std::sync::Arc::clone(&log),
        fail_pre: true,
    }));
    let ctx = HookContext {
        from_version: v("0.1.0"),
        to_version: v("0.2.0"),
        data_dir: dir.path().to_path_buf(),
        package_path: dir.path().join("pkg.msi"),
        is_downgrade: false,
        now: ts(0),
    };
    let err = chain.run_pre_update(&ctx).unwrap_err();
    assert_eq!(err.hook, "h3");
    assert_eq!(
        *log.lock().unwrap(),
        vec![
            "pre:h1",
            "pre:h2",
            "pre:h3",
            "post:h2:Aborted",
            "post:h1:Aborted"
        ]
    );

    // Snapshot & tamper detection.
    let cache = RollbackCache::new(dir.path());
    cache.take_snapshot(v("0.1.0"), ts(1)).unwrap();
    // Write an extra file and corrupt existing file in data_dir.
    std::fs::write(dir.path().join("policy/extra.bundle"), b"extra").unwrap();
    std::fs::write(dir.path().join("policy/active.bundle"), b"mutated").unwrap();
    cache.restore_snapshot().unwrap();
    assert_eq!(
        std::fs::read(dir.path().join("policy/active.bundle")).unwrap(),
        b"policy-v1-bytes"
    );
    assert!(!dir.path().join("policy/extra.bundle").exists());

    // Tampering with snapshot payload causes restore_snapshot to refuse before writing.
    std::fs::write(
        cache.snapshot_dir().join("files/policy/active.bundle"),
        b"tampered-backup",
    )
    .unwrap();
    assert!(cache.restore_snapshot().is_err());

    // Helper staging copies executable and refuses path traversal run_id.
    let fake_exe = dir.path().join("palisade-updater");
    std::fs::write(&fake_exe, b"binary-bytes").unwrap();
    let staged = stage_helper_binary(dir.path(), &fake_exe, "run-01").unwrap();
    assert_eq!(std::fs::read(&staged).unwrap(), b"binary-bytes");
    assert!(stage_helper_binary(dir.path(), &fake_exe, "../escape").is_err());
}

#[test]
fn helper_launch_defers_when_window_closes_during_preparation() {
    let dir = TempDir::new("helper-window");
    let exe = dir.path().join("test-helper");
    std::fs::write(&exe, b"exit 0\n").unwrap();
    let arch = Arch::current().unwrap();
    let rollback = release("0.1.0", arch, b"msi-v0.1.0");
    let candidate = b"msi-v0.2.0";
    let target = release("0.2.0", arch, candidate);
    let staged = dir.path().join("candidate.msi");
    let prior = dir.path().join("installed.msi");
    std::fs::write(&staged, candidate).unwrap();
    std::fs::write(&prior, b"msi-v0.1.0").unwrap();
    RollbackCache::new(dir.path())
        .cache_previous_msi(rollback.version, &prior, rollback.sha256, ts(0))
        .unwrap();
    let mut launcher = HelperLauncherInstaller::new(
        dir.path(),
        exe,
        rollback.version,
        PublisherPin::by_cn("test"),
        600,
    )
    .with_staged_msi(staged);
    let offer = offer("0.2.0", 100);
    let scope = installed_recovery::trial_scope(&rollback, candidate, offer.rollout);
    launcher.set_offer_context(&offer, &rollback, Some(scope), Duration::from_secs(600), 0);
    // Model the closing instant immediately after the helper plan is ready.
    let plan = dir.path().join(format!(
        "update/runner/v0_2_0-{}/plan.json",
        std::process::id()
    ));
    let started = launcher
        .launch_in_window(&target, &|| !plan.exists(), &ReleaseVerifier)
        .unwrap();
    assert_eq!(HelperPlan::load(&plan).unwrap().to_version, target.version);
    assert!(!started, "helper spawned after window closed");
}

#[test]
fn update_manager_handles_offer_downloads_verifies_and_reports_via_transport() {
    struct FakeTransport {
        root: Vec<u8>,
        offered: AgentVersion,
        manifest: Vec<u8>,
        package: Vec<u8>,
        running_manifest: Vec<u8>,
        running_package: Vec<u8>,
    }

    impl UpdateTransport for FakeTransport {
        async fn fetch_root(&self) -> Result<Vec<u8>, String> {
            Ok(self.root.clone())
        }
        async fn fetch_manifest(
            &self,
            version: AgentVersion,
            arch: Arch,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(arch, Arch::X86_64);
            if version == self.offered {
                Ok(self.manifest.clone())
            } else if version == v("0.1.0") {
                Ok(self.running_manifest.clone())
            } else {
                Err("release manifest unavailable".into())
            }
        }
        async fn fetch_package_chunk(
            &self,
            version: AgentVersion,
            arch: Arch,
            offset: u64,
            max: usize,
        ) -> Result<Vec<u8>, String> {
            assert_eq!(arch, Arch::X86_64);
            let package = if version == v("0.1.0") {
                &self.running_package
            } else if version == self.offered {
                &self.package
            } else {
                return Err("release MSI unavailable".into());
            };
            let start = usize::try_from(offset).unwrap();
            let end = (start + max).min(package.len());
            Ok(package.get(start..end).unwrap_or_default().to_vec())
        }
    }

    struct FixedProbe(DeviceState);
    impl DeviceStateProbe for FixedProbe {
        fn probe(&self, _data_dir: &std::path::Path, _now: Timestamp) -> DeviceState {
            self.0
        }
    }

    #[derive(Default)]
    struct SyncInstaller(Option<(Uuid7, Duration)>);
    impl Installer for SyncInstaller {
        fn set_offer_context(
            &mut self,
            offer: &UpdateOffer,
            rollback: &UpdateManifest,
            recovery_scope: Option<palisade_proto::pki::unlock::recovery::RecoveryScope>,
            timeout: Duration,
            _: u64,
        ) {
            let scope = recovery_scope.unwrap();
            assert_eq!(scope.source.version, offer.version);
            assert_eq!(scope.destination, rollback.into());
            assert!(rollback.version < offer.version);
            assert_eq!(rollback.arch, Arch::X86_64);
            self.0 = Some((offer.rollout, timeout));
        }
        fn install(&mut self, _m: &UpdateManifest) -> Result<(), String> {
            assert_eq!(
                self.0,
                Some((offer("0.2.0", 100).rollout, Duration::from_secs(180)))
            );
            Ok(())
        }
        fn roll_back(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    let dir = TempDir::new("manager-offer");
    let f = fixture();
    let mut m = manifest(&f, "0.2.0");
    m.manifest_version = 2;
    let signed = SignedManifest::sign(&m, &f.signer, &[f.kid]).unwrap();
    let running_manifest = release("0.1.0", Arch::X86_64, b"initial-msi");
    let sign = |m: &UpdateManifest| {
        SignedManifest::sign(m, &f.signer, &[f.kid])
            .unwrap()
            .encode()
            .unwrap()
    };
    let mut transport = FakeTransport {
        offered: m.version,
        running_manifest: sign(&running_manifest),
        running_package: b"initial-msi".to_vec(),
        root: f.root.clone(),
        manifest: signed.encode().unwrap(),
        package: f.package.clone(),
    };
    let manager = |version| {
        let clock = std::sync::Arc::new(StepClock::new(1_800_000_000));
        UpdateManager::new(dir.path(), device(1), version, clock)
            .with_arch(Some(Arch::X86_64))
            .with_verifier(Box::new(StubVerifier::ok()))
            .with_installer(Box::new(SyncInstaller::default()))
            .with_device_probe(Box::new(FixedProbe(state())))
    };
    let mut mgr = manager(v("0.1.0"));

    // A root the server got wrong once is fetched again, not kept.
    transport.root = b"not the pinned root".to_vec();
    mgr.set_admin_requested(true);
    let wrong_root =
        block_on(mgr.handle_offer(&offer("0.2.0", 100), &transport, Some(f.pointer), ts(60)))
            .unwrap();
    assert_eq!(wrong_root.state, UpdateState::Failed);
    mgr.set_admin_requested(false);
    transport.root = f.root.clone();

    // Default policy is Manual -> offer without admin request is Blocked.
    let rep1 =
        block_on(mgr.handle_offer(&offer("0.2.0", 100), &transport, Some(f.pointer), ts(60)))
            .expect("blocked report");
    assert_eq!(rep1.state, UpdateState::Blocked);

    // Policy switches to Auto -> offer downloads, verifies Authenticode, and starts install.
    let policy = palisade_policy::model::UpdateSettings {
        mode: palisade_policy::model::UpdateMode::Auto,
        commit_timeout_secs: 180,
        ..Default::default()
    };
    mgr.apply_policy(Some(&policy));
    let cache = RollbackCache::new(dir.path());
    assert!(!cache.previous_msi_path().exists());
    let untrusted = fixture();
    let forged = SignedManifest::sign(&running_manifest, &untrusted.signer, &[untrusted.kid])
        .unwrap()
        .encode()
        .unwrap();
    for (envelope, package, reason) in [
        (vec![], b"initial-msi".as_slice(), "rollback preflight"),
        (forged, b"initial-msi", "signature"),
        (sign(&m), b"initial-msi", "version"),
        (
            sign(&release("0.1.0", Arch::Aarch64, b"initial-msi")),
            b"initial-msi",
            "architecture",
        ),
        (sign(&running_manifest), b"initial-msx", "digest"),
        (sign(&running_manifest), b"initial", "interrupted"),
    ] {
        transport.running_manifest = envelope;
        transport.running_package = package.to_vec();
        let report =
            block_on(mgr.handle_offer(&offer("0.2.0", 100), &transport, Some(f.pointer), ts(60)))
                .unwrap();
        assert_eq!(report.state, UpdateState::Blocked);
        assert!(report.reason.unwrap().as_str().contains(reason));
        assert!(!cache.previous_msi_path().exists());
        assert!(!cache.staging_dir().join("palisade-0.2.0.msi").exists());
    }
    transport.running_manifest = sign(&running_manifest);
    transport.running_package = b"initial-msi".to_vec();
    mgr = mgr.with_verifier(Box::new(StubVerifier::err(
        PackageSignatureError::PublisherMismatch {
            expected: "Palisade Project".into(),
            actual: "Other".into(),
        },
    )));
    let rejected =
        block_on(mgr.handle_offer(&offer("0.2.0", 100), &transport, Some(f.pointer), ts(60)))
            .unwrap();
    assert_eq!(rejected.state, UpdateState::Blocked);
    assert!(rejected.reason.unwrap().as_str().contains("pinned"));
    assert!(!cache.previous_msi_path().exists());
    mgr = mgr.with_verifier(Box::new(StubVerifier::ok()));
    let rep2 =
        block_on(mgr.handle_offer(&offer("0.2.0", 100), &transport, Some(f.pointer), ts(60)))
            .expect("installing report");
    assert_eq!(rep2.state, UpdateState::Installing);
    assert_eq!(
        std::fs::read(cache.previous_msi_path()).unwrap(),
        b"initial-msi"
    );
    assert_eq!(
        mgr.history().load().unwrap().last_accepted(),
        Some(signed.accepted(&m))
    );
    assert_eq!(mgr.pending_report(), Some(rep2.clone()));

    // Check-in ack clears pending report and writes last-checkin marker.
    mgr.on_checkin_succeeded(ts(65), Some(&rep2));
    assert!(mgr.pending_report().is_none());
    assert!(has_checked_in_since(dir.path(), v("0.1.0"), ts(65)));

    // After a healthy commit the next offer can use the cached signed envelope
    // and MSI even when the server only retains the new target.
    cache
        .cache_previous_msi(
            m.version,
            &cache.staging_dir().join("palisade-0.2.0.msi"),
            m.sha256,
            ts(70),
        )
        .unwrap();
    transport.package = b"next-msi".to_vec();
    let next = UpdateManifest {
        manifest_version: 3,
        ..release("0.3.0", Arch::X86_64, &transport.package)
    };
    transport.offered = next.version;
    transport.manifest = sign(&next);
    let mut mgr = manager(m.version);
    mgr.apply_policy(Some(&policy));
    let report =
        block_on(mgr.handle_offer(&offer("0.3.0", 100), &transport, Some(f.pointer), ts(80)))
            .unwrap();
    assert_eq!(report.state, UpdateState::Installing);
}

#[test]
fn candidate_gate_requires_fresh_named_evidence_from_the_installed_version() {
    use serde_json::json;
    let snapshot = json!({
        "written_at": ts(150), "agent_version": "0.2.0",
        "detail": {
            "state": "running", "protection": "audit_only",
            "subsystems": [{"name": "process-monitor", "status": "ok"}],
            "selftest": { "ran_at": ts(149), "overall": "warn", "checks": [
                {"name": "etw_liveness", "status": "ok"},
                {"name": "policy_vectors", "status": "ok"},
                {"name": "spool_rw", "status": "ok"},
                {"name": "ci_subscription", "status": "warn"}
            ]}
        }
    });
    let accepts = |snap| {
        helper::passes_candidate_checks(
            &serde_json::from_value(snap).unwrap(),
            v("0.2.0"),
            ts(1),
            ts(151),
        )
    };
    assert!(accepts(snapshot.clone()));
    for (field, value) in [
        ("/written_at", json!(ts(152))),
        ("/agent_version", json!("0.1.0")),
        ("/detail/state", json!("degraded")),
        ("/detail/subsystems", json!([])),
        ("/detail/subsystems/0/status", json!("warn")),
        ("/detail/selftest", json!(null)),
        ("/detail/selftest/ran_at", json!(ts(0))),
        ("/detail/selftest/ran_at", json!(ts(31))),
        ("/detail/selftest/ran_at", json!(ts(151))),
        ("/detail/selftest/checks/0/status", json!("warn")),
        ("/detail/selftest/checks/1/name", json!("other")),
        ("/detail/selftest/checks/2/status", json!("fail")),
    ] {
        let mut bad = snapshot.clone();
        *bad.pointer_mut(field).unwrap() = value;
        assert!(!accepts(bad), "{field}");
    }
}

#[test]
fn malformed_pinned_version_fails_closed_instead_of_tracking_latest() {
    let f = fixture();
    let m = manifest(&f, "0.2.0");
    let signed = SignedManifest::sign(&m, &f.signer, &[f.kid]).unwrap();
    let st = state();

    for bad_pin in ["", "not-a-semver", "1.2", "1.2.3.4", " 0.2.0 "] {
        for mode in [UpdateMode::Auto, UpdateMode::Manual] {
            let settings = UpdateSettings {
                mode,
                target: UpdateTarget::Pinned {
                    pinned_version: bad_pin.to_owned(),
                },
                ..UpdateSettings::default()
            };
            let policy = UpdatePolicy::from_settings(&settings);
            assert_eq!(
                policy.mode,
                Mode::Off,
                "invalid pinned_version {bad_pin:?} must fail closed to Mode::Off"
            );
            assert_eq!(
                run_plan(
                    &policy,
                    &st,
                    &f,
                    &signed,
                    &offer("0.2.0", 100),
                    "0.1.0",
                    false,
                    Some(f.pointer),
                ),
                Err(Blocked::Off)
            );
            assert_eq!(
                run_plan(
                    &policy,
                    &st,
                    &f,
                    &signed,
                    &offer("0.2.0", 100),
                    "0.1.0",
                    true,
                    Some(f.pointer),
                ),
                Err(Blocked::Off)
            );
        }
    }

    // A valid pinned_version retains Auto mode and exact version pinning.
    let valid_settings = UpdateSettings {
        mode: UpdateMode::Auto,
        target: UpdateTarget::Pinned {
            pinned_version: "0.2.0".to_owned(),
        },
        ..UpdateSettings::default()
    };
    let valid_policy = UpdatePolicy::from_settings(&valid_settings);
    assert_eq!(valid_policy.mode, Mode::Auto);
    assert_eq!(valid_policy.target, Target::Pinned(v("0.2.0")));
    assert_eq!(
        run_plan(
            &valid_policy,
            &st,
            &f,
            &signed,
            &offer("0.2.0", 100),
            "0.1.0",
            false,
            Some(f.pointer),
        ),
        Ok(Some(m))
    );
}

mod store_rollback;
