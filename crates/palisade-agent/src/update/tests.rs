#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::str::FromStr;

use palisade_proto::events::Uuid7;
use palisade_proto::pki::{KeyPurpose, Kid, SignatureAlgorithm, Signer as _, SoftwareSigner};
use palisade_proto::update::{Channel, UpdateManifest};

use super::*;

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
    let d = PackageDigests::of(&f.package);
    UpdateManifest {
        manifest_version: 1,
        version: v(version),
        channel: Channel::Stable,
        arch: Arch::X86_64,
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
        day: 2,
        hour: 3,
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
        preflight(&policy, &DeviceState { hour: 9, ..st }, 100),
        Err(Blocked::OutsideWindow)
    );
    assert_eq!(
        preflight(&policy, &DeviceState { day: 5, ..st }, 100),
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
