use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use palisade_core::platform::{MonotonicTime, UtcTime};
use palisade_policy::model::Mode as PolicyMode;

use super::*;
use crate::config::AgentConfig;
use crate::inventory::store::MemoryStore;
use crate::mode::LogModeSink;
use crate::native::tool::ToolBackend;
use crate::native::tool::tests::FakeOs;
use crate::platform::SystemClock;
use crate::policy_cache::tests::{TempDir, activate_edited, live_cache};
use crate::telemetry::eval::FsFileIdentifier;

/// Seconds since the epoch, moved by hand.
#[derive(Debug, Default)]
struct Hands(AtomicI64);

impl Clock for Hands {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.0.load(Ordering::Relaxed) * 1_000_000)
    }
    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.0.load(Ordering::Relaxed).unsigned_abs() * 1_000_000)
    }
}

/// Something to run once.
type Hook = Option<Box<dyn FnOnce() + Send>>;

struct Rig {
    dir: TempDir,
    os: FakeOs,
    cache: Arc<PolicyCache>,
    mode: Arc<ModeController>,
    clock: Arc<Hands>,
    config: watch::Sender<LoadedConfig>,
    comms: Arc<Mutex<CommsStatusSnapshot>>,
    starts: Arc<AtomicBool>,
    /// Runs once while the policy is compiled.
    during_compilation: Arc<Mutex<Hook>>,
    subsystem: NativePolicySubsystem<Arc<ToolBackend>>,
    events: crate::pipeline::intake::Outlet,
}

const T0: i64 = 1_764_201_600;

impl Rig {
    fn new(tag: &str) -> Self {
        let (dir, cache) = live_cache(tag);
        let os = FakeOs::new(&dir.path().join("os"));
        let clock = Arc::new(Hands(AtomicI64::new(T0)));
        let mode = Arc::new(ModeController::new(clock.clone(), Arc::new(LogModeSink)));
        let (config, config_rx) = watch::channel(LoadedConfig {
            config: AgentConfig::default(),
            source: None,
        });
        let comms = Arc::new(Mutex::new(CommsStatusSnapshot::default()));
        let starts = Arc::new(AtomicBool::new(true));
        let (intake, events) = crate::pipeline::intake::channel(64, 64);
        let probe = Arc::clone(&starts);
        let during_compilation = Arc::<Mutex<Hook>>::default();
        let compiling = Arc::clone(&during_compilation);
        let subsystem = NativePolicySubsystem::new(
            Device {
                backend: Arc::new(os.backend()),
                target: TargetProfile::server_2025(),
                own: Box::new(move || {
                    if let Some(run) = compiling.lock().unwrap().take() {
                        run();
                    }
                    (OwnFiles::default(), "own".to_owned())
                }),
                essential: Box::new(Vec::new),
                probe: Box::new(move || {
                    if probe.load(Ordering::Relaxed) {
                        Ok(())
                    } else {
                        Err("blocked".to_owned())
                    }
                }),
                volumes: VolumeMap::default(),
                system: PathBuf::from(r"C:\Windows\System32"),
                variables: PathVariables::new(),
            },
            Sources {
                cache: Arc::clone(&cache),
                mode: Arc::clone(&mode),
                files: InventoryFiles::new(Arc::new(Mutex::new(MemoryStore::default()))),
                identifier: Arc::new(FsFileIdentifier::new(Arc::new(SystemClock))),
                config: config_rx,
                rules: Arc::default(),
                comms: Some(Arc::clone(&comms)),
                intake,
                clock: clock.clone(),
                data_dir: dir.path().join("data"),
            },
        );
        Self {
            dir,
            os,
            cache,
            mode,
            clock,
            config,
            comms,
            starts,
            during_compilation,
            subsystem,
            events,
        }
    }

    /// What `--deregister-uninstall` does to the policies, in its own process.
    fn uninstall(&self) -> impl FnOnce() -> Result<usize, String> + Send + 'static {
        let (os, data, now) = (self.os.clone(), self.data(), self.clock.now_utc());
        move || {
            remove_for_uninstall(&data, now, Duration::from_secs(20), || {
                let lkg = crate::native::rollback::LkgStore::new(data.join("no lkg"));
                let deployer = crate::native::deployer::NativeDeployer::new(os.backend(), lkg);
                let removed = deployer.remove_owned(0).map_err(|e| e.to_string())?;
                Ok(removed.len())
            })
        }
    }

    fn publish(&self, version: u64, mode: PolicyMode) {
        activate_edited(&self.cache, version, |d| d.policy.mode = mode);
        self.mode.tick(&self.cache);
    }

    fn tick(&self) -> Phase {
        self.subsystem.tick();
        self.subsystem.status().phase
    }

    fn at(&self, secs: i64) {
        self.clock.0.store(T0 + secs, Ordering::Relaxed);
    }

    fn check_in(&self) {
        let now = self.clock.now_utc().0;
        self.comms.lock().unwrap().last_success = Timestamp::from_unix_micros(now);
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn active(&self) -> usize {
        self.os.state.lock().unwrap().active.len()
    }
}

#[test]
fn a_policy_goes_from_audit_to_enforce_and_back() {
    let rig = Rig::new("native-modes");
    rig.publish(1, PolicyMode::Audit);
    assert_eq!(rig.tick(), Phase::Auditing);
    rig.at(10);
    rig.publish(2, PolicyMode::Enforce);
    assert_eq!(rig.tick(), Phase::Proving);
    rig.at(100);
    rig.check_in();
    assert_eq!(rig.tick(), Phase::Enforcing);
    assert_eq!(rig.active(), 1);
    // `pal agent health` reads the same status from the file.
    let shown = read_status(&rig.data()).unwrap();
    assert_eq!(shown, rig.subsystem.status());
    assert!(status_text(&shown).contains("OS-native policy: enforcing"));

    rig.at(200);
    rig.publish(3, PolicyMode::Audit);
    assert_eq!(rig.tick(), Phase::Auditing);
    let mut actions = Vec::new();
    while let Some(e) = rig.events.recv(Duration::ZERO) {
        actions.push(e.action.as_str().to_owned());
    }
    assert_eq!(
        actions,
        [
            "native_deploy",
            "native_deploy",
            "native_confirm",
            "native_deploy"
        ]
    );
}

#[test]
fn enforcement_ends_when_the_administrator_or_an_uninstall_says_so() {
    let rig = Rig::new("native-off");
    rig.publish(1, PolicyMode::Enforce);
    rig.tick();
    assert_eq!(rig.active(), 1);
    rig.config
        .send_modify(|c| c.config.policy.native = NativeEnforcement::Off);
    assert_eq!(rig.tick(), Phase::Off);
    assert_eq!(rig.active(), 0);
    rig.config
        .send_modify(|c| c.config.policy.native = NativeEnforcement::Auto);
    assert_eq!(rig.tick(), Phase::Proving);

    announce_uninstall(&rig.data(), rig.clock.now_utc()).unwrap();
    assert_eq!(rig.tick(), Phase::Off);
    assert_eq!(rig.active(), 0);
    // An uninstall that never finished does not leave the device open.
    rig.at(UNINSTALL_SECS);
    assert_eq!(rig.tick(), Phase::Proving);
    assert!(!rig.data().join(STATE_DIR).join(UNINSTALL_FILE).exists());
}

#[test]
fn a_tick_under_way_deploys_nothing_after_an_uninstall() {
    // The uninstall begins while the service activates the policy, and waits.
    let rig = Rig::new("native-uninstall-late");
    rig.publish(1, PolicyMode::Enforce);
    let (done, removed) = std::sync::mpsc::channel();
    let uninstall = rig.uninstall();
    rig.os.state.lock().unwrap().during_activation = Some(Box::new(move || {
        std::thread::spawn(move || done.send(uninstall()));
        std::thread::sleep(Duration::from_millis(200));
    }));
    rig.tick();
    let removed = removed.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(removed, Ok(1));
    assert_eq!(rig.active(), 0);
    assert_eq!(rig.tick(), Phase::Off);
    assert_eq!(rig.active(), 0);

    // It is over before the service, which compiles the policy, activates it.
    let rig = Rig::new("native-uninstall-early");
    rig.publish(1, PolicyMode::Enforce);
    let uninstall = rig.uninstall();
    *rig.during_compilation.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(uninstall(), Ok(0));
    }));
    assert_eq!(rig.tick(), Phase::Off);
    assert_eq!(rig.active(), 0);
}

#[test]
fn an_uninstall_that_cannot_remove_the_policy_is_called_off() {
    let rig = Rig::new("native-uninstall-failed");
    rig.publish(1, PolicyMode::Enforce);
    rig.tick();
    let (now, wait) = (rig.clock.now_utc(), Duration::from_millis(50));
    let refused = remove_for_uninstall(&rig.data(), now, wait, || Err("no answer".to_owned()));
    assert_eq!(refused, Err("no answer".to_owned()));
    assert_eq!(rig.tick(), Phase::Proving);
    assert_eq!(rig.active(), 1);

    // The service does not finish what it is doing.
    let held = DeployLock::acquire(&rig.data().join(STATE_DIR), wait).unwrap();
    let blocked = remove_for_uninstall(&rig.data(), now, wait, || panic!("not its turn"));
    assert!(blocked.is_err());
    drop(held);
    assert_eq!(rig.tick(), Phase::Proving);
}

#[test]
fn a_changed_trial_time_applies_to_the_next_policy() {
    let rig = Rig::new("native-soak");
    rig.config
        .send_modify(|c| c.config.policy.native_soak_secs = 120);
    rig.publish(1, PolicyMode::Enforce);
    assert_eq!(rig.tick(), Phase::Proving);
    rig.at(119);
    assert_eq!(rig.tick(), Phase::Proving);
    rig.at(120);
    assert_eq!(rig.tick(), Phase::Failed);
    assert_eq!(rig.active(), 0);
}

#[test]
fn a_device_that_cannot_enforce_is_healthy_when_nobody_wants_it_to() {
    let rig = Rig::new("native-unsupported");
    rig.publish(1, PolicyMode::Enforce);
    let subsystem = UnsupportedSubsystem::new(
        Arc::clone(&rig.cache),
        rig.config.subscribe(),
        &rig.data(),
        "this OS build has no policy tool".to_owned(),
    );
    assert!(matches!(subsystem.health(), Health::Unhealthy(_)));
    rig.config
        .send_modify(|c| c.config.policy.native = NativeEnforcement::Off);
    assert_eq!(subsystem.health(), Health::Healthy);
}

#[test]
fn a_device_that_waits_for_its_policy_keeps_the_one_it_has() {
    let cache = PolicyCache::unenrolled(
        palisade_policy::engine::EngineConfig::default(),
        Arc::new(crate::policy_cache::BoundedSink::default()),
    );
    cache.load_startup(Timestamp::from_unix_micros(T0 * 1_000_000).unwrap());
    let mut rig = Rig::new("native-hold");
    rig.publish(1, PolicyMode::Enforce);
    rig.tick();
    // The agent starts again. The cache runs the first-install policy until
    // the enrolled identity is read.
    rig.subsystem.sources.cache = Arc::new(cache);
    std::fs::create_dir_all(rig.data()).unwrap();
    let identity = rig.data().join(crate::comms::identity::IDENTITY_FILE);
    std::fs::write(&identity, b"sealed").unwrap();
    rig.tick();
    assert_eq!(rig.active(), 1);
    assert!(rig.subsystem.status().detail.contains("waiting"));
    // Without an identity the device is not enrolled.
    std::fs::remove_file(identity).unwrap();
    assert_eq!(rig.tick(), Phase::Off);
    assert_eq!(rig.active(), 0);
}

#[test]
fn a_failed_deployment_is_unhealthy_only_when_it_should_block() {
    let rig = Rig::new("native-health");
    rig.publish(1, PolicyMode::Enforce);
    rig.starts.store(false, Ordering::Relaxed);
    rig.tick();
    assert_eq!(rig.tick(), Phase::Failed);
    assert_eq!(rig.active(), 0);
    assert!(
        matches!(rig.subsystem.health(), Health::Unhealthy(why) if why.contains("not enforced"))
    );
    rig.starts.store(true, Ordering::Relaxed);
    rig.publish(2, PolicyMode::Audit);
    assert_eq!(rig.tick(), Phase::Auditing);
    assert_eq!(rig.subsystem.health(), Health::Healthy);
}

#[test]
fn only_files_no_user_can_place_count_as_essential() {
    let system = Path::new(r"C:\Windows\System32");
    let is = |p: &str| is_essential(Path::new(p), system);
    assert!(is(r"C:\WINDOWS\system32\wbemcore.dll"));
    assert!(is(r"C:\Windows\System32\drivers\disk.sys"));
    assert!(!is(r"C:\Windows\System32\spool\drivers\color\evil.exe"));
    assert!(!is(r"C:\Windows\System32\Tasks\evil.exe"));
    assert!(!is(r"C:\Users\a\evil.exe"));
}

#[test]
fn unenforced_rules_are_listed_with_what_they_mean() {
    let rule = |waiting| crate::native::compile::Unenforced {
        rule_id: "019ac000-0000-7000-8000-000000000009".parse().unwrap(),
        name: "Encoded commands".to_owned(),
        action: "deny".to_owned(),
        reason: "command lines are not checked".to_owned(),
        waiting,
    };
    let status = |waiting| Status {
        phase: Phase::Enforcing,
        unenforced: vec![rule(waiting)],
        ..Status::default()
    };
    let text = status_text(&status(false));
    assert!(text.contains("deny `Encoded commands`"), "{text}");
    assert!(text.contains("run if another rule allows them"), "{text}");
    assert!(
        matches!(health_of(&status(false), true), Health::Degraded(why)
        if why.contains("1 rule(s) are not enforced"))
    );
    assert_eq!(health_of(&status(true), true), Health::Healthy);
}
