//! The `native_policy` subsystem: enforces the active policy with the
//! operating system's own code integrity policy (ADR 0002).
//!
//! Every few seconds, and at once when the OS stops a file, it reads the policy
//! cache and the device's mode, compiles the policy for this device if
//! anything it depends on changed ([`super::compile`]), and lets the
//! [`Enforcer`] bring the OS in line.
//!
//! | The agent has | The OS policy |
//! |---|---|
//! | a verified policy in `enforce` | blocks |
//! | a verified policy in `audit`, `learning` or `monitor` | audits, so the OS log shows what enforcing would block |
//! | a policy in `disabled` | is removed |
//! | no policy, on a device that is not enrolled | is removed |
//! | `policy.native = "off"` in `agent.toml` | is removed |
//! | a policy that cannot be deployed | stays the last one that could, and is put back if it goes |
//! | the emergency policy, or a policy still to be loaded | stays as it is (ADR 0018) |
//!
//! A device the server revoked keeps its policy: ADR 0018 never relaxes one
//! because the server is gone. An administrator removes it by uninstalling, or
//! with `palisade-agent --remove-native-policy`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use palisade_core::path::VolumeMap;
use palisade_core::platform::Clock;
use palisade_core::{Mode, ObjectType, RuleId};
use palisade_policy::facts::PathVariables;
use palisade_policy::mode::{Connectivity, DeviceState, object_mode};
use palisade_policy::model::{Field, PolicyDocument};
use palisade_policy::native::ci::translate::TargetProfile;
use palisade_policy::native::simulate::SimulatedFile;
use palisade_proto::events::{Event, EventType, Outcome, Timestamp};
use palisade_proto::policy_bundle::select::Load;
use tokio::sync::{broadcast, watch};

use crate::comms::subsystem::CommsStatusSnapshot;
use crate::config::{LoadedConfig, NativeEnforcement};
use crate::control::HostEvent;
use crate::inventory::files::InventoryFiles;
use crate::mode::ModeController;
use crate::native::compile::{Inputs, NativePolicy, OwnFiles, compile};
use crate::native::deployer::NativeDeployBackend;
use crate::native::enforcer::{
    Desired, Enforcer, Phase, PolicyRefs, Report, Signals, Status, Wanted,
};
use crate::native::events::{Coverage, NativeRules};
use crate::native::lock::DeployLock;
use crate::native::resolve::{DeviceFiles, FileCache};
use crate::pipeline::core::new_event;
use crate::pipeline::intake::Intake;
use crate::policy_cache::{Active, PolicyCache, PolicyCacheSubsystem};
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};
use crate::telemetry::eval::FileIdentifier;

/// How often the policy and the device are compared.
const TICK: Duration = Duration::from_secs(5);
/// Stopped files are collected this long, so one program's libraries become
/// one change of the policy.
const SETTLE: Duration = Duration::from_millis(500);
/// How often rules that name files by content or publisher are matched with
/// the device's files again.
const RESOLVE: Duration = Duration::from_secs(120);
/// How long after a start the agent waits for the server's time before it
/// replaces an auditing policy of the same version by a blocking one. A
/// learning window ends on that time, and the device has not shown it yet.
const TIME_GRACE: Duration = Duration::from_secs(180);
/// The folder of the enforcer's state, in the agent's data folder.
pub const STATE_DIR: &str = "native";
/// The status file in it, for `pal agent health`.
const STATUS_FILE: &str = "status.json";
/// What is known about the files rules mean.
pub(crate) const FILES_FILE: &str = "files.json";
/// Written by an uninstall, which removes the policy while the service still
/// runs: the time it began, in seconds since the epoch.
const UNINSTALL_FILE: &str = "uninstalling";
/// Why the policy goes then.
const UNINSTALLING: &str = "Palisade is being uninstalled";
/// How long an uninstall is waited for. One that was cancelled leaves the
/// service running, and the policy comes back after this.
const UNINSTALL_SECS: i64 = 15 * 60;
/// How long the service waits while an administrator's command or an uninstall
/// changes the native policy. It looks again on the next tick.
const LOCK_WAIT: Duration = Duration::from_secs(5);
/// How long such a command waits for the service, which can be in the middle
/// of a deployment.
#[cfg(windows)]
pub(crate) const COMMAND_WAIT: Duration = Duration::from_secs(180);
/// The largest status file read.
const MAX_STATUS: u64 = 4 * 1024 * 1024;

/// What the subsystem needs from the operating system.
pub struct Device<B> {
    /// Deploys policies.
    pub backend: B,
    /// The operating system the policy is compiled for.
    pub target: TargetProfile,
    /// Palisade's installation, and a stamp that changes when it does.
    pub own: Box<dyn Fn() -> (OwnFiles, String) + Send>,
    /// Files the machine cannot do without.
    pub essential: Box<dyn Fn() -> Vec<SimulatedFile> + Send>,
    /// Starts a program of Palisade's.
    pub probe: Box<dyn Fn() -> Result<(), String> + Send>,
    /// Drive letters by device path, for paths from the OS log.
    pub volumes: VolumeMap,
    /// The system folder.
    pub system: PathBuf,
    /// The folders path variables stand for, where that is the same for every
    /// user.
    pub variables: PathVariables,
}

/// What the subsystem reads from the agent.
pub struct Sources {
    /// The active policy.
    pub cache: Arc<PolicyCache>,
    /// The device's mode.
    pub mode: Arc<ModeController>,
    /// The device's files.
    pub files: InventoryFiles,
    /// Opens a file the inventory does not say enough about.
    pub identifier: Arc<dyn FileIdentifier>,
    /// The effective configuration.
    pub config: watch::Receiver<LoadedConfig>,
    /// Attribution of OS events, and the files the OS stopped.
    pub rules: Arc<NativeRules>,
    /// When the server was last reached. `None` without a server.
    pub comms: Option<Arc<Mutex<CommsStatusSnapshot>>>,
    /// Where events go.
    pub intake: Intake,
    /// The time.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The agent's data folder.
    pub data_dir: PathBuf,
}

/// What a compilation depends on. The same key gives the same policy, except
/// for files that appeared on the device since.
#[derive(Clone, PartialEq)]
struct Key {
    version: u64,
    bundle: Option<String>,
    state: DeviceState,
    own: String,
}

struct Compiled {
    key: Key,
    native: Arc<NativePolicy>,
    names: BTreeMap<RuleId, String>,
    at: Instant,
}

struct Worker<B: NativeDeployBackend> {
    device: Device<B>,
    enforcer: Enforcer<B>,
    files: FileCache,
    compiled: Option<Compiled>,
    /// The OS stopped a file nothing allows, which a rule may mean.
    stale: bool,
    blocked_essential: Option<String>,
    started: Instant,
}

/// The `native_policy` subsystem.
pub struct NativePolicySubsystem<B: NativeDeployBackend> {
    sources: Sources,
    worker: Mutex<Worker<B>>,
    status: Mutex<Status>,
    /// The mode asks for a policy that blocks.
    enforce_wanted: std::sync::atomic::AtomicBool,
}

impl<B: NativeDeployBackend> std::fmt::Debug for NativePolicySubsystem<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativePolicySubsystem")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The subsystem's name.
pub const NAME: &str = "native_policy";

impl<B: NativeDeployBackend + Clone + Send + 'static> NativePolicySubsystem<B> {
    /// The subsystem over `device`, for the policy in `sources`.
    pub fn new(device: Device<B>, sources: Sources) -> Self {
        let soak = u64::from(sources.config.borrow().config.policy.native_soak_secs);
        let enforcer = Enforcer::open(
            device.backend.clone(),
            &sources.data_dir.join(STATE_DIR),
            soak,
        );
        if let Some(deployed) = enforcer.deployed() {
            // Events of the policy from before the restart still arrive.
            sources.rules.remember(deployed, BTreeMap::new());
        }
        Self {
            worker: Mutex::new(Worker {
                device,
                enforcer,
                files: FileCache::open(sources.data_dir.join(STATE_DIR).join(FILES_FILE)),
                compiled: None,
                stale: false,
                blocked_essential: None,
                started: Instant::now(),
            }),
            sources,
            status: Mutex::default(),
            enforce_wanted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The state to show.
    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Compares the policy with the device once, and acts on the difference.
    /// Blocking: runs the OS policy tool and may read files.
    pub fn tick(&self) {
        let mut worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        self.look_at_stopped(&mut worker);
        let desired = self.desired(&mut worker);
        // Compiling can take a while. An uninstall that began since removes
        // the policies when it has this lock, and nothing may follow that.
        let dir = self.sources.data_dir.join(STATE_DIR);
        let _lock = match DeployLock::acquire(&dir, LOCK_WAIT) {
            Ok(lock) => Some(lock),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                tracing::warn!(%error, "the native policy is looked at again later");
                return;
            }
            Err(error) => {
                // A disk fault must not keep a bad policy from going away.
                tracing::warn!(%error, "cannot lock the native policy");
                None
            }
        };
        let desired = if self.is_uninstalling() {
            Desired::Remove(UNINSTALLING.to_owned())
        } else {
            desired
        };
        let clock = || self.sources.clock.now_utc().0.div_euclid(1_000_000);
        worker.enforcer.set_soak_secs(u64::from(
            self.sources.config.borrow().config.policy.native_soak_secs,
        ));
        let contact = self.sources.comms.as_ref().map(|c| {
            c.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last_success
                .map(|t| t.unix_micros().div_euclid(1_000_000))
        });
        let signals = Signals {
            has_server: contact.is_some(),
            last_contact: contact.flatten(),
            blocked_essential: worker.blocked_essential.clone(),
        };
        let Worker {
            enforcer, device, ..
        } = &mut *worker;
        enforcer.tick(&clock, desired, &signals, &*device.probe);
        if !enforcer.on_trial() {
            worker.blocked_essential = None;
        }
        self.publish(&mut worker);
    }

    /// Takes in what the OS blocked, or would have, since the last tick.
    fn look_at_stopped(&self, worker: &mut Worker<B>) {
        for file in self.sources.rules.take_stopped() {
            if file.denied {
                continue;
            }
            let path = palisade_core::path::normalize_with(&file.path, &worker.device.volumes)
                .as_str()
                .to_owned();
            if file.blocked && is_essential(Path::new(&path), &worker.device.system) {
                worker.blocked_essential.get_or_insert(path.clone());
            }
            worker.stale |= worker.files.saw(path);
        }
    }

    fn desired(&self, worker: &mut Worker<B>) -> Desired {
        let config = self.sources.config.borrow().config.policy;
        let wants = |on| {
            self.enforce_wanted
                .store(on, std::sync::atomic::Ordering::Relaxed);
        };
        wants(false);
        if config.native == NativeEnforcement::Off {
            return Desired::Remove("turned off by policy.native in agent.toml".to_owned());
        }
        if self.is_uninstalling() {
            return Desired::Remove(UNINSTALLING.to_owned());
        }
        let active = self.sources.cache.current();
        match active.load() {
            Load::Emergency => {
                return Desired::Hold(
                    "the emergency policy is loaded, so the installed policy is left as it is"
                        .to_owned(),
                );
            }
            Load::FirstInstall if self.is_enrolled() => {
                return Desired::Hold("waiting for this device's policy".to_owned());
            }
            Load::FirstInstall => {
                return Desired::Remove("the device is not enrolled and has no policy".to_owned());
            }
            Load::Active { signed: false, .. } => {
                return Desired::Keep(
                    "the policy's signature is not verified, so it is not deployed".to_owned(),
                );
            }
            Load::Active { .. } | Load::Previous(_) => {}
        }
        if self.sources.mode.report().is_none() {
            return Desired::Hold("the device's mode is not known yet".to_owned());
        }
        let snapshot = active.policy();
        let document = snapshot.policy().document();
        let trusted = self.sources.mode.trusted_now();
        let state = self
            .sources
            .mode
            .observation_state(&document.policy, trusted);
        let mode = object_mode(&document.policy, &state, ObjectType::Executable);
        if mode == Mode::Disabled {
            return Desired::Remove("the policy's mode is disabled".to_owned());
        }
        wants(mode == Mode::Enforce);
        let bundle = active.bundle_sha256().map(|h| h.to_string());
        if mode == Mode::Enforce
            && trusted.is_none()
            && worker.started.elapsed() < TIME_GRACE
            && worker
                .enforcer
                .deployed()
                .is_some_and(|d| !d.enforcing && d.policy.bundle == bundle)
        {
            return Desired::Keep(
                "waiting for the server's time, which says whether a learning window is over"
                    .to_owned(),
            );
        }
        let offline = state.connectivity == Connectivity::Disconnected;
        match self.compiled(worker, &active, document, state, bundle.clone()) {
            Ok(native) => Desired::Policy(Box::new(Wanted {
                policy: PolicyRefs {
                    id: document.policy.id,
                    name: document.policy.name.clone(),
                    version: active.policy_version(),
                    bundle,
                },
                native,
                offline,
            })),
            Err(error) => Desired::Keep(format!("the policy has no native form: {error}")),
        }
    }

    fn is_uninstalling(&self) -> bool {
        is_uninstalling(&self.sources.data_dir, self.sources.clock.now_utc())
    }

    fn is_enrolled(&self) -> bool {
        self.sources
            .data_dir
            .join(crate::comms::identity::IDENTITY_FILE)
            // A folder that cannot be read says nothing about enrolment.
            .try_exists()
            .unwrap_or(true)
    }

    fn compiled(
        &self,
        worker: &mut Worker<B>,
        active: &Active,
        document: &PolicyDocument,
        state: DeviceState,
        bundle: Option<String>,
    ) -> Result<Arc<NativePolicy>, String> {
        let (own, stamp) = (worker.device.own)();
        let key = Key {
            version: active.policy_version(),
            bundle: bundle.clone(),
            state,
            own: stamp,
        };
        if let Some(c) = &worker.compiled
            && c.key == key
            && !worker.stale
            && !c.native.incomplete
            && (c.at.elapsed() < RESOLVE || !names_files(document))
        {
            return Ok(Arc::clone(&c.native));
        }
        worker.stale = false;
        worker.files.for_policy(bundle.as_deref());
        let sets = active.inlined_sets()?;
        let files = DeviceFiles::new(
            &self.sources.files,
            self.sources.identifier.as_ref(),
            document.policy.settings.case_sensitivity_defaults.clone(),
            &worker.files,
        );
        let native = compile(&Inputs {
            document,
            sets: &sets,
            state: &key.state,
            target: worker.device.target.clone(),
            tenant: active
                .header()
                .map(|h| h.target.tenant.to_string())
                .unwrap_or_default(),
            own: &own,
            essential: &(worker.device.essential)(),
            files: &files,
            variables: &worker.device.variables,
        })
        .map_err(|e| e.to_string())?;
        worker.files.save();
        // The agent's program is the one that has to start again after a
        // restart, to roll this back.
        worker
            .enforcer
            .set_agent(own.files.first().map(crate::native::compile::simulated));
        let native = Arc::new(native);
        worker.compiled = Some(Compiled {
            key,
            native: Arc::clone(&native),
            names: document
                .rule_sets
                .iter()
                .flat_map(|s| &s.rules)
                .map(|r| (r.id, r.name.clone()))
                .collect(),
            at: Instant::now(),
        });
        Ok(native)
    }

    /// Publishes what the tick did: attribution, events, log, status.
    fn publish(&self, worker: &mut Worker<B>) {
        if let Some(deployed) = worker.enforcer.deployed() {
            let names = worker
                .compiled
                .as_ref()
                .map(|c| c.names.clone())
                .unwrap_or_default();
            self.sources.rules.remember(deployed, names);
        }
        self.sources.rules.set_deployed(
            worker
                .enforcer
                .deployed()
                .filter(|_| worker.enforcer.is_settled())
                .map(|d| Coverage {
                    version: d.policy.version,
                    bundle: d.policy.bundle.clone(),
                    unheld: d.unenforced.iter().map(|u| u.rule_id).collect(),
                    default_deny: d.default_deny.clone(),
                }),
        );
        let at = crate::policy_cache::clamp_now(self.sources.clock.as_ref());
        for report in worker.enforcer.take_reports() {
            log(&report);
            if let Some(event) = event(&report, at) {
                let _ = self.sources.intake.offer(event);
            }
        }
        let next = worker.enforcer.status().clone();
        let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        if *status == next {
            return;
        }
        if status.unenforced != next.unenforced {
            for rule in &next.unenforced {
                tracing::warn!(
                    event = "native.rule_not_enforced",
                    rule = %rule.rule_id,
                    name = rule.name,
                    action = rule.action,
                    reason = rule.reason,
                    effect = rule.effect(),
                    "the OS-native policy does not hold a rule"
                );
            }
        }
        if let Err(error) = write_status(&self.sources.data_dir, &next) {
            tracing::warn!(%error, "cannot write the native policy status");
        }
        *status = next;
    }
}

/// Whether a rule names files by what only the device can tell the kernel.
fn names_files(document: &PolicyDocument) -> bool {
    fn any(node: &palisade_policy::model::Match) -> bool {
        match node {
            palisade_policy::model::Match::Criterion(c) => {
                matches!(c.field, Field::HashSha256 | Field::SignerPublisher)
                    || c.field.class() == palisade_policy::model::FieldClass::Text
            }
            other => other.children().iter().any(any),
        }
    }
    document
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .any(|r| any(&r.match_))
}

/// Whether the machine needs the program at `path`, and no standard user can
/// have put it there: it is in the system folder itself or its driver folder.
/// Folders below those can be writable, and a file dropped into one must not
/// roll a policy back.
fn is_essential(path: &Path, system: &Path) -> bool {
    let lower = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
    let path = lower(path);
    let Some((folder, _)) = path.rsplit_once('\\') else {
        return false;
    };
    let system = lower(system);
    folder == system || folder == format!("{system}\\drivers")
}

fn log(report: &Report) {
    match report {
        Report::Deployed {
            policy,
            enforcing,
            unenforced,
        } => tracing::info!(
            event = "native.deployed",
            policy = policy.name,
            version = policy.version,
            enforcing,
            unenforced,
            "OS-native policy deployed"
        ),
        Report::Proven => tracing::info!(
            event = "native.proven",
            "the device works under the OS-native policy; it stays"
        ),
        Report::RolledBack { reason } => tracing::error!(
            event = "native.rolled_back",
            reason,
            "OS-native policy rolled back to the previous one"
        ),
        Report::Refused { reason } => tracing::error!(
            event = "native.refused",
            reason,
            "OS-native policy not deployed; the previous one stays"
        ),
        Report::Repaired { reason } => tracing::warn!(
            event = "native.repaired",
            reason,
            "OS-native policy put back"
        ),
        Report::Removed { reason } => {
            tracing::warn!(event = "native.removed", reason, "OS-native policy removed")
        }
    }
}

/// The pipeline event for `report`.
fn event(report: &Report, at: Timestamp) -> Option<Event> {
    let (ty, outcome, action, text) = match report {
        Report::Deployed {
            policy,
            enforcing,
            unenforced,
        } => (
            EventType::PolicyNativeDiagnostic,
            Outcome::Info,
            "native_deploy",
            format!(
                "The OS-native policy for `{}` version {} was deployed in {} mode; {unenforced} \
                 rule(s) are not in it.",
                policy.name,
                policy.version,
                if *enforcing { "enforce" } else { "audit" }
            ),
        ),
        Report::Proven => (
            EventType::PolicyNativeDiagnostic,
            Outcome::Info,
            "native_confirm",
            "The device works under the OS-native policy.".to_owned(),
        ),
        Report::RolledBack { reason } => (
            EventType::PolicyFailed,
            Outcome::Failed,
            "native_rollback",
            format!("The OS-native policy was rolled back: {reason}."),
        ),
        Report::Refused { reason } => (
            EventType::PolicyFailed,
            Outcome::Failed,
            "native_deploy",
            format!("The OS-native policy was not deployed: {reason}."),
        ),
        Report::Repaired { reason } => (
            EventType::AgentTamper,
            Outcome::Info,
            "native_restore",
            format!("The OS-native policy was put back: {reason}."),
        ),
        Report::Removed { reason } => (
            EventType::PolicyNativeDiagnostic,
            Outcome::Info,
            "native_remove",
            format!("The OS-native policy was removed: {reason}."),
        ),
    };
    let text: String = text.chars().take(1024).collect();
    new_event(ty, outcome, action, &text, at)
}

/// Tells the running service that Palisade is being uninstalled, so it does
/// not deploy a policy again.
#[cfg(any(windows, test))]
pub(crate) fn announce_uninstall(
    data_dir: &Path,
    now: palisade_core::platform::UtcTime,
) -> std::io::Result<()> {
    let secs = now.0.div_euclid(1_000_000);
    crate::native::rollback::atomic_write(
        &data_dir.join(STATE_DIR).join(UNINSTALL_FILE),
        secs.to_string().as_bytes(),
    )
    .map_err(std::io::Error::other)
}

/// Removes the policies with `remove` because Palisade is being uninstalled.
/// The service still runs then. It is told first, so it deploys none again,
/// and what it is doing is waited for. If the policies cannot be removed the
/// uninstall ends, and the service is told to go on.
#[cfg(any(windows, test))]
pub(crate) fn remove_for_uninstall(
    data_dir: &Path,
    now: palisade_core::platform::UtcTime,
    wait: Duration,
    remove: impl FnOnce() -> Result<usize, String>,
) -> Result<usize, String> {
    announce_uninstall(data_dir, now).map_err(|e| format!("cannot tell the service: {e}"))?;
    let removed = DeployLock::acquire(&data_dir.join(STATE_DIR), wait)
        .map_err(|e| e.to_string())
        .and_then(|lock| {
            let removed = remove();
            drop(lock);
            removed
        });
    if removed.is_err()
        && let Err(e) = std::fs::remove_file(data_dir.join(STATE_DIR).join(UNINSTALL_FILE))
    {
        tracing::warn!(error = %e, "the service still expects an uninstall");
    }
    removed
}

fn is_uninstalling(data_dir: &Path, now: palisade_core::platform::UtcTime) -> bool {
    let path = data_dir.join(STATE_DIR).join(UNINSTALL_FILE);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let now = now.0.div_euclid(1_000_000);
    let recent = raw
        .trim()
        .parse::<i64>()
        .is_ok_and(|began| (0..UNINSTALL_SECS).contains(&now.saturating_sub(began)));
    if !recent {
        let _ = std::fs::remove_file(&path);
    }
    recent
}

fn write_status(data_dir: &Path, status: &Status) -> std::io::Result<()> {
    let raw = serde_json::to_vec(status).map_err(std::io::Error::other)?;
    crate::native::rollback::atomic_write(&data_dir.join(STATE_DIR).join(STATUS_FILE), &raw)
        .map_err(std::io::Error::other)
}

/// The status the running agent last wrote in `data_dir`. `None` if it never
/// did, as off Windows.
#[must_use]
pub fn read_status(data_dir: &Path) -> Option<Status> {
    use std::io::Read as _;
    let file = std::fs::File::open(data_dir.join(STATE_DIR).join(STATUS_FILE)).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_STATUS).read_to_end(&mut raw).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// `status` for an administrator, as `pal agent health` prints it.
#[must_use]
pub fn status_text(status: &Status) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let phase = match status.phase {
        Phase::Starting => "starting",
        Phase::Unsupported => "not supported on this OS build",
        Phase::Off => "no policy deployed",
        Phase::Auditing => "auditing, nothing is blocked",
        Phase::Proving => "enforcing, on trial",
        Phase::Enforcing => "enforcing",
        Phase::Failed => "FAILED",
    };
    let _ = writeln!(out, "\nOS-native policy: {phase}");
    if let Some(p) = &status.policy {
        let _ = writeln!(out, "  from:   {} version {}", p.name, p.version);
    }
    for id in &status.os_policies {
        let _ = writeln!(out, "  policy: {}", id.to_braced_upper());
    }
    if !status.detail.is_empty() {
        let _ = writeln!(out, "  detail: {}", status.detail);
    }
    if !status.unenforced.is_empty() {
        let _ = writeln!(out, "  rules not enforced: {}", status.unenforced.len());
        for r in &status.unenforced {
            let _ = writeln!(out, "    {} `{}` ({})", r.action, r.name, r.rule_id);
            let _ = writeln!(out, "      why:    {}", r.reason);
            let _ = writeln!(out, "      effect: {}", r.effect());
        }
    }
    for note in &status.notes {
        let _ = writeln!(out, "  note:   {note}");
    }
    out
}

/// The subsystem health `status` maps to, when the policy asks the device to
/// block (`enforce`) or not.
fn health_of(status: &Status, enforce: bool) -> Health {
    match status.phase {
        Phase::Failed if enforce => Health::Unhealthy(format!("not enforced: {}", status.detail)),
        Phase::Unsupported if enforce => {
            Health::Unhealthy(format!("not enforced: {}", status.detail))
        }
        Phase::Failed | Phase::Unsupported => Health::Degraded(status.detail.clone()),
        Phase::Off if enforce && !status.detail.is_empty() => {
            Health::Degraded(format!("not enforced: {}", status.detail))
        }
        Phase::Enforcing | Phase::Proving => {
            let out: Vec<_> = status.unenforced.iter().filter(|r| !r.waiting).collect();
            match out.first() {
                None => Health::Healthy,
                Some(first) => Health::Degraded(format!(
                    "{} rule(s) are not enforced, such as `{}`: {}",
                    out.len(),
                    first.name,
                    first.reason
                )),
            }
        }
        Phase::Starting | Phase::Off | Phase::Auditing => Health::Healthy,
    }
}

impl<B: NativeDeployBackend + Clone + Send + 'static> Subsystem for NativePolicySubsystem<B> {
    fn name(&self) -> &'static str {
        NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn dependencies(&self) -> &[&'static str] {
        &[PolicyCacheSubsystem::NAME, crate::mode::ModeSubsystem::NAME]
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let mut events = ctx.host_events();
            ctx.set_ready();
            loop {
                let this = Arc::clone(&self);
                tokio::task::spawn_blocking(move || this.tick())
                    .await
                    .map_err(|e| SubsystemError::new(format!("a check did not finish: {e}")))?;
                let timer = tokio::time::sleep(TICK);
                tokio::pin!(timer);
                loop {
                    tokio::select! {
                        _ = ctx.stopped() => return Ok(()),
                        () = &mut timer => break,
                        () = self.sources.rules.stopped() => {
                            tokio::time::sleep(SETTLE).await;
                            break;
                        }
                        event = events.recv() => match event {
                            Ok(HostEvent::ParamChange) => break,
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(broadcast::error::RecvError::Closed) => {
                                ctx.stopped().await;
                                return Ok(());
                            }
                        },
                    }
                }
            }
        })
    }

    fn stop_timeout(&self) -> Duration {
        // A deployment under way finishes on its own thread; the policy it
        // leaves is judged at the next start.
        Duration::from_secs(2)
    }

    fn health(&self) -> Health {
        let enforce = self
            .enforce_wanted
            .load(std::sync::atomic::Ordering::Relaxed);
        health_of(
            &self.status.lock().unwrap_or_else(PoisonError::into_inner),
            enforce,
        )
    }
}

/// Stands in where the OS cannot load a policy without a restart: nothing is
/// deployed, and the device says so.
#[derive(Debug)]
pub struct UnsupportedSubsystem {
    status: Status,
    cache: Arc<PolicyCache>,
    config: watch::Receiver<LoadedConfig>,
}

impl UnsupportedSubsystem {
    /// Reports `why`, and records it in `data_dir`.
    #[must_use]
    pub fn new(
        cache: Arc<PolicyCache>,
        config: watch::Receiver<LoadedConfig>,
        data_dir: &Path,
        why: String,
    ) -> Self {
        let status = Status {
            phase: Phase::Unsupported,
            detail: why,
            ..Status::default()
        };
        if let Err(error) = write_status(data_dir, &status) {
            tracing::warn!(%error, "cannot write the native policy status");
        }
        Self {
            status,
            cache,
            config,
        }
    }
}

impl Subsystem for UnsupportedSubsystem {
    fn name(&self) -> &'static str {
        NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            ctx.set_ready();
            ctx.stopped().await;
            Ok(())
        })
    }

    fn health(&self) -> Health {
        // An administrator who turned it off does not miss it.
        if self.config.borrow().config.policy.native == NativeEnforcement::Off {
            return Health::Healthy;
        }
        let active = self.cache.current();
        let enforce = active.policy().policy().document().policy.mode == Mode::Enforce
            && active.bundle_sha256().is_some();
        if enforce {
            health_of(&self.status, true)
        } else {
            Health::Healthy
        }
    }
}

#[cfg(test)]
mod tests;
