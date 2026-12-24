//! Keeps the device's OS-native policy the one the verified policy asks for.
//!
//! [`Enforcer::tick`] compares what should be deployed ([`Desired`]) with what
//! it deployed before (kept on disk, so a restart carries on where it was) and
//! with what the OS reports, and does at most one thing about it: deploy,
//! repair, roll back or remove.
//!
//! **Proving a deployment.** A new enforcing policy is on trial until the
//! device shows it still works: Palisade's own programs start, the OS applies
//! the policy as deployed, and the agent has reached the server since. If one
//! of those fails, or none of it happens within the soak time, the previous
//! policy comes back ([`DeadManRollbackTimer`]). A policy that was rolled back
//! is not tried again until it changes; one that only ran out of time (the
//! server was away) is tried again later, less often each time. Meanwhile the
//! policy that stayed is looked after as before. The same bundle needs a new
//! trial whenever its native form becomes stricter ([`only_relaxes`]).
//!
//! **Interruptions.** The state names a deployment, its trial and the way back
//! before the OS has it. If the agent stops in between, the next start does
//! the activation again, still on trial.
//!
//! **What removes enforcement.** Only [`Desired::Remove`], which the caller
//! gives when the device is not enrolled, the policy turns enforcement off or
//! an administrator does. Not knowing is [`Desired::Hold`]: the kernel goes on
//! applying what it has (ADR 0018), and nothing is touched.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use palisade_core::{Guid, ObjectType, PolicyId};
use palisade_policy::native::ci::bin::compile_cip;
use palisade_policy::native::ci::ir::CiPolicy;
use palisade_policy::native::ci::multi::MultiPolicyPlan;
use palisade_policy::native::lint::{LintContext, LintSeverity};
use palisade_policy::native::simulate::SimulatedFile;
use serde::{Deserialize, Serialize};

use crate::native::compile::{NativePolicy, Unenforced};
use crate::native::deployer::{DeployError, NativeDeployBackend, NativeDeployer};
use crate::native::reconcile::ActivePolicySnapshot;
use crate::native::relax::only_relaxes;
use crate::native::rollback::{
    DeadManRollbackTimer, LkgStore, PostDeployHealth, RollbackDecision, RollbackTrigger,
    atomic_write, sha256_lower,
};

/// A deployment is on trial for at least this long, so a fault that shows up
/// a moment later is still in time.
pub const MIN_SOAK_SECS: i64 = 60;
/// Agent starts during the trial that count as a boot or crash loop. One
/// restart is ordinary: an administrator may restart to check.
const MAX_STARTS: u32 = 3;
/// The first wait before a deployment that ran out of time is tried again.
const RETRY_SECS: i64 = 60 * 60;
/// The longest such wait.
const MAX_RETRY_SECS: i64 = 24 * 60 * 60;
/// How often the OS is asked what it applies when nothing changed.
const CHECK_SECS: i64 = 60;

/// What should be deployed.
#[derive(Debug)]
pub enum Desired {
    /// Not known now: change nothing (ADR 0018).
    Hold(String),
    /// There is no other policy to deploy: keep the deployed one as it is,
    /// which includes putting it back and ending its trial.
    Keep(String),
    /// Nothing: remove Palisade's policies.
    Remove(String),
    /// This policy.
    Policy(Box<Wanted>),
}

/// A verified policy, compiled for the device.
#[derive(Debug)]
pub struct Wanted {
    /// The Palisade policy.
    pub policy: PolicyRefs,
    /// Its native form.
    pub native: Arc<NativePolicy>,
    /// It is what the policy asks for while the server is out of reach.
    pub offline: bool,
}

/// Which Palisade policy a native one came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRefs {
    /// The policy's ID.
    pub id: PolicyId,
    /// Its name.
    pub name: String,
    /// The bundle's version.
    pub version: u64,
    /// The bundle's SHA-256, in hex.
    pub bundle: Option<String>,
}

/// What the device shows about its health.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signals {
    /// Whether the agent has a server to reach.
    pub has_server: bool,
    /// When it last did, in seconds since the epoch.
    pub last_contact: Option<i64>,
    /// A file the machine needs that the policy blocked.
    pub blocked_essential: Option<String>,
}

/// Checks that new processes of Palisade can start. `Err` is why not.
pub type StartProbe<'a> = &'a dyn Fn() -> Result<(), String>;

/// The time, in seconds since the epoch. A deployment takes long enough that
/// one reading does not do for all of it.
pub type Now<'a> = &'a dyn Fn() -> i64;

/// What the enforcer did, for the event log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Report {
    /// A policy was deployed.
    Deployed {
        /// The Palisade policy.
        policy: PolicyRefs,
        /// Whether it blocks.
        enforcing: bool,
        /// How many rules it does not hold.
        unenforced: usize,
    },
    /// The deployment on trial works.
    Proven,
    /// The previous policy is back.
    RolledBack {
        /// Why.
        reason: String,
    },
    /// A policy could not be deployed, and what was there stays.
    Refused {
        /// Why.
        reason: String,
    },
    /// Someone removed or changed Palisade's policy, and it was put back.
    Repaired {
        /// What was wrong.
        reason: String,
    },
    /// Palisade's policies were removed.
    Removed {
        /// Why.
        reason: String,
    },
}

/// Where the device is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Not decided yet.
    #[default]
    Starting,
    /// The OS cannot do this.
    Unsupported,
    /// No policy of Palisade's is deployed.
    Off,
    /// The policy audits.
    Auditing,
    /// The policy blocks, on trial.
    Proving,
    /// The policy blocks.
    Enforcing,
    /// The last policy was rolled back or refused.
    Failed,
}

/// The state shown to an administrator.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Where the device is.
    pub phase: Phase,
    /// More about it: why, or what is being waited for.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// The Palisade policy the deployed one came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyRefs>,
    /// The deployed OS policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os_policies: Vec<Guid>,
    /// Rules the deployed policy does not hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unenforced: Vec<Unenforced>,
    /// Settings it only approximates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// One policy on the device, as it was deployed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployed {
    /// Where it came from.
    pub policy: PolicyRefs,
    /// Whether it blocks.
    pub enforcing: bool,
    /// Digest of what it says ([`NativePolicy::digest`]).
    pub digest: String,
    /// The OS policies, to put back and to attribute events with.
    pub units: Vec<CiPolicy>,
    /// Rules it does not hold.
    pub unenforced: Vec<Unenforced>,
    /// Settings it only approximates.
    pub notes: Vec<String>,
    /// The kinds of file it stops when no rule allows them.
    #[serde(default)]
    pub default_deny: Vec<ObjectType>,
    /// When the OS had it, or when it last became stricter since.
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Failed {
    bundle: Option<String>,
    enforcing: bool,
    reason: String,
    at: i64,
    /// How often it failed in a row.
    times: u32,
    /// It may work later without a change.
    retry: bool,
}

impl Failed {
    fn holds_back(&self, wanted: &Wanted, now: i64) -> bool {
        let same = self.bundle == wanted.policy.bundle && self.enforcing == wanted.native.enforcing;
        same && !(self.retry && now >= self.next_try())
    }

    fn next_try(&self) -> i64 {
        let wait = RETRY_SECS
            .checked_shl(self.times.saturating_sub(1).min(16))
            .unwrap_or(MAX_RETRY_SECS)
            .min(MAX_RETRY_SECS);
        self.at.saturating_add(wait)
    }
}

/// What the agent remembers across restarts.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct State {
    /// Number of the last deployment, in the OS policy's version.
    counter: u32,
    /// Every OS policy ever deployed. Written before a deployment, so one
    /// interrupted half way is still known to be Palisade's.
    owned: BTreeSet<Guid>,
    deployed: Option<Deployed>,
    /// What a rollback brings back.
    previous: Option<Deployed>,
    /// Set while the deployment is on trial.
    trial: Option<DeadManRollbackTimer>,
    /// Agent starts since the trial began.
    starts: u32,
    /// Set from before `deployed` is activated until the OS has it. Found at
    /// a start, the activation was interrupted, and is done again.
    #[serde(default)]
    activating: bool,
    /// The device had no server before this trial began, so not reaching it
    /// says nothing about the policy.
    #[serde(default)]
    offline: bool,
    failed: Option<Failed>,
}

/// The enforcement state machine over a deployment backend.
pub struct Enforcer<B: NativeDeployBackend> {
    deployer: NativeDeployer<B>,
    path: PathBuf,
    state: State,
    soak_secs: u64,
    essential: Option<SimulatedFile>,
    last_check: Option<i64>,
    /// The state changed and could not be written.
    unsaved: bool,
    status: Status,
    reports: Vec<Report>,
}

impl<B: NativeDeployBackend> std::fmt::Debug for Enforcer<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enforcer")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl<B: NativeDeployBackend> Enforcer<B> {
    /// Opens the state in `dir`, which only administrators may write. A state
    /// file that cannot be read starts over: the marks in the policy files
    /// still say which are Palisade's.
    pub fn open(backend: B, dir: &std::path::Path, soak_secs: u64) -> Self {
        let path = dir.join("state.json");
        let mut state = match std::fs::read(&path) {
            Ok(raw) => serde_json::from_slice(&raw).unwrap_or_else(|error| {
                tracing::error!(%error, "the native policy state is damaged; starting over");
                State::default()
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
            Err(error) => {
                tracing::error!(%error, "cannot read the native policy state; starting over");
                State::default()
            }
        };
        if state.trial.is_some() {
            state.starts = state.starts.saturating_add(1);
        }
        let mut deployer = NativeDeployer::new(backend, LkgStore::new(dir.join("lkg")));
        deployer.set_deadman_soak_secs(soak_secs);
        deployer.set_owned(state.owned.clone());
        let mut this = Self {
            deployer,
            path,
            state,
            soak_secs,
            essential: None,
            last_check: None,
            unsaved: false,
            status: Status::default(),
            reports: Vec::new(),
        };
        if let Err(error) = this.save() {
            tracing::error!(%error, "a start of the agent is not counted");
        }
        this
    }

    /// How long a new enforcing policy has to show that the device works. A
    /// trial that has begun keeps the time it was given.
    pub fn set_soak_secs(&mut self, soak_secs: u64) {
        self.soak_secs = soak_secs;
        self.deployer.set_deadman_soak_secs(soak_secs);
    }

    /// The agent's own program, which a policy that would block it is refused
    /// for before anything is deployed.
    pub fn set_agent(&mut self, file: Option<SimulatedFile>) {
        self.essential = file;
    }

    /// The state to show.
    pub const fn status(&self) -> &Status {
        &self.status
    }

    /// The policy on the device.
    pub const fn deployed(&self) -> Option<&Deployed> {
        self.state.deployed.as_ref()
    }

    /// Whether it is known that the OS has [`Self::deployed`].
    pub const fn is_settled(&self) -> bool {
        !self.state.activating
    }

    /// Whether a deployment is on trial.
    pub const fn on_trial(&self) -> bool {
        self.state.trial.is_some()
    }

    /// Takes what was done since the last call.
    pub fn take_reports(&mut self) -> Vec<Report> {
        std::mem::take(&mut self.reports)
    }

    /// Brings the device one step closer to `desired`.
    pub fn tick(
        &mut self,
        clock: Now<'_>,
        desired: Desired,
        signals: &Signals,
        probe: StartProbe<'_>,
    ) {
        self.deployer
            .set_emergency_mode(matches!(desired, Desired::Hold(_)));
        let result = self.step(clock, desired, signals, probe);
        // A restart goes by what is saved. A write that failed is tried again,
        // and does not keep a policy from being rolled back.
        let saved = if self.unsaved { self.save() } else { Ok(()) };
        if let Err(error) = result.and(saved) {
            self.fail(&error);
        }
    }

    fn step(
        &mut self,
        clock: Now<'_>,
        desired: Desired,
        signals: &Signals,
        probe: StartProbe<'_>,
    ) -> Result<(), DeployError> {
        let now = clock();
        if matches!(desired, Desired::Policy(_) | Desired::Keep(_)) {
            self.judge_trial(now, signals, probe)?;
        }
        match desired {
            Desired::Hold(why) => {
                self.show();
                self.status.detail = why;
                Ok(())
            }
            Desired::Keep(why) => {
                let kept = self.maintain(now);
                self.show();
                self.status.detail = why;
                kept
            }
            Desired::Remove(why) => self.remove(now, why),
            Desired::Policy(wanted) => self.converge(clock, *wanted, signals, probe),
        }
    }

    fn fail(&mut self, error: &DeployError) {
        let detail = error.to_string();
        if self.status.detail != detail {
            tracing::error!(%error, "the native policy needs attention");
        }
        self.show();
        self.status.detail = detail;
        if self.status.phase != Phase::Proving {
            self.status.phase = Phase::Failed;
        }
    }

    /// Settles a deployment on trial, if there is one: it works, it is rolled
    /// back, or it is too early to say.
    fn judge_trial(
        &mut self,
        now: i64,
        signals: &Signals,
        probe: StartProbe<'_>,
    ) -> Result<(), DeployError> {
        let (Some(mut trial), Some(deployed)) = (self.state.trial.clone(), &self.state.deployed)
        else {
            return Ok(());
        };
        let observed = self.deployer.observe(now)?;
        let as_deployed = is_applied(&observed, deployed);
        let ids: BTreeSet<Guid> = deployed.units.iter().map(|u| u.policy_id).collect();
        let fell_back = observed
            .policies
            .iter()
            .any(|p| ids.contains(&p.policy_id) && p.is_effective && !p.is_enforced);
        let at = deployed.at;
        let started = probe();
        // A check-in moments after the deployment can still use what was open
        // before it, so only a later one counts.
        let settled = at.saturating_add(MIN_SOAK_SECS);
        let reached = if signals.has_server {
            // Without a server before the trial there is no contact to lose.
            // Then the whole trial has to pass with no other fault.
            let soak = i64::try_from(trial.soak_timeout_secs).unwrap_or(i64::MAX);
            signals.last_contact.is_some_and(|t| t >= settled)
                || (self.state.offline && now >= at.saturating_add(soak))
        } else {
            now >= settled
        };
        let health = PostDeployHealth {
            healthy_checkin_confirmed: reached && as_deployed && started.is_ok(),
            option10_audit_fallback_detected: fell_back,
            boot_loop_or_crash_count: self.state.starts,
            critical_service_failure: started.err().or_else(|| {
                signals
                    .blocked_essential
                    .as_ref()
                    .map(|path| format!("it blocked `{path}`, which the machine needs"))
            }),
        };
        match trial.evaluate(now, &health) {
            RollbackDecision::Waiting { .. } => Ok(()),
            RollbackDecision::HealthyConfirmed => {
                self.state.trial = None;
                self.state.starts = 0;
                self.state.offline = false;
                self.state.failed = None;
                self.reports.push(Report::Proven);
                self.save()
            }
            RollbackDecision::TriggerRollback(trigger) => self.roll_back(now, trigger),
        }
    }

    fn roll_back(&mut self, now: i64, trigger: RollbackTrigger) -> Result<(), DeployError> {
        let retry = matches!(trigger, RollbackTrigger::DeadManTimeout { .. });
        let reason = match &trigger {
            RollbackTrigger::ActivationFailed { reason } => reason.clone(),
            RollbackTrigger::DeadManTimeout { elapsed_secs, .. } => format!(
                "nothing showed that the device still works within {} minutes: the agent could \
                 not reach the server",
                elapsed_secs / 60
            ),
            RollbackTrigger::Option10BootAuditFallback => {
                "the OS started with the policy in audit mode, because it blocked a driver the \
                 machine needs to start"
                    .to_owned()
            }
            RollbackTrigger::CriticalServiceOrBootLoop { detail } => detail.clone(),
            RollbackTrigger::OperatorCommand { operator } => format!("{operator} asked for it"),
        };
        // An error leaves the trial running, so the next tick tries again.
        self.deployer.rollback_to_latest_lkg(trigger, now)?;
        let bad = self.state.deployed.take();
        self.state.back_to_previous();
        if let Some(bad) = bad {
            self.set_failed(bad.policy.bundle, bad.enforcing, reason.clone(), now, retry);
        }
        self.last_check = None;
        self.reports.push(Report::RolledBack { reason });
        self.save()
    }

    fn set_failed(
        &mut self,
        bundle: Option<String>,
        enforcing: bool,
        reason: String,
        at: i64,
        retry: bool,
    ) {
        let times = self
            .state
            .failed
            .as_ref()
            .filter(|f| f.bundle == bundle && f.enforcing == enforcing)
            .map_or(1, |f| f.times.saturating_add(1));
        self.state.failed = Some(Failed {
            bundle,
            enforcing,
            reason,
            at,
            times,
            retry,
        });
    }

    fn remove(&mut self, now: i64, why: String) -> Result<(), DeployError> {
        // Asking the OS costs a process, so an idle device is asked rarely.
        let known =
            self.state.deployed.is_some() || self.state.trial.is_some() || self.state.activating;
        let mut saved = Ok(());
        if known || self.is_check_due(now) {
            let removed = self.deployer.remove_owned(now)?;
            self.last_check = Some(now);
            if known || !removed.is_empty() {
                self.state.previous = None;
                self.state.back_to_previous();
                self.state.failed = None;
                self.reports.push(Report::Removed {
                    reason: why.clone(),
                });
                saved = self.save();
            }
        }
        self.show();
        self.status.detail = why;
        saved
    }

    fn is_check_due(&self, now: i64) -> bool {
        self.last_check
            .is_none_or(|t| now.saturating_sub(t) >= CHECK_SECS || now < t)
    }

    /// Has the OS checked on the next tick, because something may have
    /// changed Palisade's policy.
    pub fn check_soon(&mut self) {
        self.last_check = None;
    }

    fn converge(
        &mut self,
        clock: Now<'_>,
        wanted: Wanted,
        signals: &Signals,
        probe: StartProbe<'_>,
    ) -> Result<(), DeployError> {
        let now = clock();
        let settled = self.is_settled();
        if let Some(deployed) = &mut self.state.deployed
            && settled
            && deployed.digest == wanted.native.digest
        {
            // The same policy in a newer bundle needs no deployment.
            let mut saved = Ok(());
            if deployed.policy != wanted.policy
                || deployed.unenforced != wanted.native.unenforced
                || deployed.notes != wanted.native.notes
            {
                deployed.policy = wanted.policy;
                deployed.unenforced.clone_from(&wanted.native.unenforced);
                deployed.notes.clone_from(&wanted.native.notes);
                saved = self.save();
            }
            self.maintain(now)?;
            self.show();
            return saved;
        }

        if let Some(failed) = &self.state.failed
            && settled
            && failed.holds_back(&wanted, now)
        {
            let detail = if failed.retry {
                format!(
                    "{}; it is tried again in {} minutes",
                    failed.reason,
                    (failed.next_try().saturating_sub(now) / 60).max(1)
                )
            } else {
                format!(
                    "{}; it is tried again when the policy changes",
                    failed.reason
                )
            };
            // The policy that stayed is what protects the device meanwhile.
            let kept = self.maintain(now);
            self.show();
            self.status.phase = Phase::Failed;
            self.status.detail = detail;
            return kept;
        }
        self.deploy(clock, wanted, signals, probe)?;
        self.show();
        Ok(())
    }

    /// Checks now and then that the OS still has the deployed policy.
    fn maintain(&mut self, now: i64) -> Result<(), DeployError> {
        if self.is_settled() && self.is_check_due(now) {
            self.repair(now)?;
        }
        Ok(())
    }

    /// Puts Palisade's policy back if the OS no longer applies it as it was
    /// deployed.
    fn repair(&mut self, now: i64) -> Result<(), DeployError> {
        let Some(deployed) = &self.state.deployed else {
            return Ok(());
        };
        let observed = self.deployer.observe(now)?;
        self.last_check = Some(now);
        if is_applied(&observed, deployed) {
            return Ok(());
        }
        let missing = deployed.units.iter().any(|u| {
            !observed
                .policies
                .iter()
                .any(|p| p.policy_id == u.policy_id && p.has_file_on_disk)
        });
        let reason = if missing {
            "its file was removed"
        } else {
            "its file was changed, or the OS stopped applying it"
        };
        for unit in &deployed.units {
            self.deployer
                .make_way(&observed, unit.policy_id, unit.version)?;
            let bytes = compile_cip(unit).map_err(|e| DeployError::CompileFailed(e.to_string()))?;
            self.deployer
                .backend()
                .stage_unit(&crate::native::deployer::StagedBinaryUnit {
                    policy_id: unit.policy_id,
                    base_policy_id: unit.base_policy_id,
                    filename: format!("{}.cip", unit.policy_id.to_braced_upper()),
                    signed: false,
                    bytes,
                })?;
        }
        self.deployer.backend().activate_refresh()?;
        self.reports.push(Report::Repaired {
            reason: reason.to_owned(),
        });
        Ok(())
    }

    /// Deploys `wanted`. The state says so before the OS has it: whatever
    /// happens in between, the next start finds a deployment on trial, and
    /// what to go back to.
    fn deploy(
        &mut self,
        clock: Now<'_>,
        wanted: Wanted,
        signals: &Signals,
        probe: StartProbe<'_>,
    ) -> Result<(), DeployError> {
        let now = clock();
        self.state.counter = self.state.counter.saturating_add(1);
        let plan = wanted.native.numbered(self.state.counter);
        self.state
            .owned
            .extend(plan.units.iter().map(|u| u.policy.policy_id));
        self.deployer.set_owned(self.state.owned.clone());
        // An unproven policy, or one left half way, is not worth going back
        // to. The one from before it stays the way back.
        let resumed = self.state.activating;
        let known_good = self.state.trial.is_none() && !resumed;
        self.deployer.set_known_good(known_good);
        let context = LintContext {
            agent_identity: self.essential.clone(),
            ..LintContext::default()
        };
        let prepared = match self
            .deployer
            .prepare(&plan, &context, &BTreeMap::new(), None, now)
        {
            Ok(prepared) => prepared,
            // Nothing changed. An interrupted activation goes on at once.
            Err(error) if resumed => return Err(error),
            Err(error) => {
                let (reason, retry) = reason_of(&error);
                self.set_failed(
                    wanted.policy.bundle.clone(),
                    wanted.native.enforcing,
                    reason.clone(),
                    now,
                    retry,
                );
                self.reports.push(Report::Refused { reason });
                let _ = self.save();
                return Err(error);
            }
        };

        let units = units(&plan);
        // The files a rule means can change without the policy changing. If
        // that only adds what may run, it needs no new trial.
        let relaxed_since = self
            .state
            .deployed
            .as_ref()
            .filter(|d| {
                !resumed
                    && d.policy.bundle == wanted.policy.bundle
                    && d.enforcing == wanted.native.enforcing
                    && only_relaxes(&d.units, &units, &wanted.native.as_images)
            })
            .map(|d| d.at);
        let before = self.state.clone();
        self.state.activating = true;
        let replaced = self.state.deployed.replace(Deployed {
            policy: wanted.policy.clone(),
            enforcing: wanted.native.enforcing,
            digest: wanted.native.digest.clone(),
            units,
            unenforced: wanted.native.unenforced.clone(),
            notes: wanted.native.notes.clone(),
            default_deny: wanted.native.default_deny.clone(),
            at: relaxed_since.unwrap_or(now),
        });
        if known_good {
            self.state.previous = replaced;
        }
        if !wanted.native.enforcing {
            self.state.trial = None;
        } else if relaxed_since.is_none() && !(resumed && self.state.trial.is_some()) {
            self.begin_trial(now);
            self.state.starts = 0;
            self.state.offline = known_good && wanted.offline;
        }
        if let Err(error) = self.save() {
            self.state = before;
            return Err(error);
        }

        let outcome = self.deployer.commit(&plan, prepared, now);
        self.last_check = None;
        match outcome {
            Ok(_) => {}
            // It may be active: the state is right to say so, and the trial
            // or the next tick settles it.
            Err(error @ DeployError::Unsettled(_)) => return Err(error),
            Err(error) => {
                self.state = before;
                self.not_activated(&wanted, &error, known_good, now);
                return Err(error);
            }
        }
        let done = clock();
        self.state.activating = false;
        if relaxed_since.is_none() {
            // Only now can the policy show whether the device works under it.
            if let Some(deployed) = &mut self.state.deployed {
                deployed.at = done;
            }
            if wanted.native.enforcing {
                self.begin_trial(done);
            }
            self.reports.push(Report::Deployed {
                policy: wanted.policy,
                enforcing: wanted.native.enforcing,
                unenforced: wanted.native.unenforced.len(),
            });
        } else {
            tracing::info!(
                event = "native.updated",
                unenforced = wanted.native.unenforced.len(),
                "OS-native policy updated with the files its rules mean"
            );
        }
        if !wanted.native.enforcing {
            self.state.failed = None;
        }
        let saved = self.save();
        // Whatever else it does, the policy must let Palisade start, or no one
        // is left to roll it back after a restart.
        if wanted.native.enforcing
            && let Err(detail) = probe()
        {
            return self.roll_back(done, RollbackTrigger::CriticalServiceOrBootLoop { detail });
        }
        self.judge_trial(clock(), signals, probe)?;
        saved
    }

    fn begin_trial(&mut self, at: i64) {
        let mut trial = DeadManRollbackTimer::arm(at, self.soak_secs, true);
        trial.max_boot_loops = MAX_STARTS;
        self.state.trial = Some(trial);
    }

    /// Records that `wanted` could not be activated and the last snapshot is
    /// back.
    fn not_activated(&mut self, wanted: &Wanted, error: &DeployError, known_good: bool, now: i64) {
        let (reason, retry) = reason_of(error);
        self.set_failed(
            wanted.policy.bundle.clone(),
            wanted.native.enforcing,
            reason.clone(),
            now,
            retry,
        );
        self.reports.push(if known_good {
            Report::Refused { reason }
        } else {
            // The snapshot is from before the policy that was on trial.
            self.state.back_to_previous();
            Report::RolledBack { reason }
        });
        let _ = self.save();
    }

    /// Sets the status from the state.
    fn show(&mut self) {
        let deployed = self.state.deployed.as_ref();
        self.status = Status {
            phase: match deployed {
                None => Phase::Off,
                Some(d) if !d.enforcing => Phase::Auditing,
                Some(_) if self.state.trial.is_some() => Phase::Proving,
                Some(_) => Phase::Enforcing,
            },
            detail: if self.state.trial.is_some() {
                "waiting for the device to show it still works; otherwise the previous policy \
                 comes back"
                    .to_owned()
            } else {
                String::new()
            },
            policy: deployed.map(|d| d.policy.clone()),
            os_policies: deployed
                .map(|d| d.units.iter().map(|u| u.policy_id).collect())
                .unwrap_or_default(),
            unenforced: deployed.map(|d| d.unenforced.clone()).unwrap_or_default(),
            notes: deployed.map(|d| d.notes.clone()).unwrap_or_default(),
        };
    }

    /// Writes the state. [`Self::tick`] tries again if that fails.
    fn save(&mut self) -> Result<(), DeployError> {
        let result = serde_json::to_vec(&self.state)
            .map_err(|e| e.to_string())
            .and_then(|raw| atomic_write(&self.path, &raw).map_err(|e| e.to_string()));
        self.unsaved = result.is_err();
        result.map_err(DeployError::StateNotSaved)
    }
}

impl State {
    /// The policy from before the deployed one is on the device again.
    fn back_to_previous(&mut self) {
        self.deployed = self.previous.take();
        self.trial = None;
        self.starts = 0;
        self.activating = false;
        self.offline = false;
    }
}

/// Why a deployment failed, and whether it may work later without a change.
fn reason_of(error: &DeployError) -> (String, bool) {
    match error {
        DeployError::PreDeployLintBlocked { report } => {
            let found: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.severity == LintSeverity::Error)
                .map(|f| format!("{} {}", f.code, f.message))
                .collect();
            (format!("the policy is unsafe: {}", found.join("; ")), false)
        }
        other => (other.to_string(), true),
    }
}

/// Every OS policy the state in `dir` says Palisade deployed. Empty if it
/// cannot be read.
#[must_use]
pub fn owned_by_state(dir: &std::path::Path) -> BTreeSet<Guid> {
    std::fs::read(dir.join("state.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice::<State>(&raw).ok())
        .map(|s| s.owned)
        .unwrap_or_default()
}

fn units(plan: &MultiPolicyPlan) -> Vec<CiPolicy> {
    plan.units.iter().map(|u| u.policy.clone()).collect()
}

/// Whether the OS applies `deployed`: every policy active from an unchanged
/// file, and blocking if it should.
fn is_applied(observed: &ActivePolicySnapshot, deployed: &Deployed) -> bool {
    deployed.units.iter().all(|unit| {
        let digest = compile_cip(unit).map(|b| sha256_lower(&b)).ok();
        observed.policies.iter().any(|p| {
            p.policy_id == unit.policy_id
                && p.is_effective
                && p.is_enforced == deployed.enforcing
                && Some(&p.raw_sha256) == digest.as_ref()
        })
    })
}

#[cfg(test)]
mod tests;
