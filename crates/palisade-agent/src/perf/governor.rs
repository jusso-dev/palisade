//! The `resources` subsystem (#65): samples the agent's and the system's
//! resource use, keeps the 5-minute CPU average, and publishes the
//! scheduler's decision for the background throttles.
//!
//! The measurements come through a [`Probe`]: on Windows
//! `GetProcessTimes`, `K32GetProcessMemoryInfo`, `GetSystemTimes`,
//! `GetDiskFreeSpaceExW` on the agent's data volume and
//! `GetSystemPowerStatus` (no extra dependency, as #65 suggests); elsewhere
//! nothing is measured and background work runs at the burst budget. The
//! user-activity and presentation signals need the session helper (#56)
//! and stay unknown until it lands.
//!
//! [`Governor`] is the pure part, tested with scripted samples. Its health
//! is `Degraded` while background work is paused for `LowDisk` or
//! `MemoryHard`, which need an administrator; the other pauses are normal
//! operation and stay `Healthy`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::platform::{Clock, MonotonicTime};
use palisade_proto::policy_bundle::select::Load;

use super::Budgets;
use super::coexistence::{
    DEFAULT_WARN_HEADROOM, EtwInteropStatus, EtwSessionProbe, NoEtwSessionProbe, platform_etw_probe,
};
use super::cpu_cap::{CpuCapBackend, NoopCpuCapBackend, platform_backend as platform_cpu_cap};
use super::exclusions::{self, Exclusions, Protected};
use super::schedule::{self, Decision, PauseReason, Signals};
use super::signals::{AdaptiveSignalProbes, BatteryProbe, PresentationProbe, UserIdleProbe};
use super::throttle::SharedDecision;
use crate::policy_cache::PolicyCache;
use crate::profile::DeviceClass;
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

/// How often the governor samples.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
/// The window of the CPU average (#65: 5 minutes).
pub const CPU_WINDOW: Duration = Duration::from_secs(5 * 60);

/// One reading. `None` where the platform cannot tell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sample {
    /// The agent's total CPU time (user and kernel, all threads), in
    /// microseconds.
    pub agent_cpu_us: Option<u64>,
    /// The system's busy and total CPU time, in any common unit.
    pub system_cpu: Option<(u64, u64)>,
    /// The agent's resident memory, in bytes.
    pub memory_bytes: Option<u64>,
    /// Free space on the agent's data volume, in bytes.
    pub free_disk_bytes: Option<u64>,
    /// On battery, with this charge in percent. `None` on AC power or
    /// when unknown.
    pub battery_pct: Option<u8>,
    /// Time since the most recent input across active interactive sessions.
    pub interactive_idle: Option<Duration>,
    /// Whether a fullscreen or presentation app is active. `None` when unknown.
    pub presentation: Option<bool>,
    /// The first scan of the files is not finished.
    pub first_scan: bool,
}

/// Reads the resources. Called off the async workers.
pub trait Probe: Send + Sync {
    /// One reading now.
    fn sample(&self) -> Sample;
}

/// Measures nothing: the probe where the platform has none.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoProbe;

impl Probe for NoProbe {
    fn sample(&self) -> Sample {
        Sample::default()
    }
}

/// The pure governor: turns samples into a decision.
#[derive(Debug, Clone)]
pub struct Governor {
    budgets: Budgets,
    cpus: u32,
    /// (monotonic µs, agent CPU µs), oldest first, spanning the window.
    cpu: VecDeque<(u64, u64)>,
    last_system: Option<(u64, u64)>,
    busy_since: Option<u64>,
}

impl Governor {
    /// A governor for `budgets` on a machine with `cpus` logical CPUs.
    #[must_use]
    pub fn new(budgets: Budgets, cpus: u32) -> Self {
        Self {
            budgets,
            cpus: cpus.max(1),
            cpu: VecDeque::new(),
            last_system: None,
            busy_since: None,
        }
    }

    /// The budgets.
    #[must_use]
    pub const fn budgets(&self) -> &Budgets {
        &self.budgets
    }

    /// Replaces the active budgets (#446).
    pub fn set_budgets(&mut self, budgets: Budgets) {
        self.budgets = budgets;
    }

    /// Records `s`, taken at `now`, and returns the decision and the
    /// signals it was made from.
    pub fn observe(&mut self, s: &Sample, now: MonotonicTime) -> (Decision, Signals) {
        let window = u64::try_from(CPU_WINDOW.as_micros()).unwrap_or(u64::MAX);
        if let Some(cpu) = s.agent_cpu_us {
            // A counter that went backwards (a new process) starts again.
            if self.cpu.back().is_some_and(|&(t, c)| c > cpu || t > now.0) {
                self.cpu.clear();
            }
            self.cpu.push_back((now.0, cpu));
            while self
                .cpu
                .get(1)
                .is_some_and(|&(t, _)| now.0.saturating_sub(t) >= window)
            {
                self.cpu.pop_front();
            }
        }
        let cpu_avg_bp = match (self.cpu.front(), self.cpu.back()) {
            (Some(&(t0, c0)), Some(&(t1, c1))) if t1 > t0 => {
                let wall = u128::from(t1 - t0) * u128::from(self.cpus);
                u32::try_from(u128::from(c1 - c0) * 10_000 / wall).ok()
            }
            _ => None,
        };
        let mut system_busy_secs = 0;
        if let Some((busy, total)) = s.system_cpu {
            if let Some((b0, t0)) = self.last_system
                && total > t0
                && busy >= b0
            {
                let pct = (busy - b0).saturating_mul(100) / (total - t0);
                if pct > u64::from(schedule::SYSTEM_BUSY_PCT) {
                    let since = *self.busy_since.get_or_insert(now.0);
                    system_busy_secs = now.0.saturating_sub(since) / 1_000_000;
                } else {
                    self.busy_since = None;
                }
            }
            self.last_system = Some((busy, total));
        }
        let mb = |b: u64| b / (1 << 20);
        let signals = Signals {
            memory_mb: s
                .memory_bytes
                .map(|b| u32::try_from(mb(b)).unwrap_or(u32::MAX)),
            free_disk_mb: s.free_disk_bytes.map(mb),
            cpu_avg_bp,
            system_busy_secs,
            battery_pct: s.battery_pct,
            user_active: s
                .interactive_idle
                .is_some_and(|idle| idle < schedule::USER_IDLE_GRACE),
            presentation: s.presentation.unwrap_or(false),
            first_scan: s.first_scan,
        };
        (schedule::decide(&self.budgets, &signals), signals)
    }
}

/// The health for a decision.
#[must_use]
pub fn health_of(d: Decision) -> Health {
    match d {
        Decision::Pause(PauseReason::LowDisk) => Health::Degraded(
            "LowDisk: free space is below disk_space_min_free_mb; background scans are paused"
                .into(),
        ),
        Decision::Pause(PauseReason::MemoryHard) => Health::Degraded(
            "MemoryHard: agent memory is above memory_hard_mb; background scans are paused".into(),
        ),
        _ => Health::Healthy,
    }
}

fn merge_health(base: Health, extra: Health) -> Health {
    match (base, extra) {
        (Health::Healthy, other) | (other, Health::Healthy) => other,
        (Health::Degraded(a), Health::Degraded(b)) => Health::Degraded(format!("{a}; {b}")),
        (Health::Unhealthy(a), Health::Unhealthy(b))
        | (Health::Unhealthy(a), Health::Degraded(b))
        | (Health::Degraded(a), Health::Unhealthy(b)) => Health::Unhealthy(format!("{a}; {b}")),
    }
}

fn combine_health(
    base: Health,
    etw: Health,
    cpu_cap_error: Option<&str>,
    refusals: &[String],
) -> Health {
    let mut h = merge_health(base, etw);
    if let Some(err) = cpu_cap_error {
        h = merge_health(h, Health::Degraded(format!("CpuHardCap: {err}")));
    }
    if !refusals.is_empty() {
        let summary = format!(
            "PerfPolicyRefused: {} item(s) refused ({})",
            refusals.len(),
            refusals.join("; ")
        );
        h = merge_health(h, Health::Degraded(summary));
    }
    h
}

#[derive(Debug)]
struct PolicyState {
    last_applied: Option<(u64, Load)>,
    refusals: Vec<String>,
    applied_hard_cap_bp: Option<u32>,
    cpu_cap_error: Option<String>,
    etw_health: Health,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            last_applied: None,
            refusals: Vec::new(),
            applied_hard_cap_bp: None,
            cpu_cap_error: None,
            etw_health: Health::Healthy,
        }
    }
}

/// The `resources` subsystem.
pub struct ResourceGovernor {
    class: DeviceClass,
    governor: Mutex<Governor>,
    probe: Arc<dyn Probe>,
    signal_probes: AdaptiveSignalProbes,
    cpu_cap: Arc<dyn CpuCapBackend>,
    etw_probe: Arc<dyn EtwSessionProbe>,
    etw_warn_headroom: usize,
    clock: Arc<dyn Clock + Send + Sync>,
    decision: Arc<SharedDecision>,
    io_bytes_per_sec: Arc<AtomicU64>,
    exclusions: Arc<Mutex<Exclusions>>,
    protected: Protected,
    cache: Option<Arc<PolicyCache>>,
    on_shrink_caches: Mutex<Vec<Arc<dyn Fn() + Send + Sync>>>,
    memory_over_soft: AtomicBool,
    shrink_triggers: AtomicU64,
    last_sample: Mutex<Option<Sample>>,
    policy_state: Mutex<PolicyState>,
    health: Mutex<Health>,
    /// Set once the first scan of the files has finished.
    scanned: std::sync::OnceLock<Arc<AtomicBool>>,
}

/// Per-subsystem resource metrics snapshot exposed by [`ResourceGovernor`] (#65).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PerfMetricsSummary {
    /// Most recent resident memory observation, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    /// Most recent free disk space observation on the data volume, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_disk_bytes: Option<u64>,
    /// Number of times `shrink_caches` memory pressure triggered cache eviction.
    pub shrink_triggers: u64,
    /// Current I/O rate ceiling for background scans (bytes/sec).
    pub io_bytes_per_sec: u64,
    /// Whether background scans are currently paused by the governor.
    pub paused: bool,
    /// Whether memory soft-limit cache shrinking is currently active.
    pub shrink_caches: bool,
}

impl std::fmt::Debug for ResourceGovernor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceGovernor")
            .field("class", &self.class)
            .field("decision", &self.decision.get())
            .finish_non_exhaustive()
    }
}

impl ResourceGovernor {
    /// The subsystem's name.
    pub const NAME: &'static str = "resources";

    /// A governor for `budgets`, reading `probe` on `clock`.
    pub fn new(
        budgets: Budgets,
        probe: Arc<dyn Probe>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let cpus = std::thread::available_parallelism()
            .map_or(1, |n| u32::try_from(n.get()).unwrap_or(u32::MAX));
        let io = budgets.io_bytes_per_sec();
        Self {
            class: DeviceClass::Workstation,
            governor: Mutex::new(Governor::new(budgets, cpus)),
            probe,
            signal_probes: AdaptiveSignalProbes::none(),
            cpu_cap: Arc::new(NoopCpuCapBackend),
            etw_probe: Arc::new(NoEtwSessionProbe),
            etw_warn_headroom: DEFAULT_WARN_HEADROOM,
            clock,
            decision: Arc::new(SharedDecision::new(budgets.cpu_burst_bp)),
            io_bytes_per_sec: Arc::new(AtomicU64::new(io)),
            exclusions: Arc::new(Mutex::new(Exclusions::default())),
            protected: Protected::current(&[]),
            cache: None,
            on_shrink_caches: Mutex::new(Vec::new()),
            memory_over_soft: AtomicBool::new(false),
            shrink_triggers: AtomicU64::new(0),
            last_sample: Mutex::new(None),
            policy_state: Mutex::new(PolicyState {
                etw_health: Health::Healthy,
                ..PolicyState::default()
            }),
            health: Mutex::new(Health::Healthy),
            scanned: std::sync::OnceLock::new(),
        }
    }

    /// Lets background work use the burst budget until `scanned` is set, which
    /// the inventory does when its first scan ends.
    pub fn attach_first_scan(&self, scanned: Arc<AtomicBool>) {
        let _ = self.scanned.set(scanned);
    }

    /// The governor for this platform, with the budgets of `class`.
    #[must_use]
    pub fn for_platform(class: DeviceClass) -> Self {
        #[cfg(windows)]
        let probe: Arc<dyn Probe> = Arc::new(WindowsProbe::new());
        #[cfg(not(windows))]
        let probe: Arc<dyn Probe> = Arc::new(NoProbe);
        let mut g = Self::new(
            Budgets::for_class(class),
            probe,
            Arc::new(crate::platform::SystemClock),
        )
        .with_cpu_cap(platform_cpu_cap())
        .with_etw_probe(platform_etw_probe());
        g.class = class;
        g
    }

    /// Uses `class` as the base device class when applying policy overrides.
    #[must_use]
    pub const fn with_device_class(mut self, class: DeviceClass) -> Self {
        self.class = class;
        self
    }

    /// Uses `backend` to enforce `perf.cpu_hard_cap_pct` as a coarse OS-level
    /// backstop alongside cooperative governor pacing (#65).
    #[must_use]
    pub fn with_cpu_cap(mut self, backend: Arc<dyn CpuCapBackend>) -> Self {
        self.cpu_cap = backend;
        let cap = self.budgets().cpu_hard_cap_bp;
        self.sync_cpu_cap(cap);
        self
    }

    /// Uses `probes` to supply battery, fullscreen/presentation, and user-idle
    /// signals on every sample (#65).
    #[must_use]
    pub fn with_signal_probes(mut self, probes: AdaptiveSignalProbes) -> Self {
        self.signal_probes = probes;
        self
    }

    /// Attaches a mockable [`BatteryProbe`] to this governor (#65).
    #[must_use]
    pub fn with_battery_probe(mut self, probe: Arc<dyn BatteryProbe>) -> Self {
        self.signal_probes = self.signal_probes.with_battery(probe);
        self
    }

    /// Attaches a mockable [`PresentationProbe`] to this governor (#65).
    #[must_use]
    pub fn with_presentation_probe(mut self, probe: Arc<dyn PresentationProbe>) -> Self {
        self.signal_probes = self.signal_probes.with_presentation(probe);
        self
    }

    /// Attaches a mockable [`UserIdleProbe`] to this governor (#65).
    #[must_use]
    pub fn with_user_idle_probe(mut self, probe: Arc<dyn UserIdleProbe>) -> Self {
        self.signal_probes = self.signal_probes.with_user_idle(probe);
        self
    }

    /// Attaches an [`EtwSessionProbe`] for ETW-session-limit coexistence health
    /// diagnostics (#65).
    #[must_use]
    pub fn with_etw_probe(mut self, probe: Arc<dyn EtwSessionProbe>) -> Self {
        self.etw_probe = probe;
        self
    }

    /// Uses `protected` when validating policy exclusions.
    #[must_use]
    pub fn with_protected(mut self, protected: Protected) -> Self {
        self.protected = protected;
        self
    }

    /// Reads `perf.*` budget overrides and `exclusions.*` from `cache` (#446),
    /// applying the active policy immediately and re-applying whenever it
    /// changes.
    #[must_use]
    pub fn with_policy_cache(mut self, cache: Arc<PolicyCache>) -> Self {
        self.cache = Some(cache);
        self.apply_policy();
        self
    }

    /// The decision the background throttles follow.
    #[must_use]
    pub fn decision(&self) -> Arc<SharedDecision> {
        Arc::clone(&self.decision)
    }

    /// The live background read rate in bytes per second, updated when a
    /// policy overrides `perf.io_read_mbps_background` (#446).
    #[must_use]
    pub fn io_bytes_per_sec(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.io_bytes_per_sec)
    }

    /// The live validated performance exclusions from the running policy
    /// (#446).
    #[must_use]
    pub fn exclusions(&self) -> Arc<Mutex<Exclusions>> {
        Arc::clone(&self.exclusions)
    }

    /// The budgets.
    #[must_use]
    pub fn budgets(&self) -> Budgets {
        *self
            .governor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .budgets()
    }

    /// Applies `perf.*` and `exclusions.*` from the attached [`PolicyCache`],
    /// recording any refused budgets or exclusions in health (#446).
    pub fn apply_policy(&self) {
        let Some(cache) = &self.cache else {
            return;
        };
        let active = cache.current();
        let key = (active.policy_version(), active.load());
        let handle = active.policy();
        let policy = &handle.policy().document().policy;
        let now = self.clock.now_utc().0.div_euclid(1_000_000);
        let generated_at = active
            .header()
            .map(|h| h.generated_at.div_euclid(1_000_000));
        self.apply_policy_inner(policy, generated_at, now, Some(key));
    }

    /// Applies `perf.*` and `exclusions.*` from an explicit [`palisade_policy::model::Policy`]
    /// at `now` (seconds since epoch), recording any refused budgets or
    /// exclusions in health (#446).
    pub fn apply_policy_document(
        &self,
        policy: &palisade_policy::model::Policy,
        generated_at: Option<i64>,
        now: i64,
    ) {
        self.apply_policy_inner(policy, generated_at, now, None);
    }

    fn sync_cpu_cap(&self, target: Option<u32>) {
        let current = self
            .policy_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .applied_hard_cap_bp;
        if current == target {
            return;
        }
        let outcome = match target {
            Some(bp) => self.cpu_cap.set_hard_cap_bp(bp),
            None => self.cpu_cap.clear_hard_cap(),
        };
        let mut st = self
            .policy_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match outcome {
            Ok(()) => {
                st.applied_hard_cap_bp = target;
                st.cpu_cap_error = None;
                tracing::info!(cpu_hard_cap_bp = target, "updated OS CPU hard-cap backstop");
            }
            Err(err) => {
                tracing::warn!(
                    cpu_hard_cap_bp = target,
                    error = %err,
                    "could not apply OS CPU hard-cap backstop; cooperative pacing remains active"
                );
                st.cpu_cap_error = Some(err.to_string());
            }
        }
        let d = self.decision.get();
        let next = combine_health(
            health_of(d),
            st.etw_health.clone(),
            st.cpu_cap_error.as_deref(),
            &st.refusals,
        );
        drop(st);
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = next;
    }

    fn apply_policy_inner(
        &self,
        policy: &palisade_policy::model::Policy,
        generated_at: Option<i64>,
        now: i64,
        key: Option<(u64, palisade_proto::policy_bundle::select::Load)>,
    ) {
        let mut refusals = Vec::new();
        let mut next_hard_cap = None;
        match Budgets::from_policy(self.class, policy) {
            Ok(budgets) => {
                next_hard_cap = Some(budgets.cpu_hard_cap_bp);
                self.io_bytes_per_sec
                    .store(budgets.io_bytes_per_sec(), Ordering::Relaxed);
                self.governor
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .set_budgets(budgets);
            }
            Err(err) => {
                tracing::error!(error = %err, "policy perf budgets refused; keeping previous budgets");
                refusals.push(format!("perf budget: {err}"));
            }
        }

        let candidates = exclusions::from_policy(policy, generated_at, now);
        let (built, refused) = Exclusions::build(candidates, &self.protected, now);
        *self
            .exclusions
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = built;
        for (ex, err) in refused {
            refusals.push(format!("{} ({err})", ex.pattern));
        }

        if let Some(cap) = next_hard_cap {
            self.sync_cpu_cap(cap);
        }

        let (etw_health, cpu_cap_error) = {
            let mut st = self
                .policy_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(k) = key {
                st.last_applied = Some(k);
            }
            st.refusals.clone_from(&refusals);
            (st.etw_health.clone(), st.cpu_cap_error.clone())
        };
        let d = self.decision.get();
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = combine_health(
            health_of(d),
            etw_health,
            cpu_cap_error.as_deref(),
            &refusals,
        );
    }

    fn sync_policy(&self) {
        let Some(cache) = &self.cache else {
            return;
        };
        let active = cache.current();
        let key = (active.policy_version(), active.load());
        let changed = self
            .policy_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_applied
            != Some(key);
        if changed {
            self.apply_policy();
        }
    }

    /// Attaches a cache-shrink callback invoked whenever resident memory
    /// exceeds `memory_soft_mb` (#65).
    #[must_use]
    pub fn with_cache_shrinker(self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.attach_cache_shrinker(hook);
        self
    }

    /// Registers an additional cache-shrink callback after construction,
    /// before the first sample runs (#65).
    pub fn attach_cache_shrinker(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.on_shrink_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }

    /// Current per-subsystem resource metrics snapshot (#65).
    #[must_use]
    pub fn metrics_summary(&self) -> PerfMetricsSummary {
        let decision = self.decision.get();
        let sample = *self
            .last_sample
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        PerfMetricsSummary {
            memory_bytes: sample.and_then(|s| s.memory_bytes),
            free_disk_bytes: sample.and_then(|s| s.free_disk_bytes),
            shrink_triggers: self.shrink_triggers.load(Ordering::Relaxed),
            io_bytes_per_sec: self.io_bytes_per_sec.load(Ordering::Relaxed),
            paused: matches!(decision, Decision::Pause(_)),
            shrink_caches: self.memory_over_soft.load(Ordering::Relaxed),
        }
    }

    /// Takes one sample and publishes the decision.
    pub fn sample(&self) -> Decision {
        self.sync_policy();
        let mut s = self.probe.sample();
        self.signal_probes.apply_to(&mut s);
        s.first_scan = self
            .scanned
            .get()
            .is_some_and(|done| !done.load(Ordering::Acquire));
        *self
            .last_sample
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(s);
        let (d, signals, over_soft_memory) = {
            let mut g = self.governor.lock().unwrap_or_else(PoisonError::into_inner);
            let (d, signals) = g.observe(&s, self.clock.monotonic());
            let over_soft = signals
                .memory_mb
                .is_some_and(|m| m > g.budgets().memory_soft_mb);
            (d, signals, over_soft)
        };
        let prev = self.decision.get();
        if prev != d {
            tracing::info!(decision = ?d, ?signals, "background work schedule changed");
        }
        self.decision.set(d);
        self.memory_over_soft
            .store(over_soft_memory, Ordering::Relaxed);
        if over_soft_memory {
            let hooks = self
                .on_shrink_caches
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if !hooks.is_empty() {
                self.shrink_triggers.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    event = "perf.shrink_caches",
                    memory_bytes = ?s.memory_bytes,
                    hooks = hooks.len(),
                    "memory above soft budget; shrinking caches"
                );
                for shrink in hooks {
                    shrink();
                }
            }
        }
        let etw_health = self.etw_probe.snapshot().map_or(Health::Healthy, |snap| {
            EtwInteropStatus::assess(snap, self.etw_warn_headroom).to_health()
        });
        let (refusals, cpu_cap_error) = {
            let mut st = self
                .policy_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            st.etw_health = etw_health.clone();
            (st.refusals.clone(), st.cpu_cap_error.clone())
        };
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = combine_health(
            health_of(d),
            etw_health,
            cpu_cap_error.as_deref(),
            &refusals,
        );
        d
    }
}

impl Subsystem for ResourceGovernor {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            ctx.set_ready();
            let mut tick = tokio::time::interval(SAMPLE_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    _ = tick.tick() => {
                        let this = Arc::clone(&self);
                        tokio::task::spawn_blocking(move || this.sample())
                            .await
                            .map_err(|e| SubsystemError::new(format!("resource sample: {e}")))?;
                    }
                }
            }
        })
    }

    fn health(&self) -> Health {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The Windows probe, through `crate::ffi`.
#[cfg(windows)]
#[derive(Debug)]
pub struct WindowsProbe {
    data_dir: Option<std::path::PathBuf>,
}

#[cfg(windows)]
impl WindowsProbe {
    /// A probe measuring free space where the agent keeps its data.
    #[must_use]
    pub fn new() -> Self {
        Self {
            data_dir: crate::config::default_path()
                .ok()
                .flatten()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf)),
        }
    }
}

#[cfg(windows)]
impl Default for WindowsProbe {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl Probe for WindowsProbe {
    fn sample(&self) -> Sample {
        let r = crate::ffi::resource_sample(self.data_dir.as_deref());
        Sample {
            agent_cpu_us: r.agent_cpu_us,
            system_cpu: r.system_cpu,
            memory_bytes: r.memory_bytes,
            free_disk_bytes: r.free_disk_bytes,
            battery_pct: r.battery_pct,
            interactive_idle: r.interactive_idle,
            presentation: r.presentation,
            // The resource subsystem knows; the OS does not.
            first_scan: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::DeviceClass;

    const S: u64 = 1_000_000;

    fn ws() -> Budgets {
        Budgets::for_class(DeviceClass::Workstation)
    }

    #[test]
    fn recent_input_pauses_and_idle_or_unavailable_sessions_allow_background_work() {
        let mut governor = Governor::new(ws(), 1);
        for (idle, expected) in [
            (Some(Duration::ZERO), true),
            (
                Some(schedule::USER_IDLE_GRACE - Duration::from_millis(1)),
                true,
            ),
            (Some(schedule::USER_IDLE_GRACE), false),
            (None, false),
        ] {
            let (decision, signals) = governor.observe(
                &Sample {
                    interactive_idle: idle,
                    ..Default::default()
                },
                MonotonicTime(0),
            );
            assert_eq!(signals.user_active, expected);
            assert_eq!(
                decision == Decision::Pause(PauseReason::UserActive),
                expected
            );
        }
    }

    #[test]
    fn the_cpu_average_spans_five_minutes_on_every_cpu() {
        let mut g = Governor::new(ws(), 4);
        let mut d = Decision::Pause(PauseReason::LowDisk);
        // 2% of 4 CPUs is 80 ms of CPU per second.
        for i in 0..=120u64 {
            let s = Sample {
                agent_cpu_us: Some(i * 5 * 80_000),
                ..Sample::default()
            };
            let (next, signals) = g.observe(&s, MonotonicTime(i * 5 * S));
            d = next;
            if i > 0 {
                assert_eq!(signals.cpu_avg_bp, Some(200), "{i}");
            }
        }
        // Over the 1% average: background work drops to the average budget.
        assert_eq!(
            d,
            Decision::Run {
                cpu_bp: 100,
                shrink_caches: false
            }
        );
        // The window keeps about 5 minutes.
        assert!(g.cpu.len() <= 62, "{}", g.cpu.len());
        // A counter that goes backwards starts again.
        let (_, s) = g.observe(
            &Sample {
                agent_cpu_us: Some(1),
                ..Sample::default()
            },
            MonotonicTime(700 * S),
        );
        assert_eq!(s.cpu_avg_bp, None);
        assert_eq!(g.budgets().cpu_avg_bp, 100);
    }

    #[test]
    fn a_busy_system_pauses_after_thirty_seconds() {
        let mut g = Governor::new(ws(), 1);
        let busy = |n: u64| Sample {
            system_cpu: Some((n * 90, n * 100)),
            ..Sample::default()
        };
        assert!(g.observe(&busy(0), MonotonicTime(0)).0.runs());
        assert!(g.observe(&busy(1), MonotonicTime(5 * S)).0.runs());
        assert!(g.observe(&busy(2), MonotonicTime(20 * S)).0.runs());
        assert_eq!(
            g.observe(&busy(3), MonotonicTime(35 * S)).0,
            Decision::Pause(PauseReason::SystemBusy)
        );
        // Calm again: runs.
        let calm = Sample {
            system_cpu: Some((3 * 90 + 10, 4 * 100)),
            ..Sample::default()
        };
        assert!(g.observe(&calm, MonotonicTime(40 * S)).0.runs());
    }

    #[test]
    fn disk_memory_and_battery_reach_the_decision_and_health() {
        let mut g = Governor::new(ws(), 1);
        let low_disk = Sample {
            free_disk_bytes: Some(512 << 20),
            ..Sample::default()
        };
        let (d, s) = g.observe(&low_disk, MonotonicTime(0));
        assert_eq!(s.free_disk_mb, Some(512));
        assert_eq!(d, Decision::Pause(PauseReason::LowDisk));
        assert!(matches!(health_of(d), Health::Degraded(m) if m.starts_with("LowDisk")));
        let big = Sample {
            memory_bytes: Some(401 << 20),
            ..Sample::default()
        };
        let d = g.observe(&big, MonotonicTime(S)).0;
        assert!(matches!(health_of(d), Health::Degraded(m) if m.starts_with("MemoryHard")));
        let soft = Sample {
            memory_bytes: Some(200 << 20),
            battery_pct: Some(50),
            ..Sample::default()
        };
        assert_eq!(
            g.observe(&soft, MonotonicTime(2 * S)).0,
            Decision::Run {
                cpu_bp: 2_500,
                shrink_caches: true
            }
        );
        let flat = Sample {
            battery_pct: Some(5),
            ..Sample::default()
        };
        let d = g.observe(&flat, MonotonicTime(3 * S)).0;
        assert_eq!(d, Decision::Pause(PauseReason::Battery));
        assert_eq!(health_of(d), Health::Healthy);
    }

    #[tokio::test(start_paused = true)]
    async fn the_subsystem_publishes_decisions_and_stops() {
        #[derive(Debug)]
        struct LowDisk;
        impl Probe for LowDisk {
            fn sample(&self) -> Sample {
                Sample {
                    free_disk_bytes: Some(0),
                    ..Sample::default()
                }
            }
        }
        let g = Arc::new(ResourceGovernor::new(
            ws(),
            Arc::new(LowDisk),
            Arc::new(crate::platform::SystemClock),
        ));
        assert_eq!(g.name(), "resources");
        assert_eq!(g.criticality(), Criticality::NonCritical);
        assert_eq!(g.budgets(), ws());
        let decision = g.decision();
        assert!(decision.get().runs());
        let (ctx, stop) = crate::subsystem::test_context("resources");
        let run = tokio::spawn(Arc::clone(&g).run(ctx));
        tokio::time::sleep(SAMPLE_INTERVAL * 2).await;
        assert_eq!(decision.get(), Decision::Pause(PauseReason::LowDisk));
        assert!(matches!(g.health(), Health::Degraded(_)));
        assert!(format!("{g:?}").contains("LowDisk"));
        stop();
        run.await.unwrap().unwrap();
        assert_eq!(NoProbe.sample(), Sample::default());
        let p = ResourceGovernor::for_platform(DeviceClass::Server);
        assert_eq!(p.budgets().cpu_burst_bp, 1_000);
    }

    #[test]
    fn policy_perf_overrides_and_exclusions_apply_and_report_refusals() {
        use palisade_policy::bundle::{
            Body, BundleLimits, Header, PolicyBundle, SourceRevisions, Target, TargetScope,
        };
        use palisade_policy::model::{PerfBudgets, PerfDeviceClass, PerfExclusion, Timestamp};

        const NOW: i64 = 1_800_000_000;

        #[derive(Debug)]
        struct FixedClock(i64);
        impl Clock for FixedClock {
            fn now_utc(&self) -> palisade_core::platform::UtcTime {
                palisade_core::platform::UtcTime(self.0 * 1_000_000)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        let facts = crate::policy_cache::builtin::AgentFacts::default();
        let mut doc = crate::policy_cache::builtin::Builtin::FirstInstall.document(&facts);
        doc.policy.perf.io_read_mbps_background = Some(42);
        doc.policy.perf.by_device_class.insert(
            PerfDeviceClass::Server,
            PerfBudgets {
                cpu_burst_pct: Some("5".parse().unwrap()),
                ..PerfBudgets::default()
            },
        );
        doc.policy
            .exclusions
            .inventory_exclusions
            .push(PerfExclusion {
                pattern: r"D:\Data\Builds".to_owned(),
                owner: "build-team".to_owned(),
                reason: "ephemeral build output".to_owned(),
                created_at: Some(Timestamp(NOW - 60)),
                expires_at: Timestamp(NOW + 30 * 86_400),
            });
        doc.policy
            .exclusions
            .inventory_exclusions
            .push(PerfExclusion {
                pattern: r"C:\Windows\System32".to_owned(),
                owner: "ops".to_owned(),
                reason: "should be refused".to_owned(),
                created_at: Some(Timestamp(NOW - 60)),
                expires_at: Timestamp(NOW + 30 * 86_400),
            });
        doc.policy.exclusions.hash_skip_paths.push(PerfExclusion {
            pattern: r"D:\BigData\Raw".to_owned(),
            owner: "data-team".to_owned(),
            reason: "large binary blobs".to_owned(),
            created_at: Some(Timestamp(NOW - 60)),
            expires_at: Timestamp(NOW + 30 * 86_400),
        });
        doc.policy
            .exclusions
            .monitoring_exclusions
            .push(PerfExclusion {
                pattern: r"C:\Program Files\Db\worker.exe".to_owned(),
                owner: "dba-team".to_owned(),
                reason: "noisy worker process".to_owned(),
                created_at: Some(Timestamp(NOW - 60)),
                expires_at: Timestamp(NOW + 30 * 86_400),
            });

        // Round-trip through a compiled bundle so server-only owner/created_at
        // stripping is exercised end to end.
        let mut raw = [0u8; 16];
        raw[0] = 1;
        raw[6] = 0x70;
        raw[8] = 0x80;
        let tenant = palisade_core::Uuid7::from_bytes(raw).unwrap();
        let header = Header::new(
            Target {
                tenant,
                scope: TargetScope::Group(tenant),
            },
            1,
            (NOW - 120) * 1_000_000,
        );
        let sources = SourceRevisions {
            policies: vec![(doc.policy.id, doc.policy.revision)],
            libraries: Vec::new(),
        };
        let bundle = PolicyBundle::new(header, Body::new(doc, Vec::new(), sources).unwrap());
        let decoded =
            PolicyBundle::decode(&bundle.to_bytes().unwrap(), &BundleLimits::DEFAULT).unwrap();
        let gen_secs = decoded.header.generated_at.div_euclid(1_000_000);

        let g = ResourceGovernor::new(
            Budgets::for_class(DeviceClass::Server),
            Arc::new(NoProbe),
            Arc::new(FixedClock(NOW)),
        )
        .with_device_class(DeviceClass::Server);

        g.apply_policy_document(&decoded.body.document().policy, Some(gen_secs), NOW);
        assert_eq!(g.budgets().cpu_burst_bp, 500);
        assert_eq!(g.budgets().io_read_mbps_background, 42);
        assert_eq!(g.io_bytes_per_sec().load(Ordering::Relaxed), 42 * 1_000_000);
        {
            let ex = g.exclusions();
            let guard = ex.lock().unwrap();
            assert_eq!(
                guard.inventory_paths(NOW),
                vec![r"D:\Data\Builds".to_owned()]
            );
            assert!(guard.skip_hash(r"D:\BigData\Raw\shard.dat", false, NOW));
            assert!(!guard.skip_hash(r"D:\BigData\Raw\evil.exe", true, NOW));
            assert!(guard.skip_monitoring(r"C:\Program Files\Db\worker.exe", None, NOW));
        }
        g.sample();
        assert!(
            matches!(g.health(), Health::Degraded(ref m) if m.contains("PerfPolicyRefused")),
            "expected refused exclusion to surface in health, got {:?}",
            g.health()
        );

        // Replacing with a clean policy clears the degraded status.
        let clean = crate::policy_cache::builtin::Builtin::FirstInstall.document(&facts);
        g.apply_policy_document(&clean.policy, Some(gen_secs), NOW);
        assert_eq!(g.budgets(), Budgets::for_class(DeviceClass::Server));
        g.sample();
        assert_eq!(g.health(), Health::Healthy);
    }

    #[test]
    fn cpu_hard_cap_backend_enforces_updates_clears_and_reports_errors() {
        use super::super::cpu_cap::{CpuCapBackend, CpuCapError};

        #[derive(Debug, Default)]
        struct RecordingCap {
            ops: Mutex<Vec<Option<u32>>>,
            fail_next: Mutex<Option<String>>,
        }

        impl CpuCapBackend for RecordingCap {
            fn set_hard_cap_bp(&self, cpu_bp: u32) -> Result<(), CpuCapError> {
                if let Some(msg) = self.fail_next.lock().unwrap().take() {
                    return Err(CpuCapError::new(msg));
                }
                self.ops.lock().unwrap().push(Some(cpu_bp));
                Ok(())
            }

            fn clear_hard_cap(&self) -> Result<(), CpuCapError> {
                if let Some(msg) = self.fail_next.lock().unwrap().take() {
                    return Err(CpuCapError::new(msg));
                }
                self.ops.lock().unwrap().push(None);
                Ok(())
            }
        }

        #[derive(Debug)]
        struct FixedClock(i64);
        impl Clock for FixedClock {
            fn now_utc(&self) -> palisade_core::platform::UtcTime {
                palisade_core::platform::UtcTime(self.0 * 1_000_000)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        const NOW: i64 = 1_800_000_000;
        let cap = Arc::new(RecordingCap::default());
        let g = ResourceGovernor::new(ws(), Arc::new(NoProbe), Arc::new(FixedClock(NOW)))
            .with_cpu_cap(Arc::clone(&cap) as Arc<dyn CpuCapBackend>);
        assert!(cap.ops.lock().unwrap().is_empty());

        let facts = crate::policy_cache::builtin::AgentFacts::default();
        let mut doc = crate::policy_cache::builtin::Builtin::FirstInstall.document(&facts);
        doc.policy.perf.cpu_hard_cap_pct = Some("30".parse().unwrap());
        g.apply_policy_document(&doc.policy, Some(NOW), NOW);
        assert_eq!(g.budgets().cpu_hard_cap_bp, Some(3_000));
        assert_eq!(*cap.ops.lock().unwrap(), vec![Some(3_000)]);

        // Re-applying the same cap is idempotent.
        g.apply_policy_document(&doc.policy, Some(NOW), NOW);
        assert_eq!(*cap.ops.lock().unwrap(), vec![Some(3_000)]);

        // Updating to a stricter cap updates the backend.
        doc.policy.perf.cpu_hard_cap_pct = Some("15.5".parse().unwrap());
        g.apply_policy_document(&doc.policy, Some(NOW), NOW);
        assert_eq!(*cap.ops.lock().unwrap(), vec![Some(3_000), Some(1_550)]);

        // A backend failure degrades health without crashing, and leaves the
        // previous applied cap tracked so retry succeeds once cleared.
        *cap.fail_next.lock().unwrap() = Some("job assignment denied".to_owned());
        doc.policy.perf.cpu_hard_cap_pct = Some("10".parse().unwrap());
        g.apply_policy_document(&doc.policy, Some(NOW), NOW);
        assert!(
            matches!(g.health(), Health::Degraded(ref m) if m.contains("CpuHardCap: job assignment denied")),
            "{:?}",
            g.health()
        );

        // Clearing the cap clears both the backend and the degraded health.
        doc.policy.perf.cpu_hard_cap_pct = None;
        g.apply_policy_document(&doc.policy, Some(NOW), NOW);
        assert_eq!(
            *cap.ops.lock().unwrap(),
            vec![Some(3_000), Some(1_550), None]
        );
        assert_eq!(g.health(), Health::Healthy);
    }

    #[test]
    fn adaptive_signal_probes_drive_pause_throttle_and_resume_transitions() {
        use super::super::signals::{
            BatteryProbe, BatteryState, PresentationProbe, UserIdleProbe, UserNotificationState,
        };
        use crate::perf::OnBattery;

        struct MockBattery(Mutex<Option<BatteryState>>);
        impl BatteryProbe for MockBattery {
            fn battery_state(&self) -> Option<BatteryState> {
                *self.0.lock().unwrap()
            }
        }

        struct MockPresentation(Mutex<Option<UserNotificationState>>);
        impl PresentationProbe for MockPresentation {
            fn notification_state(&self) -> Option<UserNotificationState> {
                *self.0.lock().unwrap()
            }
        }

        struct MockIdle(Mutex<Option<Duration>>);
        impl UserIdleProbe for MockIdle {
            fn idle_duration(&self) -> Option<Duration> {
                *self.0.lock().unwrap()
            }
        }

        #[derive(Debug)]
        struct FixedClock;
        impl Clock for FixedClock {
            fn now_utc(&self) -> palisade_core::platform::UtcTime {
                palisade_core::platform::UtcTime(0)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        let battery = Arc::new(MockBattery(Mutex::new(Some(BatteryState::ac()))));
        let presentation = Arc::new(MockPresentation(Mutex::new(Some(
            UserNotificationState::AcceptsNotifications,
        ))));
        let idle = Arc::new(MockIdle(Mutex::new(Some(Duration::from_secs(60)))));
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FixedClock);

        let g = ResourceGovernor::new(ws(), Arc::new(NoProbe), Arc::clone(&clock))
            .with_battery_probe(Arc::clone(&battery) as _)
            .with_presentation_probe(Arc::clone(&presentation) as _)
            .with_user_idle_probe(Arc::clone(&idle) as _);

        // 1. AC power, normal desktop, user idle 60s -> runs at burst (25%).
        assert_eq!(
            g.sample(),
            Decision::Run {
                cpu_bp: 2_500,
                shrink_caches: false,
            }
        );

        // 2. User becomes active (idle 5s) -> pauses with UserActive.
        *idle.0.lock().unwrap() = Some(Duration::from_secs(5));
        assert_eq!(g.sample(), Decision::Pause(PauseReason::UserActive));

        // 3. Fullscreen / presentation mode takes precedence over UserActive.
        for state in [
            UserNotificationState::Busy,
            UserNotificationState::RunningD3dFullScreen,
            UserNotificationState::PresentationMode,
        ] {
            *presentation.0.lock().unwrap() = Some(state);
            assert_eq!(
                g.sample(),
                Decision::Pause(PauseReason::Presentation),
                "{state:?}"
            );
        }

        // 4. Low battery (<20%) with OnBattery::Pause takes precedence over presentation.
        *battery.0.lock().unwrap() = Some(BatteryState::on_battery(19));
        assert_eq!(g.sample(), Decision::Pause(PauseReason::Battery));

        // 5. Exiting presentation and going idle still pauses on low battery.
        *presentation.0.lock().unwrap() = Some(UserNotificationState::AcceptsNotifications);
        *idle.0.lock().unwrap() = Some(Duration::from_secs(45));
        assert_eq!(g.sample(), Decision::Pause(PauseReason::Battery));

        // 6. Battery recovers to 20% -> resumes at burst.
        *battery.0.lock().unwrap() = Some(BatteryState::on_battery(20));
        assert_eq!(
            g.sample(),
            Decision::Run {
                cpu_bp: 2_500,
                shrink_caches: false,
            }
        );

        // 7. OnBattery::Reduce throttles to 1/4 burst when <20%, and resumes full on AC.
        let reduce = ResourceGovernor::new(
            ws().with(|b| b.on_battery = OnBattery::Reduce).unwrap(),
            Arc::new(NoProbe),
            clock,
        )
        .with_battery_probe(Arc::clone(&battery) as _)
        .with_presentation_probe(Arc::clone(&presentation) as _)
        .with_user_idle_probe(Arc::clone(&idle) as _);

        *battery.0.lock().unwrap() = Some(BatteryState::on_battery(12));
        assert_eq!(
            reduce.sample(),
            Decision::Run {
                cpu_bp: 625,
                shrink_caches: false,
            }
        );
        *battery.0.lock().unwrap() = Some(BatteryState::ac());
        assert_eq!(
            reduce.sample(),
            Decision::Run {
                cpu_bp: 2_500,
                shrink_caches: false,
            }
        );
    }

    #[test]
    fn etw_session_limit_interop_check_surfaces_in_governor_health() {
        use super::super::coexistence::{EtwSessionProbe, EtwSessionSnapshot};

        struct MockEtw(Mutex<Option<EtwSessionSnapshot>>);
        impl EtwSessionProbe for MockEtw {
            fn snapshot(&self) -> Option<EtwSessionSnapshot> {
                *self.0.lock().unwrap()
            }
        }

        let etw = Arc::new(MockEtw(Mutex::new(Some(EtwSessionSnapshot::new(
            20, true, false,
        )))));
        let g = ResourceGovernor::new(
            ws(),
            Arc::new(NoProbe),
            Arc::new(crate::platform::SystemClock),
        )
        .with_etw_probe(Arc::clone(&etw) as _);

        g.sample();
        assert_eq!(g.health(), Health::Healthy);

        // Approaching limit with kernel logger contention -> Degraded warning.
        *etw.0.lock().unwrap() = Some(EtwSessionSnapshot::new(58, true, true));
        g.sample();
        assert!(
            matches!(g.health(), Health::Degraded(ref m) if m.contains("EtwSessionLimit: 58/64") && m.contains("NT Kernel Logger")),
            "{:?}",
            g.health()
        );

        // Limit reached with Palisade session missing -> Degraded warning.
        *etw.0.lock().unwrap() = Some(EtwSessionSnapshot::new(64, false, true));
        g.sample();
        assert!(
            matches!(g.health(), Health::Degraded(ref m) if m.contains("64/64") && m.contains("Palisade trace session is not running")),
            "{:?}",
            g.health()
        );

        // Headroom restored -> Healthy again.
        *etw.0.lock().unwrap() = Some(EtwSessionSnapshot::new(30, true, false));
        g.sample();
        assert_eq!(g.health(), Health::Healthy);
    }

    #[test]
    fn memory_pressure_invokes_cache_shrinker_and_records_metrics_summary() {
        struct MemProbe(u64);
        impl Probe for MemProbe {
            fn sample(&self) -> Sample {
                Sample {
                    memory_bytes: Some(self.0),
                    free_disk_bytes: Some(8 * 1024 * 1024 * 1024),
                    ..Sample::default()
                }
            }
        }
        let shrunk = Arc::new(AtomicU64::new(0));
        let shrunk_ref = Arc::clone(&shrunk);
        let g = ResourceGovernor::new(
            ws(),
            Arc::new(MemProbe(200 * 1024 * 1024)),
            Arc::new(crate::platform::SystemClock),
        )
        .with_cache_shrinker(Arc::new(move || {
            shrunk_ref.fetch_add(1, Ordering::Relaxed);
        }));
        let decision = g.sample();
        assert!(matches!(
            decision,
            Decision::Run {
                shrink_caches: true,
                ..
            }
        ));
        assert_eq!(shrunk.load(Ordering::Relaxed), 1);
        let summary = g.metrics_summary();
        assert_eq!(summary.shrink_triggers, 1);
        assert!(summary.shrink_caches);
        assert_eq!(summary.memory_bytes, Some(200 * 1024 * 1024));
    }

    #[test]
    fn memory_pressure_shrinks_caches_even_when_scans_are_paused_and_only_counts_with_callback() {
        struct PausedMemProbe {
            memory_bytes: u64,
            free_disk_bytes: u64,
            user_active: bool,
        }
        impl Probe for PausedMemProbe {
            fn sample(&self) -> Sample {
                Sample {
                    memory_bytes: Some(self.memory_bytes),
                    free_disk_bytes: Some(self.free_disk_bytes),
                    interactive_idle: self.user_active.then_some(Duration::from_secs(1)),
                    ..Sample::default()
                }
            }
        }
        // Without a registered shrink callback, memory above soft budget flags
        // `shrink_caches` but does not increment `shrink_triggers`.
        let no_cb = ResourceGovernor::new(
            ws(),
            Arc::new(PausedMemProbe {
                memory_bytes: 200 * 1024 * 1024,
                free_disk_bytes: 8 * 1024 * 1024 * 1024,
                user_active: false,
            }),
            Arc::new(crate::platform::SystemClock),
        );
        no_cb.sample();
        let no_cb_summary = no_cb.metrics_summary();
        assert!(no_cb_summary.shrink_caches);
        assert_eq!(no_cb_summary.shrink_triggers, 0);

        // UserActive pause still invokes cache shrinking when memory > soft.
        let shrunk_user = Arc::new(AtomicU64::new(0));
        let shrunk_user_ref = Arc::clone(&shrunk_user);
        let g_user = ResourceGovernor::new(
            ws(),
            Arc::new(PausedMemProbe {
                memory_bytes: 200 * 1024 * 1024,
                free_disk_bytes: 8 * 1024 * 1024 * 1024,
                user_active: true,
            }),
            Arc::new(crate::platform::SystemClock),
        )
        .with_cache_shrinker(Arc::new(move || {
            shrunk_user_ref.fetch_add(1, Ordering::Relaxed);
        }));
        assert_eq!(g_user.sample(), Decision::Pause(PauseReason::UserActive));
        assert_eq!(shrunk_user.load(Ordering::Relaxed), 1);
        let user_summary = g_user.metrics_summary();
        assert!(user_summary.paused);
        assert!(user_summary.shrink_caches);
        assert_eq!(user_summary.shrink_triggers, 1);

        // LowDisk pause also invokes cache shrinking when memory > soft.
        let shrunk_disk = Arc::new(AtomicU64::new(0));
        let shrunk_disk_ref = Arc::clone(&shrunk_disk);
        let g_disk = ResourceGovernor::new(
            ws(),
            Arc::new(PausedMemProbe {
                memory_bytes: 200 * 1024 * 1024,
                free_disk_bytes: 64 * 1024 * 1024,
                user_active: false,
            }),
            Arc::new(crate::platform::SystemClock),
        )
        .with_cache_shrinker(Arc::new(move || {
            shrunk_disk_ref.fetch_add(1, Ordering::Relaxed);
        }));
        assert_eq!(g_disk.sample(), Decision::Pause(PauseReason::LowDisk));
        assert_eq!(shrunk_disk.load(Ordering::Relaxed), 1);
        assert_eq!(g_disk.metrics_summary().shrink_triggers, 1);
    }
}
