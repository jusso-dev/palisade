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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::platform::{Clock, MonotonicTime};

use super::Budgets;
use super::schedule::{self, Decision, PauseReason, Signals};
use super::throttle::SharedDecision;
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
            user_active: false,
            presentation: false,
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

/// The `resources` subsystem.
pub struct ResourceGovernor {
    governor: Mutex<Governor>,
    probe: Arc<dyn Probe>,
    clock: Arc<dyn Clock + Send + Sync>,
    decision: Arc<SharedDecision>,
    health: Mutex<Health>,
}

impl std::fmt::Debug for ResourceGovernor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceGovernor")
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
        Self {
            governor: Mutex::new(Governor::new(budgets, cpus)),
            probe,
            clock,
            decision: Arc::new(SharedDecision::new(budgets.cpu_burst_bp)),
            health: Mutex::new(Health::Healthy),
        }
    }

    /// The governor for this platform, with the budgets of `class`.
    #[must_use]
    pub fn for_platform(class: crate::profile::DeviceClass) -> Self {
        #[cfg(windows)]
        let probe: Arc<dyn Probe> = Arc::new(WindowsProbe::new());
        #[cfg(not(windows))]
        let probe: Arc<dyn Probe> = Arc::new(NoProbe);
        Self::new(
            Budgets::for_class(class),
            probe,
            Arc::new(crate::platform::SystemClock),
        )
    }

    /// The decision the background throttles follow.
    #[must_use]
    pub fn decision(&self) -> Arc<SharedDecision> {
        Arc::clone(&self.decision)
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

    /// Takes one sample and publishes the decision.
    pub fn sample(&self) -> Decision {
        let s = self.probe.sample();
        let (d, signals) = self
            .governor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(&s, self.clock.monotonic());
        if self.decision.get() != d {
            tracing::info!(decision = ?d, ?signals, "background work schedule changed");
        }
        self.decision.set(d);
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = health_of(d);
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
}
