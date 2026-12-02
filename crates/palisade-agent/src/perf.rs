//! Resource and performance budgets, throttling and exclusions (#65).
//!
//! The agent's background work (the inventory scan, consistency scans,
//! telemetry enrichment) must never degrade the user's or the server's
//! workload, and the agent itself is never stopped by its own budget logic.
//! Execution-time work (identifying and deciding an image that is starting)
//! is never throttled: budgets only pace and pause background work.
//!
//! - [`Budgets`]: the targets, with defaults per device class (the platform
//!   profile of #68 picks the class). [`Budgets::from_policy`] applies the
//!   signed `perf.*` overrides for that class.
//! - [`schedule`]: the pure adaptive scheduler. From what the
//!   [`governor`] measured it decides whether background work runs, and at
//!   what CPU duty cycle, or pauses and why.
//! - [`throttle::BudgetThrottle`]: the [`Throttle`](crate::inventory::engine::Throttle)
//!   the inventory scan asks before every batch: it enforces the CPU duty
//!   cycle and an I/O token bucket, pauses when the scheduler says so, and
//!   stops at once on a stop request. A paused scan resumes from its
//!   checkpoint.
//! - [`governor`]: the `resources` subsystem. It samples the agent's CPU
//!   time and memory, the system's CPU, free disk space and power, keeps
//!   the 5-minute CPU average, and publishes the scheduler's decision.
//!   Health reports `LowDisk` and `MemoryHard`.
//! - [`exclusions`]: typed, scoped, audited performance exclusions. They
//!   only ever narrow background scanning and telemetry; there is no
//!   exclusion that bypasses a decision, and none may cover the agent's own
//!   files or protected OS paths.

#![forbid(unsafe_code)]

pub mod coexistence;
pub mod cpu_cap;
pub mod exclusions;
pub mod governor;
pub mod schedule;
pub mod signals;
pub mod throttle;

use std::fmt;

use crate::profile::DeviceClass;

/// What to do with background work on battery power below 20%.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnBattery {
    /// Pause it until the device is charging or above 20%.
    #[default]
    Pause,
    /// Run it at a quarter of the burst budget.
    Reduce,
    /// Run it as usual.
    Normal,
}

/// The resource budgets (`perf.*`). CPU figures are in hundredths of a
/// percent of the whole machine (basis points): 100 is 1%.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budgets {
    /// Steady-state average CPU target, over 5 minutes.
    pub cpu_avg_bp: u32,
    /// The most CPU background work may use while it runs.
    pub cpu_burst_bp: u32,
    /// Optional OS-enforced hard CPU ceiling for the agent process tree, in
    /// basis points (Windows Job Object `JOB_OBJECT_CPU_RATE_CONTROL`).
    pub cpu_hard_cap_bp: Option<u32>,
    /// Above this resident memory, caches shrink.
    pub memory_soft_mb: u32,
    /// Above this, background work pauses and an alert is raised. The
    /// agent is never stopped for it.
    pub memory_hard_mb: u32,
    /// Background read rate (inventory and consistency scans only), in
    /// MB/s.
    pub io_read_mbps_background: u32,
    /// Below this free space on the agent's data volume, background work
    /// pauses and health reports `LowDisk`.
    pub disk_space_min_free_mb: u32,
    /// Background work on battery below 20%.
    pub on_battery: OnBattery,
}

impl Budgets {
    /// The defaults for a device class (#65): a workstation 1% average and
    /// 25% burst, a server 0.5% and 10%, a multi-session host 0.5% and 5%;
    /// reads 20 MB/s on a workstation and 10 MB/s otherwise.
    #[must_use]
    pub const fn for_class(class: DeviceClass) -> Self {
        let (avg, burst, io) = match class {
            DeviceClass::Workstation => (100, 2_500, 20),
            DeviceClass::Server => (50, 1_000, 10),
            DeviceClass::MultiSession => (50, 500, 10),
        };
        Self {
            cpu_avg_bp: avg,
            cpu_burst_bp: burst,
            cpu_hard_cap_bp: None,
            memory_soft_mb: 150,
            memory_hard_mb: 400,
            io_read_mbps_background: io,
            disk_space_min_free_mb: 1_024,
            on_battery: OnBattery::Pause,
        }
    }

    /// These budgets with `change` applied, if the result is valid.
    ///
    /// # Errors
    ///
    /// [`BudgetError`] if a value is out of range: CPU figures 1 to 10000
    /// basis points with the average at most the burst, memory 16 MB and
    /// up with soft below hard, a read rate of 1 to 10000 MB/s, and free
    /// space up to 1 TB. An invalid change is rejected whole, so a typo
    /// never leaves a half-applied budget.
    pub fn with(self, change: impl FnOnce(&mut Self)) -> Result<Self, BudgetError> {
        let mut next = self;
        change(&mut next);
        next.validate()?;
        Ok(next)
    }

    /// Checks the ranges. See [`Self::with`].
    ///
    /// # Errors
    ///
    /// [`BudgetError`] naming the first value out of range.
    pub fn validate(&self) -> Result<(), BudgetError> {
        let cpu = 1..=10_000;
        if !cpu.contains(&self.cpu_avg_bp) {
            return Err(BudgetError("cpu_avg_pct must be 0.01 to 100"));
        }
        if !cpu.contains(&self.cpu_burst_bp) || self.cpu_burst_bp < self.cpu_avg_bp {
            return Err(BudgetError(
                "cpu_burst_pct must be 0.01 to 100 and at least cpu_avg_pct",
            ));
        }
        if let Some(cap) = self.cpu_hard_cap_bp
            && (!cpu.contains(&cap) || cap < self.cpu_avg_bp)
        {
            return Err(BudgetError(
                "cpu_hard_cap_pct must be 0.01 to 100 and at least cpu_avg_pct",
            ));
        }
        if self.memory_soft_mb < 16 || self.memory_hard_mb <= self.memory_soft_mb {
            return Err(BudgetError(
                "memory_soft_mb must be at least 16 and below memory_hard_mb",
            ));
        }
        if !(1..=10_000).contains(&self.io_read_mbps_background) {
            return Err(BudgetError("io_read_mbps_background must be 1 to 10000"));
        }
        if self.disk_space_min_free_mb > 1_048_576 {
            return Err(BudgetError(
                "disk_space_min_free_mb must be at most 1048576",
            ));
        }
        Ok(())
    }

    /// The background read rate in bytes per second.
    #[must_use]
    pub const fn io_bytes_per_sec(&self) -> u64 {
        self.io_read_mbps_background as u64 * 1_000_000
    }

    /// The budgets for `class` with `policy.perf` overrides applied through
    /// [`Self::with`] (#446).
    ///
    /// # Errors
    ///
    /// [`BudgetError`] if the merged policy overrides are out of range.
    pub fn from_policy(
        class: DeviceClass,
        policy: &palisade_policy::model::Policy,
    ) -> Result<Self, BudgetError> {
        let perf_class = match class {
            DeviceClass::Workstation => palisade_policy::model::PerfDeviceClass::Workstation,
            DeviceClass::Server => palisade_policy::model::PerfDeviceClass::Server,
            DeviceClass::MultiSession => palisade_policy::model::PerfDeviceClass::MultiSession,
        };
        let eff = policy.perf.effective(perf_class);
        Self::for_class(class).with(|b| {
            if let Some(v) = eff.cpu_avg_pct {
                b.cpu_avg_bp = u32::from(v.as_bp());
            }
            if let Some(v) = eff.cpu_burst_pct {
                b.cpu_burst_bp = u32::from(v.as_bp());
            }
            b.cpu_hard_cap_bp = eff.cpu_hard_cap_pct.map(|v| u32::from(v.as_bp()));
            if let Some(v) = eff.memory_soft_mb {
                b.memory_soft_mb = v;
            }
            if let Some(v) = eff.memory_hard_mb {
                b.memory_hard_mb = v;
            }
            if let Some(v) = eff.io_read_mbps_background {
                b.io_read_mbps_background = v;
            }
            if let Some(v) = eff.disk_space_min_free_mb {
                b.disk_space_min_free_mb = v;
            }
            if let Some(v) = eff.on_battery {
                b.on_battery = match v {
                    palisade_policy::model::OnBattery::Pause => OnBattery::Pause,
                    palisade_policy::model::OnBattery::Reduce => OnBattery::Reduce,
                    palisade_policy::model::OnBattery::Normal => OnBattery::Normal,
                };
            }
        })
    }
}

/// A budget value out of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetError(pub &'static str);

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BudgetError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_the_device_class() {
        let w = Budgets::for_class(DeviceClass::Workstation);
        let s = Budgets::for_class(DeviceClass::Server);
        let m = Budgets::for_class(DeviceClass::MultiSession);
        assert_eq!(
            (w.cpu_avg_bp, w.cpu_burst_bp, w.io_read_mbps_background),
            (100, 2_500, 20)
        );
        assert_eq!(
            (s.cpu_avg_bp, s.cpu_burst_bp, s.io_read_mbps_background),
            (50, 1_000, 10)
        );
        assert_eq!(
            (m.cpu_avg_bp, m.cpu_burst_bp, m.io_read_mbps_background),
            (50, 500, 10)
        );
        for b in [w, s, m] {
            assert_eq!((b.memory_soft_mb, b.memory_hard_mb), (150, 400));
            assert_eq!(b.disk_space_min_free_mb, 1_024);
            assert_eq!(b.on_battery, OnBattery::Pause);
            assert_eq!(b.validate(), Ok(()));
        }
        assert_eq!(w.io_bytes_per_sec(), 20_000_000);
    }

    #[test]
    fn an_invalid_override_is_rejected_whole() {
        let base = Budgets::for_class(DeviceClass::Workstation);
        let bad: [fn(&mut Budgets); 12] = [
            |b| b.cpu_avg_bp = 0,
            |b| b.cpu_avg_bp = 10_001,
            |b| b.cpu_burst_bp = 50,
            |b| b.cpu_burst_bp = 10_001,
            |b| b.cpu_hard_cap_bp = Some(0),
            |b| b.cpu_hard_cap_bp = Some(50),
            |b| b.cpu_hard_cap_bp = Some(10_001),
            |b| b.memory_soft_mb = 15,
            |b| b.memory_hard_mb = 150,
            |b| b.io_read_mbps_background = 0,
            |b| b.io_read_mbps_background = 10_001,
            |b| b.disk_space_min_free_mb = 1_048_577,
        ];
        for change in bad {
            let e = base.with(change).unwrap_err();
            assert!(!e.to_string().is_empty());
        }
        let ok = base
            .with(|b| {
                b.cpu_burst_bp = 1_000;
                b.cpu_hard_cap_bp = Some(3_000);
                b.on_battery = OnBattery::Reduce;
            })
            .unwrap();
        assert_eq!(ok.cpu_burst_bp, 1_000);
        assert_eq!(ok.cpu_hard_cap_bp, Some(3_000));
        assert_eq!(ok.on_battery, OnBattery::Reduce);
    }
}
