//! The adaptive scheduler for background work (#65): a pure decision from
//! what the governor measured.
//!
//! In order, the first that applies:
//!
//! 1. Free disk space on the agent's data volume below
//!    `disk_space_min_free_mb`: **pause** (`LowDisk`).
//! 2. Agent memory above `memory_hard_mb`: **pause** (`MemoryHard`). The
//!    agent keeps running; only background work stops.
//! 3. On battery below 20% with `on_battery = pause`: **pause**.
//! 4. System CPU above 80% for 30 s: **pause** (`SystemBusy`).
//! 5. The user is active, or a full-screen or presentation app runs:
//!    **pause** (`UserActive`, `Presentation`). The Windows governor samples
//!    the last-input times of interactive sessions. Presentation status is
//!    reserved for a session helper; unavailable signals do not pause.
//! 6. The agent's own 5-minute CPU average above `cpu_avg_pct`: run at the
//!    average budget, not the burst budget, until it recovers.
//! 7. Otherwise run at the burst budget, a quarter of it on battery below
//!    20% with `on_battery = reduce`.
//!
//! A measurement that is missing never pauses on its own (the agent must
//! still finish its baseline), except free disk space and memory, whose
//! absence is simply not a reason.

use super::{Budgets, OnBattery};

/// Allow a short gap between interactions before the scan resumes.
pub const USER_IDLE_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// How long the system CPU must stay above [`SYSTEM_BUSY_PCT`] to pause.
pub const SYSTEM_BUSY_SECS: u64 = 30;
/// The system CPU level, in percent, that counts as busy.
pub const SYSTEM_BUSY_PCT: u32 = 80;
/// The battery level, in percent, below which `on_battery` applies.
pub const LOW_BATTERY_PCT: u8 = 20;

/// What the governor measured. `None` where a value is not known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Signals {
    /// The agent's resident memory, in MB.
    pub memory_mb: Option<u32>,
    /// Free space on the agent's data volume, in MB.
    pub free_disk_mb: Option<u64>,
    /// The agent's CPU over the last 5 minutes, in basis points.
    pub cpu_avg_bp: Option<u32>,
    /// How long the system CPU has been above [`SYSTEM_BUSY_PCT`], in
    /// seconds; 0 when it is not.
    pub system_busy_secs: u64,
    /// On battery, with this charge in percent.
    pub battery_pct: Option<u8>,
    /// User input is active (from the session helper).
    pub user_active: bool,
    /// A full-screen or presentation app runs (from the session helper).
    pub presentation: bool,
    /// The first scan of the files is not finished.
    pub first_scan: bool,
}

/// Why background work is paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PauseReason {
    /// Free disk space is below the minimum.
    LowDisk,
    /// Agent memory is above the hard limit.
    MemoryHard,
    /// On battery, low.
    Battery,
    /// The system CPU has been busy.
    SystemBusy,
    /// The user is active.
    UserActive,
    /// A full-screen or presentation app runs.
    Presentation,
}

impl PauseReason {
    /// The name used in health and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LowDisk => "LowDisk",
            Self::MemoryHard => "MemoryHard",
            Self::Battery => "Battery",
            Self::SystemBusy => "SystemBusy",
            Self::UserActive => "UserActive",
            Self::Presentation => "Presentation",
        }
    }
}

/// The scheduler's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Run, using at most this much CPU, in basis points.
    Run {
        /// The CPU budget while running.
        cpu_bp: u32,
        /// Caches should shrink: memory is above the soft limit.
        shrink_caches: bool,
    },
    /// Do not run now.
    Pause(PauseReason),
}

impl Decision {
    /// Whether background work may run.
    #[must_use]
    pub const fn runs(&self) -> bool {
        matches!(self, Self::Run { .. })
    }
}

/// The decision for `budgets` and `signals`. See the module documentation.
#[must_use]
pub fn decide(budgets: &Budgets, s: &Signals) -> Decision {
    if s.free_disk_mb
        .is_some_and(|f| f < u64::from(budgets.disk_space_min_free_mb))
    {
        return Decision::Pause(PauseReason::LowDisk);
    }
    if s.memory_mb.is_some_and(|m| m > budgets.memory_hard_mb) {
        return Decision::Pause(PauseReason::MemoryHard);
    }
    let low_battery = s.battery_pct.is_some_and(|b| b < LOW_BATTERY_PCT);
    if low_battery && budgets.on_battery == OnBattery::Pause {
        return Decision::Pause(PauseReason::Battery);
    }
    if s.system_busy_secs >= SYSTEM_BUSY_SECS {
        return Decision::Pause(PauseReason::SystemBusy);
    }
    if s.presentation {
        return Decision::Pause(PauseReason::Presentation);
    }
    if s.user_active {
        return Decision::Pause(PauseReason::UserActive);
    }
    // The average is for the steady state. The first scan is what leads there:
    // held to the average, it takes days on a small server.
    let over_average = !s.first_scan && s.cpu_avg_bp.is_some_and(|c| c > budgets.cpu_avg_bp);
    let mut cpu = if over_average {
        budgets.cpu_avg_bp
    } else {
        budgets.cpu_burst_bp
    };
    if low_battery && budgets.on_battery == OnBattery::Reduce {
        cpu = (cpu / 4).max(1);
    }
    Decision::Run {
        cpu_bp: cpu,
        shrink_caches: s.memory_mb.is_some_and(|m| m > budgets.memory_soft_mb),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::DeviceClass;

    fn ws() -> Budgets {
        Budgets::for_class(DeviceClass::Workstation)
    }

    #[test]
    fn with_nothing_known_background_work_runs_at_the_burst_budget() {
        assert_eq!(
            decide(&ws(), &Signals::default()),
            Decision::Run {
                cpu_bp: 2_500,
                shrink_caches: false
            }
        );
    }

    #[test]
    fn the_first_scan_may_use_the_burst_budget_until_it_ends() {
        let busy = |first_scan| Signals {
            cpu_avg_bp: Some(5_000),
            first_scan,
            ..Signals::default()
        };
        let run = |cpu_bp| Decision::Run {
            cpu_bp,
            shrink_caches: false,
        };
        assert_eq!(decide(&ws(), &busy(true)), run(2_500));
        assert_eq!(decide(&ws(), &busy(false)), run(100));
    }

    #[test]
    fn each_pause_reason_in_order() {
        let all = Signals {
            memory_mb: Some(500),
            free_disk_mb: Some(100),
            cpu_avg_bp: Some(5_000),
            system_busy_secs: 30,
            battery_pct: Some(10),
            user_active: true,
            presentation: true,
            first_scan: false,
        };
        let mut s = all;
        let order = [
            PauseReason::LowDisk,
            PauseReason::MemoryHard,
            PauseReason::Battery,
            PauseReason::SystemBusy,
            PauseReason::Presentation,
            PauseReason::UserActive,
        ];
        for reason in order {
            assert_eq!(decide(&ws(), &s), Decision::Pause(reason), "{s:?}");
            assert!(!reason.as_str().is_empty());
            match reason {
                PauseReason::LowDisk => s.free_disk_mb = Some(2_000),
                PauseReason::MemoryHard => s.memory_mb = Some(200),
                PauseReason::Battery => s.battery_pct = Some(50),
                PauseReason::SystemBusy => s.system_busy_secs = 29,
                PauseReason::Presentation => s.presentation = false,
                PauseReason::UserActive => s.user_active = false,
            }
        }
        // Over the average and above the soft limit: the average budget,
        // and caches shrink.
        assert_eq!(
            decide(&ws(), &s),
            Decision::Run {
                cpu_bp: 100,
                shrink_caches: true
            }
        );
        assert!(decide(&ws(), &s).runs());
        assert!(!Decision::Pause(PauseReason::LowDisk).runs());
    }

    #[test]
    fn the_battery_setting_chooses_pause_reduce_or_normal() {
        let s = Signals {
            battery_pct: Some(19),
            ..Signals::default()
        };
        let reduce = ws().with(|b| b.on_battery = OnBattery::Reduce).unwrap();
        assert_eq!(
            decide(&reduce, &s),
            Decision::Run {
                cpu_bp: 625,
                shrink_caches: false
            }
        );
        let normal = ws().with(|b| b.on_battery = OnBattery::Normal).unwrap();
        assert_eq!(
            decide(&normal, &s),
            Decision::Run {
                cpu_bp: 2_500,
                shrink_caches: false
            }
        );
        // At 20% the battery is not low.
        let s = Signals {
            battery_pct: Some(20),
            ..Signals::default()
        };
        assert!(decide(&ws(), &s).runs());
        // A tiny budget never reduces to zero.
        let tiny = Budgets {
            cpu_avg_bp: 1,
            cpu_burst_bp: 2,
            ..reduce
        };
        let s = Signals {
            battery_pct: Some(5),
            ..Signals::default()
        };
        assert_eq!(
            decide(&tiny, &s),
            Decision::Run {
                cpu_bp: 1,
                shrink_caches: false
            }
        );
    }
}
