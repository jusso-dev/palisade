//! Grant expiry (`kill_on_expiry`, #154).
//!
//! A time-boxed grant (#158) warns the user [`ExpiryWarning`] times before
//! it ends (300 and 60 seconds by default), and when it ends the elevated
//! tree is terminated. [`ExpiryTimer::poll`] is the state machine: given
//! the time, it returns what to do next. Each warning fires once, warnings
//! whose time passed while the agent was not polling are skipped (only the
//! nearest is shown), and the termination fires once.

#![forbid(unsafe_code)]

use palisade_core::platform::UtcTime;

const MICROS_PER_SEC: i64 = 1_000_000;

/// Where the grant is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryState {
    /// Running; the next warning is at this index.
    Active {
        /// The index of the next warning in the schedule.
        next_warning: usize,
    },
    /// Ended: the tree is being terminated.
    Terminating,
    /// Ended, and the tree was not terminated (`kill_on_expiry: false`).
    Expired,
    /// The tree is gone.
    Done,
}

/// A warning to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpiryWarning {
    /// Seconds left, as scheduled.
    pub seconds_left: u64,
}

/// What to do now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryAction {
    /// Nothing.
    None,
    /// Show this warning toast.
    Warn(ExpiryWarning),
    /// Terminate the elevated tree.
    TerminateTree,
    /// The grant ended; the tree keeps running without elevation of new
    /// children.
    Expire,
}

/// One grant's expiry timer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiryTimer {
    elevation_id: String,
    expires_at: UtcTime,
    warnings: Vec<u64>,
    kill: bool,
    state: ExpiryState,
}

impl ExpiryTimer {
    /// A timer for `elevation_id` ending at `expires_at`, warning at each of
    /// `warnings` seconds before (sorted decreasing here), and terminating
    /// the tree when `kill` is set.
    #[must_use]
    pub fn new(
        elevation_id: impl Into<String>,
        expires_at: UtcTime,
        warnings: &[u64],
        kill: bool,
    ) -> Self {
        let mut warnings: Vec<u64> = warnings.iter().copied().filter(|w| *w > 0).collect();
        warnings.sort_unstable_by(|a, b| b.cmp(a));
        warnings.dedup();
        Self {
            elevation_id: elevation_id.into(),
            expires_at,
            warnings,
            kill,
            state: ExpiryState::Active { next_warning: 0 },
        }
    }

    /// The elevation.
    #[must_use]
    pub fn elevation_id(&self) -> &str {
        &self.elevation_id
    }

    /// The state.
    #[must_use]
    pub const fn state(&self) -> ExpiryState {
        self.state
    }

    /// When the timer next needs polling, if it does.
    #[must_use]
    pub fn next_deadline(&self) -> Option<UtcTime> {
        match self.state {
            ExpiryState::Active { next_warning } => Some(
                self.warnings
                    .get(next_warning)
                    .map_or(self.expires_at, |w| self.warning_at(*w)),
            ),
            _ => None,
        }
    }

    fn warning_at(&self, seconds: u64) -> UtcTime {
        let micros = i64::try_from(seconds)
            .unwrap_or(i64::MAX)
            .saturating_mul(MICROS_PER_SEC);
        UtcTime(self.expires_at.0.saturating_sub(micros))
    }

    /// What to do at `now`.
    pub fn poll(&mut self, now: UtcTime) -> ExpiryAction {
        let ExpiryState::Active { next_warning } = self.state else {
            return ExpiryAction::None;
        };
        if now >= self.expires_at {
            return if self.kill {
                self.state = ExpiryState::Terminating;
                ExpiryAction::TerminateTree
            } else {
                self.state = ExpiryState::Expired;
                ExpiryAction::Expire
            };
        }
        // The last warning due at `now`; earlier missed ones are skipped.
        let due = self.warnings[next_warning..]
            .iter()
            .rposition(|w| now >= self.warning_at(*w));
        match due {
            Some(offset) => {
                let index = next_warning + offset;
                self.state = ExpiryState::Active {
                    next_warning: index + 1,
                };
                ExpiryAction::Warn(ExpiryWarning {
                    seconds_left: self.warnings[index],
                })
            }
            None => ExpiryAction::None,
        }
    }

    /// Records that the elevated tree is gone. Returns whether the timer
    /// finished.
    pub fn tree_exited(&mut self) -> bool {
        if self.state == ExpiryState::Done {
            return false;
        }
        self.state = ExpiryState::Done;
        true
    }
}
