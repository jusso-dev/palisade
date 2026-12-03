//! Validity windows, clock-skew tolerance and the injectable clock.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::events::Timestamp;

/// A source of the current time. Tests inject a fixed clock.
pub trait Clock {
    /// The current time.
    fn now(&self) -> Timestamp;
}

/// The operating system's wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        #[expect(
            clippy::disallowed_methods,
            reason = "a Clock implementation is where the wall clock is read (#29)"
        )]
        let now = SystemTime::now();
        let micros = match now.duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_micros()).unwrap_or(i64::MAX),
            Err(before) => {
                i64::try_from(before.duration().as_micros()).map_or(i64::MIN, i64::saturating_neg)
            }
        };
        Timestamp::from_unix_micros(
            micros.clamp(Timestamp::MIN.unix_micros(), Timestamp::MAX.unix_micros()),
        )
        .unwrap_or(Timestamp::MIN)
    }
}

/// A clock that always returns the same instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedClock(pub Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

/// How far the local clock may be from true time before validity checks fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SkewTolerance(i64);

const MICROS_PER_SECOND: i64 = 1_000_000;

impl SkewTolerance {
    /// No tolerance.
    pub const ZERO: Self = Self(0);
    /// 5 minutes, the default (#224).
    pub const DEFAULT: Self = Self(5 * 60 * MICROS_PER_SECOND);
    /// 1 hour.
    pub const MAX: Self = Self(60 * 60 * MICROS_PER_SECOND);

    /// A tolerance of `duration`, truncated to whole microseconds.
    pub fn new(duration: Duration) -> Result<Self, TimeError> {
        let micros = i64::try_from(duration.as_micros()).map_err(|_| TimeError::SkewTooLarge)?;
        (micros <= Self::MAX.0)
            .then_some(Self(micros))
            .ok_or(TimeError::SkewTooLarge)
    }

    /// The tolerance in microseconds.
    #[must_use]
    pub const fn as_micros(self) -> i64 {
        self.0
    }
}

impl Default for SkewTolerance {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A closed validity window: valid from `not_before` to `not_after`, both inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Validity {
    not_before: Timestamp,
    not_after: Timestamp,
}

impl Validity {
    /// A window from `not_before` to `not_after`.
    pub fn new(not_before: Timestamp, not_after: Timestamp) -> Result<Self, TimeError> {
        (not_after >= not_before)
            .then_some(Self {
                not_before,
                not_after,
            })
            .ok_or(TimeError::EmptyWindow)
    }

    /// The first valid instant.
    #[must_use]
    pub const fn not_before(&self) -> Timestamp {
        self.not_before
    }
    /// The last valid instant.
    #[must_use]
    pub const fn not_after(&self) -> Timestamp {
        self.not_after
    }

    /// Whether `now` is inside the window, with no skew allowance.
    #[must_use]
    pub fn contains(&self, now: Timestamp) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    /// Checks the window at `now`, allowing `skew` on either side.
    pub fn check(&self, now: Timestamp, skew: SkewTolerance) -> Result<(), TimeError> {
        let now = now.unix_micros();
        if now.saturating_add(skew.0) < self.not_before.unix_micros() {
            return Err(TimeError::NotYetValid {
                not_before: self.not_before,
            });
        }
        if now.saturating_sub(skew.0) > self.not_after.unix_micros() {
            return Err(TimeError::Expired {
                not_after: self.not_after,
            });
        }
        Ok(())
    }

    pub(crate) fn not_in_future(instant: Timestamp, now: Timestamp, skew: SkewTolerance) -> bool {
        instant.unix_micros() <= now.unix_micros().saturating_add(skew.0)
    }
}

/// A time value or check is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeError {
    /// `not_after` is before `not_before`.
    EmptyWindow,
    /// The skew tolerance is above [`SkewTolerance::MAX`].
    SkewTooLarge,
    /// Not valid until `not_before`, even allowing for skew.
    NotYetValid {
        /// The first valid instant.
        not_before: Timestamp,
    },
    /// Expired at `not_after`, even allowing for skew.
    Expired {
        /// The last valid instant.
        not_after: Timestamp,
    },
}

crate::impl_display_error!(TimeError {
    Self::EmptyWindow => "the validity window ends before it starts",
    Self::SkewTooLarge => "the clock-skew tolerance is above 1 hour",
    Self::NotYetValid { not_before } => "not valid before {not_before}",
    Self::Expired { not_after } => "expired at {not_after}",
});
