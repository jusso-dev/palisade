//! Clock adapters implementing [`palisade_core::platform::Clock`].
//!
//! All timestamps and elapsed measurements in the harness come through
//! [`Clock`] rather than direct `SystemTime::now()` calls, keeping reports and
//! timeouts deterministic in tests.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};

/// Wall-clock and monotonic time backed by the host operating system.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// Creates a new [`SystemClock`] anchored at the current monotonic instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_utc(&self) -> UtcTime {
        #[expect(
            clippy::disallowed_methods,
            reason = "SystemClock is the single Clock implementation reading host UTC time (#26)"
        )]
        let now = SystemTime::now();
        let micros = match now.duration_since(UNIX_EPOCH) {
            Ok(delta) => i64::try_from(delta.as_micros()).unwrap_or(i64::MAX),
            Err(before) => i64::try_from(before.duration().as_micros())
                .map_or(i64::MIN, |m| m.saturating_neg()),
        };
        UtcTime(micros)
    }

    fn monotonic(&self) -> MonotonicTime {
        let micros = u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX);
        MonotonicTime(micros)
    }
}

/// Deterministic clock for unit and mock-backend tests.
#[derive(Debug)]
pub struct FixedClock {
    utc_micros: AtomicI64,
    mono_micros: AtomicU64,
}

impl FixedClock {
    /// Creates a clock starting at the given UTC microseconds since the Unix epoch.
    #[must_use]
    pub const fn new(utc_micros: i64) -> Self {
        Self {
            utc_micros: AtomicI64::new(utc_micros),
            mono_micros: AtomicU64::new(0),
        }
    }

    /// Advances both the UTC and monotonic readings by `micros`.
    pub fn advance_micros(&self, micros: u64) {
        self.mono_micros.fetch_add(micros, Ordering::Relaxed);
        let delta = i64::try_from(micros).unwrap_or(i64::MAX);
        self.utc_micros.fetch_add(delta, Ordering::Relaxed);
    }

    /// Advances both the UTC and monotonic readings by `secs` seconds.
    pub fn advance_secs(&self, secs: u64) {
        self.advance_micros(secs.saturating_mul(1_000_000));
    }
}

impl Clock for FixedClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.utc_micros.load(Ordering::Relaxed))
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.mono_micros.load(Ordering::Relaxed))
    }
}

/// Formats a [`UtcTime`] as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_utc_iso8601(time: UtcTime) -> String {
    let secs = time.unix_secs();
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
