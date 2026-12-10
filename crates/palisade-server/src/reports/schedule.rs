//! When scheduled reports run.
//!
//! A schedule is a cadence, a local time of day and an IANA time zone. The
//! next run is always computed in local time from the previous run (or the
//! schedule's anchor), so "weekly at 07:00" stays at 07:00 local across
//! daylight-saving changes.
//!
//! Daylight saving:
//!
//! - In a **gap** (the local time does not exist, as when clocks go
//!   forward), the run moves forward by the gap's length: 02:30 in a
//!   02:00–03:00 gap runs at 03:30.
//! - In a **fold** (the local time happens twice, as when clocks go back),
//!   the run happens once, at the earlier instant.
//!
//! Monthly, quarterly and yearly schedules anchored on a day that a month
//! lacks (the 31st, or 29 February) run on that month's last day.
//!
//! `cron` takes the five standard fields (minute, hour, day of month,
//! month, day of week) with `*`, lists, ranges and steps. When both day
//! fields are restricted, a day matches if either does, as in classic cron.

use jiff::civil::{Date, DateTime, Time, Weekday};
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan as _};
use serde::{Deserialize, Serialize};

use super::{ReportError, invalid};

/// How far ahead [`Schedule::next_after`] searches for a cron match.
const CRON_SEARCH_DAYS: i64 = 366 * 5;

/// How often a schedule runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum Cadence {
    /// Every day.
    Daily,
    /// Every week on a weekday.
    Weekly {
        /// The weekday, Monday = 1 to Sunday = 7.
        weekday: u8,
    },
    /// Every second week on a weekday, counted from the anchor's week.
    Fortnightly {
        /// The weekday, Monday = 1 to Sunday = 7.
        weekday: u8,
    },
    /// Every month on a day (clamped to the month's last day).
    Monthly {
        /// The day of the month, 1 to 31.
        day: u8,
    },
    /// Every three months from the anchor's month, on a day.
    Quarterly {
        /// The day of the month, 1 to 31.
        day: u8,
    },
    /// Every year on a month and day.
    Yearly {
        /// The month, 1 to 12.
        month: u8,
        /// The day of the month, 1 to 31.
        day: u8,
    },
    /// A five-field cron expression. The time of day comes from the
    /// expression; the schedule's `at` is ignored.
    Cron {
        /// The expression.
        expression: String,
    },
}

/// A report schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// How often.
    pub cadence: Cadence,
    /// The local time of day, `HH:MM`.
    pub at: String,
    /// The IANA time zone the schedule runs in.
    pub time_zone: String,
    /// The local date the schedule counts from (fortnights and quarters),
    /// `YYYY-MM-DD`.
    pub anchor: String,
}

impl Schedule {
    /// Checks the schedule.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), ReportError> {
        self.compile().map(|_| ())
    }

    fn compile(&self) -> Result<Compiled, ReportError> {
        let tz = TimeZone::get(&self.time_zone)
            .map_err(|_| invalid(format!("unknown time zone `{}`", self.time_zone)))?;
        let at: Time = self
            .at
            .parse()
            .map_err(|_| invalid(format!("`at` must be HH:MM, not `{}`", self.at)))?;
        if at.second() != 0 || at.subsec_nanosecond() != 0 {
            return Err(invalid("`at` is a whole minute"));
        }
        let anchor: Date = self.anchor.parse().map_err(|_| {
            invalid(format!(
                "`anchor` must be YYYY-MM-DD, not `{}`",
                self.anchor
            ))
        })?;
        let check_day = |day: u8| {
            if (1..=31).contains(&day) {
                Ok(())
            } else {
                Err(invalid("day must be 1 to 31"))
            }
        };
        let check_weekday = |weekday: u8| {
            weekday_of(weekday).ok_or_else(|| invalid("weekday must be 1 (Monday) to 7 (Sunday)"))
        };
        let cron = match &self.cadence {
            Cadence::Daily => None,
            Cadence::Weekly { weekday } | Cadence::Fortnightly { weekday } => {
                check_weekday(*weekday)?;
                None
            }
            Cadence::Monthly { day } | Cadence::Quarterly { day } => {
                check_day(*day)?;
                None
            }
            Cadence::Yearly { month, day } => {
                if !(1..=12).contains(month) {
                    return Err(invalid("month must be 1 to 12"));
                }
                check_day(*day)?;
                let max = Date::new(2024, i8::try_from(*month).unwrap_or(1), 1)
                    .map_or(31, Date::days_in_month);
                if i8::try_from(*day).unwrap_or(i8::MAX) > max {
                    return Err(invalid("that day does not exist in that month"));
                }
                None
            }
            Cadence::Cron { expression } => Some(Cron::parse(expression)?),
        };
        Ok(Compiled {
            tz,
            at,
            anchor,
            cron,
        })
    }

    /// The first run strictly after `after` (seconds since 1970 UTC).
    ///
    /// # Errors
    ///
    /// Any validation error, or when no run exists in range.
    pub fn next_after(&self, after: i64) -> Result<i64, ReportError> {
        let compiled = self.compile()?;
        let after_ts =
            Timestamp::from_second(after).map_err(|_| invalid("time is out of range"))?;
        let local = compiled.tz.to_datetime(after_ts);
        let mut date = local.date();
        // Every cadence matches at least once a year (cron: within the
        // search horizon), so the walk is bounded.
        for _ in 0..=CRON_SEARCH_DAYS {
            for time in self.times_on(&compiled, date) {
                let instant = resolve(&compiled.tz, date.to_datetime(time))?;
                if instant > after {
                    return Ok(instant);
                }
            }
            date = date
                .checked_add(1.day())
                .map_err(|_| invalid("no next run in range"))?;
        }
        Err(invalid("no next run in range"))
    }

    /// The local times on `date` this schedule runs at, in order.
    fn times_on(&self, compiled: &Compiled, date: Date) -> Vec<Time> {
        let on = |yes: bool| if yes { vec![compiled.at] } else { Vec::new() };
        match &self.cadence {
            Cadence::Daily => on(true),
            Cadence::Weekly { weekday } => on(weekday_of(*weekday) == Some(date.weekday())),
            Cadence::Fortnightly { weekday } => {
                let weeks = monday_of(date)
                    .since(monday_of(compiled.anchor))
                    .map_or(0, |span| span.get_days() / 7);
                on(weekday_of(*weekday) == Some(date.weekday()) && weeks.rem_euclid(2) == 0)
            }
            Cadence::Monthly { day } => on(clamped_day(date, *day)),
            Cadence::Quarterly { day } => {
                let months = (i32::from(date.year()) * 12 + i32::from(date.month()))
                    - (i32::from(compiled.anchor.year()) * 12 + i32::from(compiled.anchor.month()));
                on(months.rem_euclid(3) == 0 && clamped_day(date, *day))
            }
            Cadence::Yearly { month, day } => {
                on(i8::try_from(*month).ok() == Some(date.month()) && clamped_day(date, *day))
            }
            Cadence::Cron { .. } => compiled
                .cron
                .as_ref()
                .map(|c| c.times_on(date))
                .unwrap_or_default(),
        }
    }
}

struct Compiled {
    tz: TimeZone,
    at: Time,
    anchor: Date,
    cron: Option<Cron>,
}

fn weekday_of(n: u8) -> Option<Weekday> {
    Weekday::from_monday_one_offset(i8::try_from(n).ok()?).ok()
}

fn monday_of(date: Date) -> Date {
    let back = i64::from(date.weekday().to_monday_zero_offset());
    date.checked_sub(back.days()).unwrap_or(date)
}

/// `day` on `date`'s month, clamped to the month's last day.
fn clamped_day(date: Date, day: u8) -> bool {
    let want = i8::try_from(day)
        .unwrap_or(i8::MAX)
        .min(date.days_in_month());
    date.day() == want
}

/// The instant a local date-time names: the earlier one in a fold, and
/// moved forward by the gap's length in a gap.
fn resolve(tz: &TimeZone, local: DateTime) -> Result<i64, ReportError> {
    tz.to_ambiguous_timestamp(local)
        .compatible()
        .map(Timestamp::as_second)
        .map_err(|_| invalid("local time out of range"))
}

/// A parsed five-field cron expression, as bit sets.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cron {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    day_restricted: bool,
    weekday_restricted: bool,
}

impl Cron {
    fn parse(expression: &str) -> Result<Self, ReportError> {
        let fields: Vec<&str> = expression.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = fields.as_slice() else {
            return Err(invalid("cron needs five fields"));
        };
        // Day of week accepts 0-7 with 0 and 7 both Sunday.
        let weekdays = field(weekday, 0, 7)?;
        let weekdays = u8::try_from((weekdays & 0x7f) | ((weekdays >> 7) & 1)).unwrap_or(0);
        Ok(Self {
            minutes: field(minute, 0, 59)?,
            hours: u32::try_from(field(hour, 0, 23)?).unwrap_or(0),
            days: u32::try_from(field(day, 1, 31)?).unwrap_or(0),
            months: u16::try_from(field(month, 1, 12)?).unwrap_or(0),
            weekdays,
            day_restricted: *day != "*",
            weekday_restricted: *weekday != "*",
        })
    }

    fn day_matches(&self, date: Date) -> bool {
        let day = self.days & (1 << date.day()) != 0;
        let weekday = self.weekdays & (1 << date.weekday().to_sunday_zero_offset()) != 0;
        match (self.day_restricted, self.weekday_restricted) {
            (true, true) => day || weekday,
            (true, false) => day,
            (false, true) => weekday,
            (false, false) => true,
        }
    }

    fn times_on(&self, date: Date) -> Vec<Time> {
        if self.months & (1 << date.month()) == 0 || !self.day_matches(date) {
            return Vec::new();
        }
        let mut times = Vec::new();
        for hour in 0..24i8 {
            if self.hours & (1 << hour) == 0 {
                continue;
            }
            for minute in 0..60i8 {
                if self.minutes & (1 << minute) != 0
                    && let Ok(t) = Time::new(hour, minute, 0, 0)
                {
                    times.push(t);
                }
            }
        }
        times
    }
}

/// Parses one cron field into a bit set over `min..=max`.
fn field(text: &str, min: u32, max: u32) -> Result<u64, ReportError> {
    let bad = || invalid(format!("bad cron field `{text}`"));
    let mut bits = 0u64;
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().map_err(|_| bad())?),
            None => (part, 1),
        };
        if step == 0 {
            return Err(bad());
        }
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (
                a.parse::<u32>().map_err(|_| bad())?,
                b.parse::<u32>().map_err(|_| bad())?,
            )
        } else {
            let v = range.parse::<u32>().map_err(|_| bad())?;
            // `5/15` means from 5 to the maximum in steps of 15.
            (v, if part.contains('/') { max } else { v })
        };
        if lo < min || hi > max || lo > hi {
            return Err(bad());
        }
        let mut v = lo;
        while v <= hi {
            bits |= 1 << v;
            v += step;
        }
    }
    Ok(bits)
}
