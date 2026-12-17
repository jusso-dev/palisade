//! RFC 3164 (BSD syslog) framing: `<PRI>Mmm dd hh:mm:ss HOST TAG: MSG`.
//!
//! The timestamp is the event time in UTC, to the second, with the day
//! padded by a space (`Nov  3`), because RFC 3164 has no year or zone. The
//! host is restricted to ASCII letters, digits, `.`, `-` and `_`, and the tag
//! to the same characters, at most 32 of them, so neither can carry a space
//! or a colon that would move the message boundary.

use super::{EncodeOptions, escape, priority, rfc5424::host_of};
use crate::events::{Event, Timestamp};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The RFC 3164 timestamp, `Mmm dd hh:mm:ss`, in UTC.
#[must_use]
pub fn timestamp(ts: Timestamp) -> String {
    let secs = ts.unix_micros().div_euclid(1_000_000);
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (_, month, day) = palisade_core::time::civil_from_days(days);
    let name = MONTHS
        .get(usize::from(month).saturating_sub(1))
        .copied()
        .unwrap_or("Jan");
    format!(
        "{name} {day:>2} {:02}:{:02}:{:02}",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

/// The RFC 3164 header and trailing separator that precede the message body.
#[must_use]
pub(crate) fn prefix(e: &Event, opts: &EncodeOptions) -> String {
    format!(
        "<{}>{} {} {}: ",
        priority(opts.facility, e.severity),
        timestamp(e.ts),
        escape::rfc3164_host(&host_of(e)),
        escape::rfc3164_tag(&opts.app_name),
    )
}

/// Wraps `body` in an RFC 3164 header.
#[must_use]
pub fn frame(e: &Event, opts: &EncodeOptions, body: &str) -> String {
    format!("{}{body}", prefix(e, opts))
}
