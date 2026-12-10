//! Delivery latency from agent decision time to server ingest (ISM-1983).
//!
//! The agent stamps `ts` with its own wall clock and reports
//! `clock_skew_ms = local - server` when it knows it. The server stores
//! `ingested_at` from its own clock. Latency is measured on the server's
//! clock: `ingested_at - (ts - skew)`. A negative result (a clock that was
//! ahead and not corrected) counts as zero rather than hiding the sample.

use std::collections::BTreeMap;

use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};

use super::{MICROS_PER_HOUR, MICROS_PER_MS};

/// One delivered event's timing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySample {
    /// The device.
    pub host_id: String,
    /// The agent's decision time (`ts`).
    pub ts: Timestamp,
    /// When the server stored the event.
    pub ingested_at: Timestamp,
    /// The agent's measured offset, `local - server`, in milliseconds.
    pub clock_skew_ms: Option<i64>,
}

impl LatencySample {
    /// The decision time on the server's clock, in microseconds.
    #[must_use]
    pub fn corrected_ts_micros(&self) -> i64 {
        let skew = self
            .clock_skew_ms
            .unwrap_or(0)
            .saturating_mul(MICROS_PER_MS);
        self.ts.unix_micros().saturating_sub(skew)
    }

    /// The delivery latency in milliseconds, never negative.
    #[must_use]
    pub fn latency_ms(&self) -> i64 {
        (self
            .ingested_at
            .unix_micros()
            .saturating_sub(self.corrected_ts_micros())
            / MICROS_PER_MS)
            .max(0)
    }
}

/// The nearest-rank percentile `p` (0 to 100) of `values`. `None` when empty.
#[must_use]
pub fn percentile(values: &[i64], p: u8) -> Option<i64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let p = usize::from(p.min(100));
    let rank = (p * n).div_ceil(100).max(1);
    sorted.get(rank - 1).copied()
}

/// One hour of latency for one host class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourlyLatency {
    /// The host class.
    pub host_class: String,
    /// The start of the hour, on the server's clock.
    pub hour_start: Timestamp,
    /// Events delivered in the hour.
    pub count: u64,
    /// The median latency, in milliseconds.
    pub p50_ms: i64,
    /// The 95th percentile latency, in milliseconds.
    pub p95_ms: i64,
    /// The worst latency, in milliseconds.
    pub max_ms: i64,
}

/// Hourly rollups by host class, bucketed by ingest hour. `class_of` maps a
/// host to its class; unknown hosts fall under `unknown`.
#[must_use]
pub fn hourly_rollups<'a>(
    samples: &[LatencySample],
    class_of: impl Fn(&str) -> Option<&'a str>,
) -> Vec<HourlyLatency> {
    let mut buckets: BTreeMap<(String, i64), Vec<i64>> = BTreeMap::new();
    for s in samples {
        let class = class_of(&s.host_id).unwrap_or("unknown").to_owned();
        let hour = s
            .ingested_at
            .unix_micros()
            .div_euclid(MICROS_PER_HOUR)
            .saturating_mul(MICROS_PER_HOUR);
        buckets
            .entry((class, hour))
            .or_default()
            .push(s.latency_ms());
    }
    buckets
        .into_iter()
        .filter_map(|((host_class, hour), values)| {
            Some(HourlyLatency {
                host_class,
                hour_start: Timestamp::from_unix_micros(hour)?,
                count: u64::try_from(values.len()).unwrap_or(u64::MAX),
                p50_ms: percentile(&values, 50)?,
                p95_ms: percentile(&values, 95)?,
                max_ms: values.iter().copied().max()?,
            })
        })
        .collect()
}
