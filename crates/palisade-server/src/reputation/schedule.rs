//! Per-provider scheduling: a token bucket for the per-minute limit, a
//! counter for the per-day quota, and a circuit breaker.
//!
//! Every decision takes the time as an argument, so tests drive it with a
//! fake clock. A provider that fails `failure_threshold` times in a row is
//! not asked again for `open_secs`; one that has failed for
//! `alert_after_secs` is reported [`ProviderHealth::Down`], which raises the
//! health alert. A provider out of quota is reported as such until its quota
//! resets.

use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};

use super::{DAY_SECS, RateLimit, add_secs};

const MICROS: i64 = 1_000_000;

/// Breaker and health alert settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BreakerSettings {
    /// Consecutive failures that open the breaker.
    pub failure_threshold: u32,
    /// How long an open breaker stays open, in seconds.
    pub open_secs: i64,
    /// How long a provider may keep failing before it is reported down, in
    /// seconds (default 30 minutes).
    pub alert_after_secs: i64,
}

impl Default for BreakerSettings {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            open_secs: 60,
            alert_after_secs: 30 * 60,
        }
    }
}

/// A provider's effective health.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderHealth {
    /// Answering.
    Ok,
    /// Failing, breaker open, but not yet for long enough to alert.
    Degraded,
    /// Failing for at least the alert window: raise the health alert.
    Down,
    /// Out of quota until the given time.
    QuotaExhausted {
        /// When the quota resets.
        until: Timestamp,
    },
}

/// One provider's scheduling state.
#[derive(Clone, Debug, Default)]
pub struct ProviderState {
    /// Tokens in the per-minute bucket, in micro-tokens.
    tokens: i64,
    /// When the bucket was last filled; `None` before the first request.
    filled_at: Option<Timestamp>,
    /// The UTC day the daily count belongs to.
    day: i64,
    /// Requests sent that day.
    today: u32,
    /// Consecutive failures.
    failures: u32,
    /// When the current failure streak started.
    failing_since: Option<Timestamp>,
    /// Breaker open until then.
    open_until: Option<Timestamp>,
    /// Quota refused until then.
    quota_until: Option<Timestamp>,
}

impl ProviderState {
    fn refill(&mut self, per_minute: u32, now: Timestamp) {
        let cap = i64::from(per_minute).saturating_mul(MICROS);
        match self.filled_at {
            None => self.tokens = cap,
            Some(at) => {
                let elapsed = now.unix_micros().saturating_sub(at.unix_micros()).max(0);
                // per_minute tokens per 60 s: elapsed µs × per_minute / 60 micro-tokens.
                let gained = elapsed.saturating_mul(i64::from(per_minute)) / 60;
                self.tokens = self.tokens.saturating_add(gained).min(cap);
            }
        }
        self.filled_at = Some(now);
    }

    /// Takes one request slot, or says no: breaker open, quota out, or the
    /// minute or day used up.
    pub fn try_acquire(&mut self, limit: RateLimit, now: Timestamp) -> bool {
        if self.open_until.is_some_and(|t| now < t) || self.quota_until.is_some_and(|t| now < t) {
            return false;
        }
        let day = now.unix_micros().div_euclid(DAY_SECS * MICROS);
        if day != self.day {
            self.day = day;
            self.today = 0;
        }
        if limit.per_day.is_some_and(|d| self.today >= d) {
            let midnight = (day + 1).saturating_mul(DAY_SECS * MICROS);
            self.quota_until =
                Some(Timestamp::from_unix_micros(midnight).unwrap_or(Timestamp::MAX));
            return false;
        }
        if let Some(pm) = limit.per_minute {
            self.refill(pm, now);
            if self.tokens < MICROS {
                return false;
            }
            self.tokens -= MICROS;
        }
        self.today = self.today.saturating_add(1);
        true
    }

    /// Records a successful request.
    pub const fn success(&mut self) {
        self.failures = 0;
        self.failing_since = None;
        self.open_until = None;
    }

    /// Records a failed request, opening the breaker at the threshold.
    pub fn failure(&mut self, breaker: &BreakerSettings, now: Timestamp) {
        self.failures = self.failures.saturating_add(1);
        self.failing_since.get_or_insert(now);
        if self.failures >= breaker.failure_threshold.max(1) {
            self.open_until = Some(add_secs(now, breaker.open_secs.max(1)));
        }
    }

    /// Records a quota refusal from the provider itself.
    pub const fn quota_exhausted(&mut self, until: Timestamp) {
        self.quota_until = Some(until);
    }

    /// The scheduling view of the provider's health.
    #[must_use]
    pub fn health(&self, breaker: &BreakerSettings, now: Timestamp) -> ProviderHealth {
        if let Some(until) = self.quota_until.filter(|t| now < *t) {
            return ProviderHealth::QuotaExhausted { until };
        }
        match self.failing_since {
            Some(since) if add_secs(since, breaker.alert_after_secs) <= now => ProviderHealth::Down,
            Some(_) => ProviderHealth::Degraded,
            None => ProviderHealth::Ok,
        }
    }
}
