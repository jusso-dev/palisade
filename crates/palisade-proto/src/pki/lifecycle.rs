//! Renewal, rotation and expiry schedules (#224).

use std::time::Duration;

use crate::events::Timestamp;

use super::time::Validity;

const DAY: Duration = Duration::from_secs(86_400);

fn micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

fn add(t: Timestamp, micros: i64) -> Timestamp {
    let sum = t
        .unix_micros()
        .saturating_add(micros)
        .clamp(Timestamp::MIN.unix_micros(), Timestamp::MAX.unix_micros());
    Timestamp::from_unix_micros(sum).unwrap_or(Timestamp::MAX)
}

fn span(earlier: Timestamp, later: Timestamp) -> i64 {
    later.unix_micros().saturating_sub(earlier.unix_micros())
}

/// How device certificates renew (#224).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewalPolicy {
    initial_backoff: Duration,
    max_backoff: Duration,
    alert_window: Duration,
}

impl RenewalPolicy {
    /// Renew at 2/3 of the lifetime, retry after 1 minute doubling up to 6 hours, alert with <7 days left.
    pub const DEFAULT: Self = Self {
        initial_backoff: Duration::from_secs(60),
        max_backoff: Duration::from_secs(6 * 3600),
        alert_window: Duration::from_secs(7 * 86_400),
    };
    /// The fraction of the lifetime at which renewal is due.
    pub const RENEW_AT: (i64, i64) = (2, 3);
    /// The most renewal may be brought forward at random, as a fraction of the lifetime.
    pub const MAX_JITTER: (i64, i64) = (1, 10);

    /// A policy with the given retry and alert settings.
    pub fn new(
        initial_backoff: Duration,
        max_backoff: Duration,
        alert_window: Duration,
    ) -> Result<Self, LifecycleError> {
        if initial_backoff.is_zero() || initial_backoff > max_backoff {
            return Err(LifecycleError::BadBackoff);
        }
        Ok(Self {
            initial_backoff,
            max_backoff,
            alert_window,
        })
    }

    /// When a certificate valid for `validity` should renew.
    #[must_use]
    pub fn renewal_time(&self, validity: Validity, jitter: u32) -> Timestamp {
        let lifetime = i128::from(span(validity.not_before(), validity.not_after()));
        let base = lifetime * i128::from(Self::RENEW_AT.0) / i128::from(Self::RENEW_AT.1);
        let max_jitter = lifetime * i128::from(Self::MAX_JITTER.0) / i128::from(Self::MAX_JITTER.1);
        let offset = (max_jitter * i128::from(jitter)) >> 32;
        add(
            validity.not_before(),
            i64::try_from(base - offset).unwrap_or(0),
        )
    }

    /// How long to wait before the next attempt after `failures` consecutive failed attempts.
    #[must_use]
    pub fn retry_delay(&self, failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let factor = 1u64 << failures.saturating_sub(1).min(63);
        let initial = u64::try_from(self.initial_backoff.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(initial.saturating_mul(factor)).min(self.max_backoff)
    }

    /// Where a certificate stands at `now`.
    #[must_use]
    pub fn status(
        &self,
        validity: Validity,
        renew_at: Timestamp,
        now: Timestamp,
        failures: u32,
    ) -> RenewalStatus {
        if now > validity.not_after() {
            RenewalStatus::Expired
        } else if now < renew_at {
            RenewalStatus::Wait
        } else if failures > 0 && span(now, validity.not_after()) < micros(self.alert_window) {
            RenewalStatus::Alert
        } else {
            RenewalStatus::Due
        }
    }
}

impl Default for RenewalPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Where a certificate stands in its renewal cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewalStatus {
    /// Renewal is not due yet.
    Wait,
    /// Renewal is due.
    Due,
    /// Renewal is due, has been failing, and less than the alert window is left.
    Alert,
    /// The certificate has expired.
    Expired,
}

/// The expiry alert thresholds for certificates and keys (#224): 30, 14, 5 and 1 days by default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiryAlerts {
    thresholds: Vec<Duration>,
}

impl ExpiryAlerts {
    /// Most thresholds accepted.
    pub const MAX_THRESHOLDS: usize = 16;

    /// The default thresholds: 30, 14, 5 and 1 days.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            thresholds: vec![DAY * 30, DAY * 14, DAY * 5, DAY],
        }
    }

    /// Custom thresholds, in any order.
    pub fn new(thresholds: &[Duration]) -> Result<Self, LifecycleError> {
        if thresholds.is_empty() || thresholds.len() > Self::MAX_THRESHOLDS {
            return Err(LifecycleError::BadThresholds);
        }
        let mut sorted = thresholds.to_vec();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        if sorted.windows(2).any(|w| w.first() == w.get(1)) || sorted.iter().any(Duration::is_zero)
        {
            return Err(LifecycleError::BadThresholds);
        }
        Ok(Self { thresholds: sorted })
    }

    /// The thresholds, longest first.
    #[must_use]
    pub fn thresholds(&self) -> &[Duration] {
        &self.thresholds
    }

    /// The alert for something that expires at `not_after`, seen at `now`.
    #[must_use]
    pub fn alert(&self, not_after: Timestamp, now: Timestamp) -> ExpiryAlert {
        let remaining = span(now, not_after);
        if remaining < 0 {
            return ExpiryAlert::Expired;
        }
        self.thresholds
            .iter()
            .rev()
            .find(|t| remaining <= micros(**t))
            .map_or(ExpiryAlert::None, |t| ExpiryAlert::Within(*t))
    }
}

impl Default for ExpiryAlerts {
    fn default() -> Self {
        Self::standard()
    }
}

/// An expiry alert level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryAlert {
    /// More time is left than the longest threshold.
    None,
    /// No more than this threshold is left.
    Within(Duration),
    /// Already expired.
    Expired,
}

/// The stages of a rotation with overlap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationPhase {
    /// Before staging.
    Planned,
    /// The new key is published but the old key is still in use.
    Staged,
    /// The new key is in use; the old key is retiring and still trusted.
    Overlap,
    /// The old key may be removed and retired.
    Complete,
}

/// A key rotation: stage the new key, switch to it, then remove the old one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationPlan {
    staged_at: Timestamp,
    switch_at: Timestamp,
    retire_at: Timestamp,
}

impl RotationPlan {
    /// The least time a new server TLS key or certificate is pinned before the switch (#224).
    pub const SERVER_TLS_MIN_LEAD: Duration = Duration::from_secs(14 * 86_400);

    /// A plan with at least `min_lead` and `min_overlap`.
    pub fn new(
        staged_at: Timestamp,
        switch_at: Timestamp,
        retire_at: Timestamp,
        min_lead: Duration,
        min_overlap: Duration,
    ) -> Result<Self, LifecycleError> {
        if span(staged_at, switch_at) < micros(min_lead) {
            return Err(LifecycleError::LeadTooShort);
        }
        if span(switch_at, retire_at) < micros(min_overlap) {
            return Err(LifecycleError::OverlapTooShort);
        }
        Ok(Self {
            staged_at,
            switch_at,
            retire_at,
        })
    }

    /// A server TLS rotation (≥14 days lead).
    pub fn server_tls(
        staged_at: Timestamp,
        switch_at: Timestamp,
        retire_at: Timestamp,
    ) -> Result<Self, LifecycleError> {
        Self::new(
            staged_at,
            switch_at,
            retire_at,
            Self::SERVER_TLS_MIN_LEAD,
            Duration::ZERO,
        )
    }

    /// An issuing CA rotation with `max_cert_lifetime + grace` overlap.
    pub fn issuing_ca(
        staged_at: Timestamp,
        switch_at: Timestamp,
        max_cert_lifetime: Duration,
        grace: Duration,
    ) -> Result<Self, LifecycleError> {
        if switch_at < staged_at {
            return Err(LifecycleError::LeadTooShort);
        }
        Ok(Self {
            staged_at,
            switch_at,
            retire_at: add(switch_at, micros(max_cert_lifetime.saturating_add(grace))),
        })
    }

    /// An unlock-token key rotation.
    #[must_use]
    pub fn unlock_token(switch_at: Timestamp, max_token_lifetime: Duration) -> Self {
        Self {
            staged_at: switch_at,
            switch_at,
            retire_at: add(switch_at, micros(max_token_lifetime)),
        }
    }

    /// When the new key is published.
    #[must_use]
    pub const fn staged_at(&self) -> Timestamp {
        self.staged_at
    }
    /// When the new key comes into use.
    #[must_use]
    pub const fn switch_at(&self) -> Timestamp {
        self.switch_at
    }
    /// When the old key may be removed.
    #[must_use]
    pub const fn retire_at(&self) -> Timestamp {
        self.retire_at
    }

    /// The phase at `now`.
    #[must_use]
    pub fn phase(&self, now: Timestamp) -> RotationPhase {
        if now >= self.retire_at {
            RotationPhase::Complete
        } else if now >= self.switch_at {
            RotationPhase::Overlap
        } else if now >= self.staged_at {
            RotationPhase::Staged
        } else {
            RotationPhase::Planned
        }
    }
}

/// How many active devices report at least a target trust version (#224).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adoption {
    target: u64,
    adopted: usize,
    total: usize,
}

impl Adoption {
    /// Counts the devices whose reported trust version is at least `target`.
    pub fn measure<I: IntoIterator<Item = Option<u64>>>(target: u64, reported: I) -> Self {
        let (mut adopted, mut total) = (0usize, 0usize);
        for version in reported {
            total = total.saturating_add(1);
            if version.is_some_and(|v| v >= target) {
                adopted = adopted.saturating_add(1);
            }
        }
        Self {
            target,
            adopted,
            total,
        }
    }

    /// The target trust version.
    #[must_use]
    pub const fn target(&self) -> u64 {
        self.target
    }
    /// Devices at or past the target.
    #[must_use]
    pub const fn adopted(&self) -> usize {
        self.adopted
    }
    /// Active devices counted.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.total
    }
    /// Whether every active device has adopted the target.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.adopted == self.total
    }
}

/// A schedule value is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// The initial back-off is zero or longer than the maximum.
    BadBackoff,
    /// The alert thresholds are empty, too many, zero or duplicated.
    BadThresholds,
    /// The new key would be staged for less than the minimum lead time.
    LeadTooShort,
    /// The old key would be removed before the minimum overlap.
    OverlapTooShort,
}

crate::impl_display_error!(LifecycleError {
    Self::BadBackoff => "the initial back-off must be non-zero and at most the maximum",
    Self::BadThresholds => "expiry alert thresholds must be 1 to 16 distinct, non-zero durations",
    Self::LeadTooShort => "the new key would be staged for less than the minimum lead time",
    Self::OverlapTooShort => "the old key would be removed before the minimum overlap",
});
