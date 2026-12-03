//! Brute-force lockout (#222 mechanism D) and local verification helpers for
//! mechanisms B (group stop code), C (offline daily code), and D (CLI
//! password).
//!
//! Lockout timers run strictly on [`MonotonicTime`] (ADR 0018) so setting the
//! system wall clock backwards or forwards cannot bypass a lockout.
//!
//! By default (#222): **3 failed attempts within 30 minutes** locks out local
//! CLI break-glass verification for **30 minutes** and emits a critical
//! [`TamperEventKind::CliLockedOut`] event.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use palisade_core::platform::MonotonicTime;
use palisade_proto::pki::daily_code::{DailyCode, DailyCodeError, DeviceSecret, UtcDay};
use palisade_proto::pki::secret_code::SecretCodeHash;
use palisade_proto::pki::unlock::{Operation, Operations};

use super::events::{TamperEvent, TamperEventKind, TamperSink};

/// Default failed attempts before CLI lockout (#222).
pub const DEFAULT_MAX_FAILURES: u32 = 3;

/// Default sliding failure window: 30 minutes (#222).
pub const DEFAULT_FAILURE_WINDOW: Duration = Duration::from_secs(30 * 60);

/// Default lockout duration: 30 minutes (#222).
pub const DEFAULT_LOCKOUT_DURATION: Duration = Duration::from_secs(30 * 60);

/// Maximum lockout duration under progressive backoff: 24 hours (#222).
pub const MAX_PROGRESSIVE_LOCKOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Maximum number of `(UtcDay, Operation)` daily-code redemptions retained.
pub const MAX_DAILY_USES: usize = 64;

/// Configuration for [`CliLockout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutPolicy {
    /// Failed attempts within [`Self::window`] that trigger a lockout (min 1).
    pub max_failures: u32,
    /// Sliding window over which failures are counted.
    pub window: Duration,
    /// Base duration CLI break-glass verification stays disabled once locked out.
    pub lockout_duration: Duration,
    /// Double the lockout duration on each consecutive lockout without a
    /// successful authentication or remote admin unlock (capped at
    /// [`MAX_PROGRESSIVE_LOCKOUT`]).
    pub progressive: bool,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_failures: DEFAULT_MAX_FAILURES,
            window: DEFAULT_FAILURE_WINDOW,
            lockout_duration: DEFAULT_LOCKOUT_DURATION,
            progressive: true,
        }
    }
}

impl LockoutPolicy {
    /// Computes the lockout duration for the `strike`-th consecutive lockout
    /// (1-indexed: first lockout = 1x base duration, second = 2x, third = 4x,
    /// capped at [`MAX_PROGRESSIVE_LOCKOUT`]).
    #[must_use]
    pub fn duration_for_strike(self, strike: u32) -> Duration {
        if !self.progressive || strike <= 1 {
            return self.lockout_duration.min(MAX_PROGRESSIVE_LOCKOUT);
        }
        let shift = strike.saturating_sub(1).min(16);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.lockout_duration
            .saturating_mul(mult)
            .min(MAX_PROGRESSIVE_LOCKOUT)
    }
}

/// Active lockout state returned when CLI break-glass verification is blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutActive {
    /// Monotonic time when the lockout expires.
    pub until: MonotonicTime,
    /// Remaining duration until unlock attempts are accepted again.
    pub remaining: Duration,
}

/// Outcome of recording a failed break-glass attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Failure recorded; caller still has `remaining_attempts` left before
    /// lockout.
    Recorded {
        /// Failures currently inside the sliding window.
        attempts_in_window: u32,
        /// Remaining attempts before lockout triggers.
        remaining_attempts: u32,
    },
    /// Threshold reached; CLI verification is now locked out.
    LockedOut {
        /// Failure count that triggered the lockout.
        failures: u32,
        /// Lockout duration.
        duration: Duration,
        /// Monotonic time when the lockout ends.
        until: MonotonicTime,
    },
}

/// Sliding-window monotonic brute-force lockout for local CLI break-glass
/// credentials (#222 mechanism D).
#[derive(Clone, Debug)]
pub struct CliLockout {
    policy: LockoutPolicy,
    failures: VecDeque<MonotonicTime>,
    locked_until: Option<MonotonicTime>,
    consecutive_lockouts: u32,
}

impl CliLockout {
    /// Creates a new unlocked tracker with `policy`.
    #[must_use]
    pub fn new(policy: LockoutPolicy) -> Self {
        let mut policy = policy;
        if policy.max_failures == 0 {
            policy.max_failures = 1;
        }
        Self {
            policy,
            failures: VecDeque::new(),
            locked_until: None,
            consecutive_lockouts: 0,
        }
    }

    /// Creates a tracker with the `#222` defaults (3 failures in 30 min →
    /// 30 min lockout, progressive backoff enabled).
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(LockoutPolicy::default())
    }

    /// Number of consecutive lockouts since the last successful authentication
    /// or remote admin unlock.
    #[must_use]
    pub const fn consecutive_lockouts(&self) -> u32 {
        self.consecutive_lockouts
    }

    /// Returns `Ok(())` if attempts are permitted at `now`, or
    /// `Err(LockoutActive)` while locked out.
    ///
    /// # Errors
    ///
    /// [`LockoutActive`] when a lockout window has not yet elapsed.
    pub fn check(&mut self, now: MonotonicTime) -> Result<(), LockoutActive> {
        if let Some(until) = self.locked_until {
            if now.0 < until.0 {
                return Err(LockoutActive {
                    until,
                    remaining: Duration::from_micros(until.0 - now.0),
                });
            }
            self.locked_until = None;
        }
        self.prune_window(now);
        Ok(())
    }

    /// Records a failed verification at `now` and triggers lockout if the
    /// sliding window reaches `max_failures`. Consecutive lockouts without a
    /// successful authentication apply progressive backoff when enabled.
    pub fn record_failure(&mut self, now: MonotonicTime) -> FailureOutcome {
        self.prune_window(now);
        self.failures.push_back(now);
        let attempts = u32::try_from(self.failures.len()).unwrap_or(u32::MAX);
        if attempts >= self.policy.max_failures {
            self.consecutive_lockouts = self.consecutive_lockouts.saturating_add(1);
            let duration = self.policy.duration_for_strike(self.consecutive_lockouts);
            let dur_us = duration_to_micros(duration);
            let until = MonotonicTime(now.0.saturating_add(dur_us));
            self.locked_until = Some(until);
            self.failures.clear();
            FailureOutcome::LockedOut {
                failures: attempts,
                duration,
                until,
            }
        } else {
            FailureOutcome::Recorded {
                attempts_in_window: attempts,
                remaining_attempts: self.policy.max_failures.saturating_sub(attempts),
            }
        }
    }

    /// Clears failure history and progressive lockout streak after a successful
    /// authentication.
    pub fn record_success(&mut self) {
        self.failures.clear();
        self.locked_until = None;
        self.consecutive_lockouts = 0;
    }

    /// Clears any active lockout, failure history, and progressive strike count
    /// in response to an authenticated remote admin unlock (#222 mechanism D).
    /// Returns `true` if a lockout or failure streak was cleared.
    pub fn remote_unlock(&mut self) -> bool {
        let had_state = self.locked_until.is_some()
            || !self.failures.is_empty()
            || self.consecutive_lockouts > 0;
        self.failures.clear();
        self.locked_until = None;
        self.consecutive_lockouts = 0;
        had_state
    }

    fn prune_window(&mut self, now: MonotonicTime) {
        let win_us = duration_to_micros(self.policy.window);
        while let Some(front) = self.failures.front() {
            if now.0.saturating_sub(front.0) >= win_us {
                self.failures.pop_front();
            } else {
                break;
            }
        }
    }
}

fn duration_to_micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// Which local hashed-secret mechanism is being checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretMechanism {
    /// Per-group stop/uninstall code (#222 mechanism B).
    GroupStopCode,
    /// Per-device local CLI break-glass password (#222 mechanism D).
    CliPassword,
}

/// Why local break-glass verification failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalUnlockError {
    /// Verification is currently disabled due to brute-force lockout.
    LockedOut(LockoutActive),
    /// The presented secret or code did not match.
    InvalidCredential,
    /// A daily code was already redeemed for that calendar day and operation.
    DailyCodeReplay,
    /// The daily-code tracker is full (fail closed).
    TrackerFull,
    /// Daily-code parameters were invalid (e.g. tolerance > 1).
    DailyCode(DailyCodeError),
}

impl fmt::Display for LocalUnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockedOut(l) => write!(
                f,
                "CLI break-glass is locked out for {} seconds",
                l.remaining.as_secs()
            ),
            Self::InvalidCredential => f.write_str("invalid break-glass credential"),
            Self::DailyCodeReplay => {
                f.write_str("daily code has already been used for this day and operation")
            }
            Self::TrackerFull => f.write_str("daily-code redemption tracker is full"),
            Self::DailyCode(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for LocalUnlockError {}

/// Tracks redeemed `(UtcDay, Operation)` daily codes so each daily code is
/// accepted at most once per day per operation (#222 mechanism C).
///
/// Tracks a monotonic high-water [`UtcDay`] so rolling the wall clock backward
/// can never prune or permit replay of an already redeemed daily code.
#[derive(Clone, Debug, Default)]
pub struct DailyCodeTracker {
    used: Vec<(UtcDay, Operation)>,
    high_water_day: Option<UtcDay>,
}

impl DailyCodeTracker {
    /// Drops entries strictly older than `effective - 2 days` (outside the
    /// maximum `±1` day verification window), where `effective` is the maximum
    /// of `today` and the highest day seen so far.
    pub fn prune(&mut self, today: UtcDay) {
        let effective = match self.high_water_day {
            Some(hw) if hw.to_unix_days() >= today.to_unix_days() => hw,
            _ => {
                self.high_water_day = Some(today);
                today
            }
        };
        let cutoff = effective.to_unix_days().saturating_sub(2);
        self.used.retain(|(day, _)| day.to_unix_days() > cutoff);
    }

    /// Whether `(day, op)` has already been redeemed or falls at or below the
    /// pruned high-water cutoff (`high_water_day - 2 days`).
    #[must_use]
    pub fn was_used(&self, day: UtcDay, op: Operation) -> bool {
        if let Some(hw) = self.high_water_day
            && day.to_unix_days() <= hw.to_unix_days().saturating_sub(2)
        {
            return true;
        }
        self.used.iter().any(|&(d, o)| d == day && o == op)
    }

    /// Records `(day, op)` as redeemed, failing closed if already recorded,
    /// behind the pruned high-water window, or if the bounded set is full.
    ///
    /// # Errors
    ///
    /// [`LocalUnlockError::DailyCodeReplay`] if already recorded or older than
    /// the pruned high-water window, or [`LocalUnlockError::TrackerFull`] if
    /// at capacity.
    pub fn record(&mut self, day: UtcDay, op: Operation) -> Result<(), LocalUnlockError> {
        if self.was_used(day, op) {
            return Err(LocalUnlockError::DailyCodeReplay);
        }
        if self.used.len() >= MAX_DAILY_USES {
            return Err(LocalUnlockError::TrackerFull);
        }
        if self
            .high_water_day
            .is_none_or(|hw| day.to_unix_days() > hw.to_unix_days())
        {
            self.high_water_day = Some(day);
        }
        self.used.push((day, op));
        Ok(())
    }
}

/// Verifies a hashed group stop code (#222 B) or local CLI password (#222 D)
/// under [`CliLockout`] and emits tamper audit events to `sink`.
///
/// # Errors
///
/// [`LocalUnlockError::LockedOut`] or [`LocalUnlockError::InvalidCredential`].
#[allow(clippy::too_many_arguments)]
pub fn verify_secret_code(
    mechanism: SecretMechanism,
    expected: &SecretCodeHash,
    candidate: &str,
    op: Operation,
    lockout: &mut CliLockout,
    now_mono: MonotonicTime,
    now_utc_micros: i64,
    sink: &dyn TamperSink,
) -> Result<(), LocalUnlockError> {
    lockout
        .check(now_mono)
        .map_err(LocalUnlockError::LockedOut)?;

    if expected.verify(candidate) {
        lockout.record_success();
        let kind = match mechanism {
            SecretMechanism::GroupStopCode => TamperEventKind::GroupStopCodeUsed { ops: op.bit() },
            SecretMechanism::CliPassword => TamperEventKind::CliPasswordUsed { ops: op.bit() },
        };
        let _ = sink.emit(TamperEvent {
            kind,
            at: now_utc_micros,
        });
        return Ok(());
    }

    record_failure_and_emit(lockout, now_mono, now_utc_micros, sink);
    Err(LocalUnlockError::InvalidCredential)
}

/// Verifies and redeems an offline daily code (#222 C) for `op` on `today`
/// (with `±tolerance_days`, `0..=1`), enforcing brute-force lockout and
/// once-per-day-per-operation single use.
///
/// # Errors
///
/// [`LocalUnlockError`] if locked out, invalid, replayed, or tracker full.
#[allow(clippy::too_many_arguments)]
pub fn redeem_daily_code(
    secret: &DeviceSecret,
    candidate: &str,
    today: UtcDay,
    op: Operation,
    tolerance_days: u8,
    tracker: &mut DailyCodeTracker,
    lockout: &mut CliLockout,
    now_mono: MonotonicTime,
    now_utc_micros: i64,
    sink: &dyn TamperSink,
) -> Result<UtcDay, LocalUnlockError> {
    lockout
        .check(now_mono)
        .map_err(LocalUnlockError::LockedOut)?;
    tracker.prune(today);

    let Some(ops) = Operations::new(&[op]) else {
        return Err(LocalUnlockError::InvalidCredential);
    };
    match DailyCode::verify(secret, candidate, today, ops, tolerance_days) {
        Ok(matched_day) => {
            if let Err(err) = tracker.record(matched_day, op) {
                let _ = sink.emit(TamperEvent {
                    kind: TamperEventKind::ReplayRejected,
                    at: now_utc_micros,
                });
                return Err(err);
            }
            lockout.record_success();
            let _ = sink.emit(TamperEvent {
                kind: TamperEventKind::DailyCodeUsed { ops: op.bit() },
                at: now_utc_micros,
            });
            Ok(matched_day)
        }
        Err(DailyCodeError::ToleranceTooLarge) => Err(LocalUnlockError::DailyCode(
            DailyCodeError::ToleranceTooLarge,
        )),
        Err(_) => {
            record_failure_and_emit(lockout, now_mono, now_utc_micros, sink);
            Err(LocalUnlockError::InvalidCredential)
        }
    }
}

fn record_failure_and_emit(
    lockout: &mut CliLockout,
    now_mono: MonotonicTime,
    now_utc_micros: i64,
    sink: &dyn TamperSink,
) {
    match lockout.record_failure(now_mono) {
        FailureOutcome::Recorded { .. } => {
            let _ = sink.emit(TamperEvent {
                kind: TamperEventKind::UnlockRejected(None),
                at: now_utc_micros,
            });
        }
        FailureOutcome::LockedOut {
            failures, duration, ..
        } => {
            let _ = sink.emit(TamperEvent {
                kind: TamperEventKind::CliLockedOut {
                    failures,
                    duration_secs: duration.as_secs(),
                },
                at: now_utc_micros,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tamper::events::BoundedTamperSink;
    use palisade_proto::pki::secret_code::MIN_ITERATIONS;

    const SEC: u64 = 1_000_000;
    const MIN: u64 = 60 * SEC;

    #[test]
    fn three_failures_in_thirty_minutes_locks_out_for_thirty_minutes() {
        let sink = BoundedTamperSink::default();
        let hash = SecretCodeHash::hash_with_iterations("MyStopCode#99", MIN_ITERATIONS).unwrap();
        let mut lockout = CliLockout::with_defaults();

        // 1st and 2nd failures are recorded without lockout.
        for (i, t) in [10 * MIN, 20 * MIN].into_iter().enumerate() {
            let err = verify_secret_code(
                SecretMechanism::CliPassword,
                &hash,
                "WrongCode#00",
                Operation::Stop,
                &mut lockout,
                MonotonicTime(t),
                1000 + i64::try_from(i).unwrap(),
                &sink,
            )
            .unwrap_err();
            assert_eq!(err, LocalUnlockError::InvalidCredential);
        }

        // 3rd failure within 30 minutes triggers lockout.
        let err = verify_secret_code(
            SecretMechanism::CliPassword,
            &hash,
            "WrongCode#00",
            Operation::Stop,
            &mut lockout,
            MonotonicTime(25 * MIN),
            1002,
            &sink,
        )
        .unwrap_err();
        assert_eq!(err, LocalUnlockError::InvalidCredential);

        // Even the CORRECT password is rejected during the 30-minute lockout.
        let locked = verify_secret_code(
            SecretMechanism::CliPassword,
            &hash,
            "MyStopCode#99",
            Operation::Stop,
            &mut lockout,
            MonotonicTime(40 * MIN),
            1003,
            &sink,
        )
        .unwrap_err();
        assert!(matches!(
            locked,
            LocalUnlockError::LockedOut(active) if active.remaining == Duration::from_secs(15 * 60)
        ));

        // After 30 minutes (25 + 30 = 55 min), the correct password succeeds.
        verify_secret_code(
            SecretMechanism::CliPassword,
            &hash,
            "MyStopCode#99",
            Operation::Stop,
            &mut lockout,
            MonotonicTime(55 * MIN),
            1004,
            &sink,
        )
        .unwrap();

        let events = sink.drain();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].kind.name(), "unlock.rejected");
        assert_eq!(events[1].kind.name(), "unlock.rejected");
        assert_eq!(
            events[2].kind,
            TamperEventKind::CliLockedOut {
                failures: 3,
                duration_secs: 1800,
            }
        );
        assert_eq!(
            events[3].kind,
            TamperEventKind::CliPasswordUsed {
                ops: Operation::Stop.bit(),
            }
        );
    }

    #[test]
    fn failures_outside_sliding_window_expire() {
        let mut lockout = CliLockout::with_defaults();
        assert!(matches!(
            lockout.record_failure(MonotonicTime(MIN)),
            FailureOutcome::Recorded {
                attempts_in_window: 1,
                remaining_attempts: 2
            }
        ));
        assert!(matches!(
            lockout.record_failure(MonotonicTime(2 * MIN)),
            FailureOutcome::Recorded {
                attempts_in_window: 2,
                remaining_attempts: 1
            }
        ));
        // 35 minutes later, both earlier failures have aged out.
        assert!(matches!(
            lockout.record_failure(MonotonicTime(35 * MIN)),
            FailureOutcome::Recorded {
                attempts_in_window: 1,
                remaining_attempts: 2
            }
        ));
        assert!(lockout.check(MonotonicTime(36 * MIN)).is_ok());
    }

    #[test]
    fn daily_code_is_single_use_per_day_and_operation_and_triggers_lockout() {
        let sink = BoundedTamperSink::default();
        let secret = DeviceSecret::generate().unwrap();
        let today = UtcDay::new(2026, 11, 30).unwrap();
        let stop_ops = Operations::new(&[Operation::Stop]).unwrap();
        let uninstall_ops = Operations::new(&[Operation::Uninstall]).unwrap();
        let stop_code = DailyCode::derive(&secret, today, stop_ops).to_text();
        let uninstall_code = DailyCode::derive(&secret, today, uninstall_ops).to_text();

        let mut tracker = DailyCodeTracker::default();
        let mut lockout = CliLockout::with_defaults();

        // First redemption of Stop code succeeds.
        assert_eq!(
            redeem_daily_code(
                &secret,
                &stop_code,
                today,
                Operation::Stop,
                1,
                &mut tracker,
                &mut lockout,
                MonotonicTime(MIN),
                100,
                &sink,
            )
            .unwrap(),
            today
        );

        // Replaying the same Stop code on the same day fails with DailyCodeReplay.
        assert_eq!(
            redeem_daily_code(
                &secret,
                &stop_code,
                today,
                Operation::Stop,
                1,
                &mut tracker,
                &mut lockout,
                MonotonicTime(2 * MIN),
                101,
                &sink,
            ),
            Err(LocalUnlockError::DailyCodeReplay)
        );

        // A distinct operation (Uninstall) on the same day still works.
        assert_eq!(
            redeem_daily_code(
                &secret,
                &uninstall_code,
                today,
                Operation::Uninstall,
                1,
                &mut tracker,
                &mut lockout,
                MonotonicTime(3 * MIN),
                102,
                &sink,
            )
            .unwrap(),
            today
        );

        // Three bad codes trigger lockout.
        for i in 0..3 {
            assert_eq!(
                redeem_daily_code(
                    &secret,
                    "00000-00000",
                    today,
                    Operation::Stop,
                    1,
                    &mut tracker,
                    &mut lockout,
                    MonotonicTime((10 + i) * MIN),
                    200 + i64::try_from(i).unwrap(),
                    &sink,
                ),
                Err(LocalUnlockError::InvalidCredential)
            );
        }
        assert!(matches!(
            redeem_daily_code(
                &secret,
                &stop_code,
                today,
                Operation::Stop,
                1,
                &mut tracker,
                &mut lockout,
                MonotonicTime(15 * MIN),
                205,
                &sink,
            ),
            Err(LocalUnlockError::LockedOut(_))
        ));
    }

    #[test]
    fn group_stop_code_emits_distinct_audit_event() {
        let sink = BoundedTamperSink::default();
        let hash = SecretCodeHash::hash_with_iterations("GroupStop#2026", MIN_ITERATIONS).unwrap();
        let mut lockout = CliLockout::with_defaults();

        verify_secret_code(
            SecretMechanism::GroupStopCode,
            &hash,
            "GroupStop#2026",
            Operation::Uninstall,
            &mut lockout,
            MonotonicTime(MIN),
            500,
            &sink,
        )
        .unwrap();

        let events = sink.drain();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind.name(), "unlock.group_stop_code_used");
        assert_eq!(
            events[0].kind,
            TamperEventKind::GroupStopCodeUsed {
                ops: Operation::Uninstall.bit(),
            }
        );
    }

    #[test]
    fn failures_at_monotonic_time_zero_count_toward_lockout() {
        let mut lockout = CliLockout::with_defaults();
        assert_eq!(
            lockout.record_failure(MonotonicTime(0)),
            FailureOutcome::Recorded {
                attempts_in_window: 1,
                remaining_attempts: 2,
            }
        );
        assert_eq!(
            lockout.record_failure(MonotonicTime(5 * MIN)),
            FailureOutcome::Recorded {
                attempts_in_window: 2,
                remaining_attempts: 1,
            }
        );
        assert!(matches!(
            lockout.record_failure(MonotonicTime(10 * MIN)),
            FailureOutcome::LockedOut { failures: 3, .. }
        ));
    }

    #[test]
    fn backward_clock_jump_cannot_replay_redeemed_daily_code() {
        let sink = BoundedTamperSink::default();
        let secret = DeviceSecret::from_bytes([0x5a; 32]);
        let day1 = UtcDay::new(2026, 11, 30).unwrap();
        let day5 = UtcDay::new(2026, 12, 4).unwrap();
        let stop_ops = Operations::new(&[Operation::Stop]).unwrap();
        let code = DailyCode::derive(&secret, day1, stop_ops).to_text();

        let mut tracker = DailyCodeTracker::default();
        let mut lockout = CliLockout::with_defaults();

        // Redeem on day1.
        assert_eq!(
            redeem_daily_code(
                &secret,
                &code,
                day1,
                Operation::Stop,
                1,
                &mut tracker,
                &mut lockout,
                MonotonicTime(MIN),
                100,
                &sink,
            ),
            Ok(day1)
        );

        // Advance to day5 (prunes day1 from `used`), then jump wall clock back
        // to day1: high-water mark must still block replay.
        tracker.prune(day5);
        assert_eq!(
            redeem_daily_code(
                &secret,
                &code,
                day1,
                Operation::Stop,
                1,
                &mut tracker,
                &mut lockout,
                MonotonicTime(2 * MIN),
                101,
                &sink,
            ),
            Err(LocalUnlockError::DailyCodeReplay)
        );
    }

    #[test]
    fn progressive_lockout_doubles_and_remote_unlock_resets() {
        let mut lockout = CliLockout::with_defaults();
        // First lockout: 30 minutes (1800 s).
        for i in 0..3 {
            let out = lockout.record_failure(MonotonicTime((i + 1) * MIN));
            if i == 2 {
                assert!(matches!(
                    out,
                    FailureOutcome::LockedOut { duration, .. } if duration == Duration::from_secs(30 * 60)
                ));
            }
        }
        assert_eq!(lockout.consecutive_lockouts(), 1);

        // Wait past first lockout (3 + 30 = 33 min), fail 3 more times -> 60 min lockout.
        assert!(lockout.check(MonotonicTime(34 * MIN)).is_ok());
        for i in 0..3 {
            let out = lockout.record_failure(MonotonicTime((34 + i) * MIN));
            if i == 2 {
                assert!(matches!(
                    out,
                    FailureOutcome::LockedOut { duration, .. } if duration == Duration::from_secs(60 * 60)
                ));
            }
        }
        assert_eq!(lockout.consecutive_lockouts(), 2);
        assert!(lockout.check(MonotonicTime(50 * MIN)).is_err());

        // Remote unlock clears active lockout AND progressive strike counter.
        assert!(lockout.remote_unlock());
        assert!(!lockout.remote_unlock());
        assert_eq!(lockout.consecutive_lockouts(), 0);
        assert!(lockout.check(MonotonicTime(50 * MIN)).is_ok());
    }
}
