//! The budget throttle for background scans (#65): the
//! [`Throttle`] the inventory engine asks before every batch.
//!
//! Before each batch [`BudgetThrottle::admit`]:
//!
//! 1. stops at once if a stop was requested;
//! 2. stops for now if the scheduler's latest [`Decision`] is a pause (the
//!    scan's checkpoint lets it resume when the pause ends);
//! 3. otherwise waits long enough that the work since the last batch stays
//!    within the CPU budget (a duty cycle: work time over work and wait
//!    time), and that the bytes read since then stay within the I/O token
//!    bucket.
//!
//! Within a page, reaching a quarter-second's worth of identified bytes
//! triggers the same wait. Native scans grant only the remaining allowance
//! before each content read, including reads within a large file.
//!
//! A new pause interrupts the current pacing wait or content read. The
//! inventory worker retains outstanding I/O time when it resumes. Native
//! inventory scans charge the [`Meter`] for actual reads. [`Metered`]
//! estimates bytes for journal updates from completed identities. Execution
//! uses its own identifier.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::platform::{Clock, MonotonicTime};
use palisade_fileid::identity::ContentReadBudget;

use super::schedule::{Decision, PauseReason};
use crate::inventory::engine::{Identified, Identifier, Throttle};
use crate::inventory::entry::EntryKey;

/// The longest single wait, so a stop is noticed promptly.
pub const MAX_WAIT: Duration = Duration::from_millis(250);

/// The scheduler's latest decision, shared between the governor that
/// writes it and the throttles that read it.
#[derive(Debug)]
pub struct SharedDecision(Mutex<Decision>);

impl SharedDecision {
    /// A decision to run at `cpu_bp` until the governor's first sample.
    #[must_use]
    pub fn new(cpu_bp: u32) -> Self {
        Self(Mutex::new(Decision::Run {
            cpu_bp,
            shrink_caches: false,
        }))
    }

    /// The latest decision.
    #[must_use]
    pub fn get(&self) -> Decision {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces it.
    pub fn set(&self, d: Decision) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = d;
    }
}

/// Bytes read by background identification since the throttle last
/// looked.
#[derive(Debug, Default)]
pub struct Meter {
    bytes: AtomicU64,
    // An interrupted wait leaves the I/O debt with the inventory worker across ticks.
    io_ready_at_us: Mutex<u64>,
}

impl Meter {
    /// Records `bytes` read.
    pub fn add(&self, bytes: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Takes the count, resetting it.
    pub fn take(&self) -> u64 {
        self.bytes.swap(0, Ordering::Relaxed)
    }

    fn io_wait(&self, now: MonotonicTime, bytes_per_sec: u64) -> Duration {
        let charge_us = self.take().saturating_mul(1_000_000) / bytes_per_sec;
        let mut ready = self
            .io_ready_at_us
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *ready = (*ready).max(now.0).saturating_add(charge_us);
        Duration::from_micros(ready.saturating_sub(now.0))
    }
}

/// An [`Identifier`] that records the size of each file it identified
/// in a [`Meter`]: identifying reads (and hashes) the whole file.
pub struct Metered {
    inner: Box<dyn Identifier + Send>,
    meter: Arc<Meter>,
}

impl Metered {
    /// `inner`, metered into `meter`.
    pub fn new(inner: Box<dyn Identifier + Send>, meter: Arc<Meter>) -> Self {
        Self { inner, meter }
    }
}

impl Identifier for Metered {
    fn identify_for_scan(
        &mut self,
        key: EntryKey,
        budget: &mut dyn ContentReadBudget,
    ) -> Option<Identified> {
        // The scan charges through its read budget. Only the separate journal
        // path below requires the completed-file estimate.
        self.inner.identify_for_scan(key, budget)
    }

    fn identify(&mut self, key: EntryKey) -> Identified {
        let r = self.inner.identify(key);
        if let Identified::Known { summary, .. } = &r
            && let Some(size) = summary.size
        {
            self.meter.add(size);
        }
        r
    }
}

/// Sleeps; tests replace it.
pub trait Sleeper {
    /// Waits `d`.
    fn sleep(&mut self, d: Duration);
}

/// Sleeps the thread.
#[derive(Debug, Default, Clone, Copy)]
pub struct ThreadSleeper;

impl Sleeper for ThreadSleeper {
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The budget throttle. One per tick of background work.
pub struct BudgetThrottle<'a> {
    stop: Arc<AtomicBool>,
    decision: Arc<SharedDecision>,
    meter: Arc<Meter>,
    clock: &'a dyn Clock,
    sleeper: Box<dyn Sleeper + 'a>,
    /// Logical CPUs: a budget is a share of the whole machine, and the
    /// scan uses one thread.
    cpus: u32,
    io_bytes_per_sec: u64,
    last: Option<MonotonicTime>,
    paused: Option<PauseReason>,
}

impl std::fmt::Debug for BudgetThrottle<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BudgetThrottle")
            .field("cpus", &self.cpus)
            .field("io_bytes_per_sec", &self.io_bytes_per_sec)
            .field("paused", &self.paused)
            .finish_non_exhaustive()
    }
}

impl<'a> BudgetThrottle<'a> {
    /// A throttle that stops once `stop` is set, follows `decision`, and
    /// reads `io_bytes_per_sec` at most, measured by `meter`.
    #[must_use]
    pub fn new(
        stop: Arc<AtomicBool>,
        decision: Arc<SharedDecision>,
        meter: Arc<Meter>,
        clock: &'a dyn Clock,
        io_bytes_per_sec: u64,
    ) -> Self {
        let cpus = std::thread::available_parallelism()
            .map_or(1, |n| u32::try_from(n.get()).unwrap_or(u32::MAX));
        Self {
            stop,
            decision,
            meter,
            clock,
            sleeper: Box::new(ThreadSleeper),
            cpus,
            io_bytes_per_sec: io_bytes_per_sec.max(1),
            last: None,
            paused: None,
        }
    }

    /// The same throttle with `sleeper` and `cpus`, for tests.
    #[must_use]
    pub fn with_sleeper(mut self, sleeper: Box<dyn Sleeper + 'a>, cpus: u32) -> Self {
        self.sleeper = sleeper;
        self.cpus = cpus.max(1);
        self
    }

    /// Why the last refusal paused, if it was a pause rather than a stop.
    #[must_use]
    pub const fn paused(&self) -> Option<PauseReason> {
        self.paused
    }

    /// How long to wait after `worked` of work so that it is at most
    /// `cpu_bp` of the machine, on one thread of `cpus`.
    fn cpu_wait(&self, worked: Duration, cpu_bp: u32) -> Duration {
        // The share of one thread the budget allows, in basis points.
        let thread_bp = u64::from(cpu_bp)
            .saturating_mul(u64::from(self.cpus))
            .min(10_000);
        if thread_bp >= 10_000 {
            return Duration::ZERO;
        }
        // worked / (worked + wait) = thread_bp / 10000.
        let worked_us = u64::try_from(worked.as_micros()).unwrap_or(u64::MAX);
        let wait_us = worked_us.saturating_mul(10_000 - thread_bp) / thread_bp.max(1);
        Duration::from_micros(wait_us)
    }

    /// A new pause interrupts pacing as promptly as a stop. No further batch
    /// is admitted while user activity or another resource signal holds it.
    fn budget(&mut self) -> Option<u32> {
        if self.stop.load(Ordering::Relaxed) {
            return None;
        }
        match self.decision.get() {
            Decision::Pause(reason) => {
                self.paused = Some(reason);
                None
            }
            Decision::Run { cpu_bp, .. } => Some(cpu_bp),
        }
    }
}

impl ContentReadBudget for BudgetThrottle<'_> {
    fn cancelled(&mut self) -> bool {
        self.interrupted()
    }

    fn grant(&mut self, requested: NonZeroUsize) -> Option<NonZeroUsize> {
        if !self.admit_file() {
            return None;
        }
        let remaining = self
            .io_bytes_per_sec
            .div_ceil(4)
            .saturating_sub(self.meter.bytes.load(Ordering::Relaxed));
        NonZeroUsize::new(
            requested
                .get()
                .min(usize::try_from(remaining).unwrap_or(usize::MAX)),
        )
    }

    fn record(&mut self, bytes: u64) {
        self.meter.add(bytes);
    }
}

impl Throttle for BudgetThrottle<'_> {
    fn read_budget(&mut self) -> Option<&mut dyn ContentReadBudget> {
        Some(self)
    }

    fn interrupted(&mut self) -> bool {
        self.budget().is_none()
    }

    fn admit_file(&mut self) -> bool {
        if self.meter.bytes.load(Ordering::Relaxed) >= self.io_bytes_per_sec.div_ceil(4) {
            self.admit(1)
        } else {
            !self.interrupted()
        }
    }

    fn admit(&mut self, _files: usize) -> bool {
        let Some(cpu_bp) = self.budget() else {
            return false;
        };
        self.paused = None;
        let now = self.clock.monotonic();
        let worked = self.last.map_or(Duration::ZERO, |t| {
            Duration::from_micros(now.0.saturating_sub(t.0))
        });
        let mut wait = self
            .cpu_wait(worked, cpu_bp)
            .max(self.meter.io_wait(now, self.io_bytes_per_sec));
        while !wait.is_zero() {
            let slice = wait.min(MAX_WAIT);
            self.sleeper.sleep(slice);
            if self.budget().is_none() {
                return false;
            }
            wait -= slice;
        }
        // Work is measured from the end of the wait.
        self.last = Some(self.clock.monotonic());
        true
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use palisade_core::platform::UtcTime;

    use super::*;
    use crate::inventory::entry::IdentitySummary;

    /// A clock the test advances, and a sleeper that advances it.
    struct Fake {
        mono: Cell<u64>,
    }

    impl Clock for Fake {
        fn now_utc(&self) -> UtcTime {
            UtcTime(0)
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(self.mono.get())
        }
    }

    struct Recorder<'a> {
        clock: &'a Fake,
        slept: Arc<Mutex<Vec<Duration>>>,
        stop_after: Option<(usize, Arc<AtomicBool>)>,
    }

    impl Sleeper for Recorder<'_> {
        fn sleep(&mut self, d: Duration) {
            let mut s = self.slept.lock().unwrap();
            s.push(d);
            let micros = u64::try_from(d.as_micros()).unwrap();
            self.clock.mono.set(self.clock.mono.get() + micros);
            if let Some((n, stop)) = &self.stop_after
                && s.len() >= *n
            {
                stop.store(true, Ordering::Relaxed);
            }
        }
    }

    fn setup() -> (Arc<AtomicBool>, Arc<SharedDecision>, Arc<Meter>, Fake) {
        (
            Arc::new(AtomicBool::new(false)),
            Arc::new(SharedDecision::new(2_500)),
            Arc::new(Meter::default()),
            Fake { mono: Cell::new(0) },
        )
    }

    #[test]
    fn the_duty_cycle_keeps_cpu_within_the_budget() {
        let (stop, decision, meter, clock) = setup();
        let slept = Arc::new(Mutex::new(Vec::new()));
        let mut t = BudgetThrottle::new(stop, Arc::clone(&decision), meter, &clock, 20_000_000)
            .with_sleeper(
                Box::new(Recorder {
                    clock: &clock,
                    slept: Arc::clone(&slept),
                    stop_after: None,
                }),
                4,
            );
        // The first batch has no work behind it.
        assert!(t.admit(1024));
        assert!(slept.lock().unwrap().is_empty());
        // 100 ms of work at 25% of a 4-CPU machine is a whole thread: no
        // wait.
        clock.mono.set(clock.mono.get() + 100_000);
        assert!(t.admit(1024));
        assert!(slept.lock().unwrap().is_empty());
        // At 1% of 4 CPUs (4% of a thread), 100 ms of work needs 2.4 s of
        // waiting, in slices of at most 250 ms.
        decision.set(Decision::Run {
            cpu_bp: 100,
            shrink_caches: false,
        });
        clock.mono.set(clock.mono.get() + 100_000);
        assert!(t.admit(1024));
        let total: Duration = slept.lock().unwrap().iter().sum();
        assert_eq!(total, Duration::from_millis(2_400));
        assert!(slept.lock().unwrap().iter().all(|d| *d <= MAX_WAIT));
        assert!(format!("{t:?}").contains("BudgetThrottle"));
    }

    #[test]
    fn the_token_bucket_paces_reads() {
        let (stop, decision, meter, clock) = setup();
        let slept = Arc::new(Mutex::new(Vec::new()));
        let mut t = BudgetThrottle::new(stop, decision, Arc::clone(&meter), &clock, 10_000_000)
            .with_sleeper(
                Box::new(Recorder {
                    clock: &clock,
                    slept: Arc::clone(&slept),
                    stop_after: None,
                }),
                64,
            );
        assert!(t.admit(1));
        // A small file carries its charge to the next file. One large file
        // can cross the threshold, and the wait accounts for both in full.
        meter.add(1_000_000);
        assert!(t.admit_file());
        assert!(slept.lock().unwrap().is_empty());
        meter.add(4_000_000);
        assert!(t.admit_file());
        let total: Duration = slept.lock().unwrap().iter().sum();
        assert_eq!(total, Duration::from_millis(500));
        // The meter was drained.
        assert_eq!(meter.take(), 0);
    }

    #[test]
    fn a_pause_refuses_and_a_stop_ends_a_wait() {
        let (stop, decision, meter, clock) = setup();
        let slept = Arc::new(Mutex::new(Vec::new()));
        let mut t = BudgetThrottle::new(
            Arc::clone(&stop),
            Arc::clone(&decision),
            Arc::clone(&meter),
            &clock,
            1,
        )
        .with_sleeper(
            Box::new(Recorder {
                clock: &clock,
                slept: Arc::clone(&slept),
                stop_after: Some((2, Arc::clone(&stop))),
            }),
            1,
        );
        decision.set(Decision::Pause(PauseReason::UserActive));
        assert!(!t.admit(1));
        assert_eq!(t.paused(), Some(PauseReason::UserActive));
        decision.set(Decision::Run {
            cpu_bp: 10_000,
            shrink_caches: false,
        });
        assert!(t.admit(1));
        assert_eq!(t.paused(), None);
        // 10 bytes at 1 byte/s is 10 s; the stop arrives after two slices.
        meter.add(10);
        assert!(!t.admit(1));
        assert_eq!(slept.lock().unwrap().len(), 2);
        // Stopped: refuses at once.
        assert!(!t.admit(1));
    }

    #[test]
    fn user_input_interrupts_a_wait_and_the_next_tick_keeps_the_remaining_io_debt() {
        struct Input<'a>(&'a Fake, Arc<SharedDecision>);
        impl Sleeper for Input<'_> {
            fn sleep(&mut self, d: Duration) {
                self.0
                    .mono
                    .set(self.0.mono.get() + u64::try_from(d.as_micros()).unwrap());
                self.1.set(Decision::Pause(PauseReason::UserActive));
            }
        }
        let (stop, decision, meter, clock) = setup();
        meter.add(1_000);
        let mut first =
            BudgetThrottle::new(stop.clone(), decision.clone(), meter.clone(), &clock, 1_000)
                .with_sleeper(Box::new(Input(&clock, decision.clone())), 1);
        assert!(!first.admit_file());
        assert_eq!(first.paused(), Some(PauseReason::UserActive));
        assert_eq!(clock.mono.get(), 250_000);

        // The worker is recreated at the next tick. The paused time pays down
        // the old batch's one-second I/O charge; only the remainder is due.
        clock.mono.set(600_000);
        decision.set(Decision::Run {
            cpu_bp: 10_000,
            shrink_caches: false,
        });
        let slept = Arc::new(Mutex::new(Vec::new()));
        let mut resumed = BudgetThrottle::new(stop, decision, meter, &clock, 1_000).with_sleeper(
            Box::new(Recorder {
                clock: &clock,
                slept: slept.clone(),
                stop_after: None,
            }),
            1,
        );
        assert!(resumed.admit(1));
        assert_eq!(clock.mono.get(), 1_000_000);
        assert_eq!(
            slept.lock().unwrap().iter().sum::<Duration>(),
            Duration::from_millis(400)
        );
    }

    #[test]
    fn the_metered_identifier_counts_identified_bytes() {
        struct Sized(Option<u64>);
        impl Identifier for Sized {
            fn identify(&mut self, _key: EntryKey) -> Identified {
                match self.0 {
                    Some(size) => Identified::Known {
                        summary: Box::new(IdentitySummary {
                            size: Some(size),
                            ..IdentitySummary::default()
                        }),
                        user_writable: None,
                    },
                    None => Identified::Gone,
                }
            }
        }
        let meter = Arc::new(Meter::default());
        let key = EntryKey {
            volume_serial: 1,
            file_id: [0; 16],
        };
        let mut m = Metered::new(Box::new(Sized(Some(4_096))), Arc::clone(&meter));
        assert!(matches!(m.identify(key), Identified::Known { .. }));
        let mut gone = Metered::new(Box::new(Sized(None)), Arc::clone(&meter));
        assert_eq!(gone.identify(key), Identified::Gone);
        assert_eq!(meter.take(), 4_096);
        // The thread sleeper really sleeps.
        ThreadSleeper.sleep(Duration::ZERO);
    }
}
