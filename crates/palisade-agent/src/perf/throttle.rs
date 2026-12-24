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

use std::collections::BTreeMap;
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
    total_bytes: AtomicU64,
    // An interrupted wait leaves the I/O debt with the inventory worker across ticks.
    io_ready_at_us: Mutex<u64>,
}

impl Meter {
    /// Records `bytes` read.
    pub fn add(&self, bytes: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.total_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Takes the count, resetting it.
    pub fn take(&self) -> u64 {
        self.bytes.swap(0, Ordering::Relaxed)
    }

    /// Bytes recorded since the last [`Self::take`], without resetting.
    #[must_use]
    pub fn pending(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Cumulative bytes recorded over this meter's lifetime.
    #[must_use]
    pub fn total_recorded(&self) -> u64 {
        self.total_bytes.load(Ordering::Relaxed)
    }

    fn io_wait(&self, now: MonotonicTime, bytes_per_sec: u64) -> Duration {
        let rate = bytes_per_sec.max(1);
        let charge_us = u64::try_from(u128::from(self.take()) * 1_000_000 / u128::from(rate))
            .unwrap_or(u64::MAX);
        let mut ready = self
            .io_ready_at_us
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *ready = (*ready).max(now.0).saturating_add(charge_us);
        Duration::from_micros(ready.saturating_sub(now.0))
    }
}

/// Identifies a storage volume or network share for per-volume I/O rate
/// limiting (#65).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VolumeId {
    /// A local or removable volume keyed by its volume serial number.
    Serial(u64),
    /// A network share or named mount path.
    Share(String),
}

impl VolumeId {
    /// A volume identified by its serial number.
    #[must_use]
    pub const fn serial(serial: u64) -> Self {
        Self::Serial(serial)
    }

    /// A network share or named volume path.
    #[must_use]
    pub fn share(path: impl Into<String>) -> Self {
        Self::Share(path.into())
    }
}

/// Snapshot of one volume's I/O token-bucket queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeIoStats {
    /// Bytes pending since the last bucket debit.
    pub pending_bytes: u64,
    /// Total bytes recorded against this volume.
    pub total_bytes: u64,
    /// Effective background read rate cap for this volume, in bytes/sec.
    pub effective_rate_bps: u64,
}

#[derive(Debug)]
struct VolumeQueue {
    meter: Arc<Meter>,
    /// `0` inherits the shared policy default rate.
    rate_override_bps: AtomicU64,
}

/// Per-volume I/O token-bucket queues (#65).
///
/// Each volume owns an independent [`Meter`] and optional rate override so a
/// slow network share or removable drive never stalls scanning or hashing on
/// fast local volumes. The map lock is held only to look up or register a
/// volume handle, never across I/O waits.
#[derive(Debug)]
pub struct VolumeIoQueues {
    default_rate_bps: Arc<AtomicU64>,
    queues: Mutex<BTreeMap<VolumeId, Arc<VolumeQueue>>>,
}

impl VolumeIoQueues {
    /// Creates per-volume queues backed by a live policy `default_rate_bps`.
    #[must_use]
    pub fn new(default_rate_bps: Arc<AtomicU64>) -> Self {
        Self {
            default_rate_bps,
            queues: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates per-volume queues with a fixed default rate in bytes/sec.
    #[must_use]
    pub fn with_fixed_rate(default_rate_bps: u64) -> Self {
        Self::new(Arc::new(AtomicU64::new(default_rate_bps.max(1))))
    }

    fn queue_for(&self, volume: VolumeId) -> Arc<VolumeQueue> {
        let mut map = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(map.entry(volume).or_insert_with(|| {
            Arc::new(VolumeQueue {
                meter: Arc::new(Meter::default()),
                rate_override_bps: AtomicU64::new(0),
            })
        }))
    }

    /// Returns the isolated [`Meter`] for `volume`, creating it on first use.
    #[must_use]
    pub fn meter_for(&self, volume: VolumeId) -> Arc<Meter> {
        Arc::clone(&self.queue_for(volume).meter)
    }

    /// Sets a dedicated read-rate cap for `volume` (`0` reverts to the shared
    /// default rate).
    pub fn set_volume_rate(&self, volume: VolumeId, bytes_per_sec: u64) {
        self.queue_for(volume)
            .rate_override_bps
            .store(bytes_per_sec, Ordering::Relaxed);
    }

    /// Returns the effective read-rate cap for `volume` in bytes/sec.
    #[must_use]
    pub fn effective_rate(&self, volume: &VolumeId) -> u64 {
        let default = self.default_rate_bps.load(Ordering::Relaxed).max(1);
        let map = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(q) = map.get(volume) else {
            return default;
        };
        let ov = q.rate_override_bps.load(Ordering::Relaxed);
        if ov == 0 { default } else { ov }
    }

    /// Builds a [`BudgetThrottle`] bound exclusively to `volume`'s token bucket
    /// and effective I/O rate.
    #[must_use]
    pub fn throttle_for<'a>(
        &self,
        volume: VolumeId,
        stop: Arc<AtomicBool>,
        decision: Arc<SharedDecision>,
        clock: &'a dyn Clock,
    ) -> BudgetThrottle<'a> {
        let queue = self.queue_for(volume);
        let ov = queue.rate_override_bps.load(Ordering::Relaxed);
        let rate = if ov == 0 {
            self.default_rate_bps.load(Ordering::Relaxed).max(1)
        } else {
            ov
        };
        BudgetThrottle::new(stop, decision, Arc::clone(&queue.meter), clock, rate)
    }

    /// Number of distinct volumes currently tracked.
    #[must_use]
    pub fn active_volumes(&self) -> usize {
        self.queues
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Per-volume I/O statistics for diagnostics.
    #[must_use]
    pub fn snapshot(&self) -> Vec<(VolumeId, VolumeIoStats)> {
        let default = self.default_rate_bps.load(Ordering::Relaxed).max(1);
        let map = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        map.iter()
            .map(|(id, q)| {
                let ov = q.rate_override_bps.load(Ordering::Relaxed);
                let rate = if ov == 0 { default } else { ov };
                (
                    id.clone(),
                    VolumeIoStats {
                        pending_bytes: q.meter.pending(),
                        total_bytes: q.meter.total_recorded(),
                        effective_rate_bps: rate,
                    },
                )
            })
            .collect()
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

    /// The CPU time this thread has used. `None` when it cannot be read, and
    /// all time that passes counts as work.
    fn cpu_time(&self) -> Option<Duration> {
        None
    }
}

/// Sleeps the thread.
#[derive(Debug, Default, Clone, Copy)]
pub struct ThreadSleeper;

impl Sleeper for ThreadSleeper {
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }

    #[cfg(windows)]
    fn cpu_time(&self) -> Option<Duration> {
        crate::ffi::thread_cpu_time()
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
    /// When the last wait ended, and the CPU time used by then.
    last: Option<(MonotonicTime, Option<Duration>)>,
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

    /// Wait for both the page's scheduling interval and any CPU or I/O debt.
    pub(crate) fn admit_with_min_wait(&mut self, minimum: Duration) -> bool {
        let Some(cpu_bp) = self.budget() else {
            return false;
        };
        self.paused = None;
        let now = self.clock.monotonic();
        // Most of a scan's time goes to waiting for the disk. Only what it
        // computes counts against a CPU budget.
        let worked = self.last.map_or(Duration::ZERO, |(then, cpu_then)| {
            let elapsed = Duration::from_micros(now.0.saturating_sub(then.0));
            match (self.sleeper.cpu_time(), cpu_then) {
                (Some(cpu), Some(before)) => cpu.saturating_sub(before).min(elapsed),
                _ => elapsed,
            }
        });
        let mut wait = self
            .cpu_wait(worked, cpu_bp)
            .max(self.meter.io_wait(now, self.io_bytes_per_sec))
            .max(minimum);
        while !wait.is_zero() {
            let slice = wait.min(MAX_WAIT);
            self.sleeper.sleep(slice);
            if self.budget().is_none() {
                return false;
            }
            wait -= slice;
        }
        // Work is measured from the end of the wait.
        self.last = Some((self.clock.monotonic(), self.sleeper.cpu_time()));
        true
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
        self.admit_with_min_wait(Duration::ZERO)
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
    fn waiting_for_the_disk_is_not_cpu_work() {
        struct Measured {
            cpu: std::rc::Rc<Cell<Duration>>,
            slept: std::rc::Rc<Cell<Duration>>,
        }
        impl Sleeper for Measured {
            fn sleep(&mut self, d: Duration) {
                self.slept.set(self.slept.get() + d);
            }
            fn cpu_time(&self) -> Option<Duration> {
                Some(self.cpu.get())
            }
        }
        let (stop, decision, meter, clock) = setup();
        decision.set(Decision::Run {
            cpu_bp: 100,
            shrink_caches: false,
        });
        let (cpu, slept) = <(std::rc::Rc<Cell<Duration>>, std::rc::Rc<Cell<Duration>>)>::default();
        let sleeper = Measured {
            cpu: cpu.clone(),
            slept: slept.clone(),
        };
        let mut t = BudgetThrottle::new(stop, decision, meter, &clock, 20_000_000)
            .with_sleeper(Box::new(sleeper), 4);
        assert!(t.admit(1));
        // One second passes, of which the thread computes for 10 ms. At 4% of
        // a thread that needs 240 ms, not 24 s.
        clock.mono.set(clock.mono.get() + 1_000_000);
        cpu.set(Duration::from_millis(10));
        assert!(t.admit(1));
        assert_eq!(slept.get(), Duration::from_millis(240));
    }

    #[test]
    fn initial_page_waits_overlap_resource_debt_and_obey_foreground_pauses() {
        for minimum_ms in [20, 2, 0] {
            let minimum = Duration::from_millis(minimum_ms);
            let (stop, decision, meter, clock) = setup();
            let mut throttle =
                BudgetThrottle::new(stop, decision.clone(), meter.clone(), &clock, 1_000)
                    .with_sleeper(
                        Box::new(Recorder {
                            clock: &clock,
                            slept: Default::default(),
                            stop_after: None,
                        }),
                        1,
                    );
            assert!(throttle.admit_with_min_wait(minimum));
            assert_eq!(clock.mono.get(), minimum_ms * 1_000);
            // 25% of one CPU: 10 ms work needs 30 ms rest. Reading 100 B
            // at 1,000 B/s needs 100 ms. Each larger constraint wins in turn.
            for (bytes, expected_us) in [(0, 30_000), (100, 100_000)] {
                let before = clock.mono.get() + 10_000;
                clock.mono.set(before);
                meter.add(bytes);
                assert!(throttle.admit_with_min_wait(minimum));
                assert_eq!(clock.mono.get() - before, expected_us);
            }
            decision.set(Decision::Pause(PauseReason::UserActive));
            assert!(!throttle.admit_with_min_wait(minimum));
            assert_eq!(throttle.paused(), Some(PauseReason::UserActive));
        }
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

    #[test]
    fn per_volume_queues_isolate_slow_network_share_from_concurrent_local_volume() {
        use std::sync::Barrier;

        struct AtomicClock(AtomicU64);
        impl Clock for AtomicClock {
            fn now_utc(&self) -> UtcTime {
                UtcTime(0)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(self.0.load(Ordering::Relaxed))
            }
        }

        // Sleeper that enters a slow wait and holds until the fast local volume
        // signals it has finished, proving zero cross-volume contention or lock
        // holding across sleeps.
        struct BlockingShareSleeper {
            entered_wait: Arc<Barrier>,
            release: Arc<Barrier>,
            clock: Arc<AtomicClock>,
            slept: Arc<Mutex<Vec<Duration>>>,
        }
        impl Sleeper for BlockingShareSleeper {
            fn sleep(&mut self, d: Duration) {
                let mut s = self.slept.lock().unwrap();
                let first = s.is_empty();
                s.push(d);
                drop(s);
                if first {
                    self.entered_wait.wait();
                    self.release.wait();
                }
                let us = u64::try_from(d.as_micros()).unwrap();
                self.clock.0.fetch_add(us, Ordering::Relaxed);
            }
        }

        struct FastSleeper {
            clock: Arc<AtomicClock>,
            slept: Arc<Mutex<Vec<Duration>>>,
        }
        impl Sleeper for FastSleeper {
            fn sleep(&mut self, d: Duration) {
                self.slept.lock().unwrap().push(d);
                let us = u64::try_from(d.as_micros()).unwrap();
                self.clock.0.fetch_add(us, Ordering::Relaxed);
            }
        }

        let queues = Arc::new(VolumeIoQueues::with_fixed_rate(20_000_000));
        let slow_share = VolumeId::share(r"\\nas\archive");
        let fast_local = VolumeId::serial(0xC001);
        // Cap the slow network share at 1 KiB/s while local SSD keeps 20 MB/s.
        queues.set_volume_rate(slow_share.clone(), 1_000);
        assert_eq!(queues.effective_rate(&slow_share), 1_000);
        assert_eq!(queues.effective_rate(&fast_local), 20_000_000);

        let stop = Arc::new(AtomicBool::new(false));
        let decision = Arc::new(SharedDecision::new(10_000));
        let entered_wait = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let slow_slept = Arc::new(Mutex::new(Vec::new()));
        let fast_slept = Arc::new(Mutex::new(Vec::new()));
        let fast_done = Arc::new(AtomicBool::new(false));

        std::thread::scope(|scope| {
            let slow_queues = Arc::clone(&queues);
            let slow_id = slow_share.clone();
            let slow_stop = Arc::clone(&stop);
            let slow_dec = Arc::clone(&decision);
            let slow_entered = Arc::clone(&entered_wait);
            let slow_release = Arc::clone(&release);
            let slow_slept_t = Arc::clone(&slow_slept);
            let slow_handle = scope.spawn(move || {
                let clock = Arc::new(AtomicClock(AtomicU64::new(0)));
                let meter = slow_queues.meter_for(slow_id.clone());
                // 2 KiB at 1 KiB/s -> 2 full seconds of I/O debt.
                meter.add(2_000);
                let mut throttle = slow_queues
                    .throttle_for(slow_id, slow_stop, slow_dec, clock.as_ref())
                    .with_sleeper(
                        Box::new(BlockingShareSleeper {
                            entered_wait: slow_entered,
                            release: slow_release,
                            clock: Arc::clone(&clock),
                            slept: slow_slept_t,
                        }),
                        4,
                    );
                assert!(throttle.admit(1));
            });

            let fast_queues = Arc::clone(&queues);
            let fast_id = fast_local.clone();
            let fast_stop = Arc::clone(&stop);
            let fast_dec = Arc::clone(&decision);
            let fast_entered = Arc::clone(&entered_wait);
            let fast_release = Arc::clone(&release);
            let fast_slept_t = Arc::clone(&fast_slept);
            let fast_done_t = Arc::clone(&fast_done);
            let fast_handle = scope.spawn(move || {
                // Wait until the slow share is actively stalled inside its wait.
                fast_entered.wait();
                let clock = Arc::new(AtomicClock(AtomicU64::new(0)));
                let meter = fast_queues.meter_for(fast_id.clone());
                let mut throttle = fast_queues
                    .throttle_for(fast_id, fast_stop, fast_dec, clock.as_ref())
                    .with_sleeper(
                        Box::new(FastSleeper {
                            clock: Arc::clone(&clock),
                            slept: fast_slept_t,
                        }),
                        4,
                    );
                // Scan 10 local files (100 KiB each = 1 MiB total) while slow
                // share is blocked.
                for _ in 0..10 {
                    assert!(throttle.admit_file());
                    meter.add(100_000);
                }
                assert!(throttle.admit(10));
                fast_done_t.store(true, Ordering::Release);
                // Only now release the slow share thread.
                fast_release.wait();
            });

            fast_handle.join().unwrap();
            slow_handle.join().unwrap();
        });

        assert!(fast_done.load(Ordering::Acquire));
        // Slow share waited 2 full seconds; fast local SSD waited only 50 ms
        // for its own 1 MiB at 20 MB/s, completely unaffected by the slow share.
        assert_eq!(
            slow_slept.lock().unwrap().iter().sum::<Duration>(),
            Duration::from_secs(2)
        );
        assert_eq!(
            fast_slept.lock().unwrap().iter().sum::<Duration>(),
            Duration::from_millis(50)
        );
        assert_eq!(queues.active_volumes(), 2);
        let snap = queues.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.iter().any(|(id, st)| {
            *id == fast_local && st.total_bytes == 1_000_000 && st.effective_rate_bps == 20_000_000
        }));
        assert!(snap.iter().any(|(id, st)| {
            *id == slow_share && st.total_bytes == 2_000 && st.effective_rate_bps == 1_000
        }));
    }
}
