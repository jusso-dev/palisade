//! Per-path coalescing and flood throttling for FIM events (#183, #197).
//!
//! Time is passed in by the caller (milliseconds, from the agent clock), so
//! the logic is deterministic in tests.
//!
//! # Coalescing
//!
//! The first change to a path opens a window of
//! [`coalesce_window_ms`](palisade_policy::change_control::fim::VolumeControl::coalesce_window_ms).
//! Further changes of the same kind to the same path inside the window are
//! merged into it: the event keeps the first *before* state and takes the
//! latest *after* state, and counts how many changes it stands for. When
//! the window has passed, [`Coalescer::flush`] emits it. A change of a
//! different kind, or a rename, delete or account event, is not merged and
//! flushes any pending event for the path first, so the order of distinct
//! changes is kept.
//!
//! # Throttling
//!
//! At most `max_events_per_minute` events are emitted in any fixed
//! one-minute bucket. Above that, events are dropped and counted, and when
//! the bucket ends (or on [`Coalescer::take_throttled`]) one
//! [`Throttled`] summary reports the count, as a `fim.throttled` event.
//! Pending events are bounded by `queue_capacity`; a change that would
//! exceed it is counted as an overflow and dropped.

use std::collections::BTreeMap;

use palisade_policy::change_control::fim::{FimEvent, FimEventKind, VolumeControl};
use serde::Serialize;

/// The length of a throttling bucket.
pub const BUCKET_MS: i64 = 60_000;

/// One event ready to report as `fim.change`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Emitted {
    /// The (merged) event.
    pub event: FimEvent,
    /// How many changes it stands for.
    pub coalesced: u32,
}

/// A `fim.throttled` summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Throttled {
    /// The start of the bucket, in milliseconds.
    pub bucket_start_ms: i64,
    /// Events dropped by the per-minute budget.
    pub dropped: u64,
    /// Changes dropped because the queue was full.
    pub overflow: u64,
}

#[derive(Clone, Debug)]
struct Pending {
    event: FimEvent,
    opened_ms: i64,
    count: u32,
}

/// Whether two changes to one path may merge.
const fn mergeable(kind: FimEventKind) -> bool {
    !matches!(
        kind,
        FimEventKind::Rename
            | FimEventKind::Delete
            | FimEventKind::Create
            | FimEventKind::ProcessStart
            | FimEventKind::ProcessStop
            | FimEventKind::AccountLogon
            | FimEventKind::AccountChange
    )
}

/// The coalescer and throttle.
#[derive(Clone, Debug)]
pub struct Coalescer {
    volume: VolumeControl,
    pending: BTreeMap<String, Pending>,
    bucket_start_ms: i64,
    emitted_in_bucket: u32,
    dropped: u64,
    overflow: u64,
    summaries: Vec<Throttled>,
}

impl Coalescer {
    /// A coalescer with `volume`'s settings.
    #[must_use]
    pub fn new(volume: VolumeControl) -> Self {
        Self {
            volume,
            pending: BTreeMap::new(),
            bucket_start_ms: 0,
            emitted_in_bucket: 0,
            dropped: 0,
            overflow: 0,
            summaries: Vec::new(),
        }
    }

    /// The number of pending (not yet emitted) events.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    fn key(e: &FimEvent) -> String {
        palisade_policy::change_control::normalise_path(&e.path)
    }

    /// Adds one selected change observed at `now_ms`, and returns the events
    /// that are ready.
    pub fn push(&mut self, event: FimEvent, now_ms: i64) -> Vec<Emitted> {
        let mut out = self.flush(now_ms);
        let kind = event.kind;
        let window = i64::from(self.volume.coalesce_window_ms);
        let key = Self::key(&event);
        if let Some(p) = self.pending.get_mut(&key) {
            if window > 0 && p.event.kind == kind && kind.is_some_and(mergeable) {
                p.event.after = event.after;
                p.event.at_ms = event.at_ms;
                p.count = p.count.saturating_add(1);
                return out;
            }
            if let Some(p) = self.pending.remove(&key) {
                self.emit(p, now_ms, &mut out);
            }
        }
        let p = Pending {
            event,
            opened_ms: now_ms,
            count: 1,
        };
        if window == 0 || !kind.is_some_and(mergeable) {
            self.emit(p, now_ms, &mut out);
            return out;
        }
        if self.pending.len() >= self.volume.queue_capacity as usize {
            self.overflow = self.overflow.saturating_add(1);
            return out;
        }
        self.pending.insert(key, p);
        out
    }

    /// Emits the pending events whose window has passed at `now_ms`.
    pub fn flush(&mut self, now_ms: i64) -> Vec<Emitted> {
        let window = i64::from(self.volume.coalesce_window_ms);
        let due: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, p)| now_ms.saturating_sub(p.opened_ms) >= window)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::new();
        for k in due {
            if let Some(p) = self.pending.remove(&k) {
                self.emit(p, now_ms, &mut out);
            }
        }
        self.roll_bucket(now_ms);
        out
    }

    /// Emits every pending event now (at shutdown).
    pub fn drain(&mut self, now_ms: i64) -> Vec<Emitted> {
        let mut out = Vec::new();
        for (_, p) in std::mem::take(&mut self.pending) {
            self.emit(p, now_ms, &mut out);
        }
        out
    }

    fn roll_bucket(&mut self, now_ms: i64) {
        let start = now_ms - now_ms.rem_euclid(BUCKET_MS);
        if start != self.bucket_start_ms {
            self.close_bucket();
            self.bucket_start_ms = start;
            self.emitted_in_bucket = 0;
        }
    }

    fn close_bucket(&mut self) {
        if self.dropped > 0 || self.overflow > 0 {
            self.summaries.push(Throttled {
                bucket_start_ms: self.bucket_start_ms,
                dropped: self.dropped,
                overflow: self.overflow,
            });
        }
        self.dropped = 0;
        self.overflow = 0;
    }

    fn emit(&mut self, p: Pending, now_ms: i64, out: &mut Vec<Emitted>) {
        self.roll_bucket(now_ms);
        let budget = self.volume.max_events_per_minute;
        if budget > 0 && self.emitted_in_bucket >= budget {
            self.dropped = self.dropped.saturating_add(u64::from(p.count));
            return;
        }
        self.emitted_in_bucket = self.emitted_in_bucket.saturating_add(1);
        out.push(Emitted {
            event: p.event,
            coalesced: p.count,
        });
    }

    /// Takes the `fim.throttled` summaries of closed buckets, and of the
    /// current one when `include_current` is set.
    pub fn take_throttled(&mut self, include_current: bool) -> Vec<Throttled> {
        if include_current {
            self.close_bucket();
        }
        std::mem::take(&mut self.summaries)
    }
}
