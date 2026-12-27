//! The asynchronous, lossy-on-overflow event ring (#111).
//!
//! Callbacks that cannot block (image load, thread creation, handle
//! stripping, registry, process exit) push records here; the agent drains
//! them over the filter port. When the ring is full the **new** record is
//! dropped and counted, so a flood never blocks a callback and never
//! overwrites records the agent has not read. Every attempted push takes a
//! sequence number, so the agent sees each drop as a sequence gap as well as
//! in [`EventRing::dropped`].

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{
    ABI_VERSION, HandleAccessMsg, ImageLoadMsg, ProcessExitMsg, RegistryAccessMsg, RingStatusMsg,
    ThreadCreateMsg,
};

/// One queued record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum AsyncRecord {
    /// `ImageLoad` attribution.
    ImageLoad(ImageLoadMsg),
    /// Process exit.
    ProcessExit(ProcessExitMsg),
    /// Remote thread creation.
    ThreadCreate(ThreadCreateMsg),
    /// Rate-limited `handle_access_stripped`.
    HandleAccess(HandleAccessMsg),
    /// Protected registry operation.
    RegistryAccess(RegistryAccessMsg),
}

impl AsyncRecord {
    /// The sequence number the ring assigned.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        match self {
            Self::ImageLoad(m) => m.sequence,
            Self::ProcessExit(m) => m.sequence,
            Self::ThreadCreate(m) => m.sequence,
            Self::HandleAccess(m) => m.sequence,
            Self::RegistryAccess(m) => m.sequence,
        }
    }

    fn set_sequence(&mut self, sequence: u64) {
        match self {
            Self::ImageLoad(m) => m.sequence = sequence,
            Self::ProcessExit(m) => m.sequence = sequence,
            Self::ThreadCreate(m) => m.sequence = sequence,
            Self::HandleAccess(m) => m.sequence = sequence,
            Self::RegistryAccess(m) => m.sequence = sequence,
        }
    }
}

/// Fixed-capacity single-consumer ring of [`AsyncRecord`]s.
#[derive(Debug)]
pub struct EventRing<const N: usize> {
    slots: [Option<AsyncRecord>; N],
    head: usize,
    len: usize,
    next_sequence: u64,
    dropped: u64,
}

impl<const N: usize> Default for EventRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> EventRing<N> {
    /// An empty ring. Sequence numbers start at 1.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            head: 0,
            len: 0,
            next_sequence: 1,
            dropped: 0,
        }
    }

    /// Queues `record`, stamping its sequence number.
    ///
    /// Returns the sequence number, or `None` when the ring was full and the
    /// record was dropped (and counted).
    pub fn push(&mut self, mut record: AsyncRecord) -> Option<u64> {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        if self.len >= N || N == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        }
        record.set_sequence(sequence);
        let tail = if self.head < N - self.len {
            self.head + self.len
        } else {
            self.len - (N - self.head)
        };
        if let Some(slot) = self.slots.get_mut(tail) {
            *slot = Some(record);
            self.len += 1;
            Some(sequence)
        } else {
            self.dropped = self.dropped.saturating_add(1);
            None
        }
    }

    /// Removes the oldest record.
    pub fn pop(&mut self) -> Option<AsyncRecord> {
        if self.len == 0 {
            return None;
        }
        let record = self.slots.get_mut(self.head).and_then(Option::take);
        self.head = if self.head < N - 1 { self.head + 1 } else { 0 };
        self.len -= 1;
        record
    }

    /// Records queued.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing is queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Records dropped because the ring was full.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The status record sent with each drain.
    #[must_use]
    pub fn status(&self) -> RingStatusMsg {
        RingStatusMsg {
            abi_version: ABI_VERSION,
            queued: u32::try_from(self.len).unwrap_or(u32::MAX),
            capacity: u32::try_from(N).unwrap_or(u32::MAX),
            reserved: 0,
            dropped_total: self.dropped,
            next_sequence: self.next_sequence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit(pid: u32) -> AsyncRecord {
        AsyncRecord::ProcessExit(ProcessExitMsg::new(0, pid, u64::from(pid)))
    }

    #[test]
    fn fifo_order_and_sequences() {
        let mut ring: EventRing<4> = EventRing::new();
        assert_eq!(ring.push(exit(1)), Some(1));
        assert_eq!(ring.push(exit(2)), Some(2));
        assert_eq!(ring.pop().map(|r| r.sequence()), Some(1));
        assert_eq!(ring.push(exit(3)), Some(3));
        assert_eq!(ring.pop().map(|r| r.sequence()), Some(2));
        assert_eq!(ring.pop().map(|r| r.sequence()), Some(3));
        assert!(ring.pop().is_none());
    }

    #[test]
    fn overflow_drops_newest_and_counts_exactly() {
        let mut ring: EventRing<8> = EventRing::new();
        let mut accepted = 0;
        for pid in 0..100 {
            if ring.push(exit(pid)).is_some() {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 8);
        assert_eq!(ring.dropped(), 92);
        let status = ring.status();
        assert_eq!(status.dropped_total, 92);
        assert_eq!(status.queued, 8);
        assert_eq!(status.capacity, 8);
        assert_eq!(status.next_sequence, 101);
        // The oldest records survive, so nothing the agent has not read is lost silently.
        let seqs: [u64; 8] = core::array::from_fn(|_| ring.pop().unwrap().sequence());
        assert_eq!(seqs, [1, 2, 3, 4, 5, 6, 7, 8]);
        // After draining, the next record shows the gap the drops left.
        assert_eq!(ring.push(exit(1)), Some(101));
        assert_eq!(ring.dropped(), 92);
    }

    #[test]
    fn zero_capacity_ring_counts_every_push() {
        let mut ring: EventRing<0> = EventRing::new();
        assert!(ring.push(exit(1)).is_none());
        assert_eq!(ring.dropped(), 1);
        assert!(ring.pop().is_none());
    }

    #[test]
    fn sequence_wrap_skips_zero_sentinel() {
        let mut ring: EventRing<2> = EventRing::new();
        ring.next_sequence = u64::MAX;
        assert_eq!(ring.push(exit(1)), Some(u64::MAX));
        assert_eq!(ring.push(exit(2)), Some(1));
        assert_eq!(ring.pop().map(|r| r.sequence()), Some(u64::MAX));
        assert_eq!(ring.pop().map(|r| r.sequence()), Some(1));
    }
}
