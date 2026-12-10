//! The bounded in-kernel process context table (#111).
//!
//! Maps a live PID to `{start_key, image_file_id, verdict_rule, tags}` so the
//! image-load, thread and handle callbacks can attribute an event without a
//! round trip to the agent. Every lookup that matters for a decision carries
//! the process start key (`PsGetProcessStartKey`): a PID reused by a new
//! process instance never inherits the old instance's tags or verdict.
//!
//! The table is a fixed-size open-addressing array (linear probing with
//! backward-shift deletion), so it never allocates and its worst case is
//! bounded by `N`.

#![forbid(unsafe_code)]

/// Context for one live process instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessContext {
    /// Process ID.
    pub pid: u32,
    /// Process start key; unique per instance for the boot session.
    pub start_key: u64,
    /// Reported parent process ID.
    pub parent_pid: u32,
    /// Parent start key at creation (`0` when the parent had no entry).
    pub parent_start_key: u64,
    /// Process that created this one (`CreatingThreadId.UniqueProcess`).
    pub creator_pid: u32,
    /// 128-bit file ID of the image the process was created from.
    pub image_file_id: [u8; 16],
    /// Rule that produced the process-create verdict (all zeroes when implicit).
    pub verdict_rule: [u8; 16],
    /// `PROCESS_TAG_*` bits.
    pub tags: u32,
    /// Whether the primary image's load notification has been seen.
    pub primary_image_seen: bool,
    /// Whether the process's initial thread has been seen. The initial
    /// thread is created by the creator process, so it is not a remote thread.
    pub initial_thread_seen: bool,
}

impl ProcessContext {
    /// A new entry with no tags, verdict or observations.
    #[must_use]
    pub const fn new(pid: u32, start_key: u64, image_file_id: [u8; 16]) -> Self {
        Self {
            pid,
            start_key,
            parent_pid: 0,
            parent_start_key: 0,
            creator_pid: 0,
            image_file_id,
            verdict_rule: [0; 16],
            tags: 0,
            primary_image_seen: false,
            initial_thread_seen: false,
        }
    }

    /// The image file ID, or `None` when it was not captured.
    #[must_use]
    pub fn known_image(&self) -> Option<&[u8; 16]> {
        (self.image_file_id != [0; 16]).then_some(&self.image_file_id)
    }
}

/// Why [`ContextTable::insert`] did not store an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertError {
    /// Every slot holds a live process.
    Full,
}

/// Fixed-capacity PID → [`ProcessContext`] map.
#[derive(Debug)]
pub struct ContextTable<const N: usize> {
    slots: [Option<ProcessContext>; N],
    len: usize,
    rejected: u64,
}

impl<const N: usize> Default for ContextTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ContextTable<N> {
    /// An empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
            rejected: 0,
        }
    }

    /// Number of live entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the table is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Inserts that failed because the table was full.
    #[must_use]
    pub const fn rejected(&self) -> u64 {
        self.rejected
    }

    fn home(pid: u32) -> usize {
        // Windows PIDs are multiples of 4; mix the bits so they spread.
        let mixed = pid.wrapping_mul(0x9E37_79B9) >> 7;
        usize::try_from(mixed).unwrap_or(0) % N.max(1)
    }

    fn find_slot(&self, pid: u32) -> Option<usize> {
        if N == 0 {
            return None;
        }
        let mut i = Self::home(pid);
        for _ in 0..N {
            match self.slots.get(i).copied().flatten() {
                Some(ctx) if ctx.pid == pid => return Some(i),
                Some(_) => i = (i + 1) % N,
                None => return None,
            }
        }
        None
    }

    /// Stores `ctx`. An entry for the same PID (a stale instance whose exit
    /// notification was missed) is replaced.
    ///
    /// # Errors
    ///
    /// [`InsertError::Full`] when every slot holds another live PID.
    pub fn insert(&mut self, ctx: ProcessContext) -> Result<(), InsertError> {
        if let Some(i) = self.find_slot(ctx.pid) {
            if let Some(slot) = self.slots.get_mut(i) {
                *slot = Some(ctx);
            }
            return Ok(());
        }
        if self.len >= N {
            self.rejected = self.rejected.saturating_add(1);
            return Err(InsertError::Full);
        }
        let mut i = Self::home(ctx.pid);
        for _ in 0..N {
            if let Some(slot) = self.slots.get_mut(i)
                && slot.is_none()
            {
                *slot = Some(ctx);
                self.len += 1;
                return Ok(());
            }
            i = (i + 1) % N;
        }
        self.rejected = self.rejected.saturating_add(1);
        Err(InsertError::Full)
    }

    /// The live entry for `pid`, whatever its instance.
    #[must_use]
    pub fn get(&self, pid: u32) -> Option<&ProcessContext> {
        let i = self.find_slot(pid)?;
        self.slots.get(i)?.as_ref()
    }

    /// The entry for exactly the instance `(pid, start_key)`.
    #[must_use]
    pub fn get_instance(&self, pid: u32, start_key: u64) -> Option<&ProcessContext> {
        self.get(pid).filter(|c| c.start_key == start_key)
    }

    /// Mutable access to exactly the instance `(pid, start_key)`.
    pub fn get_instance_mut(&mut self, pid: u32, start_key: u64) -> Option<&mut ProcessContext> {
        let i = self.find_slot(pid)?;
        self.slots
            .get_mut(i)?
            .as_mut()
            .filter(|c| c.start_key == start_key)
    }

    /// Mutable access to the live entry for `pid`.
    pub fn get_mut(&mut self, pid: u32) -> Option<&mut ProcessContext> {
        let i = self.find_slot(pid)?;
        self.slots.get_mut(i)?.as_mut()
    }

    /// Removes the instance `(pid, start_key)`. An entry for the same PID
    /// with another start key (a newer instance) is left alone.
    pub fn remove(&mut self, pid: u32, start_key: u64) -> Option<ProcessContext> {
        let i = self.find_slot(pid)?;
        let removed = self.slots.get(i).copied().flatten()?;
        if removed.start_key != start_key {
            return None;
        }
        if let Some(slot) = self.slots.get_mut(i) {
            *slot = None;
        }
        self.len -= 1;
        // Backward-shift: move later entries of the probe run into the hole
        // so lookups never stop early at it.
        let mut hole = i;
        let mut j = (i + 1) % N;
        for _ in 0..N {
            let Some(entry) = self.slots.get(j).copied().flatten() else {
                break;
            };
            let home = Self::home(entry.pid);
            // `entry` may move to `hole` when `home` is not cyclically within (hole, j].
            let dist_home = (j + N - home) % N;
            let dist_hole = (j + N - hole) % N;
            if dist_home >= dist_hole {
                if let Some(slot) = self.slots.get_mut(hole) {
                    *slot = Some(entry);
                }
                if let Some(slot) = self.slots.get_mut(j) {
                    *slot = None;
                }
                hole = j;
            }
            j = (j + 1) % N;
        }
        Some(removed)
    }

    /// Every live entry, in slot order.
    pub fn iter(&self) -> impl Iterator<Item = &ProcessContext> {
        self.slots.iter().filter_map(Option::as_ref)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_lookup_and_pid_reuse() {
        let mut t: ContextTable<8> = ContextTable::new();
        t.insert(ProcessContext::new(100, 1, [1; 16])).unwrap();
        assert_eq!(t.get(100).map(|c| c.start_key), Some(1));
        assert!(t.get_instance(100, 2).is_none());
        // A stale exit for an older instance does not remove the new one.
        t.insert(ProcessContext::new(100, 5, [5; 16])).unwrap();
        assert_eq!(t.len(), 1);
        assert!(t.remove(100, 1).is_none());
        assert_eq!(
            t.get_instance(100, 5).map(|c| c.image_file_id),
            Some([5; 16])
        );
        assert!(t.remove(100, 5).is_some());
        assert!(t.is_empty());
    }

    #[test]
    fn full_table_rejects_and_counts() {
        let mut t: ContextTable<4> = ContextTable::new();
        for pid in 1..=4 {
            t.insert(ProcessContext::new(pid * 4, u64::from(pid), [0; 16]))
                .unwrap();
        }
        assert_eq!(
            t.insert(ProcessContext::new(400, 9, [0; 16])),
            Err(InsertError::Full)
        );
        assert_eq!(t.rejected(), 1);
        // Replacing an existing PID still works when full.
        t.insert(ProcessContext::new(8, 99, [0; 16])).unwrap();
        assert_eq!(t.get(8).map(|c| c.start_key), Some(99));
    }

    #[test]
    fn removal_keeps_probe_chains_intact() {
        let mut t: ContextTable<16> = ContextTable::new();
        let pids: [u32; 12] = [4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48];
        for (n, pid) in pids.iter().enumerate() {
            t.insert(ProcessContext::new(*pid, n as u64, [0; 16]))
                .unwrap();
        }
        for (n, pid) in pids.iter().enumerate().step_by(2) {
            assert!(t.remove(*pid, n as u64).is_some());
        }
        for (n, pid) in pids.iter().enumerate() {
            let found = t.get_instance(*pid, n as u64).is_some();
            assert_eq!(found, n % 2 == 1, "pid {pid}");
        }
        assert_eq!(t.iter().count(), 6);
    }

    #[test]
    fn churn_matches_a_reference_model() {
        // Deterministic pseudo-random churn compared with a simple list.
        let mut t: ContextTable<32> = ContextTable::new();
        let mut model: [(u32, u64); 64] = [(0, 0); 64];
        let mut state: u32 = 0x1234_5678;
        for step in 0..5_000u64 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let pid = (state % 48 + 1) * 4;
            let idx = (pid / 4) as usize;
            if state & 1 == 0 {
                if t.insert(ProcessContext::new(pid, step, [0; 16])).is_ok() {
                    model[idx] = (pid, step);
                }
            } else if model[idx].0 == pid {
                assert!(t.remove(pid, model[idx].1).is_some());
                model[idx] = (0, 0);
            }
            for (i, (mpid, key)) in model.iter().enumerate() {
                let pid = u32::try_from(i).unwrap() * 4;
                if *mpid == 0 {
                    assert!(t.get(pid).is_none());
                } else {
                    assert_eq!(t.get(pid).map(|c| c.start_key), Some(*key));
                }
            }
        }
    }
}
