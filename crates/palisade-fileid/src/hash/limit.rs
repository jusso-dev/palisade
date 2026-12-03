//! Concurrency bound for parallel hashing (`max_parallel_hashes`, #46).

#![forbid(unsafe_code)]

use std::sync::{Condvar, Mutex, PoisonError};

/// Default maximum parallel hashes: half the available CPUs, at least 1.
#[must_use]
pub fn default_max_parallel_hashes() -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    (cpus / 2).max(1)
}

/// Counting semaphore limiting concurrent file hashing.
#[derive(Debug)]
pub struct HashLimiter {
    max: usize,
    running: Mutex<usize>,
    freed: Condvar,
}

impl HashLimiter {
    /// Creates a limiter allowing at most `max` concurrent hashes (minimum 1).
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            running: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    /// Configured concurrency limit.
    #[must_use]
    pub const fn max(&self) -> usize {
        self.max
    }

    /// Number of currently active hashes.
    #[must_use]
    pub fn running(&self) -> usize {
        *self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Blocks until a slot is free and returns its permit.
    pub fn acquire(&self) -> HashPermit<'_> {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        while *running >= self.max {
            running = self
                .freed
                .wait(running)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *running += 1;
        HashPermit { limiter: self }
    }

    /// Acquires a free slot without blocking, if available.
    pub fn try_acquire(&self) -> Option<HashPermit<'_>> {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if *running >= self.max {
            return None;
        }
        *running += 1;
        Some(HashPermit { limiter: self })
    }
}

impl Default for HashLimiter {
    fn default() -> Self {
        Self::new(default_max_parallel_hashes())
    }
}

/// Guard representing one acquired slot from a [`HashLimiter`].
#[must_use = "the slot is given back as soon as the permit is dropped"]
#[derive(Debug)]
pub struct HashPermit<'a> {
    limiter: &'a HashLimiter,
}

impl Drop for HashPermit<'_> {
    fn drop(&mut self) {
        let mut running = self
            .limiter
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *running = running.saturating_sub(1);
        drop(running);
        self.limiter.freed.notify_one();
    }
}
