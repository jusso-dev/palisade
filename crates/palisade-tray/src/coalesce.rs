//! Tray-side block-storm coalescing, global notification rate limiting, and
//! per-user "Don't show again" hash suppression (#146).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Coalescing window for identical `(file_sha256, rule_id)` blocks (30 seconds).
pub const COALESCE_WINDOW_SECS: i64 = 30;
/// Rolling global burst window (10 seconds).
pub const GLOBAL_BURST_WINDOW_SECS: i64 = 10;
/// Maximum toast/modal emissions per 10 seconds before summarising.
pub const GLOBAL_BURST_CAP: usize = 5;

/// Decision produced by [`TrayCoalescer::ingest_block`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayCoalesceDecision {
    /// Display a fresh notification to the user.
    ShowNow {
        /// Cumulative block count for this `(hash, rule)` window.
        count: u32,
    },
    /// Update the existing notification counter ("Blocked N times") without popping a new toast.
    UpdateExistingCounter {
        /// Updated count.
        count: u32,
    },
    /// Suppressed because the user selected "Don't show again" for this file hash.
    SuppressedByUserPreference,
    /// Deferred because the 5/10s global cap was exceeded; fold into a summary toast.
    RateLimited {
        /// Pending summarised notifications.
        pending_summary_count: u32,
    },
}

#[derive(Clone, Debug)]
struct WindowEntry {
    started_at_unix_secs: i64,
    count: u32,
}

/// Manages block-storm coalescing, 5/10s global throttling, and "Don't show
/// again" suppression for one user's tray session (#146).
#[derive(Clone, Debug, Default)]
pub struct TrayCoalescer {
    allow_dont_show_again: bool,
    suppressed_hashes: BTreeSet<String>,
    buckets: BTreeMap<(String, String), WindowEntry>,
    recent_shows: VecDeque<i64>,
    pending_summary_count: u32,
}

impl TrayCoalescer {
    /// Creates a coalescer with the given `allow_dont_show_again` policy flag.
    #[must_use]
    pub fn new(allow_dont_show_again: bool) -> Self {
        Self {
            allow_dont_show_again,
            suppressed_hashes: BTreeSet::new(),
            buckets: BTreeMap::new(),
            recent_shows: VecDeque::new(),
            pending_summary_count: 0,
        }
    }

    /// Updates whether policy permits "Don't show again" suppression.
    pub fn set_allow_dont_show_again(&mut self, allowed: bool) {
        self.allow_dont_show_again = allowed;
    }

    /// Marks or unmarks a file hash as "Don't show again".
    /// Returns `false` if policy disables suppression (`allow_dont_show_again == false`).
    pub fn set_dont_show_again(&mut self, file_sha256: &str, suppress: bool) -> bool {
        let hash = file_sha256.to_ascii_lowercase();
        if suppress {
            if !self.allow_dont_show_again {
                return false;
            }
            self.suppressed_hashes.insert(hash);
            true
        } else {
            self.suppressed_hashes.remove(&hash);
            true
        }
    }

    /// Resets all per-user "Don't show again" suppressions from tray settings (#146).
    pub fn reset_dont_show_again(&mut self) {
        self.suppressed_hashes.clear();
    }

    /// Returns whether `file_sha256` is currently suppressed for this user.
    #[must_use]
    pub fn is_suppressed(&self, file_sha256: &str) -> bool {
        self.allow_dont_show_again
            && self
                .suppressed_hashes
                .contains(&file_sha256.to_ascii_lowercase())
    }

    /// Processes a block event and decides whether to show, update count,
    /// suppress, or rate-limit into summary.
    pub fn ingest_block(
        &mut self,
        file_sha256: &str,
        rule_id: &str,
        now_unix_secs: i64,
    ) -> TrayCoalesceDecision {
        let hash = file_sha256.to_ascii_lowercase();
        if self.is_suppressed(&hash) {
            return TrayCoalesceDecision::SuppressedByUserPreference;
        }

        let key = (hash, rule_id.to_owned());
        if let Some(entry) = self.buckets.get_mut(&key)
            && now_unix_secs.saturating_sub(entry.started_at_unix_secs) < COALESCE_WINDOW_SECS
        {
            entry.count = entry.count.saturating_add(1);
            return TrayCoalesceDecision::UpdateExistingCounter { count: entry.count };
        }

        self.buckets.retain(|_, entry| {
            now_unix_secs.saturating_sub(entry.started_at_unix_secs) < COALESCE_WINDOW_SECS
        });
        self.buckets.insert(
            key,
            WindowEntry {
                started_at_unix_secs: now_unix_secs,
                count: 1,
            },
        );

        let cutoff = now_unix_secs.saturating_sub(GLOBAL_BURST_WINDOW_SECS);
        while self.recent_shows.front().is_some_and(|&ts| ts <= cutoff) {
            self.recent_shows.pop_front();
        }
        if self.recent_shows.len() >= GLOBAL_BURST_CAP {
            self.pending_summary_count = self.pending_summary_count.saturating_add(1);
            return TrayCoalesceDecision::RateLimited {
                pending_summary_count: self.pending_summary_count,
            };
        }

        self.recent_shows.push_back(now_unix_secs);
        TrayCoalesceDecision::ShowNow { count: 1 }
    }

    /// Drains the accumulated count of rate-limited notifications for a summary toast.
    pub fn drain_summary_count(&mut self) -> u32 {
        std::mem::take(&mut self.pending_summary_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_storm_and_honours_dont_show_again_policy() {
        let mut c = TrayCoalescer::new(true);
        assert_eq!(
            c.ingest_block("abcd", "r1", 100),
            TrayCoalesceDecision::ShowNow { count: 1 }
        );
        for i in 2..=15 {
            assert_eq!(
                c.ingest_block("abcd", "r1", 105),
                TrayCoalesceDecision::UpdateExistingCounter { count: i }
            );
        }

        assert!(c.set_dont_show_again("abcd", true));
        assert_eq!(
            c.ingest_block("abcd", "r1", 200),
            TrayCoalesceDecision::SuppressedByUserPreference
        );

        // Policy disabling dont_show_again re-enables notifications immediately.
        c.set_allow_dont_show_again(false);
        assert_eq!(
            c.ingest_block("abcd", "r1", 201),
            TrayCoalesceDecision::ShowNow { count: 1 }
        );
    }

    #[test]
    fn ended_windows_are_forgotten() {
        let mut coalescer = TrayCoalescer::new(false);
        for n in 0..1_000i64 {
            coalescer.ingest_block(&format!("{n:064x}"), "rule", n * COALESCE_WINDOW_SECS);
        }
        assert_eq!(coalescer.buckets.len(), 1);
    }
}
