//! Change control on the endpoint (#183): the user-mode half of file
//! integrity monitoring and content change tracking.
//!
//! The minifilter (shared with #174) reports changes from post-operation
//! callbacks into a bounded queue. This module turns them into events:
//!
//! - [`coalesce`]: per-path coalescing within a 2-second window, so a burst
//!   of writes to one file becomes one `fim.change` event that keeps the
//!   first *before* state and the last *after* state, and flood throttling,
//!   which drops events above the per-minute budget and reports how many
//!   in `fim.throttled` events. The queue counts overflow drops the same
//!   way.
//! - [`tracker`]: content change tracking. On a change to a tracked file it
//!   reads the content (through [`tracker::FileSource`]), detects the
//!   encoding, hashes it, and produces a version upload: compressed text,
//!   or the hash alone for binary and oversized files. An unchanged hash
//!   produces nothing.
//!
//! Decisions (which events to report, which files to track) come from
//! [`palisade_policy::change_control`]; this module holds only state and
//! I/O seams, so every rule is tested on any OS.

#![forbid(unsafe_code)]

pub mod coalesce;
pub mod tracker;

#[cfg(test)]
mod tests;

pub use coalesce::{Coalescer, Emitted, Throttled};
pub use tracker::{ContentTracker, FileSource, VersionUpload};

/// Lowercase hex of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}
