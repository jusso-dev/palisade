//! Content change tracking on the endpoint (#183).
//!
//! On a change to a file the policy tracks, [`ContentTracker::on_change`]
//! reads it through a [`FileSource`], detects its encoding, hashes it and
//! returns a [`VersionUpload`] for the server:
//!
//! - a text file up to the size limit carries its content, which the
//!   server compresses and deduplicates by hash;
//! - a binary file, or one over the limit, carries only its hash and size.
//!
//! The tracker remembers the last hash it uploaded per path, so a change
//! that leaves the content as it was (a touch, an attribute change, a
//! coalesced write that was undone) uploads nothing. A deleted file
//! forgets its hash, so recreating it with the old content is a new
//! version.

use std::collections::BTreeMap;

use palisade_policy::change_control::content_tracking::{
    CompiledTracking, DetectedEncoding, decode,
};
use palisade_policy::change_control::normalise_path;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use super::hex;

/// Reads tracked files. The service implementation opens the file with
/// backup semantics and shared access; tests use a table.
pub trait FileSource {
    /// The file's size in bytes, or `None` if it no longer exists.
    fn size(&self, path: &str) -> Option<u64>;

    /// The file's content, read only when it is at most `max_bytes` long.
    fn read(&self, path: &str, max_bytes: u64) -> Option<Vec<u8>>;

    /// The SHA-256 of the whole file, streamed (for files over the limit).
    fn sha256(&self, path: &str) -> Option<[u8; 32]>;
}

/// A version for the server's `content_versions` table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VersionUpload {
    /// The path, normalised.
    pub path: String,
    /// The SHA-256 of the content, lowercase hex.
    pub sha256: String,
    /// The size in bytes.
    pub size: u64,
    /// The detected encoding (`binary` for hash-only).
    pub encoding: DetectedEncoding,
    /// The decoded text, for text files within the limit.
    pub content: Option<String>,
    /// When the change was observed, in milliseconds.
    pub at_ms: i64,
}

/// The content tracker.
#[derive(Clone, Debug)]
pub struct ContentTracker {
    policy: CompiledTracking,
    last: BTreeMap<String, String>,
}

impl ContentTracker {
    /// A tracker for `policy`.
    #[must_use]
    pub fn new(policy: CompiledTracking) -> Self {
        Self {
            policy,
            last: BTreeMap::new(),
        }
    }

    /// Replaces the policy (on a policy update), keeping the known hashes
    /// of paths that are still tracked.
    pub fn set_policy(&mut self, policy: CompiledTracking) {
        self.last.retain(|p, _| policy.tracks(p));
        self.policy = policy;
    }

    /// Handles a change to `path` at `at_ms`. Returns the version to upload,
    /// or `None` when the file is not tracked, is gone, or did not change.
    pub fn on_change(
        &mut self,
        source: &dyn FileSource,
        path: &str,
        at_ms: i64,
    ) -> Option<VersionUpload> {
        let key = normalise_path(path);
        if !self.policy.tracks(&key) {
            return None;
        }
        let Some(size) = source.size(path) else {
            self.last.remove(&key);
            return None;
        };
        let (sha, encoding, content) = match source.read(path, self.policy.max_bytes) {
            Some(bytes) if size <= self.policy.max_bytes => {
                let sha = hex(&Sha256::digest(&bytes));
                let (encoding, text) = decode(&bytes, self.policy.encoding);
                (sha, encoding, text)
            }
            _ => (hex(&source.sha256(path)?), DetectedEncoding::Binary, None),
        };
        if self.last.get(&key) == Some(&sha) {
            return None;
        }
        self.last.insert(key.clone(), sha.clone());
        Some(VersionUpload {
            path: key,
            sha256: sha,
            size,
            encoding,
            content,
            at_ms,
        })
    }

    /// Handles a delete: forgets the path's hash.
    pub fn on_delete(&mut self, path: &str) {
        self.last.remove(&normalise_path(path));
    }

    /// The number of paths with a known hash.
    #[must_use]
    pub fn known(&self) -> usize {
        self.last.len()
    }
}
