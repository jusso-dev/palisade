//! Containment on a detection (#180).
//!
//! [`Containment::respond`] runs a detection's actions through a
//! [`Responder`], once per process tree: a tree that is already contained
//! is not contained again, however many more of its operations are
//! detected. It records how long the kill decision took, measured on the
//! monotonic clock from the triggering event (the design target is under
//! 200 ms), and builds the [`EvidenceBundle`] for upload.
//!
//! The OS responder (terminating and suspending trees, isolation (#177),
//! log-off, shutdown, and the server's tenant-scoped deny rule) is later
//! work; [`super::memory::RecordingResponder`] stands in for it in tests.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use palisade_core::platform::{MonotonicTime, ProcessKey, Result};
use serde::{Deserialize, Serialize};

use super::{Detection, Mode};

/// What to do on a detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    /// Raise the detection and nothing else.
    AlertOnly,
    /// Terminate the triggering process.
    KillProcess,
    /// Terminate the triggering process's tree (the default in `restrict`).
    KillTree,
    /// Suspend the tree, for investigation.
    SuspendTree,
    /// Isolate the host from the network (#177).
    IsolateHost,
    /// Log the user off.
    LogOffUser,
    /// Shut the machine down.
    Shutdown,
    /// Ask the server to add a tenant-scoped deny rule for the image hash,
    /// pending an administrator's confirmation unless `auto_block` is on.
    BlockHash,
}

impl ResponseAction {
    /// Whether the action changes anything in `detect` mode. Only
    /// `alert_only` and `block_hash` (which waits for confirmation unless
    /// configured otherwise) are allowed there; the rest are kept for
    /// `restrict`, so reporting mode never kills anything.
    #[must_use]
    pub const fn allowed_in(self, mode: Mode) -> bool {
        match mode {
            Mode::Off => false,
            Mode::Detect => matches!(self, Self::AlertOnly | Self::BlockHash),
            Mode::Restrict => true,
        }
    }
}

/// A process in the evidence bundle's tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvidence {
    /// Its ID.
    pub pid: u32,
    /// Its parent's ID.
    pub parent_pid: Option<u32>,
    /// Its image path.
    pub image_path: String,
    /// Its command line.
    pub command_line: Option<String>,
    /// Its image SHA-256.
    pub sha256: Option<String>,
}

/// A network connection open at the time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    /// The owning process.
    pub pid: u32,
    /// The remote address.
    pub remote_ip: String,
    /// The remote port.
    pub remote_port: u16,
}

/// The result of one action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    /// The action.
    pub action: ResponseAction,
    /// Whether it succeeded.
    pub ok: bool,
    /// Why it did not, or what it did.
    pub detail: Option<String>,
}

/// Everything about a detection, for upload. Kept on the server for at
/// least 90 days (retention: #202).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// The detection, with its top files, counts and canary hits.
    pub detection: Detection,
    /// The process tree, root first.
    pub process_tree: Vec<ProcessEvidence>,
    /// Network connections of the tree at the time.
    pub connections: Vec<Connection>,
    /// What each action did.
    pub actions: Vec<ActionResult>,
    /// Microseconds from the triggering event to the end of containment.
    pub containment_us: u64,
    /// Originals kept by the first-offence buffer.
    pub backed_up: Vec<String>,
}

/// Runs containment actions and reads the evidence the OS holds.
pub trait Responder {
    /// The tree under `root`, root first.
    fn process_tree(&self, root: ProcessKey) -> Vec<ProcessEvidence>;
    /// The network connections of `pids`.
    fn connections(&self, pids: &[u32]) -> Vec<Connection>;
    /// Runs `action` against the detection.
    ///
    /// # Errors
    ///
    /// When the action failed.
    fn run(
        &mut self,
        action: ResponseAction,
        detection: &Detection,
        auto_block: bool,
    ) -> Result<String>;
}

/// Runs each tree's containment once.
#[derive(Debug, Default)]
pub struct Containment {
    contained: BTreeSet<ProcessKey>,
}

impl Containment {
    /// No tree contained yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `tree` has been contained.
    #[must_use]
    pub fn is_contained(&self, tree: ProcessKey) -> bool {
        self.contained.contains(&tree)
    }

    /// Runs `detection`'s actions, unless its tree was already contained.
    /// `started` is when the triggering event was seen, `now` reads the
    /// monotonic clock after the actions.
    pub fn respond<R: Responder + ?Sized>(
        &mut self,
        responder: &mut R,
        detection: &Detection,
        auto_block: bool,
        started: MonotonicTime,
        now: impl Fn() -> MonotonicTime,
        backed_up: Vec<String>,
    ) -> Option<EvidenceBundle> {
        let tree = detection.tree_root();
        if !self.contained.insert(tree) {
            return None;
        }
        // Capture the tree and its connections before anything is killed.
        let process_tree = responder.process_tree(tree);
        let pids: Vec<u32> = process_tree.iter().map(|p| p.pid).collect();
        let connections = responder.connections(&pids);
        let mut actions = Vec::new();
        for &action in &detection.actions {
            if !action.allowed_in(detection.mode) {
                continue;
            }
            let result = match action {
                ResponseAction::AlertOnly => Ok("alert raised".to_owned()),
                other => responder.run(other, detection, auto_block),
            };
            actions.push(match result {
                Ok(detail) => ActionResult {
                    action,
                    ok: true,
                    detail: Some(detail),
                },
                Err(e) => ActionResult {
                    action,
                    ok: false,
                    detail: Some(e.to_string()),
                },
            });
        }
        let containment_us = now().0.saturating_sub(started.0);
        Some(EvidenceBundle {
            detection: detection.clone(),
            process_tree,
            connections,
            actions,
            containment_us,
            backed_up,
        })
    }

    /// Forgets `tree` (it exited), so a new tree with a reused key is
    /// contained again.
    pub fn forget(&mut self, tree: ProcessKey) {
        self.contained.remove(&tree);
    }
}
