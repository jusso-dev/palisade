//! In-memory implementations of the engine's traits: the 2-minute engine
//! self-test runs on them ([`super::engine::self_test`]), and so do the
//! tests on every OS.

#![forbid(unsafe_code)]

use std::{cell::Cell, collections::BTreeMap};

use palisade_core::platform::{
    Clock, ErrorKind, MonotonicTime, PlatformError, ProcessKey, Result, UtcTime,
};

use super::{
    Detection,
    buffer::BackupStore,
    canary::{Attributes, Plan, Planter},
    fold_path,
    response::{Connection, ProcessEvidence, Responder, ResponseAction},
};

/// A clock that moves only when told to.
#[derive(Debug, Default)]
pub struct StepClock {
    utc: Cell<i64>,
    mono: Cell<u64>,
}

impl StepClock {
    /// A clock at `utc` (microseconds since the epoch) and `mono`.
    #[must_use]
    pub const fn new(utc: i64, mono: u64) -> Self {
        Self {
            utc: Cell::new(utc),
            mono: Cell::new(mono),
        }
    }

    /// Lets `micros` pass.
    pub fn advance(&self, micros: u64) {
        self.mono.set(self.mono.get().saturating_add(micros));
        self.utc.set(
            self.utc
                .get()
                .saturating_add(i64::try_from(micros).unwrap_or(i64::MAX)),
        );
    }
}

impl Clock for StepClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.utc.get())
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.mono.get())
    }
}

/// Files in memory, for the backup store and the canary planter.
#[derive(Debug, Default)]
pub struct MemoryFiles {
    files: BTreeMap<String, (String, Vec<u8>, Attributes)>,
    /// Paths whose reads fail.
    pub unreadable: Vec<String>,
    /// Whether writes fail.
    pub read_only: bool,
}

impl MemoryFiles {
    /// No files.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes `data` to `path`.
    pub fn put(&mut self, path: &str, data: impl Into<Vec<u8>>) {
        self.files.insert(
            fold_path(path),
            (path.to_owned(), data.into(), Attributes::default()),
        );
    }

    /// The content of `path`.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files
            .get(&fold_path(path))
            .map(|(_, d, _)| d.as_slice())
    }

    /// The attributes of `path`.
    #[must_use]
    pub fn attributes(&self, path: &str) -> Option<Attributes> {
        self.files.get(&fold_path(path)).map(|(_, _, a)| *a)
    }

    /// Removes `path`.
    pub fn remove(&mut self, path: &str) -> Option<Vec<u8>> {
        self.files.remove(&fold_path(path)).map(|(_, d, _)| d)
    }

    /// How many files there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    fn read(&self, path: &str) -> Result<&[u8]> {
        if self.unreadable.iter().any(|u| u.eq_ignore_ascii_case(path)) {
            return Err(PlatformError::new(ErrorKind::AccessDenied, path));
        }
        self.get(path).ok_or_else(|| PlatformError::not_found(path))
    }
}

/// A backup store that copies [`MemoryFiles`] into memory.
#[derive(Debug, Default)]
pub struct MemoryStore {
    /// The source files.
    pub files: MemoryFiles,
    /// The kept copies, by ID.
    pub copies: BTreeMap<u64, (String, Vec<u8>)>,
}

impl BackupStore for MemoryStore {
    fn copy_in(&mut self, id: u64, path: &str) -> Result<u64> {
        let data = self.files.read(path)?.to_vec();
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.copies.insert(id, (path.to_owned(), data));
        Ok(len)
    }

    fn size_of(&self, path: &str) -> Result<u64> {
        Ok(u64::try_from(self.files.read(path)?.len()).unwrap_or(u64::MAX))
    }

    fn discard(&mut self, id: u64) -> Result<()> {
        self.copies.remove(&id);
        Ok(())
    }
}

impl Planter for MemoryFiles {
    fn intact(&self, path: &str, content: &[u8]) -> Result<bool> {
        Ok(self.get(path) == Some(content))
    }

    fn plant(&mut self, plan: &Plan) -> Result<()> {
        if self.read_only {
            return Err(PlatformError::new(ErrorKind::AccessDenied, &plan.path));
        }
        self.files.insert(
            fold_path(&plan.path),
            (plan.path.clone(), plan.content.clone(), plan.attributes),
        );
        Ok(())
    }
}

/// A responder that records the actions it is asked to run, and kills
/// processes in its own process table.
#[derive(Debug, Default)]
pub struct RecordingResponder {
    /// The processes, by ID.
    pub processes: BTreeMap<u32, ProcessEvidence>,
    /// Their connections.
    pub connections: Vec<Connection>,
    /// The actions run, in order, with the triggering process.
    pub ran: Vec<(ResponseAction, u32)>,
    /// Hashes blocked, and whether automatically.
    pub blocked_hashes: Vec<(String, bool)>,
    /// Actions that fail.
    pub failing: Vec<ResponseAction>,
}

impl RecordingResponder {
    /// No processes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a process.
    pub fn spawn(&mut self, pid: u32, parent_pid: Option<u32>, image_path: &str) {
        self.processes.insert(
            pid,
            ProcessEvidence {
                pid,
                parent_pid,
                image_path: image_path.to_owned(),
                command_line: None,
                sha256: None,
            },
        );
    }

    /// Whether `pid` is still running.
    #[must_use]
    pub fn alive(&self, pid: u32) -> bool {
        self.processes.contains_key(&pid)
    }

    fn descendants(&self, root: u32) -> Vec<u32> {
        let mut out = vec![root];
        let mut i = 0;
        while let Some(&p) = out.get(i) {
            for (pid, proc_) in &self.processes {
                if proc_.parent_pid == Some(p) && !out.contains(pid) {
                    out.push(*pid);
                }
            }
            i += 1;
        }
        out.retain(|p| self.processes.contains_key(p));
        out
    }
}

impl Responder for RecordingResponder {
    fn process_tree(&self, root: ProcessKey) -> Vec<ProcessEvidence> {
        self.descendants(root.pid)
            .iter()
            .filter_map(|p| self.processes.get(p).cloned())
            .collect()
    }

    fn connections(&self, pids: &[u32]) -> Vec<Connection> {
        self.connections
            .iter()
            .filter(|c| pids.contains(&c.pid))
            .cloned()
            .collect()
    }

    fn run(
        &mut self,
        action: ResponseAction,
        detection: &Detection,
        auto_block: bool,
    ) -> Result<String> {
        self.ran.push((action, detection.pid));
        if self.failing.contains(&action) {
            return Err(PlatformError::new(ErrorKind::AccessDenied, "refused"));
        }
        match action {
            ResponseAction::KillProcess => {
                self.processes.remove(&detection.pid);
                Ok(format!("terminated {}", detection.pid))
            }
            ResponseAction::KillTree => {
                let tree = self.descendants(detection.tree_root_pid);
                for p in &tree {
                    self.processes.remove(p);
                }
                Ok(format!("terminated {} processes", tree.len()))
            }
            ResponseAction::BlockHash => {
                let hash = detection.sha256.clone().unwrap_or_default();
                self.blocked_hashes.push((hash, auto_block));
                Ok(if auto_block {
                    "deny rule added".to_owned()
                } else {
                    "deny rule pending confirmation".to_owned()
                })
            }
            other => Ok(format!("{other:?}")),
        }
    }
}

/// `len` bytes that look random (xorshift from `seed`), standing in for
/// encrypted data in the self-test and the tests. Not for cryptography.
#[must_use]
pub fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect()
}
