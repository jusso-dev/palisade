//! Indirect-launch correlation (#154).
//!
//! An elevated process can start a program without being its parent, by
//! asking a broker to start it. Where the OS reports who asked, the
//! [`IndirectCorrelator`] matches the broker's process start to the request:
//!
//! - **Scheduled tasks.** The task scheduler's operational trace reports
//!   the process that registered a task. When the scheduler's `svchost`
//!   later starts that task's action, the task name matches the
//!   registration.
//! - **WMI `Win32_Process.Create`.** The WMI activity trace reports the
//!   client process of the call and, on completion, the ID of the process
//!   it created under the WMI provider host.
//! - **Out-of-process COM.** The COM runtime trace reports the client of an
//!   activation and the class ID. When the `DcomLaunch` service starts the
//!   server for that class within [`DEFAULT_CORRELATION_WINDOW_MICROS`],
//!   the server is attributed to the client.
//!
//! # Vectors that are not attributable
//!
//! These start processes on another process's behalf with no OS record that
//! ties the start to the requester ([`NON_ATTRIBUTABLE_VECTORS`]). They are
//! handled by blocking the request itself (`block_persistence_creation`,
//! the shell and LOLBin guard, containment), not by lineage.
//!
//! - Starting an **existing service** through the service control manager:
//!   the RPC caller is not in the service's start record.
//! - **Running objects and already-running COM servers**: a call into a
//!   server that is already running starts nothing new to attribute.
//! - **Shell execution brokered by the desktop shell** (`explorer.exe`
//!   through DDE or the shell automation interfaces): the child's parent is
//!   the shell.
//! - **Autostart locations** (Run keys, startup folders, logon scripts):
//!   the start happens at a later logon.
//! - **Background transfer job notification commands** and **print
//!   spooler** helper processes.
//! - **Named-pipe, ALPC or RPC requests to third-party services** that start
//!   processes for their callers.
//! - **Windows Error Reporting** and other OS-initiated helpers.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use palisade_core::platform::{ProcessKey, UtcTime};

use super::tree::ProcessTree;

/// How long a COM activation waits for its server to start: 30 seconds.
pub const DEFAULT_CORRELATION_WINDOW_MICROS: i64 = 30 * 1_000_000;
/// The most pending hints kept; the oldest go first.
pub const DEFAULT_MAX_PENDING: usize = 4_096;

/// Vectors with no OS record of the requester, and why.
pub const NON_ATTRIBUTABLE_VECTORS: &[(&str, &str)] = &[
    (
        "service_start",
        "starting an existing service: the caller is not in the start record",
    ),
    (
        "running_com_server",
        "a call into an already-running COM server starts no process",
    ),
    (
        "shell_brokered",
        "shell execution through the desktop shell: the parent is the shell",
    ),
    (
        "autostart",
        "Run keys, startup folders and logon scripts start at a later logon",
    ),
    (
        "transfer_notify",
        "background transfer notification commands run under the transfer service",
    ),
    (
        "print_spooler",
        "print spooler helper processes run under the spooler",
    ),
    (
        "third_party_rpc",
        "pipe, ALPC or RPC requests to services that start processes",
    ),
    (
        "error_reporting",
        "OS-initiated helpers such as Windows Error Reporting",
    ),
];

/// A broker an indirect launch goes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IndirectVector {
    /// The task scheduler's `svchost`.
    ScheduledTask,
    /// WMI `Win32_Process.Create`, under the WMI provider host.
    WmiProcessCreate,
    /// An out-of-process COM server started by `DcomLaunch`.
    ComOutOfProc,
}

/// The process that asked a broker for a launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribution {
    /// The requester.
    pub requester: ProcessKey,
    /// The broker.
    pub vector: IndirectVector,
}

/// What the OS reported about a request to a broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndirectHint {
    /// A process registered a scheduled task.
    TaskRegistered {
        /// The registering process's ID.
        requester_pid: u32,
        /// The task's path, such as `\Updater`.
        task_name: String,
        /// When.
        at: UtcTime,
    },
    /// A WMI `Win32_Process.Create` call completed.
    WmiProcessCreate {
        /// The client process's ID.
        requester_pid: u32,
        /// The created process's ID.
        created_pid: u32,
        /// When.
        at: UtcTime,
    },
    /// An out-of-process COM activation.
    ComActivation {
        /// The client process's ID.
        requester_pid: u32,
        /// The class ID, any case.
        clsid: String,
        /// When.
        at: UtcTime,
    },
}

/// A process a broker started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokeredStart {
    /// The new process.
    pub child: ProcessKey,
    /// The broker that started it.
    pub vector: IndirectVector,
    /// The task name, for a scheduled task.
    pub task_name: Option<String>,
    /// The class ID, for a COM server.
    pub clsid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    requester: ProcessKey,
    vector: IndirectVector,
    /// The task name, the class ID (lower case), or the created ID.
    token: String,
    at: UtcTime,
}

/// Matches broker starts to the requests that caused them.
#[derive(Clone, Debug)]
pub struct IndirectCorrelator {
    window: i64,
    max_pending: usize,
    pending: VecDeque<Pending>,
    unresolved: u64,
}

impl Default for IndirectCorrelator {
    fn default() -> Self {
        Self::new(DEFAULT_CORRELATION_WINDOW_MICROS, DEFAULT_MAX_PENDING)
    }
}

impl IndirectCorrelator {
    /// A correlator with a COM window of `window` microseconds and at most
    /// `max_pending` hints (at least one).
    #[must_use]
    pub fn new(window: i64, max_pending: usize) -> Self {
        Self {
            window,
            max_pending: max_pending.max(1),
            pending: VecDeque::new(),
            unresolved: 0,
        }
    }

    /// Hints held.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Hints whose requester did not resolve.
    #[must_use]
    pub const fn unresolved(&self) -> u64 {
        self.unresolved
    }

    /// Records `hint`, resolving its requester in `tree` at the hint's
    /// time. Returns whether it was kept.
    pub fn observe(&mut self, tree: &mut ProcessTree, hint: IndirectHint) -> bool {
        let (pid, vector, token, at) = match hint {
            IndirectHint::TaskRegistered {
                requester_pid,
                task_name,
                at,
            } => (
                requester_pid,
                IndirectVector::ScheduledTask,
                task_name.to_lowercase(),
                at,
            ),
            IndirectHint::WmiProcessCreate {
                requester_pid,
                created_pid,
                at,
            } => (
                requester_pid,
                IndirectVector::WmiProcessCreate,
                created_pid.to_string(),
                at,
            ),
            IndirectHint::ComActivation {
                requester_pid,
                clsid,
                at,
            } => (
                requester_pid,
                IndirectVector::ComOutOfProc,
                clsid.to_lowercase(),
                at,
            ),
        };
        let Some(requester) = tree.resolve_and_touch(pid, at) else {
            self.unresolved += 1;
            return false;
        };
        if self.pending.len() >= self.max_pending {
            self.pending.pop_front();
        }
        self.pending.push_back(Pending {
            requester,
            vector,
            token,
            at,
        });
        true
    }

    /// The requester of `start`, if a hint matches. A matched WMI or COM
    /// hint is used up; a task registration stays, since a task can run
    /// many times.
    pub fn correlate(&mut self, start: &BrokeredStart) -> Option<Attribution> {
        let created = start.child.created;
        let token = match start.vector {
            IndirectVector::ScheduledTask => start.task_name.as_deref()?.to_lowercase(),
            IndirectVector::WmiProcessCreate => start.child.pid.to_string(),
            IndirectVector::ComOutOfProc => start.clsid.as_deref()?.to_lowercase(),
        };
        let window = self.window;
        let index = self.pending.iter().rposition(|p| {
            p.vector == start.vector
                && p.token == token
                && match p.vector {
                    IndirectVector::ScheduledTask => p.at <= created,
                    IndirectVector::WmiProcessCreate => {
                        p.at.0.abs_diff(created.0) <= window.unsigned_abs()
                    }
                    IndirectVector::ComOutOfProc => {
                        p.at <= created && created.0.saturating_sub(p.at.0) <= window
                    }
                }
        })?;
        let hint = if start.vector == IndirectVector::ScheduledTask {
            self.pending[index].clone()
        } else {
            self.pending.remove(index)?
        };
        Some(Attribution {
            requester: hint.requester,
            vector: hint.vector,
        })
    }

    /// Drops WMI and COM hints older than the window at `now`.
    pub fn sweep(&mut self, now: UtcTime) -> usize {
        let before = self.pending.len();
        let window = self.window;
        self.pending.retain(|p| {
            p.vector == IndirectVector::ScheduledTask || now.0.saturating_sub(p.at.0) <= window
        });
        before - self.pending.len()
    }
}
