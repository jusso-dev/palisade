//! Ransomware protection (#180): the user-mode scoring and decision engine.
//!
//! The protection is layered. Each layer is a module here, written against
//! plain values and small traits, so every rule is tested on any OS:
//!
//! - [`locations`]: **protected locations** (controlled folder access). In
//!   `restrict` mode, a process that is not an authorised app (matched by
//!   publisher and product, or by hash, never by path) and is not allowed by
//!   a rule with `trusted_writer = true` cannot create, write, rename or
//!   delete protected files. In `detect` mode the same operations are logged.
//! - [`behaviour`]: **behavioural encryption detection**. Per process tree,
//!   over a sliding window: high-entropy overwrites, mass renames to a new
//!   extension, read → write → delete-original, file-type magic mismatch,
//!   ransom notes and directory traversal breadth.
//! - [`canary`]: **decoy files**. Any modify, rename or delete of a canary by
//!   a process other than the agent is an immediate high-severity detection.
//! - [`recovery`]: **shadow copy and recovery tamper** rules: shadow-copy
//!   deletion and resizing, backup catalogue deletion, boot recovery
//!   changes, their PowerShell and WMI equivalents, direct shadow-copy API
//!   deletion and stopping the shadow-copy and backup services.
//! - [`response`]: **containment**: the configured actions per mode, run
//!   once per process tree, and the evidence bundle.
//! - [`buffer`]: the **first-offence buffer**, which keeps a copy of the
//!   originals of the first files a process modifies, so they can be
//!   recovered. It is **best-effort**: it is size-capped, it keeps only the
//!   first files of each process, and it cannot copy a file the OS will not
//!   let the agent read. It is not a backup.
//! - [`engine`]: [`RansomwareEngine`], which runs every layer for one
//!   activity and returns the verdict, any detection and any backup to take
//!   first.
//!
//! # What is not here
//!
//! The kernel minifilter that feeds the engine (post-write entropy samples,
//! rename tracking and per-stream context) is #8. The OS backends of
//! [`response::Responder`] (terminating and suspending a process tree, host
//! isolation (#177), log-off and shutdown), the canary folder ACL, and the
//! server's event type, upload and retention (#202) are later work. The
//! engine's outputs ([`Detection`], [`response::EvidenceBundle`]) are
//! serialisable so they can be carried as they are.

#![forbid(unsafe_code)]

pub mod behaviour;
pub mod buffer;
pub mod canary;
pub mod config;
pub mod engine;
pub mod entropy;
pub mod locations;
pub mod matcher;
pub mod memory;
mod os_ids;
pub mod recovery;
pub mod response;

use palisade_core::platform::ProcessKey;
use serde::{Deserialize, Serialize};

pub use config::RansomwareProtection;
pub use engine::{Activity, Outcome, RansomwareEngine};

/// The protection mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Ransomware protection is off: every activity is allowed and nothing is
    /// recorded.
    Off,
    /// Reporting mode (the default): detections are raised and operations
    /// that `restrict` would block are logged, but nothing is blocked.
    #[default]
    Detect,
    /// Enforcement: unauthorised writes to protected files and recovery
    /// tampering are blocked, and detections run the response actions.
    Restrict,
}

/// What the engine decided for one activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Let it happen.
    Allow,
    /// Let it happen, but `restrict` would have blocked it: log it.
    Log,
    /// Refuse it.
    Block,
}

impl Verdict {
    /// The verdict for an operation that `restrict` refuses, in `mode`.
    #[must_use]
    pub const fn refused_in(mode: Mode) -> Self {
        match mode {
            Mode::Off => Self::Allow,
            Mode::Detect => Self::Log,
            Mode::Restrict => Self::Block,
        }
    }
}

/// How severe a detection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Worth a look.
    Low,
    /// Likely malicious.
    Medium,
    /// Malicious: a canary was touched, recovery was tampered with, or
    /// encryption is under way.
    High,
}

/// The process behind an activity, as the process monitor (#59) and the
/// file identity layer (E02) describe it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    /// The process.
    pub key: ProcessKey,
    /// The root of its process tree: the oldest ancestor that is not a
    /// system or session process. Scoring and containment are per tree.
    pub tree_root: ProcessKey,
    /// The full image path. Never used to authorise a process.
    pub image_path: String,
    /// The command line, where it could be read.
    pub command_line: Option<String>,
    /// The signing publisher of the image, if its signature is valid.
    pub publisher: Option<String>,
    /// The product name from the image's version resource.
    pub product: Option<String>,
    /// The SHA-256 of the image, as lowercase hex.
    pub sha256: Option<String>,
    /// The SID of the user the process runs as.
    pub user_sid: Option<String>,
    /// Whether this is the agent itself, which plants canaries and keeps
    /// the first-offence buffer.
    pub is_agent: bool,
    /// Whether a policy rule with `trusted_writer = true` allows this process
    /// to write protected files.
    pub trusted_writer: bool,
}

impl Actor {
    /// An actor with only its key, tree root and image path known.
    #[must_use]
    pub fn new(key: ProcessKey, tree_root: ProcessKey, image_path: impl Into<String>) -> Self {
        Self {
            key,
            tree_root,
            image_path: image_path.into(),
            command_line: None,
            publisher: None,
            product: None,
            sha256: None,
            user_sid: None,
            is_agent: false,
            trusted_writer: false,
        }
    }

    /// The image file name, such as `cmd.exe`, lowercase.
    #[must_use]
    pub fn image_name(&self) -> String {
        file_name(&self.image_path).to_lowercase()
    }
}

/// What a detection is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum DetectionKind {
    /// Behavioural encryption detection crossed its threshold.
    Behaviour {
        /// The signals seen in the window.
        signals: Vec<behaviour::Signal>,
        /// The score that crossed the threshold.
        score: u32,
    },
    /// A canary was modified, renamed or deleted.
    Canary {
        /// The canary.
        path: String,
        /// What was done to it.
        operation: String,
    },
    /// Shadow copies, backups or boot recovery were tampered with.
    RecoveryTamper {
        /// How.
        technique: recovery::Technique,
    },
}

/// A detection, with the actions planned for it and the file-side evidence.
/// [`response::Containment`] runs the actions and completes the evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    /// What was detected.
    pub kind: DetectionKind,
    /// How severe it is.
    pub severity: Severity,
    /// The mode it was detected in.
    pub mode: Mode,
    /// Whether the triggering activity was blocked.
    pub blocked: bool,
    /// The actions planned for it, from the mode's response configuration.
    pub actions: Vec<response::ResponseAction>,
    /// The process that triggered it.
    pub pid: u32,
    /// Its creation time, in microseconds since the epoch.
    pub process_created: i64,
    /// The root of its process tree.
    pub tree_root_pid: u32,
    /// The root's creation time, in microseconds since the epoch.
    pub tree_root_created: i64,
    /// The image path of the triggering process.
    pub image_path: String,
    /// The image hash of the triggering process, for `block_hash`.
    pub sha256: Option<String>,
    /// The user the process runs as, for `log_off_user`.
    pub user_sid: Option<String>,
    /// When the first activity counted towards it happened (microseconds since the epoch).
    pub first_seen: i64,
    /// When it was raised (microseconds since the epoch).
    pub detected_at: i64,
    /// The files most affected, most signals first.
    pub top_files: Vec<behaviour::AffectedFile>,
    /// Operation counts of the tree in the window.
    pub counts: behaviour::Counts,
    /// The canaries touched.
    pub canary_hits: Vec<String>,
    /// The message for the user's notification, when `notify_user` is on.
    pub user_notice: Option<String>,
}

impl Detection {
    /// The triggering process.
    #[must_use]
    pub const fn process(&self) -> ProcessKey {
        ProcessKey {
            pid: self.pid,
            created: palisade_core::platform::UtcTime(self.process_created),
        }
    }

    /// The root of the triggering process's tree.
    #[must_use]
    pub const fn tree_root(&self) -> ProcessKey {
        ProcessKey {
            pid: self.tree_root_pid,
            created: palisade_core::platform::UtcTime(self.tree_root_created),
        }
    }
}

/// Lowercase-folds a path for comparison, after lexical normalisation.
pub(crate) fn fold_path(path: &str) -> String {
    palisade_core::path::normalize(path).as_str().to_lowercase()
}

/// The last component of a path, either separator.
pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The directory of a path (everything before the last separator), or "".
pub(crate) fn parent_dir(path: &str) -> &str {
    path.rfind(['\\', '/']).map_or("", |i| &path[..i])
}

/// The extension of a file name, lowercase, without the dot. `None` when the
/// name has no dot, or only a leading one.
///
/// Normalises the path first so NTFS stream specifiers (such as `::$DATA` or
/// `:alt`) and non-verbatim trailing dots/spaces cannot hide a protected
/// extension.
pub(crate) fn extension(path: &str) -> Option<String> {
    let norm = palisade_core::path::normalize(path);
    let name = norm.file_name()?;
    let name = if path.starts_with(r"\\?\") {
        name
    } else {
        name.trim_end_matches(['.', ' '])
    };
    let dot = name.rfind('.')?;
    (dot > 0 && dot + 1 < name.len()).then(|| name[dot + 1..].to_lowercase())
}

#[cfg(test)]
mod tests;
