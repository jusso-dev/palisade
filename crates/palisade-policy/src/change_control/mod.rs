//! Change control (#183, epic #14): write protection, read protection,
//! real-time file integrity monitoring and content change tracking.
//!
//! Together these let Palisade protect itself and the approved application
//! set from tampering, and show what changed on a host and whether the
//! change was authorised.
//!
//! - [`write_protect`]: files, folders, volumes and registry keys that
//!   only trusted writers may change. Blocked operations include delete,
//!   rename or move (of the item *and* of any ancestor of it), hard-link
//!   creation, write, append, truncate, owner and ACL changes, alternate
//!   data streams, attribute changes and memory-mapped writes. Palisade's
//!   own files and keys are always protected ([`write_protect::SelfProtection`]).
//! - [`read_protect`]: folders whose files only trusted readers may read,
//!   and that can never be allowed for execution.
//! - [`fim`]: which changes the agent reports, with a documented rule
//!   precedence, the before and after state of each object, and volume
//!   controls (per-path coalescing and flood throttling).
//! - [`content_tracking`]: which configuration files the agent keeps
//!   versioned copies of, size limits and text encoding detection.
//! - [`presets`]: the built-in monitoring rule packs.
//!
//! Every evaluator here is a pure function of the policy section, a request
//! and facts the agent supplies (ADR 0003). The agent's minifilter callbacks
//! and the server's version store live in `palisade-agent` and
//! `palisade-server` under the same module name.
//!
//! # Paths
//!
//! File paths are lexically normalised ([`palisade_core::path`]) and folded
//! with the NTFS upper-case table before they are compared, so two spellings
//! of one path compare equal. A named stream (`file.txt:stream`) is decided
//! as the file that holds it. Registry keys are converted to their kernel
//! form (`\REGISTRY\MACHINE\...`) with
//! [`normalise_key`](crate::containment_access::registry::normalise_key).
//!
//! # Network paths
//!
//! UNC paths (`\\server\share\...`) and mapped drives are protected and
//! monitored for operations initiated *on this host*, since the agent sees
//! them in its own file system stack. Writes the file server makes itself,
//! or that another host makes to the same share, are not covered: protect
//! the share on the file server for that.

#![forbid(unsafe_code)]

pub mod content_tracking;
pub mod fim;
pub mod os_ids;
pub mod presets;
pub mod read_protect;
pub mod write_protect;

#[cfg(test)]
mod tests;

use palisade_core::path::normalize;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::containment_access::glob::fold;
use crate::exceptions::{ActiveWindowInstance, WindowKind};
use crate::model::Timestamp;

pub use content_tracking::{ContentTracking, DetectedEncoding, EncodingSetting, TrackedEntry};
pub use fim::{FimEvent, FimEventKind, IntegrityMonitor, MonitorRule};
pub use read_protect::{ReadProtection, ReadProtectionEntry};
pub use write_protect::{SelfProtection, WriteProtection, WriteProtectionEntry};

/// The change-control sections of a policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeControl {
    /// Write protection.
    #[serde(default)]
    pub write_protection: WriteProtection,
    /// Read protection (off by default).
    #[serde(default)]
    pub read_protection: ReadProtection,
    /// Real-time file integrity monitoring.
    #[serde(default)]
    pub integrity_monitor: IntegrityMonitor,
    /// Content change tracking.
    #[serde(default)]
    pub content_tracking: ContentTracking,
}

impl ChangeControl {
    /// Every finding the linter has for the sections. `allow_rules` are the
    /// policy's path-based execution allow rules, which read protection
    /// checks for conflicts.
    #[must_use]
    pub fn lint(&self, allow_rules: &[AllowRuleRef]) -> Vec<Finding> {
        let mut out = self.write_protection.lint();
        out.extend(
            self.read_protection
                .lint(&self.write_protection, allow_rules),
        );
        out.extend(self.integrity_monitor.lint());
        out.extend(self.content_tracking.lint());
        out
    }
}

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Shown in the console; the policy still publishes.
    Warning,
    /// The policy does not publish.
    Error,
}

/// One linter finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// How bad it is.
    pub severity: Severity,
    /// A stable `snake_case` code.
    pub code: &'static str,
    /// Where: a section and an index (`write_protection.entries[2]`).
    pub location: String,
    /// What is wrong, for the console.
    pub message: String,
}

impl Finding {
    pub(crate) fn new(
        severity: Severity,
        code: &'static str,
        location: String,
        message: String,
    ) -> Self {
        Self {
            severity,
            code,
            location,
            message,
        }
    }
}

/// A path-based execution allow rule, as read protection's linter sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowRuleRef {
    /// The rule's ID.
    pub id: String,
    /// Its path pattern.
    pub path_pattern: String,
}

/// Report or block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionMode {
    /// The operation goes ahead and is reported.
    Report,
    /// The operation fails with access denied (in enforce mode) and is
    /// reported.
    #[default]
    Block,
}

/// What happens to a protected operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectVerdict {
    /// The operation goes ahead and nothing is reported.
    Allow,
    /// The operation goes ahead and is reported.
    Report,
    /// The operation is refused and reported.
    Block,
}

impl ProtectVerdict {
    /// The verdict for a protection in `mode`.
    #[must_use]
    pub const fn of(mode: ProtectionMode) -> Self {
        match mode {
            ProtectionMode::Report => Self::Report,
            ProtectionMode::Block => Self::Block,
        }
    }

    /// The verdict that takes effect in the effective policy `mode`: a
    /// block is reported instead outside enforce mode, and `disabled`
    /// allows everything.
    #[must_use]
    pub fn in_mode(self, mode: palisade_core::Mode) -> Self {
        match mode {
            palisade_core::Mode::Disabled => Self::Allow,
            palisade_core::Mode::Enforce => self,
            _ => self.min(Self::Report),
        }
    }
}

/// What the agent knows about one process.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessFacts {
    /// The image path.
    pub image_path: String,
    /// The image's SHA-256, lowercase hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The publisher of a valid signature on the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product name from the version resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The name of the trusted updater or installer (E09) the process was
    /// designated as, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updater: Option<String>,
}

impl ProcessFacts {
    /// Facts for a process running `image_path`, nothing else known.
    #[must_use]
    pub fn new(image_path: &str) -> Self {
        Self {
            image_path: image_path.to_owned(),
            ..Self::default()
        }
    }
}

/// A process identity a trusted writer, reader or monitoring rule names.
/// Never a path: a path can be written by whoever it protects against.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Identity {
    /// A validly signed publisher, and optionally a product (E02).
    PublisherProduct {
        /// The signer's publisher.
        publisher: String,
        /// The product name; `None` for every product of the publisher.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        product: Option<String>,
    },
    /// An exact image SHA-256 (E02).
    Sha256(String),
    /// A trusted updater or installer from the E09 catalogue, by name.
    Updater(String),
}

impl Identity {
    /// Whether `p` has this identity. Names compare case-insensitively.
    #[must_use]
    pub fn matches(&self, p: &ProcessFacts) -> bool {
        let eq =
            |want: &str, have: Option<&String>| have.is_some_and(|h| h.eq_ignore_ascii_case(want));
        match self {
            Self::PublisherProduct { publisher, product } => {
                eq(publisher, p.publisher.as_ref())
                    && product.as_ref().is_none_or(|w| eq(w, p.product.as_ref()))
            }
            Self::Sha256(hash) => eq(hash, p.sha256.as_ref()),
            Self::Updater(name) => eq(name, p.updater.as_ref()),
        }
    }
}

/// A trusted writer or reader: an identity, and whether the processes it
/// starts are trusted too.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedProcess {
    /// Who is trusted.
    pub identity: Identity,
    /// Whether descendants of a matching process inherit the trust.
    #[serde(default)]
    pub inherit: bool,
}

impl TrustedProcess {
    /// A trusted process without inheritance.
    #[must_use]
    pub const fn new(identity: Identity) -> Self {
        Self {
            identity,
            inherit: false,
        }
    }

    /// Whether `actor` is trusted by this entry: the process itself, or,
    /// with [`inherit`](Self::inherit), one of its ancestors.
    #[must_use]
    pub fn trusts(&self, actor: &Actor) -> bool {
        self.identity.matches(&actor.process)
            || (self.inherit && actor.ancestors.iter().any(|a| self.identity.matches(a)))
    }
}

/// The index of the first entry of `list` that trusts `actor`.
pub(crate) fn first_trusting(list: &[TrustedProcess], actor: &Actor) -> Option<usize> {
    list.iter().position(|t| t.trusts(actor))
}

/// The process whose operation is decided.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actor {
    /// The process.
    pub process: ProcessFacts,
    /// Its ancestors, parent first.
    pub ancestors: Vec<ProcessFacts>,
    /// The user it runs as (name or SID).
    pub user: Option<String>,
    /// Whether it is one of Palisade's own verified processes (the agent
    /// service or its updater).
    pub is_palisade: bool,
}

impl Actor {
    /// An actor running `image_path` with no ancestors.
    #[must_use]
    pub fn new(image_path: &str) -> Self {
        Self {
            process: ProcessFacts::new(image_path),
            ..Self::default()
        }
    }
}

/// The maintenance windows in force when an operation is decided (E09).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowState {
    /// An `update` or `install` window is active: change-control
    /// protections other than self-protection are lifted.
    pub maintenance: bool,
    /// A `tamper_off` window is active: self-protection is lifted.
    pub tamper_off: bool,
}

impl WindowState {
    /// The state at `now` for `user` from the device's window instances.
    #[must_use]
    pub fn at(windows: &[ActiveWindowInstance], now: Timestamp, user: Option<&str>) -> Self {
        let mut state = Self::default();
        for w in windows.iter().filter(|w| w.is_active_at(now, user)) {
            state.maintenance |= w.kind.authorises_changes();
            state.tamper_off |= w.kind == WindowKind::TamperOff;
        }
        state
    }
}

/// `raw` lexically normalised and folded, without a named stream.
#[must_use]
pub fn normalise_path(raw: &str) -> String {
    fold(normalize(raw.trim()).without_stream())
}

/// The part of `path` below `base`: `Some("")` when they are equal, and
/// `None` when `path` is not `base` or below it. Both are normalised.
#[must_use]
pub fn relative<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    if path == base {
        return Some("");
    }
    let rest = path.strip_prefix(base)?;
    if base.ends_with('\\') {
        Some(rest)
    } else {
        rest.strip_prefix('\\')
    }
}

/// Whether `path` is `base`, or below it (directly, unless `recursive`).
#[must_use]
pub fn within(path: &str, base: &str, recursive: bool) -> bool {
    relative(path, base).is_some_and(|r| recursive || !r.contains('\\'))
}

/// Whether `path` is a proper ancestor of `descendant`.
#[must_use]
pub fn is_ancestor(path: &str, descendant: &str) -> bool {
    relative(descendant, path).is_some_and(|r| !r.is_empty())
}

/// Whether a pattern names a registry key rather than a file.
#[must_use]
pub fn is_registry_name(s: &str) -> bool {
    let upper = s.trim_start().to_ascii_uppercase();
    upper.starts_with("HK") || upper.starts_with(r"\REGISTRY\")
}

/// Whether `raw` is an absolute path: a drive, UNC or device path.
#[must_use]
pub fn is_absolute(raw: &str) -> bool {
    normalize(raw).kind() != palisade_core::path::PathKind::Relative
}
