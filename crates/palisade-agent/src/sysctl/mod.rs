//! System controls on the device (#179).
//!
//! The decisions are pure and live in `palisade_policy::sysctl`. This
//! module turns OS observations into requests, applies the decisions
//! through narrow OS seams, and raises the events:
//!
//! - [`uninstall`]: process creation of `msiexec`, EXE uninstallers and
//!   packaged-app removal, against the installed-product inventory.
//! - [`service`]: SCM requests and `sc`, `net` and PowerShell service
//!   commands; the service DACL policy, re-applied on drift.
//! - [`eventlog`]: `wevtutil`, PowerShell and `.evtx` writes; alerts for
//!   channel disable, max-size reduction and audit policy change.
//! - [`terminate`]: the handle-access protection table the driver loads,
//!   and the per-handle decision.
//! - [`app_kill`]: the warn, close, wait and terminate sequence.
//! - [`groups`]: detect-and-revert of protected local group membership.
//!
//! # Enforcement points
//!
//! SCM and event-log calls are RPC to OS services, which cannot be blocked
//! in the kernel. Enforcement combines the process-creation gate (the
//! command lines above), object and registry protection of the targets
//! (#174, #183), the hardened service security descriptor, and an
//! ETW-observed RPC audit with revert. In builds without the driver,
//! local-group protection is detect-and-revert, not prevention: OS LSA
//! protection forbids hooking the security process.
//!
//! # Overrides
//!
//! Only server-issued exceptions, maintenance windows and offline codes
//! (E09) relax a control. Local administrator action never does.

#![forbid(unsafe_code)]

pub mod app_kill;
pub mod eventlog;
pub mod groups;
pub mod service;
pub mod terminate;
pub mod uninstall;

use std::collections::BTreeMap;
use std::sync::Mutex;

use palisade_policy::sysctl::{ControlDecision, ControlKind, Override, Verdict};
use palisade_proto::events::Outcome;

pub use palisade_policy::sysctl::events::ALL as EVENT_TYPES;

/// One system-control event, before the pipeline stamps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysctlEvent {
    /// The event type, one of [`EVENT_TYPES`].
    pub event_type: &'static str,
    /// The control that raised it.
    pub control: ControlKind,
    /// The outcome: `blocked`, `allowed` or `audited`.
    pub outcome: Outcome,
    /// UTC seconds.
    pub at: i64,
    /// The event's fields: product, service, channel, process, user and so
    /// on, sorted by name.
    pub fields: BTreeMap<&'static str, String>,
}

impl SysctlEvent {
    /// A new event with no fields.
    #[must_use]
    pub fn new(event_type: &'static str, control: ControlKind, outcome: Outcome, at: i64) -> Self {
        Self {
            event_type,
            control,
            outcome,
            at,
            fields: BTreeMap::new(),
        }
    }

    /// Adds a field, if it has a value.
    #[must_use]
    pub fn with(mut self, name: &'static str, value: Option<impl Into<String>>) -> Self {
        if let Some(v) = value {
            self.fields.insert(name, v.into());
        }
        self
    }

    /// One field.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

/// Where system-control events go.
pub trait SysctlSink: Send + Sync {
    /// Offers one event; `false` if it was refused.
    fn emit(&self, event: SysctlEvent) -> bool;
}

/// A sink that keeps every event, for tests and the simulator.
#[derive(Debug, Default)]
pub struct MemorySink {
    events: Mutex<Vec<SysctlEvent>>,
}

impl MemorySink {
    /// Every event so far.
    #[must_use]
    pub fn events(&self) -> Vec<SysctlEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl SysctlSink for MemorySink {
    fn emit(&self, event: SysctlEvent) -> bool {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
        true
    }
}

/// The overrides the exception machinery has verified (E09). The agent
/// replaces the list whenever exceptions change; nothing local adds to it.
#[derive(Debug, Default)]
pub struct Overrides {
    active: Mutex<Vec<Override>>,
}

impl Overrides {
    /// Replaces the active overrides.
    pub fn replace(&self, overrides: Vec<Override>) {
        *self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = overrides;
    }

    /// The active overrides.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Override> {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// The event outcome for a decision.
#[must_use]
pub fn outcome_of(d: &ControlDecision) -> Outcome {
    if d.audited() {
        Outcome::Audited
    } else if d.verdict == Verdict::Allow {
        Outcome::Allowed
    } else {
        Outcome::Blocked
    }
}

/// Whether the operation may go ahead.
#[must_use]
pub fn permits(d: &ControlDecision) -> bool {
    d.verdict == Verdict::Allow
}

/// The process that attempted an operation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attempt {
    /// The process ID.
    pub pid: u32,
    /// The image path.
    pub image: String,
    /// The command line.
    pub command_line: String,
    /// The user, `DOMAIN\name`.
    pub user_name: Option<String>,
    /// The user's SID.
    pub user_sid: Option<String>,
}

impl Attempt {
    fn fields(&self, e: SysctlEvent) -> SysctlEvent {
        e.with("process.pid", Some(self.pid.to_string()))
            .with("process.image", Some(self.image.as_str()))
            .with("process.command_line", Some(self.command_line.as_str()))
            .with("user.name", self.user_name.as_deref())
            .with("user.sid", self.user_sid.as_deref())
    }
}

/// Raises the event for a decision, with the rule and override, if the
/// decision has one.
fn emit_decision(
    sink: &dyn SysctlSink,
    control: ControlKind,
    d: &ControlDecision,
    at: i64,
    fill: impl FnOnce(SysctlEvent) -> SysctlEvent,
) {
    let Some(ty) = d.event else { return };
    let e = SysctlEvent::new(ty, control, outcome_of(d), at)
        .with("rule.id", d.rule.as_deref())
        .with(
            "override.source",
            d.override_source
                .map(|s| format!("{s:?}").to_ascii_lowercase()),
        );
    sink.emit(fill(e));
}

#[cfg(test)]
mod tests;
