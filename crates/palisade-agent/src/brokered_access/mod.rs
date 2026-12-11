//! Brokered service control and file-level elevated access (content rules)
//! on the endpoint (#153).
//!
//! Policy evaluation is pure and lives in [`palisade_policy::brokered_access`].
//! This module binds those decisions to narrow, mockable OS seams, manages
//! temporary DACL rollback journals, enforces `(pid, create_time)` checks
//! against PID reuse on duplicated handles, and emits structured audit events:
//!
//! - [`service_broker`]: executes brokered SCM actions as SYSTEM, manages
//!   temporary `SERVICE_START | SERVICE_STOP` DACL grants with a durable
//!   rollback journal reverted on expiry and agent restart, and intercepts
//!   native `sc.exe` / `net` / PowerShell service commands.
//! - [`content_broker`]: brokers minimal-access file handles into a verified
//!   controlling process via handle duplication (`CreateFileW` +
//!   `DuplicateHandle` seam), bounds handle lifetime with `strict_expiry`
//!   process termination, and records before/after SHA-256 hashes (capped at
//!   10 MB by default).
//!
//! # Native SCM interception design note
//!
//! ETW service control events are asynchronous and cannot synchronously block
//! an RPC call into the Service Control Manager. Consequently, deny-for-admins
//! enforcement combines process-creation interception of native tools
//! (`sc.exe`, `net.exe`, PowerShell service cmdlets) with hardened service
//! security descriptors (DACLs), while standard users invoke brokered service
//! operations via the tray, `pal service <name> <action>`, or temporary DACL
//! mode.

#![forbid(unsafe_code)]

pub mod content_broker;
pub mod service_broker;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Mutex;

use palisade_core::platform::Clock;
use palisade_policy::brokered_access::{PromptConfig, events};
use palisade_proto::events::Outcome;

pub use content_broker::{
    ActiveContentGrant, ContentAuditRecord, ContentBroker, ContentBrokerError, ContentBrokerResult,
    DuplicatedHandle, ExpiryEnforcement, FileHashSample, HandleAccessMask, HandleBrokerBackend,
    HandleBrokerError, MockHandleBrokerBackend, RegistryBrokerResult, sha256_hex,
};
pub use service_broker::{
    BrokeredServiceRequest, DaclGrantRecord, DaclRollbackJournal, JournalError, MockScmBackend,
    NewDaclGrant, RollbackOutcome, ScmBackend, ScmError, ScmServiceInfo, ServiceBroker,
    ServiceBrokerResult, ServiceConfigChange, ServiceStartType,
};

/// Every structured event type raised by brokered access.
pub const EVENT_TYPES: [&str; 7] = events::ALL;

/// One brokered-access audit event prior to pipeline framing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokeredEvent {
    /// Stable event kind name (one of [`EVENT_TYPES`]).
    pub event_type: &'static str,
    /// Structured event outcome.
    pub outcome: Outcome,
    /// Event timestamp in UTC seconds.
    pub at: i64,
    /// Sorted event key-value attributes.
    pub fields: BTreeMap<&'static str, String>,
}

impl BrokeredEvent {
    /// Creates a new event with an empty attribute map.
    #[must_use]
    pub fn new(event_type: &'static str, outcome: Outcome, at: i64) -> Self {
        Self {
            event_type,
            outcome,
            at,
            fields: BTreeMap::new(),
        }
    }

    /// Inserts an attribute when `value` is `Some`.
    #[must_use]
    pub fn with_opt(mut self, key: &'static str, value: Option<impl Into<String>>) -> Self {
        if let Some(v) = value {
            self.fields.insert(key, v.into());
        }
        self
    }

    /// Inserts an attribute unconditionally.
    #[must_use]
    pub fn with(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.fields.insert(key, value.into());
        self
    }

    /// Reads an attribute value by key.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }
}

/// Sink receiving structured brokered-access events.
pub trait BrokeredEventSink: Send + Sync {
    /// Emits one event, returning `true` when accepted.
    fn emit(&self, event: BrokeredEvent) -> bool;
}

/// In-memory event sink for unit tests and the simulator.
#[derive(Debug, Default)]
pub struct MemoryEventSink {
    events: Mutex<Vec<BrokeredEvent>>,
}

impl MemoryEventSink {
    /// Returns a snapshot of all emitted events.
    #[must_use]
    pub fn events(&self) -> Vec<BrokeredEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl BrokeredEventSink for MemoryEventSink {
    fn emit(&self, event: BrokeredEvent) -> bool {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
        true
    }
}

/// Interactive prompt decision returned by the session UI (#156).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptDecision {
    /// The requesting user approved the prompt.
    Approved {
        /// Optional user-provided justification.
        reason: Option<String>,
    },
    /// An authoriser approved and took responsibility (`run_as_authoriser`).
    RunAsAuthoriser {
        /// Authoriser identity (user name or SID).
        authoriser: String,
        /// Optional justification.
        reason: Option<String>,
    },
    /// The user dismissed or cancelled the prompt.
    Cancelled,
}

/// Abstraction over the session prompt dialog (#156).
pub trait PromptHandler: Send + Sync {
    /// Presents `prompt` for `subject` and returns the user/authoriser response.
    fn prompt(&self, subject: &str, prompt: &PromptConfig) -> PromptDecision;
}

/// Reads the current UTC epoch seconds from a platform [`Clock`].
#[must_use]
pub(crate) fn now_utc_secs(clock: &dyn Clock) -> i64 {
    clock.now_utc().unix_secs()
}
