//! The centrally managed host firewall (#177).
//!
//! A [`HostFirewallPolicy`] permits or denies a device's inbound and
//! outbound traffic by source, destination, port, protocol and, optionally,
//! the process and its parent. Endpoints can be literal addresses, blocks
//! and ranges, host names, server-maintained [`tags`], dynamic ACL objects
//! (the live addresses of managed devices, resolved by the server), or the
//! sources a keyword request has authorised.
//!
//! A direction stays monitor-only until an enabled default-deny rule exists
//! for it ([`HostFirewallPolicy::effective_mode`]); [`lint_policy`] warns
//! when one is missing, as the console does.
//!
//! Containment rules (`netapp`, #176) are evaluated first; the firewall
//! decides what they leave [`NotGoverned`](crate::netapp::Verdict::NotGoverned).
//!
//! Like the rest of this crate, evaluation is pure: the agent supplies the
//! clock, the time zone, the resolved names and the keyword grants, and
//! installs the result in its own WFP sublayer.
#![forbid(unsafe_code)]

pub mod evaluate;
pub mod model;
pub mod tags;

#[cfg(test)]
mod tests;

/// The time zone type [`FirewallFacts`] takes, re-exported so callers need
/// not depend on the time library themselves.
pub use jiff::tz::TimeZone;

pub use evaluate::{
    CompiledFirewall, FirewallFacts, FlowRequest, FwDecision, FwVerdict, KeywordGrant, lint_policy,
};
pub use model::{
    Direction, Endpoint, EndpointKind, FirewallAction, FirewallMode, FirewallProtocol,
    FirewallRule, FirewallScope, HostFirewallPolicy,
};
pub use tags::{CompiledTag, DomainPattern, FeedError, FeedPin, Tag, TagFeed, TagMember};

/// The event names of the host firewall.
pub mod event_names {
    /// Traffic was blocked by a host firewall rule (sampled).
    pub const HOST_DENIED: &str = "network.host.denied";
    /// Traffic was permitted by a logged host firewall rule (sampled).
    pub const HOST_PERMITTED: &str = "network.host.permitted";
    /// A keyword request opened a temporary inbound permit.
    pub const KEYWORD_OPENED: &str = "network.keyword.opened";
    /// A keyword permit closed.
    pub const KEYWORD_CLOSED: &str = "network.keyword.closed";
    /// The device was isolated.
    pub const ISOLATION_STARTED: &str = "network.isolation.started";
    /// The device was released from isolation.
    pub const ISOLATION_RELEASED: &str = "network.isolation.released";
    /// The device was locked down.
    pub const LOCKDOWN_STARTED: &str = "endpoint.lockdown.started";
    /// The device was released from lockdown.
    pub const LOCKDOWN_RELEASED: &str = "endpoint.lockdown.released";
}

/// How serious a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FwSeverity {
    /// The policy or tag cannot be used as written.
    Error,
    /// It works, perhaps not as intended.
    Warning,
}

/// A finding about a policy or tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FwDiagnostic {
    /// How serious.
    pub severity: FwSeverity,
    /// The rule or member, by its index as written, or `None` for the whole.
    pub index: Option<usize>,
    /// A stable code, such as `no_default_deny`.
    pub code: &'static str,
    /// What is wrong.
    pub message: String,
}

impl FwDiagnostic {
    pub(crate) const fn error(index: Option<usize>, code: &'static str, message: String) -> Self {
        Self {
            severity: FwSeverity::Error,
            index,
            code,
            message,
        }
    }

    pub(crate) const fn warning(index: Option<usize>, code: &'static str, message: String) -> Self {
        Self {
            severity: FwSeverity::Warning,
            index,
            code,
            message,
        }
    }
}
