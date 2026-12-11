//! The agent's host firewall (#177).
//!
//! The policy model and its pure evaluator are in
//! [`palisade_policy::host_firewall`]. This module keeps the agent's side:
//!
//! - [`wfp_plan`]: the WFP filters a policy or an isolation becomes, in
//!   Palisade's own provider and sublayer, and the OS firewall coexistence
//!   report.
//! - [`knock`]: keyword authorisation, the temporary inbound permits a
//!   request to `/<keyword>` opens.
//! - [`isolation`]: isolation and lockdown, persisted across restarts, with
//!   authorised release and the tenant-wide emergency lockdown.
//!
//! [`HostFirewall`] ties the evaluator to the keyword gate, so flows a
//! callout asks about are decided with the live keyword permits.
#![forbid(unsafe_code)]

pub mod isolation;
pub mod knock;
pub mod wfp_plan;

#[cfg(test)]
mod tests;

use palisade_policy::host_firewall::{
    CompiledFirewall, FirewallFacts, FlowRequest, FwDecision, HostFirewallPolicy, TimeZone,
};
use palisade_policy::netapp::NetLibrary;

use self::knock::KnockGate;

/// The compiled policy and the keyword gate.
#[derive(Debug)]
pub struct HostFirewall {
    compiled: CompiledFirewall,
    gate: KnockGate,
}

impl HostFirewall {
    /// Compiles `policy` with tags and objects from `library`.
    #[must_use]
    pub fn new(policy: &HostFirewallPolicy, library: &dyn NetLibrary, gate: KnockGate) -> Self {
        Self {
            compiled: CompiledFirewall::compile(policy, library),
            gate,
        }
    }

    /// Recompiles after a policy, tag or object change (an object delta
    /// from the server, for instance), keeping the open keyword permits.
    pub fn update(&mut self, policy: &HostFirewallPolicy, library: &dyn NetLibrary) {
        self.compiled = CompiledFirewall::compile(policy, library);
    }

    /// The compiled policy.
    #[must_use]
    pub const fn compiled(&self) -> &CompiledFirewall {
        &self.compiled
    }

    /// The keyword gate.
    pub const fn gate(&mut self) -> &mut KnockGate {
        &mut self.gate
    }

    /// Decides a flow with the live keyword permits. `now` is trusted time,
    /// or `None` without it.
    #[must_use]
    pub fn decide(&self, flow: &FlowRequest<'_>, now: Option<i64>, tz: &TimeZone) -> FwDecision {
        let grants = self.gate.grants();
        self.compiled.decide(
            flow,
            &FirewallFacts {
                now,
                tz,
                keyword_grants: &grants,
            },
        )
    }
}
