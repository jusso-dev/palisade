//! Agent side of credential-theft protection and credential lures (#181).
//!
//! - [`events`]: turns `palisade_policy::credential` findings and lure use
//!   into canonical `credential.*` and `boot.tamper.denied` events.
//! - [`lures`]: the decoy-account and decoy-browser-credential lifecycle
//!   behind the [`lures::LureBackend`] trait, the lure-use detector over
//!   Security log logons and decoy hostname lookups, and the response.
//! - [`capability_report`]: which rule groups this agent can enforce.
//!
//! The evaluator itself is `palisade_policy::credential::CredentialGuard`.
//! The driver's file, registry and handle callbacks (#8, #174) and the
//! Windows account APIs are wired in by their own issues; everything here
//! runs on every OS with test doubles.

#![forbid(unsafe_code)]

pub mod events;
pub mod lures;

#[cfg(test)]
mod tests;

use palisade_policy::credential::{CredentialGroup, CredentialProtection, ProtectionMode};
use serde::{Deserialize, Serialize};

/// What the agent can do for one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupCapability {
    /// Enforced as configured.
    Available,
    /// Configured to block, but only detection is possible (no driver:
    /// process-start and log rules only).
    DetectOnly,
    /// Not possible on this agent (the driver does not run here).
    Unavailable,
    /// Turned off by policy.
    Off,
}

/// One row of the capability report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStatus {
    /// The group.
    pub group: CredentialGroup,
    /// The mode the policy asks for.
    pub configured: ProtectionMode,
    /// What the agent can deliver.
    pub capability: GroupCapability,
}

/// The host facts the report needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// The kernel driver is loaded and connected.
    pub driver_connected: bool,
    /// The host is ARM64, where the driver does not run yet.
    pub arm64: bool,
}

/// Reports, per group, what this agent can enforce.
///
/// Groups that need the driver are unavailable on ARM64 and whenever the
/// driver is not connected. Command-line groups work everywhere (the agent
/// sees process starts through ETW), but blocking them needs the driver's
/// process-start callback, so they are detect-only without it.
#[must_use]
pub fn capability_report(config: &CredentialProtection, host: HostFacts) -> Vec<GroupStatus> {
    CredentialGroup::ALL
        .into_iter()
        .map(|group| {
            let configured = config.group_mode(group);
            let capability = if configured == ProtectionMode::Off {
                GroupCapability::Off
            } else if group.needs_driver() && (host.arm64 || !host.driver_connected) {
                // File, registry and handle access cannot be observed
                // without the driver.
                GroupCapability::Unavailable
            } else if !host.driver_connected && configured == ProtectionMode::Block {
                GroupCapability::DetectOnly
            } else {
                GroupCapability::Available
            };
            GroupStatus {
                group,
                configured,
                capability,
            }
        })
        .collect()
}
