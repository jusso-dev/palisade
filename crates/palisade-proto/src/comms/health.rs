//! The agent health model (#67), sent with each check-in as
//! [`super::CheckIn::detail`].
//!
//! It refines the coarse [`super::HealthSummary`]: the agent state and why
//! it is degraded, one row per subsystem, and a coarse
//! [`ProtectionStatus`]. Every string and list is bounded, and unknown
//! fields are refused, like every other message here. The field is
//! optional, so a check-in without it reads as before.

use serde::{Deserialize, Serialize};

use crate::events::{BoundedVec, Text};

/// Most subsystem rows or degraded reasons in one report.
pub const MAX_HEALTH_ITEMS: usize = 64;
/// The longest message or reason, in characters.
pub const MAX_HEALTH_TEXT: usize = 512;

/// Whether the device is protected (#67), coarsely.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionStatus {
    /// Enforcing its current policy.
    Protected,
    /// Running, but only auditing (first install, or a policy in audit
    /// mode).
    AuditOnly,
    /// Enforcing, but not the current policy (stale, or the emergency
    /// policy).
    OutOfDate,
    /// The agent or its enforcement is not functional.
    Unprotected,
    /// The agent cannot tell, for example before it knows the policy's
    /// mode.
    Unknown,
}

/// The agent operating state (#56).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    /// Subsystems are starting.
    Starting,
    /// Every subsystem runs.
    Running,
    /// Working, with some subsystems not running.
    Degraded,
    /// Windows was booted in safe mode.
    SafeMode,
    /// An agent update is being applied.
    Updating,
    /// Subsystems are stopping.
    Stopping,
    /// Every subsystem has stopped.
    Stopped,
    /// An internal error forced the fail-safe state.
    FailSafe,
}

/// One subsystem's check result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Working normally.
    Ok,
    /// Working with reduced function, starting, or restarting.
    Warn,
    /// Not working.
    Fail,
}

/// One subsystem's row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubsystemHealth {
    /// The subsystem's stable name.
    pub name: Text<64>,
    /// Its status.
    pub status: CheckStatus,
    /// Why, when it is not `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Text<MAX_HEALTH_TEXT>>,
    /// How many times it was restarted.
    #[serde(default)]
    pub restarts: u32,
}

/// The health report (#67 `AgentHealth`, the parts the agent has today).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthDetail {
    /// The agent operating state.
    pub state: AgentStatus,
    /// Whether the device is protected.
    pub protection: ProtectionStatus,
    /// Why the agent is degraded or fail-safe.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub degraded_reasons: BoundedVec<Text<MAX_HEALTH_TEXT>, MAX_HEALTH_ITEMS>,
    /// One row per subsystem, in start order.
    pub subsystems: BoundedVec<SubsystemHealth, MAX_HEALTH_ITEMS>,
}

impl HealthDetail {
    /// The coarse summary: `unhealthy` when unprotected or a subsystem
    /// fails, `degraded` when anything warns or the state is not
    /// `running`, `healthy` otherwise.
    #[must_use]
    pub fn summary(&self) -> super::HealthSummary {
        let any = |s| self.subsystems.iter().any(|r| r.status == s);
        if self.protection == ProtectionStatus::Unprotected || any(CheckStatus::Fail) {
            super::HealthSummary::Unhealthy
        } else if any(CheckStatus::Warn)
            || !self.degraded_reasons.is_empty()
            || self.state != AgentStatus::Running
        {
            super::HealthSummary::Degraded
        } else {
            super::HealthSummary::Healthy
        }
    }
}

/// `text` cut to at most `MAX` characters, or `None` if it is empty.
#[must_use]
pub fn clip<const MAX: usize>(text: &str) -> Option<Text<MAX>> {
    let cut: String = text.chars().take(MAX).collect();
    Text::new(cut).ok()
}
