//! The agent health model (#67), sent with each check-in as
//! [`super::CheckIn::detail`].
//!
//! It refines the coarse [`super::HealthSummary`]: the agent state and why
//! it is degraded, one row per subsystem, and a coarse
//! [`ProtectionStatus`]. Every string and list is bounded, and unknown
//! fields are refused, like every other message here. The field is
//! optional, so a check-in without it reads as before.

pub mod privacy;

use serde::{Deserialize, Serialize};

use crate::events::{BoundedVec, Guid, Sha256Hex, Text, Timestamp};

/// Most subsystem rows or degraded reasons in one report.
pub const MAX_HEALTH_ITEMS: usize = 64;
/// The longest message or reason, in characters.
pub const MAX_HEALTH_TEXT: usize = 512;
/// Most checks recorded in one selftest summary (#67).
pub const MAX_SELFTEST_CHECKS: usize = 16;
/// Canonical degraded reason reported when the ETW session is lost (#67).
pub const ETW_SESSION_LOST: &str = "EtwSessionLost";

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

/// How the native OS policy membership was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativePolicySource {
    /// The OS policy tool listed policies currently active in the kernel.
    ActivePolicyList,
    /// Only the names of installed policy files were readable.
    ActiveDirectory,
    /// Neither source supplied a complete inventory.
    Unavailable,
}

/// The last matching 3099 activation, distinct from current membership.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeActivation {
    /// When the OS reported this activation.
    pub observed_at: Timestamp,
    /// Option bits reported at activation, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<u32>,
    /// Policy hash reported at activation, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
}

/// One policy returned by the current native source.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePolicy {
    /// Policy GUID.
    pub id: Guid,
    /// OS-reported friendly name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Text<96>>,
    /// Last recorded activation evidence for the same GUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activation: Option<NativeActivation>,
}

/// A bounded point-in-time report, including explicitly reduced evidence.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePolicyInventory {
    /// Time of the source query.
    pub checked_at: Timestamp,
    /// Source of the current membership list.
    pub source: NativePolicySource,
    /// Up to 64 policies in GUID order.
    pub policies: BoundedVec<NativePolicy, 64>,
    /// Policies omitted by the wire bound.
    #[serde(default)]
    pub omitted: u32,
    /// Why an observation has reduced coverage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Text<256>>,
}

/// One check recorded by `pal agent selftest` or the daily self-test run (#67).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelftestCheck {
    /// Stable check name (for example `etw_liveness` or `store_integrity`).
    pub name: Text<64>,
    /// Outcome of the check.
    pub status: CheckStatus,
    /// Optional bounded diagnostic detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Text<MAX_HEALTH_TEXT>>,
    /// Duration of this check in milliseconds.
    #[serde(default)]
    pub duration_ms: u32,
}

/// Summary of the most recent agent self-test run (#67).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelftestSummary {
    /// When the self-test ran.
    pub ran_at: Timestamp,
    /// Overall status across all checks (worst status wins).
    pub overall: CheckStatus,
    /// Individual check outcomes.
    pub checks: BoundedVec<SelftestCheck, MAX_SELFTEST_CHECKS>,
}

/// The health report (#67 `AgentHealth`, the parts the agent has today).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthDetail {
    /// Current native policy evidence on agents which collect it (#58).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_policies: Option<NativePolicyInventory>,
    /// The agent operating state.
    pub state: AgentStatus,
    /// Whether the device is protected.
    pub protection: ProtectionStatus,
    /// Why the agent is degraded or fail-safe.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub degraded_reasons: BoundedVec<Text<MAX_HEALTH_TEXT>, MAX_HEALTH_ITEMS>,
    /// One row per subsystem, in start order.
    pub subsystems: BoundedVec<SubsystemHealth, MAX_HEALTH_ITEMS>,
    /// Most recent daily or on-demand self-test summary (#67).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selftest: Option<SelftestSummary>,
}

/// Patch operation for optional [`NativePolicyInventory`] inside [`HealthDelta`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum NativePolicyPatch {
    /// Replace the native policy inventory.
    Set {
        /// New inventory snapshot.
        value: NativePolicyInventory,
    },
    /// Clear the native policy inventory to `None`.
    Clear,
}

/// Patch operation for optional [`SelftestSummary`] inside [`HealthDelta`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum SelftestPatch {
    /// Replace the selftest summary.
    Set {
        /// New selftest summary.
        value: SelftestSummary,
    },
    /// Clear the selftest summary to `None`.
    Clear,
}

/// Compact delta-only health update sent on check-ins after the first full
/// [`HealthDetail`] report (#67).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthDelta {
    /// Version of the [`HealthDetail`] this delta applies to.
    pub base_version: u64,
    /// Resulting monotonic health version (`base_version + 1`).
    pub version: u64,
    /// Updated agent state, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<AgentStatus>,
    /// Updated coarse protection status, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<ProtectionStatus>,
    /// Updated degraded reasons list, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reasons: Option<BoundedVec<Text<MAX_HEALTH_TEXT>, MAX_HEALTH_ITEMS>>,
    /// Added or updated subsystem rows.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub subsystems_changed: BoundedVec<SubsystemHealth, MAX_HEALTH_ITEMS>,
    /// Subsystem names removed since `base_version`.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub subsystems_removed: BoundedVec<Text<64>, MAX_HEALTH_ITEMS>,
    /// Updated or cleared native policy inventory, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_policies: Option<NativePolicyPatch>,
    /// Updated or cleared selftest summary, if changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selftest: Option<SelftestPatch>,
}

/// Why a [`HealthDelta`] could not be applied to a stored [`HealthDetail`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthDeltaError {
    /// The delta's `base_version` does not match the server's stored version,
    /// or `version != base_version + 1`. The server should request a full resync.
    VersionMismatch,
    /// Applying the delta would exceed [`MAX_HEALTH_ITEMS`] subsystem rows.
    SubsystemLimitExceeded,
}

impl std::fmt::Display for HealthDeltaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VersionMismatch => {
                f.write_str("health delta version mismatch; full resync required")
            }
            Self::SubsystemLimitExceeded => {
                f.write_str("health delta would exceed maximum subsystem rows")
            }
        }
    }
}

impl std::error::Error for HealthDeltaError {}

impl HealthDelta {
    /// Returns `true` when no field changed between `base_version` and `version`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.is_none()
            && self.protection.is_none()
            && self.degraded_reasons.is_none()
            && self.subsystems_changed.is_empty()
            && self.subsystems_removed.is_empty()
            && self.native_policies.is_none()
            && self.selftest.is_none()
    }
}

impl HealthDetail {
    /// The coarse summary: `unhealthy` when unprotected or a subsystem
    /// fails, `degraded` when anything warns or the state is not
    /// `running`, `healthy` otherwise.
    #[must_use]
    pub fn summary(&self) -> super::HealthSummary {
        let any = |s| self.subsystems.iter().any(|r| r.status == s);
        if self.protection == ProtectionStatus::Unprotected
            || any(CheckStatus::Fail)
            || self
                .selftest
                .as_ref()
                .is_some_and(|st| st.overall == CheckStatus::Fail)
        {
            super::HealthSummary::Unhealthy
        } else if any(CheckStatus::Warn)
            || !self.degraded_reasons.is_empty()
            || self.state != AgentStatus::Running
            || self
                .selftest
                .as_ref()
                .is_some_and(|st| st.overall == CheckStatus::Warn)
        {
            super::HealthSummary::Degraded
        } else {
            super::HealthSummary::Healthy
        }
    }

    /// Computes a compact [`HealthDelta`] transforming `self` (at `base_version`)
    /// into `next` (at `base_version + 1`).
    #[must_use]
    pub fn diff(&self, next: &Self, base_version: u64) -> HealthDelta {
        let state = (self.state != next.state).then_some(next.state);
        let protection = (self.protection != next.protection).then_some(next.protection);
        let degraded_reasons =
            (self.degraded_reasons != next.degraded_reasons).then(|| next.degraded_reasons.clone());

        let mut changed = Vec::new();
        for row in next.subsystems.iter() {
            let same = self
                .subsystems
                .iter()
                .find(|prev| prev.name == row.name)
                .is_some_and(|prev| prev == row);
            if !same {
                changed.push(row.clone());
            }
        }
        let mut removed = Vec::new();
        for prev in self.subsystems.iter() {
            if !next.subsystems.iter().any(|r| r.name == prev.name) {
                removed.push(prev.name.clone());
            }
        }
        let native_policies = if self.native_policies == next.native_policies {
            None
        } else {
            Some(match &next.native_policies {
                Some(value) => NativePolicyPatch::Set {
                    value: value.clone(),
                },
                None => NativePolicyPatch::Clear,
            })
        };
        let selftest = if self.selftest == next.selftest {
            None
        } else {
            Some(match &next.selftest {
                Some(value) => SelftestPatch::Set {
                    value: value.clone(),
                },
                None => SelftestPatch::Clear,
            })
        };
        HealthDelta {
            base_version,
            version: base_version.saturating_add(1),
            state,
            protection,
            degraded_reasons,
            subsystems_changed: BoundedVec::new(changed).unwrap_or_default(),
            subsystems_removed: BoundedVec::new(removed).unwrap_or_default(),
            native_policies,
            selftest,
        }
    }

    /// Applies `delta` onto `self` assuming `self` is at `current_version`.
    ///
    /// # Errors
    ///
    /// Returns [`HealthDeltaError::VersionMismatch`] if `delta.base_version != current_version`
    /// or `delta.version != current_version.saturating_add(1)`, or
    /// [`HealthDeltaError::SubsystemLimitExceeded`] if the patched subsystem
    /// list exceeds [`MAX_HEALTH_ITEMS`].
    pub fn apply_delta(
        &self,
        delta: &HealthDelta,
        current_version: u64,
    ) -> Result<Self, HealthDeltaError> {
        if delta.base_version != current_version
            || delta.version != current_version.saturating_add(1)
        {
            return Err(HealthDeltaError::VersionMismatch);
        }
        let mut next = self.clone();
        if let Some(state) = delta.state {
            next.state = state;
        }
        if let Some(protection) = delta.protection {
            next.protection = protection;
        }
        if let Some(reasons) = &delta.degraded_reasons {
            next.degraded_reasons = reasons.clone();
        }
        if !delta.subsystems_removed.is_empty() || !delta.subsystems_changed.is_empty() {
            let mut rows: Vec<SubsystemHealth> = next
                .subsystems
                .iter()
                .filter(|r| !delta.subsystems_removed.iter().any(|rem| rem == &r.name))
                .cloned()
                .collect();
            for updated in delta.subsystems_changed.iter() {
                if let Some(slot) = rows.iter_mut().find(|r| r.name == updated.name) {
                    *slot = updated.clone();
                } else {
                    rows.push(updated.clone());
                }
            }
            next.subsystems =
                BoundedVec::new(rows).map_err(|_| HealthDeltaError::SubsystemLimitExceeded)?;
        }
        if let Some(patch) = &delta.native_policies {
            next.native_policies = match patch {
                NativePolicyPatch::Set { value } => Some(value.clone()),
                NativePolicyPatch::Clear => None,
            };
        }
        if let Some(patch) = &delta.selftest {
            next.selftest = match patch {
                SelftestPatch::Set { value } => Some(value.clone()),
                SelftestPatch::Clear => None,
            };
        }
        Ok(next)
    }
}

/// `text` cut to at most `MAX` characters, or `None` if it is empty.
#[must_use]
pub fn clip<const MAX: usize>(text: &str) -> Option<Text<MAX>> {
    let cut: String = text.chars().take(MAX).collect();
    Text::new(cut).ok()
}
