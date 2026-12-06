//! Driver-agent wire models, enforcement capabilities matrix, and boot cache (#110, #113).

#![forbid(unsafe_code)]

pub mod bootcache;

pub use palisade_core::driver_abi::{
    ABI_VERSION, DriverFailureMode, EnforcementStrategy, SafeModeBehaviour, VerdictAction,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::events::Timestamp;

/// Effective enforcement capability level for one control row in the #113 matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityLevel {
    /// Full pre-execution enforcement (driver + native or full driver support).
    Full,
    /// Enforced natively through OS Code Integrity only.
    NativeOnly,
    /// Enforced only through the OS legacy rule-collection service.
    RuleCollectionOnly,
    /// Partial enforcement (for example ADS/network/removable gaps without driver).
    Partial,
    /// Observe/audit only via ETW or event channels; cannot block before execution.
    AuditOnly,
    /// OS process mitigations only (no driver-level memory/handle guard).
    OsMitigationsOnly,
    /// Service DACL protection only (no kernel object-callback handle stripping).
    ServiceDaclOnly,
    /// Control is not enforced on this endpoint.
    None,
}

impl CapabilityLevel {
    /// Whether this capability level provides pre-execution blocking.
    #[must_use]
    pub const fn blocks_pre_execution(self) -> bool {
        matches!(
            self,
            Self::Full | Self::NativeOnly | Self::RuleCollectionOnly | Self::Partial
        )
    }
}

/// High-level protection posture label shown to operators (#113).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionLabel {
    /// Active pre-execution enforcement matching the configured strategy.
    Protected,
    /// Native Code Integrity layer is inactive under `layered` strategy;
    /// verified kernel driver remains active without native defense-in-depth.
    DegradedDriverOnly,
    /// Driver unavailable or degraded; OS-native Code Integrity remains enforcing.
    DegradedNativeOnly,
    /// Neither driver nor native enforcement is active; detect-only mode ("not protected").
    DetectOnlyNotProtected,
}

/// Category of a coexisting endpoint security product detected on the host (#113).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoexistingProductKind {
    /// Antivirus or antimalware minifilter.
    Antivirus,
    /// Endpoint detection and response (EDR) sensor or filter.
    Edr,
    /// Backup, encryption, or storage filter driver.
    StorageOrBackup,
    /// Unclassified kernel minifilter or callback owner.
    Other,
}

/// Generic, vendor-neutral description of a coexisting filter or security product (#113).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CoexistingProduct {
    /// Service or filter driver name.
    pub service_name: String,
    /// Registered minifilter altitude string, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub altitude: Option<String>,
    /// Verified Authenticode signer subject, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Classification of the coexisting component.
    pub kind: CoexistingProductKind,
    /// Whether this filter sits above Palisade's altitude or conflicts with it.
    #[serde(default)]
    pub potential_conflict: bool,
}

/// Health alerts emitted by the enforcement capability evaluator (#113).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityAlert {
    /// Kernel driver is not installed or not loaded when strategy expects it.
    DriverAbsent,
    /// Driver is present but disconnected, ABI-mismatched, or degraded.
    DriverDegraded,
    /// Native Code Integrity layer is inactive under `layered` strategy.
    NativeCiInactive,
    /// Driver failure mode `fail_safe` is currently allowing uncached images.
    FailSafeActive,
    /// Verdict timeouts exceeded the configured health alert threshold.
    VerdictTimeoutsHigh,
    /// Another minifilter or security product conflicts with Palisade's altitude/hooks.
    CoexistenceConflict,
    /// System booted in Safe Mode; recorded for next check-in (#113).
    SafeModeBoot,
    /// Safe Mode behaviour is set to `disabled` (weakens ISM-0846).
    SafeModeDisabledWarning,
    /// Opt-in `post_start_terminate` is enabled; explicitly does NOT satisfy E8 pre-execution control.
    PostStartTerminateNonCompliant,
}

/// Endpoint enforcement capability matrix computed at startup and on state transitions (#113).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnforcementCapabilities {
    /// Configured enforcement layering strategy (ADR 0002).
    pub strategy: EnforcementStrategy,
    /// Whether `palisade-driver` is installed and loaded.
    pub driver_present: bool,
    /// Whether the agent has an active `\PalisadePort` session with the driver.
    pub driver_connected: bool,
    /// Driver ABI version reported during handshake, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_abi_version: Option<u32>,
    /// Whether OS-native Code Integrity enforcement is active.
    pub native_ci_active: bool,
    /// Whether OS-native legacy rule-collection enforcement is active.
    pub native_rule_collection_active: bool,
    /// Whether ETW process/image monitoring is active.
    pub etw_active: bool,
    /// Whether the AMSI provider is active.
    pub amsi_active: bool,
    /// Whether the endpoint is currently booted in Safe Mode.
    pub safe_mode: bool,
    /// Configured Safe Mode behaviour.
    pub safe_mode_behaviour: SafeModeBehaviour,
    /// Configured driver failure mode (`fail_safe` or `fail_secure`).
    pub failure_mode: DriverFailureMode,
    /// Whether opt-in `post_start_terminate` is enabled (never a default; non-E8-compliant).
    pub post_start_terminate_opt_in: bool,
    /// Whether the native-mode antimalware engine is running (#88, #113).
    pub antimalware_engine_running: bool,
    /// Pre-execution executable blocking capability.
    pub pre_exec_exe_block: CapabilityLevel,
    /// Pre-execution library/DLL blocking capability.
    pub pre_exec_dll_block: CapabilityLevel,
    /// Kernel driver load control capability.
    pub driver_load_control: CapabilityLevel,
    /// Per-user/group rule enforcement capability.
    pub per_user_rules: CapabilityLevel,
    /// Parent/child and command-line rule enforcement capability.
    pub parent_child_cmdline_rules: CapabilityLevel,
    /// Alternate data stream, network, and removable media enforcement capability.
    pub ads_network_removable: CapabilityLevel,
    /// NTFS owner-based trust enforcement capability.
    pub owner_based_trust: CapabilityLevel,
    /// Memory protection and exploit mitigation capability.
    pub memory_protection: CapabilityLevel,
    /// Agent process/thread handle protection capability.
    pub agent_handle_protection: CapabilityLevel,
    /// High-level protection status label for console and compliance reporting.
    pub protection_label: ProtectionLabel,
    /// Policy rule IDs flagged `requires_driver` that are currently not enforced (#81, #113).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_enforced_rule_ids: Vec<String>,
    /// Coexisting filters or security products detected on the endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coexisting_products: Vec<CoexistingProduct>,
    /// Active capability health alerts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<CapabilityAlert>,
}

/// Recorded transition between two [`EnforcementCapabilities`] snapshots (#113).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilityTransitionEvent {
    /// Capabilities before the state change.
    pub before: EnforcementCapabilities,
    /// Capabilities after the state change.
    pub after: EnforcementCapabilities,
    /// Human-readable trigger for the transition.
    pub reason: String,
    /// Timestamp when the transition occurred.
    pub occurred_at: Timestamp,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn capabilities_json_round_trip() {
        let caps = EnforcementCapabilities {
            strategy: EnforcementStrategy::Layered,
            driver_present: false,
            driver_connected: false,
            driver_abi_version: None,
            native_ci_active: true,
            native_rule_collection_active: true,
            etw_active: true,
            amsi_active: true,
            safe_mode: false,
            safe_mode_behaviour: SafeModeBehaviour::NativeOnly,
            failure_mode: DriverFailureMode::FailSafe,
            post_start_terminate_opt_in: false,
            antimalware_engine_running: true,
            pre_exec_exe_block: CapabilityLevel::NativeOnly,
            pre_exec_dll_block: CapabilityLevel::NativeOnly,
            driver_load_control: CapabilityLevel::NativeOnly,
            per_user_rules: CapabilityLevel::RuleCollectionOnly,
            parent_child_cmdline_rules: CapabilityLevel::AuditOnly,
            ads_network_removable: CapabilityLevel::Partial,
            owner_based_trust: CapabilityLevel::None,
            memory_protection: CapabilityLevel::OsMitigationsOnly,
            agent_handle_protection: CapabilityLevel::ServiceDaclOnly,
            protection_label: ProtectionLabel::DegradedNativeOnly,
            not_enforced_rule_ids: vec!["rule-parent-cmd".into()],
            coexisting_products: Vec::new(),
            alerts: vec![CapabilityAlert::DriverAbsent],
        };
        let json = serde_json::to_string(&caps).unwrap();
        let parsed: EnforcementCapabilities = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, caps);
        assert!(caps.pre_exec_exe_block.blocks_pre_execution());
        assert!(!caps.parent_child_cmdline_rules.blocks_pre_execution());
    }
}
