//! Runtime enforcement capability matrix, driver-absent fallback, fail-safe/fail-secure
//! state machine, Safe Mode handling, and coexistence interop table (#113).

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{
    ABI_VERSION, DEFAULT_MAX_IN_FLIGHT, DEFAULT_VERDICT_TIMEOUT_MS, DriverFailureMode,
    EnforcementStrategy, SafeModeBehaviour, VerdictAction, check_abi_compatibility,
};
use palisade_proto::driver::{
    CapabilityAlert, CapabilityLevel, CapabilityTransitionEvent, CoexistingProduct,
    CoexistingProductKind, EnforcementCapabilities, ProtectionLabel,
};
use palisade_proto::events::Timestamp;

/// Palisade's default test minifilter altitude in FSFilter Activity Monitor (#110).
pub const PALISADE_DEFAULT_ALTITUDE: u32 = 365_100;

/// Live runtime probe snapshot used to compute [`EnforcementCapabilities`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeProbeInput {
    /// Whether `palisade-driver` is installed and loaded.
    pub driver_present: bool,
    /// Whether the agent has an active `\PalisadePort` connection to the driver.
    pub driver_connected: bool,
    /// ABI version reported by the loaded driver, if any.
    pub driver_abi_version: Option<u32>,
    /// ABI version spoken by this agent build.
    pub agent_abi_version: u32,
    /// Whether OS-native Code Integrity enforcement is active.
    pub native_ci_active: bool,
    /// Whether OS-native legacy rule-collection enforcement is active.
    pub native_rule_collection_active: bool,
    /// Whether ETW process/image monitoring is running.
    pub etw_active: bool,
    /// Whether the AMSI provider is registered and active.
    pub amsi_active: bool,
    /// Whether the OS booted in Safe Mode.
    pub safe_mode: bool,
    /// Whether the OS native antimalware engine is running (#88, #113).
    pub antimalware_engine_running: bool,
}

impl Default for RuntimeProbeInput {
    fn default() -> Self {
        Self {
            driver_present: false,
            driver_connected: false,
            driver_abi_version: None,
            agent_abi_version: ABI_VERSION,
            native_ci_active: false,
            native_rule_collection_active: false,
            etw_active: false,
            amsi_active: false,
            safe_mode: false,
            antimalware_engine_running: false,
        }
    }
}

/// Policy configuration controlling fallback, Safe Mode, and timeout alerting (#113).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityPolicyConfig {
    /// Configured enforcement layering strategy (ADR 0002).
    pub strategy: EnforcementStrategy,
    /// Behaviour when driver verdicts cannot be obtained (`fail_safe` default).
    pub failure_mode: DriverFailureMode,
    /// Safe Mode enforcement behaviour (`native_only` default).
    pub safe_mode_behaviour: SafeModeBehaviour,
    /// Opt-in post-start termination mode when neither driver nor native CI exists.
    ///
    /// Never enabled by default; explicitly flagged as non-compliant with E8 ML1.
    pub post_start_terminate_opt_in: bool,
    /// Verdict timeout budget in milliseconds (default 5000 ms).
    pub verdict_timeout_ms: u32,
    /// Maximum bounded in-flight requests before overflow fallback (default 256).
    pub max_in_flight: usize,
    /// Recent timeout count at or above which `verdict_timeouts_high` alert fires.
    pub timeout_alert_threshold: u64,
}

impl Default for CapabilityPolicyConfig {
    fn default() -> Self {
        Self {
            strategy: EnforcementStrategy::NativeOnly,
            failure_mode: DriverFailureMode::FailSafe,
            safe_mode_behaviour: SafeModeBehaviour::NativeOnly,
            post_start_terminate_opt_in: false,
            verdict_timeout_ms: DEFAULT_VERDICT_TIMEOUT_MS,
            max_in_flight: usize::try_from(DEFAULT_MAX_IN_FLIGHT).unwrap_or(256),
            timeout_alert_threshold: 5,
        }
    }
}

/// Computes the #113 [`EnforcementCapabilities`] matrix for the current host state.
#[must_use]
pub fn compute_capabilities(
    probe: &RuntimeProbeInput,
    config: &CapabilityPolicyConfig,
    driver_only_rules: &[String],
    coexisting_products: Vec<CoexistingProduct>,
    recent_timeouts: u64,
) -> EnforcementCapabilities {
    // Fail closed during handshake: driver enforcement is enabled ONLY after the
    // probe reports a compatible ABI version (never while `driver_abi_version` is `None`).
    let abi_verified_compatible = probe
        .driver_abi_version
        .is_some_and(|dv| check_abi_compatibility(dv, probe.agent_abi_version).is_compatible());

    let driver_suppressed_by_safe_mode =
        probe.safe_mode && config.safe_mode_behaviour != SafeModeBehaviour::DriverEnforce;

    let driver_effective = config.strategy.uses_driver()
        && probe.driver_present
        && probe.driver_connected
        && abi_verified_compatible
        && !driver_suppressed_by_safe_mode;

    let native_effective = config.strategy.uses_native()
        && probe.native_ci_active
        && !(probe.safe_mode && config.safe_mode_behaviour == SafeModeBehaviour::Disabled);

    let rule_collection_effective = config.strategy.uses_native()
        && probe.native_rule_collection_active
        && !(probe.safe_mode && config.safe_mode_behaviour == SafeModeBehaviour::Disabled);

    let (
        pre_exec_exe_block,
        pre_exec_dll_block,
        driver_load_control,
        per_user_rules,
        parent_child_cmdline_rules,
        ads_network_removable,
        owner_based_trust,
        memory_protection,
        agent_handle_protection,
        protection_label,
    ) = if driver_effective {
        let label = if config.strategy == EnforcementStrategy::Layered && !native_effective {
            ProtectionLabel::DegradedDriverOnly
        } else {
            ProtectionLabel::Protected
        };
        (
            CapabilityLevel::Full,
            CapabilityLevel::Full,
            if native_effective {
                CapabilityLevel::Full
            } else {
                CapabilityLevel::Partial
            },
            CapabilityLevel::Full,
            CapabilityLevel::Full,
            CapabilityLevel::Full,
            CapabilityLevel::Full,
            CapabilityLevel::Full,
            CapabilityLevel::Full,
            label,
        )
    } else if native_effective {
        let label = if config.strategy.uses_driver() {
            ProtectionLabel::DegradedNativeOnly
        } else {
            ProtectionLabel::Protected
        };
        (
            CapabilityLevel::NativeOnly,
            CapabilityLevel::NativeOnly,
            CapabilityLevel::NativeOnly,
            if rule_collection_effective {
                CapabilityLevel::RuleCollectionOnly
            } else {
                CapabilityLevel::None
            },
            if probe.etw_active {
                CapabilityLevel::AuditOnly
            } else {
                CapabilityLevel::None
            },
            CapabilityLevel::Partial,
            CapabilityLevel::None,
            CapabilityLevel::OsMitigationsOnly,
            CapabilityLevel::ServiceDaclOnly,
            label,
        )
    } else {
        (
            CapabilityLevel::None,
            CapabilityLevel::None,
            CapabilityLevel::None,
            if rule_collection_effective {
                CapabilityLevel::RuleCollectionOnly
            } else {
                CapabilityLevel::None
            },
            if probe.etw_active {
                CapabilityLevel::AuditOnly
            } else {
                CapabilityLevel::None
            },
            CapabilityLevel::None,
            CapabilityLevel::None,
            CapabilityLevel::OsMitigationsOnly,
            CapabilityLevel::ServiceDaclOnly,
            ProtectionLabel::DetectOnlyNotProtected,
        )
    };

    let not_enforced_rule_ids = if driver_effective {
        Vec::new()
    } else {
        driver_only_rules.to_vec()
    };

    let mut alerts = Vec::new();
    if config.strategy.uses_driver() && !probe.driver_present && !driver_suppressed_by_safe_mode {
        alerts.push(CapabilityAlert::DriverAbsent);
    } else if config.strategy.uses_driver()
        && probe.driver_present
        && !driver_suppressed_by_safe_mode
        && (!probe.driver_connected || !abi_verified_compatible)
    {
        alerts.push(CapabilityAlert::DriverDegraded);
        if config.failure_mode == DriverFailureMode::FailSafe {
            alerts.push(CapabilityAlert::FailSafeActive);
        }
    }
    if config.strategy == EnforcementStrategy::Layered && !native_effective {
        alerts.push(CapabilityAlert::NativeCiInactive);
    }
    if recent_timeouts >= config.timeout_alert_threshold {
        alerts.push(CapabilityAlert::VerdictTimeoutsHigh);
    }
    if coexisting_products.iter().any(|p| p.potential_conflict) {
        alerts.push(CapabilityAlert::CoexistenceConflict);
    }
    if probe.safe_mode {
        alerts.push(CapabilityAlert::SafeModeBoot);
    }
    if config.safe_mode_behaviour == SafeModeBehaviour::Disabled {
        alerts.push(CapabilityAlert::SafeModeDisabledWarning);
    }
    if config.post_start_terminate_opt_in {
        alerts.push(CapabilityAlert::PostStartTerminateNonCompliant);
    }

    EnforcementCapabilities {
        strategy: config.strategy,
        driver_present: probe.driver_present,
        driver_connected: probe.driver_connected,
        driver_abi_version: probe.driver_abi_version,
        native_ci_active: probe.native_ci_active,
        native_rule_collection_active: probe.native_rule_collection_active,
        etw_active: probe.etw_active,
        amsi_active: probe.amsi_active,
        safe_mode: probe.safe_mode,
        safe_mode_behaviour: config.safe_mode_behaviour,
        failure_mode: config.failure_mode,
        post_start_terminate_opt_in: config.post_start_terminate_opt_in,
        antimalware_engine_running: probe.antimalware_engine_running,
        pre_exec_exe_block,
        pre_exec_dll_block,
        driver_load_control,
        per_user_rules,
        parent_child_cmdline_rules,
        ads_network_removable,
        owner_based_trust,
        memory_protection,
        agent_handle_protection,
        protection_label,
        not_enforced_rule_ids,
        coexisting_products,
        alerts,
    }
}

/// Fault or degraded condition handled by [`FallbackStateMachine`] (#113).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackCondition {
    /// Early boot before the agent service has connected to `\PalisadePort`.
    BootBeforeAgentConnected,
    /// Agent did not respond within the verdict timeout budget.
    VerdictTimeout,
    /// Agent crashed or disconnected from `\PalisadePort` (watchdog recovering).
    AgentDisconnected,
    /// Driver and agent ABI versions are incompatible.
    AbiVersionMismatch {
        /// Driver ABI version.
        driver_version: u32,
        /// Agent ABI version.
        agent_version: u32,
    },
    /// In-flight request queue reached its configured capacity.
    InFlightQueueOverflow {
        /// Current in-flight request count.
        in_flight: usize,
        /// Configured ceiling.
        limit: usize,
    },
}

/// Trust context known to the driver/fallback path for an image being evaluated (#113).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageTrustContext {
    /// Image belongs to Palisade's own service/watchdog/updater binaries.
    pub is_palisade_agent_image: bool,
    /// Image is part of the OS boot-critical image set.
    pub is_os_boot_critical: bool,
    /// Image carries a valid OS-vendor signature.
    pub is_os_vendor_signed: bool,
    /// Validated, unexpired verdict from the authenticated persisted boot cache, if any.
    ///
    /// Only [`VerdictAction::Allow`] satisfies persisted boot-cache allow exemptions;
    /// cached [`VerdictAction::Deny`] or [`VerdictAction::AuditAllow`] entries never
    /// count as an allow exemption.
    pub persisted_boot_cache_action: Option<VerdictAction>,
}

impl ImageTrustContext {
    /// Returns `true` iff the persisted boot cache holds a validated [`VerdictAction::Allow`].
    #[must_use]
    pub const fn has_cached_allow(&self) -> bool {
        matches!(self.persisted_boot_cache_action, Some(VerdictAction::Allow))
    }
}

/// Fallback verdict returned during a driver failure condition (#113).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FallbackDecision {
    /// Action taken for the intercepted mapping.
    pub action: VerdictAction,
    /// Machine-readable audit tag recorded with the decision.
    pub audit_reason: &'static str,
    /// Optional health alert raised by this condition.
    pub alert: Option<CapabilityAlert>,
}

/// Operating phase of [`FallbackStateMachine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackPhase {
    /// Normal enforcement matching the configured strategy.
    Normal,
    /// `Layered` strategy lost OS-native Code Integrity; verified driver enforces alone.
    DegradedDriverOnly,
    /// Driver disconnected/degraded; operating in fail-safe pass-through.
    DegradedFailSafe,
    /// Driver disconnected/degraded; operating in fail-secure cache/OS-signed mode.
    DegradedFailSecure,
    /// Driver absent or intentionally bypassed in Safe Mode (`native_only`); OS-native CI enforces.
    NativeFallback,
    /// Neither driver fallback nor native enforcement is active; ETW detect-only.
    DetectOnly,
}

#[derive(Clone, Debug)]
struct LastProbeState {
    probe: RuntimeProbeInput,
    driver_only_rules: Vec<String>,
    coexisting: Vec<CoexistingProduct>,
}

/// Deterministic state machine managing driver-absent fallback, fail-safe/fail-secure
/// verdicts, timeout accounting, and capability transition events (#113).
#[derive(Clone, Debug)]
pub struct FallbackStateMachine {
    config: CapabilityPolicyConfig,
    phase: FallbackPhase,
    current_capabilities: Option<EnforcementCapabilities>,
    last_probe_state: Option<LastProbeState>,
    recent_timeouts: u64,
    transitions: Vec<CapabilityTransitionEvent>,
}

impl FallbackStateMachine {
    /// Creates a new state machine with `config`.
    #[must_use]
    pub fn new(config: CapabilityPolicyConfig) -> Self {
        Self {
            config,
            phase: FallbackPhase::Normal,
            current_capabilities: None,
            last_probe_state: None,
            recent_timeouts: 0,
            transitions: Vec::new(),
        }
    }

    /// Returns the active [`FallbackPhase`].
    #[must_use]
    pub const fn phase(&self) -> FallbackPhase {
        self.phase
    }

    /// Returns the latest computed [`EnforcementCapabilities`], if any.
    #[must_use]
    pub const fn capabilities(&self) -> Option<&EnforcementCapabilities> {
        self.current_capabilities.as_ref()
    }

    /// Returns all recorded capability transitions.
    #[must_use]
    pub fn transitions(&self) -> &[CapabilityTransitionEvent] {
        &self.transitions
    }

    /// Returns the count of recorded verdict timeouts.
    #[must_use]
    pub const fn recent_timeouts(&self) -> u64 {
        self.recent_timeouts
    }

    /// Recomputes capabilities from `probe` and records a [`CapabilityTransitionEvent`]
    /// whenever the capability matrix changes.
    pub fn update_state(
        &mut self,
        probe: &RuntimeProbeInput,
        driver_only_rules: &[String],
        coexisting: Vec<CoexistingProduct>,
        reason: impl Into<String>,
        now: Timestamp,
    ) -> &EnforcementCapabilities {
        let next = compute_capabilities(
            probe,
            &self.config,
            driver_only_rules,
            coexisting.clone(),
            self.recent_timeouts,
        );
        self.last_probe_state = Some(LastProbeState {
            probe: probe.clone(),
            driver_only_rules: driver_only_rules.to_vec(),
            coexisting,
        });

        let abi_verified_compatible = probe
            .driver_abi_version
            .is_some_and(|dv| check_abi_compatibility(dv, probe.agent_abi_version).is_compatible());
        let driver_suppressed_by_safe_mode =
            probe.safe_mode && self.config.safe_mode_behaviour != SafeModeBehaviour::DriverEnforce;
        let driver_effective = self.config.strategy.uses_driver()
            && probe.driver_present
            && probe.driver_connected
            && abi_verified_compatible
            && !driver_suppressed_by_safe_mode;
        let driver_fallback_active = self.config.strategy.uses_driver()
            && probe.driver_present
            && !driver_suppressed_by_safe_mode
            && !driver_effective;

        self.phase = match next.protection_label {
            ProtectionLabel::Protected => FallbackPhase::Normal,
            ProtectionLabel::DegradedDriverOnly => FallbackPhase::DegradedDriverOnly,
            ProtectionLabel::DegradedNativeOnly => {
                if driver_fallback_active {
                    match self.config.failure_mode {
                        DriverFailureMode::FailSafe => FallbackPhase::DegradedFailSafe,
                        DriverFailureMode::FailSecure => FallbackPhase::DegradedFailSecure,
                    }
                } else {
                    // Driver is absent or intentionally overridden by Safe Mode `native_only`.
                    FallbackPhase::NativeFallback
                }
            }
            ProtectionLabel::DetectOnlyNotProtected => {
                if driver_fallback_active {
                    // Driver is still loaded and executing its in-kernel failure fallback
                    // (e.g. `DriverOnly` in `FailSecure` denying untrusted images).
                    match self.config.failure_mode {
                        DriverFailureMode::FailSafe => FallbackPhase::DegradedFailSafe,
                        DriverFailureMode::FailSecure => FallbackPhase::DegradedFailSecure,
                    }
                } else {
                    FallbackPhase::DetectOnly
                }
            }
        };
        if let Some(previous) = self.current_capabilities.replace(next.clone())
            && previous != next
        {
            self.transitions.push(CapabilityTransitionEvent {
                before: previous,
                after: next,
                reason: reason.into(),
                occurred_at: now,
            });
        }
        // `current_capabilities` was just populated above.
        self.current_capabilities
            .as_ref()
            .unwrap_or_else(|| unreachable!())
    }

    fn record_driver_degradation(
        &mut self,
        reason: &'static str,
        now: Timestamp,
        mutate_probe: impl FnOnce(&mut RuntimeProbeInput),
    ) {
        if let Some(mut last) = self.last_probe_state.clone() {
            last.probe.driver_present = true;
            mutate_probe(&mut last.probe);
            let _ = self.update_state(
                &last.probe,
                &last.driver_only_rules,
                last.coexisting,
                reason,
                now,
            );
        } else {
            self.current_capabilities = None;
            self.phase = match self.config.failure_mode {
                DriverFailureMode::FailSafe => FallbackPhase::DegradedFailSafe,
                DriverFailureMode::FailSecure => FallbackPhase::DegradedFailSecure,
            };
        }
    }

    /// Evaluates one driver failure condition according to the #113 fail-safe/fail-secure table.
    ///
    /// Disconnect and ABI-mismatch transitions are recorded at `now` before per-image exemptions so
    /// phase, capability snapshots, and transitions remain accurate even when the first
    /// post-disconnect image is exempt. Palisade's own agent binaries and OS boot-critical
    /// images are always allowed so the host can never deadlock, while still propagating
    /// [`CapabilityAlert::VerdictTimeoutsHigh`] once timeout counts reach threshold.
    pub fn decide_on_failure(
        &mut self,
        condition: FallbackCondition,
        image: &ImageTrustContext,
        now: Timestamp,
    ) -> FallbackDecision {
        // Record condition-level state transitions and timeout counts BEFORE per-image
        // exemptions so an exempt first image never hides a disconnect, ABI mismatch,
        // or high-timeout threshold crossing.
        let mut timeout_alert = None;
        match condition {
            FallbackCondition::AgentDisconnected => {
                self.record_driver_degradation("agent_disconnected", now, |p| {
                    p.driver_connected = false;
                });
            }
            FallbackCondition::AbiVersionMismatch {
                driver_version,
                agent_version,
            } => {
                self.record_driver_degradation("abi_version_mismatch", now, |p| {
                    p.driver_abi_version = Some(driver_version);
                    p.agent_abi_version = agent_version;
                });
            }
            FallbackCondition::VerdictTimeout => {
                self.recent_timeouts = self.recent_timeouts.saturating_add(1);
                timeout_alert = (self.recent_timeouts >= self.config.timeout_alert_threshold)
                    .then_some(CapabilityAlert::VerdictTimeoutsHigh);
            }
            FallbackCondition::BootBeforeAgentConnected
            | FallbackCondition::InFlightQueueOverflow { .. } => {}
        }

        // Deadlock prevention (#113): always permit agent and boot-critical OS images,
        // while still propagating VerdictTimeoutsHigh when a timeout crosses threshold.
        if image.is_palisade_agent_image || image.is_os_boot_critical {
            return FallbackDecision {
                action: VerdictAction::Allow,
                audit_reason: "boot_critical_or_agent_exempt",
                alert: timeout_alert,
            };
        }

        match (condition, self.config.failure_mode) {
            (FallbackCondition::BootBeforeAgentConnected, DriverFailureMode::FailSafe) => {
                if image.has_cached_allow() {
                    FallbackDecision {
                        action: VerdictAction::Allow,
                        audit_reason: "boot_cache_hit",
                        alert: None,
                    }
                } else {
                    FallbackDecision {
                        action: VerdictAction::AuditAllow,
                        audit_reason: "boot_uncached_fail_safe",
                        alert: Some(CapabilityAlert::FailSafeActive),
                    }
                }
            }
            (FallbackCondition::BootBeforeAgentConnected, DriverFailureMode::FailSecure) => {
                if image.has_cached_allow() || image.is_os_vendor_signed {
                    FallbackDecision {
                        action: VerdictAction::Allow,
                        audit_reason: "boot_cached_or_os_signed",
                        alert: None,
                    }
                } else {
                    FallbackDecision {
                        action: VerdictAction::Deny,
                        audit_reason: "boot_uncached_fail_secure",
                        alert: None,
                    }
                }
            }
            (FallbackCondition::VerdictTimeout, mode) => match mode {
                DriverFailureMode::FailSafe => FallbackDecision {
                    action: VerdictAction::AuditAllow,
                    audit_reason: "verdict_timeout",
                    alert: timeout_alert.or(Some(CapabilityAlert::FailSafeActive)),
                },
                DriverFailureMode::FailSecure => {
                    if image.has_cached_allow() || image.is_os_vendor_signed {
                        FallbackDecision {
                            action: VerdictAction::Allow,
                            audit_reason: "verdict_timeout_cached_or_os_signed",
                            alert: timeout_alert,
                        }
                    } else {
                        FallbackDecision {
                            action: VerdictAction::Deny,
                            audit_reason: "verdict_timeout",
                            alert: timeout_alert,
                        }
                    }
                }
            },
            (FallbackCondition::AgentDisconnected, DriverFailureMode::FailSafe) => {
                FallbackDecision {
                    action: VerdictAction::AuditAllow,
                    audit_reason: "agent_disconnected_fail_safe",
                    alert: Some(CapabilityAlert::FailSafeActive),
                }
            }
            (FallbackCondition::AgentDisconnected, DriverFailureMode::FailSecure) => {
                if image.has_cached_allow() || image.is_os_vendor_signed {
                    FallbackDecision {
                        action: VerdictAction::Allow,
                        audit_reason: "agent_disconnected_cached_or_os_signed",
                        alert: Some(CapabilityAlert::DriverDegraded),
                    }
                } else {
                    FallbackDecision {
                        action: VerdictAction::Deny,
                        audit_reason: "agent_disconnected_fail_secure",
                        alert: Some(CapabilityAlert::DriverDegraded),
                    }
                }
            }
            (FallbackCondition::AbiVersionMismatch { .. }, DriverFailureMode::FailSafe) => {
                FallbackDecision {
                    action: VerdictAction::AuditAllow,
                    audit_reason: "abi_mismatch_fail_safe",
                    alert: Some(CapabilityAlert::DriverDegraded),
                }
            }
            (FallbackCondition::AbiVersionMismatch { .. }, DriverFailureMode::FailSecure) => {
                if image.has_cached_allow() || image.is_os_vendor_signed {
                    FallbackDecision {
                        action: VerdictAction::Allow,
                        audit_reason: "abi_mismatch_cached_or_os_signed",
                        alert: Some(CapabilityAlert::DriverDegraded),
                    }
                } else {
                    FallbackDecision {
                        action: VerdictAction::Deny,
                        audit_reason: "abi_mismatch_fail_secure",
                        alert: Some(CapabilityAlert::DriverDegraded),
                    }
                }
            }
            (FallbackCondition::InFlightQueueOverflow { .. }, DriverFailureMode::FailSafe) => {
                FallbackDecision {
                    action: VerdictAction::AuditAllow,
                    audit_reason: "queue_overflow_fail_safe",
                    alert: Some(CapabilityAlert::FailSafeActive),
                }
            }
            (FallbackCondition::InFlightQueueOverflow { .. }, DriverFailureMode::FailSecure) => {
                if image.has_cached_allow() || image.is_os_vendor_signed {
                    FallbackDecision {
                        action: VerdictAction::Allow,
                        audit_reason: "queue_overflow_cached_or_os_signed",
                        alert: Some(CapabilityAlert::DriverDegraded),
                    }
                } else {
                    FallbackDecision {
                        action: VerdictAction::Deny,
                        audit_reason: "queue_overflow_fail_secure",
                        alert: Some(CapabilityAlert::DriverDegraded),
                    }
                }
            }
        }
    }
}

/// One registered kernel minifilter instance reported by [`CoexistenceProbe`] (#113).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterInstance {
    /// Minifilter driver or service name.
    pub service_name: String,
    /// Altitude string (e.g. `"328010"`).
    pub altitude: String,
    /// Optional Authenticode signer subject.
    pub signer: Option<String>,
}

/// Platform-abstracted probe for enumerating coexisting minifilters and callback owners (#113).
pub trait CoexistenceProbe: Send + Sync {
    /// Enumerates loaded filesystem minifilters and their altitudes (`FltEnumerateFilters`).
    fn enumerate_filters(&self) -> Vec<FilterInstance>;
}

/// Portable safe default [`CoexistenceProbe`] returning an empty list outside live Windows probes.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullCoexistenceProbe;

impl CoexistenceProbe for NullCoexistenceProbe {
    fn enumerate_filters(&self) -> Vec<FilterInstance> {
        Vec::new()
    }
}

/// Bidirectional exclusion guidance for one coexisting security product class (#113).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InteropEntry {
    /// Generic service/filter name pattern (ASCII case-insensitive).
    pub service_name: String,
    /// Product classification.
    pub kind: CoexistingProductKind,
    /// Expected altitude range `(min, max)` if known.
    pub altitude_range: Option<(u32, u32)>,
    /// Recommended Palisade-side monitoring/interoperability exclusions.
    pub palisade_exclusions: Vec<String>,
    /// Recommended exclusions to configure in the coexisting product for Palisade.
    pub external_av_exclusions: Vec<String>,
}

/// Extensible coexistence interop table (#113).
#[derive(Clone, Debug)]
pub struct InteropTable {
    palisade_altitude: u32,
    entries: Vec<InteropEntry>,
}

impl Default for InteropTable {
    fn default() -> Self {
        Self::with_defaults(PALISADE_DEFAULT_ALTITUDE)
    }
}

impl InteropTable {
    /// Standard Palisade binaries and state directories to exclude in coexisting AV/EDR products.
    #[must_use]
    pub fn recommended_palisade_exclusions() -> Vec<String> {
        vec![
            r"%ProgramFiles%\Palisade\palisade-agent.exe".into(),
            r"%ProgramFiles%\Palisade\palisade-watchdog.exe".into(),
            r"%ProgramFiles%\Palisade\palisade-tray.exe".into(),
            r"%SystemRoot%\System32\drivers\palisade.sys".into(),
            r"%ProgramData%\Palisade\data\".into(),
        ]
    }

    /// Creates a table pre-populated with vendor-neutral coexistence profiles.
    #[must_use]
    pub fn with_defaults(palisade_altitude: u32) -> Self {
        let external = Self::recommended_palisade_exclusions();
        Self {
            palisade_altitude,
            entries: vec![
                InteropEntry {
                    service_name: "WdFilter".into(),
                    kind: CoexistingProductKind::Antivirus,
                    altitude_range: Some((320_000, 329_999)),
                    palisade_exclusions: vec![
                        r"%ProgramData%\OSAntimalware\Definition Updates\*".into(),
                    ],
                    external_av_exclusions: external.clone(),
                },
                InteropEntry {
                    service_name: "GenericEdrFilter".into(),
                    kind: CoexistingProductKind::Edr,
                    altitude_range: Some((360_000, 389_999)),
                    palisade_exclusions: vec![r"%ProgramData%\EdrSensor\Telemetry\*".into()],
                    external_av_exclusions: external.clone(),
                },
                InteropEntry {
                    service_name: "GenericBackupFilter".into(),
                    kind: CoexistingProductKind::StorageOrBackup,
                    altitude_range: Some((140_000, 149_999)),
                    palisade_exclusions: Vec::new(),
                    external_av_exclusions: external,
                },
            ],
        }
    }

    /// Adds or extends a custom coexistence interop entry.
    pub fn add_entry(&mut self, entry: InteropEntry) {
        self.entries.push(entry);
    }

    /// Classifies probed minifilters into [`CoexistingProduct`] reports, flagging
    /// any unknown or colliding filter sitting at or above Palisade's altitude.
    #[must_use]
    pub fn classify_filters(&self, filters: &[FilterInstance]) -> Vec<CoexistingProduct> {
        filters
            .iter()
            .filter(|f| !f.service_name.eq_ignore_ascii_case("palisade"))
            .map(|f| {
                let matched = self
                    .entries
                    .iter()
                    .find(|e| e.service_name.eq_ignore_ascii_case(&f.service_name));
                let parsed_alt = parse_altitude(&f.altitude);
                let kind = matched.map_or(CoexistingProductKind::Other, |e| e.kind);
                let potential_conflict = parsed_alt.is_some_and(|alt| {
                    alt == self.palisade_altitude
                        || (alt > self.palisade_altitude && matched.is_none())
                });
                CoexistingProduct {
                    service_name: f.service_name.clone(),
                    altitude: Some(f.altitude.clone()),
                    signer: f.signer.clone(),
                    kind,
                    potential_conflict,
                }
            })
            .collect()
    }
}

fn parse_altitude(altitude: &str) -> Option<u32> {
    let whole = altitude.split('.').next()?;
    whole.trim().parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use palisade_core::driver_abi::pack_abi_version;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
    }

    #[test]
    fn capability_matrix_covers_driver_present_native_only_and_detect_only() {
        let driver_rules = vec!["rule-parent-cmd".to_owned(), "rule-owner".to_owned()];

        // 1. Layered with driver connected -> full capabilities, zero gaps.
        let layered_cfg = CapabilityPolicyConfig {
            strategy: EnforcementStrategy::Layered,
            ..Default::default()
        };
        let full_probe = RuntimeProbeInput {
            driver_present: true,
            driver_connected: true,
            driver_abi_version: Some(ABI_VERSION),
            native_ci_active: true,
            native_rule_collection_active: true,
            etw_active: true,
            amsi_active: true,
            antimalware_engine_running: true,
            ..Default::default()
        };
        let caps_full = compute_capabilities(&full_probe, &layered_cfg, &driver_rules, vec![], 0);
        assert_eq!(caps_full.pre_exec_exe_block, CapabilityLevel::Full);
        assert_eq!(caps_full.parent_child_cmdline_rules, CapabilityLevel::Full);
        assert_eq!(caps_full.owner_based_trust, CapabilityLevel::Full);
        assert_eq!(caps_full.protection_label, ProtectionLabel::Protected);
        assert!(caps_full.not_enforced_rule_ids.is_empty());
        assert!(caps_full.alerts.is_empty());

        // 2. Layered with driver absent -> degrades cleanly to native column and reports gaps.
        let absent_probe = RuntimeProbeInput {
            driver_present: false,
            driver_connected: false,
            native_ci_active: true,
            native_rule_collection_active: true,
            etw_active: true,
            ..Default::default()
        };
        let caps_native =
            compute_capabilities(&absent_probe, &layered_cfg, &driver_rules, vec![], 0);
        assert_eq!(caps_native.pre_exec_exe_block, CapabilityLevel::NativeOnly);
        assert_eq!(caps_native.pre_exec_dll_block, CapabilityLevel::NativeOnly);
        assert_eq!(
            caps_native.per_user_rules,
            CapabilityLevel::RuleCollectionOnly
        );
        assert_eq!(
            caps_native.parent_child_cmdline_rules,
            CapabilityLevel::AuditOnly
        );
        assert_eq!(caps_native.owner_based_trust, CapabilityLevel::None);
        assert_eq!(
            caps_native.protection_label,
            ProtectionLabel::DegradedNativeOnly
        );
        assert_eq!(caps_native.not_enforced_rule_ids, driver_rules);
        assert!(caps_native.alerts.contains(&CapabilityAlert::DriverAbsent));

        // 3. Neither driver nor native CI -> detect-only ("not protected").
        let neither_probe = RuntimeProbeInput {
            etw_active: true,
            ..Default::default()
        };
        let opt_in_cfg = CapabilityPolicyConfig {
            strategy: EnforcementStrategy::Layered,
            post_start_terminate_opt_in: true,
            ..Default::default()
        };
        let caps_none = compute_capabilities(&neither_probe, &opt_in_cfg, &driver_rules, vec![], 0);
        assert_eq!(caps_none.pre_exec_exe_block, CapabilityLevel::None);
        assert_eq!(
            caps_none.protection_label,
            ProtectionLabel::DetectOnlyNotProtected
        );
        assert!(
            caps_none
                .alerts
                .contains(&CapabilityAlert::PostStartTerminateNonCompliant)
        );
    }

    #[test]
    fn fail_safe_and_fail_secure_handle_all_five_conditions_and_boot_critical_exemption() {
        let unknown = ImageTrustContext::default();
        let cached_allow = ImageTrustContext {
            persisted_boot_cache_action: Some(VerdictAction::Allow),
            ..Default::default()
        };
        let cached_deny = ImageTrustContext {
            persisted_boot_cache_action: Some(VerdictAction::Deny),
            ..Default::default()
        };
        let os_signed = ImageTrustContext {
            is_os_vendor_signed: true,
            ..Default::default()
        };
        let agent_img = ImageTrustContext {
            is_palisade_agent_image: true,
            ..Default::default()
        };

        // Fail-safe mode
        let mut fs = FallbackStateMachine::new(CapabilityPolicyConfig {
            strategy: EnforcementStrategy::Layered,
            failure_mode: DriverFailureMode::FailSafe,
            timeout_alert_threshold: 2,
            ..Default::default()
        });
        assert_eq!(
            fs.decide_on_failure(
                FallbackCondition::BootBeforeAgentConnected,
                &cached_allow,
                ts(100)
            )
            .action,
            VerdictAction::Allow
        );
        assert_eq!(
            fs.decide_on_failure(
                FallbackCondition::BootBeforeAgentConnected,
                &unknown,
                ts(101)
            )
            .action,
            VerdictAction::AuditAllow
        );
        assert_eq!(
            fs.decide_on_failure(FallbackCondition::VerdictTimeout, &unknown, ts(102))
                .action,
            VerdictAction::AuditAllow
        );
        let d2 = fs.decide_on_failure(FallbackCondition::VerdictTimeout, &unknown, ts(103));
        assert_eq!(d2.alert, Some(CapabilityAlert::VerdictTimeoutsHigh));
        // Exempt agent image on timeout still returns Allow AND propagates VerdictTimeoutsHigh.
        let d_exempt_to =
            fs.decide_on_failure(FallbackCondition::VerdictTimeout, &agent_img, ts(104));
        assert_eq!(d_exempt_to.action, VerdictAction::Allow);
        assert_eq!(
            d_exempt_to.alert,
            Some(CapabilityAlert::VerdictTimeoutsHigh)
        );
        assert_eq!(
            fs.decide_on_failure(FallbackCondition::AgentDisconnected, &unknown, ts(105))
                .action,
            VerdictAction::AuditAllow
        );
        assert_eq!(
            fs.decide_on_failure(
                FallbackCondition::AbiVersionMismatch {
                    driver_version: pack_abi_version(2, 0),
                    agent_version: ABI_VERSION,
                },
                &unknown,
                ts(106)
            )
            .action,
            VerdictAction::AuditAllow
        );
        assert_eq!(
            fs.decide_on_failure(
                FallbackCondition::InFlightQueueOverflow {
                    in_flight: 256,
                    limit: 256
                },
                &unknown,
                ts(107)
            )
            .action,
            VerdictAction::AuditAllow
        );

        // Fail-secure mode
        let mut fsec = FallbackStateMachine::new(CapabilityPolicyConfig {
            strategy: EnforcementStrategy::Layered,
            failure_mode: DriverFailureMode::FailSecure,
            timeout_alert_threshold: 2,
            ..Default::default()
        });
        assert_eq!(
            fsec.decide_on_failure(
                FallbackCondition::BootBeforeAgentConnected,
                &cached_allow,
                ts(200)
            )
            .action,
            VerdictAction::Allow
        );
        // Cached Deny is NEVER treated as an allow hit in fail-secure fallback.
        assert_eq!(
            fsec.decide_on_failure(
                FallbackCondition::BootBeforeAgentConnected,
                &cached_deny,
                ts(201)
            )
            .action,
            VerdictAction::Deny
        );
        assert_eq!(
            fsec.decide_on_failure(
                FallbackCondition::BootBeforeAgentConnected,
                &os_signed,
                ts(202)
            )
            .action,
            VerdictAction::Allow
        );
        assert_eq!(
            fsec.decide_on_failure(
                FallbackCondition::BootBeforeAgentConnected,
                &unknown,
                ts(203)
            )
            .action,
            VerdictAction::Deny
        );
        // Fail-secure timeout & queue overflow allow OS-signed or cached-allow images,
        // deny unknown or cached-deny images, and preserve timeout counter/alert.
        assert_eq!(
            fsec.decide_on_failure(FallbackCondition::VerdictTimeout, &os_signed, ts(204))
                .action,
            VerdictAction::Allow
        );
        let t2 = fsec.decide_on_failure(FallbackCondition::VerdictTimeout, &cached_allow, ts(205));
        assert_eq!(t2.action, VerdictAction::Allow);
        assert_eq!(t2.alert, Some(CapabilityAlert::VerdictTimeoutsHigh));
        assert_eq!(fsec.recent_timeouts(), 2);
        assert_eq!(
            fsec.decide_on_failure(FallbackCondition::VerdictTimeout, &unknown, ts(206))
                .action,
            VerdictAction::Deny
        );
        assert_eq!(
            fsec.decide_on_failure(FallbackCondition::VerdictTimeout, &cached_deny, ts(207))
                .action,
            VerdictAction::Deny
        );
        assert_eq!(
            fsec.decide_on_failure(FallbackCondition::AgentDisconnected, &unknown, ts(208))
                .action,
            VerdictAction::Deny
        );
        assert_eq!(
            fsec.decide_on_failure(
                FallbackCondition::InFlightQueueOverflow {
                    in_flight: 256,
                    limit: 256
                },
                &os_signed,
                ts(209)
            )
            .action,
            VerdictAction::Allow
        );
        assert_eq!(
            fsec.decide_on_failure(
                FallbackCondition::InFlightQueueOverflow {
                    in_flight: 256,
                    limit: 256
                },
                &cached_allow,
                ts(210)
            )
            .action,
            VerdictAction::Allow
        );
        assert_eq!(
            fsec.decide_on_failure(
                FallbackCondition::InFlightQueueOverflow {
                    in_flight: 256,
                    limit: 256
                },
                &unknown,
                ts(211)
            )
            .action,
            VerdictAction::Deny
        );
        // Agent image is ALWAYS allowed even under fail_secure.
        assert_eq!(
            fsec.decide_on_failure(FallbackCondition::AgentDisconnected, &agent_img, ts(212))
                .action,
            VerdictAction::Allow
        );
    }

    #[test]
    fn unverified_abi_layered_native_loss_disconnect_and_safe_mode_override_behaviours() {
        let driver_rules = vec!["rule-parent-cmd".to_owned()];

        // 1. Connected driver with unverified ABI (`None`) must NOT advertise Full capabilities.
        let layered_cfg = CapabilityPolicyConfig {
            strategy: EnforcementStrategy::Layered,
            safe_mode_behaviour: SafeModeBehaviour::NativeOnly,
            ..Default::default()
        };
        let handshake_probe = RuntimeProbeInput {
            driver_present: true,
            driver_connected: true,
            driver_abi_version: None,
            native_ci_active: true,
            ..Default::default()
        };
        let caps_hs =
            compute_capabilities(&handshake_probe, &layered_cfg, &driver_rules, vec![], 0);
        assert_eq!(caps_hs.pre_exec_exe_block, CapabilityLevel::NativeOnly);
        assert_eq!(
            caps_hs.protection_label,
            ProtectionLabel::DegradedNativeOnly
        );
        assert_eq!(caps_hs.not_enforced_rule_ids, driver_rules);

        // 2. Layered with active verified driver but inactive native CI reports DegradedDriverOnly.
        let no_native_probe = RuntimeProbeInput {
            driver_present: true,
            driver_connected: true,
            driver_abi_version: Some(ABI_VERSION),
            native_ci_active: false,
            ..Default::default()
        };
        let mut sm_layered = FallbackStateMachine::new(layered_cfg.clone());
        let caps_no_native = sm_layered
            .update_state(
                &no_native_probe,
                &driver_rules,
                vec![],
                "native_dropped",
                ts(10),
            )
            .clone();
        assert_eq!(
            caps_no_native.protection_label,
            ProtectionLabel::DegradedDriverOnly
        );
        assert!(
            caps_no_native
                .alerts
                .contains(&CapabilityAlert::NativeCiInactive)
        );
        assert_eq!(sm_layered.phase(), FallbackPhase::DegradedDriverOnly);

        // 3. Healthy DriverOnly with verified driver remains Protected / Normal; disconnecting in
        //    FailSecure preserves DegradedFailSecure even without native CI, and records the
        //    disconnect even when the first post-disconnect image is exempt!
        let driver_only_cfg = CapabilityPolicyConfig {
            strategy: EnforcementStrategy::DriverOnly,
            failure_mode: DriverFailureMode::FailSecure,
            ..Default::default()
        };
        let mut sm_do = FallbackStateMachine::new(driver_only_cfg);
        let caps_do = sm_do
            .update_state(&no_native_probe, &driver_rules, vec![], "startup", ts(10))
            .clone();
        assert_eq!(caps_do.protection_label, ProtectionLabel::Protected);
        assert_eq!(sm_do.phase(), FallbackPhase::Normal);

        let agent_img = ImageTrustContext {
            is_palisade_agent_image: true,
            ..Default::default()
        };
        let exempt_dec =
            sm_do.decide_on_failure(FallbackCondition::AgentDisconnected, &agent_img, ts(55));
        assert_eq!(exempt_dec.action, VerdictAction::Allow);
        assert_eq!(sm_do.phase(), FallbackPhase::DegradedFailSecure);
        assert_eq!(sm_do.transitions().len(), 1);
        assert_eq!(sm_do.transitions()[0].occurred_at, ts(55));
        assert!(!sm_do.capabilities().unwrap().driver_connected);
        assert_eq!(
            sm_do.capabilities().unwrap().not_enforced_rule_ids,
            driver_rules
        );

        // 4. Safe Mode with NativeOnly policy override while driver binary is present reports
        //    NativeFallback (not driver failure).
        let safe_mode_driver_present = RuntimeProbeInput {
            driver_present: true,
            driver_connected: false,
            native_ci_active: true,
            safe_mode: true,
            ..Default::default()
        };
        let mut sm_safe = FallbackStateMachine::new(layered_cfg);
        let caps_safe = sm_safe
            .update_state(
                &safe_mode_driver_present,
                &driver_rules,
                vec![],
                "safe_mode",
                ts(20),
            )
            .clone();
        assert_eq!(sm_safe.phase(), FallbackPhase::NativeFallback);
        assert!(!caps_safe.alerts.contains(&CapabilityAlert::DriverDegraded));
        assert!(caps_safe.alerts.contains(&CapabilityAlert::SafeModeBoot));
    }

    #[test]
    fn state_machine_records_capability_transitions_and_safe_mode_alerts() {
        let mut sm = FallbackStateMachine::new(CapabilityPolicyConfig {
            strategy: EnforcementStrategy::Layered,
            safe_mode_behaviour: SafeModeBehaviour::NativeOnly,
            ..Default::default()
        });
        let full = RuntimeProbeInput {
            driver_present: true,
            driver_connected: true,
            driver_abi_version: Some(ABI_VERSION),
            native_ci_active: true,
            ..Default::default()
        };
        sm.update_state(&full, &["r1".into()], vec![], "startup", ts(100));
        assert_eq!(sm.phase(), FallbackPhase::Normal);
        assert!(sm.transitions().is_empty());

        let safe_mode = RuntimeProbeInput {
            driver_present: false,
            driver_connected: false,
            native_ci_active: true,
            safe_mode: true,
            ..Default::default()
        };
        let caps = sm
            .update_state(
                &safe_mode,
                &["r1".into()],
                vec![],
                "safe_mode_boot",
                ts(200),
            )
            .clone();
        assert_eq!(sm.phase(), FallbackPhase::NativeFallback);
        assert!(caps.alerts.contains(&CapabilityAlert::SafeModeBoot));
        assert_eq!(sm.transitions().len(), 1);
        assert_eq!(sm.transitions()[0].reason, "safe_mode_boot");
    }

    #[test]
    fn coexistence_interop_detects_unknown_higher_altitude_filter() {
        let table = InteropTable::default();
        let filters = vec![
            FilterInstance {
                service_name: "WdFilter".into(),
                altitude: "328010".into(),
                signer: Some("OS Vendor".into()),
            },
            FilterInstance {
                service_name: "UnknownHighFilter".into(),
                altitude: "375000".into(),
                signer: Some("Third Party".into()),
            },
        ];
        let classified = table.classify_filters(&filters);
        assert_eq!(classified.len(), 2);
        assert!(!classified[0].potential_conflict);
        assert_eq!(classified[0].kind, CoexistingProductKind::Antivirus);
        assert!(classified[1].potential_conflict);
        assert_eq!(classified[1].kind, CoexistingProductKind::Other);
    }
}
