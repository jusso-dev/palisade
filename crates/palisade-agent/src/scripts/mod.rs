//! Agent-side script enforcement adapters, PowerShell lockdown planner,
//! pure-Rust AMSI inspection engine, OS script-logging applier & redactor,
//! LOLBin runtime guard, trusted-application protection guard (#182), and native ↔ agent event correlation (#93, #94, #96,
//! #97, #98, #100, #103).

#![forbid(unsafe_code)]

pub mod adapters;
pub mod amsi;
pub mod correlation;
pub mod facts_bridge;
pub mod lolbin_guard;
pub mod os_logging;
pub mod powershell;
pub mod tap_guard;

pub use adapters::{
    AdapterAction, AdapterExtraction, AdapterGuardFinding, AdapterVerdictInput, CmdAdapter,
    ControlAdapter, EnforcementSurface, GenericProcessorAdapter, GuardSeverity, HhAdapter,
    JavaAdapter, MshtaAdapter, MsiWusaAdapter, NotificationPolicy, ObfuscationFlag, PythonAdapter,
    RegistryAdapter, ScriptAdapter, ScriptAdapterRegistry, ScriptInvocation, ScriptTarget,
    TimeoutAction, TimeoutPolicy, WshAdapter,
};
pub use amsi::{
    AmsiContentNormaliser, AmsiRuleEngine, AmsiScanRequest, AmsiScanResult, AmsiScanVerdict,
    AmsiSessionAggregator, AmsiTamperFinding, AmsiTamperProbe, AmsiTamperReport,
    DotNetReflectionInspector, DotNetReflectionMethod, DotNetReflectionRequest,
    DotNetReflectionVerdict, EvasionIndicator, NormalisedAmsiContent,
};
pub use correlation::{
    AgentScriptVerdictRecord, CorrelatedScriptEvent, NativeEventRef, NativeEventSource,
    NativeScriptEvent, ScriptE8SelfTest, ScriptE8SelfTestContext, ScriptE8SelfTestReport,
    ScriptEventCorrelator, ScriptEventSeverity, ScriptSelfTestProbeResult, SelfTestPolicySource,
    SelfTestProbeStatus, SelfTestRunError,
};
pub use facts_bridge::{
    ScriptAdapterDecision, ScriptAttribution, ScriptDecisionOutcome, ScriptFactsBridge,
    TargetEvaluationVerdict, TargetIdentityOverride, build_script_evaluation_context,
    build_script_object_facts, object_type_for_script_type,
};
pub use lolbin_guard::{
    LineageTracker, LolbinExemptionError, LolbinGuardOutcome, LolbinGuardVerdict,
    LolbinPackExemption, LolbinRuntimeGuard, ProcessCreationEvent, ProcessLineageKey,
    ResolvedLineage, TrackedProcess,
};
pub use os_logging::{
    EnhancedScriptRedactor, GpoOwnershipCheck, InMemoryOsLoggingBackend, OsLoggingBackend,
    OsLoggingComplianceReport, OsLoggingEvidenceContext, OsLoggingOwnership, OsLoggingPlanner,
    PsEngineLifecycleEvent, ReassembledScriptBlock, RedactionResult, RegSettingValue,
    RegistryChange, ScriptBlockCaptureMode, ScriptBlockFragment, ScriptBlockIngestOutput,
    ScriptBlockReassembler, TranscriptionOptions, parse_ps_lifecycle_event, preg_contains_setting,
};
pub use powershell::{
    CustomSmaFinding, DowngradeSurface, EffectiveLanguageMode, InMemorySystemProbe,
    LoadedProcessModules, OptionalFeatureState, PowerShellApplyReport, PowerShellHardeningPlanner,
    PowerShellHardeningReport, PowerShellRemediationAction, ProbeFileDecision, SystemProbeBackend,
    WldpLockdownState, detect_custom_sma_hosts, evaluate_ps_policy_probe_file,
};
pub use tap_guard::TapRuntimeGuard;
