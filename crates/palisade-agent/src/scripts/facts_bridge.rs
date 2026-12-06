//! Bridge from script adapter extractions to `palisade-policy` evaluation facts
//! and structured [`ScriptAdapterDecision`] outcomes (#93, #98, #103).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use palisade_core::path::VolumeMap;
use palisade_fileid::identity::FileIdentity;
use palisade_fileid::script::jar::JarSigningState;
use palisade_policy::context::{EvaluationContext, ProcessContext, UserContext};
use palisade_policy::decision::{Outcome, ReasonCode, TraceId};
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{ControlLevel, Field, Mode, ObjectType, ScriptKind};
use palisade_policy::scripts::{
    CmdMode, EffectiveScriptMode, JavaMode, PythonMode, ScriptSettings, ScriptTypeId, TargetKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::adapters::{
    AdapterAction, AdapterExtraction, AdapterGuardFinding, AdapterVerdictInput, EnforcementSurface,
    GuardSeverity, ObfuscationFlag, ScriptAdapter, ScriptAdapterRegistry, ScriptInvocation,
    ScriptTarget, TimeoutAction, TimeoutPolicy, enforce_common,
};
use crate::facts::from_identity;

/// Full script-control event decision outcome taxonomy (#103).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptDecisionOutcome {
    /// Execution permitted by policy.
    Allowed,
    /// Execution denied prior to running any code.
    Blocked,
    /// Audit-mode observation: execution permitted, would have been blocked in enforce.
    WouldBlock,
    /// PowerShell execution permitted in Constrained Language Mode (CLM).
    Constrained,
    /// Audit-mode PowerShell observation: would have been constrained in enforce.
    WouldConstrain,
    /// Uncontrolled / unregistered script host observed.
    UncontrolledHost,
    /// User-mode fallback enforcement (`suspend + evaluate + terminate`).
    WeakEnforcement,
    /// Evaluation timed out and failed open (`timeout_allowed`).
    TimeoutAllowed,
    /// Evaluation timed out and failed closed (`timeout_blocked`).
    TimeoutBlocked,
}

impl ScriptDecisionOutcome {
    /// Returns `true` when this outcome stops execution.
    #[must_use]
    pub const fn stops_execution(self) -> bool {
        matches!(
            self,
            Self::Blocked | Self::WeakEnforcement | Self::TimeoutBlocked
        )
    }
}

/// Optional pre-resolved target identity facts supplied to [`ScriptFactsBridge`].
#[derive(Clone, Debug, Default)]
pub struct TargetIdentityOverride {
    /// Full `palisade-fileid` record for the target script file, if inspected.
    pub file_identity: Option<FileIdentity>,
    /// Explicit SHA-256 hex digest override (when `file_identity` is absent).
    pub sha256: Option<String>,
    /// Explicit verified signer publisher override (when `file_identity` is absent).
    pub signer_publisher: Option<String>,
    /// Explicit verified signer product override.
    pub signer_product: Option<String>,
    /// Explicit signer status override (defaults to `Valid` when `signer_publisher` is set).
    pub signer_status: Option<SignerStatus>,
    /// Optional PE/script `OriginalFileName`.
    pub original_filename: Option<String>,
}

/// Attribution metadata attached to a [`ScriptAdapterDecision`] (#93, #97, #103).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptAttribution {
    /// Adapter slug that processed the invocation (e.g. `wsh`, `mshta`, `python`).
    pub adapter_id: String,
    /// Matched processor ID from `ScriptRegistry`, if identified.
    pub processor_id: Option<String>,
    /// Interpreter executable path.
    pub processor_image_path: String,
    /// Interpreter on-disk filename.
    pub processor_file_name: String,
    /// Whether the interpreter was renamed relative to its `OriginalFileName`.
    pub processor_is_renamed: bool,
    /// Whether the interpreter ran outside its canonical install directories.
    pub processor_is_relocated: bool,
    /// Process ID.
    pub pid: u32,
    /// Process start timestamp in Unix milliseconds.
    pub start_time_ms: i64,
    /// User SID executing the script, if known.
    pub user_sid: Option<String>,
    /// Whether the executing user holds admin privileges.
    pub is_admin: bool,
    /// Declared parent image name, if known.
    pub parent_file_name: Option<String>,
    /// Spoof-aware creator image name, if known.
    pub creator_file_name: Option<String>,
    /// Out-of-tree logical parent image name, if known.
    pub logical_parent_file_name: Option<String>,
    /// Extracted target paths / URLs / module names.
    pub target_summaries: Vec<String>,
    /// Target SHA-256 digests observed (in target order).
    pub target_hashes: Vec<String>,
}

/// Evaluation verdict for one extracted [`ScriptTarget`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetEvaluationVerdict {
    /// Telemetry-safe target label (inline/protocol source replaced by digest summary).
    pub target: String,
    /// Script type slug evaluated.
    pub script_type: String,
    /// Target kind (`file`, `url`, `inline_code`, etc.).
    pub kind: TargetKind,
    /// Effective script mode resolved for this target's script type.
    pub effective_mode: EffectiveScriptMode,
    /// Outcome for this individual target.
    pub outcome: ScriptDecisionOutcome,
    /// `true` when the denial came from a mandatory blocklist (`ReasonCode::MandatoryDeny`).
    #[serde(default)]
    pub is_mandatory_deny: bool,
    /// Matched policy rule ID, if any.
    pub matched_rule_id: Option<String>,
    /// Matched policy rule name, if any.
    pub matched_rule_name: Option<String>,
    /// Reason text.
    pub reason: String,
}

/// Final structured decision returned by [`ScriptFactsBridge::evaluate`] (#93, #98, #103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptAdapterDecision {
    /// Overall decision outcome across all targets and adapter guards.
    pub outcome: ScriptDecisionOutcome,
    /// Concrete enforcement action for the host callback.
    pub action: AdapterAction,
    /// Primary script type slug for this invocation.
    pub script_type: String,
    /// Effective script mode applied.
    pub effective_mode: EffectiveScriptMode,
    /// Winning rule or guard identifier, if any.
    pub matched_rule_id: Option<String>,
    /// Human-readable rule or guard name, if any.
    pub matched_rule_name: Option<String>,
    /// Adapter guard findings raised during evaluation.
    pub guard_findings: Vec<AdapterGuardFinding>,
    /// Obfuscation flags detected on the command line or interpreter.
    pub obfuscation_flags: Vec<ObfuscationFlag>,
    /// Full attribution record for telemetry and audit logs.
    pub attribution: ScriptAttribution,
    /// Per-target verdicts (one per extracted script/transform/JAR target).
    pub target_verdicts: Vec<TargetEvaluationVerdict>,
    /// Whether a "second look" re-evaluation against a refreshed policy was performed (#93).
    pub second_look_performed: bool,
}

/// Maps a [`ScriptTypeId`] slug into `palisade_core::ObjectType`.
#[must_use]
pub fn object_type_for_script_type(script_type: &str) -> ObjectType {
    match script_type {
        ScriptTypeId::POWERSHELL => ObjectType::Script(ScriptKind::Powershell),
        ScriptTypeId::BATCH => ObjectType::Script(ScriptKind::Batch),
        ScriptTypeId::COMMAND => ObjectType::Script(ScriptKind::Cmd),
        ScriptTypeId::VBSCRIPT => ObjectType::Script(ScriptKind::Vbscript),
        ScriptTypeId::JSCRIPT => ObjectType::Script(ScriptKind::Jscript),
        ScriptTypeId::WSF => ObjectType::Script(ScriptKind::Wsf),
        ScriptTypeId::WINDOWS_SCRIPT_COMPONENT => ObjectType::Script(ScriptKind::Wsc),
        ScriptTypeId::PYTHON => ObjectType::Script(ScriptKind::Python),
        ScriptTypeId::JAVA_ARCHIVE => ObjectType::Script(ScriptKind::Java),
        ScriptTypeId::REGISTRY_SCRIPT => ObjectType::Script(ScriptKind::Reg),
        ScriptTypeId::WINDOWS_INSTALLER | ScriptTypeId::MSU => ObjectType::Installer,
        ScriptTypeId::COMPILED_HTML => ObjectType::CompiledHtml,
        ScriptTypeId::HTML_APPLICATION => ObjectType::HtmlApplication,
        ScriptTypeId::CONTROL_PANEL_APPLET => ObjectType::ControlPanelApplet,
        _ => ObjectType::Script(ScriptKind::Other),
    }
}

/// Converts a [`ScriptTarget`] plus optional identity/volume info into a
/// `(ObjectType, ObjectFacts)` pair ready for `palisade-policy` evaluation.
#[must_use]
pub fn build_script_object_facts(
    target: &ScriptTarget,
    identity: Option<&TargetIdentityOverride>,
    volumes: &VolumeMap,
) -> (ObjectType, ObjectFacts) {
    let object_type = if matches!(
        target.kind,
        TargetKind::InlineCode | TargetKind::ProtocolScript | TargetKind::Stdin
    ) {
        ObjectType::Command
    } else {
        object_type_for_script_type(&target.script_type)
    };

    let mut facts = if let Some(fi) = identity.and_then(|i| i.file_identity.as_ref()) {
        from_identity(fi, volumes).facts
    } else {
        ObjectFacts::new()
    };

    // Populate path fact if not already set from `FileIdentity`.
    if facts.path.is_none()
        && let Some(p) = target.resolved_path.as_ref().or(target.path.as_ref())
    {
        facts = facts.with_path(PathFact::new(p, volumes));
    }

    // Populate SHA-256 hash ONLY when `FileIdentity` did not already supply an inspected digest
    // (preserving authoritative inspected file identity over fallback overrides).
    if facts.get(Field::HashSha256).is_none()
        && let Some(sha) = identity
            .and_then(|i| i.sha256.as_deref())
            .or(target.content_hash.as_deref())
    {
        facts.set(Field::HashSha256, sha);
    }

    if facts.get(Field::MetaOriginalFilename).is_none()
        && let Some(orig) = identity.and_then(|i| i.original_filename.as_deref())
    {
        facts.set(Field::MetaOriginalFilename, orig);
    }

    // Populate signers from JAR PKCS#7 report if present and `facts.signers` is not already set.
    // Note: `JarSignerStatus::Valid` verifies PKCS#7 signature and manifest/entry digest integrity,
    // NOT certificate-chain trust against an OS root store. Keep archive integrity separate from
    // signer trust by emitting `SignerStatus::UntrustedRoot` unless chain trust was verified.
    if facts.signers.is_none()
        && let Some(ref jar) = target.jar_report
    {
        let mut jar_signers = Vec::new();
        for s in &jar.signers {
            let mut sf = SignerFact::new(SignerStatus::UntrustedRoot, SignatureSource::Embedded);
            if let Some(ref cert) = s.signer_cert {
                sf.publisher = Some(cert.subject.to_string());
                sf.issuer = Some(cert.issuer.to_string());
                sf.leaf_thumbprint_sha256 = Some(cert.sha256_thumbprint.to_string());
            }
            jar_signers.push(sf);
        }
        facts = facts.with_signers(jar_signers);
    }

    // Populate explicit signer override when provided.
    if facts.signers.is_none()
        && let Some(id) = identity
        && let Some(ref pub_name) = id.signer_publisher
    {
        let status = id.signer_status.unwrap_or(SignerStatus::Valid);
        let mut sf = SignerFact::new(status, SignatureSource::Embedded);
        sf.publisher = Some(pub_name.clone());
        facts = facts.with_signers(vec![sf]);
        if let Some(ref prod) = id.signer_product {
            facts.set(Field::MetaProductName, prod);
        }
    }

    (object_type, facts)
}

/// Converts a [`ScriptInvocation`] into a `palisade_policy::context::EvaluationContext`
/// carrying normalised command-line args, canonical parameters, decoded payloads,
/// user token state, and full parent/grandparent/creator/logical-parent lineage.
#[must_use]
pub fn build_script_evaluation_context(invocation: &ScriptInvocation) -> EvaluationContext {
    let image_hint = invocation
        .original_filename
        .as_deref()
        .or(Some(invocation.effective_file_name()));
    let mut process =
        ProcessContext::with_command_line_for_image(&invocation.command_line, image_hint);
    process.parent = invocation.parent.clone();
    process.grandparent = invocation.grandparent.clone();
    process.creator = invocation.creator.clone();
    process.logical_parent = invocation.logical_parent.clone();
    process.ancestors = invocation.ancestors.clone();

    let user = UserContext {
        sid: invocation.user_sid.clone(),
        account_name: invocation.user_account_name.clone(),
        groups: invocation.user_groups.clone(),
        is_admin: Some(invocation.is_admin),
        is_elevated: Some(invocation.is_elevated),
        ..UserContext::default()
    };

    EvaluationContext {
        user,
        process,
        ..EvaluationContext::default()
    }
}

/// End-to-end agent bridge connecting [`ScriptAdapterRegistry`] to a compiled
/// `palisade_policy::evaluate::Evaluator` (#93, #98).
#[derive(Debug)]
pub struct ScriptFactsBridge {
    adapters: ScriptAdapterRegistry,
    surface: EnforcementSurface,
    timeout: TimeoutPolicy,
}

impl ScriptFactsBridge {
    /// Creates a new bridge with the built-in adapter registry, kernel pre-create surface,
    /// and default 2,000 ms fail-closed timeout policy.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            adapters: ScriptAdapterRegistry::builtin(),
            surface: EnforcementSurface::KernelPreCreate,
            timeout: TimeoutPolicy::default(),
        }
    }

    /// Creates a bridge with a custom [`ScriptAdapterRegistry`].
    #[must_use]
    pub fn with_registry(adapters: ScriptAdapterRegistry) -> Self {
        Self {
            adapters,
            surface: EnforcementSurface::KernelPreCreate,
            timeout: TimeoutPolicy::default(),
        }
    }

    /// Configures the active [`EnforcementSurface`].
    #[must_use]
    pub const fn with_surface(mut self, surface: EnforcementSurface) -> Self {
        self.surface = surface;
        self
    }

    /// Configures the [`TimeoutPolicy`].
    #[must_use]
    pub const fn with_timeout(mut self, timeout: TimeoutPolicy) -> Self {
        self.timeout = timeout;
        self
    }

    /// Evaluates a timeout condition according to `effective_mode` and [`TimeoutPolicy`] (#93).
    #[must_use]
    pub fn decide_timeout(
        &self,
        invocation: &ScriptInvocation,
        script_type: &str,
        effective_mode: EffectiveScriptMode,
    ) -> ScriptAdapterDecision {
        let fail_closed = effective_mode == EffectiveScriptMode::Enforce
            && self.timeout.on_timeout == TimeoutAction::FailClosed;
        let (outcome, action) = if fail_closed {
            let reason = format!(
                "Script evaluation exceeded {} ms timeout budget (fail-closed).",
                self.timeout.timeout_ms
            );
            (
                ScriptDecisionOutcome::TimeoutBlocked,
                enforce_common(
                    AdapterVerdictInput::Deny {
                        rule_id: Some("script.evaluation_timeout".to_owned()),
                        reason,
                        custom_message: None,
                    },
                    effective_mode,
                    self.surface,
                ),
            )
        } else {
            (ScriptDecisionOutcome::TimeoutAllowed, AdapterAction::Allow)
        };
        ScriptAdapterDecision {
            outcome,
            action,
            script_type: script_type.to_owned(),
            effective_mode,
            matched_rule_id: Some("script.evaluation_timeout".to_owned()),
            matched_rule_name: Some("Script evaluation timeout".to_owned()),
            guard_findings: Vec::new(),
            obfuscation_flags: Vec::new(),
            attribution: ScriptAttribution {
                adapter_id: "timeout".to_owned(),
                processor_id: None,
                processor_image_path: invocation.image_path.clone(),
                processor_file_name: invocation.effective_file_name().to_owned(),
                processor_is_renamed: false,
                processor_is_relocated: false,
                pid: invocation.pid,
                start_time_ms: invocation.start_time_ms,
                user_sid: invocation.user_sid.clone(),
                is_admin: invocation.is_admin,
                parent_file_name: invocation.parent.file_name.clone(),
                creator_file_name: invocation.creator.file_name.clone(),
                logical_parent_file_name: invocation.logical_parent.file_name.clone(),
                target_summaries: Vec::new(),
                target_hashes: Vec::new(),
            },
            target_verdicts: Vec::new(),
            second_look_performed: false,
        }
    }

    /// Evaluates `invocation` against `evaluator`, `settings`, and `device_state`.
    ///
    /// If `second_look` is provided and the initial evaluation yields a non-mandatory
    /// deny, the bridge invokes `second_look` once to fetch a freshest policy evaluator
    /// and re-evaluates before returning a final deny (#93).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate<'a>(
        &self,
        invocation: &ScriptInvocation,
        target_identities: &BTreeMap<String, TargetIdentityOverride>,
        settings: &ScriptSettings,
        evaluator: &Evaluator<'_>,
        variables: &PathVariables,
        volumes: &VolumeMap,
        device_state: &DeviceState,
        trace_id: TraceId,
        second_look: Option<&'a dyn Fn() -> Option<&'a Evaluator<'a>>>,
    ) -> ScriptAdapterDecision {
        let Some((adapter, proc_match)) = self.adapters.resolve(invocation) else {
            return ScriptAdapterDecision {
                outcome: ScriptDecisionOutcome::UncontrolledHost,
                action: AdapterAction::Allow,
                script_type: "unknown".to_owned(),
                effective_mode: EffectiveScriptMode::Disabled,
                matched_rule_id: None,
                matched_rule_name: None,
                guard_findings: Vec::new(),
                obfuscation_flags: Vec::new(),
                attribution: ScriptAttribution {
                    adapter_id: "uncontrolled".to_owned(),
                    processor_id: None,
                    processor_image_path: invocation.image_path.clone(),
                    processor_file_name: invocation.effective_file_name().to_owned(),
                    processor_is_renamed: false,
                    processor_is_relocated: false,
                    pid: invocation.pid,
                    start_time_ms: invocation.start_time_ms,
                    user_sid: invocation.user_sid.clone(),
                    is_admin: invocation.is_admin,
                    parent_file_name: invocation.parent.file_name.clone(),
                    creator_file_name: invocation.creator.file_name.clone(),
                    logical_parent_file_name: invocation.logical_parent.file_name.clone(),
                    target_summaries: Vec::new(),
                    target_hashes: Vec::new(),
                },
                target_verdicts: Vec::new(),
                second_look_performed: false,
            };
        };

        let started = Instant::now();
        let deadline = self.timeout.duration();

        let extraction = adapter.extract(invocation, proc_match);
        let mut base_guard_findings =
            adapter.evaluate_policy_guards(invocation, &extraction, settings);
        sanitize_guard_reasons(&mut base_guard_findings, &extraction.targets);

        let primary_type = extraction.targets.first().map_or_else(
            || adapter.default_script_type().to_owned(),
            |t| t.script_type.clone(),
        );
        let effective_mode = resolve_mode(settings, &primary_type);
        let timeout_effective_mode =
            strictest_affected_mode(settings, &primary_type, &extraction.targets);

        let context = build_script_evaluation_context(invocation);

        let mut active_evaluator = evaluator;
        let mut second_look_performed = false;
        let mut guard_findings = base_guard_findings.clone();
        apply_java_signed_only_hash_exemption(
            &mut guard_findings,
            &extraction,
            settings,
            active_evaluator,
            variables,
            &context,
            device_state,
            trace_id,
        );

        let attribution = ScriptAttribution {
            adapter_id: extraction.adapter_id.clone(),
            processor_id: extraction
                .processor_match
                .as_ref()
                .map(|m| m.processor_id.clone()),
            processor_image_path: invocation.image_path.clone(),
            processor_file_name: invocation.effective_file_name().to_owned(),
            processor_is_renamed: extraction
                .processor_match
                .as_ref()
                .is_some_and(|m| m.is_renamed),
            processor_is_relocated: extraction
                .processor_match
                .as_ref()
                .is_some_and(|m| m.is_relocated),
            pid: invocation.pid,
            start_time_ms: invocation.start_time_ms,
            user_sid: invocation.user_sid.clone(),
            is_admin: invocation.is_admin,
            parent_file_name: invocation.parent.file_name.clone(),
            creator_file_name: invocation.creator.file_name.clone(),
            logical_parent_file_name: invocation.logical_parent.file_name.clone(),
            target_summaries: extraction
                .targets
                .iter()
                .map(telemetry_target_label)
                .collect(),
            target_hashes: extraction
                .targets
                .iter()
                .filter_map(|t| t.content_hash.clone())
                .collect(),
        };

        let obfuscation_flags: Vec<ObfuscationFlag> =
            extraction.obfuscation_flags.iter().copied().collect();

        // Evaluate EVERY guard finding's effective mode so an audit-mode guard never hides
        // an enforcing guard or skips target enforcement.
        let (mut strongest_stopping_guard, mut audit_guard_candidate) =
            classify_guards(adapter.as_ref(), &guard_findings, settings, self.surface);

        // Mandatory stopping guards deny immediately; non-mandatory stopping guards
        // (such as policy-dependent `java.unsigned_or_invalid_jar`) get a second-look
        // policy refresh first so newly approved hashes can take effect.
        if let Some((is_mandatory, _, _, _)) = strongest_stopping_guard
            && !is_mandatory
            && let Some(refresh_fn) = second_look
        {
            let refreshed_eval = refresh_fn();
            if started.elapsed() >= deadline {
                return self.decide_timeout(invocation, &primary_type, timeout_effective_mode);
            }
            if let Some(fresh_eval) = refreshed_eval {
                second_look_performed = true;
                active_evaluator = fresh_eval;
                guard_findings = base_guard_findings.clone();
                apply_java_signed_only_hash_exemption(
                    &mut guard_findings,
                    &extraction,
                    settings,
                    active_evaluator,
                    variables,
                    &context,
                    device_state,
                    trace_id,
                );
                let reclassified =
                    classify_guards(adapter.as_ref(), &guard_findings, settings, self.surface);
                strongest_stopping_guard = reclassified.0;
                audit_guard_candidate = reclassified.1;
            }
        }

        if let Some((_, guard_idx, guard_mode, action)) = strongest_stopping_guard {
            let guard = &guard_findings[guard_idx];
            let outcome = outcome_from_action(&action);
            let script_type = guard.script_type.clone();
            let guard_id = guard.guard_id.clone();
            let guard_reason = guard.reason.clone();
            return ScriptAdapterDecision {
                outcome,
                action,
                script_type,
                effective_mode: guard_mode,
                matched_rule_id: Some(guard_id),
                matched_rule_name: Some(guard_reason),
                guard_findings,
                obfuscation_flags,
                attribution,
                target_verdicts: Vec::new(),
                second_look_performed,
            };
        }

        if started.elapsed() >= deadline {
            return self.decide_timeout(invocation, &primary_type, timeout_effective_mode);
        }

        let Ok(mut target_verdicts) = evaluate_targets(
            &extraction.targets,
            target_identities,
            settings,
            active_evaluator,
            variables,
            volumes,
            &context,
            device_state,
            trace_id,
            started,
            deadline,
        ) else {
            return self.decide_timeout(invocation, &primary_type, timeout_effective_mode);
        };

        // Only a mandatory verdict that actually STOPS execution suppresses second-look
        // refresh; an Audit-mode mandatory hit (`WouldBlock`) must not suppress refresh
        // for an ordinary Enforce deny.
        let has_mandatory_blocking_deny = target_verdicts
            .iter()
            .any(|v| v.is_mandatory_deny && v.outcome.stops_execution());
        let has_ordinary_deny = !has_mandatory_blocking_deny
            && target_verdicts.iter().any(|v| {
                matches!(
                    v.outcome,
                    ScriptDecisionOutcome::Blocked | ScriptDecisionOutcome::WouldBlock
                )
            });
        if !second_look_performed
            && has_ordinary_deny
            && let Some(refresh_fn) = second_look
        {
            let refreshed_eval = refresh_fn();
            if started.elapsed() >= deadline {
                return self.decide_timeout(invocation, &primary_type, timeout_effective_mode);
            }
            if let Some(fresh_eval) = refreshed_eval {
                second_look_performed = true;
                // Recompute policy-dependent guard exemptions against the SAME refreshed
                // evaluator snapshot before replacing target verdicts.
                guard_findings = base_guard_findings;
                apply_java_signed_only_hash_exemption(
                    &mut guard_findings,
                    &extraction,
                    settings,
                    fresh_eval,
                    variables,
                    &context,
                    device_state,
                    trace_id,
                );
                let (refreshed_stop, refreshed_audit) =
                    classify_guards(adapter.as_ref(), &guard_findings, settings, self.surface);
                audit_guard_candidate = refreshed_audit;
                if let Some((_, guard_idx, guard_mode, action)) = refreshed_stop {
                    let guard = &guard_findings[guard_idx];
                    let outcome = outcome_from_action(&action);
                    let script_type = guard.script_type.clone();
                    let guard_id = guard.guard_id.clone();
                    let guard_reason = guard.reason.clone();
                    return ScriptAdapterDecision {
                        outcome,
                        action,
                        script_type,
                        effective_mode: guard_mode,
                        matched_rule_id: Some(guard_id),
                        matched_rule_name: Some(guard_reason),
                        guard_findings,
                        obfuscation_flags,
                        attribution,
                        target_verdicts: Vec::new(),
                        second_look_performed,
                    };
                }

                let Ok(refreshed) = evaluate_targets(
                    &extraction.targets,
                    target_identities,
                    settings,
                    fresh_eval,
                    variables,
                    volumes,
                    &context,
                    device_state,
                    trace_id,
                    started,
                    deadline,
                ) else {
                    return self.decide_timeout(invocation, &primary_type, timeout_effective_mode);
                };
                target_verdicts = refreshed;
            }
        }

        // Worst verdict across all targets wins (e.g. an unapproved .mst transform blocks
        // even if the base .msi is allowed, #98).
        if let Some(blocking) = target_verdicts
            .iter()
            .find(|v| v.outcome == ScriptDecisionOutcome::Blocked)
        {
            let action = adapter.enforce(
                AdapterVerdictInput::Deny {
                    rule_id: blocking.matched_rule_id.clone(),
                    reason: blocking.reason.clone(),
                    custom_message: None,
                },
                blocking.effective_mode,
                self.surface,
            );
            let outcome = outcome_from_action(&action);
            return ScriptAdapterDecision {
                outcome,
                action,
                script_type: blocking.script_type.clone(),
                effective_mode: blocking.effective_mode,
                matched_rule_id: blocking.matched_rule_id.clone(),
                matched_rule_name: blocking.matched_rule_name.clone(),
                guard_findings,
                obfuscation_flags,
                attribution,
                target_verdicts,
                second_look_performed,
            };
        }

        // No stopping target verdict: honor any audit-mode guard candidate before target audit.
        if let Some((guard_idx, guard_mode, action)) = audit_guard_candidate {
            let guard = &guard_findings[guard_idx];
            let script_type = guard.script_type.clone();
            let guard_id = guard.guard_id.clone();
            let guard_reason = guard.reason.clone();
            return ScriptAdapterDecision {
                outcome: ScriptDecisionOutcome::WouldBlock,
                action,
                script_type,
                effective_mode: guard_mode,
                matched_rule_id: Some(guard_id),
                matched_rule_name: Some(guard_reason),
                guard_findings,
                obfuscation_flags,
                attribution,
                target_verdicts,
                second_look_performed,
            };
        }

        if let Some(would_block) = target_verdicts
            .iter()
            .find(|v| v.outcome == ScriptDecisionOutcome::WouldBlock)
        {
            let action = AdapterAction::AuditWouldBlock {
                rule_id: would_block.matched_rule_id.clone(),
                reason: would_block.reason.clone(),
            };
            return ScriptAdapterDecision {
                outcome: ScriptDecisionOutcome::WouldBlock,
                action,
                script_type: would_block.script_type.clone(),
                effective_mode: would_block.effective_mode,
                matched_rule_id: would_block.matched_rule_id.clone(),
                matched_rule_name: would_block.matched_rule_name.clone(),
                guard_findings,
                obfuscation_flags,
                attribution,
                target_verdicts,
                second_look_performed,
            };
        }

        let first_rule_id = target_verdicts
            .first()
            .and_then(|v| v.matched_rule_id.clone());
        let first_rule_name = target_verdicts
            .first()
            .and_then(|v| v.matched_rule_name.clone());

        ScriptAdapterDecision {
            outcome: ScriptDecisionOutcome::Allowed,
            action: AdapterAction::Allow,
            script_type: primary_type,
            effective_mode,
            matched_rule_id: first_rule_id,
            matched_rule_name: first_rule_name,
            guard_findings,
            obfuscation_flags,
            attribution,
            target_verdicts,
            second_look_performed,
        }
    }
}

type StoppingGuardHit = (bool, usize, EffectiveScriptMode, AdapterAction);
type AuditGuardHit = (usize, EffectiveScriptMode, AdapterAction);

fn classify_guards(
    adapter: &dyn ScriptAdapter,
    guard_findings: &[AdapterGuardFinding],
    settings: &ScriptSettings,
    surface: EnforcementSurface,
) -> (Option<StoppingGuardHit>, Option<AuditGuardHit>) {
    let mut strongest_stopping: Option<StoppingGuardHit> = None;
    let mut audit_candidate: Option<AuditGuardHit> = None;

    for (idx, guard) in guard_findings.iter().enumerate() {
        let guard_mode = resolve_mode(settings, &guard.script_type);
        let action = adapter.enforce(
            AdapterVerdictInput::Deny {
                rule_id: Some(guard.guard_id.clone()),
                reason: guard.reason.clone(),
                custom_message: None,
            },
            guard_mode,
            surface,
        );
        let outcome = outcome_from_action(&action);
        if outcome.stops_execution() {
            let replace = match &strongest_stopping {
                None => true,
                Some((prev_mandatory, _, _, _)) => !prev_mandatory && guard.mandatory_block,
            };
            if replace {
                strongest_stopping = Some((guard.mandatory_block, idx, guard_mode, action));
            }
        } else if outcome == ScriptDecisionOutcome::WouldBlock && audit_candidate.is_none() {
            audit_candidate = Some((idx, guard_mode, action));
        }
    }
    (strongest_stopping, audit_candidate)
}

/// Removes `java.unsigned_or_invalid_jar` in `JavaMode::SignedOnly` ONLY when every
/// `.jar` target that failed signature verification has an explicit affirmative
/// hash-based `Allow` approval for its supplied SHA-256 digest (#98).
///
/// Validly signed JARs satisfy `SignedOnly` without requiring a hash exception.
/// Catch-all allows, audit-mode denies, `AllowedAudit`, and `AllowedOverride`
/// NEVER qualify as an explicit hash approval.
#[allow(clippy::too_many_arguments)]
fn apply_java_signed_only_hash_exemption(
    guard_findings: &mut Vec<AdapterGuardFinding>,
    extraction: &AdapterExtraction,
    settings: &ScriptSettings,
    evaluator: &Evaluator<'_>,
    variables: &PathVariables,
    context: &EvaluationContext,
    device_state: &DeviceState,
    trace_id: TraceId,
) {
    if settings.java.mode != JavaMode::SignedOnly
        || !guard_findings
            .iter()
            .any(|g| g.guard_id == "java.unsigned_or_invalid_jar")
    {
        return;
    }

    let enforce_state = DeviceState {
        mode: Mode::Enforce,
        connectivity: device_state.connectivity,
        session: None,
        lockdown: device_state.lockdown,
    };

    let all_unsigned_jars_explicitly_hash_allowed = extraction
        .targets
        .iter()
        .filter(|t| {
            t.kind == TargetKind::File
                && (t
                    .resolved_path
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().ends_with(".jar"))
                    || t.raw.to_ascii_lowercase().ends_with(".jar"))
        })
        // Validly signed JARs already satisfy SignedOnly without a hash rule.
        .filter(|t| {
            !t.jar_report
                .as_ref()
                .is_some_and(|r| r.signing_state == JarSigningState::Valid)
        })
        .all(|t| {
            let Some(sha) = t.content_hash.as_deref() else {
                return false;
            };
            is_explicit_hash_allow(evaluator, sha, variables, context, &enforce_state, trace_id)
        });

    if all_unsigned_jars_explicitly_hash_allowed {
        guard_findings.retain(|g| g.guard_id != "java.unsigned_or_invalid_jar");
    }
}

/// Verifies that `evaluator` returns an enforced `Outcome::Allowed` via
/// `ReasonCode::ExplicitAllow` specifically for `sha`, and that the same rule does
/// NOT match a distinct digest (blocking catch-all `Allow` bypasses).
fn is_explicit_hash_allow(
    evaluator: &Evaluator<'_>,
    sha: &str,
    variables: &PathVariables,
    context: &EvaluationContext,
    enforce_state: &DeviceState,
    trace_id: TraceId,
) -> bool {
    let hash_only_facts = ObjectFacts::new().with(Field::HashSha256, sha);
    let subj = Subject {
        object_type: ObjectType::Script(ScriptKind::Java),
        facts: &hash_only_facts,
        variables,
        context,
    };
    let Some(dec) = evaluator.evaluate_in(&subj, enforce_state, trace_id) else {
        return false;
    };
    if dec.outcome() != Outcome::Allowed || dec.reason_code() != ReasonCode::ExplicitAllow {
        return false;
    }
    let Some(matched_rule) = dec.matched_rule() else {
        return false;
    };

    // Differential check: flip the first hex nibble of `sha` and verify the same
    // rule does NOT match an unrelated digest (rejects catch-all or context-only allows).
    let mut alt_sha = String::with_capacity(sha.len());
    let mut chars = sha.chars();
    if let Some(first) = chars.next() {
        alt_sha.push(if first == '0' { '1' } else { '0' });
        alt_sha.push_str(chars.as_str());
    } else {
        return false;
    }
    let alt_facts = ObjectFacts::new().with(Field::HashSha256, &alt_sha);
    let alt_subj = Subject {
        object_type: ObjectType::Script(ScriptKind::Java),
        facts: &alt_facts,
        variables,
        context,
    };
    if let Some(alt_dec) = evaluator.evaluate_in(&alt_subj, enforce_state, trace_id)
        && alt_dec.outcome() == Outcome::Allowed
        && alt_dec.matched_rule() == Some(matched_rule)
    {
        return false;
    }
    true
}

fn strictest_affected_mode(
    settings: &ScriptSettings,
    primary_type: &str,
    targets: &[ScriptTarget],
) -> EffectiveScriptMode {
    let mut strictest = resolve_mode(settings, primary_type);
    for t in targets {
        let m = resolve_mode(settings, &t.script_type);
        if mode_rank(m) > mode_rank(strictest) {
            strictest = m;
        }
    }
    strictest
}

const fn mode_rank(m: EffectiveScriptMode) -> u8 {
    match m {
        EffectiveScriptMode::Disabled => 0,
        EffectiveScriptMode::Audit => 1,
        EffectiveScriptMode::Enforce => 2,
    }
}

fn sanitize_guard_reasons(guards: &mut [AdapterGuardFinding], targets: &[ScriptTarget]) {
    let replacements: Vec<(&str, String)> = targets
        .iter()
        .filter(|t| {
            matches!(
                t.kind,
                TargetKind::InlineCode | TargetKind::ProtocolScript | TargetKind::Url
            ) && !t.raw.is_empty()
        })
        .map(|t| (t.raw.as_str(), telemetry_target_label(t)))
        .collect();
    if replacements.is_empty() {
        return;
    }
    for guard in guards {
        for (raw, safe) in &replacements {
            if guard.reason.contains(raw) {
                guard.reason = guard.reason.replace(raw, safe);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_targets(
    targets: &[ScriptTarget],
    target_identities: &BTreeMap<String, TargetIdentityOverride>,
    settings: &ScriptSettings,
    evaluator: &Evaluator<'_>,
    variables: &PathVariables,
    volumes: &VolumeMap,
    context: &EvaluationContext,
    device_state: &DeviceState,
    trace_id: TraceId,
    started: Instant,
    deadline: Duration,
) -> Result<Vec<TargetEvaluationVerdict>, ()> {
    let mut verdicts = Vec::with_capacity(targets.len());
    for target in targets {
        if started.elapsed() >= deadline {
            return Err(());
        }
        let label = telemetry_target_label(target);
        let eff = resolve_mode(settings, &target.script_type);
        if eff == EffectiveScriptMode::Disabled {
            verdicts.push(TargetEvaluationVerdict {
                target: label,
                script_type: target.script_type.clone(),
                kind: target.kind,
                effective_mode: eff,
                outcome: ScriptDecisionOutcome::Allowed,
                is_mandatory_deny: false,
                matched_rule_id: None,
                matched_rule_name: None,
                reason: "Script type enforcement mode is disabled.".to_owned(),
            });
            continue;
        }

        let identity = lookup_identity(target_identities, target);
        let (object_type, facts) = build_script_object_facts(target, identity, volumes);
        let subject = Subject {
            object_type,
            facts: &facts,
            variables,
            context,
        };
        let decision_opt = evaluator.evaluate_in(&subject, device_state, trace_id);
        let Some(decision) = decision_opt else {
            verdicts.push(TargetEvaluationVerdict {
                target: label,
                script_type: target.script_type.clone(),
                kind: target.kind,
                effective_mode: eff,
                outcome: ScriptDecisionOutcome::Allowed,
                is_mandatory_deny: false,
                matched_rule_id: None,
                matched_rule_name: None,
                reason: "Policy engine returned no decision (disabled mode).".to_owned(),
            });
            continue;
        };

        let matched_rule_id = decision.matched_rule().map(|r| r.rule_id.to_string());
        let matched_rule_name = decision
            .matched_rule()
            .and_then(|r| r.display_id.as_ref().map(ToString::to_string));
        let is_mandatory_deny = decision.reason_code() == ReasonCode::MandatoryDeny;
        let stops = decision.outcome().stops()
            || (decision.outcome() == Outcome::AllowedAudit && decision.would_have_been().stops());

        let (outcome, reason) = if stops {
            match eff {
                EffectiveScriptMode::Enforce if decision.outcome().stops() => (
                    ScriptDecisionOutcome::Blocked,
                    format!(
                        "Script target `{label}` denied by policy ({:?}).",
                        decision.reason_code()
                    ),
                ),
                EffectiveScriptMode::Enforce => (
                    ScriptDecisionOutcome::WouldBlock,
                    format!(
                        "Script target `{label}` audited as would-block ({:?}).",
                        decision.reason_code()
                    ),
                ),
                EffectiveScriptMode::Audit => (
                    ScriptDecisionOutcome::WouldBlock,
                    format!(
                        "Script target `{label}` would be blocked when `{}` moves to enforce.",
                        target.script_type
                    ),
                ),
                EffectiveScriptMode::Disabled => (
                    ScriptDecisionOutcome::Allowed,
                    "Script type enforcement mode is disabled.".to_owned(),
                ),
            }
        } else {
            (
                ScriptDecisionOutcome::Allowed,
                format!("Script target `{label}` allowed by policy."),
            )
        };

        verdicts.push(TargetEvaluationVerdict {
            target: label,
            script_type: target.script_type.clone(),
            kind: target.kind,
            effective_mode: eff,
            outcome,
            is_mandatory_deny,
            matched_rule_id,
            matched_rule_name,
            reason,
        });
    }
    Ok(verdicts)
}

fn telemetry_target_label(target: &ScriptTarget) -> String {
    match target.kind {
        TargetKind::InlineCode => {
            format!(
                "[inline_code:sha256:{}]",
                sha256_prefix8(target.raw.as_bytes())
            )
        }
        TargetKind::ProtocolScript => format!(
            "[protocol_script:sha256:{}]",
            sha256_prefix8(target.raw.as_bytes())
        ),
        TargetKind::Url => sanitize_url_for_telemetry(&target.raw),
        _ => target.raw.clone(),
    }
}

/// Strips userinfo (`user:pass@`), query (`?...`), and fragment (`#...`) from a URL
/// before placing it in exportable telemetry or guard diagnostic labels.
fn sanitize_url_for_telemetry(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let Some(scheme_pos) = trimmed.find("://") else {
        // Fallback: strip query/fragment even on schemeless forms.
        let end = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
        return trimmed[..end].to_owned();
    };
    let scheme_prefix = &trimmed[..scheme_pos + 3];
    let rest = &trimmed[scheme_pos + 3..];
    let no_qf = &rest[..rest.find(['?', '#']).unwrap_or(rest.len())];
    let (authority, path) = match no_qf.find(['/', '\\']) {
        Some(idx) => (&no_qf[..idx], &no_qf[idx..]),
        None => (no_qf, ""),
    };
    let clean_authority = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    format!("{scheme_prefix}{clean_authority}{path}")
}

fn sha256_prefix8(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(8);
    for b in &digest[..4] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn lookup_identity<'a>(
    map: &'a BTreeMap<String, TargetIdentityOverride>,
    target: &ScriptTarget,
) -> Option<&'a TargetIdentityOverride> {
    if let Some(ref p) = target.resolved_path
        && let Some(id) = map.get(p)
    {
        return Some(id);
    }
    if let Some(ref p) = target.path
        && let Some(id) = map.get(p)
    {
        return Some(id);
    }
    map.get(&target.raw)
}

fn resolve_mode(settings: &ScriptSettings, script_type: &str) -> EffectiveScriptMode {
    let base = ScriptTypeId::parse(script_type).map_or(
        match settings.mode {
            palisade_policy::scripts::ScriptMasterMode::Disabled => EffectiveScriptMode::Disabled,
            palisade_policy::scripts::ScriptMasterMode::Audit => EffectiveScriptMode::Audit,
            palisade_policy::scripts::ScriptMasterMode::Enforce => EffectiveScriptMode::Enforce,
        },
        |id| settings.effective_mode_for(&id).effective,
    );
    let adapter_cap = match script_type {
        ScriptTypeId::BATCH | ScriptTypeId::COMMAND => match settings.cmd.mode {
            CmdMode::Off => EffectiveScriptMode::Disabled,
            CmdMode::Audit => EffectiveScriptMode::Audit,
            CmdMode::Enforce | CmdMode::Strict => EffectiveScriptMode::Enforce,
        },
        ScriptTypeId::JAVA_ARCHIVE => match settings.java.mode {
            JavaMode::Off => EffectiveScriptMode::Disabled,
            JavaMode::Audit => EffectiveScriptMode::Audit,
            JavaMode::Enforce | JavaMode::SignedOnly => EffectiveScriptMode::Enforce,
        },
        ScriptTypeId::PYTHON => match settings.python.mode {
            PythonMode::Off => EffectiveScriptMode::Disabled,
            PythonMode::Audit => EffectiveScriptMode::Audit,
            PythonMode::Enforce | PythonMode::FileOnly => EffectiveScriptMode::Enforce,
        },
        ScriptTypeId::WINDOWS_INSTALLER | ScriptTypeId::MSU => match settings.msi.mode {
            ControlLevel::Off => EffectiveScriptMode::Disabled,
            ControlLevel::Audit => EffectiveScriptMode::Audit,
            ControlLevel::Enforce => EffectiveScriptMode::Enforce,
        },
        _ => EffectiveScriptMode::Enforce,
    };
    min_script_mode(base, adapter_cap)
}

const fn min_script_mode(a: EffectiveScriptMode, b: EffectiveScriptMode) -> EffectiveScriptMode {
    match (a, b) {
        (EffectiveScriptMode::Disabled, _) | (_, EffectiveScriptMode::Disabled) => {
            EffectiveScriptMode::Disabled
        }
        (EffectiveScriptMode::Audit, _) | (_, EffectiveScriptMode::Audit) => {
            EffectiveScriptMode::Audit
        }
        (EffectiveScriptMode::Enforce, EffectiveScriptMode::Enforce) => {
            EffectiveScriptMode::Enforce
        }
    }
}

const fn outcome_from_action(action: &AdapterAction) -> ScriptDecisionOutcome {
    match action {
        AdapterAction::Allow => ScriptDecisionOutcome::Allowed,
        AdapterAction::Deny { .. } => ScriptDecisionOutcome::Blocked,
        AdapterAction::AuditWouldBlock { .. } => ScriptDecisionOutcome::WouldBlock,
        AdapterAction::Constrained { .. } => ScriptDecisionOutcome::Constrained,
        AdapterAction::WeakEnforcement { .. } => ScriptDecisionOutcome::WeakEnforcement,
    }
}

/// Helper to surface the severity of an adapter guard or outcome (#103).
#[must_use]
pub const fn default_guard_severity(outcome: ScriptDecisionOutcome) -> GuardSeverity {
    match outcome {
        ScriptDecisionOutcome::Blocked
        | ScriptDecisionOutcome::WouldBlock
        | ScriptDecisionOutcome::WeakEnforcement
        | ScriptDecisionOutcome::TimeoutBlocked => GuardSeverity::Medium,
        ScriptDecisionOutcome::Allowed
        | ScriptDecisionOutcome::Constrained
        | ScriptDecisionOutcome::WouldConstrain
        | ScriptDecisionOutcome::UncontrolledHost
        | ScriptDecisionOutcome::TimeoutAllowed => GuardSeverity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::Uuid7;
    use palisade_policy::mode::{Connectivity, DeviceState};
    use palisade_policy::model::{
        Action, Criterion, Effects, EnforcementOverride, Match, Metadata, Mode, OnExpire, Operator,
        Os, Policy, PolicyDocument, PolicyId, PolicySettings, PrecedenceModel, Rule, RuleId,
        RuleMetadata, RuleSet, RuleSetId, RuleSetKind,
    };
    use palisade_policy::schema;
    use palisade_policy::scripts::ScriptMasterMode;

    fn test_uuid(n: u32) -> Uuid7 {
        let [b0, b1, b2, b3] = n.to_be_bytes();
        Uuid7::from_bytes([
            0x01, 0x94, 0x80, 0x00, 0x00, 0x00, 0x70, 0x01, 0x80, 0x00, 0x00, 0x00, b0, b1, b2, b3,
        ])
        .unwrap()
    }

    fn policy_allowing_sha(allowed_sha: &str) -> palisade_policy::validate::ValidatedPolicy {
        let rs_id = RuleSetId::from(test_uuid(1));
        let rule = Rule {
            id: RuleId::from(test_uuid(2)),
            display_id: None,
            name: "Allow approved script hash".to_owned(),
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: OnExpire::default(),
            object_types: Vec::new(),
            match_: Match::Criterion(Criterion::new(
                Field::HashSha256,
                Operator::Equals,
                [allowed_sha.to_owned()],
            )),
            catch_all: false,
            attribute: false,
            action: Action::Allow {},
            effects: Effects::default(),
            order: None,
            priority: None,
            enforcement_override: EnforcementOverride::Inherit,
            scope: None,
            metadata: RuleMetadata::default(),
        };
        let doc = PolicyDocument {
            schema_version: schema::CURRENT,
            policy: Policy {
                id: PolicyId::from(test_uuid(3)),
                name: "Script Adapter Bridge Test".to_owned(),
                description: None,
                revision: 1,
                precedence_model: PrecedenceModel::DenyWins,
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: PolicySettings::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rs_id],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Metadata::default(),
            },
            rule_sets: vec![RuleSet {
                id: rs_id,
                name: "Allowed Scripts".to_owned(),
                description: None,
                version: None,
                kind: RuleSetKind::Allowlist,
                mandatory: false,
                os: Os::Windows,
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                rules: vec![rule],
                metadata: Metadata::default(),
            }],
        };
        doc.validate().unwrap()
    }

    #[test]
    fn bridge_allows_approved_script_and_blocks_unapproved_transform() {
        let allowed_bytes = b"MsgBox \"approved\"".to_vec();
        let allowed_sha = {
            use sha2::Digest as _;
            let d = sha2::Sha256::digest(&allowed_bytes);
            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        let validated = policy_allowing_sha(&allowed_sha);
        let evaluator = Evaluator::new(&validated).unwrap();
        let bridge = ScriptFactsBridge::builtin();
        let settings = ScriptSettings {
            mode: ScriptMasterMode::Enforce,
            ..Default::default()
        };

        let mut inv = ScriptInvocation {
            pid: 500,
            start_time_ms: 1000,
            image_path: r"C:\Windows\System32\wscript.exe".to_owned(),
            command_line: r"wscript.exe C:\Scripts\good.vbs".to_owned(),
            ..Default::default()
        };
        inv.target_bytes
            .insert(r"C:\Scripts\good.vbs".to_owned(), allowed_bytes);

        let state = DeviceState {
            mode: Mode::Enforce,
            connectivity: Connectivity::Connected,
            session: None,
            lockdown: false,
        };
        let dec = bridge.evaluate(
            &inv,
            &BTreeMap::new(),
            &settings,
            &evaluator,
            &PathVariables::new(),
            &VolumeMap::default(),
            &state,
            TraceId([1; 16]),
            None,
        );
        assert_eq!(dec.outcome, ScriptDecisionOutcome::Allowed);
        assert_eq!(dec.action, AdapterAction::Allow);
        assert_eq!(dec.attribution.adapter_id, "wsh");

        // Now test MSI with approved base + UNAPPROVED .mst transform -> must block!
        let msi_inv = ScriptInvocation {
            pid: 501,
            start_time_ms: 2000,
            image_path: r"C:\Windows\System32\msiexec.exe".to_owned(),
            command_line: r"msiexec.exe /i C:\Pkg\app.msi TRANSFORMS=C:\Pkg\evil.mst".to_owned(),
            ..Default::default()
        };
        let mut ids = BTreeMap::new();
        ids.insert(
            r"C:\Pkg\app.msi".to_owned(),
            TargetIdentityOverride {
                sha256: Some(allowed_sha),
                ..Default::default()
            },
        );
        ids.insert(
            r"C:\Pkg\evil.mst".to_owned(),
            TargetIdentityOverride {
                sha256: Some("0".repeat(64)),
                ..Default::default()
            },
        );
        let msi_dec = bridge.evaluate(
            &msi_inv,
            &ids,
            &settings,
            &evaluator,
            &PathVariables::new(),
            &VolumeMap::default(),
            &state,
            TraceId([2; 16]),
            None,
        );
        assert_eq!(msi_dec.outcome, ScriptDecisionOutcome::Blocked);
        assert_eq!(msi_dec.target_verdicts.len(), 2);
        assert_eq!(
            msi_dec.target_verdicts[0].outcome,
            ScriptDecisionOutcome::Allowed
        );
        assert_eq!(
            msi_dec.target_verdicts[1].outcome,
            ScriptDecisionOutcome::Blocked
        );
    }

    #[test]
    fn second_look_allows_when_fresh_policy_trusts_script() {
        let stale_pol = policy_allowing_sha(&"a".repeat(64));
        let stale_eval = Evaluator::new(&stale_pol).unwrap();
        let fresh_sha = "b".repeat(64);
        let fresh_pol = policy_allowing_sha(&fresh_sha);
        let fresh_eval = Evaluator::new(&fresh_pol).unwrap();
        let bridge = ScriptFactsBridge::builtin();
        let settings = ScriptSettings {
            mode: ScriptMasterMode::Enforce,
            ..Default::default()
        };

        let inv = ScriptInvocation {
            pid: 600,
            start_time_ms: 3000,
            image_path: r"C:\Windows\System32\cmd.exe".to_owned(),
            command_line: r"cmd.exe /c C:\Scripts\deploy.bat".to_owned(),
            ..Default::default()
        };
        let mut ids = BTreeMap::new();
        ids.insert(
            r"C:\Scripts\deploy.bat".to_owned(),
            TargetIdentityOverride {
                sha256: Some(fresh_sha),
                ..Default::default()
            },
        );
        let state = DeviceState {
            mode: Mode::Enforce,
            connectivity: Connectivity::Connected,
            session: None,
            lockdown: false,
        };
        let refresh = || Some(&fresh_eval);
        let dec = bridge.evaluate(
            &inv,
            &ids,
            &settings,
            &stale_eval,
            &PathVariables::new(),
            &VolumeMap::default(),
            &state,
            TraceId([3; 16]),
            Some(&refresh),
        );
        assert!(dec.second_look_performed);
        assert_eq!(dec.outcome, ScriptDecisionOutcome::Allowed);
    }

    #[test]
    fn timeout_policy_fails_closed_in_enforce_and_open_when_configured() {
        let inv = ScriptInvocation {
            pid: 700,
            image_path: r"C:\Windows\System32\wscript.exe".to_owned(),
            ..Default::default()
        };
        let closed = ScriptFactsBridge::builtin();
        let d1 = closed.decide_timeout(&inv, ScriptTypeId::VBSCRIPT, EffectiveScriptMode::Enforce);
        assert_eq!(d1.outcome, ScriptDecisionOutcome::TimeoutBlocked);

        let open = ScriptFactsBridge::builtin()
            .with_timeout(TimeoutPolicy::new(500, TimeoutAction::FailOpen));
        let d2 = open.decide_timeout(&inv, ScriptTypeId::VBSCRIPT, EffectiveScriptMode::Enforce);
        assert_eq!(d2.outcome, ScriptDecisionOutcome::TimeoutAllowed);
    }

    #[test]
    fn regression_inline_telemetry_redaction_adapter_audit_mode_and_signed_only_hash_allow() {
        let bridge = ScriptFactsBridge::builtin();
        let state = DeviceState {
            mode: Mode::Enforce,
            connectivity: Connectivity::Connected,
            session: None,
            lockdown: false,
        };

        // 1. Inline protocol script source must be replaced with digest placeholder in telemetry.
        let validated = policy_allowing_sha(&"0".repeat(64));
        let evaluator = Evaluator::new(&validated).unwrap();
        let settings = ScriptSettings {
            mode: ScriptMasterMode::Enforce,
            ..Default::default()
        };
        let proto_inv = ScriptInvocation {
            pid: 710,
            image_path: r"C:\Windows\System32\mshta.exe".to_owned(),
            command_line: r"mshta.exe vbscript:MsgBox('SecretPayload123')".to_owned(),
            ..Default::default()
        };
        let proto_dec = bridge.evaluate(
            &proto_inv,
            &BTreeMap::new(),
            &settings,
            &evaluator,
            &PathVariables::new(),
            &VolumeMap::default(),
            &state,
            TraceId([4; 16]),
            None,
        );
        assert_eq!(proto_dec.outcome, ScriptDecisionOutcome::Blocked);
        assert!(
            proto_dec
                .attribution
                .target_summaries
                .iter()
                .all(|s| !s.contains("SecretPayload123"))
        );
        assert!(
            proto_dec
                .target_verdicts
                .iter()
                .all(|v| !v.target.contains("SecretPayload123")
                    && !v.reason.contains("SecretPayload123"))
        );

        // 2. Adapter-specific CmdMode::Audit downgrades enforcement to WouldBlock.
        let mut audit_cmd_settings = settings.clone();
        audit_cmd_settings.cmd.mode = palisade_policy::scripts::CmdMode::Audit;
        let cmd_inv = ScriptInvocation {
            pid: 711,
            image_path: r"C:\Windows\System32\cmd.exe".to_owned(),
            command_line: r"cmd.exe /c C:\Temp\untrusted.bat".to_owned(),
            ..Default::default()
        };
        let cmd_dec = bridge.evaluate(
            &cmd_inv,
            &BTreeMap::new(),
            &audit_cmd_settings,
            &evaluator,
            &PathVariables::new(),
            &VolumeMap::default(),
            &state,
            TraceId([5; 16]),
            None,
        );
        assert_eq!(cmd_dec.outcome, ScriptDecisionOutcome::WouldBlock);

        // 3. JavaMode::SignedOnly allows unsigned JAR when its SHA-256 is explicitly allowlisted.
        let jar_bytes = b"PK\x03\x04unsigned-approved-jar".to_vec();
        let jar_sha = {
            use sha2::Digest as _;
            let d = sha2::Sha256::digest(&jar_bytes);
            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        let jar_pol = policy_allowing_sha(&jar_sha);
        let jar_eval = Evaluator::new(&jar_pol).unwrap();
        let mut java_settings = settings;
        java_settings.java.mode = palisade_policy::scripts::JavaMode::SignedOnly;
        let mut jar_inv = ScriptInvocation {
            pid: 712,
            image_path: r"C:\Java\bin\java.exe".to_owned(),
            command_line: r"java.exe -jar C:\Apps\approved.jar".to_owned(),
            ..Default::default()
        };
        jar_inv
            .target_bytes
            .insert(r"C:\Apps\approved.jar".to_owned(), jar_bytes);
        let jar_dec = bridge.evaluate(
            &jar_inv,
            &BTreeMap::new(),
            &java_settings,
            &jar_eval,
            &PathVariables::new(),
            &VolumeMap::default(),
            &state,
            TraceId([6; 16]),
            None,
        );
        assert_eq!(jar_dec.outcome, ScriptDecisionOutcome::Allowed);
    }

    #[test]
    fn regression_java_second_look_audit_guard_url_redaction_and_refresh_timeout() {
        let bridge = ScriptFactsBridge::builtin();
        let enforce_state = DeviceState {
            mode: Mode::Enforce,
            connectivity: Connectivity::Connected,
            session: None,
            lockdown: false,
        };
        let audit_state = DeviceState {
            mode: Mode::Audit,
            connectivity: Connectivity::Connected,
            session: None,
            lockdown: false,
        };
        let settings = ScriptSettings {
            mode: ScriptMasterMode::Enforce,
            ..Default::default()
        };

        // 1. Audit mode policy with no matching hash must NOT clear `java.unsigned_or_invalid_jar`.
        let stale_pol = policy_allowing_sha(&"0".repeat(64));
        let stale_eval = Evaluator::new(&stale_pol).unwrap();
        let jar_bytes = b"PK\x03\x04unsigned-jar-for-audit-check".to_vec();
        let jar_sha = {
            use sha2::Digest as _;
            let d = sha2::Sha256::digest(&jar_bytes);
            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        let mut java_settings = settings.clone();
        java_settings.java.mode = palisade_policy::scripts::JavaMode::SignedOnly;
        let mut jar_inv = ScriptInvocation {
            pid: 720,
            image_path: r"C:\Java\bin\java.exe".to_owned(),
            command_line: r"java.exe -jar C:\Apps\audit.jar".to_owned(),
            ..Default::default()
        };
        jar_inv
            .target_bytes
            .insert(r"C:\Apps\audit.jar".to_owned(), jar_bytes);
        let audit_dec = bridge.evaluate(
            &jar_inv,
            &BTreeMap::new(),
            &java_settings,
            &stale_eval,
            &PathVariables::new(),
            &VolumeMap::default(),
            &audit_state,
            TraceId([7; 16]),
            None,
        );
        assert!(
            audit_dec
                .guard_findings
                .iter()
                .any(|g| g.guard_id == "java.unsigned_or_invalid_jar"),
            "audit-mode deny must not clear SignedOnly guard"
        );

        // 2. Non-mandatory `java.unsigned_or_invalid_jar` triggers second-look refresh
        //    and re-checks hash exception against the refreshed policy.
        let fresh_pol = policy_allowing_sha(&jar_sha);
        let fresh_eval = Evaluator::new(&fresh_pol).unwrap();
        let refresh_ok = || Some(&fresh_eval);
        let second_look_dec = bridge.evaluate(
            &jar_inv,
            &BTreeMap::new(),
            &java_settings,
            &stale_eval,
            &PathVariables::new(),
            &VolumeMap::default(),
            &enforce_state,
            TraceId([8; 16]),
            Some(&refresh_ok),
        );
        assert!(second_look_dec.second_look_performed);
        assert_eq!(second_look_dec.outcome, ScriptDecisionOutcome::Allowed);

        // 3. Serialized decision strips URL credentials/query AND inline protocol source
        //    from telemetry, target verdicts, AND guard reasons.
        let secret_url_inv = ScriptInvocation {
            pid: 721,
            image_path: r"C:\Windows\System32\mshta.exe".to_owned(),
            command_line: "mshta.exe https://alice:TopSecretPw@evil.example/a.hta?tok=LeakTok"
                .to_owned(),
            ..Default::default()
        };
        let url_dec = bridge.evaluate(
            &secret_url_inv,
            &BTreeMap::new(),
            &settings,
            &stale_eval,
            &PathVariables::new(),
            &VolumeMap::default(),
            &enforce_state,
            TraceId([9; 16]),
            None,
        );
        let json = serde_json::to_string(&url_dec).unwrap();
        assert!(!json.contains("TopSecretPw"), "URL password leaked: {json}");
        assert!(!json.contains("LeakTok"), "URL query leaked: {json}");

        let proto_inv = ScriptInvocation {
            pid: 722,
            image_path: r"C:\Windows\System32\mshta.exe".to_owned(),
            command_line: "mshta.exe javascript:eval('HiddenInlineSecret99')".to_owned(),
            ..Default::default()
        };
        let proto_dec = bridge.evaluate(
            &proto_inv,
            &BTreeMap::new(),
            &settings,
            &stale_eval,
            &PathVariables::new(),
            &VolumeMap::default(),
            &enforce_state,
            TraceId([10; 16]),
            None,
        );
        let proto_json = serde_json::to_string(&proto_dec).unwrap();
        assert!(
            !proto_json.contains("HiddenInlineSecret99"),
            "inline source leaked in serialized decision: {proto_json}"
        );

        // 4. Refresh closure exceeding timeout budget fails closed even when returning None.
        let slow_bridge = ScriptFactsBridge::builtin()
            .with_timeout(TimeoutPolicy::new(250, TimeoutAction::FailClosed));
        let slow_refresh = || {
            std::thread::sleep(std::time::Duration::from_millis(270));
            None
        };
        let wsh_inv = ScriptInvocation {
            pid: 723,
            image_path: r"C:\Windows\System32\wscript.exe".to_owned(),
            command_line: r"wscript.exe C:\Temp\unknown.vbs".to_owned(),
            is_admin: true,
            ..Default::default()
        };
        let timed_out = slow_bridge.evaluate(
            &wsh_inv,
            &BTreeMap::new(),
            &settings,
            &stale_eval,
            &PathVariables::new(),
            &VolumeMap::default(),
            &enforce_state,
            TraceId([11; 16]),
            Some(&slow_refresh),
        );
        assert_eq!(timed_out.outcome, ScriptDecisionOutcome::TimeoutBlocked);
    }
}
