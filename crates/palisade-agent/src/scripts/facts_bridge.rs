//! Bridge from script adapter extractions to `palisade-policy` evaluation facts
//! and structured [`ScriptAdapterDecision`] outcomes (#93, #98, #103).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::path::VolumeMap;
use palisade_fileid::identity::FileIdentity;
use palisade_fileid::script::jar::{JarSignerStatus, JarSigningState};
use palisade_policy::context::{EvaluationContext, ProcessContext, UserContext};
use palisade_policy::decision::{Outcome, TraceId};
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{Field, ObjectType, ScriptKind};
use palisade_policy::scripts::{EffectiveScriptMode, ScriptSettings, ScriptTypeId, TargetKind};
use serde::{Deserialize, Serialize};

use super::adapters::{
    AdapterAction, AdapterGuardFinding, AdapterVerdictInput, EnforcementSurface, GuardSeverity,
    ObfuscationFlag, ScriptAdapterRegistry, ScriptInvocation, ScriptTarget, TimeoutAction,
    TimeoutPolicy, enforce_common,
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
    /// Raw target value.
    pub target: String,
    /// Script type slug evaluated.
    pub script_type: String,
    /// Target kind (`file`, `url`, `inline_code`, etc.).
    pub kind: TargetKind,
    /// Effective script mode resolved for this target's script type.
    pub effective_mode: EffectiveScriptMode,
    /// Outcome for this individual target.
    pub outcome: ScriptDecisionOutcome,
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

    // Populate SHA-256 hash from identity override, target bytes, or Python launcher stub.
    if let Some(sha) = identity
        .and_then(|i| i.sha256.as_deref())
        .or(target.content_hash.as_deref())
    {
        facts.set(Field::HashSha256, sha);
    }

    if let Some(orig) = identity.and_then(|i| i.original_filename.as_deref()) {
        facts.set(Field::MetaOriginalFilename, orig);
    }

    // Populate signers from JAR PKCS#7 report if present and `facts.signers` is not already set.
    if facts.signers.is_none()
        && let Some(ref jar) = target.jar_report
    {
        let mut jar_signers = Vec::new();
        for s in &jar.signers {
            let status = match (&jar.signing_state, &s.status) {
                (JarSigningState::Valid, JarSignerStatus::Valid) => SignerStatus::Valid,
                _ => SignerStatus::UntrustedRoot,
            };
            let mut sf = SignerFact::new(status, SignatureSource::Embedded);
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

        let extraction = adapter.extract(invocation, proc_match);
        let guard_findings = adapter.evaluate_policy_guards(invocation, &extraction, settings);
        let primary_type = extraction.targets.first().map_or_else(
            || adapter.default_script_type().to_owned(),
            |t| t.script_type.clone(),
        );
        let effective_mode = resolve_mode(settings, &primary_type);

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
            target_summaries: extraction.targets.iter().map(|t| t.raw.clone()).collect(),
            target_hashes: extraction
                .targets
                .iter()
                .filter_map(|t| t.content_hash.clone())
                .collect(),
        };

        let obfuscation_flags: Vec<ObfuscationFlag> =
            extraction.obfuscation_flags.iter().copied().collect();

        // Mandatory guard findings short-circuit immediately (blocklist-wins semantics).
        if let Some(mandatory) = guard_findings.iter().find(|g| g.mandatory_block) {
            let guard_mode = resolve_mode(settings, &mandatory.script_type);
            let action = adapter.enforce(
                AdapterVerdictInput::Deny {
                    rule_id: Some(mandatory.guard_id.clone()),
                    reason: mandatory.reason.clone(),
                    custom_message: None,
                },
                guard_mode,
                self.surface,
            );
            let outcome = outcome_from_action(&action);
            return ScriptAdapterDecision {
                outcome,
                action,
                script_type: mandatory.script_type.clone(),
                effective_mode: guard_mode,
                matched_rule_id: Some(mandatory.guard_id.clone()),
                matched_rule_name: Some(mandatory.reason.clone()),
                guard_findings,
                obfuscation_flags,
                attribution,
                target_verdicts: Vec::new(),
                second_look_performed: false,
            };
        }

        // Non-mandatory adapter guards (for example interactive cmd block, renamed interpreter).
        if let Some(guard) = guard_findings.first() {
            let guard_mode = resolve_mode(settings, &guard.script_type);
            let action = adapter.enforce(
                AdapterVerdictInput::Deny {
                    rule_id: Some(guard.guard_id.clone()),
                    reason: guard.reason.clone(),
                    custom_message: None,
                },
                guard_mode,
                self.surface,
            );
            let outcome = outcome_from_action(&action);
            return ScriptAdapterDecision {
                outcome,
                action,
                script_type: guard.script_type.clone(),
                effective_mode: guard_mode,
                matched_rule_id: Some(guard.guard_id.clone()),
                matched_rule_name: Some(guard.reason.clone()),
                guard_findings,
                obfuscation_flags,
                attribution,
                target_verdicts: Vec::new(),
                second_look_performed: false,
            };
        }

        let context = build_script_evaluation_context(invocation);
        let mut target_verdicts = evaluate_targets(
            &extraction.targets,
            target_identities,
            settings,
            evaluator,
            variables,
            volumes,
            &context,
            device_state,
            trace_id,
        );

        let mut second_look_performed = false;
        let has_deny = target_verdicts.iter().any(|v| {
            matches!(
                v.outcome,
                ScriptDecisionOutcome::Blocked | ScriptDecisionOutcome::WouldBlock
            )
        });
        if has_deny
            && let Some(refresh_fn) = second_look
            && let Some(fresh_eval) = refresh_fn()
        {
            second_look_performed = true;
            target_verdicts = evaluate_targets(
                &extraction.targets,
                target_identities,
                settings,
                fresh_eval,
                variables,
                volumes,
                &context,
                device_state,
                trace_id,
            );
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
) -> Vec<TargetEvaluationVerdict> {
    let mut verdicts = Vec::with_capacity(targets.len());
    for target in targets {
        let eff = resolve_mode(settings, &target.script_type);
        if eff == EffectiveScriptMode::Disabled {
            verdicts.push(TargetEvaluationVerdict {
                target: target.raw.clone(),
                script_type: target.script_type.clone(),
                kind: target.kind,
                effective_mode: eff,
                outcome: ScriptDecisionOutcome::Allowed,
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
                target: target.raw.clone(),
                script_type: target.script_type.clone(),
                kind: target.kind,
                effective_mode: eff,
                outcome: ScriptDecisionOutcome::Allowed,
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
        let stops = decision.outcome().stops()
            || (decision.outcome() == Outcome::AllowedAudit && decision.would_have_been().stops());

        let (outcome, reason) = if stops {
            match eff {
                EffectiveScriptMode::Enforce if decision.outcome().stops() => (
                    ScriptDecisionOutcome::Blocked,
                    format!(
                        "Script target `{}` denied by policy ({:?}).",
                        target.raw,
                        decision.reason_code()
                    ),
                ),
                EffectiveScriptMode::Enforce => (
                    ScriptDecisionOutcome::WouldBlock,
                    format!(
                        "Script target `{}` audited as would-block ({:?}).",
                        target.raw,
                        decision.reason_code()
                    ),
                ),
                EffectiveScriptMode::Audit => (
                    ScriptDecisionOutcome::WouldBlock,
                    format!(
                        "Script target `{}` would be blocked when `{}` moves to enforce.",
                        target.raw, target.script_type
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
                format!("Script target `{}` allowed by policy.", target.raw),
            )
        };

        verdicts.push(TargetEvaluationVerdict {
            target: target.raw.clone(),
            script_type: target.script_type.clone(),
            kind: target.kind,
            effective_mode: eff,
            outcome,
            matched_rule_id,
            matched_rule_name,
            reason,
        });
    }
    verdicts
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
    ScriptTypeId::parse(script_type).map_or(
        match settings.mode {
            palisade_policy::scripts::ScriptMasterMode::Disabled => EffectiveScriptMode::Disabled,
            palisade_policy::scripts::ScriptMasterMode::Audit => EffectiveScriptMode::Audit,
            palisade_policy::scripts::ScriptMasterMode::Enforce => EffectiveScriptMode::Enforce,
        },
        |id| settings.effective_mode_for(&id).effective,
    )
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
}
