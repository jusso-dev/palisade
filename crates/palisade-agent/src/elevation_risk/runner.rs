//! Sandboxed decision hook runtime contract, timeout-enforced runner, host
//! capability bridge, and offline hook test harness (#157).

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use palisade_core::platform::Clock;
use palisade_policy::elevation_risk::{
    DecisionHookConfig, ElevationAction, HookEvent, HookExecutionStatus, HookHostCapabilities,
    HookInput, HookOutcome, HookOutput, HookRuntimeDescriptor, HookRuntimeKind, HostCheckError,
    PowerShellHookPolicy, check_http_host_allowed, clamp_hook_output, effective_max_outcome,
};
use serde::{Deserialize, Serialize};

/// Boxed async future returned by [`HookRuntime::invoke`].
pub type HookFuture<'a> =
    Pin<Box<dyn Future<Output = Result<String, HookRuntimeError>> + Send + 'a>>;

/// Severity level for messages written via the `log` host function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookLogLevel {
    /// Debug diagnostic message.
    Debug,
    /// Informational message.
    Info,
    /// Warning message.
    Warn,
    /// Error message.
    Error,
}

/// One captured log line emitted by a hook via `log`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookLogEntry {
    /// Log severity.
    pub level: HookLogLevel,
    /// Log message text.
    pub message: String,
}

/// Dialog kind requested via the `show_dialog` host function (relayed through tray).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookDialogKind {
    /// Informational notice.
    Info,
    /// Yes/No confirmation prompt.
    Confirm,
    /// Free-text justification prompt.
    Justification,
    /// Security warning notice.
    Warning,
}

/// User response from a tray-relayed `show_dialog` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookDialogResponse {
    /// `true` if the user confirmed/accepted the dialog.
    pub accepted: bool,
    /// Optional user-entered text (e.g. justification).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
}

/// Response returned by an allowlisted `http_get` host call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpGetResponse {
    /// HTTP status code.
    pub status: u16,
    /// UTF-8 response body.
    pub body: String,
}

/// Error returned to a hook from a sandboxed host function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookHostError {
    /// Requested host function is disabled by policy.
    CapabilityDenied(&'static str),
    /// `http_get` target URL failed allowlist or scheme verification.
    HostCheck(HostCheckError),
    /// `http_get` response exceeded `max_response_bytes`.
    ResponseTooLarge {
        /// Configured byte limit.
        limit: usize,
        /// Actual response size in bytes.
        actual: usize,
    },
    /// Underlying host I/O or network failure.
    Io(String),
    /// Interactive tray dialog channel is unavailable.
    DialogUnavailable,
}

impl fmt::Display for HookHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapabilityDenied(cap) => write!(f, "hook host capability '{cap}' is denied"),
            Self::HostCheck(err) => write!(f, "hook http_get host check failed: {err}"),
            Self::ResponseTooLarge { limit, actual } => {
                write!(
                    f,
                    "hook http_get response ({actual} bytes) exceeds limit ({limit} bytes)"
                )
            }
            Self::Io(msg) => write!(f, "hook host I/O error: {msg}"),
            Self::DialogUnavailable => f.write_str("tray dialog relay is unavailable"),
        }
    }
}

impl std::error::Error for HookHostError {}

/// Host services exposed to a sandboxed decision hook via [`HookHostBridge`].
pub trait HookHostServices: Send + Sync {
    /// Emits a structured log line for the hook.
    fn log(&self, level: HookLogLevel, message: &str);

    /// Reads one decrypted per-hook setting from the device-sealed settings store.
    fn get_setting(&self, hook_id: &str, key: &str) -> Option<String>;

    /// Executes an allowlisted HTTP GET (only invoked after [`check_http_host_allowed`]).
    fn http_get(&self, url: &str) -> Result<HttpGetResponse, HookHostError>;

    /// Relays an interactive dialog to the user tray.
    fn show_dialog(
        &self,
        kind: HookDialogKind,
        message: &str,
    ) -> Result<HookDialogResponse, HookHostError>;

    /// Computes the SHA-256 hex digest of a file on disk.
    fn hash_file(&self, path: &str) -> Result<String, HookHostError>;
}

/// Capability-enforcing host bridge passed to a running hook.
///
/// Enforces [`HookHostCapabilities`] on every call (`log`, `get_setting`,
/// `http_get` allowlist + response byte cap, `show_dialog`, `hash_file`) and
/// captures log entries for audit traces and the offline test harness.
pub struct HookHostBridge<'a> {
    hook_id: String,
    capabilities: HookHostCapabilities,
    services: &'a dyn HookHostServices,
    logs: Mutex<Vec<HookLogEntry>>,
}

impl<'a> HookHostBridge<'a> {
    /// Creates a new capability-enforcing bridge for `hook_id`.
    #[must_use]
    pub fn new(
        hook_id: impl Into<String>,
        capabilities: HookHostCapabilities,
        services: &'a dyn HookHostServices,
    ) -> Self {
        Self {
            hook_id: hook_id.into(),
            capabilities,
            services,
            logs: Mutex::new(Vec::new()),
        }
    }

    /// Writes a log entry if `allow_log` is enabled.
    pub fn log(&self, level: HookLogLevel, message: &str) -> Result<(), HookHostError> {
        if !self.capabilities.allow_log {
            return Err(HookHostError::CapabilityDenied("log"));
        }
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(HookLogEntry {
                level,
                message: message.to_owned(),
            });
        self.services.log(level, message);
        Ok(())
    }

    /// Reads a per-hook setting if `allow_get_setting` is enabled.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, HookHostError> {
        if !self.capabilities.allow_get_setting {
            return Err(HookHostError::CapabilityDenied("get_setting"));
        }
        Ok(self.services.get_setting(&self.hook_id, key))
    }

    /// Performs an allowlisted `http_get` if enabled and permitted by policy.
    pub fn http_get(&self, url: &str) -> Result<HttpGetResponse, HookHostError> {
        check_http_host_allowed(&self.capabilities.http_get, url)
            .map_err(HookHostError::HostCheck)?;
        let resp = self.services.http_get(url)?;
        let limit = self.capabilities.http_get.max_response_bytes;
        if resp.body.len() > limit {
            return Err(HookHostError::ResponseTooLarge {
                limit,
                actual: resp.body.len(),
            });
        }
        Ok(resp)
    }

    /// Displays a tray-relayed dialog if `allow_show_dialog` is enabled.
    pub fn show_dialog(
        &self,
        kind: HookDialogKind,
        message: &str,
    ) -> Result<HookDialogResponse, HookHostError> {
        if !self.capabilities.allow_show_dialog {
            return Err(HookHostError::CapabilityDenied("show_dialog"));
        }
        self.services.show_dialog(kind, message)
    }

    /// Hashes a file if `allow_hash_file` is enabled.
    pub fn hash_file(&self, path: &str) -> Result<String, HookHostError> {
        if !self.capabilities.allow_hash_file {
            return Err(HookHostError::CapabilityDenied("hash_file"));
        }
        self.services.hash_file(path)
    }

    /// Returns all logs captured during hook execution.
    #[must_use]
    pub fn captured_logs(&self) -> Vec<HookLogEntry> {
        self.logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Errors returned by a [`HookRuntime`] implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookRuntimeError {
    /// Policy descriptor targets a different runtime kind than this executor.
    RuntimeMismatch {
        /// Runtime expected by the executor.
        expected: HookRuntimeKind,
        /// Runtime specified in the policy descriptor.
        actual: HookRuntimeKind,
    },
    /// PowerShell hook script was unsigned or signed by an untrusted publisher.
    UntrustedPublisher(String),
    /// PowerShell hook attempted to disable constrained language mode.
    UnconstrainedPowerShell,
    /// Hook artefact SHA-256 did not match the policy digest.
    IntegrityMismatch {
        /// Expected hex SHA-256 digest from policy.
        expected: String,
        /// Observed hex SHA-256 digest on disk.
        actual: String,
    },
    /// Hook trapped, crashed, or returned a non-zero exit status.
    ExecutionFailed(String),
}

impl fmt::Display for HookRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RuntimeMismatch { expected, actual } => {
                write!(
                    f,
                    "hook runtime mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UntrustedPublisher(pub_name) => {
                write!(f, "PowerShell hook publisher '{pub_name}' is not trusted")
            }
            Self::UnconstrainedPowerShell => {
                f.write_str("PowerShell hook must run in constrained language mode")
            }
            Self::IntegrityMismatch { expected, actual } => {
                write!(
                    f,
                    "hook SHA-256 mismatch: expected {expected}, observed {actual}"
                )
            }
            Self::ExecutionFailed(msg) => write!(f, "hook execution failed: {msg}"),
        }
    }
}

impl std::error::Error for HookRuntimeError {}

/// Verifies that a signed PowerShell hook script satisfies constrained language
/// mode and is signed by one of `policy.trusted_publishers`.
pub fn verify_powershell_signer(
    policy: &PowerShellHookPolicy,
    actual_publisher: Option<&str>,
) -> Result<(), HookRuntimeError> {
    if !policy.constrained_language {
        return Err(HookRuntimeError::UnconstrainedPowerShell);
    }
    let signer = actual_publisher
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| HookRuntimeError::UntrustedPublisher("unsigned".to_owned()))?;
    let trusted = policy
        .trusted_publishers
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(signer));
    if trusted {
        Ok(())
    } else {
        Err(HookRuntimeError::UntrustedPublisher(signer.to_owned()))
    }
}

/// Pluggable execution backend for sandboxed decision hooks (WASM or signed PowerShell).
pub trait HookRuntime: Send + Sync {
    /// Runtime kind handled by this implementation.
    fn kind(&self) -> HookRuntimeKind;

    /// Pre-execution policy verification (runtime match, digest/signer checks).
    fn verify_policy(&self, policy: &HookRuntimeDescriptor) -> Result<(), HookRuntimeError> {
        if policy.kind() != self.kind() {
            return Err(HookRuntimeError::RuntimeMismatch {
                expected: self.kind(),
                actual: policy.kind(),
            });
        }
        if let HookRuntimeDescriptor::PowerShell(ps) = policy
            && (!ps.constrained_language || ps.trusted_publishers.is_empty())
        {
            return Err(HookRuntimeError::UnconstrainedPowerShell);
        }
        Ok(())
    }

    /// Executes the hook with `input_json` and the capability-enforcing `host`
    /// bridge, returning raw JSON output representing a [`HookOutput`].
    fn invoke<'a>(
        &'a self,
        policy: &'a HookRuntimeDescriptor,
        input_json: &'a str,
        host: &'a HookHostBridge<'_>,
    ) -> HookFuture<'a>;
}

/// Result of running a decision hook through [`HookRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookRunResult {
    /// Effective outcome after fallback and `max_outcome` clamping.
    pub output: HookOutput,
    /// Original outcome proposed by the hook, if it returned valid JSON.
    pub original_outcome: Option<HookOutcome>,
    /// `true` if `max_outcome` clamping narrowed the hook's returned outcome.
    pub was_clamped: bool,
    /// Terminal execution status.
    pub status: HookExecutionStatus,
    /// Logs captured from the hook's `log` host calls.
    pub logs: Vec<HookLogEntry>,
    /// Audit event emitted for this hook run.
    pub event: HookEvent,
}

/// Executes sandboxed decision hooks with strict timeouts, fail-closed fallback,
/// `max_outcome` clamping, and audit event generation.
pub struct HookRunner {
    clock: Arc<dyn Clock>,
}

impl HookRunner {
    /// Creates a new [`HookRunner`] using the supplied monotonic/UTC `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { clock }
    }

    /// Executes `config` against `input`, enforcing `timeout_ms`, fallback, and
    /// `max_outcome` clamping.
    pub async fn execute(
        &self,
        runtime: &dyn HookRuntime,
        config: &DecisionHookConfig,
        base_action: &ElevationAction,
        input: &HookInput,
        host_services: &dyn HookHostServices,
    ) -> HookRunResult {
        let start = self.clock.monotonic();
        let max_outcome = effective_max_outcome(base_action, config.max_outcome.as_ref());
        let safe_fallback = clamp_hook_output(
            HookOutput {
                outcome: config.fallback_outcome.clone(),
                message: None,
                run_as: None,
                annotations: BTreeMap::new(),
            },
            &max_outcome,
        )
        .output
        .outcome;

        let bridge = HookHostBridge::new(&config.id, config.runtime.capabilities(), host_services);

        if let Err(err) = runtime.verify_policy(&config.runtime) {
            return self.fallback_result(
                config,
                safe_fallback,
                HookExecutionStatus::PolicyDenied,
                start,
                err.to_string(),
                bridge.captured_logs(),
            );
        }

        let input_json = match serde_json::to_string(input) {
            Ok(json) => json,
            Err(err) => {
                return self.fallback_result(
                    config,
                    safe_fallback,
                    HookExecutionStatus::RuntimeError,
                    start,
                    format!("failed to serialise hook input: {err}"),
                    bridge.captured_logs(),
                );
            }
        };

        let timeout = Duration::from_millis(config.effective_timeout_ms());
        let run = tokio::time::timeout(
            timeout,
            runtime.invoke(&config.runtime, &input_json, &bridge),
        )
        .await;

        let raw_output = match run {
            Err(_) => {
                let detail = format!(
                    "hook '{}' exceeded timeout of {} ms; applied fallback '{}'",
                    config.id,
                    config.effective_timeout_ms(),
                    safe_fallback
                );
                return self.fallback_result(
                    config,
                    safe_fallback,
                    HookExecutionStatus::TimedOut,
                    start,
                    detail,
                    bridge.captured_logs(),
                );
            }
            Ok(Err(err)) => {
                return self.fallback_result(
                    config,
                    safe_fallback,
                    HookExecutionStatus::RuntimeError,
                    start,
                    err.to_string(),
                    bridge.captured_logs(),
                );
            }
            Ok(Ok(json)) => json,
        };

        let parsed: HookOutput = match serde_json::from_str(&raw_output) {
            Ok(out) => out,
            Err(err) => {
                return self.fallback_result(
                    config,
                    safe_fallback,
                    HookExecutionStatus::InvalidOutput,
                    start,
                    format!("hook returned invalid JSON output: {err}"),
                    bridge.captured_logs(),
                );
            }
        };

        let clamped = clamp_hook_output(parsed, &max_outcome);
        let status = if clamped.was_clamped {
            HookExecutionStatus::Clamped
        } else {
            HookExecutionStatus::Completed
        };
        let detail = if clamped.was_clamped {
            format!(
                "hook '{}' outcome '{}' clamped to rule max_outcome '{}'",
                config.id, clamped.original_outcome, clamped.output.outcome
            )
        } else {
            format!(
                "hook '{}' completed with outcome '{}'",
                config.id, clamped.output.outcome
            )
        };
        let elapsed_ms = self.elapsed_ms(start);
        let event = HookEvent {
            hook_id: config.id.clone(),
            runtime: config.runtime.kind(),
            status,
            effective_outcome: clamped.output.outcome.clone(),
            original_outcome: Some(clamped.original_outcome.clone()),
            elapsed_ms,
            detail,
        };

        HookRunResult {
            output: clamped.output,
            original_outcome: Some(clamped.original_outcome),
            was_clamped: clamped.was_clamped,
            status,
            logs: bridge.captured_logs(),
            event,
        }
    }

    fn fallback_result(
        &self,
        config: &DecisionHookConfig,
        fallback_outcome: HookOutcome,
        status: HookExecutionStatus,
        start: palisade_core::platform::MonotonicTime,
        detail: String,
        logs: Vec<HookLogEntry>,
    ) -> HookRunResult {
        let elapsed_ms = self.elapsed_ms(start);
        let event = HookEvent {
            hook_id: config.id.clone(),
            runtime: config.runtime.kind(),
            status,
            effective_outcome: fallback_outcome.clone(),
            original_outcome: None,
            elapsed_ms,
            detail: detail.clone(),
        };
        let mut annotations = BTreeMap::new();
        annotations.insert("hook_fallback".to_owned(), "true".to_owned());
        HookRunResult {
            output: HookOutput {
                outcome: fallback_outcome,
                message: Some(detail),
                run_as: None,
                annotations,
            },
            original_outcome: None,
            was_clamped: false,
            status,
            logs,
            event,
        }
    }

    fn elapsed_ms(&self, start: palisade_core::platform::MonotonicTime) -> u64 {
        let now = self.clock.monotonic();
        now.0.saturating_sub(start.0) / 1_000
    }
}

// ---------------------------------------------------------------------------
// Offline hook test harness (`pal hook test --context ctx.json --hook ...`)
// ---------------------------------------------------------------------------

/// Offline [`HookHostServices`] implementation for `pal hook test`.
///
/// Captures logs, serves pre-populated test settings and file hashes, and
/// refuses live network calls unless an explicit stubbed HTTP response is set.
#[derive(Clone, Debug, Default)]
pub struct OfflineHookHost {
    /// Per-hook settings (`(hook_id, key) -> value`).
    pub settings: BTreeMap<(String, String), String>,
    /// Stubbed HTTP responses keyed by exact URL.
    pub stub_http: BTreeMap<String, HttpGetResponse>,
    /// Stubbed SHA-256 file hashes keyed by path.
    pub stub_hashes: BTreeMap<String, String>,
    /// Optional stubbed user dialog response.
    pub stub_dialog: Option<HookDialogResponse>,
}

impl OfflineHookHost {
    /// Adds a setting value for `(hook_id, key)`.
    #[must_use]
    pub fn with_setting(
        mut self,
        hook_id: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.settings
            .insert((hook_id.into(), key.into()), value.into());
        self
    }

    /// Adds a stubbed HTTP GET response for `url`.
    #[must_use]
    pub fn with_http_stub(mut self, url: impl Into<String>, response: HttpGetResponse) -> Self {
        self.stub_http.insert(url.into(), response);
        self
    }

    /// Adds a stubbed SHA-256 digest for `path`.
    #[must_use]
    pub fn with_file_hash(mut self, path: impl Into<String>, sha256: impl Into<String>) -> Self {
        self.stub_hashes.insert(path.into(), sha256.into());
        self
    }

    /// Configures a stubbed dialog response.
    #[must_use]
    pub fn with_dialog(mut self, response: HookDialogResponse) -> Self {
        self.stub_dialog = Some(response);
        self
    }
}

impl HookHostServices for OfflineHookHost {
    fn log(&self, _level: HookLogLevel, _message: &str) {}

    fn get_setting(&self, hook_id: &str, key: &str) -> Option<String> {
        self.settings
            .get(&(hook_id.to_owned(), key.to_owned()))
            .cloned()
    }

    fn http_get(&self, url: &str) -> Result<HttpGetResponse, HookHostError> {
        self.stub_http.get(url).cloned().ok_or_else(|| {
            HookHostError::Io(format!(
                "offline hook harness: no stubbed HTTP response for '{url}'"
            ))
        })
    }

    fn show_dialog(
        &self,
        _kind: HookDialogKind,
        _message: &str,
    ) -> Result<HookDialogResponse, HookHostError> {
        self.stub_dialog
            .clone()
            .ok_or(HookHostError::DialogUnavailable)
    }

    fn hash_file(&self, path: &str) -> Result<String, HookHostError> {
        self.stub_hashes.get(path).cloned().ok_or_else(|| {
            HookHostError::Io(format!(
                "offline hook harness: no stubbed file hash for '{path}'"
            ))
        })
    }
}

/// Output produced by [`run_offline_hook_test`] for `pal hook test`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineHookTestResult {
    /// Effective outcome after clamping/fallback.
    pub outcome: HookOutcome,
    /// Original outcome proposed by the hook before clamping, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_outcome: Option<HookOutcome>,
    /// Whether `max_outcome` clamping narrowed the hook outcome.
    pub was_clamped: bool,
    /// Terminal hook status.
    pub status: HookExecutionStatus,
    /// Optional message returned by the hook or fallback detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Final annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    /// Logs written by the hook via `log`.
    #[serde(default)]
    pub logs: Vec<HookLogEntry>,
    /// Audit event emitted by the runner.
    pub event: HookEvent,
}

/// Runs an offline hook test from a JSON context payload (`ctx.json`),
/// returning the effective outcome, captured logs, and audit event.
pub async fn run_offline_hook_test(
    clock: Arc<dyn Clock>,
    runtime: &dyn HookRuntime,
    config: &DecisionHookConfig,
    base_action: &ElevationAction,
    context_json: &str,
    host: &OfflineHookHost,
) -> Result<OfflineHookTestResult, serde_json::Error> {
    let input: HookInput = serde_json::from_str(context_json)?;
    let runner = HookRunner::new(clock);
    let result = runner
        .execute(runtime, config, base_action, &input, host)
        .await;
    Ok(OfflineHookTestResult {
        outcome: result.output.outcome,
        original_outcome: result.original_outcome,
        was_clamped: result.was_clamped,
        status: result.status,
        message: result.output.message,
        annotations: result.output.annotations,
        logs: result.logs,
        event: result.event,
    })
}
