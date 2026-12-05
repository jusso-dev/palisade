//! Local admin commands (#67): `palisade-agent --status`, `--show-config`
//! and `--support-bundle <path>`.
//!
//! There is no IPC to the running agent yet (#56), so these read what the
//! agent leaves on disk: the health snapshot the `health` subsystem
//! rewrites every minute ([`crate::health::SNAPSHOT_FILE`]), the
//! configuration file and the log files. On Windows those live under
//! `%ProgramData%\Palisade`, which the installer restricts to SYSTEM and
//! administrators, so only an administrator can run the commands
//! usefully; nothing here changes the agent.
//!
//! Nothing secret is ever printed or bundled:
//!
//! - the configuration is rendered by [`crate::settings::Effective::render`], which shows
//!   secret settings as `<redacted>`;
//! - the server settings show the registration code as `<redacted>`, and
//!   the server and proxy URLs only as the agent parses them, never with
//!   credentials;
//! - logs pass through [`redact`] (secret-looking arguments and quoted
//!   JSON-style members, `Bearer` and `Basic` credentials, registration
//!   codes and tokens, PEM private keys) before they are copied, and so do
//!   the free-text fields of the health snapshot ([`redact_snapshot`]);
//! - the identity file, device key and enrolment token are never read.
//!
//! CLI and server-commanded collections use the encrypted archive in [`bundle_collect`].

#![forbid(unsafe_code)]

pub mod bundle_collect;
mod bundle_output;
#[cfg(any(windows, test))]
pub(crate) mod explain_process;
#[cfg(windows)]
pub use explain_process::PidExplanation;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use palisade_core::platform::Clock as _;
use palisade_policy::trace::privacy::Redactor;
use palisade_proto::comms::HealthSummary;
use palisade_proto::comms::health::CheckStatus;

use crate::config::LoadedConfig;
use crate::health::{Snapshot, subsystem::CHECK_INTERVAL};

/// `--status` exit code: healthy.
pub const EXIT_HEALTHY: u8 = 0;
/// `--status` exit code: degraded.
pub const EXIT_DEGRADED: u8 = 1;
/// `--status` exit code: unhealthy or unprotected.
pub const EXIT_UNHEALTHY: u8 = 3;
/// `--status` exit code: no current health snapshot (the agent is not
/// running, has not checked its health yet, or its snapshot is too old).
pub const EXIT_UNKNOWN: u8 = 4;

/// How old a snapshot may be before `--status` calls it unknown: three
/// checks.
pub const MAX_SNAPSHOT_AGE_S: i64 = 3 * 60;

pub use palisade_proto::comms::health::privacy::{LOG_PATTERNS, redactor};
pub(crate) use palisade_proto::comms::health::privacy::{health_redactor, redact_health_detail};

/// `text` with every secret-looking value replaced.
#[must_use]
pub fn redact(redactor: &Redactor, text: &str) -> String {
    redactor.redact(text)
}

/// `snapshot` with every free-text field passed through `redactor`, for
/// the bundle: subsystem messages and degraded reasons are subsystem text
/// and may quote a credential. The schema is unchanged; a field redaction
/// would leave empty is left out, or becomes the marker if it is required.
#[must_use]
pub fn redact_snapshot(redactor: &Redactor, snapshot: &Snapshot) -> Snapshot {
    Snapshot {
        written_at: snapshot.written_at,
        agent_version: redactor.redact(&snapshot.agent_version),
        detail: redact_health_detail(redactor, &snapshot.detail),
    }
}

/// The text `--status` prints for `snapshot`, and its exit code. `now` is
/// the current time in microseconds since the Unix epoch.
#[must_use]
pub fn status_text(snapshot: Option<&Snapshot>, now_micros: i64) -> (String, u8) {
    let Some(s) = snapshot else {
        return (
            "status: unknown (no health snapshot: is the agent running?)\n".to_owned(),
            EXIT_UNKNOWN,
        );
    };
    let age_s = now_micros.saturating_sub(s.written_at.unix_micros()) / 1_000_000;
    let mut out = String::new();
    let summary = s.detail.summary();
    let _ = writeln!(out, "agent:      {}", s.agent_version);
    let _ = writeln!(out, "state:      {:?}", s.detail.state);
    let _ = writeln!(out, "health:     {summary:?}");
    let _ = writeln!(out, "protection: {:?}", s.detail.protection);
    let _ = writeln!(out, "checked:    {} ({age_s} s ago)", s.written_at);
    for reason in s.detail.degraded_reasons.iter() {
        let _ = writeln!(out, "reason:     {reason}");
    }
    let _ = writeln!(
        out,
        "\n{:<16} {:<5} {:>8}  message",
        "subsystem", "check", "restarts"
    );
    for row in s.detail.subsystems.iter() {
        let check = match row.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "FAIL",
        };
        let _ = writeln!(
            out,
            "{:<16} {:<5} {:>8}  {}",
            row.name.as_str(),
            check,
            row.restarts,
            row.message.as_ref().map_or("", |m| m.as_str())
        );
    }
    let stale = age_s > MAX_SNAPSHOT_AGE_S
        || age_s < -i64::try_from(CHECK_INTERVAL.as_secs()).unwrap_or(i64::MAX);
    if stale {
        let _ = writeln!(
            out,
            "\nThe snapshot is {age_s} s old: the agent may not be running."
        );
        return (out, EXIT_UNKNOWN);
    }
    let code = match summary {
        HealthSummary::Healthy => EXIT_HEALTHY,
        HealthSummary::Degraded => EXIT_DEGRADED,
        HealthSummary::Unhealthy => EXIT_UNHEALTHY,
    };
    (out, code)
}

/// The server settings, as `--show-config` prints them: the registration
/// code redacted, and the server and proxy only as the agent parses them,
/// so credentials in either URL are never shown.
#[must_use]
pub fn comms_settings(var: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut line = |key: &str, value: Option<String>| {
        if let Some(v) = value {
            let _ = writeln!(out, "{key} = {v}  # environment");
        }
    };
    // The agent refuses a server URL with anything but a host and port, so
    // a value it would refuse (credentials included) is never shown.
    line(
        "PALISADE_SERVER",
        var("PALISADE_SERVER").map(|v| match crate::comms::transport::Endpoint::parse(&v) {
            Ok(endpoint) => endpoint.to_string(),
            Err(_) => "<invalid; redacted>".to_owned(),
        }),
    );
    line(
        "PALISADE_CA_PIN",
        var("PALISADE_CA_PIN").map(|pin| match crate::comms::enrol::parse_pin(&pin) {
            Ok(_) => pin,
            Err(_) => "<invalid; redacted>".to_owned(),
        }),
    );
    line(
        "PALISADE_REGCODE",
        var("PALISADE_REGCODE").map(|_| "<redacted>".to_owned()),
    );
    line(
        "PALISADE_PROXY",
        var("PALISADE_PROXY").map(|p| match crate::comms::transport::Proxy::parse(&p) {
            Ok(proxy) => format!(
                "http://{}:{}{}",
                proxy.host,
                proxy.port,
                if proxy.authorization.is_some() {
                    "  (credentials <redacted>)"
                } else {
                    ""
                }
            ),
            Err(_) => "<invalid; redacted>".to_owned(),
        }),
    );
    line("NO_PROXY", var("NO_PROXY").or_else(|| var("no_proxy")));
    line("PALISADE_DATA_DIR", var("PALISADE_DATA_DIR"));
    out
}

/// The text `--show-config` prints: the effective configuration from the
/// file layer (the policy layer lives in the running agent), then the
/// server settings.
#[must_use]
pub fn config_text(loaded: &LoadedConfig, var: impl Fn(&str) -> Option<String>) -> String {
    let effective = crate::settings::resolve(loaded, None, None);
    let mut out = effective.render();
    let comms = comms_settings(var);
    if !comms.is_empty() {
        out.push_str("\n# server communication\n");
        out.push_str(&comms);
    }
    out
}

/// Renders the effective configuration for `tier`, enforcing
/// `tamper.config_read_level` (#220) and secret redaction.
///
/// # Errors
///
/// Returns [`crate::settings::ConfigReadDenied`] if `tier` is not permitted to
/// read the configuration at the effective `tamper.config_read_level`.
pub fn config_text_checked(
    loaded: &LoadedConfig,
    policy: Option<&crate::settings::PolicySettings>,
    tier: palisade_proto::local::AccessTier,
    maintenance_unlocked: bool,
    var: impl Fn(&str) -> Option<String>,
) -> Result<String, crate::settings::ConfigReadDenied> {
    let effective = crate::settings::resolve(loaded, policy, None);
    let mut out = effective.render_checked(tier, maintenance_unlocked)?;
    let comms = comms_settings(var);
    if !comms.is_empty() {
        out.push_str("\n# server communication\n");
        out.push_str(&comms);
    }
    Ok(out)
}

/// Renders the effective configuration as redacted JSON (`pal agent config show --json`),
/// respecting `tamper.config_read_level` (#220).
///
/// # Errors
///
/// Returns [`crate::settings::ConfigReadDenied`] if `tier` is not permitted to
/// read the configuration.
pub fn config_json_checked(
    loaded: &LoadedConfig,
    policy: Option<&crate::settings::PolicySettings>,
    tier: palisade_proto::local::AccessTier,
    maintenance_unlocked: bool,
    var: impl Fn(&str) -> Option<String>,
) -> Result<String, crate::settings::ConfigReadDenied> {
    let effective = crate::settings::resolve(loaded, policy, None);
    let text = effective.render_checked(tier, maintenance_unlocked)?;
    let comms = comms_settings(var);
    let payload = serde_json::json!({
        "tamper": {
            "level": effective.config.tamper.level.as_str(),
            "config_read_level": effective.config.tamper.config_read_level,
        },
        "fail_mode": format!("{:?}", effective.config.fail_mode),
        "safe_mode_behaviour": format!("{:?}", effective.config.safe_mode_behaviour),
        "log_level": format!("{:?}", effective.config.log_level),
        "rendered": text,
        "comms_redacted": comms,
    });
    Ok(payload.to_string())
}

/// The versions in a bundle.
#[must_use]
pub fn versions_text() -> String {
    format!(
        "{{\n  \"agent\": \"{}\",\n  \"event_schema\": \"{}\",\n  \"os\": \"{}\",\n  \"arch\": \"{}\"\n}}\n",
        env!("CARGO_PKG_VERSION"),
        palisade_proto::events::CURRENT,
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// What [`support_bundle`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// Every file written, relative to the bundle directory.
    pub files: Vec<String>,
    /// What was left out and why.
    pub skipped: Vec<String>,
}

/// The inputs of a support bundle.
#[derive(Debug, Clone)]
pub struct BundleInputs<'a> {
    /// The configuration.
    pub loaded: &'a LoadedConfig,
    /// The data directory, for the health snapshot.
    pub data_dir: Option<PathBuf>,
    /// The log directory.
    pub log_dir: Option<PathBuf>,
    /// How many rotated log files to look for.
    pub log_files: usize,
}

/// Maximum combined file size, including the manifest, in decimal bytes.
pub const MAX_SUPPORT_BUNDLE_BYTES: usize = 200_000_000;

/// Writes a support bundle into `out`, a directory that must not exist
/// yet. The manifest and all files together fit in [`MAX_SUPPORT_BUNDLE_BYTES`].
/// Versions, configuration, health and retained decision traces have priority
/// over rotated logs. The manifest records whole files omitted for size.
///
/// # Errors
///
/// A message when `out` exists or a file cannot be written. A missing or
/// unreadable source is skipped and listed in the manifest instead.
pub fn support_bundle(
    out: &Path,
    inputs: &BundleInputs<'_>,
    var: impl Fn(&str) -> Option<String>,
) -> Result<Bundle, String> {
    collect_bundle(out, inputs, false, var, MAX_SUPPORT_BUNDLE_BYTES)
}

/// Collects a local directory support bundle with optional PII pseudonymisation (#67).
///
/// # Errors
///
/// Returns an error message if the output directory cannot be created or redaction fails.
#[cfg(any(windows, test))]
pub(crate) fn support_bundle_with_options(
    out: &Path,
    inputs: &BundleInputs<'_>,
    redact_pii: bool,
    var: impl Fn(&str) -> Option<String>,
) -> Result<Bundle, String> {
    collect_bundle(out, inputs, redact_pii, var, MAX_SUPPORT_BUNDLE_BYTES)
}

fn collect_bundle(
    out: &Path,
    inputs: &BundleInputs<'_>,
    redact_pii: bool,
    var: impl Fn(&str) -> Option<String>,
    limit: usize,
) -> Result<Bundle, String> {
    use crate::admin::bundle_collect::{PiiPseudonymiser, scrub_json_value, scrub_string};
    use crate::policy_cache::trace_store::{DecisionTraceStore, TRACES_FILE};
    let redactor = redactor()?;
    let now = palisade_proto::events::Timestamp::from_unix_micros(now_micros())
        .unwrap_or(palisade_proto::events::Timestamp::MAX);
    let pii = redact_pii.then(|| PiiPseudonymiser::new(now));
    create_private_dir(out)?;
    let mut bundle = bundle_output::BundleOutput::new(out, limit);
    bundle.write("versions.json", &versions_text())?;
    bundle.write(
        "config.txt",
        &scrub_string(&redactor, pii.as_ref(), &config_text(inputs.loaded, &var)),
    )?;
    match inputs.data_dir.as_deref().map(crate::health::read_snapshot) {
        Some(Ok(Some(snapshot))) => match serde_json::to_value(&snapshot) {
            Ok(mut value) => {
                scrub_json_value(&mut value, &redactor, pii.as_ref());
                match serde_json::to_string_pretty(&value) {
                    Ok(json) => bundle.write("health.json", &json)?,
                    Err(_) => bundle
                        .skipped
                        .push("health.json: cannot serialise snapshot".to_owned()),
                }
            }
            Err(_) => bundle
                .skipped
                .push("health.json: cannot serialise snapshot".to_owned()),
        },
        Some(Ok(None)) => bundle
            .skipped
            .push("health.json: no snapshot in the data directory".to_owned()),
        // Parser errors can quote rejected input, including credential values.
        Some(Err(e)) => bundle.skipped.push(format!("health.json: {}", e.kind())),
        None => bundle
            .skipped
            .push("health.json: no data directory on this OS".to_owned()),
    }
    if let Some(dir) = inputs.data_dir.as_deref() {
        match DecisionTraceStore::pruned_snapshot(dir, now) {
            Ok(Some(store)) => {
                let mut lines = String::new();
                for row in store.recent(store.len(), now).into_iter().rev() {
                    let mut value = serde_json::to_value(row).map_err(|e| e.to_string())?;
                    scrub_json_value(&mut value, &redactor, pii.as_ref());
                    let line = serde_json::to_string(&value).map_err(|e| e.to_string())?;
                    lines.push_str(&line);
                    lines.push('\n');
                }
                bundle.write(TRACES_FILE, &lines)?;
            }
            Ok(None) => {}
            Err(e) => bundle.skipped.push(format!("{TRACES_FILE}: {}", e.kind())),
        }
    }

    match &inputs.log_dir {
        Some(dir) => {
            for index in 0..inputs.log_files.clamp(1, crate::config::MAX_LOG_FILES) {
                let path = crate::logfile::RotatingFile::path(dir, index);
                let name = format!(
                    "logs/{}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                );
                match bundle.read_log(&path) {
                    Ok(Some(bytes)) => {
                        bundle.write(
                            &name,
                            &scrub_string(
                                &redactor,
                                pii.as_ref(),
                                &String::from_utf8_lossy(&bytes),
                            ),
                        )?;
                    }
                    Ok(None) => bundle.skip_for_limit(&name),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => bundle.skipped.push(format!("{name}: {}", e.kind())),
                }
            }
        }
        None => bundle
            .skipped
            .push("logs: the agent logs to standard error only on this OS".to_owned()),
    }
    bundle.finish()
}

/// Maximum size of an offline signed policy bundle accepted by
/// [`policy_import`], matching the protected policy store.
pub const MAX_IMPORT_BUNDLE_BYTES: u64 = crate::policy_cache::store::MAX_FILE_BYTES;

/// Checks the effective Windows caller before accessing policy or filesystem diagnostics.
///
/// # Errors
/// Returns an error if local administrator access is absent or cannot be checked.
#[cfg(windows)]
pub fn authorize_explanation() -> Result<(), String> {
    explain_process::require_admin(crate::ffi::has_admin_access())
}

/// Explains what `active` policy decides for `file_path`, optionally appending
/// matching recent traces from `traces` (#61, #67).
///
/// When `json` is `true`, returns pretty-printed JSON containing the full
/// redacted [`palisade_policy::trace::Trace`] and recent stored traces.
/// Otherwise returns human-readable text rendered via
/// [`palisade_policy::trace::render_text`].
///
/// # Errors
///
/// Returns a message if `file_path` cannot be identified, the tracer cannot be
/// constructed, or JSON serialisation fails.
pub fn explain_file(
    file_path: &Path,
    active: &crate::policy_cache::Active,
    traces: Option<&crate::policy_cache::trace_store::DecisionTraceStore>,
    now: palisade_proto::events::Timestamp,
    json: bool,
) -> Result<String, String> {
    explain_and_record(file_path, active, traces, None, now, json)
}

/// Explains one file and stores the requested redacted full trace when
/// the installed agent has a data directory.
///
/// # Errors
///
/// Returns identification, rendering or trace-storage errors to the caller.
pub fn explain_and_record(
    file_path: &Path,
    active: &crate::policy_cache::Active,
    traces: Option<&crate::policy_cache::trace_store::DecisionTraceStore>,
    data_dir: Option<&Path>,
    now: palisade_proto::events::Timestamp,
    json: bool,
) -> Result<String, String> {
    explain(
        file_path,
        active,
        traces,
        data_dir,
        now,
        json,
        &ExplainSubject::default(),
    )
}

/// Previews the file for the specified user SID. This hypothetical evaluation
/// neither reads nor appends observed decision history.
///
/// # Errors
/// Returns identification, evaluation and rendering errors.
pub fn explain_for_user(
    file_path: &Path,
    active: &crate::policy_cache::Active,
    user: &palisade_proto::events::Sid,
    now: palisade_proto::events::Timestamp,
    json: bool,
) -> Result<String, String> {
    let mut subject = ExplainSubject::default();
    subject.context.user.sid = Some(user.to_string());
    explain(file_path, active, None, None, now, json, &subject)
}

#[derive(Default)]
struct ExplainSubject {
    context: palisade_policy::context::EvaluationContext,
    process: Option<palisade_core::platform::ProcessKey>,
}

fn explain(
    file_path: &Path,
    active: &crate::policy_cache::Active,
    traces: Option<&crate::policy_cache::trace_store::DecisionTraceStore>,
    data_dir: Option<&Path>,
    now: palisade_proto::events::Timestamp,
    json: bool,
    subject: &ExplainSubject,
) -> Result<String, String> {
    use crate::policy_cache::trace_store::{DecisionTraceStore, StoredTrace, TraceMeta};
    use palisade_core::path::VolumeMap;
    use palisade_fileid::identity::{IdentityContext, Tiers, identify};
    use palisade_policy::decision::TraceId;
    use palisade_policy::evaluate::Subject;
    use palisade_policy::facts::PathVariables;
    use palisade_policy::mode::DeviceState;
    use palisade_policy::trace::{
        Catalog, ObjectExtras, TraceLevel, TraceOptions, Tracer, Verbosity, explain, render_text,
    };

    let snapshot = active.policy();
    let validated = snapshot.policy();
    let policy = &validated.document().policy;
    let admin_sids = crate::facts::admin_sids_from_policy(&policy.settings)
        .map_err(|e| format!("invalid policy admin_sids: {e}"))?;
    let mut id_ctx = IdentityContext::untrusted(now.unix_micros() / 1_000_000);
    id_ctx.admin_sids = Some(&admin_sids);
    let identity = identify(file_path, Tiers::ALL, &id_ctx)
        .map_err(|e| format!("cannot identify {}: {e}", file_path.display()))?;
    let volumes = VolumeMap::default();
    let bridged = crate::facts::from_identity(&identity, &volumes);
    let object_type = if subject.process.is_some() {
        palisade_policy::model::ObjectType::Executable
    } else {
        infer_object_type(file_path)
    };

    let sets = active.inlined_sets()?;
    let tracer = Tracer::with_library(validated, &sets)
        .map_err(|e| format!("cannot build policy tracer: {e}"))?;
    let variables = PathVariables::default();
    let device_state = DeviceState::of(policy);
    let inputs = Subject {
        object_type,
        facts: &bridged.facts,
        variables: &variables,
        context: &subject.context,
    };
    let mut options = TraceOptions::at(TraceLevel::Full);
    options.bundle_hash = active.bundle_sha256().map(|h| h.to_string());
    let trace = tracer.trace(
        &inputs,
        &ObjectExtras::default(),
        &device_state,
        TraceId([0u8; 16]),
        &options,
    );

    let sha256: Option<palisade_proto::events::Sha256Hex> = identity
        .hashes
        .computed()
        .and_then(|h| h.sha256.as_deref())
        .and_then(|s| s.parse().ok());
    let path_str = file_path.to_string_lossy();
    let mut recent: Vec<&crate::policy_cache::trace_store::StoredTrace> = Vec::new();
    if let Some(store) = traces {
        recent.extend(store.find_by_path(&path_str, now).into_iter().take(5));
        if recent.is_empty()
            && let Some(hash) = sha256
        {
            recent.extend(store.find_by_sha256(hash, now).into_iter().take(5));
        }
    }

    let r = redactor()?;
    if let Some(dir) = data_dir {
        let entry = StoredTrace::from_trace(
            &trace,
            TraceMeta {
                recorded_at: now,
                path: &path_str,
                sha256,
                policy_version: active.policy_version(),
                policy_hash: active.bundle_sha256(),
                event_id: None,
            },
            &r,
        )?;
        DecisionTraceStore::append_to_file(dir, &entry)?;
    }
    if json {
        let mut payload = serde_json::json!({
            "path": path_str,
            "sha256": sha256.map(|h| h.to_string()),
            "object_type": format!("{object_type:?}"),
            "policy_version": active.policy_version(),
            "policy_hash": active.bundle_sha256().map(|h| h.to_string()),
            "trace": trace,
            "recent_traces": recent,
        });
        if let Some(key) = subject.process {
            payload["process"] = serde_json::json!({"pid":key.pid,"created_us":key.created.0});
        }
        crate::policy_cache::trace_store::redact_json_value(&mut payload, &r);
        let raw = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("serialise explain output: {e}"))?;
        return Ok(format!("{raw}\n"));
    }

    let doc = explain(&trace, Verbosity::Detailed);
    let rendered = render_text(&doc, &Catalog::english());
    let mut out = String::new();
    if let Some(key) = subject.process {
        let _ = writeln!(
            out,
            "process:        {} (created {} µs since Unix epoch)",
            key.pid, key.created.0
        );
    }
    let _ = writeln!(out, "file:           {}", r.redact(&path_str));
    if let Some(hash) = sha256 {
        let _ = writeln!(out, "sha256:         {hash}");
    }
    let _ = writeln!(out, "policy_version: {}", active.policy_version());
    if let Some(hash) = active.bundle_sha256() {
        let _ = writeln!(out, "policy_hash:    {hash}");
    }
    out.push('\n');
    out.push_str(&redact(&r, &rendered));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if !recent.is_empty() {
        let _ = writeln!(
            out,
            "\nrecent decision traces (last 24h, {} matching):",
            recent.len()
        );
        for t in recent {
            let _ = writeln!(
                out,
                "  {}  outcome={}  policy_v={}  rule={}",
                t.recorded_at,
                r.redact(&t.outcome),
                t.policy_version,
                r.redact(
                    t.rule_name
                        .as_deref()
                        .or(t.rule_id.as_deref())
                        .unwrap_or("<default>")
                )
            );
        }
    }
    Ok(out)
}

/// Imports and activates a signed offline policy bundle file through `cache`
/// (#61), enforcing signature verification, target binding and anti-rollback.
///
/// # Errors
///
/// Returns a message if the file cannot be read, exceeds
/// [`MAX_IMPORT_BUNDLE_BYTES`], or fails [`crate::policy_cache::PolicyCache::activate`].
pub fn policy_import(
    bundle_path: &Path,
    cache: &crate::policy_cache::PolicyCache,
    now: palisade_proto::events::Timestamp,
) -> Result<crate::policy_cache::Activated, String> {
    cache
        .audit_import(now, "requested")
        .map_err(|e| format!("cannot audit import request: {e}"))?;
    let result = read_policy_import(bundle_path, cache, now);
    let outcome = match &result {
        Ok(crate::policy_cache::Activated::Activated(_)) => "activated",
        Ok(crate::policy_cache::Activated::AlreadyCurrent) => "already_current",
        Err(_) => "refused",
    };
    cache
        .audit_import(now, outcome)
        .map_err(|e| format!("import outcome {outcome}; audit write failed: {e}"))?;
    result
}

fn read_policy_import(
    bundle_path: &Path,
    cache: &crate::policy_cache::PolicyCache,
    now: palisade_proto::events::Timestamp,
) -> Result<crate::policy_cache::Activated, String> {
    use std::io::Read as _;
    // Reject special files before opening, then check the opened handle as well.
    let read_error = |e: std::io::Error| format!("cannot read {}: {e}", bundle_path.display());
    if !std::fs::metadata(bundle_path)
        .map_err(read_error)?
        .is_file()
    {
        return Err(format!("{} is not a regular file", bundle_path.display()));
    }
    let file = std::fs::File::open(bundle_path).map_err(read_error)?;
    let meta = file.metadata().map_err(read_error)?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", bundle_path.display()));
    }
    let too_large = || {
        format!(
            "{} exceeds maximum bundle size of {} bytes",
            bundle_path.display(),
            MAX_IMPORT_BUNDLE_BYTES
        )
    };
    if meta.len() > MAX_IMPORT_BUNDLE_BYTES {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(MAX_IMPORT_BUNDLE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() as u64 > MAX_IMPORT_BUNDLE_BYTES {
        return Err(too_large());
    }
    cache
        .activate(&bytes, now)
        .map_err(|e| format!("policy import refused: {e}"))
}

/// Opens the local [`crate::policy_cache::PolicyCache`] from `data_dir` for
/// administrative commands (`--explain`, `--policy-import`), loading the
/// enrolled cache if an identity exists on disk or falling back to an
/// unenrolled cache otherwise.
///
/// # Errors
///
/// Returns a message if an enrolled identity exists on disk but cannot be
/// verified or its policy cache files cannot be opened.
pub fn open_local_policy_cache(
    data_dir: Option<&Path>,
    now: palisade_proto::events::Timestamp,
) -> Result<crate::policy_cache::PolicyCache, String> {
    let config = crate::config::load(None).map_err(|e| e.to_string())?;
    open_configured_policy_cache(data_dir, now, &config.config)
}

/// Opens the cache with the same install configuration as the service.
///
/// # Errors
///
/// Returns identity, trust or local policy storage errors.
pub fn open_configured_policy_cache(
    data_dir: Option<&Path>,
    now: palisade_proto::events::Timestamp,
    config: &crate::config::AgentConfig,
) -> Result<crate::policy_cache::PolicyCache, String> {
    use crate::policy_cache::Protector;
    #[cfg(windows)]
    let make_protector =
        || -> std::io::Result<Box<dyn Protector>> { Ok(crate::policy_cache::protect::platform()) };
    #[cfg(not(windows))]
    let make_protector = || -> std::io::Result<Box<dyn Protector>> {
        crate::policy_cache::MemoryProtector::new().map(|p| Box::new(p) as Box<dyn Protector>)
    };
    open_configured_policy_cache_with_protector(data_dir, now, config, &make_protector)
}

/// Opens the configured local policy cache using `make_protector` for sealing
/// and unsealing stored identity, offline trust, and cache records.
///
/// # Errors
///
/// Returns identity, trust, or local policy storage errors.
pub fn open_configured_policy_cache_with_protector(
    data_dir: Option<&Path>,
    now: palisade_proto::events::Timestamp,
    config: &crate::config::AgentConfig,
    make_protector: &dyn Fn() -> std::io::Result<Box<dyn crate::policy_cache::Protector>>,
) -> Result<crate::policy_cache::PolicyCache, String> {
    use crate::policy_cache::{BoundedSink, PolicyCache};
    let events = std::sync::Arc::new(BoundedSink::default());
    let cache = PolicyCache::unenrolled(Default::default(), events);
    if let Some(dir) = data_dir
        && let Some(setup) = stored_policy_with_protector(
            dir,
            now,
            config,
            cache.events().clone(),
            make_protector,
            None,
        )?
    {
        cache.attach(setup, now);
    }
    Ok(cache)
}

/// Reads the enrolled or air-gapped offline policy setup without relying on a
/// running network subsystem. The caller shares its event sink with the
/// attached cache.
pub(crate) fn stored_policy(
    dir: &Path,
    now: palisade_proto::events::Timestamp,
    config: &crate::config::AgentConfig,
    events: std::sync::Arc<dyn crate::policy_cache::PolicyEventSink>,
    mode: Option<&crate::mode::ModeController>,
) -> Result<Option<crate::policy_cache::CacheSetup>, String> {
    use crate::policy_cache::Protector;
    #[cfg(windows)]
    let make_protector =
        || -> std::io::Result<Box<dyn Protector>> { Ok(crate::policy_cache::protect::platform()) };
    #[cfg(not(windows))]
    let make_protector = || -> std::io::Result<Box<dyn Protector>> {
        crate::policy_cache::MemoryProtector::new().map(|p| Box::new(p) as Box<dyn Protector>)
    };
    stored_policy_with_protector(dir, now, config, events, &make_protector, mode)
}

pub(crate) fn stored_policy_with_protector(
    dir: &Path,
    now: palisade_proto::events::Timestamp,
    config: &crate::config::AgentConfig,
    events: std::sync::Arc<dyn crate::policy_cache::PolicyEventSink>,
    make_protector: &dyn Fn() -> std::io::Result<Box<dyn crate::policy_cache::Protector>>,
    mode: Option<&crate::mode::ModeController>,
) -> Result<Option<crate::policy_cache::CacheSetup>, String> {
    use crate::bootstrap::offline::OfflineTrustStore;
    use crate::comms::identity::IdentityStore;
    use crate::policy_cache::{CacheSetup, PolicyOwner};
    use arc_swap::ArcSwap;
    use palisade_proto::policy_bundle::{Scope, Target};
    use std::sync::Arc;

    let prot = || make_protector().map_err(|e| format!("cannot initialise protector: {e}"));

    let id_store = IdentityStore::new(dir, prot()?);
    let (owner, trust_set) = match id_store.load() {
        Ok(Some(identity)) => {
            let (_, trust_set) = crate::comms::anchor_of(&identity, now)
                .map_err(|e| format!("cannot verify stored trust set: {e}"))?;
            if let Some(mode) = mode {
                mode.set_enrolled_identity(&identity);
            }
            (PolicyOwner::from(&identity), trust_set)
        }
        Ok(None) => {
            // Fall back to an air-gapped offline trust anchor (#57).
            let offline_store = OfflineTrustStore::new(dir, prot()?);
            match offline_store.load(now) {
                Ok(Some((offline, trust_set))) => (
                    PolicyOwner {
                        target: Target {
                            tenant: offline.tenant,
                            scope: Scope::Group(offline.group),
                        },
                        clone: None,
                    },
                    trust_set,
                ),
                Ok(None) => return Ok(None),
                Err(e) => return Err(format!("cannot load offline trust anchor: {e}")),
            }
        }
        Err(e) => return Err(format!("cannot load enrolled device identity: {e}")),
    };
    let trust = Arc::new(ArcSwap::from_pointee(trust_set));
    CacheSetup::installed(
        dir,
        owner,
        trust,
        config.policy,
        config.tamper.config_read_level == 2,
        events,
        make_protector,
    )
    .map(Some)
    .map_err(|e| format!("cannot open policy cache: {e}"))
}

fn infer_object_type(path: &Path) -> palisade_policy::model::ObjectType {
    use palisade_core::ScriptKind;
    use palisade_policy::model::ObjectType;
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("dll" | "ocx" | "cpl" | "so" | "dylib") => ObjectType::Library,
        Some("sys" | "drv") => ObjectType::Driver,
        Some("ps1" | "psm1" | "psd1") => ObjectType::Script(ScriptKind::Powershell),
        Some("bat") => ObjectType::Script(ScriptKind::Batch),
        Some("cmd") => ObjectType::Script(ScriptKind::Cmd),
        Some("vbs") => ObjectType::Script(ScriptKind::Vbscript),
        Some("js") => ObjectType::Script(ScriptKind::Jscript),
        Some("wsf") => ObjectType::Script(ScriptKind::Wsf),
        Some("py") => ObjectType::Script(ScriptKind::Python),
        Some("msi" | "msp" | "msix" | "appx") => ObjectType::Installer,
        _ => ObjectType::Executable,
    }
}

/// Creates `dir`, which must not exist, readable only by its owner on
/// Unix. On Windows it inherits the parent's ACL.
fn create_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))
    }
}

/// The current time for `--status`.
#[must_use]
pub fn now_micros() -> i64 {
    crate::platform::SystemClock.now_utc().0
}

#[cfg(test)]
mod tests;
