//! Scenario execution engine, evidence collection, and parallel VM runner (#26).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use palisade_core::platform::Clock;
use serde::{Deserialize, Serialize};

use crate::backend::{ExecAs, ExecRequest, VmArch, VmBackend, VmHandle, VmSpec};
use crate::error::{Result, VmError};
use crate::guest_helper::{HelperClassification, HelperReport, is_policy_block_error_code};
use crate::image::{GuestCredentials, GuestOs, redact_secrets};
use crate::os_ids::EVIDENCE_CHANNELS;
use crate::scenario::{
    ExpectedOutcome, ScenarioSpec, ScenarioStep, ServiceState, StepKind, TamperAction,
    TemplateContext, render_template,
};

/// Result status of running a single scenario on a `(os, arch)` target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum ScenarioStatus {
    /// Every step and assertion succeeded.
    Passed,
    /// A test assertion failed (for example an unexpected allow or missing deny event).
    Failed(String),
    /// A guest launcher or infrastructure error occurred (distinct from policy blocks).
    Error(String),
    /// Scenario was skipped (for example `local-only` on a hosted runner).
    Skipped(String),
}

/// Complete outcome record of a scenario run on one `(os, arch)` target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioRunResult {
    /// Scenario name.
    pub scenario: String,
    /// Guest OS identifier.
    pub os: String,
    /// Guest CPU architecture.
    pub arch: VmArch,
    /// Pass / fail / error / skipped status.
    pub status: ScenarioStatus,
    /// Elapsed wall time in seconds measured via [`Clock`].
    pub seconds: f64,
    /// Directory where collected evidence and failure screenshots were written.
    pub evidence_dir: PathBuf,
    /// Whether the VM overlay was kept on disk (`--keep`).
    pub kept_vm: bool,
    /// Why evidence collection failed, when it did: kept apart from
    /// `status`, so a passing scenario does not hide missing evidence and a
    /// failing one keeps its own error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_error: Option<String>,
}

/// Configuration for running one or more scenarios against a [`VmBackend`].
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Logical run identifier used under `out_dir/<run_id>/<scenario>/`.
    pub run_id: String,
    /// Output root directory (default `target/vm-results`).
    pub out_dir: PathBuf,
    /// Target guest OS.
    pub os: GuestOs,
    /// Target guest CPU architecture.
    pub arch: VmArch,
    /// Base image disk path used for copy-on-write overlays.
    pub base_disk: PathBuf,
    /// Snapshot name to revert to before starting each scenario (`clean`).
    pub clean_snapshot: String,
    /// Keep the VM overlay disk on disk after completion (`--keep`).
    pub keep: bool,
    /// Maximum concurrent VM overlays (`--jobs`).
    pub jobs: usize,
    /// When true, scenarios marked `local_only` are skipped with their reason.
    pub hosted_runner: bool,
    /// When true, `wait` steps sleep for real wall-clock seconds; false skips sleeping in mock tests.
    pub real_sleep: bool,
    /// Optional host-side credentials for scrubbing secrets from collected evidence.
    pub credentials: Option<GuestCredentials>,
    /// Template expansion context (`{{artefact.msi}}`, fixtures, env vars).
    pub template_ctx: TemplateContext,
}

impl RunOptions {
    /// Builds default [`RunOptions`] for a given `(os, arch, base_disk, out_dir)`.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        os: GuestOs,
        arch: VmArch,
        base_disk: PathBuf,
        out_dir: PathBuf,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            out_dir,
            os,
            arch,
            base_disk,
            clean_snapshot: "clean".to_owned(),
            keep: false,
            jobs: 1,
            hosted_runner: false,
            real_sleep: false,
            credentials: None,
            template_ctx: TemplateContext::with_windows_defaults(),
        }
    }
}

/// Runs a single [`ScenarioSpec`] on a fresh copy-on-write VM overlay, reverting to
/// `options.clean_snapshot`, collecting evidence on request or failure, and
/// destroying the VM overlay unless `options.keep` is true.
#[must_use]
pub fn run_scenario(
    spec: &ScenarioSpec,
    backend: &dyn VmBackend,
    clock: &dyn Clock,
    options: &RunOptions,
) -> ScenarioRunResult {
    let evidence_dir = options.out_dir.join(&options.run_id).join(&spec.name);

    if options.hosted_runner && spec.is_local_only() {
        return ScenarioRunResult {
            scenario: spec.name.clone(),
            os: options.os.as_str().to_owned(),
            arch: options.arch,
            status: ScenarioStatus::Skipped(spec.skip_reason()),
            seconds: 0.0,
            evidence_dir,
            kept_vm: false,
            evidence_error: None,
        };
    }

    let start_mono = clock.monotonic();
    let work_dir = options
        .out_dir
        .join(&options.run_id)
        .join("vms")
        .join(&spec.name);
    let mut vm_spec = VmSpec::isolated(
        format!("{}-{}-{}", spec.name, options.os, options.arch),
        options.os.as_str(),
        options.arch,
        options.base_disk.clone(),
        work_dir,
    );
    vm_spec.secure_boot = !spec.requires_test_signing;

    let vm = match backend.create(&vm_spec) {
        Ok(h) => h,
        Err(err) => {
            return ScenarioRunResult {
                scenario: spec.name.clone(),
                os: options.os.as_str().to_owned(),
                arch: options.arch,
                status: ScenarioStatus::Error(err.to_string()),
                seconds: elapsed_secs(start_mono, clock.monotonic()),
                evidence_dir,
                kept_vm: false,
                evidence_error: None,
            };
        }
    };

    let run_result = (|| -> Result<()> {
        backend.revert(&vm, &options.clean_snapshot)?;
        backend.start(&vm)?;

        let mut ctx = options.template_ctx.clone();
        // Expand scenario-local vars (allowing references to env/artefact/fixtures).
        for (k, raw_v) in &spec.vars {
            let expanded = render_template(raw_v, &ctx)?;
            ctx.vars.insert(k.clone(), expanded);
        }

        for (index, step) in spec.steps.iter().enumerate() {
            execute_step(step, index, &vm, backend, &ctx, &evidence_dir, options)?;
        }
        Ok(())
    })();

    let status = match run_result {
        Ok(()) => ScenarioStatus::Passed,
        Err(VmError::LauncherError(msg)) => {
            let _ = collect_evidence(
                &vm,
                backend,
                &evidence_dir,
                &[],
                true,
                true,
                options.credentials.as_ref(),
            );
            ScenarioStatus::Error(msg)
        }
        Err(VmError::Assertion(msg)) => {
            let _ = collect_evidence(
                &vm,
                backend,
                &evidence_dir,
                &[],
                true,
                true,
                options.credentials.as_ref(),
            );
            ScenarioStatus::Failed(msg)
        }
        Err(err) => {
            let _ = collect_evidence(
                &vm,
                backend,
                &evidence_dir,
                &[],
                false,
                true,
                options.credentials.as_ref(),
            );
            ScenarioStatus::Error(err.to_string())
        }
    };

    if !options.keep {
        let _ = backend.stop(&vm);
        let _ = backend.destroy(&vm);
    }

    ScenarioRunResult {
        scenario: spec.name.clone(),
        os: options.os.as_str().to_owned(),
        arch: options.arch,
        status,
        seconds: elapsed_secs(start_mono, clock.monotonic()),
        evidence_dir,
        kept_vm: options.keep,
        evidence_error: None,
    }
}

/// Runs `spec` on an existing, running VM (#240: a fleet lab member) in
/// place: no overlay is created, reverted, stopped or destroyed, because the
/// fleet owns the VM's lifetime. Evidence goes to `evidence_dir`, always
/// collected (a fleet run reports evidence for every VM), and is scrubbed of
/// `options.credentials` only: a caller with other secrets (the fleet lab's
/// token and registration code) scrubs them itself. A collection failure is
/// reported in [`ScenarioRunResult::evidence_error`], apart from the verdict.
#[must_use]
pub fn run_scenario_on(
    spec: &ScenarioSpec,
    vm: &VmHandle,
    backend: &dyn VmBackend,
    clock: &dyn Clock,
    options: &RunOptions,
    evidence_dir: &Path,
) -> ScenarioRunResult {
    let start_mono = clock.monotonic();
    let result = (|| -> Result<()> {
        let mut ctx = options.template_ctx.clone();
        for (k, raw_v) in &spec.vars {
            let expanded = render_template(raw_v, &ctx)?;
            ctx.vars.insert(k.clone(), expanded);
        }
        for (index, step) in spec.steps.iter().enumerate() {
            execute_step(step, index, vm, backend, &ctx, evidence_dir, options)?;
        }
        Ok(())
    })();
    let failed = result.is_err();
    let status = match result {
        Ok(()) => ScenarioStatus::Passed,
        Err(VmError::Assertion(msg)) => ScenarioStatus::Failed(msg),
        Err(VmError::LauncherError(msg)) => ScenarioStatus::Error(msg),
        Err(err) => ScenarioStatus::Error(err.to_string()),
    };
    let evidence_error = collect_evidence(
        vm,
        backend,
        evidence_dir,
        &[],
        false,
        failed,
        options.credentials.as_ref(),
    )
    .err()
    .map(|e| e.to_string());
    ScenarioRunResult {
        scenario: spec.name.clone(),
        os: options.os.as_str().to_owned(),
        arch: options.arch,
        status,
        seconds: elapsed_secs(start_mono, clock.monotonic()),
        evidence_dir: evidence_dir.to_path_buf(),
        kept_vm: true,
        evidence_error,
    }
}

/// Runs multiple scenarios across up to `options.jobs` parallel workers, preserving
/// deterministic output order matching `scenarios`.
pub fn run_scenarios_parallel<B, C>(
    scenarios: &[ScenarioSpec],
    backend: Arc<B>,
    clock: Arc<C>,
    options: &RunOptions,
) -> Vec<ScenarioRunResult>
where
    B: VmBackend + 'static,
    C: Clock + Send + Sync + 'static,
{
    let workers = options.jobs.max(1).min(scenarios.len().max(1));
    if workers <= 1 {
        return scenarios
            .iter()
            .map(|s| run_scenario(s, backend.as_ref(), clock.as_ref(), options))
            .collect();
    }

    let next_index = Arc::new(Mutex::new(0usize));
    let results: Arc<Mutex<Vec<Option<ScenarioRunResult>>>> =
        Arc::new(Mutex::new(vec![None; scenarios.len()]));

    thread::scope(|scope| {
        for _ in 0..workers {
            let backend = Arc::clone(&backend);
            let clock = Arc::clone(&clock);
            let next_index = Arc::clone(&next_index);
            let results = Arc::clone(&results);
            scope.spawn(move || {
                loop {
                    let idx = {
                        let Ok(mut guard) = next_index.lock() else {
                            break;
                        };
                        let current = *guard;
                        if current >= scenarios.len() {
                            break;
                        }
                        *guard += 1;
                        current
                    };
                    let res =
                        run_scenario(&scenarios[idx], backend.as_ref(), clock.as_ref(), options);
                    if let Ok(mut out) = results.lock() {
                        out[idx] = Some(res);
                    }
                }
            });
        }
    });

    results
        .lock()
        .map(|mut g| g.drain(..).flatten().collect())
        .unwrap_or_default()
}

fn execute_step(
    step: &ScenarioStep,
    index: usize,
    vm: &VmHandle,
    backend: &dyn VmBackend,
    ctx: &TemplateContext,
    evidence_dir: &Path,
    options: &RunOptions,
) -> Result<()> {
    let step_label = step
        .id
        .clone()
        .unwrap_or_else(|| format!("step-{}", index + 1));
    let run_as = step.run_as.unwrap_or(ExecAs::PalUser);

    match step.kind {
        StepKind::Drop => {
            let dest = expand_required(step.dest.as_deref(), "dest", &step_label, ctx)?;
            if let Some(ref src) = step.src {
                let src_expanded = render_template(src, ctx)?;
                backend.copy_in(vm, Path::new(&src_expanded), &dest)?;
            } else if let Some(ref content) = step.content {
                let body = render_template(content, ctx)?;
                let staging = vm.work_dir.join(format!("drop-{index}.tmp"));
                fs::create_dir_all(&vm.work_dir)
                    .map_err(|e| VmError::io("creating drop staging dir", e))?;
                fs::write(&staging, body.as_bytes())
                    .map_err(|e| VmError::io("writing drop staging file", e))?;
                let res = backend.copy_in(vm, &staging, &dest);
                let _ = fs::remove_file(&staging);
                res?;
            } else {
                return Err(VmError::InvalidInput(format!(
                    "{step_label}: `drop` requires either `src` or `content`"
                )));
            }
            Ok(())
        }
        StepKind::Run => {
            let path = expand_required(step.path.as_deref(), "path", &step_label, ctx)?;
            let marker = match step.marker.as_deref() {
                Some(m) => render_template(m, ctx)?,
                None => format!(r"C:\Windows\Temp\pal-marker-{index}.txt"),
            };
            let mut helper_args = vec![
                "--target".to_owned(),
                path.clone(),
                "--marker".to_owned(),
                marker,
                "--as".to_owned(),
                run_as.as_str().to_owned(),
            ];
            if let Some(ref launcher) = step.launcher {
                helper_args.push("--launcher".to_owned());
                helper_args.push(render_template(launcher, ctx)?);
            }
            for arg in &step.args {
                helper_args.push(render_template(arg, ctx)?);
            }

            let mut req =
                ExecRequest::new(r"C:\PalisadeTest\pal-guest-helper.exe", helper_args, run_as);
            if let Some(t) = step.timeout_secs {
                req.timeout_secs = t;
            }
            let out = backend.exec(vm, &req)?;
            let report: HelperReport = serde_json::from_str(out.stdout.trim()).map_err(|e| {
                VmError::LauncherError(format!(
                    "{step_label}: pal-guest-helper crashed or returned invalid JSON (exit {}): {e}; stderr: {}",
                    out.exit_code,
                    out.stderr.trim()
                ))
            })?;

            if report.classification == HelperClassification::LauncherError {
                return Err(VmError::LauncherError(format!(
                    "{step_label}: launcher error invoking `{path}` (os_error={:?}, exit={:?}): {}",
                    report.os_error_code,
                    report.exit_code,
                    report.stderr.trim()
                )));
            }

            let expected = step.outcome.unwrap_or(ExpectedOutcome::Allowed);
            verify_run_outcome(&step_label, &path, expected, &report, vm, backend)
        }
        StepKind::RunScript => {
            let script = expand_required(step.script.as_deref(), "script", &step_label, ctx)?;
            let mut req = ExecRequest::new(
                "powershell.exe",
                vec![
                    "-NoProfile".to_owned(),
                    "-NonInteractive".to_owned(),
                    "-ExecutionPolicy".to_owned(),
                    "Bypass".to_owned(),
                    "-Command".to_owned(),
                    script,
                ],
                run_as,
            );
            if let Some(t) = step.timeout_secs {
                req.timeout_secs = t;
            }
            let out = backend.exec(vm, &req)?;
            let expected = step.outcome.unwrap_or(ExpectedOutcome::Allowed);
            match expected {
                ExpectedOutcome::Allowed | ExpectedOutcome::Audited => {
                    if out.exit_code != 0 {
                        return Err(VmError::Assertion(format!(
                            "{step_label}: script exited with {}: {}",
                            out.exit_code,
                            out.stderr.trim()
                        )));
                    }
                }
                ExpectedOutcome::Blocked => {
                    if out.exit_code == 0 {
                        return Err(VmError::Assertion(format!(
                            "{step_label}: expected script to be blocked, but it exited 0"
                        )));
                    }
                    if !is_policy_block_error_code(out.exit_code) {
                        return Err(VmError::LauncherError(format!(
                            "{step_label}: script failed with non-policy exit code {}: {}",
                            out.exit_code,
                            out.stderr.trim()
                        )));
                    }
                }
                ExpectedOutcome::Prompted => {
                    if out.exit_code == 0 {
                        return Err(VmError::Assertion(format!(
                            "{step_label}: expected prompt, but script ran cleanly"
                        )));
                    }
                }
            }
            Ok(())
        }
        StepKind::InstallMsi => {
            let msi = expand_required(step.msi.as_deref(), "msi", &step_label, ctx)?;
            let mut args = vec![
                "/i".to_owned(),
                msi,
                "/qn".to_owned(),
                "/norestart".to_owned(),
            ];
            for extra in &step.args {
                args.push(render_template(extra, ctx)?);
            }
            let req = ExecRequest::new("msiexec.exe", args, ExecAs::PalAdmin);
            let out = backend.exec(vm, &req)?;
            if out.exit_code != 0 && out.exit_code != 3010 {
                return Err(VmError::Assertion(format!(
                    "{step_label}: msiexec failed with exit code {}: {}",
                    out.exit_code,
                    out.stderr.trim()
                )));
            }
            Ok(())
        }
        StepKind::ApplyPolicy => {
            let policy = expand_required(step.policy.as_deref(), "policy", &step_label, ctx)?;
            let req = ExecRequest::new(
                "pal.exe",
                vec!["policy".to_owned(), "import".to_owned(), policy],
                ExecAs::PalAdmin,
            );
            let out = backend.exec(vm, &req)?;
            if out.exit_code != 0 {
                return Err(VmError::Assertion(format!(
                    "{step_label}: pal policy import exited {}: {}",
                    out.exit_code,
                    out.stderr.trim()
                )));
            }
            Ok(())
        }
        StepKind::SetMode => {
            let mode = step.mode.ok_or_else(|| {
                VmError::InvalidInput(format!("{step_label}: `set_mode` requires `mode`"))
            })?;
            let req = ExecRequest::new(
                "pal.exe",
                vec!["mode".to_owned(), mode.as_str().to_owned()],
                ExecAs::PalAdmin,
            );
            let out = backend.exec(vm, &req)?;
            if out.exit_code != 0 {
                return Err(VmError::Assertion(format!(
                    "{step_label}: setting mode `{}` failed ({}): {}",
                    mode.as_str(),
                    out.exit_code,
                    out.stderr.trim()
                )));
            }
            Ok(())
        }
        StepKind::Reboot => {
            let req = ExecRequest::new(
                "shutdown.exe",
                vec!["/r".to_owned(), "/t".to_owned(), "0".to_owned()],
                ExecAs::PalAdmin,
            );
            let _ = backend.exec(vm, &req)?;
            backend.stop(vm)?;
            backend.start(vm)?;
            Ok(())
        }
        StepKind::Wait => {
            let secs = step.seconds.unwrap_or(0);
            if options.real_sleep && secs > 0 {
                thread::sleep(Duration::from_secs(secs));
            }
            Ok(())
        }
        StepKind::ExpectEvent => {
            let event_type =
                expand_required(step.event_type.as_deref(), "event_type", &step_label, ctx)?;
            let contains = step
                .contains
                .as_deref()
                .map(|c| render_template(c, ctx))
                .transpose()?;
            let events = fetch_palisade_events(vm, backend)?;
            let wanted_outcome = step.outcome.map(|o| match o {
                ExpectedOutcome::Allowed => "allow",
                ExpectedOutcome::Blocked => "deny",
                ExpectedOutcome::Audited => "audit",
                ExpectedOutcome::Prompted => "prompt",
            });
            let matched = events.iter().any(|ev| {
                let type_ok = ev["event_type"]
                    .as_str()
                    .is_some_and(|t| t.eq_ignore_ascii_case(&event_type));
                let outcome_ok = wanted_outcome.is_none_or(|want| {
                    ev["outcome"]
                        .as_str()
                        .is_some_and(|got| got.eq_ignore_ascii_case(want))
                });
                let contains_ok = contains.as_deref().is_none_or(|needle| {
                    ev.to_string()
                        .to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase())
                });
                type_ok && outcome_ok && contains_ok
            });
            if !matched {
                return Err(VmError::Assertion(format!(
                    "{step_label}: expected Palisade event `{event_type}` (outcome={wanted_outcome:?}, contains={contains:?}) not found in {} recorded event(s)",
                    events.len()
                )));
            }
            Ok(())
        }
        StepKind::ExpectOsEvent => {
            let channel = expand_required(step.channel.as_deref(), "channel", &step_label, ctx)?;
            let event_id = step.event_id.ok_or_else(|| {
                VmError::InvalidInput(format!(
                    "{step_label}: `expect_os_event` requires `event_id`"
                ))
            })?;
            let contains = step
                .contains
                .as_deref()
                .map(|c| render_template(c, ctx))
                .transpose()?;
            let events = fetch_palisade_events(vm, backend)?;
            let id_str = event_id.to_string();
            let matched = events.iter().any(|ev| {
                let ch_ok = ev["channel"].as_str().is_some_and(|c| {
                    c.to_ascii_lowercase()
                        .contains(&channel.to_ascii_lowercase())
                });
                let id_ok = ev["event_type"].as_str() == Some(id_str.as_str())
                    || ev["source"]["event_id"].as_u64() == Some(u64::from(event_id));
                let contains_ok = contains.as_deref().is_none_or(|needle| {
                    ev.to_string()
                        .to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase())
                });
                ch_ok && id_ok && contains_ok
            });
            if !matched {
                return Err(VmError::Assertion(format!(
                    "{step_label}: expected OS event id {event_id} in channel `{channel}` not found"
                )));
            }
            Ok(())
        }
        StepKind::ExpectFile => {
            let path = expand_required(step.path.as_deref(), "path", &step_label, ctx)?;
            let expect_exists = step.exists.unwrap_or(true);
            let req = ExecRequest::new(
                "powershell.exe",
                vec![
                    "-NoProfile".to_owned(),
                    "-Command".to_owned(),
                    format!("Test-Path -LiteralPath '{}'", path.replace('\'', "''")),
                ],
                ExecAs::PalAdmin,
            );
            let out = backend.exec(vm, &req)?;
            let exists = out.exit_code == 0 && out.stdout.trim().eq_ignore_ascii_case("true");
            if exists != expect_exists {
                return Err(VmError::Assertion(format!(
                    "{step_label}: expected `{path}` exists={expect_exists}, observed exists={exists}"
                )));
            }
            Ok(())
        }
        StepKind::ExpectService => {
            let svc = expand_required(step.service.as_deref(), "service", &step_label, ctx)?;
            let want = step.state.ok_or_else(|| {
                VmError::InvalidInput(format!("{step_label}: `expect_service` requires `state`"))
            })?;
            let req = ExecRequest::new(
                "sc.exe",
                vec!["query".to_owned(), svc.clone()],
                ExecAs::PalAdmin,
            );
            let out = backend.exec(vm, &req)?;
            let observed = if out.exit_code == 1060 || out.stderr.contains("1060") {
                ServiceState::Absent
            } else if out.stdout.contains("RUNNING") {
                ServiceState::Running
            } else {
                ServiceState::Stopped
            };
            if observed != want {
                return Err(VmError::Assertion(format!(
                    "{step_label}: service `{svc}` expected state {want:?}, observed {observed:?}"
                )));
            }
            Ok(())
        }
        StepKind::Tamper => {
            let action = step.action.ok_or_else(|| {
                VmError::InvalidInput(format!("{step_label}: `tamper` requires `action`"))
            })?;
            let target = expand_required(step.target.as_deref(), "target", &step_label, ctx)?;
            let req = match action {
                TamperAction::StopService => {
                    ExecRequest::new("sc.exe", vec!["stop".to_owned(), target], run_as)
                }
                TamperAction::DeleteService => {
                    ExecRequest::new("sc.exe", vec!["delete".to_owned(), target], run_as)
                }
                TamperAction::ModifyBinary | TamperAction::CorruptPolicyCache => ExecRequest::new(
                    "powershell.exe",
                    vec![
                        "-NoProfile".to_owned(),
                        "-Command".to_owned(),
                        format!(
                            "Set-Content -LiteralPath '{}' -Value 'TAMPERED'",
                            target.replace('\'', "''")
                        ),
                    ],
                    run_as,
                ),
            };
            let out = backend.exec(vm, &req)?;
            let expected = step.outcome.unwrap_or(ExpectedOutcome::Blocked);
            match expected {
                ExpectedOutcome::Blocked => {
                    if out.exit_code == 0 {
                        return Err(VmError::Assertion(format!(
                            "{step_label}: tamper action {action:?} succeeded when block was expected"
                        )));
                    }
                }
                ExpectedOutcome::Allowed | ExpectedOutcome::Audited => {
                    if out.exit_code != 0 {
                        return Err(VmError::Assertion(format!(
                            "{step_label}: tamper action {action:?} failed ({})",
                            out.exit_code
                        )));
                    }
                }
                ExpectedOutcome::Prompted => {}
            }
            Ok(())
        }
        StepKind::Collect => collect_evidence(
            vm,
            backend,
            evidence_dir,
            &step.channels,
            step.include_etw.unwrap_or(false),
            false,
            options.credentials.as_ref(),
        ),
    }
}

/// Strictly validates an execution [`HelperReport`] against [`ExpectedOutcome`].
///
/// For [`ExpectedOutcome::Blocked`], requires ALL THREE proofs:
/// 1. Process never started (`!report.marker_created`).
/// 2. OS returned a blocked/access-denied error (`HelperClassification::BlockedByPolicy`).
/// 3. A matching Palisade `deny` event was recorded for `target_path`.
pub fn verify_run_outcome(
    step_label: &str,
    target_path: &str,
    expected: ExpectedOutcome,
    report: &HelperReport,
    vm: &VmHandle,
    backend: &dyn VmBackend,
) -> Result<()> {
    match expected {
        ExpectedOutcome::Blocked => {
            if report.marker_created {
                return Err(VmError::Assertion(format!(
                    "{step_label}: UNEXPECTED ALLOW — `{target_path}` executed and created its marker file when `blocked` was expected"
                )));
            }
            if report.classification != HelperClassification::BlockedByPolicy {
                return Err(VmError::LauncherError(format!(
                    "{step_label}: `{target_path}` did not report a policy block (classification={:?}, os_error={:?}, exit={:?})",
                    report.classification, report.os_error_code, report.exit_code
                )));
            }
            let events = fetch_palisade_events(vm, backend)?;
            let base_name = target_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(target_path)
                .to_ascii_lowercase();
            let has_deny = events.iter().any(|ev| {
                ev["outcome"]
                    .as_str()
                    .is_some_and(|o| o.eq_ignore_ascii_case("deny"))
                    && ev["target_path"]
                        .as_str()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&base_name))
            });
            if !has_deny {
                return Err(VmError::Assertion(format!(
                    "{step_label}: `{target_path}` was blocked by OS error {:?}, but no matching Palisade deny event was found",
                    report.os_error_code
                )));
            }
            Ok(())
        }
        ExpectedOutcome::Allowed => {
            if !report.marker_created || report.classification != HelperClassification::Allowed {
                return Err(VmError::Assertion(format!(
                    "{step_label}: expected `{target_path}` to be allowed, observed classification={:?}, marker_created={}",
                    report.classification, report.marker_created
                )));
            }
            Ok(())
        }
        ExpectedOutcome::Audited => {
            if !report.marker_created {
                return Err(VmError::Assertion(format!(
                    "{step_label}: expected `{target_path}` to run in audit mode, but marker was not created (classification={:?})",
                    report.classification
                )));
            }
            let events = fetch_palisade_events(vm, backend)?;
            let base_name = target_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(target_path)
                .to_ascii_lowercase();
            let has_audit = events.iter().any(|ev| {
                ev["outcome"]
                    .as_str()
                    .is_some_and(|o| o.eq_ignore_ascii_case("audit"))
                    && ev["target_path"]
                        .as_str()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&base_name))
            });
            if !has_audit {
                return Err(VmError::Assertion(format!(
                    "{step_label}: `{target_path}` ran, but no matching Palisade audit event was recorded"
                )));
            }
            Ok(())
        }
        ExpectedOutcome::Prompted => {
            if report.classification != HelperClassification::Prompted {
                return Err(VmError::Assertion(format!(
                    "{step_label}: expected `{target_path}` to be prompted, observed {:?}",
                    report.classification
                )));
            }
            Ok(())
        }
    }
}

/// The agent's runtime event sink in a guest: every kept canonical event,
/// one JSON object per line (`[local_events] enabled = true`, #197). It is
/// the record of what the agent actually decided at run time; the
/// `pal agent events tail` store holds only operator `explain` traces, so
/// it is no evidence that an execution happened.
pub const RUNTIME_EVENTS_FILE: &str = r"C:\ProgramData\Palisade\events\events.jsonl";

/// How many of the newest runtime events a check reads.
pub const RUNTIME_EVENTS_TAIL: u32 = 1000;

/// The guest script that prints the newest runtime events. A missing sink
/// fails it, rather than reading as "no events".
#[must_use]
pub fn runtime_events_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; \
         if (-not (Test-Path -LiteralPath '{RUNTIME_EVENTS_FILE}')) \
         {{ throw 'no runtime event sink at {RUNTIME_EVENTS_FILE}: set [local_events] enabled = true in agent.toml' }}; \
         Get-Content -LiteralPath '{RUNTIME_EVENTS_FILE}' -Tail {RUNTIME_EVENTS_TAIL} -Encoding UTF8"
    )
}

/// Fetches the agent's recent runtime events from its local event sink
/// ([`RUNTIME_EVENTS_FILE`]). A failed read is an error, not an empty list.
pub(crate) fn fetch_palisade_events(
    vm: &VmHandle,
    backend: &dyn VmBackend,
) -> Result<Vec<serde_json::Value>> {
    let req = ExecRequest::new(
        "powershell.exe",
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-Command".to_owned(),
            runtime_events_script(),
        ],
        ExecAs::PalAdmin,
    );
    let out = backend.exec(vm, &req)?;
    if out.exit_code != 0 {
        return Err(VmError::LauncherError(format!(
            "reading the agent's runtime events ({RUNTIME_EVENTS_FILE}) exited {}: {}",
            out.exit_code,
            out.stderr.trim()
        )));
    }
    parse_runtime_events(&out.stdout)
}

/// Reads runtime event lines (canonical events, one per line) into the
/// fields scenario checks match on. Blank lines are skipped; a line that is
/// not a JSON object is an error.
pub fn parse_runtime_events(stdout: &str) -> Result<Vec<serde_json::Value>> {
    stdout
        .lines()
        .map(|l| l.trim().trim_start_matches('\u{feff}'))
        .filter(|l| !l.is_empty())
        .map(|line| {
            let ev: serde_json::Value = serde_json::from_str(line)
                .map_err(|e| VmError::Parse(format!("decoding a runtime event line: {e}")))?;
            if !ev.is_object() {
                return Err(VmError::Parse(
                    "a runtime event line is not a JSON object".to_owned(),
                ));
            }
            Ok(normalize_event(ev))
        })
        .collect()
}

/// The check vocabulary (`allow`, `deny`, `audit`, `prompt`) for an
/// outcome as the agent writes it: a canonical event's `allowed`,
/// `blocked` or `audited`, or a decision trace's lowercased policy outcome
/// (`blocked`, `allowedaudit`, `allowedoverride`, `pendinguser`).
#[must_use]
pub fn normalize_outcome(outcome: &str) -> Option<&'static str> {
    match outcome.to_ascii_lowercase().as_str() {
        "allow" | "allowed" | "allowedoverride" => Some("allow"),
        "deny" | "block" | "blocked" => Some("deny"),
        "audit" | "audited" | "allowedaudit" => Some("audit"),
        "prompt" | "prompted" | "pendinguser" => Some("prompt"),
        _ => None,
    }
}

/// Adds the fields scenario checks match on to one event, keeping fields
/// already present: the normalised `outcome`, `target_path` (from a
/// canonical event's `file.path`, or a trace's `path`), `channel` (from
/// `source.channel`) and `event_type`.
fn normalize_event(mut ev: serde_json::Value) -> serde_json::Value {
    let Some(map) = ev.as_object_mut() else {
        return ev;
    };
    if let Some(outcome) = map
        .get("outcome")
        .and_then(|o| o.as_str())
        .and_then(normalize_outcome)
    {
        map.insert("outcome".to_owned(), outcome.into());
    }
    if !map.contains_key("target_path") {
        let path = map
            .get("file")
            .and_then(|f| f.get("path").or_else(|| f.get("path_normalised")))
            .or_else(|| map.get("path"))
            .cloned();
        if let Some(path) = path {
            map.insert("target_path".to_owned(), path);
        }
    }
    if !map.contains_key("channel")
        && let Some(channel) = map.get("source").and_then(|s| s.get("channel")).cloned()
    {
        map.insert("channel".to_owned(), channel);
    }
    map.entry("event_type")
        .or_insert_with(|| "exec.decision".into());
    ev
}

/// Collects structured diagnostic evidence into `evidence_dir`:
/// - `agent.log` (redacted)
/// - `event-queue.json` (redacted)
/// - `evtx/<channel>.evtx` exported via `wevtutil epl`
/// - `trace.etl` ETW capture hook (when `include_etw` is true)
/// - `failure-screenshot.<fmt>` (when `capture_screenshot` is true and backend supports it)
///
/// # Errors
///
/// Returns [`VmError::Io`] if creating the host evidence directory or writing files fails.
pub fn collect_evidence(
    vm: &VmHandle,
    backend: &dyn VmBackend,
    evidence_dir: &Path,
    extra_channels: &[String],
    include_etw: bool,
    capture_screenshot: bool,
    creds: Option<&GuestCredentials>,
) -> Result<()> {
    fs::create_dir_all(evidence_dir).map_err(|e| {
        VmError::io(
            format!("creating evidence dir {}", evidence_dir.display()),
            e,
        )
    })?;

    // 1. Agent log (copy out + redact).
    let agent_log_host = evidence_dir.join("agent.log");
    if backend
        .copy_out(
            vm,
            r"C:\ProgramData\Palisade\logs\agent.log",
            &agent_log_host,
        )
        .is_ok()
    {
        scrub_host_text_file(&agent_log_host, creds)?;
    }

    // 2. Event queue JSON (copy out or query via pal.exe, then redact).
    let queue_host = evidence_dir.join("event-queue.json");
    if backend
        .copy_out(
            vm,
            r"C:\ProgramData\Palisade\data\event-queue.json",
            &queue_host,
        )
        .is_err()
        && let Ok(events) = fetch_palisade_events(vm, backend)
    {
        let raw = serde_json::to_string_pretty(&events).unwrap_or_else(|_| "[]".to_owned());
        let scrubbed = redact_secrets(&raw, creds, &[]);
        fs::write(&queue_host, scrubbed)
            .map_err(|e| VmError::io(format!("writing {}", queue_host.display()), e))?;
    } else if queue_host.exists() {
        scrub_host_text_file(&queue_host, creds)?;
    }

    // 3. Windows Event Log channels via `wevtutil epl`.
    let evtx_dir = evidence_dir.join("evtx");
    fs::create_dir_all(&evtx_dir)
        .map_err(|e| VmError::io(format!("creating {}", evtx_dir.display()), e))?;

    let mut channel_list: Vec<(String, String)> = EVIDENCE_CHANNELS
        .iter()
        .map(|(ch, file)| ((*ch).to_owned(), (*file).to_owned()))
        .collect();
    for ch in extra_channels {
        let safe_file = format!(
            "{}.evtx",
            ch.chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                })
                .collect::<String>()
        );
        if !channel_list.iter().any(|(existing, _)| existing == ch) {
            channel_list.push((ch.clone(), safe_file));
        }
    }

    for (channel, file_name) in channel_list {
        let guest_evtx = format!(r"C:\Windows\Temp\pal-evtx-{file_name}");
        let req = ExecRequest::new(
            "wevtutil.exe",
            vec![
                "epl".to_owned(),
                channel,
                guest_evtx.clone(),
                "/ow:true".to_owned(),
            ],
            ExecAs::PalAdmin,
        );
        if backend.exec(vm, &req).is_ok() {
            let _ = backend.copy_out(vm, &guest_evtx, &evtx_dir.join(&file_name));
        }
    }

    // 4. Optional ETW trace capture hook (`logman`).
    if include_etw {
        let guest_etl = r"C:\Windows\Temp\palisade-trace.etl";
        let req = ExecRequest::new(
            "logman.exe",
            vec![
                "create".to_owned(),
                "trace".to_owned(),
                "PalisadeVmTrace".to_owned(),
                "-o".to_owned(),
                guest_etl.to_owned(),
                "-ow".to_owned(),
            ],
            ExecAs::PalAdmin,
        );
        if backend.exec(vm, &req).is_ok() {
            let _ = backend.copy_out(vm, guest_etl, &evidence_dir.join("trace.etl"));
        }
    }

    // 5. Failure screenshot when requested and supported by the backend.
    if capture_screenshot && let Ok(Some(shot)) = backend.screenshot(vm) {
        let shot_path = evidence_dir.join(format!("failure-screenshot.{}", shot.format));
        fs::write(&shot_path, &shot.bytes)
            .map_err(|e| VmError::io(format!("writing {}", shot_path.display()), e))?;
    }

    Ok(())
}

fn scrub_host_text_file(path: &Path, creds: Option<&GuestCredentials>) -> Result<()> {
    let text = fs::read_to_string(path)
        .map_err(|e| VmError::io(format!("reading {}", path.display()), e))?;
    let scrubbed = redact_secrets(&text, creds, &[]);
    fs::write(path, scrubbed).map_err(|e| VmError::io(format!("writing {}", path.display()), e))
}

fn expand_required(
    raw: Option<&str>,
    field: &str,
    step_label: &str,
    ctx: &TemplateContext,
) -> Result<String> {
    let val = raw.ok_or_else(|| {
        VmError::InvalidInput(format!("{step_label}: missing required field `{field}`"))
    })?;
    render_template(val, ctx)
}

fn elapsed_secs(
    start: palisade_core::platform::MonotonicTime,
    end: palisade_core::platform::MonotonicTime,
) -> f64 {
    let micros = end.0.saturating_sub(start.0);
    #[expect(
        clippy::cast_precision_loss,
        reason = "scenario wall-clock duration in seconds only needs millisecond display precision"
    )]
    {
        (micros as f64) / 1_000_000.0
    }
}

#[cfg(test)]
mod runtime_events_tests {
    use super::*;

    #[test]
    fn events_come_from_the_runtime_sink_not_the_explain_store() {
        let script = runtime_events_script();
        assert!(script.contains(RUNTIME_EVENTS_FILE), "{script}");
        assert!(script.contains("-Tail 1000"), "{script}");
        assert!(
            script.contains("throw"),
            "a missing sink must fail: {script}"
        );
        assert!(!script.contains("events tail"), "{script}");
    }

    #[test]
    fn canonical_runtime_events_are_read_with_the_agents_outcomes() {
        // Two canonical events as the sink writes them, and a blank line.
        let lines = concat!(
            r#"{"event_type":"exec.decision","outcome":"blocked","file":{"path":"C:\\Users\\paluser\\AppData\\Local\\Temp\\pal-fleet-fixture.exe"}}"#,
            "\n\n",
            r#"{"event_type":"exec.decision","outcome":"audited","file":{"path_normalised":"%TEMP%\\a.exe"},"source":{"channel":"CodeIntegrity/Operational","event_id":3077}}"#,
            "\n"
        );
        let events = parse_runtime_events(lines).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["outcome"], "deny");
        assert!(
            events[0]["target_path"]
                .as_str()
                .unwrap()
                .ends_with("pal-fleet-fixture.exe")
        );
        assert_eq!(events[1]["outcome"], "audit");
        assert_eq!(events[1]["target_path"], "%TEMP%\\a.exe");
        assert_eq!(events[1]["channel"], "CodeIntegrity/Operational");
        assert!(parse_runtime_events("not json").is_err());
        assert!(parse_runtime_events("[1]").is_err());
        assert!(parse_runtime_events("").unwrap().is_empty());
    }

    #[test]
    fn the_agents_outcome_spellings_are_normalised() {
        // `StoredTrace::from_trace` lowercases the policy outcome's Debug
        // name; canonical events use snake_case.
        for (raw, want) in [
            ("blocked", "deny"),
            ("Blocked", "deny"),
            ("allowedaudit", "audit"),
            ("audited", "audit"),
            ("allowed", "allow"),
            ("allowedoverride", "allow"),
            ("pendinguser", "prompt"),
        ] {
            assert_eq!(normalize_outcome(raw), Some(want), "{raw}");
        }
        assert_eq!(normalize_outcome("ignored"), None);
        assert_eq!(normalize_outcome("none"), None);
    }
}
