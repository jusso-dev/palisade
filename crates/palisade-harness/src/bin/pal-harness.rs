//! `pal-harness`: the standalone assessor-style application control test
//! harness. Runs without a server and writes a JSON report and an HTML
//! summary.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;
use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_harness::artefact::{ArtefactManifest, ArtefactSet, hex};
use palisade_harness::executor::StdExecutor;
use palisade_harness::location::HostPaths;
use palisade_harness::plan::{HarnessConfig, RunAs, build_plan};
use palisade_harness::report::{Report, html_summary};
use palisade_harness::runner::{NoCorrelator, PolicyAllows, RunOptions, run};
use ring::rand::SecureRandom as _;

/// Assessor-style Essential Eight application control test harness.
///
/// Stages benign, hash-pinned test artefacts in every location the current
/// user can write to, tries to run each one, and reports whether it ran.
/// Only use it on systems you own or are allowed to test.
#[derive(Debug, Parser)]
#[command(name = "pal-harness", version, about)]
struct Args {
    /// Write the JSON report here.
    #[arg(long, value_name = "PATH", required_unless_present = "dry_run")]
    report: Option<PathBuf>,
    /// Write the HTML summary here (default: the report path with `.html`).
    #[arg(long, value_name = "PATH")]
    html: Option<PathBuf>,
    /// Harness configuration (JSON). Defaults come from the environment.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Artefact folder with `manifest.json`. Without it only the built-in
    /// script artefacts are available and other types are skipped.
    #[arg(long, value_name = "DIR")]
    artefacts: Option<PathBuf>,
    /// Policy allows (JSON `{"file_sha256":[...],"signer_sha256":[...]}`);
    /// a match with a harness artefact invalidates the run.
    #[arg(long, value_name = "PATH")]
    policy_allows: Option<PathBuf>,
    /// Sign the report with this key file (at least 32 bytes).
    #[arg(long, value_name = "PATH")]
    signing_key_file: Option<PathBuf>,
    /// Print the planned attempts as JSON and run nothing.
    #[arg(long)]
    dry_run: bool,
}

/// The wall clock for the standalone tool.
struct SystemClock(Instant);

impl Clock for SystemClock {
    fn now_utc(&self) -> UtcTime {
        #[expect(
            clippy::disallowed_methods,
            reason = "the standalone harness binary's only wall-clock read (#213)"
        )]
        let now = std::time::SystemTime::now();
        let micros = now
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
        UtcTime(micros)
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(u64::try_from(self.0.elapsed().as_micros()).unwrap_or(u64::MAX))
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn env_path(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn default_config() -> HarnessConfig {
    let temp = env_path("TEMP").or_else(|| env_path("TMPDIR"));
    let work = temp.as_deref().map_or_else(String::new, |t| {
        format!("{}\\pal-harness-work", t.trim_end_matches(['\\', '/']))
    });
    HarnessConfig {
        run_as: RunAs::CurrentUser,
        host_paths: HostPaths {
            user_profile: env_path("USERPROFILE"),
            temp,
            tmp: env_path("TMP"),
            windir: env_path("WINDIR"),
            browser_dirs: Vec::new(),
            mail_dirs: Vec::new(),
        },
        work_dir: work,
        ..HarnessConfig::default()
    }
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut b = vec![0u8; n];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "the OS random number generator failed".to_owned())?;
    Ok(b)
}

fn main_inner(args: Args) -> Result<ExitCode, String> {
    let mut config = match &args.config {
        Some(p) => read_json::<HarnessConfig>(p)?,
        None => default_config(),
    };
    if config.work_dir.is_empty() {
        config.work_dir = default_config().work_dir;
    }
    let artefacts = match &args.artefacts {
        Some(dir) => ArtefactSet::load_dir(dir).map_err(|e| e.to_string())?,
        None => ArtefactSet::new(ArtefactManifest::builtin(), None).map_err(|e| e.to_string())?,
    };
    let plan = build_plan(&config, artefacts.manifest()).map_err(|e| e.to_string())?;
    if args.dry_run {
        let preview: Vec<_> = plan
            .attempts
            .iter()
            .map(|a| serde_json::json!({ "id": a.id, "artefact": a.artefact, "expectation": a.expectation, "commands": a.command_preview() }))
            .collect();
        let out = serde_json::json!({ "run_as": plan.run_as, "work_dir": plan.work_dir, "counts": plan.counts(), "attempts": preview });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        return Ok(ExitCode::SUCCESS);
    }
    let report_path = args.report.ok_or("--report is required")?;
    let key = args
        .signing_key_file
        .as_deref()
        .map(|p| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display())))
        .transpose()?;
    let policy_allows = match &args.policy_allows {
        Some(p) => read_json::<PolicyAllows>(p)?,
        None => PolicyAllows::default(),
    };
    let opts = RunOptions {
        host_id: env_path("COMPUTERNAME")
            .or_else(|| env_path("HOSTNAME"))
            .unwrap_or_else(|| "localhost".into()),
        run_id: hex(&random_bytes(8)?),
        token_secret: random_bytes(32)?,
        max_runtime_secs: config.max_runtime_secs,
        min_launch_interval_ms: config.min_launch_interval_ms,
        launch_timeout_ms: config.launch_timeout_ms,
        policy_allows,
    };
    let clock = SystemClock(Instant::now());
    let payload = run(
        &plan,
        &artefacts,
        &mut StdExecutor::new(),
        &mut NoCorrelator,
        &clock,
        &opts,
    );
    let report = match key {
        Some(k) => Report::sign(payload, &k).map_err(|e| e.to_string())?,
        None => Report {
            payload,
            signature: None,
        },
    };
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    std::fs::write(&report_path, json).map_err(|e| format!("{}: {e}", report_path.display()))?;
    let html_path = args
        .html
        .unwrap_or_else(|| report_path.with_extension("html"));
    std::fs::write(&html_path, html_summary(&report))
        .map_err(|e| format!("{}: {e}", html_path.display()))?;
    let executed = report.executed_count();
    eprintln!(
        "{} attempts, {executed} executed; report {} and {}",
        report.payload.attempts.len(),
        report_path.display(),
        html_path.display()
    );
    // 0: nothing ran; 1: something ran (application control is ineffective).
    Ok(if executed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn main() -> ExitCode {
    match main_inner(Args::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("pal-harness: {e}");
            ExitCode::from(2)
        }
    }
}
