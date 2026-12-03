//! Minimal standalone updater helper binary (`palisade-updater`, #66).
//!
//! Designed to be copied into a temporary SYSTEM-only directory before stopping
//! `PalisadeAgent`, executing `msiexec` under a watchdog, verifying post-update
//! health/check-in/self-tests within `commit_timeout`, and rolling back to the
//! cached previous MSI and pre-update store snapshot on timeout or failure.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: palisade-updater [--apply <plan.json> | --recover <data-dir> | --version | --help]

  --apply <plan.json>   Execute a verified self-update plan under the commit watchdog
  --recover <data-dir>  Recover from an interrupted update after power loss or reboot
  --version             Print version and exit
  --help                Show this help and exit";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(first) = args.next() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let flag = first.to_string_lossy();
    match flag.as_ref() {
        "--help" | "-h" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        "--version" | "-V" => {
            println!("palisade-updater {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "--apply" => {
            let Some(plan_path) = args.next().map(PathBuf::from) else {
                eprintln!("palisade-updater: --apply requires a plan file path");
                return ExitCode::from(2);
            };
            if args.next().is_some() {
                eprintln!("palisade-updater: unexpected extra argument\n\n{USAGE}");
                return ExitCode::from(2);
            }
            run_apply(&plan_path)
        }
        #[cfg(windows)]
        "--authorize-recovery" => {
            let transaction = args.next().and_then(|arg| arg.to_str()?.parse().ok());
            let database = args.next().map(PathBuf::from);
            if let (Some(transaction), Some(database), None) = (transaction, database, args.next())
            {
                match palisade_agent::update::windows::authorize_installed_recovery(
                    transaction,
                    &database,
                ) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("palisade-updater: recovery refused: {e}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                ExitCode::from(2)
            }
        }
        "--recover" => {
            let Some(data_dir) = args.next().map(PathBuf::from) else {
                eprintln!("palisade-updater: --recover requires a data directory path");
                return ExitCode::from(2);
            };
            if args.next().is_some() {
                eprintln!("palisade-updater: unexpected extra argument\n\n{USAGE}");
                return ExitCode::from(2);
            }
            run_recover(&data_dir)
        }
        other => {
            eprintln!("palisade-updater: unknown argument `{other}`\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(windows)]
use palisade_agent::{
    platform::SystemClock,
    update::{
        EnforcementContinuityHook, FileidMsiVerifier, HelperPlan, HookChain, ThreadWaiter,
        UpdaterRunner, WinCommitProbe, WinMsiRunner, WinServiceOps,
    },
};

#[cfg(windows)]
type WindowsRunner = UpdaterRunner<
    WinServiceOps,
    WinMsiRunner,
    WinCommitProbe,
    FileidMsiVerifier,
    SystemClock,
    ThreadWaiter,
>;

#[cfg(windows)]
fn runner(data_dir: &std::path::Path) -> Result<WindowsRunner, ExitCode> {
    let spool = palisade_agent::pipeline::subsystem::spool_dir().map_err(|e| {
        eprintln!("palisade-updater: cannot locate installed spool: {e}");
        ExitCode::FAILURE
    })?;
    let mut hooks = HookChain::new();
    hooks.push(Box::new(EnforcementContinuityHook));
    Ok(UpdaterRunner::new(
        WinServiceOps,
        WinMsiRunner,
        WinCommitProbe::new(data_dir),
        FileidMsiVerifier,
        SystemClock,
        ThreadWaiter,
    )
    .with_hooks(hooks)
    .with_installed_spool(spool))
}

#[cfg(windows)]
fn run_apply(plan_path: &std::path::Path) -> ExitCode {
    use palisade_proto::update::UpdateState;

    let plan = match HelperPlan::load(plan_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("palisade-updater: cannot load update plan: {e}");
            return ExitCode::FAILURE;
        }
    };
    if plan.to_version > plan.from_version && plan.recovery_scope.is_none() {
        eprintln!("palisade-updater: unsupported recovery: upgrade plan lacks a scoped rollback");
        return ExitCode::FAILURE;
    }
    let mut runner = match runner(&plan.data_dir) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let outcome = runner.apply(&plan);
    match outcome.state {
        UpdateState::Succeeded => ExitCode::SUCCESS,
        _ => {
            if let Some(reason) = &outcome.reason {
                eprintln!("palisade-updater: {reason}");
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn run_apply(_: &std::path::Path) -> ExitCode {
    eprintln!("palisade-updater: --apply is only supported on Windows");
    ExitCode::FAILURE
}

#[cfg(windows)]
fn run_recover(data_dir: &std::path::Path) -> ExitCode {
    let mut runner = match runner(data_dir) {
        Ok(r) => r,
        Err(code) => return code,
    };
    match runner.recover_interrupted(data_dir, palisade_agent::update::DEFAULT_MSI_TIMEOUT) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("palisade-updater: recovery failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn run_recover(_: &std::path::Path) -> ExitCode {
    eprintln!("palisade-updater: --recover is only supported on Windows");
    ExitCode::FAILURE
}
