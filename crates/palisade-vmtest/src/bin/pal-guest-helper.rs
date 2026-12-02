//! Test-only guest execution helper binary (`pal-guest-helper`, #26).
//!
//! Runs inside a disposable Windows guest VM, invokes a target payload directly
//! or via an explicit launcher under `paluser`, `paladmin`, or `system`, checks
//! whether the execution marker file was created, and prints a structured
//! [`palisade_vmtest::guest_helper::HelperReport`] JSON object to stdout.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use palisade_vmtest::guest_helper::{
    HelperClassification, HelperLaunchSpec, execute_helper_launch,
};

#[derive(Debug, Parser)]
#[command(
    name = "pal-guest-helper",
    about = "Test-only Windows guest helper that runs a payload and reports exit code and marker status as JSON"
)]
struct Args {
    /// Target file path to execute.
    #[arg(long)]
    target: String,
    /// Optional launcher executable (for example rundll32.exe or powershell.exe).
    #[arg(long)]
    launcher: Option<String>,
    /// Execution marker file path created by the payload when it actually runs.
    #[arg(long)]
    marker: Option<String>,
    /// Principal to run as: paluser, paladmin, or system.
    #[arg(long = "as", default_value = "paluser")]
    run_as: String,
    /// Extra arguments passed to the launcher or target.
    #[arg(trailing_var_arg = true)]
    args: Vec<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let password = std::env::var("PAL_GUEST_PASSWORD").ok();
    let spec = HelperLaunchSpec {
        target: args.target,
        launcher: args.launcher,
        args: args.args,
        marker_path: args.marker,
        run_as: args.run_as,
        password,
    };

    match execute_helper_launch(&spec) {
        Ok(report) => {
            match serde_json::to_string(&report) {
                Ok(json) => println!("{json}"),
                Err(err) => {
                    eprintln!("pal-guest-helper: failed to encode report: {err}");
                    return ExitCode::FAILURE;
                }
            }
            match report.classification {
                HelperClassification::Allowed => ExitCode::SUCCESS,
                HelperClassification::BlockedByPolicy
                | HelperClassification::Prompted
                | HelperClassification::LauncherError => ExitCode::FAILURE,
            }
        }
        Err(err) => {
            eprintln!("pal-guest-helper: {err}");
            ExitCode::FAILURE
        }
    }
}
