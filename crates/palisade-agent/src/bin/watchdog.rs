//! The `palisade-watchdog` binary (`PalisadeWatchdog` service, #56, #220).

#![forbid(unsafe_code)]

use std::process::ExitCode;

const USAGE: &str = "\
Usage: palisade-watchdog [--service | --console | --version | --help]

  --service    Run under the Windows Service Control Manager (PalisadeWatchdog)
  --console    Run in the foreground until Ctrl+C
  --version    Print version and exit
  --help       Show this help and exit";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    if let Some(extra) = args.next() {
        eprintln!("palisade-watchdog: unexpected argument `{extra}`\n\n{USAGE}");
        return ExitCode::from(2);
    }
    match mode.as_deref() {
        Some("--help" | "-h") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("palisade-watchdog {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--console") | None => palisade_agent::watchdog::run_console(),
        #[cfg(windows)]
        Some("--service") => palisade_agent::watchdog::run_service(),
        #[cfg(not(windows))]
        Some("--service") => {
            eprintln!("palisade-watchdog: --service is only available on Windows; use --console");
            ExitCode::FAILURE
        }
        Some(other) => {
            eprintln!("palisade-watchdog: unknown argument `{other}`\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
