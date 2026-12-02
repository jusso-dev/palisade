//! The `palisade-session` per-session helper binary (#56).
//!
//! Started by `PalisadeAgent` inside each interactive Windows session via
//! `WTSQueryUserToken` and `CreateProcessAsUserW` to host user-context tasks
//! (mapped-drive resolution and notification hand-off to the tray) and exit
//! cleanly when the session ends.

#![forbid(unsafe_code)]

use std::process::ExitCode;

const USAGE: &str = "\
Usage: palisade-session --session-id <id>
       palisade-session --version | --help

Options:
  --session-id <id>  Interactive Windows session ID hosted by this helper
  --version          Print version and exit
  --help             Show this help and exit";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--help" | "-h") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("palisade-session {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--session-id") => {
            let Some(raw) = args.next() else {
                eprintln!("palisade-session: missing value for --session-id\n\n{USAGE}");
                return ExitCode::from(2);
            };
            if args.next().is_some() {
                eprintln!("palisade-session: unexpected trailing arguments\n\n{USAGE}");
                return ExitCode::from(2);
            }
            let Ok(session_id) = raw.parse::<u32>() else {
                eprintln!("palisade-session: invalid session id `{raw}`");
                return ExitCode::from(2);
            };
            if session_id == 0 {
                eprintln!("palisade-session: session 0 is non-interactive");
                return ExitCode::from(2);
            }
            run_session(session_id)
        }
        Some(other) => {
            eprintln!("palisade-session: unknown argument `{other}`\n\n{USAGE}");
            ExitCode::from(2)
        }
        None => {
            eprintln!("palisade-session: missing --session-id\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_session(session_id: u32) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("palisade-session: cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        let signals = match palisade_agent::host::ConsoleSignals::register() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("palisade-session: cannot register signal handler: {e}");
                return ExitCode::FAILURE;
            }
        };
        tracing::info!(session_id, "per-session helper started");
        let _ = signals.recv().await;
        tracing::info!(session_id, "per-session helper exiting");
        ExitCode::SUCCESS
    })
}
