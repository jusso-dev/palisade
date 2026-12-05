//! The `palisade-session` per-session helper binary (#56).
//!
//! Started by `PalisadeAgent` inside each interactive Windows session via
//! `WTSQueryUserToken` and `CreateProcessAsUserW` to host user-context tasks
//! (mapped-drive resolution and notification hand-off to the tray) and exit
//! cleanly when the session ends.

#![forbid(unsafe_code)]

use std::process::ExitCode;

const USAGE: &str = "\
Usage: palisade-session --session-id <id> [--once]
       palisade-session --version | --help

Options:
  --session-id <id>  Interactive Windows session ID hosted by this helper
  --once             Collect and print one JSON session snapshot and exit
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
            let once = match args.next().as_deref() {
                None => false,
                Some("--once") if args.next().is_none() => true,
                Some(_) => {
                    eprintln!("palisade-session: unexpected trailing arguments\n\n{USAGE}");
                    return ExitCode::from(2);
                }
            };
            let Ok(session_id) = raw.parse::<u32>() else {
                eprintln!("palisade-session: invalid session id `{raw}`");
                return ExitCode::from(2);
            };
            if session_id == 0 {
                eprintln!("palisade-session: session 0 is non-interactive");
                return ExitCode::from(2);
            }
            if once {
                let snap = palisade_agent::session::collect_session_snapshot(session_id);
                match serde_json::to_string(&snap) {
                    Ok(json) => {
                        println!("{json}");
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("palisade-session: failed to serialize snapshot: {e}");
                        return ExitCode::FAILURE;
                    }
                }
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
        let initial = palisade_agent::session::collect_session_snapshot(session_id);
        tracing::info!(
            session_id,
            mapped_drives = initial.mapped_drives.len(),
            idle_secs = ?initial.idle_secs,
            presentation = ?initial.presentation_active,
            "per-session helper started"
        );
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(30));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let stop = signals.recv();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = heartbeat.tick() => {
                    let snap = palisade_agent::session::collect_session_snapshot(session_id);
                    tracing::debug!(
                        session_id,
                        mapped_drives = snap.mapped_drives.len(),
                        idle_secs = ?snap.idle_secs,
                        presentation = ?snap.presentation_active,
                        "per-session context refreshed"
                    );
                }
            }
        }
        tracing::info!(session_id, "per-session helper exiting");
        ExitCode::SUCCESS
    })
}
