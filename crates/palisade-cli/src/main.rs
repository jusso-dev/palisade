#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use std::{ffi::OsString, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};

mod diagnostics;
mod discover;
mod enrol;
mod fileid;
mod inbox;
#[cfg(windows)]
mod os_ids;
mod output;
mod recommend;
mod scan;
mod unlock;
mod update;

/// Palisade command-line tool.
#[derive(Debug, Parser)]
#[command(name = "pal", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect file identities: hashes, signatures, version information and
    /// the masquerade assessment.
    #[command(alias = "file")]
    Fileid {
        #[command(subcommand)]
        command: fileid::Command,
    },
    /// Import offline discovery artefacts such as exported EVTX logs.
    Discover {
        #[command(subcommand)]
        command: discover::Command,
    },
    /// Scan local files or directories for air-gapped discovery. Use --out scan.palscan
    /// to sign and compress the inventory.
    Scan(scan::ScanArgs),
    /// Explain the active policy decision for a file and record its redacted trace.
    Explain(ExplainArgs),
    /// Manage and read diagnostics from the installed endpoint agent.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Manage the installed agent's local policy.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// List, inspect and triage applications on the admin listener.
    Inbox(inbox::Inbox),
    /// Run, list, inspect, accept and dismiss rule recommendations on the admin listener.
    Recommend(recommend::Recommend),
    /// Sign and verify the signed update manifest of a release.
    Update {
        #[command(subcommand)]
        command: update::Command,
    },
    /// Offline break-glass unlock utilities (QR code rendering and secret hashing).
    Unlock {
        #[command(subcommand)]
        command: unlock::Command,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Enrol the installed agent with a management server using a registration code file or stdin.
    Enrol(enrol::EnrolArgs),
    /// Explain the installed policy's decision for a file.
    Explain(ExplainArgs),
    /// Read the coarse live service state from the local Windows diagnostic pipe.
    Status {
        /// Print the state as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Read live subsystem checks with the installed signed CLI as an elevated administrator.
    Subsystems {
        /// Print state, check status and restart counts as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the latest redacted health snapshot and return its health exit code.
    Health {
        /// Print the exit code and snapshot as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect effective agent configuration (respects tamper.config_read_level).
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Print the effective agent configuration with secrets redacted.
    Show {
        /// Print the configuration as JSON.
        #[arg(long)]
        json: bool,
        /// Read from a specific install-time configuration file instead of the live service.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Query the live Windows service over the versioned local IPC pipe.
        #[arg(long)]
        live: bool,
    },
}

#[derive(Debug, clap::Args)]
struct ExplainArgs {
    /// File path, or a decimal PID of a running Windows process.
    #[arg(value_name = "FILE_OR_PID")]
    file: PathBuf,
    /// Evaluate for this Windows user SID, without recording a hypothetical decision.
    #[arg(long, value_name = "SID")]
    user: Option<OsString>,
    /// Print a structured trace.
    #[arg(long)]
    json: bool,
    /// Agent install-time configuration.
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Verify and activate a signed policy bundle on the enrolled device.
    Import {
        /// Signed policy envelope.
        bundle: PathBuf,
        /// Agent install-time configuration.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

fn agent_command(
    flag: &str,
    path: Option<PathBuf>,
    config: Option<PathBuf>,
    json: bool,
    user: Option<OsString>,
) -> std::io::Result<ExitCode> {
    let mut agent = std::env::current_exe()?;
    agent.set_file_name(format!("palisade-agent{}", std::env::consts::EXE_SUFFIX));
    let mut child = std::process::Command::new(agent);
    child.arg(flag);
    if let Some(path) = path {
        child.arg(path);
    }
    if json {
        child.arg("--json");
    }
    if let Some(sid) = user {
        child.arg("--user").arg(sid);
    }
    if let Some(path) = config {
        child.arg("--config").arg(path);
    }
    Ok(
        match child.status()?.code().and_then(|v| u8::try_from(v).ok()) {
            Some(code) => ExitCode::from(code),
            None => ExitCode::FAILURE,
        },
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Fileid { command } => fileid::run(command),
        Command::Policy {
            command: PolicyCommand::Import { bundle, config },
        } => agent_command("--policy-import", Some(bundle), config, false, None).unwrap_or_else(
            |error| {
                eprintln!("Cannot run the installed policy importer: {error}");
                ExitCode::FAILURE
            },
        ),
        Command::Explain(args)
        | Command::Agent {
            command: AgentCommand::Explain(args),
        } => agent_command(
            "--explain",
            Some(args.file),
            args.config,
            args.json,
            args.user,
        )
        .unwrap_or_else(|error| {
            eprintln!("Cannot run the installed agent: {error}");
            ExitCode::FAILURE
        }),
        Command::Agent {
            command: AgentCommand::Enrol(args),
        } => enrol::run(args),
        Command::Agent {
            command: AgentCommand::Health { json },
        } => agent_command("--status", None, None, json, None).unwrap_or_else(|error| {
            eprintln!("Cannot run the installed agent: {error}");
            ExitCode::FAILURE
        }),
        Command::Agent {
            command: AgentCommand::Status { json },
        } => diagnostics::run(palisade_proto::local::Request::Status, json),
        Command::Agent {
            command: AgentCommand::Subsystems { json },
        } => diagnostics::run(palisade_proto::local::Request::Subsystems, json),
        Command::Discover { command } => discover::run(command),
        Command::Agent {
            command:
                AgentCommand::Config {
                    command: ConfigCommand::Show { json, config, live },
                },
        } => {
            if live || (cfg!(windows) && config.is_none()) {
                diagnostics::run(palisade_proto::local::Request::ConfigShow, json)
            } else {
                agent_command("--show-config", None, config, json, None).unwrap_or_else(|error| {
                    eprintln!("Cannot run the installed agent: {error}");
                    ExitCode::FAILURE
                })
            }
        }
        Command::Inbox(args) => args.run(),
        Command::Recommend(args) => args.run(),
        Command::Scan(args) => scan::run(args),
        Command::Update { command } => update::run(command),
        Command::Unlock { command } => unlock::run(command),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    /// Enforces #227: `pal` must never accept raw secrets as CLI flags
    /// (secrets must come from stdin, a private `--*-file`, or environment).
    #[test]
    fn cli_never_accepts_raw_secret_flags() {
        const SECRET_SEGMENTS: &[&str] = &[
            "password",
            "passwd",
            "passphrase",
            "secret",
            "token",
            "credential",
            "credentials",
            "apikey",
            "stopcode",
            "regcode",
            "pepper",
        ];

        fn check_cmd(cmd: &clap::Command, path: &str) {
            for arg in cmd.get_arguments() {
                let names: Vec<&str> = arg
                    .get_long_and_visible_aliases()
                    .unwrap_or_default()
                    .into_iter()
                    .chain(std::iter::once(arg.get_id().as_str()))
                    .collect();
                for name in names {
                    let lower = name.to_ascii_lowercase();
                    let segments: Vec<&str> =
                        lower.split(['-', '_']).filter(|s| !s.is_empty()).collect();
                    let is_safe_source = matches!(
                        segments.last().copied(),
                        Some("file" | "path" | "stdin" | "env")
                    );
                    let has_secret_segment = segments.iter().any(|s| SECRET_SEGMENTS.contains(s));
                    assert!(
                        !has_secret_segment || is_safe_source,
                        "CLI command `{path}` defines raw secret argument `--{name}` (#227); use `--*-file`, stdin, or env instead"
                    );
                }
            }
            for sub in cmd.get_subcommands() {
                check_cmd(sub, &format!("{path} {}", sub.get_name()));
            }
        }

        let cmd = Cli::command();
        check_cmd(&cmd, "pal");

        // Raw secret flags like `--token` or `--password` must be rejected.
        for rejected in [
            &[
                "pal",
                "inbox",
                "--token",
                "pal_prod_12345678_secret",
                "list",
            ][..],
            &["pal", "inbox", "--password", "hunter2", "list"][..],
            &["pal", "update", "sign", ".", "--secret", "raw"][..],
        ] {
            assert!(
                Cli::try_parse_from(rejected).is_err(),
                "accepted raw secret CLI args: {rejected:?}"
            );
        }
    }
}
