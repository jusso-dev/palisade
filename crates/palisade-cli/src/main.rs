#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod fileid;
mod inbox;
mod output;
mod scan;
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
    /// Scan local files or directories and emit a `palisade.offline-scan.v1`
    /// offline inventory document for air-gapped discovery (#73).
    Scan(scan::ScanArgs),
    /// List, inspect and triage applications on the admin listener.
    Inbox(inbox::Inbox),
    /// Sign and verify the signed update manifest of a release.
    Update {
        #[command(subcommand)]
        command: update::Command,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Fileid { command } => fileid::run(command),
        Command::Inbox(args) => args.run(),
        Command::Scan(args) => scan::run(args),
        Command::Update { command } => update::run(command),
    }
}
