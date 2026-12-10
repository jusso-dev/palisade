//! `pal evidence verify`: offline verification of assessor evidence packs (#216).
//!
//! Checks every file's SHA-256 and size against `manifest.json`, that no file
//! was added or removed, the manifest's content digest, and the detached
//! `manifest.sig` signature. With `--key`, the signer must be one of the given
//! independently obtained public keys, and a signature is required.

use std::path::PathBuf;
use std::process::ExitCode;

use palisade_proto::evidence_pack::{self, MAX_PACK_BYTES, VerifyOptions};
use serde_json::{Value, json};

use crate::local_file::read_bounded;
use crate::output::{Format, render};

/// Largest public key file read.
const MAX_KEY_FILE: u64 = 16 * 1024;

/// `pal evidence` subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Verify an evidence pack's file hashes and manifest signature offline.
    Verify(VerifyArgs),
}

/// Arguments of `pal evidence verify`.
#[derive(Debug, clap::Args)]
pub struct VerifyArgs {
    /// The evidence pack ZIP.
    pack: PathBuf,
    /// Pinned evidence signing public key (PEM or DER SPKI), obtained
    /// independently of the pack. Repeat to accept any of several keys.
    #[arg(long = "key")]
    keys: Vec<PathBuf>,
    /// Fail if the pack is unsigned (implied by `--key`).
    #[arg(long)]
    require_signature: bool,
    /// Print the result as JSON, including failures.
    #[arg(long)]
    json: bool,
}

/// Runs a `pal evidence` command.
pub fn run(command: Command) -> ExitCode {
    match command {
        Command::Verify(args) => run_verify(&args),
    }
}

fn run_verify(args: &VerifyArgs) -> ExitCode {
    let (code, report) = match verify(args) {
        Ok(report) => (ExitCode::SUCCESS, report),
        Err(error) => (
            ExitCode::FAILURE,
            json!({ "verified": false, "error": error }),
        ),
    };
    let format = if args.json {
        Format::Json
    } else {
        Format::Table
    };
    print!("{}", render(&report, format, false));
    code
}

fn verify(args: &VerifyArgs) -> Result<Value, String> {
    let limit = u64::try_from(MAX_PACK_BYTES).unwrap_or(u64::MAX);
    let bytes =
        read_bounded(&args.pack, limit).map_err(|e| format!("{}: {e}", args.pack.display()))?;
    let mut trusted_keys = Vec::with_capacity(args.keys.len());
    for path in &args.keys {
        let raw =
            read_bounded(path, MAX_KEY_FILE).map_err(|e| format!("{}: {e}", path.display()))?;
        trusted_keys.push(
            evidence_pack::parse_public_key(&raw)
                .map_err(|e| format!("{}: {e}", path.display()))?,
        );
    }
    let options = VerifyOptions {
        require_signature: args.require_signature || !trusted_keys.is_empty(),
        trusted_keys,
    };
    let report = evidence_pack::verify(&bytes, &options).map_err(|e| e.to_string())?;
    let m = &report.manifest;
    let mut out = json!({
        "verified": true,
        "pack_sha256": report.pack_sha256,
        "files_checked": report.files_checked,
        "content_sha256": m.content_sha256,
        "as_of": m.as_of,
        "generated_at": m.generated_at,
        "generator": format!("{} {}", m.generator.name, m.generator.version),
        "catalogue": format!("{} {}", m.catalogue.name, m.catalogue.version),
        "signature": report.signature,
    });
    if let Some(level) = m.parameters.get("target_level") {
        out["target_level"] = level.clone();
    }
    Ok(out)
}
