//! Offline break-glass unlock utilities (#222):
//!
//! - `pal unlock qr`: render a deterministic ASCII or Unicode QR code for a
//!   signed break-glass unlock token (or signed release command) read from a
//!   private `--token-file` or standard input (never as a raw CLI flag).
//! - `pal unlock hash-secret`: hash a local CLI password (Mechanism D, ≥15
//!   characters and ≥3 character classes) or per-group stop code (Mechanism B)
//!   into an Argon2id PHC string suitable for policy configuration.

#![forbid(unsafe_code)]

use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use palisade_proto::pki::qr::QrCode;
use palisade_proto::pki::secret_code::{Argon2Params, SecretCodeHash};
use palisade_proto::pki::unlock::{ReleaseCommand, UnlockToken};
use zeroize::Zeroizing;

/// Maximum bytes accepted when reading a break-glass token or secret from a
/// file or stdin.
const MAX_INPUT_BYTES: u64 = 4096;

/// Subcommands under `pal unlock`.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Render a deterministic QR code for a signed unlock token or release command.
    Qr {
        /// Read the token from this file instead of standard input.
        #[arg(long, value_name = "PATH")]
        token_file: Option<PathBuf>,
        /// Render plain ASCII (`##` / `  `) instead of compact Unicode half-blocks.
        #[arg(long)]
        ascii: bool,
        /// Invert dark/light modules in Unicode mode (for light terminal backgrounds).
        #[arg(long)]
        invert: bool,
    },
    /// Hash a break-glass local CLI password or group stop code with Argon2id.
    HashSecret {
        /// Which break-glass secret policy rules to enforce before hashing.
        #[arg(long, value_enum, default_value_t = SecretKind::CliPassword)]
        kind: SecretKind,
        /// Read the plaintext secret from this file instead of standard input.
        #[arg(long, value_name = "PATH")]
        secret_file: Option<PathBuf>,
    },
}

/// Which break-glass secret validation rules to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum SecretKind {
    /// Mechanism D: local CLI password (≥15 chars, ≥3 character classes).
    CliPassword,
    /// Mechanism B: per-group stop/uninstall code (≥12 chars).
    StopCode,
}

pub(crate) fn run(command: Command) -> ExitCode {
    let mut stdout = io::stdout().lock();
    let mut stdin = io::stdin().lock();
    match execute(command, &mut stdin, &mut stdout, Argon2Params::DEFAULT) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("pal unlock: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn execute<R: io::Read, W: io::Write>(
    command: Command,
    stdin: &mut R,
    stdout: &mut W,
    argon2_params: Argon2Params,
) -> Result<(), String> {
    match command {
        Command::Qr {
            token_file,
            ascii,
            invert,
        } => {
            let raw = read_secret_input(token_file.as_deref(), stdin)?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("no unlock token provided on input".to_owned());
            }
            let canonical = if let Ok(tok) = UnlockToken::from_text(trimmed) {
                tok.to_text()
            } else if let Ok(rel) = ReleaseCommand::from_text(trimmed) {
                rel.to_text()
            } else {
                return Err(
                    "input is not a valid signed unlock token or release command".to_owned(),
                );
            };
            let qr = QrCode::encode_text(&canonical)
                .map_err(|e| format!("cannot encode QR code: {e}"))?;
            let rendered = if ascii {
                qr.render_ascii()
            } else {
                qr.render_unicode(invert)
            };
            stdout
                .write_all(rendered.as_bytes())
                .map_err(|e| format!("cannot write QR code: {e}"))
        }
        Command::HashSecret { kind, secret_file } => {
            let raw = read_secret_input(secret_file.as_deref(), stdin)?;
            let secret = trim_trailing_line_endings(&raw);
            let hash = match kind {
                SecretKind::CliPassword => {
                    SecretCodeHash::hash_cli_password_with_params(secret, argon2_params)
                }
                SecretKind::StopCode => SecretCodeHash::hash_argon2id(secret, argon2_params),
            }
            .map_err(|e| e.to_string())?;
            writeln!(stdout, "{}", hash.to_encoded()).map_err(|e| format!("cannot write hash: {e}"))
        }
    }
}

fn read_secret_input<R: io::Read>(
    path: Option<&Path>,
    stdin: &mut R,
) -> Result<Zeroizing<String>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    match path {
        Some(path) => {
            let file = std::fs::File::open(path)
                .map_err(|e| format!("cannot open `{}`: {e}", path.display()))?;
            let mut limited = file.take(MAX_INPUT_BYTES + 1);
            limited
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
        }
        None => {
            let mut limited = stdin.take(MAX_INPUT_BYTES + 1);
            limited
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read standard input: {e}"))?;
        }
    }
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_INPUT_BYTES {
        return Err(format!(
            "input exceeds maximum size of {MAX_INPUT_BYTES} bytes"
        ));
    }
    let text = String::from_utf8(std::mem::take(&mut *buf))
        .map_err(|_| "input is not valid UTF-8".to_owned())?;
    Ok(Zeroizing::new(text))
}

fn trim_trailing_line_endings(s: &str) -> &str {
    s.trim_end_matches(['\r', '\n'])
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
    use palisade_proto::pki::unlock::{Claims, Operation, Operations};
    use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, SoftwareSigner};

    const FAST_ARGON2: Argon2Params = Argon2Params {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [n; 16];
        b[6] = 0x70 | (n & 0x0f);
        b[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(b).unwrap()
    }

    fn sample_token() -> String {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
            .unwrap();
        let now = Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap();
        let exp = Timestamp::from_unix_micros(1_795_482_000_000_000).unwrap();
        UnlockToken::sign(
            Claims {
                kid,
                device: HostId(uuid(1)),
                tenant: TenantId(uuid(2)),
                ops: Operations::new(&[Operation::Stop]).unwrap(),
                not_before: now,
                expires: exp,
                nonce: [0x42; 16],
                issuer: uuid(3),
                reason: "maintenance".to_owned(),
                ticket: None,
                single_use: true,
            },
            &signer,
        )
        .unwrap()
        .to_text()
    }

    #[test]
    fn qr_command_renders_deterministic_ascii_and_unicode_and_rejects_junk() {
        let tok = sample_token();
        let mut out_ascii = Vec::new();
        execute(
            Command::Qr {
                token_file: None,
                ascii: true,
                invert: false,
            },
            &mut tok.as_bytes(),
            &mut out_ascii,
            FAST_ARGON2,
        )
        .unwrap();
        let expected_qr = QrCode::encode_text(&tok).unwrap();
        assert_eq!(
            String::from_utf8(out_ascii).unwrap(),
            expected_qr.render_ascii()
        );

        let mut out_unicode = Vec::new();
        execute(
            Command::Qr {
                token_file: None,
                ascii: false,
                invert: false,
            },
            &mut tok.as_bytes(),
            &mut out_unicode,
            FAST_ARGON2,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out_unicode).unwrap(),
            expected_qr.render_unicode(false)
        );

        let mut bad_out = Vec::new();
        let err = execute(
            Command::Qr {
                token_file: None,
                ascii: true,
                invert: false,
            },
            &mut b"not-a-valid-token".as_slice(),
            &mut bad_out,
            FAST_ARGON2,
        )
        .unwrap_err();
        assert!(err.contains("not a valid signed unlock token"), "{err}");
    }

    #[test]
    fn hash_secret_enforces_cli_password_policy_and_verifies() {
        // Weak password (< 15 chars or < 3 classes) is rejected.
        let mut out = Vec::new();
        assert!(
            execute(
                Command::HashSecret {
                    kind: SecretKind::CliPassword,
                    secret_file: None,
                },
                &mut b"weakpassword123\n".as_slice(),
                &mut out,
                FAST_ARGON2,
            )
            .is_err()
        );

        // Strong password (≥15 chars, ≥3 classes) produces a verifiable Argon2id PHC hash.
        let mut out = Vec::new();
        execute(
            Command::HashSecret {
                kind: SecretKind::CliPassword,
                secret_file: None,
            },
            &mut b"Correct-Horse#Battery99\n".as_slice(),
            &mut out,
            FAST_ARGON2,
        )
        .unwrap();
        let phc = String::from_utf8(out).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$"), "{phc}");
        let parsed = SecretCodeHash::parse(phc.trim()).unwrap();
        assert!(parsed.verify("Correct-Horse#Battery99"));
        assert!(!parsed.verify("Wrong-Password#12345"));
    }
}
