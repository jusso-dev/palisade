//! `pal agent enrol`: enrol the local endpoint agent with a management server
//! (#223).
//!
//! Registration codes are secrets and are never accepted as raw command-line
//! flags (#227). The operator supplies `--code-file <PATH>` or `--code-file -`
//! (standard input), and this command pipes the code over standard input to
//! the sibling `palisade-agent` binary.

#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use clap::Args;
use zeroize::Zeroizing;

/// Maximum bytes read from a registration code file or standard input.
const MAX_CODE_BYTES: u64 = 1024;

/// Arguments for `pal agent enrol`.
#[derive(Debug, Args)]
pub struct EnrolArgs {
    /// Management server HTTPS URL (for example `https://palisade.example.com:8443`).
    #[arg(long, value_name = "URL")]
    pub server: String,
    /// Path to a file holding the registration code, or `-` to read from standard input.
    #[arg(long = "code-file", value_name = "PATH")]
    pub code_file: PathBuf,
    /// Root CA pin (`sha256/<64 lowercase hex digits>`). Falls back to `PALISADE_CA_PIN`.
    #[arg(long = "ca-pin", value_name = "PIN")]
    pub ca_pin: Option<String>,
    /// Server certificate trust mode (`pinned` or `pinned+os`).
    #[arg(long, value_name = "MODE", value_parser = ["pinned", "pinned+os"])]
    pub trust: Option<String>,
    /// TLS cryptographic profile (`default` or `asd-strict`).
    #[arg(long = "crypto-profile", value_name = "PROFILE", value_parser = ["default", "asd-strict"])]
    pub crypto_profile: Option<String>,
    /// Agent install-time configuration file.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Override the agent data directory where the sealed identity is written.
    #[arg(long = "data-dir", value_name = "PATH")]
    pub data_dir: Option<PathBuf>,
    /// Print the enrolment summary as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Validates `--server`, reads the registration code from `--code-file` (or
/// stdin `-`) into zeroizing memory, and invokes `palisade-agent --enrol`
/// piping the secret over stdin only.
pub fn run(args: EnrolArgs) -> ExitCode {
    if let Err(e) = validate_server_url(&args.server) {
        eprintln!("pal agent enrol: {e}");
        return ExitCode::from(2);
    }
    let code = match read_code(&args.code_file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pal agent enrol: {e}");
            return ExitCode::from(2);
        }
    };
    let agent = match sibling_agent_path() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pal agent enrol: cannot locate palisade-agent: {e}");
            return ExitCode::FAILURE;
        }
    };
    run_with_agent(&agent, &args, &code)
}

fn validate_server_url(server: &str) -> Result<(), String> {
    let trimmed = server.trim();
    if !trimmed.starts_with("https://") || trimmed.len() <= "https://".len() {
        return Err("--server must be an https:// URL".to_owned());
    }
    if trimmed.contains('@') {
        return Err("--server must not contain userinfo or credentials".to_owned());
    }
    Ok(())
}

fn read_code(path: &Path) -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(Vec::new());
    if path.as_os_str() == "-" {
        std::io::stdin()
            .take(MAX_CODE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("cannot read registration code from stdin: {e}"))?;
    } else {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open code file {}: {e}", path.display()))?;
        file.take(MAX_CODE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("cannot read code file {}: {e}", path.display()))?;
    }
    if raw.len() as u64 > MAX_CODE_BYTES {
        return Err("registration code input exceeds 1024 bytes".to_owned());
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "registration code must be valid UTF-8".to_owned())?
        .trim()
        .to_owned();
    if text.is_empty() {
        return Err("registration code input is empty".to_owned());
    }
    Ok(Zeroizing::new(text))
}

fn sibling_agent_path() -> std::io::Result<PathBuf> {
    let mut path = std::env::current_exe()?;
    path.set_file_name(format!("palisade-agent{}", std::env::consts::EXE_SUFFIX));
    Ok(path)
}

fn run_with_agent(agent: &Path, args: &EnrolArgs, code: &Zeroizing<String>) -> ExitCode {
    let mut cmd = Command::new(agent);
    cmd.arg("--enrol")
        .arg("--server")
        .arg(&args.server)
        .arg("--code-file")
        .arg("-")
        .stdin(Stdio::piped());
    if let Some(pin) = &args.ca_pin {
        cmd.arg("--ca-pin").arg(pin);
    }
    if let Some(trust) = &args.trust {
        cmd.arg("--trust").arg(trust);
    }
    if let Some(profile) = &args.crypto_profile {
        cmd.arg("--crypto-profile").arg(profile);
    }
    if let Some(config) = &args.config {
        cmd.arg("--config").arg(config);
    }
    if let Some(data_dir) = &args.data_dir {
        cmd.arg("--data-dir").arg(data_dir);
    }
    if args.json {
        cmd.arg("--json");
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pal agent enrol: cannot launch {}: {e}", agent.display());
            return ExitCode::FAILURE;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let line = Zeroizing::new(format!("{}\n", code.as_str()));
        let write_result = stdin.write_all(line.as_bytes());
        drop(line);
        drop(stdin);
        if let Err(e) = write_result {
            eprintln!("pal agent enrol: cannot deliver registration code to agent: {e}");
            let _ = child.wait();
            return ExitCode::FAILURE;
        }
    }
    match child.wait() {
        Ok(status) => match status.code().and_then(|c| u8::try_from(c).ok()) {
            Some(code) => ExitCode::from(code),
            None => ExitCode::FAILURE,
        },
        Err(e) => {
            eprintln!("pal agent enrol: waiting for agent failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    #[derive(Debug, clap::Parser)]
    struct Harness {
        #[command(flatten)]
        args: EnrolArgs,
    }

    #[test]
    fn parses_code_file_and_rejects_raw_code_flag() {
        let parsed = Harness::try_parse_from([
            "enrol",
            "--server",
            "https://palisade.example:8443",
            "--code-file",
            "/tmp/code.txt",
            "--trust",
            "pinned+os",
            "--crypto-profile",
            "asd-strict",
            "--json",
        ])
        .unwrap();
        assert_eq!(parsed.args.server, "https://palisade.example:8443");
        assert_eq!(parsed.args.code_file, PathBuf::from("/tmp/code.txt"));
        assert_eq!(parsed.args.trust.as_deref(), Some("pinned+os"));
        assert_eq!(parsed.args.crypto_profile.as_deref(), Some("asd-strict"));
        assert!(parsed.args.json);

        // Stdin `-` is accepted.
        let stdin_parsed = Harness::try_parse_from([
            "enrol",
            "--server",
            "https://palisade.example:8443",
            "--code-file",
            "-",
        ])
        .unwrap();
        assert_eq!(stdin_parsed.args.code_file, PathBuf::from("-"));

        // Raw secret CLI flags must never exist (#227).
        assert!(
            Harness::try_parse_from([
                "enrol",
                "--server",
                "https://palisade.example:8443",
                "--code",
                "SECRET",
            ])
            .is_err()
        );
    }

    #[test]
    fn validates_server_url_and_reads_code_file() {
        assert!(validate_server_url("https://localhost:8443").is_ok());
        assert!(validate_server_url("http://localhost:8443").is_err());
        assert!(validate_server_url("https://user:pass@localhost:8443").is_err());

        let dir = std::env::temp_dir().join(format!("pal-enrol-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("code.txt");
        std::fs::write(&file, "  ABCD-EFGH-JKLM \n").unwrap();
        assert_eq!(read_code(&file).unwrap().as_str(), "ABCD-EFGH-JKLM");

        let empty = dir.join("empty.txt");
        std::fs::write(&empty, "   \n").unwrap();
        assert!(read_code(&empty).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
