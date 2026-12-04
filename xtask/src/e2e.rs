//! `cargo xtask e2e`: the fake agent against a development server (#334).
//!
//! Builds `palisade-server` and `palisade-agent` (with `test-util`), starts
//! `palisade-server dev-server` on two free loopback ports, reads the
//! registration code and CA pin it prints, runs `palisade-agent --simulate`
//! with them, and checks what reached the server: every simulated event,
//! once, in `events.jsonl`, numbered from 0 without a gap, and all naming
//! the device the server enrolled. It runs on Linux and macOS (the CI `e2e`
//! job runs it on Linux).
//!
//! The two binaries are separate processes on purpose: the agent may not
//! link the server (ADR 0003), so this is the only test that drives both
//! real halves of the protocol together.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// How long the server gets to print its banner.
const SERVER_START: Duration = Duration::from_secs(60);

/// What the dev server prints that the agent needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    /// The registration code.
    pub code: String,
    /// The CA pin.
    pub pin: String,
    /// The events file.
    pub events: PathBuf,
}

/// Reads the banner lines `code:`, `CA pin:` and `events:`.
pub fn parse_banner(lines: &[String]) -> Option<Banner> {
    let field = |key: &str| {
        lines.iter().find_map(|l| {
            l.trim()
                .strip_prefix(key)
                .map(|rest| rest.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
    };
    Some(Banner {
        code: field("code:")?,
        pin: field("CA pin:")?,
        events: PathBuf::from(field("events:")?),
    })
}

/// Checks the events file: one JSON object per line, `seq` 0, 1, 2, …
/// without a gap or repeat, every `host.id` the same. Returns the count
/// and the device ID.
pub fn check_events(text: &str) -> Result<(usize, String), String> {
    let mut device: Option<String> = None;
    let mut seqs = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("line {}: not JSON: {e}", i + 1))?;
        let seq = v
            .get("seq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("line {}: no seq", i + 1))?;
        let host = v
            .pointer("/host/id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("line {}: no host.id", i + 1))?;
        match &device {
            None => device = Some(host.to_owned()),
            Some(d) if d != host => {
                return Err(format!("line {}: host.id {host}, expected {d}", i + 1));
            }
            Some(_) => {}
        }
        seqs.push(seq);
    }
    seqs.sort_unstable();
    for (i, seq) in seqs.iter().enumerate() {
        if u64::try_from(i).ok() != Some(*seq) {
            return Err(format!(
                "sequence numbers are not 0..{}: {seqs:?}",
                seqs.len()
            ));
        }
    }
    let device = device.ok_or("no events reached the server")?;
    Ok((seqs.len(), device))
}

/// Reads `simulated N events` / `uploaded N events` and `enrolled as ID`
/// from the agent's standard error.
pub fn parse_agent(stderr: &str) -> Option<(usize, String)> {
    let line = stderr.lines().find(|l| l.contains("enrolled as "))?;
    let after = line.split("enrolled as ").nth(1)?;
    let device = after.split(';').next()?.trim().to_owned();
    let count = after
        .split("uploaded ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some((count, device))
}

/// Two distinct free loopback ports: both listeners are held until both
/// ports are known, so the OS cannot hand out the same one twice.
pub fn free_ports() -> Result<(u16, u16), String> {
    let bind =
        || TcpListener::bind("127.0.0.1:0").map_err(|e| format!("cannot find a free port: {e}"));
    let port = |l: &TcpListener| {
        l.local_addr()
            .map(|a| a.port())
            .map_err(|e| format!("cannot find a free port: {e}"))
    };
    let (a, b) = (bind()?, bind()?);
    Ok((port(&a)?, port(&b)?))
}

/// Kills the server when dropped, so a failed check never leaves it
/// running.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn build(root: &Path) -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    // Build into a named directory and look the binaries up there, so a
    // `build.target-dir` in Cargo configuration cannot split the two.
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    let status = Command::new(&cargo)
        .current_dir(root)
        .args([
            "build",
            "--locked",
            "-p",
            "palisade-server",
            "-p",
            "palisade-agent",
            "--features",
            "palisade-agent/test-util",
            "--target-dir",
        ])
        .arg(&target)
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err("cargo build failed".to_owned());
    }
    Ok(target.join("debug"))
}

/// Runs the whole check. Returns a summary line.
pub fn run(root: &Path, events_out: Option<&Path>) -> Result<String, String> {
    let bin = build(root)?;
    let mut temp = tempfile::Builder::new();
    temp.prefix("palisade-e2e-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temp.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = temp
        .tempdir()
        .map_err(|e| format!("cannot create lab directory: {e}"))?;
    run_in(&bin, dir.path(), events_out)
}

fn save_events(path: &Path, text: &str) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(text.as_bytes())?;
    file.persist_noclobber(path)?;
    Ok(())
}

fn run_in(bin: &Path, dir: &Path, events_out: Option<&Path>) -> Result<String, String> {
    let (admin, agent_port) = free_ports()?;
    let mut child = Command::new(bin.join("palisade-server"))
        .arg("dev-server")
        .arg(dir.join("server"))
        .args(["--admin-port", &admin.to_string()])
        .args(["--agent-port", &agent_port.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start palisade-server: {e}"))?;
    let stdout = child.stdout.take().ok_or("no server stdout")?;
    let server = Server(child);

    // Read the banner on a thread, so a server that never prints it times
    // out instead of hanging.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            lines.push(line);
            if let Some(banner) = parse_banner(&lines) {
                let _ = tx.send(banner);
                return;
            }
        }
    });
    let banner = rx
        .recv_timeout(SERVER_START)
        .map_err(|_| "the dev server did not print its registration code and CA pin")?;
    // The banner is printed just before the listeners start; give them a
    // moment by retrying the agent rather than sleeping here.
    let mut last = String::new();
    for _ in 0..20 {
        let out = Command::new(bin.join("palisade-agent"))
            .arg("--simulate")
            .env("PALISADE_SERVER", format!("https://localhost:{admin}"))
            .env("PALISADE_CA_PIN", &banner.pin)
            .env("PALISADE_REGCODE", &banner.code)
            .env("PALISADE_DATA_DIR", dir.join("agent"))
            .output()
            .map_err(|e| format!("cannot run palisade-agent: {e}"))?;
        last = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.success() {
            let (uploaded, device) =
                parse_agent(&last).ok_or_else(|| format!("unexpected agent output:\n{last}"))?;
            if !last
                .lines()
                .any(|line| line == "palisade-agent: checkin=grpc events=grpc")
            {
                return Err(format!(
                    "the development server and agent did not use primary gRPC for both requests: {last}"
                ));
            }
            let text = std::fs::read_to_string(&banner.events)
                .map_err(|e| format!("cannot read {}: {e}", banner.events.display()))?;
            let (stored, stored_device) = check_events(&text)?;
            drop(server);
            if stored != uploaded {
                return Err(format!(
                    "the agent uploaded {uploaded} events, the server stored {stored}"
                ));
            }
            if stored_device != device {
                return Err(format!(
                    "the events name {stored_device}, the agent enrolled as {device}"
                ));
            }
            let mut summary = format!(
                "e2e: the fake agent enrolled as {device} and the dev server stored all {stored} events"
            );
            if let Some(path) = events_out {
                save_events(path, &text)
                    .map_err(|e| format!("cannot save {}: {e}", path.display()))?;
                summary.push_str(&format!("\nSaved events to {}", path.display()));
            }
            return Ok(summary);
        }
        if !last.contains("cannot connect") {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    drop(server);
    Err(format!("the fake agent failed:\n{last}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_keeps_existing_recordings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        save_events(&path, "first\n").unwrap();
        assert!(save_events(&path, "second\n").is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "first\n");
    }

    #[test]
    fn the_banner_is_read_from_the_dev_server_output() {
        let lines: Vec<String> = [
            "palisade dev server (development only; nothing persists)",
            "  enrol at:  https://localhost:8443",
            "  code:      ABCD-EFGH-JKMN",
            "  CA pin:    sha256/00ff",
            "  events:    /tmp/x/events.jsonl",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            parse_banner(&lines),
            Some(Banner {
                code: "ABCD-EFGH-JKMN".into(),
                pin: "sha256/00ff".into(),
                events: PathBuf::from("/tmp/x/events.jsonl"),
            })
        );
        assert_eq!(parse_banner(&lines[..3]), None);
    }

    #[test]
    fn the_two_ports_differ() {
        let (a, b) = free_ports().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn the_agent_summary_is_parsed() {
        let err = "palisade-agent: enrolled as 01a2-x; uploaded 7 events (7 stored, 0 duplicates, 0 rejected, 1 batches)\n";
        assert_eq!(parse_agent(err), Some((7, "01a2-x".to_owned())));
        assert_eq!(parse_agent("palisade-agent: simulated 7 events"), None);
    }

    #[test]
    fn events_must_be_complete_gapless_and_from_one_device() {
        let line =
            |seq: u64, host: &str| format!("{{\"seq\":{seq},\"host\":{{\"id\":\"{host}\"}}}}\n");
        let ok = format!("{}{}{}", line(1, "a"), line(0, "a"), line(2, "a"));
        assert_eq!(check_events(&ok), Ok((3, "a".to_owned())));
        let gap = format!("{}{}", line(0, "a"), line(2, "a"));
        assert!(check_events(&gap).unwrap_err().contains("not 0..2"));
        let dup = format!("{}{}", line(0, "a"), line(0, "a"));
        assert!(check_events(&dup).is_err());
        let other = format!("{}{}", line(0, "a"), line(1, "b"));
        assert!(check_events(&other).unwrap_err().contains("expected a"));
        assert!(check_events("").unwrap_err().contains("no events"));
        assert!(check_events("nope").unwrap_err().contains("not JSON"));
        assert!(check_events("{}").unwrap_err().contains("no seq"));
        assert!(check_events("{\"seq\":0}").unwrap_err().contains("host.id"));
    }
}
