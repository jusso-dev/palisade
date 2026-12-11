//! `cargo xtask fleet`: the fleet lab (#240).
//!
//! The Windows VM harness (#26) proves one VM at a time. The fleet lab
//! proves central management: N enrolled Windows VMs, all managed through
//! the server API, from a console that may run on another machine.
//!
//! ```text
//! cargo xtask fleet up --count N [--os win11-24h2[,server2025]] [--server local|<url>]
//!                      [--network nat|bridged|overlay] [--msi <path>] [--lab <dir>] ...
//! cargo xtask fleet status [--lab <dir>]
//! cargo xtask fleet exec <scenario> [--lab <dir>]
//! cargo xtask fleet down [--keep] [--lab <dir>]
//! cargo xtask fleet console-check [--server <url> --token-file <path> --ca-file <path>]
//! cargo xtask fleet smoke [--count N]
//! ```
//!
//! `up` clones N VMs from the harness `clean` image as copy-on-write
//! overlays, names them `pal-fleet-01..N`, installs the agent package
//! silently and enrols it with a lab registration code, then waits until
//! the API shows every device online. The lab's state (`fleet.json`) lists
//! the VMs, the server and the paths of the lab's secrets; it never holds a
//! secret itself. `status`, `exec` and `down` read it. `smoke` runs the
//! whole flow with mock VMs and fake agents, which is what the hosted CI
//! runner can do; real VMs need a local hypervisor.
//!
//! Safety, inherited from #26 ([`network`]):
//!
//! - Guests have no egress. Under `nat` they reach only the server's two
//!   ports, forwarded to the host; under `bridged` and `overlay` they also
//!   join an operator-chosen bridge, whose firewall is the operator's.
//! - Registration codes and operator tokens are read from files
//!   (`*_file`), passed to child processes through standard input or a
//!   file only they can read, and never put on a command line or logged.
//!   Every collected text file is scrubbed of them.
//! - Fixtures are benign (the harness scenarios' marker payloads).
//! - Clone disks are deleted on `down` unless `--keep`.

pub mod api;
pub mod lab;
pub mod network;
pub mod report;

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Most VMs in one lab. A 64 GiB host fits about 10 at 4 GiB each; the
/// bound stops a typo creating hundreds.
pub const MAX_COUNT: u32 = 64;
/// Most fake agents `fleet smoke` runs.
pub const MAX_SMOKE_COUNT: u32 = 50;
/// The development tenant's group (`palisade-server dev-server`).
pub const DEV_GROUP: &str = "019a0000-0000-7000-8000-0000000000bb";
/// The lab state file in the lab directory.
pub const STATE_FILE: &str = "fleet.json";
/// The lab's own copy of the operator token (mode 0600).
pub const TOKEN_FILE: &str = "operator.token";
/// The lab registration code (mode 0600).
pub const CODE_FILE: &str = "enrol.code";
/// The server's CA pin, not secret.
pub const PIN_FILE: &str = "ca.pin";
/// The server's root certificate, not secret.
pub const CA_FILE: &str = "root.crt";

/// The `pal-<tag>-NN` hostname of VM `index` (from 1) in the lab tagged
/// `tag`. The tag makes the name the lab's own: two labs enrolling into
/// one group never share a hostname, so matching a device by its hostname
/// cannot pick up another lab's device. Windows takes at most 15
/// characters.
pub fn hostname(tag: &str, index: u32) -> String {
    format!("pal-{tag}-{index:02}")
}

/// A fresh lab tag: six lowercase hex digits from a randomly seeded
/// hasher (a new seed per process, and a new key per call). Not a secret,
/// only unique.
pub fn new_lab_tag() -> String {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    format!("{:06x}", h.finish() & 0x00ff_ffff)
}

/// How guests reach the server (`--network`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkProfile {
    /// Guests reach only the server's ports on this host, through the
    /// hypervisor's restricted user network.
    Nat,
    /// Guests also join a host bridge on the LAN.
    Bridged,
    /// Guests also join a bridge on the operator's existing overlay
    /// network; the lab never installs or configures a VPN client.
    Overlay,
}

impl NetworkProfile {
    /// Parses `nat`, `bridged` or `overlay`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "nat" => Ok(Self::Nat),
            "bridged" => Ok(Self::Bridged),
            "overlay" => Ok(Self::Overlay),
            other => Err(format!(
                "unknown --network `{other}`; expected nat, bridged or overlay"
            )),
        }
    }

    /// The name, as `--network` takes it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nat => "nat",
            Self::Bridged => "bridged",
            Self::Overlay => "overlay",
        }
    }
}

impl fmt::Display for NetworkProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which server the lab uses (`--server`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerChoice {
    /// Start `palisade-server dev-server` on this host.
    Local,
    /// An existing server's admin URL.
    Remote(String),
}

impl ServerChoice {
    /// Parses `local` or an `https://` URL.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw == "local" {
            return Ok(Self::Local);
        }
        let rest = raw
            .strip_prefix("https://")
            .ok_or_else(|| format!("--server must be `local` or an https:// URL, not `{raw}`"))?;
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if host.is_empty() || host.contains('@') {
            return Err(format!(
                "--server `{raw}` has no host, or carries credentials"
            ));
        }
        Ok(Self::Remote(raw.trim_end_matches('/').to_owned()))
    }
}

/// One VM of the lab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// `pal-fleet-NN`.
    pub hostname: String,
    /// The guest OS image.
    pub os: String,
    /// The VM handle the backend returned (`None` for a fake agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<palisade_vmtest::backend::VmHandle>,
    /// The device ID the server assigned, once seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// The fake agent's process ID (`fleet smoke` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_pid: Option<u32>,
}

/// The lab's server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerState {
    /// The admin URL the lab and consoles use.
    pub admin_url: String,
    /// The URL guests enrol with (differs from `admin_url` under `nat`).
    pub guest_url: String,
    /// The group devices enrol into.
    pub group: String,
    /// `palisade-server dev-server`'s process ID, when the lab started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The dev server's directory, when the lab started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<PathBuf>,
    /// The SHA-256 of the lab registration code the lab created on a
    /// remote server, to revoke on `down`. Not secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_hash: Option<String>,
    /// The newest `enrolled_at` (server time) of any device the server had
    /// before the lab provisioned, when it had any. `down` treats only
    /// later enrolments of a lab hostname as the lab's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_after: Option<String>,
}

/// `fleet.json`: everything `status`, `exec` and `down` need. No secrets:
/// those stay in the files named by [`TOKEN_FILE`] and [`CODE_FILE`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabState {
    /// The network profile.
    pub network: NetworkProfile,
    /// The hypervisor backend (`mock` for `fleet smoke`).
    pub backend: String,
    /// Fake agents instead of VMs (`fleet smoke`).
    #[serde(default)]
    pub fake_agents: bool,
    /// The server.
    pub server: ServerState,
    /// The VMs, in hostname order.
    pub members: Vec<Member>,
    /// Seconds from `up` starting to every device online.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_seconds: Option<f64>,
}

impl LabState {
    /// Reads `dir/fleet.json`.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(STATE_FILE);
        let text = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "cannot read {}: {e}; run `cargo xtask fleet up` first",
                path.display()
            )
        })?;
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Writes `dir/fleet.json` atomically: the new state goes to a sibling
    /// file first and replaces the old one only once it is complete, so a
    /// failed write leaves the previous state usable by `down`. Every save
    /// creates its own sibling (`create_new`), so no other writer can hold
    /// it open and change the published file through it. The lab's
    /// lifecycle commands also hold [`LabLock`], so saves never interleave.
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU32, Ordering};
        static SAVES: AtomicU32 = AtomicU32::new(0);
        let path = dir.join(STATE_FILE);
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())? + "\n";
        let (tmp, mut file) = (0..100)
            .find_map(|_| {
                let tmp = dir.join(format!(
                    "{STATE_FILE}.{}.{}.tmp",
                    std::process::id(),
                    SAVES.fetch_add(1, Ordering::Relaxed)
                ));
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp)
                {
                    Ok(f) => Some(Ok((tmp, f))),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
                    Err(e) => Some(Err(format!("cannot create {}: {e}", tmp.display()))),
                }
            })
            .unwrap_or_else(|| {
                Err(format!(
                    "cannot create a temporary state file in {}",
                    dir.display()
                ))
            })?;
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot write {}: {e}", tmp.display()));
        }
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot replace {}: {e}", path.display())
        })
    }
}

/// `lab.lock` in the lab directory: held by `up`, `exec` and `down` for
/// their whole run, so two of them never read and update one lab's state
/// at once. Removed on drop.
#[derive(Debug)]
pub struct LabLock(PathBuf);

impl LabLock {
    /// Takes the lock, or says which file holds it.
    pub fn acquire(lab: &Path) -> Result<Self, String> {
        let path = lab.join("lab.lock");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map(|_| Self(path.clone()))
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    format!(
                        "another `fleet up`, `exec` or `down` is using this lab ({} exists; delete it if none is running)",
                        path.display()
                    )
                } else {
                    format!("cannot create {}: {e}", path.display())
                }
            })
    }
}

impl Drop for LabLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Reads a secret from a `*_file` path: trimmed, non-empty, a single line.
pub fn read_secret_file(path: &Path, what: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the {what} file {}: {e}", path.display()))?;
    let value = text.trim();
    if value.is_empty() || value.contains(['\n', '\r']) {
        return Err(format!(
            "the {what} file {} must hold exactly one non-empty line",
            path.display()
        ));
    }
    Ok(value.to_owned())
}

/// Writes `value` to `path`, readable by its owner only: mode 0600 on Unix;
/// on Windows a protected DACL (nothing inherited from the directory)
/// granting only the current user and SYSTEM, in force from creation, as
/// the server creates its own secret files.
pub fn write_secret_file(path: &Path, value: &str) -> Result<(), String> {
    use std::io::Write as _;
    let _ = std::fs::remove_file(path);
    let mut file = create_private(path)?;
    file.write_all(value.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(not(windows))]
fn create_private(path: &Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))
}

#[cfg(windows)]
fn create_private(path: &Path) -> Result<std::fs::File, String> {
    use palisade_fileid::file_security::{create_file_with_sddl, process_user_sid};
    let account = process_user_sid()
        .map_err(|e| format!("cannot secure {}: no user SID: {e}", path.display()))?;
    create_file_with_sddl(path, &private_sddl(&account.to_string()))
        .map_err(|e| format!("cannot create {}: {e}", path.display()))
}

/// The SDDL of a lab secret file on Windows: owned by `account`, a
/// protected DACL (`P`: no inherited entries) with full access for
/// `account` and SYSTEM only.
#[cfg(any(windows, test))]
fn private_sddl(account: &str) -> String {
    format!("O:{account}D:P(A;;FA;;;{account})(A;;FA;;;SY)")
}

/// Replaces every secret in `text` with `[REDACTED]`.
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_owned();
    for secret in secrets.iter().filter(|s| s.len() >= 4) {
        out = out.replace(secret, "[REDACTED]");
    }
    out
}

/// Fails if any argument carries a secret, the rule every child process
/// command line in the lab is checked against.
pub fn check_argv(args: &[String], secrets: &[&str]) -> Result<(), String> {
    for arg in args {
        if secrets.iter().any(|s| s.len() >= 4 && arg.contains(s)) {
            return Err("refusing to put a secret on a command line".to_owned());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_carry_the_lab_tag_and_are_numbered_from_one() {
        assert_eq!(hostname("0a1b2c", 1), "pal-0a1b2c-01");
        assert_eq!(hostname("0a1b2c", 10), "pal-0a1b2c-10");
        let tag = new_lab_tag();
        assert_eq!(tag.len(), 6);
        assert!(tag.bytes().all(|b| b.is_ascii_hexdigit()), "{tag}");
        // Windows NetBIOS names are at most 15 characters.
        assert!(hostname(&tag, MAX_COUNT).len() <= 15);
        // Two labs started together still name their members apart.
        assert_ne!(hostname(&tag, 1), hostname(&new_lab_tag(), 1));
    }

    #[test]
    fn lifecycle_commands_hold_the_lab_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock = LabLock::acquire(dir.path()).unwrap();
        let err = LabLock::acquire(dir.path()).unwrap_err();
        assert!(err.contains("lab.lock"), "{err}");
        drop(lock);
        assert!(LabLock::acquire(dir.path()).is_ok());
    }

    #[test]
    fn network_profiles_round_trip() {
        for p in [
            NetworkProfile::Nat,
            NetworkProfile::Bridged,
            NetworkProfile::Overlay,
        ] {
            assert_eq!(NetworkProfile::parse(p.as_str()), Ok(p));
        }
        assert!(NetworkProfile::parse("vpn").is_err());
    }

    #[test]
    fn the_server_is_local_or_an_https_url_without_credentials() {
        assert_eq!(ServerChoice::parse("local"), Ok(ServerChoice::Local));
        assert_eq!(
            ServerChoice::parse("https://pal.example:8443/"),
            Ok(ServerChoice::Remote("https://pal.example:8443".into()))
        );
        assert!(ServerChoice::parse("http://pal.example").is_err());
        assert!(ServerChoice::parse("https://").is_err());
        assert!(ServerChoice::parse("https://user:pw@pal.example").is_err());
    }

    #[test]
    fn secret_files_hold_one_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("code");
        write_secret_file(&path, "ABCD-EFGH-JKMN").unwrap();
        assert_eq!(read_secret_file(&path, "code").unwrap(), "ABCD-EFGH-JKMN");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "a\nb\n").unwrap();
        assert!(read_secret_file(&path, "code").is_err());
        std::fs::write(&path, "  \n").unwrap();
        assert!(read_secret_file(&path, "code").is_err());
    }

    #[test]
    fn windows_secret_files_inherit_nothing() {
        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(
            private_sddl(sid),
            "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)"
        );
    }

    fn temporaries(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn every_save_writes_its_own_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = sample_state();
        // A file at the old shared temporary name, as another writer might
        // hold open, is never reused.
        let shared = dir.path().join(format!("{STATE_FILE}.tmp"));
        std::fs::write(&shared, "another writer").unwrap();
        state.save(dir.path()).unwrap();
        state.up_seconds = Some(1.0);
        state.save(dir.path()).unwrap();
        assert_eq!(std::fs::read_to_string(&shared).unwrap(), "another writer");
        assert_eq!(LabState::load(dir.path()).unwrap().up_seconds, Some(1.0));
        assert_eq!(temporaries(dir.path()), [format!("{STATE_FILE}.tmp")]);
    }

    #[test]
    fn a_failed_save_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        // The destination cannot be replaced: the save fails and cleans up.
        std::fs::create_dir_all(dir.path().join(STATE_FILE).join("x")).unwrap();
        assert!(sample_state().save(dir.path()).is_err());
        assert!(temporaries(dir.path()).is_empty());
    }

    #[test]
    fn secrets_are_redacted_and_kept_off_command_lines() {
        let code = "ABCD-EFGH-JKMN";
        assert_eq!(
            redact(&format!("code={code}."), &[code]),
            "code=[REDACTED]."
        );
        assert!(check_argv(&["--code-file".into(), "/x".into()], &[code]).is_ok());
        assert!(check_argv(&[format!("ENROLL_TOKEN={code}")], &[code]).is_err());
    }

    fn sample_state() -> LabState {
        LabState {
            network: NetworkProfile::Nat,
            backend: "mock".into(),
            fake_agents: false,
            server: ServerState {
                admin_url: "https://localhost:8443".into(),
                guest_url: "https://localhost:8443".into(),
                group: DEV_GROUP.into(),
                pid: None,
                dir: None,
                code_hash: Some("00".repeat(32)),
                enrolled_after: None,
            },
            members: vec![Member {
                hostname: hostname("0a1b2c", 1),
                os: "win11-24h2".into(),
                vm: None,
                device_id: None,
                agent_pid: None,
            }],
            up_seconds: None,
        }
    }

    #[test]
    fn the_state_holds_no_secret() {
        let state = sample_state();
        let dir = tempfile::tempdir().unwrap();
        state.save(dir.path()).unwrap();
        assert_eq!(LabState::load(dir.path()).unwrap(), state);
        let text = std::fs::read_to_string(dir.path().join(STATE_FILE)).unwrap();
        assert!(
            !text.contains("token") && !text.contains("code\""),
            "{text}"
        );
    }
}
