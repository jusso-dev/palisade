//! The fleet lab's commands (#240): `up`, `status`, `exec`, `down`,
//! `console-check` and `smoke`.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use palisade_vmtest::backend::{
    BackendKind, ExecAs, ExecRequest, HyperVBackend, MockVmBackend, QemuKvmBackend,
    VirtualizationBackend, VmArch, VmBackend, VmHandle, VmSpec,
};
use palisade_vmtest::clock::SystemClock;
use palisade_vmtest::image::{GuestCredentials, GuestOs, ImageStore};
use palisade_vmtest::runner::{RunOptions, ScenarioStatus, run_scenario_on};
use palisade_vmtest::scenario::{ScenarioSpec, load_scenario_file, load_scenarios_from_dir};

use super::api::{Client, Device};
use super::network::{self, GUEST_DIR};
use super::report::{self, Check, ExecReport, VmOutcome};
use super::{
    CA_FILE, CODE_FILE, DEV_GROUP, LabLock, LabState, MAX_COUNT, MAX_SMOKE_COUNT, Member,
    NetworkProfile, PIN_FILE, ServerChoice, ServerState, TOKEN_FILE, hostname, new_lab_tag,
    read_secret_file, redact, write_secret_file,
};

/// How often the lab polls the API.
const POLL: Duration = Duration::from_secs(2);
/// How long a local server may take to start.
const SERVER_START: Duration = Duration::from_secs(60);
/// The check-in interval a local lab server asks agents for, so a lab
/// converges in seconds rather than minutes.
const LAB_CHECKIN_INTERVAL_S: u32 = 15;
/// The enrolment rate a local lab server allows per source address: every
/// `nat` guest, and every fake agent, enrols from one address.
const LAB_ENROL_RATE: u32 = 1_000;
/// How long a registration code the lab creates stays valid.
const CODE_LIFETIME_SECS: u64 = 24 * 3600;

/// `fleet up` inputs, checked.
#[derive(Debug, Clone)]
pub struct UpOptions {
    /// Number of VMs.
    pub count: u32,
    /// Guest images, round-robin.
    pub os: Vec<GuestOs>,
    /// Architecture.
    pub arch: VmArch,
    /// The server.
    pub server: ServerChoice,
    /// The network profile.
    pub network: NetworkProfile,
    /// The bridge for bridged and overlay.
    pub bridge: Option<String>,
    /// The local server's bind address.
    pub bind: Option<IpAddr>,
    /// The local server's DNS name.
    pub server_name: Option<String>,
    /// A remote server's operator token file.
    pub token_file: Option<PathBuf>,
    /// A remote server's registration code file.
    pub code_file: Option<PathBuf>,
    /// A remote server's CA pin file.
    pub ca_pin_file: Option<PathBuf>,
    /// A remote server's root CA file (TLS for the lab's API calls).
    pub ca_file: Option<PathBuf>,
    /// The remote group.
    pub group: Option<String>,
    /// Networks guests may reach besides the server.
    pub allow_egress: Vec<String>,
    /// The agent package.
    pub msi: Option<PathBuf>,
    /// The backend.
    pub backend: BackendKind,
    /// The image store.
    pub store: PathBuf,
    /// The overlay join hook.
    pub guest_bootstrap: Option<PathBuf>,
    /// Seconds to wait for online.
    pub timeout: Duration,
    /// Memory per VM.
    pub memory_mib: u32,
    /// The lab directory.
    pub lab: PathBuf,
}

impl UpOptions {
    /// Checks the combination of options.
    pub fn check(&self) -> Result<(), String> {
        if !(1..=MAX_COUNT).contains(&self.count) {
            return Err(format!("--count must be 1 to {MAX_COUNT}"));
        }
        if self.os.is_empty() {
            return Err("--os needs at least one image".to_owned());
        }
        let remote = matches!(self.server, ServerChoice::Remote(_));
        network::check_profile(
            self.network,
            remote,
            self.bridge.as_deref(),
            self.guest_bootstrap.is_some(),
        )?;
        if remote {
            if self.token_file.is_none() || self.ca_pin_file.is_none() {
                return Err(
                    "--server <url> needs --token-file and --ca-pin-file (and --code-file or --group)"
                        .to_owned(),
                );
            }
            if self.code_file.is_none() && self.group.is_none() {
                return Err(
                    "--server <url> needs --code-file, or --group to create a lab code".to_owned(),
                );
            }
            if self.bind.is_some() || self.server_name.is_some() {
                return Err("--bind and --server-name are for --server local".to_owned());
            }
        } else if [
            &self.token_file,
            &self.code_file,
            &self.ca_pin_file,
            &self.ca_file,
        ]
        .iter()
        .any(|f| f.is_some())
            || self.group.is_some()
        {
            return Err(
                "--token-file, --code-file, --ca-pin-file, --ca-file and --group are for --server <url>"
                    .to_owned(),
            );
        }
        // Only QEMU applies guest forwards and a bridge NIC; the other
        // backends would boot a guest that cannot reach the server.
        if matches!(
            self.backend,
            BackendKind::HyperV | BackendKind::Virtualization
        ) {
            return Err(format!(
                "--backend {} cannot give guests the lab's server forwards or bridge yet; use --backend qemu-kvm",
                self.backend_name()
            ));
        }
        if self.backend != BackendKind::Mock && self.msi.is_none() {
            return Err(
                "--msi <path> is required: the agent package every guest installs".to_owned(),
            );
        }
        if let Some(hook) = &self.guest_bootstrap
            && !hook.is_file()
        {
            return Err(format!(
                "--guest-bootstrap {} is not a file",
                hook.display()
            ));
        }
        Ok(())
    }
}

/// A running local dev server, stopped on drop unless detached.
struct LocalServer {
    child: Option<Child>,
}

impl LocalServer {
    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Leaves the server running (its PID is in the saved lab state).
    fn detach(mut self) {
        drop(self.child.take());
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Where the built binaries are.
fn target_debug(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), PathBuf::from)
        .join("debug")
}

/// Builds `palisade-server` (and, for fake agents, `palisade-agent`).
fn build(root: &Path, agent: bool) -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target = target_debug(root);
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(root)
        .args(["build", "--locked", "-p", "palisade-server"]);
    if agent {
        // The same build as `cargo xtask e2e`, so the two share a cache.
        cmd.args([
            "-p",
            "palisade-agent",
            "--features",
            "palisade-agent/test-util",
        ]);
    }
    let status = cmd
        .arg("--target-dir")
        .arg(target.parent().unwrap_or(&target))
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err("cargo build failed".to_owned());
    }
    Ok(target)
}

fn exe(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

/// Starts `palisade-server dev-server` in `lab/server`, copies its token,
/// code, pin and root certificate into the lab directory, and returns the
/// running server and its admin URL.
/// The local server's `--server-name`s, in order (see [`start_local_server`]).
pub fn server_names(name: &str, guest_nat: bool) -> Vec<String> {
    let mut out = Vec::new();
    if guest_nat {
        out.push(network::LAB_SERVER_NAME.to_owned());
    }
    if name != "localhost" && !out.iter().any(|n| n == name) {
        out.push(name.to_owned());
    }
    out
}

fn start_local_server(
    bin: &Path,
    lab: &Path,
    bind: IpAddr,
    name: &str,
    guest_nat: bool,
) -> Result<(LocalServer, String, u16, u16), String> {
    let (admin, agent) = crate::e2e::free_ports()?;
    let dir = lab.join("server");
    let _ = std::fs::remove_dir_all(&dir);
    let log = std::fs::File::create(lab.join("server.log"))
        .map_err(|e| format!("cannot create the server log: {e}"))?;
    let mut cmd = Command::new(exe(bin, "palisade-server"));
    cmd.arg("dev-server")
        .arg(&dir)
        .args(["--admin-port", &admin.to_string()])
        .args(["--agent-port", &agent.to_string()])
        .args(["--bind", &bind.to_string()])
        .args(["--enrol-rate", &LAB_ENROL_RATE.to_string()])
        .args(["--checkin-interval", &LAB_CHECKIN_INTERVAL_S.to_string()]);
    // The first name is the one in the agents' check-in URL, so it must be
    // the name guests use: `palisade-lab` for a `nat` guest (its hosts
    // file maps it), otherwise the operator's name. Both are in the
    // certificate, with `localhost`.
    for n in server_names(name, guest_nat) {
        cmd.args(["--server-name", &n]);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(log)
        .spawn()
        .map_err(|e| format!("cannot start palisade-server: {e}"))?;
    let stdout = child.stdout.take().ok_or("no server stdout")?;
    let server = LocalServer { child: Some(child) };
    // The banner carries the code: it is read here, written to a 0600
    // file, and never printed.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = Vec::new();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
            lines.push(std::mem::take(&mut line));
            if let Some(banner) = crate::e2e::parse_banner(&lines) {
                let _ = tx.send(banner);
                // Keep draining so the server never blocks on a full pipe.
                let mut sink = String::new();
                while reader.read_line(&mut sink).is_ok_and(|n| n > 0) {
                    sink.clear();
                }
                return;
            }
        }
    });
    let banner = rx
        .recv_timeout(SERVER_START)
        .map_err(|_| "the dev server did not start; see server.log in the lab directory")?;
    // The dev server's own code is unlimited; the lab makes its own
    // group-scoped one ([`lab_code`]) and leaves this one unused.
    drop(banner.code);
    std::fs::write(lab.join(PIN_FILE), format!("{}\n", banner.pin))
        .map_err(|e| format!("cannot write the CA pin: {e}"))?;
    std::fs::copy(dir.join("root.crt"), lab.join(CA_FILE))
        .map_err(|e| format!("cannot copy the root certificate: {e}"))?;
    let token = read_secret_file(&dir.join("fleet-admin.token"), "fleet operator token")?;
    write_secret_file(&lab.join(TOKEN_FILE), &token)?;
    // The lab's own API calls go to the name the operator gave (or
    // localhost); it is in the certificate either way.
    let admin_url = format!("https://{name}:{admin}");
    // Wait until the admin listener answers.
    let client = lab_client(lab, &admin_url)?;
    let start = Instant::now();
    while client.devices().is_err() {
        if start.elapsed() > SERVER_START {
            return Err("the dev server's admin listener did not answer".to_owned());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok((server, admin_url, admin, agent))
}

/// Creates the lab's registration code: scoped to `group`, `uses`
/// enrolments, a day. Writes it to the lab's code file (mode 0600) and
/// returns its hash, which `down` revokes.
fn lab_code(client: &Client, lab: &Path, group: &str, uses: u32) -> Result<String, String> {
    let (code, hash) = client.create_code(group, uses, &now_rfc3339_after(CODE_LIFETIME_SECS)?)?;
    if let Err(e) = write_secret_file(&lab.join(CODE_FILE), &code) {
        // Nothing local records the code, so nothing could revoke it later.
        return Err(match client.revoke_code(&hash) {
            Ok(()) => format!("{e}; the new registration code was revoked"),
            Err(r) => format!("{e}; and revoking the new registration code failed: {r}"),
        });
    }
    Ok(hash)
}

/// A registration code the lab created on a remote server, revoked on drop
/// until [`Self::disarm`]: until the lab state that records it is saved,
/// `down` could not find it.
struct PendingCode {
    client: Client,
    hash: Option<String>,
}

impl PendingCode {
    fn disarm(mut self) {
        self.hash = None;
    }
}

impl Drop for PendingCode {
    fn drop(&mut self) {
        if let Some(hash) = self.hash.take()
            && let Err(e) = self.client.revoke_code(&hash)
        {
            eprintln!("fleet: setup failed, and revoking its registration code failed too: {e}");
        }
    }
}

/// The lab's API client: its token file, and its root certificate when it
/// has one (a local server; a remote one may use the system's roots).
fn lab_client(lab: &Path, admin_url: &str) -> Result<Client, String> {
    let token = read_secret_file(&lab.join(TOKEN_FILE), "operator token")?;
    let ca = lab.join(CA_FILE);
    Ok(Client::new(
        admin_url,
        ca.is_file().then_some(ca.as_path()),
        token,
    ))
}

/// The lab's secrets, for redaction.
fn lab_secrets(lab: &Path) -> Vec<String> {
    [TOKEN_FILE, CODE_FILE]
        .iter()
        .filter_map(|f| read_secret_file(&lab.join(f), "secret").ok())
        .collect()
}

/// Runs `f` for every backend kind with a concrete type.
macro_rules! with_backend {
    ($kind:expr, |$b:ident| $body:expr) => {
        match $kind {
            BackendKind::QemuKvm => {
                let $b = Arc::new(QemuKvmBackend::new());
                $body
            }
            BackendKind::HyperV => {
                let $b = Arc::new(HyperVBackend::new());
                $body
            }
            BackendKind::Virtualization => {
                let $b = Arc::new(VirtualizationBackend::new());
                $body
            }
            BackendKind::Mock => {
                let $b = Arc::new(MockVmBackend::new());
                $body
            }
        }
    };
}

fn powershell(script: &str) -> ExecRequest {
    let mut req = ExecRequest::new(
        "powershell.exe",
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-Command".to_owned(),
            script.to_owned(),
        ],
        ExecAs::PalAdmin,
    );
    req.timeout_secs = 300;
    req
}

fn guest_ok(
    backend: &dyn VmBackend,
    vm: &VmHandle,
    req: &ExecRequest,
    what: &str,
    secrets: &[&str],
) -> Result<String, String> {
    super::check_argv(&req.args, secrets)?;
    let out = backend
        .exec(vm, req)
        .map_err(|e| format!("{}: {what}: {}", vm.id, redact(&e.to_string(), secrets)))?;
    if out.exit_code != 0 {
        return Err(format!(
            "{}: {what} exited {}: {}",
            vm.id,
            out.exit_code,
            redact(out.stderr.trim(), secrets)
        ));
    }
    Ok(out.stdout)
}

/// Waits until the guest's management transport answers.
fn wait_guest(backend: &dyn VmBackend, vm: &VmHandle, timeout: Duration) -> Result<(), String> {
    let start = Instant::now();
    let mut probe = ExecRequest::new("cmd.exe", vec!["/c".into(), "ver".into()], ExecAs::PalAdmin);
    loop {
        // Each probe gets only the time left, so a connection that never
        // completes cannot outlive the deadline.
        probe.timeout_secs = probe_timeout(timeout.saturating_sub(start.elapsed()));
        if backend.exec(vm, &probe).is_ok_and(|o| o.exit_code == 0) {
            return Ok(());
        }
        if start.elapsed() > timeout {
            return Err(format!(
                "{}: the guest did not answer in {} s",
                vm.id,
                timeout.as_secs()
            ));
        }
        std::thread::sleep(POLL);
    }
}

/// A probe's timeout: the time left, at least a second and at most a minute.
fn probe_timeout(left: Duration) -> u64 {
    left.as_secs().clamp(1, 60)
}

/// Restarts the guest and waits for its management transport.
fn reboot(backend: &dyn VmBackend, vm: &VmHandle) -> Result<(), String> {
    let restart = ExecRequest::new(
        "shutdown.exe",
        vec!["/r".into(), "/t".into(), "0".into()],
        ExecAs::PalAdmin,
    );
    let _ = backend.exec(vm, &restart);
    backend.stop(vm).map_err(|e| e.to_string())?;
    backend.start(vm).map_err(|e| e.to_string())?;
    wait_guest(backend, vm, Duration::from_secs(600))
}

/// What an `msiexec` exit code means: installed (`Some(false)`), installed
/// but needing a restart (`Some(true)`: 3010, or 1641 when it started one)
/// or failed (`None`).
pub fn msi_needs_reboot(exit_code: i32) -> Option<bool> {
    match exit_code {
        0 => Some(false),
        3010 | 1641 => Some(true),
        _ => None,
    }
}

/// What every guest needs to enrol.
struct Enrolment<'a> {
    guest_url: &'a str,
    pin: &'a str,
    code: &'a str,
    server_addrs: Vec<String>,
    msi: Option<&'a Path>,
    bootstrap: Option<&'a Path>,
    network: NetworkProfile,
    hosts_entry: Option<(String, IpAddr)>,
}

/// Prepares and enrols one guest: hostname, network rules, optional
/// overlay hook, agent package, enrolment.
fn provision(
    backend: &dyn VmBackend,
    vm: &VmHandle,
    member: &Member,
    e: &Enrolment<'_>,
    work: &Path,
) -> Result<(), String> {
    let secrets = [e.code];
    let ps = |script: &str, what: &str| guest_ok(backend, vm, &powershell(script), what, &secrets);
    ps(
        &format!("New-Item -ItemType Directory -Force -Path '{GUEST_DIR}' | Out-Null"),
        "create the lab folder",
    )?;
    // Hostname first: Windows applies it on the next boot.
    ps(
        &network::rename_script(&member.hostname),
        "rename the computer",
    )?;
    reboot(backend, vm)?;
    if let Some((name, addr)) = &e.hosts_entry {
        ps(&network::hosts_script(name, *addr), "map the server name")?;
    }
    if e.network != NetworkProfile::Nat {
        if let Some(hook) = e.bootstrap {
            // The operator's hook joins the guest to their overlay. It runs
            // before the egress rules, and the lab never sees its secrets.
            let guest_hook = format!(r"{GUEST_DIR}\guest-bootstrap.ps1");
            backend
                .copy_in(vm, hook, &guest_hook)
                .map_err(|e| e.to_string())?;
            ps(
                &format!("& {}", network::ps_quote(&guest_hook)),
                "run the guest bootstrap hook",
            )?;
            ps(
                &format!(
                    "Remove-Item -LiteralPath {} -Force",
                    network::ps_quote(&guest_hook)
                ),
                "remove the hook",
            )?;
        }
        ps(
            &network::egress_script(&e.server_addrs),
            "block egress except to the server",
        )?;
    }
    if let Some(msi) = e.msi {
        let guest_msi = format!(r"{GUEST_DIR}\palisade.msi");
        backend
            .copy_in(vm, msi, &guest_msi)
            .map_err(|e| e.to_string())?;
        let mut req = ExecRequest::new(
            "msiexec.exe",
            network::msiexec_args(&guest_msi),
            ExecAs::PalAdmin,
        );
        req.timeout_secs = 600;
        super::check_argv(&req.args, &secrets)?;
        let out = backend.exec(vm, &req).map_err(|e| {
            format!(
                "{}: install the agent package: {}",
                vm.id,
                redact(&e.to_string(), &secrets)
            )
        })?;
        match msi_needs_reboot(out.exit_code) {
            Some(false) => {}
            // Installed; Windows finishes it on the restart.
            Some(true) => reboot(backend, vm)?,
            None => {
                return Err(format!(
                    "{}: install the agent package exited {}: {}",
                    vm.id,
                    out.exit_code,
                    redact(out.stderr.trim(), &secrets)
                ));
            }
        }
    }
    // `fleet exec` checks decisions against the agent's runtime events;
    // the enrol script's restart picks the setting up.
    ps(
        &network::local_events_script(),
        "enable the runtime event sink",
    )?;
    // The code goes to the guest as a file, never on a command line.
    let staging = work.join(format!("{}.code", member.hostname));
    write_secret_file(&staging, e.code)?;
    let guest_code = format!(r"{GUEST_DIR}\enrol.code");
    let copied = backend.copy_in(vm, &staging, &guest_code);
    let _ = std::fs::remove_file(&staging);
    copied.map_err(|e| e.to_string())?;
    ps(
        &network::enrol_script(e.guest_url, e.pin, &guest_code),
        "enrol the agent",
    )?;
    Ok(())
}

/// Polls the API until every member is online, recording device IDs.
fn wait_online(
    client: &Client,
    server: &ServerState,
    members: &mut [Member],
    timeout: Duration,
) -> Result<Vec<Device>, String> {
    let start = Instant::now();
    loop {
        let devices = client.devices()?;
        let mut online = 0;
        for m in members.iter_mut() {
            if let Some(d) = report::match_device(m, server, &devices) {
                m.device_id = Some(d.device_id.clone());
                if d.online() {
                    online += 1;
                }
            }
        }
        if online == members.len() {
            return Ok(devices);
        }
        if start.elapsed() > timeout {
            let missing: Vec<&str> = members
                .iter()
                .filter(|m| !report::match_device(m, server, &devices).is_some_and(Device::online))
                .map(|m| m.hostname.as_str())
                .collect();
            return Err(format!(
                "{online} of {} devices online after {} s; not online: {}",
                members.len(),
                timeout.as_secs(),
                missing.join(", ")
            ));
        }
        std::thread::sleep(POLL);
    }
}

/// The base disk for `os` from the image store (a placeholder for mock).
fn base_disk(
    store: &Path,
    os: GuestOs,
    arch: VmArch,
    kind: BackendKind,
) -> Result<(PathBuf, Option<GuestCredentials>), String> {
    let name = format!("{os}-{arch}");
    if let Ok(m) = ImageStore::new(store.to_path_buf()).get(&name) {
        let creds = GuestCredentials::read_host_file(&m.credentials_path).ok();
        return Ok((m.disk_path, creds));
    }
    if kind == BackendKind::Mock {
        return Ok((store.join(format!("{name}.mock")), None));
    }
    Err(format!(
        "no base image `{name}` in {}; build one with `cargo xtask vm image build --os {os} --arch {arch} --iso <path>`",
        store.display()
    ))
}

fn now_rfc3339_after(secs: u64) -> Result<String, String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "repository tooling: the lab registration code's expiry is a wall-clock time"
    )]
    let now = std::time::SystemTime::now();
    let t = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs()
        .saturating_add(secs);
    Ok(rfc3339(t))
}

/// `YYYY-MM-DDTHH:MM:SS.000000Z` for `secs` since 1970.
pub fn rfc3339(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let sod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000000Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The addresses `name` resolves to, for the guest egress allowlist.
fn resolve(name: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs as _;
    (name, 443)
        .to_socket_addrs()
        .map(|a| a.map(|s| s.ip()).collect())
        .unwrap_or_default()
}

/// The hosts entry a guest needs to reach the server by `guest_host`: the
/// local server's guest-side address under `nat`, otherwise the name's
/// first resolved address. Guest DNS is blocked with the rest of egress
/// ([`network::egress_script`]); an IP address needs no entry. A name this
/// host cannot resolve is an error: extra `--allow-egress` networks do not
/// tell the guest where the server is, so it could never enrol.
fn hosts_entry(
    local: bool,
    network: NetworkProfile,
    guest_host: &str,
    resolved: &[IpAddr],
) -> Result<Option<(String, IpAddr)>, String> {
    match network {
        NetworkProfile::Nat if local => Ok(Some((
            network::LAB_SERVER_NAME.to_owned(),
            IpAddr::V4(network::GUEST_SERVER_ADDR),
        ))),
        NetworkProfile::Nat => Ok(None),
        _ if guest_host.parse::<IpAddr>().is_ok() => Ok(None),
        _ => resolved
            .first()
            .map(|ip| Some((guest_host.to_owned(), *ip)))
            .ok_or_else(|| {
                format!(
                    "cannot resolve the server name `{guest_host}` on this host, and guests have no DNS under --network {network}; make the name resolve here (for example in this host's hosts file), or use the server's IP address"
                )
            }),
    }
}

/// `fleet up`.
pub fn up(root: &Path, opts: &UpOptions) -> Result<LabState, String> {
    opts.check()?;
    let started = Instant::now();
    std::fs::create_dir_all(&opts.lab)
        .map_err(|e| format!("cannot create {}: {e}", opts.lab.display()))?;
    let _lock = LabLock::acquire(&opts.lab)?;
    if opts.lab.join(super::STATE_FILE).exists() {
        return Err(format!(
            "{} already has a lab; run `cargo xtask fleet down` first",
            opts.lab.display()
        ));
    }
    // A local server stays under its guard, and a remote code the lab made
    // under its own, until the state that records them is saved.
    let (local, pending, server) = match &opts.server {
        ServerChoice::Local => {
            let bin = build(root, false)?;
            let bind = opts.bind.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let name = opts
                .server_name
                .clone()
                .unwrap_or_else(|| "localhost".to_owned());
            let (srv, admin_url, admin, agent) = start_local_server(
                &bin,
                &opts.lab,
                bind,
                &name,
                opts.network == NetworkProfile::Nat,
            )?;
            let guest_host = if opts.network == NetworkProfile::Nat {
                network::LAB_SERVER_NAME.to_owned()
            } else {
                name.clone()
            };
            let code_hash = lab_code(
                &lab_client(&opts.lab, &admin_url)?,
                &opts.lab,
                DEV_GROUP,
                opts.count,
            )?;
            let state = ServerState {
                admin_url: admin_url.clone(),
                guest_url: format!("https://{guest_host}:{admin}"),
                group: DEV_GROUP.to_owned(),
                pid: None,
                dir: Some(opts.lab.join("server")),
                code_hash: Some(code_hash),
                enrolled_after: None,
            };
            (Some((srv, admin, agent)), None, state)
        }
        ServerChoice::Remote(url) => {
            let token = read_secret_file(
                opts.token_file.as_deref().ok_or("no --token-file")?,
                "operator token",
            )?;
            write_secret_file(&opts.lab.join(TOKEN_FILE), &token)?;
            let pin = read_secret_file(
                opts.ca_pin_file.as_deref().ok_or("no --ca-pin-file")?,
                "CA pin",
            )?;
            std::fs::write(opts.lab.join(PIN_FILE), format!("{pin}\n"))
                .map_err(|e| format!("cannot write the CA pin: {e}"))?;
            if let Some(ca) = &opts.ca_file {
                std::fs::copy(ca, opts.lab.join(CA_FILE))
                    .map_err(|e| format!("cannot copy {}: {e}", ca.display()))?;
            }
            let client = lab_client(&opts.lab, url)?;
            let mut code_hash = None;
            let mut pending = None;
            let group = if let Some(code_file) = &opts.code_file {
                let code = read_secret_file(code_file, "registration code")?;
                write_secret_file(&opts.lab.join(CODE_FILE), &code)?;
                opts.group.clone().unwrap_or_default()
            } else {
                let group = opts.group.clone().ok_or("no --group")?;
                let hash = lab_code(&client, &opts.lab, &group, opts.count)?;
                pending = Some(PendingCode {
                    client: client.clone(),
                    hash: Some(hash.clone()),
                });
                code_hash = Some(hash);
                group
            };
            let state = ServerState {
                admin_url: url.clone(),
                guest_url: url.clone(),
                group,
                pid: None,
                dir: None,
                code_hash,
                enrolled_after: None,
            };
            (None, pending, state)
        }
    };
    let mut server = server;
    let client = lab_client(&opts.lab, &server.admin_url)?;
    // Devices enrolled before now are not the lab's, even with a lab
    // hostname: only later enrolments are matched and revoked.
    server.enrolled_after = client.devices()?.into_iter().map(|d| d.enrolled_at).max();
    let code = read_secret_file(&opts.lab.join(CODE_FILE), "registration code")?;
    let pin = read_secret_file(&opts.lab.join(PIN_FILE), "CA pin")?;
    let guest_host = server
        .guest_url
        .trim_start_matches("https://")
        .split([':', '/'])
        .next()
        .unwrap_or_default()
        .to_owned();
    let resolved = resolve(&guest_host);
    let hosts_entry = hosts_entry(local.is_some(), opts.network, &guest_host, &resolved)?;
    let mut server_addrs: Vec<String> = resolved.iter().map(ToString::to_string).collect();
    server_addrs.extend(opts.allow_egress.iter().cloned());
    let enrolment = Enrolment {
        guest_url: &server.guest_url,
        pin: &pin,
        code: &code,
        server_addrs,
        msi: opts.msi.as_deref(),
        bootstrap: opts.guest_bootstrap.as_deref(),
        network: opts.network,
        hosts_entry,
    };
    // A fresh tag names this lab's guests apart from any other lab's.
    let tag = new_lab_tag();
    let mut members: Vec<Member> = (1..=opts.count)
        .map(|i| Member {
            hostname: hostname(&tag, i),
            os: opts.os[usize::try_from(i - 1).unwrap_or(0) % opts.os.len()].to_string(),
            vm: None,
            device_id: None,
            agent_pid: None,
        })
        .collect();
    let work = opts.lab.join("vms");
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let forwards = local
        .as_ref()
        .filter(|_| opts.network == NetworkProfile::Nat)
        .map(|(_, admin, agent)| network::nat_forwards(*admin, *agent))
        .unwrap_or_default();
    let result = with_backend!(opts.backend, |backend| {
        create_and_enrol(
            backend.as_ref(),
            opts,
            &mut members,
            &forwards,
            &enrolment,
            &work,
        )
    });
    let mut state = LabState {
        network: opts.network,
        backend: opts.backend_name(),
        fake_agents: false,
        server,
        members,
        up_seconds: None,
    };
    // Save what exists, even on failure, so `down` can clean it up. Until
    // the save succeeds, the guards still stop the server and revoke the
    // code, and the VMs are destroyed here: nothing else records them.
    state.server.pid = local.as_ref().and_then(|(srv, _, _)| srv.pid());
    with_backend!(opts.backend, |backend| save_or_release(
        backend.as_ref(),
        &mut state,
        &opts.lab
    ))?;
    if let Some((srv, _, _)) = local {
        srv.detach();
    }
    if let Some(p) = pending {
        p.disarm();
    }
    result?;
    if opts.backend == BackendKind::Mock {
        println!("fleet: mock VMs created and provisioned (no agent runs on a mock VM)");
        return Ok(state);
    }
    let online = wait_online(&client, &state.server, &mut state.members, opts.timeout);
    let saved = state.save(&opts.lab);
    let devices = online?;
    saved?;
    if state.server.group.is_empty() {
        // A supplied code fixes the group; record it for console-check.
        if let Some(group) = state
            .members
            .iter()
            .find_map(|m| report::match_device(m, &state.server, &devices))
            .map(|d| d.group_id.clone())
        {
            state.server.group = group;
        }
    }
    // Enrolled: the bootstrap environment, and the code in it, must go.
    let secrets = [code.as_str()];
    let mut left = Vec::new();
    with_backend!(opts.backend, |backend| {
        for m in &state.members {
            if let Some(vm) = &m.vm
                && let Err(e) = guest_ok(
                    backend.as_ref(),
                    vm,
                    &powershell(&network::clear_enrol_script()),
                    "clear the bootstrap environment",
                    &secrets,
                )
            {
                left.push(e);
            }
        }
    });
    state.up_seconds = Some(started.elapsed().as_secs_f64());
    state.save(&opts.lab)?;
    if left.is_empty() {
        Ok(state)
    } else {
        Err(format!(
            "every device enrolled, but the registration code may still be in the service environment of:\n{}",
            left.join("\n")
        ))
    }
}

/// Saves `state`, or, when the save fails, stops and destroys every VM in
/// it: an unsaved VM has no handle anywhere else, so `down` could never
/// find it.
fn save_or_release(
    backend: &dyn VmBackend,
    state: &mut LabState,
    lab: &Path,
) -> Result<(), String> {
    let Err(e) = state.save(lab) else {
        return Ok(());
    };
    let mut left = Vec::new();
    for m in &mut state.members {
        if let Err(why) = release_vm(backend, m, false) {
            left.push(why);
        }
    }
    if left.is_empty() {
        Err(format!("{e}; the lab's VMs were destroyed"))
    } else {
        Err(format!(
            "{e}; these VMs could not be destroyed and must be removed by hand:\n{}",
            left.join("\n")
        ))
    }
}

/// Stops `m`'s VM and, unless `keep`, destroys it and forgets its handle.
/// A failed stop leaves the handle (and the running VM) for a retry: it is
/// never destroyed while it may still be running.
fn release_vm(backend: &dyn VmBackend, m: &mut Member, keep: bool) -> Result<(), String> {
    let Some(vm) = &m.vm else {
        return Ok(());
    };
    backend
        .stop(vm)
        .map_err(|e| format!("{}: cannot stop the VM: {e}", m.hostname))?;
    if keep {
        return Ok(());
    }
    backend
        .destroy(vm)
        .map_err(|e| format!("{}: cannot destroy the VM: {e}", m.hostname))?;
    m.vm = None;
    Ok(())
}

impl UpOptions {
    fn backend_name(&self) -> String {
        match self.backend {
            BackendKind::QemuKvm => "qemu-kvm",
            BackendKind::HyperV => "hyper-v",
            BackendKind::Virtualization => "virtualization",
            BackendKind::Mock => "mock",
        }
        .to_owned()
    }
}

fn create_and_enrol(
    backend: &dyn VmBackend,
    opts: &UpOptions,
    members: &mut [Member],
    forwards: &[palisade_vmtest::backend::GuestForward],
    enrolment: &Enrolment<'_>,
    work: &Path,
) -> Result<(), String> {
    backend
        .check_prerequisites(opts.arch)
        .map_err(|e| e.to_string())?;
    let mut disks = BTreeMap::new();
    for m in members.iter_mut() {
        let os = GuestOs::parse(&m.os).map_err(|e| e.to_string())?;
        if !disks.contains_key(&m.os) {
            disks.insert(
                m.os.clone(),
                base_disk(&opts.store, os, opts.arch, opts.backend)?.0,
            );
        }
        let mut spec = VmSpec::isolated(
            &m.hostname,
            &m.os,
            opts.arch,
            disks[&m.os].clone(),
            work.join(&m.hostname),
        );
        spec.memory_mib = opts.memory_mib;
        spec.guest_forwards = forwards.to_vec();
        spec.bridge = opts.bridge.clone();
        let vm = backend.create(&spec).map_err(|e| e.to_string())?;
        // Recorded at once, so `down` can destroy it if starting fails.
        m.vm = Some(vm.clone());
        // A fresh overlay boots the base image's disk, the state its
        // `clean` snapshot was captured from. That snapshot lives in the
        // base image, not the overlay, so there is nothing to revert.
        backend.start(&vm).map_err(|e| e.to_string())?;
    }
    // Provision in parallel: each guest is independent.
    let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = members
            .iter()
            .map(|m| {
                scope.spawn(move || {
                    let vm = m.vm.as_ref().ok_or("no VM")?;
                    wait_guest(backend, vm, Duration::from_secs(600))?;
                    provision(backend, vm, m, enrolment, work)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("a provisioning thread panicked".to_owned()))
            })
            .collect()
    });
    let errors: Vec<String> = results.into_iter().filter_map(Result::err).collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

/// `fleet status`: the table, and whether every member is online.
pub fn status(lab: &Path) -> Result<(String, bool), String> {
    let state = LabState::load(lab)?;
    let client = lab_client(lab, &state.server.admin_url)?;
    let devices = client.devices()?;
    let versions = agent_versions(&state);
    let rows = report::rows(&state, &devices, &versions);
    let all = rows.iter().all(|r| r.online);
    Ok((report::table(&rows), all))
}

/// The installed agent version per hostname, read from each guest (or the
/// fake agent's binary).
fn agent_versions(state: &LabState) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if state.fake_agents {
        let version = env!("CARGO_PKG_VERSION").to_owned();
        for m in &state.members {
            out.insert(m.hostname.clone(), version.clone());
        }
        return out;
    }
    let Ok(kind) = BackendKind::parse(&state.backend) else {
        return out;
    };
    if kind == BackendKind::Mock {
        return out;
    }
    with_backend!(kind, |backend| {
        for m in &state.members {
            if let Some(vm) = &m.vm
                && let Ok(o) = backend.exec(vm, &powershell(&network::version_script()))
                && o.exit_code == 0
                && !o.stdout.trim().is_empty()
            {
                out.insert(m.hostname.clone(), o.stdout.trim().to_owned());
            }
        }
    });
    out
}

/// Finds a scenario by name in `tests/vm/scenarios/` or loads it from a
/// path.
pub fn find_scenario(root: &Path, selector: &str) -> Result<ScenarioSpec, String> {
    let path = Path::new(selector);
    if path.is_file() {
        return load_scenario_file(path).map_err(|e| e.to_string());
    }
    let all =
        load_scenarios_from_dir(&root.join("tests/vm/scenarios")).map_err(|e| e.to_string())?;
    all.into_iter()
        .map(|(_, s)| s)
        .find(|s| s.name == selector)
        .ok_or_else(|| {
            format!("unknown scenario `{selector}` (tests/vm/scenarios/ or a YAML path)")
        })
}

/// `fleet exec`: runs `spec` on every lab VM in parallel; writes the report
/// and returns its path and whether every VM passed.
pub fn exec(
    lab: &Path,
    spec: &ScenarioSpec,
    msi: Option<&Path>,
    backend_override: Option<Arc<MockVmBackend>>,
) -> Result<(PathBuf, bool), String> {
    let state = LabState::load(lab)?;
    let kind = BackendKind::parse(&state.backend).map_err(|e| e.to_string())?;
    // Scenarios change guest state in place, so runs on one lab never
    // overlap, nor run while `up` or `down` changes the lab.
    let _lock = LabLock::acquire(lab)?;
    let secrets = lab_secrets(lab);
    let started_wall = now_rfc3339_after(0)?;
    let started = Instant::now();
    let run_dir = new_run_dir(
        &lab.join("runs"),
        &format!("{}-{}", spec.name, started_wall.replace([':', '.'], "-")),
    )?;
    let vms: Vec<(&Member, &VmHandle)> = state
        .members
        .iter()
        .filter_map(|m| m.vm.as_ref().map(|vm| (m, vm)))
        .collect();
    if vms.is_empty() {
        return Err("the lab has no VMs to run a scenario on".to_owned());
    }
    let mut outcomes = match backend_override {
        Some(b) => run_all(b.as_ref(), spec, &vms, &state, &run_dir, msi),
        None => with_backend!(kind, |backend| run_all(
            backend.as_ref(),
            spec,
            &vms,
            &state,
            &run_dir,
            msi
        )),
    };
    // A member `up` did not finish has no VM: it fails the run rather than
    // shrinking N.
    outcomes.extend(missing_outcomes(&state.members));
    outcomes.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    // Scrub every collected text file of the lab's secrets.
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    scrub_dir(&run_dir, &refs);
    let all = outcomes.iter().all(|o| o.passed);
    let md = report::exec_markdown(&ExecReport {
        scenario: &spec.name,
        state: &state,
        outcomes,
        seconds: started.elapsed().as_secs_f64(),
        started: started_wall,
    });
    // Scenario errors can quote guest output: the report is scrubbed too.
    let md = redact(&md, &refs);
    let path = run_dir.join("report.md");
    std::fs::write(&path, &md).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok((path, all))
}

/// A failed outcome for every member without a VM.
fn missing_outcomes(members: &[Member]) -> Vec<VmOutcome> {
    members
        .iter()
        .filter(|m| m.vm.is_none())
        .map(|m| VmOutcome {
            hostname: m.hostname.clone(),
            status: "error: no VM (`fleet up` did not create it; run `fleet down` and `fleet up`)"
                .to_owned(),
            passed: false,
            seconds: 0.0,
            evidence: String::new(),
            evidence_error: None,
        })
        .collect()
}

/// Creates a run directory under `runs` that did not exist before: `stem`,
/// or `stem-2`, `stem-3`, ... when two runs start in the same second.
fn new_run_dir(runs: &Path, stem: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(runs).map_err(|e| format!("cannot create {}: {e}", runs.display()))?;
    for n in 1..=1_000u32 {
        let dir = if n == 1 {
            runs.join(stem)
        } else {
            runs.join(format!("{stem}-{n}"))
        };
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
        }
    }
    Err(format!("too many runs named {stem} in {}", runs.display()))
}

fn run_all(
    backend: &dyn VmBackend,
    spec: &ScenarioSpec,
    vms: &[(&Member, &VmHandle)],
    state: &LabState,
    run_dir: &Path,
    msi: Option<&Path>,
) -> Vec<VmOutcome> {
    let clock = SystemClock::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = vms
            .iter()
            .map(|(m, vm)| {
                let clock = &clock;
                scope.spawn(move || {
                    let os = GuestOs::parse(&m.os).unwrap_or(GuestOs::Win1124h2);
                    let mut opts = RunOptions::new(
                        format!("fleet-{}", m.hostname),
                        os,
                        vm.arch,
                        vm.overlay_disk.clone(),
                        run_dir.to_path_buf(),
                    );
                    opts.real_sleep = state.backend != "mock";
                    opts.template_ctx.artefacts.insert(
                        "msi".to_owned(),
                        msi.map_or_else(
                            || format!(r"{GUEST_DIR}\palisade.msi"),
                            |p| p.display().to_string(),
                        ),
                    );
                    let evidence = run_dir.join("evidence").join(&m.hostname);
                    let r = run_scenario_on(spec, vm, backend, clock, &opts, &evidence);
                    let (status, passed) = match &r.status {
                        ScenarioStatus::Passed => ("passed".to_owned(), true),
                        ScenarioStatus::Failed(m) => (format!("failed: {m}"), false),
                        ScenarioStatus::Error(m) => (format!("error: {m}"), false),
                        ScenarioStatus::Skipped(m) => (format!("skipped: {m}"), false),
                    };
                    VmOutcome {
                        hostname: m.hostname.clone(),
                        status,
                        passed,
                        seconds: r.seconds,
                        evidence: report::relative(&evidence, run_dir),
                        evidence_error: r.evidence_error,
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .zip(vms)
            .map(|(h, (m, _))| {
                h.join().unwrap_or_else(|_| VmOutcome {
                    hostname: m.hostname.clone(),
                    status: "error: the run panicked".to_owned(),
                    passed: false,
                    seconds: 0.0,
                    evidence: String::new(),
                    evidence_error: None,
                })
            })
            .collect()
    })
}

/// Replaces the secrets in every UTF-8 file under `dir`.
fn scrub_dir(dir: &Path, secrets: &[&str]) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scrub_dir(&path, secrets);
        } else if let Ok(text) = std::fs::read_to_string(&path) {
            let clean = redact(&text, secrets);
            if clean != text {
                let _ = std::fs::write(&path, clean);
            }
        }
    }
}

/// `fleet down`: closes the lab's enrolment, deregisters the lab's
/// devices, destroys the VMs (keeping their disks with `keep`), stops a
/// local server and removes the lab's secret files.
///
/// A registration code the lab created is revoked, and confirmed inactive,
/// before the final device sweep, so a guest that enrols while `down` runs
/// is either refused or swept. Only the lab's own enrolments are revoked: a
/// member's recorded device ID, or a later enrolment of its hostname (which
/// carries the lab's own tag) in the lab's group ([`report::lab_enrolment`]).
///
/// `down` keeps `fleet.json` (and the operator token) whenever a retry is
/// needed: a remote server it could not finish with, or a VM it could not
/// stop or destroy. Running it again finishes the job.
pub fn down(lab: &Path, keep: bool) -> Result<String, String> {
    let _lock = LabLock::acquire(lab)?;
    let mut state = LabState::load(lab)?;
    let mut problems = Vec::new();
    let (revoked, code_revoked) = match lab_client(lab, &state.server.admin_url) {
        Err(e) => {
            problems.push(format!(
                "cannot use the server API ({e}); no device or registration code was revoked"
            ));
            (0, false)
        }
        Ok(client) => retire_remote(&client, &state, &mut problems),
    };
    let remote_done = problems.is_empty();
    // Fake agents and the VMs.
    for m in &mut state.members {
        if let Some(pid) = m.agent_pid.take() {
            kill(pid);
        }
    }
    let mut vm_failures = 0;
    match BackendKind::parse(&state.backend) {
        // A mock VM lives only in the process that made it: nothing to stop.
        Ok(BackendKind::Mock) if !keep => {
            for m in &mut state.members {
                m.vm = None;
            }
        }
        Ok(BackendKind::Mock) => {}
        Ok(kind) => with_backend!(kind, |backend| {
            for m in &mut state.members {
                if let Err(e) = release_vm(backend.as_ref(), m, keep) {
                    vm_failures += 1;
                    problems.push(e);
                }
            }
        }),
        Err(e) => {
            vm_failures = state.members.iter().filter(|m| m.vm.is_some()).count();
            problems.push(format!("unknown backend in fleet.json: {e}"));
        }
    }
    if !keep && state.members.iter().all(|m| m.vm.is_none()) {
        let _ = std::fs::remove_dir_all(lab.join("vms"));
    }
    // A local server's codes and devices die with it.
    let local = state.server.dir.is_some();
    if let Some(pid) = state.server.pid.take() {
        kill(pid);
    }
    let _ = std::fs::remove_file(lab.join(CODE_FILE));
    let _ = std::fs::remove_dir_all(lab.join("server"));
    let retained = (!remote_done && !local) || vm_failures > 0;
    if retained {
        // A later `down` needs the state (and the token) to finish.
        if let Err(e) = state.save(lab) {
            problems.push(e);
        }
    } else {
        let _ = std::fs::remove_file(lab.join(TOKEN_FILE));
        let _ = std::fs::remove_file(lab.join(super::STATE_FILE));
    }
    let summary = format!(
        "fleet down: {revoked} device(s) deregistered, {} VM(s) {}, lab registration code {}",
        state.members.len() - vm_failures,
        if keep {
            "stopped (disks kept)"
        } else {
            "destroyed"
        },
        match (&state.server.code_hash, code_revoked) {
            (None, _) => "left to its owner (it was supplied with --code-file)",
            (Some(_), true) => "revoked",
            (Some(_), false) if local => "gone with the stopped local server",
            (Some(_), false) => "NOT confirmed revoked",
        }
    );
    if problems.is_empty() {
        Ok(summary)
    } else {
        let retry = if retained {
            format!(
                "\nfleet.json and the operator token are kept in {}; fix the problem above (or wait until the server is reachable) and run `cargo xtask fleet down` again",
                lab.display()
            )
        } else {
            String::new()
        };
        Err(format!(
            "{summary}; teardown is incomplete:\n{}{retry}",
            problems.join("\n")
        ))
    }
}

/// The server calls `down` makes, so its order can be checked without a
/// server.
trait LabApi {
    fn revoke_code(&self, hash: &str) -> Result<(), String>;
    fn codes(&self) -> Result<Vec<super::api::CodeSummary>, String>;
    fn devices(&self) -> Result<Vec<Device>, String>;
    fn revoke_device(&self, id: &str) -> Result<(), String>;
}

impl LabApi for Client {
    fn revoke_code(&self, hash: &str) -> Result<(), String> {
        Client::revoke_code(self, hash)
    }
    fn codes(&self) -> Result<Vec<super::api::CodeSummary>, String> {
        Client::codes(self)
    }
    fn devices(&self) -> Result<Vec<Device>, String> {
        Client::devices(self)
    }
    fn revoke_device(&self, id: &str) -> Result<(), String> {
        Client::revoke_device(self, id)
    }
}

/// Closes the lab on the server: revokes a lab-created registration code
/// and confirms it inactive, then sweeps and revokes the lab's devices.
/// The sweep comes last, so a device that enrolled before the code closed
/// is still found. Returns the devices revoked and whether the code was.
fn retire_remote(api: &dyn LabApi, state: &LabState, problems: &mut Vec<String>) -> (usize, bool) {
    let mut code_revoked = false;
    if let Some(hash) = &state.server.code_hash {
        match revoke_and_confirm_code(api, hash) {
            Ok(()) => code_revoked = true,
            Err(e) => problems.push(e),
        }
    }
    let mut revoked = 0;
    match api.devices() {
        Ok(devices) => {
            for d in devices.iter().filter(|d| {
                !d.revoked
                    && state.members.iter().any(|m| {
                        Some(&d.device_id) == m.device_id.as_ref()
                            || report::lab_enrolment(m, &state.server, d)
                    })
            }) {
                match api.revoke_device(&d.device_id) {
                    Ok(()) => revoked += 1,
                    Err(e) => problems.push(e),
                }
            }
        }
        Err(e) => problems.push(format!("cannot list devices: {e}")),
    }
    (revoked, code_revoked)
}

/// Revokes the lab registration code `hash` and confirms the server lists
/// it inactive.
fn revoke_and_confirm_code(api: &dyn LabApi, hash: &str) -> Result<(), String> {
    api.revoke_code(hash)?;
    let codes = api
        .codes()
        .map_err(|e| format!("cannot list registration codes: {e}"))?;
    if codes.iter().any(|c| c.hash == hash && c.active) {
        return Err("the lab registration code is still active".to_owned());
    }
    Ok(())
}

fn kill(pid: u32) {
    #[cfg(unix)]
    let mut cmd = Command::new("kill");
    #[cfg(unix)]
    cmd.arg(pid.to_string());
    #[cfg(windows)]
    let mut cmd = Command::new("taskkill");
    #[cfg(windows)]
    cmd.args(["/PID", &pid.to_string(), "/T", "/F"]);
    let _ = cmd.stdout(Stdio::null()).stderr(Stdio::null()).status();
}

/// `fleet console-check` inputs.
#[derive(Debug, Clone)]
pub struct ConsoleOptions {
    /// Admin URL.
    pub server: String,
    /// Token file.
    pub token_file: PathBuf,
    /// Root CA file, if not the system's.
    pub ca_file: Option<PathBuf>,
    /// Group.
    pub group: String,
    /// Devices expected.
    pub expect: u32,
    /// The publish-to-everywhere target.
    pub sla: Duration,
    /// Where to write the report.
    pub out: PathBuf,
}

/// Fills console-check defaults from the lab.
pub fn console_options(
    lab: &Path,
    server: Option<String>,
    token_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    group: Option<String>,
    expect: Option<u32>,
    sla: u64,
) -> Result<ConsoleOptions, String> {
    let state = LabState::load(lab).ok();
    let from_lab = |what: &str| format!("no --{what} and no lab in {}", lab.display());
    let ca = lab.join(CA_FILE);
    Ok(ConsoleOptions {
        server: server
            .or_else(|| state.as_ref().map(|s| s.server.admin_url.clone()))
            .ok_or_else(|| from_lab("server"))?,
        token_file: token_file.unwrap_or_else(|| lab.join(TOKEN_FILE)),
        ca_file: ca_file.or_else(|| ca.is_file().then_some(ca)),
        group: group
            .or_else(|| state.as_ref().map(|s| s.server.group.clone()))
            .unwrap_or_else(|| DEV_GROUP.to_owned()),
        expect: expect
            .or_else(|| {
                state
                    .as_ref()
                    .and_then(|s| u32::try_from(s.members.len()).ok())
            })
            .ok_or_else(|| from_lab("expect"))?,
        sla: Duration::from_secs(sla.max(1)),
        out: lab.to_path_buf(),
    })
}

/// `fleet console-check`: from any host, list devices, set the group mode,
/// publish a policy (a deny rule on the lab fixture) and request a
/// check-in from every device, asserting each lands within its target.
/// Returns the report path and whether every check passed.
pub fn console_check(opts: &ConsoleOptions) -> Result<(PathBuf, bool), String> {
    let token = read_secret_file(&opts.token_file, "operator token")?;
    let client = Client::new(&opts.server, opts.ca_file.as_deref(), token);
    let mut checks = Vec::new();
    let expect = usize::try_from(opts.expect).unwrap_or(usize::MAX);
    let in_group = |devices: Vec<Device>| -> Vec<Device> {
        devices
            .into_iter()
            .filter(|d| !d.revoked && d.group_id == opts.group)
            .collect()
    };

    // 1. List devices: every expected device is online.
    let t = Instant::now();
    let mut devices = Vec::new();
    let listed = poll(opts.sla, || {
        devices = in_group(client.devices()?);
        Ok(devices.iter().filter(|d| d.online()).count() >= expect)
    });
    checks.push(Check {
        step: "List devices".into(),
        target: opts.sla.as_secs_f64(),
        took: listed
            .as_ref()
            .ok()
            .copied()
            .flatten()
            .map(|()| t.elapsed().as_secs_f64()),
        detail: format!(
            "{} of {expect} online",
            devices.iter().filter(|d| d.online()).count()
        ),
    });

    // The devices every later step must reach: those online now, fixed
    // here so the steps cannot be satisfied by different subsets.
    let targets: std::collections::BTreeSet<String> = devices
        .iter()
        .filter(|d| d.online())
        .map(|d| d.device_id.clone())
        .collect();
    let scope = format!("all {} listed device(s)", targets.len());

    // 2 and 3. Set the group mode and publish a deny rule in one signed
    // revision; every device must report running it within the SLA.
    let current = devices
        .iter()
        .filter_map(|d| d.desired_policy_mode.as_ref().map(|m| m.policy_version))
        .chain(devices.iter().filter_map(Device::running_revision))
        .max()
        .unwrap_or(0);
    let publish_refused = publish_target_error(&opts.group);
    for (step, mode, deny) in [
        ("Set group mode to audit", "audit", false),
        ("Publish a deny rule (enforce)", "enforce", true),
    ] {
        let revision = current + if deny { 2 } else { 1 };
        let t = Instant::now();
        let outcome = if let Some(why) = &publish_refused {
            Err(why.clone())
        } else if targets.is_empty() {
            Err("no online device to publish to".to_owned())
        } else {
            match client.publish_lab_policy(revision, mode, deny)? {
                None => Err(
                    "the server has no development publish route; publish from the web console (docs/fleet-lab.md#remote-console)"
                        .to_owned(),
                ),
                Some(published) => poll(opts.sla, || {
                    let ds = client.devices()?;
                    Ok(all_converged(&targets, &ds, published, mode))
                })
                .map(|done| done.map(|()| published)),
            }
        };
        let took = outcome
            .as_ref()
            .ok()
            .copied()
            .flatten()
            .map(|_| t.elapsed().as_secs_f64());
        checks.push(Check {
            step: step.into(),
            target: opts.sla.as_secs_f64(),
            took,
            detail: match outcome {
                Ok(Some(v)) => format!("revision {v} in {mode} on {scope}"),
                Ok(None) => format!("revision {revision} not on {scope} in time"),
                Err(e) => e,
            },
        });
    }

    // 4. Remote check-in: every target device accepts the request, runs
    // the queued ForceCheckIn command, and checks in after running it.
    let t = Instant::now();
    let mut commands = BTreeMap::new();
    let mut rejected = Vec::new();
    for id in &targets {
        match client.request_checkin(id) {
            Ok(command) => {
                commands.insert(id.clone(), command);
            }
            Err(e) => rejected.push(e),
        }
    }
    let target = Duration::from_secs(30);
    let mut fresh = 0;
    let checked = if rejected.is_empty() && !targets.is_empty() {
        poll(target, || {
            let now = client.devices()?;
            let mut executed = BTreeMap::new();
            for (id, command) in &commands {
                if let Some(at) = client.command_status(id, command)?.executed_at() {
                    executed.insert(id.clone(), at.to_owned());
                }
            }
            fresh = checked_in_after_command(&targets, &executed, &now);
            Ok(fresh == targets.len())
        })
    } else {
        Ok(None)
    };
    checks.push(Check {
        step: "Remote check-in".into(),
        target: target.as_secs_f64(),
        took: checked
            .as_ref()
            .ok()
            .copied()
            .flatten()
            .map(|()| t.elapsed().as_secs_f64()),
        detail: if rejected.is_empty() {
            format!(
                "{} of {} accepted, {fresh} checked in after running the request",
                commands.len(),
                targets.len()
            )
        } else {
            format!(
                "{} of {} accepted; rejected: {}",
                commands.len(),
                targets.len(),
                rejected.join("; ")
            )
        },
    });

    let host = std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        })
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "this host".to_owned());
    let md = report::console_markdown(&opts.server, &host, &checks);
    std::fs::create_dir_all(&opts.out).map_err(|e| e.to_string())?;
    let path = opts.out.join("console-check.md");
    std::fs::write(&path, &md).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    print!("{md}");
    Ok((path, checks.iter().all(Check::passed)))
}

/// Why the lab cannot publish to `group`: the development publish route
/// signs for the development group only, so any other group would change
/// the wrong group's policy.
fn publish_target_error(group: &str) -> Option<String> {
    (group != DEV_GROUP).then(|| {
        format!(
            "not published: the development publish route targets group {DEV_GROUP}, not {group}; publish to that group from the web console"
        )
    })
}

/// Whether every device in `targets` reports running `revision` in `mode`.
fn all_converged(
    targets: &std::collections::BTreeSet<String>,
    devices: &[Device],
    revision: u64,
    mode: &str,
) -> bool {
    targets.iter().all(|id| {
        devices.iter().any(|d| {
            &d.device_id == id
                && !d.revoked
                && d.running_revision() == Some(revision)
                && d.mode() == Some(mode)
        })
    })
}

/// How many `targets` checked in after running their check-in request:
/// `executed` maps a device to the server time its ForceCheckIn
/// acknowledgement arrived, and the device's latest check-in must be later.
/// A target with no executed request, or missing from `now`, does not count.
fn checked_in_after_command(
    targets: &std::collections::BTreeSet<String>,
    executed: &BTreeMap<String, String>,
    now: &[Device],
) -> usize {
    targets
        .iter()
        .filter(|id| {
            let Some(acked) = executed.get(*id) else {
                return false;
            };
            now.iter().any(|d| {
                &d.device_id == *id
                    && !d.revoked
                    && d.last_seen
                        .as_deref()
                        .is_some_and(|seen| seen > acked.as_str())
            })
        })
        .count()
}

/// Polls `done` every [`POLL`] until it is true (`Ok(Some(()))`) or
/// `timeout` passes (`Ok(None)`).
fn poll(
    timeout: Duration,
    mut done: impl FnMut() -> Result<bool, String>,
) -> Result<Option<()>, String> {
    let start = Instant::now();
    loop {
        if done()? {
            return Ok(Some(()));
        }
        if start.elapsed() >= timeout {
            return Ok(None);
        }
        std::thread::sleep(
            POLL.min(timeout.saturating_sub(start.elapsed()))
                .max(Duration::from_millis(100)),
        );
    }
}

/// `fleet smoke`: the hosted-runner check. A local dev server, `count`
/// mock VMs and `count` fake agents (`palisade-agent --console` named
/// `pal-fleet-NN`), through `up`, `status`, `exec`, `console-check` and
/// `down`. Needs no hypervisor.
pub fn smoke(root: &Path, count: u32, out: &Path) -> Result<String, String> {
    if !(1..=MAX_SMOKE_COUNT).contains(&count) {
        return Err(format!("--count must be 1 to {MAX_SMOKE_COUNT}"));
    }
    prepare_smoke_dir(out)?;
    let lab = std::path::absolute(out).map_err(|e| e.to_string())?;
    let bin = build(root, true)?;
    let started = Instant::now();
    let (server, admin_url, _, _) = start_local_server(
        &bin,
        &lab,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "localhost",
        false,
    )?;
    let client = lab_client(&lab, &admin_url)?;
    let code_hash = lab_code(&client, &lab, DEV_GROUP, count)?;
    let code = read_secret_file(&lab.join(CODE_FILE), "registration code")?;
    let pin = read_secret_file(&lab.join(PIN_FILE), "CA pin")?;
    let mock = Arc::new(MockVmBackend::with_default_mode(
        palisade_vmtest::backend::MockEnforcementMode::Enforce,
    ));
    let mut members = Vec::new();
    // Every agent is guarded as soon as it starts, so a later setup failure
    // stops the ones already running.
    let mut agents = Agents(Vec::new());
    let tag = new_lab_tag();
    for i in 1..=count {
        let name = hostname(&tag, i);
        let spec = VmSpec::isolated(
            &name,
            "win11-24h2",
            VmArch::X64,
            lab.join("win11-24h2-x64.mock"),
            lab.join("vms").join(&name),
        );
        let vm = mock.create(&spec).map_err(|e| e.to_string())?;
        mock.start(&vm).map_err(|e| e.to_string())?;
        let data = lab.join("agents").join(&name);
        std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
        let log = std::fs::File::create(lab.join("agents").join(format!("{name}.log")))
            .map_err(|e| e.to_string())?;
        // The code reaches the agent in its environment, as the service's
        // registry environment gives it on Windows: never on a command line.
        let child = Command::new(exe(&bin, "palisade-agent"))
            .arg("--console")
            .env("COMPUTERNAME", &name)
            .env("PALISADE_SERVER", &admin_url)
            .env("PALISADE_CA_PIN", &pin)
            .env("PALISADE_REGCODE", &code)
            .env("PALISADE_DATA_DIR", &data)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .map_err(|e| format!("cannot start palisade-agent: {e}"))?;
        members.push(Member {
            hostname: name,
            os: "win11-24h2".to_owned(),
            vm: Some(vm),
            device_id: None,
            agent_pid: Some(child.id()),
        });
        agents.0.push(child);
    }
    let mut state = LabState {
        network: NetworkProfile::Nat,
        backend: "mock".to_owned(),
        fake_agents: true,
        server: ServerState {
            admin_url: admin_url.clone(),
            guest_url: admin_url.clone(),
            group: DEV_GROUP.to_owned(),
            pid: None,
            dir: Some(lab.join("server")),
            code_hash: Some(code_hash.clone()),
            enrolled_after: None,
        },
        members,
        up_seconds: None,
    };
    state.save(&lab)?;
    let mut log = Vec::new();
    wait_online(
        &client,
        &state.server.clone(),
        &mut state.members,
        Duration::from_secs(120),
    )?;
    state.up_seconds = Some(started.elapsed().as_secs_f64());
    state.save(&lab)?;
    log.push(format!(
        "up: {count} fake agents online in {:.1} s",
        state.up_seconds.unwrap_or_default()
    ));

    let (table, all) = status(&lab)?;
    print!("{table}");
    if !all {
        return Err("status: not every device is online".to_owned());
    }
    let ids: std::collections::BTreeSet<_> = state
        .members
        .iter()
        .filter_map(|m| m.device_id.clone())
        .collect();
    if ids.len() != state.members.len() {
        return Err("status: the devices do not have distinct IDs".to_owned());
    }
    log.push("status: every device online with a distinct ID".to_owned());

    let spec = find_scenario(root, "block-unsigned-exe-in-temp-standard-user")?;
    let (report, passed) = exec(&lab, &spec, None, Some(Arc::clone(&mock)))?;
    if !passed {
        return Err(format!("exec: a VM failed; see {}", report.display()));
    }
    log.push(format!(
        "exec: `{}` passed on {count} mock VMs; {}",
        spec.name,
        report.display()
    ));

    let opts = console_options(&lab, None, None, None, None, None, 90)?;
    let (console, ok) = console_check(&opts)?;
    if !ok {
        return Err(format!("console-check failed; see {}", console.display()));
    }
    log.push(format!("console-check: passed; {}", console.display()));

    // `status` now shows the published revision on every device.
    let devices = client.devices()?;
    let revisions: std::collections::BTreeSet<_> = report::rows(&state, &devices, &BTreeMap::new())
        .into_iter()
        .map(|r| r.policy_revision)
        .collect();
    if revisions.len() != 1 || revisions.contains("-") {
        return Err(format!(
            "status: devices run different revisions: {revisions:?}"
        ));
    }
    log.push(format!(
        "status: every device runs policy revision {}",
        revisions.first().map_or("-", String::as_str)
    ));

    // Every collected file is free of the lab's secrets.
    let secrets = lab_secrets(&lab);
    if let Some(leak) = find_secret(&lab.join("runs"), &secrets) {
        return Err(format!("a lab secret reached {}", leak.display()));
    }

    // `down` against the running server, then check what it left.
    let summary = down(&lab, false)?;
    drop(agents);
    if lab.join(TOKEN_FILE).exists() || lab.join(CODE_FILE).exists() || lab.join("vms").exists() {
        return Err("down left lab secrets or disks behind".to_owned());
    }
    if let Some(d) = client.devices()?.iter().find(|d| !d.revoked) {
        return Err(format!("down left device {} enrolled", d.hostname));
    }
    if client
        .codes()?
        .iter()
        .any(|c| c.hash == code_hash && c.active)
    {
        return Err("down left the lab registration code active".to_owned());
    }
    drop(server);
    log.push(summary);
    log.push("down: no enrolled device and no active lab code remain".to_owned());
    let text = log.join("\n");
    std::fs::write(
        lab.join("smoke.md"),
        format!(
            "# Fleet lab smoke test\n\n{}\n",
            log.iter()
                .map(|l| format!("- {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        ),
    )
    .map_err(|e| e.to_string())?;
    Ok(text)
}

/// Marks a directory `fleet smoke` created, so a later run may replace it.
const SMOKE_MARKER: &str = ".fleet-smoke";

/// Makes `out` an empty smoke directory. An earlier smoke run's output is
/// replaced; any other non-empty directory is refused, never deleted.
fn prepare_smoke_dir(out: &Path) -> Result<(), String> {
    let previous = out.join(SMOKE_MARKER).is_file();
    let empty = std::fs::read_dir(out).map_or(true, |mut d| d.next().is_none());
    if !empty && !previous {
        return Err(format!(
            "{} is not empty and is not an earlier `fleet smoke` output; give an empty or new --out",
            out.display()
        ));
    }
    if previous {
        std::fs::remove_dir_all(out)
            .map_err(|e| format!("cannot remove the earlier smoke run {}: {e}", out.display()))?;
    }
    std::fs::create_dir_all(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    std::fs::write(out.join(SMOKE_MARKER), "cargo xtask fleet smoke output\n")
        .map_err(|e| format!("cannot write {}: {e}", out.join(SMOKE_MARKER).display()))
}

/// The first file under `dir` that contains a secret.
fn find_secret(dir: &Path, secrets: &[String]) -> Option<PathBuf> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(p) = find_secret(&path, secrets) {
                return Some(p);
            }
        } else if let Ok(bytes) = std::fs::read(&path) {
            let text = String::from_utf8_lossy(&bytes);
            if secrets
                .iter()
                .any(|s| s.len() >= 4 && text.contains(s.as_str()))
            {
                return Some(path);
            }
        }
    }
    None
}

/// The fake agents, killed when dropped.
struct Agents(Vec<Child>);

impl Drop for Agents {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> UpOptions {
        UpOptions {
            count: 5,
            os: vec![GuestOs::Win1124h2, GuestOs::Server2025],
            arch: VmArch::X64,
            server: ServerChoice::Local,
            network: NetworkProfile::Nat,
            bridge: None,
            bind: None,
            server_name: None,
            token_file: None,
            code_file: None,
            ca_pin_file: None,
            ca_file: None,
            group: None,
            allow_egress: Vec::new(),
            msi: Some(PathBuf::from("Palisade.msi")),
            backend: BackendKind::QemuKvm,
            store: PathBuf::from("target/vm-images"),
            guest_bootstrap: None,
            timeout: Duration::from_secs(900),
            memory_mib: 4096,
            lab: PathBuf::from("target/fleet-lab"),
        }
    }

    #[test]
    fn up_options_are_checked() {
        assert!(opts().check().is_ok());
        assert!(UpOptions { count: 0, ..opts() }.check().is_err());
        assert!(
            UpOptions {
                count: MAX_COUNT + 1,
                ..opts()
            }
            .check()
            .is_err()
        );
        assert!(
            UpOptions {
                msi: None,
                ..opts()
            }
            .check()
            .is_err()
        );
        assert!(
            UpOptions {
                msi: None,
                backend: BackendKind::Mock,
                ..opts()
            }
            .check()
            .is_ok()
        );
        // A remote server needs its files, and not nat.
        let remote = UpOptions {
            server: ServerChoice::Remote("https://pal.example".into()),
            network: NetworkProfile::Bridged,
            bridge: Some("br0".into()),
            ..opts()
        };
        assert!(remote.check().is_err());
        let remote = UpOptions {
            token_file: Some("t".into()),
            ca_pin_file: Some("p".into()),
            code_file: Some("c".into()),
            ..remote
        };
        assert!(remote.check().is_ok());
        assert!(
            UpOptions {
                network: NetworkProfile::Nat,
                ..remote.clone()
            }
            .check()
            .is_err()
        );
        assert!(
            UpOptions {
                bind: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                ..remote
            }
            .check()
            .is_err()
        );
        // Only QEMU carries the lab's forwards and bridge.
        for backend in [BackendKind::HyperV, BackendKind::Virtualization] {
            assert!(UpOptions { backend, ..opts() }.check().is_err());
        }
        // A bridge under `nat` would bypass the egress rules.
        assert!(
            UpOptions {
                bridge: Some("br0".into()),
                ..opts()
            }
            .check()
            .is_err()
        );
        // Remote-only files are refused for a local server.
        assert!(
            UpOptions {
                code_file: Some("c".into()),
                ..opts()
            }
            .check()
            .is_err()
        );
    }

    fn lab_state(members: Vec<Member>, server: ServerState) -> LabState {
        LabState {
            network: NetworkProfile::Bridged,
            backend: "mock".into(),
            fake_agents: false,
            server,
            members,
            up_seconds: None,
        }
    }

    fn remote_server() -> ServerState {
        ServerState {
            admin_url: "https://127.0.0.1:1".into(),
            guest_url: "https://127.0.0.1:1".into(),
            group: "g".into(),
            pid: None,
            dir: None,
            code_hash: Some("00".repeat(32)),
            enrolled_after: None,
        }
    }

    fn bare(i: u32) -> Member {
        Member {
            hostname: hostname("0a1b2c", i),
            os: "win11-24h2".into(),
            vm: None,
            device_id: None,
            agent_pid: None,
        }
    }

    #[test]
    fn down_reports_a_missing_token_and_keeps_what_a_retry_needs() {
        let dir = tempfile::tempdir().unwrap();
        let lab = dir.path();
        lab_state(vec![bare(1)], remote_server()).save(lab).unwrap();
        // No operator.token: nothing can be revoked.
        let err = down(lab, false).unwrap_err();
        assert!(err.contains("cannot use the server API"), "{err}");
        assert!(err.contains("NOT confirmed revoked"), "{err}");
        assert!(!err.contains("code revoked"), "{err}");
        assert!(err.contains("run `cargo xtask fleet down` again"), "{err}");
        assert!(lab.join(crate::fleet::STATE_FILE).is_file());
    }

    #[test]
    fn down_keeps_state_and_token_while_the_server_is_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let lab = dir.path();
        lab_state(vec![bare(1)], remote_server()).save(lab).unwrap();
        write_secret_file(&lab.join(TOKEN_FILE), "pal_test_token").unwrap();
        write_secret_file(&lab.join(CODE_FILE), "ABCD-EFGH-JKMN").unwrap();
        // Port 1 on loopback refuses: listing and revoking both fail.
        let err = down(lab, false).unwrap_err();
        assert!(err.contains("teardown is incomplete"), "{err}");
        assert!(lab.join(crate::fleet::STATE_FILE).is_file());
        assert!(lab.join(TOKEN_FILE).is_file());
        // The code is not needed to retry, so it goes.
        assert!(!lab.join(CODE_FILE).exists());
    }

    #[test]
    fn down_of_a_local_lab_removes_everything_even_if_the_server_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let lab = dir.path();
        let server = ServerState {
            dir: Some(lab.join("server")),
            ..remote_server()
        };
        lab_state(vec![bare(1)], server).save(lab).unwrap();
        write_secret_file(&lab.join(TOKEN_FILE), "pal_test_token").unwrap();
        assert!(down(lab, false).is_err());
        assert!(!lab.join(crate::fleet::STATE_FILE).exists());
        assert!(!lab.join(TOKEN_FILE).exists());
    }

    #[test]
    fn down_removes_a_mock_labs_disks() {
        let dir = tempfile::tempdir().unwrap();
        let lab = dir.path();
        let server = ServerState {
            dir: Some(lab.join("server")),
            code_hash: None,
            ..remote_server()
        };
        let mock = MockVmBackend::new();
        let vm = mock
            .create(&VmSpec::isolated(
                "pal-fleet-01",
                "win11-24h2",
                VmArch::X64,
                lab.join("base.mock"),
                lab.join("vms/pal-fleet-01"),
            ))
            .unwrap();
        let member = Member {
            vm: Some(vm),
            ..bare(1)
        };
        LabState {
            backend: "mock".into(),
            ..lab_state(vec![member], server)
        }
        .save(lab)
        .unwrap();
        // The server is gone (port 1); the local resources still go.
        let _ = down(lab, false);
        assert!(!lab.join("vms").exists());
    }

    /// A server that records the calls `down` makes; `late` is a lab
    /// device that enrolled while `down` was starting.
    #[derive(Default)]
    struct FakeApi {
        calls: std::cell::RefCell<Vec<String>>,
        code_active: std::cell::Cell<bool>,
        late: Option<Device>,
    }

    impl LabApi for FakeApi {
        fn revoke_code(&self, hash: &str) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("revoke_code {hash}"));
            self.code_active.set(false);
            Ok(())
        }
        fn codes(&self) -> Result<Vec<super::super::api::CodeSummary>, String> {
            self.calls.borrow_mut().push("codes".into());
            Ok(vec![super::super::api::CodeSummary {
                hash: "00".repeat(32),
                active: self.code_active.get(),
            }])
        }
        fn devices(&self) -> Result<Vec<Device>, String> {
            self.calls.borrow_mut().push("devices".into());
            Ok(self.late.clone().into_iter().collect())
        }
        fn revoke_device(&self, id: &str) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("revoke_device {id}"));
            Ok(())
        }
    }

    #[test]
    fn down_closes_enrolment_before_the_final_device_sweep() {
        let state = lab_state(vec![bare(1)], remote_server());
        let mut late = dev("late", 1, "audit", "2026-12-10T10:00:00.000000Z");
        late.hostname = bare(1).hostname;
        late.group_id = "g".into();
        let api = FakeApi {
            code_active: true.into(),
            late: Some(late),
            ..FakeApi::default()
        };
        let mut problems = Vec::new();
        let (revoked, code_revoked) = retire_remote(&api, &state, &mut problems);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!((revoked, code_revoked), (1, true));
        let calls = api.calls.borrow();
        let pos = |c: &str| calls.iter().position(|x| x.starts_with(c)).unwrap();
        // Revoked and confirmed closed, then swept: the late enrolment is
        // caught.
        assert!(pos("revoke_code") < pos("codes"));
        assert!(pos("codes") < pos("devices"), "{calls:?}");
        assert!(pos("devices") < pos("revoke_device late"));
    }

    #[test]
    fn down_reports_a_code_it_cannot_confirm_closed() {
        struct StillActive(FakeApi);
        impl LabApi for StillActive {
            fn revoke_code(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn codes(&self) -> Result<Vec<super::super::api::CodeSummary>, String> {
                self.0.code_active.set(true);
                self.0.codes()
            }
            fn devices(&self) -> Result<Vec<Device>, String> {
                self.0.devices()
            }
            fn revoke_device(&self, id: &str) -> Result<(), String> {
                self.0.revoke_device(id)
            }
        }
        let state = lab_state(vec![bare(1)], remote_server());
        let mut problems = Vec::new();
        let (_, code_revoked) =
            retire_remote(&StillActive(FakeApi::default()), &state, &mut problems);
        assert!(!code_revoked);
        assert!(
            problems.iter().any(|p| p.contains("still active")),
            "{problems:?}"
        );
    }

    /// A QEMU-backed lab with one VM whose handle points into `lab`. QEMU
    /// is never run: `stop` reads only the PID file, and `destroy` removes
    /// files.
    #[cfg(unix)]
    fn qemu_lab(lab: &Path) -> VmHandle {
        let work = lab.join("vms").join("m1");
        std::fs::create_dir_all(&work).unwrap();
        let vm = VmHandle {
            id: "m1".into(),
            os: "win11-24h2".into(),
            arch: VmArch::X64,
            overlay_disk: work.join("m1.qcow2"),
            work_dir: work,
            transport_port: 1,
            transport: palisade_vmtest::backend::TransportKind::OpenSsh,
            slow_emulation: false,
        };
        // A local lab: the server goes with `down`, so only VM problems
        // can keep the state.
        let server = ServerState {
            dir: Some(lab.join("server")),
            code_hash: None,
            ..remote_server()
        };
        LabState {
            backend: "qemu-kvm".into(),
            ..lab_state(
                vec![Member {
                    vm: Some(vm.clone()),
                    ..bare(1)
                }],
                server,
            )
        }
        .save(lab)
        .unwrap();
        vm
    }

    #[cfg(unix)]
    #[test]
    fn down_keep_reports_a_vm_it_cannot_stop_and_keeps_its_handle() {
        let dir = tempfile::tempdir().unwrap();
        let lab = dir.path();
        let vm = qemu_lab(lab);
        // An unreadable PID file: QEMU's stop fails before signalling.
        std::fs::create_dir_all(vm.work_dir.join("m1.pid")).unwrap();
        let err = down(lab, true).unwrap_err();
        assert!(err.contains("cannot stop the VM"), "{err}");
        assert!(err.contains("0 VM(s) stopped"), "{err}");
        let kept = LabState::load(lab).unwrap();
        assert_eq!(kept.members[0].vm.as_ref(), Some(&vm));
    }

    #[cfg(unix)]
    #[test]
    fn down_keeps_the_state_while_a_vm_cannot_be_destroyed() {
        let dir = tempfile::tempdir().unwrap();
        let lab = dir.path();
        let vm = qemu_lab(lab);
        // The overlay cannot be removed (a non-empty directory).
        std::fs::create_dir_all(vm.overlay_disk.join("x")).unwrap();
        let err = down(lab, false).unwrap_err();
        assert!(err.contains("cannot destroy the VM"), "{err}");
        assert!(err.contains("run `cargo xtask fleet down` again"), "{err}");
        let kept = LabState::load(lab).unwrap();
        assert_eq!(kept.members[0].vm.as_ref(), Some(&vm));
        // Once the problem is fixed, a retry finishes and drops the state.
        std::fs::remove_dir_all(&vm.overlay_disk).unwrap();
        let _ = down(lab, false);
        assert!(!lab.join(crate::fleet::STATE_FILE).exists());
        assert!(!lab.join("vms").exists());
    }

    #[test]
    fn vms_whose_state_cannot_be_saved_are_destroyed() {
        let dir = tempfile::tempdir().unwrap();
        let mock = MockVmBackend::new();
        let vm = mock
            .create(&VmSpec::isolated(
                "m1",
                "win11-24h2",
                VmArch::X64,
                dir.path().join("base.mock"),
                dir.path().join("vms/m1"),
            ))
            .unwrap();
        mock.start(&vm).unwrap();
        let mut state = lab_state(
            vec![Member {
                vm: Some(vm),
                ..bare(1)
            }],
            remote_server(),
        );
        // The lab path is a file: no state can be written there.
        let not_a_dir = dir.path().join("file");
        std::fs::write(&not_a_dir, "").unwrap();
        let err = save_or_release(&mock, &mut state, &not_a_dir).unwrap_err();
        assert!(err.contains("destroyed"), "{err}");
        assert_eq!(mock.destroyed_ids(), ["m1"]);
        assert!(state.members[0].vm.is_none());
    }

    #[test]
    fn hosts_entries_name_the_server_for_guests_without_dns() {
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        assert_eq!(
            hosts_entry(true, NetworkProfile::Nat, "palisade-lab", &[]),
            Ok(Some((
                "palisade-lab".into(),
                IpAddr::V4(network::GUEST_SERVER_ADDR)
            )))
        );
        assert_eq!(
            hosts_entry(false, NetworkProfile::Bridged, "lab.example", &[ip]),
            Ok(Some(("lab.example".into(), ip)))
        );
        assert_eq!(
            hosts_entry(false, NetworkProfile::Overlay, "192.0.2.10", &[]),
            Ok(None)
        );
        // An unresolvable name is refused, whatever `--allow-egress` adds:
        // the guest has no DNS, so it could never find the server.
        let err = hosts_entry(false, NetworkProfile::Overlay, "lab.example", &[]).unwrap_err();
        assert!(err.contains("cannot resolve"), "{err}");
    }

    #[test]
    fn msi_restart_codes_are_successful_installs() {
        assert_eq!(msi_needs_reboot(0), Some(false));
        assert_eq!(msi_needs_reboot(3010), Some(true));
        assert_eq!(msi_needs_reboot(1641), Some(true));
        assert_eq!(msi_needs_reboot(1603), None);
        assert_eq!(probe_timeout(Duration::ZERO), 1);
        assert_eq!(probe_timeout(Duration::from_secs(7)), 7);
        assert_eq!(probe_timeout(Duration::from_secs(600)), 60);
    }

    #[test]
    fn runs_get_their_own_directory_and_never_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let runs = dir.path().join("runs");
        let a = new_run_dir(&runs, "s-2026").unwrap();
        let b = new_run_dir(&runs, "s-2026").unwrap();
        assert_ne!(a, b);
        assert!(b.ends_with("s-2026-2"));
        // `exec` refuses a lab that `up` or `down` is changing.
        let lock = LabLock::acquire(dir.path()).unwrap();
        let err = exec(
            dir.path(),
            &find_scenario(
                Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(),
                "block-unsigned-exe-in-temp-standard-user",
            )
            .unwrap(),
            None,
            None,
        );
        assert!(err.is_err());
        drop(lock);
    }

    #[test]
    fn a_member_without_a_vm_fails_the_run() {
        let missing = missing_outcomes(&[bare(1), bare(2)]);
        assert_eq!(missing.len(), 2);
        assert!(
            missing
                .iter()
                .all(|o| !o.passed && o.status.starts_with("error"))
        );
    }

    #[test]
    fn smoke_never_deletes_a_foreign_directory() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("keep.txt"), "mine").unwrap();
        assert!(prepare_smoke_dir(&out).is_err());
        assert!(out.join("keep.txt").is_file());
        // A fresh or empty directory, or an earlier smoke run, is fine.
        let fresh = dir.path().join("fresh");
        prepare_smoke_dir(&fresh).unwrap();
        std::fs::write(fresh.join("report.md"), "old").unwrap();
        prepare_smoke_dir(&fresh).unwrap();
        assert!(!fresh.join("report.md").exists());
        assert!(fresh.join(SMOKE_MARKER).is_file());
    }

    fn dev(id: &str, revision: u64, mode: &str, last_seen: &str) -> Device {
        serde_json::from_value(serde_json::json!({
            "device_id": id, "group_id": "g", "hostname": id, "status": "active",
            "revoked": false, "enrolled_at": "2026-12-10T10:00:00.000000Z",
            "last_seen": last_seen,
            "last_reported_mode": {"stale": false, "mode": mode,
                "class_defaults": {"policy_version": revision}},
            "desired_policy_mode": null
        }))
        .unwrap()
    }

    #[test]
    fn convergence_needs_every_target_device() {
        let targets: std::collections::BTreeSet<String> =
            ["a", "b"].iter().map(|s| (*s).to_owned()).collect();
        let t = "2026-12-10T10:00:00Z";
        // A third, untargeted device on the new revision does not stand in
        // for `b`.
        let lagging = [
            dev("a", 2, "enforce", t),
            dev("b", 1, "enforce", t),
            dev("c", 2, "enforce", t),
        ];
        assert!(!all_converged(&targets, &lagging, 2, "enforce"));
        let done = [dev("a", 2, "enforce", t), dev("b", 2, "enforce", t)];
        assert!(all_converged(&targets, &done, 2, "enforce"));
        assert!(!all_converged(&targets, &done, 2, "audit"));
    }

    #[test]
    fn a_check_in_counts_only_after_the_request_ran_on_every_target() {
        let targets: std::collections::BTreeSet<String> =
            ["a", "b", "c"].iter().map(|s| (*s).to_owned()).collect();
        let now = [
            // Checked in after its request ran.
            dev("a", 1, "audit", "2026-12-10T10:00:30.000000Z"),
            // A periodic check-in before its request ran: not confirmation.
            dev("b", 1, "audit", "2026-12-10T10:00:10.000000Z"),
            // `c` is absent from the device list.
        ];
        let executed: BTreeMap<String, String> = [
            ("a".to_owned(), "2026-12-10T10:00:20.000000Z".to_owned()),
            ("b".to_owned(), "2026-12-10T10:00:20.000000Z".to_owned()),
        ]
        .into();
        assert_eq!(checked_in_after_command(&targets, &executed, &now), 1);
        // Even with every present device confirmed, the missing target keeps
        // the step from passing: the denominator is the full target set.
        let now = [
            dev("a", 1, "audit", "2026-12-10T10:00:30.000000Z"),
            dev("b", 1, "audit", "2026-12-10T10:00:30.000000Z"),
        ];
        assert_eq!(checked_in_after_command(&targets, &executed, &now), 2);
        assert_ne!(
            checked_in_after_command(&targets, &executed, &now),
            targets.len()
        );
        // A target whose request never ran does not count, however fresh.
        let none = BTreeMap::new();
        assert_eq!(checked_in_after_command(&targets, &none, &now), 0);
    }

    #[test]
    fn only_an_executed_request_confirms_a_check_in() {
        let status = |state: &str, status: Option<&str>| super::super::api::CommandStatus {
            state: state.into(),
            status: status.map(Into::into),
            acked_at: Some("2026-12-10T10:00:20.000000Z".into()),
        };
        assert!(status("pending", None).executed_at().is_none());
        assert!(
            status("acknowledged", Some("rejected"))
                .executed_at()
                .is_none()
        );
        assert!(
            status("acknowledged", Some("failed"))
                .executed_at()
                .is_none()
        );
        assert_eq!(
            status("acknowledged", Some("executed")).executed_at(),
            Some("2026-12-10T10:00:20.000000Z")
        );
    }

    #[test]
    fn console_check_publishes_only_to_the_development_group() {
        assert_eq!(publish_target_error(DEV_GROUP), None);
        let err = publish_target_error("019a0000-0000-7000-8000-00000000ffff").unwrap();
        assert!(err.contains("not published"), "{err}");
    }

    #[test]
    fn the_guests_name_for_the_server_comes_first() {
        assert_eq!(server_names("localhost", false), Vec::<String>::new());
        assert_eq!(server_names("localhost", true), ["palisade-lab"]);
        assert_eq!(
            server_names("lab.example", true),
            ["palisade-lab", "lab.example"]
        );
        assert_eq!(server_names("lab.example", false), ["lab.example"]);
    }

    #[test]
    fn times_are_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(rfc3339(1_798_761_600), "2027-01-01T00:00:00.000000Z");
        assert_eq!(rfc3339(951_782_400 + 86_399), "2000-02-29T23:59:59.000000Z");
    }

    #[test]
    fn scrubbing_removes_secrets_from_every_file() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("log.txt"), "code ABCD-EFGH-JKMN here").unwrap();
        std::fs::write(dir.path().join("bin"), [0xff, 0xfe, 0x00]).unwrap();
        let secrets = ["ABCD-EFGH-JKMN".to_owned()];
        assert!(find_secret(dir.path(), &secrets).is_some());
        scrub_dir(dir.path(), &["ABCD-EFGH-JKMN"]);
        assert_eq!(
            std::fs::read_to_string(nested.join("log.txt")).unwrap(),
            "code [REDACTED] here"
        );
        assert!(find_secret(dir.path(), &secrets).is_none());
    }

    #[test]
    fn exec_runs_on_every_mock_vm_and_reports_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let lab = dir.path();
        let mock = Arc::new(MockVmBackend::with_default_mode(
            palisade_vmtest::backend::MockEnforcementMode::Enforce,
        ));
        let members: Vec<Member> = (1..=3)
            .map(|i| {
                let name = hostname("0a1b2c", i);
                let spec = VmSpec::isolated(
                    &name,
                    "win11-24h2",
                    VmArch::X64,
                    lab.join("base.mock"),
                    lab.join("vms").join(&name),
                );
                let vm = mock.create(&spec).unwrap();
                mock.start(&vm).unwrap();
                Member {
                    hostname: name,
                    os: "win11-24h2".into(),
                    vm: Some(vm),
                    device_id: None,
                    agent_pid: None,
                }
            })
            .collect();
        LabState {
            network: NetworkProfile::Nat,
            backend: "mock".into(),
            fake_agents: false,
            server: ServerState {
                admin_url: "https://localhost:1".into(),
                guest_url: "https://localhost:1".into(),
                group: DEV_GROUP.into(),
                pid: None,
                dir: None,
                code_hash: None,
                enrolled_after: None,
            },
            members,
            up_seconds: None,
        }
        .save(lab)
        .unwrap();
        write_secret_file(&lab.join(CODE_FILE), "ABCD-EFGH-JKMN").unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let spec = find_scenario(root, "block-unsigned-exe-in-temp-standard-user").unwrap();
        let (report, passed) = exec(lab, &spec, None, Some(mock)).unwrap();
        let md = std::fs::read_to_string(&report).unwrap();
        assert!(passed, "{md}");
        assert!(md.contains("| VMs (N) | 3 |"), "{md}");
        for i in 1..=3 {
            let evidence = report
                .parent()
                .unwrap()
                .join("evidence")
                .join(hostname("0a1b2c", i));
            assert!(
                evidence.join("agent.log").is_file(),
                "{}",
                evidence.display()
            );
        }
        assert!(find_secret(report.parent().unwrap(), &["ABCD-EFGH-JKMN".to_owned()]).is_none());
    }
}
