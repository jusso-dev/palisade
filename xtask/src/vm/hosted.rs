//! `cargo xtask vm hosted`: the scenarios on the machine running it, for a
//! GitHub-hosted Windows runner (#26).
//!
//! It installs a service and writes to HKLM, so it refuses to run unless
//! `--disposable` is given or the `CI` environment variable is `true`.
//! Only use it on a throwaway machine.
//!
//! The harness provisions `PALISADE_SERVER`, `PALISADE_CA_PIN` and
//! `PALISADE_REGCODE` in the service's registry `Environment` for its first
//! enrolment, then restarts it to pick them up ([`super::ENROL_STEPS`]).
//! MSI recreates the service on upgrade. Its next check-in must succeed
//! using the stored identity, without another bootstrap or harness restart.
//!
//! No artefact upload action is allowed in CI, so when a scenario fails the
//! harness prints the end of the agent's log, the dev server's log and the
//! service's event-log entries into the job log, with the registration code
//! redacted. The full files are in `--out`/logs either way.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{EnrolStep, Outcome, Scenario, ScenarioResult, UpgradeStep};

#[cfg(test)]
mod diagnostics;

/// The service the package installs.
const SERVICE: &str = "PalisadeAgent";
/// How long enrolment and the first check-in may take.
const ENROL_TIMEOUT: Duration = Duration::from_secs(180);
/// How long a later check-in may take (the agent's interval is 60 s).
const CHECKIN_TIMEOUT: Duration = Duration::from_secs(150);
/// How long the dev server may take to start both listeners.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(60);
/// Log lines a failure message carries, and lines the job log gets from
/// each source after a failure.
const MESSAGE_LINES: usize = 8;
const REPORT_LINES: usize = 60;
/// Lines of a failed `msiexec` run's verbose log the report prints before
/// and after the failed action.
const MSI_BEFORE: usize = 80;
const MSI_AFTER: usize = 10;

/// Parsed `vm hosted` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub current: PathBuf,
    pub next: PathBuf,
    pub out: PathBuf,
    pub scenarios: Vec<String>,
    pub corpus_command: Option<String>,
    pub offline_scan_script: Option<PathBuf>,
    pub server_exe: Option<PathBuf>,
    pub disposable: bool,
}

/// The `PalisadeAgent` service's registry key, as a PowerShell path.
const SERVICE_KEY: &str = r"HKLM:\SYSTEM\CurrentControlSet\Services\PalisadeAgent";

/// Runs `program` with `args`; returns `(success, stdout + stderr)`.
fn run(program: &str, args: &[&str]) -> (bool, String) {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, format!("cannot run {program}: {e}")),
    }
}

/// Windows PowerShell 5.1, ready for a `-Command` argument. `PSModulePath`
/// is removed from its environment: a CI step run by PowerShell 7 leaves
/// its own module folders there, and 5.1 then finds the 7.x modules first
/// and cannot load them (`Get-Acl` failed with "the module could not be
/// loaded"). Without the variable, 5.1 uses its default module path.
fn powershell_command() -> Command {
    let mut command = Command::new("powershell.exe");
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
        ])
        .env_remove("PSModulePath")
        .stdin(Stdio::null());
    command
}

/// Runs `command`; returns `(success, stdout + stderr)`.
fn output(mut command: Command) -> (bool, String) {
    match command.output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, format!("cannot run powershell: {e}")),
    }
}

fn powershell(script: &str) -> (bool, String) {
    let mut command = powershell_command();
    command.arg(script);
    output(command)
}

/// The service's state (`Running`, `Stopped`, …), or `None` if it does not
/// exist.
fn service_state() -> Option<String> {
    let (ok, out) = powershell(&format!(
        "(Get-Service -Name {SERVICE} -ErrorAction Stop).Status.ToString()"
    ));
    ok.then(|| out.trim().to_owned())
}

/// Whether the service is registered, from `sc.exe query`: `Ok(false)`
/// only when the service control manager says it does not exist (1060). A
/// query that fails any other way is an error, never "removed".
fn service_registered() -> Result<bool, String> {
    match Command::new("sc.exe")
        .args(["query", SERVICE])
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => super::sc_query_presence(
            o.status.code(),
            &format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => Err(format!("cannot run sc.exe: {e}")),
    }
}

fn wait_for(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if done() {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn package(dir: &Path) -> Result<PathBuf, String> {
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let found: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("Palisade-") && n.ends_with(&format!("-{arch}.msi")))
        })
        .collect();
    match found.as_slice() {
        [one] => std::path::absolute(one).map_err(|e| e.to_string()),
        _ => Err(format!(
            "expected one Palisade-*-{arch}.msi in {}, found {}",
            dir.display(),
            found.len()
        )),
    }
}

/// `msiexec` with a verbose log in `logs`; returns the exit code.
fn msiexec(logs: &Path, name: &str, args: &[&str]) -> Result<i32, String> {
    let log = logs.join(format!("msiexec-{name}.log"));
    let status = Command::new("msiexec.exe")
        .args(args)
        .args(["/qn", "/norestart", "/l*vx"])
        .arg(&log)
        .status()
        .map_err(|e| format!("cannot run msiexec: {e}"))?;
    Ok(status.code().unwrap_or(-1))
}

/// The development server, killed when dropped.
struct DevServer {
    child: Child,
    /// The `palisade-server` executable, for `dev-unlock`.
    exe: PathBuf,
    /// The `dev-server` directory, which holds its unlock key.
    dir: PathBuf,
    admin_port: u16,
    pin: String,
    code: String,
    events: PathBuf,
    log: PathBuf,
}

impl Drop for DevServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn build_server(root: &Path) -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    // Cargo reports where it put the executable: `CARGO_BUILD_TARGET`
    // moves it under `<triple>`, so `target/debug` may hold a stale one.
    let build = Command::new(&cargo)
        .current_dir(root)
        .args([
            "build",
            "--locked",
            "-p",
            "palisade-server",
            "--bin",
            "palisade-server",
            "--message-format=json-render-diagnostics",
            "--target-dir",
        ])
        .arg(&target)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !build.status.success() {
        return Err("cargo build -p palisade-server failed".to_owned());
    }
    super::built_executable(&String::from_utf8_lossy(&build.stdout), "palisade-server")
        .ok_or_else(|| "cargo build did not report the palisade-server executable".to_owned())
}

fn start_server(
    exe: PathBuf,
    work: &Path,
    update_source: Option<&Path>,
    recovery_trial: bool,
    inventory_fixture: Option<&Path>,
) -> Result<DevServer, String> {
    let (admin, agent) = crate::e2e::free_ports()?;
    // The dev server writes its TLS file paths into its configuration as
    // given, and the configuration resolves relative paths against its own
    // folder. With a relative `--out` the server printed its banner and
    // exited, unable to find its certificate, so nothing ever enrolled.
    let work = &std::path::absolute(work).map_err(|e| format!("{}: {e}", work.display()))?;
    let log = work.join("server.log");
    let log_file =
        std::fs::File::create(&log).map_err(|e| format!("cannot create {}: {e}", log.display()))?;
    let mut command = Command::new(&exe);
    command
        .arg("dev-server")
        .arg(work.join("server"))
        .args(["--admin-port", &admin.to_string()])
        .args(["--agent-port", &agent.to_string()]);
    if let Some(path) = update_source {
        command.arg("--update-source").arg(path);
    }
    if let Some(dir) = inventory_fixture {
        command.env("PALISADE_TEST_INVENTORY_DIR", dir);
    } else {
        command.env_remove("PALISADE_TEST_INVENTORY_DIR");
    }
    if recovery_trial {
        command.env("PALISADE_TEST_INSTALLED_RECOVERY", "1");
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(log_file)
        .spawn()
        .map_err(|e| format!("cannot start palisade-server: {e}"))?;
    let stdout = child.stdout.take().ok_or("no server stdout")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            lines.push(line);
            if let Some(banner) = crate::e2e::parse_banner(&lines) {
                let _ = tx.send(banner);
                return;
            }
        }
    });
    let banner = match rx.recv_timeout(Duration::from_secs(120)) {
        Ok(b) => b,
        Err(_) => {
            // Not owned by a `DevServer` yet, whose drop would do this:
            // dropping a `Child` neither kills nor waits for it.
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "the dev server did not print its registration code and CA pin; its log ends:\n{}",
                log_tail(&log, &[], REPORT_LINES)
            ));
        }
    };
    let mut server = DevServer {
        child,
        exe,
        dir: work.join("server"),
        admin_port: admin,
        pin: banner.pin,
        code: banner.code,
        events: banner.events,
        log,
    };
    // The banner comes before the listeners start, and a server that cannot
    // start them exits: wait until both are up, or report why not.
    let mut exited = None;
    let up = wait_for(LISTEN_TIMEOUT, || {
        if let Ok(Some(status)) = server.child.try_wait() {
            exited = Some(status);
            return true;
        }
        server_log(&server).is_some_and(|l| super::count_listening(&l) >= 2)
    });
    if let Some(status) = exited {
        return Err(format!(
            "the dev server exited ({status}); its log ends:\n{}",
            log_tail(
                &server.log,
                std::slice::from_ref(&server.code),
                REPORT_LINES
            )
        ));
    }
    if !up {
        let _ = server.child.kill();
        return Err(format!(
            "the dev server did not start both listeners in {} s; its log ends:\n{}",
            LISTEN_TIMEOUT.as_secs(),
            log_tail(
                &server.log,
                std::slice::from_ref(&server.code),
                REPORT_LINES
            )
        ));
    }
    Ok(server)
}

fn server_log(server: &DevServer) -> Option<String> {
    std::fs::read_to_string(&server.log).ok()
}

/// The last `lines` non-empty lines of the file at `path`, redacted, or a
/// note that it cannot be read.
fn log_tail(path: &Path, secrets: &[String], lines: usize) -> String {
    match std::fs::read(path) {
        Ok(bytes) => super::redact_all(&super::tail(&decode(&bytes), lines).join("\n"), secrets),
        Err(e) => format!("({}: {e})", path.display()),
    }
}

/// The agent's current log file.
fn agent_log() -> PathBuf {
    data_dir().join("logs").join("agent.log")
}

/// SCM recovery can restart the agent minutes before MSI returns. Preserve
/// the shutdown outcomes even when newer activity has displaced the log tail.
fn agent_failure_excerpt(path: &Path, secrets: &[String]) -> String {
    let previous = std::fs::read_to_string(path.with_extension("log.1")).unwrap_or_default();
    let current =
        std::fs::read_to_string(path).unwrap_or_else(|e| format!("({}: {e})", path.display()));
    let outcomes = previous
        .lines()
        .chain(current.lines())
        .rev()
        .filter(|line| line.contains("subsystem stopped"))
        .take(REPORT_LINES)
        .collect::<Vec<_>>();
    let mut lines = outcomes.into_iter().rev().collect::<Vec<_>>();
    lines.push("--- agent log tail ---");
    lines.extend(super::tail(&current, REPORT_LINES));
    super::redact_all(&lines.join("\n"), secrets)
}

/// Sets (or with `None`, removes) the service's environment block. The
/// values reach PowerShell through its own environment, never a command
/// line, so the registration code does not show in a process listing.
fn set_service_env(values: Option<&[(&str, String)]>) -> (bool, String) {
    let path = SERVICE_KEY;
    let Some(values) = values else {
        return powershell(&format!(
            "Remove-ItemProperty -Path '{path}' -Name Environment -ErrorAction SilentlyContinue; exit 0"
        ));
    };
    let mut command = powershell_command();
    let mut items = Vec::new();
    for (i, (k, v)) in values.iter().enumerate() {
        let var = format!("PALISADE_VM_ENV_{i}");
        command.env(&var, format!("{k}={v}"));
        items.push(format!("$env:{var}"));
    }
    command.arg(format!(
        "Set-ItemProperty -Path '{path}' -Name Environment -Type MultiString -Value @({}) -ErrorAction Stop",
        items.join(", ")
    ));
    output(command)
}

/// Writes the service's environment and restarts it, in
/// [`super::ENROL_STEPS`] order, up to (not including) the waits.
fn point_service_at(server: &DevServer) -> Result<(), String> {
    let env = super::service_env(server.admin_port, &server.pin, &server.code);
    for step in super::ENROL_STEPS {
        match step {
            EnrolStep::SetEnvironment => {
                let (ok, out) = set_service_env(Some(&env[..]));
                if !ok {
                    return Err(format!(
                        "cannot set the service environment: {}",
                        out.trim()
                    ));
                }
            }
            EnrolStep::RestartService => restart_service()?,
            EnrolStep::WaitForEnrolment | EnrolStep::WaitForIdentity => break,
        }
    }
    Ok(())
}

/// Stops and starts the service with `sc.exe`. Not `Restart-Service`: it
/// enumerates dependent services first, a right the agent's hardened
/// service DACL does not give Administrators (#220), so it failed with
/// "Cannot access dependent services".
fn restart_service() -> Result<(), String> {
    // 1062: the service was not running.
    let (ok, out) = run("sc.exe", &["stop", SERVICE]);
    if !ok && !out.contains("1062") {
        return Err(format!("sc stop failed: {}", out.trim()));
    }
    if !wait_for(Duration::from_secs(60), || {
        service_state().as_deref() == Some("Stopped")
    }) {
        return Err(format!(
            "the service did not stop; it is {:?}",
            service_state()
        ));
    }
    let (ok, out) = run("sc.exe", &["start", SERVICE]);
    if !ok {
        return Err(format!("sc start failed: {}", out.trim()));
    }
    if !wait_for(Duration::from_secs(60), || {
        service_state().as_deref() == Some("Running")
    }) {
        return Err(format!(
            "the service did not start again; it is {:?}",
            service_state()
        ));
    }
    Ok(())
}

/// A single-use unlock token from the dev server for the enrolled device,
/// allowing `op` (`stop`, `uninstall`), or `None` if nothing enrolled.
fn issue_unlock(server: &DevServer, op: &str) -> Result<Option<String>, String> {
    let Some(device) = server_log(server).and_then(|l| super::enrolled_device_id(&l)) else {
        return Ok(None);
    };
    let out = Command::new(&server.exe)
        .arg("dev-unlock")
        .arg(&server.dir)
        .args(["--device", &device, "--op", op])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run palisade-server dev-unlock: {e}"))?;
    let token = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status.success() || token.is_empty() {
        return Err(format!(
            "palisade-server dev-unlock failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(Some(token))
}

/// How many times the dev server's log records `event`. A log that cannot
/// be read is an error, never zero events.
fn server_events(server: &DevServer, event: &str) -> Result<usize, String> {
    std::fs::read_to_string(&server.log)
        .map(|log| super::count_server_events(&log, event))
        .map_err(|e| format!("cannot read {}: {e}", server.log.display()))
}

/// Waits up to `timeout` for the dev server's log to record `event` more
/// than `after` times. `Ok(false)` on timeout; a read error ends the wait
/// as an error.
fn wait_for_events(
    server: &DevServer,
    event: &str,
    after: usize,
    timeout: Duration,
) -> Result<bool, String> {
    let mut failed = None;
    let seen = wait_for(timeout, || match server_events(server, event) {
        Ok(n) => n > after,
        Err(e) => {
            failed = Some(e);
            true
        }
    });
    match failed {
        Some(e) => Err(e),
        None => Ok(seen),
    }
}

fn data_dir() -> PathBuf {
    let program_data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(program_data).join("Palisade")
}

fn installed_pal() -> PathBuf {
    let program_files =
        std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    PathBuf::from(program_files)
        .join("Palisade")
        .join("pal.exe")
}

struct Run<'a> {
    root: &'a Path,
    opts: &'a Options,
    inventory_fixture: Option<PathBuf>,
    current: PathBuf,
    next: PathBuf,
    logs: PathBuf,
    server: DevServer,
    /// The dev server's `agent.checkin` count once the upgrade's installer
    /// returned.
    checkins_after_upgrade: usize,
    enrolments_before_upgrade: usize,
    /// Every unlock token issued, redacted like the registration code.
    tokens: Vec<String>,
    /// The `msiexec` runs (log names) that failed unexpectedly, whose
    /// verbose logs the report quotes.
    failed_msi: Vec<String>,
}

impl<'a> Run<'a> {
    fn prepare(root: &'a Path, opts: &'a Options) -> Result<Self, String> {
        let logs = opts.out.join("logs");
        std::fs::create_dir_all(&logs)
            .map_err(|e| format!("cannot create {}: {e}", logs.display()))?;
        let current = package(&opts.current)?;
        let next = package(&opts.next)?;
        let exe = match &opts.server_exe {
            Some(exe) => std::path::absolute(exe).map_err(|e| e.to_string())?,
            None => build_server(root)?,
        };
        let trial = opts.scenarios.iter().any(|s| super::update_trial(s));
        let parity = opts.scenarios.iter().any(|s| s == "audit-enforce-parity");
        let inventory_trial = opts.scenarios.iter().any(|s| s == "inventory-delta");
        if (trial || parity || inventory_trial)
            && (service_registered()? || data_dir().exists() || opts.out.join("server").exists())
        {
            return Err("selected trial needs a fresh guest and fresh server directory".into());
        }
        let source = if trial {
            for dir in [&opts.current, &opts.next] {
                crate::release::verify_dir(
                    root,
                    dir,
                    &opts.out.join("verify"),
                    crate::release::sign::Timestamp::Skip,
                )?;
            }
            let release =
                std::path::absolute(opts.out.join("release")).map_err(|e| e.to_string())?;
            let status = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
                .current_dir(root)
                .args([
                    "run",
                    "--locked",
                    "-p",
                    "palisade-server",
                    "--example",
                    "vm_update_source",
                    "--",
                ])
                .arg(&current)
                .arg(&next)
                .arg(&release)
                .status()
                .map_err(|e| e.to_string())?;
            if !status.success() {
                return Err(format!("cannot stage signed trial manifests: {status}"));
            }
            Some(release.join("updates.toml"))
        } else {
            None
        };
        let recovery_trial = opts.scenarios.iter().any(|s| s == "self-update-rollback");
        let inventory_fixture = if inventory_trial {
            let profile = std::env::var_os("USERPROFILE").ok_or("missing Windows user profile")?;
            Some(PathBuf::from(profile).join(format!("palisade-inventory-{}", std::process::id())))
        } else {
            None
        };
        let server = start_server(
            exe,
            &opts.out,
            source.as_deref(),
            recovery_trial,
            inventory_fixture.as_deref(),
        )?;
        Ok(Self {
            root,
            opts,
            inventory_fixture,
            current,
            next,
            logs,
            server,
            checkins_after_upgrade: 0,
            enrolments_before_upgrade: 0,
            tokens: Vec::new(),
            failed_msi: Vec::new(),
        })
    }

    /// What collected text must never show: the registration code and
    /// every unlock token.
    fn secrets(&self) -> Vec<String> {
        let mut all = vec![self.server.code.clone()];
        all.extend(self.tokens.iter().cloned());
        all
    }

    /// An unlock token for `op` (see [`issue_unlock`]), remembered for
    /// redaction.
    fn unlock_token(&mut self, op: &str) -> Result<Option<String>, String> {
        let token = issue_unlock(&self.server, op)?;
        if let Some(t) = &token {
            self.tokens.push(t.clone());
        }
        Ok(token)
    }

    fn scenario(&mut self, name: &str) -> Result<(), String> {
        match name {
            "install" => {
                let msi = self.current.display().to_string();
                let code = msiexec(
                    &self.logs,
                    "install",
                    &["/i", &msi, "NO_TRAY=1", "MODE=audit"],
                )?;
                if code != 0 {
                    self.failed_msi.push("install".into());
                    return Err(format!("msiexec /i exited {code}"));
                }
                if !wait_for(Duration::from_secs(60), || {
                    service_state().as_deref() == Some("Running")
                }) {
                    return Err(format!("the service is {:?}, not Running", service_state()));
                }
                Ok(())
            }
            "enrol" => {
                // Not enrolled yet, so nothing is protected: no token.
                point_service_at(&self.server)?;
                if !wait_for_events(&self.server, "enrol.succeeded", 0, ENROL_TIMEOUT)? {
                    return Err(self.with_agent_log(&format!(
                        "the dev server recorded no enrolment in {} s",
                        ENROL_TIMEOUT.as_secs()
                    )));
                }
                let identity = data_dir().join("data").join("identity.bin");
                if !wait_for(Duration::from_secs(30), || identity.is_file()) {
                    return Err(
                        self.with_agent_log(&format!("{} was not written", identity.display()))
                    );
                }
                Ok(())
            }
            "check-in" => {
                if wait_for_events(&self.server, "agent.checkin", 0, CHECKIN_TIMEOUT)? {
                    Ok(())
                } else {
                    Err(self.with_agent_log("the dev server recorded no check-in"))
                }
            }
            "policy-delivery" => {
                const TARGET_VERSION: u64 = 1;
                let policy_file = self.logs.join("dev-policy.json");
                let mut policy = super::dev_audit_policy_json(TARGET_VERSION);
                if self.opts.scenarios.iter().any(|s| super::update_trial(s)) {
                    let mut doc: serde_json::Value =
                        serde_json::from_str(&policy).map_err(|e| e.to_string())?;
                    let version = self
                        .next
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(super::package_version)
                        .ok_or("invalid N+1 package name")?;
                    doc["policy"]["settings"] = serde_json::json!({"update": {
                        "mode": "auto", "target": {"type": "pinned", "pinned_version": version},
                        "commit_timeout_secs": 180
                    }});
                    policy = doc.to_string();
                }
                std::fs::write(&policy_file, policy)
                    .map_err(|e| format!("cannot write {}: {e}", policy_file.display()))?;
                let root_ca = self.server.dir.join("root.crt");
                let url = format!("https://localhost:{}/dev/v1/policy", self.server.admin_port);
                let data_arg = format!("@{}", policy_file.display());
                let (ok, out) = run(
                    "curl.exe",
                    &[
                        "--silent",
                        "--show-error",
                        "--fail",
                        "--ssl-no-revoke",
                        "--cacert",
                        &root_ca.display().to_string(),
                        "-H",
                        "Content-Type: application/json",
                        "--data-binary",
                        &data_arg,
                        &url,
                    ],
                );
                if !ok {
                    return Err(format!(
                        "cannot publish development policy to {url}: {}",
                        out.trim()
                    ));
                }
                // Wait up to two check-in rounds: the first downloads and activates
                // the bundle, and the next reports the activated policy_version.
                let mut failed = None;
                let reported = wait_for(CHECKIN_TIMEOUT * 2, || {
                    match std::fs::read_to_string(&self.server.log) {
                        Ok(log) => super::checkin_reported_policy_version(&log, TARGET_VERSION),
                        Err(e) => {
                            failed =
                                Some(format!("cannot read {}: {e}", self.server.log.display()));
                            true
                        }
                    }
                });
                if let Some(e) = failed {
                    return Err(e);
                }
                if !reported {
                    return Err(self.with_agent_log(&format!(
                        "the agent did not report policy_version {TARGET_VERSION} at check-in in {} s",
                        (CHECKIN_TIMEOUT * 2).as_secs()
                    )));
                }
                let active = data_dir().join("data").join("policy").join("active");
                let size = std::fs::metadata(&active).map(|m| m.len()).unwrap_or(0);
                if size == 0 {
                    return Err(self.with_agent_log(&format!(
                        "policy cache file {} was not written",
                        active.display()
                    )));
                }
                Ok(())
            }
            trial if super::update_trial(trial) => {
                let device = server_log(&self.server)
                    .and_then(|log| super::enrolled_device_id(&log))
                    .ok_or("missing enrolled service identity")?;
                let status = Command::new("python.exe")
                    // The trial calls Get-Acl in Windows PowerShell 5.1 (see powershell_command).
                    .env_remove("PSModulePath")
                    .arg("-I")
                    .arg(self.root.join(".github/scripts/installed-update.py"))
                    .arg(trial)
                    .arg(&self.server.exe)
                    .arg(&self.current)
                    .arg(&self.next)
                    .arg(self.server.admin_port.to_string())
                    .arg(self.server.dir.join("root.crt"))
                    .arg(device)
                    .arg(&self.server.log)
                    .arg(&self.opts.out)
                    .status()
                    .map_err(|e| format!("cannot run installed update trial: {e}"))?;
                if status.success() {
                    Ok(())
                } else {
                    Err(format!("{trial} exited {status}"))
                }
            }
            "upgrade" => {
                for step in super::UPGRADE_STEPS {
                    self.upgrade_step(*step)?;
                }
                Ok(())
            }
            "check-in-after-upgrade" => {
                // Counted once the upgrade's installer returned, when the
                // old service had stopped.
                let before = self.checkins_after_upgrade;
                if !wait_for_events(&self.server, "agent.checkin", before, CHECKIN_TIMEOUT)? {
                    return Err(self.with_agent_log("no check-in after the upgrade"));
                }
                if server_events(&self.server, "enrol.succeeded")? != self.enrolments_before_upgrade
                {
                    return Err(
                        "the upgraded service enrolled again instead of keeping its identity"
                            .into(),
                    );
                }
                Ok(())
            }
            "uninstall-protection" => {
                let (ok, sddl) = run("sc.exe", &["sdshow", SERVICE]);
                if !ok {
                    return Err(format!("sc sdshow failed: {}", sddl.trim()));
                }
                let mut problems = super::service_dacl_problems(sddl.trim());
                std::fs::write(self.logs.join("service-sddl.txt"), sddl.as_bytes())
                    .map_err(|e| e.to_string())?;
                // Standard users must not be able to change the program
                // files. `icacls /save` writes the folder's descriptor as
                // SDDL, with no PowerShell module involved.
                let folder = installed_pal()
                    .parent()
                    .map(Path::to_path_buf)
                    .ok_or("no program folder")?;
                match self.saved_sddl(&folder, "program-folder-acl.txt") {
                    Ok(sddl) => problems.extend(
                        super::folder_dacl_problems(&sddl)
                            .into_iter()
                            .map(|p| format!("program folder: {p}")),
                    ),
                    Err(e) => problems.push(format!("cannot read the program folder ACL: {e}")),
                }
                // Each executable too: a file can carry a writable ACL of
                // its own inside a protected folder.
                let (read_type, installation) = powershell(&format!(
                    "(Get-ItemProperty -ErrorAction Stop -LiteralPath 'HKLM:\\{}').InstallationType",
                    crate::dist::os_ids::OS_VERSION_KEY
                ));
                if !read_type || installation.trim().is_empty() {
                    return Err("cannot read the OS installation type".into());
                }
                for (exe, required) in super::INSTALLED_EXECUTABLES {
                    let path = folder.join(exe);
                    if *exe == "palisade-tray.exe" && installation.trim() == "Server Core" {
                        if path.exists() {
                            problems.push("the notifier was installed on Server Core".to_owned());
                        }
                        continue;
                    }
                    if !path.exists() {
                        if *required {
                            problems.push(format!("{} is not installed", path.display()));
                        }
                        continue;
                    }
                    match self.saved_sddl(&path, &format!("{exe}-acl.txt")) {
                        Ok(sddl) => problems.extend(
                            super::folder_dacl_problems(&sddl)
                                .into_iter()
                                .map(|p| format!("{exe}: {p}")),
                        ),
                        Err(e) => problems.push(format!("cannot read the ACL of {exe}: {e}")),
                    }
                }
                if problems.is_empty() {
                    Ok(())
                } else {
                    Err(problems.join("; "))
                }
            }
            "uninstall-needs-token" => {
                // No token: the installer's unlock step must refuse, and
                // the removal roll back with the service still running.
                let msi = self.next.display().to_string();
                let code = msiexec(&self.logs, "uninstall-no-token", &["/x", &msi])?;
                if code == 0 {
                    return Err(
                        "msiexec /x without an unlock token succeeded on an enrolled device".into(),
                    );
                }
                // Any failure leaves the service running; only the unlock
                // step's refusal shows the protection held. 1618 (another
                // installation in progress) fails before it ever runs.
                let log = self.logs.join("msiexec-uninstall-no-token.log");
                let text = std::fs::read(&log)
                    .map(|b| decode(&b))
                    .map_err(|e| format!("cannot read {}: {e}", log.display()))?;
                if !super::msi_action_failed(&text, "UnlockForUninstall") {
                    self.failed_msi.push("uninstall-no-token".into());
                    return Err(format!(
                        "msiexec /x exited {code}, but its log does not show UnlockForUninstall refusing it"
                    ));
                }
                if service_state().as_deref() != Some("Running") {
                    return Err(format!(
                        "after the refused removal (exit {code}) the service is {:?}",
                        service_state()
                    ));
                }
                if !installed_pal().exists() {
                    return Err(format!(
                        "after the refused removal (exit {code}) {} is gone",
                        installed_pal().display()
                    ));
                }
                Ok(())
            }
            "offline-scan-roundtrip" => {
                let script = self.opts.offline_scan_script.as_ref().ok_or_else(|| {
                    "skip: no --offline-scan-script given for the signed scan round trip".to_owned()
                })?;
                let status = Command::new("python.exe")
                    .arg("-I")
                    .arg(script)
                    .arg("--pal")
                    .arg(installed_pal())
                    .arg("--admin-url")
                    .arg(format!("https://localhost:{}", self.server.admin_port))
                    .arg("--root-ca")
                    .arg(self.server.dir.join("root.crt"))
                    .status()
                    .map_err(|e| format!("cannot run {}: {e}", script.display()))?;
                if status.success() {
                    Ok(())
                } else {
                    Err(format!("signed scan round trip exited {status}"))
                }
            }
            "corpus-check" => {
                let Some(command) = &self.opts.corpus_command else {
                    return Err(
                        "skip: no --corpus-command given (the OS-file corpus is #331)".into(),
                    );
                };
                let out = self.opts.out.join("corpus");
                std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
                let status = Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-Command",
                        command,
                    ])
                    .env("PALISADE_PAL", installed_pal())
                    .env("PALISADE_CORPUS_OUT", &out)
                    .status()
                    .map_err(|e| format!("cannot run the corpus command: {e}"))?;
                if status.success() {
                    Ok(())
                } else {
                    Err(format!("the corpus command exited {status}"))
                }
            }
            "installer-learning" | "audit-enforce-parity" | "inventory-delta" => {
                if name == "installer-learning"
                    && !self.opts.scenarios.iter().any(|s| s == name)
                    && !std::env::var("PALISADE_TEST_INSTALLER_LEARNING").is_ok_and(|v| v == "true")
                {
                    return Err("skip: select installer-learning or enable the ETW pilot".into());
                }
                let mut command = Command::new("python.exe");
                command
                    .arg("-I")
                    .arg(self.root.join(format!(".github/scripts/{name}.py")));
                if name == "installer-learning" {
                    let wix = crate::dist::msi::ensure_wix(&crate::dist::target_dir(self.root)?)?;
                    command.arg("--wix").arg(wix);
                } else if name == "inventory-delta" {
                    command.arg("--fixture-dir").arg(
                        self.inventory_fixture
                            .as_ref()
                            .ok_or("missing inventory fixture path")?,
                    );
                } else {
                    command.arg("--pal").arg(installed_pal());
                }
                let device = server_log(&self.server)
                    .and_then(|log| super::enrolled_device_id(&log))
                    .ok_or("missing enrolled service identity")?;
                if name != "inventory-delta" {
                    command
                        .arg("--port")
                        .arg(self.server.admin_port.to_string())
                        .arg("--ca")
                        .arg(self.server.dir.join("root.crt"))
                        .arg("--events")
                        .arg(&self.server.events);
                }
                let status = command
                    .arg("--server-log")
                    .arg(&self.server.log)
                    .arg("--device")
                    .arg(device)
                    .arg("--out")
                    .arg(self.opts.out.join(format!("{name}.json")))
                    .status()
                    .map_err(|e| format!("cannot run {name}: {e}"))?;
                if status.success() {
                    Ok(())
                } else {
                    Err(format!("{name} exited {status}"))
                }
            }
            "uninstall" => {
                if self.opts.scenarios.iter().any(|s| super::update_trial(s)) {
                    // An evidence check can fail while the detached helper still owns the MSI.
                    let (ok, out) = powershell(
                        "$ErrorActionPreference = 'Stop'
                         $helpers = Get-Process -Name palisade-updater -ErrorAction SilentlyContinue
                         foreach ($helper in $helpers) {
                           if (-not $helper.WaitForExit(900000)) { throw 'updater still running' }
                         }
                         exit 0",
                    );
                    if !ok {
                        return Err(format!("cannot uninstall during a self-update: {out}"));
                    }
                }
                let _ = set_service_env(None);
                // An enrolled device needs a break-glass token to be
                // removed (#222). The installer reads it from its hidden
                // UNLOCK_TOKEN property.
                let token = self.unlock_token("uninstall")?;
                let property = token.map(|t| format!("UNLOCK_TOKEN={t}"));
                let with_token = |msi: String| {
                    let mut args = vec!["/x".to_owned(), msi];
                    args.extend(property.clone());
                    args
                };
                let args = with_token(self.next.display().to_string());
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let code = msiexec(&self.logs, "uninstall", &args)?;
                let current = if code == super::MSI_UNKNOWN_PRODUCT {
                    // The upgrade did not happen: remove the current package.
                    // Neither being installed (an install that rolled back)
                    // is fine if nothing is left behind, checked below. The
                    // token was not used: nothing was installed to use it.
                    let args = with_token(self.current.display().to_string());
                    let args: Vec<&str> = args.iter().map(String::as_str).collect();
                    Some(msiexec(&self.logs, "uninstall-current", &args)?)
                } else {
                    None
                };
                if let Err(e) = super::uninstall_codes_ok(code, current) {
                    self.failed_msi.push("uninstall".into());
                    if current.is_some() {
                        self.failed_msi.push("uninstall-current".into());
                    }
                    return Err(e);
                }
                if service_registered()? {
                    return Err("the service is still registered".into());
                }
                if installed_pal().exists() {
                    return Err(format!("{} is still there", installed_pal().display()));
                }
                Ok(())
            }
            other => Err(format!("no implementation for scenario `{other}`")),
        }
    }

    /// Copies what a failed run needs into `logs`, redacting the code.
    fn collect(&self) {
        let secrets = self.secrets();
        let copy_text = |from: &Path, name: &str| {
            if let Ok(text) = std::fs::read_to_string(from) {
                let _ = std::fs::write(self.logs.join(name), super::redact_all(&text, &secrets));
            }
        };
        copy_text(&self.server.log, "server.log");
        copy_text(&self.server.events, "server-events.jsonl");
        let agent_logs = data_dir().join("logs");
        if let Ok(entries) = std::fs::read_dir(&agent_logs) {
            for e in entries.filter_map(Result::ok) {
                let name = format!("agent-{}", e.file_name().to_string_lossy());
                copy_text(&e.path(), &name);
            }
        }
        // msiexec logs were written in place; redact them too.
        if let Ok(entries) = std::fs::read_dir(&self.logs) {
            for e in entries.filter_map(Result::ok) {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "log")
                    && let Ok(bytes) = std::fs::read(&p)
                {
                    // Verbose installer logs are UTF-16; read either.
                    let text = decode(&bytes);
                    let _ = std::fs::write(&p, super::redact_all(&text, &secrets));
                }
            }
        }
        for channel in ["System", "Application"] {
            let out = self.logs.join(format!("{channel}.evtx"));
            let _ = run(
                "wevtutil.exe",
                &["epl", channel, &out.display().to_string(), "/ow:true"],
            );
        }
        // The service control manager's and the agent's entries as text,
        // which a job log can show, beside the `.evtx` files.
        for (channel, name) in [("System", "System"), ("Application", "Application")] {
            let text = recent_events(channel);
            let _ = std::fs::write(
                self.logs.join(format!("{name}-palisade.txt")),
                super::redact_all(
                    &super::events_mentioning(&text, "palisade").join("\n\n"),
                    &secrets,
                ),
            );
        }
        let (_, qc) = run("sc.exe", &["qc", SERVICE]);
        let _ = std::fs::write(self.logs.join("service-qc.txt"), qc);
        let (_, query) = run("sc.exe", &["queryex", SERVICE]);
        let _ = std::fs::write(self.logs.join("service-queryex.txt"), query);
    }

    fn save_failure_state(&self, scenario: &str, suffix: &str) {
        let secrets = self.secrets();
        let query = [SERVICE, "PalisadeWatchdog"]
            .map(|service| {
                let (_, output) = run("sc.exe", &["queryex", service]);
                format!("sc queryex {service}\n{output}")
            })
            .join("\n");
        let query = super::redact_all(&query, &secrets);
        println!("::group::vm: service state after {scenario} failed\n{query}\n::endgroup::");
        let _ = std::fs::write(
            self.logs.join(format!("service-queryex-{suffix}.txt")),
            query,
        );
        let agent = agent_failure_excerpt(&agent_log(), &secrets);
        println!("::group::vm: agent log after {scenario} failed\n{agent}\n::endgroup::");
        let path = self.logs.join(format!("agent-{suffix}.txt"));
        if let Err(e) = std::fs::write(&path, agent) {
            eprintln!("vm: cannot save {}: {e}", path.display());
        }
    }

    fn upgrade_step(&mut self, step: UpgradeStep) -> Result<(), String> {
        match step {
            UpgradeStep::RunInstaller => {
                self.enrolments_before_upgrade = server_events(&self.server, "enrol.succeeded")?;
                let msi = self.next.display().to_string();
                // A service that started enrolled refuses `STOP`; the
                // installer redeems UNLOCK_TOKEN before stopping it. One
                // that started before enrolment ignores the token.
                let property = self
                    .unlock_token("stop")?
                    .map(|t| format!("UNLOCK_TOKEN={t}"));
                let mut args = vec!["/i", msi.as_str()];
                args.extend(property.as_deref());
                let code = msiexec(&self.logs, "upgrade", &args)?;
                if code != 0 {
                    self.failed_msi.push("upgrade".into());
                    return Err(format!("msiexec upgrade exited {code}"));
                }
            }
            UpgradeStep::RecordCheckinBaseline => {
                // A log that cannot be read fails the step: a baseline of 0
                // would let an old check-in pass for a new one.
                self.checkins_after_upgrade = server_events(&self.server, "agent.checkin")?;
            }
            UpgradeStep::WaitForService => {
                if !wait_for(Duration::from_secs(60), || {
                    service_state().as_deref() == Some("Running")
                }) {
                    return Err(format!(
                        "after the upgrade the service is {:?}",
                        service_state()
                    ));
                }
            }
            UpgradeStep::CheckVersion => {
                let want = self
                    .next
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(super::package_version)
                    .ok_or("cannot read the next package's version")?
                    .to_owned();
                // `--bump-patch` changes the version resource, not the
                // crate version `--version` prints, so read the resource,
                // as the package smoke test does.
                let (ok, out) = powershell(&format!(
                    "(Get-Item -LiteralPath '{}').VersionInfo.FileVersion",
                    installed_pal().display()
                ));
                if !ok || out.trim() != format!("{want}.0") {
                    return Err(format!(
                        "pal.exe has FileVersion `{}`, expected {want}.0",
                        out.trim()
                    ));
                }
            }
        }
        Ok(())
    }

    /// A failure message with the end of the agent's log, so the job log
    /// says why without the collected files.
    fn with_agent_log(&self, why: &str) -> String {
        format!(
            "{why}; the agent's log ends:\n{}",
            log_tail(&agent_log(), &self.secrets(), MESSAGE_LINES)
        )
    }

    /// Prints the evidence for a failed run into the job log: no artefact
    /// action is allowed in CI, so this is the only way it leaves the
    /// runner. Everything is redacted.
    fn report(&self) {
        let secrets = &self.secrets();
        let section = |title: &str, body: &str| {
            println!("::group::vm: {title}");
            println!("{}", super::redact_all(body, secrets));
            println!("::endgroup::");
        };
        section(
            "the dev server's log (last lines)",
            &log_tail(&self.server.log, secrets, REPORT_LINES),
        );
        for channel in ["System", "Application"] {
            let text = std::fs::read_to_string(self.logs.join(format!("{channel}-palisade.txt")))
                .unwrap_or_default();
            // Newest first, as `wevtutil /rd:true` wrote them: keep the
            // newest whole entries.
            let events = super::newest_events(&text, REPORT_LINES);
            section(
                &format!("{channel} event log entries for Palisade"),
                &events,
            );
        }
        let (_, query) = run("sc.exe", &["queryex", SERVICE]);
        section("service state now", &query);
        // `collect` already redacted these logs in place.
        for name in &self.failed_msi {
            let path = self.logs.join(format!("msiexec-{name}.log"));
            let body = match std::fs::read(&path) {
                Ok(bytes) => {
                    super::msi_failure_excerpt(&decode(&bytes), MSI_BEFORE, MSI_AFTER).join("\n")
                }
                Err(e) => format!("({}: {e})", path.display()),
            };
            section(
                &format!("msiexec {name}: the verbose log around the failure"),
                &body,
            );
        }
    }

    /// The security descriptor of `path` (a folder or file), as SDDL,
    /// saved in the logs as `name`.
    fn saved_sddl(&self, path: &Path, name: &str) -> Result<String, String> {
        let saved = self.logs.join(name);
        let _ = std::fs::remove_file(&saved);
        let (ok, out) = run(
            "icacls.exe",
            &[
                &path.display().to_string(),
                "/save",
                &saved.display().to_string(),
            ],
        );
        if !ok {
            return Err(format!("icacls /save failed: {}", out.trim()));
        }
        let bytes = std::fs::read(&saved).map_err(|e| format!("{}: {e}", saved.display()))?;
        super::icacls_saved_sddl(&bytes).ok_or_else(|| {
            format!(
                "no SDDL in the icacls output: {:?}",
                decode(&bytes).chars().take(200).collect::<String>()
            )
        })
    }
}

/// The newest events in `channel`, as `wevtutil` text.
fn recent_events(channel: &str) -> String {
    run(
        "wevtutil.exe",
        &["qe", channel, "/c:300", "/rd:true", "/f:text"],
    )
    .1
}

fn decode(bytes: &[u8]) -> String {
    super::decode_text(bytes)
}

/// Runs the plan; returns the results. Writes `junit.xml` and `summary.md`.
pub fn run_hosted(root: &Path, opts: &Options) -> Result<Vec<ScenarioResult>, String> {
    if !cfg!(windows) {
        return Err("vm hosted installs the Windows package; it runs on Windows only".into());
    }
    let ci = std::env::var("CI").is_ok_and(|v| v == "true");
    if !(opts.disposable || ci) {
        return Err(
            "vm hosted installs a service and changes HKLM; run it only on a throwaway machine, with --disposable"
                .into(),
        );
    }
    run_disposable(root, opts)
}

fn run_disposable(root: &Path, opts: &Options) -> Result<Vec<ScenarioResult>, String> {
    let plan = super::plan(&opts.scenarios)?;
    // Installed trials extract allowlisted evidence in the guest before uninstall.
    // Generic dumps can include verbose MSI properties and service logs.
    let installed_trial = opts.scenarios.iter().any(|s| super::update_trial(s));
    std::fs::create_dir_all(&opts.out)
        .map_err(|e| format!("cannot create {}: {e}", opts.out.display()))?;
    // A setup failure or skipped prerequisite must never leave an older qualification behind.
    for (scenario, files) in [
        (
            "audit-enforce-parity",
            &["audit-enforce-parity.json", "audit-enforce-parity.md"][..],
        ),
        ("inventory-delta", &["inventory-delta.json"][..]),
    ] {
        if opts.scenarios.iter().any(|s| s == scenario) {
            for file in files {
                let report = opts.out.join(file);
                if let Err(e) = std::fs::remove_file(&report)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(format!("cannot clear {}: {e}", report.display()));
                }
            }
        }
    }
    let mut results = Vec::new();
    let mut state = if super::needs_server(&plan) {
        let start = Instant::now();
        match Run::prepare(root, opts) {
            Ok(state) => Some(state),
            Err(why) => {
                results.push(ScenarioResult {
                    name: "harness-setup",
                    outcome: Outcome::Failed(why),
                    seconds: start.elapsed().as_secs_f64(),
                });
                print_result(results.last());
                None
            }
        }
    } else {
        None
    };
    for scenario in plan {
        if let Some(state) = &mut state {
            results.push(run_one(state, scenario, &results));
            if !installed_trial && let Some(suffix) = super::failure_snapshot(&results) {
                state.save_failure_state(scenario.name, suffix);
            }
        } else {
            let reason = super::blocked(scenario, &results)
                .unwrap_or_else(|| "harness setup failed".to_owned());
            results.push(ScenarioResult {
                name: scenario.name,
                outcome: Outcome::Skipped(reason),
                seconds: 0.0,
            });
        }
        print_result(results.last());
    }
    if !installed_trial && let Some(state) = state {
        state.collect();
        if results
            .iter()
            .any(|r| matches!(r.outcome, Outcome::Failed(_)))
        {
            state.report();
        }
    }
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let suite = format!("vm-hosted {arch}");
    std::fs::write(opts.out.join("junit.xml"), super::junit(&suite, &results))
        .map_err(|e| e.to_string())?;
    std::fs::write(
        opts.out.join("summary.md"),
        super::summary(&suite, &results),
    )
    .map_err(|e| e.to_string())?;
    Ok(results)
}

fn print_result(result: Option<&ScenarioResult>) {
    let Some(r) = result else { return };
    let label = match &r.outcome {
        Outcome::Passed => "passed".to_owned(),
        Outcome::Failed(why) => format!("FAILED: {why}"),
        Outcome::Skipped(why) => format!("skipped: {why}"),
    };
    println!("vm: {:<24} {label}", r.name);
}

fn run_one(state: &mut Run<'_>, scenario: &Scenario, results: &[ScenarioResult]) -> ScenarioResult {
    // `uninstall` always runs once `install` was attempted, so a failure in
    // between never leaves the service on the machine.
    let cleanup = scenario.name == "uninstall"
        && results
            .iter()
            .any(|r| r.name == "install" && !matches!(r.outcome, Outcome::Skipped(_)));
    if !cleanup && let Some(reason) = super::blocked(scenario, results) {
        return ScenarioResult {
            name: scenario.name,
            outcome: Outcome::Skipped(reason),
            seconds: 0.0,
        };
    }
    let start = Instant::now();
    let outcome = match state.scenario(scenario.name) {
        Ok(()) => Outcome::Passed,
        Err(why) => match why.strip_prefix("skip: ") {
            Some(reason) => Outcome::Skipped(reason.to_owned()),
            None => Outcome::Failed(super::redact_all(&why, &state.secrets())),
        },
    };
    ScenarioResult {
        name: scenario.name,
        outcome,
        seconds: start.elapsed().as_secs_f64(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_output_does_not_hide_the_redacted_shutdown_outcome() {
        let dir = std::env::temp_dir().join(format!("palisade-vm-stop-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("agent.log");
        std::fs::write(
            path.with_extension("log.1"),
            "subsystem stopped subsystem=comms outcome=Error(test-canary)\n",
        )
        .unwrap();
        std::fs::write(&path, "new activity\n".repeat(REPORT_LINES + 1)).unwrap();
        let excerpt = agent_failure_excerpt(&path, &["test-canary".into()]);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(excerpt.contains("subsystem=comms outcome=Error(<redacted>)"));
        assert_eq!(excerpt.matches("new activity").count(), REPORT_LINES);
        assert!(!excerpt.contains("test-canary"));
    }

    #[test]
    fn missing_package_overwrites_stale_reports_with_a_setup_failure() {
        let out = std::env::temp_dir().join(format!("palisade-vm-report-{}", std::process::id()));
        std::fs::create_dir(&out).unwrap();
        let mut opts = Options {
            current: out.join("missing-current"),
            next: out.join("missing-next"),
            out: out.clone(),
            scenarios: vec!["server-core".into()],
            corpus_command: None,
            offline_scan_script: None,
            server_exe: None,
            disposable: true,
        };
        let previous = run_disposable(&out, &opts).unwrap();
        assert!(
            previous
                .iter()
                .all(|r| matches!(r.outcome, Outcome::Skipped(_)))
        );
        assert!(!out.join("logs").exists());
        opts.scenarios.push("corpus-check".into());
        let results = run_disposable(&out, &opts).unwrap();
        let xml = std::fs::read_to_string(out.join("junit.xml")).unwrap();
        let summary = std::fs::read_to_string(out.join("summary.md")).unwrap();
        opts.scenarios = vec!["audit-enforce-parity".into()];
        let evidence =
            ["audit-enforce-parity.json", "audit-enforce-parity.md"].map(|f| out.join(f));
        for file in &evidence {
            std::fs::write(file, "stale").unwrap();
        }
        let parity = run_disposable(&out, &opts).unwrap();
        assert!(matches!(parity[0].outcome, Outcome::Failed(_)));
        assert!(evidence.iter().all(|p| !p.exists()));
        opts.scenarios = vec!["inventory-delta".into()];
        let inventory = out.join("inventory-delta.json");
        std::fs::write(&inventory, "stale").unwrap();
        let trial = run_disposable(&out, &opts).unwrap();
        assert!(matches!(trial[0].outcome, Outcome::Failed(_)));
        assert!(!inventory.exists());
        std::fs::remove_dir_all(out).unwrap();
        let report = crate::junit::parse(&xml).unwrap();
        assert_eq!(report.failures, 1);
        assert_eq!(report.tests, u64::try_from(results.len()).unwrap());
        assert_eq!(report.skipped + 1, report.tests);
        assert!(report.failed[0].ends_with(" harness-setup"));
        assert!(summary.contains("missing-current"));
        assert!(summary.contains("harness setup failed"));
        assert!(summary.contains("local-only:"));
    }
}
