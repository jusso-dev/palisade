//! `cargo xtask vm hosted`: the scenarios on the machine running it, for a
//! GitHub-hosted Windows runner (#26).
//!
//! It installs a service and writes to HKLM, so it refuses to run unless
//! `--disposable` is given or the `CI` environment variable is `true`.
//! Only use it on a throwaway machine.
//!
//! The installed service reads its server settings from the environment
//! (`PALISADE_SERVER`, `PALISADE_CA_PIN`, `PALISADE_REGCODE`) until the
//! installer writes them to the agent's configuration (#57). The harness sets
//! them as the service's own environment, in the `Environment` value of the
//! service's registry key, which only SYSTEM and Administrators can read.
//! It removes them again after the upgrade check.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{Outcome, Scenario, ScenarioResult};

/// The service the package installs.
const SERVICE: &str = "PalisadeAgent";
/// How long enrolment and the first check-in may take.
const ENROL_TIMEOUT: Duration = Duration::from_secs(180);
/// How long a later check-in may take (the agent's interval is 60 s).
const CHECKIN_TIMEOUT: Duration = Duration::from_secs(150);

/// Parsed `vm hosted` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub current: PathBuf,
    pub next: PathBuf,
    pub out: PathBuf,
    pub scenarios: Vec<String>,
    pub corpus_command: Option<String>,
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

fn powershell(script: &str) -> (bool, String) {
    run(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
    )
}

/// The service's state (`Running`, `Stopped`, …), or `None` if it does not
/// exist.
fn service_state() -> Option<String> {
    let (ok, out) = powershell(&format!(
        "(Get-Service -Name {SERVICE} -ErrorAction Stop).Status.ToString()"
    ));
    ok.then(|| out.trim().to_owned())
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

fn start_server(root: &Path, work: &Path) -> Result<DevServer, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    let status = Command::new(&cargo)
        .current_dir(root)
        .args(["build", "--locked", "-p", "palisade-server", "--target-dir"])
        .arg(&target)
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err("cargo build -p palisade-server failed".to_owned());
    }
    let (admin, agent) = crate::e2e::free_ports()?;
    let log = work.join("server.log");
    let log_file =
        std::fs::File::create(&log).map_err(|e| format!("cannot create {}: {e}", log.display()))?;
    let mut child = Command::new(target.join("debug").join("palisade-server"))
        .arg("dev-server")
        .arg(work.join("server"))
        .args(["--admin-port", &admin.to_string()])
        .args(["--agent-port", &agent.to_string()])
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
            let _ = child.kill();
            return Err("the dev server did not print its registration code and CA pin".into());
        }
    };
    Ok(DevServer {
        child,
        admin_port: admin,
        pin: banner.pin,
        code: banner.code,
        events: banner.events,
        log,
    })
}

/// Sets (or with `None`, removes) the service's environment block. The
/// values reach PowerShell through its own environment, never a command
/// line, so the registration code does not show in a process listing.
fn set_service_env(values: Option<&[(&str, &str)]>) -> (bool, String) {
    let path = SERVICE_KEY;
    let Some(values) = values else {
        return powershell(&format!(
            "Remove-ItemProperty -Path '{path}' -Name Environment -ErrorAction SilentlyContinue; exit 0"
        ));
    };
    let mut command = Command::new("powershell.exe");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
    ]);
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
    match command.stdin(Stdio::null()).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (false, format!("cannot run powershell: {e}")),
    }
}

fn restart_service() -> Result<(), String> {
    let (ok, out) = powershell(&format!(
        "Restart-Service -Name {SERVICE} -Force -ErrorAction Stop; (Get-Service {SERVICE}).WaitForStatus('Running', '00:01:00')"
    ));
    if ok {
        Ok(())
    } else {
        Err(format!("cannot restart the service: {}", out.trim()))
    }
}

fn server_events(server: &DevServer, event: &str) -> usize {
    std::fs::read_to_string(&server.log)
        .map(|log| super::count_server_events(&log, event))
        .unwrap_or(0)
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
    opts: &'a Options,
    current: PathBuf,
    next: PathBuf,
    logs: PathBuf,
    server: DevServer,
    checkins_before_upgrade: usize,
}

impl Run<'_> {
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
                let server = format!("https://localhost:{}", self.server.admin_port);
                let env = [
                    ("PALISADE_SERVER", server.as_str()),
                    ("PALISADE_CA_PIN", self.server.pin.as_str()),
                    ("PALISADE_REGCODE", self.server.code.as_str()),
                ];
                let (ok, out) = set_service_env(Some(&env));
                if !ok {
                    return Err(format!(
                        "cannot set the service environment: {}",
                        out.trim()
                    ));
                }
                restart_service()?;
                if !wait_for(ENROL_TIMEOUT, || {
                    server_events(&self.server, "enrol.succeeded") > 0
                }) {
                    return Err("the dev server recorded no enrolment".into());
                }
                let identity = data_dir().join("data").join("identity.bin");
                if !wait_for(Duration::from_secs(30), || identity.is_file()) {
                    return Err(format!("{} was not written", identity.display()));
                }
                Ok(())
            }
            "check-in" => {
                if wait_for(CHECKIN_TIMEOUT, || {
                    server_events(&self.server, "agent.checkin") > 0
                }) {
                    self.checkins_before_upgrade = server_events(&self.server, "agent.checkin");
                    Ok(())
                } else {
                    Err("the dev server recorded no check-in".into())
                }
            }
            "policy-delivery" => Err(format!("skip: {}", super::POLICY_DELIVERY_PENDING)),
            "upgrade" => {
                let msi = self.next.display().to_string();
                let code = msiexec(&self.logs, "upgrade", &["/i", &msi])?;
                if code != 0 {
                    return Err(format!("msiexec upgrade exited {code}"));
                }
                if !wait_for(Duration::from_secs(60), || {
                    service_state().as_deref() == Some("Running")
                }) {
                    return Err(format!(
                        "after the upgrade the service is {:?}",
                        service_state()
                    ));
                }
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
                Ok(())
            }
            "check-in-after-upgrade" => {
                let enrolments = server_events(&self.server, "enrol.succeeded");
                let before = self.checkins_before_upgrade;
                if !wait_for(CHECKIN_TIMEOUT, || {
                    server_events(&self.server, "agent.checkin") > before
                }) {
                    return Err("no check-in after the upgrade".into());
                }
                if server_events(&self.server, "enrol.succeeded") != enrolments {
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
                // Standard users must not be able to change the program files.
                let (ok, acl) = powershell(
                    "(Get-Acl -Path (Join-Path $env:ProgramFiles 'Palisade')).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference -match 'Users|Everyone|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl|Delete' } | ForEach-Object { $_.IdentityReference.Value + ': ' + $_.FileSystemRights }",
                );
                if !ok {
                    problems.push(format!(
                        "cannot read the program folder ACL: {}",
                        acl.trim()
                    ));
                } else if !acl.trim().is_empty() {
                    problems.push(format!("program folder: {}", acl.trim()));
                }
                std::fs::write(self.logs.join("service-sddl.txt"), sddl.as_bytes())
                    .map_err(|e| e.to_string())?;
                if problems.is_empty() {
                    Ok(())
                } else {
                    Err(problems.join("; "))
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
            "uninstall" => {
                let _ = set_service_env(None);
                let msi = self.next.display().to_string();
                let mut code = msiexec(&self.logs, "uninstall", &["/x", &msi])?;
                if code == 1605 {
                    // The upgrade did not happen: remove the current package.
                    let msi = self.current.display().to_string();
                    code = msiexec(&self.logs, "uninstall-current", &["/x", &msi])?;
                }
                if code != 0 {
                    return Err(format!("msiexec /x exited {code}"));
                }
                if service_state().is_some() {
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
        let code = self.server.code.clone();
        let copy_text = |from: &Path, name: &str| {
            if let Ok(text) = std::fs::read_to_string(from) {
                let _ = std::fs::write(self.logs.join(name), super::redact(&text, &code));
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
                    let _ = std::fs::write(&p, super::redact(&text, &code));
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
        let (_, qc) = run("sc.exe", &["qc", SERVICE]);
        let _ = std::fs::write(self.logs.join("service-qc.txt"), qc);
    }
}

/// UTF-16LE (with a byte-order mark) or UTF-8.
fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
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
    let plan = super::plan(&opts.scenarios)?;
    let logs = opts.out.join("logs");
    std::fs::create_dir_all(&logs).map_err(|e| format!("cannot create {}: {e}", logs.display()))?;
    let current = package(&opts.current)?;
    let next = package(&opts.next)?;
    let server = start_server(root, &opts.out)?;
    let mut state = Run {
        opts,
        current,
        next,
        logs,
        server,
        checkins_before_upgrade: 0,
    };
    let mut results: Vec<ScenarioResult> = Vec::new();
    for scenario in &plan {
        results.push(run_one(&mut state, scenario, &results));
        let last = results.last().map(|r| &r.outcome);
        let label = match last {
            Some(Outcome::Passed) => "passed".to_owned(),
            Some(Outcome::Failed(why)) => format!("FAILED: {why}"),
            Some(Outcome::Skipped(why)) => format!("skipped: {why}"),
            None => String::new(),
        };
        println!("vm: {:<24} {label}", scenario.name);
    }
    state.collect();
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
            None => Outcome::Failed(super::redact(&why, &state.server.code)),
        },
    };
    ScenarioResult {
        name: scenario.name,
        outcome,
        seconds: start.elapsed().as_secs_f64(),
    }
}
