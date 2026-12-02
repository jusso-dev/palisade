//! Enrolled phase of the opt-in signed diagnostics pilot. All calls go through
//! the installed CLI. The dev server and its disposable keys stay on the guest.

use super::*;
use std::io::Write as _;
use std::process::Output;

fn pal(args: &[&str], credential: Option<&str>) -> Result<Output, String> {
    // Each signed caller can spend both slots in the service's 500 ms window.
    std::thread::sleep(Duration::from_millis(600));
    let mut command = Command::new(installed_pal());
    command.arg("agent").args(args).arg("--json");
    if credential.is_some() {
        command.args(["--auth-code-file", "-"]);
    }
    let mut child = command
        .stdin(if credential.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start installed CLI: {e}"))?;
    if let Some(token) = credential {
        child
            .stdin
            .take()
            .ok_or("no CLI stdin")?
            .write_all(token.as_bytes())
            .map_err(|e| format!("write CLI stdin: {e}"))?;
    }
    if !wait_for(Duration::from_secs(30), || {
        matches!(child.try_wait(), Ok(Some(_)))
    }) {
        let _ = child.kill();
        let _ = child.wait();
        return Err("installed CLI exceeded its diagnostics deadline".into());
    }
    child.wait_with_output().map_err(|e| e.to_string())
}

fn denied(reply: &Output) -> bool {
    !reply.status.success()
        && reply.stdout.is_empty()
        && String::from_utf8_lossy(&reply.stderr).trim()
            == "Live agent diagnostics failed: diagnostic request denied by the service"
}

fn checkin_audits() -> Result<usize, String> {
    // Count only the controlled INFO record. Never copy or print the log.
    let log = std::fs::read_to_string(agent_log()).map_err(|e| e.to_string())?;
    Ok(log
        .lines()
        .filter(|l| {
            l.contains("admin.ipc.command")
                && l.contains("verb=\"checkin\"")
                && l.contains("tier=Admin")
                && l.contains("outcome=Denied")
        })
        .count())
}

fn check_enrolled(server: &DevServer, root: &Path) -> Result<(), String> {
    point_service_at(server)?;
    if !wait_for_events(server, "enrol.succeeded", 0, ENROL_TIMEOUT)?
        || !wait_for(Duration::from_secs(30), || {
            data_dir().join("data/identity.bin").is_file()
        })
    {
        return Err("signed service did not enroll with the loopback server".into());
    }
    // The service constructs its tamper guard at process start from the stored identity.
    restart_service()?;
    if !wait_for(Duration::from_secs(60), || {
        pal(&["subsystems"], None).is_ok_and(|r| r.status.success())
    }) {
        return Err("signed admin subsystem read failed after enrolled restart".into());
    }

    let scoped = ["loglevel", "info", "--subsystem", "ipc", "--duration", "15"];
    let issue = |op| issue_unlock(server, op)?.ok_or_else(|| "no enrolled device".to_owned());
    for (case, credential) in [
        ("missing", None),
        ("unverified", Some("synthetic-unverified-code".to_owned())),
        ("stop-only", Some(issue("stop")?)),
    ] {
        if !denied(&pal(&scoped, credential.as_deref())?) {
            return Err(format!(
                "expected service denial for {case} diagnostics permission"
            ));
        }
    }
    let probe = || -> Result<usize, String> {
        if !denied(&pal(&["checkin"], None)?) {
            return Err("maintenance command did not return the service denial".into());
        }
        checkin_audits()
    };
    let baseline = checkin_audits()?;
    if probe()? != baseline {
        return Err("IPC INFO audit visible before override on WARN baseline".into());
    }
    let reply = pal(&scoped, Some(&issue("diagnostics")?))?;
    let expected =
        serde_json::json!({"status":"applied","level":"info","subsystem":"ipc","duration_secs":15});
    if !reply.status.success()
        || !reply.stderr.is_empty()
        || serde_json::from_slice::<serde_json::Value>(&reply.stdout).ok() != Some(expected)
    {
        return Err("signed diagnostics token did not apply the scoped override".into());
    }
    if probe()? != baseline + 1 {
        return Err("IPC INFO audit missing during override".into());
    }
    std::thread::sleep(Duration::from_secs(15));
    if probe()? != baseline + 1 {
        return Err("IPC INFO audit still visible after expiry".into());
    }
    // The filter expired, but the signed permission still allows this admin
    // to mutate. Repeat the standard-user checks during that live permission.
    let callers = Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-File"])
        .arg(root.join("packaging/wix/test-diagnostics-callers.ps1"))
        .status()
        .map_err(|e| e.to_string())?;
    if !callers.success() || !pal(&scoped, None)?.status.success() {
        return Err("caller isolation failed during a live diagnostics permission".into());
    }
    Ok(())
}

fn with_package(msi: &Path, server: &DevServer, root: &Path) -> Result<(), String> {
    let setup = |action, properties: &[String]| -> Result<(), String> {
        let status = Command::new("msiexec.exe")
            .arg(action)
            .arg(msi)
            .args(["/qn", "/norestart"])
            .args(properties)
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("diagnostics MSI {action} returned {status}"))
        }
    };
    setup(
        "/i",
        &[
            "NO_TRAY=1".into(),
            "MODE=audit".into(),
            "LOGLEVEL=warn".into(),
        ],
    )?;
    let trial = check_enrolled(server, root);
    let _ = set_service_env(None);
    let unlock = issue_unlock(server, "uninstall")?.map(|t| format!("UNLOCK_TOKEN={t}"));
    setup("/x", unlock.as_slice())?;
    trial
}

#[test]
#[ignore = "disposable Windows guest with signed MSI; run packaging/wix/test-live-diagnostics.ps1"]
fn signed_diagnostics() -> Result<(), String> {
    let msi =
        std::env::var_os("PALISADE_TEST_DIAGNOSTICS_MSI").ok_or("signed pilot MSI required")?;
    if !cfg!(windows) || service_registered()? || data_dir().join("data/identity.bin").exists() {
        return Err("signed pilot needs a clean Windows guest".into());
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no workspace root")?;
    let exe = build_server(root)?;
    let work = std::env::temp_dir().join(format!(
        "palisade-signed-diagnostics-{}",
        std::process::id()
    ));
    std::fs::create_dir(&work).map_err(|e| e.to_string())?;
    let trial = start_server(exe, &work, None, false, None)
        .map_err(|_| "loopback enrollment server failed to start".to_owned())
        .and_then(|server| with_package(Path::new(&msi), &server, root));
    std::fs::remove_dir_all(work).map_err(|e| e.to_string())?;
    trial
}
