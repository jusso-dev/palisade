//! End-to-end tests of the `palisade-server` binary.

// Test helpers outside `#[test]` functions unwrap and expect freely.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::process::Command;

use common::*;

const BIN: &str = env!("CARGO_BIN_EXE_palisade-server");

fn config_body(admin: u16, agent: u16, extra: &str) -> String {
    format!(
        "[listen.admin]\nbind = \"127.0.0.1\"\nport = {admin}\npublic_url = \"https://localhost:{admin}\"\n\
         [listen.agent]\nbind = \"127.0.0.1\"\nport = {agent}\nclient_ca_file = \"agent-ca.crt\"\n{extra}"
    )
}

/// A `palisade-server` command without the `PG*` variables the server
/// refuses. The hosted Windows x64 runner sets `PGPASSWORD` for its bundled
/// PostgreSQL, so a child that inherited it would fail every `[database]`
/// config check. Removing them from the child is safe, unlike changing this
/// process's environment, which races with other tests.
fn server() -> Command {
    let mut cmd = Command::new(BIN);
    for name in palisade_server::db::REFUSED_PG_ENV {
        cmd.env_remove(name);
    }
    cmd
}

fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = server();
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn version_prints_the_crate_version() {
    let (code, out, _) = run(&["version"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        out.trim(),
        format!("palisade-server {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn check_config_prints_effective_config_without_secrets() {
    let pki = pki("cli-ok", &["localhost"]);
    let path = write_config(&pki, &config_body(1, 2, "[log]\nlevel = \"warn\"\n"));
    let key = std::fs::read_to_string(&pki.server_key).unwrap();
    let key_body: String = key.lines().nth(1).unwrap().to_owned();
    let (code, out, err) = run(
        &["check-config", "--config", path.to_str().unwrap()],
        &[("PALISADE_LISTEN__ADMIN__PORT", "1443")],
    );
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("configuration OK"), "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["listen"]["admin"]["port"], 1443, "env override applies");
    assert_eq!(v["log"]["level"], "warn");
    assert!(
        v["tls"]["key_file"]
            .as_str()
            .unwrap()
            .contains("never shown")
    );
    assert!(!out.contains(&key_body) && !err.contains(&key_body));
    assert!(!out.contains("PRIVATE KEY") && !err.contains("PRIVATE KEY"));
}

#[test]
fn check_config_uses_env_for_the_path_and_reports_all_problems() {
    let pki = pki("cli-bad", &["localhost"]);
    let path = write_config(
        &pki,
        "[listen.admin]\nbind = \"0.0.0.0:1\"\nport = 0\n[log]\nlevel = \"noisy\"\n",
    );
    let (code, _, err) = run(
        &["check-config"],
        &[("PALISADE_CONFIG", path.to_str().unwrap())],
    );
    assert_eq!(code, 2, "{err}");
    for needle in [
        "listen.admin.bind",
        "listen.admin.port",
        "listen.agent",
        "log.level",
    ] {
        assert!(err.contains(needle), "missing {needle}: {err}");
    }
}

#[test]
fn check_config_rejects_a_public_url_outside_the_sans() {
    let pki = pki("cli-san", &["palisade-server.overlay.test"]);
    let path = write_config(&pki, &config_body(1, 2, ""));
    let (code, _, err) = run(&["check-config", "-c", path.to_str().unwrap()], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("listen.admin.public_url"), "{err}");
    assert!(err.contains("subject alternative names"), "{err}");
}

#[test]
fn check_config_warns_about_public_exposure_under_overlay() {
    let pki = pki("cli-overlay", &["localhost"]);
    let path = write_config(
        &pki,
        &config_body(1, 2, "[deployment]\nprofile = \"overlay\"\n").replacen(
            "bind = \"127.0.0.1\"",
            "bind = \"0.0.0.0\"",
            1,
        ),
    );
    let (code, _, err) = run(&["check-config", "-c", path.to_str().unwrap()], &[]);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("warning: listen.admin: binds every interface"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn group_readable_key_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let pki = pki("cli-perm", &["localhost"]);
    std::fs::set_permissions(&pki.server_key, std::fs::Permissions::from_mode(0o640)).unwrap();
    let path = write_config(&pki, &config_body(1, 2, ""));
    let (code, _, err) = run(&["check-config", "-c", path.to_str().unwrap()], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("chmod 600"), "{err}");
}

#[cfg(unix)]
#[test]
fn check_config_rejects_a_key_fifo_without_a_writer() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let pki = pki("cli-key-fifo", &["localhost"]);
    let path = write_config(&pki, &config_body(1, 2, ""));
    std::fs::remove_file(&pki.server_key).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&pki.server_key)
            .status()
            .unwrap()
            .success()
    );
    let mut child = server()
        .args(["check-config", "-c"])
        .arg(path)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("checking the TLS key waited for a FIFO writer");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not a regular file"), "{err}");
}

#[test]
fn missing_config_is_a_usage_error() {
    let (code, _, err) = run(&["check-config"], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--config"), "{err}");
}

#[test]
fn dev_unlock_reports_a_bad_command_line_with_exit_two() {
    // Exit 2 is an invalid command line; 1 is a failure to issue (no key).
    let dir = temp_dir("dev-unlock-args");
    let dir_arg = dir.to_str().unwrap();
    let device = "019a0000-0000-7000-8000-000000000001";
    let cases: [(&[&str], i32); 3] = [
        (&["--device", "not-a-uuid", "--op", "stop"], 2),
        (&["--device", device, "--op", "no-such-op"], 2),
        (&["--device", device, "--op", "stop"], 1),
    ];
    let mut seen = Vec::new();
    for (args, _) in &cases {
        let mut all = vec!["dev-unlock", dir_arg];
        all.extend_from_slice(args);
        seen.push(run(&all, &[]));
    }
    let _ = std::fs::remove_dir_all(&dir);
    for ((args, want), (code, _, err)) in cases.iter().zip(&seen) {
        assert_eq!(code, want, "{args:?}: {err}");
    }
}

/// How one `dev-server` start ended.
enum DevStart {
    /// Both listeners logged `listening` and the process was still running.
    Up,
    /// A port was taken between choosing it and the server binding it.
    PortTaken(Vec<String>),
    /// Anything else: the lines it logged, and its exit status if it ended.
    Failed(Vec<String>, Option<std::process::ExitStatus>),
}

/// A `listening` line counts only from the listener it names, so two lines
/// from one listener (it binds two addresses) do not pass for both.
fn listening_kind(line: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    (v.pointer("/fields/message")?.as_str()? == "listening")
        .then(|| v.pointer("/fields/listener")?.as_str().map(str::to_owned))?
}

/// Whether a log line reports a port already in use: `EADDRINUSE` on
/// Linux (98) and macOS (48), `WSAEADDRINUSE` (10048) on Windows.
fn addr_in_use(line: &str) -> bool {
    ["(os error 98)", "(os error 48)", "(os error 10048)"]
        .iter()
        .any(|code| line.contains(code))
}

/// Starts `dev-server` in `cwd` on `ports`, waits for both listeners, and
/// stops it. Never leaves the child running.
fn start_dev_server(cwd: &std::path::Path, [admin, agent]: [u16; 2]) -> DevStart {
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = server()
        .current_dir(cwd)
        .args(["dev-server", "rel/server"])
        .args(["--admin-port", &admin.to_string()])
        .args(["--agent-port", &agent.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut lines = Vec::new();
    let mut listening = BTreeSet::new();
    let mut taken = false;
    let mut exited = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
            listening.extend(listening_kind(&line));
            // The server retries a port in use instead of exiting.
            taken |= line.contains("listener not fully bound") && addr_in_use(&line);
            lines.push(line);
        }
        // Checked after every line, so an exit right after the second
        // `listening` line is still seen.
        if let Some(status) = child.try_wait().unwrap() {
            exited = Some(status);
            while let Ok(line) = rx.recv_timeout(Duration::from_millis(200)) {
                lines.push(line);
            }
            break;
        }
        if taken || listening.len() == 2 {
            break;
        }
    }
    // Still running once both are up: the server did not bind and then die.
    if exited.is_none() && listening.len() == 2 {
        std::thread::sleep(Duration::from_millis(300));
        exited = child.try_wait().unwrap();
    }
    let _ = child.kill();
    let _ = child.wait();
    match (exited, listening.len(), taken) {
        (None, 2, _) => DevStart::Up,
        (None, _, true) => DevStart::PortTaken(lines),
        (status, _, _) => DevStart::Failed(lines, status),
    }
}

#[test]
fn listening_lines_count_once_per_listener() {
    let line = |kind: &str, msg: &str| {
        format!(
            r#"{{"level":"INFO","fields":{{"message":"{msg}","listener":"{kind}","address":"127.0.0.1:1"}}}}"#
        )
    };
    assert_eq!(
        listening_kind(&line("admin", "listening")).as_deref(),
        Some("admin")
    );
    assert_eq!(
        listening_kind(&line("agent", "listening")).as_deref(),
        Some("agent")
    );
    assert_eq!(listening_kind(&line("admin", "listener fully bound")), None);
    assert_eq!(listening_kind("not json"), None);
    assert!(addr_in_use(
        "127.0.0.1:1: Address already in use (os error 48)"
    ));
    assert!(!addr_in_use("127.0.0.1:1: Permission denied (os error 13)"));
}

#[test]
fn dev_server_starts_from_a_relative_directory() {
    // `cargo xtask vm hosted` passes a relative directory. The server once
    // wrote it into its configuration as given, resolved it a second time
    // against that file's folder, and exited without listening.
    //
    // The server takes fixed ports, so a free port can be taken by another
    // test before the server binds it. Only that is retried, with fresh
    // ports; any other failure fails the test.
    let cwd = temp_dir("dev-rel");
    let mut outcome = DevStart::PortTaken(Vec::new());
    for _ in 0..3 {
        outcome = start_dev_server(&cwd, free_ports());
        if !matches!(outcome, DevStart::PortTaken(_)) {
            break;
        }
        let _ = std::fs::remove_dir_all(cwd.join("rel"));
    }
    // Clean up first, so a failed assertion leaves nothing behind.
    let _ = std::fs::remove_dir_all(&cwd);
    match outcome {
        DevStart::Up => {}
        DevStart::PortTaken(lines) => panic!("ports stayed taken: {lines:#?}"),
        DevStart::Failed(lines, status) => {
            panic!("both listeners must bind and the server keep running ({status:?}): {lines:#?}")
        }
    }
}

#[cfg(unix)]
fn send_signal(child: &std::process::Child, sig: &str) {
    let status = Command::new("kill")
        .args([sig, &child.id().to_string()])
        .status()
        .expect("`kill` must be installed to send the signal (procps on Debian)");
    assert!(status.success());
}

#[cfg(unix)]
fn wait_for_line(
    rx: &std::sync::mpsc::Receiver<String>,
    lines: &mut Vec<String>,
    needle: &str,
    count: usize,
) {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = lines.iter().filter(|l| l.contains(needle)).count();
    while seen < count && Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
            if line.contains(needle) {
                seen += 1;
            }
            lines.push(line);
        }
    }
    assert!(seen >= count, "never saw {count} x {needle}: {lines:#?}");
}

#[cfg(unix)]
#[test]
fn second_signal_during_drain_exits_one() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    // A long grace period and a connection held open: the drain cannot
    // finish, so only the second signal ends the process, with exit 1.
    let pki = pki("cli-second", &["localhost"]);
    let [admin, agent] = free_ports();
    let path = write_config(
        &pki,
        &config_body(admin, agent, "[shutdown]\ngrace_secs = 600\n"),
    );
    let mut child = server()
        .args(["serve", "--config", path.to_str().unwrap()])
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut lines = Vec::new();
    wait_for_line(&rx, &mut lines, "\"listening\"", 2);

    // A TLS connection with half a request head keeps the drain waiting:
    // HTTP/1.1 graceful shutdown lets a request that has started finish.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let held = rt.block_on(async {
        use tokio::io::AsyncWriteExt;
        let cfg = client_config(&pki, &[&rustls::version::TLS13], None, &[b"http/1.1"]);
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], admin));
        let mut s = connect(cfg, addr, "localhost").await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        s.flush().await.unwrap();
        s
    });
    std::thread::sleep(Duration::from_millis(200));

    send_signal(&child, "-TERM");
    wait_for_line(&rx, &mut lines, "shutdown started", 1);
    send_signal(&child, "-INT");
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s.code();
        }
        assert!(
            Instant::now() < deadline,
            "second signal did not end the process"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(300)) {
        lines.push(line);
    }
    assert_eq!(code, Some(1), "{lines:#?}");
    assert!(
        lines.iter().any(|l| l.contains("second shutdown signal")),
        "{lines:#?}"
    );
    drop(held);
}

#[cfg(unix)]
#[test]
fn serve_logs_json_and_exits_zero_on_sigterm() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let pki = pki("cli-serve", &["localhost"]);
    let [admin, agent] = free_ports();
    let path = write_config(&pki, &config_body(admin, agent, ""));
    let key = std::fs::read_to_string(&pki.server_key).unwrap();
    let key_body: String = key.lines().nth(1).unwrap().to_owned();

    let mut child = server()
        .args(["serve", "--config", path.to_str().unwrap()])
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut lines = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut listening = 0;
    while listening < 2 && Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
            if line.contains("\"listening\"") {
                listening += 1;
            }
            lines.push(line);
        }
    }
    assert_eq!(listening, 2, "both listeners must bind: {lines:#?}");

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("`kill` must be installed to send the signal (procps on Debian)");
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s.code();
        }
        assert!(
            Instant::now() < deadline,
            "server did not exit after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(500)) {
        lines.push(line);
    }
    assert_eq!(code, Some(0), "{lines:#?}");

    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("not a JSON log line ({e}): {line}"));
        assert!(
            v["timestamp"].is_string() && v["level"].is_string(),
            "{line}"
        );
        assert!(
            !line.contains(&key_body) && !line.contains("PRIVATE KEY"),
            "{line}"
        );
    }
    let all = lines.join("\n");
    assert!(all.contains("shutdown signal received"), "{all}");
    assert!(all.contains("shutdown complete"), "{all}");
}

#[test]
fn check_config_rejects_database_without_management_kek_file() {
    let pki = pki("cli-no-kek", &["localhost"]);
    write_secret(&pki.dir.join("runtime.password"), "pw\n");
    let path = write_config(
        &pki,
        &config_body(
            1,
            2,
            "[database]\nhost = \"127.0.0.1\"\nname = \"p\"\nuser = \"app\"\n\
             password_file = \"runtime.password\"\ntls = \"disable\"\n",
        ),
    );
    let (code, _, err) = run(&["check-config", "-c", path.to_str().unwrap()], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("management.kek_file is not set"), "{err}");
}

#[test]
fn check_config_validates_management_kek_files() {
    let pki = pki("cli-kek-files", &["localhost"]);
    write_secret(&pki.dir.join("runtime.password"), "pw\n");
    write_secret(
        &pki.dir.join("kek-1.key"),
        &format!("{}\n", "11".repeat(32)),
    );
    write_secret(
        &pki.dir.join("kek-2.key"),
        &format!("{}\n", "22".repeat(32)),
    );
    write_secret(
        &pki.dir.join("kek-1-copy.key"),
        &format!("{}\n", "11".repeat(32)),
    );
    write_secret(&pki.dir.join("kek-short.key"), "not-32-bytes\n");

    let check = |management: &str| {
        let extra = format!(
            "[database]\nhost = \"127.0.0.1\"\nname = \"p\"\nuser = \"app\"\n\
             password_file = \"runtime.password\"\ntls = \"disable\"\n{management}"
        );
        let path = write_config(&pki, &config_body(1, 2, &extra));
        run(&["check-config", "-c", path.to_str().unwrap()], &[])
    };

    let (code, _, err) = check("[management]\nkek_file = \"kek-1.key\"\n");
    assert_eq!(code, 0, "{err}");

    let (code, _, err) =
        check("[management]\nkek_file = \"kek-2.key\"\nprevious_kek_file = \"kek-1.key\"\n");
    assert_eq!(code, 0, "{err}");

    let (code, _, err) = check("[management]\nkek_file = \"missing-kek.key\"\n");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("management.kek_file"), "{err}");

    let (code, _, err) = check("[management]\nkek_file = \"kek-short.key\"\n");
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("management.kek_file") && err.contains("32 bytes"),
        "{err}"
    );

    let (code, _, err) =
        check("[management]\nkek_file = \"kek-1.key\"\nprevious_kek_file = \"kek-1-copy.key\"\n");
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("management.previous_kek_file") && err.contains("already exists"),
        "{err}"
    );

    let (code, _, err) =
        check("[management]\nkek_file = \"kek-1.key\"\nprevious_kek_file = \"missing-prev.key\"\n");
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("management.previous_kek_file"), "{err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            pki.dir.join("kek-1.key"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let (code, _, err) = check("[management]\nkek_file = \"kek-1.key\"\n");
        assert_eq!(code, 2, "{err}");
        assert!(
            err.contains("management.kek_file") && err.contains("chmod 600"),
            "{err}"
        );
        std::fs::set_permissions(
            pki.dir.join("kek-1.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
}

#[test]
fn serve_rejects_database_without_management_kek_file_in_preflight() {
    let pki = pki("cli-serve-no-kek", &["localhost"]);
    write_secret(&pki.dir.join("runtime.password"), "pw\n");
    let [admin, agent] = free_ports();
    // Point at a port with no Postgres running: preflight must fail with exit 2
    // before attempting any database connection.
    let path = write_config(
        &pki,
        &config_body(
            admin,
            agent,
            "[database]\nhost = \"127.0.0.1\"\nport = 1\nname = \"p\"\nuser = \"app\"\n\
             password_file = \"runtime.password\"\ntls = \"disable\"\n",
        ),
    );
    let (code, _, err) = run(&["serve", "--config", path.to_str().unwrap()], &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("management.kek_file is not set"), "{err}");
    assert!(err.contains("configuration invalid; not starting"), "{err}");
    assert!(
        !err.contains("\"level\":\"WARN\""),
        "missing KEK should be logged as an error, not a warning: {err}"
    );
}
