//! `pal` management commands against a loopback mock server (#189):
//! output formats, profiles, confirmation and the documented exit codes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

/// A request the mock server received.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

type Responder = dyn Fn(&Seen) -> (u16, Vec<(String, String)>, String) + Send + Sync;

/// A one-request-per-connection HTTP/1.1 server on 127.0.0.1.
struct Mock {
    origin: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Mock {
    fn start(
        respond: impl Fn(&Seen) -> (u16, Vec<(String, String)>, String) + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let respond: Arc<Responder> = Arc::new(respond);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();
                let mut headers = BTreeMap::new();
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                let len: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let req = Seen {
                    method,
                    path,
                    headers,
                    body: String::from_utf8_lossy(&body).into_owned(),
                };
                log.lock().unwrap().push(req.clone());
                let (status, extra, body) = respond(&req);
                let mut out = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\nPalisade-Request-Id: req-{}\r\n",
                    body.len(),
                    log.lock().unwrap().len()
                );
                for (k, v) in extra {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                out.push_str(&body);
                let _ = stream.write_all(out.as_bytes());
            }
        });
        Self { origin, seen }
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// A test environment: an isolated config directory and token.
struct Env {
    dir: PathBuf,
}

const TOKEN: &str = "pal_dev_abcd1234_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";

impl Env {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pal-mgmt-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn config(&self) -> PathBuf {
        self.dir.join("config.toml")
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_pal"));
        c.args(args)
            .env_remove("PAL_SERVER")
            .env_remove("PAL_TOKEN")
            .env_remove("PAL_TENANT")
            .env_remove("PAL_PROFILE")
            .env_remove("PAL_CA_CERT")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .env("PAL_CONFIG", self.config())
            .stdin(Stdio::null());
        c
    }

    /// Runs `pal` with a token and `--server`.
    fn run(&self, mock: &Mock, args: &[&str]) -> Output {
        self.cmd(args)
            .env("PAL_TOKEN", TOKEN)
            .args(["--server", &mock.origin])
            .output()
            .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn devices() -> Value {
    json!({"devices": [
        {"device_id": "0195a000-0000-7000-8000-000000000002", "hostname": "ws-02", "status": "active",
         "quarantined": false, "last_seen": "2026-12-01T00:00:00Z", "group_id": "g1"},
        {"device_id": "0195a000-0000-7000-8000-000000000001", "hostname": "ws-01", "status": "active",
         "quarantined": true, "last_seen": "2026-12-02T00:00:00Z", "group_id": "g1"},
    ]})
}

fn ok(body: &Value) -> (u16, Vec<(String, String)>, String) {
    (200, Vec::new(), body.to_string())
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn device_list_prints_raw_json_and_sends_auth_and_tenant() {
    let mock = Mock::start(|_| ok(&devices()));
    let env = Env::new("json");
    let o = env.run(&mock, &["device", "list", "-o", "json", "--tenant", "acme"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v, devices());
    let reqs = mock.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        (reqs[0].method.as_str(), reqs[0].path.as_str()),
        ("GET", "/api/v1/devices")
    );
    assert_eq!(reqs[0].headers["authorization"], format!("Bearer {TOKEN}"));
    assert_eq!(reqs[0].headers["palisade-tenant"], "acme");
    assert!(!reqs[0].headers.contains_key("idempotency-key"));
}

#[test]
fn output_formats_table_yaml_ndjson_csv_and_id() {
    let mock = Mock::start(|_| ok(&devices()));
    let env = Env::new("formats");
    let table = stdout(&env.run(&mock, &["device", "list"]));
    let mut lines = table.lines();
    let header = lines.next().unwrap();
    assert!(
        header.starts_with("DEVICE_ID") && header.contains("HOSTNAME"),
        "{table}"
    );
    assert_eq!(lines.count(), 2);

    let yaml = stdout(&env.run(&mock, &["device", "list", "-o", "yaml"]));
    let docs = yaml_rust2::YamlLoader::load_from_str(&yaml).unwrap();
    assert_eq!(docs[0]["devices"][1]["hostname"].as_str(), Some("ws-01"));

    let ndjson = stdout(&env.run(
        &mock,
        &["device", "list", "-o", "ndjson", "--sort", "hostname"],
    ));
    let rows: Vec<Value> = ndjson
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows[0]["hostname"], "ws-01");

    let csv = stdout(&env.run(
        &mock,
        &[
            "device",
            "list",
            "-o",
            "csv",
            "--fields",
            "hostname,quarantined",
        ],
    ));
    assert_eq!(csv, "hostname,quarantined\nws-02,false\nws-01,true\n");

    let ids = stdout(&env.run(
        &mock,
        &["device", "list", "-o", "id", "--filter", "quarantined=true"],
    ));
    assert_eq!(ids, "0195a000-0000-7000-8000-000000000001\n");
}

#[test]
fn profiles_hold_server_and_output_but_never_the_token() {
    let mock = Mock::start(|_| ok(&json!({"items": []})));
    let env = Env::new("login");
    let mut child = env
        .cmd(&[
            "login",
            "--token-stdin",
            "--server",
            &mock.origin,
            "-o",
            "json",
            "--tenant",
            "acme",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{TOKEN}\n").as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    let config = std::fs::read_to_string(env.config()).unwrap();
    assert!(
        config.contains(&mock.origin) && config.contains("output = \"json\""),
        "{config}"
    );
    assert!(!config.contains(TOKEN));
    assert!(!env.dir.join("credentials.toml").exists());
    assert_eq!(
        mock.requests()[0].headers["authorization"],
        format!("Bearer {TOKEN}")
    );

    // The saved profile supplies the server, tenant and output format.
    let o = env
        .cmd(&["tenant", "list"])
        .env("PAL_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        serde_json::from_str::<Value>(&stdout(&o)).unwrap(),
        json!({"items": []})
    );
    assert_eq!(mock.requests()[1].headers["palisade-tenant"], "acme");

    let o = env
        .cmd(&["profile", "list", "-o", "json"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["profiles"][0]["name"], "default");
    assert_eq!(v["profiles"][0]["current"], true);
}

#[test]
fn insecure_file_store_keeps_an_owner_only_token_and_logout_removes_it() {
    let mock = Mock::start(|_| ok(&json!({"items": []})));
    let env = Env::new("filestore");
    let mut child = env
        .cmd(&[
            "login",
            "--token-stdin",
            "--insecure-file-store",
            "--server",
            &mock.origin,
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(TOKEN.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
    let creds = env.dir.join("credentials.toml");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&creds).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let o = env.cmd(&["approval", "list"]).output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        mock.requests()[1].headers["authorization"],
        format!("Bearer {TOKEN}")
    );
    let o = env.cmd(&["auth", "token"]).output().unwrap();
    assert_eq!(stdout(&o), format!("{TOKEN}\n"));
    assert!(env.cmd(&["logout"]).output().unwrap().status.success());
    assert!(!std::fs::read_to_string(&creds).unwrap().contains(TOKEN));
}

#[test]
fn login_rejects_a_malformed_token_without_echoing_it() {
    let env = Env::new("badtoken");
    let mut child = env
        .cmd(&["login", "--token-stdin", "--server", "https://p.example"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"canary-not-a-token")
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(!stderr(&o).contains("canary"));
}

#[test]
fn destructive_commands_without_yes_exit_2_and_send_nothing() {
    let mock = Mock::start(|_| ok(&json!({})));
    let env = Env::new("confirm");
    for args in [
        &["device", "revoke", "d1"][..],
        &["device", "quarantine", "d1"],
        &["policy", "delete", "p1"],
        &["deployment", "abort", "x"],
        &["job", "cancel", "j1"],
        &["approval", "expire", "r1"],
        &["api", "DELETE", "/api/v1/policies/p1"],
    ] {
        let o = env.run(&mock, args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        assert!(stderr(&o).contains("--yes"), "{args:?}");
        let mut no_input = env.cmd(args);
        no_input
            .args(["--server", &mock.origin, "--no-input"])
            .env("PAL_TOKEN", TOKEN);
        assert_eq!(
            no_input.output().unwrap().status.code(),
            Some(2),
            "{args:?}"
        );
    }
    assert!(mock.requests().is_empty());

    let o = env.run(&mock, &["device", "revoke", "d1", "--yes", "-o", "json"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let reqs = mock.requests();
    assert_eq!(
        (reqs[0].method.as_str(), reqs[0].path.as_str()),
        ("POST", "/api/v1/devices/d1/revoke")
    );
    assert_eq!(reqs[0].headers["idempotency-key"].len(), 32);
}

#[test]
fn dry_run_prints_the_request_and_redacts_the_token() {
    let mock = Mock::start(|_| ok(&json!({})));
    let env = Env::new("dryrun");
    let o = env.run(
        &mock,
        &[
            "approval",
            "approve",
            "r 1",
            "--comment",
            "ok",
            "--resolution",
            "rule_hash",
            "--dry-run",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.starts_with(&format!(
            "POST {}/api/v1/approvals/r%201/approve\n",
            mock.origin
        )),
        "{out}"
    );
    assert!(
        out.contains("Authorization: Bearer <redacted>") && !out.contains(TOKEN),
        "{out}"
    );
    assert!(
        out.contains(r#"{"comment":"ok","resolution":"rule_hash"}"#),
        "{out}"
    );
    assert!(mock.requests().is_empty());
}

#[test]
fn http_statuses_map_to_the_documented_exit_codes() {
    let mock = Mock::start(|req| {
        let status: u16 = req.path.rsplit('/').next().unwrap().parse().unwrap();
        let body = if status == 403 {
            json!({"title": "Forbidden", "detail": "missing required permission 'policy.view'",
                   "missing_permission": "policy.view"})
        } else {
            json!({"title": "Problem", "detail": format!("status {status}")})
        };
        (
            status,
            vec![("Retry-After".into(), "0".into())],
            body.to_string(),
        )
    });
    let env = Env::new("codes");
    for (status, code) in [
        (400, 8),
        (401, 3),
        (403, 4),
        (404, 5),
        (409, 6),
        (412, 6),
        (422, 8),
        (429, 7),
        (500, 20),
        (418, 1),
    ] {
        let o = env.run(&mock, &["api", "GET", &format!("/api/v1/status/{status}")]);
        assert_eq!(o.status.code(), Some(code), "HTTP {status}: {}", stderr(&o));
        let err = stderr(&o);
        assert!(
            err.contains(&format!("(HTTP {status}, request req-")),
            "{err}"
        );
        if status == 403 {
            assert!(
                err.contains("hint: missing permission: policy.view"),
                "{err}"
            );
        }
    }
    // 429 is retried three times before giving up.
    let tries = mock
        .requests()
        .iter()
        .filter(|r| r.path.ends_with("/429"))
        .count();
    assert_eq!(tries, 4);
}

#[test]
fn rate_limits_are_retried_and_reads_succeed_after_backoff() {
    let count = Arc::new(Mutex::new(0));
    let c = Arc::clone(&count);
    let mock = Mock::start(move |_| {
        let mut n = c.lock().unwrap();
        *n += 1;
        if *n < 3 {
            (429, vec![("Retry-After".into(), "0".into())], "{}".into())
        } else {
            ok(&json!({"items": [{"id": "t1"}]}))
        }
    });
    let env = Env::new("retry");
    let o = env.run(&mock, &["tenant", "list", "-o", "id"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "t1\n");
    let keys: Vec<_> = mock
        .requests()
        .iter()
        .map(|r| r.headers["palisade-request-id"].clone())
        .collect();
    assert_eq!(keys.len(), 3);
    assert!(
        keys.windows(2).all(|w| w[0] == w[1]),
        "one request ID across retries"
    );
}

#[test]
fn mutations_are_not_resent_after_an_ambiguous_server_error() {
    let mock = Mock::start(|_| (502, Vec::new(), "{}".into()));
    let env = Env::new("ambiguous");
    let o = env.run(&mock, &["deployment", "pause", "d1"]);
    assert_eq!(o.status.code(), Some(20));
    assert_eq!(mock.requests().len(), 1);
    assert!(
        stderr(&o).contains("re-read the resource before retrying"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn usage_errors_exit_2() {
    let env = Env::new("usage");
    for args in [
        &["device", "list", "--bogus"][..],
        &["device", "list"],
        &["device", "list", "--server", "http://p.example"],
        &["api", "GET", "relative"],
        &[
            "policy",
            "diff",
            "git:main",
            "server:p@2",
            "--server",
            "https://p.example",
        ],
    ] {
        let o = env.cmd(args).output().unwrap();
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
    }
}

#[test]
fn unreachable_server_is_a_generic_error() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let env = Env::new("unreachable");
    let o = env
        .cmd(&[
            "job",
            "cancel",
            "j1",
            "--yes",
            "--server",
            &format!("http://127.0.0.1:{port}"),
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
}

#[test]
fn audit_pull_resumes_from_its_checkpoint_file() {
    let mock = Mock::start(|req| {
        let body = if req.path.contains("after=2") {
            json!({"items": [], "checkpoint": 2})
        } else if req.path.contains("after=1") {
            json!({"items": [{"seq": 2, "id": "b"}], "checkpoint": 2})
        } else {
            json!({"items": [{"seq": 1, "id": "a"}], "checkpoint": 1})
        };
        ok(&body)
    });
    let env = Env::new("auditpull");
    let checkpoint = env.dir.join("audit.seq");
    let cp = checkpoint.to_str().unwrap();
    let o = env.run(
        &mock,
        &["audit", "pull", "--checkpoint-file", cp, "--page-size", "1"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let ids: Vec<Value> = stdout(&o)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![json!({"seq": 1, "id": "a"}), json!({"seq": 2, "id": "b"})]
    );
    assert_eq!(std::fs::read_to_string(&checkpoint).unwrap(), "2\n");
    let o = env.run(&mock, &["audit", "pull", "--checkpoint-file", cp]);
    assert!(o.status.success());
    assert_eq!(stdout(&o), "");
    assert!(mock.requests().last().unwrap().path.contains("after=2"));
}

#[test]
fn events_tail_streams_ndjson_with_filter_and_limit() {
    let mock = Mock::start(|_| {
        let body = concat!(
            "event: connected\ndata: {\"tenant_id\":\"t\"}\n\n",
            ": keep-alive\n\n",
            "id: 1\nevent: decision\ndata: {\"decision\":\"allow\",\"n\":1}\n\n",
            "id: 2\nevent: decision\ndata: {\"decision\":\"block\",\"n\":2}\n\n",
            "id: 3\nevent: decision\ndata: {\"decision\":\"block\",\"n\":3}\n\n",
        );
        (
            200,
            vec![("Content-Type".into(), "text/event-stream".into())],
            body.into(),
        )
    });
    let env = Env::new("tail");
    let o = env.run(
        &mock,
        &[
            "events",
            "tail",
            "--filter",
            "decision=block",
            "--limit",
            "1",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "{\"decision\":\"block\",\"n\":2}\n");
    assert_eq!(mock.requests()[0].headers["accept"], "text/event-stream");
}

#[test]
fn job_wait_exits_by_final_status() {
    let mock = Mock::start(|req| {
        let status = if req.path.ends_with("/ok") {
            "succeeded"
        } else {
            "failed"
        };
        ok(&json!({"id": "x", "status": status}))
    });
    let env = Env::new("jobwait");
    assert!(
        env.run(&mock, &["job", "wait", "ok", "-q"])
            .status
            .success()
    );
    assert_eq!(
        env.run(&mock, &["job", "wait", "bad", "-q"]).status.code(),
        Some(1)
    );
}

#[test]
fn completions_are_generated_for_every_shell() {
    let env = Env::new("completion");
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let o = env.cmd(&["completion", shell]).output().unwrap();
        assert!(o.status.success(), "{shell}");
        assert!(stdout(&o).contains("pal"), "{shell}");
        assert!(stdout(&o).contains("device"), "{shell}");
    }
}

fn lint(file: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["policy", "lint"])
        .arg(file)
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn lint_exit_codes_and_sarif_output() {
    let env = Env::new("lint");
    let broken = env.dir.join("broken.yaml");
    std::fs::write(&broken, "schema_version: \"1.0.0\"\npolicy: [\n").unwrap();
    let o = lint(&broken, &["--format", "sarif"]);
    assert_eq!(o.status.code(), Some(10), "{}", stderr(&o));
    let log: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(log["version"], "2.1.0");
    let result = &log["runs"][0]["results"][0];
    assert_eq!(result["level"], "error");
    assert!(result["ruleId"].is_string() && result["message"]["text"].is_string());
    let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert!(uri.ends_with("broken.yaml"));
}

#[test]
fn request_bodies_match_the_server_contract() {
    let mock = Mock::start(|_| ok(&json!({"items": []})));
    let env = Env::new("bodies");
    let run = |args: &[&str]| {
        let o = env.run(&mock, args);
        assert!(o.status.success(), "{args:?}: {}", stderr(&o));
    };
    run(&[
        "policy",
        "rollback",
        "p1",
        "--to-revision",
        "3",
        "--reason",
        "bad rule",
        "--yes",
    ]);
    run(&["approval", "escalate", "r1", "--comment", "needs security"]);
    run(&["events", "search", "decision = \"block\""]);
    run(&["policy", "diff", "server:p1@2", "server:p1@4"]);
    let reqs = mock.requests();
    let body = |i: usize| serde_json::from_str::<Value>(&reqs[i].body).unwrap();
    assert_eq!(reqs[0].path, "/api/v1/policies/p1/rollback");
    assert_eq!(
        body(0),
        json!({"target_revision": 3, "reason": "bad rule", "ticket_ref": null})
    );
    assert_eq!(reqs[1].path, "/api/v1/approvals/r1/escalate");
    assert_eq!(body(1), json!({"comment": "needs security"}));
    assert_eq!(
        (reqs[2].method.as_str(), reqs[2].path.as_str()),
        ("POST", "/api/v1/events/search")
    );
    assert_eq!(body(2), json!({"query": "decision = \"block\""}));
    assert!(
        !reqs[2].headers.contains_key("idempotency-key"),
        "a search is not a mutation"
    );
    assert_eq!(reqs[3].path, "/api/v1/policies/p1/diff?from=2&to=4");
}

/// `pal ... | head` closes stdout early. That is not a crash, but the output
/// was cut short, so it is not success either.
#[test]
fn a_closed_stdout_ends_quietly() {
    let policy = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/examples/policies/minimal.yaml"
    );
    for args in [
        &["policy", "validate", policy][..],
        &["policy", "lint", policy],
        &["script-types", "list"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_pal"))
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(
            out.stderr.is_empty(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// The parser's own message quotes the bad line, secrets and all.
#[test]
fn a_broken_config_file_is_reported_without_quoting_it() {
    let dir = std::env::temp_dir().join(format!("pal-bad-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(&config, "[profiles.a]\ntoken = \"pasted-secret\" oops\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pal"))
        .args(["profile", "list"])
        .env("PAL_CONFIG", &config)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("line 2"), "{err}");
    assert!(!err.contains("pasted-secret"), "{err}");
}
