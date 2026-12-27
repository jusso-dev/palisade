//! Local admin CLI client over `\\.\pipe\palisade.agent.v1` (#56, #67).
//!
//! All caller privilege and break-glass authorisation checks stay in the
//! service. This module frames canonical v1 requests, enforces bounded replies,
//! reads auth codes only from files or stdin (never inline flags, #227), and
//! formats replies in human-readable tables or `--json`.
use std::path::Path;
use std::process::ExitCode;

use palisade_proto::local::Request;
use zeroize::Zeroizing;

#[cfg(any(windows, test))]
use palisade_proto::local::{MAX_FRAME, Outcome, Reply};

/// Reads a single-line secret/code from `path` (or stdin when `path == "-"`),
/// trimming trailing CR/LF and wiping the buffer on drop (#227).
///
/// # Errors
///
/// Returns an error if the file/stdin cannot be read or exceeds 4 KiB.
pub fn read_secret_file(path: &Path) -> Result<Zeroizing<String>, String> {
    use std::io::Read as _;
    const MAX_SECRET_BYTES: usize = 4096;
    let limit = (MAX_SECRET_BYTES + 1) as u64;
    let mut buf = Zeroizing::new(String::new());
    if path == Path::new("-") {
        std::io::stdin()
            .take(limit)
            .read_to_string(&mut buf)
            .map_err(|e| format!("cannot read secret from stdin: {e}"))?;
    } else {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        file.take(limit)
            .read_to_string(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    }
    if buf.len() > MAX_SECRET_BYTES {
        return Err(format!("secret input exceeds {MAX_SECRET_BYTES} bytes"));
    }
    Ok(Zeroizing::new(
        buf.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

/// Loads an optional `--auth-code-file` into a [`Zeroizing<String>`].
///
/// # Errors
///
/// Propagates file/stdin read errors.
pub fn read_auth_code(path: Option<&Path>) -> Result<Zeroizing<String>, String> {
    match path {
        Some(p) => read_secret_file(p),
        None => Ok(Zeroizing::new(String::new())),
    }
}

#[cfg(any(windows, test))]
async fn exchange(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    request: &Request,
) -> std::io::Result<Reply> {
    use std::io::ErrorKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let frame = request
        .encode_frame()
        .map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
    stream.write_all(&frame).await?;
    let len = stream.read_u32_le().await? as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; len];
    stream.read_exact(&mut data).await?;
    Reply::from_payload(&data, request).ok_or_else(|| ErrorKind::InvalidData.into())
}

#[cfg(any(windows, test))]
fn sanitize_multiline(text: &str) -> String {
    text.split('\n')
        .map(crate::output::escape)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(any(windows, test))]
fn render(request: &Request, reply: &Reply, json: bool) -> String {
    match request {
        Request::Status => {
            if json {
                serde_json::json!({ "state": reply.state }).to_string()
            } else {
                crate::output::escape(&reply.state)
            }
        }
        Request::Subsystems => {
            if json {
                let rows: Vec<_> = reply
                    .subsystems
                    .iter()
                    .map(|row| {
                        serde_json::json!({
                            "name": row.name,
                            "status": row.status,
                            "restarts": row.restarts,
                        })
                    })
                    .collect();
                serde_json::json!({ "state": reply.state, "subsystems": rows }).to_string()
            } else {
                use std::fmt::Write;
                let mut text = crate::output::escape(&reply.state);
                for row in &reply.subsystems {
                    let _ = write!(
                        text,
                        "\n{}  {}  restarts={}",
                        crate::output::escape(&row.name),
                        crate::output::escape(&row.status),
                        row.restarts
                    );
                }
                text
            }
        }
        Request::ConfigShow => {
            if json {
                serde_json::json!({ "config": reply.config_text }).to_string()
            } else {
                sanitize_multiline(reply.config_text.trim_end_matches('\n'))
            }
        }
        Request::Unlock { .. } | Request::SetTamperLevel { .. } | Request::CollectDiagnostics => {
            if json {
                serde_json::json!({ "detail": reply.detail }).to_string()
            } else {
                crate::output::escape(&reply.detail)
            }
        }
        req if req.uses_json_payload() => render_json_payload(&reply.payload_json, json),
        _ => crate::output::escape(&reply.detail),
    }
}

/// Renders a JSON reply payload either verbatim (pretty JSON) or as a clean
/// human-readable key/value table.
pub fn render_json_payload(payload_json: &str, json: bool) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(payload_json) else {
        return crate::output::escape(payload_json);
    };
    if json {
        return serde_json::to_string_pretty(&value).unwrap_or_else(|_| payload_json.to_owned());
    }
    let Some(map) = value.as_object() else {
        return crate::output::escape(payload_json);
    };
    use std::fmt::Write as _;
    let mut out = String::new();
    for (k, v) in map {
        if !out.is_empty() {
            out.push('\n');
        }
        let safe_k = crate::output::escape(k);
        match v {
            serde_json::Value::String(s) => {
                let _ = write!(out, "{safe_k:<18} {}", crate::output::escape(s));
            }
            serde_json::Value::Null => {
                let _ = write!(out, "{safe_k:<18} -");
            }
            serde_json::Value::Bool(b) => {
                let _ = write!(out, "{safe_k:<18} {b}");
            }
            serde_json::Value::Number(n) => {
                let _ = write!(out, "{safe_k:<18} {n}");
            }
            other => {
                let _ = write!(
                    out,
                    "{safe_k:<18} {}",
                    crate::output::escape(&other.to_string())
                );
            }
        }
    }
    out
}

#[cfg(any(windows, test))]
async fn query<F: Future<Output = std::io::Result<Reply>>>(
    request: &Request,
    mut once: impl FnMut() -> F,
) -> std::io::Result<Reply> {
    use std::io::{Error, ErrorKind};
    let mut reply = once().await?;
    if request.requires_signed_caller() && reply.outcome == Outcome::Reconnect as i32 {
        reply = once().await?;
    }
    match Outcome::try_from(reply.outcome) {
        Ok(Outcome::Ok) => Ok(reply),
        Ok(Outcome::Denied) => Err(Error::new(
            ErrorKind::PermissionDenied,
            "diagnostic request denied by the service",
        )),
        Ok(Outcome::Unavailable) => Err(Error::other("live service report unavailable")),
        Ok(Outcome::UnsupportedVersion) => Err(Error::new(
            ErrorKind::Unsupported,
            "local IPC protocol version mismatch",
        )),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

#[cfg(windows)]
fn live(request: &Request) -> std::io::Result<Reply> {
    use palisade_fileid::win::{pipe::PipeServerProcess, trust::signed_image};
    use palisade_proto::local::PIPE;
    use std::{
        fs::File,
        io::{Error, ErrorKind},
        os::windows::fs::OpenOptionsExt,
        time::Duration,
    };
    use windows_service::{
        service::{ServiceAccess, ServiceState, ServiceType},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(Error::other)?;
    let service = scm
        .open_service("PalisadeAgent", ServiceAccess::QUERY_STATUS)
        .map_err(Error::other)?;
    let running_pid = || {
        let status = service.query_status().map_err(Error::other)?;
        status
            .process_id
            .filter(|pid| {
                *pid != 0
                    && status.current_state == ServiceState::Running
                    && status.service_type == ServiceType::OWN_PROCESS
            })
            .ok_or_else(|| Error::other("PalisadeAgent is not running in its own process"))
    };
    let pid = running_pid()?;
    let at = |stage: &'static str| {
        move |error: Error| Error::new(error.kind(), format!("{stage}: {error}"))
    };
    let process =
        PipeServerProcess::open(pid).map_err(at("open service process for identity check"))?;
    let path = process
        .image_path()
        .map_err(at("query service executable path"))?;
    let unverified = || {
        Error::new(
            ErrorKind::PermissionDenied,
            "could not verify the signed Palisade service",
        )
    };
    if !path
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("palisade-agent.exe"))
    {
        return Err(unverified());
    }
    // A read-only share pins both files for this call. Measure before opening
    // the pipe so PE verification cannot consume the service's exchange timeout.
    let pin = |path| {
        File::options()
            .read(true)
            .share_mode(1 /* FILE_SHARE_READ */)
            .open(path)
    };
    let cli = pin(std::env::current_exe()?).map_err(at("open CLI executable"))?;
    let image = pin(path).map_err(at("open service executable"))?;
    let key = |file: &File| {
        signed_image(file, true)
            .map(|image| image.signer_spki)
            .ok_or_else(unverified)
    };
    if key(&cli)? != key(&image)? {
        return Err(unverified());
    }

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(
                Duration::from_secs(5),
                query(request, || async {
                    let mut pipe = loop {
                        match process.connect(PIPE) {
                            // All instances busy. Only this transient open error is retried.
                            Err(error) if error.raw_os_error() == Some(231) => {
                                tokio::time::sleep(Duration::from_millis(25)).await
                            }
                            result => break result?,
                        }
                    };
                    if running_pid()? != pid {
                        return Err(unverified());
                    }
                    exchange(&mut pipe, request).await
                }),
            )
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "local diagnostics timed out"))?
        })
}

/// Runs `request` over the live Windows local IPC pipe (`\\.\pipe\palisade.agent.v1`).
#[cfg(windows)]
pub fn run(request: Request, json: bool) -> ExitCode {
    match live(&request).and_then(|reply| {
        let code = reply_exit_code(&request, &reply)?;
        println!("{}", render(&request, &reply, json));
        Ok(code)
    }) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Live agent diagnostics failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(any(windows, test))]
fn reply_exit_code(request: &Request, reply: &Reply) -> std::io::Result<ExitCode> {
    #[derive(serde::Deserialize)]
    struct SelftestResult {
        exit_code: u8,
    }
    if !matches!(request, Request::Selftest) {
        return Ok(ExitCode::SUCCESS);
    }
    let report: SelftestResult = serde_json::from_str(&reply.payload_json)?;
    match report.exit_code {
        code @ (0 | 1 | 3) => Ok(ExitCode::from(code)),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid self-test exit code",
        )),
    }
}

/// Live IPC is Windows-only; offline fallbacks are handled by the caller when applicable.
#[cfg(not(windows))]
pub fn run(_: Request, _: bool) -> ExitCode {
    eprintln!("Live agent diagnostics require the local Windows service.");
    ExitCode::FAILURE
}

/// Prints version information locally when offline / non-Windows.
pub fn run_version_offline(json: bool) -> ExitCode {
    let payload = serde_json::json!({
        "cli": env!("CARGO_PKG_VERSION"),
        "ipc_protocol": palisade_proto::local::PROTOCOL_VERSION,
        "event_schema": palisade_proto::events::CURRENT.to_string(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    });
    println!("{}", render_json_payload(&payload.to_string(), json));
    ExitCode::SUCCESS
}

/// Runs local file identity inspection as offline fallback for `pal agent identity <path>`.
pub fn run_identity_offline(path: &Path, json: bool) -> ExitCode {
    let ctx = palisade_fileid::identity::IdentityContext::untrusted(0);
    match palisade_fileid::identity::identify(path, palisade_fileid::identity::Tiers::ALL, &ctx) {
        Ok(id) => match serde_json::to_string(&id) {
            Ok(raw) => {
                println!("{}", render_json_payload(&raw, json));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Cannot serialise file identity: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("Cannot inspect {}: {e}", path.display());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::local::{PROTOCOL_VERSION, Row};
    use std::{future::ready, io::ErrorKind};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn status() -> Reply {
        Reply {
            outcome: Outcome::Ok as i32,
            state: "degraded".into(),
            subsystems: Vec::new(),
            version: PROTOCOL_VERSION,
            ..Reply::default()
        }
    }

    fn details() -> Reply {
        Reply {
            subsystems: vec![Row {
                name: "event-pipeline".into(),
                status: "warn".into(),
                restarts: 2,
            }],
            ..status()
        }
    }

    #[test]
    fn live_selftest_returns_the_reported_check_result() {
        for code in [0_u8, 1, 3] {
            let reply = Reply::json_ok(serde_json::json!({ "exit_code": code }).to_string());
            assert_eq!(
                reply_exit_code(&Request::Selftest, &reply).unwrap(),
                ExitCode::from(code)
            );
        }
        for invalid in ["{}", r#"{"exit_code":2}"#, r#"{"exit_code":"0"}"#] {
            assert!(reply_exit_code(&Request::Selftest, &Reply::json_ok(invalid.into())).is_err());
        }
        assert_eq!(
            reply_exit_code(&Request::Status, &status()).unwrap(),
            ExitCode::SUCCESS
        );
    }

    #[tokio::test]
    async fn canonical_wire_reads_only_requested_public_fields() {
        let (mut client, mut service) = tokio::io::duplex(256);
        let response = details();
        let expected_req = Request::Subsystems.encode_frame().unwrap();
        let server = async {
            let mut frame = vec![0; expected_req.len()];
            service.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, expected_req);
            let payload = response.payload().unwrap();
            service
                .write_u32_le(u32::try_from(payload.len()).unwrap())
                .await
                .unwrap();
            service.write_all(&payload).await.unwrap();
        };
        let (reply, ()) = tokio::join!(exchange(&mut client, &Request::Subsystems), server);
        let reply = reply.unwrap();
        assert_eq!(reply, response);
        let json: serde_json::Value =
            serde_json::from_str(&render(&Request::Subsystems, &reply, true)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"state":"degraded","subsystems":[{"name":"event-pipeline","status":"warn","restarts":2}]})
        );
        assert_eq!(
            render(&Request::Status, &status(), true),
            r#"{"state":"degraded"}"#
        );
        assert_eq!(
            render(&Request::Subsystems, &reply, false),
            "degraded\nevent-pipeline  warn  restarts=2"
        );
        assert!(Reply::from_payload(&response.payload().unwrap(), &Request::Status).is_none());
    }

    #[tokio::test]
    async fn json_payload_admin_verbs_round_trip_and_render() {
        let (mut client, mut service) = tokio::io::duplex(512);
        let req = Request::CommsStatus;
        let response =
            Reply::json_ok(r#"{"endpoint":"https://srv:8443","push_connected":true}"#.into());
        let expected_req = req.encode_frame().unwrap();
        let server = async {
            let mut frame = vec![0; expected_req.len()];
            service.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, expected_req);
            let out = response.encode_frame().unwrap();
            service.write_all(&out).await.unwrap();
        };
        let (reply, ()) = tokio::join!(exchange(&mut client, &req), server);
        let reply = reply.unwrap();
        assert_eq!(reply, response);
        let table = render(&req, &reply, false);
        assert!(table.contains("endpoint"));
        assert!(table.contains("https://srv:8443"));
        let json_out = render(&req, &reply, true);
        assert!(json_out.contains("\"push_connected\": true"));
    }

    #[tokio::test]
    async fn refuses_oversize_and_truncated_frames() {
        for length in [0, 65537, u32::MAX, 2] {
            let (mut client, mut service) = tokio::io::duplex(64);
            service.write_u32_le(length).await.unwrap();
            service.shutdown().await.unwrap();
            let error = exchange(&mut client, &Request::Status).await.unwrap_err();
            assert_eq!(
                error.kind(),
                if length == 2 {
                    ErrorKind::UnexpectedEof
                } else {
                    ErrorKind::InvalidData
                }
            );
        }
    }

    #[test]
    fn prior_to_display_rejects_error_details_unknown_fields_and_free_text() {
        let mut denied = details();
        denied.outcome = Outcome::Denied as i32;
        let mut bad_state = status();
        bad_state.state = "redacted reason".into();
        let mut bad_name = details();
        bad_name.subsystems[0].name = "private/path".into();
        let mut unknown_field = status().payload().unwrap();
        unknown_field.extend_from_slice(&[0x78, 0x01]);
        for payload in [
            denied.payload().unwrap(),
            bad_state.payload().unwrap(),
            bad_name.payload().unwrap(),
            unknown_field,
        ] {
            assert!(Reply::from_payload(&payload, &Request::Subsystems).is_none());
        }
    }

    #[tokio::test]
    async fn reconnect_once_only_for_authorized_privileged_challenge() {
        use Outcome::{Denied, Ok as Success, Reconnect};
        for (request, outcomes, succeeds) in [
            (Request::Status, vec![Reconnect], false),
            (Request::Subsystems, vec![Denied], false),
            (Request::Subsystems, vec![Reconnect, Reconnect], false),
            (Request::Subsystems, vec![Reconnect, Success], true),
            (Request::ConfigShow, vec![Reconnect, Success], true),
            (Request::Version, vec![Reconnect, Success], true),
        ] {
            let mut remaining = outcomes.into_iter();
            let result = query(&request, || {
                ready(Ok(Reply {
                    outcome: remaining.next().expect("extra attempt") as i32,
                    version: PROTOCOL_VERSION,
                    ..Reply::default()
                }))
            })
            .await;
            assert_eq!(result.is_ok(), succeeds);
            assert!(remaining.next().is_none());
        }
    }

    /// A new, owner-only directory. Creating it fails if anything, such as a
    /// planted symlink, already has its name.
    fn private_temp_dir() -> std::path::PathBuf {
        let id = crate::mgmt::client::random_hex(16).unwrap();
        let dir = std::env::temp_dir().join(format!("pal-diag-secret-{id}"));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(&dir).unwrap();
        dir
    }

    #[test]
    fn secret_file_rejects_oversized_and_table_escapes_ansi() {
        let dir = private_temp_dir();
        let big = dir.join("oversize.secret");
        std::fs::write(&big, "a".repeat(4097)).unwrap();
        let err = read_secret_file(&big).unwrap_err();
        assert!(err.contains("4096"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);

        let table = render_json_payload(r#"{"note":"ok \u001b[31mred\u001b[0m"}"#, false);
        assert!(!table.contains('\x1b'), "raw ESC leaked: {table:?}");
        assert!(table.contains("\\u{1b}"));
    }
}
