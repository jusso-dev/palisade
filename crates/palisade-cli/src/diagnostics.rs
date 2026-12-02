//! Read-only operator diagnostics over `\\.\pipe\palisade.agent.v1`.
//! Keep caller authorization in the service.
use std::process::ExitCode;

use palisade_proto::local::Request;

#[cfg(any(windows, test))]
use palisade_proto::local::{MAX_FRAME, Outcome, Reply};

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
fn render(request: &Request, reply: &Reply, json: bool) -> String {
    match request {
        Request::Status => {
            if json {
                serde_json::json!({ "state": reply.state }).to_string()
            } else {
                reply.state.clone()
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
                let mut text = reply.state.clone();
                for row in &reply.subsystems {
                    let _ = write!(
                        text,
                        "\n{}  {}  restarts={}",
                        row.name, row.status, row.restarts
                    );
                }
                text
            }
        }
        Request::ConfigShow => {
            if json {
                serde_json::json!({ "config": reply.config_text }).to_string()
            } else {
                reply.config_text.trim_end_matches('\n').to_owned()
            }
        }
        Request::Unlock { .. } | Request::SetTamperLevel { .. } | Request::CollectDiagnostics => {
            if json {
                serde_json::json!({ "detail": reply.detail }).to_string()
            } else {
                reply.detail.clone()
            }
        }
    }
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
    let process = PipeServerProcess::open(pid)?;
    let path = process.image_path()?;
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
    let cli = pin(std::env::current_exe()?)?;
    let image = pin(path)?;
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

#[cfg(windows)]
pub fn run(request: Request, json: bool) -> ExitCode {
    match live(&request) {
        Ok(reply) => {
            println!("{}", render(&request, &reply, json));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Live agent diagnostics failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
pub fn run(_: Request, _: bool) -> ExitCode {
    eprintln!("Live agent diagnostics require the local Windows service.");
    ExitCode::FAILURE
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
}
