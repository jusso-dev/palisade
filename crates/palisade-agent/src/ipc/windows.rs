//! SCM-hosted local diagnostics. All privileged evidence is observed by the service.

use palisade_proto::local::Outcome;
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io,
    os::windows::fs::OpenOptionsExt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::NamedPipeServer,
    task::JoinSet,
    time::timeout,
};
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

use super::{Caller, dispatch, empty};
use crate::{
    ffi::{pipe, security},
    policy_cache::builtin::signed_image,
    subsystem::{
        BoxFuture, Criticality, ReportSource, Subsystem, SubsystemContext, SubsystemError,
    },
};

/// Keep the verified installed CLI file immutable for the lifetime of the pin.
/// No client-selected path is opened or followed under the service identity.
struct CliPin {
    _file: File,
    native_name: String,
    locked_at: u64,
}

impl CliPin {
    fn load() -> Option<Self> {
        let service = std::env::current_exe().ok()?;
        let cli = service.with_file_name("pal.exe");
        let open = |path| {
            File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
                .ok()
        };
        let service = open(service)?;
        let file = open(cli)?;
        let locked_at = pipe::now();
        let (_, publisher) = signed_image(&service, true)?;
        let (_, signer) = signed_image(&file, true)?;
        let native_name = palisade_fileid::win::paths::native_name(&file).ok()?;
        (signer == publisher).then_some(Self {
            _file: file,
            native_name,
            locked_at,
        })
    }
}

// Two requests per 500 ms per authenticated SID, allowing an immediate reconnect.
// Refuse new identities if the bounded table is full.
#[derive(Default)]
struct RateLimit(Mutex<HashMap<String, (Instant, u8)>>);

impl RateLimit {
    fn admit(&self, sid: String) -> bool {
        let now = Instant::now();
        let Ok(mut entries) = self.0.lock() else {
            return false;
        };
        entries.retain(|_, (seen, _)| {
            now.saturating_duration_since(*seen) < Duration::from_millis(500)
        });
        if entries.len() >= 128 && !entries.contains_key(&sid) {
            return false;
        }
        let (_, count) = entries.entry(sid).or_insert((now, 0));
        if *count >= 2 {
            return false;
        }
        *count += 1;
        true
    }
}

async fn serve(
    mut server: NamedPipeServer,
    process: Arc<pipe::ClientProcess>,
    signed_cli: bool,
    predates_listener: bool,
    limits: Arc<RateLimit>,
    report: Option<ReportSource>,
) -> io::Result<()> {
    let Some(request) = super::read_request(&mut server).await? else {
        return Ok(());
    };
    let peer = pipe::caller(&server, &process)?;
    let reply = if limits.admit(peer.sid) {
        let caller = Caller {
            admin: peer.admin,
            signed_cli,
            predates_listener,
        };
        dispatch(request, &caller, || report.and_then(|r| r()))
    } else {
        empty(Outcome::Denied)
    };
    let data = reply.payload().ok_or(io::ErrorKind::InvalidData)?;
    let size = u32::try_from(data.len()).map_err(io::Error::other)?;
    server.write_u32_le(size).await?;
    server.write_all(&data).await?;
    // Overlapped writes may be buffered. Keep the instance alive until
    // the client consumes the frame and closes (or its deadline expires).
    let _ = server.read_u8().await;
    Ok(())
}

pub(crate) struct Diagnostics;

impl Subsystem for Diagnostics {
    fn name(&self) -> &'static str {
        "ipc"
    }
    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }
    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let err = |e| SubsystemError::new(format!("diagnostic pipe: {e}"));
            let mut listener = security::diagnostic_pipe(true).map_err(err)?;
            let pin = tokio::task::spawn_blocking(CliPin::load)
                .await
                .map_err(|_| SubsystemError::new("could not measure installed CLI"))?;
            let limits = Arc::new(RateLimit::default());
            let mut recent: VecDeque<Arc<pipe::ClientProcess>> = VecDeque::new();
            let mut clients = JoinSet::new();
            ctx.set_ready();
            loop {
                tokio::select! {
                    biased;
                    _ = ctx.stopped() => return Ok(()),
                    _ = clients.join_next(), if !clients.is_empty() => {}
                    result = listener.connect(), if clients.len() < 8 => {
                        // Take the observed process handle before creating the next
                        // listener. A handle retained across those two instances
                        // prevents PID reuse, even during a clock adjustment.
                        let peer = result.as_ref().ok().and_then(|()| pipe::connect(&listener).ok()).map(Arc::new);
                        let next = security::diagnostic_pipe(false).map_err(err)?;
                        let active = std::mem::replace(&mut listener, next);
                        if let Err(e) = result {
                            if matches!(e.raw_os_error(), Some(109 | 232 | 233)) { continue; }
                            return Err(err(e));
                        }
                        let Some(process) = peer else { continue };
                        let signed_cli = pin.as_ref().is_some_and(|p|
                            process.image == p.native_name && process.created > p.locked_at
                        );
                        let known = recent.iter().any(|p| p.pid == process.pid && p.created == process.created);
                        if signed_cli && !known {
                            if recent.len() == 8 { recent.pop_front(); }
                            recent.push_back(process.clone());
                        }
                        let handler = serve(active, process, signed_cli, known, limits.clone(), ctx.report_source());
                        clients.spawn(timeout(Duration::from_secs(3), handler));
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::local::Request;
    use std::io::{Read, Write};
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};

    #[tokio::test]
    async fn real_connected_peer_is_identified_and_unsigned_diagnostic_denied() {
        // Private per-test pipe. This exercises identification-level impersonation
        // without installing a service or requiring LocalSystem on a Windows runner.
        let name = format!(r"\\.\pipe\palisade-ipc-test-{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&name)
            .unwrap();
        let client = tokio::task::spawn_blocking(move || {
            let mut file = File::options()
                .access_mode(0x0010_0003)
                .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                .open(name)
                .unwrap();
            let frame = Request::Subsystems.encode();
            file.write_all(&u32::try_from(frame.len()).unwrap().to_le_bytes())
                .unwrap();
            file.write_all(&frame).unwrap();
            let mut header = [0; 4];
            file.read_exact(&mut header).unwrap();
            let len = u32::from_le_bytes(header) as usize;
            assert!(len <= palisade_proto::local::MAX_FRAME);
            let mut payload = vec![0; len];
            file.read_exact(&mut payload).unwrap();
            payload
        });
        server.connect().await.unwrap();
        let peer = pipe::connect(&server).unwrap();
        assert_eq!(peer.pid, std::process::id());
        assert!(peer.created > 0 && !peer.image.is_empty());
        // No approved CLI pin (unsigned development install). Use the same
        // authenticated dispatch, regardless of the test account's privilege.
        timeout(
            Duration::from_secs(5),
            serve(
                server,
                Arc::new(peer),
                false,
                false,
                Arc::new(RateLimit::default()),
                None,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            client.await.unwrap(),
            empty(Outcome::Denied).payload().unwrap()
        );
    }
}
