//! The Windows transport: one request per connection to
//! `\\.\pipe\palisade.agent.v1`, bound to the running, signed agent service.
//!
//! Before each exchange the extension checks, as `pal` does, that the pipe's
//! server is the `PalisadeAgent` service process, that its image is
//! `palisade-agent.exe`, and that it is signed with the same key as this
//! binary. Replies are read with the length bounded to [`MAX_FRAME`] before
//! any buffer is allocated, and the whole exchange times out.

use std::{
    fs::File,
    io::{Error, ErrorKind},
    os::windows::fs::OpenOptionsExt,
    time::Duration,
};

use palisade_fileid::win::{pipe::PipeServerProcess, trust::signed_image};
use palisade_proto::local::{MAX_FRAME, PIPE};
use windows_service::{
    service::{ServiceAccess, ServiceState, ServiceType},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use crate::ipc::Transport;

/// The whole exchange, connection included, must finish within this.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// A verified connection target: the agent service process, pinned.
pub struct AgentPipe {
    process: PipeServerProcess,
    pid: u32,
    runtime: tokio::runtime::Runtime,
}

fn running_pid() -> std::io::Result<u32> {
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(Error::other)?;
    let service = scm
        .open_service("PalisadeAgent", ServiceAccess::QUERY_STATUS)
        .map_err(Error::other)?;
    let status = service.query_status().map_err(Error::other)?;
    status
        .process_id
        .filter(|pid| {
            *pid != 0
                && status.current_state == ServiceState::Running
                && status.service_type == ServiceType::OWN_PROCESS
        })
        .ok_or_else(|| Error::other("PalisadeAgent is not running in its own process"))
}

fn unverified() -> Error {
    Error::new(
        ErrorKind::PermissionDenied,
        "could not verify the signed Palisade service",
    )
}

impl AgentPipe {
    /// Finds and verifies the running agent service.
    ///
    /// # Errors
    ///
    /// The service is not running, or its image is not `palisade-agent.exe`
    /// signed with this binary's key.
    pub fn open() -> std::io::Result<Self> {
        let pid = running_pid()?;
        let process = PipeServerProcess::open(pid)?;
        // Confirm SCM still reports the same PID after pinning the process
        // handle, closing the PID-reuse window between query and OpenProcess.
        if running_pid()? != pid {
            return Err(unverified());
        }
        let path = process.image_path()?;
        if !path
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("palisade-agent.exe"))
        {
            return Err(unverified());
        }
        // A read-only share pins both files while they are measured.
        let pin = |path| {
            File::options()
                .read(true)
                .share_mode(1 /* FILE_SHARE_READ */)
                .open(path)
        };
        let ours = pin(std::env::current_exe()?)?;
        let agent = pin(path)?;
        let key = |file: &File| {
            signed_image(file, true)
                .map(|image| image.signer_spki)
                .ok_or_else(unverified)
        };
        if key(&ours)? != key(&agent)? {
            return Err(unverified());
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self {
            process,
            pid,
            runtime,
        })
    }
}

impl Transport for AgentPipe {
    fn round_trip(&mut self, frame: &[u8]) -> std::io::Result<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let process = &self.process;
        let pid = self.pid;
        self.runtime.block_on(async {
            tokio::time::timeout(EXCHANGE_TIMEOUT, async {
                let mut pipe = loop {
                    match process.connect(PIPE) {
                        // All instances busy. Only this transient error is retried.
                        Err(error) if error.raw_os_error() == Some(231) => {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        result => break result?,
                    }
                };
                if running_pid()? != pid {
                    return Err(unverified());
                }
                pipe.write_all(frame).await?;
                let len = pipe.read_u32_le().await?;
                let len = usize::try_from(len).map_err(|_| Error::from(ErrorKind::InvalidData))?;
                if !(1..=MAX_FRAME).contains(&len) {
                    return Err(ErrorKind::InvalidData.into());
                }
                let mut reply = Vec::with_capacity(4 + len);
                reply.extend_from_slice(&u32::try_from(len).unwrap_or(0).to_le_bytes());
                reply.resize(4 + len, 0);
                pipe.read_exact(&mut reply[4..]).await?;
                Ok(reply)
            })
            .await
            .map_err(|_| Error::new(ErrorKind::TimedOut, "agent IPC timed out"))?
        })
    }
}
