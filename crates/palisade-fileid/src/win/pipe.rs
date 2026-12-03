//! Identity of a local named pipe's server, bound to open kernel handles.
#![allow(unsafe_code)]

use std::{
    ffi::OsString,
    fs::File,
    io,
    os::windows::{
        ffi::OsStringExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle},
    },
    path::PathBuf,
};

use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::{
    Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, READ_CONTROL,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
};

use crate::fsctx::{acl::SecurityDescriptor, sid::well_known};

/// Individual client rights for opening the pipe and reading its identity.
const CLIENT_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

fn valid_local_pipe_name(name: &str) -> bool {
    name.strip_prefix(r"\\.\pipe\").is_some_and(|tail| {
        tail.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    })
}

/// Keeps the SCM-reported process object alive across identity checks and reconnects.
pub struct PipeServerProcess {
    handle: OwnedHandle,
    pid: u32,
}

impl PipeServerProcess {
    /// Hold a query-only reference. The process ID cannot be recycled while held.
    pub fn open(pid: u32) -> io::Result<Self> {
        // SAFETY: query-only non-inheritable process handle; no pointer arguments.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OpenProcess returned one owned handle, now closed exactly once.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self { handle, pid })
    }

    /// Executable path reported by the pinned process, retaining native UTF-16.
    pub fn image_path(&self) -> io::Result<PathBuf> {
        let mut length = 32_768u32;
        let mut path = vec![0u16; length as usize];
        // SAFETY: handle stays open, path is writable for length UTF-16 units.
        if unsafe {
            QueryFullProcessImageNameW(
                self.handle.as_raw_handle(),
                0,
                path.as_mut_ptr(),
                &raw mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        path.truncate(length as usize);
        Ok(OsString::from_wide(&path).into())
    }

    /// Open an overlapped byte pipe locally, with identification-only QoS. Before
    /// returning a writable transport, verify its kernel-reported PID and SYSTEM owner.
    /// Must be called inside a Tokio I/O runtime.
    pub fn connect(&self, name: &str) -> io::Result<NamedPipeClient> {
        if !valid_local_pipe_name(name) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let file = File::options()
            .read(true)
            .write(true)
            .access_mode(CLIENT_ACCESS)
            .share_mode(0)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(name)
            .map_err(|error| {
                // Keep the native busy code for the caller's bounded retry.
                if error.raw_os_error() == Some(231) {
                    error
                } else {
                    io::Error::new(error.kind(), format!("open local diagnostic pipe: {error}"))
                }
            })?;
        let mut server_pid = 0;
        // SAFETY: live pipe handle and writable PID output. The handle remains open.
        if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &raw mut server_pid) } == 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("query pipe server PID: {error}"),
            ));
        }
        if server_pid != self.pid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let descriptor = super::security::read_descriptor(&file).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("read pipe security descriptor: {error}"),
            )
        })?;
        if SecurityDescriptor::from_self_relative(&descriptor)
            .ok()
            .and_then(|sd| sd.owner)
            != Some(well_known::LOCAL_SYSTEM)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: an open overlapped named pipe with unique ownership. Tokio
        // takes the handle even if registering it with the runtime fails.
        unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
    }
}

#[cfg(test)]
mod tests {
    use super::valid_local_pipe_name;

    #[test]
    fn accepts_local_versioned_endpoints_only() {
        for name in [r"\\.\pipe\palisade.agent.v1", r"\\.\pipe\test-agent"] {
            assert!(valid_local_pipe_name(name), "{name}");
        }
        for name in [
            r"\\server\pipe\palisade.agent.v1",
            r"\\.\pipe\",
            r"\\.\pipe\..",
            r"\\.\pipe\palisade..v1",
            r"\\.\pipe\palisade.",
            r"\\.\pipe\palisade\agent",
            r"\\.\pipe\palisade/agent",
        ] {
            assert!(!valid_local_pipe_name(name), "{name}");
        }
    }
}
