//! Kernel observations on a live server-side pipe. The brief impersonation
//! here never spans an await, disk access or application dispatch.

#![allow(unsafe_code)]

use std::{io, os::windows::io::AsRawHandle};
use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::{
    Security::{RevertToSelf, TOKEN_QUERY, TokenElevation, TokenSessionId, TokenUser},
    System::{
        Pipes::{
            GetNamedPipeClientProcessId, GetNamedPipeClientSessionId, ImpersonateNamedPipeClient,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

use super::{Process, Token};
use crate::platform::nt::{Record, token_user};

pub(crate) struct CallerToken {
    pub sid: String,
    pub system: bool,
    pub admin: bool,
}

fn sid(token: &Token) -> io::Result<String> {
    let record = token.information(TokenUser)?;
    token_user(Record::new(&record.bytes, record.base)).map_err(io::Error::other)
}

/// Revert on every exit, including unwinding. A thread that cannot revert
/// must never return to the worker pool under a client's identity.
struct Revert;
impl Drop for Revert {
    fn drop(&mut self) {
        // SAFETY: this guard is constructed and dropped on the impersonating thread.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// Pinned at accept, before the next listener can exist.
pub(crate) struct ClientProcess {
    process: Process,
    pub pid: u32,
    pub created: u64,
    pub image: String,
    session: u32,
}

// SAFETY: only a real OpenProcess handle is stored here. It has no thread
// affinity, queries are read-only, and Drop closes it after the last borrow.
unsafe impl Send for ClientProcess {}
// SAFETY: concurrent queries on a kernel process handle do not mutate the
// wrapper or transfer ownership. Impersonation stays on the calling thread.
unsafe impl Sync for ClientProcess {}

pub(crate) fn connect(pipe: &NamedPipeServer) -> io::Result<ClientProcess> {
    let handle = pipe.as_raw_handle();
    let mut pid = 0;
    let mut session = 0;
    // SAFETY: live connected pipe, distinct writable DWORDs.
    if unsafe {
        GetNamedPipeClientProcessId(handle, &raw mut pid) == 0
            || GetNamedPipeClientSessionId(handle, &raw mut session) == 0
    } {
        return Err(io::Error::last_os_error());
    }
    let process = Process::open(pid)?;
    Ok(ClientProcess {
        created: process.creation_time()?,
        image: process.image_name(windows_sys::Win32::System::Threading::PROCESS_NAME_NATIVE)?,
        process,
        pid,
        session,
    })
}

pub(crate) fn caller(pipe: &NamedPipeServer, client: &ClientProcess) -> io::Result<CallerToken> {
    let handle = pipe.as_raw_handle();
    let process = &client.process;
    let session = client.session;
    let primary = process.token()?;
    let (user, admin, effective_session) = {
        // SAFETY: a request was read on this live server-side pipe. No await
        // or foreign callback occurs before Revert drops.
        if unsafe { ImpersonateNamedPipeClient(handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = Revert;
        let mut token = std::ptr::null_mut();
        // SAFETY: current thread pseudo-handle, query-only, valid output.
        // OpenAsSelf lets identification-level callers be queried.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(token);
        (
            sid(&token)?,
            super::admin_membership(token.0)?,
            token.dword(TokenSessionId)?,
        )
    };
    if session != effective_session
        || session != primary.dword(TokenSessionId)?
        || user != sid(&primary)?
        || process.has_exited()?
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let system = user == "S-1-5-18";
    Ok(CallerToken {
        sid: user,
        system,
        admin: system || (admin && primary.dword(TokenElevation)? != 0),
    })
}

/// The same FILETIME units used for process creation times.
pub(crate) fn now() -> u64 {
    let mut time = windows_sys::Win32::Foundation::FILETIME::default();
    // SAFETY: a valid writable FILETIME, filled before returning.
    unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime(&raw mut time)
    };
    super::filetime_u64(time)
}
