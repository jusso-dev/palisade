//! [`ProcessInfo`] through the OS.

use palisade_core::platform::{PlatformError, ProcessInfo, ProcessKey, ProcessRecord, Result};

use super::os_error;
use crate::ffi::Process;
use crate::platform::nt::{self, Record};

/// Process queries through the OS.
///
/// Each query opens the process once and reads everything through that
/// handle. An open handle keeps the process object, and so its ID, from
/// being reused, so the creation time, parent, image path and command line
/// all describe the same process. A process that has exited is
/// [`ErrorKind::NotFound`], even while something still holds a handle to
/// it.
///
/// The command line is `None` when the OS refuses it (a protected
/// process); every other field must be read, or the query fails.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsProcesses;

/// Process diagnostics honor the installed policy's command-line capture setting.
pub(crate) struct DiagnosticProcesses {
    pub(crate) command_line: bool,
}

/// Opens `pid`, if it is still running.
pub(super) fn open_running(pid: u32) -> Result<Process> {
    let process = Process::open(pid).map_err(|e| os_error(&e, "open process"))?;
    if process
        .has_exited()
        .map_err(|e| os_error(&e, "process state"))?
    {
        return Err(PlatformError::not_found(format!(
            "process {pid} has exited"
        )));
    }
    Ok(process)
}

/// The key of the open `process`, whose ID is `pid`.
pub(super) fn key_of(process: &Process, pid: u32) -> Result<ProcessKey> {
    let created = process
        .creation_time()
        .map_err(|e| os_error(&e, "process creation time"))?;
    Ok(ProcessKey {
        pid,
        created: nt::filetime_to_utc(created),
    })
}

/// Opens the process `key`: running, and created at `key.created`.
pub(super) fn open_key(key: ProcessKey) -> Result<Process> {
    let process = open_running(key.pid)?;
    if key_of(&process, key.pid)? != key {
        return Err(PlatformError::not_found(format!(
            "process {} is now a different process",
            key.pid
        )));
    }
    Ok(process)
}

/// Reads the record of the open `process`, then checks on the same handle
/// that it is still running: a process that exited while it was read is
/// [`ErrorKind::NotFound`](palisade_core::platform::ErrorKind::NotFound),
/// whether the reads succeeded or failed.
fn record(process: &Process, key: ProcessKey, command_line: bool) -> Result<ProcessRecord> {
    let read = read_record(process, key, command_line);
    if process
        .has_exited()
        .map_err(|e| os_error(&e, "process state"))?
    {
        return Err(PlatformError::not_found(format!(
            "process {} exited while it was read",
            key.pid
        )));
    }
    read
}

fn read_record(process: &Process, key: ProcessKey, command_line: bool) -> Result<ProcessRecord> {
    let basic = process
        .basic_information()
        .map_err(|e| os_error(&e, "process basic information"))?;
    let basic_rec = Record::new(&basic.bytes, basic.base);
    let parent_pid = nt::parent_pid(basic_rec)?;
    let peb = nt::peb_base_address(basic_rec).ok().flatten();
    let image_path = process
        .image_path()
        .map_err(|e| os_error(&e, "process image path"))?;
    // Only the command line may be missing: protected processes refuse it.
    let command_line = if command_line {
        match process.command_line() {
            Ok(raw) => Some(nt::unicode_string(
                Record::new(&raw.bytes, raw.base),
                "command line",
            )?),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => None,
            Err(e) => return Err(os_error(&e, "process command line")),
        }
    } else {
        None
    };
    let machine = process
        .machines()
        .and_then(|(guest, native)| nt::process_machine(guest, native));
    let cwd = peb
        .filter(|_| machine.is_none_or(|m| !m.emulated))
        .and_then(|addr| {
            let created = process.creation_time().ok()?;
            Process::current_directory(key.pid, created, addr)
        });
    let (is_packaged, package_full_name) = match process.package_full_name() {
        Ok(Some(name)) => (Some(true), Some(name)),
        Ok(None) => (Some(false), None),
        Err(_) => (None, None),
    };
    let protection = process
        .protection()
        .ok()
        .and_then(|byte| nt::process_protection(byte).ok());
    Ok(ProcessRecord {
        key,
        machine,
        parent_pid,
        image_path,
        command_line,
        cwd,
        is_packaged,
        package_full_name,
        protection,
    })
}

impl ProcessInfo for WindowsProcesses {
    fn by_pid(&self, pid: u32) -> Result<ProcessRecord> {
        DiagnosticProcesses { command_line: true }.by_pid(pid)
    }

    fn get(&self, key: ProcessKey) -> Result<ProcessRecord> {
        let process = open_key(key)?;
        record(&process, key, true)
    }
}

impl ProcessInfo for DiagnosticProcesses {
    fn by_pid(&self, pid: u32) -> Result<ProcessRecord> {
        let process = open_running(pid)?;
        let key = key_of(&process, pid)?;
        record(&process, key, self.command_line)
    }

    fn get(&self, key: ProcessKey) -> Result<ProcessRecord> {
        let process = open_key(key)?;
        record(&process, key, false)
    }
}
