//! The process list and the drive-to-device map, for the process
//! monitor's startup snapshot and path normalisation (#59).

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE, HMODULE};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumProcessModulesEx, K32EnumProcesses, K32GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

/// The most process IDs [`process_ids`] returns.
const MAX_PROCESSES: usize = 1 << 20;
/// Maximum loaded module paths enumerated per process at startup (#59).
const MAX_MODULES: usize = 2048;

/// Owned Win32 handle, closed on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid process handle returned by `OpenProcess`
        // and closed exactly once on drop.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Enumerates the loaded module paths for a running process (#59 startup snapshot).
pub(crate) fn process_modules(pid: u32) -> io::Result<Vec<String>> {
    // SAFETY: `OpenProcess` is called with read-only query/VM-read access for
    // `pid`; the returned handle is checked for null and wrapped in `OwnedHandle`.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = OwnedHandle(raw);

    let mut cap = 256_usize;
    let modules = loop {
        let mut list: Vec<HMODULE> = vec![std::ptr::null_mut(); cap];
        let bytes_cap = u32::try_from(list.len() * size_of::<HMODULE>()).unwrap_or(u32::MAX);
        let mut needed = 0_u32;
        // SAFETY: `handle.0` is an open process handle with query and VM-read
        // rights; `list` is a live writable buffer of `bytes_cap` bytes; `needed`
        // is a live local the OS writes.
        let ok = unsafe {
            K32EnumProcessModulesEx(
                handle.0,
                list.as_mut_ptr(),
                bytes_cap,
                &raw mut needed,
                LIST_MODULES_ALL,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let needed_count = usize::try_from(needed).unwrap_or(0) / size_of::<HMODULE>();
        if needed_count <= list.len() || cap >= MAX_MODULES {
            list.truncate(needed_count.min(list.len()));
            break list;
        }
        cap = needed_count.min(MAX_MODULES);
    };

    let mut out = Vec::with_capacity(modules.len());
    let mut name_buf = vec![0_u16; 1024];
    let name_cap = u32::try_from(name_buf.len()).unwrap_or(0);
    for module in modules {
        // SAFETY: `handle.0` is open, `module` was returned by
        // `K32EnumProcessModulesEx` for this process, and `name_buf` is a live
        // writable UTF-16 buffer of `name_cap` units.
        let len =
            unsafe { K32GetModuleFileNameExW(handle.0, module, name_buf.as_mut_ptr(), name_cap) };
        if len > 0 {
            let n = usize::try_from(len).unwrap_or(0).min(name_buf.len());
            if let Ok(path) = String::from_utf16(&name_buf[..n])
                && !path.is_empty()
            {
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// The IDs of every running process.
pub(crate) fn process_ids() -> io::Result<Vec<u32>> {
    let mut len = 4096_usize;
    loop {
        let mut ids = vec![0_u32; len];
        let cap = u32::try_from(ids.len() * 4).unwrap_or(u32::MAX);
        let mut used = 0_u32;
        // SAFETY: `ids` is a live, writable buffer of `cap` bytes, the size
        // passed; `used` is a live local the OS writes.
        let ok = unsafe { K32EnumProcesses(ids.as_mut_ptr(), cap, &raw mut used) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let n = usize::try_from(used).unwrap_or(usize::MAX) / 4;
        // A full buffer may mean the list was cut: grow and ask again.
        if n < ids.len() {
            ids.truncate(n);
            return Ok(ids);
        }
        if len >= MAX_PROCESSES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "more processes than the limit",
            ));
        }
        len = (len * 4).min(MAX_PROCESSES);
    }
}

/// The NT device that drive `letter` maps to (for example
/// `\Device\HarddiskVolume3`), or `None` if the drive is not mapped.
pub(crate) fn drive_device(letter: char) -> Option<String> {
    let name: Vec<u16> = format!("{letter}:").encode_utf16().chain([0]).collect();
    let mut buf = vec![0_u16; 1024];
    let cap = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `name` is NUL-terminated; `buf` is a live, writable buffer of
    // `cap` UTF-16 units, the size passed.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), cap) };
    if n == 0 {
        return None;
    }
    // The result is a list of NUL-terminated strings; the first is the
    // current mapping.
    let first = buf.split(|&u| u == 0).next()?;
    String::from_utf16(first).ok().filter(|s| !s.is_empty())
}

/// Owned Service Control Manager handle, closed on drop.
struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` was opened by `OpenSCManagerW` and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// Reads a NUL-terminated UTF-16 string pointer from an OS-populated buffer,
/// bounded to `max_units`.
///
/// # Safety
///
/// `ptr` must be null or point to a readable, properly aligned NUL-terminated
/// UTF-16 buffer of at most `max_units` code units that stays live for the
/// duration of the call.
unsafe fn wide_ptr_to_string(ptr: *const u16, max_units: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0;
    while len < max_units {
        // SAFETY: caller guarantees `ptr` is readable up to the NUL terminator
        // within `max_units` code units.
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 {
        return None;
    }
    // SAFETY: `len` UTF-16 units before the NUL terminator are readable.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice).ok()
}

/// Enumerates active Windows services and returns a map of PID -> service name
/// (joined with `,` when a shared service host runs multiple services) (#59).
pub(crate) fn service_pid_map() -> io::Result<HashMap<u32, String>> {
    /// Maximum SCM enumeration buffer: 4 MiB.
    const MAX_SCM_BYTES: usize = 4 << 20;
    const MAX_SERVICE_NAME_UNITS: usize = 512;

    // SAFETY: local machine and default active database (nulls); enumerating
    // services is read-only.
    let raw = unsafe {
        OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let scm = ScHandle(raw);

    let mut map: HashMap<u32, String> = HashMap::new();
    let mut resume = 0_u32;
    let mut cap = 64 * 1024_usize;
    loop {
        let mut buf = vec![0_u64; cap.div_ceil(8)];
        let byte_cap = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
        let mut needed = 0_u32;
        let mut returned = 0_u32;
        // SAFETY: `scm.0` is an open SCM handle with enumerate rights; `buf` is
        // 8-byte aligned (sufficient for `ENUM_SERVICE_STATUS_PROCESSW`) and
        // `byte_cap` bytes long; `needed`, `returned` and `resume` are live locals.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                byte_cap,
                &raw mut needed,
                &raw mut returned,
                &raw mut resume,
                std::ptr::null(),
            )
        };
        let err = if ok == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        let more = err
            .as_ref()
            .is_some_and(|e| e.raw_os_error() == i32::try_from(ERROR_MORE_DATA).ok());
        if let Some(e) = err
            && !more
        {
            return Err(e);
        }
        let count = usize::try_from(returned).unwrap_or(0);
        let max_fit = (buf.len() * 8) / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        let count = count.min(max_fit);
        // SAFETY: the OS populated `count` `ENUM_SERVICE_STATUS_PROCESSW`
        // records at the start of `buf`, which is properly aligned and live.
        let entries = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count)
        };
        for entry in entries {
            let pid = entry.ServiceStatusProcess.dwProcessId;
            if pid == 0 {
                continue;
            }
            // SAFETY: `entry.lpServiceName` points into the live `buf` populated
            // by `EnumServicesStatusExW` with NUL-terminated UTF-16 strings.
            let name = unsafe { wide_ptr_to_string(entry.lpServiceName, MAX_SERVICE_NAME_UNITS) };
            if let Some(name) = name {
                map.entry(pid)
                    .and_modify(|existing| {
                        existing.push(',');
                        existing.push_str(&name);
                    })
                    .or_insert(name);
            }
        }
        if !more {
            break;
        }
        let next_cap = usize::try_from(needed)
            .unwrap_or(cap)
            .max(cap.saturating_mul(2));
        if next_cap > MAX_SCM_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "service enumeration exceeded buffer cap",
            ));
        }
        cap = next_cap;
    }
    Ok(map)
}
