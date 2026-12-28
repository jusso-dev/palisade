//! Thin, safe wrappers over the Windows process, token, session and
//! local-group calls the agent's platform backends need (#29), the
//! durable rename of the policy cache (#61), and machine-scope DPAPI for
//! the policy cache's keys and anti-rollback record (#326). This is the
//! one place in the agent where those calls are made, so every `unsafe`
//! block is here, each with a `// SAFETY:` comment (ADR 0011).
//!
//! Each wrapper owns every buffer it hands to the OS and returns plain Rust
//! values or raw bytes. Variable-length records (token groups, the process
//! command line) are returned as bytes, with the address the OS wrote them
//! at, for the portable decoders in `platform::nt`, which are tested on
//! every OS. Nothing here interprets those records.
//!
//! Every owned handle is closed on drop. Pipe authorization briefly uses
//! the connected client's security context on the calling thread.

#![allow(unsafe_code)]

pub(crate) mod accounts;
pub(crate) mod cng;
pub(crate) mod etw;
pub(crate) mod eventlog;
pub(crate) mod network;
pub(crate) mod pipe;
pub(crate) mod proxy;
pub(crate) mod security;
pub(crate) mod snapshot;

/// Applies the device's Windows time zone and dynamic DST rules to a UTC instant.
pub(crate) fn local_weekday_hour(at: palisade_proto::events::Timestamp) -> Option<(u8, u8)> {
    use crate::platform::nt::FILETIME_UNIX_EPOCH;
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::Time::{
        DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation,
        SystemTimeToTzSpecificLocalTimeEx, TIME_ZONE_ID_INVALID,
    };

    // FILETIME counts 100 ns ticks since 1601-01-01 UTC.
    let ticks = u64::try_from(i128::from(at.unix_micros()) * 10 + FILETIME_UNIX_EPOCH).ok()?;
    let filetime = FILETIME {
        dwLowDateTime: u32::try_from(ticks & u64::from(u32::MAX)).ok()?,
        dwHighDateTime: u32::try_from(ticks >> 32).ok()?,
    };
    let mut zone = DYNAMIC_TIME_ZONE_INFORMATION::default();
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: each buffer is live and distinct. Each output is only used
    // after the producing call reports success.
    unsafe {
        if FileTimeToSystemTime(&filetime, &mut utc) == 0
            || GetDynamicTimeZoneInformation(&mut zone) == TIME_ZONE_ID_INVALID
            || SystemTimeToTzSpecificLocalTimeEx(&zone, &utc, &mut local) == 0
        {
            return None;
        }
    }
    // SYSTEMTIME weekdays start on Sunday.
    Some((
        ((local.wDayOfWeek + 6) % 7).try_into().ok()?,
        local.wHour.try_into().ok()?,
    ))
}

/// Broadcasts a generic file-retrieval notice to all active interactive sessions.
/// The notice omits paths, filenames and audit details on shared machines.
pub(crate) fn notify_file_upload() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::WTSSendMessageW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK};

    let Ok(sessions) = active_session_ids() else {
        return false;
    };
    let title: Vec<u16> = "Palisade file retrieval\0".encode_utf16().collect();
    let message: Vec<u16> =
        "Your administrator requested a file from this device. Palisade is sending it to your organisation for review.\0"
            .encode_utf16().collect();
    let mut delivered = !sessions.is_empty();
    for session in sessions {
        let mut response = 0;
        // SAFETY: both fixed strings are NUL-terminated UTF-16. Lengths in bytes
        // exclude their terminators. WTS accepts them and the writable response for this call.
        delivered &= unsafe {
            WTSSendMessageW(
                WTS_CURRENT_SERVER_HANDLE,
                session,
                title.as_ptr(),
                u32_len((title.len() - 1) * 2),
                message.as_ptr(),
                u32_len((message.len() - 1) * 2),
                MB_OK | MB_ICONINFORMATION,
                60,
                &mut response,
                0,
            ) != 0
        };
    }
    delivered
}

use std::io;

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, PROCESSINFOCLASS, ProcessBasicInformation,
    ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, FILETIME,
    HANDLE, HLOCAL, LocalFree, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW,
    STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestRoute2, GetIfEntry2, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH, NERR_Success, NetApiBufferFree,
    NetLocalGroupGetMembers,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, GetLengthSid, GetTokenInformation, LookupAccountNameW, LookupAccountSidW,
    SID_NAME_USE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTSClientAddress, WTSClientBuildNumber,
    WTSClientName, WTSClientProtocolType, WTSFreeMemory, WTSQuerySessionInformationW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
    WaitForSingleObject,
};

/// The largest record any query here grows its buffer to: 1 MiB. A larger
/// answer is an error, never an unbounded allocation.
const MAX_RECORD_BYTES: usize = 1 << 20;

/// The most members [`local_group_members`] returns.
pub(crate) const MAX_GROUP_MEMBERS: usize = 100_000;

/// A record the OS wrote: its bytes, and the address of the buffer they
/// were written to, so pointers inside the record can be turned into
/// offsets (`platform::nt::Record`).
pub(crate) struct RawRecord {
    pub(crate) bytes: Vec<u8>,
    pub(crate) base: usize,
}

/// A buffer of `bytes` bytes aligned for pointers, as every record here
/// needs.
fn aligned(bytes: usize) -> Vec<usize> {
    vec![0_usize; bytes.div_ceil(size_of::<usize>())]
}

/// The first `len` bytes of `words`, in memory order.
fn to_bytes(words: &[usize], len: usize) -> Vec<u8> {
    words
        .iter()
        .flat_map(|w| w.to_ne_bytes())
        .take(len)
        .collect()
}

fn u32_len(bytes: usize) -> u32 {
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

fn nt_error(status: NTSTATUS, what: &str) -> io::Error {
    if status == STATUS_ACCESS_DENIED {
        return io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{what}: access denied"),
        );
    }
    io::Error::other(format!("{what}: NTSTATUS {:#010x}", status.cast_unsigned()))
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

/// Resolve an issuing thread against the original event time. Hold its handle
/// across both queries and verify the owning process incarnation as well.
pub(crate) fn thread_owner_at(tid: u32, at: u64) -> Option<palisade_core::platform::ProcessKey> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::Threading::{
        GetProcessIdOfThread, GetThreadTimes, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
        THREAD_SYNCHRONIZE,
    };

    // SAFETY: scalar arguments; a successful call returns a new owned handle.
    let raw = unsafe {
        OpenThread(
            THREAD_QUERY_LIMITED_INFORMATION | THREAD_SYNCHRONIZE,
            0,
            tid,
        )
    };
    if raw.is_null() {
        return None;
    }
    // SAFETY: the non-null handle from OpenThread transfers to this sole owner.
    let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
    let handle = thread.as_raw_handle();
    // SAFETY: the handle has synchronization and limited query rights. Poll first,
    // so the exit FILETIME below is only used if the thread had already exited.
    let state = unsafe { WaitForSingleObject(handle, 0) };
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the thread handle is live; all four outputs are distinct and writable.
    if unsafe { GetThreadTimes(handle, created, exited, kernel, user) } == 0 {
        return None;
    }
    let born = filetime_u64(*created);
    if born == 0
        || born > at
        || !(state == WAIT_TIMEOUT || (state == WAIT_OBJECT_0 && at <= filetime_u64(*exited)))
    {
        return None;
    }
    // SAFETY: same live thread handle with limited query rights.
    let pid = unsafe { GetProcessIdOfThread(handle) };
    let process_born = Process::open(pid).ok()?.creation_time().ok()?;
    if process_born == 0 || process_born > born {
        return None;
    }
    Some(palisade_core::platform::ProcessKey {
        pid,
        created: crate::platform::nt::filetime_to_utc(process_born),
    })
}

/// The CPU time that the calling thread has used, in user and kernel mode.
pub(crate) fn thread_cpu_time() -> Option<std::time::Duration> {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};

    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the pseudo-handle of the calling thread is always valid and
    // needs no closing; all four outputs are distinct and writable.
    if unsafe { GetThreadTimes(GetCurrentThread(), created, exited, kernel, user) } == 0 {
        return None;
    }
    // FILETIME durations count 100 ns.
    let ticks = filetime_u64(*kernel).saturating_add(filetime_u64(*user));
    Some(std::time::Duration::from_nanos(ticks.saturating_mul(100)))
}

/// An open process handle, closed on drop. Holding it keeps the process
/// object alive, so its ID cannot be reused while the handle is open.
pub(crate) struct Process {
    handle: HANDLE,
    /// The pseudo-handle of the current process, which is never closed.
    pseudo: bool,
}

impl Process {
    /// Opens process `pid` with `PROCESS_QUERY_LIMITED_INFORMATION` and
    /// `SYNCHRONIZE`. A process ID with no process object fails with
    /// [`io::ErrorKind::NotFound`].
    pub(crate) fn open(pid: u32) -> io::Result<Self> {
        // SAFETY: plain values in, a new handle (or null) out; nothing is
        // borrowed.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            let e = io::Error::last_os_error();
            // The OS reports an unused process ID as an invalid parameter.
            if e.raw_os_error() == i32::try_from(ERROR_INVALID_PARAMETER).ok() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no process {pid}"),
                ));
            }
            return Err(e);
        }
        Ok(Self {
            handle,
            pseudo: false,
        })
    }

    /// The calling process.
    pub(crate) fn current() -> Self {
        Self {
            // SAFETY: no arguments; returns a pseudo-handle that needs no
            // closing and is valid for the life of the process.
            handle: unsafe { GetCurrentProcess() },
            pseudo: true,
        }
    }

    /// Whether the process has exited. A process object outlives its
    /// process while any handle to it is open.
    pub(crate) fn has_exited(&self) -> io::Result<bool> {
        // SAFETY: `self.handle` is an open process handle with
        // `SYNCHRONIZE`; a zero timeout only polls its state.
        match unsafe { WaitForSingleObject(self.handle, 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// The process machine and the native host machine. Resolve the WOW
    /// query at runtime so the agent can still load on Server 2016.
    pub(crate) fn machines(&self) -> Option<(u16, u16)> {
        use std::sync::OnceLock;
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_ARM64;
        use windows_sys::Win32::System::Threading::{
            GetProcessInformation, PROCESS_MACHINE_INFORMATION, ProcessMachineTypeInfo,
        };
        type Query = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> i32;
        static QUERY: OnceLock<Option<Query>> = OnceLock::new();
        let query = (*QUERY.get_or_init(|| {
            // SAFETY: kernel32 is already loaded for our process's lifetime.
            let module = unsafe { GetModuleHandleW(windows_sys::w!("kernel32.dll")) };
            if module.is_null() {
                return None;
            }
            // SAFETY: the NUL-terminated export name is valid for the entire call.
            let address = unsafe { GetProcAddress(module, c"IsWow64Process2".as_ptr().cast()) }?;
            // SAFETY: this named OS export has the documented BOOL(HANDLE,
            // USHORT*, USHORT*) system ABI, and its module cannot be unloaded.
            Some(unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Query>(address)
            })
        }))?;
        let mut process = 0;
        let mut native = 0;
        // SAFETY: this live handle has limited query rights. Both outputs
        // are distinct writable USHORTs read only after the API succeeds.
        let ok = unsafe { query(self.handle, &raw mut process, &raw mut native) };
        if ok == 0 {
            return None;
        }
        if process != 0 {
            return Some((process, native));
        }
        if native != IMAGE_FILE_MACHINE_ARM64 {
            return Some((native, native));
        }
        // x64 on Windows on Arm does not use WOW64. It and native ARM64
        // both return a zero guest machine. Query the process ABI directly.
        let mut info = PROCESS_MACHINE_INFORMATION::default();
        // SAFETY: this handle has limited query rights and the pointer and
        // size describe a live, writable PROCESS_MACHINE_INFORMATION.
        let ok = unsafe {
            GetProcessInformation(
                self.handle,
                ProcessMachineTypeInfo,
                (&raw mut info).cast(),
                u32_len(size_of_val(&info)),
            )
        };
        (ok != 0).then_some((info.ProcessMachine, native))
    }

    /// The creation time, as a `FILETIME` value.
    pub(crate) fn creation_time(&self) -> io::Result<u64> {
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: `self.handle` is an open process handle with
        // `PROCESS_QUERY_LIMITED_INFORMATION`; the four out pointers are
        // distinct, live, writable `FILETIME`s.
        let ok = unsafe {
            GetProcessTimes(
                self.handle,
                std::ptr::from_mut(created),
                std::ptr::from_mut(exited),
                std::ptr::from_mut(kernel),
                std::ptr::from_mut(user),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let [created, ..] = times;
        Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
    }

    /// The full Win32 path of the process's image.
    pub(crate) fn image_path(&self) -> io::Result<String> {
        self.image_name(0)
    }

    fn image_name(&self, flags: u32) -> io::Result<String> {
        let mut units = 512_usize;
        loop {
            let mut buf = vec![0_u16; units];
            let mut len = u32_len(buf.len());
            // SAFETY: `self.handle` is an open process handle with
            // `PROCESS_QUERY_LIMITED_INFORMATION`; `buf` is a live,
            // writable buffer of `len` UTF-16 units, the size passed, and
            // `len` a live local the OS updates.
            let ok = unsafe {
                QueryFullProcessImageNameW(self.handle, flags, buf.as_mut_ptr(), &raw mut len)
            };
            if ok != 0 {
                buf.truncate(usize::try_from(len).unwrap_or(0).min(buf.len()));
                return String::from_utf16(&buf).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "image path is not valid UTF-16")
                });
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != i32::try_from(ERROR_INSUFFICIENT_BUFFER).ok() {
                return Err(e);
            }
            // Grow within the cap: the last try is exactly
            // `MAX_RECORD_BYTES`, never more.
            let cap_units = MAX_RECORD_BYTES / 2;
            if units >= cap_units {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "image path is longer than the record limit",
                ));
            }
            units = units.saturating_mul(4).min(cap_units);
        }
    }

    /// `NtQueryInformationProcess` for `class`, into a buffer that grows
    /// from `initial` bytes while the OS says it is too small.
    fn query(&self, class: PROCESSINFOCLASS, initial: usize, what: &str) -> io::Result<RawRecord> {
        let mut bytes = initial;
        loop {
            let mut buf = aligned(bytes);
            let cap = buf.len() * size_of::<usize>();
            let mut needed = 0_u32;
            // SAFETY: `self.handle` is an open process handle with
            // `PROCESS_QUERY_LIMITED_INFORMATION`, which both classes used
            // here need; `buf` is a live, writable, pointer-aligned buffer
            // of `cap` bytes, the size passed; `needed` is a live local.
            let status = unsafe {
                NtQueryInformationProcess(
                    self.handle,
                    class,
                    buf.as_mut_ptr().cast(),
                    u32_len(cap),
                    &raw mut needed,
                )
            };
            if status >= 0 {
                let len = usize::try_from(needed).unwrap_or(cap).min(cap);
                let base = buf.as_ptr().addr();
                return Ok(RawRecord {
                    bytes: to_bytes(&buf, len),
                    base,
                });
            }
            let grow = matches!(
                status,
                STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW
            );
            let next = usize::try_from(needed).unwrap_or(usize::MAX).max(cap * 2);
            if !grow || next > MAX_RECORD_BYTES {
                return Err(nt_error(status, what));
            }
            bytes = next;
        }
    }

    /// The raw `PROCESS_BASIC_INFORMATION`.
    pub(crate) fn basic_information(&self) -> io::Result<RawRecord> {
        // Six pointer-sized fields.
        self.query(
            ProcessBasicInformation,
            6 * size_of::<usize>(),
            "ProcessBasicInformation",
        )
    }

    /// The raw `UNICODE_STRING` record of the command line, its buffer
    /// following it in the same record.
    pub(crate) fn command_line(&self) -> io::Result<RawRecord> {
        self.query(
            ProcessCommandLineInformation,
            1024,
            "ProcessCommandLineInformation",
        )
    }

    /// The `PS_PROTECTION` byte from `ProcessProtectionInformation` (class 61).
    pub(crate) fn protection(&self) -> io::Result<u8> {
        /// `ProcessProtectionInformation` (`PROCESSINFOCLASS = 61`).
        const PROCESS_PROTECTION_INFORMATION: PROCESSINFOCLASS = 61;
        let mut level = 0_u8;
        let mut needed = 0_u32;
        // SAFETY: `self.handle` is an open process handle with
        // `PROCESS_QUERY_LIMITED_INFORMATION`; `level` is a live writable byte
        // of size 1, and `needed` is a live local.
        let status = unsafe {
            NtQueryInformationProcess(
                self.handle,
                PROCESS_PROTECTION_INFORMATION,
                (&raw mut level).cast(),
                1,
                &raw mut needed,
            )
        };
        if status >= 0 {
            Ok(level)
        } else {
            Err(nt_error(status, "ProcessProtectionInformation"))
        }
    }

    /// The package full name via `GetPackageFullName`, resolved dynamically
    /// from `kernel32.dll` so older builds remain supported. Returns `Ok(None)`
    /// for unpackaged processes (`APPMODEL_ERROR_NO_PACKAGE`).
    pub(crate) fn package_full_name(&self) -> io::Result<Option<String>> {
        use std::sync::OnceLock;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

        /// `APPMODEL_ERROR_NO_PACKAGE` (15700).
        const APPMODEL_ERROR_NO_PACKAGE: u32 = 15700;
        /// Maximum package full name length in UTF-16 code units (including NUL).
        const MAX_PACKAGE_NAME_UNITS: usize = 512;

        type Query = unsafe extern "system" fn(HANDLE, *mut u32, *mut u16) -> u32;
        static QUERY: OnceLock<Option<Query>> = OnceLock::new();
        let Some(query) = *QUERY.get_or_init(|| {
            // SAFETY: `kernel32.dll` is always loaded in the current process.
            let module = unsafe { GetModuleHandleW(windows_sys::w!("kernel32.dll")) };
            if module.is_null() {
                return None;
            }
            // SAFETY: NUL-terminated ASCII export name valid for the call.
            let address = unsafe { GetProcAddress(module, c"GetPackageFullName".as_ptr().cast()) }?;
            // SAFETY: `GetPackageFullName` has the documented
            // `LONG(HANDLE, UINT32*, PWSTR)` system ABI and `kernel32.dll`
            // stays loaded for the process lifetime.
            Some(unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Query>(address)
            })
        }) else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "GetPackageFullName unavailable",
            ));
        };

        let mut len = 0_u32;
        // SAFETY: `self.handle` has `PROCESS_QUERY_LIMITED_INFORMATION`; a null
        // buffer with `len = 0` queries the required buffer length.
        let status = unsafe { query(self.handle, &raw mut len, std::ptr::null_mut()) };
        if status == APPMODEL_ERROR_NO_PACKAGE {
            return Ok(None);
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(i32::MAX),
            ));
        }
        let units = usize::try_from(len).unwrap_or(0);
        if units == 0 || units > MAX_PACKAGE_NAME_UNITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected package full name length",
            ));
        }
        let mut buf = vec![0_u16; units];
        // SAFETY: `buf` is a live writable buffer of `len` UTF-16 code units.
        let status = unsafe { query(self.handle, &raw mut len, buf.as_mut_ptr()) };
        if status == APPMODEL_ERROR_NO_PACKAGE {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(i32::MAX),
            ));
        }
        let used = usize::try_from(len).unwrap_or(buf.len()).min(buf.len());
        let slice = buf
            .get(..used)
            .unwrap_or(&[])
            .split(|&u| u == 0)
            .next()
            .unwrap_or(&[]);
        if slice.is_empty() {
            return Ok(None);
        }
        String::from_utf16(slice)
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-16 package name"))
    }

    /// Best-effort read of another process's current working directory from its
    /// PEB (`RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.DosPath`), bounded to
    /// 32 KiB. Requires `PROCESS_VM_READ` and matching native pointer width;
    /// returns `None` when access is denied, the process exited, or it runs
    /// under a different pointer width.
    pub(crate) fn current_directory(pid: u32, expected_created: u64, peb: usize) -> Option<String> {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::PROCESS_VM_READ;

        // `PEB.ProcessParameters` offset and `RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.DosPath`
        // (`UNICODE_STRING`) offset are fixed in the Windows ABI per pointer width.
        let (params_offset, cwd_offset) = match size_of::<usize>() {
            8 => (0x20_usize, 0x38_usize),
            4 => (0x10_usize, 0x24_usize),
            _ => return None,
        };
        const MAX_CWD_BYTES: usize = 32 * 1024;

        // SAFETY: plain integer arguments; handle is wrapped in `Process` and closed on drop.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_VM_READ,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return None;
        }
        let proc = Self {
            handle,
            pseudo: false,
        };
        if proc.has_exited().ok()? || proc.creation_time().ok()? != expected_created {
            return None;
        }
        let read_mem = |addr: usize, out: &mut [u8]| -> bool {
            let mut read = 0_usize;
            // SAFETY: `proc.handle` has `PROCESS_VM_READ`; `addr` is a remote
            // process address checked by the kernel; `out` is a live writable
            // slice of `out.len()` bytes and `read` is a live local.
            let ok = unsafe {
                ReadProcessMemory(
                    proc.handle,
                    addr as *const core::ffi::c_void,
                    out.as_mut_ptr().cast(),
                    out.len(),
                    &raw mut read,
                )
            };
            ok != 0 && read == out.len()
        };

        let mut params_bytes = [0_u8; size_of::<usize>()];
        if !read_mem(peb.checked_add(params_offset)?, &mut params_bytes) {
            return None;
        }
        let params_addr = usize::from_ne_bytes(params_bytes);
        if params_addr == 0 {
            return None;
        }
        // Read `UNICODE_STRING`: Length (u16), MaximumLength (u16), padding, Buffer (usize).
        let header_len = size_of::<usize>() * 2;
        let mut hdr = vec![0_u8; header_len];
        if !read_mem(params_addr.checked_add(cwd_offset)?, &mut hdr) {
            return None;
        }
        let byte_len = usize::from(u16::from_le_bytes([*hdr.first()?, *hdr.get(1)?]));
        if byte_len == 0 || byte_len % 2 != 0 || byte_len > MAX_CWD_BYTES {
            return None;
        }
        let mut ptr_bytes = [0_u8; size_of::<usize>()];
        ptr_bytes.copy_from_slice(hdr.get(size_of::<usize>()..header_len)?);
        let buf_addr = usize::from_ne_bytes(ptr_bytes);
        if buf_addr == 0 {
            return None;
        }
        let mut raw = vec![0_u8; byte_len];
        if !read_mem(buf_addr, &mut raw) {
            return None;
        }
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&u| u != 0)
            .collect();
        if units.is_empty() {
            return None;
        }
        String::from_utf16(&units).ok()
    }

    /// The process's primary token, opened for `TOKEN_QUERY`.
    pub(crate) fn token(&self) -> io::Result<Token> {
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: `self.handle` is an open process handle with
        // `PROCESS_QUERY_LIMITED_INFORMATION`, which opening the token
        // needs; `handle` is a live local the OS writes a new handle into.
        let ok = unsafe { OpenProcessToken(self.handle, TOKEN_QUERY, &raw mut handle) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Token(handle))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !self.pseudo {
            // SAFETY: `self.handle` was opened by `open`, is owned by this
            // value and is closed once, here.
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

/// An access token opened for `TOKEN_QUERY`, closed on drop.
pub(crate) struct Token(HANDLE);

impl Token {
    /// `GetTokenInformation` for a class whose record is one `DWORD`
    /// (`TokenSessionId`, `TokenElevationType`, `TokenElevation`). Some
    /// such classes accept only a buffer of exactly that size
    /// (`ERROR_BAD_LENGTH` otherwise).
    pub(crate) fn dword(&self, class: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
        let mut value = 0_u32;
        let mut needed = 0_u32;
        // SAFETY: `self.0` is an open token handle with `TOKEN_QUERY`;
        // `value` is a live, writable `u32` and its size is the length
        // passed; `needed` is a live local.
        let ok = unsafe {
            GetTokenInformation(
                self.0,
                class,
                (&raw mut value).cast(),
                u32_len(size_of::<u32>()),
                &raw mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if usize::try_from(needed).ok() != Some(size_of::<u32>()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "token record is not one DWORD",
            ));
        }
        Ok(value)
    }

    /// `GetTokenInformation` for `class`, as raw bytes.
    pub(crate) fn information(&self, class: TOKEN_INFORMATION_CLASS) -> io::Result<RawRecord> {
        let mut bytes = 256_usize;
        loop {
            let mut buf = aligned(bytes);
            let cap = buf.len() * size_of::<usize>();
            let mut needed = 0_u32;
            // SAFETY: `self.0` is an open token handle with `TOKEN_QUERY`;
            // `buf` is a live, writable, pointer-aligned buffer of `cap`
            // bytes, the size passed; `needed` is a live local.
            let ok = unsafe {
                GetTokenInformation(
                    self.0,
                    class,
                    buf.as_mut_ptr().cast(),
                    u32_len(cap),
                    &raw mut needed,
                )
            };
            if ok != 0 {
                let len = usize::try_from(needed).unwrap_or(cap).min(cap);
                let base = buf.as_ptr().addr();
                return Ok(RawRecord {
                    bytes: to_bytes(&buf, len),
                    base,
                });
            }
            let e = io::Error::last_os_error();
            let next = usize::try_from(needed).unwrap_or(usize::MAX).max(cap * 2);
            if e.raw_os_error() != i32::try_from(ERROR_INSUFFICIENT_BUFFER).ok()
                || next > MAX_RECORD_BYTES
            {
                return Err(e);
            }
            bytes = next;
        }
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: `self.0` was opened by `Process::token`, is owned by
        // this value and is closed once, here.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

/// The interface the OS routes a packet for `dest` through
/// (`GetBestRoute2`), and that interface's row (`GetIfEntry2`), joined by
/// the interface LUID the route names, so an index reused in between
/// cannot name another interface.
pub(crate) fn best_route(dest: std::net::IpAddr) -> crate::platform::connection::Route {
    use crate::platform::connection::{InterfaceRow, Route, route_from_status};
    let mut destination = SOCKADDR_INET::default();
    match dest {
        std::net::IpAddr::V4(a) => {
            destination.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(a.octets()),
                    },
                },
                ..SOCKADDR_IN::default()
            };
        }
        std::net::IpAddr::V6(a) => {
            destination.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: a.octets() },
                },
                ..SOCKADDR_IN6::default()
            };
        }
    }
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: `destination` is a live, initialised `SOCKADDR_INET` of the
    // address's family; no interface is named (a null LUID and index 0)
    // and no source address is given (null), as the API allows. `route`
    // and `source` are live, writable locals the OS fills; both are plain
    // integers, unions of integer arrays and booleans the OS writes as 0
    // or 1.
    let status = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &raw const destination,
            0,
            &raw mut route,
            &raw mut source,
        )
    };
    if let Some(route) = route_from_status(status) {
        return route;
    }
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: route.InterfaceLuid,
        ..MIB_IF_ROW2::default()
    };
    // SAFETY: `row` is a live, writable `MIB_IF_ROW2` with only
    // `InterfaceLuid` set, as the call requires (it reads the LUID when it
    // is non-zero); the OS fills the rest of the structure, which is plain
    // integers, arrays and GUIDs.
    if unsafe { GetIfEntry2(&raw mut row) } != 0 {
        return Route::Failed;
    }
    Route::Through(InterfaceRow {
        if_type: row.Type,
        physical_medium: row.PhysicalMediumType,
        tunnel_type: row.TunnelType,
        // `HardwareInterface` is bit 0 of the flags byte.
        hardware: row.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
        oper_status: row.OperStatus,
        media_connect_state: row.MediaConnectState,
    })
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// Interactive sessions on this machine, including connected RDS users.
fn active_session_ids() -> io::Result<Vec<u32>> {
    use windows_sys::Win32::System::RemoteDesktop::{WTSActive, WTSEnumerateSessionsW};

    let mut sessions = std::ptr::null_mut();
    let mut count = 0;
    // SAFETY: the local-server pseudo-handle and both writable out-parameters are valid.
    if unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut sessions, &mut count) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if sessions.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: after successful enumeration the OS owns count initialized session records.
    let rows = unsafe { std::slice::from_raw_parts(sessions, count as usize) };
    let ids = rows
        .iter()
        .filter(|r| r.SessionId != 0 && r.State == WTSActive)
        .map(|r| r.SessionId)
        .collect();
    // SAFETY: this releases the successful allocation once after its last use.
    unsafe { WTSFreeMemory(sessions.cast()) };
    Ok(ids)
}

/// Smallest idle time across active local/remote sessions. The service runs in
/// session zero, so its own last-input clock does not represent interactive users.
fn interactive_idle() -> Option<std::time::Duration> {
    use windows_sys::Win32::System::RemoteDesktop::{WTSINFOW, WTSSessionInfo};
    active_session_ids()
        .ok()?
        .into_iter()
        .filter_map(|id| {
            wts_data(id, WTSSessionInfo, size_of::<WTSINFOW>(), |bytes| {
                let timestamp = |offset| {
                    let raw = bytes.get(offset..offset + 8)?;
                    Some(i64::from_le_bytes(raw.try_into().ok()?))
                };
                let last = timestamp(std::mem::offset_of!(WTSINFOW, LastInputTime))?;
                let now = timestamp(std::mem::offset_of!(WTSINFOW, CurrentTime))?;
                if last <= 0 || last > now {
                    return None;
                }
                let ticks = u64::try_from(now - last).ok()?;
                Some(std::time::Duration::from_micros(ticks / 10))
            })
            .ok()
        })
        .min()
}

/// Decodes a bounded WTS result in the OS allocation before freeing it.
fn wts_data<T>(
    session_id: u32,
    class: WTS_INFO_CLASS,
    limit: usize,
    decode: impl FnOnce(&[u8]) -> Option<T>,
) -> io::Result<T> {
    let mut buf: *mut u16 = std::ptr::null_mut();
    let mut len = 0_u32;
    // SAFETY: on success the OS writes an allocated buffer and its byte count
    // into the two live output variables.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            class,
            &raw mut buf,
            &raw mut len,
        )
    };
    if ok == 0 || buf.is_null() {
        return Err(io::Error::last_os_error());
    }
    let size = len as usize;
    let result = if size <= limit {
        // SAFETY: a successful call returned a non-null allocation containing
        // this many bytes. A byte slice imposes no alignment requirement.
        decode(unsafe { std::slice::from_raw_parts(buf.cast::<u8>(), size) })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid WTS record"))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized WTS record",
        ))
    };
    // SAFETY: only the OS owns this successful allocation and this releases it once.
    unsafe { WTSFreeMemory(buf.cast()) };
    result
}

/// The client protocol of the session (0 console, 2 remote desktop).
pub(crate) fn session_protocol(session_id: u32) -> io::Result<u16> {
    wts_data(session_id, WTSClientProtocolType, 2, |bytes| {
        Some(u16::from_le_bytes(bytes.try_into().ok()?))
    })
}

/// Reads only the remote client's name, address and build exposed by WTS.
pub(crate) fn remote_session(session_id: u32) -> palisade_proto::events::TerminalSession {
    use crate::platform::nt::{client_address, client_name};
    use palisade_proto::events::{IpAddress, TerminalSession, TerminalSessionKind};
    TerminalSession {
        kind: TerminalSessionKind::RemoteDesktop,
        client_hostname: wts_data(session_id, WTSClientName, 514, client_name).ok(),
        client_ip: wts_data(session_id, WTSClientAddress, 24, client_address)
            .ok()
            .map(IpAddress),
        client_build: wts_data(session_id, WTSClientBuildNumber, 4, |bytes| {
            let build = u32::from_le_bytes(bytes.try_into().ok()?);
            (build != 0).then_some(build)
        })
        .ok(),
    }
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/// The binary SID and the `SID_NAME_USE` of the account `name` (such as
/// `BUILTIN\Administrators`), with `LookupAccountNameW` on the local
/// computer.
pub(crate) fn lookup_account_name(name: &str) -> io::Result<(Vec<u8>, i32)> {
    if name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "account name contains a NUL character",
        ));
    }
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // A SID is at most 68 bytes; 256 leaves room. `u32` words keep it
    // aligned as the OS's `SID` structure requires.
    let mut sid = [0_u32; 64];
    let mut sid_len = u32_len(size_of_val(&sid));
    let mut domain = [0_u16; 256];
    let mut domain_len = u32_len(domain.len());
    let mut use_: SID_NAME_USE = 0;
    // SAFETY: `wide` is a NUL-terminated UTF-16 name, alive for the call;
    // a null system name is the local computer. `sid` and `domain` are
    // live, writable buffers of `sid_len` bytes and `domain_len` UTF-16
    // units, the sizes passed, and the lengths and `use_` live locals.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wide.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut use_,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // On success the OS leaves `sid_len` as the buffer size, so the SID's
    // own length is read from it.
    // SAFETY: the call succeeded, so `sid` holds a valid SID, alive and
    // aligned for the call.
    let len = usize::try_from(unsafe { GetLengthSid(sid.as_mut_ptr().cast()) }).unwrap_or(0);
    if len == 0 || len > size_of_val(&sid) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad SID length"));
    }
    let bytes: Vec<u8> = sid.iter().flat_map(|w| w.to_ne_bytes()).take(len).collect();
    Ok((bytes, use_))
}

/// `ERROR_NONE_MAPPED`: no account has this SID (or name).
const NONE_MAPPED: i32 = 1332;

/// Keeps a binary SID DWORD-aligned for Win32.
fn aligned_sid(sid: &[u8]) -> Vec<u32> {
    let mut words = vec![0_u32; sid.len().div_ceil(4)];
    for (word, chunk) in words.iter_mut().zip(sid.chunks(4)) {
        let mut bytes = [0_u8; 4];
        if let Some(used) = bytes.get_mut(..chunk.len()) {
            used.copy_from_slice(chunk);
        }
        *word = u32::from_ne_bytes(bytes);
    }
    words
}

/// Checks the effective caller, including any restricting SIDs or
/// impersonation token, for local administrator diagnostic access.
pub(crate) fn has_admin_access() -> io::Result<bool> {
    admin_membership(std::ptr::null_mut())
}

// A null token selects the effective caller. Pipe authorization supplies the
// impersonation token explicitly so this can never fall back to LocalSystem.
fn admin_membership(token: HANDLE) -> io::Result<bool> {
    use palisade_fileid::fsctx::sid::well_known::{ADMINISTRATORS, LOCAL_SYSTEM};
    for sid in [ADMINISTRATORS, LOCAL_SYSTEM] {
        let mut words = aligned_sid(&sid.to_bytes());
        let mut member = 0;
        // SAFETY: token is null or a borrowed, live impersonation token. The
        // valid well-known SID is DWORD-aligned and alive throughout the
        // call, and the output is a writable BOOL.
        if unsafe { CheckTokenMembership(token, words.as_mut_ptr().cast(), &raw mut member) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if member != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The account name of `sid` (a binary SID), as `(domain, name)`, with
/// `LookupAccountSidW`. `Ok(None)` only when no account has the SID
/// (`ERROR_NONE_MAPPED`); any other failure, such as an unreachable domain
/// controller, is an error.
pub(crate) fn lookup_account_sid(sid: &[u8]) -> io::Result<Option<(String, String)>> {
    let mut words = aligned_sid(sid);
    let psid = words.as_mut_ptr().cast();
    let mut name = vec![0_u16; 256];
    let mut domain = vec![0_u16; 256];
    loop {
        let (mut nl, mut dl) = (u32_len(name.len()), u32_len(domain.len()));
        let mut use_: SID_NAME_USE = 0;
        // SAFETY: `psid` points at `words`, a binary SID (the caller's
        // bytes, from `Sid::to_bytes`), 4-byte aligned and alive for the
        // call; a null system name is the local computer. `name` and
        // `domain` are live, writable buffers of `nl` and `dl` UTF-16
        // units, the lengths passed, and the lengths and `use_` are live
        // locals.
        let ok = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                psid,
                name.as_mut_ptr(),
                &raw mut nl,
                domain.as_mut_ptr(),
                &raw mut dl,
                &raw mut use_,
            )
        };
        if ok != 0 {
            let text = |b: &[u16], n: u32| {
                let n = usize::try_from(n).unwrap_or(0).min(b.len());
                String::from_utf16(b.get(..n).unwrap_or_default()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "account name is not UTF-16")
                })
            };
            return Ok(Some((text(&domain, dl)?, text(&name, nl)?)));
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(NONE_MAPPED) => return Ok(None),
            Some(c) if c == i32::try_from(ERROR_INSUFFICIENT_BUFFER).unwrap_or(-1) => {
                let need = |n: u32, cur: usize| usize::try_from(n).unwrap_or(usize::MAX).max(cur);
                let (n, d) = (need(nl, name.len()), need(dl, domain.len()));
                if n > 4096 || d > 4096 || (n == name.len() && d == domain.len()) {
                    return Err(e);
                }
                name.resize(n, 0);
                domain.resize(d, 0);
            }
            _ => return Err(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Local groups
// ---------------------------------------------------------------------------

/// A buffer the network management API allocated, freed on drop.
struct NetBuffer(*mut u8);

impl Drop for NetBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `NetLocalGroupGetMembers`
            // and is freed once, here.
            let _ = unsafe { NetApiBufferFree(self.0.cast_const().cast()) };
        }
    }
}

/// Why [`local_group_members`] failed.
#[derive(Debug)]
pub(crate) enum MembersError {
    /// The group has more than [`MAX_GROUP_MEMBERS`] members. The
    /// enumeration was still run to its end.
    TooMany,
    /// The OS call failed, with the network management status as the OS
    /// error code (such as `NERR_GroupNotFound`).
    Os(io::Error),
}

/// The binary SIDs of the direct members of the local group `name` (its
/// name, without a domain), with `NetLocalGroupGetMembers`.
pub(crate) fn local_group_members(name: &str) -> Result<Vec<Vec<u8>>, MembersError> {
    if name.contains('\0') {
        return Err(MembersError::Os(io::Error::new(
            io::ErrorKind::InvalidInput,
            "group name contains a NUL character",
        )));
    }
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut members = Vec::new();
    let mut over_limit = false;
    let mut resume = 0_usize;
    loop {
        let mut buf = NetBuffer(std::ptr::null_mut());
        let (mut read, mut total) = (0_u32, 0_u32);
        // SAFETY: `wide` is a NUL-terminated UTF-16 name, alive for the
        // call; a null server name is the local computer. The OS writes a
        // buffer it allocates into `buf.0` (freed by `NetBuffer`), and the
        // counts and the resume handle into live locals.
        let status = unsafe {
            NetLocalGroupGetMembers(
                std::ptr::null(),
                wide.as_ptr(),
                0,
                &raw mut buf.0,
                MAX_PREFERRED_LENGTH,
                &raw mut read,
                &raw mut total,
                &raw mut resume,
            )
        };
        if status != NERR_Success && status != ERROR_MORE_DATA {
            return Err(MembersError::Os(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(i32::MAX),
            )));
        }
        let count = usize::try_from(read).unwrap_or(0);
        // Past the limit, stop copying but keep paging to the end: an
        // enumeration abandoned at `ERROR_MORE_DATA` can leak its RPC
        // connection. Each page is freed by `NetBuffer` as it drops.
        if !over_limit && !buf.0.is_null() && count > 0 {
            let entries: *const LOCALGROUP_MEMBERS_INFO_0 = buf.0.cast_const().cast();
            for i in 0..count {
                // SAFETY: the OS returned `read` contiguous, aligned
                // `LOCALGROUP_MEMBERS_INFO_0` entries at `buf.0`, alive
                // until `buf` is dropped; `i < read`.
                let psid = unsafe { entries.add(i).read() }.lgrmi0_sid;
                if psid.is_null() {
                    continue;
                }
                if members.len() == MAX_GROUP_MEMBERS {
                    // One more member would pass the limit: copy no more
                    // of this page, and keep paging only to free the rest.
                    over_limit = true;
                    members = Vec::new();
                    break;
                }
                // SAFETY: `psid` is a valid SID inside the OS's buffer,
                // alive until `buf` is dropped.
                let len = usize::try_from(unsafe { GetLengthSid(psid) }).unwrap_or(0);
                // SAFETY: a valid SID is `len` contiguous bytes at `psid`,
                // inside the OS's buffer; they are copied out at once.
                let sid =
                    unsafe { std::slice::from_raw_parts(psid.cast::<u8>().cast_const(), len) };
                members.push(sid.to_vec());
            }
        }
        if status == NERR_Success {
            return if over_limit {
                Err(MembersError::TooMany)
            } else {
                Ok(members)
            };
        }
        if count == 0 {
            return Err(MembersError::Os(io::Error::other(
                "the OS reported more members but returned none",
            )));
        }
    }
}

/// `path` as a NUL-terminated UTF-16 string.
fn wide_path(path: &std::path::Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a NUL character",
        ));
    }
    Ok(wide.into_iter().chain([0]).collect())
}

/// Waits for directory changes on a blocking thread. The callback receives
/// an initial notification, then changes or idle ticks until it returns false.
pub(crate) fn watch_directory(
    directory: &std::path::Path,
    mut keep_watching: impl FnMut(bool) -> bool,
) -> io::Result<()> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
    };
    struct Watch(HANDLE);
    impl Drop for Watch {
        fn drop(&mut self) {
            // SAFETY: this owns the live directory notification handle.
            unsafe { FindCloseChangeNotification(self.0) };
        }
    }
    let path = wide_path(directory)?;
    // SAFETY: path is NUL-terminated and valid for the call.
    let handle = unsafe {
        FindFirstChangeNotificationW(
            path.as_ptr(),
            0,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let watch = Watch(handle);
    let mut changed = true;
    while keep_watching(changed) {
        // SAFETY: watch owns this handle until the function returns.
        changed = match unsafe { WaitForSingleObject(watch.0, 1000) } {
            WAIT_TIMEOUT => false,
            WAIT_OBJECT_0 => {
                // SAFETY: the directory change handle has just signalled.
                if unsafe { FindNextChangeNotification(watch.0) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                true
            }
            _ => return Err(io::Error::last_os_error()),
        };
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn policy_watcher_signals_a_real_directory_write() {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        time::Duration,
    };
    let dir = std::env::temp_dir().join(format!("palisade-policy-watch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let stop = AtomicBool::new(false);
    let (send, changes) = mpsc::channel();
    std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            watch_directory(&dir, |changed| {
                if changed {
                    let _ = send.send(());
                }
                !stop.load(Ordering::Acquire)
            })
        });
        let ready = changes.recv_timeout(Duration::from_secs(10));
        let write = std::fs::write(dir.join("active"), b"fixture");
        let notified = changes.recv_timeout(Duration::from_secs(10));
        stop.store(true, Ordering::Release);
        watcher.join().unwrap().unwrap();
        ready.unwrap();
        write.unwrap();
        notified.unwrap();
    });
    std::fs::remove_dir_all(dir).unwrap();
}

/// Renames `from` over `to`, replacing it, and returns only once the rename
/// is on disk (`MOVEFILE_WRITE_THROUGH`), for the policy cache's atomic
/// activation (#61, ADR 0007 step 4).
pub(crate) fn replace_file_durably(from: &std::path::Path, to: &std::path::Path) -> io::Result<()> {
    let from = wide_path(from)?;
    let to = wide_path(to)?;
    // SAFETY: `from` and `to` are NUL-terminated UTF-16 paths with no
    // interior NUL, alive for the call. The flags are valid constants.
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DPAPI
// ---------------------------------------------------------------------------

/// The largest blob [`dpapi_protect`] and [`dpapi_unprotect`] take: 1 MiB.
/// The policy cache protects only keys and records, far below it.
const MAX_DPAPI_BYTES: usize = 1 << 20;

/// A blob over `data`, for input. `None` if it is over the limit.
fn blob_in(data: &[u8]) -> Option<CRYPT_INTEGER_BLOB> {
    if data.len() > MAX_DPAPI_BYTES {
        return None;
    }
    Some(CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).ok()?,
        // DPAPI only reads input blobs; the pointer is `*mut` in the API.
        pbData: data.as_ptr().cast_mut(),
    })
}

/// Copies an output blob the OS allocated into a `Vec`, wipes the OS buffer
/// before freeing it so unprotected key material does not linger in the heap,
/// then frees it.
fn take_blob(out: CRYPT_INTEGER_BLOB) -> io::Result<Vec<u8>> {
    use zeroize::Zeroize as _;
    if out.pbData.is_null() {
        return Err(io::Error::other("DPAPI returned no data"));
    }
    let len = usize::try_from(out.cbData).unwrap_or(usize::MAX);
    let copy = if len > MAX_DPAPI_BYTES {
        Err(io::Error::other("DPAPI returned an oversized blob"))
    } else {
        // SAFETY: on success DPAPI returns `cbData` readable/writable bytes at
        // `pbData`, which stay valid until `LocalFree` below.
        let slice = unsafe { std::slice::from_raw_parts_mut(out.pbData, len) };
        let vec = slice.to_vec();
        slice.zeroize();
        Ok(vec)
    };
    // SAFETY: `pbData` was allocated by DPAPI with `LocalAlloc` and is
    // freed exactly once, here, after the copy and wipe.
    let _ = unsafe { LocalFree(out.pbData.cast::<core::ffi::c_void>() as HLOCAL) };
    copy
}

/// Protects `data` with machine-scope DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`),
/// bound to `entropy`, with no UI. Any process on this machine running as
/// an account that can read the result can unprotect it, so the result
/// must itself be kept in SYSTEM-only storage (#220).
pub(crate) fn dpapi_protect(data: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let too_big = || io::Error::new(io::ErrorKind::InvalidInput, "DPAPI input over 1 MiB");
    let input = blob_in(data).ok_or_else(too_big)?;
    let entropy = blob_in(entropy).ok_or_else(too_big)?;
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: core::ptr::null_mut(),
    };
    // SAFETY: `input` and `entropy` point at live slices of the stated
    // length for the call, which only reads them. The description, the
    // reserved pointer and the prompt are null, which the API allows.
    // `out` is a valid place for the OS to write the new blob.
    let ok = unsafe {
        CryptProtectData(
            &raw const input,
            core::ptr::null(),
            &raw const entropy,
            core::ptr::null(),
            core::ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    take_blob(out)
}

/// Unprotects a blob from [`dpapi_protect`] with the same `entropy`. A blob
/// that was changed, made with other entropy, or on another machine fails.
pub(crate) fn dpapi_unprotect(data: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let too_big = || io::Error::new(io::ErrorKind::InvalidInput, "DPAPI input over 1 MiB");
    let input = blob_in(data).ok_or_else(too_big)?;
    let entropy = blob_in(entropy).ok_or_else(too_big)?;
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: core::ptr::null_mut(),
    };
    // SAFETY: as in `dpapi_protect`; the description out-pointer is null,
    // so the OS allocates no description.
    let ok = unsafe {
        CryptUnprotectData(
            &raw const input,
            core::ptr::null_mut(),
            &raw const entropy,
            core::ptr::null(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    take_blob(out)
}

// ---------------------------------------------------------------------------
// Resources (#65)
// ---------------------------------------------------------------------------

/// An anonymous Windows Job Object holding the agent process tree for
/// `JOB_OBJECT_CPU_RATE_CONTROL` hard-cap enforcement (#65). Closed on drop.
pub(crate) struct CpuCapJob(HANDLE);

// SAFETY: Win32 job object kernel handles are valid across any thread in the
// owning process; callers serialize mutations behind a `Mutex`.
unsafe impl Send for CpuCapJob {}

impl CpuCapJob {
    /// Creates an anonymous job object and assigns the current process to it.
    pub(crate) fn create_and_assign_current() -> io::Result<Self> {
        use windows_sys::Win32::System::JobObjects::{AssignProcessToJobObject, CreateJobObjectW};

        // SAFETY: null security attributes and null name create an anonymous
        // job object with default security descriptor owned by this process.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self(handle);
        // SAFETY: `job.0` is an open job object handle and `GetCurrentProcess`
        // returns the current-process pseudo-handle.
        let ok = unsafe { AssignProcessToJobObject(job.0, GetCurrentProcess()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    /// Sets `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP` to `cpu_bp` basis points
    /// (`1..=10_000`, where `100` is `1%`).
    pub(crate) fn set_cpu_hard_cap(&mut self, cpu_bp: u32) -> io::Result<()> {
        use windows_sys::Win32::System::JobObjects::{
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
            JobObjectCpuRateControlInformation, SetInformationJobObject,
        };

        let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: cpu_bp },
        };
        // SAFETY: `self.0` is a live job object handle; `info` is an
        // initialised `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION` whose exact byte
        // size is passed.
        let ok = unsafe {
            SetInformationJobObject(
                self.0,
                JobObjectCpuRateControlInformation,
                (&raw const info).cast(),
                u32_len(size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>()),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Clears `JOB_OBJECT_CPU_RATE_CONTROL` on this job object.
    pub(crate) fn clear_cpu_hard_cap(&mut self) -> io::Result<()> {
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
            JobObjectCpuRateControlInformation, SetInformationJobObject,
        };

        let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: 0,
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: 0 },
        };
        // SAFETY: `self.0` is a live job object handle; `info` is a valid
        // `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION` disabling rate control.
        let ok = unsafe {
            SetInformationJobObject(
                self.0,
                JobObjectCpuRateControlInformation,
                (&raw const info).cast(),
                u32_len(size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>()),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for CpuCapJob {
    fn drop(&mut self) {
        // SAFETY: `self.0` was created by `CreateJobObjectW` and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Reads `(on_battery, charge_pct)` from `GetSystemPowerStatus`.
pub(crate) fn battery_state() -> Option<(bool, Option<u8>)> {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

    let mut power = SYSTEM_POWER_STATUS::default();
    // SAFETY: `power` is a live, writable structure.
    if unsafe { GetSystemPowerStatus(&raw mut power) } == 0 {
        return None;
    }
    let on_battery = match power.ACLineStatus {
        0 => true,
        1 => false,
        _ => return None,
    };
    let charge = (power.BatteryLifePercent <= 100).then_some(power.BatteryLifePercent);
    Some((on_battery, charge))
}

/// Queries the interactive shell notification state via
/// `SHQueryUserNotificationState` (#65).
///
/// The shell answers for the caller's own session. Session 0, where services
/// run, has no shell, and Windows answers `QUNS_BUSY` there all the time. That
/// says nothing about any user, so a service gets `None`.
pub(crate) fn user_notification_state() -> Option<i32> {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::UI::Shell::SHQueryUserNotificationState;

    let mut session = 0_u32;
    // SAFETY: `session` is a live, writable `u32`.
    if unsafe { ProcessIdToSessionId(std::process::id(), &raw mut session) } == 0 || session == 0 {
        return None;
    }
    let mut state = 0_i32;
    // SAFETY: `state` is a live, writable `QUERY_USER_NOTIFICATION_STATE` (`i32`).
    let hr = unsafe { SHQueryUserNotificationState(&raw mut state) };
    (hr >= 0).then_some(state)
}

/// Time since last user input in the current session via `GetLastInputInfo`.
pub(crate) fn last_input_idle() -> Option<std::time::Duration> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    let mut info = LASTINPUTINFO {
        cbSize: u32_len(size_of::<LASTINPUTINFO>()),
        dwTime: 0,
    };
    // SAFETY: `info` is a live, writable `LASTINPUTINFO` with `cbSize` set.
    if unsafe { GetLastInputInfo(&raw mut info) } == 0 {
        return None;
    }
    // SAFETY: `GetTickCount` takes no arguments and returns 32-bit uptime ms.
    let now = unsafe { GetTickCount() };
    Some(std::time::Duration::from_millis(u64::from(
        now.wrapping_sub(info.dwTime),
    )))
}

/// Time since the most recent interactive input: checks active WTS sessions
/// first (works from Session 0), falling back to `GetLastInputInfo`.
pub(crate) fn user_idle() -> Option<std::time::Duration> {
    interactive_idle().or_else(last_input_idle)
}

/// What [`resource_sample`] read. `None` where a call failed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ResourceSample {
    pub(crate) agent_cpu_us: Option<u64>,
    pub(crate) system_cpu: Option<(u64, u64)>,
    pub(crate) memory_bytes: Option<u64>,
    pub(crate) free_disk_bytes: Option<u64>,
    pub(crate) battery_pct: Option<u8>,
    pub(crate) interactive_idle: Option<std::time::Duration>,
    pub(crate) presentation: Option<bool>,
}

fn filetime_u64(t: FILETIME) -> u64 {
    u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)
}

/// The agent's CPU time and memory, the system's CPU times, free space on
/// the volume holding `data_dir`, and the battery charge when on battery,
/// for the resource governor (#65).
pub(crate) fn resource_sample(data_dir: Option<&std::path::Path>) -> ResourceSample {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetSystemTimes;

    let mut out = ResourceSample {
        interactive_idle: user_idle(),
        presentation: user_notification_state()
            .and_then(crate::perf::signals::UserNotificationState::from_raw)
            .map(crate::perf::signals::UserNotificationState::is_presenting),
        ..Default::default()
    };
    // SAFETY: no arguments; returns a pseudo-handle that needs no closing.
    let me = unsafe { GetCurrentProcess() };
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: `me` is the current-process pseudo-handle, which has every
    // access right; the four out pointers are distinct, live, writable
    // `FILETIME`s.
    let ok = unsafe {
        GetProcessTimes(
            me,
            std::ptr::from_mut(created),
            std::ptr::from_mut(exited),
            std::ptr::from_mut(kernel),
            std::ptr::from_mut(user),
        )
    };
    if ok != 0 {
        let [_, _, kernel, user] = times;
        // 100 ns units to microseconds.
        out.agent_cpu_us = Some((filetime_u64(kernel) + filetime_u64(user)) / 10);
    }
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: u32_len(size_of::<PROCESS_MEMORY_COUNTERS>()),
        ..Default::default()
    };
    // SAFETY: `me` is the current-process pseudo-handle; `counters` is a
    // live, writable structure whose size is passed and set in `cb`.
    let ok = unsafe { K32GetProcessMemoryInfo(me, &raw mut counters, counters.cb) };
    if ok != 0 {
        out.memory_bytes = u64::try_from(counters.WorkingSetSize).ok();
    }
    let mut sys = [FILETIME::default(); 3];
    let [idle, kernel, user] = &mut sys;
    // SAFETY: three distinct, live, writable `FILETIME`s.
    let ok = unsafe {
        GetSystemTimes(
            std::ptr::from_mut(idle),
            std::ptr::from_mut(kernel),
            std::ptr::from_mut(user),
        )
    };
    if ok != 0 {
        let [idle, kernel, user] = sys;
        // Kernel time includes idle time.
        let total = filetime_u64(kernel) + filetime_u64(user);
        out.system_cpu = Some((total.saturating_sub(filetime_u64(idle)), total));
    }
    if let Some(dir) = data_dir
        && let Ok(wide) = wide_path(dir)
    {
        let mut free = 0_u64;
        // SAFETY: `wide` is a NUL-terminated UTF-16 path alive for the
        // call; `free` is a live, writable local; the other two outputs
        // are optional and passed as null.
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &raw mut free,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            out.free_disk_bytes = Some(free);
        }
    }
    if let Some((true, Some(pct))) = battery_state() {
        out.battery_pct = Some(pct);
    }
    out
}

fn set_current_thread_priority(priority: i32) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority};
    // SAFETY: the current-thread pseudo-handle, which needs no closing, and
    // a valid priority constant.
    if unsafe { SetThreadPriority(GetCurrentThread(), priority) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Puts the calling thread in background mode (low CPU, I/O and memory
/// priority) for background scans, or takes it out (#65).
pub(crate) fn set_background_thread(on: bool) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::{
        THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
    };
    let mode = if on {
        THREAD_MODE_BACKGROUND_BEGIN
    } else {
        THREAD_MODE_BACKGROUND_END
    };
    set_current_thread_priority(mode)
}

/// Raises the calling ETW consumer thread to `THREAD_PRIORITY_ABOVE_NORMAL`
/// so real-time kernel events are drained promptly under load (#65).
pub(crate) fn set_etw_consumer_priority() -> io::Result<()> {
    use windows_sys::Win32::System::Threading::THREAD_PRIORITY_ABOVE_NORMAL;
    set_current_thread_priority(THREAD_PRIORITY_ABOVE_NORMAL)
}

/// Result of one non-blocking poll of [`DirChangeStream`].
pub(crate) enum DirChangePoll {
    /// No new directory change notifications ready yet.
    Pending,
    /// Raw `FILE_NOTIFY_INFORMATION` records copied out of the overlapped buffer.
    Records(Vec<u8>),
    /// The kernel notification buffer overflowed; the caller should rescan.
    Overflow,
}

/// Non-blocking overlapped `ReadDirectoryChangesW` watcher for volumes without
/// a USN change journal (FAT, exFAT, network shares, #60).
pub(crate) struct DirChangeStream {
    dir: HANDLE,
    event: HANDLE,
    overlapped: Box<windows_sys::Win32::System::IO::OVERLAPPED>,
    buffer: Box<[u32]>,
    pending: bool,
}

// SAFETY: `DirChangeStream` exclusively owns its directory handle, event
// handle, heap-pinned `OVERLAPPED`, and heap-pinned I/O buffer. None of these
// are thread-affine once opened, and `Drop` cancels and drains any pending I/O
// before releasing the handles or buffers.
unsafe impl Send for DirChangeStream {}

impl DirChangeStream {
    /// Buffer size for `ReadDirectoryChangesW` (64 KiB, aligned to 4 bytes).
    const BUFFER_LEN: usize = 64 * 1024;
    /// `ERROR_NOTIFY_ENUM_DIR`.
    const ERROR_NOTIFY_ENUM_DIR: i32 = 1022;

    /// Opens `root` and issues the first overlapped `ReadDirectoryChangesW`.
    pub(crate) fn open(root: &str) -> io::Result<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        use windows_sys::Win32::System::IO::OVERLAPPED;
        use windows_sys::Win32::System::Threading::CreateEventW;

        if root.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory watch path contains NUL",
            ));
        }
        let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 path; the returned handle
        // is checked against `INVALID_HANDLE_VALUE` and owned by `Self`.
        let dir = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if dir == INVALID_HANDLE_VALUE || dir.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: creating a manual-reset, initially non-signalled unnamed event.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `dir` was just opened by `CreateFileW` and is valid.
            unsafe {
                CloseHandle(dir);
            }
            return Err(err);
        }
        let overlapped = Box::new(OVERLAPPED {
            hEvent: event,
            ..OVERLAPPED::default()
        });
        let mut stream = Self {
            dir,
            event,
            overlapped,
            buffer: vec![0u32; Self::BUFFER_LEN / size_of::<u32>()].into_boxed_slice(),
            pending: false,
        };
        stream.arm()?;
        Ok(stream)
    }

    fn arm(&mut self) -> io::Result<()> {
        use windows_sys::Win32::Foundation::ERROR_IO_PENDING;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_CREATION,
            FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
            FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE,
            ReadDirectoryChangesW,
        };
        use windows_sys::Win32::System::Threading::ResetEvent;

        // SAFETY: `self.event` is a valid event handle owned by `Self`.
        unsafe {
            ResetEvent(self.event);
        }
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_ATTRIBUTES
            | FILE_NOTIFY_CHANGE_SIZE
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_CREATION
            | FILE_NOTIFY_CHANGE_SECURITY;
        let byte_len = self.buffer.len() * size_of::<u32>();
        // SAFETY: `self.dir` is an open overlapped directory handle, `self.buffer`
        // (4-byte aligned, `byte_len` bytes) and `self.overlapped` are heap-pinned
        // for the duration of the I/O, and `Drop` cancels and drains any pending
        // operation before freeing them.
        let ok = unsafe {
            ReadDirectoryChangesW(
                self.dir,
                self.buffer.as_mut_ptr().cast(),
                u32_len(byte_len),
                1,
                filter,
                std::ptr::null_mut(),
                self.overlapped.as_mut(),
                None,
            )
        };
        if ok != 0 {
            self.pending = true;
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == i32::try_from(ERROR_IO_PENDING).ok() {
            self.pending = true;
            Ok(())
        } else {
            Err(err)
        }
    }

    /// Polls for completed notifications without blocking.
    pub(crate) fn poll(&mut self) -> io::Result<DirChangePoll> {
        use windows_sys::Win32::System::IO::GetOverlappedResult;

        if !self.pending {
            self.arm()?;
        }
        // SAFETY: `self.event` is a valid event handle; timeout 0 polls without blocking.
        match unsafe { WaitForSingleObject(self.event, 0) } {
            WAIT_TIMEOUT => return Ok(DirChangePoll::Pending),
            WAIT_OBJECT_0 => {}
            _ => return Err(io::Error::last_os_error()),
        }
        self.pending = false;
        let mut transferred = 0u32;
        // SAFETY: the event is signalled so the overlapped operation has finished;
        // `self.dir` and `self.overlapped` remain valid.
        let ok = unsafe {
            GetOverlappedResult(self.dir, self.overlapped.as_ref(), &raw mut transferred, 0)
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(Self::ERROR_NOTIFY_ENUM_DIR) {
                self.arm()?;
                return Ok(DirChangePoll::Overflow);
            }
            return Err(err);
        }
        let max_bytes = self.buffer.len() * size_of::<u32>();
        let len = usize::try_from(transferred).unwrap_or(0).min(max_bytes);
        if len == 0 {
            self.arm()?;
            return Ok(DirChangePoll::Overflow);
        }
        let mut out = Vec::with_capacity(len);
        for &word in &self.buffer[..len.div_ceil(size_of::<u32>())] {
            let remaining = len.saturating_sub(out.len());
            let bytes = word.to_ne_bytes();
            let take = remaining.min(bytes.len());
            out.extend_from_slice(&bytes[..take]);
        }
        self.arm()?;
        Ok(DirChangePoll::Records(out))
    }
}

impl Drop for DirChangeStream {
    fn drop(&mut self) {
        use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};

        if self.pending {
            let mut transferred = 0u32;
            // SAFETY: cancel the pending overlapped read and wait for it to
            // complete before dropping `self.buffer`, `self.overlapped`, or handles.
            unsafe {
                let _ = CancelIoEx(self.dir, self.overlapped.as_ref());
                let _ = GetOverlappedResult(
                    self.dir,
                    self.overlapped.as_ref(),
                    &raw mut transferred,
                    1,
                );
            }
            self.pending = false;
        }
        // SAFETY: both handles were created in `open` and are closed once here.
        unsafe {
            CloseHandle(self.event);
            CloseHandle(self.dir);
        }
    }
}

/// Launches `palisade-session.exe` inside interactive Windows session
/// `session_id` using `WTSQueryUserToken`, `DuplicateTokenEx`, and
/// `CreateProcessAsUserW` (#56).
///
/// Returns the spawned child PID on success. Both the process and thread
/// handles returned in `PROCESS_INFORMATION` are closed before returning.
#[allow(dead_code)]
pub(crate) fn launch_session_helper(session_id: u32, exe: &std::path::Path) -> io::Result<u32> {
    use windows_sys::Win32::{
        Security::{
            DuplicateTokenEx, SecurityIdentification, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
            TOKEN_QUERY, TokenPrimary,
        },
        System::{
            RemoteDesktop::WTSQueryUserToken,
            Threading::{
                CREATE_NO_WINDOW, CreateProcessAsUserW, PROCESS_INFORMATION, STARTUPINFOW,
            },
        },
    };

    let mut raw_token: HANDLE = std::ptr::null_mut();
    // SAFETY: `raw_token` is a valid writable `HANDLE`; requires LocalSystem
    // with `SeTcbPrivilege` in the calling service token.
    if unsafe { WTSQueryUserToken(session_id, &raw mut raw_token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let user_token = Token(raw_token);

    let mut primary_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: `user_token.0` is an open user token from `WTSQueryUserToken`;
    // `primary_raw` receives a new primary token wrapped immediately in `Token`.
    let dup_ok = unsafe {
        DuplicateTokenEx(
            user_token.0,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
            std::ptr::null(),
            SecurityIdentification,
            TokenPrimary,
            &raw mut primary_raw,
        )
    };
    if dup_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let primary = Token(primary_raw);

    let app: Vec<u16> = exe.to_string_lossy().encode_utf16().chain([0]).collect();
    let mut cmdline: Vec<u16> = format!("\"{}\" --session-id {session_id}\0", exe.display())
        .encode_utf16()
        .collect();
    let mut startup: STARTUPINFOW = STARTUPINFOW {
        cb: u32_len(size_of::<STARTUPINFOW>()),
        ..Default::default()
    };
    let mut proc_info = PROCESS_INFORMATION::default();
    // SAFETY: `primary.0` is a valid primary token; `app` is NUL-terminated
    // UTF-16 (`lpApplicationName` prevents path-hijack); `cmdline` is a mutable
    // NUL-terminated UTF-16 buffer; `startup.cb` is initialized; `proc_info`
    // handles are closed immediately on success.
    let ok = unsafe {
        CreateProcessAsUserW(
            primary.0,
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW,
            std::ptr::null(),
            std::ptr::null(),
            &raw mut startup,
            &raw mut proc_info,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let pid = proc_info.dwProcessId;
    // SAFETY: both handles were created by `CreateProcessAsUserW` above.
    unsafe {
        if !proc_info.hThread.is_null() {
            CloseHandle(proc_info.hThread);
        }
        if !proc_info.hProcess.is_null() {
            CloseHandle(proc_info.hProcess);
        }
    }
    Ok(pid)
}

/// Returns the current 26-bit Win32 logical drive bitmask (`GetLogicalDrives`,
/// bit 0 = `A:`, ..., bit 25 = `Z:`) (#56, #60).
pub(crate) fn logical_drives_mask() -> u32 {
    // SAFETY: `GetLogicalDrives` takes no arguments and has no preconditions.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuing_thread_must_exist_at_the_write_time() {
        use palisade_core::platform::Clock;
        use windows_sys::Win32::System::Threading::GetCurrentThreadId;

        // SAFETY: returns the current thread's ID without accessing caller memory.
        let tid = unsafe { GetCurrentThreadId() };
        let now = crate::platform::SystemClock.now_utc();
        let at = u64::try_from(i128::from(now.0) * 10 + crate::platform::nt::FILETIME_UNIX_EPOCH)
            .unwrap();
        let born = Process::current().creation_time().unwrap();
        let owner = thread_owner_at(tid, at).unwrap();
        assert_eq!(owner.pid, std::process::id());
        assert_eq!(owner.created, crate::platform::nt::filetime_to_utc(born));
        assert!(thread_owner_at(tid, born - 1).is_none());
    }

    #[test]
    fn dpapi_round_trips_and_binds_the_entropy() {
        let sealed = dpapi_protect(b"key material", b"entropy").unwrap();
        assert_ne!(sealed, b"key material");
        assert_eq!(
            dpapi_unprotect(&sealed, b"entropy").unwrap(),
            b"key material"
        );
        assert!(dpapi_unprotect(&sealed, b"other").is_err());
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(dpapi_unprotect(&bad, b"entropy").is_err());
        let big = vec![0_u8; MAX_DPAPI_BYTES + 1];
        assert!(dpapi_protect(&big, b"").is_err());
        assert!(dpapi_unprotect(&big, b"").is_err());
    }

    #[test]
    fn replace_file_durably_replaces_the_target() {
        let dir = std::env::temp_dir().join(format!("palisade-ffi-move-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (from, to) = (dir.join("from"), dir.join("to"));
        std::fs::write(&from, b"new").unwrap();
        std::fs::write(&to, b"old").unwrap();
        replace_file_durably(&from, &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"new");
        assert!(!from.exists());
        assert!(replace_file_durably(&from, &to).is_err());
        assert!(wide_path(std::path::Path::new("a\0b")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_current_process() {
        let me = Process::current();
        assert!(!me.has_exited().unwrap());
        assert!(me.creation_time().unwrap() > 0);
        // The same file as the one the standard library names, whatever
        // spelling each uses.
        let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let image = std::fs::canonicalize(me.image_path().unwrap()).unwrap();
        assert_eq!(image, exe);
        let basic = me.basic_information().unwrap();
        assert_eq!(basic.bytes.len(), 6 * size_of::<usize>());
        let cmd = me.command_line().unwrap();
        assert!(cmd.bytes.len() > 2 * size_of::<usize>());
        let opened = Process::open(std::process::id()).unwrap();
        assert_eq!(opened.creation_time().unwrap(), me.creation_time().unwrap());
    }

    #[test]
    fn the_best_route_reads_an_interface_or_reports_no_route() {
        use crate::platform::connection::Route;
        // The documentation addresses (RFC 5737, RFC 3849) the backend
        // uses: routed, never contacted. The hosted runners have an IPv4
        // default route; IPv6 may have none.
        let v4 = best_route("192.0.2.1".parse().unwrap());
        let v6 = best_route("2001:db8::1".parse().unwrap());
        eprintln!("IPv4 route: {v4:?}\nIPv6 route: {v6:?}");
        match v4 {
            Route::Through(row) => assert_ne!(row.if_type, 0, "{row:?}"),
            other => panic!("no IPv4 route on the runner: {other:?}"),
        }
        assert_ne!(v6, Route::Failed);
    }

    #[test]
    fn an_unused_process_id_is_not_found() {
        // Process IDs are multiples of 4, so this one is never in use.
        let e = Process::open(0xFFFF_FFF1).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn token_records() {
        use windows_sys::Win32::Security::{TokenGroups, TokenUser};
        let token = Process::current().token().unwrap();
        let user = token.information(TokenUser).unwrap();
        assert!(user.bytes.len() > 2 * size_of::<usize>());
        let groups = token.information(TokenGroups).unwrap();
        assert!(groups.bytes.len() > size_of::<usize>());
    }

    #[test]
    fn administrators_has_members() {
        // `BUILTIN\Administrators`, by SID, so the test does not depend
        // on the display language.
        let admins = palisade_fileid::fsctx::Sid::new(5, &[32, 544]).unwrap();
        let name = palisade_fileid::win::security::account_name(&admins).unwrap();
        let (sid, kind) = lookup_account_name(&name).unwrap();
        assert_eq!(sid, admins.to_bytes());
        assert_eq!(kind, windows_sys::Win32::Security::SidTypeAlias);
        let short = name.rsplit('\\').next().unwrap();
        let members = local_group_members(short).unwrap();
        assert!(!members.is_empty());
        let (domain, bare) = lookup_account_sid(&admins.to_bytes()).unwrap().unwrap();
        assert_eq!(format!("{domain}\\{bare}"), name);
        // A well-formed SID no account has.
        let nobody = palisade_fileid::fsctx::Sid::new(5, &[21, 1, 2, 3, 999_999]).unwrap();
        assert_eq!(lookup_account_sid(&nobody.to_bytes()).unwrap(), None);
        let e = local_group_members("No Such Palisade Group").unwrap_err();
        assert!(
            matches!(e, MembersError::Os(ref e) if e.raw_os_error().is_some()),
            "{e:?}"
        );
        assert!(local_group_members("a\0b").is_err());
    }

    #[test]
    fn the_resource_sample_reads_this_process() {
        let dir = std::env::temp_dir();
        let r = resource_sample(Some(&dir));
        assert!(r.agent_cpu_us.is_some());
        assert!(r.memory_bytes.is_some_and(|m| m > 0));
        assert!(r.system_cpu.is_some_and(|(busy, total)| busy <= total));
        assert!(r.free_disk_bytes.is_some());
        assert!(resource_sample(None).free_disk_bytes.is_none());
        set_background_thread(true).unwrap();
        set_background_thread(false).unwrap();
    }
}
