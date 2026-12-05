//! Reading and replacing the security of the agent's protected objects
//! (#220): its folders, its settings key and its services, through
//! `GetNamedSecurityInfoW` and `SetNamedSecurityInfoW`, which take an
//! object by name and type. The checks and the expected descriptors are
//! portable (`tamper::harden`); this file only moves bytes.

#![allow(unsafe_code)]

use std::{fmt, io};

use windows_sys::Win32::Foundation::{E_ACCESSDENIED, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_KEY, SE_SERVICE, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
    GetSecurityDescriptorLength, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
use zeroize::Zeroize as _;

/// The kind of object a name refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectType {
    /// A file or folder path.
    File,
    /// A registry key, as `MACHINE\SOFTWARE\...`.
    RegistryKey,
    /// A service name.
    Service,
}

impl ObjectType {
    const fn raw(self) -> SE_OBJECT_TYPE {
        match self {
            Self::File => SE_FILE_OBJECT,
            Self::RegistryKey => SE_REGISTRY_KEY,
            Self::Service => SE_SERVICE,
        }
    }
}

/// The largest descriptor copied out: far above any real one.
const MAX_DESCRIPTOR_BYTES: usize = 1 << 16;

/// Memory the OS allocated with `LocalAlloc`, freed on drop.
struct LocalBuf(*mut core::ffi::c_void);

impl Drop for LocalBuf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by the OS with `LocalAlloc`
            // and ownership was handed to us; it is freed once, here.
            let _ = unsafe { LocalFree(self.0) };
        }
    }
}

fn wide(name: &str) -> io::Result<Vec<u16>> {
    let w: Vec<u16> = name.encode_utf16().collect();
    if w.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "name contains a NUL",
        ));
    }
    Ok(w.into_iter().chain([0]).collect())
}

fn win32(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ))
    }
}

/// The owner, group and DACL of the named object, as self-relative bytes.
pub(crate) fn read(name: &str, kind: ObjectType) -> io::Result<Vec<u8>> {
    let name = wide(name)?;
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `name` is a NUL-terminated UTF-16 string alive for the call.
    // The owner, group, DACL and SACL out-pointers are null, which the API
    // allows when only the whole descriptor is wanted; `sd` is a live local
    // the OS sets to a `LocalAlloc` buffer, owned by `_owned` below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            kind.raw(),
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    let owned = LocalBuf(sd);
    win32(status)?;
    descriptor_bytes(&owned)
}

fn descriptor_bytes(owned: &LocalBuf) -> io::Result<Vec<u8>> {
    let sd = owned.0;
    if sd.is_null() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no descriptor"));
    }
    // SAFETY: `sd` is the valid self-relative descriptor the OS just
    // returned, borrowed from its owning LocalBuf; the call reads its header.
    let len = usize::try_from(unsafe { GetSecurityDescriptorLength(sd) }).unwrap_or(0);
    if len == 0 || len > MAX_DESCRIPTOR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "descriptor size",
        ));
    }
    // SAFETY: a valid self-relative descriptor is `len` contiguous bytes at
    // `sd`, borrowed from its owning LocalBuf; they are copied out at once.
    Ok(unsafe { std::slice::from_raw_parts(sd.cast::<u8>().cast_const(), len) }.to_vec())
}

fn descriptor(sddl: &str) -> io::Result<LocalBuf> {
    let text = wide(sddl)?;
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `text` is NUL-terminated UTF-16, alive for the call; `sd` is
    // a live local the OS sets to a `LocalAlloc` buffer, owned below. The
    // size out-pointer is null, which the API allows.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            std::ptr::null_mut(),
        )
    };
    let owned = LocalBuf(sd);
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// The client pins the service PID and queries the executable through a limited-query
/// handle. The SCM service ACL and the process object's DACL are separate.
pub(crate) fn allow_interactive_process_query() -> io::Result<()> {
    use palisade_fileid::fsctx::{
        acl::{AceKind, SecurityDescriptor},
        sid::well_known,
    };
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Security::{
            Authorization::{
                EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_KERNEL_OBJECT,
                SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP,
                TRUSTEE_W,
            },
            CreateWellKnownSid, SECURITY_MAX_SID_SIZE, WinInteractiveSid,
        },
        System::Threading::{GetCurrentProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };

    // SAFETY: the current process pseudo-handle takes no arguments and needs no close.
    let process = unsafe { GetCurrentProcess() };
    let mut descriptor = null_mut();
    let mut acl = null_mut();
    // SAFETY: both output pointers are valid. The returned descriptor owns
    // the DACL and stays live until after the merged ACL is applied.
    win32(unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut acl,
            null_mut(),
            &raw mut descriptor,
        )
    })?;
    let descriptor = LocalBuf(descriptor);
    // A null DACL already grants access. Never turn it into a one-entry DACL.
    if acl.is_null() {
        return Ok(());
    }
    let sd = SecurityDescriptor::from_self_relative(&descriptor_bytes(&descriptor)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid service process DACL"))?;
    if sd.dacl.iter().flatten().any(|ace| {
        ace.kind == AceKind::Allow
            && ace.sid == Some(well_known::INTERACTIVE)
            && ace.mask & PROCESS_QUERY_LIMITED_INFORMATION != 0
    }) {
        return Ok(());
    }
    let mut bytes = SECURITY_MAX_SID_SIZE;
    let mut sid = [0u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
    // SAFETY: the aligned SID buffer holds the reported maximum number of bytes.
    if unsafe {
        CreateWellKnownSid(
            WinInteractiveSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &raw mut bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: PROCESS_QUERY_LIMITED_INFORMATION,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid.as_mut_ptr().cast(),
            ..Default::default()
        },
    };
    let mut merged = null_mut();
    // SAFETY: both ACL and SID outlive this call. Windows allocates the result.
    win32(unsafe { SetEntriesInAclW(1, &raw const entry, acl, &raw mut merged) })?;
    let merged = LocalBuf(merged.cast());
    // SAFETY: the merged ACL stays live. Only this process's DACL is updated.
    win32(unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            merged.0.cast(),
            null(),
        )
    })
}

const PIPE_SDDL: &str = palisade_proto::local::PIPE_SDDL_V1;

/// Creates the versioned local IPC endpoint (`\\.\pipe\palisade.agent.v1`)
/// under the 3-tier DACL (`SYSTEM` full, `Administrators` and `Interactive`
/// connect/read/write/read-attributes/read-control). `FILE_APPEND_DATA` aliases
/// `FILE_CREATE_PIPE_INSTANCE` and is never granted to non-SYSTEM callers.
pub(crate) fn diagnostic_pipe(
    first: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    let sd = descriptor(PIPE_SDDL)?;
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: super::u32_len(size_of::<SECURITY_ATTRIBUTES>()),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .in_buffer_size(8192)
        .out_buffer_size(65_536);
    // SAFETY: attrs and its converted descriptor are valid and live until
    // CreateNamedPipeW returns; Windows copies the descriptor on creation.
    unsafe {
        options.create_with_security_attributes_raw(
            palisade_proto::local::PIPE,
            (&raw mut attrs).cast(),
        )
    }
}

/// Applies the Windows process mitigation policies requested in `set` via
/// `SetProcessMitigationPolicy` (#220).
///
/// Each policy is attempted independently so an unsupported policy on an older
/// Windows build is recorded in `MitigationReport::failed` rather than
/// aborting the remaining mitigations.
pub(crate) fn apply_process_mitigations(
    set: crate::tamper::process::MitigationPolicySet,
) -> crate::tamper::process::MitigationReport {
    use windows_sys::Win32::System::{
        SystemServices::{
            PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0,
            PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
            PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0,
            PROCESS_MITIGATION_IMAGE_LOAD_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0,
            PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY,
            PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0,
        },
        Threading::{
            ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
            ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
        },
    };

    let mut report = crate::tamper::process::MitigationReport::default();

    if set.dynamic_code {
        let policy = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY {
            // Bit 0: ProhibitDynamicCode = 1.
            Anonymous: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0 { Flags: 0x1 },
        };
        // SAFETY: `policy` is a valid, initialized `PROCESS_MITIGATION_DYNAMIC_CODE_POLICY`
        // passed with its exact byte size to `SetProcessMitigationPolicy`.
        let ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessDynamicCodePolicy,
                (&raw const policy).cast(),
                size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
            )
        };
        if ok != 0 {
            report.applied.push("ProcessDynamicCodePolicy");
        } else {
            report.failed.push((
                "ProcessDynamicCodePolicy",
                io::Error::last_os_error().to_string(),
            ));
        }
    }

    if set.image_load {
        let policy = PROCESS_MITIGATION_IMAGE_LOAD_POLICY {
            // Bits 0..=2: NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images.
            Anonymous: PROCESS_MITIGATION_IMAGE_LOAD_POLICY_0 { Flags: 0x7 },
        };
        // SAFETY: `policy` is a valid, initialized `PROCESS_MITIGATION_IMAGE_LOAD_POLICY`
        // passed with its exact byte size.
        let ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessImageLoadPolicy,
                (&raw const policy).cast(),
                size_of::<PROCESS_MITIGATION_IMAGE_LOAD_POLICY>(),
            )
        };
        if ok != 0 {
            report.applied.push("ProcessImageLoadPolicy");
        } else {
            report.failed.push((
                "ProcessImageLoadPolicy",
                io::Error::last_os_error().to_string(),
            ));
        }
    }

    if set.extension_point_disable {
        let policy = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY {
            // Bit 0: DisableExtensionPoints = 1.
            Anonymous: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 { Flags: 0x1 },
        };
        // SAFETY: `policy` is a valid, initialized `PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY`
        // passed with its exact byte size.
        let ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                (&raw const policy).cast(),
                size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
            )
        };
        if ok != 0 {
            report.applied.push("ProcessExtensionPointDisablePolicy");
        } else {
            report.failed.push((
                "ProcessExtensionPointDisablePolicy",
                io::Error::last_os_error().to_string(),
            ));
        }
    }

    if set.strict_handle_check {
        let policy = PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY {
            // Bits 0..=1: RaiseExceptionOnInvalidHandleReference | HandleExceptionsPermanentlyEnabled.
            Anonymous: PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY_0 { Flags: 0x3 },
        };
        // SAFETY: `policy` is a valid, initialized `PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY`
        // passed with its exact byte size.
        let ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessStrictHandleCheckPolicy,
                (&raw const policy).cast(),
                size_of::<PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY>(),
            )
        };
        if ok != 0 {
            report.applied.push("ProcessStrictHandleCheckPolicy");
        } else {
            report.failed.push((
                "ProcessStrictHandleCheckPolicy",
                io::Error::last_os_error().to_string(),
            ));
        }
    }

    report
}

/// Probes whether a local or remote debugger is attached to the current
/// process via `IsDebuggerPresent` and `CheckRemoteDebuggerPresent` (#220).
pub(crate) fn check_debugger() -> crate::tamper::process::DebuggerStatus {
    use windows_sys::Win32::System::{
        Diagnostics::Debug::{CheckRemoteDebuggerPresent, IsDebuggerPresent},
        Threading::GetCurrentProcess,
    };

    // SAFETY: `IsDebuggerPresent` reads the current process PEB and has no
    // pointer preconditions.
    let local = unsafe { IsDebuggerPresent() } != 0;
    let mut remote_flag: i32 = 0;
    // SAFETY: `GetCurrentProcess` returns the valid current-process pseudo-handle
    // and `remote_flag` is a valid writable `BOOL`.
    let remote = unsafe {
        CheckRemoteDebuggerPresent(GetCurrentProcess(), &raw mut remote_flag) != 0
            && remote_flag != 0
    };
    crate::tamper::process::DebuggerStatus { local, remote }
}

/// Blocks on a single change notification for directory `path` using
/// `ReadDirectoryChangesW` (#220). Intended to be run on a dedicated blocking
/// thread feeding `WatchTrigger::DirectoryChanged`.
pub(crate) fn watch_directory_once(path: &std::path::Path) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY,
            FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_FILE_NAME,
            FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
            ReadDirectoryChangesW,
        },
    };

    let wide_path = wide(&path.to_string_lossy())?;
    // SAFETY: `wide_path` is NUL-terminated UTF-16; null security attributes
    // and template handle are permitted by `CreateFileW`.
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut buf = [0u32; 1024];
    let mut returned = 0u32;
    let filter = FILE_NOTIFY_CHANGE_FILE_NAME
        | FILE_NOTIFY_CHANGE_ATTRIBUTES
        | FILE_NOTIFY_CHANGE_SIZE
        | FILE_NOTIFY_CHANGE_LAST_WRITE
        | FILE_NOTIFY_CHANGE_SECURITY;
    // SAFETY: `handle` is an open directory handle with `FILE_LIST_DIRECTORY`;
    // `buf` is 4-byte aligned and sized in bytes; synchronous call with null
    // `OVERLAPPED` and completion routine.
    let ok = unsafe {
        ReadDirectoryChangesW(
            handle,
            buf.as_mut_ptr().cast(),
            super::u32_len(size_of_val(&buf)),
            1,
            filter,
            &raw mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    // SAFETY: `handle` was opened by `CreateFileW` above and is closed once here.
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Blocks on a single change notification for `HKLM\<subkey>` using
/// `RegNotifyChangeKeyValue` (#220). Intended to be run on a dedicated blocking
/// thread feeding `WatchTrigger::RegistryKeyChanged`.
pub(crate) fn watch_registry_key_once(subkey: &str) -> io::Result<()> {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
        REG_NOTIFY_CHANGE_SECURITY, RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW,
    };

    let wide_subkey = wide(subkey)?;
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: `wide_subkey` is NUL-terminated UTF-16; `key` receives the opened
    // registry handle and is closed below on success.
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_NOTIFY,
            &raw mut key,
        )
    };
    win32(open_status)?;
    let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY;
    // SAFETY: `key` is a valid opened `HKEY` with `KEY_NOTIFY`; synchronous wait
    // (`fasynchronous = 0`) with a null event handle is documented by Win32.
    let notify_status = unsafe { RegNotifyChangeKeyValue(key, 1, filter, std::ptr::null_mut(), 0) };
    // SAFETY: `key` was opened by `RegOpenKeyExW` above and is closed once here.
    unsafe { RegCloseKey(key) };
    win32(notify_status)
}

/// Restores `service_name`'s start type to `SERVICE_AUTO_START` without
/// altering its binary path, dependencies, account, or display name (#220).
pub(crate) fn set_service_auto_start(service_name: &str) -> io::Result<()> {
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_NO_CHANGE,
    };

    let wide_name = wide(service_name)?;
    // SAFETY: Null machine/database names select the local active SCM database.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `scm` is a valid non-null `SC_HANDLE` and `wide_name` is
    // NUL-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm, wide_name.as_ptr(), SERVICE_CHANGE_CONFIG) };
    if svc.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `scm` was opened above and is closed once here.
        unsafe { CloseServiceHandle(scm) };
        return Err(err);
    }
    // SAFETY: `svc` is a valid `SC_HANDLE` with `SERVICE_CHANGE_CONFIG`;
    // `SERVICE_NO_CHANGE` and null pointers leave every field other than
    // `dwStartType` unchanged per Win32 documentation.
    let ok = unsafe {
        ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            SERVICE_AUTO_START,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    let err = (ok == 0).then(io::Error::last_os_error);
    // SAFETY: Both handles were opened above and are closed once here.
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Replaces the named object's DACL with the one in `sddl`, and its owner
/// when `sddl` names one. The DACL is protected from inheritance when
/// `sddl` has `D:P`, and inherits otherwise.
pub(crate) fn apply(name: &str, kind: ObjectType, sddl: &str) -> io::Result<()> {
    let name = wide(name)?;
    let owned = descriptor(sddl)?;
    let sd = owned.0;
    let mut owner: PSID = std::ptr::null_mut();
    let mut owner_defaulted = 0;
    // SAFETY: `sd` is valid; the out-pointers are live locals. `owner`
    // points inside `sd`'s buffer (or is null), alive until `_owned` drops.
    if unsafe { GetSecurityDescriptorOwner(sd, &raw mut owner, &raw mut owner_defaulted) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: as above; `dacl` points inside `sd`'s buffer.
    let ok = unsafe {
        GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut dacl, &raw mut defaulted)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SDDL has no DACL",
        ));
    }
    let mut info = DACL_SECURITY_INFORMATION;
    info |= if sddl.contains("D:P") {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    if !owner.is_null() {
        info |= OWNER_SECURITY_INFORMATION;
    }
    // SAFETY: `name` is NUL-terminated UTF-16 alive for the call; `owner`
    // (when not null) and `dacl` point into `sd`'s live buffer; group and
    // SACL are null and not set.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            kind.raw(),
            info,
            owner,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    win32(status)
}

/// Heap-allocated secret bytes pinned in physical RAM with `VirtualLock`
/// (#227) and wiped with `zeroize` before `VirtualUnlock` on drop.
///
/// The backing allocation is a `Box<[u8]>` so moving `LockedBytes` never
/// relocates the locked pages. If `VirtualLock` fails (for example when the
/// process working-set quota is exhausted), the buffer is still held and
/// wiped on drop, and [`Self::is_locked`] reports `false`.
pub(crate) struct LockedBytes {
    buf: Box<[u8]>,
    locked: bool,
}

impl LockedBytes {
    /// Allocates a page-locked buffer, copies `source` into it, and wipes
    /// `source` immediately.
    pub(crate) fn new(mut source: Vec<u8>) -> Self {
        let len = source.len();
        let mut buf = vec![0u8; len].into_boxed_slice();
        let locked = if len > 0 {
            // SAFETY: `buf` is a live, valid heap allocation of `len` bytes
            // whose address stays fixed for the lifetime of `Self`; if
            // `VirtualLock` succeeds, `Drop` unlocks the exact same range.
            unsafe { VirtualLock(buf.as_ptr().cast(), len) != 0 }
        } else {
            false
        };
        buf.copy_from_slice(&source);
        source.zeroize();
        Self { buf, locked }
    }

    /// Allocates a page-locked buffer and copies `source` into it.
    pub(crate) fn from_slice(source: &[u8]) -> Self {
        let len = source.len();
        let mut buf = vec![0u8; len].into_boxed_slice();
        let locked = if len > 0 {
            // SAFETY: `buf` is a live, valid heap allocation of `len` bytes
            // whose address stays fixed for the lifetime of `Self`; if
            // `VirtualLock` succeeds, `Drop` unlocks the exact same range.
            unsafe { VirtualLock(buf.as_ptr().cast(), len) != 0 }
        } else {
            false
        };
        buf.copy_from_slice(source);
        Self { buf, locked }
    }

    /// Exposes the locked bytes. Keep borrows short and never log them.
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Whether `VirtualLock` succeeded for this buffer.
    pub(crate) const fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        // Wipe secret bytes while the pages are still locked in physical RAM.
        self.buf.zeroize();
        if self.locked && !self.buf.is_empty() {
            // SAFETY: `self.buf` is the exact live allocation previously
            // locked with `VirtualLock` and has not moved or been resized.
            let _ = unsafe { VirtualUnlock(self.buf.as_ptr().cast(), self.buf.len()) };
        }
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Excludes `exe_name` (for example `"palisade-agent.exe"`) from Windows Error
/// Reporting (WER) crash dump collection via `WerAddExcludedApplication` (#227).
pub(crate) fn exclude_exe_from_wer(exe_name: &str, all_users: bool) -> io::Result<()> {
    if exe_name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable name must not be empty",
        ));
    }
    let name = wide(exe_name)?;
    // SAFETY: `name` is a NUL-terminated UTF-16 string alive for the call;
    // `WerAddExcludedApplication` copies it synchronously and keeps no pointer.
    let hr = unsafe { WerAddExcludedApplication(name.as_ptr(), i32::from(all_users)) };
    if hr >= 0 {
        return Ok(());
    }
    if hr == E_ACCESSDENIED {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("WerAddExcludedApplication access denied (HRESULT {hr:#010x})"),
        ));
    }
    Err(io::Error::other(format!(
        "WerAddExcludedApplication failed (HRESULT {hr:#010x})"
    )))
}

/// Excludes the current executable from WER crash dumps (#227).
///
/// Attempts machine-wide exclusion (`bAllUsers = TRUE`, used under LocalSystem
/// or elevation) first and falls back to current-user exclusion when
/// unprivileged.
pub(crate) fn exclude_current_process_from_wer() -> io::Result<()> {
    let exe_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "palisade-agent.exe".to_owned());
    match exclude_exe_from_wer(&exe_name, true) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            exclude_exe_from_wer(&exe_name, false)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_pipe_acl_grants_only_system_admin_and_interactive_data_access() {
        use palisade_fileid::fsctx::{acl::SecurityDescriptor, sid::well_known};
        let bytes = descriptor_bytes(&descriptor(PIPE_SDDL).unwrap()).unwrap();
        let sd = SecurityDescriptor::from_self_relative(&bytes).unwrap();
        assert_eq!(sd.owner, Some(well_known::LOCAL_SYSTEM));
        assert_ne!(sd.control & 0x1000, 0); // SE_DACL_PROTECTED
        let acl = sd.dacl.unwrap();
        assert_eq!(acl.len(), 3);
        assert!(
            acl.iter()
                .all(|ace| ace.kind == palisade_fileid::fsctx::acl::AceKind::Allow)
        );
        assert_eq!(acl[0].sid, Some(well_known::LOCAL_SYSTEM));
        assert_eq!(acl[0].mask, 0x1000_0000); // GENERIC_ALL
        assert_eq!(acl[1].sid, Some(well_known::ADMINISTRATORS));
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, READ_CONTROL, SYNCHRONIZE,
        };
        let client_access =
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
        assert_eq!(acl[1].mask, client_access);
        assert_eq!(acl[2].sid, Some(well_known::INTERACTIVE));
        assert_eq!(acl[2].mask, client_access);
    }

    #[test]
    fn a_folder_round_trips_its_security() {
        let dir = std::env::temp_dir().join(format!("palisade-ffi-sec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = dir.to_str().unwrap();
        // The test runs unelevated, so it keeps itself (the owner) in.
        apply(name, ObjectType::File, "D:PAI(A;OICI;FA;;;WD)").unwrap();
        let bytes = read(name, ObjectType::File).unwrap();
        let sd =
            palisade_fileid::fsctx::acl::SecurityDescriptor::from_self_relative(&bytes).unwrap();
        assert_eq!(sd.dacl.unwrap().len(), 1);
        assert!(read("C:\\no\\such\\palisade\\path", ObjectType::File).is_err());
        assert!(apply(name, ObjectType::File, "not sddl").is_err());
        assert!(apply(name, ObjectType::File, "O:SY").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_bytes_pins_redacts_and_wipes() {
        let secret = LockedBytes::new(b"canary-locked-page-secret-012345".to_vec());
        assert_eq!(secret.as_slice(), b"canary-locked-page-secret-012345");
        assert!(secret.is_locked());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        let empty = LockedBytes::new(Vec::new());
        assert!(!empty.is_locked());
        assert!(empty.as_slice().is_empty());
    }

    #[test]
    fn wer_exclusion_rejects_empty_and_accepts_current_user() {
        assert_eq!(
            exclude_exe_from_wer("", false).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(exclude_current_process_from_wer().is_ok());
    }
}
