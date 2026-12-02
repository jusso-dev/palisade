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

const PIPE_SDDL: &str = "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x00120003;;;IU)";

/// Creates the service endpoint under the local-only, connect-only DACL.
/// Interactive clients open with FILE_READ_DATA | FILE_WRITE_DATA | READ_CONTROL | SYNCHRONIZE.
/// READ_CONTROL lets them verify the owner of this exact connected instance.
/// FILE_APPEND_DATA aliases FILE_CREATE_PIPE_INSTANCE and must never be granted.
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
        .in_buffer_size(256)
        .out_buffer_size(8192);
    // SAFETY: attrs and its converted descriptor are valid and live until
    // CreateNamedPipeW returns; Windows copies the descriptor on creation.
    unsafe {
        options.create_with_security_attributes_raw(
            palisade_proto::local::PIPE,
            (&raw mut attrs).cast(),
        )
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
    fn diagnostic_pipe_acl_grants_only_system_and_interactive_data_access() {
        use palisade_fileid::fsctx::{acl::SecurityDescriptor, sid::well_known};
        let bytes = descriptor_bytes(&descriptor(PIPE_SDDL).unwrap()).unwrap();
        let sd = SecurityDescriptor::from_self_relative(&bytes).unwrap();
        assert_eq!(sd.owner, Some(well_known::LOCAL_SYSTEM));
        assert_ne!(sd.control & 0x1000, 0); // SE_DACL_PROTECTED
        let acl = sd.dacl.unwrap();
        assert_eq!(acl.len(), 2);
        assert!(
            acl.iter()
                .all(|ace| ace.kind == palisade_fileid::fsctx::acl::AceKind::Allow)
        );
        assert_eq!(acl[0].sid, Some(well_known::LOCAL_SYSTEM));
        assert_eq!(acl[0].mask, 0x1000_0000); // GENERIC_ALL
        assert_eq!(acl[1].sid, Some(well_known::INTERACTIVE));
        assert_eq!(acl[1].mask, 0x0012_0003);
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
