//! Per-session Windows notification area icon, single-instance mutex
//! (`Local\PalisadeTray`), and balloon/tooltip hooks (#146, #326).

#![allow(unsafe_code)]

use std::{
    fmt::Write as _,
    io,
    mem::size_of,
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER,
        GetLastError, HANDLE, HWND,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, GetLengthSid,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{CreateMutexW, GetCurrentProcess, MUTEX_ALL_ACCESS, OpenProcessToken},
    UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
            NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, DispatchMessageW, GetMessageW, HWND_MESSAGE,
            IDI_INFORMATION, IDI_WARNING, KillTimer, LoadIconW, MSG, SetTimer, WM_TIMER,
        },
    },
};
use windows_sys::core::w;

/// `SECURITY_DESCRIPTOR_REVISION` constant from `<winnt.h>`.
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned Win32 kernel handle acquired in this module.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Per-session, per-user single-instance mutex guard
/// (`Local\PalisadeTray-<user-sid-hex>`, #146).
pub(super) struct SingleInstanceMutex {
    handle: HANDLE,
}

impl SingleInstanceMutex {
    /// Acquires a per-user scoped single-instance mutex with an explicit
    /// owner-only DACL.
    ///
    /// - Returns `Ok(Some(_))` when this process created and owns the mutex.
    /// - Returns `Ok(None)` when another instance of this user's tray already
    ///   owns the mutex (`ERROR_ALREADY_EXISTS`).
    /// - Returns `Err(_)` on OS errors, explicitly surfacing
    ///   `ERROR_ACCESS_DENIED` (for example mutex squatting by another process)
    ///   so the caller does not exit silently with status 0.
    pub(super) fn acquire() -> io::Result<Option<Self>> {
        let mut raw_token: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle valid for the
        // calling process; `raw_token` is a live writable local closed by `OwnedHandle`.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle(raw_token);

        let mut needed: u32 = 0;
        // SAFETY: querying required buffer size with null buffer and zero length is
        // documented by `GetTokenInformation`; `needed` is a live writable local.
        let ok = unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &raw mut needed) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local error status from `GetTokenInformation`.
            let code = unsafe { GetLastError() };
            if code != ERROR_INSUFFICIENT_BUFFER {
                return Err(io::Error::last_os_error());
            }
        }
        let needed_usize = usize::try_from(needed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid token buffer size"))?;
        if needed_usize < size_of::<TOKEN_USER>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "token user buffer smaller than TOKEN_USER",
            ));
        }

        // 8-byte aligned storage satisfying `TOKEN_USER` alignment requirements.
        let mut user_buf: Vec<u64> = vec![0; needed_usize.div_ceil(size_of::<u64>())];
        // SAFETY: `user_buf` is 8-byte aligned and at least `needed` bytes long.
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                user_buf.as_mut_ptr().cast(),
                needed,
                &raw mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `GetTokenInformation(TokenUser)` initialized a `TOKEN_USER` at
        // the start of `user_buf`, and `user_buf` stays alive through `CreateMutexW`.
        let psid = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if psid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "process token returned null user SID",
            ));
        }

        // SAFETY: `psid` is a valid binary SID inside `user_buf`.
        let sid_len = unsafe { GetLengthSid(psid) };
        let sid_len_usize = usize::try_from(sid_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?;
        // SAFETY: `psid` points to `sid_len_usize` valid initialized bytes inside `user_buf`.
        let sid_bytes = unsafe { std::slice::from_raw_parts(psid.cast::<u8>(), sid_len_usize) };

        let mut name = String::from("Local\\PalisadeTray-");
        for &b in sid_bytes {
            let _ = write!(name, "{b:02x}");
        }
        let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

        // Build an explicit owner-only DACL granting `MUTEX_ALL_ACCESS` only to the
        // current user's SID (preventing other principals from opening or squatting).
        let acl_size = size_of::<ACL>()
            .saturating_add(size_of::<ACCESS_ALLOWED_ACE>())
            .saturating_add(sid_len_usize)
            .next_multiple_of(size_of::<u32>());
        let acl_size_u32 = u32::try_from(acl_size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ACL size overflow"))?;
        let mut acl_buf: Vec<u32> = vec![0; acl_size / size_of::<u32>()];
        let acl_ptr: *mut ACL = acl_buf.as_mut_ptr().cast();

        // SAFETY: `acl_buf` is 4-byte aligned and `acl_size_u32` bytes long.
        if unsafe { InitializeAcl(acl_ptr, acl_size_u32, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `acl_ptr` is initialized with enough space for one ACE carrying `psid`.
        if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, MUTEX_ALL_ACCESS, psid) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut sd = SECURITY_DESCRIPTOR::default();
        // SAFETY: `sd` is a valid writable `SECURITY_DESCRIPTOR` local.
        if unsafe {
            InitializeSecurityDescriptor((&raw mut sd).cast(), SECURITY_DESCRIPTOR_REVISION)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd` and `acl_ptr` are valid and stay alive through `CreateMutexW`.
        if unsafe { SetSecurityDescriptorDacl((&raw mut sd).cast(), 1, acl_ptr, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: (&raw mut sd).cast(),
            bInheritHandle: 0,
        };

        // SAFETY: `sa`, `sd`, `acl_buf`, `user_buf`, and NUL-terminated `wide_name`
        // all live for the duration of `CreateMutexW`.
        let handle = unsafe { CreateMutexW(&raw const sa, 0, wide_name.as_ptr()) };
        if handle.is_null() {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "access denied acquiring single-instance mutex (possible session mutex squatting): {err}"
                    ),
                ));
            }
            return Err(err);
        }
        // SAFETY: `GetLastError` reads thread-local error status set by `CreateMutexW`.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: `handle` is a valid owned mutex handle returned by `CreateMutexW`.
            unsafe { CloseHandle(handle) };
            return Ok(None);
        }
        Ok(Some(Self { handle }))
    }
}

impl Drop for SingleInstanceMutex {
    fn drop(&mut self) {
        // SAFETY: `self.handle` is a valid owned mutex handle from `CreateMutexW`.
        unsafe { CloseHandle(self.handle) };
    }
}

/// Owned window and icon on the interactive session's message-pump thread.
pub(super) struct WarningIcon {
    window: HWND,
    added: bool,
}

impl WarningIcon {
    pub(super) fn new() -> io::Result<Self> {
        // SAFETY: STATIC is a predefined class. The message-only window
        // receives timer messages on this thread and has no application state.
        let window = unsafe {
            CreateWindowExW(
                0,
                w!("STATIC"),
                null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                null_mut(),
                null_mut(),
                null(),
            )
        };
        if window.is_null() {
            return Err(io::Error::last_os_error());
        }
        let icon = Self {
            window,
            added: false,
        };
        // SAFETY: the window is live on this thread, with no timer callback.
        if unsafe { SetTimer(window, 1, 2_000, None) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(icon)
    }

    pub(super) fn wait(&self) -> bool {
        let mut message = MSG::default();
        // SAFETY: message is valid writable storage. Null selects all
        // messages for the calling thread, including WM_QUIT.
        while unsafe { GetMessageW(&mut message, null_mut(), 0, 0) } > 0 {
            if message.message == WM_TIMER && message.hwnd == self.window {
                return true;
            }
            // SAFETY: GetMessageW initialized this message on our thread.
            unsafe { DispatchMessageW(&message) };
        }
        false
    }

    fn data(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: self.window,
            uID: 1,
            ..Default::default()
        }
    }

    pub(super) fn show(&mut self, version: u64) -> bool {
        let body = format!(
            "Policy version {version} is running in warn mode. Its signature could not be verified."
        );
        self.show_balloon(
            "Palisade policy warning",
            "Palisade policy signature warning",
            &body,
            true,
        )
    }

    pub(super) fn show_balloon(
        &mut self,
        tooltip: &str,
        title: &str,
        body: &str,
        warning: bool,
    ) -> bool {
        let mut data = self.data();
        let icon_id = if warning {
            IDI_WARNING
        } else {
            IDI_INFORMATION
        };
        // SAFETY: IDI_WARNING / IDI_INFORMATION are shared system icons and need no release.
        data.hIcon = unsafe { LoadIconW(null_mut(), icon_id) };
        data.uFlags = NIF_ICON | NIF_TIP;
        copy_text(&mut data.szTip, tooltip);
        let op = if self.added { NIM_MODIFY } else { NIM_ADD };
        // SAFETY: data describes a live window, valid NUL-terminated tooltip, and shared icon.
        if unsafe { Shell_NotifyIconW(op, &data) } != 0 {
            self.added = true;
        }
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = if warning { NIIF_WARNING } else { NIIF_INFO };
        copy_text(&mut data.szInfoTitle, title);
        copy_text(&mut data.szInfo, body);
        // SAFETY: both fixed-size UTF-16 buffers are NUL-terminated.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) != 0 }
    }

    pub(super) fn clear(&mut self) {
        if self.added {
            // SAFETY: the window and ID identify only our icon.
            unsafe { Shell_NotifyIconW(NIM_DELETE, &self.data()) };
            self.added = false;
        }
    }
}

fn copy_text(dst: &mut [u16], text: &str) {
    let limit = dst.len().saturating_sub(1);
    for (slot, unit) in dst.iter_mut().take(limit).zip(text.encode_utf16()) {
        *slot = unit;
    }
}

impl Drop for WarningIcon {
    fn drop(&mut self) {
        self.clear();
        // SAFETY: the creating thread owns the window and timer.
        unsafe {
            KillTimer(self.window, 1);
            DestroyWindow(self.window);
        }
    }
}
