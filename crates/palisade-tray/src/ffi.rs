//! Per-session Windows notification area icon, single-instance mutex
//! (`Local\PalisadeTray`), and balloon/tooltip hooks (#146, #326).

#![allow(unsafe_code)]

use std::{
    io,
    mem::size_of,
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND},
    System::Threading::CreateMutexW,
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

/// Per-session single-instance mutex guard (`Local\PalisadeTray`, #146).
pub(super) struct SingleInstanceMutex {
    handle: HANDLE,
}

impl SingleInstanceMutex {
    /// Acquires `Local\PalisadeTray`. Returns `Ok(None)` if another instance
    /// already owns the mutex in this interactive session.
    pub(super) fn acquire() -> io::Result<Option<Self>> {
        // SAFETY: `Local\PalisadeTray` is a valid NUL-terminated UTF-16 string
        // and null security attributes apply the session user's default DACL.
        let handle = unsafe { CreateMutexW(null(), 0, w!("Local\\PalisadeTray")) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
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
