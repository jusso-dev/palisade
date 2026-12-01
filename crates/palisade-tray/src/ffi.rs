//! Per-session Windows notification area icon for policy signature warnings.

#![allow(unsafe_code)]

use std::{
    io,
    mem::size_of,
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::HWND,
    UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
            NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, DispatchMessageW, GetMessageW, HWND_MESSAGE,
            IDI_WARNING, KillTimer, LoadIconW, MSG, SetTimer, WM_TIMER,
        },
    },
};
use windows_sys::core::w;

/// Owned window and icon on the interactive session's message-pump thread.
pub(super) struct WarningIcon {
    window: HWND,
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
        let icon = Self { window };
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
        let mut data = self.data();
        // SAFETY: IDI_WARNING is a shared system icon and needs no release.
        data.hIcon = unsafe { LoadIconW(null_mut(), IDI_WARNING) };
        data.uFlags = NIF_ICON | NIF_TIP;
        copy_text(&mut data.szTip, "Palisade policy warning");
        // SAFETY: data describes a live window and the shared icon.
        unsafe { Shell_NotifyIconW(NIM_ADD, &data) };
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_WARNING;
        copy_text(&mut data.szInfoTitle, "Palisade policy signature warning");
        copy_text(
            &mut data.szInfo,
            &format!(
                "Policy version {version} is running in warn mode. Its signature could not be verified."
            ),
        );
        // SAFETY: both fixed-size strings are NUL-terminated.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) != 0 }
    }

    pub(super) fn clear(&self) {
        // SAFETY: the window and ID identify only our icon.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &self.data()) };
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
