//! The `palisade-tray` binary. See the crate README for details.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(windows)]
mod ffi;

#[cfg(windows)]
fn main() -> ExitCode {
    let Ok(Some(_single_instance)) = ffi::SingleInstanceMutex::acquire() else {
        // Another tray instance is already running in this interactive session,
        // or the OS mutex could not be acquired.
        return ExitCode::SUCCESS;
    };
    let Ok(mut tray) = ffi::WarningIcon::new() else {
        return ExitCode::FAILURE;
    };
    let mut shown = None;
    while tray.wait() {
        use palisade_core::platform::{NOTIFICATION_KEY, UNSIGNED_POLICY_VALUE};
        let version = windows_registry::LOCAL_MACHINE
            .open(NOTIFICATION_KEY)
            .and_then(|key| key.get_u64(UNSIGNED_POLICY_VALUE))
            .unwrap_or(0);
        if version == 0 {
            if shown.take().is_some() {
                tray.clear();
            }
        } else if shown != Some(version) && tray.show(version) {
            shown = Some(version);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    let ui = palisade_tray::ui_state::TrayUiState::default();
    let _menu_count = ui.render_menu().len();
    eprintln!("palisade-tray runs only on Windows; this is a non-Windows stub build");
    ExitCode::FAILURE
}
