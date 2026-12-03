//! Windows registry key paths that the operating system defines byte for
//! byte for installed software enumeration (#73). They name the OS vendor, so
//! this file is excluded from the banned-terms scan (`docs/banned-terms.txt`).

#![forbid(unsafe_code)]

/// 64-bit machine-wide uninstall registry key under `HKLM` and per-user key
/// under `HKCU`.
#[cfg(windows)]
pub const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// 32-bit WOW64 machine-wide uninstall registry key under `HKLM`.
#[cfg(windows)]
pub const UNINSTALL_KEY_WOW64: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
