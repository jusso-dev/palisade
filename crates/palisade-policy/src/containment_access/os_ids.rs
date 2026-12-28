//! Registry paths the operating system defines, which containment matches
//! byte for byte (#174). They name the OS vendor, so they live only here
//! (`docs/banned-terms.txt` allows this file).

/// The OS shell's settings branch, relative to `SOFTWARE` (or `Software`).
pub const SHELL_BRANCH: &str = r"Microsoft\Windows\CurrentVersion";

/// The OS NT-family settings branch, relative to `SOFTWARE`.
pub const NT_BRANCH: &str = r"Microsoft\Windows NT\CurrentVersion";

/// The per-user autostart key that runs a command at every logon.
pub const HKCU_RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

/// The per-machine autostart key that runs a command at every logon.
pub const HKLM_RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

/// The per-user COM server registration key (hijack of a machine CLSID).
pub const HKCU_COM_HIJACK: &str = r"HKCU\Software\Classes\CLSID\*\InprocServer32";

/// The default monitored registry keys: `(key pattern, value pattern,
/// include subkeys)`. Autostart locations and persistence points.
pub const DEFAULT_MONITORED_KEYS: &[(&str, Option<&str>, bool)] = &[
    // Run and RunOnce, both views (the `HKLM\SOFTWARE` alias covers the
    // 32-bit view too).
    (HKLM_RUN, None, true),
    (
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        None,
        true,
    ),
    (
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
        None,
        true,
    ),
    (HKCU_RUN, None, true),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        None,
        true,
    ),
    (
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        None,
        true,
    ),
    (
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        None,
        true,
    ),
    // Winlogon shell and user initialisation.
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        Some("Shell"),
        false,
    ),
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        Some("Userinit"),
        false,
    ),
    (
        r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
        Some("Shell"),
        false,
    ),
    // Image File Execution Options debugger and global flags.
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*",
        Some("Debugger"),
        false,
    ),
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*",
        Some("GlobalFlag"),
        false,
    ),
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
        None,
        true,
    ),
    // AppInit DLLs.
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        Some("AppInit_DLLs"),
        false,
    ),
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        Some("LoadAppInit_DLLs"),
        false,
    ),
    // Services.
    (r"HKLM\SYSTEM\CurrentControlSet\Services", None, true),
    // Scheduled-task cache.
    (
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache",
        None,
        true,
    ),
    // Per-user COM server registration (hijack of a machine CLSID).
    (HKCU_COM_HIJACK, None, true),
    // Logon script environment value.
    (r"HKCU\Environment", Some("UserInitMprLogonScript"), false),
    // Palisade's own configuration.
    (r"HKLM\SOFTWARE\Palisade", None, true),
];
