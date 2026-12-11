//! File and registry paths the operating system defines, which the
//! built-in change-control packs match byte for byte (#183). Some name the
//! OS vendor, so they live only here (`docs/banned-terms.txt` allows this
//! file).

/// The per-user startup folder, below the roaming application data folder.
pub const USER_STARTUP: &str = r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup";

/// The all-users startup folder.
pub const COMMON_STARTUP: &str = r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp";

/// The scheduled tasks folder.
pub const TASKS_FOLDER: &str = r"%SYSTEMROOT%\System32\Tasks";

/// The `drivers\etc` folder, which holds the hosts file.
pub const DRIVERS_ETC: &str = r"%SYSTEMROOT%\System32\drivers\etc";

/// The hosts file.
pub const HOSTS_FILE: &str = r"%SYSTEMROOT%\System32\drivers\etc\hosts";

/// OS boot files: the boot manager, the OS loader, the kernel and the
/// hardware abstraction layer.
pub const BOOT_FILES: &[&str] = &[
    r"%SYSTEMDRIVE%\bootmgr",
    r"%SYSTEMROOT%\System32\winload.exe",
    r"%SYSTEMROOT%\System32\winload.efi",
    r"%SYSTEMROOT%\System32\ntoskrnl.exe",
    r"%SYSTEMROOT%\System32\hal.dll",
    r"%SYSTEMROOT%\System32\config\BCD-Template",
];

/// The services key.
pub const SERVICES_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";

/// The machine-wide browser policy branch. Every browser reads its
/// enterprise policy below it.
pub const POLICIES_KEY: &str = r"HKLM\SOFTWARE\Policies";

/// The per-user browser policy branch.
pub const USER_POLICIES_KEY: &str = r"HKCU\Software\Policies";

/// Browser extension install folders, below the local application data
/// folder: `<vendor>\<browser>\User Data\<profile>\Extensions`.
pub const BROWSER_EXTENSION_FOLDERS: &[&str] = &[
    r"%LOCALAPPDATA%\*\*\User Data\*\Extensions",
    r"%APPDATA%\*\*\Profiles\*\extensions",
];

/// The event-log folder, which holds the `.evtx` files.
pub const EVENT_LOG_FOLDER: &str = r"%SYSTEMROOT%\System32\winevt\Logs";
