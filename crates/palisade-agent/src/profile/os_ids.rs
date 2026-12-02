//! Registry paths the OS defines byte for byte. Two of them name the OS
//! vendor, so this file is excluded from the banned-terms scan
//! (`docs/banned-terms.txt`).

#![forbid(unsafe_code)]

/// The product type (`WinNT`, `ServerNT` or `LanmanNT`).
pub const PRODUCT_OPTIONS: &str = r"SYSTEM\CurrentControlSet\Control\ProductOptions";
/// The installation type and edition of the running OS.
pub const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
/// The session host settings.
pub const TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
/// Holds `MachineGuid`, which the OS generates at setup and generates
/// again when a generalised image first boots as a new machine.
pub const CRYPTOGRAPHY: &str = r"SOFTWARE\Microsoft\Cryptography";
/// Group Policy key controlling whether process-creation events (4688) include
/// the command line (`ProcessCreationIncludeCmdLine_Enabled`; ISM-1889).
pub const AUDIT_PROCESS_CREATION_POLICY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit";
/// Group Policy key for Windows PowerShell Script Block Logging (ISM-1623).
pub const PS_SCRIPT_BLOCK_LOGGING_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
/// Group Policy key for PowerShell Core (7+) Script Block Logging (ISM-1623).
pub const PS_CORE_SCRIPT_BLOCK_LOGGING_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging";
/// Group Policy key for Windows PowerShell Module Logging (ISM-1623).
pub const PS_MODULE_LOGGING_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging";
/// Group Policy key for PowerShell Core (7+) Module Logging (ISM-1623).
pub const PS_CORE_MODULE_LOGGING_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging";
/// Group Policy key for Windows PowerShell Transcription (ISM-1623).
pub const PS_TRANSCRIPTION_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription";
/// Group Policy key for PowerShell Core (7+) Transcription (ISM-1623).
pub const PS_CORE_TRANSCRIPTION_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription";
