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
/// 64-bit machine-wide Uninstall registry key (#60).
pub const UNINSTALL_64: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// 32-bit (`WOW6432Node`) machine-wide Uninstall registry key (#60).
pub const UNINSTALL_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
/// Per-user Uninstall registry suffix under `HKU\<SID>\` (#60).
pub const USER_UNINSTALL_SUFFIX: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// Machine-wide Windows Installer product registrations (#60).
pub const INSTALLER_PRODUCTS: &str = r"SOFTWARE\Classes\Installer\Products";
/// Machine-wide Windows Installer upgrade code mappings (#60).
pub const INSTALLER_UPGRADE_CODES: &str = r"SOFTWARE\Classes\Installer\UpgradeCodes";
/// Windows Installer per-user product install properties under `HKLM` (#60).
pub const INSTALLER_USER_DATA: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData";
/// Per-user Windows Installer product registrations suffix under `HKU\<SID>\` (#60).
pub const USER_INSTALLER_PRODUCTS_SUFFIX: &str = r"SOFTWARE\Microsoft\Installer\Products";
/// Trusted OS-vendor publisher names matched by `skip_os_vendor_signed_in_windir` (#60).
pub const OS_VENDOR_PUBLISHERS: &[&str] = &[
    "Microsoft Windows",
    "Microsoft Corporation",
    "Microsoft Windows Publisher",
];
/// 64-bit per-machine Add/Remove Programs uninstall entries.
pub const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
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
/// Image File Execution Options key inspected for debugger redirection (#220).
pub const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
/// SilentProcessExit key inspected for unauthorised exit monitoring (#220).
pub const SILENT_PROCESS_EXIT: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
/// Hardware configuration root holding `LastConfig` (the SMBIOS system UUID).
pub const HARDWARE_CONFIG: &str = r"SYSTEM\HardwareConfig";
/// LSA account domain SID key (machine SID).
pub const ACCOUNT_DOMAIN_SID: &str = r"SECURITY\Policy\PolAccountDomS";
/// Netlogon parameters key (AD computer object GUID when recorded).
pub const NETLOGON_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters";
/// Machine Group Policy state key (computer identity metadata).
pub const GROUP_POLICY_MACHINE: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine";
/// Agent settings registry key for VDI persistent ID overrides.
pub const AGENT_SETTINGS: &str = r"SOFTWARE\Palisade\Agent";
/// Volatile/non-persistent boot hint (`MiniNT`).
pub const MININT_CONTROL: &str = r"SYSTEM\CurrentControlSet\Control\MiniNT";
/// Differencing/VHD boot configuration key.
pub const VHD_BOOT: &str = r"SYSTEM\CurrentControlSet\Control\VhdBoot";
/// OS Remote Desktop Virtualisation guest agent service key.
pub const SVC_RDV_GUEST_AGENT: &str = r"SYSTEM\CurrentControlSet\Services\RDVGuestAgent";
/// IIS World Wide Web Publishing Service key.
pub const SVC_W3SVC: &str = r"SYSTEM\CurrentControlSet\Services\W3SVC";
/// IIS setup metadata key.
pub const INET_STP: &str = r"SOFTWARE\Microsoft\InetStp";
/// Default SQL Server instance service key.
pub const SVC_MSSQLSERVER: &str = r"SYSTEM\CurrentControlSet\Services\MSSQLSERVER";
/// SQL Server installed instances registry key.
pub const SQL_INSTANCES: &str = r"SOFTWARE\Microsoft\Microsoft SQL Server";
/// Hyper-V Virtual Machine Management Service key.
pub const SVC_VMMS: &str = r"SYSTEM\CurrentControlSet\Services\vmms";
/// Server Manager component cache entry for the File Server role.
pub const SERVER_COMPONENT_FILE_SERVER: &str =
    r"SOFTWARE\Microsoft\ServerManager\ServicingStorage\ServerComponentCache\FS-FileServer";
/// Distributed File System Replication service key.
pub const SVC_DFSR: &str = r"SYSTEM\CurrentControlSet\Services\DFSR";
/// File Server Resource Manager service key.
pub const SVC_SRMSVC: &str = r"SYSTEM\CurrentControlSet\Services\SrmSvc";
/// Remote Desktop Connection Broker service key.
pub const SVC_TSSDIS: &str = r"SYSTEM\CurrentControlSet\Services\Tssdis";
/// Remote Desktop Gateway service key.
pub const SVC_TSGATEWAY: &str = r"SYSTEM\CurrentControlSet\Services\TSGateway";
/// DNS Server service key.
pub const SVC_DNS: &str = r"SYSTEM\CurrentControlSet\Services\DNS";
/// DHCP Server service key.
pub const SVC_DHCP: &str = r"SYSTEM\CurrentControlSet\Services\DHCPServer";
/// Active Directory Domain Services (`NTDS`) service key.
pub const SVC_NTDS: &str = r"SYSTEM\CurrentControlSet\Services\NTDS";
/// Per-SID user profile directory records under `HKEY_LOCAL_MACHINE` (#70).
pub const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
/// Per-user expandable known folders under `HKEY_USERS\<SID>` (#70).
pub const USER_SHELL_FOLDERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
/// Expanded shell folders under a user hive or the machine hive.
pub const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
/// Session Manager key holding `PendingFileRenameOperations` (#66).
pub const SESSION_MANAGER: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
/// Component Based Servicing pending reboot marker key (#66).
pub const CBS_REBOOT_PENDING: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
/// Windows Update pending reboot marker key (#66).
pub const WU_REBOOT_REQUIRED: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
