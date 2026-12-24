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
/// Machine Group Policy Registry CSE history key listing applied Administrative Template GPOs (#97).
pub const GROUP_POLICY_REGISTRY_CSE_HISTORY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}";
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
/// Windows PowerShell v2 optional feature name (#94, ISM-1621).
pub const PS_V2_FEATURE_NAME: &str = "MicrosoftWindowsPowerShellV2";
/// Windows PowerShell v2 root optional feature name (#94, ISM-1621).
pub const PS_V2_ROOT_FEATURE_NAME: &str = "MicrosoftWindowsPowerShellV2Root";
/// `.NET Framework 3.5` optional feature name (#94, ISM-1655).
pub const NETFX3_FEATURE_NAME: &str = "NetFx3";
/// Windows PowerShell 1.0/2.0 engine registration key (#94).
pub const PS_ENGINE_V2_KEY: &str = r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine";
/// Windows PowerShell 3.0+ engine registration key (#94).
pub const PS_ENGINE_V3_KEY: &str = r"SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine";
/// `.NET Framework 3.5` setup registration key (#94, ISM-1655).
pub const NETFX3_SETUP_KEY: &str = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";
/// Machine-wide environment variable registry key (for `__PSLockdownPolicy`, #94).
pub const ENVIRONMENT_MACHINE_KEY: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
/// Code Integrity policy status key inspected for native WLDP alignment (#94).
pub const CI_POLICY_KEY: &str = r"SYSTEM\CurrentControlSet\Control\CI\Policy";
/// Component Based Servicing packages root inspected for optional feature state (#94).
pub const CBS_PACKAGES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
/// 64-bit AMSI provider registrations key (#96).
pub const AMSI_PROVIDERS_KEY: &str = r"SOFTWARE\Microsoft\AMSI\Providers";
/// 32-bit (`WOW6432Node`) AMSI provider registrations key (#96).
pub const AMSI_PROVIDERS_WOW64_KEY: &str = r"SOFTWARE\WOW6432Node\Microsoft\AMSI\Providers";
/// Windows Script Host AMSI enablement setting key (#96).
pub const AMSI_WSH_SETTINGS_KEY: &str = r"SOFTWARE\Microsoft\Windows Script\Settings";
/// Machine-wide COM CLSID registration key (#96).
pub const CLSID_ROOT_KEY: &str = r"SOFTWARE\Classes\CLSID";
/// Classic Windows PowerShell event log channel name (#97).
pub const PS_CLASSIC_CHANNEL: &str = "Windows PowerShell";
/// Windows PowerShell Operational event log channel name (#97).
pub const PS_OPERATIONAL_CHANNEL: &str = "Microsoft-Windows-PowerShell/Operational";
/// PowerShell 7+ Operational event log channel name (#97).
pub const PS_CORE_OPERATIONAL_CHANNEL: &str = "PowerShellCore/Operational";
/// Code Integrity Operational event log channel name (#103).
pub const CI_OPERATIONAL_CHANNEL: &str = "Microsoft-Windows-CodeIntegrity/Operational";
/// Legacy rule-collection MSI and Script event log channel name (#103).
pub const LEGACY_MSI_SCRIPT_CHANNEL: &str = "Microsoft-Windows-AppLocker/MSI and Script";
/// Canonical PowerShell automation runtime DLL name (#94).
pub const SMA_DLL_NAME: &str = "System.Management.Automation.dll";
/// Canonical PowerShell native-image automation runtime DLL name (#94).
pub const SMA_NI_DLL_NAME: &str = "System.Management.Automation.ni.dll";
/// UAC and other machine security options set by Group Policy (#210).
pub const UAC_POLICY_SYSTEM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
/// Explorer shell restrictions set by Group Policy, where the native
/// "Run as" verb is hidden (#155).
pub const EXPLORER_POLICIES: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
/// The per-user extension association override, under
/// `HKU\<SID>\` and followed by `\<.ext>\UserChoice` (#155).
pub const FILE_EXTS_SUFFIX: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts";
/// Windows PowerShell Module Logging module list (#210, ISM-1623).
pub const PS_MODULE_LOGGING_NAMES_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames";
/// Protected event logging policy key (#210, ISM-1624).
pub const PROTECTED_EVENT_LOGGING_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\EventLog\ProtectedEventLogging";
/// Virtualisation-based security configuration key (#210).
pub const DEVICE_GUARD: &str = r"SYSTEM\CurrentControlSet\Control\DeviceGuard";
/// Hypervisor-enforced code integrity (memory integrity) scenario key (#210, ISM-1896).
pub const DEVICE_GUARD_HVCI_SCENARIO: &str =
    r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
/// Virtualisation-based security Group Policy key (#210, ISM-1896, ISM-1686).
pub const DEVICE_GUARD_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard";
/// Local Security Authority configuration key (#210, ISM-1861, ISM-1686).
pub const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
/// Credential delegation Group Policy key (#210, ISM-1897).
pub const CREDENTIALS_DELEGATION_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation";
/// UEFI Secure Boot state key (#210).
pub const SECURE_BOOT_STATE: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
/// OS attack-surface-reduction rule states set by Group Policy (#210, ISM-1667..1670).
pub const ASR_RULES_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules";
/// Per-user office suite word processor security policy, under `HKU\<sid>` (#210).
pub const OFFICE_WORD_SECURITY_POLICY: &str =
    r"Software\Policies\Microsoft\Office\16.0\Word\Security";
/// Per-user office suite spreadsheet security policy, under `HKU\<sid>` (#210).
pub const OFFICE_EXCEL_SECURITY_POLICY: &str =
    r"Software\Policies\Microsoft\Office\16.0\Excel\Security";
/// Per-user office suite presentation security policy, under `HKU\<sid>` (#210).
pub const OFFICE_POWERPOINT_SECURITY_POLICY: &str =
    r"Software\Policies\Microsoft\Office\16.0\PowerPoint\Security";
/// Per-user office suite database security policy, under `HKU\<sid>` (#210).
pub const OFFICE_ACCESS_SECURITY_POLICY: &str =
    r"Software\Policies\Microsoft\Office\16.0\Access\Security";
/// Per-user office suite diagramming security policy, under `HKU\<sid>` (#210).
pub const OFFICE_VISIO_SECURITY_POLICY: &str =
    r"Software\Policies\Microsoft\Office\16.0\Visio\Security";
/// Per-user office suite shared security policy, under `HKU\<sid>` (#210).
pub const OFFICE_COMMON_SECURITY_POLICY: &str =
    r"Software\Policies\Microsoft\Office\16.0\Common\Security";
/// OS attack-surface-reduction Group Policy key holding the feature switch (#210).
pub const ASR_POLICY: &str =
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR";
/// Office suite install root, present when the suite is installed (#210).
pub const OFFICE_INSTALL_ROOT: &str = r"SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot";
/// Office suite install root of a 32-bit MSI install on 64-bit Windows (#210).
pub const OFFICE_INSTALL_ROOT_WOW64: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Common\InstallRoot";
/// Office suite streaming-install configuration key (#210).
pub const OFFICE_STREAMING_INSTALL: &str = r"SOFTWARE\Microsoft\Office\ClickToRun\Configuration";
/// Office suite MSI per-application key root; an installed application has
/// `<root>\<App>\InstallRoot` (#210).
pub const OFFICE_APP_ROOT: &str = r"SOFTWARE\Microsoft\Office\16.0";
/// Office suite 32-bit MSI per-application key root on 64-bit Windows (#210).
pub const OFFICE_APP_ROOT_WOW64: &str = r"SOFTWARE\WOW6432Node\Microsoft\Office\16.0";
/// Office suite streaming-install per-application key root, in the
/// streaming install's virtual machine hive (#210).
pub const OFFICE_STREAMING_APP_ROOT: &str =
    r"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Microsoft\Office\16.0";
/// Office suite 32-bit streaming-install per-application key root (#210).
pub const OFFICE_STREAMING_APP_ROOT_WOW64: &str = r"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software\Wow6432Node\Microsoft\Office\16.0";
/// Registered application paths; an installed application's executable has
/// a subkey here, whatever the install technology (#210).
pub const APP_PATHS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
/// Registered application paths of 32-bit applications on 64-bit Windows (#210).
pub const APP_PATHS_WOW64: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths";
/// Local account records in the security accounts database, by RID in
/// eight-digit uppercase hex (SYSTEM only; #210).
pub const SAM_ACCOUNT_USERS: &str = r"SAM\SAM\Domains\Account\Users";
/// Local administrator password management state from the device
/// management channel (#210, ISM-1685).
pub const LOCAL_ADMIN_PASSWORD_CSP: &str = r"SOFTWARE\Microsoft\Policies\LAPS";
/// Local administrator password management Group Policy key (#210, ISM-1685).
pub const LOCAL_ADMIN_PASSWORD_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\LAPS";
/// Legacy local administrator password management Group Policy key (#210, ISM-1685).
pub const LOCAL_ADMIN_PASSWORD_LEGACY_POLICY: &str = r"SOFTWARE\Policies\Microsoft Services\AdmPwd";
/// The OS developer-mode setting (#169): `AllowDevelopmentWithoutDevLicense`
/// = 1 when developer mode is on.
pub const APP_MODEL_UNLOCK: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock";
/// The value under [`APP_MODEL_UNLOCK`] for developer mode (#169).
pub const ALLOW_DEV_WITHOUT_LICENSE: &str = "AllowDevelopmentWithoutDevLicense";
/// The loader options of the running boot (`SystemStartOptions`, #169).
pub const CONTROL_KEY: &str = r"SYSTEM\CurrentControlSet\Control";
/// The value under [`CONTROL_KEY`] holding the running boot's options.
pub const SYSTEM_START_OPTIONS: &str = "SystemStartOptions";
/// Hypervisor-enforced code integrity scenario key (#169): `Enabled` = 1.
pub const HVCI_SCENARIO: &str =
    r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
/// Code-integrity configuration (#169): `VulnerableDriverBlocklistEnable` = 0
/// turns the vulnerable-driver blocklist off.
pub const CI_CONFIG: &str = r"SYSTEM\CurrentControlSet\Control\CI\Config";
/// The value under [`CI_CONFIG`] for the vulnerable-driver blocklist.
pub const VULNERABLE_DRIVER_BLOCKLIST: &str = "VulnerableDriverBlocklistEnable";
/// The value under [`CURRENT_VERSION`] holding the OS build number, a
/// string such as `22621`.
pub const CURRENT_BUILD_NUMBER: &str = "CurrentBuildNumber";
/// The value under [`CI_POLICY_KEY`] holding the Smart App Control state:
/// 1 is on (enforced), 2 evaluation, 0 off.
pub const SMART_APP_CONTROL_STATE: &str = "VerifiedAndReputablePolicyState";
/// The value under [`CI_POLICY_KEY`] that is 1 when the OS edition runs in
/// S mode.
pub const S_MODE_POLICY: &str = "SkuPolicyRequired";

/// The part of a component-store folder name that marks the operating
/// system's own hotpatches, in lower case, with its publisher's key token.
pub const HOTPATCH_COMPONENT: &str = "_microsoft-windows-hotpatches_31bf3856ad364e35_";
