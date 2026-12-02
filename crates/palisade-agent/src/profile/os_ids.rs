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
