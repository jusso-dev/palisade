//! OS-mandated native policy identifiers matched byte for byte (#80, #82, #86).
//!
//! Kept in this small allowlisted file so OS vendor/product schema strings are
//! isolated from the rest of `palisade-policy`.

#![forbid(unsafe_code)]

/// Target namespace of OS-native code integrity policy XML (`cipolicy.xsd`).
pub const SIPOLICY_XML_NS: &str = palisade_core::codeintegrity::POLICY_XML_NS;

/// Root XML element name of the legacy rule-collection policy schema (#86).
pub const RULECOLL_ROOT_ELEMENT: &str = "AppLockerPolicy";

/// User-writable OS crypto key directory excluded by the hardened baseline (#86).
pub const OS_WRITABLE_MACHINE_KEYS_PATH: &str =
    "%SYSTEM32%\\Microsoft\\Crypto\\RSA\\MachineKeys\\*";

/// Hardware-certification driver EKU OID (`1.3.6.1.4.1.311.10.3.5`).
pub const CERTIFIED_DRIVER_EKU_OID: &str = "1.3.6.1.4.1.311.10.3.5";

/// Hardware-certification driver EKU encoded value (DER OID with tag 0x06
/// replaced by 0x01 as required by the OS code integrity schema; #81).
pub const CERTIFIED_DRIVER_EKU_HEX: &str = "010A2B0601040182370A0305";

/// PowerShell host app manifest identifier for `<AppSetting AppManifest="...">` (#82).
pub const POWERSHELL_APP_MANIFEST: &str = "Microsoft.PowerShell";

/// Cached legacy rule-collection policy directory under `%SYSTEM32%` (#86).
pub const OS_RULECOLL_CACHE_DIR: &str = "%SYSTEM32%\\AppLocker";

/// Code integrity PKCS#7 encapsulated content-type OID (`1.3.6.1.4.1.311.79.1`, #85).
pub const OS_CI_POLICY_CONTENT_OID: &str = "1.3.6.1.4.1.311.79.1";

/// DER-encoded value bytes of [`OS_CI_POLICY_CONTENT_OID`] (excluding tag `0x06` and length).
pub const OS_CI_POLICY_CONTENT_OID_DER: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x4F, 0x01];

/// OS build-host PowerShell module name for XML-to-binary conversion (#84).
pub const OS_CONFIG_CI_MODULE: &str = "ConfigCI";

/// OS build-host PowerShell cmdlet converting policy XML to `.cip`/`.p7b` (#84).
pub const OS_CONVERT_CI_CMDLET: &str = "ConvertFrom-CIPolicy";

/// OS PowerShell cmdlet for applying legacy rule-collection policies (#86, #88).
pub const OS_SET_RULECOLL_CMDLET: &str = "Set-AppLockerPolicy";

/// OS PowerShell cmdlet for reading effective legacy rule-collection policies (#88).
pub const OS_GET_RULECOLL_CMDLET: &str = "Get-AppLockerPolicy";

/// OS code integrity management executable on Windows 11 22H2+ / Server 2025 (#89).
pub const OS_POLICY_TOOL_EXE: &str = "CiTool.exe";

/// OS code integrity WMI namespace (#89).
pub const OS_CI_WMI_NAMESPACE: &str = "root\\Microsoft\\Windows\\CI";

/// OS active multi-policy directory on the system volume (#89).
pub const OS_ACTIVE_CI_DIR: &str = "C:\\Windows\\System32\\CodeIntegrity\\CiPolicies\\Active";

/// OS legacy single-policy binary path on the system volume (#89).
pub const OS_LEGACY_SIPOLICY_PATH: &str = "C:\\Windows\\System32\\CodeIntegrity\\SiPolicy.p7b";

/// EFI System Partition relative directory for signed code integrity policies (#85, #89).
pub const OS_EFI_ACTIVE_CI_REL_DIR: &str = "EFI\\Microsoft\\Boot\\CiPolicies\\Active";

/// MDM Configuration Service Provider base URI for code integrity policies (#89).
pub const MDM_APPCONTROL_POLICIES_URI: &str = "./Vendor/MSFT/ApplicationControl/Policies";

/// MDM Configuration Service Provider base URI for legacy rule collections (#89).
pub const MDM_RULECOLL_RESTRICTIONS_URI: &str =
    "./Vendor/MSFT/AppLocker/ApplicationLaunchRestrictions";

/// Legacy MDM Configuration Service Provider URI for down-level single policy (#89).
pub const MDM_LEGACY_CI_POLICY_URI: &str = "./Vendor/MSFT/CodeIntegrity/Policy";

/// Kernel extended attribute name recording OS managed-installer / reputation origin (#88).
pub const OS_ORIGIN_CLAIM_EA_NAME: &str = "$KERNEL.SMARTLOCKER.ORIGINCLAIM";

/// Inbox vulnerable driver blocklist GUID (`{D2BDA982-CCF6-4344-AC5B-0B44427B6816}`, #87).
pub const OS_INBOX_DRIVER_BLOCKLIST_GUID: &str = "{D2BDA982-CCF6-4344-AC5B-0B44427B6816}";

/// Common Name substring identifying OS vendor Windows signing certificates (#91).
pub const OS_WINDOWS_SIGNER_CN: &str = "Microsoft Windows";

/// Common Name substring identifying OS vendor corporate signing certificates (#91).
pub const OS_VENDOR_SIGNER_CN: &str = "Microsoft Corporation";

/// TBS hash of the certificate authority that signs OS store applications.
pub const OS_STORE_PCA_TBS: &str =
    "FC9EDE3DCCA09186B2D3BF9B738A2050CB1A554DA2DCADB55F3F72EE17721378";

/// The separate tool that activates a policy on OS builds without
/// [`OS_POLICY_TOOL_EXE`].
pub const OS_POLICY_REFRESH_EXE: &str = "RefreshPolicy.exe";

/// TBS hash of the certificate authority that signs [`OS_POLICY_REFRESH_EXE`].
pub const OS_POLICY_REFRESH_PCA_TBS: &str =
    "F6F717A43AD9ABDDC8CEFDDE1C505462535E7D1307E630F9544A2D14FE8BF26E";

/// Per-user and per-machine office suite policy root, relative to the hive (#101).
pub const OFFICE_POLICY_ROOT: &str = r"Software\Policies\Microsoft\Office";

/// Per-user office suite preference root (Trust Center user choices), relative to the hive (#101).
pub const OFFICE_USER_ROOT: &str = r"Software\Microsoft\Office";

/// Policy key holding the VBA signature-scheme settings, relative to the hive (#101).
pub const VBA_POLICY_SECURITY: &str = r"Software\Policies\Microsoft\VBA\Security";

/// User preference key holding the VBA signature-scheme settings, relative to the hive (#101).
pub const VBA_USER_SECURITY: &str = r"Software\Microsoft\VBA\Security";

/// Office suite application registry subkeys, in `OfficeApp` declaration order:
/// word processor, spreadsheet, presentation, database, diagramming, desktop
/// publishing, mail client (#101).
pub const OFFICE_APP_SUBKEYS: [&str; 7] = [
    "Word",
    "Excel",
    "PowerPoint",
    "Access",
    "Visio",
    "Publisher",
    "Outlook",
];

/// Office suite application image names, in `OfficeApp` declaration order (#101).
pub const OFFICE_APP_IMAGES: [&str; 7] = [
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "msaccess.exe",
    "visio.exe",
    "mspub.exe",
    "outlook.exe",
];
