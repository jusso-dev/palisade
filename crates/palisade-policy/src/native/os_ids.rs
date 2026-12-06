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
