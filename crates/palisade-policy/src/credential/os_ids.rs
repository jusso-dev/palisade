//! OS credential-store locations the OS defines byte for byte (#181). Some
//! registry paths name the OS vendor, so this file is excluded from the
//! banned-terms scan (`docs/banned-terms.txt`).

#![forbid(unsafe_code)]

/// The directory database file on a domain controller.
pub const NTDS_DIT: &str = r"%SYSTEMROOT%\NTDS\ntds.dit";
/// The account database hive file.
pub const SAM_HIVE_FILE: &str = r"%SYSTEMROOT%\System32\config\SAM";
/// The LSA policy and secrets hive file.
pub const SECURITY_HIVE_FILE: &str = r"%SYSTEMROOT%\System32\config\SECURITY";
/// The system hive file, which holds the boot key.
pub const SYSTEM_HIVE_FILE: &str = r"%SYSTEMROOT%\System32\config\SYSTEM";
/// Hive backups the OS keeps beside the live hives.
pub const REGBACK_DIR: &str = r"%SYSTEMROOT%\System32\config\RegBack\*";
/// Per-user Credential Manager credential blobs (roaming).
pub const USER_CREDENTIALS_ROAMING: &str = r"%APPDATA%\Microsoft\Credentials\*";
/// Per-user Credential Manager credential blobs (local).
pub const USER_CREDENTIALS_LOCAL: &str = r"%LOCALAPPDATA%\Microsoft\Credentials\*";
/// Per-user Credential Manager vaults.
pub const USER_VAULT_LOCAL: &str = r"%LOCALAPPDATA%\Microsoft\Vault\**";
/// Per-user Credential Manager vaults (roaming).
pub const USER_VAULT_ROAMING: &str = r"%APPDATA%\Microsoft\Vault\**";
/// Per-user DPAPI master keys.
pub const USER_DPAPI_PROTECT: &str = r"%APPDATA%\Microsoft\Protect\**";
/// Machine DPAPI master keys.
pub const SYSTEM_DPAPI_PROTECT: &str = r"%SYSTEMROOT%\System32\Microsoft\Protect\**";
/// The local security authority process image.
pub const LSASS_IMAGE: &str = r"%SYSTEMROOT%\System32\lsass.exe";

/// The account database registry hive.
pub const SAM_KEY: &str = r"HKLM\SAM";
/// The LSA policy and secrets registry hive.
pub const SECURITY_KEY: &str = r"HKLM\SECURITY";
/// The LSA configuration key whose class names hold the boot key.
pub const LSA_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";
/// The autologon settings key.
pub const WINLOGON_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
/// The autologon cleartext password value under [`WINLOGON_KEY`].
pub const WINLOGON_DEFAULT_PASSWORD: &str = "DefaultPassword";
/// The digest authentication provider key.
pub const WDIGEST_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
/// The value that makes the digest provider keep cleartext credentials.
pub const WDIGEST_USE_LOGON_CREDENTIAL: &str = "UseLogonCredential";
/// The installer policy key, machine side.
pub const INSTALLER_POLICY_MACHINE: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer";
/// The installer policy key under a user hive (`HKCU` or `HKU\<sid>`).
pub const INSTALLER_POLICY_USER_SUFFIX: &str = r"SOFTWARE\Policies\Microsoft\Windows\Installer";
/// The value that makes every installer package run elevated.
pub const ALWAYS_INSTALL_ELEVATED: &str = "AlwaysInstallElevated";
