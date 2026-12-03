//! Operating-system identifiers that Windows matches byte for byte.
//!
//! Unattended Windows setup (`autounattend.xml`) only recognises its XML
//! namespaces and setup component names verbatim, and `wevtutil` exports OS
//! event channels by exact channel name. Keeping every such literal in this
//! single file lets `docs/banned-terms.txt` allowlist one path while keeping
//! the rest of the crate vendor-neutral.

/// Root XML namespace of Windows unattended answer files (`autounattend.xml`).
pub const UNATTEND_XMLNS: &str = "urn:schemas-microsoft-com:unattend";

/// Windows Component Manifest XML namespace used inside `autounattend.xml`.
pub const WCM_XMLNS: &str = "http://schemas.microsoft.com/WMIConfig/2002/State";

/// XML Schema Instance namespace used in `autounattend.xml`.
pub const XSI_XMLNS: &str = "http://www.w3.org/2001/XMLSchema-instance";

/// Component name for Windows Setup disk and image selection.
pub const COMP_SETUP: &str = "Microsoft-Windows-Setup";

/// Component name for Windows Setup internationalisation settings.
pub const COMP_INTL_PE: &str = "Microsoft-Windows-International-Core-WinPE";

/// Component name for specialised internationalisation settings.
pub const COMP_INTL_CORE: &str = "Microsoft-Windows-International-Core";

/// Component name for shell setup, local accounts, timezone, and first-logon commands.
pub const COMP_SHELL_SETUP: &str = "Microsoft-Windows-Shell-Setup";

/// Component name for unattended networking and firewall configuration.
pub const COMP_FIREWALL: &str = "Networking-MPSSVC-Svc";

/// Component public-key token required by Windows unattended setup.
pub const PUBLIC_KEY_TOKEN: &str = "31bf3856ad364e35";

/// OS code-integrity operational event-log channel.
pub const CHANNEL_CODE_INTEGRITY: &str = "Microsoft-Windows-CodeIntegrity/Operational";

/// Legacy OS rule-collection executable and DLL event-log channel.
pub const CHANNEL_LEGACY_EXE_DLL: &str = "Microsoft-Windows-AppLocker/EXE and DLL";

/// Legacy OS rule-collection MSI and script event-log channel.
pub const CHANNEL_LEGACY_MSI_SCRIPT: &str = "Microsoft-Windows-AppLocker/MSI and Script";

/// Standard Windows System event-log channel.
pub const CHANNEL_SYSTEM: &str = "System";

/// Standard Windows Application event-log channel.
pub const CHANNEL_APPLICATION: &str = "Application";

/// Hypervisor management module name on Windows hosts.
pub const HYPERV_MODULE: &str = "Hyper-V";

/// Optional Windows feature name for enabling the built-in hypervisor on Windows hosts.
pub const HYPERV_OPTIONAL_FEATURE: &str = "Microsoft-Hyper-V";

/// Default channels exported by `wevtutil epl` during evidence collection.
pub const EVIDENCE_CHANNELS: &[(&str, &str)] = &[
    (CHANNEL_SYSTEM, "System.evtx"),
    (CHANNEL_APPLICATION, "Application.evtx"),
    (CHANNEL_CODE_INTEGRITY, "CodeIntegrity-Operational.evtx"),
    (CHANNEL_LEGACY_EXE_DLL, "LegacyPolicy-ExeDll.evtx"),
    (CHANNEL_LEGACY_MSI_SCRIPT, "LegacyPolicy-MsiScript.evtx"),
];
