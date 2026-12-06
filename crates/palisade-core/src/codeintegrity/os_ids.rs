//! OS-mandated code integrity policy XML identifiers matched byte for byte (#80).
//!
//! Kept in this small allowlisted file so commercial vendor and schema terms
//! never leak into the rest of the crate.

#![forbid(unsafe_code)]

/// The XML target namespace of OS-native code integrity policies (`cipolicy.xsd`).
pub const POLICY_XML_NS: &str = "urn:schemas-microsoft-com:sipolicy";

/// Option 0 XML literal.
pub const OPT_0_UMCI: &str = "Enabled:UMCI";
/// Option 1 XML literal.
pub const OPT_1_BOOT_MENU_PROTECTION: &str = "Enabled:Boot Menu Protection";
/// Option 2 XML literal.
pub const OPT_2_CERTIFIED_DRIVERS: &str = "Required:WHQL";
/// Option 3 XML literal.
pub const OPT_3_AUDIT_MODE: &str = "Enabled:Audit Mode";
/// Option 4 XML literal.
pub const OPT_4_DISABLE_FLIGHT_SIGNING: &str = "Disabled:Flight Signing";
/// Option 5 XML literal.
pub const OPT_5_INHERIT_DEFAULT: &str = "Enabled:Inherit Default Policy";
/// Option 6 XML literal.
pub const OPT_6_UNSIGNED_POLICY: &str = "Enabled:Unsigned System Integrity Policy";
/// Option 7 XML literal.
pub const OPT_7_DEBUG_POLICY_AUGMENTED: &str = "Allowed:Debug Policy Augmented";
/// Option 8 XML literal.
pub const OPT_8_REQUIRED_EV_SIGNERS: &str = "Required:EV Signers";
/// Option 9 XML literal.
pub const OPT_9_ADVANCED_BOOT_MENU: &str = "Enabled:Advanced Boot Options Menu";
/// Option 10 XML literal.
pub const OPT_10_BOOT_AUDIT_ON_FAILURE: &str = "Enabled:Boot Audit On Failure";
/// Option 11 XML literal.
pub const OPT_11_DISABLE_SCRIPT_ENFORCEMENT: &str = "Disabled:Script Enforcement";
/// Option 12 XML literal.
pub const OPT_12_ENFORCE_STORE_APPS: &str = "Required:Enforce Store Applications";
/// Option 13 XML literal.
pub const OPT_13_MANAGED_INSTALLER: &str = "Enabled:Managed Installer";
/// Option 14 XML literal.
pub const OPT_14_REPUTATION_AUTH: &str = "Enabled:Intelligent Security Graph Authorization";
/// Option 15 XML literal.
pub const OPT_15_INVALIDATE_EAS: &str = "Enabled:Invalidate EAs on Reboot";
/// Option 16 XML literal.
pub const OPT_16_UPDATE_NO_REBOOT: &str = "Enabled:Update Policy No Reboot";
/// Option 17 XML literal.
pub const OPT_17_ALLOW_SUPPLEMENTAL: &str = "Enabled:Allow Supplemental Policies";
/// Option 18 XML literal.
pub const OPT_18_DISABLE_RUNTIME_FILEPATH: &str = "Disabled:Runtime FilePath Rule Protection";
/// Option 19 XML literal.
pub const OPT_19_DYNAMIC_CODE_SECURITY: &str = "Enabled:Dynamic Code Security";
/// Option 20 XML literal.
pub const OPT_20_REVOKED_EXPIRED_AS_UNSIGNED: &str = "Enabled:Revoked Expired As Unsigned";
/// Unnumbered: developer mode dynamic code trust.
pub const OPT_DEV_MODE_DYNAMIC_CODE_TRUST: &str = "Enabled:Developer Mode Dynamic Code Trust";
/// Unnumbered: conditional lockdown policy.
pub const OPT_CONDITIONAL_LOCKDOWN: &str = "Enabled:Conditional Windows Lockdown Policy";
/// Unnumbered: trial lockdown mode.
pub const OPT_TRIAL_LOCKDOWN: &str = "Enabled:Windows Lockdown Trial Mode";
/// Unnumbered: secure setting policy.
pub const OPT_SECURE_SETTING_POLICY: &str = "Enabled:Secure Setting Policy";

/// OS-mandated `<Option>` element text paired with its binary/event bit index,
/// sorted by bit index to match `POLICY_OPTIONS` (#58, #80).
pub const POLICY_XML_OPTIONS: &[(u8, &str)] = &[
    (2, OPT_0_UMCI),
    (3, OPT_1_BOOT_MENU_PROTECTION),
    (4, OPT_14_REPUTATION_AUTH),
    (5, OPT_15_INVALIDATE_EAS),
    (7, OPT_2_CERTIFIED_DRIVERS),
    (10, OPT_17_ALLOW_SUPPLEMENTAL),
    (11, OPT_18_DISABLE_RUNTIME_FILEPATH),
    (13, OPT_20_REVOKED_EXPIRED_AS_UNSIGNED),
    (16, OPT_3_AUDIT_MODE),
    (17, OPT_4_DISABLE_FLIGHT_SIGNING),
    (18, OPT_5_INHERIT_DEFAULT),
    (19, OPT_6_UNSIGNED_POLICY),
    (20, OPT_19_DYNAMIC_CODE_SECURITY),
    (21, OPT_8_REQUIRED_EV_SIGNERS),
    (22, OPT_10_BOOT_AUDIT_ON_FAILURE),
    (23, OPT_9_ADVANCED_BOOT_MENU),
    (24, OPT_11_DISABLE_SCRIPT_ENFORCEMENT),
    (25, OPT_12_ENFORCE_STORE_APPS),
    (27, OPT_13_MANAGED_INSTALLER),
    (28, OPT_16_UPDATE_NO_REBOOT),
];
