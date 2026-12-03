//! Identifiers the OS matches byte for byte. They name the OS vendor, so
//! this file is excluded from the banned-terms scan (`docs/banned-terms.txt`).

#![forbid(unsafe_code)]

/// The namespace of rendered event-log XML.
pub const EVENT_NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";

/// Windows policy management executable used to enumerate active code-integrity policies.
pub const POLICY_LIST_EXECUTABLE: &str = "CiTool.exe";

/// Provider names for the policy and file reputation claim fields on origin evaluations.
pub const REPUTATION_ENABLED: &str = "SmartlockerEnabled";
/// Whether the OS observed the reputation claim in this evaluation.
pub const PASSES_REPUTATION: &str = "PassesSmartlocker";

/// Namespace of an OS code integrity policy XML document.
pub const POLICY_XML_NS: &str = "urn:schemas-microsoft-com:sipolicy";

/// OS-mandated `<Option>` element text in a code integrity policy XML document,
/// paired with the corresponding bit index in `palisade_core::codeintegrity::POLICY_OPTIONS`
/// (reported in event 3099 `Options`; #58).
pub const POLICY_XML_OPTIONS: &[(u8, &str)] = &[
    (2, "Enabled:UMCI"),
    (3, "Enabled:Boot Menu Protection"),
    (4, "Enabled:Intelligent Security Graph Authorization"),
    (5, "Enabled:Invalidate EAs on Reboot"),
    (7, "Required:WHQL"),
    (10, "Enabled:Allow Supplemental Policies"),
    (11, "Disabled:Runtime FilePath Rule Protection"),
    (13, "Enabled:Revoked Expired As Unsigned"),
    (16, "Enabled:Audit Mode"),
    (17, "Disabled:Flight Signing"),
    (18, "Enabled:Inherit Default Policy"),
    (19, "Enabled:Unsigned System Integrity Policy"),
    (20, "Enabled:Dynamic Code Security"),
    (21, "Required:EV Signers"),
    (22, "Enabled:Boot Audit On Failure"),
    (23, "Enabled:Advanced Boot Options Menu"),
    (24, "Disabled:Script Enforcement"),
    (25, "Required:Enforce Store Applications"),
    (27, "Enabled:Managed Installer"),
    (28, "Enabled:Update Policy No Reboot"),
];
