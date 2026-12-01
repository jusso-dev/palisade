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
