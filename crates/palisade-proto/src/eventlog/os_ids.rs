//! Identifiers the OS matches byte for byte.

#![forbid(unsafe_code)]

/// The namespace of rendered event-log XML.
pub const EVENT_NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";

/// Windows policy management executable used to enumerate active code-integrity policies.
pub const POLICY_LIST_EXECUTABLE: &str = "CiTool.exe";

/// Provider names for the policy and file reputation claim fields on origin evaluations.
pub const REPUTATION_ENABLED: &str = "SmartlockerEnabled";
/// Whether the OS observed the reputation claim in this evaluation.
pub const PASSES_REPUTATION: &str = "PassesSmartlocker";

/// Namespace and `<Option>` literals delegated to the single authoritative table
/// in `palisade-core::codeintegrity` (#58, #80).
pub use palisade_core::codeintegrity::{POLICY_XML_NS, POLICY_XML_OPTIONS};
