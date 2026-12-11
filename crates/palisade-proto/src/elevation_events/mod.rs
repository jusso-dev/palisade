//! Elevation and privilege event schema (#162).
//!
//! - [`taxonomy`]: every `elevation.*` and `privilege.*` event kind and
//!   decision outcome, the common field set (a superset of ISM-0585), the
//!   stable `Palisade/Elevation` event log IDs, child-event aggregation by
//!   `elevation_id`, and the schema conformance validator.
//! - [`pseudonym`]: per-tenant HMAC-SHA256 pseudonyms for
//!   `audit_level=anonymous`, so per-user and per-host counts survive
//!   anonymisation.
//!
//! ISM-1509 and ISM-1650: privileged access and privileged group events are
//! logged centrally. ISM-0585 and ISM-1959: required fields in a structured
//! format.

#![forbid(unsafe_code)]

pub mod pseudonym;
pub mod taxonomy;

#[cfg(test)]
mod tests;

pub use pseudonym::{
    IdentifierClass, PSEUDONYM_PREFIX, PseudonymKey, PseudonymKeyError, is_pseudonym,
};
pub use taxonomy::{
    ADMINISTRATORS_GROUP_SID, AuditLevel, ChildAggregator, ChildSummary, ChildrenPolicy,
    ConformanceError, DeElevationMode, DecisionOutcome, DeviceInfo, EVENT_LOG_CHANNEL,
    ElevationEvent, EventCategory, EventKind, GroupChange, LaunchSource, LogonInfo,
    MAX_PARENT_DEPTH, MfaClaims, Mode, ProcessInfo, RiskResult, RuleRef, SessionInfo, TargetType,
    TokenProfileRef, UserInfo, UserType, check_single_terminal, event_log_id, validate,
};
