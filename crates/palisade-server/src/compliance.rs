//! Compliance evaluation (#17).
//!
//! - [`coverage`] (#209): where application control is actually in force
//!   across the fleet: asset classes, unregulated hosts, enforce or audit
//!   per file type and location class, blocklist posture, rule methods and
//!   degradation flags, with per-control outcomes for the control
//!   catalogue evaluators (#208).

pub mod coverage;
