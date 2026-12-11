//! Ephemeral hash-scoped trust for local developer build outputs (#168).
//!
//! Instead of trusting whole build folders or parent IDE processes, Palisade
//! trusts specific output digests produced by approved toolchains on this
//! device, for this user, for a bounded lifetime. Trust is revoked
//! automatically when the file changes, the TTL expires, developer mode ends,
//! device risk rises, or the toolchain definition changes.
//!
//! - [`model`]: policy configuration ([`EphemeralTrustPolicy`]), trust records
//!   ([`EphemeralTrustEntry`]), origin classification, validation, and policy
//!   linting.
//! - [`evaluate`]: pure, deterministic execution and image-load evaluation
//!   ([`evaluate_ephemeral_trust`]) with copy-containment and sliding-TTL
//!   calculation.

#![forbid(unsafe_code)]

pub mod evaluate;
pub mod model;

#[cfg(test)]
mod tests;

pub use evaluate::{
    ALLOW_REASON_EPHEMERAL_BUILD_TRUST, EphemeralTrustDecision, EphemeralTrustDenyReason,
    EphemeralTrustRequest, ExecutionKind, evaluate_ephemeral_trust, is_path_in_output_locations,
    normalize_path,
};
pub use model::{
    BuilderProcess, DEFAULT_MAX_ENTRIES_PER_USER, DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_MAX_LIFETIME_HOURS, DEFAULT_TTL_HOURS, EphemeralTrustEntry, EphemeralTrustLintCode,
    EphemeralTrustLintFinding, EphemeralTrustLintSeverity, EphemeralTrustPolicy,
    EphemeralTrustScope, EphemeralTrustSource, EphemeralTrustValidationError, FileId, FileOrigin,
    MAX_TTL_HOURS, SECONDS_PER_HOUR, SelfAuthoriseRemember, ToolchainTrustMode,
};
