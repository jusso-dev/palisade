//! CI build signing and auto-trust policy model and rule generator (#167).
//!
//! Pure, deterministic policy logic for trusting internally built and signed
//! artefacts by publisher + product + minimum version across deployment rings:
//!
//! - [`model`]: [`TrustedBuildSource`], [`MinVersionPolicy`], [`RingBinding`],
//!   [`BuildSigningCert`], [`SignedReleaseRecord`], [`EmergencyRevocation`],
//!   and validation (including strict `ring-dev` isolation from production).
//! - [`rules`]: version-floor and grace-period auto-expiry engine, Palisade
//!   file-publisher allow rule and deny-wins emergency revocation generator,
//!   and OS-native supplemental code integrity policy emission.
//!
//! Essential Eight / ISM mapping:
//! - ISM-0955 / ISM-1471: internal builds trusted by publisher + product rules.
//! - ISM-1582: ring floors and auto-expiry keep the ruleset current.
//! - ISM-1657: no folder exemptions are needed for internal software.

#![forbid(unsafe_code)]

pub mod model;
pub mod rules;

#[cfg(test)]
mod tests;

pub use model::{
    BuildSigningCert, BuildTrustValidationIssue, BuildVersion, CertProfile, DEFAULT_DEV_TTL_DAYS,
    DEFAULT_GRACE_PERIOD_DAYS, DEV_RING_NAME, EmergencyRevocation, MAX_ID_BYTES, MAX_LATEST_N,
    MinVersionPolicy, RevocationTarget, RingBinding, SECONDS_PER_DAY, SignedReleaseRecord,
    TrustedBuildSource, ValidationSeverity, has_errors, is_dev_ring_name, is_valid_sha256_hex,
};
pub use rules::{
    GeneratedRingPolicy, RingFloorComputation, TrustCheckOutcome, compute_all_ring_floors,
    compute_ring_floor, emit_supplemental_xml, generate_emergency_revocation_rule,
    generate_ring_policy, generate_source_policies, is_artefact_trusted_on_ring,
};
