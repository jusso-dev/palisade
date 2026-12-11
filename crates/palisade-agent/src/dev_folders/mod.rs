//! Endpoint runtime support for scoped development-folder exemptions and
//! performance exclusions (#164).
//!
//! - [`acl_guard`]: continuous 15-minute and security-descriptor-change ACL
//!   safety validator, junction/symlink/ancestor-reparse/removable-media
//!   rejection, immediate suspension alerting, and hardened per-user root
//!   provisioning helper plans.
//! - [`origin_db`]: HMAC-SHA-256-authenticated local origin database validating
//!   ADS tags against forgery, with degraded-mode (no minifilter -> audit-only)
//!   reporting.
//! - [`perf_tracker`]: hourly aggregated `perf_exclusion.hits` tracker that
//!   enforces execution checks even for unknown executables dropped in excluded
//!   build-cache paths, plus OS developer-volume attachment assessment.

#![forbid(unsafe_code)]

pub mod acl_guard;
pub mod origin_db;
pub mod perf_tracker;

pub use acl_guard::{
    ACL_RECHECK_INTERVAL_SECS, AclGuardAlert, AclInspectError, AclInspector, AclViolationKind,
    DevFolderAclGuard, EffectiveRights, FolderGuardState, PathSafetyProbe, PrincipalKind,
    PrincipalRights, ProvisionAce, ProvisionError, ProvisionExecutor, ProvisionPlan,
    ValidationOutcome, ValidationTrigger, VolumeKind, build_provision_plan,
};
pub use origin_db::{
    ADS_ORIGIN_TAG_VERSION, AdsOriginTag, DevOriginDb, DevOriginKey, FileOriginInput,
    MIN_ORIGIN_KEY_LEN, OriginDbError, OriginForgeryAlert, OriginTrackingMode, OriginVerifyResult,
    VerifiedOriginRecord,
};
pub use perf_tracker::{
    DevVolumeAssessment, HOUR_SECS, PerfExclusionHitsEvent, PerfExclusionTracker, TrackingDecision,
};

#[cfg(test)]
mod tests;
