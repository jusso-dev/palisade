//! Storage, USB and removable device control with approvals (#178).
//!
//! Pure policy logic, like the rest of this crate (ADR 0003): the agent
//! classifies volumes and devices and passes the facts in.
//!
//! - [`model`]: [`StoragePolicy`], interfaces, access kinds, device,
//!   program, encryption, path, user and schedule scopes, tenant
//!   [`StorageSettings`], and the shipped [`default_policies`].
//! - [`catalogue`]: device states (`unapproved`, `approved`, `banned`,
//!   `acknowledged`), approve or ban by model with serial exceptions or
//!   by serial, the device inventory and per-computer attach history.
//! - [`evaluate`]: [`evaluate_storage`] for one access and
//!   [`evaluate_volume`] for the per-volume verdict the filter caches.
//! - [`approval`]: user requests and the time-boxed permit policy an
//!   approval creates.
//! - [`optical`]: SCSI write commands that burning tools send, so disc
//!   burning can be blocked when optical writes are denied.

#![forbid(unsafe_code)]

pub mod approval;
pub mod catalogue;
pub mod evaluate;
pub mod model;
pub mod optical;

#[cfg(test)]
mod tests;

pub use approval::{
    ApprovalDecision, ApprovalError, GRANT_PRIORITY, MAX_GRANT_SECS, MIN_GRANT_SECS,
    StorageAccessRequest, grant_policy, prune_expired,
};
pub use catalogue::{
    AttachRecord, AttachReport, CatalogueEntry, DeviceCatalogue, DeviceRules, DeviceState,
    ModelRule, SerialRule, StateSource, device_key,
};
pub use evaluate::{
    StorageDecision, StorageReason, StorageRequest, StorageVerdict, VolumeVerdict,
    evaluate_storage, evaluate_volume, policy_applies,
};
pub use model::{
    AccessKind, DeviceIdentity, DevicePattern, DeviceScope, EncryptionFilter, LocalTime,
    ProgramIdentity, ProgramPattern, ProgramScope, StorageAccess, StorageAction, StorageInterface,
    StoragePolicy, StoragePolicyError, StoragePolicyMode, StoragePrecedence, StorageSchedule,
    StorageSettings, VirtualDiskTreatment, default_policies,
};
pub use optical::{block_pass_through, is_optical_write_cdb};
