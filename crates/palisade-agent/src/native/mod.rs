//! Agent-side OS-native policy enforcement: compiling the active policy for the
//! device, deployment, 3-generation Last-Known-Good (LKG) store, dead-man
//! switch rollback, ADR 0018 emergency invariant, drift repair and event
//! attribution (#88, #89, #90, #91).
//!
//! [`subsystem`] drives it; [`enforcer`] decides what to do next.

#![forbid(unsafe_code)]

pub mod compile;
pub mod deployer;
pub mod enforcer;
pub mod events;
mod lock;
pub mod reconcile;
mod relax;
pub mod resolve;
pub mod rollback;
pub mod subsystem;
pub mod tool;
#[cfg(windows)]
pub mod windows;

pub use deployer::{
    ApplyOutcome, DeployCaps, DeployError, FilesystemDeployBackend, InMemoryDeployBackend,
    NativeDeployBackend, NativeDeployer, SignedLintOverride, StagedBinaryUnit,
    compile_unit_to_staged,
};
pub use reconcile::{
    ActivePolicySnapshot, DriftStatus, ObservedPolicy, PolicyDriftEntry, ReconciliationReport,
    reconcile_plan,
};
pub use rollback::{
    DEFAULT_DEADMAN_SOAK_SECS, DeadManRollbackTimer, LkgGeneration, LkgStore, LkgUnitRecord,
    MAX_LKG_GENERATIONS, PostDeployHealth, RollbackDecision, RollbackError, RollbackTrigger,
    SafeModePolicy, VerifiedLkgUnit,
};
