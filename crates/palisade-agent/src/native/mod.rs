//! Agent-side OS-native policy deployment, 3-generation Last-Known-Good (LKG)
//! store, dead-man switch rollback, ADR 0018 emergency invariant, and endpoint
//! drift reconciliation (#88, #89, #91).

#![forbid(unsafe_code)]

pub mod deployer;
pub mod reconcile;
pub mod rollback;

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
