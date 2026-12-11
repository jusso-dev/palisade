//! Server-side developer device profiles and audited developer mode (#163).
//!
//! - [`store`]: tenant-isolated [`DevModeStore`] tracking developer profiles,
//!   active/pending/suspended sessions, per-user and per-device session
//!   history, and top binaries allowed by developer allowances.
//! - [`routes`]: REST endpoints mounted under `/api/v1/dev-mode/*`.

#![forbid(unsafe_code)]

pub mod routes;
pub mod store;

#[cfg(test)]
mod tests;

pub use store::{
    DevAllowTelemetryInput, DevModeHistoryFilter, DevModeRequestInput, DevModeSessionRecord,
    DevModeStatusFilter, DevModeStore, DevModeStoreError, ProfileUpsertOutcome,
    SessionHistoryEntry, TopBinarySummary,
};
