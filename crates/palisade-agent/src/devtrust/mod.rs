//! Runtime developer toolchain builder-taint tracking and origin attribution (#165).
//!
//! Propagates `(builder_id, toolchain_id, depth, network_touched)` across
//! process spawns using PID-reuse-safe [`palisade_core::platform::ProcessKey`]
//! identifiers, enforces [`palisade_policy::devtrust::TrustMode::ChainedBuilder`]
//! depth bounds, tags written executables as `built_by` vs `fetched` when
//! network activity occurs, and enforces E14 containment profiles on package
//! manager install scripts.

#![forbid(unsafe_code)]

pub mod taint;

#[cfg(test)]
mod tests;

pub use taint::{
    BuilderTaint, BuilderTaintTracker, DEFAULT_CAPACITY, DEFAULT_EXITED_TTL_MICROS, FileOriginTag,
    SpawnEvent, SpawnOutcome, TaintMetrics, WrittenFileOrigin,
};
