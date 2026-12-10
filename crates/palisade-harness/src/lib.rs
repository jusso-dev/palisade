#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

pub mod artefact;
pub mod executor;
pub mod location;
mod os_ids;
pub mod plan;
pub mod report;
pub mod runner;

pub use artefact::{ArtefactKind, ArtefactManifest, ArtefactSet};
pub use plan::{HarnessConfig, Plan, build_plan};
pub use report::{Outcome, Report};
pub use runner::{Correlator, Executor, RunOptions, run};
