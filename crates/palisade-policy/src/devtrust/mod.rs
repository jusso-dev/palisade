//! Developer toolchain allowances: compilers, build engines, and package managers (#165).
//!
//! A [`Toolchain`] policy object describes an approved developer toolchain and
//! explicitly bounds what trust its process tree passes to outputs and child
//! processes: by depth ([`TrustMode::ChainedBuilder`]), file type
//! ([`OutputType`]), location ([`OutputLocation`]), network provenance
//! (`network_origin_guard`), and interpreter argument rules
//! ([`InterpreterRestriction`]).
//!
//! # Module layout
//!
//! - [`model`]: [`Toolchain`], [`ToolchainKind`], [`TrustMode`], [`ProcessMatcher`],
//!   validation, and blocklist-exception records.
//! - [`package_policy`]: [`PackagePolicy`] for package managers (allowed
//!   registries, install-script containment/blocking, fetched-binary trust,
//!   lockfile integrity verification, and project-local tool shim gating).
//! - [`catalogue`]: versioned, opt-in, vendor-neutral curated toolchain catalogue
//!   covering all ten tool families and flagging ISM-1544 blocklist conflicts.
//! - [`evaluate`]: pure, deterministic evaluation of toolchain outputs
//!   ([`evaluate_toolchain_output`]) and spawned children
//!   ([`evaluate_toolchain_child`]).
//! - [`propose`]: discovery-assisted authoring ([`propose_toolchains`]) from
//!   developer audit-window observations.

#![forbid(unsafe_code)]

pub mod catalogue;
pub mod evaluate;
pub mod model;
pub mod package_policy;
pub mod propose;

#[cfg(test)]
mod tests;

pub use catalogue::{
    CATALOGUE_VERSION, CatalogueEntry, EnableError, EnableOutcome, ToolchainCatalogue,
    ToolchainFamily, builtin_catalogue, enable_catalogue_entry,
};
pub use evaluate::{
    ChildDecision, ChildEffect, ChildSpawnFacts, EvalContext, OutputDecision, OutputEffect,
    OutputFacts, OutputOrigin, ProcessFacts, ReasonCode, evaluate_interpreter_restrictions,
    evaluate_toolchain_child, evaluate_toolchain_output,
};
pub use model::{
    BlocklistExceptionRecord, DEFAULT_CHAIN_MAX_DEPTH, ExceptionStatus, InterpreterAction,
    InterpreterRestriction, LintSeverity, MAX_CHAIN_MAX_DEPTH, OutputLocation, OutputType,
    ProcessMatcher, Toolchain, ToolchainKind, ToolchainValidationReport, TrustMode,
    ValidationIssue, VersionBound, is_valid_sha256_hex, normalize_win_path, validate_toolchain,
};
pub use package_policy::{
    InstallScriptAction, InstallScriptCheck, InstallScriptContainment, InstallScriptsPolicy,
    LockfileFormat, LockfileIntegrity, PackagePolicy, RegistryCheck, RegistryRule, ShimKind,
    ShimMatch, TrustFetchedBinaries, check_install_script_action, check_registry_access,
    evaluate_project_local_shim, ignore_scripts_flag, is_project_local_shim,
    validate_package_policy, verify_lockfile_hash,
};
pub use propose::{
    AuditObservation, ObservedChild, ObservedOutput, ProposedToolchain, propose_toolchains,
};
