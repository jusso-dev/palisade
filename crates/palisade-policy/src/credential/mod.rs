//! Credential-theft protection and credential lures (#181).
//!
//! - [`config`]: the `CredentialProtection` and `CredentialLures` policy
//!   settings, per-group modes, targets, identity exclusions and the linter
//!   (a path-only exclusion is rejected).
//! - [`targets`]: the versioned definition file of third-party credential
//!   stores (`data/credential-targets.yaml`) and the owners allowed to use
//!   them.
//! - [`pattern`]: path patterns with captures, and normalisation of
//!   untrusted paths (volume shadow copy devices, `\\?\`, streams, `..`).
//! - [`guard`]: the pure evaluator. It decides file and registry access,
//!   handle requests on the local security authority process, and
//!   credential-harvesting and boot-tamper command lines.
//!
//! The OS store profile is built in and applies to every process. The
//! agent wires the evaluator to its event sources and the driver; the
//! lure lifecycle lives in `palisade-agent`.

#![forbid(unsafe_code)]

pub mod config;
pub mod guard;
pub mod os_ids;
pub mod pattern;
pub mod targets;

#[cfg(test)]
mod tests;

pub use config::{
    BUILTIN_LURE_NAMES, CredentialExclusion, CredentialGroup, CredentialLures,
    CredentialProtection, LintIssue, LureNames, LureResponse, ProtectionMode, ProtectionTargets,
    lint_lures, lint_protection, valid_account_name,
};
pub use guard::{
    CredentialGuard, DUAL_USE_OS_TOOLS, FileOp, Finding, FindingKind, HostScope,
    LSASS_PROTECTED_RIGHTS, ObjectKind, ProcessIdentity, RegistryOp,
};
pub use pattern::{NormalisedPath, PathEnv, PathPattern, PatternError, normalise};
pub use targets::{BUILTIN_TARGETS_YAML, CredentialTargets, TargetsError};
