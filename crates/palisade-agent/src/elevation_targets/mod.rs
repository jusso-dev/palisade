//! Elevation target resolution and installer staging (#152).
//!
//! The rules and catalogues are pure data in
//! [`palisade_policy::elevation_targets`]. This module supplies their facts
//! at request time and prepares the launch:
//!
//! - [`resolver`]: registered uninstall entries (64- and 32-bit machine
//!   keys and the user's own), COM class registrations and their hosting
//!   server, verified signers and file-system writability.
//! - [`staging`]: hash-verified copies of installer packages in an
//!   administrators-only cache, and the temp-file protection ledger.
//!
//! The request flows here join the two: an uninstall request runs the
//! **registered** command for the named entry, never a user-supplied one;
//! a COM elevation moniker elevates only the class's hosting server.

#![forbid(unsafe_code)]

pub mod resolver;
pub mod staging;

#[cfg(test)]
mod tests;

use palisade_core::platform::{FileSystem, PlatformError, Registry, SignatureVerifier};
use palisade_fileid::installer::{InstallerIdentity, InstallerKind as PackageKind};
use palisade_policy::elevation_targets::{
    ComDecision, ComElevationRule, InstallerFacts, InstallerKind, InstallerOp, UninstallDecision,
    UninstallerRule, evaluate_com, evaluate_uninstall, parse_elevation_moniker,
};

pub use resolver::{
    ComResolveError, OsFolders, find_uninstall_entry, path_user_writable, resolve_com_class,
    uninstall_entries, verified_publisher,
};
pub use staging::{
    DiskStagingSink, InstallerStager, ProtectionLedger, STAGING_DIR_SDDL, StagedInstaller,
    StagingError, StagingSink,
};

/// The outcome of an uninstall request (`pal uninstall <name>`, the OS
/// apps list, or programs and features).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UninstallRequestOutcome {
    /// No registered entry has that name.
    NotFound,
    /// The rules' decision for the entry.
    Decided(UninstallDecision),
}

/// Resolves the named entry from the registry at request time and
/// evaluates the uninstaller rules for `op`.
pub fn uninstall_request<R: Registry>(
    registry: &R,
    user_sid: Option<&str>,
    rules: &[UninstallerRule],
    name: &str,
    op: InstallerOp,
    quiet: bool,
) -> Result<UninstallRequestOutcome, PlatformError> {
    let entries = uninstall_entries(registry, user_sid)?;
    Ok(
        find_uninstall_entry(&entries, name).map_or(UninstallRequestOutcome::NotFound, |e| {
            UninstallRequestOutcome::Decided(evaluate_uninstall(rules, e, op, quiet))
        }),
    )
}

/// Why a COM elevation request could not be decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComRequestError {
    /// The moniker is not an elevation moniker.
    Moniker(String),
    /// The class could not be resolved.
    Resolve(ComResolveError),
}

/// Decides an elevation moniker activation from the consent path: parses
/// the moniker, resolves the class and its server, and evaluates the
/// rules. Only the hosting server is ever elevated.
pub fn com_elevation_request<R: Registry, F: FileSystem, S: SignatureVerifier>(
    registry: &R,
    fs: &F,
    signatures: &S,
    folders: &OsFolders,
    rules: &[ComElevationRule],
    moniker: &str,
    user_sid: Option<&str>,
) -> Result<ComDecision, ComRequestError> {
    let parsed =
        parse_elevation_moniker(moniker).map_err(|e| ComRequestError::Moniker(e.to_string()))?;
    let facts = resolve_com_class(registry, fs, signatures, folders, &parsed.clsid, user_sid)
        .map_err(ComRequestError::Resolve)?;
    let system32 = format!(r"{}\System32", folders.system_root.trim_end_matches('\\'));
    Ok(evaluate_com(rules, &facts, &system32))
}

/// The installer rule facts of a parsed package. `publisher` is the
/// signer of a **valid** signature on the package (from the signature
/// backend), and `op` the requested operation.
#[must_use]
pub fn installer_facts(
    identity: &InstallerIdentity,
    publisher: Option<String>,
    op: InstallerOp,
) -> InstallerFacts {
    let kind = match identity.kind {
        PackageKind::Msp => InstallerKind::Msp,
        _ => InstallerKind::Msi,
    };
    let props = &identity.properties;
    let product_code = props
        .product_code
        .as_ref()
        .and_then(|g| g.canonical())
        .or_else(|| identity.patch_targets().first().and_then(|g| g.canonical()));
    InstallerFacts {
        product_code,
        upgrade_code: props.upgrade_code.as_ref().and_then(|g| g.canonical()),
        product_name: props.product_name.clone(),
        manufacturer: props.manufacturer.clone(),
        product_version: props.product_version_text.clone(),
        publisher,
        ..InstallerFacts::new(kind, op)
    }
}
