//! Self-service application catalogue on the device (#145).
//!
//! The tray sends `CatalogueInstall{item_id}` to the service, which runs
//! [`installer::SelfServiceInstaller`]: it checks the entitlement with the
//! server (or the cached offline entitlement for `offline_allowed` items),
//! stages the installer in a SYSTEM-owned folder with streaming SHA-256
//! verification that fails closed and raises a tamper alert, applies the
//! item's scoped grant (rule overlay and/or an install window over the
//! installer's process tree, never a blanket allow), runs the installer,
//! and confirms the result with [`detect`]'s detection rules (file and
//! version, registry key or value, Windows Installer product code).
//!
//! The catalogue sits on top of enforcement and never replaces it.

#![forbid(unsafe_code)]

pub mod detect;
pub mod installer;

#[cfg(test)]
mod tests;
