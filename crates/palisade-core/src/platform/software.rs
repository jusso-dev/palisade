//! Installed software inventory platform abstraction (#60).
//!
//! Enumerates installed software entries across machine and loaded user
//! Uninstall registry keys, Windows Installer (MSI) product registrations, and
//! installed packaged apps, through a platform trait so the linking and
//! refresh logic can be tested on any OS.

use alloc::{string::String, vec::Vec};

use super::Result;

/// Where an installed software entry was discovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum SoftwareSource {
    /// 64-bit machine-wide Uninstall registry key.
    UninstallMachine64,
    /// 32-bit (`WOW6432Node`) machine-wide Uninstall registry key.
    UninstallMachine32,
    /// Per-user Uninstall registry key under a loaded profile hive.
    UninstallUser,
    /// Windows Installer (MSI) product registration.
    MsiProduct,
    /// Installed packaged app (MSIX / AppX, #53).
    PackagedApp,
}

/// One installed software record reported by the operating system.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct SoftwareEntry {
    /// Where this record came from.
    pub source: SoftwareSource,
    /// Stable identifier within its source (registry subkey name, product code,
    /// or package full name).
    pub id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Installed version string, if recorded.
    pub version: Option<String>,
    /// Publisher name, if recorded.
    pub publisher: Option<String>,
    /// Normalized install root directory, if known.
    pub install_location: Option<String>,
    /// Install date string (for example `YYYYMMDD`), if recorded.
    pub install_date: Option<String>,
    /// Windows Installer `ProductCode` GUID, if applicable.
    pub product_code: Option<String>,
    /// Windows Installer `UpgradeCode` GUID, if applicable.
    pub upgrade_code: Option<String>,
    /// Packaged app family name (PFN), if applicable.
    pub package_family_name: Option<String>,
    /// User SID for per-user installations, if applicable.
    pub user_sid: Option<String>,
}

/// Platform reader for installed software inventory (#60).
pub trait SoftwareInventoryReader: Send + Sync {
    /// Enumerates installed software entries from machine and loaded user
    /// Uninstall keys, MSI product registrations, and packaged apps.
    fn installed_software(&self) -> Result<Vec<SoftwareEntry>>;
}
