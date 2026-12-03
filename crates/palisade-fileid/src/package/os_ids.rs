//! Windows-defined XML namespace URIs and OS path identifiers required byte-for-byte.

/// Foundation namespace (default in Windows 10+ package manifests).
pub const FOUNDATION: &str = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";
/// 2010 package manifest namespace.
pub const APPX_2010: &str = "http://schemas.microsoft.com/appx/2010/manifest";
/// 2013 package manifest extension namespace.
pub const APPX_2013: &str = "http://schemas.microsoft.com/appx/2013/manifest";
/// Universal Application Platform namespace.
pub const UAP: &str = "http://schemas.microsoft.com/appx/manifest/uap/windows10";
/// UAP v3 namespace (app execution aliases).
pub const UAP3: &str = "http://schemas.microsoft.com/appx/manifest/uap/windows10/3";
/// Restricted capabilities namespace.
pub const RESCAP: &str =
    "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities";
/// Desktop extensions namespace.
pub const DESKTOP: &str = "http://schemas.microsoft.com/appx/manifest/desktop/windows10";
/// Bundle manifest 2013 namespace.
pub const BUNDLE_2013: &str = "http://schemas.microsoft.com/appx/2013/bundle";
/// Bundle manifest 2016 extension namespace.
pub const BUNDLE_2016: &str = "http://schemas.microsoft.com/appx/2016/bundle";
/// Block map namespace.
pub const BLOCK_MAP: &str = "http://schemas.microsoft.com/appx/2010/blockmap";

/// Path components under `%LOCALAPPDATA%` holding app execution aliases.
#[cfg(all(windows, feature = "os-trust", test))]
pub const ALIAS_DIR: [&str; 2] = ["Microsoft", "WindowsApps"];
