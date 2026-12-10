//! Identifiers the OS defines byte for byte. Two of them name the OS vendor,
//! so this file is excluded from the banned-terms scan
//! (`docs/banned-terms.txt`).

#![forbid(unsafe_code)]

/// Where cloud file-sync providers register their sync roots (`HKLM`). Each
/// subkey is one provider registration; its `UserSyncRoots` subkey has one
/// value per user, named by the user's SID, whose data is the root folder.
pub const SYNC_ROOT_MANAGER: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";

/// The publisher of the OS's own signed images.
pub const OS_PUBLISHER: &str = "Microsoft Windows";

/// The product name in the version resource of the OS's own images.
pub const OS_PRODUCT: &str = "Microsoft\u{ae} Windows\u{ae} Operating System";
