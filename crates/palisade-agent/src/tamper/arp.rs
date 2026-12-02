//! Windows Add/Remove Programs (Programs and Features) uninstall visibility
//! control for policy option `ui.hide_uninstall` (#222).
//!
//! When `ui.hide_uninstall` is enabled in the active signed policy, the agent
//! sets `NoRemove = 1` and `NoModify = 1` on the Palisade MSI uninstall entry
//! under the OS per-machine Uninstall registry key ([`UNINSTALL_KEY_PATH`]).
//! When disabled (the default), `NoRemove` is cleared (`0`) and `NoModify` is
//! kept at the installer's default (`1` per `Palisade.wxs` `ARPNOMODIFY=1`, or
//! `0` when explicitly unhidden).
//!
//! The logic is pure against [`ArpRegistry`] so every branch is tested on all
//! platforms, with [`WindowsArpRegistry`] wired on Windows.

#![forbid(unsafe_code)]

use std::io;

/// Registry path holding 64-bit per-machine Add/Remove Programs entries.
pub use crate::profile::os_ids::UNINSTALL as UNINSTALL_KEY_PATH;

/// Expected `DisplayName` written by `packaging/wix/Palisade.wxs`.
pub const PALISADE_DISPLAY_NAME: &str = "Palisade";

/// Expected `Publisher` written by `packaging/wix/Palisade.wxs`.
pub const PALISADE_PUBLISHER: &str = "Palisade Project";

/// Registry value controlling the Uninstall button in Programs and Features.
pub const VALUE_NO_REMOVE: &str = "NoRemove";

/// Registry value controlling the Change/Modify button in Programs and Features.
pub const VALUE_NO_MODIFY: &str = "NoModify";

/// Minimal metadata read from one Uninstall subkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArpEntry {
    /// Subkey name (e.g., MSI ProductCode GUID `{...}`).
    pub subkey: String,
    /// `DisplayName` string value, if present.
    pub display_name: Option<String>,
    /// `Publisher` string value, if present.
    pub publisher: Option<String>,
    /// Current `NoRemove` DWORD value, if present.
    pub no_remove: Option<u32>,
    /// Current `NoModify` DWORD value, if present.
    pub no_modify: Option<u32>,
}

/// Platform seam over the OS per-machine Uninstall registry key ([`UNINSTALL_KEY_PATH`]).
pub trait ArpRegistry {
    /// Enumerates Uninstall subkeys and their relevant metadata.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the Uninstall hive cannot be enumerated.
    fn list_entries(&self) -> io::Result<Vec<ArpEntry>>;

    /// Writes a `REG_DWORD` value (`NoRemove` or `NoModify`) on `subkey`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the subkey cannot be opened or written.
    fn set_dword(&self, subkey: &str, name: &str, value: u32) -> io::Result<()>;
}

/// Desired ARP flag values derived from `ui.hide_uninstall`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpFlags {
    /// `NoRemove` DWORD (`1` hides Uninstall, `0` shows Uninstall).
    pub no_remove: u32,
    /// `NoModify` DWORD (`1` hides Modify/Change, `0` shows Modify/Change).
    pub no_modify: u32,
}

impl ArpFlags {
    /// Computes the target `NoRemove`/`NoModify` DWORDs for `hide_uninstall`.
    #[must_use]
    pub const fn for_policy(hide_uninstall: bool) -> Self {
        if hide_uninstall {
            Self {
                no_remove: 1,
                no_modify: 1,
            }
        } else {
            Self {
                no_remove: 0,
                no_modify: 0,
            }
        }
    }
}

/// Reconciles `NoRemove` and `NoModify` on every Palisade Uninstall entry in
/// `registry` to match `hide_uninstall` (`ui.hide_uninstall`).
///
/// Returns how many Palisade ARP entries were updated.
///
/// # Errors
///
/// Any registry enumeration or write failure.
pub fn apply_hide_uninstall(registry: &dyn ArpRegistry, hide_uninstall: bool) -> io::Result<usize> {
    let want = ArpFlags::for_policy(hide_uninstall);
    let mut updated = 0usize;
    for entry in registry.list_entries()? {
        if entry.display_name.as_deref() != Some(PALISADE_DISPLAY_NAME)
            || entry.publisher.as_deref() != Some(PALISADE_PUBLISHER)
        {
            continue;
        }
        let mut changed = false;
        if entry.no_remove != Some(want.no_remove) {
            registry.set_dword(&entry.subkey, VALUE_NO_REMOVE, want.no_remove)?;
            changed = true;
        }
        if entry.no_modify != Some(want.no_modify) {
            registry.set_dword(&entry.subkey, VALUE_NO_MODIFY, want.no_modify)?;
            changed = true;
        }
        if changed {
            updated += 1;
        }
    }
    Ok(updated)
}

/// Windows registry implementation backed by `HKLM`.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsArpRegistry;

#[cfg(windows)]
impl ArpRegistry for WindowsArpRegistry {
    fn list_entries(&self) -> io::Result<Vec<ArpEntry>> {
        let root = windows_registry::LOCAL_MACHINE
            .open(UNINSTALL_KEY_PATH)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let keys = root.keys().map_err(|e| io::Error::other(e.to_string()))?;
        let mut out = Vec::new();
        for subkey in keys {
            let Ok(child) = root.open(&subkey) else {
                continue;
            };
            out.push(ArpEntry {
                subkey,
                display_name: child.get_string("DisplayName").ok(),
                publisher: child.get_string("Publisher").ok(),
                no_remove: child.get_u32(VALUE_NO_REMOVE).ok(),
                no_modify: child.get_u32(VALUE_NO_MODIFY).ok(),
            });
        }
        Ok(out)
    }

    fn set_dword(&self, subkey: &str, name: &str, value: u32) -> io::Result<()> {
        let path = format!(r"{UNINSTALL_KEY_PATH}\{subkey}");
        let key = windows_registry::LOCAL_MACHINE
            .create(&path)
            .map_err(|e| io::Error::other(e.to_string()))?;
        key.set_u32(name, value)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    struct MockArpRegistry {
        entries: Mutex<BTreeMap<String, ArpEntry>>,
    }

    impl MockArpRegistry {
        fn new(items: Vec<ArpEntry>) -> Self {
            let map = items.into_iter().map(|e| (e.subkey.clone(), e)).collect();
            Self {
                entries: Mutex::new(map),
            }
        }

        fn get(&self, subkey: &str) -> ArpEntry {
            self.entries.lock().unwrap().get(subkey).cloned().unwrap()
        }
    }

    impl ArpRegistry for MockArpRegistry {
        fn list_entries(&self) -> io::Result<Vec<ArpEntry>> {
            Ok(self.entries.lock().unwrap().values().cloned().collect())
        }

        fn set_dword(&self, subkey: &str, name: &str, value: u32) -> io::Result<()> {
            let mut guard = self.entries.lock().unwrap();
            let entry = guard
                .get_mut(subkey)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, subkey))?;
            match name {
                VALUE_NO_REMOVE => entry.no_remove = Some(value),
                VALUE_NO_MODIFY => entry.no_modify = Some(value),
                _ => {}
            }
            Ok(())
        }
    }

    #[test]
    fn hide_uninstall_sets_and_clears_noremove_and_nomodify_only_for_palisade() {
        let reg = MockArpRegistry::new(vec![
            ArpEntry {
                subkey: "{11111111-2222-3333-4444-555555555555}".to_owned(),
                display_name: Some(PALISADE_DISPLAY_NAME.to_owned()),
                publisher: Some(PALISADE_PUBLISHER.to_owned()),
                no_remove: None,
                no_modify: Some(1),
            },
            ArpEntry {
                subkey: "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_owned(),
                display_name: Some("Other App".to_owned()),
                publisher: Some("Other Vendor".to_owned()),
                no_remove: Some(0),
                no_modify: Some(0),
            },
        ]);

        // Enabling ui.hide_uninstall sets NoRemove=1 and NoModify=1 on Palisade only.
        assert_eq!(apply_hide_uninstall(&reg, true).unwrap(), 1);
        let pal = reg.get("{11111111-2222-3333-4444-555555555555}");
        assert_eq!(pal.no_remove, Some(1));
        assert_eq!(pal.no_modify, Some(1));
        let other = reg.get("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}");
        assert_eq!(other.no_remove, Some(0));
        assert_eq!(other.no_modify, Some(0));

        // Second pass is idempotent (0 changes).
        assert_eq!(apply_hide_uninstall(&reg, true).unwrap(), 0);

        // Disabling ui.hide_uninstall clears NoRemove=0 and NoModify=0.
        assert_eq!(apply_hide_uninstall(&reg, false).unwrap(), 1);
        let pal = reg.get("{11111111-2222-3333-4444-555555555555}");
        assert_eq!(pal.no_remove, Some(0));
        assert_eq!(pal.no_modify, Some(0));
    }
}
