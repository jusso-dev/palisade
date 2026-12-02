//! Installed software inventory (#60): enumerates Uninstall registry keys
//! (HKLM 64-bit, HKLM 32-bit, loaded user profiles), Windows Installer (MSI)
//! product registrations with upgrade codes, and installed packaged apps (#53),
//! links them to file inventory entries, and refreshes daily or on installer
//! events.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Duration;

use palisade_core::platform::{
    Hive, MonotonicTime, PlatformError, Registry, RegistryValue, Result as PlatformResult,
    SoftwareEntry, SoftwareInventoryReader, SoftwareSource,
};
use palisade_fileid::fsctx::fold_case;

use super::entry::InvEntry;
use super::store::{InventoryStore, StoreError};
use crate::profile::os_ids;

/// How often the software inventory refreshes in the absence of installer
/// events (daily, #60).
pub const SOFTWARE_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Decodes a 32-character Windows Installer packed GUID into canonical braced
/// GUID form (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
///
/// Windows Installer reverses the first three groups (8, 4, 4 hex chars) and
/// byte-swaps the remaining 8 bytes (each pair of hex chars).
#[must_use]
pub fn unpack_msi_guid(packed: &str) -> Option<String> {
    let bytes = packed.trim().as_bytes();
    if bytes.len() != 32 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let rev = |slice: &[u8]| -> String {
        slice
            .iter()
            .rev()
            .map(|&b| char::from(b.to_ascii_uppercase()))
            .collect()
    };
    let swap_pairs = |slice: &[u8]| -> String {
        let mut out = String::with_capacity(slice.len());
        for &[a, b] in slice.as_chunks::<2>().0 {
            out.push(char::from(b.to_ascii_uppercase()));
            out.push(char::from(a.to_ascii_uppercase()));
        }
        out
    };
    let g1 = rev(bytes.get(0..8)?);
    let g2 = rev(bytes.get(8..12)?);
    let g3 = rev(bytes.get(12..16)?);
    let g4 = swap_pairs(bytes.get(16..20)?);
    let g5 = swap_pairs(bytes.get(20..32)?);
    Some(format!("{{{g1}-{g2}-{g3}-{g4}-{g5}}}"))
}

/// Reads a non-empty string value (`REG_SZ` or `REG_EXPAND_SZ`) from `registry`.
fn reg_string(registry: &dyn Registry, hive: Hive, path: &str, name: &str) -> Option<String> {
    match registry.value(hive, path, name) {
        Ok(Some(RegistryValue::String(s) | RegistryValue::ExpandString(s))) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        _ => None,
    }
}

/// Reads a `REG_DWORD` value from `registry`.
fn reg_dword(registry: &dyn Registry, hive: Hive, path: &str, name: &str) -> Option<u32> {
    match registry.value(hive, path, name) {
        Ok(Some(RegistryValue::Dword(v))) => Some(v),
        _ => None,
    }
}

/// Whether `name` looks like a canonical braced GUID (`{...}` of length 38).
fn looks_like_guid(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 38
        && b.first() == Some(&b'{')
        && b.last() == Some(&b'}')
        && b.get(9) == Some(&b'-')
        && b.get(14) == Some(&b'-')
        && b.get(19) == Some(&b'-')
        && b.get(24) == Some(&b'-')
}

/// Normalises an install location string: trims quotes and trailing separators.
fn clean_install_location(raw: Option<String>) -> Option<String> {
    let text = raw?;
    let trimmed = text.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_trailing = trimmed.trim_end_matches(['\\', '/']);
    if without_trailing.len() == 2 && without_trailing.ends_with(':') {
        Some(format!("{without_trailing}\\"))
    } else if without_trailing.is_empty() {
        None
    } else {
        Some(without_trailing.to_owned())
    }
}

/// Enumerates one Uninstall key (`HKLM` 64/32 or `HKU\<SID>`).
fn read_uninstall_key(
    registry: &dyn Registry,
    hive: Hive,
    base: &str,
    source: SoftwareSource,
    user_sid: Option<&str>,
    upgrade_by_product: &BTreeMap<String, String>,
    out: &mut Vec<SoftwareEntry>,
) {
    let Ok(subkeys) = registry.subkeys(hive, base) else {
        return;
    };
    for subkey in subkeys {
        let key_path = format!("{base}\\{subkey}");
        // Skip hidden system components unless they still carry a DisplayName
        // and are not explicitly flagged `SystemComponent = 1`.
        if reg_dword(registry, hive, &key_path, "SystemComponent") == Some(1) {
            continue;
        }
        let Some(display_name) = reg_string(registry, hive, &key_path, "DisplayName") else {
            continue;
        };
        let version = reg_string(registry, hive, &key_path, "DisplayVersion");
        let publisher = reg_string(registry, hive, &key_path, "Publisher");
        let install_location =
            clean_install_location(reg_string(registry, hive, &key_path, "InstallLocation"));
        let install_date = reg_string(registry, hive, &key_path, "InstallDate");
        let product_code = looks_like_guid(&subkey).then(|| subkey.to_ascii_uppercase());
        let upgrade_code = product_code
            .as_deref()
            .and_then(|pc| upgrade_by_product.get(&pc.to_ascii_uppercase()))
            .cloned();
        out.push(SoftwareEntry {
            source,
            id: subkey,
            display_name,
            version,
            publisher,
            install_location,
            install_date,
            product_code,
            upgrade_code,
            package_family_name: None,
            user_sid: user_sid.map(str::to_owned),
        });
    }
}

/// Builds a map of canonical `ProductCode` -> canonical `UpgradeCode` from
/// `INSTALLER_UPGRADE_CODES`.
fn read_upgrade_codes(registry: &dyn Registry) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(upgrades) = registry.subkeys(Hive::LocalMachine, os_ids::INSTALLER_UPGRADE_CODES) else {
        return map;
    };
    for packed_upgrade in upgrades {
        let Some(upgrade_guid) = unpack_msi_guid(&packed_upgrade) else {
            continue;
        };
        let key_path = format!("{}\\{packed_upgrade}", os_ids::INSTALLER_UPGRADE_CODES);
        // Under each UpgradeCode key, Windows Installer lists packed product
        // codes as value names or subkeys depending on platform/mock layout.
        if let Ok(children) = registry.subkeys(Hive::LocalMachine, &key_path) {
            for packed_prod in children {
                if let Some(prod_guid) = unpack_msi_guid(&packed_prod) {
                    map.insert(prod_guid, upgrade_guid.clone());
                }
            }
        }
        if let Ok(Some(RegistryValue::MultiString(products))) =
            registry.value(Hive::LocalMachine, &key_path, "Products")
        {
            for packed_prod in products {
                if let Some(prod_guid) = unpack_msi_guid(&packed_prod) {
                    map.insert(prod_guid, upgrade_guid.clone());
                }
            }
        }
    }
    map
}

/// Enumerates Windows Installer product registrations from `Installer\Products`
/// and `Installer\UserData\<SID>\Products\<packed>\InstallProperties`.
fn read_msi_products(
    registry: &dyn Registry,
    upgrade_by_product: &BTreeMap<String, String>,
    out: &mut Vec<SoftwareEntry>,
) {
    let mut seen_products: BTreeMap<String, usize> = BTreeMap::new();

    // 1. UserData\<SID>\Products\<packed>\InstallProperties carries rich fields
    //    (DisplayName, DisplayVersion, Publisher, InstallLocation, InstallDate).
    if let Ok(sids) = registry.subkeys(Hive::LocalMachine, os_ids::INSTALLER_USER_DATA) {
        for sid in sids {
            let products_path = format!("{}\\{sid}\\Products", os_ids::INSTALLER_USER_DATA);
            let Ok(products) = registry.subkeys(Hive::LocalMachine, &products_path) else {
                continue;
            };
            for packed in products {
                let Some(product_code) = unpack_msi_guid(&packed) else {
                    continue;
                };
                let props = format!("{products_path}\\{packed}\\InstallProperties");
                let Some(display_name) =
                    reg_string(registry, Hive::LocalMachine, &props, "DisplayName")
                else {
                    continue;
                };
                let entry = SoftwareEntry {
                    source: SoftwareSource::MsiProduct,
                    id: product_code.clone(),
                    display_name,
                    version: reg_string(registry, Hive::LocalMachine, &props, "DisplayVersion"),
                    publisher: reg_string(registry, Hive::LocalMachine, &props, "Publisher"),
                    install_location: clean_install_location(reg_string(
                        registry,
                        Hive::LocalMachine,
                        &props,
                        "InstallLocation",
                    )),
                    install_date: reg_string(registry, Hive::LocalMachine, &props, "InstallDate"),
                    product_code: Some(product_code.clone()),
                    upgrade_code: upgrade_by_product.get(&product_code).cloned(),
                    package_family_name: None,
                    user_sid: (sid != "S-1-5-18").then_some(sid.clone()),
                };
                seen_products.insert(product_code, out.len());
                out.push(entry);
            }
        }
    }

    // 2. HKLM\SOFTWARE\Classes\Installer\Products\<packed> for machine-wide
    //    products not already enriched from UserData.
    if let Ok(products) = registry.subkeys(Hive::LocalMachine, os_ids::INSTALLER_PRODUCTS) {
        for packed in products {
            let Some(product_code) = unpack_msi_guid(&packed) else {
                continue;
            };
            if seen_products.contains_key(&product_code) {
                continue;
            }
            let key_path = format!("{}\\{packed}", os_ids::INSTALLER_PRODUCTS);
            let Some(display_name) =
                reg_string(registry, Hive::LocalMachine, &key_path, "ProductName")
            else {
                continue;
            };
            seen_products.insert(product_code.clone(), out.len());
            out.push(SoftwareEntry {
                source: SoftwareSource::MsiProduct,
                id: product_code.clone(),
                display_name,
                version: reg_string(registry, Hive::LocalMachine, &key_path, "Version"),
                publisher: None,
                install_location: None,
                install_date: None,
                product_code: Some(product_code.clone()),
                upgrade_code: upgrade_by_product.get(&product_code).cloned(),
                package_family_name: None,
                user_sid: None,
            });
        }
    }
}

/// Whether a subkey name under `HKEY_USERS` is a loaded user profile SID
/// (excluding `.DEFAULT` and `*_Classes`).
fn is_loaded_user_sid(name: &str) -> bool {
    name.starts_with("S-1-") && !name.ends_with("_Classes")
}

/// Collects installed software entries from the registry through the portable
/// [`Registry`] trait: HKLM 64-bit Uninstall, HKLM 32-bit Uninstall, loaded
/// user Uninstall keys, and Windows Installer (MSI) product registrations (#60).
#[must_use]
pub fn collect_from_registry(registry: &dyn Registry) -> Vec<SoftwareEntry> {
    let mut out = Vec::new();
    let upgrade_by_product = read_upgrade_codes(registry);

    // HKLM 64-bit and 32-bit Uninstall keys.
    read_uninstall_key(
        registry,
        Hive::LocalMachine,
        os_ids::UNINSTALL_64,
        SoftwareSource::UninstallMachine64,
        None,
        &upgrade_by_product,
        &mut out,
    );
    read_uninstall_key(
        registry,
        Hive::LocalMachine,
        os_ids::UNINSTALL_32,
        SoftwareSource::UninstallMachine32,
        None,
        &upgrade_by_product,
        &mut out,
    );

    // Loaded user hives under HKEY_USERS.
    if let Ok(sids) = registry.subkeys(Hive::Users, "") {
        for sid in sids {
            if !is_loaded_user_sid(&sid) {
                continue;
            }
            let uninstall = format!("{sid}\\{}", os_ids::USER_UNINSTALL_SUFFIX);
            read_uninstall_key(
                registry,
                Hive::Users,
                &uninstall,
                SoftwareSource::UninstallUser,
                Some(&sid),
                &upgrade_by_product,
                &mut out,
            );
            // Per-user MSI products if present.
            let user_msi = format!("{sid}\\{}", os_ids::USER_INSTALLER_PRODUCTS_SUFFIX);
            if let Ok(products) = registry.subkeys(Hive::Users, &user_msi) {
                for packed in products {
                    let Some(product_code) = unpack_msi_guid(&packed) else {
                        continue;
                    };
                    let key_path = format!("{user_msi}\\{packed}");
                    if let Some(display_name) =
                        reg_string(registry, Hive::Users, &key_path, "ProductName")
                    {
                        out.push(SoftwareEntry {
                            source: SoftwareSource::MsiProduct,
                            id: product_code.clone(),
                            display_name,
                            version: reg_string(registry, Hive::Users, &key_path, "Version"),
                            publisher: None,
                            install_location: None,
                            install_date: None,
                            product_code: Some(product_code.clone()),
                            upgrade_code: upgrade_by_product.get(&product_code).cloned(),
                            package_family_name: None,
                            user_sid: Some(sid.clone()),
                        });
                    }
                }
            }
        }
    }

    // Machine-wide and UserData MSI product registrations.
    read_msi_products(registry, &upgrade_by_product, &mut out);

    out
}

/// Portable [`SoftwareInventoryReader`] backed by any [`Registry`] implementation.
#[derive(Debug)]
pub struct RegistrySoftwareReader<R> {
    registry: R,
}

impl<R> RegistrySoftwareReader<R> {
    /// Wraps `registry`.
    #[must_use]
    pub const fn new(registry: R) -> Self {
        Self { registry }
    }
}

impl<R: Registry + Send + Sync> SoftwareInventoryReader for RegistrySoftwareReader<R> {
    fn installed_software(&self) -> PlatformResult<Vec<SoftwareEntry>> {
        Ok(collect_from_registry(&self.registry))
    }
}

/// Windows [`SoftwareInventoryReader`] combining `windows-registry` (Uninstall
/// 64/32, loaded user hives, MSI product registrations) with the OS package
/// manager (`palisade_fileid::win::package_manager::all_users_packages`, #53).
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsSoftwareInventoryReader;

#[cfg(windows)]
impl SoftwareInventoryReader for WindowsSoftwareInventoryReader {
    fn installed_software(&self) -> PlatformResult<Vec<SoftwareEntry>> {
        let mut out = collect_from_registry(&crate::platform::windows::WindowsRegistry);
        match palisade_fileid::win::package_manager::all_users_packages() {
            Ok(packages) => {
                for pkg in packages.packages {
                    out.push(SoftwareEntry {
                        source: SoftwareSource::PackagedApp,
                        id: pkg.full_name,
                        display_name: pkg.name,
                        version: Some(pkg.version.to_string()),
                        publisher: Some(pkg.publisher),
                        install_location: pkg.install_location.map(|loc| loc.to_win32_string()),
                        install_date: None,
                        product_code: None,
                        upgrade_code: None,
                        package_family_name: Some(pkg.family_name),
                        user_sid: pkg.users.first().cloned(),
                    });
                }
            }
            Err(error) => {
                tracing::debug!(%error, "could not enumerate packaged apps for software inventory");
            }
        }
        Ok(out)
    }
}

/// Tracks the device's installed software entries, refresh cadence (daily plus
/// immediate refresh on installer events), and links software records to file
/// inventory entries (#60).
#[derive(Debug, Default)]
pub struct SoftwareInventory {
    entries: Vec<SoftwareEntry>,
    last_refresh: Option<MonotonicTime>,
    dirty: bool,
}

impl SoftwareInventory {
    /// An empty software inventory that refreshes on the first tick.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The currently cached software entries.
    #[must_use]
    pub fn entries(&self) -> &[SoftwareEntry] {
        &self.entries
    }

    /// Marks the software inventory dirty because an installer file or event
    /// was observed, causing an immediate refresh on the next tick.
    pub fn notify_installer_event(&mut self) {
        self.dirty = true;
    }

    /// Whether a refresh is due at monotonic time `now` (never refreshed,
    /// triggered by an installer event, or daily interval elapsed).
    #[must_use]
    pub fn should_refresh(&self, now: MonotonicTime) -> bool {
        if self.dirty {
            return true;
        }
        let Some(last) = self.last_refresh else {
            return true;
        };
        let interval_micros =
            u64::try_from(SOFTWARE_REFRESH_INTERVAL.as_micros()).unwrap_or(u64::MAX);
        now.0.saturating_sub(last.0) >= interval_micros
    }

    /// Refreshes the cached software list from `reader` at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if the underlying reader fails; the previous
    /// cached entries are preserved on error.
    pub fn refresh(
        &mut self,
        reader: &dyn SoftwareInventoryReader,
        now: MonotonicTime,
    ) -> std::result::Result<usize, PlatformError> {
        let entries = reader.installed_software()?;
        let count = entries.len();
        self.entries = entries;
        self.last_refresh = Some(now);
        self.dirty = false;
        Ok(count)
    }

    /// Finds the best matching [`SoftwareEntry`] for a file inventory record:
    ///
    /// 1. Exact case-insensitive match on MSI `ProductCode`.
    /// 2. Exact case-insensitive match on packaged app family name (PFN).
    /// 3. Longest whole-component prefix match of `entry.path` against
    ///    `SoftwareEntry::install_location`.
    #[must_use]
    pub fn link_entry(&self, entry: &InvEntry) -> Option<&SoftwareEntry> {
        if let Some(id) = entry.identity.as_ref() {
            if let Some(msi) = id.msi_product.as_deref()
                && let Some(found) = self.entries.iter().find(|sw| {
                    sw.product_code
                        .as_deref()
                        .is_some_and(|pc| pc.eq_ignore_ascii_case(msi))
                })
            {
                return Some(found);
            }
            if let Some(pfn) = id.package_family.as_deref()
                && let Some(found) = self.entries.iter().find(|sw| {
                    sw.package_family_name
                        .as_deref()
                        .is_some_and(|f| f.eq_ignore_ascii_case(pfn))
                })
            {
                return Some(found);
            }
        }

        let path_folded = fold_case(&entry.path);
        let mut best: Option<(usize, &SoftwareEntry)> = None;
        for sw in &self.entries {
            let Some(loc) = sw.install_location.as_deref() else {
                continue;
            };
            let loc_folded = fold_case(loc.trim_end_matches(['\\', '/']));
            if loc_folded.is_empty() {
                continue;
            }
            let matches = path_folded
                .strip_prefix(loc_folded.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['\\', '/']));
            if matches && best.is_none_or(|(len, _)| loc_folded.len() > len) {
                best = Some((loc_folded.len(), sw));
            }
        }
        best.map(|(_, sw)| sw)
    }

    /// Links every entry in `store` to its matching software record, updating
    /// `InvEntry::software_id` whenever the link changes. Returns how many
    /// entries are linked after the pass.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if reading or updating the inventory store fails.
    pub fn link_store(
        &self,
        store: &mut dyn InventoryStore,
    ) -> std::result::Result<usize, StoreError> {
        const PAGE: usize = 1_000;
        let mut linked = 0usize;
        let mut after = None;
        loop {
            let page = store.entries_after(after.as_ref(), PAGE)?;
            let Some(last) = page.last().map(|e| e.key) else {
                break;
            };
            for mut entry in page {
                let next_id = self.link_entry(&entry).map(|sw| sw.id.clone());
                if next_id.is_some() {
                    linked += 1;
                }
                if entry.software_id != next_id {
                    entry.software_id = next_id;
                    store.put(entry)?;
                }
            }
            after = Some(last);
        }
        Ok(linked)
    }
}

#[cfg(test)]
mod tests {
    use palisade_core::platform::UtcTime;
    use palisade_core::test_util::{MockRegistry, MockSoftwareInventory};

    use super::*;
    use crate::inventory::entry::{Discovery, EntryKey, IdentitySummary};
    use crate::inventory::store::MemoryStore;

    fn key(n: u8) -> EntryKey {
        EntryKey {
            volume_serial: 1,
            file_id: [n; 16],
        }
    }

    #[test]
    fn packed_msi_guids_unpack_to_canonical_form() {
        // {12345678-9ABC-DEF0-1234-56789ABCDEF0} packed is:
        // 87654321 CBA9 0FED 2143 6587A9CBED0F
        assert_eq!(
            unpack_msi_guid("87654321CBA90FED21436587A9CBED0F").as_deref(),
            Some("{12345678-9ABC-DEF0-1234-56789ABCDEF0}")
        );
        assert_eq!(unpack_msi_guid("short"), None);
        assert_eq!(unpack_msi_guid("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"), None);
    }

    #[test]
    fn registry_collection_reads_hklm_64_32_users_and_msi_products() {
        let mut reg = MockRegistry::new();
        // 64-bit HKLM Uninstall
        let app64 = format!("{}\\App64", os_ids::UNINSTALL_64);
        reg.set_value(
            Hive::LocalMachine,
            &app64,
            "DisplayName",
            RegistryValue::String("Acme Tool".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &app64,
            "DisplayVersion",
            RegistryValue::String("2.1.0".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &app64,
            "Publisher",
            RegistryValue::String("Acme Corp".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &app64,
            "InstallLocation",
            RegistryValue::String(r"C:\Program Files\Acme Tool\".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &app64,
            "InstallDate",
            RegistryValue::String("20260115".into()),
        );
        // 32-bit HKLM Uninstall
        let app32 = format!("{}\\Legacy32", os_ids::UNINSTALL_32);
        reg.set_value(
            Hive::LocalMachine,
            &app32,
            "DisplayName",
            RegistryValue::String("Legacy Helper".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &app32,
            "InstallLocation",
            RegistryValue::String(r"C:\Program Files (x86)\Legacy".into()),
        );
        // Loaded user Uninstall
        let user_app = format!(
            "S-1-5-21-1001-2002-3003-1000\\{}\\UserTool",
            os_ids::USER_UNINSTALL_SUFFIX
        );
        reg.set_value(
            Hive::Users,
            &user_app,
            "DisplayName",
            RegistryValue::String("User Utility".into()),
        );
        reg.set_value(
            Hive::Users,
            &user_app,
            "InstallLocation",
            RegistryValue::String(r"C:\Users\Alice\AppData\Local\UserTool".into()),
        );
        // Ignored _Classes hive
        let ignored = format!(
            "S-1-5-21-1001-2002-3003-1000_Classes\\{}\\Skip",
            os_ids::USER_UNINSTALL_SUFFIX
        );
        reg.set_value(
            Hive::Users,
            &ignored,
            "DisplayName",
            RegistryValue::String("Should Ignore".into()),
        );
        // MSI Product + UpgradeCode
        let packed_prod = "87654321CBA90FED21436587A9CBED0F";
        let packed_up = "00000001000200030004000500060007";
        let up_key = format!("{}\\{packed_up}", os_ids::INSTALLER_UPGRADE_CODES);
        reg.set_value(
            Hive::LocalMachine,
            &up_key,
            "Products",
            RegistryValue::MultiString(vec![packed_prod.into()]),
        );
        let props = format!(
            "{}\\S-1-5-18\\Products\\{packed_prod}\\InstallProperties",
            os_ids::INSTALLER_USER_DATA
        );
        reg.set_value(
            Hive::LocalMachine,
            &props,
            "DisplayName",
            RegistryValue::String("MSI Suite".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &props,
            "DisplayVersion",
            RegistryValue::String("4.0.1".into()),
        );
        reg.set_value(
            Hive::LocalMachine,
            &props,
            "InstallLocation",
            RegistryValue::String(r"C:\Program Files\MSI Suite".into()),
        );

        let reader = RegistrySoftwareReader::new(reg);
        let found = reader.installed_software().unwrap();
        assert_eq!(found.len(), 4);
        assert!(
            found
                .iter()
                .any(|e| e.source == SoftwareSource::UninstallMachine64 && e.id == "App64")
        );
        assert!(
            found
                .iter()
                .any(|e| e.source == SoftwareSource::UninstallMachine32 && e.id == "Legacy32")
        );
        assert!(found.iter().any(|e| {
            e.source == SoftwareSource::UninstallUser
                && e.user_sid.as_deref() == Some("S-1-5-21-1001-2002-3003-1000")
        }));
        let msi = found
            .iter()
            .find(|e| e.source == SoftwareSource::MsiProduct)
            .unwrap();
        assert_eq!(
            msi.product_code.as_deref(),
            Some("{12345678-9ABC-DEF0-1234-56789ABCDEF0}")
        );
        assert!(msi.upgrade_code.is_some());
    }

    #[test]
    fn software_inventory_links_entries_and_refreshes_daily_or_on_installer_event() {
        let mut mock = MockSoftwareInventory::new();
        mock.add(SoftwareEntry {
            source: SoftwareSource::UninstallMachine64,
            id: "AppRoot".into(),
            display_name: "App Root".into(),
            version: Some("1.0".into()),
            publisher: Some("Example".into()),
            install_location: Some(r"C:\Program Files\App".into()),
            install_date: None,
            product_code: None,
            upgrade_code: None,
            package_family_name: None,
            user_sid: None,
        });
        mock.add(SoftwareEntry {
            source: SoftwareSource::UninstallMachine64,
            id: "AppPlugin".into(),
            display_name: "App Plugin".into(),
            version: Some("1.2".into()),
            publisher: Some("Example".into()),
            install_location: Some(r"C:\Program Files\App\Plugins".into()),
            install_date: None,
            product_code: None,
            upgrade_code: None,
            package_family_name: None,
            user_sid: None,
        });
        mock.add(SoftwareEntry {
            source: SoftwareSource::PackagedApp,
            id: "Example.App_1.0.0.0_x64__abc".into(),
            display_name: "Example Store App".into(),
            version: Some("1.0.0.0".into()),
            publisher: Some("CN=Example".into()),
            install_location: Some(r"C:\Program Files\WindowsApps\Example.App".into()),
            install_date: None,
            product_code: None,
            upgrade_code: None,
            package_family_name: Some("Example.App_abc".into()),
            user_sid: None,
        });

        let mut sw = SoftwareInventory::new();
        assert!(sw.should_refresh(MonotonicTime(0)));
        assert_eq!(sw.refresh(&mock, MonotonicTime(0)).unwrap(), 3);
        assert!(!sw.should_refresh(MonotonicTime(1_000_000)));

        // Daily refresh cadence.
        let one_day_us = u64::try_from(SOFTWARE_REFRESH_INTERVAL.as_micros()).unwrap();
        assert!(sw.should_refresh(MonotonicTime(one_day_us)));

        // Installer event forces immediate refresh.
        sw.notify_installer_event();
        assert!(sw.should_refresh(MonotonicTime(5)));
        sw.refresh(&mock, MonotonicTime(5)).unwrap();
        assert!(!sw.should_refresh(MonotonicTime(6)));

        let mut store = MemoryStore::default();
        store
            .put(InvEntry::new(
                key(1),
                r"C:\Program Files\App\bin\main.exe".into(),
                UtcTime(1),
                Discovery::InitialScan,
            ))
            .unwrap();
        store
            .put(InvEntry::new(
                key(2),
                r"C:\Program Files\App\Plugins\ext.dll".into(),
                UtcTime(1),
                Discovery::InitialScan,
            ))
            .unwrap();
        // Sibling prefix must NOT match AppRoot.
        store
            .put(InvEntry::new(
                key(3),
                r"C:\Program Files\App2\other.exe".into(),
                UtcTime(1),
                Discovery::InitialScan,
            ))
            .unwrap();
        // Packaged app matched by PFN even from another path.
        let mut pfn_entry = InvEntry::new(
            key(4),
            r"D:\Custom\pkg.exe".into(),
            UtcTime(1),
            Discovery::InitialScan,
        );
        pfn_entry.identity = Some(IdentitySummary {
            package_family: Some("Example.App_abc".into()),
            ..Default::default()
        });
        store.put(pfn_entry).unwrap();

        assert_eq!(sw.link_store(&mut store).unwrap(), 3);
        assert_eq!(
            store.get(&key(1)).unwrap().unwrap().software_id.as_deref(),
            Some("AppRoot")
        );
        assert_eq!(
            store.get(&key(2)).unwrap().unwrap().software_id.as_deref(),
            Some("AppPlugin"),
            "longest install_location prefix wins"
        );
        assert_eq!(store.get(&key(3)).unwrap().unwrap().software_id, None);
        assert_eq!(
            store.get(&key(4)).unwrap().unwrap().software_id.as_deref(),
            Some("Example.App_1.0.0.0_x64__abc")
        );
    }
}
