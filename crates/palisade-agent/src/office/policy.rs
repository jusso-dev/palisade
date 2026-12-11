//! Per-user applier for `scripts.office_macro_policy` (#101).
//!
//! At logon the agent compiles the policy section into `REG_DWORD` values
//! under the user's policy hive (`HKU\<SID>\Software\Policies\...`) and
//! applies them through an [`OfficePolicyStore`]:
//!
//! - a value already equal to the desired data is compliant;
//! - a missing value is written (`enforce`) or reported as drift (`audit_only`);
//! - a differing value that Palisade did not write, or that Group Policy
//!   owns, is `managed_elsewhere`: Palisade does not fight another manager;
//! - a differing value Palisade wrote earlier is drift, and `enforce`
//!   rewrites it.
//!
//! After writing, the applier reads every value back, so the report shows
//! what the hive holds, not what was attempted.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use palisade_policy::scripts::office_macro::{
    OfficeApp, OfficeMacroPolicyMode, OfficeMacroPolicySettings, OfficePolicyValue,
};
use serde::{Deserialize, Serialize};

use crate::scripts::os_logging::GpoOwnershipCheck;

/// A policy value present in the user's hive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredValue {
    /// A `REG_DWORD` (or a `REG_QWORD` that fits in 32 bits).
    Dword(u32),
    /// A value of another type, such as `REG_SZ`, set by another manager.
    Other,
}

impl StoredValue {
    /// The DWORD data, if the value is a DWORD.
    #[must_use]
    pub const fn dword(self) -> Option<u32> {
        match self {
            Self::Dword(v) => Some(v),
            Self::Other => None,
        }
    }
}

/// Per-user registry access for office suite policy values.
pub trait OfficePolicyStore {
    /// Reads `HKU\<sid>\<subkey>\<name>`. `Ok(None)` only if the key or the
    /// value is absent; a value of another type is [`StoredValue::Other`].
    ///
    /// # Errors
    /// Returns an error if the hive is unreadable (for example not loaded)
    /// or the query fails.
    fn read_value(&self, sid: &str, subkey: &str, name: &str) -> io::Result<Option<StoredValue>>;

    /// Writes `HKU\<sid>\<subkey>\<name> = data` and records Palisade's
    /// ownership of that value. Ownership is recorded first, so a failure
    /// never leaves a written value without its ownership record, and a
    /// retry with the same settings can complete the write.
    ///
    /// # Errors
    /// Returns an error if the ownership record or the hive is not writable.
    fn write_dword(&mut self, sid: &str, subkey: &str, name: &str, data: u32) -> io::Result<()>;

    /// Whether Palisade wrote this value earlier.
    fn owned_by_palisade(&self, sid: &str, subkey: &str, name: &str) -> bool;

    /// Whether Group Policy owns this value for the user.
    fn check_gpo_ownership(&self, sid: &str, subkey: &str, name: &str) -> GpoOwnershipCheck;
}

/// State of one compiled value for one user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyValueState {
    /// The hive holds the desired data (Palisade wrote it now or before).
    Applied,
    /// The hive already held the desired data, set by another manager.
    CompliantManagedElsewhere,
    /// Another manager holds a different value; Palisade leaves it alone.
    ManagedElsewhere,
    /// Missing or different and not written (`audit_only`, or the write failed).
    Drift,
    /// Group Policy ownership could not be determined, so the write was deferred.
    OwnershipUnknown,
    /// The user's hive could not be read.
    Unreadable,
}

impl PolicyValueState {
    /// Whether the user's effective value matches the desired value.
    #[must_use]
    pub const fn is_compliant(self) -> bool {
        matches!(self, Self::Applied | Self::CompliantManagedElsewhere)
    }
}

/// One compiled value's status for one user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyValueStatus {
    /// The compiled value.
    pub value: OfficePolicyValue,
    /// The value read back after applying.
    pub observed: Option<u32>,
    /// Its state.
    pub state: PolicyValueState,
    /// Why, for errors and deferrals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Result of applying (or auditing) the office macro policy for one user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OfficePolicyReport {
    /// The user's SID.
    pub sid: String,
    /// The mode applied.
    pub mode: OfficeMacroPolicyMode,
    /// Every compiled value.
    pub values: Vec<PolicyValueStatus>,
    /// Number of values written in this pass.
    pub writes: usize,
}

impl OfficePolicyReport {
    /// Whether every compiled value is compliant.
    #[must_use]
    pub fn fully_compliant(&self) -> bool {
        self.values.iter().all(|v| v.state.is_compliant())
    }

    /// Values another manager controls (reported, not overwritten).
    pub fn managed_elsewhere(&self) -> impl Iterator<Item = &PolicyValueStatus> {
        self.values
            .iter()
            .filter(|v| v.state == PolicyValueState::ManagedElsewhere)
    }

    /// The status of `(setting, app)`, if compiled.
    #[must_use]
    pub fn status(&self, setting: &str, app: Option<OfficeApp>) -> Option<&PolicyValueStatus> {
        self.values
            .iter()
            .find(|v| v.value.setting == setting && v.value.app == app)
    }

    /// Whether users are locked out of changing macro settings because every
    /// managed value lives in the policy hive and is compliant (ISM-1489).
    #[must_use]
    pub fn locks_user_changes(&self) -> bool {
        !self.values.is_empty() && self.fully_compliant()
    }
}

/// Applies `scripts.office_macro_policy` for a user.
#[derive(Clone, Copy, Debug, Default)]
pub struct OfficePolicyApplier;

impl OfficePolicyApplier {
    /// Applies (or audits) `settings` for user `sid`.
    pub fn apply(
        store: &mut dyn OfficePolicyStore,
        sid: &str,
        settings: &OfficeMacroPolicySettings,
    ) -> OfficePolicyReport {
        let mode = settings.mode;
        let mut writes = 0usize;
        let mut values = Vec::new();
        for value in settings.compile() {
            let (subkey, name, data) = (value.subkey.as_str(), value.name.as_str(), value.data);
            let stored = match store.read_value(sid, subkey, name) {
                Ok(v) => v,
                Err(e) => {
                    values.push(PolicyValueStatus {
                        value,
                        observed: None,
                        state: PolicyValueState::Unreadable,
                        detail: Some(e.to_string()),
                    });
                    continue;
                }
            };
            let observed = stored.and_then(StoredValue::dword);
            let owned = store.owned_by_palisade(sid, subkey, name);
            let gpo = store.check_gpo_ownership(sid, subkey, name);
            let (state, detail, should_write) = match (stored, &gpo) {
                (Some(StoredValue::Dword(o)), _) if o == data => (
                    if owned {
                        PolicyValueState::Applied
                    } else {
                        PolicyValueState::CompliantManagedElsewhere
                    },
                    None,
                    false,
                ),
                (_, GpoOwnershipCheck::Managed) => {
                    (PolicyValueState::ManagedElsewhere, None, false)
                }
                (Some(_), _) if !owned => (PolicyValueState::ManagedElsewhere, None, false),
                (_, GpoOwnershipCheck::Indeterminate(why)) => {
                    (PolicyValueState::OwnershipUnknown, Some(why.clone()), false)
                }
                _ => (
                    PolicyValueState::Drift,
                    None,
                    mode == OfficeMacroPolicyMode::Enforce,
                ),
            };
            if !should_write {
                values.push(PolicyValueStatus {
                    value,
                    observed,
                    state,
                    detail,
                });
                continue;
            }
            let write = store.write_dword(sid, subkey, name, data);
            let read_back = store
                .read_value(sid, subkey, name)
                .ok()
                .flatten()
                .and_then(StoredValue::dword);
            let status = match write {
                Ok(()) if read_back == Some(data) => {
                    writes += 1;
                    PolicyValueStatus {
                        value,
                        observed: read_back,
                        state: PolicyValueState::Applied,
                        detail: None,
                    }
                }
                Ok(()) => PolicyValueStatus {
                    value,
                    observed: read_back,
                    state: PolicyValueState::Drift,
                    detail: Some("value did not read back after writing".to_owned()),
                },
                Err(e) => PolicyValueStatus {
                    value,
                    observed: read_back,
                    state: PolicyValueState::Drift,
                    detail: Some(e.to_string()),
                },
            };
            values.push(status);
        }
        OfficePolicyReport {
            sid: sid.to_owned(),
            mode,
            values,
            writes,
        }
    }
}

/// Deterministic in-memory [`OfficePolicyStore`] for tests.
#[derive(Clone, Debug, Default)]
pub struct InMemoryOfficePolicyStore {
    /// Values keyed by lowercase `(sid, subkey, name)`.
    pub values: BTreeMap<(String, String, String), u32>,
    /// Values Palisade owns.
    pub owned: BTreeSet<(String, String, String)>,
    /// Values Group Policy owns.
    pub gpo_managed: BTreeSet<(String, String, String)>,
    /// Values whose Group Policy ownership check fails.
    pub gpo_indeterminate: BTreeSet<(String, String, String)>,
    /// SIDs whose hive is not loaded.
    pub unloaded: BTreeSet<String>,
    /// Values whose write is silently dropped (simulates a policy refresh racing the write).
    pub drop_writes: BTreeSet<(String, String, String)>,
    /// Values stored with a type other than `REG_DWORD`.
    pub non_dword: BTreeSet<(String, String, String)>,
    /// Values whose query fails.
    pub read_errors: BTreeSet<(String, String, String)>,
    /// Whether recording ownership fails (the value is then not written).
    pub fail_ownership: bool,
}

fn k(sid: &str, subkey: &str, name: &str) -> (String, String, String) {
    (
        sid.to_ascii_lowercase(),
        subkey.to_ascii_lowercase(),
        name.to_ascii_lowercase(),
    )
}

impl InMemoryOfficePolicyStore {
    /// Sets a value as another manager would.
    pub fn set(&mut self, sid: &str, subkey: &str, name: &str, data: u32) {
        self.values.insert(k(sid, subkey, name), data);
    }
}

impl OfficePolicyStore for InMemoryOfficePolicyStore {
    fn read_value(&self, sid: &str, subkey: &str, name: &str) -> io::Result<Option<StoredValue>> {
        if self.unloaded.contains(&sid.to_ascii_lowercase()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("hive for {sid} is not loaded"),
            ));
        }
        let key = k(sid, subkey, name);
        if self.read_errors.contains(&key) {
            return Err(io::Error::other(format!("query of {name} failed")));
        }
        if self.non_dword.contains(&key) {
            return Ok(Some(StoredValue::Other));
        }
        Ok(self.values.get(&key).copied().map(StoredValue::Dword))
    }

    fn write_dword(&mut self, sid: &str, subkey: &str, name: &str, data: u32) -> io::Result<()> {
        if self.unloaded.contains(&sid.to_ascii_lowercase()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("hive for {sid} is not loaded"),
            ));
        }
        if self.fail_ownership {
            return Err(io::Error::other("ownership record is not writable"));
        }
        let key = k(sid, subkey, name);
        self.owned.insert(key.clone());
        if !self.drop_writes.contains(&key) {
            self.non_dword.remove(&key);
            self.values.insert(key, data);
        }
        Ok(())
    }

    fn owned_by_palisade(&self, sid: &str, subkey: &str, name: &str) -> bool {
        self.owned.contains(&k(sid, subkey, name))
    }

    fn check_gpo_ownership(&self, sid: &str, subkey: &str, name: &str) -> GpoOwnershipCheck {
        let key = k(sid, subkey, name);
        if self.gpo_managed.contains(&key) {
            GpoOwnershipCheck::Managed
        } else if self.gpo_indeterminate.contains(&key) {
            GpoOwnershipCheck::Indeterminate("Registry.pol unreadable".to_owned())
        } else {
            GpoOwnershipCheck::Unmanaged
        }
    }
}

/// Windows [`OfficePolicyStore`] over loaded user hives (`HKU\<SID>`).
///
/// Ownership of written values is recorded under
/// `HKLM\SOFTWARE\Palisade\Agent\OfficeMacroOwned\<SID>`, outside the user's
/// reach. Group Policy ownership is read from the local user `Registry.pol`.
/// A user whose hive is not loaded is reported `unreadable`; the agent
/// applies the policy at that user's next logon.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsOfficePolicyStore;

#[cfg(windows)]
const OWNED_TRACKER_KEY: &str = r"SOFTWARE\Palisade\Agent\OfficeMacroOwned";

#[cfg(windows)]
fn win_err(context: &str, code: i32, e: &impl std::fmt::Display) -> io::Error {
    const NOT_FOUND: i32 = 0x8007_0002_u32.cast_signed();
    const PATH_NOT_FOUND: i32 = 0x8007_0003_u32.cast_signed();
    const ACCESS_DENIED: i32 = 0x8007_0005_u32.cast_signed();
    let kind = match code {
        NOT_FOUND | PATH_NOT_FOUND => io::ErrorKind::NotFound,
        ACCESS_DENIED => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("{context}: {e} (HRESULT {code:#010x})"))
}

#[cfg(windows)]
fn is_valid_sid_name(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() <= 184
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

#[cfg(windows)]
impl OfficePolicyStore for WindowsOfficePolicyStore {
    fn read_value(&self, sid: &str, subkey: &str, name: &str) -> io::Result<Option<StoredValue>> {
        if !is_valid_sid_name(sid) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad SID"));
        }
        let hive = windows_registry::USERS
            .open(sid)
            .map_err(|e| win_err(sid, e.code().0, &e))?;
        let key = match hive.open(subkey) {
            Ok(key) => key,
            Err(e) if win_err(subkey, e.code().0, &e).kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(win_err(subkey, e.code().0, &e)),
        };
        let ty = match key.get_type(name) {
            Ok(ty) => ty,
            Err(e) if win_err(name, e.code().0, &e).kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(win_err(name, e.code().0, &e)),
        };
        if !matches!(
            ty,
            windows_registry::Type::U32 | windows_registry::Type::U64
        ) {
            return Ok(Some(StoredValue::Other));
        }
        match key.get_u64(name) {
            Ok(v) => Ok(Some(
                u32::try_from(v).map_or(StoredValue::Other, StoredValue::Dword),
            )),
            Err(e) => Err(win_err(name, e.code().0, &e)),
        }
    }

    fn write_dword(&mut self, sid: &str, subkey: &str, name: &str, data: u32) -> io::Result<()> {
        if !is_valid_sid_name(sid) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad SID"));
        }
        let hive = windows_registry::USERS
            .open(sid)
            .map_err(|e| win_err(sid, e.code().0, &e))?;
        // Record ownership first: if this fails nothing is written, and if
        // the value write then fails the record is rolled back, so a retry
        // starts from the same state.
        let tracker = windows_registry::LOCAL_MACHINE
            .create(format!(r"{OWNED_TRACKER_KEY}\{sid}"))
            .map_err(|e| win_err(OWNED_TRACKER_KEY, e.code().0, &e))?;
        let marker = format!(
            "{}\\{}",
            subkey.to_ascii_lowercase(),
            name.to_ascii_lowercase()
        );
        let already_owned = tracker.get_u32(&marker).is_ok_and(|v| v == 1);
        tracker
            .set_u32(&marker, 1)
            .map_err(|e| win_err(OWNED_TRACKER_KEY, e.code().0, &e))?;
        let written = hive
            .create(subkey)
            .map_err(|e| win_err(subkey, e.code().0, &e))
            .and_then(|key| {
                key.set_u32(name, data)
                    .map_err(|e| win_err(name, e.code().0, &e))
            });
        if written.is_err() && !already_owned {
            let _ = tracker.remove_value(&marker);
        }
        written
    }

    fn owned_by_palisade(&self, sid: &str, subkey: &str, name: &str) -> bool {
        let marker = format!(
            "{}\\{}",
            subkey.to_ascii_lowercase(),
            name.to_ascii_lowercase()
        );
        windows_registry::LOCAL_MACHINE
            .open(format!(r"{OWNED_TRACKER_KEY}\{sid}"))
            .and_then(|k| k.get_u32(&marker))
            .is_ok_and(|v| v == 1)
    }

    fn check_gpo_ownership(&self, _sid: &str, subkey: &str, name: &str) -> GpoOwnershipCheck {
        const MAX_POL_BYTES: u64 = 4 * 1024 * 1024;
        let Ok(root) = std::env::var("SystemRoot") else {
            return GpoOwnershipCheck::Indeterminate("SystemRoot is not set".to_owned());
        };
        let path = std::path::PathBuf::from(root)
            .join("System32")
            .join("GroupPolicy")
            .join("User")
            .join("Registry.pol");
        match std::fs::metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => GpoOwnershipCheck::Unmanaged,
            Err(e) => GpoOwnershipCheck::Indeterminate(format!("{}: {e}", path.display())),
            Ok(m) if m.len() > MAX_POL_BYTES => {
                GpoOwnershipCheck::Indeterminate(format!("{} is too large", path.display()))
            }
            Ok(_) => match std::fs::read(&path) {
                Ok(bytes) => gpo_ownership_from_pol(&bytes, subkey, name, &path),
                Err(e) => GpoOwnershipCheck::Indeterminate(format!("{}: {e}", path.display())),
            },
        }
    }
}

/// Group Policy ownership of `(subkey, name)` from `Registry.pol` bytes. A
/// malformed or truncated file is indeterminate, never unmanaged, so the
/// applier defers its write.
#[cfg(any(windows, test))]
fn gpo_ownership_from_pol(
    bytes: &[u8],
    subkey: &str,
    name: &str,
    path: &std::path::Path,
) -> GpoOwnershipCheck {
    match crate::scripts::os_logging::preg_check_setting(bytes, subkey, name) {
        Ok(true) => GpoOwnershipCheck::Managed,
        Ok(false) => GpoOwnershipCheck::Unmanaged,
        Err(msg) => GpoOwnershipCheck::Indeterminate(format!("{}: {msg}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use palisade_policy::scripts::office_macro::{Managed, OfficeAppMacroSettings, value_names};

    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    fn block_internet(mode: OfficeMacroPolicyMode) -> OfficeMacroPolicySettings {
        OfficeMacroPolicySettings {
            mode,
            defaults: OfficeAppMacroSettings {
                block_internet_macros: Managed::Enabled,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Acceptance: applying `block_internet_macros=enabled` writes the
    /// expected policy values, and the read-back report verifies them.
    #[test]
    fn enforce_writes_and_verifies_block_internet_values() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let mut store = InMemoryOfficePolicyStore::default();
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.writes, 6);
        assert!(report.fully_compliant());
        assert!(report.locks_user_changes());
        for v in &report.values {
            assert_eq!(v.value.name, value_names::BLOCK_INTERNET);
            assert_eq!(v.observed, Some(1));
            assert_eq!(
                store
                    .read_value(SID, &v.value.subkey, &v.value.name)
                    .unwrap(),
                Some(StoredValue::Dword(1))
            );
        }
        assert!(
            report
                .status("block_internet_macros", Some(OfficeApp::Spreadsheet))
                .is_some()
        );

        // A second pass is idempotent.
        let again = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(again.writes, 0);
        assert!(
            again
                .values
                .iter()
                .all(|v| v.state == PolicyValueState::Applied)
        );
    }

    #[test]
    fn audit_only_reports_drift_without_writing() {
        let settings = block_internet(OfficeMacroPolicyMode::AuditOnly);
        let mut store = InMemoryOfficePolicyStore::default();
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.writes, 0);
        assert!(store.values.is_empty());
        assert!(
            report
                .values
                .iter()
                .all(|v| v.state == PolicyValueState::Drift)
        );
        assert!(!report.locks_user_changes());
    }

    #[test]
    fn values_set_by_another_manager_are_not_fought() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let compiled = settings.compile();
        let word = &compiled[0];
        let sheet = &compiled[1];
        let mut store = InMemoryOfficePolicyStore::default();
        // Another manager disabled the setting on one app and enabled it on another.
        store.set(SID, &word.subkey, &word.name, 0);
        store.set(SID, &sheet.subkey, &sheet.name, 1);
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(
            store.read_value(SID, &word.subkey, &word.name).unwrap(),
            Some(StoredValue::Dword(0)),
            "not overwritten"
        );
        let states: Vec<PolicyValueState> = report.values.iter().map(|v| v.state).collect();
        assert!(states.contains(&PolicyValueState::ManagedElsewhere));
        assert!(states.contains(&PolicyValueState::CompliantManagedElsewhere));
        assert_eq!(report.managed_elsewhere().count(), 1);
        assert_eq!(report.writes, 4);
    }

    #[test]
    fn group_policy_owned_value_is_managed_elsewhere_even_when_missing() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let first = settings.compile().remove(0);
        let mut store = InMemoryOfficePolicyStore::default();
        store.gpo_managed.insert(k(SID, &first.subkey, &first.name));
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.values[0].state, PolicyValueState::ManagedElsewhere);
        assert_eq!(
            store.read_value(SID, &first.subkey, &first.name).unwrap(),
            None
        );
    }

    #[test]
    fn indeterminate_ownership_defers_the_write() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let first = settings.compile().remove(0);
        let mut store = InMemoryOfficePolicyStore::default();
        store
            .gpo_indeterminate
            .insert(k(SID, &first.subkey, &first.name));
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.values[0].state, PolicyValueState::OwnershipUnknown);
        assert!(report.values[0].detail.is_some());
    }

    #[test]
    fn palisade_owned_drift_is_rewritten() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let mut store = InMemoryOfficePolicyStore::default();
        let _ = OfficePolicyApplier::apply(&mut store, SID, &settings);
        let first = settings.compile().remove(0);
        store.set(SID, &first.subkey, &first.name, 0);
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.writes, 1);
        assert!(report.fully_compliant());
    }

    #[test]
    fn unloaded_hive_and_lost_writes_are_reported() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let mut store = InMemoryOfficePolicyStore::default();
        store.unloaded.insert(SID.to_ascii_lowercase());
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert!(
            report
                .values
                .iter()
                .all(|v| v.state == PolicyValueState::Unreadable)
        );

        let mut store = InMemoryOfficePolicyStore::default();
        let first = settings.compile().remove(0);
        store.drop_writes.insert(k(SID, &first.subkey, &first.name));
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.values[0].state, PolicyValueState::Drift);
        assert_eq!(report.writes, 5);
    }

    /// A minimal `Registry.pol` setting `subkey\name` (DWORD 1).
    fn pol(subkey: &str, name: &str) -> Vec<u8> {
        let mut b = b"PReg\x01\x00\x00\x00".to_vec();
        let utf16 = |b: &mut Vec<u8>, s: &str| {
            for u in s.encode_utf16().chain([0]) {
                b.extend_from_slice(&u.to_le_bytes());
            }
        };
        let ch = |b: &mut Vec<u8>, c: char| b.extend_from_slice(&(c as u16).to_le_bytes());
        ch(&mut b, '[');
        utf16(&mut b, subkey);
        ch(&mut b, ';');
        utf16(&mut b, name);
        ch(&mut b, ';');
        b.extend_from_slice(&4u32.to_le_bytes());
        ch(&mut b, ';');
        b.extend_from_slice(&4u32.to_le_bytes());
        ch(&mut b, ';');
        b.extend_from_slice(&1u32.to_le_bytes());
        ch(&mut b, ']');
        b
    }

    /// A malformed or truncated `Registry.pol` is indeterminate, never unmanaged.
    #[test]
    fn malformed_registry_pol_is_indeterminate() {
        let path = std::path::Path::new(r"C:\Windows\System32\GroupPolicy\User\Registry.pol");
        let (key, name) = (r"Software\Policies\X", "V");
        let good = pol(key, name);
        assert_eq!(
            gpo_ownership_from_pol(&good, key, name, path),
            GpoOwnershipCheck::Managed
        );
        assert_eq!(
            gpo_ownership_from_pol(&good, key, "Other", path),
            GpoOwnershipCheck::Unmanaged
        );
        for bad in [&[][..], &good[..5], &good[..good.len() - 3]] {
            assert!(
                matches!(
                    gpo_ownership_from_pol(bad, key, name, path),
                    GpoOwnershipCheck::Indeterminate(_)
                ),
                "{bad:?}"
            );
        }
    }

    /// An unowned value of another type (such as `REG_SZ`) is managed
    /// elsewhere, not absent, and is never overwritten.
    #[test]
    fn unowned_non_dword_value_is_managed_elsewhere() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let first = settings.compile().remove(0);
        let mut store = InMemoryOfficePolicyStore::default();
        store.non_dword.insert(k(SID, &first.subkey, &first.name));
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.values[0].state, PolicyValueState::ManagedElsewhere);
        assert_eq!(report.values[0].observed, None);
        assert_eq!(
            store.read_value(SID, &first.subkey, &first.name).unwrap(),
            Some(StoredValue::Other)
        );
        assert_eq!(report.writes, 5);
        assert_eq!(StoredValue::Other.dword(), None);

        // A Palisade-owned value that became another type is rewritten.
        store.owned.insert(k(SID, &first.subkey, &first.name));
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.values[0].state, PolicyValueState::Applied);
        assert!(report.fully_compliant());
    }

    /// A failed value query is reported, not treated as absence.
    #[test]
    fn failed_value_query_is_unreadable_not_absent() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let first = settings.compile().remove(0);
        let mut store = InMemoryOfficePolicyStore::default();
        store.read_errors.insert(k(SID, &first.subkey, &first.name));
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.values[0].state, PolicyValueState::Unreadable);
        assert!(report.values[0].detail.is_some());
        assert!(
            !store
                .values
                .contains_key(&k(SID, &first.subkey, &first.name))
        );
    }

    /// If recording ownership fails, nothing is written, and a retry with the
    /// same settings completes and owns every value.
    #[test]
    fn failed_ownership_record_is_recoverable() {
        let settings = block_internet(OfficeMacroPolicyMode::Enforce);
        let mut store = InMemoryOfficePolicyStore {
            fail_ownership: true,
            ..Default::default()
        };
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(report.writes, 0);
        assert!(
            store.values.is_empty(),
            "no value without its ownership record"
        );
        assert!(
            report
                .values
                .iter()
                .all(|v| v.state == PolicyValueState::Drift)
        );

        store.fail_ownership = false;
        let retry = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert_eq!(retry.writes, 6);
        assert!(
            retry
                .values
                .iter()
                .all(|v| v.state == PolicyValueState::Applied)
        );
        let changed = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert!(
            changed
                .values
                .iter()
                .all(|v| v.state == PolicyValueState::Applied)
        );
    }

    #[test]
    fn off_mode_does_nothing() {
        let settings = block_internet(OfficeMacroPolicyMode::Off);
        let mut store = InMemoryOfficePolicyStore::default();
        let report = OfficePolicyApplier::apply(&mut store, SID, &settings);
        assert!(report.values.is_empty());
        assert!(!report.locks_user_changes());
    }
}
