//! OS script-logging desired-state registry applier, enhanced secret redactor,
//! and PowerShell 400/403/4104 event parser & reassembler (#97, ISM-1621, ISM-1623, ISM-1889).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;

use palisade_policy::scripts::{OsLoggingMode, OsLoggingSettings, PsScriptBlockLoggingMode};
use palisade_policy::trace::privacy::{RedactionError, Redactor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::profile::os_ids;

/// Default maximum in-flight multi-part 4104 script blocks tracked (#97).
pub const MAX_INFLIGHT_SCRIPT_BLOCKS: usize = 2_048;
/// Default maximum deduplication cache entries for allowed 4104 script blocks (#97).
pub const MAX_RECENT_ALLOWED_DEDUP: usize = 4_096;
/// Default reassembly timeout for multi-part 4104 script blocks (30 s, #97).
pub const DEFAULT_REASSEMBLY_TIMEOUT_MS: i64 = 30_000;
/// Default truncated script-block text cap (16 KiB, #97).
pub const DEFAULT_SCRIPT_BLOCK_TRUNCATE_BYTES: usize = 16 * 1024;
/// Maximum script-block text cap in `full` mode (256 KiB, #97).
pub const MAX_SCRIPT_BLOCK_FULL_BYTES: usize = 256 * 1024;
/// Default Base64 blob length threshold above which blobs are redacted to a hash (4 KiB, #97).
pub const DEFAULT_LARGE_BASE64_THRESHOLD: usize = 4 * 1024;

/// Typed registry value written or observed by [`OsLoggingBackend`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RegSettingValue {
    /// 32-bit `REG_DWORD`.
    Dword(u32),
    /// String `REG_SZ`.
    String(String),
    /// String list `REG_MULTI_SZ`.
    MultiString(Vec<String>),
}

/// Result of probing Group Policy ownership for a specific `(subkey, value_name)` setting (#97).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GpoOwnershipCheck {
    /// Confirmed managed by an applicable Group Policy setting (`managed_elsewhere`).
    Managed,
    /// Confirmed not managed by any applicable Group Policy setting.
    Unmanaged,
    /// Ownership could not be determined (for example an unreadable, oversized, or
    /// malformed `Registry.pol`); enforcement writes must be deferred.
    Indeterminate(String),
}

/// Abstract registry backend for planning and applying OS script-logging keys (#97).
pub trait OsLoggingBackend: Send + Sync {
    /// Reads `HKLM\<subkey>\<name>`.
    ///
    /// # Errors
    /// Returns an I/O error if registry access fails.
    fn read_value(&self, subkey: &str, name: &str) -> io::Result<Option<RegSettingValue>>;

    /// Writes `HKLM\<subkey>\<name> = value`, creating `subkey` if absent.
    ///
    /// # Errors
    /// Returns an I/O error if registry writing fails.
    fn write_value(&mut self, subkey: &str, name: &str, value: &RegSettingValue) -> io::Result<()>;

    /// Checks whether the specific setting `(subkey, value_name)` is managed by an
    /// applicable Group Policy (`managed_elsewhere`, #97), distinguishing confirmed
    /// unmanaged settings from unreadable/failed policy-file ownership checks.
    fn check_gpo_ownership(&self, subkey: &str, value_name: &str) -> GpoOwnershipCheck;
}

/// Deterministic in-memory [`OsLoggingBackend`] for cross-platform tests.
#[derive(Clone, Debug, Default)]
pub struct InMemoryOsLoggingBackend {
    /// Stored values keyed by `(lowercase_subkey, lowercase_value_name)`.
    pub values: BTreeMap<(String, String), RegSettingValue>,
    /// Lowercase subkeys marked as wholly managed by Group Policy (GPO).
    pub gpo_managed_keys: std::collections::BTreeSet<String>,
    /// Specific `(lowercase_subkey, lowercase_value_name)` settings managed by Group Policy.
    pub gpo_managed_values: std::collections::BTreeSet<(String, String)>,
    /// Specific `(lowercase_subkey, lowercase_value_name)` settings whose GPO ownership check failed.
    pub gpo_indeterminate_values: BTreeMap<(String, String), String>,
    /// Audit log of `(subkey, name, value)` writes performed.
    pub write_log: Vec<(String, String, RegSettingValue)>,
}

impl InMemoryOsLoggingBackend {
    /// Creates an empty in-memory backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `subkey` as GPO-managed so the applier reports `managed_elsewhere` rather than clobbering it.
    pub fn mark_gpo_managed(&mut self, subkey: &str) {
        self.gpo_managed_keys.insert(subkey.to_ascii_lowercase());
    }

    /// Marks a specific `(subkey, value_name)` setting as GPO-managed.
    pub fn mark_gpo_managed_value(&mut self, subkey: &str, value_name: &str) {
        self.gpo_managed_values
            .insert((subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()));
    }

    /// Marks a specific `(subkey, value_name)` GPO ownership check as indeterminate/failed.
    pub fn mark_gpo_check_indeterminate(
        &mut self,
        subkey: &str,
        value_name: &str,
        reason: impl Into<String>,
    ) {
        self.gpo_indeterminate_values.insert(
            (subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()),
            reason.into(),
        );
    }

    /// Pre-populates a registry value.
    pub fn set(&mut self, subkey: &str, name: &str, value: RegSettingValue) {
        self.values.insert(
            (subkey.to_ascii_lowercase(), name.to_ascii_lowercase()),
            value,
        );
    }
}

impl OsLoggingBackend for InMemoryOsLoggingBackend {
    fn read_value(&self, subkey: &str, name: &str) -> io::Result<Option<RegSettingValue>> {
        Ok(self
            .values
            .get(&(subkey.to_ascii_lowercase(), name.to_ascii_lowercase()))
            .cloned())
    }

    fn write_value(&mut self, subkey: &str, name: &str, value: &RegSettingValue) -> io::Result<()> {
        self.set(subkey, name, value.clone());
        self.write_log
            .push((subkey.to_owned(), name.to_owned(), value.clone()));
        Ok(())
    }

    fn check_gpo_ownership(&self, subkey: &str, value_name: &str) -> GpoOwnershipCheck {
        let sk = subkey.to_ascii_lowercase();
        let vn = value_name.to_ascii_lowercase();
        if self.gpo_managed_keys.contains(&sk)
            || self.gpo_managed_values.contains(&(sk.clone(), vn.clone()))
        {
            GpoOwnershipCheck::Managed
        } else if let Some(reason) = self.gpo_indeterminate_values.get(&(sk, vn)) {
            GpoOwnershipCheck::Indeterminate(reason.clone())
        } else {
            GpoOwnershipCheck::Unmanaged
        }
    }
}

/// Parses a Windows Administrative Templates `Registry.pol` (`PReg` v1) binary file
/// and returns `true` when it explicitly sets `(subkey, value_name)` (case-insensitive,
/// ignoring `**del.*` deletion markers).
///
/// Format: 8-byte header `b"PReg\x01\x00\x00\x00"`, followed by entries
/// `[<utf16le key>\0;<utf16le value>\0;<u32 type>;<u32 size>;<data>]`.
#[must_use]
pub fn preg_contains_setting(bytes: &[u8], subkey: &str, value_name: &str) -> bool {
    preg_check_setting(bytes, subkey, value_name).unwrap_or(false)
}

pub(crate) fn preg_check_setting(
    bytes: &[u8],
    subkey: &str,
    value_name: &str,
) -> Result<bool, &'static str> {
    const PREG_HEADER: &[u8; 8] = b"PReg\x01\x00\x00\x00";
    if bytes.len() < PREG_HEADER.len() || &bytes[..8] != PREG_HEADER {
        return Err("invalid or truncated PReg Registry.pol header");
    }
    let want_key = subkey.trim_matches('\\').to_ascii_lowercase();
    let want_val = value_name.to_ascii_lowercase();

    let mut pos = 8usize;
    while pos < bytes.len() {
        if pos + 2 > bytes.len() {
            return Err("truncated PReg entry opener");
        }
        // Expect UTF-16LE '[' (0x005B)
        if u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) != u16::from(b'[') {
            return Err("malformed PReg entry opener");
        }
        pos += 2;

        let Some((entry_key, next)) = read_preg_utf16_nul(bytes, pos) else {
            return Err("unterminated PReg key string");
        };
        pos = next;
        // Expect UTF-16LE ';'
        if !consume_preg_u16(bytes, &mut pos, u16::from(b';')) {
            return Err("missing PReg delimiter after key");
        }

        let Some((entry_val, next)) = read_preg_utf16_nul(bytes, pos) else {
            return Err("unterminated PReg value string");
        };
        pos = next;
        if !consume_preg_u16(bytes, &mut pos, u16::from(b';')) {
            return Err("missing PReg delimiter after value");
        }

        // u32 reg type + ';' + u32 data size + ';'
        if pos + 4 > bytes.len() {
            return Err("truncated PReg value type");
        }
        pos += 4;
        if !consume_preg_u16(bytes, &mut pos, u16::from(b';')) {
            return Err("missing PReg delimiter after type");
        }
        if pos + 4 > bytes.len() {
            return Err("truncated PReg data size");
        }
        let data_len =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        pos += 4;
        if !consume_preg_u16(bytes, &mut pos, u16::from(b';')) {
            return Err("missing PReg delimiter after size");
        }
        if pos.saturating_add(data_len) > bytes.len() {
            return Err("truncated PReg entry payload");
        }
        pos += data_len;
        if !consume_preg_u16(bytes, &mut pos, u16::from(b']')) {
            return Err("missing PReg entry terminator");
        }

        let norm_key = entry_key.trim_matches('\\').to_ascii_lowercase();
        let norm_val = entry_val.to_ascii_lowercase();
        if !norm_val.starts_with("**") && norm_key == want_key && norm_val == want_val {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_preg_utf16_nul(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut pos = start;
    while pos + 2 <= bytes.len() {
        let code = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        pos += 2;
        if code == 0 {
            return Some((String::from_utf16_lossy(&units), pos));
        }
        units.push(code);
    }
    None
}

fn consume_preg_u16(bytes: &[u8], pos: &mut usize, expected: u16) -> bool {
    if *pos + 2 > bytes.len() {
        return false;
    }
    let got = u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]);
    if got == expected {
        *pos += 2;
        true
    } else {
        false
    }
}

/// Safe Windows [`OsLoggingBackend`] backed by `windows-registry` (zero `unsafe` code).
///
/// Ownership detection checks applicable machine Group Policy `Registry.pol`
/// (`PReg`) files for the exact `(subkey, value_name)` setting **before**
/// consulting the Palisade ownership tracker under
/// `os_ids::AGENT_SETTINGS\OsLoggingOwned`, so:
/// - a current Group Policy setting (including `EnableScriptBlockLogging = 0`)
///   is always classified as GPO-managed (`ConflictManagedElsewhere` /
///   `EnabledByGpo`) even if Palisade previously wrote that setting; and
/// - unrelated GPO state combined with a local setting value does NOT falsely
///   mark an unmanaged setting as GPO-managed.
#[cfg(windows)]
#[derive(Clone, Debug, Default)]
pub struct WindowsOsLoggingBackend;

#[cfg(windows)]
mod win_os_log_reg {
    use std::fmt;
    use std::io;

    const NOT_FOUND: i32 = 0x8007_0002_u32.cast_signed();
    const PATH_NOT_FOUND: i32 = 0x8007_0003_u32.cast_signed();
    const ACCESS_DENIED: i32 = 0x8007_0005_u32.cast_signed();

    pub const OWNED_TRACKER_KEY: &str = r"SOFTWARE\Palisade\Agent\OsLoggingOwned";

    pub const fn is_not_found(code: i32) -> bool {
        matches!(code, NOT_FOUND | PATH_NOT_FOUND)
    }

    pub fn to_io_error(context: &str, code: i32, err: &impl fmt::Display) -> io::Error {
        let kind = match code {
            NOT_FOUND | PATH_NOT_FOUND => io::ErrorKind::NotFound,
            ACCESS_DENIED => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, format!("{context}: {err} (HRESULT {code:#010x})"))
    }
}

#[cfg(windows)]
impl OsLoggingBackend for WindowsOsLoggingBackend {
    fn read_value(&self, subkey: &str, name: &str) -> io::Result<Option<RegSettingValue>> {
        let key = match windows_registry::LOCAL_MACHINE.open(subkey) {
            Ok(k) => k,
            Err(e) if win_os_log_reg::is_not_found(e.code().0) => return Ok(None),
            Err(e) => return Err(win_os_log_reg::to_io_error(subkey, e.code().0, &e)),
        };
        let val = match key.get_value(name) {
            Ok(v) => v,
            Err(e) if win_os_log_reg::is_not_found(e.code().0) => return Ok(None),
            Err(e) => return Err(win_os_log_reg::to_io_error(name, e.code().0, &e)),
        };
        match val.ty() {
            windows_registry::Type::U32 => u32::try_from(val)
                .map(|v| Some(RegSettingValue::Dword(v)))
                .map_err(|e| io::Error::other(e.to_string())),
            windows_registry::Type::String | windows_registry::Type::ExpandString => {
                String::try_from(val)
                    .map(|v| Some(RegSettingValue::String(v)))
                    .map_err(|e| io::Error::other(e.to_string()))
            }
            windows_registry::Type::MultiString => Vec::<String>::try_from(val)
                .map(|mut items| {
                    while items.last().is_some_and(String::is_empty) {
                        items.pop();
                    }
                    Some(RegSettingValue::MultiString(items))
                })
                .map_err(|e| io::Error::other(e.to_string())),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected registry value type for `{subkey}\\{name}`"),
            )),
        }
    }

    fn write_value(&mut self, subkey: &str, name: &str, value: &RegSettingValue) -> io::Result<()> {
        let key = windows_registry::LOCAL_MACHINE
            .create(subkey)
            .map_err(|e| win_os_log_reg::to_io_error(subkey, e.code().0, &e))?;
        match value {
            RegSettingValue::Dword(v) => key
                .set_u32(name, *v)
                .map_err(|e| win_os_log_reg::to_io_error(name, e.code().0, &e))?,
            RegSettingValue::String(s) => key
                .set_string(name, s)
                .map_err(|e| win_os_log_reg::to_io_error(name, e.code().0, &e))?,
            RegSettingValue::MultiString(items) => {
                let refs: Vec<&str> = items.iter().map(String::as_str).collect();
                key.set_multi_string(name, &refs)
                    .map_err(|e| win_os_log_reg::to_io_error(name, e.code().0, &e))?;
            }
        }
        // Record Palisade ownership of this specific `(subkey, name)` setting
        // outside the OS policy tree.
        if let Ok(tracker) =
            windows_registry::LOCAL_MACHINE.create(win_os_log_reg::OWNED_TRACKER_KEY)
        {
            let marker = format!(
                "{}\\{}",
                subkey.to_ascii_lowercase(),
                name.to_ascii_lowercase()
            );
            let _ = tracker.set_u32(&marker, 1);
        }
        Ok(())
    }

    fn check_gpo_ownership(&self, subkey: &str, value_name: &str) -> GpoOwnershipCheck {
        // Check whether any currently applied machine Group Policy `Registry.pol`
        // explicitly owns `(subkey, value_name)` directly, distinguishing confirmed
        // unmanaged state from unreadable/failed policy-file ownership checks.
        win_gpo_check_setting(subkey, value_name)
    }
}

#[cfg(windows)]
fn win_gpo_check_setting(subkey: &str, value_name: &str) -> GpoOwnershipCheck {
    const MAX_POL_BYTES: u64 = 4 * 1024 * 1024;
    let check_pol_file = |path: &std::path::Path| -> GpoOwnershipCheck {
        match std::fs::metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return GpoOwnershipCheck::Unmanaged,
            Err(e) => {
                return GpoOwnershipCheck::Indeterminate(format!(
                    "cannot inspect {}: {e}",
                    path.display()
                ));
            }
            Ok(meta) if meta.len() > MAX_POL_BYTES => {
                return GpoOwnershipCheck::Indeterminate(format!(
                    "{} exceeds {MAX_POL_BYTES}-byte limit",
                    path.display()
                ));
            }
            Ok(_) => {}
        }
        match std::fs::read(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => GpoOwnershipCheck::Unmanaged,
            Err(e) => {
                GpoOwnershipCheck::Indeterminate(format!("cannot read {}: {e}", path.display()))
            }
            Ok(bytes) => match preg_check_setting(&bytes, subkey, value_name) {
                Ok(true) => GpoOwnershipCheck::Managed,
                Ok(false) => GpoOwnershipCheck::Unmanaged,
                Err(msg) => GpoOwnershipCheck::Indeterminate(format!("{}: {msg}", path.display())),
            },
        }
    };

    let mut first_error: Option<String> = None;

    // Check Local Group Policy machine Registry.pol.
    match std::env::var("SystemRoot") {
        Ok(sys_root) => {
            let local_pol = std::path::PathBuf::from(sys_root)
                .join("System32")
                .join("GroupPolicy")
                .join("Machine")
                .join("Registry.pol");
            match check_pol_file(&local_pol) {
                GpoOwnershipCheck::Managed => return GpoOwnershipCheck::Managed,
                GpoOwnershipCheck::Unmanaged => {}
                GpoOwnershipCheck::Indeterminate(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }
        Err(_) => {
            first_error.get_or_insert_with(|| "SystemRoot environment variable missing".to_owned());
        }
    }

    // Check applied Registry CSE GPOs recorded in machine Group Policy History.
    match windows_registry::LOCAL_MACHINE.open(os_ids::GROUP_POLICY_REGISTRY_CSE_HISTORY) {
        Err(e) if win_os_log_reg::is_not_found(e.code().0) => {}
        Err(e) => {
            first_error.get_or_insert_with(|| format!("cannot open Registry CSE history: {e}"));
        }
        Ok(hist) => match hist.keys() {
            Err(e) => {
                first_error
                    .get_or_insert_with(|| format!("cannot enumerate Registry CSE history: {e}"));
            }
            Ok(entries) => {
                for entry in entries {
                    let entry_path =
                        format!("{}\\{entry}", os_ids::GROUP_POLICY_REGISTRY_CSE_HISTORY);
                    match windows_registry::LOCAL_MACHINE.open(&entry_path) {
                        Err(e) if win_os_log_reg::is_not_found(e.code().0) => {}
                        Err(e) => {
                            first_error.get_or_insert_with(|| {
                                format!("cannot open GPO history `{entry}`: {e}")
                            });
                        }
                        Ok(gpo_key) => match gpo_key.get_string("FileSysPath") {
                            Err(e) if win_os_log_reg::is_not_found(e.code().0) => {}
                            Err(e) => {
                                first_error.get_or_insert_with(|| {
                                    format!("cannot read FileSysPath for GPO `{entry}`: {e}")
                                });
                            }
                            Ok(fs_path) => {
                                let pol_path = std::path::PathBuf::from(fs_path)
                                    .join("Machine")
                                    .join("Registry.pol");
                                match check_pol_file(&pol_path) {
                                    GpoOwnershipCheck::Managed => {
                                        return GpoOwnershipCheck::Managed;
                                    }
                                    GpoOwnershipCheck::Unmanaged => {}
                                    GpoOwnershipCheck::Indeterminate(err) => {
                                        first_error.get_or_insert(err);
                                    }
                                }
                            }
                        },
                    }
                }
            }
        },
    }

    match first_error {
        Some(err) => GpoOwnershipCheck::Indeterminate(err),
        None => GpoOwnershipCheck::Unmanaged,
    }
}

/// Effective compliance attribution for an OS logging setting (#97).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsLoggingOwnership {
    /// Policy leaves this setting unmanaged.
    Unmanaged,
    /// Enabled and owned by Palisade.
    EnabledByPalisade,
    /// Enabled by Group Policy (GPO wins, `managed_elsewhere`).
    EnabledByGpo,
    /// Managed by Group Policy with a conflicting/disabled value (`managed_elsewhere`).
    ConflictManagedElsewhere,
    /// Group Policy ownership check failed (for example unreadable `Registry.pol`); write deferred.
    OwnershipCheckFailed,
    /// Disabled / drifted relative to desired state.
    DisabledOrDrifted,
}

/// One planned registry change for OS script logging.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryChange {
    /// `HKLM` subkey path.
    pub subkey: String,
    /// Value name.
    pub name: String,
    /// Desired value.
    pub desired: RegSettingValue,
    /// Currently observed value, if any.
    pub observed: Option<RegSettingValue>,
    /// Whether this key is blocked by Group Policy ownership.
    pub blocked_by_gpo: bool,
}

/// Optional transcription path configuration supplied alongside [`OsLoggingSettings`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptionOptions {
    /// Target directory for PowerShell transcripts.
    pub output_directory: Option<String>,
    /// Whether the directory is known to be writable by non-administrators (emits warning).
    pub directory_is_user_writable: bool,
    /// Whether transcripts are forwarded off-host to a SIEM/central store.
    pub forwarded_off_host: bool,
    /// Include invocation headers in transcripts (`EnableInvocationHeader=1`).
    pub include_invocation_headers: bool,
}

/// External prerequisite evidence required alongside local registry settings
/// to attest ISM-1623 and ISM-1889 (#97).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsLoggingEvidenceContext {
    /// Whether central log collection/forwarding for required PowerShell
    /// event channels (`4104`, `400`/`403`) is verified (ISM-1623).
    pub central_ps_log_forwarding_verified: bool,
    /// Whether `Audit Process Creation` (`{0cce922b-69ae-11d9-bed3-505054503030}`)
    /// success auditing is enabled (see `crate::eventlog::audit_check`; ISM-1889).
    pub process_creation_audit_success_enabled: bool,
}

/// Compliance report & drift plan produced by [`OsLoggingPlanner`] (#97, ISM-1623, ISM-1889).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsLoggingComplianceReport {
    /// Mode from [`OsLoggingSettings::mode`].
    pub mode: OsLoggingMode,
    /// Windows PowerShell 5.1 Script Block Logging ownership state.
    pub ps5_script_block_logging: OsLoggingOwnership,
    /// PowerShell 7+ (`PowerShellCore`) Script Block Logging ownership state.
    pub ps7_script_block_logging: OsLoggingOwnership,
    /// Module Logging (`4103`) ownership state.
    pub ps_module_logging: OsLoggingOwnership,
    /// Transcription ownership state.
    pub ps_transcription: OsLoggingOwnership,
    /// Process Creation Command-Line auditing (`ProcessCreationIncludeCmdLine_Enabled`) state.
    pub process_creation_cmdline_audit: OsLoggingOwnership,
    /// `true` when both Windows PowerShell 5.1 and PowerShell 7+ local SBL registry keys are enabled.
    pub ps_script_block_logging_local_enabled: bool,
    /// Whether central forwarding of PowerShell event logs was independently verified.
    pub central_ps_log_forwarding_verified: bool,
    /// Whether `Audit Process Creation` success auditing was independently verified.
    pub process_creation_audit_success_enabled: bool,
    /// `true` when ISM-1623 PowerShell Script Block Logging + central collection requirement is met.
    pub ism_1623_compliant: bool,
    /// `true` when ISM-1889 Command-Line Process Creation + Audit Process Creation requirement is met.
    pub ism_1889_compliant: bool,
    /// Planned registry writes needed to reach desired state.
    pub pending_changes: Vec<RegistryChange>,
    /// Warnings (for example user-writable transcription directory or GPO conflicts).
    pub warnings: Vec<String>,
}

/// Desired-state registry planner and applier for OS script logging (#97).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsLoggingPlanner;

impl OsLoggingPlanner {
    /// Evaluates current registry state against `settings` without external
    /// forwarding or Advanced Audit Policy evidence (local configuration check only).
    ///
    /// # Errors
    /// Returns an I/O error if registry reads fail.
    pub fn plan(
        backend: &dyn OsLoggingBackend,
        settings: &OsLoggingSettings,
        transcription: &TranscriptionOptions,
    ) -> io::Result<OsLoggingComplianceReport> {
        Self::plan_with_evidence(
            backend,
            settings,
            transcription,
            &OsLoggingEvidenceContext::default(),
        )
    }

    /// Evaluates current registry state against `settings` together with
    /// external `evidence` (central log forwarding and `Audit Process Creation`
    /// subcategory state) to produce an [`OsLoggingComplianceReport`].
    ///
    /// # Errors
    /// Returns an I/O error if registry reads fail.
    pub fn plan_with_evidence(
        backend: &dyn OsLoggingBackend,
        settings: &OsLoggingSettings,
        transcription: &TranscriptionOptions,
        evidence: &OsLoggingEvidenceContext,
    ) -> io::Result<OsLoggingComplianceReport> {
        let mut pending = Vec::new();
        let mut warnings = Vec::new();

        if settings.mode == OsLoggingMode::Off {
            return Ok(OsLoggingComplianceReport {
                mode: OsLoggingMode::Off,
                ps5_script_block_logging: OsLoggingOwnership::Unmanaged,
                ps7_script_block_logging: OsLoggingOwnership::Unmanaged,
                ps_module_logging: OsLoggingOwnership::Unmanaged,
                ps_transcription: OsLoggingOwnership::Unmanaged,
                process_creation_cmdline_audit: OsLoggingOwnership::Unmanaged,
                ps_script_block_logging_local_enabled: false,
                central_ps_log_forwarding_verified: evidence.central_ps_log_forwarding_verified,
                process_creation_audit_success_enabled: evidence
                    .process_creation_audit_success_enabled,
                ism_1623_compliant: false,
                ism_1889_compliant: false,
                pending_changes: Vec::new(),
                warnings,
            });
        }

        // 1. PowerShell 5.1 & PowerShell 7 Script Block Logging
        let (ps5_sbl, ps7_sbl) = match settings.ps_script_block_logging {
            PsScriptBlockLoggingMode::Off => {
                (OsLoggingOwnership::Unmanaged, OsLoggingOwnership::Unmanaged)
            }
            PsScriptBlockLoggingMode::Standard | PsScriptBlockLoggingMode::Invocation => {
                let want_inv =
                    settings.ps_script_block_logging == PsScriptBlockLoggingMode::Invocation;
                let s5 = check_sbl_key(
                    backend,
                    os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
                    want_inv,
                    &mut pending,
                    &mut warnings,
                )?;
                let s7 = check_sbl_key(
                    backend,
                    os_ids::PS_CORE_SCRIPT_BLOCK_LOGGING_POLICY,
                    want_inv,
                    &mut pending,
                    &mut warnings,
                )?;
                (s5, s7)
            }
        };

        // 2. Module Logging (PS 5.1 & PS 7)
        let ps_mod = if settings.ps_module_logging {
            let m5 = check_dword_key(
                backend,
                os_ids::PS_MODULE_LOGGING_POLICY,
                "EnableModuleLogging",
                1,
                &mut pending,
                &mut warnings,
            )?;
            let _ = check_value_key(
                backend,
                &format!("{}\\ModuleNames", os_ids::PS_MODULE_LOGGING_POLICY),
                "*",
                RegSettingValue::String("*".to_owned()),
                &mut pending,
                &mut warnings,
            )?;
            let m7 = check_dword_key(
                backend,
                os_ids::PS_CORE_MODULE_LOGGING_POLICY,
                "EnableModuleLogging",
                1,
                &mut pending,
                &mut warnings,
            )?;
            let _ = check_value_key(
                backend,
                &format!("{}\\ModuleNames", os_ids::PS_CORE_MODULE_LOGGING_POLICY),
                "*",
                RegSettingValue::String("*".to_owned()),
                &mut pending,
                &mut warnings,
            )?;
            combine_ownership(m5, m7)
        } else {
            OsLoggingOwnership::Unmanaged
        };

        // 3. Transcription (PS 5.1 & PS 7)
        let ps_trans = if settings.ps_transcription {
            if transcription.directory_is_user_writable {
                warnings.push(
                    "PowerShell transcription OutputDirectory is user-writable; restrict ACLs to administrators/SYSTEM."
                        .to_owned(),
                );
            }
            if !transcription.forwarded_off_host {
                warnings.push(
                    "PowerShell transcription is stored locally without off-host SIEM forwarding."
                        .to_owned(),
                );
            }
            let t5 = check_transcription_key(
                backend,
                os_ids::PS_TRANSCRIPTION_POLICY,
                transcription,
                &mut pending,
                &mut warnings,
            )?;
            let t7 = check_transcription_key(
                backend,
                os_ids::PS_CORE_TRANSCRIPTION_POLICY,
                transcription,
                &mut pending,
                &mut warnings,
            )?;
            combine_ownership(t5, t7)
        } else {
            OsLoggingOwnership::Unmanaged
        };

        // 4. Process Creation Command-Line Auditing (4688, ISM-1889)
        let cmdline_audit = if settings.process_creation_cmdline_audit {
            check_dword_key(
                backend,
                os_ids::AUDIT_PROCESS_CREATION_POLICY,
                "ProcessCreationIncludeCmdLine_Enabled",
                1,
                &mut pending,
                &mut warnings,
            )?
        } else {
            OsLoggingOwnership::Unmanaged
        };

        let ps_script_block_logging_local_enabled =
            is_enabled_ownership(ps5_sbl) && is_enabled_ownership(ps7_sbl);
        if ps_script_block_logging_local_enabled && !evidence.central_ps_log_forwarding_verified {
            warnings.push(
                "Local PowerShell Script Block Logging is enabled, but central log collection/forwarding is unverified (ISM-1623 requires central logging)."
                    .to_owned(),
            );
        }
        let cmdline_local_enabled = is_enabled_ownership(cmdline_audit);
        if cmdline_local_enabled && !evidence.process_creation_audit_success_enabled {
            warnings.push(
                "ProcessCreationIncludeCmdLine_Enabled is set, but Audit Process Creation success auditing is not verified enabled (ISM-1889 requires both)."
                    .to_owned(),
            );
        }

        let ism_1623_compliant =
            ps_script_block_logging_local_enabled && evidence.central_ps_log_forwarding_verified;
        let ism_1889_compliant =
            cmdline_local_enabled && evidence.process_creation_audit_success_enabled;

        Ok(OsLoggingComplianceReport {
            mode: settings.mode,
            ps5_script_block_logging: ps5_sbl,
            ps7_script_block_logging: ps7_sbl,
            ps_module_logging: ps_mod,
            ps_transcription: ps_trans,
            process_creation_cmdline_audit: cmdline_audit,
            ps_script_block_logging_local_enabled,
            central_ps_log_forwarding_verified: evidence.central_ps_log_forwarding_verified,
            process_creation_audit_success_enabled: evidence.process_creation_audit_success_enabled,
            ism_1623_compliant,
            ism_1889_compliant,
            pending_changes: pending,
            warnings,
        })
    }

    /// Applies pending registry changes when `settings.mode == OsLoggingMode::Enforce`,
    /// skipping any GPO-managed keys (`managed_elsewhere`), then returns the refreshed
    /// compliance report (without external forwarding / audit policy evidence).
    ///
    /// # Errors
    /// Returns an I/O error if registry reads or writes fail.
    pub fn apply(
        backend: &mut dyn OsLoggingBackend,
        settings: &OsLoggingSettings,
        transcription: &TranscriptionOptions,
    ) -> io::Result<OsLoggingComplianceReport> {
        Self::apply_with_evidence(
            backend,
            settings,
            transcription,
            &OsLoggingEvidenceContext::default(),
        )
    }

    /// Applies pending registry changes when `settings.mode == OsLoggingMode::Enforce`,
    /// skipping any GPO-managed keys (`managed_elsewhere`), then returns the refreshed
    /// compliance report evaluated against `evidence`.
    ///
    /// # Errors
    /// Returns an I/O error if registry reads or writes fail.
    pub fn apply_with_evidence(
        backend: &mut dyn OsLoggingBackend,
        settings: &OsLoggingSettings,
        transcription: &TranscriptionOptions,
        evidence: &OsLoggingEvidenceContext,
    ) -> io::Result<OsLoggingComplianceReport> {
        let initial = Self::plan_with_evidence(backend, settings, transcription, evidence)?;
        if settings.mode != OsLoggingMode::Enforce {
            return Ok(initial);
        }
        for change in &initial.pending_changes {
            if change.blocked_by_gpo {
                continue;
            }
            backend.write_value(&change.subkey, &change.name, &change.desired)?;
        }
        Self::plan_with_evidence(backend, settings, transcription, evidence)
    }
}

fn check_sbl_key(
    backend: &dyn OsLoggingBackend,
    subkey: &str,
    want_invocation: bool,
    pending: &mut Vec<RegistryChange>,
    warnings: &mut Vec<String>,
) -> io::Result<OsLoggingOwnership> {
    let base = check_dword_key(
        backend,
        subkey,
        "EnableScriptBlockLogging",
        1,
        pending,
        warnings,
    )?;
    if want_invocation {
        let inv = check_dword_key(
            backend,
            subkey,
            "EnableScriptBlockInvocationLogging",
            1,
            pending,
            warnings,
        )?;
        Ok(combine_ownership(base, inv))
    } else {
        Ok(base)
    }
}

fn check_transcription_key(
    backend: &dyn OsLoggingBackend,
    subkey: &str,
    opts: &TranscriptionOptions,
    pending: &mut Vec<RegistryChange>,
    warnings: &mut Vec<String>,
) -> io::Result<OsLoggingOwnership> {
    let mut state = check_dword_key(backend, subkey, "EnableTranscripting", 1, pending, warnings)?;
    if opts.include_invocation_headers {
        let h = check_dword_key(
            backend,
            subkey,
            "EnableInvocationHeader",
            1,
            pending,
            warnings,
        )?;
        state = combine_ownership(state, h);
    }
    if let Some(ref dir) = opts.output_directory {
        let d = check_value_key(
            backend,
            subkey,
            "OutputDirectory",
            RegSettingValue::String(dir.clone()),
            pending,
            warnings,
        )?;
        state = combine_ownership(state, d);
    }
    Ok(state)
}

fn check_dword_key(
    backend: &dyn OsLoggingBackend,
    subkey: &str,
    name: &str,
    want: u32,
    pending: &mut Vec<RegistryChange>,
    warnings: &mut Vec<String>,
) -> io::Result<OsLoggingOwnership> {
    check_value_key(
        backend,
        subkey,
        name,
        RegSettingValue::Dword(want),
        pending,
        warnings,
    )
}

fn check_value_key(
    backend: &dyn OsLoggingBackend,
    subkey: &str,
    name: &str,
    desired: RegSettingValue,
    pending: &mut Vec<RegistryChange>,
    warnings: &mut Vec<String>,
) -> io::Result<OsLoggingOwnership> {
    let observed = backend.read_value(subkey, name)?;
    let gpo = backend.check_gpo_ownership(subkey, name);
    match gpo {
        GpoOwnershipCheck::Indeterminate(reason) => {
            warnings.push(format!(
                "Group Policy ownership check failed for `{subkey}\\{name}` ({reason}); deferring enforcement write."
            ));
            if observed.as_ref() != Some(&desired) {
                pending.push(RegistryChange {
                    subkey: subkey.to_owned(),
                    name: name.to_owned(),
                    desired,
                    observed,
                    blocked_by_gpo: true,
                });
            }
            Ok(OsLoggingOwnership::OwnershipCheckFailed)
        }
        GpoOwnershipCheck::Managed => {
            if observed.as_ref() == Some(&desired) {
                return Ok(OsLoggingOwnership::EnabledByGpo);
            }
            warnings.push(format!(
                "Registry setting `{subkey}\\{name}` is managed_elsewhere by Group Policy; skipping override."
            ));
            pending.push(RegistryChange {
                subkey: subkey.to_owned(),
                name: name.to_owned(),
                desired,
                observed,
                blocked_by_gpo: true,
            });
            Ok(OsLoggingOwnership::ConflictManagedElsewhere)
        }
        GpoOwnershipCheck::Unmanaged => {
            if observed.as_ref() == Some(&desired) {
                return Ok(OsLoggingOwnership::EnabledByPalisade);
            }
            pending.push(RegistryChange {
                subkey: subkey.to_owned(),
                name: name.to_owned(),
                desired,
                observed,
                blocked_by_gpo: false,
            });
            Ok(OsLoggingOwnership::DisabledOrDrifted)
        }
    }
}

const fn is_enabled_ownership(o: OsLoggingOwnership) -> bool {
    matches!(
        o,
        OsLoggingOwnership::EnabledByPalisade | OsLoggingOwnership::EnabledByGpo
    )
}

const fn combine_ownership(a: OsLoggingOwnership, b: OsLoggingOwnership) -> OsLoggingOwnership {
    if matches!(a, OsLoggingOwnership::ConflictManagedElsewhere)
        || matches!(b, OsLoggingOwnership::ConflictManagedElsewhere)
    {
        OsLoggingOwnership::ConflictManagedElsewhere
    } else if matches!(a, OsLoggingOwnership::OwnershipCheckFailed)
        || matches!(b, OsLoggingOwnership::OwnershipCheckFailed)
    {
        OsLoggingOwnership::OwnershipCheckFailed
    } else if matches!(a, OsLoggingOwnership::DisabledOrDrifted)
        || matches!(b, OsLoggingOwnership::DisabledOrDrifted)
    {
        OsLoggingOwnership::DisabledOrDrifted
    } else if matches!(a, OsLoggingOwnership::EnabledByGpo)
        || matches!(b, OsLoggingOwnership::EnabledByGpo)
    {
        OsLoggingOwnership::EnabledByGpo
    } else if matches!(a, OsLoggingOwnership::EnabledByPalisade)
        && matches!(b, OsLoggingOwnership::EnabledByPalisade)
    {
        OsLoggingOwnership::EnabledByPalisade
    } else {
        OsLoggingOwnership::Unmanaged
    }
}

/// Summary of one redaction applied by [`EnhancedScriptRedactor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    /// Redacted text safe to forward off-host.
    pub text: String,
    /// Number of secret spans scrubbed.
    pub redacted_count: usize,
    /// Distinct rule names that fired.
    pub rules_triggered: Vec<String>,
}

/// Enhanced agent-side secret redactor scrubbing credentials, tokens, cloud keys,
/// private keys, PowerShell secure strings, connection strings, large Base64 blobs,
/// and high-entropy secrets before telemetry leaves the endpoint (#97).
#[derive(Clone, Debug)]
pub struct EnhancedScriptRedactor {
    large_base64_threshold: usize,
    extra_redactor: Redactor,
}

impl Default for EnhancedScriptRedactor {
    fn default() -> Self {
        Self {
            large_base64_threshold: DEFAULT_LARGE_BASE64_THRESHOLD,
            extra_redactor: Redactor::none(),
        }
    }
}

impl EnhancedScriptRedactor {
    /// Creates an enhanced redactor with custom Base64 blob threshold and optional
    /// admin-defined linear-time regex patterns.
    ///
    /// # Errors
    /// Returns [`RedactionError`] if any admin pattern fails to compile.
    pub fn new<S: AsRef<str>>(
        large_base64_threshold: usize,
        extra_patterns: &[S],
    ) -> Result<Self, RedactionError> {
        let extra_redactor = if extra_patterns.is_empty() {
            Redactor::none()
        } else {
            Redactor::new(extra_patterns)?
        };
        Ok(Self {
            large_base64_threshold: large_base64_threshold.max(64),
            extra_redactor,
        })
    }

    /// Scrubs all detected secret spans in `input`, replacing each with
    /// `[REDACTED:<rule>:<sha256_prefix>]` for correlation without disclosure (#97).
    #[must_use]
    pub fn redact(&self, input: &str) -> RedactionResult {
        let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();

        collect_pem_private_key_spans(input, &mut spans);
        collect_ps_secure_string_spans(input, &mut spans);
        collect_bearer_and_jwt_spans(input, &mut spans);
        collect_cloud_key_spans(input, &mut spans);
        collect_uri_credential_spans(input, &mut spans);
        collect_net_user_password_spans(input, &mut spans);
        collect_named_secret_param_spans(input, &mut spans);
        collect_connection_string_spans(input, &mut spans);
        collect_large_base64_spans(input, self.large_base64_threshold, &mut spans);
        collect_high_entropy_assignment_spans(input, &mut spans);

        let (mut text, mut count, mut rules) = apply_spans(input, spans);

        // Apply admin-defined extra linear-time regex patterns last.
        let after_extra = self.extra_redactor.redact(&text);
        if after_extra != text {
            count += 1;
            if !rules.iter().any(|r| r == "custom_pattern") {
                rules.push("custom_pattern".to_owned());
            }
            text = after_extra;
        }

        RedactionResult {
            text,
            redacted_count: count,
            rules_triggered: rules,
        }
    }
}

fn apply_spans(
    input: &str,
    mut spans: Vec<(usize, usize, &'static str)>,
) -> (String, usize, Vec<String>) {
    if spans.is_empty() {
        return (input.to_owned(), 0, Vec::new());
    }
    spans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    // Merge overlapping spans, keeping the earliest/highest-specificity rule label.
    let mut merged: Vec<(usize, usize, &'static str)> = Vec::with_capacity(spans.len());
    for (s, e, rule) in spans {
        if s >= e || e > input.len() || !input.is_char_boundary(s) || !input.is_char_boundary(e) {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e, rule));
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut rules_set = std::collections::BTreeSet::new();
    for &(s, e, rule) in &merged {
        out.push_str(&input[cursor..s]);
        let hash8 = sha256_prefix8(&input.as_bytes()[s..e]);
        out.push_str(&format!("[REDACTED:{rule}:{hash8}]"));
        rules_set.insert(rule.to_owned());
        cursor = e;
    }
    out.push_str(&input[cursor..]);
    (out, merged.len(), rules_set.into_iter().collect())
}

fn collect_pem_private_key_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("-----BEGIN ") {
        let start = pos + rel;
        let Some(header_end_rel) = input[start..].find("-----") else {
            break;
        };
        let after_begin = start + header_end_rel + 5;
        let Some(line_end_rel) = input[after_begin..].find("-----") else {
            break;
        };
        let header = &input[start..after_begin + line_end_rel + 5];
        if header.contains("PRIVATE KEY") {
            if let Some(end_rel) = input[after_begin..].find("-----END ") {
                let end_marker = after_begin + end_rel;
                let final_end = input[end_marker + 9..]
                    .find("-----")
                    .map_or(input.len(), |x| end_marker + 9 + x + 5);
                spans.push((start, final_end, "private_key_pem"));
                pos = final_end;
                continue;
            }
            spans.push((start, input.len(), "private_key_pem"));
            break;
        }
        pos = after_begin;
    }
}

/// Returns `true` when `#` at byte index `i` begins a PowerShell line comment
/// (at a token boundary, NOT embedded inside an unquoted argument such as `demo#only`).
fn is_ps_line_comment_start(bytes: &[u8], i: usize) -> bool {
    bytes.get(i) == Some(&b'#')
        && (i == 0
            || bytes[i - 1].is_ascii_whitespace()
            || matches!(bytes[i - 1], b';' | b'|' | b'{' | b'}' | b'(' | b')'))
}

fn find_ps_command_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                // PowerShell escapes a single quote inside single quotes as `''`.
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'`' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            // Skip PowerShell block comments `<# ... #>` without interpreting quotes inside them.
            if b == b'<' && bytes.get(i + 1) == Some(&b'#') {
                if let Some(rel_end) = s[i + 2..].find("#>") {
                    i = i + 2 + rel_end + 2;
                    continue;
                }
                return bytes.len();
            }
            // PowerShell line comment `# ...` only starts at a token boundary.
            if is_ps_line_comment_start(bytes, i) {
                return s[i..].find(['\n', '\r']).map_or(bytes.len(), |x| i + x);
            }
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'\n' | b'\r' | b';' | b'|' => return i,
                _ => {}
            }
        }
        i += 1;
    }
    bytes.len()
}

/// Collects sorted, disjoint byte spans `(start, end)` of PowerShell `# ...` line
/// comments and `<# ... #>` block comments across `input`, respecting single/double
/// quotes and PowerShell's token-boundary rule for `#`.
fn collect_ps_comment_spans(input: &str) -> Vec<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'`' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if b == b'<' && bytes.get(i + 1) == Some(&b'#') {
            let end = input[i + 2..]
                .find("#>")
                .map_or(bytes.len(), |rel| i + 2 + rel + 2);
            out.push((i, end));
            i = end;
            continue;
        } else if is_ps_line_comment_start(bytes, i) {
            let end = input[i..]
                .find(['\n', '\r'])
                .map_or(bytes.len(), |rel| i + rel);
            out.push((i, end));
            i = end;
            continue;
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                _ => {}
            }
        }
        i += 1;
    }
    out
}

/// Tokenizes a PowerShell command argument segment into `(start, end)` byte spans
/// strictly OUTSIDE PowerShell `<# ... #>` block comments and `#` line comments,
/// preserving exact source offsets into `segment`.
fn tokenize_ps_args_outside_comments(segment: &str) -> Vec<(usize, usize)> {
    let bytes = segment.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Skip block comments `<# ... #>`
        if bytes[i] == b'<' && bytes.get(i + 1) == Some(&b'#') {
            if let Some(rel_end) = segment[i + 2..].find("#>") {
                i = i + 2 + rel_end + 2;
                continue;
            }
            break;
        }
        // Stop at trailing line comment `# ...`
        if is_ps_line_comment_start(bytes, i) {
            break;
        }
        let start = i;
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push((start, i));
        } else if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'`' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push((start, i));
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'<' && bytes.get(i + 1) == Some(&b'#') {
                    break;
                }
                if matches!(bytes[i], b';' | b'|') {
                    break;
                }
                i += 1;
            }
            if i > start {
                tokens.push((start, i));
            } else {
                i += 1;
            }
        }
    }
    tokens
}

fn collect_ps_secure_string_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let lower = input.to_ascii_lowercase();
    let needle = "convertto-securestring";
    let comment_spans = collect_ps_comment_spans(input);
    let mut pos = 0usize;
    while pos < lower.len() {
        let Some(rel) = lower[pos..].find(needle) else {
            break;
        };
        let cmd_start = pos + rel;
        // If `cmd_start` falls inside a block or line comment, resume right after that
        // comment's end (immediately after `#>` for block comments on the same line, or
        // at the newline for line comments).
        if let Some(&(_, comment_end)) = comment_spans
            .iter()
            .find(|&&(cs, ce)| cs <= cmd_start && cmd_start < ce)
        {
            pos = comment_end.max(cmd_start + 1);
            continue;
        }
        let after_cmd = cmd_start + needle.len();
        let line_end = after_cmd + find_ps_command_end(&input[after_cmd..]);
        let segment = &input[after_cmd..line_end];
        let tokens = tokenize_ps_args_outside_comments(segment);
        let has_as_plain_text = tokens.iter().any(|&(ts, te)| {
            let tok = segment[ts..te].to_ascii_lowercase();
            tok == "-asplaintext" || tok.starts_with("-asplaintext:")
        });
        if has_as_plain_text {
            // Prefer the argument immediately following an outside-comment `-String`
            // parameter; otherwise select the first positional (non-switch) argument
            // outside comments.
            let target_span = tokens
                .iter()
                .position(|&(ts, te)| segment[ts..te].eq_ignore_ascii_case("-string"))
                .and_then(|idx| tokens.get(idx + 1).copied())
                .or_else(|| {
                    tokens
                        .iter()
                        .copied()
                        .find(|&(ts, te)| !segment[ts..te].starts_with('-'))
                });
            if let Some((vs, ve)) = target_span {
                spans.push((after_cmd + vs, after_cmd + ve, "ps_secure_string"));
            }
        }
        pos = line_end;
    }
}

fn collect_bearer_and_jwt_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let lower = input.to_ascii_lowercase();
    let mut pos = 0usize;
    while pos < lower.len() {
        let Some(rel) = lower[pos..].find("bearer ") else {
            break;
        };
        let tok_start = pos + rel + "bearer ".len();
        let trimmed_skip = input[tok_start..]
            .bytes()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let s = tok_start + trimmed_skip;
        let e = s + input[s..]
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'/' | b'=')
            })
            .count();
        if e.saturating_sub(s) >= 8 {
            spans.push((s, e, "bearer_token"));
        }
        // `e >= tok_start > pos` and `e <= input.len()`, so this strictly advances without OOB.
        pos = e;
    }

    // Standalone JWT (`eyJ<header>.eyJ<payload>.<sig>`)
    let mut jpos = 0usize;
    while jpos < input.len() {
        let Some(rel) = input[jpos..].find("eyJ") else {
            break;
        };
        let s = jpos + rel;
        let e = s + input[s..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            .count();
        let cand = &input[s..e];
        if cand.len() >= 30 && cand.bytes().filter(|&b| b == b'.').count() == 2 {
            spans.push((s, e, "jwt_token"));
        }
        jpos = e.max(s + 3);
    }
}

fn collect_cloud_key_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    // Standard 20-char cloud access key IDs (`AKIA...`, `ASIA...`)
    for prefix in ["AKIA", "ASIA"] {
        let mut pos = 0usize;
        while let Some(rel) = input[pos..].find(prefix) {
            let s = pos + rel;
            let e = s + input[s..]
                .bytes()
                .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                .count();
            if e - s == 20 {
                spans.push((s, e, "cloud_access_key"));
            }
            pos = s + 4;
        }
    }
    // Standard 39-char API keys (`AIza...`)
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("AIza") {
        let s = pos + rel;
        let e = s + input[s..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            .count();
        if e - s >= 35 {
            spans.push((s, e, "cloud_api_key"));
        }
        pos = s + 4;
    }
    // Storage `AccountKey=...` and SAS `sig=...`
    let lower = input.to_ascii_lowercase();
    for (marker, rule) in [
        ("accountkey=", "storage_account_key"),
        ("sharedaccesssignature=", "storage_sas_token"),
        ("&sig=", "storage_sas_sig"),
        ("?sig=", "storage_sas_sig"),
    ] {
        let mut p = 0usize;
        while p < lower.len() {
            let Some(rel) = lower[p..].find(marker) else {
                break;
            };
            let vs = p + rel + marker.len();
            let ve = vs
                + input[vs..]
                    .bytes()
                    .take_while(|b| {
                        !b.is_ascii_whitespace()
                            && !matches!(b, b';' | b'&' | b'"' | b'\'' | b')' | b'>')
                    })
                    .count();
            if ve.saturating_sub(vs) >= 8 {
                spans.push((vs, ve, rule));
            }
            // `ve >= vs > p` and `ve <= input.len()`, so resuming at `ve` never advances past EOF.
            p = ve;
        }
    }
}

fn collect_uri_credential_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("://") {
        let after = pos + rel + 3;
        let seg_end = input[after..]
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ';' | ')'))
            .map_or(input.len(), |x| after + x);
        let authority = &input[after..seg_end];
        if let Some(at) = authority.find('@') {
            let userinfo = &authority[..at];
            if let Some(colon) = userinfo.find(':') {
                let pass_start = after + colon + 1;
                let pass_end = after + at;
                if pass_end > pass_start {
                    spans.push((pass_start, pass_end, "connection_string_password"));
                }
            }
        }
        pos = seg_end;
    }
}

fn collect_net_user_password_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let lower = input.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("net user ") {
        let after = pos + rel + "net user ".len();
        let line_end = input[after..]
            .find(['\n', '\r', '&', '|', ';'])
            .map_or(input.len(), |x| after + x);
        let seg = &input[after..line_end];
        // First token is username, second token (if not a `/flag` or `*`) is password.
        if let Some((_, u_end)) = next_value_span(seg, 0)
            && let Some((p_start, p_end)) = next_value_span(seg, u_end)
        {
            let pass_tok = &seg[p_start..p_end];
            if !pass_tok.starts_with('/') && pass_tok != "*" {
                spans.push((after + p_start, after + p_end, "net_user_password"));
            }
        }
        pos = line_end;
    }
}

fn collect_named_secret_param_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let lower = input.to_ascii_lowercase();
    let flags = [
        ("-password", "password_param"),
        ("--password", "password_param"),
        ("/password:", "password_param"),
        ("-credential", "ps_credential"),
        ("-secret", "secret_param"),
        ("-apikey", "api_key_param"),
        ("-token", "token_param"),
    ];
    for (flag, rule) in flags {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(flag) {
            let start = pos + rel;
            let after = start + flag.len();
            let boundary_ok = start == 0
                || input.as_bytes()[start - 1].is_ascii_whitespace()
                || matches!(input.as_bytes()[start - 1], b'(' | b';' | b',');
            if boundary_ok {
                let mut val_off = after;
                if input.as_bytes().get(val_off) == Some(&b':')
                    || input.as_bytes().get(val_off) == Some(&b'=')
                {
                    val_off += 1;
                }
                if let Some((vs, ve)) = next_value_span(input, val_off)
                    && !input[vs..ve].starts_with('$')
                {
                    spans.push((vs, ve, rule));
                }
            }
            pos = after;
        }
    }

    // `New-Object ... PSCredential('user', 'pass')`
    let mut p = 0usize;
    while let Some(rel) = lower[p..].find("pscredential(") {
        let after = p + rel + "pscredential(".len();
        if let Some(close_rel) = input[after..].find(')') {
            let inside = &input[after..after + close_rel];
            if let Some(comma) = inside.find(',') {
                let second = after + comma + 1;
                let end = after + close_rel;
                let trimmed_s = second
                    + input[second..end]
                        .bytes()
                        .take_while(|b| b.is_ascii_whitespace())
                        .count();
                if end > trimmed_s && !input[trimmed_s..end].starts_with('$') {
                    spans.push((trimmed_s, end, "ps_credential"));
                }
            }
        }
        p = after;
    }
}

fn collect_connection_string_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let lower = input.to_ascii_lowercase();
    for key in [
        "password=",
        "pwd=",
        "client_secret=",
        "api_key=",
        "apikey=",
        "access_token=",
        "secret_key=",
        "secret=",
    ] {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(key) {
            let start = pos + rel;
            let boundary_ok = start == 0 || !input.as_bytes()[start - 1].is_ascii_alphanumeric();
            let vs = start + key.len();
            if boundary_ok && let Some((s, e)) = next_conn_value_span(input, vs) {
                spans.push((s, e, "connection_string_secret"));
            }
            pos = vs;
        }
    }
}

fn collect_large_base64_spans(
    input: &str,
    threshold: usize,
    spans: &mut Vec<(usize, usize, &'static str)>,
) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_b64_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_b64_char(bytes[i]) {
                i += 1;
            }
            if i - start >= threshold {
                spans.push((start, i, "large_base64"));
            }
        } else {
            i += 1;
        }
    }
}

fn collect_high_entropy_assignment_spans(
    input: &str,
    spans: &mut Vec<(usize, usize, &'static str)>,
) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' || bytes[i] == b':' {
            let vs = i + 1;
            if let Some((s, e)) = next_conn_value_span(input, vs) {
                let raw = input[s..e].trim_matches(['"', '\'']);
                if is_high_entropy_secret_value(raw) {
                    spans.push((s, e, "high_entropy_secret"));
                } else {
                    // Outer value was rejected (for example a URL like
                    // `https://host/cb?session_id=<secret>`). Scan nested
                    // assignment delimiters inside `[s..e]` in a single linear
                    // pass so nested secrets are still redacted in O(n) time.
                    collect_nested_high_entropy_spans(input, s, e, spans);
                }
                // Advance past the entire scanned outer value token so each byte
                // is scanned at most once at the outer level (strictly O(n)).
                i = e.max(vs);
                continue;
            }
        }
        i += 1;
    }
}

fn is_high_entropy_secret_value(raw: &str) -> bool {
    raw.len() >= 24
        && !raw.contains('\\')
        && !raw.starts_with("http")
        && !raw.starts_with('/')
        && shannon_entropy(raw) >= 4.0
}

fn collect_nested_high_entropy_spans(
    input: &str,
    start: usize,
    end: usize,
    spans: &mut Vec<(usize, usize, &'static str)>,
) {
    let bytes = input.as_bytes();
    let mut j = start;
    while j < end {
        if bytes[j] == b'=' || bytes[j] == b':' {
            let mut val_s = j + 1;
            while val_s < end && bytes[val_s] == b' ' {
                val_s += 1;
            }
            let mut val_e = val_s;
            while val_e < end
                && !bytes[val_e].is_ascii_whitespace()
                && !matches!(
                    bytes[val_e],
                    b'&' | b'?' | b'#' | b';' | b',' | b'"' | b'\'' | b')' | b'=' | b':'
                )
            {
                val_e += 1;
            }
            if val_e > val_s {
                let nested = input[val_s..val_e].trim_matches(['"', '\'']);
                if is_high_entropy_secret_value(nested) {
                    spans.push((val_s, val_e, "high_entropy_secret"));
                }
                j = val_e;
                continue;
            }
        }
        j += 1;
    }
}

fn next_value_span(s: &str, offset: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = offset;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let start = i;
    if bytes[i] == b'"' || bytes[i] == b'\'' {
        let q = bytes[i];
        i += 1;
        while i < bytes.len() {
            if q == b'\'' && bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                break;
            }
            if q == b'"' && bytes[i] == b'`' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                break;
            }
            i += 1;
        }
        if i < bytes.len() {
            i += 1;
        }
        return (i > start + 2).then_some((start, i));
    }
    while i < bytes.len()
        && !bytes[i].is_ascii_whitespace()
        && !matches!(bytes[i], b';' | b'|' | b')' | b',')
    {
        i += 1;
    }
    (i > start).then_some((start, i))
}

fn next_conn_value_span(s: &str, offset: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = offset;
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let start = i;
    if bytes[i] == b'"' || bytes[i] == b'\'' {
        let q = bytes[i];
        i += 1;
        while i < bytes.len() && bytes[i] != q {
            i += 1;
        }
        if i < bytes.len() {
            i += 1;
        }
        return (i > start + 2).then_some((start, i));
    }
    while i < bytes.len()
        && !bytes[i].is_ascii_whitespace()
        && !matches!(bytes[i], b';' | b',' | b'"' | b'\'' | b')' | b'&')
    {
        i += 1;
    }
    (i > start).then_some((start, i))
}

const fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = s.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn sha256_prefix8(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(8);
    for b in &digest[..4] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Classic Windows PowerShell engine lifecycle event (Event ID `400` / `403`, #97, ISM-1621).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PsEngineLifecycleEvent {
    /// Event ID (`400` = engine start, `403` = engine stop).
    pub event_id: u32,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Host process ID.
    pub pid: u32,
    /// Parsed `EngineVersion` (for example `"2.0"` or `"5.1.22621.2506"`).
    pub engine_version: Option<String>,
    /// Parsed `HostApplication` command line (redacted via [`EnhancedScriptRedactor`]).
    pub host_application_redacted: Option<String>,
    /// Parsed `HostName` (e.g. `ConsoleHost`, `ServerRemoteHost`).
    pub host_name: Option<String>,
    /// Parsed `NewEngineState` (e.g. `Available`, `Stopped`).
    pub new_engine_state: Option<String>,
    /// Parsed `PreviousEngineState`.
    pub previous_engine_state: Option<String>,
    /// `true` when `EngineVersion` indicates PowerShell 2.0 (`2.*`) — raises high-severity ISM-1621 alert!
    pub is_v2_downgrade: bool,
}

/// Parses a classic Windows PowerShell Event ID `400` or `403` message payload (#97).
#[must_use]
pub fn parse_ps_lifecycle_event(
    event_id: u32,
    raw_payload: &str,
    pid: u32,
    timestamp_ms: i64,
    redactor: &EnhancedScriptRedactor,
) -> Option<PsEngineLifecycleEvent> {
    if event_id != 400 && event_id != 403 {
        return None;
    }
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    for line in raw_payload.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            fields.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let engine_version = fields.get("engineversion").cloned();
    let host_application_redacted = fields
        .get("hostapplication")
        .map(|raw| redactor.redact(raw).text);
    let host_name = fields.get("hostname").cloned();
    let new_engine_state = fields.get("newenginestate").cloned();
    let previous_engine_state = fields.get("previousenginestate").cloned();
    let is_v2_downgrade = engine_version
        .as_deref()
        .is_some_and(|v| v == "2" || v.starts_with("2."));

    Some(PsEngineLifecycleEvent {
        event_id,
        timestamp_ms,
        pid,
        engine_version,
        host_application_redacted,
        host_name,
        new_engine_state,
        previous_engine_state,
        is_v2_downgrade,
    })
}

/// Policy mode controlling how much script-block text is stored in forwarded events (#97).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptBlockCaptureMode {
    /// Do not capture script block text or hash.
    Off,
    /// Record SHA-256 hash and length only (no text).
    HashOnly,
    /// Record redacted text truncated at 16 KiB (default).
    #[default]
    Truncated,
    /// Record redacted text truncated at 256 KiB.
    Full,
}

/// One raw PowerShell Event ID `4104` fragment (#97).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptBlockFragment {
    /// Host process ID.
    pub pid: u32,
    /// `ScriptBlockId` GUID.
    pub script_block_id: String,
    /// 1-based part number (`MessageNumber`).
    pub message_number: u32,
    /// Total part count (`MessageTotal`).
    pub message_total: u32,
    /// Text of this chunk (`ScriptBlockText`).
    pub text: String,
    /// Optional script file path (`Path`).
    pub path: Option<String>,
    /// User SID or account name.
    pub user: Option<String>,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Whether this execution was blocked (blocked events are never deduplicated away, #97).
    pub is_blocked: bool,
}

/// Completed, reassembled, and redacted PowerShell `4104` script-block telemetry record (#97).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReassembledScriptBlock {
    /// `ScriptBlockId` GUID.
    pub script_block_id: String,
    /// Host process ID.
    pub pid: u32,
    /// File path, if file-backed.
    pub path: Option<String>,
    /// User SID or account name.
    pub user: Option<String>,
    /// SHA-256 hex digest of the full unredacted reassembled script block,
    /// omitted (`None`) when [`ScriptBlockCaptureMode::Off`] is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Total unredacted length in bytes.
    pub length_bytes: usize,
    /// Redacted text (according to [`ScriptBlockCaptureMode`]).
    pub text: Option<String>,
    /// `true` if `text` was cut at the capture size cap.
    pub truncated: bool,
    /// `true` if reassembly timed out or was evicted before all parts arrived.
    pub incomplete: bool,
    /// Number of parts reassembled.
    pub parts_received: u32,
    /// Expected total parts.
    pub parts_expected: u32,
    /// Number of secret spans scrubbed by [`EnhancedScriptRedactor`].
    pub redacted_spans: usize,
    /// Whether this event was suppressed as a duplicate allowed block (`false` for blocked events).
    pub deduplicated: bool,
}

/// Output produced by [`ScriptBlockReassembler::ingest`] (#97).
///
/// Carries both any blocked in-flight blocks forcibly emitted as `incomplete`
/// during capacity eviction and the completed block produced by the incoming
/// fragment (if all parts arrived).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptBlockIngestOutput {
    /// Completed block produced by the incoming fragment, if any.
    pub completed: Option<ReassembledScriptBlock>,
    /// Blocked in-flight blocks forcibly flushed as `incomplete: true` due to LRU capacity eviction.
    pub evicted_blocked: Vec<ReassembledScriptBlock>,
}

impl ScriptBlockIngestOutput {
    /// Collects all emitted blocks (evicted blocked records first, then any completed block).
    #[must_use]
    pub fn into_blocks(mut self) -> Vec<ReassembledScriptBlock> {
        if let Some(done) = self.completed {
            self.evicted_blocked.push(done);
        }
        self.evicted_blocked
    }
}

#[derive(Clone, Debug)]
struct InFlightBlock {
    expected_total: u32,
    first_seen_ms: i64,
    path: Option<String>,
    user: Option<String>,
    is_blocked: bool,
    parts: BTreeMap<u32, String>,
}

/// Bounded LRU multi-part `4104` script-block reassembler with redaction and dedup (#97).
#[derive(Clone, Debug)]
pub struct ScriptBlockReassembler {
    max_inflight: usize,
    max_recent_allowed: usize,
    timeout_ms: i64,
    dedup_window_ms: i64,
    capture_mode: ScriptBlockCaptureMode,
    redactor: EnhancedScriptRedactor,
    lru_order: VecDeque<(u32, String)>,
    inflight: HashMap<(u32, String), InFlightBlock>,
    /// Bounded deduplication map `(user, sha256) -> last_seen_ms`.
    recent_allowed: HashMap<(String, String), i64>,
}

impl Default for ScriptBlockReassembler {
    fn default() -> Self {
        Self::new(
            MAX_INFLIGHT_SCRIPT_BLOCKS,
            DEFAULT_REASSEMBLY_TIMEOUT_MS,
            3_600_000,
            ScriptBlockCaptureMode::Truncated,
            EnhancedScriptRedactor::default(),
        )
    }
}

impl ScriptBlockReassembler {
    /// Creates a bounded `4104` reassembler.
    #[must_use]
    pub fn new(
        max_inflight: usize,
        timeout_ms: i64,
        dedup_window_ms: i64,
        capture_mode: ScriptBlockCaptureMode,
        redactor: EnhancedScriptRedactor,
    ) -> Self {
        Self {
            max_inflight: max_inflight.max(1),
            max_recent_allowed: MAX_RECENT_ALLOWED_DEDUP,
            timeout_ms: timeout_ms.max(1_000),
            dedup_window_ms: dedup_window_ms.max(0),
            capture_mode,
            redactor,
            lru_order: VecDeque::new(),
            inflight: HashMap::new(),
            recent_allowed: HashMap::new(),
        }
    }

    /// Overrides the maximum deduplication cache capacity for allowed blocks (at least 1).
    #[must_use]
    pub fn with_max_recent_allowed(mut self, cap: usize) -> Self {
        self.max_recent_allowed = cap.max(1);
        self
    }

    /// Current number of cached allowed-block deduplication entries.
    #[must_use]
    pub fn recent_allowed_len(&self) -> usize {
        self.recent_allowed.len()
    }

    /// Ingests one `4104` fragment, returning a [`ScriptBlockIngestOutput`] that
    /// carries both any evicted blocked partial blocks and the completed block
    /// produced by the incoming fragment once all parts `1..=message_total` arrive.
    pub fn ingest(&mut self, frag: ScriptBlockFragment) -> ScriptBlockIngestOutput {
        let total = frag.message_total.max(1);
        let num = frag.message_number.clamp(1, total);

        // Fast path for single-part script blocks.
        if total == 1 {
            let done = self.finalize(
                frag.pid,
                frag.script_block_id,
                frag.path,
                frag.user,
                frag.text,
                1,
                1,
                false,
                false,
                frag.is_blocked,
                frag.timestamp_ms,
            );
            return ScriptBlockIngestOutput {
                completed: Some(done),
                evicted_blocked: Vec::new(),
            };
        }

        let mut evicted_blocked = Vec::new();
        let key = (frag.pid, frag.script_block_id.clone());
        if !self.inflight.contains_key(&key) {
            while self.inflight.len() >= self.max_inflight {
                if let Some(oldest) = self.lru_order.pop_front() {
                    if let Some(entry) = self.inflight.remove(&oldest)
                        && entry.is_blocked
                    {
                        // Capacity-evicted partial blocked records retain metadata (and digest
                        // when capture != Off) but omit source text in both Truncated and Full
                        // modes so split secrets across missing fragments are never emitted raw.
                        let combined: String = entry.parts.values().map(String::as_str).collect();
                        let parts_received = u32::try_from(entry.parts.len()).unwrap_or(u32::MAX);
                        evicted_blocked.push(self.finalize(
                            oldest.0,
                            oldest.1,
                            entry.path,
                            entry.user,
                            combined,
                            parts_received,
                            entry.expected_total,
                            true,
                            true,
                            true,
                            frag.timestamp_ms,
                        ));
                    }
                } else {
                    break;
                }
            }
            self.lru_order.push_back(key.clone());
            self.inflight.insert(
                key.clone(),
                InFlightBlock {
                    expected_total: total,
                    first_seen_ms: frag.timestamp_ms,
                    path: frag.path,
                    user: frag.user,
                    is_blocked: frag.is_blocked,
                    parts: BTreeMap::new(),
                },
            );
        }

        let complete = if let Some(entry) = self.inflight.get_mut(&key) {
            entry.is_blocked |= frag.is_blocked;
            entry.parts.insert(num, frag.text);
            u32::try_from(entry.parts.len()).unwrap_or(u32::MAX) >= entry.expected_total
        } else {
            false
        };

        let completed = if complete {
            self.inflight.remove(&key).map(|entry| {
                if let Some(pos) = self.lru_order.iter().position(|k| k == &key) {
                    self.lru_order.remove(pos);
                }
                let combined: String = entry.parts.values().map(String::as_str).collect();
                let parts_received = u32::try_from(entry.parts.len()).unwrap_or(u32::MAX);
                self.finalize(
                    key.0,
                    key.1,
                    entry.path,
                    entry.user,
                    combined,
                    parts_received,
                    entry.expected_total,
                    false,
                    false,
                    entry.is_blocked,
                    frag.timestamp_ms,
                )
            })
        } else {
            None
        };

        ScriptBlockIngestOutput {
            completed,
            evicted_blocked,
        }
    }

    /// Flushes any incomplete in-flight script blocks whose age exceeds `timeout_ms` at `now_ms`.
    pub fn flush_expired(&mut self, now_ms: i64) -> Vec<ReassembledScriptBlock> {
        let expired_keys: Vec<(u32, String)> = self
            .inflight
            .iter()
            .filter(|(_, v)| now_ms.saturating_sub(v.first_seen_ms) >= self.timeout_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(entry) = self.inflight.remove(&key) {
                if let Some(pos) = self.lru_order.iter().position(|k| k == &key) {
                    self.lru_order.remove(pos);
                }
                let combined: String = entry.parts.values().map(String::as_str).collect();
                let parts_received = u32::try_from(entry.parts.len()).unwrap_or(u32::MAX);
                out.push(self.finalize(
                    key.0,
                    key.1,
                    entry.path,
                    entry.user,
                    combined,
                    parts_received,
                    entry.expected_total,
                    true,
                    // Omit raw text on timed-out incomplete blocked blocks just like
                    // capacity eviction so missing fragments cannot hide redaction context.
                    entry.is_blocked,
                    entry.is_blocked,
                    now_ms,
                ));
            }
        }
        out
    }

    /// Number of currently in-flight partial script blocks.
    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        pid: u32,
        script_block_id: String,
        path: Option<String>,
        user: Option<String>,
        raw_text: String,
        parts_received: u32,
        parts_expected: u32,
        incomplete: bool,
        omit_text: bool,
        is_blocked: bool,
        now_ms: i64,
    ) -> ReassembledScriptBlock {
        let length_bytes = raw_text.len();
        let computed_digest = sha256_hex(raw_text.as_bytes());

        // Deduplicate identical allowed script blocks within window; NEVER suppress blocked events!
        let mut deduplicated = false;
        if !is_blocked && self.dedup_window_ms > 0 {
            let dkey = (user.clone().unwrap_or_default(), computed_digest.clone());
            if let Some(&prev_ms) = self.recent_allowed.get(&dkey)
                && now_ms.saturating_sub(prev_ms) < self.dedup_window_ms
            {
                deduplicated = true;
            }
            self.prune_recent_allowed(now_ms, &dkey);
            self.recent_allowed.insert(dkey, now_ms);
        }

        let sha256 = if self.capture_mode == ScriptBlockCaptureMode::Off {
            None
        } else {
            Some(computed_digest)
        };

        let (text, truncated, redacted_spans) = if omit_text {
            (None, false, 0)
        } else {
            match self.capture_mode {
                ScriptBlockCaptureMode::Off | ScriptBlockCaptureMode::HashOnly => (None, false, 0),
                ScriptBlockCaptureMode::Truncated => {
                    let red = self.redactor.redact(&raw_text);
                    let (cut, was_cut) =
                        truncate_str(&red.text, DEFAULT_SCRIPT_BLOCK_TRUNCATE_BYTES);
                    (Some(cut), was_cut, red.redacted_count)
                }
                ScriptBlockCaptureMode::Full => {
                    let red = self.redactor.redact(&raw_text);
                    let (cut, was_cut) = truncate_str(&red.text, MAX_SCRIPT_BLOCK_FULL_BYTES);
                    (Some(cut), was_cut, red.redacted_count)
                }
            }
        };

        ReassembledScriptBlock {
            script_block_id,
            pid,
            path,
            user,
            sha256,
            length_bytes,
            text,
            truncated,
            incomplete,
            parts_received,
            parts_expected,
            redacted_spans,
            deduplicated,
        }
    }

    fn prune_recent_allowed(&mut self, now_ms: i64, incoming_key: &(String, String)) {
        if self.recent_allowed.contains_key(incoming_key)
            || self.recent_allowed.len() < self.max_recent_allowed
        {
            return;
        }
        // First drop entries older than the deduplication window.
        let window = self.dedup_window_ms;
        self.recent_allowed
            .retain(|_, &mut ts| now_ms.saturating_sub(ts) < window);
        // If still at or above capacity, evict the oldest timestamped entry.
        while self.recent_allowed.len() >= self.max_recent_allowed {
            let Some(oldest_key) = self
                .recent_allowed
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.recent_allowed.remove(&oldest_key);
        }
    }
}

fn truncate_str(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_logging_planner_applies_keys_and_respects_gpo_ownership() {
        let mut backend = InMemoryOsLoggingBackend::new();
        // Simulate GPO managing PS 5.1 ScriptBlockLogging as enabled
        backend.mark_gpo_managed(os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY);
        backend.set(
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockLogging",
            RegSettingValue::Dword(1),
        );

        let settings = OsLoggingSettings {
            mode: OsLoggingMode::Enforce,
            ps_script_block_logging: PsScriptBlockLoggingMode::Standard,
            ps_module_logging: true,
            ps_transcription: true,
            process_creation_cmdline_audit: true,
            ..Default::default()
        };

        let trans = TranscriptionOptions {
            output_directory: Some(r"C:\ProgramData\Palisade\Transcripts".to_owned()),
            directory_is_user_writable: true,
            forwarded_off_host: false,
            include_invocation_headers: true,
        };

        // Without external central-forwarding / Audit Process Creation evidence,
        // local settings are enabled but ISM-1623 / ISM-1889 are not yet attested.
        let local_report = OsLoggingPlanner::apply(&mut backend, &settings, &trans).unwrap();
        assert_eq!(
            local_report.ps5_script_block_logging,
            OsLoggingOwnership::EnabledByGpo
        );
        assert_eq!(
            local_report.ps7_script_block_logging,
            OsLoggingOwnership::EnabledByPalisade
        );
        assert_eq!(
            local_report.process_creation_cmdline_audit,
            OsLoggingOwnership::EnabledByPalisade
        );
        assert!(local_report.ps_script_block_logging_local_enabled);
        assert!(!local_report.ism_1623_compliant);
        assert!(!local_report.ism_1889_compliant);
        assert!(local_report.pending_changes.is_empty());
        assert!(
            local_report
                .warnings
                .iter()
                .any(|w| w.contains("user-writable"))
        );

        // With both external prerequisites verified, ISM-1623 and ISM-1889 pass.
        let evidence = OsLoggingEvidenceContext {
            central_ps_log_forwarding_verified: true,
            process_creation_audit_success_enabled: true,
        };
        let full_report =
            OsLoggingPlanner::plan_with_evidence(&backend, &settings, &trans, &evidence).unwrap();
        assert!(full_report.ism_1623_compliant);
        assert!(full_report.ism_1889_compliant);
    }

    #[test]
    fn enhanced_redactor_scrubs_all_secret_classes() {
        let redactor = EnhancedScriptRedactor::default();

        // Build synthetic secret fixtures dynamically at runtime so no static
        // secret literals exist in source files.
        let jwt = [
            "eyJhbG",
            "ciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0In0.",
            "sig123456",
        ]
        .concat();
        let access_key = ["AK", "IA", "IOSFODNN7EXAMPLE"].concat();
        // Obvious fake: 36 chars total, long enough for the redactor's
        // `>= 35` rule but not the 39-char shape secret scanners flag.
        let cloud_api_key = ["AI", "za", "FAKE_TEST_ONLY_NOT_A_REAL_KEY_00"].concat();
        let storage_key = ["dGVzdGFj", "Y291bnRrZXk="].concat();
        let pem_begin = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
        let pem_body = ["MIIEowIB", "AAKCAQEA"].concat();
        let pem_end = ["-----END ", "RSA PRIVATE KEY-----"].concat();

        let sample = format!(
            "ConvertTo-SecureString 'SuperS3cret!' -AsPlainText -Force; \
             curl -H \"Authorization: Bearer {jwt}\" https://api.example; \
             key={access_key} \
             api={cloud_api_key} \
             Server=db;User Id=sa;Password=DbPass!99;AccountKey={storage_key}; \
             net user alice MyNewPass123 \
             postgres://admin:PgS3cret@db.internal/app \
             {pem_begin}\n{pem_body}\n{pem_end}"
        );
        let res = redactor.redact(&sample);
        assert!(!res.text.contains("SuperS3cret!"));
        assert!(!res.text.contains(&jwt));
        assert!(!res.text.contains(&access_key));
        assert!(!res.text.contains(&cloud_api_key));
        assert!(!res.text.contains("DbPass!99"));
        assert!(!res.text.contains(&storage_key));
        assert!(!res.text.contains("MyNewPass123"));
        assert!(!res.text.contains("PgS3cret"));
        assert!(!res.text.contains(&pem_body));
        assert!(res.redacted_count >= 8);
        assert!(res.text.contains("[REDACTED:ps_secure_string:"));
        assert!(res.text.contains("[REDACTED:private_key_pem:"));
    }

    #[test]
    fn redactor_handles_quoted_separators_and_eof_markers_safely() {
        let redactor = EnhancedScriptRedactor::default();
        let quoted_sep = "ConvertTo-SecureString 'Pa;ss|word!' -AsPlainText -Force; Write-Host ok";
        let res = redactor.redact(quoted_sep);
        assert!(!res.text.contains("Pa;ss|word!"));
        assert!(res.text.contains("[REDACTED:ps_secure_string:"));
        assert!(res.text.contains("Write-Host ok"));

        // Trailing empty markers at EOF must never panic.
        let _ = redactor.redact("Authorization: Bearer ");
        let _ = redactor.redact("AccountKey=");
        let _ = redactor.redact("val=a=b:c=d:e=f");
    }

    #[test]
    fn parses_classic_ps_400_v2_downgrade_and_403_stop() {
        let redactor = EnhancedScriptRedactor::default();
        let payload_v2 = "\
EngineVersion=2.0
HostName=ConsoleHost
HostVersion=2.0
HostApplication=powershell.exe -Version 2 -Command ConvertTo-SecureString 'Sec123' -AsPlainText -Force
NewEngineState=Available
PreviousEngineState=None";
        let ev = parse_ps_lifecycle_event(400, payload_v2, 3333, 1_700_000_000_000, &redactor)
            .expect("must parse 400");
        assert!(ev.is_v2_downgrade);
        assert_eq!(ev.engine_version.as_deref(), Some("2.0"));
        assert!(
            !ev.host_application_redacted
                .as_deref()
                .unwrap()
                .contains("Sec123")
        );

        let payload_v5 = "EngineVersion=5.1.22621.2506\nNewEngineState=Stopped";
        let ev_stop = parse_ps_lifecycle_event(403, payload_v5, 3334, 1_700_000_001_000, &redactor)
            .expect("must parse 403");
        assert!(!ev_stop.is_v2_downgrade);
        assert_eq!(ev_stop.event_id, 403);
    }

    #[test]
    fn reassembles_out_of_order_4104_blocks_and_never_dedups_blocked() {
        let mut reassembler = ScriptBlockReassembler::default();
        let part2 = ScriptBlockFragment {
            pid: 900,
            script_block_id: "blk-1".to_owned(),
            message_number: 2,
            message_total: 2,
            text: "Write-Host 'done'".to_owned(),
            path: Some(r"C:\Scripts\big.ps1".to_owned()),
            user: Some("S-1-5-21-1001".to_owned()),
            timestamp_ms: 10_000,
            is_blocked: false,
        };
        assert!(reassembler.ingest(part2).completed.is_none());
        assert_eq!(reassembler.inflight_count(), 1);

        let part1 = ScriptBlockFragment {
            pid: 900,
            script_block_id: "blk-1".to_owned(),
            message_number: 1,
            message_total: 2,
            text: "ConvertTo-SecureString 'TopSecret' -AsPlainText -Force; ".to_owned(),
            path: Some(r"C:\Scripts\big.ps1".to_owned()),
            user: Some("S-1-5-21-1001".to_owned()),
            timestamp_ms: 10_100,
            is_blocked: false,
        };
        let done = reassembler.ingest(part1).completed.expect("reassembled");
        assert!(!done.incomplete);
        assert!(!done.deduplicated);
        assert!(done.sha256.is_some());
        assert_eq!(done.parts_received, 2);
        assert!(!done.text.as_deref().unwrap().contains("TopSecret"));

        // Second identical allowed block within dedup window is marked deduplicated
        let dup_allowed = ScriptBlockFragment {
            pid: 901,
            script_block_id: "blk-2".to_owned(),
            message_number: 1,
            message_total: 1,
            text: "ConvertTo-SecureString 'TopSecret' -AsPlainText -Force; Write-Host 'done'"
                .to_owned(),
            path: None,
            user: Some("S-1-5-21-1001".to_owned()),
            timestamp_ms: 20_000,
            is_blocked: false,
        };
        assert!(
            reassembler
                .ingest(dup_allowed)
                .completed
                .unwrap()
                .deduplicated
        );

        // Identical BLOCKED block is NEVER deduplicated!
        let dup_blocked = ScriptBlockFragment {
            pid: 902,
            script_block_id: "blk-3".to_owned(),
            message_number: 1,
            message_total: 1,
            text: "ConvertTo-SecureString 'TopSecret' -AsPlainText -Force; Write-Host 'done'"
                .to_owned(),
            path: None,
            user: Some("S-1-5-21-1001".to_owned()),
            timestamp_ms: 21_000,
            is_blocked: true,
        };
        assert!(
            !reassembler
                .ingest(dup_blocked)
                .completed
                .unwrap()
                .deduplicated
        );
    }

    #[test]
    fn reassembler_emits_evicted_blocked_block_omits_sha_when_off_and_bounds_dedup() {
        // 1. Capacity eviction of a blocked in-flight block emits it as incomplete.
        let mut cap1 = ScriptBlockReassembler::new(
            1,
            30_000,
            60_000,
            ScriptBlockCaptureMode::HashOnly,
            EnhancedScriptRedactor::default(),
        )
        .with_max_recent_allowed(2);

        let out1 = cap1.ingest(ScriptBlockFragment {
            pid: 1,
            script_block_id: "blocked-evict".to_owned(),
            message_number: 1,
            message_total: 2,
            text: "Invoke-Expression $bad".to_owned(),
            path: None,
            user: Some("u1".to_owned()),
            timestamp_ms: 1_000,
            is_blocked: true,
        });
        assert!(out1.completed.is_none());
        assert!(out1.evicted_blocked.is_empty());

        let out2 = cap1.ingest(ScriptBlockFragment {
            pid: 2,
            script_block_id: "new-block".to_owned(),
            message_number: 1,
            message_total: 2,
            text: "Write-Host 'hi'".to_owned(),
            path: None,
            user: Some("u2".to_owned()),
            timestamp_ms: 2_000,
            is_blocked: false,
        });
        assert_eq!(out2.evicted_blocked.len(), 1);
        assert_eq!(out2.evicted_blocked[0].script_block_id, "blocked-evict");
        assert!(out2.evicted_blocked[0].incomplete);
        assert!(out2.evicted_blocked[0].sha256.is_some());

        // 2. Bounded recent_allowed cache never exceeds configured capacity.
        for idx in 0..5 {
            let _ = cap1.ingest(ScriptBlockFragment {
                pid: 10 + idx,
                script_block_id: format!("single-{idx}"),
                message_number: 1,
                message_total: 1,
                text: format!("Write-Output {idx}"),
                path: None,
                user: Some("u1".to_owned()),
                timestamp_ms: 3_000 + i64::from(idx),
                is_blocked: false,
            });
        }
        assert!(cap1.recent_allowed_len() <= 2);

        // 3. ScriptBlockCaptureMode::Off omits sha256 and text.
        let mut off_mode = ScriptBlockReassembler::new(
            4,
            30_000,
            0,
            ScriptBlockCaptureMode::Off,
            EnhancedScriptRedactor::default(),
        );
        let blk = off_mode
            .ingest(ScriptBlockFragment {
                pid: 99,
                script_block_id: "off-1".to_owned(),
                message_number: 1,
                message_total: 1,
                text: "Get-Date".to_owned(),
                path: None,
                user: None,
                timestamp_ms: 1_000,
                is_blocked: false,
            })
            .completed
            .unwrap();
        assert!(blk.sha256.is_none());
        assert!(blk.text.is_none());
    }

    #[test]
    fn redacts_large_base64_high_entropy_and_custom_patterns_and_flushes_expired_4104() {
        let redactor = EnhancedScriptRedactor::new(128, &["CORP-SECRET-[0-9]{6}"]).unwrap();
        let big_b64 = "A".repeat(200);
        let high_ent = ["xK9mP2vQ", "7nR4wL8z", "B3cF6jH1", "tY5dG0sA"].concat();
        let input = format!("blob={big_b64} custom=CORP-SECRET-987654 token={high_ent}");
        let res = redactor.redact(&input);
        assert!(!res.text.contains(&big_b64));
        assert!(!res.text.contains("CORP-SECRET-987654"));
        assert!(!res.text.contains(&high_ent));
        assert!(res.text.contains("[REDACTED:large_base64:"));

        // Incomplete 4104 flushes after timeout_ms
        let mut reassembler = ScriptBlockReassembler::new(
            16,
            5_000,
            0,
            ScriptBlockCaptureMode::Truncated,
            EnhancedScriptRedactor::default(),
        );
        let _ = reassembler.ingest(ScriptBlockFragment {
            pid: 55,
            script_block_id: "incomplete-1".to_owned(),
            message_number: 1,
            message_total: 3,
            text: "Write-Output 'part1'".to_owned(),
            path: None,
            user: None,
            timestamp_ms: 1_000,
            is_blocked: false,
        });
        assert!(reassembler.flush_expired(4_000).is_empty());
        let flushed = reassembler.flush_expired(6_500);
        assert_eq!(flushed.len(), 1);
        assert!(flushed[0].incomplete);
        assert_eq!(flushed[0].parts_received, 1);
        assert_eq!(flushed[0].parts_expected, 3);
    }

    #[test]
    fn regression_ps_comment_apostrophe_nested_url_secret_evicted_text_and_preg() {
        let redactor = EnhancedScriptRedactor::default();

        // 1. Apostrophe inside a PowerShell comment must NOT swallow a following
        //    `ConvertTo-SecureString` secret.
        let ps_comment =
            "# don't skip next line\nConvertTo-SecureString 'AfterCommentSec!' -AsPlainText -Force";
        let ps_res = redactor.redact(ps_comment);
        assert!(!ps_res.text.contains("AfterCommentSec!"));
        assert!(ps_res.text.contains("[REDACTED:ps_secure_string:"));

        // 2. High-entropy secret nested inside a URL query param is redacted.
        let nested_tok = ["qW8eR4tY", "2uI6oP0a", "S3dF7gH1", "jK5lZ9xC"].concat();
        let url_sample = format!("url=https://api.example/v1/login?session_id={nested_tok}&mode=1");
        let url_res = redactor.redact(&url_sample);
        assert!(
            !url_res.text.contains(&nested_tok),
            "nested URL query token must be redacted: {}",
            url_res.text
        );

        // 3. Capacity-evicted partial blocked script block omits raw `text` even in `Full` mode.
        let mut full_cap1 = ScriptBlockReassembler::new(
            1,
            30_000,
            4,
            ScriptBlockCaptureMode::Full,
            EnhancedScriptRedactor::default(),
        );
        let _ = full_cap1.ingest(ScriptBlockFragment {
            pid: 88,
            script_block_id: "blocked-full-evict".to_owned(),
            message_number: 1,
            message_total: 2,
            text: "ConvertTo-SecureString 'PartialHalfOnly".to_owned(),
            path: None,
            user: Some("u1".to_owned()),
            timestamp_ms: 1_000,
            is_blocked: true,
        });
        let out = full_cap1.ingest(ScriptBlockFragment {
            pid: 89,
            script_block_id: "new-block".to_owned(),
            message_number: 1,
            message_total: 2,
            text: "Write-Output 1".to_owned(),
            path: None,
            user: Some("u2".to_owned()),
            timestamp_ms: 2_000,
            is_blocked: false,
        });
        assert_eq!(out.evicted_blocked.len(), 1);
        assert!(out.evicted_blocked[0].incomplete);
        assert!(out.evicted_blocked[0].sha256.is_some());
        assert!(
            out.evicted_blocked[0].text.is_none(),
            "capacity-evicted partial blocked block must omit text"
        );

        // 4. PReg (`Registry.pol`) parser matches exact `(subkey, value_name)` and ignores
        //    unrelated values and `**del.*` deletion entries.
        fn utf16le_nul(s: &str) -> Vec<u8> {
            let mut out = Vec::new();
            for u in s.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }
        fn push_preg_entry(buf: &mut Vec<u8>, key: &str, value: &str, data: &[u8]) {
            buf.extend_from_slice(&(b'[' as u16).to_le_bytes());
            buf.extend_from_slice(&utf16le_nul(key));
            buf.extend_from_slice(&(b';' as u16).to_le_bytes());
            buf.extend_from_slice(&utf16le_nul(value));
            buf.extend_from_slice(&(b';' as u16).to_le_bytes());
            buf.extend_from_slice(&4u32.to_le_bytes()); // REG_DWORD
            buf.extend_from_slice(&(b';' as u16).to_le_bytes());
            buf.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            buf.extend_from_slice(&(b';' as u16).to_le_bytes());
            buf.extend_from_slice(data);
            buf.extend_from_slice(&(b']' as u16).to_le_bytes());
        }

        let mut pol = Vec::new();
        pol.extend_from_slice(b"PReg");
        pol.extend_from_slice(&1u32.to_le_bytes());
        push_preg_entry(
            &mut pol,
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockLogging",
            &1u32.to_le_bytes(),
        );
        push_preg_entry(
            &mut pol,
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "**del.EnableScriptBlockInvocationLogging",
            &[],
        );

        assert!(preg_contains_setting(
            &pol,
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockLogging"
        ));
        assert!(!preg_contains_setting(
            &pol,
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockInvocationLogging"
        ));
        assert!(!preg_contains_setting(
            &pol,
            os_ids::PS_CORE_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockLogging"
        ));
    }

    #[test]
    fn regression_indeterminate_gpo_ps_comments_and_timed_out_blocked_text() {
        // 1. Indeterminate GPO ownership check defers Enforce write without overwriting `0`,
        //    while confirmed Unmanaged keys still enforce normally.
        let mut backend = InMemoryOsLoggingBackend::new();
        backend.set(
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockLogging",
            RegSettingValue::Dword(0),
        );
        backend.mark_gpo_check_indeterminate(
            os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
            "EnableScriptBlockLogging",
            "SYSVOL Registry.pol unreadable",
        );
        let settings = OsLoggingSettings {
            mode: OsLoggingMode::Enforce,
            ps_script_block_logging: PsScriptBlockLoggingMode::Standard,
            ps_module_logging: false,
            ps_transcription: false,
            process_creation_cmdline_audit: true,
            ..Default::default()
        };
        let report =
            OsLoggingPlanner::apply(&mut backend, &settings, &TranscriptionOptions::default())
                .unwrap();
        assert_eq!(
            report.ps5_script_block_logging,
            OsLoggingOwnership::OwnershipCheckFailed
        );
        // Existing value `0` MUST NOT be overwritten when GPO ownership check failed!
        assert_eq!(
            backend
                .read_value(
                    os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
                    "EnableScriptBlockLogging"
                )
                .unwrap(),
            Some(RegSettingValue::Dword(0))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("ownership check failed"))
        );
        // Confirmed Unmanaged keys (PS7 SBL, Process Creation cmdline) still enforce normally!
        assert_eq!(
            report.ps7_script_block_logging,
            OsLoggingOwnership::EnabledByPalisade
        );
        assert_eq!(
            report.process_creation_cmdline_audit,
            OsLoggingOwnership::EnabledByPalisade
        );

        let redactor = EnhancedScriptRedactor::default();

        // 2. Block comment containing `-String decoy` must NOT divert redaction from real literal.
        let block_decoy = "ConvertTo-SecureString 'DemoSecret!' -AsPlainText <# ; -String decoy #>";
        let res_decoy = redactor.redact(block_decoy);
        assert!(
            !res_decoy.text.contains("DemoSecret!"),
            "real literal must be redacted: {}",
            res_decoy.text
        );
        assert!(
            res_decoy.text.contains("decoy"),
            "block comment content must be untouched: {}",
            res_decoy.text
        );

        // 3. Embedded `#` inside unquoted argument (`demo#only`) is NOT a PowerShell line comment.
        let embedded_hash =
            "Write-Output demo#only; ConvertTo-SecureString 'DemoOnly' -AsPlainText";
        let res_hash = redactor.redact(embedded_hash);
        assert!(
            !res_hash.text.contains("DemoOnly"),
            "embedded # must not hide later ConvertTo-SecureString: {}",
            res_hash.text
        );

        // 4. Closed block comment on same line resumes immediately after `#>`.
        let same_line_block =
            "<# ConvertTo-SecureString #>; ConvertTo-SecureString 'AfterBlockSec!' -AsPlainText";
        let res_block = redactor.redact(same_line_block);
        assert!(
            !res_block.text.contains("AfterBlockSec!"),
            "command after closed block comment on same line must be redacted: {}",
            res_block.text
        );

        // 5. Timed-out incomplete blocked script block omits raw text in Full mode.
        let mut timeout_full = ScriptBlockReassembler::new(
            16,
            5_000,
            0,
            ScriptBlockCaptureMode::Full,
            EnhancedScriptRedactor::default(),
        );
        let _ = timeout_full.ingest(ScriptBlockFragment {
            pid: 91,
            script_block_id: "blocked-timeout-full".to_owned(),
            message_number: 1,
            message_total: 2,
            text: "ConvertTo-SecureString 'PartialHalfOnly".to_owned(),
            path: None,
            user: Some("u1".to_owned()),
            timestamp_ms: 1_000,
            is_blocked: true,
        });
        let flushed = timeout_full.flush_expired(7_000);
        assert_eq!(flushed.len(), 1);
        assert!(flushed[0].incomplete);
        assert!(flushed[0].sha256.is_some());
        assert!(
            flushed[0].text.is_none(),
            "timed-out incomplete blocked block must omit text"
        );
    }
}
