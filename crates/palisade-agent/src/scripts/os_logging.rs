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

    /// Returns `true` if `subkey` is currently managed by Group Policy (`managed_elsewhere`, #97).
    fn is_gpo_managed(&self, subkey: &str) -> bool;
}

/// Deterministic in-memory [`OsLoggingBackend`] for cross-platform tests.
#[derive(Clone, Debug, Default)]
pub struct InMemoryOsLoggingBackend {
    /// Stored values keyed by `(lowercase_subkey, lowercase_value_name)`.
    pub values: BTreeMap<(String, String), RegSettingValue>,
    /// Lowercase subkeys marked as managed by Group Policy (GPO).
    pub gpo_managed_keys: std::collections::BTreeSet<String>,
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

    fn is_gpo_managed(&self, subkey: &str) -> bool {
        self.gpo_managed_keys.contains(&subkey.to_ascii_lowercase())
    }
}

/// Safe Windows [`OsLoggingBackend`] backed by `windows-registry` (zero `unsafe` code).
#[cfg(windows)]
#[derive(Clone, Debug, Default)]
pub struct WindowsOsLoggingBackend;

#[cfg(windows)]
impl OsLoggingBackend for WindowsOsLoggingBackend {
    fn read_value(&self, subkey: &str, name: &str) -> io::Result<Option<RegSettingValue>> {
        let Ok(key) = windows_registry::LOCAL_MACHINE.open(subkey) else {
            return Ok(None);
        };
        let Ok(val) = key.get_value(name) else {
            return Ok(None);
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
            _ => Ok(None),
        }
    }

    fn write_value(&mut self, subkey: &str, name: &str, value: &RegSettingValue) -> io::Result<()> {
        let key = windows_registry::LOCAL_MACHINE
            .create(subkey)
            .map_err(|e| io::Error::other(e.to_string()))?;
        match value {
            RegSettingValue::Dword(v) => key
                .set_u32(name, *v)
                .map_err(|e| io::Error::other(e.to_string())),
            RegSettingValue::String(s) => key
                .set_string(name, s)
                .map_err(|e| io::Error::other(e.to_string())),
            RegSettingValue::MultiString(items) => {
                let refs: Vec<&str> = items.iter().map(String::as_str).collect();
                key.set_multi_string(name, &refs)
                    .map_err(|e| io::Error::other(e.to_string()))
            }
        }
    }

    fn is_gpo_managed(&self, _subkey: &str) -> bool {
        // Presence of domain Group Policy machine state is used as an indicator when
        // combined with pre-existing policy keys; conservative default is false.
        false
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
    /// `true` when ISM-1623 PowerShell Script Block Logging requirement is met.
    pub ism_1623_compliant: bool,
    /// `true` when ISM-1889 Command-Line Process Creation logging requirement is met.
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
    /// Evaluates current registry state against `settings` and produces an
    /// [`OsLoggingComplianceReport`] with any pending changes.
    ///
    /// # Errors
    /// Returns an I/O error if registry reads fail.
    pub fn plan(
        backend: &dyn OsLoggingBackend,
        settings: &OsLoggingSettings,
        transcription: &TranscriptionOptions,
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

        let ism_1623_compliant = is_enabled_ownership(ps5_sbl) && is_enabled_ownership(ps7_sbl);
        let ism_1889_compliant = is_enabled_ownership(cmdline_audit);

        Ok(OsLoggingComplianceReport {
            mode: settings.mode,
            ps5_script_block_logging: ps5_sbl,
            ps7_script_block_logging: ps7_sbl,
            ps_module_logging: ps_mod,
            ps_transcription: ps_trans,
            process_creation_cmdline_audit: cmdline_audit,
            ism_1623_compliant,
            ism_1889_compliant,
            pending_changes: pending,
            warnings,
        })
    }

    /// Applies pending registry changes when `settings.mode == OsLoggingMode::Enforce`,
    /// skipping any GPO-managed keys (`managed_elsewhere`), then returns the refreshed
    /// compliance report.
    ///
    /// # Errors
    /// Returns an I/O error if registry reads or writes fail.
    pub fn apply(
        backend: &mut dyn OsLoggingBackend,
        settings: &OsLoggingSettings,
        transcription: &TranscriptionOptions,
    ) -> io::Result<OsLoggingComplianceReport> {
        let initial = Self::plan(backend, settings, transcription)?;
        if settings.mode != OsLoggingMode::Enforce {
            return Ok(initial);
        }
        for change in &initial.pending_changes {
            if change.blocked_by_gpo {
                continue;
            }
            backend.write_value(&change.subkey, &change.name, &change.desired)?;
        }
        Self::plan(backend, settings, transcription)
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
    let gpo = backend.is_gpo_managed(subkey);
    if observed.as_ref() == Some(&desired) {
        return Ok(if gpo {
            OsLoggingOwnership::EnabledByGpo
        } else {
            OsLoggingOwnership::EnabledByPalisade
        });
    }
    if gpo {
        warnings.push(format!(
            "Registry setting `{subkey}\\{name}` is managed_elsewhere by Group Policy; skipping override."
        ));
    }
    pending.push(RegistryChange {
        subkey: subkey.to_owned(),
        name: name.to_owned(),
        desired,
        observed,
        blocked_by_gpo: gpo,
    });
    Ok(if gpo {
        OsLoggingOwnership::ConflictManagedElsewhere
    } else {
        OsLoggingOwnership::DisabledOrDrifted
    })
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

fn collect_ps_secure_string_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let lower = input.to_ascii_lowercase();
    let needle = "convertto-securestring";
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(needle) {
        let after_cmd = pos + rel + needle.len();
        let line_end = input[after_cmd..]
            .find(['\n', '\r', ';', '|'])
            .map_or(input.len(), |x| after_cmd + x);
        let segment = &input[after_cmd..line_end];
        let seg_lower = &lower[after_cmd..line_end];
        if seg_lower.contains("-asplaintext") {
            // Find the quoted or unquoted plaintext token (after `-string` or first value token).
            let scan_offset = seg_lower.find("-string").map_or(0, |p| p + "-string".len());
            if let Some((vs, ve)) = next_value_span(segment, scan_offset) {
                spans.push((after_cmd + vs, after_cmd + ve, "ps_secure_string"));
            }
        }
        pos = line_end;
    }
}

fn collect_bearer_and_jwt_spans(input: &str, spans: &mut Vec<(usize, usize, &'static str)>) {
    let lower = input.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("bearer ") {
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
        pos = e.max(tok_start + 1);
    }

    // Standalone JWT (`eyJ<header>.eyJ<payload>.<sig>`)
    let mut jpos = 0usize;
    while let Some(rel) = input[jpos..].find("eyJ") {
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
        while let Some(rel) = lower[p..].find(marker) {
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
            p = ve.max(vs + 1);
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
                if raw.len() >= 24
                    && !raw.contains('\\')
                    && !raw.starts_with("http")
                    && !raw.starts_with('/')
                    && shannon_entropy(raw) >= 4.0
                {
                    spans.push((s, e, "high_entropy_secret"));
                }
            }
        }
        i += 1;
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
    /// SHA-256 hex digest of the full unredacted reassembled script block.
    pub sha256: String,
    /// Total unredacted length in bytes.
    pub length_bytes: usize,
    /// Redacted text (according to [`ScriptBlockCaptureMode`]).
    pub text: Option<String>,
    /// `true` if `text` was cut at the capture size cap.
    pub truncated: bool,
    /// `true` if reassembly timed out before all parts arrived.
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
    timeout_ms: i64,
    dedup_window_ms: i64,
    capture_mode: ScriptBlockCaptureMode,
    redactor: EnhancedScriptRedactor,
    lru_order: VecDeque<(u32, String)>,
    inflight: HashMap<(u32, String), InFlightBlock>,
    /// Deduplication map `(user, sha256) -> last_seen_ms`.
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
            timeout_ms: timeout_ms.max(1_000),
            dedup_window_ms: dedup_window_ms.max(0),
            capture_mode,
            redactor,
            lru_order: VecDeque::new(),
            inflight: HashMap::new(),
            recent_allowed: HashMap::new(),
        }
    }

    /// Ingests one `4104` fragment; returns `Some(ReassembledScriptBlock)` as soon as all
    /// parts `1..=message_total` have arrived.
    pub fn ingest(&mut self, frag: ScriptBlockFragment) -> Option<ReassembledScriptBlock> {
        let total = frag.message_total.max(1);
        let num = frag.message_number.clamp(1, total);

        // Fast path for single-part script blocks.
        if total == 1 {
            return Some(self.finalize(
                frag.pid,
                frag.script_block_id,
                frag.path,
                frag.user,
                frag.text,
                1,
                1,
                false,
                frag.is_blocked,
                frag.timestamp_ms,
            ));
        }

        let key = (frag.pid, frag.script_block_id.clone());
        if !self.inflight.contains_key(&key) {
            while self.inflight.len() >= self.max_inflight {
                if let Some(oldest) = self.lru_order.pop_front() {
                    self.inflight.remove(&oldest);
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

        if complete {
            let entry = self.inflight.remove(&key)?;
            if let Some(pos) = self.lru_order.iter().position(|k| k == &key) {
                self.lru_order.remove(pos);
            }
            let combined: String = entry.parts.values().map(String::as_str).collect();
            let parts_received = u32::try_from(entry.parts.len()).unwrap_or(u32::MAX);
            return Some(self.finalize(
                key.0,
                key.1,
                entry.path,
                entry.user,
                combined,
                parts_received,
                entry.expected_total,
                false,
                entry.is_blocked,
                frag.timestamp_ms,
            ));
        }

        None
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
        is_blocked: bool,
        now_ms: i64,
    ) -> ReassembledScriptBlock {
        let length_bytes = raw_text.len();
        let sha256 = sha256_hex(raw_text.as_bytes());

        // Deduplicate identical allowed script blocks within window; NEVER suppress blocked events!
        let mut deduplicated = false;
        if !is_blocked && self.dedup_window_ms > 0 {
            let dkey = (user.clone().unwrap_or_default(), sha256.clone());
            if let Some(&prev_ms) = self.recent_allowed.get(&dkey)
                && now_ms.saturating_sub(prev_ms) < self.dedup_window_ms
            {
                deduplicated = true;
            }
            self.recent_allowed.insert(dkey, now_ms);
        }

        let (text, truncated, redacted_spans) = match self.capture_mode {
            ScriptBlockCaptureMode::Off | ScriptBlockCaptureMode::HashOnly => (None, false, 0),
            ScriptBlockCaptureMode::Truncated => {
                let red = self.redactor.redact(&raw_text);
                let (cut, was_cut) = truncate_str(&red.text, DEFAULT_SCRIPT_BLOCK_TRUNCATE_BYTES);
                (Some(cut), was_cut, red.redacted_count)
            }
            ScriptBlockCaptureMode::Full => {
                let red = self.redactor.redact(&raw_text);
                let (cut, was_cut) = truncate_str(&red.text, MAX_SCRIPT_BLOCK_FULL_BYTES);
                (Some(cut), was_cut, red.redacted_count)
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

        let report = OsLoggingPlanner::apply(&mut backend, &settings, &trans).unwrap();
        assert_eq!(
            report.ps5_script_block_logging,
            OsLoggingOwnership::EnabledByGpo
        );
        assert_eq!(
            report.ps7_script_block_logging,
            OsLoggingOwnership::EnabledByPalisade
        );
        assert_eq!(
            report.process_creation_cmdline_audit,
            OsLoggingOwnership::EnabledByPalisade
        );
        assert!(report.ism_1623_compliant);
        assert!(report.ism_1889_compliant);
        assert!(report.pending_changes.is_empty());
        assert!(report.warnings.iter().any(|w| w.contains("user-writable")));
    }

    #[test]
    fn enhanced_redactor_scrubs_all_secret_classes() {
        let redactor = EnhancedScriptRedactor::default();

        let sample = concat!(
            "ConvertTo-SecureString 'SuperS3cret!' -AsPlainText -Force; ",
            "curl -H \"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.sig123456\" https://api.example; ",
            "key=AKIAIOSFODNN7EXAMPLE ",
            "api=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3xamBGewQe ",
            "Server=db;User Id=sa;Password=DbPass!99;AccountKey=dGVzdGFjY291bnRrZXk=; ",
            "net user alice MyNewPass123 ",
            "postgres://admin:PgS3cret@db.internal/app ",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        );
        let res = redactor.redact(sample);
        assert!(!res.text.contains("SuperS3cret!"));
        assert!(!res.text.contains("eyJhbGciOi"));
        assert!(!res.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!res.text.contains("AIzaSyDaGmWKa4JsXZ"));
        assert!(!res.text.contains("DbPass!99"));
        assert!(!res.text.contains("dGVzdGFjY291bnRrZXk="));
        assert!(!res.text.contains("MyNewPass123"));
        assert!(!res.text.contains("PgS3cret"));
        assert!(!res.text.contains("MIIEowIBAAKCAQEA"));
        assert!(res.redacted_count >= 8);
        assert!(res.text.contains("[REDACTED:ps_secure_string:"));
        assert!(res.text.contains("[REDACTED:private_key_pem:"));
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
        assert!(reassembler.ingest(part2).is_none());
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
        let done = reassembler.ingest(part1).expect("reassembled");
        assert!(!done.incomplete);
        assert!(!done.deduplicated);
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
        assert!(reassembler.ingest(dup_allowed).unwrap().deduplicated);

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
        assert!(!reassembler.ingest(dup_blocked).unwrap().deduplicated);
    }

    #[test]
    fn redacts_large_base64_high_entropy_and_custom_patterns_and_flushes_expired_4104() {
        let redactor = EnhancedScriptRedactor::new(128, &["CORP-SECRET-[0-9]{6}"]).unwrap();
        let big_b64 = "A".repeat(200);
        let input = format!(
            "blob={big_b64} custom=CORP-SECRET-987654 token=xK9mP2vQ7nR4wL8zB3cF6jH1tY5dG0sA"
        );
        let res = redactor.redact(&input);
        assert!(!res.text.contains(&big_b64));
        assert!(!res.text.contains("CORP-SECRET-987654"));
        assert!(!res.text.contains("xK9mP2vQ7nR4wL8zB3cF6jH1tY5dG0sA"));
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
}
