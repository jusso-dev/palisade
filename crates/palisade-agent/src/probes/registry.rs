//! Data-driven registry probes (#210).
//!
//! A [`RegistryProbe`] is a list of registry values and the value each
//! should hold. Adding a check is adding an entry to [`catalogue`]; no new
//! code. Machine probes read `HKLM`; per-user probes read every loaded user
//! hive under `HKU` and report one result per user SID.

#![forbid(unsafe_code)]

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_proto::events::ProbeStatus;
use serde_json::{Value, json};

use super::{ComplianceProbe, ProbeContext, ProbeResult};
use crate::profile::os_ids;

/// What a registry value must hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expect {
    /// A DWORD that is one of `any_of`. A missing value reads as `absent`
    /// (the OS default), or fails when `absent` is `None`.
    Dword {
        /// The accepted values.
        any_of: &'static [u32],
        /// The value the OS uses when none is set.
        absent: Option<u32>,
    },
    /// A string equal to one of `any_of`, ignoring ASCII case. A DWORD
    /// compares by its decimal text.
    Text {
        /// The accepted values.
        any_of: &'static [&'static str],
    },
    /// Anything but a DWORD in `bad`; a missing value passes.
    NotDword {
        /// The rejected values.
        bad: &'static [u32],
    },
    /// Anything but a string starting with `prefix`; a missing value passes.
    NotTextPrefix {
        /// The rejected prefix.
        prefix: &'static str,
    },
}

impl Expect {
    /// Whether `value` meets the expectation.
    #[must_use]
    pub fn matches(&self, value: Option<&RegistryValue>) -> bool {
        match self {
            Self::Dword { any_of, absent } => match value {
                Some(RegistryValue::Dword(n)) => any_of.contains(n),
                None => absent.is_some_and(|d| any_of.contains(&d)),
                Some(_) => false,
            },
            Self::Text { any_of } => {
                text(value).is_some_and(|t| any_of.iter().any(|a| a.eq_ignore_ascii_case(&t)))
            }
            Self::NotDword { bad } => {
                !matches!(value, Some(RegistryValue::Dword(n)) if bad.contains(n))
            }
            Self::NotTextPrefix { prefix } => !text(value).is_some_and(|t| t.starts_with(prefix)),
        }
    }

    /// The expectation, as evidence.
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::Dword { any_of, absent } => {
                let mut v = json!({ "dword_any_of": any_of });
                if let Some(d) = absent {
                    v["os_default"] = json!(d);
                }
                v
            }
            Self::Text { any_of } => json!({ "text_any_of": any_of }),
            Self::NotDword { bad } => json!({ "dword_none_of": bad }),
            Self::NotTextPrefix { prefix } => json!({ "text_not_starting": prefix }),
        }
    }
}

/// A string or DWORD value as text.
fn text(value: Option<&RegistryValue>) -> Option<String> {
    match value? {
        RegistryValue::String(s) | RegistryValue::ExpandString(s) => Some(s.trim().to_owned()),
        RegistryValue::Dword(n) => Some(n.to_string()),
        RegistryValue::Qword(n) => Some(n.to_string()),
        RegistryValue::MultiString(_) | RegistryValue::Binary(_) => None,
    }
}

/// A registry value as evidence. JSON events carry no `null`, so a missing
/// value is the string `not_configured`.
#[must_use]
pub fn observed_json(value: Option<&RegistryValue>) -> Value {
    match value {
        None => json!("not_configured"),
        Some(RegistryValue::Dword(n)) => json!(n),
        Some(RegistryValue::Qword(n)) => json!(n),
        Some(RegistryValue::String(s) | RegistryValue::ExpandString(s)) => json!(s),
        Some(RegistryValue::MultiString(items)) => json!(items),
        Some(RegistryValue::Binary(bytes)) => json!(format!("binary, {} bytes", bytes.len())),
    }
}

/// One value a probe reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryCheck {
    /// The key, relative to `HKLM` or to the user's hive.
    pub path: &'static str,
    /// The value name.
    pub value: &'static str,
    /// What it must hold.
    pub expect: Expect,
    /// Whether it decides the result. Other checks are recorded as
    /// evidence only.
    pub required: bool,
}

impl RegistryCheck {
    /// A check that decides the result.
    #[must_use]
    pub const fn required(path: &'static str, value: &'static str, expect: Expect) -> Self {
        Self {
            path,
            value,
            expect,
            required: true,
        }
    }

    /// A check recorded as evidence only.
    #[must_use]
    pub const fn evidence(path: &'static str, value: &'static str, expect: Expect) -> Self {
        Self {
            path,
            value,
            expect,
            required: false,
        }
    }
}

/// Where a probe reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// `HKLM`, one result for the device.
    Machine,
    /// Every loaded user hive under `HKU`, one result per user SID.
    PerUser,
}

/// How the required checks combine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Combine {
    /// Every required check must pass.
    All,
    /// One required check passing is enough (alternative settings).
    Any,
}

/// A probe defined as data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryProbe {
    /// The stable ID.
    pub id: String,
    /// What it checks.
    pub description: String,
    /// The ISM controls it evidences.
    pub ism_ids: Vec<&'static str>,
    /// Where it reads.
    pub scope: Scope,
    /// The values it reads.
    pub checks: Vec<RegistryCheck>,
    /// How the required checks combine.
    pub combine: Combine,
    /// `HKLM` keys of which at least one must exist for the probe to apply
    /// (such as the install key of the software it checks). Empty: always.
    pub applies_if_any_key: Vec<String>,
    /// Whether the values are configuration only: they request a protection
    /// but do not show that it is running. Results say so in their note.
    pub configuration_only: bool,
}

/// The note on a configuration-only result.
pub const CONFIGURATION_ONLY_NOTE: &str = "Configuration evidence only: the registry requests this protection; whether it is running is not measured.";

impl RegistryProbe {
    fn result(&self, status: ProbeStatus) -> ProbeResult {
        let prefix = match self.scope {
            Scope::Machine => "HKLM".to_owned(),
            Scope::PerUser => r"HKU\<user SID>".to_owned(),
        };
        let source = self
            .checks
            .iter()
            .map(|c| format!("registry {prefix}\\{}\\{}", c.path, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        let expected = self
            .checks
            .iter()
            .filter(|c| c.required)
            .map(|c| {
                (
                    format!("{prefix}\\{}\\{}", c.path, c.value),
                    c.expect.to_json(),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let expected = match self.combine {
            Combine::All => json!({ "all_of": expected }),
            Combine::Any => json!({ "any_of": expected }),
        };
        ProbeResult {
            id: self.id.clone(),
            description: self.description.clone(),
            ism_ids: self.ism_ids.iter().map(|s| (*s).to_owned()).collect(),
            status,
            observed: serde_json::Map::new(),
            expected,
            source,
            user_sid: None,
            note: self
                .configuration_only
                .then(|| CONFIGURATION_ONLY_NOTE.to_owned()),
        }
    }

    /// Evaluates the checks against one hive (`HKLM`, or `HKU\<sid>`).
    fn evaluate(&self, registry: &dyn Registry, user_sid: Option<&str>) -> ProbeResult {
        let mut result = self.result(ProbeStatus::Fail);
        result.user_sid = user_sid.map(str::to_owned);
        let (hive, prefix, label) = match user_sid {
            None => (Hive::LocalMachine, String::new(), "HKLM".to_owned()),
            Some(sid) => (Hive::Users, format!("{sid}\\"), format!("HKU\\{sid}")),
        };
        let mut passed = Vec::new();
        let mut errors = Vec::new();
        for check in &self.checks {
            let key = format!("{label}\\{}\\{}", check.path, check.value);
            match registry.value(hive, &format!("{prefix}{}", check.path), check.value) {
                Ok(value) => {
                    result.observed.insert(key, observed_json(value.as_ref()));
                    if check.required {
                        passed.push(check.expect.matches(value.as_ref()));
                    }
                }
                Err(e) => {
                    result
                        .observed
                        .insert(key.clone(), json!(format!("error: {e}")));
                    if check.required {
                        errors.push(format!("{key}: {e}"));
                    }
                }
            }
        }
        // A user hive can unload (sign-out) between listing and reading. Its
        // values then read as missing, which says nothing about the user's
        // policy, so the result must not claim noncompliance.
        if let Some(sid) = user_sid {
            match registry.key_exists(Hive::Users, sid) {
                Ok(true) => {}
                Ok(false) => {
                    result.status = ProbeStatus::NotApplicable;
                    result.note = Some("The user's hive was unloaded during the probe.".to_owned());
                    return result;
                }
                Err(e) => {
                    result.status = ProbeStatus::Error;
                    result.note = Some(format!("Could not check that {label} is loaded: {e}."));
                    return result;
                }
            }
        }
        result.status = if !errors.is_empty() {
            result.note = Some(format!("Could not read {}.", errors.join("; ")));
            ProbeStatus::Error
        } else {
            let ok = match self.combine {
                Combine::All => passed.iter().all(|p| *p),
                Combine::Any => passed.iter().any(|p| *p),
            };
            if ok {
                ProbeStatus::Pass
            } else {
                ProbeStatus::Fail
            }
        };
        result
    }

    /// Whether the probe applies. `Err` carries the note for an error.
    fn applies(&self, registry: &dyn Registry) -> Result<bool, String> {
        if self.applies_if_any_key.is_empty() {
            return Ok(true);
        }
        for key in &self.applies_if_any_key {
            match registry.key_exists(Hive::LocalMachine, key) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) => return Err(format!("Could not read HKLM\\{key}: {e}.")),
            }
        }
        Ok(false)
    }
}

/// SID prefixes of user accounts whose hives are probed: local and domain
/// accounts (`S-1-5-21-`) and cloud-only directory accounts (`S-1-12-1-`).
const USER_SID_PREFIXES: [&str; 2] = ["S-1-5-21-", "S-1-12-1-"];

/// The loaded user hives: the SIDs of local, domain and cloud-only user
/// accounts. Class hives (`<sid>_Classes`) and service hives are skipped.
fn user_sids(registry: &dyn Registry) -> Result<Vec<String>, String> {
    let mut sids: Vec<String> = registry
        .subkeys(Hive::Users, "")
        .map_err(|e| format!("Could not list the loaded user hives: {e}."))?
        .into_iter()
        .filter(|k| {
            let upper = k.to_ascii_uppercase();
            USER_SID_PREFIXES.iter().any(|p| upper.starts_with(p)) && !k.contains('_')
        })
        .collect();
    sids.sort();
    sids.dedup();
    Ok(sids)
}

impl ComplianceProbe for RegistryProbe {
    fn id(&self) -> &str {
        &self.id
    }

    fn collect(&self, ctx: &ProbeContext<'_>) -> Vec<ProbeResult> {
        match self.applies(ctx.registry) {
            Ok(true) => {}
            Ok(false) => {
                let mut r = self.result(ProbeStatus::NotApplicable);
                r.note = Some("The software or feature it checks is not installed.".to_owned());
                return vec![r];
            }
            Err(note) => {
                let mut r = self.result(ProbeStatus::Error);
                r.note = Some(note);
                return vec![r];
            }
        }
        match self.scope {
            Scope::Machine => vec![self.evaluate(ctx.registry, None)],
            Scope::PerUser => match user_sids(ctx.registry) {
                Ok(sids) if sids.is_empty() => {
                    let mut r = self.result(ProbeStatus::NotApplicable);
                    r.note = Some("No user hive is loaded.".to_owned());
                    vec![r]
                }
                Ok(sids) => sids
                    .iter()
                    .map(|sid| self.evaluate(ctx.registry, Some(sid)))
                    .collect(),
                Err(note) => {
                    let mut r = self.result(ProbeStatus::Error);
                    r.note = Some(note);
                    vec![r]
                }
            },
        }
    }
}

/// `1`.
const ON: Expect = Expect::Dword {
    any_of: &[1],
    absent: None,
};

fn machine(
    id: &str,
    description: &str,
    ism_ids: &[&'static str],
    combine: Combine,
    checks: Vec<RegistryCheck>,
) -> RegistryProbe {
    RegistryProbe {
        id: id.to_owned(),
        description: description.to_owned(),
        ism_ids: ism_ids.to_vec(),
        scope: Scope::Machine,
        checks,
        combine,
        applies_if_any_key: Vec::new(),
        configuration_only: false,
    }
}

/// A machine probe whose values request a protection without showing that
/// it runs.
fn machine_configuration(
    id: &str,
    description: &str,
    ism_ids: &[&'static str],
    combine: Combine,
    checks: Vec<RegistryCheck>,
) -> RegistryProbe {
    RegistryProbe {
        configuration_only: true,
        ..machine(id, description, ism_ids, combine, checks)
    }
}

/// The OS attack-surface-reduction rules assessors check, with the ISM
/// control each evidences (#210).
pub const ASR_RULES: [(&str, &str, &str, &[&str]); 7] = [
    (
        "asr_office_child_processes",
        "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",
        "Office suite applications are blocked from creating child processes.",
        &["ISM-1667"],
    ),
    (
        "asr_office_mail_child_processes",
        "26190899-1602-49E8-8B27-EB1D0A1CE869",
        "The office suite mail client is blocked from creating child processes.",
        &["ISM-1667"],
    ),
    (
        "asr_office_executable_content",
        "3B576869-A4EC-4529-8536-B80A7769E899",
        "Office suite applications are blocked from creating executable content.",
        &["ISM-1668"],
    ),
    (
        "asr_mail_executable_content",
        "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550",
        "Executable content from mail clients and webmail is blocked.",
        &["ISM-1668"],
    ),
    (
        "asr_office_code_injection",
        "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84",
        "Office suite applications are blocked from injecting code into other processes.",
        &["ISM-1669"],
    ),
    (
        "asr_pdf_reader_child_processes",
        "7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C",
        "The PDF reader is blocked from creating child processes.",
        &["ISM-1670"],
    ),
    (
        "asr_vulnerable_signed_drivers",
        "56A863A9-875E-4185-98A7-B882C64B5CE5",
        "Abuse of exploited vulnerable signed drivers is blocked.",
        &[],
    ),
];

/// An office suite application whose macro and packager settings are probed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfficeApp {
    /// Neutral name, used in probe IDs.
    pub name: &'static str,
    /// The application's key name under the suite's `16.0` key.
    pub key: &'static str,
    /// The executable registered under `App Paths`.
    pub exe: &'static str,
    /// The per-user policy key.
    pub policy: &'static str,
    /// Whether it has an OLE packager setting.
    pub packager: bool,
}

/// Office suite applications whose macro and packager settings are probed.
pub const OFFICE_APPS: [OfficeApp; 5] = [
    OfficeApp {
        name: "word_processor",
        key: "Word",
        exe: "winword.exe",
        policy: os_ids::OFFICE_WORD_SECURITY_POLICY,
        packager: true,
    },
    OfficeApp {
        name: "spreadsheet",
        key: "Excel",
        exe: "excel.exe",
        policy: os_ids::OFFICE_EXCEL_SECURITY_POLICY,
        packager: true,
    },
    OfficeApp {
        name: "presentation",
        key: "PowerPoint",
        exe: "powerpnt.exe",
        policy: os_ids::OFFICE_POWERPOINT_SECURITY_POLICY,
        packager: true,
    },
    OfficeApp {
        name: "database",
        key: "Access",
        exe: "msaccess.exe",
        policy: os_ids::OFFICE_ACCESS_SECURITY_POLICY,
        packager: false,
    },
    OfficeApp {
        name: "diagramming",
        key: "Visio",
        exe: "visio.exe",
        policy: os_ids::OFFICE_VISIO_SECURITY_POLICY,
        packager: false,
    },
];

/// `HKLM` keys of which one exists when the office suite is installed, by
/// MSI (64-bit or 32-bit) or streaming install.
#[must_use]
pub fn office_suite_installed() -> Vec<String> {
    [
        os_ids::OFFICE_INSTALL_ROOT,
        os_ids::OFFICE_INSTALL_ROOT_WOW64,
        os_ids::OFFICE_STREAMING_INSTALL,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// `HKLM` keys of which one exists when `app` itself is installed: its
/// registered executable, its MSI install root, or its key in the streaming
/// install's machine hive, in both registry views.
#[must_use]
pub fn office_app_installed(app: &OfficeApp) -> Vec<String> {
    let mut keys = vec![
        format!("{}\\{}", os_ids::APP_PATHS, app.exe),
        format!("{}\\{}", os_ids::APP_PATHS_WOW64, app.exe),
    ];
    for root in [os_ids::OFFICE_APP_ROOT, os_ids::OFFICE_APP_ROOT_WOW64] {
        keys.push(format!("{root}\\{}\\InstallRoot", app.key));
    }
    for root in [
        os_ids::OFFICE_STREAMING_APP_ROOT,
        os_ids::OFFICE_STREAMING_APP_ROOT_WOW64,
    ] {
        keys.push(format!("{root}\\{}", app.key));
    }
    keys
}

/// The built-in registry probes.
#[must_use]
#[allow(clippy::too_many_lines)] // one entry per control; data, not logic
pub fn catalogue() -> Vec<RegistryProbe> {
    use Combine::{All, Any};
    let mut probes = vec![
        // --- UAC ---------------------------------------------------------
        machine(
            "uac_enabled",
            "User Account Control is on (admin approval mode).",
            &[],
            All,
            vec![RegistryCheck::required(
                os_ids::UAC_POLICY_SYSTEM,
                "EnableLUA",
                Expect::Dword {
                    any_of: &[1],
                    absent: Some(1),
                },
            )],
        ),
        machine(
            "uac_admin_prompt",
            "UAC asks administrators for consent or credentials on the secure desktop.",
            &[],
            All,
            vec![
                RegistryCheck::required(
                    os_ids::UAC_POLICY_SYSTEM,
                    "ConsentPromptBehaviorAdmin",
                    Expect::Dword {
                        any_of: &[1, 2],
                        absent: Some(5),
                    },
                ),
                RegistryCheck::required(
                    os_ids::UAC_POLICY_SYSTEM,
                    "PromptOnSecureDesktop",
                    Expect::Dword {
                        any_of: &[1],
                        absent: Some(1),
                    },
                ),
                RegistryCheck::evidence(os_ids::UAC_POLICY_SYSTEM, "FilterAdministratorToken", ON),
            ],
        ),
        machine(
            "uac_standard_user_prompt",
            "UAC automatically denies elevation requests from standard users.",
            &[],
            All,
            vec![RegistryCheck::required(
                os_ids::UAC_POLICY_SYSTEM,
                "ConsentPromptBehaviorUser",
                Expect::Dword {
                    any_of: &[0],
                    absent: Some(3),
                },
            )],
        ),
        // --- PowerShell --------------------------------------------------
        machine(
            "powershell_script_block_logging",
            "PowerShell script block logging is on.",
            &["ISM-1623"],
            All,
            vec![
                RegistryCheck::required(
                    os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
                    "EnableScriptBlockLogging",
                    ON,
                ),
                RegistryCheck::evidence(
                    os_ids::PS_CORE_SCRIPT_BLOCK_LOGGING_POLICY,
                    "EnableScriptBlockLogging",
                    ON,
                ),
            ],
        ),
        machine(
            "powershell_module_logging",
            "PowerShell module logging is on, ideally for every module (`*`).",
            &["ISM-1623"],
            All,
            vec![
                RegistryCheck::required(
                    os_ids::PS_MODULE_LOGGING_POLICY,
                    "EnableModuleLogging",
                    ON,
                ),
                RegistryCheck::evidence(
                    os_ids::PS_MODULE_LOGGING_NAMES_POLICY,
                    "*",
                    Expect::Text { any_of: &["*"] },
                ),
            ],
        ),
        machine(
            "powershell_transcription",
            "PowerShell transcription is on.",
            &["ISM-1623"],
            All,
            vec![
                RegistryCheck::required(os_ids::PS_TRANSCRIPTION_POLICY, "EnableTranscripting", ON),
                RegistryCheck::evidence(
                    os_ids::PS_TRANSCRIPTION_POLICY,
                    "EnableInvocationHeader",
                    ON,
                ),
            ],
        ),
        machine(
            "protected_event_logging",
            "Protected event logging is configured.",
            &["ISM-1624"],
            All,
            vec![RegistryCheck::required(
                os_ids::PROTECTED_EVENT_LOGGING_POLICY,
                "EnableProtectedEventLogging",
                ON,
            )],
        ),
        machine_configuration(
            "powershell_constrained_language",
            "The legacy system lockdown setting (__PSLockdownPolicy = 4) requests PowerShell \
             Constrained Language Mode. This is configuration evidence, not the effective \
             language mode: OS-native application control enforces Constrained Language Mode \
             without this setting, and the per-session language mode is not measured here.",
            &["ISM-1622"],
            All,
            vec![RegistryCheck::required(
                os_ids::ENVIRONMENT_MACHINE_KEY,
                "__PSLockdownPolicy",
                Expect::Text { any_of: &["4"] },
            )],
        ),
        machine(
            "powershell_v2_absent",
            "The PowerShell 2.0 engine is not installed.",
            &["ISM-1621"],
            All,
            vec![RegistryCheck::required(
                os_ids::PS_ENGINE_V2_KEY,
                "PowerShellVersion",
                Expect::NotTextPrefix { prefix: "2." },
            )],
        ),
        machine(
            "dotnet35_disabled",
            ".NET Framework 3.5 is not installed.",
            &["ISM-1655"],
            All,
            vec![RegistryCheck::required(
                os_ids::NETFX3_SETUP_KEY,
                "Install",
                Expect::NotDword { bad: &[1] },
            )],
        ),
        machine(
            "process_creation_command_line",
            "Process creation events include the command line.",
            &["ISM-1889"],
            All,
            vec![RegistryCheck::required(
                os_ids::AUDIT_PROCESS_CREATION_POLICY,
                "ProcessCreationIncludeCmdLine_Enabled",
                ON,
            )],
        ),
        // --- Virtualisation-based protections ------------------------------
        machine_configuration(
            "virtualization_based_security",
            "Virtualisation-based security is configured on. Configuration evidence: whether \
             it is running is not measured.",
            &["ISM-1896", "ISM-1686"],
            Any,
            vec![
                RegistryCheck::required(
                    os_ids::DEVICE_GUARD,
                    "EnableVirtualizationBasedSecurity",
                    ON,
                ),
                RegistryCheck::required(
                    os_ids::DEVICE_GUARD_POLICY,
                    "EnableVirtualizationBasedSecurity",
                    ON,
                ),
            ],
        ),
        machine_configuration(
            "memory_integrity",
            "Memory integrity (hypervisor-enforced code integrity) is configured on with a \
             UEFI lock. Configuration evidence: whether it is running is not measured.",
            &["ISM-1896"],
            All,
            vec![
                RegistryCheck::required(os_ids::DEVICE_GUARD_HVCI_SCENARIO, "Enabled", ON),
                RegistryCheck::required(os_ids::DEVICE_GUARD_HVCI_SCENARIO, "Locked", ON),
                RegistryCheck::evidence(
                    os_ids::DEVICE_GUARD_POLICY,
                    "HypervisorEnforcedCodeIntegrity",
                    ON,
                ),
            ],
        ),
        machine(
            "lsa_protection",
            "LSA protection runs the LSA as a protected process, with a UEFI lock.",
            &["ISM-1861"],
            All,
            vec![RegistryCheck::required(os_ids::LSA, "RunAsPPL", ON)],
        ),
        machine(
            "credential_isolation",
            "Credential isolation is on with a UEFI lock.",
            &["ISM-1686"],
            Any,
            vec![
                RegistryCheck::required(os_ids::LSA, "LsaCfgFlags", ON),
                RegistryCheck::required(os_ids::DEVICE_GUARD_POLICY, "LsaCfgFlags", ON),
            ],
        ),
        machine(
            "remote_credential_protection",
            "Credential delegation to remote hosts requires remote credential protection.",
            &["ISM-1897"],
            All,
            vec![
                RegistryCheck::required(
                    os_ids::CREDENTIALS_DELEGATION_POLICY,
                    "RestrictedRemoteAdministration",
                    ON,
                ),
                RegistryCheck::required(
                    os_ids::CREDENTIALS_DELEGATION_POLICY,
                    "RestrictedRemoteAdministrationType",
                    Expect::Dword {
                        any_of: &[2],
                        absent: None,
                    },
                ),
            ],
        ),
        machine(
            "secure_boot",
            "UEFI Secure Boot is on.",
            &[],
            All,
            vec![RegistryCheck::required(
                os_ids::SECURE_BOOT_STATE,
                "UEFISecureBootEnabled",
                ON,
            )],
        ),
    ];

    // --- OS attack-surface-reduction rules ---------------------------------
    // Group Policy applies the rule states only while its switch is on;
    // disabled or not configured, it configures no rules. Rules set through
    // device management or local preferences are not read here.
    for (id, guid, description, ism) in ASR_RULES {
        probes.push(machine(
            id,
            &format!(
                "{description} Set to block (1) by Group Policy, with the policy's rules switch on. \
                 State: 1 block, 2 audit, 6 warn, 0 off. Rules set by device management or local \
                 preferences are not read."
            ),
            ism,
            All,
            vec![
                RegistryCheck::required(
                    os_ids::ASR_RULES_POLICY,
                    guid,
                    Expect::Text { any_of: &["1"] },
                ),
                RegistryCheck::required(os_ids::ASR_POLICY, "ExploitGuard_ASR_Rules", ON),
            ],
        ));
    }

    // --- Office suite macros and OLE packager, per user --------------------
    // Application settings apply only where that application is installed;
    // shared settings apply wherever the suite is.
    for office_app in &OFFICE_APPS {
        let (app, key, packager) = (office_app.name, office_app.policy, office_app.packager);
        let installed = office_app_installed(office_app);
        let per_user =
            |id: String, description: String, ism: &[&'static str], checks| RegistryProbe {
                id,
                description,
                ism_ids: ism.to_vec(),
                scope: Scope::PerUser,
                checks,
                combine: All,
                applies_if_any_key: installed.clone(),
                configuration_only: false,
            };
        probes.push(per_user(
            format!("office_{app}_macros_disabled"),
            format!(
                "Macros in the office suite {} are disabled, or limited to signed macros, by policy.",
                app.replace('_', " ")
            ),
            &["ISM-1671", "ISM-1489"],
            vec![RegistryCheck::required(
                key,
                "VBAWarnings",
                Expect::Dword {
                    any_of: &[3, 4],
                    absent: None,
                },
            )],
        ));
        probes.push(per_user(
            format!("office_{app}_internet_macros_blocked"),
            format!(
                "Macros in files from the internet are blocked in the office suite {}, by policy.",
                app.replace('_', " ")
            ),
            &["ISM-1488", "ISM-1489"],
            vec![RegistryCheck::required(
                key,
                "blockcontentexecutionfrominternet",
                ON,
            )],
        ));
        if packager {
            probes.push(per_user(
                format!("office_{app}_packager_prompt"),
                format!(
                    "The office suite {} does not activate OLE packages.",
                    app.replace('_', " ")
                ),
                &["ISM-1542"],
                vec![RegistryCheck::required(
                    key,
                    "PackagerPrompt",
                    Expect::Dword {
                        any_of: &[2],
                        absent: None,
                    },
                )],
            ));
        }
    }
    probes.push(RegistryProbe {
        id: "office_macro_runtime_scanning".to_owned(),
        description: "Office suite macro runtime scanning (AMSI) covers every document, by policy."
            .to_owned(),
        ism_ids: vec!["ISM-1672", "ISM-1489"],
        scope: Scope::PerUser,
        checks: vec![RegistryCheck::required(
            os_ids::OFFICE_COMMON_SECURITY_POLICY,
            "macroruntimescope",
            Expect::Dword {
                any_of: &[2],
                absent: None,
            },
        )],
        combine: All,
        applies_if_any_key: office_suite_installed(),
        configuration_only: false,
    });
    probes
}
