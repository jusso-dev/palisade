//! Typed script-control policy settings (`PolicySettings::scripts`, #92–#100).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::amsi_rules::{ContentRule, DotNetReflectionSettings};
use super::child_process::ProtectedDescendantConfig;
use super::lolbin::LolbinSubPackId;
use super::mode::{EffectiveScriptMode, ScriptMasterMode, ScriptModeResolution, ScriptTypeMode};
use super::office_macro::{OfficeMacroPolicySettings, OfficeMacroSettings};
use super::powershell::PowerShellSettings;
use super::registry::{RegistryIssue, ScriptRegistry, ScriptType, ScriptTypeId};
use crate::model::ControlLevel;

/// Per-script-type policy entry (`scripts.types.<id>`, #92).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ScriptTypePolicy {
    /// Mode override for this script type (`inherit`, `enforce`, `audit`, `off`).
    pub mode: ScriptTypeMode,
    /// Additional file extensions mapped onto this script type (e.g. `[".myscript"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_extensions: Vec<String>,
    /// Additional processor image names mapped onto this script type.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_processors: Vec<String>,
}

/// Windows Script Host & HTA adapter settings (`scripts.wsh`, #98).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct WshSettings {
    /// Whether `mshta.exe` is denied for standard users (default `true`).
    pub deny_mshta: bool,
    /// Whether WSH (`wscript.exe` / `cscript.exe`) runs in SAFER/enlightened mode.
    pub require_signed_wsh: bool,
    /// Block WSH execution from UNC/WebDAV network paths.
    pub block_network_scripts: bool,
}

impl Default for WshSettings {
    fn default() -> Self {
        Self {
            deny_mshta: true,
            require_signed_wsh: false,
            block_network_scripts: true,
        }
    }
}

/// `cmd.exe` batch-script adapter mode (`scripts.cmd.mode`, #98).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CmdMode {
    /// Audit batch invocations without blocking.
    Audit,
    /// Enforce allow/deny policy on `.bat`/`.cmd` files and `cmd.exe /c` payloads (default).
    #[default]
    Enforce,
    /// Restrict `cmd.exe` to allowlisted scripts/administrators only.
    Strict,
    /// Disabled.
    Off,
}

/// `cmd.exe` adapter settings (`scripts.cmd`, #98).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CmdSettings {
    /// Enforcement posture for `cmd.exe` and `.bat`/`.cmd` scripts.
    pub mode: CmdMode,
    /// Block interactive `cmd.exe` for non-administrators.
    pub block_interactive_for_non_admins: bool,
}

/// MSI / MSP / MSU installer adapter settings (`scripts.msi`, #98).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MsiSettings {
    /// Control level for Windows Installer packages (`.msi`, `.msp`, `.mst`, `.msu`).
    pub mode: ControlLevel,
    /// Require Authenticode signatures on `.msi`/`.msp` packages unless explicitly allowed by hash.
    pub require_signed_installers: bool,
    /// Inspect embedded custom actions and script streams inside MSI packages.
    pub inspect_custom_actions: bool,
}

impl Default for MsiSettings {
    fn default() -> Self {
        Self {
            mode: ControlLevel::Enforce,
            require_signed_installers: false,
            inspect_custom_actions: true,
        }
    }
}

/// Java adapter mode (`scripts.java.mode`, #98).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JavaMode {
    /// Audit JAR/class launches.
    Audit,
    /// Require allowlist match on JAR/JNLP targets (default).
    #[default]
    Enforce,
    /// Require signed JARs (`META-INF/*.SF` + PKCS#7) or explicit hash allowlist.
    SignedOnly,
    /// Disabled.
    Off,
}

/// Java adapter settings (`scripts.java`, #98).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct JavaSettings {
    /// Enforcement posture for `java`/`javaw`/`javaws` and `.jar`/`.jnlp`.
    pub mode: JavaMode,
    /// Block `-cp` / `-classpath` directory launches without an allowlisted `.jar`.
    pub block_unpacked_classpath: bool,
}

/// Python interpreter adapter mode (`scripts.python.mode`, #98).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PythonMode {
    /// Audit Python script invocations.
    Audit,
    /// Enforce allow/deny policy on `.py`/`.pyw`/`.pyc` targets (default).
    #[default]
    Enforce,
    /// Block inline `-c`, stdin `-`, and interactive REPL for non-administrators.
    FileOnly,
    /// Disabled.
    Off,
}

/// Python adapter settings (`scripts.python`, #98).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PythonSettings {
    /// Enforcement posture for Python interpreters.
    pub mode: PythonMode,
    /// Inspect distlib/pip console-script launcher stubs and evaluate the embedded entry script.
    #[serde(default = "default_true")]
    pub inspect_launcher_stubs: bool,
    /// Allowlisted `-m <module>` names (evaluated alongside interpreter trust).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_modules: Vec<String>,
}

/// OS script-logging posture (`scripts.os_logging.mode`, #97).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OsLoggingMode {
    /// Leave OS script logging untouched.
    Off,
    /// Audit current OS script-logging compliance without modifying registry keys.
    AuditOnly,
    /// Actively configure and verify OS script-logging registry keys (ISM-1623, default).
    #[default]
    Enforce,
}

/// PowerShell Script Block Logging granularity (`scripts.os_logging.ps_script_block_logging`, #97).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PsScriptBlockLoggingMode {
    /// Off.
    Off,
    /// Standard Script Block Logging (Event ID 4104).
    #[default]
    Standard,
    /// Script Block Logging plus invocation start/stop (Event IDs 4104, 4105, 4106).
    Invocation,
}

/// OS script logging & visibility settings (`scripts.os_logging`, #97, ISM-1623).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OsLoggingSettings {
    /// Whether the agent manages OS script-logging settings (`off`, `audit_only`, `enforce`).
    pub mode: OsLoggingMode,
    /// PowerShell Script Block Logging level (`4104`).
    pub ps_script_block_logging: PsScriptBlockLoggingMode,
    /// Enable PowerShell Module Logging (`4103`).
    pub ps_module_logging: bool,
    /// Enable PowerShell Transcription to a protected local directory.
    pub ps_transcription: bool,
    /// Enable Process Creation Command-Line auditing (`4688` + `ProcessCreationIncludeCmdLine_Enabled`).
    pub process_creation_cmdline_audit: bool,
    /// Enable WSH / AMSI script telemetry forwarding.
    pub wsh_logging: bool,
}

impl Default for OsLoggingSettings {
    fn default() -> Self {
        Self {
            mode: OsLoggingMode::Enforce,
            ps_script_block_logging: PsScriptBlockLoggingMode::Standard,
            ps_module_logging: true,
            ps_transcription: false,
            process_creation_cmdline_audit: true,
            wsh_logging: true,
        }
    }
}

/// AMSI provider & dynamic-code inspection settings (`scripts.amsi`, #96).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AmsiSettings {
    /// Control level for Palisade's AMSI content inspection (`off`, `audit`, `enforce`).
    pub mode: ControlLevel,
    /// Enable the built-in dynamic-code & AMSI tamper-indicator content pack.
    pub builtin_dynamic_code_pack: bool,
    /// Additional policy-defined AMSI content rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_rules: Vec<ContentRule>,
    /// `.NET` in-memory reflection assembly loading controls.
    pub dotnet_reflection: DotNetReflectionSettings,
    /// Maximum buffer size scanned by the AMSI provider, in KiB (default 256, max 4096).
    #[schemars(range(min = 16, max = 4096))]
    pub max_buffer_kib: u32,
}

impl Default for AmsiSettings {
    fn default() -> Self {
        Self {
            mode: ControlLevel::Audit,
            builtin_dynamic_code_pack: true,
            content_rules: Vec::new(),
            dotnet_reflection: DotNetReflectionSettings::default(),
            max_buffer_kib: 256,
        }
    }
}

/// Top-level typed script-control settings under `PolicySettings::scripts` (#92–#100).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ScriptSettings {
    /// Master script enforcement mode (`off`, `audit`, `enforce`, #92).
    pub mode: ScriptMasterMode,
    /// Per-script-type mode overrides and extra extensions/processors (`scripts.types.<id>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub types: BTreeMap<ScriptTypeId, ScriptTypePolicy>,
    /// Organisation-defined custom script types (up to 64, #92).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    pub custom_types: Vec<ScriptType>,
    /// Deny known script processors executed from non-canonical directories (#92).
    pub block_relocated_interpreters: bool,
    /// Deny known script processors renamed to a different filename (#92).
    pub block_renamed_interpreters: bool,
    /// Deny script files loaded from UNC / SMB / WebDAV network shares.
    pub block_scripts_on_network_paths: bool,
    /// Verify embedded script signatures (Authenticode SIP / JAR PKCS#7) before allowing (#95).
    pub verify_script_signatures: bool,
    /// Enforce ISM-1471 strict signer pinning on script rules (publisher + product/root).
    pub strict_script_signers: bool,
    /// Treat `FILE_READ_DATA` opens of controlled script extensions by registered processors
    /// as execution attempts (closes read-then-eval gaps, #92).
    pub read_as_execute: bool,
    /// Additional processor image names subject to `read_as_execute` interception.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_as_executable_processes: Vec<String>,
    /// PowerShell language-mode and downgrade-protection settings (#94).
    pub powershell: PowerShellSettings,
    /// Windows Script Host & HTA settings (#98).
    pub wsh: WshSettings,
    /// `cmd.exe` batch-script settings (#98).
    pub cmd: CmdSettings,
    /// Windows Installer (`.msi`/`.msp`/`.mst`/`.msu`) settings (#98).
    pub msi: MsiSettings,
    /// Java (`.jar`/`.jnlp`) settings (#98).
    pub java: JavaSettings,
    /// Python (`.py`/`.pyw`/`.pyc`) settings (#98).
    pub python: PythonSettings,
    /// OS script-logging compliance & telemetry settings (#97, ISM-1623).
    pub os_logging: OsLoggingSettings,
    /// AMSI content inspection & `.NET` reflection settings (#96).
    pub amsi: AmsiSettings,
    /// Per-sub-pack control levels for `palisade.builtin.lolbin` (#100).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lolbin_packs: BTreeMap<LolbinSubPackId, ControlLevel>,
    /// Protected-descendant ("never spawn") enforcement configs (#100).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_descendants: Vec<ProtectedDescendantConfig>,
    /// Runtime controls for the `office_macro` pseudo-type (#101).
    pub office_macro: OfficeMacroSettings,
    /// Optional management of the office suite's macro policy values (#101).
    pub office_macro_policy: OfficeMacroPolicySettings,
}

impl Default for ScriptSettings {
    fn default() -> Self {
        Self {
            mode: ScriptMasterMode::Audit,
            types: BTreeMap::new(),
            custom_types: Vec::new(),
            block_relocated_interpreters: true,
            block_renamed_interpreters: true,
            block_scripts_on_network_paths: false,
            verify_script_signatures: true,
            strict_script_signers: true,
            read_as_execute: false,
            open_as_executable_processes: Vec::new(),
            powershell: PowerShellSettings::default(),
            wsh: WshSettings::default(),
            cmd: CmdSettings::default(),
            msi: MsiSettings::default(),
            java: JavaSettings::default(),
            python: PythonSettings::default(),
            os_logging: OsLoggingSettings::default(),
            amsi: AmsiSettings::default(),
            lolbin_packs: BTreeMap::new(),
            protected_descendants: Vec::new(),
            office_macro: OfficeMacroSettings::default(),
            office_macro_policy: OfficeMacroPolicySettings::default(),
        }
    }
}

impl ScriptSettings {
    /// Resolves the effective mode for `script_type` using `min(master, type)` (#92).
    #[must_use]
    pub fn effective_mode_for(&self, script_type: &ScriptTypeId) -> ScriptModeResolution {
        let type_mode = self
            .types
            .get(script_type)
            .map_or(ScriptTypeMode::Inherit, |p| p.mode);
        ScriptModeResolution::resolve(script_type.as_str(), self.mode, type_mode)
    }

    /// Returns true if `script_type` is effectively enforced (`EffectiveScriptMode::Enforce`).
    #[must_use]
    pub fn is_enforced(&self, script_type: &ScriptTypeId) -> bool {
        self.effective_mode_for(script_type).effective == EffectiveScriptMode::Enforce
    }

    /// Builds a [`ScriptRegistry`] combining the 24 built-in types with this policy's
    /// custom types and per-type extra extensions/processors.
    ///
    /// # Errors
    /// Returns any fatal registry validation issues.
    pub fn build_registry(
        &self,
    ) -> Result<(ScriptRegistry, Vec<RegistryIssue>), Vec<RegistryIssue>> {
        let mut reg = ScriptRegistry::builtin();
        for (id, cfg) in &self.types {
            if !cfg.extra_extensions.is_empty() {
                reg.extra_extensions
                    .entry(id.clone())
                    .or_default()
                    .extend(cfg.extra_extensions.iter().cloned());
            }
            if !cfg.extra_processors.is_empty()
                && let Some(t) = reg.types.iter_mut().find(|t| &t.id == id)
            {
                for p in &cfg.extra_processors {
                    if !t.processors.iter().any(|e| e.eq_ignore_ascii_case(p)) {
                        t.processors.push(p.clone());
                    }
                }
            }
        }
        reg.open_as_executable_processes
            .extend(self.open_as_executable_processes.iter().cloned());
        for custom in &self.custom_types {
            let _ = reg.add_custom_type(custom.clone())?;
        }
        let issues = reg.validate();
        if issues.iter().any(|i| i.is_error) {
            Err(issues)
        } else {
            Ok((reg, issues))
        }
    }
}

const fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_roundtrip_json_and_build_registry() {
        let settings = ScriptSettings::default();
        let json = serde_json::to_string(&settings).unwrap();
        let decoded: ScriptSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(settings, decoded);

        let (reg, issues) = settings.build_registry().unwrap();
        assert_eq!(reg.types.len(), 24);
        assert!(issues.is_empty());
    }

    #[test]
    fn effective_mode_respects_master_ceiling() {
        let mut settings = ScriptSettings {
            mode: ScriptMasterMode::Audit,
            ..Default::default()
        };
        let ps_id = ScriptTypeId::parse(ScriptTypeId::POWERSHELL).unwrap();
        settings.types.insert(
            ps_id.clone(),
            ScriptTypePolicy {
                mode: ScriptTypeMode::Enforce,
                ..Default::default()
            },
        );
        let res = settings.effective_mode_for(&ps_id);
        assert_eq!(res.effective, EffectiveScriptMode::Audit);
        assert_eq!(res.per_type, ScriptTypeMode::Enforce);
    }
}
