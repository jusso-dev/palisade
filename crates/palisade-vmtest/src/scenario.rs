//! Scenario DSL parser, JSON Schema validation, and template expansion (#26).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use yaml_rust2::{Yaml, YamlLoader};

use crate::backend::{ExecAs, VmArch};
use crate::error::{Result, VmError};
use crate::image::GuestOs;
use crate::schema::validate_scenario_json;

/// Expected execution outcome for `run` and `run_script` steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExpectedOutcome {
    /// Target process ran and created its execution marker.
    Allowed,
    /// Target process never started (no marker) + blocked OS error + Palisade deny event.
    Blocked,
    /// Target process ran in audit mode and generated a Palisade audit event.
    Audited,
    /// Target execution triggered an interactive user prompt.
    Prompted,
}

impl ExpectedOutcome {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::Audited => "audited",
            Self::Prompted => "prompted",
        }
    }
}

/// Supported step kinds in the Scenario DSL (`schemas/vm/scenario.v1.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// Drop a fixture file or inline payload into the guest filesystem.
    Drop,
    /// Execute a file directly or via a launcher and verify its outcome.
    Run,
    /// Run a PowerShell or batch script inside the guest.
    RunScript,
    /// Install an MSI package silently via `msiexec.exe`.
    InstallMsi,
    /// Apply a Palisade policy file inside the guest.
    ApplyPolicy,
    /// Switch the Palisade enforcement mode (`enforce`, `audit`, `prompt`, `off`).
    SetMode,
    /// Reboot the guest VM and wait for management transport readiness.
    Reboot,
    /// Wait a fixed number of seconds (advancing `Clock` in mock tests).
    Wait,
    /// Assert that a matching Palisade event was recorded.
    ExpectEvent,
    /// Assert that a matching Windows Event Log entry exists on `channel`.
    ExpectOsEvent,
    /// Assert that a guest file exists or does not exist.
    ExpectFile,
    /// Assert that a Windows service is running, stopped, or absent.
    ExpectService,
    /// Attempt a tamper action (service stop/delete, binary overwrite, cache corruption).
    Tamper,
    /// Collect agent logs, event queue, OS event channels, and optional ETW trace.
    Collect,
}

/// Desired Windows service state for `expect_service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceState {
    /// Service exists and is in `RUNNING` state.
    Running,
    /// Service exists and is stopped.
    Stopped,
    /// Service is not registered (`ERROR_SERVICE_DOES_NOT_EXIST` / 1060).
    Absent,
}

/// Enforcement mode argument for `set_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    /// Active blocking enforcement.
    Enforce,
    /// Log-only audit mode.
    Audit,
    /// Interactive user prompt mode.
    Prompt,
    /// Disable enforcement.
    Off,
}

impl PolicyMode {
    /// Canonical CLI flag string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Audit => "audit",
            Self::Prompt => "prompt",
            Self::Off => "off",
        }
    }
}

/// Tamper operation kind for `tamper` steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperAction {
    /// Attempt to stop the target service.
    StopService,
    /// Attempt to delete the target service.
    DeleteService,
    /// Attempt to overwrite a protected binary on disk.
    ModifyBinary,
    /// Attempt to corrupt the active policy cache.
    CorruptPolicyCache,
}

/// A single step within a [`ScenarioSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioStep {
    /// Step kind.
    pub kind: StepKind,
    /// Optional human-readable step identifier for logs and diagnostics.
    #[serde(default)]
    pub id: Option<String>,
    /// Principal under which the step runs (`paluser`, `paladmin`, or `system`).
    #[serde(rename = "as", default)]
    pub run_as: Option<ExecAs>,
    /// Expected outcome for `run`, `run_script`, or `tamper` steps.
    #[serde(default)]
    pub outcome: Option<ExpectedOutcome>,
    /// Host source path for `drop`.
    #[serde(default)]
    pub src: Option<String>,
    /// Guest destination path for `drop`.
    #[serde(default)]
    pub dest: Option<String>,
    /// Inline payload content for `drop` (alternative to `src`).
    #[serde(default)]
    pub content: Option<String>,
    /// Guest file path for `run` or `expect_file`.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional explicit launcher binary for `run` (for example `rundll32.exe`).
    #[serde(default)]
    pub launcher: Option<String>,
    /// Arguments passed to `run` or `install_msi`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Script body for `run_script`.
    #[serde(default)]
    pub script: Option<String>,
    /// Path to MSI package for `install_msi`.
    #[serde(default)]
    pub msi: Option<String>,
    /// Path to policy file for `apply_policy`.
    #[serde(default)]
    pub policy: Option<String>,
    /// Enforcement mode for `set_mode`.
    #[serde(default)]
    pub mode: Option<PolicyMode>,
    /// Duration in seconds for `wait`.
    #[serde(default)]
    pub seconds: Option<u64>,
    /// Per-step timeout in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Expected Palisade event type for `expect_event`.
    #[serde(default)]
    pub event_type: Option<String>,
    /// Windows Event Log channel name for `expect_os_event`.
    #[serde(default)]
    pub channel: Option<String>,
    /// Windows Event ID for `expect_os_event`.
    #[serde(default)]
    pub event_id: Option<u32>,
    /// Substring expected inside event message or file content.
    #[serde(default)]
    pub contains: Option<String>,
    /// Whether file must exist (`true`) or be absent (`false`) for `expect_file`.
    #[serde(default)]
    pub exists: Option<bool>,
    /// Service name for `expect_service`.
    #[serde(default)]
    pub service: Option<String>,
    /// Expected service state for `expect_service`.
    #[serde(default)]
    pub state: Option<ServiceState>,
    /// Tamper operation for `tamper`.
    #[serde(default)]
    pub action: Option<TamperAction>,
    /// Target service or file for `tamper`.
    #[serde(default)]
    pub target: Option<String>,
    /// Event channels to export for `collect`.
    #[serde(default)]
    pub channels: Vec<String>,
    /// Whether to collect an ETW `.etl` trace during `collect`.
    #[serde(default)]
    pub include_etw: Option<bool>,
    /// Custom marker file path for `run` steps.
    #[serde(default)]
    pub marker: Option<String>,
}

/// Complete declarative VM test scenario validated against `schemas/vm/scenario.v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioSpec {
    /// DSL version (must be `1`).
    pub version: u32,
    /// Unique scenario identifier.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Whether this scenario requires a real local VM and must skip on hosted runners.
    #[serde(default)]
    pub local_only: bool,
    /// Skip reason recorded in JUnit XML on hosted runners.
    #[serde(default)]
    pub local_only_reason: Option<String>,
    /// Classification tags (`local-only`, `enforce`, `audit`, `driver`, ...).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional guest OS filter.
    #[serde(default)]
    pub os: Vec<GuestOs>,
    /// Optional architecture filter.
    #[serde(default)]
    pub arch: Vec<VmArch>,
    /// Whether this scenario requires a `--test-signing` VM image.
    #[serde(default)]
    pub requires_test_signing: bool,
    /// Scenario-local template variables.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Ordered list of steps to run.
    pub steps: Vec<ScenarioStep>,
}

impl ScenarioSpec {
    /// Returns `true` if `local_only` is set OR `"local-only"` appears in `tags`.
    #[must_use]
    pub fn is_local_only(&self) -> bool {
        self.local_only
            || self
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("local-only"))
    }

    /// Returns the human-readable skip reason for hosted runners when [`Self::is_local_only`] is true.
    #[must_use]
    pub fn skip_reason(&self) -> String {
        self.local_only_reason
            .clone()
            .unwrap_or_else(|| "local-only: requires a dedicated VM hypervisor (#26)".to_owned())
    }
}

/// Context used to expand `{{...}}` placeholders inside a scenario before execution.
#[derive(Debug, Clone, Default)]
pub struct TemplateContext {
    /// Artefact variables (for example `msi` -> `{{artefact.msi}}`).
    pub artefacts: BTreeMap<String, String>,
    /// Fixture variables (for example `unsigned_exe` -> `{{fixtures.unsigned_exe}}`).
    pub fixtures: BTreeMap<String, String>,
    /// Host or guest environment variables (for example `TEMP` -> `{{env.TEMP}}` or `{{guest.TEMP}}`).
    pub env: BTreeMap<String, String>,
    /// Scenario-local `vars` entries.
    pub vars: BTreeMap<String, String>,
}

impl TemplateContext {
    /// Creates a [`TemplateContext`] populated with default Windows guest paths.
    #[must_use]
    pub fn with_windows_defaults() -> Self {
        let mut ctx = Self::default();
        ctx.env.insert(
            "TEMP".to_owned(),
            r"C:\Users\paluser\AppData\Local\Temp".to_owned(),
        );
        ctx.env
            .insert("USERPROFILE".to_owned(), r"C:\Users\paluser".to_owned());
        ctx.env.insert(
            "LOCALAPPDATA".to_owned(),
            r"C:\Users\paluser\AppData\Local".to_owned(),
        );
        ctx.env.insert(
            "APPDATA".to_owned(),
            r"C:\Users\paluser\AppData\Roaming".to_owned(),
        );
        ctx.env
            .insert("PUBLIC".to_owned(), r"C:\Users\Public".to_owned());
        ctx.env
            .insert("ProgramData".to_owned(), r"C:\ProgramData".to_owned());
        ctx.env
            .insert("SystemRoot".to_owned(), r"C:\Windows".to_owned());
        ctx
    }

    /// Resolves a single template key (such as `"artefact.msi"`, `"fixtures.hello_exe"`,
    /// `"env.TEMP"`, `"guest.TEMP"`, or `"vars.foo"`).
    #[must_use]
    pub fn resolve(&self, key: &str) -> Option<&str> {
        let trimmed = key.trim();
        if let Some(rest) = trimmed.strip_prefix("artefact.") {
            return self.artefacts.get(rest).map(String::as_str);
        }
        if let Some(rest) = trimmed.strip_prefix("fixtures.") {
            return self.fixtures.get(rest).map(String::as_str);
        }
        if let Some(rest) = trimmed
            .strip_prefix("env.")
            .or_else(|| trimmed.strip_prefix("guest."))
        {
            return self.env.get(rest).map(String::as_str);
        }
        if let Some(rest) = trimmed.strip_prefix("vars.") {
            return self.vars.get(rest).map(String::as_str);
        }
        self.vars.get(trimmed).map(String::as_str)
    }
}

/// Expands all `{{key}}` placeholders in `input` using `ctx`.
///
/// # Errors
///
/// Returns [`VmError::Template`] on unclosed `{{` markers or unknown variable keys.
pub fn render_template(input: &str, ctx: &TemplateContext) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(VmError::Template(format!(
                "unclosed template placeholder in `{input}`"
            )));
        };
        let key = after_open[..end].trim();
        let value = ctx.resolve(key).ok_or_else(|| {
            VmError::Template(format!("unresolved template variable `{{{{{key}}}}}`"))
        })?;
        out.push_str(value);
        rest = &after_open[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Parses a YAML scenario string, validates it against `schemas/vm/scenario.v1.json`,
/// and deserialises it into a [`ScenarioSpec`].
///
/// # Errors
///
/// Returns [`VmError::Parse`] on invalid YAML syntax or non-string keys, or
/// [`VmError::SchemaValidation`] if the document violates `schemas/vm/scenario.v1.json`.
pub fn parse_scenario_yaml(source_name: &str, yaml_text: &str) -> Result<ScenarioSpec> {
    let docs = YamlLoader::load_from_str(yaml_text)
        .map_err(|e| VmError::Parse(format!("{source_name}: invalid YAML: {e}")))?;
    let Some(doc) = docs.into_iter().next() else {
        return Err(VmError::Parse(format!(
            "{source_name}: empty YAML document"
        )));
    };
    let json_val = yaml_to_json(&doc)?;
    validate_scenario_json(source_name, &json_val)?;
    serde_json::from_value(json_val)
        .map_err(|e| VmError::Parse(format!("{source_name}: decoding scenario: {e}")))
}

/// Loads and validates a scenario YAML file from disk.
///
/// # Errors
///
/// Returns [`VmError::Io`], [`VmError::Parse`], or [`VmError::SchemaValidation`].
pub fn load_scenario_file(path: &Path) -> Result<ScenarioSpec> {
    let text = fs::read_to_string(path)
        .map_err(|e| VmError::io(format!("reading scenario {}", path.display()), e))?;
    parse_scenario_yaml(&path.display().to_string(), &text)
}

/// Loads and validates every `*.yaml` / `*.yml` scenario under `dir`, sorted by filename.
///
/// # Errors
///
/// Returns an error if `dir` cannot be read or any scenario file fails parsing or schema validation.
pub fn load_scenarios_from_dir(dir: &Path) -> Result<Vec<(PathBuf, ScenarioSpec)>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|e| VmError::io(format!("reading scenarios dir {}", dir.display()), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| VmError::io(format!("reading {}", dir.display()), e))?;
        let path = entry.path();
        let is_yaml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));
        if path.is_file() && is_yaml {
            paths.push(path);
        }
    }
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let spec = load_scenario_file(&path)?;
        out.push((path, spec));
    }
    Ok(out)
}

/// Converts a `yaml_rust2::Yaml` node to `serde_json::Value` for JSON Schema validation.
pub(crate) fn yaml_to_json(node: &Yaml) -> Result<Value> {
    match node {
        Yaml::Null | Yaml::BadValue => Ok(Value::Null),
        Yaml::Boolean(b) => Ok(Value::Bool(*b)),
        Yaml::Integer(i) => Ok(Value::Number(Number::from(*i))),
        Yaml::Real(s) => {
            let f: f64 = s
                .parse()
                .map_err(|e| VmError::Parse(format!("invalid YAML float `{s}`: {e}")))?;
            let num = Number::from_f64(f)
                .ok_or_else(|| VmError::Parse(format!("non-finite YAML float `{s}`")))?;
            Ok(Value::Number(num))
        }
        Yaml::String(s) => Ok(Value::String(s.clone())),
        Yaml::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(yaml_to_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Yaml::Hash(map) => {
            let mut obj = Map::new();
            for (k, v) in map {
                let key = match k {
                    Yaml::String(s) => s.clone(),
                    Yaml::Integer(i) => i.to_string(),
                    Yaml::Boolean(b) => b.to_string(),
                    other => {
                        return Err(VmError::Parse(format!(
                            "YAML mapping key must be a scalar string, found {other:?}"
                        )));
                    }
                };
                obj.insert(key, yaml_to_json(v)?);
            }
            Ok(Value::Object(obj))
        }
        Yaml::Alias(idx) => Err(VmError::Parse(format!(
            "YAML aliases (anchor #{idx}) are not supported in scenario files"
        ))),
    }
}
