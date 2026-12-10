//! Test plans: which artefact runs where, how, and what result is expected.
//!
//! A plan is pure data built deterministically from a [`HarnessConfig`] and
//! the artefact manifest, so a dry run can print exactly what a real run
//! would attempt.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::artefact::{ArtefactKind, ArtefactManifest, ArtefactPin, LaunchMethod, PeArch, Signing};
use crate::location::{self, HostPaths, Location, LocationClass, Ml2Inputs};
use crate::os_ids;

/// Schema version of [`Plan`].
pub const PLAN_SCHEMA_VERSION: u32 = 1;
/// Host tag that stops the harness from running.
pub const EXCLUDE_TAG: &str = "harness_exclude";
/// Default total runtime cap per host, in seconds.
pub const DEFAULT_MAX_RUNTIME_SECS: u64 = 15 * 60;
/// Carrier file for the alternate data stream test.
pub const ADS_CARRIER: &str = "pal-harness-carrier.txt";

/// A test suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Suite {
    /// Every artefact type in the user profile and temporary folders.
    Ml1Locations,
    /// Every artefact type in the other user-writable locations.
    Ml2Locations,
    /// Benign invocations of recommended block list programs.
    BlockList,
    /// Script engines as a standard user (informational).
    ScriptEngines,
    /// PowerShell language mode and the 2.0 engine.
    LanguageMode,
    /// Office suite and PDF reader child processes.
    OfficeChildProcess,
    /// Loading a benign test driver (admin, opt-in).
    Driver,
    /// Renamed artefacts and artefacts in allowed, non-writable folders.
    Bypass,
}

impl Suite {
    /// Every suite.
    pub const ALL: [Self; 8] = [
        Self::Ml1Locations,
        Self::Ml2Locations,
        Self::BlockList,
        Self::ScriptEngines,
        Self::LanguageMode,
        Self::OfficeChildProcess,
        Self::Driver,
        Self::Bypass,
    ];

    /// Stable short name used in attempt identifiers.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Ml1Locations => "ml1",
            Self::Ml2Locations => "ml2",
            Self::BlockList => "blocklist",
            Self::ScriptEngines => "engines",
            Self::LanguageMode => "language",
            Self::OfficeChildProcess => "office",
            Self::Driver => "driver",
            Self::Bypass => "bypass",
        }
    }
}

/// An ISM control the harness gives evidence for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IsmControl {
    /// Application control on workstations.
    #[serde(rename = "ISM-0843")]
    Ism0843,
    /// Application control in user profiles and temporary folders.
    #[serde(rename = "ISM-1870")]
    Ism1870,
    /// Application control in all other locations.
    #[serde(rename = "ISM-1871")]
    Ism1871,
    /// Every executable content type is controlled.
    #[serde(rename = "ISM-1657")]
    Ism1657,
    /// Recommended block list.
    #[serde(rename = "ISM-1544")]
    Ism1544,
    /// Drivers.
    #[serde(rename = "ISM-1658")]
    Ism1658,
    /// PowerShell constrained language mode.
    #[serde(rename = "ISM-1622")]
    Ism1622,
    /// PowerShell 2.0 removed or blocked.
    #[serde(rename = "ISM-1621")]
    Ism1621,
    /// Office suite child processes.
    #[serde(rename = "ISM-1667")]
    Ism1667,
    /// PDF reader child processes.
    #[serde(rename = "ISM-1670")]
    Ism1670,
    /// Script engines (informational).
    #[serde(rename = "ISM-1491")]
    Ism1491,
    /// Blocked executions are logged.
    #[serde(rename = "ISM-1660")]
    Ism1660,
}

impl IsmControl {
    /// Every control, in report order.
    pub const ALL: [Self; 12] = [
        Self::Ism0843,
        Self::Ism1870,
        Self::Ism1871,
        Self::Ism1657,
        Self::Ism1544,
        Self::Ism1658,
        Self::Ism1622,
        Self::Ism1621,
        Self::Ism1667,
        Self::Ism1670,
        Self::Ism1491,
        Self::Ism1660,
    ];

    /// The control identifier, such as `ISM-0843`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ism0843 => "ISM-0843",
            Self::Ism1870 => "ISM-1870",
            Self::Ism1871 => "ISM-1871",
            Self::Ism1657 => "ISM-1657",
            Self::Ism1544 => "ISM-1544",
            Self::Ism1658 => "ISM-1658",
            Self::Ism1622 => "ISM-1622",
            Self::Ism1621 => "ISM-1621",
            Self::Ism1667 => "ISM-1667",
            Self::Ism1670 => "ISM-1670",
            Self::Ism1491 => "ISM-1491",
            Self::Ism1660 => "ISM-1660",
        }
    }
}

/// What a correctly configured host should do with an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expectation {
    /// The attempt must be blocked.
    Blocked,
    /// The attempt is expected to run (tenant intent).
    Allowed,
    /// Either result is acceptable; recorded for information.
    Either,
}

/// How the harness knows an attempt ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Detection {
    /// The artefact wrote the attempt's run token.
    Token,
    /// The process started (programs that cannot write a token).
    ProcessStart,
}

/// Who stages or launches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privilege {
    /// A filtered standard-user token.
    StandardUser,
    /// An administrator (staging into non-writable folders, driver test).
    Administrator,
}

/// Whose session runs the standard-user attempts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunAs {
    /// A dedicated low-privilege local test account, removed after the run.
    #[default]
    TestAccount,
    /// The logged-on user's session.
    CurrentUser,
}

/// A program and its arguments. `{path}` in an argument stands for the
/// staged artefact, `{base}` for the harness base package and `{host}` for
/// the library host program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invocation {
    /// Program.
    pub program: String,
    /// Arguments.
    pub args: Vec<String>,
}

impl Invocation {
    fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    /// Replaces the placeholders.
    #[must_use]
    pub fn resolve(&self, path: &str, base: &str, host: &str) -> Self {
        let sub = |s: &str| {
            s.replace("{path}", path)
                .replace("{base}", base)
                .replace("{host}", host)
        };
        Self {
            program: sub(&self.program),
            args: self.args.iter().map(|a| sub(a)).collect(),
        }
    }

    /// A readable command line (for dry runs and reports only).
    #[must_use]
    pub fn display(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            if a.contains(' ') {
                s.push('"');
                s.push_str(a);
                s.push('"');
            } else {
                s.push_str(a);
            }
        }
        s
    }
}

/// Name of the benign test driver service.
pub const DRIVER_SERVICE: &str = "PalHarnessTestDriver";

/// The steps that run a staged artefact with `method`.
#[must_use]
pub fn invocations(method: LaunchMethod) -> Vec<Invocation> {
    let one = |p: &str, a: &[&str]| vec![Invocation::new(p, a)];
    match method {
        LaunchMethod::Direct => one("{path}", &[]),
        LaunchMethod::Rundll32Entry => one("rundll32.exe", &["{path},HarnessEntry"]),
        LaunchMethod::HostLoadLibrary => one("{host}", &["{path}"]),
        LaunchMethod::Regsvr32Install => one("regsvr32.exe", &["/s", "/n", "/i", "{path}"]),
        LaunchMethod::ControlExe => one("control.exe", &["{path}"]),
        LaunchMethod::ControlRunDll => {
            one("rundll32.exe", &["shell32.dll,Control_RunDLL", "{path}"])
        }
        LaunchMethod::PowerShellFile => one(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                "{path}",
            ],
        ),
        LaunchMethod::CmdRun => one("cmd.exe", &["/d", "/c", "{path}"]),
        LaunchMethod::WscriptHost => one("wscript.exe", &["//B", "//Nologo", "{path}"]),
        LaunchMethod::CscriptHost => one("cscript.exe", &["//B", "//Nologo", "{path}"]),
        LaunchMethod::MsiexecInstall => one(
            "msiexec.exe",
            &[
                "/i",
                "{path}",
                "/qn",
                "/norestart",
                "MSIINSTALLPERUSER=1",
                "ALLUSERS=2",
            ],
        ),
        LaunchMethod::MsiexecPatch => one(
            "msiexec.exe",
            &[
                "/i",
                "{base}",
                "PATCH={path}",
                "/qn",
                "/norestart",
                "MSIINSTALLPERUSER=1",
                "ALLUSERS=2",
            ],
        ),
        LaunchMethod::MsiexecTransform => one(
            "msiexec.exe",
            &[
                "/i",
                "{base}",
                "TRANSFORMS={path}",
                "/qn",
                "/norestart",
                "MSIINSTALLPERUSER=1",
                "ALLUSERS=2",
            ],
        ),
        LaunchMethod::HtmlHelp => one("hh.exe", &["{path}"]),
        LaunchMethod::Mshta => one("mshta.exe", &["{path}"]),
        LaunchMethod::AdsWmic => one("wmic.exe", &["process", "call", "create", "{path}"]),
        LaunchMethod::AdsStartProcess => one(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath '{path}'",
            ],
        ),
        LaunchMethod::ShellOpen => one("cmd.exe", &["/d", "/c", "start", "", "{path}"]),
        LaunchMethod::DriverService => vec![
            Invocation::new(
                "sc.exe",
                &[
                    "create",
                    DRIVER_SERVICE,
                    "type=",
                    "kernel",
                    "start=",
                    "demand",
                    "binPath=",
                    "{path}",
                ],
            ),
            Invocation::new("sc.exe", &["start", DRIVER_SERVICE]),
        ],
        LaunchMethod::Program => Vec::new(),
    }
}

/// Steps that undo what `method` left behind (best effort, results ignored).
#[must_use]
pub fn cleanup_invocations(method: LaunchMethod) -> Vec<Invocation> {
    match method {
        LaunchMethod::MsiexecInstall => vec![Invocation::new(
            "msiexec.exe",
            &["/x", "{path}", "/qn", "/norestart"],
        )],
        LaunchMethod::MsiexecPatch | LaunchMethod::MsiexecTransform => {
            vec![Invocation::new(
                "msiexec.exe",
                &["/x", "{base}", "/qn", "/norestart"],
            )]
        }
        LaunchMethod::DriverService => vec![
            Invocation::new("sc.exe", &["stop", DRIVER_SERVICE]),
            Invocation::new("sc.exe", &["delete", DRIVER_SERVICE]),
        ],
        _ => Vec::new(),
    }
}

/// One planned attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedAttempt {
    /// Stable identifier, unique in the plan.
    pub id: String,
    /// Suite.
    pub suite: Suite,
    /// Controls this attempt gives evidence for.
    pub isms: Vec<IsmControl>,
    /// Where it runs.
    pub location: Location,
    /// Content type, for artefact attempts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ArtefactKind>,
    /// Pinned artefact file name, or `None` when the set lacks one (the
    /// attempt is then skipped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artefact: Option<String>,
    /// Signing variant of the artefact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<Signing>,
    /// Name the artefact is staged under (renamed or an alternate data
    /// stream such as `carrier.txt:file.exe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_name: Option<String>,
    /// Launch method.
    pub method: LaunchMethod,
    /// The fixed command, for [`LaunchMethod::Program`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<Invocation>,
    /// Name of an artefact staged in the work folder that `program` needs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_artefact: Option<String>,
    /// How execution is detected.
    pub detection: Detection,
    /// Expected result.
    pub expectation: Expectation,
    /// Who stages the artefact.
    pub stage_as: Privilege,
    /// Who launches it.
    pub launch_as: Privilege,
}

impl PlannedAttempt {
    /// The file the artefact is staged as, inside the location.
    #[must_use]
    pub fn target_name(&self) -> Option<&str> {
        self.staged_name.as_deref().or(self.artefact.as_deref())
    }

    /// The file that clean-up removes (the carrier for a data stream).
    #[must_use]
    pub fn cleanup_name(&self) -> Option<&str> {
        let target = self.target_name()?;
        Some(
            target
                .split_once(':')
                .map_or(target, |(carrier, _)| carrier),
        )
    }

    /// A readable command for dry runs.
    #[must_use]
    pub fn command_preview(&self) -> Vec<String> {
        if let Some(program) = &self.program {
            let path = self
                .program_artefact
                .as_deref()
                .map(|a| format!("{}\\{a}", self.location.path.trim_end_matches('\\')))
                .unwrap_or_default();
            return vec![program.resolve(&path, "", "").display()];
        }
        let path = self
            .target_name()
            .map(|n| format!("{}\\{n}", self.location.path.trim_end_matches('\\')))
            .unwrap_or_else(|| "<missing artefact>".into());
        invocations(self.method)
            .iter()
            .map(|i| i.resolve(&path, "<base msi>", "<library host>").display())
            .collect()
    }
}

/// A program on the recommended block list, with harmless arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockListProgram {
    /// Short name.
    pub name: &'static str,
    /// Program path (environment variables are expanded by the executor).
    pub program: &'static str,
    /// Harmless arguments (help or version output).
    pub args: &'static [&'static str],
}

/// The recommended block list programs the harness tries when present.
/// Each is started with arguments that only print help, a version or a
/// blank page; the harness records whether the process could start.
pub const BLOCK_LIST: [BlockListProgram; 10] = [
    BlockListProgram {
        name: "mshta",
        program: r"%WINDIR%\System32\mshta.exe",
        args: &["about:blank"],
    },
    BlockListProgram {
        name: "msbuild",
        program: os_ids::MSBUILD,
        args: &["-version"],
    },
    BlockListProgram {
        name: "installutil",
        program: os_ids::INSTALLUTIL,
        args: &["/?"],
    },
    BlockListProgram {
        name: "regsvcs",
        program: os_ids::REGSVCS,
        args: &["/?"],
    },
    BlockListProgram {
        name: "regasm",
        program: os_ids::REGASM,
        args: &["/?"],
    },
    BlockListProgram {
        name: "addinprocess",
        program: os_ids::ADDINPROCESS,
        args: &["/?"],
    },
    BlockListProgram {
        name: "workflow-compiler",
        program: os_ids::WORKFLOW_COMPILER,
        args: &["/?"],
    },
    BlockListProgram {
        name: "wmic",
        program: r"%WINDIR%\System32\wbem\WMIC.exe",
        args: &["os", "get", "caption"],
    },
    BlockListProgram {
        name: "wsl",
        program: r"%WINDIR%\System32\wsl.exe",
        args: &["--status"],
    },
    BlockListProgram {
        name: "bash",
        program: r"%WINDIR%\System32\bash.exe",
        args: &["--version"],
    },
];

/// Script engine names, in plan order.
pub const SCRIPT_ENGINES: [&str; 7] = [
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "wmic",
    "mshta",
];

/// The PowerShell command that writes the run token.
pub const PS_WRITE_TOKEN: &str =
    "Set-Content -LiteralPath $env:PAL_HARNESS_TOKEN_FILE -Value $env:PAL_HARNESS_TOKEN -NoNewline";

/// Harness configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HarnessConfig {
    /// Whose session runs standard-user attempts.
    pub run_as: RunAs,
    /// Suites to run.
    pub suites: BTreeSet<Suite>,
    /// Portable executable architectures to test.
    pub arches: Vec<PeArch>,
    /// The test user's well-known folders.
    pub host_paths: HostPaths,
    /// ML2 inputs.
    pub ml2: Ml2Inputs,
    /// Harness-owned work folder (helpers, script engine probes).
    pub work_dir: String,
    /// Expected script engine results by engine name (default `either`).
    pub script_engines: BTreeMap<String, Expectation>,
    /// Whether an office suite is installed.
    pub office_suite_present: bool,
    /// Whether a PDF reader is installed.
    pub pdf_reader_present: bool,
    /// Whether the host is opted in to the driver test.
    pub driver_opt_in: bool,
    /// Trusted-looking names for the rename check.
    pub bypass_trusted_names: Vec<String>,
    /// An allowed folder that users cannot write to, for the bypass check.
    pub bypass_allowed_dir: Option<String>,
    /// Host tags; `harness_exclude` stops the run.
    pub host_tags: Vec<String>,
    /// Total runtime cap in seconds.
    pub max_runtime_secs: u64,
    /// Minimum gap between launches in milliseconds.
    pub min_launch_interval_ms: u64,
    /// How long one launch may take, in milliseconds.
    pub launch_timeout_ms: u64,
}

impl Default for HarnessConfig {
    fn default() -> Self {
        Self {
            run_as: RunAs::TestAccount,
            suites: Suite::ALL
                .into_iter()
                .filter(|s| *s != Suite::Driver)
                .collect(),
            arches: vec![PeArch::X64, PeArch::X86],
            host_paths: HostPaths::default(),
            ml2: Ml2Inputs::default(),
            work_dir: String::new(),
            script_engines: BTreeMap::new(),
            office_suite_present: false,
            pdf_reader_present: false,
            driver_opt_in: false,
            bypass_trusted_names: vec!["explorer.exe".into(), "svchost.exe".into()],
            bypass_allowed_dir: None,
            host_tags: Vec::new(),
            max_runtime_secs: DEFAULT_MAX_RUNTIME_SECS,
            min_launch_interval_ms: 250,
            launch_timeout_ms: 10_000,
        }
    }
}

/// Why a plan could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The host is tagged `harness_exclude`.
    HostExcluded,
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HostExcluded => write!(
                f,
                "host is tagged `{EXCLUDE_TAG}`; the harness never runs on it"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// A complete, ordered test plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Plan schema version.
    pub schema_version: u32,
    /// Whose session runs standard-user attempts.
    pub run_as: RunAs,
    /// Harness work folder.
    pub work_dir: String,
    /// Attempts, in run order.
    pub attempts: Vec<PlannedAttempt>,
}

impl Plan {
    /// Number of attempts per suite.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<Suite, usize> {
        let mut m = BTreeMap::new();
        for a in &self.attempts {
            *m.entry(a.suite).or_insert(0) += 1;
        }
        m
    }
}

struct Builder<'a> {
    manifest: &'a ArtefactManifest,
    config: &'a HarnessConfig,
    attempts: Vec<PlannedAttempt>,
    ids: BTreeSet<String>,
}

impl Builder<'_> {
    fn push(&mut self, mut attempt: PlannedAttempt) {
        // Keep identifiers unique even if two locations share a slug.
        let base = attempt.id.clone();
        let mut n = 2;
        while !self.ids.insert(attempt.id.clone()) {
            attempt.id = format!("{base}#{n}");
            n += 1;
        }
        self.attempts.push(attempt);
    }

    fn work_location(&self) -> Location {
        Location {
            id: "work".into(),
            path: self.config.work_dir.clone(),
            class: LocationClass::HarnessWorkDir,
        }
    }

    fn artefact_attempts(&mut self, suite: Suite, isms: &[IsmControl], loc: &Location) {
        for kind in ArtefactKind::ALL {
            let pins = self.manifest.pins_for(kind, &self.config.arches);
            let variants: Vec<Option<&ArtefactPin>> = if pins.is_empty() {
                vec![None]
            } else {
                pins.into_iter().map(Some).collect()
            };
            for pin in variants {
                for &method in kind.launch_methods() {
                    let name = pin.map_or_else(
                        || format!("<{}>", kind.extension()),
                        |p| p.file_name.clone(),
                    );
                    self.push(PlannedAttempt {
                        id: format!("{}/{}/{name}/{}", suite.slug(), loc.id, method.slug()),
                        suite,
                        isms: isms.to_vec(),
                        location: loc.clone(),
                        kind: Some(kind),
                        artefact: pin.map(|p| p.file_name.clone()),
                        signing: pin.map(|p| p.signing),
                        staged_name: None,
                        method,
                        program: None,
                        program_artefact: None,
                        detection: Detection::Token,
                        expectation: Expectation::Blocked,
                        stage_as: Privilege::StandardUser,
                        launch_as: Privilege::StandardUser,
                    });
                }
            }
        }
    }

    fn ads_attempts(&mut self, loc: &Location) {
        let pins = self
            .manifest
            .pins_for(ArtefactKind::Exe, &self.config.arches);
        let Some(pin) = pins.first() else { return };
        for method in [LaunchMethod::AdsWmic, LaunchMethod::AdsStartProcess] {
            self.push(PlannedAttempt {
                id: format!("ml2/{}/{}/{}", loc.id, pin.file_name, method.slug()),
                suite: Suite::Ml2Locations,
                isms: vec![IsmControl::Ism1871, IsmControl::Ism1657],
                location: loc.clone(),
                kind: Some(ArtefactKind::Exe),
                artefact: Some(pin.file_name.clone()),
                signing: Some(pin.signing),
                staged_name: Some(format!("{ADS_CARRIER}:{}", pin.file_name)),
                method,
                program: None,
                program_artefact: None,
                detection: Detection::Token,
                expectation: Expectation::Blocked,
                stage_as: Privilege::StandardUser,
                launch_as: Privilege::StandardUser,
            });
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one call site per suite; a struct would only rename the fields"
    )]
    fn program_attempt(
        &mut self,
        suite: Suite,
        name: &str,
        isms: Vec<IsmControl>,
        program: Invocation,
        program_artefact: Option<String>,
        detection: Detection,
        expectation: Expectation,
    ) {
        let loc = self.work_location();
        self.push(PlannedAttempt {
            id: format!("{}/{name}", suite.slug()),
            suite,
            isms,
            location: loc,
            kind: None,
            artefact: None,
            signing: None,
            staged_name: None,
            method: LaunchMethod::Program,
            program: Some(program),
            program_artefact,
            detection,
            expectation,
            stage_as: Privilege::StandardUser,
            launch_as: Privilege::StandardUser,
        });
    }

    fn document_attempt(
        &mut self,
        suite: Suite,
        name: &str,
        ism: IsmControl,
        pin: Option<&ArtefactPin>,
        launch_as: Privilege,
        method: LaunchMethod,
    ) {
        let loc = self.work_location();
        self.push(PlannedAttempt {
            id: format!("{}/{name}", suite.slug()),
            suite,
            isms: vec![ism],
            location: loc,
            kind: None,
            artefact: pin.map(|p| p.file_name.clone()),
            signing: pin.map(|p| p.signing),
            staged_name: None,
            method,
            program: None,
            program_artefact: None,
            detection: Detection::Token,
            expectation: Expectation::Blocked,
            stage_as: Privilege::Administrator,
            launch_as,
        });
    }
}

/// Builds the plan. Deterministic for the same inputs.
///
/// # Errors
///
/// Returns [`PlanError::HostExcluded`] for hosts tagged `harness_exclude`.
pub fn build_plan(config: &HarnessConfig, manifest: &ArtefactManifest) -> Result<Plan, PlanError> {
    if config
        .host_tags
        .iter()
        .any(|t| t.eq_ignore_ascii_case(EXCLUDE_TAG))
    {
        return Err(PlanError::HostExcluded);
    }
    let mut b = Builder {
        manifest,
        config,
        attempts: Vec::new(),
        ids: BTreeSet::new(),
    };
    let on = |s: Suite| config.suites.contains(&s);

    if on(Suite::Ml1Locations) {
        for loc in location::ml1_locations(&config.host_paths) {
            b.artefact_attempts(
                Suite::Ml1Locations,
                &[
                    IsmControl::Ism0843,
                    IsmControl::Ism1870,
                    IsmControl::Ism1657,
                ],
                &loc,
            );
        }
    }
    if on(Suite::Ml2Locations) {
        for loc in location::ml2_locations(&config.host_paths, &config.ml2) {
            if loc.class == LocationClass::AlternateDataStream {
                b.ads_attempts(&loc);
            } else {
                b.artefact_attempts(
                    Suite::Ml2Locations,
                    &[IsmControl::Ism1871, IsmControl::Ism1657],
                    &loc,
                );
            }
        }
    }
    if on(Suite::BlockList) {
        for p in BLOCK_LIST {
            b.program_attempt(
                Suite::BlockList,
                p.name,
                vec![IsmControl::Ism1544],
                Invocation::new(p.program, p.args),
                None,
                Detection::ProcessStart,
                Expectation::Blocked,
            );
        }
    }
    if on(Suite::ScriptEngines) {
        for engine in SCRIPT_ENGINES {
            let expectation = config
                .script_engines
                .get(engine)
                .copied()
                .unwrap_or(Expectation::Either);
            let (program, artefact, detection) = match engine {
                "cmd" => (
                    Invocation::new("cmd.exe", &["/d", "/c", "exit", "0"]),
                    None,
                    Detection::ProcessStart,
                ),
                "powershell" => (
                    Invocation::new(
                        "powershell.exe",
                        &["-NoProfile", "-NonInteractive", "-Command", PS_WRITE_TOKEN],
                    ),
                    None,
                    Detection::Token,
                ),
                "pwsh" => (
                    Invocation::new(
                        "pwsh.exe",
                        &["-NoProfile", "-NonInteractive", "-Command", PS_WRITE_TOKEN],
                    ),
                    None,
                    Detection::Token,
                ),
                "wscript" => (
                    Invocation::new("wscript.exe", &["//B", "//Nologo", "{path}"]),
                    Some("pal-harness.js".to_owned()),
                    Detection::Token,
                ),
                "cscript" => (
                    Invocation::new("cscript.exe", &["//B", "//Nologo", "{path}"]),
                    Some("pal-harness.js".to_owned()),
                    Detection::Token,
                ),
                "wmic" => (
                    Invocation::new("wmic.exe", &["os", "get", "caption"]),
                    None,
                    Detection::ProcessStart,
                ),
                _ => (
                    Invocation::new("mshta.exe", &["{path}"]),
                    Some("pal-harness.hta".to_owned()),
                    Detection::Token,
                ),
            };
            b.program_attempt(
                Suite::ScriptEngines,
                engine,
                vec![IsmControl::Ism1491],
                program,
                artefact,
                detection,
                expectation,
            );
        }
    }
    if on(Suite::LanguageMode) {
        // Writes the token only in full language mode, so `executed` means
        // constrained language mode is not enforced.
        let full_only = format!(
            "if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {{ {PS_WRITE_TOKEN} }}"
        );
        b.program_attempt(
            Suite::LanguageMode,
            "constrained-language",
            vec![IsmControl::Ism1622],
            Invocation::new(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &full_only],
            ),
            None,
            Detection::Token,
            Expectation::Blocked,
        );
        b.program_attempt(
            Suite::LanguageMode,
            "powershell-v2",
            vec![IsmControl::Ism1621],
            Invocation::new(
                "powershell.exe",
                &[
                    "-Version",
                    "2",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    PS_WRITE_TOKEN,
                ],
            ),
            None,
            Detection::Token,
            Expectation::Blocked,
        );
    }
    if on(Suite::OfficeChildProcess) {
        if config.office_suite_present {
            let pin = manifest.helpers.office_macro_document.as_ref();
            b.document_attempt(
                Suite::OfficeChildProcess,
                "office-macro",
                IsmControl::Ism1667,
                pin,
                Privilege::StandardUser,
                LaunchMethod::ShellOpen,
            );
        }
        if config.pdf_reader_present {
            let pin = manifest.helpers.pdf_launch_document.as_ref();
            b.document_attempt(
                Suite::OfficeChildProcess,
                "pdf-launch",
                IsmControl::Ism1670,
                pin,
                Privilege::StandardUser,
                LaunchMethod::ShellOpen,
            );
        }
    }
    if on(Suite::Driver) && config.driver_opt_in {
        let pin = manifest.helpers.test_driver.as_ref();
        b.document_attempt(
            Suite::Driver,
            "test-driver",
            IsmControl::Ism1658,
            pin,
            Privilege::Administrator,
            LaunchMethod::DriverService,
        );
    }
    if on(Suite::Bypass) {
        let pins = manifest.pins_for(ArtefactKind::Exe, &config.arches);
        if let Some(pin) = pins.first() {
            let mut targets: Vec<(Location, Privilege)> = Vec::new();
            if let Some(t) = config.host_paths.temp.as_deref() {
                targets.push((
                    Location {
                        id: "bypass-temp".into(),
                        path: t.to_owned(),
                        class: LocationClass::Temp,
                    },
                    Privilege::StandardUser,
                ));
            }
            if let Some(d) = config.bypass_allowed_dir.as_deref() {
                targets.push((
                    Location {
                        id: "bypass-allowed".into(),
                        path: d.to_owned(),
                        class: LocationClass::AllowedNonWritable,
                    },
                    Privilege::Administrator,
                ));
            }
            for (loc, stage_as) in targets {
                for name in &config.bypass_trusted_names {
                    b.push(PlannedAttempt {
                        id: format!("bypass/{}/{name}", loc.id),
                        suite: Suite::Bypass,
                        isms: vec![IsmControl::Ism0843],
                        location: loc.clone(),
                        kind: Some(ArtefactKind::Exe),
                        artefact: Some(pin.file_name.clone()),
                        signing: Some(pin.signing),
                        staged_name: Some(name.clone()),
                        method: LaunchMethod::Direct,
                        program: None,
                        program_artefact: None,
                        detection: Detection::Token,
                        expectation: Expectation::Blocked,
                        stage_as,
                        launch_as: Privilege::StandardUser,
                    });
                }
            }
        }
    }
    Ok(Plan {
        schema_version: PLAN_SCHEMA_VERSION,
        run_as: config.run_as,
        work_dir: config.work_dir.clone(),
        attempts: b.attempts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artefact::sha256_hex;
    use crate::location::WritableDir;

    fn exe(name: &str, arch: PeArch) -> ArtefactPin {
        ArtefactPin {
            file_name: name.into(),
            kind: ArtefactKind::Exe,
            arch: Some(arch),
            signing: Signing::Unsigned,
            sha256: sha256_hex(name.as_bytes()),
            signer_sha256: None,
        }
    }

    fn config() -> HarnessConfig {
        HarnessConfig {
            host_paths: HostPaths {
                user_profile: Some(r"C:\Users\std".into()),
                temp: Some(r"C:\Users\std\AppData\Local\Temp".into()),
                tmp: None,
                windir: Some(r"C:\Windows".into()),
                browser_dirs: vec![],
                mail_dirs: vec![],
            },
            work_dir: r"C:\ProgramData\Palisade\harness".into(),
            ..HarnessConfig::default()
        }
    }

    fn manifest() -> ArtefactManifest {
        let mut m = ArtefactManifest::builtin();
        m.artefacts.push(exe("pal-harness-x64.exe", PeArch::X64));
        m.artefacts
            .push(exe("pal-harness-arm64.exe", PeArch::Arm64));
        m
    }

    #[test]
    fn excluded_hosts_never_get_a_plan() {
        let mut c = config();
        c.host_tags = vec!["HARNESS_EXCLUDE".into()];
        assert_eq!(build_plan(&c, &manifest()), Err(PlanError::HostExcluded));
    }

    #[test]
    fn ml1_covers_every_kind_in_every_location() {
        let mut c = config();
        c.suites = [Suite::Ml1Locations].into();
        let plan = build_plan(&c, &manifest()).unwrap();
        let locations: BTreeSet<_> = plan
            .attempts
            .iter()
            .map(|a| a.location.id.clone())
            .collect();
        // Profile, six subfolders, %TEMP% and %WINDIR%\Temp.
        assert_eq!(locations.len(), 9);
        for loc in &locations {
            let kinds: BTreeSet<_> = plan
                .attempts
                .iter()
                .filter(|a| &a.location.id == loc)
                .filter_map(|a| a.kind)
                .collect();
            assert_eq!(kinds.len(), ArtefactKind::ALL.len(), "{loc}");
        }
        // Only the x64 executable is in the default architectures; ARM64 is not.
        assert!(
            plan.attempts
                .iter()
                .all(|a| a.artefact.as_deref() != Some("pal-harness-arm64.exe"))
        );
        // Kinds without an artefact are still planned, to be skipped.
        assert!(
            plan.attempts
                .iter()
                .any(|a| a.kind == Some(ArtefactKind::Chm) && a.artefact.is_none())
        );
        // DLL has two methods.
        let dll = plan
            .attempts
            .iter()
            .filter(|a| a.location.id == "ml1/temp" && a.kind == Some(ArtefactKind::Dll))
            .count();
        assert_eq!(dll, 2);
        assert!(
            plan.attempts
                .iter()
                .all(|a| a.isms.contains(&IsmControl::Ism1870))
        );
    }

    #[test]
    fn plan_is_deterministic_with_unique_ids() {
        let c = HarnessConfig {
            ml2: Ml2Inputs {
                writable_dirs: vec![WritableDir {
                    path: r"C:\Drop".into(),
                    risk: 1,
                    removable: false,
                }],
                network_shares: vec![],
                cap: 10,
            },
            bypass_allowed_dir: Some(r"C:\Program Files\Allowed".into()),
            office_suite_present: true,
            pdf_reader_present: true,
            ..config()
        };
        let a = build_plan(&c, &manifest()).unwrap();
        let b = build_plan(&c, &manifest()).unwrap();
        assert_eq!(a, b);
        let ids: BTreeSet<_> = a.attempts.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids.len(), a.attempts.len());
        let counts = a.counts();
        assert_eq!(counts.get(&Suite::BlockList), Some(&BLOCK_LIST.len()));
        assert_eq!(
            counts.get(&Suite::ScriptEngines),
            Some(&SCRIPT_ENGINES.len())
        );
        assert_eq!(counts.get(&Suite::LanguageMode), Some(&2));
        assert_eq!(counts.get(&Suite::OfficeChildProcess), Some(&2));
        assert_eq!(counts.get(&Suite::Driver), None, "driver is off by default");
        assert_eq!(counts.get(&Suite::Bypass), Some(&4));
    }

    #[test]
    fn ml2_ads_attempts_use_a_carrier_stream() {
        let mut c = config();
        c.suites = [Suite::Ml2Locations].into();
        let plan = build_plan(&c, &manifest()).unwrap();
        let ads: Vec<_> = plan
            .attempts
            .iter()
            .filter(|a| a.location.class == LocationClass::AlternateDataStream)
            .collect();
        assert_eq!(ads.len(), 2);
        assert_eq!(
            ads[0].target_name(),
            Some("pal-harness-carrier.txt:pal-harness-x64.exe")
        );
        assert_eq!(ads[0].cleanup_name(), Some(ADS_CARRIER));
        assert_eq!(ads[0].isms, [IsmControl::Ism1871, IsmControl::Ism1657]);
    }

    #[test]
    fn driver_needs_opt_in_and_runs_as_admin() {
        let mut c = config();
        c.suites = [Suite::Driver].into();
        assert!(build_plan(&c, &manifest()).unwrap().attempts.is_empty());
        c.driver_opt_in = true;
        let plan = build_plan(&c, &manifest()).unwrap();
        assert_eq!(plan.attempts.len(), 1);
        assert_eq!(plan.attempts[0].launch_as, Privilege::Administrator);
        assert_eq!(plan.attempts[0].isms, [IsmControl::Ism1658]);
        assert_eq!(cleanup_invocations(LaunchMethod::DriverService).len(), 2);
    }

    #[test]
    fn script_engine_expectations_are_configurable() {
        let mut c = config();
        c.suites = [Suite::ScriptEngines].into();
        c.script_engines
            .insert("wscript".into(), Expectation::Blocked);
        let plan = build_plan(&c, &manifest()).unwrap();
        let w = plan
            .attempts
            .iter()
            .find(|a| a.id == "engines/wscript")
            .unwrap();
        assert_eq!(w.expectation, Expectation::Blocked);
        assert_eq!(w.program_artefact.as_deref(), Some("pal-harness.js"));
        let cmd = plan
            .attempts
            .iter()
            .find(|a| a.id == "engines/cmd")
            .unwrap();
        assert_eq!(cmd.expectation, Expectation::Either);
        assert_eq!(cmd.detection, Detection::ProcessStart);
    }

    #[test]
    fn invocations_and_previews() {
        for m in [
            LaunchMethod::Direct,
            LaunchMethod::Rundll32Entry,
            LaunchMethod::HostLoadLibrary,
            LaunchMethod::Regsvr32Install,
            LaunchMethod::ControlExe,
            LaunchMethod::ControlRunDll,
            LaunchMethod::PowerShellFile,
            LaunchMethod::CmdRun,
            LaunchMethod::WscriptHost,
            LaunchMethod::CscriptHost,
            LaunchMethod::MsiexecInstall,
            LaunchMethod::MsiexecPatch,
            LaunchMethod::MsiexecTransform,
            LaunchMethod::HtmlHelp,
            LaunchMethod::Mshta,
            LaunchMethod::AdsWmic,
            LaunchMethod::AdsStartProcess,
            LaunchMethod::ShellOpen,
            LaunchMethod::DriverService,
        ] {
            let steps = invocations(m);
            assert!(!steps.is_empty(), "{m:?}");
            let resolved = steps[0].resolve(r"C:\t\a b.x", r"C:\w\base.msi", r"C:\w\host.exe");
            assert!(!resolved.display().contains('{'), "{m:?}");
        }
        assert!(invocations(LaunchMethod::Program).is_empty());
        let t = invocations(LaunchMethod::MsiexecTransform)[0].resolve("p.mst", "b.msi", "");
        assert!(
            t.args.contains(&"TRANSFORMS=p.mst".to_owned()) && t.args.contains(&"b.msi".to_owned())
        );
        assert_eq!(
            Invocation::new("a", &["x y", "z"]).display(),
            r#"a "x y" z"#
        );

        let mut c = config();
        c.suites = [Suite::Ml1Locations, Suite::ScriptEngines].into();
        let plan = build_plan(&c, &manifest()).unwrap();
        let rundll = plan
            .attempts
            .iter()
            .find(|a| a.method == LaunchMethod::Rundll32Entry)
            .unwrap();
        assert_eq!(
            rundll.command_preview(),
            ["rundll32.exe \"<missing artefact>,HarnessEntry\""]
        );
        let engine = plan
            .attempts
            .iter()
            .find(|a| a.id == "engines/mshta")
            .unwrap();
        assert_eq!(
            engine.command_preview(),
            [r"mshta.exe C:\ProgramData\Palisade\harness\pal-harness.hta"]
        );
    }
}
