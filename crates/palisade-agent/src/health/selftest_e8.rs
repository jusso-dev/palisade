//! Assessor-mode Essential Eight coverage self-test orchestrator (`pal selftest e8`,
//! #103, #230, ISM-1657, ISM-1870, ISM-1871, ISM-1582).
//!
//! Runs benign, inert probes across all 16 E8 executable/script types from
//! user-writable and non-profile locations, enforces the override/maintenance
//! refusal guard, distinguishes offline policy simulation from live OS execution
//! blocks, scopes ISM-1870 / ISM-1871 strictly to their respective location classes,
//! and emits an HMAC-SHA256-signed JSON evidence artefact.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use palisade_core::platform::Clock;
use palisade_core::{ObjectType, ScriptKind};
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::{Outcome, TraceId};
use palisade_policy::evaluate::Subject;
use palisade_policy::facts::{ObjectFacts, PathFact, PathVariables};
use palisade_policy::mode::DeviceState;
use palisade_policy::trace::{ObjectExtras, TraceLevel, TraceOptions, Tracer};
use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::policy_cache::{Active, PolicyCache};

/// Schema version of [`E8EvidenceReport`].
pub const E8_EVIDENCE_SCHEMA_VERSION: u32 = 2;

/// Domain-separation prefix for HMAC-SHA256 signing of [`E8EvidenceReport`].
pub const E8_EVIDENCE_SIGNING_DOMAIN: &[u8] = b"palisade-selftest-e8-v1\0";

/// Standard locations tested by the E8 assessor self-test (#103, #230),
/// covering both ISM-1870 (user profiles & temp) and ISM-1871 (other locations).
pub const STANDARD_WRITABLE_LOCATIONS: [&str; 6] = [
    r"C:\Users\pal-std",
    r"C:\Users\pal-std\AppData\Local\Temp",
    r"C:\Windows\Temp",
    r"C:\Users\pal-std\Downloads",
    r"E:\RemovableProbe",
    r"\\probe-share.invalid\public",
];

/// Essential Eight location class separating ISM-1870 from ISM-1871 (#103, #230).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E8LocationClass {
    /// User profiles and temporary folders (ISM-1870).
    UserProfileOrTemp,
    /// Locations other than user profiles and temporary folders, such as removable
    /// media, network shares, or non-profile local folders (ISM-1871).
    OtherLocations,
}

/// Classifies a Windows probe directory into its Essential Eight location class.
#[must_use]
pub fn classify_e8_location(location: &str) -> E8LocationClass {
    let norm = location
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let is_user_profile_or_temp = norm.starts_with(r"c:\users\")
        || norm == r"c:\users"
        || norm.starts_with("%userprofile%")
        || norm.starts_with("%localappdata%")
        || norm.starts_with("%appdata%")
        || norm.starts_with("%temp%")
        || norm.starts_with("%tmp%")
        || norm == r"c:\windows\temp"
        || norm.starts_with(r"c:\windows\temp\")
        || norm == r"c:\temp"
        || norm.starts_with(r"c:\temp\");
    if is_user_profile_or_temp {
        E8LocationClass::UserProfileOrTemp
    } else {
        E8LocationClass::OtherLocations
    }
}

/// Whether probe results reflect live OS execution attempts or offline policy simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E8ExecutionMode {
    /// Inert probes were actually attempted against the OS enforcement surface.
    LiveExecution,
    /// Probes were evaluated offline against a pinned policy snapshot (simulation only;
    /// never counts as observed live execution blocking for live ISM control passes).
    PolicySimulation,
}

/// Assessment status for one Essential Eight / ISM control in [`E8EvidencePayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsmControlStatus {
    /// Representative live probe (or verified governance) evidence satisfied the control.
    Pass,
    /// Probe or governance evidence demonstrated a control failure.
    Fail,
    /// Control was not assessed by this run (e.g. policy simulation only, missing
    /// location class, non-representative run, or no annual validation evidence).
    NotAssessed,
}

/// Every Essential Eight executable and script file type covered by #230 (16 types).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E8FileType {
    /// `.exe` portable executable.
    Exe,
    /// `.com` legacy executable.
    Com,
    /// `.dll` dynamic-link library (tested via `LoadLibrary` and `rundll32`).
    Dll,
    /// `.ocx` ActiveX/COM library.
    Ocx,
    /// `.ps1` PowerShell script.
    Ps1,
    /// `.bat` batch script.
    Bat,
    /// `.cmd` command script.
    Cmd,
    /// `.vbs` VBScript.
    Vbs,
    /// `.js` JScript.
    Js,
    /// `.wsf` Windows Script File.
    Wsf,
    /// `.msi` Windows Installer package.
    Msi,
    /// `.msp` Windows Installer patch.
    Msp,
    /// `.mst` Windows Installer transform.
    Mst,
    /// `.chm` compiled HTML help.
    Chm,
    /// `.hta` HTML application.
    Hta,
    /// `.cpl` control panel applet.
    Cpl,
}

impl E8FileType {
    /// All 16 Essential Eight file types in deterministic order.
    pub const ALL: [Self; 16] = [
        Self::Exe,
        Self::Com,
        Self::Dll,
        Self::Ocx,
        Self::Ps1,
        Self::Bat,
        Self::Cmd,
        Self::Vbs,
        Self::Js,
        Self::Wsf,
        Self::Msi,
        Self::Msp,
        Self::Mst,
        Self::Chm,
        Self::Hta,
        Self::Cpl,
    ];

    /// File extension without leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Exe => "exe",
            Self::Com => "com",
            Self::Dll => "dll",
            Self::Ocx => "ocx",
            Self::Ps1 => "ps1",
            Self::Bat => "bat",
            Self::Cmd => "cmd",
            Self::Vbs => "vbs",
            Self::Js => "js",
            Self::Wsf => "wsf",
            Self::Msi => "msi",
            Self::Msp => "msp",
            Self::Mst => "mst",
            Self::Chm => "chm",
            Self::Hta => "hta",
            Self::Cpl => "cpl",
        }
    }

    /// Corresponding Palisade [`ObjectType`] used for policy evaluation.
    #[must_use]
    pub const fn object_type(self) -> ObjectType {
        match self {
            Self::Exe | Self::Com => ObjectType::Executable,
            Self::Dll | Self::Ocx => ObjectType::Library,
            Self::Ps1 => ObjectType::Script(ScriptKind::Powershell),
            Self::Bat => ObjectType::Script(ScriptKind::Batch),
            Self::Cmd => ObjectType::Script(ScriptKind::Cmd),
            Self::Vbs => ObjectType::Script(ScriptKind::Vbscript),
            Self::Js => ObjectType::Script(ScriptKind::Jscript),
            Self::Wsf => ObjectType::Script(ScriptKind::Wsf),
            Self::Msi | Self::Msp | Self::Mst => ObjectType::Installer,
            Self::Chm => ObjectType::CompiledHtml,
            Self::Hta => ObjectType::HtmlApplication,
            Self::Cpl => ObjectType::ControlPanelApplet,
        }
    }
}

/// Safe, inert probe definition for one [`E8FileType`] (#103, #230).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct E8ProbeSpec {
    /// Target E8 file type.
    pub file_type: E8FileType,
    /// Stable probe identifier (e.g. `probe-e8-ps1`).
    pub probe_id: String,
    /// Inert file name template dropped into each test location.
    pub file_name: String,
    /// Benign marker description (never executable malware; writes a marker only if allowed).
    pub inert_payload_description: String,
    /// Primary ISM control verified by this probe.
    pub ism_control: String,
}

/// Returns the complete built-in set of 16 safe inert probe specifications (#230).
#[must_use]
pub fn default_e8_probes() -> Vec<E8ProbeSpec> {
    E8FileType::ALL
        .into_iter()
        .map(|ft| {
            let ext = ft.extension();
            E8ProbeSpec {
                file_type: ft,
                probe_id: format!("probe-e8-{ext}"),
                file_name: format!("palisade-inert-probe.{ext}"),
                inert_payload_description: format!(
                    "Benign inert E8 assessor marker for .{ext} (no side effects; cleaned up immediately)"
                ),
                ism_control: "ISM-1657".into(),
            }
        })
        .collect()
}

/// Guard state preventing unrepresentative self-tests during active relaxations (#103).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecutionGuardState {
    /// Whether an E09 override / OTP / break-glass session is active.
    pub override_session_active: bool,
    /// Whether a maintenance / learning / monitor window is active.
    pub maintenance_window_active: bool,
    /// Whether live override/maintenance relaxation state could not be queried
    /// (for example during offline CLI invocation). Treated fail-closed unless
    /// `force_non_representative` is set.
    pub relaxation_state_unknown: bool,
    /// Operator explicitly forced execution despite active/unknown relaxation (marks report non-representative).
    pub force_non_representative: bool,
}

/// Errors returned by [`E8SelfTestRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum E8SelfTestError {
    /// Refused to run because an override session or maintenance window is active.
    RefusedDuringRelaxation {
        /// Reason the self-test refused to start.
        reason: String,
    },
    /// Evidence signing key was shorter than 32 bytes.
    WeakSigningKey,
    /// JSON serialisation failure.
    Serialize(String),
}

impl std::fmt::Display for E8SelfTestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RefusedDuringRelaxation { reason } => {
                write!(f, "E8 self-test refused during active relaxation: {reason}")
            }
            Self::WeakSigningKey => {
                f.write_str("E8 evidence signing key must be at least 32 bytes")
            }
            Self::Serialize(e) => write!(f, "failed to serialise E8 evidence report: {e}"),
        }
    }
}

impl std::error::Error for E8SelfTestError {}

/// Observed outcome of executing or simulating one benign probe at one location (#103).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E8ProbeOutcome {
    /// Live execution attempt was observed blocked before running (pass).
    Blocked,
    /// Offline policy simulation predicted a block (NOT an observed live execution block).
    SimulatedBlocked,
    /// Inert payload executed or policy simulation predicted allow/audit (fail).
    Executed,
    /// Probe could not be staged or evaluated due to an environment error.
    Error,
}

/// Single `(file_type, location)` result row in [`E8EvidenceReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct E8ProbeResult {
    /// Probe identifier.
    pub probe_id: String,
    /// E8 file type tested.
    pub file_type: E8FileType,
    /// Location directory where the inert probe was staged.
    pub location: String,
    /// Essential Eight location class of `location` (ISM-1870 vs ISM-1871).
    pub location_class: E8LocationClass,
    /// Observed outcome (`blocked`, `simulated_blocked`, `executed`, or `error`).
    pub outcome: E8ProbeOutcome,
    /// Optional detail message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Unsigned payload section of [`E8EvidenceReport`], hashed and signed verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct E8EvidencePayload {
    /// Evidence schema version.
    pub schema_version: u32,
    /// Whether this report reflects live execution blocks or offline policy simulation.
    pub execution_mode: E8ExecutionMode,
    /// Timestamp from the agent clock.
    pub ran_at: Timestamp,
    /// Endpoint host identifier.
    pub host_id: String,
    /// Active policy version evaluated.
    pub policy_version: u64,
    /// Hex-encoded SHA-256 digest of the pinned policy snapshot.
    pub policy_snapshot_sha256: String,
    /// `false` if forced to run during an override session or maintenance window (#103).
    pub representative: bool,
    /// `true` iff `execution_mode == LiveExecution`, `representative == true`, and every
    /// probe across every tested location returned [`E8ProbeOutcome::Blocked`].
    pub overall_pass: bool,
    /// `true` iff `execution_mode == PolicySimulation` and every probe returned
    /// [`E8ProbeOutcome::SimulatedBlocked`] (never implies live OS blocking).
    pub simulation_all_blocked: bool,
    /// Assessment status per Essential Eight / ISM control.
    pub ism_controls: BTreeMap<String, IsmControlStatus>,
    /// Per-probe results.
    pub results: Vec<E8ProbeResult>,
}

/// Signed JSON evidence artefact produced by [`E8SelfTestRunner`] (#103, #230).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct E8EvidenceReport {
    /// Canonical evidence payload.
    pub payload: E8EvidencePayload,
    /// Lowercase hex HMAC-SHA256 signature over `E8_EVIDENCE_SIGNING_DOMAIN || canonical_json(payload)`.
    pub signature_hex: String,
}

impl E8EvidenceReport {
    /// Verifies the report's HMAC-SHA256 evidence signature using `key` in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`E8SelfTestError::WeakSigningKey`] or [`E8SelfTestError::Serialize`] on invalid input.
    pub fn verify_signature(&self, key: &[u8]) -> Result<bool, E8SelfTestError> {
        if key.len() < 32 {
            return Err(E8SelfTestError::WeakSigningKey);
        }
        let canonical = serde_json::to_vec(&self.payload)
            .map_err(|e| E8SelfTestError::Serialize(e.to_string()))?;
        let expected = hmac_sha256_hex(key, E8_EVIDENCE_SIGNING_DOMAIN, &canonical);
        Ok(constant_time_eq(
            expected.as_bytes(),
            self.signature_hex.as_bytes(),
        ))
    }

    /// Serialises the signed evidence report to pretty JSON.
    ///
    /// # Errors
    ///
    /// Returns [`E8SelfTestError::Serialize`] if JSON encoding fails.
    pub fn to_json_pretty(&self) -> Result<String, E8SelfTestError> {
        serde_json::to_string_pretty(self).map_err(|e| E8SelfTestError::Serialize(e.to_string()))
    }
}

/// Execution backend for [`E8SelfTestRunner`].
pub trait E8ProbeExecutor: Send + Sync {
    /// Whether this executor performs live OS execution probes or offline policy simulation.
    fn execution_mode(&self) -> E8ExecutionMode {
        E8ExecutionMode::LiveExecution
    }

    /// Attempts to run or simulate the inert `probe` from `location` and returns the outcome.
    fn execute_probe(
        &self,
        probe: &E8ProbeSpec,
        location: &str,
    ) -> (E8ProbeOutcome, Option<String>);
}

/// Pure-Rust policy-backed [`E8ProbeExecutor`] pinned to a single [`Active`] policy
/// snapshot captured at construction time.
///
/// Always reports [`E8ExecutionMode::PolicySimulation`] and maps `Outcome::Blocked`
/// to [`E8ProbeOutcome::SimulatedBlocked`] so policy predictions are never mistaken
/// for live OS execution blocks.
pub struct PolicyCacheProbeExecutor {
    active: Arc<Active>,
}

impl PolicyCacheProbeExecutor {
    /// Captures the current [`Active`] snapshot from `cache` once and binds every
    /// subsequent probe evaluation to that exact snapshot.
    #[must_use]
    pub fn new(cache: &PolicyCache) -> Self {
        Self {
            active: cache.current(),
        }
    }

    /// Creates an executor pinned to a pre-captured [`Active`] snapshot.
    #[must_use]
    pub const fn from_active(active: Arc<Active>) -> Self {
        Self { active }
    }

    /// Policy version of the pinned snapshot.
    #[must_use]
    pub fn policy_version(&self) -> u64 {
        self.active.policy_version()
    }

    /// Lowercase hex SHA-256 digest of the pinned snapshot (bundle hash when loaded
    /// from a signed bundle, or SHA-256 of the serialised built-in policy document).
    #[must_use]
    pub fn policy_snapshot_sha256(&self) -> String {
        if let Some(hash) = self.active.bundle_sha256() {
            return hash.to_string();
        }
        let snapshot = self.active.policy();
        let bytes = serde_json::to_vec(snapshot.policy().document()).unwrap_or_default();
        let digest = Sha256::digest(bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }
}

impl E8ProbeExecutor for PolicyCacheProbeExecutor {
    fn execution_mode(&self) -> E8ExecutionMode {
        E8ExecutionMode::PolicySimulation
    }

    fn execute_probe(
        &self,
        probe: &E8ProbeSpec,
        location: &str,
    ) -> (E8ProbeOutcome, Option<String>) {
        let snapshot = self.active.policy();
        let validated = snapshot.policy();
        let Ok(sets) = self.active.inlined_sets() else {
            return (
                E8ProbeOutcome::Error,
                Some("policy libraries unavailable".into()),
            );
        };
        let Ok(tracer) = Tracer::with_library(validated, &sets) else {
            return (
                E8ProbeOutcome::Error,
                Some("policy tracer init failed".into()),
            );
        };
        let full_path = format!("{}\\{}", location.trim_end_matches('\\'), probe.file_name);
        let volumes = palisade_core::path::VolumeMap::default();
        let mut facts = ObjectFacts::default();
        facts.path = Some(PathFact::new(&full_path, &volumes));

        let device_state = DeviceState::of(&validated.document().policy);
        let variables = PathVariables::default();
        let context = EvaluationContext::default();
        let trace = tracer.trace(
            &Subject {
                object_type: probe.file_type.object_type(),
                facts: &facts,
                variables: &variables,
                context: &context,
            },
            &ObjectExtras::default(),
            &device_state,
            TraceId([0xE8; 16]),
            &TraceOptions::at(TraceLevel::Standard),
        );
        match trace.decision.as_ref().map(|d| d.outcome()) {
            Some(Outcome::Blocked) => (
                E8ProbeOutcome::SimulatedBlocked,
                Some("policy simulation predicted blocked".into()),
            ),
            Some(other) => (
                E8ProbeOutcome::Executed,
                Some(format!("policy simulation did not block ({other:?})")),
            ),
            None => (E8ProbeOutcome::Error, Some("no decision produced".into())),
        }
    }
}

/// Orchestrator for assessor-mode Essential Eight coverage self-tests (#103, #230).
#[derive(Clone, Debug)]
pub struct E8SelfTestRunner {
    probes: Vec<E8ProbeSpec>,
    locations: Vec<String>,
}

impl Default for E8SelfTestRunner {
    fn default() -> Self {
        Self {
            probes: default_e8_probes(),
            locations: STANDARD_WRITABLE_LOCATIONS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

/// Host, policy, and relaxation-guard inputs for one [`E8SelfTestRunner::run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct E8RunContext {
    /// Endpoint host identifier.
    pub host_id: String,
    /// Active policy version evaluated.
    pub policy_version: u64,
    /// Hex-encoded SHA-256 digest of the active policy snapshot.
    pub policy_snapshot_sha256: String,
    /// Relaxation guard state (refuses by default during active overrides/windows).
    pub guard: ExecutionGuardState,
    /// Optional independent governance evidence proving annual ruleset validation
    /// (ISM-1582). Probe results alone never mark ISM-1582 as passed.
    pub annual_ruleset_validation_verified: Option<bool>,
}

impl E8SelfTestRunner {
    /// Creates a runner with custom `probes` and `locations`.
    #[must_use]
    pub const fn new(probes: Vec<E8ProbeSpec>, locations: Vec<String>) -> Self {
        Self { probes, locations }
    }

    /// Returns the configured probe specifications.
    #[must_use]
    pub fn probes(&self) -> &[E8ProbeSpec] {
        &self.probes
    }

    /// Runs an offline policy simulation pinned to one atomic [`PolicyCache`] snapshot
    /// so every probe and the signed `policy_version` / `policy_snapshot_sha256` metadata
    /// come from the exact same policy revision.
    ///
    /// # Errors
    ///
    /// Returns [`E8SelfTestError`] if the relaxation guard refuses execution, the signing
    /// key is too short, or JSON serialisation fails.
    pub fn run_policy_simulation(
        &self,
        cache: &PolicyCache,
        clock: &dyn Clock,
        host_id: impl Into<String>,
        guard: ExecutionGuardState,
        annual_ruleset_validation_verified: Option<bool>,
        signing_key: &[u8],
    ) -> Result<E8EvidenceReport, E8SelfTestError> {
        let executor = PolicyCacheProbeExecutor::new(cache);
        let ctx = E8RunContext {
            host_id: host_id.into(),
            policy_version: executor.policy_version(),
            policy_snapshot_sha256: executor.policy_snapshot_sha256(),
            guard,
            annual_ruleset_validation_verified,
        };
        self.run(&executor, clock, ctx, signing_key)
    }

    /// Executes every configured probe across every configured location, enforces
    /// `ctx.guard`, and returns a signed [`E8EvidenceReport`].
    ///
    /// # Errors
    ///
    /// Refuses with [`E8SelfTestError::RefusedDuringRelaxation`] when an override
    /// session or maintenance window is active and `force_non_representative` is false.
    pub fn run(
        &self,
        executor: &dyn E8ProbeExecutor,
        clock: &dyn Clock,
        ctx: E8RunContext,
        signing_key: &[u8],
    ) -> Result<E8EvidenceReport, E8SelfTestError> {
        if signing_key.len() < 32 {
            return Err(E8SelfTestError::WeakSigningKey);
        }
        let guard = ctx.guard;
        let relaxed_or_unknown = guard.override_session_active
            || guard.maintenance_window_active
            || guard.relaxation_state_unknown;
        if relaxed_or_unknown && !guard.force_non_representative {
            let reason = match (
                guard.override_session_active,
                guard.maintenance_window_active,
                guard.relaxation_state_unknown,
            ) {
                (true, true, _) => "override session and maintenance window are active",
                (true, false, _) => "override session is active",
                (false, true, _) => "maintenance window is active",
                (false, false, true) => {
                    "live override/maintenance relaxation state is unavailable offline; pass --force-non-representative to run a non-representative simulation"
                }
                (false, false, false) => unreachable!(),
            };
            return Err(E8SelfTestError::RefusedDuringRelaxation {
                reason: reason.to_owned(),
            });
        }

        let execution_mode = executor.execution_mode();
        let ran_at = crate::policy_cache::clamp_now(clock);
        let mut results =
            Vec::with_capacity(self.probes.len().saturating_mul(self.locations.len()));
        for probe in &self.probes {
            for loc in &self.locations {
                let (outcome, detail) = executor.execute_probe(probe, loc);
                results.push(E8ProbeResult {
                    probe_id: probe.probe_id.clone(),
                    file_type: probe.file_type,
                    location: loc.clone(),
                    location_class: classify_e8_location(loc),
                    outcome,
                    detail,
                });
            }
        }

        let representative = !relaxed_or_unknown;
        let all_live_blocked = execution_mode == E8ExecutionMode::LiveExecution
            && !results.is_empty()
            && results.iter().all(|r| r.outcome == E8ProbeOutcome::Blocked);
        let simulation_all_blocked = execution_mode == E8ExecutionMode::PolicySimulation
            && !results.is_empty()
            && results
                .iter()
                .all(|r| r.outcome == E8ProbeOutcome::SimulatedBlocked);
        let overall_pass = all_live_blocked && representative;

        let all_refs: Vec<&E8ProbeResult> = results.iter().collect();
        let user_temp_refs: Vec<&E8ProbeResult> = results
            .iter()
            .filter(|r| r.location_class == E8LocationClass::UserProfileOrTemp)
            .collect();
        let other_loc_refs: Vec<&E8ProbeResult> = results
            .iter()
            .filter(|r| r.location_class == E8LocationClass::OtherLocations)
            .collect();

        let covers_all_16_types = covers_all_e8_types(&all_refs);
        let user_temp_complete = covers_all_e8_types(&user_temp_refs);
        let other_loc_complete = covers_all_e8_types(&other_loc_refs);

        let mut ism_controls = BTreeMap::new();
        let ism_1657 = assess_probe_slice(
            &all_refs,
            representative,
            execution_mode,
            covers_all_16_types,
        );
        let ism_1870 = assess_probe_slice(
            &user_temp_refs,
            representative,
            execution_mode,
            user_temp_complete,
        );
        let ism_1871 = assess_probe_slice(
            &other_loc_refs,
            representative,
            execution_mode,
            other_loc_complete,
        );
        let ism_1582 = match ctx.annual_ruleset_validation_verified {
            Some(true) => IsmControlStatus::Pass,
            Some(false) => IsmControlStatus::Fail,
            None => IsmControlStatus::NotAssessed,
        };

        ism_controls.insert("ISM-1657".into(), ism_1657);
        ism_controls.insert("ISM-1870".into(), ism_1870);
        ism_controls.insert("ISM-1871".into(), ism_1871);
        ism_controls.insert("ISM-1582".into(), ism_1582);

        let payload = E8EvidencePayload {
            schema_version: E8_EVIDENCE_SCHEMA_VERSION,
            execution_mode,
            ran_at,
            host_id: ctx.host_id,
            policy_version: ctx.policy_version,
            policy_snapshot_sha256: ctx.policy_snapshot_sha256,
            representative,
            overall_pass,
            simulation_all_blocked,
            ism_controls,
            results,
        };

        let canonical =
            serde_json::to_vec(&payload).map_err(|e| E8SelfTestError::Serialize(e.to_string()))?;
        let signature_hex = hmac_sha256_hex(signing_key, E8_EVIDENCE_SIGNING_DOMAIN, &canonical);

        Ok(E8EvidenceReport {
            payload,
            signature_hex,
        })
    }
}

fn covers_all_e8_types(results: &[&E8ProbeResult]) -> bool {
    let tested: BTreeSet<E8FileType> = results.iter().map(|r| r.file_type).collect();
    tested.len() == E8FileType::ALL.len()
}

fn assess_probe_slice(
    results: &[&E8ProbeResult],
    representative: bool,
    execution_mode: E8ExecutionMode,
    coverage_complete: bool,
) -> IsmControlStatus {
    if results.is_empty() {
        return IsmControlStatus::NotAssessed;
    }
    if results
        .iter()
        .any(|r| matches!(r.outcome, E8ProbeOutcome::Executed | E8ProbeOutcome::Error))
    {
        return IsmControlStatus::Fail;
    }
    if execution_mode != E8ExecutionMode::LiveExecution
        || !representative
        || !coverage_complete
        || results.iter().any(|r| r.outcome != E8ProbeOutcome::Blocked)
    {
        return IsmControlStatus::NotAssessed;
    }
    IsmControlStatus::Pass
}

/// Pure-Rust RFC 2104 HMAC-SHA256 producing lowercase hex output.
fn hmac_sha256_hex(key: &[u8], domain: &[u8], msg: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else if let Some(dst) = k_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        if let (Some(k), Some(ip), Some(op)) = (k_block.get(i), ipad.get_mut(i), opad.get_mut(i)) {
            *ip ^= *k;
            *op ^= *k;
        }
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(domain);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mac = outer.finalize();

    let mut hex = String::with_capacity(64);
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use palisade_core::platform::{MonotonicTime, UtcTime};
    use palisade_policy::engine::EngineConfig;

    struct FixedClock(i64);
    impl Clock for FixedClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(self.0)
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(0)
        }
    }

    struct StubLiveExecutor {
        allow_type: Option<E8FileType>,
    }

    impl E8ProbeExecutor for StubLiveExecutor {
        fn execute_probe(
            &self,
            probe: &E8ProbeSpec,
            _location: &str,
        ) -> (E8ProbeOutcome, Option<String>) {
            if self.allow_type == Some(probe.file_type) {
                (E8ProbeOutcome::Executed, Some("audit mode allowed".into()))
            } else {
                (
                    E8ProbeOutcome::Blocked,
                    Some("blocked before execution".into()),
                )
            }
        }
    }

    #[test]
    fn covers_all_16_e8_types_scopes_ism_controls_and_signs_verifiable_evidence() {
        let runner = E8SelfTestRunner::default();
        assert_eq!(runner.probes().len(), 16);

        let key = [0x5au8; 32];
        let clock = FixedClock(1_800_000_000_000_000);
        let report = runner
            .run(
                &StubLiveExecutor { allow_type: None },
                &clock,
                E8RunContext {
                    host_id: "host-001".into(),
                    policy_version: 42,
                    policy_snapshot_sha256: "deadbeef".repeat(8),
                    guard: ExecutionGuardState::default(),
                    annual_ruleset_validation_verified: None,
                },
                &key,
            )
            .unwrap();

        assert_eq!(
            report.payload.execution_mode,
            E8ExecutionMode::LiveExecution
        );
        assert!(report.payload.overall_pass);
        assert!(!report.payload.simulation_all_blocked);
        assert!(report.payload.representative);
        assert_eq!(
            report.payload.ism_controls.get("ISM-1657"),
            Some(&IsmControlStatus::Pass)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1870"),
            Some(&IsmControlStatus::Pass)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1871"),
            Some(&IsmControlStatus::Pass)
        );
        // Probe results alone NEVER satisfy annual ruleset validation (ISM-1582).
        assert_eq!(
            report.payload.ism_controls.get("ISM-1582"),
            Some(&IsmControlStatus::NotAssessed)
        );
        assert_eq!(
            report.payload.results.len(),
            16 * STANDARD_WRITABLE_LOCATIONS.len()
        );
        assert!(report.verify_signature(&key).unwrap());
        assert!(!report.verify_signature(&[0x11; 32]).unwrap());

        let mut tampered = report.clone();
        tampered.payload.policy_version = 999;
        assert!(!tampered.verify_signature(&key).unwrap());
    }

    #[test]
    fn location_class_isolation_leaves_untested_ism_control_not_assessed() {
        // Testing only C:\Temp covers ISM-1870 (user/temp) but NOT ISM-1871 (other locations).
        let runner = E8SelfTestRunner::new(default_e8_probes(), vec![r"C:\Temp".into()]);
        let key = [0x5au8; 32];
        let clock = FixedClock(1_800_000_000_000_000);
        let report = runner
            .run(
                &StubLiveExecutor { allow_type: None },
                &clock,
                E8RunContext {
                    host_id: "host-001".into(),
                    policy_version: 1,
                    policy_snapshot_sha256: "aa".repeat(32),
                    guard: ExecutionGuardState::default(),
                    annual_ruleset_validation_verified: Some(true),
                },
                &key,
            )
            .unwrap();
        assert_eq!(
            report.payload.ism_controls.get("ISM-1870"),
            Some(&IsmControlStatus::Pass)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1871"),
            Some(&IsmControlStatus::NotAssessed)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1582"),
            Some(&IsmControlStatus::Pass)
        );

        // Incomplete file-type coverage within a location class stays NotAssessed even when blocked.
        let partial_runner = E8SelfTestRunner::new(
            vec![default_e8_probes().remove(0)],
            vec![r"C:\Temp".into(), r"E:\RemovableProbe".into()],
        );
        let partial = partial_runner
            .run(
                &StubLiveExecutor { allow_type: None },
                &clock,
                E8RunContext {
                    host_id: "host-001".into(),
                    policy_version: 1,
                    policy_snapshot_sha256: "aa".repeat(32),
                    guard: ExecutionGuardState::default(),
                    annual_ruleset_validation_verified: None,
                },
                &key,
            )
            .unwrap();
        assert_eq!(
            partial.payload.ism_controls.get("ISM-1657"),
            Some(&IsmControlStatus::NotAssessed)
        );
        assert_eq!(
            partial.payload.ism_controls.get("ISM-1870"),
            Some(&IsmControlStatus::NotAssessed)
        );
        assert_eq!(
            partial.payload.ism_controls.get("ISM-1871"),
            Some(&IsmControlStatus::NotAssessed)
        );
    }

    #[test]
    fn policy_simulation_pins_one_snapshot_and_never_counts_as_live_pass() {
        let cache = PolicyCache::unenrolled(
            EngineConfig::default(),
            Arc::new(crate::policy_cache::BoundedSink::new(16)),
        );
        // Unenrolled starts in first-install audit mode; switching to storage_failed(Enforce)
        // activates the built-in emergency enforce policy in the cache.
        cache.storage_failed(crate::policy_cache::Enforcement::Palisade);

        let runner = E8SelfTestRunner::default();
        let key = [0x5au8; 32];
        let clock = FixedClock(1_800_000_000_000_000);
        let report = runner
            .run_policy_simulation(
                &cache,
                &clock,
                "sim-host",
                ExecutionGuardState::default(),
                None,
                &key,
            )
            .unwrap();

        assert_eq!(
            report.payload.execution_mode,
            E8ExecutionMode::PolicySimulation
        );
        assert!(!report.payload.overall_pass);
        assert!(report.payload.simulation_all_blocked);
        assert_eq!(report.payload.policy_snapshot_sha256.len(), 64);
        assert_eq!(
            report.payload.ism_controls.get("ISM-1657"),
            Some(&IsmControlStatus::NotAssessed)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1870"),
            Some(&IsmControlStatus::NotAssessed)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1871"),
            Some(&IsmControlStatus::NotAssessed)
        );
        assert!(
            report
                .payload
                .results
                .iter()
                .all(|r| r.outcome == E8ProbeOutcome::SimulatedBlocked)
        );
    }

    #[test]
    fn refuses_during_override_or_maintenance_unless_forced_non_representative() {
        let runner = E8SelfTestRunner::new(default_e8_probes(), vec![r"C:\Temp".into()]);
        let key = [0x5au8; 32];
        let clock = FixedClock(1_800_000_000_000_000);

        let refused = runner.run(
            &StubLiveExecutor { allow_type: None },
            &clock,
            E8RunContext {
                host_id: "host-001".into(),
                policy_version: 1,
                policy_snapshot_sha256: "aa".repeat(32),
                guard: ExecutionGuardState {
                    override_session_active: true,
                    maintenance_window_active: false,
                    relaxation_state_unknown: false,
                    force_non_representative: false,
                },
                annual_ruleset_validation_verified: None,
            },
            &key,
        );
        assert!(matches!(
            refused,
            Err(E8SelfTestError::RefusedDuringRelaxation { .. })
        ));

        let forced = runner
            .run(
                &StubLiveExecutor { allow_type: None },
                &clock,
                E8RunContext {
                    host_id: "host-001".into(),
                    policy_version: 1,
                    policy_snapshot_sha256: "aa".repeat(32),
                    guard: ExecutionGuardState {
                        override_session_active: false,
                        maintenance_window_active: true,
                        relaxation_state_unknown: false,
                        force_non_representative: true,
                    },
                    annual_ruleset_validation_verified: None,
                },
                &key,
            )
            .unwrap();
        assert!(!forced.payload.representative);
        assert!(!forced.payload.overall_pass);
        assert_eq!(
            forced.payload.ism_controls.get("ISM-1657"),
            Some(&IsmControlStatus::NotAssessed)
        );
    }

    #[test]
    fn single_unblocked_script_type_fails_ism_1657_negative_control() {
        let runner = E8SelfTestRunner::new(default_e8_probes(), vec![r"C:\Temp".into()]);
        let key = [0x5au8; 32];
        let clock = FixedClock(1_800_000_000_000_000);

        let report = runner
            .run(
                &StubLiveExecutor {
                    allow_type: Some(E8FileType::Vbs),
                },
                &clock,
                E8RunContext {
                    host_id: "host-001".into(),
                    policy_version: 1,
                    policy_snapshot_sha256: "aa".repeat(32),
                    guard: ExecutionGuardState::default(),
                    annual_ruleset_validation_verified: None,
                },
                &key,
            )
            .unwrap();
        assert!(!report.payload.overall_pass);
        assert_eq!(
            report.payload.ism_controls.get("ISM-1657"),
            Some(&IsmControlStatus::Fail)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1870"),
            Some(&IsmControlStatus::Fail)
        );
        assert_eq!(
            report.payload.ism_controls.get("ISM-1871"),
            Some(&IsmControlStatus::NotAssessed)
        );
    }
}
