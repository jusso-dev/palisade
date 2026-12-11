//! Policy tests & simulation against an event corpus (#192).
//!
//! Provides:
//! - [`test_suite`]: `*.palisade-test.yaml` (`kind: PolicyTest`) declarative
//!   policy-as-code test suite parser, `pal fileinfo --json` fixture loader,
//!   table-driven `matrix:` expansion, rule coverage reporting, JUnit XML &
//!   JSON output, and exit code [`EXIT_TEST_FAILURE`] (`12`).
//! - [`corpus`]: pure-Rust streaming parsers for Palisade native NDJSON,
//!   OS-native CodeIntegrity Operational XML (`3076`/`3077`/`3089`/`3033`/
//!   `3034`/`8028`/`8029`), OS-native legacy rule-collection XML
//!   (`8001`–`8040`), mapped CSV (marking missing fields as
//!   [`FactValue::Unknown`]), synthetic inventory corpus generation, and
//!   `(host, file, user, parent)` deduplication preserving execution counts.
//! - [`simulate`]: deterministic single-policy replay and baseline-vs-candidate
//!   impact diffing with strict [`simulate::SimVerdict::Indeterminate`] tracking (never
//!   treated as allowed) and CI impact gates (exit code
//!   [`EXIT_THRESHOLD_EXCEEDED`] = `14`).
//! - [`report`]: formatters for human text, JSON, Markdown PR diff comments,
//!   RFC 4180 CSV of changed events, and self-contained HTML summary reports.

#![forbid(unsafe_code)]

pub mod corpus;
pub mod report;
pub mod simulate;
pub mod test_suite;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use palisade_core::path::VolumeMap;
use serde::{Deserialize, Serialize};

use crate::context::{
    DeviceContext, EvaluationContext, IntegrityLevel, ProcessAncestor, ProcessContext,
    SessionContext, SessionType, TimeContext, UserContext, Weekday, parse_time_of_day,
};
use crate::decision::{Decision, Outcome, TraceId};
use crate::facts::{
    ObjectFacts, PathFact, PathVariable, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use crate::lifecycle::RuleClock;
use crate::mode::{Connectivity, DeviceState, SessionKind};
use crate::model::{Field, LocationClass, Mode, ObjectType, OriginClass, ScriptKind, Timestamp};
use crate::scope::TrustedTime;
use crate::unknown::VolumeKind;

/// Exit code when every policy test or simulation gate passes.
pub const EXIT_OK: i32 = 0;

/// Exit code when one or more policy test cases fail (#192).
pub const EXIT_TEST_FAILURE: i32 = 12;

/// Exit code when a simulation CI impact threshold is exceeded (#192).
pub const EXIT_THRESHOLD_EXCEEDED: i32 = 14;

/// A corpus or test input fact whose value may be known or explicitly unknown.
///
/// Missing fields from partial telemetry (for example unmapped CSV columns or
/// event formats lacking signature metadata) are represented as [`Self::Unknown`]
/// so the simulator evaluates dependent rules under three-valued logic and
/// reports [`simulate::SimVerdict::Indeterminate`] instead of guessing.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum FactValue<T> {
    /// The fact was observed and has a concrete value.
    Known(T),
    /// The fact was absent or could not be determined from the input source.
    #[default]
    Unknown,
}

impl<T> FactValue<T> {
    /// Returns the inner value reference when [`Self::Known`].
    #[must_use]
    pub const fn as_known(&self) -> Option<&T> {
        match self {
            Self::Known(v) => Some(v),
            Self::Unknown => None,
        }
    }

    /// Returns `true` when [`Self::Unknown`].
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// Converts an `Option<T>` into [`Self::Known`] or [`Self::Unknown`].
    #[must_use]
    pub fn from_option(opt: Option<T>) -> Self {
        match opt {
            Some(v) => Self::Known(v),
            None => Self::Unknown,
        }
    }
}

impl FactValue<String> {
    /// Returns the non-empty trimmed string value when known.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        self.as_known()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    /// Converts a non-empty string into [`Self::Known`], or empty into [`Self::Unknown`].
    #[must_use]
    pub fn from_non_empty(raw: Option<&str>) -> Self {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Self::Known(s.to_owned()),
            None => Self::Unknown,
        }
    }
}

/// Parses an event or object type name (canonical or common alias) into [`ObjectType`].
///
/// # Errors
///
/// Returns a descriptive error string when `raw` does not match a known type.
pub fn parse_event_type(raw: &str) -> Result<ObjectType, String> {
    let key = raw.trim().to_ascii_lowercase();
    match key.as_str() {
        "executable" | "exe" | "process" | "pe" => Ok(ObjectType::Executable),
        "library" | "dll" | "module" => Ok(ObjectType::Library),
        "driver" | "sys" => Ok(ObjectType::Driver),
        "installer" | "msi" | "msp" | "mst" | "msu" => Ok(ObjectType::Installer),
        "compiled_html" | "chm" => Ok(ObjectType::CompiledHtml),
        "html_application" | "hta" => Ok(ObjectType::HtmlApplication),
        "control_panel_applet" | "cpl" => Ok(ObjectType::ControlPanelApplet),
        "packaged_app" | "appx" | "msix" => Ok(ObjectType::PackagedApp),
        "command" | "cmd_line" => Ok(ObjectType::Command),
        "com_object" | "com" => Ok(ObjectType::ComObject),
        "script" | "script:powershell" | "powershell" | "ps1" | "psm1" | "psd1" => {
            Ok(ObjectType::Script(ScriptKind::Powershell))
        }
        "script:batch" | "batch" | "bat" => Ok(ObjectType::Script(ScriptKind::Batch)),
        "script:cmd" | "cmd" => Ok(ObjectType::Script(ScriptKind::Cmd)),
        "script:vbscript" | "vbscript" | "vbs" => Ok(ObjectType::Script(ScriptKind::Vbscript)),
        "script:jscript" | "jscript" | "js" => Ok(ObjectType::Script(ScriptKind::Jscript)),
        "script:python" | "python" | "py" => Ok(ObjectType::Script(ScriptKind::Python)),
        _ => serde_json::from_value::<ObjectType>(serde_json::Value::String(key))
            .map_err(|_| format!("unknown event_type: {raw:?}")),
    }
}

/// Infers an [`ObjectType`] from a file path extension when no explicit type is given.
#[must_use]
pub fn infer_object_type_from_path(path: &str) -> ObjectType {
    let lower = path.trim().to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "dll" | "ocx" | "pyd" => ObjectType::Library,
        "sys" => ObjectType::Driver,
        "msi" | "msp" | "mst" | "msu" => ObjectType::Installer,
        "ps1" | "psm1" | "psd1" => ObjectType::Script(ScriptKind::Powershell),
        "bat" => ObjectType::Script(ScriptKind::Batch),
        "cmd" => ObjectType::Script(ScriptKind::Cmd),
        "vbs" | "vbe" => ObjectType::Script(ScriptKind::Vbscript),
        "js" | "jse" => ObjectType::Script(ScriptKind::Jscript),
        "py" | "pyw" => ObjectType::Script(ScriptKind::Python),
        "hta" => ObjectType::HtmlApplication,
        "chm" => ObjectType::CompiledHtml,
        "cpl" => ObjectType::ControlPanelApplet,
        "appx" | "msix" => ObjectType::PackagedApp,
        _ => ObjectType::Executable,
    }
}

/// Parses a signer status string into [`SignerStatus`].
///
/// # Errors
///
/// Returns an error message when `raw` is not a recognised signer status.
pub fn parse_signer_status(raw: &str) -> Result<SignerStatus, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "valid" | "trusted" => Ok(SignerStatus::Valid),
        "valid_expired_timestamped" | "timestamped" => Ok(SignerStatus::ValidExpiredTimestamped),
        "catalog_signed" | "catalog" => Ok(SignerStatus::CatalogSigned),
        "expired" => Ok(SignerStatus::Expired),
        "revoked" => Ok(SignerStatus::Revoked),
        "untrusted_root" | "untrusted" => Ok(SignerStatus::UntrustedRoot),
        "digest_mismatch" | "tampered" => Ok(SignerStatus::DigestMismatch),
        _ => Err(format!("unknown signer status: {raw:?}")),
    }
}

/// Parses a volume kind string into [`VolumeKind`].
///
/// # Errors
///
/// Returns an error message when `raw` is not a recognised volume kind.
pub fn parse_volume_kind(raw: &str) -> Result<VolumeKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fixed" | "local" => Ok(VolumeKind::Fixed),
        "removable" | "usb" => Ok(VolumeKind::Removable),
        "optical" | "cd_rom" => Ok(VolumeKind::Optical),
        "network" | "unc" | "share" => Ok(VolumeKind::Network),
        _ => Err(format!("unknown volume kind: {raw:?}")),
    }
}

/// Parses a policy enforcement [`Mode`] string.
///
/// # Errors
///
/// Returns an error message when `raw` is not a valid mode name.
pub fn parse_mode(raw: &str) -> Result<Mode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "disabled" => Ok(Mode::Disabled),
        "monitor" => Ok(Mode::Monitor),
        "audit" => Ok(Mode::Audit),
        "learning" => Ok(Mode::Learning),
        "enforce" => Ok(Mode::Enforce),
        _ => Err(format!("unknown mode: {raw:?}")),
    }
}

/// Parses a session override kind (`audit` or `full_bypass`).
///
/// # Errors
///
/// Returns an error message when `raw` is not recognised.
pub fn parse_session_override(raw: &str) -> Result<SessionKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "audit" => Ok(SessionKind::Audit),
        "full_bypass" => Ok(SessionKind::FullBypass),
        _ => Err(format!("unknown session override: {raw:?}")),
    }
}

/// Returns standard Windows [`PathVariables`] merged with any caller overrides.
#[must_use]
pub fn default_path_variables(overrides: &BTreeMap<String, Vec<String>>) -> PathVariables {
    let mut vars = PathVariables::new()
        .with(PathVariable::OsDrive, &["C:\\"])
        .with(PathVariable::Windir, &["C:\\Windows"])
        .with(
            PathVariable::System32,
            &["C:\\Windows\\System32", "C:\\Windows\\SysWOW64"],
        )
        .with(
            PathVariable::ProgramFiles,
            &["C:\\Program Files", "C:\\Program Files (x86)"],
        )
        .with(PathVariable::ProgramData, &["C:\\ProgramData"])
        .with(PathVariable::Public, &["C:\\Users\\Public"]);
    for (k, values) in overrides {
        let trimmed = k.trim_matches('%');
        if let Some(var) = PathVariable::from_name(trimmed) {
            let refs: Vec<&str> = values.iter().map(String::as_str).collect();
            vars.set(var, &refs);
        }
    }
    vars
}

/// Builds a deterministic [`TraceId`] from an event or test case identifier.
#[must_use]
pub fn deterministic_trace_id(seed: &str) -> TraceId {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(seed.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    TraceId(bytes)
}

/// Parses an RFC 3339 timestamp string into UTC Unix epoch seconds and civil
/// [`TimeContext`] fields.
///
/// # Errors
///
/// Returns an error string when `raw` is not a valid RFC 3339 timestamp.
pub fn parse_rfc3339_time(raw: &str) -> Result<(i64, TimeContext), String> {
    let ts: jiff::Timestamp = raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid RFC 3339 timestamp {raw:?}: {e}"))?;
    let unix_secs = ts.as_second();
    let dt = jiff::tz::TimeZone::UTC.to_datetime(ts);
    let weekday = match dt.weekday() {
        jiff::civil::Weekday::Monday => Weekday::Mon,
        jiff::civil::Weekday::Tuesday => Weekday::Tue,
        jiff::civil::Weekday::Wednesday => Weekday::Wed,
        jiff::civil::Weekday::Thursday => Weekday::Thu,
        jiff::civil::Weekday::Friday => Weekday::Fri,
        jiff::civil::Weekday::Saturday => Weekday::Sat,
        jiff::civil::Weekday::Sunday => Weekday::Sun,
    };
    let year = u16::try_from(dt.year()).unwrap_or(0);
    let month = u8::try_from(dt.month()).unwrap_or(0);
    let day = u8::try_from(dt.day()).unwrap_or(0);
    let date = crate::context::Date::new(year, month, day);
    let hour = u16::try_from(dt.hour()).unwrap_or(0);
    let minute = u16::try_from(dt.minute()).unwrap_or(0);
    let tc = TimeContext {
        weekday: Some(weekday),
        minute_of_day: Some(hour * 60 + minute),
        date,
    };
    Ok((unix_secs, tc))
}

/// Converts a [`Decision`] outcome into a canonical snake-case string.
#[must_use]
pub const fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Allowed => "allowed",
        Outcome::Blocked => "blocked",
        Outcome::AllowedAudit => "allowed_audit",
        Outcome::AllowedOverride => "allowed_override",
        Outcome::Ignored => "ignored",
        Outcome::PendingUser => "pending_user",
    }
}

/// Converts a [`crate::decision::ReasonCode`] into its canonical snake-case name.
#[must_use]
pub fn reason_code_name(decision: &Decision) -> String {
    serde_json::to_string(&decision.reason_code())
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned()
}

/// Assembled evaluation inputs ready to pass into [`crate::evaluate::Evaluator`]
/// or [`crate::trace::Tracer`].
#[derive(Clone, Debug)]
pub struct BuiltEvalInput {
    /// Object class being evaluated.
    pub object_type: ObjectType,
    /// File/object facts.
    pub facts: ObjectFacts,
    /// Path variable expansions.
    pub variables: PathVariables,
    /// User, device, process, session, and time context.
    pub context: EvaluationContext,
    /// Device state (mode, connectivity, override session, lockdown).
    pub device_state: DeviceState,
    /// Optional rule activity clock derived from test/event time.
    pub rule_clock: Option<RuleClock>,
}

/// Shared builder helper used by [`test_suite`] and [`corpus`] to construct
/// [`BuiltEvalInput`] from normalized structured facts.
#[derive(Clone, Debug)]
pub(crate) struct EvalInputBuilder {
    pub object_type: Option<ObjectType>,
    pub path: Option<String>,
    pub requested_path: Option<String>,
    pub user_writable: Option<bool>,
    pub volume: Option<VolumeKind>,
    pub drive_type: Option<String>,
    pub bus: Option<String>,
    pub hashes: BTreeMap<Field, String>,
    pub meta: BTreeMap<Field, String>,
    pub signers: Option<Vec<SignerFact>>,
    pub origin: Option<Vec<OriginClass>>,
    pub location_class: Option<Vec<LocationClass>>,
    pub command_line: Option<String>,
    pub parent: ProcessAncestor,
    pub grandparent: ProcessAncestor,
    pub creator: ProcessAncestor,
    pub logical_parent: ProcessAncestor,
    pub ancestors: Vec<ProcessAncestor>,
    pub user: UserContext,
    pub device: DeviceContext,
    pub session: SessionContext,
    pub time: TimeContext,
    pub unix_secs: Option<i64>,
    pub mode: Mode,
    pub disconnected: bool,
    pub session_override: Option<SessionKind>,
    pub lockdown: bool,
    pub variables: BTreeMap<String, Vec<String>>,
}

impl Default for EvalInputBuilder {
    fn default() -> Self {
        Self {
            object_type: None,
            path: None,
            requested_path: None,
            user_writable: None,
            volume: None,
            drive_type: None,
            bus: None,
            hashes: BTreeMap::new(),
            meta: BTreeMap::new(),
            signers: None,
            origin: None,
            location_class: None,
            command_line: None,
            parent: ProcessAncestor::default(),
            grandparent: ProcessAncestor::default(),
            creator: ProcessAncestor::default(),
            logical_parent: ProcessAncestor::default(),
            ancestors: Vec::new(),
            user: UserContext::default(),
            device: DeviceContext::default(),
            session: SessionContext::default(),
            time: TimeContext::default(),
            unix_secs: None,
            mode: Mode::Enforce,
            disconnected: false,
            session_override: None,
            lockdown: false,
            variables: BTreeMap::new(),
        }
    }
}

impl EvalInputBuilder {
    pub(crate) fn build(self) -> BuiltEvalInput {
        let mut facts = ObjectFacts::new();
        for (field, val) in self.hashes {
            facts.set(field, val);
        }
        for (field, val) in self.meta {
            facts.set(field, val);
        }
        if let Some(raw_path) = &self.path {
            let mut pf = PathFact::new(raw_path, &VolumeMap::default());
            pf.user_writable = self.user_writable;
            pf.volume = self.volume;
            pf.drive_type = self.drive_type;
            pf.bus = self.bus;
            pf.requested = self.requested_path;
            facts = facts.with_path(pf);
        }
        if let Some(signers) = self.signers {
            facts = facts.with_signers(signers);
        }
        if let Some(origins) = self.origin {
            facts = facts.with_origin(origins);
        }
        if let Some(classes) = self.location_class {
            facts = facts.with_location_class(classes);
        }

        let mut process = match self.command_line {
            Some(cmd) => ProcessContext::with_command_line_for_image(cmd, self.path.as_deref()),
            None => ProcessContext::default(),
        };
        process.parent = self.parent;
        process.grandparent = self.grandparent;
        process.creator = self.creator;
        process.logical_parent = self.logical_parent;
        process.ancestors = self.ancestors;

        let mut context = EvaluationContext {
            user: self.user,
            device: self.device,
            session: self.session,
            time: self.time,
            process,
            ..EvaluationContext::default()
        };
        if let Some(secs) = self.unix_secs {
            context.scope.time = Some(TrustedTime {
                unix_secs: secs,
                trusted: true,
            });
        }

        let object_type = self.object_type.unwrap_or_else(|| {
            self.path
                .as_deref()
                .map_or(ObjectType::Executable, infer_object_type_from_path)
        });

        let device_state = DeviceState {
            mode: self.mode,
            connectivity: if self.disconnected {
                Connectivity::Disconnected
            } else {
                Connectivity::Connected
            },
            session: self.session_override,
            lockdown: self.lockdown,
        };

        let rule_clock = self.unix_secs.map(|s| RuleClock::at(Timestamp(s)));

        BuiltEvalInput {
            object_type,
            facts,
            variables: default_path_variables(&self.variables),
            context,
            device_state,
            rule_clock,
        }
    }
}

/// Parses an [`IntegrityLevel`] name.
///
/// # Errors
///
/// Returns an error string when `raw` is not recognised.
pub(crate) fn parse_integrity_level(raw: &str) -> Result<IntegrityLevel, String> {
    let key = raw.trim().to_ascii_lowercase();
    IntegrityLevel::from_name(&key).ok_or_else(|| format!("unknown integrity_level: {raw:?}"))
}

/// Parses a [`SessionType`] name.
///
/// # Errors
///
/// Returns an error string when `raw` is not recognised.
pub(crate) fn parse_session_type(raw: &str) -> Result<SessionType, String> {
    let key = raw.trim().to_ascii_lowercase();
    SessionType::from_name(&key).ok_or_else(|| format!("unknown session_type: {raw:?}"))
}

/// Parses a [`Weekday`] name.
///
/// # Errors
///
/// Returns an error string when `raw` is not recognised.
pub(crate) fn parse_weekday(raw: &str) -> Result<Weekday, String> {
    let key = raw.trim().to_ascii_lowercase();
    let short = match key.as_str() {
        "monday" => "mon",
        "tuesday" => "tue",
        "wednesday" => "wed",
        "thursday" => "thu",
        "friday" => "fri",
        "saturday" => "sat",
        "sunday" => "sun",
        other => other,
    };
    Weekday::from_name(short).ok_or_else(|| format!("unknown weekday: {raw:?}"))
}

/// Parses `HH:MM` time-of-day into minutes since midnight.
///
/// # Errors
///
/// Returns an error string when `raw` is not valid `HH:MM`.
pub(crate) fn parse_hhmm(raw: &str) -> Result<u16, String> {
    parse_time_of_day(raw.trim())
        .ok_or_else(|| format!("invalid time_of_day {raw:?} (expected HH:MM)"))
}

/// Builds a [`SignerFact`] from common flattened fields.
pub(crate) fn make_signer_fact(
    status: SignerStatus,
    catalog: bool,
    publisher: Option<String>,
    issuer: Option<String>,
    leaf_thumbprint_sha256: Option<String>,
    leaf_tbs_hash: Option<String>,
) -> SignerFact {
    let mut fact = SignerFact::new(
        status,
        if catalog {
            SignatureSource::Catalog
        } else {
            SignatureSource::Embedded
        },
    );
    fact.publisher = publisher;
    fact.issuer = issuer;
    fact.leaf_thumbprint_sha256 = leaf_thumbprint_sha256;
    fact.details.leaf_tbs_hash = leaf_tbs_hash;
    fact
}
