//! Declarative policy-as-code test suite parser and runner
//! (`*.palisade-test.yaml`, `kind: PolicyTest`, #192).
//!
//! Features:
//! - YAML/JSON `kind: PolicyTest` documents targeting either a policy YAML/JSON
//!   (`spec.policy`) or a compiled bundle (`spec.bundle: true`).
//! - Full `given` context (`file`, `process`, `user`, `computer`, `time`,
//!   `mode_override`, `event_type`), plus `given.file.from` loading `pal
//!   fileinfo --json` fixtures.
//! - Table-driven `matrix:` expansion (cartesian map or explicit row table) with
//!   `${var}` placeholder substitution.
//! - Rich `expect` assertions (`decision`, `rule`, `reason_contains`,
//!   `not_rule`), producing structured diffs and full decision traces on
//!   failure.
//! - Rule coverage reporting (`--coverage`) listing exercised and unexercised
//!   rules.
//! - JUnit XML, JSON, and human-readable text output with exit code
//!   [`EXIT_TEST_FAILURE`] (`12`) when any test fails.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bundle::{self, BundleLimits, BundleSets, PolicyBundle};
use crate::context::{Date, ProcessAncestor};
use crate::decision::{Decision, RuleRef};
use crate::dsl::{self, Limits};
use crate::facts::SignerStatus;
use crate::model::{Field, LocationClass, Mode, OriginClass, RuleId};
use crate::scope::{NoLibrary, ScopeLibrary};
use crate::trace::{
    Catalog, ObjectExtras, Trace, TraceLevel, TraceOptions, Tracer, Verbosity, explain, render_text,
};
use crate::validate::ValidatedPolicy;

use super::{
    BuiltEvalInput, EXIT_OK, EXIT_TEST_FAILURE, EvalInputBuilder, deterministic_trace_id,
    make_signer_fact, outcome_name, parse_event_type, parse_hhmm, parse_integrity_level,
    parse_mode, parse_rfc3339_time, parse_session_override, parse_session_type,
    parse_signer_status, parse_volume_kind, parse_weekday, reason_code_name,
};

/// Required `kind` discriminator for `*.palisade-test.yaml` files.
pub const POLICY_TEST_KIND: &str = "PolicyTest";

/// Maximum expanded test cases permitted from a single suite (DoS bound).
pub const MAX_EXPANDED_CASES: usize = 10_000;

/// Error returned when parsing, validating, or running a `PolicyTest` suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestSuiteError {
    /// YAML/JSON syntax or schema mismatch.
    Parse(String),
    /// Suite validation failure (wrong `kind`, duplicate names, empty `expect`,
    /// or excessive matrix expansion).
    Invalid(String),
    /// Fixture file could not be loaded or parsed.
    Fixture(String),
    /// Policy or bundle could not be loaded or compiled.
    Policy(String),
}

impl fmt::Display for TestSuiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(m) => write!(f, "policy test parse error: {m}"),
            Self::Invalid(m) => write!(f, "invalid policy test suite: {m}"),
            Self::Fixture(m) => write!(f, "fixture error: {m}"),
            Self::Policy(m) => write!(f, "policy error: {m}"),
        }
    }
}

impl TestSuiteError {
    fn from_serde(err: serde_json::Error) -> Self {
        Self::Parse(err.to_string())
    }
}

impl std::error::Error for TestSuiteError {}

/// Top-level `*.palisade-test.yaml` document (`kind: PolicyTest`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTestDocument {
    /// Must be `"PolicyTest"`.
    pub kind: String,
    /// Optional schema/API version tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    /// Optional suite metadata (`name`, `description`).
    #[serde(default)]
    pub metadata: SuiteMetadata,
    /// Test suite specification.
    pub spec: PolicyTestSpec,
}

/// Optional metadata header on a [`PolicyTestDocument`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuiteMetadata {
    /// Suite display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Suite description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Specification section of a [`PolicyTestDocument`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTestSpec {
    /// Path or reference to the target policy YAML/JSON or bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// When `true`, the policy target is loaded as a compiled binary bundle.
    #[serde(default)]
    pub bundle: bool,
    /// Optional suite-level mode override applied when a case omits `mode_override`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<String>,
    /// Test case definitions (each may include a `matrix:` table).
    pub cases: Vec<RawTestCase>,
}

/// Table-driven variable expansion specification on a test case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MatrixSpec {
    /// Explicit row list: each map supplies one concrete combination of variables.
    Rows(Vec<BTreeMap<String, String>>),
    /// Cartesian product map: `var_name -> [values...]`.
    Cartesian(BTreeMap<String, Vec<String>>),
}

/// One test case entry in `spec.cases[]` before matrix expansion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTestCase {
    /// Case name (may contain `${var}` placeholders when `matrix` is present).
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Input facts and context.
    #[serde(default)]
    pub given: GivenSpec,
    /// Expected decision assertions.
    pub expect: ExpectSpec,
    /// Optional table-driven variable expansion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matrix: Option<MatrixSpec>,
}

/// Full `given` input block for a test case or synchronous policy tester.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenSpec {
    /// Event/object type (`executable`, `dll`, `driver`, `script`, `powershell`,
    /// `msi`, `packaged_app`, etc.). Defaults to `executable` or inferred from path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    /// File facts (optionally loaded from a `pal fileinfo --json` fixture via `from`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<GivenFile>,
    /// Process execution context (command line and ancestor chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<GivenProcess>,
    /// User token and directory context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<GivenUser>,
    /// Computer / device and session context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computer: Option<GivenComputer>,
    /// Evaluation timestamp / calendar context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<GivenTime>,
    /// Per-case policy mode override (`audit`, `enforce`, `learning`, `monitor`, `disabled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<String>,
}

/// File facts in `given.file`, with optional `from` fixture reference.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenFile {
    /// Path/key of a `pal fileinfo --json` fixture loaded before applying inline overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Full file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Pre-resolution requested path (`path.requested`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_path: Option<String>,
    /// Whether non-administrators can write the file or parent directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_writable: Option<bool>,
    /// Volume kind (`fixed`, `removable`, `optical`, `network`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// SHA-256 hex digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// SHA-1 hex digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    /// MD5 hex digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    /// Authenticode SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha256: Option<String>,
    /// Page SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_sha256: Option<String>,
    /// Version-resource product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Version-resource company name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    /// Version-resource original file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// Version-resource internal name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_name: Option<String>,
    /// Version-resource file description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_description: Option<String>,
    /// Version-resource file version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    /// Version-resource product version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    /// Leaf signer publisher common name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Leaf signer issuer common name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Signer verification status (`valid`, `expired`, `revoked`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_status: Option<String>,
    /// Leaf certificate SHA-256 thumbprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_thumbprint_sha256: Option<String>,
    /// Leaf certificate TBS hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_tbs_hash: Option<String>,
    /// Whether the signature comes from a signed catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_signed: Option<bool>,
    /// Explicitly marks the file as unsigned (`signers = Some([])`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned: Option<bool>,
    /// Explicit origin classes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Vec<OriginClass>>,
    /// Explicit location classes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_class: Option<Vec<LocationClass>>,
}

/// Process context in `given.process`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenProcess {
    /// Full process command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// Immediate parent image path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_path: Option<String>,
    /// Immediate parent file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_file_name: Option<String>,
    /// Immediate parent SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_sha256: Option<String>,
    /// Immediate parent publisher common name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_publisher: Option<String>,
    /// Grandparent image path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grandparent_path: Option<String>,
    /// Grandparent file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grandparent_file_name: Option<String>,
}

/// User context in `given.user`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenUser {
    /// User SID (`S-1-5-21-...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Account name (`DOMAIN\user`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    /// User principal name (`user@example.org`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upn: Option<String>,
    /// Group SIDs or directory group IDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
    /// Primary group SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_group: Option<String>,
    /// Local administrator flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_admin: Option<bool>,
    /// Elevated token flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_elevated: Option<bool>,
    /// Service account flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_service_account: Option<bool>,
    /// Local system account flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_system: Option<bool>,
    /// Token integrity level (`low`, `medium`, `high`, `system`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_level: Option<String>,
    /// Directory distinguished name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
}

/// Computer / device & session context in `given.computer`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenComputer {
    /// Hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// FQDN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// DNS domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Directory site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ad_site: Option<String>,
    /// Computer group IDs / SIDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
    /// Device tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// OS version string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// OS build number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<u32>,
    /// Processor architecture (`x64`, `arm64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Server OS flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_server: Option<bool>,
    /// Domain controller flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_domain_controller: Option<bool>,
    /// Laptop flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_laptop: Option<bool>,
    /// Directory distinguished name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    /// Session type (`interactive`, `rdp`, `service`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_type: Option<String>,
    /// Remote session flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_remote: Option<bool>,
    /// Disconnected connectivity state.
    #[serde(default)]
    pub disconnected: bool,
    /// Emergency lockdown flag.
    #[serde(default)]
    pub lockdown: bool,
    /// Active override session (`audit` or `full_bypass`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_override: Option<String>,
    /// Custom path variable overrides (`PROGRAMFILES -> [...]`).
    #[serde(default)]
    pub variables: BTreeMap<String, Vec<String>>,
}

/// Evaluation time specification in `given.time`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenTime {
    /// RFC 3339 timestamp (e.g. `2026-06-15T10:30:00Z`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc3339: Option<String>,
    /// Optional calendar date override (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// Optional weekday override (`mon`..`sun`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekday: Option<String>,
    /// Optional time of day override (`HH:MM`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_of_day: Option<String>,
}

/// Expected decision assertions on a test case.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectSpec {
    /// Expected decision outcome (`allowed`/`allow`, `blocked`/`deny`,
    /// `allowed_audit`/`audit`, `allowed_override`, `ignored`, `pending_user`,
    /// `not_evaluated`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    /// Expected deciding rule (`R-000123`, rule UUID, or exact rule name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Expected case-insensitive substring in the reason code or explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_contains: Option<String>,
    /// Asserts that this rule (`R-...`, UUID, or name) did NOT decide.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_rule: Option<String>,
}

impl ExpectSpec {
    fn is_empty(&self) -> bool {
        self.decision.is_none()
            && self.rule.is_none()
            && self.reason_contains.is_none()
            && self.not_rule.is_none()
    }
}

/// `pal fileinfo --json` fixture structure loaded by `given.file.from`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfoFixture {
    /// Full file path.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional object/file type.
    #[serde(default, alias = "file_type")]
    pub object_type: Option<String>,
    /// Nested hashes block (`sha256`, `sha1`, `md5`, `authenticode_sha256`, `page_sha256`).
    #[serde(default)]
    pub hashes: BTreeMap<String, String>,
    /// Flat SHA-256 fallback.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Flat SHA-1 fallback.
    #[serde(default)]
    pub sha1: Option<String>,
    /// Nested signature block.
    #[serde(default)]
    pub signature: Option<FixtureSignature>,
    /// Nested version info / metadata block.
    #[serde(default, alias = "metadata")]
    pub version_info: BTreeMap<String, String>,
    /// Whether non-administrators can write the file or parent directories.
    #[serde(default)]
    pub user_writable: Option<bool>,
    /// Volume kind string.
    #[serde(default)]
    pub volume: Option<String>,
}

/// Signature section inside a [`FileInfoFixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureSignature {
    /// Whether signed (`false` marks the file explicitly unsigned).
    #[serde(default)]
    pub signed: Option<bool>,
    /// Signer status (`valid`, `catalog_signed`, `expired`, `revoked`, etc.).
    #[serde(default)]
    pub status: Option<String>,
    /// Leaf certificate publisher CN.
    #[serde(default)]
    pub publisher: Option<String>,
    /// Leaf certificate issuer CN.
    #[serde(default)]
    pub issuer: Option<String>,
    /// Leaf certificate SHA-256 thumbprint.
    #[serde(default)]
    pub leaf_thumbprint_sha256: Option<String>,
    /// Leaf certificate TBS hash.
    #[serde(default)]
    pub leaf_tbs_hash: Option<String>,
    /// Whether the signature came from a signed catalog.
    #[serde(default)]
    pub catalog: Option<bool>,
}

/// Resolves `given.file.from` fixture references to raw JSON text.
pub trait FixtureLoader {
    /// Loads the fixture JSON text identified by `reference`.
    ///
    /// # Errors
    ///
    /// Returns [`TestSuiteError::Fixture`] when the fixture cannot be read.
    fn load(&self, reference: &str) -> Result<String, TestSuiteError>;
}

/// Filesystem-backed [`FixtureLoader`] rooted at a base directory.
#[derive(Clone, Debug)]
pub struct FsFixtureLoader {
    base_dir: PathBuf,
}

impl FsFixtureLoader {
    /// Creates a loader resolving relative fixture paths under `base_dir`.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }
}

impl FixtureLoader for FsFixtureLoader {
    fn load(&self, reference: &str) -> Result<String, TestSuiteError> {
        let p = Path::new(reference);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        };
        std::fs::read_to_string(&full)
            .map_err(|e| TestSuiteError::Fixture(format!("failed to read {}: {e}", full.display())))
    }
}

/// In-memory [`FixtureLoader`] useful for unit tests and server API execution.
#[derive(Clone, Debug, Default)]
pub struct MemoryFixtureLoader {
    fixtures: BTreeMap<String, String>,
}

impl MemoryFixtureLoader {
    /// Registers a fixture JSON payload under `reference`.
    pub fn insert(&mut self, reference: impl Into<String>, json: impl Into<String>) {
        self.fixtures.insert(reference.into(), json.into());
    }
}

impl FixtureLoader for MemoryFixtureLoader {
    fn load(&self, reference: &str) -> Result<String, TestSuiteError> {
        self.fixtures
            .get(reference)
            .cloned()
            .ok_or_else(|| TestSuiteError::Fixture(format!("unknown fixture {reference:?}")))
    }
}

/// One concrete expectation mismatch on a failed test case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectationDiff {
    /// Assertion field (`decision`, `rule`, `reason_contains`, `not_rule`).
    pub field: String,
    /// Expected value or constraint.
    pub expected: String,
    /// Observed value.
    pub actual: String,
}

/// Result of running one expanded test case.
#[derive(Clone, Debug, Serialize)]
pub struct CaseResult {
    /// Expanded case name.
    pub name: String,
    /// Whether every expectation passed.
    pub passed: bool,
    /// Observed outcome string (`allowed`, `blocked`, `allowed_audit`, etc.).
    pub actual_decision: String,
    /// Observed deciding rule identifier (`display_id` or `rule_id`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_rule: Option<String>,
    /// Observed deciding rule display name, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_rule_name: Option<String>,
    /// Observed reason code string, if a decision was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_reason_code: Option<String>,
    /// Structured diffs for each failed expectation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diffs: Vec<ExpectationDiff>,
    /// Rendered human explanation (populated on failure).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
    /// Full decision trace (populated on failure).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<Trace>,
}

/// Metadata for a rule that was not exercised by any test case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnexercisedRule {
    /// Rule UUID.
    pub rule_id: String,
    /// Human short ID (`R-...`), if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_id: Option<String>,
    /// Owning rule set name.
    pub rule_set_name: String,
    /// Rule display name.
    pub rule_name: String,
    /// Rule action kind.
    pub action: String,
}

/// Rule coverage summary computed across a test suite run (`--coverage`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCoverageReport {
    /// Total enabled rules in the target policy.
    pub total_enabled_rules: usize,
    /// Number of distinct enabled rules exercised (matched or decided) by at
    /// least one test case.
    pub exercised_rules: usize,
    /// Coverage percentage scaled in basis points (`10000` = `100.00%`).
    pub coverage_bps: u32,
    /// Per-rule hit counts keyed by rule UUID.
    pub hit_counts: BTreeMap<String, u64>,
    /// Enabled rules that received zero hits during the suite run.
    pub unexercised_rules: Vec<UnexercisedRule>,
}

/// Complete report produced by running a [`PolicyTestDocument`].
#[derive(Clone, Debug, Serialize)]
pub struct PolicyTestReport {
    /// Suite display name.
    pub suite: String,
    /// Total expanded cases run.
    pub total: usize,
    /// Number of passed cases.
    pub passed: usize,
    /// Number of failed cases.
    pub failed: usize,
    /// Exit code (`0` on success, `12` on any failure).
    pub exit_code: i32,
    /// Individual case results in suite order.
    pub results: Vec<CaseResult>,
    /// Rule coverage report across the target policy.
    pub coverage: RuleCoverageReport,
}

impl PolicyTestReport {
    /// Serialises the report as pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Formats the report as JUnit XML for CI pipelines.
    #[must_use]
    pub fn to_junit_xml(&self) -> String {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        out.push_str(&format!(
            "<testsuites tests=\"{}\" failures=\"{}\">\n  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\">\n",
            self.total,
            self.failed,
            xml_escape(&self.suite),
            self.total,
            self.failed,
        ));
        for r in &self.results {
            out.push_str(&format!(
                "    <testcase classname=\"{}\" name=\"{}\"",
                xml_escape(&self.suite),
                xml_escape(&r.name),
            ));
            if r.passed {
                out.push_str("/>\n");
            } else {
                let summary = r
                    .diffs
                    .iter()
                    .map(|d| format!("{}: expected {}, got {}", d.field, d.expected, d.actual))
                    .collect::<Vec<_>>()
                    .join("; ");
                let detail = r.explanation.as_deref().unwrap_or("");
                out.push_str(">\n");
                out.push_str(&format!(
                    "      <failure message=\"{}\">{}</failure>\n",
                    xml_escape(&summary),
                    xml_escape(detail),
                ));
                out.push_str("    </testcase>\n");
            }
        }
        out.push_str("  </testsuite>\n</testsuites>\n");
        out
    }

    /// Renders a human-readable summary, optionally including the `--coverage`
    /// unexercised-rules table.
    #[must_use]
    pub fn to_text(&self, include_coverage: bool) -> String {
        let mut out = format!(
            "PolicyTest suite: {} ({} passed, {} failed, {} total, exit={})\n",
            self.suite, self.passed, self.failed, self.total, self.exit_code
        );
        for r in &self.results {
            let status = if r.passed { "PASS" } else { "FAIL" };
            out.push_str(&format!("  [{status}] {}", r.name));
            if !r.passed {
                out.push('\n');
                for d in &r.diffs {
                    out.push_str(&format!(
                        "    diff {}: expected {}, actual {}\n",
                        d.field, d.expected, d.actual
                    ));
                }
                for line in r.explanation.as_deref().unwrap_or("").lines() {
                    out.push_str(&format!("    trace: {line}\n"));
                }
            } else {
                out.push('\n');
            }
        }
        if include_coverage {
            let pct_whole = self.coverage.coverage_bps / 100;
            let pct_frac = self.coverage.coverage_bps % 100;
            out.push_str(&format!(
                "\nRule coverage: {}/{} ({pct_whole}.{pct_frac:02}%)\n",
                self.coverage.exercised_rules, self.coverage.total_enabled_rules
            ));
            if self.coverage.unexercised_rules.is_empty() {
                out.push_str("  All enabled rules exercised.\n");
            } else {
                out.push_str("  Unexercised rules:\n");
                for u in &self.coverage.unexercised_rules {
                    let id = u.display_id.as_deref().unwrap_or(&u.rule_id);
                    out.push_str(&format!(
                        "    - {id} [{}] {} ({})\n",
                        u.action, u.rule_name, u.rule_set_name
                    ));
                }
            }
        }
        out
    }
}

/// Parses a `*.palisade-test.yaml` (or JSON) document using Palisade's strict
/// YAML 1.2 parser.
///
/// # Errors
///
/// Returns [`TestSuiteError`] if parsing fails, `kind` is not `"PolicyTest"`,
/// or any case is invalid.
pub fn parse_test_suite(input: &str) -> Result<PolicyTestDocument, TestSuiteError> {
    let value = dsl::to_json_value(input, &Limits::DEFAULT)
        .map_err(|e| TestSuiteError::Parse(e.to_string()))?;
    let doc: PolicyTestDocument =
        serde_json::from_value(value).map_err(TestSuiteError::from_serde)?;
    validate_suite(&doc)?;
    Ok(doc)
}

fn validate_suite(doc: &PolicyTestDocument) -> Result<(), TestSuiteError> {
    if doc.kind != POLICY_TEST_KIND {
        return Err(TestSuiteError::Invalid(format!(
            "expected kind {POLICY_TEST_KIND:?}, got {:?}",
            doc.kind
        )));
    }
    if doc.spec.cases.is_empty() {
        return Err(TestSuiteError::Invalid(
            "spec.cases must contain at least one test case".to_owned(),
        ));
    }
    if let Some(m) = &doc.spec.mode_override {
        parse_mode(m).map_err(TestSuiteError::Invalid)?;
    }
    Ok(())
}

/// Expands all `matrix:` tables into concrete test cases with `${var}`
/// placeholders substituted.
///
/// # Errors
///
/// Returns [`TestSuiteError::Invalid`] if an empty matrix, duplicate case name,
/// missing `expect`, or expansion count exceeding [`MAX_EXPANDED_CASES`] occurs.
pub fn expand_cases(cases: &[RawTestCase]) -> Result<Vec<RawTestCase>, TestSuiteError> {
    let mut expanded = Vec::new();
    let mut seen_names = BTreeSet::new();

    for case in cases {
        let rows = matrix_rows(case.matrix.as_ref())?;
        if expanded.len().saturating_add(rows.len()) > MAX_EXPANDED_CASES {
            return Err(TestSuiteError::Invalid(format!(
                "expanded test cases exceed limit ({MAX_EXPANDED_CASES})"
            )));
        }
        for row in rows {
            let mut concrete = if row.is_empty() {
                case.clone()
            } else {
                let mut val = serde_json::to_value(case).map_err(TestSuiteError::from_serde)?;
                substitute_vars(&mut val, &row);
                serde_json::from_value::<RawTestCase>(val).map_err(TestSuiteError::from_serde)?
            };
            concrete.matrix = None;
            if concrete.expect.is_empty() {
                return Err(TestSuiteError::Invalid(format!(
                    "test case {:?} must set at least one expect assertion",
                    concrete.name
                )));
            }
            if !seen_names.insert(concrete.name.clone()) {
                return Err(TestSuiteError::Invalid(format!(
                    "duplicate test case name {:?}",
                    concrete.name
                )));
            }
            expanded.push(concrete);
        }
    }

    Ok(expanded)
}

fn matrix_rows(
    matrix: Option<&MatrixSpec>,
) -> Result<Vec<BTreeMap<String, String>>, TestSuiteError> {
    let Some(spec) = matrix else {
        return Ok(vec![BTreeMap::new()]);
    };
    match spec {
        MatrixSpec::Rows(rows) => {
            if rows.is_empty() {
                return Err(TestSuiteError::Invalid(
                    "matrix rows cannot be empty".to_owned(),
                ));
            }
            Ok(rows.clone())
        }
        MatrixSpec::Cartesian(map) => {
            if map.is_empty() {
                return Err(TestSuiteError::Invalid(
                    "matrix map cannot be empty".to_owned(),
                ));
            }
            let mut acc = vec![BTreeMap::new()];
            for (var, values) in map {
                if values.is_empty() {
                    return Err(TestSuiteError::Invalid(format!(
                        "matrix variable {var:?} has no values"
                    )));
                }
                let mut next = Vec::with_capacity(acc.len().saturating_mul(values.len()));
                for existing in &acc {
                    for val in values {
                        if next.len() >= MAX_EXPANDED_CASES {
                            return Err(TestSuiteError::Invalid(format!(
                                "matrix expansion exceeds limit ({MAX_EXPANDED_CASES})"
                            )));
                        }
                        let mut row = existing.clone();
                        row.insert(var.clone(), val.clone());
                        next.push(row);
                    }
                }
                acc = next;
            }
            Ok(acc)
        }
    }
}

fn substitute_vars(val: &mut Value, vars: &BTreeMap<String, String>) {
    match val {
        Value::String(s) => {
            let mut out = s.clone();
            for (k, v) in vars {
                let pat = format!("${{{k}}}");
                if out.contains(&pat) {
                    out = out.replace(&pat, v);
                }
            }
            *s = out;
        }
        Value::Array(items) => {
            for item in items {
                substitute_vars(item, vars);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                substitute_vars(v, vars);
            }
        }
        _ => {}
    }
}

/// Converts a [`GivenSpec`] (resolving `given.file.from` via `loader`) into a
/// [`BuiltEvalInput`] ready for policy evaluation.
///
/// # Errors
///
/// Returns [`TestSuiteError`] when a fixture cannot be loaded/parsed or any
/// field value (such as `event_type`, `mode_override`, or `time.rfc3339`) is
/// invalid.
pub fn build_given_input(
    given: &GivenSpec,
    default_mode: Mode,
    loader: &dyn FixtureLoader,
) -> Result<BuiltEvalInput, TestSuiteError> {
    let mode = match &given.mode_override {
        Some(m) => parse_mode(m).map_err(TestSuiteError::Invalid)?,
        None => default_mode,
    };
    let mut b = EvalInputBuilder {
        mode,
        ..EvalInputBuilder::default()
    };

    if let Some(et) = &given.event_type {
        b.object_type = Some(parse_event_type(et).map_err(TestSuiteError::Invalid)?);
    }

    if let Some(file) = &given.file {
        apply_given_file(&mut b, file, loader)?;
    }
    if let Some(proc_spec) = &given.process {
        b.command_line = proc_spec.command_line.clone();
        b.parent = ProcessAncestor {
            path: proc_spec.parent_path.clone(),
            file_name: proc_spec.parent_file_name.clone(),
            sha256: proc_spec.parent_sha256.clone(),
            publisher: proc_spec.parent_publisher.clone(),
        };
        b.grandparent = ProcessAncestor {
            path: proc_spec.grandparent_path.clone(),
            file_name: proc_spec.grandparent_file_name.clone(),
            sha256: None,
            publisher: None,
        };
    }
    if let Some(user) = &given.user {
        b.user.sid = user.sid.clone();
        b.user.account_name = user.account_name.clone();
        b.user.upn = user.upn.clone();
        b.user.groups = user.groups.clone();
        b.user.primary_group = user.primary_group.clone();
        b.user.is_admin = user.is_admin;
        b.user.is_elevated = user.is_elevated;
        b.user.is_service_account = user.is_service_account;
        b.user.is_system = user.is_system;
        b.user.dn = user.dn.clone();
        if let Some(il) = &user.integrity_level {
            b.user.integrity_level =
                Some(parse_integrity_level(il).map_err(TestSuiteError::Invalid)?);
        }
    }
    if let Some(comp) = &given.computer {
        b.device.hostname = comp.hostname.clone();
        b.device.fqdn = comp.fqdn.clone();
        b.device.domain = comp.domain.clone();
        b.device.ad_site = comp.ad_site.clone();
        b.device.groups = comp.groups.clone();
        b.device.tags = comp.tags.clone();
        b.device.os_version = comp.os_version.clone();
        b.device.os_build = comp.os_build;
        b.device.arch = comp.arch.clone();
        b.device.is_server = comp.is_server;
        b.device.is_domain_controller = comp.is_domain_controller;
        b.device.is_laptop = comp.is_laptop;
        b.device.dn = comp.dn.clone();
        if let Some(st) = &comp.session_type {
            b.session.session_type = Some(parse_session_type(st).map_err(TestSuiteError::Invalid)?);
        }
        b.session.is_remote = comp.is_remote;
        b.disconnected = comp.disconnected;
        b.lockdown = comp.lockdown;
        if let Some(ov) = &comp.session_override {
            b.session_override = Some(parse_session_override(ov).map_err(TestSuiteError::Invalid)?);
        }
        b.variables = comp.variables.clone();
    }
    if let Some(time) = &given.time {
        if let Some(ts) = &time.rfc3339 {
            let (secs, tc) = parse_rfc3339_time(ts).map_err(TestSuiteError::Invalid)?;
            b.unix_secs = Some(secs);
            b.time = tc;
        }
        if let Some(d) = &time.date {
            b.time.date = Some(
                Date::parse(d)
                    .ok_or_else(|| TestSuiteError::Invalid(format!("invalid date {d:?}")))?,
            );
        }
        if let Some(w) = &time.weekday {
            b.time.weekday = Some(parse_weekday(w).map_err(TestSuiteError::Invalid)?);
        }
        if let Some(tod) = &time.time_of_day {
            b.time.minute_of_day = Some(parse_hhmm(tod).map_err(TestSuiteError::Invalid)?);
        }
    }

    Ok(b.build())
}

fn apply_given_file(
    b: &mut EvalInputBuilder,
    file: &GivenFile,
    loader: &dyn FixtureLoader,
) -> Result<(), TestSuiteError> {
    let mut signer_status: Option<SignerStatus> = None;
    let mut signer_catalog = false;
    let mut signer_publisher: Option<String> = None;
    let mut signer_issuer: Option<String> = None;
    let mut signer_thumb: Option<String> = None;
    let mut signer_tbs: Option<String> = None;
    let mut explicitly_unsigned = false;

    if let Some(from_ref) = &file.from {
        let raw = loader.load(from_ref)?;
        let fx: FileInfoFixture = serde_json::from_str(&raw).map_err(|e| {
            TestSuiteError::Fixture(format!("invalid fileinfo JSON in {from_ref:?}: {e}"))
        })?;
        if b.object_type.is_none()
            && let Some(ot) = &fx.object_type
        {
            b.object_type = Some(parse_event_type(ot).map_err(TestSuiteError::Fixture)?);
        }
        b.path = fx.path;
        b.user_writable = fx.user_writable;
        if let Some(vol) = &fx.volume {
            b.volume = Some(parse_volume_kind(vol).map_err(TestSuiteError::Fixture)?);
        }
        if let Some(h) = fx.hashes.get("sha256").or(fx.sha256.as_ref()) {
            b.hashes.insert(Field::HashSha256, h.to_ascii_lowercase());
        }
        if let Some(h) = fx.hashes.get("sha1").or(fx.sha1.as_ref()) {
            b.hashes.insert(Field::HashSha1, h.to_ascii_lowercase());
        }
        if let Some(h) = fx.hashes.get("md5") {
            b.hashes.insert(Field::HashMd5, h.to_ascii_lowercase());
        }
        if let Some(h) = fx.hashes.get("authenticode_sha256") {
            b.hashes
                .insert(Field::HashAuthenticodeSha256, h.to_ascii_lowercase());
        }
        if let Some(h) = fx.hashes.get("page_sha256") {
            b.hashes
                .insert(Field::HashPageSha256, h.to_ascii_lowercase());
        }
        for (k, v) in &fx.version_info {
            let field = match k.to_ascii_lowercase().as_str() {
                "product_name" => Some(Field::MetaProductName),
                "company_name" => Some(Field::MetaCompanyName),
                "original_filename" => Some(Field::MetaOriginalFilename),
                "internal_name" => Some(Field::MetaInternalName),
                "file_description" => Some(Field::MetaFileDescription),
                "file_version" => Some(Field::MetaFileVersion),
                "product_version" => Some(Field::MetaProductVersion),
                _ => None,
            };
            if let Some(f) = field {
                b.meta.insert(f, v.clone());
            }
        }
        if let Some(sig) = fx.signature {
            if sig.signed == Some(false) {
                explicitly_unsigned = true;
            } else {
                if let Some(st) = &sig.status {
                    signer_status = Some(parse_signer_status(st).map_err(TestSuiteError::Fixture)?);
                }
                signer_catalog = sig.catalog.unwrap_or(false);
                signer_publisher = sig.publisher;
                signer_issuer = sig.issuer;
                signer_thumb = sig.leaf_thumbprint_sha256;
                signer_tbs = sig.leaf_tbs_hash;
            }
        }
    }

    // Apply inline overrides on top of any fixture values.
    if let Some(p) = &file.path {
        b.path = Some(p.clone());
    }
    if let Some(rp) = &file.requested_path {
        b.requested_path = Some(rp.clone());
    }
    if let Some(uw) = file.user_writable {
        b.user_writable = Some(uw);
    }
    if let Some(vol) = &file.volume {
        b.volume = Some(parse_volume_kind(vol).map_err(TestSuiteError::Invalid)?);
    }
    if let Some(h) = &file.sha256 {
        b.hashes.insert(Field::HashSha256, h.to_ascii_lowercase());
    }
    if let Some(h) = &file.sha1 {
        b.hashes.insert(Field::HashSha1, h.to_ascii_lowercase());
    }
    if let Some(h) = &file.md5 {
        b.hashes.insert(Field::HashMd5, h.to_ascii_lowercase());
    }
    if let Some(h) = &file.authenticode_sha256 {
        b.hashes
            .insert(Field::HashAuthenticodeSha256, h.to_ascii_lowercase());
    }
    if let Some(h) = &file.page_sha256 {
        b.hashes
            .insert(Field::HashPageSha256, h.to_ascii_lowercase());
    }
    if let Some(v) = &file.product_name {
        b.meta.insert(Field::MetaProductName, v.clone());
    }
    if let Some(v) = &file.company_name {
        b.meta.insert(Field::MetaCompanyName, v.clone());
    }
    if let Some(v) = &file.original_filename {
        b.meta.insert(Field::MetaOriginalFilename, v.clone());
    }
    if let Some(v) = &file.internal_name {
        b.meta.insert(Field::MetaInternalName, v.clone());
    }
    if let Some(v) = &file.file_description {
        b.meta.insert(Field::MetaFileDescription, v.clone());
    }
    if let Some(v) = &file.file_version {
        b.meta.insert(Field::MetaFileVersion, v.clone());
    }
    if let Some(v) = &file.product_version {
        b.meta.insert(Field::MetaProductVersion, v.clone());
    }
    if let Some(o) = &file.origin {
        b.origin = Some(o.clone());
    }
    if let Some(lc) = &file.location_class {
        b.location_class = Some(lc.clone());
    }

    if let Some(u) = file.unsigned {
        explicitly_unsigned = u;
    }
    if let Some(st) = &file.signer_status {
        signer_status = Some(parse_signer_status(st).map_err(TestSuiteError::Invalid)?);
        explicitly_unsigned = false;
    }
    if let Some(c) = file.catalog_signed {
        signer_catalog = c;
    }
    if let Some(p) = &file.publisher {
        signer_publisher = Some(p.clone());
        explicitly_unsigned = false;
    }
    if let Some(i) = &file.issuer {
        signer_issuer = Some(i.clone());
    }
    if let Some(t) = &file.leaf_thumbprint_sha256 {
        signer_thumb = Some(t.to_ascii_lowercase());
    }
    if let Some(t) = &file.leaf_tbs_hash {
        signer_tbs = Some(t.to_ascii_lowercase());
    }

    if explicitly_unsigned {
        b.signers = Some(Vec::new());
    } else if signer_status.is_some()
        || signer_publisher.is_some()
        || signer_issuer.is_some()
        || signer_thumb.is_some()
        || signer_tbs.is_some()
    {
        let status = signer_status.unwrap_or(if signer_catalog {
            SignerStatus::CatalogSigned
        } else {
            SignerStatus::Valid
        });
        b.signers = Some(vec![make_signer_fact(
            status,
            signer_catalog,
            signer_publisher,
            signer_issuer,
            signer_thumb,
            signer_tbs,
        )]);
    }

    Ok(())
}

/// Runs a [`PolicyTestDocument`] against a validated policy.
///
/// # Errors
///
/// Returns [`TestSuiteError`] if validation, matrix expansion, fixture loading,
/// or policy compilation fails.
pub fn run_test_suite(
    suite: &PolicyTestDocument,
    policy: &ValidatedPolicy,
    loader: &dyn FixtureLoader,
) -> Result<PolicyTestReport, TestSuiteError> {
    run_test_suite_with_library(suite, policy, &NoLibrary, loader)
}

/// Runs a [`PolicyTestDocument`] against a compiled policy bundle (`spec.bundle: true`).
///
/// # Errors
///
/// Returns [`TestSuiteError`] if the bundle fails to decode/validate or any
/// test setup error occurs.
pub fn run_test_suite_against_bundle(
    suite: &PolicyTestDocument,
    bundle_bytes: &[u8],
    loader: &dyn FixtureLoader,
) -> Result<PolicyTestReport, TestSuiteError> {
    let decoded = PolicyBundle::decode(bundle_bytes, &BundleLimits::DEFAULT)
        .map_err(|e| TestSuiteError::Policy(e.to_string()))?;
    let sets = BundleSets::new(&decoded);
    let loaded = bundle::load_decoded(decoded, bundle::bundle_hash(bundle_bytes), None)
        .map_err(|e| TestSuiteError::Policy(e.to_string()))?;
    run_test_suite_with_library(suite, loaded.policy(), &sets, loader)
}

fn build_tracer<'p>(
    policy: &'p ValidatedPolicy,
    library: &dyn ScopeLibrary,
) -> Result<Tracer<'p>, TestSuiteError> {
    Tracer::with_library(policy, library).map_err(|e| TestSuiteError::Policy(e.to_string()))
}
/// Runs a [`PolicyTestDocument`] against a validated policy with an explicit
/// [`ScopeLibrary`].
///
/// # Errors
///
/// Returns [`TestSuiteError`] on invalid suite, fixture, or build errors.
pub fn run_test_suite_with_library(
    suite: &PolicyTestDocument,
    policy: &ValidatedPolicy,
    library: &dyn ScopeLibrary,
    loader: &dyn FixtureLoader,
) -> Result<PolicyTestReport, TestSuiteError> {
    validate_suite(suite)?;
    let expanded = expand_cases(&suite.spec.cases)?;

    let suite_mode = match &suite.spec.mode_override {
        Some(m) => parse_mode(m).map_err(TestSuiteError::Invalid)?,
        None => policy.document().policy.mode,
    };

    let base_tracer = build_tracer(policy, library)?;

    // Map rule IDs to metadata for rule matching and coverage calculation.
    let mut rule_meta: BTreeMap<RuleId, (Option<String>, String, String, String)> = BTreeMap::new();
    let doc = policy.document();
    for set in &doc.rule_sets {
        if !doc.policy.rule_sets.contains(&set.id) {
            continue;
        }
        for rule in &set.rules {
            if !rule.enabled {
                continue;
            }
            let action = serde_json::to_string(&rule.action.kind())
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned();
            rule_meta.insert(
                rule.id,
                (
                    rule.display_id.clone(),
                    rule.name.clone(),
                    set.name.clone(),
                    action,
                ),
            );
        }
    }

    let mut hit_counts: BTreeMap<String, u64> =
        rule_meta.keys().map(|id| (id.to_string(), 0u64)).collect();
    let mut results = Vec::with_capacity(expanded.len());
    let mut passed_count = 0usize;

    for case in &expanded {
        let built = build_given_input(&case.given, suite_mode, loader)?;
        let subject = crate::evaluate::Subject {
            object_type: built.object_type,
            facts: &built.facts,
            variables: &built.variables,
            context: &built.context,
        };
        let trace_id = deterministic_trace_id(&case.name);
        let trace = if let Some(clock) = built.rule_clock {
            let timed_tracer = build_tracer(policy, library)?.at(clock);
            timed_tracer.trace(
                &subject,
                &ObjectExtras::default(),
                &built.device_state,
                trace_id,
                &TraceOptions::at(TraceLevel::Full),
            )
        } else {
            base_tracer.trace(
                &subject,
                &ObjectExtras::default(),
                &built.device_state,
                trace_id,
                &TraceOptions::at(TraceLevel::Full),
            )
        };

        // Record rule coverage for every matched/decisive rule.
        for m in &trace.matched {
            hit_counts
                .entry(m.rule.rule_id.to_string())
                .and_modify(|cnt| *cnt = cnt.saturating_add(1));
        }

        let res = evaluate_case_expectations(&case.name, &case.expect, &trace, &rule_meta);
        if res.passed {
            passed_count += 1;
        }
        results.push(res);
    }

    let total = results.len();
    let failed = total.saturating_sub(passed_count);
    let total_enabled = rule_meta.len();
    let mut unexercised_rules = Vec::new();
    let mut exercised_rules = 0usize;
    for (id, (display_id, rule_name, rule_set_name, action)) in &rule_meta {
        let key = id.to_string();
        if hit_counts.get(&key).copied().unwrap_or(0) > 0 {
            exercised_rules += 1;
        } else {
            unexercised_rules.push(UnexercisedRule {
                rule_id: key,
                display_id: display_id.clone(),
                rule_set_name: rule_set_name.clone(),
                rule_name: rule_name.clone(),
                action: action.clone(),
            });
        }
    }
    let coverage_bps = exercised_rules
        .saturating_mul(10_000)
        .checked_div(total_enabled)
        .map_or(10_000, |v| u32::try_from(v).unwrap_or(10_000));

    let suite_name = suite
        .metadata
        .name
        .clone()
        .or_else(|| suite.spec.policy.clone())
        .unwrap_or_else(|| "policy-test".to_owned());

    Ok(PolicyTestReport {
        suite: suite_name,
        total,
        passed: passed_count,
        failed,
        exit_code: if failed > 0 {
            EXIT_TEST_FAILURE
        } else {
            EXIT_OK
        },
        results,
        coverage: RuleCoverageReport {
            total_enabled_rules: total_enabled,
            exercised_rules,
            coverage_bps,
            hit_counts,
            unexercised_rules,
        },
    })
}

fn normalize_expected_decision(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" | "allowed" => "allowed".to_owned(),
        "deny" | "block" | "blocked" => "blocked".to_owned(),
        "audit" | "allowed_audit" => "allowed_audit".to_owned(),
        "override" | "allowed_override" => "allowed_override".to_owned(),
        "ignore" | "ignored" => "ignored".to_owned(),
        "prompt" | "pending_user" => "pending_user".to_owned(),
        "disabled" | "not_evaluated" => "not_evaluated".to_owned(),
        other => other.to_owned(),
    }
}

fn rule_matches_selector(rule_ref: &RuleRef, rule_name: Option<&str>, selector: &str) -> bool {
    let sel = selector.trim();
    if rule_ref.rule_id.to_string().eq_ignore_ascii_case(sel) {
        return true;
    }
    if rule_ref
        .display_id
        .is_some_and(|d| d.to_string().eq_ignore_ascii_case(sel))
    {
        return true;
    }
    rule_name.is_some_and(|n| n.eq_ignore_ascii_case(sel))
}

fn evaluate_case_expectations(
    name: &str,
    expect: &ExpectSpec,
    trace: &Trace,
    rule_meta: &BTreeMap<RuleId, (Option<String>, String, String, String)>,
) -> CaseResult {
    let actual_decision = trace
        .decision
        .as_ref()
        .map_or("not_evaluated", |d| outcome_name(d.outcome()))
        .to_owned();
    let matched_ref = trace.decision.as_ref().and_then(Decision::matched_rule);
    let actual_rule = matched_ref.map(|r| {
        r.display_id
            .map_or_else(|| r.rule_id.to_string(), |d| d.to_string())
    });
    let actual_rule_name = matched_ref
        .and_then(|r| rule_meta.get(&r.rule_id))
        .map(|(_, rn, _, _)| rn.clone());
    let actual_reason_code = trace.decision.as_ref().map(reason_code_name);

    let explain_doc = explain(trace, Verbosity::Detailed);
    let rendered_explanation = render_text(&explain_doc, &Catalog::english());

    let mut diffs = Vec::new();
    if let Some(exp_dec) = &expect.decision {
        let norm = normalize_expected_decision(exp_dec);
        if norm != actual_decision {
            diffs.push(ExpectationDiff {
                field: "decision".to_owned(),
                expected: norm,
                actual: actual_decision.clone(),
            });
        }
    }
    if let Some(exp_rule) = &expect.rule {
        let ok = matched_ref
            .is_some_and(|r| rule_matches_selector(r, actual_rule_name.as_deref(), exp_rule));
        if !ok {
            diffs.push(ExpectationDiff {
                field: "rule".to_owned(),
                expected: exp_rule.clone(),
                actual: actual_rule.clone().unwrap_or_else(|| "<none>".to_owned()),
            });
        }
    }
    if let Some(not_rule) = &expect.not_rule
        && let Some(r) = matched_ref
        && rule_matches_selector(r, actual_rule_name.as_deref(), not_rule)
    {
        diffs.push(ExpectationDiff {
            field: "not_rule".to_owned(),
            expected: format!("not {not_rule}"),
            actual: r
                .display_id
                .map_or_else(|| r.rule_id.to_string(), |d| d.to_string()),
        });
    }
    if let Some(needle) = &expect.reason_contains {
        let haystack = format!(
            "{} {}",
            actual_reason_code.as_deref().unwrap_or(""),
            rendered_explanation
        )
        .to_ascii_lowercase();
        if !haystack.contains(&needle.to_ascii_lowercase()) {
            diffs.push(ExpectationDiff {
                field: "reason_contains".to_owned(),
                expected: needle.clone(),
                actual: actual_reason_code
                    .clone()
                    .unwrap_or_else(|| "<none>".to_owned()),
            });
        }
    }

    let passed = diffs.is_empty();
    CaseResult {
        name: name.to_owned(),
        passed,
        actual_decision,
        actual_rule,
        actual_rule_name,
        actual_reason_code,
        diffs,
        explanation: (!passed).then_some(rendered_explanation),
        trace: (!passed).then(|| trace.clone()),
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}
