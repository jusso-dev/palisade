//! Core data model and validation for developer toolchain allowances (#165).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::package_policy::{PackagePolicy, validate_package_policy};

/// Default maximum process-chain depth for [`TrustMode::ChainedBuilder`].
pub const DEFAULT_CHAIN_MAX_DEPTH: u8 = 2;

/// Hard upper bound for [`Toolchain::max_depth`].
pub const MAX_CHAIN_MAX_DEPTH: u8 = 5;

/// Maximum UTF-8 byte length for a toolchain identifier.
pub const MAX_ID_BYTES: usize = 64;

/// Category of an approved developer toolchain.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainKind {
    /// Native or bytecode compiler.
    #[default]
    Compiler,
    /// Native linker or archiver.
    Linker,
    /// Multi-step build orchestration engine.
    BuildEngine,
    /// Dependency and package manager.
    PackageManager,
    /// Automated test runner.
    TestRunner,
    /// Integrated development environment or code editor.
    Ide,
    /// Language runtime or virtual machine.
    LanguageRuntime,
    /// Version control system CLI.
    Vcs,
    /// Container build or runtime CLI.
    ContainerCli,
    /// Other explicitly governed developer tool.
    Other,
}

impl ToolchainKind {
    /// Stable snake-case token for events and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compiler => "compiler",
            Self::Linker => "linker",
            Self::BuildEngine => "build_engine",
            Self::PackageManager => "package_manager",
            Self::TestRunner => "test_runner",
            Self::Ide => "ide",
            Self::LanguageRuntime => "language_runtime",
            Self::Vcs => "vcs",
            Self::ContainerCli => "container_cli",
            Self::Other => "other",
        }
    }
}

/// Trust propagation boundary for a toolchain's outputs and child processes.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TrustMode {
    /// The toolchain executable itself may run; neither outputs nor children gain trust.
    RunOnly,
    /// Files written by the toolchain receive short-lived ephemeral trust (#168).
    OutputsEphemeral,
    /// Files written inside configured developer folders are covered by `created_by` (#164).
    OutputsInDevFolders,
    /// Child processes are re-evaluated against normal policy (default).
    #[default]
    ChildrenReevaluate,
    /// Explicitly listed child matchers are allowed when spawned by this toolchain.
    ChildrenTrustedWithin,
    /// Outputs and spawned descendants inherit builder trust up to `max_depth`.
    ChainedBuilder,
}

impl TrustMode {
    /// Stable snake-case token for events and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunOnly => "run_only",
            Self::OutputsEphemeral => "outputs_ephemeral",
            Self::OutputsInDevFolders => "outputs_in_dev_folders",
            Self::ChildrenReevaluate => "children_reevaluate",
            Self::ChildrenTrustedWithin => "children_trusted_within",
            Self::ChainedBuilder => "chained_builder",
        }
    }
}

/// Executable or package artifact type produced by a toolchain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputType {
    /// Portable executable binary (`.exe`).
    Exe,
    /// Dynamic-link library (`.dll`).
    Dll,
    /// Script file (`.ps1`, `.cmd`, `.bat`, `.js`, `.py`); requires explicit opt-in and warns.
    Script,
    /// Windows Installer package (`.msi`); requires explicit opt-in and warns.
    Msi,
}

impl OutputType {
    /// Default allowed output types: `[Exe, Dll]`.
    #[must_use]
    pub fn default_types() -> Vec<Self> {
        vec![Self::Exe, Self::Dll]
    }

    /// Whether enabling this output type emits a security lint warning.
    #[must_use]
    pub const fn requires_warning(self) -> bool {
        matches!(self, Self::Script | Self::Msi)
    }
}

/// Four-part dotted version number for minimum-version checks on PE or toolchain binaries.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct VersionBound {
    /// Major version component.
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch or build version component.
    pub patch: u32,
    /// Revision component.
    pub revision: u32,
}

impl VersionBound {
    /// Constructs a four-part version bound.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32, revision: u32) -> Self {
        Self {
            major,
            minor,
            patch,
            revision,
        }
    }

    /// Parses a dotted numeric version (`major`, `major.minor`, `major.minor.patch`,
    /// or `major.minor.patch.revision`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut parts = [0u32; 4];
        for (count, segment) in trimmed.split('.').enumerate() {
            if count >= 4 || segment.is_empty() {
                return None;
            }
            parts[count] = segment.parse::<u32>().ok()?;
        }
        Some(Self {
            major: parts[0],
            minor: parts[1],
            patch: parts[2],
            revision: parts[3],
        })
    }
}

impl fmt::Display for VersionBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.patch, self.revision
        )
    }
}

/// Cryptographically anchored or protected-path process matcher (ISM-0955 / ISM-1471).
///
/// Bare executable filenames are always rejected during validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProcessMatcher {
    /// Signed binary matched by Authenticode publisher, PE product name, and optional minimum version.
    PublisherProduct {
        /// Verified Authenticode publisher name.
        publisher: String,
        /// Version-resource product name.
        product: String,
        /// Optional minimum acceptable version.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_version: Option<VersionBound>,
    },
    /// Exact SHA-256 digest of the executable image (64 hex digits).
    Sha256 {
        /// Hex-encoded SHA-256 hash.
        hash: String,
    },
    /// Path-only matcher permitted ONLY under `%ProgramFiles%`, `%ProgramFiles(x86)%`,
    /// or `%WinDir%` (or their canonical `C:\` equivalents) with ACL validation enabled.
    ProtectedPath {
        /// Full path under an OS-protected root.
        path: String,
        /// Must be `true`: confirms directory ACLs prevent non-admin modification.
        acl_validated: bool,
    },
    /// User-scoped toolchain binary installed inside an approved developer folder (#164).
    DevFolderPath {
        /// Full path to the binary under `dev_folder_root`.
        path: String,
        /// Enclosing approved developer folder root.
        dev_folder_root: String,
    },
}

/// Allowed directory location where a toolchain may write trusted outputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputLocation {
    /// Directory prefix (Windows or normalized path).
    pub path: String,
    /// True when the location is an approved profile developer folder.
    #[serde(default)]
    pub is_dev_folder: bool,
    /// Required when `is_dev_folder` is `false`: confirms ACLs restrict untrusted writes.
    #[serde(default)]
    pub acl_validated: bool,
}

/// Action taken when an [`InterpreterRestriction`] matches a spawned interpreter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterpreterAction {
    /// Allow only when the command arguments match one of `allowed_arg_prefixes`.
    AllowListedArgsOnly,
    /// Block the interpreter invocation unconditionally.
    Deny,
}

/// E07-style argument restriction applied to shells and interpreters spawned by a toolchain
/// (ISM-1491).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterRestriction {
    /// Interpreter executable basename (for example `cmd.exe`, `powershell.exe`, `pwsh.exe`).
    pub interpreter: String,
    /// Enforcement action for this interpreter.
    pub action: InterpreterAction,
    /// Permitted argument prefixes (case-insensitive) when `action` is `AllowListedArgsOnly`.
    #[serde(default)]
    pub allowed_arg_prefixes: Vec<String>,
    /// Explicitly denied argument tokens (case-insensitive, e.g. `-enc`, `-encodedcommand`).
    #[serde(default)]
    pub denied_arg_tokens: Vec<String>,
}

/// Severity of a toolchain validation diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Invalid configuration that cannot be activated.
    Error,
    /// Accepted configuration with elevated security risk.
    Warning,
}

/// Diagnostic produced by [`validate_toolchain`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    /// Error or warning severity.
    pub severity: LintSeverity,
    /// Stable machine-readable diagnostic code.
    pub code: String,
    /// Policy field path that triggered the finding.
    pub field: String,
    /// Human-readable explanation.
    pub message: String,
}

impl ValidationIssue {
    /// Creates a rejecting error finding.
    #[must_use]
    pub fn error(
        code: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: LintSeverity::Error,
            code: code.into(),
            field: field.into(),
            message: message.into(),
        }
    }

    /// Creates a non-fatal warning finding.
    #[must_use]
    pub fn warning(
        code: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: LintSeverity::Warning,
            code: code.into(),
            field: field.into(),
            message: message.into(),
        }
    }

    /// Returns whether this finding rejects the toolchain definition.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self.severity, LintSeverity::Error)
    }
}

/// Outcome of validating a [`Toolchain`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainValidationReport {
    /// Collected errors and warnings.
    pub issues: Vec<ValidationIssue>,
}

impl ToolchainValidationReport {
    /// Returns `true` if no error-severity issues were emitted.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.issues.iter().any(ValidationIssue::is_error)
    }

    /// Returns the number of warning-severity findings.
    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.issues.iter().filter(|i| !i.is_error()).count()
    }
}

/// Governance approval state for an ISM-1544 blocklist exception (#172).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionStatus {
    /// Newly created and waiting on security-team approval.
    #[default]
    PendingApproval,
    /// Approved by an authorized reviewer.
    Approved,
    /// Denied or revoked.
    Rejected,
}

/// Governed exception record automatically emitted when enabling a toolchain
/// that conflicts with the recommended ISM-1544 blocklist (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlocklistExceptionRecord {
    /// Deterministic exception identifier (`exc-blocklist-<toolchain_id>`).
    pub exception_id: String,
    /// Conflicting toolchain identifier.
    pub toolchain_id: String,
    /// ISM control reference (`ISM-1544`).
    pub ism_control: String,
    /// Accountable owner.
    pub owner: String,
    /// Business and engineering justification.
    pub justification: String,
    /// Scheduled review date (`YYYY-MM-DD`).
    pub review_by: String,
    /// Current approval state.
    pub status: ExceptionStatus,
    /// Whether explicit approval is mandatory before enforcement trusts the toolchain.
    pub requires_approval: bool,
}

impl BlocklistExceptionRecord {
    /// Creates a new pending ISM-1544 exception record for a blocklist-conflicting toolchain.
    #[must_use]
    pub fn new_pending(
        toolchain_id: &str,
        owner: impl Into<String>,
        justification: impl Into<String>,
        review_by: impl Into<String>,
    ) -> Self {
        Self {
            exception_id: format!("exc-blocklist-{toolchain_id}"),
            toolchain_id: toolchain_id.to_owned(),
            ism_control: "ISM-1544".to_owned(),
            owner: owner.into(),
            justification: justification.into(),
            review_by: review_by.into(),
            status: ExceptionStatus::PendingApproval,
            requires_approval: true,
        }
    }
}

/// Policy object defining an approved developer toolchain and its trust bounds (#165).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    /// Stable identifier (`[a-z0-9._-]`, max 64 bytes).
    pub id: String,
    /// Human-readable toolchain name (vendor-neutral).
    pub name: String,
    /// Functional toolchain category.
    pub kind: ToolchainKind,
    /// Validated process matchers identifying the toolchain binaries.
    pub processes: Vec<ProcessMatcher>,
    /// How trust propagates to outputs and child processes.
    #[serde(default)]
    pub trust_mode: TrustMode,
    /// Maximum child chain depth for [`TrustMode::ChainedBuilder`] (default 2, max 5).
    #[serde(default = "default_max_depth")]
    pub max_depth: u8,
    /// Allowed output artifact types (default `[Exe, Dll]`).
    #[serde(default = "OutputType::default_types")]
    pub output_types: Vec<OutputType>,
    /// Output locations. Empty means "profile developer folders only".
    #[serde(default)]
    pub output_locations: Vec<OutputLocation>,
    /// Child process matchers trusted when `trust_mode` is [`TrustMode::ChildrenTrustedWithin`].
    #[serde(default)]
    pub trusted_children: Vec<ProcessMatcher>,
    /// Tag outputs as `Fetched` when network activity or internet origin is observed (default `true`).
    #[serde(default = "default_true")]
    pub network_origin_guard: bool,
    /// Permit trusting fetched outputs (only valid for `PackageManager` with `package_policy`).
    #[serde(default)]
    pub trust_fetched: bool,
    /// Package manager governance policy (only valid when `kind == PackageManager`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_policy: Option<PackagePolicy>,
    /// Argument restrictions for shells and interpreters invoked by this toolchain.
    #[serde(default)]
    pub interpreter_restrictions: Vec<InterpreterRestriction>,
    /// Require developer mode to be active on the device (default `true`).
    #[serde(default = "default_true")]
    pub requires_dev_mode: bool,
    /// True when the toolchain overlaps with the ISM-1544 recommended blocklist.
    #[serde(default)]
    pub blocklist_conflict: bool,
    /// Scheduled governance review date (`YYYY-MM-DD`).
    pub review_by: String,
    /// Accountable owner or team.
    pub owner: String,
    /// Documented engineering justification.
    pub justification: String,
}

const fn default_max_depth() -> u8 {
    DEFAULT_CHAIN_MAX_DEPTH
}

const fn default_true() -> bool {
    true
}

impl Default for Toolchain {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: ToolchainKind::Compiler,
            processes: Vec::new(),
            trust_mode: TrustMode::ChildrenReevaluate,
            max_depth: DEFAULT_CHAIN_MAX_DEPTH,
            output_types: OutputType::default_types(),
            output_locations: Vec::new(),
            trusted_children: Vec::new(),
            network_origin_guard: true,
            trust_fetched: false,
            package_policy: None,
            interpreter_restrictions: Vec::new(),
            requires_dev_mode: true,
            blocklist_conflict: false,
            review_by: String::new(),
            owner: String::new(),
            justification: String::new(),
        }
    }
}

/// Returns `true` when `value` is a valid 64-character ASCII hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalizes a Windows or POSIX-style path to lowercase with `\` separators and
/// trimmed trailing separators (except a bare drive root like `c:\`).
#[must_use]
pub fn normalize_win_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_sep = false;
    for ch in path.trim().chars() {
        let mapped = if ch == '/' {
            '\\'
        } else {
            ch.to_ascii_lowercase()
        };
        if mapped == '\\' {
            if !prev_sep {
                out.push('\\');
                prev_sep = true;
            }
        } else {
            out.push(mapped);
            prev_sep = false;
        }
    }
    while out.len() > 3 && out.ends_with('\\') {
        out.pop();
    }
    out
}

/// Returns `true` if `path` contains directory traversal (`..`) segments.
pub(crate) fn has_path_traversal(normalized: &str) -> bool {
    normalized.split('\\').any(|seg| seg == "..")
}

/// Returns `true` if `candidate` is strictly inside or equal to `root` on a directory boundary.
pub(crate) fn is_under_root(candidate: &str, root: &str) -> bool {
    let norm_cand = normalize_win_path(candidate);
    let norm_root = normalize_win_path(root);
    if norm_cand.is_empty()
        || norm_root.is_empty()
        || has_path_traversal(&norm_cand)
        || has_path_traversal(&norm_root)
    {
        return false;
    }
    if norm_cand == norm_root {
        return true;
    }
    let prefix = if norm_root.ends_with('\\') {
        norm_root
    } else {
        format!("{norm_root}\\")
    };
    norm_cand.starts_with(&prefix)
}

/// Returns `true` if `normalized` starts with a protected OS installation root
/// (`%programfiles%`, `%programfiles(x86)%`, `%windir%`, `c:\program files`,
/// `c:\program files (x86)`, or `c:\windows`).
fn is_protected_system_path(normalized: &str) -> bool {
    const PROTECTED_PREFIXES: &[&str] = &[
        "%programfiles%\\",
        "%programfiles(x86)%\\",
        "%windir%\\",
        "c:\\program files\\",
        "c:\\program files (x86)\\",
        "c:\\windows\\",
    ];
    PROTECTED_PREFIXES
        .iter()
        .any(|prefix| normalized.starts_with(prefix) && normalized.len() > prefix.len())
}

fn is_valid_iso_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = date[0..4].parse::<u16>() else {
        return false;
    };
    let Ok(month) = date[5..7].parse::<u8>() else {
        return false;
    };
    let Ok(day) = date[8..10].parse::<u8>() else {
        return false;
    };
    (2000..=2999).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn validate_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn validate_process_matcher(
    matcher: &ProcessMatcher,
    field: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    match matcher {
        ProcessMatcher::PublisherProduct {
            publisher, product, ..
        } => {
            if publisher.trim().is_empty() {
                issues.push(ValidationIssue::error(
                    "empty_publisher",
                    format!("{field}.publisher"),
                    "publisher+product matcher requires a non-empty publisher",
                ));
            }
            if product.trim().is_empty() {
                issues.push(ValidationIssue::error(
                    "empty_product",
                    format!("{field}.product"),
                    "publisher+product matcher requires a non-empty product name",
                ));
            }
        }
        ProcessMatcher::Sha256 { hash } => {
            if !is_valid_sha256_hex(hash) {
                issues.push(ValidationIssue::error(
                    "invalid_sha256",
                    format!("{field}.hash"),
                    "SHA-256 matcher must be exactly 64 hexadecimal characters",
                ));
            }
        }
        ProcessMatcher::ProtectedPath {
            path,
            acl_validated,
        } => {
            let norm = normalize_win_path(path);
            if !norm.contains('\\') {
                issues.push(ValidationIssue::error(
                    "bare_filename_rejected",
                    format!("{field}.path"),
                    "bare filenames are forbidden; match by publisher+product, SHA-256, or full protected path",
                ));
            } else if has_path_traversal(&norm) {
                issues.push(ValidationIssue::error(
                    "path_traversal_rejected",
                    format!("{field}.path"),
                    "protected path matcher must not contain `..` traversal segments",
                ));
            } else if !is_protected_system_path(&norm) {
                issues.push(ValidationIssue::error(
                    "unprotected_path_rejected",
                    format!("{field}.path"),
                    "path-only matchers are only allowed under %ProgramFiles%, %ProgramFiles(x86)%, or %WinDir%",
                ));
            }
            if !*acl_validated {
                issues.push(ValidationIssue::error(
                    "missing_acl_validation",
                    format!("{field}.acl_validated"),
                    "protected path matchers require acl_validated = true",
                ));
            }
        }
        ProcessMatcher::DevFolderPath {
            path,
            dev_folder_root,
        } => {
            let norm_path = normalize_win_path(path);
            let norm_root = normalize_win_path(dev_folder_root);
            if !norm_path.contains('\\') {
                issues.push(ValidationIssue::error(
                    "bare_filename_rejected",
                    format!("{field}.path"),
                    "bare filenames are forbidden in dev-folder process matchers",
                ));
            } else if has_path_traversal(&norm_path) || has_path_traversal(&norm_root) {
                issues.push(ValidationIssue::error(
                    "path_traversal_rejected",
                    format!("{field}.path"),
                    "dev-folder path matcher must not contain `..` traversal segments",
                ));
            } else if !is_under_root(&norm_path, &norm_root) || norm_path == norm_root {
                issues.push(ValidationIssue::error(
                    "outside_dev_folder",
                    format!("{field}.path"),
                    "dev-folder process matcher path must reside strictly inside dev_folder_root",
                ));
            }
        }
    }
}

/// Validates a [`Toolchain`] policy definition against all security and governance invariants.
#[must_use]
pub fn validate_toolchain(tc: &Toolchain) -> ToolchainValidationReport {
    let mut issues = Vec::new();

    if !validate_id(&tc.id) {
        issues.push(ValidationIssue::error(
            "invalid_id",
            "id",
            "toolchain id must be 1..=64 ASCII lowercase alphanumeric, `.`, `_`, or `-` characters",
        ));
    }
    if tc.name.trim().is_empty() {
        issues.push(ValidationIssue::error(
            "empty_name",
            "name",
            "toolchain name must not be empty",
        ));
    }
    if tc.owner.trim().is_empty() {
        issues.push(ValidationIssue::error(
            "empty_owner",
            "owner",
            "toolchain owner must be specified for governance",
        ));
    }
    if tc.justification.trim().is_empty() {
        issues.push(ValidationIssue::error(
            "empty_justification",
            "justification",
            "toolchain justification must be documented",
        ));
    }
    if !is_valid_iso_date(&tc.review_by) {
        issues.push(ValidationIssue::error(
            "invalid_review_by",
            "review_by",
            "review_by must be a valid YYYY-MM-DD date",
        ));
    }

    if tc.processes.is_empty() {
        issues.push(ValidationIssue::error(
            "empty_processes",
            "processes",
            "toolchain must specify at least one validated process matcher",
        ));
    }
    for (idx, matcher) in tc.processes.iter().enumerate() {
        validate_process_matcher(matcher, &format!("processes[{idx}]"), &mut issues);
    }

    if tc.max_depth > MAX_CHAIN_MAX_DEPTH {
        issues.push(ValidationIssue::error(
            "max_depth_exceeded",
            "max_depth",
            format!("max_depth cannot exceed {MAX_CHAIN_MAX_DEPTH}"),
        ));
    }
    if tc.trust_mode == TrustMode::ChainedBuilder && tc.max_depth == 0 {
        issues.push(ValidationIssue::error(
            "chained_builder_zero_depth",
            "max_depth",
            "chained_builder trust_mode requires max_depth >= 1",
        ));
    }

    if tc.trust_mode == TrustMode::ChildrenTrustedWithin {
        if tc.trusted_children.is_empty() {
            issues.push(ValidationIssue::error(
                "empty_trusted_children",
                "trusted_children",
                "children_trusted_within requires at least one trusted_children matcher",
            ));
        }
        for (idx, child) in tc.trusted_children.iter().enumerate() {
            validate_process_matcher(child, &format!("trusted_children[{idx}]"), &mut issues);
        }
        if tc.interpreter_restrictions.is_empty() {
            issues.push(ValidationIssue::warning(
                "missing_interpreter_restrictions",
                "interpreter_restrictions",
                "children_trusted_within should define interpreter_restrictions (ISM-1491)",
            ));
        }
    }

    for (idx, out_type) in tc.output_types.iter().enumerate() {
        if out_type.requires_warning() {
            issues.push(ValidationIssue::warning(
                "elevated_output_type",
                format!("output_types[{idx}]"),
                "trusting script or msi outputs increases supply-chain risk; keep tightly scoped",
            ));
        }
    }

    for (idx, loc) in tc.output_locations.iter().enumerate() {
        let norm = normalize_win_path(&loc.path);
        if norm.is_empty() || !norm.contains('\\') || has_path_traversal(&norm) {
            issues.push(ValidationIssue::error(
                "invalid_output_location",
                format!("output_locations[{idx}].path"),
                "output location must be a normalized absolute path without traversal",
            ));
        } else if !loc.is_dev_folder && !loc.acl_validated {
            issues.push(ValidationIssue::error(
                "unvalidated_external_output_location",
                format!("output_locations[{idx}].acl_validated"),
                "output locations outside dev folders must be ACL-validated",
            ));
        }
    }

    if !tc.network_origin_guard {
        issues.push(ValidationIssue::warning(
            "network_origin_guard_disabled",
            "network_origin_guard",
            "disabling network_origin_guard allows downloaded binaries to appear locally built",
        ));
    }

    if tc.trust_fetched {
        if tc.kind != ToolchainKind::PackageManager {
            issues.push(ValidationIssue::error(
                "trust_fetched_non_package_manager",
                "trust_fetched",
                "trust_fetched is only permitted on package_manager toolchains",
            ));
        }
        if tc.package_policy.is_none() {
            issues.push(ValidationIssue::error(
                "trust_fetched_requires_package_policy",
                "package_policy",
                "trust_fetched requires an explicit package_policy",
            ));
        }
    }

    if let Some(pkg) = &tc.package_policy {
        if tc.kind != ToolchainKind::PackageManager {
            issues.push(ValidationIssue::error(
                "package_policy_non_package_manager",
                "package_policy",
                "package_policy may only be attached to kind = package_manager",
            ));
        }
        validate_package_policy(pkg, &mut issues);
    }

    for (idx, rule) in tc.interpreter_restrictions.iter().enumerate() {
        if rule.interpreter.trim().is_empty() {
            issues.push(ValidationIssue::error(
                "empty_interpreter_name",
                format!("interpreter_restrictions[{idx}].interpreter"),
                "interpreter restriction must specify an interpreter executable name",
            ));
        }
    }

    if tc.blocklist_conflict {
        issues.push(ValidationIssue::warning(
            "blocklist_conflict_requires_exception",
            "blocklist_conflict",
            "toolchain conflicts with ISM-1544 recommended blocklist; an approved exception record is required",
        ));
    }

    ToolchainValidationReport { issues }
}
