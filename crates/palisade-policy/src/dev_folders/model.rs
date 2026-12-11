//! Policy model types for scoped development-folder exemptions (#164).

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::{Date, Timestamp};

/// Hard-coded location patterns that are never permitted as a development-folder root.
///
/// Covers `Downloads`, `Desktop`, `%TEMP%`, browser caches, and email attachment
/// staging folders. Checked case-insensitively on both raw and expanded paths.
pub const DENIED_ROOT_PATTERNS: &[(&str, &str)] = &[
    ("%temp%", "temporary folder (%TEMP%)"),
    ("%tmp%", "temporary folder (%TMP%)"),
    ("\\downloads", "user Downloads folder"),
    ("\\desktop", "user Desktop folder"),
    ("\\appdata\\local\\temp", "user Temp folder"),
    ("\\windows\\temp", "system Temp folder"),
    ("\\temp", "Temp folder"),
    ("\\inetcache", "browser cache folder"),
    ("\\temporary internet files", "browser cache folder"),
    ("\\code cache", "browser code cache folder"),
    ("\\browsercache", "browser cache folder"),
    ("\\browser_cache", "browser cache folder"),
    ("\\cache2\\entries", "browser cache folder"),
    ("\\mailattachments", "email attachment folder"),
    ("\\emailattachments", "email attachment folder"),
    ("\\email_attachments", "email attachment folder"),
    ("\\attachments", "email attachment folder"),
    ("\\content.mail", "email attachment folder"),
];

/// Known version-control client executable stems that trigger a lint warning if
/// listed in `created_by` (checking out committed binaries is a supply-chain risk).
pub const VCS_CLIENT_NAMES: &[&str] = &["git", "hg", "svn", "p4", "cvs", "jj", "fossil", "bzr"];

/// Ownership model for a development-folder root.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OwnerScope {
    /// Root must be writable only by the owning user, SYSTEM, and Administrators.
    #[default]
    PerUser,
    /// Root is shared by an approved developer group with strict ACL validation.
    SharedGroup,
}

/// Supported script sub-types for development folders.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DevScriptKind {
    /// PowerShell script (`.ps1`).
    Ps1,
    /// Batch script (`.bat`).
    Bat,
    /// Command script (`.cmd`).
    Cmd,
}

/// Executable file type classification for development-folder exemptions.
///
/// `Msi` is represented so policy linters and evaluators can explicitly reject it.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AllowedType {
    /// Portable executable (`.exe`).
    Exe,
    /// Dynamic-link library (`.dll`).
    Dll,
    /// Script file (`.ps1`, `.bat`, `.cmd`); still subject to script policy (E07).
    Script(DevScriptKind),
    /// Windows Installer package (`.msi`); **never** allowed in dev folders.
    Msi,
    /// Other executable or loadable artefact type.
    Other,
}

impl AllowedType {
    /// Default allowed executable types for a new development folder (`[exe, dll]`).
    #[must_use]
    pub fn default_set() -> Vec<Self> {
        vec![Self::Exe, Self::Dll]
    }

    /// Returns `true` if this type is a script subject to E07 script controls.
    #[must_use]
    pub const fn is_script(self) -> bool {
        matches!(self, Self::Script(_))
    }

    /// Classifies a filename or path by its extension (case-insensitive).
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        let leaf = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let Some((_, ext)) = leaf.rsplit_once('.') else {
            return Self::Other;
        };
        match ext.to_ascii_lowercase().as_str() {
            "exe" => Self::Exe,
            "dll" => Self::Dll,
            "ps1" => Self::Script(DevScriptKind::Ps1),
            "bat" => Self::Script(DevScriptKind::Bat),
            "cmd" => Self::Script(DevScriptKind::Cmd),
            "msi" => Self::Msi,
            _ => Self::Other,
        }
    }
}

/// Origin classification recorded for a file by E09 origin tracking.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FileOriginKind {
    /// Created by a local build toolchain or compiler process.
    Toolchain,
    /// Created in `%TEMP%` by an in-process compiler for host-bound loading.
    CompilerTemp,
    /// Downloaded by a web browser (never covered by dev folders).
    Browser,
    /// Saved by an email client (never covered by dev folders).
    EmailClient,
    /// Extracted from an archive (covered only when the extractor is an approved toolchain).
    ArchiveExtractor,
    /// Copied from removable media (never covered by dev folders).
    Removable,
    /// Unattributed or unknown origin (never covered by dev folders).
    Unknown,
}

impl FileOriginKind {
    /// Returns `true` for origins that are unconditionally excluded from dev folders.
    #[must_use]
    pub const fn is_always_disallowed(self) -> bool {
        matches!(
            self,
            Self::Browser | Self::EmailClient | Self::Removable | Self::Unknown
        )
    }

    /// Stable `snake_case` wire identifier for audit events and database storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Toolchain => "toolchain",
            Self::CompilerTemp => "compiler_temp",
            Self::Browser => "browser",
            Self::EmailClient => "email_client",
            Self::ArchiveExtractor => "archive_extractor",
            Self::Removable => "removable",
            Self::Unknown => "unknown",
        }
    }
}

/// Runtime facts describing a process (creator or launcher) during evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProcessFacts {
    /// Process identifier.
    pub pid: u32,
    /// Process creation timestamp (whole UTC seconds) to guard against PID reuse.
    pub start_time_secs: i64,
    /// Full image path of the process executable.
    pub image_path: String,
    /// Verified Authenticode signer subject, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_subject: Option<String>,
    /// PE version-resource product name, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Lowercase hex SHA-256 of the process image, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// One process matcher entry within a [`ToolchainMatcherGroup`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessMatcher {
    /// Human-readable label for this matcher (for example `"rustc"`).
    pub name: String,
    /// Glob or exact image path pattern (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    /// Required Authenticode signer subject (case-insensitive exact match).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_subject: Option<String>,
    /// Required PE product name (case-insensitive exact match).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Required 64-hex-character SHA-256 digest of the process binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Explicit flag marking a version-control client.
    #[serde(default)]
    pub is_vcs_client: bool,
}

impl ProcessMatcher {
    /// Returns `true` if at least one matching criterion is specified.
    #[must_use]
    pub fn has_any_criterion(&self) -> bool {
        self.path_pattern.is_some()
            || self.signer_subject.is_some()
            || self.product_name.is_some()
            || self.sha256.is_some()
    }

    /// Evaluates whether `process` satisfies every configured criterion.
    #[must_use]
    pub fn matches(&self, process: &ProcessFacts) -> bool {
        if !self.has_any_criterion() {
            return false;
        }
        if let Some(pat) = &self.path_pattern
            && !glob_match(pat, &process.image_path)
        {
            return false;
        }
        if let Some(signer) = &self.signer_subject
            && !opt_eq_ascii_ci(process.signer_subject.as_deref(), signer)
        {
            return false;
        }
        if let Some(product) = &self.product_name
            && !opt_eq_ascii_ci(process.product_name.as_deref(), product)
        {
            return false;
        }
        if let Some(hash) = &self.sha256
            && !opt_eq_ascii_ci(process.sha256.as_deref(), hash)
        {
            return false;
        }
        true
    }
}

/// Named group of process matchers (E02 matcher group) for `created_by` or `launched_by`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolchainMatcherGroup {
    /// Identifier of the matcher group (for example `"approved-rust-toolchains"`).
    pub group_id: String,
    /// Matchers belonging to this group; matching any entry satisfies the group.
    pub matchers: Vec<ProcessMatcher>,
}

impl ToolchainMatcherGroup {
    /// Returns `true` if any matcher in the group matches `process`.
    #[must_use]
    pub fn matches(&self, process: &ProcessFacts) -> bool {
        self.matchers.iter().any(|m| m.matches(process))
    }
}

/// Governance and exception-register metadata linked to a development folder (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionMetadata {
    /// Linked exception record identifier.
    pub exception_id: String,
    /// Accountable owner for this exemption.
    pub owner: String,
    /// Business and technical justification.
    pub justification: String,
    /// UTC timestamp after which the exemption ceases to apply.
    pub expires_at: Timestamp,
    /// Calendar date by which the exemption must be reviewed.
    pub review_by: Date,
}

const fn default_true() -> bool {
    true
}

/// Scoped development-folder exemption policy (`dev_folder`, #164).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevFolder {
    /// Stable identifier of this development-folder exemption.
    pub id: String,
    /// Absolute path or env-expanded pattern (wildcard allowed only in final segment).
    pub root: String,
    /// Folder ownership ACL model (`per_user` default or `shared_group`).
    #[serde(default)]
    pub owner_scope: OwnerScope,
    /// Allowed executable types; defaults to `[exe, dll]`, `msi` is never allowed.
    #[serde(default = "AllowedType::default_set")]
    pub allowed_types: Vec<AllowedType>,
    /// Required toolchain matcher group that must have created the binary.
    pub created_by: ToolchainMatcherGroup,
    /// Optional matcher group restricting which parent processes may launch binaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launched_by: Option<ToolchainMatcherGroup>,
    /// Whether device developer mode must be active (default `true`).
    #[serde(default = "default_true")]
    pub requires_dev_mode: bool,
    /// Optional maximum file age in hours since creation/modification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_age_hours: Option<u32>,
    /// Always-blocked sub-path glob patterns inside the root (for example `**\Downloads\**`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_patterns: Vec<String>,
    /// Governance metadata linking this exemption to the exception register.
    pub exception: ExceptionMetadata,
}

/// Error returned when expanding `%VAR%` placeholders in a development-folder root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathExpandError {
    /// A `%VAR%` token was missing a closing `%`.
    UnterminatedVariable,
    /// The referenced environment variable was not supplied or was empty.
    MissingVariable(String),
}

impl fmt::Display for PathExpandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnterminatedVariable => {
                f.write_str("unterminated environment variable placeholder in path")
            }
            Self::MissingVariable(var) => {
                write!(f, "environment variable %{var}% is not set or empty")
            }
        }
    }
}

impl std::error::Error for PathExpandError {}

/// Normalizes path separators to `\` and strips trailing separators (preserving UNC `\\` prefix).
#[must_use]
pub fn normalize_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let replaced = trimmed.replace('/', "\\");
    let is_unc = replaced.starts_with("\\\\");
    let body = if is_unc {
        replaced.trim_start_matches('\\')
    } else {
        replaced.as_str()
    };

    let mut out = String::with_capacity(replaced.len());
    if is_unc {
        out.push_str("\\\\");
    }
    let mut prev_sep = false;
    for ch in body.chars() {
        if ch == '\\' {
            if !prev_sep {
                out.push('\\');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    while out.len() > if is_unc { 2 } else { 1 } && out.ends_with('\\') {
        out.pop();
    }
    out
}

/// Returns `true` if `path` is a UNC network share path (`\\server\share` or `\\?\UNC\...`).
#[must_use]
pub fn is_unc_path(path: &str) -> bool {
    let norm = normalize_path(path);
    let lower = norm.to_ascii_lowercase();
    if lower.starts_with("\\\\?\\unc\\") || lower.starts_with("\\\\.\\unc\\") {
        return true;
    }
    norm.starts_with("\\\\") && !lower.starts_with("\\\\?\\") && !lower.starts_with("\\\\.\\")
}

/// Expands `%VAR%` environment placeholders in `pattern` using `env` (ASCII case-insensitive).
///
/// # Errors
///
/// Returns [`PathExpandError::UnterminatedVariable`] if a `%` has no matching
/// closing `%`, or [`PathExpandError::MissingVariable`] if a referenced variable
/// is absent or empty.
pub fn expand_env_vars(
    pattern: &str,
    env: &BTreeMap<String, String>,
) -> Result<String, PathExpandError> {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        let Some(end) = after_start.find('%') else {
            return Err(PathExpandError::UnterminatedVariable);
        };
        let var_name = &after_start[..end];
        if var_name.is_empty() {
            return Err(PathExpandError::MissingVariable(String::new()));
        }
        let value = env
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(var_name))
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| PathExpandError::MissingVariable(var_name.to_owned()))?;
        out.push_str(value);
        rest = &after_start[end + 1..];
    }
    out.push_str(rest);
    Ok(normalize_path(&out))
}

/// Checks whether `path` falls in or equals one of the hard-coded denied locations.
///
/// Returns the human-readable reason if denied.
#[must_use]
pub fn is_hardcoded_denied_root(path: &str) -> Option<&'static str> {
    let lower = normalize_path(path).to_ascii_lowercase();
    for &(needle, reason) in DENIED_ROOT_PATTERNS {
        if needle.starts_with('%') {
            if lower == needle
                || lower.starts_with(&format!("{needle}\\"))
                || lower.contains(&format!("\\{needle}"))
            {
                return Some(reason);
            }
        } else if segment_subpath_match(&lower, needle) {
            return Some(reason);
        }
    }
    None
}

/// Returns `true` if `matcher` targets a version-control client executable.
#[must_use]
pub fn is_vcs_client_matcher(matcher: &ProcessMatcher) -> bool {
    if matcher.is_vcs_client {
        return true;
    }
    if is_vcs_name(&matcher.name) {
        return true;
    }
    if let Some(pat) = &matcher.path_pattern {
        let leaf = normalize_path(pat)
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let stem = leaf.strip_suffix(".exe").unwrap_or(&leaf);
        if VCS_CLIENT_NAMES.contains(&stem) {
            return true;
        }
    }
    false
}

fn is_vcs_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    VCS_CLIENT_NAMES.contains(&stem)
}

fn segment_subpath_match(lower_path: &str, needle: &str) -> bool {
    let mut search_from = 0;
    while let Some(rel_idx) = lower_path[search_from..].find(needle) {
        let abs_idx = search_from + rel_idx;
        let end = abs_idx + needle.len();
        let after = lower_path.as_bytes().get(end);
        if after.is_none() || after == Some(&b'\\') {
            return true;
        }
        search_from = abs_idx + 1;
    }
    false
}

fn opt_eq_ascii_ci(actual: Option<&str>, expected: &str) -> bool {
    actual.is_some_and(|v| v.eq_ignore_ascii_case(expected))
}

/// Deterministic, case-insensitive path glob matcher (`**`, `*`, `?`) on normalized `\` paths.
///
/// - `**` matches zero or more path segments (including separators).
/// - `*` matches zero or more characters within a single path segment (not `\`).
/// - `?` matches any single character other than `\`.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pat = normalize_path(pattern).to_ascii_lowercase();
    let txt = normalize_path(text).to_ascii_lowercase();
    let pat_segs: Vec<&str> = pat.split('\\').collect();
    let txt_segs: Vec<&str> = txt.split('\\').collect();
    match_segments(&pat_segs, &txt_segs)
}

fn match_segments(pat: &[&str], txt: &[&str]) -> bool {
    let m = pat.len();
    let n = txt.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if pat[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        for j in 1..=n {
            if pat[i - 1] == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if dp[i - 1][j - 1] && match_segment(pat[i - 1], txt[j - 1]) {
                dp[i][j] = true;
            }
        }
    }
    dp[m][n]
}

fn match_segment(pat: &str, txt: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = txt.chars().collect();
    let m = p.len();
    let n = t.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;
    for i in 1..=m {
        curr[0] = p[i - 1] == '*' && prev[0];
        for j in 1..=n {
            curr[j] = match p[i - 1] {
                '*' => prev[j] || curr[j - 1],
                '?' => prev[j - 1],
                c => prev[j - 1] && c == t[j - 1],
            };
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

/// Checks whether `candidate` is equal to or nested inside a dev-folder `root` pattern.
///
/// The root may contain wildcards only in its final segment (e.g., `D:\dev\proj-*`).
#[must_use]
pub(crate) fn path_under_root(expanded_root: &str, candidate_path: &str) -> bool {
    let root_norm = normalize_path(expanded_root).to_ascii_lowercase();
    let cand_norm = normalize_path(candidate_path).to_ascii_lowercase();
    let root_segs: Vec<&str> = root_norm.split('\\').collect();
    let cand_segs: Vec<&str> = cand_norm.split('\\').collect();
    if cand_segs.len() < root_segs.len() {
        return false;
    }
    for (r, c) in root_segs.iter().zip(cand_segs.iter()) {
        if !match_segment(r, c) {
            return false;
        }
    }
    true
}
