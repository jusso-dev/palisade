//! File-level and optional registry-level elevated content rules (#153).
//!
//! Content rules grant or deny elevated file (or registry) operations on
//! specific paths only through a verified controlling process, avoiding
//! persistent ACL changes (ISM-1392 / ISM-1746).
//!
//! Security invariants enforced at evaluation time:
//! 1. **Mandatory controlling process**: every rule must specify a non-empty
//!    [`ProcessMatcher`] (optionally matching any parent in the process tree).
//! 2. **Hard-coded executable write/create exclusion**: `.exe`, `.dll`, `.sys`,
//!    `.scr`, `.com`, `.cpl`, and `.ocx` are refused for `elevate_access` on
//!    `write`, `create`, and `rename_move` operations so content rules can
//!    never bypass application control. `.dll` may be opted in only when
//!    `allow_library_content: true` is paired with a non-empty justification.
//! 3. **Dual source + destination matching for moves**: a `rename_move`
//!    operation requires matching rules for BOTH the source path AND the
//!    destination path.

use palisade_core::path::normalize_with;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{PromptConfig, events};
use crate::containment_access::env::{DeviceType, Environment, PathResolver, expand};
use crate::containment_access::glob::{Glob, fold};
use crate::containment_access::registry::normalise_key;
use crate::exceptions::windows::wildcard_fold_match;
use crate::ops::fold as unicode_fold;

/// Default maximum file size in bytes hashed before/after a content write (10 MB).
pub const DEFAULT_MAX_HASH_BYTES: u64 = 10 * 1024 * 1024;
/// Default elevated content handle grant lifetime in seconds (5 minutes).
pub const DEFAULT_GRANT_TTL_SECONDS: u32 = 300;
/// Maximum elevated content handle grant lifetime in seconds (1 hour).
pub const MAX_GRANT_TTL_SECONDS: u32 = 3_600;

/// Extensions hard-coded excluded from `elevate_access` write/create/move.
pub const EXECUTABLE_EXTENSIONS: [&str; 7] = ["exe", "dll", "sys", "scr", "com", "cpl", "ocx"];

/// Dynamic-link library extension that may be allowed only with explicit opt-in
/// and non-empty justification.
pub const LIBRARY_EXTENSION: &str = "dll";

/// Extracts the lower-cased file extension from `path`, stripping alternate
/// data streams (`file.exe:stream`) and trailing dots/spaces (`file.exe.`).
#[must_use]
pub fn extract_extension(path: &str) -> Option<String> {
    let last = path.rsplit(['\\', '/']).next().unwrap_or(path);
    // Strip NTFS alternate data stream suffix if present (ignore drive letter colon).
    let base = last.split(':').next().unwrap_or(last);
    // Strip trailing dots and ASCII spaces (Win32 path normalisation quirk).
    let trimmed = base.trim_end_matches(['.', ' ']);
    let dot = trimmed.rfind('.')?;
    let ext = &trimmed[dot + 1..];
    (!ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// Returns `true` if `ext` (with or without a leading `.`) is in
/// [`EXECUTABLE_EXTENSIONS`].
#[must_use]
pub fn is_executable_extension(ext: &str) -> bool {
    let cleaned = ext.trim().trim_start_matches('.');
    EXECUTABLE_EXTENSIONS
        .iter()
        .any(|e| e.eq_ignore_ascii_case(cleaned))
}

/// Returns `true` if writing, creating, or moving `path` must be refused by the
/// hard-coded executable exclusion.
///
/// `.dll` is permitted only when `allow_library_content` is `true` AND
/// `has_justification` is `true`. All other executable extensions are always
/// refused.
#[must_use]
pub fn is_blocked_executable_for_write(
    path: &str,
    allow_library_content: bool,
    has_justification: bool,
) -> bool {
    let Some(ext) = extract_extension(path) else {
        return false;
    };
    if !is_executable_extension(&ext) {
        return false;
    }
    if ext == LIBRARY_EXTENSION && allow_library_content && has_justification {
        return false;
    }
    true
}

/// File operation targeted by a `file_access` content rule.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ContentOperation {
    /// Read file contents or list a directory.
    Read,
    /// Modify existing file contents.
    Write,
    /// Create a new file.
    Create,
    /// Delete a file.
    Delete,
    /// Rename or move a file (requires both source and destination rules).
    RenameMove,
    /// Modify file attributes or timestamps.
    SetAttributes,
}

impl ContentOperation {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Create => "create",
            Self::Delete => "delete",
            Self::RenameMove => "rename_move",
            Self::SetAttributes => "set_attributes",
        }
    }

    /// Returns `true` for operations subject to the executable content write/create ban.
    #[must_use]
    pub const fn is_write_or_create(self) -> bool {
        matches!(self, Self::Write | Self::Create | Self::RenameMove)
    }

    /// Returns `true` for operations that can mutate file contents or metadata.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::Read)
    }
}

/// Action taken when a content rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContentRuleAction {
    /// Broker an elevated handle with minimal access into the controlling process.
    ElevateAccess,
    /// Refuse the operation.
    Block,
    /// Audit only without elevating or blocking.
    Passive,
}

impl ContentRuleAction {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElevateAccess => "elevate_access",
            Self::Block => "block",
            Self::Passive => "passive",
        }
    }

    const fn restrictiveness(self) -> u8 {
        match self {
            Self::Passive => 0,
            Self::ElevateAccess => 1,
            Self::Block => 2,
        }
    }
}

/// Whether a [`ContentPathEntry`] targets a file, a single folder, or a folder subtree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PathMatchKind {
    /// Exact file path or wildcard file pattern (default).
    #[default]
    File,
    /// Direct children inside the specified folder (non-recursive).
    Folder,
    /// Any file or subfolder at any depth beneath the specified folder.
    RecursiveFolder,
}

/// One path matcher inside a `file_access` rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContentPathEntry {
    /// Path or pattern (supports `%ENV%` / `{Var}` expansion; UNC preferred over drive letters).
    pub pattern: String,
    /// File, folder, or recursive folder scope.
    #[serde(default)]
    pub kind: PathMatchKind,
}

impl ContentPathEntry {
    /// Convenience constructor for a single file pattern.
    #[must_use]
    pub fn file(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            kind: PathMatchKind::File,
        }
    }

    /// Convenience constructor for a direct folder pattern.
    #[must_use]
    pub fn folder(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            kind: PathMatchKind::Folder,
        }
    }

    /// Convenience constructor for a recursive folder pattern.
    #[must_use]
    pub fn recursive_folder(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            kind: PathMatchKind::RecursiveFolder,
        }
    }
}

/// Verified identity of a process requesting elevated content access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControllingProcess {
    /// OS process identifier.
    pub pid: u32,
    /// Process creation timestamp (paired with `pid` to prevent PID reuse).
    pub create_time: u64,
    /// Full normalised executable path.
    pub image_path: String,
    /// Verified Authenticode publisher, if signed and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Product name from the PE version resource, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Hex-encoded SHA-256 hash of the executable image, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Whether the executable has a verified signature.
    #[serde(default)]
    pub signed: bool,
}

/// Mandatory matcher selecting which controlling process may trigger a content rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessMatcher {
    /// Expected verified publisher (trimmed, Unicode case-folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Expected product name (trimmed, Unicode case-folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Wildcard pattern against the process image path (supports `%ENV%` expansion).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    /// Expected SHA-256 hex digest of the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Require a valid signature on the controlling process image.
    #[serde(default)]
    pub require_signed: bool,
    /// When `true`, also match if any ancestor process in the process tree matches.
    #[serde(default)]
    pub match_any_parent_in_tree: bool,
}

impl ProcessMatcher {
    /// Returns `true` when no identifying criteria are set (rejected by the linter).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.publisher.is_none()
            && self.product.is_none()
            && self.path_pattern.is_none()
            && self.sha256.is_none()
            && !self.require_signed
    }

    /// Returns `true` if `proc` matches all criteria in this matcher.
    #[must_use]
    pub fn matches_process(&self, proc: &ControllingProcess, env: &Environment) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.require_signed && !proc.signed {
            return false;
        }
        if let Some(want_pub) = &self.publisher {
            if !proc.signed {
                return false;
            }
            let ok = proc.publisher.as_ref().is_some_and(|have| {
                unicode_fold(have.trim(), false) == unicode_fold(want_pub.trim(), false)
            });
            if !ok {
                return false;
            }
        }
        if let Some(want_prod) = &self.product {
            let ok = proc.product.as_ref().is_some_and(|have| {
                unicode_fold(have.trim(), false) == unicode_fold(want_prod.trim(), false)
            });
            if !ok {
                return false;
            }
        }
        if let Some(want_sha) = &self.sha256 {
            let ok = proc
                .sha256
                .as_ref()
                .is_some_and(|have| have.eq_ignore_ascii_case(want_sha.trim()));
            if !ok {
                return false;
            }
        }
        if let Some(pat) = &self.path_pattern {
            let Ok(expanded) = expand(pat, Some(env)) else {
                return false;
            };
            let norm_pat = normalize_with(&expanded, &env.volumes);
            let norm_img = normalize_with(&proc.image_path, &env.volumes);
            if !wildcard_fold_match(norm_pat.as_str(), norm_img.as_str()) {
                return false;
            }
        }
        true
    }

    /// Matches `proc`, or any ancestor in `ancestors` when `match_any_parent_in_tree` is enabled.
    #[must_use]
    pub fn matches_tree(
        &self,
        proc: &ControllingProcess,
        ancestors: &[ControllingProcess],
        env: &Environment,
    ) -> bool {
        self.matches_process(proc, env)
            || (self.match_any_parent_in_tree
                && ancestors.iter().any(|a| self.matches_process(a, env)))
    }
}

/// One `file_access` content rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileAccessRule {
    /// Stable rule identifier.
    pub id: String,
    /// Target file, folder, or recursive folder entries.
    pub paths: Vec<ContentPathEntry>,
    /// Optional drive-type restriction (empty allows any drive type).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drive_types: Vec<DeviceType>,
    /// File operations covered by this rule.
    pub operations: Vec<ContentOperation>,
    /// Mandatory controlling process matcher.
    pub controlling_process: ProcessMatcher,
    /// Action taken when this rule matches.
    pub action: ContentRuleAction,
    /// Explicit opt-in permitting `.dll` writes when paired with a non-empty justification.
    #[serde(default)]
    pub allow_library_content: bool,
    /// Required justification when `allow_library_content` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_content_justification: Option<String>,
    /// When `true`, terminate the controlling process upon grant expiry.
    #[serde(default)]
    pub strict_expiry: bool,
    /// Optional elevated handle grant lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_ttl_seconds: Option<u32>,
    /// Optional interactive prompt configuration (#156).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<PromptConfig>,
    /// Optional per-rule file-size cap (bytes) for before/after SHA-256 hashing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hash_bytes: Option<u64>,
}

impl FileAccessRule {
    /// Returns `true` when `allow_library_content` has a non-empty justification.
    #[must_use]
    pub fn has_library_justification(&self) -> bool {
        self.library_content_justification
            .as_deref()
            .is_some_and(|j| !j.trim().is_empty())
    }
}

/// Registry operation targeted by an optional `registry_access` content rule.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RegistryContentOperation {
    /// Read a registry key or value.
    Read,
    /// Write or update a registry value.
    Write,
    /// Create a subkey.
    CreateKey,
    /// Delete a subkey.
    DeleteKey,
    /// Delete a registry value.
    DeleteValue,
}

impl RegistryContentOperation {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::CreateKey => "create_key",
            Self::DeleteKey => "delete_key",
            Self::DeleteValue => "delete_value",
        }
    }
}

/// Optional `registry_access` content rule for elevated key/value access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryAccessRule {
    /// Stable rule identifier.
    pub id: String,
    /// Registry key patterns (e.g. `HKLM\SOFTWARE\Vendor\App\*`).
    pub keys: Vec<String>,
    /// Optional value name wildcards (empty matches any value).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Registry operations covered by this rule.
    pub operations: Vec<RegistryContentOperation>,
    /// Mandatory controlling process matcher.
    pub controlling_process: ProcessMatcher,
    /// Action taken when this rule matches.
    pub action: ContentRuleAction,
    /// Optional interactive prompt configuration (#156).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<PromptConfig>,
}

fn default_max_hash_bytes() -> u64 {
    DEFAULT_MAX_HASH_BYTES
}

/// Policy section holding `file_access` and optional `registry_access` rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContentPolicy {
    /// File-level elevated access rules (`file_access`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_rules: Vec<FileAccessRule>,
    /// Optional registry-key elevated access rules (`registry_access`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_rules: Vec<RegistryAccessRule>,
    /// Default file-size limit in bytes for before/after SHA-256 hashing (10 MB).
    #[serde(default = "default_max_hash_bytes")]
    pub default_max_hash_bytes: u64,
}

impl Default for ContentPolicy {
    fn default() -> Self {
        Self {
            file_rules: Vec::new(),
            registry_rules: Vec::new(),
            default_max_hash_bytes: DEFAULT_MAX_HASH_BYTES,
        }
    }
}

/// Input to [`evaluate_file_access`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileAccessRequest {
    /// Target file path (source path for `rename_move`).
    pub path: String,
    /// Destination path when `operation` is [`ContentOperation::RenameMove`].
    pub destination_path: Option<String>,
    /// Requested file operation.
    pub operation: ContentOperation,
    /// Requesting controlling process.
    pub process: ControllingProcess,
    /// Ancestor processes (parent first) for `match_any_parent_in_tree`.
    pub ancestors: Vec<ControllingProcess>,
    /// Acting user SID, if known.
    pub user_sid: Option<String>,
}

/// Input to [`evaluate_registry_access`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryAccessRequest {
    /// Target registry key path.
    pub key: String,
    /// Optional target value name.
    pub value_name: Option<String>,
    /// Requested registry operation.
    pub operation: RegistryContentOperation,
    /// Requesting controlling process.
    pub process: ControllingProcess,
    /// Ancestor processes (parent first).
    pub ancestors: Vec<ControllingProcess>,
}

/// Verdict returned by content rule evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentVerdict {
    /// Grant an elevated handle (or registry operation) to the controlling process.
    ElevateAccess,
    /// Prompt the user before granting elevated access (#156).
    PromptAndElevate,
    /// Refuse the operation.
    Block,
    /// Audit only without elevating or blocking.
    Passive,
    /// No content rule matched; fall back to standard OS permissions.
    NoMatch,
}

/// Why content rule evaluation produced its verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentDecisionReason {
    /// Hard-coded executable write/create exclusion refused the target path.
    ExecutableContentRefused,
    /// `rename_move` was requested without a destination path.
    MoveMissingDestination,
    /// `rename_move` destination path matched no content rule.
    MoveDestinationUnmatched,
    /// `rename_move` destination path matched a `block` rule.
    MoveDestinationBlocked,
    /// Policy rule(s) matched.
    RuleMatched,
    /// No rule matched the request.
    NoRuleMatched,
}

/// Pure evaluation result for a `file_access` or `registry_access` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentDecision {
    /// Resulting verdict.
    pub verdict: ContentVerdict,
    /// Reason the verdict was reached.
    pub reason: ContentDecisionReason,
    /// Winning rule ID for the primary/source path.
    pub matched_rule_id: Option<String>,
    /// Winning rule ID for the destination path on `rename_move`.
    pub destination_rule_id: Option<String>,
    /// Event kind to emit, if any (`content.elevated`, `content.blocked`).
    pub event_kind: Option<&'static str>,
    /// Canonicalised target (or source) path.
    pub canonical_path: String,
    /// Canonicalised destination path for `rename_move`.
    pub canonical_destination_path: Option<String>,
    /// Whether handle expiry triggers controlling process termination.
    pub strict_expiry: bool,
    /// Effective grant lifetime in seconds for elevated access.
    pub grant_ttl_seconds: Option<u32>,
    /// Maximum file size in bytes to SHA-256 hash before/after writes.
    pub max_hash_bytes: u64,
    /// Prompt configuration when `verdict == PromptAndElevate`.
    pub prompt: Option<PromptConfig>,
}

/// Normalises a file path, expanding macros if present, resolving symlinks via
/// `resolver`, and preferring UNC spelling over mapped network drive letters.
#[must_use]
pub fn canonicalise_path(raw: &str, env: &Environment, resolver: &dyn PathResolver) -> String {
    let resolved = resolver.resolve(raw);
    let candidate = resolved.as_deref().unwrap_or(raw);
    let expanded = expand(candidate, Some(env)).unwrap_or_else(|_| candidate.to_owned());
    let norm = normalize_with(&expanded, &env.volumes);
    // Strip alternate data stream for path matching while keeping the base path.
    let base = norm.without_stream();
    // Prefer UNC form when a drive letter maps to a network share.
    prefer_unc(base, env)
}

fn prefer_unc(path: &str, env: &Environment) -> String {
    let mut chars = path.chars();
    if let (Some(drive), Some(':')) = (chars.next(), chars.next())
        && drive.is_ascii_alphabetic()
        && let Some(unc_root) = env.mapped_drives.get(&drive.to_ascii_uppercase())
    {
        let rest = &path[2..];
        return format!("{unc_root}{rest}");
    }
    path.to_owned()
}

fn compile_entry_glob(entry: &ContentPathEntry, env: &Environment) -> Option<Glob> {
    let expanded = expand(&entry.pattern, Some(env)).ok()?;
    let norm = normalize_with(&expanded, &env.volumes);
    let unc = prefer_unc(norm.without_stream(), env);
    let trimmed = unc.trim_end_matches('\\');
    let full = match entry.kind {
        PathMatchKind::File => unc,
        PathMatchKind::Folder => format!(r"{trimmed}\*"),
        PathMatchKind::RecursiveFolder => format!(r"{trimmed}\**\*"),
    };
    Some(Glob::new(&fold(&full)))
}

fn best_file_rule<'a>(
    rules: &'a [FileAccessRule],
    canonical_path: &str,
    operation: ContentOperation,
    process: &ControllingProcess,
    ancestors: &[ControllingProcess],
    env: &Environment,
) -> Option<&'a FileAccessRule> {
    let folded_target = fold(canonical_path);
    let drive_type = env.device_type_of(canonical_path);

    rules
        .iter()
        .enumerate()
        .filter_map(|(idx, rule)| {
            if !rule.operations.contains(&operation) {
                return None;
            }
            if !rule.drive_types.is_empty()
                && !drive_type.is_some_and(|dt| rule.drive_types.contains(&dt))
            {
                return None;
            }
            if !rule
                .controlling_process
                .matches_tree(process, ancestors, env)
            {
                return None;
            }
            let spec = rule
                .paths
                .iter()
                .filter_map(|entry| compile_entry_glob(entry, env))
                .filter(|g| g.matches(&folded_target))
                .map(|g| g.specificity())
                .max()?;
            Some((spec, rule.action.restrictiveness(), idx, rule))
        })
        .max_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| b.2.cmp(&a.2)))
        .map(|(_, _, _, rule)| rule)
}

/// Evaluates a `file_access` content request against `policy`.
#[must_use]
pub fn evaluate_file_access(
    policy: &ContentPolicy,
    req: &FileAccessRequest,
    env: &Environment,
    resolver: &dyn PathResolver,
) -> ContentDecision {
    let canonical_path = canonicalise_path(&req.path, env, resolver);
    let canonical_destination = req
        .destination_path
        .as_deref()
        .map(|d| canonicalise_path(d, env, resolver));

    if req.operation == ContentOperation::RenameMove && canonical_destination.is_none() {
        return ContentDecision {
            verdict: ContentVerdict::Block,
            reason: ContentDecisionReason::MoveMissingDestination,
            matched_rule_id: None,
            destination_rule_id: None,
            event_kind: Some(events::CONTENT_BLOCKED),
            canonical_path,
            canonical_destination_path: None,
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: policy.default_max_hash_bytes,
            prompt: None,
        };
    }

    let src_rule = best_file_rule(
        &policy.file_rules,
        &canonical_path,
        req.operation,
        &req.process,
        &req.ancestors,
        env,
    );

    if req.operation == ContentOperation::RenameMove {
        return evaluate_rename_move(
            policy,
            req,
            env,
            canonical_path,
            canonical_destination.unwrap_or_default(),
            src_rule,
        );
    }

    let Some(rule) = src_rule else {
        return ContentDecision {
            verdict: ContentVerdict::NoMatch,
            reason: ContentDecisionReason::NoRuleMatched,
            matched_rule_id: None,
            destination_rule_id: None,
            event_kind: None,
            canonical_path,
            canonical_destination_path: None,
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: policy.default_max_hash_bytes,
            prompt: None,
        };
    };

    finalize_single_rule(policy, req.operation, rule, canonical_path)
}

fn evaluate_rename_move(
    policy: &ContentPolicy,
    req: &FileAccessRequest,
    env: &Environment,
    canonical_src: String,
    canonical_dst: String,
    src_rule: Option<&FileAccessRule>,
) -> ContentDecision {
    let dst_rule = best_file_rule(
        &policy.file_rules,
        &canonical_dst,
        ContentOperation::RenameMove,
        &req.process,
        &req.ancestors,
        env,
    );

    // Explicit Block on either source or destination always wins.
    if let Some(sr) = src_rule
        && sr.action == ContentRuleAction::Block
    {
        return ContentDecision {
            verdict: ContentVerdict::Block,
            reason: ContentDecisionReason::RuleMatched,
            matched_rule_id: Some(sr.id.clone()),
            destination_rule_id: dst_rule.map(|r| r.id.clone()),
            event_kind: Some(events::CONTENT_BLOCKED),
            canonical_path: canonical_src,
            canonical_destination_path: Some(canonical_dst),
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: sr.max_hash_bytes.unwrap_or(policy.default_max_hash_bytes),
            prompt: None,
        };
    }
    if let Some(dr) = dst_rule
        && dr.action == ContentRuleAction::Block
    {
        return ContentDecision {
            verdict: ContentVerdict::Block,
            reason: ContentDecisionReason::MoveDestinationBlocked,
            matched_rule_id: src_rule.map(|r| r.id.clone()),
            destination_rule_id: Some(dr.id.clone()),
            event_kind: Some(events::CONTENT_BLOCKED),
            canonical_path: canonical_src,
            canonical_destination_path: Some(canonical_dst),
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: dr.max_hash_bytes.unwrap_or(policy.default_max_hash_bytes),
            prompt: None,
        };
    }

    let Some(sr) = src_rule else {
        return ContentDecision {
            verdict: ContentVerdict::NoMatch,
            reason: ContentDecisionReason::NoRuleMatched,
            matched_rule_id: None,
            destination_rule_id: dst_rule.map(|r| r.id.clone()),
            event_kind: None,
            canonical_path: canonical_src,
            canonical_destination_path: Some(canonical_dst),
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: policy.default_max_hash_bytes,
            prompt: None,
        };
    };

    let Some(dr) = dst_rule else {
        return ContentDecision {
            verdict: ContentVerdict::Block,
            reason: ContentDecisionReason::MoveDestinationUnmatched,
            matched_rule_id: Some(sr.id.clone()),
            destination_rule_id: None,
            event_kind: Some(events::CONTENT_BLOCKED),
            canonical_path: canonical_src,
            canonical_destination_path: Some(canonical_dst),
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: sr.max_hash_bytes.unwrap_or(policy.default_max_hash_bytes),
            prompt: None,
        };
    };

    // Both source and destination matched non-block rules.
    let elevates = sr.action == ContentRuleAction::ElevateAccess
        && dr.action == ContentRuleAction::ElevateAccess;
    let max_hash = sr
        .max_hash_bytes
        .or(dr.max_hash_bytes)
        .unwrap_or(policy.default_max_hash_bytes);

    if elevates {
        let both_allow_lib = sr.allow_library_content
            && sr.has_library_justification()
            && dr.allow_library_content
            && dr.has_library_justification();
        if is_blocked_executable_for_write(&canonical_src, both_allow_lib, both_allow_lib)
            || is_blocked_executable_for_write(&canonical_dst, both_allow_lib, both_allow_lib)
        {
            return ContentDecision {
                verdict: ContentVerdict::Block,
                reason: ContentDecisionReason::ExecutableContentRefused,
                matched_rule_id: Some(sr.id.clone()),
                destination_rule_id: Some(dr.id.clone()),
                event_kind: Some(events::CONTENT_BLOCKED),
                canonical_path: canonical_src,
                canonical_destination_path: Some(canonical_dst),
                strict_expiry: false,
                grant_ttl_seconds: None,
                max_hash_bytes: max_hash,
                prompt: None,
            };
        }
        let prompt = sr.prompt.clone().or_else(|| dr.prompt.clone());
        let ttl = sr
            .grant_ttl_seconds
            .unwrap_or(DEFAULT_GRANT_TTL_SECONDS)
            .min(dr.grant_ttl_seconds.unwrap_or(DEFAULT_GRANT_TTL_SECONDS))
            .clamp(1, MAX_GRANT_TTL_SECONDS);
        return ContentDecision {
            verdict: if prompt.is_some() {
                ContentVerdict::PromptAndElevate
            } else {
                ContentVerdict::ElevateAccess
            },
            reason: ContentDecisionReason::RuleMatched,
            matched_rule_id: Some(sr.id.clone()),
            destination_rule_id: Some(dr.id.clone()),
            event_kind: Some(events::CONTENT_ELEVATED),
            canonical_path: canonical_src,
            canonical_destination_path: Some(canonical_dst),
            strict_expiry: sr.strict_expiry || dr.strict_expiry,
            grant_ttl_seconds: Some(ttl),
            max_hash_bytes: max_hash,
            prompt,
        };
    }

    ContentDecision {
        verdict: ContentVerdict::Passive,
        reason: ContentDecisionReason::RuleMatched,
        matched_rule_id: Some(sr.id.clone()),
        destination_rule_id: Some(dr.id.clone()),
        event_kind: Some(events::CONTENT_ELEVATED),
        canonical_path: canonical_src,
        canonical_destination_path: Some(canonical_dst),
        strict_expiry: false,
        grant_ttl_seconds: None,
        max_hash_bytes: max_hash,
        prompt: None,
    }
}

fn finalize_single_rule(
    policy: &ContentPolicy,
    operation: ContentOperation,
    rule: &FileAccessRule,
    canonical_path: String,
) -> ContentDecision {
    let max_hash = rule.max_hash_bytes.unwrap_or(policy.default_max_hash_bytes);

    match rule.action {
        ContentRuleAction::Block => ContentDecision {
            verdict: ContentVerdict::Block,
            reason: ContentDecisionReason::RuleMatched,
            matched_rule_id: Some(rule.id.clone()),
            destination_rule_id: None,
            event_kind: Some(events::CONTENT_BLOCKED),
            canonical_path,
            canonical_destination_path: None,
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: max_hash,
            prompt: None,
        },
        ContentRuleAction::Passive => ContentDecision {
            verdict: ContentVerdict::Passive,
            reason: ContentDecisionReason::RuleMatched,
            matched_rule_id: Some(rule.id.clone()),
            destination_rule_id: None,
            event_kind: Some(events::CONTENT_ELEVATED),
            canonical_path,
            canonical_destination_path: None,
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: max_hash,
            prompt: None,
        },
        ContentRuleAction::ElevateAccess => {
            if operation.is_write_or_create()
                && is_blocked_executable_for_write(
                    &canonical_path,
                    rule.allow_library_content,
                    rule.has_library_justification(),
                )
            {
                return ContentDecision {
                    verdict: ContentVerdict::Block,
                    reason: ContentDecisionReason::ExecutableContentRefused,
                    matched_rule_id: Some(rule.id.clone()),
                    destination_rule_id: None,
                    event_kind: Some(events::CONTENT_BLOCKED),
                    canonical_path,
                    canonical_destination_path: None,
                    strict_expiry: false,
                    grant_ttl_seconds: None,
                    max_hash_bytes: max_hash,
                    prompt: None,
                };
            }
            let ttl = rule
                .grant_ttl_seconds
                .unwrap_or(DEFAULT_GRANT_TTL_SECONDS)
                .clamp(1, MAX_GRANT_TTL_SECONDS);
            ContentDecision {
                verdict: if rule.prompt.is_some() {
                    ContentVerdict::PromptAndElevate
                } else {
                    ContentVerdict::ElevateAccess
                },
                reason: ContentDecisionReason::RuleMatched,
                matched_rule_id: Some(rule.id.clone()),
                destination_rule_id: None,
                event_kind: Some(events::CONTENT_ELEVATED),
                canonical_path,
                canonical_destination_path: None,
                strict_expiry: rule.strict_expiry,
                grant_ttl_seconds: Some(ttl),
                max_hash_bytes: max_hash,
                prompt: rule.prompt.clone(),
            }
        }
    }
}

/// Evaluates an optional `registry_access` content request against `policy`.
#[must_use]
pub fn evaluate_registry_access(
    policy: &ContentPolicy,
    req: &RegistryAccessRequest,
    env: &Environment,
) -> ContentDecision {
    let canonical_key = normalise_key(&req.key, env).unwrap_or_else(|| req.key.clone());
    let folded_key = fold(&canonical_key);

    let best = policy
        .registry_rules
        .iter()
        .enumerate()
        .filter_map(|(idx, rule)| {
            if !rule.operations.contains(&req.operation) {
                return None;
            }
            if !rule
                .controlling_process
                .matches_tree(&req.process, &req.ancestors, env)
            {
                return None;
            }
            if !rule.values.is_empty() {
                let val_ok = req
                    .value_name
                    .as_deref()
                    .is_some_and(|v| rule.values.iter().any(|p| wildcard_fold_match(p, v)));
                if !val_ok {
                    return None;
                }
            }
            let spec = rule
                .keys
                .iter()
                .filter_map(|k| normalise_key(k, env))
                .map(|nk| Glob::new(&fold(&nk)))
                .filter(|g| g.matches(&folded_key))
                .map(|g| g.specificity())
                .max()?;
            Some((spec, rule.action.restrictiveness(), idx, rule))
        })
        .max_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| b.2.cmp(&a.2)))
        .map(|(_, _, _, rule)| rule);

    let Some(rule) = best else {
        return ContentDecision {
            verdict: ContentVerdict::NoMatch,
            reason: ContentDecisionReason::NoRuleMatched,
            matched_rule_id: None,
            destination_rule_id: None,
            event_kind: None,
            canonical_path: canonical_key,
            canonical_destination_path: None,
            strict_expiry: false,
            grant_ttl_seconds: None,
            max_hash_bytes: policy.default_max_hash_bytes,
            prompt: None,
        };
    };

    let (verdict, event_kind) = match rule.action {
        ContentRuleAction::Block => (ContentVerdict::Block, Some(events::CONTENT_BLOCKED)),
        ContentRuleAction::Passive => (ContentVerdict::Passive, Some(events::CONTENT_ELEVATED)),
        ContentRuleAction::ElevateAccess => (
            if rule.prompt.is_some() {
                ContentVerdict::PromptAndElevate
            } else {
                ContentVerdict::ElevateAccess
            },
            Some(events::CONTENT_ELEVATED),
        ),
    };

    ContentDecision {
        verdict,
        reason: ContentDecisionReason::RuleMatched,
        matched_rule_id: Some(rule.id.clone()),
        destination_rule_id: None,
        event_kind,
        canonical_path: canonical_key,
        canonical_destination_path: None,
        strict_expiry: false,
        grant_ttl_seconds: (rule.action == ContentRuleAction::ElevateAccess)
            .then_some(DEFAULT_GRANT_TTL_SECONDS),
        max_hash_bytes: policy.default_max_hash_bytes,
        prompt: (rule.action == ContentRuleAction::ElevateAccess)
            .then(|| rule.prompt.clone())
            .flatten(),
    }
}
