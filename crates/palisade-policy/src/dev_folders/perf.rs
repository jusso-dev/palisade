//! Performance exclusions, intermediate build-artefact ignore lists,
//! compiler temp-folder host-bound library rules, and developer-volume policies (#164).
//!
//! Performance exclusions reduce background **tracking** work (origin tagging,
//! write-time hashing, and inventory updates). They **never** relax execution
//! enforcement.

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::Timestamp;

use super::model::{
    AllowedType, DevFolder, FileOriginKind, ProcessFacts, ToolchainMatcherGroup, expand_env_vars,
    glob_match, normalize_path, path_under_root,
};

/// Built-in default intermediate non-executable build artefact ignore patterns (#164).
pub const DEFAULT_INTERMEDIATE_IGNORE_PATTERNS: &[&str] = &[
    "*.obj",
    "*.o",
    "*.pdb",
    "*.ilk",
    "*.idb",
    "*.pch",
    "*.ipch",
    "*.res",
    "*.sbr",
    "*.bsc",
    "*.tlog",
    "*.lastbuildstate",
    "*.cache",
    "*.d",
    "*.rlib",
    "*.rmeta",
    "*.map",
    "*.tsbuildinfo",
];

/// Common build-cache path patterns for performance exclusions.
pub const DEFAULT_BUILD_CACHE_PATHS: &[&str] = &[
    "**\\node_modules\\**",
    "**\\target\\**",
    "**\\bin\\**",
    "**\\obj\\**",
    "**\\.git\\objects\\**",
];

/// Executable or script extensions that are never permitted on the intermediate ignore list.
const FORBIDDEN_IGNORE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "msi", "msp", "ps1", "bat", "cmd", "com", "scr", "vbs", "vbe", "js",
    "jse", "hta", "wsf", "wsh", "ocx", "cpl",
];

/// Error returned when editing [`IntermediateIgnoreList`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntermediateIgnoreError {
    /// Pattern was empty or whitespace.
    EmptyPattern,
    /// Pattern matches an executable or script extension.
    ExecutableExtensionForbidden(String),
}

impl fmt::Display for IntermediateIgnoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPattern => f.write_str("intermediate ignore pattern cannot be empty"),
            Self::ExecutableExtensionForbidden(pat) => {
                write!(
                    f,
                    "pattern '{pat}' targets an executable extension and cannot be ignored"
                )
            }
        }
    }
}

impl std::error::Error for IntermediateIgnoreError {}

/// Editable list of non-executable intermediate build artefact patterns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntermediateIgnoreList {
    /// Filename glob patterns (for example `"*.obj"`, `"*.pdb"`).
    pub patterns: Vec<String>,
}

impl Default for IntermediateIgnoreList {
    fn default() -> Self {
        Self {
            patterns: DEFAULT_INTERMEDIATE_IGNORE_PATTERNS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl IntermediateIgnoreList {
    /// Adds a non-executable pattern to the ignore list (deduplicated case-insensitively).
    ///
    /// # Errors
    ///
    /// Returns [`IntermediateIgnoreError::EmptyPattern`] if `pattern` is blank, or
    /// [`IntermediateIgnoreError::ExecutableExtensionForbidden`] if it targets an
    /// executable or script extension.
    pub fn add(&mut self, pattern: impl Into<String>) -> Result<(), IntermediateIgnoreError> {
        let pat = pattern.into().trim().to_owned();
        if pat.is_empty() {
            return Err(IntermediateIgnoreError::EmptyPattern);
        }
        if is_executable_ignore_pattern(&pat) {
            return Err(IntermediateIgnoreError::ExecutableExtensionForbidden(pat));
        }
        if !self.patterns.iter().any(|p| p.eq_ignore_ascii_case(&pat)) {
            self.patterns.push(pat);
        }
        Ok(())
    }

    /// Removes a pattern from the ignore list (case-insensitive). Returns `true` if removed.
    pub fn remove(&mut self, pattern: &str) -> bool {
        let before = self.patterns.len();
        self.patterns.retain(|p| !p.eq_ignore_ascii_case(pattern));
        self.patterns.len() < before
    }

    /// Returns `true` if `file_path`'s leaf filename matches any configured ignore pattern.
    #[must_use]
    pub fn matches(&self, file_path: &str) -> bool {
        let norm = normalize_path(file_path);
        let leaf = norm.rsplit('\\').next().unwrap_or(&norm);
        self.patterns.iter().any(|pat| glob_match(pat, leaf))
    }
}

/// Returns `true` if an ignore pattern would suppress an executable or script extension.
#[must_use]
pub(crate) fn is_executable_ignore_pattern(pattern: &str) -> bool {
    let lower = pattern.trim().to_ascii_lowercase();
    if lower == "*" || lower == "*.*" {
        return true;
    }
    let Some((_, ext)) = lower.rsplit_once('.') else {
        return false;
    };
    if ext.contains('*') || ext.contains('?') {
        return true;
    }
    FORBIDDEN_IGNORE_EXTENSIONS.contains(&ext)
}

/// Process matcher for a [`PerfExclusion`].
///
/// Must include at least one of `path_pattern` or `signer_subject`, **plus**
/// `product_name`. Hash-only or publisher-only matchers are rejected by the linter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfProcessMatcher {
    /// Image path pattern (case-insensitive glob).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    /// Verified Authenticode signer subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_subject: Option<String>,
    /// Required PE product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Optional 64-hex-character SHA-256 hash (never sufficient on its own).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl PerfProcessMatcher {
    /// Returns `true` if the matcher satisfies the strong-identity requirement:
    /// `(path_pattern OR signer_subject) AND product_name`.
    #[must_use]
    pub fn has_strong_identity(&self) -> bool {
        let has_path_or_signer = self
            .path_pattern
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || self
                .signer_subject
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        let has_product = self
            .product_name
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        has_path_or_signer && has_product
    }

    /// Evaluates whether `process` matches this strong-identity matcher.
    #[must_use]
    pub fn matches(&self, process: &ProcessFacts) -> bool {
        if !self.has_strong_identity() {
            return false;
        }
        if let Some(pat) = &self.path_pattern
            && !glob_match(pat, &process.image_path)
        {
            return false;
        }
        if let Some(signer) = &self.signer_subject
            && !process
                .signer_subject
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(signer))
        {
            return false;
        }
        if let Some(product) = &self.product_name
            && !process
                .product_name
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(product))
        {
            return false;
        }
        if let Some(hash) = &self.sha256
            && !process
                .sha256
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(hash))
        {
            return false;
        }
        true
    }
}

/// Effect of a matched [`PerfExclusion`]: tracking reductions only, never enforcement bypass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackingEffect {
    /// Skip writing Palisade origin tags on file create/write.
    pub skip_origin_tagging: bool,
    /// Skip write-time SHA-256 hashing.
    pub skip_write_hash: bool,
    /// Skip file-inventory table updates.
    pub skip_inventory_update: bool,
    /// Always `false`: performance exclusions never relax execution enforcement.
    pub relax_enforcement: bool,
}

const fn default_true() -> bool {
    true
}

/// Tracking-only performance exclusion (`perf_exclusion`, #164).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfExclusion {
    /// Stable identifier of this performance exclusion.
    pub id: String,
    /// Optional strong-identity process matcher (`(path || signer) && product_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<PerfProcessMatcher>,
    /// Build-cache or high-churn path globs (for example `**\node_modules\**`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Invariant flag: must always be `true` (never relaxes enforcement).
    #[serde(default = "default_true")]
    pub tracking_only: bool,
    /// Accountable owner.
    pub owner: String,
    /// Technical justification.
    pub justification: String,
    /// UTC timestamp when this exclusion expires.
    pub expires_at: Timestamp,
}

impl PerfExclusion {
    /// Tracking-only effect produced when this exclusion matches a file write.
    #[must_use]
    pub const fn tracking_effect(&self) -> TrackingEffect {
        TrackingEffect {
            skip_origin_tagging: true,
            skip_write_hash: true,
            skip_inventory_update: true,
            relax_enforcement: false,
        }
    }

    /// Returns `true` if `file_path` matches any configured path glob.
    #[must_use]
    pub fn matches_path(&self, file_path: &str) -> bool {
        self.paths.iter().any(|pat| glob_match(pat, file_path))
    }

    /// Returns `true` if `writer` and `file_path` satisfy this exclusion at `now`.
    ///
    /// When both `process` and `paths` are specified, both must match.
    /// When only one is specified, that scope must match.
    #[must_use]
    pub fn matches_write(&self, file_path: &str, writer: &ProcessFacts, now: Timestamp) -> bool {
        if !self.tracking_only || now >= self.expires_at {
            return false;
        }
        let has_proc = self.process.is_some();
        let has_paths = !self.paths.is_empty();
        if !has_proc && !has_paths {
            return false;
        }
        let proc_ok = self.process.as_ref().is_none_or(|p| p.matches(writer));
        let path_ok = !has_paths || self.matches_path(file_path);
        proc_ok && path_ok
    }
}

/// Host-bound library rule for `%TEMP%` DLLs written by in-process compilers (#164).
///
/// DLLs tracked with [`FileOriginKind::CompilerTemp`] are permitted to load **only**
/// into the exact process instance that created them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompilerTempRule {
    /// Whether host-bound `compiler_temp` loads are enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Temp root patterns (defaults to `["%TEMP%", "%TMP%"]`).
    #[serde(default = "default_temp_roots")]
    pub temp_roots: Vec<String>,
    /// Optional matcher group restricting which host compilers may use `compiler_temp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_compilers: Option<ToolchainMatcherGroup>,
    /// Maximum age in seconds of a compiler-temp DLL before it is no longer eligible.
    #[serde(default = "default_compiler_temp_max_age_secs")]
    pub max_age_secs: u64,
}

fn default_temp_roots() -> Vec<String> {
    vec!["%TEMP%".to_owned(), "%TMP%".to_owned()]
}

const fn default_compiler_temp_max_age_secs() -> u64 {
    3_600
}

impl Default for CompilerTempRule {
    fn default() -> Self {
        Self {
            enabled: true,
            temp_roots: default_temp_roots(),
            allowed_compilers: None,
            max_age_secs: default_compiler_temp_max_age_secs(),
        }
    }
}

/// Inputs for evaluating a `%TEMP%` compiler DLL load against [`CompilerTempRule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompilerTempLoadRequest {
    /// Full path to the library being loaded.
    pub library_path: String,
    /// Recorded file origin kind.
    pub origin_kind: FileOriginKind,
    /// Whether the origin tag was cryptographically verified against the local origin DB.
    pub origin_verified: bool,
    /// Process that created the DLL.
    pub creator: ProcessFacts,
    /// Process attempting to load the DLL.
    pub loader: ProcessFacts,
    /// Timestamp when the DLL was created.
    pub created_at: Timestamp,
    /// Current evaluation timestamp.
    pub now: Timestamp,
    /// Environment map used to expand `%TEMP%` / `%TMP%`.
    pub env_vars: BTreeMap<String, String>,
}

/// Reason a `compiler_temp` library load was denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilerTempDenyReason {
    /// The `compiler_temp` rule is disabled.
    RuleDisabled,
    /// The target file is not a `.dll`.
    NotDll,
    /// The file does not reside under a configured temp root.
    OutsideTempRoot,
    /// The file's origin is not `compiler_temp`.
    NotCompilerTempOrigin,
    /// The origin tag failed verification.
    UnverifiedOrigin,
    /// Loader process does not match the creating process (host-bound violation).
    CrossProcessLoad,
    /// Creating compiler process is not in `allowed_compilers`.
    CompilerNotApproved,
    /// File exceeded `max_age_secs` or has a future creation timestamp.
    Expired,
}

/// Decision for a host-bound `compiler_temp` library load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompilerTempDecision {
    /// Allowed to load into the exact creating host process.
    AllowHostBound {
        /// Creating/loading process identifier.
        host_pid: u32,
        /// Creating/loading process image path.
        host_image: String,
    },
    /// Denied for the stated reason.
    Deny(CompilerTempDenyReason),
}

impl CompilerTempRule {
    /// Evaluates whether a DLL load from `%TEMP%` satisfies the host-bound library rule.
    #[must_use]
    pub fn evaluate_load(&self, req: &CompilerTempLoadRequest) -> CompilerTempDecision {
        if !self.enabled {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::RuleDisabled);
        }
        if AllowedType::from_path(&req.library_path) != AllowedType::Dll {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::NotDll);
        }
        let under_temp = self.temp_roots.iter().any(|root| {
            expand_env_vars(root, &req.env_vars)
                .is_ok_and(|expanded| path_under_root(&expanded, &req.library_path))
        });
        if !under_temp {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::OutsideTempRoot);
        }
        if req.origin_kind != FileOriginKind::CompilerTemp {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::NotCompilerTempOrigin);
        }
        if !req.origin_verified {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::UnverifiedOrigin);
        }
        let same_host_process = req.creator.pid == req.loader.pid
            && req.creator.start_time_secs == req.loader.start_time_secs
            && req
                .creator
                .image_path
                .eq_ignore_ascii_case(&req.loader.image_path);
        if !same_host_process {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::CrossProcessLoad);
        }
        if let Some(compilers) = &self.allowed_compilers
            && !compilers.matches(&req.creator)
        {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::CompilerNotApproved);
        }
        let age = req.now.0.checked_sub(req.created_at.0);
        let age_ok = age
            .and_then(|secs| u64::try_from(secs).ok())
            .is_some_and(|secs| secs <= self.max_age_secs);
        if !age_ok {
            return CompilerTempDecision::Deny(CompilerTempDenyReason::Expired);
        }
        CompilerTempDecision::AllowHostBound {
            host_pid: req.loader.pid,
            host_image: req.loader.image_path.clone(),
        }
    }
}

/// Tenant opt-in marking a specific OS developer volume as `trusted_dev_volume`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedDevVolume {
    /// OS volume identifier or mount point (for example `D:` or `\\?\Volume{...}`).
    pub volume_id: String,
    /// Linked [`DevFolder::id`] whose semantics govern executions on this volume.
    pub dev_folder_id: String,
    /// Invariant: ACL safety validation always applies (must remain `true`).
    #[serde(default = "default_true")]
    pub require_acl_validation: bool,
}

/// Policy for OS-level developer volumes (#164).
///
/// The Palisade filter attaches to developer volumes by default. A tenant may
/// opt a volume into `trusted_dev_volume`, which applies full dev-folder and
/// ACL semantics — never an unenforced bypass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevVolumePolicy {
    /// Invariant: Palisade attaches its filter to OS developer volumes by default.
    #[serde(default = "default_true")]
    pub attach_filter_by_default: bool,
    /// Volumes opted into `trusted_dev_volume` dev-folder semantics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_volumes: Vec<TrustedDevVolume>,
}

impl Default for DevVolumePolicy {
    fn default() -> Self {
        Self {
            attach_filter_by_default: true,
            trusted_volumes: Vec::new(),
        }
    }
}

/// Enforcement decision for an OS developer volume.
///
/// By construction there is no "unenforced" variant: the filter always attaches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevVolumeDecision {
    /// Filter attached with standard enforcement (not marked `trusted_dev_volume`).
    AttachAndEnforceStandard,
    /// Filter attached with scoped dev-folder semantics and mandatory ACL validation.
    AttachWithDevFolderSemantics {
        /// Linked development-folder policy identifier.
        dev_folder_id: String,
    },
}

impl DevVolumePolicy {
    /// Resolves how the agent treats an OS developer volume identified by `volume_id`.
    #[must_use]
    pub fn decide(&self, volume_id: &str) -> DevVolumeDecision {
        let target = normalize_path(volume_id);
        for entry in &self.trusted_volumes {
            if normalize_path(&entry.volume_id).eq_ignore_ascii_case(&target)
                && entry.require_acl_validation
            {
                return DevVolumeDecision::AttachWithDevFolderSemantics {
                    dev_folder_id: entry.dev_folder_id.clone(),
                };
            }
        }
        DevVolumeDecision::AttachAndEnforceStandard
    }
}

/// Combined policy section for development folders and performance exclusions (#164).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevFoldersPolicy {
    /// Scoped development-folder exemptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dev_folders: Vec<DevFolder>,
    /// Tracking-only performance exclusions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub perf_exclusions: Vec<PerfExclusion>,
    /// Editable non-executable intermediate build-artefact ignore list.
    #[serde(default)]
    pub intermediate_ignores: IntermediateIgnoreList,
    /// Host-bound library rule for `%TEMP%` in-process compiler DLLs.
    #[serde(default)]
    pub compiler_temp: CompilerTempRule,
    /// OS developer-volume attachment policy.
    #[serde(default)]
    pub dev_volume_policy: DevVolumePolicy,
}
