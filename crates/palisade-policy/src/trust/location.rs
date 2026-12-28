//! Trusted deployment sources: distribution tools, locations/shares, and HTTPS URLs (#116).

use palisade_core::path::{PathKind, normalize as normalize_win_path};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::installer::{
    DEFAULT_CHAINED_MAX_DEPTH, DEFAULT_SESSION_TTL_SECS, InstallerGrant, InstallerLogLevel,
    InstallerMode, InstallerValidationConfig, TrustedInstaller, validate_trusted_installer,
};
use super::{
    MAX_TRUST_PATH_BYTES, ObservedSigner, ProcessIdentityAnchor, RegisterMetadata, SignerAnchor,
    TrustValidationIssue, basename, is_absolute_windows_path, path_under_scope,
    validate_register_metadata,
};

/// Default ACL re-verification interval for [`TrustedLocation`] (6 hours, #116).
pub const DEFAULT_ACL_RECHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;

/// Default maximum archive nesting depth during a deep crawl (#116).
pub const DEFAULT_DEEP_CRAWL_DEPTH: usize = 3;

/// Hard upper bound on archive nesting depth during a deep crawl (#116).
pub const MAX_DEEP_CRAWL_DEPTH: usize = 4;

/// Default maximum total uncompressed bytes expanded during a single deep crawl (10 GiB, #116).
pub const DEFAULT_DEEP_CRAWL_MAX_TOTAL_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Default per-entry uncompressed size cap during deep crawl (128 MiB).
pub const DEFAULT_DEEP_CRAWL_MAX_ENTRY_BYTES: u64 = 128 * 1024 * 1024;

/// Default maximum entries visited in one deep crawl.
pub const DEFAULT_DEEP_CRAWL_MAX_ENTRIES: usize = 50_000;

/// Built-in software distribution tool presets (#116).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DistributionToolPreset {
    /// OS-vendor enterprise configuration-management agent.
    ConfigManagementAgent,
    /// MDM management extension agent (32-bit and 64-bit).
    MdmManagementExtension,
    /// Generic third-party endpoint management suite A.
    EndpointManagementSuiteA,
    /// Generic third-party endpoint management suite B.
    EndpointManagementSuiteB,
    /// Generic third-party endpoint management suite C.
    EndpointManagementSuiteC,
    /// OS package manager (`winget`) with source restrictions.
    WindowsPackageManager,
    /// Community package manager with configurable binary identity.
    CommunityPackageManager,
    /// OS update and delivery-optimisation pipeline.
    OsUpdateDelivery,
}

/// First-class software distribution tool trust source (#116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DistributionToolSource {
    /// Stable source identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Optional built-in preset that generated this source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<DistributionToolPreset>,
    /// Underlying trusted installer designations (#114).
    pub installer_designations: Vec<TrustedInstaller>,
    /// Inheritance mode (defaults to [`InstallerMode::Chained`]).
    #[serde(default)]
    pub mode: InstallerMode,
    /// Local package cache paths written and executed by the distribution tool.
    #[serde(default)]
    pub include_content_cache_paths: Vec<String>,
    /// Optional allowed repository/package source URLs or IDs (package managers).
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    /// Managed preset version string.
    #[serde(default = "default_preset_version")]
    pub version: String,
}

fn default_preset_version() -> String {
    "1.0.0".to_owned()
}

/// Generates a signer-anchored [`DistributionToolSource`] template for `preset` (#116).
#[must_use]
pub fn distribution_tool_preset_template(preset: DistributionToolPreset) -> DistributionToolSource {
    let make_inst = |id: &str, name: &str, path: &str, publisher: &str, orig: &str, scope: &str| {
        TrustedInstaller {
            id: id.to_owned(),
            name: name.to_owned(),
            comment: "Generated from distribution tool preset".to_owned(),
            identity: ProcessIdentityAnchor {
                path: Some(path.to_owned()),
                signer: Some(SignerAnchor {
                    publisher: publisher.to_owned(),
                    product: Some(name.to_owned()),
                    leaf_thumbprint_sha256: None,
                    min_version: Some("1.0.0.0".to_owned()),
                }),
                sha256: None,
                original_filename: Some(orig.to_owned()),
            },
            mode: InstallerMode::Chained,
            grants: vec![InstallerGrant::Update],
            max_depth: DEFAULT_CHAINED_MAX_DEPTH,
            ttl_secs: DEFAULT_SESSION_TTL_SECS,
            scope_paths: vec![scope.to_owned()],
            parent_qualifier: None,
            library_qualifier: None,
            user_qualifier: None,
            log_level: InstallerLogLevel::Summary,
            allow_script_updater: false,
            allow_user_writable_path: false,
            allow_user_writable_reason: None,
            tag_all_files: false,
            expires_at_unix_secs: None,
            register: None,
        }
    };

    match preset {
        DistributionToolPreset::ConfigManagementAgent => DistributionToolSource {
            id: "dist-config-mgmt".to_owned(),
            name: "Configuration Management Agent".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-ccm-exec",
                "Configuration Management Service",
                r"C:\Windows\CCM\CcmExec.exe",
                "OS Vendor",
                "CcmExec.exe",
                r"C:\Program Files",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: vec![r"C:\Windows\ccmcache".to_owned()],
            allowed_sources: Vec::new(),
            version: default_preset_version(),
        },
        DistributionToolPreset::MdmManagementExtension => DistributionToolSource {
            id: "dist-mdm-ext".to_owned(),
            name: "MDM Management Extension".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-mdm-ext-agent",
                "MDM Management Extension Agent",
                r"C:\Program Files (x86)\MDMManagementExtension\AgentExecutor.exe",
                "OS Vendor",
                "AgentExecutor.exe",
                r"C:\Program Files",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: vec![r"C:\Windows\IMECache".to_owned()],
            allowed_sources: Vec::new(),
            version: default_preset_version(),
        },
        DistributionToolPreset::EndpointManagementSuiteA => DistributionToolSource {
            id: "dist-ems-a".to_owned(),
            name: "Endpoint Management Suite A".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-ems-a",
                "Endpoint Suite A Agent",
                r"C:\Program Files\EndpointSuiteA\Agent\deploy_agent.exe",
                "Endpoint Management Vendor A",
                "deploy_agent.exe",
                r"C:\Program Files",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: vec![r"C:\ProgramData\EndpointSuiteA\Cache".to_owned()],
            allowed_sources: Vec::new(),
            version: default_preset_version(),
        },
        DistributionToolPreset::EndpointManagementSuiteB => DistributionToolSource {
            id: "dist-ems-b".to_owned(),
            name: "Endpoint Management Suite B".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-ems-b",
                "Endpoint Suite B Agent",
                r"C:\Program Files\EndpointSuiteB\Agent\pkg_agent.exe",
                "Endpoint Management Vendor B",
                "pkg_agent.exe",
                r"C:\Program Files",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: vec![r"C:\ProgramData\EndpointSuiteB\Cache".to_owned()],
            allowed_sources: Vec::new(),
            version: default_preset_version(),
        },
        DistributionToolPreset::EndpointManagementSuiteC => DistributionToolSource {
            id: "dist-ems-c".to_owned(),
            name: "Endpoint Management Suite C".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-ems-c",
                "Endpoint Suite C Agent",
                r"C:\Program Files\EndpointSuiteC\Agent\sw_dist.exe",
                "Endpoint Management Vendor C",
                "sw_dist.exe",
                r"C:\Program Files",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: vec![r"C:\ProgramData\EndpointSuiteC\Cache".to_owned()],
            allowed_sources: Vec::new(),
            version: default_preset_version(),
        },
        DistributionToolPreset::WindowsPackageManager => DistributionToolSource {
            id: "dist-win-pkg-mgr".to_owned(),
            name: "Windows Package Manager".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-winget",
                "Windows Package Manager CLI",
                r"C:\Program Files\WindowsApps\AppInstaller*\winget.exe",
                "OS Vendor",
                "winget.exe",
                r"C:\Program Files",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: Vec::new(),
            allowed_sources: vec!["https://packages.example.internal/source".to_owned()],
            version: default_preset_version(),
        },
        DistributionToolPreset::CommunityPackageManager => DistributionToolSource {
            id: "dist-community-pkg-mgr".to_owned(),
            name: "Community Package Manager".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-community-pkg",
                "Community Package Manager CLI",
                r"C:\ProgramData\PkgMgr\bin\pkgmgr.exe",
                "Community Package Maintainers",
                "pkgmgr.exe",
                r"C:\Program Files",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: vec![r"C:\ProgramData\PkgMgr\lib".to_owned()],
            allowed_sources: vec!["https://repo.example.internal/packages".to_owned()],
            version: default_preset_version(),
        },
        DistributionToolPreset::OsUpdateDelivery => DistributionToolSource {
            id: "dist-os-update".to_owned(),
            name: "OS Update and Delivery Optimisation".to_owned(),
            preset: Some(preset),
            installer_designations: vec![make_inst(
                "inst-tiworker",
                "OS Servicing Stack Worker",
                r"C:\Windows\WinSxS\*\TiWorker.exe",
                "OS Vendor",
                "TiWorker.exe",
                r"C:\Windows",
            )],
            mode: InstallerMode::Chained,
            include_content_cache_paths: vec![r"C:\Windows\SoftwareDistribution".to_owned()],
            allowed_sources: Vec::new(),
            version: default_preset_version(),
        },
    }
}

/// Validates a [`DistributionToolSource`] and all of its underlying installer designations.
#[must_use]
pub fn validate_distribution_tool(
    source: &DistributionToolSource,
    strict_mode: bool,
) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    if source.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "dist_id_empty",
            "id",
            "distribution tool id must not be empty",
        ));
    }
    if source.installer_designations.is_empty() {
        issues.push(TrustValidationIssue::error(
            "dist_no_installers",
            "installer_designations",
            "distribution tool source must contain at least one installer designation",
        ));
    }
    let cfg = InstallerValidationConfig {
        strict_mode,
        ..InstallerValidationConfig::default()
    };
    for (idx, inst) in source.installer_designations.iter().enumerate() {
        for mut issue in validate_trusted_installer(inst, &cfg, false) {
            issue.field = format!("installer_designations[{idx}].{}", issue.field);
            issues.push(issue);
        }
    }
    for (idx, path) in source.include_content_cache_paths.iter().enumerate() {
        if !is_absolute_windows_path(path) || path.contains('/') {
            issues.push(TrustValidationIssue::error(
                "dist_invalid_cache_path",
                format!("include_content_cache_paths[{idx}]"),
                "content cache path must be an absolute Windows path using `\\` separators",
            ));
        }
    }
    for (idx, repo) in source.allowed_sources.iter().enumerate() {
        if !repo.to_ascii_lowercase().starts_with("https://") {
            issues.push(TrustValidationIssue::error(
                "dist_allowed_source_not_https",
                format!("allowed_sources[{idx}]"),
                "package manager allowed_sources entries must use https://",
            ));
        }
    }
    issues
}

/// Rights granted to a [`TrustedLocation`] (#116).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LocationGrant {
    /// Files inside the location may execute.
    Execute,
    /// Processes started from the location receive chained updater rights (#114).
    Update,
}

/// Enforcement action when a [`TrustedLocation`] fails continuous ACL verification (#116).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnsafeLocationAction {
    /// Immediately suspend trust for the location and emit a `location_unsafe` alert (default).
    #[default]
    SuspendTrust,
    /// Emit an alert without suspending trust (requires explicit justification; disallowed in strict mode).
    WarnOnly,
}

/// Default policy for UNC network shares not matched by an explicit allow rule (#116).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NetworkDefaultPolicy {
    /// Deny execution from unmatched UNC paths (default).
    #[default]
    Deny,
    /// Owner trust does not apply; ordinary rules still decide.
    OwnerTrustNa,
}

/// Default policy for removable media (#116).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RemovableDefaultTrust {
    /// No implicit trust on removable media (default).
    #[default]
    None,
    /// Only signer or hash rules may allow files on removable media.
    SignatureOnly,
}

/// Bounded archive deep-crawl configuration for a [`TrustedLocation`] (#116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeepCrawlConfig {
    /// Expand supported archives during hash-snapshot crawls.
    #[serde(default)]
    pub enabled: bool,
    /// Maximum archive nesting depth (default 3, hard cap 4).
    #[serde(default = "default_crawl_depth")]
    pub max_depth: usize,
    /// Maximum total uncompressed bytes extracted across one crawl.
    #[serde(default = "default_crawl_total_bytes")]
    pub max_total_bytes: u64,
    /// Maximum uncompressed bytes for any single archive entry.
    #[serde(default = "default_crawl_entry_bytes")]
    pub max_entry_bytes: u64,
    /// Maximum number of archive entries inspected in one crawl.
    #[serde(default = "default_crawl_entries")]
    pub max_entries: usize,
    /// Pre-designate discovered installers as hash-identified trusted installers.
    #[serde(default)]
    pub designate_installers: bool,
}

const fn default_crawl_depth() -> usize {
    DEFAULT_DEEP_CRAWL_DEPTH
}
const fn default_crawl_total_bytes() -> u64 {
    DEFAULT_DEEP_CRAWL_MAX_TOTAL_BYTES
}
const fn default_crawl_entry_bytes() -> u64 {
    DEFAULT_DEEP_CRAWL_MAX_ENTRY_BYTES
}
const fn default_crawl_entries() -> usize {
    DEFAULT_DEEP_CRAWL_MAX_ENTRIES
}

impl Default for DeepCrawlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_depth: DEFAULT_DEEP_CRAWL_DEPTH,
            max_total_bytes: DEFAULT_DEEP_CRAWL_MAX_TOTAL_BYTES,
            max_entry_bytes: DEFAULT_DEEP_CRAWL_MAX_ENTRY_BYTES,
            max_entries: DEFAULT_DEEP_CRAWL_MAX_ENTRIES,
            designate_installers: false,
        }
    }
}

/// Trusted local directory, UNC share, or DFS target path (#116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedLocation {
    /// Stable location identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Local path, UNC `\\server\share\path`, or DFS namespace path.
    /// Wildcards are permitted only as whole path components (`\apps\*\bin`).
    pub path: String,
    /// Whether child subdirectories are included.
    #[serde(default = "default_true")]
    pub include_subfolders: bool,
    /// Excluded descendant paths.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Granted rights (`execute` and/or `update`).
    #[serde(default = "default_location_grants")]
    pub grants: Vec<LocationGrant>,
    /// Optional process identity restricting who may execute or copy from this location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_qualifier: Option<String>,
    /// Require valid Authenticode signature on files inside this location.
    #[serde(default)]
    pub require_signature: bool,
    /// Use hash-snapshot crawling instead of live path trust (recommended for UNC shares).
    #[serde(default)]
    pub hash_snapshot: bool,
    /// Optional bounded deep-crawl configuration for archives.
    #[serde(default)]
    pub deep_crawl: DeepCrawlConfig,
    /// Action taken when continuous ACL verification marks the location unsafe.
    #[serde(default)]
    pub on_unsafe_acl: UnsafeLocationAction,
    /// Justification required when `on_unsafe_acl == WarnOnly`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warn_only_reason: Option<String>,
    /// Continuous ACL re-check interval in seconds (default 6 hours).
    #[serde(default = "default_acl_interval")]
    pub acl_recheck_interval_secs: u64,
    /// Whether this location resides on removable media.
    #[serde(default)]
    pub is_removable: bool,
    /// Explicit hardware device ID / serial required whenever `is_removable == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removable_device_id: Option<String>,
    /// Optional UTC Unix expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_secs: Option<i64>,
    /// Exception-register governance fields (#124).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<RegisterMetadata>,
}

const fn default_true() -> bool {
    true
}
fn default_location_grants() -> Vec<LocationGrant> {
    vec![LocationGrant::Execute]
}
const fn default_acl_interval() -> u64 {
    DEFAULT_ACL_RECHECK_INTERVAL_SECS
}

impl TrustedLocation {
    /// Returns whether [`Self::path`] targets a UNC or DFS network share.
    #[must_use]
    pub fn is_unc(&self) -> bool {
        normalize_win_path(&self.path).kind() == PathKind::Unc
    }

    /// Returns whether `candidate_path` falls within this location and outside `exclude_paths`.
    #[must_use]
    pub fn matches_path(&self, candidate_path: &str) -> bool {
        if !path_under_scope(&self.path, candidate_path, self.include_subfolders) {
            return false;
        }
        !self
            .exclude_paths
            .iter()
            .any(|excl| path_under_scope(excl, candidate_path, true))
    }
}

/// Validates a [`TrustedLocation`] for path syntax, whole-component wildcards,
/// ACL enforcement settings, removable-media rules, and bounded crawl caps (#116).
#[must_use]
pub fn validate_trusted_location(
    loc: &TrustedLocation,
    strict_mode: bool,
    now_unix_secs: Option<i64>,
) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    if loc.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "location_id_empty",
            "id",
            "trusted location id must not be empty",
        ));
    }
    if loc.grants.is_empty() {
        issues.push(TrustValidationIssue::error(
            "location_grants_empty",
            "grants",
            "trusted location must specify at least one grant (execute or update)",
        ));
    }
    if loc.path.is_empty()
        || loc.path.len() > MAX_TRUST_PATH_BYTES
        || loc.path.contains('/')
        || !is_absolute_windows_path(&loc.path)
    {
        issues.push(TrustValidationIssue::error(
            "location_path_invalid",
            "path",
            "trusted location path must be an absolute Windows local, UNC, or DFS path using `\\`",
        ));
    } else {
        if loc.path.contains("**") {
            issues.push(TrustValidationIssue::error(
                "location_double_wildcard",
                "path",
                "`**` wildcards are forbidden in trusted location paths",
            ));
        }
        // Wildcards are allowed only as whole path components (e.g. `\apps\*\bin`).
        for seg in loc.path.split('\\').filter(|s| !s.is_empty()) {
            if seg.contains(['*', '?']) && seg != "*" {
                issues.push(TrustValidationIssue::error(
                    "location_partial_wildcard_component",
                    "path",
                    format!(
                        "wildcard segment `{seg}` must be a whole path component (`*`) only (#116)"
                    ),
                ));
                break;
            }
        }
    }

    if loc.on_unsafe_acl == UnsafeLocationAction::WarnOnly {
        if strict_mode {
            issues.push(TrustValidationIssue::error(
                "location_warn_only_forbidden_strict",
                "on_unsafe_acl",
                "warn_only on unsafe ACL is forbidden in strict mode; use suspend_trust",
            ));
        } else if loc
            .warn_only_reason
            .as_deref()
            .is_none_or(|r| r.trim().is_empty())
        {
            issues.push(TrustValidationIssue::error(
                "location_warn_only_requires_reason",
                "warn_only_reason",
                "warn_only on unsafe ACL requires a non-empty warn_only_reason",
            ));
        }
    }

    if loc.acl_recheck_interval_secs == 0 {
        issues.push(TrustValidationIssue::error(
            "location_acl_recheck_zero",
            "acl_recheck_interval_secs",
            "continuous ACL re-check interval must be > 0",
        ));
    }

    if loc.is_removable {
        if loc
            .removable_device_id
            .as_deref()
            .is_none_or(|d| d.trim().is_empty())
        {
            issues.push(TrustValidationIssue::error(
                "location_removable_requires_device_id",
                "removable_device_id",
                "removable media trusted locations require an explicit device identity qualifier",
            ));
        }
        if loc.deep_crawl.enabled {
            issues.push(TrustValidationIssue::error(
                "location_removable_no_auto_crawl",
                "deep_crawl.enabled",
                "removable media locations must never be crawled automatically (#116)",
            ));
        }
    }

    if loc.deep_crawl.max_depth == 0 || loc.deep_crawl.max_depth > MAX_DEEP_CRAWL_DEPTH {
        issues.push(TrustValidationIssue::error(
            "location_deep_crawl_depth_invalid",
            "deep_crawl.max_depth",
            format!("deep_crawl.max_depth must be between 1 and {MAX_DEEP_CRAWL_DEPTH}"),
        ));
    }

    if loc.is_unc() && !loc.require_signature && !loc.hash_snapshot {
        issues.push(TrustValidationIssue::warning(
            "location_unc_unpinned",
            "require_signature",
            "UNC shares should enable require_signature or hash_snapshot mode (#116)",
        ));
    }

    if let (Some(now), Some(meta)) = (now_unix_secs, loc.register.as_ref()) {
        validate_register_metadata(meta, now, "register", &mut issues);
    }

    issues
}

/// Trusted HTTPS download URL origin (#116).
///
/// Requires `https://` scheme AND cryptographic signer anchoring (`require_signature = true`
/// with at least one valid entry in `required_signers`). Bare HTTP or unsigned URL trust
/// is unconditionally rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedUrlSource {
    /// Stable URL trust source identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// HTTPS URL pattern: `https://<exact-host-or-*.domain>/<optional-path-prefix>`.
    pub pattern: String,
    /// Signature requirement (must be `true`; unsigned URL trust is rejected).
    #[serde(default = "default_true")]
    pub require_signature: bool,
    /// Required Authenticode signer/publisher anchors (must be non-empty).
    pub required_signers: Vec<SignerAnchor>,
    /// Optional list of browser executable basenames permitted to satisfy this source.
    #[serde(default)]
    pub browsers: Vec<String>,
    /// When `true` (default), every hop in a redirect chain must match [`Self::pattern`].
    #[serde(default = "default_true")]
    pub strict_redirects: bool,
    /// Optional UTC Unix expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_secs: Option<i64>,
    /// Exception-register governance fields (#124).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<RegisterMetadata>,
}

/// Parsed HTTPS URL components used for safe pattern validation and matching.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedHttpsUrl<'a> {
    host: &'a str,
    port: u16,
    path: String,
}

/// Normalizes a URL path per RFC 3986 §5.2.4 dot-segment removal, rejecting backslashes,
/// percent-encoded path/separator smuggling (`%2f`, `%5c`, `%00`), and percent-encoded
/// dot segments (`%2e` -> `.`).
fn normalize_url_path(raw_path: &str) -> Option<String> {
    if raw_path.contains('\\') {
        return None;
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00") {
        return None;
    }
    let mut segments: Vec<String> = Vec::new();
    for seg in raw_path.split('/') {
        let decoded_dots = decode_percent_dots(seg);
        match decoded_dots.as_str() {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(seg.to_owned()),
        }
    }
    if segments.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

fn decode_percent_dots(seg: &str) -> String {
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'2'
            && matches!(bytes[i + 2], b'e' | b'E')
        {
            out.push('.');
            i += 3;
        } else {
            let ch = seg[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn parse_https_url(raw: &str) -> Option<ParsedHttpsUrl<'_>> {
    let trimmed = raw.trim();
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let rest = trimmed.strip_prefix("https://").or_else(|| {
        let prefix = trimmed.get(..8)?;
        prefix
            .eq_ignore_ascii_case("https://")
            .then(|| trimmed.get(8..))
            .flatten()
    })?;
    // Split authority from path/query/fragment.
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..auth_end)?;
    // Reject `@` userinfo tricks (e.g. `https://trusted.example@evil.example/a.exe`) and `\`.
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    // Parse explicit `:port` (defaulting to HTTPS port 443 when omitted).
    let (host, port) = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            (h, port)
        }
        None => (authority, 443),
    };
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return None;
    }
    let after_auth = rest.get(auth_end..).unwrap_or("");
    let path_end = after_auth.find(['?', '#']).unwrap_or(after_auth.len());
    let raw_path = after_auth.get(..path_end).unwrap_or("");
    let path = normalize_url_path(if raw_path.is_empty() { "/" } else { raw_path })?;
    Some(ParsedHttpsUrl { host, port, path })
}

impl TrustedUrlSource {
    /// Checks whether a downloaded file's final URL, redirect chain, verified signer facts,
    /// downloading browser, and evaluation timestamp satisfy this [`TrustedUrlSource`].
    ///
    /// Enforces `:port` equality, RFC 3986 dot-segment path normalization, all populated
    /// [`SignerAnchor`] pins, `expires_at_unix_secs` (failing closed when configured and
    /// `now_unix_secs` is absent or past expiry), and `browsers` (failing closed when
    /// configured and `browser_image_or_name` is absent or not listed).
    #[must_use]
    pub fn matches_download_with_context(
        &self,
        final_url: &str,
        redirect_hops: &[String],
        observed_signer: &ObservedSigner<'_>,
        browser_image_or_name: Option<&str>,
        now_unix_secs: Option<i64>,
    ) -> bool {
        if !self.require_signature || self.required_signers.is_empty() {
            return false;
        }
        if let Some(exp) = self.expires_at_unix_secs {
            let Some(now) = now_unix_secs else {
                return false;
            };
            if now >= exp {
                return false;
            }
        }
        if !self.browsers.is_empty() {
            let Some(browser) = browser_image_or_name else {
                return false;
            };
            let obs_base = basename(browser).trim();
            if obs_base.is_empty()
                || !self.browsers.iter().any(|allowed| {
                    let a = basename(allowed).trim();
                    !a.is_empty() && a.eq_ignore_ascii_case(obs_base)
                })
            {
                return false;
            }
        }
        if !self
            .required_signers
            .iter()
            .any(|s| s.matches_observed(observed_signer))
        {
            return false;
        }
        let Some(pat) = parse_https_url(&self.pattern) else {
            return false;
        };
        if !url_matches_pattern(&pat, final_url) {
            return false;
        }
        if self.strict_redirects
            && !redirect_hops
                .iter()
                .all(|hop| url_matches_pattern(&pat, hop))
        {
            return false;
        }
        true
    }

    /// Checks whether a downloaded file's final URL, redirect chain, and verified
    /// publisher satisfy this [`TrustedUrlSource`].
    ///
    /// Fails closed whenever `expires_at_unix_secs`, `browsers`, or additional
    /// [`SignerAnchor`] pins (`leaf_thumbprint_sha256`, `product`, `min_version`) are
    /// configured; callers with full download metadata should use
    /// [`Self::matches_download_with_context`].
    #[must_use]
    pub fn matches_download(
        &self,
        final_url: &str,
        redirect_hops: &[String],
        file_signer_publisher: Option<&str>,
    ) -> bool {
        self.matches_download_with_context(
            final_url,
            redirect_hops,
            &ObservedSigner {
                publisher: file_signer_publisher,
                ..ObservedSigner::default()
            },
            None,
            None,
        )
    }
}

fn url_matches_pattern(pat: &ParsedHttpsUrl<'_>, candidate: &str) -> bool {
    let Some(cand) = parse_https_url(candidate) else {
        return false;
    };
    if pat.port != cand.port {
        return false;
    }
    if !host_matches_pattern(pat.host, cand.host) {
        return false;
    }
    path_prefix_matches(&pat.path, &cand.path)
}

fn host_matches_pattern(pattern_host: &str, candidate_host: &str) -> bool {
    let p = pattern_host.to_ascii_lowercase();
    let c = candidate_host.to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        // Must match a strict subdomain (at least one label before `.suffix`).
        if let Some(prefix) = c.strip_suffix(suffix) {
            prefix.ends_with('.') && prefix.len() > 1
        } else {
            false
        }
    } else {
        p == c
    }
}

fn path_prefix_matches(pattern_path: &str, candidate_path: &str) -> bool {
    let (Some(norm_pat), Some(norm_cand)) = (
        normalize_url_path(pattern_path),
        normalize_url_path(candidate_path),
    ) else {
        return false;
    };
    if norm_pat == "/" {
        return true;
    }
    let p = norm_pat.trim_end_matches('/');
    if norm_cand == p {
        return true;
    }
    norm_cand
        .strip_prefix(p)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Validates a [`TrustedUrlSource`] (#116).
///
/// Rejects non-HTTPS schemes, `@` userinfo tricks, broad wildcards, unsigned URL trust
/// (`require_signature == false`), and missing or invalid `required_signers`.
#[must_use]
pub fn validate_trusted_url_source(
    source: &TrustedUrlSource,
    now_unix_secs: Option<i64>,
) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    if source.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "url_id_empty",
            "id",
            "trusted URL source id must not be empty",
        ));
    }
    match parse_https_url(&source.pattern) {
        None => {
            issues.push(TrustValidationIssue::error(
                "url_pattern_invalid_or_not_https",
                "pattern",
                "trusted URL pattern must be a valid https:// origin without userinfo or control chars",
            ));
        }
        Some(parsed) => {
            if parsed.host == "*"
                || (parsed.host.contains('*') && !parsed.host.starts_with("*."))
                || parsed
                    .host
                    .strip_prefix("*.")
                    .is_some_and(|rest| rest.contains('*') || !rest.contains('.'))
            {
                issues.push(TrustValidationIssue::error(
                    "url_host_wildcard_invalid",
                    "pattern",
                    "host wildcard must be a `*.domain.tld` subdomain prefix only",
                ));
            }
            if parsed.path == "/" && parsed.host.starts_with("*.") {
                issues.push(TrustValidationIssue::warning(
                    "url_broad_wildcard_origin",
                    "pattern",
                    "broad wildcard origin with root path increases blast radius; pin host and path prefix",
                ));
            }
        }
    }

    if !source.require_signature {
        issues.push(TrustValidationIssue::error(
            "url_unsigned_trust_rejected",
            "require_signature",
            "unsigned URL trust is forbidden; trusted URL sources must require a valid signature",
        ));
    }
    if source.required_signers.is_empty() {
        issues.push(TrustValidationIssue::error(
            "url_signer_anchor_required",
            "required_signers",
            "trusted URL sources must pin at least one publisher/signer anchor",
        ));
    } else {
        for (idx, signer) in source.required_signers.iter().enumerate() {
            if !signer.is_valid() {
                issues.push(TrustValidationIssue::error(
                    "url_invalid_signer",
                    format!("required_signers[{idx}]"),
                    "signer anchor has an empty publisher or invalid thumbprint",
                ));
            }
        }
    }

    if let (Some(now), Some(exp)) = (now_unix_secs, source.expires_at_unix_secs)
        && exp <= now
    {
        issues.push(TrustValidationIssue::error(
            "url_expired",
            "expires_at_unix_secs",
            "trusted URL source has already expired",
        ));
    }

    if let (Some(now), Some(meta)) = (now_unix_secs, source.register.as_ref()) {
        validate_register_metadata(meta, now, "register", &mut issues);
    }

    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::has_errors;

    fn sample_url_source() -> TrustedUrlSource {
        TrustedUrlSource {
            id: "url-intranet".to_owned(),
            name: "Internal Releases".to_owned(),
            pattern: "https://*.example.internal/releases".to_owned(),
            require_signature: true,
            required_signers: vec![SignerAnchor {
                publisher: "Example Org".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }],
            browsers: Vec::new(),
            strict_redirects: true,
            expires_at_unix_secs: None,
            register: None,
        }
    }

    #[test]
    fn url_source_rejects_http_unsigned_and_userinfo_tricks() {
        let ok = sample_url_source();
        assert!(!has_errors(&validate_trusted_url_source(&ok, None)));
        assert!(ok.matches_download(
            "https://dl.example.internal/releases/v2/app.msi",
            &["https://cdn.example.internal/releases/latest".to_owned()],
            Some("Example Org")
        ));
        // Wrong signer fails
        assert!(!ok.matches_download(
            "https://dl.example.internal/releases/v2/app.msi",
            &[],
            Some("Untrusted Publisher")
        ));
        // Path prefix boundary enforced (/releases-evil must NOT match /releases)
        assert!(!ok.matches_download(
            "https://dl.example.internal/releases-evil/app.msi",
            &[],
            Some("Example Org")
        ));
        // Userinfo `@` trick rejected
        assert!(!ok.matches_download(
            "https://dl.example.internal@evil.example/releases/app.msi",
            &[],
            Some("Example Org")
        ));
        // HTTP downgrade in redirect chain rejected
        assert!(!ok.matches_download(
            "https://dl.example.internal/releases/app.msi",
            &["http://dl.example.internal/releases/app.msi".to_owned()],
            Some("Example Org")
        ));

        // Bare HTTP rejected by validator
        let mut http = sample_url_source();
        http.pattern = "http://dl.example.internal/releases".to_owned();
        assert!(has_errors(&validate_trusted_url_source(&http, None)));

        // Unsigned URL trust rejected by validator
        let mut unsigned = sample_url_source();
        unsigned.require_signature = false;
        assert!(has_errors(&validate_trusted_url_source(&unsigned, None)));

        // Missing signer anchor rejected by validator
        let mut no_signer = sample_url_source();
        no_signer.required_signers.clear();
        assert!(has_errors(&validate_trusted_url_source(&no_signer, None)));
    }

    #[test]
    fn distribution_tool_presets_validate_cleanly_in_strict_mode() {
        for preset in [
            DistributionToolPreset::ConfigManagementAgent,
            DistributionToolPreset::MdmManagementExtension,
            DistributionToolPreset::EndpointManagementSuiteA,
            DistributionToolPreset::EndpointManagementSuiteB,
            DistributionToolPreset::EndpointManagementSuiteC,
            DistributionToolPreset::WindowsPackageManager,
            DistributionToolPreset::CommunityPackageManager,
            DistributionToolPreset::OsUpdateDelivery,
        ] {
            let tpl = distribution_tool_preset_template(preset);
            let issues = validate_distribution_tool(&tpl, true);
            assert!(
                !has_errors(&issues),
                "preset {preset:?} had validation errors: {issues:?}"
            );
        }
    }

    #[test]
    fn trusted_location_validates_wildcards_depth_and_removable_rules() {
        let loc = TrustedLocation {
            id: "loc-share".to_owned(),
            name: "Software Share".to_owned(),
            path: r"\\fileserver\software\*\bin".to_owned(),
            include_subfolders: true,
            exclude_paths: vec![r"\\fileserver\software\staging\bin\temp".to_owned()],
            grants: vec![LocationGrant::Execute],
            process_qualifier: None,
            require_signature: true,
            hash_snapshot: true,
            deep_crawl: DeepCrawlConfig::default(),
            on_unsafe_acl: UnsafeLocationAction::SuspendTrust,
            warn_only_reason: None,
            acl_recheck_interval_secs: DEFAULT_ACL_RECHECK_INTERVAL_SECS,
            is_removable: false,
            removable_device_id: None,
            expires_at_unix_secs: None,
            register: None,
        };
        assert!(!has_errors(&validate_trusted_location(&loc, true, None)));
        assert!(loc.matches_path(r"\\fileserver\software\app1\bin\tool.exe"));
        assert!(!loc.matches_path(r"\\fileserver\software\staging\bin\temp\drop.exe"));

        // Partial wildcard in component rejected
        let mut partial = loc.clone();
        partial.path = r"\\fileserver\software\app*\bin".to_owned();
        assert!(has_errors(&validate_trusted_location(&partial, true, None)));

        // Removable without device ID rejected
        let mut rem = loc.clone();
        rem.is_removable = true;
        assert!(has_errors(&validate_trusted_location(&rem, true, None)));

        // Deep crawl depth > 4 rejected
        let mut deep = loc;
        deep.deep_crawl.max_depth = 5;
        assert!(has_errors(&validate_trusted_location(&deep, true, None)));
    }

    #[test]
    fn covers_distribution_location_and_url_validation_edge_cases() {
        // Serde defaults for DistributionToolSource, DeepCrawlConfig, TrustedLocation, TrustedUrlSource
        let dist_parsed: DistributionToolSource = serde_json::from_value(serde_json::json!({
            "id": "",
            "name": "Bad Dist",
            "installer_designations": [],
            "include_content_cache_paths": ["relative/bad"],
            "allowed_sources": ["http://insecure.example/repo"]
        }))
        .unwrap();
        assert_eq!(dist_parsed.version, "1.0.0");
        let d_issues = validate_distribution_tool(&dist_parsed, true);
        for code in [
            "dist_id_empty",
            "dist_no_installers",
            "dist_invalid_cache_path",
            "dist_allowed_source_not_https",
        ] {
            assert!(d_issues.iter().any(|i| i.code == code), "missing {code}");
        }

        // Distribution tool propagates inner installer errors
        let mut bad_preset =
            distribution_tool_preset_template(DistributionToolPreset::ConfigManagementAgent);
        bad_preset.installer_designations[0].identity.path =
            Some(r"C:\Windows\explorer.exe".to_owned());
        bad_preset.installer_designations[0]
            .identity
            .original_filename = None;
        assert!(has_errors(&validate_distribution_tool(&bad_preset, true)));

        // TrustedLocation serde defaults & validation error paths
        let loc_min: TrustedLocation = serde_json::from_value(serde_json::json!({
            "id": "loc-1",
            "name": "Share",
            "path": "\\\\srv\\share\\apps"
        }))
        .unwrap();
        assert!(loc_min.is_unc() && loc_min.include_subfolders);
        let unc_warn = validate_trusted_location(&loc_min, false, None);
        assert!(unc_warn.iter().any(|i| i.code == "location_unc_unpinned"));

        let mut bad_loc = loc_min;
        bad_loc.id.clear();
        bad_loc.grants.clear();
        bad_loc.path = "relative/bad".to_owned();
        bad_loc.on_unsafe_acl = UnsafeLocationAction::WarnOnly;
        bad_loc.acl_recheck_interval_secs = 0;
        bad_loc.is_removable = true;
        bad_loc.deep_crawl.enabled = true;
        bad_loc.register = Some(RegisterMetadata {
            owner: String::new(),
            justification: String::new(),
            review_by_unix_secs: 50,
            ticket_ref: None,
        });
        let l_strict = validate_trusted_location(&bad_loc, true, Some(100));
        for code in [
            "location_id_empty",
            "location_grants_empty",
            "location_path_invalid",
            "location_warn_only_forbidden_strict",
            "location_acl_recheck_zero",
            "location_removable_requires_device_id",
            "location_removable_no_auto_crawl",
            "register_owner_missing",
        ] {
            assert!(l_strict.iter().any(|i| i.code == code), "missing {code}");
        }
        // Double wildcard & non-strict WarnOnly without reason
        bad_loc.path = r"C:\Apps\**\bin".to_owned();
        let l_nonstrict = validate_trusted_location(&bad_loc, false, None);
        assert!(
            l_nonstrict
                .iter()
                .any(|i| i.code == "location_double_wildcard")
        );
        assert!(
            l_nonstrict
                .iter()
                .any(|i| i.code == "location_warn_only_requires_reason")
        );

        // TrustedUrlSource parsing, matching, and validation edge cases
        let url_exact = TrustedUrlSource {
            id: "u-exact".to_owned(),
            name: "Exact Host".to_owned(),
            pattern: "HTTPS://dl.example.internal:443".to_owned(),
            require_signature: true,
            required_signers: vec![SignerAnchor {
                publisher: "Example Org".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }],
            browsers: Vec::new(),
            strict_redirects: false,
            expires_at_unix_secs: None,
            register: None,
        };
        assert!(!has_errors(&validate_trusted_url_source(&url_exact, None)));
        assert!(url_exact.matches_download(
            "https://dl.example.internal:443/any/path.msi",
            &["http://ignored-when-non-strict.example/x".to_owned()],
            Some("Example Org")
        ));
        assert!(!url_exact.matches_download(
            "https://dl.example.internal:badport/a.msi",
            &[],
            Some("Example Org")
        ));
        assert!(!url_exact.matches_download(
            "https://dl.example.internal/a b.msi",
            &[],
            Some("Example Org")
        ));
        assert!(!url_exact.matches_download(
            "https://.leadingdot.example/a.msi",
            &[],
            Some("Example Org")
        ));
        assert!(!url_exact.matches_download(
            "https://other.example.internal/a.msi",
            &[],
            Some("Example Org")
        ));

        let mut url_exact_path = url_exact.clone();
        url_exact_path.pattern = "https://dl.example.internal/releases".to_owned();
        assert!(url_exact_path.matches_download(
            "https://dl.example.internal/releases",
            &[],
            Some("Example Org")
        ));

        // Matches download returns false when require_signature is false or pattern invalid
        let mut bad_url = url_exact;
        bad_url.require_signature = false;
        assert!(!bad_url.matches_download(
            "https://dl.example.internal/x",
            &[],
            Some("Example Org")
        ));
        bad_url.require_signature = true;
        bad_url.pattern = "not-a-url".to_owned();
        assert!(!bad_url.matches_download(
            "https://dl.example.internal/x",
            &[],
            Some("Example Org")
        ));

        // Broad wildcard root warning + invalid wildcard errors + empty id + bad signer + register
        let mut wild_warn = sample_url_source();
        wild_warn.pattern = "https://*.example.internal/".to_owned();
        let ww = validate_trusted_url_source(&wild_warn, None);
        assert!(ww.iter().any(|i| i.code == "url_broad_wildcard_origin"));

        let mut bad_u = sample_url_source();
        bad_u.id.clear();
        bad_u.pattern = "https://*/releases".to_owned();
        bad_u.required_signers = vec![SignerAnchor {
            publisher: String::new(),
            product: None,
            leaf_thumbprint_sha256: None,
            min_version: None,
        }];
        bad_u.register = Some(RegisterMetadata {
            owner: String::new(),
            justification: String::new(),
            review_by_unix_secs: 10,
            ticket_ref: None,
        });
        let bu = validate_trusted_url_source(&bad_u, Some(100));
        for code in [
            "url_id_empty",
            "url_host_wildcard_invalid",
            "url_invalid_signer",
            "register_owner_missing",
        ] {
            assert!(bu.iter().any(|i| i.code == code), "missing {code}");
        }
    }

    #[test]
    fn url_source_enforces_port_dot_segments_expiry_browsers_and_signer_pins() {
        let mut src = sample_url_source();
        src.pattern = "https://dl.example.internal/releases".to_owned();
        src.browsers = vec!["msedge.exe".to_owned(), "chrome.exe".to_owned()];
        src.expires_at_unix_secs = Some(2_000);
        src.required_signers = vec![SignerAnchor {
            publisher: "Example Org".to_owned(),
            product: Some("Example Suite".to_owned()),
            leaf_thumbprint_sha256: Some("a".repeat(64)),
            min_version: Some("2.0.0.0".to_owned()),
        }];

        let signer = ObservedSigner {
            publisher: Some("Example Org"),
            leaf_thumbprint_sha256: Some(&"A".repeat(64)),
            product: Some("Example Suite"),
            version: Some("2.1.0.0"),
        };

        // Valid full context match (implicit :443 matches explicit :443 and normalized dot-segments inside prefix)
        assert!(src.matches_download_with_context(
            "https://dl.example.internal:443/releases/./v2/../v3/app.msi",
            &[],
            &signer,
            Some(r"C:\Program Files (x86)\Edge\Application\msedge.exe"),
            Some(1_500)
        ));

        // Legacy matches_download fails closed when expiry/browsers/extra signer pins are set
        assert!(!src.matches_download(
            "https://dl.example.internal/releases/app.msi",
            &[],
            Some("Example Org")
        ));

        // Non-matching :port rejected (default 443 vs 8443, port 0)
        assert!(!src.matches_download_with_context(
            "https://dl.example.internal:8443/releases/app.msi",
            &[],
            &signer,
            Some("msedge.exe"),
            Some(1_500)
        ));
        assert!(!src.matches_download_with_context(
            "https://dl.example.internal:0/releases/app.msi",
            &[],
            &signer,
            Some("msedge.exe"),
            Some(1_500)
        ));

        // URL dot-segment traversal and encoded separator smuggling rejected
        for evil_url in [
            "https://dl.example.internal/releases/../uploads/evil.msi",
            "https://dl.example.internal/releases/%2e%2e/uploads/evil.msi",
            "https://dl.example.internal/releases/%2E%2E/uploads/evil.msi",
            "https://dl.example.internal/releases/..",
            r"https://dl.example.internal/releases\..\uploads/evil.msi",
            "https://dl.example.internal/releases%2f..%2fevil.msi",
            "https://dl.example.internal/releases/%5cevil.msi",
            "https://dl.example.internal/releases/%00evil.msi",
        ] {
            assert!(
                !src.matches_download_with_context(
                    evil_url,
                    &[],
                    &signer,
                    Some("msedge.exe"),
                    Some(1_500)
                ),
                "evil URL should be rejected: {evil_url}"
            );
        }

        // Expiry enforced (missing now fails closed; now >= exp rejected; validator flags url_expired)
        assert!(!src.matches_download_with_context(
            "https://dl.example.internal/releases/app.msi",
            &[],
            &signer,
            Some("msedge.exe"),
            None
        ));
        assert!(!src.matches_download_with_context(
            "https://dl.example.internal/releases/app.msi",
            &[],
            &signer,
            Some("msedge.exe"),
            Some(2_000)
        ));
        let exp_issues = validate_trusted_url_source(&src, Some(2_000));
        assert!(exp_issues.iter().any(|i| i.code == "url_expired"));

        // Browser restriction enforced (missing or unlisted browser rejected)
        assert!(!src.matches_download_with_context(
            "https://dl.example.internal/releases/app.msi",
            &[],
            &signer,
            None,
            Some(1_500)
        ));
        assert!(!src.matches_download_with_context(
            "https://dl.example.internal/releases/app.msi",
            &[],
            &signer,
            Some("curl.exe"),
            Some(1_500)
        ));

        // Location path hardening: forward slash cannot bypass exclude_paths, `..`/ADS rejected
        let loc = TrustedLocation {
            id: "loc-hard".to_owned(),
            name: "Hardened".to_owned(),
            path: r"C:\Apps".to_owned(),
            include_subfolders: true,
            exclude_paths: vec![r"C:\Apps\staging".to_owned()],
            grants: vec![LocationGrant::Execute],
            process_qualifier: None,
            require_signature: false,
            hash_snapshot: false,
            deep_crawl: DeepCrawlConfig::default(),
            on_unsafe_acl: UnsafeLocationAction::SuspendTrust,
            warn_only_reason: None,
            acl_recheck_interval_secs: DEFAULT_ACL_RECHECK_INTERVAL_SECS,
            is_removable: false,
            removable_device_id: None,
            expires_at_unix_secs: None,
            register: None,
        };
        assert!(!loc.is_unc());
        assert!(!loc.matches_path("C:/Apps/staging/drop.exe"));
        assert!(!loc.matches_path(r"C:\Apps\..\Windows\cmd.exe"));
        assert!(!loc.matches_path(r"C:\Apps\tool.exe:evil"));
    }
}
