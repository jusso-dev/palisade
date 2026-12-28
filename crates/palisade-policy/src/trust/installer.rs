//! Trusted installer and updater policy model, never-designate list, and validator (#114).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::TrustMode;

use super::{
    MAX_COMMENT_BYTES, MAX_TRUST_PATH_BYTES, ProcessIdentityAnchor, RegisterMetadata, SignerAnchor,
    TrustValidationIssue, basename, is_absolute_windows_path, is_valid_sha256_hex,
    validate_register_metadata,
};

/// Default maximum chained installer inheritance depth (#114).
pub const DEFAULT_CHAINED_MAX_DEPTH: u8 = 8;

/// Hard upper bound on chained inheritance depth.
pub const MAX_CHAINED_DEPTH: u8 = 32;

/// Default maximum installer session TTL (4 hours, #114).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 4 * 60 * 60;

/// Maximum number of `scope_paths` entries on a [`TrustedInstaller`].
pub const MAX_INSTALLER_SCOPE_PATHS: usize = 32;

/// Built-in processes that can NEVER be designated as trusted installers or updaters (#114).
///
/// Covers shells, script hosts, generic launchers, archive tools, general-purpose
/// runtimes, LOLBin proxies, and generic browser launcher identities. `svchost.exe`
/// is handled separately: it is rejected unless a [`LibraryQualifier`] is attached.
pub const NEVER_DESIGNATE_PROCESSES: &[&str] = &[
    // Shells and script hosts
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "bash.exe",
    "sh.exe",
    "wsl.exe",
    // Generic OS launchers and LOLBin execution proxies
    "explorer.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "conhost.exe",
    "dllhost.exe",
    "winlogon.exe",
    "taskhostw.exe",
    "wmiprvse.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "certutil.exe",
    "bitsadmin.exe",
    // Archive extraction tools
    "tar.exe",
    "7z.exe",
    "7za.exe",
    "7zg.exe",
    "rar.exe",
    "unrar.exe",
    "unzip.exe",
    "zip.exe",
    "expand.exe",
    // General-purpose language runtimes
    "python.exe",
    "python3.exe",
    "pythonw.exe",
    "node.exe",
    "java.exe",
    "javaw.exe",
    "ruby.exe",
    "perl.exe",
    "dotnet.exe",
    "php.exe",
    // Generic browser binaries
    "iexplore.exe",
    "browser.exe",
];

/// Processes classified as script hosts requiring explicit `allow_script_updater` opt-in (#114).
pub const SCRIPT_HOST_PROCESSES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
    "python.exe",
    "python3.exe",
    "node.exe",
];

/// Returns whether `image_or_name` is on the built-in or extra never-designate list.
#[must_use]
pub fn is_never_designate(image_or_name: &str, extra: &[String]) -> bool {
    let base = basename(image_or_name).trim().to_ascii_lowercase();
    NEVER_DESIGNATE_PROCESSES
        .iter()
        .any(|&n| n.eq_ignore_ascii_case(&base))
        || extra
            .iter()
            .any(|e| basename(e).eq_ignore_ascii_case(&base))
}

/// Returns whether `image_or_name` is a script host process.
#[must_use]
pub fn is_script_host(image_or_name: &str) -> bool {
    let base = basename(image_or_name).trim().to_ascii_lowercase();
    SCRIPT_HOST_PROCESSES
        .iter()
        .any(|&n| n.eq_ignore_ascii_case(&base))
}

/// Inheritance mode for a trusted installer (#114).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstallerMode {
    /// Only files written directly by the designated installer process itself.
    Direct,
    /// Files written by the designated installer and its descendants (including MsiServer handoff).
    #[default]
    Chained,
}

impl From<TrustMode> for InstallerMode {
    fn from(mode: TrustMode) -> Self {
        match mode {
            TrustMode::Direct => Self::Direct,
            TrustMode::Chained => Self::Chained,
        }
    }
}

impl From<InstallerMode> for TrustMode {
    fn from(mode: InstallerMode) -> Self {
        match mode {
            InstallerMode::Direct => Self::Direct,
            InstallerMode::Chained => Self::Chained,
        }
    }
}

/// Rights granted to a designated [`TrustedInstaller`] (#114).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstallerGrant {
    /// May write or replace protected files, which become persistently trusted.
    Update,
    /// The installer binary itself is authorised to execute (otherwise a separate allow rule is required).
    Execute,
}

/// Logging verbosity for installer sessions (#114).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstallerLogLevel {
    /// Suppress per-file tagging events.
    Off,
    /// Emit one summary event per installer session (default).
    #[default]
    Summary,
    /// Emit an event for every file tagged during the session.
    Full,
}

/// Group-level enablement mode for trusted installers (#114).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TrustedInstallersGroupMode {
    /// Trusted installer designations are inactive.
    Disabled,
    /// Active without extra trusted-execution logging.
    #[default]
    Enabled,
    /// Active with trusted-execution audit logging enabled.
    EnabledWithTrustedLogging,
}

/// Whether the agent honours OS-native `$KERNEL.SMARTLOCKER.ORIGINCLAIM` EAs (#114, #115).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HonorNativeOriginClaim {
    /// Ignore OS-native origin claims (default).
    #[default]
    Off,
    /// Honour only OS-native managed installer claims (direct or chained).
    ManagedInstallerOnly,
    /// Honour both managed installer and reputation claims.
    All,
}

/// Module-load qualifier restricting host processes like `svchost.exe` (#114).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LibraryQualifier {
    /// Required loaded DLL filename or absolute path (e.g. `wups.dll`).
    pub module_name: String,
    /// Optional signer anchor for the loaded library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<SignerAnchor>,
    /// Optional SHA-256 digest for the loaded library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Designation of a trusted installer or updater process (#114).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedInstaller {
    /// Stable designation identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Optional administrator comment (≤ 256 bytes).
    #[serde(default)]
    pub comment: String,
    /// Process identity anchor (path, signer, SHA-256, optional `OriginalFileName` with signer).
    pub identity: ProcessIdentityAnchor,
    /// Direct or chained inheritance mode.
    #[serde(default)]
    pub mode: InstallerMode,
    /// Granted rights; defaults to `[InstallerGrant::Update]` (separate from `Execute`).
    #[serde(default = "default_installer_grants")]
    pub grants: Vec<InstallerGrant>,
    /// Maximum descendant depth for `Chained` mode (`0` for `Direct`).
    #[serde(default = "default_max_depth")]
    pub max_depth: u8,
    /// Session TTL in seconds (default 4 hours; `0` means unlimited, which triggers a warning).
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    /// Optional destination folder prefixes that writes must fall within (≤ 32 entries).
    #[serde(default)]
    pub scope_paths: Vec<String>,
    /// Optional parent process image/ref qualifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_qualifier: Option<String>,
    /// Optional loaded module qualifier (mandatory when designating `svchost.exe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_qualifier: Option<LibraryQualifier>,
    /// Optional initiating user SID qualifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_qualifier: Option<String>,
    /// Session logging verbosity.
    #[serde(default)]
    pub log_level: InstallerLogLevel,
    /// Explicit opt-in required to designate a script host (blocked if tenant disabled permanently).
    #[serde(default)]
    pub allow_script_updater: bool,
    /// Explicit opt-in to accept a path in a user-writable folder (requires reason).
    #[serde(default)]
    pub allow_user_writable_path: bool,
    /// Justification when [`Self::allow_user_writable_path`] is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_user_writable_reason: Option<String>,
    /// Tag non-executable files in addition to executables and scripts.
    #[serde(default)]
    pub tag_all_files: bool,
    /// Optional UTC Unix expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_secs: Option<i64>,
    /// Exception-register governance fields (#124).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<RegisterMetadata>,
}

fn default_installer_grants() -> Vec<InstallerGrant> {
    vec![InstallerGrant::Update]
}

const fn default_max_depth() -> u8 {
    DEFAULT_CHAINED_MAX_DEPTH
}

const fn default_ttl_secs() -> u64 {
    DEFAULT_SESSION_TTL_SECS
}

/// Tenant-level configuration for validating [`TrustedInstaller`] designations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallerValidationConfig {
    /// Strict Essential Eight mode (rejects path-only designations without signer/hash).
    pub strict_mode: bool,
    /// Permanent tenant lock preventing any script-host updater designation (#114).
    pub disable_script_updaters_permanently: bool,
    /// Additional administrator-configured never-designate process names.
    pub extra_never_designate: Vec<String>,
    /// Optional current UTC time for expiry and register validation.
    pub now_unix_secs: Option<i64>,
}

/// Validates a [`TrustedInstaller`] designation, checking path syntax, cryptographic
/// anchoring, never-designate rules, qualifiers, scope paths, and writable-path safety.
#[must_use]
pub fn validate_trusted_installer(
    installer: &TrustedInstaller,
    config: &InstallerValidationConfig,
    path_is_user_writable: bool,
) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();

    if installer.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "installer_id_empty",
            "id",
            "trusted installer id must not be empty",
        ));
    }
    if installer.name.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "installer_name_empty",
            "name",
            "trusted installer name must not be empty",
        ));
    }
    if installer.comment.len() > MAX_COMMENT_BYTES {
        issues.push(TrustValidationIssue::error(
            "installer_comment_too_long",
            "comment",
            format!("comment exceeds {MAX_COMMENT_BYTES} bytes"),
        ));
    }
    if installer.grants.is_empty() {
        issues.push(TrustValidationIssue::error(
            "installer_grants_empty",
            "grants",
            "trusted installer must grant at least one right (update or execute)",
        ));
    }

    validate_installer_identity(installer, config, path_is_user_writable, &mut issues);
    validate_installer_qualifiers(installer, config, &mut issues);
    validate_installer_scope_and_limits(installer, config, &mut issues);

    issues
}

fn validate_installer_identity(
    installer: &TrustedInstaller,
    config: &InstallerValidationConfig,
    path_is_user_writable: bool,
    issues: &mut Vec<TrustValidationIssue>,
) {
    let id = &installer.identity;
    if id.is_empty() {
        issues.push(TrustValidationIssue::error(
            "installer_identity_empty",
            "identity",
            "trusted installer must specify at least one of path, signer, or sha256",
        ));
        return;
    }

    if let Some(hash) = id.sha256.as_deref()
        && !is_valid_sha256_hex(hash)
    {
        issues.push(TrustValidationIssue::error(
            "installer_invalid_sha256",
            "identity.sha256",
            "sha256 must be 64 hexadecimal characters",
        ));
    }

    if let Some(signer) = &id.signer
        && !signer.is_valid()
    {
        issues.push(TrustValidationIssue::error(
            "installer_invalid_signer",
            "identity.signer",
            "signer publisher must be non-empty (<= 256 bytes) with valid optional sha256 thumbprint",
        ));
    }

    if id.original_filename.is_some() && id.signer.is_none() {
        issues.push(TrustValidationIssue::error(
            "installer_original_filename_requires_signer",
            "identity.original_filename",
            "original_filename may only be used together with a signer anchor",
        ));
    }

    if let Some(path) = id.path.as_deref() {
        validate_installer_path(path, issues);
        if path_is_user_writable {
            let reason_ok = installer
                .allow_user_writable_reason
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());
            if !(installer.allow_user_writable_path && reason_ok) {
                issues.push(TrustValidationIssue::error(
                    "installer_user_writable_path",
                    "identity.path",
                    "trusted installer path is in a user-writable location (ISM-1392)",
                ));
            } else {
                issues.push(TrustValidationIssue::warning(
                    "installer_user_writable_path_override",
                    "identity.path",
                    "trusted installer path is user-writable; explicitly overridden with justification",
                ));
            }
        }
    }

    if !id.has_strong_anchor() {
        if config.strict_mode {
            issues.push(TrustValidationIssue::error(
                "installer_path_only_rejected",
                "identity",
                "path-only trusted installer without signer or sha256 is rejected in strict mode",
            ));
        } else {
            issues.push(TrustValidationIssue::warning(
                "installer_path_only_weak",
                "identity",
                "path-only trusted installer has no signer or sha256 anchor",
            ));
        }
    }

    // Never-designate and svchost/script-host checks across BOTH `path` basename and `original_filename`.
    for base in id.candidate_basenames() {
        if base.eq_ignore_ascii_case("svchost.exe") {
            let lib_ok = installer
                .library_qualifier
                .as_ref()
                .is_some_and(|l| !l.module_name.trim().is_empty());
            if !lib_ok {
                issues.push(TrustValidationIssue::error(
                    "installer_svchost_requires_library_qualifier",
                    "library_qualifier",
                    "svchost.exe cannot be designated without a library_qualifier (#114)",
                ));
            }
        } else if is_script_host(&base) {
            if config.disable_script_updaters_permanently || !installer.allow_script_updater {
                issues.push(TrustValidationIssue::error(
                    "installer_never_designate_script_host",
                    "identity",
                    format!(
                        "process `{base}` is a script host on the never-designate list and cannot be designated"
                    ),
                ));
            } else {
                issues.push(TrustValidationIssue::warning(
                    "installer_script_host_opted_in",
                    "allow_script_updater",
                    format!("script host `{base}` designated via allow_script_updater opt-in"),
                ));
            }
        } else if is_never_designate(&base, &config.extra_never_designate) {
            issues.push(TrustValidationIssue::error(
                "installer_never_designate",
                "identity",
                format!("process `{base}` is on the never-designate list (#114)"),
            ));
        }
    }
}

fn validate_installer_path(path: &str, issues: &mut Vec<TrustValidationIssue>) {
    if path.is_empty() || path.len() > MAX_TRUST_PATH_BYTES {
        issues.push(TrustValidationIssue::error(
            "installer_path_length",
            "identity.path",
            format!("installer path must be 1..={MAX_TRUST_PATH_BYTES} bytes"),
        ));
        return;
    }
    if path.contains('/') {
        issues.push(TrustValidationIssue::error(
            "installer_path_forward_slash",
            "identity.path",
            "installer path must use `\\` separators only",
        ));
    }
    if path.contains("**") {
        issues.push(TrustValidationIssue::error(
            "installer_path_double_wildcard",
            "identity.path",
            "`**` recursive wildcards are rejected in trusted installer paths",
        ));
    }
    if !is_absolute_windows_path(path) {
        issues.push(TrustValidationIssue::error(
            "installer_path_not_absolute",
            "identity.path",
            "installer path must be an absolute Windows path or known path variable",
        ));
    }
    let file = basename(path);
    if file.is_empty() || file.contains(['*', '?']) {
        issues.push(TrustValidationIssue::error(
            "installer_wildcard_filename",
            "identity.path",
            "wildcards are allowed only in parent folder names, never in the executable filename",
        ));
    } else if !file.to_ascii_lowercase().ends_with(".exe") {
        issues.push(TrustValidationIssue::error(
            "installer_path_not_exe",
            "identity.path",
            "installer path must target an explicit `.exe` executable",
        ));
    }
}

fn validate_installer_qualifiers(
    installer: &TrustedInstaller,
    _config: &InstallerValidationConfig,
    issues: &mut Vec<TrustValidationIssue>,
) {
    if let Some(lib) = &installer.library_qualifier {
        if lib.module_name.trim().is_empty() {
            issues.push(TrustValidationIssue::error(
                "installer_library_qualifier_empty",
                "library_qualifier.module_name",
                "library_qualifier.module_name must not be empty",
            ));
        }
        if let Some(hash) = lib.sha256.as_deref()
            && !is_valid_sha256_hex(hash)
        {
            issues.push(TrustValidationIssue::error(
                "installer_library_invalid_sha256",
                "library_qualifier.sha256",
                "library_qualifier.sha256 must be 64 hexadecimal characters",
            ));
        }
        if let Some(signer) = &lib.signer
            && !signer.is_valid()
        {
            issues.push(TrustValidationIssue::error(
                "installer_library_invalid_signer",
                "library_qualifier.signer",
                "library_qualifier.signer is invalid",
            ));
        }
    }
}

fn validate_installer_scope_and_limits(
    installer: &TrustedInstaller,
    config: &InstallerValidationConfig,
    issues: &mut Vec<TrustValidationIssue>,
) {
    if installer.scope_paths.len() > MAX_INSTALLER_SCOPE_PATHS {
        issues.push(TrustValidationIssue::error(
            "installer_too_many_scope_paths",
            "scope_paths",
            format!("at most {MAX_INSTALLER_SCOPE_PATHS} scope_paths are allowed"),
        ));
    }
    for (idx, sp) in installer.scope_paths.iter().enumerate() {
        if sp.is_empty()
            || sp.len() > MAX_TRUST_PATH_BYTES
            || sp.contains('/')
            || !is_absolute_windows_path(sp)
        {
            issues.push(TrustValidationIssue::error(
                "installer_invalid_scope_path",
                format!("scope_paths[{idx}]"),
                "each scope path must be an absolute Windows path using `\\` separators",
            ));
        }
    }

    match installer.mode {
        InstallerMode::Direct if installer.max_depth > 0 => {
            issues.push(TrustValidationIssue::warning(
                "installer_direct_nonzero_depth",
                "max_depth",
                "max_depth is ignored in direct mode",
            ));
        }
        InstallerMode::Chained
            if installer.max_depth == 0 || installer.max_depth > MAX_CHAINED_DEPTH =>
        {
            issues.push(TrustValidationIssue::error(
                "installer_chained_invalid_depth",
                "max_depth",
                format!("chained max_depth must be between 1 and {MAX_CHAINED_DEPTH}"),
            ));
        }
        _ => {}
    }

    if installer.ttl_secs == 0 {
        issues.push(TrustValidationIssue::warning(
            "installer_unlimited_ttl",
            "ttl_secs",
            "session ttl_secs is 0 (no duration cap); configure a bounded TTL such as 4 hours",
        ));
    }

    if let (Some(now), Some(exp)) = (config.now_unix_secs, installer.expires_at_unix_secs)
        && exp <= now
    {
        issues.push(TrustValidationIssue::error(
            "installer_expired",
            "expires_at_unix_secs",
            "trusted installer designation has already expired",
        ));
    }

    if let (Some(now), Some(meta)) = (config.now_unix_secs, installer.register.as_ref()) {
        validate_register_metadata(meta, now, "register", issues);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::has_errors;

    fn valid_installer() -> TrustedInstaller {
        TrustedInstaller {
            id: "inst-mgmt".to_owned(),
            name: "Deployment Agent".to_owned(),
            comment: "Managed software deployment".to_owned(),
            identity: ProcessIdentityAnchor {
                path: Some(r"C:\Program Files\DeployAgent\*\deploy.exe".to_owned()),
                signer: Some(SignerAnchor {
                    publisher: "Example Org Deployment".to_owned(),
                    product: Some("DeployAgent".to_owned()),
                    leaf_thumbprint_sha256: None,
                    min_version: Some("2.0.0.0".to_owned()),
                }),
                sha256: None,
                original_filename: Some("deploy.exe".to_owned()),
            },
            mode: InstallerMode::Chained,
            grants: vec![InstallerGrant::Update],
            max_depth: DEFAULT_CHAINED_MAX_DEPTH,
            ttl_secs: DEFAULT_SESSION_TTL_SECS,
            scope_paths: vec![r"C:\Program Files\ManagedApps".to_owned()],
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
    }

    #[test]
    fn rejects_never_designate_shells_browsers_archives_and_runtimes() {
        let cfg = InstallerValidationConfig {
            strict_mode: true,
            ..InstallerValidationConfig::default()
        };
        for forbidden in [
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\tar.exe",
            r"C:\Program Files\Tools\7z.exe",
            r"C:\Program Files\Python\python.exe",
            r"C:\Program Files\Node\node.exe",
            r"C:\Program Files\Runtime\dotnet.exe",
            r"C:\Program Files\Browser\browser.exe",
        ] {
            let mut inst = valid_installer();
            inst.identity.path = Some(forbidden.to_owned());
            inst.identity.original_filename = None;
            let issues = validate_trusted_installer(&inst, &cfg, false);
            assert!(
                has_errors(&issues),
                "expected never-designate error for {forbidden}, got {issues:?}"
            );
        }
    }

    #[test]
    fn svchost_requires_library_qualifier_and_passes_with_one() {
        let cfg = InstallerValidationConfig {
            strict_mode: true,
            ..InstallerValidationConfig::default()
        };
        let mut inst = valid_installer();
        inst.identity.path = Some(r"C:\Windows\System32\svchost.exe".to_owned());
        inst.identity.original_filename = Some("svchost.exe".to_owned());
        let without = validate_trusted_installer(&inst, &cfg, false);
        assert!(
            without
                .iter()
                .any(|i| i.code == "installer_svchost_requires_library_qualifier")
        );

        inst.library_qualifier = Some(LibraryQualifier {
            module_name: "wups.dll".to_owned(),
            signer: Some(SignerAnchor {
                publisher: "OS Vendor".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }),
            sha256: None,
        });
        let with = validate_trusted_installer(&inst, &cfg, false);
        assert!(!has_errors(&with), "unexpected errors: {with:?}");
    }

    #[test]
    fn validates_path_wildcards_strict_anchor_and_writable_paths() {
        let strict = InstallerValidationConfig {
            strict_mode: true,
            ..InstallerValidationConfig::default()
        };

        // Valid folder wildcard passes
        assert!(!has_errors(&validate_trusted_installer(
            &valid_installer(),
            &strict,
            false
        )));

        // Wildcard in filename rejected
        let mut bad_file = valid_installer();
        bad_file.identity.path = Some(r"C:\Program Files\Deploy\*.exe".to_owned());
        assert!(has_errors(&validate_trusted_installer(
            &bad_file, &strict, false
        )));

        // Double wildcard rejected
        let mut bad_glob = valid_installer();
        bad_glob.identity.path = Some(r"C:\Program Files\**\deploy.exe".to_owned());
        assert!(has_errors(&validate_trusted_installer(
            &bad_glob, &strict, false
        )));

        // Path-only rejected in strict mode, warned in non-strict
        let mut path_only = valid_installer();
        path_only.identity.signer = None;
        path_only.identity.original_filename = None;
        assert!(has_errors(&validate_trusted_installer(
            &path_only, &strict, false
        )));
        let non_strict_issues =
            validate_trusted_installer(&path_only, &InstallerValidationConfig::default(), false);
        assert!(!has_errors(&non_strict_issues));
        assert!(
            non_strict_issues
                .iter()
                .any(|i| i.code == "installer_path_only_weak")
        );

        // User-writable path rejected unless explicitly justified
        assert!(has_errors(&validate_trusted_installer(
            &valid_installer(),
            &strict,
            true
        )));
    }

    #[test]
    fn covers_mode_conversions_qualifiers_script_opt_in_and_limit_errors() {
        assert_eq!(
            InstallerMode::from(TrustMode::Direct),
            InstallerMode::Direct
        );
        assert_eq!(
            InstallerMode::from(TrustMode::Chained),
            InstallerMode::Chained
        );
        assert_eq!(TrustMode::from(InstallerMode::Direct), TrustMode::Direct);
        assert_eq!(TrustMode::from(InstallerMode::Chained), TrustMode::Chained);

        assert!(is_never_designate(
            "custom_bad.exe",
            &["custom_bad.exe".to_owned()]
        ));

        // Serde defaults populate grants, max_depth, ttl_secs
        let parsed: TrustedInstaller = serde_json::from_value(serde_json::json!({
            "id": "i1",
            "name": "Inst",
            "identity": {
                "path": "C:\\Program Files\\Inst\\setup.exe",
                "sha256": "a".repeat(64)
            }
        }))
        .unwrap();
        assert_eq!(parsed.grants, vec![InstallerGrant::Update]);
        assert_eq!(parsed.max_depth, DEFAULT_CHAINED_MAX_DEPTH);
        assert_eq!(parsed.ttl_secs, DEFAULT_SESSION_TTL_SECS);

        // Writable path with explicit reason -> warning only
        let mut justified_writable = valid_installer();
        justified_writable.allow_user_writable_path = true;
        justified_writable.allow_user_writable_reason = Some("Vendor sandbox".to_owned());
        let w_issues = validate_trusted_installer(
            &justified_writable,
            &InstallerValidationConfig::default(),
            true,
        );
        assert!(!has_errors(&w_issues));
        assert!(
            w_issues
                .iter()
                .any(|i| i.code == "installer_user_writable_path_override")
        );

        // Script host opt-in allowed when not permanently disabled, rejected when permanently disabled
        let mut script_inst = valid_installer();
        script_inst.identity.path =
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned());
        script_inst.identity.original_filename = Some("powershell.exe".to_owned());
        script_inst.allow_script_updater = true;
        let opted =
            validate_trusted_installer(&script_inst, &InstallerValidationConfig::default(), false);
        assert!(!has_errors(&opted));
        assert!(
            opted
                .iter()
                .any(|i| i.code == "installer_script_host_opted_in")
        );
        let perm_disabled = validate_trusted_installer(
            &script_inst,
            &InstallerValidationConfig {
                disable_script_updaters_permanently: true,
                ..InstallerValidationConfig::default()
            },
            false,
        );
        assert!(
            perm_disabled
                .iter()
                .any(|i| i.code == "installer_never_designate_script_host")
        );

        // Empty fields, comment too long, empty grants, empty identity
        let mut broken = valid_installer();
        broken.id.clear();
        broken.name.clear();
        broken.comment = "x".repeat(MAX_COMMENT_BYTES + 1);
        broken.grants.clear();
        broken.identity = ProcessIdentityAnchor::default();
        let b_issues =
            validate_trusted_installer(&broken, &InstallerValidationConfig::default(), false);
        for code in [
            "installer_id_empty",
            "installer_name_empty",
            "installer_comment_too_long",
            "installer_grants_empty",
            "installer_identity_empty",
        ] {
            assert!(b_issues.iter().any(|i| i.code == code), "missing {code}");
        }

        // Invalid sha256, invalid signer, original_filename without signer, bad path syntax
        let mut bad_id = valid_installer();
        bad_id.identity.sha256 = Some("not-hex".to_owned());
        bad_id.identity.signer = Some(SignerAnchor {
            publisher: "  ".to_owned(),
            product: None,
            leaf_thumbprint_sha256: None,
            min_version: None,
        });
        bad_id.identity.path = Some("relative/setup.dll".to_owned());
        let id_issues =
            validate_trusted_installer(&bad_id, &InstallerValidationConfig::default(), false);
        for code in [
            "installer_invalid_sha256",
            "installer_invalid_signer",
            "installer_path_forward_slash",
            "installer_path_not_absolute",
            "installer_path_not_exe",
        ] {
            assert!(id_issues.iter().any(|i| i.code == code), "missing {code}");
        }

        // Empty path & original_filename without signer
        let mut empty_path = valid_installer();
        empty_path.identity.signer = None;
        empty_path.identity.path = Some(String::new());
        let ep_issues =
            validate_trusted_installer(&empty_path, &InstallerValidationConfig::default(), false);
        assert!(
            ep_issues
                .iter()
                .any(|i| i.code == "installer_original_filename_requires_signer")
        );
        assert!(ep_issues.iter().any(|i| i.code == "installer_path_length"));

        // Bad library qualifier, too many/invalid scope paths, depth/ttl/expiry/register
        let mut bad_limits = valid_installer();
        bad_limits.library_qualifier = Some(LibraryQualifier {
            module_name: String::new(),
            signer: Some(SignerAnchor {
                publisher: String::new(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }),
            sha256: Some("bad".to_owned()),
        });
        bad_limits.scope_paths = (0..=MAX_INSTALLER_SCOPE_PATHS)
            .map(|_| "relative/bad".to_owned())
            .collect();
        bad_limits.max_depth = 0;
        bad_limits.ttl_secs = 0;
        bad_limits.expires_at_unix_secs = Some(100);
        bad_limits.register = Some(RegisterMetadata {
            owner: String::new(),
            justification: String::new(),
            review_by_unix_secs: 50,
            ticket_ref: None,
        });
        let lim_issues = validate_trusted_installer(
            &bad_limits,
            &InstallerValidationConfig {
                now_unix_secs: Some(200),
                ..InstallerValidationConfig::default()
            },
            false,
        );
        for code in [
            "installer_library_qualifier_empty",
            "installer_library_invalid_sha256",
            "installer_library_invalid_signer",
            "installer_too_many_scope_paths",
            "installer_invalid_scope_path",
            "installer_chained_invalid_depth",
            "installer_unlimited_ttl",
            "installer_expired",
            "register_owner_missing",
        ] {
            assert!(lim_issues.iter().any(|i| i.code == code), "missing {code}");
        }

        // Direct mode with nonzero max_depth emits warning
        let mut direct_depth = valid_installer();
        direct_depth.mode = InstallerMode::Direct;
        direct_depth.max_depth = 3;
        let dd_issues =
            validate_trusted_installer(&direct_depth, &InstallerValidationConfig::default(), false);
        assert!(
            dd_issues
                .iter()
                .any(|i| i.code == "installer_direct_nonzero_depth")
        );

        // Pairing forbidden path with benign original_filename (and vice versa) MUST still be rejected!
        let strict = InstallerValidationConfig {
            strict_mode: true,
            ..InstallerValidationConfig::default()
        };
        let mut disguised_cmd = valid_installer();
        disguised_cmd.identity.path = Some(r"C:\Windows\System32\cmd.exe".to_owned());
        disguised_cmd.identity.original_filename = Some("benign.exe".to_owned());
        assert!(
            validate_trusted_installer(&disguised_cmd, &strict, false)
                .iter()
                .any(|i| i.code == "installer_never_designate_script_host")
        );

        let mut disguised_orig_cmd = valid_installer();
        disguised_orig_cmd.identity.path = Some(r"C:\Program Files\App\benign.exe".to_owned());
        disguised_orig_cmd.identity.original_filename = Some("cmd.exe".to_owned());
        assert!(
            validate_trusted_installer(&disguised_orig_cmd, &strict, false)
                .iter()
                .any(|i| i.code == "installer_never_designate_script_host")
        );

        let mut disguised_svchost = valid_installer();
        disguised_svchost.identity.path = Some(r"C:\Windows\System32\svchost.exe".to_owned());
        disguised_svchost.identity.original_filename = Some("benign.exe".to_owned());
        disguised_svchost.library_qualifier = None;
        assert!(
            validate_trusted_installer(&disguised_svchost, &strict, false)
                .iter()
                .any(|i| i.code == "installer_svchost_requires_library_qualifier")
        );
    }
}
