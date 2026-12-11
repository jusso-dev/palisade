//! Package manager trust policy, install-script containment, lockfile checks,
//! and project-local tool shim gating (#165).
//!
//! # Registry detection limits
//!
//! Detecting which registry a package manager contacted combines command-line
//! flags, project configuration inspection, and E14 network observation. This
//! is documented as best-effort: custom proxies or redirect chains outside the
//! inspected flags may still trigger the network origin guard and tag outputs
//! as untrusted.
//!
//! # Lockfile integrity limits
//!
//! Lockfile integrity hashes only attest what the ecosystem hashes:
//! `package-lock.json` integrity entries hash package tarballs rather than
//! unpacked native binaries, and `Cargo.lock` checksums cover source crates
//! rather than prebuilt executables. Only lockfile entries that directly cover
//! the target binary's SHA-256 digest can satisfy [`verify_lockfile_hash`].

use serde::{Deserialize, Serialize};

use super::model::{
    ValidationIssue, has_path_traversal, is_under_root, is_valid_sha256_hex, normalize_win_path,
};

/// Policy governing lifecycle and install scripts run by a package manager.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallScriptsPolicy {
    /// Allow install scripts without additional containment.
    Allow,
    /// Run install scripts inside an E14 containment profile (default):
    /// no writes outside the project and caches, no credential-store access,
    /// no encoded shell launches, and network limited to configured registries.
    #[default]
    Contain,
    /// Block install scripts: pass the package manager's ignore-scripts flag
    /// where supported, and deny script child spawns otherwise.
    Block,
}

/// Trust level for native binaries delivered inside downloaded packages
/// (prebuilt addons, CLI tools).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustFetchedBinaries {
    /// Never trust binaries fetched from package registries.
    Never,
    /// Trust fetched binaries only when Authenticode-signed by an allowlisted
    /// publisher or matched by a lockfile-pinned SHA-256 hash (default).
    #[default]
    SignedOnly,
    /// Trust fetched binaries from allowed registries (emits lint warning).
    Allow,
}

/// One approved package registry URL (an internal mirror or proxy is recommended).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRule {
    /// Base HTTPS URL of the approved registry (e.g. `https://packages.corp.example/`).
    pub url: String,
    /// Optional human-readable label (e.g. `internal-mirror`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl RegistryRule {
    /// Extracts the lowercase `host[:port]` authority from a registry URL.
    #[must_use]
    pub fn normalized_host(&self) -> Option<String> {
        extract_https_host(&self.url)
    }
}

/// Supported lockfile formats for integrity-hash verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockfileFormat {
    /// Node `package-lock.json` (hashes tarballs; only verifiable when pinned to the artifact).
    PackageLockJson,
    /// Rust `Cargo.lock` (hashes source crate archives, not compiled binaries).
    CargoLock,
    /// Python pinned requirements with `--hash=sha256:...`.
    PipRequirements,
}

impl LockfileFormat {
    /// Whether this lockfile format directly hashes native binary payloads.
    #[must_use]
    pub const fn directly_hashes_native_binaries(self) -> bool {
        matches!(self, Self::PipRequirements)
    }
}

/// A lockfile-pinned SHA-256 entry covering a specific fetched artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockfileIntegrity {
    /// Source lockfile format.
    pub format: LockfileFormat,
    /// Package or artifact name recorded in the lockfile.
    pub package_name: String,
    /// Expected SHA-256 digest (64 hex chars).
    pub sha256: String,
    /// True when the lockfile entry explicitly covers the extracted binary payload
    /// rather than only a source archive.
    pub covers_binary: bool,
}

/// Package manager governance policy attached to `kind = package_manager` (#165).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackagePolicy {
    /// Allowed package registry URLs (internal mirror or proxy recommended).
    #[serde(default)]
    pub registries: Vec<RegistryRule>,
    /// Lifecycle / install script stance (default: [`InstallScriptsPolicy::Contain`]).
    #[serde(default)]
    pub install_scripts: InstallScriptsPolicy,
    /// Trust stance for fetched native binaries (default: [`TrustFetchedBinaries::SignedOnly`]).
    #[serde(default)]
    pub trust_fetched_binaries: TrustFetchedBinaries,
    /// Allowlisted Authenticode publisher names when `trust_fetched_binaries` is `SignedOnly`.
    #[serde(default)]
    pub trusted_binary_publishers: Vec<String>,
    /// Verify fetched binaries against lockfile-pinned SHA-256 hashes where supported.
    #[serde(default)]
    pub lockfile_hashes: bool,
    /// Allowed project cache roots for contained install scripts.
    #[serde(default)]
    pub allowed_cache_roots: Vec<String>,
}

impl Default for PackagePolicy {
    fn default() -> Self {
        Self {
            registries: Vec::new(),
            install_scripts: InstallScriptsPolicy::Contain,
            trust_fetched_binaries: TrustFetchedBinaries::SignedOnly,
            trusted_binary_publishers: Vec::new(),
            lockfile_hashes: false,
            allowed_cache_roots: Vec::new(),
        }
    }
}

/// Outcome of checking an observed registry URL against [`PackagePolicy::registries`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryCheck {
    /// Target URL matched an approved registry rule.
    Allowed {
        /// Matched rule URL.
        matched_url: String,
    },
    /// Target URL is not in the approved list (or no approved registries are configured);
    /// outputs must be tagged untrusted.
    Disallowed {
        /// Reason the registry request was rejected.
        reason: String,
    },
}

/// Extracts lowercase `host[:port]` from an `https://` URL, rejecting credentials and empty hosts.
fn extract_https_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return None;
    }
    Some(authority.to_ascii_lowercase())
}

/// Checks whether a requested registry URL is permitted by `policy`.
#[must_use]
pub fn check_registry_access(policy: &PackagePolicy, requested_url: &str) -> RegistryCheck {
    let Some(req_host) = extract_https_host(requested_url) else {
        return RegistryCheck::Disallowed {
            reason: "registry URL must use valid https:// scheme without embedded credentials"
                .to_owned(),
        };
    };
    if policy.registries.is_empty() {
        return RegistryCheck::Disallowed {
            reason: "no approved registries configured in package_policy".to_owned(),
        };
    }
    let req_norm = requested_url.trim().to_ascii_lowercase();
    for rule in &policy.registries {
        if let Some(rule_host) = rule.normalized_host() {
            let rule_norm = rule.url.trim().to_ascii_lowercase();
            let rule_prefix = if rule_norm.ends_with('/') {
                rule_norm.clone()
            } else {
                format!("{rule_norm}/")
            };
            if req_host == rule_host
                && (req_norm == rule_norm || req_norm.starts_with(&rule_prefix))
            {
                return RegistryCheck::Allowed {
                    matched_url: rule.url.clone(),
                };
            }
        }
    }
    RegistryCheck::Disallowed {
        reason: format!("registry host `{req_host}` is not in package_policy.registries"),
    }
}

/// Verifies whether `binary_sha256` matches an integrity entry in `lockfile_entries`
/// that directly covers the binary payload.
#[must_use]
pub fn verify_lockfile_hash(
    policy: &PackagePolicy,
    lockfile_entries: &[LockfileIntegrity],
    binary_sha256: &str,
) -> bool {
    if !policy.lockfile_hashes || !is_valid_sha256_hex(binary_sha256) {
        return false;
    }
    lockfile_entries.iter().any(|entry| {
        entry.covers_binary
            && is_valid_sha256_hex(&entry.sha256)
            && entry.sha256.eq_ignore_ascii_case(binary_sha256)
    })
}

/// Returns the native "ignore lifecycle scripts" CLI flag for a supported package manager
/// when [`InstallScriptsPolicy::Block`] is configured.
#[must_use]
pub fn ignore_scripts_flag(package_manager_exe: &str) -> Option<&'static str> {
    let base = normalize_win_path(package_manager_exe);
    let file = base.rsplit('\\').next().unwrap_or(&base);
    match file {
        "npm" | "npm.cmd" | "npm.exe" | "pnpm" | "pnpm.cmd" | "pnpm.exe" | "yarn" | "yarn.cmd"
        | "yarn.exe" | "bun" | "bun.exe" => Some("--ignore-scripts"),
        "pip" | "pip.exe" | "pip3" | "pip3.exe" => Some("--only-binary=:all:"),
        _ => None,
    }
}

/// E14 containment profile applied to package install scripts under
/// [`InstallScriptsPolicy::Contain`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallScriptContainment {
    /// Active project workspace root where writes are permitted.
    pub project_root: String,
    /// Additional package cache roots where writes are permitted.
    pub cache_roots: Vec<String>,
    /// Registry URLs the contained script is allowed to reach.
    pub allowed_registries: Vec<RegistryRule>,
    /// Always `true`: blocks reads/writes to user credential stores (`%APPDATA%\..`,
    /// SSH/cloud/package credential paths).
    pub block_credential_stores: bool,
    /// Always `true`: blocks encoded or obfuscated PowerShell / shell child spawns.
    pub block_encoded_shells: bool,
}

impl InstallScriptContainment {
    /// Builds the default E14 containment profile for `project_root` from `policy`.
    #[must_use]
    pub fn from_policy(project_root: impl Into<String>, policy: &PackagePolicy) -> Self {
        Self {
            project_root: project_root.into(),
            cache_roots: policy.allowed_cache_roots.clone(),
            allowed_registries: policy.registries.clone(),
            block_credential_stores: true,
            block_encoded_shells: true,
        }
    }
}

/// One action attempted by a package-manager install script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallScriptAction {
    /// Writing or modifying a file at `path`.
    FileWrite {
        /// Target file path.
        path: String,
    },
    /// Spawning a child executable with an optional command line.
    ChildSpawn {
        /// Child image path or executable name.
        image: String,
        /// Raw command line arguments.
        command_line: String,
    },
    /// Outbound network request to a URL.
    NetworkRequest {
        /// Destination URL.
        url: String,
    },
}

/// Decision for an action attempted inside a contained install script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallScriptCheck {
    /// Whether the action is permitted under containment.
    pub allowed: bool,
    /// Stable reason code explaining the decision.
    pub reason_code: String,
    /// Human-readable explanation.
    pub detail: String,
}

fn looks_like_credential_store(raw: &str) -> bool {
    let norm = normalize_win_path(raw);
    const SENSITIVE_MARKERS: &[&str] = &[
        "%appdata%",
        "%localappdata%",
        "\\appdata\\roaming\\",
        "\\appdata\\local\\",
        "\\credentials\\",
        "\\.ssh\\",
        "\\.aws\\",
        "\\.kube\\",
        "\\.npmrc",
        "\\.pypirc",
        "\\.git-credentials",
    ];
    SENSITIVE_MARKERS.iter().any(|m| norm.contains(m))
}

fn is_encoded_powershell_launch(image: &str, command_line: &str) -> bool {
    let norm_img = normalize_win_path(image);
    let base = norm_img.rsplit('\\').next().unwrap_or(&norm_img);
    let is_ps = matches!(base, "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe");
    let lower_cmd = command_line.to_ascii_lowercase();
    let mentions_ps = is_ps || lower_cmd.contains("powershell") || lower_cmd.contains("pwsh");
    if !mentions_ps {
        return false;
    }
    lower_cmd.split_ascii_whitespace().any(|tok| {
        matches!(
            tok,
            "-e" | "-ec"
                | "-en"
                | "-enc"
                | "-enco"
                | "-encod"
                | "-encode"
                | "-encoded"
                | "-encodedcommand"
                | "/e"
                | "/enc"
                | "/encodedcommand"
        )
    })
}

/// Evaluates an action attempted by a contained install script against `containment`.
#[must_use]
pub fn check_install_script_action(
    containment: &InstallScriptContainment,
    action: &InstallScriptAction,
) -> InstallScriptCheck {
    match action {
        InstallScriptAction::FileWrite { path } => {
            if containment.block_credential_stores && looks_like_credential_store(path) {
                return InstallScriptCheck {
                    allowed: false,
                    reason_code: "install_script_credential_store_blocked".to_owned(),
                    detail: format!(
                        "contained install script cannot access credential path `{path}`"
                    ),
                };
            }
            let norm = normalize_win_path(path);
            if has_path_traversal(&norm) {
                return InstallScriptCheck {
                    allowed: false,
                    reason_code: "install_script_traversal_blocked".to_owned(),
                    detail: format!(
                        "path traversal blocked for contained install script: `{path}`"
                    ),
                };
            }
            let in_project = is_under_root(path, &containment.project_root);
            let in_cache = containment
                .cache_roots
                .iter()
                .any(|root| is_under_root(path, root));
            if in_project || in_cache {
                InstallScriptCheck {
                    allowed: true,
                    reason_code: "install_script_write_allowed".to_owned(),
                    detail: "write stays within project root or configured cache".to_owned(),
                }
            } else {
                InstallScriptCheck {
                    allowed: false,
                    reason_code: "install_script_write_outside_scope".to_owned(),
                    detail: format!(
                        "contained install script write `{path}` is outside project and cache roots"
                    ),
                }
            }
        }
        InstallScriptAction::ChildSpawn {
            image,
            command_line,
        } => {
            if containment.block_encoded_shells && is_encoded_powershell_launch(image, command_line)
            {
                return InstallScriptCheck {
                    allowed: false,
                    reason_code: "install_script_encoded_shell_blocked".to_owned(),
                    detail: "contained install script cannot launch encoded PowerShell commands"
                        .to_owned(),
                };
            }
            InstallScriptCheck {
                allowed: true,
                reason_code: "install_script_child_allowed".to_owned(),
                detail: "child spawn permitted under install-script containment".to_owned(),
            }
        }
        InstallScriptAction::NetworkRequest { url } => {
            let synthetic = PackagePolicy {
                registries: containment.allowed_registries.clone(),
                ..PackagePolicy::default()
            };
            match check_registry_access(&synthetic, url) {
                RegistryCheck::Allowed { matched_url } => InstallScriptCheck {
                    allowed: true,
                    reason_code: "install_script_registry_allowed".to_owned(),
                    detail: format!("network request matched approved registry `{matched_url}`"),
                },
                RegistryCheck::Disallowed { reason } => InstallScriptCheck {
                    allowed: false,
                    reason_code: "install_script_network_blocked".to_owned(),
                    detail: reason,
                },
            }
        }
    }
}

/// Recognized project-local tool shim pattern (#165).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShimKind {
    /// JavaScript project shim (`node_modules\.bin\*.cmd`).
    NodeModulesBin,
    /// Python virtual environment executable (`.venv\Scripts\*.exe`).
    PythonVenvScripts,
    /// Rust debug build output (`target\debug\*.exe`).
    CargoTargetDebug,
    /// Rust release build output (`target\release\*.exe`).
    CargoTargetRelease,
}

/// Result of evaluating project-local tool shim eligibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShimMatch {
    /// Recognized shim pattern.
    pub kind: ShimKind,
    /// Whether the shim is covered by the toolchain allowance.
    pub covered: bool,
    /// Reason explaining why it was covered or denied.
    pub reason: String,
}

/// Classifies `path` as a project-local tool shim when it matches one of the
/// governed patterns (`node_modules\.bin\*.cmd`, `.venv\Scripts\*.exe`,
/// `target\debug\*.exe`, or `target\release\*.exe`).
#[must_use]
pub fn is_project_local_shim(path: &str) -> Option<ShimKind> {
    let norm = normalize_win_path(path);
    if has_path_traversal(&norm) {
        return None;
    }
    if norm.contains("\\node_modules\\.bin\\") && norm.ends_with(".cmd") {
        return Some(ShimKind::NodeModulesBin);
    }
    if norm.contains("\\.venv\\scripts\\") && norm.ends_with(".exe") {
        return Some(ShimKind::PythonVenvScripts);
    }
    if norm.contains("\\target\\debug\\") && norm.ends_with(".exe") {
        return Some(ShimKind::CargoTargetDebug);
    }
    if norm.contains("\\target\\release\\") && norm.ends_with(".exe") {
        return Some(ShimKind::CargoTargetRelease);
    }
    None
}

/// Evaluates whether a project-local tool shim is covered by a toolchain.
///
/// A shim is covered ONLY when `created_by_matches` is `true` AND `in_dev_folder` is `true`.
#[must_use]
pub fn evaluate_project_local_shim(
    path: &str,
    created_by_matches: bool,
    in_dev_folder: bool,
) -> Option<ShimMatch> {
    let kind = is_project_local_shim(path)?;
    if !in_dev_folder {
        return Some(ShimMatch {
            kind,
            covered: false,
            reason: "project-local tool shim is outside approved developer folders".to_owned(),
        });
    }
    if !created_by_matches {
        return Some(ShimMatch {
            kind,
            covered: false,
            reason: "project-local tool shim was not created by the matching toolchain".to_owned(),
        });
    }
    Some(ShimMatch {
        kind,
        covered: true,
        reason: "project-local tool shim matches created_by inside an approved developer folder"
            .to_owned(),
    })
}

/// Validates a [`PackagePolicy`], appending errors and warnings to `issues`.
pub fn validate_package_policy(policy: &PackagePolicy, issues: &mut Vec<ValidationIssue>) {
    for (idx, reg) in policy.registries.iter().enumerate() {
        if reg.normalized_host().is_none() {
            issues.push(ValidationIssue::error(
                "invalid_registry_url",
                format!("package_policy.registries[{idx}].url"),
                "registry URL must be a valid https:// URL without embedded credentials",
            ));
        }
    }
    if policy.registries.is_empty() {
        issues.push(ValidationIssue::warning(
            "empty_registry_allowlist",
            "package_policy.registries",
            "package_policy has no allowed registries; fetched outputs will be tagged untrusted",
        ));
    }
    if policy.install_scripts == InstallScriptsPolicy::Allow {
        issues.push(ValidationIssue::warning(
            "uncontained_install_scripts",
            "package_policy.install_scripts",
            "allowing uncontained package install scripts exposes the developer workstation to supply-chain attacks",
        ));
    }
    if policy.trust_fetched_binaries == TrustFetchedBinaries::Allow {
        issues.push(ValidationIssue::warning(
            "trust_unsigned_fetched_binaries",
            "package_policy.trust_fetched_binaries",
            "trust_fetched_binaries = allow trusts unsigned native binaries from packages; prefer signed_only or never",
        ));
    }
    if policy.trust_fetched_binaries == TrustFetchedBinaries::SignedOnly
        && policy.trusted_binary_publishers.is_empty()
        && !policy.lockfile_hashes
    {
        issues.push(ValidationIssue::warning(
            "signed_only_without_publishers",
            "package_policy.trusted_binary_publishers",
            "signed_only has neither trusted_binary_publishers nor lockfile_hashes; fetched binaries will not be trusted",
        ));
    }
    for (idx, root) in policy.allowed_cache_roots.iter().enumerate() {
        let norm = normalize_win_path(root);
        if norm.is_empty() || !norm.contains('\\') || has_path_traversal(&norm) {
            issues.push(ValidationIssue::error(
                "invalid_cache_root",
                format!("package_policy.allowed_cache_roots[{idx}]"),
                "cache root must be an absolute path without `..` traversal",
            ));
        }
    }
}
