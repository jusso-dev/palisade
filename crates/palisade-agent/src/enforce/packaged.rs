//! Packaged app (`MSIX`/`AppX`) policy controls, framework inheritance,
//! developer sideloading block, app execution alias checks, and `.appinstaller`
//! URI/update evaluation (#106, ISM-1657, ISM-1471).

#![forbid(unsafe_code)]

use palisade_core::driver_abi::VerdictAction;
use palisade_fileid::fsctx::reparse::AppExecLink;
use palisade_fileid::package::PackageVersion;
use palisade_fileid::package::installed::{
    AliasError, InstalledPackage, InstalledPackages, InstalledSignatureKind, resolve_alias,
};
use serde::{Deserialize, Serialize};

use super::dll::glob_match_ci;

/// Whether a packaged-app evaluation is for installation or runtime launch (#106).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackagedOperation {
    /// Installing or updating a package.
    Install,
    /// Launching or activating an installed package.
    Run,
}

/// Which packaged-app lifecycle operations a [`PackagedRule`] governs (#106).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackagedAppliesTo {
    /// Applies only to package installation.
    Install,
    /// Applies only to package launch/run.
    Run,
    /// Applies to both install and run (default).
    #[default]
    Both,
}

impl PackagedAppliesTo {
    /// Returns `true` when this scope covers `op`.
    #[must_use]
    pub const fn covers(self, op: PackagedOperation) -> bool {
        matches!(
            (self, op),
            (Self::Both, _)
                | (Self::Install, PackagedOperation::Install)
                | (Self::Run, PackagedOperation::Run)
        )
    }
}

/// Version comparison operator for `by_publisher_name_version` rules (#106).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionOperator {
    /// Matches any package version.
    Any,
    /// Exact version equality (`==`).
    Equal(PackageVersion),
    /// Minimum version (`>=`).
    AtLeast(PackageVersion),
    /// Maximum version (`<=`).
    AtMost(PackageVersion),
}

impl VersionOperator {
    /// Returns `true` when `actual` satisfies this operator.
    #[must_use]
    pub fn matches(self, actual: PackageVersion) -> bool {
        match self {
            Self::Any => true,
            Self::Equal(v) => actual == v,
            Self::AtLeast(v) => actual >= v,
            Self::AtMost(v) => actual <= v,
        }
    }
}

/// Supported packaged-app rule kinds (#106).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackagedRuleKind {
    /// Matches every installed package (valid only in audit mode or as a starting baseline).
    AllInstalled,
    /// Matches `PackageFamilyName` using case-insensitive `*`/`?` wildcards.
    ByPfn {
        /// Package family name pattern.
        pattern: String,
    },
    /// Matches publisher subject DN and optional package name.
    ByPublisher {
        /// Publisher distinguished name.
        publisher_dn: String,
        /// Optional `Identity@Name`.
        package_name: Option<String>,
    },
    /// Matches publisher DN, package name, and version constraint.
    ByPublisherNameVersion {
        /// Publisher distinguished name.
        publisher_dn: String,
        /// `Identity@Name`.
        package_name: String,
        /// Version predicate.
        version: VersionOperator,
    },
    /// Matches by OS signature origin (`Store`, `System`, `Enterprise`, `Developer`, `None`).
    BySignatureKind {
        /// Signature kind to match.
        kind: InstalledSignatureKind,
    },
}

/// One packaged-app allow or deny rule (#106).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagedRule {
    /// Stable rule identifier.
    pub id: String,
    /// Action (`Allow` or `Deny`).
    pub action: VerdictAction,
    /// Whether this rule belongs to the mandatory blocklist tier.
    pub is_blocklist: bool,
    /// Lifecycle operations this rule covers (`install`, `run`, or `both`).
    pub applies_to: PackagedAppliesTo,
    /// Identity matching strategy.
    pub kind: PackagedRuleKind,
}

impl PackagedRule {
    /// Returns `true` when `pkg` and `op` match this rule.
    #[must_use]
    pub fn matches(
        &self,
        pkg: &InstalledPackage,
        op: PackagedOperation,
        enforce_mode: bool,
    ) -> bool {
        if !self.applies_to.covers(op) {
            return false;
        }
        match &self.kind {
            PackagedRuleKind::AllInstalled => !enforce_mode,
            PackagedRuleKind::ByPfn { pattern } => glob_match_ci(pattern, &pkg.family_name),
            PackagedRuleKind::ByPublisher {
                publisher_dn,
                package_name,
            } => {
                let pub_ok = pkg.publisher.eq_ignore_ascii_case(publisher_dn);
                let name_ok = package_name
                    .as_deref()
                    .is_none_or(|n| pkg.name.eq_ignore_ascii_case(n));
                pub_ok && name_ok
            }
            PackagedRuleKind::ByPublisherNameVersion {
                publisher_dn,
                package_name,
                version,
            } => {
                pkg.publisher.eq_ignore_ascii_case(publisher_dn)
                    && pkg.name.eq_ignore_ascii_case(package_name)
                    && version.matches(pkg.version)
            }
            PackagedRuleKind::BySignatureKind { kind } => pkg.signature_kind == *kind,
        }
    }
}

/// Policy for shell-launched `.appinstaller` files (#106).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppInstallerMode {
    /// Unconditionally block `.appinstaller` activation.
    Block,
    /// Default: evaluate the target package against install rules and restrict remote URIs.
    #[default]
    EvaluateTarget,
    /// Allow `.appinstaller` launches without extra URI restriction.
    Allow,
}

/// Configuration for [`PackagedEvaluator`] (#106).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagedPolicyConfig {
    /// Whether the endpoint is enforcing (`true`) or auditing (`false`).
    pub enforce_mode: bool,
    /// Block developer-signed (`SignatureKind::Developer`) or loose-folder sideloaded packages in enforce mode (default `true`).
    pub block_developer_sideloading: bool,
    /// Allow framework dependency packages when their parent application is allowed, unless explicitly denied (default `true`).
    pub allow_framework_inheritance: bool,
    /// Policy governing `.appinstaller` files.
    pub app_installer_mode: AppInstallerMode,
    /// Allowed remote URI prefixes (HTTPS origins) for `.appinstaller` package downloads.
    pub allowed_remote_origins: Vec<String>,
    /// Ordered packaged-app rules.
    pub rules: Vec<PackagedRule>,
}

impl Default for PackagedPolicyConfig {
    fn default() -> Self {
        Self {
            enforce_mode: true,
            block_developer_sideloading: true,
            allow_framework_inheritance: true,
            app_installer_mode: AppInstallerMode::EvaluateTarget,
            allowed_remote_origins: Vec::new(),
            rules: Vec::new(),
        }
    }
}

/// Request to evaluate a packaged-app install or run (#106).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagedRequest {
    /// Lifecycle operation (`Install` or `Run`).
    pub operation: PackagedOperation,
    /// Target installed or staged package identity.
    pub package: InstalledPackage,
    /// Whether the package is registered from a loose development folder (`IsDevelopmentMode`).
    pub is_development_mode_loose_folder: bool,
    /// Whether an already-allowed parent app depends on this framework package.
    pub parent_app_allowed: bool,
}

/// Reason explaining a [`PackagedDecision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackagedDecisionReason {
    /// Package identity fields failed internal PFN/publisher consistency checks.
    InconsistentPackageIdentity,
    /// Blocked by a mandatory blocklist rule.
    BlocklistDeny,
    /// Blocked by an explicit packaged-app deny rule.
    ExplicitDeny,
    /// Developer-mode or loose-folder sideloading is blocked in enforce mode (#106).
    DeveloperSideloadingBlocked,
    /// Allowed by an explicit packaged-app rule.
    ExplicitAllow,
    /// Allowed as a framework dependency of an approved parent application.
    FrameworkInherited,
    /// No allow rule matched (implicit deny).
    ImplicitDeny,
    /// App execution alias failed validation or targeted a non-packaged executable (#106).
    AliasInvalidOrHijacked,
    /// `.appinstaller` activation is blocked by policy.
    AppInstallerBlocked,
    /// `.appinstaller` points to a remote URI not in `allowed_remote_origins`.
    AppInstallerUntrustedRemoteUri,
}

/// Result of evaluating a packaged-app operation (#106).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagedDecision {
    /// Resulting verdict action.
    pub verdict: VerdictAction,
    /// Matching rule identifier, if an explicit rule matched.
    pub rule_id: Option<String>,
    /// Machine-readable decision reason.
    pub reason: PackagedDecisionReason,
    /// Resolved executable path when evaluated via an app execution alias.
    pub resolved_target: Option<String>,
}

/// Request describing a shell-launched `.appinstaller` update/install document (#106).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInstallerRequest {
    /// URI of the `.appinstaller` descriptor itself (if remote) or local path.
    pub descriptor_uri: String,
    /// `MainPackage@Uri` or `MainBundle@Uri` declared inside the `.appinstaller` XML.
    pub main_package_uri: String,
    /// Optional automatic update check URI (`UpdateSettings`).
    pub update_uri: Option<String>,
    /// Target package identity extracted from the `.appinstaller` descriptor.
    pub target_package: InstalledPackage,
}

/// Evaluator for MSIX/AppX packages, execution aliases, and `.appinstaller` flows (#106).
#[derive(Clone, Debug, Default)]
pub struct PackagedEvaluator {
    config: PackagedPolicyConfig,
}

impl PackagedEvaluator {
    /// Creates a new packaged-app evaluator with `config`.
    #[must_use]
    pub const fn new(config: PackagedPolicyConfig) -> Self {
        Self { config }
    }

    /// Evaluates a packaged-app install or run request (#106).
    #[must_use]
    pub fn evaluate(&self, req: &PackagedRequest) -> PackagedDecision {
        // Fail closed if package metadata disagrees with derived publisher ID / PFN.
        if !req.package.is_consistent() {
            return PackagedDecision {
                verdict: self.deny_action(),
                rule_id: None,
                reason: PackagedDecisionReason::InconsistentPackageIdentity,
                resolved_target: None,
            };
        }

        // Stage 0: Blocklist deny rules ALWAYS win (#125).
        if let Some(rule) = self.config.rules.iter().find(|r| {
            r.is_blocklist
                && r.action == VerdictAction::Deny
                && r.matches(&req.package, req.operation, self.config.enforce_mode)
        }) {
            return PackagedDecision {
                verdict: VerdictAction::Deny,
                rule_id: Some(rule.id.clone()),
                reason: PackagedDecisionReason::BlocklistDeny,
                resolved_target: None,
            };
        }

        // Explicit deny beats allow and framework inheritance (#106).
        if let Some(rule) = self.config.rules.iter().find(|r| {
            !r.is_blocklist
                && r.action == VerdictAction::Deny
                && r.matches(&req.package, req.operation, self.config.enforce_mode)
        }) {
            return PackagedDecision {
                verdict: self.deny_action(),
                rule_id: Some(rule.id.clone()),
                reason: PackagedDecisionReason::ExplicitDeny,
                resolved_target: None,
            };
        }

        // Developer-mode sideloading block (#106).
        let is_developer_sideload = req.is_development_mode_loose_folder
            || matches!(
                req.package.signature_kind,
                InstalledSignatureKind::Developer | InstalledSignatureKind::None
            );
        if self.config.block_developer_sideloading && is_developer_sideload {
            return PackagedDecision {
                verdict: self.deny_action(),
                rule_id: None,
                reason: PackagedDecisionReason::DeveloperSideloadingBlocked,
                resolved_target: None,
            };
        }

        // Explicit allow rule.
        if let Some(rule) = self.config.rules.iter().find(|r| {
            r.action == VerdictAction::Allow
                && r.matches(&req.package, req.operation, self.config.enforce_mode)
        }) {
            return PackagedDecision {
                verdict: VerdictAction::Allow,
                rule_id: Some(rule.id.clone()),
                reason: PackagedDecisionReason::ExplicitAllow,
                resolved_target: None,
            };
        }

        // Framework dependency inheritance (#106): allowed when parent app is approved.
        if req.package.is_framework
            && self.config.allow_framework_inheritance
            && req.parent_app_allowed
        {
            return PackagedDecision {
                verdict: VerdictAction::Allow,
                rule_id: None,
                reason: PackagedDecisionReason::FrameworkInherited,
                resolved_target: None,
            };
        }

        PackagedDecision {
            verdict: self.deny_action(),
            rule_id: None,
            reason: PackagedDecisionReason::ImplicitDeny,
            resolved_target: None,
        }
    }

    /// Resolves an `IO_REPARSE_TAG_APPEXECLINK` app execution alias against
    /// `installed` and evaluates the target package for `Run` (#106).
    ///
    /// Any alias targeting a non-packaged executable or failing consistency checks
    /// fails closed with [`AliasError`].
    ///
    /// # Errors
    ///
    /// Returns [`AliasError`] if the alias fails validation against `installed`.
    pub fn evaluate_alias(
        &self,
        alias: &AppExecLink,
        installed: &InstalledPackages,
    ) -> Result<PackagedDecision, AliasError> {
        let resolved = match resolve_alias(alias, installed) {
            Ok(r) => r,
            Err(err) => {
                return Err(err);
            }
        };
        let req = PackagedRequest {
            operation: PackagedOperation::Run,
            package: resolved.package.clone(),
            is_development_mode_loose_folder: false,
            parent_app_allowed: false,
        };
        let mut decision = self.evaluate(&req);
        decision.resolved_target = Some(resolved.executable.to_win32_string());
        Ok(decision)
    }

    /// Evaluates a `.appinstaller` file launch and its remote download/update URIs (#106).
    #[must_use]
    pub fn evaluate_app_installer(&self, req: &AppInstallerRequest) -> PackagedDecision {
        match self.config.app_installer_mode {
            AppInstallerMode::Block => PackagedDecision {
                verdict: self.deny_action(),
                rule_id: None,
                reason: PackagedDecisionReason::AppInstallerBlocked,
                resolved_target: Some(req.main_package_uri.clone()),
            },
            AppInstallerMode::Allow => PackagedDecision {
                verdict: VerdictAction::Allow,
                rule_id: None,
                reason: PackagedDecisionReason::ExplicitAllow,
                resolved_target: Some(req.main_package_uri.clone()),
            },
            AppInstallerMode::EvaluateTarget => {
                // Reject untrusted remote URIs on descriptor, main package, or update endpoint.
                for uri in [
                    Some(req.descriptor_uri.as_str()),
                    Some(req.main_package_uri.as_str()),
                    req.update_uri.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    if is_remote_uri(uri) && !self.is_allowed_remote_origin(uri) {
                        return PackagedDecision {
                            verdict: self.deny_action(),
                            rule_id: None,
                            reason: PackagedDecisionReason::AppInstallerUntrustedRemoteUri,
                            resolved_target: Some(uri.to_owned()),
                        };
                    }
                }
                let mut decision = self.evaluate(&PackagedRequest {
                    operation: PackagedOperation::Install,
                    package: req.target_package.clone(),
                    is_development_mode_loose_folder: false,
                    parent_app_allowed: false,
                });
                decision.resolved_target = Some(req.main_package_uri.clone());
                decision
            }
        }
    }

    const fn deny_action(&self) -> VerdictAction {
        if self.config.enforce_mode {
            VerdictAction::Deny
        } else {
            VerdictAction::AuditAllow
        }
    }

    fn is_allowed_remote_origin(&self, uri: &str) -> bool {
        let lower = uri.trim().to_ascii_lowercase();
        // Plain HTTP is never trusted for remote package installation.
        if !lower.starts_with("https://") {
            return false;
        }
        self.config.allowed_remote_origins.iter().any(|prefix| {
            let p = prefix.trim().to_ascii_lowercase();
            !p.is_empty() && lower.starts_with(&p)
        })
    }
}

fn is_remote_uri(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with(r"\\")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use palisade_fileid::fsctx::normalize_win32;
    use palisade_fileid::package::Application;

    const PUB_STORE: &str = "CN=Example Store Publisher, O=Example Corp";
    const PUB_DEV: &str = "CN=Local Developer Test, O=Dev";

    fn make_pkg(
        name: &str,
        publisher: &str,
        version: PackageVersion,
        sig_kind: InstalledSignatureKind,
        is_framework: bool,
    ) -> InstalledPackage {
        let mut p = InstalledPackage::from_identity(name, publisher, version, "x64", "");
        p.signature_kind = sig_kind;
        p.is_framework = is_framework;
        p
    }

    #[test]
    fn blocks_developer_sideloading_and_allows_store_by_signature_kind() {
        let eval = PackagedEvaluator::new(PackagedPolicyConfig {
            rules: vec![PackagedRule {
                id: "allow-store-run".into(),
                action: VerdictAction::Allow,
                is_blocklist: false,
                applies_to: PackagedAppliesTo::Both,
                kind: PackagedRuleKind::BySignatureKind {
                    kind: InstalledSignatureKind::Store,
                },
            }],
            ..Default::default()
        });

        let store_pkg = make_pkg(
            "Example.Reader",
            PUB_STORE,
            PackageVersion(2, 1, 0, 0),
            InstalledSignatureKind::Store,
            false,
        );
        let dev_pkg = make_pkg(
            "SideLoad.Tool",
            PUB_DEV,
            PackageVersion(1, 0, 0, 0),
            InstalledSignatureKind::Developer,
            false,
        );

        let allow = eval.evaluate(&PackagedRequest {
            operation: PackagedOperation::Run,
            package: store_pkg,
            is_development_mode_loose_folder: false,
            parent_app_allowed: false,
        });
        assert_eq!(allow.verdict, VerdictAction::Allow);
        assert_eq!(allow.reason, PackagedDecisionReason::ExplicitAllow);

        for op in [PackagedOperation::Install, PackagedOperation::Run] {
            let blocked = eval.evaluate(&PackagedRequest {
                operation: op,
                package: dev_pkg.clone(),
                is_development_mode_loose_folder: false,
                parent_app_allowed: false,
            });
            assert_eq!(blocked.verdict, VerdictAction::Deny);
            assert_eq!(
                blocked.reason,
                PackagedDecisionReason::DeveloperSideloadingBlocked
            );
        }
    }

    #[test]
    fn framework_inheritance_and_applies_to_install_vs_run() {
        let eval = PackagedEvaluator::new(PackagedPolicyConfig {
            rules: vec![
                PackagedRule {
                    id: "allow-run-only".into(),
                    action: VerdictAction::Allow,
                    is_blocklist: false,
                    applies_to: PackagedAppliesTo::Run,
                    kind: PackagedRuleKind::ByPublisherNameVersion {
                        publisher_dn: PUB_STORE.into(),
                        package_name: "Example.App".into(),
                        version: VersionOperator::AtLeast(PackageVersion(2, 0, 0, 0)),
                    },
                },
                PackagedRule {
                    id: "deny-bad-framework".into(),
                    action: VerdictAction::Deny,
                    is_blocklist: false,
                    applies_to: PackagedAppliesTo::Both,
                    kind: PackagedRuleKind::ByPfn {
                        pattern: "BadFramework_*".into(),
                    },
                },
            ],
            ..Default::default()
        });

        let app = make_pkg(
            "Example.App",
            PUB_STORE,
            PackageVersion(2, 3, 0, 0),
            InstalledSignatureKind::Enterprise,
            false,
        );
        assert_eq!(
            eval.evaluate(&PackagedRequest {
                operation: PackagedOperation::Run,
                package: app.clone(),
                is_development_mode_loose_folder: false,
                parent_app_allowed: false,
            })
            .verdict,
            VerdictAction::Allow
        );
        assert_eq!(
            eval.evaluate(&PackagedRequest {
                operation: PackagedOperation::Install,
                package: app,
                is_development_mode_loose_folder: false,
                parent_app_allowed: false,
            })
            .verdict,
            VerdictAction::Deny
        );

        let good_fw = make_pkg(
            "Runtime.VCLibs",
            PUB_STORE,
            PackageVersion(14, 0, 0, 0),
            InstalledSignatureKind::System,
            true,
        );
        let fw_decision = eval.evaluate(&PackagedRequest {
            operation: PackagedOperation::Run,
            package: good_fw,
            is_development_mode_loose_folder: false,
            parent_app_allowed: true,
        });
        assert_eq!(fw_decision.verdict, VerdictAction::Allow);
        assert_eq!(
            fw_decision.reason,
            PackagedDecisionReason::FrameworkInherited
        );

        let bad_fw = make_pkg(
            "BadFramework",
            PUB_STORE,
            PackageVersion(1, 0, 0, 0),
            InstalledSignatureKind::Enterprise,
            true,
        );
        assert_eq!(
            eval.evaluate(&PackagedRequest {
                operation: PackagedOperation::Run,
                package: bad_fw,
                is_development_mode_loose_folder: false,
                parent_app_allowed: true,
            })
            .verdict,
            VerdictAction::Deny
        );
    }

    #[test]
    fn alias_resolution_and_app_installer_remote_uri_guard() {
        let mut pkg = make_pkg(
            "Example.Tool",
            PUB_STORE,
            PackageVersion(1, 0, 0, 0),
            InstalledSignatureKind::Enterprise,
            false,
        );
        pkg.install_location = Some(
            normalize_win32(r"C:\Program Files\WindowsApps\Example.Tool_1.0.0.0_x64").unwrap(),
        );
        pkg.applications.push(Application {
            id: Some("App".into()),
            executable: Some(r"bin\tool.exe".into()),
            entry_point: None,
        });

        let installed = InstalledPackages {
            packages: vec![pkg.clone()],
            incomplete: false,
        };
        let eval = PackagedEvaluator::new(PackagedPolicyConfig {
            allowed_remote_origins: vec!["https://packages.corp.example/".into()],
            rules: vec![PackagedRule {
                id: "allow-corp-tool".into(),
                action: VerdictAction::Allow,
                is_blocklist: false,
                applies_to: PackagedAppliesTo::Install,
                kind: PackagedRuleKind::ByPublisher {
                    publisher_dn: PUB_STORE.into(),
                    package_name: Some("Example.Tool".into()),
                },
            }],
            ..Default::default()
        });

        // Alias pointing to denied-for-run package is blocked with resolved target populated.
        let alias = AppExecLink {
            version: 3,
            package_family_name: pkg.family_name.clone(),
            app_user_model_id: format!("{}!App", pkg.family_name),
            target_path: r"C:\Program Files\WindowsApps\Example.Tool_1.0.0.0_x64\bin\tool.exe"
                .into(),
            extra: Vec::new(),
        };
        let res = eval.evaluate_alias(&alias, &installed).unwrap();
        assert_eq!(res.verdict, VerdictAction::Deny);
        assert!(res.resolved_target.is_some());

        // AppInstaller from untrusted remote URL is blocked; trusted HTTPS origin evaluates target.
        let untrusted_ai = AppInstallerRequest {
            descriptor_uri: r"C:\Users\alice\Downloads\app.appinstaller".into(),
            main_package_uri: "https://evil.example/payload.msix".into(),
            update_uri: None,
            target_package: pkg.clone(),
        };
        let d_untrusted = eval.evaluate_app_installer(&untrusted_ai);
        assert_eq!(d_untrusted.verdict, VerdictAction::Deny);
        assert_eq!(
            d_untrusted.reason,
            PackagedDecisionReason::AppInstallerUntrustedRemoteUri
        );

        let trusted_ai = AppInstallerRequest {
            descriptor_uri: r"C:\Users\alice\Downloads\app.appinstaller".into(),
            main_package_uri: "https://packages.corp.example/Example.Tool.msix".into(),
            update_uri: Some("https://packages.corp.example/tool.appinstaller".into()),
            target_package: pkg,
        };
        let d_trusted = eval.evaluate_app_installer(&trusted_ai);
        assert_eq!(d_trusted.verdict, VerdictAction::Allow);
    }
}
