//! Pure, deterministic evaluation of toolchain outputs and child processes (#165).

use serde::{Deserialize, Serialize};

use crate::context::cmdline::split_args;

use super::model::{
    BlocklistExceptionRecord, ExceptionStatus, InterpreterAction, InterpreterRestriction,
    OutputType, ProcessMatcher, Toolchain, ToolchainKind, TrustMode, VersionBound, is_under_root,
    normalize_win_path,
};
use super::package_policy::{
    InstallScriptContainment, InstallScriptsPolicy, LockfileIntegrity, RegistryCheck,
    TrustFetchedBinaries, check_registry_access, evaluate_project_local_shim, ignore_scripts_flag,
    verify_lockfile_hash,
};

/// Observed identity facts for a process evaluated against a [`ProcessMatcher`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessFacts {
    /// Full executable image path.
    pub image_path: String,
    /// Verified Authenticode publisher, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE version-resource product name, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Parsed binary version, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<VersionBound>,
    /// SHA-256 digest of the image in hex, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Raw command line string.
    #[serde(default)]
    pub command_line: String,
    /// True when the agent confirmed OS directory ACLs on `%ProgramFiles%` / `%WinDir%`.
    #[serde(default)]
    pub system_dir_acl_valid: bool,
    /// True when the agent confirmed developer-folder ACLs on the binary's directory.
    #[serde(default)]
    pub dev_folder_acl_valid: bool,
}

/// Recorded provenance of an executable or library written by a toolchain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tag", rename_all = "snake_case")]
pub enum OutputOrigin {
    /// Compiled or generated locally by a tracked builder at `depth`.
    Built {
        /// Builder tree identifier.
        builder_id: String,
        /// Depth of the process that wrote the file (`0` = root toolchain).
        depth: u8,
    },
    /// Downloaded over the network or tagged with an internet origin.
    Fetched {
        /// Observed source URL, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_url: Option<String>,
    },
}

/// Facts about an output file produced by a toolchain for [`evaluate_toolchain_output`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputFacts {
    /// Toolchain identifier attributed to the writer.
    pub toolchain_id: String,
    /// Full path of the written output artifact.
    pub path: String,
    /// Artifact type.
    pub output_type: OutputType,
    /// SHA-256 digest of the output artifact, if computed.
    pub sha256: Option<String>,
    /// Verified Authenticode publisher of the output artifact, if signed.
    pub signer_publisher: Option<String>,
    /// Provenance recorded by the agent (`Built` vs `Fetched`).
    pub origin: OutputOrigin,
    /// True when the writing process touched the network or the file carries internet MOTW.
    pub network_touched: bool,
    /// True when the origin DB confirms `created_by` matches `toolchain_id`.
    pub created_by_matches: bool,
    /// True when the output path resides in an approved developer folder.
    pub in_dev_folder: bool,
    /// Lockfile integrity entries parsed from the project workspace.
    pub lockfile_entries: Vec<LockfileIntegrity>,
}

/// Facts about a child process spawned by a toolchain for [`evaluate_toolchain_child`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildSpawnFacts {
    /// Toolchain identifier of the parent (or ancestor) builder.
    pub parent_toolchain_id: String,
    /// Builder-taint depth of the spawning parent (`0` for the root toolchain).
    pub parent_depth: u8,
    /// Whether the parent process (or an ancestor) touched the network.
    pub parent_network_touched: bool,
    /// Parent executable name (used to suggest ignore-scripts flags on block).
    pub parent_image: String,
    /// Facts describing the spawned child process.
    pub child: ProcessFacts,
    /// True when the spawn is a package-manager lifecycle / install script.
    pub is_install_script: bool,
    /// Active project root for install-script containment profiles.
    pub project_root: String,
}

/// Evaluation context supplied by the caller (pure: no OS or clock reads).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvalContext {
    /// Whether developer mode is currently active on the endpoint.
    pub dev_mode_active: bool,
    /// Configured developer folder roots on the profile.
    pub dev_folders: Vec<String>,
    /// Active validated toolchains.
    pub active_toolchains: Vec<Toolchain>,
    /// Governed blocklist exception records (#172).
    pub exceptions: Vec<BlocklistExceptionRecord>,
}

impl EvalContext {
    /// Finds an active toolchain by its identifier.
    #[must_use]
    pub fn find_toolchain(&self, id: &str) -> Option<&Toolchain> {
        self.active_toolchains.iter().find(|tc| tc.id == id)
    }

    /// Returns `true` when an approved ISM-1544 exception exists for `toolchain_id`.
    #[must_use]
    pub fn is_exception_approved(&self, toolchain_id: &str) -> bool {
        self.exceptions
            .iter()
            .any(|exc| exc.toolchain_id == toolchain_id && exc.status == ExceptionStatus::Approved)
    }
}

/// Stable reason code attached to every output and child evaluation decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// Referenced toolchain identifier is not active in the profile.
    UnknownToolchain,
    /// Toolchain requires developer mode, which is inactive.
    DevModeRequired,
    /// Toolchain conflicts with ISM-1544 blocklist and lacks an approved exception.
    BlocklistExceptionNotApproved,
    /// Output file type is not enabled on the toolchain.
    OutputTypeNotAllowed,
    /// Output location is outside approved developer folders and ACL-validated locations.
    OutputLocationNotAllowed,
    /// Project-local tool shim failed `created_by` or dev-folder gating.
    ShimNotCovered,
    /// `network_origin_guard` tagged the artifact `Fetched` and `trust_fetched` is false.
    NetworkOriginGuardBlocked,
    /// `trust_fetched` requires a `package_manager` toolchain with a `package_policy`.
    PackagePolicyRequired,
    /// Artifact was fetched from a registry outside `package_policy.registries`.
    DisallowedRegistry,
    /// `package_policy.trust_fetched_binaries` is `never`.
    FetchedBinariesDisallowed,
    /// Fetched binary is neither signed by an allowlisted publisher nor lockfile-pinned.
    FetchedBinaryNotSignedOrPinned,
    /// Toolchain's `trust_mode` does not grant trust to written outputs.
    TrustModeNoOutputTrust,
    /// Output lacks a matching `created_by` attribution for `outputs_in_dev_folders`.
    MissingCreatedByAttribution,
    /// Process or output exceeded `max_depth` under `chained_builder`.
    ChainDepthExceeded,
    /// Output granted short-lived ephemeral trust (#168).
    AllowedEphemeralOutput,
    /// Output trusted inside an approved developer folder (#164).
    AllowedDevFolderOutput,
    /// Output trusted as part of a bounded `chained_builder` tree.
    AllowedChainedOutput,
    /// Fetched package binary satisfied `package_policy`.
    AllowedFetchedBinary,
    /// Package install scripts are blocked by `package_policy.install_scripts = block`.
    InstallScriptsBlocked,
    /// Package install script is permitted under E14 containment.
    InstallScriptContained,
    /// Package install script is explicitly allowed by policy.
    InstallScriptAllowed,
    /// Child interpreter violated `interpreter_restrictions` (ISM-1491).
    InterpreterRestrictionDenied,
    /// Child must be re-evaluated under normal application control policy.
    ChildReevaluate,
    /// Child matched `trusted_children` under `children_trusted_within`.
    TrustedChildAllowed,
    /// Child did not match `trusted_children`; fall back to normal re-evaluation.
    ChildNotInTrustedList,
    /// Child inherited builder trust within `max_depth` under `chained_builder`.
    ChainedBuilderChildAllowed,
}

/// Effect returned by [`evaluate_toolchain_output`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputEffect {
    /// Output is trusted to execute.
    Allow,
    /// Output is granted short-lived ephemeral trust (#168).
    AllowEphemeral,
    /// Output is not trusted by the toolchain allowance.
    Deny,
}

/// Result of evaluating a toolchain output artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputDecision {
    /// Allow, ephemeral allow, or deny.
    pub effect: OutputEffect,
    /// Stable diagnostic reason code.
    pub reason: ReasonCode,
    /// Effective provenance tag (`"built"` or `"fetched"`).
    pub origin_tag: &'static str,
    /// Human-readable explanation.
    pub detail: String,
}

impl OutputDecision {
    fn deny(reason: ReasonCode, origin_tag: &'static str, detail: impl Into<String>) -> Self {
        Self {
            effect: OutputEffect::Deny,
            reason,
            origin_tag,
            detail: detail.into(),
        }
    }
}

/// Effect returned by [`evaluate_toolchain_child`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildEffect {
    /// Child is trusted directly by the toolchain allowance.
    Allow,
    /// Child is permitted only inside an E14 containment profile.
    AllowContained,
    /// Child receives no special toolchain trust and must be evaluated normally.
    Reevaluate,
    /// Child is explicitly denied by toolchain rules (depth limit, interpreter restriction,
    /// blocked install script, or missing approval).
    Deny,
}

/// Result of evaluating a child process spawned by a toolchain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildDecision {
    /// Decision effect for the child process.
    pub effect: ChildEffect,
    /// Stable reason code.
    pub reason: ReasonCode,
    /// Resulting builder-taint depth for the child.
    pub effective_depth: u8,
    /// Whether the child carries network taint from its parent.
    pub network_tainted: bool,
    /// Containment profile attached when `effect == ChildEffect::AllowContained`.
    pub containment: Option<InstallScriptContainment>,
    /// Human-readable explanation.
    pub detail: String,
}

/// Returns `true` if `facts` satisfies `matcher`.
#[must_use]
pub fn matches_process_matcher(matcher: &ProcessMatcher, facts: &ProcessFacts) -> bool {
    match matcher {
        ProcessMatcher::PublisherProduct {
            publisher,
            product,
            min_version,
        } => {
            let pub_ok = facts
                .publisher
                .as_deref()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case(publisher.trim()));
            let prod_ok = facts
                .product
                .as_deref()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case(product.trim()));
            let ver_ok = min_version
                .as_ref()
                .is_none_or(|min| facts.version.is_some_and(|v| v >= *min));
            pub_ok && prod_ok && ver_ok
        }
        ProcessMatcher::Sha256 { hash } => facts
            .sha256
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(hash)),
        ProcessMatcher::ProtectedPath {
            path,
            acl_validated,
        } => {
            *acl_validated
                && facts.system_dir_acl_valid
                && normalize_win_path(&facts.image_path) == normalize_win_path(path)
        }
        ProcessMatcher::DevFolderPath {
            path,
            dev_folder_root,
        } => {
            facts.dev_folder_acl_valid
                && normalize_win_path(&facts.image_path) == normalize_win_path(path)
                && is_under_root(&facts.image_path, dev_folder_root)
        }
    }
}

/// Evaluates E07-style [`InterpreterRestriction`] rules against a spawned child image and
/// command line (ISM-1491).
pub fn evaluate_interpreter_restrictions(
    restrictions: &[InterpreterRestriction],
    child_image: &str,
    command_line: &str,
) -> Result<(), String> {
    let norm_img = normalize_win_path(child_image);
    let base = norm_img.rsplit('\\').next().unwrap_or(&norm_img);

    for rule in restrictions {
        let rule_base = normalize_win_path(&rule.interpreter);
        let rule_exe = rule_base.rsplit('\\').next().unwrap_or(&rule_base);
        if !base.eq_ignore_ascii_case(rule_exe) {
            continue;
        }
        if rule.action == InterpreterAction::Deny {
            return Err(format!(
                "interpreter `{base}` is denied by toolchain interpreter_restrictions"
            ));
        }

        let argv = split_args(command_line);
        let args = if argv.len() > 1 { &argv[1..] } else { &[] };

        for denied in &rule.denied_arg_tokens {
            if args.iter().any(|a| a.eq_ignore_ascii_case(denied)) {
                return Err(format!(
                    "interpreter `{base}` argument `{denied}` is denied by interpreter_restrictions"
                ));
            }
        }

        let joined = args.join(" ").to_ascii_lowercase();
        let prefix_ok = rule.allowed_arg_prefixes.iter().any(|prefix| {
            let p = prefix.trim().to_ascii_lowercase();
            !p.is_empty() && (joined == p || joined.starts_with(&format!("{p} ")))
        });
        if !prefix_ok {
            return Err(format!(
                "interpreter `{base}` arguments `{joined}` do not match any allowed_arg_prefixes"
            ));
        }
    }

    Ok(())
}

fn output_location_permitted(ctx: &EvalContext, tc: &Toolchain, output: &OutputFacts) -> bool {
    if tc.output_locations.is_empty() {
        return output.in_dev_folder
            || ctx
                .dev_folders
                .iter()
                .any(|folder| is_under_root(&output.path, folder));
    }
    tc.output_locations.iter().any(|loc| {
        let allowed_loc = loc.is_dev_folder || loc.acl_validated;
        allowed_loc && is_under_root(&output.path, &loc.path)
    })
}

/// Evaluates whether an output artifact written by a toolchain may be trusted.
#[must_use]
pub fn evaluate_toolchain_output(ctx: &EvalContext, output: &OutputFacts) -> OutputDecision {
    let (is_fetched_origin, built_depth) = match &output.origin {
        OutputOrigin::Built { depth, .. } => (false, *depth),
        OutputOrigin::Fetched { .. } => (true, 0),
    };
    let initial_tag = if is_fetched_origin {
        "fetched"
    } else {
        "built"
    };

    let Some(tc) = ctx.find_toolchain(&output.toolchain_id) else {
        return OutputDecision::deny(
            ReasonCode::UnknownToolchain,
            initial_tag,
            format!("toolchain `{}` is not active", output.toolchain_id),
        );
    };

    let fetched = is_fetched_origin || (output.network_touched && tc.network_origin_guard);
    let origin_tag = if fetched { "fetched" } else { "built" };

    if tc.requires_dev_mode && !ctx.dev_mode_active {
        return OutputDecision::deny(
            ReasonCode::DevModeRequired,
            origin_tag,
            format!("toolchain `{}` requires active developer mode", tc.id),
        );
    }

    if tc.blocklist_conflict && !ctx.is_exception_approved(&tc.id) {
        return OutputDecision::deny(
            ReasonCode::BlocklistExceptionNotApproved,
            origin_tag,
            format!(
                "toolchain `{}` conflicts with ISM-1544 blocklist and requires an approved exception",
                tc.id
            ),
        );
    }

    if !tc.output_types.contains(&output.output_type) {
        return OutputDecision::deny(
            ReasonCode::OutputTypeNotAllowed,
            origin_tag,
            format!(
                "output type `{:?}` is not allowed for toolchain `{}`",
                output.output_type, tc.id
            ),
        );
    }

    if let Some(shim) = evaluate_project_local_shim(
        &output.path,
        output.created_by_matches,
        output.in_dev_folder,
    ) && !shim.covered
    {
        return OutputDecision::deny(ReasonCode::ShimNotCovered, origin_tag, shim.reason);
    }

    if fetched {
        if !tc.trust_fetched {
            return OutputDecision::deny(
                ReasonCode::NetworkOriginGuardBlocked,
                "fetched",
                "output tagged fetched by network_origin_guard; trust_fetched is disabled",
            );
        }
        let Some(pkg) = tc
            .package_policy
            .as_ref()
            .filter(|_| tc.kind == ToolchainKind::PackageManager)
        else {
            return OutputDecision::deny(
                ReasonCode::PackagePolicyRequired,
                "fetched",
                "trust_fetched requires kind = package_manager with a package_policy",
            );
        };

        let source_url = match &output.origin {
            OutputOrigin::Fetched { source_url } => source_url.as_deref(),
            OutputOrigin::Built { .. } => None,
        };
        if let Some(url) = source_url {
            if let RegistryCheck::Disallowed { reason } = check_registry_access(pkg, url) {
                return OutputDecision::deny(ReasonCode::DisallowedRegistry, "fetched", reason);
            }
        } else if !pkg.registries.is_empty() {
            return OutputDecision::deny(
                ReasonCode::DisallowedRegistry,
                "fetched",
                "fetched artifact has no verified registry URL matching package_policy.registries",
            );
        }

        match pkg.trust_fetched_binaries {
            TrustFetchedBinaries::Never => {
                return OutputDecision::deny(
                    ReasonCode::FetchedBinariesDisallowed,
                    "fetched",
                    "package_policy.trust_fetched_binaries is set to never",
                );
            }
            TrustFetchedBinaries::SignedOnly => {
                let signer_ok = output.signer_publisher.as_deref().is_some_and(|signer| {
                    pkg.trusted_binary_publishers
                        .iter()
                        .any(|allowed| allowed.trim().eq_ignore_ascii_case(signer.trim()))
                });
                let lockfile_ok = output
                    .sha256
                    .as_deref()
                    .is_some_and(|sha| verify_lockfile_hash(pkg, &output.lockfile_entries, sha));
                if !signer_ok && !lockfile_ok {
                    return OutputDecision::deny(
                        ReasonCode::FetchedBinaryNotSignedOrPinned,
                        "fetched",
                        "fetched binary is neither signed by an allowlisted publisher nor lockfile-pinned",
                    );
                }
            }
            TrustFetchedBinaries::Allow => {}
        }

        if !output_location_permitted(ctx, tc, output) {
            return OutputDecision::deny(
                ReasonCode::OutputLocationNotAllowed,
                "fetched",
                "fetched artifact path is outside allowed output locations",
            );
        }

        return OutputDecision {
            effect: OutputEffect::Allow,
            reason: ReasonCode::AllowedFetchedBinary,
            origin_tag: "fetched",
            detail: format!(
                "fetched binary permitted under package_policy for `{}`",
                tc.id
            ),
        };
    }

    if !output_location_permitted(ctx, tc, output) {
        return OutputDecision::deny(
            ReasonCode::OutputLocationNotAllowed,
            "built",
            "output path is outside approved developer folders and ACL-validated locations",
        );
    }

    match tc.trust_mode {
        TrustMode::RunOnly | TrustMode::ChildrenReevaluate => OutputDecision::deny(
            ReasonCode::TrustModeNoOutputTrust,
            "built",
            format!(
                "trust_mode `{}` does not grant execution trust to outputs",
                tc.trust_mode.as_str()
            ),
        ),
        TrustMode::OutputsEphemeral => OutputDecision {
            effect: OutputEffect::AllowEphemeral,
            reason: ReasonCode::AllowedEphemeralOutput,
            origin_tag: "built",
            detail: format!("output granted ephemeral trust from `{}`", tc.id),
        },
        TrustMode::OutputsInDevFolders | TrustMode::ChildrenTrustedWithin => {
            if !output.created_by_matches {
                return OutputDecision::deny(
                    ReasonCode::MissingCreatedByAttribution,
                    "built",
                    "output lacks matching created_by attribution",
                );
            }
            OutputDecision {
                effect: OutputEffect::Allow,
                reason: ReasonCode::AllowedDevFolderOutput,
                origin_tag: "built",
                detail: format!(
                    "output trusted in developer folder via created_by `{}`",
                    tc.id
                ),
            }
        }
        TrustMode::ChainedBuilder => {
            if built_depth > tc.max_depth {
                return OutputDecision::deny(
                    ReasonCode::ChainDepthExceeded,
                    "built",
                    format!(
                        "chained builder output depth {built_depth} exceeds max_depth {}",
                        tc.max_depth
                    ),
                );
            }
            OutputDecision {
                effect: OutputEffect::Allow,
                reason: ReasonCode::AllowedChainedOutput,
                origin_tag: "built",
                detail: format!(
                    "chained builder output trusted at depth {built_depth} (max {})",
                    tc.max_depth
                ),
            }
        }
    }
}

/// Evaluates whether a child process spawned by a toolchain inherits trust,
/// requires containment, must be re-evaluated normally, or is denied.
#[must_use]
pub fn evaluate_toolchain_child(ctx: &EvalContext, spawn: &ChildSpawnFacts) -> ChildDecision {
    let deny = |reason: ReasonCode, effective_depth: u8, detail: String| ChildDecision {
        effect: ChildEffect::Deny,
        reason,
        effective_depth,
        network_tainted: spawn.parent_network_touched,
        containment: None,
        detail,
    };

    let Some(tc) = ctx.find_toolchain(&spawn.parent_toolchain_id) else {
        return deny(
            ReasonCode::UnknownToolchain,
            spawn.parent_depth,
            format!("toolchain `{}` is not active", spawn.parent_toolchain_id),
        );
    };

    if tc.requires_dev_mode && !ctx.dev_mode_active {
        return deny(
            ReasonCode::DevModeRequired,
            spawn.parent_depth,
            format!("toolchain `{}` requires active developer mode", tc.id),
        );
    }

    if tc.blocklist_conflict && !ctx.is_exception_approved(&tc.id) {
        return deny(
            ReasonCode::BlocklistExceptionNotApproved,
            spawn.parent_depth,
            format!(
                "toolchain `{}` conflicts with ISM-1544 blocklist and requires an approved exception",
                tc.id
            ),
        );
    }

    if spawn.is_install_script
        && let Some(pkg) = &tc.package_policy
    {
        match pkg.install_scripts {
            InstallScriptsPolicy::Block => {
                let flag_hint = ignore_scripts_flag(&spawn.parent_image).map_or_else(
                    || "blocking install script child process".to_owned(),
                    |flag| format!("pass `{flag}` to disable install scripts; child blocked"),
                );
                return deny(
                    ReasonCode::InstallScriptsBlocked,
                    spawn.parent_depth.saturating_add(1),
                    flag_hint,
                );
            }
            InstallScriptsPolicy::Contain => {
                let profile = InstallScriptContainment::from_policy(&spawn.project_root, pkg);
                return ChildDecision {
                    effect: ChildEffect::AllowContained,
                    reason: ReasonCode::InstallScriptContained,
                    effective_depth: spawn.parent_depth.saturating_add(1),
                    network_tainted: spawn.parent_network_touched,
                    containment: Some(profile),
                    detail: format!("install script contained under E14 profile for `{}`", tc.id),
                };
            }
            InstallScriptsPolicy::Allow => {
                if let Err(msg) = evaluate_interpreter_restrictions(
                    &tc.interpreter_restrictions,
                    &spawn.child.image_path,
                    &spawn.child.command_line,
                ) {
                    return deny(
                        ReasonCode::InterpreterRestrictionDenied,
                        spawn.parent_depth.saturating_add(1),
                        msg,
                    );
                }
                return ChildDecision {
                    effect: ChildEffect::Allow,
                    reason: ReasonCode::InstallScriptAllowed,
                    effective_depth: spawn.parent_depth.saturating_add(1),
                    network_tainted: spawn.parent_network_touched,
                    containment: None,
                    detail: format!("install script allowed by package_policy for `{}`", tc.id),
                };
            }
        }
    }

    if let Err(msg) = evaluate_interpreter_restrictions(
        &tc.interpreter_restrictions,
        &spawn.child.image_path,
        &spawn.child.command_line,
    ) {
        return deny(
            ReasonCode::InterpreterRestrictionDenied,
            spawn.parent_depth.saturating_add(1),
            msg,
        );
    }

    match tc.trust_mode {
        TrustMode::RunOnly
        | TrustMode::OutputsEphemeral
        | TrustMode::OutputsInDevFolders
        | TrustMode::ChildrenReevaluate => ChildDecision {
            effect: ChildEffect::Reevaluate,
            reason: ReasonCode::ChildReevaluate,
            effective_depth: 0,
            network_tainted: spawn.parent_network_touched,
            containment: None,
            detail: format!(
                "trust_mode `{}` requires normal policy evaluation for child processes",
                tc.trust_mode.as_str()
            ),
        },
        TrustMode::ChildrenTrustedWithin => {
            let matched = tc
                .trusted_children
                .iter()
                .any(|m| matches_process_matcher(m, &spawn.child));
            if matched {
                ChildDecision {
                    effect: ChildEffect::Allow,
                    reason: ReasonCode::TrustedChildAllowed,
                    effective_depth: 1,
                    network_tainted: spawn.parent_network_touched,
                    containment: None,
                    detail: format!("child matched trusted_children under `{}`", tc.id),
                }
            } else {
                ChildDecision {
                    effect: ChildEffect::Reevaluate,
                    reason: ReasonCode::ChildNotInTrustedList,
                    effective_depth: 0,
                    network_tainted: spawn.parent_network_touched,
                    containment: None,
                    detail: "child did not match trusted_children; re-evaluate normally".to_owned(),
                }
            }
        }
        TrustMode::ChainedBuilder => {
            let next_depth = spawn.parent_depth.saturating_add(1);
            if next_depth > tc.max_depth {
                deny(
                    ReasonCode::ChainDepthExceeded,
                    next_depth,
                    format!(
                        "chained builder depth {next_depth} exceeds max_depth {}",
                        tc.max_depth
                    ),
                )
            } else {
                ChildDecision {
                    effect: ChildEffect::Allow,
                    reason: ReasonCode::ChainedBuilderChildAllowed,
                    effective_depth: next_depth,
                    network_tainted: spawn.parent_network_touched,
                    containment: None,
                    detail: format!(
                        "chained builder child trusted at depth {next_depth} (max {})",
                        tc.max_depth
                    ),
                }
            }
        }
    }
}
