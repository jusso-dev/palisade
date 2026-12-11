//! Discovery-assisted toolchain authoring from developer audit-window data (#165).
//!
//! [`propose_toolchains`] groups audit-window process observations by verified
//! `(publisher, product)` (or SHA-256 digest when unsigned; bare filenames are
//! never used to group or match), filters to processes writing executables into
//! configured developer folders, and recommends the narrowest [`TrustMode`]
//! that covers the observed activity.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::model::{
    DEFAULT_CHAIN_MAX_DEPTH, MAX_CHAIN_MAX_DEPTH, OutputType, ProcessMatcher, ToolchainKind,
    TrustMode, VersionBound, is_under_root, is_valid_sha256_hex,
};

/// One output file written by a process during the developer audit window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedOutput {
    /// Full path of the written output file.
    pub path: String,
    /// Detected executable or script artifact type.
    pub output_type: OutputType,
    /// True when the file was short-lived / deleted within the build session.
    #[serde(default)]
    pub ephemeral: bool,
}

/// One child process spawned by an observed toolchain process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedChild {
    /// Full image path of the child process.
    pub image_path: String,
    /// Verified Authenticode publisher of the child, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE version-resource product name of the child, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// SHA-256 digest of the child executable, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// One developer audit-window observation of a process writing outputs and/or spawning children.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditObservation {
    /// Full executable image path.
    pub process_path: String,
    /// Verified Authenticode publisher, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE version-resource product name, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Observed binary version, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<VersionBound>,
    /// SHA-256 digest of the process binary, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Outputs written by this process during the observation window.
    #[serde(default)]
    pub written_outputs: Vec<ObservedOutput>,
    /// Child processes spawned by this process.
    #[serde(default)]
    pub spawned_children: Vec<ObservedChild>,
    /// True when the process made outbound network connections during the window.
    #[serde(default)]
    pub touched_network: bool,
    /// Deepest observed build-chain depth (`0` or `1` for direct output, `>= 2` for chained builders).
    #[serde(default)]
    pub max_observed_chain_depth: u8,
}

/// A proposed toolchain definition synthesized from audit-window observations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposedToolchain {
    /// Suggested stable toolchain identifier.
    pub id: String,
    /// Suggested human-readable toolchain name.
    pub name: String,
    /// Suggested toolchain kind.
    pub kind: ToolchainKind,
    /// Validated process matchers (publisher+product or SHA-256).
    pub processes: Vec<ProcessMatcher>,
    /// Narrowest [`TrustMode`] that would have covered the observed activity.
    pub suggested_trust_mode: TrustMode,
    /// Suggested `max_depth` when `suggested_trust_mode == TrustMode::ChainedBuilder`.
    pub suggested_max_depth: u8,
    /// Observed output types written inside developer folders.
    pub output_types: Vec<OutputType>,
    /// Validated child matchers observed when `ChildrenTrustedWithin` is proposed.
    pub trusted_children: Vec<ProcessMatcher>,
    /// Number of grouped audit observations.
    pub observation_count: usize,
    /// Number of observed outputs inside developer folders.
    pub observed_output_count: usize,
    /// Number of observed spawned children.
    pub observed_child_count: usize,
    /// Explanation of why `suggested_trust_mode` was selected.
    pub rationale: String,
    /// Review warnings for the administrator (unsigned binary, script/MSI output, network activity).
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GroupKey {
    Signed {
        publisher_norm: String,
        product_norm: String,
    },
    UnsignedHash(String),
}

struct GroupAccumulator {
    display_publisher: Option<String>,
    display_product: Option<String>,
    min_version: Option<VersionBound>,
    unsigned_hash: Option<String>,
    output_types: BTreeSet<OutputType>,
    trusted_children: Vec<ProcessMatcher>,
    child_keys: BTreeSet<String>,
    all_ephemeral: bool,
    touched_network: bool,
    max_chain_depth: u8,
    observation_count: usize,
    output_count: usize,
    child_count: usize,
}

fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.len() > 48 {
        out.truncate(48);
        while out.ends_with('-') {
            out.pop();
        }
    }
    out
}

fn infer_kind(product: Option<&str>, touched_network: bool, max_chain_depth: u8) -> ToolchainKind {
    if max_chain_depth >= 2 {
        return ToolchainKind::BuildEngine;
    }
    if touched_network {
        return ToolchainKind::PackageManager;
    }
    if let Some(prod) = product {
        let lower = prod.to_ascii_lowercase();
        if lower.contains("link") {
            return ToolchainKind::Linker;
        }
        if lower.contains("test") {
            return ToolchainKind::TestRunner;
        }
        if lower.contains("ide") || lower.contains("editor") {
            return ToolchainKind::Ide;
        }
    }
    ToolchainKind::Compiler
}

/// Groups audit-window observations by verified signer+product (or SHA-256 when unsigned)
/// for processes writing executables into `dev_folders`, and proposes the narrowest
/// [`TrustMode`] covering each group's observed activity.
#[must_use]
pub fn propose_toolchains(
    observations: &[AuditObservation],
    dev_folders: &[String],
) -> Vec<ProposedToolchain> {
    let mut groups: BTreeMap<GroupKey, GroupAccumulator> = BTreeMap::new();

    for obs in observations {
        let dev_outputs: Vec<&ObservedOutput> = obs
            .written_outputs
            .iter()
            .filter(|out| {
                dev_folders
                    .iter()
                    .any(|root| is_under_root(&out.path, root))
            })
            .collect();
        if dev_outputs.is_empty() {
            continue;
        }

        let (key, display_pub, display_prod, unsigned_hash) = match (
            obs.publisher
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            obs.product
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            (Some(publisher), Some(product)) => (
                GroupKey::Signed {
                    publisher_norm: publisher.to_ascii_lowercase(),
                    product_norm: product.to_ascii_lowercase(),
                },
                Some(publisher.to_owned()),
                Some(product.to_owned()),
                None,
            ),
            _ => match obs.sha256.as_deref().filter(|h| is_valid_sha256_hex(h)) {
                Some(hash) => (
                    GroupKey::UnsignedHash(hash.to_ascii_lowercase()),
                    None,
                    None,
                    Some(hash.to_ascii_lowercase()),
                ),
                None => continue,
            },
        };

        let acc = groups.entry(key).or_insert_with(|| GroupAccumulator {
            display_publisher: display_pub,
            display_product: display_prod,
            min_version: obs.version,
            unsigned_hash,
            output_types: BTreeSet::new(),
            trusted_children: Vec::new(),
            child_keys: BTreeSet::new(),
            all_ephemeral: true,
            touched_network: false,
            max_chain_depth: 0,
            observation_count: 0,
            output_count: 0,
            child_count: 0,
        });

        acc.observation_count += 1;
        acc.touched_network |= obs.touched_network;
        acc.max_chain_depth = acc.max_chain_depth.max(obs.max_observed_chain_depth);
        if let Some(v) = obs.version {
            acc.min_version = Some(acc.min_version.map_or(v, |cur| cur.min(v)));
        }

        for out in dev_outputs {
            acc.output_types.insert(out.output_type);
            acc.output_count += 1;
            if !out.ephemeral {
                acc.all_ephemeral = false;
            }
        }

        for child in &obs.spawned_children {
            acc.child_count += 1;
            match (
                child
                    .publisher
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                child
                    .product
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                (Some(cpub), Some(cprod)) => {
                    let dedup = format!(
                        "pub:{}:{}",
                        cpub.to_ascii_lowercase(),
                        cprod.to_ascii_lowercase()
                    );
                    if acc.child_keys.insert(dedup) {
                        acc.trusted_children.push(ProcessMatcher::PublisherProduct {
                            publisher: cpub.to_owned(),
                            product: cprod.to_owned(),
                            min_version: None,
                        });
                    }
                }
                _ => {
                    if let Some(hash) = child.sha256.as_deref().filter(|h| is_valid_sha256_hex(h)) {
                        let lower = hash.to_ascii_lowercase();
                        let dedup = format!("sha:{lower}");
                        if acc.child_keys.insert(dedup) {
                            acc.trusted_children
                                .push(ProcessMatcher::Sha256 { hash: lower });
                        }
                    }
                }
            }
        }
    }

    let mut proposals = Vec::with_capacity(groups.len());
    for acc in groups.into_values() {
        let (id, name, processes, mut warnings) = if let (Some(publisher), Some(product)) =
            (&acc.display_publisher, &acc.display_product)
        {
            let slug = slugify(&format!("{publisher}-{product}"));
            (
                format!("proposed-{slug}"),
                format!("{product} ({publisher})"),
                vec![ProcessMatcher::PublisherProduct {
                    publisher: publisher.clone(),
                    product: product.clone(),
                    min_version: acc.min_version,
                }],
                Vec::new(),
            )
        } else {
            let hash = acc.unsigned_hash.unwrap_or_default();
            let short = &hash[..12];
            (
                format!("proposed-sha256-{short}"),
                format!("Unsigned Toolchain ({short})"),
                vec![ProcessMatcher::Sha256 { hash }],
                vec![
                    "binary is unsigned; pinned by SHA-256 hash instead of publisher+product"
                        .to_owned(),
                ],
            )
        };

        let (suggested_trust_mode, suggested_max_depth, rationale) = if acc.max_chain_depth >= 2 {
            let depth = acc
                .max_chain_depth
                .clamp(DEFAULT_CHAIN_MAX_DEPTH, MAX_CHAIN_MAX_DEPTH);
            (
                TrustMode::ChainedBuilder,
                depth,
                format!(
                    "observed multi-step build chain reaching depth {} while writing into dev folders",
                    acc.max_chain_depth
                ),
            )
        } else if !acc.trusted_children.is_empty() {
            (
                TrustMode::ChildrenTrustedWithin,
                DEFAULT_CHAIN_MAX_DEPTH,
                format!(
                    "observed {} validated child tool(s) alongside dev-folder outputs; narrower than chained_builder",
                    acc.trusted_children.len()
                ),
            )
        } else if acc.all_ephemeral {
            (
                TrustMode::OutputsEphemeral,
                DEFAULT_CHAIN_MAX_DEPTH,
                "all observed dev-folder outputs were ephemeral; narrowest mode is outputs_ephemeral"
                    .to_owned(),
            )
        } else {
            (
                TrustMode::OutputsInDevFolders,
                DEFAULT_CHAIN_MAX_DEPTH,
                "observed direct dev-folder outputs without chained child builds; narrowest mode is outputs_in_dev_folders".to_owned(),
            )
        };

        if acc.output_types.iter().any(|t| t.requires_warning()) {
            warnings.push(
                "observed script or msi outputs; review carefully before enabling in output_types"
                    .to_owned(),
            );
        }
        if acc.touched_network {
            warnings.push(
                "process accessed the network while writing outputs; keep network_origin_guard enabled or configure package_policy".to_owned(),
            );
        }

        let kind = infer_kind(
            acc.display_product.as_deref(),
            acc.touched_network,
            acc.max_chain_depth,
        );

        proposals.push(ProposedToolchain {
            id,
            name,
            kind,
            processes,
            suggested_trust_mode,
            suggested_max_depth,
            output_types: acc.output_types.into_iter().collect(),
            trusted_children: if suggested_trust_mode == TrustMode::ChildrenTrustedWithin {
                acc.trusted_children
            } else {
                Vec::new()
            },
            observation_count: acc.observation_count,
            observed_output_count: acc.output_count,
            observed_child_count: acc.child_count,
            rationale,
            warnings,
        });
    }

    proposals
}
