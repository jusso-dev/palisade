//! Automatic elevation rule recommendation engine and minimum-rights analysis (#160).
//!
//! Converts aggregated privilege discovery rollups and privilege monitoring
//! observations into actionable draft elevation rule proposals with human-readable
//! reasoning text and estimated impact counts.
//!
//! # Safety invariants
//!
//! - **Never path-only**: every generated rule matches by
//!   `publisher + product (+ min_version)`, `publisher + original_filename`,
//!   or `sha256` hash. Bare path or bare filename rules are never emitted.
//! - **LOLBins never auto-elevated**: known Living-off-the-Land binaries and
//!   script interpreters always receive [`ProposalAction::NoElevationFlagForReview`].
//! - **Least privilege first**: when privilege monitoring shows narrow service
//!   or configuration needs, brokered service/content rules or custom tokens
//!   are proposed ahead of `reduced_admin`, and `full_admin` is proposed only
//!   when driver loading or `SeDebug`/`SeLoadDriver`/`SeTcb` use was observed.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::LazyLock;

use palisade_policy::scripts::lolbin::LolbinPack;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::store::{AppMonitoringSummary, ApplicationRecord};
use super::{
    ImageIdentity, MinimumRightsAnalysis, MinimumRightsRemediation, PrivilegedOperationKind,
    RequestedExecutionLevel, SensitivePrivilege,
};
use crate::mgmt::policy_lifecycle::PolicyRule;

/// Extra high-risk interactive shells and script hosts that must never be
/// auto-elevated even if not individually listed in a specific LOLBin sub-pack.
const ALWAYS_FLAGGED_LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "msiexec.exe",
    "forfiles.exe",
    "pcalua.exe",
    "cmstp.exe",
    "hh.exe",
    "odbcconf.exe",
    "mavinject.exe",
    "syncappvpublishingserver.exe",
    "bash.exe",
    "wsl.exe",
];

struct BuiltinLolbinIndex {
    names: BTreeSet<String>,
    hashes: BTreeSet<String>,
}

static LOLBIN_INDEX: LazyLock<BuiltinLolbinIndex> = LazyLock::new(|| {
    let mut names = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for name in ALWAYS_FLAGGED_LOLBINS {
        names.insert((*name).to_owned());
    }
    let pack = LolbinPack::builtin();
    for sub_pack in &pack.sub_packs {
        for entry in &sub_pack.entries {
            for n in &entry.binary.original_filenames {
                names.insert(n.trim().to_ascii_lowercase());
            }
            for n in &entry.binary.file_names {
                names.insert(n.trim().to_ascii_lowercase());
            }
            for h in &entry.binary.sha256_hashes {
                hashes.insert(h.trim().to_ascii_lowercase());
            }
        }
    }
    BuiltinLolbinIndex { names, hashes }
});

/// Returns `true` if `image` matches the built-in Palisade LOLBin hardening pack
/// or a core shell/script interpreter that must not be auto-elevated.
#[must_use]
pub fn is_lolbin(image: &ImageIdentity) -> bool {
    let idx = &*LOLBIN_INDEX;
    if let Some(hash) = image.sha256.as_deref()
        && idx.hashes.contains(&hash.trim().to_ascii_lowercase())
    {
        return true;
    }
    if let Some(orig) = image.original_filename.as_deref()
        && idx.names.contains(&orig.trim().to_ascii_lowercase())
    {
        return true;
    }
    let basename = image.file_name().trim().to_ascii_lowercase();
    idx.names.contains(&basename)
}

/// Thresholds controlling automatic elevation rule proposal generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecommendationThresholds {
    /// Minimum distinct users seen running an app elevated to propose a rule.
    pub min_users: usize,
    /// Minimum distinct hosts seen running an app elevated to propose a rule.
    pub min_hosts: usize,
}

impl Default for RecommendationThresholds {
    fn default() -> Self {
        Self {
            min_users: 2,
            min_hosts: 2,
        }
    }
}

/// Recommended high-level action for an observed elevated application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProposalAction {
    /// Propose an `elevate_if_required` policy rule with least-privilege profile.
    ElevateIfRequired,
    /// Propose a curated admin-task catalogue rule for an OS component.
    AdminTaskCatalogueRule,
    /// Do not elevate; flag for security review (e.g. LOLBin or interpreter).
    NoElevationFlagForReview,
}

/// Elevation or brokered-access profile suggested for a draft rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ElevationProfile {
    /// No elevation granted (flagged for review).
    None,
    /// Brokered content/configuration rule (#153) without full elevation.
    BrokeredContentRule,
    /// Brokered service control rule without full elevation.
    BrokeredServiceRule,
    /// Custom token carrying only narrow observed privileges.
    CustomToken,
    /// Reduced-admin token profile (strips debug/driver/ownership rights).
    ReducedAdmin,
    /// Full administrative token (driver load or debug/TCB use observed).
    FullAdmin,
    /// Built-in OS administrative task catalogue entry.
    AdminTaskCatalogue,
}

/// Strong cryptographic or signed identity match for a draft elevation rule.
/// By construction, path-only or filename-only rules cannot be represented.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum DraftRuleMatch {
    /// Signed Authenticode publisher + product name + optional minimum file version.
    PublisherProductVersion {
        /// Trusted publisher CN.
        publisher: String,
        /// PE `ProductName`.
        product: String,
        /// Optional minimum `FileVersion`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_version: Option<String>,
        /// Optional additional command-line constraint (never standalone).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cmdline_filter: Option<String>,
    },
    /// Signed Authenticode publisher + PE `OriginalFileName` (when `ProductName` is absent).
    PublisherOriginalFilename {
        /// Trusted publisher CN.
        publisher: String,
        /// PE `OriginalFileName`.
        original_filename: String,
        /// Optional command-line constraint (never standalone).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cmdline_filter: Option<String>,
    },
    /// Exact SHA-256 digest fallback for unsigned binaries.
    Sha256Hash {
        /// Lowercase 64-hex SHA-256 digest.
        sha256: String,
        /// Optional command-line constraint (never standalone).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cmdline_filter: Option<String>,
    },
    /// OS administrative task catalogue reference (e.g. `services.msc`, `ncpa.cpl`).
    AdminTaskCatalogue {
        /// Component binary or snap-in identifier.
        component: String,
        /// Optional publisher verification when signed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        publisher: Option<String>,
    },
}

impl DraftRuleMatch {
    /// Returns `true` if this matcher is path-only (invariant: always `false`).
    #[must_use]
    pub const fn is_path_only(&self) -> bool {
        false
    }

    /// Formats a deterministic `match_value` string for [`PolicyRule`].
    #[must_use]
    pub fn to_policy_match_value(&self) -> String {
        match self {
            Self::PublisherProductVersion {
                publisher,
                product,
                min_version,
                cmdline_filter,
            } => {
                let mut s = format!("publisher={publisher};product={product}");
                if let Some(v) = min_version {
                    s.push_str(&format!(";min_version={v}"));
                }
                if let Some(c) = cmdline_filter {
                    s.push_str(&format!(";cmdline={c}"));
                }
                s
            }
            Self::PublisherOriginalFilename {
                publisher,
                original_filename,
                cmdline_filter,
            } => {
                let mut s = format!("publisher={publisher};original_filename={original_filename}");
                if let Some(c) = cmdline_filter {
                    s.push_str(&format!(";cmdline={c}"));
                }
                s
            }
            Self::Sha256Hash {
                sha256,
                cmdline_filter,
            } => {
                let mut s = format!("sha256={sha256}");
                if let Some(c) = cmdline_filter {
                    s.push_str(&format!(";cmdline={c}"));
                }
                s
            }
            Self::AdminTaskCatalogue {
                component,
                publisher,
            } => {
                let mut s = format!("admin_task={component}");
                if let Some(p) = publisher {
                    s.push_str(&format!(";publisher={p}"));
                }
                s
            }
        }
    }

    /// Policy rule type string (`publisher`, `hash`, `admin_task`).
    #[must_use]
    pub const fn policy_rule_type(&self) -> &'static str {
        match self {
            Self::PublisherProductVersion { .. } | Self::PublisherOriginalFilename { .. } => {
                "publisher"
            }
            Self::Sha256Hash { .. } => "hash",
            Self::AdminTaskCatalogue { .. } => "admin_task",
        }
    }
}

/// Optional caller override when clicking "add to rule" in the console.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchOverride {
    /// Use automatic best matcher (publisher+product+version > hash).
    Auto,
    /// Explicitly match by publisher signature (+ product/version).
    Signature,
    /// Explicitly match by SHA-256 hash.
    Hash,
    /// Match by signature (or hash if unsigned) combined with full redacted command line.
    CommandLineWithIdentity,
}

/// Draft rule specification attached to an [`ElevationRuleProposal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DraftRuleSpec {
    /// Suggested rule display name.
    pub name: String,
    /// Elevation or brokered-access profile.
    pub profile: ElevationProfile,
    /// Strong identity matcher (never path-only).
    pub matcher: DraftRuleMatch,
    /// Optional target services for `BrokeredServiceRule`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub brokered_services: Vec<String>,
    /// Optional target content/registry roots for `BrokeredContentRule`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub brokered_targets: Vec<String>,
    /// Optional narrow privileges for `CustomToken`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_privileges: Vec<SensitivePrivilege>,
    /// Risk note (e.g. ISM-1392 path-rule warning or LOLBin review flag).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_note: Option<String>,
}

/// Automatic elevation rule proposal generated from discovery and monitoring data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ElevationRuleProposal {
    /// Stable application identifier (`app_id`).
    pub app_id: String,
    /// Human-readable application display name.
    pub display_name: String,
    /// Recommended action.
    pub action: ProposalAction,
    /// Recommended elevation/brokered profile.
    pub profile: ElevationProfile,
    /// True when the proposal flags the app for security review (e.g. LOLBin).
    pub flag_for_review: bool,
    /// Human-readable reasoning text citing hosts, users, signer, manifest, and monitoring.
    pub reasoning: String,
    /// Estimated number of endpoints impacted.
    pub estimated_impact_hosts: usize,
    /// Estimated number of users impacted.
    pub estimated_impact_users: usize,
    /// Estimated elevated launches covered.
    pub estimated_impact_launches: u64,
    /// Minimum-rights analysis when privilege monitoring data exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_rights: Option<MinimumRightsAnalysis>,
    /// Draft rule specification (None when `action == NoElevationFlagForReview`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_rule: Option<DraftRuleSpec>,
}

/// Derives a [`MinimumRightsAnalysis`] from aggregated server-side monitoring data.
#[must_use]
pub fn derive_minimum_rights(mon: &AppMonitoringSummary) -> MinimumRightsAnalysis {
    let has_files = !mon.file_roots.is_empty();
    let has_reg = !mon.registry_roots.is_empty();
    let has_svc = !mon.services.is_empty();
    let has_priv = !mon.privileges.is_empty();

    if !has_files && !has_reg && !has_svc && !has_priv && !mon.driver_load_observed {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::StandardUserOnly,
            risky_path_rule: false,
            reasoning: "no operations requiring administrative privileges were observed".to_owned(),
            file_roots: Vec::new(),
            registry_roots: Vec::new(),
            services: Vec::new(),
            privileges: Vec::new(),
            driver_load_observed: false,
        };
    }

    if mon.driver_load_observed || mon.privileges.iter().any(|p| p.requires_full_admin()) {
        let mut parts = Vec::new();
        if mon.driver_load_observed {
            parts.push("driver load observed".to_owned());
        }
        let full_privs: Vec<&str> = mon
            .privileges
            .iter()
            .filter(|p| p.requires_full_admin())
            .map(|p| p.windows_name())
            .collect();
        if !full_privs.is_empty() {
            parts.push(format!(
                "sensitive privilege use ({})",
                full_privs.join(", ")
            ));
        }
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::FullAdmin,
            risky_path_rule: false,
            reasoning: format!("requires full_admin: {}", parts.join("; ")),
            file_roots: mon.file_roots.clone(),
            registry_roots: mon.registry_roots.clone(),
            services: mon.services.clone(),
            privileges: mon.privileges.clone(),
            driver_load_observed: mon.driver_load_observed,
        };
    }

    if has_svc
        && !has_files
        && !has_reg
        && !has_priv
        && !mon
            .service_kinds
            .contains(&PrivilegedOperationKind::ServiceCreate)
    {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::ServiceControlRule,
            risky_path_rule: false,
            reasoning: format!(
                "only service control operations observed on [{}]; brokered service control rule avoids full elevation",
                mon.services.join(", ")
            ),
            file_roots: mon.file_roots.clone(),
            registry_roots: mon.registry_roots.clone(),
            services: mon.services.clone(),
            privileges: mon.privileges.clone(),
            driver_load_observed: false,
        };
    }

    if has_priv && !has_files && !has_reg && !has_svc {
        let names: Vec<&str> = mon.privileges.iter().map(|p| p.windows_name()).collect();
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::CustomTokenPrivileges,
            risky_path_rule: false,
            reasoning: format!(
                "only narrow token privileges exercised ({}); custom token avoids standing admin",
                names.join(", ")
            ),
            file_roots: mon.file_roots.clone(),
            registry_roots: mon.registry_roots.clone(),
            services: mon.services.clone(),
            privileges: mon.privileges.clone(),
            driver_load_observed: false,
        };
    }

    let touches_programdata_only = has_files
        && !has_reg
        && !has_svc
        && !has_priv
        && mon.file_roots.len() == 1
        && mon
            .file_roots
            .iter()
            .all(|p| p.to_ascii_lowercase().starts_with("c:\\programdata\\"));

    if touches_programdata_only {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::TargetedAclChange,
            risky_path_rule: true,
            reasoning: format!(
                "writes confined to {}; targeted ACL change or brokered content rule suffices (path-based elevation flagged risky per ISM-1392)",
                mon.file_roots.join(", ")
            ),
            file_roots: mon.file_roots.clone(),
            registry_roots: mon.registry_roots.clone(),
            services: mon.services.clone(),
            privileges: mon.privileges.clone(),
            driver_load_observed: false,
        };
    }

    let narrow_vendor_reg = !has_files
        && has_reg
        && !has_svc
        && !has_priv
        && mon.registry_roots.len() <= 2
        && mon.registry_roots.iter().all(|k| {
            let low = k.to_ascii_lowercase();
            low.starts_with("hklm\\software\\") && !low.starts_with("hklm\\software\\policies\\")
        });

    if narrow_vendor_reg {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::BrokeredContentRule,
            risky_path_rule: false,
            reasoning: format!(
                "writes confined to {}; brokered content rule avoids full elevation",
                mon.registry_roots.join(", ")
            ),
            file_roots: mon.file_roots.clone(),
            registry_roots: mon.registry_roots.clone(),
            services: mon.services.clone(),
            privileges: mon.privileges.clone(),
            driver_load_observed: false,
        };
    }

    let mut details = Vec::new();
    if !mon.registry_roots.is_empty() {
        details.push(format!(
            "HKLM writes under {}",
            mon.registry_roots.join(", ")
        ));
    }
    if !mon.file_roots.is_empty() {
        details.push(format!("file writes under {}", mon.file_roots.join(", ")));
    }
    if !mon.services.is_empty() {
        details.push(format!("service control on {}", mon.services.join(", ")));
    }
    MinimumRightsAnalysis {
        remediation: MinimumRightsRemediation::ReducedAdmin,
        risky_path_rule: false,
        reasoning: format!(
            "monitoring shows {}; reduced_admin satisfies requirements without debug or driver rights",
            details.join("; ")
        ),
        file_roots: mon.file_roots.clone(),
        registry_roots: mon.registry_roots.clone(),
        services: mon.services.clone(),
        privileges: mon.privileges.clone(),
        driver_load_observed: false,
    }
}

/// Generates elevation rule proposals across all non-hidden applications that
/// meet `thresholds` (or are flagged LOLBins / OS components).
#[must_use]
pub fn generate_recommendations(
    apps: &[ApplicationRecord],
    thresholds: &RecommendationThresholds,
) -> Vec<ElevationRuleProposal> {
    let mut proposals = Vec::new();
    for app in apps {
        if app.hidden || !app.admin_rights_detected {
            continue;
        }
        let meets_threshold =
            app.hosts.len() >= thresholds.min_hosts || app.users.len() >= thresholds.min_users;
        if !meets_threshold && !app.is_lolbin {
            continue;
        }
        if let Some(p) = generate_proposal_for_app(app, None) {
            proposals.push(p);
        }
    }
    proposals.sort_by(|a, b| {
        b.flag_for_review
            .cmp(&a.flag_for_review)
            .then_with(|| b.estimated_impact_hosts.cmp(&a.estimated_impact_hosts))
            .then_with(|| b.estimated_impact_users.cmp(&a.estimated_impact_users))
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    proposals
}

/// Generates a single [`ElevationRuleProposal`] for `app` (also used for one-click
/// "add to rule" even when an application is below automatic fleet thresholds).
#[must_use]
pub fn generate_proposal_for_app(
    app: &ApplicationRecord,
    match_override: Option<RuleMatchOverride>,
) -> Option<ElevationRuleProposal> {
    let hosts_n = app.hosts.len();
    let users_n = app.users.len();
    let launches = app.total_admin_launches;
    let minimum_rights = app.monitoring.as_ref().map(derive_minimum_rights);

    // 1. LOLBins: never propose elevation; flag for review.
    if app.is_lolbin {
        let reasoning = format!(
            "seen on {hosts_n} host(s) by {users_n} user(s); '{}' is a known LOLBin / script interpreter — do not auto-elevate; flag for security review and replace with a signed script or scoped task",
            app.image.file_name()
        );
        return Some(ElevationRuleProposal {
            app_id: app.app_id.clone(),
            display_name: app.display_name.clone(),
            action: ProposalAction::NoElevationFlagForReview,
            profile: ElevationProfile::None,
            flag_for_review: true,
            reasoning,
            estimated_impact_hosts: hosts_n,
            estimated_impact_users: users_n,
            estimated_impact_launches: launches,
            minimum_rights,
            draft_rule: None,
        });
    }

    // 2. OS administrative components -> propose admin-task catalogue rule.
    if app.is_os_component && match_override.is_none() {
        let component = app.image.file_name().to_owned();
        let mut reason_parts = vec![
            format!("seen on {hosts_n} host(s) by {users_n} user(s)"),
            format!("OS administrative component '{component}'"),
        ];
        if let Some(p) = &app.image.publisher {
            reason_parts.push(format!("signed by {p}"));
        }
        reason_parts.push("propose scoped admin-task catalogue rule".to_owned());

        return Some(ElevationRuleProposal {
            app_id: app.app_id.clone(),
            display_name: app.display_name.clone(),
            action: ProposalAction::AdminTaskCatalogueRule,
            profile: ElevationProfile::AdminTaskCatalogue,
            flag_for_review: false,
            reasoning: reason_parts.join("; "),
            estimated_impact_hosts: hosts_n,
            estimated_impact_users: users_n,
            estimated_impact_launches: launches,
            minimum_rights,
            draft_rule: Some(DraftRuleSpec {
                name: format!("Admin task: {}", app.display_name),
                profile: ElevationProfile::AdminTaskCatalogue,
                matcher: DraftRuleMatch::AdminTaskCatalogue {
                    component,
                    publisher: app.image.publisher.clone(),
                },
                brokered_services: Vec::new(),
                brokered_targets: Vec::new(),
                custom_privileges: Vec::new(),
                risk_note: None,
            }),
        });
    }

    // 3. Regular application: choose strong matcher (NEVER path-only!).
    let cmdline_opt = match match_override {
        Some(RuleMatchOverride::CommandLineWithIdentity) => app.cmdline_samples.first().cloned(),
        _ => None,
    };
    let matcher = select_strong_matcher(&app.image, match_override.as_ref(), cmdline_opt)?;

    // Choose least-privilege profile based on privilege monitoring.
    let (profile, brokered_services, brokered_targets, custom_privileges, risk_note) =
        match &minimum_rights {
            Some(mr) => match mr.remediation {
                MinimumRightsRemediation::StandardUserOnly => (
                    ElevationProfile::ReducedAdmin,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Some(
                        "monitoring saw no privileged operations; verify whether elevation is needed at all"
                            .to_owned(),
                    ),
                ),
                MinimumRightsRemediation::TargetedAclChange => (
                    ElevationProfile::BrokeredContentRule,
                    Vec::new(),
                    mr.file_roots.clone(),
                    Vec::new(),
                    Some(
                        "targeted ACL change flagged risky for path-based rules (ISM-1392); preferring identity-matched brokered content rule"
                            .to_owned(),
                    ),
                ),
                MinimumRightsRemediation::BrokeredContentRule => (
                    ElevationProfile::BrokeredContentRule,
                    Vec::new(),
                    mr.registry_roots
                        .iter()
                        .chain(mr.file_roots.iter())
                        .cloned()
                        .collect(),
                    Vec::new(),
                    None,
                ),
                MinimumRightsRemediation::ServiceControlRule => (
                    ElevationProfile::BrokeredServiceRule,
                    mr.services.clone(),
                    Vec::new(),
                    Vec::new(),
                    None,
                ),
                MinimumRightsRemediation::CustomTokenPrivileges => (
                    ElevationProfile::CustomToken,
                    Vec::new(),
                    Vec::new(),
                    mr.privileges.clone(),
                    None,
                ),
                MinimumRightsRemediation::ReducedAdmin => (
                    ElevationProfile::ReducedAdmin,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                ),
                MinimumRightsRemediation::FullAdmin => (
                    ElevationProfile::FullAdmin,
                    Vec::new(),
                    Vec::new(),
                    mr.privileges.clone(),
                    Some(
                        "full_admin requested due to observed driver load or debug/TCB privilege use"
                            .to_owned(),
                    ),
                ),
            },
            None => (
                ElevationProfile::ReducedAdmin,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            ),
        };

    // Build human-readable reasoning text.
    let mut parts = vec![format!("seen on {hosts_n} host(s) by {users_n} user(s)")];
    if let Some(pub_cn) = &app.image.publisher {
        parts.push(format!("signed by {pub_cn}"));
    } else {
        parts.push("unsigned (matched by SHA-256 hash)".to_owned());
    }
    if app.requested_execution_level == RequestedExecutionLevel::RequireAdministrator {
        parts.push("requires admin per manifest".to_owned());
    } else if app.requested_execution_level == RequestedExecutionLevel::HighestAvailable {
        parts.push("requests highestAvailable per manifest".to_owned());
    }
    if let Some(mr) = &minimum_rights {
        parts.push(mr.reasoning.clone());
    }
    let profile_label = profile_snake(profile);
    parts.push(format!("proposes elevate_if_required with {profile_label}"));

    Some(ElevationRuleProposal {
        app_id: app.app_id.clone(),
        display_name: app.display_name.clone(),
        action: ProposalAction::ElevateIfRequired,
        profile,
        flag_for_review: false,
        reasoning: parts.join("; "),
        estimated_impact_hosts: hosts_n,
        estimated_impact_users: users_n,
        estimated_impact_launches: launches,
        minimum_rights,
        draft_rule: Some(DraftRuleSpec {
            name: format!("Elevate ({profile_label}): {}", app.display_name),
            profile,
            matcher,
            brokered_services,
            brokered_targets,
            custom_privileges,
            risk_note,
        }),
    })
}

fn select_strong_matcher(
    image: &ImageIdentity,
    override_mode: Option<&RuleMatchOverride>,
    cmdline_filter: Option<String>,
) -> Option<DraftRuleMatch> {
    let publisher = image
        .publisher
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let product = image
        .product
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let version = image
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let orig_name = image
        .original_filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let sha256 = image
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if matches!(override_mode, Some(RuleMatchOverride::Hash)) {
        return sha256.map(|h| DraftRuleMatch::Sha256Hash {
            sha256: h,
            cmdline_filter,
        });
    }

    if let (Some(p), Some(prod)) = (publisher, product) {
        return Some(DraftRuleMatch::PublisherProductVersion {
            publisher: p.to_owned(),
            product: prod.to_owned(),
            min_version: version.map(str::to_owned),
            cmdline_filter,
        });
    }
    if let (Some(p), Some(orig)) = (publisher, orig_name) {
        return Some(DraftRuleMatch::PublisherOriginalFilename {
            publisher: p.to_owned(),
            original_filename: orig.to_owned(),
            cmdline_filter,
        });
    }
    if matches!(override_mode, Some(RuleMatchOverride::Signature)) {
        return None;
    }
    sha256.map(|h| DraftRuleMatch::Sha256Hash {
        sha256: h,
        cmdline_filter,
    })
}

const fn profile_snake(p: ElevationProfile) -> &'static str {
    match p {
        ElevationProfile::None => "none",
        ElevationProfile::BrokeredContentRule => "brokered_content_rule",
        ElevationProfile::BrokeredServiceRule => "brokered_service_rule",
        ElevationProfile::CustomToken => "custom_token",
        ElevationProfile::ReducedAdmin => "reduced_admin",
        ElevationProfile::FullAdmin => "full_admin",
        ElevationProfile::AdminTaskCatalogue => "admin_task_catalogue",
    }
}

/// Converts an [`ElevationRuleProposal`] into a managed [`PolicyRule`] ready to
/// be inserted into an unlocked policy draft.
///
/// # Errors
///
/// Returns an error if the proposal is a flagged LOLBin (`NoElevationFlagForReview`)
/// or has no strong cryptographic/publisher identity (refusing path-only rules).
pub fn build_policy_rule(
    proposal: &ElevationRuleProposal,
    rule_id: String,
    owner: String,
) -> Result<PolicyRule, String> {
    if proposal.action == ProposalAction::NoElevationFlagForReview {
        return Err(
            "refusing to generate an elevation rule for a flagged LOLBin / script interpreter"
                .to_owned(),
        );
    }
    let Some(spec) = &proposal.draft_rule else {
        return Err(
            "application lacks verified publisher or SHA-256 hash; path-only elevation rules are prohibited"
                .to_owned(),
        );
    };
    if spec.matcher.is_path_only() {
        return Err("path-only elevation rules are prohibited".to_owned());
    }

    let action = match spec.profile {
        ElevationProfile::BrokeredServiceRule => "broker_service",
        ElevationProfile::BrokeredContentRule => "broker_content",
        ElevationProfile::AdminTaskCatalogue => "elevate_admin_task",
        _ => "elevate_if_required",
    };

    let mut tags = vec![
        "privilege-discovery".to_owned(),
        format!("profile:{}", profile_snake(spec.profile)),
    ];
    for svc in &spec.brokered_services {
        tags.push(format!("service:{svc}"));
    }

    Ok(PolicyRule {
        id: rule_id,
        name: spec.name.clone(),
        rule_type: spec.matcher.policy_rule_type().to_owned(),
        action: action.to_owned(),
        match_value: spec.matcher.to_policy_match_value(),
        enabled: true,
        owner,
        justification: proposal.reasoning.clone(),
        ticket_ref: None,
        review_by: None,
        tags,
    })
}
