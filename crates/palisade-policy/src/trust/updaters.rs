//! Built-in updater catalogue schema, signer-anchoring validator, and diff review engine (#119).

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::installer::{InstallerValidationConfig, TrustedInstaller, validate_trusted_installer};
use super::lineage::{CreatedByRule, validate_created_by_rule};
use super::location::{TrustedLocation, validate_trusted_location};
use super::{SignerAnchor, TrustValidationIssue, is_valid_sha256_hex};

/// Raw built-in updater catalogue JSON embedded in the policy crate.
pub const BUILTIN_UPDATERS_JSON: &str = include_str!("../../data/updaters.json");

/// Software category for an [`UpdaterDefinition`] (#119).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterCategory {
    /// Operating system servicing and updates.
    Os,
    /// Language runtimes and native image compilation.
    Runtime,
    /// Web browser self-updaters.
    Browser,
    /// Office and document productivity suites.
    Office,
    /// Endpoint security and Palisade self-update.
    Security,
    /// Hardware firmware, utilities, and printer driver staging.
    DriverHardware,
    /// Conferencing and collaboration clients.
    Collaboration,
    /// Developer tools and SDKs.
    DevTools,
    /// Other curated updaters.
    Other,
}

/// How new catalogue versions apply to a policy (#119).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterUpdateMode {
    /// Automatically apply verified catalogue updates.
    AutoApply,
    /// Raise an "updater modified" alert with a structured diff until an admin accepts (default).
    #[default]
    ReviewRequired,
    /// Do not apply any catalogue updates automatically.
    Frozen,
}

/// Typed administrator input parameter declared on an [`UpdaterDefinition`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdaterParameter {
    /// Parameter key name.
    pub name: String,
    /// Parameter type (e.g. `unc_path`, `service_account`, `https_url`).
    pub kind: String,
    /// Whether the admin must supply a value when enabling this updater.
    #[serde(default)]
    pub required: bool,
    /// Human-readable description.
    pub description: String,
}

/// One component bundled inside an [`UpdaterDefinition`] (#119).
///
/// Every component MUST be cryptographically anchored on a signer or SHA-256 hash;
/// path-only components are rejected by [`validate_updater_definition`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpdaterComponent {
    /// Trusted installer designation (#114).
    InstallerDesignation(TrustedInstaller),
    /// Created-by rule for updater temp/staging payloads (#118).
    CreatedBy(CreatedByRule),
    /// Narrow allow rule (MUST pin signer or SHA-256 alongside path).
    AllowRule {
        /// Stable component identifier.
        id: String,
        /// Narrow staging/temp path pattern.
        path_pattern: String,
        /// Required signer anchor (unless `sha256` is pinned).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signer: Option<SignerAnchor>,
        /// Optional SHA-256 content hash anchor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    /// ACL-validated trusted location (#116); must require signature or hash snapshot.
    TrustedLocation(TrustedLocation),
}

impl UpdaterComponent {
    /// Stable identifier of this component for diffing.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::InstallerDesignation(i) => &i.id,
            Self::CreatedBy(c) => &c.id,
            Self::AllowRule { id, .. } => id,
            Self::TrustedLocation(l) => &l.id,
        }
    }

    /// Returns whether this component is cryptographically anchored by a signer or SHA-256 hash.
    #[must_use]
    pub fn has_crypto_anchor(&self) -> bool {
        match self {
            Self::InstallerDesignation(i) => i.identity.has_strong_anchor(),
            Self::CreatedBy(c) => {
                c.writer.has_strong_anchor()
                    || c.file_signer.as_ref().is_some_and(SignerAnchor::is_valid)
                    || c.file_sha256.as_deref().is_some_and(is_valid_sha256_hex)
            }
            Self::AllowRule { signer, sha256, .. } => {
                signer.as_ref().is_some_and(SignerAnchor::is_valid)
                    || sha256.as_deref().is_some_and(is_valid_sha256_hex)
            }
            Self::TrustedLocation(l) => l.require_signature || l.hash_snapshot,
        }
    }
}

/// Curated updater bundle definition (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdaterDefinition {
    /// Stable slug identifier (e.g. `os-update-agent`).
    pub id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Generic vendor display label.
    pub vendor_display: String,
    /// Target platforms (e.g. `["windows"]`).
    pub platforms: Vec<String>,
    /// Software category.
    pub category: UpdaterCategory,
    /// Semver string for this entry.
    pub version: String,
    /// Whether enabled by default on new policies.
    #[serde(default)]
    pub default_enabled: bool,
    /// Non-removable core entry (e.g. `palisade-agent-self-update`).
    #[serde(default)]
    pub non_removable: bool,
    /// Optional risk note displayed to administrators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_note: Option<String>,
    /// Bundled trust components.
    pub components: Vec<UpdaterComponent>,
    /// Typed admin parameters.
    #[serde(default)]
    pub parameters: Vec<UpdaterParameter>,
    /// Human-readable changelog for this version.
    #[serde(default)]
    pub changelog: String,
}

/// Tenant-cloned custom updater detached from automatic catalogue updates (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CustomUpdater {
    /// Tenant custom updater identifier.
    pub id: String,
    /// Source catalogue entry ID this was cloned from.
    pub cloned_from_id: String,
    /// Source catalogue entry version at clone time.
    pub cloned_from_version: String,
    /// Whether auto-update is enabled (always `false` for cloned custom updaters).
    pub auto_updated: bool,
    /// Owned copy of the updater definition.
    pub definition: UpdaterDefinition,
}

impl UpdaterDefinition {
    /// Clones a managed catalogue entry into a tenant-owned [`CustomUpdater`] detached
    /// from future catalogue auto-updates (#119).
    #[must_use]
    pub fn clone_to_custom(&self, custom_id: impl Into<String>) -> CustomUpdater {
        let new_id = custom_id.into();
        let mut def = self.clone();
        def.id = new_id.clone();
        def.non_removable = false;
        CustomUpdater {
            id: new_id,
            cloned_from_id: self.id.clone(),
            cloned_from_version: self.version.clone(),
            auto_updated: false,
            definition: def,
        }
    }

    /// Formats the canonical event attribution string `updater:<id>@<version>` (#119).
    #[must_use]
    pub fn source_ref(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }
}

/// Versioned, signed-ready updater catalogue container (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdaterCatalogue {
    /// Monotonically increasing catalogue revision (rollbacks are rejected).
    pub catalogue_version: u64,
    /// Optional hex SHA-256 manifest digest for content-signing verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_manifest_sha256: Option<String>,
    /// Curated updater definitions.
    pub entries: Vec<UpdaterDefinition>,
}

/// Loads and parses the built-in updater catalogue embedded from `data/updaters.json`.
pub fn builtin_updater_catalogue() -> Result<UpdaterCatalogue, serde_json::Error> {
    serde_json::from_str(BUILTIN_UPDATERS_JSON)
}

/// Validates a single [`UpdaterDefinition`], rejecting any path-only (unanchored) component
/// and validating every bundled installer, created-by rule, and trusted location (#119).
#[must_use]
pub fn validate_updater_definition(def: &UpdaterDefinition) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    if def.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "updater_id_empty",
            "id",
            "updater definition id must not be empty",
        ));
    }
    if def.display_name.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "updater_display_name_empty",
            "display_name",
            "updater display_name must not be empty",
        ));
    }
    if def.platforms.is_empty() {
        issues.push(TrustValidationIssue::error(
            "updater_platforms_empty",
            "platforms",
            "updater must declare at least one platform",
        ));
    }
    if def.components.is_empty() {
        issues.push(TrustValidationIssue::error(
            "updater_components_empty",
            "components",
            "updater must bundle at least one component",
        ));
    }

    let inst_cfg = InstallerValidationConfig {
        strict_mode: true,
        ..InstallerValidationConfig::default()
    };
    let mut seen_component_ids = BTreeSet::new();

    for (idx, comp) in def.components.iter().enumerate() {
        let prefix = format!("components[{idx}]");
        if !seen_component_ids.insert(comp.id().to_owned()) {
            issues.push(TrustValidationIssue::error(
                "updater_duplicate_component_id",
                prefix.clone(),
                format!("duplicate component id `{}`", comp.id()),
            ));
        }
        // Mandatory cryptographic anchoring rule (#119): path-only components are rejected.
        if !comp.has_crypto_anchor() {
            issues.push(TrustValidationIssue::error(
                "updater_path_only_component_rejected",
                prefix.clone(),
                format!(
                    "updater component `{}` must pin a publisher/signer or SHA-256 hash; path-only components are rejected",
                    comp.id()
                ),
            ));
        }

        match comp {
            UpdaterComponent::InstallerDesignation(inst) => {
                for mut issue in validate_trusted_installer(inst, &inst_cfg, false) {
                    issue.field = format!("{prefix}.{}", issue.field);
                    issues.push(issue);
                }
            }
            UpdaterComponent::CreatedBy(cb) => {
                for mut issue in validate_created_by_rule(cb) {
                    issue.field = format!("{prefix}.{}", issue.field);
                    issues.push(issue);
                }
            }
            UpdaterComponent::AllowRule {
                id,
                path_pattern,
                signer,
                sha256,
            } => {
                if id.trim().is_empty() {
                    issues.push(TrustValidationIssue::error(
                        "updater_allow_id_empty",
                        format!("{prefix}.id"),
                        "allow_rule id must not be empty",
                    ));
                }
                if path_pattern.trim().is_empty() {
                    issues.push(TrustValidationIssue::error(
                        "updater_allow_path_empty",
                        format!("{prefix}.path_pattern"),
                        "allow_rule path_pattern must not be empty",
                    ));
                }
                if let Some(s) = signer
                    && !s.is_valid()
                {
                    issues.push(TrustValidationIssue::error(
                        "updater_allow_invalid_signer",
                        format!("{prefix}.signer"),
                        "allow_rule signer anchor is invalid",
                    ));
                }
                if let Some(h) = sha256.as_deref()
                    && !is_valid_sha256_hex(h)
                {
                    issues.push(TrustValidationIssue::error(
                        "updater_allow_invalid_sha256",
                        format!("{prefix}.sha256"),
                        "allow_rule sha256 must be 64 hexadecimal characters",
                    ));
                }
            }
            UpdaterComponent::TrustedLocation(loc) => {
                for mut issue in validate_trusted_location(loc, true, None) {
                    issue.field = format!("{prefix}.{}", issue.field);
                    issues.push(issue);
                }
            }
        }
    }

    issues
}

/// Validates an entire [`UpdaterCatalogue`] (uniqueness, version > 0, and every entry).
#[must_use]
pub fn validate_updater_catalogue(catalogue: &UpdaterCatalogue) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    if catalogue.catalogue_version == 0 {
        issues.push(TrustValidationIssue::error(
            "catalogue_version_zero",
            "catalogue_version",
            "catalogue_version must be >= 1",
        ));
    }
    let mut seen_ids = BTreeSet::new();
    for (idx, entry) in catalogue.entries.iter().enumerate() {
        if !seen_ids.insert(entry.id.clone()) {
            issues.push(TrustValidationIssue::error(
                "catalogue_duplicate_entry_id",
                format!("entries[{idx}].id"),
                format!("duplicate updater catalogue entry `{}`", entry.id),
            ));
        }
        for mut issue in validate_updater_definition(entry) {
            issue.field = format!("entries[{idx}].{}", issue.field);
            issues.push(issue);
        }
    }
    issues
}

/// Kind of change observed for one updater entry between two catalogue versions (#119).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterChangeKind {
    /// New entry introduced in the newer catalogue.
    Added,
    /// Entry removed from the newer catalogue (e.g. signer compromise withdrawal).
    Removed,
    /// Existing entry changed version, components, parameters, or risk note.
    Modified,
}

/// Structured diff for a single updater entry (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterEntryDiff {
    /// Entry slug ID.
    pub id: String,
    /// Change kind.
    pub kind: UpdaterChangeKind,
    /// Previous version, if present.
    pub old_version: Option<String>,
    /// New version, if present.
    pub new_version: Option<String>,
    /// Whether this entry is currently enabled in policy.
    pub is_enabled: bool,
    /// Component IDs added in the new version.
    pub components_added: Vec<String>,
    /// Component IDs removed in the new version.
    pub components_removed: Vec<String>,
    /// Component IDs whose definition changed in place.
    pub components_changed: Vec<String>,
    /// Whether this change requires administrator review before applying.
    pub review_required: bool,
    /// True when an enabled entry was withdrawn (applied immediately unless `Frozen`).
    pub immediate_withdrawal: bool,
}

/// Result of diffing two [`UpdaterCatalogue`] versions under an [`UpdaterUpdateMode`] (#119).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdaterDiff {
    /// Previous catalogue version.
    pub old_catalogue_version: u64,
    /// Candidate new catalogue version.
    pub new_catalogue_version: u64,
    /// True if `new_catalogue_version < old_catalogue_version` (rollback rejected!).
    pub rollback_rejected: bool,
    /// Whether administrator review is required before applying the update.
    pub review_required: bool,
    /// Per-entry structured diffs.
    pub entries: Vec<UpdaterEntryDiff>,
}

/// Computes a structured [`UpdaterDiff`] between `old` and `new` catalogues for the
/// given set of `enabled_ids` and `mode` (#119).
#[must_use]
pub fn diff_updater_catalogues(
    old: &UpdaterCatalogue,
    new: &UpdaterCatalogue,
    enabled_ids: &BTreeSet<String>,
    mode: UpdaterUpdateMode,
) -> UpdaterDiff {
    if new.catalogue_version < old.catalogue_version {
        return UpdaterDiff {
            old_catalogue_version: old.catalogue_version,
            new_catalogue_version: new.catalogue_version,
            rollback_rejected: true,
            review_required: true,
            entries: Vec::new(),
        };
    }

    let old_map: BTreeMap<&str, &UpdaterDefinition> =
        old.entries.iter().map(|e| (e.id.as_str(), e)).collect();
    let new_map: BTreeMap<&str, &UpdaterDefinition> =
        new.entries.iter().map(|e| (e.id.as_str(), e)).collect();

    let mut entry_diffs = Vec::new();
    let mut any_review_required = false;

    for (id, new_entry) in &new_map {
        let is_enabled = enabled_ids.contains(*id);
        match old_map.get(id) {
            None => {
                entry_diffs.push(UpdaterEntryDiff {
                    id: (*id).to_owned(),
                    kind: UpdaterChangeKind::Added,
                    old_version: None,
                    new_version: Some(new_entry.version.clone()),
                    is_enabled,
                    components_added: new_entry
                        .components
                        .iter()
                        .map(|c| c.id().to_owned())
                        .collect(),
                    components_removed: Vec::new(),
                    components_changed: Vec::new(),
                    review_required: false,
                    immediate_withdrawal: false,
                });
            }
            Some(old_entry) if *old_entry != *new_entry => {
                let (added, removed, changed) = diff_components(old_entry, new_entry);
                let review_required = is_enabled && mode == UpdaterUpdateMode::ReviewRequired;
                any_review_required |= review_required;
                entry_diffs.push(UpdaterEntryDiff {
                    id: (*id).to_owned(),
                    kind: UpdaterChangeKind::Modified,
                    old_version: Some(old_entry.version.clone()),
                    new_version: Some(new_entry.version.clone()),
                    is_enabled,
                    components_added: added,
                    components_removed: removed,
                    components_changed: changed,
                    review_required,
                    immediate_withdrawal: false,
                });
            }
            Some(_) => {}
        }
    }

    for (id, old_entry) in &old_map {
        if !new_map.contains_key(id) {
            let is_enabled = enabled_ids.contains(*id);
            let immediate_withdrawal = is_enabled && mode != UpdaterUpdateMode::Frozen;
            entry_diffs.push(UpdaterEntryDiff {
                id: (*id).to_owned(),
                kind: UpdaterChangeKind::Removed,
                old_version: Some(old_entry.version.clone()),
                new_version: None,
                is_enabled,
                components_added: Vec::new(),
                components_removed: old_entry
                    .components
                    .iter()
                    .map(|c| c.id().to_owned())
                    .collect(),
                components_changed: Vec::new(),
                review_required: is_enabled && mode == UpdaterUpdateMode::Frozen,
                immediate_withdrawal,
            });
            if is_enabled && mode == UpdaterUpdateMode::Frozen {
                any_review_required = true;
            }
        }
    }

    UpdaterDiff {
        old_catalogue_version: old.catalogue_version,
        new_catalogue_version: new.catalogue_version,
        rollback_rejected: false,
        review_required: any_review_required,
        entries: entry_diffs,
    }
}

fn diff_components(
    old_entry: &UpdaterDefinition,
    new_entry: &UpdaterDefinition,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let old_c: BTreeMap<&str, &UpdaterComponent> =
        old_entry.components.iter().map(|c| (c.id(), c)).collect();
    let new_c: BTreeMap<&str, &UpdaterComponent> =
        new_entry.components.iter().map(|c| (c.id(), c)).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (id, nc) in &new_c {
        match old_c.get(id) {
            None => added.push((*id).to_owned()),
            Some(oc) if *oc != *nc => changed.push((*id).to_owned()),
            Some(_) => {}
        }
    }
    for id in old_c.keys() {
        if !new_c.contains_key(id) {
            removed.push((*id).to_owned());
        }
    }
    (added, removed, changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::has_errors;

    #[test]
    fn builtin_updater_catalogue_loads_and_passes_strict_validation() {
        let cat = builtin_updater_catalogue().expect("built-in updaters.json must parse");
        assert!(cat.entries.len() >= 15);
        let issues = validate_updater_catalogue(&cat);
        assert!(
            !has_errors(&issues),
            "built-in updater catalogue had validation errors: {issues:?}"
        );
        // Palisade self-update is always on and non-removable
        let self_upd = cat
            .entries
            .iter()
            .find(|e| e.id == "palisade-agent-self-update")
            .expect("missing palisade-agent-self-update");
        assert!(self_upd.default_enabled && self_upd.non_removable);
    }

    #[test]
    fn rejects_path_only_updater_component() {
        let mut cat = builtin_updater_catalogue().unwrap();
        let entry = &mut cat.entries[0];
        entry.components.push(UpdaterComponent::AllowRule {
            id: "bad-path-only".to_owned(),
            path_pattern: r"C:\Windows\Temp\*.exe".to_owned(),
            signer: None,
            sha256: None,
        });
        let issues = validate_updater_definition(entry);
        assert!(
            issues
                .iter()
                .any(|i| i.code == "updater_path_only_component_rejected")
        );
    }

    #[test]
    fn diff_detects_modified_enabled_entry_rollback_and_clone() {
        let old = builtin_updater_catalogue().unwrap();
        let mut new = old.clone();
        new.catalogue_version = old.catalogue_version + 1;
        let target = new
            .entries
            .iter_mut()
            .find(|e| e.id == "os-update-agent")
            .unwrap();
        target.version = "1.1.0".to_owned();
        target.components.push(UpdaterComponent::AllowRule {
            id: "allow-os-extra".to_owned(),
            path_pattern: r"C:\Windows\WinSxS\Temp\*.exe".to_owned(),
            signer: Some(SignerAnchor {
                publisher: "OS Vendor".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }),
            sha256: None,
        });

        let enabled: BTreeSet<String> = ["os-update-agent".to_owned()].into_iter().collect();
        let diff = diff_updater_catalogues(&old, &new, &enabled, UpdaterUpdateMode::ReviewRequired);
        assert!(!diff.rollback_rejected);
        assert!(diff.review_required);
        assert_eq!(diff.entries.len(), 1);
        assert_eq!(diff.entries[0].kind, UpdaterChangeKind::Modified);
        assert_eq!(diff.entries[0].components_added, vec!["allow-os-extra"]);

        // Rollback detection
        let rollback = diff_updater_catalogues(&new, &old, &enabled, UpdaterUpdateMode::AutoApply);
        assert!(rollback.rollback_rejected);

        // Cloning detaches from auto-update
        let cloned = old.entries[0].clone_to_custom("custom-os-update");
        assert!(!cloned.auto_updated);
        assert_eq!(cloned.cloned_from_id, "os-update-agent");
    }

    #[test]
    fn covers_updater_validation_and_catalogue_diff_branches() {
        use crate::trust::ProcessIdentityAnchor;
        use crate::trust::location::{
            DEFAULT_ACL_RECHECK_INTERVAL_SECS, DeepCrawlConfig, LocationGrant, UnsafeLocationAction,
        };

        // Invalid catalogue: version 0, duplicate entry ID, empty fields, duplicate component ID,
        // invalid AllowRule, invalid CreatedBy, invalid InstallerDesignation, invalid TrustedLocation.
        let bad_loc = TrustedLocation {
            id: "dup".to_owned(),
            name: "Bad Loc".to_owned(),
            path: "relative/bad".to_owned(),
            include_subfolders: true,
            exclude_paths: Vec::new(),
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
        let bad_def = UpdaterDefinition {
            id: String::new(),
            display_name: String::new(),
            vendor_display: "Vendor".to_owned(),
            platforms: Vec::new(),
            category: UpdaterCategory::Other,
            version: "1.0.0".to_owned(),
            default_enabled: false,
            non_removable: false,
            risk_note: None,
            components: vec![
                UpdaterComponent::AllowRule {
                    id: String::new(),
                    path_pattern: String::new(),
                    signer: Some(SignerAnchor {
                        publisher: String::new(),
                        product: None,
                        leaf_thumbprint_sha256: None,
                        min_version: None,
                    }),
                    sha256: Some("bad".to_owned()),
                },
                UpdaterComponent::TrustedLocation(bad_loc),
                UpdaterComponent::CreatedBy(CreatedByRule {
                    id: "dup".to_owned(),
                    name: "Bad CB".to_owned(),
                    writer: ProcessIdentityAnchor::default(),
                    writer_parent: None,
                    writer_user_sid: None,
                    within_secs: None,
                    file_path_pattern: None,
                    file_signer: None,
                    file_sha256: Some("a".repeat(64)),
                }),
            ],
            parameters: Vec::new(),
            changelog: String::new(),
        };
        let empty_comp_def = UpdaterDefinition {
            id: "empty-comp".to_owned(),
            display_name: "Empty".to_owned(),
            platforms: vec!["windows".to_owned()],
            components: Vec::new(),
            ..bad_def.clone()
        };
        let bad_cat = UpdaterCatalogue {
            catalogue_version: 0,
            signed_manifest_sha256: None,
            entries: vec![bad_def.clone(), bad_def, empty_comp_def],
        };
        let issues = validate_updater_catalogue(&bad_cat);
        for code in [
            "catalogue_version_zero",
            "catalogue_duplicate_entry_id",
            "updater_id_empty",
            "updater_display_name_empty",
            "updater_platforms_empty",
            "updater_components_empty",
            "updater_duplicate_component_id",
            "updater_path_only_component_rejected",
            "updater_allow_id_empty",
            "updater_allow_path_empty",
            "updater_allow_invalid_signer",
            "updater_allow_invalid_sha256",
            "location_path_invalid",
            "created_by_writer_empty",
        ] {
            assert!(issues.iter().any(|i| i.code == code), "missing {code}");
        }

        // Diff: Added entry, Removed entry (immediate withdrawal vs Frozen), Modified component
        // in-place + component removed.
        let mut old = builtin_updater_catalogue().unwrap();
        old.entries.truncate(2);
        let mut new = old.clone();
        new.catalogue_version = 2;
        // Modify entry 0's existing component and remove its second component
        new.entries[0].version = "2.0.0".to_owned();
        if let UpdaterComponent::InstallerDesignation(ref mut inst) = new.entries[0].components[0] {
            inst.comment = "Updated comment".to_owned();
        }
        new.entries[0].components.truncate(1);
        // Remove entry 1 and add a brand-new entry
        let removed_id = new.entries.remove(1).id;
        let mut added = old.entries[0].clone();
        added.id = "brand-new-updater".to_owned();
        new.entries.push(added);

        let enabled: BTreeSet<String> = [old.entries[0].id.clone(), removed_id.clone()]
            .into_iter()
            .collect();
        let diff = diff_updater_catalogues(&old, &new, &enabled, UpdaterUpdateMode::ReviewRequired);
        assert!(diff.review_required);
        assert!(
            diff.entries
                .iter()
                .any(|e| e.id == "brand-new-updater" && e.kind == UpdaterChangeKind::Added)
        );
        assert!(diff.entries.iter().any(|e| {
            e.id == removed_id && e.kind == UpdaterChangeKind::Removed && e.immediate_withdrawal
        }));
        let modified = diff
            .entries
            .iter()
            .find(|e| e.id == old.entries[0].id)
            .unwrap();
        assert!(!modified.components_changed.is_empty());
        assert!(!modified.components_removed.is_empty());

        // Frozen mode holds removal for review instead of immediate withdrawal
        let frozen = diff_updater_catalogues(&old, &new, &enabled, UpdaterUpdateMode::Frozen);
        assert!(frozen.review_required);
        assert!(
            frozen
                .entries
                .iter()
                .any(|e| { e.id == removed_id && !e.immediate_withdrawal && e.review_required })
        );
    }
}
