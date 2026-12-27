//! Policy versioning, drafts, check-out locking with heartbeat, two-person
//! review, immutable content-addressed revisions, semantic rule-ID diff
//! (JSON + Markdown), forward-only rollback, recycle bin, and reusable rule
//! groups with cycle detection (#133, #134).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use crate::policy_sim::{PolicySimServerError, compile_managed_policy};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;

use palisade_proto::events::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::audit::canonical_sha256;
use super::groups::{EnforcementMode, Platform};
use super::rbac::check_separation_of_duties;

/// Default check-out lock TTL (30 minutes).
pub const DEFAULT_LOCK_TTL_SECS: i64 = 30 * 60;
/// Maximum nesting depth for rule groups referencing other rule groups (#134).
pub const MAX_RULE_GROUP_DEPTH: usize = 5;

/// Policy scope level in the hierarchy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeLevel {
    /// Ancestor global policy applying to all descendants.
    Global,
    /// Tenant-wide policy.
    Tenant,
    /// Group-scoped policy.
    #[default]
    Group,
    /// Single-computer policy.
    Computer,
}

/// Federated override permission on an inherited policy (#134).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OverridePermission {
    /// Descendants cannot alter or disable inherited items.
    #[default]
    None,
    /// Descendants may only reorder relative to local rules.
    OrderOnly,
    /// Descendants may convert inherited items to local copies.
    Full,
}

/// A single rule inside a managed policy document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Stable rule UUID preserved across revisions, imports, and diffs.
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Rule type (`hash`, `publisher`, `path`, `process`, `script`, `dll`, `driver`).
    pub rule_type: String,
    /// Action (`allow` or `deny`).
    pub action: String,
    /// Match value (hash hex, path pattern, publisher CN, etc.).
    pub match_value: String,
    /// Whether this rule is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Governance owner.
    #[serde(default)]
    pub owner: String,
    /// Governance justification.
    #[serde(default)]
    pub justification: String,
    /// Optional ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Optional annual review deadline (RFC 3339 date, ISM-1582).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_by: Option<String>,
    /// Optional tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

const fn default_true() -> bool {
    true
}

impl PolicyRule {
    /// Computes canonical SHA-256 over matching criteria and action only
    /// (excluding IDs and metadata) for promotion deduplication (#134).
    #[must_use]
    pub fn canonical_dedup_hash(&self) -> String {
        canonical_sha256(&json!({
            "rule_type": self.rule_type.to_ascii_lowercase(),
            "action": self.action.to_ascii_lowercase(),
            "match_value": self.match_value.replace('\\', "/").to_ascii_lowercase(),
            "enabled": self.enabled,
        }))
    }
}

/// Canonical policy document stored in drafts and immutable revisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    /// Enforcement mode.
    #[serde(default)]
    pub mode: EnforcementMode,
    /// Whether end-user self-approval is enabled.
    #[serde(default)]
    pub self_approval_enabled: bool,
    /// Ordered rules.
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    /// Referenced reusable rule group IDs.
    #[serde(default)]
    pub rule_group_ids: Vec<String>,
    /// Free-form policy settings.
    #[serde(default)]
    pub settings: BTreeMap<String, Value>,
}

impl PolicyDocument {
    /// Content-addressed SHA-256 digest of this canonical document (RFC 8785).
    #[must_use]
    pub fn content_sha256(&self) -> String {
        let val = serde_json::to_value(self).unwrap_or(Value::Null);
        canonical_sha256(&val)
    }
}

/// Lifecycle state of a draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    /// Actively being edited.
    Editing,
    /// Submitted for review.
    InReview,
    /// Approved by required number of distinct reviewers.
    Approved,
    /// Reviewer requested changes.
    ChangesRequested,
    /// Reviewer rejected draft.
    Rejected,
    /// Published to an immutable revision.
    Published,
}

/// Lifecycle state of a published revision (#133).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RevisionState {
    /// Published, not yet queued/deployed.
    Published,
    /// Queued in the deploy queue.
    Queued,
    /// Actively deploying across rings.
    Deploying,
    /// Active across all assigned targets.
    Active,
    /// Active on a subset of targets.
    PartiallyActive,
    /// Failed deployment.
    Failed,
    /// Replaced by a newer revision.
    Superseded,
}

/// Top-level managed policy metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedPolicy {
    /// Policy UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Policy name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Target platform.
    pub platform: Platform,
    /// Scope level.
    pub scope_level: PolicyScopeLevel,
    /// Optional case-insensitive group name prefix for global-prefix policies (#128).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_name_prefix: Option<String>,
    /// Override permission for descendants.
    pub overridable: OverridePermission,
    /// Whether two-person review is required before publish.
    pub require_review: bool,
    /// Number of distinct approvals required when `require_review == true` (1..=3).
    pub required_reviewers: u8,
    /// Latest published revision number (`None` if never published or restored inactive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_revision_no: Option<i64>,
    /// Soft-delete timestamp (epoch seconds) when in recycle bin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at_secs: Option<i64>,
    /// Optimistic concurrency revision.
    pub revision: i64,
}

/// Editable draft of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyDraft {
    /// Draft UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Target policy ID.
    pub policy_id: String,
    /// Author / editor principal ID.
    pub editor_id: String,
    /// Base revision number this draft started from.
    pub base_revision_no: i64,
    /// Current draft status.
    pub status: DraftStatus,
    /// Full editable document.
    pub document: PolicyDocument,
    /// Stable content digest of `document` (changes only when document changes,
    /// staying stable while independent reviewers approve the same content).
    #[serde(default)]
    pub content_sha256: String,
    /// Distinct reviewer IDs who have approved this draft's current `content_sha256`.
    #[serde(default)]
    pub approvals: Vec<String>,
    /// Submitted timestamp (epoch seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submitted_at_secs: Option<i64>,
    /// Optimistic concurrency revision.
    pub revision: i64,
}

/// Active check-out lock on a policy (#133).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyLock {
    /// Policy ID.
    pub policy_id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// Principal ID holding the lock.
    pub holder_id: String,
    /// Display name of the holder.
    pub holder_display: String,
    /// Acquisition time (epoch seconds).
    pub acquired_at_secs: i64,
    /// Most recent heartbeat time (epoch seconds).
    pub heartbeat_at_secs: i64,
    /// Expiry time (epoch seconds).
    pub expires_at_secs: i64,
}

/// Review decision on a submitted policy draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    /// Approve draft.
    Approved,
    /// Request changes (returns draft to editing).
    ChangesRequested,
    /// Reject draft.
    Rejected,
}

/// Persisted review record on a draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyReview {
    /// Review UUIDv7.
    pub id: String,
    /// Draft ID.
    pub draft_id: String,
    /// Policy ID.
    pub policy_id: String,
    /// Content digest of the draft document at the time of review.
    #[serde(default)]
    pub reviewed_content_sha256: String,
    /// Reviewer principal ID (must differ from draft author).
    pub reviewer_id: String,
    /// Decision.
    pub decision: ReviewDecision,
    /// Summary comment.
    pub comment: String,
    /// Optional per-rule comments (`rule_id -> comment`).
    #[serde(default)]
    pub rule_comments: BTreeMap<String, String>,
    /// Review timestamp (epoch seconds).
    pub reviewed_at_secs: i64,
}

/// Immutable snapshot of a referenced [`RuleGroup`] captured at publish time so
/// rolling back a policy restores the exact effective rules that were published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleGroupSnapshot {
    /// Rule group ID.
    pub id: String,
    /// Rule group name at publish time.
    pub name: String,
    /// Rule group action at publish time.
    pub action: RuleGroupAction,
    /// Rule group revision number at publish time.
    pub group_revision_no: i64,
    /// Content digest of the rule group at publish time.
    pub content_sha256: String,
    /// Immutable rule entries at publish time.
    #[serde(default)]
    pub entries: Vec<PolicyRule>,
    /// Nested child rule group IDs at publish time.
    #[serde(default)]
    pub child_group_ids: Vec<String>,
}

/// Immutable, content-addressed policy revision (#133).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyRevision {
    /// Revision UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Policy ID.
    pub policy_id: String,
    /// Monotonic revision number starting at 1.
    pub revision_no: i64,
    /// RFC 8785 canonical JSON SHA-256 digest of `document` and
    /// `resolved_rule_groups`.
    pub content_sha256: String,
    /// Parent revision number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_revision_no: Option<i64>,
    /// If created via rollback, the revision rolled back from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolled_back_from: Option<i64>,
    /// Immutable document snapshot.
    pub document: PolicyDocument,
    /// Immutable snapshots of every referenced rule group (transitively) at
    /// publish time so rollback always restores the exact effective rules.
    #[serde(default)]
    pub resolved_rule_groups: BTreeMap<String, RuleGroupSnapshot>,
    /// Author principal ID.
    pub author_id: String,
    /// Approver principal IDs.
    #[serde(default)]
    pub approvers: Vec<String>,
    /// Publisher principal ID.
    pub published_by: String,
    /// Publish timestamp (epoch seconds).
    pub published_at_secs: i64,
    /// Change reason.
    pub reason: String,
    /// Optional ticket reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Source (`console`, `api`, `rollback`, `promotion`, `template`, `gitops`).
    pub source: String,
    /// Lifecycle state.
    pub state: RevisionState,
}

/// Field-level difference on a modified rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FieldDiff {
    /// Field name.
    pub field: String,
    /// Previous value.
    pub old_value: Value,
    /// New value.
    pub new_value: Value,
}

/// Modified rule entry in a [`PolicyDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleModification {
    /// Rule ID.
    pub rule_id: String,
    /// Rule name.
    pub rule_name: String,
    /// Field-level changes.
    pub changes: Vec<FieldDiff>,
}

/// Reordered rule entry in a [`PolicyDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleReorder {
    /// Rule ID.
    pub rule_id: String,
    /// Previous 0-based index.
    pub old_index: usize,
    /// New 0-based index.
    pub new_index: usize,
}

/// Kind of change to a snapshotted rule group between two policy revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleGroupDiffKind {
    /// Snapshotted rule group was added in the target revision.
    Added,
    /// Snapshotted rule group was removed in the target revision.
    Removed,
    /// Snapshotted rule group content or metadata changed between revisions.
    Modified,
}

/// Diff of one snapshotted [`RuleGroupSnapshot`] between two revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleGroupDiff {
    /// Rule group ID.
    pub rule_group_id: String,
    /// Rule group display name at the time of the snapshot.
    pub name: String,
    /// Change kind (`added`, `removed`, `modified`).
    pub kind: RuleGroupDiffKind,
    /// Previous rule group revision number (when present in the old revision).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_group_revision_no: Option<i64>,
    /// New rule group revision number (when present in the new revision).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_group_revision_no: Option<i64>,
    /// Previous content digest (when present in the old revision).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_content_sha256: Option<String>,
    /// New content digest (when present in the new revision).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_content_sha256: Option<String>,
    /// Field-level diffs for modified rule group snapshots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<FieldDiff>,
}

/// Semantic rule-ID diff between two policy documents (#133).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyDiff {
    /// Human-readable one-line summary (e.g. `+2 added, -1 removed, ~1 modified`).
    pub summary: String,
    /// Added rules.
    pub added_rules: Vec<PolicyRule>,
    /// Removed rules.
    pub removed_rules: Vec<PolicyRule>,
    /// Modified rules with field-level diffs.
    pub modified_rules: Vec<RuleModification>,
    /// Reordered rules whose relative order changed.
    pub reordered_rules: Vec<RuleReorder>,
    /// Top-level setting changes (`mode`, `self_approval_enabled`, etc.).
    pub setting_changes: Vec<FieldDiff>,
    /// Changes to snapshotted referenced rule groups between two revisions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_group_changes: Vec<RuleGroupDiff>,
    /// Risk-weighted highlights (wildcards, mode -> audit, self-approval enabled).
    pub risk_highlights: Vec<String>,
}

/// Computes a semantic diff keyed by stable rule IDs (#133).
#[must_use]
pub fn diff_policies(old: &PolicyDocument, new: &PolicyDocument) -> PolicyDiff {
    let old_by_id: BTreeMap<&str, (usize, &PolicyRule)> = old
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), (i, r)))
        .collect();
    let new_by_id: BTreeMap<&str, (usize, &PolicyRule)> = new
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.as_str(), (i, r)))
        .collect();

    let mut added_rules = Vec::new();
    let mut removed_rules = Vec::new();
    let mut modified_rules = Vec::new();
    let mut reordered_rules = Vec::new();
    let mut setting_changes = Vec::new();
    let mut risk_highlights = Vec::new();

    for (new_idx, rule) in new.rules.iter().enumerate() {
        match old_by_id.get(rule.id.as_str()) {
            None => {
                if rule.match_value.contains('*') && rule.action.eq_ignore_ascii_case("allow") {
                    risk_highlights.push(format!(
                        "broad wildcard allow rule added: {} ({})",
                        rule.name, rule.match_value
                    ));
                }
                added_rules.push(rule.clone());
            }
            Some(&(old_idx, old_rule)) => {
                let mut changes = Vec::new();
                if old_rule.name != rule.name {
                    changes.push(FieldDiff {
                        field: "name".to_owned(),
                        old_value: json!(old_rule.name),
                        new_value: json!(rule.name),
                    });
                }
                if old_rule.rule_type != rule.rule_type {
                    changes.push(FieldDiff {
                        field: "rule_type".to_owned(),
                        old_value: json!(old_rule.rule_type),
                        new_value: json!(rule.rule_type),
                    });
                }
                if old_rule.action != rule.action {
                    changes.push(FieldDiff {
                        field: "action".to_owned(),
                        old_value: json!(old_rule.action),
                        new_value: json!(rule.action),
                    });
                }
                if old_rule.match_value != rule.match_value {
                    changes.push(FieldDiff {
                        field: "match_value".to_owned(),
                        old_value: json!(old_rule.match_value),
                        new_value: json!(rule.match_value),
                    });
                    if rule.match_value.contains('*') && rule.action.eq_ignore_ascii_case("allow") {
                        risk_highlights.push(format!(
                            "rule '{}' broadened with wildcard: {}",
                            rule.name, rule.match_value
                        ));
                    }
                }
                if old_rule.enabled != rule.enabled {
                    changes.push(FieldDiff {
                        field: "enabled".to_owned(),
                        old_value: json!(old_rule.enabled),
                        new_value: json!(rule.enabled),
                    });
                }
                if !changes.is_empty() {
                    modified_rules.push(RuleModification {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        changes,
                    });
                }
                if old_idx != new_idx {
                    reordered_rules.push(RuleReorder {
                        rule_id: rule.id.clone(),
                        old_index: old_idx,
                        new_index: new_idx,
                    });
                }
            }
        }
    }

    for rule in &old.rules {
        if !new_by_id.contains_key(rule.id.as_str()) {
            if rule.action.eq_ignore_ascii_case("deny") {
                risk_highlights.push(format!("deny rule removed: {} ({})", rule.name, rule.id));
            }
            removed_rules.push(rule.clone());
        }
    }

    if old.mode != new.mode {
        setting_changes.push(FieldDiff {
            field: "mode".to_owned(),
            old_value: json!(old.mode),
            new_value: json!(new.mode),
        });
        if old.mode == EnforcementMode::Enforce && new.mode != EnforcementMode::Enforce {
            risk_highlights.push(format!(
                "enforcement mode weakened: {:?} -> {:?}",
                old.mode, new.mode
            ));
        }
    }

    if old.self_approval_enabled != new.self_approval_enabled {
        setting_changes.push(FieldDiff {
            field: "self_approval_enabled".to_owned(),
            old_value: json!(old.self_approval_enabled),
            new_value: json!(new.self_approval_enabled),
        });
        if new.self_approval_enabled {
            risk_highlights.push("end-user self-approval enabled".to_owned());
        }
    }

    if old.rule_group_ids != new.rule_group_ids {
        setting_changes.push(FieldDiff {
            field: "rule_group_ids".to_owned(),
            old_value: json!(old.rule_group_ids),
            new_value: json!(new.rule_group_ids),
        });
    }

    let mut all_setting_keys: BTreeSet<&String> = BTreeSet::new();
    all_setting_keys.extend(old.settings.keys());
    all_setting_keys.extend(new.settings.keys());
    for key in all_setting_keys {
        let ov = old.settings.get(key);
        let nv = new.settings.get(key);
        if ov != nv {
            setting_changes.push(FieldDiff {
                field: format!("settings.{key}"),
                old_value: ov.cloned().unwrap_or(Value::Null),
                new_value: nv.cloned().unwrap_or(Value::Null),
            });
        }
    }

    let summary = format!(
        "+{} added, -{} removed, ~{} modified, {} reordered, {} settings",
        added_rules.len(),
        removed_rules.len(),
        modified_rules.len(),
        reordered_rules.len(),
        setting_changes.len()
    );

    PolicyDiff {
        summary,
        added_rules,
        removed_rules,
        modified_rules,
        reordered_rules,
        setting_changes,
        rule_group_changes: Vec::new(),
        risk_highlights,
    }
}

/// Computes a semantic diff between two revisions' immutable [`PolicyDocument`]
/// and stored [`RuleGroupSnapshot`] maps (without consulting live rule groups).
#[must_use]
pub fn diff_policies_with_rule_groups(
    old: &PolicyDocument,
    old_rule_groups: &BTreeMap<String, RuleGroupSnapshot>,
    new: &PolicyDocument,
    new_rule_groups: &BTreeMap<String, RuleGroupSnapshot>,
) -> PolicyDiff {
    let mut diff = diff_policies(old, new);
    let mut all_ids: BTreeSet<&String> = BTreeSet::new();
    all_ids.extend(old_rule_groups.keys());
    all_ids.extend(new_rule_groups.keys());

    for id in all_ids {
        match (old_rule_groups.get(id), new_rule_groups.get(id)) {
            (None, Some(ng)) => {
                diff.rule_group_changes.push(RuleGroupDiff {
                    rule_group_id: id.clone(),
                    name: ng.name.clone(),
                    kind: RuleGroupDiffKind::Added,
                    old_group_revision_no: None,
                    new_group_revision_no: Some(ng.group_revision_no),
                    old_content_sha256: None,
                    new_content_sha256: Some(ng.content_sha256.clone()),
                    changes: Vec::new(),
                });
            }
            (Some(og), None) => {
                diff.rule_group_changes.push(RuleGroupDiff {
                    rule_group_id: id.clone(),
                    name: og.name.clone(),
                    kind: RuleGroupDiffKind::Removed,
                    old_group_revision_no: Some(og.group_revision_no),
                    new_group_revision_no: None,
                    old_content_sha256: Some(og.content_sha256.clone()),
                    new_content_sha256: None,
                    changes: Vec::new(),
                });
            }
            (Some(og), Some(ng)) if og != ng => {
                let mut changes = Vec::new();
                if og.name != ng.name {
                    changes.push(FieldDiff {
                        field: "name".to_owned(),
                        old_value: json!(og.name),
                        new_value: json!(ng.name),
                    });
                }
                if og.action != ng.action {
                    changes.push(FieldDiff {
                        field: "action".to_owned(),
                        old_value: json!(og.action),
                        new_value: json!(ng.action),
                    });
                }
                if og.group_revision_no != ng.group_revision_no {
                    changes.push(FieldDiff {
                        field: "group_revision_no".to_owned(),
                        old_value: json!(og.group_revision_no),
                        new_value: json!(ng.group_revision_no),
                    });
                }
                if og.content_sha256 != ng.content_sha256 {
                    changes.push(FieldDiff {
                        field: "content_sha256".to_owned(),
                        old_value: json!(og.content_sha256),
                        new_value: json!(ng.content_sha256),
                    });
                }
                if og.child_group_ids != ng.child_group_ids {
                    changes.push(FieldDiff {
                        field: "child_group_ids".to_owned(),
                        old_value: json!(og.child_group_ids),
                        new_value: json!(ng.child_group_ids),
                    });
                }
                if og.entries != ng.entries {
                    changes.push(FieldDiff {
                        field: "entries".to_owned(),
                        old_value: json!(og.entries),
                        new_value: json!(ng.entries),
                    });
                }
                diff.rule_group_changes.push(RuleGroupDiff {
                    rule_group_id: id.clone(),
                    name: ng.name.clone(),
                    kind: RuleGroupDiffKind::Modified,
                    old_group_revision_no: Some(og.group_revision_no),
                    new_group_revision_no: Some(ng.group_revision_no),
                    old_content_sha256: Some(og.content_sha256.clone()),
                    new_content_sha256: Some(ng.content_sha256.clone()),
                    changes,
                });
            }
            _ => {}
        }
    }

    if !diff.rule_group_changes.is_empty() {
        diff.summary = format!(
            "{}, {} rule_groups",
            diff.summary,
            diff.rule_group_changes.len()
        );
    }

    diff
}

/// Renders a [`PolicyDiff`] as clean Markdown for PR comments and CLI output.
#[must_use]
pub fn render_diff_markdown(diff: &PolicyDiff) -> String {
    let mut out = String::new();
    out.push_str("## Policy Diff\n\n");
    out.push_str(&format!("**Summary:** {}\n\n", diff.summary));
    if !diff.risk_highlights.is_empty() {
        out.push_str("### Risk Highlights\n");
        for r in &diff.risk_highlights {
            out.push_str(&format!("- {r}\n"));
        }
        out.push('\n');
    }
    if !diff.added_rules.is_empty() {
        out.push_str("### Added Rules\n");
        for r in &diff.added_rules {
            out.push_str(&format!(
                "- `+` `{}` **{}** ({} {} `{}`)\n",
                r.id, r.name, r.action, r.rule_type, r.match_value
            ));
        }
        out.push('\n');
    }
    if !diff.removed_rules.is_empty() {
        out.push_str("### Removed Rules\n");
        for r in &diff.removed_rules {
            out.push_str(&format!(
                "- `-` `{}` **{}** ({} {} `{}`)\n",
                r.id, r.name, r.action, r.rule_type, r.match_value
            ));
        }
        out.push('\n');
    }
    if !diff.modified_rules.is_empty() {
        out.push_str("### Modified Rules\n");
        for m in &diff.modified_rules {
            out.push_str(&format!("- `~` `{}` **{}**\n", m.rule_id, m.rule_name));
            for c in &m.changes {
                out.push_str(&format!(
                    "  - `{}`: `{}` -> `{}`\n",
                    c.field, c.old_value, c.new_value
                ));
            }
        }
        out.push('\n');
    }
    if !diff.reordered_rules.is_empty() {
        out.push_str("### Reordered Rules\n");
        for r in &diff.reordered_rules {
            out.push_str(&format!(
                "- `{}`: position {} -> {}\n",
                r.rule_id, r.old_index, r.new_index
            ));
        }
        out.push('\n');
    }
    if !diff.setting_changes.is_empty() {
        out.push_str("### Setting Changes\n");
        for s in &diff.setting_changes {
            out.push_str(&format!(
                "- `{}`: `{}` -> `{}`\n",
                s.field, s.old_value, s.new_value
            ));
        }
        out.push('\n');
    }
    if !diff.rule_group_changes.is_empty() {
        out.push_str("### Rule Group Changes\n");
        for rg in &diff.rule_group_changes {
            let marker = match rg.kind {
                RuleGroupDiffKind::Added => "+",
                RuleGroupDiffKind::Removed => "-",
                RuleGroupDiffKind::Modified => "~",
            };
            out.push_str(&format!(
                "- `{marker}` `{}` **{}** (rev {:?} -> {:?})\n",
                rg.rule_group_id, rg.name, rg.old_group_revision_no, rg.new_group_revision_no
            ));
            for c in &rg.changes {
                out.push_str(&format!(
                    "  - `{}`: `{}` -> `{}`\n",
                    c.field, c.old_value, c.new_value
                ));
            }
        }
    }
    out
}

/// Reusable rule group action mode (#134).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleGroupAction {
    /// Actionless definition collection (action comes from referencing policy).
    #[default]
    None,
    /// Carries its own allow action.
    Allow,
    /// Carries its own deny action.
    Deny,
}

/// Reusable rule group (#134).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleGroup {
    /// Rule group UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Action mode.
    pub action: RuleGroupAction,
    /// Platform target.
    pub platform: Platform,
    /// Creator / owner principal ID.
    pub owner_id: String,
    /// Whether this is a read-only built-in rule group.
    pub built_in: bool,
    /// Rules / definitions inside this group.
    #[serde(default)]
    pub entries: Vec<PolicyRule>,
    /// Nested child rule group IDs (validated acyclic, max depth 5).
    #[serde(default)]
    pub child_group_ids: Vec<String>,
    /// Content hash.
    pub content_sha256: String,
    /// Group revision number.
    pub group_revision_no: i64,
    /// Optimistic concurrency revision.
    pub revision: i64,
}

/// Policy lifecycle and rule-group errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Validation failure (cycle, depth, missing reason).
    Validation(String),
    /// Entity not found.
    NotFound(String),
    /// Check-out lock held by another editor.
    Locked {
        /// Current lock holder ID.
        holder_id: String,
        /// Current lock holder display name.
        holder_display: String,
        /// Expiry timestamp.
        expires_at_secs: i64,
    },
    /// Separation of duties or review requirement not satisfied.
    ReviewRequired(String),
    /// Resource is read-only or referenced by policies (409).
    Conflict {
        /// Message.
        message: String,
        /// Optional referencing policy IDs.
        references: Vec<String>,
    },
    /// Caller does not own the rule group and lacks `rule_group.manage_any`.
    OwnershipDenied(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m)
            | Self::NotFound(m)
            | Self::ReviewRequired(m)
            | Self::OwnershipDenied(m) => f.write_str(m),
            Self::Locked {
                holder_display,
                expires_at_secs,
                ..
            } => write!(
                f,
                "policy is checked out by {holder_display} until {expires_at_secs}"
            ),
            Self::Conflict { message, .. } => f.write_str(message),
        }
    }
}

#[derive(Debug, Default)]
struct PolicyInner {
    policies: BTreeMap<String, ManagedPolicy>,
    drafts: BTreeMap<String, PolicyDraft>,
    locks: BTreeMap<String, PolicyLock>,
    reviews: BTreeMap<String, Vec<PolicyReview>>,
    revisions: BTreeMap<String, Vec<PolicyRevision>>,
    rule_groups: BTreeMap<String, RuleGroup>,
}

/// Thread-safe in-memory store for policies, drafts, locks, reviews,
/// immutable revisions, and reusable rule groups.
#[derive(Debug, Default)]
pub struct PolicyStore {
    inner: Tracked<PolicyInner>,
}

impl PolicyStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.inner, "policy", policies, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.inner, "policy_draft", drafts, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.inner, "policy_lock", locks, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.inner, "policy_reviews", reviews, |_, _| None).readable(),
            part!(self.inner, "policy_revisions", revisions, |_, v| v
                .first()
                .map(|x| x.tenant_id.clone()))
            .readable(),
            part!(self.inner, "rule_group", rule_groups, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, PolicyInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates a new managed policy.
    #[allow(clippy::too_many_arguments)]
    pub fn create_policy(
        &self,
        id: Uuid7,
        tenant_id: String,
        name: String,
        description: String,
        platform: Platform,
        scope_level: PolicyScopeLevel,
        group_name_prefix: Option<String>,
        overridable: OverridePermission,
        require_review: bool,
        required_reviewers: u8,
    ) -> Result<ManagedPolicy, PolicyError> {
        let name = name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 100 {
            return Err(PolicyError::Validation(
                "policy name must be 1..=100 characters".to_owned(),
            ));
        }
        let policy = ManagedPolicy {
            id: id.to_string(),
            tenant_id,
            name,
            description,
            platform,
            scope_level,
            group_name_prefix,
            overridable,
            require_review,
            required_reviewers: required_reviewers.clamp(1, 3),
            active_revision_no: None,
            deleted_at_secs: None,
            revision: 1,
        };
        let mut guard = self.lock();
        guard.policies.insert(policy.id.clone(), policy.clone());
        Ok(policy)
    }

    /// Lists non-deleted policies in `tenant_id`.
    #[must_use]
    pub fn list_policies(&self, tenant_id: &str, include_deleted: bool) -> Vec<ManagedPolicy> {
        self.lock()
            .policies
            .values()
            .filter(|p| {
                p.tenant_id == tenant_id && (include_deleted || p.deleted_at_secs.is_none())
            })
            .cloned()
            .collect()
    }

    /// Looks up one policy in `tenant_id`.
    #[must_use]
    pub fn get_policy(&self, tenant_id: &str, policy_id: &str) -> Option<ManagedPolicy> {
        self.lock()
            .policies
            .get(policy_id)
            .filter(|p| p.tenant_id == tenant_id)
            .cloned()
    }

    /// Returns global policies from `ancestor_tenants` for RSoP compilation.
    #[must_use]
    pub fn global_policies_for_ancestors(
        &self,
        ancestor_tenants: &BTreeSet<String>,
    ) -> Vec<(String, String, Option<i64>, Option<String>)> {
        self.lock()
            .policies
            .values()
            .filter(|p| {
                p.deleted_at_secs.is_none()
                    && p.scope_level == PolicyScopeLevel::Global
                    && ancestor_tenants.contains(&p.tenant_id)
            })
            .map(|p| {
                (
                    p.tenant_id.clone(),
                    p.id.clone(),
                    p.active_revision_no,
                    p.group_name_prefix.clone(),
                )
            })
            .collect()
    }

    /// Acquires or refreshes a check-out lock on `policy_id` (#133).
    pub fn acquire_lock(
        &self,
        tenant_id: &str,
        policy_id: &str,
        holder_id: &str,
        holder_display: &str,
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<PolicyLock, PolicyError> {
        let mut guard = self.lock();
        if !guard
            .policies
            .get(policy_id)
            .is_some_and(|p| p.tenant_id == tenant_id && p.deleted_at_secs.is_none())
        {
            return Err(PolicyError::NotFound(format!(
                "policy '{policy_id}' not found"
            )));
        }
        if let Some(existing) = guard.locks.get(policy_id)
            && existing.expires_at_secs > now_secs
            && existing.holder_id != holder_id
        {
            return Err(PolicyError::Locked {
                holder_id: existing.holder_id.clone(),
                holder_display: existing.holder_display.clone(),
                expires_at_secs: existing.expires_at_secs,
            });
        }
        let acquired_at = guard
            .locks
            .get(policy_id)
            .filter(|l| l.holder_id == holder_id && l.expires_at_secs > now_secs)
            .map_or(now_secs, |l| l.acquired_at_secs);
        let lock = PolicyLock {
            policy_id: policy_id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            holder_id: holder_id.to_owned(),
            holder_display: holder_display.to_owned(),
            acquired_at_secs: acquired_at,
            heartbeat_at_secs: now_secs,
            expires_at_secs: now_secs.saturating_add(ttl_secs.max(60)),
        };
        guard.locks.insert(policy_id.to_owned(), lock.clone());
        Ok(lock)
    }

    /// The unexpired check-out lock on a policy, if any.
    #[must_use]
    pub fn current_lock(
        &self,
        tenant_id: &str,
        policy_id: &str,
        now_secs: i64,
    ) -> Option<PolicyLock> {
        self.lock()
            .locks
            .get(policy_id)
            .filter(|l| l.tenant_id == tenant_id && l.expires_at_secs > now_secs)
            .cloned()
    }

    /// Releases a check-out lock. If `force_override` is false, only the holder
    /// may release it; `force_override` requires `policy.lock_override`.
    pub fn release_lock(
        &self,
        tenant_id: &str,
        policy_id: &str,
        actor_id: &str,
        force_override: bool,
        now_secs: i64,
    ) -> Result<Option<PolicyLock>, PolicyError> {
        let mut guard = self.lock();
        let Some(existing) = guard
            .locks
            .get(policy_id)
            .filter(|l| l.tenant_id == tenant_id)
            .cloned()
        else {
            return Ok(None);
        };
        if existing.expires_at_secs > now_secs && existing.holder_id != actor_id && !force_override
        {
            return Err(PolicyError::Locked {
                holder_id: existing.holder_id,
                holder_display: existing.holder_display,
                expires_at_secs: existing.expires_at_secs,
            });
        }
        guard.locks.remove(policy_id);
        Ok(Some(existing))
    }

    /// Creates or updates the active draft for `policy_id`, checking any live
    /// check-out lock.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_draft(
        &self,
        draft_id: Uuid7,
        tenant_id: &str,
        policy_id: &str,
        editor_id: &str,
        document: PolicyDocument,
        keep_lock: bool,
        now_secs: i64,
    ) -> Result<PolicyDraft, PolicyError> {
        let mut guard = self.lock();
        let policy = guard
            .policies
            .get(policy_id)
            .filter(|p| p.tenant_id == tenant_id && p.deleted_at_secs.is_none())
            .cloned()
            .ok_or_else(|| PolicyError::NotFound(format!("policy '{policy_id}' not found")))?;

        // Validate referenced rule groups exist in tenant.
        for rg_id in &document.rule_group_ids {
            if !guard
                .rule_groups
                .get(rg_id)
                .is_some_and(|rg| rg.tenant_id == tenant_id)
            {
                return Err(PolicyError::Validation(format!(
                    "referenced rule group '{rg_id}' not found"
                )));
            }
        }

        if let Some(existing_lock) = guard.locks.get(policy_id)
            && existing_lock.expires_at_secs > now_secs
            && existing_lock.holder_id != editor_id
        {
            return Err(PolicyError::Locked {
                holder_id: existing_lock.holder_id.clone(),
                holder_display: existing_lock.holder_display.clone(),
                expires_at_secs: existing_lock.expires_at_secs,
            });
        }

        let existing_id = guard
            .drafts
            .values()
            .find(|d| {
                d.tenant_id == tenant_id
                    && d.policy_id == policy_id
                    && d.status != DraftStatus::Published
            })
            .map(|d| d.id.clone());

        let resolved_groups =
            snapshot_rule_groups(&guard.rule_groups, tenant_id, &document.rule_group_ids)?;
        let content_sha256 = compute_revision_digest(&document, &resolved_groups);
        let draft = if let Some(did) = existing_id
            && let Some(d) = guard.drafts.get_mut(&did)
        {
            d.document = document;
            d.content_sha256 = content_sha256;
            d.editor_id = editor_id.to_owned();
            d.status = DraftStatus::Editing;
            d.approvals.clear();
            d.revision += 1;
            d.clone()
        } else {
            let d = PolicyDraft {
                id: draft_id.to_string(),
                tenant_id: tenant_id.to_owned(),
                policy_id: policy_id.to_owned(),
                editor_id: editor_id.to_owned(),
                base_revision_no: policy.active_revision_no.unwrap_or(0),
                status: DraftStatus::Editing,
                document,
                content_sha256,
                approvals: Vec::new(),
                submitted_at_secs: None,
                revision: 1,
            };
            guard.drafts.insert(d.id.clone(), d.clone());
            d
        };

        if !keep_lock
            && guard
                .locks
                .get(policy_id)
                .is_some_and(|l| l.holder_id == editor_id)
        {
            guard.locks.remove(policy_id);
        }
        Ok(draft)
    }

    /// Submits a policy's active draft for review, refreshing its resolved
    /// transitive content digest and enforcing any live check-out lock.
    pub fn submit_draft_for_review(
        &self,
        tenant_id: &str,
        policy_id: &str,
        now_secs: i64,
    ) -> Result<PolicyDraft, PolicyError> {
        self.submit_draft_for_review_inner(tenant_id, policy_id, None, now_secs)
    }

    /// Submits a policy's active draft for review on behalf of `actor_id`,
    /// rejecting if another principal holds an active check-out lock.
    pub fn submit_draft_for_review_by(
        &self,
        tenant_id: &str,
        policy_id: &str,
        actor_id: &str,
        now_secs: i64,
    ) -> Result<PolicyDraft, PolicyError> {
        self.submit_draft_for_review_inner(tenant_id, policy_id, Some(actor_id), now_secs)
    }

    fn submit_draft_for_review_inner(
        &self,
        tenant_id: &str,
        policy_id: &str,
        actor_id: Option<&str>,
        now_secs: i64,
    ) -> Result<PolicyDraft, PolicyError> {
        let mut guard = self.lock();
        let (draft_id, editor_id, doc) = guard
            .drafts
            .values()
            .find(|d| {
                d.tenant_id == tenant_id
                    && d.policy_id == policy_id
                    && d.status != DraftStatus::Published
            })
            .map(|d| (d.id.clone(), d.editor_id.clone(), d.document.clone()))
            .ok_or_else(|| PolicyError::NotFound("no active draft for policy".to_owned()))?;

        if let Some(existing_lock) = guard.locks.get(policy_id)
            && existing_lock.tenant_id == tenant_id
            && existing_lock.expires_at_secs > now_secs
        {
            let allowed_holder = actor_id.unwrap_or(editor_id.as_str());
            if existing_lock.holder_id != allowed_holder {
                return Err(PolicyError::Locked {
                    holder_id: existing_lock.holder_id.clone(),
                    holder_display: existing_lock.holder_display.clone(),
                    expires_at_secs: existing_lock.expires_at_secs,
                });
            }
        }

        let resolved_groups =
            snapshot_rule_groups(&guard.rule_groups, tenant_id, &doc.rule_group_ids)?;
        let content_sha256 = compute_revision_digest(&doc, &resolved_groups);

        let draft = guard
            .drafts
            .get_mut(&draft_id)
            .ok_or_else(|| PolicyError::NotFound("no active draft for policy".to_owned()))?;
        draft.content_sha256 = content_sha256;
        draft.status = DraftStatus::InReview;
        draft.submitted_at_secs = Some(now_secs);
        draft.approvals.clear();
        draft.revision += 1;
        Ok(draft.clone())
    }

    /// Records a review decision on a submitted draft, strictly enforcing
    /// two-person separation of duties (`author != reviewer`, #131/#133).
    #[allow(clippy::too_many_arguments)]
    pub fn review_draft(
        &self,
        review_id: Uuid7,
        tenant_id: &str,
        policy_id: &str,
        reviewer_id: &str,
        decision: ReviewDecision,
        comment: String,
        rule_comments: BTreeMap<String, String>,
        now_secs: i64,
    ) -> Result<(PolicyDraft, PolicyReview), PolicyError> {
        self.review_draft_bound(
            review_id,
            tenant_id,
            policy_id,
            None,
            None,
            reviewer_id,
            decision,
            comment,
            rule_comments,
            now_secs,
        )
    }

    /// Records a review decision bound to `expected_draft_id` and
    /// `expected_content_sha256` under the store lock so a stale review cannot
    /// approve modified draft content.
    #[allow(clippy::too_many_arguments)]
    pub fn review_draft_bound(
        &self,
        review_id: Uuid7,
        tenant_id: &str,
        policy_id: &str,
        expected_draft_id: Option<&str>,
        expected_content_sha256: Option<&str>,
        reviewer_id: &str,
        decision: ReviewDecision,
        comment: String,
        rule_comments: BTreeMap<String, String>,
        now_secs: i64,
    ) -> Result<(PolicyDraft, PolicyReview), PolicyError> {
        let mut guard = self.lock();
        let required = guard
            .policies
            .get(policy_id)
            .filter(|p| p.tenant_id == tenant_id)
            .map(|p| usize::from(p.required_reviewers.max(1)))
            .ok_or_else(|| PolicyError::NotFound(format!("policy '{policy_id}' not found")))?;

        let (draft_id, author_id, stored_sha, draft_doc) = guard
            .drafts
            .values()
            .find(|d| {
                d.tenant_id == tenant_id
                    && d.policy_id == policy_id
                    && matches!(d.status, DraftStatus::InReview | DraftStatus::Approved)
            })
            .map(|d| {
                (
                    d.id.clone(),
                    d.editor_id.clone(),
                    d.content_sha256.clone(),
                    d.document.clone(),
                )
            })
            .ok_or_else(|| {
                PolicyError::Validation("no draft currently submitted for review".to_owned())
            })?;

        let resolved_groups =
            snapshot_rule_groups(&guard.rule_groups, tenant_id, &draft_doc.rule_group_ids)?;
        let current_sha = compute_revision_digest(&draft_doc, &resolved_groups);
        if current_sha != stored_sha {
            return Err(PolicyError::Conflict {
                message: "stale review: referenced rule groups changed since draft was submitted"
                    .to_owned(),
                references: Vec::new(),
            });
        }

        if let Some(exp_id) = expected_draft_id
            && exp_id != draft_id
        {
            return Err(PolicyError::Conflict {
                message: format!(
                    "stale review: expected draft '{exp_id}', current draft is '{draft_id}'"
                ),
                references: Vec::new(),
            });
        }
        if let Some(exp_sha) = expected_content_sha256
            && exp_sha != current_sha
        {
            return Err(PolicyError::Conflict {
                message: "stale review: draft content has changed since it was fetched".to_owned(),
                references: Vec::new(),
            });
        }

        if !check_separation_of_duties(&author_id, reviewer_id, false) {
            return Err(PolicyError::ReviewRequired(
                "separation of duties: draft author cannot approve their own policy change"
                    .to_owned(),
            ));
        }

        let review = PolicyReview {
            id: review_id.to_string(),
            draft_id: draft_id.clone(),
            policy_id: policy_id.to_owned(),
            reviewed_content_sha256: current_sha,
            reviewer_id: reviewer_id.to_owned(),
            decision,
            comment,
            rule_comments,
            reviewed_at_secs: now_secs,
        };
        guard
            .reviews
            .entry(draft_id.clone())
            .or_default()
            .push(review.clone());

        let draft = guard
            .drafts
            .get_mut(&draft_id)
            .ok_or_else(|| PolicyError::NotFound("draft not found".to_owned()))?;
        match decision {
            ReviewDecision::Approved => {
                if !draft.approvals.iter().any(|a| a == reviewer_id) {
                    draft.approvals.push(reviewer_id.to_owned());
                }
                if draft.approvals.len() >= required {
                    draft.status = DraftStatus::Approved;
                }
            }
            ReviewDecision::ChangesRequested => {
                draft.status = DraftStatus::ChangesRequested;
                draft.approvals.clear();
            }
            ReviewDecision::Rejected => {
                draft.status = DraftStatus::Rejected;
                draft.approvals.clear();
            }
        }
        draft.revision += 1;
        Ok((draft.clone(), review))
    }

    /// Publishes the active draft of `policy_id` into an immutable,
    /// content-addressed [`PolicyRevision`]. Captures transitive snapshots of
    /// all referenced rule groups so rollback always restores exact published
    /// rules. Enforces review approval bound to `draft.content_sha256` when
    /// `policy.require_review == true`.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_draft(
        &self,
        rev_id: Uuid7,
        tenant_id: &str,
        policy_id: &str,
        publisher_id: &str,
        reason: String,
        ticket_ref: Option<String>,
        source: String,
        now_secs: i64,
    ) -> Result<PolicyRevision, PolicyError> {
        let mut guard = self.lock();
        let policy = guard
            .policies
            .get(policy_id)
            .filter(|p| p.tenant_id == tenant_id && p.deleted_at_secs.is_none())
            .cloned()
            .ok_or_else(|| PolicyError::NotFound(format!("policy '{policy_id}' not found")))?;

        let draft_id = guard
            .drafts
            .values()
            .find(|d| {
                d.tenant_id == tenant_id
                    && d.policy_id == policy_id
                    && d.status != DraftStatus::Published
            })
            .map(|d| d.id.clone())
            .ok_or_else(|| PolicyError::NotFound("no active draft to publish".to_owned()))?;

        if let Some(existing_lock) = guard.locks.get(policy_id)
            && existing_lock.tenant_id == tenant_id
            && existing_lock.expires_at_secs > now_secs
            && existing_lock.holder_id != publisher_id
        {
            return Err(PolicyError::Locked {
                holder_id: existing_lock.holder_id.clone(),
                holder_display: existing_lock.holder_display.clone(),
                expires_at_secs: existing_lock.expires_at_secs,
            });
        }

        let draft = guard
            .drafts
            .get(&draft_id)
            .cloned()
            .ok_or_else(|| PolicyError::NotFound("draft not found".to_owned()))?;

        // Snapshot all referenced rule groups (recursively) BEFORE checking
        // review approval so the review digest covers the exact transitive
        // rule contents that will be published.
        let resolved_rule_groups = snapshot_rule_groups(
            &guard.rule_groups,
            tenant_id,
            &draft.document.rule_group_ids,
        )?;
        let content_sha256 = compute_revision_digest(&draft.document, &resolved_rule_groups);

        if policy.require_review {
            let matching_approvers: BTreeSet<String> = guard
                .reviews
                .get(&draft.id)
                .into_iter()
                .flatten()
                .filter(|r| {
                    r.decision == ReviewDecision::Approved
                        && r.reviewed_content_sha256 == content_sha256
                        && r.reviewer_id != draft.editor_id
                })
                .map(|r| r.reviewer_id.clone())
                .collect();
            if draft.status != DraftStatus::Approved
                || draft.content_sha256 != content_sha256
                || matching_approvers.len() < usize::from(policy.required_reviewers)
            {
                return Err(PolicyError::ReviewRequired(format!(
                    "policy requires {} distinct reviewer approval(s) for current draft content before publishing",
                    policy.required_reviewers
                )));
            }
        }

        // A published revision cannot be edited, so one that no computer could
        // be sent must not become one.
        let extra: Vec<PolicyRule> = resolved_rule_groups
            .values()
            .flat_map(|g| g.entries.iter().cloned())
            .collect();
        compile_managed_policy(&policy, 1, &draft.document, &extra).map_err(|e| match e {
            PolicySimServerError::Validation(m) | PolicySimServerError::NotFound(m) => {
                PolicyError::Validation(m)
            }
        })?;

        let revs = guard.revisions.entry(policy_id.to_owned()).or_default();
        let next_rev_no = revs.last().map_or(1, |r| r.revision_no + 1);
        let parent_rev_no = revs.last().map(|r| r.revision_no);

        let revision = PolicyRevision {
            id: rev_id.to_string(),
            tenant_id: tenant_id.to_owned(),
            policy_id: policy_id.to_owned(),
            revision_no: next_rev_no,
            content_sha256,
            parent_revision_no: parent_rev_no,
            rolled_back_from: None,
            document: draft.document.clone(),
            resolved_rule_groups,
            author_id: draft.editor_id.clone(),
            approvers: draft.approvals.clone(),
            published_by: publisher_id.to_owned(),
            published_at_secs: now_secs,
            reason,
            ticket_ref,
            source,
            state: RevisionState::Published,
        };
        revs.push(revision.clone());

        if let Some(d) = guard.drafts.get_mut(&draft_id) {
            d.status = DraftStatus::Published;
            d.revision += 1;
        }
        if let Some(p) = guard.policies.get_mut(policy_id) {
            p.active_revision_no = Some(next_rev_no);
            p.revision += 1;
        }
        guard.locks.remove(policy_id);
        Ok(revision)
    }

    /// Forward-only rollback (#133): publishes a brand new revision `M+1`
    /// whose content, snapshotted rule groups, and `content_sha256` match
    /// target revision `target_rev_no`.
    #[allow(clippy::too_many_arguments)]
    pub fn rollback_to_revision(
        &self,
        rev_id: Uuid7,
        tenant_id: &str,
        policy_id: &str,
        target_rev_no: i64,
        actor_id: &str,
        reason: String,
        ticket_ref: Option<String>,
        now_secs: i64,
    ) -> Result<PolicyRevision, PolicyError> {
        if reason.trim().is_empty() {
            return Err(PolicyError::Validation(
                "rollback requires a non-empty reason".to_owned(),
            ));
        }
        let mut guard = self.lock();
        if !guard
            .policies
            .get(policy_id)
            .is_some_and(|p| p.tenant_id == tenant_id && p.deleted_at_secs.is_none())
        {
            return Err(PolicyError::NotFound(format!(
                "policy '{policy_id}' not found"
            )));
        }
        let revs = guard
            .revisions
            .get_mut(policy_id)
            .ok_or_else(|| PolicyError::NotFound("policy has no revisions".to_owned()))?;
        let target = revs
            .iter()
            .find(|r| r.revision_no == target_rev_no)
            .cloned()
            .ok_or_else(|| PolicyError::NotFound(format!("revision {target_rev_no} not found")))?;
        let current_no = revs.last().map_or(0, |r| r.revision_no);
        let next_rev_no = current_no + 1;
        let new_rev = PolicyRevision {
            id: rev_id.to_string(),
            tenant_id: tenant_id.to_owned(),
            policy_id: policy_id.to_owned(),
            revision_no: next_rev_no,
            content_sha256: target.content_sha256,
            parent_revision_no: Some(current_no),
            rolled_back_from: Some(current_no),
            document: target.document,
            resolved_rule_groups: target.resolved_rule_groups,
            author_id: actor_id.to_owned(),
            approvers: Vec::new(),
            published_by: actor_id.to_owned(),
            published_at_secs: now_secs,
            reason,
            ticket_ref,
            source: "rollback".to_owned(),
            state: RevisionState::Published,
        };
        revs.push(new_rev.clone());
        if let Some(p) = guard.policies.get_mut(policy_id) {
            p.active_revision_no = Some(next_rev_no);
            p.revision += 1;
        }
        Ok(new_rev)
    }

    /// Returns one published revision of `policy_id` inside `tenant_id`.
    #[must_use]
    pub fn get_revision(
        &self,
        tenant_id: &str,
        policy_id: &str,
        revision_no: i64,
    ) -> Option<PolicyRevision> {
        let guard = self.lock();
        if !guard
            .policies
            .get(policy_id)
            .is_some_and(|p| p.tenant_id == tenant_id && p.deleted_at_secs.is_none())
        {
            return None;
        }
        guard
            .revisions
            .get(policy_id)?
            .iter()
            .find(|r| r.revision_no == revision_no)
            .cloned()
    }

    /// The policy's open (unpublished) draft, if any (#211).
    #[must_use]
    pub fn active_draft(&self, tenant_id: &str, policy_id: &str) -> Option<PolicyDraft> {
        self.lock()
            .drafts
            .values()
            .find(|d| {
                d.tenant_id == tenant_id
                    && d.policy_id == policy_id
                    && d.status != DraftStatus::Published
            })
            .cloned()
    }

    /// The active published revision of `policy_id`, if any (#211).
    #[must_use]
    pub fn active_revision(&self, tenant_id: &str, policy_id: &str) -> Option<PolicyRevision> {
        let no = self.get_policy(tenant_id, policy_id)?.active_revision_no?;
        self.get_revision(tenant_id, policy_id, no)
    }

    /// Lists all immutable revisions of `policy_id`.
    #[must_use]
    pub fn list_revisions(&self, tenant_id: &str, policy_id: &str) -> Vec<PolicyRevision> {
        let guard = self.lock();
        if !guard
            .policies
            .get(policy_id)
            .is_some_and(|p| p.tenant_id == tenant_id)
        {
            return Vec::new();
        }
        guard.revisions.get(policy_id).cloned().unwrap_or_default()
    }

    /// Computes a semantic rule-ID diff between two revision numbers of `policy_id`.
    pub fn diff_revisions(
        &self,
        tenant_id: &str,
        policy_id: &str,
        from_rev: i64,
        to_rev: i64,
    ) -> Result<PolicyDiff, PolicyError> {
        let guard = self.lock();
        if !guard
            .policies
            .get(policy_id)
            .is_some_and(|p| p.tenant_id == tenant_id)
        {
            return Err(PolicyError::NotFound(format!(
                "policy '{policy_id}' not found"
            )));
        }
        let revs = guard
            .revisions
            .get(policy_id)
            .ok_or_else(|| PolicyError::NotFound("no revisions for policy".to_owned()))?;
        let old = revs
            .iter()
            .find(|r| r.revision_no == from_rev)
            .ok_or_else(|| PolicyError::NotFound(format!("revision {from_rev} not found")))?;
        let new = revs
            .iter()
            .find(|r| r.revision_no == to_rev)
            .ok_or_else(|| PolicyError::NotFound(format!("revision {to_rev} not found")))?;
        Ok(diff_policies_with_rule_groups(
            &old.document,
            &old.resolved_rule_groups,
            &new.document,
            &new.resolved_rule_groups,
        ))
    }

    /// Soft-deletes a policy to the recycle bin.
    pub fn soft_delete_policy(
        &self,
        tenant_id: &str,
        policy_id: &str,
        now_secs: i64,
    ) -> Result<ManagedPolicy, PolicyError> {
        let mut guard = self.lock();
        let p = guard
            .policies
            .get_mut(policy_id)
            .filter(|p| p.tenant_id == tenant_id)
            .ok_or_else(|| PolicyError::NotFound(format!("policy '{policy_id}' not found")))?;
        p.deleted_at_secs = Some(now_secs);
        p.revision += 1;
        Ok(p.clone())
    }

    /// Restores a policy from the recycle bin in an **inactive** state (#133).
    pub fn restore_policy(
        &self,
        tenant_id: &str,
        policy_id: &str,
    ) -> Result<ManagedPolicy, PolicyError> {
        let mut guard = self.lock();
        let p = guard
            .policies
            .get_mut(policy_id)
            .filter(|p| p.tenant_id == tenant_id)
            .ok_or_else(|| PolicyError::NotFound(format!("policy '{policy_id}' not found")))?;
        if p.deleted_at_secs.is_none() {
            return Err(PolicyError::Validation(
                "policy is not in the recycle bin".to_owned(),
            ));
        }
        p.deleted_at_secs = None;
        p.active_revision_no = None;
        p.revision += 1;
        Ok(p.clone())
    }

    // ========================================================================
    // Reusable Rule Groups with Cycle Detection & In-Use Protection (#134)
    // ========================================================================

    /// Creates a reusable rule group, validating child references against
    /// cycles and the max nesting depth of 5.
    #[allow(clippy::too_many_arguments)]
    pub fn create_rule_group(
        &self,
        id: Uuid7,
        tenant_id: String,
        name: String,
        description: String,
        action: RuleGroupAction,
        platform: Platform,
        owner_id: String,
        built_in: bool,
        entries: Vec<PolicyRule>,
        child_group_ids: Vec<String>,
    ) -> Result<RuleGroup, PolicyError> {
        let mut guard = self.lock();
        let id_str = id.to_string();
        validate_rule_group_graph(&guard.rule_groups, &tenant_id, &id_str, &child_group_ids)?;
        let content_sha256 = canonical_sha256(&json!({
            "action": action,
            "entries": entries,
            "child_group_ids": child_group_ids,
        }));
        let rg = RuleGroup {
            id: id_str,
            tenant_id,
            name,
            description,
            action,
            platform,
            owner_id,
            built_in,
            entries,
            child_group_ids,
            content_sha256,
            group_revision_no: 1,
            revision: 1,
        };
        guard.rule_groups.insert(rg.id.clone(), rg.clone());
        Ok(rg)
    }

    /// Updates a reusable rule group, checking ownership, built-in immutability,
    /// and circular reference prevention.
    #[allow(clippy::too_many_arguments)]
    pub fn update_rule_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        actor_id: &str,
        can_manage_any: bool,
        entries: Vec<PolicyRule>,
        child_group_ids: Vec<String>,
    ) -> Result<RuleGroup, PolicyError> {
        let mut guard = self.lock();
        let existing = guard
            .rule_groups
            .get(group_id)
            .filter(|rg| rg.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| PolicyError::NotFound(format!("rule group '{group_id}' not found")))?;
        if existing.built_in {
            return Err(PolicyError::Conflict {
                message: "built-in rule groups are read-only; duplicate it to edit".to_owned(),
                references: Vec::new(),
            });
        }
        if existing.owner_id != actor_id && !can_manage_any {
            return Err(PolicyError::OwnershipDenied(
                "only the rule group owner or a holder of rule_group.manage_any may edit it"
                    .to_owned(),
            ));
        }
        validate_rule_group_graph(&guard.rule_groups, tenant_id, group_id, &child_group_ids)?;
        let content_sha256 = canonical_sha256(&json!({
            "action": existing.action,
            "entries": entries,
            "child_group_ids": child_group_ids,
        }));
        let updated = {
            let rg = guard
                .rule_groups
                .get_mut(group_id)
                .ok_or_else(|| PolicyError::NotFound("rule group not found".to_owned()))?;
            rg.entries = entries;
            rg.child_group_ids = child_group_ids;
            rg.content_sha256 = content_sha256;
            rg.group_revision_no += 1;
            rg.revision += 1;
            rg.clone()
        };

        // Invalidate any open draft in this tenant whose transitive rule-group
        // snapshot includes `group_id` (or whose resolved digest changed) so
        // unreviewed rule-group mutations cannot slip past two-person approval.
        let draft_updates: Vec<(String, String)> = guard
            .drafts
            .values()
            .filter(|d| d.tenant_id == tenant_id && d.status != DraftStatus::Published)
            .filter_map(|d| {
                let resolved =
                    snapshot_rule_groups(&guard.rule_groups, tenant_id, &d.document.rule_group_ids)
                        .ok()?;
                let new_digest = compute_revision_digest(&d.document, &resolved);
                if resolved.contains_key(group_id) || new_digest != d.content_sha256 {
                    Some((d.id.clone(), new_digest))
                } else {
                    None
                }
            })
            .collect();
        for (draft_id, new_digest) in draft_updates {
            if let Some(draft) = guard.drafts.get_mut(&draft_id) {
                draft.content_sha256 = new_digest;
                if matches!(draft.status, DraftStatus::InReview | DraftStatus::Approved) {
                    draft.status = DraftStatus::Editing;
                    draft.approvals.clear();
                    draft.submitted_at_secs = None;
                    draft.revision += 1;
                }
            }
        }

        Ok(updated)
    }

    /// Deletes a rule group; returns `409 Conflict` listing referencing policies
    /// or parent rule groups if still in use (#134).
    pub fn delete_rule_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        actor_id: &str,
        can_manage_any: bool,
    ) -> Result<(), PolicyError> {
        let mut guard = self.lock();
        let existing = guard
            .rule_groups
            .get(group_id)
            .filter(|rg| rg.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| PolicyError::NotFound(format!("rule group '{group_id}' not found")))?;
        if existing.built_in {
            return Err(PolicyError::Conflict {
                message: "built-in rule groups cannot be deleted".to_owned(),
                references: Vec::new(),
            });
        }
        if existing.owner_id != actor_id && !can_manage_any {
            return Err(PolicyError::OwnershipDenied(
                "only the owner or rule_group.manage_any may delete this rule group".to_owned(),
            ));
        }

        let mut refs = Vec::new();
        for draft in guard.drafts.values() {
            if draft.tenant_id == tenant_id
                && draft
                    .document
                    .rule_group_ids
                    .iter()
                    .any(|id| id == group_id)
                && !refs.contains(&draft.policy_id)
            {
                refs.push(draft.policy_id.clone());
            }
        }
        for (pol_id, rev_list) in &guard.revisions {
            if let Some(latest) = rev_list.last()
                && latest.tenant_id == tenant_id
                && latest
                    .document
                    .rule_group_ids
                    .iter()
                    .any(|id| id == group_id)
                && !refs.contains(pol_id)
            {
                refs.push(pol_id.clone());
            }
        }
        for other in guard.rule_groups.values() {
            if other.tenant_id == tenant_id
                && other.id != group_id
                && other.child_group_ids.iter().any(|id| id == group_id)
            {
                refs.push(format!("rule_group:{}", other.id));
            }
        }
        if !refs.is_empty() {
            return Err(PolicyError::Conflict {
                message: "rule group is still referenced and cannot be deleted".to_owned(),
                references: refs,
            });
        }
        guard.rule_groups.remove(group_id);
        Ok(())
    }

    /// Lists all rule groups in `tenant_id`.
    #[must_use]
    pub fn list_rule_groups(&self, tenant_id: &str) -> Vec<RuleGroup> {
        self.lock()
            .rule_groups
            .values()
            .filter(|rg| rg.tenant_id == tenant_id)
            .cloned()
            .collect()
    }
}

fn snapshot_rule_groups(
    all: &BTreeMap<String, RuleGroup>,
    tenant_id: &str,
    root_ids: &[String],
) -> Result<BTreeMap<String, RuleGroupSnapshot>, PolicyError> {
    let mut out = BTreeMap::new();
    let mut stack: Vec<String> = root_ids.to_vec();
    while let Some(id) = stack.pop() {
        if out.contains_key(&id) {
            continue;
        }
        let rg = all
            .get(&id)
            .filter(|g| g.tenant_id == tenant_id)
            .ok_or_else(|| PolicyError::NotFound(format!("rule group '{id}' not found")))?;
        for cid in &rg.child_group_ids {
            if !out.contains_key(cid) {
                stack.push(cid.clone());
            }
        }
        out.insert(
            id,
            RuleGroupSnapshot {
                id: rg.id.clone(),
                name: rg.name.clone(),
                action: rg.action,
                group_revision_no: rg.group_revision_no,
                content_sha256: rg.content_sha256.clone(),
                entries: rg.entries.clone(),
                child_group_ids: rg.child_group_ids.clone(),
            },
        );
    }
    Ok(out)
}

fn compute_revision_digest(
    doc: &PolicyDocument,
    resolved_rule_groups: &BTreeMap<String, RuleGroupSnapshot>,
) -> String {
    if resolved_rule_groups.is_empty() {
        doc.content_sha256()
    } else {
        canonical_sha256(&json!({
            "document": doc,
            "resolved_rule_groups": resolved_rule_groups,
        }))
    }
}

/// Validates that adding `proposed_children` to `node_id` creates no cycle
/// (returning the full cycle path `A -> B -> A` on violation) and respects
/// [`MAX_RULE_GROUP_DEPTH`] across all ancestor chains reaching `node_id`.
///
/// Runs in `O(V + E)` using 3-color cycle detection and memoized DAG depth
/// calculation so dense diamond DAGs cannot cause exponential backtracking.
fn validate_rule_group_graph(
    all: &BTreeMap<String, RuleGroup>,
    tenant_id: &str,
    node_id: &str,
    proposed_children: &[String],
) -> Result<(), PolicyError> {
    for cid in proposed_children {
        if cid == node_id {
            return Err(PolicyError::Validation(format!(
                "circular rule group reference detected: {node_id} -> {node_id}"
            )));
        }
        if !all.get(cid).is_some_and(|rg| rg.tenant_id == tenant_id) {
            return Err(PolicyError::NotFound(format!(
                "child rule group '{cid}' not found"
            )));
        }
    }

    // Build tenant-scoped adjacency lists in O(V + E) with `proposed_children`
    // substituted for `node_id`.
    let mut children_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut parents_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for rg in all.values().filter(|rg| rg.tenant_id == tenant_id) {
        if rg.id == node_id {
            continue;
        }
        let ch: Vec<&str> = rg.child_group_ids.iter().map(String::as_str).collect();
        for &c in &ch {
            parents_map.entry(c).or_default().push(rg.id.as_str());
        }
        children_map.insert(rg.id.as_str(), ch);
    }
    let proposed: Vec<&str> = proposed_children.iter().map(String::as_str).collect();
    children_map.insert(node_id, proposed.clone());

    // 1. O(V + E) 3-color DFS cycle detection starting from `node_id`.
    //    Colors: 0 = unvisited, 1 = visiting (on stack), 2 = done.
    fn detect_cycle<'a>(
        u: &'a str,
        children_map: &BTreeMap<&'a str, Vec<&'a str>>,
        color: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
    ) -> Result<(), PolicyError> {
        color.insert(u, 1);
        stack.push(u);
        if let Some(children) = children_map.get(u) {
            for &v in children {
                match color.get(v).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|&n| n == v).unwrap_or(0);
                        let mut cycle: Vec<&str> = stack[start..].to_vec();
                        cycle.push(v);
                        return Err(PolicyError::Validation(format!(
                            "circular rule group reference detected: {}",
                            cycle.join(" -> ")
                        )));
                    }
                    0 => detect_cycle(v, children_map, color, stack)?,
                    _ => {}
                }
            }
        }
        stack.pop();
        color.insert(u, 2);
        Ok(())
    }

    let mut color = BTreeMap::new();
    let mut stack = Vec::new();
    detect_cycle(node_id, &children_map, &mut color, &mut stack)?;

    // 2. O(V + E) memoized maximum ancestor edge count above `node_id` (0 if root).
    fn max_ancestor_depth<'a>(
        u: &'a str,
        parents_map: &BTreeMap<&'a str, Vec<&'a str>>,
        memo: &mut BTreeMap<&'a str, usize>,
        visiting: &mut BTreeSet<&'a str>,
    ) -> usize {
        if let Some(&cached) = memo.get(u) {
            return cached;
        }
        if !visiting.insert(u) {
            return 0;
        }
        let mut best = 0usize;
        if let Some(parents) = parents_map.get(u) {
            for &p in parents {
                let d = 1 + max_ancestor_depth(p, parents_map, memo, visiting);
                best = best.max(d);
            }
        }
        visiting.remove(u);
        memo.insert(u, best);
        best
    }

    let mut ancestor_memo = BTreeMap::new();
    let mut ancestor_visiting = BTreeSet::new();
    let ancestor_depth = max_ancestor_depth(
        node_id,
        &parents_map,
        &mut ancestor_memo,
        &mut ancestor_visiting,
    );

    // 3. O(V + E) memoized maximum descendant node count (leaf = 1).
    fn max_descendant_nodes<'a>(
        u: &'a str,
        children_map: &BTreeMap<&'a str, Vec<&'a str>>,
        memo: &mut BTreeMap<&'a str, usize>,
    ) -> usize {
        if let Some(&cached) = memo.get(u) {
            return cached;
        }
        let mut best_child = 0usize;
        if let Some(children) = children_map.get(u) {
            for &c in children {
                best_child = best_child.max(max_descendant_nodes(c, children_map, memo));
            }
        }
        let nodes = 1 + best_child;
        memo.insert(u, nodes);
        nodes
    }

    let mut desc_memo = BTreeMap::new();
    for &cid in &proposed {
        let desc_nodes = max_descendant_nodes(cid, &children_map, &mut desc_memo);
        if ancestor_depth + 1 + desc_nodes > MAX_RULE_GROUP_DEPTH {
            return Err(PolicyError::Validation(format!(
                "rule group nesting exceeds maximum depth of {MAX_RULE_GROUP_DEPTH}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_uuid(n: u8) -> Uuid7 {
        let mut bytes = [n; 16];
        bytes[6] = 0x70 | (n & 0x0f);
        bytes[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(bytes).unwrap()
    }

    fn rule(id: &str, action: &str, val: &str) -> PolicyRule {
        PolicyRule {
            id: id.to_owned(),
            name: format!("Rule {id}"),
            rule_type: "path".to_owned(),
            action: action.to_owned(),
            match_value: val.to_owned(),
            enabled: true,
            owner: "alice".to_owned(),
            justification: "test".to_owned(),
            ticket_ref: None,
            review_by: None,
            tags: vec![],
        }
    }

    #[test]
    fn a_document_in_another_format_is_refused_not_emptied() {
        // The policy file format keeps its rules in `rule_sets`.
        let file = json!({ "mode": "audit", "rule_sets": [{ "rules": [] }] });
        assert!(serde_json::from_value::<PolicyDocument>(file).is_err());
        let misspelt = json!({ "rules": [{
            "id": "r1", "name": "Tool", "rule_type": "path", "action": "allow",
            "match_value": "C:\\Tools\\*", "enable": false,
        }] });
        assert!(serde_json::from_value::<PolicyDocument>(misspelt).is_err());
    }

    #[test]
    fn checkout_lock_two_person_review_diff_and_forward_rollback() {
        let store = PolicyStore::default();
        let pol = store
            .create_policy(
                test_uuid(1),
                "t1".to_owned(),
                "Workstations".to_owned(),
                "Base policy".to_owned(),
                Platform::Windows,
                PolicyScopeLevel::Group,
                None,
                OverridePermission::None,
                true,
                1,
            )
            .unwrap();

        // Alice acquires lock; Bob is blocked.
        store
            .acquire_lock("t1", &pol.id, "alice", "Alice", 1000, DEFAULT_LOCK_TTL_SECS)
            .unwrap();
        assert!(matches!(
            store.acquire_lock("t1", &pol.id, "bob", "Bob", 1010, DEFAULT_LOCK_TTL_SECS),
            Err(PolicyError::Locked { .. })
        ));

        // Alice saves draft rev 1 and submits.
        let doc1 = PolicyDocument {
            mode: EnforcementMode::Enforce,
            self_approval_enabled: false,
            rules: vec![rule("r1", "allow", r"C:\Program Files\App\app.exe")],
            rule_group_ids: vec![],
            settings: BTreeMap::new(),
        };
        store
            .upsert_draft(
                test_uuid(2),
                "t1",
                &pol.id,
                "alice",
                doc1.clone(),
                false,
                1020,
            )
            .unwrap();
        store.submit_draft_for_review("t1", &pol.id, 1025).unwrap();

        // Alice cannot approve her own draft (separation of duties).
        assert!(matches!(
            store.review_draft(
                test_uuid(3),
                "t1",
                &pol.id,
                "alice",
                ReviewDecision::Approved,
                "self".to_owned(),
                BTreeMap::new(),
                1030,
            ),
            Err(PolicyError::ReviewRequired(_))
        ));

        // Unapproved draft cannot publish.
        assert!(matches!(
            store.publish_draft(
                test_uuid(4),
                "t1",
                &pol.id,
                "alice",
                "init".to_owned(),
                None,
                "api".to_owned(),
                1035,
            ),
            Err(PolicyError::ReviewRequired(_))
        ));

        // Bob approves -> publish succeeds.
        store
            .review_draft(
                test_uuid(5),
                "t1",
                &pol.id,
                "bob",
                ReviewDecision::Approved,
                "LGTM".to_owned(),
                BTreeMap::new(),
                1040,
            )
            .unwrap();
        let rev1 = store
            .publish_draft(
                test_uuid(6),
                "t1",
                &pol.id,
                "alice",
                "initial baseline".to_owned(),
                Some("CHG-1".to_owned()),
                "api".to_owned(),
                1050,
            )
            .unwrap();
        assert_eq!(rev1.revision_no, 1);

        // Draft rev 2 weakens mode to audit and adds wildcard allow.
        let doc2 = PolicyDocument {
            mode: EnforcementMode::Audit,
            self_approval_enabled: true,
            rules: vec![
                rule("r2", "allow", r"C:\Users\*\*"),
                rule("r1", "allow", r"C:\Program Files\App\app.exe"),
            ],
            rule_group_ids: vec![],
            settings: BTreeMap::new(),
        };
        store
            .upsert_draft(test_uuid(7), "t1", &pol.id, "alice", doc2, false, 1060)
            .unwrap();
        store.submit_draft_for_review("t1", &pol.id, 1065).unwrap();
        store
            .review_draft(
                test_uuid(8),
                "t1",
                &pol.id,
                "bob",
                ReviewDecision::Approved,
                "ok".to_owned(),
                BTreeMap::new(),
                1070,
            )
            .unwrap();
        let rev2 = store
            .publish_draft(
                test_uuid(9),
                "t1",
                &pol.id,
                "alice",
                "broaden".to_owned(),
                None,
                "api".to_owned(),
                1080,
            )
            .unwrap();
        assert_eq!(rev2.revision_no, 2);

        let diff = store.diff_revisions("t1", &pol.id, 1, 2).unwrap();
        assert_eq!(diff.added_rules.len(), 1);
        assert_eq!(diff.reordered_rules.len(), 1);
        assert!(diff.risk_highlights.len() >= 2);
        let md = render_diff_markdown(&diff);
        assert!(md.contains("Risk Highlights"));
        assert!(md.contains("Added Rules"));

        // Forward-only rollback to rev 1 creates rev 3 with identical content_sha256.
        let rev3 = store
            .rollback_to_revision(
                test_uuid(10),
                "t1",
                &pol.id,
                1,
                "bob",
                "revert unsafe mode".to_owned(),
                Some("INC-9".to_owned()),
                1090,
            )
            .unwrap();
        assert_eq!(rev3.revision_no, 3);
        assert_eq!(rev3.content_sha256, rev1.content_sha256);
        assert_eq!(rev3.rolled_back_from, Some(2));
        assert_eq!(rev3.source, "rollback");
    }

    #[test]
    fn rule_group_cycle_detection_and_in_use_guard() {
        let store = PolicyStore::default();
        let a = store
            .create_rule_group(
                test_uuid(20),
                "t1".to_owned(),
                "Group A".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Any,
                "alice".to_owned(),
                false,
                vec![],
                vec![],
            )
            .unwrap();
        let b = store
            .create_rule_group(
                test_uuid(21),
                "t1".to_owned(),
                "Group B".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Any,
                "alice".to_owned(),
                false,
                vec![],
                vec![a.id.clone()],
            )
            .unwrap();

        // Adding B as child of A creates cycle A -> B -> A and must fail.
        let err = store
            .update_rule_group("t1", &a.id, "alice", false, vec![], vec![b.id.clone()])
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("circular") && msg.contains("->"), "{msg}");

        // Deleting A while B references it returns Conflict listing B.
        let del_err = store
            .delete_rule_group("t1", &a.id, "alice", false)
            .unwrap_err();
        assert!(
            matches!(del_err, PolicyError::Conflict { ref references, .. } if !references.is_empty())
        );
    }

    #[test]
    fn semantic_diff_settings_rule_type_rollback_rule_group_snapshot_and_restore_guard() {
        let store = PolicyStore::default();
        // 1. Live policy cannot be restored from recycle bin.
        let pol = store
            .create_policy(
                test_uuid(30),
                "t1".to_owned(),
                "Workstations".to_owned(),
                String::new(),
                Platform::Windows,
                PolicyScopeLevel::Group,
                None,
                OverridePermission::Full,
                false,
                1,
            )
            .unwrap();
        assert!(matches!(
            store.restore_policy("t1", &pol.id),
            Err(PolicyError::Validation(_))
        ));

        // 2. Semantic diff detects rule_type and PolicyDocument.settings changes.
        let mut r1_v1 = rule("r1", "allow", "C:\\App\\tool.exe");
        r1_v1.rule_type = "path".to_owned();
        let mut r1_v2 = rule("r1", "allow", "C:\\App\\tool.exe");
        r1_v2.rule_type = "publisher".to_owned();
        let doc1 = PolicyDocument {
            mode: EnforcementMode::Audit,
            self_approval_enabled: false,
            rules: vec![r1_v1],
            rule_group_ids: vec![],
            settings: BTreeMap::from([("mode_hint".to_owned(), serde_json::json!("audit"))]),
        };
        let doc2 = PolicyDocument {
            mode: EnforcementMode::Audit,
            self_approval_enabled: false,
            rules: vec![r1_v2],
            rule_group_ids: vec![],
            settings: BTreeMap::from([("mode_hint".to_owned(), serde_json::json!("enforce"))]),
        };
        let diff = diff_policies(&doc1, &doc2);
        assert!(
            diff.modified_rules
                .iter()
                .any(|m| m.rule_id == "r1" && m.changes.iter().any(|c| c.field == "rule_type"))
        );
        assert!(
            diff.setting_changes
                .iter()
                .any(|c| c.field == "settings.mode_hint")
        );

        // 3. Rollback preserves snapshotted rule-group content even after live edit.
        let rg = store
            .create_rule_group(
                test_uuid(31),
                "t1".to_owned(),
                "Tools".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Windows,
                "alice".to_owned(),
                false,
                vec![rule("rg-r1", "allow", "C:\\Old\\a.exe")],
                vec![],
            )
            .unwrap();
        let doc_rg = PolicyDocument {
            mode: EnforcementMode::Audit,
            self_approval_enabled: false,
            rules: vec![],
            rule_group_ids: vec![rg.id.clone()],
            settings: BTreeMap::new(),
        };
        store
            .upsert_draft(test_uuid(32), "t1", &pol.id, "alice", doc_rg, false, 1000)
            .unwrap();
        let rev1 = store
            .publish_draft(
                test_uuid(33),
                "t1",
                &pol.id,
                "alice",
                "v1".to_owned(),
                None,
                "api".to_owned(),
                1010,
            )
            .unwrap();
        // Edit live rule group AFTER rev1 was published.
        store
            .update_rule_group(
                "t1",
                &rg.id,
                "alice",
                false,
                vec![rule("rg-r1", "allow", "C:\\New\\b.exe")],
                vec![],
            )
            .unwrap();
        // Rollback to rev1 preserves the EXACT snapshotted rule-group content and digest!
        let rev2 = store
            .rollback_to_revision(
                test_uuid(34),
                "t1",
                &pol.id,
                1,
                "alice",
                "rollback".to_owned(),
                None,
                1020,
            )
            .unwrap();
        assert_eq!(rev2.content_sha256, rev1.content_sha256);
        assert_eq!(
            rev2.resolved_rule_groups[&rg.id].entries[0].match_value,
            "C:\\Old\\a.exe"
        );

        // 4. Ancestor depth check prevents exceeding MAX_RULE_GROUP_DEPTH from the top.
        let mut chain: Vec<String> = Vec::new();
        for i in 0..=MAX_RULE_GROUP_DEPTH {
            let child = if i == 0 {
                vec![]
            } else {
                vec![chain[i - 1].clone()]
            };
            let res = store.create_rule_group(
                test_uuid(40 + u8::try_from(i).unwrap()),
                "t1".to_owned(),
                format!("Depth-{i}"),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Any,
                "alice".to_owned(),
                false,
                vec![],
                child,
            );
            if i < MAX_RULE_GROUP_DEPTH {
                chain.push(res.unwrap().id);
            } else {
                assert!(matches!(res, Err(PolicyError::Validation(_))));
            }
        }
    }

    #[test]
    fn diff_revisions_compares_stored_rule_group_snapshots_for_json_and_markdown() {
        let store = PolicyStore::default();
        let pol = store
            .create_policy(
                test_uuid(60),
                "t1".to_owned(),
                "SnapshotDiff".to_owned(),
                String::new(),
                Platform::Windows,
                PolicyScopeLevel::Group,
                None,
                OverridePermission::Full,
                false,
                1,
            )
            .unwrap();
        let rg_child = store
            .create_rule_group(
                test_uuid(61),
                "t1".to_owned(),
                "ChildTools".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Windows,
                "alice".to_owned(),
                false,
                vec![rule("child-r1", "allow", r"C:\Child\tool.exe")],
                vec![],
            )
            .unwrap();
        let rg_parent = store
            .create_rule_group(
                test_uuid(62),
                "t1".to_owned(),
                "ParentTools".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Windows,
                "alice".to_owned(),
                false,
                vec![rule("parent-r1", "allow", r"C:\Parent\v1.exe")],
                vec![],
            )
            .unwrap();

        let doc = PolicyDocument {
            mode: EnforcementMode::Audit,
            self_approval_enabled: false,
            rules: vec![],
            rule_group_ids: vec![rg_parent.id.clone()],
            settings: BTreeMap::new(),
        };

        // Publish revision 1 referencing rg_parent (v1, no children).
        store
            .upsert_draft(
                test_uuid(63),
                "t1",
                &pol.id,
                "alice",
                doc.clone(),
                false,
                1000,
            )
            .unwrap();
        store
            .publish_draft(
                test_uuid(64),
                "t1",
                &pol.id,
                "alice",
                "rev1".to_owned(),
                None,
                "api".to_owned(),
                1010,
            )
            .unwrap();

        // Update rg_parent live (modify its entry AND attach rg_child) while keeping
        // the PolicyDocument itself completely unchanged, then publish revision 2.
        store
            .update_rule_group(
                "t1",
                &rg_parent.id,
                "alice",
                false,
                vec![rule("parent-r1", "allow", r"C:\Parent\v2.exe")],
                vec![rg_child.id.clone()],
            )
            .unwrap();
        store
            .upsert_draft(
                test_uuid(65),
                "t1",
                &pol.id,
                "alice",
                doc.clone(),
                false,
                1020,
            )
            .unwrap();
        store
            .publish_draft(
                test_uuid(66),
                "t1",
                &pol.id,
                "alice",
                "rev2".to_owned(),
                None,
                "api".to_owned(),
                1030,
            )
            .unwrap();

        // Mutate rg_parent AGAIN live (v3, detach child) and publish rev 3, plus mutate live to v4
        // WITHOUT publishing to prove diff_revisions never consults live rule groups.
        store
            .update_rule_group(
                "t1",
                &rg_parent.id,
                "alice",
                false,
                vec![rule("parent-r1", "allow", r"C:\Parent\v3.exe")],
                vec![],
            )
            .unwrap();
        store
            .upsert_draft(test_uuid(67), "t1", &pol.id, "alice", doc, false, 1040)
            .unwrap();
        store
            .publish_draft(
                test_uuid(68),
                "t1",
                &pol.id,
                "alice",
                "rev3".to_owned(),
                None,
                "api".to_owned(),
                1050,
            )
            .unwrap();
        store
            .update_rule_group(
                "t1",
                &rg_parent.id,
                "alice",
                false,
                vec![rule("parent-r1", "allow", r"C:\Parent\v4-unpublished.exe")],
                vec![],
            )
            .unwrap();

        // Diff 1 -> 2 must show rg_parent Modified (v1 -> v2) and rg_child Added,
        // and MUST NOT mention v3 or v4-unpublished!
        let d12 = store.diff_revisions("t1", &pol.id, 1, 2).unwrap();
        assert_eq!(d12.rule_group_changes.len(), 2);
        let parent_diff = d12
            .rule_group_changes
            .iter()
            .find(|c| c.rule_group_id == rg_parent.id)
            .expect("rg_parent diff missing");
        assert_eq!(parent_diff.kind, RuleGroupDiffKind::Modified);
        assert!(parent_diff.changes.iter().any(|c| c.field == "entries"));
        assert!(
            parent_diff
                .changes
                .iter()
                .any(|c| c.field == "child_group_ids")
        );
        let child_added = d12
            .rule_group_changes
            .iter()
            .find(|c| c.rule_group_id == rg_child.id)
            .expect("rg_child added diff missing");
        assert_eq!(child_added.kind, RuleGroupDiffKind::Added);

        let md12 = render_diff_markdown(&d12);
        assert!(md12.contains("### Rule Group Changes"), "{md12}");
        assert!(md12.contains("ParentTools"), "{md12}");
        assert!(md12.contains("ChildTools"), "{md12}");
        assert!(md12.contains("v2.exe"), "{md12}");
        assert!(!md12.contains("v4-unpublished.exe"), "{md12}");

        // Diff 2 -> 3 must show rg_child Removed and rg_parent Modified (v2 -> v3).
        let d23 = store.diff_revisions("t1", &pol.id, 2, 3).unwrap();
        let child_removed = d23
            .rule_group_changes
            .iter()
            .find(|c| c.rule_group_id == rg_child.id)
            .expect("rg_child removed diff missing");
        assert_eq!(child_removed.kind, RuleGroupDiffKind::Removed);
        let md23 = render_diff_markdown(&d23);
        assert!(md23.contains("- `-`"), "{md23}");
        assert!(!md23.contains("v4-unpublished.exe"), "{md23}");
    }

    #[test]
    fn mutating_referenced_rule_group_invalidates_approved_draft_and_blocks_publish() {
        let store = PolicyStore::default();
        let pol = store
            .create_policy(
                test_uuid(70),
                "t1".to_owned(),
                "ReviewedPolicy".to_owned(),
                String::new(),
                Platform::Windows,
                PolicyScopeLevel::Group,
                None,
                OverridePermission::None,
                true,
                1,
            )
            .unwrap();
        let rg_child = store
            .create_rule_group(
                test_uuid(71),
                "t1".to_owned(),
                "ChildGroup".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Windows,
                "alice".to_owned(),
                false,
                vec![rule("c1", "allow", r"C:\Signed\good.exe")],
                vec![],
            )
            .unwrap();
        let rg_parent = store
            .create_rule_group(
                test_uuid(72),
                "t1".to_owned(),
                "ParentGroup".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Windows,
                "alice".to_owned(),
                false,
                vec![],
                vec![rg_child.id.clone()],
            )
            .unwrap();
        let doc = PolicyDocument {
            mode: EnforcementMode::Enforce,
            self_approval_enabled: false,
            rules: vec![],
            rule_group_ids: vec![rg_parent.id.clone()],
            settings: BTreeMap::new(),
        };
        let draft = store
            .upsert_draft(test_uuid(73), "t1", &pol.id, "alice", doc, false, 1000)
            .unwrap();
        let submitted = store.submit_draft_for_review("t1", &pol.id, 1010).unwrap();
        assert_eq!(submitted.content_sha256, draft.content_sha256);
        let (approved, _) = store
            .review_draft(
                test_uuid(74),
                "t1",
                &pol.id,
                "bob",
                ReviewDecision::Approved,
                "looks good".to_owned(),
                BTreeMap::new(),
                1020,
            )
            .unwrap();
        assert_eq!(approved.status, DraftStatus::Approved);

        // Mutating the transitively referenced child rule group must invalidate
        // the Approved draft and prevent publishing unreviewed rules.
        store
            .update_rule_group(
                "t1",
                &rg_child.id,
                "alice",
                false,
                vec![
                    rule("c1", "allow", r"C:\Signed\good.exe"),
                    rule("c2", "allow", r"C:\Temp\evil.exe"),
                ],
                vec![],
            )
            .unwrap();
        let invalidated = store.active_draft("t1", &pol.id).unwrap();
        assert_eq!(invalidated.status, DraftStatus::Editing);
        assert!(invalidated.approvals.is_empty());
        assert_ne!(invalidated.content_sha256, approved.content_sha256);
        assert!(matches!(
            store.publish_draft(
                test_uuid(75),
                "t1",
                &pol.id,
                "alice",
                "sneak unreviewed".to_owned(),
                None,
                "api".to_owned(),
                1030,
            ),
            Err(PolicyError::ReviewRequired(_))
        ));

        // Re-submitting and obtaining a fresh approval on the new digest succeeds.
        store.submit_draft_for_review("t1", &pol.id, 1040).unwrap();
        store
            .review_draft(
                test_uuid(76),
                "t1",
                &pol.id,
                "bob",
                ReviewDecision::Approved,
                "reviewed c2".to_owned(),
                BTreeMap::new(),
                1050,
            )
            .unwrap();
        let rev = store
            .publish_draft(
                test_uuid(77),
                "t1",
                &pol.id,
                "alice",
                "approved publish".to_owned(),
                None,
                "api".to_owned(),
                1060,
            )
            .unwrap();
        assert_eq!(rev.revision_no, 1);
    }

    #[test]
    fn dense_diamond_dag_validates_in_linear_time_and_enforces_depth_and_cycles() {
        let store = PolicyStore::default();
        // Build 4 layers of 16 nodes each, with complete bipartite links between
        // adjacent layers (16^3 = 4096 paths per layer-4 node, 16^4 = 65536 from root).
        let mut layers: Vec<Vec<String>> = Vec::new();
        let mut seq = 1u16;
        for layer in 0..4 {
            let children = if layer == 0 {
                Vec::new()
            } else {
                layers[layer - 1].clone()
            };
            let mut ids = Vec::new();
            for i in 0..16 {
                let mut bytes = [0u8; 16];
                bytes[0..2].copy_from_slice(&seq.to_be_bytes());
                bytes[6] = 0x70;
                bytes[8] = 0x80;
                let id = Uuid7::from_bytes(bytes).unwrap();
                seq += 1;
                let rg = store
                    .create_rule_group(
                        id,
                        "t1".to_owned(),
                        format!("L{layer}-N{i}"),
                        String::new(),
                        RuleGroupAction::Allow,
                        Platform::Any,
                        "alice".to_owned(),
                        false,
                        vec![],
                        children.clone(),
                    )
                    .unwrap();
                ids.push(rg.id);
            }
            layers.push(ids);
        }

        // Layer 5 root connecting to all 16 layer-4 nodes reaches MAX_RULE_GROUP_DEPTH (5)
        // and must validate cleanly in O(V + E).
        let root_id =
            Uuid7::from_bytes([0xff, 0x01, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1])
                .unwrap();
        let root = store
            .create_rule_group(
                root_id,
                "t1".to_owned(),
                "Root".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Any,
                "alice".to_owned(),
                false,
                vec![],
                layers[3].clone(),
            )
            .unwrap();

        // Layer 6 above root must fail depth check.
        let too_deep_id =
            Uuid7::from_bytes([0xff, 0x02, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 2])
                .unwrap();
        assert!(matches!(
            store.create_rule_group(
                too_deep_id,
                "t1".to_owned(),
                "TooDeep".to_owned(),
                String::new(),
                RuleGroupAction::Allow,
                Platform::Any,
                "alice".to_owned(),
                false,
                vec![],
                vec![root.id.clone()],
            ),
            Err(PolicyError::Validation(_))
        ));

        // Back-edge from layer 0 to root must be rejected as circular.
        let err = store
            .update_rule_group("t1", &layers[0][0], "alice", false, vec![], vec![root.id])
            .unwrap_err();
        assert!(err.to_string().contains("circular"), "{err}");
    }

    #[test]
    fn submit_and_publish_enforce_active_checkout_lock_ownership() {
        let store = PolicyStore::default();
        let pol = store
            .create_policy(
                test_uuid(80),
                "t1".to_owned(),
                "LockedPolicy".to_owned(),
                String::new(),
                Platform::Windows,
                PolicyScopeLevel::Group,
                None,
                OverridePermission::None,
                false,
                1,
            )
            .unwrap();
        let doc = PolicyDocument {
            mode: EnforcementMode::Enforce,
            self_approval_enabled: false,
            rules: vec![rule("r1", "allow", r"C:\App\tool.exe")],
            rule_group_ids: vec![],
            settings: BTreeMap::new(),
        };
        store
            .upsert_draft(test_uuid(81), "t1", &pol.id, "alice", doc, false, 1000)
            .unwrap();
        // Bob checks out the policy lock.
        store
            .acquire_lock("t1", &pol.id, "bob", "Bob", 1005, DEFAULT_LOCK_TTL_SECS)
            .unwrap();

        // Alice cannot submit or publish while Bob holds an active lock.
        assert!(matches!(
            store.submit_draft_for_review("t1", &pol.id, 1010),
            Err(PolicyError::Locked { ref holder_id, .. }) if holder_id == "bob"
        ));
        assert!(matches!(
            store.submit_draft_for_review_by("t1", &pol.id, "alice", 1010),
            Err(PolicyError::Locked { ref holder_id, .. }) if holder_id == "bob"
        ));
        assert!(matches!(
            store.publish_draft(
                test_uuid(82),
                "t1",
                &pol.id,
                "alice",
                "blocked".to_owned(),
                None,
                "api".to_owned(),
                1010,
            ),
            Err(PolicyError::Locked { ref holder_id, .. }) if holder_id == "bob"
        ));

        // Lock holder Bob can submit and publish cleanly.
        store
            .submit_draft_for_review_by("t1", &pol.id, "bob", 1015)
            .unwrap();
        let rev = store
            .publish_draft(
                test_uuid(83),
                "t1",
                &pol.id,
                "bob",
                "owner publish".to_owned(),
                None,
                "api".to_owned(),
                1020,
            )
            .unwrap();
        assert_eq!(rev.revision_no, 1);
    }
}
