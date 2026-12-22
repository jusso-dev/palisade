//! Server-side policy static linting, published-version lint summary store
//! (for E17 compliance evidence), and audited lint overrides (#191).

#![forbid(unsafe_code)]

pub mod routes;
#[cfg(test)]
mod tests;

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::BTreeMap;
use std::sync::PoisonError;

use palisade_core::{Mode, ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, Uuid7};
use palisade_policy::model::{
    Action, Criterion, Date, Effects, EnforcementOverride, Field, Match, Metadata, ModeOptions,
    OnExpire, Operator, Os, Policy, PolicyDocument as CanonicalPolicyDocument, PolicySettings,
    PrecedenceModel, PrecedenceOptions, Rule, RuleMetadata, RuleSet, RuleSetKind, Timestamp,
    UnknownPolicy,
};
use palisade_policy::static_lint::{
    FleetSnapshot, LintConfig, LintContext, LintReport, LintSummary, ProfileId, lint_policy,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::mgmt::groups::EnforcementMode;
use crate::mgmt::policy_lifecycle::{
    ManagedPolicy, PolicyDocument as ManagedPolicyDocument, PolicyRevision, PolicyRule,
};

/// Minimum character length for a mandatory lint override reason.
pub const MIN_OVERRIDE_REASON_LEN: usize = 5;

/// Maximum character length for a mandatory lint override reason.
pub const MAX_OVERRIDE_REASON_LEN: usize = 2048;

/// Summarised suppression entry stored alongside published policy lint evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoredSuppression {
    /// Suppressed lint ID (`PALxxxx`).
    pub lint_id: String,
    /// Mandatory suppression justification.
    pub reason: String,
    /// Optional expiry date (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

/// Audited override allowing a policy with lint errors to be published (#191).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintOverrideRecord {
    /// Unique override identifier (UUIDv7).
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Policy ID this override applies to.
    pub policy_id: String,
    /// Target revision number (`0` for current draft).
    pub revision_no: i64,
    /// Principal ID of the approving administrator (`policy.approve_change`).
    pub approved_by: String,
    /// Mandatory audited justification reason.
    pub reason: String,
    /// Specific lint IDs acknowledged by the override (empty means all active errors).
    #[serde(default)]
    pub overridden_lint_ids: Vec<String>,
    /// Unix epoch seconds when the override was recorded.
    pub created_at_secs: i64,
}

/// Stored lint summary for one published (or inspected) policy version, exported
/// into E17 compliance evidence packs (#191).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoredLintSummary {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Policy ID.
    pub policy_id: String,
    /// Policy revision number (`0` for draft inspection).
    pub revision_no: i64,
    /// Profile used to produce this summary.
    pub profile: String,
    /// Aggregate severity and suppression counts.
    pub summary: LintSummary,
    /// Distinct active error lint IDs.
    #[serde(default)]
    pub error_ids: Vec<String>,
    /// Distinct active warning lint IDs.
    #[serde(default)]
    pub warning_ids: Vec<String>,
    /// Inline suppressions present on this version.
    #[serde(default)]
    pub suppressions: Vec<StoredSuppression>,
    /// Whether active error-level diagnostics would block publish absent an override.
    pub publish_blocked: bool,
    /// Unix epoch seconds when lint analysis ran.
    pub linted_at_secs: i64,
    /// Most recent audited lint override covering this policy/revision, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_record: Option<LintOverrideRecord>,
}

/// Thread-safe in-memory store for policy lint summaries and audited overrides (#191).
#[derive(Debug, Default)]
pub struct PolicyLintStore {
    inner: Tracked<StoreInner>,
}

#[derive(Debug, Default)]
struct StoreInner {
    /// `(tenant_id, policy_id, revision_no) -> StoredLintSummary`
    by_revision: BTreeMap<(String, String, i64), StoredLintSummary>,
    /// `(tenant_id, policy_id) -> latest revision_no`
    latest_rev: BTreeMap<(String, String), i64>,
    /// `(tenant_id, policy_id) -> Vec<LintOverrideRecord>`
    overrides: BTreeMap<(String, String), Vec<LintOverrideRecord>>,
}

impl PolicyLintStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(
                self.inner,
                "lint_summary",
                by_revision,
                |(tenant, _, _), _| Some(tenant.clone())
            )
            .readable(),
            part!(
                self.inner,
                "lint_latest",
                latest_rev,
                |(tenant, _), _| Some(tenant.clone())
            )
            .readable(),
            part!(self.inner, "lint_override", overrides, |(tenant, _), _| {
                Some(tenant.clone())
            })
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, StoreInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores a [`StoredLintSummary`] derived from `report` for `(tenant_id, policy_id, revision_no)`.
    pub fn record_report(
        &self,
        tenant_id: &str,
        policy_id: &str,
        revision_no: i64,
        report: &LintReport,
        linted_at_secs: i64,
    ) -> StoredLintSummary {
        let mut error_ids: Vec<String> = report
            .diagnostics
            .iter()
            .filter(|d| d.severity == palisade_policy::static_lint::LintSeverity::Error)
            .map(|d| d.id.clone())
            .collect();
        error_ids.sort();
        error_ids.dedup();

        let mut warning_ids: Vec<String> = report
            .diagnostics
            .iter()
            .filter(|d| d.severity == palisade_policy::static_lint::LintSeverity::Warning)
            .map(|d| d.id.clone())
            .collect();
        warning_ids.sort();
        warning_ids.dedup();

        let suppressions: Vec<StoredSuppression> = report
            .suppressed
            .iter()
            .filter_map(|d| {
                d.suppressed.as_ref().map(|s| StoredSuppression {
                    lint_id: s.id.clone(),
                    reason: s.reason.clone(),
                    until: s.until.map(|u| u.to_string()),
                })
            })
            .collect();

        let mut guard = self.lock();
        let existing_override = guard
            .overrides
            .get(&(tenant_id.to_owned(), policy_id.to_owned()))
            .and_then(|list| {
                list.iter()
                    .rev()
                    .find(|ov| ov.revision_no == revision_no || ov.revision_no == 0)
                    .cloned()
            });

        let publish_blocked = !error_ids.is_empty() && existing_override.is_none();
        let record = StoredLintSummary {
            tenant_id: tenant_id.to_owned(),
            policy_id: policy_id.to_owned(),
            revision_no,
            profile: report.profile.clone(),
            summary: report.summary,
            error_ids,
            warning_ids,
            suppressions,
            publish_blocked,
            linted_at_secs,
            override_record: existing_override,
        };

        let rev_key = (tenant_id.to_owned(), policy_id.to_owned(), revision_no);
        guard.by_revision.insert(rev_key, record.clone());
        let latest_key = (tenant_id.to_owned(), policy_id.to_owned());
        let should_update = guard
            .latest_rev
            .get(&latest_key)
            .is_none_or(|&prev| revision_no >= prev);
        if should_update {
            guard.latest_rev.insert(latest_key, revision_no);
        }
        record
    }

    /// Runs the static linter on a newly published [`PolicyRevision`] and stores
    /// its summary for E17 compliance evidence.
    pub fn record_published_revision(
        &self,
        policy: &ManagedPolicy,
        rev: &PolicyRevision,
        now_secs: i64,
    ) -> StoredLintSummary {
        let (canonical, fleet) =
            convert_managed_policy(&policy.id, &policy.name, rev.revision_no, &rev.document);
        let mut ctx = LintContext::at(Timestamp(now_secs));
        ctx.fleet = Some(fleet);
        let report = lint_policy(
            &canonical,
            &LintConfig::for_profile(ProfileId::Default),
            &ctx,
        );
        self.record_report(
            &rev.tenant_id,
            &rev.policy_id,
            rev.revision_no,
            &report,
            now_secs,
        )
    }

    /// Records an audited lint override for `(tenant_id, policy_id)` and clears
    /// `publish_blocked` on any matching stored lint summary.
    pub fn record_override(&self, record: LintOverrideRecord) -> LintOverrideRecord {
        let mut guard = self.lock();
        let key = (record.tenant_id.clone(), record.policy_id.clone());
        guard
            .overrides
            .entry(key.clone())
            .or_default()
            .push(record.clone());

        // Attach override to matching revision (or latest revision if override targets 0/latest).
        let target_rev = if record.revision_no > 0 {
            Some(record.revision_no)
        } else {
            guard.latest_rev.get(&key).copied()
        };
        if let Some(rev) = target_rev
            && let Some(summary) = guard.by_revision.get_mut(&(
                record.tenant_id.clone(),
                record.policy_id.clone(),
                rev,
            ))
        {
            summary.override_record = Some(record.clone());
            summary.publish_blocked = false;
        }
        record
    }

    /// Returns the latest stored lint summary for `(tenant_id, policy_id)`, if any.
    #[must_use]
    pub fn latest_summary(&self, tenant_id: &str, policy_id: &str) -> Option<StoredLintSummary> {
        let guard = self.lock();
        let rev = *guard
            .latest_rev
            .get(&(tenant_id.to_owned(), policy_id.to_owned()))?;
        guard
            .by_revision
            .get(&(tenant_id.to_owned(), policy_id.to_owned(), rev))
            .cloned()
    }

    /// Returns all stored revision summaries for `(tenant_id, policy_id)` in revision order.
    #[must_use]
    pub fn revision_history(&self, tenant_id: &str, policy_id: &str) -> Vec<StoredLintSummary> {
        let guard = self.lock();
        guard
            .by_revision
            .iter()
            .filter(|((t, p, _), _)| t == tenant_id && p == policy_id)
            .map(|(_, s)| s.clone())
            .collect()
    }

    /// Returns all recorded lint overrides for `(tenant_id, policy_id)`.
    #[must_use]
    pub fn list_overrides(&self, tenant_id: &str, policy_id: &str) -> Vec<LintOverrideRecord> {
        let guard = self.lock();
        guard
            .overrides
            .get(&(tenant_id.to_owned(), policy_id.to_owned()))
            .cloned()
            .unwrap_or_default()
    }

    /// Returns the latest stored lint summary per policy in `tenant_id` for E17
    /// compliance evidence packs (#191).
    #[must_use]
    pub fn e17_lint_evidence(&self, tenant_id: &str) -> Vec<StoredLintSummary> {
        let guard = self.lock();
        guard
            .latest_rev
            .iter()
            .filter(|((t, _), _)| t == tenant_id)
            .filter_map(|((t, p), &rev)| {
                guard.by_revision.get(&(t.clone(), p.clone(), rev)).cloned()
            })
            .collect()
    }
}

/// Converts a server-managed [`ManagedPolicyDocument`] into a canonical
/// [`CanonicalPolicyDocument`] plus [`FleetSnapshot`] so stored server policies
/// run through the exact same `palisade_policy::static_lint` engine.
#[must_use]
pub fn convert_managed_policy(
    policy_id: &str,
    name: &str,
    revision: i64,
    doc: &ManagedPolicyDocument,
) -> (CanonicalPolicyDocument, FleetSnapshot) {
    let pid = parse_or_derive_uuid(policy_id, 1);
    let set_id = RuleSetId(parse_or_derive_uuid(&format!("{policy_id}:main"), 2));

    let rules: Vec<Rule> = doc
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| convert_managed_rule(r, i))
        .collect();

    let rule_sets = vec![RuleSet {
        id: set_id,
        name: format!("{name} Rules"),
        description: None,
        version: None,
        kind: RuleSetKind::Mixed,
        mandatory: false,
        os: Os::Windows,
        read_only: false,
        hidden: false,
        mode_override: None,
        allow_child_suppress: None,
        category_path: None,
        band: 0,
        rules,
        metadata: Metadata::default(),
    }];

    let mode = match doc.mode {
        EnforcementMode::Enforce => Mode::Enforce,
        EnforcementMode::Audit | EnforcementMode::PassThrough => Mode::Audit,
    };

    let canonical = CanonicalPolicyDocument {
        schema_version: SchemaVersion::new(1, 0, 0),
        policy: Policy {
            id: PolicyId(pid),
            name: if name.trim().is_empty() {
                "Unnamed Policy".to_owned()
            } else {
                name.to_owned()
            },
            description: None,
            revision: u64::try_from(revision.max(1)).unwrap_or(1),
            precedence_model: PrecedenceModel::DenyWins,
            precedence_options: PrecedenceOptions::default(),
            mode,
            mode_options: ModeOptions::default(),
            settings: PolicySettings::default(),
            unknown: UnknownPolicy::default(),
            governance: palisade_policy::model::GovernanceSettings::default(),
            perf: palisade_policy::model::PerfSettings::default(),
            exclusions: palisade_policy::model::PerfExclusions::default(),
            rule_sets: vec![set_id],
            scope: None,
            rule_set_scopes: Vec::new(),
            location_profiles: Vec::new(),
            confirm_permit_all: None,
            metadata: Metadata::default(),
        },
        rule_sets,
    };

    let fleet = FleetSnapshot {
        self_approval_enabled: doc.self_approval_enabled,
        ..FleetSnapshot::default()
    };

    (canonical, fleet)
}

fn convert_managed_rule(rule: &PolicyRule, idx: usize) -> Rule {
    let rid = RuleId(parse_or_derive_uuid(&rule.id, 100 + idx as u64));
    let rt = rule.rule_type.trim().to_ascii_lowercase();
    let (field, op, object_types) = match rt.as_str() {
        "hash" => {
            let f = match rule.match_value.trim().len() {
                32 => Field::HashMd5,
                40 => Field::HashSha1,
                _ => Field::HashSha256,
            };
            (f, Operator::Equals, Vec::new())
        }
        "publisher" => (Field::SignerPublisher, Operator::Equals, Vec::new()),
        "path" => {
            let o = if rule.match_value.contains('*') || rule.match_value.contains('?') {
                Operator::Wildcard
            } else {
                Operator::StartsWith
            };
            (Field::PathFull, o, Vec::new())
        }
        "driver" => (Field::PathFull, Operator::Equals, vec![ObjectType::Driver]),
        "dll" => (Field::PathFull, Operator::Equals, vec![ObjectType::Library]),
        _ => (Field::PathFileName, Operator::Equals, Vec::new()),
    };

    let action = if rule.action.eq_ignore_ascii_case("deny") {
        Action::deny()
    } else {
        Action::Allow {}
    };

    let meta = Metadata {
        owner: (!rule.owner.trim().is_empty()).then(|| rule.owner.clone()),
        justification: (!rule.justification.trim().is_empty()).then(|| rule.justification.clone()),
        ticket_ref: rule.ticket_ref.clone(),
        review_by: rule.review_by.as_deref().and_then(Date::parse),
        tags: rule.tags.clone(),
        ..Metadata::default()
    };

    Rule {
        id: rid,
        display_id: None,
        name: if rule.name.trim().is_empty() {
            format!("rule-{idx}")
        } else {
            rule.name.clone()
        },
        description: None,
        enabled: rule.enabled,
        activates_at: None,
        expires_at: None,
        on_expire: OnExpire::Deactivate,
        object_types,
        match_: Match::Criterion(Criterion::new(field, op, [rule.match_value.as_str()])),
        catch_all: false,
        attribute: false,
        action,
        effects: Effects::default(),
        order: None,
        priority: None,
        enforcement_override: EnforcementOverride::Inherit,
        scope: None,
        metadata: RuleMetadata::from(meta),
    }
}

const FALLBACK_UUID7: Uuid7 =
    match Uuid7::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]) {
        Some(u) => u,
        None => unreachable!(),
    };

fn parse_or_derive_uuid(raw: &str, salt: u64) -> Uuid7 {
    if let Ok(u) = raw.parse::<Uuid7>() {
        return u;
    }
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ salt;
    for b in raw.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&hash.to_be_bytes());
    bytes[8..16].copy_from_slice(&salt.to_be_bytes());
    // Set UUIDv7 version (7) and RFC 4122 variant (10xx).
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(bytes).unwrap_or(FALLBACK_UUID7)
}
