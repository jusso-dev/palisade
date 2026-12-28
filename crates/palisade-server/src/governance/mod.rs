//! Ruleset governance (#211, ISM-1582, ISM-1676, ISM-1647, ISM-1471).
//!
//! Makes ruleset validation and the exceptions process auditable:
//!
//! - [`GovernanceSettings`]: per-tenant review horizon (at most 365 days for
//!   Essential Eight tenants), campaign cadence, the policy-publish gate and
//!   the "testing after change" gate.
//! - [`RuleGovernance`]: per-rule ownership and review metadata recorded on
//!   publish (`owner`, `justification`, `created_by`, `approved_by`,
//!   `ticket_ref`, `created_at`, `review_by`, `last_reviewed_at/by`).
//! - [`ReviewCampaign`] and [`ReviewItem`]: annual (configurable) review
//!   campaigns in which owners attest, renew, modify or retire rules,
//!   exceptions, trusted publishers and installers, macro trusted publishers
//!   and privileged accounts, each with its [`RiskSignals`].
//! - [`notification_schedule`]: campaign start, weekly reminders, escalation
//!   at due minus 7 days and the overdue notice.
//! - [`control_status`]: ISM-1582 (and ISM-1676 / ISM-1647) is
//!   `ineffective` while a campaign is overdue and `effective` after
//!   completion.
//! - [`Attestation`]: the signed record a completed campaign produces, also
//!   hash-chained into the admin audit (#202).
//! - [`stale_report`]: continuous stale-rule detection.
//!
//! Everything time-dependent takes `now` (Unix seconds) from the caller, so
//! workflow tests run on a fake clock.

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;

use palisade_policy::exceptions::register::RiskLevel;
use palisade_proto::pki::{
    Domain, KeyPurpose, PublicKey, SignatureAlgorithm, Signer as _, SoftwareSigner,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mgmt::policy_lifecycle::PolicyRule;

pub mod campaign;
pub mod export;
pub mod routes;

#[cfg(test)]
mod tests;

/// Seconds in one day.
pub const DAY_SECS: i64 = 86_400;

/// Longest review horizon an Essential Eight tenant may configure (#211).
pub const E8_MAX_REVIEW_DAYS: u32 = 365;

/// Longest review horizon any tenant may configure.
pub const ABSOLUTE_MAX_REVIEW_DAYS: u32 = 3 * 365;

/// How long before the due date a campaign escalates (#211).
pub const ESCALATION_LEAD_SECS: i64 = 7 * DAY_SECS;

/// Interval between campaign reminders (#211).
pub const REMINDER_INTERVAL_SECS: i64 = 7 * DAY_SECS;

// ============================================================================
// Settings
// ============================================================================

/// Per-tenant governance settings (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GovernanceSettings {
    /// Whether the tenant is assessed against the Essential Eight, which caps
    /// every review horizon at [`E8_MAX_REVIEW_DAYS`].
    pub e8_tenant: bool,
    /// Longest allowed `review_by` / `next_review` horizon, in days.
    pub max_review_days: u32,
    /// Default `review_by` horizon for new rules, in days.
    pub default_review_days: u32,
    /// Days between scheduled campaigns (anniversary of the previous completion).
    pub campaign_cadence_days: u32,
    /// Days a campaign stays open before it is due.
    pub campaign_duration_days: u32,
    /// Whether campaigns are created automatically on schedule.
    pub auto_campaigns: bool,
    /// Publish gate: refuse publishing rules with a missing owner or
    /// justification, or a `review_by` beyond the horizon.
    pub publish_gate: bool,
    /// Require a passing harness run or simulation link before publishing a
    /// change that adds or removes applications.
    pub require_change_testing: bool,
    /// The lowest residual risk that counts as high (needs `risk.accept`,
    /// and a comment on attest or renew).
    #[schemars(with = "String")]
    pub high_risk_threshold: RiskLevel,
    /// Whether attest and renew on high-risk items require a comment.
    pub require_comment_on_high_risk: bool,
    /// Days without a hit after which a rule is stale.
    pub stale_no_hit_days: u32,
    /// Wildcard breadth above which a rule is over-broad.
    pub wildcard_breadth_threshold: u32,
    /// Days a hashed file may be absent from the fleet before its rule is stale.
    pub absent_hash_days: u32,
    /// Reviewer group used when an item has no (resolvable) owner, and the
    /// escalation target when an owner has no manager.
    pub fallback_group: Option<String>,
    /// Owner to manager mapping used for escalation.
    pub managers: BTreeMap<String, String>,
}

impl Default for GovernanceSettings {
    fn default() -> Self {
        Self {
            e8_tenant: true,
            max_review_days: E8_MAX_REVIEW_DAYS,
            default_review_days: E8_MAX_REVIEW_DAYS,
            campaign_cadence_days: 365,
            campaign_duration_days: 30,
            auto_campaigns: true,
            publish_gate: false,
            require_change_testing: false,
            high_risk_threshold: RiskLevel::High,
            require_comment_on_high_risk: true,
            stale_no_hit_days: 90,
            wildcard_breadth_threshold: 3,
            absent_hash_days: 90,
            fallback_group: None,
            managers: BTreeMap::new(),
        }
    }
}

impl GovernanceSettings {
    /// Checks the settings' ranges.
    ///
    /// # Errors
    ///
    /// A message naming the first setting out of range.
    pub fn validate(&self) -> Result<(), String> {
        let cap = if self.e8_tenant {
            E8_MAX_REVIEW_DAYS
        } else {
            ABSOLUTE_MAX_REVIEW_DAYS
        };
        if self.max_review_days == 0 || self.max_review_days > cap {
            return Err(format!("max_review_days must be 1..={cap}"));
        }
        if self.default_review_days == 0 || self.default_review_days > self.max_review_days {
            return Err("default_review_days must be 1..=max_review_days".to_owned());
        }
        if self.campaign_cadence_days == 0 || self.campaign_cadence_days > cap {
            return Err(format!("campaign_cadence_days must be 1..={cap}"));
        }
        if self.campaign_duration_days == 0
            || self.campaign_duration_days > self.campaign_cadence_days
        {
            return Err("campaign_duration_days must be 1..=campaign_cadence_days".to_owned());
        }
        if self.stale_no_hit_days == 0 || self.absent_hash_days == 0 {
            return Err("stale thresholds must be at least one day".to_owned());
        }
        Ok(())
    }

    /// The longest review horizon, in seconds.
    #[must_use]
    pub fn max_review_secs(&self) -> i64 {
        i64::from(self.max_review_days).saturating_mul(DAY_SECS)
    }

    /// Whether `risk` is high under these settings.
    #[must_use]
    pub fn is_high_risk(&self, risk: RiskLevel) -> bool {
        risk >= self.high_risk_threshold
    }
}

// ============================================================================
// Rule metadata and the publish gate
// ============================================================================

/// Ownership and review metadata carried by every governed rule (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleGovernance {
    /// Stable object reference (`rule:<policy>/<rule>`).
    pub object_ref: String,
    /// Policy ID.
    pub policy_id: String,
    /// Rule ID.
    pub rule_id: String,
    /// Owner (user or `group:<name>`).
    pub owner: String,
    /// Justification.
    pub justification: String,
    /// Author of the change that introduced the rule.
    pub created_by: String,
    /// Approver(s) of that change.
    pub approved_by: Vec<String>,
    /// Ticket reference.
    pub ticket_ref: Option<String>,
    /// First publish time (Unix seconds).
    pub created_at_secs: i64,
    /// Review deadline (Unix seconds).
    pub review_by_secs: i64,
    /// Last review time (Unix seconds).
    pub last_reviewed_at_secs: Option<i64>,
    /// Last reviewer.
    pub last_reviewed_by: Option<String>,
}

/// Why the publish gate refused a rule (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GateProblem {
    /// The rule has no owner.
    MissingOwner,
    /// The rule has no justification.
    MissingJustification,
    /// `review_by` cannot be read as an RFC 3339 date or timestamp.
    InvalidReviewBy,
    /// `review_by` is beyond the tenant's review horizon.
    ReviewByTooFar,
}

/// One publish-gate violation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GateViolation {
    /// Rule ID.
    pub rule_id: String,
    /// Rule name.
    pub rule_name: String,
    /// The problem.
    pub problem: GateProblem,
}

/// Reads a `review_by` value: an RFC 3339 timestamp or a calendar date
/// (midnight UTC). Returns Unix seconds.
#[must_use]
pub fn parse_review_by(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if let Ok(ts) = t.parse::<jiff::Timestamp>() {
        return Some(ts.as_second());
    }
    let date: jiff::civil::Date = t.parse().ok()?;
    jiff::tz::TimeZone::UTC
        .to_timestamp(date.to_datetime(jiff::civil::Time::midnight()))
        .ok()
        .map(|ts| ts.as_second())
}

/// The publish-gate violations of `rules` at `now` under `settings` (#211).
/// Disabled rules are not checked.
#[must_use]
pub fn publish_gate_violations(
    rules: &[PolicyRule],
    settings: &GovernanceSettings,
    now: i64,
) -> Vec<GateViolation> {
    let horizon = now.saturating_add(settings.max_review_secs());
    let mut out = Vec::new();
    for rule in rules.iter().filter(|r| r.enabled) {
        let mut push = |problem| {
            out.push(GateViolation {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                problem,
            });
        };
        if rule.owner.trim().is_empty() {
            push(GateProblem::MissingOwner);
        }
        if rule.justification.trim().is_empty() {
            push(GateProblem::MissingJustification);
        }
        if let Some(raw) = &rule.review_by {
            match parse_review_by(raw) {
                None => push(GateProblem::InvalidReviewBy),
                Some(at) if at > horizon => push(GateProblem::ReviewByTooFar),
                Some(_) => {}
            }
        }
    }
    out
}

/// What kind of test result a publish links to (#211, #213, E15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TestEvidenceKind {
    /// A test-harness run (#213).
    HarnessRun,
    /// A policy simulation result (E15).
    Simulation,
}

/// A test result linked to a publish request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TestEvidenceLink {
    /// Kind of result.
    pub kind: TestEvidenceKind,
    /// Run or simulation identifier.
    pub reference: String,
    /// Whether the run or simulation passed.
    pub passed: bool,
}

/// A stored "testing after change" evidence record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TestEvidenceRecord {
    /// Policy ID.
    pub policy_id: String,
    /// Published revision number.
    pub revision_no: i64,
    /// The linked result.
    pub link: TestEvidenceLink,
    /// Publisher.
    pub recorded_by: String,
    /// Publish time (Unix seconds).
    pub recorded_at_secs: i64,
}

// ============================================================================
// Campaigns
// ============================================================================

/// What a review item is (#211).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// An application control rule.
    Rules,
    /// A policy exception (E09).
    Exceptions,
    /// A trusted publisher (allow rule on a publisher).
    TrustedPublishers,
    /// A trusted installer or updater.
    TrustedInstallers,
    /// A macro trusted publisher (ISM-1676).
    MacroTrustedPublishers,
    /// A privileged role binding (ISM-1647).
    PrivilegedAccounts,
}

impl ItemKind {
    /// Every kind.
    pub const ALL: [Self; 6] = [
        Self::Rules,
        Self::Exceptions,
        Self::TrustedPublishers,
        Self::TrustedInstallers,
        Self::MacroTrustedPublishers,
        Self::PrivilegedAccounts,
    ];

    /// Snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::Exceptions => "exceptions",
            Self::TrustedPublishers => "trusted_publishers",
            Self::TrustedInstallers => "trusted_installers",
            Self::MacroTrustedPublishers => "macro_trusted_publishers",
            Self::PrivilegedAccounts => "privileged_accounts",
        }
    }
}

/// A reviewer's decision on one item (#211).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Keep as is.
    Attest,
    /// Keep with a new `review_by`.
    Renew,
    /// Open a draft change.
    Modify,
    /// Propose removal through the normal change workflow.
    Retire,
}

impl Decision {
    /// Snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Attest => "attest",
            Self::Renew => "renew",
            Self::Modify => "modify",
            Self::Retire => "retire",
        }
    }
}

/// Lifecycle of a campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CampaignStatus {
    /// Awaiting decisions.
    Open,
    /// Every item decided; attestation produced.
    Completed,
}

/// How a campaign was started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CampaignOrigin {
    /// Created by the annual schedule.
    Scheduled,
    /// Created on demand.
    OnDemand,
}

/// Which objects a campaign covers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CampaignScope {
    /// Policy IDs (empty: every policy).
    pub policy_ids: Vec<String>,
    /// Computer group IDs whose assigned policies are covered (empty: no filter).
    pub group_ids: Vec<String>,
    /// Rule types (empty: every type).
    pub rule_types: Vec<String>,
}

/// A review campaign (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReviewCampaign {
    /// Campaign ID.
    pub id: String,
    /// Owning tenant.
    pub tenant_id: String,
    /// Name.
    pub name: String,
    /// Scope.
    pub scope: CampaignScope,
    /// Object kinds included.
    pub include: BTreeSet<ItemKind>,
    /// Creation time (Unix seconds).
    pub created_at_secs: i64,
    /// Due time (Unix seconds).
    pub due_at_secs: i64,
    /// Reviewer group for items without an owner.
    pub fallback_group: Option<String>,
    /// Status.
    pub status: CampaignStatus,
    /// Origin.
    pub origin: CampaignOrigin,
    /// Creator.
    pub created_by: String,
    /// Active policy revision per policy at creation.
    pub policy_versions_before: BTreeMap<String, i64>,
    /// Completion time (Unix seconds).
    pub completed_at_secs: Option<i64>,
    /// The attestation produced on completion.
    pub attestation_id: Option<String>,
}

impl ReviewCampaign {
    /// Whether the campaign is open past its due date at `now`.
    #[must_use]
    pub fn is_overdue(&self, now: i64) -> bool {
        self.status == CampaignStatus::Open && now > self.due_at_secs
    }
}

/// Risk signals shown to the reviewer (#211, #212, #206).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RiskSignals {
    /// Last hit on any device (Unix seconds).
    pub last_hit_secs: Option<i64>,
    /// Hits in the last 90 days.
    pub hits_90d: Option<u64>,
    /// Wildcard breadth score (0 for exact rules).
    pub wildcard_breadth: u32,
    /// Path rule on a user-writable location.
    pub user_writable_path: bool,
    /// Publisher certificate revoked.
    pub publisher_revoked: bool,
    /// Publisher certificate expired.
    pub publisher_expired: bool,
    /// Leaf certificate later distrusted.
    pub leaf_distrusted: bool,
    /// File flagged by reputation (#206).
    pub reputation_flagged: bool,
    /// File on a known-vulnerable list (driver or recommended block list).
    pub known_vulnerable: bool,
    /// Age in days.
    pub age_days: Option<i64>,
    /// Approver(s).
    pub approver: Option<String>,
    /// Residual risk rating (exceptions).
    #[schemars(with = "Option<String>")]
    pub risk_after: Option<RiskLevel>,
}

impl RiskSignals {
    /// Whether these signals make an item high risk under `settings`.
    #[must_use]
    pub fn is_high_risk(&self, settings: &GovernanceSettings) -> bool {
        self.wildcard_breadth > settings.wildcard_breadth_threshold
            || self.user_writable_path
            || self.publisher_revoked
            || self.publisher_expired
            || self.leaf_distrusted
            || self.reputation_flagged
            || self.known_vulnerable
            || self.risk_after.is_some_and(|r| settings.is_high_risk(r))
    }
}

/// A recorded decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ItemDecision {
    /// The decision.
    pub decision: Decision,
    /// Reviewer principal ID.
    pub reviewer_id: String,
    /// Decision time (Unix seconds).
    pub decided_at_secs: i64,
    /// Reviewer comment.
    pub comment: Option<String>,
    /// New `review_by` (renew).
    pub new_review_by_secs: Option<i64>,
    /// Draft or proposal the decision opened (modify, retire).
    pub change_ref: Option<String>,
}

/// One object under review in a campaign (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReviewItem {
    /// Item ID.
    pub id: String,
    /// Campaign ID.
    pub campaign_id: String,
    /// Kind.
    pub kind: ItemKind,
    /// Stable object reference (`rule:<policy>/<rule>`, `exception:<id>`,
    /// `installer:<id>`, `binding:<id>`).
    pub object_ref: String,
    /// Owning policy, for rules.
    pub policy_id: Option<String>,
    /// Display label.
    pub display: String,
    /// Owner.
    pub owner: String,
    /// Assigned reviewer (owner, or the fallback group).
    pub reviewer: String,
    /// Risk signals.
    pub signals: RiskSignals,
    /// Whether the item is high risk.
    pub high_risk: bool,
    /// Decision, once made.
    pub decision: Option<ItemDecision>,
}

// ============================================================================
// Signals feed and stale detection
// ============================================================================

/// One rule's hit data (#212).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RuleHitRecord {
    /// Last hit (Unix seconds).
    pub last_hit_secs: Option<i64>,
    /// Hits in the last 90 days.
    pub hits_90d: u64,
    /// Start of the observation window covering the fleet (Unix seconds).
    pub observed_since_secs: i64,
}

/// Risk and usage inputs from rule-hit analytics (#212), reputation (#206)
/// and the certificate and block lists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GovernanceSignals {
    /// Hit data keyed by rule ID.
    pub rule_hits: BTreeMap<String, RuleHitRecord>,
    /// Publishers whose certificate was revoked (case-insensitive).
    pub revoked_publishers: BTreeSet<String>,
    /// Publishers whose certificate expired.
    pub expired_publishers: BTreeSet<String>,
    /// Publishers whose leaf certificate was later distrusted.
    pub distrusted_publishers: BTreeSet<String>,
    /// SHA-256 hashes flagged by reputation.
    pub flagged_hashes: BTreeSet<String>,
    /// SHA-256 hashes on a known-vulnerable list.
    pub vulnerable_hashes: BTreeSet<String>,
    /// Last time each SHA-256 was seen in the fleet (Unix seconds).
    pub hash_last_seen: BTreeMap<String, i64>,
    /// Since when `hash_last_seen` covers the whole fleet (Unix seconds).
    pub fleet_inventory_since_secs: Option<i64>,
}

impl GovernanceSignals {
    fn has(set: &BTreeSet<String>, value: &str) -> bool {
        set.iter().any(|v| v.eq_ignore_ascii_case(value))
    }

    /// Signals for `rule` (age and approver are filled in by the caller).
    #[must_use]
    pub fn for_rule(&self, rule: &PolicyRule) -> RiskSignals {
        let hits = self.rule_hits.get(&rule.id);
        let rule_type = rule.rule_type.to_ascii_lowercase();
        let value = rule.match_value.trim();
        let publisher = publisher_of(rule);
        let hash = (rule_type == "hash").then(|| value.to_ascii_lowercase());
        RiskSignals {
            last_hit_secs: hits.and_then(|h| h.last_hit_secs),
            hits_90d: hits.map(|h| h.hits_90d),
            wildcard_breadth: wildcard_breadth(value),
            user_writable_path: matches!(rule_type.as_str(), "path" | "process")
                && is_user_writable_path(value),
            publisher_revoked: publisher
                .as_deref()
                .is_some_and(|p| Self::has(&self.revoked_publishers, p)),
            publisher_expired: publisher
                .as_deref()
                .is_some_and(|p| Self::has(&self.expired_publishers, p)),
            leaf_distrusted: publisher
                .as_deref()
                .is_some_and(|p| Self::has(&self.distrusted_publishers, p)),
            reputation_flagged: hash
                .as_deref()
                .is_some_and(|h| Self::has(&self.flagged_hashes, h)),
            known_vulnerable: hash
                .as_deref()
                .is_some_and(|h| Self::has(&self.vulnerable_hashes, h)),
            age_days: None,
            approver: None,
            risk_after: None,
        }
    }
}

/// The publisher a publisher rule names (`publisher` or `publisher|product`).
#[must_use]
pub fn publisher_of(rule: &PolicyRule) -> Option<String> {
    let t = rule.rule_type.to_ascii_lowercase();
    if !t.contains("publisher") {
        return None;
    }
    let publisher = rule.match_value.split('|').next()?.trim();
    (!publisher.is_empty()).then(|| publisher.to_owned())
}

/// Whether a publisher rule also names a product (ISM-1471): either
/// `publisher|product` in its match value or a `product:<name>` tag.
#[must_use]
pub fn publisher_rule_has_product(rule: &PolicyRule) -> bool {
    let in_value = rule
        .match_value
        .split_once('|')
        .is_some_and(|(_, product)| !product.trim().is_empty());
    let in_tags = rule.tags.iter().any(|t| {
        t.strip_prefix("product:")
            .is_some_and(|p| !p.trim().is_empty())
    });
    in_value || in_tags
}

/// Wildcard breadth of a match pattern: one point per wildcard, plus up to
/// three points for wildcards close to the root (depth 0 scores 3).
#[must_use]
pub fn wildcard_breadth(pattern: &str) -> u32 {
    let wildcards = pattern.chars().filter(|c| matches!(c, '*' | '?')).count();
    if wildcards == 0 {
        return 0;
    }
    let normalised = pattern.replace('\\', "/");
    let first = normalised.find(['*', '?']).unwrap_or(normalised.len());
    let depth = normalised
        .get(..first)
        .map_or(0, |p| p.split('/').filter(|s| !s.is_empty()).count());
    let root_penalty = 3usize.saturating_sub(depth);
    u32::try_from(wildcards.saturating_add(root_penalty)).unwrap_or(u32::MAX)
}

/// Whether `path` points at a location ordinary users can write.
///
/// Delegates Windows paths (including traversal normalisation and documented
/// `%WinDir%` user-writable subfolders) to `palisade_policy::static_lint`,
/// while also flagging standard Unix shared/home temp directories.
#[must_use]
pub fn is_user_writable_path(path: &str) -> bool {
    if palisade_policy::static_lint::is_user_writable_path(path, &[]).is_some() {
        return true;
    }
    const UNIX_MARKERS: &[&str] = &["/tmp/", "/var/tmp/", "/home/"];
    let p = path.replace('\\', "/").to_ascii_lowercase();
    UNIX_MARKERS.iter().any(|m| p.contains(m))
}

/// Why a rule or exception is stale (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "reason")]
pub enum StaleReason {
    /// No hits in `days` days.
    NoHits {
        /// The threshold.
        days: u32,
        /// Last hit, if any.
        last_hit_secs: Option<i64>,
    },
    /// Wildcards broader than the threshold.
    BroadWildcard {
        /// Breadth score.
        breadth: u32,
    },
    /// Publisher-only rule without a product (ISM-1471).
    PublisherWithoutProduct,
    /// Hash rule for a file absent from the fleet for `days` days.
    AbsentHash {
        /// The threshold.
        days: u32,
    },
    /// Exception past its expiry.
    ExpiredException {
        /// Expiry (Unix seconds).
        expired_at_secs: i64,
    },
    /// Owner no longer exists in the directory.
    OrphanedOwner {
        /// The owner.
        owner: String,
    },
    /// No owner at all.
    MissingOwner,
}

/// One finding in the stale report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StaleFinding {
    /// Object reference.
    pub object_ref: String,
    /// Display label.
    pub display: String,
    /// Why.
    #[serde(flatten)]
    pub reason: StaleReason,
}

/// A rule as seen by [`stale_report`].
#[derive(Clone, Debug)]
pub struct RuleInPolicy<'a> {
    /// Policy ID.
    pub policy_id: &'a str,
    /// The rule.
    pub rule: &'a PolicyRule,
}

/// An exception as seen by [`stale_report`].
#[derive(Clone, Debug)]
pub struct ExceptionView<'a> {
    /// Exception ID.
    pub id: &'a str,
    /// Object reference label.
    pub display: &'a str,
    /// Expiry (Unix seconds).
    pub expires_at_secs: Option<i64>,
    /// Whether it is revoked.
    pub revoked: bool,
}

/// Continuous stale-rule detection (#211). `owner_exists` answers whether an
/// owner still resolves in the directory (#204).
#[must_use]
pub fn stale_report(
    rules: &[RuleInPolicy<'_>],
    exceptions: &[ExceptionView<'_>],
    signals: &GovernanceSignals,
    settings: &GovernanceSettings,
    owner_exists: &dyn Fn(&str) -> bool,
    now: i64,
) -> Vec<StaleFinding> {
    let mut out = Vec::new();
    let no_hit_secs = i64::from(settings.stale_no_hit_days).saturating_mul(DAY_SECS);
    let absent_secs = i64::from(settings.absent_hash_days).saturating_mul(DAY_SECS);
    for RuleInPolicy { policy_id, rule } in rules {
        if !rule.enabled {
            continue;
        }
        let object_ref = rule_ref(policy_id, &rule.id);
        let mut push = |reason| {
            out.push(StaleFinding {
                object_ref: object_ref.clone(),
                display: rule.name.clone(),
                reason,
            });
        };
        if let Some(h) = signals.rule_hits.get(&rule.id) {
            let covered = now.saturating_sub(h.observed_since_secs) >= no_hit_secs;
            let quiet = h
                .last_hit_secs
                .is_none_or(|t| now.saturating_sub(t) >= no_hit_secs);
            if covered && quiet {
                push(StaleReason::NoHits {
                    days: settings.stale_no_hit_days,
                    last_hit_secs: h.last_hit_secs,
                });
            }
        }
        let breadth = wildcard_breadth(&rule.match_value);
        if breadth > settings.wildcard_breadth_threshold {
            push(StaleReason::BroadWildcard { breadth });
        }
        if rule.rule_type.eq_ignore_ascii_case("publisher") && !publisher_rule_has_product(rule) {
            push(StaleReason::PublisherWithoutProduct);
        }
        if rule.rule_type.eq_ignore_ascii_case("hash") {
            let hash = rule.match_value.trim().to_ascii_lowercase();
            let absent = match signals.hash_last_seen.get(&hash) {
                Some(seen) => now.saturating_sub(*seen) >= absent_secs,
                None => signals
                    .fleet_inventory_since_secs
                    .is_some_and(|since| now.saturating_sub(since) >= absent_secs),
            };
            if absent {
                push(StaleReason::AbsentHash {
                    days: settings.absent_hash_days,
                });
            }
        }
        let owner = rule.owner.trim();
        if owner.is_empty() {
            push(StaleReason::MissingOwner);
        } else if !owner_exists(owner) {
            push(StaleReason::OrphanedOwner {
                owner: owner.to_owned(),
            });
        }
    }
    for ex in exceptions {
        if ex.revoked {
            continue;
        }
        if let Some(at) = ex.expires_at_secs
            && at <= now
        {
            out.push(StaleFinding {
                object_ref: format!("exception:{}", ex.id),
                display: ex.display.to_owned(),
                reason: StaleReason::ExpiredException {
                    expired_at_secs: at,
                },
            });
        }
    }
    out
}

/// The object reference of rule `rule_id` in `policy_id`.
#[must_use]
pub fn rule_ref(policy_id: &str, rule_id: &str) -> String {
    format!("rule:{policy_id}/{rule_id}")
}

/// Splits a `rule:<policy>/<rule>` reference.
#[must_use]
pub fn split_rule_ref(object_ref: &str) -> Option<(&str, &str)> {
    let rest = object_ref.strip_prefix("rule:")?;
    let (policy, rule) = rest.split_once('/')?;
    (!policy.is_empty() && !rule.is_empty()).then_some((policy, rule))
}

// ============================================================================
// Notifications
// ============================================================================

/// What a campaign notification is (#211).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    /// Campaign started.
    CampaignStart,
    /// Weekly reminder to reviewers with pending items.
    WeeklyReminder,
    /// Escalation to managers or the fallback group at due minus 7 days.
    Escalation,
    /// Campaign is overdue.
    Overdue,
}

/// A scheduled campaign notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScheduledNotification {
    /// Campaign ID.
    pub campaign_id: String,
    /// Kind.
    pub kind: NotificationKind,
    /// Sequence (reminder number; 0 otherwise).
    pub sequence: u32,
    /// When to send (Unix seconds).
    pub at_secs: i64,
    /// Recipients.
    pub recipients: Vec<String>,
}

impl ScheduledNotification {
    /// Stable key used to send each notification once.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}:{:?}:{}", self.campaign_id, self.kind, self.sequence)
    }
}

/// The notification schedule of an open campaign (#211): start, weekly
/// reminders up to the due date to reviewers with pending items,
/// escalation at due minus 7 days to their managers (or the fallback group),
/// and the overdue notice at the due date. A completed campaign has none.
#[must_use]
pub fn notification_schedule(
    campaign: &ReviewCampaign,
    items: &[ReviewItem],
    settings: &GovernanceSettings,
) -> Vec<ScheduledNotification> {
    if campaign.status != CampaignStatus::Open {
        return Vec::new();
    }
    let all: BTreeSet<String> = items.iter().map(|i| i.reviewer.clone()).collect();
    let pending: BTreeSet<String> = items
        .iter()
        .filter(|i| i.decision.is_none())
        .map(|i| i.reviewer.clone())
        .collect();
    let fallback = campaign
        .fallback_group
        .clone()
        .or_else(|| settings.fallback_group.clone());
    let mut escalate: BTreeSet<String> = pending
        .iter()
        .filter_map(|r| settings.managers.get(r).cloned())
        .collect();
    if escalate.is_empty() || pending.iter().any(|r| !settings.managers.contains_key(r)) {
        escalate.extend(fallback.clone());
    }
    let mut out = vec![ScheduledNotification {
        campaign_id: campaign.id.clone(),
        kind: NotificationKind::CampaignStart,
        sequence: 0,
        at_secs: campaign.created_at_secs,
        recipients: all.into_iter().collect(),
    }];
    let mut at = campaign
        .created_at_secs
        .saturating_add(REMINDER_INTERVAL_SECS);
    let mut seq = 1u32;
    while at < campaign.due_at_secs && !pending.is_empty() {
        out.push(ScheduledNotification {
            campaign_id: campaign.id.clone(),
            kind: NotificationKind::WeeklyReminder,
            sequence: seq,
            at_secs: at,
            recipients: pending.iter().cloned().collect(),
        });
        seq = seq.saturating_add(1);
        at = at.saturating_add(REMINDER_INTERVAL_SECS);
    }
    let escalation_at = campaign.due_at_secs.saturating_sub(ESCALATION_LEAD_SECS);
    if !pending.is_empty() && escalation_at > campaign.created_at_secs {
        out.push(ScheduledNotification {
            campaign_id: campaign.id.clone(),
            kind: NotificationKind::Escalation,
            sequence: 0,
            at_secs: escalation_at,
            recipients: escalate.iter().cloned().collect(),
        });
    }
    if !pending.is_empty() {
        let mut recipients: BTreeSet<String> = pending;
        recipients.extend(escalate);
        out.push(ScheduledNotification {
            campaign_id: campaign.id.clone(),
            kind: NotificationKind::Overdue,
            sequence: 0,
            at_secs: campaign.due_at_secs,
            recipients: recipients.into_iter().collect(),
        });
    }
    out.sort_by(|a, b| a.at_secs.cmp(&b.at_secs).then(a.kind.cmp(&b.kind)));
    out
}

// ============================================================================
// Control status (#208)
// ============================================================================

/// Effectiveness of an ISM control (#208).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlState {
    /// Validated within the cadence and nothing overdue.
    Effective,
    /// A campaign is overdue, or the last validation lapsed.
    Ineffective,
    /// No campaign covering the control has completed yet.
    NotAssessed,
}

/// One control's status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControlStatus {
    /// Control identifier (`ISM-1582`).
    pub control: String,
    /// State.
    pub state: ControlState,
    /// Why.
    pub reason: String,
    /// Overdue campaign IDs.
    pub overdue_campaigns: Vec<String>,
    /// Last completion (Unix seconds).
    pub last_completed_at_secs: Option<i64>,
}

/// The ISM controls governance reports on, and the item kind whose review
/// validates each.
pub const GOVERNED_CONTROLS: [(&str, ItemKind); 3] = [
    ("ISM-1582", ItemKind::Rules),
    ("ISM-1676", ItemKind::MacroTrustedPublishers),
    ("ISM-1647", ItemKind::PrivilegedAccounts),
];

/// The status of `control` validated by campaigns including `kind` (#211).
#[must_use]
pub fn control_status(
    control: &str,
    kind: ItemKind,
    campaigns: &[ReviewCampaign],
    settings: &GovernanceSettings,
    now: i64,
) -> ControlStatus {
    let relevant: Vec<&ReviewCampaign> = campaigns
        .iter()
        .filter(|c| c.include.contains(&kind))
        .collect();
    let overdue: Vec<String> = relevant
        .iter()
        .filter(|c| c.is_overdue(now))
        .map(|c| c.id.clone())
        .collect();
    let last = relevant.iter().filter_map(|c| c.completed_at_secs).max();
    let cadence = i64::from(settings.campaign_cadence_days).saturating_mul(DAY_SECS);
    let (state, reason) = if !overdue.is_empty() {
        (
            ControlState::Ineffective,
            format!("{} review campaign(s) overdue", overdue.len()),
        )
    } else if let Some(at) = last {
        if now.saturating_sub(at) <= cadence {
            (
                ControlState::Effective,
                "validated within the review cadence".to_owned(),
            )
        } else {
            (
                ControlState::Ineffective,
                "last validation is older than the review cadence".to_owned(),
            )
        }
    } else {
        (
            ControlState::NotAssessed,
            "no completed review campaign yet".to_owned(),
        )
    };
    ControlStatus {
        control: control.to_owned(),
        state,
        reason,
        overdue_campaigns: overdue,
        last_completed_at_secs: last,
    }
}

/// The console banner text for overdue campaigns, if any (#211).
#[must_use]
pub fn overdue_banner(campaigns: &[ReviewCampaign], now: i64) -> Option<String> {
    let overdue: Vec<&str> = campaigns
        .iter()
        .filter(|c| c.is_overdue(now))
        .map(|c| c.name.as_str())
        .collect();
    (!overdue.is_empty()).then(|| {
        format!(
            "Ruleset review overdue ({}): {}",
            overdue.len(),
            overdue.join(", ")
        )
    })
}

// ============================================================================
// Attestations
// ============================================================================

/// One decided item in an [`Attestation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttestedItem {
    /// Item ID.
    pub item_id: String,
    /// Kind.
    pub kind: ItemKind,
    /// Object reference.
    pub object_ref: String,
    /// Display label.
    pub display: String,
    /// Owner.
    pub owner: String,
    /// High risk.
    pub high_risk: bool,
    /// Decision.
    pub decision: Decision,
    /// Reviewer.
    pub reviewer_id: String,
    /// Decision time (Unix seconds).
    pub decided_at_secs: i64,
    /// Comment.
    pub comment: Option<String>,
    /// New review deadline (renew).
    pub new_review_by_secs: Option<i64>,
    /// Draft or proposal opened.
    pub change_ref: Option<String>,
}

/// The signed body of an [`Attestation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttestationBody {
    /// Schema identifier.
    pub schema: String,
    /// Attestation ID.
    pub id: String,
    /// Tenant.
    pub tenant_id: String,
    /// Campaign ID.
    pub campaign_id: String,
    /// Campaign name.
    pub campaign_name: String,
    /// Campaign creation (Unix seconds).
    pub campaign_created_at_secs: i64,
    /// Campaign due date (Unix seconds).
    pub campaign_due_at_secs: i64,
    /// Completion (Unix seconds).
    pub completed_at_secs: i64,
    /// Items with decisions.
    pub items: Vec<AttestedItem>,
    /// Distinct reviewers.
    pub reviewers: BTreeSet<String>,
    /// Active policy revisions at campaign start.
    pub policy_versions_before: BTreeMap<String, i64>,
    /// Active policy revisions at completion.
    pub policy_versions_after: BTreeMap<String, i64>,
}

/// Schema identifier of [`AttestationBody`].
pub const ATTESTATION_SCHEMA: &str = "palisade.governance-attestation.v1";

/// A signed attestation record (#211).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Attestation {
    /// The signed body.
    pub body: AttestationBody,
    /// SHA-256 (hex) of the RFC 8785 canonical body.
    pub digest: String,
    /// Signing key ID.
    pub kid: String,
    /// Signature algorithm.
    pub algorithm: String,
    /// Signature over [`Domain::Attestation`] and the digest (base64).
    pub signature: String,
    /// Admin audit sequence of the entry chaining this attestation.
    pub audit_seq: Option<i64>,
    /// Hash of that audit entry.
    pub audit_entry_hash: Option<String>,
}

/// The canonical digest of `body`.
#[must_use]
pub fn attestation_digest(body: &AttestationBody) -> String {
    let value = serde_json::to_value(body).unwrap_or(Value::Null);
    crate::mgmt::audit::canonical_sha256(&value)
}

/// Verifies `att` against `key`: the digest matches the body and the
/// signature is valid.
#[must_use]
pub fn verify_attestation(att: &Attestation, key: &PublicKey) -> bool {
    use base64::Engine as _;
    if attestation_digest(&att.body) != att.digest || key.kid().to_string() != att.kid {
        return false;
    }
    let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(&att.signature) else {
        return false;
    };
    key.verify(
        SignatureAlgorithm::EcdsaP384Sha384,
        Domain::Attestation,
        att.digest.as_bytes(),
        &sig,
    )
}

/// The server's attestation signing key.
pub struct AttestationSigner {
    signer: SoftwareSigner,
    kid: palisade_proto::pki::Kid,
}

impl std::fmt::Debug for AttestationSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestationSigner")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl AttestationSigner {
    /// Generates a fresh P-384 content-signing key.
    ///
    /// # Errors
    ///
    /// A message if key generation fails.
    pub fn generate() -> Result<Self, String> {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::ContentSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .map_err(|e| e.to_string())?;
        Ok(Self { signer, kid })
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> Option<PublicKey> {
        self.signer.public_key(&self.kid)
    }

    /// Signs `body`.
    ///
    /// # Errors
    ///
    /// A message if signing fails.
    pub fn sign(&self, body: AttestationBody) -> Result<Attestation, String> {
        use base64::Engine as _;
        let digest = attestation_digest(&body);
        let sig = self
            .signer
            .sign(&self.kid, Domain::Attestation, digest.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(Attestation {
            body,
            digest,
            kid: sig.kid().to_string(),
            algorithm: "ecdsa-p384-sha384".to_owned(),
            signature: base64::engine::general_purpose::STANDARD.encode(sig.bytes()),
            audit_seq: None,
            audit_entry_hash: None,
        })
    }
}

// ============================================================================
// Store
// ============================================================================

/// Review overlay for one object.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReviewState {
    /// Last review (Unix seconds).
    pub last_reviewed_at_secs: Option<i64>,
    /// Last reviewer.
    pub last_reviewed_by: Option<String>,
    /// Review deadline set by a renewal (Unix seconds).
    pub review_by_secs: Option<i64>,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct TenantGovernance {
    settings: GovernanceSettings,
    signals: GovernanceSignals,
    campaigns: BTreeMap<String, ReviewCampaign>,
    items: BTreeMap<String, Vec<ReviewItem>>,
    attestations: BTreeMap<String, Attestation>,
    rule_meta: BTreeMap<String, RuleGovernance>,
    review_state: BTreeMap<String, ReviewState>,
    queued: BTreeSet<String>,
    test_evidence: Vec<TestEvidenceRecord>,
    sent_notifications: BTreeMap<String, ScheduledNotification>,
}

/// In-memory, tenant-scoped governance store (#211).
#[derive(Debug)]
pub struct GovernanceStore {
    inner: Tracked<BTreeMap<String, TenantGovernance>>,
    signer: Result<AttestationSigner, String>,
}

impl Default for GovernanceStore {
    fn default() -> Self {
        Self {
            inner: Tracked::new(BTreeMap::new()),
            signer: AttestationSigner::generate(),
        }
    }
}

impl GovernanceStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.inner, "governance", self, |k, _| Some(k.clone())).readable()]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, TenantGovernance>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<R>(&self, tenant: &str, f: impl FnOnce(&mut TenantGovernance) -> R) -> R {
        let mut guard = self.lock();
        f(guard.entry(tenant.to_owned()).or_default())
    }

    /// The attestation signer.
    ///
    /// # Errors
    ///
    /// Why the signing key is unavailable.
    pub fn signer(&self) -> Result<&AttestationSigner, &str> {
        self.signer.as_ref().map_err(String::as_str)
    }

    /// Tenant settings.
    #[must_use]
    pub fn settings(&self, tenant: &str) -> GovernanceSettings {
        self.with(tenant, |t| t.settings.clone())
    }

    /// Replaces tenant settings after validation.
    ///
    /// # Errors
    ///
    /// The validation message.
    pub fn set_settings(&self, tenant: &str, settings: GovernanceSettings) -> Result<(), String> {
        settings.validate()?;
        self.with(tenant, |t| t.settings = settings);
        Ok(())
    }

    /// Tenant signals.
    #[must_use]
    pub fn signals(&self, tenant: &str) -> GovernanceSignals {
        self.with(tenant, |t| t.signals.clone())
    }

    /// Merges `update` into the tenant's signals: maps are merged per key,
    /// sets are replaced when non-empty.
    pub fn merge_signals(&self, tenant: &str, update: GovernanceSignals) {
        self.with(tenant, |t| {
            let s = &mut t.signals;
            s.rule_hits.extend(update.rule_hits);
            s.hash_last_seen.extend(update.hash_last_seen);
            for (dst, src) in [
                (&mut s.revoked_publishers, update.revoked_publishers),
                (&mut s.expired_publishers, update.expired_publishers),
                (&mut s.distrusted_publishers, update.distrusted_publishers),
                (&mut s.flagged_hashes, update.flagged_hashes),
                (&mut s.vulnerable_hashes, update.vulnerable_hashes),
            ] {
                if !src.is_empty() {
                    *dst = src;
                }
            }
            if update.fleet_inventory_since_secs.is_some() {
                s.fleet_inventory_since_secs = update.fleet_inventory_since_secs;
            }
        });
    }

    /// Campaigns, newest first.
    #[must_use]
    pub fn campaigns(&self, tenant: &str) -> Vec<ReviewCampaign> {
        let mut v: Vec<ReviewCampaign> =
            self.with(tenant, |t| t.campaigns.values().cloned().collect());
        v.sort_by(|a, b| {
            b.created_at_secs
                .cmp(&a.created_at_secs)
                .then(b.id.cmp(&a.id))
        });
        v
    }

    /// One campaign and its items.
    #[must_use]
    pub fn campaign(&self, tenant: &str, id: &str) -> Option<(ReviewCampaign, Vec<ReviewItem>)> {
        self.with(tenant, |t| {
            let c = t.campaigns.get(id)?.clone();
            let items = t.items.get(id).cloned().unwrap_or_default();
            Some((c, items))
        })
    }

    /// Stores a new campaign with its items.
    pub fn insert_campaign(&self, campaign: ReviewCampaign, items: Vec<ReviewItem>) {
        self.with(&campaign.tenant_id.clone(), |t| {
            t.items.insert(campaign.id.clone(), items);
            t.campaigns.insert(campaign.id.clone(), campaign);
        });
    }

    /// Replaces a campaign and its items.
    pub fn update_campaign(&self, campaign: ReviewCampaign, items: Vec<ReviewItem>) {
        self.insert_campaign(campaign, items);
    }

    /// The open campaign, if any.
    #[must_use]
    pub fn open_campaign(&self, tenant: &str) -> Option<ReviewCampaign> {
        self.campaigns(tenant)
            .into_iter()
            .find(|c| c.status == CampaignStatus::Open)
    }

    /// An attestation.
    #[must_use]
    pub fn attestation(&self, tenant: &str, id: &str) -> Option<Attestation> {
        self.with(tenant, |t| t.attestations.get(id).cloned())
    }

    /// Stores an attestation.
    pub fn insert_attestation(&self, att: Attestation) {
        self.with(&att.body.tenant_id.clone(), |t| {
            t.attestations.insert(att.body.id.clone(), att);
        });
    }

    /// Rule metadata.
    #[must_use]
    pub fn rule_metadata(&self, tenant: &str) -> Vec<RuleGovernance> {
        self.with(tenant, |t| t.rule_meta.values().cloned().collect())
    }

    /// Rule metadata for one object reference.
    #[must_use]
    pub fn rule_meta(&self, tenant: &str, object_ref: &str) -> Option<RuleGovernance> {
        self.with(tenant, |t| t.rule_meta.get(object_ref).cloned())
    }

    /// Records ownership metadata for the rules of a published revision.
    pub fn record_published_rules(
        &self,
        tenant: &str,
        revision: &crate::mgmt::policy_lifecycle::PolicyRevision,
    ) {
        self.with(tenant, |t| {
            let default_review = i64::from(t.settings.default_review_days).saturating_mul(DAY_SECS);
            let max_review = t.settings.max_review_secs();
            for rule in &revision.document.rules {
                let key = rule_ref(&revision.policy_id, &rule.id);
                let created = t
                    .rule_meta
                    .get(&key)
                    .map_or(revision.published_at_secs, |m| m.created_at_secs);
                let cap = created.saturating_add(max_review);
                let review_by = rule
                    .review_by
                    .as_deref()
                    .and_then(parse_review_by)
                    .unwrap_or_else(|| created.saturating_add(default_review))
                    .min(cap);
                let approvers = if revision.approvers.is_empty() {
                    vec![revision.published_by.clone()]
                } else {
                    revision.approvers.clone()
                };
                let entry = t
                    .rule_meta
                    .entry(key.clone())
                    .or_insert_with(|| RuleGovernance {
                        object_ref: key.clone(),
                        policy_id: revision.policy_id.clone(),
                        rule_id: rule.id.clone(),
                        owner: String::new(),
                        justification: String::new(),
                        created_by: revision.author_id.clone(),
                        approved_by: approvers.clone(),
                        ticket_ref: None,
                        created_at_secs: created,
                        review_by_secs: review_by,
                        last_reviewed_at_secs: None,
                        last_reviewed_by: None,
                    });
                entry.owner.clone_from(&rule.owner);
                entry.justification.clone_from(&rule.justification);
                entry.ticket_ref = rule
                    .ticket_ref
                    .clone()
                    .or_else(|| revision.ticket_ref.clone());
                if rule.review_by.is_some() {
                    entry.review_by_secs = review_by;
                }
            }
        });
    }

    /// The review overlay of an object.
    #[must_use]
    pub fn review_state(&self, tenant: &str, object_ref: &str) -> ReviewState {
        self.with(tenant, |t| {
            t.review_state.get(object_ref).cloned().unwrap_or_default()
        })
    }

    /// Records a review of `object_ref`.
    pub fn record_review(
        &self,
        tenant: &str,
        object_ref: &str,
        reviewer: &str,
        at: i64,
        new_review_by: Option<i64>,
    ) {
        self.with(tenant, |t| {
            let s = t.review_state.entry(object_ref.to_owned()).or_default();
            s.last_reviewed_at_secs = Some(at);
            s.last_reviewed_by = Some(reviewer.to_owned());
            if let Some(rb) = new_review_by {
                s.review_by_secs = Some(rb);
            }
            if let Some(meta) = t.rule_meta.get_mut(object_ref) {
                meta.last_reviewed_at_secs = Some(at);
                meta.last_reviewed_by = Some(reviewer.to_owned());
                if let Some(rb) = new_review_by {
                    meta.review_by_secs = rb;
                }
            }
        });
    }

    /// Queues object references for the next campaign.
    pub fn queue_for_next_campaign(&self, tenant: &str, refs: impl IntoIterator<Item = String>) {
        self.with(tenant, |t| t.queued.extend(refs));
    }

    /// Takes the queued references.
    pub fn take_queued(&self, tenant: &str) -> BTreeSet<String> {
        self.with(tenant, |t| std::mem::take(&mut t.queued))
    }

    /// The queued references.
    #[must_use]
    pub fn queued(&self, tenant: &str) -> BTreeSet<String> {
        self.with(tenant, |t| t.queued.clone())
    }

    /// Records "testing after change" evidence.
    pub fn record_test_evidence(&self, tenant: &str, record: TestEvidenceRecord) {
        self.with(tenant, |t| t.test_evidence.push(record));
    }

    /// Test evidence records.
    #[must_use]
    pub fn test_evidence(&self, tenant: &str) -> Vec<TestEvidenceRecord> {
        self.with(tenant, |t| t.test_evidence.clone())
    }

    /// Marks notifications as sent, returning those not sent before.
    pub fn mark_sent(
        &self,
        tenant: &str,
        due: Vec<ScheduledNotification>,
    ) -> Vec<ScheduledNotification> {
        self.with(tenant, |t| {
            due.into_iter()
                .filter(|n| {
                    let key = n.key();
                    match t.sent_notifications.entry(key) {
                        std::collections::btree_map::Entry::Occupied(_) => false,
                        std::collections::btree_map::Entry::Vacant(v) => {
                            v.insert(n.clone());
                            true
                        }
                    }
                })
                .collect()
        })
    }

    /// Notifications already sent for `campaign_id`.
    #[must_use]
    pub fn sent_notifications(
        &self,
        tenant: &str,
        campaign_id: &str,
    ) -> Vec<ScheduledNotification> {
        self.with(tenant, |t| {
            t.sent_notifications
                .values()
                .filter(|n| n.campaign_id == campaign_id)
                .cloned()
                .collect()
        })
    }
}
