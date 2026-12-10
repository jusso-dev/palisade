//! Campaign workflow (#211): build items from an inventory snapshot, record
//! decisions and produce the attestation body on completion. Pure functions
//! of their inputs and `now`, so the workflow runs on a fake clock.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::exceptions::register::RiskLevel;
use serde::{Deserialize, Serialize};

use super::{
    ATTESTATION_SCHEMA, AttestationBody, AttestedItem, CampaignOrigin, CampaignScope,
    CampaignStatus, DAY_SECS, Decision, GovernanceSettings, GovernanceSignals, ItemDecision,
    ItemKind, ReviewCampaign, ReviewItem, ReviewState, RiskSignals, RuleGovernance, rule_ref,
};
use crate::mgmt::policy_lifecycle::PolicyRule;

/// A rule in force, with its policy.
#[derive(Clone, Debug)]
pub struct InventoryRule {
    /// Policy ID.
    pub policy_id: String,
    /// The rule.
    pub rule: PolicyRule,
}

/// A policy exception (E09).
#[derive(Clone, Debug)]
pub struct InventoryException {
    /// Exception ID.
    pub id: String,
    /// Display label.
    pub display: String,
    /// Owner.
    pub owner: String,
    /// Residual risk.
    pub risk_after: RiskLevel,
    /// Approver or risk acceptor.
    pub approver: Option<String>,
    /// Creation (Unix seconds).
    pub created_at_secs: i64,
    /// Whether it still applies (not revoked or expired).
    pub live: bool,
}

/// A trusted installer or updater.
#[derive(Clone, Debug)]
pub struct InventoryInstaller {
    /// Entry ID.
    pub id: String,
    /// Display label.
    pub display: String,
    /// Creation (Unix seconds), when known.
    pub created_at_secs: Option<i64>,
}

/// A privileged role binding (ISM-1647).
#[derive(Clone, Debug)]
pub struct InventoryBinding {
    /// Binding ID.
    pub id: String,
    /// Principal holding the role.
    pub principal_id: String,
    /// Role.
    pub role: String,
    /// Who granted it.
    pub granted_by: Option<String>,
    /// Start (Unix seconds).
    pub valid_from_secs: i64,
}

/// Everything a campaign may review, at one instant.
#[derive(Clone, Debug, Default)]
pub struct Inventory {
    /// Rules in the active revision of each policy.
    pub rules: Vec<InventoryRule>,
    /// Exceptions.
    pub exceptions: Vec<InventoryException>,
    /// Trusted installers and updaters.
    pub installers: Vec<InventoryInstaller>,
    /// Privileged bindings.
    pub bindings: Vec<InventoryBinding>,
    /// Active revision per policy.
    pub policy_versions: BTreeMap<String, i64>,
    /// Assigned policy IDs per computer group.
    pub group_policies: BTreeMap<String, Vec<String>>,
}

/// The item kind of a rule.
#[must_use]
pub fn rule_kind(rule: &PolicyRule) -> ItemKind {
    let t = rule.rule_type.to_ascii_lowercase();
    let allow = rule.action.eq_ignore_ascii_case("allow");
    if t.contains("macro") || (t.contains("publisher") && rule.tags.iter().any(|g| g == "macro")) {
        ItemKind::MacroTrustedPublishers
    } else if allow && t.contains("publisher") {
        ItemKind::TrustedPublishers
    } else if allow && (t.contains("installer") || t.contains("updater")) {
        ItemKind::TrustedInstallers
    } else {
        ItemKind::Rules
    }
}

/// Context the item builder needs besides the inventory.
pub struct BuildContext<'a> {
    /// Tenant settings.
    pub settings: &'a GovernanceSettings,
    /// Signals.
    pub signals: &'a GovernanceSignals,
    /// Rule metadata by object reference.
    pub rule_meta: &'a BTreeMap<String, RuleGovernance>,
    /// References queued for this campaign (included regardless of scope).
    pub queued: &'a BTreeSet<String>,
    /// Whether an owner still resolves in the directory.
    pub owner_exists: &'a dyn Fn(&str) -> bool,
    /// Fallback reviewer group.
    pub fallback_group: Option<&'a str>,
    /// Now (Unix seconds).
    pub now: i64,
}

fn age_days(created: Option<i64>, now: i64) -> Option<i64> {
    created.map(|c| now.saturating_sub(c) / DAY_SECS)
}

fn reviewer_for(owner: &str, ctx: &BuildContext<'_>) -> String {
    let owner = owner.trim();
    if !owner.is_empty() && (ctx.owner_exists)(owner) {
        owner.to_owned()
    } else {
        ctx.fallback_group
            .map_or_else(|| "unassigned".to_owned(), str::to_owned)
    }
}

fn policy_filter(scope: &CampaignScope, inv: &Inventory) -> Option<BTreeSet<String>> {
    let mut allowed: Option<BTreeSet<String>> =
        (!scope.policy_ids.is_empty()).then(|| scope.policy_ids.iter().cloned().collect());
    if !scope.group_ids.is_empty() {
        let via_groups: BTreeSet<String> = scope
            .group_ids
            .iter()
            .filter_map(|g| inv.group_policies.get(g))
            .flatten()
            .cloned()
            .collect();
        allowed = Some(match allowed {
            Some(a) => a.intersection(&via_groups).cloned().collect(),
            None => via_groups,
        });
    }
    allowed
}

/// Builds the items of a new campaign. `next_id` yields item IDs.
#[must_use]
pub fn build_items(
    campaign_id: &str,
    include: &BTreeSet<ItemKind>,
    scope: &CampaignScope,
    inv: &Inventory,
    ctx: &BuildContext<'_>,
    next_id: &mut dyn FnMut() -> String,
) -> Vec<ReviewItem> {
    let allowed = policy_filter(scope, inv);
    let types: BTreeSet<String> = scope
        .rule_types
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let mut items = Vec::new();
    let mut push = |kind: ItemKind,
                    object_ref: String,
                    policy_id: Option<String>,
                    display: String,
                    owner: String,
                    signals: RiskSignals| {
        let high_risk = signals.is_high_risk(ctx.settings);
        items.push(ReviewItem {
            id: next_id(),
            campaign_id: campaign_id.to_owned(),
            kind,
            reviewer: reviewer_for(&owner, ctx),
            object_ref,
            policy_id,
            display,
            owner,
            signals,
            high_risk,
            decision: None,
        });
    };

    for r in &inv.rules {
        if !r.rule.enabled {
            continue;
        }
        let object_ref = rule_ref(&r.policy_id, &r.rule.id);
        let kind = rule_kind(&r.rule);
        let queued = ctx.queued.contains(&object_ref);
        let in_scope = include.contains(&kind)
            && allowed.as_ref().is_none_or(|a| a.contains(&r.policy_id))
            && (types.is_empty() || types.contains(&r.rule.rule_type.to_ascii_lowercase()));
        if !(in_scope || queued) {
            continue;
        }
        let meta = ctx.rule_meta.get(&object_ref);
        let mut signals = ctx.signals.for_rule(&r.rule);
        signals.age_days = age_days(meta.map(|m| m.created_at_secs), ctx.now);
        signals.approver = meta
            .map(|m| m.approved_by.join(";"))
            .filter(|a| !a.is_empty());
        push(
            kind,
            object_ref,
            Some(r.policy_id.clone()),
            r.rule.name.clone(),
            r.rule.owner.clone(),
            signals,
        );
    }
    for e in inv.exceptions.iter().filter(|e| e.live) {
        let object_ref = format!("exception:{}", e.id);
        if !(include.contains(&ItemKind::Exceptions) || ctx.queued.contains(&object_ref)) {
            continue;
        }
        let signals = RiskSignals {
            age_days: age_days(Some(e.created_at_secs), ctx.now),
            approver: e.approver.clone(),
            risk_after: Some(e.risk_after),
            ..RiskSignals::default()
        };
        push(
            ItemKind::Exceptions,
            object_ref,
            None,
            e.display.clone(),
            e.owner.clone(),
            signals,
        );
    }
    for i in &inv.installers {
        let object_ref = format!("installer:{}", i.id);
        if !(include.contains(&ItemKind::TrustedInstallers) || ctx.queued.contains(&object_ref)) {
            continue;
        }
        let signals = RiskSignals {
            age_days: age_days(i.created_at_secs, ctx.now),
            ..RiskSignals::default()
        };
        push(
            ItemKind::TrustedInstallers,
            object_ref,
            None,
            i.display.clone(),
            String::new(),
            signals,
        );
    }
    for b in &inv.bindings {
        let object_ref = format!("binding:{}", b.id);
        if !(include.contains(&ItemKind::PrivilegedAccounts) || ctx.queued.contains(&object_ref)) {
            continue;
        }
        let signals = RiskSignals {
            age_days: age_days(Some(b.valid_from_secs), ctx.now),
            approver: b.granted_by.clone(),
            ..RiskSignals::default()
        };
        push(
            ItemKind::PrivilegedAccounts,
            object_ref,
            None,
            format!("{} holds {}", b.principal_id, b.role),
            b.granted_by.clone().unwrap_or_default(),
            signals,
        );
    }
    items
}

/// A request to create a campaign.
#[derive(Clone, Debug, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct NewCampaign {
    /// Name (defaults to `Ruleset review <date>`).
    pub name: Option<String>,
    /// Scope.
    pub scope: CampaignScope,
    /// Kinds (default: all).
    pub include: Vec<ItemKind>,
    /// Due date (Unix seconds; default: now + campaign duration).
    pub due_at_secs: Option<i64>,
    /// Fallback reviewer group.
    pub fallback_group: Option<String>,
}

/// Why a campaign request or decision was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkflowError {
    /// Input out of range.
    Invalid(String),
    /// The campaign is not open.
    NotOpen,
    /// No such item.
    UnknownItem,
    /// The item already has a decision.
    AlreadyDecided,
    /// A comment is required for this decision.
    CommentRequired,
    /// Not every item has a decision.
    Incomplete(usize),
}

impl core::fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Invalid(m) => f.write_str(m),
            Self::NotOpen => f.write_str("the campaign is not open"),
            Self::UnknownItem => f.write_str("no such review item in this campaign"),
            Self::AlreadyDecided => f.write_str("the item already has a decision"),
            Self::CommentRequired => {
                f.write_str("a comment is required to attest or renew a high-risk item")
            }
            Self::Incomplete(n) => write!(f, "{n} item(s) still need a decision"),
        }
    }
}

/// Builds the campaign record for `req` (without items).
///
/// # Errors
///
/// [`WorkflowError::Invalid`] if the due date is not after `now` or beyond
/// the review horizon.
#[allow(clippy::too_many_arguments)]
pub fn new_campaign(
    id: String,
    tenant_id: &str,
    req: &NewCampaign,
    origin: CampaignOrigin,
    created_by: &str,
    settings: &GovernanceSettings,
    policy_versions: BTreeMap<String, i64>,
    now: i64,
) -> Result<ReviewCampaign, WorkflowError> {
    let default_due =
        now.saturating_add(i64::from(settings.campaign_duration_days).saturating_mul(DAY_SECS));
    let due = req.due_at_secs.unwrap_or(default_due);
    if due <= now || due > now.saturating_add(settings.max_review_secs()) {
        return Err(WorkflowError::Invalid(
            "due_at_secs must be in the future and within the review horizon".to_owned(),
        ));
    }
    let include: BTreeSet<ItemKind> = if req.include.is_empty() {
        ItemKind::ALL.into_iter().collect()
    } else {
        req.include.iter().copied().collect()
    };
    let name = req
        .name
        .clone()
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| {
            let date = jiff::Timestamp::from_second(now)
                .map(|t| t.strftime("%Y-%m-%d").to_string())
                .unwrap_or_default();
            format!("Ruleset review {date}")
        });
    if name.chars().count() > 200 {
        return Err(WorkflowError::Invalid("name is too long".to_owned()));
    }
    Ok(ReviewCampaign {
        id,
        tenant_id: tenant_id.to_owned(),
        name,
        scope: req.scope.clone(),
        include,
        created_at_secs: now,
        due_at_secs: due,
        fallback_group: req
            .fallback_group
            .clone()
            .or_else(|| settings.fallback_group.clone()),
        status: CampaignStatus::Open,
        origin,
        created_by: created_by.to_owned(),
        policy_versions_before: policy_versions,
        completed_at_secs: None,
        attestation_id: None,
    })
}

/// A decision request.
#[derive(Clone, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    /// Item ID.
    pub item_id: String,
    /// Decision.
    pub decision: Decision,
    /// Comment (required for attest and renew on high-risk items).
    #[serde(default)]
    pub comment: Option<String>,
    /// New review deadline for renew (Unix seconds; default now + default horizon).
    #[serde(default)]
    pub new_review_by_secs: Option<i64>,
}

/// Validates `req` against `item` and returns the decision to record
/// (`change_ref` is filled in by the caller for modify and retire).
///
/// # Errors
///
/// [`WorkflowError`] when the campaign is closed, the item is decided, a
/// required comment is missing, or a renewal date is out of range.
pub fn decide(
    campaign: &ReviewCampaign,
    item: &ReviewItem,
    req: &DecisionRequest,
    reviewer_id: &str,
    settings: &GovernanceSettings,
    now: i64,
) -> Result<ItemDecision, WorkflowError> {
    if campaign.status != CampaignStatus::Open {
        return Err(WorkflowError::NotOpen);
    }
    if item.decision.is_some() {
        return Err(WorkflowError::AlreadyDecided);
    }
    let comment = req
        .comment
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_owned);
    if comment.as_ref().is_some_and(|c| c.chars().count() > 2000) {
        return Err(WorkflowError::Invalid("comment is too long".to_owned()));
    }
    if matches!(req.decision, Decision::Attest | Decision::Renew)
        && item.high_risk
        && settings.require_comment_on_high_risk
        && comment.is_none()
    {
        return Err(WorkflowError::CommentRequired);
    }
    let new_review_by = match req.decision {
        Decision::Renew => {
            let at = req.new_review_by_secs.unwrap_or_else(|| {
                now.saturating_add(i64::from(settings.default_review_days).saturating_mul(DAY_SECS))
            });
            if at <= now || at > now.saturating_add(settings.max_review_secs()) {
                return Err(WorkflowError::Invalid(format!(
                    "new_review_by_secs must be in the future and within {} days",
                    settings.max_review_days
                )));
            }
            Some(at)
        }
        _ if req.new_review_by_secs.is_some() => {
            return Err(WorkflowError::Invalid(
                "new_review_by_secs applies to renew only".to_owned(),
            ));
        }
        _ => None,
    };
    Ok(ItemDecision {
        decision: req.decision,
        reviewer_id: reviewer_id.to_owned(),
        decided_at_secs: now,
        comment,
        new_review_by_secs: new_review_by,
        change_ref: None,
    })
}

/// Marks `campaign` completed and builds the attestation body.
///
/// # Errors
///
/// [`WorkflowError::NotOpen`] or [`WorkflowError::Incomplete`].
pub fn complete(
    campaign: &mut ReviewCampaign,
    items: &[ReviewItem],
    attestation_id: String,
    policy_versions_after: BTreeMap<String, i64>,
    now: i64,
) -> Result<AttestationBody, WorkflowError> {
    if campaign.status != CampaignStatus::Open {
        return Err(WorkflowError::NotOpen);
    }
    let pending = items.iter().filter(|i| i.decision.is_none()).count();
    if pending > 0 {
        return Err(WorkflowError::Incomplete(pending));
    }
    let attested: Vec<AttestedItem> = items
        .iter()
        .filter_map(|i| {
            let d = i.decision.as_ref()?;
            Some(AttestedItem {
                item_id: i.id.clone(),
                kind: i.kind,
                object_ref: i.object_ref.clone(),
                display: i.display.clone(),
                owner: i.owner.clone(),
                high_risk: i.high_risk,
                decision: d.decision,
                reviewer_id: d.reviewer_id.clone(),
                decided_at_secs: d.decided_at_secs,
                comment: d.comment.clone(),
                new_review_by_secs: d.new_review_by_secs,
                change_ref: d.change_ref.clone(),
            })
        })
        .collect();
    let reviewers = attested.iter().map(|a| a.reviewer_id.clone()).collect();
    campaign.status = CampaignStatus::Completed;
    campaign.completed_at_secs = Some(now);
    campaign.attestation_id = Some(attestation_id.clone());
    Ok(AttestationBody {
        schema: ATTESTATION_SCHEMA.to_owned(),
        id: attestation_id,
        tenant_id: campaign.tenant_id.clone(),
        campaign_id: campaign.id.clone(),
        campaign_name: campaign.name.clone(),
        campaign_created_at_secs: campaign.created_at_secs,
        campaign_due_at_secs: campaign.due_at_secs,
        completed_at_secs: now,
        items: attested,
        reviewers,
        policy_versions_before: campaign.policy_versions_before.clone(),
        policy_versions_after,
    })
}

/// When the next scheduled campaign is due to start: the anniversary
/// (cadence) of the last completion, or of the oldest governed rule when
/// no campaign has completed yet. `None` when nothing is governed yet.
#[must_use]
pub fn next_scheduled_at(
    campaigns: &[ReviewCampaign],
    rule_meta: &[RuleGovernance],
    settings: &GovernanceSettings,
) -> Option<i64> {
    let cadence = i64::from(settings.campaign_cadence_days).saturating_mul(DAY_SECS);
    let anchor = campaigns
        .iter()
        .filter_map(|c| c.completed_at_secs)
        .max()
        .or_else(|| rule_meta.iter().map(|m| m.created_at_secs).min())?;
    Some(anchor.saturating_add(cadence))
}

/// Whether a scheduled campaign should be created at `now`.
#[must_use]
pub fn should_schedule(
    campaigns: &[ReviewCampaign],
    rule_meta: &[RuleGovernance],
    settings: &GovernanceSettings,
    now: i64,
) -> bool {
    settings.auto_campaigns
        && !campaigns.iter().any(|c| c.status == CampaignStatus::Open)
        && next_scheduled_at(campaigns, rule_meta, settings).is_some_and(|at| now >= at)
}

/// Items still waiting for `reviewer` in open campaigns, as review prompts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ReviewPrompt {
    /// Campaign ID.
    pub campaign_id: String,
    /// Campaign name.
    pub campaign_name: String,
    /// Due (Unix seconds).
    pub due_at_secs: i64,
    /// Whether the campaign is overdue.
    pub overdue: bool,
    /// Whether escalation has started (due minus 7 days).
    pub escalated: bool,
    /// Pending items for the caller.
    pub pending_items: usize,
}

/// Review prompts for a reviewer identified by any of `identities`.
#[must_use]
pub fn prompts_for(
    campaigns: &[(ReviewCampaign, Vec<ReviewItem>)],
    identities: &[&str],
    include_groups: bool,
    now: i64,
) -> Vec<ReviewPrompt> {
    campaigns
        .iter()
        .filter(|(c, _)| c.status == CampaignStatus::Open)
        .filter_map(|(c, items)| {
            let pending = items
                .iter()
                .filter(|i| i.decision.is_none())
                .filter(|i| {
                    identities
                        .iter()
                        .any(|id| i.reviewer.eq_ignore_ascii_case(id))
                        || (include_groups && i.reviewer.starts_with("group:"))
                })
                .count();
            (pending > 0).then(|| ReviewPrompt {
                campaign_id: c.id.clone(),
                campaign_name: c.name.clone(),
                due_at_secs: c.due_at_secs,
                overdue: c.is_overdue(now),
                escalated: now >= c.due_at_secs.saturating_sub(super::ESCALATION_LEAD_SECS),
                pending_items: pending,
            })
        })
        .collect()
}

/// Effective review deadline of a rule: the renewal overlay, else its metadata.
#[must_use]
pub fn effective_review_by(meta: Option<&RuleGovernance>, state: &ReviewState) -> Option<i64> {
    state.review_by_secs.or(meta.map(|m| m.review_by_secs))
}
