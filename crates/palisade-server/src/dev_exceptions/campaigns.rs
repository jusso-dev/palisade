//! Annual ISM-1582 developer-exception review campaigns (#172).
//!
//! Each campaign snapshots all active and expired developer exceptions in a
//! tenant, computes 90-day usage statistics (hit counts, distinct users,
//! distinct devices), flags unused exceptions, and tracks `attest`, `renew`,
//! and `retire` decisions for ISM-1582 assessor evidence.

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::BTreeMap;
use std::sync::PoisonError;

use palisade_policy::devrisk::{DevExceptionCategory, DevExceptionStatus, SECS_PER_DAY};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::store::{DEFAULT_UNUSED_DAYS, DevExceptionStore, DevExceptionStoreError};

/// Default usage lookback window for review campaign statistics: 90 days (#172).
pub const DEFAULT_USAGE_WINDOW_DAYS: u32 = 90;

/// Default campaign completion deadline offset: 30 days from creation.
pub const DEFAULT_CAMPAIGN_DUE_DAYS: u32 = 30;

/// Lifecycle state of an ISM-1582 developer-exception review campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CampaignStatus {
    /// Campaign is accepting review decisions.
    Open,
    /// Every snapshotted exception has a recorded decision.
    Completed,
}

/// Reviewer action recorded on one campaign item (#172).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecisionAction {
    /// Attest that an active exception remains justified and compensated.
    Attest,
    /// Renew an active or expired exception for a new review cycle (`<= 365 days`).
    Renew,
    /// Permanently retire the exception.
    Retire,
}

/// Request payload to record a decision on one campaign item.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CampaignDecisionInput {
    /// Exception ID being decided.
    pub exception_id: String,
    /// Reviewer action (`attest`, `renew`, or `retire`).
    pub action: ReviewDecisionAction,
    /// Reviewer rationale / evidence notes.
    #[serde(default)]
    pub notes: String,
    /// Next review timestamp (required for `renew`, must be `<= 365 days`).
    pub next_review_by: Option<i64>,
    /// Approver role (optional for `renew`, defaults to `"Security Reviewer"`).
    pub approver_role: Option<String>,
    /// Authority accepting residual risk (required for `renew`).
    pub residual_risk_accepted_by: Option<String>,
}

/// Immutable record of the decision taken on one campaign item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CampaignDecisionRecord {
    /// Action taken (`attest`, `renew`, or `retire`).
    pub action: ReviewDecisionAction,
    /// Principal who recorded the decision.
    pub decided_by: String,
    /// Decision timestamp (Unix seconds).
    pub decided_at: i64,
    /// Reviewer notes.
    pub notes: String,
    /// Updated review deadline when `action == Renew`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_review_by: Option<i64>,
}

/// One developer exception snapshotted inside a [`ReviewCampaign`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CampaignItem {
    /// Developer exception ID.
    pub exception_id: String,
    /// Exception title at campaign open.
    pub title: String,
    /// Exception category.
    pub category: DevExceptionCategory,
    /// Exception status at campaign open.
    pub status_at_open: DevExceptionStatus,
    /// Review deadline at campaign open.
    pub review_by: i64,
    /// Allow hits observed in the usage window (default 90 days).
    pub hits_in_window: u64,
    /// Distinct users observed in the usage window.
    pub distinct_users: u64,
    /// Distinct devices observed in the usage window.
    pub distinct_devices: u64,
    /// Timestamp of the last recorded hit, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit_at: Option<i64>,
    /// Whether the exception had zero hits in the unused-scan window (default 60 days).
    pub flagged_unused: bool,
    /// Recorded reviewer decision, once completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<CampaignDecisionRecord>,
}

/// Annual ISM-1582 developer-exception review campaign (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReviewCampaign {
    /// Unique campaign identifier.
    pub id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Human-readable campaign title.
    pub title: String,
    /// ISM control satisfied by this campaign (`ISM-1582`).
    pub ism_control: String,
    /// Principal who opened the campaign.
    pub created_by: String,
    /// Campaign open timestamp (Unix seconds).
    pub created_at: i64,
    /// Target completion timestamp (Unix seconds).
    pub due_at: i64,
    /// Usage statistics window in days (default 90).
    pub usage_window_days: u32,
    /// Current campaign lifecycle status.
    pub status: CampaignStatus,
    /// Completion timestamp once every item is decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<i64>,
    /// Snapshotted developer exceptions with 90-day usage stats and decisions.
    pub items: Vec<CampaignItem>,
}

/// Thread-safe store of ISM-1582 developer-exception review campaigns.
#[derive(Debug, Default)]
pub struct CampaignStore {
    by_tenant: Tracked<BTreeMap<String, BTreeMap<String, ReviewCampaign>>>,
}

impl CampaignStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.by_tenant, "developer_campaign", self, |k, _| Some(
                k.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, BTreeMap<String, ReviewCampaign>>> {
        self.by_tenant
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates a new review campaign snapshotting all `Active` and `Expired`
    /// developer exceptions in `tenant_id` with 90-day usage statistics.
    #[allow(clippy::too_many_arguments)]
    pub fn create_campaign(
        &self,
        tenant_id: &str,
        id: String,
        title: String,
        created_by: String,
        now_secs: i64,
        due_at: i64,
        usage_window_days: u32,
        store: &DevExceptionStore,
    ) -> Result<ReviewCampaign, DevExceptionStoreError> {
        if title.trim().is_empty() {
            return Err(DevExceptionStoreError::Validation(
                "campaign title must not be empty".to_owned(),
            ));
        }
        if due_at <= now_secs {
            return Err(DevExceptionStoreError::Validation(
                "campaign due_at must be strictly after creation time".to_owned(),
            ));
        }
        if !(1..=365).contains(&usage_window_days) {
            return Err(DevExceptionStoreError::Validation(
                "usage_window_days must be between 1 and 365".to_owned(),
            ));
        }

        let since_secs =
            now_secs.saturating_sub(i64::from(usage_window_days).saturating_mul(SECS_PER_DAY));
        let unused_scan = store.scan_unused(tenant_id, DEFAULT_UNUSED_DAYS, now_secs);
        let unused_ids: std::collections::BTreeSet<String> = unused_scan
            .flagged_for_retirement
            .into_iter()
            .map(|f| f.exception_id)
            .collect();

        let exceptions = store.list_exceptions(tenant_id, None, None);
        let mut items = Vec::new();
        for exc in exceptions {
            if !matches!(
                exc.status,
                DevExceptionStatus::Active | DevExceptionStatus::Expired
            ) {
                continue;
            }
            let stats = store.usage_stats(tenant_id, &exc.id, since_secs, now_secs);
            items.push(CampaignItem {
                exception_id: exc.id.clone(),
                title: exc.title,
                category: exc.category,
                status_at_open: exc.status,
                review_by: exc.review_by,
                hits_in_window: stats.hits,
                distinct_users: stats.distinct_users,
                distinct_devices: stats.distinct_devices,
                last_hit_at: stats.last_hit_at,
                flagged_unused: unused_ids.contains(&exc.id),
                decision: None,
            });
        }

        let status = if items.is_empty() {
            CampaignStatus::Completed
        } else {
            CampaignStatus::Open
        };
        let completed_at = (status == CampaignStatus::Completed).then_some(now_secs);

        let campaign = ReviewCampaign {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            title,
            ism_control: "ISM-1582".to_owned(),
            created_by,
            created_at: now_secs,
            due_at,
            usage_window_days,
            status,
            completed_at,
            items,
        };

        let mut guard = self.lock();
        guard
            .entry(tenant_id.to_owned())
            .or_default()
            .insert(id, campaign.clone());
        Ok(campaign)
    }

    /// Lists all review campaigns for `tenant_id`.
    #[must_use]
    pub fn list_campaigns(&self, tenant_id: &str) -> Vec<ReviewCampaign> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Retrieves a single review campaign by ID.
    #[must_use]
    pub fn get_campaign(&self, tenant_id: &str, id: &str) -> Option<ReviewCampaign> {
        let guard = self.lock();
        guard.get(tenant_id).and_then(|m| m.get(id)).cloned()
    }

    /// Records an `attest`, `renew`, or `retire` decision on one campaign item
    /// and applies the corresponding lifecycle update in `store`.
    pub fn record_decision(
        &self,
        tenant_id: &str,
        campaign_id: &str,
        decided_by: &str,
        now_secs: i64,
        input: CampaignDecisionInput,
        store: &DevExceptionStore,
    ) -> Result<ReviewCampaign, DevExceptionStoreError> {
        let mut guard = self.lock();
        let campaigns = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(campaign_id.to_owned()))?;
        let campaign = campaigns
            .get_mut(campaign_id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(campaign_id.to_owned()))?;

        if campaign.status == CampaignStatus::Completed {
            return Err(DevExceptionStoreError::Conflict(format!(
                "campaign `{campaign_id}` is already completed"
            )));
        }

        let item = campaign
            .items
            .iter_mut()
            .find(|i| i.exception_id == input.exception_id)
            .ok_or_else(|| {
                DevExceptionStoreError::NotFound(format!(
                    "exception `{}` is not part of campaign `{campaign_id}`",
                    input.exception_id
                ))
            })?;

        let new_review_by = match input.action {
            ReviewDecisionAction::Attest => {
                let exc = store
                    .get_exception(tenant_id, &input.exception_id)
                    .ok_or_else(|| DevExceptionStoreError::NotFound(input.exception_id.clone()))?;
                if !exc.is_active_at(now_secs) {
                    return Err(DevExceptionStoreError::Conflict(format!(
                        "cannot attest non-active or expired exception `{}`; renew or retire instead",
                        input.exception_id
                    )));
                }
                None
            }
            ReviewDecisionAction::Renew => {
                let next_review = input.next_review_by.ok_or_else(|| {
                    DevExceptionStoreError::Validation(
                        "`next_review_by` is required when renewing an exception".to_owned(),
                    )
                })?;
                let accepted_by = input
                    .residual_risk_accepted_by
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        DevExceptionStoreError::Validation(
                            "`residual_risk_accepted_by` is required when renewing an exception"
                                .to_owned(),
                        )
                    })?;
                let role = input
                    .approver_role
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Security Reviewer".to_owned());
                store.renew_exception(
                    tenant_id,
                    &input.exception_id,
                    decided_by,
                    role,
                    accepted_by,
                    now_secs,
                    next_review,
                )?;
                Some(next_review)
            }
            ReviewDecisionAction::Retire => {
                store.retire_exception(tenant_id, &input.exception_id)?;
                None
            }
        };

        item.decision = Some(CampaignDecisionRecord {
            action: input.action,
            decided_by: decided_by.to_owned(),
            decided_at: now_secs,
            notes: input.notes,
            new_review_by,
        });

        if campaign.items.iter().all(|i| i.decision.is_some()) {
            campaign.status = CampaignStatus::Completed;
            campaign.completed_at = Some(now_secs);
        }

        Ok(campaign.clone())
    }
}
