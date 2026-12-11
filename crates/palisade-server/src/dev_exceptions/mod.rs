//! Developer exemptions register, expiry alerting, ISM-1582 annual review
//! campaigns, unused-exception retirement scanning, and E17 "Developer
//! workstations" evidence pack generator (#172).

#![forbid(unsafe_code)]

pub mod campaigns;
pub mod evidence;
pub mod routes;
pub mod store;

#[cfg(test)]
mod tests;

pub use campaigns::{
    CampaignDecisionInput, CampaignDecisionRecord, CampaignItem, CampaignStatus, CampaignStore,
    DEFAULT_CAMPAIGN_DUE_DAYS, DEFAULT_USAGE_WINDOW_DAYS, ReviewCampaign, ReviewDecisionAction,
};
pub use evidence::{
    ActiveExceptionSummary, BlocklistConflictRecord, CategoryExceptionSummary, DEV_EVIDENCE_SCHEMA,
    DevAllowEventSample, DevAllowEventSummary, DevDeviceSnapshot, DevEvidenceInput,
    DevModeSessionStats, DeveloperWorkstationsEvidence, OutcomeCounts, OverdueExceptionRecord,
    SigningPipelineCoverage, generate_developer_workstations_evidence, snapshot_from_state,
};
pub use store::{
    DEFAULT_ALERT_DAYS, DEFAULT_UNUSED_DAYS, DevExceptionStore, DevExceptionStoreError,
    DevModeSessionRecord, ExceptionPatch, ExceptionUsageHit, ExceptionUsageStats, ExpiryAlert,
    ExpiryAlertKind, ExpirySweepResult, InternalProductTrustMethod, InternalProductTrustRecord,
    UnmanagedEnvironmentRecord, UnusedExceptionFinding, UnusedScanResult,
};

/// Server-side developer exceptions service owned by [`crate::mgmt::MgmtState`].
#[derive(Debug, Default)]
pub struct DevExceptionService {
    /// Tenant-scoped developer exception register, usage telemetry, and alerts.
    pub store: DevExceptionStore,
    /// Annual ISM-1582 developer-exception review campaign store.
    pub campaigns: CampaignStore,
}
