//! Tenant-scoped rollup store for privilege discovery, privilege monitoring,
//! and local-admin inventory (#160).
//!
//! Provides:
//! - Applications, Endpoints, and Users views with full drill-down
//! - "Hide application" suppression and restoration
//! - New-apps-first-seen dashboard split by admin-rights-detected vs standard
//! - Local-admin counts per host, hosts exceeding a threshold, users who are
//!   admin somewhere, and pre-removal backup snapshot exports

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::PoisonError;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::recommend::{derive_minimum_rights, is_lolbin};
use super::{
    AggregatedProcessRecord, BuiltinAdminPosture, DEFAULT_RETENTION_DAYS, DiscoveryPolicyConfig,
    DiscoveryUploadBatch, ElevationSource, GroupChangeKind, GroupMembershipChangeEvent,
    HostAdminInventorySnapshot, ImageIdentity, MAX_DISCOVERY_WINDOW_DAYS,
    MAX_UPLOAD_INTERVAL_MINUTES, MIN_UPLOAD_INTERVAL_MINUTES, MemberClassification,
    MembershipSource, MinimumRightsAnalysis, OperationCategory, ParentProcessRef,
    PreRemovalBackupReport, PrivilegedOperationKind, ProcessMonitorReport, RequestedExecutionLevel,
    SensitivePrivilege, UacPromptRecord,
};
use crate::redact::redact_text;

const SECS_PER_DAY: i64 = 86_400;
const MAX_CMDLINE_SAMPLES_PER_APP: usize = 20;
const MAX_PARENT_CHAINS_PER_APP: usize = 10;
const MAX_UAC_RECORDS_PER_APP: usize = 100;
const MAX_GROUP_CHANGES_PER_TENANT: usize = 2000;
const ADMINISTRATORS_GROUP_SID: &str = "S-1-5-32-544";

/// Validation error returned when updating [`DiscoveryPolicyConfig`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Discovery enabled without a future `end_time_secs`.
    MissingOrExpiredEndTime,
    /// Discovery window exceeds 90 days.
    WindowExceedsMaxDays,
    /// Upload interval out of `[5, 1440]`.
    InvalidUploadInterval,
    /// `max_records_per_process` or `retention_days` is zero.
    InvalidLimit(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOrExpiredEndTime => {
                write!(f, "end_time_secs must be set in the future when enabled")
            }
            Self::WindowExceedsMaxDays => {
                write!(
                    f,
                    "discovery window cannot exceed {MAX_DISCOVERY_WINDOW_DAYS} days"
                )
            }
            Self::InvalidUploadInterval => write!(
                f,
                "upload_interval_minutes must be between {MIN_UPLOAD_INTERVAL_MINUTES} and {MAX_UPLOAD_INTERVAL_MINUTES}"
            ),
            Self::InvalidLimit(field) => write!(f, "{field} must be greater than zero"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Aggregated server-side privilege monitoring facts for one application.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppMonitoringSummary {
    /// Per-category total operation counts across monitored runs.
    pub category_counts: BTreeMap<OperationCategory, u64>,
    /// Union of protected file roots written.
    pub file_roots: Vec<String>,
    /// Union of protected registry subtrees written.
    pub registry_roots: Vec<String>,
    /// Union of services manipulated.
    pub services: Vec<String>,
    /// Union of service operation kinds observed.
    pub service_kinds: BTreeSet<PrivilegedOperationKind>,
    /// Union of sensitive privileges exercised.
    pub privileges: Vec<SensitivePrivilege>,
    /// Whether any driver load was observed.
    pub driver_load_observed: bool,
    /// Most recent monitoring report timestamp (UTC epoch seconds).
    pub last_monitored_secs: i64,
    /// Number of monitored process reports merged.
    pub monitored_runs: u64,
}

/// Per-endpoint launch breakdown inside an application drill-down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppEndpointBreakdown {
    /// Endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Elevated launches on this endpoint.
    pub launches: u64,
    /// Last seen timestamp on this endpoint.
    pub last_seen_secs: i64,
}

/// Per-user launch breakdown inside an application drill-down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AppUserBreakdown {
    /// User SID.
    pub user_sid: String,
    /// User display name.
    pub user_name: String,
    /// Elevated launches by this user.
    pub launches: u64,
    /// Last seen timestamp for this user.
    pub last_seen_secs: i64,
}

/// Internal rollup record for one discovered application (admin or standard).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ApplicationRecord {
    /// URL-safe deterministic identifier (`app_<16 hex>`).
    pub app_id: String,
    /// Canonical grouping key.
    pub canonical_key: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Representative image identity.
    pub image: ImageIdentity,
    /// Distinct observed file paths.
    pub path_samples: BTreeSet<String>,
    /// True if seen running with administrative/elevated token or UAC prompt.
    pub admin_rights_detected: bool,
    /// Observed manifest execution level.
    pub requested_execution_level: RequestedExecutionLevel,
    /// True if an OS administrative component.
    pub is_os_component: bool,
    /// True if matched by LOLBin / interpreter index.
    pub is_lolbin: bool,
    /// Whether hidden from default views and recommendations.
    pub hidden: bool,
    /// Reason provided when hidden.
    pub hidden_reason: Option<String>,
    /// Actor who hid the application.
    pub hidden_by: Option<String>,
    /// Timestamp when hidden.
    pub hidden_at_secs: Option<i64>,
    /// Total elevated/admin launches.
    pub total_admin_launches: u64,
    /// Total standard-user launches.
    pub total_standard_launches: u64,
    /// Total UAC prompts observed for this app.
    pub uac_prompt_count: u64,
    /// Earliest discovery timestamp (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// Earliest execution timestamp (UTC epoch seconds).
    pub first_executed_secs: i64,
    /// Most recent timestamp (UTC epoch seconds).
    pub last_seen_secs: i64,
    /// Observed elevation sources.
    pub elevation_sources: BTreeSet<ElevationSource>,
    /// Per-host breakdown (`host_id -> (hostname, launches, last_seen)`).
    pub hosts: BTreeMap<String, (String, u64, i64)>,
    /// Per-user breakdown (`user_sid_lower -> (user_sid, user_name, launches, last_seen)`).
    pub users: BTreeMap<String, (String, String, u64, i64)>,
    /// Redacted command-line samples.
    pub cmdline_samples: Vec<String>,
    /// Sample ancestor chains (max 3 levels each).
    pub parent_chains: Vec<Vec<ParentProcessRef>>,
    /// Recent UAC prompt records for this app.
    pub uac_prompts: Vec<UacPromptRecord>,
    /// Merged privilege monitoring data, if any.
    pub monitoring: Option<AppMonitoringSummary>,
}

impl ApplicationRecord {
    /// Builds the list-view [`ApplicationSummary`] for this record.
    #[must_use]
    pub fn to_summary(&self) -> ApplicationSummary {
        ApplicationSummary {
            app_id: self.app_id.clone(),
            display_name: self.display_name.clone(),
            path_samples: self.path_samples.iter().cloned().collect(),
            sha256: self.image.sha256.clone(),
            publisher: self.image.publisher.clone(),
            product: self.image.product.clone(),
            version: self.image.version.clone(),
            original_filename: self.image.original_filename.clone(),
            file_type: self.image.file_type.clone(),
            admin_rights_detected: self.admin_rights_detected,
            requires_elevation: self.requested_execution_level
                == RequestedExecutionLevel::RequireAdministrator
                || self.admin_rights_detected,
            requested_execution_level: self.requested_execution_level,
            is_os_component: self.is_os_component,
            is_lolbin: self.is_lolbin,
            hidden: self.hidden,
            total_launches: self.total_admin_launches,
            standard_launches: self.total_standard_launches,
            host_count: self.hosts.len(),
            user_count: self.users.len(),
            uac_prompt_count: self.uac_prompt_count,
            first_seen_secs: self.first_seen_secs,
            first_executed_secs: self.first_executed_secs,
            last_seen_secs: self.last_seen_secs,
            elevation_sources: self.elevation_sources.iter().copied().collect(),
            minimum_rights: self.monitoring.as_ref().map(derive_minimum_rights),
        }
    }

    /// Builds the full [`ApplicationDrilldown`] for this record.
    #[must_use]
    pub fn to_drilldown(&self) -> ApplicationDrilldown {
        let mut endpoints: Vec<AppEndpointBreakdown> = self
            .hosts
            .iter()
            .map(
                |(host_id, (hostname, launches, last_seen_secs))| AppEndpointBreakdown {
                    host_id: host_id.clone(),
                    hostname: hostname.clone(),
                    launches: *launches,
                    last_seen_secs: *last_seen_secs,
                },
            )
            .collect();
        endpoints.sort_by(|a, b| {
            b.launches
                .cmp(&a.launches)
                .then(a.hostname.cmp(&b.hostname))
        });

        let mut users: Vec<AppUserBreakdown> = self
            .users
            .values()
            .map(|(sid, name, launches, last_seen_secs)| AppUserBreakdown {
                user_sid: sid.clone(),
                user_name: name.clone(),
                launches: *launches,
                last_seen_secs: *last_seen_secs,
            })
            .collect();
        users.sort_by(|a, b| {
            b.launches
                .cmp(&a.launches)
                .then(a.user_name.cmp(&b.user_name))
        });

        ApplicationDrilldown {
            summary: self.to_summary(),
            hidden_reason: self.hidden_reason.clone(),
            hidden_by: self.hidden_by.clone(),
            hidden_at_secs: self.hidden_at_secs,
            endpoints,
            users,
            cmdline_samples: self.cmdline_samples.clone(),
            parent_chains: self.parent_chains.clone(),
            uac_prompts: self.uac_prompts.clone(),
            monitoring: self.monitoring.clone(),
        }
    }
}

/// Filter parameters for the Applications console view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplicationFilter {
    /// Include hidden applications (default `false`).
    pub include_hidden: bool,
    /// Include standard-only (non-admin) apps (default `false`, showing admin-detected apps).
    pub include_standard_only: bool,
    /// Optional case-insensitive publisher substring filter.
    pub publisher: Option<String>,
    /// Optional OS-component filter.
    pub is_os_component: Option<bool>,
    /// Optional free-text search across display name, path, publisher, and product.
    pub search: Option<String>,
}

/// Row in the Applications view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApplicationSummary {
    /// Stable URL-safe application ID.
    pub app_id: String,
    /// Display name.
    pub display_name: String,
    /// Observed file paths.
    pub path_samples: Vec<String>,
    /// SHA-256 digest, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified publisher CN, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE `ProductName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// PE `FileVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// PE `OriginalFileName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// Coarse file type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_type: Option<String>,
    /// Whether seen launched with administrative privileges.
    pub admin_rights_detected: bool,
    /// Whether the app requires elevation (manifest or observed admin token).
    pub requires_elevation: bool,
    /// Manifest `requestedExecutionLevel`.
    pub requested_execution_level: RequestedExecutionLevel,
    /// Whether this is an OS administrative component.
    pub is_os_component: bool,
    /// Whether this binary is a known LOLBin.
    pub is_lolbin: bool,
    /// Whether suppressed via "hide application".
    pub hidden: bool,
    /// Total elevated launches.
    pub total_launches: u64,
    /// Total standard launches.
    pub standard_launches: u64,
    /// Distinct endpoints where launched elevated.
    pub host_count: usize,
    /// Distinct users who launched it elevated.
    pub user_count: usize,
    /// Observed UAC prompts.
    pub uac_prompt_count: u64,
    /// First-seen timestamp (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// First-executed timestamp (UTC epoch seconds).
    pub first_executed_secs: i64,
    /// Last-seen timestamp (UTC epoch seconds).
    pub last_seen_secs: i64,
    /// Observed elevation sources.
    pub elevation_sources: Vec<ElevationSource>,
    /// Minimum-rights analysis from privilege monitoring, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_rights: Option<MinimumRightsAnalysis>,
}

/// Full drill-down view for a single application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApplicationDrilldown {
    /// Summary metrics.
    pub summary: ApplicationSummary,
    /// Reason when hidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_reason: Option<String>,
    /// Actor who hid the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_by: Option<String>,
    /// Timestamp when hidden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_at_secs: Option<i64>,
    /// Per-endpoint launch breakdown.
    pub endpoints: Vec<AppEndpointBreakdown>,
    /// Per-user launch breakdown.
    pub users: Vec<AppUserBreakdown>,
    /// Redacted command-line samples.
    pub cmdline_samples: Vec<String>,
    /// Sample ancestor process chains.
    pub parent_chains: Vec<Vec<ParentProcessRef>>,
    /// Observed UAC prompt records.
    pub uac_prompts: Vec<UacPromptRecord>,
    /// Merged privilege monitoring summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitoring: Option<AppMonitoringSummary>,
}

/// Hidden-application metadata record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HiddenApplicationEntry {
    /// Application ID.
    pub app_id: String,
    /// Display name.
    pub display_name: String,
    /// Hide reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Actor who hid it.
    pub hidden_by: String,
    /// Timestamp when hidden.
    pub hidden_at_secs: i64,
}

/// Row in the Endpoints console view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EndpointSummary {
    /// Endpoint identifier.
    pub host_id: String,
    /// Endpoint hostname.
    pub hostname: String,
    /// Distinct elevated apps observed on this host.
    pub elevated_app_count: usize,
    /// Total elevated launches on this host.
    pub total_elevated_launches: u64,
    /// Distinct users running elevated apps on this host.
    pub elevated_user_count: usize,
    /// Direct non-well-known local admin count (from inventory).
    pub direct_admin_count: usize,
    /// Effective local admin count including nested groups (from inventory).
    pub local_admin_count: usize,
    /// Orphaned SID count on this host.
    pub orphaned_sid_count: usize,
    /// Built-in Administrator posture, when inventoried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_admin: Option<BuiltinAdminPosture>,
    /// Most recent activity or inventory timestamp.
    pub last_seen_secs: i64,
}

/// Full drill-down view for one endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EndpointDrilldown {
    /// Summary row.
    pub summary: EndpointSummary,
    /// Applications launched elevated on this host.
    pub applications: Vec<ApplicationSummary>,
    /// Users who launched elevated apps on this host.
    pub users: Vec<AppUserBreakdown>,
    /// Latest local-admin & privileged-group inventory snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<HostAdminInventorySnapshot>,
    /// Recent privileged-group change events on this host.
    pub group_changes: Vec<GroupMembershipChangeEvent>,
}

/// Row in the Users console view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserSummary {
    /// Canonical user SID.
    pub user_sid: String,
    /// Display name.
    pub user_name: String,
    /// Distinct elevated applications run by this user.
    pub elevated_app_count: usize,
    /// Total elevated launches by this user.
    pub total_elevated_launches: u64,
    /// Distinct endpoints where this user ran elevated apps.
    pub host_count: usize,
    /// Count of UAC prompts where this user used local-admin credentials.
    pub uac_local_admin_credential_uses: u64,
    /// True if this user is a member of `Administrators` on any inventoried host.
    pub is_local_admin_somewhere: bool,
    /// Hostnames where this user has local-admin membership.
    pub admin_hosts: Vec<String>,
    /// Most recent seen timestamp.
    pub last_seen_secs: i64,
}

/// One privileged group membership observed for a user across the fleet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserGroupMembership {
    /// Host identifier.
    pub host_id: String,
    /// Hostname.
    pub hostname: String,
    /// Privileged group SID.
    pub group_sid: String,
    /// Privileged group name.
    pub group_name: String,
    /// Member classification.
    pub classification: MemberClassification,
    /// Direct or nested source.
    pub source: MembershipSource,
}

/// Full drill-down view for one user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UserDrilldown {
    /// Summary row.
    pub summary: UserSummary,
    /// Elevated apps run by this user.
    pub applications: Vec<ApplicationSummary>,
    /// Hosts where this user ran elevated apps.
    pub endpoints: Vec<AppEndpointBreakdown>,
    /// Privileged group memberships across inventoried hosts.
    pub group_memberships: Vec<UserGroupMembership>,
}

/// One entry in the new-apps-first-seen dashboard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NewAppEntry {
    /// Stable application ID.
    pub app_id: String,
    /// Display name.
    pub display_name: String,
    /// Sample path.
    pub path: String,
    /// Verified publisher, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Coarse file type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_type: Option<String>,
    /// True if admin rights were detected.
    pub admin_rights_detected: bool,
    /// True if manifest or execution indicates elevation is required.
    pub requires_elevation: bool,
    /// First-seen timestamp (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// First-executed timestamp (UTC epoch seconds).
    pub first_executed_secs: i64,
}

/// Dashboard response splitting newly discovered applications in a time window
/// by admin-rights-detected vs standard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NewAppsDashboard {
    /// Inclusive window start (UTC epoch seconds).
    pub since_secs: i64,
    /// Inclusive window end (UTC epoch seconds).
    pub until_secs: i64,
    /// Count of newly seen apps where admin rights were detected.
    pub admin_rights_detected_count: usize,
    /// Count of newly seen apps seen only as standard user.
    pub standard_count: usize,
    /// Newly seen applications with admin rights detected.
    pub admin_rights_detected: Vec<NewAppEntry>,
    /// Newly seen applications running only as standard user.
    pub standard: Vec<NewAppEntry>,
    /// Breakdown of newly seen apps by publisher (or `"Unsigned"`).
    pub by_publisher: BTreeMap<String, usize>,
    /// Breakdown of newly seen apps by coarse file type.
    pub by_file_type: BTreeMap<String, usize>,
}

/// Per-host row in the local-admin inventory report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminHostRow {
    /// Host identifier.
    pub host_id: String,
    /// Hostname.
    pub hostname: String,
    /// Direct non-well-known admin count.
    pub direct_admin_count: usize,
    /// Effective unique admin count (including nested groups).
    pub local_admin_count: usize,
    /// Orphaned SID count across privileged groups.
    pub orphaned_sid_count: usize,
    /// Built-in Administrator posture (ISM-1685).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_admin: Option<BuiltinAdminPosture>,
    /// Snapshot timestamp.
    pub captured_at_secs: i64,
}

/// Cross-host summary of a principal who holds `Administrators` membership somewhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminUserSummary {
    /// Principal SID.
    pub sid: String,
    /// Principal display name, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Origin / type classification.
    pub classification: MemberClassification,
    /// Number of hosts where this principal is in `Administrators`.
    pub host_count: usize,
    /// Hostnames where this principal is an administrator.
    pub hosts: Vec<String>,
}

/// Fleet local-admin inventory report ("admin count per host", "hosts with more
/// than N admins", and "users who are admin somewhere").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdminInventoryReport {
    /// Optional minimum-admins filter applied to `hosts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_admins_filter: Option<usize>,
    /// Total inventoried hosts before threshold filtering.
    pub total_hosts: usize,
    /// Per-host rows (matching `min_admins_filter` when supplied).
    pub hosts: Vec<AdminHostRow>,
    /// Users / principals who hold local admin membership on at least one host.
    pub users_who_are_admin_somewhere: Vec<AdminUserSummary>,
}

/// Pre-removal backup snapshot bundle across one or all hosts in a tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackupBundleReport {
    /// Tenant ID.
    pub tenant_id: String,
    /// Generation timestamp (UTC epoch seconds).
    pub generated_at_secs: i64,
    /// Operator or automation reason.
    pub reason: String,
    /// SHA-256 hex digest over the entire host backup list.
    pub bundle_sha256: String,
    /// Per-host backup snapshot reports.
    pub backups: Vec<PreRemovalBackupReport>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct TenantDiscoveryState {
    config: DiscoveryPolicyConfig,
    apps: BTreeMap<String, ApplicationRecord>,
    /// Maps canonical_key -> app_id.
    key_to_id: BTreeMap<String, String>,
    /// Known hostnames (`host_id -> (hostname, last_seen_secs)`).
    hosts: BTreeMap<String, (String, i64)>,
    /// Known users (`user_sid_lower -> (user_sid, user_name, uac_local_admin_cred_uses, last_seen)`).
    users: BTreeMap<String, (String, String, u64, i64)>,
    /// Latest local-admin inventory snapshot per `host_id`.
    inventory: BTreeMap<String, HostAdminInventorySnapshot>,
    /// Bounded history of `privilege.group_membership_changed` events.
    group_changes: Vec<GroupMembershipChangeEvent>,
}

/// Thread-safe, tenant-isolated store backing `/api/v1/privilege-discovery/...`.
#[derive(Default)]
pub struct PrivilegeDiscoveryStore {
    tenants: Tracked<BTreeMap<String, TenantDiscoveryState>>,
}

impl fmt::Debug for PrivilegeDiscoveryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivilegeDiscoveryStore").finish()
    }
}

impl PrivilegeDiscoveryStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.tenants, "privilege_discovery", self, |k, _| Some(
                k.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, TenantDiscoveryState>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the tenant's [`DiscoveryPolicyConfig`].
    #[must_use]
    pub fn get_config(&self, tenant_id: &str) -> DiscoveryPolicyConfig {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|t| t.config.clone())
            .unwrap_or_default()
    }

    /// Validates and updates the tenant's [`DiscoveryPolicyConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when bounds or window constraints are violated.
    pub fn set_config(
        &self,
        tenant_id: &str,
        config: DiscoveryPolicyConfig,
        now_secs: i64,
    ) -> Result<DiscoveryPolicyConfig, ConfigError> {
        if !(MIN_UPLOAD_INTERVAL_MINUTES..=MAX_UPLOAD_INTERVAL_MINUTES)
            .contains(&config.upload_interval_minutes)
        {
            return Err(ConfigError::InvalidUploadInterval);
        }
        if config.max_records_per_process == 0 {
            return Err(ConfigError::InvalidLimit("max_records_per_process"));
        }
        if config.retention_days == 0 {
            return Err(ConfigError::InvalidLimit("retention_days"));
        }
        if config.enabled {
            let end = config
                .end_time_secs
                .ok_or(ConfigError::MissingOrExpiredEndTime)?;
            if end <= now_secs {
                return Err(ConfigError::MissingOrExpiredEndTime);
            }
            let max_end = now_secs.saturating_add(MAX_DISCOVERY_WINDOW_DAYS * SECS_PER_DAY);
            if end > max_end {
                return Err(ConfigError::WindowExceedsMaxDays);
            }
        }
        let mut guard = self.lock();
        let st = guard.entry(tenant_id.to_owned()).or_default();
        st.config = config.clone();
        Ok(config)
    }

    /// Ingests an endpoint [`DiscoveryUploadBatch`] and updates rollups.
    /// Returns `(admin_records_ingested, standard_records_ingested, uac_records_ingested)`.
    pub fn ingest_discovery_batch(
        &self,
        tenant_id: &str,
        batch: DiscoveryUploadBatch,
        now_secs: i64,
    ) -> (usize, usize, usize) {
        let mut guard = self.lock();
        let st = guard.entry(tenant_id.to_owned()).or_default();

        let host_entry = st
            .hosts
            .entry(batch.host_id.clone())
            .or_insert_with(|| (batch.hostname.clone(), batch.window_end_secs));
        host_entry.0.clone_from(&batch.hostname);
        host_entry.1 = host_entry.1.max(batch.window_end_secs).max(now_secs);

        let admin_n = batch.admin_processes.len();
        let std_n = batch.standard_processes.len();
        let uac_n = batch.uac_prompts.len();

        for rec in batch.admin_processes {
            ingest_admin_record(st, &batch.host_id, &batch.hostname, rec);
        }

        for std_rec in batch.standard_processes {
            let app = upsert_app(
                st,
                &std_rec.image,
                std_rec.first_seen_secs,
                std_rec.last_seen_secs,
                std_rec.requested_execution_level,
                false,
            );
            app.total_standard_launches = app.total_standard_launches.saturating_add(std_rec.count);
        }

        for mut uac in batch.uac_prompts {
            // Defensive server-side scrubbing in case an older client missed a secret.
            uac.cmdline_redacted = redact_text(&uac.cmdline_redacted);
            let app = upsert_app(
                st,
                &uac.target_image,
                uac.timestamp_secs,
                uac.timestamp_secs,
                RequestedExecutionLevel::Unknown,
                false,
            );
            app.admin_rights_detected = true;
            app.uac_prompt_count = app.uac_prompt_count.saturating_add(1);
            app.elevation_sources.insert(uac.elevation_source);
            if app.uac_prompts.len() < MAX_UAC_RECORDS_PER_APP {
                app.uac_prompts.push(uac.clone());
            }
            let ukey = uac.user_sid.to_ascii_lowercase();
            let uentry = st.users.entry(ukey).or_insert_with(|| {
                (
                    uac.user_sid.clone(),
                    uac.user_name.clone(),
                    0,
                    uac.timestamp_secs,
                )
            });
            uentry.1.clone_from(&uac.user_name);
            if uac.is_local_admin_credential {
                uentry.2 = uentry.2.saturating_add(1);
            }
            uentry.3 = uentry.3.max(uac.timestamp_secs);
        }

        (admin_n, std_n, uac_n)
    }

    /// Ingests endpoint privilege monitoring reports and merges them into the
    /// per-application monitoring union, enforcing `retention_days`.
    pub fn ingest_monitoring_reports(
        &self,
        tenant_id: &str,
        host_id: &str,
        hostname: &str,
        reports: Vec<ProcessMonitorReport>,
        now_secs: i64,
    ) -> usize {
        let mut guard = self.lock();
        let st = guard.entry(tenant_id.to_owned()).or_default();
        let retention_days = st.config.retention_days.max(1);
        let cutoff = now_secs.saturating_sub(i64::from(retention_days) * SECS_PER_DAY);

        let host_entry = st
            .hosts
            .entry(host_id.to_owned())
            .or_insert_with(|| (hostname.to_owned(), now_secs));
        host_entry.0 = hostname.to_owned();
        host_entry.1 = host_entry.1.max(now_secs);

        let mut accepted = 0usize;
        for report in reports {
            if report.started_at_secs < cutoff {
                continue;
            }
            accepted += 1;
            let app = upsert_app(
                st,
                &report.image,
                report.started_at_secs,
                report.started_at_secs,
                RequestedExecutionLevel::Unknown,
                false,
            );
            app.admin_rights_detected = true;

            let mon = app
                .monitoring
                .get_or_insert_with(AppMonitoringSummary::default);
            mon.monitored_runs = mon.monitored_runs.saturating_add(1);
            mon.last_monitored_secs = mon.last_monitored_secs.max(report.started_at_secs);
            for (cat, count) in report.category_counts {
                *mon.category_counts.entry(cat).or_insert(0) += count;
            }

            let mut files: BTreeSet<String> = mon.file_roots.iter().cloned().collect();
            files.extend(report.minimum_rights.file_roots);
            mon.file_roots = files.into_iter().collect();

            let mut regs: BTreeSet<String> = mon.registry_roots.iter().cloned().collect();
            regs.extend(report.minimum_rights.registry_roots);
            mon.registry_roots = regs.into_iter().collect();

            let mut svcs: BTreeSet<String> = mon.services.iter().cloned().collect();
            svcs.extend(report.minimum_rights.services);
            mon.services = svcs.into_iter().collect();

            for u in &report.unique_operations {
                if u.category == OperationCategory::Service {
                    mon.service_kinds.insert(u.kind);
                }
            }
            for e in &report.events {
                if e.category == OperationCategory::Service {
                    mon.service_kinds.insert(e.kind);
                }
            }

            let mut privs: BTreeSet<SensitivePrivilege> = mon.privileges.iter().copied().collect();
            privs.extend(report.minimum_rights.privileges);
            mon.privileges = privs.into_iter().collect();

            mon.driver_load_observed |= report.minimum_rights.driver_load_observed;
        }

        // Prune expired monitoring summaries on retention boundary.
        for app in st.apps.values_mut() {
            if let Some(m) = &app.monitoring
                && m.last_monitored_secs < cutoff
            {
                app.monitoring = None;
            }
        }

        accepted
    }

    /// Stores a host local-admin inventory snapshot and optional group-change events.
    pub fn ingest_inventory(
        &self,
        tenant_id: &str,
        snapshot: HostAdminInventorySnapshot,
        group_changes: Vec<GroupMembershipChangeEvent>,
    ) -> usize {
        let mut guard = self.lock();
        let st = guard.entry(tenant_id.to_owned()).or_default();
        let host_entry = st
            .hosts
            .entry(snapshot.host_id.clone())
            .or_insert_with(|| (snapshot.hostname.clone(), snapshot.captured_at_secs));
        host_entry.0.clone_from(&snapshot.hostname);
        host_entry.1 = host_entry.1.max(snapshot.captured_at_secs);

        st.inventory.insert(snapshot.host_id.clone(), snapshot);

        let change_count = group_changes.len();
        st.group_changes.extend(group_changes);
        if st.group_changes.len() > MAX_GROUP_CHANGES_PER_TENANT {
            let excess = st.group_changes.len() - MAX_GROUP_CHANGES_PER_TENANT;
            st.group_changes.drain(..excess);
        }
        change_count
    }

    /// Lists applications for the Applications console view.
    #[must_use]
    pub fn list_applications(
        &self,
        tenant_id: &str,
        filter: &ApplicationFilter,
    ) -> Vec<ApplicationSummary> {
        let guard = self.lock();
        let Some(st) = guard.get(tenant_id) else {
            return Vec::new();
        };
        let pub_filter = filter
            .publisher
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let search_filter = filter
            .search
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let mut rows: Vec<ApplicationSummary> = st
            .apps
            .values()
            .filter(|app| {
                if !filter.include_hidden && app.hidden {
                    return false;
                }
                if !filter.include_standard_only && !app.admin_rights_detected {
                    return false;
                }
                if let Some(is_os) = filter.is_os_component
                    && app.is_os_component != is_os
                {
                    return false;
                }
                if let Some(pf) = &pub_filter {
                    let ok = app
                        .image
                        .publisher
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(pf));
                    if !ok {
                        return false;
                    }
                }
                if let Some(sf) = &search_filter {
                    let hit = app.display_name.to_ascii_lowercase().contains(sf)
                        || app
                            .image
                            .publisher
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(sf))
                        || app
                            .image
                            .product
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(sf))
                        || app
                            .path_samples
                            .iter()
                            .any(|p| p.to_ascii_lowercase().contains(sf));
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .map(ApplicationRecord::to_summary)
            .collect();

        rows.sort_by(|a, b| {
            b.total_launches
                .cmp(&a.total_launches)
                .then(b.host_count.cmp(&a.host_count))
                .then(a.display_name.cmp(&b.display_name))
        });
        rows
    }

    /// Returns a cloned snapshot of all [`ApplicationRecord`]s for recommendation evaluation.
    #[must_use]
    pub fn snapshot_applications(&self, tenant_id: &str) -> Vec<ApplicationRecord> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|st| st.apps.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns one [`ApplicationRecord`] by `app_id`.
    #[must_use]
    pub fn get_application_record(
        &self,
        tenant_id: &str,
        app_id: &str,
    ) -> Option<ApplicationRecord> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .and_then(|st| st.apps.get(app_id).cloned())
    }

    /// Returns full drill-down details for one application.
    #[must_use]
    pub fn get_application(&self, tenant_id: &str, app_id: &str) -> Option<ApplicationDrilldown> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .and_then(|st| st.apps.get(app_id).map(ApplicationRecord::to_drilldown))
    }

    /// Suppresses an application from default views and recommendations ("hide application").
    pub fn hide_application(
        &self,
        tenant_id: &str,
        app_id: &str,
        reason: Option<String>,
        actor: &str,
        now_secs: i64,
    ) -> Option<HiddenApplicationEntry> {
        let mut guard = self.lock();
        let st = guard.get_mut(tenant_id)?;
        let app = st.apps.get_mut(app_id)?;
        app.hidden = true;
        app.hidden_reason.clone_from(&reason);
        app.hidden_by = Some(actor.to_owned());
        app.hidden_at_secs = Some(now_secs);
        Some(HiddenApplicationEntry {
            app_id: app.app_id.clone(),
            display_name: app.display_name.clone(),
            reason,
            hidden_by: actor.to_owned(),
            hidden_at_secs: now_secs,
        })
    }

    /// Restores a previously hidden application back into active views and recommendations.
    pub fn unhide_application(&self, tenant_id: &str, app_id: &str) -> Option<ApplicationSummary> {
        let mut guard = self.lock();
        let st = guard.get_mut(tenant_id)?;
        let app = st.apps.get_mut(app_id)?;
        app.hidden = false;
        app.hidden_reason = None;
        app.hidden_by = None;
        app.hidden_at_secs = None;
        Some(app.to_summary())
    }

    /// Lists endpoints for the Endpoints console view.
    #[must_use]
    pub fn list_endpoints(&self, tenant_id: &str) -> Vec<EndpointSummary> {
        let guard = self.lock();
        let Some(st) = guard.get(tenant_id) else {
            return Vec::new();
        };
        let mut out: Vec<EndpointSummary> = st
            .hosts
            .iter()
            .map(|(host_id, (hostname, last_seen))| {
                build_endpoint_summary(st, host_id, hostname, *last_seen)
            })
            .collect();
        out.sort_by(|a, b| {
            b.total_elevated_launches
                .cmp(&a.total_elevated_launches)
                .then(b.local_admin_count.cmp(&a.local_admin_count))
                .then(a.hostname.cmp(&b.hostname))
        });
        out
    }

    /// Returns drill-down details for one endpoint.
    #[must_use]
    pub fn get_endpoint(&self, tenant_id: &str, host_id: &str) -> Option<EndpointDrilldown> {
        let guard = self.lock();
        let st = guard.get(tenant_id)?;
        let (hostname, last_seen) = st.hosts.get(host_id)?;
        let summary = build_endpoint_summary(st, host_id, hostname, *last_seen);

        let mut applications = Vec::new();
        let mut user_map: BTreeMap<String, (String, String, u64, i64)> = BTreeMap::new();
        for app in st.apps.values() {
            if !app.admin_rights_detected || app.hidden {
                continue;
            }
            if app.hosts.contains_key(host_id) {
                applications.push(app.to_summary());
                for (ukey, (sid, uname, launches, seen)) in &app.users {
                    let e = user_map
                        .entry(ukey.clone())
                        .or_insert_with(|| (sid.clone(), uname.clone(), 0, *seen));
                    e.2 = e.2.saturating_add(*launches);
                    e.3 = e.3.max(*seen);
                }
            }
        }
        applications.sort_by_key(|a| std::cmp::Reverse(a.total_launches));

        let mut users: Vec<AppUserBreakdown> = user_map
            .into_values()
            .map(
                |(user_sid, user_name, launches, last_seen_secs)| AppUserBreakdown {
                    user_sid,
                    user_name,
                    launches,
                    last_seen_secs,
                },
            )
            .collect();
        users.sort_by_key(|a| std::cmp::Reverse(a.launches));

        let group_changes = st
            .group_changes
            .iter()
            .filter(|e| e.host_id == host_id)
            .cloned()
            .collect();

        Some(EndpointDrilldown {
            summary,
            applications,
            users,
            inventory: st.inventory.get(host_id).cloned(),
            group_changes,
        })
    }

    /// Lists users for the Users console view.
    #[must_use]
    pub fn list_users(&self, tenant_id: &str) -> Vec<UserSummary> {
        let guard = self.lock();
        let Some(st) = guard.get(tenant_id) else {
            return Vec::new();
        };

        let admin_hosts_by_sid = collect_admin_hosts_by_sid(st);
        let mut all_sids: BTreeSet<String> = st.users.keys().cloned().collect();
        all_sids.extend(admin_hosts_by_sid.keys().cloned());

        let mut rows = Vec::new();
        for sid_lower in all_sids {
            rows.push(build_user_summary(st, &sid_lower, &admin_hosts_by_sid));
        }
        rows.sort_by(|a, b| {
            b.total_elevated_launches
                .cmp(&a.total_elevated_launches)
                .then(b.admin_hosts.len().cmp(&a.admin_hosts.len()))
                .then(a.user_name.cmp(&b.user_name))
        });
        rows
    }

    /// Returns drill-down details for one user (matched by SID, case-insensitive).
    #[must_use]
    pub fn get_user(&self, tenant_id: &str, user_sid: &str) -> Option<UserDrilldown> {
        let guard = self.lock();
        let st = guard.get(tenant_id)?;
        let sid_lower = user_sid.trim().to_ascii_lowercase();
        let admin_hosts_by_sid = collect_admin_hosts_by_sid(st);

        if !st.users.contains_key(&sid_lower) && !admin_hosts_by_sid.contains_key(&sid_lower) {
            return None;
        }

        let summary = build_user_summary(st, &sid_lower, &admin_hosts_by_sid);
        let mut applications = Vec::new();
        let mut endpoint_map: BTreeMap<String, (String, u64, i64)> = BTreeMap::new();

        for app in st.apps.values() {
            if !app.admin_rights_detected || app.hidden {
                continue;
            }
            if app.users.contains_key(&sid_lower) {
                applications.push(app.to_summary());
                for (hid, (hname, launches, seen)) in &app.hosts {
                    let e = endpoint_map
                        .entry(hid.clone())
                        .or_insert_with(|| (hname.clone(), 0, *seen));
                    e.1 = e.1.saturating_add(*launches);
                    e.2 = e.2.max(*seen);
                }
            }
        }
        applications.sort_by_key(|a| std::cmp::Reverse(a.total_launches));

        let endpoints = endpoint_map
            .into_iter()
            .map(
                |(host_id, (hostname, launches, last_seen_secs))| AppEndpointBreakdown {
                    host_id,
                    hostname,
                    launches,
                    last_seen_secs,
                },
            )
            .collect();

        let mut group_memberships = Vec::new();
        for snap in st.inventory.values() {
            for g in &snap.groups {
                for m in &g.members {
                    if m.sid.eq_ignore_ascii_case(&sid_lower) {
                        group_memberships.push(UserGroupMembership {
                            host_id: snap.host_id.clone(),
                            hostname: snap.hostname.clone(),
                            group_sid: g.group_sid.clone(),
                            group_name: g.group_name.clone(),
                            classification: m.classification,
                            source: m.source.clone(),
                        });
                    }
                }
            }
        }

        Some(UserDrilldown {
            summary,
            applications,
            endpoints,
            group_memberships,
        })
    }

    /// Builds the new-apps-first-seen dashboard split by admin-rights-detected
    /// vs standard for `[since_secs, until_secs]`.
    #[must_use]
    pub fn new_apps_dashboard(
        &self,
        tenant_id: &str,
        since_secs: i64,
        until_secs: i64,
    ) -> NewAppsDashboard {
        let guard = self.lock();
        let mut admin_list = Vec::new();
        let mut std_list = Vec::new();
        let mut by_publisher: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_file_type: BTreeMap<String, usize> = BTreeMap::new();

        if let Some(st) = guard.get(tenant_id) {
            for app in st.apps.values() {
                if app.hidden {
                    continue;
                }
                if app.first_seen_secs < since_secs || app.first_seen_secs > until_secs {
                    continue;
                }
                let entry = NewAppEntry {
                    app_id: app.app_id.clone(),
                    display_name: app.display_name.clone(),
                    path: app.image.path.clone(),
                    publisher: app.image.publisher.clone(),
                    file_type: app.image.file_type.clone(),
                    admin_rights_detected: app.admin_rights_detected,
                    requires_elevation: app.requested_execution_level
                        == RequestedExecutionLevel::RequireAdministrator
                        || app.admin_rights_detected,
                    first_seen_secs: app.first_seen_secs,
                    first_executed_secs: app.first_executed_secs,
                };
                let pub_key = app
                    .image
                    .publisher
                    .clone()
                    .unwrap_or_else(|| "Unsigned".to_owned());
                *by_publisher.entry(pub_key).or_insert(0) += 1;

                let ft_key = app
                    .image
                    .file_type
                    .clone()
                    .unwrap_or_else(|| "unknown".to_owned());
                *by_file_type.entry(ft_key).or_insert(0) += 1;

                if app.admin_rights_detected {
                    admin_list.push(entry);
                } else {
                    std_list.push(entry);
                }
            }
        }

        admin_list.sort_by_key(|a| std::cmp::Reverse(a.first_seen_secs));
        std_list.sort_by_key(|a| std::cmp::Reverse(a.first_seen_secs));

        NewAppsDashboard {
            since_secs,
            until_secs,
            admin_rights_detected_count: admin_list.len(),
            standard_count: std_list.len(),
            admin_rights_detected: admin_list,
            standard: std_list,
            by_publisher,
            by_file_type,
        }
    }

    /// Generates the local-admin inventory report ("admin count per host",
    /// "hosts with more than N admins", and "users who are admin somewhere").
    #[must_use]
    pub fn admin_inventory_report(
        &self,
        tenant_id: &str,
        min_admins: Option<usize>,
    ) -> AdminInventoryReport {
        let guard = self.lock();
        let Some(st) = guard.get(tenant_id) else {
            return AdminInventoryReport {
                min_admins_filter: min_admins,
                total_hosts: 0,
                hosts: Vec::new(),
                users_who_are_admin_somewhere: Vec::new(),
            };
        };

        let total_hosts = st.inventory.len();
        let mut hosts: Vec<AdminHostRow> = st
            .inventory
            .values()
            .filter(|snap| min_admins.is_none_or(|min| snap.local_admin_count > min))
            .map(|snap| AdminHostRow {
                host_id: snap.host_id.clone(),
                hostname: snap.hostname.clone(),
                direct_admin_count: snap.direct_admin_count,
                local_admin_count: snap.local_admin_count,
                orphaned_sid_count: snap.orphaned_sid_count,
                builtin_admin: snap.builtin_admin.clone(),
                captured_at_secs: snap.captured_at_secs,
            })
            .collect();
        hosts.sort_by(|a, b| {
            b.local_admin_count
                .cmp(&a.local_admin_count)
                .then(a.hostname.cmp(&b.hostname))
        });

        let mut by_sid: BTreeMap<
            String,
            (
                String,
                Option<String>,
                MemberClassification,
                BTreeSet<String>,
            ),
        > = BTreeMap::new();
        for snap in st.inventory.values() {
            for g in &snap.groups {
                let is_admins = g.group_sid.eq_ignore_ascii_case(ADMINISTRATORS_GROUP_SID)
                    || g.group_name.eq_ignore_ascii_case("administrators");
                if !is_admins {
                    continue;
                }
                for m in &g.members {
                    if m.classification == MemberClassification::WellKnown {
                        continue;
                    }
                    let key = m.sid.to_ascii_lowercase();
                    let entry = by_sid.entry(key).or_insert_with(|| {
                        (
                            m.sid.clone(),
                            m.name.clone(),
                            m.classification,
                            BTreeSet::new(),
                        )
                    });
                    if entry.1.is_none() && m.name.is_some() {
                        entry.1.clone_from(&m.name);
                    }
                    entry.3.insert(snap.hostname.clone());
                }
            }
        }

        let mut users_who_are_admin_somewhere: Vec<AdminUserSummary> = by_sid
            .into_values()
            .map(|(sid, name, classification, host_set)| AdminUserSummary {
                sid,
                name,
                classification,
                host_count: host_set.len(),
                hosts: host_set.into_iter().collect(),
            })
            .collect();
        users_who_are_admin_somewhere
            .sort_by(|a, b| b.host_count.cmp(&a.host_count).then(a.sid.cmp(&b.sid)));

        AdminInventoryReport {
            min_admins_filter: min_admins,
            total_hosts,
            hosts,
            users_who_are_admin_somewhere,
        }
    }

    /// Exports a pre-removal backup snapshot bundle for one host or the whole tenant (#161).
    #[must_use]
    pub fn backup_snapshot_report(
        &self,
        tenant_id: &str,
        host_id: Option<&str>,
        reason: impl Into<String>,
        now_secs: i64,
    ) -> BackupBundleReport {
        let reason = reason.into();
        let guard = self.lock();
        let mut backups = Vec::new();
        if let Some(st) = guard.get(tenant_id) {
            for snap in st.inventory.values() {
                if let Some(target_host) = host_id
                    && snap.host_id != target_host
                {
                    continue;
                }
                let raw = serde_json::to_vec(snap).unwrap_or_default();
                backups.push(PreRemovalBackupReport {
                    format_version: "1.0".to_owned(),
                    generated_at_secs: now_secs,
                    reason: reason.clone(),
                    snapshot_sha256: sha256_hex(&raw),
                    snapshot: snap.clone(),
                });
            }
        }
        let bundle_raw = serde_json::to_vec(&backups).unwrap_or_default();
        BackupBundleReport {
            tenant_id: tenant_id.to_owned(),
            generated_at_secs: now_secs,
            reason,
            bundle_sha256: sha256_hex(&bundle_raw),
            backups,
        }
    }

    /// Returns recent `privilege.group_membership_changed` events for a tenant.
    #[must_use]
    pub fn list_group_changes(&self, tenant_id: &str) -> Vec<GroupMembershipChangeEvent> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|st| st.group_changes.clone())
            .unwrap_or_default()
    }

    /// Returns the count of group membership additions and removals observed for a tenant.
    #[must_use]
    pub fn group_change_counts(&self, tenant_id: &str) -> (usize, usize) {
        let guard = self.lock();
        let Some(st) = guard.get(tenant_id) else {
            return (0, 0);
        };
        let added = st
            .group_changes
            .iter()
            .filter(|e| e.change == GroupChangeKind::Added)
            .count();
        let removed = st
            .group_changes
            .iter()
            .filter(|e| e.change == GroupChangeKind::Removed)
            .count();
        (added, removed)
    }

    /// Returns the configured retention days for a tenant (default 30).
    #[must_use]
    pub fn retention_days(&self, tenant_id: &str) -> u16 {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map_or(DEFAULT_RETENTION_DAYS, |t| t.config.retention_days)
    }
}

fn ingest_admin_record(
    st: &mut TenantDiscoveryState,
    host_id: &str,
    hostname: &str,
    rec: AggregatedProcessRecord,
) {
    let sample_cmdline = redact_text(&rec.sample_cmdline);
    let app = upsert_app(
        st,
        &rec.image,
        rec.first_seen_secs,
        rec.last_seen_secs,
        rec.requested_execution_level,
        rec.is_os_component,
    );
    app.admin_rights_detected = true;
    app.total_admin_launches = app.total_admin_launches.saturating_add(rec.count);
    app.elevation_sources.insert(rec.elevation_source);
    app.first_executed_secs = app.first_executed_secs.min(rec.first_seen_secs);

    let host_row = app
        .hosts
        .entry(host_id.to_owned())
        .or_insert_with(|| (hostname.to_owned(), 0, rec.last_seen_secs));
    host_row.0 = hostname.to_owned();
    host_row.1 = host_row.1.saturating_add(rec.count);
    host_row.2 = host_row.2.max(rec.last_seen_secs);

    let ukey = rec.user_sid.to_ascii_lowercase();
    let user_row = app.users.entry(ukey.clone()).or_insert_with(|| {
        (
            rec.user_sid.clone(),
            rec.user_name.clone(),
            0,
            rec.last_seen_secs,
        )
    });
    user_row.1.clone_from(&rec.user_name);
    user_row.2 = user_row.2.saturating_add(rec.count);
    user_row.3 = user_row.3.max(rec.last_seen_secs);

    if !sample_cmdline.is_empty()
        && app.cmdline_samples.len() < MAX_CMDLINE_SAMPLES_PER_APP
        && !app.cmdline_samples.contains(&sample_cmdline)
    {
        app.cmdline_samples.push(sample_cmdline);
    }
    if !rec.parent_chain.is_empty()
        && app.parent_chains.len() < MAX_PARENT_CHAINS_PER_APP
        && !app.parent_chains.contains(&rec.parent_chain)
    {
        app.parent_chains.push(rec.parent_chain);
    }

    let global_u = st.users.entry(ukey).or_insert_with(|| {
        (
            rec.user_sid.clone(),
            rec.user_name.clone(),
            0,
            rec.last_seen_secs,
        )
    });
    global_u.1.clone_from(&rec.user_name);
    global_u.3 = global_u.3.max(rec.last_seen_secs);
}

fn upsert_app<'a>(
    st: &'a mut TenantDiscoveryState,
    image: &ImageIdentity,
    first_seen_secs: i64,
    last_seen_secs: i64,
    req_level: RequestedExecutionLevel,
    is_os_component: bool,
) -> &'a mut ApplicationRecord {
    let canonical_key = image.canonical_app_key();
    let app_id = st
        .key_to_id
        .entry(canonical_key.clone())
        .or_insert_with(|| deterministic_app_id(&canonical_key))
        .clone();

    let rec = st.apps.entry(app_id.clone()).or_insert_with(|| {
        let display_name = image
            .product
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| image.file_name().to_owned(), str::to_owned);
        ApplicationRecord {
            app_id,
            canonical_key,
            display_name,
            image: image.clone(),
            path_samples: BTreeSet::new(),
            admin_rights_detected: false,
            requested_execution_level: req_level,
            is_os_component,
            is_lolbin: is_lolbin(image),
            hidden: false,
            hidden_reason: None,
            hidden_by: None,
            hidden_at_secs: None,
            total_admin_launches: 0,
            total_standard_launches: 0,
            uac_prompt_count: 0,
            first_seen_secs,
            first_executed_secs: first_seen_secs,
            last_seen_secs,
            elevation_sources: BTreeSet::new(),
            hosts: BTreeMap::new(),
            users: BTreeMap::new(),
            cmdline_samples: Vec::new(),
            parent_chains: Vec::new(),
            uac_prompts: Vec::new(),
            monitoring: None,
        }
    });

    if !image.path.trim().is_empty() {
        rec.path_samples.insert(image.path.clone());
    }
    if rec.image.sha256.is_none() && image.sha256.is_some() {
        rec.image.sha256.clone_from(&image.sha256);
    }
    if rec.image.publisher.is_none() && image.publisher.is_some() {
        rec.image.publisher.clone_from(&image.publisher);
    }
    if rec.image.product.is_none() && image.product.is_some() {
        rec.image.product.clone_from(&image.product);
    }
    if rec.image.version.is_none() && image.version.is_some() {
        rec.image.version.clone_from(&image.version);
    }
    if rec.image.original_filename.is_none() && image.original_filename.is_some() {
        rec.image
            .original_filename
            .clone_from(&image.original_filename);
    }
    if rec.image.file_type.is_none() && image.file_type.is_some() {
        rec.image.file_type.clone_from(&image.file_type);
    }
    if req_level != RequestedExecutionLevel::Unknown {
        rec.requested_execution_level = req_level;
    }
    rec.is_os_component |= is_os_component;
    rec.is_lolbin |= is_lolbin(image);
    rec.first_seen_secs = rec.first_seen_secs.min(first_seen_secs);
    rec.first_executed_secs = rec.first_executed_secs.min(first_seen_secs);
    rec.last_seen_secs = rec.last_seen_secs.max(last_seen_secs);
    rec
}

fn build_endpoint_summary(
    st: &TenantDiscoveryState,
    host_id: &str,
    hostname: &str,
    last_seen_secs: i64,
) -> EndpointSummary {
    let mut elevated_app_count = 0usize;
    let mut total_elevated_launches = 0u64;
    let mut elevated_users: BTreeSet<String> = BTreeSet::new();

    for app in st.apps.values() {
        if !app.admin_rights_detected || app.hidden {
            continue;
        }
        if let Some((_, launches, _)) = app.hosts.get(host_id) {
            elevated_app_count += 1;
            total_elevated_launches = total_elevated_launches.saturating_add(*launches);
            for ukey in app.users.keys() {
                elevated_users.insert(ukey.clone());
            }
        }
    }

    let inv = st.inventory.get(host_id);
    EndpointSummary {
        host_id: host_id.to_owned(),
        hostname: hostname.to_owned(),
        elevated_app_count,
        total_elevated_launches,
        elevated_user_count: elevated_users.len(),
        direct_admin_count: inv.map_or(0, |s| s.direct_admin_count),
        local_admin_count: inv.map_or(0, |s| s.local_admin_count),
        orphaned_sid_count: inv.map_or(0, |s| s.orphaned_sid_count),
        builtin_admin: inv.and_then(|s| s.builtin_admin.clone()),
        last_seen_secs,
    }
}

fn collect_admin_hosts_by_sid(
    st: &TenantDiscoveryState,
) -> BTreeMap<String, (String, Option<String>, BTreeSet<String>)> {
    let mut map: BTreeMap<String, (String, Option<String>, BTreeSet<String>)> = BTreeMap::new();
    for snap in st.inventory.values() {
        for g in &snap.groups {
            let is_admins = g.group_sid.eq_ignore_ascii_case(ADMINISTRATORS_GROUP_SID)
                || g.group_name.eq_ignore_ascii_case("administrators");
            if !is_admins {
                continue;
            }
            for m in &g.members {
                if m.classification == MemberClassification::WellKnown {
                    continue;
                }
                let key = m.sid.to_ascii_lowercase();
                let entry = map
                    .entry(key)
                    .or_insert_with(|| (m.sid.clone(), m.name.clone(), BTreeSet::new()));
                if entry.1.is_none() && m.name.is_some() {
                    entry.1.clone_from(&m.name);
                }
                entry.2.insert(snap.hostname.clone());
            }
        }
    }
    map
}

fn build_user_summary(
    st: &TenantDiscoveryState,
    sid_lower: &str,
    admin_hosts_by_sid: &BTreeMap<String, (String, Option<String>, BTreeSet<String>)>,
) -> UserSummary {
    let mut elevated_app_count = 0usize;
    let mut total_elevated_launches = 0u64;
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut last_seen = 0i64;

    for app in st.apps.values() {
        if !app.admin_rights_detected || app.hidden {
            continue;
        }
        if let Some((_, _, launches, seen)) = app.users.get(sid_lower) {
            elevated_app_count += 1;
            total_elevated_launches = total_elevated_launches.saturating_add(*launches);
            last_seen = last_seen.max(*seen);
            for hid in app.hosts.keys() {
                hosts.insert(hid.clone());
            }
        }
    }

    let (user_sid, user_name, uac_local_admin_credential_uses, global_last) =
        st.users.get(sid_lower).cloned().unwrap_or_else(|| {
            let (sid, name) = admin_hosts_by_sid
                .get(sid_lower)
                .map_or((sid_lower.to_owned(), sid_lower.to_owned()), |(s, n, _)| {
                    (s.clone(), n.clone().unwrap_or_else(|| s.clone()))
                });
            (sid, name, 0, 0)
        });
    last_seen = last_seen.max(global_last);

    let admin_hosts: Vec<String> = admin_hosts_by_sid
        .get(sid_lower)
        .map(|(_, _, set)| set.iter().cloned().collect())
        .unwrap_or_default();

    UserSummary {
        user_sid,
        user_name,
        elevated_app_count,
        total_elevated_launches,
        host_count: hosts.len(),
        uac_local_admin_credential_uses,
        is_local_admin_somewhere: !admin_hosts.is_empty(),
        admin_hosts,
        last_seen_secs: last_seen,
    }
}

fn deterministic_app_id(canonical_key: &str) -> String {
    let hex = sha256_hex(canonical_key.as_bytes());
    format!("app_{}", &hex[..16])
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
