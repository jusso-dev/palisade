//! Privilege monitoring for elevated and admin processes (#160).
//!
//! Records file, registry, service, driver, and sensitive-privilege operations
//! performed by tagged elevated/admin processes that would have been denied
//! under a standard user's filtered token. Supports `off`, `summary`, `unique`,
//! and `all` deduplication modes with per-process caps and a bounded
//! `(object, user)` access-check cache.
//!
//! Derives a minimum-rights analysis in strict preference order (ISM-1508):
//! 1. Targeted ACL change (flagged as risky for path rules per ISM-1392)
//! 2. Brokered content rule
//! 3. Brokered service control rule
//! 4. Custom token with specific privileges
//! 5. Reduced admin
//! 6. Full admin (only when driver load or debug/TCB privileges were used)

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{EVENT_MONITOR_ACTIVITY, ImageIdentity};

/// Default cap on recorded operations per monitored process.
pub const DEFAULT_MAX_RECORDS_PER_PROCESS: usize = 500;
/// Default server-side retention period for monitoring records, in days.
pub const DEFAULT_RETENTION_DAYS: u16 = 30;
/// Default capacity of the per-`(object, user)` filtered-token access-check cache.
pub const DEFAULT_ACCESS_CHECK_CACHE_CAPACITY: usize = 4096;

/// Collection mode for privilege monitoring (`privilege_monitoring`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeMonitoringMode {
    /// Privilege monitoring disabled.
    #[default]
    Off,
    /// Per-process summary with counts per category and distinct target prefixes.
    Summary,
    /// Per-process deduplicated set of unique `(operation, target)` pairs.
    Unique,
    /// Every individual denied-for-standard-user operation up to `max_records_per_process`.
    All,
}

/// Configuration for privilege monitoring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegeMonitoringConfig {
    /// Active collection mode (`off | summary | unique | all`).
    #[serde(default)]
    pub mode: PrivilegeMonitoringMode,
    /// Maximum records stored per process before truncation (default 500).
    #[serde(default = "default_max_records")]
    pub max_records_per_process: usize,
    /// Server-side retention in days (default 30).
    #[serde(default = "default_retention_days")]
    pub retention_days: u16,
    /// Capacity of the `(object, user)` access-check decision cache.
    #[serde(default = "default_cache_cap")]
    pub access_check_cache_capacity: usize,
}

const fn default_max_records() -> usize {
    DEFAULT_MAX_RECORDS_PER_PROCESS
}

const fn default_retention_days() -> u16 {
    DEFAULT_RETENTION_DAYS
}

const fn default_cache_cap() -> usize {
    DEFAULT_ACCESS_CHECK_CACHE_CAPACITY
}

impl Default for PrivilegeMonitoringConfig {
    fn default() -> Self {
        Self {
            mode: PrivilegeMonitoringMode::Off,
            max_records_per_process: DEFAULT_MAX_RECORDS_PER_PROCESS,
            retention_days: DEFAULT_RETENTION_DAYS,
            access_check_cache_capacity: DEFAULT_ACCESS_CHECK_CACHE_CAPACITY,
        }
    }
}

/// High-risk Windows token privileges monitored via Security audit 4673/4674 or
/// token privilege-used flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivePrivilege {
    /// `SeDebugPrivilege`.
    SeDebug,
    /// `SeBackupPrivilege`.
    SeBackup,
    /// `SeRestorePrivilege`.
    SeRestore,
    /// `SeTakeOwnershipPrivilege`.
    SeTakeOwnership,
    /// `SeLoadDriverPrivilege`.
    SeLoadDriver,
    /// `SeImpersonatePrivilege`.
    SeImpersonate,
    /// `SeTcbPrivilege`.
    SeTcb,
    /// `SeAssignPrimaryTokenPrivilege`.
    SeAssignPrimaryToken,
}

impl SensitivePrivilege {
    /// Canonical Windows privilege constant name.
    #[must_use]
    pub const fn windows_name(self) -> &'static str {
        match self {
            Self::SeDebug => "SeDebugPrivilege",
            Self::SeBackup => "SeBackupPrivilege",
            Self::SeRestore => "SeRestorePrivilege",
            Self::SeTakeOwnership => "SeTakeOwnershipPrivilege",
            Self::SeLoadDriver => "SeLoadDriverPrivilege",
            Self::SeImpersonate => "SeImpersonatePrivilege",
            Self::SeTcb => "SeTcbPrivilege",
            Self::SeAssignPrimaryToken => "SeAssignPrimaryTokenPrivilege",
        }
    }

    /// Returns `true` if using this privilege requires full administrative rights
    /// rather than a reduced-admin or narrow custom token.
    #[must_use]
    pub const fn requires_full_admin(self) -> bool {
        matches!(
            self,
            Self::SeDebug | Self::SeLoadDriver | Self::SeTcb | Self::SeAssignPrimaryToken
        )
    }
}

/// Coarse category of a monitored privileged operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationCategory {
    /// Protected file-system write, delete, rename, or ACL modification.
    File,
    /// Protected registry key write, delete, or ACL modification.
    Registry,
    /// Windows service creation, configuration, start, or stop.
    Service,
    /// Kernel driver load.
    Driver,
    /// Sensitive privilege exercise (`SeDebug`, `SeBackup`, etc.).
    Privilege,
}

/// Specific privileged operation kind observed for a monitored process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedOperationKind {
    /// Creating a file in a protected directory.
    FileCreate,
    /// Writing to a file in a protected directory.
    FileWrite,
    /// Deleting a file in a protected directory.
    FileDelete,
    /// Renaming a file in a protected directory.
    FileRename,
    /// Modifying a file or folder ACL.
    FileAclChange,
    /// Writing to a protected registry key (e.g. `HKLM`).
    RegistryWrite,
    /// Deleting a protected registry key or value.
    RegistryDelete,
    /// Modifying a registry key ACL.
    RegistryAclChange,
    /// Creating a Windows service.
    ServiceCreate,
    /// Modifying a Windows service configuration.
    ServiceConfig,
    /// Starting a Windows service.
    ServiceStart,
    /// Stopping a Windows service.
    ServiceStop,
    /// Loading a kernel driver.
    DriverLoad,
    /// Exercising a sensitive token privilege.
    SensitivePrivilegeUse,
}

impl PrivilegedOperationKind {
    /// Returns the coarse [`OperationCategory`] for this operation kind.
    #[must_use]
    pub const fn category(self) -> OperationCategory {
        match self {
            Self::FileCreate
            | Self::FileWrite
            | Self::FileDelete
            | Self::FileRename
            | Self::FileAclChange => OperationCategory::File,
            Self::RegistryWrite | Self::RegistryDelete | Self::RegistryAclChange => {
                OperationCategory::Registry
            }
            Self::ServiceCreate | Self::ServiceConfig | Self::ServiceStart | Self::ServiceStop => {
                OperationCategory::Service
            }
            Self::DriverLoad => OperationCategory::Driver,
            Self::SensitivePrivilegeUse => OperationCategory::Privilege,
        }
    }
}

/// Raw operation reported by ETW Kernel-File, Kernel-Registry, minifilter, SCM,
/// or Security audit 4673/4674 for a tagged process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawOperation {
    /// Process identifier of the actor.
    pub pid: u32,
    /// UTC epoch seconds of the operation.
    pub timestamp_secs: i64,
    /// Operation kind.
    pub kind: PrivilegedOperationKind,
    /// Target path, registry key, service name, driver path, or privilege name.
    pub target: String,
    /// Specific sensitive privilege when `kind == SensitivePrivilegeUse`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege: Option<SensitivePrivilege>,
}

/// Individual monitoring event emitted in `all` mode (`privilege.monitor.activity`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorActivityEvent {
    /// Canonical event type (`privilege.monitor.activity`).
    pub event_type: String,
    /// Process identifier.
    pub pid: u32,
    /// UTC epoch seconds.
    pub timestamp_secs: i64,
    /// Category of operation.
    pub category: OperationCategory,
    /// Specific operation kind.
    pub kind: PrivilegedOperationKind,
    /// Normalised target object.
    pub target: String,
    /// Specific sensitive privilege, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege: Option<SensitivePrivilege>,
}

/// Deduplicated operation record emitted in `unique` mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniqueOperationEntry {
    /// Operation category.
    pub category: OperationCategory,
    /// Specific operation kind.
    pub kind: PrivilegedOperationKind,
    /// Normalised target object.
    pub target: String,
    /// Specific sensitive privilege, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privilege: Option<SensitivePrivilege>,
    /// Number of times this unique operation occurred.
    pub count: u64,
    /// First occurrence timestamp (UTC epoch seconds).
    pub first_seen_secs: i64,
    /// Last occurrence timestamp (UTC epoch seconds).
    pub last_seen_secs: i64,
}

/// Platform-independent seam representing `AccessCheck` evaluated against a
/// standard user's filtered/linked token.
pub trait AccessCheckEvaluator: Send + Sync {
    /// Returns `true` if a standard user's filtered token would be denied the
    /// requested operation on `target`.
    fn would_standard_user_be_denied(
        &self,
        user_sid: &str,
        kind: PrivilegedOperationKind,
        target: &str,
    ) -> bool;
}

/// Portable heuristic implementation of [`AccessCheckEvaluator`] used on
/// non-Windows platforms, offline simulations, and tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultHeuristicAccessChecker;

impl AccessCheckEvaluator for DefaultHeuristicAccessChecker {
    fn would_standard_user_be_denied(
        &self,
        _user_sid: &str,
        kind: PrivilegedOperationKind,
        target: &str,
    ) -> bool {
        let norm = target.trim().replace('/', "\\").to_ascii_lowercase();
        match kind.category() {
            OperationCategory::Service
            | OperationCategory::Driver
            | OperationCategory::Privilege => true,
            OperationCategory::Registry => {
                norm.starts_with("hklm\\")
                    || norm.starts_with("hkey_local_machine\\")
                    || norm.starts_with("hkcr\\")
                    || norm.starts_with("hkey_classes_root\\")
                    || norm.starts_with("\\registry\\machine\\")
            }
            OperationCategory::File => {
                if norm.starts_with("c:\\users\\")
                    || norm.contains("\\appdata\\")
                    || norm.contains("\\temp\\")
                {
                    return false;
                }
                norm.starts_with("c:\\program files\\")
                    || norm.starts_with("c:\\program files (x86)\\")
                    || norm.starts_with("c:\\windows\\")
                    || norm.starts_with("c:\\programdata\\")
                    || norm.starts_with("\\systemroot\\")
            }
        }
    }
}

/// Suggested least-privilege remediation ordered by preference (ISM-1508).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MinimumRightsRemediation {
    /// No operations requiring admin rights were observed; run as standard user.
    StandardUserOnly,
    /// Targeted ACL adjustment on a specific narrow non-OS path (flagged risky
    /// for path-based rules per ISM-1392).
    TargetedAclChange,
    /// Brokered content rule for narrow app-owned file/registry paths (#153).
    BrokeredContentRule,
    /// Brokered service control rule for specific named services.
    ServiceControlRule,
    /// Custom token granting only the narrow observed privileges.
    CustomTokenPrivileges,
    /// Reduced-admin elevation profile (strips debug/driver/ownership rights).
    ReducedAdmin,
    /// Full administrative token required (driver load or debug/TCB use observed).
    FullAdmin,
}

/// Result of analysing the union of privileged operations required by a process
/// or application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimumRightsAnalysis {
    /// Preferred remediation tier.
    pub remediation: MinimumRightsRemediation,
    /// True when the remediation involves a path-level ACL change (flagged per ISM-1392).
    pub risky_path_rule: bool,
    /// Human-readable explanation of observed requirements and chosen tier.
    pub reasoning: String,
    /// Distinct protected file directories touched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_roots: Vec<String>,
    /// Distinct protected registry subtrees touched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_roots: Vec<String>,
    /// Distinct service names touched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    /// Distinct sensitive privileges exercised.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privileges: Vec<SensitivePrivilege>,
    /// Whether any driver load was observed.
    pub driver_load_observed: bool,
}

/// Exportable monitoring report for a single tagged process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMonitorReport {
    /// Process identifier.
    pub pid: u32,
    /// Executable identity.
    pub image: ImageIdentity,
    /// User SID under which the process ran.
    pub user_sid: String,
    /// Process start timestamp (UTC epoch seconds).
    pub started_at_secs: i64,
    /// Collection mode active for this process.
    pub mode: PrivilegeMonitoringMode,
    /// Per-category operation counts (always populated).
    pub category_counts: BTreeMap<OperationCategory, u64>,
    /// Unique operations (populated in `unique` mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unique_operations: Vec<UniqueOperationEntry>,
    /// Individual activity events (populated in `all` mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<MonitorActivityEvent>,
    /// Operations omitted after hitting `max_records_per_process`.
    pub truncated_count: u64,
    /// Derived minimum-rights analysis for this process.
    pub minimum_rights: MinimumRightsAnalysis,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    category: OperationCategory,
    target_lower: String,
    user_sid_lower: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct UniqueKey {
    kind: PrivilegedOperationKind,
    target_lower: String,
    privilege: Option<SensitivePrivilege>,
}

#[derive(Debug)]
struct TrackedProcess {
    pid: u32,
    image: ImageIdentity,
    user_sid: String,
    started_at_secs: i64,
    category_counts: BTreeMap<OperationCategory, u64>,
    file_targets: BTreeSet<String>,
    registry_targets: BTreeSet<String>,
    service_targets: BTreeSet<String>,
    service_kinds: BTreeSet<PrivilegedOperationKind>,
    privileges: BTreeSet<SensitivePrivilege>,
    driver_load_observed: bool,
    unique_map: BTreeMap<UniqueKey, UniqueOperationEntry>,
    events: Vec<MonitorActivityEvent>,
    recorded_count: usize,
    truncated_count: u64,
}

impl TrackedProcess {
    fn analyze(&self) -> MinimumRightsAnalysis {
        derive_minimum_rights_from_sets(
            &self.file_targets,
            &self.registry_targets,
            &self.service_targets,
            &self.service_kinds,
            &self.privileges,
            self.driver_load_observed,
        )
    }

    fn into_report(self, mode: PrivilegeMonitoringMode) -> ProcessMonitorReport {
        let minimum_rights = self.analyze();
        ProcessMonitorReport {
            pid: self.pid,
            image: self.image,
            user_sid: self.user_sid,
            started_at_secs: self.started_at_secs,
            mode,
            category_counts: self.category_counts,
            unique_operations: if mode == PrivilegeMonitoringMode::Unique {
                self.unique_map.into_values().collect()
            } else {
                Vec::new()
            },
            events: if mode == PrivilegeMonitoringMode::All {
                self.events
            } else {
                Vec::new()
            },
            truncated_count: self.truncated_count,
            minimum_rights,
        }
    }
}

/// Derives a [`MinimumRightsAnalysis`] from the union of observed privileged
/// targets and operations across one or more executions.
#[must_use]
pub fn derive_minimum_rights_from_sets(
    file_targets: &BTreeSet<String>,
    registry_targets: &BTreeSet<String>,
    service_targets: &BTreeSet<String>,
    service_kinds: &BTreeSet<PrivilegedOperationKind>,
    privileges: &BTreeSet<SensitivePrivilege>,
    driver_load_observed: bool,
) -> MinimumRightsAnalysis {
    let file_roots: Vec<String> = file_targets
        .iter()
        .map(|p| summarise_file_root(p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let registry_roots: Vec<String> = registry_targets
        .iter()
        .map(|k| summarise_registry_root(k))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let services: Vec<String> = service_targets.iter().cloned().collect();
    let priv_list: Vec<SensitivePrivilege> = privileges.iter().copied().collect();

    let has_files = !file_targets.is_empty();
    let has_reg = !registry_targets.is_empty();
    let has_svc = !service_targets.is_empty();
    let has_priv = !privileges.is_empty();

    if !has_files && !has_reg && !has_svc && !has_priv && !driver_load_observed {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::StandardUserOnly,
            risky_path_rule: false,
            reasoning: "no operations requiring administrative privileges were observed".to_owned(),
            file_roots,
            registry_roots,
            services,
            privileges: priv_list,
            driver_load_observed,
        };
    }

    // Full admin: driver loading or high-impact privileges (SeDebug / SeLoadDriver / SeTcb).
    if driver_load_observed || privileges.iter().any(|p| p.requires_full_admin()) {
        let mut reasons = Vec::new();
        if driver_load_observed {
            reasons.push("driver load observed".to_owned());
        }
        let full_privs: Vec<&str> = privileges
            .iter()
            .filter(|p| p.requires_full_admin())
            .map(|p| p.windows_name())
            .collect();
        if !full_privs.is_empty() {
            reasons.push(format!(
                "sensitive privilege use ({})",
                full_privs.join(", ")
            ));
        }
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::FullAdmin,
            risky_path_rule: false,
            reasoning: format!("requires full_admin: {}", reasons.join("; ")),
            file_roots,
            registry_roots,
            services,
            privileges: priv_list,
            driver_load_observed,
        };
    }

    // Service-only narrow needs (start/stop/config without service creation).
    if has_svc
        && !has_files
        && !has_reg
        && !has_priv
        && !service_kinds.contains(&PrivilegedOperationKind::ServiceCreate)
    {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::ServiceControlRule,
            risky_path_rule: false,
            reasoning: format!(
                "only service control operations observed on [{}]; brokered service control rule avoids full elevation",
                services.join(", ")
            ),
            file_roots,
            registry_roots,
            services,
            privileges: priv_list,
            driver_load_observed,
        };
    }

    // Privilege-only narrow needs (e.g. SeBackup / SeRestore without SeDebug/SeLoadDriver).
    if has_priv && !has_files && !has_reg && !has_svc {
        let names: Vec<&str> = priv_list.iter().map(|p| p.windows_name()).collect();
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::CustomTokenPrivileges,
            risky_path_rule: false,
            reasoning: format!(
                "only narrow token privileges exercised ({}); a custom token avoids standing admin",
                names.join(", ")
            ),
            file_roots,
            registry_roots,
            services,
            privileges: priv_list,
            driver_load_observed,
        };
    }

    // Narrow non-OS single-subtree file writes in ProgramData (targeted ACL or brokered content).
    let touches_os_dir = file_targets.iter().any(|p| {
        let low = p.to_ascii_lowercase();
        low.starts_with("c:\\windows\\")
            || low.starts_with("c:\\program files\\")
            || low.starts_with("c:\\program files (x86)\\")
    });
    let touches_programdata_only = has_files
        && !has_reg
        && !has_svc
        && !has_priv
        && !touches_os_dir
        && file_roots.len() == 1
        && file_targets
            .iter()
            .all(|p| p.to_ascii_lowercase().starts_with("c:\\programdata\\"));

    if touches_programdata_only {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::TargetedAclChange,
            risky_path_rule: true,
            reasoning: format!(
                "writes confined to {}; targeted ACL change or brokered content rule suffices (path-based elevation flagged risky per ISM-1392)",
                file_roots.join(", ")
            ),
            file_roots,
            registry_roots,
            services,
            privileges: priv_list,
            driver_load_observed,
        };
    }

    // Narrow vendor registry subtree only (no Program Files / Windows writes, no services).
    let narrow_vendor_registry_only = !has_files
        && has_reg
        && !has_svc
        && !has_priv
        && registry_roots.len() <= 2
        && registry_targets.iter().all(|k| {
            let low = k.to_ascii_lowercase();
            low.starts_with("hklm\\software\\") && !low.starts_with("hklm\\software\\policies\\")
        });

    if narrow_vendor_registry_only {
        return MinimumRightsAnalysis {
            remediation: MinimumRightsRemediation::BrokeredContentRule,
            risky_path_rule: false,
            reasoning: format!(
                "writes confined to {}; brokered content/configuration rule avoids full elevation",
                registry_roots.join(", ")
            ),
            file_roots,
            registry_roots,
            services,
            privileges: priv_list,
            driver_load_observed,
        };
    }

    // Default for installers/updaters writing Program Files + HKLM\Software without debug/driver use.
    let mut parts = Vec::new();
    if !registry_roots.is_empty() {
        parts.push(format!("HKLM writes under {}", registry_roots.join(", ")));
    }
    if !file_roots.is_empty() {
        parts.push(format!(
            "protected file writes under {}",
            file_roots.join(", ")
        ));
    }
    if !services.is_empty() {
        parts.push(format!("service operations on {}", services.join(", ")));
    }
    if !priv_list.is_empty() {
        let names: Vec<&str> = priv_list.iter().map(|p| p.windows_name()).collect();
        parts.push(format!("privileges {}", names.join(", ")));
    }

    MinimumRightsAnalysis {
        remediation: MinimumRightsRemediation::ReducedAdmin,
        risky_path_rule: false,
        reasoning: format!(
            "monitoring shows {}; reduced_admin provides required access without debug or driver rights",
            parts.join("; ")
        ),
        file_roots,
        registry_roots,
        services,
        privileges: priv_list,
        driver_load_observed,
    }
}

fn summarise_file_root(path: &str) -> String {
    let norm = path.replace('/', "\\");
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 3 {
        format!("{}\\{}\\{}", parts[0], parts[1], parts[2])
    } else {
        norm
    }
}

fn summarise_registry_root(key: &str) -> String {
    let norm = key.replace('/', "\\");
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 3 {
        format!("{}\\{}\\{}", parts[0], parts[1], parts[2])
    } else {
        norm
    }
}

/// Endpoint privilege monitor tracking operations performed by tagged elevated
/// processes.
#[derive(Debug)]
pub struct PrivilegeMonitor {
    config: PrivilegeMonitoringConfig,
    processes: BTreeMap<u32, TrackedProcess>,
    access_cache: BTreeMap<CacheKey, bool>,
    cache_hits: u64,
    cache_misses: u64,
}

impl PrivilegeMonitor {
    /// Creates a new [`PrivilegeMonitor`] with the given configuration.
    #[must_use]
    pub fn new(config: PrivilegeMonitoringConfig) -> Self {
        Self {
            config,
            processes: BTreeMap::new(),
            access_cache: BTreeMap::new(),
            cache_hits: 0,
            cache_misses: 0,
        }
    }

    /// Returns the active monitoring configuration.
    #[must_use]
    pub const fn config(&self) -> &PrivilegeMonitoringConfig {
        &self.config
    }

    /// Returns `(hits, misses)` for the `(object, user)` filtered-token access-check cache.
    #[must_use]
    pub const fn cache_stats(&self) -> (u64, u64) {
        (self.cache_hits, self.cache_misses)
    }

    /// Tags a newly started elevated/admin process for monitoring.
    pub fn tag_process(
        &mut self,
        pid: u32,
        image: ImageIdentity,
        user_sid: impl Into<String>,
        started_at_secs: i64,
    ) {
        if self.config.mode == PrivilegeMonitoringMode::Off {
            return;
        }
        self.processes.insert(
            pid,
            TrackedProcess {
                pid,
                image,
                user_sid: user_sid.into(),
                started_at_secs,
                category_counts: BTreeMap::new(),
                file_targets: BTreeSet::new(),
                registry_targets: BTreeSet::new(),
                service_targets: BTreeSet::new(),
                service_kinds: BTreeSet::new(),
                privileges: BTreeSet::new(),
                driver_load_observed: false,
                unique_map: BTreeMap::new(),
                events: Vec::new(),
                recorded_count: 0,
                truncated_count: 0,
            },
        );
    }

    /// Records an operation from a process, filtering through the cached
    /// filtered-token [`AccessCheckEvaluator`].
    ///
    /// Returns `true` if the operation required elevation (would have been denied
    /// to a standard user) and was recorded.
    pub fn record_operation(
        &mut self,
        op: RawOperation,
        evaluator: &dyn AccessCheckEvaluator,
    ) -> bool {
        if self.config.mode == PrivilegeMonitoringMode::Off {
            return false;
        }
        let Some(user_sid) = self.processes.get(&op.pid).map(|p| p.user_sid.clone()) else {
            return false;
        };

        let norm_target = op.target.trim().replace('/', "\\");
        let category = op.kind.category();
        let cache_key = CacheKey {
            category,
            target_lower: norm_target.to_ascii_lowercase(),
            user_sid_lower: user_sid.to_ascii_lowercase(),
        };

        let denied_for_standard = if let Some(&cached) = self.access_cache.get(&cache_key) {
            self.cache_hits = self.cache_hits.saturating_add(1);
            cached
        } else {
            self.cache_misses = self.cache_misses.saturating_add(1);
            let denied = evaluator.would_standard_user_be_denied(&user_sid, op.kind, &norm_target);
            if self.config.access_check_cache_capacity > 0 {
                if self.access_cache.len() >= self.config.access_check_cache_capacity
                    && let Some(first_key) = self.access_cache.keys().next().cloned()
                {
                    self.access_cache.remove(&first_key);
                }
                self.access_cache.insert(cache_key, denied);
            }
            denied
        };

        if !denied_for_standard {
            return false;
        }

        let Some(proc_state) = self.processes.get_mut(&op.pid) else {
            return false;
        };

        // Always update category totals and minimum-rights target sets even if detailed
        // event lists hit the per-process cap, bounded by `max_records_per_process`.
        if proc_state.recorded_count >= self.config.max_records_per_process {
            // In `unique` mode, incrementing an existing unique entry's count does not
            // grow memory, so allow updates to already-tracked keys.
            if self.config.mode == PrivilegeMonitoringMode::Unique {
                let ukey = UniqueKey {
                    kind: op.kind,
                    target_lower: norm_target.to_ascii_lowercase(),
                    privilege: op.privilege,
                };
                if let Some(existing) = proc_state.unique_map.get_mut(&ukey) {
                    existing.count = existing.count.saturating_add(1);
                    existing.first_seen_secs = existing.first_seen_secs.min(op.timestamp_secs);
                    existing.last_seen_secs = existing.last_seen_secs.max(op.timestamp_secs);
                    *proc_state.category_counts.entry(category).or_insert(0) += 1;
                    return true;
                }
            }
            proc_state.truncated_count = proc_state.truncated_count.saturating_add(1);
            return false;
        }

        *proc_state.category_counts.entry(category).or_insert(0) += 1;
        match category {
            OperationCategory::File => {
                proc_state.file_targets.insert(norm_target.clone());
            }
            OperationCategory::Registry => {
                proc_state.registry_targets.insert(norm_target.clone());
            }
            OperationCategory::Service => {
                proc_state.service_targets.insert(norm_target.clone());
                proc_state.service_kinds.insert(op.kind);
            }
            OperationCategory::Driver => {
                proc_state.driver_load_observed = true;
            }
            OperationCategory::Privilege => {
                if let Some(priv_kind) = op.privilege {
                    proc_state.privileges.insert(priv_kind);
                }
            }
        }

        match self.config.mode {
            PrivilegeMonitoringMode::Off => false,
            PrivilegeMonitoringMode::Summary => {
                proc_state.recorded_count += 1;
                true
            }
            PrivilegeMonitoringMode::Unique => {
                let ukey = UniqueKey {
                    kind: op.kind,
                    target_lower: norm_target.to_ascii_lowercase(),
                    privilege: op.privilege,
                };
                if let Some(existing) = proc_state.unique_map.get_mut(&ukey) {
                    existing.count = existing.count.saturating_add(1);
                    existing.first_seen_secs = existing.first_seen_secs.min(op.timestamp_secs);
                    existing.last_seen_secs = existing.last_seen_secs.max(op.timestamp_secs);
                } else {
                    proc_state.recorded_count += 1;
                    proc_state.unique_map.insert(
                        ukey,
                        UniqueOperationEntry {
                            category,
                            kind: op.kind,
                            target: norm_target,
                            privilege: op.privilege,
                            count: 1,
                            first_seen_secs: op.timestamp_secs,
                            last_seen_secs: op.timestamp_secs,
                        },
                    );
                }
                true
            }
            PrivilegeMonitoringMode::All => {
                proc_state.recorded_count += 1;
                proc_state.events.push(MonitorActivityEvent {
                    event_type: EVENT_MONITOR_ACTIVITY.to_owned(),
                    pid: op.pid,
                    timestamp_secs: op.timestamp_secs,
                    category,
                    kind: op.kind,
                    target: norm_target,
                    privilege: op.privilege,
                });
                true
            }
        }
    }

    /// Computes the current [`MinimumRightsAnalysis`] for a tagged process without
    /// removing it from monitoring.
    #[must_use]
    pub fn analyze_process(&self, pid: u32) -> Option<MinimumRightsAnalysis> {
        self.processes.get(&pid).map(TrackedProcess::analyze)
    }

    /// Finalises and removes a tagged process (for example on process exit),
    /// returning its [`ProcessMonitorReport`].
    #[must_use]
    pub fn finish_process(&mut self, pid: u32) -> Option<ProcessMonitorReport> {
        self.processes
            .remove(&pid)
            .map(|p| p.into_report(self.config.mode))
    }

    /// Drains all tracked processes into uploadable [`ProcessMonitorReport`]s.
    #[must_use]
    pub fn drain_reports(&mut self) -> Vec<ProcessMonitorReport> {
        let mode = self.config.mode;
        std::mem::take(&mut self.processes)
            .into_values()
            .map(|p| p.into_report(mode))
            .collect()
    }
}
