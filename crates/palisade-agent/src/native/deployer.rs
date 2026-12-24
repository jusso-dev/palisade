//! Transactional agent-side native policy deployer, pluggable staging backends,
//! and ADR 0018 emergency-mode invariant enforcement (#89, #91, #88).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use palisade_core::Guid;
use palisade_core::codeintegrity::{
    RuleOption, VersionEx, is_inbox_policy_guid, is_reserved_policy_guid,
};
use palisade_policy::native::ci::bin::{compile_cip, decompile_cip, inspect_cip};
use palisade_policy::native::ci::multi::{LEGACY_POLICY_FILENAME, MultiPolicyPlan, PolicyUnit};
use palisade_policy::native::lint::{LintContext, LintReport, lint_plan};
use serde::{Deserialize, Serialize};

use crate::native::compile::is_marked;
use crate::native::reconcile::{
    ActivePolicySnapshot, ObservedPolicy, ReconciliationReport, reconcile_plan,
};
use crate::native::rollback::{
    DeadManRollbackTimer, LkgStore, LkgUnitRecord, PostDeployHealth, RollbackDecision,
    RollbackError, RollbackTrigger, SafeModePolicy, atomic_write, sanitize_filename, sha256_lower,
};

/// Capabilities reported by a [`NativeDeployBackend`] (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployCaps {
    /// Supports adding/updating policies without a reboot.
    pub rebootless_add: bool,
    /// Supports removing unsigned policies without a reboot.
    pub rebootless_remove: bool,
    /// Supports multi-policy format (`{GUID}.cip` in `CiPolicies\Active`).
    pub supports_multiple_format: bool,
    /// Supports signed policies (including EFI System Partition staging).
    pub supports_signed: bool,
    /// Supports legacy rule-collection policy application.
    pub supports_rule_collection: bool,
    /// Optional per-payload byte cap (`Some(350_000)` for MDM, `None` for agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_payload_bytes: Option<usize>,
}

/// One compiled binary unit handed to a [`NativeDeployBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedBinaryUnit {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Base policy GUID.
    pub base_policy_id: Guid,
    /// Target filename (`{GUID}.cip` or `SiPolicy.p7b`).
    pub filename: String,
    /// Whether the unit is signed (also staged to ESP).
    pub signed: bool,
    /// Raw or PKCS#7-signed binary bytes.
    pub bytes: Vec<u8>,
}

/// Explicit signed override allowing deployment despite overridable `NAT0xx` lint errors (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLintOverride {
    /// Operator identity authorizing the override.
    pub approved_by: String,
    /// Mandatory audit justification.
    pub justification: String,
    /// Signed audit token / signature digest (non-empty).
    pub signature_token: String,
}

impl SignedLintOverride {
    /// Validates that the override carries non-empty approver, justification, and token.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.approved_by.trim().is_empty()
            && !self.justification.trim().is_empty()
            && !self.signature_token.trim().is_empty()
    }
}

/// Outcome of a transactional [`NativeDeployer::apply_plan`] call (#89, #91).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// Number of units staged and activated.
    pub applied_units: usize,
    /// Pre-deploy lint report.
    pub lint_report: LintReport,
    /// Post-deploy reconciliation report.
    pub reconciliation: ReconciliationReport,
    /// Armed dead-man rollback timer (armed when any applied unit is enforcing).
    pub deadman_timer: DeadManRollbackTimer,
    /// True if a reboot is required for full activation.
    pub requires_reboot: bool,
}

/// A plan that passed every check and only has to be activated
/// ([`NativeDeployer::prepare`]).
#[derive(Clone, Debug)]
pub struct PreparedPlan {
    lint_report: LintReport,
    before: ActivePolicySnapshot,
    units: Vec<StagedBinaryUnit>,
}

/// Error returned by [`NativeDeployBackend`] or [`NativeDeployer`] (#89, #91).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeployError {
    /// ADR 0018 emergency invariant: while in emergency mode, the agent NEVER
    /// modifies, removes, replaces, or refreshes installed OS-native policies.
    EmergencyModeLocked,
    /// Pre-deployment linter reported blocking `NAT0xx` error(s).
    PreDeployLintBlocked {
        /// Full lint report.
        report: LintReport,
    },
    /// Attempted to remove a protected OS inbox/system policy (hard guard, #89).
    InboxPolicyRemovalForbidden(Guid),
    /// Attempted to remove a policy Palisade did not create.
    ForeignPolicyRemovalForbidden(Guid),
    /// Attempted to delete a signed base policy directly without the #85 retirement sequence.
    SignedDirectRemovalForbidden(Guid),
    /// Binary compilation of a unit failed.
    CompileFailed(String),
    /// Staging or OS activation failed (triggers automatic rollback to LKG).
    BackendFailed(String),
    /// The OS may or may not apply the new policy: it could not be asked, or
    /// neither the activation nor the rollback went through. The caller has to
    /// treat the policy as deployed, and as unproven.
    Unsettled(String),
    /// The agent's own record of its deployments could not be written.
    StateNotSaved(String),
    /// LKG store or rollback failed.
    Rollback(RollbackError),
}

impl fmt::Display for DeployError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmergencyModeLocked => f.write_str(
                "ADR 0018 emergency invariant: native policy mutations are forbidden while the agent is in emergency mode",
            ),
            Self::PreDeployLintBlocked { report } => write!(
                f,
                "pre-deployment lint blocked deployment with {} error(s)",
                report.error_count()
            ),
            Self::InboxPolicyRemovalForbidden(g) => write!(
                f,
                "hard guard: refusing to remove inbox/system policy {}",
                g.to_braced_upper()
            ),
            Self::ForeignPolicyRemovalForbidden(g) => write!(
                f,
                "hard guard: refusing to remove policy {}, which Palisade did not create",
                g.to_braced_upper()
            ),
            Self::SignedDirectRemovalForbidden(g) => write!(
                f,
                "refusing direct deletion of signed base policy {}; use the signed retirement sequence first",
                g.to_braced_upper()
            ),
            Self::CompileFailed(msg) => write!(f, "binary policy compilation failed: {msg}"),
            Self::BackendFailed(msg) => write!(f, "native deployment backend failed: {msg}"),
            Self::Unsettled(msg) => {
                write!(f, "it is not known which native policy the OS applies: {msg}")
            }
            Self::StateNotSaved(msg) => {
                write!(f, "the native policy state cannot be saved: {msg}")
            }
            Self::Rollback(e) => write!(f, "rollback failed: {e}"),
        }
    }
}

impl std::error::Error for DeployError {}

impl From<RollbackError> for DeployError {
    fn from(value: RollbackError) -> Self {
        Self::Rollback(value)
    }
}

/// Pluggable OS-native deployment backend (OS policy tool, `CodeIntegrity\CiPolicies\Active`,
/// `SiPolicy.p7b`, ESP, or deterministic in-memory backend, #89).
pub trait NativeDeployBackend {
    /// Returns this backend's capabilities.
    fn capabilities(&self) -> DeployCaps;

    /// Stages one binary unit atomically to the active policy directory (and ESP if signed).
    fn stage_unit(&self, unit: &StagedBinaryUnit) -> Result<(), DeployError>;

    /// Removes a non-inbox policy file by GUID.
    fn remove_unit(&self, policy_id: Guid, allow_signed_direct: bool) -> Result<(), DeployError>;

    /// Invokes the OS refresh/activation mechanism (OS policy tool update / WMI refresh).
    fn activate_refresh(&self) -> Result<(), DeployError>;

    /// Captures the endpoint's current [`ActivePolicySnapshot`].
    fn observe_active(&self, now_unix: i64) -> Result<ActivePolicySnapshot, DeployError>;

    /// Reads the raw binary bytes currently staged on disk for `policy_id`, if any.
    fn read_staged_bytes(&self, policy_id: Guid) -> Result<Option<(String, Vec<u8>)>, DeployError>;
}

impl<B: NativeDeployBackend + ?Sized> NativeDeployBackend for Arc<B> {
    fn capabilities(&self) -> DeployCaps {
        (**self).capabilities()
    }
    fn stage_unit(&self, unit: &StagedBinaryUnit) -> Result<(), DeployError> {
        (**self).stage_unit(unit)
    }
    fn remove_unit(&self, policy_id: Guid, allow_signed_direct: bool) -> Result<(), DeployError> {
        (**self).remove_unit(policy_id, allow_signed_direct)
    }
    fn activate_refresh(&self) -> Result<(), DeployError> {
        (**self).activate_refresh()
    }
    fn observe_active(&self, now_unix: i64) -> Result<ActivePolicySnapshot, DeployError> {
        (**self).observe_active(now_unix)
    }
    fn read_staged_bytes(&self, policy_id: Guid) -> Result<Option<(String, Vec<u8>)>, DeployError> {
        (**self).read_staged_bytes(policy_id)
    }
}

/// Cross-platform filesystem staging backend writing atomically into
/// `<active_dir>/{GUID}.cip` (or `<legacy_dir>/SiPolicy.p7b`) and an optional
/// `<esp_dir>/{GUID}.cip` for signed policies (#89).
#[derive(Clone, Debug)]
pub struct FilesystemDeployBackend {
    /// Active multi-policy directory (e.g. `...\CodeIntegrity\CiPolicies\Active`).
    pub active_dir: PathBuf,
    /// Legacy single-policy directory (e.g. `...\CodeIntegrity`).
    pub legacy_dir: PathBuf,
    /// Optional EFI System Partition staging directory for signed policies.
    pub esp_active_dir: Option<PathBuf>,
    /// Whether Secure Boot is reported active on this host.
    pub secure_boot_enabled: bool,
}

impl FilesystemDeployBackend {
    /// Creates a new filesystem backend rooted under `base_dir` (creating
    /// `active`, `legacy`, and `esp` subdirectories cleanly for portable hosts/tests).
    #[must_use]
    pub fn new(
        active_dir: impl Into<PathBuf>,
        legacy_dir: impl Into<PathBuf>,
        esp_active_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            active_dir: active_dir.into(),
            legacy_dir: legacy_dir.into(),
            esp_active_dir,
            secure_boot_enabled: true,
        }
    }

    fn target_path(&self, filename: &str) -> PathBuf {
        let safe = sanitize_filename(filename);
        if safe.eq_ignore_ascii_case(LEGACY_POLICY_FILENAME) {
            self.legacy_dir.join(safe)
        } else {
            self.active_dir.join(safe)
        }
    }
}

impl NativeDeployBackend for FilesystemDeployBackend {
    fn capabilities(&self) -> DeployCaps {
        DeployCaps {
            rebootless_add: true,
            rebootless_remove: true,
            supports_multiple_format: true,
            supports_signed: self.esp_active_dir.is_some(),
            supports_rule_collection: true,
            max_payload_bytes: None,
        }
    }

    fn stage_unit(&self, unit: &StagedBinaryUnit) -> Result<(), DeployError> {
        let dst = self.target_path(&unit.filename);
        atomic_write(&dst, &unit.bytes).map_err(DeployError::Rollback)?;
        if unit.signed
            && let Some(esp_dir) = &self.esp_active_dir
        {
            let esp_dst = esp_dir.join(sanitize_filename(&unit.filename));
            atomic_write(&esp_dst, &unit.bytes).map_err(DeployError::Rollback)?;
        }
        Ok(())
    }

    fn remove_unit(&self, policy_id: Guid, allow_signed_direct: bool) -> Result<(), DeployError> {
        if is_inbox_policy_guid(policy_id) || is_reserved_policy_guid(policy_id) {
            return Err(DeployError::InboxPolicyRemovalForbidden(policy_id));
        }
        let filename = format!("{}.cip", policy_id.to_braced_upper());
        let path = self.active_dir.join(&filename);
        if path.exists() {
            if !allow_signed_direct
                && let Ok(bytes) = fs::read(&path)
                && let Ok(fp) = inspect_cip(&bytes)
                && fp.is_signed_envelope
                && fp.policy_id == fp.base_policy_id
            {
                return Err(DeployError::SignedDirectRemovalForbidden(policy_id));
            }
            fs::remove_file(&path).map_err(|e| DeployError::BackendFailed(e.to_string()))?;
        }
        if let Some(esp_dir) = &self.esp_active_dir {
            let esp_path = esp_dir.join(&filename);
            if esp_path.exists() {
                fs::remove_file(&esp_path)
                    .map_err(|e| DeployError::BackendFailed(e.to_string()))?;
            }
        }
        Ok(())
    }

    fn activate_refresh(&self) -> Result<(), DeployError> {
        // Portable filesystem staging completes atomically; on Windows hosts,
        // the OS-specific service wrapper invokes the OS policy tool or WMI refresh.
        Ok(())
    }

    fn observe_active(&self, now_unix: i64) -> Result<ActivePolicySnapshot, DeployError> {
        let mut observed = Vec::new();
        let mut seen_guids: BTreeMap<Guid, String> = BTreeMap::new();
        let mut duplicate_warnings = Vec::new();

        let scan_file = |path: &PathBuf,
                         observed: &mut Vec<ObservedPolicy>,
                         seen: &mut BTreeMap<Guid, String>,
                         dups: &mut Vec<String>| {
            let Ok(bytes) = fs::read(path) else {
                return;
            };
            let Ok(pol) = decompile_cip(&bytes) else {
                return;
            };
            let Ok(fp) = inspect_cip(&bytes) else {
                return;
            };
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if let Some(prev) = seen.insert(fp.policy_id, fname.clone()) {
                dups.push(format!(
                    "duplicate policy {} found in both `{prev}` and `{fname}`",
                    fp.policy_id.to_braced_upper()
                ));
            }
            observed.push(ObservedPolicy {
                policy_id: fp.policy_id,
                base_policy_id: fp.base_policy_id,
                friendly_name: pol.friendly_name.clone(),
                version: fp.version,
                is_system_policy: is_inbox_policy_guid(fp.policy_id),
                is_signed: fp.is_signed_envelope,
                has_file_on_disk: true,
                is_enforced: !pol.options.contains(&RuleOption::EnabledAuditMode),
                is_authorized: true,
                is_effective: true,
                raw_sha256: fp.raw_sha256,
                status: 0,
                is_owned: is_marked(&pol),
            });
        };

        if let Ok(rd) = fs::read_dir(&self.active_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("cip") || e.eq_ignore_ascii_case("p7b"))
                {
                    scan_file(&p, &mut observed, &mut seen_guids, &mut duplicate_warnings);
                }
            }
        }
        let legacy_file = self.legacy_dir.join(LEGACY_POLICY_FILENAME);
        if legacy_file.exists() {
            scan_file(
                &legacy_file,
                &mut observed,
                &mut seen_guids,
                &mut duplicate_warnings,
            );
        }

        Ok(ActivePolicySnapshot::from_observed(
            now_unix,
            self.secure_boot_enabled,
            observed,
            duplicate_warnings,
        ))
    }

    fn read_staged_bytes(&self, policy_id: Guid) -> Result<Option<(String, Vec<u8>)>, DeployError> {
        let filename = format!("{}.cip", policy_id.to_braced_upper());
        let path = self.active_dir.join(&filename);
        if path.exists() {
            let bytes = fs::read(&path).map_err(|e| DeployError::BackendFailed(e.to_string()))?;
            return Ok(Some((filename, bytes)));
        }
        Ok(None)
    }
}

/// Deterministic in-memory [`NativeDeployBackend`] for cross-platform unit and
/// fault-injection tests (#89, #91).
#[derive(Clone, Debug, Default)]
pub struct InMemoryDeployBackend {
    state: Arc<Mutex<InMemoryState>>,
}

#[derive(Clone, Debug, Default)]
struct InMemoryState {
    staged: BTreeMap<Guid, StagedBinaryUnit>,
    inbox_policies: Vec<ObservedPolicy>,
    fail_next_activate: bool,
    fail_stage_for: Option<Guid>,
    activate_count: usize,
    esp_staged: BTreeMap<Guid, Vec<u8>>,
}

impl InMemoryDeployBackend {
    /// Creates an empty in-memory backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a protected OS inbox policy into the simulated host.
    pub fn add_inbox_policy(&self, policy: ObservedPolicy) {
        if let Ok(mut guard) = self.state.lock() {
            guard.inbox_policies.push(policy);
        }
    }

    /// Injects a one-shot activation failure to verify automatic rollback.
    pub fn set_fail_next_activate(&self, fail: bool) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_activate = fail;
        }
    }

    /// Injects a staging failure for a specific `PolicyID`.
    pub fn set_fail_stage_for(&self, policy_id: Option<Guid>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_stage_for = policy_id;
        }
    }

    /// Returns how many times `activate_refresh` succeeded.
    #[must_use]
    pub fn activate_count(&self) -> usize {
        self.state.lock().map(|g| g.activate_count).unwrap_or(0)
    }

    /// Returns whether `policy_id` was mirrored into the simulated ESP.
    #[must_use]
    pub fn has_esp_copy(&self, policy_id: Guid) -> bool {
        self.state
            .lock()
            .map(|g| g.esp_staged.contains_key(&policy_id))
            .unwrap_or(false)
    }
}

impl NativeDeployBackend for InMemoryDeployBackend {
    fn capabilities(&self) -> DeployCaps {
        DeployCaps {
            rebootless_add: true,
            rebootless_remove: true,
            supports_multiple_format: true,
            supports_signed: true,
            supports_rule_collection: true,
            max_payload_bytes: None,
        }
    }

    fn stage_unit(&self, unit: &StagedBinaryUnit) -> Result<(), DeployError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DeployError::BackendFailed("mutex poisoned".to_owned()))?;
        if guard.fail_stage_for == Some(unit.policy_id) {
            return Err(DeployError::BackendFailed(format!(
                "injected staging failure for {}",
                unit.policy_id.to_braced_upper()
            )));
        }
        if unit.signed {
            guard.esp_staged.insert(unit.policy_id, unit.bytes.clone());
        }
        guard.staged.insert(unit.policy_id, unit.clone());
        Ok(())
    }

    fn remove_unit(&self, policy_id: Guid, allow_signed_direct: bool) -> Result<(), DeployError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DeployError::BackendFailed("mutex poisoned".to_owned()))?;
        if is_inbox_policy_guid(policy_id)
            || is_reserved_policy_guid(policy_id)
            || guard
                .inbox_policies
                .iter()
                .any(|p| p.policy_id == policy_id && p.is_system_policy)
        {
            return Err(DeployError::InboxPolicyRemovalForbidden(policy_id));
        }
        if !allow_signed_direct
            && let Some(existing) = guard.staged.get(&policy_id)
            && existing.signed
            && existing.policy_id == existing.base_policy_id
        {
            return Err(DeployError::SignedDirectRemovalForbidden(policy_id));
        }
        guard.staged.remove(&policy_id);
        guard.esp_staged.remove(&policy_id);
        Ok(())
    }

    fn activate_refresh(&self) -> Result<(), DeployError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DeployError::BackendFailed("mutex poisoned".to_owned()))?;
        if guard.fail_next_activate {
            guard.fail_next_activate = false;
            return Err(DeployError::BackendFailed(
                "injected activation refresh failure (event 3100)".to_owned(),
            ));
        }
        guard.activate_count = guard.activate_count.saturating_add(1);
        Ok(())
    }

    fn observe_active(&self, now_unix: i64) -> Result<ActivePolicySnapshot, DeployError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DeployError::BackendFailed("mutex poisoned".to_owned()))?;
        let mut policies = guard.inbox_policies.clone();
        for unit in guard.staged.values() {
            let (friendly_name, version, is_enforced, raw_sha256) =
                match (decompile_cip(&unit.bytes), inspect_cip(&unit.bytes)) {
                    (Ok(pol), Ok(fp)) => (
                        pol.friendly_name,
                        fp.version,
                        !pol.options.contains(&RuleOption::EnabledAuditMode),
                        fp.raw_sha256,
                    ),
                    _ => (
                        unit.filename.clone(),
                        palisade_core::codeintegrity::VersionEx::DEFAULT_POLICY,
                        true,
                        sha256_lower(&unit.bytes),
                    ),
                };
            policies.push(ObservedPolicy {
                policy_id: unit.policy_id,
                base_policy_id: unit.base_policy_id,
                friendly_name,
                version,
                is_system_policy: false,
                is_signed: unit.signed,
                has_file_on_disk: true,
                is_enforced,
                is_authorized: true,
                is_effective: true,
                raw_sha256,
                status: 0,
                is_owned: true,
            });
        }
        Ok(ActivePolicySnapshot::from_observed(
            now_unix,
            true,
            policies,
            Vec::new(),
        ))
    }

    fn read_staged_bytes(&self, policy_id: Guid) -> Result<Option<(String, Vec<u8>)>, DeployError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DeployError::BackendFailed("mutex poisoned".to_owned()))?;
        Ok(guard
            .staged
            .get(&policy_id)
            .map(|u| (u.filename.clone(), u.bytes.clone())))
    }
}

/// Transactional agent native policy deployer enforcing pre-deploy lint,
/// 3-generation LKG snapshots, dead-man rollback, and ADR 0018 emergency-mode
/// invariants (#89, #91, #88).
pub struct NativeDeployer<B: NativeDeployBackend> {
    backend: B,
    lkg: LkgStore,
    emergency_mode: bool,
    safe_mode_policy: SafeModePolicy,
    deadman_soak_secs: u64,
    owned: BTreeSet<Guid>,
    known_good: bool,
}

impl<B: NativeDeployBackend> NativeDeployer<B> {
    /// Creates a new [`NativeDeployer`] backed by `backend` and `lkg`.
    #[must_use]
    pub fn new(backend: B, lkg: LkgStore) -> Self {
        Self {
            backend,
            lkg,
            emergency_mode: false,
            safe_mode_policy: SafeModePolicy::KeepNativePolicy,
            deadman_soak_secs: crate::native::rollback::DEFAULT_DEADMAN_SOAK_SECS,
            owned: BTreeSet::new(),
            known_good: true,
        }
    }

    /// Names policies Palisade deployed, by the agent's own record. A policy
    /// whose file is gone can still be active until the next restart, and
    /// then only this record says whose it is.
    pub fn set_owned(&mut self, owned: BTreeSet<Guid>) {
        self.owned = owned;
    }

    /// Whether what is deployed now is worth rolling back to. While it is
    /// not (a deployment still in its soak), [`Self::apply_plan`] keeps the
    /// last snapshot rather than taking one of an unproven policy.
    pub fn set_known_good(&mut self, known_good: bool) {
        self.known_good = known_good;
    }

    /// Whether Palisade made `policy`. Nothing else is ever snapshotted,
    /// replaced or removed.
    #[must_use]
    pub fn owns(&self, policy: &ObservedPolicy) -> bool {
        !policy.is_system_policy
            && !is_inbox_policy_guid(policy.policy_id)
            && !is_reserved_policy_guid(policy.policy_id)
            && (policy.is_owned || self.owned.contains(&policy.policy_id))
    }

    /// Sets the ADR 0018 emergency-mode lock flag. When `true`, all mutations
    /// to native policies are refused so existing native policies remain intact.
    pub fn set_emergency_mode(&mut self, active: bool) {
        self.emergency_mode = active;
    }

    /// Configures safe-mode behaviour.
    pub fn set_safe_mode_policy(&mut self, policy: SafeModePolicy) {
        self.safe_mode_policy = policy;
    }

    /// Configures the dead-man switch soak duration in seconds.
    pub fn set_deadman_soak_secs(&mut self, secs: u64) {
        self.deadman_soak_secs = secs;
    }

    /// Returns the configured safe-mode policy.
    #[must_use]
    pub const fn safe_mode_policy(&self) -> SafeModePolicy {
        self.safe_mode_policy
    }

    /// Returns a reference to the underlying backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a reference to the 3-generation LKG store.
    #[must_use]
    pub const fn lkg(&self) -> &LkgStore {
        &self.lkg
    }

    /// Transactionally applies `plan` (#89, #91): [`Self::prepare`], then
    /// [`Self::commit`].
    pub fn apply_plan(
        &self,
        plan: &MultiPolicyPlan,
        lint_ctx: &LintContext,
        prebuilt_binaries: &BTreeMap<Guid, Vec<u8>>,
        lint_override: Option<&SignedLintOverride>,
        now_unix: i64,
    ) -> Result<ApplyOutcome, DeployError> {
        let prepared = self.prepare(plan, lint_ctx, prebuilt_binaries, lint_override, now_unix)?;
        self.commit(plan, prepared, now_unix)
    }

    /// Everything a deployment of `plan` needs before the OS changes, so the
    /// caller can record it first:
    /// 1. Enforces the ADR 0018 emergency-mode invariant.
    /// 2. Runs the `NAT001`–`NAT2xx` pre-deploy linter (blocking on `Error`
    ///    unless a valid [`SignedLintOverride`] is supplied AND no non-overridable
    ///    errors are present).
    /// 3. Snapshots currently active Palisade units into the 3-gen LKG store.
    /// 4. Compiles all units (using `prebuilt_binaries` when signed artifacts
    ///    are supplied by the server).
    ///
    /// An error leaves the OS as it was.
    pub fn prepare(
        &self,
        plan: &MultiPolicyPlan,
        lint_ctx: &LintContext,
        prebuilt_binaries: &BTreeMap<Guid, Vec<u8>>,
        lint_override: Option<&SignedLintOverride>,
        now_unix: i64,
    ) -> Result<PreparedPlan, DeployError> {
        if self.emergency_mode {
            return Err(DeployError::EmergencyModeLocked);
        }

        // 1. Pre-deploy lint gate
        let lint_report = lint_plan(plan, lint_ctx);
        if lint_report.has_errors() {
            let override_allowed = !lint_report.has_unoverridable_errors()
                && lint_override.is_some_and(SignedLintOverride::is_valid);
            if !override_allowed {
                return Err(DeployError::PreDeployLintBlocked {
                    report: lint_report,
                });
            }
        }

        // 2. Snapshot Palisade's active units into the LKG store before
        // touching anything. A snapshot with none is kept too: rolling back
        // to it removes this deployment.
        let before_snap = self.backend.observe_active(now_unix)?;
        if self.known_good || self.lkg.list_generations()?.is_empty() {
            let mut lkg_payloads = Vec::new();
            for obs in before_snap.policies.iter().filter(|p| self.owns(p)) {
                if let Some((filename, bytes)) = self.backend.read_staged_bytes(obs.policy_id)? {
                    lkg_payloads.push((
                        LkgUnitRecord {
                            policy_id: obs.policy_id,
                            base_policy_id: obs.base_policy_id,
                            version: obs.version,
                            filename,
                            signed: obs.is_signed,
                            sha256: sha256_lower(&bytes),
                            roll_forward_filename: None,
                        },
                        bytes,
                    ));
                }
            }
            self.lkg.save_generation(now_unix, &lkg_payloads, None)?;
        }

        // 3. Compile all units up front before mutating the host
        let mut staged_units = Vec::with_capacity(plan.units.len());
        for unit in &plan.units {
            let bytes = if let Some(pre) = prebuilt_binaries.get(&unit.policy.policy_id) {
                pre.clone()
            } else {
                compile_cip(&unit.policy).map_err(|e| DeployError::CompileFailed(e.to_string()))?
            };
            staged_units.push(StagedBinaryUnit {
                policy_id: unit.policy.policy_id,
                base_policy_id: unit.policy.base_policy_id,
                filename: unit.filename.clone(),
                signed: unit.signed,
                bytes,
            });
        }

        Ok(PreparedPlan {
            lint_report,
            before: before_snap,
            units: staged_units,
        })
    }

    /// Stages and activates a [`PreparedPlan`], retires Palisade's units
    /// `plan` no longer has, reconciles what the OS then reports and arms the
    /// dead-man rollback timer. A failed activation is rolled back to the LKG
    /// snapshot at once.
    ///
    /// # Errors
    ///
    /// [`DeployError::Unsettled`] if the policy may be active all the same.
    /// After any other error the LKG snapshot is.
    pub fn commit(
        &self,
        plan: &MultiPolicyPlan,
        prepared: PreparedPlan,
        now_unix: i64,
    ) -> Result<ApplyOutcome, DeployError> {
        if self.emergency_mode {
            return Err(DeployError::EmergencyModeLocked);
        }
        let PreparedPlan {
            lint_report,
            before,
            units,
        } = prepared;
        let wanted: BTreeSet<Guid> = units.iter().map(|u| u.policy_id).collect();
        let stage_res: Result<(), DeployError> = (|| {
            for (su, unit) in units.iter().zip(&plan.units) {
                self.make_way(&before, su.policy_id, unit.policy.version)?;
                self.backend.stage_unit(su)?;
            }
            self.backend.activate_refresh()?;
            self.retire(&before, &wanted)
        })();

        if let Err(err) = stage_res {
            // A unit staged for the first time is not in the snapshot, so the
            // rollback has to be told it is Palisade's.
            if let Err(rollback) = self.restore_lkg(&wanted, now_unix) {
                return Err(DeployError::Unsettled(format!(
                    "{err}; rolling back failed too: {rollback}"
                )));
            }
            return Err(err);
        }

        let after_snap = self
            .backend
            .observe_active(now_unix)
            .map_err(|e| DeployError::Unsettled(e.to_string()))?;
        let reconciliation = reconcile_plan(plan, &after_snap);
        let any_enforce = plan
            .units
            .iter()
            .any(|u| !u.policy.options.contains(&RuleOption::EnabledAuditMode));
        let deadman_timer =
            DeadManRollbackTimer::arm(now_unix, self.deadman_soak_secs, any_enforce);

        Ok(ApplyOutcome {
            applied_units: units.len(),
            lint_report,
            reconciliation,
            deadman_timer,
            requires_reboot: plan.requires_reboot,
        })
    }

    /// Evaluates `timer` against `health` at `now_unix`, automatically executing
    /// [`Self::rollback_to_latest_lkg`] if the dead-man switch trips (#91).
    pub fn check_deadman_and_maybe_rollback(
        &self,
        timer: &mut DeadManRollbackTimer,
        now_unix: i64,
        health: &PostDeployHealth,
    ) -> Result<RollbackDecision, DeployError> {
        let decision = timer.evaluate(now_unix, health);
        if let RollbackDecision::TriggerRollback(ref trigger) = decision {
            self.rollback_to_latest_lkg(trigger.clone(), now_unix)?;
        }
        Ok(decision)
    }

    /// Restores the latest verified LKG generation, removes Palisade's units
    /// that are not in it, and refreshes the OS (#91). Returns how many units
    /// were restored.
    pub fn rollback_to_latest_lkg(
        &self,
        _trigger: RollbackTrigger,
        now_unix: i64,
    ) -> Result<usize, DeployError> {
        self.restore_lkg(&BTreeSet::new(), now_unix)
    }

    /// [`Self::rollback_to_latest_lkg`], also treating `also_owned` as
    /// Palisade's.
    fn restore_lkg(
        &self,
        also_owned: &BTreeSet<Guid>,
        now_unix: i64,
    ) -> Result<usize, DeployError> {
        if self.emergency_mode {
            return Err(DeployError::EmergencyModeLocked);
        }
        let current = self.backend.observe_active(now_unix)?;
        let active_versions: BTreeMap<Guid, palisade_core::codeintegrity::VersionEx> = current
            .policies
            .iter()
            .map(|p| (p.policy_id, p.version))
            .collect();

        let (_gen, units) = self.lkg.load_latest()?;
        for u in &units {
            if let Some(&active_v) = active_versions.get(&u.record.policy_id) {
                LkgStore::verify_signed_rollback_safety(&u.record, active_v)?;
            }
        }
        // Remove first: a policy that blocks something keeps blocking it
        // while another is added beside it.
        let restored: BTreeSet<Guid> = units.iter().map(|u| u.record.policy_id).collect();
        for p in &current.policies {
            if !restored.contains(&p.policy_id)
                && (self.owns(p) || (also_owned.contains(&p.policy_id) && !p.is_system_policy))
            {
                self.backend.remove_unit(p.policy_id, true)?;
            }
        }
        for u in &units {
            self.make_way(&current, u.record.policy_id, u.record.version)?;
        }
        let activate = || -> Result<(), DeployError> {
            for u in &units {
                self.backend.stage_unit(&StagedBinaryUnit {
                    policy_id: u.record.policy_id,
                    base_policy_id: u.record.base_policy_id,
                    filename: u.record.filename.clone(),
                    signed: u.record.signed,
                    bytes: u.bytes.clone(),
                })?;
            }
            self.backend.activate_refresh()
        };
        if activate().is_err() {
            // Whatever keeps the snapshot from coming back, the policy that is
            // being rolled back has to go. It may be gone already.
            for u in &units {
                let _ = self.backend.remove_unit(u.record.policy_id, false);
            }
            activate()?;
        }
        Ok(units.len())
    }

    /// Removes the policy `id` in `current` if it is newer than `version`,
    /// which is about to be activated: the OS does not replace a policy by an
    /// older version of itself.
    pub(crate) fn make_way(
        &self,
        current: &ActivePolicySnapshot,
        id: Guid,
        version: VersionEx,
    ) -> Result<(), DeployError> {
        let newer = current
            .policies
            .iter()
            .any(|p| p.policy_id == id && !p.is_system_policy && p.version > version);
        if newer {
            self.backend.remove_unit(id, false)?;
        }
        Ok(())
    }

    /// Removes Palisade's units in `before` that are not `wanted`.
    fn retire(
        &self,
        before: &ActivePolicySnapshot,
        wanted: &BTreeSet<Guid>,
    ) -> Result<(), DeployError> {
        for p in &before.policies {
            if self.owns(p) && !wanted.contains(&p.policy_id) {
                self.backend.remove_unit(p.policy_id, false)?;
            }
        }
        Ok(())
    }

    /// Removes every policy Palisade deployed and nothing else. Returns the
    /// ones removed.
    pub fn remove_owned(&self, now_unix: i64) -> Result<Vec<Guid>, DeployError> {
        if self.emergency_mode {
            return Err(DeployError::EmergencyModeLocked);
        }
        let mut removed = Vec::new();
        for p in &self.backend.observe_active(now_unix)?.policies {
            if self.owns(p) {
                self.backend.remove_unit(p.policy_id, false)?;
                removed.push(p.policy_id);
            }
        }
        if !removed.is_empty() {
            self.backend.activate_refresh()?;
        }
        Ok(removed)
    }

    /// Removes one policy unit, enforcing the ADR 0018 emergency lock and
    /// the guards on inbox policies (#89) and on ones Palisade did not
    /// create.
    pub fn remove_policy(&self, policy_id: Guid) -> Result<(), DeployError> {
        if self.emergency_mode {
            return Err(DeployError::EmergencyModeLocked);
        }
        if is_inbox_policy_guid(policy_id) || is_reserved_policy_guid(policy_id) {
            return Err(DeployError::InboxPolicyRemovalForbidden(policy_id));
        }
        let observed = self.backend.observe_active(0)?;
        if let Some(p) = observed.policies.iter().find(|p| p.policy_id == policy_id)
            && !self.owns(p)
        {
            return Err(if p.is_system_policy {
                DeployError::InboxPolicyRemovalForbidden(policy_id)
            } else {
                DeployError::ForeignPolicyRemovalForbidden(policy_id)
            });
        }
        self.backend.remove_unit(policy_id, false)?;
        self.backend.activate_refresh()?;
        Ok(())
    }

    /// Convenience helper exposing current observed endpoint snapshot.
    pub fn observe(&self, now_unix: i64) -> Result<ActivePolicySnapshot, DeployError> {
        self.backend.observe_active(now_unix)
    }
}

/// Convenience helper for converting a single [`PolicyUnit`] into a one-unit
/// [`StagedBinaryUnit`].
pub fn compile_unit_to_staged(unit: &PolicyUnit) -> Result<StagedBinaryUnit, DeployError> {
    let bytes = compile_cip(&unit.policy).map_err(|e| DeployError::CompileFailed(e.to_string()))?;
    Ok(StagedBinaryUnit {
        policy_id: unit.policy.policy_id,
        base_policy_id: unit.policy.base_policy_id,
        filename: unit.filename.clone(),
        signed: unit.signed,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::Mode;
    use palisade_core::codeintegrity::{INBOX_POLICY_GUIDS, VersionEx};
    use palisade_policy::native::ci::ir::{
        AllowedSigner, CertRoot, CiPolicy, Origin, Signer, deterministic_guid,
    };
    use palisade_policy::native::ci::multi::{
        ActivePolicyBudget, PlanStrategy, PolicyUnit, PolicyUnitKind, PolicyUnitRole,
    };
    use palisade_policy::native::ci::translate::TargetProfile;
    use palisade_policy::native::os_ids::OS_WINDOWS_SIGNER_CN;

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "palisade-native-deploy-{tag}-{}-{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn healthy_plan(ver: VersionEx, mode: Mode) -> MultiPolicyPlan {
        let gid = deterministic_guid("dep-base");
        let mut pol = CiPolicy::new_base(gid, "Deploy Base");
        crate::native::compile::mark(&mut pol);
        pol.version = ver;
        pol.options.insert(RuleOption::EnabledUmci);
        pol.options.insert(RuleOption::EnabledUnsignedPolicy);
        pol.options.insert(RuleOption::EnabledUpdatePolicyNoReboot);
        if mode == Mode::Audit {
            pol.options.insert(RuleOption::EnabledAuditMode);
        }
        pol.signers.push(Signer {
            id: "ID_SIGNER_OS".to_owned(),
            name: OS_WINDOWS_SIGNER_CN.to_owned(),
            sign_time_after: None,
            cert_root: CertRoot::Wellknown(0x0C),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some(OS_WINDOWS_SIGNER_CN.to_owned()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::UpstreamTemplate,
            backref: None,
        });
        pol.scenarios[0]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_OS".to_owned(),
                except_deny_rules: vec![],
            });
        pol.scenarios[1]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_OS".to_owned(),
                except_deny_rules: vec![],
            });

        let unit = PolicyUnit {
            kind: PolicyUnitKind::Base,
            role: PolicyUnitRole::AllowlistBase,
            name: "deploy-base".to_owned(),
            filename: PolicyUnit::canonical_filename(&pol),
            policy: pol,
            mode,
            signed: false,
            requires_reboot: false,
            target_profile: TargetProfile::win11_24h2(),
        };
        MultiPolicyPlan {
            strategy: PlanStrategy::SingleBase,
            target: TargetProfile::win11_24h2(),
            units: vec![unit],
            slot_usage: ActivePolicyBudget::compute(1, 1, 0, None),
            diagnostics: vec![],
            requires_reboot: false,
        }
    }

    #[test]
    fn transactional_deploy_lkg_activation_failure_rollback_and_deadman() {
        let dir = temp_dir("transactional");
        let backend = InMemoryDeployBackend::new();
        let lkg = LkgStore::new(&dir);
        let deployer = NativeDeployer::new(backend.clone(), lkg);

        // Deploy v1 (enforce)
        let p1 = healthy_plan(VersionEx::new(10, 1, 0, 1), Mode::Enforce);
        let out1 = deployer
            .apply_plan(&p1, &LintContext::default(), &BTreeMap::new(), None, 1000)
            .unwrap();
        assert_eq!(out1.applied_units, 1);
        assert!(out1.reconciliation.fully_in_sync);
        assert!(out1.deadman_timer.armed);

        // Deploy v2 with injected activation failure -> automatically rolls back to v1!
        backend.set_fail_next_activate(true);
        let p2 = healthy_plan(VersionEx::new(10, 1, 0, 2), Mode::Enforce);
        let err = deployer
            .apply_plan(&p2, &LintContext::default(), &BTreeMap::new(), None, 2000)
            .unwrap_err();
        assert!(matches!(err, DeployError::BackendFailed(_)));

        let snap_after_fail = deployer.observe(2001).unwrap();
        assert_eq!(
            snap_after_fail.policies[0].version,
            VersionEx::new(10, 1, 0, 1)
        );

        // Deploy v2 cleanly, then simulate dead-man timeout -> rolls back to v1!
        let mut out2 = deployer
            .apply_plan(&p2, &LintContext::default(), &BTreeMap::new(), None, 3000)
            .unwrap();
        assert_eq!(
            deployer.observe(3001).unwrap().policies[0].version,
            VersionEx::new(10, 1, 0, 2)
        );
        let dec = deployer
            .check_deadman_and_maybe_rollback(
                &mut out2.deadman_timer,
                3000 + 3600,
                &PostDeployHealth::default(),
            )
            .unwrap();
        assert!(matches!(
            dec,
            RollbackDecision::TriggerRollback(RollbackTrigger::DeadManTimeout { .. })
        ));
        assert_eq!(
            deployer.observe(6601).unwrap().policies[0].version,
            VersionEx::new(10, 1, 0, 1)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn emergency_mode_invariant_inbox_guard_and_lint_gate() {
        let dir = temp_dir("guards");
        let backend = InMemoryDeployBackend::new();
        let inbox = INBOX_POLICY_GUIDS[0].0;
        backend.add_inbox_policy(ObservedPolicy {
            policy_id: inbox,
            base_policy_id: inbox,
            friendly_name: "Inbox".to_owned(),
            version: VersionEx::new(10, 0, 0, 1),
            is_system_policy: true,
            is_signed: true,
            has_file_on_disk: true,
            is_enforced: true,
            is_authorized: true,
            is_effective: true,
            raw_sha256: String::new(),
            status: 0,
            is_owned: false,
        });
        let mut deployer = NativeDeployer::new(backend, LkgStore::new(&dir));

        // Hard guard blocks removing inbox policy
        assert!(matches!(
            deployer.remove_policy(inbox),
            Err(DeployError::InboxPolicyRemovalForbidden(_))
        ));

        // Broken plan (no OS signer -> NAT001) blocked by pre-deploy lint
        let mut broken = healthy_plan(VersionEx::new(10, 1, 0, 1), Mode::Enforce);
        broken.units[0].policy.signers.clear();
        broken.units[0].policy.scenarios[0]
            .product_signers
            .allowed_signers
            .clear();
        broken.units[0].policy.scenarios[1]
            .product_signers
            .allowed_signers
            .clear();
        assert!(matches!(
            deployer.apply_plan(
                &broken,
                &LintContext::default(),
                &BTreeMap::new(),
                None,
                1000
            ),
            Err(DeployError::PreDeployLintBlocked { .. })
        ));

        // ADR 0018 emergency mode forbids ALL native policy mutations
        deployer.set_emergency_mode(true);
        let ok_plan = healthy_plan(VersionEx::new(10, 1, 0, 1), Mode::Enforce);
        assert!(matches!(
            deployer.apply_plan(
                &ok_plan,
                &LintContext::default(),
                &BTreeMap::new(),
                None,
                1000
            ),
            Err(DeployError::EmergencyModeLocked)
        ));
        assert!(matches!(
            deployer.remove_policy(deterministic_guid("any")),
            Err(DeployError::EmergencyModeLocked)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filesystem_backend_stages_observes_and_removes() {
        let dir = temp_dir("fs-backend");
        let active = dir.join("Active");
        let legacy = dir.join("Legacy");
        let esp = dir.join("Esp");
        let backend = FilesystemDeployBackend::new(&active, &legacy, Some(esp.clone()));
        let deployer = NativeDeployer::new(backend, LkgStore::new(dir.join("lkg")));

        let plan = healthy_plan(VersionEx::new(10, 1, 0, 1), Mode::Audit);
        let pid = plan.units[0].policy.policy_id;
        let out = deployer
            .apply_plan(&plan, &LintContext::default(), &BTreeMap::new(), None, 1000)
            .unwrap();
        assert!(out.reconciliation.fully_in_sync);
        assert!(
            active
                .join(format!("{}.cip", pid.to_braced_upper()))
                .exists()
        );

        deployer.remove_policy(pid).unwrap();
        assert!(
            !active
                .join(format!("{}.cip", pid.to_braced_upper()))
                .exists()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
