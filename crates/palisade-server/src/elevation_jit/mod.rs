//! Server-side JIT per-process elevation requests, temporary grants,
//! threshold auto-approval, and opt-in compatibility modes (#158).
//!
//! - [`grants`]: per-process `ElevationGrant` lifecycle (`Pending -> Approved
//!   -> Armed -> Active -> Expired | ExpiredUnused | Revoked | Consumed`),
//!   duration choices, launch window vs process lifetime, separate elevation
//!   vs execution expiry, arm-and-trigger, delayed start, proactive grants,
//!   `bulk_grant`, self-elevation, high-risk device revocation, and Ed25519
//!   policy-key signing.
//! - [`auto_approve`]: distinct-admin threshold auto-approval with mandatory
//!   guardrails (never unsigned, never LOLBins/OS shells, never high-risk
//!   devices, never full admin, never after a prior rejection).
//! - [`session_admin`]: explicitly opt-in (disabled by default) compatibility
//!   modes hard-stamped `e8_compliant = false` in every grant and event:
//!   session-wide temporary admin and one-time ephemeral local admin account.
//! - [`routes`]: REST endpoints mounted under `/api/v1/elevation/grants` and
//!   `/api/v1/elevation/session-admin`.

#![forbid(unsafe_code)]

pub mod auto_approve;
pub mod grants;
pub mod routes;
pub mod session_admin;

#[cfg(test)]
mod tests;

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part, part_value, secret_bytes};
use std::collections::BTreeMap;
use std::sync::PoisonError;

use palisade_proto::pki::PublicKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use auto_approve::{
    ApprovalEvidenceRecord, ApprovedTemplate, AutoApprovalCandidate, AutoApprovalDecision,
    AutoApprovalKey, AutoApprovalPolicy, AutoApprovalTracker,
};
use grants::{
    ArmConfig, ChildProcessPolicy, DEFAULT_ONCE_LAUNCH_WINDOW_SECS, DelayedStartConfig,
    DeviceRiskLevel, ElevationGrant, ExpiryModel, GrantDuration, GrantError, GrantScopeDevice,
    GrantSigner, GrantSource, GrantStatus, GrantTarget, GrantUses, TenantElevationSettings,
    TokenProfile, validate_optional_text, validate_required_text,
};
use session_admin::{
    CompatError, CompatEvent, CompatPolicies, CreateEphemeralAdminInput, CreateSessionAdminInput,
    EphemeralAdminGrant, SessionAdminGrant, SessionAdminStore,
};

/// Input to create a per-process JIT elevation grant (request, proactive
/// admin grant, bulk grant, or approval-free self-elevation).
#[derive(Clone, Debug)]
pub struct CreateGrantInput {
    /// Target user SID.
    pub scope_user: String,
    /// Target device, device group, or tenant scope.
    pub scope_device: GrantScopeDevice,
    /// Executable target matcher (path-only targets are rejected).
    pub target: GrantTarget,
    /// Token privilege profile (default `ReducedAdmin`).
    pub token_profile: TokenProfile,
    /// Child-process policy (default `Reevaluate`).
    pub children: ChildProcessPolicy,
    /// Requested duration choice (falls back to tenant default when `None`).
    pub duration: Option<GrantDuration>,
    /// Explicit use policy (defaults from `duration` when `None`).
    pub uses: Option<GrantUses>,
    /// Separate execution permit duration in seconds (independent of elevation
    /// launch window).
    pub execution_duration_secs: Option<u64>,
    /// Optional hard process-tree run duration limit in seconds.
    pub run_duration_limit_secs: Option<u64>,
    /// Grant provenance (`Approval`, `AdminProactive`, `SelfServiceRule`,
    /// `BulkGrant`, `ChallengeResponse`).
    pub source: GrantSource,
    /// Optional originating request identifier.
    pub request_id: Option<String>,
    /// Mandatory justification reason.
    pub justification: String,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
    /// Optional approver note (for proactive/bulk grants).
    pub approver_note: Option<String>,
    /// Whether the approver note is visible to the user.
    pub approver_note_visible_to_user: bool,
    /// Whether revoking kills running elevated trees.
    pub kill_on_revoke: bool,
    /// Arm-and-trigger mode requested (`Some(arm_window_secs)` or default 7d).
    pub arm_mode: Option<ArmRequest>,
    /// Delayed-start window requested (`Some(start_window_secs)`).
    pub delayed_start_window_secs: Option<u64>,
    /// Metadata for threshold auto-approval evaluation on `GrantSource::Approval`.
    pub auto_approval_meta: Option<AutoApprovalMeta>,
}

/// Parameters for arming a grant in arm-and-trigger mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmRequest {
    /// Arm window in seconds (`1h..=30d`; uses tenant default `7d` when `None`).
    pub arm_window_secs: Option<u64>,
    /// Active duration once triggered (`60s..=max`; uses tenant default `1h` when `None`).
    pub active_duration_secs: Option<u64>,
}

/// Optional security metadata attached to a user request for threshold
/// auto-approval evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoApprovalMeta {
    /// Executable basename or path (checked against LOLBin denylist).
    pub file_name: String,
    /// Whether the binary has a valid digital signature.
    pub is_signed: bool,
    /// Whether the binary is classified as a LOLBin/shell.
    pub is_lolbin: bool,
    /// Current endpoint risk level.
    pub device_risk: DeviceRiskLevel,
    /// Whether any pre-flight risk check failed.
    pub risk_check_failed: bool,
}

/// Input to approve a pending JIT elevation grant.
#[derive(Clone, Debug, Default)]
pub struct ApproveGrantInput {
    /// Optional duration override chosen by the approver.
    pub duration: Option<GrantDuration>,
    /// Optional use-limit override.
    pub uses: Option<GrantUses>,
    /// Optional token profile override.
    pub token_profile: Option<TokenProfile>,
    /// Optional child-process policy override.
    pub children: Option<ChildProcessPolicy>,
    /// Optional separate execution permit duration in seconds.
    pub execution_duration_secs: Option<u64>,
    /// Optional process-tree run duration limit in seconds.
    pub run_duration_limit_secs: Option<u64>,
    /// Optional arm-and-trigger configuration.
    pub arm_mode: Option<ArmRequest>,
    /// Optional delayed-start window in seconds (`1h..=24h`).
    pub delayed_start_window_secs: Option<u64>,
    /// Optional approver note (required if tenant `require_approver_note` is set).
    pub approver_note: Option<String>,
    /// Whether `approver_note` is visible to the end user.
    pub approver_note_visible_to_user: bool,
    /// Optional `kill_on_revoke` override.
    pub kill_on_revoke: Option<bool>,
}

/// Filter options for listing per-process JIT grants.
#[derive(Clone, Debug, Default)]
pub struct GrantListFilter {
    /// Filter by lifecycle status.
    pub status: Option<GrantStatus>,
    /// Filter by single-device ID.
    pub device_id: Option<String>,
    /// Filter by target user SID.
    pub scope_user: Option<String>,
}

/// Result of a high-risk device revocation sweep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighRiskRevocationReport {
    /// Device ID whose risk escalated to `High`.
    pub device_id: String,
    /// IDs of per-process JIT grants revoked.
    pub revoked_grant_ids: Vec<String>,
    /// IDs of revoked grants with `kill_on_revoke == true`.
    pub kill_tree_grant_ids: Vec<String>,
    /// IDs of session-admin grants revoked.
    pub revoked_session_admin_ids: Vec<String>,
    /// IDs of ephemeral admin grants revoked.
    pub revoked_ephemeral_admin_ids: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredGrantKey {
    #[serde(with = "secret_bytes")]
    pkcs8_der: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for StoredGrantKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredGrantKey(..)")
    }
}

impl StoredGrantKey {
    fn generate() -> Result<Self, GrantError> {
        let pkcs8_der = GrantSigner::generate_pkcs8()?;
        let _ = GrantSigner::from_pkcs8(&pkcs8_der)?;
        Ok(Self { pkcs8_der })
    }

    fn to_signer(&self) -> Result<GrantSigner, GrantError> {
        GrantSigner::from_pkcs8(&self.pkcs8_der)
    }
}

#[derive(Default)]
struct Inner {
    settings: BTreeMap<String, TenantElevationSettings>,
    grants: BTreeMap<String, ElevationGrant>,
    auto_approve: AutoApprovalTracker,
    compat: SessionAdminStore,
    signer_key: Option<StoredGrantKey>,
}

/// Thread-safe server store backing JIT elevation grants, threshold
/// auto-approval, and opt-in compatibility modes (#158).
pub struct ElevationJitStore {
    inner: Tracked<Inner>,
}

impl std::fmt::Debug for ElevationJitStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let has_signer = self.lock().signer_key.is_some();
        f.debug_struct("ElevationJitStore")
            .field("has_signer", &has_signer)
            .finish_non_exhaustive()
    }
}

impl Default for ElevationJitStore {
    #[allow(clippy::expect_used)]
    fn default() -> Self {
        Self::new().expect("Ed25519 PolicySigning key generation succeeds")
    }
}

impl ElevationJitStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.inner, "elevation_settings", settings, |k, _| Some(
                k.clone()
            ))
            .readable(),
            part!(self.inner, "elevation_grant", grants, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part_value!(self.inner, "elevation_auto_approval", auto_approve),
            part_value!(self.inner, "elevation_compat", compat),
            part_value!(self.inner, "elevation_grant_signer", signer_key),
        ]
    }

    /// Creates a new store with a fresh Ed25519 `PolicySigning` keypair.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::SigningFailed`] if CSPRNG key generation fails.
    pub fn new() -> Result<Self, GrantError> {
        let signer_key = StoredGrantKey::generate()?;
        Ok(Self {
            inner: Tracked::new(Inner {
                signer_key: Some(signer_key),
                ..Inner::default()
            }),
        })
    }

    fn lock(&self) -> TrackedGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ensure_signer(guard: &mut TrackedGuard<'_, Inner>) -> Result<GrantSigner, GrantError> {
        if let Some(key) = guard.signer_key.as_ref() {
            return key.to_signer();
        }
        let fresh = StoredGrantKey::generate()?;
        let signer = fresh.to_signer()?;
        guard.signer_key = Some(fresh);
        Ok(signer)
    }

    /// Returns the server's policy-signing public key for verifying signed
    /// grant records on agents.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn signing_public_key(&self) -> PublicKey {
        {
            let guard = self.lock();
            if let Some(key) = guard.signer_key.as_ref() {
                return key
                    .to_signer()
                    .expect("persisted Ed25519 PolicySigning key is valid")
                    .public_key()
                    .clone();
            }
        }
        let mut guard = self.lock();
        Self::ensure_signer(&mut guard)
            .expect("Ed25519 PolicySigning key generation succeeds")
            .public_key()
            .clone()
    }

    /// Verifies a grant's Ed25519 signature against this store's signing key.
    #[must_use]
    pub fn verify_grant_signature(&self, grant: &ElevationGrant) -> bool {
        let guard = self.lock();
        let Some(key) = guard.signer_key.as_ref() else {
            return false;
        };
        key.to_signer()
            .is_ok_and(|signer| signer.verify_grant(grant))
    }

    /// Returns the tenant's per-process elevation settings.
    #[must_use]
    pub fn tenant_settings(&self, tenant_id: &str) -> TenantElevationSettings {
        self.lock()
            .settings
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Updates a tenant's per-process elevation settings.
    pub fn set_tenant_settings(
        &self,
        tenant_id: &str,
        settings: TenantElevationSettings,
    ) -> TenantElevationSettings {
        self.lock()
            .settings
            .insert(tenant_id.to_owned(), settings.clone());
        settings
    }

    /// Creates a per-process JIT elevation grant (pending request,
    /// threshold auto-approved grant, proactive admin grant, `bulk_grant`,
    /// or approval-free self-elevation).
    ///
    /// # Errors
    ///
    /// Rejects path-only targets with [`GrantError::PathOnlyTargetDisallowed`],
    /// invalid durations/fields, or disallowed self-elevation.
    pub fn create_grant(
        &self,
        tenant_id: &str,
        id: String,
        requester_id: &str,
        mut input: CreateGrantInput,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let scope_user = input.scope_user.trim().to_owned();
        if scope_user.is_empty() {
            return Err(GrantError::InvalidField(
                "scope_user (SID) is required".to_owned(),
            ));
        }
        input.scope_device.validate()?;
        input.target.validate_and_normalize()?;
        let justification = validate_required_text("justification", &input.justification)?;
        let ticket_ref = validate_optional_text("ticket_ref", input.ticket_ref)?;
        let approver_note = validate_optional_text("approver_note", input.approver_note)?;

        let mut guard = self.lock();
        let settings = guard.settings.get(tenant_id).cloned().unwrap_or_default();

        // Validate source-specific constraints.
        if input.source == GrantSource::BulkGrant
            && !matches!(input.target, GrantTarget::Bulk { .. })
        {
            return Err(GrantError::InvalidField(
                "bulk_grant source requires a bulk target with explicit matchers".to_owned(),
            ));
        }

        let chosen_duration = match input.duration {
            Some(d) => d,
            None => match settings.default_elevation_duration.as_secs() {
                Some(s) => GrantDuration::CustomSecs(s),
                None => GrantDuration::CustomSecs(DEFAULT_ONCE_LAUNCH_WINDOW_SECS),
            },
        };
        let mut launch_secs = chosen_duration.resolve_secs(settings.max_grant_duration_secs)?;
        let mut uses = input.uses.unwrap_or_else(|| chosen_duration.implied_uses());
        if let GrantUses::Limited { max_uses } = uses
            && max_uses == 0
        {
            return Err(GrantError::InvalidField(
                "uses.max_uses must be at least 1".to_owned(),
            ));
        }

        // Self-elevation policy checks.
        let mut self_review_pending = false;
        if input.source == GrantSource::SelfServiceRule {
            if !settings.allow_self_elevation {
                return Err(GrantError::SelfElevationDenied(
                    "self-elevation is disabled for this tenant".to_owned(),
                ));
            }
            if input.token_profile == TokenProfile::FullAdmin {
                return Err(GrantError::SelfElevationDenied(
                    "self-elevation cannot grant full_admin".to_owned(),
                ));
            }
            if launch_secs > settings.self_elevation_max_duration_secs {
                return Err(GrantError::SelfElevationDenied(format!(
                    "requested duration {launch_secs}s exceeds self-elevation max {}s",
                    settings.self_elevation_max_duration_secs
                )));
            }
            let max_uses = settings.self_elevation_max_uses.max(1);
            uses = match uses {
                GrantUses::Once => GrantUses::Once,
                GrantUses::Limited { max_uses: u } if u <= max_uses => {
                    GrantUses::Limited { max_uses: u }
                }
                _ => {
                    if max_uses == 1 {
                        GrantUses::Once
                    } else {
                        GrantUses::Limited { max_uses }
                    }
                }
            };
            self_review_pending = true;
        }

        // Determine initial status and evaluate threshold auto-approval for
        // user requests (`GrantSource::Approval`).
        let mut source = input.source;
        let mut token_profile = input.token_profile;
        let mut children = input.children;
        let mut approver_id = None;
        let mut auto_approved_key: Option<AutoApprovalKey> = None;

        let auto_approved = if source == GrantSource::Approval {
            if let (Some(key), Some(meta)) = (
                auto_approval_key_for_target(&input.target),
                input.auto_approval_meta.as_ref(),
            ) {
                let candidate = AutoApprovalCandidate {
                    key: key.clone(),
                    file_name: meta.file_name.clone(),
                    is_signed: meta.is_signed,
                    is_lolbin: meta.is_lolbin,
                    device_risk: meta.device_risk,
                    risk_check_failed: meta.risk_check_failed,
                    requested_token_profile: token_profile,
                };
                match guard.auto_approve.evaluate(tenant_id, &candidate) {
                    AutoApprovalDecision::AutoApprove { template, .. } => {
                        launch_secs = template.duration_secs.min(settings.max_grant_duration_secs);
                        token_profile = template.token_profile;
                        children = template.children;
                        source = GrantSource::AutoApproval;
                        approver_id = Some("system:auto_approval".to_owned());
                        auto_approved_key = Some(key);
                        true
                    }
                    AutoApprovalDecision::BelowThreshold { .. }
                    | AutoApprovalDecision::Denied { .. } => false,
                }
            } else {
                false
            }
        } else {
            false
        };

        let immediate_active = auto_approved
            || matches!(
                source,
                GrantSource::AdminProactive
                    | GrantSource::BulkGrant
                    | GrantSource::SelfServiceRule
                    | GrantSource::ChallengeResponse
            );

        if matches!(
            source,
            GrantSource::AdminProactive | GrantSource::BulkGrant | GrantSource::ChallengeResponse
        ) {
            approver_id = Some(requester_id.to_owned());
        }

        let mut arm = None;
        let mut delayed_start = None;
        let status = if !immediate_active {
            GrantStatus::Pending
        } else if let Some(arm_req) = input.arm_mode {
            let pinned = input
                .target
                .pinned_sha256()
                .ok_or(GrantError::ArmRequiresPinnedHash)?;
            let arm_cfg = ArmConfig::new(
                arm_req
                    .arm_window_secs
                    .unwrap_or(settings.default_arm_window_secs),
                arm_req
                    .active_duration_secs
                    .unwrap_or(settings.default_arm_active_duration_secs),
                settings.max_grant_duration_secs,
                pinned,
                now_secs,
            )?;
            arm = Some(arm_cfg);
            GrantStatus::Armed
        } else if let Some(delay_secs) = input.delayed_start_window_secs {
            delayed_start = Some(DelayedStartConfig::new(delay_secs, launch_secs, now_secs)?);
            GrantStatus::Approved
        } else {
            GrantStatus::Active
        };

        let launch_i64 = i64::try_from(launch_secs)
            .map_err(|_| GrantError::DurationOutOfRange("duration overflow".to_owned()))?;
        let execution_not_after = match input.execution_duration_secs {
            Some(exec_secs) => {
                if exec_secs < 60 || exec_secs > settings.max_grant_duration_secs {
                    return Err(GrantError::DurationOutOfRange(format!(
                        "execution_duration_secs must be between 60s and {}s",
                        settings.max_grant_duration_secs
                    )));
                }
                let exec_i64 = i64::try_from(exec_secs).map_err(|_| {
                    GrantError::DurationOutOfRange("execution_duration_secs overflow".to_owned())
                })?;
                Some(now_secs.saturating_add(exec_i64))
            }
            None => None,
        };

        let mut grant = ElevationGrant {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            status,
            scope_user,
            scope_device: input.scope_device,
            target: input.target,
            token_profile,
            children,
            uses,
            use_count: 0,
            expiry: ExpiryModel {
                launch_window_not_before: now_secs,
                launch_window_not_after: now_secs.saturating_add(launch_i64),
                execution_not_after,
                run_duration_limit_secs: input.run_duration_limit_secs,
                warn_before_expiry_secs: settings.warn_before_expiry_secs,
            },
            arm,
            delayed_start,
            source,
            request_id: input.request_id,
            requester_id: requester_id.to_owned(),
            approver_id,
            justification,
            ticket_ref,
            approver_note,
            approver_note_visible_to_user: input.approver_note_visible_to_user,
            kill_on_revoke: input.kill_on_revoke,
            self_approved_review_pending: self_review_pending,
            e8_compliant: true,
            created_at: now_secs,
            updated_at: now_secs,
            revoked_at: None,
            revoked_by: None,
            revocation_reason: None,
            signature: None,
        };

        if status != GrantStatus::Pending {
            let signer = Self::ensure_signer(&mut guard)?;
            grant.signature = Some(signer.sign_grant(&grant)?);
        }
        if let Some(key) = auto_approved_key {
            guard.auto_approve.record_auto_approved(tenant_id, &key);
        }
        guard.grants.insert(id, grant.clone());
        Ok(grant)
    }

    /// Approves a `Pending` grant, optionally entering arm-and-trigger or
    /// delayed-start mode, signs it, and records the distinct administrator
    /// approval for threshold auto-approval tracking.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::NotFound`], [`GrantError::InvalidTransition`],
    /// [`GrantError::SelfApprovalNotAllowed`], or validation errors.
    pub fn approve_grant(
        &self,
        tenant_id: &str,
        id: &str,
        approver_id: &str,
        input: ApproveGrantInput,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let approver = approver_id.trim();
        if approver.is_empty() {
            return Err(GrantError::InvalidField(
                "approver_id is required".to_owned(),
            ));
        }
        let mut guard = self.lock();
        let settings = guard.settings.get(tenant_id).cloned().unwrap_or_default();
        let note = validate_optional_text("approver_note", input.approver_note)?;

        let Some(existing) = guard.grants.get(id).filter(|g| g.tenant_id == tenant_id) else {
            return Err(GrantError::NotFound);
        };
        if existing.status != GrantStatus::Pending {
            return Err(GrantError::InvalidTransition {
                from: existing.status,
                to: GrantStatus::Active,
            });
        }
        if existing.requester_id.trim().eq_ignore_ascii_case(approver) {
            return Err(GrantError::SelfApprovalNotAllowed);
        }
        if settings.require_approver_note && note.is_none() {
            return Err(GrantError::InvalidField(
                "approver_note is required by tenant policy".to_owned(),
            ));
        }
        let mut grant = existing.clone();

        let launch_secs = match input.duration {
            Some(d) => d.resolve_secs(settings.max_grant_duration_secs)?,
            None => {
                let requested = u64::try_from(
                    (grant.expiry.launch_window_not_after - grant.expiry.launch_window_not_before)
                        .max(60),
                )
                .unwrap_or(DEFAULT_ONCE_LAUNCH_WINDOW_SECS);
                if requested > settings.max_grant_duration_secs {
                    return Err(GrantError::DurationOutOfRange(format!(
                        "requested duration {requested}s exceeds tenant maximum {}s",
                        settings.max_grant_duration_secs
                    )));
                }
                requested
            }
        };
        if let Some(u) = input.uses {
            if let GrantUses::Limited { max_uses } = u
                && max_uses == 0
            {
                return Err(GrantError::InvalidField(
                    "uses.max_uses must be at least 1".to_owned(),
                ));
            }
            grant.uses = u;
        } else if let Some(d) = input.duration {
            grant.uses = d.implied_uses();
        }
        if let Some(tp) = input.token_profile {
            grant.token_profile = tp;
        }
        if let Some(ch) = input.children {
            grant.children = ch;
        }
        if let Some(kill) = input.kill_on_revoke {
            grant.kill_on_revoke = kill;
        }
        if let Some(run_limit) = input.run_duration_limit_secs {
            grant.expiry.run_duration_limit_secs = Some(run_limit);
        }
        if let Some(exec_secs) = input.execution_duration_secs {
            if exec_secs < 60 || exec_secs > settings.max_grant_duration_secs {
                return Err(GrantError::DurationOutOfRange(format!(
                    "execution_duration_secs must be between 60s and {}s",
                    settings.max_grant_duration_secs
                )));
            }
            let exec_i64 = i64::try_from(exec_secs).map_err(|_| {
                GrantError::DurationOutOfRange("execution_duration_secs overflow".to_owned())
            })?;
            grant.expiry.execution_not_after = Some(now_secs.saturating_add(exec_i64));
        }

        let launch_i64 = i64::try_from(launch_secs)
            .map_err(|_| GrantError::DurationOutOfRange("duration overflow".to_owned()))?;
        grant.expiry.launch_window_not_before = now_secs;
        grant.expiry.launch_window_not_after = now_secs.saturating_add(launch_i64);

        if let Some(arm_req) = input.arm_mode {
            let pinned = grant
                .target
                .pinned_sha256()
                .ok_or(GrantError::ArmRequiresPinnedHash)?;
            grant.arm = Some(ArmConfig::new(
                arm_req
                    .arm_window_secs
                    .unwrap_or(settings.default_arm_window_secs),
                arm_req
                    .active_duration_secs
                    .unwrap_or(settings.default_arm_active_duration_secs),
                settings.max_grant_duration_secs,
                pinned,
                now_secs,
            )?);
            grant.delayed_start = None;
            grant.status = GrantStatus::Armed;
        } else if let Some(delay_secs) = input.delayed_start_window_secs {
            grant.delayed_start = Some(DelayedStartConfig::new(delay_secs, launch_secs, now_secs)?);
            grant.arm = None;
            grant.status = GrantStatus::Approved;
        } else {
            grant.status = GrantStatus::Active;
        }

        grant.approver_id = Some(approver.to_owned());
        grant.approver_note = note;
        grant.approver_note_visible_to_user = input.approver_note_visible_to_user;
        grant.updated_at = now_secs;
        let signer = Self::ensure_signer(&mut guard)?;
        grant.signature = Some(signer.sign_grant(&grant)?);

        // Record distinct administrator approval for threshold auto-approval.
        if let Some(key) = auto_approval_key_for_target(&grant.target) {
            guard.auto_approve.record_approval(
                tenant_id,
                key,
                approver,
                ApprovedTemplate {
                    duration_secs: launch_secs,
                    token_profile: grant.token_profile,
                    children: grant.children,
                },
            );
        }

        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Rejects a `Pending` grant and records the rejection so the identity
    /// cannot be auto-approved in future.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::NotFound`] or [`GrantError::InvalidTransition`].
    pub fn reject_grant(
        &self,
        tenant_id: &str,
        id: &str,
        approver_id: &str,
        reason: &str,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let reason_clean = validate_required_text("reason", reason)?;
        let mut guard = self.lock();
        let Some(existing) = guard.grants.get(id).filter(|g| g.tenant_id == tenant_id) else {
            return Err(GrantError::NotFound);
        };
        if !existing.status.can_transition_to(GrantStatus::Rejected) {
            return Err(GrantError::InvalidTransition {
                from: existing.status,
                to: GrantStatus::Rejected,
            });
        }
        let mut grant = existing.clone();
        grant.status = GrantStatus::Rejected;
        grant.approver_id = Some(approver_id.to_owned());
        grant.approver_note = Some(reason_clean);
        grant.updated_at = now_secs;
        if let Some(key) = auto_approval_key_for_target(&grant.target) {
            guard.auto_approve.record_rejection(tenant_id, key);
        }
        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Arms a `Pending` or `Approved` grant for arm-and-trigger mode.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidField`] if `actor_id` is blank,
    /// [`GrantError::SelfApprovalNotAllowed`] if a requester attempts to arm
    /// their own `Pending` grant, [`GrantError::NotFound`],
    /// [`GrantError::InvalidTransition`], or
    /// [`GrantError::ArmRequiresPinnedHash`] if the grant target is not
    /// hash-pinned and no explicit `pinned_sha256` is supplied.
    pub fn arm_grant(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        arm_req: ArmRequest,
        explicit_pinned_sha256: Option<&str>,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let actor = actor_id.trim();
        if actor.is_empty() {
            return Err(GrantError::InvalidField("actor_id is required".to_owned()));
        }
        let mut guard = self.lock();
        let settings = guard.settings.get(tenant_id).cloned().unwrap_or_default();
        let Some(existing) = guard.grants.get(id).filter(|g| g.tenant_id == tenant_id) else {
            return Err(GrantError::NotFound);
        };
        if !existing.status.can_transition_to(GrantStatus::Armed) {
            return Err(GrantError::InvalidTransition {
                from: existing.status,
                to: GrantStatus::Armed,
            });
        }
        if existing.status == GrantStatus::Pending
            && existing.requester_id.trim().eq_ignore_ascii_case(actor)
        {
            return Err(GrantError::SelfApprovalNotAllowed);
        }
        let mut grant = existing.clone();
        let pinned = explicit_pinned_sha256
            .or_else(|| grant.target.pinned_sha256())
            .ok_or(GrantError::ArmRequiresPinnedHash)?;
        grant.arm = Some(ArmConfig::new(
            arm_req
                .arm_window_secs
                .unwrap_or(settings.default_arm_window_secs),
            arm_req
                .active_duration_secs
                .unwrap_or(settings.default_arm_active_duration_secs),
            settings.max_grant_duration_secs,
            pinned,
            now_secs,
        )?);
        grant.status = GrantStatus::Armed;
        if grant.approver_id.is_none() {
            grant.approver_id = Some(actor.to_owned());
        }
        grant.updated_at = now_secs;
        let signer = Self::ensure_signer(&mut guard)?;
        grant.signature = Some(signer.sign_grant(&grant)?);
        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Fires an `Armed` grant when the user re-runs the hash-pinned file,
    /// transitioning `Armed -> Active` and setting `launch_window_not_after =
    /// now + active_duration_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::WindowExpired`] if the arm window elapsed (marking
    /// the grant `ExpiredUnused`), or [`GrantError::ArmedHashMismatch`] if the
    /// launched SHA-256 differs from the pinned hash.
    pub fn trigger_armed_grant(
        &self,
        tenant_id: &str,
        id: &str,
        launched_sha256: &str,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let norm_sha = grants::normalize_sha256(launched_sha256)?;
        let mut guard = self.lock();
        let Some(existing) = guard.grants.get(id).filter(|g| g.tenant_id == tenant_id) else {
            return Err(GrantError::NotFound);
        };
        if existing.status != GrantStatus::Armed {
            return Err(GrantError::InvalidTransition {
                from: existing.status,
                to: GrantStatus::Active,
            });
        }
        let mut grant = existing.clone();
        let Some(arm) = grant.arm.as_mut() else {
            return Err(GrantError::InvalidField(
                "armed grant missing arm configuration".to_owned(),
            ));
        };
        if now_secs > arm.arm_expires_at {
            grant.status = GrantStatus::ExpiredUnused;
            grant.updated_at = now_secs;
            guard.grants.insert(grant.id.clone(), grant);
            return Err(GrantError::WindowExpired);
        }
        if arm.pinned_sha256 != norm_sha {
            return Err(GrantError::ArmedHashMismatch);
        }
        let active_secs = arm.active_duration_secs;
        arm.triggered_at = Some(now_secs);
        let active_i64 = i64::try_from(active_secs)
            .map_err(|_| GrantError::DurationOutOfRange("active_duration overflow".to_owned()))?;
        grant.status = GrantStatus::Active;
        grant.expiry.launch_window_not_before = now_secs;
        grant.expiry.launch_window_not_after = now_secs.saturating_add(active_i64);
        grant.updated_at = now_secs;
        let signer = Self::ensure_signer(&mut guard)?;
        grant.signature = Some(signer.sign_grant(&grant)?);
        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Starts a delayed-start `Approved` grant immediately (`StartNow`),
    /// transitioning `Approved -> Active` within its start window.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::WindowExpired`] if the delayed-start window has
    /// elapsed (transitioning the grant to `ExpiredUnused`).
    pub fn start_now(
        &self,
        tenant_id: &str,
        id: &str,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let mut guard = self.lock();
        let Some(existing) = guard.grants.get(id).filter(|g| g.tenant_id == tenant_id) else {
            return Err(GrantError::NotFound);
        };
        if existing.status != GrantStatus::Approved {
            return Err(GrantError::InvalidTransition {
                from: existing.status,
                to: GrantStatus::Active,
            });
        }
        let mut grant = existing.clone();
        let Some(delayed) = grant.delayed_start.as_mut() else {
            return Err(GrantError::InvalidField(
                "grant does not have delayed-start configuration".to_owned(),
            ));
        };
        if now_secs > delayed.start_deadline {
            grant.status = GrantStatus::ExpiredUnused;
            grant.updated_at = now_secs;
            guard.grants.insert(grant.id.clone(), grant);
            return Err(GrantError::WindowExpired);
        }
        let active_secs = delayed.active_duration_secs;
        delayed.started_at = Some(now_secs);
        let active_i64 = i64::try_from(active_secs)
            .map_err(|_| GrantError::DurationOutOfRange("active_duration overflow".to_owned()))?;
        grant.status = GrantStatus::Active;
        grant.expiry.launch_window_not_before = now_secs;
        grant.expiry.launch_window_not_after = now_secs.saturating_add(active_i64);
        grant.updated_at = now_secs;
        let signer = Self::ensure_signer(&mut guard)?;
        grant.signature = Some(signer.sign_grant(&grant)?);
        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Reconciles agent-reported uses for an `Active` grant, marking `Once`
    /// (or `Limited`) grants [`GrantStatus::Consumed`] when exhausted.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::NotFound`], [`GrantError::InvalidTransition`], or
    /// [`GrantError::WindowExpired`].
    pub fn record_use(
        &self,
        tenant_id: &str,
        id: &str,
        uses_delta: u32,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let mut guard = self.lock();
        let Some(existing) = guard.grants.get(id).filter(|g| g.tenant_id == tenant_id) else {
            return Err(GrantError::NotFound);
        };
        if existing.status != GrantStatus::Active {
            return Err(GrantError::InvalidTransition {
                from: existing.status,
                to: GrantStatus::Consumed,
            });
        }
        let mut grant = existing.clone();
        if now_secs > grant.expiry.launch_window_not_after {
            grant.status = if grant.use_count == 0 {
                GrantStatus::ExpiredUnused
            } else {
                GrantStatus::Expired
            };
            grant.updated_at = now_secs;
            guard.grants.insert(grant.id.clone(), grant);
            return Err(GrantError::WindowExpired);
        }
        grant.use_count = grant.use_count.saturating_add(uses_delta.max(1));
        let exhausted = match grant.uses {
            GrantUses::Once => grant.use_count >= 1,
            GrantUses::Limited { max_uses } => grant.use_count >= max_uses,
            GrantUses::Unlimited => false,
        };
        if exhausted {
            grant.status = GrantStatus::Consumed;
        }
        grant.updated_at = now_secs;
        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Revokes a non-terminal per-process grant.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::NotFound`] or [`GrantError::InvalidTransition`].
    pub fn revoke_grant(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        reason: &str,
        kill_on_revoke: Option<bool>,
        now_secs: i64,
    ) -> Result<ElevationGrant, GrantError> {
        let reason_clean = validate_required_text("reason", reason)?;
        let mut guard = self.lock();
        let Some(existing) = guard.grants.get(id).filter(|g| g.tenant_id == tenant_id) else {
            return Err(GrantError::NotFound);
        };
        if !existing.status.can_transition_to(GrantStatus::Revoked) {
            return Err(GrantError::InvalidTransition {
                from: existing.status,
                to: GrantStatus::Revoked,
            });
        }
        let mut grant = existing.clone();
        grant.status = GrantStatus::Revoked;
        grant.revoked_at = Some(now_secs);
        grant.revoked_by = Some(actor_id.to_owned());
        grant.revocation_reason = Some(reason_clean);
        if let Some(kill) = kill_on_revoke {
            grant.kill_on_revoke = kill;
        }
        grant.updated_at = now_secs;
        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(grant)
    }

    /// Handles a device risk escalation: when `risk == DeviceRiskLevel::High`
    /// and tenant `auto_revoke_on_high_risk` is enabled, immediately revokes
    /// all non-terminal per-process grants, session-admin grants, and ephemeral
    /// admin grants targeting `device_id`.
    #[must_use]
    pub fn on_device_risk_changed(
        &self,
        tenant_id: &str,
        device_id: &str,
        risk: DeviceRiskLevel,
        now_secs: i64,
    ) -> HighRiskRevocationReport {
        let mut report = HighRiskRevocationReport {
            device_id: device_id.to_owned(),
            revoked_grant_ids: Vec::new(),
            kill_tree_grant_ids: Vec::new(),
            revoked_session_admin_ids: Vec::new(),
            revoked_ephemeral_admin_ids: Vec::new(),
        };
        if risk != DeviceRiskLevel::High {
            return report;
        }
        let mut guard = self.lock();
        let auto_revoke = guard
            .settings
            .get(tenant_id)
            .is_none_or(|s| s.auto_revoke_on_high_risk);
        if !auto_revoke {
            return report;
        }
        for grant in guard.grants.values_mut() {
            if grant.tenant_id == tenant_id
                && !grant.status.is_terminal()
                && grant.scope_device.device_id() == Some(device_id)
            {
                grant.status = GrantStatus::Revoked;
                grant.revoked_at = Some(now_secs);
                grant.revoked_by = Some("system:device_risk_high".to_owned());
                grant.revocation_reason =
                    Some("immediate revocation: device entered high risk".to_owned());
                grant.updated_at = now_secs;
                report.revoked_grant_ids.push(grant.id.clone());
                if grant.kill_on_revoke {
                    report.kill_tree_grant_ids.push(grant.id.clone());
                }
            }
        }
        let session_ids: Vec<String> = guard
            .compat
            .list_session_admins(tenant_id)
            .into_iter()
            .filter(|s| s.device_id == device_id && s.status.is_open())
            .map(|s| s.id)
            .collect();
        for sid in session_ids {
            if guard
                .compat
                .revoke_session_admin(
                    tenant_id,
                    &sid,
                    "system:device_risk_high",
                    "immediate revocation: device entered high risk",
                    now_secs,
                )
                .is_ok()
            {
                report.revoked_session_admin_ids.push(sid);
            }
        }
        let eph_ids: Vec<String> = guard
            .compat
            .list_ephemeral_admins(tenant_id)
            .into_iter()
            .filter(|e| {
                e.device_id == device_id && e.status == session_admin::EphemeralAdminStatus::Active
            })
            .map(|e| e.id)
            .collect();
        for eid in eph_ids {
            if guard
                .compat
                .revoke_ephemeral_admin(tenant_id, &eid, "system:device_risk_high", now_secs)
                .is_ok()
            {
                report.revoked_ephemeral_admin_ids.push(eid);
            }
        }
        report
    }

    /// Sweeps expired `Approved` (delayed-start), `Armed`, and `Active` grants
    /// at `now_secs`, transitioning unused ones to `ExpiredUnused` and used
    /// ones to `Expired`.
    pub fn sweep_expired(&self, now_secs: i64) -> Vec<String> {
        let mut guard = self.lock();
        let mut changed = Vec::new();
        for grant in guard.grants.values_mut() {
            match grant.status {
                GrantStatus::Approved => {
                    if let Some(delayed) = &grant.delayed_start
                        && now_secs > delayed.start_deadline
                    {
                        grant.status = GrantStatus::ExpiredUnused;
                        grant.updated_at = now_secs;
                        changed.push(grant.id.clone());
                    }
                }
                GrantStatus::Armed => {
                    if let Some(arm) = &grant.arm
                        && now_secs > arm.arm_expires_at
                    {
                        grant.status = GrantStatus::ExpiredUnused;
                        grant.updated_at = now_secs;
                        changed.push(grant.id.clone());
                    }
                }
                GrantStatus::Active if now_secs > grant.expiry.launch_window_not_after => {
                    grant.status = if grant.use_count == 0 {
                        GrantStatus::ExpiredUnused
                    } else {
                        GrantStatus::Expired
                    };
                    grant.updated_at = now_secs;
                    changed.push(grant.id.clone());
                }
                _ => {}
            }
        }
        changed.extend(guard.compat.sweep_expired_sessions(now_secs));
        changed
    }

    /// Gets a single grant scoped to `tenant_id`.
    #[must_use]
    pub fn get_grant(&self, tenant_id: &str, id: &str) -> Option<ElevationGrant> {
        self.lock()
            .grants
            .get(id)
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
    }

    /// Lists grants in `tenant_id` matching `filter`.
    #[must_use]
    pub fn list_grants(&self, tenant_id: &str, filter: &GrantListFilter) -> Vec<ElevationGrant> {
        self.lock()
            .grants
            .values()
            .filter(|g| g.tenant_id == tenant_id)
            .filter(|g| filter.status.is_none_or(|st| g.status == st))
            .filter(|g| {
                filter
                    .device_id
                    .as_deref()
                    .is_none_or(|d| g.scope_device.device_id() == Some(d))
            })
            .filter(|g| {
                filter
                    .scope_user
                    .as_deref()
                    .is_none_or(|u| g.scope_user == u)
            })
            .cloned()
            .collect()
    }

    /// Returns the tenant's threshold auto-approval policy.
    #[must_use]
    pub fn auto_approval_policy(&self, tenant_id: &str) -> AutoApprovalPolicy {
        self.lock().auto_approve.policy(tenant_id)
    }

    /// Updates the tenant's threshold auto-approval policy.
    ///
    /// # Errors
    ///
    /// Returns an error if policy bounds are invalid.
    pub fn set_auto_approval_policy(
        &self,
        tenant_id: &str,
        policy: AutoApprovalPolicy,
    ) -> Result<AutoApprovalPolicy, String> {
        self.lock().auto_approve.set_policy(tenant_id, policy)
    }

    /// Lists recorded threshold auto-approval evidence for `tenant_id`.
    #[must_use]
    pub fn auto_approval_evidence(
        &self,
        tenant_id: &str,
    ) -> Vec<(AutoApprovalKey, ApprovalEvidenceRecord)> {
        self.lock().auto_approve.list_evidence(tenant_id)
    }

    /// Returns the tenant's compatibility-mode opt-in policies (both disabled by
    /// default).
    #[must_use]
    pub fn compat_policies(&self, tenant_id: &str) -> CompatPolicies {
        self.lock().compat.policies(tenant_id)
    }

    /// Updates the tenant's compatibility-mode opt-in policies.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::InvalidPolicy`] on invalid bounds or attempts to
    /// disable privileged-group protection or tamper-guard.
    pub fn set_compat_policies(
        &self,
        tenant_id: &str,
        policies: CompatPolicies,
    ) -> Result<CompatPolicies, CompatError> {
        self.lock().compat.set_policies(tenant_id, policies)
    }

    /// Creates a session-wide temporary admin grant (Mode A).
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if mode is disabled, user already has an open
    /// session on the device, or validation fails.
    pub fn create_session_admin(
        &self,
        tenant_id: &str,
        id: String,
        requester_id: &str,
        input: CreateSessionAdminInput,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        self.lock()
            .compat
            .create_session_admin(tenant_id, id, requester_id, input, now_secs)
    }

    /// Approves a pending session-admin grant.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if not found or not pending.
    pub fn approve_session_admin(
        &self,
        tenant_id: &str,
        id: &str,
        approver_id: &str,
        override_duration_secs: Option<u64>,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        self.lock().compat.approve_session_admin(
            tenant_id,
            id,
            approver_id,
            override_duration_secs,
            now_secs,
        )
    }

    /// Extends an active session-admin grant.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if max extensions reached or invalid duration.
    pub fn extend_session_admin(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        additional_secs: u64,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        self.lock()
            .compat
            .extend_session_admin(tenant_id, id, actor_id, additional_secs, now_secs)
    }

    /// Ends an active session-admin grant early.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if self-end is disallowed or grant not active.
    pub fn end_session_admin(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        is_self_end: bool,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        self.lock()
            .compat
            .end_session_admin(tenant_id, id, actor_id, is_self_end, now_secs)
    }

    /// Revokes a session-admin grant.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if not found or already closed.
    pub fn revoke_session_admin(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        reason: &str,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        self.lock()
            .compat
            .revoke_session_admin(tenant_id, id, actor_id, reason, now_secs)
    }

    /// Records a session-admin teardown cleanup failure alert.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::NotFound`] if the grant does not exist.
    pub fn record_session_cleanup_failure(
        &self,
        tenant_id: &str,
        id: &str,
        reason: &str,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        self.lock()
            .compat
            .record_session_cleanup_failure(tenant_id, id, reason, now_secs)
    }

    /// Gets one session-admin grant.
    #[must_use]
    pub fn get_session_admin(&self, tenant_id: &str, id: &str) -> Option<SessionAdminGrant> {
        self.lock().compat.get_session_admin(tenant_id, id)
    }

    /// Lists session-admin grants for `tenant_id`.
    #[must_use]
    pub fn list_session_admins(&self, tenant_id: &str) -> Vec<SessionAdminGrant> {
        self.lock().compat.list_session_admins(tenant_id)
    }

    /// Provisions a one-time ephemeral local admin account grant (Mode B).
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if mode is disabled or target is not per-file.
    pub fn create_ephemeral_admin(
        &self,
        tenant_id: &str,
        id: String,
        approver_id: &str,
        input: CreateEphemeralAdminInput,
        now_secs: i64,
    ) -> Result<EphemeralAdminGrant, CompatError> {
        self.lock()
            .compat
            .create_ephemeral_admin(tenant_id, id, approver_id, input, now_secs)
    }

    /// Revokes an active ephemeral admin grant.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError`] if not found or not active.
    pub fn revoke_ephemeral_admin(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        now_secs: i64,
    ) -> Result<EphemeralAdminGrant, CompatError> {
        self.lock()
            .compat
            .revoke_ephemeral_admin(tenant_id, id, actor_id, now_secs)
    }

    /// Lists ephemeral admin grants for `tenant_id`.
    #[must_use]
    pub fn list_ephemeral_admins(&self, tenant_id: &str) -> Vec<EphemeralAdminGrant> {
        self.lock().compat.list_ephemeral_admins(tenant_id)
    }

    /// Returns compatibility-mode audit events for `tenant_id`.
    #[must_use]
    pub fn compat_events(&self, tenant_id: &str) -> Vec<CompatEvent> {
        self.lock().compat.events(tenant_id)
    }
}

fn auto_approval_key_for_target(target: &GrantTarget) -> Option<AutoApprovalKey> {
    match target {
        GrantTarget::Hash { sha256, .. } => Some(AutoApprovalKey::file_hash(sha256)),
        GrantTarget::PublisherProduct {
            publisher,
            product,
            min_version,
            ..
        } => Some(AutoApprovalKey::publisher_product(
            publisher,
            product,
            min_version.as_deref(),
        )),
        GrantTarget::CatalogueAdminTask {
            sha256: Some(h), ..
        } => Some(AutoApprovalKey::file_hash(h)),
        _ => None,
    }
}
