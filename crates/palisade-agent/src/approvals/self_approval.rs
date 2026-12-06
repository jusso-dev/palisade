//! Local `overlay.self` self-approval and prompt-mode self-authorisation
//! engine with strict Essential Eight guardrails (#143).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use palisade_proto::approvals::model::{
    AggregationKey, ApprovalRequest, DecidedVia, DeviceContext, FileIdentitySnapshot,
    ReputationAdvisory, RequestPriority, RequestStatus, RequestType, RequesterIdentity,
};
use palisade_proto::tray::{PromptChoice, RememberScope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Minimum self-approval permit duration (1 hour, #143).
pub const MIN_SELF_APPROVAL_SECS: u64 = 3_600;
/// Default self-approval permit duration (24 hours, #143).
pub const DEFAULT_SELF_APPROVAL_SECS: u64 = 24 * 3_600;
/// Maximum self-approval permit duration (30 days, #143).
pub const MAX_SELF_APPROVAL_SECS: u64 = 30 * 24 * 3_600;
/// Maximum TTL for remembered/self-approved files on network shares or removable media (14 days, #143).
pub const NETWORK_OR_REMOVABLE_MAX_TTL_SECS: u64 = 14 * 24 * 3_600;
/// Default daily self-approval quota per user (3/day, #143).
pub const DEFAULT_MAX_SELF_APPROVALS_PER_DAY: u32 = 3;
/// Default prompt-mode timeout (60 seconds, #143).
pub const DEFAULT_PROMPT_TIMEOUT_SECS: u16 = 60;

/// Tenant compliance target governing whether permissive fallbacks are legal (#143).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceTarget {
    /// No Essential Eight compliance requirement.
    None,
    /// Essential Eight Maturity Level 1.
    E8Ml1,
    /// Essential Eight Maturity Level 2 (default).
    #[default]
    E8Ml2,
    /// Essential Eight Maturity Level 3.
    E8Ml3,
}

/// Re-verification step required before granting a self-approval (#143).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    /// Local Windows credential re-authentication (`CredUIPromptForWindowsCredentialsW`, default).
    #[default]
    Reauth,
    /// Local distorted-text or arithmetic challenge rendered by the tray (never cloud-based).
    Captcha,
    /// Windows Hello user consent (`UserConsentVerifier`).
    WindowsHello,
    /// No extra verification step (lowest friction; still requires justification).
    None,
}

/// Fallback action on prompt timeout or non-interactive session (#143).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutAction {
    /// Block execution (fail-closed default).
    #[default]
    Block,
    /// Allow and log (permitted only when `compliance_target == ComplianceTarget::None`).
    Allow,
}

/// Policy configuration for self-approval and prompt mode (#143).
///
/// Strictly **off by default**. Enabling either mode flags the device as
/// non-compliant for Essential Eight ML2+ (ISM-0846, ISM-1657).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfApprovalPolicy {
    /// Master toggle for self-approval (default `false`).
    pub enabled: bool,
    /// Admin typed confirmation acknowledging compliance impact (must be `true` to activate).
    pub compliance_impact_acknowledged: bool,
    /// Master toggle for prompt mode (`unknown_action = prompt`, default `false`).
    pub prompt_mode_enabled: bool,
    /// Tenant compliance target.
    pub compliance_target: ComplianceTarget,
    /// Required user re-verification method (default `Reauth`).
    pub verification: VerificationMethod,
    /// Block self-approval/prompts on malicious reputation advisory (default `true`).
    pub block_on_malicious: bool,
    /// Allow files in user-writable locations (default `false`).
    pub allow_user_writable: bool,
    /// Require valid Authenticode signature.
    pub signed_only: bool,
    /// Allowed file types (empty = all non-driver executable types).
    pub allowed_file_types: Vec<String>,
    /// Allowed user group SIDs (empty = any user).
    pub allowed_user_groups: Vec<String>,
    /// Maximum self-approvals per user per rolling 24h day (default 3).
    pub max_per_user_per_day: u32,
    /// Maximum duration an end user may select (1h..=30d, default 24h).
    pub max_duration_secs: u64,
    /// Maximum TTL for files on network shares or removable media (default 14 days).
    pub network_or_removable_max_ttl_secs: u64,
    /// Install window minutes opened when self-approving an installer (default 60).
    pub install_window_minutes: u16,
    /// Prompt timeout in seconds (10..=600, default 60).
    pub prompt_timeout_secs: u16,
    /// Action on prompt timeout (default `Block`).
    pub prompt_timeout_action: TimeoutAction,
    /// Action when no interactive user session exists (default `Block`).
    pub no_session_action: TimeoutAction,
}

impl Default for SelfApprovalPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            compliance_impact_acknowledged: false,
            prompt_mode_enabled: false,
            compliance_target: ComplianceTarget::E8Ml2,
            verification: VerificationMethod::Reauth,
            block_on_malicious: true,
            allow_user_writable: false,
            signed_only: false,
            allowed_file_types: vec!["exe".to_owned(), "msi".to_owned()],
            allowed_user_groups: Vec::new(),
            max_per_user_per_day: DEFAULT_MAX_SELF_APPROVALS_PER_DAY,
            max_duration_secs: DEFAULT_SELF_APPROVAL_SECS,
            network_or_removable_max_ttl_secs: NETWORK_OR_REMOVABLE_MAX_TTL_SECS,
            install_window_minutes: 60,
            prompt_timeout_secs: DEFAULT_PROMPT_TIMEOUT_SECS,
            prompt_timeout_action: TimeoutAction::Block,
            no_session_action: TimeoutAction::Block,
        }
    }
}

/// Evaluation inputs describing the blocked file and requesting session (#143).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfApprovalContext {
    /// Endpoint ID.
    pub device_id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// File identity snapshot.
    pub file: FileIdentitySnapshot,
    /// File type label (`exe`, `msi`, `ps1`, `dll`, `sys`).
    pub file_type: String,
    /// Whether the file matched any mandatory blocklist (recommended block rules, vulnerable driver list, tenant ban).
    pub is_blocklisted: bool,
    /// Whether the file matched an explicit deny rule in secured status.
    pub is_explicit_deny: bool,
    /// Whether the action was a containment denial (#14).
    pub is_containment_denied: bool,
    /// Whether this is a kernel driver load (NEVER eligible).
    pub is_driver: bool,
    /// Whether the signer certificate is revoked.
    pub signer_revoked: bool,
    /// Advisory reputation verdict.
    pub reputation: ReputationAdvisory,
    /// Whether the file resides in a user-writable directory.
    pub is_user_writable: bool,
    /// Whether the file resides on a network share or removable media.
    pub is_network_or_removable: bool,
    /// Whether the target file is an installer (MSI or installer heuristics).
    pub is_installer: bool,
    /// Whether the initiating session is interactive (services/session 0 are refused).
    pub is_interactive_session: bool,
    /// Requesting user identity.
    pub requester: RequesterIdentity,
    /// Group SIDs present in the user's token.
    pub user_groups: BTreeSet<String>,
}

/// Why self-approval or prompt mode was refused (#143).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfApprovalDenial {
    /// Feature is disabled or compliance impact was not acknowledged.
    Disabled,
    /// Non-interactive / service session is never eligible.
    NonInteractiveSession,
    /// File matched a mandatory blocklist (NEVER overridden).
    MandatoryBlocklist,
    /// File matched an explicit deny rule (NEVER overridden).
    ExplicitDeny,
    /// Action was denied by containment policy (NEVER overridden).
    ContainmentDenied,
    /// Kernel drivers are never eligible for self-approval or prompts.
    DriverNeverEligible,
    /// File signer certificate is revoked.
    SignerRevoked,
    /// Reputation advisory is malicious and `block_on_malicious = true`.
    MaliciousReputation,
    /// File is in a user-writable location and `allow_user_writable = false`.
    UserWritableExcluded,
    /// Policy requires a signed binary.
    UnsignedExcluded,
    /// File type is not in `allowed_file_types`.
    FileTypeNotAllowed,
    /// User does not belong to any allowed group.
    UserGroupNotAllowed,
    /// User exhausted daily self-approval quota.
    DailyQuotaExceeded,
    /// Justification text was empty.
    MissingJustification,
    /// Local challenge / re-authentication verification failed.
    VerificationFailed,
    /// Requested duration outside policy bounds.
    DurationOutOfBounds,
}

/// Hook verifying local user re-authentication or tray challenge proof (#143).
pub trait ReauthVerifier {
    /// Returns `true` if `proof` proves user verification for `(user_sid, method)`.
    fn verify(&self, user_sid: &str, method: VerificationMethod, proof: &str) -> bool;
}

/// Deterministic local arithmetic challenge rendered by the tray (no cloud service, #143).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalChallenge {
    /// Challenge prompt displayed in the tray dialog (e.g. `"Enter 14 + 9"`).
    pub prompt: String,
    /// Expected answer string (e.g. `"23"`).
    pub expected_answer: String,
}

/// Built-in local verifier supporting arithmetic CAPTCHA challenges and
/// HMAC-bound reauth tokens for tests and offline operation (#143).
#[derive(Clone, Debug)]
pub struct LocalChallengeVerifier {
    secret: [u8; 32],
}

impl LocalChallengeVerifier {
    /// Creates a verifier keyed with a per-session 256-bit secret.
    #[must_use]
    pub const fn new(secret: [u8; 32]) -> Self {
        Self { secret }
    }

    /// Generates a deterministic local arithmetic challenge for `(user_sid, nonce)`.
    #[must_use]
    pub fn generate_captcha(&self, user_sid: &str, nonce: u64) -> LocalChallenge {
        let mut h = Sha256::new();
        h.update(b"palisade-local-captcha-v1\0");
        h.update(self.secret);
        h.update(user_sid.as_bytes());
        h.update(nonce.to_be_bytes());
        let digest = h.finalize();
        let a = u16::from(digest[0] % 40) + 10;
        let b = u16::from(digest[1] % 40) + 10;
        LocalChallenge {
            prompt: format!("Enter {a} + {b}"),
            expected_answer: (a + b).to_string(),
        }
    }

    /// Produces a valid proof token for `(user_sid, method, challenge_id)` once
    /// OS re-authentication (`CredUIPromptForWindowsCredentialsW` / `UserConsentVerifier`) succeeds.
    #[must_use]
    pub fn issue_reauth_proof(
        &self,
        user_sid: &str,
        method: VerificationMethod,
        challenge_id: &str,
    ) -> String {
        let mut h = Sha256::new();
        h.update(b"palisade-reauth-proof-v1\0");
        h.update(self.secret);
        h.update(user_sid.to_ascii_lowercase().as_bytes());
        h.update(format!("{method:?}").as_bytes());
        h.update(challenge_id.as_bytes());
        let digest = h.finalize();
        format!("{challenge_id}:{}", hex_lower(&digest[..16]))
    }
}

impl ReauthVerifier for LocalChallengeVerifier {
    fn verify(&self, user_sid: &str, method: VerificationMethod, proof: &str) -> bool {
        if method == VerificationMethod::None {
            return true;
        }
        let Some((challenge_id, _mac)) = proof.split_once(':') else {
            return false;
        };
        if challenge_id.is_empty() {
            return false;
        }
        let expected = self.issue_reauth_proof(user_sid, method, challenge_id);
        expected.len() == proof.len()
            && expected
                .bytes()
                .zip(proof.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}

/// Entry in the local `overlay.self` policy layer (#143).
///
/// Sits strictly **below** mandatory blocklists/explicit denies and **above**
/// default-deny. Always carries `source = "self"` for decision trace visibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlaySelfEntry {
    /// Grant identifier (`temp_<host>_<file>_<date>`).
    pub grant_id: String,
    /// Fixed tag `"self"` recorded in decision traces.
    pub source: String,
    /// Lowercase hex SHA-256 of the permitted file.
    pub file_sha256: String,
    /// Optional Authenticode SHA-256.
    pub authenticode_sha256: Option<String>,
    /// User SID that created the permit.
    pub user_sid: String,
    /// Justification entered by the user.
    pub justification: String,
    /// Creation timestamp (Unix seconds UTC).
    pub created_at_unix_secs: i64,
    /// Expiry timestamp (Unix seconds UTC).
    pub expires_at_unix_secs: i64,
    /// Whether an installer window was opened.
    pub opens_install_window: bool,
    /// Whether the server has remotely revoked this entry.
    pub revoked: bool,
}

/// Decision returned when consulting the `overlay.self` layer (#143).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayDecision {
    /// Mandatory blocklist or explicit deny ALWAYS wins over `overlay.self`.
    DeniedByMandatoryTier,
    /// Permitted by an active, unrevoked `overlay.self` entry (`source=self`).
    AllowedBySelfOverlay,
    /// No active `overlay.self` entry applies.
    NoMatch,
}

/// Structured audit event emitted on self-approval or prompt decisions (#143).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfApprovalEvent {
    /// Self-approval permit granted and synced to server.
    Granted {
        /// Grant ID.
        grant_id: String,
        /// Lowercase hex SHA-256.
        file_sha256: String,
        /// User SID.
        user_sid: String,
        /// Expiry timestamp (Unix seconds UTC).
        expires_at_unix_secs: i64,
        /// Whether an install window was also armed/opened.
        install_window_minutes: Option<u16>,
    },
    /// Self-approval attempt was refused by guardrails or user chose Block.
    Denied {
        /// Lowercase hex SHA-256.
        file_sha256: String,
        /// User SID.
        user_sid: String,
        /// Denial reason label.
        reason: String,
    },
    /// Prompt-mode dialog timed out.
    Timeout {
        /// Lowercase hex SHA-256.
        file_sha256: String,
        /// User SID.
        user_sid: String,
        /// Effective fallback action (`block` by default).
        action: TimeoutAction,
    },
}

/// Result of a successful self-approval grant (#143).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfApprovalOutcome {
    /// Created `overlay.self` entry.
    pub entry: OverlaySelfEntry,
    /// Structured event for telemetry.
    pub event: SelfApprovalEvent,
    /// #139 approval request record with status `SelfApproved` for server sync.
    pub request_record: ApprovalRequest,
}

/// Result of resolving a prompt-mode dialog decision (#143).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptDecisionOutcome {
    /// Whether execution is allowed.
    pub allow: bool,
    /// Whether to open an installer window.
    pub open_install_window: bool,
    /// Optional remembered `overlay.self` entry (when `Permanently` or `ThisSession` chosen).
    pub overlay_entry: Option<OverlaySelfEntry>,
    /// Structured event emitted.
    pub event: SelfApprovalEvent,
}

/// Agent-side self-approval and prompt-mode engine managing `overlay.self` (#143).
#[derive(Clone, Debug)]
pub struct SelfApprovalEngine {
    policy: SelfApprovalPolicy,
    entries: BTreeMap<String, OverlaySelfEntry>,
    user_daily_counts: BTreeMap<String, VecDeque<i64>>,
    open_prompts: BTreeSet<(u32, String)>,
}

impl SelfApprovalEngine {
    /// Creates a new engine with the given [`SelfApprovalPolicy`].
    #[must_use]
    pub fn new(policy: SelfApprovalPolicy) -> Self {
        Self {
            policy,
            entries: BTreeMap::new(),
            user_daily_counts: BTreeMap::new(),
            open_prompts: BTreeSet::new(),
        }
    }

    /// Returns `true` if either self-approval or prompt mode is enabled, which
    /// marks the device as non-compliant with Essential Eight ML2+ (ISM-0846,
    /// ISM-1657, #143).
    #[must_use]
    pub const fn is_e8_non_compliant(&self) -> bool {
        (self.policy.enabled && self.policy.compliance_impact_acknowledged)
            || self.policy.prompt_mode_enabled
    }

    /// Checks all global guardrails and eligibility filters before offering or
    /// granting self-approval (#143).
    pub fn check_eligibility(
        &self,
        ctx: &SelfApprovalContext,
        now_unix_secs: i64,
    ) -> Result<(), SelfApprovalDenial> {
        if !self.policy.enabled || !self.policy.compliance_impact_acknowledged {
            return Err(SelfApprovalDenial::Disabled);
        }
        self.check_shared_guardrails(ctx)?;

        // Daily quota check per user.
        let sid_key = ctx.requester.user_sid.to_ascii_lowercase();
        let day_cutoff = now_unix_secs.saturating_sub(86_400);
        let used_today = self
            .user_daily_counts
            .get(&sid_key)
            .map_or(0, |q| q.iter().filter(|&&ts| ts >= day_cutoff).count());
        if used_today >= usize::try_from(self.policy.max_per_user_per_day).unwrap_or(usize::MAX) {
            return Err(SelfApprovalDenial::DailyQuotaExceeded);
        }
        Ok(())
    }

    fn check_shared_guardrails(&self, ctx: &SelfApprovalContext) -> Result<(), SelfApprovalDenial> {
        if !ctx.is_interactive_session {
            return Err(SelfApprovalDenial::NonInteractiveSession);
        }
        // Strict precedence order per #143:
        if ctx.is_blocklisted {
            return Err(SelfApprovalDenial::MandatoryBlocklist);
        }
        if ctx.is_explicit_deny {
            return Err(SelfApprovalDenial::ExplicitDeny);
        }
        if ctx.is_containment_denied {
            return Err(SelfApprovalDenial::ContainmentDenied);
        }
        if ctx.is_driver || ctx.file_type.eq_ignore_ascii_case("sys") {
            return Err(SelfApprovalDenial::DriverNeverEligible);
        }
        if ctx.signer_revoked {
            return Err(SelfApprovalDenial::SignerRevoked);
        }
        if self.policy.block_on_malicious && ctx.reputation == ReputationAdvisory::Malicious {
            return Err(SelfApprovalDenial::MaliciousReputation);
        }
        if !self.policy.allow_user_writable && ctx.is_user_writable {
            return Err(SelfApprovalDenial::UserWritableExcluded);
        }
        if self.policy.signed_only && !ctx.file.is_signed {
            return Err(SelfApprovalDenial::UnsignedExcluded);
        }
        if !self.policy.allowed_file_types.is_empty()
            && !self
                .policy
                .allowed_file_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&ctx.file_type))
        {
            return Err(SelfApprovalDenial::FileTypeNotAllowed);
        }
        if !self.policy.allowed_user_groups.is_empty()
            && !self
                .policy
                .allowed_user_groups
                .iter()
                .any(|g| ctx.user_groups.contains(g))
        {
            return Err(SelfApprovalDenial::UserGroupNotAllowed);
        }
        Ok(())
    }

    /// Grants a local computer-scoped `overlay.self` permit after verifying
    /// eligibility, justification, duration bounds, network/removable 14-day
    /// TTL cap, and local challenge/reauth verification (#143).
    pub fn grant_self_approval(
        &mut self,
        ctx: &SelfApprovalContext,
        justification: &str,
        requested_duration_secs: u64,
        verification_proof: &str,
        verifier: &dyn ReauthVerifier,
        now_unix_secs: i64,
    ) -> Result<SelfApprovalOutcome, SelfApprovalDenial> {
        self.check_eligibility(ctx, now_unix_secs)?;
        let clean_reason = justification.trim();
        if clean_reason.is_empty() {
            return Err(SelfApprovalDenial::MissingJustification);
        }
        if !verifier.verify(
            &ctx.requester.user_sid,
            self.policy.verification,
            verification_proof,
        ) {
            return Err(SelfApprovalDenial::VerificationFailed);
        }

        let policy_cap = self
            .policy
            .max_duration_secs
            .clamp(MIN_SELF_APPROVAL_SECS, MAX_SELF_APPROVAL_SECS);
        if requested_duration_secs < MIN_SELF_APPROVAL_SECS || requested_duration_secs > policy_cap
        {
            return Err(SelfApprovalDenial::DurationOutOfBounds);
        }

        let effective_duration = if ctx.is_network_or_removable {
            requested_duration_secs.min(
                self.policy
                    .network_or_removable_max_ttl_secs
                    .min(NETWORK_OR_REMOVABLE_MAX_TTL_SECS),
            )
        } else {
            requested_duration_secs
        };

        let dur_i64 = i64::try_from(effective_duration).unwrap_or(i64::MAX);
        let expires_at = now_unix_secs.saturating_add(dur_i64);
        let sha_lower = ctx.file.sha256.to_ascii_lowercase();
        let grant_id = format!(
            "temp_{}_{}_{}",
            ctx.device_id, ctx.file.file_name, now_unix_secs
        );
        let entry = OverlaySelfEntry {
            grant_id: grant_id.clone(),
            source: "self".to_owned(),
            file_sha256: sha_lower.clone(),
            authenticode_sha256: ctx.file.authenticode_sha256.clone(),
            user_sid: ctx.requester.user_sid.clone(),
            justification: clean_reason.to_owned(),
            created_at_unix_secs: now_unix_secs,
            expires_at_unix_secs: expires_at,
            opens_install_window: ctx.is_installer,
            revoked: false,
        };

        let sid_key = ctx.requester.user_sid.to_ascii_lowercase();
        let day_cutoff = now_unix_secs.saturating_sub(86_400);
        let q = self.user_daily_counts.entry(sid_key).or_default();
        while q.front().is_some_and(|&ts| ts < day_cutoff) {
            q.pop_front();
        }
        q.push_back(now_unix_secs);
        self.entries.insert(grant_id.clone(), entry.clone());

        let event = SelfApprovalEvent::Granted {
            grant_id: grant_id.clone(),
            file_sha256: sha_lower.clone(),
            user_sid: ctx.requester.user_sid.clone(),
            expires_at_unix_secs: expires_at,
            install_window_minutes: ctx
                .is_installer
                .then_some(self.policy.install_window_minutes),
        };

        let request_type = if ctx.is_installer {
            RequestType::Install
        } else {
            RequestType::Execute
        };
        let request_record = ApprovalRequest {
            id: grant_id.clone(),
            number: format!("SELF-{now_unix_secs}"),
            tenant_id: ctx.tenant_id.clone(),
            computer_id: ctx.device_id.clone(),
            computer_group_id: String::new(),
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            policy_id: "overlay.self".to_owned(),
            policy_version: 0,
            rule_id: None,
            decision_trace_ref: None,
            request_type,
            status: RequestStatus::SelfApproved,
            revision: 1,
            priority: RequestPriority::Normal,
            aggregation_key: AggregationKey::compute_for_file(
                &ctx.tenant_id,
                request_type,
                &sha_lower,
            ),
            requester: ctx.requester.clone(),
            device: DeviceContext::default(),
            file_identity: Some(ctx.file.clone()),
            process_context: None,
            reason: clean_reason.to_owned(),
            submit_count: 1,
            claimed_by: None,
            claimed_until_unix_secs: None,
            decided_via: Some(DecidedVia::SelfService),
            decided_by: Some(ctx.requester.user_sid.clone()),
            resolution: None,
            resolution_note: None,
            exception: None,
            reopened_from: None,
            resubmitted_from: None,
            legal_hold: false,
            created_at_unix_secs: now_unix_secs,
            updated_at_unix_secs: now_unix_secs,
            first_response_at_unix_secs: Some(now_unix_secs),
            resolved_at_unix_secs: Some(now_unix_secs),
        };

        Ok(SelfApprovalOutcome {
            entry,
            event,
            request_record,
        })
    }

    /// Evaluates whether `overlay.self` permits execution of `file_sha256` at
    /// `now_unix_secs`. Mandatory blocklists and explicit denies ALWAYS win.
    #[must_use]
    pub fn evaluate_overlay(
        &self,
        file_sha256: &str,
        is_blocklisted: bool,
        is_explicit_deny: bool,
        now_unix_secs: i64,
    ) -> OverlayDecision {
        if is_blocklisted || is_explicit_deny {
            return OverlayDecision::DeniedByMandatoryTier;
        }
        let target = file_sha256.to_ascii_lowercase();
        let active = self.entries.values().any(|e| {
            !e.revoked && e.file_sha256 == target && now_unix_secs < e.expires_at_unix_secs
        });
        if active {
            OverlayDecision::AllowedBySelfOverlay
        } else {
            OverlayDecision::NoMatch
        }
    }

    /// Remotely revokes a self-approval permit by `grant_id` (#143).
    pub fn revoke_grant(&mut self, grant_id: &str) -> bool {
        if let Some(entry) = self.entries.get_mut(grant_id) {
            entry.revoked = true;
            true
        } else {
            false
        }
    }

    /// Attempts to open a prompt-mode dialog for `(session_id, file_sha256)`.
    /// Returns `Ok(true)` if a new dialog should be displayed, `Ok(false)` if
    /// an identical prompt is already open in this session (prompt-storm dedup).
    pub fn begin_prompt(&mut self, ctx: &SelfApprovalContext) -> Result<bool, SelfApprovalDenial> {
        if !self.policy.prompt_mode_enabled {
            return Err(SelfApprovalDenial::Disabled);
        }
        self.check_shared_guardrails(ctx)?;
        let key = (
            ctx.requester.session_id,
            ctx.file.sha256.to_ascii_lowercase(),
        );
        Ok(self.open_prompts.insert(key))
    }

    /// Resolves a prompt-mode user decision (`Allow | Block | TreatAsInstaller`) (#143).
    pub fn resolve_prompt_decision(
        &mut self,
        ctx: &SelfApprovalContext,
        choice: PromptChoice,
        remember: RememberScope,
        justification: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<PromptDecisionOutcome, SelfApprovalDenial> {
        let sha_lower = ctx.file.sha256.to_ascii_lowercase();
        self.open_prompts
            .remove(&(ctx.requester.session_id, sha_lower.clone()));

        if !self.policy.prompt_mode_enabled {
            return Err(SelfApprovalDenial::Disabled);
        }
        self.check_shared_guardrails(ctx)?;

        if choice == PromptChoice::Block {
            return Ok(PromptDecisionOutcome {
                allow: false,
                open_install_window: false,
                overlay_entry: None,
                event: SelfApprovalEvent::Denied {
                    file_sha256: sha_lower,
                    user_sid: ctx.requester.user_sid.clone(),
                    reason: "user_selected_block".to_owned(),
                },
            });
        }

        let open_install_window = choice == PromptChoice::TreatAsInstaller;
        let ttl_secs = match remember {
            RememberScope::ThisInstance => None,
            RememberScope::ThisSession => Some(8 * 3_600),
            RememberScope::Permanently => {
                if ctx.is_network_or_removable {
                    Some(
                        self.policy
                            .network_or_removable_max_ttl_secs
                            .min(NETWORK_OR_REMOVABLE_MAX_TTL_SECS),
                    )
                } else {
                    Some(MAX_SELF_APPROVAL_SECS)
                }
            }
        };

        let overlay_entry = ttl_secs.map(|ttl| {
            let grant_id = format!(
                "prompt_{}_{}_{}",
                ctx.device_id, ctx.file.file_name, now_unix_secs
            );
            let expires_at = now_unix_secs.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
            let entry = OverlaySelfEntry {
                grant_id: grant_id.clone(),
                source: "self".to_owned(),
                file_sha256: sha_lower.clone(),
                authenticode_sha256: ctx.file.authenticode_sha256.clone(),
                user_sid: ctx.requester.user_sid.clone(),
                justification: justification.unwrap_or("").trim().to_owned(),
                created_at_unix_secs: now_unix_secs,
                expires_at_unix_secs: expires_at,
                opens_install_window: open_install_window,
                revoked: false,
            };
            self.entries.insert(grant_id, entry.clone());
            entry
        });

        let expires_at = overlay_entry
            .as_ref()
            .map_or(now_unix_secs, |e| e.expires_at_unix_secs);
        let grant_id = overlay_entry
            .as_ref()
            .map_or_else(|| format!("once_{now_unix_secs}"), |e| e.grant_id.clone());

        Ok(PromptDecisionOutcome {
            allow: true,
            open_install_window,
            overlay_entry,
            event: SelfApprovalEvent::Granted {
                grant_id,
                file_sha256: sha_lower,
                user_sid: ctx.requester.user_sid.clone(),
                expires_at_unix_secs: expires_at,
                install_window_minutes: open_install_window
                    .then_some(self.policy.install_window_minutes),
            },
        })
    }

    /// Resolves a prompt timeout (defaults to `Block`; `Allow` is only honoured
    /// when `compliance_target == ComplianceTarget::None`, #143).
    pub fn resolve_prompt_timeout(
        &mut self,
        session_id: u32,
        file_sha256: &str,
        user_sid: &str,
    ) -> (TimeoutAction, SelfApprovalEvent) {
        let sha_lower = file_sha256.to_ascii_lowercase();
        self.open_prompts.remove(&(session_id, sha_lower.clone()));
        let effective = if self.policy.compliance_target == ComplianceTarget::None {
            self.policy.prompt_timeout_action
        } else {
            TimeoutAction::Block
        };
        let event = SelfApprovalEvent::Timeout {
            file_sha256: sha_lower,
            user_sid: user_sid.to_owned(),
            action: effective,
        };
        (effective, event)
    }

    /// Effective fallback action when no interactive session can answer a prompt (#143).
    #[must_use]
    pub const fn no_session_action(&self) -> TimeoutAction {
        if matches!(self.policy.compliance_target, ComplianceTarget::None) {
            self.policy.no_session_action
        } else {
            TimeoutAction::Block
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_policy() -> SelfApprovalPolicy {
        SelfApprovalPolicy {
            enabled: true,
            compliance_impact_acknowledged: true,
            prompt_mode_enabled: true,
            ..Default::default()
        }
    }

    fn base_ctx() -> SelfApprovalContext {
        SelfApprovalContext {
            device_id: "ws-01".to_owned(),
            tenant_id: "t1".to_owned(),
            file: FileIdentitySnapshot {
                path: r"C:\Tools\helper.exe".to_owned(),
                file_name: "helper.exe".to_owned(),
                sha256: "aa".repeat(32),
                is_signed: false,
                ..Default::default()
            },
            file_type: "exe".to_owned(),
            is_interactive_session: true,
            requester: RequesterIdentity {
                user_sid: "S-1-5-21-1-1001".to_owned(),
                session_id: 1,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn off_by_default_and_flags_e8_non_compliance_when_enabled() {
        let default_engine = SelfApprovalEngine::new(SelfApprovalPolicy::default());
        assert!(!default_engine.is_e8_non_compliant());
        assert_eq!(
            default_engine.check_eligibility(&base_ctx(), 1_700_000_000),
            Err(SelfApprovalDenial::Disabled)
        );

        let enabled_engine = SelfApprovalEngine::new(enabled_policy());
        assert!(enabled_engine.is_e8_non_compliant());
    }

    #[test]
    fn guardrails_block_mandatory_blocklist_explicit_deny_drivers_and_non_interactive() {
        let engine = SelfApprovalEngine::new(enabled_policy());

        let mut c = base_ctx();
        c.is_blocklisted = true;
        assert_eq!(
            engine.check_eligibility(&c, 1_700_000_000),
            Err(SelfApprovalDenial::MandatoryBlocklist)
        );

        let mut c = base_ctx();
        c.is_explicit_deny = true;
        assert_eq!(
            engine.check_eligibility(&c, 1_700_000_000),
            Err(SelfApprovalDenial::ExplicitDeny)
        );

        let mut c = base_ctx();
        c.is_driver = true;
        assert_eq!(
            engine.check_eligibility(&c, 1_700_000_000),
            Err(SelfApprovalDenial::DriverNeverEligible)
        );

        let mut c = base_ctx();
        c.is_interactive_session = false;
        assert_eq!(
            engine.check_eligibility(&c, 1_700_000_000),
            Err(SelfApprovalDenial::NonInteractiveSession)
        );
    }

    #[test]
    fn self_approval_enforces_quota_reauth_network_14d_cap_and_revocation() {
        let mut policy = enabled_policy();
        policy.max_duration_secs = MAX_SELF_APPROVAL_SECS;
        policy.max_per_user_per_day = 2;
        let mut engine = SelfApprovalEngine::new(policy);
        let verifier = LocalChallengeVerifier::new([0x55; 32]);

        let mut ctx = base_ctx();
        ctx.is_network_or_removable = true;

        // Invalid proof rejected.
        assert_eq!(
            engine.grant_self_approval(
                &ctx,
                "Need network tool",
                30 * 86_400,
                "bad-proof",
                &verifier,
                1_700_000_000,
            ),
            Err(SelfApprovalDenial::VerificationFailed)
        );

        let proof = verifier.issue_reauth_proof(
            &ctx.requester.user_sid,
            VerificationMethod::Reauth,
            "chal-1",
        );
        let outcome = engine
            .grant_self_approval(
                &ctx,
                "Need network tool",
                30 * 86_400,
                &proof,
                &verifier,
                1_700_000_000,
            )
            .unwrap();
        // Network share TTL capped at 14 days!
        assert_eq!(
            outcome.entry.expires_at_unix_secs,
            1_700_000_000 + i64::try_from(NETWORK_OR_REMOVABLE_MAX_TTL_SECS).unwrap()
        );
        assert_eq!(outcome.entry.source, "self");
        assert_eq!(outcome.request_record.status, RequestStatus::SelfApproved);

        // Overlay allows normally, but blocklist ALWAYS overrides it.
        assert_eq!(
            engine.evaluate_overlay(&ctx.file.sha256, false, false, 1_700_000_100),
            OverlayDecision::AllowedBySelfOverlay
        );
        assert_eq!(
            engine.evaluate_overlay(&ctx.file.sha256, true, false, 1_700_000_100),
            OverlayDecision::DeniedByMandatoryTier
        );

        // Remote revocation immediately removes permit.
        assert!(engine.revoke_grant(&outcome.entry.grant_id));
        assert_eq!(
            engine.evaluate_overlay(&ctx.file.sha256, false, false, 1_700_000_100),
            OverlayDecision::NoMatch
        );

        // Second approval succeeds, third hits daily cap of 2.
        engine
            .grant_self_approval(&ctx, "Second run", 3_600, &proof, &verifier, 1_700_000_200)
            .unwrap();
        assert_eq!(
            engine.grant_self_approval(&ctx, "Third run", 3_600, &proof, &verifier, 1_700_000_300,),
            Err(SelfApprovalDenial::DailyQuotaExceeded)
        );
    }

    #[test]
    fn prompt_mode_timeout_blocks_under_e8_and_caps_network_permanent_to_14_days() {
        let mut policy = enabled_policy();
        policy.prompt_timeout_action = TimeoutAction::Allow;
        policy.compliance_target = ComplianceTarget::E8Ml2;
        let mut engine = SelfApprovalEngine::new(policy);

        let mut ctx = base_ctx();
        ctx.is_network_or_removable = true;

        // Prompt storm deduplication: second open returns Ok(false).
        assert!(engine.begin_prompt(&ctx).unwrap());
        assert!(!engine.begin_prompt(&ctx).unwrap());

        // Timeout MUST still block under E8Ml2.
        let (action, _) =
            engine.resolve_prompt_timeout(1, &ctx.file.sha256, &ctx.requester.user_sid);
        assert_eq!(action, TimeoutAction::Block);

        // Permanent remember on network share is capped at 14 days.
        let decision = engine
            .resolve_prompt_decision(
                &ctx,
                PromptChoice::Allow,
                RememberScope::Permanently,
                Some("Trusted share binary"),
                1_700_000_000,
            )
            .unwrap();
        assert!(decision.allow);
        let entry = decision.overlay_entry.unwrap();
        assert_eq!(
            entry.expires_at_unix_secs,
            1_700_000_000 + i64::try_from(NETWORK_OR_REMOVABLE_MAX_TTL_SECS).unwrap()
        );
    }
}
