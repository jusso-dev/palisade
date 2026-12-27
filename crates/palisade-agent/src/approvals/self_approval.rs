//! Local `overlay.self` self-approval and prompt-mode self-authorisation
//! engine with strict Essential Eight guardrails (#143).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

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
/// Maximum validity window for a local re-authentication proof (5 minutes, #143).
pub const REAUTH_PROOF_TTL_SECS: i64 = 300;
/// Maximum consumed `challenge_id` values retained for one-shot replay tracking.
const MAX_CONSUMED_CHALLENGE_IDS: usize = 4_096;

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
    /// Returns `true` if `proof` proves single-use user verification for
    /// `(user_sid, file_sha256, method)` at `now_unix_secs`.
    fn verify(
        &self,
        user_sid: &str,
        file_sha256: &str,
        method: VerificationMethod,
        proof: &str,
        now_unix_secs: i64,
    ) -> bool;
}

/// Deterministic local arithmetic challenge rendered by the tray (no cloud service, #143).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalChallenge {
    /// Challenge prompt displayed in the tray dialog (e.g. `"Enter 14 + 9"`).
    pub prompt: String,
    /// Expected answer string (e.g. `"23"`).
    pub expected_answer: String,
}

#[derive(Debug, Default)]
struct ConsumedChallengeSet {
    ids: BTreeSet<String>,
    order: VecDeque<String>,
}

impl ConsumedChallengeSet {
    fn mark_used(&mut self, challenge_id: String) -> bool {
        if !self.ids.insert(challenge_id.clone()) {
            return false;
        }
        self.order.push_back(challenge_id);
        while self.order.len() > MAX_CONSUMED_CHALLENGE_IDS {
            if let Some(oldest) = self.order.pop_front() {
                self.ids.remove(&oldest);
            }
        }
        true
    }
}

/// Built-in local verifier supporting arithmetic CAPTCHA challenges and
/// HMAC-bound, TTL-enforced, single-use reauth tokens for tests and offline
/// operation (#143).
#[derive(Clone)]
pub struct LocalChallengeVerifier {
    secret: [u8; 32],
    proof_ttl_secs: i64,
    consumed: Arc<Mutex<ConsumedChallengeSet>>,
}

impl fmt::Debug for LocalChallengeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalChallengeVerifier")
            .field("proof_ttl_secs", &self.proof_ttl_secs)
            .finish_non_exhaustive()
    }
}

impl LocalChallengeVerifier {
    /// Creates a verifier keyed with a per-session 256-bit secret and the
    /// default [`REAUTH_PROOF_TTL_SECS`] validity window.
    #[must_use]
    pub fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            proof_ttl_secs: REAUTH_PROOF_TTL_SECS,
            consumed: Arc::new(Mutex::new(ConsumedChallengeSet::default())),
        }
    }

    /// Overrides the maximum reauth proof TTL in seconds (clamped to `>= 1`).
    #[must_use]
    pub fn with_proof_ttl_secs(mut self, ttl_secs: i64) -> Self {
        self.proof_ttl_secs = ttl_secs.max(1);
        self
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

    /// Produces a valid proof token bound to `(user_sid, file_sha256, method,
    /// challenge_id, issued_at_unix_secs)` once OS re-authentication
    /// (`CredUIPromptForWindowsCredentialsW` / `UserConsentVerifier`) succeeds.
    #[must_use]
    pub fn issue_reauth_proof(
        &self,
        user_sid: &str,
        file_sha256: &str,
        method: VerificationMethod,
        challenge_id: &str,
        issued_at_unix_secs: i64,
    ) -> String {
        let user_lower = user_sid.to_ascii_lowercase();
        let file_lower = file_sha256.to_ascii_lowercase();
        let method_tag: u8 = match method {
            VerificationMethod::Reauth => 1,
            VerificationMethod::Captcha => 2,
            VerificationMethod::WindowsHello => 3,
            VerificationMethod::None => 4,
        };
        let mut msg =
            Vec::with_capacity(32 + user_lower.len() + file_lower.len() + challenge_id.len() + 21);
        msg.extend_from_slice(b"palisade-reauth-proof-v2\0");
        msg.extend_from_slice(
            &u32::try_from(user_lower.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        msg.extend_from_slice(user_lower.as_bytes());
        msg.extend_from_slice(
            &u32::try_from(file_lower.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        msg.extend_from_slice(file_lower.as_bytes());
        msg.push(method_tag);
        msg.extend_from_slice(
            &u32::try_from(challenge_id.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        msg.extend_from_slice(challenge_id.as_bytes());
        msg.extend_from_slice(&issued_at_unix_secs.to_be_bytes());
        let mac = hmac_sha256(&self.secret, &msg);
        format!(
            "{challenge_id}:{issued_at_unix_secs}:{}",
            hex_lower(&mac[..16])
        )
    }
}

impl ReauthVerifier for LocalChallengeVerifier {
    fn verify(
        &self,
        user_sid: &str,
        file_sha256: &str,
        method: VerificationMethod,
        proof: &str,
        now_unix_secs: i64,
    ) -> bool {
        if method == VerificationMethod::None {
            return true;
        }
        if user_sid.trim().is_empty() || file_sha256.trim().is_empty() {
            return false;
        }
        let mut parts = proof.split(':');
        let (Some(challenge_id), Some(issued_at_str), Some(mac_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if challenge_id.is_empty() || mac_hex.len() != 32 {
            return false;
        }
        let Ok(issued_at) = issued_at_str.parse::<i64>() else {
            return false;
        };
        if now_unix_secs < issued_at
            || now_unix_secs.saturating_sub(issued_at) > self.proof_ttl_secs
        {
            return false;
        }
        let expected =
            self.issue_reauth_proof(user_sid, file_sha256, method, challenge_id, issued_at);
        let mac_ok = expected.len() == proof.len()
            && expected
                .bytes()
                .zip(proof.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        if !mac_ok {
            return false;
        }
        self.consumed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_used(challenge_id.to_owned())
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
        self.check_daily_quota(&ctx.requester.user_sid, now_unix_secs)
    }

    fn check_daily_quota(
        &self,
        user_sid: &str,
        now_unix_secs: i64,
    ) -> Result<(), SelfApprovalDenial> {
        let sid_key = user_sid.to_ascii_lowercase();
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

    fn record_daily_use(&mut self, user_sid: &str, now_unix_secs: i64) {
        let sid_key = user_sid.to_ascii_lowercase();
        let day_cutoff = now_unix_secs.saturating_sub(86_400);
        let q = self.user_daily_counts.entry(sid_key).or_default();
        while q.front().is_some_and(|&ts| ts < day_cutoff) {
            q.pop_front();
        }
        q.push_back(now_unix_secs);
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
        let policy_cap = self
            .policy
            .max_duration_secs
            .clamp(MIN_SELF_APPROVAL_SECS, MAX_SELF_APPROVAL_SECS);
        if requested_duration_secs < MIN_SELF_APPROVAL_SECS || requested_duration_secs > policy_cap
        {
            return Err(SelfApprovalDenial::DurationOutOfBounds);
        }
        if !verifier.verify(
            &ctx.requester.user_sid,
            &ctx.file.sha256,
            self.policy.verification,
            verification_proof,
            now_unix_secs,
        ) {
            return Err(SelfApprovalDenial::VerificationFailed);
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

        self.record_daily_use(&ctx.requester.user_sid, now_unix_secs);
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

    /// Evaluates whether `overlay.self` permits execution of `file_sha256` for
    /// `user_sid` at `now_unix_secs`. Mandatory blocklists, explicit denies,
    /// and containment denials ALWAYS win.
    #[must_use]
    pub fn evaluate_overlay(
        &self,
        file_sha256: &str,
        user_sid: &str,
        is_blocklisted: bool,
        is_explicit_deny: bool,
        is_containment_denied: bool,
        now_unix_secs: i64,
    ) -> OverlayDecision {
        if is_blocklisted || is_explicit_deny || is_containment_denied {
            return OverlayDecision::DeniedByMandatoryTier;
        }
        if user_sid.trim().is_empty() {
            return OverlayDecision::NoMatch;
        }
        let target = file_sha256.to_ascii_lowercase();
        let active = self.entries.values().any(|e| {
            !e.revoked
                && e.file_sha256 == target
                && e.user_sid.eq_ignore_ascii_case(user_sid)
                && now_unix_secs < e.expires_at_unix_secs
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

        self.check_daily_quota(&ctx.requester.user_sid, now_unix_secs)?;

        let open_install_window = choice == PromptChoice::TreatAsInstaller;
        let policy_cap = self
            .policy
            .max_duration_secs
            .clamp(MIN_SELF_APPROVAL_SECS, MAX_SELF_APPROVAL_SECS);
        let network_cap = self
            .policy
            .network_or_removable_max_ttl_secs
            .min(NETWORK_OR_REMOVABLE_MAX_TTL_SECS);
        let ttl_secs = match remember {
            RememberScope::ThisInstance => None,
            RememberScope::ThisSession => {
                let base = (8 * 3_600).min(policy_cap);
                Some(if ctx.is_network_or_removable {
                    base.min(network_cap)
                } else {
                    base
                })
            }
            RememberScope::Permanently => Some(if ctx.is_network_or_removable {
                policy_cap.min(network_cap)
            } else {
                policy_cap
            }),
        };

        self.record_daily_use(&ctx.requester.user_sid, now_unix_secs);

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

fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for (i, k) in key.iter().enumerate() {
        if let (Some(a), Some(b)) = (ipad.get_mut(i), opad.get_mut(i)) {
            *a ^= k;
            *b ^= k;
        }
    }
    let inner = Sha256::new()
        .chain_update(ipad)
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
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
            &ctx.file.sha256,
            VerificationMethod::Reauth,
            "chal-1",
            1_700_000_000,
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

        // Replaying the same one-shot proof fails.
        assert_eq!(
            engine.grant_self_approval(
                &ctx,
                "Replay attempt",
                3_600,
                &proof,
                &verifier,
                1_700_000_010,
            ),
            Err(SelfApprovalDenial::VerificationFailed)
        );

        // Overlay allows normally for the granting user, but blocklist,
        // containment denial, and other users are denied / unmatched.
        assert_eq!(
            engine.evaluate_overlay(
                &ctx.file.sha256,
                &ctx.requester.user_sid,
                false,
                false,
                false,
                1_700_000_100
            ),
            OverlayDecision::AllowedBySelfOverlay
        );
        assert_eq!(
            engine.evaluate_overlay(
                &ctx.file.sha256,
                "S-1-5-21-1-9999",
                false,
                false,
                false,
                1_700_000_100
            ),
            OverlayDecision::NoMatch
        );
        assert_eq!(
            engine.evaluate_overlay(
                &ctx.file.sha256,
                &ctx.requester.user_sid,
                true,
                false,
                false,
                1_700_000_100
            ),
            OverlayDecision::DeniedByMandatoryTier
        );
        assert_eq!(
            engine.evaluate_overlay(
                &ctx.file.sha256,
                &ctx.requester.user_sid,
                false,
                false,
                true,
                1_700_000_100
            ),
            OverlayDecision::DeniedByMandatoryTier
        );

        // Remote revocation immediately removes permit.
        assert!(engine.revoke_grant(&outcome.entry.grant_id));
        assert_eq!(
            engine.evaluate_overlay(
                &ctx.file.sha256,
                &ctx.requester.user_sid,
                false,
                false,
                false,
                1_700_000_100
            ),
            OverlayDecision::NoMatch
        );

        // Second approval with a fresh proof succeeds, third hits daily cap of 2.
        let proof2 = verifier.issue_reauth_proof(
            &ctx.requester.user_sid,
            &ctx.file.sha256,
            VerificationMethod::Reauth,
            "chal-2",
            1_700_000_200,
        );
        engine
            .grant_self_approval(&ctx, "Second run", 3_600, &proof2, &verifier, 1_700_000_200)
            .unwrap();
        let proof3 = verifier.issue_reauth_proof(
            &ctx.requester.user_sid,
            &ctx.file.sha256,
            VerificationMethod::Reauth,
            "chal-3",
            1_700_000_300,
        );
        assert_eq!(
            engine.grant_self_approval(&ctx, "Third run", 3_600, &proof3, &verifier, 1_700_000_300),
            Err(SelfApprovalDenial::DailyQuotaExceeded)
        );
    }

    #[test]
    fn prompt_mode_timeout_blocks_under_e8_and_caps_network_permanent_to_14_days() {
        let mut policy = enabled_policy();
        policy.prompt_timeout_action = TimeoutAction::Allow;
        policy.compliance_target = ComplianceTarget::E8Ml2;
        policy.max_duration_secs = MAX_SELF_APPROVAL_SECS;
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

    #[test]
    fn reauth_proof_binds_file_user_ttl_and_single_use_challenge() {
        let verifier = LocalChallengeVerifier::new([0x77; 32]).with_proof_ttl_secs(60);
        let sha_a = "aa".repeat(32);
        let sha_b = "bb".repeat(32);
        let user_a = "S-1-5-21-1-1001";
        let user_b = "S-1-5-21-1-1002";

        let proof = verifier.issue_reauth_proof(
            user_a,
            &sha_a,
            VerificationMethod::Reauth,
            "c-bind-1",
            1_000,
        );
        // Wrong file hash rejected without burning the challenge.
        assert!(!verifier.verify(user_a, &sha_b, VerificationMethod::Reauth, &proof, 1_010));
        // Wrong user SID rejected without burning the challenge.
        assert!(!verifier.verify(user_b, &sha_a, VerificationMethod::Reauth, &proof, 1_010));
        // Future-dated proof (now < issued_at) rejected.
        assert!(!verifier.verify(user_a, &sha_a, VerificationMethod::Reauth, &proof, 999));
        // Expired proof (now - issued_at > ttl) rejected.
        assert!(!verifier.verify(user_a, &sha_a, VerificationMethod::Reauth, &proof, 1_061));
        // Valid within TTL succeeds once.
        assert!(verifier.verify(user_a, &sha_a, VerificationMethod::Reauth, &proof, 1_060));
        // Immediate replay fails (one-shot challenge_id).
        assert!(!verifier.verify(user_a, &sha_a, VerificationMethod::Reauth, &proof, 1_060));
    }

    #[test]
    fn prompt_mode_caps_permanent_by_policy_max_duration_and_enforces_daily_quota() {
        let mut policy = enabled_policy();
        // Default max_duration_secs is 24h (86_400s), not 30 days!
        policy.max_duration_secs = DEFAULT_SELF_APPROVAL_SECS;
        policy.max_per_user_per_day = 2;
        let mut engine = SelfApprovalEngine::new(policy);
        let ctx = base_ctx();

        // Block choice does not consume daily quota.
        let blocked = engine
            .resolve_prompt_decision(
                &ctx,
                PromptChoice::Block,
                RememberScope::Permanently,
                None,
                1_700_000_000,
            )
            .unwrap();
        assert!(!blocked.allow);

        // RememberScope::Permanently is capped at policy.max_duration_secs (24h).
        let d1 = engine
            .resolve_prompt_decision(
                &ctx,
                PromptChoice::Allow,
                RememberScope::Permanently,
                Some("first"),
                1_700_000_010,
            )
            .unwrap();
        let entry1 = d1.overlay_entry.unwrap();
        assert_eq!(
            entry1.expires_at_unix_secs,
            1_700_000_010 + i64::try_from(DEFAULT_SELF_APPROVAL_SECS).unwrap()
        );

        // Second prompt allow succeeds (hits quota 2/2).
        engine
            .resolve_prompt_decision(
                &ctx,
                PromptChoice::Allow,
                RememberScope::ThisInstance,
                Some("second"),
                1_700_000_020,
            )
            .unwrap();

        // Third prompt allow exceeds max_per_user_per_day.
        assert_eq!(
            engine.resolve_prompt_decision(
                &ctx,
                PromptChoice::Allow,
                RememberScope::Permanently,
                Some("third"),
                1_700_000_030,
            ),
            Err(SelfApprovalDenial::DailyQuotaExceeded)
        );
    }
}
